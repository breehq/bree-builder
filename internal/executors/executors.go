// Package executors runs executor pods for organizations (ADR 0023): created
// when a step needs one, leased to one organization, and deleted once idle,
// so an organization with nothing to build has none.
package executors

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/breehq/bree-builder/internal/build"
	"github.com/breehq/bree-builder/internal/executor"
	"github.com/breehq/bree-builder/internal/kube"
	"github.com/breehq/bree-builder/internal/registryauth"
	"github.com/breehq/bree-builder/internal/step"
)

// Tier is how executor pods are isolated.
type Tier string

const (
	// Privileged pods share the node's kernel: one organization's install.
	Privileged Tier = "privileged"
)

// Config describes the executor pods to run.
type Config struct {
	Namespace string
	Image     string
	Tier      Tier
	// Args are passed to every executor, after the organization's own.
	Args []string
	// StorageClass is the class of the claims holding executors' layer
	// caches; empty is the cluster's default. A local class binding on first
	// use (WaitForFirstConsumer) keeps a cache on its node, and the next
	// executor using the claim is scheduled there.
	StorageClass string
	// CacheSize is each claim's size.
	CacheSize string
	// CacheMaxAge is how long a claim no executor uses is kept.
	CacheMaxAge time.Duration
	// MaxPerOrg bounds an organization's executors, of every size, unless
	// Limit gives its own quota.
	MaxPerOrg int
	Limit     func(org string) (int, error)
	// IdleTTL is how long an executor waits for work before it's deleted.
	IdleTTL time.Duration
	CPU     string
	Memory  string
	// RegistrySecret is a Docker config Secret the kubelet pulls the
	// executor's image with; executors never see it.
	RegistrySecret string
	// Registry issues each executor its organization's registry credential.
	Registry registryauth.Issuer
	// Placement is where executor pods run: privileged, they belong on the
	// nodes kept for sandboxes in a cluster shared with other workloads.
	Placement Placement
}

// Placement is a pod's node selector and tolerations.
type Placement struct {
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	Tolerations  []map[string]any  `json:"tolerations,omitempty"`
}

// renewBefore is how long before a credential expires the pool replaces it.
const renewBefore = 20 * time.Minute

// Pool creates and reuses executor pods.
type Pool struct {
	Kube *kube.Client
	Cfg  Config
	Log  *slog.Logger

	mu    sync.Mutex
	pods  map[string]*pod
	start sync.Once
	// idle overrides IdleTTL per organization.
	idle map[string]time.Duration
	// creds are organizations' issued registry credentials.
	creds map[string]registryauth.Credential
	// send delivers a credential; nil is the executor's API.
	send func(ctx context.Context, e *pod, c registryauth.Credential) error
}

// SetIdle keeps an organization's executors d after their last step, or
// the install's default when d is zero.
func (p *Pool) SetIdle(org string, d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idle == nil {
		p.idle = map[string]time.Duration{}
	}
	if d <= 0 {
		delete(p.idle, org)
		return
	}
	p.idle[org] = d
}

// Policy is the NetworkPolicy that lets only the builder reach executors.
const Policy = "bree-executor-ingress"

// checkPolicy refuses to run executors without their NetworkPolicy, checked
// each time one is acquired so a policy removed later is noticed.
func (p *Pool) checkPolicy(ctx context.Context) error {
	err := p.Kube.Do(ctx, http.MethodGet, "/apis/networking.k8s.io/v1/namespaces/"+p.Cfg.Namespace+"/networkpolicies/"+Policy, nil, nil)
	if kube.IsNotFound(err) {
		return fmt.Errorf("the NetworkPolicy %s/%s is missing: executors aren't run without it", p.Cfg.Namespace, Policy)
	}
	if err != nil {
		return fmt.Errorf("checking the executors' NetworkPolicy: %w", err)
	}
	return nil
}

type pod struct {
	name, org, token, addr string
	// class names the size the executor was made for; claim holds its cache.
	class    string
	claim    string
	inUse    int
	ready    bool
	lastUsed time.Time
	// credExpires is when the executor's registry credential expires.
	credExpires time.Time
}

// Acquire returns an executor of org with a free slot, creating one if none
// is free and the organization has room for another.
// classOf names a size, for labels and cache directories.
func classOf(s build.Size) string {
	if s.CPUMillicores == 0 && s.MemoryBytes == 0 {
		return "default"
	}
	return fmt.Sprintf("c%dm-%dmi", s.CPUMillicores, s.MemoryBytes>>20)
}

func (p *Pool) Acquire(ctx context.Context, org string, size build.Size) (build.Executor, func(error), error) {
	class := classOf(size)
	p.Start(ctx)
	if p.Cfg.Tier != Privileged {
		return nil, nil, fmt.Errorf("isolation tier %q isn't built yet", p.Cfg.Tier)
	}
	if err := p.checkPolicy(ctx); err != nil {
		return nil, nil, err
	}
	limit := max(p.Cfg.MaxPerOrg, 1)
	if p.Cfg.Limit != nil {
		n, err := p.Cfg.Limit(org)
		if err != nil {
			return nil, nil, err
		}
		if n > 0 {
			limit = n
		}
	}
	dropped := false
	for {
		p.mu.Lock()
		if p.pods == nil {
			p.pods = map[string]*pod{}
		}
		var pending, idleOther *pod
		total := 0
		for _, e := range p.pods {
			if e.org != org {
				continue
			}
			total++
			if e.class != class {
				if e.ready && e.inUse == 0 {
					idleOther = e
				}
				continue
			}
			if e.ready && e.inUse == 0 {
				e.inUse++
				e.lastUsed = time.Now()
				p.mu.Unlock()
				if err := p.renew(ctx, e); err != nil {
					p.releaser(e)(nil)
					return nil, nil, err
				}
				return p.client(e), p.releaser(e), nil
			}
			if !e.ready {
				pending = e
			}
		}
		if pending == nil && total >= limit && idleOther != nil {
			// At its quota: an idle executor of another size makes room.
			delete(p.pods, idleOther.name)
			p.mu.Unlock()
			p.Log.Info("executor deleted for another size", "org_id", org, "pod", idleOther.name, "size", idleOther.class, "for", class)
			if err := p.delete(ctx, idleOther.name); err != nil {
				return nil, nil, err
			}
			p.touchClaim(ctx, idleOther.claim)
			continue
		}
		if pending == nil && total < limit {
			e := &pod{org: org, class: class, claim: p.freeClaim(org, class)}
			e.name = "bree-exec-" + randHex(6)
			p.pods[e.name] = e
			p.mu.Unlock()
			if err := p.create(ctx, e, size); err != nil {
				p.mu.Lock()
				delete(p.pods, e.name)
				p.mu.Unlock()
				_ = p.delete(context.Background(), e.name)
				var stuck *unplaceable
				if errors.As(err, &stuck) && !dropped {
					// The cache is disposable: start a fresh one wherever there's room.
					p.Log.Warn("executor cache dropped: its node can't take the executor", "org_id", org, "claim", e.claim, "reason", stuck.reason)
					if err := p.deleteClaim(context.Background(), e.claim); err != nil {
						return nil, nil, err
					}
					dropped = true
					continue
				}
				return nil, nil, err
			}
			continue
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (p *Pool) releaser(e *pod) func(error) {
	var once sync.Once
	return func(err error) {
		once.Do(func() {
			var lost *build.ExecutorLost
			p.mu.Lock()
			e.inUse--
			e.lastUsed = time.Now()
			if errors.As(err, &lost) {
				delete(p.pods, e.name)
			}
			p.mu.Unlock()
			if lost != nil {
				p.Log.Warn("executor lost; deleting it", "org_id", e.org, "pod", e.name, "error", err)
				go func() { _ = p.delete(context.Background(), e.name) }()
			}
		})
	}
}

func (p *Pool) create(ctx context.Context, e *pod, size build.Size) error {
	e.token = randHex(32)
	ns := p.Cfg.Namespace
	labels := map[string]string{"app": "bree-executor", "bree.dev/org": e.org, "bree.dev/size": e.class, "bree.dev/cache": e.claim}
	if err := p.ensureClaim(ctx, e); err != nil {
		return err
	}
	secret := map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata":   map[string]any{"name": e.name, "labels": labels},
		"stringData": map[string]string{"token": e.token},
	}
	if err := p.Kube.Do(ctx, http.MethodPost, "/api/v1/namespaces/"+ns+"/secrets", secret, nil); err != nil {
		return fmt.Errorf("creating executor secret: %w", err)
	}
	args := append([]string{
		"--org=" + e.org,
		"--token-file=/etc/bree-executor/token",
		"--root=/var/lib/bree-executor",
	}, p.Cfg.Args...)
	resources := map[string]any{}
	req := map[string]string{}
	if p.Cfg.CPU != "" {
		req["cpu"] = p.Cfg.CPU
	}
	if p.Cfg.Memory != "" {
		req["memory"] = p.Cfg.Memory
	}
	if size.CPUMillicores > 0 {
		req["cpu"] = fmt.Sprintf("%dm", size.CPUMillicores)
	}
	if size.MemoryBytes > 0 {
		req["memory"] = fmt.Sprint(size.MemoryBytes)
	}
	if len(req) > 0 {
		resources["requests"] = req
	}
	volumes := []any{
		map[string]any{"name": "token", "secret": map[string]any{"secretName": e.name}},
		map[string]any{"name": "state", "persistentVolumeClaim": map[string]any{"claimName": e.claim}},
	}
	mounts := []any{
		map[string]any{"name": "token", "mountPath": "/etc/bree-executor", "readOnly": true},
		map[string]any{"name": "state", "mountPath": "/var/lib/bree-executor"},
	}
	var pullSecrets []any
	if p.Cfg.RegistrySecret != "" {
		pullSecrets = append(pullSecrets, map[string]any{"name": p.Cfg.RegistrySecret})
	}
	spec := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": e.name, "labels": labels},
		"spec": map[string]any{
			"automountServiceAccountToken":  false,
			"enableServiceLinks":            false,
			"restartPolicy":                 "Never",
			"imagePullSecrets":              pullSecrets,
			"terminationGracePeriodSeconds": 30,
			"containers": []any{map[string]any{
				"name": "executor", "image": p.Cfg.Image, "args": args,
				"ports":           []any{map[string]any{"containerPort": 8080, "name": "api"}},
				"securityContext": map[string]any{"privileged": true},
				"readinessProbe":  map[string]any{"httpGet": map[string]any{"path": "/healthz", "port": 8080}, "periodSeconds": 1},
				"resources":       resources,
				"volumeMounts":    mounts,
			}},
			"volumes": volumes,
		},
	}
	if len(p.Cfg.Placement.NodeSelector) > 0 {
		spec["spec"].(map[string]any)["nodeSelector"] = p.Cfg.Placement.NodeSelector
	}
	if len(p.Cfg.Placement.Tolerations) > 0 {
		spec["spec"].(map[string]any)["tolerations"] = p.Cfg.Placement.Tolerations
	}
	created := time.Now()
	if err := p.Kube.Do(ctx, http.MethodPost, "/api/v1/namespaces/"+ns+"/pods", spec, nil); err != nil {
		return fmt.Errorf("creating executor pod: %w", err)
	}
	p.Log.Info("executor created", "org_id", e.org, "pod", e.name)
	deadline := time.Now().Add(3 * time.Minute)
	var unschedulable time.Time
	for {
		var got struct {
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
			Status struct {
				Phase      string `json:"phase"`
				PodIP      string `json:"podIP"`
				Conditions []struct {
					Type, Status, Reason, Message string
				} `json:"conditions"`
			} `json:"status"`
		}
		if err := p.Kube.Do(ctx, http.MethodGet, "/api/v1/namespaces/"+ns+"/pods/"+e.name, nil, &got); err != nil {
			return err
		}
		for _, c := range got.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" && got.Status.PodIP != "" {
				p.mu.Lock()
				e.addr = "http://" + got.Status.PodIP + ":8080"
				p.mu.Unlock()
				if err := p.deliver(ctx, e); err != nil {
					return err
				}
				p.mu.Lock()
				e.ready = true
				p.mu.Unlock()
				p.Log.Info("executor ready", "org_id", e.org, "pod", e.name, "node", got.Spec.NodeName, "seconds", time.Since(created).Seconds())
				return nil
			}
		}
		for _, c := range got.Status.Conditions {
			if c.Type != "PodScheduled" || c.Status != "False" || c.Reason != "Unschedulable" {
				continue
			}
			if unschedulable.IsZero() {
				unschedulable = time.Now()
			}
			if time.Since(unschedulable) > UnschedulableWait {
				return &unplaceable{reason: c.Message}
			}
		}
		if got.Status.Phase == "Failed" || got.Status.Phase == "Succeeded" {
			return fmt.Errorf("executor %s stopped before it was ready", e.name)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("executor %s wasn't ready after 3 minutes", e.name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (p *Pool) delete(ctx context.Context, name string) error {
	ns := p.Cfg.Namespace
	err1 := p.Kube.Do(ctx, http.MethodDelete, "/api/v1/namespaces/"+ns+"/pods/"+name, nil, nil)
	err2 := p.Kube.Do(ctx, http.MethodDelete, "/api/v1/namespaces/"+ns+"/secrets/"+name, nil, nil)
	if kube.IsNotFound(err1) {
		err1 = nil
	}
	if kube.IsNotFound(err2) {
		err2 = nil
	}
	return errors.Join(err1, err2)
}

// Start adopts the executors a previous builder left running, then starts
// reaping idle ones. Acquire calls it; calling it at startup adopts sooner.
func (p *Pool) Start(ctx context.Context) {
	p.start.Do(func() {
		if n, err := p.adopt(ctx); err != nil {
			p.Log.Warn("adopting executors", "error", err)
		} else if n > 0 {
			p.Log.Info("adopted executors", "count", n)
		}
		go p.reap()
		go p.renewAll()
	})
}

// adopt takes over running executors, reading each one's token from its Secret.
func (p *Pool) adopt(ctx context.Context) (int, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
			Status struct {
				PodIP      string                          `json:"podIP"`
				Conditions []struct{ Type, Status string } `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := p.Kube.Do(ctx, http.MethodGet, "/api/v1/namespaces/"+p.Cfg.Namespace+"/pods?labelSelector=app%3Dbree-executor", nil, &list); err != nil {
		return 0, err
	}
	n := 0
	for _, item := range list.Items {
		ready := false
		for _, c := range item.Status.Conditions {
			ready = ready || (c.Type == "Ready" && c.Status == "True")
		}
		org := item.Metadata.Labels["bree.dev/org"]
		labels := item.Metadata.Labels
		if !ready || org == "" || labels["bree.dev/size"] == "" || labels["bree.dev/cache"] == "" || item.Status.PodIP == "" {
			continue
		}
		var secret struct {
			Data map[string][]byte `json:"data"`
		}
		if err := p.Kube.Do(ctx, http.MethodGet, "/api/v1/namespaces/"+p.Cfg.Namespace+"/secrets/"+item.Metadata.Name, nil, &secret); err != nil {
			p.Log.Warn("executor without a readable token; leaving it to the reaper", "pod", item.Metadata.Name, "error", err)
			continue
		}
		token := string(secret.Data["token"])
		if token == "" {
			continue
		}
		p.mu.Lock()
		if p.pods == nil {
			p.pods = map[string]*pod{}
		}
		class := item.Metadata.Labels["bree.dev/size"]
		e := &pod{name: item.Metadata.Name, org: org, token: token, class: class,
			claim: item.Metadata.Labels["bree.dev/cache"], addr: "http://" + item.Status.PodIP + ":8080", lastUsed: time.Now()}
		p.pods[e.name] = e
		p.mu.Unlock()
		if err := p.deliver(ctx, e); err != nil {
			p.Log.Warn("executor not adopted: its registry credential wasn't delivered; leaving it to the reaper", "pod", e.name, "error", err)
			p.mu.Lock()
			delete(p.pods, e.name)
			p.mu.Unlock()
			continue
		}
		p.mu.Lock()
		e.ready = true
		p.mu.Unlock()
		n++
	}
	return n, nil
}

// reap deletes executors that have been idle longer than the TTL, and those
// this builder doesn't know, such as ones it couldn't adopt.
func (p *Pool) reap() {
	ttl := p.Cfg.IdleTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	for {
		time.Sleep(min(ttl/2, 30*time.Second))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		var list struct {
			Items []struct {
				Metadata struct{ Name string } `json:"metadata"`
			} `json:"items"`
		}
		err := p.Kube.Do(ctx, http.MethodGet, "/api/v1/namespaces/"+p.Cfg.Namespace+"/pods?labelSelector=app%3Dbree-executor", nil, &list)
		if err != nil {
			p.Log.Warn("listing executors", "error", err)
			cancel()
			continue
		}
		for _, item := range list.Items {
			name := item.Metadata.Name
			p.mu.Lock()
			e, known := p.pods[name]
			orgTTL := ttl
			if known {
				if d, ok := p.idle[e.org]; ok {
					orgTTL = d
				}
			}
			idle := known && e.ready && e.inUse == 0 && time.Since(e.lastUsed) > orgTTL
			if idle {
				delete(p.pods, name)
			}
			p.mu.Unlock()
			if idle || !known {
				p.Log.Info("executor deleted", "pod", name, "idle", idle)
				if err := p.delete(ctx, name); err != nil {
					p.Log.Warn("deleting executor", "pod", name, "error", err)
				}
				if known && e.claim != "" {
					p.touchClaim(ctx, e.claim)
				}
			}
		}
		p.collectClaims(ctx)
		cancel()
	}
}

func (p *Pool) client(e *pod) build.Executor { return &client{addr: e.addr, token: e.token} }

// client calls one executor's API.
type client struct{ addr, token string }

func (c *client) Run(ctx context.Context, req step.Request, log func(string)) (step.Result, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return step.Result{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.addr+"/v1/steps", bytes.NewReader(body))
	if err != nil {
		return step.Result{}, err
	}
	hr.Header.Set("Authorization", "Bearer "+c.token)
	hr.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		if ctx.Err() != nil {
			return step.Result{}, ctx.Err()
		}
		return step.Result{}, &build.ExecutorLost{Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		err := fmt.Errorf("executor: %s: %s", resp.Status, strings.TrimSpace(b.String()))
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return step.Result{}, &build.ExecutorLost{Err: err}
		}
		return step.Result{}, err
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var e executor.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return step.Result{}, fmt.Errorf("executor: %w", err)
		}
		switch {
		case e.Result != nil:
			return *e.Result, nil
		case e.Error != "":
			return step.Result{}, errors.New(e.Error)
		case e.Log != "":
			log(e.Log)
		}
	}
	if ctx.Err() != nil {
		return step.Result{}, ctx.Err()
	}
	if err := sc.Err(); err != nil {
		return step.Result{}, &build.ExecutorLost{Err: err}
	}
	return step.Result{}, &build.ExecutorLost{Err: errors.New("its stream ended without a result")}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
