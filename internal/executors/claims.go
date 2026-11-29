package executors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"github.com/benjaminwood/bree-builder/internal/kube"
)

// UnschedulableWait is how long an executor may stay unschedulable before
// its cache is dropped and it's created again without it.
var UnschedulableWait = 45 * time.Second

const lastUsed = "bree.dev/last-used"

// unplaceable: no node can take an executor with its claim, such as when
// the node holding a local volume is gone or full.
type unplaceable struct{ reason string }

func (u *unplaceable) Error() string { return "executor can't be scheduled: " + u.reason }

// freeClaim names a claim of org's size class no executor holds. An
// organization's executors of one class are numbered up to MaxPerOrg, so each
// keeps a cache of its own across executors. Callers hold p.mu.
func (p *Pool) freeClaim(org, class string) string {
	held := map[string]bool{}
	for _, e := range p.pods {
		held[e.claim] = true
	}
	sum := sha256.Sum256([]byte(org + "/" + class))
	for i := 0; ; i++ {
		name := fmt.Sprintf("bree-cache-%s-%d", hex.EncodeToString(sum[:8]), i)
		if !held[name] {
			return name
		}
	}
}

func (p *Pool) claimsPath() string {
	return "/api/v1/namespaces/" + p.Cfg.Namespace + "/persistentvolumeclaims"
}

// ensureClaim creates e's claim if it's missing, and marks it used.
func (p *Pool) ensureClaim(ctx context.Context, e *pod) error {
	var got struct {
		Metadata struct {
			DeletionTimestamp *time.Time `json:"deletionTimestamp"`
		} `json:"metadata"`
	}
	err := p.Kube.Do(ctx, http.MethodGet, p.claimsPath()+"/"+e.claim, nil, &got)
	switch {
	case err == nil && got.Metadata.DeletionTimestamp == nil:
		p.touchClaim(ctx, e.claim)
		return nil
	case err == nil:
		// Being deleted: a pod using it would find it gone.
		if err := p.waitGone(ctx, e.claim); err != nil {
			return err
		}
	case !kube.IsNotFound(err):
		return fmt.Errorf("reading executor cache claim: %w", err)
	}
	size := p.Cfg.CacheSize
	if size == "" {
		size = "50Gi"
	}
	spec := map[string]any{
		"accessModes": []string{"ReadWriteOnce"},
		"resources":   map[string]any{"requests": map[string]string{"storage": size}},
	}
	if p.Cfg.StorageClass != "" {
		spec["storageClassName"] = p.Cfg.StorageClass
	}
	claim := map[string]any{
		"apiVersion": "v1", "kind": "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":        e.claim,
			"labels":      map[string]string{"app": "bree-executor-cache", "bree.dev/org": e.org, "bree.dev/size": e.class},
			"annotations": map[string]string{lastUsed: time.Now().UTC().Format(time.RFC3339)},
		},
		"spec": spec,
	}
	if err := p.Kube.Do(ctx, http.MethodPost, p.claimsPath(), claim, nil); err != nil {
		return fmt.Errorf("creating executor cache claim: %w", err)
	}
	p.Log.Info("executor cache claim created", "org_id", e.org, "claim", e.claim, "size", size)
	return nil
}

func (p *Pool) touchClaim(ctx context.Context, name string) {
	patch := map[string]any{"metadata": map[string]any{"annotations": map[string]string{lastUsed: time.Now().UTC().Format(time.RFC3339)}}}
	if err := p.Kube.Do(ctx, http.MethodPatch, p.claimsPath()+"/"+name, patch, nil); err != nil && !kube.IsNotFound(err) {
		p.Log.Warn("marking executor cache claim used", "claim", name, "error", err)
	}
}

func (p *Pool) deleteClaim(ctx context.Context, name string) error {
	err := p.Kube.Do(ctx, http.MethodDelete, p.claimsPath()+"/"+name, nil, nil)
	if err != nil && !kube.IsNotFound(err) {
		return fmt.Errorf("deleting executor cache claim %s: %w", name, err)
	}
	return nil
}

// claimDeleteWait bounds waiting for a claim's deletion, which waits in turn
// for the pods using it to be gone.
var claimDeleteWait = 2 * time.Minute

func (p *Pool) waitGone(ctx context.Context, name string) error {
	deadline := time.Now().Add(claimDeleteWait)
	for {
		err := p.Kube.Do(ctx, http.MethodGet, p.claimsPath()+"/"+name, nil, nil)
		if kube.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading executor cache claim: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("executor cache claim %s is still being deleted after %s", name, claimDeleteWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// collectClaims deletes claims no executor has used for CacheMaxAge.
func (p *Pool) collectClaims(ctx context.Context) {
	maxAge := p.Cfg.CacheMaxAge
	if maxAge <= 0 {
		maxAge = 14 * 24 * time.Hour
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Annotations       map[string]string `json:"annotations"`
				Labels            map[string]string `json:"labels"`
				CreationTimestamp time.Time         `json:"creationTimestamp"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := p.Kube.Do(ctx, http.MethodGet, p.claimsPath()+"?labelSelector=app%3Dbree-executor-cache", nil, &list); err != nil {
		p.Log.Warn("listing executor cache claims", "error", err)
		return
	}
	p.mu.Lock()
	held := map[string]bool{}
	for _, e := range p.pods {
		held[e.claim] = true
	}
	p.mu.Unlock()
	for _, c := range list.Items {
		if held[c.Metadata.Name] {
			continue
		}
		used := c.Metadata.CreationTimestamp
		if t, err := time.Parse(time.RFC3339, c.Metadata.Annotations[lastUsed]); err == nil {
			used = t
		}
		if time.Since(used) <= maxAge {
			continue
		}
		if err := p.deleteClaim(ctx, c.Metadata.Name); err != nil {
			p.Log.Warn("collecting executor cache claim", "claim", c.Metadata.Name, "error", err)
			continue
		}
		p.Log.Info("executor cache claim collected", "org_id", c.Metadata.Labels["bree.dev/org"], "claim", c.Metadata.Name, "unused_for", time.Since(used).Round(time.Minute).String())
	}
}
