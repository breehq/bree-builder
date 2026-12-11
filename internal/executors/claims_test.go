package executors

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/breehq/bree-builder/internal/build"
	"github.com/breehq/bree-builder/internal/kube"
	"github.com/breehq/bree-builder/internal/registryauth"
)

// fakeAPI is the slice of the Kubernetes API the pool uses.
type fakeAPI struct {
	mu      sync.Mutex
	objects map[string]map[string]any // "kind/name"
	// stuck claims leave pods using them unschedulable.
	stuck map[string]bool
	// full leaves every pod unschedulable, as when no node has room.
	full    bool
	created map[string]int
	deleted map[string]int
	// lingering claims are terminating: gone after this many more reads.
	lingering map[string]int
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{objects: map[string]map[string]any{}, stuck: map[string]bool{}, created: map[string]int{}, deleted: map[string]int{}, lingering: map[string]int{}}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	kind, name := parts[len(parts)-1], ""
	if len(parts) >= 2 && (parts[len(parts)-2] == "pods" || parts[len(parts)-2] == "secrets" || parts[len(parts)-2] == "persistentvolumeclaims" || parts[len(parts)-2] == "networkpolicies") {
		kind, name = parts[len(parts)-2], parts[len(parts)-1]
	}
	if kind == "networkpolicies" {
		w.Write([]byte("{}"))
		return
	}
	notFound := func() { w.WriteHeader(404); w.Write([]byte(`{"message":"not found"}`)) }
	switch {
	case r.Method == http.MethodPost:
		var obj map[string]any
		json.NewDecoder(r.Body).Decode(&obj)
		n := obj["metadata"].(map[string]any)["name"].(string)
		f.objects[kind+"/"+n] = obj
		f.created[kind]++
		w.Write([]byte("{}"))
	case r.Method == http.MethodGet && name == "":
		sel := strings.TrimPrefix(r.URL.Query().Get("labelSelector"), "app=")
		var items []any
		for k, o := range f.objects {
			if strings.HasPrefix(k, kind+"/") && labels(o)["app"] == sel {
				items = append(items, o)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items})
	case r.Method == http.MethodGet:
		if n, ok := f.lingering[name]; ok && kind == "persistentvolumeclaims" {
			if n == 0 {
				delete(f.objects, kind+"/"+name)
				delete(f.lingering, name)
			} else {
				f.lingering[name] = n - 1
			}
		}
		o, ok := f.objects[kind+"/"+name]
		if !ok {
			notFound()
			return
		}
		if kind == "pods" {
			o = f.podStatus(o)
		}
		json.NewEncoder(w).Encode(o)
	case r.Method == http.MethodPatch:
		o, ok := f.objects[kind+"/"+name]
		if !ok {
			notFound()
			return
		}
		io.Copy(io.Discard, r.Body)
		meta := o["metadata"].(map[string]any)
		meta["annotations"] = map[string]any{lastUsed: time.Now().UTC().Format(time.RFC3339)}
		w.Write([]byte("{}"))
	case r.Method == http.MethodDelete:
		if _, ok := f.objects[kind+"/"+name]; !ok {
			notFound()
			return
		}
		if kind == "persistentvolumeclaims" {
			delete(f.stuck, name)
			f.objects[kind+"/"+name]["metadata"].(map[string]any)["deletionTimestamp"] = time.Now().UTC().Format(time.RFC3339)
			f.lingering[name] = 3
		} else {
			delete(f.objects, kind+"/"+name)
		}
		f.deleted[kind]++
		w.Write([]byte("{}"))
	}
}

func labels(o map[string]any) map[string]any {
	l, _ := o["metadata"].(map[string]any)["labels"].(map[string]any)
	return l
}

func (f *fakeAPI) podStatus(o map[string]any) map[string]any {
	out := map[string]any{"metadata": o["metadata"], "spec": map[string]any{"nodeName": "n1"}}
	if f.full || f.stuck[labels(o)["bree.dev/cache"].(string)] {
		out["status"] = map[string]any{"phase": "Pending", "conditions": []any{map[string]any{
			"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "node(s) didn't match PersistentVolume's node affinity",
		}}}
		return out
	}
	out["status"] = map[string]any{"phase": "Running", "podIP": "127.0.0.1", "conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
	return out
}

func (f *fakeAPI) get(kind, name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[kind+"/"+name]
}

func testPool(t *testing.T, f *fakeAPI, maxPerOrg int) *Pool {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &Pool{
		Kube: kube.NewClientAt(srv.URL, "t", srv.Client()),
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Cfg: Config{Namespace: "ns", Image: "exec", Tier: Privileged, MaxPerOrg: maxPerOrg, IdleTTL: time.Hour,
			StorageClass: "local", CacheSize: "10Gi", Registry: &fakeIssuer{}},
		send: func(context.Context, *pod, registryauth.Credential) error { return nil },
	}
}

func podsUsing(f *fakeAPI) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for k, o := range f.objects {
		if !strings.HasPrefix(k, "pods/") {
			continue
		}
		vols := o["spec"].(map[string]any)["volumes"].([]any)
		for _, v := range vols {
			if c, ok := v.(map[string]any)["persistentVolumeClaim"].(map[string]any); ok {
				out[k] = c["claimName"].(string)
			}
		}
	}
	return out
}

const org = "01a21a2b-6651-7792-b1f7-22cc7a55d413"

func TestExecutorsKeepCachesOnClaims(t *testing.T) {
	f := newFakeAPI()
	p := testPool(t, f, 2)
	ctx := context.Background()
	_, rel1, err := p.Acquire(ctx, org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	_, rel2, err := p.Acquire(ctx, org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	defer rel1(nil)
	defer rel2(nil)

	using := podsUsing(f)
	if len(using) != 2 {
		t.Fatalf("pods: %v", using)
	}
	seen := map[string]bool{}
	for _, claim := range using {
		seen[claim] = true
		pvc := f.get("persistentvolumeclaims", claim)
		if pvc == nil {
			t.Fatalf("claim %s wasn't created", claim)
		}
		spec := pvc["spec"].(map[string]any)
		if spec["storageClassName"] != "local" || spec["resources"].(map[string]any)["requests"].(map[string]any)["storage"] != "10Gi" {
			t.Fatalf("claim spec: %v", spec)
		}
		if l := labels(pvc); l["bree.dev/org"] != org || len(claim) > 63 {
			t.Fatalf("claim %s labels %v", claim, l)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("executors share a claim: %v", using)
	}
	for k := range using {
		if _, ok := f.get("pods", strings.TrimPrefix(k, "pods/"))["spec"].(map[string]any)["affinity"]; ok {
			t.Fatal("a claim places the pod; it needs no affinity of its own")
		}
	}
}

func TestUnschedulableExecutorDropsItsCache(t *testing.T) {
	old := UnschedulableWait
	UnschedulableWait = 10 * time.Millisecond
	defer func() { UnschedulableWait = old }()

	f := newFakeAPI()
	p := testPool(t, f, 1)
	p.mu.Lock()
	claim := p.freeClaim(org, "default")
	p.mu.Unlock()
	f.stuck[claim] = true

	_, rel, err := p.Acquire(context.Background(), org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	defer rel(nil)
	if f.deleted["persistentvolumeclaims"] != 1 || f.created["persistentvolumeclaims"] != 2 || f.created["pods"] != 2 {
		t.Fatalf("created %v deleted %v", f.created, f.deleted)
	}
	// The new executor's claim is a new one, not the one being deleted.
	for _, c := range podsUsing(f) {
		meta := f.get("persistentvolumeclaims", c)["metadata"].(map[string]any)
		if _, terminating := meta["deletionTimestamp"]; terminating {
			t.Fatalf("executor uses terminating claim %s", c)
		}
	}
}

func TestUnschedulableTwiceFails(t *testing.T) {
	old := UnschedulableWait
	UnschedulableWait = 10 * time.Millisecond
	defer func() { UnschedulableWait = old }()

	f := newFakeAPI()
	p := testPool(t, f, 1)
	f.full = true
	if _, _, err := p.Acquire(context.Background(), org, build.Size{}); err == nil || !strings.Contains(err.Error(), "can't be scheduled") {
		t.Fatalf("want a scheduling error, got %v", err)
	}
}

func TestCollectClaims(t *testing.T) {
	f := newFakeAPI()
	p := testPool(t, f, 1)
	claim := func(name string, used time.Time) {
		f.objects["persistentvolumeclaims/"+name] = map[string]any{"metadata": map[string]any{
			"name": name, "labels": map[string]any{"app": "bree-executor-cache", "bree.dev/org": org},
			"annotations":       map[string]any{lastUsed: used.UTC().Format(time.RFC3339)},
			"creationTimestamp": used.UTC().Format(time.RFC3339),
		}}
	}
	month := time.Now().Add(-30 * 24 * time.Hour)
	claim("old", month)
	claim("recent", time.Now().Add(-time.Hour))
	claim("held", month)
	p.pods = map[string]*pod{"bree-exec-x": {name: "bree-exec-x", org: org, claim: "held"}}

	p.collectClaims(context.Background())
	if _, deleting := f.get("persistentvolumeclaims", "old")["metadata"].(map[string]any)["deletionTimestamp"]; !deleting || f.deleted["persistentvolumeclaims"] != 1 {
		t.Fatal("an unused old claim, and only it, is collected")
	}
	if f.get("persistentvolumeclaims", "recent") == nil || f.get("persistentvolumeclaims", "held") == nil {
		t.Fatal("recent and held claims stay")
	}
}

func TestQuotaCountsEverySize(t *testing.T) {
	f := newFakeAPI()
	p := testPool(t, f, 5)
	p.Cfg.Limit = func(string) (int, error) { return 1, nil }
	ctx := context.Background()
	_, rel, err := p.Acquire(ctx, org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	rel(nil)
	// The idle default-sized executor gives way to a larger one.
	_, rel, err = p.Acquire(ctx, org, build.Size{CPUMillicores: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if f.deleted["pods"] != 1 || len(podsUsing(f)) != 1 {
		t.Fatalf("pods %v deleted %v", podsUsing(f), f.deleted)
	}
	// A busy executor at the quota makes the next wait.
	wait, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, _, err := p.Acquire(wait, org, build.Size{}); err == nil {
		t.Fatal("over quota, Acquire waits")
	}
	rel(nil)
	if _, _, err := (&Pool{Kube: p.Kube, Log: p.Log, Cfg: Config{Namespace: "ns", Tier: Privileged,
		Limit: func(string) (int, error) { return 0, errors.New("quotas unreadable") }}}).Acquire(ctx, org, build.Size{}); err == nil {
		t.Fatal("unreadable quotas fail closed")
	}
}
