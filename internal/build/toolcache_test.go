package build

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/step"
)

type memCaches struct {
	mu sync.Mutex
	m  map[string]results.ToolCache
}

func (c *memCaches) GetToolCache(_ context.Context, org, name string) (*results.ToolCache, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tc, ok := c.m[org+name]; ok {
		return &tc, nil
	}
	return nil, nil
}

func (c *memCaches) PutToolCache(_ context.Context, org string, tc results.ToolCache) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[org+tc.Name] = tc
	return nil
}

const cached = `
version: 1
base: debian@sha256:0000000000000000000000000000000000000000000000000000000000000000
steps:
  deps:
    run: npm ci
    inputs: [package-lock.json]
    tool-cache: npm
  build:
    run: npm run build
    needs: [deps]
`

func TestToolCaches(t *testing.T) {
	d := def(t, cached)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	res := &memResults{m: map[string]results.Result{}}
	caches := &memCaches{m: map[string]results.ToolCache{}}
	runOnce := func(lock string, trusted bool) *Outcome {
		t.Helper()
		exec.outputs["npm ci"] = "deps for " + lock
		b := &Build{Org: "acme", Def: d, Entries: entries(map[string]string{"package-lock.json": lock}), Images: fakeImages{}, Inputs: fakeInputs{},
			Results: res, Executors: exec, ToolCaches: caches, Trusted: trusted}
		out, err := b.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	runOnce("v1", false)
	if len(caches.m) != 0 {
		t.Fatal("an untrusted build wrote a tool cache")
	}
	runOnce("v2", true)
	first := caches.m["acmenpm"]
	if len(first.Layers) != 1 {
		t.Fatalf("cache after a trusted build: %+v", first)
	}

	out := runOnce("v3", true)
	req := exec.reqs["npm ci"]
	if top := req.Layers[len(req.Layers)-1]; top != first.Layers[0] {
		t.Errorf("the rerun didn't start from the cache: top layer %+v", top)
	}
	deps := out.Steps["deps"]
	if len(deps.Base) != 1 || deps.Base[0] != first.Layers[0] {
		t.Errorf("the result's base: %+v", deps.Base)
	}
	if got := len(exec.reqs["npm run build"].Layers); got != 3 {
		t.Errorf("build should stack the base image, deps' cache base and its diff: %d layers", got)
	}
	if n := len(caches.m["acmenpm"].Layers); n != 2 {
		t.Errorf("an increment wasn't added: %d layers", n)
	}

	runOnce("v4", true)
	runOnce("v5", true)
	if n := len(caches.m["acmenpm"].Layers); n != 4 {
		t.Fatalf("after three increments: %d layers", n)
	}
	runOnce("v6", true)
	if tc := caches.m["acmenpm"]; len(tc.Layers) != 2 || tc.Layers[0] != first.Layers[0] {
		t.Errorf("increments didn't reset to the initial layer: %+v", tc.Layers)
	}

	tc := caches.m["acmenpm"]
	tc.Created = time.Now().Add(-72 * time.Hour)
	caches.m["acmenpm"] = tc
	runOnce("v7", true)
	if req := exec.reqs["npm ci"]; len(req.Layers) != 2 {
		t.Errorf("an expired cache was used: %d layers", len(req.Layers))
	}
	if tc := caches.m["acmenpm"]; len(tc.Layers) != 1 || time.Since(tc.Created) > time.Minute {
		t.Errorf("an expired cache wasn't started afresh: %+v", tc)
	}
}
