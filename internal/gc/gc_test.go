package gc

import (
	"context"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/results"
)

type fakeStore struct {
	tags    []string
	caches  map[string]*results.ToolCache
	deleted []string
	blobs   map[string][]results.Blob
}

func (f *fakeStore) Tags(context.Context, string) ([]string, error) {
	var out []string
	for _, t := range f.tags {
		if !slices.Contains(f.deleted, t) {
			out = append(out, t)
		}
	}
	return out, nil
}
func (f *fakeStore) Blobs(_ context.Context, _, tag string) ([]results.Blob, error) {
	return f.blobs[tag], nil
}
func (f *fakeStore) Delete(_ context.Context, _, tag string) error {
	f.deleted = append(f.deleted, tag)
	return nil
}
func (f *fakeStore) Get(context.Context, string, string) (*results.Result, error) {
	return &results.Result{}, nil
}
func (f *fakeStore) Put(context.Context, string, results.Result) error { return nil }
func (f *fakeStore) GetToolCacheRaw(_ context.Context, _, name string) (*results.ToolCache, error) {
	return f.caches[name], nil
}

func TestCollect(t *testing.T) {
	old, fresh, unseen := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	store := &fakeStore{
		tags: []string{old, fresh, unseen, "tool-cache-evicted", "tool-cache-expired", "tool-cache-live", "latest"},
		caches: map[string]*results.ToolCache{
			"evicted": {Name: "evicted", Evicted: true, Created: time.Now()},
			"expired": {Name: "expired", Created: time.Now().Add(-72 * time.Hour)},
			"live":    {Name: "live", Created: time.Now()},
		},
	}
	usage := &Usage{Dir: t.TempDir()}
	tracking := &Tracking{Results: store, Usage: usage}
	if _, err := tracking.Get(context.Background(), "acme", fresh); err != nil {
		t.Fatal(err)
	}
	usage.Touch("acme", old)
	usage.used["acme"][old] = time.Now().Add(-40 * 24 * time.Hour).Unix()

	c := &Collector{Store: store, Usage: usage, Retention: 30 * 24 * time.Hour, ToolCacheTTL: 48 * time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	st, err := c.Collect(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if st.Results != 1 || st.ToolCaches != 2 {
		t.Fatalf("stats %+v, deleted %v", st, store.deleted)
	}
	got := strings.Join(store.deleted, " ")
	if !strings.Contains(got, old) || !strings.Contains(got, "tool-cache-evicted") || !strings.Contains(got, "tool-cache-expired") {
		t.Errorf("deleted %v", store.deleted)
	}
	if strings.Contains(got, fresh) || strings.Contains(got, unseen) || strings.Contains(got, "tool-cache-live") || strings.Contains(got, "latest") {
		t.Errorf("deleted something in use: %v", store.deleted)
	}
	if _, known := usage.LastUsed("acme", unseen); !known {
		t.Error("an unseen result's clock wasn't started")
	}

	reread := &Usage{Dir: usage.Dir}
	if _, known := reread.LastUsed("acme", fresh); !known {
		t.Error("usage didn't survive a restart")
	}
}

func TestCollectAgainstARegistry(t *testing.T) {
	reg := os.Getenv("BREE_TEST_REGISTRY")
	if reg == "" {
		t.Skip("set BREE_TEST_REGISTRY to a registry to test against")
	}
	ctx := context.Background()
	s := &results.Store{Prefix: reg + "/bree-test", Insecure: true}
	org := "gc-" + time.Now().Format("150405")
	key := strings.Repeat("d", 64)
	if err := s.Put(ctx, org, results.Result{Key: key, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	usage := &Usage{Dir: t.TempDir()}
	usage.Touch(org, key)
	usage.used[org][key] = time.Now().Add(-60 * 24 * time.Hour).Unix()
	c := &Collector{Store: s, Usage: usage, Retention: 30 * 24 * time.Hour, ToolCacheTTL: 48 * time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	st, err := c.Collect(ctx, org)
	if err != nil || st.Results != 1 {
		t.Fatalf("stats %+v err %v", st, err)
	}
	if r, err := s.Get(ctx, org, key); err != nil || r != nil {
		t.Fatalf("a collected result is still there: %+v %v", r, err)
	}
}

func TestStorageIsMeasuredAfterCollecting(t *testing.T) {
	old, kept := strings.Repeat("a", 64), strings.Repeat("b", 64)
	store := &fakeStore{
		tags:   []string{old, kept, "tool-cache-live"},
		caches: map[string]*results.ToolCache{"live": {Name: "live", Created: time.Now()}},
		blobs: map[string][]results.Blob{
			old:               {{Digest: "c1", Size: 1}, {Digest: "gone", Size: 1000}},
			kept:              {{Digest: "c2", Size: 1}, {Digest: "shared", Size: 100}},
			"tool-cache-live": {{Digest: "c3", Size: 1}, {Digest: "shared", Size: 100}, {Digest: "tc", Size: 10}},
		},
	}
	usage := &Usage{Dir: t.TempDir()}
	usage.Touch("acme", old)
	usage.used["acme"][old] = time.Now().Add(-40 * 24 * time.Hour).Unix()
	usage.Touch("acme", kept)
	dir := t.TempDir()
	c := &Collector{Store: store, Usage: usage, Retention: 30 * 24 * time.Hour, ToolCacheTTL: 48 * time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Storage: &Storage{Dir: dir}}
	st, err := c.Collect(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	// Distinct blobs of what's left: c2, shared, c3, tc.
	if st.Bytes != 112 {
		t.Fatalf("bytes %d", st.Bytes)
	}
	m, ok := (&Storage{Dir: dir}).Get("acme")
	if !ok || m.Bytes != 112 {
		t.Fatalf("persisted %+v %v", m, ok)
	}
}
