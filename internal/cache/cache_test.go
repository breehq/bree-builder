package cache

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/layer"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// blob captures a directory holding one file as a layer.
func blob(t *testing.T, name, content string) ([]byte, layer.Captured) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
	var buf bytes.Buffer
	c, err := layer.Capture(dir, layer.CaptureOptions{Whiteouts: layer.XattrWhiteouts}, &buf)
	must(t, err)
	return buf.Bytes(), c
}

func opener(b []byte, calls *int32) Opener {
	return func(context.Context) (io.ReadCloser, error) {
		atomic.AddInt32(calls, 1)
		return io.NopCloser(bytes.NewReader(b)), nil
	}
}

func TestGetExtractsOnceAndReuses(t *testing.T) {
	root := t.TempDir()
	c, err := Open(root, layer.XattrWhiteouts, 0)
	must(t, err)
	b, cap := blob(t, "f", "one")
	var calls int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dir, release, err := c.Get(context.Background(), "acme", cap.DiffID, opener(b, &calls))
			if err != nil {
				t.Error(err)
				return
			}
			defer release()
			if got, _ := os.ReadFile(filepath.Join(dir, "f")); string(got) != "one" {
				t.Errorf("content %q", got)
			}
		}()
	}
	wg.Wait()
	if calls != 1 {
		t.Errorf("fetched %d times", calls)
	}

	reopened, err := Open(root, layer.XattrWhiteouts, 0)
	must(t, err)
	if !reopened.Has("acme", cap.DiffID) {
		t.Error("a reopened cache forgot its layers")
	}
	if reopened.Has("other", cap.DiffID) {
		t.Error("layers leaked across organizations")
	}
}

func TestGetRejectsContentThatDoesntMatch(t *testing.T) {
	c, err := Open(t.TempDir(), layer.XattrWhiteouts, 0)
	must(t, err)
	b, _ := blob(t, "f", "real")
	_, other := blob(t, "f", "claimed")
	var calls int32
	if _, _, err := c.Get(context.Background(), "acme", other.DiffID, opener(b, &calls)); err == nil {
		t.Fatal("a layer whose content doesn't hash to its diff ID was accepted")
	}
	if c.Has("acme", other.DiffID) {
		t.Fatal("the bad layer was cached")
	}
}

func TestCollectEvictsLeastRecentlyUsedUnleased(t *testing.T) {
	c, err := Open(t.TempDir(), layer.XattrWhiteouts, 0)
	must(t, err)
	var calls int32
	var ids []string
	var releases []func()
	for _, content := range []string{"a", "b", "c"} {
		b, cap := blob(t, "f", content)
		_, release, err := c.Get(context.Background(), "acme", cap.DiffID, opener(b, &calls))
		must(t, err)
		ids = append(ids, cap.DiffID)
		releases = append(releases, release)
	}
	c.Budget = 1
	c.Collect()
	for _, id := range ids {
		if !c.Has("acme", id) {
			t.Fatal("a leased layer was evicted")
		}
	}
	releases[0]()
	releases[2]()
	c.Collect()
	if c.Has("acme", ids[0]) || c.Has("acme", ids[2]) {
		t.Error("unleased layers kept over budget")
	}
	if !c.Has("acme", ids[1]) {
		t.Error("the leased layer was evicted")
	}
}

func TestAdopt(t *testing.T) {
	root := t.TempDir()
	c, err := Open(root, layer.XattrWhiteouts, 0)
	must(t, err)
	upper := filepath.Join(t.TempDir(), "upper")
	must(t, os.Mkdir(upper, 0o755))
	must(t, os.WriteFile(filepath.Join(upper, "out"), []byte("built"), 0o644))
	cap, err := layer.Capture(upper, layer.CaptureOptions{}, io.Discard)
	must(t, err)
	var st unix.Stat_t
	must(t, unix.Stat(upper, &st))
	must(t, c.Adopt("acme", cap.DiffID, upper, 5))
	var calls int32
	dir, release, err := c.Get(context.Background(), "acme", cap.DiffID, opener(nil, &calls))
	must(t, err)
	defer release()
	if calls != 0 {
		t.Error("an adopted layer was fetched")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "out")); string(got) != "built" {
		t.Errorf("content %q", got)
	}
}

func TestCollectEvictsOldUnleasedLayers(t *testing.T) {
	c, err := Open(t.TempDir(), layer.XattrWhiteouts, 0)
	must(t, err)
	var calls int32
	b1, cap1 := blob(t, "f", "old")
	b2, cap2 := blob(t, "f", "leased")
	_, release1, err := c.Get(context.Background(), "acme", cap1.DiffID, opener(b1, &calls))
	must(t, err)
	_, release2, err := c.Get(context.Background(), "acme", cap2.DiffID, opener(b2, &calls))
	must(t, err)
	defer release2()
	release1()
	c.mu.Lock()
	for _, e := range c.entries {
		e.used = e.used.Add(-30 * 24 * time.Hour)
	}
	c.mu.Unlock()
	c.MaxAge = 14 * 24 * time.Hour
	c.Collect()
	if c.Has("acme", cap1.DiffID) {
		t.Error("an old unleased layer was kept")
	}
	if !c.Has("acme", cap2.DiffID) {
		t.Error("a leased layer was evicted")
	}
}
