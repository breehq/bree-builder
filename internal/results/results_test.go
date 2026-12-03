package results

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/breehq/bree-builder/internal/layer"
	"github.com/breehq/bree-builder/internal/step"
)

func store(t *testing.T) *Store {
	reg := os.Getenv("BREE_TEST_REGISTRY")
	if reg == "" {
		t.Skip("set BREE_TEST_REGISTRY to a registry to test against")
	}
	return &Store{Prefix: reg + "/bree-test", Insecure: true}
}

func TestLayersAndResultsRoundTrip(t *testing.T) {
	s := store(t)
	ctx := context.Background()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "f"), []byte(time.Now().String()), 0o644)
	path := filepath.Join(t.TempDir(), "l.tar.gz")
	f, _ := os.Create(path)
	c, err := layer.Capture(dir, layer.CaptureOptions{}, f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	l := step.Layer{DiffID: c.DiffID, Digest: c.Digest, Size: c.Size}
	if err := s.Push(ctx, "acme", l, path); err != nil {
		t.Fatal(err)
	}
	if err := s.Push(ctx, "acme", l, path); err != nil {
		t.Fatalf("pushing again: %v", err)
	}
	rc, err := s.Open(ctx, "acme", l.Digest)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	want, _ := os.ReadFile(path)
	if !bytes.Equal(got, want) {
		t.Fatal("blob changed in the registry")
	}

	key := c.DiffID[len("sha256:"):]
	if r, err := s.Get(ctx, "acme", key); err != nil || r != nil {
		t.Fatalf("before put: %+v %v", r, err)
	}
	r := Result{Key: key, Layer: &l, Data: map[string]*step.Layer{"db": &l}, Duration: time.Second, At: time.Now().UTC()}
	if err := s.Put(ctx, "acme", r); err != nil {
		t.Fatal(err)
	}
	back, err := s.Get(ctx, "acme", key)
	if err != nil || back == nil || back.Layer.Digest != l.Digest || back.Data["db"].DiffID != l.DiffID {
		t.Fatalf("after put: %+v %v", back, err)
	}
	if other, err := s.Get(ctx, "other", key); err != nil || other != nil {
		t.Fatalf("another organization saw the result: %+v %v", other, err)
	}
}

func TestToolCacheEviction(t *testing.T) {
	s := store(t)
	ctx := context.Background()
	org := "acme-" + time.Now().Format("150405")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "f"), []byte(time.Now().String()), 0o644)
	path := filepath.Join(t.TempDir(), "l.tar.gz")
	f, _ := os.Create(path)
	c, _ := layer.Capture(dir, layer.CaptureOptions{}, f)
	f.Close()
	l := step.Layer{DiffID: c.DiffID, Digest: c.Digest, Size: c.Size}
	if err := s.Push(ctx, org, l, path); err != nil {
		t.Fatal(err)
	}
	if err := s.PutToolCache(ctx, org, ToolCache{Name: "npm", Layers: []step.Layer{l}, Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ToolCaches(ctx, org)
	if err != nil || len(list) != 1 || list[0].Name != "npm" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := s.EvictToolCache(ctx, org, "npm"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetToolCache(ctx, org, "npm"); err != nil || got != nil {
		t.Fatalf("an evicted cache was returned: %+v %v", got, err)
	}
	if list, _ := s.ToolCaches(ctx, org); len(list) != 0 {
		t.Fatalf("an evicted cache was listed: %+v", list)
	}
	if err := s.PutToolCache(ctx, org, ToolCache{Name: "npm", Layers: []step.Layer{l}, Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetToolCache(ctx, org, "npm"); got == nil {
		t.Fatal("a cache written after eviction is missing")
	}
}
