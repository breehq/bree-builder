package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/gc"
	"github.com/benjaminwood/bree-builder/internal/quota"
)

func TestRegistryQuota(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "quotas.yaml")
	os.WriteFile(path, []byte("default: {registry: 1Mi}\norgs:\n  roomy: {registry: 1Gi}\n"), 0o600)
	measured := 0
	e := &Engine{Quotas: &quota.Quotas{Path: path}, Storage: &gc.Storage{Dir: dir},
		Measure: func(context.Context, string) (int64, error) { measured++; return 2 << 20, nil }}
	ctx := context.Background()

	err := e.checkRegistry(ctx, "small")
	if err == nil || !strings.Contains(err.Error(), "2.0 MiB of 1.0 MiB") {
		t.Fatalf("over quota: %v", err)
	}
	if err := e.checkRegistry(ctx, "roomy"); err != nil {
		t.Fatal(err)
	}
	// Measured once per organization, then read from what the collector keeps.
	e.checkRegistry(ctx, "small")
	if measured != 2 {
		t.Fatalf("measured %d times", measured)
	}
	if err := (&Engine{Quotas: &quota.Quotas{}}).checkRegistry(ctx, "any"); err != nil {
		t.Fatal("no quotas, no limit")
	}
}
