package quota

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuotas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quotas.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		// A distinct mtime, as a ConfigMap update gives.
		later := time.Now().Add(time.Duration(len(s)) * time.Second)
		os.Chtimes(path, later, later)
	}
	write("default: {executors: 2, registry: 100Gi}\norgs:\n  big: {executors: 8}\n")
	q := &Quotas{Path: path}
	l, err := q.For("big")
	if err != nil || l.Executors != 8 || l.Registry != "100Gi" {
		t.Fatalf("big: %+v %v", l, err)
	}
	if b, _ := l.RegistryBytes(); b != 100<<30 {
		t.Fatalf("bytes %d", b)
	}
	if l, _ := q.For("other"); l.Executors != 2 {
		t.Fatalf("other: %+v", l)
	}

	write("default: {executors: 2, registry: lots}\n")
	if _, err := q.For("other"); err == nil || !strings.Contains(err.Error(), "isn't a size") {
		t.Fatalf("a bad file fails closed: %v", err)
	}
	write("default: {executor: 2}\n")
	if _, err := q.For("other"); err == nil {
		t.Fatal("unknown fields are refused")
	}
	if l, err := (&Quotas{}).For("x"); err != nil || l != (Limits{}) {
		t.Fatal("no file, no limits")
	}
	if _, err := (&Quotas{Path: filepath.Join(t.TempDir(), "missing")}).For("x"); err == nil {
		t.Fatal("a configured file that's missing fails closed")
	}
}
