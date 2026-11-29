package build

import (
	"strings"
	"testing"
)

func TestExplanations(t *testing.T) {
	dir := t.TempDir()
	parts := func(run string, inputs ...string) map[string]any {
		return map[string]any{"rules": Rules, "run": run, "inputs": inputs, "layers": []string{"a"}}
	}
	e := &Explanations{Dir: dir}
	if got := e.Why("o", "env", "seed", parts("x")); !strings.Contains(got, "hasn't run") {
		t.Fatalf("first run: %q", got)
	}
	e.Record("o", "env", "seed", parts("x", "100644 h1 db/seeds.rb", "100644 h2 db/migrate/1.rb"))
	if got := e.Why("o", "env", "seed", parts("x", "100644 h0 db/seeds.rb", "100644 h2 db/migrate/1.rb")); got != "inputs: db/seeds.rb changed" {
		t.Fatalf("same instance: %q", got)
	}

	// A fresh instance reads what was recorded.
	e = &Explanations{Dir: dir}
	if got := e.Why("o", "env", "seed", parts("x", "100644 h1 db/seeds.rb", "100644 h2 db/migrate/1.rb")); got != "" {
		t.Fatalf("unchanged: %q", got)
	}
	got := e.Why("o", "env", "seed", parts("y", "100644 h9 db/seeds.rb", "100644 h3 db/migrate/2.rb"))
	for _, want := range []string{"db/seeds.rb changed", "db/migrate/2.rb added", "db/migrate/1.rb removed", "its command changed"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if got := e.Why("other", "env", "seed", parts("x")); !strings.Contains(got, "hasn't run") {
		t.Fatalf("organizations are separate: %q", got)
	}
	var nilE *Explanations
	if nilE.Why("o", "env", "seed", parts("x")) != "" {
		t.Fatal("nil explains nothing")
	}
	nilE.Record("o", "env", "seed", parts("x"))
}

func TestInputsChangedTruncates(t *testing.T) {
	var now []any
	for _, p := range []string{"a", "b", "c", "d", "e"} {
		now = append(now, "100644 h "+p)
	}
	if got := inputsChanged(nil, now); got != "inputs: a, b, c added and 2 more" {
		t.Fatalf("%q", got)
	}
}
