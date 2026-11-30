package digest

import (
	"strings"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/source"
)

var def = []byte("version: 1\nbase: debian@sha256:" + strings.Repeat("b", 64) + "\n" +
	"steps:\n  deps:\n    run: make deps\n    inputs: [Gemfile, \"config/*.yml\"]\n" +
	"warm:\n  run: ./seed\n  inputs: [db]\n")

func entries(files map[string]string) []source.Entry {
	var out []source.Entry
	for p, h := range files {
		out = append(out, source.Entry{Path: p, Mode: 0o644, Hash: h})
	}
	return out
}

func digestOf(t *testing.T, files map[string]string) string {
	t.Helper()
	d, err := Of(def, entries(files), "agent@sha256:1")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTheDigestFollowsInputsOnly(t *testing.T) {
	base := map[string]string{"Gemfile": "g1", "config/app.yml": "c1", "db/seed.sql": "s1", "app/main.rb": "m1"}
	d := digestOf(t, base)

	code := map[string]string{"Gemfile": "g1", "config/app.yml": "c1", "db/seed.sql": "s1", "app/main.rb": "m2", "README": "r"}
	if digestOf(t, code) != d {
		t.Fatal("a change outside the inputs changed the digest")
	}
	for name, changed := range map[string]map[string]string{
		"a step input":       {"Gemfile": "g2", "config/app.yml": "c1", "db/seed.sql": "s1"},
		"a glob input":       {"Gemfile": "g1", "config/app.yml": "c2", "db/seed.sql": "s1"},
		"a warm input below": {"Gemfile": "g1", "config/app.yml": "c1", "db/seed.sql": "s2"},
		"a new input file":   {"Gemfile": "g1", "config/app.yml": "c1", "db/seed.sql": "s1", "config/new.yml": "n"},
	} {
		if digestOf(t, changed) == d {
			t.Errorf("%s didn't change the digest", name)
		}
	}
}

func TestTheDigestFollowsTheDefinitionAndAgentLayer(t *testing.T) {
	files := entries(map[string]string{"Gemfile": "g1"})
	a, _ := Of(def, files, "agent@sha256:1")
	b, _ := Of(def, files, "agent@sha256:2")
	c, _ := Of(append(def, []byte("# comment\n")...), files, "agent@sha256:1")
	if a == b || a == c {
		t.Fatal("the agent layer and the definition's text are part of the digest")
	}
}

func TestEnvironmentsDigestsEachDefinition(t *testing.T) {
	es := []source.Entry{
		{Path: ".bree/environments/demo.yml", Mode: 0o644, Hash: "d"},
		{Path: ".bree/environments/sub/x.yml", Mode: 0o644, Hash: "d"},
		{Path: ".bree/environments/notes.md", Mode: 0o644, Hash: "d"},
		{Path: "Gemfile", Mode: 0o644, Hash: "g"},
	}
	got, err := Environments(es, "agent", func(string) ([]byte, error) { return def, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["demo"].Digest == "" || got["demo"].Contents == "" {
		t.Fatalf("got %v", got)
	}
}

func TestContentsFollowUnkeyedWarmInputs(t *testing.T) {
	text := []byte("version: 1\nbase: debian@sha256:" + strings.Repeat("b", 64) + "\n" +
		"steps:\n  deps:\n    run: make deps\n    inputs: [Gemfile]\n" +
		"warm:\n  run: bin/server\n  inputs: [{path: app, key: false}, bin/server]\n")
	at := func(files map[string]string) (string, string) {
		t.Helper()
		es := entries(files)
		d, err := Of(text, es, "agent")
		if err != nil {
			t.Fatal(err)
		}
		c, err := Contents(text, es, d)
		if err != nil {
			t.Fatal(err)
		}
		return d, c
	}
	d, c := at(map[string]string{"Gemfile": "g1", "app/a.rb": "a1", "bin/server": "s1", "README": "r1"})

	d2, c2 := at(map[string]string{"Gemfile": "g1", "app/a.rb": "a2", "bin/server": "s1", "README": "r1"})
	if d2 != d || c2 == c {
		t.Fatal("an unkeyed warm input changes the contents, not the digest")
	}
	d3, c3 := at(map[string]string{"Gemfile": "g1", "app/a.rb": "a1", "bin/server": "s1", "README": "r2"})
	if d3 != d || c3 != c {
		t.Fatal("a file outside every input changes neither")
	}
	d4, c4 := at(map[string]string{"Gemfile": "g1", "app/a.rb": "a1", "bin/server": "s2", "README": "r1"})
	if d4 == d || c4 == c {
		t.Fatal("a keyed warm input changes both")
	}
}
