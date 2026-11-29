package build

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/egress"
	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/step"
)

const seeded = `
version: 1
base: debian@sha256:0000000000000000000000000000000000000000000000000000000000000000
steps:
  deps:
    run: npm ci
  seed:
    needs: [deps]
    run: bin/seed
    secrets: [seed-key]
  offline:
    needs: [deps]
    run: make
    network: false
`

func TestSecretsAreMountedOnlyWhereDeclaredAndKeyedByVersion(t *testing.T) {
	d := def(t, seeded)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	res := &memResults{m: map[string]results.Result{}}
	cred := egress.Credential{Name: "npm", Hosts: egress.Policy{"registry.npmjs.org"}, Header: "Authorization", Value: "Bearer t"}
	var audits []Event
	build := func(version int, mounts []VersionedSecret) (*Outcome, error) {
		b := &Build{
			Org: "acme", ID: "b1", Def: d, Images: fakeImages{}, Inputs: fakeInputs{}, Results: res, Executors: exec,
			Secrets: Secrets{Versions: map[string]int{"seed-key": version}, Mounts: mounts, Credentials: []egress.Credential{cred}},
			Events: func(e Event) {
				if e.Kind == "audit" {
					audits = append(audits, e)
				}
			},
		}
		return b.Run(context.Background())
	}

	first, err := build(1, []VersionedSecret{{Name: "seed-key", Version: 1, Value: []byte("v1-value")}})
	if err != nil {
		t.Fatal(err)
	}
	seed := exec.reqs["bin/seed"]
	if len(seed.Secrets) != 1 || string(seed.Secrets[0].Value) != "v1-value" {
		t.Errorf("seed's secrets: %+v", seed.Secrets)
	}
	if len(exec.reqs["npm ci"].Secrets) != 0 {
		t.Errorf("a step that doesn't declare a secret got one")
	}
	if len(exec.reqs["npm ci"].Credentials) != 1 || len(exec.reqs["make"].Credentials) != 0 {
		t.Errorf("credentials go to every step with a network: %+v / %+v", exec.reqs["npm ci"].Credentials, exec.reqs["make"].Credentials)
	}
	if len(audits) != 1 || audits[0].Action != "build.secrets_mounted" || audits[0].Data["secrets"].([]string)[0] != "seed-key@1" {
		t.Errorf("audits: %+v", audits)
	}

	// An untrusted build reuses the result: its key needs only the version.
	exec.reset()
	again, err := build(1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(exec.ran) != 0 || again.Steps["seed"].Key != first.Steps["seed"].Key {
		t.Errorf("an unchanged step reran: %v", exec.ran)
	}

	// A new version reruns the step, and a build without the value stops there.
	exec.reset()
	_, err = build(2, nil)
	var refused *SecretRefused
	if !errors.As(err, &refused) || refused.Unknown || !strings.Contains(err.Error(), "bree builds approve b1 --secret seed-key") {
		t.Fatalf("an untrusted build with a new version: %v", err)
	}
	if len(exec.ran) != 0 {
		t.Errorf("ran %v", exec.ran)
	}

	// A stale value is never mounted under a newer version.
	_, err = build(2, []VersionedSecret{{Name: "seed-key", Version: 1, Value: []byte("v1-value")}})
	if !errors.As(err, &refused) {
		t.Fatalf("a stale value: %v", err)
	}

	// A secret the build doesn't know of fails before anything runs.
	b := &Build{Org: "acme", Def: d, Images: fakeImages{}, Inputs: fakeInputs{}, Results: &memResults{m: map[string]results.Result{}}, Executors: exec}
	if _, err := b.Run(context.Background()); !errors.As(err, &refused) || !refused.Unknown {
		t.Fatalf("an unknown secret: %v", err)
	}
}

func TestARotatedSecretExplainsTheRerun(t *testing.T) {
	e := &Explanations{Dir: t.TempDir()}
	e.Record("acme", "demo", "seed", map[string]any{"run": "bin/seed", "secrets": []string{"seed-key@1"}})
	if why := e.Why("acme", "demo", "seed", map[string]any{"run": "bin/seed", "secrets": []string{"seed-key@2"}}); why != "its secrets or their versions changed" {
		t.Errorf("why: %q", why)
	}
}
