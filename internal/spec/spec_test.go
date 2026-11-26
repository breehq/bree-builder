package spec

import (
	"strings"
	"testing"
)

const pinned = "debian:bookworm-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000"

func TestAValidDefinition(t *testing.T) {
	d, problems := Parse([]byte(`
version: 0
base: ` + pinned + `
env: {LANG: C.UTF-8}
steps:
  postgres:
    run: apt-get install -y postgresql
  gems:
    needs: [ruby]
    run: bundle install
    inputs: [Gemfile, Gemfile.lock, "!vendor/**"]
    caches: {bundler: /usr/local/bundle/cache}
    timeout: 10m
  ruby:
    run: bin/install-ruby
    inputs: [.ruby-version]
services:
  db: {run: postgres -D /var/lib/pg, ready: pg_isready}
warm:
  services: [db]
  run: bin/seed
  inputs: [db/**]
workspace:
  resources: {cpu: 2, memory: 4Gi}
  capabilities: [CHOWN, SETUID]
`))
	if problems != nil {
		t.Fatalf("problems: %v", problems)
	}
	order, err := d.Order()
	if err != nil || strings.Join(order, ",") != "postgres,ruby,gems" {
		t.Fatalf("order %v %v", order, err)
	}
	if strings.Join(d.WarmNeeds(), ",") != "postgres,ruby,gems" {
		t.Fatalf("warm needs %v", d.WarmNeeds())
	}
}

func TestProblemsAreLocatedAndSpecific(t *testing.T) {
	_, problems := Parse([]byte(`
version: 0
base: debian:bookworm-slim
steps:
  a: {run: x, needs: [b]}
  b: {run: y, needs: [a]}
  Bad_Name: {run: z, inputs: [/etc/passwd, ../secrets]}
  c: {needs: [missing], timeout: forever, caches: {x: relative}}
services:
  db: {run: postgres}
warm: {services: [cache]}
workspace:
  resources: {memory: 4GB}
  capabilities: [SYS_ADMIN]
`))
	got := map[string]bool{}
	for _, p := range problems {
		got[p.String()] = true
	}
	for _, want := range []string{
		"base: pin it by digest (name@sha256:…) so the build is reproducible",
		"steps: the needs form a cycle among a, b",
		"steps.Bad_Name: names use lowercase letters, digits and dashes (up to 40)",
		`steps.Bad_Name.inputs: "/etc/passwd": paths are relative to the repository root`,
		`steps.Bad_Name.inputs: "../secrets": inputs can't leave the repository`,
		"steps.c.run: required",
		`steps.c.needs: no step named "missing"`,
		"steps.c.timeout: use a duration such as 10m",
		"steps.c.caches.x: the path must be absolute",
		"services.db.ready: required: a command that exits 0 once the service is ready",
		`warm.services: no service named "cache"`,
		"workspace.resources.memory: use Mi or Gi, such as 4Gi",
		`workspace.capabilities: "SYS_ADMIN" isn't a capability a workspace can add`,
	} {
		if !got[want] {
			t.Errorf("missing problem %q", want)
		}
	}
}

func TestUnknownFieldsAreRejected(t *testing.T) {
	_, problems := Parse([]byte("version: 0\nbase: " + pinned + "\nsteps: {a: {run: x, filter: [y]}}\n"))
	if len(problems) != 1 || !strings.Contains(problems[0].Message, "field filter not found") {
		t.Fatalf("problems: %v", problems)
	}
}

func TestRuntime(t *testing.T) {
	d, problems := Parse([]byte(`version: 0
base: debian@sha256:` + strings.Repeat("a", 64) + `
steps:
  pg: {run: apt-get install postgresql}
services:
  db: {run: postgres, ready: pg_isready}
warm: {services: [db], run: seed}
workspace:
  resources: {cpu: 1.5, memory: 512Mi}
  capabilities: [CHOWN]
`))
	if problems != nil {
		t.Fatal(problems)
	}
	rt := d.Runtime()
	if rt.Workspace.CPUMillicores != 1500 || rt.Workspace.MemoryBytes != 512<<20 || rt.Warm.Run != "seed" || rt.Services["db"].Ready != "pg_isready" {
		t.Fatalf("%+v", rt)
	}
}
