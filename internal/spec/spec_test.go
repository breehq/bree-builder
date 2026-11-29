package spec

import (
	"strings"
	"testing"
	"time"
)

const pinned = "debian:bookworm-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000"

func TestAValidDefinition(t *testing.T) {
	d, problems := Parse([]byte(`
version: 1
base: ` + pinned + `
env: {LANG: C.UTF-8}
steps:
  postgres:
    run: apt-get install -y postgresql
  gems:
    needs: [ruby]
    run: bundle install
    inputs: [Gemfile, Gemfile.lock, "!vendor/**"]
    timeout: 10m
  ruby:
    run: bin/install-ruby
    inputs: [.ruby-version]
services:
  db: {run: postgres -D /var/lib/pg, ready: pg_isready}
  cache:
    image: redis:7@sha256:0000000000000000000000000000000000000000000000000000000000000000
    command: [redis-server]
    args: [--save, ""]
    env: {REDIS_ARGS: x}
    capabilities: [SETUID, SETGID]
    port: 6379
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
version: 1
base: debian:bookworm-slim
steps:
  a: {run: x, needs: [b]}
  b: {run: y, needs: [a]}
  Bad_Name: {run: z, inputs: [/etc/passwd, ../secrets]}
  c: {needs: [missing], timeout: forever}
services:
  db: {run: postgres, capabilities: [CHOWN]}
  both: {run: x, image: y, ready: z}
  neither: {ready: z}
  loose: {image: "postgres:17", port: 70000, capabilities: [SYS_ADMIN]}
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
		"services.db: say how to tell it's ready: ready (a command that exits 0) or port (accepting connections)",
		"services.db.capabilities: only for image services; a run service has the workspace's capabilities",
		"services.both: give either run (a command in the workspace) or image (a container beside it), not both",
		"services.neither: give run (a command in the workspace) or image (a container beside it)",
		"services.loose.image: pin it by digest (name@sha256:…) so the build is reproducible",
		"services.loose.port: use a port between 1 and 65535",
		`services.loose.capabilities: "SYS_ADMIN" isn't a capability a service can add`,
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
	_, problems := Parse([]byte("version: 1\nbase: " + pinned + "\nsteps: {a: {run: x, filter: [y]}}\n"))
	if len(problems) != 1 || !strings.Contains(problems[0].Message, "field filter not found") {
		t.Fatalf("problems: %v", problems)
	}
}

func TestRuntime(t *testing.T) {
	d, problems := Parse([]byte(`version: 1
base: debian@sha256:` + strings.Repeat("a", 64) + `
steps:
  pg: {run: apt-get install postgresql}
services:
  db: {run: postgres, ready: pg_isready}
  pg: {image: "postgres:17@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", port: 5432, capabilities: [CHOWN]}
warm: {services: [db], run: seed}
workspace:
  resources: {cpu: 1.5, memory: 512Mi}
  capabilities: [CHOWN]
`))
	if problems != nil {
		t.Fatal(problems)
	}
	rt := d.Runtime(map[string]string{"pg": "registry/orgs/o/images/pg@sha256:c"})
	if rt.Workspace.CPUMillicores != 1500 || rt.Workspace.MemoryBytes != 512<<20 || rt.Warm.Run != "seed" || rt.Services["db"].Ready != "pg_isready" {
		t.Fatalf("%+v", rt)
	}
	if pg := rt.Services["pg"]; pg.Image != "registry/orgs/o/images/pg@sha256:c" || pg.Port != 5432 || pg.Capabilities[0] != "CHOWN" {
		t.Fatalf("image service: %+v", pg)
	}
}

func TestStepCache(t *testing.T) {
	base := "version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps:\n"
	d, ps := Parse([]byte(base + "  a: {run: x, cache: false}\n  b: {run: y, cache: {ttl: 7d}}\n  c: {run: z}\n"))
	if len(ps) > 0 {
		t.Fatalf("problems: %v", ps)
	}
	if d.Steps["a"].Cache.MaxAge() != -1 || d.Steps["b"].Cache.MaxAge() != 7*24*time.Hour || d.Steps["c"].Cache.MaxAge() != 0 {
		t.Fatalf("ages: %v %v %v", d.Steps["a"].Cache.MaxAge(), d.Steps["b"].Cache.MaxAge(), d.Steps["c"].Cache.MaxAge())
	}
	if _, ps := Parse([]byte(base + "  a: {run: x, cache: {ttl: soon}}\n")); len(ps) == 0 {
		t.Error("a bad ttl was accepted")
	}
}

func TestStepResources(t *testing.T) {
	base := "version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps:\n"
	d, ps := Parse([]byte(base + "  big: {run: x, resources: {cpu: 2.5, memory: 8Gi}}\n"))
	if len(ps) > 0 {
		t.Fatalf("problems: %v", ps)
	}
	r := d.Steps["big"].Resources
	if r.Millicores() != 2500 || r.Bytes() != 8<<30 {
		t.Fatalf("resources %d %d", r.Millicores(), r.Bytes())
	}
	if _, ps := Parse([]byte(base + "  big: {run: x, resources: {memory: 8GB}}\n")); len(ps) == 0 {
		t.Error("a bad memory size was accepted")
	}
}

func TestOnlyVersion1(t *testing.T) {
	for _, v := range []string{"", "version: 0\n", "version: 2\n"} {
		_, ps := Parse([]byte(v + "base: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x}}\n"))
		if len(ps) != 1 || ps[0].String() != "version: give version: 1" {
			t.Errorf("%q: %v", v, ps)
		}
	}
}

func TestStepSecrets(t *testing.T) {
	d, problems := Parse([]byte("version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps:\n  seed:\n    run: bin/seed\n    secrets: [seed-key, npm.token]\n"))
	if problems != nil || strings.Join(d.Steps["seed"].Secrets, ",") != "seed-key,npm.token" {
		t.Fatalf("%v %+v", problems, d)
	}
	_, problems = Parse([]byte("version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps:\n  seed:\n    run: bin/seed\n    secrets: [Bad/Name, a, a]\n"))
	if len(problems) != 2 || problems[0].Path != "steps.seed.secrets[0]" || !strings.Contains(problems[1].Message, "twice") {
		t.Errorf("problems: %+v", problems)
	}
}
