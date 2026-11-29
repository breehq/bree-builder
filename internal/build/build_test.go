package build

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/source"
	"github.com/benjaminwood/bree-builder/internal/spec"
	"github.com/benjaminwood/bree-builder/internal/step"
)

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func layerOf(s string) *step.Layer {
	return &step.Layer{DiffID: "sha256:" + hash("diff "+s), Digest: "sha256:" + hash("blob "+s), Size: int64(len(s))}
}

// fakeImages resolves every image except those in fail, which fail with
// the message given.
type fakeImages struct{ fail map[string]string }

func (f fakeImages) Resolve(_ context.Context, _, ref string) (Image, error) {
	if msg, ok := f.fail[ref]; ok {
		return Image{}, errors.New(msg)
	}
	return Image{Ref: ref, Layers: []step.Layer{*layerOf("image " + ref)}, Env: []string{"PATH=/bin"}, Cmd: []string{"serve"}}, nil
}

type fakeInputs struct{}

func (fakeInputs) Layer(_ context.Context, _ string, files []source.Entry) (*step.Layer, error) {
	if len(files) == 0 {
		return nil, nil
	}
	var parts []string
	for _, f := range files {
		parts = append(parts, f.Path+"="+f.Hash)
	}
	return layerOf(strings.Join(parts, ",")), nil
}

type memResults struct {
	mu sync.Mutex
	m  map[string]results.Result
}

func (r *memResults) Get(_ context.Context, org, key string) (*results.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if res, ok := r.m[org+key]; ok {
		return &res, nil
	}
	return nil, nil
}

func (r *memResults) Put(_ context.Context, org string, res results.Result) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if res.At.IsZero() {
		res.At = time.Now()
	}
	r.m[org+res.Key] = res
	return nil
}

// fakeExec "runs" a step: its layer is a function of its command, and of what
// a script says it outputs, so tests control when outputs match.
type fakeExec struct {
	mu      sync.Mutex
	ran     []string
	outputs map[string]string
	exits   map[string]int
	reqs    map[string]step.Request
}

func (e *fakeExec) Acquire(context.Context, string, Size) (Executor, func(error), error) {
	return e, func(error) {}, nil
}

func (e *fakeExec) Run(_ context.Context, req step.Request, log func(string)) (step.Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ran = append(e.ran, req.Run)
	e.reqs[req.Run] = req
	if code := e.exits[req.Run]; code != 0 {
		return step.Result{Exit: code}, nil
	}
	out := e.outputs[req.Run]
	if out == "" {
		out = req.Run
	}
	res := step.Result{Layer: layerOf("out " + out), Data: map[string]*step.Layer{}}
	for _, s := range req.Services {
		if s.DataPath != "" {
			res.Data[s.Name] = layerOf("data " + s.Name + " " + req.Run)
		}
	}
	return res, nil
}

func (e *fakeExec) reset() {
	e.mu.Lock()
	e.ran = nil
	e.mu.Unlock()
}

func def(t *testing.T, yaml string) *spec.Definition {
	t.Helper()
	d, problems := spec.Parse([]byte(yaml))
	if len(problems) > 0 {
		t.Fatalf("definition: %v", problems)
	}
	return d
}

func entries(files map[string]string) []source.Entry {
	var out []source.Entry
	for p, content := range files {
		out = append(out, source.Entry{Path: p, Mode: 0o644, Hash: hash(content)})
	}
	return out
}

const app = `
version: 1
base: debian@sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + `
steps:
  gems:
    run: bundle install
    inputs: [Gemfile, Gemfile.lock]
  db:
    needs: [gems]
    run: bin/rails db:prepare
    services: [postgres]
    inputs:
      - path: "**"
        key: false
      - db
  assets:
    needs: [gems]
    run: bin/rails assets:precompile
    inputs: [app/assets]
services:
  postgres:
    image: postgres@sha256:1111111111111111111111111111111111111111111111111111111111111111
    data: /var/lib/postgresql/data
    port: 5432
`

func run(t *testing.T, d *spec.Definition, files map[string]string, exec *fakeExec, res *memResults) (*Outcome, error) {
	b := &Build{Org: "acme", Def: d, Entries: entries(files), Images: fakeImages{}, Inputs: fakeInputs{}, Results: res, Executors: exec}
	return b.Run(context.Background())
}

func TestKeysFollowWhatStepsSeeAndAreKeyedOn(t *testing.T) {
	d := def(t, app)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	res := &memResults{m: map[string]results.Result{}}
	files := map[string]string{"Gemfile": "g1", "Gemfile.lock": "l1", "db/migrate/1.rb": "m1", "app/models/user.rb": "u1", "app/assets/app.css": "c1"}

	first, err := run(t, d, files, exec, res)
	if err != nil {
		t.Fatal(err)
	}
	if len(exec.ran) != 3 {
		t.Fatalf("first build ran %v", exec.ran)
	}
	dbReq := exec.reqs["bin/rails db:prepare"]
	if len(dbReq.Services) != 1 || dbReq.Services[0].DataPath != "/var/lib/postgresql/data" || strings.Join(dbReq.Services[0].Args, " ") != "serve" {
		t.Errorf("db's service: %+v", dbReq.Services)
	}
	if got := len(dbReq.Layers); got != 3 {
		t.Errorf("db's layers: base, inputs, gems; got %d", got)
	}

	// A file db sees but isn't keyed on changes: everything is cached.
	exec.reset()
	files["app/models/user.rb"] = "u2"
	again, err := run(t, d, files, exec, res)
	if err != nil {
		t.Fatal(err)
	}
	if len(exec.ran) != 0 {
		t.Errorf("an unkeyed change reran %v", exec.ran)
	}
	if again.Steps["db"].Key != first.Steps["db"].Key || !again.Steps["db"].Cached {
		t.Errorf("db's key changed")
	}

	// A migration changes: db reruns, nothing else does.
	exec.reset()
	files["db/migrate/2.rb"] = "m2"
	if _, err := run(t, d, files, exec, res); err != nil {
		t.Fatal(err)
	}
	if strings.Join(exec.ran, ",") != "bin/rails db:prepare" {
		t.Errorf("a migration reran %v", exec.ran)
	}

	// The lockfile changes but gems produces the same layer: its children stay cached.
	exec.reset()
	files["Gemfile.lock"] = "l2"
	if _, err := run(t, d, files, exec, res); err != nil {
		t.Fatal(err)
	}
	if strings.Join(exec.ran, ",") != "bundle install" {
		t.Errorf("an identical parent layer reran its children: %v", exec.ran)
	}

	// Now gems produces something new: both children rerun.
	exec.reset()
	files["Gemfile.lock"] = "l3"
	exec.outputs["bundle install"] = "new gems"
	if _, err := run(t, d, files, exec, res); err != nil {
		t.Fatal(err)
	}
	if len(exec.ran) != 3 {
		t.Errorf("a new gems layer reran %v", exec.ran)
	}
}

func TestServiceDataStacksDownALineOfDescent(t *testing.T) {
	d := def(t, `
version: 1
base: debian@sha256:0000000000000000000000000000000000000000000000000000000000000000
steps:
  schema: {run: load schema, services: [db]}
  seed: {run: seed, needs: [schema], services: [db]}
  check: {run: check, needs: [seed], services: [db]}
services:
  db: {image: "postgres@sha256:1111111111111111111111111111111111111111111111111111111111111111", data: /data, port: 5432}
`)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	if _, err := run(t, d, nil, exec, &memResults{m: map[string]results.Result{}}); err != nil {
		t.Fatal(err)
	}
	data := exec.reqs["check"].Services[0].Data
	if len(data) != 2 || data[0] != *layerOf("data db load schema") || data[1] != *layerOf("data db seed") {
		t.Errorf("check's data: %+v", data)
	}
}

func TestServiceDataFromTwoBranchesIsRefused(t *testing.T) {
	d := def(t, `
version: 1
base: debian@sha256:0000000000000000000000000000000000000000000000000000000000000000
steps:
  a: {run: a, services: [db]}
  b: {run: b, services: [db]}
  c: {run: c, needs: [a, b], services: [db]}
services:
  db: {image: "postgres@sha256:1111111111111111111111111111111111111111111111111111111111111111", data: /data, port: 5432}
`)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	_, err := run(t, d, nil, exec, &memResults{m: map[string]results.Result{}})
	if err == nil || !strings.Contains(err.Error(), "two branches") {
		t.Fatalf("err = %v", err)
	}
}

func TestAFailingStepStopsTheBuild(t *testing.T) {
	d := def(t, app)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{"bundle install": 5}, reqs: map[string]step.Request{}}
	_, err := run(t, d, map[string]string{"Gemfile": "g"}, exec, &memResults{m: map[string]results.Result{}})
	var failed *StepFailed
	if !errors.As(err, &failed) || failed.Step != "gems" || failed.Exit != 5 {
		t.Fatalf("err = %v", err)
	}
	if len(exec.ran) != 1 {
		t.Errorf("steps after the failure ran: %v", exec.ran)
	}
}

func TestMatchInputsLastPatternWins(t *testing.T) {
	no := false
	inputs := spec.Inputs{{Path: "**", Key: &no}, {Path: "db"}, {Path: "!db/tmp"}}
	files := entries(map[string]string{"a.rb": "a", "db/migrate/1.rb": "m", "db/tmp/x": "x"})
	visible, keyed, err := MatchInputs(inputs, files)
	if err != nil {
		t.Fatal(err)
	}
	names := func(es []source.Entry) string {
		var out []string
		for _, e := range es {
			out = append(out, e.Path)
		}
		return fmt.Sprint(sortedCopy(out))
	}
	if got := names(visible); got != "[a.rb db/migrate/1.rb]" {
		t.Errorf("visible %s", got)
	}
	if got := names(keyed); got != "[db/migrate/1.rb]" {
		t.Errorf("keyed %s", got)
	}
	_ = fs.ModePerm
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestForcingSteps(t *testing.T) {
	d := def(t, app)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	res := &memResults{m: map[string]results.Result{}}
	files := map[string]string{"Gemfile": "g", "db/x": "m", "app/assets/a": "a"}
	if _, err := run(t, d, files, exec, res); err != nil {
		t.Fatal(err)
	}
	build := func(noCache bool, rerun ...string) []string {
		exec.reset()
		b := &Build{Org: "acme", Def: d, Entries: entries(files), Images: fakeImages{}, Inputs: fakeInputs{}, Results: res, Executors: exec, NoCache: noCache, Rerun: map[string]bool{}}
		for _, r := range rerun {
			b.Rerun[r] = true
		}
		if _, err := b.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		return sortedCopy(exec.ran)
	}
	if got := build(false, "gems"); len(got) != 1 || got[0] != "bundle install" {
		t.Errorf("rerunning gems, which makes the same layer, ran %v", got)
	}
	exec.outputs["bundle install"] = "different gems"
	if got := build(false, "gems"); len(got) != 3 {
		t.Errorf("rerunning gems into a new layer should rerun its children: %v", got)
	}
	if got := build(true); len(got) != 3 {
		t.Errorf("no cache should run everything: %v", got)
	}
}

func TestResultTTLs(t *testing.T) {
	d := def(t, `
version: 1
base: debian@sha256:0000000000000000000000000000000000000000000000000000000000000000
steps:
  fresh: {run: fetch latest, cache: {ttl: 1h}}
  always: {run: check the world, cache: false}
  stable: {run: build it}
`)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	res := &memResults{m: map[string]results.Result{}}
	if _, err := run(t, d, nil, exec, res); err != nil {
		t.Fatal(err)
	}
	exec.reset()
	if _, err := run(t, d, nil, exec, res); err != nil {
		t.Fatal(err)
	}
	if got := sortedCopy(exec.ran); len(got) != 1 || got[0] != "check the world" {
		t.Fatalf("within the ttl, only the uncached step should run: %v", got)
	}
	for k, r := range res.m {
		r.At = r.At.Add(-2 * time.Hour)
		res.m[k] = r
	}
	exec.reset()
	if _, err := run(t, d, nil, exec, res); err != nil {
		t.Fatal(err)
	}
	if got := sortedCopy(exec.ran); len(got) != 2 {
		t.Fatalf("past the ttl, the fresh step should run too: %v", got)
	}
}

// flaky loses its executor a number of times before running steps.
type flaky struct {
	*fakeExec
	lose    int
	stepErr error
	tries   int
	slow    chan struct{}
}

func (f *flaky) Acquire(context.Context, string, Size) (Executor, func(error), error) {
	return f, func(error) {}, nil
}

func (f *flaky) Run(ctx context.Context, req step.Request, log func(string)) (step.Result, error) {
	f.mu.Lock()
	f.tries++
	lose := f.tries <= f.lose
	f.mu.Unlock()
	if f.slow != nil {
		<-f.slow
	}
	if lose {
		return step.Result{}, &ExecutorLost{Err: errors.New("connection reset")}
	}
	if f.stepErr != nil {
		return step.Result{}, f.stepErr
	}
	return f.fakeExec.Run(ctx, req, log)
}

func oneStep(t *testing.T) *spec.Definition {
	return def(t, "version: 1\nbase: debian@sha256:"+strings.Repeat("0", 64)+"\nsteps:\n  only: {run: make}\n")
}

func TestLostExecutorsAreRetried(t *testing.T) {
	d := oneStep(t)
	f := &flaky{fakeExec: &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}, lose: 2}
	b := &Build{Org: "acme", Def: d, Images: fakeImages{}, Inputs: fakeInputs{}, Results: &memResults{m: map[string]results.Result{}}, Executors: f}
	if _, err := b.Run(context.Background()); err != nil {
		t.Fatalf("two lost executors then success: %v", err)
	}
	if f.tries != 3 {
		t.Errorf("tries %d", f.tries)
	}

	f = &flaky{fakeExec: f.fakeExec, lose: 5}
	b.Executors, b.Results = f, &memResults{m: map[string]results.Result{}}
	var lost *ExecutorLost
	if _, err := b.Run(context.Background()); !errors.As(err, &lost) || f.tries != attempts {
		t.Fatalf("always lost: err %v after %d tries", err, f.tries)
	}

	f = &flaky{fakeExec: f.fakeExec, stepErr: errors.New("db wasn't ready after 2m0s")}
	b.Executors, b.Results = f, &memResults{m: map[string]results.Result{}}
	if _, err := b.Run(context.Background()); err == nil || f.tries != 1 {
		t.Fatalf("a step error was retried: err %v after %d tries", err, f.tries)
	}
}

func TestConcurrentBuildsRunAKeyOnce(t *testing.T) {
	d := oneStep(t)
	f := &flaky{fakeExec: &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}, slow: make(chan struct{})}
	res := &memResults{m: map[string]results.Result{}}
	var flights Flights
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			b := &Build{Org: "acme", Def: d, Images: fakeImages{}, Inputs: fakeInputs{}, Results: res, Executors: f, Flights: &flights}
			_, err := b.Run(context.Background())
			errs <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(f.slow)
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if f.tries != 1 {
		t.Errorf("the step ran %d times", f.tries)
	}
}

func TestAServiceImageThatCantBeCopiedFailsItsStep(t *testing.T) {
	d := def(t, app)
	exec := &fakeExec{outputs: map[string]string{}, exits: map[string]int{}, reqs: map[string]step.Request{}}
	b := &Build{Org: "acme", Def: d, Entries: entries(map[string]string{"Gemfile": "g"}), Inputs: fakeInputs{},
		Images:  fakeImages{fail: map[string]string{d.Services["postgres"].Image: "manifest unknown"}},
		Results: &memResults{m: map[string]results.Result{}}, Executors: exec}
	_, err := b.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "service postgres: manifest unknown") {
		t.Fatalf("err = %v", err)
	}
	for _, ran := range exec.ran {
		if ran == "bin/rails db:prepare" {
			t.Fatal("the step without its service ran")
		}
	}
}
