// Package build runs an environment's step graph (ADR 0023): each step's key
// is computed once its parents have finished, looked up in the registry, and
// run on an executor when there's no result for it.
package build

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/benjaminwood/bree-builder/internal/egress"
	"github.com/benjaminwood/bree-builder/internal/registryauth"
	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/source"
	"github.com/benjaminwood/bree-builder/internal/spec"
	"github.com/benjaminwood/bree-builder/internal/step"
)

// Rules changes whenever the same key would produce a different result.
const Rules = "bree-step-2"

// Workdir is where source files and the workspace live.
const Workdir = "/workspace"

// Image is an image in the organization's registry, ready to be layers.
type Image struct {
	Ref        string
	Layers     []step.Layer
	Env        []string
	Entrypoint []string
	Cmd        []string
	WorkingDir string
	UID, GID   uint32
	StopSignal string
}

// Images brings images into the organization's registry.
type Images interface {
	Resolve(ctx context.Context, org, ref string) (Image, error)
}

// Inputs builds the layer of a step's source files.
type Inputs interface {
	Layer(ctx context.Context, org string, files []source.Entry) (*step.Layer, error)
}

// Results looks up and records step results.
type Results interface {
	Get(ctx context.Context, org, key string) (*results.Result, error)
	Put(ctx context.Context, org string, r results.Result) error
}

// ToolCaches keeps incremental caches.
type ToolCaches interface {
	GetToolCache(ctx context.Context, org, name string) (*results.ToolCache, error)
	PutToolCache(ctx context.Context, org string, c results.ToolCache) error
}

// A tool cache is an initial layer and at most this many increments on it.
const maxToolCacheIncrements = 3

// Secrets are what a build's steps may use (ADR 0025).
type Secrets struct {
	// Versions are the secrets steps may mount, for their keys.
	Versions map[string]int `json:"versions"`
	// Mounts are the values this build receives.
	Mounts []VersionedSecret `json:"mounts"`
	// Credentials are added at egress.
	Credentials []egress.Credential `json:"credentials"`
	// Registries are what service images are pulled with.
	Registries []registryauth.Source `json:"registries"`
}

// VersionedSecret is a secret's value at a version.
type VersionedSecret struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
	Value   []byte `json:"value"`
}

// SecretRefused is a step needing a secret this build doesn't receive.
type SecretRefused struct {
	Step, Secret, Build string
	Unknown             bool
}

func (e *SecretRefused) Error() string {
	if e.Unknown {
		return fmt.Sprintf("step %s needs secret %s, which the organization doesn't have, or hasn't granted for steps to mount in this repository's builds", e.Step, e.Secret)
	}
	return fmt.Sprintf("step %s needs secret %s, which only builds of the default branch receive; an owner can approve it for this build with: bree builds approve %s --secret %s", e.Step, e.Secret, e.Build, e.Secret)
}

// Executor runs a step.
type Executor interface {
	Run(ctx context.Context, req step.Request, log func(string)) (step.Result, error)
}

// Size is what a step needs of its executor; zero is the install's default.
type Size struct {
	CPUMillicores int64
	MemoryBytes   int64
}

// Executors lease executors of a size for an organization. release takes
// how the lease ended: an *ExecutorLost retires the executor.
type Executors interface {
	Acquire(ctx context.Context, org string, size Size) (Executor, func(error), error)
}

// ExecutorLost is a step that didn't finish because its executor went away:
// the connection dropped, or it answered with a server error. The step is
// retried on another executor.
type ExecutorLost struct{ Err error }

func (e *ExecutorLost) Error() string { return "the executor was lost: " + e.Err.Error() }
func (e *ExecutorLost) Unwrap() error { return e.Err }

// A step is tried this many times when its executor is lost.
const attempts = 3

// Flights make builds that need the same key run it once: the others wait,
// then read its result.
type Flights struct {
	mu sync.Mutex
	m  map[string]chan struct{}
}

// lead returns a release when the caller is to run key, or a channel to wait
// on when another build is running it.
func (f *Flights) lead(key string) (func(), <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]chan struct{}{}
	}
	if ch, ok := f.m[key]; ok {
		return nil, ch
	}
	ch := make(chan struct{})
	f.m[key] = ch
	return func() {
		f.mu.Lock()
		delete(f.m, key)
		f.mu.Unlock()
		close(ch)
	}, nil
}

// Event reports a step's progress.
type Event struct {
	Step string `json:"step"`
	Kind string `json:"event"`
	// Audit events: what the action was and its data.
	Action  string         `json:"action,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
	Key     string         `json:"key,omitempty"`
	Log     string         `json:"log,omitempty"`
	Exit    int            `json:"exit,omitempty"`
	Error   string         `json:"error,omitempty"`
	Seconds float64        `json:"seconds,omitempty"`
	// Waited is the seconds spent getting an executor; Attempts how many it took.
	Waited   float64       `json:"waited,omitempty"`
	Attempts int           `json:"attempts,omitempty"`
	Elapsed  time.Duration `json:"-"`
}

// Build is one evaluation of a definition against a source tree.
type Build struct {
	Org       string
	Def       *spec.Definition
	Entries   []source.Entry
	Images    Images
	Inputs    Inputs
	Results   Results
	Executors Executors
	// ToolCaches are read by every build and written only by trusted ones.
	ToolCaches   ToolCaches
	Trusted      bool
	ToolCacheTTL time.Duration
	// Egress is the hosts steps may reach.
	Egress []string
	// Secrets are what the core released to this build (ADR 0025).
	Secrets Secrets
	// ID is the core's build, for messages that name it.
	ID string
	// Flights is shared by the builder's builds.
	Flights *Flights
	// Environment names what's being built, for explanations and logs;
	// Explanations says why a step runs again.
	Environment  string
	Explanations *Explanations
	// NoCache reruns every step instead of using recorded results; Rerun
	// reruns the steps named.
	NoCache bool
	Rerun   map[string]bool
	Events  func(Event)
}

// Outcome is what a build produced.
type Outcome struct {
	Base  Image
	Steps map[string]*Done
	// Order is the steps in the order their layers stack.
	Order []string
}

// Done is a finished step.
type Done struct {
	Key    string
	Inputs *step.Layer
	// Base are tool cache layers the step ran on, below Layer.
	Base   []step.Layer
	Layer  *step.Layer
	Data   map[string]*step.Layer
	Cached bool
	// Ancestors are the step's transitive needs, in stacking order.
	Ancestors []string
}

// Output is the step's layers as later steps stack them.
func (d *Done) Output() []step.Layer {
	out := append([]step.Layer{}, d.Base...)
	if d.Layer != nil {
		out = append(out, *d.Layer)
	}
	return out
}

// StepFailed is a step whose command exited non-zero.
type StepFailed struct {
	Step string
	Exit int
}

func (e *StepFailed) Error() string { return fmt.Sprintf("step %s exited %d", e.Step, e.Exit) }

func (b *Build) emit(e Event) {
	if b.Events != nil {
		b.Events(e)
	}
}

// Run builds every step and returns their results.
func (b *Build) Run(ctx context.Context) (*Outcome, error) {
	order, err := b.Def.Order()
	if err != nil {
		return nil, err
	}
	base, err := b.Images.Resolve(ctx, b.Org, b.Def.Base)
	if err != nil {
		return nil, fmt.Errorf("base image: %w", err)
	}
	out := &Outcome{Base: base, Steps: map[string]*Done{}, Order: order}
	ancestors := ancestry(b.Def, order)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	done := map[string]chan struct{}{}
	for _, name := range order {
		done[name] = make(chan struct{})
	}
	errs := make(chan error, len(order))
	for _, name := range order {
		go func(name string) {
			defer close(done[name])
			for _, p := range ancestors[name] {
				select {
				case <-done[p]:
				case <-ctx.Done():
					return
				}
			}
			mu.Lock()
			parents := map[string]*Done{}
			for _, p := range ancestors[name] {
				if out.Steps[p] == nil {
					mu.Unlock()
					return
				}
				parents[p] = out.Steps[p]
			}
			mu.Unlock()
			d, err := b.step(ctx, name, base, ancestors[name], parents)
			if err != nil {
				errs <- err
				cancel()
				return
			}
			mu.Lock()
			out.Steps[name] = d
			mu.Unlock()
		}(name)
	}
	for _, name := range order {
		<-done[name]
	}
	close(errs)
	var all []error
	for err := range errs {
		all = append(all, err)
	}
	if len(all) > 0 {
		return out, firstError(all)
	}
	return out, nil
}

// firstError prefers a step's own failure to the cancellations it caused.
func firstError(errs []error) error {
	for _, err := range errs {
		var f *StepFailed
		if errors.As(err, &f) {
			return err
		}
	}
	for _, err := range errs {
		if !errors.Is(err, context.Canceled) {
			return err
		}
	}
	return errs[0]
}

// ancestry returns each step's transitive needs, in definition order.
func ancestry(d *spec.Definition, order []string) map[string][]string {
	index := map[string]int{}
	for i, n := range order {
		index[n] = i
	}
	out := map[string][]string{}
	for _, name := range order {
		seen := map[string]bool{}
		var walk func(string)
		walk = func(n string) {
			for _, p := range d.Steps[n].Needs {
				if !seen[p] {
					seen[p] = true
					walk(p)
				}
			}
		}
		walk(name)
		var list []string
		for p := range seen {
			list = append(list, p)
		}
		sort.Slice(list, func(i, j int) bool { return index[list[i]] < index[list[j]] })
		out[name] = list
	}
	return out
}

func (b *Build) step(ctx context.Context, name string, base Image, ancestors []string, parents map[string]*Done) (*Done, error) {
	s := b.Def.Steps[name]
	started := time.Now()
	visible, keyed, err := MatchInputs(s.Inputs, b.Entries)
	if err != nil {
		return nil, fmt.Errorf("step %s inputs: %w", name, err)
	}
	inputs, err := b.Inputs.Layer(ctx, b.Org, visible)
	if err != nil {
		return nil, fmt.Errorf("step %s inputs: %w", name, err)
	}

	layers := append([]step.Layer{}, base.Layers...)
	if inputs != nil {
		layers = append(layers, *inputs)
	}
	var parentLayers []string
	for _, p := range ancestors {
		for _, l := range parents[p].Output() {
			layers = append(layers, l)
			parentLayers = append(parentLayers, l.ID())
		}
	}

	env := mergeEnv(base.Env, b.Def.Env, s.Env)
	req := step.Request{
		Org: b.Org, Layers: layers, Run: s.Run, Env: env, Cwd: Workdir,
		Exclude: nil, Grace: 10 * time.Second, Timeout: time.Hour,
	}
	if s.Outputs != nil {
		req.Exclude = s.Outputs.Exclude
	}
	var size Size
	if r := s.Resources; r != nil {
		size = Size{CPUMillicores: r.Millicores(), MemoryBytes: r.Bytes()}
		req.CPUMillicores, req.MemoryBytes = size.CPUMillicores, size.MemoryBytes
	}
	req.Offline = s.Network != nil && !*s.Network
	req.Egress = b.Egress
	if s.Timeout != "" {
		if t, err := time.ParseDuration(s.Timeout); err == nil {
			req.Timeout = t
		}
	}
	var svcKeys []any
	for _, svcName := range s.Services {
		svc, k, err := b.service(ctx, svcName, ancestors, parents)
		if err != nil {
			return nil, fmt.Errorf("step %s: %w", name, err)
		}
		req.Services = append(req.Services, svc)
		svcKeys = append(svcKeys, k)
	}

	parts := map[string]any{
		"rules": Rules, "run": s.Run, "env": env, "cwd": Workdir, "exclude": req.Exclude, "offline": req.Offline,
		"base": base.Ref, "layers": parentLayers, "inputs": keyedFiles(keyed), "services": svcKeys,
	}
	// A secret's name and version, never its value, are in the key.
	var secretVersions []string
	for _, n := range s.Secrets {
		v, ok := b.Secrets.Versions[n]
		if !ok {
			return nil, &SecretRefused{Step: name, Secret: n, Unknown: true}
		}
		secretVersions = append(secretVersions, fmt.Sprintf("%s@%d", n, v))
	}
	if len(secretVersions) > 0 {
		sort.Strings(secretVersions)
		parts["secrets"] = secretVersions
	}
	key := Key(parts)
	d := &Done{Key: key, Inputs: inputs, Ancestors: ancestors}

	maxAge := s.Cache.MaxAge()
	useRecorded := !b.NoCache && !b.Rerun[name] && maxAge >= 0
	lookup := func() (*results.Result, error) {
		r, err := b.Results.Get(ctx, b.Org, key)
		if err != nil {
			return nil, fmt.Errorf("step %s: looking up %s: %w", name, key, err)
		}
		if r != nil && maxAge > 0 && time.Since(r.At) > maxAge {
			b.emit(Event{Step: name, Kind: "log", Log: fmt.Sprintf("[bree] the recorded result is older than its ttl (%s); running again", s.Cache.TTL)})
			r = nil
		}
		return r, nil
	}
	cached := func(r *results.Result) *Done {
		d.Base, d.Layer, d.Data, d.Cached = r.Base, r.Layer, r.Data, true
		b.emit(Event{Step: name, Kind: "cached", Key: key})
		b.Explanations.Record(b.Org, b.Environment, name, parts)
		return d
	}
	if useRecorded {
		r, err := lookup()
		if err != nil {
			return nil, err
		}
		if r != nil {
			return cached(r), nil
		}
	}
	if b.Flights != nil {
		for {
			release, wait := b.Flights.lead(b.Org + "/" + key)
			if release != nil {
				defer release()
				break
			}
			b.emit(Event{Step: name, Kind: "log", Log: "[bree] another build is running this step; waiting for its result"})
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if useRecorded {
				r, err := lookup()
				if err != nil {
					return nil, err
				}
				if r != nil {
					return cached(r), nil
				}
			}
		}
	}

	switch {
	case b.NoCache:
		b.emit(Event{Step: name, Kind: "why", Log: "the build was asked to use no recorded results"})
	case b.Rerun[name]:
		b.emit(Event{Step: name, Kind: "why", Log: "it was asked to run again"})
	case maxAge < 0:
		b.emit(Event{Step: name, Kind: "why", Log: "it's never cached (cache: false)"})
	default:
		why := b.Explanations.Why(b.Org, b.Environment, name, parts)
		if why == "" && b.Explanations != nil {
			why = "its key is unchanged, but its result expired or was collected"
		}
		if why != "" {
			b.emit(Event{Step: name, Kind: "why", Log: why})
		}
	}

	for _, n := range s.Secrets {
		v, ok := b.mounted(n)
		if !ok {
			b.emit(Event{Step: name, Kind: "failed", Key: key, Error: "its secret " + n + " isn't released to this build"})
			return nil, &SecretRefused{Step: name, Secret: n, Build: b.ID}
		}
		req.Secrets = append(req.Secrets, step.Secret{Name: n, Value: v})
	}
	if !req.Offline {
		req.Credentials = b.Secrets.Credentials
	}

	cache, err := b.toolCache(ctx, s.ToolCache)
	if err != nil {
		return nil, fmt.Errorf("step %s: tool cache %s: %w", name, s.ToolCache, err)
	}
	var cachedLayers []step.Layer
	if cache != nil {
		cachedLayers = cache.Layers
		if len(cachedLayers) >= 1+maxToolCacheIncrements {
			cachedLayers = cachedLayers[:1]
		}
		req.Layers = append(req.Layers, cachedLayers...)
		b.emit(Event{Step: name, Kind: "log", Log: fmt.Sprintf("[bree] starting from tool cache %s (%d layers)", s.ToolCache, len(cachedLayers))})
	}

	var res step.Result
	var waited time.Duration
	tries := 0
	for attempt := 1; ; attempt++ {
		tries = attempt
		asked := time.Now()
		exec, release, err := b.Executors.Acquire(ctx, b.Org, size)
		waited += time.Since(asked)
		if err != nil {
			return nil, fmt.Errorf("step %s: no executor: %w", name, err)
		}
		req.ID = "s" + key[:12] + "-" + suffix()
		b.emit(Event{Step: name, Kind: "started", Key: key})
		res, err = exec.Run(ctx, req, func(line string) { b.emit(Event{Step: name, Kind: "log", Log: line}) })
		release(err)
		var lost *ExecutorLost
		if errors.As(err, &lost) && attempt < attempts && ctx.Err() == nil {
			b.emit(Event{Step: name, Kind: "log", Log: fmt.Sprintf("[bree] %v; trying again on another executor (attempt %d of %d)", err, attempt+1, attempts)})
			continue
		}
		if err != nil {
			b.emit(Event{Step: name, Kind: "failed", Key: key, Error: err.Error()})
			return nil, fmt.Errorf("step %s: %w", name, err)
		}
		break
	}
	if len(secretVersions) > 0 {
		b.emit(Event{Step: name, Kind: "audit", Action: "build.secrets_mounted", Data: map[string]any{"step": name, "key": key, "secrets": secretVersions}})
	}
	if len(res.Egress) > 0 {
		b.emit(Event{Step: name, Kind: "audit", Action: "build.step_egress", Data: map[string]any{"step": name, "key": key, "connections": res.Egress}})
	}
	if res.Exit != 0 {
		b.emit(Event{Step: name, Kind: "failed", Key: key, Exit: res.Exit})
		return nil, &StepFailed{Step: name, Exit: res.Exit}
	}
	d.Base, d.Layer, d.Data = cachedLayers, res.Layer, res.Data
	if err := b.Results.Put(ctx, b.Org, results.Result{Key: key, Base: cachedLayers, Layer: res.Layer, Data: res.Data, Duration: res.Duration, At: time.Now().UTC()}); err != nil {
		return nil, fmt.Errorf("step %s: recording its result: %w", name, err)
	}
	if s.ToolCache != "" && b.Trusted && b.ToolCaches != nil && res.Layer != nil {
		next := results.ToolCache{Name: s.ToolCache, Layers: append(append([]step.Layer{}, cachedLayers...), *res.Layer), Created: time.Now().UTC()}
		if cache != nil && len(cachedLayers) > 0 {
			next.Created = cache.Created
		}
		if err := b.ToolCaches.PutToolCache(ctx, b.Org, next); err != nil {
			return nil, fmt.Errorf("step %s: writing tool cache %s: %w", name, s.ToolCache, err)
		}
		b.emit(Event{Step: name, Kind: "audit", Action: "build.tool_cache_written", Data: map[string]any{"step": name, "tool_cache": s.ToolCache, "layers": len(next.Layers)}})
	}
	b.Explanations.Record(b.Org, b.Environment, name, parts)
	b.emit(Event{Step: name, Kind: "done", Key: key, Seconds: time.Since(started).Seconds(), Waited: waited.Seconds(), Attempts: tries})
	return d, nil
}

// mounted is the value of a secret this build receives, at the version its
// key names.
func (b *Build) mounted(name string) ([]byte, bool) {
	for _, m := range b.Secrets.Mounts {
		if m.Name == name && m.Version == b.Secrets.Versions[name] {
			return m.Value, true
		}
	}
	return nil, false
}

// toolCache returns the named cache unless it's missing or expired.
func (b *Build) toolCache(ctx context.Context, name string) (*results.ToolCache, error) {
	if name == "" || b.ToolCaches == nil {
		return nil, nil
	}
	c, err := b.ToolCaches.GetToolCache(ctx, b.Org, name)
	if err != nil || c == nil {
		return nil, err
	}
	ttl := b.ToolCacheTTL
	if ttl == 0 {
		ttl = 48 * time.Hour
	}
	if time.Since(c.Created) > ttl {
		return nil, nil
	}
	return c, nil
}

// service returns the service a step runs, with its data from the step's
// ancestors, and what of it goes in the step's key.
func (b *Build) service(ctx context.Context, name string, ancestors []string, parents map[string]*Done) (step.Service, any, error) {
	def := b.Def.Services[name]
	svc := step.Service{Name: name, Ready: def.Ready, Port: def.Port}
	k := map[string]any{"name": name, "ready": def.Ready, "port": def.Port}
	if def.Image == "" {
		svc.Run = def.Run
		k["run"] = def.Run
		return svc, k, nil
	}
	img, err := b.Images.Resolve(ctx, b.Org, def.Image)
	if err != nil {
		return svc, nil, fmt.Errorf("service %s: %w", name, err)
	}
	svc.Image = img.Layers
	svc.Args = processArgs(img, def.Command, def.Args)
	svc.Env = mergeEnv(img.Env, def.Env)
	svc.Cwd, svc.UID, svc.GID, svc.StopSignal = img.WorkingDir, img.UID, img.GID, img.StopSignal
	svc.Capabilities = def.Capabilities
	svc.DataPath = def.Data
	data, err := dataStack(name, ancestors, parents)
	if err != nil {
		return svc, nil, err
	}
	svc.Data = data
	var dataIDs []string
	for _, l := range data {
		dataIDs = append(dataIDs, l.ID())
	}
	for key, v := range map[string]any{"image": img.Ref, "args": svc.Args, "env": svc.Env, "data_path": svc.DataPath, "data": dataIDs, "capabilities": svc.Capabilities, "stop_signal": svc.StopSignal, "uid": svc.UID, "gid": svc.GID} {
		k[key] = v
	}
	return svc, k, nil
}

// dataStack is the data layers a service starts from: those its ancestors
// left, which must lie on one line of descent.
func dataStack(name string, ancestors []string, parents map[string]*Done) ([]step.Layer, error) {
	var with []string
	for _, p := range ancestors {
		if parents[p].Data[name] != nil {
			with = append(with, p)
		}
	}
	for i := 1; i < len(with); i++ {
		if !contains(parents[with[i]].Ancestors, with[i-1]) {
			return nil, fmt.Errorf("service %s's data comes from %s and %s, which don't build on each other; data from two branches can't be combined", name, with[i-1], with[i])
		}
	}
	var out []step.Layer
	for _, p := range with {
		out = append(out, *parents[p].Data[name])
	}
	return out, nil
}

// processArgs resolves an image service's process as Kubernetes does.
func processArgs(img Image, command, args []string) []string {
	switch {
	case len(command) > 0:
		return append(append([]string{}, command...), args...)
	case len(args) > 0:
		return append(append([]string{}, img.Entrypoint...), args...)
	default:
		return append(append([]string{}, img.Entrypoint...), img.Cmd...)
	}
}

// mergeEnv layers KEY=VALUE lists and maps, later winning, keeping order.
func mergeEnv(base []string, maps ...map[string]string) []string {
	out := append([]string{}, base...)
	index := map[string]int{}
	for i, kv := range out {
		k, _, _ := strings.Cut(kv, "=")
		index[k] = i
	}
	for _, m := range maps {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kv := k + "=" + m[k]
			if i, ok := index[k]; ok {
				out[i] = kv
			} else {
				index[k] = len(out)
				out = append(out, kv)
			}
		}
	}
	return out
}

// MatchInputs returns the files a step sees and those in its key. Patterns
// apply in order and the last one matching a file decides: a negated pattern
// hides it, and a pattern with key false keeps it out of the key.
func MatchInputs(inputs spec.Inputs, entries []source.Entry) (visible, keyed []source.Entry, err error) {
	type rule struct {
		negate, keyed bool
		m             *patternMatcher
	}
	var rules []rule
	for _, in := range inputs {
		p := in.Path
		negate := strings.HasPrefix(p, "!")
		m, err := newMatcher(strings.TrimPrefix(p, "!"))
		if err != nil {
			return nil, nil, err
		}
		rules = append(rules, rule{negate: negate, keyed: in.Keyed(), m: m})
	}
	for _, e := range entries {
		see, key := false, false
		for _, r := range rules {
			ok, err := r.m.match(e.Path)
			if err != nil {
				return nil, nil, err
			}
			if ok {
				see, key = !r.negate, !r.negate && r.keyed
			}
		}
		if see {
			visible = append(visible, e)
			if key {
				keyed = append(keyed, e)
			}
		}
	}
	return visible, keyed, nil
}

func keyedFiles(entries []source.Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, fmt.Sprintf("%o %s %s", uint32(e.Mode), e.Hash, path.Clean(e.Path)))
	}
	sort.Strings(out)
	return out
}

// Key hashes a canonical JSON encoding of v.
func Key(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func suffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
