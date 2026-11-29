// Package server is bree-builder's HTTP API. Only bree-core calls it,
// proving who it is with its Kubernetes service-account token (ADR 0016).
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/benjaminwood/bree-builder/internal/build"
	"github.com/benjaminwood/bree-builder/internal/compile"
	"github.com/benjaminwood/bree-builder/internal/digest"
	"github.com/benjaminwood/bree-builder/internal/gc"
	"github.com/benjaminwood/bree-builder/internal/gitsource"
	"github.com/benjaminwood/bree-builder/internal/jobs"
	"github.com/benjaminwood/bree-builder/internal/kube"
	"github.com/benjaminwood/bree-builder/internal/quota"
	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/source"
	"github.com/benjaminwood/bree-builder/internal/spec"
	"github.com/benjaminwood/bree-builder/internal/step"
	"github.com/moby/buildkit/client"
	"github.com/tonistiigi/fsutil"
)

type Config struct {
	// BuildKit is the daemon address. Each organization should have its own;
	// in dev one daemon serves all (open in ADR 0016).
	BuildKit string
	// PushPrefix is where images are pushed; PullPrefix is how Substrate's
	// workers name the same repository.
	PushPrefix, PullPrefix string
	// CachePrefix holds the registry build cache.
	CachePrefix string
	// InsecureRegistries are pushed to over plain HTTP (dev only).
	InsecureRegistries bool
	AgentLayer         string
	// Caller is the only Kubernetes user allowed to call: bree-core's service account.
	Caller string
	Store  *source.Store
	Work   string
	Review kube.Reviewer
	// Git fetches repositories into Store (ADR 0017).
	Git *gitsource.Fetcher
	// Images copies image services' images into the organization's registry (ADR 0021).
	Images interface {
		Copy(ctx context.Context, org, src string) (pull string, cached bool, err error)
	}
	// Engine runs builds on executors instead of BuildKit (ADR 0023).
	Engine *Engine
}

func (e *Engine) results() build.Results {
	if e.Usage == nil {
		return e.Results
	}
	return &gc.Tracking{Results: e.Results, Usage: e.Usage}
}

// Engine is what builds on executors need.
type Engine struct {
	// Egress is the hosts steps may reach.
	Egress []string
	// Usage records which results builds use, for collection.
	Usage *gc.Usage
	// Explanations say why a step runs again.
	Explanations *build.Explanations
	// Quotas are the operator's limits; Storage each organization's measured
	// registry storage, and Measure measures it when there's none yet.
	Quotas    *quota.Quotas
	Storage   *gc.Storage
	Measure   func(ctx context.Context, org string) (int64, error)
	Executors build.Executors
	Results   *results.Store
	Images    *build.RegistryImages
	Inputs    *build.SourceInputs
	Assembler *build.Assembler
}

type Server struct {
	cfg     Config
	jobs    jobs.Jobs
	flights build.Flights
}

func New(cfg Config) *Server { return &Server{cfg: cfg} }

var (
	orgRe  = regexp.MustCompile(`^[0-9a-f-]{36}$`)
	hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.Handle("POST /v0/validate", s.auth(s.validate))
	mux.Handle("POST /v0/orgs/{org}/sources/git", s.auth(s.fetchGit))
	mux.Handle("POST /v0/orgs/{org}/sources/archive", s.auth(s.putArchive))
	mux.Handle("POST /v0/orgs/{org}/builds", s.auth(s.build))
	mux.Handle("DELETE /v0/orgs/{org}/builds/{id}", s.auth(s.cancelBuild))
	mux.Handle("GET /v0/orgs/{org}/tool-caches", s.auth(s.toolCaches))
	mux.Handle("DELETE /v0/orgs/{org}/tool-caches/{name}", s.auth(s.evictToolCache))
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			fail(w, 401, "unauthenticated", "a bearer token is required")
			return
		}
		user, err := s.cfg.Review.Review(r.Context(), token)
		if err != nil || user != s.cfg.Caller {
			slog.Warn("refused a caller", "user", user, "error", err)
			fail(w, 401, "unauthenticated", "only bree-core may call this")
			return
		}
		if org := r.PathValue("org"); org != "" && !orgRe.MatchString(org) {
			fail(w, 400, "invalid", "invalid organization")
			return
		}
		next(w, r)
	})
}

type validation struct {
	Name     string         `json:"name"`
	Problems []spec.Problem `json:"problems"`
}

func (s *Server) validate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Environments map[string]string `json:"environments"`
	}
	if !decode(w, r, &req) {
		return
	}
	names := make([]string, 0, len(req.Environments))
	for n := range req.Environments {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []validation{}
	for _, n := range names {
		v := validation{Name: n, Problems: []spec.Problem{}}
		if !spec.ValidName(n) {
			v.Problems = append(v.Problems, spec.Problem{Message: "environment names use lowercase letters, digits and dashes (up to 40)"})
		}
		if _, ps := spec.Parse([]byte(req.Environments[n])); ps != nil {
			v.Problems = append(v.Problems, ps...)
		}
		out = append(out, v)
	}
	reply(w, 200, map[string]any{"environments": out})
}

type buildRequest struct {
	Environment string `json:"environment"`
	Tree        string `json:"tree"`
	Build       string `json:"build"`
	// Trusted builds write tool caches: the core sets it for the default branch.
	Trusted bool `json:"trusted"`
	// NoCache reruns every step; Rerun the steps named.
	NoCache bool     `json:"no_cache"`
	Rerun   []string `json:"rerun"`
	// ExecutorIdleSeconds keeps the organization's executors that long after
	// their last step; zero is the install's default.
	ExecutorIdleSeconds int `json:"executor_idle_seconds"`
}

// build runs one environment build and streams its events as NDJSON. The last
// event is "built" (with the image) or "failed".
func (s *Server) build(w http.ResponseWriter, r *http.Request) {
	var req buildRequest
	if !decode(w, r, &req) {
		return
	}
	org := r.PathValue("org")
	if !spec.ValidName(req.Environment) || !hashRe.MatchString(req.Tree) {
		fail(w, 400, "invalid", "environment and tree are required")
		return
	}

	dir, err := os.MkdirTemp(s.cfg.Work, "source-*")
	if err != nil {
		fail(w, 500, "internal", err.Error())
		return
	}
	if err := s.cfg.Store.Materialize(org, req.Tree, dir); err != nil {
		os.RemoveAll(dir)
		code := 500
		if errors.Is(err, source.ErrUnknown) {
			code = 404
		}
		fail(w, code, "invalid", err.Error())
		return
	}
	// The definition is read from the tree, so a build is a function of the tree alone.
	file := filepath.Join(dir, ".bree", "environments", req.Environment+".yml")
	text, err := os.ReadFile(file)
	if err != nil {
		os.RemoveAll(dir)
		fail(w, 422, "invalid", fmt.Sprintf("the source has no .bree/environments/%s.yml", req.Environment))
		return
	}
	def, problems := spec.Parse(text)
	if problems != nil {
		os.RemoveAll(dir)
		reply(w, 422, map[string]any{"error": "invalid", "message": "the definition has problems", "problems": problems})
		return
	}

	id := req.Build
	if id == "" {
		id = randomID()
	}
	job, started := s.jobs.Start(org, id, func(ctx context.Context, j *jobs.Job) {
		defer os.RemoveAll(dir)
		s.runBuild(ctx, org, req, def, dir, jobSink{j})
	})
	if !started {
		os.RemoveAll(dir)
	}
	after, _ := strconv.Atoi(r.URL.Query().Get("after"))

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(200)
	out := newEmitter(w)
	_, _ = job.Follow(r.Context(), after, func(e map[string]any) error {
		out.write(e)
		return nil
	})
}

// runBuild builds def, reporting to ev. It runs as a job: the request that
// started it may be gone.
func (s *Server) runBuild(ctx context.Context, org string, req buildRequest, def *spec.Definition, dir string, ev sink) {
	log := slog.With("org_id", org, "environment", req.Environment, "build_id", req.Build, "tree", req.Tree)
	log.Info("build started")
	failed := func(err error) {
		msg := err.Error()
		if errors.Is(err, context.Canceled) {
			msg = "the build was cancelled"
		}
		log.Warn("build failed", "error", msg)
		ev.emit(map[string]any{"event": "failed", "message": msg})
	}
	for _, name := range req.Rerun {
		if _, ok := def.Steps[name]; !ok {
			ev.emit(map[string]any{"event": "failed", "message": fmt.Sprintf("there's no step %q to rerun", name)})
			return
		}
	}
	if s.cfg.Engine != nil {
		if err := s.runEngine(ctx, org, req, def, ev); err != nil {
			failed(err)
			return
		}
		log.Info("build finished")
		return
	}
	serviceImages, err := s.copyImages(ctx, org, def, ev)
	if err != nil {
		failed(err)
		return
	}
	image, digest, err := s.run(ctx, org, req, def, dir, ev)
	if err != nil {
		failed(err)
		return
	}
	log.Info("build finished", "image", image)
	ev.emit(map[string]any{"event": "built", "image": image, "digest": digest, "runtime": def.Runtime(serviceImages)})
}

// cancelBuild stops a running build.
func (s *Server) cancelBuild(w http.ResponseWriter, r *http.Request) {
	if !s.jobs.Cancel(r.PathValue("org"), r.PathValue("id")) {
		fail(w, 404, "not_found", "no running build "+r.PathValue("id"))
		return
	}
	slog.Info("build cancelled", "org_id", r.PathValue("org"), "build_id", r.PathValue("id"))
	w.WriteHeader(http.StatusAccepted)
}

// copyImages copies each image service's image into the organization's
// registry, as a step named after the service.
func (s *Server) copyImages(ctx context.Context, org string, def *spec.Definition, ev sink) (map[string]string, error) {
	out := map[string]string{}
	for _, name := range sortedNames(def.Services) {
		svc := def.Services[name]
		if svc.Image == "" {
			continue
		}
		step := "service " + name
		started := time.Now()
		ev.emit(map[string]any{"event": "step", "step": step, "status": "running"})
		pull, cached, err := s.cfg.Images.Copy(ctx, org, svc.Image)
		if err != nil {
			ev.emit(map[string]any{"event": "step", "step": step, "status": "failed", "error": err.Error()})
			return nil, fmt.Errorf("service %s: %w", name, err)
		}
		if cached {
			ev.emit(map[string]any{"event": "step", "step": step, "status": "cached"})
		} else {
			ev.emit(map[string]any{"event": "step", "step": step, "status": "done", "seconds": time.Since(started).Seconds()})
		}
		out[name] = pull
	}
	return out, nil
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func (s *Server) run(ctx context.Context, org string, req buildRequest, def *spec.Definition, dir string, ev sink) (string, string, error) {
	c, err := client.New(ctx, s.cfg.BuildKit)
	if err != nil {
		return "", "", fmt.Errorf("connecting to BuildKit: %w", err)
	}
	defer c.Close()
	fsys, err := fsutil.NewFS(dir)
	if err != nil {
		return "", "", err
	}

	repo := fmt.Sprintf("orgs/%s/environments/%s", org, req.Environment)
	insecure := map[string]string{}
	if s.cfg.InsecureRegistries {
		insecure["registry.insecure"] = "true"
	}
	cacheAttrs := func(extra map[string]string) map[string]string {
		m := map[string]string{"ref": s.cfg.CachePrefix + "/" + repo + ":cache"}
		for k, v := range insecure {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	// A fixed creation time keeps the digest a function of content, so a cached
	// rebuild yields the same image and reuses its template and warm snapshot.
	push := map[string]string{"name": s.cfg.PushPrefix + "/" + repo + ":" + shortBuild(req.Build), "push": "true",
		"oci-mediatypes": "true", "source-date-epoch": "0"}
	for k, v := range insecure {
		push[k] = v
	}

	plan := compile.Plan{Definition: def, Scope: org + "/" + req.Environment, AgentLayer: s.cfg.AgentLayer}
	status := make(chan *client.SolveStatus)
	done := make(chan struct{})
	go func() {
		defer close(done)
		track(status, def, ev)
	}()
	resp, err := c.Build(ctx, client.SolveOpt{
		// BuildKit's client copies cache-import settings into this map.
		FrontendAttrs: map[string]string{},
		LocalMounts:   map[string]fsutil.FS{compile.SourceName: fsys},
		Exports:       []client.ExportEntry{{Type: client.ExporterImage, Attrs: push}},
		CacheExports:  []client.CacheOptionsEntry{{Type: "registry", Attrs: cacheAttrs(map[string]string{"mode": "max", "image-manifest": "true", "ignore-error": "true"})}},
		CacheImports:  []client.CacheOptionsEntry{{Type: "registry", Attrs: cacheAttrs(nil)}},
	}, "bree-builder", plan.Build, status)
	<-done
	if err != nil {
		return "", "", err
	}
	digest := resp.ExporterResponse["containerimage.digest"]
	if digest == "" {
		return "", "", errors.New("BuildKit returned no image digest")
	}
	return s.cfg.PullPrefix + "/" + repo + "@" + digest, digest, nil
}

func shortBuild(id string) string {
	id = strings.ReplaceAll(id, "-", "")
	if id == "" {
		return "latest"
	}
	if len(id) > 32 {
		id = id[:32]
	}
	return id
}

// track turns BuildKit's progress into step events, with each step's output.
func track(status <-chan *client.SolveStatus, def *spec.Definition, ev sink) {
	steps := map[string]string{}
	for name := range def.Steps {
		steps[compile.StepVertex(name)] = name
	}
	vertexStep := map[string]string{}
	started := map[string]time.Time{}
	finished := map[string]bool{}
	for s := range status {
		for _, v := range s.Vertexes {
			name, ok := steps[v.Name]
			if !ok {
				continue
			}
			vertexStep[v.Digest.String()] = name
			switch {
			case finished[name]:
			case v.Cached:
				finished[name] = true
				ev.emit(map[string]any{"event": "step", "step": name, "status": "cached"})
			case v.Error != "":
				finished[name] = true
				ev.emit(map[string]any{"event": "step", "step": name, "status": "failed", "error": v.Error})
			case v.Completed != nil && v.Started != nil:
				finished[name] = true
				ev.emit(map[string]any{"event": "step", "step": name, "status": "done", "seconds": v.Completed.Sub(*v.Started).Seconds()})
			case v.Started != nil && started[name].IsZero():
				started[name] = *v.Started
				ev.emit(map[string]any{"event": "step", "step": name, "status": "running"})
			}
		}
		for _, l := range s.Logs {
			if name, ok := vertexStep[l.Vertex.String()]; ok {
				for _, line := range strings.Split(strings.TrimRight(string(l.Data), "\n"), "\n") {
					ev.emit(map[string]any{"event": "log", "step": name, "line": line})
				}
			}
		}
	}
}

// sink receives a build's events.
type sink interface{ emit(map[string]any) }

// jobSink records events in a build's job, stamped with their time.
type jobSink struct{ j *jobs.Job }

func (s jobSink) emit(v map[string]any) {
	v["at"] = time.Now().UTC().Format(time.RFC3339Nano)
	s.j.Emit(v)
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// emitter writes NDJSON events. Steps run concurrently, so writes are serialized.
type emitter struct {
	mu sync.Mutex
	w  http.ResponseWriter
	f  http.Flusher
}

func newEmitter(w http.ResponseWriter) *emitter {
	f, _ := w.(http.Flusher)
	return &emitter{w: w, f: f}
}

func (e *emitter) emit(v map[string]any) {
	v["at"] = time.Now().UTC().Format(time.RFC3339Nano)
	e.write(v)
}

// write writes an event as it is.
func (e *emitter) write(v map[string]any) {
	b, _ := json.Marshal(v)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.w.Write(append(b, '\n'))
	if e.f != nil {
		e.f.Flush()
	}
}

// fetchGit stores a repository's ref as a tree. Any git provider works: the
// credential is the core's, minted for this fetch, and never logged or kept.
func (s *Server) fetchGit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL        string                `json:"url"`
		Ref        string                `json:"ref"`
		Credential *gitsource.Credential `json:"credential"`
	}
	if !decode(w, r, &req) {
		return
	}
	org := r.PathValue("org")
	log := slog.With("org_id", org, "url", req.URL, "ref", req.Ref)
	res, err := s.cfg.Git.Fetch(r.Context(), org, req.URL, req.Ref, req.Credential)
	switch {
	case errors.Is(err, gitsource.ErrNotFound):
		fail(w, 404, "not_found", err.Error())
	case err != nil:
		log.Warn("git fetch failed", "error", err)
		fail(w, 422, "fetch_failed", err.Error())
	default:
		digests, err := s.digests(org, res.Tree)
		if err != nil {
			log.Warn("digesting environments failed", "error", err)
			fail(w, 500, "internal", err.Error())
			return
		}
		log.Info("git fetched", "commit", res.Commit, "tree", res.Tree)
		reply(w, 200, map[string]any{"tree": res.Tree, "commit": res.Commit, "ref": res.Ref,
			"environments": res.Environments, "digests": digests})
	}
}

// MaxArchive is the largest source archive accepted, compressed.
const MaxArchive = 1 << 30

// putArchive stores a gzipped tar of a workspace's files as a tree (ADR 0022).
func (s *Server) putArchive(w http.ResponseWriter, r *http.Request) {
	org := r.PathValue("org")
	tree, err := s.cfg.Store.PutArchive(org, http.MaxBytesReader(w, r.Body, MaxArchive))
	if err != nil {
		fail(w, 422, "invalid", err.Error())
		return
	}
	digests, err := s.digests(org, tree)
	if err != nil {
		fail(w, 500, "internal", err.Error())
		return
	}
	names := make([]string, 0, len(digests))
	for n := range digests {
		names = append(names, n)
	}
	sort.Strings(names)
	slog.Info("archive stored", "org_id", org, "tree", tree)
	reply(w, 200, map[string]any{"tree": tree, "environments": names, "digests": digests})
}

// digests names each environment a stored tree defines by what it's built from.
func (s *Server) digests(org, tree string) (map[string]string, error) {
	entries, err := s.cfg.Store.Entries(org, tree)
	if err != nil {
		return nil, err
	}
	return digest.Environments(entries, s.cfg.AgentLayer, func(hash string) ([]byte, error) {
		return s.cfg.Store.ReadBlob(org, hash)
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(v); err != nil {
		fail(w, 400, "invalid", "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, kind, message string) {
	reply(w, code, map[string]string{"error": kind, "message": message})
}

// runEngine builds on executors: every step by key, then the environment's
// image from their layers, and emits "built" (ADR 0023).
func (s *Server) runEngine(ctx context.Context, org string, req buildRequest, def *spec.Definition, ev sink) error {
	e := s.cfg.Engine
	if idler, ok := e.Executors.(interface {
		SetIdle(org string, d time.Duration)
	}); ok {
		idler.SetIdle(org, time.Duration(req.ExecutorIdleSeconds)*time.Second)
	}
	if err := e.checkRegistry(ctx, org); err != nil {
		return err
	}
	entries, err := s.cfg.Store.Entries(org, req.Tree)
	if err != nil {
		return err
	}
	for _, name := range sortedNames(def.Steps) {
		if len(def.Steps[name].Caches) > 0 {
			ev.emit(map[string]any{"event": "log", "step": name, "line": "[bree] caches aren't supported on executors yet; the step runs without them"})
		}
	}
	blog := slog.With("org_id", org, "environment", req.Environment, "build_id", req.Build, "tree", req.Tree)
	b := &build.Build{
		Environment: req.Environment, Explanations: e.Explanations,
		Org: org, Def: def, Entries: entries, Images: e.Images, Inputs: e.Inputs, Results: e.results(), Executors: e.Executors,
		ToolCaches: e.Results, Trusted: req.Trusted, Egress: e.Egress,
		NoCache: req.NoCache, Rerun: setOf(req.Rerun), Flights: &s.flights,
		Events: func(be build.Event) {
			switch be.Kind {
			case "started":
				ev.emit(map[string]any{"event": "step", "step": be.Step, "status": "running"})
			case "cached":
				blog.Info("step finished", "step", be.Step, "key", be.Key, "status", "cached")
				ev.emit(map[string]any{"event": "step", "step": be.Step, "status": "cached"})
			case "why":
				blog.Info("step runs", "step", be.Step, "why", be.Log)
				ev.emit(map[string]any{"event": "log", "step": be.Step, "line": "[bree] runs because " + be.Log})
			case "done":
				blog.Info("step finished", "step", be.Step, "key", be.Key, "status", "ran", "seconds", be.Seconds, "waited_seconds", be.Waited, "attempts", be.Attempts)
				ev.emit(map[string]any{"event": "step", "step": be.Step, "status": "done", "seconds": be.Seconds})
			case "failed":
				msg := be.Error
				if msg == "" {
					msg = fmt.Sprintf("exited %d", be.Exit)
				}
				blog.Info("step finished", "step", be.Step, "key", be.Key, "status", "failed", "error", msg)
				ev.emit(map[string]any{"event": "step", "step": be.Step, "status": "failed", "error": msg})
			case "log":
				blog.Info("step output", "step", be.Step, "line", be.Log)
				ev.emit(map[string]any{"event": "log", "step": be.Step, "line": be.Log})
			case "audit":
				ev.emit(map[string]any{"event": "audit", "step": be.Step, "action": be.Action, "data": be.Data})
			}
		},
	}
	out, err := b.Run(ctx)
	if err != nil {
		return err
	}

	var extra []steplayer
	if def.Warm != nil && len(def.Warm.Inputs) > 0 {
		visible, _, err := build.MatchInputs(def.Warm.Inputs, entries)
		if err != nil {
			return fmt.Errorf("warm inputs: %w", err)
		}
		l, err := e.Inputs.Layer(ctx, org, visible)
		if err != nil {
			return fmt.Errorf("warm inputs: %w", err)
		}
		if l != nil {
			extra = append(extra, *l)
		}
	}
	if s.cfg.AgentLayer != "" {
		agent, err := e.Images.Resolve(ctx, org, s.cfg.AgentLayer)
		if err != nil {
			return fmt.Errorf("agent layer: %w", err)
		}
		extra = append(extra, agent.Layers...)
	}
	raw, err := e.Assembler.BaseConfig(ctx, out.Base)
	if err != nil {
		return fmt.Errorf("base config: %w", err)
	}
	config, err := compile.Plan{Definition: def, AgentLayer: s.cfg.AgentLayer}.Config(raw)
	if err != nil {
		return err
	}
	services := map[string]build.Image{}
	dataPaths := map[string]string{}
	for _, name := range sortedNames(def.Services) {
		svc := def.Services[name]
		if svc.Image == "" {
			continue
		}
		img, err := e.Images.Resolve(ctx, org, svc.Image)
		if err != nil {
			return fmt.Errorf("service %s: %w", name, err)
		}
		services[name] = img
		dataPaths[name] = svc.Data
	}
	a, err := e.Assembler.Environment(ctx, org, req.Environment, shortBuild(req.Build), out, def.WarmNeeds(), extra, config, services, dataPaths)
	if err != nil {
		return err
	}
	ev.emit(map[string]any{"event": "built", "image": a.Image, "digest": a.Digest, "runtime": def.Runtime(a.Services)})
	return nil
}

type steplayer = step.Layer

func setOf(names []string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

// toolCaches lists the organization's tool caches.
func (s *Server) toolCaches(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Engine == nil {
		fail(w, 409, "unsupported", "tool caches need the executors engine")
		return
	}
	caches, err := s.cfg.Engine.Results.ToolCaches(r.Context(), r.PathValue("org"))
	if err != nil {
		fail(w, 502, "registry", err.Error())
		return
	}
	type cache struct {
		Name    string    `json:"name"`
		Layers  int       `json:"layers"`
		Bytes   int64     `json:"bytes"`
		Created time.Time `json:"created"`
	}
	out := []cache{}
	for _, c := range caches {
		var n int64
		for _, l := range c.Layers {
			n += l.Size
		}
		out = append(out, cache{Name: c.Name, Layers: len(c.Layers), Bytes: n, Created: c.Created})
	}
	reply(w, 200, map[string]any{"tool_caches": out})
}

// evictToolCache empties a tool cache.
func (s *Server) evictToolCache(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Engine == nil {
		fail(w, 409, "unsupported", "tool caches need the executors engine")
		return
	}
	name := r.PathValue("name")
	if !spec.ValidName(name) {
		fail(w, 400, "invalid", "invalid tool cache name")
		return
	}
	if err := s.cfg.Engine.Results.EvictToolCache(r.Context(), r.PathValue("org"), name); err != nil {
		fail(w, 502, "registry", err.Error())
		return
	}
	slog.Info("tool cache evicted", "org_id", r.PathValue("org"), "tool_cache", name)
	w.WriteHeader(http.StatusNoContent)
}

// checkRegistry refuses a build when the organization's registry storage is
// at its quota.
func (e *Engine) checkRegistry(ctx context.Context, org string) error {
	l, err := e.Quotas.For(org)
	if err != nil {
		return err
	}
	limit, err := l.RegistryBytes()
	if err != nil || limit == 0 {
		return err
	}
	used, ok := e.Storage.Get(org)
	if !ok {
		b, err := e.Measure(ctx, org)
		if err != nil {
			return fmt.Errorf("measuring registry storage for its quota: %w", err)
		}
		if err := e.Storage.Set(org, b); err != nil {
			return err
		}
		used = gc.Measured{Bytes: b, At: time.Now()}
	}
	if used.Bytes < limit {
		return nil
	}
	slog.Warn("build refused: registry quota", "org_id", org, "bytes", used.Bytes, "quota", limit)
	return fmt.Errorf("the organization's registry storage is at its quota (%s of %s, measured %s): results no build uses are deleted after the retention period, evicting tool caches frees space, or the install's operator can raise the quota",
		quota.Size(used.Bytes), quota.Size(limit), used.At.UTC().Format(time.RFC3339))
}
