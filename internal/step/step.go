// Package step runs one build step on an executor (ADR 0023): mount its
// layers, start its services and its container, run its command, stop
// everything gracefully, and capture what it changed as layers.
package step

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/benjaminwood/bree-builder/internal/cache"
	"github.com/benjaminwood/bree-builder/internal/egress"
	"github.com/benjaminwood/bree-builder/internal/layer"
	"github.com/benjaminwood/bree-builder/internal/overlay"
	"github.com/benjaminwood/bree-builder/internal/sandbox"
	"github.com/benjaminwood/bree-builder/internal/stepnet"
	"github.com/moby/patternmatcher"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/vishvananda/netns"
)

// Layer is a layer in the organization's registry.
type Layer struct {
	DiffID string `json:"diff_id"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	// Content identifies the files regardless of their times, for keys.
	Content string `json:"content,omitempty"`
}

// ID is what keys use: the content, or the diff ID of a layer without one.
func (l Layer) ID() string {
	if l.Content != "" {
		return l.Content
	}
	return l.DiffID
}

// Blobs is where layers live: the organization's registry.
type Blobs interface {
	Open(ctx context.Context, org, digest string) (io.ReadCloser, error)
	// Push uploads the gzipped layer at path.
	Push(ctx context.Context, org string, l Layer, path string) error
}

// Service runs beside a step's command: an image service in its own
// container, or a command service in the step's.
type Service struct {
	Name string `json:"name"`

	// Image services: the image's layers, bottom first, and its process.
	Image      []Layer  `json:"image,omitempty"`
	Args       []string `json:"args,omitempty"`
	Env        []string `json:"env,omitempty"`
	Cwd        string   `json:"cwd,omitempty"`
	UID        uint32   `json:"uid,omitempty"`
	GID        uint32   `json:"gid,omitempty"`
	StopSignal string   `json:"stop_signal,omitempty"`
	// DataPath is the image service's data directory, kept as a layer.
	DataPath string `json:"data_path,omitempty"`
	// Data are the layers the data directory starts from, bottom first.
	Data         []Layer  `json:"data,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`

	// Command services: a script run in the step's container.
	Run string `json:"run,omitempty"`

	// Ready is a script that exits 0 once the service is ready: run in the
	// service's own container for image services.
	Ready        string        `json:"ready,omitempty"`
	ReadyTimeout time.Duration `json:"ready_timeout,omitempty"`
	// Port is ready once it accepts connections on the step's address.
	Port int `json:"port,omitempty"`
}

func (s Service) image() bool { return len(s.Image) > 0 }

// Request is one step to run.
type Request struct {
	Org string `json:"org"`
	ID  string `json:"id"`
	// Layers make the root file system, bottom first.
	Layers   []Layer   `json:"layers"`
	Run      string    `json:"run"`
	Env      []string  `json:"env,omitempty"`
	Cwd      string    `json:"cwd,omitempty"`
	Services []Service `json:"services,omitempty"`
	// Exclude leaves paths, relative to /, out of the step's layer.
	Exclude       []string      `json:"exclude,omitempty"`
	CPUMillicores int64         `json:"cpu_millicores,omitempty"`
	MemoryBytes   int64         `json:"memory_bytes,omitempty"`
	Timeout       time.Duration `json:"timeout,omitempty"`
	Grace         time.Duration `json:"grace,omitempty"`
	// Offline steps get loopback only.
	Offline bool `json:"offline,omitempty"`
	// Egress is the hosts the step may reach on ports 80 and 443. Empty
	// allows none.
	Egress []string `json:"egress,omitempty"`
	// Secrets are mounted in the step's container (ADR 0025).
	Secrets []Secret `json:"secrets,omitempty"`
	// Credentials are added to the step's HTTPS requests to their hosts.
	Credentials []egress.Credential `json:"credentials,omitempty"`
}

// Result is how a step ended and what it left.
type Result struct {
	Exit int `json:"exit"`
	// Layer is what the step changed; nil when it failed or changed nothing.
	Layer *Layer `json:"layer,omitempty"`
	// Data are the image services' data layers, by service, when changed.
	Data     map[string]*Layer `json:"data,omitempty"`
	Duration time.Duration     `json:"duration"`
	// Egress summarizes the connections the step made, for the audit log.
	Egress []egress.Summary `json:"egress,omitempty"`
}

// Paths never kept in a step's layer: run-time state and mount points.
var alwaysExcluded = []string{"tmp", "var/tmp", "run", "dev", "proc", "sys", ".bree", "etc/resolv.conf"}

// Runner runs steps on this executor.
type Runner struct {
	Cache     *cache.Cache
	Runtime   *sandbox.Runtime
	Net       *stepnet.Pool
	Blobs     Blobs
	Work      string
	Init      string
	UserXattr bool
	Whiteouts layer.Whiteouts
	// Resolv is mounted as each container's /etc/resolv.conf.
	Resolv string
	// Proxy applies steps' egress policies.
	Proxy *egress.Proxy
}

type run struct {
	r        *Runner
	netns    string
	session  *egress.Session
	req      Request
	dir      string
	log      io.Writer
	mask     *masker
	releases []func()
	mounts   []string
}

// Run runs req, writing its output and its services' to log.
func (r *Runner) Run(ctx context.Context, req Request, log io.Writer) (res Result, err error) {
	if req.Org == "" || req.ID == "" || strings.ContainsAny(req.ID, "/.") {
		return Result{}, fmt.Errorf("bad step %q", req.ID)
	}
	started := time.Now()
	dir := filepath.Join(r.Work, "steps", req.ID)
	if err := os.RemoveAll(dir); err != nil {
		return Result{}, err
	}
	x := &run{r: r, req: req, dir: dir}
	x.mask = &masker{w: log, needles: x.needles()}
	x.log = &lockedWriter{w: x.mask}
	defer x.cleanup()
	res, err = x.run(ctx)
	res.Duration = time.Since(started)
	if x.session != nil {
		res.Egress = x.session.Summaries()
	}
	return res, err
}

func (x *run) logf(format string, args ...any) {
	fmt.Fprintf(x.log, "[bree] "+format+"\n", args...)
}

func (x *run) cleanup() {
	for i := len(x.mounts) - 1; i >= 0; i-- {
		_ = overlay.Unmount(x.mounts[i])
	}
	for _, release := range x.releases {
		release()
	}
	_ = os.RemoveAll(x.dir)
}

// fetchers is how many layers a step fetches at once.
const fetchers = 4

// lowers fetches layers into the cache and returns their directories,
// topmost first, as overlay wants them.
func (x *run) lowers(ctx context.Context, layers []Layer) ([]string, error) {
	dirs := make([]string, len(layers))
	var mu sync.Mutex
	var first error
	sem := make(chan struct{}, fetchers)
	var wg sync.WaitGroup
	for i, l := range layers {
		wg.Add(1)
		go func(i int, l Layer) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			dir, release, err := x.r.Cache.Get(ctx, x.req.Org, l.DiffID, func(ctx context.Context) (io.ReadCloser, error) {
				return x.r.Blobs.Open(ctx, x.req.Org, l.Digest)
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if first == nil {
					first = fmt.Errorf("%w (blob %s, %d bytes)", err, l.Digest, l.Size)
				}
				return
			}
			x.releases = append(x.releases, release)
			dirs[len(layers)-1-i] = dir
		}(i, l)
	}
	wg.Wait()
	if first != nil {
		return nil, first
	}
	return dirs, nil
}

// mount makes an overlay of layers with a fresh writable layer named name.
func (x *run) mount(ctx context.Context, name string, layers []Layer) (merged, upper string, err error) {
	return x.mountSub(ctx, name, layers, "")
}

// mountSub is mount of the directory sub within each layer.
func (x *run) mountSub(ctx context.Context, name string, layers []Layer, sub string) (merged, upper string, err error) {
	lowers, err := x.lowers(ctx, layers)
	if err != nil {
		return "", "", err
	}
	if sub != "" {
		for i, l := range lowers {
			lowers[i] = filepath.Join(l, filepath.Clean("/"+sub))
			if fi, err := os.Lstat(lowers[i]); err != nil || !fi.IsDir() {
				return "", "", fmt.Errorf("layer %s has no directory %s", l, sub)
			}
		}
	}
	base := filepath.Join(x.dir, name)
	upper, work, merged := filepath.Join(base, "upper"), filepath.Join(base, "work"), filepath.Join(base, "merged")
	for _, d := range []string{upper, work, merged} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", "", err
		}
	}
	if len(lowers) == 0 {
		empty := filepath.Join(base, "empty")
		if err := os.Mkdir(empty, 0o755); err != nil {
			return "", "", err
		}
		lowers = []string{empty}
	}
	if err := overlay.MountAt(overlay.Mount{Lowers: lowers, Upper: upper, Work: work, UserXattr: x.r.UserXattr}, merged); err != nil {
		return "", "", err
	}
	x.mounts = append(x.mounts, merged)
	return merged, upper, nil
}

type imageService struct {
	svc       Service
	c         *sandbox.Container
	dataUpper string
}

func (x *run) run(ctx context.Context) (Result, error) {
	req := x.req
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	grace := req.Grace
	if grace == 0 {
		grace = 10 * time.Second
	}

	x.logf("preparing %d layers", len(req.Layers))
	rootfs, upper, err := x.mount(ctx, "rootfs", req.Layers)
	if err != nil {
		return Result{}, fmt.Errorf("root file system: %w", err)
	}
	create := x.r.Net.Create
	if req.Offline {
		create = x.r.Net.CreateOffline
	}
	n, err := create(req.ID)
	if err != nil {
		return Result{}, fmt.Errorf("network: %w", err)
	}
	defer n.Close()
	x.netns = n.Path
	mounts := []specs.Mount{}
	if x.r.Resolv != "" {
		mounts = append(mounts, specs.Mount{Destination: "/etc/resolv.conf", Type: "bind", Source: x.r.Resolv, Options: []string{"rbind", "ro"}})
	}
	// The step's own mounts: image services get neither its secrets nor its CA.
	stepMounts := append([]specs.Mount{}, mounts...)
	env := req.Env
	if x.r.Proxy != nil && !req.Offline {
		x.session = &egress.Session{Org: req.Org, Step: req.ID, Policy: req.Egress, Credentials: req.Credentials, Log: func(line string) { fmt.Fprintln(x.log, line) }}
		if len(req.Credentials) > 0 {
			if x.session.CA, err = egress.NewCA(req.ID); err != nil {
				return Result{}, fmt.Errorf("the step's egress CA: %w", err)
			}
			m, caEnv, err := x.trustCA(rootfs, x.session.CA)
			if err != nil {
				return Result{}, fmt.Errorf("the step's egress CA: %w", err)
			}
			stepMounts = append(stepMounts, *m)
			env = withEnv(env, caEnv...)
		}
		x.r.Proxy.Register(n.Addr, x.session)
		defer x.r.Proxy.Unregister(n.Addr)
	}
	secrets, err := x.mountSecrets()
	if err != nil {
		return Result{}, err
	}
	if secrets != nil {
		stepMounts = append(stepMounts, *secrets)
		x.logf("secrets in %s: %s", SecretsDir, secretNames(req.Secrets))
	}
	stepC, err := x.r.Runtime.Start(ctx, sandbox.Config{
		ID: req.ID, Rootfs: rootfs, Hostname: "bree", NetNS: n.Path, InitBinary: x.r.Init,
		Env: env, Cwd: req.Cwd, Mounts: stepMounts,
		CPUMillicores: req.CPUMillicores, MemoryBytes: req.MemoryBytes, Pids: 32768,
	}, nil, nil)
	if err != nil {
		return Result{}, err
	}
	stepStopped := false
	defer func() {
		if !stepStopped {
			_ = stepC.Stop(context.Background(), 0)
		}
	}()

	var images []*imageService
	var commands []*sandbox.Proc
	stopAll := func() error {
		var errs []error
		for i := len(commands) - 1; i >= 0; i-- {
			commands[i].Stop(grace)
		}
		commands = nil
		if !stepStopped {
			errs = append(errs, stepC.Stop(context.Background(), grace))
			stepStopped = true
		}
		for i := len(images) - 1; i >= 0; i-- {
			s := images[i]
			if s.c != nil {
				errs = append(errs, s.c.StopWith(context.Background(), s.svc.StopSignal, grace))
				s.c = nil
			}
		}
		return errors.Join(errs...)
	}
	defer func() { _ = stopAll() }()

	for _, svc := range req.Services {
		if svc.image() {
			s, err := x.startImage(ctx, svc, n.Path, mounts)
			if s != nil {
				images = append(images, s)
			}
			if err != nil {
				return Result{}, err
			}
			continue
		}
		x.logf("starting %s", svc.Name)
		p, err := stepC.Exec(sandbox.Process{Args: []string{"/bin/sh", "-c", svc.Run}, Env: env, Cwd: req.Cwd}, prefixed(x.log, svc.Name), prefixed(x.log, svc.Name))
		if err != nil {
			return Result{}, fmt.Errorf("starting %s: %w", svc.Name, err)
		}
		commands = append(commands, p)
		if err := x.ready(ctx, svc, stepC, p.Done()); err != nil {
			return Result{}, err
		}
	}

	x.logf("running")
	out := prefixed(x.log, "step")
	exit, err := stepC.Run(ctx, sandbox.Process{Args: []string{"/bin/sh", "-e", "-c", req.Run}, Env: env, Cwd: req.Cwd}, out, out)
	out.flush()
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return Result{}, err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		x.logf("timed out after %s", req.Timeout)
		exit = 124
	}
	x.logf("exited %d; stopping services", exit)
	if err := stopAll(); err != nil {
		x.logf("stopping: %v", err)
	}
	if exit != 0 {
		return Result{Exit: exit}, nil
	}
	if name := x.mask.printed(); name != "" {
		return Result{}, fmt.Errorf("%w: it printed %s (masked in its log), so its result isn't kept", ErrLeak, name)
	}

	res := Result{Exit: 0, Data: map[string]*Layer{}}
	// Unmount before capturing, so the writable layers are quiescent.
	for _, m := range x.mounts {
		if err := overlay.Unmount(m); err != nil {
			return Result{}, fmt.Errorf("unmounting %s: %w", m, err)
		}
	}
	x.mounts = nil

	l, err := x.capture(context.Background(), "rootfs", upper, append(append([]string{}, alwaysExcluded...), req.Exclude...))
	if err != nil {
		return Result{}, fmt.Errorf("capturing the step's layer: %w", err)
	}
	res.Layer = l
	for _, s := range images {
		if s.svc.DataPath == "" {
			continue
		}
		l, err := x.captureAt(context.Background(), "data-"+s.svc.Name, s.dataUpper, nil, s.svc.DataPath)
		if err != nil {
			return Result{}, fmt.Errorf("capturing %s's data: %w", s.svc.Name, err)
		}
		res.Data[s.svc.Name] = l
	}
	return res, nil
}

// startImage starts an image service in its own container in the step's
// network namespace, its data directory an overlay of its data layers.
func (x *run) startImage(ctx context.Context, svc Service, netns string, mounts []specs.Mount) (*imageService, error) {
	x.logf("starting %s", svc.Name)
	rootfs, _, err := x.mount(ctx, "svc-"+svc.Name, svc.Image)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", svc.Name, err)
	}
	s := &imageService{svc: svc}
	ms := append([]specs.Mount{}, mounts...)
	if svc.DataPath != "" {
		data, upper, err := x.mountSub(ctx, "data-"+svc.Name, svc.Data, svc.DataPath)
		if err != nil {
			return nil, fmt.Errorf("%s's data: %w", svc.Name, err)
		}
		s.dataUpper = upper
		ms = append(ms, specs.Mount{Destination: svc.DataPath, Type: "bind", Source: data, Options: []string{"rbind", "rw"}})
	}
	c, err := x.r.Runtime.Start(ctx, sandbox.Config{
		ID: x.req.ID + "-" + svc.Name, Rootfs: rootfs, Hostname: "bree", NetNS: netns,
		Args: svc.Args, Env: svc.Env, Cwd: svc.Cwd, UID: svc.UID, GID: svc.GID,
		Mounts: ms, Capabilities: svc.Capabilities, Pids: 32768,
	}, prefixed(x.log, svc.Name), prefixed(x.log, svc.Name))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", svc.Name, err)
	}
	s.c = c
	return s, x.ready(ctx, svc, c, c.Done())
}

// ready runs a service's ready check in c until it passes, the service
// exits, or the check times out.
func (x *run) ready(ctx context.Context, svc Service, c *sandbox.Container, exited <-chan struct{}) error {
	if svc.Ready == "" && svc.Port == 0 {
		return nil
	}
	timeout := svc.ReadyTimeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-exited:
			return fmt.Errorf("%s stopped before it was ready", svc.Name)
		default:
		}
		var ok bool
		if svc.Ready != "" {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			code, _, err := c.ExecIn(cctx, sandbox.Process{Args: []string{"/bin/sh", "-c", svc.Ready}, Env: append(append([]string{}, x.req.Env...), svc.Env...)})
			cancel()
			ok = err == nil && code == 0
		} else {
			ok = dialIn(x.netns, svc.Port) == nil
		}
		if ok {
			x.logf("%s is ready", svc.Name)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s wasn't ready after %s", svc.Name, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// capture turns a writable layer into a layer in the registry and the cache.
// It returns nil when nothing changed.
func (x *run) capture(ctx context.Context, name, upper string, exclude []string) (*Layer, error) {
	return x.captureAt(ctx, name, upper, exclude, "")
}

// captureAt is capture with the layer's tree under prefix.
func (x *run) captureAt(ctx context.Context, name, upper string, exclude []string, prefix string) (*Layer, error) {
	path := filepath.Join(x.dir, name+".tar.gz")
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	c, err := layer.Capture(upper, layer.CaptureOptions{Whiteouts: x.r.Whiteouts, Exclude: exclude, Prefix: prefix}, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if c.Empty {
		return nil, nil
	}
	if secret, err := scanLayer(path, x.scanned()); err != nil {
		return nil, fmt.Errorf("checking %s for secrets: %w", name, err)
	} else if secret != "" {
		return nil, fmt.Errorf("%w: %s holds %s, so the step's result isn't kept", ErrLeak, layerName(name), secret)
	}
	l := &Layer{DiffID: c.DiffID, Digest: c.Digest, Size: c.Size, Content: c.ContentID}
	if err := x.r.Blobs.Push(ctx, x.req.Org, *l, path); err != nil {
		return nil, fmt.Errorf("pushing layer: %w", err)
	}
	if err := removeExcluded(upper, exclude); err != nil {
		return nil, err
	}
	adopt := upper
	if prefix != "" {
		// The cached layer holds the tree under its prefix, as extracting it would.
		staged := filepath.Join(x.dir, name+".adopt")
		dest := filepath.Join(staged, filepath.Clean("/"+prefix))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		if err := os.Rename(upper, dest); err != nil {
			return nil, err
		}
		adopt = staged
	}
	if err := x.r.Cache.Adopt(x.req.Org, c.DiffID, adopt, c.Size); err != nil {
		x.logf("keeping %s locally: %v", name, err)
	}
	x.logf("captured %s: %s (%d bytes, %d entries)", name, c.DiffID, c.Size, c.Entries)
	return l, nil
}

func layerName(name string) string {
	if d, ok := strings.CutPrefix(name, "data-"); ok {
		return d + "'s data"
	}
	return "its layer"
}

func secretNames(secrets []Secret) string {
	names := make([]string, len(secrets))
	for i, s := range secrets {
		names[i] = s.Name
	}
	return strings.Join(names, ", ")
}

// removeExcluded deletes what Capture left out, so the directory matches its
// layer when it's adopted into the cache.
func removeExcluded(root string, patterns []string) error {
	if len(patterns) == 0 {
		return nil
	}
	pm, err := patternmatcher.New(patterns)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		match, err := pm.MatchesOrParentMatches(rel)
		if err != nil {
			return err
		}
		if match {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
		}
		return nil
	})
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w == nil {
		return len(p), nil
	}
	return l.w.Write(p)
}

// prefixed writes each line to w prefixed with [name].
func prefixed(w io.Writer, name string) *prefixWriter {
	return &prefixWriter{w: w, prefix: "[" + name + "] "}
}

// flush writes a last line that has no newline.
func (p *prefixWriter) flush() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.partial) > 0 {
		_, _ = p.w.Write(append(append([]byte(p.prefix), p.partial...), '\n'))
		p.partial = nil
	}
}

type prefixWriter struct {
	w       io.Writer
	prefix  string
	partial []byte
	mu      sync.Mutex
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.partial = append(p.partial, b...)
	for {
		i := strings.IndexByte(string(p.partial), '\n')
		if i < 0 {
			break
		}
		if _, err := p.w.Write(append([]byte(p.prefix), p.partial[:i+1]...)); err != nil {
			return 0, err
		}
		p.partial = p.partial[i+1:]
	}
	return len(b), nil
}

// dialIn connects to port on localhost inside the network namespace at path,
// where services listening only on 127.0.0.1 are reachable.
func dialIn(path string, port int) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		target, err := netns.GetFromPath(path)
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer target.Close()
		orig, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer orig.Close()
		if err := netns.Set(target); err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), time.Second)
		if err == nil {
			conn.Close()
		}
		// A thread that can't return to its namespace is never reused.
		if netns.Set(orig) == nil {
			runtime.UnlockOSThread()
		}
		errc <- err
	}()
	return <-errc
}
