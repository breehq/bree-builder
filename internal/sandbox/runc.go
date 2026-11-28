package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// Runtime runs containers with runc.
type Runtime struct {
	// Binary is runc's path.
	Binary string
	// State is runc's state directory, and Bundles where specs are written.
	State, Bundles string
}

func (r *Runtime) runc(args ...string) *exec.Cmd {
	return exec.Command(r.Binary, append([]string{"--root", r.State}, args...)...)
}

// Container is a running container.
type Container struct {
	ID     string
	rt     *Runtime
	bundle string
	first  *Proc
}

// Start creates and starts a container from cfg, its first process's output
// going to stdout and stderr, and returns once it runs.
func (r *Runtime) Start(ctx context.Context, cfg Config, stdout, stderr io.Writer) (*Container, error) {
	spec, err := cfg.Spec()
	if err != nil {
		return nil, err
	}
	bundle := filepath.Join(r.Bundles, cfg.ID)
	if err := os.MkdirAll(bundle, 0o700); err != nil {
		return nil, err
	}
	data, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), data, 0o600); err != nil {
		return nil, err
	}
	c := &Container{ID: cfg.ID, rt: r, bundle: bundle}
	cmd := r.runc("run", "--bundle", bundle, cfg.ID)
	c.first, err = start(cmd, stdout, stderr)
	if err != nil {
		os.RemoveAll(bundle)
		return nil, fmt.Errorf("starting container %s: %w", cfg.ID, err)
	}
	if err := c.waitRunning(ctx); err != nil {
		_ = c.Stop(context.Background(), 0)
		return nil, err
	}
	return c, nil
}

func (c *Container) waitRunning(ctx context.Context) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case <-c.first.done:
			return fmt.Errorf("container %s exited at start (%d): %s", c.ID, c.first.code, c.first.tail())
		default:
		}
		out, err := c.rt.runc("state", c.ID).Output()
		if err == nil {
			var st struct{ Status string }
			if json.Unmarshal(out, &st) == nil && st.Status == "running" {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("container %s didn't start", c.ID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// ExecIn runs p in the container and returns its exit code, giving up at
// ctx's deadline.
func (c *Container) ExecIn(ctx context.Context, p Process) (int, string, error) {
	var out bytes.Buffer
	code, err := c.Run(ctx, p, &out, &out)
	return code, out.String(), err
}

// Process is a process to run in a container.
type Process struct {
	Args     []string
	Env      []string
	Cwd      string
	UID, GID uint32
}

// Exec starts p in the container.
func (c *Container) Exec(p Process, stdout, stderr io.Writer) (*Proc, error) {
	f, err := os.CreateTemp(c.bundle, "process-*.json")
	if err != nil {
		return nil, err
	}
	cwd := p.Cwd
	if cwd == "" {
		cwd = "/"
	}
	caps := capabilities(nil)
	err = json.NewEncoder(f).Encode(specs.Process{
		Args: p.Args, Env: p.Env, Cwd: cwd,
		User:         specs.User{UID: p.UID, GID: p.GID},
		Capabilities: &specs.LinuxCapabilities{Bounding: caps, Effective: caps, Permitted: caps},
		Rlimits:      nofile(),
	})
	f.Close()
	if err != nil {
		os.Remove(f.Name())
		return nil, err
	}
	cmd := c.rt.runc("exec", "--process", f.Name(), c.ID)
	proc, err := start(cmd, stdout, stderr)
	if err != nil {
		os.Remove(f.Name())
		return nil, err
	}
	go func() {
		<-proc.done
		os.Remove(f.Name())
	}()
	return proc, nil
}

// Run runs p to completion and returns its exit code.
func (c *Container) Run(ctx context.Context, p Process, stdout, stderr io.Writer) (int, error) {
	proc, err := c.Exec(p, stdout, stderr)
	if err != nil {
		return -1, err
	}
	select {
	case <-proc.done:
		return proc.code, proc.err
	case <-ctx.Done():
		_ = proc.Signal(syscall.SIGKILL)
		<-proc.done
		return proc.code, ctx.Err()
	}
}

// Stop ends the container: SIGTERM to every process, SIGKILL after grace,
// then removes it.
func (c *Container) Stop(ctx context.Context, grace time.Duration) error {
	return c.StopWith(ctx, "TERM", grace)
}

// StopWith is Stop with another first signal, such as an image's STOPSIGNAL.
// Only the first process gets it; the rest are killed with it.
func (c *Container) StopWith(ctx context.Context, signal string, grace time.Duration) error {
	if grace > 0 {
		if signal == "" {
			signal = "TERM"
		}
		_ = c.rt.runc("kill", c.ID, strings.TrimPrefix(signal, "SIG")).Run()
		select {
		case <-c.first.done:
		case <-time.After(grace):
		case <-ctx.Done():
		}
	}
	_ = c.rt.runc("kill", "--all", c.ID, "KILL").Run()
	select {
	case <-c.first.done:
	case <-time.After(10 * time.Second):
	}
	var errs []error
	if out, err := c.rt.runc("delete", "--force", c.ID).CombinedOutput(); err != nil && !strings.Contains(string(out), "does not exist") {
		errs = append(errs, fmt.Errorf("deleting container %s: %w: %s", c.ID, err, out))
	}
	if err := os.RemoveAll(c.bundle); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Done is closed when the container's first process exits.
func (c *Container) Done() <-chan struct{} { return c.first.done }

// Proc is a process runc runs for us: a container's first process or one
// started with exec. runc forwards the signals it receives to it.
type Proc struct {
	cmd  *exec.Cmd
	done chan struct{}
	code int
	err  error

	mu     sync.Mutex
	stderr bytes.Buffer
}

func start(cmd *exec.Cmd, stdout, stderr io.Writer) (*Proc, error) {
	p := &Proc{cmd: cmd, done: make(chan struct{})}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	cmd.Stdin = nil
	cmd.Stdout = stdout
	cmd.Stderr = io.MultiWriter(stderr, &tailWriter{p: p})
	// runc gets its own process group so signals reach only it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		err := cmd.Wait()
		var exit *exec.ExitError
		switch {
		case err == nil:
			p.code = 0
		case errors.As(err, &exit):
			p.code = exit.ExitCode()
			if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				p.code = 128 + int(ws.Signal())
			}
		default:
			p.code, p.err = -1, err
		}
		close(p.done)
	}()
	return p, nil
}

// Signal sends sig to the process, through runc.
func (p *Proc) Signal(sig os.Signal) error { return p.cmd.Process.Signal(sig) }

// Wait waits for the process and returns its exit code.
func (p *Proc) Wait() (int, error) {
	<-p.done
	return p.code, p.err
}

// Done is closed when the process exits.
func (p *Proc) Done() <-chan struct{} { return p.done }

// Stop sends SIGTERM, then SIGKILL after grace, and waits.
func (p *Proc) Stop(grace time.Duration) int {
	_ = p.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(grace):
		_ = p.Signal(syscall.SIGKILL)
		<-p.done
	}
	return p.code
}

func (p *Proc) tail() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stderr.String()
	if len(s) > 2000 {
		s = s[len(s)-2000:]
	}
	return strings.TrimSpace(s)
}

type tailWriter struct{ p *Proc }

func (t *tailWriter) Write(b []byte) (int, error) {
	t.p.mu.Lock()
	defer t.p.mu.Unlock()
	t.p.stderr.Write(b)
	if t.p.stderr.Len() > 64*1024 {
		rest := t.p.stderr.Bytes()[t.p.stderr.Len()-8*1024:]
		t.p.stderr.Reset()
		t.p.stderr.Write(rest)
	}
	return len(b), nil
}
