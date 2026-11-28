package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/egress"
	"github.com/benjaminwood/bree-builder/internal/overlay"
	"github.com/benjaminwood/bree-builder/internal/stepnet"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		Init()
	}
	os.Exit(m.Run())
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type env struct {
	rt   *Runtime
	pool *stepnet.Pool
	root string
	self string
}

// setup skips unless this is a privileged pod with runc, as the executor runs.
func setup(t *testing.T) *env {
	root := os.Getenv("BREE_SANDBOX_TEST_DIR")
	if root == "" {
		t.Skip("set BREE_SANDBOX_TEST_DIR to run in a privileged pod")
	}
	root = filepath.Join(root, strings.ReplaceAll(t.Name(), "/", "_"))
	_ = os.RemoveAll(root)
	must(t, os.MkdirAll(root, 0o755))
	self, err := os.Executable()
	must(t, err)
	pool, err := stepnet.NewPool(filepath.Join(root, "netns"), "10.88.0.0/16")
	must(t, err)
	return &env{
		rt:   &Runtime{Binary: "runc", State: filepath.Join(root, "runc"), Bundles: filepath.Join(root, "bundles")},
		pool: pool,
		root: root,
		self: self,
	}
}

// rootfs mounts a writable overlay of this pod's own root file system.
func (e *env) rootfs(t *testing.T, name string) (merged, upper string) {
	base := filepath.Join(e.root, name)
	upper, work, merged := filepath.Join(base, "upper"), filepath.Join(base, "work"), filepath.Join(base, "rootfs")
	for _, d := range []string{upper, work, merged} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, overlay.MountAt(overlay.Mount{Lowers: []string{"/"}, Upper: upper, Work: work, UserXattr: overlay.UserNamespaced()}, merged))
	t.Cleanup(func() { _ = overlay.Unmount(merged) })
	return merged, upper
}

func (e *env) step(t *testing.T, id string) (*Container, string, *stepnet.Net) {
	rootfs, upper := e.rootfs(t, id)
	n, err := e.pool.Create(id)
	must(t, err)
	t.Cleanup(func() { _ = n.Close() })
	c, err := e.rt.Start(context.Background(), Config{
		ID: id, Rootfs: rootfs, Hostname: id, NetNS: n.Path, InitBinary: e.self,
		MemoryBytes: 512 << 20, Pids: 512, CPUMillicores: 1000,
		Mounts: []specs.Mount{{Destination: "/etc/resolv.conf", Type: "bind", Source: "/etc/resolv.conf", Options: []string{"rbind", "ro"}}},
	}, nil, nil)
	must(t, err)
	t.Cleanup(func() { _ = c.Stop(context.Background(), time.Second) })
	return c, upper, n
}

func sh(t *testing.T, c *Container, script string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	code, err := c.Run(context.Background(), Process{Args: []string{"/bin/sh", "-c", script}, Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}}, &out, &out)
	must(t, err)
	return out.String(), code
}

func TestCommandsRunInTheStepContainer(t *testing.T) {
	e := setup(t)
	c, upper, _ := e.step(t, "cmd")
	out, code := sh(t, c, "echo hello; hostname; id -u; cat /proc/1/cmdline | tr '\\0' ' '; echo; echo made > /made")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, want := range []string{"hello", "cmd", "0", InitPath + " init"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if b, err := os.ReadFile(filepath.Join(upper, "made")); err != nil || string(b) != "made\n" {
		t.Errorf("the write didn't land in the upper layer: %q %v", b, err)
	}
	if out, _ := sh(t, c, "grep '^Seccomp:' /proc/self/status"); !strings.Contains(out, "2") {
		t.Errorf("no seccomp filter: %q", out)
	}
	if _, code := sh(t, c, "exit 3"); code != 3 {
		t.Errorf("exit code %d, want 3", code)
	}
}

func TestServiceStopsGracefullyBeforeCapture(t *testing.T) {
	e := setup(t)
	c, upper, _ := e.step(t, "svc")
	svc, err := c.Exec(Process{Args: []string{"/bin/bash", "-c", "trap 'echo stopped > /var/lib/svc-state; exit 0' TERM; echo up > /var/lib/svc-up; while :; do sleep 0.1; done"}}, nil, nil)
	must(t, err)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, code := sh(t, c, "test -f /var/lib/svc-up"); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("service never started")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code := svc.Stop(5 * time.Second); code != 0 {
		t.Errorf("service exit %d", code)
	}
	must(t, c.Stop(context.Background(), 2*time.Second))
	if b, err := os.ReadFile(filepath.Join(upper, "var/lib/svc-state")); err != nil || string(b) != "stopped\n" {
		t.Errorf("the service's shutdown write wasn't kept: %q %v", b, err)
	}
}

func TestImageServiceSharesTheStepNetwork(t *testing.T) {
	e := setup(t)
	step, _, n := e.step(t, "net")
	svcRoot, _ := e.rootfs(t, "net-svc")
	must(t, os.MkdirAll(filepath.Join(svcRoot, "srv/www"), 0o755))
	must(t, os.WriteFile(filepath.Join(svcRoot, "srv/www/index.html"), []byte("from the service"), 0o644))
	var logs bytes.Buffer
	svc, err := e.rt.Start(context.Background(), Config{
		ID: "net-svc", Rootfs: svcRoot, Hostname: "net", NetNS: n.Path,
		Args: []string{"/bin/busybox", "httpd", "-f", "-p", "5000", "-h", "/srv/www"},
	}, &logs, &logs)
	must(t, err)
	defer svc.Stop(context.Background(), time.Second)

	var out string
	var code int
	for i := 0; i < 50; i++ {
		if out, code = sh(t, step, "busybox wget -qO- http://127.0.0.1:5000/"); code == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if out != "from the service" {
		t.Fatalf("step reached the service: %q (exit %d) logs: %s", out, code, logs.String())
	}
}

func TestStepNetworkIsolation(t *testing.T) {
	e := setup(t)
	dns, err := stepnet.ResolvConf("/etc/resolv.conf")
	must(t, err)
	e.pool.DNS, e.pool.ProxyPort = dns, 15001
	var logs bytes.Buffer
	var logMu sync.Mutex
	proxy := &egress.Proxy{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Blocked: stepnet.IsBlocked}
	l, err := net.Listen("tcp", ":15001")
	must(t, err)
	defer l.Close()
	go proxy.Serve(l)

	c, _, n := e.step(t, "iso")
	proxy.Register(n.Addr, &egress.Session{Org: "acme", Step: "iso", Policy: egress.Policy{"deb.debian.org"}, Log: func(s string) {
		logMu.Lock()
		logs.WriteString(s + "\n")
		logMu.Unlock()
	}})
	podIP := firstAddr(t)

	if out, code := sh(t, c, "ip -4 -o addr show eth0"); code != 0 || !strings.Contains(out, n.Addr.String()) {
		t.Errorf("eth0: %s", out)
	}
	if out, code := sh(t, c, "getent hosts deb.debian.org"); code != 0 {
		t.Errorf("no DNS: %s", out)
	}
	if out, code := sh(t, c, "curl -sS -o /dev/null -w '%{http_code}' --max-time 20 https://deb.debian.org/debian/"); code != 0 || out != "200" {
		t.Errorf("an allowed host over HTTPS: %q (exit %d)", out, code)
	}
	if out, code := sh(t, c, "curl -sS -o /dev/null -w '%{http_code}' --max-time 20 http://deb.debian.org/debian/"); code != 0 || out != "200" {
		t.Errorf("an allowed host over HTTP: %q (exit %d)", out, code)
	}
	if out, code := sh(t, c, "curl -sS --max-time 10 https://example.com/"); code == 0 {
		t.Errorf("a host outside the policy over HTTPS was reached: %s", out)
	}
	if out, _ := sh(t, c, "curl -s -w ' %{http_code}' --max-time 10 http://example.com/"); !strings.Contains(out, "403") || !strings.Contains(out, "egress policy") {
		t.Errorf("a host outside the policy over HTTP: %q", out)
	}
	// Aimed at example.com's address while naming an allowed host: it reaches the allowed host.
	if ips, err := net.LookupIP("example.com"); err == nil && len(ips) > 0 {
		var v4 string
		for _, ip := range ips {
			if ip.To4() != nil {
				v4 = ip.String()
				break
			}
		}
		if v4 != "" {
			out, code := sh(t, c, "curl -sS -o /dev/null -w '%{http_code}' --max-time 20 --resolve deb.debian.org:443:"+v4+" https://deb.debian.org/debian/")
			if code != 0 || out != "200" {
				t.Errorf("a forged destination wasn't sent to the named host: %q (exit %d)", out, code)
			}
		}
	}
	logMu.Lock()
	if !strings.Contains(logs.String(), "egress denied: example.com:443") || !strings.Contains(logs.String(), "egress denied: example.com:80") {
		t.Errorf("refusals weren't reported to the step: %q", logs.String())
	}
	logMu.Unlock()

	blocked := map[string]string{
		"the Kubernetes API":       net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")),
		"cloud metadata":           "169.254.169.254:80",
		"the executor":             net.JoinHostPort(podIP, "10250"),
		"the gateway":              net.JoinHostPort(n.Gateway.String(), "22"),
		"a public address on 53":   "1.1.1.1:53",
		"a public address on 22":   "1.1.1.1:22",
		"a private address on 443": "10.244.0.1:443",
	}
	l2, err := net.Listen("tcp", net.JoinHostPort(podIP, "0"))
	must(t, err)
	defer l2.Close()
	blocked["a listener in the executor"] = l2.Addr().String()
	for what, addr := range blocked {
		host, port, _ := net.SplitHostPort(addr)
		if host == "" {
			continue
		}
		out, code := sh(t, c, fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%s' && echo open", host, port))
		if code == 0 || strings.Contains(out, "open") {
			t.Errorf("step reached %s at %s", what, addr)
		}
	}
}

func TestStopKillsEverything(t *testing.T) {
	e := setup(t)
	c, _, _ := e.step(t, "kill")
	_, err := c.Exec(Process{Args: []string{"/bin/sh", "-c", "trap '' TERM; sleep 1000"}}, nil, nil)
	must(t, err)
	start := time.Now()
	must(t, c.Stop(context.Background(), 500*time.Millisecond))
	if time.Since(start) > 15*time.Second {
		t.Errorf("stop took %v", time.Since(start))
	}
	if err := e.rt.runc("state", "kill").Run(); err == nil {
		t.Errorf("container still exists")
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(e.rt.Bundles, "kill"), &st); !errors.Is(err, unix.ENOENT) {
		t.Errorf("bundle left behind: %v", err)
	}
	_ = syscall.SIGTERM
}

func firstAddr(t *testing.T) string {
	addrs, err := net.InterfaceAddrs()
	must(t, err)
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLoopback() && !strings.HasPrefix(ip.IP.String(), "10.88.") {
			return ip.IP.String()
		}
	}
	t.Fatal("no pod address")
	return ""
}
