package step

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/cache"
	"github.com/benjaminwood/bree-builder/internal/layer"
	"github.com/benjaminwood/bree-builder/internal/overlay"
	"github.com/benjaminwood/bree-builder/internal/sandbox"
	"github.com/benjaminwood/bree-builder/internal/stepnet"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		sandbox.Init()
	}
	os.Exit(m.Run())
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// memBlobs is a registry in memory that counts reads.
type memBlobs struct {
	mu    sync.Mutex
	blobs map[string][]byte
	reads map[string]int
}

func (m *memBlobs) Open(_ context.Context, _, digest string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[digest]
	if !ok {
		return nil, fmt.Errorf("no blob %s", digest)
	}
	m.reads[digest]++
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memBlobs) Push(_ context.Context, _ string, l Layer, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.blobs[l.Digest] = b
	m.mu.Unlock()
	return nil
}

// files lists a layer's entries with regular files' contents.
func (m *memBlobs) files(t *testing.T, l *Layer) map[string]string {
	gz, err := gzip.NewReader(bytes.NewReader(m.blobs[l.Digest]))
	must(t, err)
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		must(t, err)
		b, _ := io.ReadAll(tr)
		out[h.Name] = string(b)
	}
}

func setup(t *testing.T) (*Runner, *memBlobs, Layer) {
	root := os.Getenv("BREE_STEP_TEST_DIR")
	if root == "" {
		t.Skip("set BREE_STEP_TEST_DIR to run in a privileged pod")
	}
	root = filepath.Join(root, t.Name())
	_ = os.RemoveAll(root)
	must(t, os.MkdirAll(root, 0o755))
	userxattr := overlay.UserNamespaced()
	whiteouts := layer.DeviceWhiteouts
	if userxattr {
		whiteouts = layer.XattrWhiteouts
	}
	c, err := cache.Open(filepath.Join(root, "cache"), whiteouts, 0)
	must(t, err)
	pool, err := stepnet.NewPool(filepath.Join(root, "netns"), "10.89.0.0/16")
	must(t, err)
	self, _ := os.Executable()
	blobs := &memBlobs{blobs: map[string][]byte{}, reads: map[string]int{}}
	r := &Runner{
		Cache: c, Net: pool, Blobs: blobs, Work: filepath.Join(root, "work"), Init: self,
		Runtime:   &sandbox.Runtime{Binary: "runc", State: filepath.Join(root, "runc"), Bundles: filepath.Join(root, "bundles")},
		UserXattr: userxattr, Whiteouts: whiteouts, Resolv: "/etc/resolv.conf",
	}

	// A base image: busybox, and a page for a web server.
	base := filepath.Join(root, "base")
	must(t, os.MkdirAll(filepath.Join(base, "bin"), 0o755))
	bb, err := os.ReadFile("/bin/busybox")
	must(t, err)
	must(t, os.WriteFile(filepath.Join(base, "bin/busybox"), bb, 0o755))
	for _, cmd := range []string{"sh", "echo", "cat", "sleep", "mkdir", "grep", "wget", "test", "wc", "tr", "cp", "base64"} {
		must(t, os.Symlink("busybox", filepath.Join(base, "bin", cmd)))
	}
	for _, d := range []string{"tmp", "etc", "www", "data"} {
		must(t, os.MkdirAll(filepath.Join(base, d), 0o755))
	}
	must(t, os.WriteFile(filepath.Join(base, "www/index.html"), []byte("page"), 0o644))
	path := filepath.Join(root, "base.tar.gz")
	f, err := os.Create(path)
	must(t, err)
	cap, err := layer.Capture(base, layer.CaptureOptions{}, f)
	must(t, err)
	f.Close()
	baseLayer := Layer{DiffID: cap.DiffID, Digest: cap.Digest, Size: cap.Size}
	must(t, blobs.Push(context.Background(), "acme", baseLayer, path))
	return r, blobs, baseLayer
}

func store(base Layer, data []Layer, readyCount int) Service {
	return Service{
		Name: "store", Image: []Layer{base}, DataPath: "/data", Data: data, StopSignal: "SIGINT",
		Args:  []string{"/bin/sh", "-c", "echo start >> /data/log; trap 'echo stop >> /data/log; exit 0' INT TERM; while :; do sleep 0.1; done"},
		Ready: fmt.Sprintf("test \"$(grep -c start /data/log)\" = %d", readyCount),
	}
}

func TestStepsStackLayersAndServiceData(t *testing.T) {
	r, blobs, base := setup(t)
	var log bytes.Buffer
	web := Service{Name: "web", Run: "busybox httpd -f -p 127.0.0.1:8080 -h /www", Port: 8080}
	first, err := r.Run(context.Background(), Request{
		Org: "acme", ID: "first", Layers: []Layer{base}, Cwd: "/",
		Services: []Service{store(base, nil, 1), web},
		Run:      "mkdir -p /workspace && echo built > /workspace/out && echo scratch > /tmp/scratch && wget -qO- http://127.0.0.1:8080/index.html > /workspace/page",
		Timeout:  time.Minute, Grace: 5 * time.Second,
	}, &log)
	must(t, err)
	if first.Exit != 0 || first.Layer == nil {
		t.Fatalf("first step: %+v\n%s", first, log.String())
	}
	files := blobs.files(t, first.Layer)
	if files["workspace/out"] != "built\n" || files["workspace/page"] != "page" {
		t.Errorf("first layer: %v", keys(files))
	}
	for name := range files {
		if strings.HasPrefix(name, "tmp/") || strings.HasPrefix(name, ".bree") || strings.HasPrefix(name, "etc/resolv.conf") {
			t.Errorf("%s should be excluded", name)
		}
	}
	data := first.Data["store"]
	if data == nil || blobs.files(t, data)["data/log"] != "start\nstop\n" {
		t.Fatalf("store's data after the first step: %v\n%s", data, log.String())
	}

	log.Reset()
	second, err := r.Run(context.Background(), Request{
		Org: "acme", ID: "second", Layers: []Layer{base, *first.Layer}, Cwd: "/",
		Services: []Service{store(base, []Layer{*data}, 2)},
		Run:      "test \"$(cat /workspace/out)\" = built && echo again >> /workspace/out",
		Timeout:  time.Minute, Grace: 5 * time.Second,
	}, &log)
	must(t, err)
	if second.Exit != 0 || second.Layer == nil {
		t.Fatalf("second step: %+v\n%s", second, log.String())
	}
	if got := blobs.files(t, second.Data["store"])["data/log"]; got != "start\nstop\nstart\nstop\n" {
		t.Errorf("the service didn't start on its data: %q", got)
	}
	if blobs.reads[first.Layer.Digest] != 0 || blobs.reads[data.Digest] != 0 {
		t.Errorf("adopted layers were fetched again: %v", blobs.reads)
	}

	log.Reset()
	failed, err := r.Run(context.Background(), Request{Org: "acme", ID: "failed", Layers: []Layer{base}, Run: "echo nope > /x; exit 7", Timeout: time.Minute}, &log)
	must(t, err)
	if failed.Exit != 7 || failed.Layer != nil {
		t.Errorf("failed step: %+v", failed)
	}
	if !strings.Contains(log.String(), "exited 7") {
		t.Errorf("log: %s", log.String())
	}
}

func TestServiceThatNeverGetsReady(t *testing.T) {
	r, _, base := setup(t)
	var log bytes.Buffer
	svc := Service{Name: "slow", Image: []Layer{base}, Args: []string{"/bin/sh", "-c", "sleep 100"}, Ready: "false", ReadyTimeout: time.Second}
	_, err := r.Run(context.Background(), Request{Org: "acme", ID: "slow", Layers: []Layer{base}, Services: []Service{svc}, Run: "true", Timeout: time.Minute, Grace: time.Second}, &log)
	if err == nil || !strings.Contains(err.Error(), "wasn't ready") {
		t.Fatalf("err = %v", err)
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
