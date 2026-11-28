package overlay

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/layer"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(t, os.WriteFile(path, []byte(content), 0o644))
}

// dirs makes upper, work and merged directories for an overlay.
func dirs(t *testing.T, root, name string) (upper, work, merged string) {
	upper, work, merged = filepath.Join(root, name, "upper"), filepath.Join(root, name, "work"), filepath.Join(root, name, "merged")
	for _, d := range []string{upper, work, merged} {
		must(t, os.MkdirAll(d, 0o755))
	}
	return
}

func tree(t *testing.T, root string) []string {
	var out []string
	must(t, filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		entry := rel
		if info.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			entry += "=" + string(b)
		}
		out = append(out, entry)
		return nil
	}))
	sort.Strings(out)
	return out
}

// TestStepRoundTrip runs what a step does to its layers: mount parents, change
// files, capture the writable layer, extract it as a new lower and mount it
// over the parents again.
func TestStepRoundTrip(t *testing.T) {
	root := os.Getenv("BREE_OVERLAY_TEST_DIR")
	if root == "" {
		root = t.TempDir()
	} else {
		root = filepath.Join(root, t.Name())
		_ = os.RemoveAll(root)
		must(t, os.MkdirAll(root, 0o755))
	}
	userxattr := UserNamespaced()
	whiteouts := layer.DeviceWhiteouts
	if userxattr {
		whiteouts = layer.XattrWhiteouts
	}

	base := filepath.Join(root, "base")
	write(t, filepath.Join(base, "etc/keep"), "keep")
	write(t, filepath.Join(base, "etc/remove"), "remove")
	write(t, filepath.Join(base, "srv/old/a"), "old")
	write(t, filepath.Join(base, "srv/old/b"), "old")
	write(t, filepath.Join(base, "var/data"), "v1")
	must(t, os.Symlink("etc", filepath.Join(base, "conf")))

	upper, work, merged := dirs(t, root, "step")
	err := MountAt(Mount{Lowers: []string{base}, Upper: upper, Work: work, UserXattr: userxattr}, merged)
	if errors.Is(err, unix.EPERM) {
		t.Skip("can't mount overlays here; run in a privileged pod")
	}
	must(t, err)
	must(t, os.Remove(filepath.Join(merged, "etc/remove")))
	must(t, os.RemoveAll(filepath.Join(merged, "srv/old")))
	write(t, filepath.Join(merged, "srv/old/c"), "new")
	write(t, filepath.Join(merged, "var/data"), "v2")
	write(t, filepath.Join(merged, "conf/added"), "through the symlink")
	must(t, Unmount(merged))

	var blob bytes.Buffer
	c, err := layer.Capture(upper, layer.CaptureOptions{Whiteouts: whiteouts}, &blob)
	must(t, err)
	if c.Empty {
		t.Fatal("nothing captured")
	}

	stepLayer := filepath.Join(root, "layer")
	must(t, os.Mkdir(stepLayer, 0o755))
	gz, err := gzip.NewReader(&blob)
	must(t, err)
	x, err := layer.Extract(gz, stepLayer, layer.ExtractOptions{Whiteouts: whiteouts})
	must(t, err)
	if len(x.Skipped) > 0 {
		t.Fatalf("skipped: %v", x.Skipped)
	}

	upper2, work2, merged2 := dirs(t, root, "child")
	must(t, MountAt(Mount{Lowers: []string{stepLayer, base}, Upper: upper2, Work: work2, UserXattr: userxattr}, merged2))
	defer Unmount(merged2)
	got := strings.Join(tree(t, merged2), "\n")
	want := strings.Join([]string{"conf", "etc", "etc/added=through the symlink", "etc/keep=keep", "srv", "srv/old", "srv/old/c=new", "var", "var/data=v2"}, "\n")
	if got != want {
		t.Fatalf("child view:\n%s\nwant:\n%s", got, want)
	}
}

func TestManyLowers(t *testing.T) {
	root := t.TempDir()
	var lowers []string
	for i := 0; i < 200; i++ {
		d := filepath.Join(root, "layers", strings.Repeat("x", 40), filepath.Base(t.TempDir())+string(rune('a'+i%26)))
		write(t, filepath.Join(d, "f"), "layer")
		lowers = append(lowers, d)
	}
	merged := filepath.Join(root, "merged")
	must(t, os.Mkdir(merged, 0o755))
	err := MountAt(Mount{Lowers: lowers, UserXattr: UserNamespaced()}, merged)
	if errors.Is(err, unix.EPERM) {
		t.Skip("can't mount overlays here; run in a privileged pod")
	}
	must(t, err)
	defer Unmount(merged)
	if b, err := os.ReadFile(filepath.Join(merged, "f")); err != nil || string(b) != "layer" {
		t.Fatalf("read through 200 lowers: %q %v", b, err)
	}
}
