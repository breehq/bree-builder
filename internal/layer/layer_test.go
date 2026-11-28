package layer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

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

func xattrsSupported(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, ".xattr-probe")
	write(t, p, "")
	defer os.Remove(p)
	if err := unix.Setxattr(p, "user.probe", []byte("1"), 0); err != nil {
		t.Skipf("user xattrs unsupported here: %v", err)
	}
}

// entries reads a gzipped layer into name -> header.
func entries(t *testing.T, blob []byte) (map[string]*tar.Header, []string, map[string]string) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(blob))
	must(t, err)
	tr := tar.NewReader(gz)
	hdrs := map[string]*tar.Header{}
	bodies := map[string]string{}
	var order []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(t, err)
		b, _ := io.ReadAll(tr)
		hdrs[h.Name] = h
		bodies[h.Name] = string(b)
		order = append(order, h.Name)
	}
	return hdrs, order, bodies
}

// upper builds what a step's writable overlay layer looks like in a user
// namespace: xattr whiteouts and opaque markers.
func upper(t *testing.T) string {
	dir := t.TempDir()
	xattrsSupported(t, dir)
	write(t, filepath.Join(dir, "etc/app.conf"), "conf")
	write(t, filepath.Join(dir, "usr/bin/tool"), "#!/bin/sh\n")
	must(t, os.Chmod(filepath.Join(dir, "usr/bin/tool"), os.ModeSetuid|0o755))
	must(t, os.Link(filepath.Join(dir, "usr/bin/tool"), filepath.Join(dir, "usr/bin/tool-alias")))
	must(t, os.Symlink("../etc/app.conf", filepath.Join(dir, "usr/conf")))
	must(t, unix.Setxattr(filepath.Join(dir, "etc/app.conf"), "user.mime", []byte("text/plain"), 0))
	write(t, filepath.Join(dir, "tmp/scratch"), "x")
	write(t, filepath.Join(dir, "var/cache/apt/pkg"), "x")

	gone := filepath.Join(dir, "etc/removed")
	write(t, gone, "")
	must(t, unix.Setxattr(gone, "user.overlay.whiteout", []byte("y"), 0))

	opaque := filepath.Join(dir, "srv")
	write(t, filepath.Join(opaque, "fresh"), "fresh")
	must(t, unix.Setxattr(opaque, "user.overlay.opaque", []byte("y"), 0))
	must(t, unix.Setxattr(opaque, "user.overlay.origin", []byte("junk"), 0))
	return dir
}

func TestCaptureConvertsOverlayToOCI(t *testing.T) {
	dir := upper(t)
	var buf bytes.Buffer
	c, err := Capture(dir, CaptureOptions{Whiteouts: XattrWhiteouts, Exclude: []string{"tmp", "var/cache"}}, &buf)
	must(t, err)
	hdrs, order, bodies := entries(t, buf.Bytes())

	if !sort.SliceIsSorted(order, func(i, j int) bool {
		return strings.Replace(order[i], ".wh.", "", 1) < strings.Replace(order[j], ".wh.", "", 1)
	}) {
		t.Errorf("entries not in order of their source names: %v", order)
	}
	for _, name := range []string{"tmp/", "tmp/scratch", "var/cache/apt/pkg"} {
		if _, ok := hdrs[name]; ok {
			t.Errorf("%s should be excluded", name)
		}
	}
	if _, ok := hdrs["etc/.wh.removed"]; !ok {
		t.Errorf("whiteout not converted: %v", order)
	}
	if _, ok := hdrs["srv/.wh..wh..opq"]; !ok {
		t.Errorf("opaque dir not converted: %v", order)
	}
	if bodies["srv/fresh"] != "fresh" {
		t.Errorf("srv/fresh = %q", bodies["srv/fresh"])
	}
	for name, h := range hdrs {
		for k := range h.PAXRecords {
			if strings.Contains(k, "overlay.") {
				t.Errorf("%s carries overlay xattr %s", name, k)
			}
		}
	}
	if got := hdrs["etc/app.conf"].PAXRecords["SCHILY.xattr.user.mime"]; got != "text/plain" {
		t.Errorf("xattr lost: %q", got)
	}
	alias := hdrs["usr/bin/tool-alias"]
	if alias.Typeflag != tar.TypeLink || alias.Linkname != "usr/bin/tool" {
		t.Errorf("hard link: %+v", alias)
	}
	if hdrs["usr/bin/tool"].Mode != 0o4755 {
		t.Errorf("setuid lost: %o", hdrs["usr/bin/tool"].Mode)
	}
	if l := hdrs["usr/conf"]; l.Typeflag != tar.TypeSymlink || l.Linkname != "../etc/app.conf" {
		t.Errorf("symlink: %+v", l)
	}
	if c.Empty || c.Entries != len(order) || !strings.HasPrefix(c.DiffID, "sha256:") {
		t.Errorf("captured: %+v", c)
	}

	var again bytes.Buffer
	c2, err := Capture(dir, CaptureOptions{Whiteouts: XattrWhiteouts, Exclude: []string{"tmp", "var/cache"}}, &again)
	must(t, err)
	if c2.Digest != c.Digest || c2.DiffID != c.DiffID {
		t.Errorf("not deterministic: %s vs %s", c.Digest, c2.Digest)
	}
}

func TestCaptureEmpty(t *testing.T) {
	var buf bytes.Buffer
	c, err := Capture(t.TempDir(), CaptureOptions{}, &buf)
	must(t, err)
	if !c.Empty {
		t.Errorf("expected empty: %+v", c)
	}
}

func TestExtractRoundTrip(t *testing.T) {
	dir := upper(t)
	var buf bytes.Buffer
	_, err := Capture(dir, CaptureOptions{Whiteouts: XattrWhiteouts}, &buf)
	must(t, err)
	gz, err := gzip.NewReader(&buf)
	must(t, err)

	dest := t.TempDir()
	x, err := Extract(gz, dest, ExtractOptions{Whiteouts: XattrWhiteouts})
	must(t, err)
	if len(x.Skipped) > 0 {
		t.Errorf("skipped: %v", x.Skipped)
	}

	got, err := os.ReadFile(filepath.Join(dest, "etc/app.conf"))
	must(t, err)
	if string(got) != "conf" {
		t.Errorf("content %q", got)
	}
	var a, b unix.Stat_t
	must(t, unix.Lstat(filepath.Join(dest, "usr/bin/tool"), &a))
	must(t, unix.Lstat(filepath.Join(dest, "usr/bin/tool-alias"), &b))
	if a.Ino != b.Ino || a.Mode&0o7777 != 0o4755 {
		t.Errorf("hard link or mode lost: ino %d/%d mode %o", a.Ino, b.Ino, a.Mode&0o7777)
	}
	if target, _ := os.Readlink(filepath.Join(dest, "usr/conf")); target != "../etc/app.conf" {
		t.Errorf("symlink %q", target)
	}
	val := make([]byte, 16)
	n, err := unix.Lgetxattr(filepath.Join(dest, "etc/removed"), "user.overlay.whiteout", val)
	if err != nil || string(val[:n]) != "y" {
		t.Errorf("whiteout xattr: %q %v", val[:n], err)
	}
	n, err = unix.Lgetxattr(filepath.Join(dest, "etc"), "user.overlay.opaque", val)
	if err != nil || string(val[:n]) != "x" {
		t.Errorf("xwhiteouts parent marker: %q %v", val[:n], err)
	}
	n, err = unix.Lgetxattr(filepath.Join(dest, "srv"), "user.overlay.opaque", val)
	if err != nil || string(val[:n]) != "y" {
		t.Errorf("opaque: %q %v", val[:n], err)
	}
	if _, err := unix.Lgetxattr(filepath.Join(dest, "srv"), "user.overlay.origin", val); err == nil {
		t.Errorf("an overlay xattr from the source survived")
	}
	fi, err := os.Stat(filepath.Join(dest, "etc"))
	must(t, err)
	src, _ := os.Stat(filepath.Join(dir, "etc"))
	if !fi.ModTime().Equal(src.ModTime().Truncate(time.Microsecond)) && !fi.ModTime().Equal(src.ModTime()) {
		t.Errorf("dir mtime %v, want %v", fi.ModTime(), src.ModTime())
	}

	var again bytes.Buffer
	c1, _ := Capture(dir, CaptureOptions{Whiteouts: XattrWhiteouts}, io.Discard)
	c2, err := Capture(dest, CaptureOptions{Whiteouts: XattrWhiteouts}, &again)
	must(t, err)
	if c1.DiffID != c2.DiffID {
		h1, o1, _ := entries(t, buf.Bytes())
		_ = h1
		t.Errorf("round trip changed the layer: %s vs %s (%v)", c1.DiffID, c2.DiffID, o1)
	}
}

// layerTar builds an uncompressed tar from headers with bodies.
func layerTar(t *testing.T, items ...any) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(items); i += 2 {
		h := items[i].(*tar.Header)
		body := items[i+1].(string)
		h.Size = int64(len(body))
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		h.Uid, h.Gid = os.Getuid(), os.Getgid()
		must(t, tw.WriteHeader(h))
		_, _ = tw.Write([]byte(body))
	}
	must(t, tw.Close())
	return &buf
}

func TestExtractRefusesToEscape(t *testing.T) {
	cases := map[string]io.Reader{
		"dotdot":   layerTar(t, &tar.Header{Name: "../escape", Typeflag: tar.TypeReg}, "x"),
		"absolute": layerTar(t, &tar.Header{Name: "/etc/escape", Typeflag: tar.TypeReg}, "x"),
		"through a symlink": layerTar(t,
			&tar.Header{Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "/tmp"}, "",
			&tar.Header{Name: "evil/escape", Typeflag: tar.TypeReg}, "x"),
		"through a relative symlink": layerTar(t,
			&tar.Header{Name: "a/", Typeflag: tar.TypeDir, Mode: 0o755}, "",
			&tar.Header{Name: "a/up", Typeflag: tar.TypeSymlink, Linkname: "../.."}, "",
			&tar.Header{Name: "a/up/escape", Typeflag: tar.TypeReg}, "x"),
		"hard link outside": layerTar(t, &tar.Header{Name: "link", Typeflag: tar.TypeLink, Linkname: "../../etc/passwd"}, ""),
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "layer")
			must(t, os.Mkdir(dest, 0o755))
			if _, err := Extract(r, dest, ExtractOptions{Whiteouts: XattrWhiteouts}); err == nil {
				t.Fatalf("extract succeeded")
			}
			for _, p := range []string{filepath.Join(parent, "escape"), "/tmp/escape"} {
				if _, err := os.Lstat(p); err == nil {
					t.Fatalf("%s was written", p)
				}
			}
		})
	}
}

func TestExtractStripsOverlayXattrs(t *testing.T) {
	dest := t.TempDir()
	xattrsSupported(t, dest)
	r := layerTar(t, &tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755, Format: tar.FormatPAX, PAXRecords: map[string]string{
		"SCHILY.xattr.user.overlay.redirect":  "/etc",
		"SCHILY.xattr.trusted.overlay.opaque": "y",
		"SCHILY.xattr.user.keep":              "1",
	}}, "")
	_, err := Extract(r, dest, ExtractOptions{Whiteouts: XattrWhiteouts})
	must(t, err)
	buf := make([]byte, 16)
	if _, err := unix.Lgetxattr(filepath.Join(dest, "d"), "user.overlay.redirect", buf); err == nil {
		t.Errorf("overlay redirect xattr was set")
	}
	if n, err := unix.Lgetxattr(filepath.Join(dest, "d"), "user.keep", buf); err != nil || string(buf[:n]) != "1" {
		t.Errorf("ordinary xattr lost: %v", err)
	}
}

func TestContentIDIgnoresTimes(t *testing.T) {
	make := func(content string, mtime time.Time) Captured {
		dir := t.TempDir()
		p := filepath.Join(dir, "bundle")
		must(t, os.WriteFile(p, []byte(content), 0o644))
		must(t, os.Chtimes(p, mtime, mtime))
		must(t, os.Chtimes(dir, mtime, mtime))
		c, err := Capture(dir, CaptureOptions{}, io.Discard)
		must(t, err)
		return c
	}
	a := make("same", time.Unix(1000, 0))
	b := make("same", time.Unix(2000, 0))
	if a.DiffID == b.DiffID {
		t.Fatal("different times should change the diff ID")
	}
	if a.ContentID != b.ContentID {
		t.Error("the same files at different times should have the same content ID")
	}
	if c := make("other", time.Unix(1000, 0)); c.ContentID == a.ContentID {
		t.Error("different files should have different content IDs")
	}
}
