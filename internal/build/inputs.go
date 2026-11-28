package build

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/benjaminwood/bree-builder/internal/source"
	"github.com/benjaminwood/bree-builder/internal/step"
)

// inputTime is every input file's modification time, so the same files make
// the same layer.
var inputTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// SourceInputs makes layers of source files under Workdir and pushes them.
type SourceInputs struct {
	Sources *source.Store
	Blobs   step.Blobs
	// Dir holds layers while they're written.
	Dir string
}

// Layer returns the layer of files, or nil when there are none.
func (s *SourceInputs) Layer(ctx context.Context, org string, files []source.Entry) (*step.Layer, error) {
	if len(files) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(s.Dir, "inputs-*.tar.gz")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	l, err := writeInputs(f, files, func(hash string) ([]byte, error) { return s.Sources.ReadBlob(org, hash) })
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if err := s.Blobs.Push(ctx, org, *l, f.Name()); err != nil {
		return nil, err
	}
	return l, nil
}

func writeInputs(w io.Writer, files []source.Entry, blob func(string) ([]byte, error)) (*step.Layer, error) {
	sorted := append([]source.Entry(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	compressed := sha256.New()
	counter := &counting{w: io.MultiWriter(w, compressed)}
	gz, err := gzip.NewWriterLevel(counter, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	gz.Header.ModTime = time.Time{}
	diff := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(gz, diff))

	root := strings.TrimPrefix(Workdir, "/")
	dirs := map[string]bool{}
	dir := func(p string) error {
		var chain []string
		for d := p; d != "." && d != "/" && !dirs[d]; d = path.Dir(d) {
			chain = append(chain, d)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			dirs[chain[i]] = true
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: chain[i] + "/", Mode: 0o755, ModTime: inputTime, Format: tar.FormatPAX}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := dir(root); err != nil {
		return nil, err
	}
	for _, e := range sorted {
		name := path.Join(root, path.Clean("/" + e.Path)[1:])
		if err := dir(path.Dir(name)); err != nil {
			return nil, err
		}
		content, err := blob(e.Hash)
		if err != nil {
			return nil, err
		}
		hdr := &tar.Header{Name: name, ModTime: inputTime, Format: tar.FormatPAX}
		switch {
		case e.Mode&fs.ModeSymlink != 0:
			hdr.Typeflag, hdr.Linkname, hdr.Mode = tar.TypeSymlink, string(content), 0o777
			content = nil
		case e.Mode&0o111 != 0:
			hdr.Typeflag, hdr.Mode, hdr.Size = tar.TypeReg, 0o755, int64(len(content))
		default:
			hdr.Typeflag, hdr.Mode, hdr.Size = tar.TypeReg, 0o644, int64(len(content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return &step.Layer{
		DiffID: "sha256:" + hex.EncodeToString(diff.Sum(nil)),
		Digest: "sha256:" + hex.EncodeToString(compressed.Sum(nil)),
		Size:   counter.n,
	}, nil
}

type counting struct {
	w io.Writer
	n int64
}

func (c *counting) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
