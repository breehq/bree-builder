// Package source stores source trees by content, per organization (ADR 0016,
// spike 0007): blobs by sha256, and trees as manifests naming their blobs.
// Nothing is shared between organizations.
package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Entry is one file in a tree. Symlinks store their target as the blob.
type Entry struct {
	Path string      `json:"path"`
	Mode fs.FileMode `json:"mode"`
	Hash string      `json:"hash"`
	Size int64       `json:"size"`
}

type Store struct{ Root string }

var (
	hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	orgRe  = regexp.MustCompile(`^[0-9a-f-]{36}$`)
	// ErrUnknown is a tree or blob the organization hasn't uploaded.
	ErrUnknown = errors.New("unknown")
)

func (s *Store) dir(org string, parts ...string) (string, error) {
	if !orgRe.MatchString(org) {
		return "", fmt.Errorf("invalid organization %q", org)
	}
	return filepath.Join(append([]string{s.Root, org}, parts...)...), nil
}

func (s *Store) blobPath(org, hash string) (string, error) {
	if !hashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid hash %q", hash)
	}
	return s.dir(org, "blobs", hash[:2], hash)
}

// PutBlob stores a blob, checking it hashes to what it claims.
func (s *Store) PutBlob(org, hash string, r io.Reader) error {
	p, err := s.blobPath(org, hash)
	if err != nil {
		return err
	}
	if _, err := os.Stat(p); err == nil {
		_, err := io.Copy(io.Discard, r)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), r); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hash {
		return fmt.Errorf("the blob hashes to %s, not %s", got, hash)
	}
	// Blobs are linked into builds, where anyone may need to read them.
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// PutTree records a tree whose blobs are all uploaded, and returns its digest:
// the sha256 of its canonical manifest, which names this exact source.
func (s *Store) PutTree(org string, entries []Entry) (string, error) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	var manifest strings.Builder
	for i, e := range entries {
		clean := path.Clean(e.Path)
		if e.Path == "" || clean != e.Path || strings.HasPrefix(clean, "../") || clean == ".." || path.IsAbs(clean) {
			return "", fmt.Errorf("invalid path %q", e.Path)
		}
		if i > 0 && entries[i-1].Path == e.Path {
			return "", fmt.Errorf("duplicate path %q", e.Path)
		}
		if !e.Mode.IsRegular() && e.Mode&fs.ModeSymlink == 0 {
			return "", fmt.Errorf("%s: only files and symlinks are supported", e.Path)
		}
		p, err := s.blobPath(org, e.Hash)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("%s: blob %s isn't uploaded", e.Path, e.Hash)
		}
		fmt.Fprintf(&manifest, "%o %s %s\n", uint32(e.Mode), e.Hash, e.Path)
	}
	sum := sha256.Sum256([]byte(manifest.String()))
	digest := hex.EncodeToString(sum[:])
	p, err := s.dir(org, "trees", digest+".json")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	data, _ := json.Marshal(entries)
	if err := os.WriteFile(p+".tmp", data, 0o600); err != nil {
		return "", err
	}
	return digest, os.Rename(p+".tmp", p)
}

// Materialize lays a tree out under dir, hard-linking blobs so nothing is copied.
func (s *Store) Materialize(org, digest, dir string) error {
	if !hashRe.MatchString(digest) {
		return fmt.Errorf("invalid tree %q", digest)
	}
	p, err := s.dir(org, "trees", digest+".json")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("tree %s: %w", digest, ErrUnknown)
	}
	if err != nil {
		return err
	}
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	for _, e := range entries {
		blob, err := s.blobPath(org, e.Hash)
		if err != nil {
			return err
		}
		dest := filepath.Join(dir, filepath.FromSlash(e.Path))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if e.Mode&fs.ModeSymlink != 0 {
			target, err := os.ReadFile(blob)
			if err != nil {
				return err
			}
			if err := os.Symlink(string(target), dest); err != nil {
				return err
			}
			continue
		}
		// Executable bits matter to builds; a hard link shares one mode per blob,
		// so executables get their own copy.
		if e.Mode&0o111 != 0 {
			if err := copyFile(blob, dest, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.Link(blob, dest); err != nil {
			if err := copyFile(blob, dest, 0o644); err != nil {
				return err
			}
			continue
		}
		if err := os.Chmod(dest, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dest string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Entries is a stored tree's manifest.
func (s *Store) Entries(org, digest string) ([]Entry, error) {
	if !hashRe.MatchString(digest) {
		return nil, fmt.Errorf("invalid tree %q", digest)
	}
	p, err := s.dir(org, "trees", digest+".json")
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("tree %s: %w", digest, ErrUnknown)
	}
	if err != nil {
		return nil, err
	}
	var entries []Entry
	return entries, json.Unmarshal(data, &entries)
}

// ReadBlob returns a stored blob's content.
func (s *Store) ReadBlob(org, hash string) ([]byte, error) {
	p, err := s.blobPath(org, hash)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// PutArchive stores the files and symlinks of a gzipped tar as a tree and
// returns its digest. Directories are implied by paths; anything else is refused.
func (s *Store) PutArchive(org string, r io.Reader) (string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return "", fmt.Errorf("the archive isn't gzipped: %w", err)
	}
	tr := tar.NewReader(zr)
	var entries []Entry
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("reading the archive: %w", err)
		}
		name := strings.TrimPrefix(path.Clean(h.Name), "./")
		var mode fs.FileMode
		var data []byte
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
			mode = 0o644
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			if data, err = io.ReadAll(tr); err != nil {
				return "", err
			}
		case tar.TypeSymlink:
			mode = fs.ModeSymlink | 0o777
			data = []byte(h.Linkname)
		default:
			return "", fmt.Errorf("%s: only files, directories and symlinks are supported", h.Name)
		}
		sum := sha256.Sum256(data)
		hash := hex.EncodeToString(sum[:])
		if err := s.PutBlob(org, hash, bytes.NewReader(data)); err != nil {
			return "", err
		}
		entries = append(entries, Entry{Path: name, Mode: mode, Hash: hash, Size: int64(len(data))})
	}
	return s.PutTree(org, entries)
}
