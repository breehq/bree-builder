package layer

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/moby/patternmatcher"
	"golang.org/x/sys/unix"
)

// Captured describes a layer written by Capture.
type Captured struct {
	// DiffID is the sha256 of the uncompressed tar; Digest of the gzip blob.
	DiffID, Digest string
	// ContentID hashes every entry but its modification time, so a layer
	// rebuilt with the same files has the same ContentID.
	ContentID string
	Size           int64
	Entries        int
	// Empty is true when nothing was captured.
	Empty bool
}

// CaptureOptions configure Capture.
type CaptureOptions struct {
	Whiteouts Whiteouts
	// Exclude holds patterns, relative to the layer's root, of paths left
	// out of the layer. A directory matches with everything below it.
	Exclude []string
	// Prefix places the captured tree under this path in the layer, with
	// directories for each of its components.
	Prefix string
}

// Capture writes the overlay upper directory upper as a gzipped OCI layer to
// w. Entries are in lexical order with PAX headers, so the same tree gives
// the same bytes.
func Capture(upper string, opts CaptureOptions, w io.Writer) (Captured, error) {
	var exclude *patternmatcher.PatternMatcher
	if len(opts.Exclude) > 0 {
		pm, err := patternmatcher.New(opts.Exclude)
		if err != nil {
			return Captured{}, fmt.Errorf("output filter: %w", err)
		}
		exclude = pm
	}

	blob := sha256.New()
	counted := &countingWriter{w: io.MultiWriter(w, blob)}
	gz, err := gzip.NewWriterLevel(counted, gzip.BestSpeed)
	if err != nil {
		return Captured{}, err
	}
	gz.Header.ModTime = time.Time{}
	diff := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(gz, diff))

	c := &capture{root: upper, opts: opts, exclude: exclude, tw: tw, links: map[inode]string{}, content: sha256.New()}
	c.prefix = strings.Trim(filepath.ToSlash(filepath.Clean("/"+opts.Prefix)), "/")
	if err := c.dir(""); err != nil {
		return Captured{}, err
	}
	if c.prefix != "" && c.entries == c.prefixDirs {
		c.entries = 0
	}
	if err := tw.Close(); err != nil {
		return Captured{}, err
	}
	if err := gz.Close(); err != nil {
		return Captured{}, err
	}
	return Captured{
		DiffID:    digestOf(diff),
		Digest:    digestOf(blob),
		ContentID: digestOf(c.content),
		Size:    counted.n,
		Entries: c.entries,
		Empty:   c.entries == 0,
	}, nil
}

type inode struct{ dev, ino uint64 }

type capture struct {
	root       string
	opts       CaptureOptions
	exclude    *patternmatcher.PatternMatcher
	tw         *tar.Writer
	links      map[inode]string
	entries    int
	prefix     string
	prefixDone bool
	prefixDirs int
	content    hash.Hash
}

// writePrefix writes the directories of the prefix before the first entry.
func (c *capture) writePrefix() error {
	if c.prefix == "" || c.prefixDone {
		return nil
	}
	c.prefixDone = true
	parts := strings.Split(c.prefix, "/")
	for i := range parts {
		name := strings.Join(parts[:i+1], "/") + "/"
		if err := c.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755, Format: tar.FormatPAX}); err != nil {
			return err
		}
		c.entries++
		c.prefixDirs++
	}
	return nil
}

// dir writes the entries below rel, a directory relative to the root.
func (c *capture) dir(rel string) error {
	full := filepath.Join(c.root, rel)
	entries, err := os.ReadDir(full)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		if err := c.entry(filepath.Join(rel, name)); err != nil {
			return err
		}
	}
	return nil
}

func (c *capture) excluded(rel string) (bool, error) {
	if c.exclude == nil {
		return false, nil
	}
	return c.exclude.MatchesOrParentMatches(rel)
}

func (c *capture) entry(rel string) error {
	if skip, err := c.excluded(rel); err != nil || skip {
		return err
	}
	full := filepath.Join(c.root, rel)
	var st unix.Stat_t
	if err := unix.Lstat(full, &st); err != nil {
		return err
	}
	name := filepath.ToSlash(rel)
	if c.prefix != "" {
		if err := c.writePrefix(); err != nil {
			return err
		}
		name = c.prefix + "/" + name
	}
	dirName, base := filepath.Split(name)

	if c.whiteout(full, &st) {
		return c.write(&tar.Header{Typeflag: tar.TypeReg, Name: dirName + whiteoutPrefix + base, Mode: 0o644, Format: tar.FormatPAX}, nil)
	}

	hdr, err := header(full, name, &st)
	if err != nil {
		return err
	}

	switch hdr.Typeflag {
	case tar.TypeDir:
		hdr.Name += "/"
		if err := c.write(hdr, nil); err != nil {
			return err
		}
		if v, _ := getxattr(full, c.opts.Whiteouts.prefix()+"opaque"); v == "y" {
			if err := c.write(&tar.Header{Typeflag: tar.TypeReg, Name: name + "/" + opaqueMarker, Mode: 0o644, Format: tar.FormatPAX}, nil); err != nil {
				return err
			}
		}
		return c.dir(rel)
	case tar.TypeReg:
		if st.Nlink > 1 {
			key := inode{uint64(st.Dev), st.Ino}
			if first, ok := c.links[key]; ok {
				hdr.Typeflag, hdr.Linkname, hdr.Size = tar.TypeLink, first, 0
				return c.write(hdr, nil)
			}
			c.links[key] = name
		}
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		return c.write(hdr, f)
	default:
		return c.write(hdr, nil)
	}
}

// whiteout reports whether the file at full records a deletion.
func (c *capture) whiteout(full string, st *unix.Stat_t) bool {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		return st.Rdev == 0
	case unix.S_IFREG:
		if st.Size != 0 {
			return false
		}
		for _, prefix := range []string{"user.overlay.", "trusted.overlay."} {
			if _, ok := getxattr(full, prefix+"whiteout"); ok {
				return true
			}
		}
	}
	return false
}

func (c *capture) write(hdr *tar.Header, r io.Reader) error {
	if err := c.tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("%s: %w", hdr.Name, err)
	}
	file := sha256.New()
	if r != nil {
		if _, err := io.Copy(c.tw, io.TeeReader(r, file)); err != nil {
			return fmt.Errorf("%s: %w", hdr.Name, err)
		}
	}
	ContentRecord(c.content, hdr, file.Sum(nil))
	c.entries++
	return nil
}

// ContentRecord writes what of an entry a ContentID covers: everything but
// its times, with its body's sha256.
func ContentRecord(w io.Writer, hdr *tar.Header, body []byte) {
	keys := make([]string, 0, len(hdr.PAXRecords))
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "SCHILY.xattr.") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var xattrs strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&xattrs, "%s=%x;", k, hdr.PAXRecords[k])
	}
	fmt.Fprintf(w, "%q %c %o %d %d %q %d %d %s %x\n", hdr.Name, hdr.Typeflag, hdr.Mode, hdr.Uid, hdr.Gid, hdr.Linkname, hdr.Devmajor, hdr.Devminor, xattrs.String(), body)
}

// header builds a tar header for the file at full, named name, with its
// xattrs other than overlayfs's own.
func header(full, name string, st *unix.Stat_t) (*tar.Header, error) {
	hdr := &tar.Header{
		Name:    name,
		Mode:    int64(st.Mode & 0o7777),
		Uid:     int(st.Uid),
		Gid:     int(st.Gid),
		ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		Format:  tar.FormatPAX,
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		hdr.Typeflag = tar.TypeDir
	case unix.S_IFREG:
		hdr.Typeflag, hdr.Size = tar.TypeReg, st.Size
	case unix.S_IFLNK:
		target, err := os.Readlink(full)
		if err != nil {
			return nil, err
		}
		hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, target
	case unix.S_IFCHR:
		hdr.Typeflag = tar.TypeChar
		hdr.Devmajor, hdr.Devminor = int64(unix.Major(st.Rdev)), int64(unix.Minor(st.Rdev))
	case unix.S_IFBLK:
		hdr.Typeflag = tar.TypeBlock
		hdr.Devmajor, hdr.Devminor = int64(unix.Major(st.Rdev)), int64(unix.Minor(st.Rdev))
	case unix.S_IFIFO:
		hdr.Typeflag = tar.TypeFifo
	case unix.S_IFSOCK:
		return nil, fmt.Errorf("%s: sockets can't be part of a layer", name)
	default:
		return nil, fmt.Errorf("%s: unsupported file type %o", name, st.Mode&unix.S_IFMT)
	}
	xattrs, err := listXattrs(full)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	for k, v := range xattrs {
		if hdr.PAXRecords == nil {
			hdr.PAXRecords = map[string]string{}
		}
		hdr.PAXRecords["SCHILY.xattr."+k] = v
	}
	return hdr, nil
}

func listXattrs(path string) (map[string]string, error) {
	size, err := unix.Llistxattr(path, nil)
	if err != nil {
		if err == unix.ENOTSUP {
			return nil, nil
		}
		return nil, err
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	size, err = unix.Llistxattr(path, buf)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, name := range strings.Split(strings.TrimRight(string(buf[:size]), "\x00"), "\x00") {
		if name == "" || overlayXattr(name) {
			continue
		}
		vsize, err := unix.Lgetxattr(path, name, nil)
		if err != nil {
			return nil, err
		}
		val := make([]byte, vsize)
		if vsize > 0 {
			if vsize, err = unix.Lgetxattr(path, name, val); err != nil {
				return nil, err
			}
		}
		out[name] = string(val[:vsize])
	}
	return out, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func digestOf(h hash.Hash) string { return "sha256:" + hex.EncodeToString(h.Sum(nil)) }
