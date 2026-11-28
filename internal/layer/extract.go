package layer

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ExtractOptions configure Extract.
type ExtractOptions struct {
	Whiteouts Whiteouts
}

// Extracted describes what Extract wrote.
type Extracted struct {
	Entries int
	Bytes   int64
	// Skipped lists entries this process can't create here (device nodes,
	// trusted.* xattrs in a user namespace), with why.
	Skipped []string
}

// Extract unpacks the uncompressed OCI layer tar r into dest, an empty
// directory, as an overlayfs lower layer: OCI whiteouts become overlay
// whiteouts in opts' form. Paths are resolved beneath dest without following
// symlinks, so no entry can write outside it.
func Extract(r io.Reader, dest string, opts ExtractOptions) (Extracted, error) {
	root, err := unix.Open(dest, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return Extracted{}, fmt.Errorf("opening %s: %w", dest, err)
	}
	defer unix.Close(root)
	x := &extractor{root: root, opts: opts.Whiteouts, dirs: map[string]int{}}
	defer x.close()

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return x.out, err
		}
		if err := x.entry(hdr, tr); err != nil {
			return x.out, fmt.Errorf("%s: %w", hdr.Name, err)
		}
	}
	// Directory times last: writing their children changed them.
	for i := len(x.dirTimes) - 1; i >= 0; i-- {
		d := x.dirTimes[i]
		fd, err := x.dir(d.rel, false)
		if err != nil {
			return x.out, err
		}
		ts := []unix.Timespec{unix.NsecToTimespec(d.mtime), unix.NsecToTimespec(d.mtime)}
		if err := unix.UtimesNanoAt(fd, ".", ts, 0); err != nil {
			return x.out, fmt.Errorf("%s: %w", d.rel, err)
		}
	}
	return x.out, nil
}

type dirTime struct {
	rel   string
	mtime int64
}

type extractor struct {
	root     int
	opts     Whiteouts
	dirs     map[string]int
	dirTimes []dirTime
	out      Extracted
}

func (x *extractor) close() {
	for _, fd := range x.dirs {
		unix.Close(fd)
	}
}

// clean returns an entry's path relative to the root, or an error when it
// would leave it.
func clean(name string) (string, error) {
	p := path.Clean("/" + strings.TrimPrefix(name, "./"))
	if p == "/" {
		return ".", nil
	}
	rel := strings.TrimPrefix(p, "/")
	if strings.HasPrefix(name, "/") || strings.Contains("/"+name+"/", "/../") {
		return "", fmt.Errorf("path leaves the layer")
	}
	return rel, nil
}

// dir returns an fd for directory rel beneath the root, creating missing
// directories when create is true. No component may be a symlink.
func (x *extractor) dir(rel string, create bool) (int, error) {
	if rel == "." || rel == "" {
		return x.root, nil
	}
	if fd, ok := x.dirs[rel]; ok {
		return fd, nil
	}
	parent, base := path.Split(rel)
	pfd, err := x.dir(strings.TrimSuffix(parent, "/"), create)
	if err != nil {
		return -1, err
	}
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	}
	fd, err := unix.Openat2(pfd, base, how)
	if errors.Is(err, unix.ENOENT) && create {
		if err := unix.Mkdirat(pfd, base, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, err
		}
		fd, err = unix.Openat2(pfd, base, how)
	}
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%s isn't a directory", rel)
		}
		return -1, err
	}
	x.dirs[rel] = fd
	return fd, nil
}

func (x *extractor) entry(hdr *tar.Header, r io.Reader) error {
	rel, err := clean(hdr.Name)
	if err != nil {
		return err
	}
	parent, base := path.Split(rel)
	parent = strings.TrimSuffix(parent, "/")
	if rel == "." {
		parent, base = "", "."
	}

	if base == opaqueMarker {
		fd, err := x.dir(parent, true)
		if err != nil {
			return err
		}
		x.out.Entries++
		return x.setOpaque(fd, "y")
	}
	if strings.HasPrefix(base, whiteoutPrefix) {
		fd, err := x.dir(parent, true)
		if err != nil {
			return err
		}
		x.out.Entries++
		return x.whiteout(fd, strings.TrimPrefix(base, whiteoutPrefix))
	}

	dfd, err := x.dir(parent, true)
	if err != nil {
		return err
	}
	if base != "." {
		if err := x.replace(dfd, base, hdr.Typeflag == tar.TypeDir); err != nil {
			return err
		}
	}

	switch hdr.Typeflag {
	case tar.TypeDir:
		if base != "." {
			if err := unix.Mkdirat(dfd, base, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
		}
		fd, err := x.dir(rel, false)
		if err != nil {
			return err
		}
		if err := x.attrs(fd, "", hdr, true); err != nil {
			return err
		}
		x.dirTimes = append(x.dirTimes, dirTime{rel, hdr.ModTime.UnixNano()})
	case tar.TypeReg, tar.TypeRegA:
		fd, err := unix.Openat(dfd, base, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		n, err := io.Copy(fdWriter(fd), r)
		x.out.Bytes += n
		if err == nil {
			err = x.attrs(fd, "", hdr, false)
		}
		unix.Close(fd)
		if err != nil {
			return err
		}
		ts := []unix.Timespec{unix.NsecToTimespec(hdr.ModTime.UnixNano()), unix.NsecToTimespec(hdr.ModTime.UnixNano())}
		if err := unix.UtimesNanoAt(dfd, base, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
	case tar.TypeSymlink:
		if err := unix.Symlinkat(hdr.Linkname, dfd, base); err != nil {
			return err
		}
		if err := x.attrs(dfd, base, hdr, false); err != nil {
			return err
		}
		ts := []unix.Timespec{unix.NsecToTimespec(hdr.ModTime.UnixNano()), unix.NsecToTimespec(hdr.ModTime.UnixNano())}
		if err := unix.UtimesNanoAt(dfd, base, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
	case tar.TypeLink:
		target, err := clean(hdr.Linkname)
		if err != nil {
			return fmt.Errorf("link target: %w", err)
		}
		tparent, tbase := path.Split(target)
		tfd, err := x.dir(strings.TrimSuffix(tparent, "/"), false)
		if err != nil {
			return fmt.Errorf("link target: %w", err)
		}
		if err := unix.Linkat(tfd, tbase, dfd, base, 0); err != nil {
			return err
		}
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		mode := uint32(unix.S_IFIFO)
		switch hdr.Typeflag {
		case tar.TypeChar:
			mode = unix.S_IFCHR
		case tar.TypeBlock:
			mode = unix.S_IFBLK
		}
		dev := int(unix.Mkdev(uint32(hdr.Devmajor), uint32(hdr.Devminor)))
		if err := unix.Mknodat(dfd, base, mode|0o600, dev); err != nil {
			if errors.Is(err, unix.EPERM) && mode != unix.S_IFIFO {
				x.out.Skipped = append(x.out.Skipped, rel+": device nodes can't be made here")
				return nil
			}
			return err
		}
		if err := x.attrs(dfd, base, hdr, false); err != nil {
			return err
		}
	case tar.TypeXGlobalHeader:
		return nil
	default:
		return fmt.Errorf("unsupported entry type %q", hdr.Typeflag)
	}
	x.out.Entries++
	return nil
}

// replace removes whatever is at base in dfd, unless both it and the new
// entry are directories.
func (x *extractor) replace(dfd int, base string, newIsDir bool) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
	if isDir && newIsDir {
		return nil
	}
	if isDir {
		return fmt.Errorf("replacing directory %s with a file", base)
	}
	return unix.Unlinkat(dfd, base, 0)
}

// attrs sets ownership, mode and xattrs: on fd itself when base is "", or on
// base in directory fd without following it.
func (x *extractor) attrs(fd int, base string, hdr *tar.Header, isDir bool) error {
	flags := 0
	target := base
	if base == "" {
		flags, target = unix.AT_EMPTY_PATH, ""
	} else {
		flags = unix.AT_SYMLINK_NOFOLLOW
	}
	if err := unix.Fchownat(fd, target, hdr.Uid, hdr.Gid, flags); err != nil {
		return fmt.Errorf("chown: %w", err)
	}
	if hdr.Typeflag != tar.TypeSymlink {
		mode := uint32(hdr.Mode & 0o7777)
		var err error
		switch {
		case isDir:
			err = unix.Fchmodat(fd, ".", mode, 0)
		case base == "":
			err = unix.Fchmod(fd, mode)
		default:
			err = unix.Fchmodat(fd, base, mode, 0)
		}
		if err != nil {
			return fmt.Errorf("chmod: %w", err)
		}
	}
	for key, value := range hdr.PAXRecords {
		name, ok := strings.CutPrefix(key, "SCHILY.xattr.")
		if !ok || overlayXattr(name) {
			continue
		}
		if err := setxattr(fd, base, name, value); err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOTSUP) {
				x.out.Skipped = append(x.out.Skipped, hdr.Name+": xattr "+name+": "+err.Error())
				continue
			}
			return fmt.Errorf("xattr %s: %w", name, err)
		}
	}
	return nil
}

// whiteout records that name, in directory fd, hides what lower layers hold.
func (x *extractor) whiteout(fd int, name string) error {
	if name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("bad whiteout")
	}
	if err := x.replace(fd, name, false); err != nil {
		return err
	}
	if x.opts == DeviceWhiteouts {
		return unix.Mknodat(fd, name, unix.S_IFCHR, 0)
	}
	f, err := unix.Openat(fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	err = unix.Fsetxattr(f, "user.overlay.whiteout", []byte("y"), 0)
	unix.Close(f)
	if err != nil {
		return err
	}
	// The parent tells overlayfs it holds xattr whiteouts, unless it's opaque.
	buf := make([]byte, 8)
	if n, err := unix.Getxattr(procPath(fd, ""), "user.overlay.opaque", buf); err == nil && string(buf[:n]) == "y" {
		return nil
	}
	if err := x.setOpaque(fd, "x"); err != nil {
		return err
	}
	return setxattr(fd, "", "user.overlay.whiteouts", "y")
}

func (x *extractor) setOpaque(fd int, value string) error {
	return setxattr(fd, "", x.opts.prefix()+"opaque", value)
}

// setxattr sets an xattr on fd itself, or on base in directory fd without
// following base.
func setxattr(fd int, base, name, value string) error {
	if base == "" {
		return unix.Setxattr(procPath(fd, ""), name, []byte(value), 0)
	}
	return unix.Lsetxattr(procPath(fd, base), name, []byte(value), 0)
}

func procPath(fd int, base string) string {
	p := "/proc/self/fd/" + strconv.Itoa(fd)
	if base != "" {
		p += "/" + base
	}
	return p
}

type fdWriter int

func (f fdWriter) Write(p []byte) (int, error) {
	n, err := unix.Write(int(f), p)
	if err == nil && n < len(p) {
		return n, io.ErrShortWrite
	}
	return n, err
}
