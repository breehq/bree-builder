// Package overlay mounts overlayfs with the kernel's mount API (ADR 0023):
// one fsconfig call per lower layer, so the number of layers isn't bounded by
// the length of a mount option string.
package overlay

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// Mount describes an overlay.
type Mount struct {
	// Lowers are the read-only layers, topmost first.
	Lowers []string
	// Upper and Work are the writable layer and overlayfs's scratch
	// directory, on the same file system. Both empty mounts read-only.
	Upper, Work string
	// UserXattr stores overlay metadata in user.* xattrs, for mounts made in
	// a user namespace.
	UserXattr bool
}

// MountAt mounts m at target.
func MountAt(m Mount, target string) error {
	if len(m.Lowers) == 0 {
		return errors.New("an overlay needs at least one lower layer")
	}
	if (m.Upper == "") != (m.Work == "") {
		return errors.New("an overlay needs both an upper and a work directory, or neither")
	}
	fsfd, err := unix.Fsopen("overlay", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return fmt.Errorf("fsopen overlay: %w", err)
	}
	defer unix.Close(fsfd)

	set := func(key, value string) error {
		if err := unix.FsconfigSetString(fsfd, key, value); err != nil {
			return fmt.Errorf("overlay %s=%s: %w%s", key, value, err, kernelLog(fsfd))
		}
		return nil
	}
	for _, l := range m.Lowers {
		if err := set("lowerdir+", l); err != nil {
			return err
		}
	}
	if m.Upper != "" {
		if err := set("upperdir", m.Upper); err != nil {
			return err
		}
		if err := set("workdir", m.Work); err != nil {
			return err
		}
	}
	if m.UserXattr {
		if err := unix.FsconfigSetFlag(fsfd, "userxattr"); err != nil {
			return fmt.Errorf("overlay userxattr: %w%s", err, kernelLog(fsfd))
		}
	}
	// Layers move between machines as tarballs, which can't carry redirects,
	// metacopy-only files or index entries.
	for key, value := range map[string]string{"redirect_dir": "off", "metacopy": "off", "index": "off"} {
		if m.UserXattr && key != "index" {
			continue
		}
		if err := set(key, value); err != nil {
			return err
		}
	}
	if err := unix.FsconfigCreate(fsfd); err != nil {
		return fmt.Errorf("creating overlay: %w%s", err, kernelLog(fsfd))
	}
	mfd, err := unix.Fsmount(fsfd, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("fsmount overlay: %w%s", err, kernelLog(fsfd))
	}
	defer unix.Close(mfd)
	if err := unix.MoveMount(mfd, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("mounting overlay at %s: %w", target, err)
	}
	return nil
}

// Unmount detaches the mount at target. Busy mounts are detached lazily.
func Unmount(target string) error {
	err := unix.Unmount(target, 0)
	if errors.Is(err, unix.EBUSY) {
		err = unix.Unmount(target, unix.MNT_DETACH)
	}
	if errors.Is(err, unix.EINVAL) {
		return nil
	}
	return err
}

// kernelLog drains the messages the kernel left on an fs context.
func kernelLog(fsfd int) string {
	var msgs []string
	buf := make([]byte, 1024)
	for {
		n, err := unix.Read(fsfd, buf)
		if err != nil || n <= 0 {
			break
		}
		msgs = append(msgs, strings.TrimSpace(string(buf[:n])))
	}
	if len(msgs) == 0 {
		return ""
	}
	return " (" + strings.Join(msgs, "; ") + ")"
}

// UserNamespaced reports whether this process runs in a user namespace other
// than the initial one, where overlays need userxattr.
func UserNamespaced() bool {
	buf := make([]byte, 256)
	fd, err := unix.Open("/proc/self/uid_map", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	n, _ := unix.Read(fd, buf)
	unix.Close(fd)
	fields := strings.Fields(string(buf[:max(n, 0)]))
	return !(len(fields) >= 3 && fields[0] == "0" && fields[1] == "0" && fields[2] == "4294967295")
}
