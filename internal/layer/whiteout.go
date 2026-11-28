// Package layer converts between overlayfs directories and OCI layer
// tarballs (ADR 0023). Capture turns a step's writable overlay layer into a
// layer; Extract unpacks a layer into a directory an overlay can use as a
// lower layer.
package layer

import (
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// OCI whiteout names.
const (
	whiteoutPrefix = ".wh."
	opaqueMarker   = ".wh..wh..opq"
)

// Whiteouts says how an overlay directory records deletions.
type Whiteouts int

const (
	// DeviceWhiteouts are 0/0 character devices and trusted.overlay.* xattrs:
	// overlayfs mounted with full privileges.
	DeviceWhiteouts Whiteouts = iota
	// XattrWhiteouts are empty files marked with user.overlay.* xattrs:
	// overlayfs mounted with userxattr in a user namespace, where mknod of a
	// whiteout device is refused.
	XattrWhiteouts
)

func (w Whiteouts) prefix() string {
	if w == XattrWhiteouts {
		return "user.overlay."
	}
	return "trusted.overlay."
}

func (w Whiteouts) String() string {
	if w == XattrWhiteouts {
		return "xattr"
	}
	return "device"
}

// overlayXattr reports whether an xattr belongs to overlayfs itself. Those
// never travel in a layer: a crafted one could redirect lookups or hide files.
func overlayXattr(name string) bool {
	return strings.HasPrefix(name, "trusted.overlay.") || strings.HasPrefix(name, "user.overlay.")
}

// Probe returns how overlay directories under dir must record whiteouts: as
// devices when this process can make one there, as xattrs otherwise.
func Probe(dir string) (Whiteouts, error) {
	path := dir + "/.bree-whiteout-probe"
	_ = unix.Unlink(path)
	err := unix.Mknod(path, unix.S_IFCHR, 0)
	if err == nil {
		_ = unix.Unlink(path)
		return DeviceWhiteouts, nil
	}
	if errors.Is(err, unix.EPERM) {
		return XattrWhiteouts, nil
	}
	return 0, err
}

func getxattr(path, name string) (string, bool) {
	buf := make([]byte, 64)
	n, err := unix.Lgetxattr(path, name, buf)
	if err != nil {
		return "", false
	}
	return string(buf[:n]), true
}
