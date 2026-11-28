// Package sandbox runs a step's containers with runc (ADR 0023). A step
// container's first process is Bree's init, which holds the container open
// and reaps orphans; the step's command and its command services run in it
// with runc exec. Image services run as sibling containers in the step's
// network namespace.
package sandbox

import (
	"fmt"

	"github.com/moby/profiles/seccomp"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// InitPath is where Bree's init is mounted in a step container.
const InitPath = "/.bree/init"

// Config describes a container.
type Config struct {
	ID       string
	Rootfs   string
	Hostname string
	// NetNS is the network namespace to join, by path.
	NetNS string
	// Args is the container's first process. Empty runs Bree's init, from
	// InitBinary on the host.
	Args       []string
	InitBinary string
	Env        []string
	Cwd        string
	UID, GID   uint32
	// Mounts are added to the defaults.
	Mounts []specs.Mount
	// Resources limits the container's cgroup. Zero values don't limit.
	CPUMillicores int64
	MemoryBytes   int64
	Pids          int64
	// CgroupParent is the cgroup containers are created under.
	CgroupParent string
	// Capabilities are added to the default set.
	Capabilities []string
}

// defaultCapabilities are what container runtimes grant by default.
var defaultCapabilities = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD",
	"CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP",
	"CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}

var maskedPaths = []string{
	"/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
	"/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi",
	"/sys/firmware", "/sys/devices/virtual/powercap",
}

var readonlyPaths = []string{
	"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger",
}

func capabilities(extra []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range append(append([]string{}, defaultCapabilities...), extra...) {
		if len(c) < 4 || c[:4] != "CAP_" {
			c = "CAP_" + c
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// Spec returns the OCI runtime spec for c.
func (c Config) Spec() (*specs.Spec, error) {
	if c.ID == "" || c.Rootfs == "" {
		return nil, fmt.Errorf("a container needs an id and a root file system")
	}
	args := c.Args
	mounts := []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=1g"}},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		{Destination: "/sys/fs/cgroup", Type: "cgroup", Source: "cgroup", Options: []string{"nosuid", "noexec", "nodev", "relatime", "ro"}},
	}
	if len(args) == 0 {
		if c.InitBinary == "" {
			return nil, fmt.Errorf("a step container needs Bree's init")
		}
		args = []string{InitPath, "init"}
		mounts = append(mounts, specs.Mount{Destination: InitPath, Type: "bind", Source: c.InitBinary, Options: []string{"rbind", "ro", "nosuid", "nodev"}})
	}
	mounts = append(mounts, c.Mounts...)

	caps := capabilities(c.Capabilities)
	cwd := c.Cwd
	if cwd == "" {
		cwd = "/"
	}
	env := c.Env
	if len(env) == 0 {
		env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	}

	namespaces := []specs.LinuxNamespace{
		{Type: specs.PIDNamespace}, {Type: specs.IPCNamespace}, {Type: specs.UTSNamespace},
		{Type: specs.MountNamespace}, {Type: specs.CgroupNamespace},
		{Type: specs.NetworkNamespace, Path: c.NetNS},
	}

	resources := &specs.LinuxResources{
		Devices: []specs.LinuxDeviceCgroup{{Allow: false, Access: "rwm"}},
	}
	if c.MemoryBytes > 0 {
		resources.Memory = &specs.LinuxMemory{Limit: &c.MemoryBytes}
	}
	if c.CPUMillicores > 0 {
		period := uint64(100000)
		quota := c.CPUMillicores * 100
		resources.CPU = &specs.LinuxCPU{Period: &period, Quota: &quota}
	}
	if c.Pids > 0 {
		resources.Pids = &specs.LinuxPids{Limit: &c.Pids}
	}
	for _, d := range []struct {
		major, minor int64
	}{{1, 3}, {1, 5}, {1, 7}, {1, 8}, {1, 9}, {5, 0}, {5, 1}, {5, 2}, {136, -1}, {10, 229}} {
		major, minor := d.major, d.minor
		dev := specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: &major, Access: "rwm"}
		if minor >= 0 {
			dev.Minor = &minor
		}
		resources.Devices = append(resources.Devices, dev)
	}

	parent := c.CgroupParent
	if parent == "" {
		parent = "/bree"
	}
	spec := &specs.Spec{
		Version:  specs.Version,
		Hostname: c.Hostname,
		Root:     &specs.Root{Path: c.Rootfs},
		Process: &specs.Process{
			Args: args,
			Env:  env,
			Cwd:  cwd,
			User: specs.User{UID: c.UID, GID: c.GID},
			Capabilities: &specs.LinuxCapabilities{
				Bounding: caps, Effective: caps, Permitted: caps,
			},
			Rlimits:         nofile(),
			NoNewPrivileges: false,
		},
		Mounts: mounts,
		Linux: &specs.Linux{
			Namespaces:    namespaces,
			CgroupsPath:   parent + "/" + c.ID,
			Resources:     resources,
			MaskedPaths:   maskedPaths,
			ReadonlyPaths: readonlyPaths,
		},
	}
	// The default profile container runtimes apply, adjusted to the capabilities granted.
	profile, err := seccomp.GetDefaultProfile(spec)
	if err != nil {
		return nil, fmt.Errorf("seccomp profile: %w", err)
	}
	spec.Linux.Seccomp = profile
	return spec, nil
}

// nofile raises containers' open-file limit to the executor's hard limit,
// which a process in a user namespace can't exceed.
func nofile() []specs.POSIXRlimit {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		return nil
	}
	return []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE", Hard: lim.Max, Soft: lim.Max}}
}
