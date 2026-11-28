// Package stepnet gives each step its own network namespace (ADR 0023): a
// veth pair to the executor's namespace, a /30 of the pool's range, and NAT
// out. Steps can't reach each other, the executor itself, or link-local
// addresses such as cloud metadata services.
package stepnet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Pool hands out step networks from one IPv4 range.
type Pool struct {
	// Dir holds the bind mounts that keep namespaces alive.
	Dir string
	// Range is the IPv4 range step networks come from, at most a /16.
	Range *net.IPNet

	mu   sync.Mutex
	used map[int]bool
	once sync.Once
	err  error
}

// Net is one step's network.
type Net struct {
	// Path is the namespace's bind mount, for an OCI runtime spec.
	Path          string
	HostIf        string
	Gateway, Addr net.IP
	pool          *Pool
	index         int
}

// NewPool returns a pool over cidr, keeping namespaces under dir.
func NewPool(dir, cidr string) (*Pool, error) {
	_, r, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	if ones, bits := r.Mask.Size(); bits != 32 || ones > 16 || ones < 8 {
		return nil, fmt.Errorf("step network range %s must be an IPv4 /8 to /16", cidr)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Pool{Dir: dir, Range: r, used: map[int]bool{}}, nil
}

func (p *Pool) slots() int {
	ones, _ := p.Range.Mask.Size()
	return 1 << (32 - ones - 2)
}

// addr returns the index'th /30's host-side and step-side addresses.
func (p *Pool) addr(index, host int) net.IP {
	base := p.Range.IP.To4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	n += uint32(index)*4 + uint32(host)
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

// setup enables forwarding and installs the pool's firewall, once.
func (p *Pool) setup() error {
	p.once.Do(func() {
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0); err != nil {
			p.err = fmt.Errorf("enabling forwarding: %w", err)
			return
		}
		r := p.Range.String()
		rules := fmt.Sprintf(`table inet bree_steps {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %[1]s ip daddr != %[1]s masquerade
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip saddr %[1]s ip daddr %[1]s drop
		ip saddr %[1]s ip daddr 169.254.0.0/16 drop
	}
	chain input {
		type filter hook input priority filter; policy accept;
		ip saddr %[1]s ct state established,related accept
		ip saddr %[1]s drop
	}
}
`, r)
		_ = exec.Command("nft", "delete", "table", "inet", "bree_steps").Run()
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			p.err = fmt.Errorf("installing step firewall: %w: %s", err, out)
		}
	})
	return p.err
}

// CreateOffline makes a network namespace for the step id with only
// loopback: its services reach each other, nothing else is reachable.
func (p *Pool) CreateOffline(id string) (*Net, error) {
	n := &Net{Path: filepath.Join(p.Dir, id), pool: p, index: -1}
	if err := newNamespace(n.Path); err != nil {
		_ = n.Close()
		return nil, err
	}
	ns, err := netns.GetFromPath(n.Path)
	if err != nil {
		_ = n.Close()
		return nil, err
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		_ = n.Close()
		return nil, err
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err == nil {
		err = h.LinkSetUp(lo)
	}
	if err != nil {
		_ = n.Close()
		return nil, err
	}
	return n, nil
}

// Create makes a network for the step id.
func (p *Pool) Create(id string) (n *Net, err error) {
	if err := p.setup(); err != nil {
		return nil, err
	}
	index, err := p.take()
	if err != nil {
		return nil, err
	}
	n = &Net{
		Path:    filepath.Join(p.Dir, id),
		HostIf:  fmt.Sprintf("bs%d", index),
		Gateway: p.addr(index, 1),
		Addr:    p.addr(index, 2),
		pool:    p,
		index:   index,
	}
	defer func() {
		if err != nil {
			_ = n.Close()
		}
	}()
	if err := newNamespace(n.Path); err != nil {
		return nil, err
	}
	if err := n.wire(); err != nil {
		return nil, err
	}
	return n, nil
}

func (p *Pool) take() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < p.slots(); i++ {
		if !p.used[i] {
			p.used[i] = true
			return i, nil
		}
	}
	return 0, errors.New("no step networks left")
}

// newNamespace creates a network namespace kept alive by a bind mount at path.
func newNamespace(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o400)
	if err != nil {
		return err
	}
	f.Close()

	errc := make(chan error, 1)
	go func() {
		// The thread changes namespace; it's never returned to the scheduler.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("unshare: %w", err)
			return
		}
		src := fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())
		if err := unix.Mount(src, path, "", unix.MS_BIND, ""); err != nil {
			errc <- fmt.Errorf("pinning namespace: %w", err)
			return
		}
		errc <- nil
	}()
	return <-errc
}

// wire connects the namespace to the executor's.
func (n *Net) wire() error {
	ns, err := netns.GetFromPath(n.Path)
	if err != nil {
		return err
	}
	defer ns.Close()
	peer := n.HostIf + "p"
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: n.HostIf, MTU: hostMTU()}, PeerName: peer}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("creating veth: %w", err)
	}
	host, err := netlink.LinkByName(n.HostIf)
	if err != nil {
		return err
	}
	if err := netlink.AddrAdd(host, &netlink.Addr{IPNet: &net.IPNet{IP: n.Gateway, Mask: net.CIDRMask(30, 32)}}); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return err
	}
	inner, err := netlink.LinkByName(peer)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetNsFd(inner, int(ns)); err != nil {
		return fmt.Errorf("moving veth: %w", err)
	}

	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	inner, err = h.LinkByName(peer)
	if err != nil {
		return err
	}
	if err := h.LinkSetName(inner, "eth0"); err != nil {
		return err
	}
	if err := h.AddrAdd(inner, &netlink.Addr{IPNet: &net.IPNet{IP: n.Addr, Mask: net.CIDRMask(30, 32)}}); err != nil {
		return err
	}
	if err := h.LinkSetUp(inner); err != nil {
		return err
	}
	lo, err := h.LinkByName("lo")
	if err != nil {
		return err
	}
	if err := h.LinkSetUp(lo); err != nil {
		return err
	}
	return h.RouteAdd(&netlink.Route{LinkIndex: inner.Attrs().Index, Gw: n.Gateway})
}

// hostMTU is the MTU of the executor's default route, so steps don't send
// packets larger than its network carries.
func hostMTU() int {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err == nil {
		for _, r := range routes {
			if r.Dst == nil || r.Dst.IP.IsUnspecified() {
				if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
					return l.Attrs().MTU
				}
			}
		}
	}
	return 1500
}

// Close removes the network and frees its addresses.
func (n *Net) Close() error {
	var errs []error
	if n.HostIf != "" {
		if l, err := netlink.LinkByName(n.HostIf); err == nil {
			if err := netlink.LinkDel(l); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := unix.Unmount(n.Path, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		errs = append(errs, err)
	}
	if err := os.Remove(n.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if n.index >= 0 {
		n.pool.mu.Lock()
		delete(n.pool.used, n.index)
		n.pool.mu.Unlock()
	}
	return errors.Join(errs...)
}
