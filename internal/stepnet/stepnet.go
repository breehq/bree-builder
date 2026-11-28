// Package stepnet gives each step its own network namespace (ADR 0023): a
// veth pair to the executor's namespace, a /30 of the pool's range, and NAT
// out. A step reaches DNS through the executor's resolvers and public
// addresses only: never another step, the executor, the cluster, or any
// private, loopback, link-local or reserved range. Its web traffic goes to
// the executor's egress proxy, which applies the build's policy.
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
	// DNS are the resolvers steps may query, on port 53.
	DNS []net.IP
	// ProxyPort, when set, receives steps' connections to ports 80 and 443.
	ProxyPort int
	// PublicPorts are other ports steps may reach on public addresses.
	PublicPorts []int
	// Allow are exceptions to the private ranges, such as a package mirror.
	Allow []Allowed

	mu   sync.Mutex
	used map[int]bool
	once sync.Once
	err  error
}

// Allowed is an address range and port steps may reach though it's private.
type Allowed struct {
	CIDR *net.IPNet
	Port int
}

// Blocked are the ranges no step reaches: private, shared, loopback,
// link-local, documentation, benchmarking, multicast and reserved.
var Blocked = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
}

// IsBlocked reports whether ip is in a range steps never reach.
func IsBlocked(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	for _, c := range Blocked {
		_, n, _ := net.ParseCIDR(c)
		if n.Contains(v4) {
			return true
		}
	}
	return false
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
		rules, err := p.ruleset()
		if err != nil {
			p.err = err
			return
		}
		_ = exec.Command("nft", "delete", "table", "inet", "bree_steps").Run()
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			p.err = fmt.Errorf("installing step firewall: %w: %s", err, out)
		}
	})
	return p.err
}

// ruleset is the pool's nftables table.
func (p *Pool) ruleset() (string, error) {
	r := p.Range.String()
	var b strings.Builder
	fmt.Fprintf(&b, "table inet bree_steps {\n")
	fmt.Fprintf(&b, "\tset blocked {\n\t\ttype ipv4_addr; flags interval;\n\t\telements = { %s }\n\t}\n", strings.Join(Blocked, ", "))
	fmt.Fprintf(&b, "\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	if p.ProxyPort > 0 {
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr != @blocked tcp dport { 80, 443 } redirect to :%d\n", r, p.ProxyPort)
	}
	fmt.Fprintf(&b, "\t}\n")
	fmt.Fprintf(&b, "\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tip saddr %[1]s ip daddr != %[1]s masquerade\n\t}\n", r)
	fmt.Fprintf(&b, "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	fmt.Fprintf(&b, "\t\tip daddr %s ct state established,related accept\n", r)
	fmt.Fprintf(&b, "\t\tip saddr %s ct state established,related accept\n", r)
	for _, d := range p.DNS {
		if d.To4() == nil {
			continue
		}
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr %s udp dport 53 accept\n\t\tip saddr %s ip daddr %s tcp dport 53 accept\n", r, d, r, d)
	}
	for _, a := range p.Allow {
		if a.CIDR == nil || a.Port <= 0 || a.Port > 65535 {
			return "", fmt.Errorf("bad step allowance %v", a)
		}
		fmt.Fprintf(&b, "\t\tip saddr %s ip daddr %s tcp dport %d accept\n", r, a.CIDR, a.Port)
	}
	fmt.Fprintf(&b, "\t\tip saddr %s ip daddr @blocked drop\n", r)
	if len(p.PublicPorts) > 0 {
		var ports []string
		for _, port := range p.PublicPorts {
			if port <= 0 || port > 65535 {
				return "", fmt.Errorf("bad public port %d", port)
			}
			ports = append(ports, fmt.Sprint(port))
		}
		fmt.Fprintf(&b, "\t\tip saddr %s tcp dport { %s } accept\n", r, strings.Join(ports, ", "))
	}
	if p.ProxyPort == 0 {
		fmt.Fprintf(&b, "\t\tip saddr %s tcp dport { 80, 443 } accept\n", r)
	}
	fmt.Fprintf(&b, "\t\tip saddr %s drop\n\t}\n", r)
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr %s ct state established,related accept\n", r)
	if p.ProxyPort > 0 {
		fmt.Fprintf(&b, "\t\tip saddr %s tcp dport %d accept\n", r, p.ProxyPort)
	}
	fmt.Fprintf(&b, "\t\tip saddr %s drop\n\t}\n}\n", r)
	return b.String(), nil
}

// ResolvConf returns the IPv4 nameservers in a resolv.conf.
func ResolvConf(path string) ([]net.IP, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip := net.ParseIP(f[1]); ip != nil && ip.To4() != nil {
				out = append(out, ip)
			}
		}
	}
	return out, nil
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
