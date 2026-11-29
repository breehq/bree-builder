// Package egress is an executor's egress proxy (ADR 0023). Steps' connections
// to ports 80 and 443 are redirected to it. It reads the host a connection is
// for (TLS SNI, or the HTTP Host header), checks it against the step's
// policy, resolves it itself, and connects only to a public address it
// resolved, so a forged name can't reach another server.
package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Policy is the hosts a step may reach: "*" for any public host, "example.com"
// for that host, "*.example.com" for its subdomains.
type Policy []string

// Allows reports whether host is in the policy.
func (p Policy) Allows(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, pattern := range p {
		pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
		switch {
		case pattern == "*":
			return true
		case strings.HasPrefix(pattern, "*."):
			if strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1 {
				return true
			}
		case pattern == host:
			return true
		}
	}
	return false
}

// Session is one step's egress: whose it is, what it may reach, and where
// its decisions are reported.
type Session struct {
	Org, Step string
	Policy    Policy
	// Credentials are added to HTTPS requests to their hosts, which the
	// proxy intercepts with CA.
	Credentials []Credential
	CA          *CA
	// Log receives a line for each refused connection.
	Log func(string)

	mu      sync.Mutex
	records map[Record]int
}

// Record is one kind of connection a step made, for its audit summary.
type Record struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
	// Credential names the secret added to its requests.
	Credential string `json:"credential,omitempty"`
}

// Summary is a record with how many connections it covers.
type Summary struct {
	Record
	Count int `json:"count"`
}

func (s *Session) record(r Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = map[Record]int{}
	}
	s.records[r]++
}

// Summaries are the step's connections, grouped.
func (s *Session) Summaries() []Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Summary, 0, len(s.records))
	for r, n := range s.records {
		out = append(out, Summary{Record: r, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Decision < b.Decision
	})
	return out
}

// Proxy serves steps' redirected connections.
type Proxy struct {
	// Log carries the organization; an executor serves one.
	Log *slog.Logger
	// Resolve looks a host up; it defaults to the system resolver.
	Resolve func(ctx context.Context, host string) ([]net.IP, error)
	// Blocked reports addresses no step may reach.
	Blocked func(net.IP) bool
	// Roots verify intercepted hosts; nil is the system's.
	Roots *x509.CertPool

	mu       sync.Mutex
	sessions map[string]*Session
}

// Register routes connections from addr, a step's address, to s.
func (p *Proxy) Register(addr net.IP, s *Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions == nil {
		p.sessions = map[string]*Session{}
	}
	p.sessions[addr.String()] = s
}

// Unregister forgets a step's address.
func (p *Proxy) Unregister(addr net.IP) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sessions, addr.String())
}

func (p *Proxy) session(addr net.Addr) *Session {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[tcp.IP.String()]
}

// Serve accepts connections on l until it's closed.
func (p *Proxy) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go p.handle(c.(*net.TCPConn))
	}
}

func (p *Proxy) handle(c *net.TCPConn) {
	defer c.Close()
	s := p.session(c.RemoteAddr())
	if s == nil {
		return
	}
	dst, err := originalDst(c)
	if err != nil {
		p.Log.Warn("egress: no original destination", "step", s.Step, "error", err)
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	host, head, isTLS, err := sniff(c)
	_ = c.SetReadDeadline(time.Time{})
	port := dst.Port
	refuse := func(reason string) {
		s.record(Record{Host: orIP(host, dst.IP), Port: port, Decision: "denied", Reason: reason})
		p.Log.Info("egress", "step", s.Step, "host", host, "port", port, "decision", "denied", "reason", reason)
		if s.Log != nil {
			s.Log(fmt.Sprintf("[bree] egress denied: %s:%d (%s)", orIP(host, dst.IP), port, reason))
		}
		if !isTLS && err == nil {
			fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBree's egress policy refused %s: %s\n", host, reason)
		}
	}
	switch {
	case err != nil:
		refuse("couldn't read which host the connection is for")
		return
	case host == "":
		refuse("the connection names no host")
		return
	case net.ParseIP(host) != nil && !p.policyAllowsIPs(s):
		refuse("the policy names hosts, not addresses")
		return
	case !s.Policy.Allows(host):
		refuse("not in the build's egress policy")
		return
	}
	ip, err := p.resolve(host)
	if err != nil {
		refuse(err.Error())
		return
	}
	if isTLS && s.CA != nil {
		if cred := s.credential(host); cred != nil {
			p.intercept(c, head, host, ip, port, cred, s)
			return
		}
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), fmt.Sprint(port)), 10*time.Second)
	if err != nil {
		refuse("couldn't connect: " + err.Error())
		return
	}
	defer upstream.Close()
	s.record(Record{Host: host, Port: port, Decision: "allowed"})
	p.Log.Info("egress", "step", s.Step, "host", host, "port", port, "address", ip.String(), "decision", "allowed")
	if _, err := upstream.Write(head); err != nil {
		return
	}
	splice(c, upstream.(*net.TCPConn))
}

// policyAllowsIPs: a bare address is allowed only by a policy of any host.
func (p *Proxy) policyAllowsIPs(s *Session) bool {
	for _, h := range s.Policy {
		if h == "*" {
			return true
		}
	}
	return false
}

// resolve returns a public address for host, or why there's none.
func (p *Proxy) resolve(host string) (net.IP, error) {
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lookup := p.Resolve
		if lookup == nil {
			lookup = func(ctx context.Context, host string) ([]net.IP, error) {
				return net.DefaultResolver.LookupIP(ctx, "ip4", host)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var err error
		if ips, err = lookup(ctx, host); err != nil {
			return nil, fmt.Errorf("couldn't resolve it")
		}
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil && !p.Blocked(v4) {
			return v4, nil
		}
	}
	return nil, fmt.Errorf("it resolves only to private or reserved addresses")
}

func orIP(host string, ip net.IP) string {
	if host != "" {
		return host
	}
	return ip.String()
}

// sniff reads the start of a connection: the host it names, the bytes read,
// and whether it's TLS.
func sniff(c net.Conn) (host string, head []byte, isTLS bool, err error) {
	var buf bytes.Buffer
	r := bufio.NewReaderSize(io.TeeReader(c, &buf), 16*1024)
	first, err := r.Peek(1)
	if err != nil {
		return "", nil, false, err
	}
	if first[0] == 0x16 {
		host, err = sniName(r)
		// Whatever the parser buffered was read from the connection too.
		return host, buf.Bytes(), true, err
	}
	req, err := http.ReadRequest(r)
	if err != nil {
		return "", nil, false, err
	}
	req.Body.Close()
	h := req.Host
	if hh, _, splitErr := net.SplitHostPort(h); splitErr == nil {
		h = hh
	}
	return h, buf.Bytes(), false, nil
}

// sniName reads a TLS ClientHello and returns its server name, using the
// standard library's parser on a connection that never writes back.
func sniName(r io.Reader) (string, error) {
	var name string
	var seen bool
	errStop := errors.New("stop")
	srv := tls.Server(readOnly{r}, &tls.Config{
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			name, seen = hi.ServerName, true
			return nil, errStop
		},
	})
	err := srv.Handshake()
	if seen {
		return name, nil
	}
	return "", fmt.Errorf("not a TLS ClientHello: %w", err)
}

type readOnly struct{ r io.Reader }

func (c readOnly) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (readOnly) Write(p []byte) (int, error)      { return 0, io.ErrClosedPipe }
func (readOnly) Close() error                     { return nil }
func (readOnly) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (readOnly) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (readOnly) SetDeadline(time.Time) error      { return nil }
func (readOnly) SetReadDeadline(time.Time) error  { return nil }
func (readOnly) SetWriteDeadline(time.Time) error { return nil }

// originalDst is where a redirected connection was going.
func originalDst(c *net.TCPConn) (*net.TCPAddr, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var addr *net.TCPAddr
	var serr error
	err = raw.Control(func(fd uintptr) {
		mreq, err := unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, unix.SO_ORIGINAL_DST)
		if err != nil {
			serr = err
			return
		}
		b := mreq.Multiaddr
		addr = &net.TCPAddr{IP: net.IPv4(b[4], b[5], b[6], b[7]), Port: int(b[2])<<8 | int(b[3])}
	})
	if err == nil {
		err = serr
	}
	return addr, err
}

// splice copies both ways until either side closes.
func splice(a, b *net.TCPConn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, a); _ = b.CloseWrite(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(a, b); _ = a.CloseWrite(); done <- struct{}{} }()
	<-done
	<-done
}
