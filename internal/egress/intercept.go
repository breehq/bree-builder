package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"
)

// Credential is a header the proxy adds to a step's HTTPS requests to its
// hosts (ADR 0025). The step never sees it.
type Credential struct {
	Name   string `json:"name"`
	Hosts  Policy `json:"hosts"`
	Header string `json:"header"`
	Value  string `json:"value"`
	// Secret is the value as set, masked in the step's output.
	Secret string `json:"secret,omitempty"`
}

func (s *Session) credential(host string) *Credential {
	for i := range s.Credentials {
		if s.Credentials[i].Hosts.Allows(host) {
			return &s.Credentials[i]
		}
	}
	return nil
}

// CA signs the certificates a step sees for intercepted hosts. It's made
// for one step and trusted only in that step's containers.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// PEM is the CA's certificate.
	PEM []byte

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// NewCA makes a CA valid for a day.
func NewCA(name string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Bree build egress " + name},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), leaves: map[string]*tls.Certificate{}}, nil
}

func (ca *CA) leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.leaves[host]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    ca.cert.NotBefore,
		NotAfter:     ca.cert.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ca.leaves[host] = c
	return c, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

// intercept terminates the step's TLS with the step's CA and forwards its
// requests to host at ip, verifying the server, with the credential added.
func (p *Proxy) intercept(c *net.TCPConn, head []byte, host string, ip net.IP, port int, cred *Credential, s *Session) {
	client := tls.Server(&replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(head), c)}, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.CA.leaf(host) },
		NextProtos:     []string{"http/1.1"},
		MinVersion:     tls.VersionTLS12,
	})
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := client.Handshake(); err != nil {
		p.Log.Info("egress", "step", s.Step, "host", host, "port", port, "decision", "denied", "reason", "the step's TLS handshake failed", "error", err)
		if s.Log != nil {
			s.Log(fmt.Sprintf("[bree] egress: %s's TLS handshake failed; a tool that ignores SSL_CERT_FILE can't use the build's credential for it (%v)", host, err))
		}
		return
	}
	_ = client.SetDeadline(time.Time{})

	addr := net.JoinHostPort(ip.String(), fmt.Sprint(port))
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig:       &tls.Config{ServerName: host, RootCAs: p.Roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	defer transport.CloseIdleConnections()
	authority := host
	if port != 443 {
		authority = addr
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "https", authority, authority
			r.Out.Header.Set(cred.Header, cred.Value)
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A request for another host on this connection gets no credential.
		if h, _, err := net.SplitHostPort(r.Host); (err == nil && !strings.EqualFold(h, host)) || (err != nil && !strings.EqualFold(r.Host, host)) {
			http.Error(w, "Bree's egress proxy: this connection is for "+host, http.StatusMisdirectedRequest)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	s.record(Record{Host: host, Port: port, Decision: "allowed", Credential: cred.Name})
	p.Log.Info("egress", "step", s.Step, "host", host, "port", port, "address", ip.String(), "decision", "allowed", "credential", cred.Name)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Minute, IdleTimeout: 2 * time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
	_ = srv.Serve(newOneConn(client))
}

// replayConn reads what was already read from a connection before the rest.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// oneConn is a listener of one connection, whose Accept blocks after it
// until the connection closes, so Serve returns when it's done.
type oneConn struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func newOneConn(c net.Conn) *oneConn {
	o := &oneConn{done: make(chan struct{})}
	o.conn = &closeNotify{Conn: c, o: o}
	return o
}

func (o *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	o.once.Do(func() { c = o.conn })
	if c != nil {
		return c, nil
	}
	<-o.done
	return nil, net.ErrClosed
}

func (o *oneConn) Close() error   { return nil }
func (o *oneConn) Addr() net.Addr { return o.conn.LocalAddr() }

type closeNotify struct {
	net.Conn
	o    *oneConn
	once sync.Once
}

func (c *closeNotify) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.o.done) })
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
