package egress

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInterceptAddsTheCredentialAndVerifiesTheServer(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Host+" "+r.Header.Get("Authorization"))
	}))
	defer upstream.Close()
	_, portStr, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())

	ca, err := NewCA("s1")
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{Step: "s1", CA: ca, Credentials: []Credential{{Name: "npm", Hosts: Policy{"example.com"}, Header: "Authorization", Value: "Bearer tok"}}}
	p := &Proxy{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Roots: roots}

	get := func(host, path, hostHeader string, trust *x509.CertPool) (string, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var port int
			for _, ch := range portStr {
				port = port*10 + int(ch-'0')
			}
			p.intercept(c.(*net.TCPConn), nil, host, net.ParseIP("127.0.0.1"), port, s.credential(host), s)
			c.Close()
		}()
		conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: host, RootCAs: trust})
		if err != nil {
			return "", err
		}
		defer conn.Close()
		io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+hostHeader+"\r\nAuthorization: Bearer forged\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Status + " " + string(b), nil
	}

	stepTrust := x509.NewCertPool()
	stepTrust.AppendCertsFromPEM(ca.PEM)
	got, err := get("example.com", "/x", "example.com", stepTrust)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "200") || !strings.HasSuffix(got, "Bearer tok") {
		t.Errorf("the request reached the server as %q", got)
	}
	if sums := s.Summaries(); len(sums) != 1 || sums[0].Credential != "npm" {
		t.Errorf("summaries: %+v", sums)
	}

	if got, err := get("example.com", "/x", "other.example.org", stepTrust); err != nil || !strings.HasPrefix(got, "421") {
		t.Errorf("a request for another host on the connection: %q %v", got, err)
	}

	if _, err := get("example.com", "/x", "example.com", nil); err == nil {
		t.Errorf("a client that doesn't trust the step's CA connected")
	}

	// A server the proxy can't verify gets nothing.
	p.Roots = x509.NewCertPool()
	if got, _ := get("example.com", "/x", "example.com", stepTrust); !strings.HasPrefix(got, "502") {
		t.Errorf("an unverified server: %q", got)
	}
}
