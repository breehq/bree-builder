package egress

import (
	"bytes"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPolicy(t *testing.T) {
	p := Policy{"deb.debian.org", "*.npmjs.org"}
	for host, want := range map[string]bool{
		"deb.debian.org": true, "DEB.debian.org.": true, "registry.npmjs.org": true,
		"npmjs.org": false, "evil.com": false, "deb.debian.org.evil.com": false, "xnpmjs.org": false,
	} {
		if got := p.Allows(host); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if !(Policy{"*"}).Allows("anything.example") {
		t.Error("* should allow any host")
	}
	if (Policy{}).Allows("deb.debian.org") {
		t.Error("an empty policy should allow nothing")
	}
}

// pipeConn captures what a client writes.
func clientBytes(t *testing.T, write func(net.Conn)) []byte {
	t.Helper()
	a, b := net.Pipe()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := make([]byte, 4096)
		_ = b.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, err := b.Read(tmp)
			buf.Write(tmp[:n])
			if err != nil {
				return
			}
		}
	}()
	write(a)
	a.Close()
	<-done
	return buf.Bytes()
}

func TestSniffTLS(t *testing.T) {
	hello := clientBytes(t, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{ServerName: "registry.npmjs.org", InsecureSkipVerify: true})
		_ = tc.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_ = tc.Handshake()
	})
	a, b := net.Pipe()
	go func() { b.Write(hello); b.Close() }()
	host, head, isTLS, err := sniff(a)
	if err != nil || !isTLS || host != "registry.npmjs.org" {
		t.Fatalf("host %q tls %v err %v", host, isTLS, err)
	}
	if !bytes.HasPrefix(hello, head) || len(head) == 0 {
		t.Errorf("the bytes read aren't the start of the connection")
	}
}

func TestSniffHTTP(t *testing.T) {
	a, b := net.Pipe()
	req := "GET /dists/bookworm/Release HTTP/1.1\r\nHost: deb.debian.org:80\r\nUser-Agent: apt\r\n\r\n"
	go func() { b.Write([]byte(req)); b.Close() }()
	host, head, isTLS, err := sniff(a)
	if err != nil || isTLS || host != "deb.debian.org" {
		t.Fatalf("host %q tls %v err %v", host, isTLS, err)
	}
	if string(head) != req {
		t.Errorf("head %q", head)
	}
	if !strings.Contains(string(head), "User-Agent") {
		t.Error("headers lost")
	}
}
