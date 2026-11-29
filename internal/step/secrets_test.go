package step

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/benjaminwood/bree-builder/internal/egress"
)

func TestScanFindsSecretsAcrossReads(t *testing.T) {
	x := &run{req: Request{Secrets: []Secret{{Name: "seed-key", Value: []byte("correct-horse-battery")}, {Name: "pin", Value: []byte("1234")}}}}
	needles := x.scanned()
	if len(needles) != 3 {
		t.Fatalf("short values aren't scanned for: %d needles", len(needles))
	}
	data := strings.Repeat("x", 300<<10) + "correct-horse-battery" + "tail"
	got, err := scan(iotest.OneByteReader(strings.NewReader(data[len(data)-100:])), needles)
	if err != nil || got != "seed-key" {
		t.Errorf("one byte at a time: %q %v", got, err)
	}
	if got, _ := scan(strings.NewReader(data), needles); got != "seed-key" {
		t.Errorf("across a chunk boundary: %q", got)
	}
	if got, _ := scan(strings.NewReader("Y29ycmVjdC1ob3JzZS1iYXR0ZXJ5"), needles); got != "seed-key" {
		t.Errorf("base64: %q", got)
	}
	if got, _ := scan(strings.NewReader(strings.Repeat("1234", 1000)), needles); got != "" {
		t.Errorf("clean output: %q", got)
	}
}

func TestLogsMaskSecretsAndNoteMountedOnes(t *testing.T) {
	var out bytes.Buffer
	x := &run{req: Request{
		Secrets:     []Secret{{Name: "seed-key", Value: []byte("s3cret-value")}},
		Credentials: []egress.Credential{{Name: "npm", Value: "Bearer tok-123", Secret: "tok-123"}},
	}}
	m := &masker{w: &out, needles: x.needles()}
	m.Write([]byte("[step] got tok-123 from the echo\n"))
	if m.printed() != "" {
		t.Errorf("an egress credential isn't the step's to leak")
	}
	m.Write([]byte("[step] key=s3cret-value\n"))
	if got := out.String(); strings.Contains(got, "tok-123") || strings.Contains(got, "s3cret") || !strings.Contains(got, "[secret seed-key]") {
		t.Errorf("log: %q", got)
	}
	if m.printed() != "seed-key" {
		t.Errorf("printed: %q", m.printed())
	}
}

func TestCABundleStaysInsideTheRootFileSystem(t *testing.T) {
	host := t.TempDir()
	outside := filepath.Join(host, "host-secret")
	os.WriteFile(outside, []byte("HOST"), 0o600)
	rootfs := filepath.Join(host, "rootfs")
	os.MkdirAll(filepath.Join(rootfs, "etc/ssl/certs"), 0o755)
	os.Symlink(outside, filepath.Join(rootfs, "etc/ssl/certs/ca-certificates.crt"))
	if b := systemBundle(rootfs); bytes.Contains(b, []byte("HOST")) {
		t.Fatalf("a link out of the root file system was followed")
	}
	os.MkdirAll(filepath.Join(rootfs, "etc/pki/tls/certs"), 0o755)
	os.WriteFile(filepath.Join(rootfs, "etc/pki/tls/certs/ca-bundle.crt"), []byte("IMAGE ROOTS"), 0o644)
	if b := systemBundle(rootfs); string(b) != "IMAGE ROOTS" {
		t.Errorf("bundle: %q", b)
	}
	if got := withEnv([]string{"A=1", "SSL_CERT_FILE=/mine"}, "SSL_CERT_FILE=/run/bree-ca/bundle.pem"); strings.Join(got, " ") != "A=1 SSL_CERT_FILE=/run/bree-ca/bundle.pem" {
		t.Errorf("env: %v", got)
	}
}
