package step

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/benjaminwood/bree-builder/internal/egress"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// Secret is a value a step receives as /run/secrets/<name> (ADR 0025).
type Secret struct {
	Name  string `json:"name"`
	Value []byte `json:"value"`
}

const (
	// SecretsDir is where a step's secrets are mounted.
	SecretsDir = "/run/secrets"
	// CADir holds the step's egress CA, for tools that trust it.
	CADir = "/run/bree-ca"
	// Shorter values aren't masked: they'd match too much.
	minMasked = 4
	// Shorter values aren't looked for in the step's output.
	minScanned = 8
)

// systemBundles are where images keep their trusted certificates.
var systemBundles = []string{
	"etc/ssl/certs/ca-certificates.crt",
	"etc/pki/tls/certs/ca-bundle.crt",
	"etc/ssl/cert.pem",
}

// mountSecrets writes the step's secrets to a tmpfs only its container
// mounts. /run is never part of a layer.
func (x *run) mountSecrets() (*specs.Mount, error) {
	if len(x.req.Secrets) == 0 {
		return nil, nil
	}
	dir := filepath.Join(x.dir, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=0755,size=4m"); err != nil {
		return nil, fmt.Errorf("mounting the step's secrets: %w", err)
	}
	x.mounts = append(x.mounts, dir)
	for _, s := range x.req.Secrets {
		if strings.ContainsAny(s.Name, "/\x00") || s.Name == "." || s.Name == ".." || s.Name == "" {
			return nil, fmt.Errorf("bad secret name %q", s.Name)
		}
		if err := os.WriteFile(filepath.Join(dir, s.Name), s.Value, 0o444); err != nil {
			return nil, err
		}
	}
	return &specs.Mount{Destination: SecretsDir, Type: "bind", Source: dir, Options: []string{"rbind", "ro", "nosuid", "nodev", "noexec"}}, nil
}

// trustCA writes the step's egress CA, alone and appended to the image's
// trusted certificates, and returns its mount and the variables that point
// common tools at it.
func (x *run) trustCA(rootfs string, ca *egress.CA) (*specs.Mount, []string, error) {
	dir := filepath.Join(x.dir, "ca")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	bundle := systemBundle(rootfs)
	if len(bundle) > 0 && !bytes.HasSuffix(bundle, []byte("\n")) {
		bundle = append(bundle, '\n')
	}
	bundle = append(bundle, ca.PEM...)
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca.PEM, 0o444); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.pem"), bundle, 0o444); err != nil {
		return nil, nil, err
	}
	b := CADir + "/bundle.pem"
	env := []string{
		"SSL_CERT_FILE=" + b, "CURL_CA_BUNDLE=" + b, "REQUESTS_CA_BUNDLE=" + b,
		"GIT_SSL_CAINFO=" + b, "PIP_CERT=" + b, "NODE_EXTRA_CA_CERTS=" + CADir + "/ca.pem",
	}
	return &specs.Mount{Destination: CADir, Type: "bind", Source: dir, Options: []string{"rbind", "ro", "nosuid", "nodev", "noexec"}}, env, nil
}

// systemBundle reads the image's trusted certificates, resolving links
// inside the root file system only.
func systemBundle(rootfs string) []byte {
	root, err := os.OpenRoot(rootfs)
	if err != nil {
		return nil
	}
	defer root.Close()
	for _, p := range systemBundles {
		f, err := root.Open(p)
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, 16<<20))
		f.Close()
		if err == nil && len(b) > 0 {
			return b
		}
	}
	return nil
}

// withEnv sets variables in env, replacing any of the same name.
func withEnv(env []string, set ...string) []string {
	out := make([]string, 0, len(env)+len(set))
	names := map[string]bool{}
	for _, kv := range set {
		k, _, _ := strings.Cut(kv, "=")
		names[k] = true
	}
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); !names[k] {
			out = append(out, kv)
		}
	}
	return append(out, set...)
}

// needle is a value the step's output mustn't show.
type needle struct {
	name  string
	value []byte
	// mounted values are the step's own: finding one fails it.
	mounted bool
}

func (x *run) needles() []needle {
	var out []needle
	for _, s := range x.req.Secrets {
		out = append(out, needle{name: s.Name, value: s.Value, mounted: true})
	}
	for _, c := range x.req.Credentials {
		for _, v := range []string{c.Secret, c.Value} {
			if v != "" {
				out = append(out, needle{name: c.Name, value: []byte(v)})
			}
		}
	}
	return out
}

// masker replaces secrets in the step's log with their names, and notes
// which of its mounted ones it saw.
type masker struct {
	w       io.Writer
	needles []needle

	mu     sync.Mutex
	leaked []string
}

func (m *masker) Write(p []byte) (int, error) {
	n := len(p)
	for _, nd := range m.needles {
		if len(nd.value) < minMasked || !bytes.Contains(p, nd.value) {
			continue
		}
		p = bytes.ReplaceAll(p, nd.value, []byte("[secret "+nd.name+"]"))
		if nd.mounted {
			m.mu.Lock()
			m.leaked = append(m.leaked, nd.name)
			m.mu.Unlock()
		}
	}
	if _, err := m.w.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}

func (m *masker) printed() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.leaked) == 0 {
		return ""
	}
	return m.leaked[0]
}

// ErrLeak is a step whose output holds one of its secrets.
var ErrLeak = errors.New("the step's output holds a secret")

// scanned is what a layer is checked for: each mounted value, as it is and
// base64-encoded.
func (x *run) scanned() []needle {
	var out []needle
	for _, s := range x.req.Secrets {
		if len(s.Value) < minScanned {
			continue
		}
		out = append(out,
			needle{name: s.Name, value: s.Value},
			needle{name: s.Name, value: []byte(base64.StdEncoding.EncodeToString(s.Value))},
			needle{name: s.Name, value: []byte(base64.RawStdEncoding.EncodeToString(s.Value))},
		)
	}
	return out
}

// scanLayer reports the first secret a gzipped layer holds.
func scanLayer(path string, needles []needle) (string, error) {
	if len(needles) == 0 {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	return scan(z, needles)
}

// scan reports the first needle in r, across chunk boundaries.
func scan(r io.Reader, needles []needle) (string, error) {
	longest := 0
	for _, n := range needles {
		longest = max(longest, len(n.value))
	}
	buf := make([]byte, 0, 256<<10+longest)
	chunk := make([]byte, 256<<10)
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		for _, nd := range needles {
			if bytes.Contains(buf, nd.value) {
				return nd.name, nil
			}
		}
		if keep := max(longest-1, 0); len(buf) > keep {
			buf = append(buf[:0], buf[len(buf)-keep:]...)
		}
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
	}
}
