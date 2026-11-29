package step

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/benjaminwood/bree-builder/internal/egress"
)

func TestSecretsAreTheStepsAloneAndNeverKept(t *testing.T) {
	r, blobs, base := setup(t)
	r.Proxy = &egress.Proxy{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Blocked: func(net.IP) bool { return true }}
	secrets := []Secret{{Name: "seed-key", Value: []byte("correct-horse-battery")}}
	creds := []egress.Credential{{Name: "npm", Hosts: egress.Policy{"registry.example.com"}, Header: "Authorization", Value: "Bearer tok-123456", Secret: "tok-123456"}}
	// An image service beside the step sees neither its secrets nor its CA.
	blind := Service{Name: "blind", Image: []Layer{base}, Args: []string{"/bin/sh", "-c", "sleep 100"}, Ready: "test ! -e /run/secrets && test ! -e /run/bree-ca", ReadyTimeout: 10 * time.Second}

	var log bytes.Buffer
	res, err := r.Run(context.Background(), Request{
		Org: "acme", ID: "uses", Layers: []Layer{base}, Cwd: "/", Secrets: secrets, Credentials: creds,
		Services: []Service{blind},
		Run: `test "$(cat /run/secrets/seed-key)" = correct-horse-battery
! echo x > /run/secrets/seed-key
test "$SSL_CERT_FILE" = /run/bree-ca/bundle.pem && test -s /run/bree-ca/ca.pem
mkdir -p /workspace && echo built > /workspace/out`,
		Timeout: time.Minute, Grace: time.Second,
	}, &log)
	must(t, err)
	if res.Exit != 0 || res.Layer == nil {
		t.Fatalf("step: %+v\n%s", res, log.String())
	}
	for name := range blobs.files(t, res.Layer) {
		if strings.HasPrefix(name, "run/") {
			t.Errorf("%s is in the layer", name)
		}
	}

	leaks := map[string]string{
		"copied":  "mkdir -p /workspace && cp /run/secrets/seed-key /workspace/key",
		"encoded": "mkdir -p /workspace && base64 /run/secrets/seed-key > /workspace/key",
		"printed": "cat /run/secrets/seed-key",
	}
	for name, cmd := range leaks {
		log.Reset()
		_, err := r.Run(context.Background(), Request{Org: "acme", ID: "leak-" + name, Layers: []Layer{base}, Cwd: "/", Secrets: secrets, Run: cmd, Timeout: time.Minute}, &log)
		if !errors.Is(err, ErrLeak) {
			t.Errorf("%s: err = %v\n%s", name, err, log.String())
		}
		if strings.Contains(log.String(), "correct-horse-battery") {
			t.Errorf("%s: the log shows the secret", name)
		}
	}
}
