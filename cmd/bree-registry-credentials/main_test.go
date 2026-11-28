package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnswersOnlyForItsRegistry(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(cfg, []byte(`{"auths":{"kind-registry:5000":{"username":"bree","password":"s3cret"}}}`), 0o600)
	var out bytes.Buffer
	if err := run([]string{cfg}, strings.NewReader(`{"apiVersion":"credentialprovider.kubelet.k8s.io/v1","image":"kind-registry:5000/orgs/x@sha256:1"}`), &out); err != nil {
		t.Fatal(err)
	}
	var resp response
	json.Unmarshal(out.Bytes(), &resp)
	if resp.Auth["kind-registry:5000"].Password != "s3cret" || resp.Kind != "CredentialProviderResponse" {
		t.Fatalf("response %+v", resp)
	}
	out.Reset()
	if err := run([]string{cfg}, strings.NewReader(`{"image":"docker.io/library/postgres"}`), &out); err != nil {
		t.Fatal(err)
	}
	var other response
	json.Unmarshal(out.Bytes(), &other)
	if len(other.Auth) != 0 {
		t.Fatalf("credentials given to another registry: %+v", other.Auth)
	}
}
