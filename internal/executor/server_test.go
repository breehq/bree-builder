package executor

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/breehq/bree-builder/internal/registryauth"
	"github.com/google/go-containerregistry/pkg/name"
)

func TestRegistryCredential(t *testing.T) {
	holder := &registryauth.Holder{}
	s := &Server{Org: "o", Token: "tok", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Registry: holder, RegistryHost: "registry.example"}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	put := func(token, body string) int {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/registry-credential", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := put("wrong", `{"registry":"registry.example","username":"u","password":"p"}`); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	if code := put("tok", `{"registry":"elsewhere.example","username":"u","password":"p"}`); code != http.StatusBadRequest {
		t.Fatalf("another registry: %d", code)
	}
	reg, _ := name.NewRegistry("registry.example")
	if _, err := holder.Resolve(reg); err == nil {
		t.Fatal("a refused credential was kept")
	}
	if code := put("tok", `{"registry":"registry.example","username":"u","password":"p"}`); code != http.StatusNoContent {
		t.Fatalf("credential: %d", code)
	}
	a, err := holder.Resolve(reg)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := a.Authorization(); cfg.Username != "u" {
		t.Fatalf("authorization: %+v", cfg)
	}
}
