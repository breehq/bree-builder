package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/source"
)

type reviewer map[string]string

func (r reviewer) Review(_ context.Context, token string) (string, error) {
	if u, ok := r[token]; ok {
		return u, nil
	}
	return "", errors.New("unknown token")
}

const core = "system:serviceaccount:bree-system:bree-core"
const org = "01a21950-1316-725b-8c44-feca8da3d291"

func setup(t *testing.T) *httptest.Server {
	srv, _ := setupWith(t, nil)
	return srv
}

func setupWith(t *testing.T, imgs failingCopier) (*httptest.Server, *source.Store) {
	store := &source.Store{Root: t.TempDir()}
	srv := httptest.NewServer(New(Config{
		Caller: core,
		Store:  store,
		Work:   t.TempDir(),
		Review: reviewer{"core-token": core, "other-token": "system:serviceaccount:default:default"},
		Images: imgs,
	}).Handler())
	t.Cleanup(srv.Close)
	return srv, store
}

type failingCopier map[string]string

func (f failingCopier) Copy(_ context.Context, _, src string) (string, bool, error) {
	return "", false, errors.New(f[src])
}

func TestABuildFailsWhenAServiceImageCantBeCopied(t *testing.T) {
	image := "postgres:17@sha256:" + strings.Repeat("a", 64)
	srv, store := setupWith(t, failingCopier{image: "manifest unknown"})
	def := "version: 0\nbase: debian@sha256:" + strings.Repeat("b", 64) + "\nsteps: {a: {run: x}}\n" +
		"services: {db: {image: \"" + image + "\", port: 5432}}\n"
	sum := sha256.Sum256([]byte(def))
	hash := hex.EncodeToString(sum[:])
	if err := store.PutBlob(org, hash, strings.NewReader(def)); err != nil {
		t.Fatal(err)
	}
	tree, err := store.PutTree(org, []source.Entry{{Path: ".bree/environments/web.yml", Mode: 0o644, Hash: hash, Size: int64(len(def))}})
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest("POST", srv.URL+"/v0/orgs/"+org+"/builds", strings.NewReader(`{"environment":"web","tree":"`+tree+`","build":"b1"}`))
	req.Header.Set("Authorization", "Bearer core-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var events []map[string]any
	dec := json.NewDecoder(resp.Body)
	for dec.More() {
		var e map[string]any
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	last := events[len(events)-1]
	if last["event"] != "failed" || last["message"] != "service db: manifest unknown" {
		t.Fatalf("events: %v", events)
	}
	if step := events[len(events)-2]; step["step"] != "service db" || step["status"] != "failed" {
		t.Fatalf("events: %v", events)
	}
}

func call(t *testing.T, srv *httptest.Server, token, method, path, body string) (int, map[string]any) {
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestOnlyTheCoreMayCall(t *testing.T) {
	srv := setup(t)
	for _, token := range []string{"", "other-token", "forged"} {
		if code, _ := call(t, srv, token, "POST", "/v0/validate", `{}`); code != 401 {
			t.Errorf("token %q: %d", token, code)
		}
	}
	if code, _ := call(t, srv, "core-token", "POST", "/v0/validate", `{"environments":{}}`); code != 200 {
		t.Errorf("core: %d", code)
	}
}

func TestValidateReportsProblemsPerEnvironment(t *testing.T) {
	srv := setup(t)
	body, _ := json.Marshal(map[string]any{"environments": map[string]string{
		"web":     "version: 0\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x}}\n",
		"Bad Env": "version: 0\nbase: debian\n",
	}})
	code, out := call(t, srv, "core-token", "POST", "/v0/validate", string(body))
	envs := out["environments"].([]any)
	if code != 200 || len(envs) != 2 {
		t.Fatalf("%d %v", code, out)
	}
	bad := envs[0].(map[string]any)
	if bad["name"] != "Bad Env" || len(bad["problems"].([]any)) < 2 {
		t.Fatalf("bad: %v", bad)
	}
	if len(envs[1].(map[string]any)["problems"].([]any)) != 0 {
		t.Fatalf("web: %v", envs[1])
	}
}

func archive(t *testing.T, files map[string]string) string {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "./.bree/", Typeflag: tar.TypeDir, Mode: 0o755})
	for _, name := range sortedNames(files) {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[name]))})
		tw.Write([]byte(files[name]))
	}
	tw.Close()
	zw.Close()
	return buf.String()
}

func TestAnArchiveIsStoredWithItsEnvironmentsDigests(t *testing.T) {
	srv := setup(t)
	def := "version: 0\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x, inputs: [deps]}}\n"
	files := map[string]string{".bree/environments/web.yml": def, "deps": "1", "app.rb": "a"}
	code, first := call(t, srv, "core-token", "POST", "/v0/orgs/"+org+"/sources/archive", archive(t, files))
	if code != 200 || first["environments"].([]any)[0] != "web" {
		t.Fatalf("%d %v", code, first)
	}
	files["app.rb"] = "b"
	_, code2 := call(t, srv, "core-token", "POST", "/v0/orgs/"+org+"/sources/archive", archive(t, files))
	files["deps"] = "2"
	_, deps := call(t, srv, "core-token", "POST", "/v0/orgs/"+org+"/sources/archive", archive(t, files))
	web := func(m map[string]any) any { return m["digests"].(map[string]any)["web"] }
	if code2["tree"] == first["tree"] || web(code2) != web(first) {
		t.Fatalf("a code change: %v %v", first, code2)
	}
	if web(deps) == web(first) {
		t.Fatal("an input change kept the digest")
	}
}
