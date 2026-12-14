package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/breehq/bree-builder/internal/source"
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
	srv, _ := setupWith(t)
	return srv
}

func setupWith(t *testing.T) (*httptest.Server, *source.Store) {
	store := &source.Store{Root: t.TempDir()}
	srv := httptest.NewServer(New(Config{
		Caller: core,
		Store:  store,
		Review: reviewer{"core-token": core, "other-token": "system:serviceaccount:default:default"},
	}).Handler())
	t.Cleanup(srv.Close)
	return srv, store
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
		"web":     "version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x}}\n",
		"Bad Env": "version: 1\nbase: debian\n",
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
	if _, ok := envs[1].(map[string]any)["network"]; ok {
		t.Fatalf("web requests no network: %v", envs[1])
	}
}

func TestValidateReportsWhatAnEnvironmentRequests(t *testing.T) {
	srv := setup(t)
	body, _ := json.Marshal(map[string]any{"environments": map[string]string{
		"web": "version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x}}\nnetwork: {allow: [{hosts: [api.stripe.com]}]}\n",
	}})
	code, out := call(t, srv, "core-token", "POST", "/v0/validate", string(body))
	env := out["environments"].([]any)[0].(map[string]any)
	got, _ := json.Marshal(env["network"])
	if code != 200 || string(got) != `{"allow":[{"hosts":["api.stripe.com"],"mode":"inspect","ports":[443]}]}` {
		t.Fatalf("%d %s", code, got)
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

func TestAStoredTreeListsItsEntries(t *testing.T) {
	srv := setup(t)
	files := map[string]string{"extensions/a/index.ts": "a", "package.json": "{}"}
	_, stored := call(t, srv, "core-token", "POST", "/v0/orgs/"+org+"/sources/archive", archive(t, files))
	tree := stored["tree"].(string)

	code, out := call(t, srv, "core-token", "GET", "/v0/orgs/"+org+"/sources/"+tree, "")
	if code != 200 || out["tree"] != tree {
		t.Fatalf("%d %v", code, out)
	}
	paths := map[string]string{}
	for _, e := range out["entries"].([]any) {
		e := e.(map[string]any)
		paths[e["path"].(string)] = e["hash"].(string)
	}
	if len(paths) != 2 || len(paths["extensions/a/index.ts"]) != 64 || paths["package.json"] == paths["extensions/a/index.ts"] {
		t.Fatalf("entries: %v", paths)
	}

	if code, _ := call(t, srv, "core-token", "GET", "/v0/orgs/"+org+"/sources/"+strings.Repeat("f", 64), ""); code != 404 {
		t.Errorf("an unknown tree: %d", code)
	}
	if code, _ := call(t, srv, "core-token", "GET", "/v0/orgs/"+org+"/sources/nope", ""); code != 400 {
		t.Errorf("an invalid tree: %d", code)
	}
	if code, _ := call(t, srv, "other-token", "GET", "/v0/orgs/"+org+"/sources/"+tree, ""); code != 401 {
		t.Errorf("another caller: %d", code)
	}
}

func TestAnArchiveIsStoredWithItsEnvironmentsDigests(t *testing.T) {
	srv := setup(t)
	def := "version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x, inputs: [deps]}}\n"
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

func TestABuildNeedsItsDefinitionInTheTree(t *testing.T) {
	srv, store := setupWith(t)
	const x = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" // sha256("x")
	if err := store.PutBlob(org, x, strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	tree, err := store.PutTree(org, []source.Entry{{Path: "README.md", Mode: 0o644, Hash: x, Size: 1}})
	if err != nil {
		t.Fatal(err)
	}
	code, body := call(t, srv, "core-token", "POST", "/v0/orgs/"+org+"/builds", `{"environment":"web","tree":"`+tree+`"}`)
	if code != 422 || !strings.Contains(body["message"].(string), ".bree/environments/web.yml") {
		t.Fatalf("%d %v", code, body)
	}
	code, _ = call(t, srv, "core-token", "POST", "/v0/orgs/"+org+"/builds", `{"environment":"web","tree":"`+strings.Repeat("f", 64)+`"}`)
	if code != 404 {
		t.Fatalf("unknown tree: %d", code)
	}
}
