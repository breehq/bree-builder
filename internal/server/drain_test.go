package server

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/breehq/bree-builder/internal/jobs"
	"github.com/breehq/bree-builder/internal/source"
)

func drainSetup(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	s := New(Config{Caller: core, Store: &source.Store{Root: t.TempDir()}, Review: reviewer{"core-token": core}})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	def := "version: 1\nbase: debian@sha256:" + strings.Repeat("0", 64) + "\nsteps: {a: {run: x}}\n"
	code, out := call(t, hs, "core-token", "POST", "/v0/orgs/"+org+"/sources/archive", archive(t, map[string]string{".bree/environments/web.yml": def}))
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	return s, hs, out["tree"].(string)
}

func startJob(s *Server, id string, release <-chan struct{}) {
	s.jobs.Start(org, id, func(ctx context.Context, j *jobs.Job) {
		j.Emit(map[string]any{"event": "step"})
		<-release
		j.Emit(map[string]any{"event": "built"})
	})
}

func buildBody(tree, id string) string {
	return `{"environment":"web","tree":"` + tree + `","build":"` + id + `"}`
}

func TestShutdownRefusesNewBuildsAndFinishesRunningOnes(t *testing.T) {
	s, hs, tree := drainSetup(t)
	release := make(chan struct{})
	startJob(s, "b1", release)

	result := make(chan bool, 1)
	go func() { result <- s.Shutdown(hs.Config, 5*time.Second) }()
	for !s.draining.Load() {
		time.Sleep(time.Millisecond)
	}
	if code, _ := call(t, hs, "", "GET", "/readyz", ""); code != 503 {
		t.Fatalf("readyz %d while draining", code)
	}

	req, _ := http.NewRequest("POST", hs.URL+"/v0/orgs/"+org+"/builds", strings.NewReader(buildBody(tree, "b2")))
	req.Header.Set("Authorization", "Bearer core-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("a new build got %d", resp.StatusCode)
	}

	// The core reattaching to a running build is served to its end.
	req, _ = http.NewRequest("POST", hs.URL+"/v0/orgs/"+org+"/builds", strings.NewReader(buildBody(tree, "b1")))
	req.Header.Set("Authorization", "Bearer core-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("reattaching: %v %v", resp, err)
	}
	lines := bufio.NewScanner(resp.Body)
	if !lines.Scan() || !strings.Contains(lines.Text(), `"step"`) {
		t.Fatalf("first event %q", lines.Text())
	}
	select {
	case <-result:
		t.Fatal("shutdown returned with a build running")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	if !lines.Scan() || !strings.Contains(lines.Text(), `"built"`) {
		t.Fatalf("last event %q", lines.Text())
	}
	resp.Body.Close()
	if !<-result {
		t.Fatal("a drained shutdown reported forced")
	}
	if _, err := http.Get(hs.URL + "/readyz"); err == nil {
		t.Fatal("still listening after shutdown")
	}
}

func TestShutdownEndsBuildsThatOutlastTheDrain(t *testing.T) {
	s, hs, _ := drainSetup(t)
	release := make(chan struct{})
	defer close(release)
	startJob(s, "b1", release)
	if s.Shutdown(hs.Config, 100*time.Millisecond) {
		t.Fatal("a build outlasting the drain was reported finished")
	}
}
