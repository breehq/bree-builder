package gitsource

import (
	"context"
	"errors"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/source"
)

const org = "01a21950-1316-725b-8c44-feca8da3d291"

func run(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// serve publishes a repository with a branch over git's smart HTTP protocol.
func serve(t *testing.T) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git isn't installed")
	}
	root := t.TempDir()
	work := filepath.Join(root, "work")
	os.MkdirAll(filepath.Join(work, "bin"), 0o755)
	os.WriteFile(filepath.Join(work, "README.md"), []byte("hello\n"), 0o644)
	os.WriteFile(filepath.Join(work, "bin", "run"), []byte("#!/bin/sh\n"), 0o755)
	os.Symlink("bin/run", filepath.Join(work, "run"))
	run(t, root, "init", "-q", "-b", "main", work)
	run(t, work, "add", ".")
	run(t, work, "commit", "-q", "-m", "first")
	run(t, work, "checkout", "-q", "-b", "feature")
	os.WriteFile(filepath.Join(work, "feature.txt"), []byte("new\n"), 0o644)
	os.MkdirAll(filepath.Join(work, ".bree", "environments"), 0o755)
	os.WriteFile(filepath.Join(work, ".bree", "environments", "web.yml"), []byte("version: 1\n"), 0o644)
	os.WriteFile(filepath.Join(work, ".bree", "environments", "api.yml"), []byte("version: 1\n"), 0o644)
	os.WriteFile(filepath.Join(work, ".bree", "environments", "notes.txt"), []byte("x\n"), 0o644)
	run(t, work, "add", ".")
	run(t, work, "commit", "-q", "-m", "second")
	run(t, work, "checkout", "-q", "main")
	run(t, root, "clone", "-q", "--bare", work, filepath.Join(root, "repo.git"))

	h := &cgi.Handler{
		Path: git,
		Args: []string{"http-backend"},
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"},
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL + "/repo.git"
}

func fetcher(t *testing.T) *Fetcher {
	return &Fetcher{Hosts: []string{"127.0.0.1"}, PlainHTTP: true, Store: &source.Store{Root: t.TempDir()}, Work: t.TempDir()}
}

func TestFetchStoresTheRefsFiles(t *testing.T) {
	repoURL := serve(t)
	f := fetcher(t)

	main, err := f.Fetch(context.Background(), org, repoURL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if main.Ref != "refs/heads/main" || len(main.Commit) != 40 {
		t.Fatalf("resolved %+v", main)
	}
	dir := t.TempDir()
	if err := f.Store.Materialize(org, main.Tree, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "README.md")); string(b) != "hello\n" {
		t.Fatalf("README %q", b)
	}
	if st, _ := os.Stat(filepath.Join(dir, "bin", "run")); st.Mode()&0o111 == 0 {
		t.Fatal("lost the executable bit")
	}
	if target, _ := os.Readlink(filepath.Join(dir, "run")); target != "bin/run" {
		t.Fatalf("symlink %q", target)
	}
	if _, err := os.Stat(filepath.Join(dir, "feature.txt")); err == nil {
		t.Fatal("main has the feature branch's file")
	}

	feature, err := f.Fetch(context.Background(), org, repoURL, "feature", nil)
	if err != nil {
		t.Fatal(err)
	}
	if feature.Ref != "refs/heads/feature" || feature.Tree == main.Tree || feature.Commit == main.Commit {
		t.Fatalf("feature %+v main %+v", feature, main)
	}
	if !slices.Equal(main.Environments, []string{}) || !slices.Equal(feature.Environments, []string{"api", "web"}) {
		t.Fatalf("environments: main %v, feature %v", main.Environments, feature.Environments)
	}
	again, _ := f.Fetch(context.Background(), org, repoURL, "refs/heads/main", nil)
	if !reflect.DeepEqual(again, main) {
		t.Fatalf("the same ref fetched twice differs: %+v %+v", again, main)
	}
}

func TestFetchRefusals(t *testing.T) {
	repoURL := serve(t)
	f := fetcher(t)
	ctx := context.Background()

	if _, err := f.Fetch(ctx, org, repoURL, "nope", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing ref: %v", err)
	}
	u, _ := url.Parse(repoURL)
	u.User = url.UserPassword("x", "secret")
	if _, err := f.Fetch(ctx, org, u.String(), "", nil); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("a URL with credentials: %v", err)
	}
	for _, bad := range []string{"https://internal.svc/repo.git", "file:///etc", "http://github.com/a/b"} {
		strict := &Fetcher{Hosts: []string{"github.com"}, Store: f.Store, Work: f.Work}
		if _, err := strict.Fetch(ctx, org, bad, "", nil); err == nil {
			t.Errorf("fetched %s", bad)
		}
	}
	if _, err := f.Fetch(ctx, org, strings.Replace(repoURL, "repo.git", "missing.git", 1), "", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing repository: %v", err)
	}
}

var _ http.Handler = (*cgi.Handler)(nil)
