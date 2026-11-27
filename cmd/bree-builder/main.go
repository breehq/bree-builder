// Command bree-builder builds environments (ADR 0016) for bree-core.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/benjaminwood/bree-builder/internal/gitsource"
	"github.com/benjaminwood/bree-builder/internal/images"
	"github.com/benjaminwood/bree-builder/internal/kube"
	"github.com/benjaminwood/bree-builder/internal/server"
	"github.com/benjaminwood/bree-builder/internal/source"
)

func main() {
	listen := flag.String("listen-address", ":8080", "HTTP address")
	buildkit := flag.String("buildkit", "", "BuildKit daemon address")
	push := flag.String("push-prefix", "", "registry prefix images are pushed to")
	pull := flag.String("pull-prefix", "", "the same registry as Substrate's workers name it")
	cache := flag.String("cache-prefix", "", "registry prefix for the build cache")
	insecure := flag.Bool("insecure-registries", false, "push over plain HTTP (dev only)")
	agent := flag.String("agent-layer", "", "image holding /opt/bree")
	caller := flag.String("caller", "system:serviceaccount:bree-system:bree-core", "the only Kubernetes user allowed to call")
	state := flag.String("state-dir", "/var/lib/bree-builder", "sources and scratch space")
	gitHosts := flag.String("git-hosts", "github.com", "comma-separated hosts repositories are fetched from")
	gitPlain := flag.Bool("git-plain-http", false, "allow fetching repositories over plain HTTP (dev only)")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "bree-builder"))
	for name, v := range map[string]string{"buildkit": *buildkit, "push-prefix": *push, "pull-prefix": *pull, "cache-prefix": *cache, "agent-layer": *agent} {
		if v == "" {
			slog.Error("missing flag", "flag", name)
			os.Exit(2)
		}
	}
	review, err := kube.NewInCluster()
	if err != nil {
		slog.Error("no in-cluster identity", "error", err)
		os.Exit(1)
	}
	work := filepath.Join(*state, "work")
	os.MkdirAll(work, 0o700)
	store := &source.Store{Root: filepath.Join(*state, "sources")}

	srv := &http.Server{
		Addr: *listen,
		Handler: server.New(server.Config{
			BuildKit: *buildkit, PushPrefix: *push, PullPrefix: *pull, CachePrefix: *cache,
			InsecureRegistries: *insecure, AgentLayer: *agent, Caller: *caller,
			Store: store, Work: work, Review: review,
			Git:    &gitsource.Fetcher{Hosts: strings.Split(*gitHosts, ","), PlainHTTP: *gitPlain, Store: store, Work: work},
			Images: &images.Copier{Push: *push, Pull: *pull, Insecure: *insecure},
		}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	slog.Info("serving", "address", *listen, "buildkit", *buildkit)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("serve failed", "error", err)
		os.Exit(1)
	}
}
