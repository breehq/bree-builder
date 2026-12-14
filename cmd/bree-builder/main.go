// Command bree-builder builds environments (ADR 0016) for bree-core.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/breehq/bree-builder/internal/build"
	"github.com/breehq/bree-builder/internal/executors"
	"github.com/breehq/bree-builder/internal/gc"
	"github.com/breehq/bree-builder/internal/gitsource"
	"github.com/breehq/bree-builder/internal/images"
	"github.com/breehq/bree-builder/internal/kube"
	"github.com/breehq/bree-builder/internal/quota"
	"github.com/breehq/bree-builder/internal/registryauth"
	"github.com/breehq/bree-builder/internal/results"
	"github.com/breehq/bree-builder/internal/server"
	"github.com/breehq/bree-builder/internal/source"
)

func main() {
	listen := flag.String("listen-address", ":8080", "HTTP address")
	push := flag.String("push-prefix", "", "registry prefix images are pushed to")
	pull := flag.String("pull-prefix", "", "the same registry as Substrate's workers name it")
	insecure := flag.Bool("insecure-registries", false, "push over plain HTTP (dev only)")
	agent := flag.String("agent-layer", "", "image holding /opt/bree")
	caller := flag.String("caller", "system:serviceaccount:bree-system:bree-core", "the only Kubernetes user allowed to call")
	state := flag.String("state-dir", "/var/lib/bree-builder", "sources and scratch space")
	gitHosts := flag.String("git-hosts", "github.com", "comma-separated hosts repositories are fetched from")
	gitPlain := flag.Bool("git-plain-http", false, "allow fetching repositories over plain HTTP (dev only)")
	execImage := flag.String("executor-image", "", "bree-executor's image")
	execNS := flag.String("executor-namespace", "bree-system", "namespace executor pods run in")
	execClass := flag.String("executor-storage-class", "", "StorageClass of executors' cache claims; empty is the cluster's default (prefer a local class that binds on first use)")
	execCacheSize := flag.String("executor-cache-size", "50Gi", "size of each executor's cache claim (Mi or Gi)")
	execCacheAge := flag.Duration("executor-cache-max-age", 14*24*time.Hour, "how long an extracted layer, or a cache claim, nothing uses is kept")
	execMax := flag.Int("executor-max-per-org", 1, "executors an organization may have at once")
	execIdle := flag.Duration("executor-idle", 10*time.Minute, "how long an idle executor is kept")
	execCPU := flag.String("executor-cpu", "", "CPU an executor pod requests")
	execMem := flag.String("executor-memory", "", "memory an executor pod requests")
	execTier := flag.String("executor-tier", "privileged", "how executor pods are isolated")
	execPlacement := flag.String("executor-placement", "", `JSON {"nodeSelector": {...}, "tolerations": [...]} for executor pods`)
	quotasPath := flag.String("quotas", "", "YAML file of per-organization quotas (executors, registry); none means no limits")
	retention := flag.Duration("result-retention", 30*24*time.Hour, "how long a step result nothing uses is kept")
	gcEvery := flag.Duration("gc-interval", 6*time.Hour, "how often the registry is collected")
	registrySecret := flag.String("registry-secret", "", "Docker config Secret the kubelet pulls the executor image with")
	registryAuth := flag.String("registry-auth", "docker-config", "how the registry is reached: docker-config (the pod's DOCKER_CONFIG), ecr (the pod's AWS identity) or gar (the pod's Google identity)")
	scopedRole := flag.String("registry-scoped-role", "", "with ecr: the IAM role each organization's executor credentials are scoped from; with gar: the service account they're issued for")
	stepEgress := flag.String("step-egress", "*", "comma-separated hosts steps may reach on ports 80 and 443: * for any public host")
	stepPublicPorts := flag.String("step-public-ports", "", "comma-separated other ports steps may reach on public addresses")
	stepAllow := flag.String("step-allow", "", "comma-separated CIDR:port exceptions to the private ranges steps can't reach")
	drain := flag.Duration("drain-timeout", 29*time.Minute, "how long running builds may take to finish on shutdown")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "bree-builder"))
	required := map[string]string{"push-prefix": *push, "pull-prefix": *pull, "agent-layer": *agent, "executor-image": *execImage}
	for name, v := range required {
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

	copier := &images.Copier{Push: *push, Pull: *pull, Insecure: *insecure}
	cfg := server.Config{
		AgentLayer: *agent, Caller: *caller, Store: store, Review: review,
		Git: &gitsource.Fetcher{Hosts: strings.Split(*gitHosts, ","), PlainHTTP: *gitPlain, Store: store, Work: work},
	}
	kc, err := kube.NewClient()
	if err != nil {
		slog.Error("no Kubernetes client", "error", err)
		os.Exit(1)
	}
	var issuer registryauth.Issuer
	switch *registryAuth {
	case "docker-config":
		issuer = registryauth.DockerConfig{Registry: registryauth.Host(*push), Insecure: *insecure}
	case "ecr":
		e, err := registryauth.NewECR(context.Background(), *push+"/orgs", *scopedRole)
		if err != nil {
			slog.Error("ECR", "error", err)
			os.Exit(2)
		}
		registryauth.UseKeychain(e)
		issuer = e
	case "gar":
		g, err := registryauth.NewGAR(*push+"/orgs", *scopedRole)
		if err != nil {
			slog.Error("Artifact Registry", "error", err)
			os.Exit(2)
		}
		registryauth.UseKeychain(g)
		issuer = g
	default:
		slog.Error("bad flag", "flag", "registry-auth", "value", *registryAuth)
		os.Exit(2)
	}
	steps := &results.Store{Prefix: *push + "/orgs", Insecure: *insecure}
	execArgs := []string{"--registry-prefix=" + *push + "/orgs", "--step-public-ports=" + *stepPublicPorts, "--step-allow=" + *stepAllow}
	if *insecure {
		execArgs = append(execArgs, "--insecure-registry")
	}
	cacheBytes, err := sizeBytes(*execCacheSize)
	if err != nil {
		slog.Error("bad flag", "flag", "executor-cache-size", "error", err)
		os.Exit(2)
	}
	// Headroom for steps' work directories, which share the claim.
	execArgs = append(execArgs, fmt.Sprintf("--cache-budget=%d", cacheBytes*7/10), "--cache-max-age="+execCacheAge.String())
	var egressHosts []string
	for _, h := range strings.Split(*stepEgress, ",") {
		if h = strings.TrimSpace(h); h != "" {
			egressHosts = append(egressHosts, h)
		}
	}
	usage := &gc.Usage{Dir: filepath.Join(*state, "usage")}
	storage := &gc.Storage{Dir: filepath.Join(*state, "storage")}
	quotas := &quota.Quotas{Path: *quotasPath}
	if _, err := quotas.For(""); err != nil {
		slog.Error("quotas", "error", err)
		os.Exit(2)
	}
	collector := &gc.Collector{Store: steps, Usage: usage, Retention: *retention, ToolCacheTTL: 48 * time.Hour, Log: slog.Default(), Storage: storage}
	go collector.Run(context.Background(), *gcEvery)
	go func() {
		for range time.Tick(time.Minute) {
			if err := usage.Flush(); err != nil {
				slog.Warn("recording result usage", "error", err)
			}
		}
	}()
	var placement executors.Placement
	if *execPlacement != "" {
		dec := json.NewDecoder(strings.NewReader(*execPlacement))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&placement); err != nil {
			slog.Error("bad flag", "flag", "executor-placement", "error", err)
			os.Exit(2)
		}
	}
	pool := &executors.Pool{Kube: kc, Log: slog.Default(), Cfg: executors.Config{
		Namespace: *execNS, Image: *execImage, Tier: executors.Tier(*execTier), Args: execArgs,
		Limit: func(org string) (int, error) {
			l, err := quotas.For(org)
			return l.Executors, err
		},
		StorageClass: *execClass, CacheSize: *execCacheSize, CacheMaxAge: *execCacheAge, MaxPerOrg: *execMax, IdleTTL: *execIdle, CPU: *execCPU, Memory: *execMem,
		RegistrySecret: *registrySecret, Registry: issuer, Placement: placement,
	}}
	go pool.Start(context.Background())
	cfg.Engine = &server.Engine{
		Explanations: &build.Explanations{Dir: filepath.Join(*state, "explanations")},
		Quotas:       quotas, Storage: storage,
		Measure:   func(ctx context.Context, org string) (int64, error) { return gc.Measure(ctx, steps, org) },
		Usage:     usage,
		Egress:    egressHosts,
		Executors: pool,
		Results:   steps,
		Images:    &build.RegistryImages{Copier: copier, Steps: steps},
		Inputs:    &build.SourceInputs{Sources: store, Blobs: steps, Dir: filepath.Join(work, "inputs")},
		Assembler: &build.Assembler{Steps: steps, Push: *push, Pull: *pull, Insecure: *insecure},
	}

	api := server.New(cfg)
	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- srv.ListenAndServe() }()
	slog.Info("serving", "address", *listen)
	select {
	case err := <-served:
		slog.Error("serve failed", "error", err)
		os.Exit(1)
	case <-ctx.Done():
	}
	stop()
	api.Shutdown(srv, *drain)
}

// sizeBytes reads a size such as 50Gi or 512Mi.
func sizeBytes(s string) (int64, error) {
	for suffix, shift := range map[string]uint{"Gi": 30, "Mi": 20} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			v, err := strconv.ParseInt(n, 10, 64)
			if err != nil || v <= 0 {
				break
			}
			return v << shift, nil
		}
	}
	return 0, fmt.Errorf("%q isn't a size such as 50Gi or 512Mi", s)
}
