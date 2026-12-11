// bree-executor runs build steps for one organization (ADR 0023). The
// builder creates it as a pod and calls its API. Run as "bree-executor init"
// it's the first process of a step container instead.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/breehq/bree-builder/internal/cache"
	"github.com/breehq/bree-builder/internal/egress"
	"github.com/breehq/bree-builder/internal/executor"
	"github.com/breehq/bree-builder/internal/layer"
	"github.com/breehq/bree-builder/internal/overlay"
	"github.com/breehq/bree-builder/internal/registryauth"
	"github.com/breehq/bree-builder/internal/results"
	"github.com/breehq/bree-builder/internal/sandbox"
	"github.com/breehq/bree-builder/internal/step"
	"github.com/breehq/bree-builder/internal/stepnet"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		sandbox.Init()
	}
	listen := flag.String("listen", ":8080", "address of the API")
	root := flag.String("root", "/var/lib/bree-executor", "state: the layer cache, step work and runc's state")
	org := flag.String("org", "", "the organization this executor is leased to")
	tokenFile := flag.String("token-file", "", "file holding the bearer token the builder calls with")
	registry := flag.String("registry-prefix", "", "registry prefix holding organizations' repositories")
	insecure := flag.Bool("insecure-registry", false, "reach the registry over plain HTTP (dev only)")
	budget := flag.Int64("cache-budget", 50<<30, "bytes of extracted layers to keep")
	maxAge := flag.Duration("cache-max-age", 14*24*time.Hour, "how long an extracted layer nothing uses is kept")
	cidr := flag.String("step-cidr", "10.88.0.0/16", "range step networks are cut from")
	runc := flag.String("runc", "runc", "runc's path")
	slots := flag.Int("slots", 1, "steps run at once")
	egressPort := flag.Int("egress-port", 15001, "port of the egress proxy steps' web traffic is redirected to")
	publicPorts := flag.String("step-public-ports", "", "comma-separated ports besides 80 and 443 steps may reach on public addresses")
	allow := flag.String("step-allow", "", "comma-separated CIDR:port exceptions to the private ranges steps can't reach")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("org_id", *org)
	net, err := netConfig(*egressPort, *publicPorts, *allow)
	if err != nil {
		log.Error("bad network flags", "error", err)
		os.Exit(2)
	}
	if err := run(log, *listen, *root, *org, *tokenFile, *registry, *insecure, *budget, *maxAge, *cidr, *runc, *slots, net); err != nil {
		log.Error("executor stopped", "error", err)
		os.Exit(1)
	}
}

type netFlags struct {
	egressPort  int
	publicPorts []int
	allow       []stepnet.Allowed
}

func netConfig(egressPort int, publicPorts, allow string) (netFlags, error) {
	n := netFlags{egressPort: egressPort}
	for _, p := range splitList(publicPorts) {
		port, err := strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 {
			return n, fmt.Errorf("bad port %q", p)
		}
		n.publicPorts = append(n.publicPorts, port)
	}
	for _, a := range splitList(allow) {
		cidr, port, ok := strings.Cut(a, ":")
		_, ipnet, err := net.ParseCIDR(cidr)
		p, perr := strconv.Atoi(port)
		if !ok || err != nil || perr != nil || p <= 0 || p > 65535 {
			return n, fmt.Errorf("bad allowance %q: use CIDR:port", a)
		}
		n.allow = append(n.allow, stepnet.Allowed{CIDR: ipnet, Port: p})
	}
	return n, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func run(log *slog.Logger, listen, root, org, tokenFile, registry string, insecure bool, budget int64, maxAge time.Duration, cidr, runc string, slots int, nf netFlags) error {
	if org == "" || tokenFile == "" || registry == "" {
		return errors.New("-org, -token-file and -registry-prefix are required")
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// Run-time state belongs to the previous process; the cache outlives it.
	for _, d := range []string{"work", "bundles", "runc", "netns"} {
		if err := os.RemoveAll(filepath.Join(root, d)); err != nil {
			return err
		}
	}
	userxattr := overlay.UserNamespaced()
	whiteouts, err := layer.Probe(root)
	if err != nil {
		return err
	}
	c, err := cache.Open(filepath.Join(root, "cache"), whiteouts, budget)
	if err != nil {
		return err
	}
	c.MaxAge = maxAge
	collect := func() {
		st := c.Collect()
		log.Info("layer cache", "layers", st.Layers, "bytes", st.Bytes, "budget", c.Budget, "evicted", st.Evicted, "freed", st.Freed)
	}
	collect()
	go func() {
		for range time.Tick(time.Hour) {
			collect()
		}
	}()
	pool, err := stepnet.NewPool(filepath.Join(root, "netns"), cidr)
	if err != nil {
		return err
	}
	if pool.DNS, err = stepnet.ResolvConf("/etc/resolv.conf"); err != nil {
		return err
	}
	pool.ProxyPort, pool.PublicPorts, pool.Allow = nf.egressPort, nf.publicPorts, nf.allow
	proxy := &egress.Proxy{Log: log, Blocked: stepnet.IsBlocked}
	pl, err := net.Listen("tcp", fmt.Sprintf(":%d", nf.egressPort))
	if err != nil {
		return fmt.Errorf("egress proxy: %w", err)
	}
	go func() {
		if err := proxy.Serve(pl); err != nil {
			log.Error("egress proxy stopped", "error", err)
		}
	}()
	holder := &registryauth.Holder{}
	store := &results.Store{Prefix: registry, Insecure: insecure, Options: []remote.Option{remote.WithAuthFromKeychain(holder)}}
	runner := &step.Runner{
		Cache: c, Net: pool, Blobs: store, Work: filepath.Join(root, "work"), Init: self,
		Runtime:   &sandbox.Runtime{Binary: runc, State: filepath.Join(root, "runc"), Bundles: filepath.Join(root, "bundles")},
		UserXattr: userxattr, Whiteouts: whiteouts, Resolv: "/etc/resolv.conf", Proxy: proxy,
	}
	srv := &executor.Server{Org: org, Token: strings.TrimSpace(string(token)), Runner: runner, Cache: c, Slots: slots, Log: log,
		Registry: holder, RegistryHost: registryauth.Host(registry)}
	log.Info("executor ready", "listen", listen, "whiteouts", whiteouts.String(), "userxattr", userxattr)

	hs := &http.Server{Addr: listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
	}()
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
