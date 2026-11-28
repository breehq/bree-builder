// Package compile turns an environment definition into a BuildKit build: one
// exec per step on its parents' layers, keyed by content (ADR 0016).
package compile

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/benjaminwood/bree-builder/internal/spec"
	"github.com/distribution/reference"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
)

// SourceName is the local mount the source tree is served under.
const SourceName = "source"

// Workdir is where a step's inputs, and a workspace's source, live.
const Workdir = "/workspace"

// Plan is one build: a definition, where its source comes from, and the agent
// layer every workspace carries.
type Plan struct {
	Definition *spec.Definition
	// Scope keeps cache mounts and source transfers apart between organizations
	// and environments, as "<org-id>/<environment>".
	Scope string
	// AgentLayer is an image holding only /opt/bree: the runner and the harnesses.
	AgentLayer string
}

// StepVertex is the vertex name a step's command runs under, for progress.
func StepVertex(step string) string { return "step " + step }

// WarmInputsVertex names the vertex that copies the warm stage's inputs.
const WarmInputsVertex = "warm inputs"

func (p Plan) source(patterns []string) llb.State {
	var include, exclude []string
	for _, pat := range patterns {
		if strings.HasPrefix(pat, "!") {
			exclude = append(exclude, strings.TrimPrefix(pat, "!"))
		} else {
			include = append(include, pat)
		}
	}
	opts := []llb.LocalOption{llb.SharedKeyHint(p.Scope), llb.IncludePatterns(include)}
	if len(exclude) > 0 {
		opts = append(opts, llb.ExcludePatterns(exclude))
	}
	return llb.Local(SourceName, opts...)
}

// Build is a gateway build function: it resolves the base image, runs the
// steps, and returns the image with its config.
func (p Plan) Build(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
	d := p.Definition
	order, err := d.Order()
	if err != nil {
		return nil, err
	}

	base := llb.Image(d.Base, llb.WithMetaResolver(c), llb.Platform(platform))
	for _, k := range sortedKeys(d.Env) {
		base = base.AddEnv(k, d.Env[k])
	}

	layers := map[string]llb.State{}
	for _, name := range order {
		layers[name] = p.step(base, name, d.Steps[name], layers)
	}

	all := []llb.State{base}
	for _, name := range order {
		all = append(all, layers[name])
	}
	if d.Warm != nil && len(d.Warm.Inputs) > 0 {
		inputs := llb.Scratch().File(llb.Copy(p.source(d.Warm.Inputs.Patterns()), "/", Workdir+"/", copyInfo()),
			llb.WithCustomName(WarmInputsVertex))
		all = append(all, inputs)
	}
	all = append(all, llb.Image(p.AgentLayer, llb.Platform(platform)))
	image := llb.Merge(all, llb.WithCustomName("environment"))

	def, err := image.Marshal(ctx, llb.Platform(platform))
	if err != nil {
		return nil, err
	}
	res, err := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB()})
	if err != nil {
		return nil, err
	}
	config, err := p.imageConfig(ctx, c)
	if err != nil {
		return nil, err
	}
	res.AddMeta(exptypes.ExporterImageConfigKey, config)
	return res, nil
}

// step runs one step on the base merged with its parents' layers, with only its
// declared inputs in its workdir, and returns its own layer: what it changed.
func (p Plan) step(base llb.State, name string, s spec.Step, layers map[string]llb.State) llb.State {
	root := base
	if len(s.Needs) > 0 {
		merged := []llb.State{base}
		for _, n := range s.Needs {
			// A copy is keyed on what it copies, so this step stays cached when a
			// parent reruns and produces the same bytes.
			merged = append(merged, llb.Scratch().File(llb.Copy(layers[n], "/", "/", &llb.CopyInfo{CopyDirContentsOnly: true}),
				llb.WithCustomName("layer of "+n)))
		}
		root = llb.Merge(merged, llb.WithCustomName("needs of "+name))
	}
	work := root.File(llb.Mkdir(Workdir, 0o755, llb.WithParents(true)), llb.WithCustomName("workdir of "+name))
	if len(s.Inputs) > 0 {
		work = work.File(llb.Copy(p.source(s.Inputs.Patterns()), "/", Workdir+"/", copyInfo()), llb.WithCustomName("inputs of "+name))
	}

	opts := []llb.RunOption{
		llb.Args([]string{"/bin/sh", "-ec", s.Run}),
		llb.Dir(Workdir),
		llb.WithCustomName(StepVertex(name)),
	}
	for _, k := range sortedKeys(s.Env) {
		opts = append(opts, llb.AddEnv(k, s.Env[k]))
	}
	if s.Network != nil && !*s.Network {
		opts = append(opts, llb.Network(llb.NetModeNone))
	}
	for _, c := range sortedKeys(s.Caches) {
		opts = append(opts, llb.AddMount(s.Caches[c], llb.Scratch(),
			llb.AsPersistentCacheDir(p.Scope+"/"+c, llb.CacheMountShared)))
	}
	ran := work.Run(opts...)
	// The workdir held the step's inputs, not its output: drop it from the layer.
	after := ran.Root().File(llb.Rm(Workdir, &llb.RmInfo{AllowNotFound: true}), llb.WithCustomName("output of "+name))
	before := root.File(llb.Rm(Workdir, &llb.RmInfo{AllowNotFound: true}))
	return llb.Diff(before, after, llb.WithCustomName("layer of "+name))
}

func copyInfo() *llb.CopyInfo {
	return &llb.CopyInfo{CopyDirContentsOnly: true, AllowWildcard: true, CreateDestPath: true, AllowEmptyWildcard: true}
}

var platform = ocispecs.Platform{OS: "linux", Architecture: "amd64"}

// imageConfig is the base image's config with the agent layer's runtime added:
// the runner as entrypoint, its tools on PATH, the egress trust bundle.
func (p Plan) imageConfig(ctx context.Context, c gwclient.Client) ([]byte, error) {
	named, err := reference.ParseNormalizedNamed(p.Definition.Base)
	if err != nil {
		return nil, fmt.Errorf("the base image reference: %w", err)
	}
	_, _, raw, err := c.ResolveImageConfig(ctx, named.String(), sourceresolver.Opt{
		ImageOpt: &sourceresolver.ResolveImageOpt{Platform: &platform},
	})
	if err != nil {
		return nil, fmt.Errorf("resolving the base image: %w", err)
	}
	return p.config(raw)
}

// config derives the image's config from the base's. Its bytes depend only on
// the inputs, so an unchanged build has the same digest.
func (p Plan) config(raw []byte) ([]byte, error) {
	var img ocispecs.Image
	if err := json.Unmarshal(raw, &img); err != nil {
		return nil, fmt.Errorf("the base image's config: %w", err)
	}
	env := map[string]string{}
	var keys []string
	for _, kv := range img.Config.Env {
		k, v, _ := strings.Cut(kv, "=")
		if _, seen := env[k]; !seen {
			keys = append(keys, k)
		}
		env[k] = v
	}
	set := func(k, v string) {
		if _, seen := env[k]; !seen {
			keys = append(keys, k)
		}
		env[k] = v
	}
	for _, k := range sortedKeys(p.Definition.Env) {
		set(k, p.Definition.Env[k])
	}
	path := env["PATH"]
	if path == "" {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	set("PATH", "/opt/bree/bin:"+path)
	for _, k := range sortedKeys(AgentEnv) {
		set(k, AgentEnv[k])
	}
	img.Config.Env = nil
	for _, k := range keys {
		img.Config.Env = append(img.Config.Env, k+"="+env[k])
	}
	img.Config.Entrypoint = []string{"/opt/bree/bin/bree-runner"}
	img.Config.Cmd = nil
	img.Config.WorkingDir = Workdir
	img.Config.User = ""
	img.RootFS = ocispecs.RootFS{Type: "layers"}
	img.History = nil
	img.Platform = platform
	return json.Marshal(img)
}

// AgentEnv is what the runner and the harnesses need at run time.
var AgentEnv = map[string]string{
	"HOME":                    "/opt/bree/home",
	"BREE_STATE_DIR":          "/opt/bree/state",
	"BREE_ACTOR_METADATA_DIR": "/run/ate/actor",
	"NODE_EXTRA_CA_CERTS":     "/run/ate/trust-bundle.pem",
	"CODEX_CA_CERTIFICATE":    "/run/ate/trust-bundle.pem",
	"GIT_SSL_CAINFO":          "/run/ate/trust-bundle.pem",
	"SSL_CERT_FILE":           "/run/ate/trust-bundle.pem",
	"CURL_CA_BUNDLE":          "/run/ate/trust-bundle.pem",
	"NODE_OPTIONS":            "--dns-result-order=ipv4first",
	"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":             "1",
	"CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
	"ENABLE_CLAUDEAI_MCP_SERVERS":                          "false",
	"DEFAULT_AUTH_REQUEST":                                 `{"methodId":"api-key"}`,
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Config is the environment image's config derived from the base image's raw
// config, for builds that assemble images without BuildKit (ADR 0023).
func (p Plan) Config(raw []byte) ([]byte, error) { return p.config(raw) }
