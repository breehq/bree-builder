package build

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/benjaminwood/bree-builder/internal/spec"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
)

// ImageConfig derives an environment image's config from its base's. Its bytes depend only on
// the inputs, so an unchanged build has the same digest.
func ImageConfig(def *spec.Definition, raw []byte) ([]byte, error) {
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
	for _, k := range sortedKeysOf(def.Env) {
		set(k, def.Env[k])
	}
	path := env["PATH"]
	if path == "" {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	set("PATH", "/opt/bree/bin:"+path)
	for _, k := range sortedKeysOf(AgentEnv) {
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
	img.Platform = ocispecs.Platform{OS: "linux", Architecture: "amd64"}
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

func sortedKeysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
