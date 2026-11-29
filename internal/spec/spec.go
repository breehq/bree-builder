// Package spec parses and validates environment definitions,
// `.bree/environments/<name>.yml` (formats 0 and 1; see the home repo's
// docs/reference/environment-definitions.md and ADR 0023).
package spec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Definition struct {
	Version   int                `yaml:"version"`
	Base      string             `yaml:"base"`
	Env       map[string]string  `yaml:"env"`
	Steps     map[string]Step    `yaml:"steps"`
	Services  map[string]Service `yaml:"services"`
	Warm      *Warm              `yaml:"warm"`
	Workspace Workspace          `yaml:"workspace"`
}

type Step struct {
	Run     string            `yaml:"run"`
	Needs   []string          `yaml:"needs"`
	Inputs  Inputs            `yaml:"inputs"`
	Env     map[string]string `yaml:"env"`
	Caches  map[string]string `yaml:"caches"`
	Network *bool             `yaml:"network"`
	Timeout string            `yaml:"timeout"`
	// Services run beside the step (version 1).
	Services []string `yaml:"services"`
	Outputs  *Outputs `yaml:"outputs"`
	// ToolCache names an incremental cache: a step that reruns starts from
	// what it left last time (version 1).
	ToolCache string `yaml:"tool-cache"`
	// Cache bounds how long the step's results are used (version 1).
	Cache *Cache `yaml:"cache"`
	// Resources sizes the executor the step runs on (version 1).
	Resources *Resources `yaml:"resources"`
}

// Cache is `false`, never using a recorded result, or `{ttl: 7d}`, using
// one only while it's younger than that.
type Cache struct {
	Disabled bool
	TTL      string
}

// UnmarshalYAML takes a boolean or {ttl}.
func (c *Cache) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var on bool
		if err := n.Decode(&on); err != nil {
			return fmt.Errorf("cache: give false, or {ttl: 7d}")
		}
		c.Disabled = !on
		return nil
	}
	var m struct {
		TTL string `yaml:"ttl"`
	}
	dec := n.Decode
	if err := dec(&m); err != nil {
		return err
	}
	c.TTL = m.TTL
	return nil
}

// MaxAge is how old a usable result may be: zero for no limit, and -1 for
// a step that's never cached.
func (c *Cache) MaxAge() time.Duration {
	if c == nil {
		return 0
	}
	if c.Disabled {
		return -1
	}
	d, _ := ParseTTL(c.TTL)
	return d
}

// ParseTTL reads durations such as 30m, 12h or 7d.
func ParseTTL(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := time.ParseDuration(days + "h")
		if err != nil {
			return 0, err
		}
		return n * 24, nil
	}
	return time.ParseDuration(s)
}

// Outputs says what a step's layer leaves out (version 1).
type Outputs struct {
	Exclude []string `yaml:"exclude"`
}

// Input is a pattern of source files a step sees. Key false keeps them out of
// the step's key: they're on disk, but changing them doesn't rerun it.
type Input struct {
	Path string `yaml:"path"`
	Key  *bool  `yaml:"key"`
}

// Keyed reports whether the input is part of the key.
func (i Input) Keyed() bool { return i.Key == nil || *i.Key }

// UnmarshalYAML takes a pattern, or {path, key}.
func (i *Input) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&i.Path)
	}
	type plain Input
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*i = Input(p)
	return nil
}

// Inputs are a step's input patterns, in order: later patterns win.
type Inputs []Input

// Patterns are every pattern: what's on disk.
func (in Inputs) Patterns() []string {
	out := make([]string, 0, len(in))
	for _, i := range in {
		out = append(out, i.Path)
	}
	return out
}

// Keyed are the patterns in the key.
func (in Inputs) Keyed() []string {
	var out []string
	for _, i := range in {
		if i.Keyed() {
			out = append(out, i.Path)
		}
	}
	return out
}

func (in Inputs) structured() bool {
	for _, i := range in {
		if i.Key != nil {
			return true
		}
	}
	return false
}

// Service is a long-running process of the workspace: a command run in it
// (`run`), or a container from its own image beside it (`image`, ADR 0021).
type Service struct {
	Run          string            `yaml:"run"`
	Image        string            `yaml:"image"`
	Command      []string          `yaml:"command"`
	Args         []string          `yaml:"args"`
	Env          map[string]string `yaml:"env"`
	Capabilities []string          `yaml:"capabilities"`
	Ready        string            `yaml:"ready"`
	Port         int               `yaml:"port"`
	// Data is an image service's data directory, kept by steps that run it
	// (version 1).
	Data string `yaml:"data"`
}

type Warm struct {
	Needs    []string `yaml:"needs"`
	Services []string `yaml:"services"`
	Run      string   `yaml:"run"`
	Inputs   Inputs   `yaml:"inputs"`
}

type Workspace struct {
	Resources    Resources `yaml:"resources"`
	Capabilities []string  `yaml:"capabilities"`
}

type Resources struct {
	CPU    float64 `yaml:"cpu"`
	Memory string  `yaml:"memory"`
}

// Problem is one thing wrong with a definition, located by a dotted path.
type Problem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (p Problem) String() string {
	if p.Path == "" {
		return p.Message
	}
	return p.Path + ": " + p.Message
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	pinnedRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	envRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	memRe    = regexp.MustCompile(`^[0-9]+(Mi|Gi)$`)
	// Capabilities a workspace or a service may add: those Substrate accepts.
	capabilities = map[string]bool{
		"AUDIT_WRITE": true, "CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true, "FSETID": true,
		"KILL": true, "NET_BIND_SERVICE": true, "SETFCAP": true, "SETGID": true, "SETPCAP": true,
		"SETUID": true, "SYS_CHROOT": true,
	}
)

// ValidName reports whether name can name an environment, a step, a service or a cache.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Parse reads and validates one definition. Unknown fields are errors.
func Parse(data []byte) (*Definition, []Problem) {
	var d Definition
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&d); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, []Problem{{Message: "the definition is empty"}}
		}
		return nil, []Problem{{Message: strings.TrimPrefix(err.Error(), "yaml: ")}}
	}
	if problems := d.Validate(); len(problems) > 0 {
		return &d, problems
	}
	return &d, nil
}

// Validate checks everything Parse can't express as types.
func (d *Definition) Validate() []Problem {
	var ps []Problem
	add := func(path, format string, args ...any) {
		ps = append(ps, Problem{Path: path, Message: fmt.Sprintf(format, args...)})
	}

	if d.Version != 0 && d.Version != 1 {
		add("version", "unsupported version %d; this builder reads versions 0 and 1", d.Version)
	}
	v1 := func(p string, used bool, what string) {
		if used && d.Version < 1 {
			add(p, "%s needs version: 1", what)
		}
	}
	switch {
	case d.Base == "":
		add("base", "required")
	case !pinnedRe.MatchString(d.Base):
		add("base", "pin it by digest (name@sha256:…) so the build is reproducible")
	}
	checkEnv(d.Env, "env", add)
	if len(d.Steps) == 0 {
		add("steps", "define at least one step")
	}
	for _, name := range sortedKeys(d.Steps) {
		s := d.Steps[name]
		p := "steps." + name
		if !ValidName(name) {
			add(p, "names use lowercase letters, digits and dashes (up to 40)")
		}
		if strings.TrimSpace(s.Run) == "" {
			add(p+".run", "required")
		}
		for _, n := range s.Needs {
			if _, ok := d.Steps[n]; !ok {
				add(p+".needs", "no step named %q", n)
			} else if n == name {
				add(p+".needs", "a step can't need itself")
			}
		}
		checkInputs(s.Inputs, p+".inputs", add)
		v1(p+".inputs", s.Inputs.structured(), "an input with key")
		v1(p+".services", len(s.Services) > 0, "running services in a step")
		v1(p+".outputs", s.Outputs != nil, "outputs")
		v1(p+".tool-cache", s.ToolCache != "", "tool-cache")
		v1(p+".cache", s.Cache != nil, "cache")
		v1(p+".resources", s.Resources != nil, "resources on a step")
		if r := s.Resources; r != nil {
			if r.CPU < 0 || r.CPU > 64 {
				add(p+".resources.cpu", "use a number of cores between 0 and 64")
			}
			if r.Memory != "" && !memRe.MatchString(r.Memory) {
				add(p+".resources.memory", "use Mi or Gi, such as 8Gi")
			}
		}
		if s.Cache != nil && !s.Cache.Disabled {
			if ttl, err := ParseTTL(s.Cache.TTL); err != nil || ttl <= 0 {
				add(p+".cache.ttl", "use a duration such as 12h or 7d")
			}
		}
		if s.ToolCache != "" && !ValidName(s.ToolCache) {
			add(p+".tool-cache", "tool cache names use lowercase letters, digits and dashes (up to 40)")
		}
		for _, svc := range s.Services {
			if _, ok := d.Services[svc]; !ok {
				add(p+".services", "no service named %q", svc)
			}
		}
		if s.Outputs != nil {
			for _, e := range s.Outputs.Exclude {
				if e == "" || strings.Contains("/"+strings.TrimPrefix(e, "/")+"/", "/../") {
					add(p+".outputs.exclude", "%q: give a path in the step's file system", e)
				}
			}
		}
		checkEnv(s.Env, p+".env", add)
		for _, c := range sortedKeys(s.Caches) {
			if !ValidName(c) {
				add(p+".caches."+c, "cache names use lowercase letters, digits and dashes")
			}
			if !path.IsAbs(s.Caches[c]) {
				add(p+".caches."+c, "the path must be absolute")
			}
		}
		if s.Timeout != "" {
			if t, err := time.ParseDuration(s.Timeout); err != nil || t <= 0 {
				add(p+".timeout", "use a duration such as 10m")
			}
		}
	}
	if _, err := d.Order(); err != nil {
		add("steps", "%v", err)
	}
	for _, name := range sortedKeys(d.Services) {
		s := d.Services[name]
		p := "services." + name
		if !ValidName(name) {
			add(p, "names use lowercase letters, digits and dashes (up to 40)")
		}
		run, image := strings.TrimSpace(s.Run) != "", strings.TrimSpace(s.Image) != ""
		switch {
		case run && image:
			add(p, "give either run (a command in the workspace) or image (a container beside it), not both")
		case !run && !image:
			add(p, "give run (a command in the workspace) or image (a container beside it)")
		case image && !pinnedRe.MatchString(s.Image):
			add(p+".image", "pin it by digest (name@sha256:…) so the build is reproducible")
		}
		if !image {
			if len(s.Command) > 0 {
				add(p+".command", "only for image services; put the command in run")
			}
			if len(s.Args) > 0 {
				add(p+".args", "only for image services")
			}
			if len(s.Capabilities) > 0 {
				add(p+".capabilities", "only for image services; a run service has the workspace's capabilities")
			}
		}
		if strings.TrimSpace(s.Ready) == "" && s.Port == 0 {
			add(p, "say how to tell it's ready: ready (a command that exits 0) or port (accepting connections)")
		}
		if s.Port < 0 || s.Port > 65535 {
			add(p+".port", "use a port between 1 and 65535")
		}
		for _, c := range s.Capabilities {
			if !capabilities[c] {
				add(p+".capabilities", "%q isn't a capability a service can add", c)
			}
		}
		checkEnv(s.Env, p+".env", add)
		v1(p+".data", s.Data != "", "data")
		if s.Data != "" {
			if !image {
				add(p+".data", "only image services keep data; a run service's files are the step's")
			} else if !path.IsAbs(s.Data) {
				add(p+".data", "the path must be absolute")
			}
		}
	}
	if w := d.Warm; w != nil {
		for _, n := range w.Needs {
			if _, ok := d.Steps[n]; !ok {
				add("warm.needs", "no step named %q", n)
			}
		}
		for _, s := range w.Services {
			if _, ok := d.Services[s]; !ok {
				add("warm.services", "no service named %q", s)
			}
		}
		checkInputs(w.Inputs, "warm.inputs", add)
	}
	if r := d.Workspace.Resources; r.CPU < 0 || r.CPU > 64 {
		add("workspace.resources.cpu", "use a number of cores between 0 and 64")
	}
	if m := d.Workspace.Resources.Memory; m != "" && !memRe.MatchString(m) {
		add("workspace.resources.memory", "use Mi or Gi, such as 4Gi")
	}
	for _, c := range d.Workspace.Capabilities {
		if !capabilities[c] {
			add("workspace.capabilities", "%q isn't a capability a workspace can add", c)
		}
	}
	return ps
}

func checkEnv(env map[string]string, p string, add func(string, string, ...any)) {
	for _, k := range sortedKeys(env) {
		if !envRe.MatchString(k) {
			add(p+"."+k, "not a valid variable name")
		}
	}
}

func checkInputs(inputs Inputs, p string, add func(string, string, ...any)) {
	for _, i := range inputs {
		in := i.Path
		pattern := strings.TrimPrefix(in, "!")
		switch {
		case pattern == "":
			add(p, "empty pattern")
		case strings.HasPrefix(pattern, "/"):
			add(p, "%q: paths are relative to the repository root", in)
		case strings.Contains("/"+pattern+"/", "/../"):
			add(p, "%q: inputs can't leave the repository", in)
		}
	}
}

// Order returns the steps in dependency order, ties broken by name, so the
// same definition always yields the same order.
func (d *Definition) Order() ([]string, error) {
	indegree := map[string]int{}
	dependents := map[string][]string{}
	for name, s := range d.Steps {
		indegree[name] += 0
		for _, n := range s.Needs {
			if _, ok := d.Steps[n]; ok && n != name {
				indegree[name]++
				dependents[n] = append(dependents[n], name)
			}
		}
	}
	var ready, order []string
	for name, n := range indegree {
		if n == 0 {
			ready = append(ready, name)
		}
	}
	for len(ready) > 0 {
		sort.Strings(ready)
		next := ready[0]
		ready = ready[1:]
		order = append(order, next)
		for _, dep := range dependents[next] {
			if indegree[dep]--; indegree[dep] == 0 {
				ready = append(ready, dep)
			}
		}
	}
	if len(order) != len(d.Steps) {
		var cyclic []string
		for name, n := range indegree {
			if n > 0 {
				cyclic = append(cyclic, name)
			}
		}
		sort.Strings(cyclic)
		return nil, fmt.Errorf("the needs form a cycle among %s", strings.Join(cyclic, ", "))
	}
	return order, nil
}

// WarmNeeds is the steps the warm stage builds on: those named, or all of them.
func (d *Definition) WarmNeeds() []string {
	if d.Warm != nil && len(d.Warm.Needs) > 0 {
		return d.Warm.Needs
	}
	order, _ := d.Order()
	return order
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Millicores is the CPU in thousandths of a core.
func (r Resources) Millicores() int64 { return int64(math.Round(r.CPU * 1000)) }

// Bytes is the memory in bytes, or 0 when unset.
func (r Resources) Bytes() int64 {
	m := r.Memory
	if m == "" {
		return 0
	}
	n, _ := strconv.ParseInt(m[:len(m)-2], 10, 64)
	if strings.HasSuffix(m, "Gi") {
		return n << 30
	}
	return n << 20
}
