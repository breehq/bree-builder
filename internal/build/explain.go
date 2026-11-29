package build

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Explanations remembers what each step's key was made of the last time it
// ran or was used, per organization and environment, so a step that runs
// again can say why.
type Explanations struct {
	Dir string

	mu   sync.Mutex
	last map[string]map[string]map[string]any
}

// maxRecordedInputs bounds how many input files are kept per step.
const maxRecordedInputs = 20000

func (e *Explanations) file(org string) string { return filepath.Join(e.Dir, org+".json") }

func (e *Explanations) load(org string) map[string]map[string]any {
	if e.last == nil {
		e.last = map[string]map[string]map[string]any{}
	}
	if m, ok := e.last[org]; ok {
		return m
	}
	m := map[string]map[string]any{}
	if data, err := os.ReadFile(e.file(org)); err == nil {
		_ = json.Unmarshal(data, &m)
	}
	e.last[org] = m
	return m
}

// Record keeps a step's key components.
func (e *Explanations) Record(org, env, step string, parts map[string]any) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.load(org)
	kept := map[string]any{}
	for k, v := range parts {
		if in, ok := v.([]string); ok && k == "inputs" && len(in) > maxRecordedInputs {
			continue
		}
		kept[k] = v
	}
	m[env+"/"+step] = stored(kept)
	if err := os.MkdirAll(e.Dir, 0o700); err != nil {
		return
	}
	if data, err := json.Marshal(m); err == nil {
		tmp := e.file(org) + ".tmp"
		if os.WriteFile(tmp, data, 0o600) == nil {
			_ = os.Rename(tmp, e.file(org))
		}
	}
}

// Why says what changed since the step last ran, or "" when nothing's known.
func (e *Explanations) Why(org, env, step string, parts map[string]any) string {
	if e == nil {
		return ""
	}
	e.mu.Lock()
	prev, ok := e.load(org)[env+"/"+step]
	e.mu.Unlock()
	if !ok {
		return "it hasn't run in this environment before"
	}
	now := stored(parts)

	var reasons []string
	if r := inputsChanged(prev["inputs"], now["inputs"]); r != "" {
		reasons = append(reasons, r)
	}
	labels := map[string]string{
		"run": "its command", "env": "its environment variables", "cwd": "its working directory",
		"exclude": "its outputs", "offline": "its network", "base": "the base image",
		"layers": "what the steps it needs made", "services": "its services or their data",
		"rules": "the builder's rules", "secrets": "its secrets or their versions",
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, _ := json.Marshal(prev[k])
		b, _ := json.Marshal(now[k])
		if string(a) != string(b) {
			reasons = append(reasons, labels[k]+" changed")
		}
	}
	if len(reasons) == 0 {
		return ""
	}
	return strings.Join(reasons, "; ")
}

// inputsChanged names the input files added, removed or changed.
func inputsChanged(prev, now any) string {
	toMap := func(v any) map[string]string {
		out := map[string]string{}
		list, _ := v.([]any)
		for _, x := range list {
			s, _ := x.(string)
			// "mode hash path"
			parts := strings.SplitN(s, " ", 3)
			if len(parts) == 3 {
				out[parts[2]] = parts[0] + " " + parts[1]
			}
		}
		return out
	}
	a, b := toMap(prev), toMap(now)
	var added, removed, changed []string
	for p, v := range b {
		if old, ok := a[p]; !ok {
			added = append(added, p)
		} else if old != v {
			changed = append(changed, p)
		}
	}
	for p := range a {
		if _, ok := b[p]; !ok {
			removed = append(removed, p)
		}
	}
	var out []string
	for _, x := range []struct {
		what  string
		paths []string
	}{{"changed", changed}, {"added", added}, {"removed", removed}} {
		if len(x.paths) == 0 {
			continue
		}
		sort.Strings(x.paths)
		shown := x.paths
		more := ""
		if len(shown) > 3 {
			more = fmt.Sprintf(" and %d more", len(shown)-3)
			shown = shown[:3]
		}
		out = append(out, fmt.Sprintf("%s %s%s", strings.Join(shown, ", "), x.what, more))
	}
	if len(out) == 0 {
		return ""
	}
	return "inputs: " + strings.Join(out, "; ")
}

// stored is parts in the form they're kept and compared in.
func stored(parts map[string]any) map[string]any {
	var out map[string]any
	data, _ := json.Marshal(parts)
	_ = json.Unmarshal(data, &out)
	return out
}
