// Package digest names what an environment is built from (ADR 0022): its
// definition, the source files its inputs match, the agent layer and the build
// rules. Two sources with the same digest build the same image.
package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/benjaminwood/bree-builder/internal/source"
	"github.com/benjaminwood/bree-builder/internal/spec"
	"github.com/moby/patternmatcher"
)

// Rules changes whenever the same inputs would build a different image.
const Rules = "bree-build-2"

// Definitions is where a tree's environment definitions live.
const Definitions = ".bree/environments/"

// Environments returns each environment the tree defines with its digest.
// The blob reader returns a manifest entry's content.
func Environments(entries []source.Entry, agentLayer string, blob func(hash string) ([]byte, error)) (map[string]string, error) {
	out := map[string]string{}
	for _, e := range entries {
		name, ok := definitionName(e)
		if !ok {
			continue
		}
		text, err := blob(e.Hash)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Path, err)
		}
		d, err := Of(text, entries, agentLayer)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Path, err)
		}
		out[name] = d
	}
	return out, nil
}

func definitionName(e source.Entry) (string, bool) {
	rest, ok := strings.CutPrefix(e.Path, Definitions)
	if !ok || strings.Contains(rest, "/") || !e.Mode.IsRegular() {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, ".yml")
	return name, ok && name != ""
}

// Of is one definition's digest. A definition that doesn't parse is digested
// by its text alone: its build fails the same way every time.
func Of(text []byte, entries []source.Entry, agentLayer string) (string, error) {
	h := sha256.New()
	field(h, Rules)
	field(h, agentLayer)
	field(h, string(text))
	patterns := Inputs(text)
	if len(patterns) > 0 {
		m, err := patternmatcher.New(patterns)
		if err != nil {
			return "", fmt.Errorf("inputs: %w", err)
		}
		sorted := append([]source.Entry(nil), entries...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
		for _, e := range sorted {
			ok, err := m.MatchesOrParentMatches(e.Path)
			if err != nil {
				return "", fmt.Errorf("inputs: %w", err)
			}
			if ok {
				field(h, fmt.Sprintf("%o %s %s", uint32(e.Mode), e.Hash, e.Path))
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Inputs is every include pattern of the definition's steps and warm stage.
// Exclusions are ignored: digesting more files than a build reads only costs
// an extra build, and fewer would reuse a stale one.
func Inputs(text []byte) []string {
	def, _ := spec.Parse(text)
	if def == nil {
		return nil
	}
	var all []string
	add := func(patterns []string) {
		for _, p := range patterns {
			if !strings.HasPrefix(p, "!") && p != "" {
				all = append(all, path.Clean(p))
			}
		}
	}
	for _, s := range def.Steps {
		add(s.Inputs.Keyed())
	}
	if def.Warm != nil {
		add(def.Warm.Inputs.Keyed())
	}
	sort.Strings(all)
	return all
}

func field(w io.Writer, s string) {
	fmt.Fprintf(w, "%d:%s\n", len(s), s)
}
