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

// Environment is what one environment of a tree is built from.
type Environment struct {
	// Digest covers what the image and the warm stage depend on: workspaces
	// of commits with the same digest can start from the same snapshot.
	Digest string
	// Contents adds the files the warm stage holds without keying on them
	// (warm inputs with `key: false`): a snapshot is current when it matches.
	Contents string
}

// Environments returns each environment the tree defines with its digests.
// The blob reader returns a manifest entry's content.
func Environments(entries []source.Entry, agentLayer string, blob func(hash string) ([]byte, error)) (map[string]Environment, error) {
	out := map[string]Environment{}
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
		c, err := Contents(text, entries, d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Path, err)
		}
		out[name] = Environment{Digest: d, Contents: c}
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
	if err := files(h, Inputs(text), entries); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Contents is a definition's digest plus every file its warm stage's inputs
// match, keyed or not: what a warm snapshot of that tree holds.
func Contents(text []byte, entries []source.Entry, digest string) (string, error) {
	h := sha256.New()
	field(h, digest)
	if def, _ := spec.Parse(text); def != nil && def.Warm != nil {
		if err := files(h, clean(def.Warm.Inputs.Patterns()), entries); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func files(h io.Writer, patterns []string, entries []source.Entry) error {
	if len(patterns) == 0 {
		return nil
	}
	m, err := patternmatcher.New(patterns)
	if err != nil {
		return fmt.Errorf("inputs: %w", err)
	}
	sorted := append([]source.Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	for _, e := range sorted {
		ok, err := m.MatchesOrParentMatches(e.Path)
		if err != nil {
			return fmt.Errorf("inputs: %w", err)
		}
		if ok {
			field(h, fmt.Sprintf("%o %s %s", uint32(e.Mode), e.Hash, e.Path))
		}
	}
	return nil
}

// Inputs is every keyed include pattern of the definition's steps and warm stage.
func Inputs(text []byte) []string {
	def, _ := spec.Parse(text)
	if def == nil {
		return nil
	}
	var all []string
	for _, s := range def.Steps {
		all = append(all, clean(s.Inputs.Keyed())...)
	}
	if def.Warm != nil {
		all = append(all, clean(def.Warm.Inputs.Keyed())...)
	}
	sort.Strings(all)
	return all
}

// clean drops exclusions: digesting more files than a build reads only costs
// an extra build, and fewer would reuse a stale one.
func clean(patterns []string) []string {
	var out []string
	for _, p := range patterns {
		if !strings.HasPrefix(p, "!") && p != "" {
			out = append(out, path.Clean(p))
		}
	}
	return out
}

func field(w io.Writer, s string) {
	fmt.Fprintf(w, "%d:%s\n", len(s), s)
}
