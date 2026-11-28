package build

import "github.com/moby/patternmatcher"

// patternMatcher matches one input pattern, a directory with its contents.
type patternMatcher struct {
	m *patternmatcher.PatternMatcher
}

func newMatcher(pattern string) (*patternMatcher, error) {
	m, err := patternmatcher.New([]string{pattern})
	if err != nil {
		return nil, err
	}
	return &patternMatcher{m: m}, nil
}

func (p *patternMatcher) match(path string) (bool, error) {
	return p.m.MatchesOrParentMatches(path)
}
