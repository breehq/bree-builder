// Package quota reads the limits an install's operator sets per organization:
// how many executors it may run at once and how much registry storage its
// step results and tool caches may hold. Organizations can't change them.
package quota

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Limits are one organization's quotas. Zero is no limit.
type Limits struct {
	Executors int `yaml:"executors"`
	// Registry is a size such as 200Gi.
	Registry string `yaml:"registry"`
}

// RegistryBytes is the registry quota in bytes.
func (l Limits) RegistryBytes() (int64, error) { return Bytes(l.Registry) }

type file struct {
	Default Limits            `yaml:"default"`
	Orgs    map[string]Limits `yaml:"orgs"`
}

// Quotas reads limits from a file, again whenever it changes. A missing path
// means no limits.
type Quotas struct {
	Path string

	mu    sync.Mutex
	mtime time.Time
	f     file
	err   error
}

// For returns org's limits: its own, with the default's for any it leaves unset.
func (q *Quotas) For(org string) (Limits, error) {
	if q == nil || q.Path == "" {
		return Limits{}, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	info, err := os.Stat(q.Path)
	if err != nil {
		return Limits{}, fmt.Errorf("reading quotas: %w", err)
	}
	if !info.ModTime().Equal(q.mtime) {
		q.mtime, q.f, q.err = info.ModTime(), file{}, nil
		data, err := os.ReadFile(q.Path)
		if err == nil {
			dec := yaml.NewDecoder(strings.NewReader(string(data)))
			dec.KnownFields(true)
			if err = dec.Decode(&q.f); err != nil && err.Error() == "EOF" {
				err = nil
			}
		}
		if err == nil {
			err = q.f.validate()
		}
		if err != nil {
			q.err = fmt.Errorf("quotas %s: %w", q.Path, err)
		}
	}
	if q.err != nil {
		return Limits{}, q.err
	}
	l := q.f.Default
	if o, ok := q.f.Orgs[org]; ok {
		if o.Executors != 0 {
			l.Executors = o.Executors
		}
		if o.Registry != "" {
			l.Registry = o.Registry
		}
	}
	return l, nil
}

func (f file) validate() error {
	check := func(who string, l Limits) error {
		if l.Executors < 0 {
			return fmt.Errorf("%s: executors can't be negative", who)
		}
		if _, err := Bytes(l.Registry); err != nil {
			return fmt.Errorf("%s: registry: %w", who, err)
		}
		return nil
	}
	if err := check("default", f.Default); err != nil {
		return err
	}
	for org, l := range f.Orgs {
		if err := check(org, l); err != nil {
			return err
		}
	}
	return nil
}

// Bytes reads a size such as 200Gi, 512Mi or 1Ti; empty is zero.
func Bytes(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	for suffix, shift := range map[string]uint{"Ti": 40, "Gi": 30, "Mi": 20} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			v, err := strconv.ParseInt(n, 10, 64)
			if err != nil || v <= 0 {
				break
			}
			return v << shift, nil
		}
	}
	return 0, fmt.Errorf("%q isn't a size such as 200Gi, 512Mi or 1Ti", s)
}

// Size formats bytes for people.
func Size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d bytes", n)
}
