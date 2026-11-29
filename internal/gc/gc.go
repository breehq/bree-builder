// Package gc collects what builds no longer need from the registry (ADR
// 0023): step results unused for longer than a retention period, and tool
// caches that are evicted or expired. It deletes manifests; the registry
// reclaims the blobs no manifest references by its own collection.
package gc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/benjaminwood/bree-builder/internal/results"
)

var resultTag = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Store is what the collector needs from the registry.
type Store interface {
	Tags(ctx context.Context, org string) ([]string, error)
	Delete(ctx context.Context, org, tag string) error
	Get(ctx context.Context, org, key string) (*results.Result, error)
	Put(ctx context.Context, org string, r results.Result) error
	GetToolCacheRaw(ctx context.Context, org, name string) (*results.ToolCache, error)
	Blobs(ctx context.Context, org, tag string) ([]results.Blob, error)
}

// Measure is the bytes of the distinct blobs an organization's step results
// and tool caches reference.
func Measure(ctx context.Context, s Store, org string) (int64, error) {
	tags, err := s.Tags(ctx, org)
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	var total int64
	for _, tag := range tags {
		blobs, err := s.Blobs(ctx, org, tag)
		if err != nil {
			return 0, err
		}
		for _, b := range blobs {
			if !seen[b.Digest] {
				seen[b.Digest] = true
				total += b.Size
			}
		}
	}
	return total, nil
}

// Storage remembers each organization's last measured registry storage, in
// a file under Dir.
type Storage struct {
	Dir string

	mu sync.Mutex
	m  map[string]Measured
}

// Measured is a measurement and when it was taken.
type Measured struct {
	Bytes int64     `json:"bytes"`
	At    time.Time `json:"at"`
}

func (s *Storage) path() string { return filepath.Join(s.Dir, "storage.json") }

func (s *Storage) loadLocked() {
	if s.m != nil {
		return
	}
	s.m = map[string]Measured{}
	if data, err := os.ReadFile(s.path()); err == nil {
		_ = json.Unmarshal(data, &s.m)
	}
}

// Get returns org's last measurement, if there's one.
func (s *Storage) Get(org string) (Measured, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	m, ok := s.m[org]
	return m, ok
}

// Set records a measurement.
func (s *Storage) Set(org string, bytes int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	s.m[org] = Measured{Bytes: bytes, At: time.Now().UTC()}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(s.m)
	if err != nil {
		return err
	}
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}

// Usage remembers when each organization's step results were last used, in
// a file per organization under Dir.
type Usage struct {
	Dir string

	mu    sync.Mutex
	used  map[string]map[string]int64
	dirty map[string]bool
}

// Touch records that a result was used now.
func (u *Usage) Touch(org, key string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load(org)
	u.used[org][key] = time.Now().Unix()
	u.dirty[org] = true
}

// LastUsed is when a result was last used, and whether it's known at all.
func (u *Usage) LastUsed(org, key string) (time.Time, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load(org)
	t, ok := u.used[org][key]
	return time.Unix(t, 0), ok
}

// Forget drops a deleted result.
func (u *Usage) Forget(org, key string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.load(org)
	delete(u.used[org], key)
	u.dirty[org] = true
}

// Orgs are the organizations with known usage.
func (u *Usage) Orgs() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	entries, _ := os.ReadDir(u.Dir)
	seen := map[string]bool{}
	for o := range u.used {
		seen[o] = true
	}
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for o := range seen {
		out = append(out, o)
	}
	return out
}

func (u *Usage) load(org string) {
	if u.used == nil {
		u.used, u.dirty = map[string]map[string]int64{}, map[string]bool{}
	}
	if _, ok := u.used[org]; ok {
		return
	}
	m := map[string]int64{}
	if data, err := os.ReadFile(filepath.Join(u.Dir, org+".json")); err == nil {
		_ = json.Unmarshal(data, &m)
	}
	u.used[org] = m
}

// Flush writes what changed.
func (u *Usage) Flush() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := os.MkdirAll(u.Dir, 0o700); err != nil {
		return err
	}
	var errs []error
	for org := range u.dirty {
		data, err := json.Marshal(u.used[org])
		if err == nil {
			tmp := filepath.Join(u.Dir, org+".json.tmp")
			if err = os.WriteFile(tmp, data, 0o600); err == nil {
				err = os.Rename(tmp, filepath.Join(u.Dir, org+".json"))
			}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		delete(u.dirty, org)
	}
	return errors.Join(errs...)
}

// Collector deletes what's past retention.
type Collector struct {
	Store     Store
	Usage     *Usage
	Retention time.Duration
	// ToolCacheTTL is how long a tool cache is used; older ones are deleted.
	ToolCacheTTL time.Duration
	Log          *slog.Logger
	// Storage, when set, records each organization's storage after collecting.
	Storage *Storage
}

// Stats is what one pass deleted.
type Stats struct {
	Results, ToolCaches int
	// Bytes is the storage left after collecting, when measured.
	Bytes int64
}

// Collect makes one pass over an organization.
func (c *Collector) Collect(ctx context.Context, org string) (Stats, error) {
	var st Stats
	tags, err := c.Store.Tags(ctx, org)
	if err != nil {
		return st, err
	}
	now := time.Now()
	for _, tag := range tags {
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		switch {
		case resultTag.MatchString(tag):
			last, known := c.Usage.LastUsed(org, tag)
			if !known {
				// First seen: start its clock now rather than guess.
				c.Usage.Touch(org, tag)
				continue
			}
			if now.Sub(last) <= c.Retention {
				continue
			}
			if err := c.Store.Delete(ctx, org, tag); err != nil {
				return st, err
			}
			c.Usage.Forget(org, tag)
			st.Results++
		case strings.HasPrefix(tag, "tool-cache-"):
			tc, err := c.Store.GetToolCacheRaw(ctx, org, strings.TrimPrefix(tag, "tool-cache-"))
			if err != nil {
				return st, err
			}
			if tc == nil || (!tc.Evicted && now.Sub(tc.Created) <= c.ToolCacheTTL) {
				continue
			}
			if err := c.Store.Delete(ctx, org, tag); err != nil {
				return st, err
			}
			st.ToolCaches++
		}
	}
	if err := c.Usage.Flush(); err != nil {
		return st, err
	}
	if c.Storage != nil {
		if st.Bytes, err = Measure(ctx, c.Store, org); err != nil {
			return st, fmt.Errorf("measuring storage: %w", err)
		}
		if err := c.Storage.Set(org, st.Bytes); err != nil {
			return st, err
		}
	}
	return st, nil
}

// Run collects every organization each interval until ctx ends.
func (c *Collector) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for _, org := range c.Usage.Orgs() {
			st, err := c.Collect(ctx, org)
			if err != nil {
				c.Log.Warn("collecting", "org_id", org, "error", err)
				continue
			}
			c.Log.Info("collected", "org_id", org, "results", st.Results, "tool_caches", st.ToolCaches, "bytes", st.Bytes)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tracking wraps results so their use is recorded.
type Tracking struct {
	Results interface {
		Get(ctx context.Context, org, key string) (*results.Result, error)
		Put(ctx context.Context, org string, r results.Result) error
	}
	Usage *Usage
}

func (t *Tracking) Get(ctx context.Context, org, key string) (*results.Result, error) {
	r, err := t.Results.Get(ctx, org, key)
	if r != nil && err == nil {
		t.Usage.Touch(org, key)
	}
	return r, err
}

func (t *Tracking) Put(ctx context.Context, org string, r results.Result) error {
	err := t.Results.Put(ctx, org, r)
	if err == nil {
		t.Usage.Touch(org, r.Key)
	}
	return err
}
