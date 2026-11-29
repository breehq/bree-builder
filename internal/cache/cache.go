// Package cache keeps extracted layers on an executor's local disk (ADR
// 0023), per organization and by diff ID, ready to be an overlay's lower
// layers. Entries are installed atomically, leased while mounted, and evicted
// least recently used once the cache is over its budget.
package cache

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/benjaminwood/bree-builder/internal/layer"
	"golang.org/x/sys/unix"
)

var (
	orgName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	diffID  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// Opener returns a layer's gzipped blob.
type Opener func(ctx context.Context) (io.ReadCloser, error)

// Cache is one executor's layer cache.
type Cache struct {
	Root      string
	Whiteouts layer.Whiteouts
	// Budget is the bytes of extracted layers to keep; 0 keeps everything.
	Budget int64
	// MaxAge evicts unleased layers unused for longer; 0 keeps them.
	MaxAge time.Duration

	mu      sync.Mutex
	entries map[string]*entry
	pending map[string]*fetch
}

type entry struct {
	org, diffID string
	dir         string
	size        int64
	leases      int
	used        time.Time
}

type fetch struct {
	done chan struct{}
	err  error
}

// Open returns the cache at root, indexing what it already holds.
func Open(root string, whiteouts layer.Whiteouts, budget int64) (*Cache, error) {
	c := &Cache{Root: root, Whiteouts: whiteouts, Budget: budget, entries: map[string]*entry{}, pending: map[string]*fetch{}}
	orgs, err := os.ReadDir(filepath.Join(root, "orgs"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, o := range orgs {
		_ = os.RemoveAll(filepath.Join(root, "orgs", o.Name(), "tmp"))
		layers, _ := os.ReadDir(filepath.Join(root, "orgs", o.Name(), "layers"))
		for _, l := range layers {
			dir := filepath.Join(root, "orgs", o.Name(), "layers", l.Name())
			if !diffID.MatchString("sha256:" + l.Name()) {
				_ = os.RemoveAll(dir)
				continue
			}
			size, err := readSize(dir)
			if err != nil {
				_ = os.RemoveAll(dir)
				continue
			}
			info, _ := os.Stat(dir)
			c.entries[o.Name()+"/sha256:"+l.Name()] = &entry{org: o.Name(), diffID: "sha256:" + l.Name(), dir: dir, size: size, used: info.ModTime()}
		}
	}
	return c, nil
}

func (c *Cache) layerDir(org, id string) string {
	return filepath.Join(c.Root, "orgs", org, "layers", id[len("sha256:"):])
}

// Get returns the extracted layer's directory, fetching and extracting it
// with open if the cache lacks it, and a release for the lease it holds.
func (c *Cache) Get(ctx context.Context, org, id string, open Opener) (string, func(), error) {
	if !orgName.MatchString(org) || !diffID.MatchString(id) {
		return "", nil, fmt.Errorf("bad layer %s/%s", org, id)
	}
	key := org + "/" + id
	for {
		c.mu.Lock()
		if e, ok := c.entries[key]; ok {
			e.leases++
			e.used = time.Now()
			c.mu.Unlock()
			now := time.Now()
			_ = os.Chtimes(e.dir, now, now)
			return filepath.Join(e.dir, "fs"), c.release(e), nil
		}
		if f, ok := c.pending[key]; ok {
			c.mu.Unlock()
			select {
			case <-f.done:
			case <-ctx.Done():
				return "", nil, ctx.Err()
			}
			if f.err != nil {
				return "", nil, f.err
			}
			continue
		}
		f := &fetch{done: make(chan struct{})}
		c.pending[key] = f
		c.mu.Unlock()

		f.err = c.install(ctx, org, id, open)
		c.mu.Lock()
		delete(c.pending, key)
		c.mu.Unlock()
		close(f.done)
		if f.err != nil {
			return "", nil, f.err
		}
	}
}

func (c *Cache) release(e *entry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			e.leases--
			c.mu.Unlock()
		})
	}
}

// install fetches, verifies and extracts a layer, then moves it into place.
func (c *Cache) install(ctx context.Context, org, id string, open Opener) error {
	tmp, err := c.tmpDir(org)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	fsDir := filepath.Join(tmp, "fs")
	if err := os.Mkdir(fsDir, 0o755); err != nil {
		return err
	}
	blob, err := open(ctx)
	if err != nil {
		return fmt.Errorf("fetching layer %s: %w", id, err)
	}
	defer blob.Close()
	gz, err := gzip.NewReader(blob)
	if err != nil {
		return fmt.Errorf("layer %s: %w", id, err)
	}
	h := sha256.New()
	tee := io.TeeReader(gz, h)
	x, err := layer.Extract(tee, fsDir, layer.ExtractOptions{Whiteouts: c.Whiteouts})
	if err != nil {
		return fmt.Errorf("extracting layer %s: %w", id, err)
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return fmt.Errorf("layer %s: %w", id, err)
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != id {
		return fmt.Errorf("layer %s: content hashes to %s", id, got)
	}
	return c.place(org, id, tmp, x.Bytes)
}

// Adopt moves dir, a captured step's writable layer whose layer has diff ID
// id, into the cache, so the step's children don't extract it again.
func (c *Cache) Adopt(org, id, dir string, size int64) error {
	if !orgName.MatchString(org) || !diffID.MatchString(id) {
		return fmt.Errorf("bad layer %s/%s", org, id)
	}
	tmp, err := c.tmpDir(org)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Rename(dir, filepath.Join(tmp, "fs")); err != nil {
		return err
	}
	return c.place(org, id, tmp, size)
}

func (c *Cache) tmpDir(org string) (string, error) {
	base := filepath.Join(c.Root, "orgs", org, "tmp")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(c.Root, "orgs", org, "layers"), 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, "layer-")
}

// place renames a staged entry into the cache and indexes it.
func (c *Cache) place(org, id, staged string, size int64) error {
	if err := os.WriteFile(filepath.Join(staged, "size"), []byte(fmt.Sprint(size)), 0o600); err != nil {
		return err
	}
	dest := c.layerDir(org, id)
	if err := os.Rename(staged, dest); err != nil && !errors.Is(err, unix.EEXIST) && !errors.Is(err, unix.ENOTEMPTY) {
		return err
	}
	c.mu.Lock()
	if _, ok := c.entries[org+"/"+id]; !ok {
		c.entries[org+"/"+id] = &entry{org: org, diffID: id, dir: dest, size: size, used: time.Now()}
	}
	c.mu.Unlock()
	c.Collect()
	return nil
}

// Stats is what the cache holds after a collection, and what it evicted.
type Stats struct {
	Layers, Evicted int
	Bytes, Freed    int64
}

// Collect evicts unleased entries, least recently used first, until the
// cache is within its budget.
func (c *Cache) Collect() Stats {
	c.mu.Lock()
	var total int64
	var idle []*entry
	for _, e := range c.entries {
		total += e.size
		if e.leases == 0 {
			idle = append(idle, e)
		}
	}
	sort.Slice(idle, func(i, j int) bool { return idle[i].used.Before(idle[j].used) })
	var evict []*entry
	for _, e := range idle {
		old := c.MaxAge > 0 && time.Since(e.used) > c.MaxAge
		over := c.Budget > 0 && total > c.Budget
		if !old && !over {
			continue
		}
		total -= e.size
		delete(c.entries, e.org+"/"+e.diffID)
		evict = append(evict, e)
	}
	st := Stats{Layers: len(c.entries), Bytes: total, Evicted: len(evict)}
	for _, e := range evict {
		st.Freed += e.size
	}
	c.mu.Unlock()
	for _, e := range evict {
		// Renamed first so a crash never leaves a half-deleted entry indexed.
		trash := e.dir + ".evicted"
		if os.Rename(e.dir, trash) == nil {
			_ = os.RemoveAll(trash)
		}
	}
	return st
}

// Has reports whether the cache holds a layer.
func (c *Cache) Has(org, id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.entries[org+"/"+id]
	return ok
}

func readSize(dir string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "size"))
	if err != nil {
		return 0, err
	}
	var n int64
	_, err = fmt.Sscan(string(b), &n)
	return n, err
}
