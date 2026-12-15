// Package results keeps layers and step results in the organization's
// repository of Bree's registry (ADR 0023). A layer is a blob. A step result
// is an OCI manifest tagged by the step's key, listing its layers, with its
// outcome as the config. The registry is the cache index: looking a key up is
// one manifest request.
package results

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/breehq/bree-builder/internal/registryauth"
	"github.com/breehq/bree-builder/internal/step"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Media types of what Bree stores.
const (
	ResultConfigType = "application/vnd.bree.step.result.v1+json"
	LayerType        = types.OCILayer
	Repository       = "bree-steps"
	roleAnnotation   = "dev.bree.role"
)

var keyTag = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Store reaches the registry under Prefix, one repository per organization.
type Store struct {
	Prefix   string
	Insecure bool
	Options  []remote.Option
}

// Repo is the organization's steps repository, where layers live.
func (s *Store) Repo(org string) (name.Repository, error) { return s.repo(org) }

func (s *Store) repo(org string) (name.Repository, error) {
	var opts []name.Option
	if s.Insecure {
		opts = append(opts, name.Insecure)
	}
	return name.NewRepository(s.Prefix+"/"+org+"/"+Repository, opts...)
}

func (s *Store) opts(ctx context.Context) []remote.Option {
	return append(registryauth.Options(ctx), s.Options...)
}

// Open returns a layer's gzipped blob.
func (s *Store) Open(ctx context.Context, org, digest string) (io.ReadCloser, error) {
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	l, err := remote.Layer(repo.Digest(digest), s.opts(ctx)...)
	if err != nil {
		return nil, err
	}
	return l.Compressed()
}

// Push uploads the gzipped layer at path, unless the registry has it.
func (s *Store) Push(ctx context.Context, org string, l step.Layer, path string) error {
	repo, err := s.repo(org)
	if err != nil {
		return err
	}
	return remote.WriteLayer(repo, &fileLayer{l: l, path: path}, s.opts(ctx)...)
}

// Result is a step's recorded outcome. Only successful steps are recorded.
type Result struct {
	Key string `json:"key"`
	// Base are the tool cache's layers the step ran on, below Layer.
	Base     []step.Layer           `json:"base,omitempty"`
	Layer    *step.Layer            `json:"layer,omitempty"`
	Data     map[string]*step.Layer `json:"data,omitempty"`
	Duration time.Duration          `json:"duration"`
	At       time.Time              `json:"at"`
}

// Put records r under its key.
func (s *Store) Put(ctx context.Context, org string, r Result) error {
	if !keyTag.MatchString(r.Key) {
		return fmt.Errorf("bad key %q", r.Key)
	}
	repo, err := s.repo(org)
	if err != nil {
		return err
	}
	config, err := json.Marshal(r)
	if err != nil {
		return err
	}
	cfg := &staticBlob{data: config, mediaType: ResultConfigType}
	if err := remote.WriteLayer(repo, cfg, s.opts(ctx)...); err != nil {
		return fmt.Errorf("writing result config: %w", err)
	}
	cfgDigest, _ := cfg.Digest()
	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		Config:        v1.Descriptor{MediaType: ResultConfigType, Size: int64(len(config)), Digest: cfgDigest},
	}
	add := func(l *step.Layer, role string) error {
		d, err := v1.NewHash(l.Digest)
		if err != nil {
			return err
		}
		m.Layers = append(m.Layers, v1.Descriptor{MediaType: LayerType, Size: l.Size, Digest: d, Annotations: map[string]string{roleAnnotation: role}})
		return nil
	}
	for i := range r.Base {
		if err := add(&r.Base[i], "base"); err != nil {
			return err
		}
	}
	if r.Layer != nil {
		if err := add(r.Layer, "rootfs"); err != nil {
			return err
		}
	}
	for svc, l := range r.Data {
		if l != nil {
			if err := add(l, "data:"+svc); err != nil {
				return err
			}
		}
	}
	if len(m.Layers) == 0 {
		// A manifest needs a layer; an empty step's result is its config alone.
		m.Layers = []v1.Descriptor{{MediaType: ResultConfigType, Size: int64(len(config)), Digest: cfgDigest, Annotations: map[string]string{roleAnnotation: "none"}}}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return remote.Put(repo.Tag(r.Key), &rawManifest{raw: raw, mediaType: types.OCIManifestSchema1}, s.opts(ctx)...)
}

// ToolCache is a tool cache's layers, bottom first: an initial layer and
// the increments on it.
type ToolCache struct {
	Name    string       `json:"name"`
	Layers  []step.Layer `json:"layers"`
	Created time.Time    `json:"created"`
	// Evicted marks a cache someone emptied: builds start it afresh.
	Evicted bool `json:"evicted,omitempty"`
}

// ToolCacheConfigType is a tool cache manifest's config.
const ToolCacheConfigType = "application/vnd.bree.tool-cache.v1+json"

var cacheName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// PutToolCache records a tool cache's layers.
func (s *Store) PutToolCache(ctx context.Context, org string, c ToolCache) error {
	if !cacheName.MatchString(c.Name) || (len(c.Layers) == 0 && !c.Evicted) {
		return fmt.Errorf("bad tool cache %q", c.Name)
	}
	repo, err := s.repo(org)
	if err != nil {
		return err
	}
	config, err := json.Marshal(c)
	if err != nil {
		return err
	}
	cfg := &staticBlob{data: config, mediaType: ToolCacheConfigType}
	if err := remote.WriteLayer(repo, cfg, s.opts(ctx)...); err != nil {
		return err
	}
	cfgDigest, _ := cfg.Digest()
	m := v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1,
		Config: v1.Descriptor{MediaType: ToolCacheConfigType, Size: int64(len(config)), Digest: cfgDigest}}
	for _, l := range c.Layers {
		d, err := v1.NewHash(l.Digest)
		if err != nil {
			return err
		}
		m.Layers = append(m.Layers, v1.Descriptor{MediaType: LayerType, Size: l.Size, Digest: d})
	}
	if len(m.Layers) == 0 {
		m.Layers = []v1.Descriptor{{MediaType: ToolCacheConfigType, Size: int64(len(config)), Digest: cfgDigest}}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return remote.Put(repo.Tag("tool-cache-"+c.Name), &rawManifest{raw: raw, mediaType: types.OCIManifestSchema1}, s.opts(ctx)...)
}

// GetToolCache returns a tool cache, or nil when there's none.
func (s *Store) GetToolCache(ctx context.Context, org, name string) (*ToolCache, error) {
	if !cacheName.MatchString(name) {
		return nil, fmt.Errorf("bad tool cache %q", name)
	}
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(repo.Tag("tool-cache-"+name), s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && (te.StatusCode == http.StatusNotFound || hasCode(te, transport.ManifestUnknownErrorCode, transport.NameUnknownErrorCode)) {
			return nil, nil
		}
		return nil, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return nil, err
	}
	if m.Config.MediaType != ToolCacheConfigType {
		return nil, fmt.Errorf("%s isn't a tool cache", name)
	}
	l, err := remote.Layer(repo.Digest(m.Config.Digest.String()), s.opts(ctx)...)
	if err != nil {
		return nil, err
	}
	rc, err := l.Compressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var c ToolCache
	if err := json.NewDecoder(io.LimitReader(rc, 1<<20)).Decode(&c); err != nil {
		return nil, err
	}
	if c.Evicted {
		return nil, nil
	}
	return &c, nil
}

// GetToolCacheRaw returns a tool cache's record, evicted or not.
func (s *Store) GetToolCacheRaw(ctx context.Context, org, name string) (*ToolCache, error) {
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(repo.Tag("tool-cache-"+name), s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && (te.StatusCode == http.StatusNotFound || hasCode(te, transport.ManifestUnknownErrorCode, transport.NameUnknownErrorCode)) {
			return nil, nil
		}
		return nil, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return nil, err
	}
	l, err := remote.Layer(repo.Digest(m.Config.Digest.String()), s.opts(ctx)...)
	if err != nil {
		return nil, err
	}
	rc, err := l.Compressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var c ToolCache
	return &c, json.NewDecoder(io.LimitReader(rc, 1<<20)).Decode(&c)
}

// EvictToolCache empties a tool cache: its tag points at a tombstone, so
// eviction needs no registry deletes.
func (s *Store) EvictToolCache(ctx context.Context, org, name string) error {
	return s.PutToolCache(ctx, org, ToolCache{Name: name, Created: time.Now().UTC(), Evicted: true})
}

// ToolCaches lists the organization's tool caches that hold layers.
func (s *Store) ToolCaches(ctx context.Context, org string) ([]ToolCache, error) {
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	tags, err := remote.List(repo, s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && (te.StatusCode == http.StatusNotFound || hasCode(te, transport.NameUnknownErrorCode)) {
			return []ToolCache{}, nil
		}
		return nil, err
	}
	out := []ToolCache{}
	for _, t := range tags {
		name, ok := strings.CutPrefix(t, "tool-cache-")
		if !ok {
			continue
		}
		c, err := s.GetToolCache(ctx, org, name)
		if err != nil {
			return nil, err
		}
		if c != nil {
			out = append(out, *c)
		}
	}
	return out, nil
}

// Get returns the result recorded under key, or nil when there's none.
func (s *Store) Get(ctx context.Context, org, key string) (*Result, error) {
	if !keyTag.MatchString(key) {
		return nil, fmt.Errorf("bad key %q", key)
	}
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(repo.Tag(key), s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && (te.StatusCode == http.StatusNotFound || hasCode(te, transport.ManifestUnknownErrorCode, transport.NameUnknownErrorCode)) {
			return nil, nil
		}
		return nil, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return nil, err
	}
	if m.Config.MediaType != ResultConfigType {
		return nil, fmt.Errorf("%s isn't a step result", key)
	}
	l, err := remote.Layer(repo.Digest(m.Config.Digest.String()), s.opts(ctx)...)
	if err != nil {
		return nil, err
	}
	rc, err := l.Compressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var r Result
	if err := json.NewDecoder(io.LimitReader(rc, 1<<20)).Decode(&r); err != nil {
		return nil, err
	}
	if r.Key != key {
		return nil, fmt.Errorf("result %s claims key %s", key, r.Key)
	}
	return &r, nil
}

func hasCode(te *transport.Error, codes ...transport.ErrorCode) bool {
	for _, e := range te.Errors {
		for _, c := range codes {
			if e.Code == c {
				return true
			}
		}
	}
	return false
}

// fileLayer is a gzipped layer on disk whose digests are already known.
type fileLayer struct {
	l    step.Layer
	path string
}

func (f *fileLayer) Digest() (v1.Hash, error)            { return v1.NewHash(f.l.Digest) }
func (f *fileLayer) DiffID() (v1.Hash, error)            { return v1.NewHash(f.l.DiffID) }
func (f *fileLayer) Size() (int64, error)                { return f.l.Size, nil }
func (f *fileLayer) MediaType() (types.MediaType, error) { return LayerType, nil }
func (f *fileLayer) Compressed() (io.ReadCloser, error)  { return os.Open(f.path) }
func (f *fileLayer) Uncompressed() (io.ReadCloser, error) {
	return nil, errors.New("uncompressed layers aren't read here")
}

// staticBlob is a small blob in memory.
type staticBlob struct {
	data      []byte
	mediaType types.MediaType
}

func (b *staticBlob) Digest() (v1.Hash, error) {
	h, _, err := v1.SHA256(bytes.NewReader(b.data))
	return h, err
}
func (b *staticBlob) DiffID() (v1.Hash, error)            { return b.Digest() }
func (b *staticBlob) Size() (int64, error)                { return int64(len(b.data)), nil }
func (b *staticBlob) MediaType() (types.MediaType, error) { return b.mediaType, nil }
func (b *staticBlob) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(b.data)), nil
}
func (b *staticBlob) Uncompressed() (io.ReadCloser, error) { return b.Compressed() }

type rawManifest struct {
	raw       []byte
	mediaType types.MediaType
}

func (m *rawManifest) RawManifest() ([]byte, error)        { return m.raw, nil }
func (m *rawManifest) MediaType() (types.MediaType, error) { return m.mediaType, nil }

// Blob is a blob a manifest references.
type Blob struct {
	Digest string
	Size   int64
}

// Blobs are the config and layers of the manifest a tag names.
func (s *Store) Blobs(ctx context.Context, org, tag string) ([]Blob, error) {
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(repo.Tag(tag), s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && te.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return nil, err
	}
	out := []Blob{{Digest: m.Config.Digest.String(), Size: m.Config.Size}}
	for _, l := range m.Layers {
		out = append(out, Blob{Digest: l.Digest.String(), Size: l.Size})
	}
	return out, nil
}

// Tags lists the tags of the organization's steps repository.
func (s *Store) Tags(ctx context.Context, org string) ([]string, error) {
	repo, err := s.repo(org)
	if err != nil {
		return nil, err
	}
	tags, err := remote.List(repo, s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && (te.StatusCode == http.StatusNotFound || hasCode(te, transport.NameUnknownErrorCode)) {
			return nil, nil
		}
		return nil, err
	}
	return tags, nil
}

// Delete removes the manifest a tag names, and every tag naming it. The
// registry reclaims blobs no manifest references by its own collection.
// Artifact Registry refuses to delete a manifest that still has a tag, so
// there Delete removes this tag, and the manifest once no other tag names it.
func (s *Store) Delete(ctx context.Context, org, tag string) error {
	repo, err := s.repo(org)
	if err != nil {
		return err
	}
	desc, err := remote.Head(repo.Tag(tag), s.opts(ctx)...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && te.StatusCode == http.StatusNotFound {
			return nil
		}
		return err
	}
	manifest := repo.Digest(desc.Digest.String())
	if err := remote.Delete(manifest, s.opts(ctx)...); !stillTagged(err) {
		return err
	}
	if err := remote.Delete(repo.Tag(tag), s.opts(ctx)...); err != nil {
		return err
	}
	if err := remote.Delete(manifest, s.opts(ctx)...); !stillTagged(err) {
		return err
	}
	return nil
}

func stillTagged(err error) bool {
	var te *transport.Error
	return errors.As(err, &te) && hasCode(te, "GOOGLE_MANIFEST_DANGLING_TAG")
}
