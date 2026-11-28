package build

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/benjaminwood/bree-builder/internal/registryauth"
	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/step"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Assembler pushes images made of layers already in the registry.
type Assembler struct {
	Steps *results.Store
	// Push and Pull prefix repositories, as the builder and as workers name them.
	Push, Pull string
	Insecure   bool
}

// Assembled is an environment's image and its image services' images.
type Assembled struct {
	Image    string
	Digest   string
	Services map[string]string
}

// Environment pushes the image a workspace starts from: the base, the layers
// of the steps it needs, and extra layers (the agent's) last, with config. An
// image service that keeps data gets an image of its own with its data on top.
func (a *Assembler) Environment(ctx context.Context, org, env, tag string, out *Outcome, needs []string, extra []step.Layer, config []byte, services map[string]Image, dataPaths map[string]string) (*Assembled, error) {
	closure := map[string]bool{}
	for _, n := range needs {
		closure[n] = true
		for _, a := range out.Steps[n].Ancestors {
			closure[a] = true
		}
	}
	var stack []string
	for _, n := range out.Order {
		if closure[n] {
			stack = append(stack, n)
		}
	}
	layers := append([]step.Layer{}, out.Base.Layers...)
	for _, n := range stack {
		layers = append(layers, out.Steps[n].Output()...)
	}
	layers = append(layers, extra...)

	repo := fmt.Sprintf("orgs/%s/environments/%s", org, env)
	digest, err := a.push(ctx, org, repo, tag, layers, config)
	if err != nil {
		return nil, err
	}
	res := &Assembled{Image: a.Pull + "/" + repo + "@" + digest, Digest: digest, Services: map[string]string{}}

	for svc, img := range services {
		if dataPaths[svc] == "" {
			res.Services[svc] = img.Ref
			continue
		}
		parents := map[string]*Done{}
		for _, n := range stack {
			parents[n] = out.Steps[n]
		}
		data, err := dataStack(svc, stack, parents)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			res.Services[svc] = img.Ref
			continue
		}
		cfg, err := a.rawConfig(ctx, img.Ref)
		if err != nil {
			return nil, err
		}
		svcRepo := repo + "/services/" + svc
		d, err := a.push(ctx, org, svcRepo, tag, append(append([]step.Layer{}, img.Layers...), data...), cfg)
		if err != nil {
			return nil, fmt.Errorf("service %s's image: %w", svc, err)
		}
		res.Services[svc] = a.Pull + "/" + svcRepo + "@" + d
	}
	return res, nil
}

// rawConfig reads an image's config from the registry, by its pull reference.
func (a *Assembler) rawConfig(ctx context.Context, pull string) ([]byte, error) {
	ref, err := a.pushRef(pull)
	if err != nil {
		return nil, err
	}
	img, err := remote.Image(ref, registryauth.Options(ctx)...)
	if err != nil {
		return nil, err
	}
	return img.RawConfigFile()
}

// BaseConfig is the base image's raw config.
func (a *Assembler) BaseConfig(ctx context.Context, base Image) ([]byte, error) {
	return a.rawConfig(ctx, base.Ref)
}

func (a *Assembler) pushRef(pull string) (name.Reference, error) {
	var opts []name.Option
	if a.Insecure {
		opts = append(opts, name.Insecure)
	}
	if len(pull) > len(a.Pull) && pull[:len(a.Pull)] == a.Pull {
		pull = a.Push + pull[len(a.Pull):]
	}
	return name.ParseReference(pull, opts...)
}

// push writes an image of layers, all in the organization's steps
// repository, with config, to repo:tag, and returns its digest.
func (a *Assembler) push(ctx context.Context, org, repo, tag string, layers []step.Layer, config []byte) (string, error) {
	var cfg v1.ConfigFile
	if err := json.Unmarshal(config, &cfg); err != nil {
		return "", err
	}
	cfg.RootFS = v1.RootFS{Type: "layers"}
	cfg.History = nil
	cfg.Created = v1.Time{Time: time.Unix(0, 0).UTC()}
	img, err := mutate.ConfigFile(empty.Image, &cfg)
	if err != nil {
		return "", err
	}
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.OCIConfigJSON)
	stepsRepo, err := a.Steps.Repo(org)
	if err != nil {
		return "", err
	}
	var adds []mutate.Addendum
	for _, l := range layers {
		ref := stepsRepo.Digest(l.Digest)
		adds = append(adds, mutate.Addendum{
			Layer:     &remote.MountableLayer{Layer: &registryLayer{l: l, ref: ref}, Reference: ref},
			MediaType: types.OCILayer,
			History:   v1.History{Created: v1.Time{Time: time.Unix(0, 0).UTC()}},
		})
	}
	img, err = mutate.Append(img, adds...)
	if err != nil {
		return "", err
	}
	var opts []name.Option
	if a.Insecure {
		opts = append(opts, name.Insecure)
	}
	t, err := name.NewTag(a.Push+"/"+repo+":"+tag, opts...)
	if err != nil {
		return "", err
	}
	if err := remote.Write(t, img, registryauth.Options(ctx)...); err != nil {
		return "", fmt.Errorf("pushing %s: %w", repo, err)
	}
	d, err := img.Digest()
	if err != nil {
		return "", err
	}
	return d.String(), nil
}

// registryLayer is a layer in the registry whose digests are known, so
// nothing is downloaded to describe it.
type registryLayer struct {
	l   step.Layer
	ref name.Digest
}

func (r *registryLayer) Digest() (v1.Hash, error)            { return v1.NewHash(r.l.Digest) }
func (r *registryLayer) DiffID() (v1.Hash, error)            { return v1.NewHash(r.l.DiffID) }
func (r *registryLayer) Size() (int64, error)                { return r.l.Size, nil }
func (r *registryLayer) MediaType() (types.MediaType, error) { return types.OCILayer, nil }
func (r *registryLayer) Compressed() (io.ReadCloser, error) {
	l, err := remote.Layer(r.ref, registryauth.Options(context.Background())...)
	if err != nil {
		return nil, err
	}
	return l.Compressed()
}
func (r *registryLayer) Uncompressed() (io.ReadCloser, error) {
	return nil, fmt.Errorf("layer %s isn't read uncompressed here", r.l.Digest)
}
