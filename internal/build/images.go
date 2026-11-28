package build

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/benjaminwood/bree-builder/internal/images"
	"github.com/benjaminwood/bree-builder/internal/registryauth"
	"github.com/benjaminwood/bree-builder/internal/results"
	"github.com/benjaminwood/bree-builder/internal/step"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// RegistryImages copies images into the organization's registry, and mounts
// their layers into its steps repository, where executors read layers.
type RegistryImages struct {
	Copier *images.Copier
	Steps  *results.Store

	mu    sync.Mutex
	known map[string]Image
}

// Resolve brings ref, pinned by digest, into org's registry.
func (r *RegistryImages) Resolve(ctx context.Context, org, ref string) (Image, error) {
	r.mu.Lock()
	if img, ok := r.known[org+" "+ref]; ok {
		r.mu.Unlock()
		return img, nil
	}
	r.mu.Unlock()

	pull, _, err := r.Copier.Copy(ctx, org, ref)
	if err != nil {
		return Image{}, err
	}
	var opts []name.Option
	if r.Copier.Insecure {
		opts = append(opts, name.Insecure)
	}
	pushed, err := name.NewDigest(r.Copier.Push+strings.TrimPrefix(pull, r.Copier.Pull), opts...)
	if err != nil {
		return Image{}, err
	}
	img, err := remote.Image(pushed, registryauth.Options(ctx)...)
	if err != nil {
		return Image{}, fmt.Errorf("reading %s: %w", ref, err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return Image{}, err
	}
	layers, err := img.Layers()
	if err != nil {
		return Image{}, err
	}
	out := Image{Ref: pull, Env: cfg.Config.Env, Entrypoint: cfg.Config.Entrypoint, Cmd: cfg.Config.Cmd, WorkingDir: cfg.Config.WorkingDir, StopSignal: cfg.Config.StopSignal}
	if out.UID, out.GID, err = numericUser(cfg.Config.User); err != nil {
		return Image{}, fmt.Errorf("%s: %w", ref, err)
	}
	stepsRepo, err := r.Steps.Repo(org)
	if err != nil {
		return Image{}, err
	}
	for _, l := range layers {
		d, err := l.Digest()
		if err != nil {
			return Image{}, err
		}
		diff, err := l.DiffID()
		if err != nil {
			return Image{}, err
		}
		size, err := l.Size()
		if err != nil {
			return Image{}, err
		}
		// Within one registry this mounts the blob instead of copying it.
		if err := remote.WriteLayer(stepsRepo, l, registryauth.Options(ctx)...); err != nil {
			return Image{}, fmt.Errorf("mounting %s's layer %s: %w", ref, d, err)
		}
		out.Layers = append(out.Layers, step.Layer{DiffID: diff.String(), Digest: d.String(), Size: size})
	}
	r.mu.Lock()
	if r.known == nil {
		r.known = map[string]Image{}
	}
	r.known[org+" "+ref] = out
	r.mu.Unlock()
	return out, nil
}

// numericUser reads an image's USER, which must be numeric or root.
func numericUser(user string) (uint32, uint32, error) {
	if user == "" || user == "root" || user == "0" {
		return 0, 0, nil
	}
	u, g, hasGroup := strings.Cut(user, ":")
	uid, err := strconv.ParseUint(u, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("the image's user %q must be numeric (uid or uid:gid)", user)
	}
	gid := uid
	if hasGroup {
		if gid, err = strconv.ParseUint(g, 10, 32); err != nil {
			return 0, 0, fmt.Errorf("the image's user %q must be numeric (uid or uid:gid)", user)
		}
	}
	return uint32(uid), uint32(gid), nil
}
