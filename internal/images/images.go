// Package images copies the images of an environment's image services into
// the organization's registry (ADR 0021), so workers pull every image from
// Bree's registry, by digest, whatever registry it came from.
package images

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"github.com/benjaminwood/bree-builder/internal/registryauth"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Copier copies images from their registries into Push, which workers reach as Pull.
type Copier struct {
	Push, Pull string
	// Insecure pushes to Push over plain HTTP (dev only).
	Insecure bool
	// Platform is the workers' platform; default linux and this process's architecture.
	Platform *v1.Platform
}

// Copy copies src, pinned by digest, for the workers' platform into the
// organization's repository for it, and returns the reference workers pull.
// It reports whether the image was there already.
func (c *Copier) Copy(ctx context.Context, org, src string) (pull string, cached bool, err error) {
	var srcOpts []name.Option
	if c.Insecure && strings.HasPrefix(src, c.Push+"/") {
		srcOpts = append(srcOpts, name.Insecure)
	}
	ref, err := name.NewDigest(src, srcOpts...)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", src, err)
	}
	platform := c.Platform
	if platform == nil {
		platform = &v1.Platform{OS: "linux", Architecture: runtime.GOARCH}
	}
	pullOpts, _ := registryauth.PullOptions(ctx, ref)
	img, err := remote.Image(ref, append(pullOpts, remote.WithPlatform(*platform))...)
	if err != nil {
		return "", false, fmt.Errorf("pulling %s: %w", src, err)
	}
	digest, err := img.Digest()
	if err != nil {
		return "", false, err
	}

	// A registry's port can't appear in a repository path.
	source := strings.ReplaceAll(ref.Context().RegistryStr(), ":", "-") + "/" + ref.Context().RepositoryStr()
	repo := "orgs/" + org + "/images/" + source
	var opts []name.Option
	if c.Insecure {
		opts = append(opts, name.Insecure)
	}
	dst, err := name.NewDigest(c.Push+"/"+repo+"@"+digest.String(), opts...)
	if err != nil {
		return "", false, err
	}
	pull = c.Pull + "/" + repo + "@" + digest.String()
	if _, err := remote.Head(dst, registryauth.Options(ctx)...); err == nil {
		return pull, true, nil
	}
	tag, err := name.NewTag(c.Push+"/"+repo+":"+strings.Replace(digest.String(), ":", "-", 1), opts...)
	if err != nil {
		return "", false, err
	}
	if err := remote.Write(tag, img, registryauth.Options(ctx)...); err != nil {
		return "", false, fmt.Errorf("copying %s into the registry: %w", src, err)
	}
	return pull, false, nil
}
