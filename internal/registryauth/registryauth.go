// Package registryauth authenticates the builder's and executors' registry
// calls with the Docker config the pod mounts (DOCKER_CONFIG), anonymously
// when there's none. A build's own registry credentials (ADR 0025) ride in
// its context and are used only to pull from their registries.
package registryauth

import (
	"context"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Options are a registry call's context and credentials.
func Options(ctx context.Context) []remote.Option {
	return []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain)}
}

// Source is a credential for pulling from a registry.
type Source struct {
	Name     string `json:"name"`
	Registry string `json:"registry"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type sourcesKey struct{}

// WithSources carries a build's registry credentials.
func WithSources(ctx context.Context, sources []Source) context.Context {
	if len(sources) == 0 {
		return ctx
	}
	return context.WithValue(ctx, sourcesKey{}, sources)
}

// PullOptions are Options for pulling ref, with the build's credential for
// its registry when there's one. It names the secret used, if any.
func PullOptions(ctx context.Context, ref name.Reference) ([]remote.Option, string) {
	registry := ref.Context().RegistryStr()
	sources, _ := ctx.Value(sourcesKey{}).([]Source)
	for _, s := range sources {
		if s.Registry == registry || (s.Registry == "docker.io" && registry == name.DefaultRegistry) {
			auth := authn.FromConfig(authn.AuthConfig{Username: s.Username, Password: s.Password})
			return []remote.Option{remote.WithContext(ctx), remote.WithAuth(auth)}, s.Name
		}
	}
	return Options(ctx), ""
}
