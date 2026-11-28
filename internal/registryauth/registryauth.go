// Package registryauth authenticates the builder's and executors' registry
// calls with the Docker config the pod mounts (DOCKER_CONFIG), anonymously
// when there's none.
package registryauth

import (
	"context"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Options are a registry call's context and credentials.
func Options(ctx context.Context) []remote.Option {
	return []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain)}
}
