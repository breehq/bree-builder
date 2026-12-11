package registryauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

// Credential is a login to one registry, valid until Expires (zero: no expiry).
// Empty Username and Password mean the registry takes anonymous calls.
type Credential struct {
	Registry string    `json:"registry"`
	Username string    `json:"username"`
	Password string    `json:"password"`
	Expires  time.Time `json:"expires,omitzero"`
}

// Issuer gives an organization's executors their registry credential. The
// builder is the only holder of registry identity; executors get only this.
type Issuer interface {
	Issue(ctx context.Context, org string) (Credential, error)
}

// Host is the registry of an image or repository prefix.
func Host(prefix string) string {
	host, _, _ := strings.Cut(prefix, "/")
	return host
}

var (
	extraMu sync.RWMutex
	extra   authn.Keychain
)

// UseKeychain adds k before the Docker config for the builder's own calls.
func UseKeychain(k authn.Keychain) {
	extraMu.Lock()
	defer extraMu.Unlock()
	extra = k
}

func keychain() authn.Keychain {
	extraMu.RLock()
	defer extraMu.RUnlock()
	if extra == nil {
		return authn.DefaultKeychain
	}
	return authn.NewMultiKeychain(extra, authn.DefaultKeychain)
}

// DockerConfig issues the login the builder's Docker config holds for
// Registry, the same to every organization.
type DockerConfig struct {
	Registry string
	Insecure bool
}

func (d DockerConfig) Issue(_ context.Context, _ string) (Credential, error) {
	var opts []name.Option
	if d.Insecure {
		opts = append(opts, name.Insecure)
	}
	reg, err := name.NewRegistry(d.Registry, opts...)
	if err != nil {
		return Credential{}, err
	}
	auth, err := keychain().Resolve(reg)
	if err != nil {
		return Credential{}, fmt.Errorf("reading the login for %s: %w", d.Registry, err)
	}
	cfg, err := auth.Authorization()
	if err != nil {
		return Credential{}, fmt.Errorf("reading the login for %s: %w", d.Registry, err)
	}
	if cfg.IdentityToken != "" || cfg.RegistryToken != "" {
		return Credential{}, fmt.Errorf("the login for %s is a token; executors take a username and password", d.Registry)
	}
	return Credential{Registry: d.Registry, Username: cfg.Username, Password: cfg.Password}, nil
}

// Holder keeps the credential the builder last gave an executor, and
// authenticates the executor's registry calls with it.
type Holder struct {
	mu sync.RWMutex
	c  *Credential
}

// Set replaces the held credential.
func (h *Holder) Set(c Credential) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.c = &c
}

// Resolve implements authn.Keychain.
func (h *Holder) Resolve(r authn.Resource) (authn.Authenticator, error) {
	h.mu.RLock()
	c := h.c
	h.mu.RUnlock()
	if c == nil {
		return nil, errors.New("the builder hasn't given this executor a registry credential")
	}
	if r.RegistryStr() != c.Registry {
		return authn.Anonymous, nil
	}
	if !c.Expires.IsZero() && time.Now().After(c.Expires) {
		return nil, fmt.Errorf("the registry credential expired at %s", c.Expires.UTC().Format(time.RFC3339))
	}
	if c.Username == "" && c.Password == "" {
		return authn.Anonymous, nil
	}
	return authn.FromConfig(authn.AuthConfig{Username: c.Username, Password: c.Password}), nil
}
