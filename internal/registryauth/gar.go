package registryauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
)

const (
	garMetadata = "http://metadata.google.internal"
	garIAM      = "https://iamcredentials.googleapis.com"
	garScope    = "https://www.googleapis.com/auth/cloud-platform"
	garUser     = "oauth2accesstoken"
)

var (
	garHost    = regexp.MustCompile(`^[a-z0-9-]+-docker\.pkg\.dev$`)
	garAccount = regexp.MustCompile(`^[a-z][a-z0-9-]+@[a-z0-9.-]+\.iam\.gserviceaccount\.com$`)
)

type GAR struct {
	Registry string
	Account  string

	metadata, iam string
	client        *http.Client
}

func NewGAR(prefix, account string) (*GAR, error) {
	host := Host(prefix)
	if !garHost.MatchString(host) {
		return nil, fmt.Errorf("%s isn't an Artifact Registry Docker host", host)
	}
	if !garAccount.MatchString(account) {
		return nil, errors.New("Artifact Registry needs the service account executors' credentials are issued for")
	}
	return &GAR{Registry: host, Account: account, metadata: garMetadata, iam: garIAM, client: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (g *GAR) Issue(ctx context.Context, org string) (Credential, error) {
	if !orgID.MatchString(org) {
		return Credential{}, fmt.Errorf("%q isn't an organization ID", org)
	}
	own, err := g.own(ctx)
	if err != nil {
		return Credential{}, err
	}
	body, err := json.Marshal(map[string]any{"scope": []string{garScope}, "lifetime": "3600s"})
	if err != nil {
		return Credential{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.iam+"/v1/projects/-/serviceAccounts/"+g.Account+":generateAccessToken", bytes.NewReader(body))
	if err != nil {
		return Credential{}, err
	}
	req.Header.Set("Authorization", "Bearer "+own)
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	if err := g.do(req, &out); err != nil {
		return Credential{}, fmt.Errorf("issuing a token of %s for %s: %w", g.Account, org, err)
	}
	if out.AccessToken == "" || out.ExpireTime.IsZero() {
		return Credential{}, fmt.Errorf("issuing a token of %s for %s returned no token or no expiry", g.Account, org)
	}
	return Credential{Registry: g.Registry, Username: garUser, Password: out.AccessToken, Expires: out.ExpireTime}, nil
}

func (g *GAR) Resolve(r authn.Resource) (authn.Authenticator, error) {
	if r.RegistryStr() != g.Registry {
		return authn.Anonymous, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	own, err := g.own(ctx)
	if err != nil {
		return nil, err
	}
	return authn.FromConfig(authn.AuthConfig{Username: garUser, Password: own}), nil
}

func (g *GAR) own(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.metadata+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := g.do(req, &out); err != nil {
		return "", fmt.Errorf("reading the builder's Google identity: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("the metadata server returned no token for the builder")
	}
	return out.AccessToken, nil
}

func (g *GAR) do(req *http.Request, out any) error {
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out); err != nil {
		return fmt.Errorf("the answer isn't the JSON expected: %w", err)
	}
	return nil
}
