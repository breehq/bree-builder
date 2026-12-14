package registryauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

const (
	garRegistry = "us-central1-docker.pkg.dev"
	garPusher   = "bree-executors@example-project.iam.gserviceaccount.com"
)

type fakeGoogle struct {
	expires  string
	status   int
	minted   int
	lifetime string
	scope    []string
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case "GET /computeMetadata/v1/instance/service-accounts/default/token":
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing Metadata-Flavor", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"access_token":"builder","expires_in":300,"token_type":"Bearer"}`)
	case "POST /v1/projects/-/serviceAccounts/" + garPusher + ":generateAccessToken":
		if r.Header.Get("Authorization") != "Bearer builder" {
			http.Error(w, "not the builder", http.StatusUnauthorized)
			return
		}
		if f.status != 0 {
			http.Error(w, "permission denied", f.status)
			return
		}
		var in struct {
			Scope    []string `json:"scope"`
			Lifetime string   `json:"lifetime"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.scope, f.lifetime = in.Scope, in.Lifetime
		f.minted++
		fmt.Fprintf(w, `{"accessToken":"executor-%d","expireTime":%q}`, f.minted, f.expires)
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
	}
}

func testGAR(t *testing.T, f *fakeGoogle) *GAR {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	g, err := NewGAR(garRegistry+"/example-project/bree-environments/orgs", garPusher)
	if err != nil {
		t.Fatal(err)
	}
	g.metadata, g.iam = srv.URL, srv.URL
	return g
}

func TestGARIssuesATokenWithItsExpiry(t *testing.T) {
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	f := &fakeGoogle{expires: expires.Format(time.RFC3339)}
	c, err := testGAR(t, f).Issue(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	if c.Registry != garRegistry || c.Username != "oauth2accesstoken" || c.Password != "executor-1" {
		t.Fatalf("credential: %+v", c)
	}
	if !c.Expires.Equal(expires) {
		t.Fatalf("expires %s, want %s", c.Expires, expires)
	}
	if f.lifetime != "3600s" || len(f.scope) != 1 || f.scope[0] != garScope {
		t.Fatalf("asked for %s %v", f.lifetime, f.scope)
	}
}

func TestGARRefusesATokenItCantRenew(t *testing.T) {
	g := testGAR(t, &fakeGoogle{expires: "0001-01-01T00:00:00Z"})
	if c, err := g.Issue(context.Background(), org); err == nil {
		t.Fatalf("issued %+v without an expiry", c)
	}
}

func TestGARReportsARefusal(t *testing.T) {
	g := testGAR(t, &fakeGoogle{status: http.StatusForbidden})
	_, err := g.Issue(context.Background(), org)
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), garPusher) {
		t.Fatalf("error: %v", err)
	}
}

func TestGARRefusesWhatIsntAnOrganization(t *testing.T) {
	f := &fakeGoogle{}
	g := testGAR(t, f)
	for _, bad := range []string{"", "*", org + "/../other", strings.ToUpper(org)} {
		if _, err := g.Issue(context.Background(), bad); err == nil {
			t.Fatalf("issued for %q", bad)
		}
	}
	if f.minted != 0 {
		t.Fatal("issued a token for a refused organization")
	}
}

func TestGARKeychainIsTheBuildersIdentity(t *testing.T) {
	g := testGAR(t, &fakeGoogle{})
	reg, _ := name.NewRegistry(garRegistry)
	a, err := g.Resolve(reg)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := a.Authorization(); cfg.Username != "oauth2accesstoken" || cfg.Password != "builder" {
		t.Fatalf("authorization: %+v", cfg)
	}
	other, _ := name.NewRegistry("ghcr.io")
	if a, _ := g.Resolve(other); a != authn.Anonymous {
		t.Fatal("another registry got the builder's token")
	}
}

func TestNewGARNeedsItsParts(t *testing.T) {
	for _, tc := range []struct{ prefix, account string }{
		{"ghcr.io/bree/orgs", garPusher},
		{"us-central1-docker.pkg.dev.example.com/p/r/orgs", garPusher},
		{garRegistry + "/p/r/orgs", ""},
		{garRegistry + "/p/r/orgs", "someone@example.com"},
	} {
		if _, err := NewGAR(tc.prefix, tc.account); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
	}
}
