package registryauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

const (
	org      = "01a21a2b-6651-7792-b1f7-22cc7a55d413"
	registry = "123456789012.dkr.ecr.us-west-2.amazonaws.com"
)

type fakeSTS struct {
	in      *sts.AssumeRoleInput
	expires time.Time
}

func (f *fakeSTS) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.in = in
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{
		AccessKeyId: aws.String("AK"), SecretAccessKey: aws.String("SK"), SessionToken: aws.String("ST"), Expiration: aws.Time(f.expires),
	}}, nil
}

type fakeECR struct {
	password string
	expires  time.Time
	calls    int
}

func (f *fakeECR) GetAuthorizationToken(context.Context, *ecr.GetAuthorizationTokenInput, ...func(*ecr.Options)) (*ecr.GetAuthorizationTokenOutput, error) {
	f.calls++
	tok := base64.StdEncoding.EncodeToString([]byte("AWS:" + f.password))
	return &ecr.GetAuthorizationTokenOutput{AuthorizationData: []ecrtypes.AuthorizationData{{
		AuthorizationToken: aws.String(tok), ExpiresAt: aws.Time(f.expires),
	}}}, nil
}

func testECR(t *testing.T, sessionEnds time.Time) (*ECR, *fakeSTS, *fakeECR, *fakeECR) {
	e, err := newECR(registry+"/bree/environments/orgs", "arn:aws:iam::123456789012:role/bree-executors")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSTS{expires: sessionEnds}
	own := &fakeECR{password: "builder", expires: time.Now().Add(12 * time.Hour)}
	scoped := &fakeECR{password: "executor", expires: time.Now().Add(12 * time.Hour)}
	e.sts, e.own = s, own
	e.scoped = func(aws.CredentialsProvider) ecrAPI { return scoped }
	return e, s, own, scoped
}

func TestECRScopesAnOrganizationsLogin(t *testing.T) {
	sessionEnds := time.Now().Add(time.Hour)
	e, s, _, _ := testECR(t, sessionEnds)
	c, err := e.Issue(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	if c.Registry != registry || c.Username != "AWS" || c.Password != "executor" {
		t.Fatalf("credential: %+v", c)
	}
	if !c.Expires.Equal(sessionEnds) {
		t.Fatalf("expires %s, want the session's end %s", c.Expires, sessionEnds)
	}
	var policy struct {
		Statement []struct {
			Action   any
			Resource string
		}
	}
	if err := json.Unmarshal([]byte(*s.in.Policy), &policy); err != nil {
		t.Fatal(err)
	}
	want := "arn:aws:ecr:us-west-2:123456789012:repository/bree/environments/orgs/" + org + "/*"
	var scoped bool
	for _, st := range policy.Statement {
		if st.Resource != "*" && st.Resource != want {
			t.Fatalf("policy reaches %s", st.Resource)
		}
		scoped = scoped || st.Resource == want
	}
	if !scoped {
		t.Fatalf("no statement scoped to %s: %s", want, *s.in.Policy)
	}
}

func TestECRRefusesWhatIsntAnOrganization(t *testing.T) {
	e, s, _, _ := testECR(t, time.Now().Add(time.Hour))
	for _, bad := range []string{"", "*", org + "/../other", strings.ToUpper(org)} {
		if _, err := e.Issue(context.Background(), bad); err == nil {
			t.Fatalf("issued for %q", bad)
		}
	}
	if s.in != nil {
		t.Fatal("assumed a role for a refused organization")
	}
}

func TestECRKeychainCachesTheBuildersLogin(t *testing.T) {
	e, _, own, _ := testECR(t, time.Now().Add(time.Hour))
	reg, _ := name.NewRegistry(registry)
	for range 3 {
		a, err := e.Resolve(reg)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ := a.Authorization()
		if cfg.Password != "builder" {
			t.Fatalf("authorization: %+v", cfg)
		}
	}
	if own.calls != 1 {
		t.Fatalf("%d logins, want 1", own.calls)
	}
	other, _ := name.NewRegistry("ghcr.io")
	if a, _ := e.Resolve(other); a != authn.Anonymous {
		t.Fatal("another registry got the ECR login")
	}
}

func TestNewECRNeedsItsParts(t *testing.T) {
	for _, tc := range []struct{ prefix, role string }{
		{"ghcr.io/bree/orgs", "arn:role"},
		{registry, "arn:role"},
		{registry + "/bree/orgs", ""},
	} {
		if _, err := newECR(tc.prefix, tc.role); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
	}
	e, err := newECR("123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn/bree", "arn:role")
	if err != nil || e.partition != "aws-cn" {
		t.Fatalf("China: %+v %v", e, err)
	}
}

func TestHolder(t *testing.T) {
	var h Holder
	reg, _ := name.NewRegistry("registry.example:5000")
	if _, err := h.Resolve(reg); err == nil {
		t.Fatal("resolved before the builder gave a credential")
	}
	h.Set(Credential{Registry: "registry.example:5000", Username: "u", Password: "p", Expires: time.Now().Add(time.Hour)})
	a, err := h.Resolve(reg)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, _ := a.Authorization(); cfg.Username != "u" || cfg.Password != "p" {
		t.Fatalf("authorization: %+v", cfg)
	}
	other, _ := name.NewRegistry("ghcr.io")
	if a, _ := h.Resolve(other); a != authn.Anonymous {
		t.Fatal("another registry got the credential")
	}
	h.Set(Credential{Registry: "registry.example:5000", Username: "u", Password: "p", Expires: time.Now().Add(-time.Minute)})
	if _, err := h.Resolve(reg); err == nil {
		t.Fatal("an expired credential was used")
	}
	h.Set(Credential{Registry: "registry.example:5000"})
	if a, _ := h.Resolve(reg); a != authn.Anonymous {
		t.Fatal("an empty credential isn't anonymous")
	}
}

func TestDockerConfigIssuesTheBuildersLogin(t *testing.T) {
	dir := t.TempDir()
	auth := base64.StdEncoding.EncodeToString([]byte("user:secret"))
	cfg := `{"auths":{"registry.example:5000":{"auth":"` + auth + `"}}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
	c, err := DockerConfig{Registry: "registry.example:5000"}.Issue(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	if c.Username != "user" || c.Password != "secret" || !c.Expires.IsZero() {
		t.Fatalf("credential: %+v", c)
	}
	c, err = DockerConfig{Registry: "elsewhere.example"}.Issue(context.Background(), org)
	if err != nil || c.Username != "" || c.Password != "" {
		t.Fatalf("a registry without a login: %+v %v", c, err)
	}
}
