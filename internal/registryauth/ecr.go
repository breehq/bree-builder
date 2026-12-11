package registryauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/google/go-containerregistry/pkg/authn"
)

type stsAPI interface {
	AssumeRole(context.Context, *sts.AssumeRoleInput, ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

type ecrAPI interface {
	GetAuthorizationToken(context.Context, *ecr.GetAuthorizationTokenInput, ...func(*ecr.Options)) (*ecr.GetAuthorizationTokenOutput, error)
}

// ECR issues logins to Amazon ECR. The builder's own come from its AWS
// identity. An organization's come from a session of ScopedRole whose policy
// allows only the repositories under Path/<org>/, so an executor can't reach
// another organization's.
type ECR struct {
	Registry   string
	Path       string
	ScopedRole string

	account, region, partition string

	sts    stsAPI
	own    ecrAPI
	scoped func(aws.CredentialsProvider) ecrAPI

	mu      sync.Mutex
	ownAuth Credential
}

var ecrHost = regexp.MustCompile(`^(\d{12})\.dkr\.ecr(?:-fips)?\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$`)

// NewECR reads the AWS identity from the environment (EKS Pod Identity).
// prefix is where organizations' repositories live: <registry>/<path>.
func NewECR(ctx context.Context, prefix, scopedRole string) (*ECR, error) {
	e, err := newECR(prefix, scopedRole)
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(e.region))
	if err != nil {
		return nil, fmt.Errorf("loading the AWS identity: %w", err)
	}
	e.sts = sts.NewFromConfig(cfg)
	e.own = ecr.NewFromConfig(cfg)
	e.scoped = func(c aws.CredentialsProvider) ecrAPI {
		return ecr.NewFromConfig(cfg, func(o *ecr.Options) { o.Credentials = c })
	}
	return e, nil
}

func newECR(prefix, scopedRole string) (*ECR, error) {
	host, path, _ := strings.Cut(prefix, "/")
	m := ecrHost.FindStringSubmatch(host)
	if m == nil {
		return nil, fmt.Errorf("%s isn't an Amazon ECR registry", host)
	}
	if path == "" {
		return nil, errors.New("the ECR prefix needs a repository path for organizations' repositories")
	}
	if scopedRole == "" {
		return nil, errors.New("ECR needs the role executors' credentials are scoped from")
	}
	partition := "aws"
	switch {
	case strings.HasPrefix(m[2], "cn-"):
		partition = "aws-cn"
	case strings.HasPrefix(m[2], "us-gov-"):
		partition = "aws-us-gov"
	}
	return &ECR{Registry: host, Path: strings.Trim(path, "/"), ScopedRole: scopedRole, account: m[1], region: m[2], partition: partition}, nil
}

var orgID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Issue returns a login good for org's repositories only.
func (e *ECR) Issue(ctx context.Context, org string) (Credential, error) {
	if !orgID.MatchString(org) {
		return Credential{}, fmt.Errorf("%q isn't an organization ID", org)
	}
	policy, err := e.sessionPolicy(org)
	if err != nil {
		return Credential{}, err
	}
	out, err := e.sts.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(e.ScopedRole),
		RoleSessionName: aws.String("executor-" + org),
		Policy:          aws.String(policy),
		DurationSeconds: aws.Int32(3600),
	})
	if err != nil {
		return Credential{}, fmt.Errorf("assuming %s for %s: %w", e.ScopedRole, org, err)
	}
	c := out.Credentials
	if c == nil || c.AccessKeyId == nil || c.SecretAccessKey == nil || c.SessionToken == nil {
		return Credential{}, fmt.Errorf("assuming %s for %s returned no credentials", e.ScopedRole, org)
	}
	provider := credentials.NewStaticCredentialsProvider(*c.AccessKeyId, *c.SecretAccessKey, *c.SessionToken)
	cred, err := e.token(ctx, e.scoped(provider))
	if err != nil {
		return Credential{}, fmt.Errorf("ECR login for %s: %w", org, err)
	}
	if c.Expiration != nil && c.Expiration.Before(cred.Expires) {
		cred.Expires = *c.Expiration
	}
	return cred, nil
}

func (e *ECR) sessionPolicy(org string) (string, error) {
	type statement struct {
		Effect   string `json:"Effect"`
		Action   any    `json:"Action"`
		Resource string `json:"Resource"`
	}
	doc := struct {
		Version   string      `json:"Version"`
		Statement []statement `json:"Statement"`
	}{"2012-10-17", []statement{
		{"Allow", "ecr:GetAuthorizationToken", "*"},
		{"Allow", []string{
			"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload",
			"ecr:CreateRepository", "ecr:GetDownloadUrlForLayer", "ecr:InitiateLayerUpload",
			"ecr:PutImage", "ecr:UploadLayerPart",
		}, fmt.Sprintf("arn:%s:ecr:%s:%s:repository/%s/%s/*", e.partition, e.region, e.account, e.Path, org)},
	}}
	b, err := json.Marshal(doc)
	return string(b), err
}

func (e *ECR) token(ctx context.Context, client ecrAPI) (Credential, error) {
	out, err := client.GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return Credential{}, err
	}
	if len(out.AuthorizationData) == 0 || out.AuthorizationData[0].AuthorizationToken == nil {
		return Credential{}, errors.New("no authorization token")
	}
	d := out.AuthorizationData[0]
	raw, err := base64.StdEncoding.DecodeString(*d.AuthorizationToken)
	if err != nil {
		return Credential{}, fmt.Errorf("decoding the authorization token: %w", err)
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return Credential{}, errors.New("the authorization token isn't user:password")
	}
	cred := Credential{Registry: e.Registry, Username: user, Password: pass}
	if d.ExpiresAt != nil {
		cred.Expires = *d.ExpiresAt
	}
	return cred, nil
}

// Resolve implements authn.Keychain for the builder's own calls.
func (e *ECR) Resolve(r authn.Resource) (authn.Authenticator, error) {
	if r.RegistryStr() != e.Registry {
		return authn.Anonymous, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ownAuth.Username == "" || time.Until(e.ownAuth.Expires) < 10*time.Minute {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := e.token(ctx, e.own)
		if err != nil {
			return nil, fmt.Errorf("ECR login: %w", err)
		}
		e.ownAuth = c
	}
	return authn.FromConfig(authn.AuthConfig{Username: e.ownAuth.Username, Password: e.ownAuth.Password}), nil
}
