package executors

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/breehq/bree-builder/internal/build"
	"github.com/breehq/bree-builder/internal/registryauth"
)

type fakeIssuer struct {
	mu     sync.Mutex
	issued int
	life   time.Duration
	err    error
}

func (f *fakeIssuer) Issue(_ context.Context, org string) (registryauth.Credential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return registryauth.Credential{}, f.err
	}
	f.issued++
	c := registryauth.Credential{Registry: "registry.example", Username: org, Password: "p"}
	if f.life > 0 {
		c.Expires = time.Now().Add(f.life)
	}
	return c, nil
}

type deliveries struct {
	mu  sync.Mutex
	got map[string][]registryauth.Credential
	err error
}

func (d *deliveries) send(_ context.Context, e *pod, c registryauth.Credential) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return d.err
	}
	if d.got == nil {
		d.got = map[string][]registryauth.Credential{}
	}
	d.got[e.name] = append(d.got[e.name], c)
	return nil
}

func TestExecutorsGetTheirOrganizationsCredentialBeforeWork(t *testing.T) {
	f := newFakeAPI()
	p := testPool(t, f, 1)
	var d deliveries
	p.send = d.send
	_, rel, err := p.Acquire(context.Background(), org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	defer rel(nil)
	if len(d.got) != 1 {
		t.Fatalf("deliveries: %v", d.got)
	}
	for _, cs := range d.got {
		if len(cs) != 1 || cs[0].Username != org {
			t.Fatalf("delivered %+v", cs)
		}
	}
	for k, o := range f.objects {
		if !strings.HasPrefix(k, "pods/") {
			continue
		}
		c := o["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
		if c["env"] != nil {
			t.Fatalf("executor env: %v", c["env"])
		}
		for _, v := range o["spec"].(map[string]any)["volumes"].([]any) {
			if _, ok := v.(map[string]any)["secret"]; ok && v.(map[string]any)["name"] != "token" {
				t.Fatalf("executor mounts a secret: %v", v)
			}
		}
	}
}

func TestAnExecutorWithoutItsCredentialIsntUsed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issuer *fakeIssuer
		send   error
	}{
		{"issuer fails", &fakeIssuer{err: errors.New("no identity")}, nil},
		{"delivery fails", &fakeIssuer{}, errors.New("refused")},
		{"expires too soon", &fakeIssuer{life: time.Minute}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI()
			p := testPool(t, f, 1)
			p.Cfg.Registry = tc.issuer
			d := &deliveries{err: tc.send}
			p.send = d.send
			if _, _, err := p.Acquire(context.Background(), org, build.Size{}); err == nil {
				t.Fatal("acquired an executor without a credential")
			}
			if n := len(p.pods); n != 0 {
				t.Fatalf("%d executors kept", n)
			}
		})
	}
}

func TestCredentialsAreRenewedBeforeTheyExpire(t *testing.T) {
	f := newFakeAPI()
	p := testPool(t, f, 1)
	issuer := &fakeIssuer{life: time.Hour}
	p.Cfg.Registry = issuer
	var d deliveries
	p.send = d.send
	ctx := context.Background()
	_, rel, err := p.Acquire(ctx, org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	rel(nil)
	_, rel, err = p.Acquire(ctx, org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	rel(nil)
	if issuer.issued != 1 {
		t.Fatalf("issued %d, want one reused", issuer.issued)
	}

	p.mu.Lock()
	for _, e := range p.pods {
		e.credExpires = time.Now().Add(5 * time.Minute)
	}
	c := p.creds[org]
	c.Expires = time.Now().Add(5 * time.Minute)
	p.creds[org] = c
	p.mu.Unlock()
	_, rel, err = p.Acquire(ctx, org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	rel(nil)
	if issuer.issued != 2 {
		t.Fatalf("issued %d, want a renewal", issuer.issued)
	}
	for _, cs := range d.got {
		if len(cs) != 2 {
			t.Fatalf("deliveries: %v", cs)
		}
	}
}

func TestExecutorsRunWherePlaced(t *testing.T) {
	f := newFakeAPI()
	p := testPool(t, f, 1)
	p.Cfg.Placement = Placement{
		NodeSelector: map[string]string{"bree.dev/pool": "sandbox"},
		Tolerations:  []map[string]any{{"key": "ate.dev/sandboxClass", "operator": "Exists", "effect": "NoSchedule"}},
	}
	_, rel, err := p.Acquire(context.Background(), org, build.Size{})
	if err != nil {
		t.Fatal(err)
	}
	defer rel(nil)
	for k, o := range f.objects {
		if !strings.HasPrefix(k, "pods/") {
			continue
		}
		spec := o["spec"].(map[string]any)
		if spec["nodeSelector"].(map[string]any)["bree.dev/pool"] != "sandbox" || len(spec["tolerations"].([]any)) != 1 {
			t.Fatalf("placement: %v %v", spec["nodeSelector"], spec["tolerations"])
		}
	}
}
