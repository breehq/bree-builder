package executors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/breehq/bree-builder/internal/registryauth"
)

// issue returns org's registry credential, reusing one that isn't near expiry.
func (p *Pool) issue(ctx context.Context, org string) (registryauth.Credential, error) {
	p.mu.Lock()
	c, ok := p.creds[org]
	p.mu.Unlock()
	if ok && (c.Expires.IsZero() || time.Until(c.Expires) > renewBefore) {
		return c, nil
	}
	if p.Cfg.Registry == nil {
		return registryauth.Credential{}, errors.New("no registry credential issuer is configured")
	}
	c, err := p.Cfg.Registry.Issue(ctx, org)
	if err != nil {
		return registryauth.Credential{}, fmt.Errorf("issuing the registry credential: %w", err)
	}
	if !c.Expires.IsZero() && time.Until(c.Expires) <= renewBefore {
		return registryauth.Credential{}, fmt.Errorf("the issued registry credential expires at %s, too soon to use", c.Expires.UTC().Format(time.RFC3339))
	}
	p.mu.Lock()
	if p.creds == nil {
		p.creds = map[string]registryauth.Credential{}
	}
	p.creds[org] = c
	p.mu.Unlock()
	return c, nil
}

// deliver gives the executor its organization's credential.
func (p *Pool) deliver(ctx context.Context, e *pod) error {
	c, err := p.issue(ctx, e.org)
	if err != nil {
		return err
	}
	send := p.send
	if send == nil {
		send = putCredential
	}
	if err := send(ctx, e, c); err != nil {
		return fmt.Errorf("giving executor %s its registry credential: %w", e.name, err)
	}
	p.mu.Lock()
	e.credExpires = c.Expires
	p.mu.Unlock()
	log := p.Log.With("org_id", e.org, "pod", e.name)
	if !c.Expires.IsZero() {
		log = log.With("expires", c.Expires)
	}
	log.Info("executor registry credential delivered")
	return nil
}

// renew replaces the executor's credential if it's near expiry.
func (p *Pool) renew(ctx context.Context, e *pod) error {
	p.mu.Lock()
	expires := e.credExpires
	p.mu.Unlock()
	if expires.IsZero() || time.Until(expires) > renewBefore {
		return nil
	}
	return p.deliver(ctx, e)
}

// renewAll keeps every executor's credential fresh, busy ones included: a
// long step pushes its layers when it ends.
func (p *Pool) renewAll() {
	for {
		time.Sleep(time.Minute)
		p.mu.Lock()
		var due []*pod
		for _, e := range p.pods {
			if e.ready && !e.credExpires.IsZero() && time.Until(e.credExpires) <= renewBefore {
				due = append(due, e)
			}
		}
		p.mu.Unlock()
		for _, e := range due {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := p.deliver(ctx, e); err != nil {
				p.Log.Error("renewing an executor's registry credential", "org_id", e.org, "pod", e.name, "error", err)
			}
			cancel()
		}
	}
}

func putCredential(ctx context.Context, e *pod, c registryauth.Credential) error {
	body, err := json.Marshal(c)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, e.addr+"/v1/registry-credential", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}
