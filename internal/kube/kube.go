// Package kube checks callers' Kubernetes service-account tokens with the API
// server's TokenReview, as the builder's own in-cluster identity.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type Reviewer interface {
	// Review returns the token's user, such as system:serviceaccount:ns:name.
	Review(ctx context.Context, token string) (string, error)
}

const sa = "/var/run/secrets/kubernetes.io/serviceaccount"

// InCluster reviews tokens with the pod's own service account.
type InCluster struct{ http *http.Client }

func NewInCluster() (*InCluster, error) {
	ca, err := os.ReadFile(sa + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &InCluster{http: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}, nil
}

func (k *InCluster) Review(ctx context.Context, token string) (string, error) {
	own, err := os.ReadFile(sa + "/token")
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
		"spec": map[string]any{"token": token},
	})
	host := os.Getenv("KUBERNETES_SERVICE_HOST") + ":" + os.Getenv("KUBERNETES_SERVICE_PORT")
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/apis/authentication.k8s.io/v1/tokenreviews", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(own)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := k.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var r struct {
		Status struct {
			Authenticated bool   `json:"authenticated"`
			Error         string `json:"error"`
			User          struct {
				Username string `json:"username"`
			} `json:"user"`
		} `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated || !r.Status.Authenticated {
		return "", fmt.Errorf("token rejected (%d): %s", resp.StatusCode, r.Status.Error)
	}
	return r.Status.User.Username, nil
}

// Client calls the Kubernetes API as the pod's service account.
type Client struct {
	http *http.Client
	// base and token override the pod's own API server and identity.
	base, token string
}

// NewClientAt returns a client for the API server at base, as token.
func NewClientAt(base, token string, hc *http.Client) *Client {
	return &Client{http: hc, base: base, token: token}
}

// NewClient returns a client for the API server the pod runs under.
func NewClient() (*Client, error) {
	ca, err := os.ReadFile(sa + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &Client{http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}, nil
}

// APIError is a response from the API server other than success.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("kubernetes: %d: %s", e.Status, e.Message) }

// IsNotFound reports whether err is the API server's 404.
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// Do sends body as JSON to path and decodes the response into out.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	own := []byte(c.token)
	if c.base == "" {
		var err error
		if own, err = os.ReadFile(sa + "/token"); err != nil {
			return err
		}
	}
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	base := c.base
	if base == "" {
		base = "https://" + os.Getenv("KUBERNETES_SERVICE_HOST") + ":" + os.Getenv("KUBERNETES_SERVICE_PORT")
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(own)))
	req.Header.Set("Content-Type", "application/json")
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var status struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&status)
		return &APIError{Status: resp.StatusCode, Message: status.Message}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
