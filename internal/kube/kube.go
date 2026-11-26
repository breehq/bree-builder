// Package kube checks callers' Kubernetes service-account tokens with the API
// server's TokenReview, as the builder's own in-cluster identity.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
