// bree-registry-credentials is a kubelet image credential provider: it gives
// a node's image pulls the credentials for Bree's registry, read from a
// Docker config file. Substrate's atelet runs it for workspace images.
//
// Usage: bree-registry-credentials <docker-config.json>
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type request struct {
	APIVersion string `json:"apiVersion"`
	Image      string `json:"image"`
}

type authConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type response struct {
	APIVersion    string                `json:"apiVersion"`
	Kind          string                `json:"kind"`
	CacheKeyType  string                `json:"cacheKeyType"`
	CacheDuration string                `json:"cacheDuration"`
	Auth          map[string]authConfig `json:"auth"`
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "bree-registry-credentials:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: bree-registry-credentials <docker-config.json>")
	}
	var req request
	if err := json.NewDecoder(io.LimitReader(in, 1<<20)).Decode(&req); err != nil {
		return fmt.Errorf("reading the request: %w", err)
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var cfg struct {
		Auths map[string]struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("reading %s: %w", args[0], err)
	}
	resp := response{
		APIVersion:    req.APIVersion,
		Kind:          "CredentialProviderResponse",
		CacheKeyType:  "Registry",
		CacheDuration: "5m",
		Auth:          map[string]authConfig{},
	}
	if resp.APIVersion == "" {
		resp.APIVersion = "credentialprovider.kubelet.k8s.io/v1"
	}
	host, _, _ := strings.Cut(req.Image, "/")
	for registry, a := range cfg.Auths {
		if registry == host {
			resp.Auth[registry] = authConfig{Username: a.Username, Password: a.Password}
		}
	}
	return json.NewEncoder(out).Encode(resp)
}
