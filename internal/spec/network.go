package spec

import (
	"fmt"
	"regexp"
	"strings"
)

// Network is what the environment's agents may reach beyond the
// organization's baseline (ADR 0033). The builder checks the syntax; the core
// checks each host against the organization's ceiling, when it validates,
// builds and sets up a sandbox. It applies to agents' sandboxes, not to steps
// or the warm stage.
type Network struct {
	Allow []NetworkRule `yaml:"allow" json:"allow"`
}

// NetworkRule allows hosts on ports, in a mode: inspect (HTTPS the egress
// gateway intercepts; the default), passthrough (TLS it forwards by server
// name) or http (cleartext).
type NetworkRule struct {
	Hosts []string `yaml:"hosts" json:"hosts"`
	Ports []int    `yaml:"ports" json:"ports"`
	Mode  string   `yaml:"mode" json:"mode"`
}

const (
	maxNetworkRules = 64
	maxRuleHosts    = 256
	maxRulePorts    = 16
)

var (
	hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	hostTLD  = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// Suffixes that name hosts inside a cluster or a private network, which
	// the egress gateway would reach.
	privateSuffixes = map[string]bool{
		"localhost": true, "local": true, "internal": true, "svc": true, "arpa": true,
		"lan": true, "home": true, "corp": true, "intranet": true,
	}
	networkModes = map[string]bool{"inspect": true, "passthrough": true, "http": true}
)

// hostProblem says why h isn't a host pattern: a name with at least two
// labels, a wildcard over one label (`*.example.com`, `*.com`), or `*`.
func hostProblem(h string) string {
	if h == "*" {
		return ""
	}
	name, wildcard := strings.CutPrefix(h, "*.")
	if h != strings.ToLower(h) {
		return "write hosts in lowercase"
	}
	if len(name) > 253 || !(hostName.MatchString(name) || (wildcard && hostTLD.MatchString(name))) {
		return fmt.Sprintf("%q isn't a host: give a name such as api.example.com, a wildcard such as *.example.com, or *", h)
	}
	labels := strings.Split(name, ".")
	if tld := labels[len(labels)-1]; privateSuffixes[tld] {
		return fmt.Sprintf("%s is under .%s, which names hosts inside the cluster or a private network", h, tld)
	}
	return ""
}

func (n *Network) validate(add func(string, string, ...any)) {
	if n == nil {
		return
	}
	if len(n.Allow) > maxNetworkRules {
		add("network.allow", "at most %d rules", maxNetworkRules)
	}
	for i, r := range n.Allow {
		p := fmt.Sprintf("network.allow[%d]", i)
		switch {
		case len(r.Hosts) == 0:
			add(p+".hosts", "name at least one host")
		case len(r.Hosts) > maxRuleHosts:
			add(p+".hosts", "at most %d hosts in a rule", maxRuleHosts)
		}
		seen := map[string]bool{}
		for j, h := range r.Hosts {
			hp := fmt.Sprintf("%s.hosts[%d]", p, j)
			if problem := hostProblem(h); problem != "" {
				add(hp, "%s", problem)
			} else if seen[h] {
				add(hp, "%s is listed twice", h)
			}
			seen[h] = true
		}
		if r.Mode != "" && !networkModes[r.Mode] {
			add(p+".mode", "use inspect, passthrough or http")
		}
		if len(r.Ports) > maxRulePorts {
			add(p+".ports", "at most %d ports in a rule", maxRulePorts)
		}
		seenPort := map[int]bool{}
		for j, port := range r.Ports {
			pp := fmt.Sprintf("%s.ports[%d]", p, j)
			switch {
			case port < 1 || port > 65535:
				add(pp, "use a port between 1 and 65535")
			case seenPort[port]:
				add(pp, "%d is listed twice", port)
			}
			seenPort[port] = true
		}
	}
}

// NetworkRequest is the definition's network section with its defaults: mode
// inspect, and port 443 (80 for http). Nil when it requests nothing.
func (d *Definition) NetworkRequest() *Network {
	if d.Network == nil || len(d.Network.Allow) == 0 {
		return nil
	}
	out := &Network{Allow: make([]NetworkRule, 0, len(d.Network.Allow))}
	for _, r := range d.Network.Allow {
		mode := r.Mode
		if mode == "" {
			mode = "inspect"
		}
		ports := r.Ports
		if len(ports) == 0 {
			ports = []int{443}
			if mode == "http" {
				ports = []int{80}
			}
		}
		out.Allow = append(out.Allow, NetworkRule{Hosts: r.Hosts, Ports: ports, Mode: mode})
	}
	return out
}
