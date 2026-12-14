package spec

import (
	"encoding/json"
	"strings"
	"testing"
)

func parseNetwork(t *testing.T, network string) (*Definition, []Problem) {
	t.Helper()
	return Parse([]byte("version: 1\nbase: " + pinned + "\nsteps: {a: {run: x}}\nnetwork:\n" + network))
}

func TestANetworkSectionTakesItsDefaults(t *testing.T) {
	d, problems := parseNetwork(t, `
  allow:
    - hosts: [api.stripe.com, "*.stripe.network"]
    - hosts: [mirror.example.com]
      ports: [8080]
      mode: http
    - hosts: [git.example.com]
      mode: passthrough
    - hosts: [plain.example.com]
      mode: http
    - hosts: ["*.com"]
`)
	if problems != nil {
		t.Fatalf("problems: %v", problems)
	}
	got, _ := json.Marshal(d.NetworkRequest())
	want := `{"allow":[` +
		`{"hosts":["api.stripe.com","*.stripe.network"],"ports":[443],"mode":"inspect"},` +
		`{"hosts":["mirror.example.com"],"ports":[8080],"mode":"http"},` +
		`{"hosts":["git.example.com"],"ports":[443],"mode":"passthrough"},` +
		`{"hosts":["plain.example.com"],"ports":[80],"mode":"http"},` +
		`{"hosts":["*.com"],"ports":[443],"mode":"inspect"}]}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestNoNetworkSectionRequestsNothing(t *testing.T) {
	d, problems := Parse([]byte("version: 1\nbase: " + pinned + "\nsteps: {a: {run: x}}\n"))
	if problems != nil || d.NetworkRequest() != nil {
		t.Fatalf("%v %v", problems, d.NetworkRequest())
	}
	d, problems = parseNetwork(t, "  allow: []\n")
	if problems != nil || d.NetworkRequest() != nil {
		t.Fatalf("%v %v", problems, d.NetworkRequest())
	}
}

func TestNetworkProblemsAreLocated(t *testing.T) {
	_, problems := parseNetwork(t, `
  allow:
    - hosts: []
    - hosts: [API.example.com, localhost, 10.0.0.1, "*.*.example.com", db.svc, metadata.google.internal, ok.example.com, ok.example.com]
      ports: [0, 443, 443]
      mode: tcp
`)
	got := map[string]string{}
	for _, p := range problems {
		got[p.Path] = p.Message
	}
	want := map[string]string{
		"network.allow[0].hosts":    "name at least one host",
		"network.allow[1].hosts[0]": "write hosts in lowercase",
		"network.allow[1].hosts[1]": "isn't a host",
		"network.allow[1].hosts[2]": "isn't a host",
		"network.allow[1].hosts[3]": "isn't a host",
		"network.allow[1].hosts[4]": "inside the cluster or a private network",
		"network.allow[1].hosts[5]": "under .internal",
		"network.allow[1].hosts[7]": "listed twice",
		"network.allow[1].ports[0]": "between 1 and 65535",
		"network.allow[1].ports[2]": "listed twice",
		"network.allow[1].mode":     "inspect, passthrough or http",
	}
	for path, msg := range want {
		if !strings.Contains(got[path], msg) {
			t.Errorf("%s: got %q, want it to mention %q", path, got[path], msg)
		}
	}
	if len(got) != len(want) {
		t.Errorf("problems: %v", problems)
	}
}

func TestAnUnknownNetworkFieldIsAProblem(t *testing.T) {
	_, problems := parseNetwork(t, "  deny: [x.example.com]\n")
	if len(problems) != 1 || !strings.Contains(problems[0].Message, "deny") {
		t.Fatalf("problems: %v", problems)
	}
}

func TestOpenIsSyntaxTheCoreDecides(t *testing.T) {
	if _, problems := parseNetwork(t, "  allow: [{hosts: [\"*\"], mode: passthrough}]\n"); problems != nil {
		t.Fatalf("problems: %v", problems)
	}
}
