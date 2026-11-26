package compile

import (
	"bytes"
	"testing"

	"github.com/benjaminwood/bree-builder/internal/spec"
)

func TestConfigIsDeterministic(t *testing.T) {
	base := []byte(`{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/usr/bin","LANG=C"]}}`)
	p := Plan{Definition: &spec.Definition{Env: map[string]string{"B": "2", "A": "1", "C": "3"}}}
	first, err := p.config(base)
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		again, _ := p.config(base)
		if !bytes.Equal(first, again) {
			t.Fatalf("the config changed between runs:\n%s\n%s", first, again)
		}
	}
	if !bytes.Contains(first, []byte(`"PATH=/opt/bree/bin:/usr/bin"`)) {
		t.Fatalf("the agent's tools aren't on PATH: %s", first)
	}
}
