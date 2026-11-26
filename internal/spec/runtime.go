package spec

import (
	"math"
	"strconv"
	"strings"
)

// Runtime is what the core needs to run a built environment: its services,
// its warm stage and its workspace's resources. The core never parses a
// definition itself.
type Runtime struct {
	Services  map[string]Service `json:"services"`
	Warm      *RuntimeWarm       `json:"warm"`
	Workspace RuntimeWorkspace   `json:"workspace"`
}

type RuntimeWarm struct {
	Services []string `json:"services"`
	Run      string   `json:"run"`
}

type RuntimeWorkspace struct {
	CPUMillicores int64    `json:"cpu_millicores,omitempty"`
	MemoryBytes   int64    `json:"memory_bytes,omitempty"`
	Capabilities  []string `json:"capabilities"`
}

// Runtime extracts the run-time parts of a valid definition.
func (d *Definition) Runtime() Runtime {
	rt := Runtime{Services: d.Services, Workspace: RuntimeWorkspace{Capabilities: d.Workspace.Capabilities}}
	if rt.Services == nil {
		rt.Services = map[string]Service{}
	}
	if rt.Workspace.Capabilities == nil {
		rt.Workspace.Capabilities = []string{}
	}
	if d.Warm != nil {
		rt.Warm = &RuntimeWarm{Services: d.Warm.Services, Run: d.Warm.Run}
		if rt.Warm.Services == nil {
			rt.Warm.Services = []string{}
		}
	}
	r := d.Workspace.Resources
	rt.Workspace.CPUMillicores = int64(math.Round(r.CPU * 1000))
	if m := r.Memory; m != "" {
		n, _ := strconv.ParseInt(m[:len(m)-2], 10, 64)
		if strings.HasSuffix(m, "Gi") {
			n <<= 30
		} else {
			n <<= 20
		}
		rt.Workspace.MemoryBytes = n
	}
	return rt
}
