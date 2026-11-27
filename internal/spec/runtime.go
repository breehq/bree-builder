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
	Services  map[string]RuntimeService `json:"services"`
	Warm      *RuntimeWarm              `json:"warm"`
	Workspace RuntimeWorkspace          `json:"workspace"`
}

// RuntimeService is a service as the core runs it. An image service's image is
// the copy in the organization's registry that workers pull.
type RuntimeService struct {
	Run          string            `json:"run,omitempty"`
	Image        string            `json:"image,omitempty"`
	Command      []string          `json:"command,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Ready        string            `json:"ready,omitempty"`
	Port         int               `json:"port,omitempty"`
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

// Runtime extracts the run-time parts of a valid definition. images maps each
// image service to the image workers pull.
func (d *Definition) Runtime(images map[string]string) Runtime {
	rt := Runtime{Services: map[string]RuntimeService{}, Workspace: RuntimeWorkspace{Capabilities: d.Workspace.Capabilities}}
	for name, s := range d.Services {
		rs := RuntimeService{Run: s.Run, Command: s.Command, Args: s.Args, Env: s.Env,
			Capabilities: s.Capabilities, Ready: s.Ready, Port: s.Port}
		if s.Image != "" {
			rs.Image = images[name]
		}
		rt.Services[name] = rs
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
