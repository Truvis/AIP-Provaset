package model

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Containers says which containers a scan noticed on a machine. It looked at the
// groups of the running processes and at nothing else: a container that is
// stopped has no process, and nobody read the software in any of them. It is a
// remark about what the scan does not cover. No verdict depends on it.
type Containers struct {
	// Count is how many were recognised.
	Count int `json:"count"`
	// Engines says what they belong to, the most frequent first.
	Engines []ContainerEngine `json:"engines"`
	// Unknown is the reason why there can be more: the list of processes or the
	// group of one could not be read, or the target is a file system in which
	// containers are stored. With a Count of 0 nobody knows then whether
	// containers run here.
	Unknown string `json:"unknown,omitempty"`
}

// ContainerEngine is the number of containers with one engine.
type ContainerEngine struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// The names in ContainerEngine. The group of a process tells them. In a cluster
// it does not always name what started the container.
const (
	EngineDocker         = "Docker"
	EnginePodman         = "Podman"
	EngineContainerd     = "containerd"
	EngineCRIO           = "CRI-O"
	EngineKubernetes     = "Kubernetes"
	EngineKubeContainerd = "Kubernetes with containerd"
	EngineKubeCRIO       = "Kubernetes with CRI-O"
	EngineKubeDocker     = "Kubernetes with Docker"
	EngineLXC            = "LXC"
	EngineNspawn         = "systemd-nspawn"
	EngineLibvirt        = "LXC of libvirt"
	EngineNotKnown       = "engine not known"
)

// ContainerEngines returns every name.
func ContainerEngines() []string {
	return []string{EngineDocker, EnginePodman, EngineContainerd, EngineCRIO, EngineKubernetes, EngineKubeContainerd, EngineKubeCRIO, EngineKubeDocker,
		EngineLXC, EngineNspawn, EngineLibvirt, EngineNotKnown}
}

// RunningContainers stands for the containers in RowData.NotChecked. No package
// has a blank in its name.
const RunningContainers = "running containers"

// Add counts one container.
func (c *Containers) Add(engine string) {
	c.Count++
	i := slices.IndexFunc(c.Engines, func(e ContainerEngine) bool { return e.Name == engine })
	if i < 0 {
		c.Engines = append(c.Engines, ContainerEngine{Name: engine})
		i = len(c.Engines) - 1
	}
	c.Engines[i].Count++
	slices.SortStableFunc(c.Engines, func(a, b ContainerEngine) int { return cmp.Or(b.Count-a.Count, strings.Compare(a.Name, b.Name)) })
}

// Open reports whether containers run on the machine, or may run there. Such a
// machine was not checked in full. A nil receiver is a machine about which
// nobody asked.
func (c *Containers) Open() bool { return c != nil && (c.Count > 0 || c.Unknown != "") }

// Short names them in a few words, "14 containers", "" when there is nothing to
// say.
func (c *Containers) Short() string {
	switch {
	case !c.Open():
		return ""
	case c.Count == 0:
		return "containers not known"
	}
	out := "1 container"
	if c.Count > 1 {
		out = fmt.Sprintf("%d containers", c.Count)
	}
	if c.Unknown != "" {
		return "at least " + out
	}
	return out
}

// Reason says it for a list of what was not checked, "" when there is nothing to
// say.
func (c *Containers) Reason() string {
	switch {
	case !c.Open():
		return ""
	case c.Count == 0:
		return "it is not known whether containers run here: " + c.Unknown
	}
	run, them := " run here", "them"
	if c.Count == 1 {
		run, them = " runs here", "it"
	}
	var by []string
	for _, e := range c.Engines {
		if len(c.Engines) == 1 {
			by = append(by, e.Name)
		} else {
			by = append(by, fmt.Sprintf("%d %s", e.Count, e.Name))
		}
	}
	out := c.Short() + run
	if len(by) > 0 {
		out += " (" + strings.Join(by, ", ") + ")"
	}
	// A container can be a target of its own, which this report does not know.
	out += ". This scan did not look into " + them
	if c.Unknown != "" {
		out += ". There can be more: " + c.Unknown
	}
	return out
}

// Gap is the short form of Reason for TargetReport.Incomplete.
func (c *Containers) Gap() string {
	switch {
	case !c.Open():
		return ""
	case c.Count == 0:
		return "it is not known whether containers run here"
	}
	run := " that run here"
	if c.Count == 1 {
		run = " that runs here"
	}
	return "this scan did not look into the software of " + c.Short() + run
}

// Text is Reason as a sentence.
func (c *Containers) Text() string {
	s := c.Reason()
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}
