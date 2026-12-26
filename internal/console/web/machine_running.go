package web

import (
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What listens and what runs on a machine: two layers of its overview, and a table
// under "Access" that says for each line which package it comes from, or why nobody
// knows.

// verdictTones is the colour of a part of the machine by its worst finding.
var verdictTones = map[string]string{string(model.VerdictExposed): "x", string(core.ExposedByVersion): "v1", string(model.VerdictAffectedExposureUnknown): "u", string(model.VerdictVersionUnknown): "u", string(model.VerdictPotential): "u"}

// overviewPrograms is how many names a layer has.
const overviewPrograms = 6

// portName is "22", or "631/udp".
func portName(p core.ListeningPort) string {
	if p.Proto == "tcp" {
		return itoa(p.Port)
	}
	return itoa(p.Port) + "/" + core.Visible(p.Proto, 10)
}

// endOfLayer says how many findings the packages of a layer have. packages are the ones
// that are known, without the number of lines of which nobody knows the package. "Nothing
// open" needs a package for every line.
func endOfLayer(packages map[string]*core.PackageFindings, without int) (end, tone string) {
	n, worst := 0, ""
	for _, f := range packages {
		if n += f.N; f.N > 0 && (worst == "" || rankOfTone(verdictTones[string(f.Worst)]) < rankOfTone(worst)) {
			worst = verdictTones[string(f.Worst)]
		}
	}
	switch {
	case n > 0:
		return count(n, "finding", "findings"), worst
	case len(packages) == 0 && without > 0:
		return "Package not known", ""
	case without > 0:
		return "Nothing open in what is known", ""
	case len(packages) == 0:
		return "", ""
	}
	return "Nothing open", ""
}

// tagsOfLayer cuts the names of a layer.
func tagsOfLayer(tags []Chip) []Chip {
	if n := len(tags) - overviewPrograms; n > 1 {
		return append(tags[:overviewPrograms:overviewPrograms], Chip{Text: num(n) + " more"})
	}
	return tags
}

func toneOf(f *core.PackageFindings) string {
	if f == nil || f.N == 0 {
		return ""
	}
	return verdictTones[string(f.Worst)]
}

// listenLayer are the ports. Those that only the machine itself gets to come last.
func listenLayer(seen core.MachineServices) machineLayer {
	out := machineLayer{Icon: "globe", Name: "Listens"}
	if !seen.Measured {
		out.Sub, out.End = "no scan has looked at the ports yet", "After the next scan"
		return out
	}
	packages, without := map[string]*core.PackageFindings{}, 0
	var tags, own []Chip
	for _, p := range seen.Ports {
		tag := Chip{Text: strings.TrimSpace(portName(p) + " " + core.Visible(p.Program, 40)), Kind: toneOf(p.Findings)}
		if p.Findings != nil {
			packages[p.Package] = p.Findings
		} else {
			without++
		}
		if p.Local() {
			tag.Text += ", only here"
			own = append(own, tag)
		} else {
			tags = append(tags, tag)
		}
	}
	out.Tags = tagsOfLayer(append(tags, own...))
	out.End, out.Tone = endOfLayer(packages, without)
	switch {
	case seen.State == core.PortsRead:
		out.Sub = count(len(seen.Ports), "port", "ports")
	case len(seen.Ports) > 0:
		out.Sub = count(len(seen.Ports), "port", "ports") + ", there can be more"
	default:
		out.Sub, out.End, out.Late = "the open ports could not be read", "Not known", seen.State == core.PortsUnread
	}
	if without > 0 && len(packages) > 0 {
		out.Sub += ", the package of " + num(without) + " is not known"
	}
	return out
}

// runLayer are the programs that the detections ask for. What else runs nobody has
// looked at, and the layer says so.
func runLayer(seen core.MachineServices) machineLayer {
	out := machineLayer{Icon: "activity", Name: "Runs"}
	if !seen.Measured {
		out.Sub, out.End = "no scan has looked at the programs yet", "After the next scan"
		return out
	}
	packages, without, old := map[string]*core.PackageFindings{}, 0, 0
	for _, p := range seen.Programs {
		tag := Chip{Text: core.Visible(p.Name, 60), Kind: toneOf(p.Findings)}
		if p.Findings != nil {
			packages[p.Package] = p.Findings
		} else {
			without++
		}
		if p.Old {
			old++
			tag.Text += ", old code"
			if rankOfTone(tag.Kind) > rankOfTone("u") {
				tag.Kind = "u"
			}
		}
		out.Tags = append(out.Tags, tag)
	}
	out.Tags = tagsOfLayer(out.Tags)
	out.End, out.Tone = endOfLayer(packages, without)
	switch n := len(seen.Programs); {
	case n == 0:
		out.Sub, out.End = "no program that a detection asks for", ""
	default:
		out.Sub = count(n, "program", "programs") + " that a detection asks for"
	}
	if old > 0 {
		if rankOfTone(out.Tone) > rankOfTone("u") {
			out.Tone = "u"
		}
		out.End, out.Late = plural(old, "1 waits for a restart", "%s wait for a restart"), true
	}
	return out
}

// runningPanel is the table under "Access".
type runningPanel struct {
	Head, Text string
	Rows       []programRow
	More       string
}

// programRow is a port, or a program that listens on none.
type programRow struct {
	Port, Reach  string
	Program, Sub string
	Package, Why string
	N            int
	Worst        string
	Href         string
	Known        bool
}

// whyNoPackage says why nobody knows which package a program comes from.
var whyNoPackage = map[core.ProgramWhy]string{
	core.WhyNoTable:   "Provaset does not know which package brings a program of this name",
	core.WhyNoFile:    "This account is not told which file the program runs from",
	core.WhyOwnBuild:  "It runs from a place where no package puts a program. Somebody has built it",
	core.WhyNoPackage: "No installed package is known to bring it",
	core.WhySeveral:   "More than one installed package can have brought it",
	core.WhyWhichOne:  "More than one program of this name can run here, and nobody knows which one this is",
	core.WhyNoName:    "This account is not told which program listens",
}

// runningShown is the most rows of the table.
const runningShown = 40

func newRunningPanel(m core.Machine, seen core.MachineServices) *runningPanel {
	out := &runningPanel{}
	if !seen.Measured {
		out.Head, out.Text = "No scan has looked at ports and programs yet", "This console keeps them from the next scan on."
		return out
	}
	names := map[string][]string{}
	for _, p := range seen.Programs {
		names[p.Package] = p.Names
	}
	row := func(pkg string, why core.ProgramWhy, f *core.PackageFindings) programRow {
		x := programRow{Package: core.Visible(pkg, 80), Why: whyNoPackage[why], Known: f != nil}
		if f != nil {
			if x.N, x.Worst = f.N, string(f.Worst); f.N > 0 {
				x.Href = "/findings?" + url.Values{"machine": {m.ID}, "product": names[pkg], "group": {byNothing}, "state": {string(core.FindingOpen)}}.Encode()
			}
		}
		return x
	}
	unit := func(name string) string {
		i := slices.IndexFunc(seen.Programs, func(p core.MachineProgram) bool { return p.Name == name })
		if i < 0 {
			return ""
		}
		return core.Visible(seen.Programs[i].Unit, 80)
	}
	listed := map[string]bool{}
	for _, p := range seen.Ports {
		x := row(p.Package, p.Why, p.Findings)
		x.Port, x.Program, x.Sub, x.Reach = portName(p), core.Visible(p.Program, 60), unit(p.Program), "Every address"
		switch any := slices.Contains(p.Addresses, "0.0.0.0") || slices.Contains(p.Addresses, "::"); {
		case p.Local():
			x.Reach = "Only this machine"
		case !any && len(p.Addresses) > 0:
			x.Reach = core.Visible(someOf(p.Addresses, 2), 100)
		}
		listed[p.Program] = true
		out.Rows = append(out.Rows, x)
	}
	for _, p := range seen.Programs {
		if listed[p.Name] {
			continue
		}
		x := row(p.Package, p.Why, p.Findings)
		x.Program, x.Sub = core.Visible(p.Name, 60), core.Visible(p.Unit, 80)
		out.Rows = append(out.Rows, x)
	}
	ports, programs := count(len(seen.Ports), "port", "ports"), count(len(seen.Programs), "program", "programs")
	out.Head = ports + " and " + programs
	switch {
	case seen.State == core.PortsUnread:
		out.Text = "The open ports could not be read. "
	case seen.State != core.PortsRead:
		out.Text = "The list of the open ports was not read, so there can be more of them. "
	}
	out.Text += "Programs are those that a detection asks for. What else runs nobody has looked at."
	if seen.Gaps {
		out.Text += " This account does not see every place that can start them."
	}
	if n := len(out.Rows); n > runningShown {
		out.Rows, out.More = out.Rows[:runningShown], plural(n-runningShown, "1 more line", "%s more lines")
	}
	return out
}
