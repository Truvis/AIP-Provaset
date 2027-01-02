package engine

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// sourcesOf says what was read on a machine and for which detections, one line
// for each kind of fact or for each file. Only what a detection asks for on
// this machine has a line, next to the system and its packages, which all of
// them need.
func sourcesOf(dets []*model.Detection, facts *model.Facts, strict bool) []core.AccessSource {
	lines := map[string]*core.AccessSource{"os": {Fact: "os", Read: true, All: true}, "pkg": {Fact: "pkg", Read: true, All: true}}
	asked := map[string][]string{"os": {model.UnknownOS}, "pkg": {model.UnknownPkg}}
	for _, a := range scan.AskedOf(dets, facts, strict) {
		for _, r := range a.Requests {
			name := r.Fact
			switch {
			case r.Path != "" && r.Fact != model.FactFile:
				name += "." + r.Path
			case r.Fact == model.FactInstances:
				name += "." + r.Name
			}
			x := lines[name]
			if x == nil {
				x = &core.AccessSource{Fact: name, Read: true}
				lines[name] = x
			}
			if n := len(x.Detections); n == 0 || x.Detections[n-1] != a.Detection {
				x.Detections = append(x.Detections, a.Detection)
			}
			asked[name] = append(asked[name], r.UnknownPaths()...)
		}
	}
	// Which ports are open is asked of every machine, also when no detection does.
	if name := model.FactListeners; lines[name] == nil && facts.Listeners != nil {
		lines[name], asked[name] = &core.AccessSource{Fact: name, Read: true}, []string{model.UnknownListeners}
	}
	out := make([]core.AccessSource, 0, len(lines))
	for name, x := range lines {
		for _, u := range facts.Unknown {
			if x.Read && slices.ContainsFunc(asked[name], func(path string) bool {
				return model.UnknownCovers(u.Path, path) || model.UnknownCovers(path, u.Path)
			}) {
				x.Read, x.Reason = false, cut(u.Reason)
			}
		}
		if x.Read {
			if x.N, x.Value = whatOf(facts, name); name == model.FactListeners {
				for _, l := range facts.Listeners {
					if l.Process == "" {
						x.Hidden++
					}
				}
			}
		}
		out = append(out, *x)
	}
	// What could not be read comes first: that is what a person has to see.
	order := []string{"os", "pkg", "unit", "proc", "listeners"}
	rank := func(x core.AccessSource) int {
		if i := slices.Index(order, x.Fact); i >= 0 {
			return i
		}
		return len(order)
	}
	slices.SortFunc(out, func(a, b core.AccessSource) int {
		if a.Read != b.Read {
			if b.Read {
				return -1
			}
			return 1
		}
		return cmp.Or(rank(a)-rank(b), strings.Compare(a.Fact, b.Fact))
	})
	return out
}

// whatOf counts what was read, or says it when it is one thing.
func whatOf(f *model.Facts, name string) (n int, value string) {
	fact, file, _ := strings.Cut(name, ".")
	switch fact {
	case model.UnknownOS:
		if f.OS != nil {
			return 1, core.Visible(cmp.Or(f.OS.PrettyName, f.OS.ID), 100)
		}
	case model.UnknownPkg:
		return len(f.Pkg), ""
	case model.FactUnit:
		return len(f.Unit), ""
	case model.FactProc:
		return len(f.Proc), ""
	case model.FactListeners:
		return len(f.Listeners), ""
	case model.FactSSHD:
		return len(f.SSHD), ""
	case model.FactNginx:
		if f.Nginx != nil {
			return len(f.Nginx.Directives), ""
		}
	case model.FactFile:
		return len(f.File), ""
	case model.FactSysctl:
		return len(f.Sysctl), ""
	case model.FactKmod:
		return len(f.Kmod), ""
	case model.FactProduct:
		var names []string
		for _, product := range slices.Sorted(maps.Keys(f.Product)) {
			names = append(names, strings.TrimSpace(product+" "+f.Product[product].Version))
		}
		return len(names), core.Visible(cmp.Or(strings.Join(names, ", "), "none installed"), 200)
	case model.FactKernel:
		if f.Kernel != nil {
			return 1, core.Visible(f.Kernel.Release, 100)
		}
	case model.FactHTTPD:
		if f.HTTPD != nil {
			return 1, core.Visible(f.HTTPD.Version, 100)
		}
	case model.FactKV:
		// A key of a file with sections is there twice, with and without the
		// name of the section.
		for key := range f.KV[file] {
			if !strings.Contains(key, ".") {
				n++
			}
		}
		return n, ""
	case model.FactIni:
		return len(f.Ini[file]), ""
	case model.FactDirectives:
		return len(f.Directives[file]), ""
	case model.FactXMLConf:
		return len(f.XMLConf[file]), ""
	case model.FactJSONConf:
		return len(f.JSONConf[file]), ""
	case model.FactYAMLConf:
		return len(f.YAMLConf[file]), ""
	case model.FactInstances:
		return len(f.Instances[file]), ""
	}
	return 0, ""
}
