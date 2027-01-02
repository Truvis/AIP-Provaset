package eval

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"provaset/internal/model"
)

// maxEvidenceItems bounds a list value in the evidence of a finding.
const maxEvidenceItems = 50

// evidence returns the facts an expression read, as path and value pairs
// for the finding. Only parsed fact values appear here, never file content.
// A fact that is unknown is left out: it belongs in MissingFacts or Notes.
//
// Paths follow the unknown-path style: "unit.<name>.enabled",
// "kv.<path>.<key>", "sshd.<keyword>", "pkg.<name>.version". A helper call
// with literal arguments is recorded as written, with its result:
// listening("udp", 631) is true.
func (s *session) evidence(c *compiled) []model.FactValue {
	unknowns := s.unknownsFor(c)
	isUnknownRead := func(fact string, quals []string) bool {
		for _, spec := range unknowns {
			if spec.overlaps(fact, quals) {
				return true
			}
		}
		return false
	}
	f := s.facts
	var out []model.FactValue
	add := func(path string, value any) {
		out = append(out, model.FactValue{Path: truncate(path, 512), Value: value})
	}

	// Helper calls with literal arguments stand for the list they scan.
	helped := map[string]bool{}
	for _, h := range c.helpers {
		if h.args == nil {
			continue
		}
		switch h.name {
		case "listening":
			helped[model.FactListeners] = true
			if f.Listeners == nil || isUnknownRead(model.FactListeners, nil) {
				continue
			}
			proto, port := h.args[0].(string), h.args[1].(int64)
			found := false
			for _, l := range f.Listeners {
				if l.Proto == proto && int64(l.Port) == port {
					found = true
					break
				}
			}
			add(h.text(), found)
		case "nginx_has":
			helped["nginx.directives"] = true
			if f.Nginx == nil || f.Nginx.Directives == nil || isUnknownRead(model.FactNginx, []string{"directives"}) {
				continue
			}
			name := h.args[0].(string)
			found := false
			for _, d := range f.Nginx.Directives {
				if d.Name == name {
					found = true
					break
				}
			}
			add(h.text(), found)
		}
	}

	for _, r := range c.refs {
		if isUnknownRead(r.fact, r.quals) {
			continue
		}
		key, field := "", ""
		if len(r.quals) > 0 {
			key = r.quals[0]
		}
		if len(r.quals) > 1 {
			field = r.quals[1]
		}
		switch r.fact {
		case model.FactOS:
			if f.OS == nil {
				continue
			}
			switch key {
			case "id":
				add("os.id", f.OS.ID)
			case "version_id":
				add("os.version_id", f.OS.VersionID)
			case "family":
				add("os.family", f.OS.Family)
			case "pretty_name":
				add("os.pretty_name", f.OS.PrettyName)
			}
		case model.FactPkg:
			if f.Pkg == nil || key == "" {
				continue
			}
			p, installed := f.Pkg[key]
			switch {
			case !installed || (r.membership && field == ""):
				add("pkg."+key, installed)
			case field == "" || field == "version":
				add("pkg."+key+".version", p.Version)
			case field == "source":
				add("pkg."+key+".source", p.EffectiveSource(key))
			case field == "source_version":
				add("pkg."+key+".source_version", p.EffectiveSourceVersion())
			case field == "manager":
				add("pkg."+key+".manager", p.Manager)
			case field == "arch":
				add("pkg."+key+".arch", p.Arch)
			}
		case model.FactUnit:
			u, ok := f.Unit[key]
			if !ok {
				continue
			}
			if (field == "" || field == "enabled") && u.Enabled != nil {
				add("unit."+key+".enabled", *u.Enabled)
			}
			if (field == "" || field == "active") && u.Active != nil {
				add("unit."+key+".active", *u.Active)
			}
		case model.FactListeners:
			if f.Listeners == nil || helped[model.FactListeners] {
				continue
			}
			items := make([]string, len(f.Listeners))
			for i, l := range f.Listeners {
				items[i] = fmt.Sprintf("%s/%s:%d", l.Proto, l.Address, l.Port)
			}
			add("listeners", capList(items))
		case model.FactSSHD:
			if f.SSHD == nil || key == "" {
				continue
			}
			v, ok := f.SSHD[key]
			switch {
			case r.membership || !ok:
				add("sshd."+key, ok)
			default:
				add("sshd."+key, v)
			}
		case model.FactNginx:
			if f.Nginx == nil {
				continue
			}
			switch key {
			case "version":
				add("nginx.version", f.Nginx.Version)
			case "modules":
				add("nginx.modules", capList(f.Nginx.Modules))
			case "directives":
				if helped["nginx.directives"] {
					continue
				}
				// Names and places only. An argument can be a password or an internal
				// address. Of thousands of directives those stand here that the condition
				// asks for by name. Without such a name it is all of them.
				var items []string
				seen := map[string]bool{}
				asked := directiveNames(c.source)
				places := map[string][]string{}
				for _, d := range f.Nginx.Directives {
					item := d.Name + " [" + d.Context + "]"
					for name, prefix := range asked {
						if d.Name == name || prefix && strings.HasPrefix(d.Name, name) {
							where := "[" + d.Context + "]"
							if d.At != "" {
								where += ", " + d.At
							}
							places[d.Name] = append(places[d.Name], where)
						}
					}
					if !seen[item] {
						seen[item] = true
						items = append(items, item)
					}
				}
				if len(asked) > 0 {
					for name, prefix := range asked {
						if _, found := places[name]; !found && !prefix {
							places[name] = nil
						}
					}
					for _, name := range slices.Sorted(maps.Keys(places)) {
						if len(places[name]) == 0 {
							add("nginx."+name, false)
						} else {
							add("nginx."+name, capList(places[name]))
						}
					}
					continue
				}
				add("nginx.directives", capList(items))
			case "named":
				found := false
				var items []string
				for _, d := range f.Nginx.Directives {
					if d.Name == field {
						found = true
						items = append(items, d.Name+" ["+d.Context+"]")
					}
				}
				if r.membership || !found {
					add("nginx."+field, found)
				} else {
					add("nginx."+field, capList(items))
				}
			}
		case model.FactKV:
			keys, ok := f.KV[key]
			if !ok {
				continue
			}
			if field == "" {
				names := make([]string, 0, len(keys))
				for k := range keys {
					names = append(names, k)
				}
				sort.Strings(names)
				add("kv."+key, capList(names))
				continue
			}
			tokens, set := keys[field]
			switch {
			case r.membership || !set:
				add("kv."+key+"."+field, set)
			default:
				add("kv."+key+"."+field, capList(tokens))
			}
		case model.FactFile:
			file, ok := f.File[key]
			if !ok {
				continue
			}
			switch field {
			case "mode":
				add("file."+key+".mode", file.Mode)
			case "size":
				add("file."+key+".size", file.Size)
			default:
				add("file."+key+".exists", file.Exists)
			}
		case model.FactSysctl:
			if v, ok := f.Sysctl[key]; ok {
				if r.membership {
					add("sysctl."+key, true)
				} else {
					add("sysctl."+key, v)
				}
			}
		case model.FactProc:
			if p, ok := f.Proc[key]; ok {
				add("proc."+key+".running", p.Running)
			}
		case model.FactProduct:
			if f.Product == nil {
				continue
			}
			p, installed := f.Product[key]
			switch {
			case !installed || (r.membership && field == ""):
				add("product."+key, installed)
			default:
				add("product."+key+".version", p.Version)
			}
		case model.FactInstances:
			s.instanceEvidence(r, add)
		default:
			s.settingEvidence(r, add)
		}
	}
	return out
}

// directiveRE matches the names of directives that an expression compares with.
var directiveRE = regexp.MustCompile(`\.name(?: == |\.startsWith\()"([a-z0-9_]+)"`)

// directiveNames are these names, with true for one that is only the begin of a name.
func directiveNames(expr string) map[string]bool {
	out := map[string]bool{}
	for _, m := range directiveRE.FindAllStringSubmatch(expr, -1) {
		out[m[1]] = strings.Contains(m[0], "startsWith")
	}
	return out
}

// capList copies a list of strings for the report and cuts it at
// maxEvidenceItems, saying how many items were left out. It never returns
// nil, so the value encodes as a JSON array.
func capList(items []string) []string {
	if len(items) <= maxEvidenceItems {
		return append([]string{}, items...)
	}
	out := append([]string{}, items[:maxEvidenceItems]...)
	return append(out, fmt.Sprintf("... and %d more", len(items)-maxEvidenceItems))
}
