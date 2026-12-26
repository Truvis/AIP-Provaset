package rows

import (
	"maps"
	"slices"
	"time"

	"provaset/internal/model"
)

// Comparisons is how many statements about versions were held against the
// installed packages of the host. One statement can be about hundreds of CVEs.
func (r *HostResult) Comparisons() int {
	n := 0
	r.each(func(x *looked) {
		for _, line := range x.lines {
			for i := range line.groups {
				if len(line.groups[i].ids) > 0 {
					n++
				}
			}
		}
	})
	return n
}

// each goes through the packages that were compared, by name.
func (r *HostResult) each(f func(x *looked)) {
	if r == nil {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(r.looked)) {
		for _, x := range r.looked[key] {
			if x.comp != nil {
				f(x)
			}
		}
	}
}

// Trace writes one line for each comparison of an installed package with the
// version data, and one for each package that could not be compared. It reads what
// Host has kept, so nothing is compared a second time for a log that nobody
// wants. Package names and versions are all that it has.
func (r *HostResult) Trace(log *model.Tracer) {
	if r == nil || !log.On(model.TraceEverything) {
		return
	}
	r.trace(log, model.TraceEverything, nil)
	for _, n := range r.NotChecked {
		log.Add(model.TraceEverything, time.Now(), model.TraceEvent{Stage: model.StageDecide, Event: model.TracePackage, Package: n.Package, Result: model.TraceUnknown, Why: model.WhyNotCompared, Msg: n.Reason})
	}
}

// TraceCVE is Trace for the statements about one CVE, for the level normal.
func (r *HostResult) TraceCVE(log *model.Tracer, id string) {
	c, ok := ParseCVE(id)
	if !ok || r == nil || !log.On(model.TraceNormal) {
		return
	}
	r.trace(log, model.TraceNormal, func(g *group) bool { return slices.Contains(g.ids, c) })
}

func (r *HostResult) trace(log *model.Tracer, level model.TraceLevel, about func(*group) bool) {
	at := time.Now()
	add := func(e model.TraceEvent) {
		e.Stage, e.Event = model.StageDecide, model.TracePackage
		log.Add(level, at, e)
	}
	r.each(func(x *looked) {
		have := x.comp.any()
		if have == nil {
			return
		}
		for i, line := range x.lines {
			for j := range line.groups {
				g := &line.groups[j]
				if len(g.ids) == 0 || about != nil && !about(g) {
					continue
				}
				e := model.TraceEvent{Package: line.name, Have: have.installed(), Fixed: g.fixed, From: g.introduced, Count: len(g.ids), Row: x.files[i].File.Entry.Distro + " " + x.files[i].File.Entry.Release}
				switch g.kind {
				case groupUndetermined:
					e.Result, e.Basis = "undetermined", "undetermined"
				case groupNotAffected:
					e.Result, e.Basis, e.Fixed = string(model.ApplicabilityNotAffected), string(model.StatusNotAffected), ""
				default:
					b, affected, err := x.comp.affected(g)
					switch {
					case err != nil:
						e.Result, e.Why = model.TraceUnknown, model.WhyNotCompared
					case affected:
						e.Result, e.Have = string(model.ApplicabilityAffected), b.installed()
						if e.Op = "<"; g.fixed == "" {
							e.Op, e.Basis = "", string(model.StatusUnfixed)
						}
					default:
						e.Result, e.Op = string(model.ApplicabilityNotAffected), ">="
					}
				}
				add(e)
			}
		}
	})
}
