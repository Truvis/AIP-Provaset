package rows

import (
	"maps"
	"slices"
	"strings"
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
	r.trace(log, model.TraceNormal, &c)
}

// otherHits are the CVEs of a package that its own lines did not decide: the rows of the
// release that a kept build is from did, or an earlier fix for subscribers, or nobody
// can say. A comparison with the own line would say something else than the scan.
type otherHits map[*installed]map[ID]*hit

func (r *HostResult) notOwn(only *ID) otherHits {
	own := map[*installed][]*packageLine{}
	r.each(func(x *looked) { own[x.installed] = append(own[x.installed], x.lines...) })
	out := otherHits{}
	for i, list := range []map[ID][]*hit{r.affected, r.undecided, r.elsewhere} {
		for id, hits := range list {
			if only != nil && id != *only {
				continue
			}
			for _, h := range hits {
				if i < 2 && !h.doubt && first(own[h.pkg], id) == h.line {
					continue
				}
				if out[h.pkg] == nil {
					out[h.pkg] = map[ID]*hit{}
				}
				if out[h.pkg][id] == nil { // a flaw that is there comes before one that is not
					out[h.pkg][id] = h
				}
			}
		}
	}
	return out
}

// first is the line that decides about a CVE when nothing else does.
func first(lines []*packageLine, id ID) *packageLine {
	for _, line := range lines {
		if _, has := slices.BinarySearch(line.all, id); has {
			return line
		}
	}
	return nil
}

// sign compares a build with the bounds of a statement, for a reader. There is none
// where the numbers alone would say something else than the statement: for a build from
// backports, which counts as the version that it was made of, and where everybody and
// subscribers have numbers of their own.
func sign(e *model.TraceEvent, scheme string, b *binary, g *group) {
	e.Have, e.Fixed, e.From = b.installed(), g.fixed, g.introduced
	if older, err := less(scheme, b.version, g.introduced); g.introduced != "" && err == nil && older {
		e.Fixed = "" // older than the flaw
		return
	}
	if g.fixed == "" || b.backport != "" {
		return
	}
	lower, err := less(scheme, b.version, g.fixed)
	if affected := e.Result == string(model.ApplicabilityAffected); err == nil && lower == affected {
		e.Op = map[bool]string{true: "<", false: ">="}[lower]
	}
}

// event is the line of a log about a statement of another release.
func (h *hit) event(clean bool) model.TraceEvent {
	e := model.TraceEvent{Package: h.line.name, Have: h.bin.installed(), Row: h.file.File.Entry.Distro + " " + h.file.File.Entry.Release}
	scheme := h.file.File.ecosystem.Scheme()
	switch {
	case h.doubt:
		e.Result, e.Why, e.Msg = model.TraceUnknown, model.WhyNotCompared, h.note
	case clean:
		if e.Result = string(model.ApplicabilityNotAffected); h.g.kind == groupNotAffected || h.g.kind == groupUnfixed || h.g.kind == groupUndetermined {
			e.Basis = string(model.StatusNotAffected)
			break
		}
		sign(&e, scheme, &h.bin, h.g)
	default:
		if e.Result = string(model.ApplicabilityAffected); h.g.fixed == "" {
			e.Basis = string(model.StatusUnfixed)
		} else if h.g.kind == groupSubscription {
			e.Basis = model.TraceSubscription
		}
		sign(&e, scheme, &h.bin, h.g)
	}
	return e
}

func (r *HostResult) trace(log *model.Tracer, level model.TraceLevel, only *ID) {
	at := time.Now()
	add := func(e model.TraceEvent) {
		e.Stage, e.Event = model.StageDecide, model.TracePackage
		log.Add(level, at, e)
	}
	elsewhere := r.notOwn(only)
	told := map[*installed]bool{}
	r.each(func(x *looked) {
		have := x.comp.any()
		if have == nil || x.apart {
			return
		}
		said := elsewhere[x.installed]
		if !told[x.installed] {
			told[x.installed] = true
			// Statements that are the same in everything but the CVE are one line.
			type same struct {
				line       *packageLine
				g          bounds
				clean      bool
				have, note string
			}
			counted := map[same]*model.TraceEvent{}
			var order []same
			for _, id := range slices.SortedFunc(maps.Keys(said), func(a, b ID) int { return strings.Compare(a.String(), b.String()) }) {
				h := said[id]
				clean := slices.Contains(r.elsewhere[id], h)
				key := same{h.line, bounds{h.g.kind, h.g.introduced, h.g.fixed}, clean, h.bin.installed(), h.note}
				if counted[key] == nil {
					e := h.event(clean)
					counted[key] = &e
					order = append(order, key)
				}
				counted[key].Count++
			}
			for _, key := range order {
				add(*counted[key])
			}
		}
		// The first line that names a CVE decides about it, as in decidePart.
		before := map[ID]bool{}
		for _, line := range slices.Concat(x.before, x.own) {
			for _, id := range line.all {
				before[id] = true
			}
		}
		for i, line := range x.lines {
			if i > 0 {
				for _, id := range x.lines[i-1].all {
					before[id] = true
				}
			}
			for j := range line.groups {
				g := &line.groups[j]
				n := 0
				for _, id := range g.ids {
					if said[id] == nil && !before[id] && (only == nil || id == *only) {
						n++
					}
				}
				if n == 0 {
					continue
				}
				e := model.TraceEvent{Package: line.name, Have: have.installed(), Count: n, Row: x.files[i].File.Entry.Distro + " " + x.files[i].File.Entry.Release}
				switch g.kind {
				case groupUndetermined:
					e.Result, e.Basis = "undetermined", "undetermined"
				case groupNotAffected:
					e.Result, e.Basis = string(model.ApplicabilityNotAffected), string(model.StatusNotAffected)
				default:
					b, affected, err := x.comp.affected(g)
					switch {
					case err != nil:
						e.Result, e.Why, e.Fixed, e.From = model.TraceUnknown, model.WhyNotCompared, g.fixed, g.introduced
					case affected:
						if e.Result = string(model.ApplicabilityAffected); g.fixed == "" {
							e.Basis = string(model.StatusUnfixed)
						} else if g.kind == groupSubscription {
							e.Basis = model.TraceSubscription
						}
						sign(&e, x.comp.scheme, b, g)
					case x.unplaced && i >= x.added:
						continue // the lines of another service pack cannot clear a build
					default:
						e.Result = string(model.ApplicabilityNotAffected)
						if b == nil {
							b = have
						}
						sign(&e, x.comp.scheme, b, g)
					}
				}
				add(e)
			}
		}
	})
}

// bounds are what a statement says, without the CVEs that it is about.
type bounds struct {
	kind              groupKind
	introduced, fixed string
}
