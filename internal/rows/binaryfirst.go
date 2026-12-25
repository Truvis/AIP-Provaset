package rows

import (
	"slices"

	"provaset/internal/model"
)

// SUSE says "affected" and "not affected" about source packages, and "fixed in"
// about the binary packages built from them. Both can stand in the feed for one
// CVE: the source is called affected because one of its packages has no update,
// and the update of the others is out. So a line about a binary package decides
// for it, and the line about its source decides for the packages that have none
// of their own. In every other feed both lines are asked and the worse one counts.

// binaryFirst holds the feeds with that rule, by the name in the header.
var binaryFirst = map[string]bool{"suse-oval": true}

// splitOwn takes the builds that have lines of their own out of a part about a
// source package. Each becomes a part that leaves the CVEs of those lines alone.
func (h *host) splitOwn(p part) []part {
	if p.binary || len(p.lines) == 0 || !slices.ContainsFunc(p.files, func(t *table) bool { return binaryFirst[t.File.Entry.Feed] }) {
		return []part{p}
	}
	var out []part
	var rest []binary
	for _, b := range p.binaries {
		var own []*packageLine
		for _, t := range p.files {
			for _, line := range t.File.packages[lineKey(b.name, true)] {
				if line.module == p.module {
					own = append(own, line)
				}
			}
		}
		if len(own) == 0 {
			rest = append(rest, b)
			continue
		}
		one, x := *p.installed, p
		one.binaries = []binary{b}
		x.installed, x.own = &one, own
		out = append(out, x)
	}
	switch len(rest) {
	case len(p.binaries):
		return []part{p}
	case 0:
		return out
	}
	one := *p.installed
	one.binaries = rest
	p.installed = &one
	return append(out, p)
}

// hasLineHere reports whether a file of the release has a line about a binary
// package.
func (h *host) hasLineHere(name string) bool {
	return slices.ContainsFunc(h.tables, func(t *table) bool { return len(t.File.packages[lineKey(name, true)]) > 0 })
}

// decidedByOwn reports whether a line about the binary package itself has the CVE.
func (p part) decidedByOwn(id ID) bool {
	return slices.ContainsFunc(p.own, func(l *packageLine) bool { _, has := slices.BinarySearch(l.all, id); return has })
}

// settleBinaries looks for the row that settles a CVE of a source package among the
// lines about its binary packages. "libexif is affected" becomes "libexif12 is fixed
// in ..." when the update is out. The caller has seen that no line calls the host
// affected.
func (r *HostResult) settleBinaries(id ID, source string) *model.Finding {
	var names []string
	for name, fact := range r.facts.Pkg {
		if fact.EffectiveSource(name) == source {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		for _, x := range r.looked[lineKey(name, true)] {
			if len(x.files) > 0 && binaryFirst[x.files[0].File.Entry.Feed] {
				if f := r.settledBy(x, id); f != nil {
					return f
				}
			}
		}
	}
	return nil
}
