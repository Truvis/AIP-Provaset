package rows

import (
	"slices"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// SUSE says "affected" and "not affected" about source packages, and "fixed in"
// about the binary packages built from them. Both can stand in the feed for one
// CVE: the source is called affected because one of its packages has no update,
// and the update of the others is out. So a line about a binary package decides
// for it, and the line about its source decides for the packages that have none
// of their own. In every other feed both lines are asked and the worse one counts.

// binaryFirst holds the feeds with that rule, by the name in the header. The records
// of SUSE for OSV name the binary packages of an update, and only where they forgot
// them the source. The advisories of Amazon Linux never name a source.
var binaryFirst = map[string]bool{"suse-oval": true, "suse-oval-updates": true, "suse-osv": true, "amazon-alas": true}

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

// ownElsewhere puts the lines of other releases about one binary package in the
// place of those about its source, as splitOwn does for the release of the host.
// SP7 says "openssl-3 was never affected", and SP5 "libopenssl3 is fixed in ...".
func (h *host) ownElsewhere(p part, i int, id ID, b binary, others []origin.Claim, by []statement) ([]origin.Claim, []statement) {
	if p.binary || !binaryFirst[p.files[i].File.Entry.Feed] {
		return others, by
	}
	b.version, b.noEpoch = b.fact.Version, false
	about := &installed{name: b.name, module: p.module, source: p.source, binary: true, binaries: []binary{b}, kernel: p.kernel}
	for _, t := range h.d.tablesOf(h.facts.OS.ID) {
		if t == p.files[i] {
			continue
		}
		for _, line := range t.File.packages[lineKey(b.name, true)] {
			if line.module != p.module || len(line.groupsOf(id)) == 0 {
				continue
			}
			one, g := claim(t, line, id, single(t, b))
			s := statement{file: t, line: line, g: g, pkg: about}
			if j := slices.IndexFunc(by, func(x statement) bool { return x.file == t }); j >= 0 {
				others[j], by[j] = one, s
			} else {
				others, by = append(others, one), append(by, s)
			}
		}
	}
	return others, by
}

// leftBehind places a build of SUSE that an older service pack has left on the
// host, when the rows of the host do not name its package at all. Those of the
// service pack do: they know every update that it has got since.
func (h *host) leftBehind(p *installed, w *origin.World, build origin.Package) origin.Origin {
	pack := w.OlderPack(build, h.facts.OS.VersionID)
	if pack == "" {
		return origin.Origin{}
	}
	if lines, files := h.linesFor(p, pack); len(lines) == 0 || !binaryFirst[files[0].File.Entry.Feed] {
		return origin.Origin{}
	}
	title := func(release string) string { return origin.Title(h.facts.OS.ID, release) }
	return origin.Origin{Home: pack, Why: "was built for " + title(pack) + ", and the feed does not name the package for " + title(h.facts.OS.VersionID)}
}
