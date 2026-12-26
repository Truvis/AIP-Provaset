package rows

import (
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/origin"
)

// A row holds for the builds of its release. This file finds out which rows
// hold for an installed build: those of the release that it was built for, when
// that is known, and for "not affected" only those of a release that it can come
// from (package origin).

// part is the installed builds of one package that the same rows decide about.
type part struct {
	*installed
	lines []*packageLine
	files []*table
	// from is the release that each line speaks for, as a VERSION_ID.
	from []string
	// why says why the rows of another release than that of the host come
	// first. Empty for builds of the release.
	why string
	// added is the number of lines in front that are those of the host, when the
	// others were added for a build of an older service pack. why is about these
	// then. See fixesonly.go.
	added int
	// unplaced is true when the build names no service pack. The added lines can
	// call it affected, because it is older than a fix. They cannot clear it: nobody
	// knows whether it comes after that fix.
	unplaced bool
	// own are lines about the binary package itself. What they name, the lines
	// about its source do not decide. See binaryfirst.go.
	own []*packageLine
	// kept is the older minor release of Red Hat that the builds are from, when its
	// lines stand behind those of the host.
	kept string
}

// history is what a line tells about the versions of its release.
func history(t *table, line *packageLine) origin.Release {
	r := origin.Release{Name: t.File.Entry.Release, Versions: line.published, All: t.File.published == publishedAll, Bounds: line.bounds}
	if t.File.Entry.Distro == "alpine" {
		r.First = firstOf("alpine", line.name, r.Name)
	}
	return r
}

// bounds returns every fixed version that the line names.
func (l *packageLine) bounds() []string {
	var out []string
	for i := range l.groups {
		if v := l.groups[i].fixed; v != "" {
			out = append(out, v)
		}
	}
	return out
}

// world returns what all files of the distribution tell about a package.
func (h *host) world(p *installed) *origin.World { return &h.everywhere(p).World }

// world is what all files of the distribution say about one package.
type world struct {
	origin.World
	lines []statement // about the module of the package, the older release first
}

func (h *host) everywhere(p *installed) *world {
	key := lineKey(p.name, p.binary)
	if w := h.worlds[key+p.module]; w != nil {
		return w
	}
	w := &world{}
	var releases []origin.Release
	for _, t := range h.d.tablesOf(h.facts.OS.ID) {
		for _, line := range t.at(key) {
			if len(line.published) > 0 {
				releases = append(releases, history(t, line))
			}
			if line.module == p.module {
				w.lines = append(w.lines, statement{file: t, line: line})
			}
		}
	}
	w.World = origin.New(h.facts.OS.ID, releases)
	h.worlds[key+p.module] = w
	return w
}

func (h *host) build(p *installed, b binary) origin.Package {
	o := origin.Of(h.eco, b.name, b.fact)
	o.Compared = b.version
	if p.kernel {
		o.Version = b.version // the build that runs can be older than the one on disk
		if p.before != nil {
			o.Source = p.name
		}
	}
	return o
}

// parts divides the installed builds of a package by the release whose rows
// decide about them. Most hosts have one part per package.
func (h *host) parts(p *installed) []part {
	version := h.facts.OS.VersionID
	lines, files := h.linesFor(p, version)
	here := part{installed: p, lines: lines, files: files, from: slices.Repeat([]string{version}, len(lines))}
	var out []part
	var rest []binary
	for _, b := range p.binaries {
		if x, ok := h.withOlderPacks(p, b, here); ok {
			out = append(out, x)
			continue
		}
		o := h.home(p, b, lines, files)
		if o.Home == "" && len(lines) == 0 {
			if x := h.newcomer(p, b); x.Home != "" {
				o = x // else what is known stays: Red Hat's rows can name it for an older minor release
			}
		}
		b.foreign = o.Kind == origin.Foreign
		if kept := o.Kept(); o.Home == "" && kept != "" && h.eco == model.EcosystemRPM {
			if i := slices.IndexFunc(out, func(x part) bool { return x.kept == kept }); i >= 0 {
				out[i].binaries = append(out[i].binaries, b)
				continue
			}
			if x := h.keptPart(p, b, here, kept); x != nil {
				out = append(out, *x)
				continue
			}
		}
		if o.Home == "" {
			if to := origin.PortedTo(b.version); to != "" && !model.ReleaseMatches(to, version) {
				b = b.unported(h.eco) // the machine was upgraded, and the backport is a build like any other
			}
			rest = append(rest, b)
			continue
		}
		if i := slices.IndexFunc(out, func(x part) bool { return x.from[0] == o.Home && x.added == 0 }); i >= 0 {
			out[i].binaries = append(out[i].binaries, b.unported(h.eco))
			continue
		}
		lines, files := h.linesFor(p, o.Home)
		if len(lines) == 0 {
			rest = append(rest, b)
			continue
		}
		one := *p
		one.binaries = []binary{b.unported(h.eco)}
		x := part{installed: &one, lines: slices.Clip(lines), files: slices.Clip(files), from: slices.Repeat([]string{o.Home}, len(lines)), why: o.Why}
		if p.why != "" {
			x.why = p.why
		}
		if p.kernel && h.d.Complete(&model.OSFact{ID: h.facts.OS.ID, VersionID: o.Home}) {
			// The kernel of a release is not the one of another, and a feed that was
			// read in full has named every flaw that it has.
			p.home = o.Home
			out = append(out, x)
			continue
		}
		// What the rows of its own release do not mention, those of the host
		// may. They are asked last.
		for i, t := range here.files {
			if !slices.Contains(x.files, t) {
				x.lines, x.files, x.from = append(x.lines, here.lines[i]), append(x.files, t), append(x.from, version)
			}
		}
		out = append(out, x)
	}
	here.why = p.why
	if len(rest) == len(p.binaries) {
		if one := *p; !slices.Equal(rest, p.binaries) {
			one.binaries = rest
			here.installed = &one
		}
		return []part{here}
	}
	if len(rest) > 0 {
		one := *p
		one.binaries = rest
		here.installed = &one
		out = append(out, here)
	}
	return out
}

// keptPart returns the part for a build that an older minor release of Red Hat left on
// the machine. The rows of the host come first, and Judge asks those of the older
// release about what they say. They can be silent about a flaw that the older release
// has a fix for. nil when that release has no rows of its own about the package.
func (h *host) keptPart(p *installed, b binary, here part, kept string) *part {
	one := *p
	one.binaries = []binary{b}
	x := part{installed: &one, lines: slices.Clip(here.lines), files: slices.Clip(here.files), from: slices.Clip(here.from), kept: kept}
	lines, files := h.linesFor(p, kept)
	for i, t := range files {
		if !slices.Contains(here.files, t) {
			x.lines, x.files, x.from = append(x.lines, lines[i]), append(x.files, t), append(x.from, kept)
		}
	}
	if len(x.lines) == len(here.lines) {
		return nil
	}
	return &x
}

// unported returns a build from backports as the version it was made of, for
// the rows of any other release than that of the host. It has every fix of that
// version and sorts just below it.
func (b binary) unported(eco model.Ecosystem) binary {
	if v := origin.WithoutBackport(b.version); eco == model.EcosystemDeb && v != b.version {
		b.version, b.backport = v, b.version
	}
	return b
}

// home returns the origin of a build when it is known that the distribution
// built it for another release than that of the host. Home is empty for every
// other build.
func (h *host) home(p *installed, b binary, lines []*packageLine, files []*table) origin.Origin {
	var here origin.Release
	if len(lines) > 0 {
		here = history(files[0], lines[0])
		if slices.Contains(here.Versions, b.version) {
			return origin.Origin{} // the usual case
		}
	}
	o := h.world(p).Origin(h.build(p, b), h.facts.OS.VersionID, here)
	switch from := o.Kept(); {
	case from == "" || o.Home != "":
	case h.eco == model.EcosystemAPK:
		// Alpine names a flaw in a release only when an update fixes it there, so the
		// rows of the host can be silent about a build that was kept.
		o.Home, o.Why = from, "was built for "+origin.Title(h.facts.OS.ID, from)+" and was kept"
	case p.kernel && h.eco == model.EcosystemRPM:
		// After an update to the next minor release the kernel of the last one runs
		// until the restart. Its fixes have numbers of their own.
		o.Home, o.Why = from, "was built for "+origin.Title(h.facts.OS.ID, from)+" and was kept"
	}
	return o
}

// groupsOf returns the statements of a line about one CVE. There are several
// for a CVE with several ranges.
func (l *packageLine) groupsOf(id ID) []*group {
	l.once.Do(func() {
		l.byID = make(map[ID][]*group, len(l.all))
		for i := range l.groups {
			for _, id := range l.groups[i].ids {
				l.byID[id] = append(l.byID[id], &l.groups[i])
			}
		}
	})
	return l.byID[id]
}

// clean returns the statement that "not affected" rests on: the one with the
// bound of the claim.
func (l *packageLine) clean(id ID, bound string) *group {
	list := l.groupsOf(id)
	if i := slices.IndexFunc(list, func(g *group) bool { return g.fixed == bound }); i >= 0 {
		return list[i]
	}
	return list[0]
}

// newcomer places a build whose source the file of the host's release does not
// name at all. Another release that has published this very version answers for
// it. Debian's tracker names a package for every release that has it, so there a
// version that nobody has published is from the first newer release that can have
// it. One that is older than what the newer releases have is from none of them:
// the tracker says less about old releases than about new ones.
func (h *host) newcomer(p *installed, b binary) origin.Origin {
	if len(h.tables) == 0 {
		return origin.Origin{}
	}
	w, build := h.world(p), h.build(p, b)
	if h.eco == model.EcosystemRPM {
		return h.leftByPack(p, w, build)
	}
	for _, r := range w.Releases {
		if !origin.Developing(r.Name) && !model.ReleaseMatches(r.Name, h.facts.OS.VersionID) && origin.Had(r, b.version) {
			return origin.Origin{Home: r.Name, Why: "is a version of " + origin.Title(h.facts.OS.ID, r.Name) + ", and the feed does not name the package for " + origin.Title(h.facts.OS.ID, h.facts.OS.VersionID)}
		}
	}
	for _, r := range slices.Backward(w.Releases) {
		// Alpine names the last version of a release only. An older one is from there
		// too, or from a release before it.
		if !origin.Developing(r.Name) && origin.Later(h.facts.OS.VersionID, r.Name) && !model.ReleaseMatches(r.Name, h.facts.OS.VersionID) && origin.UpTo(build, r) {
			return origin.Origin{Home: r.Name, Why: "is a version of " + origin.Title(h.facts.OS.ID, r.Name) + ", and the feed does not name the package for " + origin.Title(h.facts.OS.ID, h.facts.OS.VersionID)}
		}
	}
	if h.facts.OS.ID != "debian" {
		return origin.Origin{}
	}
	for _, r := range w.Releases {
		if origin.Later(r.Name, h.facts.OS.VersionID) && !origin.Developing(r.Name) && !origin.Predates(build, r) && w.Origin(build, r.Name, r).Kind == origin.Own {
			return origin.Origin{Home: r.Name, Why: "was built for " + origin.Title("debian", r.Name) + ": " + origin.Title("debian", h.facts.OS.VersionID) + " does not have this package"}
		}
	}
	return origin.Origin{}
}

// claim is what one line says about one build and one CVE. The line names the
// CVE.
func claim(t *table, line *packageLine, id ID, c *comparison) (origin.Claim, *group) {
	out := origin.Claim{Release: history(t, line), State: origin.Clean, Before: true}
	for _, g := range line.groupsOf(id) {
		if g.kind == groupUndetermined {
			return origin.Claim{Release: out.Release, State: origin.Undetermined}, g
		}
		_, affected, err := c.affected(g)
		if err != nil {
			return origin.Claim{Release: out.Release, State: origin.Undetermined}, g
		}
		if bound := line.subscribers[id]; affected && bound != "" && hasForSubscribers(c.scheme, c.list[0], bound) {
			return origin.Claim{Release: out.Release, State: origin.Clean, Bound: bound}, g
		}
		if affected {
			return origin.Claim{Release: out.Release, State: origin.Affected, Bound: g.fixed}, g
		}
		out.Bound, out.Before = c.rests(g, out.Bound, out.Before)
	}
	return out, nil
}

// rests returns the bound that "not affected" rests on after one more group of
// the CVE: the highest fixed version, unless the build is older than every
// version with the flaw.
func (c *comparison) rests(g *group, bound string, before bool) (string, bool) {
	if g.introduced != "" {
		if older, err := less(c.scheme, c.list[0].version, g.introduced); err == nil && older {
			return bound, before
		}
	}
	if bound != "" {
		if lower, err := less(c.scheme, g.fixed, bound); err != nil || lower {
			return bound, false
		}
	}
	return g.fixed, false
}

// doubt looks at the builds of a part that a group of a line calls not
// affected. It writes a finding for those of which nobody can say that they come
// from the release of the line, or that the rows of a newer release call
// affected.
func (h *host) doubt(p part, i int, g *group, said map[ID]bool) {
	line, t := p.lines[i], p.files[i]
	here := origin.Claim{Release: history(t, line), State: origin.Clean, Bound: g.fixed}
	for j := range p.binaries {
		b := &p.binaries[j]
		if slices.ContainsFunc(p.binaries[:j], func(o binary) bool { return o.version == b.version && o.fact.Vendor == b.fact.Vendor }) {
			continue
		}
		c := single(t, *b)
		if g.kind == groupRange {
			here.Bound, here.Before = c.rests(g, "", true)
		}
		w, build := h.world(p.installed), h.build(p.installed, *b)
		if w.Holds(build, here, h.seenFrom(p, i, *b, w, build)) {
			for _, id := range h.repairedLater(p, i, g, build) {
				if !said[id] {
					h.judge(p, i, g, id, *b, c, w, build)
				}
			}
			continue
		}
		for _, id := range g.ids {
			if !said[id] {
				h.judge(p, i, g, id, *b, c, w, build)
			}
		}
	}
}

// repairedLater returns the CVEs of a statement "not affected" about RHEL for which a
// minor release got a repair that came out after the one that the build is from. Judge
// looks at them. On the newest minor release there is nothing to ask.
func (h *host) repairedLater(p part, i int, g *group, build origin.Package) (out []ID) {
	if g.kind != groupNotAffected || h.facts.OS.ID != "rhel" {
		return nil
	}
	var ids map[ID]bool
	for _, s := range h.everywhere(p.installed).lines {
		if s.line == p.lines[i] || !origin.FromBefore(build, s.file.Entry.Release) {
			continue
		}
		if ids == nil {
			ids = make(map[ID]bool, len(g.ids))
			for _, id := range g.ids {
				ids[id] = true
			}
		}
		for _, x := range s.line.groups {
			for _, id := range x.ids {
				if x.fixed != "" && ids[id] {
					out, ids[id] = append(out, id), false
				}
			}
		}
	}
	return out
}

// seenFrom is the origin of a build, seen from the release of a line. It is the
// same for every group of the line.
func (h *host) seenFrom(p part, i int, b binary, w *origin.World, build origin.Package) origin.Origin {
	key := seen{p.lines[i], b.name, b.version}
	o, ok := h.origins[key]
	if !ok {
		o = w.Origin(build, p.from[i], history(p.files[i], p.lines[i]))
		h.origins[key] = o
	}
	return o
}

type seen struct {
	line          *packageLine
	name, version string
}

func (h *host) judge(p part, i int, g *group, id ID, b binary, c *comparison, w *origin.World, build origin.Package) {
	here, _ := claim(p.files[i], p.lines[i], id, c)
	if here.State != origin.Clean {
		return // another range of the CVE says more
	}
	others, by := h.elsewhere(p, i, id, c)
	h.elsewhereSays(p, i, g, id, b, w.Judge(build, p.from[i], here, others), others, by)
}

// elsewhereSays writes down what another release says about a build, or that nobody can
// say anything.
func (h *host) elsewhereSays(p part, i int, g *group, id ID, b binary, a origin.Answer, others []origin.Claim, by []statement) {
	why := a.Why
	if a.By >= 0 {
		verb := " decides"
		if a.State == origin.Undetermined {
			verb = " has no answer"
		}
		why += ". The row for " + origin.Title(h.facts.OS.ID, others[a.By].Release.Name) + verb
	}
	evidence := h.packageEvidence(p.installed, b)
	if b.fact.Vendor != "" {
		evidence = append(evidence, model.FactValue{Path: "pkg." + b.name + ".vendor", Value: b.fact.Vendor})
	}
	switch a.State {
	case origin.Clean:
		if a.By >= 0 {
			// The row of the host says "not affected" for the wrong reason, or
			// "affected". Whoever asks later is shown the one that decided.
			s := by[a.By]
			x := &hit{file: s.file, pkg: s.about(p.installed), line: s.line, g: s.line.clean(id, others[a.By].Bound), bin: b, note: strings.TrimPrefix(why, ". ")}
			h.r.elsewhere[id] = append(h.r.elsewhere[id], x)
		}
	case origin.Affected:
		x := &hit{file: by[a.By].file, pkg: by[a.By].about(p.installed), line: by[a.By].line, g: by[a.By].g, bin: b, evidence: evidence, note: why}
		if p.kernel {
			x.waits = kernels.Note(h.facts, b.name, p.images)
			if h.after != nil && h.after.isClean(id) {
				x.waits = kernels.Waiting(h.next)
			}
		}
		h.r.affected[id] = append(h.r.affected[id], x)
	case origin.Undetermined:
		if p.kernel && !a.One {
			// A kernel has thousands of rows. One line says it for all of them.
			h.notChecked(b.name, why)
			h.r.open[id] = true
			return
		}
		x := &hit{file: p.files[i], pkg: p.installed, line: p.lines[i], g: g, bin: b, evidence: evidence, note: why + ", so this data does not say whether it has the fix", doubt: true}
		h.r.undecided[id] = append(h.r.undecided[id], x)
	}
}

// statement is where a claim stands.
type statement struct {
	file *table
	line *packageLine
	g    *group
	pkg  *installed // the binary package that the line is about, nil when it is the one that is asked for
}

// about is the package that a finding names as the one of the line.
func (s statement) about(p *installed) *installed {
	if s.pkg != nil {
		return s.pkg
	}
	return p
}

// elsewhere returns what the rows of all other releases say about one CVE and
// one build.
func (h *host) elsewhere(p part, i int, id ID, c *comparison) (others []origin.Claim, by []statement) {
	if b := c.list[0]; b.unported(h.eco) != b {
		c = single(p.files[i], b.unported(h.eco))
	}
	for _, l := range h.everywhere(p.installed).lines {
		if l.line != p.lines[i] && len(l.line.groupsOf(id)) > 0 {
			one, g := claim(l.file, l.line, id, c)
			others, by = append(others, one), append(by, statement{file: l.file, line: l.line, g: g})
		}
	}
	return h.ownElsewhere(p, i, id, c.list[0], others, by)
}

// fromElsewhere reports whether a build was made for another release than the
// one a line is about, or by another vendor. A build of an older release that was
// kept is one of these: a flaw can be younger than it is.
func (h *host) fromElsewhere(p part, i int, b binary) bool {
	if b.noEpoch {
		return false
	}
	o := h.seenFrom(p, i, b, h.world(p.installed), h.build(p.installed, b))
	return o.Kind == origin.Elsewhere || o.Kind == origin.Foreign || o.Kept() != ""
}

// KeptNote ends the note of a finding about a deb of an older release. What the
// rows of the host say about its own builds need not hold for it.
const KeptNote = " and was kept. The row is about the packages of the release of the host, and a flaw can be younger than this build"

// vendorNote says about an affected build that another vendor made it, or that an
// older release has. The rows of the distribution are about its own packages.
func (h *host) vendorNote(p part, i int, b binary) string {
	o := h.seenFrom(p, i, b, h.world(p.installed), h.build(p.installed, b))
	if from := o.Kept(); from != "" && h.eco == model.EcosystemDeb && !p.kernel {
		return b.name + " " + b.installed() + " is from " + origin.Title(h.facts.OS.ID, from) + KeptNote
	}
	if o.Kind != origin.Foreign {
		return ""
	}
	return b.name + " " + b.installed() + " " + o.Why + ". The row for " + origin.Title(h.facts.OS.ID, p.files[i].File.Entry.Release) + " is about its own packages"
}

// answeredElsewhere reports whether another release answers for a build that a
// row calls affected: the build is from there, and the row of that release says
// that it has the fix, or nobody can say. For a build of another vendor the
// answer can only be that nobody knows.
func (h *host) answeredElsewhere(p part, i int, g *group, id ID, b binary) bool {
	c := single(p.files[i], b)
	here, _ := claim(p.files[i], p.lines[i], id, c)
	if here.State != origin.Affected {
		return false
	}
	others, by := h.elsewhere(p, i, id, c)
	a := h.world(p.installed).Judge(h.build(p.installed, b), p.from[i], here, others)
	if a.State == origin.Affected && a.By < 0 {
		return false
	}
	h.elsewhereSays(p, i, g, id, b, a, others, by)
	return true
}

// single compares one build alone.
func single(t *table, b binary) *comparison {
	c := &comparison{scheme: t.File.ecosystem.Scheme(), list: []binary{b}}
	if b.noEpoch {
		c.partial = &c.list[0]
	} else {
		c.low, c.high = &c.list[0], &c.list[0]
	}
	return c
}

// Known returns what the feeds tell about the versions of a source package that
// the releases of a distribution have published.
func (d *Data) Known(distro, source string) []origin.Release {
	var out []origin.Release
	for _, t := range d.tablesOf(distro) {
		for _, line := range t.at(lineKey(source, false)) {
			if len(line.published) > 0 {
				out = append(out, history(t, line))
			}
		}
	}
	return out
}

// Claims returns what the rows of every release of a distribution say about a
// CVE and an installed build, in ascending order of the releases.
func (d *Data) Claims(id, distro string, p origin.Package, module string) []origin.Claim {
	cve, ok := ParseCVE(id)
	if !ok {
		return nil
	}
	var out []origin.Claim
	for _, t := range d.tablesOf(distro) {
		for _, line := range t.at(lineKey(p.Source, false)) {
			if line.module != module {
				continue
			}
			if len(line.groupsOf(cve)) == 0 {
				continue
			}
			one, g := claim(t, line, cve, single(t, binary{name: p.Name, version: origin.WithoutBackport(p.Version)}))
			if g == nil {
				g = &group{fixed: one.Bound}
			}
			x := hit{file: t, pkg: &installed{name: p.Source, module: module}, line: line, g: g}
			one.Row = x.row(cve)
			out = append(out, one)
		}
	}
	return out
}

// tablesOf returns the rows files of a distribution, the older release first.
func (d *Data) tablesOf(distro string) []*table {
	if d == nil {
		return nil
	}
	return d.byDistro[distro]
}

func sortReleases(list []*table) {
	slices.SortStableFunc(list, func(a, b *table) int {
		x, y := a.File.Entry.Release, b.File.Entry.Release
		switch {
		case origin.Later(x, y):
			return 1
		case origin.Later(y, x):
			return -1
		}
		return len(x) - len(y)
	})
}
