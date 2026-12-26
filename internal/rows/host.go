package rows

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/origin"
	"provaset/internal/vercmp"
)

// HostResult is what the feed data says about one host.
type HostResult struct {
	// Files names the rows files that were used, the most specific release
	// first. Empty when there is no row data for the release.
	Files []string
	// NotChecked lists installed packages that could not be compared with
	// rows, and why. Their CVEs are neither affected nor clean.
	NotChecked []model.NotChecked
	// Incomplete says in sentences what is missing from the answer.
	Incomplete []string
	// Packages is the number of installed source packages that were looked
	// up.
	Packages int

	affected   map[ID][]*hit
	undecided  map[ID][]*hit // the feed names the package and gives no answer
	clean      map[ID]bool
	open       map[ID]bool // of a kernel in NotChecked: neither affected nor clean
	withoutRow map[ID]bool // no statement here, an affected row elsewhere
	// answered holds the lines that were compared in full, by source package.
	answered map[string][]*packageLine
	// looked holds every installed package that was compared, by lineKey, with
	// its lines, one entry for the builds of each release, and uncompared the
	// packages that could not be, with the reason, by the name of the binary and
	// of the source package. Answer reads both.
	looked     map[string][]*looked
	uncompared map[string]string
	// elsewhere holds the rows of other releases that say about a build that
	// it does not have a CVE. They decide in place of the row of the host.
	elsewhere map[ID][]*hit
	// present has the name of every installed binary and source package.
	present map[string]bool
	facts   *model.Facts
	data    *Data
}

// looked is an installed package next to what the files say about it.
type looked struct {
	part
	comp *comparison // nil when there is no line or a version cannot be compared
}

// hit is one statement "affected" or "undetermined" about one installed
// package. All CVEs of a group share it.
type hit struct {
	file *table
	pkg  *installed
	line *packageLine
	g    *group
	bin  binary // the build with the lowest version
	note string
	// doubt is true for a statement that the feed does make, about builds of
	// its release, when this build is none of them.
	doubt bool
	// evidence is shared by all findings of the package.
	evidence []model.FactValue
}

// binary is one installed binary package.
type binary struct {
	name    string
	version string // the version rows are compared with
	// backport is the version as it is installed, when version is the one that
	// a package from backports was made of.
	backport string
	fact     model.PkgFact
	// noEpoch is true for the source version of an rpm that is known without
	// its epoch. The name of a source rpm does not have it.
	noEpoch bool
}

// installed is the version for a reader.
func (b *binary) installed() string {
	if b.backport != "" {
		return b.backport
	}
	return b.version
}

// theRunningKernel stands in NotChecked for a kernel that runs and belongs to no
// installed package.
const theRunningKernel = "running kernel"

// installed is a source package, or a binary one for files that name binary
// packages, with everything installed from it.
type installed struct {
	name   string
	module string
	// source is the source package. It differs from name when lines about
	// binary packages are looked up.
	source string
	// binary is true for a binary package that is looked up in a file whose
	// other lines are about source packages.
	binary   bool
	binaries []binary
	kernel   bool
	images   int // kernel images that are installed
	// unsure is true for the package of the running kernel when it is not
	// known which build of it runs. The build on disk can prove that the host
	// is affected, because an older one is too, and never that it is not.
	unsure bool
}

// moduleBuild matches the release of an rpm built for a module stream.
var moduleBuild = regexp.MustCompile(`\.module[+_]`)

// Host decides every row for the packages of one host. It returns a result
// also when there is no data for the platform: Incomplete then says so.
//
// facts must hold os and pkg, or list them as unknown. The kernel fact is
// used when it is there.
func (d *Data) Host(facts *model.Facts) *HostResult {
	r := &HostResult{affected: map[ID][]*hit{}, undecided: map[ID][]*hit{}, clean: map[ID]bool{}, open: map[ID]bool{}, withoutRow: map[ID]bool{}, answered: map[string][]*packageLine{},
		looked: map[string][]*looked{}, uncompared: map[string]string{}, present: map[string]bool{}, elsewhere: map[ID][]*hit{}, facts: facts, data: d}
	os := facts.OS
	if os == nil || facts.Pkg == nil {
		what := "the distribution"
		if os != nil {
			what = "the list of installed packages"
		}
		r.Incomplete = append(r.Incomplete, "rows were not checked: "+what+" is unknown")
		return r
	}
	tables := d.tablesFor(os)
	for _, l := range d.missingFor(os) {
		r.Incomplete = append(r.Incomplete, fmt.Sprintf("the row data file %s is not usable: %s", l.Entry.Path, l.Reason))
	}
	if caveat := kernels.Caveat(facts); caveat != "" {
		r.Incomplete = append(r.Incomplete, caveat)
	}
	others := d.tablesOf(os.ID)
	if len(tables) == 0 {
		r.Incomplete = append(r.Incomplete, "there is no row data for "+platform(os)+": only single detections were checked")
		if len(others) == 0 {
			return r
		}
	}
	for _, t := range tables {
		e := t.File.Entry
		r.Files = append(r.Files, e.Path)
		if t.Status != model.BundleCurrent {
			r.Incomplete = append(r.Incomplete, fmt.Sprintf("the row data of %s %s is from %s, because the newer file was refused: %s", e.Distro, e.Release, since(e.FeedTime), t.Reason))
		}
		if t.nameless > 0 {
			r.Incomplete = append(r.Incomplete, fmt.Sprintf("%d line(s) of %s could not be read and do not name their package", t.nameless, e.Path))
		}
	}
	if len(tables) > 0 && !d.Complete(os) {
		r.Incomplete = append(r.Incomplete, "the feed was not read in full for "+platform(os)+": a CVE without a row may still affect the host")
	}

	for name, fact := range facts.Pkg {
		source, _ := kernels.Alias(fact.EffectiveSource(name), "")
		r.present[name], r.present[source] = true, true
	}
	h := host{r: r, d: d, facts: facts, tables: tables, eco: others[0].File.ecosystem, worlds: map[string]*world{}, origins: map[seen]origin.Origin{}}
	list := h.list()
	for _, p := range list {
		if !p.binary && len(tables) > 0 {
			r.Packages++
		}
		h.decide(p)
	}
	if len(tables) > 0 {
		for _, p := range list {
			h.count(d.known[p.name], p)
		}
	}
	for id := range r.withoutRow {
		if len(r.affected[id]) > 0 || len(r.undecided[id]) > 0 || r.clean[id] {
			delete(r.withoutRow, id)
		}
	}
	slices.SortFunc(r.NotChecked, func(a, b model.NotChecked) int { return strings.Compare(a.Package, b.Package) })
	// The running kernel without a package has a sentence of its own.
	n := 0
	for _, c := range r.NotChecked {
		if c.Package != theRunningKernel {
			n++
		}
	}
	if n > 0 {
		r.Incomplete = append(r.Incomplete, fmt.Sprintf("%d installed package(s) could not be compared with the row data", n))
	}
	return r
}

type host struct {
	r      *HostResult
	d      *Data
	facts  *model.Facts
	tables []*table // of the release of the host
	eco    model.Ecosystem

	worlds  map[string]*world
	origins map[seen]origin.Origin
}

// relevant reports whether any feed says something about a package. A
// package nobody has rows for needs no remark that it was not compared.
func (h *host) relevant(name string) bool {
	if len(h.d.known[name]) > 0 {
		return true
	}
	for _, t := range h.tables {
		if _, bad := t.skipped[name]; bad || len(t.File.packages[name]) > 0 {
			return true
		}
	}
	return false
}

func (h *host) notChecked(name, why string) {
	h.r.leaveOpen(name, why)
	for _, n := range h.r.NotChecked {
		if n.Package == name && n.Reason == why {
			return
		}
	}
	h.r.NotChecked = append(h.r.NotChecked, model.NotChecked{Package: name, Reason: clip(why, 400)})
}

// list groups the installed packages the way the files name them. Files of
// one release have one package manager. They could differ in package_kind,
// so both names of a package are looked at when a file needs them.
func (h *host) list() []*installed {
	eco := h.eco
	kinds := map[model.PackageKind]bool{}
	for _, t := range h.tables {
		kinds[t.File.packageKind] = true
	}
	if len(kinds) == 0 {
		kinds[model.PackageSource] = true // builds of another release only
	}
	byKey := map[string]*installed{}
	add := func(name, module string, b binary, kernel, isBinary bool) {
		key := lineKey(name, isBinary) + "\x00" + module
		p := byKey[key]
		if p == nil {
			source, _ := kernels.Alias(b.fact.EffectiveSource(b.name), "")
			p = &installed{name: name, module: module, source: source, binary: isBinary}
			byKey[key] = p
		}
		p.kernel = p.kernel || kernel
		p.binaries = append(p.binaries, b)
	}
	anyKernel := false // also one that is not compared
	for name, fact := range h.facts.Pkg {
		if fact.Manager != "" && fact.Manager != eco.Manager() {
			continue
		}
		anyKernel = anyKernel || kernels.IsImage(eco, name)
		module := fact.Module
		source, version := kernels.Alias(fact.EffectiveSource(name), fact.EffectiveSourceVersion())
		why := ""
		switch {
		case eco == model.EcosystemRPM && module == "" && moduleBuild.MatchString(fact.Version):
			why = "it is a module build and its module stream is not known: each stream has its own fixed versions"
		}
		if why != "" {
			if (h.relevant(source) || h.relevant(name)) && (!kernels.IsSource(eco, source) || kernels.IsImage(eco, name)) {
				h.notChecked(name, why)
			}
			continue
		}
		if kinds[model.PackageBinary] {
			add(name, module, binary{name: name, version: fact.Version, fact: fact}, false, false)
		}
		if kinds[model.PackageSource] {
			h.nameInFiles(name, source)
			// A tool from the source of the kernel does not count, as in the
			// rows of the source.
			if image := kernels.IsImage(eco, name); h.hasBinaryLine(name) && (image || !kernels.IsSource(eco, source)) {
				add(name, module, binary{name: name, version: fact.Version, fact: fact}, image, true)
			}
			noEpoch := eco == model.EcosystemRPM && fact.SourceVersion != "" && !strings.Contains(version, ":")
			add(source, module, binary{name: name, version: version, fact: fact, noEpoch: noEpoch}, kernels.IsSource(eco, source) || kernels.IsImage(eco, name), false)
		}
	}
	out := make([]*installed, 0, len(byKey))
	for _, p := range byKey {
		if p.kernel {
			modules := ""
			for _, b := range p.binaries {
				if kernels.IsModules(eco, b.name) && (modules == "" || b.name < modules) {
					modules = b.name
				}
			}
			p.binaries = slices.DeleteFunc(p.binaries, func(b binary) bool { return !kernels.IsImage(eco, b.name) })
			p.images = len(p.binaries)
			if p.images == 0 {
				// Headers or tools, as in a container: no kernel to be
				// affected. Modules are there for a kernel.
				if modules != "" && h.relevant(p.name) {
					h.notChecked(p.name, "modules of this kernel are installed ("+modules+") and no package that is known to hold the kernel itself")
				}
				continue
			}
		}
		slices.SortFunc(p.binaries, func(a, b binary) int { return strings.Compare(a.name, b.name) })
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *installed) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return cmp.Or(strings.Compare(a.module, b.module), compareBool(a.binary, b.binary))
	})
	if !anyKernel {
		return out
	}
	return h.runningKernel(out)
}

// runningKernel narrows the kernels to the one that runs, when the kernel
// fact says which. A fixed kernel on disk does not make an old running one
// fixed, and an old one that is still on disk does no harm.
//
// When the kernel that runs is none of the installed ones, or one that is not
// compared, no kernel is left: what is on disk says nothing about it. The host
// then has an entry in NotChecked and never a list of clean CVEs.
func (h *host) runningKernel(list []*installed) []*installed {
	now := kernels.Which(h.facts)
	if now.State == kernels.NotKnown {
		return list
	}
	found := false
	out := list[:0]
	for _, p := range list {
		if !p.kernel {
			out = append(out, p)
			continue
		}
		for _, b := range p.binaries {
			if b.name != now.Package {
				continue
			}
			if now.State == kernels.Known {
				b.version = now.Version
				b.fact.Version, b.fact.SourceVersion, b.noEpoch = now.Version, "", false
			}
			p.images, p.binaries, p.unsure = 1, []binary{b}, now.State == kernels.KnownPackage
			out, found = append(out, p), true
			break
		}
	}
	switch {
	case now.State == kernels.Foreign:
		h.notChecked(theRunningKernel, kernels.ForeignNote(now))
		h.r.Incomplete = append(h.r.Incomplete, "the kernel that runs was not checked, because it cannot be matched to an installed package")
	case !found && !slices.ContainsFunc(h.r.NotChecked, func(n model.NotChecked) bool { return n.Package == now.Package }):
		h.notChecked(now.Package, "it holds the kernel that runs and cannot be compared with the rows of a kernel")
	}
	return out
}

// linesFor returns the lines about a package in the files of a release, the most
// specific one first. release is a VERSION_ID.
func (h *host) linesFor(p *installed, release string) (lines []*packageLine, files []*table) {
	tables := h.tables
	if release != h.facts.OS.VersionID {
		tables = h.d.tablesFor(&model.OSFact{ID: h.facts.OS.ID, VersionID: release})
	}
	for _, t := range tables {
		for _, line := range t.File.packages[lineKey(p.name, p.binary)] {
			if line.module == p.module {
				lines, files = append(lines, line), append(files, t)
			}
		}
	}
	return lines, files
}

// skipped reports whether the line of a package was left out as unusable. The
// host has a remark about it then.
func (h *host) skipped(name string) bool {
	return slices.ContainsFunc(h.tables, func(t *table) bool { _, bad := t.skipped[name]; return bad })
}

// hasBinaryLine reports whether a file of any release has a line about a binary
// package.
func (h *host) hasBinaryLine(name string) bool {
	return slices.ContainsFunc(h.d.tablesOf(h.facts.OS.ID), func(t *table) bool { return len(t.File.packages[lineKey(name, true)]) > 0 })
}

// nameInFiles notes a binary package whose line was not usable. The line of
// its source package is looked at in decide.
func (h *host) nameInFiles(name, source string) {
	for _, t := range h.tables {
		if why, bad := t.skipped[name]; bad && name != source {
			h.notChecked(name, "its line in "+t.File.Entry.Path+" was not usable: "+why)
		}
	}
}

func (h *host) decide(p *installed) {
	for _, t := range h.tables {
		if why, bad := t.skipped[p.name]; bad {
			h.notChecked(p.name, "its line in "+t.File.Entry.Path+" was not usable: "+why)
		}
	}
	all := h.parts(p)
	key := lineKey(p.name, p.binary)
	for _, x := range all {
		h.r.looked[key] = append(h.r.looked[key], &looked{part: x})
	}
	if len(all) == 1 && len(all[0].lines) == 0 {
		// A feed that says nothing about a program knows no flaw in it. That
		// cannot be true of a kernel. Its source package is what the rows name:
		// a line about the binary one is rare, and other releases may have it.
		if p.kernel && !p.binary && !h.skipped(p.name) && len(h.tables) > 0 {
			for _, b := range p.binaries {
				h.notChecked(b.name, "the feed of the release has no rows for the kernel "+p.name)
			}
		}
		return
	}
	list := h.r.looked[key]
	for _, x := range list[len(list)-len(all):] {
		if len(x.lines) > 0 {
			h.decidePart(x)
		}
	}
}

func (h *host) decidePart(x *looked) {
	p := x.part
	lines, files := p.lines, p.files
	c, err := compare(h.eco.Scheme(), p.binaries)
	if err != nil {
		h.notChecked(p.name, err.Error())
		return
	}
	x.comp = c
	if p.kernel && h.othersKernel(p) {
		return
	}
	evidence := map[string][]model.FactValue{} // by binary package, shared by its findings
	// said holds the ids a more specific release has decided. It is only
	// needed when there is more than one.
	var said map[ID]bool
	if len(lines) > 1 {
		said = map[ID]bool{}
	}
	full := true
	unsure := false // a fix is on disk, and nobody knows whether it runs
	next := h.afterRestart(p)
	for i, line := range lines {
		state := map[ID]bool{} // ranges: affected in any of them
		for j := range line.groups {
			g := &line.groups[j]
			if len(g.ids) == 0 {
				continue
			}
			if g.kind == groupUndetermined {
				h.undecided(p.installed, c, files[i], line, g, said)
				continue
			}
			bin, affected, err := c.affected(g)
			if err != nil {
				h.notChecked(p.name, err.Error())
				full = false
				continue
			}
			if !affected && p.unsure && g.kind != groupNotAffected {
				unsure = true
				continue
			}
			var x, ends *hit // ends is x with the note that a restart ends the finding
			if affected {
				if evidence[bin.name] == nil {
					evidence[bin.name] = h.packageEvidence(p.installed, *bin)
				}
				x = &hit{file: files[i], pkg: p.installed, line: line, g: g, bin: *bin, evidence: evidence[bin.name], note: h.note(p.installed, *bin, c, g)}
				if x.note == "" && p.why != "" {
					x.note = bin.name + " " + bin.installed() + " " + p.why
				}
				if x.note == "" {
					x.note = h.vendorNote(p, i, *bin)
				}
				if next != nil {
					y := *x
					y.note = kernels.FixedAndWaits + ": " + next.installed()
					ends = &y
				}
			} else {
				h.doubt(p, i, g, said)
			}
			newer := affected && h.fromElsewhere(p, i, *bin)
			for _, id := range g.ids {
				if said[id] {
					continue
				}
				if newer && h.answeredElsewhere(p, i, g, id, *bin) {
					h.r.clean[id] = true
					continue
				}
				if g.kind == groupRange {
					if affected && !state[id] {
						state[id] = true
						h.r.affected[id] = append(h.r.affected[id], x)
					} else if !affected {
						state[id] = state[id] || false
					}
					continue
				}
				switch {
				case affected && ends != nil && h.cleanHere(p, *next, id):
					h.r.affected[id] = append(h.r.affected[id], ends)
				case affected:
					h.r.affected[id] = append(h.r.affected[id], x)
				default:
					h.r.clean[id] = true
				}
			}
		}
		for id, hit := range state {
			if !hit {
				h.r.clean[id] = true
			}
		}
		if said != nil {
			for _, id := range line.all {
				said[id] = true
			}
		}
	}
	if full && !unsure && !p.binary { // a line about one binary package does not speak for its source
		h.r.answered[p.name] = append(h.r.answered[p.name], lines...)
	}
	if unsure {
		h.notChecked(p.binaries[0].name, kernels.BuildNote(kernels.Which(h.facts)))
	}
}

// afterRestart returns the kernel that a machine starts next when it was upgraded
// and still runs the one of an older release. That is the newest one, and nil when
// it is not of the release: its rows then say nothing about it.
func (h *host) afterRestart(p part) *binary {
	now := kernels.Which(h.facts)
	if !p.kernel || p.why == "" || now.State != kernels.Known || h.facts.Kernel.NewerInstalled == nil || !*h.facts.Kernel.NewerInstalled {
		return nil
	}
	var next *binary
	for name, fact := range h.facts.Pkg {
		source, version := kernels.Alias(fact.EffectiveSource(name), fact.EffectiveSourceVersion())
		if source != p.name || !kernels.IsImage(h.eco, name) {
			continue
		}
		if next != nil {
			if lower, err := less(h.eco.Scheme(), next.version, version); err != nil || !lower {
				continue
			}
		}
		next = &binary{name: name, version: version, fact: fact}
	}
	if want := kernels.Series(h.facts.OS.ID, h.facts.OS.VersionID, p.name); next == nil || want == "" || kernels.UpstreamSeries(next.version) != want {
		return nil
	}
	return next
}

// cleanHere reports whether the rows for the release of the host say that a build
// does not have a CVE.
func (h *host) cleanHere(p part, b binary, id ID) bool {
	for i, t := range p.files {
		if p.from[i] == h.facts.OS.VersionID && len(p.lines[i].groupsOf(id)) > 0 {
			c, _ := claim(t, p.lines[i], id, single(t, b))
			return c.State == origin.Clean
		}
	}
	return false
}

// othersKernel reports whether the kernel of a part is one that another vendor has
// built. The rows of the distribution are about another kernel then, those that
// say "affected" as well. One entry says so in place of thousands of CVEs.
func (h *host) othersKernel(p part) bool {
	if len(p.lines) == 0 {
		return false
	}
	var others []binary
	for _, b := range p.binaries {
		if o := h.seenFrom(p, 0, b, h.world(p.installed), h.build(p.installed, b)); o.Kind == origin.Foreign {
			h.notChecked(b.name, b.name+" "+b.installed()+" "+o.Why+". The rows of "+origin.Title(h.facts.OS.ID, "")+" say nothing about it")
			others = append(others, b)
		}
	}
	if len(others) != len(p.binaries) {
		return false
	}
	for _, line := range p.lines {
		for _, id := range line.all {
			h.r.open[id] = true
		}
	}
	return true
}

// undecided notes the CVEs about which the feed names the package and gives no
// answer.
func (h *host) undecided(p *installed, c *comparison, t *table, line *packageLine, g *group, said map[ID]bool) {
	bin := c.any()
	x := &hit{file: t, pkg: p, line: line, g: g, bin: *bin, evidence: h.packageEvidence(p, *bin)}
	for _, id := range g.ids {
		if !said[id] {
			h.r.undecided[id] = append(h.r.undecided[id], x)
		}
	}
}

// count notes the CVEs that rows of another release name for the package and
// that this release has no row for.
func (h *host) count(known []ID, p *installed) {
	if len(known) == 0 || p.binary {
		return
	}
	for _, t := range h.tables {
		if t.File.packageKind != model.PackageSource {
			return
		}
		if _, bad := t.skipped[p.name]; bad {
			return // it is in NotChecked
		}
	}
	lines, _ := h.linesFor(p, h.facts.OS.VersionID)
	pos := make([]int, len(lines))
	for _, id := range known {
		found := false
		for i, line := range lines {
			for pos[i] < len(line.all) && line.all[pos[i]] < id {
				pos[i]++
			}
			found = found || pos[i] < len(line.all) && line.all[pos[i]] == id
		}
		if !found {
			h.r.withoutRow[id] = true
		}
	}
}

func (h *host) packageEvidence(p *installed, b binary) []model.FactValue {
	out := []model.FactValue{
		{Path: "os.id", Value: h.facts.OS.ID},
		{Path: "os.version_id", Value: h.facts.OS.VersionID},
		{Path: "pkg." + b.name + ".version", Value: b.fact.Version},
		{Path: "pkg." + b.name + ".source", Value: b.fact.EffectiveSource(b.name)},
	}
	if v := b.fact.SourceVersion; v != "" && v != b.fact.Version {
		out = append(out, model.FactValue{Path: "pkg." + b.name + ".source_version", Value: v})
	}
	if p.module != "" {
		out = append(out, model.FactValue{Path: "pkg." + b.name + ".module", Value: p.module})
	}
	if k := h.facts.Kernel; p.kernel && k != nil && k.Release != "" {
		out = append(out, model.FactValue{Path: "kernel.release", Value: k.Release})
	}
	return out
}

// note says what a reader has to know about a hit beyond its versions.
func (h *host) note(p *installed, b binary, c *comparison, g *group) string {
	if p.kernel {
		return kernels.Note(h.facts, b.name, p.images, g.fixed, vercmp.Compare)
	}
	if withheld, _ := origin.Withheld(b.version, g.fixed); withheld && g.kind == groupSubscription {
		if below, err := less(c.scheme, b.version, g.fixed); err == nil && !below {
			return b.name + " " + b.version + " is from the archive for everybody, for which the feed knows no fix. That its number is above " + g.fixed + " says nothing"
		}
	}
	if g.fixed == "" || c.high == nil || c.high.name == b.name {
		return ""
	}
	// Other packages of the same source have the fix: this one may be left
	// over from an older release, or the upgrade stopped half-way.
	if below, err := less(c.scheme, c.high.version, g.fixed); err == nil && !below {
		return fmt.Sprintf("%s has the fix and %s, built from the same source, does not. The upgrade may be incomplete, or %s may be left over from an older release", c.high.name, b.name, b.name)
	}
	return ""
}

// comparison compares the installed builds of one source package with the
// versions of its rows.
type comparison struct {
	scheme string
	list   []binary
	// low and high are the lowest and the highest build. Nil when every
	// build is in partial.
	low, high *binary
	// partial is the lowest build of an rpm whose source version is known
	// without its epoch.
	partial *binary
}

func compare(scheme string, list []binary) (*comparison, error) {
	c := &comparison{scheme: scheme, list: list}
	for i := range list {
		b := &list[i]
		if _, err := vercmp.Compare(scheme, b.version, b.version); err != nil {
			return nil, fmt.Errorf("the installed version of %s cannot be compared: %w", b.name, err)
		}
		if b.noEpoch {
			c.partial = c.pick(c.partial, b, -1)
			continue
		}
		c.low, c.high = c.pick(c.low, b, -1), c.pick(c.high, b, 1)
	}
	return c, nil
}

func (c *comparison) any() *binary {
	if c.low != nil {
		return c.low
	}
	return c.partial
}

// pick returns b when it sorts on the wanted side of have. Versions that get
// here were parsed before, so comparing them cannot fail.
func (c *comparison) pick(have, b *binary, side int) *binary {
	if have == nil {
		return b
	}
	if n, _ := vercmp.Compare(c.scheme, b.version, have.version); n == side {
		return b
	}
	return have
}

// affected decides one statement and returns the build that is affected.
func (c *comparison) affected(g *group) (*binary, bool, error) {
	switch g.kind {
	case groupUnfixed:
		return c.any(), true, nil
	case groupNotAffected:
		return c.any(), false, nil
	case groupSubscription:
		// The feed lists the versions below the one for subscribers. A build that
		// everybody gets does not have the fix either when its number is higher.
		for i := range c.list {
			if withheld, same := origin.Withheld(c.list[i].version, g.fixed); withheld && same {
				return &c.list[i], true, nil
			}
		}
	}
	if g.introduced != "" {
		return c.within(g)
	}
	return c.below(g.fixed)
}

// within decides a range. Every build is looked at: the lowest one may lie
// below the range and the next one in it.
func (c *comparison) within(g *group) (*binary, bool, error) {
	for i := range c.list {
		one := comparison{scheme: c.scheme, low: &c.list[i]}
		if c.list[i].noEpoch {
			one = comparison{scheme: c.scheme, partial: &c.list[i]}
		}
		if _, before, err := one.below(g.introduced); err != nil {
			return &c.list[i], false, err
		} else if before {
			continue
		}
		if g.fixed == "" {
			return &c.list[i], true, nil
		}
		if _, in, err := one.below(g.fixed); err != nil || in {
			return &c.list[i], in, err
		}
	}
	return c.any(), false, nil
}

// below reports whether an installed build is below the bound, and which.
//
// The epoch of a package does not go down. So a build without a known epoch
// that sorts below the bound when it is given the epoch of the bound really is
// below it. Nothing follows from the opposite, unless another build of the
// same source shows that the fix is installed.
func (c *comparison) below(bound string) (*binary, bool, error) {
	if c.low != nil {
		if lower, err := less(c.scheme, c.low.version, bound); err != nil || lower {
			return c.low, lower, err
		}
	}
	if c.partial == nil {
		return c.low, false, nil
	}
	epoch, _, ok := strings.Cut(bound, ":")
	zero := !ok || strings.Trim(epoch, "0") == ""
	version := c.partial.version
	if !zero {
		version = epoch + ":" + version
	}
	if lower, err := less(c.scheme, version, bound); err != nil || lower {
		return c.partial, lower, err
	}
	if c.low != nil || zero {
		return c.partial, false, nil
	}
	return c.partial, false, fmt.Errorf("%s was built from source version %s, whose epoch is not known, so it cannot be compared with every fixed version", c.partial.name, c.partial.version)
}
