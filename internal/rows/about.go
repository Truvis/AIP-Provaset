package rows

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Asker answers questions about single CVEs on one host. A host result names
// what is affected. Somebody who follows findings from scan to scan has to know
// more about those that are not named any more: is the fix installed, is the
// package gone, did the feed take its statement back, or does nobody know?
//
// It is not safe for concurrent use.
type Asker struct {
	d     *Data
	r     *HostResult
	facts *model.Facts
	idx   *model.Index

	tables    []*table
	installed map[string]bool // "name\x00module" of binary and of source packages
	names     map[string]bool // the same without the module
	// Both are made when they are first needed: the lines of the files for the
	// release by CVE, and every CVE of every file.
	lines    map[ID][]fileLine
	anywhere map[ID]bool
}

type fileLine struct {
	*packageLine
	in *table
}

// About is the answer to one question.
type About struct {
	// Finding has the verdict not_affected or not_applicable. Nil means that
	// the host was not checked for the CVE, or not in full: Reason says why.
	Finding *model.Finding
	// Withdrawn is true when the content does not name the CVE any more, or
	// took back what it said about it.
	Withdrawn bool
	Reason    string
}

// Ask makes an Asker for a result of Host. idx may be nil. It returns nil when
// the content has no feed data.
func (d *Data) Ask(r *HostResult, facts *model.Facts, idx *model.Index) *Asker {
	if d == nil || r == nil {
		return nil
	}
	a := &Asker{d: d, r: r, facts: facts, idx: idx, tables: d.tablesFor(facts.OS), installed: map[string]bool{}, names: map[string]bool{}}
	add := func(name, module string) { a.installed[name+"\x00"+module], a.names[name] = true, true }
	for name, fact := range facts.Pkg {
		eco := a.ecosystem()
		source, _ := kernels.Alias(fact.EffectiveSource(name), "")
		// Headers and tools do not make a host have a kernel.
		if kernels.IsSource(eco, source) && !kernels.IsImage(eco, name) {
			continue
		}
		add(name, fact.Module)
		add(source, fact.Module)
	}
	return a
}

func (a *Asker) ecosystem() model.Ecosystem {
	if len(a.tables) == 0 {
		return ""
	}
	return a.tables[0].File.ecosystem
}

// Files names the rows files that were used, with the digest of the copy in
// use.
func (a *Asker) Files() map[string]string {
	out := map[string]string{}
	if a == nil {
		return out
	}
	for _, t := range a.tables {
		out[t.File.Entry.Path] = t.File.Entry.SHA256
	}
	return out
}

// About says what became of a CVE that Host does not call affected. packages
// are the binary or source packages that the earlier finding named. When one of
// them could not be compared, nothing is known about the finding.
func (a *Asker) About(id string, packages ...string) About {
	if id == model.PlatformEOLID {
		return a.support()
	}
	c, ok := ParseCVE(id)
	if !ok {
		return About{Reason: "the version data has no entry with this id"}
	}
	if len(a.tables) == 0 || a.facts.Pkg == nil {
		reason := "there is no version data for this release"
		if len(a.r.Incomplete) > 0 {
			reason = a.r.Incomplete[0]
		}
		return About{Reason: reason}
	}
	if len(a.r.affected[c])+len(a.r.undecided[c]) > 0 {
		return About{Reason: "the version data names the CVE, and another result was used"}
	}
	if missing := a.d.missingFor(a.facts.OS); len(missing) > 0 {
		return About{Reason: "the row data file " + missing[0].Entry.Path + " is not usable"}
	}
	if a.takenBack(id, packages) {
		return About{Withdrawn: true}
	}
	if why := a.doubt(c, packages); why != "" {
		return About{Reason: why}
	}
	if a.r.isClean(c) {
		return About{Finding: a.clear(c, id, packages)}
	}
	// No row was compared with an installed package.
	named := false
	for _, line := range a.linesWith(c) {
		if a.installed[line.name+"\x00"+line.module] {
			return About{Reason: "the version data for " + line.name + " could not be used for the installed build"}
		}
		named = true
	}
	os := platform(a.facts.OS)
	switch {
	case named && !a.stillThere(packages):
		f := answer(id, model.VerdictNotApplicable)
		f.Normalize()
		return About{Finding: f}
	case !a.d.Complete(a.facts.OS):
		return About{Reason: "the feed was not read in full for " + os + ", and what was read does not name this CVE"}
	case !named && !a.known(c):
		return About{Withdrawn: true}
	}
	return About{Reason: "the version data says nothing about this CVE for " + os + " any more"}
}

func answer(id string, v model.Verdict) *model.Finding {
	return &model.Finding{ID: id, Title: id, Kind: model.FindingRows, Verdict: v, Basis: model.BasisVersion, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelUnknown}, Priority: model.LevelUnknown, Tier: model.TierT2}
}

// support answers for the finding about a release without support.
func (a *Asker) support() About {
	if a.facts.OS == nil {
		return About{Reason: "the distribution is unknown"}
	}
	if _, ok := a.d.Support(a.facts.OS); !ok {
		return About{Reason: "the content does not say how long " + platform(a.facts.OS) + " gets security fixes"}
	}
	f := answer(model.PlatformEOLID, model.VerdictNotAffected)
	f.Kind, f.Basis = model.FindingPlatform, model.BasisPlatformEOL
	f.Normalize()
	return About{Finding: f}
}

// takenBack reports whether the index revokes the row that the finding rests
// on.
func (a *Asker) takenBack(id string, packages []string) bool {
	if a.idx == nil {
		return false
	}
	return slices.ContainsFunc(a.idx.RevokedRows, func(r model.RevokedRow) bool {
		return r.ID == id && r.Distro == a.facts.OS.ID && model.ReleaseMatches(r.Release, a.facts.OS.VersionID) &&
			slices.ContainsFunc(packages, func(p string) bool { return p == r.Package || a.source(p) == r.Package })
	})
}

// source returns the source package of an installed binary package, "" when it
// is not installed.
func (a *Asker) source(name string) string {
	fact, ok := a.facts.Pkg[name]
	if !ok {
		return ""
	}
	source, _ := kernels.Alias(fact.EffectiveSource(name), "")
	return source
}

func (a *Asker) stillThere(packages []string) bool {
	return slices.ContainsFunc(packages, func(p string) bool { return p != "" && a.names[p] })
}

// doubt says which package that could have the flaw was not compared with the
// rows. One of them is enough: the CVE is then not ruled out, whatever the
// other packages say.
func (a *Asker) doubt(c ID, packages []string) string {
	eco := a.ecosystem()
	for _, n := range a.r.NotChecked {
		why := n.Package + " was not compared with the version data: " + n.Reason
		about := func(name string) bool {
			return name != "" && (name == n.Package || name == a.source(n.Package))
		}
		if n.Package == theRunningKernel {
			about = func(name string) bool { return kernels.IsSource(eco, name) || kernels.IsImage(eco, name) }
		}
		if slices.ContainsFunc(packages, func(p string) bool { return about(p) || about(a.source(p)) }) {
			return why
		}
		for _, t := range a.tables {
			for name := range t.skipped {
				if known := a.d.known[name]; about(name) && holds(known, c) {
					return why
				}
			}
		}
		if slices.ContainsFunc(a.linesWith(c), func(l fileLine) bool { return about(l.name) }) {
			return why
		}
	}
	return ""
}

func holds(sorted []ID, c ID) bool {
	_, ok := slices.BinarySearch(sorted, c)
	return ok
}

// linesWith returns the lines that name a CVE, in the files for the release.
func (a *Asker) linesWith(c ID) []fileLine {
	if a.lines == nil {
		a.lines = map[ID][]fileLine{}
		for _, t := range a.tables {
			for _, lines := range t.File.packages {
				for _, line := range lines {
					for _, id := range line.all {
						a.lines[id] = append(a.lines[id], fileLine{line, t})
					}
				}
			}
		}
	}
	return a.lines[c]
}

// known reports whether any file names the CVE. It says yes when a file could
// not be read in full: what is missing there is no statement.
func (a *Asker) known(c ID) bool {
	if a.anywhere == nil {
		a.anywhere = map[ID]bool{}
		for _, t := range a.d.tables {
			for _, lines := range t.File.packages {
				for _, line := range lines {
					for _, id := range line.all {
						a.anywhere[id] = true
					}
				}
			}
		}
	}
	if a.anywhere[c] {
		return true
	}
	for _, l := range a.d.loaded {
		if l.Entry.Kind == model.BundleRows && (l.File == nil || len(l.File.Skipped) > 0) {
			return true
		}
	}
	return false
}

// clear is the finding "not affected" with the row that says so and the build
// that was compared with it, when one row tells the whole story.
func (a *Asker) clear(c ID, id string, packages []string) *model.Finding {
	f := answer(id, model.VerdictNotAffected)
	defer f.Normalize()
	for _, line := range a.linesWith(c) {
		if !slices.Contains(a.r.answered[line.name], line.packageLine) {
			continue
		}
		i := slices.IndexFunc(line.groups, func(g group) bool { return slices.Contains(g.ids, c) })
		bin, version := a.build(line.name, packages)
		if i < 0 || bin == "" {
			continue
		}
		g := &line.groups[i]
		h := hit{file: line.in, pkg: &installed{name: line.name, module: line.module, binary: line.binary}, line: line.packageLine, g: g}
		f.Package, f.InstalledVersion, f.FixedVersion = bin, version, g.fixed
		f.MatchedRow = h.row(c)
		if g.kind == groupNotAffected {
			f.MatchedRow.Status = model.StatusNotAffected
		}
		if slices.ContainsFunc(packages, func(p string) bool { return p == bin || p == line.name }) {
			break // the package that the finding was about
		}
	}
	return f
}

// build returns the installed package that stands for a source package, one of
// packages when it is among them, and the version that rows are compared with.
func (a *Asker) build(source string, packages []string) (name, version string) {
	eco := a.ecosystem()
	if kernels.IsSource(eco, source) {
		now := kernels.Which(a.facts)
		if now.State == kernels.Known {
			return now.Package, now.Version
		}
		return "", ""
	}
	for bin, fact := range a.facts.Pkg {
		from, v := kernels.Alias(fact.EffectiveSource(bin), fact.EffectiveSourceVersion())
		if from != source && bin != source || vercmp.Backport(fact.Version) {
			continue
		}
		mine, his := slices.Contains(packages, bin), slices.Contains(packages, name)
		if name == "" || mine && !his || mine == his && bin < name {
			name, version = bin, v
		}
	}
	return name, version
}

// ApprovedBy returns who approved the batch that a finding of version rows is
// from. It is empty when nobody did, or not for every row of the finding.
func ApprovedBy(f *model.Finding) string {
	name, ok := strings.CutPrefix(f.Review, reviewBatch)
	if !ok || strings.Contains(name, "; "+reviewBatch) || strings.Contains(name, "; "+reviewNobody) {
		return ""
	}
	return name
}

// Digest names the statement that a finding of version rows rests on. It
// changes when the feed says something else, and not when the file with the row
// is made anew every day.
func Digest(f *model.Finding) string {
	if f.MatchedRow == nil {
		return digest(string(f.Verdict), f.Package)
	}
	r := f.MatchedRow
	return digest(r.Distro, r.Release, r.Package, r.Module, r.Introduced, r.Fixed, string(r.Status))
}

func digest(parts ...string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", parts))
	return hex.EncodeToString(sum[:])
}
