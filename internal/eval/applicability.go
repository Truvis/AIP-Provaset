package eval

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/origin"
)

// rowDecision is the version half of a verdict: what the applicability rows
// say about one target (SPEC section 5).
type rowDecision struct {
	state model.Applicability
	// row is the row that decided. Nil for not_applicable and
	// version_unknown.
	row *model.Row
	// pkg is the installed binary package, or the product, the decision is
	// about. Empty for not_applicable.
	pkg string
	// installed is the version that was compared: the source version for a
	// source row, the binary version otherwise.
	installed string
	evidence  []model.FactValue
	// missing lists the unknown paths that kept a row from being decided.
	// It is only set for version_unknown.
	missing []string
	// passed lists the unknown paths of every row that could not be
	// checked, also when another row decided.
	passed []string
	notes  []string
	// product is set when a product row decided.
	product string
	// other is true when the program that answered is not the one of the
	// installed package.
	other bool
	// affected lists every affected package, the one above first. Products
	// that were not installed from a package are not in it.
	affected []model.AffectedPackage
	// noStatement is true for a version_unknown whose only reason is that
	// no row is for this distribution and release. Nothing about the target
	// is unknown then, and nothing points at a flaw.
	noStatement bool
	// undecided names the source packages that no row could be compared with,
	// when nothing else keeps the answer open.
	undecided []string
	// about is the row of a package that what runs is still from, when the package has the
	// fix or is gone: the work that is left belongs to the same update as before.
	about *model.Row
}

// decideApplicability decides every package the rows name and keeps the
// worst answer: affected before version_unknown before not_affected.
//
// A package row (deb, rpm, apk) matches when the target's os-release ID
// equals the row's distro, the release matches (model.ReleaseMatches), and
// the row's package is installed from the row's package manager. A binary
// row looks the package up by name. A source row matches every installed
// binary package whose source is the row's package, or only those in
// row.Binaries when the row lists them, and uses the lowest of their
// versions, so that a half-finished upgrade counts as not upgraded.
//
// Rows for the same package are read in order and the first one that matches
// decides that package. A row for "9.2" placed before one for "9" therefore
// wins on a 9.2 host. Several rows for the same package and the same release are
// several ranges: the package is affected when it is in any of them. Rows for different packages never hide each other: a
// flaw can sit in several packages, and one that is fixed says nothing about
// the next.
//
// One matching row says:
//
//	status not_affected                         not_affected
//	installed version below introduced          not_affected
//	status unfixed                              affected
//	installed version below fixed               affected
//	otherwise                                   not_affected
//
// The target is version_unknown when no package is affected and
//
//   - a fact a row needs is unknown (os, pkg, product.<name>), which are then
//     listed as missing;
//   - an installed package is named by a row and no row covers it on this
//     distribution and release;
//   - an installed package is an rpm module build and no row is for its
//     stream. A row with a module holds for packages of that stream and for
//     nothing else, and a row without one never holds for a module build;
//   - an installed package comes from the backports archive of Debian, or was
//     built for a later minor release of Enterprise Linux than the row is for,
//     and no other row decides about it: both sort above the fixed version
//     whether they have the fix or not;
//   - the kernel that runs is none of the installed ones, or it is not known
//     which build of it runs and the one on disk has the fix;
//   - the version of the source package is only partly known;
//   - the package has the fix, and the program that is in use is another build or
//     a process from before the update (running.go);
//   - a second program of a product is on the target and its version is unknown
//     (builds.go);
//   - nothing that a row names is installed, and the program still runs from the
//     file of a package that was removed (Orphans).
//
// Kernels are a case of their own, see package kernels. A row that names the
// kernel source is compared with the packages that hold a kernel image, also
// when they come from the source of the signed images. When the kernel fact
// says which one runs, only that one counts.
//
// Product rows come after the package rows, wherever they stand in the list,
// and are read from the product fact. A distribution fixes flaws without
// changing the upstream version the program prints, so a product row says
// nothing when a package row covers the build that ships the product. It
// says "affected" only about a build that is not the distribution's: no
// installed package ships the product, or the row for this platform names a
// distribution package that is not there, as with a package from nginx.org.
// It can always say "not affected": a build of a fixed upstream version
// contains the fix. That also settles a package of the product that no row
// covers. Several rows for one product are several version ranges: the
// product is affected when it is in any of them.
//
// Nothing a row names is installed: not_applicable.
//
// An error means a version could not be compared. The caller reports the
// detection as failed for this target.
func decideApplicability(det *model.Detection, facts *model.Facts, opts Options) (rowDecision, error) {
	d, err := decideRows(det, facts, opts)
	if err != nil {
		return d, err
	}
	if list := Orphans(det, facts, opts); len(list) > 0 {
		d.state, d.notes, d.about = model.ApplicabilityVersionUnknown, append([]string{list[0].says()}, d.notes...), rowHere(det, facts)
	}
	return d, nil
}

// decideRows is decideApplicability without a look at programs whose package is
// gone.
func decideRows(det *model.Detection, facts *model.Facts, opts Options) (rowDecision, error) {
	a := newApplicability(det, facts, opts)
	rows := det.Applicability.Rows
	for i := range rows {
		if !rows[i].Ecosystem.Valid() {
			return rowDecision{}, fmt.Errorf("row %s: unknown ecosystem %q", rows[i].ID, rows[i].Ecosystem)
		}
		if rows[i].Ecosystem != model.EcosystemProduct {
			if err := a.packageRow(&rows[i]); err != nil {
				return rowDecision{}, err
			}
		}
	}
	a.otherKernel(rows)
	for i := range rows {
		if rows[i].Ecosystem == model.EcosystemProduct {
			if err := a.productRow(&rows[i], rows); err != nil {
				return rowDecision{}, err
			}
		}
	}
	if err := a.otherBuilds(rows); err != nil {
		return rowDecision{}, err
	}
	d := a.result()
	if why, old := a.runsOther(d, watched(det)); why != "" {
		if old {
			d.about = d.row
		}
		d.state, d.row, d.notes = model.ApplicabilityVersionUnknown, nil, append([]string{why}, d.notes...)
	}
	a.traceRows(opts.Trace, det.ID, d)
	return d, nil
}

func newApplicability(det *model.Detection, facts *model.Facts, opts Options) *applicability {
	a := &applicability{
		facts:      facts,
		rows:       det.Applicability.Rows,
		ids:        det.CVEs(),
		compare:    traceCompare(opts.Trace, det.ID, opts.comparator()),
		feeds:      opts.Feeds,
		osUnknown:  facts.OS == nil || listedUnknown(facts, model.UnknownOS),
		pkgUnknown: facts.Pkg == nil || listedUnknown(facts, model.UnknownPkg),
		worlds:     map[string]origin.World{},
		decided:    map[string]bool{},
		covered:    map[string]bool{},
		settled:    map[string]bool{},
		unplaced:   map[string]bool{},
		doubted:    map[string]bool{},
	}
	return a
}

// applicability collects what the rows of one detection say about one
// target.
type applicability struct {
	facts      *model.Facts
	rows       []model.Row
	ids        []string // the CVEs that the detection answers for
	compare    model.CompareFunc
	feeds      Feeds // may be nil
	worlds     map[string]origin.World
	osUnknown  bool
	pkgUnknown bool

	decisions []rowDecision   // one per package, in row order, then the products
	decided   map[string]bool // packages a row has decided: ecosystem, kind and name
	covered   map[string]bool // source packages of which some row has compared a build
	settled   map[string]bool // binary packages that some row has compared
	unplaced  map[string]bool // binary packages that no row can speak for. True for one of another vendor
	open      []openMatch     // installed packages a row names and cannot be used for

	doubted     map[string]bool // products a range calls affected without being believed
	undecided   []string        // unknown paths that blocked a row
	skipped     []string        // notes about those rows
	blockedByOS *installedMatch // a row's package is installed, the platform is unknown
}

// openMatch is an installed package that a row names and that the row cannot
// be used for.
type openMatch struct {
	installedMatch
	why string
	// apart is true for a module build and for a build that is not from the
	// release. Another package of the same source that a row does cover says
	// nothing about it.
	apart bool
	// aside is true when a row is for this release and cannot be compared with
	// the installed build.
	aside bool
	// doubt is true when a product row calls the build affected and the
	// package may carry the fix.
	doubt bool
}

func (m installedMatch) source() string {
	source, _ := kernels.Alias(m.fact.EffectiveSource(m.name), "")
	return source
}

// onPlatform reports whether a package row is for the target's distribution
// and release.
func (a *applicability) onPlatform(row *model.Row) bool {
	return !a.osUnknown && a.facts.OS.ID == row.Distro && model.ReleaseMatches(row.Release, a.facts.OS.VersionID)
}

func (a *applicability) block(row *model.Row, path, why string) {
	a.undecided = appendUnique(a.undecided, path)
	a.skipped = append(a.skipped, fmt.Sprintf("row %s was not checked: %s", row.ID, why))
}

func (a *applicability) packageRow(row *model.Row) error {
	if a.pkgUnknown {
		a.block(row, model.UnknownPkg, "the package inventory is unknown")
		return nil
	}
	matches := installedFor(row, a.facts)
	if len(matches) == 0 {
		return nil
	}
	if !a.osUnknown {
		for i := range matches {
			matches[i].target = a.facts.OS.VersionID
		}
	}
	if a.osUnknown {
		a.block(row, model.UnknownOS, "the distribution is unknown")
		if a.blockedByOS == nil {
			a.blockedByOS = &matches[0]
		}
		return nil
	}
	usable, open := a.sort(row, matches)
	a.open = append(a.open, open...)
	// Builds of one package can be from several releases. The first row for
	// each of them decides.
	for len(usable) > 0 {
		version := a.versionFor(row, usable[0])
		var same, rest []installedMatch
		for _, m := range usable {
			if a.versionFor(row, m) == version {
				same = append(same, m)
			} else {
				rest = append(rest, m)
			}
		}
		usable = rest
		if key := packageKey(row) + " " + version; !a.decided[key] {
			a.decided[key] = true
			if err := a.decideRanges(row, same); err != nil {
				return err
			}
		}
	}
	return nil
}

// ranges returns the rows that are about the same package in the same release as
// a row, this one included. Several of them are several ranges of versions, as
// when a vendor fixes six branches on one day. A row whose range overlaps with
// this one is not used, and lint says so.
func (a *applicability) ranges(row *model.Row) []*model.Row {
	var out []*model.Row
	for i := range a.rows {
		if r := &a.rows[i]; r == row || separate(r, row) {
			out = append(out, r)
		}
	}
	return out
}

// inRange returns the row of several that says something about a build: the one
// whose range it is in, or else the one with the highest fixed version that is
// not above it. The first one stands for a build that is older than all ranges,
// and for one that cannot be compared.
func (a *applicability) inRange(rows []*model.Row, m installedMatch) (*model.Row, error) {
	if len(rows) < 2 {
		return rows[0], nil
	}
	if _, partial := splitByEpoch(rows[0], []installedMatch{m}); len(partial) > 0 {
		return rows[0], nil
	}
	best := rows[0]
	var bound string
	for _, r := range rows {
		version := m.version(r)
		d, err := decideRow(r, m.name, version, a.compare)
		if err != nil {
			return nil, err
		}
		if d.state == model.ApplicabilityAffected || r.Status == model.StatusNotAffected {
			return r, nil
		}
		if r.Fixed == "" {
			continue
		}
		if c, err := a.compare(r.Ecosystem.Scheme(), version, r.Fixed); err != nil {
			return nil, err
		} else if c < 0 {
			continue
		}
		if c := 1; bound != "" {
			if c, err = a.compare(r.Ecosystem.Scheme(), r.Fixed, bound); err != nil {
				return nil, err
			}
			if c <= 0 {
				continue
			}
		}
		best, bound = r, r.Fixed
	}
	return best, nil
}

// decideRanges decides the builds that the rows of one release are for, each by
// the row whose range it is in.
func (a *applicability) decideRanges(row *model.Row, all []installedMatch) error {
	rows := a.ranges(row)
	builds := map[*model.Row][]installedMatch{}
	for _, m := range all {
		r, err := a.inRange(rows, m)
		if err != nil {
			return err
		}
		builds[r] = append(builds[r], m)
	}
	for _, r := range rows {
		if len(builds[r]) > 0 {
			if err := a.decideBuilds(r, builds[r]); err != nil {
				return err
			}
		}
	}
	return nil
}

// decideBuilds decides the builds that one row is for. A build that the row
// calls not affected and that may be from elsewhere is judged on its own.
func (a *applicability) decideBuilds(row *model.Row, all []installedMatch) error {
	var matches []installedMatch
	for _, m := range all {
		if a.versionFor(row, m) != a.facts.OS.VersionID || !a.fromElsewhere(row, m) {
			matches = append(matches, m)
			continue
		}
		if a.hasBackportRow(row, m) {
			matches = append(matches, m)
			continue
		}
		// The rows of another release can know a fix that this one lacks.
		answer, by, err := a.doubt(row, m)
		if err != nil {
			return err
		}
		if answer.State == origin.Affected && answer.By < 0 {
			matches = append(matches, m)
		} else if a.take(row, m, answer, by) {
			d, err := decideRow(row, m.name, m.version(row), a.compare)
			if err != nil {
				return err
			}
			d.state, d.evidence = model.ApplicabilityNotAffected, append(osEvidence(a.facts), m.evidence(row)...)
			a.decisions = append(a.decisions, d)
		}
	}
	if len(matches) == 0 {
		return nil
	}
	d, err := a.decidePackage(row, matches)
	if err != nil {
		return err
	}
	if d.state != model.ApplicabilityNotAffected {
		for _, m := range matches {
			a.covered[m.source()], a.settled[m.name] = true, true
		}
		a.decisions = append(a.decisions, d)
		return nil
	}
	shown := false
	full, partial := splitByEpoch(row, matches)
	for _, m := range partial { // decidePackage has looked at them
		shown, a.covered[m.source()], a.settled[m.name] = true, true, true
	}
	for _, m := range full {
		if a.hasBackportRow(row, m) {
			a.open = append(a.open, openMatch{installedMatch: m, aside: true, apart: true, why: fmt.Sprintf(
				"%s %s comes from backports, for which the detection has a row of its own", m.name, m.version(row))})
			continue
		}
		answer, by, err := a.doubt(row, m)
		if err != nil {
			return err
		}
		if a.take(row, m, answer, by) {
			shown = true
		}
	}
	if shown {
		a.decisions = append(a.decisions, d)
	}
	return nil
}

// take writes down the answer about one build and reports whether it is "not
// affected".
func (a *applicability) take(row *model.Row, m installedMatch, answer origin.Answer, by origin.Claim) bool {
	switch answer.State {
	case origin.Clean:
		a.covered[m.source()] = true
		// That a build is older than a range says nothing against another
		// row that could not decide about it.
		if by.Bound != "" && !by.Before {
			a.settled[m.name] = true
		}
		return true
	case origin.Affected:
		a.covered[m.source()], a.settled[m.name] = true, true
		// One source row names one of its packages, as in decidePackage.
		if slices.ContainsFunc(a.decisions, func(d rowDecision) bool {
			return d.row == by.Row && d.state == model.ApplicabilityAffected && d.installed == m.version(row) && len(d.affected) == 1 && d.affected[0].Source == m.source()
		}) {
			return false
		}
		a.decisions = append(a.decisions, rowDecision{state: model.ApplicabilityAffected, row: by.Row, pkg: m.name, installed: m.version(row), notes: []string{answer.Why},
			evidence: append(osEvidence(a.facts), m.evidence(row)...),
			affected: []model.AffectedPackage{{Source: m.source(), Ecosystem: row.Ecosystem, Module: row.Module, Package: m.name, InstalledVersion: m.version(row), FixedVersion: by.Bound}}})
	default:
		a.unplaced[m.name] = answer.Vendor
		a.open = append(a.open, openMatch{installedMatch: m, aside: true, apart: true, why: answer.Why})
	}
	return false
}

// sort divides the installed packages that a row names into those it decides
// about and those it says nothing about, with the reason.
func (a *applicability) sort(row *model.Row, matches []installedMatch) (usable []installedMatch, open []openMatch) {
	running := kernels.Current{}
	if isKernelRow(row) {
		running = kernels.Which(a.facts)
	}
	for _, m := range matches {
		switch {
		case row.Distro != a.facts.OS.ID || !model.ReleaseMatches(row.Release, a.versionFor(row, m)), m.fact.Manager != "" && m.fact.Manager != row.Ecosystem.Manager():
			open = append(open, openMatch{installedMatch: m,
				why: fmt.Sprintf("%s is installed and no row covers %s", m.name, describeOS(a.facts.OS))})
		case running.State == kernels.Foreign:
			open = append(open, openMatch{installedMatch: m, aside: true, why: kernels.ForeignNote(running)})
		case row.Ecosystem == model.EcosystemRPM && !sameStream(row, m):
			open = append(open, openMatch{installedMatch: m, aside: true, apart: true, why: streamNote(row, m)})
		default:
			usable = append(usable, m)
		}
	}
	return usable, open
}

// Decides returns the installed source packages that the rows of a detection
// decide about on a target. The version rows of a feed answer for all others,
// also for a package that a row names and cannot be compared with, and for a
// build that is not from the release of the row.
func Decides(det *model.Detection, facts *model.Facts, opts Options) map[string]bool {
	a := newApplicability(det, facts, opts)
	if a.osUnknown || a.pkgUnknown {
		return map[string]bool{}
	}
	for i := range a.rows {
		if a.rows[i].Ecosystem.Valid() && a.rows[i].Ecosystem != model.EcosystemProduct && a.packageRow(&a.rows[i]) != nil {
			return map[string]bool{} // the detection has failed on this target
		}
	}
	for _, m := range a.uncovered(nil) {
		if m.aside {
			delete(a.covered, m.source())
		}
	}
	return a.covered
}

func isKernelRow(row *model.Row) bool {
	return row.PackageKind == model.PackageSource && kernels.IsSource(row.Ecosystem, row.Package)
}

// otherKernel notes the kernel that runs when the rows for this platform name
// kernels and none of them is the one it was built from. Without the note the
// answer would be "not applicable".
func (a *applicability) otherKernel(rows []model.Row) {
	if a.osUnknown || a.pkgUnknown || !slices.ContainsFunc(rows, func(r model.Row) bool { return isKernelRow(&r) && a.onPlatform(&r) }) {
		return
	}
	now := kernels.Which(a.facts)
	name, what := now.Package, "the kernel that runs comes from"
	if name == "" {
		// Which one runs is not known. When no row is about any of them, say so.
		what = "the installed kernel comes from"
		for _, p := range slices.Sorted(maps.Keys(a.facts.Pkg)) {
			f := a.facts.Pkg[p]
			m := installedMatch{name: p, fact: f}
			if !slices.ContainsFunc(rows, func(r model.Row) bool { return f.Manager == r.Ecosystem.Manager() && kernels.IsImage(r.Ecosystem, p) }) {
				continue
			}
			if slices.ContainsFunc(rows, func(r model.Row) bool { return isKernelRow(&r) && r.Package == m.source() }) {
				return
			}
			if name == "" {
				name = p
			}
		}
		if name == "" {
			return
		}
	}
	m := installedMatch{name: name, fact: a.facts.Pkg[name]}
	if a.covered[m.source()] || slices.ContainsFunc(a.open, func(o openMatch) bool { return o.name == name }) {
		return
	}
	a.open = append(a.open, openMatch{installedMatch: m, why: fmt.Sprintf("%s %s, built from %s, and no row covers it", what, name, m.source())})
}

// decidePackage compares the installed packages one row covers with its
// bounds.
func (a *applicability) decidePackage(row *model.Row, matches []installedMatch) (rowDecision, error) {
	full, partial := splitByEpoch(row, matches)
	if len(full) == 0 {
		m := partial[0]
		return rowDecision{
			state: model.ApplicabilityVersionUnknown, pkg: m.name, installed: m.version(row),
			evidence: append(osEvidence(a.facts), m.evidence(row)...),
			notes:    []string{epochNote(row, m)},
		}, nil
	}
	lowest, err := lowestMatch(row, full, a.compare)
	if err != nil {
		return rowDecision{}, err
	}
	d, err := decideRow(row, lowest.name, lowest.version(row), a.compare)
	if err != nil {
		return rowDecision{}, err
	}
	d.installed = lowest.installed(row)
	d.evidence = append(osEvidence(a.facts), lowest.evidence(row)...)
	if now := kernels.Which(a.facts); isKernelRow(row) && now.State == kernels.KnownPackage &&
		d.state == model.ApplicabilityNotAffected && row.Status != model.StatusNotAffected {
		d.state, d.row = model.ApplicabilityVersionUnknown, nil
		d.notes = append(d.notes, lowest.name+" "+lowest.version(row)+" is on disk: "+kernels.BuildNote(now))
		return d, nil
	}
	if d.state == model.ApplicabilityAffected {
		d.affected = []model.AffectedPackage{{
			Source: lowest.source(), Ecosystem: row.Ecosystem, Module: row.Module, Package: lowest.name,
			InstalledVersion: lowest.installed(row), FixedVersion: row.Fixed,
		}}
		if isKernelRow(row) {
			note := kernels.Note(a.facts, lowest.name, len(full))
			if next := a.fixWaits(); next != "" {
				note = kernels.Waiting(next)
			}
			if note != "" {
				d.notes = append(d.notes, note)
			}
			return d, nil
		}
	}
	switch {
	case d.state == model.ApplicabilityAffected && row.Fixed != "":
		// Name the packages of the same source that have the fix: the one
		// that does not may be a leftover of an older release.
		var patched []string
		for _, m := range full {
			same, err := decideRow(row, m.name, m.version(row), a.compare)
			if err != nil {
				return rowDecision{}, err
			}
			if same.state == model.ApplicabilityNotAffected {
				patched = append(patched, m.name+" "+m.version(row))
			}
		}
		if len(patched) > 0 {
			d.notes = append(d.notes, fmt.Sprintf(
				"%s %s is the cause. Other packages built from %s are at or above the fix (%s). "+
					"The upgrade may be incomplete, or %s may be left over from an older release",
				lowest.name, lowest.version(row), row.Package, shortList(patched, 5), lowest.name))
		}
	case d.state == model.ApplicabilityNotAffected && len(partial) > 0:
		// The fixed packages do not speak for one that was built from a
		// lower source version, even when its epoch is not known.
		epoch, _, _ := strings.Cut(row.Fixed, ":")
		for _, m := range partial {
			same, err := decideRow(row, m.name, epoch+":"+m.version(row), a.compare)
			if err != nil {
				return rowDecision{}, err
			}
			if same.state == model.ApplicabilityAffected {
				d.state, d.row = model.ApplicabilityVersionUnknown, nil
				d.pkg, d.installed = m.name, m.version(row)
				d.evidence = append(osEvidence(a.facts), m.evidence(row)...)
				d.notes = append(d.notes, epochNote(row, m))
				break
			}
		}
	}
	return d, nil
}

// fixWaits returns the version of the kernel that starts next, when the rows say
// that it does not have the flaw.
func (a *applicability) fixWaits() string {
	after, next := kernels.AfterRestart(a.facts)
	if after == nil {
		return ""
	}
	then := newApplicability(&model.Detection{Applicability: model.ApplicabilityRows{Rows: a.rows}}, after, Options{Feeds: a.feeds})
	then.ids, then.compare = a.ids, a.compare
	for i := range a.rows {
		if isKernelRow(&a.rows[i]) && then.packageRow(&a.rows[i]) != nil {
			return ""
		}
	}
	then.otherKernel(a.rows)
	if then.result().state != model.ApplicabilityNotAffected {
		return ""
	}
	return next.Version
}

// productRow decides one product row. rows are all rows of the detection.
func (a *applicability) productRow(row *model.Row, rows []model.Row) error {
	var shipped *installedMatch
	if !a.pkgUnknown {
		shipped = productPackage(row.Package, a.facts.Pkg)
	}
	foreign, unplaced := false, false
	if shipped != nil {
		foreign, unplaced = a.unplaced[shipped.name]
	}
	if shipped != nil && a.covered[shipped.source()] && !unplaced {
		return nil // a package row decides about this build
	}
	if unplaced {
		// Another vendor builds the software as it is published. Its package
		// says which version that is, also when the program cannot be asked.
		if v, ok := upstream(*shipped); ok {
			d, err := decideRow(row, row.Package, v, a.compare)
			if err != nil {
				return err
			}
			d.evidence = append(osEvidence(a.facts), shipped.evidence(row)...)
			if d.state == model.ApplicabilityAffected && !foreign {
				// The distribution can have fixed it without a new version. Nobody
				// knows, so another range of the product must not settle it.
				a.doubted[row.Package] = true
				return nil
			}
			d.product, d.pkg, d.installed = row.Package, shipped.name, shipped.fact.Version
			if d.state == model.ApplicabilityAffected {
				d.affected = []model.AffectedPackage{{Source: shipped.source(), Ecosystem: a.ecosystem(), Package: shipped.name, InstalledVersion: shipped.fact.Version, FixedVersion: row.Fixed}}
				d.notes = append(d.notes, a.openNotes(shipped.source())...)
			}
			a.decisions = append(a.decisions, d)
			if product, known := a.facts.Product[row.Package]; !known || product.Version == v {
				return nil
			}
		}
	}
	path := model.UnknownProduct(row.Package)
	if a.facts.Product == nil || listedUnknown(a.facts, path) {
		a.block(row, path, path+" is unknown")
		return nil
	}
	product, ok := a.facts.Product[row.Package]
	if !ok {
		return nil
	}
	d, err := decideRow(row, row.Package, product.Version, a.compare)
	if err != nil {
		return err
	}
	if d.state == model.ApplicabilityAffected && shipped != nil && !foreign && (shipped.moduleBuild() || !a.knowsPackageOf(row.Package, rows)) {
		a.doubted[row.Package] = true
		a.open = append(a.open, openMatch{installedMatch: *shipped, doubt: true, why: fmt.Sprintf(
			"%s reports version %s, which is in the affected upstream range, but it comes from the package %s %s, which may carry the fix, and no row covers that package on %s",
			row.Package, product.Version, shipped.name, shipped.fact.Version, describeOS(a.facts.OS))})
		return nil
	}
	d.evidence = []model.FactValue{{Path: "product." + row.Package + ".version", Value: product.Version}}
	d.product = row.Package
	// The program that answered can be another one than that of the package,
	// for example a newer one in /usr/local. It then says nothing about the
	// package.
	if shipped != nil {
		v, ok := upstream(*shipped)
		c, err := a.compare(model.SchemeGeneric, v, product.Version)
		d.other = ok && err == nil && c != 0
	}
	a.decisions = append(a.decisions, d)
	return nil
}

// ecosystem is the package format of the target, as its packages tell.
func (a *applicability) ecosystem() model.Ecosystem {
	for _, p := range a.facts.Pkg {
		switch p.Manager {
		case model.ManagerDpkg:
			return model.EcosystemDeb
		case model.ManagerRPM:
			return model.EcosystemRPM
		case model.ManagerAPK:
			return model.EcosystemAPK
		}
	}
	return ""
}

// knowsPackageOf reports whether a row for this platform names a package of
// the product. It is asked when a package ships the product and no row
// covers it: the distribution's own package is then known by name and is not
// the one that is installed.
func (a *applicability) knowsPackageOf(product string, rows []model.Row) bool {
	for i := range rows {
		if rows[i].Ecosystem != model.EcosystemProduct && a.onPlatform(&rows[i]) && inFamily(product, rows[i].Package) {
			return true
		}
	}
	return false
}

// result combines the packages: affected, else version_unknown, else
// not_affected, else not_applicable.
func (a *applicability) result() rowDecision {
	var affected, unknown, clean *rowDecision
	var others []string
	var settled []string // products whose upstream version is not affected
	for i := range a.decisions {
		d := &a.decisions[i]
		if d.product != "" && d.state == model.ApplicabilityNotAffected && !a.doubted[d.product] && !d.other {
			settled = append(settled, d.product)
		}
		switch d.state {
		case model.ApplicabilityAffected:
			if affected == nil {
				affected = d
			} else {
				if d.pkg != affected.pkg || d.installed != affected.installed {
					others = append(others, d.pkg+" "+d.installed)
				}
				for _, p := range d.affected {
					// Two rows can call one build affected. The first one names the fix.
					if !slices.ContainsFunc(affected.affected, func(q model.AffectedPackage) bool {
						return q.Package == p.Package && q.InstalledVersion == p.InstalledVersion && q.Ecosystem == p.Ecosystem && q.Source == p.Source && q.Module == p.Module
					}) {
						affected.affected = append(affected.affected, p)
					}
				}
			}
		case model.ApplicabilityVersionUnknown:
			if unknown == nil {
				unknown = d
			}
		case model.ApplicabilityNotAffected:
			if clean == nil {
				clean = d
			}
		}
	}
	if affected != nil {
		if len(others) > 0 {
			affected.notes = append(affected.notes, "also affected on this target: "+shortList(others, 10))
		}
		affected.notes = append(affected.notes, a.skipped...)
		affected.passed = a.undecided
		return *affected
	}

	all := a.uncovered(settled)
	var uncovered *openMatch
	var sources []string
	for _, m := range all {
		if uncovered == nil {
			uncovered = &m
		}
		sources = appendUnique(sources, m.source())
	}
	if len(a.undecided) > 0 {
		sort.Strings(a.undecided)
		d := rowDecision{state: model.ApplicabilityVersionUnknown, missing: a.undecided, passed: a.undecided}
		m := a.blockedByOS
		if m == nil && uncovered != nil {
			m = &uncovered.installedMatch
		}
		if m != nil {
			d.pkg, d.installed = m.name, m.fact.Version
			d.evidence = []model.FactValue{{Path: "pkg." + m.name + ".version", Value: m.fact.Version}}
		}
		d.notes = append([]string{"the rows could not be decided because facts are unknown"}, a.skipped...)
		if uncovered != nil {
			d.notes = append(d.notes, a.openNotes(uncovered.source())...)
		}
		return d
	}
	if unknown != nil {
		return *unknown
	}
	if m := uncovered; m != nil {
		return rowDecision{
			state: model.ApplicabilityVersionUnknown, pkg: m.name, installed: m.fact.Version,
			evidence:    append(osEvidence(a.facts), model.FactValue{Path: "pkg." + m.name + ".version", Value: m.fact.Version}),
			notes:       a.openNotes(m.source()),
			undecided:   sources,
			noStatement: !slices.ContainsFunc(a.open, func(m openMatch) bool { return m.aside || m.doubt }),
		}
	}
	if clean != nil {
		return *clean
	}
	return rowDecision{state: model.ApplicabilityNotApplicable}
}

// uncovered returns the installed packages that a row names and nothing
// decides. settled lists the products whose upstream version is not affected.
func (a *applicability) uncovered(settled []string) []openMatch {
	var out []openMatch
	for _, m := range a.open {
		if a.covered[m.source()] && !m.apart || a.settled[m.name] {
			continue
		}
		if slices.ContainsFunc(settled, func(p string) bool { return inFamily(p, m.name) || inFamily(p, m.source()) }) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// openNotes says why the rows cannot be used for the packages built from one
// source.
func (a *applicability) openNotes(source string) []string {
	var out []string
	// That a row for another release says nothing is no news next to the reason
	// why the row for this one does not either.
	any := slices.ContainsFunc(a.open, func(m openMatch) bool { return m.source() == source && m.aside })
	for _, m := range a.open {
		if m.source() == source && (m.aside || !any) && !a.settled[m.name] && len(out) < 5 {
			out = appendUnique(out, m.why)
		}
	}
	return out
}

// moduleBuildRE matches the release of an rpm built for a module stream, for
// example "3.module+el8.4.0+11152+f736ed63" or "1.module_el8.6.0+1187+7a1".
var moduleBuildRE = regexp.MustCompile(`\.module[+_]`)

// sameStream reports whether an rpm row and an installed package belong to
// the same module stream, or both to none.
func sameStream(row *model.Row, m installedMatch) bool {
	if row.Module != "" {
		return m.fact.Module == row.Module
	}
	return m.fact.Module == "" && !moduleBuildRE.MatchString(m.fact.Version)
}

func streamNote(row *model.Row, m installedMatch) string {
	switch {
	case m.fact.Module != "":
		return fmt.Sprintf("%s %s belongs to the module stream %s, and no row covers it: each stream has its own fixed version", m.name, m.fact.Version, m.fact.Module)
	case moduleBuildRE.MatchString(m.fact.Version):
		return fmt.Sprintf("%s %s is a module build and its module stream is not known: each stream has its own fixed version", m.name, m.fact.Version)
	}
	return fmt.Sprintf("%s %s is no module build, and the row for %s holds only for the module stream %s", m.name, m.fact.Version, row.Package, row.Module)
}

// splitByEpoch separates the matches that can be compared with the row's
// bounds from those that cannot. The source version of an rpm sub-package
// comes from the name of the source rpm, which has no epoch. The collector
// takes the epoch from another package of the same build. When there was
// none, "5.32.1-481.el9" compared with "4:5.32.1-481.1.el9_6" would always
// be lower, whatever the real versions are.
func splitByEpoch(row *model.Row, matches []installedMatch) (full, partial []installedMatch) {
	if row.Ecosystem != model.EcosystemRPM || row.PackageKind != model.PackageSource ||
		!strings.Contains(row.Fixed, ":") && !strings.Contains(row.Introduced, ":") {
		return matches, nil
	}
	for _, m := range matches {
		if m.fact.SourceVersion != "" && !strings.Contains(m.fact.SourceVersion, ":") {
			partial = append(partial, m)
		} else {
			full = append(full, m)
		}
	}
	return full, partial
}

func epochNote(row *model.Row, m installedMatch) string {
	return fmt.Sprintf("%s was built from %s %s, whose epoch is not known, so it cannot be compared with %s",
		m.name, row.Package, m.version(row), firstOf(row.Fixed, row.Introduced))
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// shortList joins at most max items and counts the rest.
func shortList(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}

// productBuild says how distributions package one product.
type productBuild struct {
	// family matches the names of the source and binary packages of the
	// product.
	family *regexp.Regexp
	// companions matches the packages of the family that do not ship the
	// server itself: clients, modules, documentation, shared files. A
	// package that is missing here counts as shipping it. The mistake that
	// remains is then "unknown" and not a wrong verdict.
	companions *regexp.Regexp
}

var productBuilds = map[string]productBuild{
	model.ProductNginx: {
		family:     regexp.MustCompile(`^(nginx|nginx-.*|libnginx-mod-.*)$`),
		companions: regexp.MustCompile(`^(nginx-(filesystem|all-modules|mod-.*|doc|dev|devel|source|macros)|libnginx-mod-.*)$`),
	},
	model.ProductOpenSSH: {
		family:     regexp.MustCompile(`^(openssh|openssh-.*|ssh|ssh-askpass.*)$`),
		companions: regexp.MustCompile(`^(openssh-(client.*|askpass.*|sftp-server|keygen|keycat|keysign|doc|dbg|tests|cavs|fips|helpers)|ssh|ssh-askpass.*)$`),
	},
	model.ProductHTTPD: {
		family:     regexp.MustCompile(`^(httpd|httpd-.*|apache2|apache2-.*|mod_.*|libapache2-mod-.*)$`),
		companions: regexp.MustCompile(`^((httpd|apache2)-(tools|utils|filesystem|manual|doc|data|dev|devel|ssl-dev|suexec-.*|icons)|mod_.*|libapache2-mod-.*)$`),
	},
	model.ProductTomcat: {
		family:     regexp.MustCompile(`^(tomcat[0-9.]*(-.*)?|libtomcat.*-java|libtomcat.*-embed-java)$`),
		companions: regexp.MustCompile(`^tomcat[0-9.]*-(admin|admin-webapps|docs|docs-webapp|examples|javadoc|user|webapps)$`),
	},
}

// inFamily reports whether a package name belongs to a product.
func inFamily(product, name string) bool {
	b, ok := productBuilds[product]
	return ok && b.family.MatchString(name)
}

// productPackage returns the first installed package, by name, that ships
// the product, or nil.
func productPackage(product string, pkgs map[string]model.PkgFact) *installedMatch {
	b, ok := productBuilds[product]
	if !ok {
		return nil
	}
	var best *installedMatch
	for name, p := range pkgs {
		if (b.family.MatchString(name) || b.family.MatchString(p.EffectiveSource(name))) &&
			!b.companions.MatchString(name) && (best == nil || name < best.name) {
			best = &installedMatch{name: name, fact: p}
		}
	}
	return best
}

// decideRow compares one installed version with the bounds of one row.
func decideRow(row *model.Row, pkg, installed string, compare model.CompareFunc) (rowDecision, error) {
	d := rowDecision{row: row, pkg: pkg, installed: installed, state: model.ApplicabilityNotAffected}
	scheme := row.Ecosystem.Scheme()
	if scheme == "" {
		return d, fmt.Errorf("row %s: unknown ecosystem %q", row.ID, row.Ecosystem)
	}
	below := func(bound, name string) (bool, error) {
		c, err := compare(scheme, installed, bound)
		if err != nil {
			return false, fmt.Errorf("row %s: cannot compare installed version %q of %s with %s %q: %w",
				row.ID, installed, pkg, name, bound, err)
		}
		return c < 0, nil
	}
	switch row.Status {
	case model.StatusNotAffected:
		return d, nil
	case model.StatusUnfixed, model.StatusFixed:
	default:
		return d, fmt.Errorf("row %s: unknown status %q", row.ID, row.Status)
	}
	if row.Introduced != "" {
		before, err := below(row.Introduced, "introduced")
		if err != nil {
			return d, err
		}
		if before {
			return d, nil
		}
	}
	if row.Status == model.StatusUnfixed {
		d.state = model.ApplicabilityAffected
		return d, nil
	}
	if row.Fixed == "" {
		return d, fmt.Errorf("row %s: status fixed without a fixed version", row.ID)
	}
	vulnerable, err := below(row.Fixed, "fixed")
	if err != nil {
		return d, err
	}
	if vulnerable {
		d.state = model.ApplicabilityAffected
	}
	return d, nil
}

// installedMatch is one installed binary package that a row names.
type installedMatch struct {
	name string
	fact model.PkgFact
	// kernel is the version to compare for a kernel image. Its source
	// version may be written in another way, and the build that runs may be
	// older than the package on disk.
	kernel string
	// target is the VERSION_ID of the target.
	target string
}

// version returns the version a row compares: the source version for a
// source row, the binary version otherwise. A package from backports has every
// fix of the version it was made of and sorts just below it, so rows of any
// other release than that of the target are compared with that version.
func (m installedMatch) version(row *model.Row) string {
	v := m.installed(row)
	if row.Ecosystem == model.EcosystemDeb && m.target != "" && !model.ReleaseMatches(row.Release, m.target) {
		v = origin.WithoutBackport(v)
	}
	return v
}

// installed is the version as it is installed, for a reader.
func (m installedMatch) installed(row *model.Row) string {
	v := m.fact.EffectiveSourceVersion()
	switch {
	case row.PackageKind != model.PackageSource:
		v = m.fact.Version
	case m.kernel != "":
		v = m.kernel
	}
	return v
}

func (m installedMatch) evidence(row *model.Row) []model.FactValue {
	out := []model.FactValue{{Path: "pkg." + m.name + ".version", Value: m.fact.Version}}
	if row.PackageKind == model.PackageSource {
		out = append(out, model.FactValue{Path: "pkg." + m.name + ".source", Value: m.fact.EffectiveSource(m.name)})
		if m.fact.SourceVersion != "" && m.fact.SourceVersion != m.fact.Version {
			out = append(out, model.FactValue{Path: "pkg." + m.name + ".source_version", Value: m.fact.SourceVersion})
		}
	}
	if row.Module != "" {
		out = append(out, model.FactValue{Path: "pkg." + m.name + ".module", Value: m.fact.Module})
	}
	return out
}

// installedFor returns the installed packages a row names, sorted by name. A
// source row that lists its binaries names only those. The package manager is
// not looked at here: it is part of the platform match.
func installedFor(row *model.Row, facts *model.Facts) []installedMatch {
	pkgs := facts.Pkg
	if row.PackageKind != model.PackageSource {
		if p, ok := pkgs[row.Package]; ok {
			return []installedMatch{{name: row.Package, fact: p}}
		}
		return nil
	}
	if isKernelRow(row) {
		return kernelsFor(row, facts)
	}
	var out []installedMatch
	for name, p := range pkgs {
		if p.EffectiveSource(name) == row.Package && (len(row.Binaries) == 0 || slices.Contains(row.Binaries, name)) {
			out = append(out, installedMatch{name: name, fact: p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// kernelsFor returns the installed kernel images that a row for a kernel
// source is about: the one that runs when that is known, else all of them.
func kernelsFor(row *model.Row, facts *model.Facts) []installedMatch {
	running := kernels.Which(facts)
	build, known := kernels.Running(facts)
	var out []installedMatch
	for name, p := range facts.Pkg {
		source, built := kernels.Alias(p.EffectiveSource(name), p.EffectiveSourceVersion())
		if known && name == build.Package {
			p, source, built = build.Fact, build.Source, build.Version
		}
		if source != row.Package || !kernels.IsImage(row.Ecosystem, name) || len(row.Binaries) > 0 && !slices.Contains(row.Binaries, name) {
			continue
		}
		if running.Package != "" {
			if name != running.Package {
				continue
			}
		}
		out = append(out, installedMatch{name: name, fact: p, kernel: built})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// lowestMatch returns the match with the lowest version. Ties keep the
// first name in sorted order.
func lowestMatch(row *model.Row, matches []installedMatch, compare model.CompareFunc) (installedMatch, error) {
	lowest := matches[0]
	for _, m := range matches[1:] {
		c, err := compare(row.Ecosystem.Scheme(), m.version(row), lowest.version(row))
		if err != nil {
			return lowest, fmt.Errorf("row %s: cannot compare versions %q of %s and %q of %s: %w",
				row.ID, m.version(row), m.name, lowest.version(row), lowest.name, err)
		}
		if c < 0 {
			lowest = m
		}
	}
	return lowest, nil
}

func osEvidence(f *model.Facts) []model.FactValue {
	if f.OS == nil {
		return nil
	}
	return []model.FactValue{
		{Path: "os.id", Value: f.OS.ID},
		{Path: "os.version_id", Value: f.OS.VersionID},
	}
}

func describeOS(os *model.OSFact) string {
	if os == nil {
		return "this platform"
	}
	if os.VersionID == "" {
		return os.ID
	}
	return os.ID + " " + os.VersionID
}

// listedUnknown reports whether path is listed as unknown, or covered by a
// listed path.
func listedUnknown(f *model.Facts, path string) bool {
	for _, u := range f.Unknown {
		if model.UnknownCovers(u.Path, path) {
			return true
		}
	}
	return false
}

func appendUnique(list []string, s string) []string {
	for _, have := range list {
		if have == s {
			return list
		}
	}
	return append(list, s)
}
