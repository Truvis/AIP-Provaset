package eval

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"provaset/internal/model"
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
	// wanted lists product facts that nobody has asked for yet and that
	// could show a second build next to a package that is not affected.
	wanted []string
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
// wins on a 9.2 host. Rows for different packages never hide each other: a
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
//   - an installed package is an rpm module build, because the rows do not
//     model module streams;
//   - a Debian package sorts above the fix by its epoch alone (otherEpoch);
//   - a second program of a product is on the target and its version is
//     unknown (product.<name>.others);
//   - the version of the source package is only partly known.
//
// Product rows come after the package rows, wherever they stand in the list,
// and are read from the product fact. A distribution fixes flaws without
// changing the upstream version the program prints, so a product row says
// nothing when a package row covers the build that ships the product. It
// says "affected" only about a build that is not the distribution's: no
// installed package ships the product, or the row for this platform names a
// distribution package that is not there, as with a package from nginx.org.
// An rpm module build is the distribution's own under every name. A second
// program of the product, in the product fact under "others", is decided apart
// from the package. The product row can always say "not affected": a build of a fixed upstream version
// contains the fix. That also settles a package of the product that no row
// covers. Several rows for one product are several version ranges: the
// product is affected when it is in any of them.
//
// Nothing a row names is installed: not_applicable.
//
// An error means a version could not be compared. The caller reports the
// detection as failed for this target.
func decideApplicability(det *model.Detection, facts *model.Facts, compare model.CompareFunc) (rowDecision, error) {
	a := applicability{
		facts:      facts,
		compare:    compare,
		osUnknown:  facts.OS == nil || listedUnknown(facts, model.UnknownOS),
		pkgUnknown: facts.Pkg == nil || listedUnknown(facts, model.UnknownPkg),
		decided:    map[string]bool{},
		covered:    map[string]bool{},
		doubted:    map[string]bool{},
	}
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
	for i := range rows {
		if rows[i].Ecosystem == model.EcosystemProduct {
			if err := a.productRow(&rows[i], rows); err != nil {
				return rowDecision{}, err
			}
		}
	}
	d := a.result()
	d.wanted = a.wanted
	return d, nil
}

// applicability collects what the rows of one detection say about one
// target.
type applicability struct {
	facts      *model.Facts
	compare    model.CompareFunc
	osUnknown  bool
	pkgUnknown bool

	decisions []rowDecision   // one per package, in row order, then the products
	decided   map[string]bool // packages a row has decided: ecosystem, kind and name
	covered   map[string]bool // source packages of which some row has compared a build
	open      []openMatch     // installed packages a row names and cannot be used for

	doubted     map[string]bool // products a range calls affected without being believed
	undecided   []string        // unknown paths that blocked a row
	wanted      []string        // product facts that were not asked for, see rowDecision
	skipped     []string        // notes about those rows
	blockedByOS *installedMatch // a row's package is installed, the platform is unknown
}

// openMatch is an installed package that a row names and that the row cannot
// be used for.
type openMatch struct {
	installedMatch
	why string
	// module is true for a module build and for a build with an epoch of its
	// own. Another package of the same source that a row does cover says
	// nothing about it.
	module bool
	// here is true when a row for this platform names the package and cannot
	// judge the build.
	here bool
}

func (m installedMatch) source() string { return m.fact.EffectiveSource(m.name) }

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
	matches := installedFor(row, a.facts.Pkg)
	if len(matches) == 0 {
		return nil
	}
	if a.osUnknown {
		a.block(row, model.UnknownOS, "the distribution is unknown")
		if a.blockedByOS == nil {
			a.blockedByOS = &matches[0]
		}
		return nil
	}
	onPlatform := a.onPlatform(row)
	var usable []installedMatch
	for _, m := range matches {
		switch {
		case !onPlatform, m.fact.Manager != "" && m.fact.Manager != row.Ecosystem.Manager():
			a.open = append(a.open, openMatch{installedMatch: m,
				why: fmt.Sprintf("%s is installed and no row covers %s", m.name, describeOS(a.facts.OS))})
		case row.Ecosystem == model.EcosystemRPM && moduleBuildRE.MatchString(m.fact.Version):
			a.open = append(a.open, openMatch{installedMatch: m, module: true, here: true, why: fmt.Sprintf(
				"%s %s is a module build and no row covers module streams: each stream has its own fixed version", m.name, m.fact.Version)})
		case otherEpoch(row, m.version(row), a.compare):
			a.open = append(a.open, openMatch{installedMatch: m, module: true, here: true, why: otherEpochNote(row, m)})
		default:
			usable = append(usable, m)
			a.covered[m.source()] = true
		}
	}
	key := string(row.Ecosystem) + " " + string(row.PackageKind) + " " + row.Package
	if len(usable) == 0 || a.decided[key] {
		return nil
	}
	a.decided[key] = true
	d, err := a.decidePackage(row, usable)
	if err != nil {
		return err
	}
	a.decisions = append(a.decisions, d)
	return nil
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
	d.evidence = append(osEvidence(a.facts), lowest.evidence(row)...)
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

// productRow decides one product row. rows are all rows of the detection.
//
// The build that a covered package ships is the business of the package rows.
// Every other build of the product is decided here, also one that is on the
// target next to such a package.
func (a *applicability) productRow(row *model.Row, rows []model.Row) error {
	var shipped *installedMatch
	if !a.pkgUnknown {
		shipped = productPackage(row.Package, a.facts.Pkg)
	}
	covered := shipped != nil && a.covered[shipped.source()]
	path, others := model.UnknownProduct(row.Package), model.UnknownProductOthers(row.Package)
	if listedUnknown(a.facts, others) {
		a.block(row, others, "a second program of this product is on the target and its version is unknown")
	}
	if a.facts.Product == nil || listedUnknown(a.facts, path) {
		switch {
		case !covered:
			a.block(row, path, path+" is unknown")
		case !listedUnknown(a.facts, path):
			a.wanted = appendUnique(a.wanted, path)
		}
		return nil
	}
	product, ok := a.facts.Product[row.Package]
	if !ok {
		return nil
	}
	for i, version := range buildsOf(product, shipped, covered) {
		d, err := decideRow(row, row.Package, version, a.compare)
		if err != nil {
			return err
		}
		if covered && d.state != model.ApplicabilityAffected {
			continue // the package rows have the last word about a target without an affected build
		}
		ships := shipped != nil && (i == 0 && !covered || version == upstreamVersion(shipped.fact.Version))
		if d.state == model.ApplicabilityAffected && ships && (moduleBuildRE.MatchString(shipped.fact.Version) || !a.knowsPackageOf(row.Package, rows)) {
			a.doubted[row.Package] = true
			a.open = append(a.open, openMatch{installedMatch: *shipped, module: moduleBuildRE.MatchString(shipped.fact.Version), why: fmt.Sprintf(
				"%s reports version %s, which is in the affected upstream range, but it comes from the package %s %s, which may carry the fix, and no row covers that package on %s",
				row.Package, version, shipped.name, shipped.fact.Version, describeOS(a.facts.OS))})
			continue
		}
		at := ".version"
		if version != product.Version {
			at = ".others"
			d.notes = append(d.notes, fmt.Sprintf("more than one %s is on this target: version %s is a second program next to %s", row.Package, version, product.Version))
		}
		d.evidence = []model.FactValue{{Path: path + at, Value: version}}
		d.product = row.Package
		a.decisions = append(a.decisions, d)
	}
	return nil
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
		if d.product != "" && d.state == model.ApplicabilityNotAffected && !a.doubted[d.product] {
			settled = append(settled, d.product)
		}
		switch d.state {
		case model.ApplicabilityAffected:
			if affected == nil {
				affected = d
			} else {
				others = append(others, d.pkg+" "+d.installed)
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

	uncovered := a.uncovered(settled)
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
			evidence: append(osEvidence(a.facts), model.FactValue{Path: "pkg." + m.name + ".version", Value: m.fact.Version}),
			notes:    a.openNotes(m.source()),
		}
	}
	if clean != nil {
		return *clean
	}
	return rowDecision{state: model.ApplicabilityNotApplicable}
}

// uncovered returns the first installed package that a row names and nothing
// decides, or nil. settled lists the products whose upstream version is not
// affected.
func (a *applicability) uncovered(settled []string) *openMatch {
	for i, m := range a.open {
		if a.covered[m.source()] && !m.module {
			continue
		}
		if slices.ContainsFunc(settled, func(p string) bool { return inFamily(p, m.name) || inFamily(p, m.source()) }) {
			continue
		}
		return &a.open[i]
	}
	return nil
}

// openNotes says why the rows cannot be used for the packages built from one
// source.
func (a *applicability) openNotes(source string) []string {
	// A build that a row of this platform cannot judge says more than the rows
	// of other platforms that name the same package.
	here := slices.ContainsFunc(a.open, func(m openMatch) bool { return m.source() == source && m.here })
	var out []string
	for _, m := range a.open {
		if m.source() == source && (m.here || !here) && len(out) < 5 {
			out = appendUnique(out, m.why)
		}
	}
	return out
}

// moduleBuildRE matches the release of an rpm built for a module stream, for
// example "3.module+el8.4.0+11152+f736ed63" or "1.module_el8.6.0+1187+7a1".
var moduleBuildRE = regexp.MustCompile(`\.module[+_]`)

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
}

// version returns the version a row compares: the source version for a
// source row, the binary version otherwise.
func (m installedMatch) version(row *model.Row) string {
	if row.PackageKind == model.PackageSource {
		return m.fact.EffectiveSourceVersion()
	}
	return m.fact.Version
}

func (m installedMatch) evidence(row *model.Row) []model.FactValue {
	out := []model.FactValue{{Path: "pkg." + m.name + ".version", Value: m.fact.Version}}
	if row.PackageKind == model.PackageSource {
		out = append(out, model.FactValue{Path: "pkg." + m.name + ".source", Value: m.fact.EffectiveSource(m.name)})
		if m.fact.SourceVersion != "" && m.fact.SourceVersion != m.fact.Version {
			out = append(out, model.FactValue{Path: "pkg." + m.name + ".source_version", Value: m.fact.SourceVersion})
		}
	}
	return out
}

// installedFor returns the installed packages a row names, sorted by name. A
// source row that lists its binaries names only those. The package manager is
// not looked at here: it is part of the platform match.
func installedFor(row *model.Row, pkgs map[string]model.PkgFact) []installedMatch {
	if row.PackageKind != model.PackageSource {
		if p, ok := pkgs[row.Package]; ok {
			return []installedMatch{{name: row.Package, fact: p}}
		}
		return nil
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
