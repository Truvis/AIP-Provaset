package eval

import (
	"fmt"
	"sort"

	"vscan/internal/model"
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
	// passed lists the unknown paths of every row that was passed over
	// before the decision, also when a later row decided.
	passed []string
	notes  []string
}

// decideApplicability applies the rows in order.
//
// A package row (deb, rpm, apk) decides when the target's os-release ID
// equals the row's distro, the release matches (model.ReleaseMatches), and
// the row's package is installed from the row's package manager. A binary
// row looks the package up by name. A source row matches every installed
// binary package whose source is the row's package and uses the lowest of
// their versions, so that a half-finished upgrade counts as not upgraded.
// A product row decides when the product fact has an entry for the product.
//
// The first row that decides ends the search:
//
//	status not_affected                         not_affected
//	installed version below introduced          not_affected
//	status unfixed                              affected
//	installed version below fixed               affected
//	otherwise                                   not_affected
//
// When no row decides:
//
//	a fact the rows need is unknown             version_unknown, with the
//	(os, pkg, product.<name>)                   unknown paths as missing
//	a row's package is installed but no row     version_unknown
//	matches the distribution and release
//	nothing a row names is installed            not_applicable
//
// A row that cannot be checked because a fact is unknown never counts as
// "not installed". If a later row decides anyway, the finding carries a
// note about the row that was skipped.
//
// An error means a version could not be compared. The caller reports the
// detection as failed for this target.
func decideApplicability(det *model.Detection, facts *model.Facts, compare model.CompareFunc) (rowDecision, error) {
	osUnknown := facts.OS == nil || listedUnknown(facts, model.UnknownOS)
	pkgUnknown := facts.Pkg == nil || listedUnknown(facts, model.UnknownPkg)

	var (
		undecided       []string        // unknown paths that blocked a row
		skipped         []string        // notes about those rows
		elsewhere       *installedMatch // a row's package is installed, no row matched the platform
		blockedByOS     *installedMatch // a row's package is installed, the platform is unknown
		addUndecided    = func(path string) { undecided = appendUnique(undecided, path) }
		noteSkippedRows = func(d *rowDecision) {
			d.notes = append(d.notes, skipped...)
			d.passed = undecided
		}
	)

	for i := range det.Applicability.Rows {
		row := &det.Applicability.Rows[i]
		if !row.Ecosystem.Valid() {
			return rowDecision{}, fmt.Errorf("row %s: unknown ecosystem %q", row.ID, row.Ecosystem)
		}
		if row.Ecosystem == model.EcosystemProduct {
			path := model.UnknownProduct(row.Package)
			if facts.Product == nil || listedUnknown(facts, path) {
				addUndecided(path)
				skipped = append(skipped, fmt.Sprintf("row %s was not checked: %s is unknown", row.ID, path))
				continue
			}
			product, ok := facts.Product[row.Package]
			if !ok {
				continue
			}
			d, err := decideRow(row, row.Package, product.Version, compare)
			if err != nil {
				return rowDecision{}, err
			}
			d.evidence = []model.FactValue{{Path: "product." + row.Package + ".version", Value: product.Version}}
			noteSkippedRows(&d)
			return d, nil
		}

		if pkgUnknown {
			addUndecided(model.UnknownPkg)
			skipped = append(skipped, fmt.Sprintf("row %s was not checked: the package inventory is unknown", row.ID))
			continue
		}
		matches := installedFor(row, facts.Pkg)
		if len(matches) == 0 {
			continue
		}
		if osUnknown {
			addUndecided(model.UnknownOS)
			skipped = append(skipped, fmt.Sprintf("row %s was not checked: the distribution is unknown", row.ID))
			if blockedByOS == nil {
				blockedByOS = &matches[0]
			}
			continue
		}
		onPlatform := facts.OS.ID == row.Distro && model.ReleaseMatches(row.Release, facts.OS.VersionID)
		var usable []installedMatch
		if onPlatform {
			for _, m := range matches {
				if m.fact.Manager == "" || m.fact.Manager == row.Ecosystem.Manager() {
					usable = append(usable, m)
				}
			}
		}
		if len(usable) == 0 {
			if elsewhere == nil {
				elsewhere = &matches[0]
			}
			continue
		}
		lowest, err := lowestMatch(row, usable, compare)
		if err != nil {
			return rowDecision{}, err
		}
		d, err := decideRow(row, lowest.name, lowest.version(row), compare)
		if err != nil {
			return rowDecision{}, err
		}
		d.evidence = append(osEvidence(facts), lowest.evidence(row)...)
		noteSkippedRows(&d)
		return d, nil
	}

	switch {
	case len(undecided) > 0:
		sort.Strings(undecided)
		d := rowDecision{state: model.ApplicabilityVersionUnknown, missing: undecided}
		if blockedByOS != nil {
			d.pkg, d.installed = blockedByOS.name, blockedByOS.fact.Version
			d.evidence = []model.FactValue{{Path: "pkg." + blockedByOS.name + ".version", Value: blockedByOS.fact.Version}}
		}
		d.notes = append(d.notes, "the rows could not be decided because facts are unknown")
		noteSkippedRows(&d)
		return d, nil
	case elsewhere != nil:
		d := rowDecision{
			state:     model.ApplicabilityVersionUnknown,
			pkg:       elsewhere.name,
			installed: elsewhere.fact.Version,
		}
		d.evidence = append(osEvidence(facts),
			model.FactValue{Path: "pkg." + elsewhere.name + ".version", Value: elsewhere.fact.Version})
		d.notes = append(d.notes, fmt.Sprintf("%s is installed and no row covers %s", elsewhere.name, describeOS(facts.OS)))
		return d, nil
	}
	return rowDecision{state: model.ApplicabilityNotApplicable}, nil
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

// installedFor returns the installed packages a row names, sorted by name.
// The package manager is not looked at here: it is part of the platform
// match.
func installedFor(row *model.Row, pkgs map[string]model.PkgFact) []installedMatch {
	if row.PackageKind != model.PackageSource {
		if p, ok := pkgs[row.Package]; ok {
			return []installedMatch{{name: row.Package, fact: p}}
		}
		return nil
	}
	var out []installedMatch
	for name, p := range pkgs {
		if p.EffectiveSource(name) == row.Package {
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
