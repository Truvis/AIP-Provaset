package eval

import (
	"slices"

	"provaset/internal/model"
	"provaset/internal/origin"
	"provaset/internal/vercmp"
)

// Feeds is what the rows of the public feeds know beyond the rows of a
// detection. Package rows implements it. It helps to find out whether an
// installed build can come from the release that a row is about.
type Feeds interface {
	// Known returns the versions of a source package that the releases of a
	// distribution have published.
	Known(distro, source string) []origin.Release
	// Claims returns what the rows of all releases of a distribution say about
	// one CVE and one build.
	Claims(id, distro string, p origin.Package, module string) []origin.Claim
}

// build is the installed package in the form in which its origin is looked at.
func (m installedMatch) build(row *model.Row) origin.Package {
	p := origin.Of(row.Ecosystem, m.name, m.fact)
	if m.kernel != "" {
		p.Version = m.kernel
	}
	p.Compared = m.version(row)
	return p
}

// world is what is known about a source package in all releases.
func (a *applicability) world(source string) origin.World {
	w, ok := a.worlds[source]
	if !ok {
		var releases []origin.Release
		if a.feeds != nil {
			releases = a.feeds.Known(a.facts.OS.ID, source)
		}
		w = origin.New(a.facts.OS.ID, releases)
		a.worlds[source] = w
	}
	return w
}

// history is what the feeds know about a package in the release of a row.
func (a *applicability) history(release, source string) origin.Release {
	for _, r := range a.world(source).Releases {
		if r.Name == release {
			return r
		}
	}
	return origin.Release{Name: release}
}

// versionFor returns the VERSION_ID whose rows decide about an installed build:
// that of the target, or that of the release that the build was made for when
// it is another one and the detection has a row for it.
func (a *applicability) versionFor(row *model.Row, m installedMatch) string {
	version := a.facts.OS.VersionID
	if row.Distro != a.facts.OS.ID {
		return version
	}
	p := m.build(row)
	// Seen from the release of the target, whatever release the row is for. Seen from
	// its own, the kernel of the release before is a build like any other.
	home := a.world(p.Source).Origin(p, version, a.history(a.releaseHere(row), p.Source)).Home
	if model.ReleaseMatches(row.Release, version) {
		// Seen from a row of the target. Any other row for the build's own
		// release goes first.
		if home == "" || !slices.ContainsFunc(a.rows, func(r model.Row) bool { return samePackage(&r, row) && model.ReleaseMatches(r.Release, home) }) {
			return version
		}
		return home
	}
	if home != "" && model.ReleaseMatches(row.Release, home) {
		return home
	}
	return version
}

// releaseHere is the release of the target in the words of the rows about a package,
// the VERSION_ID when none is for it.
func (a *applicability) releaseHere(row *model.Row) string {
	version := a.facts.OS.VersionID
	if model.ReleaseMatches(row.Release, version) {
		return row.Release
	}
	for i := range a.rows {
		if r := &a.rows[i]; samePackage(r, row) && model.ReleaseMatches(r.Release, version) {
			return r.Release
		}
	}
	for _, r := range a.world(row.Package).Releases {
		if model.ReleaseMatches(r.Name, version) {
			return r.Name
		}
	}
	return version
}

// hasBackportRow reports whether another row of the detection for this platform
// has its bound in the backports archive that a build comes from. The row for the
// release then says nothing about the build. A row about the same package as the
// one for the release is another range of it (ranges) and does not count here.
func (a *applicability) hasBackportRow(row *model.Row, m installedMatch) bool {
	if row.Ecosystem != model.EcosystemDeb || !origin.Backport(m.version(row)) || origin.Backport(row.Fixed) {
		return false
	}
	return slices.ContainsFunc(a.rows, func(r model.Row) bool {
		return a.onPlatform(&r) && !samePackage(&r, row) && origin.Backport(r.Fixed) && (r.PackageKind == model.PackageBinary && r.Package == m.name || r.PackageKind == model.PackageSource && r.Package == m.source())
	})
}

// fromElsewhere reports whether a build was made for another release than the
// one of the target.
func (a *applicability) fromElsewhere(row *model.Row, m installedMatch) bool {
	p := m.build(row)
	return a.world(p.Source).Origin(p, a.facts.OS.VersionID, a.history(row.Release, p.Source)).Kind == origin.Elsewhere
}

// samePackage reports whether two rows are about one package of a distribution.
func samePackage(a, b *model.Row) bool { return a.Distro == b.Distro && packageKey(a) == packageKey(b) }

func packageKey(row *model.Row) string {
	return string(row.Ecosystem) + " " + string(row.PackageKind) + " " + row.Package + " " + row.Module
}

// claimOf is what one row says about one build by its version.
func (a *applicability) claimOf(row *model.Row, m installedMatch) (origin.Claim, error) {
	version := m.version(row)
	d, err := decideRow(row, m.name, version, a.compare)
	if err != nil {
		return origin.Claim{}, err
	}
	c := origin.Claim{Release: a.history(row.Release, m.source()), State: origin.Clean, Row: row}
	switch {
	case d.state == model.ApplicabilityAffected:
		c.State = origin.Affected
	case row.Introduced != "" && row.Status != model.StatusNotAffected:
		older, err := a.compare(row.Ecosystem.Scheme(), version, row.Introduced)
		if err != nil {
			return c, err
		}
		c.Before = older < 0
	}
	if row.Status == model.StatusFixed {
		c.Bound = row.Fixed
	}
	return c, nil
}

// doubt looks at a build that a row calls not affected. The answer is the
// evidence that the row can speak for it, or what the rows of other releases
// say, those of the detection first.
func (a *applicability) doubt(row *model.Row, m installedMatch) (origin.Answer, origin.Claim, error) {
	version := a.versionFor(row, m)
	here, err := a.claimOf(row, m)
	if err != nil {
		return origin.Answer{}, here, err
	}
	var others []origin.Claim
	p := m.build(row)
	for i := range a.rows {
		r := &a.rows[i]
		if r == row || !samePackage(r, row) || r.Release == row.Release || slices.ContainsFunc(others, func(c origin.Claim) bool { return c.Release.Name == r.Release }) {
			continue
		}
		if r, err = a.inRange(a.ranges(r), m); err != nil {
			return origin.Answer{}, here, err
		}
		one, err := a.claimOf(r, m)
		if err != nil {
			return origin.Answer{}, here, err
		}
		others = append(others, one)
	}
	if a.feeds != nil {
		for _, id := range a.ids {
			for _, c := range a.feeds.Claims(id, a.facts.OS.ID, p, m.fact.Module) {
				if c.Release.Name != row.Release && !slices.ContainsFunc(others, func(o origin.Claim) bool { return o.Release.Name == c.Release.Name }) {
					others = append(others, c)
				}
			}
		}
	}
	answer := a.world(p.Source).Judge(p, version, here, others)
	if answer.By >= 0 {
		here = others[answer.By]
		verb := " decides"
		if answer.State == origin.Undetermined {
			verb = " has no answer"
		}
		answer.Why += ". The row for " + origin.Title(a.facts.OS.ID, here.Release.Name) + verb
	}
	return answer, here, nil
}

// upstream returns the version of the software in a package that another vendor
// built, if it can be compared with the versions of product rows.
func upstream(m installedMatch) (string, bool) {
	v := origin.Upstream(m.fact)
	_, err := vercmp.Compare(model.SchemeGeneric, v, v)
	return v, v != "" && err == nil
}
