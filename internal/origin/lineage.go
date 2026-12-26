package origin

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// New returns a World that remembers what it found out about its versions.
func New(distro string, releases []Release) World {
	return World{Distro: distro, Releases: releases, line: &line{}}
}

// line is what the versions of a package that somebody has seen tell about the
// line that the distribution develops on.
type line struct {
	seen  []sighting
	made  bool
	reach map[string]reach // by version
}

// sighting is a version that the distribution had: one that it has published, or
// the fixed version of a row.
type sighting struct {
	version, epoch string
	upstream       []int
	// marked is true for a version that names the release it was made for. It was
	// never on the line, but the line had its upstream series before.
	marked bool
}

// reach is what the sightings say about one build.
type reach struct {
	upstream []int
	epoch    string
	// known is true for a version that is a sighting itself.
	known bool
	// top is the highest sighting of the upstream series of the build that is
	// not above it.
	top string
	// below is the highest series of a sighting that is lower than that of the
	// build.
	below []int
	// went is true when the line had the same version of the software in a later
	// revision.
	went bool
}

// follows reports whether a build is known to come after a fix that was made on
// the development line in the version bound.
//
// Every later upload to that line has the fix. But a version that is higher need
// not be a later upload: upstream keeps several series, and a build of 3.3.2
// from another archive has nothing of what 3.2.11-2 fixed. So one of these has
// to be true:
//
//   - the distribution had this very version on the line;
//   - the versions have at most two numbers. Such software mostly has one series;
//   - both are of one upstream series, or the line had a version of the series of
//     the build at or after the fix and not after the build;
//   - the line had a series between the two, so that of the build began later;
//   - the fix came with the first version of an upstream series. All later series
//     branch off after it;
//   - the build has the number that Debian gives to an upload of a new version by
//     somebody else than its maintainer, such as 5.4.1-0.2, and the line had
//     5.4.1-1 after it. Nobody else counts like that.
func (w World) follows(p Package, bound string) bool {
	r := w.reachOf(p)
	fix := upstreamNumbers(p.Ecosystem, bound)
	if r.known || len(r.upstream) == 0 || len(fix) == 0 || epoch(bound) != r.epoch {
		return true // nothing to compare, or a new epoch, which only the distribution gives
	}
	n := max(len(fix), len(r.upstream))
	if compareSeries(fix, r.upstream, n) >= 0 || r.below != nil && compareSeries(fix, r.below, n) < 0 {
		return true
	}
	if len(r.upstream) <= 2 && len(fix) <= 2 {
		return true // software with such versions has one series, with few exceptions: 9.6p1, 10.2p1
	}
	scheme := p.Ecosystem.Scheme()
	return r.top != "" && atMost(scheme, bound, r.top) || at(fix, n-1) == 0 && firstRevision(p.Ecosystem, bound) ||
		r.went && w.Distro == "debian" && nonMaintainer.MatchString(p.compared())
}

// nonMaintainer matches 5.4.1-0.2, with or without the mark of a new build.
var nonMaintainer = regexp.MustCompile(`-0\.[1-9][0-9]*(\+b[0-9]+)?$`)

func (w World) reachOf(p Package) reach {
	v := WithoutBackport(rebuilt.ReplaceAllString(p.compared(), ""))
	l := w.line
	if l == nil {
		l = &line{}
	}
	if r, ok := l.reach[v]; ok {
		return r
	}
	if !l.made {
		l.seen, l.made = w.sightings(p), true
	}
	r := reach{upstream: upstreamNumbers(p.Ecosystem, v), epoch: epoch(v)}
	scheme := p.Ecosystem.Scheme()
	for _, s := range l.seen {
		if s.version == v && !s.marked {
			r.known = true
			break
		}
		if len(r.upstream) == 0 || len(s.upstream) == 0 || s.epoch != r.epoch {
			continue
		}
		if !s.marked && !r.went && software(p.Ecosystem, s.version) == software(p.Ecosystem, v) && less(scheme, v, s.version) {
			r.went = true
		}
		n := max(len(s.upstream), len(r.upstream))
		switch c := compareSeries(s.upstream, r.upstream, n); {
		case c == 0 && !s.marked && atMost(scheme, s.version, v):
			if r.top == "" || less(scheme, r.top, s.version) {
				r.top = s.version
			}
		case c < 0 && (r.below == nil || compareSeries(s.upstream, r.below, max(n, len(r.below))) > 0):
			r.below = s.upstream
		}
	}
	if l.reach == nil {
		l.reach = map[string]reach{}
	}
	l.reach[v] = r
	return r
}

// sightings collects the versions of a package that the feeds name.
func (w World) sightings(p Package) []sighting {
	have := map[string]bool{}
	var out []sighting
	add := func(list []string) {
		for _, v := range list {
			if v == "" || have[v] {
				continue
			}
			have[v] = true
			out = append(out, sighting{version: v, epoch: epoch(v), upstream: upstreamNumbers(p.Ecosystem, v), marked: w.madeForRelease(p.Ecosystem, v)})
		}
	}
	for _, r := range w.Releases {
		add(r.Versions)
		if r.Bounds != nil {
			add(r.Bounds())
		}
	}
	// 5.40.1-6+deb13u2 is an update of 5.40.1-6, which came to Debian 13 from the
	// line. 17.12-0+deb13u1 never was there.
	for _, s := range out {
		if v := plain(s.version); s.marked && v != s.version && w.Distro == "debian" && revision(p.Ecosystem, v) != "0" {
			add([]string{v})
		}
	}
	return out
}

// madeForRelease reports whether a version names the release that it was built
// for. Such a version was never on the development line. Those of Alpine do not
// tell.
func (w World) madeForRelease(eco model.Ecosystem, v string) bool {
	if eco != model.EcosystemDeb {
		return false
	}
	if w.Distro == "ubuntu" {
		return ubuntuUpdate.MatchString(v)
	}
	return debMark(v) != "" || Backport(v)
}

// upstreamNumbers returns the numbers that the version of the software begins
// with: 9, 4 for 1:9.4p1-1 and 3, 5, 0 for 3.5.0+ds1-1. Nil when it begins with
// something else.
func upstreamNumbers(eco model.Ecosystem, v string) []int {
	v = software(eco, v)
	_, v = cutEpoch(v)
	var out []int
	for v != "" && len(out) < 6 {
		n := 0
		for n < len(v) && v[n] >= '0' && v[n] <= '9' {
			n++
		}
		if n == 0 {
			break
		}
		out = append(out, number(v[:n]))
		if v = v[n:]; !strings.HasPrefix(v, ".") || n >= 8 { // 3.20250512.1 counts in days
			break
		}
		v = v[1:]
	}
	return out
}

// compareSeries compares the upstream series of two versions, which is what
// comes before the last of so many numbers. A version with fewer of them counts
// as one with zeros at the end.
func compareSeries(a, b []int, numbers int) int {
	for i := range numbers - 1 {
		if c := at(a, i) - at(b, i); c != 0 {
			return c
		}
	}
	return 0
}

func at(list []int, i int) int {
	if i < len(list) {
		return list[i]
	}
	return 0
}

// first matches the revision of a package that brought a new version of the
// software. A later revision adds something that this version lacks.
var first = regexp.MustCompile(`-(?:1|(?:0|1)ubuntu1|1build[0-9.]+)$`)

func firstRevision(eco model.Ecosystem, v string) bool {
	if eco == model.EcosystemAPK {
		return strings.HasSuffix(v, "-r0")
	}
	return first.MatchString(v) || taken.MatchString(v)
}

// fromUpstream reports whether the software itself has a fix in the version of a
// build. A release that is out takes new versions of the software for their
// fixes. Every later version of the same series has them too, whoever built it.
// That is how 17.12-1.pgdg13+1 has the fix of 17.11-0+deb13u1.
//
// Sometimes a release takes a new version and adds a fix that this version lacks.
// The other rows show it: another release has the fix in a later version of the
// series, or in a later revision of the same one. all are the claims of all
// releases.
func (w World) fromUpstream(p Package, c Claim, all []Claim) bool {
	if c.State != Clean || c.Before || !upstreamHas(p, c.Bound) {
		return false
	}
	have, want := upstreamNumbers(p.Ecosystem, p.compared()), upstreamNumbers(p.Ecosystem, c.Bound)
	for _, o := range all {
		if o.Release.Name == c.Release.Name && o.Bound == c.Bound {
			continue
		}
		if o.State == Affected && o.Bound == "" && slices.ContainsFunc(o.Release.Versions, func(v string) bool {
			n := upstreamNumbers(p.Ecosystem, v)
			return epoch(v) == epoch(c.Bound) && compareSeries(n, want, len(want)) == 0 && slices.Compare(n, want) >= 0
		}) {
			return false // a release has this version of the software and no fix
		}
		n := upstreamNumbers(p.Ecosystem, o.Bound)
		if o.Bound == "" || epoch(o.Bound) != epoch(c.Bound) || len(n) != len(want) || compareSeries(n, want, len(want)) != 0 || slices.Compare(n, want) < 0 {
			continue
		}
		if !firstRevision(p.Ecosystem, o.Bound) {
			return false
		}
		want = n
	}
	// A release that has patched this version of the software before does not
	// tell a patch from a fix of the version.
	base := software(p.Ecosystem, c.Bound)
	patched := func(v string) bool {
		return v != c.Bound && software(p.Ecosystem, v) == base && !firstRevision(p.Ecosystem, v)
	}
	if slices.ContainsFunc(c.Release.Versions, patched) || c.Release.Bounds != nil && slices.ContainsFunc(c.Release.Bounds(), patched) {
		return false
	}
	return slices.Compare(have, want) >= 0
}

// convention matches how Ubuntu names the release in the revision of an update:
// 1.7.28-0ubuntu1~22.04.1 and 1.10.3-0ubuntu0.16.04.5.
var convention = regexp.MustCompile(`^(?:ubuntu|build)N[.~]$`)

// markForm is how a version writes the release that it was made for, with N for
// every number: "ubuntuN~" for 1.7.28-0ubuntu1~22.04.1 and "+ubuntu" for
// 2.14.2-1+ubuntu22.04. Empty when it names none.
func markForm(v string) string {
	all := ubuntuMark.FindAllStringSubmatchIndex(v, -1)
	if len(all) == 0 {
		return ""
	}
	v = digits.ReplaceAllString(v[:all[len(all)-1][2]], "N")
	i := max(strings.LastIndex(v, "ubuntu"), strings.LastIndex(v, "build"))
	if i < 0 {
		return v[len(v)-1:]
	}
	if i > 0 && (v[i-1] == '~' || v[i-1] == '+') {
		i--
	}
	return v[i:]
}

var digits = regexp.MustCompile(`[0-9]+`)

// marksItself reports whether Ubuntu can have built a version that names one of
// its releases. Other vendors write the release too: 2.14.2-1+ubuntu22.04 is a
// package of Icinga. Ubuntu keeps to a form per package. When none of its
// versions is known, its convention counts, and so it does for a version of the
// software that the release has. Kernels for an older release have a convention of
// their own: 6.8.0-40.40~22.04.3.
func (w World) marksItself(source, v, release string) bool {
	form := markForm(v)
	if w.has(func(k string) bool { return markForm(k) == form }) {
		return true
	}
	if !convention.MatchString(form) && !(form == "~" && kernels.IsSource(model.EcosystemDeb, source)) {
		return false
	}
	var published []string
	for _, r := range w.Releases {
		if r.Name == release {
			published = append(published, r.Versions...)
		}
	}
	base := software(model.EcosystemDeb, v)
	return len(published) == 0 || slices.ContainsFunc(published, func(k string) bool { return software(model.EcosystemDeb, k) == base })
}

// leftOver returns the claim of the older release that a build is from, when the
// host has moved on and kept it: 5.4.0-20.el9_6.3 on RHEL 9.8. "Never affected"
// often means that the first build of the release had the fix already. That says
// nothing about a build from before. -1 when there is none.
func leftOver(p Package, here Claim, others []Claim) int {
	if p.Ecosystem == model.EcosystemRPM {
		if susePack(p.Version) != "" {
			return packBefore(p, here, others)
		}
		t := rpmTag(p.Version)
		return slices.IndexFunc(others, func(c Claim) bool { return t.minor != "" && c.Release.Name == t.major+"."+t.minor })
	}
	return slices.IndexFunc(others, func(c Claim) bool { return olderHas(p, here.Release, c.Release) })
}

// hasOlder reports whether anything is known about the package in a release before
// one.
func (w World) hasOlder(r Release) bool {
	return slices.ContainsFunc(w.Releases, func(o Release) bool { return Later(r.Name, o.Name) })
}

// olderSays answers for a build that the row of the release calls not affected,
// when an older release knows better. ok is false when it has nothing to say.
//
//   - Red Hat keeps minor releases with updates of their own, and their numbers do
//     not go up from one to the next: libxslt was fixed in 1.1.32-8.el8_8.1 for RHEL
//     8.8 and in 1.1.32-6.4.el8_10 for 8.10. A machine that was updated from the one
//     to the other keeps 1.1.32-8.el8_8 without the fix, because its number is
//     higher. The same holds for a machine that stays on 8.8 when the rows for 8.8 do
//     not name the flaw.
//   - "Never affected" of Alpine means that the first version of the release had the
//     fix. A build from before can be on a machine that was upgraded. The first
//     version tells, and without it the upstream series. Alpine names a flaw for a
//     release only when an update fixes it there, so the silence of the release that
//     the build is from means nothing.
func (w World) olderSays(p Package, here Claim, o Origin, others []Claim) (Answer, bool) {
	if here.State != Clean || here.Before || o.Kind != Own && o.Kind != Open {
		return Answer{}, false
	}
	switch p.Ecosystem {
	case model.EcosystemAPK:
		known := here.Release.First != ""
		switch {
		case here.Bound != "", o.kept != "" && leftOver(p, here, others) >= 0:
			return Answer{}, false
		case known && !before(p, here.Release), !known && o.kept == "" && sameLine(p, here.Release):
			return Answer{State: Clean, By: -1}, true
		}
		newest := -1
		for i, c := range others {
			if c.State == Affected && c.Bound != "" && Later(here.Release.Name, c.Release.Name) && (newest < 0 || Later(c.Release.Name, others[newest].Release.Name)) {
				newest = i
			}
		}
		if newest >= 0 {
			return Answer{State: Affected, By: newest, Why: fmt.Sprintf("%s %s is a build from before %s, and an older release has the fix in a later version", p.Name, p.compared(), Title(w.Distro, here.Release.Name))}, true
		}
		if !known && o.kept == "" {
			return Answer{State: Clean, By: -1}, true // nothing shows that the build is from before
		}
		why := fmt.Sprintf("%s %s is a build from before %s. That this release never had the flaw holds for its own builds", p.Name, p.compared(), Title(w.Distro, here.Release.Name))
		if i := slices.IndexFunc(others, func(c Claim) bool { return c.State == Affected && c.Bound != "" && !Developing(c.Release.Name) }); i >= 0 {
			return Answer{State: Affected, By: i, Why: why + ", and another release has the fix in a later version"}, true
		}
		return Answer{State: Undetermined, By: -1, Why: why + ", and the release that it is from says nothing about it"}, true
	case model.EcosystemRPM:
		if i := fixedLater(p, here, others); w.Distro == "rhel" && i >= 0 {
			return Answer{State: Undetermined, By: -1, One: true, Why: fmt.Sprintf("%s %s is a build from before %s, which got a repair of this flaw in %s. That %s never had the flaw holds for later builds",
				p.Name, p.compared(), Title(w.Distro, others[i].Release.Name), others[i].Bound, Title(w.Distro, here.Release.Name))}, true
		}
		if w.Distro != "rhel" || here.Bound == "" || o.kept == "" && !laterMinor(p, here.Bound) {
			return Answer{}, false // nobody else keeps minor releases with updates of their own
		}
		have := rpmTag(p.compared())
		i, from := leftOver(p, here, others), have.major+"."+have.minor
		switch {
		case i >= 0 && others[i].State == Affected:
			return Answer{State: Affected, By: i, Why: fmt.Sprintf("%s %s was built for %s. That its number is above %s, the fixed version of %s, says nothing", p.Name, p.compared(), Title(w.Distro, from), here.Bound, Title(w.Distro, here.Release.Name))}, true
		case i >= 0 && others[i].State == Clean:
			return Answer{State: Clean, By: -1}, true
		case number(rpmTag(here.Bound).minor) > number(have.minor) && rpmStem(here.Bound) != rpmStem(p.compared()):
			return Answer{State: Undetermined, By: -1, Why: fmt.Sprintf("%s %s was built for %s, and %s, the fixed version, for a later one. The numbers of two minor releases do not tell which one has a fix", p.Name, p.compared(), Title(w.Distro, from), here.Bound)}, true
		}
		return Answer{State: Clean, By: -1}, w.updateOf(p, here, o)
	}
	return Answer{}, false
}

// fixedLater returns the claim of a minor release of RHEL that got a repair of a flaw
// which the main stream "never had", when the build is from an older minor release that
// says nothing itself. -1 otherwise. Red Hat calls RHEL 8 not affected by CVE-2021-47293
// and repaired it in the kernel of 8.6, so 8.10 came out with the repair, and a kernel of
// 8.1 did not.
func fixedLater(p Package, here Claim, others []Claim) int {
	if here.Bound != "" || strings.Contains(here.Release.Name, ".") || leftOver(p, here, others) >= 0 {
		return -1
	}
	return slices.IndexFunc(others, func(c Claim) bool { return c.State == Affected && c.Bound != "" && FromBefore(p, c.Release.Name) })
}

// FromBefore reports whether a build of RHEL names a minor release before this one.
func FromBefore(p Package, release string) bool {
	have := rpmTag(p.compared())
	major, minor, ok := strings.Cut(release, ".")
	return ok && have.minor != "" && major == have.major && number(minor) > number(have.minor)
}

// laterMinor reports whether a fixed version is a build of the same software for a later
// minor release of RHEL. On a host that stays on the older one its number says nothing:
// gdk-pixbuf2 2.36.12-7.el8_4 has another fix than 2.36.12-6.el8_10. Newer software has
// the fix from upstream.
func laterMinor(p Package, bound string) bool {
	have, fixed := rpmTag(p.compared()), rpmTag(bound)
	plain := func(v string) string { return software(p.Ecosystem, strings.TrimPrefix(v, "0:")) }
	return have.minor != "" && have.major == fixed.major && number(fixed.minor) > number(have.minor) && plain(p.compared()) == plain(bound)
}

// kept returns the claim of an older release that a deb is from and that says "not
// affected", -1 without one. The release of the host has another version, and the
// older one has published exactly this build, so its rows are the ones about it.
func (w World) kept(p Package, here Claim, others []Claim) int {
	if p.Ecosystem != model.EcosystemDeb {
		return -1
	}
	return slices.IndexFunc(others, func(c Claim) bool {
		return c.State == Clean && olderHas(p, here.Release, c.Release) && (c.Bound == "" || w.Holds(p, c, w.Origin(p, c.Release.Name, c.Release)))
	})
}

// keptFrom names the newest older release that a build is from. See olderHas.
func (w World) keptFrom(p Package, here Release) string {
	from := ""
	for _, r := range w.Releases {
		if olderHas(p, here, r) && (from == "" || Later(r.Name, from)) {
			from = r.Name
		}
	}
	return from
}

// olderHas reports whether a build is from an older release: that one has it, and
// the release itself, whose versions are known, has a later one. Debian shows it
// by the version, with or without the mark of an update. For Alpine the first and
// the last version of a release tell, and without the first one the upstream series.
func olderHas(p Package, here, other Release) bool {
	if !Later(here.Name, other.Name) || len(here.Versions) == 0 {
		return false
	}
	switch p.Ecosystem {
	case model.EcosystemDeb:
		v := rebuilt.ReplaceAllString(p.Version, "")
		return Had(other, v) && !Had(here, v)
	case model.EcosystemAPK:
		if here.First == "" {
			return sameLine(p, other) && !sameLine(p, here)
		}
		return before(p, here) && (sameLine(p, other) || other.First != "" && !before(p, other) && atMost(model.SchemeAPK, p.Version, newest(model.SchemeAPK, other.Versions)))
	}
	return false
}

// before reports whether an apk is older than the version that a release came out
// with.
func before(p Package, r Release) bool {
	return r.First != "" && less(model.SchemeAPK, p.Version, r.First)
}

// UpTo reports whether an apk can be a version that a release has had or that one
// before it had: it is not above the last one, or of its upstream series.
func UpTo(p Package, r Release) bool {
	return p.Ecosystem == model.EcosystemAPK && len(r.Versions) > 0 && (atMost(model.SchemeAPK, p.Version, newest(model.SchemeAPK, r.Versions)) || sameLine(p, r))
}

// sameLine reports whether a release of Alpine is known to have had a version of
// the upstream series of a build. Alpine names only the last version of each.
func sameLine(p Package, r Release) bool {
	n := upstreamNumbers(p.Ecosystem, p.Version)
	return slices.ContainsFunc(r.Versions, func(k string) bool {
		o := upstreamNumbers(p.Ecosystem, k)
		return slices.Equal(n, o) || len(n) > 2 && len(o) == len(n) && compareSeries(n, o, len(n)) == 0
	})
}

// hint returns the first claim that the development line has the fix of a flaw in
// a version of the software that is older than the build. It is no proof, and it
// is enough to doubt that "no fix" of a release holds for the build.
func (w World) hint(p Package, claims []Claim) *Claim {
	have := upstreamNumbers(p.Ecosystem, p.compared())
	for i := range claims {
		c := &claims[i]
		if c.State == Clean && !c.Before && c.Bound != "" && !w.madeForRelease(p.Ecosystem, c.Bound) && epoch(c.Bound) == epoch(p.compared()) && slices.Compare(upstreamNumbers(p.Ecosystem, c.Bound), have) < 0 {
			return c
		}
	}
	return nil
}

func (w World) hinted(here Claim, c *Claim) string {
	return fmt.Sprintf(". %s has no fix, and the first version with one in %s is %s, which is older than this build", Title(w.Distro, here.Release.Name), Title(w.Distro, c.Release.Name), c.Bound)
}

// otherKernel recognises a kernel that the release does not have, by its upstream
// series. A release keeps the series that it came with. So a kernel of Debian or
// Ubuntu is from the release that has its series, newer or older: a machine that
// was upgraded runs the old kernel until it is started again. One for Enterprise
// Linux in another series is from nobody whose rows are here.
func (w World) otherKernel(p Package, r Release) (Origin, bool) {
	have, want := series(p.Version), kernels.Series(w.Distro, r.Name, p.Source)
	if want == "" || have == "" || have == want {
		return Origin{}, false
	}
	o := Origin{Kind: Elsewhere, Home: kernels.ReleaseOf(w.Distro, have, p.Source), Why: fmt.Sprintf("is a kernel of the series %s, and %s has %s", have, Title(w.Distro, r.Name), want)}
	// What Debian develops on has every series after the last release, and its rows
	// speak for them.
	o.series = o.Home != "" || w.Distro != "debian"
	if p.Ecosystem == model.EcosystemRPM {
		o.Kind, o.Vendor = Foreign, true
	}
	return o, true
}

// isKernel reports whether a package is a kernel, whose versions follow rules of
// their own.
func isKernel(p Package) bool { return kernels.IsSource(p.Ecosystem, p.Source) }
