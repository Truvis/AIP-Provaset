// Package origin tells whether an installed build can come from the release
// that a row is about.
//
// A row of one release says "fixed from version X". That holds for the builds
// of this release and for nothing else. A build of a newer release, of another
// stream or of another vendor mostly sorts above X as well, whether it has the
// fix or not. So "not affected" needs evidence (docs/SPEC.md section 5.2), and
// this package looks at what there is: the mark of the release in the version,
// the versions that the release has published, the vendor of an rpm, the commit
// of an apk, and what the rows of newer releases say.
//
// Two facts make most answers easy.
//
//   - A distribution develops on one line (unstable, the next Ubuntu, edge),
//     and its releases branch off from it. A fix that was made on that line is
//     in every later build of the distribution, whatever release it is for. A
//     fix that was made for one release is in the later builds of this release
//     only. The version mostly tells the two apart: 3.7-3.1 against
//     3.6-4+deb12u2.
//   - Updates of a release carry on from the version the release has:
//     8.9p1-3ubuntu0.10 is an update of 8.9p1-3, and 9.6p1-3ubuntu13 is not.
//
// Package eval uses it for the rows of single detections and package rows for
// those of the feeds, so that both give one answer. It imports model, vercmp
// and kernels.
package origin

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Package is one installed build.
type Package struct {
	Ecosystem model.Ecosystem
	Name      string // binary package
	Source    string // source package, for a kernel under the name of its rows
	Version   string // version of the source package
	// Compared is the version a row was compared with. Empty means Version.
	// It differs for a row about a binary package.
	Compared string
	// Vendor is who built it, as model.PkgFact has it.
	Vendor string
}

func (p Package) compared() string {
	if p.Compared != "" {
		return p.Compared
	}
	return p.Version
}

// Of makes the Package of an installed binary package.
func Of(eco model.Ecosystem, name string, fact model.PkgFact) Package {
	source, version := kernels.Alias(fact.EffectiveSource(name), fact.EffectiveSourceVersion())
	return Package{Ecosystem: eco, Name: name, Source: source, Version: version, Vendor: fact.Vendor}
}

// Release is what is known about one package in one release.
type Release struct {
	// Name is the release of a row: "12", "22.04", "9.4", "9". A name that is
	// no number, "sid" or "edge", stands for the line that the distribution
	// develops on.
	Name string
	// Versions are source versions that the release has published. Empty when
	// nobody told.
	Versions []string
	// All is true when Versions has every version that was published, from the
	// first one in it to the last. A version between them that is missing was
	// never part of the release.
	All bool
	// First is the version that the release came out with. Empty when nobody told.
	// It is asked for Alpine only, whose Versions have the newest one alone.
	First string
	// Bounds returns every fixed version that the rows of the release name for
	// the package. They are versions that somebody has seen. May be nil.
	Bounds func() []string
}

// World is what is known about one package in a distribution.
type World struct {
	Distro string // os-release ID
	// Releases may be empty. Judge adds those of its claims.
	Releases []Release

	line *line // see New
}

// Kind says what the evidence about a build comes to.
type Kind uint8

const (
	// Open: nothing speaks for the release and nothing against it.
	Open Kind = iota
	// Own: the build can come from the release.
	Own
	// Elsewhere: the distribution built it for another release, or nobody
	// knows for which.
	Elsewhere
	// Foreign: another vendor built it, or another stream of the distribution.
	// No row of the release says anything about it.
	Foreign
)

// Origin is where a build comes from, seen from one release.
type Origin struct {
	Kind Kind
	// Home is the release that the build is for, when Kind is Elsewhere and
	// the version or the feed tells.
	Home string
	// Why completes the sentence "<package> <version> ...", for Elsewhere and
	// Foreign.
	Why string
	// between is true for an Own build of Debian without a mark, when the last
	// version of the release came with a new upstream version. The build can be
	// the one that the release came with, or one that was never in it. Neither
	// has a fix whose version names the release.
	between bool
	// guess is true for an Own build of which only this is known: it is not
	// above the version that the release has.
	guess bool
	// kept is the older release that has published an Own or Open build, when this
	// one, as far as it is known, has not. "" for every other build.
	kept string
	// leftover is true for an Own build of SUSE that names an older service pack.
	// Unlike kept it says nothing against a fixed version: the numbers of SUSE go up
	// from one service pack to the next.
	leftover bool
	// Vendor is true for a Foreign build whose builder is another one than the
	// distribution. It mostly is the software as it was published, without the
	// fixes that a distribution takes back to an older version.
	Vendor bool
	// backport is true for a build from the backports archive of the release.
	backport bool
	// series is true for a kernel of another upstream series than that of the
	// release, except a backport and what Debian develops on. The numbers of its
	// fixes are those of its own release and of no other one.
	series bool
}

// OtherSeries reports whether a build is the kernel of another release. Nothing but
// the rows of that release says anything about it.
func (o Origin) OtherSeries() bool { return o.series }

// Kept is the older release that has published the build, when the one that it is
// seen from has not: the machine was upgraded and kept it. "" for every other build.
func (o Origin) Kept() string { return o.kept }

// State is what rows say about a build.
type State uint8

const (
	Undetermined State = iota // nobody can tell
	Clean                     // not affected
	Affected
)

func (s State) String() string {
	return [...]string{"undetermined", "not affected", "affected"}[s]
}

// Claim is what the rows of one release say about one flaw and one build, by
// comparing versions and nothing else.
type Claim struct {
	Release Release
	State   State
	// Bound is the fixed version that State rests on. Empty for a row without
	// one.
	Bound string
	// Before is true when the build is older than the first affected version.
	Before bool
	// Row is the row in the form in which a report shows it. May be nil.
	Row *model.Row
}

// Answer is the result of Judge.
type Answer struct {
	State State
	// By is the index of the claim of another release that decided, or that
	// has no answer either. -1 when there is none.
	By int
	// Why says why the row of the release does not decide. Empty when it does.
	Why string
	// Vendor is that of the Origin.
	Vendor bool
	// One is true when nobody knows about this flaw, although the build is known.
	One bool
}

// Judge checks the claim of a release about a build that may not be one of its
// own. others are the claims of the other releases.
//
// "Not affected" has to be shown. "Affected" stands for a build of the release
// and for one that nobody can place. A build that is known to be from a newer
// release, or that is newer than the whole release, can have a fix that the
// release has under a higher number or not at all. Then the rows of the release
// that it is from decide. So do those of an older release that has published this
// very version, on a machine that was upgraded half-way: a flaw can be younger
// than the build.
func (w World) Judge(p Package, release string, here Claim, others []Claim) Answer {
	if here.State == Undetermined {
		return Answer{State: Undetermined, By: -1}
	}
	w.Releases = append(slices.Clip(w.Releases), here.Release)
	for _, c := range others {
		w.Releases = append(w.Releases, c.Release)
	}
	if here.State == Clean && namedBy(p, here, w.Distro) {
		return Answer{State: Clean, By: -1}
	}
	o := w.Origin(p, release, here.Release)
	all := append(slices.Clip(others), here)
	if o.series && !slices.ContainsFunc(others, func(c Claim) bool { return o.Home != "" && model.ReleaseMatches(c.Release.Name, o.Home) }) {
		return Answer{State: Undetermined, By: -1, Why: p.Name + " " + p.compared() + " " + o.Why}
	}
	if a, ok := w.olderSays(p, here, o, others); ok {
		return a
	}
	if here.State == Clean && (w.Holds(p, here, o) || o.Kind == Open && closest(p, here, others) || w.fromUpstream(p, here, all)) {
		return Answer{State: Clean, By: -1}
	}
	if here.State == Clean && here.Bound == "" && (o.kept != "" || o.leftover) {
		i := leftOver(p, here, others)
		if i < 0 || others[i].State == Clean {
			return Answer{State: Clean, By: -1}
		}
		return Answer{State: others[i].State, By: i, Why: fmt.Sprintf("%s %s was built for %s. That %s never had the flaw holds for its own builds", p.Name, p.compared(), Title(w.Distro, others[i].Release.Name), Title(w.Distro, here.Release.Name))}
	}
	if here.State == Affected && o.Kind != Foreign {
		if i := w.kept(p, here, others); i >= 0 {
			return Answer{State: Clean, By: i, Why: fmt.Sprintf("%s %s was published for %s, whose rows answer for it", p.Name, p.compared(), Title(w.Distro, others[i].Release.Name))}
		}
	}
	a := Answer{State: Undetermined, By: -1}
	withheld, _ := Withheld(p.compared(), here.Bound)
	if o.Kind != Foreign {
		a = w.elsewhere(p, o, release, others)
		if withheld && here.State == Clean && o.Kind != Elsewhere && a.State != Clean {
			// A newer version of the software for everybody, after a fix for
			// subscribers. That another release has a higher number says nothing.
			a = Answer{State: Undetermined, By: -1}
		}
	} else if i := slices.IndexFunc(others, func(c Claim) bool { return w.fromUpstream(p, c, all) }); i >= 0 {
		return Answer{State: Clean, By: i}
	}
	if o.Kind == Foreign && isKernel(p) && a.State == Undetermined {
		// "No fix" of a distribution is about its own kernel, which is another one.
		return Answer{State: Undetermined, By: -1, Vendor: o.Vendor, Why: p.Name + " " + p.compared() + " " + o.Why}
	}
	if here.State == Affected && o.Kind == Foreign {
		return w.othersBuild(p, o, here, others)
	}
	if here.State == Affected {
		own := o.backport && Backport(here.Bound) // the row is about the backports themselves
		later := !own && (o.backport || Later(o.Home, release))
		switch {
		case o.Kind != Elsewhere || here.Bound != "" && !later, a.State == Affected && here.Bound == "":
			return Answer{State: Affected, By: -1}
		case a.State == Undetermined && a.By < 0 && here.Bound == "" && !isKernel(p) && w.hint(p, others) != nil:
			return Answer{State: Undetermined, By: -1, Why: p.Name + " " + p.compared() + " " + w.why(p, here, o) + w.hinted(here, w.hint(p, others))}
		case a.State == Undetermined && p.Ecosystem != model.EcosystemRPM:
			// Numbers of deb and apk versions go up from release to release. A
			// build of RHEL 9.5 can have a lower one than the fix for 9.4.
			return Answer{State: Affected, By: -1}
		}
	} else if a.State == Undetermined && a.By < 0 && o.Kind != Foreign && (here.Bound == "" || w.sameEpoch(p, here.Bound)) &&
		(w.mainLine(p, here.Release, here.Bound) || slices.ContainsFunc(others, func(c Claim) bool {
			// Two releases with one fixed version took it from the same line, before
			// they began. A build that nothing speaks against is from after that.
			return here.Bound != "" && !esm.MatchString(here.Bound) && c.Bound == here.Bound && (o.Kind == Open || w.follows(p, c.Bound)) || c.State == Clean && w.mainLine(p, c.Release, c.Bound)
		})) {
		return Answer{State: Clean, By: -1}
	}
	a.Why, a.Vendor = p.Name+" "+p.compared()+" "+w.why(p, here, o), o.Vendor
	return a
}

// namedBy reports whether a deb is the very version that the row of the release
// gives as its fix. Then its marks need no reading, whatever other versions of the
// package look like: 2:4.13.17~dfsg-0ubuntu0.21.04.1 is the fix of Ubuntu 20.04.
func namedBy(p Package, here Claim, distro string) bool {
	return p.Ecosystem == model.EcosystemDeb && here.Bound != "" && p.compared() == here.Bound && (p.Vendor == "" || strings.EqualFold(p.Vendor, distro))
}

// othersBuild judges a build of another vendor that the row of the release calls
// affected. That the distribution has no fix says nothing about the software of
// somebody else when the line that the distribution develops on has it in an
// older version. Otherwise "affected" stands, with the remark that the row is
// about other packages.
func (w World) othersBuild(p Package, o Origin, here Claim, others []Claim) Answer {
	why := p.Name + " " + p.compared() + " " + o.Why
	if c := w.hint(p, others); c != nil && here.Bound == "" {
		return Answer{State: Undetermined, By: -1, Vendor: o.Vendor, Why: why + w.hinted(here, c)}
	}
	return Answer{State: Affected, By: -1, Vendor: o.Vendor, Why: why + ". The row for " + Title(w.Distro, here.Release.Name) + " is about its own packages"}
}

// closest reports whether an apk belongs to the versions that the release
// follows, when nobody told which versions it has published. A stable release of
// Alpine takes updates of the series it has, without a mark of its own: after
// the fix in 22.22.1-r0 comes 22.24.0-r0, while the next release fixed the flaw
// in 24.14.1-r0. A build that is as close to the fixed version of a release that
// calls it affected can be from there.
func closest(p Package, here Claim, others []Claim) bool {
	if p.Ecosystem != model.EcosystemAPK || here.Bound == "" {
		return false
	}
	near, least := common(p.compared(), here.Bound), 2
	for _, c := range others {
		if c.State == Affected && c.Bound != "" {
			least = common(p.compared(), c.Bound) + 1
			if near < least {
				return false
			}
		}
	}
	return near >= least
}

// common returns how many numbers two upstream versions begin with in common.
func common(a, b string) int {
	x, y := strings.Split(apkStem(a), "."), strings.Split(apkStem(b), ".")
	n := 0
	for n < min(len(x), len(y)) && x[n] == y[n] {
		n++
	}
	return n
}

// elsewhere asks the other releases about a build that is not from the release
// of the host.
//
// When it is known where the build comes from, the rows of that release answer.
// Otherwise the first newer release that can have it does, and after all of them
// the line that the distribution develops on: every build that no release knows
// is from there.
func (w World) elsewhere(p Package, o Origin, release string, others []Claim) Answer {
	home := o.Home
	if home == "" && p.Ecosystem == model.EcosystemRPM {
		home = rpmTag(p.Version).major // a build without a minor release is from the main stream
	}
	order := make([]int, 0, len(others))
	for i, c := range others {
		if Developing(c.Release.Name) || home != "" && model.ReleaseMatches(c.Release.Name, home) || home == "" && Later(c.Release.Name, release) {
			order = append(order, i)
		}
	}
	slices.SortStableFunc(order, func(i, j int) int {
		a, b := others[i].Release.Name, others[j].Release.Name
		switch {
		case Developing(a) != Developing(b):
			return compareBool(Developing(a), Developing(b))
		case home != "":
			return len(b) - len(a) // a minor release before its major one
		case Later(a, b):
			return 1
		case Later(b, a):
			return -1
		}
		return 0
	})
	unfixed := -1
	for _, i := range order {
		c := others[i]
		from := w.Origin(p, c.Release.Name, c.Release)
		switch dev := Developing(c.Release.Name); {
		case c.State == Undetermined:
			return Answer{State: Undetermined, By: i}
		case c.State == Affected && (dev && home != "" || !dev && from.Kind == Elsewhere):
			// The build is not from there. Another release may know the fix.
			if unfixed < 0 && !dev {
				unfixed = i
			}
		case c.State == Affected:
			return Answer{State: Affected, By: i}
		case dev && home != "" && c.Bound == "" && isKernel(p):
			// The line never had the flaw. The kernel that a release keeps takes the
			// updates of its own series, and one of these can have brought it.
		case w.Holds(p, c, from) || w.mainLine(p, c.Release, c.Bound):
			return Answer{State: Clean, By: i}
		}
	}
	if unfixed >= 0 && (isKernel(p) || w.hint(p, others) == nil) {
		return Answer{State: Affected, By: unfixed}
	}
	return Answer{State: Undetermined, By: -1}
}

// Developing reports whether a release is no release but the line that the
// distribution develops on: "sid" of Debian and "edge" of Alpine. Releases have
// numbers.
func Developing(name string) bool {
	return name != "" && name != model.ReleaseAll && (name[0] < '0' || name[0] > '9')
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// Holds reports whether the claim "not affected" of a release holds for a build
// whose origin, seen from that release, is o.
func (w World) Holds(p Package, c Claim, o Origin) bool {
	if c.Before {
		return true
	}
	if c.Bound == "" && p.Ecosystem == model.EcosystemAPK && c.Release.First != "" {
		return (o.Kind == Own || o.Kind == Open) && !before(p, c.Release)
	}
	if c.Bound == "" {
		return (o.Kind == Own || o.Kind == Open) && o.kept == "" && !o.leftover && (p.Ecosystem != model.EcosystemAPK || !w.hasOlder(c.Release))
	}
	if w.Distro == "rhel" && (o.kept != "" || laterMinor(p, c.Bound)) {
		return false // olderSays has the answer
	}
	return w.updateOf(p, c, o)
}

// updateOf reports whether a build is an update of the fixed version of a claim, or
// has the fix for another reason that does not depend on who kept it.
func (w World) updateOf(p Package, c Claim, o Origin) bool {
	if upstreamOnly(p, c.Bound) {
		return true
	}
	if withheld, _ := Withheld(p.compared(), c.Bound); withheld || !w.sameEpoch(p, c.Bound) {
		return false
	}
	if Backport(p.Version) && Backport(c.Bound) && o.backport {
		return true // both are from the backports archive
	}
	if p.Ecosystem == model.EcosystemRPM && !o.Vendor && rpmProduct(p.Version) != "" && rpmProduct(p.Version) == rpmProduct(c.Bound) {
		return true // both are for one product, and the package has rows of Enterprise Linux as well
	}
	if (o.guess || Developing(c.Release.Name)) && !isKernel(p) && !w.madeForRelease(p.Ecosystem, c.Bound) && !w.follows(p, c.Bound) {
		return false
	}
	return o.Kind == Own && !passes(p, c.Release, c.Bound, o) || o.Kind == Open && w.carriesOn(p, c.Release.Name, c.Bound)
}

// why says why a claim does not hold.
func (w World) why(p Package, c Claim, o Origin) string {
	withheld, _ := Withheld(p.compared(), c.Bound)
	switch {
	case o.Why != "":
		return o.Why
	case withheld:
		return fmt.Sprintf("does not carry the mark of Ubuntu Pro, and the fixed version of %s, %s, is for its subscribers only", Title(w.Distro, c.Release.Name), c.Bound)
	case c.Bound != "" && !w.sameEpoch(p, c.Bound):
		return fmt.Sprintf("has another epoch than %s, the fixed version of %s", c.Bound, Title(w.Distro, c.Release.Name))
	}
	return fmt.Sprintf("is no update of %s, the fixed version of %s", c.Bound, Title(w.Distro, c.Release.Name))
}

// upstreamOnly reports whether a bound is the version of the software and not
// the one of a package: 1.30.1 against 1.30.9-1~bookworm. A build of a later
// version has the fix, whoever built it. Rows for rpm packages often leave the
// epoch out. A build with another epoch then has to be that later version by
// itself: a higher epoch alone is no fix.
func upstreamOnly(p Package, bound string) bool {
	if revision(p.Ecosystem, bound) != "" || revision(p.Ecosystem, p.compared()) == "" {
		return false
	}
	if epoch(bound) == epoch(p.compared()) {
		return true
	}
	_, have := cutEpoch(software(p.Ecosystem, p.compared()))
	_, want := cutEpoch(bound)
	return p.Ecosystem == model.EcosystemRPM && !less(p.Ecosystem.Scheme(), have, want)
}

// esm matches what Ubuntu adds to the versions that only subscribers of Ubuntu Pro
// get: mostly +esm1 or ~esm1, and 2.0.1ubuntu0.20.04.2esm2 for python-apt.
var esm = regexp.MustCompile(`esm[0-9]`)

// ForSubscribers reports whether a version carries the mark of Ubuntu Pro.
func ForSubscribers(version string) bool {
	return strings.Contains(version, "esm") && esm.MatchString(version)
}

// Withheld reports whether a fixed version is one for subscribers of Ubuntu Pro and
// a build is one that everybody gets. The two archives have lines of their own.
// redis 5:6.0.16-1ubuntu1.2 came out after 5:6.0.16-1ubuntu1+esm2, sorts above it and
// has nothing of it. same tells that both are of one version of the software. A
// later one can have the fix from its makers.
func Withheld(build, bound string) (withheld, same bool) {
	if !strings.Contains(bound, "esm") || !esm.MatchString(bound) || esm.MatchString(build) {
		return false, false
	}
	return true, software(model.EcosystemDeb, build) == software(model.EcosystemDeb, bound)
}

// taken matches the fixed version of an update that brought a new version of the
// software into a release: 17.12-0+deb13u1, 252.38-1~deb12u1,
// 10.11.13-0ubuntu0.24.04.1. A second update of the same version, u2 or .2, adds
// a fix that this version lacks.
var taken = regexp.MustCompile(`-(?:0\+|1~)deb[0-9]+u1$|-0ubuntu0\.[0-9]{2}\.(?:04|10)\.1$`)

// upstreamHas reports whether a bound is an update that brought a new version of
// the software and a build has this version or a later one of its series. Whether
// the fix is part of the software is for fromUpstream to say.
func upstreamHas(p Package, bound string) bool {
	at := taken.FindStringIndex(bound)
	if p.Ecosystem != model.EcosystemDeb || at == nil || epoch(bound) != epoch(p.compared()) {
		return false
	}
	want, have := numbers(bound[:at[0]]), numbers(strings.TrimSuffix(p.compared(), "-"+revision(p.Ecosystem, p.compared())))
	if len(want) < 2 || len(have) != len(want) {
		return false
	}
	last := len(want) - 1
	return slices.Equal(want[:last], have[:last]) && have[last] >= want[last]
}

// numbers returns the numbers of an upstream version, or nil when it has
// anything else in it, such as the mark of a release candidate. What a packager
// adds behind a plus sign does not count.
func numbers(v string) []int {
	_, v = cutEpoch(v)
	v, _, _ = strings.Cut(v, "+")
	var out []int
	for _, s := range strings.Split(v, ".") {
		if s == "" || len(s) > 8 || strings.Trim(s, "0123456789") != "" {
			return nil
		}
		out = append(out, number(s))
	}
	return out
}

// Later reports whether release a is newer than b. Releases are numbers with
// dots. The line that a distribution develops on is newer than all of them.
func Later(a, b string) bool {
	if Developing(a) || Developing(b) {
		return Developing(a) && !Developing(b)
	}
	for more := true; more; {
		x, restA, moreA := strings.Cut(a, ".")
		y, restB, moreB := strings.Cut(b, ".")
		if c := number(x) - number(y); c != 0 {
			return c > 0
		}
		a, b, more = restA, restB, moreA && moreB
	}
	return false // "9" is the main stream of "9.4"
}

func number(s string) int {
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' || n > 1<<24 {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}

var titles = map[string]string{
	"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "Red Hat Enterprise Linux", "alpine": "Alpine",
	"almalinux": "AlmaLinux", "rocky": "Rocky Linux", "ol": "Oracle Linux", "amzn": "Amazon Linux", "fedora": "Fedora",
	"azurelinux": "Azure Linux", "mariner": "Azure Linux", "opensuse-leap": "openSUSE Leap", "opensuse-tumbleweed": "openSUSE Tumbleweed",
	"sles": "SUSE Linux Enterprise Server", "sles_sap": "SUSE Linux Enterprise Server for SAP", "sled": "SUSE Linux Enterprise Desktop",
	"sl-micro": "SUSE Linux Micro", "sle-micro": "SUSE Linux Enterprise Micro",
}

// Title is the name of a release for people.
func Title(distro, release string) string {
	name := titles[distro]
	if name == "" {
		name = distro
	}
	return strings.TrimSpace(name + " " + release)
}

// Origin looks at the evidence about one build, seen from one release. release
// is the VERSION_ID of the target, or the release of another row.
func (w World) Origin(p Package, release string, r Release) Origin {
	var o Origin
	switch p.Ecosystem {
	case model.EcosystemDeb:
		o = w.deb(p, release, r)
	case model.EcosystemRPM:
		o = w.rpm(p, release, r)
	case model.EcosystemAPK:
		return w.apk(p, r)
	}
	if !isKernel(p) || o.Kind == Foreign || o.backport {
		return o
	}
	if other, ok := w.otherKernel(p, r); ok {
		if o.Kind != Elsewhere {
			return other
		}
		if o.series = other.series; o.Home == "" {
			o.Home = other.Home
		}
	}
	return o
}

// passes reports whether a build of the release went past the bound without
// being an update of it. The release then does not show that it has the fix.
func passes(p Package, r Release, bound string, o Origin) bool {
	switch p.Ecosystem {
	case model.EcosystemDeb:
		// Updates of Debian name the release. A build without the mark that is
		// above such a fix was not in the release, or it is the first one of it
		// and the feed has the fix under a wrong number: 9.0.0-3+deb12u1 for
		// vitrage, which was 9.0.0-3.1 and got the fix in 9.0.0-3.1+deb12u1.
		return o.between && debMark(bound) == r.Name
	case model.EcosystemRPM:
		// The fix of 9.2 in 30.el9_2.3 says nothing about 34.el9, which was
		// built for a later minor release.
		_, minor, has := strings.Cut(r.Name, ".")
		return has && rpmTag(bound).minor == minor && rpmTag(p.compared()).minor != minor && rpmStem(bound) != rpmStem(p.compared())
	}
	return false
}

// carriesOn reports whether a build is an update of the bound or of the version
// that the bound is an update of. It is asked when nobody told which versions a
// release has published.
func (w World) carriesOn(p Package, release, bound string) bool {
	v := p.compared()
	if epoch(v) != epoch(bound) {
		return false
	}
	switch p.Ecosystem {
	case model.EcosystemDeb:
		if w.Distro == "ubuntu" {
			return ubuntuStem(v) == ubuntuStem(bound) || sameSeries(p, v, bound)
		}
		return plain(v) == plain(bound) && debMark(v) == debMark(bound) || sameSeries(p, v, bound)
	case model.EcosystemAPK:
		return apkStem(v) == apkStem(bound)
	}
	return false
}

// mainLine reports whether a fixed version was made on the line that the
// distribution develops on, so that every later build has the fix.
func (w World) mainLine(p Package, r Release, bound string) bool {
	if bound == "" || !w.sameEpoch(p, bound) {
		return false
	}
	switch p.Ecosystem {
	case model.EcosystemDeb:
		if !isKernel(p) && !w.follows(p, bound) {
			return false
		}
		if Developing(r.Name) {
			return true
		}
		// The fixes of a kernel do not show which line they were made on.
		if isKernel(p) {
			return false
		}
		if w.Distro == "ubuntu" {
			return !ubuntuUpdate.MatchString(bound)
		}
		mark := debMark(bound)
		return mark != r.Name && (mark == "" || Later(r.Name, mark)) && !bpoRE.MatchString(bound)
	case model.EcosystemRPM:
		_, _, minor := strings.Cut(r.Name, ".")
		b, v := rpmTag(bound), rpmTag(p.compared())
		return minor && b.minor == "" && b.major != "" && b.major == v.major
	case model.EcosystemAPK:
		return Developing(r.Name) && w.follows(p, bound)
	}
	return false
}

// --- deb ---------------------------------------------------------------------

var (
	debMarkRE = regexp.MustCompile(`[+~-]deb([0-9]+)u[0-9]+(?:\.[0-9]+)*`)
	// rebuilt is the mark of a binary package that was built again from the
	// same source.
	rebuilt = regexp.MustCompile(`\+b[0-9]+$`)
	bpoRE   = regexp.MustCompile(`~bpo([0-9]+(?:\.[0-9]+)?)[0-9.]*(?:\+[0-9]+(?:\+b[0-9]+)?)?$`)
	wordRE  = regexp.MustCompile(`[A-Za-z]{2,}`)
	// ubuntuMark is the release in a version such as 1.7.28-0ubuntu1~22.04.1.
	ubuntuMark = regexp.MustCompile(`(?:ubuntu[0-9]*\.|[~+](?:ubuntu)?|build[0-9]*\.)([0-9]{2}\.(?:04|10))(?:[^0-9]|$)`)
	// ubuntuUpdate matches a version that was made for a release after it was
	// out.
	ubuntuUpdate = regexp.MustCompile(`ubuntu0|ubuntu[0-9]+\.[0-9]|[+~]esm|~bpo|(?:[~+.]|ubuntu)[0-9]{2}\.(?:04|10)(?:[^0-9]|$)`)
	// ubuntuTail is what an update adds to the version of the release.
	ubuntuTail  = regexp.MustCompile(`(?:[+~]esm[0-9]+|build[0-9.]*)$`)
	ubuntuCount = regexp.MustCompile(`^(.*?)(?:ubuntu0(?:\.[0-9]+)*|(ubuntu[1-9][0-9]*)(?:\.[0-9]+)*)$`)
)

// words that Debian and Ubuntu use in the revision of a package.
var debWords = map[string]bool{
	"deb": true, "ubuntu": true, "build": true, "esm": true, "nmu": true, "bpo": true, "exp": true, "dfsg": true, "ds": true,
	"rc": true, "pre": true, "alpha": true, "beta": true, "git": true, "svn": true, "cvs": true, "bzr": true, "hg": true,
	"really": true, "repack": true, "cs": true, "us": true, "is": true,
}

// debMark returns the release of Debian that a version names, or "".
func debMark(v string) string {
	if !strings.Contains(v, "deb") {
		return "" // the usual case, without the expression
	}
	all := debMarkRE.FindAllStringSubmatch(v, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1][1]
}

// plain takes the mark of a release and that of a new build off a version:
// 3.6-4 for 3.6-4+deb12u4 and 3.0.17-1 for 3.0.17-1~deb12u3.
func plain(v string) string {
	v = rebuilt.ReplaceAllString(v, "")
	if !strings.Contains(v, "deb") {
		return v
	}
	all := debMarkRE.FindAllStringIndex(v, -1)
	if len(all) == 0 {
		return v
	}
	return v[:all[len(all)-1][0]]
}

func (w World) deb(p Package, release string, r Release) Origin {
	v := rebuilt.ReplaceAllString(p.Version, "")
	if p.Vendor != "" && !strings.EqualFold(p.Vendor, w.Distro) {
		// Somebody else can have built a version that the release has as well.
		return Origin{Kind: Foreign, Vendor: true, Why: fmt.Sprintf("was built by %s and not by %s", quoted(p.Vendor), Title(w.Distro, ""))}
	}
	if slices.Contains(r.Versions, v) || slices.Contains(r.Versions, p.Version) {
		return Origin{Kind: Own, between: !r.All && debMark(v) == "" && less(model.SchemeDeb, v, newest(model.SchemeDeb, r.Versions)) && v == oldest(model.SchemeDeb, r.Versions)}
	}
	if o, ok := w.foreignDeb(p, v); ok {
		return o
	}
	for _, other := range w.Releases {
		// Without a list of its own versions the release may have it too. What an
		// older release of Debian has had is for kept to say.
		if other.Name != r.Name && len(r.Versions) > 0 && (other.All && slices.Contains(other.Versions, v) ||
			w.Distro == "debian" && !Developing(other.Name) && Later(other.Name, r.Name) && Had(other, v) && !Had(r, v)) {
			return Origin{Kind: Elsewhere, Home: other.Name, Why: "was published for " + Title(w.Distro, other.Name) + " and not for " + Title(w.Distro, release)}
		}
	}
	if Backport(v) {
		m := bpoRE.FindStringSubmatchIndex(v)
		if model.ReleaseMatches(r.Name, v[m[2]:m[3]]) {
			return Origin{Kind: Elsewhere, Home: w.mark(v[:m[0]]), backport: true, Why: "comes from backports, which the rows for " + Title(w.Distro, release) + " do not cover"}
		}
		// Seen from a newer release it is a build of the version it was made of.
		v = v[:m[0]]
	}
	if mark := w.mark(v); mark != "" {
		if model.ReleaseMatches(mark, release) {
			if m := newest(model.SchemeDeb, r.Versions); r.All && m != "" && less(model.SchemeDeb, v, m) {
				return Origin{Kind: Elsewhere, Why: "is none of the versions that were published for " + Title(w.Distro, release)}
			}
			return Origin{Kind: Own}
		}
		return Origin{Kind: Elsewhere, Home: mark, Why: "was built for " + Title(w.Distro, mark) + " and not for " + Title(w.Distro, release)}
	}
	last := newest(model.SchemeDeb, r.Versions)
	switch {
	case last == "":
		return Origin{Kind: Open}
	case r.All && less(model.SchemeDeb, v, last):
		if less(model.SchemeDeb, v, oldest(model.SchemeDeb, r.Versions)) { // from before the list
			return Origin{Kind: Open, kept: w.keptFrom(p, r)}
		}
		return Origin{Kind: Elsewhere, Why: "is none of the versions that were published for " + Title(w.Distro, release)}
	case !r.All && atMost(model.SchemeDeb, v, plain(last)):
		return Origin{Kind: Own, between: debMark(last) != "", guess: v != plain(last), kept: w.keptFrom(p, r)}
	case sameSeries(p, v, last),
		w.Distro == "ubuntu" && ubuntuStem(v) == ubuntuStem(last):
		return Origin{Kind: Own}
	}
	return Origin{Kind: Elsewhere, Why: "is newer than " + last + ", the last version known to be published for " + Title(w.Distro, release)}
}

// Had reports whether a release has had a version: it is in the list, or an update
// of Debian in the list carries on from it. 6.8.2-1+deb12u1 is one of 6.8.2-1.
// 2.4.68-1~deb12u1 is a build of a version that a newer release has.
func Had(r Release, v string) bool {
	return slices.ContainsFunc(r.Versions, func(k string) bool { return k == v || strings.HasPrefix(k, v+"+deb") })
}

func (w World) mark(v string) string {
	if w.Distro == "ubuntu" {
		if m := ubuntuMark.FindAllStringSubmatch(v, -1); len(m) > 0 {
			return m[len(m)-1][1]
		}
		return ""
	}
	return debMark(v)
}

// BuiltFor returns the release that the version of a package names, in the form in
// which the distribution itself marks its updates, or "": 11 for 2.7.18-8+deb11u1,
// 7 for 1.0.2k-26.el7_9 of Red Hat. The mark says little on Ubuntu, whose releases
// take over versions of the ones before: 22.04 has gitlab-shell
// 13.19.1-2ubuntu0.20.04.3.
func BuiltFor(distro string, p Package) string {
	switch {
	case distro == "debian" && (p.Vendor == "" || strings.EqualFold(p.Vendor, distro)):
		return debMark(WithoutBackport(p.Version))
	case distro == "rhel" && slices.Contains(vendors[distro], p.Vendor):
		return rpmTag(p.Version).major
	}
	return ""
}

// foreignDeb recognises a build that no release of the distribution has.
func (w World) foreignDeb(p Package, v string) (Origin, bool) {
	no := func(format string, args ...any) (Origin, bool) {
		return Origin{Kind: Foreign, Why: fmt.Sprintf(format, args...)}, true
	}
	if w.Distro == "ubuntu" && isKernel(p) && kernels.Mainline(v) {
		o, _ := no("is a plain kernel that Ubuntu builds for tests, without the fixes that it adds to its own")
		o.Vendor = true
		return o, true
	}
	if strings.Contains(strings.ToLower(v), "fips") && !w.has(func(k string) bool { return strings.Contains(strings.ToLower(k), "fips") }) {
		return no("belongs to the fips stream (%s), which has versions and fixes of its own, and the records of "+Title(w.Distro, "")+" about them are not in this data", wordIn(v, "fips"))
	}
	if w.known() && !w.knownEpoch(p) {
		return no("has the epoch %s, and no version that is known of %s has it", epoch(v), Title(w.Distro, ""))
	}
	tail := revision(p.Ecosystem, v)
	if tail == "" {
		tail = v
	}
	tail = WithoutBackport(tail)
	for _, word := range wordRE.FindAllString(tail, -1) {
		if !debWords[strings.ToLower(word)] && !w.has(func(k string) bool { return strings.Contains(k, word) }) {
			o, _ := no("has %q in its version, as no version of %s does", word, Title(w.Distro, ""))
			// Somebody who builds a package of the distribution again keeps
			// its marks, and the fixes in it.
			o.Vendor = w.mark(v) == "" && !strings.Contains(v, "ubuntu")
			return o, true
		}
	}
	if mark := w.mark(v); w.Distro == "ubuntu" && mark != "" && !w.marksItself(p.Source, v, mark) {
		o, _ := no("names %s as %q does, which no version of it that Ubuntu published has", Title("ubuntu", mark), markForm(v)+mark)
		o.Vendor = true
		return o, true
	}
	if w.Distro == "debian" {
		// What Debian builds ends with the mark of the release.
		if all := debMarkRE.FindAllStringIndex(v, -1); len(all) > 0 {
			if rest := v[all[len(all)-1][1]:]; rest != "" && !bpoRE.MatchString(rest) && !w.has(func(k string) bool { return strings.HasSuffix(k, rest) }) {
				return no("was changed after Debian built it: %q follows the mark of the release", rest)
			}
		}
	}
	return Origin{}, false
}

// WithoutBackport takes off a version what the backports archive adds to it:
// 3.7-3 for 3.7-3~bpo12+1. The package is a new build of that version, with
// every fix it has, and sorts just below it.
func WithoutBackport(v string) string {
	if !Backport(v) {
		return v
	}
	if at := bpoRE.FindStringIndex(v); at != nil {
		return v[:at[0]]
	}
	return v
}

// PortedTo returns the release of Debian for which the backports archive built a
// version, 12 for 3.7-3~bpo12+1, or "".
func PortedTo(v string) string {
	if !Backport(v) {
		return ""
	}
	return bpoRE.FindStringSubmatch(v)[1]
}

// Backport reports whether a version comes from the backports archive.
func Backport(v string) bool {
	return strings.Contains(v, "~bpo") && bpoRE.MatchString(v) // most versions need no expression
}

func wordIn(v, word string) string {
	i := strings.Index(strings.ToLower(v), word)
	return v[i : i+len(word)]
}

// ubuntuStem is the version of Ubuntu's release that an update carries on from:
// 1:8.9p1-3 for 1:8.9p1-3ubuntu0.18, 1.18.0-6ubuntu14 for 1.18.0-6ubuntu14.24.
func ubuntuStem(v string) string {
	if !strings.Contains(v, "ubuntu") && !strings.Contains(v, "build") && !strings.Contains(v, "esm") {
		return v
	}
	for {
		short := ubuntuTail.ReplaceAllString(v, "")
		if short == v {
			break
		}
		v = short
	}
	if m := ubuntuCount.FindStringSubmatch(v); m != nil {
		return m[1] + m[2]
	}
	return v
}

// sameSeries reports whether two versions of a kernel are of one series. A
// release of Debian or Ubuntu follows one series, with versions that do not
// name the release.
func sameSeries(p Package, a, b string) bool {
	if !kernels.IsSource(p.Ecosystem, p.Source) || p.Ecosystem != model.EcosystemDeb {
		return false
	}
	x, y := series(a), series(b)
	return x != "" && x == y
}

// series is the first two numbers of the upstream version.
func series(v string) string { return kernels.UpstreamSeries(v) }

// --- rpm ---------------------------------------------------------------------

// vendors is what the VENDOR field of a distribution's own packages says. A
// distribution that is missing here is not checked.
var vendors = map[string][]string{
	"rhel": {"Red Hat, Inc."}, // the others are in rpmFamilies
}

// publicVendors are parts of the names of those who publish packages for everybody.
var publicVendors = []string{"debian", "ubuntu", "canonical", "red hat", "centos", "fedora", "epel", "rocky", "almalinux", "alma linux", "suse", "alpine", "amazon", "oracle", "docker", "nginx", "postgresql", "mariadb", "mysql",
	"percona", "hashicorp", "elastic", "microsoft", "google", "gitlab", "github", "grafana", "zabbix", "mongodb", "redis", "remi", "nodesource", "apache", "kubernetes", "vmware", "hewlett", "dell", "nvidia", "mozilla"}

// KnownVendor reports whether the builder of a package is a distribution or somebody
// who publishes for everybody. Any other name can be that of a customer.
func KnownVendor(vendor string) bool {
	name := strings.ToLower(vendor)
	return vendor == model.NoVendor || slices.ContainsFunc(publicVendors, func(v string) bool { return strings.Contains(name, v) })
}

type tag struct{ major, minor, rest string }

var (
	// elTag is the end of the release of a package for Enterprise Linux:
	// el9, el9_4, el9_4.2, el8.0.1.
	elTag    = regexp.MustCompile(`[._]el([0-9]{1,2})(?:_([0-9]{1,2}))?((?:\.[0-9]+)*)$`)
	elModule = regexp.MustCompile(`\.module[+_]el([0-9]{1,2})(?:\.([0-9]{1,2}))?(?:\.[0-9]+)?(?:\.z)?\+[0-9]+\+[0-9a-f]+(?:\.[0-9]+)*$`)
	elAny    = regexp.MustCompile(`el[0-9]{1,2}.*$`)
	// elProduct is the end of the release of a package for a product on top of
	// Enterprise Linux: el9fdp, el9fdp.6 for Fast Datapath.
	elProduct = regexp.MustCompile(`[._]el([0-9]{1,2}[a-z]+)(?:\.[0-9]+)*$`)
	// group is the mark of a special interest group of CentOS.
	group = regexp.MustCompile(`\.[a-z0-9]+\+[a-z]+\.el[0-9]`)
	// product is the mark of a middleware product of Red Hat, such as JBoss Web Server (ep6, ep7) and JBoss Core Services
	// (jbcs). It has packages with the names of the distribution and repairs them under numbers of its own.
	product = regexp.MustCompile(`[._](ep[0-9]+|jbcs)\.el[0-9]`)
)

func rpmTag(v string) tag {
	if m := elModule.FindStringSubmatch(v); m != nil {
		return tag{major: m[1], minor: m[2]}
	}
	if m := elTag.FindStringSubmatch(v); m != nil {
		return tag{major: m[1], minor: m[2], rest: m[3]}
	}
	return tag{}
}

// rpmStem is the version without the tag of the release: 8.7p1-30 for
// 8.7p1-30.el9_2.3.
func rpmStem(v string) string {
	if at := elTag.FindStringIndex(v); at != nil {
		return v[:at[0]]
	}
	return v
}

// rpmProduct returns the release and the product that the version of an rpm
// names, 9fdp for 3.3.0-92.el9fdp. Empty for a package of Enterprise Linux itself.
func rpmProduct(v string) string {
	if m := elProduct.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

// ofProduct reports whether every row of a release about a package is about
// builds for the product that the installed one names. Open vSwitch is in no
// repository of Enterprise Linux 9 but in that of Fast Datapath, and Red Hat's
// rows for 9 name el9fdp.
func ofProduct(p Package, r Release) bool {
	product := rpmProduct(p.Version)
	if product == "" || r.Bounds == nil {
		return false
	}
	bounds := r.Bounds()
	return len(bounds) > 0 && !slices.ContainsFunc(bounds, func(b string) bool { return rpmProduct(b) != product })
}

func (w World) rpm(p Package, release string, r Release) Origin {
	if o, ok := w.otherRPM(p, release); ok {
		return o
	}
	want := vendors[w.Distro]
	known := slices.Contains(want, p.Vendor)
	if p.Vendor != "" && len(want) > 0 && !known {
		return Origin{Kind: Foreign, Vendor: true, Why: fmt.Sprintf("was built by %s and not by %s", quoted(p.Vendor), want[0])}
	}
	if w.Distro != "rhel" {
		return Origin{Kind: Own}
	}
	t := rpmTag(p.Version)
	switch {
	case product.MatchString(p.Version):
		return Origin{Kind: Foreign, Why: fmt.Sprintf("has %q in its release, which is the mark of another product of Red Hat", product.FindStringSubmatch(p.Version)[1])}
	case t.major == "" && ofProduct(p, r):
		return Origin{Kind: Own}
	case t.major == "" && elAny.MatchString(p.Version):
		return Origin{Kind: Foreign, Why: fmt.Sprintf("has %q in its release, as no package of %s itself does", elAny.FindString(p.Version), Title(w.Distro, ""))}
	case t.major == "" && known:
		return Origin{Kind: Own}
	case t.major == "":
		return Origin{Kind: Elsewhere, Why: "does not say which release it was built for"}
	case p.Vendor == "" && group.MatchString(p.Version):
		m := group.FindString(p.Version)
		return Origin{Kind: Foreign, Vendor: true, Why: fmt.Sprintf("has %q in its release, which is the mark of another builder", m[1:strings.LastIndex(m, ".")])}
	}
	major, minor, _ := strings.Cut(release, ".")
	home := t.major
	if t.minor != "" {
		home += "." + t.minor
	}
	if t.major != major || t.minor != "" && minor != "" && number(t.minor) > number(minor) {
		return Origin{Kind: Elsewhere, Home: home, Why: "was built for " + Title(w.Distro, home) + " and not for " + Title(w.Distro, release)}
	}
	if t.minor != "" && minor != "" && t.minor != minor {
		return Origin{Kind: Own, kept: t.major + "." + t.minor}
	}
	return Origin{Kind: Own}
}

// --- apk ---------------------------------------------------------------------

// apkStem is the version without the revision of the package.
func apkStem(v string) string {
	if at := strings.LastIndex(v, "-r"); at > 0 {
		return v[:at]
	}
	return v
}

func (w World) apk(p Package, r Release) Origin {
	if p.Vendor == model.NoVendor {
		return Origin{Kind: Foreign, Vendor: true, Why: "names no commit of the package tree, as every package that Alpine built does"}
	}
	last := newest(model.SchemeAPK, r.Versions)
	newerHas := func(match func(string) bool) bool {
		return slices.ContainsFunc(w.Releases, func(o Release) bool { return Later(o.Name, r.Name) && slices.ContainsFunc(o.Versions, match) })
	}
	switch {
	case last == "":
		return Origin{Kind: Open}
	case atMost(model.SchemeAPK, p.Version, last):
		return Origin{Kind: Own, kept: w.keptFrom(p, r)}
	case apkStem(p.Version) == apkStem(last) && !newerHas(func(v string) bool { return apkStem(v) == apkStem(last) }):
		return Origin{Kind: Own}
	}
	// A stable release takes updates of the series it has. A host can have one
	// that is newer than the feed, unless a newer release has the same series.
	if s := series(p.Version); s != "" && s == series(last) && !newerHas(func(v string) bool { return series(v) == s }) {
		return Origin{Kind: Own}
	}
	return Origin{Kind: Elsewhere, Why: "is newer than " + last + ", the last version known to be published for " + Title(w.Distro, r.Name)}
}

// --- what is known -------------------------------------------------------------

func (w World) has(match func(string) bool) bool {
	return slices.ContainsFunc(w.Releases, func(r Release) bool { return slices.ContainsFunc(r.Versions, match) })
}

func (w World) known() bool { return w.has(func(string) bool { return true }) }

// knownEpoch reports whether some version of the distribution has the epoch of
// the build.
func (w World) knownEpoch(p Package) bool {
	e := epoch(p.Version)
	return w.has(func(v string) bool { return epoch(v) == e })
}

// sameEpoch reports whether the epoch of a build can be the reason why it sorts
// above a bound. Somebody who builds a package again raises the epoch to keep it
// from being replaced. A distribution does it too, and then its versions show
// it, or its name stands in the package.
func (w World) sameEpoch(p Package, bound string) bool {
	return epoch(bound) == epoch(p.compared()) || w.knownEpoch(p) || p.Ecosystem == model.EcosystemRPM && slices.Contains(vendors[w.Distro], p.Vendor)
}

// Predates reports whether the software in a build is of an older series than
// every version that a release is known to have published: coreutils 8.32-4
// against the 9.1-1 of Debian 12. Nothing then says that the build was made for
// that release. It is more likely left from an older one. An older version of the
// same series says nothing of the kind: the release may have come with it.
func Predates(p Package, r Release) bool {
	first := oldest(p.Ecosystem.Scheme(), r.Versions)
	if first == "" || !less(p.Ecosystem.Scheme(), software(p.Ecosystem, p.Version), software(p.Ecosystem, first)) {
		return false
	}
	have, theirs := upstreamNumbers(p.Ecosystem, p.Version), upstreamNumbers(p.Ecosystem, first)
	return epoch(p.Version) != epoch(first) || len(have) == 0 || compareSeries(have, theirs, min(len(have), len(theirs))) != 0
}

// software is a version without the revision of the package.
func software(eco model.Ecosystem, v string) string {
	if r := revision(eco, v); r != "" {
		return strings.TrimSuffix(strings.TrimSuffix(v, r), "-")
	}
	return v
}

func newest(scheme string, list []string) string {
	best := ""
	for _, v := range list {
		if best == "" || less(scheme, best, v) {
			best = v
		}
	}
	return best
}

func oldest(scheme string, list []string) string {
	best := ""
	for _, v := range list {
		if best == "" || less(scheme, v, best) {
			best = v
		}
	}
	return best
}

func less(scheme, a, b string) bool {
	c, err := vercmp.Compare(scheme, a, b)
	return err == nil && c < 0
}

func atMost(scheme, a, b string) bool {
	c, err := vercmp.Compare(scheme, a, b)
	return err == nil && c <= 0
}

func cutEpoch(v string) (epoch, rest string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if e = strings.TrimLeft(e, "0"); e == "" {
			e = "0"
		}
		return e, rest
	}
	return "0", v
}

func epoch(v string) string {
	e, _ := cutEpoch(v)
	return e
}

// revision is the part of a version that belongs to the package and not to the
// software, or "".
func revision(eco model.Ecosystem, v string) string {
	_, v = cutEpoch(v)
	at := strings.LastIndex(v, "-")
	if eco == model.EcosystemAPK {
		at = strings.LastIndex(v, "-r")
	}
	if at <= 0 {
		return ""
	}
	return v[at+1:]
}

// Upstream returns the version of the software in a package: 1.28.0 for
// 1.28.0-1~bookworm. What a packager adds to it is cut off.
func Upstream(fact model.PkgFact) string {
	eco := map[string]model.Ecosystem{model.ManagerDpkg: model.EcosystemDeb, model.ManagerRPM: model.EcosystemRPM, model.ManagerAPK: model.EcosystemAPK}[fact.Manager]
	_, v := cutEpoch(fact.EffectiveSourceVersion())
	if r := revision(eco, v); r != "" {
		v = strings.TrimSuffix(strings.TrimSuffix(v, r), "-")
		if eco == model.EcosystemAPK {
			v = strings.ReplaceAll(v, "_", "")
		}
	}
	if at := strings.IndexAny(v, "+~^"); at > 0 {
		v = v[:at]
	}
	return v
}

func quoted(s string) string {
	if s == model.NoVendor {
		return "nobody it names"
	}
	return s
}
