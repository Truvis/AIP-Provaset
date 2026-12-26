package origin

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Where an rpm of AlmaLinux, Rocky Linux, SUSE, Azure Linux, Amazon Linux, Oracle
// Linux or Fedora comes from (docs/PLATFORMS.md section 2.5). The names and marks
// are those of the official images of December 2026.
//
// Unlike Red Hat, none of them keeps a stream of fixes for an old minor release
// that its rows would have to tell apart. An rpm of AlmaLinux 9.6 on a host with
// 9.2 is a normal update. So only the major release counts, and for SUSE the
// service pack.

// rpmFamily says how a distribution signs its packages.
type rpmFamily struct {
	// vendors are the beginnings of the VENDOR field.
	vendors []string
	// home returns the release that a version names, "" for none.
	home func(version string) string
	// marked is true when every package of the distribution names its release.
	marked bool
	// packs is true when the release is a service pack, and packages of an older
	// one stay in use.
	packs bool
}

var (
	elMajor   = regexp.MustCompile(`(?:[._]|\.module[+_])el([0-9]{1,2})(?:[^0-9]|$)`)
	azlMajor  = regexp.MustCompile(`\.(?:azl|cm)([0-9]+)(?:[^0-9]|$)`)
	amznMajor = regexp.MustCompile(`\.amzn([0-9]+)(?:[^0-9]|$)`)
	fcMajor   = regexp.MustCompile(`\.fc([0-9]+)(?:[^0-9]|$)`)
	// suseMark is the start of a release number: 150700.3.4.1 for SLES 15 SP7,
	// 160000.2.2 for 16.0, lp156.2.1 for Leap 15.6, bp157.1.2 for packages of the
	// community for SP7.
	suseMark = regexp.MustCompile(`-(?:(1[5-9])([0-9])([0-9])00|(?:lp|bp)(1[5-9])([0-9]))\.`)
)

func named(re *regexp.Regexp) func(string) string {
	return func(v string) string {
		if m := re.FindStringSubmatch(v); m != nil {
			return m[1]
		}
		return ""
	}
}

// susePack returns the service pack that a build names. Older ones name none.
func susePack(v string) string {
	m := suseMark.FindStringSubmatch(v)
	switch {
	case m == nil:
		return ""
	case m[4] != "":
		return m[4] + "." + m[5]
	case m[2] == "0":
		return m[1] + "." + m[3] // 150700, and 160000
	}
	return m[1] + "." + m[2] + m[3]
}

// microPack returns the release of SLE Micro 5 that has the packages of a service
// pack. A newer pack keeps its own name, which is none of a release of SLE Micro.
func microPack(v string) string {
	pack := susePack(v)
	if micro, ok := map[string]string{"15.0": "5.0", "15.1": "5.0", "15.2": "5.0", "15.3": "5.1", "15.4": "5.3", "15.5": "5.5"}[pack]; ok {
		return micro
	}
	return pack
}

const (
	suseLLC = "SUSE " // "SUSE LLC <https://www.suse.com/>", "SUSE Linux Products GmbH, Nuernberg, Germany"
	openSUS = "openSUSE"
)

var rpmFamilies = map[string]rpmFamily{
	// CloudLinux built the first packages of AlmaLinux 8. The official image has 24 of them.
	"almalinux":           {vendors: []string{"AlmaLinux", "CloudLinux"}, home: named(elMajor)},
	"rocky":               {vendors: []string{"Rocky"}, home: named(elMajor)},
	"ol":                  {vendors: []string{"Oracle America"}, home: named(elMajor)},
	"azurelinux":          {vendors: []string{"Microsoft Corporation"}, home: named(azlMajor), marked: true},
	"mariner":             {vendors: []string{"Microsoft Corporation"}, home: named(azlMajor), marked: true},
	"amzn":                {vendors: []string{"Amazon"}, home: named(amznMajor)},
	"fedora":              {vendors: []string{"Fedora Project"}, home: named(fcMajor)},
	"sles":                {vendors: []string{suseLLC}, home: susePack, packs: true},
	"sled":                {vendors: []string{suseLLC}, home: susePack, packs: true},
	"sles_sap":            {vendors: []string{suseLLC}, home: susePack, packs: true},
	"opensuse-leap":       {vendors: []string{suseLLC, openSUS}, home: susePack, packs: true},
	"opensuse-tumbleweed": {vendors: []string{openSUS, suseLLC}},
	"sl-micro":            {vendors: []string{suseLLC}},
	"sle-micro":           {vendors: []string{suseLLC}, home: microPack},
}

// otherRPM is the origin of an rpm of a distribution in rpmFamilies. ok is false
// for every other one.
func (w World) otherRPM(p Package, release string) (o Origin, ok bool) {
	f, ok := rpmFamilies[w.Distro]
	if !ok {
		return Origin{}, false
	}
	theirs := func(start string) bool { return strings.HasPrefix(p.Vendor, start) }
	if p.Vendor != "" && !slices.ContainsFunc(f.vendors, theirs) {
		return Origin{Kind: Foreign, Vendor: true, Why: fmt.Sprintf("was built by %s and not by %s", quoted(p.Vendor), strings.TrimSpace(f.vendors[0]))}, true
	}
	if f.home == nil {
		return Origin{Kind: Own}, true
	}
	home := f.home(p.Version)
	switch {
	case home == "" && f.marked:
		// Microsoft builds more than its Linux, and signs all of it with one name.
		return Origin{Kind: Foreign, Vendor: true, Why: "names no release of " + Title(w.Distro, "") + ", as every package of it does"}, true
	case home == "":
		return Origin{Kind: Own}, true
	case newerThan(home, release):
		return Origin{Kind: Elsewhere, Home: home, Why: "was built for " + Title(w.Distro, home) + " and not for " + Title(w.Distro, release)}, true
	}
	return Origin{Kind: Own, leftover: f.packs && home != "" && home != release}, true
}

// OlderPack returns the service pack of SUSE that a build was made for, when it is
// older than the one of the host. "" for every other build.
func (w World) OlderPack(p Package, release string) string {
	if f, ok := rpmFamilies[w.Distro]; !ok || !f.packs {
		return ""
	}
	if o, _ := w.otherRPM(p, release); o.leftover {
		return rpmFamilies[w.Distro].home(p.Version)
	}
	return ""
}

// PacksBefore returns those of the given releases that can have left a build of SUSE
// on a host: older ones than that of the host, of the same major release, from the
// service pack on that the build names. A build that names none can be from each of
// them. home is that pack, "" when the build names none or is from elsewhere.
func (w World) PacksBefore(p Package, release string, have []string) (packs []string, home string) {
	f, ok := rpmFamilies[w.Distro]
	if !ok || !f.packs {
		return nil, ""
	}
	if o, _ := w.otherRPM(p, release); o.Kind != Own {
		return nil, ""
	}
	if home = f.home(p.Version); home == release {
		return nil, home
	}
	major, _, _ := strings.Cut(release, ".")
	for _, r := range have {
		if m, _, _ := strings.Cut(r, "."); m == major && Later(release, r) && (home == "" || !Later(home, r)) {
			packs = append(packs, r)
		}
	}
	return packs, home
}

// packBefore looks for what the service packs say that a build of an older one
// has seen: its own first, then those up to the one of the host. "Never affected"
// on SP7 can mean that SP7 began with a newer version. That says nothing about a
// build that SP5 left behind, and SUSE says so in the rows of SP5. When it built
// the package once for all of them, they agree, and nothing changes. -1 when none
// of them speaks against the build.
func packBefore(p Package, here Claim, others []Claim) int {
	home := susePack(p.Version)
	if home == "" {
		return -1
	}
	return slices.IndexFunc(others, func(c Claim) bool {
		return c.State != Clean && !Later(home, c.Release.Name) && Later(here.Release.Name, c.Release.Name) && !newerThan(home, c.Release.Name)
	})
}

// newerThan reports whether a build does not belong to a release: it names a newer
// one, or another major release. An older service pack is no contradiction, because
// SUSE carries packages on from one to the next without building them again.
func newerThan(home, release string) bool {
	major := func(s string) string { m, _, _ := strings.Cut(s, "."); return m }
	return major(home) != major(release) || strings.Contains(home, ".") && Later(home, release)
}
