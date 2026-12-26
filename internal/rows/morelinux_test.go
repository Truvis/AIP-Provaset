package rows

import (
	"strings"
	"testing"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// parseSUSE is parseRows for a file with the name of the feed of SUSE that names
// open flaws, parseUpdates for one of the feed that names only updates.
func parseSUSE(t testing.TB, distro, release string, lines ...string) *File {
	t.Helper()
	return parseFeed(t, "suse-oval", true, distro, release, lines...)
}

func parseUpdates(t testing.TB, distro, release string, lines ...string) *File {
	t.Helper()
	return parseFeed(t, "suse-osv", false, distro, release, lines...)
}

func parseFeed(t testing.TB, feed string, complete bool, distro, release string, lines ...string) *File {
	t.Helper()
	e := rowsEntry(distro, release, len(lines))
	e.Feed, e.Complete = feed, &complete
	text := strings.Replace(strings.Replace(rowsText(distro, release, lines...), `"test-feed"`, `"`+feed+`"`, 1), `"ecosystem":"deb"`, `"ecosystem":"rpm"`, 1)
	f, err := Parse(e, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func suseFacts(distro, version string, pkgs map[string]model.PkgFact) *model.Facts {
	for name, p := range pkgs {
		p.Manager = model.ManagerRPM
		if p.Vendor == "" {
			p.Vendor = "SUSE LLC <https://www.suse.com/>"
		}
		pkgs[name] = p
	}
	return &model.Facts{OS: &model.OSFact{ID: distro, VersionID: version}, Pkg: pkgs}
}

// SUSE calls the source package affected while the updates of most of its packages
// are out. The line about the binary package decides for it.
func TestABinaryPackageAnswersBeforeItsSource(t *testing.T) {
	file := parseSUSE(t, "sles", "15.7",
		`{"package":"libwebkit2gtk","package_kind":"binary","fixed":{"2.50-150700.1.1":["2099-0001"]}}`,
		`{"package":"webkit2gtk3","unfixed":["2099-0001","2099-0002"]}`,
		`{"package":"webkit2gtk3","package_kind":"binary","unfixed":["2099-0001","2099-0002"]}`)
	d := data(nil, file)
	fixed := pkg("2.50-150700.1.1", "webkit2gtk3", "")
	r := d.Host(suseFacts("sles", "15.7", map[string]model.PkgFact{"libwebkit2gtk": fixed}))
	expect(t, r, "2099-0002", "2099-0001", "") // the second CVE is only known for the source

	// A package without a line of its own is what the line about the source is about.
	r = d.Host(suseFacts("sles", "15.7", map[string]model.PkgFact{"libwebkit2gtk": fixed, "webkit2gtk-tools": fixed}))
	expect(t, r, "2099-0001 2099-0002", "", "")
	if f := d.Finding(r, "CVE-2099-0001", nil); f.Package != "webkit2gtk-tools" || len(f.Affected) != 1 {
		t.Errorf("the finding is about %s, affected %+v", f.Package, f.Affected)
	}

	// An old build is affected by its own line, once.
	r = d.Host(suseFacts("sles", "15.7", map[string]model.PkgFact{"libwebkit2gtk": pkg("2.40-150700.1.1", "webkit2gtk3", "")}))
	expect(t, r, "2099-0001 2099-0002", "", "")
	if f := d.Finding(r, "CVE-2099-0001", nil); f.FixedVersion != "2.50-150700.1.1" || len(f.Affected) != 1 {
		t.Errorf("fixed in %q, affected %+v", f.FixedVersion, f.Affected)
	}
}

// Every other feed says both things about packages that it names, and the worse one
// counts.
func TestTheRuleIsForOneFeedOnly(t *testing.T) {
	d := data(nil, parseRows(t, "rhel", "9",
		`{"package":"libwebkit2gtk","package_kind":"binary","fixed":{"2.50-1.el9":["2099-0001"]}}`,
		`{"package":"webkit2gtk3","unfixed":["2099-0001"]}`))
	r := d.Host(hostFacts("rhel", "9.4", map[string]model.PkgFact{"libwebkit2gtk": pkg("2.50-1.el9", "webkit2gtk3", "")}))
	expect(t, r, "2099-0001", "", "")
}

// "libexif is affected" becomes "libexif12 is fixed in ..." when the update is out.
// The finding of the first scan must end then.
func TestAnUpdateEndsAFindingAboutTheSource(t *testing.T) {
	q := Question{ID: "CVE-2099-0001", Packages: []string{"libexif"}, Distro: "sles", Release: "15.7", Feed: true}
	host := func(version string) *model.Facts {
		return suseFacts("sles", "15.7", map[string]model.PkgFact{"libexif12": pkg(version, "libexif", "")})
	}
	before := data(nil, parseSUSE(t, "sles", "15.7", `{"package":"libexif","unfixed":["2099-0001"]}`, `{"package":"libexif","package_kind":"binary","unfixed":["2099-0001"]}`))
	if a := before.Answer(before.Host(host("0.6-1.1")), q); a.Outcome != Open {
		t.Errorf("before the update: %+v", a)
	}
	after := data(nil, parseSUSE(t, "sles", "15.7", `{"package":"libexif","unfixed":["2099-0002"]}`, `{"package":"libexif12","package_kind":"binary","fixed":{"0.6-2.1":["2099-0001"]}}`))
	if a := after.Answer(after.Host(host("0.6-1.1")), q); a.Outcome != Open {
		t.Errorf("the update is out and not installed: %+v", a)
	}
	a := after.Answer(after.Host(host("0.6-2.1")), q)
	if a.Outcome != Settled || a.Finding.Verdict != model.VerdictNotAffected || a.Finding.Package != "libexif12" || a.Finding.MatchedRow.Fixed != "0.6-2.1" {
		t.Errorf("after the update: %+v %+v", a, a.Finding)
	}
}

// Tumbleweed has one file for all its snapshots.
func TestADistributionWithoutReleases(t *testing.T) {
	d := data(nil, parseSUSE(t, "opensuse-tumbleweed", "all", `{"package":"bash","package_kind":"binary","fixed":{"5.3-2.1":["2099-0001"],"5.3-9.1":["2099-0002"]}}`))
	b := pkg("5.3-3.1", "bash", "")
	b.Vendor = "openSUSE"
	r := d.Host(suseFacts("opensuse-tumbleweed", "20261224", map[string]model.PkgFact{"bash": b}))
	expect(t, r, "2099-0002", "2099-0001", "")
	if len(r.Incomplete) != 0 {
		t.Errorf("incomplete: %q", r.Incomplete)
	}
	b.Vendor = "obs://build.opensuse.org/home:somebody"
	b.Version = "9-1.1"
	r = d.Host(suseFacts("opensuse-tumbleweed", "20261224", map[string]model.PkgFact{"bash": b}))
	if r.State("CVE-2099-0001", nil) != Undetermined {
		t.Errorf("a build of somebody else: %v", r.State("CVE-2099-0001", nil))
	}
}

// The kernel that runs decides, also when it is one of SUSE.
func TestTheRunningKernelOfSUSE(t *testing.T) {
	d := data(nil, parseSUSE(t, "sles", "15.7",
		`{"package":"kernel-azure","package_kind":"binary","unfixed":["2099-0009"]}`,
		`{"package":"kernel-default","package_kind":"binary","fixed":{"6.4.0-150700.53.9.1":["2099-0001"]},"unfixed":["2099-0002"]}`))
	k := func(v string) model.PkgFact { return pkg(v, "kernel-default", "") }
	facts := suseFacts("sles", "15.7", map[string]model.PkgFact{"kernel-default": k("6.4.0-150700.53.3.1"), "kernel-default-devel": k("6.4.0-150700.53.3.1")})
	if r := d.Host(facts); len(r.NotChecked) != 0 {
		t.Errorf("the kernel was compared by the line about its package: %+v", r.NotChecked)
	}
	expect(t, d.Host(facts), "2099-0001 2099-0002", "", "")
	facts.Kernel = &model.KernelFact{Release: "6.4.0-150700.53.9-default", Package: "kernel-default", PackageVersion: "6.4.0-150700.53.9.1"}
	expect(t, d.Host(facts), "2099-0002", "2099-0001", "")
	// The finding of the scan before ends with the restart, and not before.
	q := Question{ID: "CVE-2099-0001", Packages: []string{"kernel-default"}, Distro: "sles", Release: "15.7", Feed: true}
	if a := d.Answer(d.Host(facts), q); a.Outcome != Settled {
		t.Errorf("after the restart: %+v", a)
	}
	facts.Kernel.Release, facts.Kernel.PackageVersion = "6.4.0-150700.53.3-default", "6.4.0-150700.53.3.1"
	if a := d.Answer(d.Host(facts), q); a.Outcome != Open {
		t.Errorf("the old kernel still runs: %+v", a)
	}
	facts.Kernel = nil
	k2 := suseFacts("sles", "15.7", map[string]model.PkgFact{"kernel-rt": pkg("6.4.0-150700.7.3.1", "kernel-rt", "")})
	if r := d.Host(k2); len(r.NotChecked) != 1 || r.NotChecked[0].Package != "kernel-rt" {
		t.Errorf("a kernel that no line is about: %+v", r.NotChecked)
	}
	// Only headers, as in a container for building: no kernel, and no flaw of one.
	expect(t, d.Host(suseFacts("sles", "15.7", map[string]model.PkgFact{"kernel-default-devel": k("6.4.0-150700.53.3.1")})), "", "", "")
}

// A machine whose kernel somebody has built looks like a container by its packages.
// The report must not read as if its kernel had been looked at.
func TestAKernelWithoutAPackageIsNamed(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12", `{"package":"bash","fixed":{"5.2-1":["2099-0001"]}}`, `{"package":"linux","fixed":{"6.1.200-1":["2099-0002"]}}`))
	host := func(why string) *HostResult {
		facts := hostFacts("debian", "12", map[string]model.PkgFact{"bash": pkg("5.2-1", "bash", "")})
		facts.Kernel = &model.KernelFact{Release: "6.9.1-custom"}
		facts.AddUnknown(model.UnknownKernelPackage, why)
		return d.Host(facts)
	}
	r := host(kernels.ByHand)
	if len(r.NotChecked) != 1 || r.NotChecked[0].Package != theRunningKernel {
		t.Errorf("not checked: %+v", r.NotChecked)
	}
	contains(t, "the report", strings.Join(r.Incomplete, "\n"), "the kernel that runs was not checked")
	contains(t, "the reason", r.NotChecked[0].Reason, "6.9.1-custom", "built or installed by hand")
	if r := host("no installed package has the running release: a container runs the kernel of its host"); len(r.NotChecked)+len(r.Incomplete) != 0 {
		t.Errorf("a container: %+v %q", r.NotChecked, r.Incomplete)
	}
}
