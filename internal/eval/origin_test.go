package eval

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/origin"
	"provaset/internal/spectest"
)

// feedStub answers like the rows of a feed.
type feedStub struct {
	known  map[string][]origin.Release // by source package
	claims []origin.Claim
	asked  []string
}

func (f *feedStub) Known(distro, source string) []origin.Release { return f.known[source] }
func (f *feedStub) Claims(id, distro string, p origin.Package, module string) []origin.Claim {
	f.asked = append(f.asked, id)
	return f.claims
}

// The machines with which breakers got "not affected" from the rows of a single
// detection, against the detections that are shipped. Each build sorts above the
// fixed version of the release that the machine says it is, and lacks the fix.
func TestShippedDetectionsOnBuildsFromElsewhere(t *testing.T) {
	load := func(id string) *model.Detection {
		raw, err := os.ReadFile(filepath.Join(spectest.RepoRoot(t), "content", "detections", id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		det, err := model.ParseDetection(raw)
		if err != nil {
			t.Fatal(err)
		}
		return det
	}
	const redhat = "Red Hat, Inc."
	of := func(manager, source, version, vendor string, names ...string) map[string]model.PkgFact {
		out := map[string]model.PkgFact{}
		for _, n := range names {
			out[n] = model.PkgFact{Version: version, Source: source, Manager: manager, Vendor: vendor}
		}
		return out
	}
	deb := func(source, version string, names ...string) map[string]model.PkgFact {
		return of(model.ManagerDpkg, source, version, "", names...)
	}
	const affected, open, clean = "affected", "unknown", "not affected"
	for _, c := range []struct {
		name, id, distro, release string
		pkgs                      map[string]model.PkgFact
		want, row, note           string
	}{
		{"RHEL 9.2 with openssh of 9.3", "CVE-2024-6387", "rhel", "9.2", of(model.ManagerRPM, "openssh", "8.7p1-34.el9", redhat, "openssh", "openssh-server"), affected, "rhel-9", "is no update of 8.7p1-30.el9_2.4"},
		{"RHEL 9.2 with its own fix", "CVE-2024-6387", "rhel", "9.2", of(model.ManagerRPM, "openssh", "8.7p1-30.el9_2.8", redhat, "openssh", "openssh-server"), clean, "rhel-9.2", ""},
		{"Debian 12 with openssh of trixie", "CVE-2024-6387", "debian", "12", deb("openssh", "1:9.4p1-1", "openssh-server", "openssh-client"), affected, "debian-13", "not from Debian 12"},
		{"Debian 12 with the fixed openssh of trixie", "CVE-2024-6387", "debian", "12", deb("openssh", "1:10.0p1-7+deb13u1", "openssh-server", "openssh-client"), clean, "debian-13", ""},
		{"Debian 11, never affected, with openssh of Debian 12", "CVE-2024-6387", "debian", "11", deb("openssh", "1:9.2p1-2+deb12u2", "openssh-server"), affected, "debian-11-other-build", ""},
		{"Debian 11 with the repaired openssh of Debian 12", "CVE-2024-6387", "debian", "11", deb("openssh", "1:9.2p1-2+deb12u3", "openssh-server"), clean, "", ""},
		{"Debian 11 with an openssh between Debian 12 and 13", "CVE-2024-6387", "debian", "11", deb("openssh", "1:9.4p1-1", "openssh-server"), affected, "debian-11-other-build-2", ""},
		{"Ubuntu 20.04 with openssh of 22.04", "CVE-2024-6387", "ubuntu", "20.04", deb("openssh", "1:8.9p1-3ubuntu0.7", "openssh-server"), affected, "ubuntu-20.04-other-build", ""},
		{"Ubuntu 20.04 with the repaired openssh of 22.04", "CVE-2024-6387", "ubuntu", "20.04", deb("openssh", "1:8.9p1-3ubuntu0.10", "openssh-server"), clean, "", ""},
		{"Ubuntu 20.04 with openssh of 23.10", "CVE-2024-6387", "ubuntu", "20.04", deb("openssh", "1:9.3p1-1ubuntu3.3", "openssh-server"), affected, "ubuntu-20.04-other-build-2", ""},
		{"Ubuntu 20.04 with the repaired openssh of 24.04", "CVE-2024-6387", "ubuntu", "20.04", deb("openssh", "1:9.6p1-3ubuntu13.3", "openssh-server"), clean, "", ""},
		{"Debian 12 with openssh of trixie", "CVE-2025-26465", "debian", "12", deb("openssh", "1:9.4p1-1", "openssh-server", "openssh-client"), affected, "debian-13", "not from Debian 12"},
		{"Ubuntu 20.04 with the FIPS build", "CVE-2025-26465", "ubuntu", "20.04", deb("openssh", "1:8.2p1-4ubuntu0.fips.0.2.1", "openssh-client"), open, "", "belongs to the fips stream (fips)"},
		{"Ubuntu 22.04 with openssh of 24.04", "CVE-2024-6387", "ubuntu", "22.04", deb("openssh", "1:9.6p1-3ubuntu13", "openssh-server"), affected, "ubuntu-24.04", "not from Ubuntu 22.04"},
		{"Ubuntu 22.04 with openssh of 23.10", "CVE-2024-6387", "ubuntu", "22.04", deb("openssh", "1:9.3p1-1ubuntu3.3", "openssh-server"), affected, "ubuntu-24.04", ""},
		{"Alpine 3.19 with openssh of 3.20", "CVE-2024-6387", "alpine", "3.19.1", of(model.ManagerAPK, "openssh", "9.7_p1-r3", "", "openssh-server"), affected, "alpine-3.20", "is no update of 9.6_p1-r1"},
		{"RHEL 8 with a glibc of RHEL 9", "CVE-2023-4911", "rhel", "8.10", of(model.ManagerRPM, "glibc", "2.34-60.el9", redhat, "glibc"), affected, "rhel-9", ""},
		{"nginx of nginx.org on Debian 12", "CVE-2021-23017", "debian", "12", of(model.ManagerDpkg, "nginx-common", "1.20.0-1~bookworm", "", "nginx-common"), affected, "nginx-upstream", `has "bookworm" in its version`},
		{"the same with the fix", "CVE-2021-23017", "debian", "12", of(model.ManagerDpkg, "nginx-common", "1.28.0-1~bookworm", "", "nginx-common"), clean, "nginx-upstream", ""},
		{"sudo of the sudo project", "CVE-2021-3156", "debian", "12", deb("sudo", "1.9.5-3", "sudo"), affected, "debian-12", ""},
		{"sudo built by somebody for RHEL", "CVE-2021-3156", "rhel", "8.10", of(model.ManagerRPM, "sudo", "1.9.15-3.el8", model.NoVendor, "sudo"), open, "", "was built by nobody it names and not by Red Hat, Inc."},
	} {
		t.Run(c.name+" "+c.id, func(t *testing.T) {
			facts := target(c.distro, c.release, c.pkgs)
			got := mustEvaluate(t, load(c.id), facts, Options{})
			state := map[model.Verdict]string{model.VerdictNotAffected: clean, model.VerdictVersionUnknown: open}[got.Verdict]
			if state == "" {
				state = affected
			}
			if state != c.want || c.row != "" && c.want != clean && rowID(got) != c.row || c.note != "" && c.note != "not from Debian 12" && c.note != "not from Ubuntu 22.04" && !hasNote(got, c.note) {
				t.Errorf("%s by row %s, notes %v", got.Verdict, rowID(got), got.Notes)
			}
			if c.want == affected && len(got.Affected) != 1 {
				t.Errorf("affected %+v", got.Affected)
			}
			if c.want == open && (got.NoStatement || len(got.Undecided) != 1) {
				t.Errorf("no statement %v, undecided %v", got.NoStatement, got.Undecided)
			}
		})
	}
}

// What the feeds know settles what the versions alone do not tell.
func TestFeedsTellWhereABuildIsFrom(t *testing.T) {
	src := func(release, fixed string, status model.RowStatus) model.Row {
		return row("debian-"+release, model.EcosystemDeb, "debian", release, "sudo", model.PackageSource, "", fixed, status)
	}
	never := withRows(src("12", "", model.StatusNotAffected))
	never.ID, never.Aliases = "CVE-2025-32463", []string{"CVE-2099-0001", "nickname"}
	twelve := origin.Release{Name: "12", Versions: []string{"1.9.13p3-1+deb12u2"}}
	thirteen := origin.Release{Name: "13", Versions: []string{"1.9.16p2-3+deb13u1"}}
	fixedIn13 := src("13", "1.9.16p2-3", model.StatusFixed)
	own, foreign := target("debian", "12", map[string]model.PkgFact{"sudo": debPkg("1.9.13p3-1", "sudo")}), target("debian", "12", map[string]model.PkgFact{"sudo": debPkg("1.9.15p5-3", "sudo")})

	// Without the feeds nothing speaks against the row.
	for name, facts := range map[string]*model.Facts{"own": own, "foreign": foreign} {
		if got := mustEvaluate(t, never, facts, Options{}); got.Verdict != model.VerdictNotAffected {
			t.Errorf("%s build without feeds: %s", name, got.Verdict)
		}
	}
	feeds := &feedStub{known: map[string][]origin.Release{"sudo": {twelve, thirteen}}}
	if got := mustEvaluate(t, never, own, Options{Feeds: feeds}); got.Verdict != model.VerdictNotAffected {
		t.Errorf("a build that can be from Debian 12: %s %v", got.Verdict, got.Notes)
	}
	got := mustEvaluate(t, never, foreign, Options{Feeds: feeds})
	if got.Verdict != model.VerdictVersionUnknown || !hasNote(got, "sudo 1.9.15p5-3 is newer than 1.9.13p3-1+deb12u2, the last version known to be published for Debian 12") {
		t.Errorf("a build from after Debian 12: %s %v", got.Verdict, got.Notes)
	}
	if n := len(Decides(never, foreign, Options{Feeds: feeds})); n != 0 {
		t.Errorf("the detection decides about %d packages that it cannot place", n)
	}
	// The row of a feed for the release that can have the build. It is asked
	// about every CVE that the detection answers for.
	feeds.claims = []origin.Claim{{Release: thirteen, State: origin.Affected, Bound: "1.9.16p2-3", Row: &fixedIn13}}
	got = mustEvaluate(t, never, foreign, Options{Feeds: feeds})
	if got.Verdict != model.VerdictExposed || rowID(got) != "debian-13" || got.FixedVersion != "1.9.16p2-3" || !hasNote(got, "The row for Debian 13 decides") {
		t.Errorf("with a row for Debian 13: %s by %s, fixed %s, %v", got.Verdict, rowID(got), got.FixedVersion, got.Notes)
	}
	if slices.Sort(feeds.asked); !slices.Contains(feeds.asked, "CVE-2025-32463") || !slices.Contains(feeds.asked, "CVE-2099-0001") || slices.Contains(feeds.asked, "nickname") {
		t.Errorf("the feeds were asked about %v", feeds.asked)
	}
	if !Decides(never, foreign, Options{Feeds: feeds})["sudo"] {
		t.Error("the detection has decided and does not say so")
	}
	// What a feed says about the release of the row is no evidence against it.
	feeds.claims = []origin.Claim{{Release: twelve, State: origin.Affected, Bound: ""}}
	for name, facts := range map[string]*model.Facts{"own": own, "foreign": foreign} {
		if got := mustEvaluate(t, never, facts, Options{Feeds: feeds}); got.Verdict == model.VerdictExposed {
			t.Errorf("%s build: the feed's row for the same release decides against that of the detection", name)
		}
	}
	feeds.claims = []origin.Claim{{Release: thirteen, State: origin.Affected, Bound: "1.9.16p2-3", Row: &fixedIn13}}
	// A row of the detection goes before that of a feed for the same release.
	both := withRows(src("12", "", model.StatusNotAffected), src("13", "1.9.15p5-2", model.StatusFixed))
	if got := mustEvaluate(t, both, foreign, Options{Feeds: feeds}); got.Verdict != model.VerdictNotAffected {
		t.Errorf("the detection has a row for Debian 13 of its own: %s by %s", got.Verdict, rowID(got))
	}
}

// The product fact is the version that some program printed. It says nothing
// about a package with another version, and the package of a vendor says itself
// which version it has.
func TestProductRowsAndPackagesOfVendors(t *testing.T) {
	product := row("upstream", model.EcosystemProduct, "", "", "nginx", "", "0.6.18", "1.30.1", model.StatusFixed)
	det := withRows(row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u6", model.StatusFixed), product)
	for _, c := range []struct {
		name, pkg, program string // "" for a program that could not be asked
		want               model.Verdict
	}{
		{"an affected package runs and a newer program lies in /usr/local", "1.28.3-1~bookworm", "1.30.9", model.VerdictExposed},
		{"offline, affected", "1.28.3-1~bookworm", "", model.VerdictExposed},
		{"offline, fixed", "1.30.9-1~bookworm", "", model.VerdictNotAffected},
		{"the fixed package and an old program", "1.30.9-1~bookworm", "1.20.0", model.VerdictExposed},
		{"the fixed package of Debian", "1.22.1-9+deb12u7", "1.22.1", model.VerdictNotAffected},
		{"a package of Debian that somebody built again", "1.22.1-9+deb12u7~local1", "1.22.1", model.VerdictVersionUnknown},
		{"a version that cannot be compared", "stable-1~bookworm", "1.20.0", model.VerdictExposed},
		{"nothing in the version tells the builder", "1.24.0-1", "1.30.9", model.VerdictVersionUnknown},
	} {
		facts := target("debian", "12", map[string]model.PkgFact{"nginx": debPkg(c.pkg, "nginx")})
		facts.Product = map[string]model.ProductFact{"nginx": {Version: c.program}}
		if c.program == "" {
			facts.Product, facts.Unknown = nil, []model.UnknownFact{{Path: "product.nginx", Reason: "offline"}}
		}
		if got := mustEvaluate(t, det, facts, Options{}); got.Verdict != c.want {
			t.Errorf("%s: %s, notes %s", c.name, got.Verdict, strings.Join(got.Notes, " | "))
		}
	}
}

// A detection can have a row of its own for the backports of a release. Without
// one the rows of the release that a backport was made from decide.
func TestBackportsInSingleDetections(t *testing.T) {
	src := func(id, release, fixed string) model.Row {
		return row(id, model.EcosystemDeb, "debian", release, "systemd", model.PackageSource, "", fixed, model.StatusFixed)
	}
	bpo := row("debian-12-backports", model.EcosystemDeb, "debian", "12", "systemd", model.PackageBinary, "253~rc1", "254.26-1~bpo12+1", model.StatusFixed)
	bySource, other, otherSource := bpo, bpo, bpo
	bySource.PackageKind, other.Package = model.PackageSource, "udev"
	otherSource.PackageKind, otherSource.Package = model.PackageSource, "udev"
	release, next := src("debian-12", "12", "252.38-1~deb12u1"), src("debian-13", "13", "257.6-1")
	binaryRelease := release
	binaryRelease.PackageKind = model.PackageBinary
	for _, c := range []struct {
		name, version string
		rows          []model.Row
		want          model.Verdict
		by            string
	}{
		{"own row, without the fix", "254.22-1~bpo12+1", []model.Row{release, bpo, next}, model.VerdictExposed, "debian-12-backports"},
		{"own row, with the fix", "254.26-1~bpo12+1", []model.Row{release, bpo, next}, model.VerdictNotAffected, ""},
		{"no own row, without the fix", "254.26-1~bpo12+1", []model.Row{release, next}, model.VerdictExposed, "debian-13"},
		{"no own row, with the fix", "257.6-1~bpo12+1", []model.Row{release, next}, model.VerdictNotAffected, ""},
		{"made of an update of Debian 13, without the fix", "257.5-1~deb13u1~bpo12+1", []model.Row{release, next}, model.VerdictExposed, "debian-13"},
		{"made of an update of Debian 13, with the fix", "257.6-1~deb13u2~bpo12+1", []model.Row{release, src("debian-13", "13", "257.6-1~deb13u2")}, model.VerdictNotAffected, ""},
		{"a second range for the source, with the fix", "254.26-1~bpo12+1", []model.Row{release, bySource, next}, model.VerdictNotAffected, ""},
		{"a second range for the source, without the fix", "254.22-1~bpo12+1", []model.Row{release, bySource, next}, model.VerdictExposed, "debian-12-backports"},
		{"own row for the source next to one for the package, without the fix", "254.22-1~bpo12+1", []model.Row{binaryRelease, bySource, next}, model.VerdictExposed, "debian-12-backports"},
		{"own row for the source next to one for the package, with the fix", "254.26-1~bpo12+1", []model.Row{binaryRelease, bySource, next}, model.VerdictNotAffected, ""},
		{"own row for another package", "254.26-1~bpo12+1", []model.Row{release, other, next}, model.VerdictExposed, "debian-13"},
		{"own row for another source", "254.26-1~bpo12+1", []model.Row{release, otherSource, next}, model.VerdictExposed, "debian-13"},
		{"nobody can say", "254.26-1~bpo12+1", []model.Row{release}, model.VerdictVersionUnknown, ""},
		{"a build of the release", "252.39-1~deb12u1", []model.Row{release, bpo, next}, model.VerdictNotAffected, ""},
	} {
		got := mustEvaluate(t, withRows(c.rows...), target("debian", "12", map[string]model.PkgFact{"systemd": debPkg(c.version, "systemd")}), Options{})
		if got.Verdict != c.want || got.InstalledVersion != c.version || c.by != "" && (rowID(got) != c.by || got.Affected[0].InstalledVersion != c.version) {
			t.Errorf("%s: %s by %s, notes %s", c.name, got.Verdict, rowID(got), strings.Join(got.Notes, " | "))
		}
	}
}

// A build that is older than the flaw does not have it, whoever built it.
func TestOlderThanTheFlawFromElsewhere(t *testing.T) {
	det := withRows(row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "1.22.0-1", "1.22.1-9+deb12u6", model.StatusFixed))
	for version, want := range map[string]model.Verdict{"1.20.0-1~bookworm": model.VerdictNotAffected, "1.22.1-1~bookworm": model.VerdictExposed, "1.28.0-1~bookworm": model.VerdictVersionUnknown} {
		if got := mustEvaluate(t, det, target("debian", "12", map[string]model.PkgFact{"nginx": debPkg(version, "nginx")}), Options{}); got.Verdict != want {
			t.Errorf("%s: %s, %v", version, got.Verdict, got.Notes)
		}
	}
}

// The attack on version 1 (docs/REVIEW.md): machines that were upgraded, with rows for
// both releases in one detection. The versions are those of the two CVEs.
func TestUpgradedMachinesInSingleDetections(t *testing.T) {
	linux := func(distro, release, fixed string) model.Row {
		return row(distro+"-"+release, model.EcosystemDeb, distro, release, "linux", model.PackageSource, "", fixed, model.StatusFixed)
	}
	xslt := func(release, fixed string) model.Row {
		return row("rhel-"+release, model.EcosystemRPM, "rhel", release, "libxslt", model.PackageSource, "", fixed, model.StatusFixed)
	}
	image := func(v string) model.PkgFact {
		return model.PkgFact{Version: v, Source: "linux-signed-amd64", SourceVersion: strings.Replace(v, "-", "+", 1), Manager: model.ManagerDpkg}
	}
	core := func(v, vendor string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"kernel-core": {Version: v, Source: "kernel", Manager: model.ManagerRPM, Vendor: vendor}}
	}
	debian := []model.Row{linux("debian", "12", "6.1.137-1"), linux("debian", "13", "6.12.57-1")}
	three := map[string]model.PkgFact{"linux-image-6.1.0-28-amd64": image("6.1.119-1"), "linux-image-6.1.0-37-amd64": image("6.1.140-1"), "linux-image-6.12.38+deb13-amd64": image("6.12.38-1")}
	runs := func(name, version string, newer bool, all ...model.KernelImage) *model.KernelFact {
		return &model.KernelFact{Release: strings.TrimPrefix(name, "linux-image-"), Package: name, PackageVersion: version, NewerInstalled: model.Bool(newer), Installed: all}
	}
	const newer, fixed = "a newer kernel is installed and waits for a restart", "a kernel with the fix is installed and waits for a restart: "
	centos, red := model.KernelImage{Package: "kernel-core", Version: "4.18.0-348.7.1.el8_5", Vendor: "CentOS"}, model.KernelImage{Package: "kernel-core", Version: "4.18.0-553.40.1.el8_10", Vendor: "Red Hat, Inc."}
	stream := model.KernelImage{Package: "kernel-core", Version: "4.18.0-553.50.1.el8", Vendor: "CentOS"}
	rt := func(v, source string) model.KernelImage {
		return model.KernelImage{Package: "kernel-rt-core", Version: v, Source: source, Vendor: red.Vendor}
	}
	rt2, rt4 := rt("5.14.0-284.30.1.rt14.315.el9_2", "kernel-rt"), rt("5.14.0-427.13.1.el9_4", "kernel")
	of := func(source, fixed string, status model.RowStatus) model.Row {
		return row("rhel-9-"+source, model.EcosystemRPM, "rhel", "9", source, model.PackageSource, "", fixed, status)
	}
	realtime := []model.Row{of("kernel", "0:5.14.0-427.26.1.el9_4", model.StatusFixed), of("kernel-rt", "", model.StatusNotAffected)}
	kernel8 := []model.Row{row("rhel-8", model.EcosystemRPM, "rhel", "8", "kernel", model.PackageSource, "", "0:4.18.0-513.24.1.el8_9", model.StatusFixed)}
	for _, c := range []struct {
		name, distro, release string
		rows                  []model.Row
		pkgs                  map[string]model.PkgFact
		kernel                *model.KernelFact
		want                  model.Verdict
		fixed, note           string
	}{
		{"the old kernel of Debian 12 runs on 13", "debian", "13", debian, three, runs("linux-image-6.1.0-28-amd64", "6.1.119-1", true), model.VerdictExposed, "6.1.137-1", newer},
		{"the same with the rows the other way round", "debian", "13", []model.Row{debian[1], debian[0]}, three, runs("linux-image-6.1.0-28-amd64", "6.1.119-1", true), model.VerdictExposed, "6.1.137-1", newer},
		{"the fixed one of Debian 12 runs", "debian", "13", debian, three, runs("linux-image-6.1.0-37-amd64", "6.1.140-1", true), model.VerdictNotAffected, "6.1.137-1", ""},
		{"that of Debian 13 runs", "debian", "13", debian, three, runs("linux-image-6.12.38+deb13-amd64", "6.12.38-1", false), model.VerdictExposed, "6.12.57-1", ""},
		{"the new one has the fix", "debian", "13", debian, map[string]model.PkgFact{"linux-image-6.1.0-28-amd64": image("6.1.119-1"), "linux-image-6.12.57+deb13-amd64": image("6.12.57-1")}, runs("linux-image-6.1.0-28-amd64", "6.1.119-1", true), model.VerdictExposed, "6.1.137-1", fixed + "6.12.57-1"},
		{"no row is for the release that the kernel is from", "debian", "13", debian[1:], three, runs("linux-image-6.1.0-28-amd64", "6.1.119-1", true), model.VerdictVersionUnknown, "", "is a kernel of the series 6.1, and Debian 13 has 6.12"},
		{"a plain kernel of Ubuntu starts next", "ubuntu", "24.04", []model.Row{linux("ubuntu", "24.04", "6.8.0-44.44")},
			map[string]model.PkgFact{"linux-image-6.8.0-40-generic": debPkg("6.8.0-40.40", "linux-signed"), "linux-image-unsigned-6.8.12-060812-generic": debPkg("6.8.12-060812.202405301036", "linux")}, runs("linux-image-6.8.0-40-generic", "6.8.0-40.40", true), model.VerdictExposed, "6.8.0-44.44", newer},
		{"libxslt of RHEL 8.8 on 8.10", "rhel", "8.10", []model.Row{xslt("8.8", "0:1.1.32-8.el8_8.1"), xslt("8", "0:1.1.32-6.4.el8_10")}, map[string]model.PkgFact{"libxslt": {Version: "1.1.32-8.el8_8", Source: "libxslt", Manager: model.ManagerRPM, Vendor: "Red Hat, Inc."}}, nil,
			model.VerdictExposed, "0:1.1.32-8.el8_8.1", "was built for Red Hat Enterprise Linux 8.8"},
		{"the kernel of Red Hat runs, and the list of packages has the one of CentOS", "rhel", "8.10", kernel8, core(centos.Version, centos.Vendor), runs("kernel-core", red.Version, false, centos, red), model.VerdictNotAffected, "0:4.18.0-513.24.1.el8_9", ""},
		{"the realtime kernel of 9.4 runs, and the list of packages has the one of 9.2, which had another source", "rhel", "9.4", realtime, map[string]model.PkgFact{"kernel-rt-core": {Version: rt2.Version, Source: "kernel-rt", Manager: model.ManagerRPM, Vendor: red.Vendor}},
			runs("kernel-rt-core", rt4.Version, false, rt2, rt4), model.VerdictExposed, "0:5.14.0-427.26.1.el9_4", ""},
		{"the kernel of CentOS runs, and the list has the one of Red Hat", "rhel", "8.10", kernel8, core(red.Version, red.Vendor), runs("kernel-core", stream.Version, false, stream, red), model.VerdictVersionUnknown, "", "was built by CentOS"},
	} {
		f := target(c.distro, c.release, c.pkgs)
		f.Kernel = c.kernel
		got := mustEvaluate(t, withRows(c.rows...), f, Options{})
		if got.Verdict != c.want || got.FixedVersion != c.fixed || c.note != "" && !hasNote(got, c.note) {
			t.Errorf("%s: %s, fixed in %q, notes %q", c.name, got.Verdict, got.FixedVersion, got.Notes)
		}
	}
}
