package eval

import (
	"slices"
	"testing"

	"provaset/internal/model"
)

func rpmPkg(version, source, sourceVersion string) model.PkgFact {
	return model.PkgFact{Version: version, Source: source, SourceVersion: sourceVersion, Manager: model.ManagerRPM}
}

func debPkg(version, source string) model.PkgFact {
	return model.PkgFact{Version: version, Source: source, Manager: model.ManagerDpkg}
}

func rowID(f *model.Finding) string {
	if f.MatchedRow == nil {
		return ""
	}
	return f.MatchedRow.ID
}

// One flaw can sit in several packages. A fixed one must not hide a
// vulnerable one, whatever the order of the rows.
func TestEveryPackageIsDecided(t *testing.T) {
	src := func(id, pkg, fixed string) model.Row {
		return row(id, model.EcosystemDeb, "debian", "12", pkg, model.PackageSource, "", fixed, model.StatusFixed)
	}
	systemd := src("debian-12-systemd", "systemd", "252.23-1~deb12u1")
	unbound := src("debian-12-unbound", "unbound", "1.17.1-2+deb12u2")
	dnsmasq := src("debian-12-dnsmasq", "dnsmasq", "2.90-4~deb12u1")
	facts := func(unboundVersion string) *model.Facts {
		return target("debian", "12", map[string]model.PkgFact{
			"systemd": debPkg("252.39-1~deb12u2", "systemd"),
			"unbound": debPkg(unboundVersion, "unbound"),
		})
	}
	for name, rows := range map[string][]model.Row{
		"fixed package first":      {dnsmasq, systemd, unbound},
		"vulnerable package first": {unbound, systemd, dnsmasq},
	} {
		t.Run(name, func(t *testing.T) {
			got := mustEvaluate(t, withRows(rows...), facts("1.17.1-2+deb12u1"), Options{})
			if got.Verdict != model.VerdictExposed || rowID(got) != "debian-12-unbound" || got.Package != "unbound" {
				t.Errorf("verdict %s by row %q for %q, want exposed for unbound", got.Verdict, rowID(got), got.Package)
			}
			got = mustEvaluate(t, withRows(rows...), facts("1.17.1-2+deb12u2"), Options{})
			if got.Verdict != model.VerdictNotAffected {
				t.Errorf("both fixed: verdict %s, want not_affected", got.Verdict)
			}
		})
	}

	t.Run("a second affected package is named", func(t *testing.T) {
		f := facts("1.17.1-2+deb12u1")
		f.Pkg["dnsmasq-base"] = debPkg("2.89-1", "dnsmasq")
		got := mustEvaluate(t, withRows(dnsmasq, systemd, unbound), f, Options{})
		if got.Verdict != model.VerdictExposed || rowID(got) != "debian-12-dnsmasq" || !hasNote(got, "also affected on this target: unbound 1.17.1-2+deb12u1") {
			t.Errorf("verdict %s by row %q, notes %v", got.Verdict, rowID(got), got.Notes)
		}
	})
	t.Run("a minor release row still beats the major release row of its package", func(t *testing.T) {
		minor := row("rhel-9.2", model.EcosystemRPM, "rhel", "9.2", "demo", model.PackageSource, "", "1.0-2.el9_2.1", model.StatusFixed)
		major := row("rhel-9", model.EcosystemRPM, "rhel", "9", "demo", model.PackageSource, "", "1.0-5.el9", model.StatusFixed)
		f := target("rhel", "9.2", map[string]model.PkgFact{"demo": rpmPkg("1.0-2.el9_2.1", "demo", "")})
		if got := mustEvaluate(t, withRows(minor, major), f, Options{}); got.Verdict != model.VerdictNotAffected || rowID(got) != "rhel-9.2" {
			t.Errorf("verdict %s by row %q, want not_affected by rhel-9.2", got.Verdict, rowID(got))
		}
	})
	t.Run("an installed package without a row for the platform keeps the answer open", func(t *testing.T) {
		nghttp2 := row("rhel-8-nghttp2", model.EcosystemRPM, "rhel", "8", "nghttp2", model.PackageSource, "", "1.33.0-5.el8_8", model.StatusFixed)
		haproxy := row("rhel-9-haproxy", model.EcosystemRPM, "rhel", "9", "haproxy", model.PackageSource, "", "2.4.22-1.el9", model.StatusFixed)
		f := target("rhel", "9.4", map[string]model.PkgFact{
			"haproxy":     rpmPkg("2.4.22-3.el9", "haproxy", ""),
			"libnghttp2":  rpmPkg("1.43.0-5.el9", "nghttp2", ""),
			"unnamed-pkg": rpmPkg("1-1", "unnamed", ""),
		})
		got := mustEvaluate(t, withRows(nghttp2, haproxy), f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || got.Package != "libnghttp2" || !hasNote(got, "no row covers rhel 9.4") {
			t.Errorf("verdict %s for %q, notes %v, want version_unknown for libnghttp2", got.Verdict, got.Package, got.Notes)
		}
		// Affected still wins over unknown.
		f.Pkg["haproxy"] = rpmPkg("2.4.20-1.el9", "haproxy", "")
		if got := mustEvaluate(t, withRows(nghttp2, haproxy), f, Options{}); got.Verdict != model.VerdictExposed {
			t.Errorf("verdict %s, want exposed", got.Verdict)
		}
	})
}

// A row that could not be checked keeps a not_affected answer open. Unknown
// is never reported as fixed.
func TestUncheckedRowIsNotOutvoted(t *testing.T) {
	product := productRow()
	pkgRow := row("debian-12", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "2.0-1", model.StatusFixed)
	f := target("debian", "12", map[string]model.PkgFact{"demo": dpkg("2.0-1")})
	f.AddUnknown(model.UnknownProduct("nginx"), "nginx -v: timed out")
	for name, rows := range map[string][]model.Row{
		"product first": {product, pkgRow},
		"product last":  {pkgRow, product},
	} {
		got := mustEvaluate(t, withRows(rows...), f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"product.nginx"}) {
			t.Errorf("%s: verdict %s, missing %v, want version_unknown with product.nginx", name, got.Verdict, got.MissingFacts)
		}
	}
}

// The version a distribution build prints does not show whether a fix was
// backported.
func TestProductRowAndPackagedBuilds(t *testing.T) {
	debian := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx-common", model.PackageBinary, "", "1.18.0-6.1", model.StatusFixed)
	rhel9 := row("rhel-9", model.EcosystemRPM, "rhel", "9", "nginx-filesystem", model.PackageBinary, "", "", model.StatusNotAffected)
	upstream := row("nginx-upstream", model.EcosystemProduct, "", "", "nginx", "", "0.6.18", "1.20.1", model.StatusFixed)
	withNginx := func(osID, version, nginx string, pkgs map[string]model.PkgFact) *model.Facts {
		f := target(osID, version, pkgs)
		f.Product = map[string]model.ProductFact{"nginx": {Version: nginx}}
		return f
	}
	all := []model.Row{debian, rhel9, upstream}
	debianBuild := map[string]model.PkgFact{
		"nginx-common": debPkg("1.18.0-6.1", "nginx"), "nginx-light": debPkg("1.18.0-6.1", "nginx"),
	}
	const module = "1:1.18.0-3.module+el8.4.0+11152+f736ed63"
	rhelBuild := map[string]model.PkgFact{
		"nginx": rpmPkg(module, "nginx", ""), "nginx-filesystem": rpmPkg(module, "nginx", ""),
	}
	for _, c := range []struct {
		name    string
		rows    []model.Row
		facts   *model.Facts
		verdict model.Verdict
		row     string
		note    string
	}{
		{"Debian derivative with the backported fix", all, withNginx("raspbian", "12", "1.18.0", debianBuild),
			model.VerdictVersionUnknown, "", "no row covers raspbian 12"},
		{"RHEL 8 with the patched module build", all, withNginx("rhel", "8.4", "1.18.0", rhelBuild),
			model.VerdictVersionUnknown, "", "reports version 1.18.0"},
		{"Rocky 8 with the patched module build", all, withNginx("rocky", "8.10", "1.18.0", rhelBuild),
			model.VerdictVersionUnknown, "", "no row covers rocky 8.10"},
		{"no package row at all", []model.Row{upstream}, withNginx("debian", "12", "1.18.0", debianBuild),
			model.VerdictVersionUnknown, "", "may carry the fix"},
		{"a derivative with a newer upstream version", all, withNginx("raspbian", "13", "1.26.3", map[string]model.PkgFact{
			"nginx-common": debPkg("1.26.3-3", "nginx"), "nginx": debPkg("1.26.3-3", "nginx")}),
			model.VerdictNotAffected, "nginx-upstream", ""},
		{"the package row covers the build, its order does not matter", []model.Row{upstream, debian},
			withNginx("debian", "12", "1.18.0", debianBuild), model.VerdictNotAffected, "debian-12", ""},
		{"a package from nginx.org: the distribution's package is known and not there", all,
			withNginx("debian", "12", "1.20.0", map[string]model.PkgFact{"nginx": debPkg("1.20.0-1~bookworm", "nginx")}),
			model.VerdictExposed, "nginx-upstream", ""},
		{"built from source next to a companion package", all,
			withNginx("rhel", "9.4", "1.18.0", map[string]model.PkgFact{"nginx-filesystem": rpmPkg("1:1.20.1-14.el9", "nginx", "")}),
			model.VerdictExposed, "nginx-upstream", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := mustEvaluate(t, withRows(c.rows...), c.facts, Options{})
			if got.Verdict != c.verdict || rowID(got) != c.row {
				t.Errorf("verdict %s by row %q, want %s by row %q; notes %v", got.Verdict, rowID(got), c.verdict, c.row, got.Notes)
			}
			if c.note != "" && !hasNote(got, c.note) {
				t.Errorf("notes %v do not contain %q", got.Notes, c.note)
			}
		})
	}
}

// A module build and the plain build of one release have separate fixed
// versions.
func TestModuleBuildIsNotComparedWithAPlainRow(t *testing.T) {
	rhel9 := row("rhel-9", model.EcosystemRPM, "rhel", "9", "nginx", model.PackageSource, "", "1:1.20.1-14.el9_2.1", model.StatusFixed)
	unfixed := row("rhel-9", model.EcosystemRPM, "rhel", "9", "nginx", model.PackageSource, "", "", model.StatusUnfixed)
	for _, version := range []string{
		"1:1.22.1-3.module+el9.1.0.z+17617+2f289c6c", "1:1.22.1-2.module_el9.2.0+30+41dba525",
	} {
		f := target("rhel", "9.2", map[string]model.PkgFact{"nginx-core": rpmPkg(version, "nginx", "")})
		for _, r := range []model.Row{rhel9, unfixed} {
			got := mustEvaluate(t, withRows(r), f, Options{})
			if got.Verdict != model.VerdictVersionUnknown || !hasNote(got, "module build") {
				t.Errorf("%s, row %s: verdict %s, notes %v, want version_unknown for a module build", version, r.Status, got.Verdict, got.Notes)
			}
		}
	}
	f := target("rhel", "9.2", map[string]model.PkgFact{"nginx-core": rpmPkg("1:1.20.1-14.el9_2.1", "nginx", "")})
	if got := mustEvaluate(t, withRows(rhel9), f, Options{}); got.Verdict != model.VerdictNotAffected {
		t.Errorf("plain build: verdict %s, want not_affected", got.Verdict)
	}
	// A plain sub-package that the row covers does not speak for the module.
	f.Pkg["nginx-mod-stream"] = rpmPkg("1:1.22.1-3.module+el9.1.0.z+17617+2f289c6c", "nginx", "")
	if got := mustEvaluate(t, withRows(rhel9), f, Options{}); got.Verdict != model.VerdictVersionUnknown {
		t.Errorf("mixed builds: verdict %s, want version_unknown", got.Verdict)
	}
}

// The name of a source rpm has no epoch. A sub-package whose epoch the
// collector could not find must not look older than every fixed version that
// has one.
func TestSourceVersionWithoutEpoch(t *testing.T) {
	perl := row("rhel-9", model.EcosystemRPM, "rhel", "9", "perl", model.PackageSource, "", "4:5.32.1-481.1.el9_6", model.StatusFixed)
	libs := rpmPkg("4:5.32.1-481.1.el9_6", "perl", "")
	for _, c := range []struct {
		name string
		pkgs map[string]model.PkgFact
		want model.Verdict
	}{
		{"next to a fixed package of the same build", map[string]model.PkgFact{
			"perl-libs": libs, "perl-IO": rpmPkg("1.43-481.1.el9_6", "perl", "5.32.1-481.1.el9_6")}, model.VerdictNotAffected},
		{"next to a fixed package, built from an older source", map[string]model.PkgFact{
			"perl-libs": libs, "perl-IO": rpmPkg("1.43-481.el9", "perl", "5.32.1-481.el9")}, model.VerdictVersionUnknown},
		{"alone", map[string]model.PkgFact{
			"perl-IO": rpmPkg("1.43-481.1.el9_6", "perl", "5.32.1-481.1.el9_6")}, model.VerdictVersionUnknown},
		{"with the epoch the collector found", map[string]model.PkgFact{
			"perl-IO": rpmPkg("1.43-481.el9", "perl", "4:5.32.1-481.el9")}, model.VerdictExposed},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := mustEvaluate(t, withRows(perl), target("rhel", "9.6", c.pkgs), Options{})
			if got.Verdict != c.want {
				t.Errorf("verdict %s for %q %q, want %s; notes %v", got.Verdict, got.Package, got.InstalledVersion, c.want, got.Notes)
			}
			if c.want == model.VerdictVersionUnknown && !hasNote(got, "whose epoch is not known") {
				t.Errorf("notes %v", got.Notes)
			}
		})
	}
	noEpoch := row("rhel-9", model.EcosystemRPM, "rhel", "9", "demo", model.PackageSource, "", "2.0-2.el9", model.StatusFixed)
	f := target("rhel", "9.6", map[string]model.PkgFact{"demo-sub": rpmPkg("1-1.el9", "demo", "2.0-1.el9")})
	if got := mustEvaluate(t, withRows(noEpoch), f, Options{}); got.Verdict != model.VerdictExposed {
		t.Errorf("a bound without an epoch: verdict %s, want exposed", got.Verdict)
	}
}

// A package that an old release left behind has the source of the current
// one and a version that no update will ever raise.
func TestLeftoverBinaryPackage(t *testing.T) {
	glibc := row("debian-12", model.EcosystemDeb, "debian", "12", "glibc", model.PackageSource, "", "2.36-9+deb12u3", model.StatusFixed)
	facts := target("debian", "12", map[string]model.PkgFact{
		"libc6":              debPkg("2.36-9+deb12u9", "glibc"),
		"libc-bin":           debPkg("2.36-9+deb12u9", "glibc"),
		"multiarch-support":  debPkg("2.28-10+deb10u1", "glibc"),
		"something-separate": debPkg("1-1", "other"),
	})
	got := mustEvaluate(t, withRows(glibc), facts, Options{})
	if got.Verdict != model.VerdictExposed || got.Package != "multiarch-support" {
		t.Fatalf("verdict %s for %q", got.Verdict, got.Package)
	}
	if !hasNote(got, "multiarch-support 2.28-10+deb10u1 is the cause") || !hasNote(got, "libc6 2.36-9+deb12u9") {
		t.Errorf("the finding does not name the stale package as the cause: %v", got.Notes)
	}

	glibc.Binaries = []string{"libc6", "libc6-i386"}
	if got := mustEvaluate(t, withRows(glibc), facts, Options{}); got.Verdict != model.VerdictNotAffected || got.Package != "libc6" {
		t.Errorf("row with binaries: verdict %s for %q, want not_affected for libc6", got.Verdict, got.Package)
	}
	facts.Pkg["libc6"] = debPkg("2.36-9+deb12u1", "glibc")
	if got := mustEvaluate(t, withRows(glibc), facts, Options{}); got.Verdict != model.VerdictExposed || got.Package != "libc6" {
		t.Errorf("row with binaries, old libc6: verdict %s for %q, want exposed for libc6", got.Verdict, got.Package)
	}
	delete(facts.Pkg, "libc6")
	if got := mustEvaluate(t, withRows(glibc), facts, Options{}); got.Verdict != model.VerdictNotApplicable {
		t.Errorf("row with binaries, none installed: verdict %s, want not_applicable", got.Verdict)
	}
}

// Six branches of MongoDB were fixed on one day (CVE-2025-14847), and Redis has
// its own packages with several branches (CVE-2025-49844). The first row alone
// called MongoDB 8.0.16 not affected.
func TestSeveralRangesForOnePackage(t *testing.T) {
	ranges := func(eco model.Ecosystem, distro, release, pkg string, bounds ...string) []model.Row {
		var out []model.Row
		for i := 0; i < len(bounds); i += 2 {
			status := model.StatusFixed
			if bounds[i+1] == "" {
				status = model.StatusUnfixed
			}
			out = append(out, row(distro+"-"+bounds[i], eco, distro, release, pkg, model.PackageBinary, bounds[i], bounds[i+1], status))
		}
		return out
	}
	mongodb := ranges(model.EcosystemDeb, "debian", "12", "mongodb-org-server", "3.6.0", "3.9.0", "4.4.0", "4.4.30", "7.0.0", "7.0.28", "8.0.0", "8.0.17", "8.2.0", "8.2.3")
	open := ranges(model.EcosystemDeb, "debian", "12", "mongodb-org-server", "4.4.0", "4.4.30", "5.0.0", "")
	redis := ranges(model.EcosystemDeb, "debian", "12", "redis-server", "", "6:6.2.20", "6:7.0.0", "6:7.2.11", "6:7.4.0", "6:7.4.6")
	rhel := append(ranges(model.EcosystemRPM, "rhel", "9.4", "mongodb-org-server", "0:7.0.0", "0:7.0.28", "0:8.0.0", "0:8.0.17"),
		ranges(model.EcosystemRPM, "rhel", "9", "mongodb-org-server", "0:7.0.0", "0:7.0.30", "0:8.0.0", "0:8.0.20")...)
	backwards := slices.Clone(mongodb)
	slices.Reverse(backwards)
	pkg := func(name, version string) map[string]model.PkgFact {
		return map[string]model.PkgFact{name: {Version: version, Source: name, Manager: model.ManagerDpkg}}
	}
	built := func(version string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"mongodb-org-server": {Version: version, Source: "mongodb-org", Manager: model.ManagerRPM, Vendor: "MongoDB"}}
	}
	for _, c := range []struct {
		name            string
		rows            []model.Row
		distro, release string
		pkgs            map[string]model.PkgFact
		want            model.Verdict
		by              string
	}{
		{"in the second range", mongodb, "debian", "12", pkg("mongodb-org-server", "4.4.29"), model.VerdictExposed, "debian-4.4.0"},
		{"in the fourth", mongodb, "debian", "12", pkg("mongodb-org-server", "8.0.16"), model.VerdictExposed, "debian-8.0.0"},
		{"the same, and the rows stand in another order", backwards, "debian", "12", pkg("mongodb-org-server", "8.0.16"), model.VerdictExposed, "debian-8.0.0"},
		{"the first version of a branch", mongodb, "debian", "12", pkg("mongodb-org-server", "8.2.0"), model.VerdictExposed, "debian-8.2.0"},
		{"the fixed one of a branch", mongodb, "debian", "12", pkg("mongodb-org-server", "7.0.28"), model.VerdictNotAffected, "debian-7.0.0"},
		{"a later one of it", mongodb, "debian", "12", pkg("mongodb-org-server", "7.0.40"), model.VerdictNotAffected, "debian-7.0.0"},
		{"after all ranges", mongodb, "debian", "12", pkg("mongodb-org-server", "8.2.9"), model.VerdictNotAffected, "debian-8.2.0"},
		{"before all ranges", mongodb, "debian", "12", pkg("mongodb-org-server", "3.4.1"), model.VerdictNotAffected, "debian-3.6.0"},
		{"a branch without a fix", open, "debian", "12", pkg("mongodb-org-server", "5.0.31"), model.VerdictExposed, "debian-5.0.0"},
		{"a range without a beginning", redis, "debian", "12", pkg("redis-server", "6:6.0.1-1rl1~bookworm1"), model.VerdictExposed, "debian-"},
		{"Redis 7.2.10 of its own project", redis, "debian", "12", pkg("redis-server", "6:7.2.10-1rl1~bookworm1"), model.VerdictExposed, "debian-6:7.0.0"},
		{"and 7.2.11", redis, "debian", "12", pkg("redis-server", "6:7.2.11-1rl1~bookworm1"), model.VerdictNotAffected, "debian-6:7.0.0"},
		{"the ranges of a minor release go before those of the major one", rhel, "rhel", "9.4", built("0:8.0.17-1.el9"), model.VerdictNotAffected, "rhel-0:8.0.0"},
		{"which count on another minor release", rhel, "rhel", "9.6", built("0:8.0.17-1.el9"), model.VerdictExposed, "rhel-0:8.0.0"},
	} {
		got := mustEvaluate(t, withRows(c.rows...), target(c.distro, c.release, c.pkgs), Options{})
		if got.Verdict != c.want || rowID(got) != c.by {
			t.Errorf("%s: %s by %q, want %s by %q, notes %q", c.name, got.Verdict, rowID(got), c.want, c.by, got.Notes)
		}
	}
	// Two packages of one source in two ranges, one of them affected.
	source := []model.Row{
		row("a", model.EcosystemDeb, "debian", "12", "demo", model.PackageSource, "2.0-1", "2.4-1", model.StatusFixed),
		row("b", model.EcosystemDeb, "debian", "12", "demo", model.PackageSource, "3.0-1", "3.2-1", model.StatusFixed),
	}
	got := mustEvaluate(t, withRows(source...), target("debian", "12", map[string]model.PkgFact{"demo": debPkg("3.1-1", "demo"), "libdemo": debPkg("2.4-1", "demo")}), Options{})
	if got.Verdict != model.VerdictExposed || got.Package != "demo" || rowID(got) != "b" {
		t.Errorf("two builds of one source: %s by %q for %q", got.Verdict, rowID(got), got.Package)
	}
}

// The detection of a kernel flaw on machines whose kernel is not the one of the
// release (research of batch 2, item 2). Each one was called not affected or not
// applicable.
func TestKernelsOfAnotherOriginInDetections(t *testing.T) {
	rows := []model.Row{
		row("debian-12", model.EcosystemDeb, "debian", "12", "linux", model.PackageSource, "", "6.1.76-1", model.StatusFixed),
		row("ubuntu-22.04", model.EcosystemDeb, "ubuntu", "22.04", "linux", model.PackageSource, "", "5.15.0-101.111", model.StatusFixed),
		row("ubuntu-24.04", model.EcosystemDeb, "ubuntu", "24.04", "linux", model.PackageSource, "", "", model.StatusNotAffected),
		row("rhel-9", model.EcosystemRPM, "rhel", "9", "kernel", model.PackageSource, "", "0:5.14.0-427.13.1.el9_4", model.StatusFixed),
	}
	built := func(p model.PkgFact, source, sourceVersion, vendor string) model.PkgFact {
		p.Source, p.SourceVersion, p.Vendor = source, sourceVersion, vendor
		return p
	}
	for _, c := range []struct {
		name, distro, release, image string
		fact                         model.PkgFact
		want                         model.Verdict
		note                         string
	}{
		{"Raspberry Pi OS", "debian", "12", "linux-image-6.12.25+rpt-rpi-v8", debPkg("1:6.12.25-1+rpt1", "linux"), model.VerdictVersionUnknown, `has "rpt" in its version`},
		{"Debian 13 on 12", "debian", "12", "linux-image-6.12.38-amd64", built(debPkg("6.12.38-1", ""), "linux-signed-amd64", "6.12.38+1", ""), model.VerdictVersionUnknown, "series 6.12, and Debian 12 has 6.1"},
		{"a plain kernel on Ubuntu 22.04", "ubuntu", "22.04", "linux-image-unsigned-6.8.0-060800-generic", debPkg("6.8.0-060800.202403131158", "linux"), model.VerdictVersionUnknown, "plain kernel"},
		{"one of the same series", "ubuntu", "22.04", "linux-image-unsigned-5.15.160-0515160-generic", debPkg("5.15.150-051515.202403131158", "linux"), model.VerdictVersionUnknown, "plain kernel"},
		{"on a release that never had the flaw", "ubuntu", "24.04", "linux-image-unsigned-6.6.0-060600-generic", debPkg("6.6.0-060600.202310300531", "linux"), model.VerdictVersionUnknown, "plain kernel"},
		{"an older kernel there", "ubuntu", "24.04", "linux-image-6.5.0-10-generic", debPkg("6.5.0-10.10", "linux-signed"), model.VerdictVersionUnknown, "series 6.5, and Ubuntu 24.04 has 6.8"},
		{"the Kmods group", "rhel", "9.4", "kernel-core", built(rpmPkg("0:6.12.20-1.el9", "", ""), "kernel", "", "CentOS Kmods SIG"), model.VerdictVersionUnknown, "CentOS Kmods SIG"},
		{"the Hyperscale group, and no vendor was collected", "rhel", "9.4", "kernel-core", rpmPkg("0:6.12.0-0.hs1.hsx.el9", "kernel", ""), model.VerdictVersionUnknown, "series 6.12"},
		{"Proxmox", "debian", "12", "proxmox-kernel-6.8.12-9-pve-signed", debPkg("6.8.12-9", "proxmox-kernel-signed-6.8"), model.VerdictVersionUnknown, "built from proxmox-kernel-signed-6.8, and no row covers it"},
		{"the second kernel of Debian 12", "debian", "12", "linux-image-6.12.57+deb12-amd64", built(debPkg("6.12.57-1~deb12u1", ""), "linux-signed-6.12-amd64", "6.12.57+1~deb12u1", ""), model.VerdictVersionUnknown, "built from linux-6.12, and no row covers it"},
		{"the kernel of Debian 12", "debian", "12", "linux-image-6.1.0-37-amd64", built(debPkg("6.1.140-1", ""), "linux-signed-amd64", "6.1.140+1", ""), model.VerdictNotAffected, ""},
		{"the kernel of Ubuntu", "ubuntu", "22.04", "linux-image-5.15.0-110-generic", debPkg("5.15.0-110.120", "linux-signed"), model.VerdictNotAffected, ""},
		{"the kernel of RHEL", "rhel", "9.6", "kernel-core", built(rpmPkg("0:5.14.0-570.12.1.el9_6", "", ""), "kernel", "", "Red Hat, Inc."), model.VerdictNotAffected, ""},
	} {
		got := mustEvaluate(t, withRows(rows...), target(c.distro, c.release, map[string]model.PkgFact{c.image: c.fact}), Options{})
		if got.Verdict != c.want || c.note != "" && !hasNote(got, c.note) {
			t.Errorf("%s: %s, notes %q", c.name, got.Verdict, got.Notes)
		}
	}
}
