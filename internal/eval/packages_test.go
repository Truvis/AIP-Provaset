package eval

import (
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
