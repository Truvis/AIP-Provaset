package eval

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

func row(id string, eco model.Ecosystem, distro, release, pkg string, kind model.PackageKind, introduced, fixed string, status model.RowStatus) model.Row {
	return model.Row{
		ID: id, Ecosystem: eco, Distro: distro, Release: release, Package: pkg, PackageKind: kind,
		Introduced: introduced, Fixed: fixed, Status: status,
		Source: model.RowSource{Name: "example-tracker", URL: "https://example.com/tracker", Licence: "unstated"},
	}
}

func withRows(rows ...model.Row) *model.Detection {
	return newDetection(func(d *model.Detection) { d.Applicability.Rows = rows })
}

func target(osID, versionID string, pkgs map[string]model.PkgFact) *model.Facts {
	return &model.Facts{OS: &model.OSFact{ID: osID, VersionID: versionID}, Pkg: pkgs}
}

func dpkg(version string) model.PkgFact {
	return model.PkgFact{Version: version, Manager: model.ManagerDpkg}
}

// Row matching on ecosystem, distribution and release (SPEC section 5).
func TestRowPlatformMatching(t *testing.T) {
	debian12 := row("debian-12", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "2.0-1", model.StatusFixed)
	ubuntu := row("ubuntu-22.04", model.EcosystemDeb, "ubuntu", "22.04", "demo", model.PackageBinary, "", "2.0-1ubuntu1", model.StatusFixed)
	rhel9 := row("rhel-9", model.EcosystemRPM, "rhel", "9", "demo", model.PackageBinary, "", "1.28.7-17.el9_4", model.StatusFixed)
	alpine := row("alpine-3.19", model.EcosystemAPK, "alpine", "3.19", "demo", model.PackageBinary, "", "1.24.0-r16", model.StatusFixed)
	det := withRows(debian12, ubuntu, rhel9, alpine)

	cases := []struct {
		name    string
		facts   *model.Facts
		verdict model.Verdict
		rowID   string
	}{
		{"debian 12, old", target("debian", "12", map[string]model.PkgFact{"demo": dpkg("1.0-1")}), model.VerdictExposed, "debian-12"},
		{"debian 12, fixed", target("debian", "12", map[string]model.PkgFact{"demo": dpkg("2.0-1")}), model.VerdictNotAffected, "debian-12"},
		{"debian 12 point release", target("debian", "12.5", map[string]model.PkgFact{"demo": dpkg("1.0-1")}), model.VerdictExposed, "debian-12"},
		{"debian 11 has no row", target("debian", "11", map[string]model.PkgFact{"demo": dpkg("1.0-1")}), model.VerdictVersionUnknown, ""},
		{"debian 120 is not debian 12", target("debian", "120", map[string]model.PkgFact{"demo": dpkg("1.0-1")}), model.VerdictVersionUnknown, ""},
		{"ubuntu 22.04, old", target("ubuntu", "22.04", map[string]model.PkgFact{"demo": dpkg("2.0-1")}), model.VerdictExposed, "ubuntu-22.04"},
		{"ubuntu 22.04, fixed", target("ubuntu", "22.04", map[string]model.PkgFact{"demo": dpkg("2.0-1ubuntu1")}), model.VerdictNotAffected, "ubuntu-22.04"},
		{"ubuntu 24.04 has no row", target("ubuntu", "24.04", map[string]model.PkgFact{"demo": dpkg("2.0-1")}), model.VerdictVersionUnknown, ""},
		{"rhel 9.4, old", target("rhel", "9.4", map[string]model.PkgFact{"demo": {Version: "1.28.7-17.el9", Manager: model.ManagerRPM}}), model.VerdictExposed, "rhel-9"},
		{"rhel 9.4, fixed", target("rhel", "9.4", map[string]model.PkgFact{"demo": {Version: "1.28.7-17.el9_4", Manager: model.ManagerRPM}}), model.VerdictNotAffected, "rhel-9"},
		{"rhel 8 has no row", target("rhel", "8.10", map[string]model.PkgFact{"demo": {Version: "1.28.7-17.el8", Manager: model.ManagerRPM}}), model.VerdictVersionUnknown, ""},
		{"rocky is not rhel", target("rocky", "9.4", map[string]model.PkgFact{"demo": {Version: "1.28.7-17.el9", Manager: model.ManagerRPM}}), model.VerdictVersionUnknown, ""},
		{"alpine 3.19.1, old", target("alpine", "3.19.1", map[string]model.PkgFact{"demo": {Version: "1.24.0-r15", Manager: model.ManagerAPK}}), model.VerdictExposed, "alpine-3.19"},
		{"alpine 3.19.1, fixed", target("alpine", "3.19.1", map[string]model.PkgFact{"demo": {Version: "1.24.0-r16", Manager: model.ManagerAPK}}), model.VerdictNotAffected, "alpine-3.19"},
		{"alpine 3.20 has no row", target("alpine", "3.20.0", map[string]model.PkgFact{"demo": {Version: "1.24.0-r15", Manager: model.ManagerAPK}}), model.VerdictVersionUnknown, ""},
		{"wrong package manager for the row", target("debian", "12", map[string]model.PkgFact{"demo": {Version: "1.0-1", Manager: model.ManagerRPM}}), model.VerdictVersionUnknown, ""},
		{"manager not recorded", target("debian", "12", map[string]model.PkgFact{"demo": {Version: "1.0-1"}}), model.VerdictExposed, "debian-12"},
		{"not installed", target("debian", "12", map[string]model.PkgFact{"other": dpkg("1.0-1")}), model.VerdictNotApplicable, ""},
		{"nothing installed", target("debian", "12", map[string]model.PkgFact{}), model.VerdictNotApplicable, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := mustEvaluate(t, det, c.facts, Options{})
			if got.Verdict != c.verdict {
				t.Fatalf("verdict %s (basis %s), want %s; notes %v", got.Verdict, got.Basis, c.verdict, got.Notes)
			}
			gotRow := ""
			if got.MatchedRow != nil {
				gotRow = got.MatchedRow.ID
			}
			if gotRow != c.rowID {
				t.Errorf("matched row %q, want %q", gotRow, c.rowID)
			}
			if c.verdict == model.VerdictVersionUnknown {
				if got.Package != "demo" || got.InstalledVersion == "" {
					t.Errorf("version_unknown does not name the installed package: %q %q", got.Package, got.InstalledVersion)
				}
				if got.Basis != model.BasisNoRow || len(got.MissingFacts) != 0 {
					t.Errorf("basis %s, missing %v, want no_row_for_platform and no missing facts", got.Basis, got.MissingFacts)
				}
				if !hasNote(got, "no row covers") {
					t.Errorf("notes %v do not say that no row covers the platform", got.Notes)
				}
			}
		})
	}
}

// package_kind: a binary row names an installed package, a source row
// matches every installed binary package whose source is the row's package.
func TestBinaryAndSourceRows(t *testing.T) {
	binary := row("bin", model.EcosystemDeb, "debian", "12", "demo-src", model.PackageBinary, "", "2.0-1", model.StatusFixed)
	source := row("src", model.EcosystemDeb, "debian", "12", "demo-src", model.PackageSource, "", "2.0-1", model.StatusFixed)

	t.Run("a source row matches a binary by its source field", func(t *testing.T) {
		facts := target("debian", "12", map[string]model.PkgFact{
			"libdemo1": {Version: "1.0-1", Source: "demo-src", Manager: model.ManagerDpkg},
			"other":    {Version: "0.1", Source: "other", Manager: model.ManagerDpkg},
		})
		got := mustEvaluate(t, withRows(source), facts, Options{})
		if got.Verdict != model.VerdictExposed || got.Package != "libdemo1" || got.InstalledVersion != "1.0-1" || got.FixedVersion != "2.0-1" {
			t.Errorf("got %s for %q %q fixed %q", got.Verdict, got.Package, got.InstalledVersion, got.FixedVersion)
		}
		if v, ok := evidenceValue(got, "pkg.libdemo1.source"); !ok || v != "demo-src" {
			t.Errorf("evidence does not show the source package: %v", got.Evidence)
		}
	})
	t.Run("a binary row does not match by source", func(t *testing.T) {
		facts := target("debian", "12", map[string]model.PkgFact{"libdemo1": {Version: "1.0-1", Source: "demo-src", Manager: model.ManagerDpkg}})
		if got := mustEvaluate(t, withRows(binary), facts, Options{}); got.Verdict != model.VerdictNotApplicable {
			t.Errorf("verdict %s, want not_applicable", got.Verdict)
		}
	})
	t.Run("a source row matches a package that records no source", func(t *testing.T) {
		facts := target("debian", "12", map[string]model.PkgFact{"demo-src": dpkg("1.0-1")})
		if got := mustEvaluate(t, withRows(source), facts, Options{}); got.Verdict != model.VerdictExposed || got.Package != "demo-src" {
			t.Errorf("verdict %s for %q", got.Verdict, got.Package)
		}
	})
	t.Run("a source row does not match a binary of the same name built from another source", func(t *testing.T) {
		facts := target("debian", "12", map[string]model.PkgFact{"demo-src": {Version: "1.0-1", Source: "elsewhere", Manager: model.ManagerDpkg}})
		if got := mustEvaluate(t, withRows(source), facts, Options{}); got.Verdict != model.VerdictNotApplicable {
			t.Errorf("verdict %s, want not_applicable", got.Verdict)
		}
	})
	t.Run("several binaries of one source: the lowest version decides", func(t *testing.T) {
		facts := target("debian", "12", map[string]model.PkgFact{
			"demo-tools":  {Version: "2.0-1", Source: "demo-src", Manager: model.ManagerDpkg},
			"libdemo1":    {Version: "1.9-3", Source: "demo-src", Manager: model.ManagerDpkg},
			"libdemo-dev": {Version: "2.0-1", Source: "demo-src", Manager: model.ManagerDpkg},
		})
		got := mustEvaluate(t, withRows(source), facts, Options{})
		if got.Verdict != model.VerdictExposed || got.Package != "libdemo1" || got.InstalledVersion != "1.9-3" {
			t.Errorf("got %s for %q %q, want exposed for libdemo1 1.9-3", got.Verdict, got.Package, got.InstalledVersion)
		}
		// All upgraded: not affected.
		facts.Pkg["libdemo1"] = model.PkgFact{Version: "2.0-1", Source: "demo-src", Manager: model.ManagerDpkg}
		if got := mustEvaluate(t, withRows(source), facts, Options{}); got.Verdict != model.VerdictNotAffected {
			t.Errorf("verdict %s, want not_affected", got.Verdict)
		}
	})
	t.Run("a source row compares the source version when it is recorded", func(t *testing.T) {
		// The binary carries its own epoch. The tracker's fixed version is
		// for the source package.
		facts := target("debian", "12", map[string]model.PkgFact{
			"libdemo1": {Version: "2:1.0-1", Source: "demo-src", SourceVersion: "1.0-1", Manager: model.ManagerDpkg},
		})
		got := mustEvaluate(t, withRows(source), facts, Options{})
		if got.Verdict != model.VerdictExposed || got.InstalledVersion != "1.0-1" {
			t.Errorf("source row: verdict %s, compared %q, want exposed on 1.0-1", got.Verdict, got.InstalledVersion)
		}
		if v, ok := evidenceValue(got, "pkg.libdemo1.source_version"); !ok || v != "1.0-1" {
			t.Errorf("evidence does not show the source version: %v", got.Evidence)
		}
		byName := row("bin", model.EcosystemDeb, "debian", "12", "libdemo1", model.PackageBinary, "", "2:0.9-1", model.StatusFixed)
		got = mustEvaluate(t, withRows(byName), facts, Options{})
		if got.Verdict != model.VerdictNotAffected || got.InstalledVersion != "2:1.0-1" {
			t.Errorf("binary row: verdict %s, compared %q, want not_affected on 2:1.0-1", got.Verdict, got.InstalledVersion)
		}
	})
}

// introduced and fixed bounds, and the row status.
func TestRowBoundsAndStatus(t *testing.T) {
	cases := []struct {
		name       string
		introduced string
		fixed      string
		status     model.RowStatus
		installed  string
		want       model.Verdict
	}{
		{"below fixed", "", "2.0-1", model.StatusFixed, "1.9-9", model.VerdictExposed},
		{"at fixed", "", "2.0-1", model.StatusFixed, "2.0-1", model.VerdictNotAffected},
		{"above fixed", "", "2.0-1", model.StatusFixed, "2.0-1+b1", model.VerdictNotAffected},
		{"pre-release of the fix is below it", "", "2.0-1", model.StatusFixed, "2.0~rc1-1", model.VerdictExposed},
		{"below introduced", "1.5-1", "2.0-1", model.StatusFixed, "1.4-9", model.VerdictNotAffected},
		{"at introduced", "1.5-1", "2.0-1", model.StatusFixed, "1.5-1", model.VerdictExposed},
		{"between introduced and fixed", "1.5-1", "2.0-1", model.StatusFixed, "1.8-2", model.VerdictExposed},
		{"at fixed with introduced", "1.5-1", "2.0-1", model.StatusFixed, "2.0-1", model.VerdictNotAffected},
		{"unfixed, any version", "", "", model.StatusUnfixed, "99.0-1", model.VerdictExposed},
		{"unfixed, below introduced", "1.5-1", "", model.StatusUnfixed, "1.4-1", model.VerdictNotAffected},
		{"unfixed, at introduced", "1.5-1", "", model.StatusUnfixed, "1.5-1", model.VerdictExposed},
		{"status not_affected, old version", "", "", model.StatusNotAffected, "0.1-1", model.VerdictNotAffected},
		{"status not_affected ignores bounds", "", "2.0-1", model.StatusNotAffected, "1.0-1", model.VerdictNotAffected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			det := withRows(row("r", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, c.introduced, c.fixed, c.status))
			got := mustEvaluate(t, det, target("debian", "12", map[string]model.PkgFact{"demo": dpkg(c.installed)}), Options{})
			if got.Verdict != c.want {
				t.Errorf("installed %s: verdict %s, want %s", c.installed, got.Verdict, c.want)
			}
			if got.MatchedRow == nil || got.MatchedRow.ID != "r" || got.FixedVersion != c.fixed || got.InstalledVersion != c.installed {
				t.Errorf("finding does not report the row and versions: row %v installed %q fixed %q", got.MatchedRow, got.InstalledVersion, got.FixedVersion)
			}
			if got.Verdict == model.VerdictNotAffected && got.Basis != model.BasisVersion {
				t.Errorf("basis %s, want version", got.Basis)
			}
		})
	}
}

// "The first row whose ecosystem, distro and release match the target and
// whose package is installed decides."
func TestFirstMatchingRowDecides(t *testing.T) {
	clean := row("clean", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "", model.StatusNotAffected)
	fixed := row("fixed", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "2.0-1", model.StatusFixed)
	otherDistro := row("ubuntu", model.EcosystemDeb, "ubuntu", "22.04", "demo", model.PackageBinary, "", "", model.StatusUnfixed)
	otherPkg := row("other", model.EcosystemDeb, "debian", "12", "not-installed", model.PackageBinary, "", "", model.StatusUnfixed)
	facts := target("debian", "12", map[string]model.PkgFact{"demo": dpkg("1.0-1")})

	for _, c := range []struct {
		name string
		rows []model.Row
		want model.Verdict
		row  string
	}{
		{"not_affected row first", []model.Row{clean, fixed}, model.VerdictNotAffected, "clean"},
		{"fixed row first", []model.Row{fixed, clean}, model.VerdictExposed, "fixed"},
		{"rows for another distribution are passed over", []model.Row{otherDistro, fixed, clean}, model.VerdictExposed, "fixed"},
		{"rows for packages that are not installed are passed over", []model.Row{otherPkg, clean, fixed}, model.VerdictNotAffected, "clean"},
		{"only another distribution", []model.Row{otherDistro}, model.VerdictVersionUnknown, ""},
		{"only a package that is not installed", []model.Row{otherPkg}, model.VerdictNotApplicable, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := mustEvaluate(t, withRows(c.rows...), facts, Options{})
			id := ""
			if got.MatchedRow != nil {
				id = got.MatchedRow.ID
			}
			if got.Verdict != c.want || id != c.row {
				t.Errorf("verdict %s by row %q, want %s by row %q", got.Verdict, id, c.want, c.row)
			}
		})
	}
}

// Product rows are decided from the product fact with the generic
// comparator.
func TestProductRows(t *testing.T) {
	nginx := row("nginx-upstream", model.EcosystemProduct, "", "", "nginx", "", "0.6.18", "1.20.1", model.StatusFixed)
	det := withRows(nginx)
	with := func(version string) *model.Facts {
		f := target("debian", "12", map[string]model.PkgFact{})
		f.Product = map[string]model.ProductFact{"nginx": {Version: version}}
		return f
	}
	for version, want := range map[string]model.Verdict{
		"0.6.17": model.VerdictNotAffected,
		"0.6.18": model.VerdictExposed,
		"1.20.0": model.VerdictExposed,
		"1.20.1": model.VerdictNotAffected,
		"1.25.3": model.VerdictNotAffected,
	} {
		got := mustEvaluate(t, det, with(version), Options{})
		if got.Verdict != want {
			t.Errorf("nginx %s: verdict %s, want %s", version, got.Verdict, want)
		}
		if got.Package != "nginx" || got.InstalledVersion != version || got.MatchedRow == nil {
			t.Errorf("nginx %s: finding reports %q %q", version, got.Package, got.InstalledVersion)
		}
		if v, ok := evidenceValue(got, "product.nginx.version"); !ok || v != version {
			t.Errorf("nginx %s: evidence %v", version, got.Evidence)
		}
	}

	t.Run("product not installed", func(t *testing.T) {
		f := target("debian", "12", map[string]model.PkgFact{})
		f.Product = map[string]model.ProductFact{}
		if got := mustEvaluate(t, det, f, Options{}); got.Verdict != model.VerdictNotApplicable || got.Basis != model.BasisNotInstalled {
			t.Errorf("verdict %s, basis %s", got.Verdict, got.Basis)
		}
	})
	t.Run("product version unknown is never not_applicable", func(t *testing.T) {
		f := target("debian", "12", map[string]model.PkgFact{})
		f.Product = map[string]model.ProductFact{}
		f.AddUnknown(model.UnknownProduct("nginx"), "offline rootfs: version command cannot run")
		got := mustEvaluate(t, det, f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"product.nginx"}) {
			t.Errorf("verdict %s, missing %v, want version_unknown with product.nginx", got.Verdict, got.MissingFacts)
		}
	})
	t.Run("product fact not collected is never not_applicable", func(t *testing.T) {
		f := target("debian", "12", map[string]model.PkgFact{})
		got := mustEvaluate(t, det, f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"product.nginx"}) {
			t.Errorf("verdict %s, missing %v, want version_unknown with product.nginx", got.Verdict, got.MissingFacts)
		}
	})
	t.Run("a package row decides before a product row", func(t *testing.T) {
		pkgRow := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageBinary, "", "1.18.0-6+deb12u1", model.StatusFixed)
		f := target("debian", "12", map[string]model.PkgFact{"nginx": dpkg("1.18.0-6+deb12u1")})
		f.Product = map[string]model.ProductFact{"nginx": {Version: "1.18.0"}} // upstream calls 1.18.0 affected
		got := mustEvaluate(t, withRows(pkgRow, nginx), f, Options{})
		if got.Verdict != model.VerdictNotAffected || got.MatchedRow.ID != "debian-12" {
			t.Errorf("verdict %s by row %s, want not_affected by the distribution row (backported fix)", got.Verdict, got.MatchedRow.ID)
		}
	})
	t.Run("the product row decides when the package is not installed", func(t *testing.T) {
		pkgRow := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageBinary, "", "1.18.0-6+deb12u1", model.StatusFixed)
		f := target("debian", "12", map[string]model.PkgFact{})
		f.Product = map[string]model.ProductFact{"nginx": {Version: "1.20.0"}} // built from source
		got := mustEvaluate(t, withRows(pkgRow, nginx), f, Options{})
		if got.Verdict != model.VerdictExposed || got.MatchedRow.ID != "nginx-upstream" {
			t.Errorf("verdict %s by row %v", got.Verdict, got.MatchedRow)
		}
	})
	t.Run("a row that cannot be checked is noted when another row says affected", func(t *testing.T) {
		pkgRow := row("debian-12", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "2.0-1", model.StatusFixed)
		f := target("debian", "12", map[string]model.PkgFact{"demo": dpkg("1.0-1")})
		f.AddUnknown(model.UnknownProduct("nginx"), "offline")
		got := mustEvaluate(t, withRows(nginx, pkgRow), f, Options{})
		if got.Verdict != model.VerdictExposed || got.MatchedRow.ID != "debian-12" {
			t.Fatalf("verdict %s by row %v", got.Verdict, got.MatchedRow)
		}
		if !hasNote(got, "row nginx-upstream was not checked: product.nginx is unknown") {
			t.Errorf("notes %v", got.Notes)
		}
	})
}

// Facts the rows need and that are unknown never produce not_applicable or
// not_affected.
func TestUnknownInventoryAndPlatform(t *testing.T) {
	det := newDetection()
	t.Run("package inventory listed as unknown", func(t *testing.T) {
		f := newFacts(func(f *model.Facts) {
			f.Pkg = map[string]model.PkgFact{}
			f.AddUnknown(model.UnknownPkg, "dpkg status is truncated")
		})
		got := mustEvaluate(t, det, f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"pkg"}) {
			t.Errorf("verdict %s, missing %v", got.Verdict, got.MissingFacts)
		}
		if !hasNote(got, "package inventory is unknown") {
			t.Errorf("notes %v", got.Notes)
		}
	})
	t.Run("package inventory not collected", func(t *testing.T) {
		f := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}}
		got := mustEvaluate(t, det, f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"pkg"}) {
			t.Errorf("verdict %s, missing %v", got.Verdict, got.MissingFacts)
		}
	})
	t.Run("distribution unknown, package installed", func(t *testing.T) {
		f := newFacts(func(f *model.Facts) { f.OS = nil })
		got := mustEvaluate(t, det, f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"os"}) {
			t.Errorf("verdict %s, missing %v", got.Verdict, got.MissingFacts)
		}
		if got.Package != "demo" || got.InstalledVersion != "1.0-1" {
			t.Errorf("finding does not name the installed package: %q %q", got.Package, got.InstalledVersion)
		}
	})
	t.Run("distribution listed as unknown, package installed", func(t *testing.T) {
		f := newFacts(func(f *model.Facts) { f.AddUnknown(model.UnknownOS, "os-release is missing") })
		got := mustEvaluate(t, det, f, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"os"}) {
			t.Errorf("verdict %s, missing %v", got.Verdict, got.MissingFacts)
		}
	})
	t.Run("distribution unknown, package not installed", func(t *testing.T) {
		f := &model.Facts{Pkg: map[string]model.PkgFact{}}
		if got := mustEvaluate(t, det, f, Options{}); got.Verdict != model.VerdictNotApplicable {
			t.Errorf("verdict %s, want not_applicable: nothing the rows name is installed", got.Verdict)
		}
	})
	t.Run("empty facts", func(t *testing.T) {
		got := mustEvaluate(t, det, &model.Facts{}, Options{})
		if got.Verdict != model.VerdictVersionUnknown || !sameSet(got.MissingFacts, []string{"pkg"}) {
			t.Errorf("verdict %s, missing %v", got.Verdict, got.MissingFacts)
		}
	})
}

// A version that cannot be compared is an error, never a verdict.
func TestUnparseableVersionIsAnError(t *testing.T) {
	det := newDetection()
	for name, facts := range map[string]*model.Facts{
		"installed version": target("debian", "12", map[string]model.PkgFact{"demo": dpkg("not a version")}),
	} {
		f, err := Evaluate(det, facts, Options{})
		if err == nil {
			t.Errorf("%s: got verdict %s, want an error", name, f.Verdict)
			continue
		}
		if !errors.Is(err, vercmp.ErrInvalidVersion) {
			t.Errorf("%s: error %v does not wrap ErrInvalidVersion", name, err)
		}
		if !strings.Contains(err.Error(), det.ID) || !strings.Contains(err.Error(), "debian-12") {
			t.Errorf("%s: error %q does not name the detection and the row", name, err)
		}
	}
	bad := withRows(row("r", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "2.0 beta", model.StatusFixed))
	if _, err := Evaluate(bad, newFacts(), Options{}); !errors.Is(err, vercmp.ErrInvalidVersion) {
		t.Errorf("fixed version that cannot be parsed: %v", err)
	}
	bad = withRows(row("r", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "x y", "2.0-1", model.StatusFixed))
	if _, err := Evaluate(bad, newFacts(), Options{}); !errors.Is(err, vercmp.ErrInvalidVersion) {
		t.Errorf("introduced version that cannot be parsed: %v", err)
	}
	// Rows the schema would reject still fail loudly.
	bad = withRows(row("r", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "", model.StatusFixed))
	if _, err := Evaluate(bad, newFacts(), Options{}); err == nil {
		t.Error("status fixed without a fixed version did not fail")
	}
	bad = withRows(row("r", model.EcosystemDeb, "debian", "12", "demo", model.PackageBinary, "", "2.0-1", "maybe"))
	if _, err := Evaluate(bad, newFacts(), Options{}); err == nil {
		t.Error("an unknown status did not fail")
	}
	bad = withRows(row("r", "snap", "debian", "12", "demo", model.PackageBinary, "", "2.0-1", model.StatusFixed))
	if got, err := Evaluate(bad, newFacts(), Options{}); err == nil {
		t.Errorf("an unknown ecosystem did not fail: %s", got.Verdict)
	}
}

// Options.Compare replaces the comparator for the rows and for vercmp() in
// expressions.
func TestInjectedComparator(t *testing.T) {
	var calls []string
	fake := func(scheme, a, b string) (int, error) {
		calls = append(calls, scheme+":"+a+":"+b)
		if a == "boom" || b == "boom" {
			return 0, errors.New("fake comparator failure")
		}
		// Reverse of the usual order: longer strings are older.
		switch {
		case len(a) > len(b):
			return -1, nil
		case len(a) < len(b):
			return 1, nil
		}
		return 0, nil
	}
	det := newDetection(func(d *model.Detection) {
		d.Exposure = condition(`vercmp("generic", sysctl["kernel.demo_hardening"], "22") < 0`)
	})
	facts := newFacts(func(f *model.Facts) {
		f.Pkg["demo"] = dpkg("1") // one character: newer than "2.0-1" for the fake
		f.Sysctl = map[string]string{testSysctl: "333"}
	})
	got := mustEvaluate(t, det, facts, Options{Compare: fake})
	if got.Verdict != model.VerdictNotAffected {
		t.Fatalf("verdict %s, want not_affected under the fake comparator", got.Verdict)
	}
	if len(calls) == 0 || slices.ContainsFunc(calls, func(c string) bool { return c != "deb:1:2.0-1" }) {
		t.Errorf("comparator calls %v, want calls for the row with scheme deb only", calls)
	}

	calls = nil
	facts.Pkg["demo"] = dpkg("1.0-1-long-version")
	got = mustEvaluate(t, det, facts, Options{Compare: fake})
	if got.Verdict != model.VerdictExposed {
		t.Fatalf("verdict %s, want exposed: the fake calls the long version older and \"333\" older than \"22\"", got.Verdict)
	}
	sawGeneric := false
	for _, c := range calls {
		if c == "generic:333:22" {
			sawGeneric = true
		}
	}
	if !sawGeneric {
		t.Errorf("vercmp() in the expression did not use the injected comparator: %v", calls)
	}

	// The default comparator gives the opposite answer for the expression:
	// 333 is not below 22.
	if got := mustEvaluate(t, det, facts, Options{}); got.Verdict != model.VerdictAffectedNotExposed {
		t.Errorf("default comparator: verdict %s, want affected_not_exposed", got.Verdict)
	}

	// A comparator failure on a row is an evaluation error.
	facts.Pkg["demo"] = dpkg("boom")
	if _, err := Evaluate(det, facts, Options{Compare: fake}); err == nil || !strings.Contains(err.Error(), "fake comparator failure") {
		t.Errorf("row comparison failure: %v", err)
	}
	// A comparator failure inside an expression makes it unknown.
	facts.Pkg["demo"] = dpkg("1.0-1-long-version")
	facts.Sysctl[testSysctl] = "boom"
	got = mustEvaluate(t, det, facts, Options{Compare: fake})
	if got.Verdict != model.VerdictAffectedExposureUnknown || !hasNote(got, "fake comparator failure") {
		t.Errorf("verdict %s, notes %v", got.Verdict, got.Notes)
	}
}

// The finding carries a copy of the row, not a pointer into the detection.
func TestMatchedRowIsACopy(t *testing.T) {
	det := newDetection()
	got := mustEvaluate(t, det, newFacts(), Options{})
	got.MatchedRow.Fixed = "changed"
	got.References[0].URL = "changed"
	if det.Applicability.Rows[0].Fixed != "2.0-1" || det.References[0].URL == "changed" {
		t.Error("changing the finding changed the detection")
	}
	if v, ok := evidenceValue(got, "os.id"); !ok || v != "debian" {
		t.Errorf("evidence lacks os.id: %v", got.Evidence)
	}
	if v, ok := evidenceValue(got, "os.version_id"); !ok || v != "12" {
		t.Errorf("evidence lacks os.version_id: %v", got.Evidence)
	}
	if v, ok := evidenceValue(got, "pkg.demo.version"); !ok || v != "1.0-1" {
		t.Errorf("evidence lacks pkg.demo.version: %v", got.Evidence)
	}
}

// Two branches of a project are two rows. A package that nobody can place is in
// the range of one and not in that of the other: the second one says nothing
// about it.
func TestUnplacedPackageBetweenTwoRanges(t *testing.T) {
	product := func(id, introduced, fixed string) model.Row {
		return row(id, model.EcosystemProduct, "", "", "nginx", "", introduced, fixed, model.StatusFixed)
	}
	rows := []model.Row{
		row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u8", model.StatusFixed),
		product("nginx-upstream", "0.1.17", "1.30.2"), product("nginx-upstream-mainline", "1.31.0", "1.31.1"),
	}
	for version, want := range map[string]model.Verdict{
		"1:1.22.1-9+deb12u6": model.VerdictVersionUnknown, // affected, and somebody raised the epoch
		"1.22.1-9+deb12u6":   model.VerdictExposed,
		"1.22.1-9+deb12u8":   model.VerdictNotAffected,
	} {
		for _, known := range []bool{true, false} {
			f := target("debian", "12", map[string]model.PkgFact{"nginx-common": debPkg(version, "nginx")})
			f.Product = map[string]model.ProductFact{}
			if known {
				f.Product["nginx"] = model.ProductFact{Version: "1.22.1"}
			}
			if got := mustEvaluate(t, withRows(rows...), f, Options{}); got.Verdict != want {
				t.Errorf("%s, version of the program known %t: %s, want %s; notes %v", version, known, got.Verdict, want, got.Notes)
			}
		}
	}
}
