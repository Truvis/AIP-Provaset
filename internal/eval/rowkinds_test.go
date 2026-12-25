package eval

import (
	"reflect"
	"testing"

	"provaset/internal/model"
)

func moduleRow(id, module, fixed string) model.Row {
	r := row(id, model.EcosystemRPM, "rhel", "8", "nodejs", model.PackageSource, "", fixed, model.StatusFixed)
	r.Module = module
	return r
}

// A row of a module stream is compared with packages of that stream and with
// nothing else.
func TestModuleRows(t *testing.T) {
	m18 := moduleRow("rhel-8-nodejs18", "nodejs:18", "1:18.20.4-1.module+el8.10.0+22195+c221878e")
	m20 := moduleRow("rhel-8-nodejs20", "nodejs:20", "1:20.16.0-1.module+el8.10.0+22202+761b9a65")
	plain := moduleRow("rhel-8", "", "1:22.4.0-1.el8")
	node := func(version, module string) *model.Facts {
		p := rpmPkg(version, "nodejs", "")
		p.Module = module
		return target("rhel", "8.10", map[string]model.PkgFact{"nodejs": p})
	}
	const old18, new18, new20 = "1:18.20.2-1.module+el8.9.0+1+1", "1:18.20.4-1.module+el8.10.0+22195+c221878e", "1:20.16.0-1.module+el8.10.0+22202+761b9a65"
	for _, c := range []struct {
		name  string
		rows  []model.Row
		facts *model.Facts
		want  model.Verdict
		row   string
		note  string
	}{
		{"old build of the stream", []model.Row{m20, m18, plain}, node(old18, "nodejs:18"), model.VerdictExposed, "rhel-8-nodejs18", ""},
		{"fixed build of the stream", []model.Row{m20, m18, plain}, node(new18, "nodejs:18"), model.VerdictNotAffected, "rhel-8-nodejs18", ""},
		{"fixed build of the other stream", []model.Row{m18, m20}, node(new20, "nodejs:20"), model.VerdictNotAffected, "rhel-8-nodejs20", ""},
		{"a stream without a row", []model.Row{m18, m20, plain}, node("1:16.20.2-1.module+el8.9.0+1+1", "nodejs:16"), model.VerdictVersionUnknown, "", "module stream nodejs:16"},
		{"a stream nobody read", []model.Row{m18, m20, plain}, node(old18, ""), model.VerdictVersionUnknown, "", "stream is not known"},
		{"no module build", []model.Row{m18, m20, plain}, node("1:22.1.0-1.el8", ""), model.VerdictExposed, "rhel-8", ""},
		{"no module build and only rows with a module", []model.Row{m18, m20}, node("1:22.1.0-1.el8", ""), model.VerdictVersionUnknown, "", "holds only for the module stream"},
	} {
		got := mustEvaluate(t, withRows(c.rows...), c.facts, Options{})
		if got.Verdict != c.want || rowID(got) != c.row || c.note != "" && !hasNote(got, c.note) {
			t.Errorf("%s: verdict %s by row %q, notes %v", c.name, got.Verdict, rowID(got), got.Notes)
		}
		if got.NoStatement {
			t.Errorf("%s: a module stream without a row is not a release without a row", c.name)
		}
	}
	got := mustEvaluate(t, withRows(m18), node(old18, "nodejs:18"), Options{})
	want := []model.AffectedPackage{{Source: "nodejs", Module: "nodejs:18", Package: "nodejs", InstalledVersion: old18, FixedVersion: new18}}
	if !reflect.DeepEqual(got.Affected, want) {
		t.Errorf("affected %+v", got.Affected)
	}
}

// Rows for the kernel reach the signed images, and the one that runs decides.
func TestKernelRows(t *testing.T) {
	linux := row("debian-12", model.EcosystemDeb, "debian", "12", "linux", model.PackageSource, "", "6.1.76-1", model.StatusFixed)
	image := func(version, source string) model.PkgFact {
		return model.PkgFact{Version: version, Source: "linux-signed-amd64", SourceVersion: source, Manager: model.ManagerDpkg}
	}
	old, new := image("6.1.55-1", "6.1.55+1"), image("6.1.76-1", "6.1.76+1")
	both := map[string]model.PkgFact{"linux-image-6.1.0-13-amd64": old, "linux-image-6.1.0-18-amd64": new}
	for _, c := range []struct {
		name   string
		pkgs   map[string]model.PkgFact
		kernel *model.KernelFact
		want   model.Verdict
		pkg    string
		note   string
	}{
		{"old kernel", map[string]model.PkgFact{"linux-image-6.1.0-13-amd64": old}, nil, model.VerdictExposed, "linux-image-6.1.0-13-amd64", "not known whether"},
		{"fixed kernel", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": new}, nil, model.VerdictNotAffected, "linux-image-6.1.0-18-amd64", ""},
		{"headers in a container", map[string]model.PkgFact{"linux-libc-dev": debPkg("6.1.55-1", "linux")}, nil, model.VerdictNotApplicable, "", ""},
		{"both, unknown which runs", both, nil, model.VerdictExposed, "linux-image-6.1.0-13-amd64", "2 kernels are installed"},
		{"both, the new one runs", both, &model.KernelFact{Package: "linux-image-6.1.0-18-amd64", PackageVersion: "6.1.76-1"}, model.VerdictNotAffected, "linux-image-6.1.0-18-amd64", ""},
		{"both, the old one runs", both, &model.KernelFact{Package: "linux-image-6.1.0-13-amd64", PackageVersion: "6.1.55-1", NewerInstalled: model.Bool(true)}, model.VerdictExposed, "linux-image-6.1.0-13-amd64", "waits for a restart"},
		{"the running build is older than the package", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": new},
			&model.KernelFact{Package: "linux-image-6.1.0-18-amd64", PackageVersion: "6.1.70-1", NewerInstalled: model.Bool(true)}, model.VerdictExposed, "linux-image-6.1.0-18-amd64", "waits for a restart"},
	} {
		f := target("debian", "12", c.pkgs)
		f.Kernel = c.kernel
		got := mustEvaluate(t, withRows(linux), f, Options{})
		if got.Verdict != c.want || got.Package != c.pkg || c.note != "" && !hasNote(got, c.note) {
			t.Errorf("%s: verdict %s for %q, notes %v", c.name, got.Verdict, got.Package, got.Notes)
		}
		if got.Verdict == model.VerdictExposed && (len(got.Affected) != 1 || got.Affected[0].Source != "linux" || got.Affected[0].FixedVersion != "6.1.76-1") {
			t.Errorf("%s: affected %+v", c.name, got.Affected)
		}
	}
}

// Every affected package is in the finding with the version that fixes it.
func TestAffectedPackages(t *testing.T) {
	src := func(id, pkg, fixed string, status model.RowStatus) model.Row {
		return row(id, model.EcosystemDeb, "debian", "12", pkg, model.PackageSource, "", fixed, status)
	}
	det := withRows(src("a", "brotli", "1.1-1", model.StatusFixed), src("b", "nodejs", "18.2-1", model.StatusFixed), src("c", "zlib", "", model.StatusUnfixed), src("d", "vim", "1-1", model.StatusFixed))
	f := target("debian", "12", map[string]model.PkgFact{
		"libbrotli1": debPkg("1.0-1", "brotli"), "nodejs": debPkg("18.1-1", "nodejs"), "zlib1g": debPkg("1.2-1", "zlib"), "vim": debPkg("2-1", "vim")})
	got := mustEvaluate(t, det, f, Options{})
	want := []model.AffectedPackage{
		{Source: "brotli", Package: "libbrotli1", InstalledVersion: "1.0-1", FixedVersion: "1.1-1"},
		{Source: "nodejs", Package: "nodejs", InstalledVersion: "18.1-1", FixedVersion: "18.2-1"},
		{Source: "zlib", Package: "zlib1g", InstalledVersion: "1.2-1"},
	}
	if !reflect.DeepEqual(got.Affected, want) {
		t.Errorf("affected %+v", got.Affected)
	}
	f.Pkg["libbrotli1"], f.Pkg["nodejs"] = debPkg("1.1-1", "brotli"), debPkg("18.2-1", "nodejs")
	delete(f.Pkg, "zlib1g")
	if got := mustEvaluate(t, det, f, Options{}); got.Verdict != model.VerdictNotAffected || got.Affected != nil {
		t.Errorf("verdict %s, affected %+v", got.Verdict, got.Affected)
	}
}

// NoStatement tells "no row for this release" from every other reason for
// version_unknown.
func TestNoStatement(t *testing.T) {
	deb12 := row("debian-12", model.EcosystemDeb, "debian", "12", "demo", model.PackageSource, "", "2.0-1", model.StatusFixed)
	demo := map[string]model.PkgFact{"demo": debPkg("1.0-1", "demo")}
	got := mustEvaluate(t, withRows(deb12), target("ubuntu", "24.04", demo), Options{})
	if got.Verdict != model.VerdictVersionUnknown || !got.NoStatement {
		t.Errorf("no row for the release: %s, %v", got.Verdict, got.NoStatement)
	}
	unknown := target("", "", demo)
	unknown.OS = nil
	unknown.Unknown = []model.UnknownFact{{Path: "os", Reason: "x"}}
	got = mustEvaluate(t, withRows(deb12), unknown, Options{})
	if got.Verdict != model.VerdictVersionUnknown || got.NoStatement {
		t.Errorf("unknown distribution: %s, %v", got.Verdict, got.NoStatement)
	}
	// The product row calls the version affected. That is a reason to list it.
	product := model.Row{ID: "product", Ecosystem: model.EcosystemProduct, Package: "nginx", Fixed: "1.20.1", Status: model.StatusFixed, Source: deb12.Source}
	nginx := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.18.0-6.1+deb11u3", model.StatusFixed)
	f := target("ubuntu", "24.04", map[string]model.PkgFact{"nginx": debPkg("1.18.0-1", "nginx")})
	f.Product = map[string]model.ProductFact{"nginx": {Version: "1.18.0"}}
	got = mustEvaluate(t, withRows(nginx, product), f, Options{})
	if got.Verdict != model.VerdictVersionUnknown || got.NoStatement {
		t.Errorf("an affected upstream version: %s, %v, %v", got.Verdict, got.NoStatement, got.Notes)
	}
	if got := mustEvaluate(t, withRows(deb12), target("debian", "12", demo), Options{}); got.NoStatement {
		t.Error("a decided detection has no statement")
	}
}

func TestLintModuleRows(t *testing.T) {
	const fixed = "1:18.20.4-1.module+el8.10.0+22195+c221878e"
	warned := func(rows ...model.Row) int {
		n := 0
		for _, i := range lintRows(rows) {
			if i.Code == model.IssueRowUnreachable {
				n++
			}
		}
		return n
	}
	if n := warned(moduleRow("a", "", fixed)); n != 1 {
		t.Errorf("a module build in a row without a module: %d warnings", n)
	}
	if n := warned(moduleRow("a", "nodejs:18", fixed), moduleRow("b", "nodejs:20", fixed), moduleRow("c", "", "1:22.4.0-1.el8")); n != 0 {
		t.Errorf("rows of different streams do not hide each other: %d warnings", n)
	}
	if n := warned(moduleRow("a", "nodejs:18", fixed), moduleRow("b", "nodejs:18", fixed)); n != 1 {
		t.Errorf("two rows of one stream: %d warnings", n)
	}
}

// A host that calls itself 9.4 and has a package from 9.5: the row for 9.4
// says nothing about it, because its fixed build sorts below every build of
// 9.5, fixed or not.
func TestRowOfAnEarlierMinorRelease(t *testing.T) {
	minor := row("rhel-9.4", model.EcosystemRPM, "rhel", "9.4", "openssh", model.PackageSource, "", "0:8.7p1-38.el9_4.4", model.StatusFixed)
	major := row("rhel-9", model.EcosystemRPM, "rhel", "9", "openssh", model.PackageSource, "", "0:8.7p1-45.el9_6", model.StatusFixed)
	host := func(server, client string) *model.Facts {
		return target("rhel", "9.4", map[string]model.PkgFact{"openssh-server": rpmPkg(server, "openssh", ""), "openssh-clients": rpmPkg(client, "openssh", "")})
	}
	const fixed, mixed, later = "0:8.7p1-38.el9_4.4", "0:8.7p1-43.el9_5.2", "0:8.7p1-45.el9_6"
	for _, c := range []struct {
		name           string
		rows           []model.Row
		server, client string
		want           model.Verdict
		row            string
	}{
		{"the fixed build of the release", []model.Row{minor, major}, fixed, fixed, model.VerdictNotAffected, "rhel-9.4"},
		{"a build of 9.5 without the fix", []model.Row{minor, major}, mixed, mixed, model.VerdictExposed, "rhel-9"},
		{"a build of 9.6 with the fix", []model.Row{minor, major}, later, later, model.VerdictNotAffected, "rhel-9"},
		{"one package of the source from 9.5", []model.Row{minor, major}, mixed, fixed, model.VerdictExposed, "rhel-9"},
		{"and no row for the major release", []model.Row{minor}, mixed, fixed, model.VerdictVersionUnknown, ""},
	} {
		got := mustEvaluate(t, withRows(c.rows...), host(c.server, c.client), Options{})
		if got.Verdict != c.want || rowID(got) != c.row {
			t.Errorf("%s: verdict %s by row %q, notes %v", c.name, got.Verdict, rowID(got), got.Notes)
		}
		if c.want == model.VerdictVersionUnknown && !hasNote(got, "later minor release") {
			t.Errorf("%s: notes %v", c.name, got.Notes)
		}
	}
}
