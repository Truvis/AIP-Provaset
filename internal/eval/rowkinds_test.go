package eval

import (
	"reflect"
	"slices"
	"strings"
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
	want := []model.AffectedPackage{{Source: "nodejs", Ecosystem: model.EcosystemRPM, Module: "nodejs:18", Package: "nodejs", InstalledVersion: old18, FixedVersion: new18}}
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
		{"the running kernel is no installed one", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": new},
			&model.KernelFact{Release: "6.1.0-13-amd64"}, model.VerdictVersionUnknown, "linux-image-6.1.0-18-amd64", "the kernel that runs (6.1.0-13-amd64)"},
		{"which build of the package runs is not known", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": new},
			&model.KernelFact{Release: "6.1.0-18-amd64", Package: "linux-image-6.1.0-18-amd64"}, model.VerdictVersionUnknown, "linux-image-6.1.0-18-amd64", "which build of it runs is not known"},
		{"the same, and the one on disk has the flaw", map[string]model.PkgFact{"linux-image-6.1.0-13-amd64": old},
			&model.KernelFact{Release: "6.1.0-13-amd64", Package: "linux-image-6.1.0-13-amd64"}, model.VerdictExposed, "linux-image-6.1.0-13-amd64", ""},
		{"a kernel from backports runs", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": new, "linux-image-6.12.12+bpo-amd64": image("6.12.12-1~bpo12+1", "6.12.12+1~bpo12+1")},
			&model.KernelFact{Package: "linux-image-6.12.12+bpo-amd64", PackageVersion: "6.12.12-1~bpo12+1"}, model.VerdictVersionUnknown, "linux-image-6.12.12+bpo-amd64", "comes from backports"},
		{"a kernel of another source runs", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": new, "linux-image-6.12.9-1-liquorix-amd64": {Version: "6.12-12.1", Source: "linux-liquorix", Manager: model.ManagerDpkg}},
			&model.KernelFact{Package: "linux-image-6.12.9-1-liquorix-amd64", PackageVersion: "6.12-12.1"}, model.VerdictVersionUnknown, "linux-image-6.12.9-1-liquorix-amd64", "built from linux-liquorix, and no row covers it"},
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

// A package from the backports archive sorts above the fix of the release,
// whether it has the fix or not. The case is systemd 254.16-1~bpo12+1 and
// CVE-2025-4598, fixed for Debian 12 in 252.38-1~deb12u1.
func TestBackportsAreNotDecided(t *testing.T) {
	src := row("debian-12", model.EcosystemDeb, "debian", "12", "systemd", model.PackageSource, "", "252.38-1~deb12u1", model.StatusFixed)
	bin := row("debian-12", model.EcosystemDeb, "debian", "12", "systemd", model.PackageBinary, "", "252.38-1~deb12u1", model.StatusFixed)
	const bpo, old, fixed = "254.16-1~bpo12+1", "252.36-1~deb12u1", "252.38-1~deb12u1"
	for _, c := range []struct {
		name string
		row  model.Row
		pkgs map[string]model.PkgFact
		want model.Verdict
		pkg  string
	}{
		{"all of it from backports", src, map[string]model.PkgFact{"systemd": debPkg(bpo, ""), "udev": debPkg(bpo, "systemd")}, model.VerdictVersionUnknown, "systemd"},
		{"a row for the binary package", bin, map[string]model.PkgFact{"systemd": debPkg(bpo, "")}, model.VerdictVersionUnknown, "systemd"},
		{"the rest is from the release and has the fix", src, map[string]model.PkgFact{"systemd": debPkg(bpo, ""), "udev": debPkg(fixed, "systemd")}, model.VerdictVersionUnknown, "systemd"},
		{"the rest is from the release and does not have the fix", src, map[string]model.PkgFact{"systemd": debPkg(bpo, ""), "udev": debPkg(old, "systemd")}, model.VerdictExposed, "udev"},
	} {
		got := mustEvaluate(t, withRows(c.row), target("debian", "12", c.pkgs), Options{})
		if got.Verdict != c.want || got.Package != c.pkg || got.NoStatement {
			t.Errorf("%s: %s for %s, no statement %v, notes %v", c.name, got.Verdict, got.Package, got.NoStatement, got.Notes)
		}
		if c.want == model.VerdictVersionUnknown && !hasNote(got, "comes from backports") {
			t.Errorf("%s: notes %v", c.name, got.Notes)
		}
	}
}

// Decides names the packages a detection answers for, and no package that a
// row names and cannot be compared with.
func TestDecides(t *testing.T) {
	rpmRow := func(release, pkg string, kind model.PackageKind, module string) model.Row {
		r := row("r-"+release+"-"+pkg+module, model.EcosystemRPM, "rhel", release, pkg, kind, "", "9-9", model.StatusFixed)
		r.Module = module
		return r
	}
	libxml2 := rpmRow("9.4", "libxml2", model.PackageSource, "")
	libxml2.Fixed = "2.9.13-5.el9_4.2" // says nothing about a build of 9.5
	det := withRows(
		rpmRow("9", "nodejs", model.PackageSource, "nodejs:18"),
		rpmRow("9", "openssl-libs", model.PackageBinary, ""),
		libxml2,
		rpmRow("9.4", "zlib", model.PackageSource, ""), rpmRow("9", "zlib", model.PackageSource, ""),
		rpmRow("8", "bash", model.PackageSource, ""),
		model.Row{ID: "product", Ecosystem: model.EcosystemProduct, Package: "nginx", Fixed: "1.20.1", Status: model.StatusFixed})
	for module, want := range map[string]string{"nodejs:18": "nodejs openssl zlib", "nodejs:20": "openssl zlib", "": "openssl zlib"} {
		node := rpmPkg("1-1", "nodejs", "")
		node.Module = module
		facts := target("rhel", "9.4", map[string]model.PkgFact{
			"npm": node, "openssl-libs": rpmPkg("1-1", "openssl", ""), "bash": rpmPkg("1-1", "bash", ""), "nginx": rpmPkg("1-1", "nginx", ""),
			"libxml2": rpmPkg("2.9.13-6.el9_5", "libxml2", ""), "zlib": rpmPkg("1.2.11-40.el9_5", "zlib", "")})
		var got []string
		for name := range Decides(det, facts, Options{}) {
			got = append(got, name)
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("stream %q: %v, want %s", module, got, want)
		}
	}
	if n := len(Decides(det, &model.Facts{Pkg: map[string]model.PkgFact{"bash": {}}}, Options{})) + len(Decides(det, &model.Facts{OS: &model.OSFact{ID: "rhel", VersionID: "9.4"}}, Options{})); n != 0 {
		t.Errorf("%d packages without a distribution or a package list", n)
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
		{Source: "brotli", Ecosystem: model.EcosystemDeb, Package: "libbrotli1", InstalledVersion: "1.0-1", FixedVersion: "1.1-1"},
		{Source: "nodejs", Ecosystem: model.EcosystemDeb, Package: "nodejs", InstalledVersion: "18.1-1", FixedVersion: "18.2-1"},
		{Source: "zlib", Ecosystem: model.EcosystemDeb, Package: "zlib1g", InstalledVersion: "1.2-1"},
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
		if c.want == model.VerdictVersionUnknown && (!hasNote(got, "was built for Red Hat Enterprise Linux 9.5 and not for Red Hat Enterprise Linux 9.4") || got.NoStatement || !slices.Equal(got.Undecided, []string{"openssh"})) {
			t.Errorf("%s: notes %v, no statement %v, undecided %v", c.name, got.Notes, got.NoStatement, got.Undecided)
		}
	}
}
