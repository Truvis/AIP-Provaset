package rows

import (
	"encoding/json/v2"
	"os"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestVersionsDecide(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12",
		`{"package":"openssl","fixed":{"3.0.11-1~deb12u2":["2099-0001"],"3.0.13-1~deb12u1":["2099-0002"]},"fixed_subscription":{"3.0.14-1":["2099-0003"]},"unfixed":["2099-0004"],"not_affected":["2099-0005"],"ranges":[{"introduced":"3.0.12-1","fixed":"3.0.14-1","ids":["2099-0006"]},{"introduced":"3.0.1-1","fixed":"3.0.9-1","ids":["2099-0006"]},{"introduced":"3.0.11-1","ids":["2099-0007"]}]}`))
	for _, c := range []struct{ installed, affected, clean string }{
		{"3.0.10-1", "2099-0001 2099-0002 2099-0003 2099-0004", "2099-0005 2099-0006 2099-0007"},
		{"3.0.11-1~deb12u1", "2099-0001 2099-0002 2099-0003 2099-0004", "2099-0005 2099-0006 2099-0007"},
		{"3.0.11-1~deb12u2", "2099-0002 2099-0003 2099-0004", "2099-0001 2099-0005 2099-0006 2099-0007"},
		{"3.0.13-1~deb12u1", "2099-0003 2099-0004 2099-0006 2099-0007", "2099-0001 2099-0002 2099-0005"},
		{"3.0.5-1", "2099-0001 2099-0002 2099-0003 2099-0004 2099-0006", "2099-0005 2099-0007"},
		{"3.1-1~deb12u1", "2099-0004 2099-0007", "2099-0001 2099-0002 2099-0003 2099-0005 2099-0006"},
		// Not built for Debian 12. Two of the fixes were made for the release alone,
		// and nobody has seen the series 3.1, so the others may have been made for
		// 3.0 alone.
		{"3.1-1", "2099-0004 2099-0007", "2099-0005"},
	} {
		t.Run(c.installed, func(t *testing.T) {
			r := d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"libssl3": pkg(c.installed, "openssl", ""), "vim": pkg("1", "vim", "")}))
			expect(t, r, c.affected, c.clean, "")
			if len(r.Incomplete)+len(r.NotChecked) != 0 || r.Packages != 2 {
				t.Errorf("incomplete %q, not checked %v, %d packages", r.Incomplete, r.NotChecked, r.Packages)
			}
		})
	}
	// Two ranges that both hold are one statement.
	twice := data(nil, parseRows(t, "debian", "12", `{"package":"openssl","ranges":[{"introduced":"1.0-1","fixed":"3.5-1","ids":["2099-0001"]},{"introduced":"2.0-1","ids":["2099-0001"]}]}`))
	r := twice.Host(hostFacts("debian", "12", map[string]model.PkgFact{"libssl3": pkg("3.0-1", "openssl", "")}))
	if f := twice.Finding(r, "CVE-2099-0001", nil); len(f.Affected) != 1 {
		t.Errorf("affected: %+v", f.Affected)
	}
	// Nothing installed that a row names: nothing to say.
	expect(t, d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"vim": pkg("1", "vim", "")})), "", "", "")
}

// Defect A6 number 3, with the real case: brotli is fixed on the host and the
// installed nodejs carries the same flaw and is not. Every package is
// decided, and one that is fixed hides nothing.
func TestFixedPackageHidesNothing(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12",
		`{"package":"brotli","fixed":{"1.0.9-2+deb12u1":["2026-111497"]}}`,
		`{"package":"nodejs","fixed":{"18.20.4+dfsg-1~deb12u3":["2026-111497"]}}`))
	pkgs := func(brotli, node string) *model.Facts {
		return hostFacts("debian", "12", map[string]model.PkgFact{"libbrotli1": pkg(brotli, "brotli", ""), "nodejs": pkg(node, "nodejs", "")})
	}
	r := d.Host(pkgs("1.0.9-2+deb12u1", "18.20.4+dfsg-1~deb12u1"))
	expect(t, r, "2026-111497", "", "")
	f := d.Finding(r, "CVE-2026-111497", nil)
	if len(f.Affected) != 1 || f.Affected[0].Source != "nodejs" || f.Package != "nodejs" {
		t.Errorf("affected: %+v", f.Affected)
	}
	r = d.Host(pkgs("1.0.9-2", "18.20.4+dfsg-1~deb12u1"))
	f = d.Finding(r, "CVE-2026-111497", nil)
	if len(f.Affected) != 2 || f.Affected[0].Source != "brotli" || f.Affected[1].Source != "nodejs" ||
		f.Affected[1].FixedVersion != "18.20.4+dfsg-1~deb12u3" || f.Affected[1].InstalledVersion != "18.20.4+dfsg-1~deb12u1" {
		t.Errorf("affected: %+v", f.Affected)
	}
	expect(t, d.Host(pkgs("1.0.9-2+deb12u1", "18.20.4+dfsg-1~deb12u3")), "", "2026-111497", "")
}

func boolean(b bool) *bool { return &b }

// Defect A6 number 1: the image packages of Debian come from
// linux-signed-amd64, whose version is written 6.1.195+1, and the tracker
// names linux and 6.1.195-1.
func TestSignedKernels(t *testing.T) {
	deb := data(nil, parseRows(t, "debian", "12", `{"package":"linux","fixed":{"6.1.140-1":["2099-0001"],"6.1.195-1":["2099-0002"]}}`))
	ubu := data(nil, parseRows(t, "ubuntu", "22.04",
		`{"package":"linux","fixed":{"5.15.0-100.110":["2099-0001"]}}`,
		`{"package":"linux-aws","fixed":{"5.15.0-1050.55":["2099-0001"]}}`,
		`{"package":"linux-firmware","fixed":{"20220329.git681281e4-0ubuntu3.10":["2099-0003"]}}`,
		`{"package":"linux-hwe-6.8","fixed":{"6.8.0-50.51~22.04.1":["2099-0001"]}}`))
	rhel := data(nil, parseRows(t, "rhel", "9", `{"package":"kernel","fixed":{"0:5.14.0-427.13.1.el9_4":["2099-0001"]}}`))
	image := func(v string) model.PkgFact { return pkg(v, "linux-signed-amd64", strings.Replace(v, "-", "+", 1)) }
	cases := []struct {
		name            string
		d               *Data
		distro, release string
		pkgs            map[string]model.PkgFact
		kernel          *model.KernelFact
		affected, clean string
		note            string
	}{
		{"old image", deb, "debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": image("6.1.76-1")}, nil, "2099-0001 2099-0002", "", "not known whether this kernel is the one that runs"},
		{"the last build", deb, "debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-48-amd64": image("6.1.195-1")}, nil, "", "2099-0001 2099-0002", ""},
		{"between", deb, "debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-37-amd64": image("6.1.140-1")}, nil, "2099-0002", "2099-0001", ""},
		{"headers and tools only, as in a container", deb, "debian", "12", map[string]model.PkgFact{
			"linux-libc-dev": pkg("6.1.76-1", "linux", ""), "linux-perf": pkg("6.1.76-1", "linux", ""), "linux-headers-6.1.0-18-amd64": pkg("6.1.76-1", "linux", "")}, nil, "", "", ""},
		{"the meta package alone is no kernel", deb, "debian", "12", map[string]model.PkgFact{"linux-image-amd64": image("6.1.76-1")}, nil, "", "", ""},
		{"two kernels, nothing known about the running one", deb, "debian", "12", map[string]model.PkgFact{
			"linux-image-6.1.0-18-amd64": image("6.1.76-1"), "linux-image-6.1.0-48-amd64": image("6.1.195-1")}, nil, "2099-0001 2099-0002", "", "2 kernels are installed"},
		{"the new one runs", deb, "debian", "12", map[string]model.PkgFact{
			"linux-image-6.1.0-18-amd64": image("6.1.76-1"), "linux-image-6.1.0-48-amd64": image("6.1.195-1")},
			&model.KernelFact{Release: "6.1.0-48-amd64", Package: "linux-image-6.1.0-48-amd64", PackageVersion: "6.1.195-1", NewerInstalled: boolean(false)}, "", "2099-0001 2099-0002", ""},
		{"the old one runs", deb, "debian", "12", map[string]model.PkgFact{
			"linux-image-6.1.0-18-amd64": image("6.1.76-1"), "linux-image-6.1.0-48-amd64": image("6.1.195-1")},
			&model.KernelFact{Release: "6.1.0-18-amd64", Package: "linux-image-6.1.0-18-amd64", PackageVersion: "6.1.76-1", NewerInstalled: boolean(true)}, "2099-0001 2099-0002", "", "a kernel with the fix is installed and waits for a restart: 6.1.195-1"},
		{"the package was replaced by a newer build of the same name", deb, "debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-48-amd64": image("6.1.195-1")},
			&model.KernelFact{Release: "6.1.0-48-amd64", Package: "linux-image-6.1.0-48-amd64", PackageVersion: "6.1.190-1", NewerInstalled: boolean(true)}, "2099-0002", "2099-0001", "a kernel with the fix is installed and waits for a restart: 6.1.195-1"},
		{"Ubuntu", ubu, "ubuntu", "22.04", map[string]model.PkgFact{"linux-image-5.15.0-91-generic": pkg("5.15.0-91.101", "linux-signed", "")}, nil, "2099-0001", "", ""},
		{"Ubuntu, a flavour", ubu, "ubuntu", "22.04", map[string]model.PkgFact{"linux-image-5.15.0-1051-aws": pkg("5.15.0-1051.56", "linux-signed-aws", "")}, nil, "", "2099-0001", ""},
		{"Ubuntu, a flavour with its modules", ubu, "ubuntu", "22.04", map[string]model.PkgFact{
			"linux-image-6.8.0-40-generic": pkg("6.8.0-40.40~22.04.3", "linux-signed-hwe-6.8", ""), "linux-modules-6.8.0-40-generic": pkg("6.8.0-40.40~22.04.3", "linux-hwe-6.8", "")}, nil, "2099-0001", "", ""},
		{"firmware is no kernel", ubu, "ubuntu", "22.04", map[string]model.PkgFact{"linux-firmware": pkg("20220329.git681281e4-0ubuntu3.9", "linux-firmware", "")}, nil, "2099-0003", "", ""},
		{"RHEL", rhel, "rhel", "9.4", map[string]model.PkgFact{"kernel-core": pkg("5.14.0-427.el9", "kernel", ""), "kernel-tools": pkg("5.14.0-500.el9", "kernel", "")}, nil, "2099-0001", "", ""},
		{"RHEL, headers in a container", rhel, "rhel", "9.4", map[string]model.PkgFact{"kernel-headers": pkg("5.14.0-427.el9", "kernel", "")}, nil, "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			facts := hostFacts(c.distro, c.release, c.pkgs)
			facts.Kernel = c.kernel
			r := c.d.Host(facts)
			expect(t, r, c.affected, c.clean, "")
			if c.note != "" {
				f := c.d.Finding(r, "CVE-"+strings.Fields(c.affected)[0], nil)
				contains(t, "notes", strings.Join(f.Notes, "\n"), c.note)
			}
		})
	}
}

// What is on disk says nothing about a kernel that comes from somewhere else.
// The host never looks clean then: the reason is in NotChecked and in
// Incomplete, and no CVE of a kernel is counted as not affected.
func TestTheKernelThatRunsDecides(t *testing.T) {
	deb := data(nil, parseRows(t, "debian", "12",
		`{"package":"bash","fixed":{"5.2-1":["2099-0009"]}}`,
		`{"package":"linux","fixed":{"6.1.76-1":["2024-1086"],"6.1.195-1":["2099-0002"]},"unfixed":["2099-0003"],"not_affected":["2099-0004"]}`,
		`{"package":"linux-ftpd","fixed":{"0.17-37":["2099-0005"]}}`))
	rhel := data(nil, parseRows(t, "rhel", "9", `{"package":"kernel","fixed":{"0:5.14.0-427.33.1.el9_4":["2024-26581"]}}`))
	ubu := data(nil, parseRows(t, "ubuntu", "22.04", `{"package":"linux","fixed":{"5.15.0-100.110":["2024-1086"]}}`))
	image := func(v string) model.PkgFact { return pkg(v, "linux-signed-amd64", strings.Replace(v, "-", "+", 1)) }
	bash := pkg("5.2-1", "bash", "")
	fixed := map[string]model.PkgFact{"bash": bash, "linux-image-6.1.0-50-amd64": image("6.1.200-1")}
	backports := map[string]model.PkgFact{"bash": bash, "linux-image-6.1.0-50-amd64": image("6.1.200-1"), "linux-image-6.12.12+bpo-amd64": pkg("6.12.12-1~bpo12+1", "linux-signed-amd64", "6.12.12+1~bpo12+1")}
	yes, no := boolean(true), boolean(false)
	for _, c := range []struct {
		name            string
		d               *Data
		distro, release string
		pkgs            map[string]model.PkgFact
		kernel          *model.KernelFact
		unknown         string
		affected, clean string
		notChecked      string // package: part of the reason
		incomplete      string
	}{
		{"the package of the old kernel was removed before the restart", deb, "debian", "12", fixed,
			&model.KernelFact{Release: "6.1.0-17-amd64"}, model.UnknownKernelPackage, "", "2099-0009", "running kernel: 6.1.0-17-amd64", "the kernel that runs was not checked"},
		{"the kernel from backports runs", deb, "debian", "12", backports,
			&model.KernelFact{Release: "6.12.12+bpo-amd64", Package: "linux-image-6.12.12+bpo-amd64", PackageVersion: "6.12.12-1~bpo12+1", NewerInstalled: no}, "",
			"2099-0003", "2099-0009", "linux-image-6.12.12+bpo-amd64: backports", "1 installed package(s)"},
		{"the kernel from backports is on disk and does not run", deb, "debian", "12", backports,
			&model.KernelFact{Release: "6.1.0-50-amd64", Package: "linux-image-6.1.0-50-amd64", PackageVersion: "6.1.200-1", NewerInstalled: no}, "",
			"2099-0003", "2024-1086 2099-0002 2099-0004 2099-0009", "", ""},
		{"which build of the package runs is not known", deb, "debian", "12", fixed,
			&model.KernelFact{Release: "6.1.0-50-amd64", Package: "linux-image-6.1.0-50-amd64"}, model.UnknownKernelVersion, "2099-0003", "2099-0004 2099-0009", "linux-image-6.1.0-50-amd64: which build of it runs is not known", "1 installed package(s)"},
		{"which build runs is not known, and the one on disk has the flaw", deb, "debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-13-amd64": image("6.1.55-1")},
			&model.KernelFact{Release: "6.1.0-13-amd64", Package: "linux-image-6.1.0-13-amd64"}, model.UnknownKernelVersion, "2024-1086 2099-0002 2099-0003", "2099-0004", "", ""},
		{"offline", deb, "debian", "12", fixed, nil, model.UnknownKernel, "2099-0003", "2024-1086 2099-0002 2099-0004 2099-0009", "", "not known which kernel runs"},
		{"a kernel of another vendor runs and one of Debian is on disk", deb, "debian", "12", map[string]model.PkgFact{
			"bash": bash, "linux-image-6.1.0-17-amd64": image("6.1.69-1"), "linux-image-6.12.9-1-liquorix-amd64": pkg("6.12-12.1~bookworm", "linux-liquorix", "")},
			&model.KernelFact{Release: "6.12.9-1-liquorix-amd64", Package: "linux-image-6.12.9-1-liquorix-amd64", PackageVersion: "6.12-12.1~bookworm"}, "",
			"", "2099-0009", "linux-image-6.12.9-1-liquorix-amd64: no rows for the kernel linux-liquorix", "1 installed package(s)"},
		{"a kernel for FIPS, which the feed does not have", ubu, "ubuntu", "22.04", map[string]model.PkgFact{"linux-image-5.15.0-73-fips": pkg("5.15.0-73.80+fips1", "linux-signed-fips", "")},
			&model.KernelFact{Release: "5.15.0-73-fips", Package: "linux-image-5.15.0-73-fips", PackageVersion: "5.15.0-73.80+fips1", NewerInstalled: yes}, "", "", "", "linux-image-5.15.0-73-fips: no rows for the kernel linux-fips", "1 installed package(s)"},
		{"the same offline", ubu, "ubuntu", "22.04", map[string]model.PkgFact{"linux-image-5.15.0-73-fips": pkg("5.15.0-73.80+fips1", "linux-signed-fips", "")}, nil, "", "", "", "linux-image-5.15.0-73-fips: no rows", "1 installed package(s)"},
		{"the unified kernel image alone", rhel, "rhel", "9.4", map[string]model.PkgFact{"kernel-uki-virt": pkg("5.14.0-427.13.1.el9_4", "kernel", ""), "kernel-modules-core": pkg("5.14.0-427.13.1.el9_4", "kernel", "")}, nil, "", "2024-26581", "", "", ""},
		{"an image of a kind that is not known", rhel, "rhel", "9.4", map[string]model.PkgFact{"kernel-newkind-virt": pkg("5.14.0-427.13.1.el9_4", "kernel", ""), "kernel-modules-core": pkg("5.14.0-427.13.1.el9_4", "kernel", "")}, nil, "", "", "", "kernel: modules of this kernel are installed (kernel-modules-core)", "1 installed package(s)"},
		{"a program whose name starts like a kernel", deb, "debian", "12", map[string]model.PkgFact{"ftpd": pkg("0.17-36", "linux-ftpd", "")}, nil, "", "2099-0005", "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			facts := hostFacts(c.distro, c.release, c.pkgs)
			facts.Kernel = c.kernel
			if c.unknown != "" {
				facts.Unknown = append(facts.Unknown, model.UnknownFact{Path: c.unknown, Reason: "a test"})
			}
			r := c.d.Host(facts)
			expect(t, r, c.affected, c.clean, "")
			if c.notChecked == "" {
				if len(r.NotChecked) != 0 {
					t.Errorf("not checked: %+v", r.NotChecked)
				}
			} else {
				name, why, _ := strings.Cut(c.notChecked, ": ")
				if len(r.NotChecked) != 1 || r.NotChecked[0].Package != name || !strings.Contains(r.NotChecked[0].Reason, why) {
					t.Errorf("not checked: %+v", r.NotChecked)
				}
			}
			for _, n := range r.NotChecked {
				// It is said once, and not again as an installed package.
				if n.Package == theRunningKernel && strings.Contains(strings.Join(r.Incomplete, "\n"), "installed package(s) could not be compared") != (len(r.NotChecked) > 1) {
					t.Errorf("not checked %+v, incomplete %q", r.NotChecked, r.Incomplete)
				}
			}
			if got := strings.Join(r.Incomplete, "\n"); (got == "") != (c.incomplete == "") || !strings.Contains(got, c.incomplete) {
				t.Errorf("incomplete: %q", got)
			}
		})
	}
	// No kernel is installed: a container says nothing about the kernel below it.
	facts := hostFacts("debian", "12", map[string]model.PkgFact{"bash": bash, "linux-libc-dev": pkg("6.1.76-1", "linux", "")})
	facts.Kernel = &model.KernelFact{Release: "6.9.0-host"}
	if r := deb.Host(facts); len(r.NotChecked)+len(r.Incomplete) != 0 {
		t.Errorf("container: %+v %q", r.NotChecked, r.Incomplete)
	}
}

// Defect A6 number 6: a module stream has fixed versions of its own.
func TestModuleStreams(t *testing.T) {
	d := data(nil, parseRows(t, "rhel", "8",
		`{"package":"nodejs","unfixed":["2099-0009"]}`,
		`{"package":"nodejs","module":"nodejs:18","fixed":{"1:18.20.4-1.module+el8.10.0+22195+c221878e":["2099-0001"]}}`,
		`{"package":"nodejs","module":"nodejs:20","fixed":{"1:20.16.0-1.module+el8.10.0+22202+761b9a65":["2099-0001"]}}`,
		`{"package":"openssl","fixed":{"1:1.1.1k-14.el8_6":["2099-0002"]}}`))
	node := func(version, module string) *model.Facts {
		p := pkg(version, "nodejs", "")
		p.Module = module
		return hostFacts("rhel", "8.10", map[string]model.PkgFact{"nodejs": p})
	}
	expect(t, d.Host(node("1:18.20.2-1.module+el8.9.0+21536+8d8c8d8c", "nodejs:18")), "2099-0001", "", "2099-0009")
	expect(t, d.Host(node("1:18.20.4-1.module+el8.10.0+22195+c221878e", "nodejs:18")), "", "2099-0001", "2099-0009")
	// 18.20.4 is below the fixed version of stream 20 and is not part of it.
	expect(t, d.Host(node("1:20.15.1-1.module+el8.10.0+1+1", "nodejs:20")), "2099-0001", "", "2099-0009")
	// A stream without a line gets no answer from the lines of others.
	expect(t, d.Host(node("1:16.20.2-1.module+el8.9.0+1+1", "nodejs:16")), "", "", "2099-0001 2099-0009")
	// The line without a module is for packages without one.
	expect(t, d.Host(node("1:22.1.0-1.el8", "")), "2099-0009", "", "2099-0001")
	// A module build whose stream the collector did not learn.
	r := d.Host(node("1:18.20.2-1.module+el8.9.0+21536+8d8c8d8c", ""))
	expect(t, r, "", "", "")
	if len(r.NotChecked) != 1 || r.NotChecked[0].Package != "nodejs" || len(r.Incomplete) != 1 {
		t.Fatalf("not checked %+v, incomplete %q", r.NotChecked, r.Incomplete)
	}
	contains(t, "reason", r.NotChecked[0].Reason, "module stream is not known")

	f := d.Finding(d.Host(node("1:18.20.2-1.module+el8.9.0+21536+8d8c8d8c", "nodejs:18")), "CVE-2099-0001", nil)
	if f.Affected[0].Module != "nodejs:18" || f.MatchedRow.Module != "nodejs:18" {
		t.Errorf("the finding does not name the module: %+v", f.Affected)
	}
}

// Red Hat names only binary packages for some flaws and never says what they
// were built from: python3-ldap for CVE-2021-46823, java-1.8.0-ibm in the
// advisories of that package. A line about a binary package is compared with
// the version of that package.
func TestLinesAboutBinaryPackages(t *testing.T) {
	d := data(nil, parseRows(t, "rhel", "9",
		`{"package":"java-1.8.0-ibm","package_kind":"binary","fixed":{"1:1.8.0.6.0-3.el9_1":["2019-17631"]}}`,
		`{"package":"java-1.8.0-ibm-demo","package_kind":"binary","fixed":{"1:1.8.0.6.0-3.el9_1":["2019-17631"]}}`,
		`{"package":"kernel","fixed":{"0:5.14.0-427.33.1.el9_4":["2099-0001"]}}`,
		`{"package":"kernel-core","package_kind":"binary","fixed":{"0:5.14.0-427.33.1.el9_4":["2099-0002"]}}`,
		`{"package":"kernel-tools","package_kind":"binary","unfixed":["2099-0002"]}`,
		`{"package":"log4j","fixed":{"0:2.17.1-1.el9":["2099-0003"]}}`,
		`{"package":"log4j","package_kind":"binary","unfixed":["2099-0003","2099-0004"]}`,
		`{"package":"python3-ldap","package_kind":"binary","unfixed":["2021-46823"],"undetermined":["2099-0005"]}`))
	host := func(pkgs map[string]model.PkgFact) *HostResult { return d.Host(hostFacts("rhel", "9.8", pkgs)) }

	r := host(map[string]model.PkgFact{"python3-ldap": pkg("3.4.3-2.el9", "python-ldap", "")})
	expect(t, r, "2021-46823", "", "")
	f := d.Finding(r, "CVE-2021-46823", nil)
	if len(f.Affected) != 1 || f.Affected[0].Source != "python-ldap" || f.Affected[0].Package != "python3-ldap" ||
		f.MatchedRow.Package != "python3-ldap" || f.MatchedRow.PackageKind != model.PackageBinary || r.Packages != 1 {
		t.Errorf("affected %+v, row %+v, %d packages", f.Affected, f.MatchedRow, r.Packages)
	}
	if r.State("CVE-2021-46823", map[string]bool{"python-ldap": true}) != NoRow || r.State("CVE-2099-0005", nil) != Undetermined {
		t.Error("a detection that decides about the source package, or an open answer")
	}

	// Several binary packages of one source are one update.
	old := func(source string) model.PkgFact { return pkg("1:1.8.0.5.40-3.el9_0", source, "") }
	r = host(map[string]model.PkgFact{"java-1.8.0-ibm": old("java-1.8.0-ibm"), "java-1.8.0-ibm-demo": old("java-1.8.0-ibm")})
	expect(t, r, "2019-17631", "", "")
	if f := d.Finding(r, "CVE-2019-17631", nil); len(f.Affected) != 1 || f.Affected[0].FixedVersion != "1:1.8.0.6.0-3.el9_1" {
		t.Errorf("affected %+v", f.Affected)
	}
	expect(t, host(map[string]model.PkgFact{"java-1.8.0-ibm": pkg("1:1.8.0.6.0-3.el9_1", "java-1.8.0-ibm", "")}), "", "2019-17631", "")

	// A source and a binary package of one name. The versions differ.
	expect(t, host(map[string]model.PkgFact{"log4j": pkg("0:2.17.2-1.el9", "log4j", "")}), "2099-0003 2099-0004", "", "")
	expect(t, host(map[string]model.PkgFact{"log4j-api": pkg("0:2.17.2-1.el9", "log4j", "")}), "", "2099-0003", "")

	// The kernel that runs, and no tool from its source.
	kernels := map[string]model.PkgFact{"kernel-core": pkg("5.14.0-427.40.1.el9_4", "kernel", ""), "kernel-tools": pkg("5.14.0-427.40.1.el9_4", "kernel", "")}
	expect(t, host(kernels), "", "2099-0001 2099-0002", "")
	facts := hostFacts("rhel", "9.4", kernels)
	facts.Kernel = &model.KernelFact{Release: "x", Package: "kernel-core", PackageVersion: "5.14.0-427.13.1.el9_4"}
	expect(t, d.Host(facts), "2099-0001 2099-0002", "", "")

	// What a line cannot be, and one that cannot be read.
	bad := parseRows(t, "rhel", "8", `{"package":"bash","unfixed":["2099-0001"]}`, `{"package":"python3-ldap","package_kind":"source","unfixed":["2021-46823"]}`)
	if len(bad.Skipped) != 1 || bad.Skipped[0].Name != "python3-ldap" {
		t.Errorf("skipped %+v", bad.Skipped)
	}
	r = data(nil, bad).Host(hostFacts("rhel", "8.10", map[string]model.PkgFact{"python3-ldap": pkg("3.1.0-5.el8", "python-ldap", "")}))
	if len(r.NotChecked) != 1 || r.NotChecked[0].Package != "python3-ldap" {
		t.Errorf("a line that was skipped: %+v", r.NotChecked)
	}
	for _, lines := range [][]string{
		{`{"package":"a","package_kind":"binary","unfixed":["2099-0001"]}`, `{"package":"a","unfixed":["2099-0001"]}`},
		{`{"package":"a","package_kind":"binary","unfixed":["2099-0001"]}`, `{"package":"a","package_kind":"binary","unfixed":["2099-0002"]}`},
	} {
		if _, err := Parse(rowsEntry("rhel", "9", 2), []byte(rowsText("rhel", "9", lines...))); err == nil {
			t.Errorf("accepted: %q", lines)
		}
	}
	// The kind stands in the header or in the line and never in both.
	text := rowsText("rhel", "9", `{"package":"a","package_kind":"binary","unfixed":["2099-0001"]}`, `{"package":"b","unfixed":["2099-0001"]}`)
	f2, err := Parse(rowsEntry("rhel", "9", 2), []byte(strings.Replace(text, `"package_kind":"source"`, `"package_kind":"binary"`, 1)))
	if err != nil || len(f2.Skipped) != 1 || f2.Skipped[0].Name != "a" {
		t.Errorf("file %+v, error %v", f2, err)
	}

	// A line about a binary package is no answer about its source, and another
	// source package with that name has nothing to do with it.
	one := parseRows(t, "rhel", "8", `{"package":"npm","package_kind":"binary","fixed":{"1:8-1.el8":["2099-0001"]}}`)
	r = data(nil, one, parseRows(t, "rhel", "9", `{"package":"npm","unfixed":["2099-0002"]}`)).Host(
		hostFacts("rhel", "8.10", map[string]model.PkgFact{"npm": pkg("1:9-1.el8", "npm", "")}))
	expect(t, r, "", "2099-0001", "2099-0002")
	if r.Answers("CVE-2099-0001", "npm") {
		t.Error("a row about the binary package npm speaks for the source npm")
	}
	r = data(nil, one, parseRows(t, "rhel", "9", `{"package":"npm","unfixed":["2099-0002"]}`)).Host(
		hostFacts("rhel", "8.10", map[string]model.PkgFact{"npm": pkg("1:9-1.el8", "nodejs", "")}))
	expect(t, r, "", "2099-0001", "")

	// A row is taken back whatever kind of package it is about.
	taken := data(&model.Index{RevokedRows: []model.RevokedRow{{ID: "CVE-2021-46823", Distro: "rhel", Release: "9", Package: "python3-ldap"}}},
		parseRows(t, "rhel", "9", `{"package":"python3-ldap","package_kind":"binary","unfixed":["2021-46823","2099-0001"]}`))
	expect(t, taken.Host(hostFacts("rhel", "9.8", map[string]model.PkgFact{"python3-ldap": pkg("3.4.3-2.el9", "python-ldap", "")})), "2099-0001", "", "")
}

// A host on 9.2 with extended support has fixed versions of its own. The rows
// of 9.2 go before those of 9, and what they do not mention is decided by 9.
func TestMinorReleaseRows(t *testing.T) {
	minor := rowsEntry("rhel", "9.2", 1)
	no := false
	minor.Complete = &no
	f := parseText(t, minor, rowsText("rhel", "9.2", `{"package":"openssl","fixed":{"1:3.0.7-18.el9_2":["2099-0001"]},"not_affected":["2099-0003"]}`))
	d := data(nil, parseRows(t, "rhel", "9", `{"package":"openssl","fixed":{"1:3.0.7-27.el9":["2099-0001","2099-0002","2099-0003"]}}`), f)
	host := func(release, version string) *HostResult {
		return d.Host(hostFacts("rhel", release, map[string]model.PkgFact{"openssl-libs": pkg(version, "openssl", "")}))
	}
	expect(t, host("9.2", "1:3.0.7-18.el9_2"), "2099-0002", "2099-0001 2099-0003", "")
	expect(t, host("9.2", "1:3.0.7-17.el9_2"), "2099-0001 2099-0002", "2099-0003", "")
	expect(t, host("9.4", "1:3.0.7-18.el9_2"), "2099-0001 2099-0002 2099-0003", "", "")
	r := host("9.2", "1:3.0.7-17.el9_2")
	if strings.Join(r.Files, " ") != "rows/rhel-9.2.jsonl.gz rows/rhel-9.jsonl.gz" || len(r.Incomplete) != 0 {
		t.Errorf("files %v, incomplete %q", r.Files, r.Incomplete)
	}
	if f := d.Finding(r, "CVE-2099-0001", nil); f.FixedVersion != "1:3.0.7-18.el9_2" || f.MatchedRow.Release != "9.2" {
		t.Errorf("fixed %s from row %+v", f.FixedVersion, f.MatchedRow)
	}
	if n := len(d.tablesFor(&model.OSFact{ID: "rhel", VersionID: "9.20"})); n != 1 {
		t.Errorf("9.20 matches %d files, want only the one of 9", n)
	}
}

// Defect A6 number 4: a complete feed without a row is counted, not listed.
func TestWithoutRow(t *testing.T) {
	deb := parseRows(t, "debian", "12", `{"package":"openssl","unfixed":["2099-0001","2099-0002","2099-0003"]}`, `{"package":"zlib","unfixed":["2099-0004"],"not_affected":["2099-0005"]}`)
	ubu := parseRows(t, "ubuntu", "24.04", `{"package":"openssl","unfixed":["2099-0002"]}`, `{"package":"vim","not_affected":["2099-0003"]}`)
	d := data(nil, deb, ubu)
	r := d.Host(hostFacts("ubuntu", "24.04", map[string]model.PkgFact{"openssl": pkg("3-1", "openssl", ""), "zlib1g": pkg("1-1", "zlib", ""), "vim": pkg("1-1", "vim", "")}))
	// 0005 is nowhere affected. 0003 has a row here, for vim.
	expect(t, r, "2099-0002", "2099-0003", "2099-0001 2099-0004")
	if a, _, n, w := r.Counts(); a != 1 || n != 1 || w != 2 {
		t.Errorf("counts %d %d %d", a, n, w)
	}
	if !r.WithoutRow("CVE-2099-0001") || r.WithoutRow("CVE-2099-0002") || r.WithoutRow("other") {
		t.Error("WithoutRow")
	}
	if len(r.Incomplete) != 0 {
		t.Errorf("a complete feed is complete: %q", r.Incomplete)
	}
	no := false
	ubu.Entry.Complete = &no
	d = data(nil, deb, ubu)
	r = d.Host(hostFacts("ubuntu", "24.04", map[string]model.PkgFact{"openssl": pkg("3-1", "openssl", "")}))
	if len(r.Incomplete) != 1 {
		t.Fatalf("incomplete %q", r.Incomplete)
	}
	contains(t, "incomplete", r.Incomplete[0], "not read in full")
}

// Whatever keeps a host from being checked in full is said.
func TestIncomplete(t *testing.T) {
	good := parseRows(t, "debian", "12", `{"package":"openssl","unfixed":["2099-0001"]}`)
	skipped := parseRows(t, "debian", "13", `{"package":"bash","unfixed":["2099-0001"]}`, `not json`, `{"package":"openssl","unfixed":["2099-0001"],"x":1}`)
	entry := rowsEntry("alpine", "3.22", 1)
	old := parseRows(t, "ubuntu", "24.04", `{"package":"openssl","unfixed":["2099-0001"]}`)
	d := New([]Loaded{
		{Entry: good.Entry, File: good, Status: model.BundleCurrent},
		{Entry: skipped.Entry, File: skipped, Status: model.BundleCurrent},
		{Entry: entry, Status: model.BundleMissing, Reason: "sha256 mismatch"},
		{Entry: old.Entry, File: old, Status: model.BundleLastGood, Reason: "size mismatch"},
	}, nil)
	openssl := map[string]model.PkgFact{"openssl": pkg("3-1", "openssl", "")}
	check := func(name string, facts *model.Facts, want ...string) {
		t.Helper()
		r := d.Host(facts)
		if len(r.Incomplete) != len(want) {
			t.Errorf("%s: %q, want %d sentences", name, r.Incomplete, len(want))
			return
		}
		contains(t, name, strings.Join(r.Incomplete, "\n"), want...)
	}
	check("good", hostFacts("debian", "12", openssl))
	check("a skipped line about an installed package", hostFacts("debian", "13", openssl), "1 line(s) of rows/debian-13.jsonl.gz", "1 installed package(s)")
	check("a skipped line about something else", hostFacts("debian", "13", map[string]model.PkgFact{"bash": pkg("5", "bash", "")}), "1 line(s)")
	check("no copy of the file", hostFacts("alpine", "3.22.1", openssl), "rows/alpine-3.22.jsonl.gz is not usable: sha256 mismatch", "no version data for alpine 3.22.1")
	check("last good copy", hostFacts("ubuntu", "24.04", openssl), "is from 2026-12-23T18:00:00Z, because the newer file was refused: size mismatch")
	check("a rebuild of RHEL", hostFacts("rocky", "9.4", openssl), "no version data for rocky 9.4: only single detections were checked")
	check("other release", hostFacts("debian", "11", openssl), "no version data for debian 11")
	check("rolling release", hostFacts("arch", "", openssl), "no version data for arch:")
	noOS := hostFacts("debian", "12", openssl)
	noOS.OS = nil
	check("no distribution", noOS, "the distribution is unknown")
	noPkg := hostFacts("debian", "12", openssl)
	noPkg.Pkg = nil
	check("no packages", noPkg, "installed packages is unknown")
	if r := d.Host(hostFacts("debian", "13", openssl)); len(r.NotChecked) != 1 || r.NotChecked[0].Package != "openssl" || r.State("CVE-2099-0001", nil) != NoRow {
		t.Errorf("a skipped package: %+v", r.NotChecked)
	}
	// Content without any bundle.
	contains(t, "no bundles", strings.Join(New(nil, nil).Host(hostFacts("debian", "12", openssl)).Incomplete, "\n"), "no version data for debian 12")
}

// A version that cannot be compared is never "not affected".
func TestNotComparable(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12", `{"package":"openssl","fixed":{"3.0-1":["2099-0001"]}}`))
	r := d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"openssl": pkg("a:b", "openssl", ""), "tool": pkg("x y", "tool", "")}))
	expect(t, r, "", "", "")
	if len(r.NotChecked) != 1 || r.NotChecked[0].Package != "openssl" {
		t.Errorf("not checked: %+v", r.NotChecked)
	}
}

// The name of a source rpm has no epoch.
func TestUnknownEpoch(t *testing.T) {
	d := data(nil, parseRows(t, "rhel", "9",
		`{"package":"kernel-x","fixed":{"0:5.14.0-500.el9":["2099-0002"]}}`,
		`{"package":"perl","fixed":{"4:5.32.1-481.1.el9_6":["2099-0001"]},"unfixed":["2099-0003"]}`))
	host := func(pkgs map[string]model.PkgFact) *HostResult { return d.Host(hostFacts("rhel", "9.4", pkgs)) }
	// Below the bound, whatever the epoch is.
	expect(t, host(map[string]model.PkgFact{"perl-Errno": pkg("1.30-481.el9", "perl", "5.32.1-481.el9")}), "2099-0001 2099-0003", "", "")
	// At the bound only if the epoch is the same, which nobody knows.
	r := host(map[string]model.PkgFact{"perl-Errno": pkg("1.30-481.1.el9_6", "perl", "5.32.1-481.1.el9_6")})
	expect(t, r, "2099-0003", "", "")
	if len(r.NotChecked) != 1 {
		t.Fatalf("not checked: %+v", r.NotChecked)
	}
	contains(t, "reason", r.NotChecked[0].Reason, "epoch is not known")
	// Another package of the same source knows it.
	expect(t, host(map[string]model.PkgFact{
		"perl-Errno": pkg("1.30-481.1.el9_6", "perl", "5.32.1-481.1.el9_6"), "perl-libs": pkg("4:5.32.1-481.1.el9_6", "perl", "")}), "2099-0003", "2099-0001", "")
	expect(t, host(map[string]model.PkgFact{
		"perl-Errno": pkg("1.30-481.1.el9_6", "perl", "5.32.1-481.1.el9_6"), "perl-libs": pkg("4:5.32.1-481.el9", "perl", "")}), "2099-0001 2099-0003", "", "")
	// Epoch 0 is the epoch of a version that has none.
	expect(t, host(map[string]model.PkgFact{"bpftool": pkg("7.3.0-500.el9", "kernel-x", "5.14.0-500.el9")}), "", "2099-0002", "")
}

// The package with the lowest version decides, and the others are named.
func TestHalfFinishedUpgrade(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12", `{"package":"openssl","fixed":{"3.0.13-1":["2099-0001"]}}`))
	r := d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"libssl3": pkg("3.0.11-1", "openssl", ""), "openssl": pkg("3.0.13-1", "openssl", "")}))
	f := d.Finding(r, "CVE-2099-0001", nil)
	if f.Package != "libssl3" || f.InstalledVersion != "3.0.11-1" {
		t.Errorf("%s %s", f.Package, f.InstalledVersion)
	}
	contains(t, "notes", strings.Join(f.Notes, "\n"), "openssl has the fix and libssl3")
}

func TestRevocation(t *testing.T) {
	idx := &model.Index{
		Withdrawn: []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}, {ID: "PROVASET-TEST-0001", Reason: "wrong"}},
		RevokedRows: []model.RevokedRow{
			{ID: "CVE-2099-0002", Distro: "debian", Release: "12", Package: "openssl"},
			{ID: "CVE-2099-0003", Distro: "rhel", Release: "8", Package: "nodejs", Module: "nodejs:18"},
		},
	}
	line := `{"package":"openssl","fixed":{"3.0-2":["2099-0001","2099-0002","2099-0003"]}}`
	d := data(idx,
		parseRows(t, "debian", "12", line, `{"package":"zlib","unfixed":["2099-0002"]}`),
		parseRows(t, "debian", "13", line),
		parseRows(t, "rhel", "8",
			`{"package":"nodejs","module":"nodejs:18","unfixed":["2099-0003"]}`, `{"package":"nodejs","module":"nodejs:20","unfixed":["2099-0003"]}`))
	openssl := map[string]model.PkgFact{"openssl": pkg("3.0-1", "openssl", "")}
	// The revoked row counts as a CVE the feed makes no statement about.
	expect(t, d.Host(hostFacts("debian", "12", openssl)), "2099-0003", "", "2099-0002")
	// The CVE keeps its rows for another package and another release.
	expect(t, d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"zlib1g": pkg("1", "zlib", "")})), "2099-0002", "", "")
	expect(t, d.Host(hostFacts("debian", "13", openssl)), "2099-0002 2099-0003", "", "")
	for _, c := range [][2]string{{"nodejs:18", ""}, {"nodejs:20", "2099-0003"}} {
		p := pkg("1:18.0-1.module+el8+1+1", "nodejs", "")
		p.Module = c[0]
		r := d.Host(hostFacts("rhel", "8.10", map[string]model.PkgFact{"nodejs": p}))
		if got := strings.TrimPrefix(strings.Join(r.IDs(), " "), "CVE-"); got != c[1] {
			t.Errorf("%s: affected %q, want %q", c[0], got, c[1])
		}
	}
	if rows := d.Bundles()[0].Rows; rows != 2 {
		t.Errorf("the report counts %d rows of debian 12, want 2", rows)
	}
	// A detection that is taken back takes no row with it.
	own := data(&model.Index{Revoked: []string{"CVE-2099-0001"}}, parseRows(t, "debian", "12", line))
	expect(t, own.Host(hostFacts("debian", "12", openssl)), "2099-0001 2099-0002 2099-0003", "", "")
}

// A single detection decides about the packages it has rows for.
func TestExcept(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12", `{"package":"brotli","unfixed":["2099-0001"]}`, `{"package":"nodejs","unfixed":["2099-0001"]}`))
	r := d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"brotli": pkg("1", "brotli", ""), "nodejs": pkg("1", "nodejs", "")}))
	brotli := map[string]bool{"brotli": true}
	both := map[string]bool{"brotli": true, "nodejs": true}
	if r.State("CVE-2099-0001", nil) != Affected || r.State("CVE-2099-0001", brotli) != Affected || r.State("CVE-2099-0001", both) == Affected {
		t.Error("State ignores the exceptions")
	}
	if f := d.Finding(r, "CVE-2099-0001", brotli); len(f.Affected) != 1 || f.Affected[0].Source != "nodejs" {
		t.Errorf("affected: %+v", f.Affected)
	}
	if d.Finding(r, "CVE-2099-0001", both) != nil || d.Finding(r, "CVE-2099-0002", nil) != nil || d.Finding(r, "PLATFORM-EOL", nil) != nil {
		t.Error("a finding without a row")
	}
}

func TestExampleFinding(t *testing.T) {
	_, d := example(t)
	r := d.Host(hostFacts("debian", "12", map[string]model.PkgFact{
		"libssl3": pkg("3.0.11-1~deb12u1", "openssl", ""), "libbrotli1": pkg("1.0.9-2", "brotli", "")}))
	expect(t, r, "2099-0001 2099-0002 2099-0003 2099-0005", "2099-0006", "2099-0004 2099-0007")
	f := d.Finding(r, "CVE-2099-0001", nil)
	if f.Verdict != model.VerdictExposed || f.Basis != model.BasisUnconditional || f.Tier != model.TierT2 || f.Kind != model.FindingRows ||
		f.Severity.Label != model.LevelHigh || f.Priority != model.LevelHigh || !f.KEV || f.Exploited == nil || !f.Exploited.Ransomware || f.Reviewed {
		t.Errorf("finding %+v", f)
	}
	if f.Review != "feed data, batch review by Jane Example" {
		t.Errorf("review %q", f.Review)
	}
	if f.MatchedRow.Source.URL != "https://security-tracker.debian.org/tracker/CVE-2099-0001" || f.References[0].URL != f.MatchedRow.Source.URL || len(f.References) != 2 {
		t.Errorf("source %+v, references %+v", f.MatchedRow.Source, f.References)
	}
	// No title and no severity in the content.
	f = d.Finding(r, "CVE-2099-0005", nil)
	if f.Title != "CVE-2099-0005" || f.Severity.Label != model.LevelUnknown || f.FixedVersion != "" || f.MatchedRow.Status != model.StatusUnfixed {
		t.Errorf("finding %+v", f)
	}
	// A fix that needs a contract, and a batch nobody approved.
	r = d.Host(hostFacts("ubuntu", "22.04", map[string]model.PkgFact{"libbrotli1": pkg("1.0.9-2build6", "brotli", "")}))
	f = d.Finding(r, "CVE-2099-0003", nil)
	if f.Affected[0].Subscription != "Ubuntu Pro" || f.Affected[0].FixedVersion != "1.0.9-2build6+esm1" || f.Review != "feed data, no one approved the batch" {
		t.Errorf("affected %+v, review %q", f.Affected, f.Review)
	}
	contains(t, "notes", strings.Join(f.Notes, "\n"), "only for Ubuntu Pro")
	// CVE-2099-0010 is withdrawn in the index.
	r = d.Host(hostFacts("debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-18-amd64": pkg("6.1.76-1", "linux-signed-amd64", "6.1.76+1")}))
	expect(t, r, "2099-0008 2099-0009 2099-0011", "", "")
}

func TestPlatformFinding(t *testing.T) {
	d := New(nil, &model.Index{Platforms: []model.PlatformSupport{
		{Distro: "debian", Release: "11", EndOfSupport: "2026-08-31", URL: "https://a.example/"},
		{Distro: "rhel", Release: "9", EndOfSupport: "2032-05-31", URL: "https://b.example/"},
		{Distro: "rhel", Release: "9.2", EndOfSupport: "2025-05-31", URL: "https://c.example/"},
		{Distro: "rhel", Release: "8.6", EndOfSupport: "2024-05-31", URL: "https://d.example/"},
		{Distro: "rhel", Release: "8", EndOfSupport: "2029-05-31", URL: "https://e.example/"},
	}})
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		distro, version, now string
		want                 bool
	}{
		{"debian", "11", "2026-08-31T23:59:59Z", false},
		{"debian", "11", "2026-09-01T00:00:00Z", true},
		{"debian", "11", "2026-08-31T23:30:00-05:00", true}, // September in UTC
		{"debian", "12", "2030-01-01T00:00:00Z", false},     // not in the table
		{"rhel", "9.4", "2026-01-01T00:00:00Z", false},
		{"rhel", "9.2", "2026-01-01T00:00:00Z", true},
		{"rhel", "8.6", "2026-01-01T00:00:00Z", true},
		{"rhel", "8.10", "2026-01-01T00:00:00Z", false},
	} {
		facts := hostFacts(c.distro, c.version, nil)
		f := d.PlatformFinding(facts, at(c.now))
		if (f != nil) != c.want {
			t.Errorf("%s %s at %s: %v", c.distro, c.version, c.now, f)
			continue
		}
		if f != nil && (f.ID != "PLATFORM-EOL" || f.Basis != "platform_eol" || f.Verdict != model.VerdictExposed || f.Title != model.PlatformEOLTitle || !strings.HasPrefix(f.Notes[0], c.distro+" "+c.version+" has had no security fixes for everybody since ")) {
			t.Errorf("finding %+v", f)
		}
	}
	pro := New(nil, &model.Index{Platforms: []model.PlatformSupport{{Distro: "ubuntu", Release: "20.04", EndOfSupport: "2025-05-31", URL: "https://a.example/"}}})
	without := pro.PlatformFinding(hostFacts("ubuntu", "20.04", map[string]model.PkgFact{"openssl": pkg("1.1.1f-1ubuntu2.24", "openssl", "")}), at("2026-12-26T00:00:00Z"))
	with := pro.PlatformFinding(hostFacts("ubuntu", "20.04", map[string]model.PkgFact{"openssl": pkg("1.1.1f-1ubuntu2.24+esm9", "openssl", ""), "sudo": pkg("1.8.31-1ubuntu1.5+esm1", "sudo", "")}), at("2026-12-26T00:00:00Z"))
	if without == nil || !strings.Contains(strings.Join(without.Notes, "\n"), "Subscribers of Ubuntu Pro still get fixes for it.") || strings.Contains(strings.Join(without.Notes, "\n"), "attached") {
		t.Errorf("without a subscription: %+v", without)
	}
	if with == nil || !strings.Contains(strings.Join(with.Notes, "\n"), "2 installed packages are from the archive for subscribers, for example openssl 1.1.1f-1ubuntu2.24+esm9. So this machine has had such fixes. Is it still attached") {
		t.Errorf("with a subscription: %+v", with)
	}
	if d.PlatformFinding(&model.Facts{}, at("2030-01-01T00:00:00Z")) != nil {
		t.Error("a finding for an unknown distribution")
	}
}

// Ubuntu 20.04 has version data although its support for everybody has ended. Its feed goes on with
// what subscribers of Ubuntu Pro get, so a machine with every update that everybody can have is
// open, and the note may not say that the data stops at the end of the support. The lines are those
// of 1 January 2027.
func TestAReleaseWithDataAfterItsEnd(t *testing.T) {
	idx := &model.Index{Platforms: []model.PlatformSupport{{Distro: "ubuntu", Release: "20.04", EndOfSupport: "2025-05-31", URL: "https://a.example/"}}}
	d := data(idx, published(t, "ubuntu", "20.04", "all",
		`{"package":"linux","published":["5.4.0-216.236","5.4.0-218.238","5.4.0-259.279"],"fixed":{"5.4.0-216.236":["2099-0001"]},"fixed_subscription":{"5.4.0-218.238":["2099-0002"],"5.4.0-259.279":["2099-0003"]},"unfixed":["2099-0004"]}`,
		`{"package":"sslh","published":["1.20-1","1.20-1+deb11u1build0.20.04.1"],"fixed_subscription":{"1.20-1+deb11u1build0.20.04.1":["2025-52936"]},"unfixed":["2022-4639"]}`,
		`{"package":"sudo","published":["1.8.31-1ubuntu1","1.8.31-1ubuntu1.5","1.8.31-1ubuntu1.5+esm1","1.8.31-1ubuntu1.5+esm2"],"fixed":{"1.8.31-1ubuntu1.5":["2023-28486"]},"fixed_subscription":{"1.8.31-1ubuntu1.5+esm1":["2025-32462"],"1.8.31-1ubuntu1.5+esm2":["2026-96512"]},"unfixed":["2026-155918"]}`))
	for _, c := range []struct{ name, binary, version, source, affected, clean string }{
		{"every update for everybody", "sudo", "1.8.31-1ubuntu1.5", "sudo", "2025-32462 2026-155918 2026-96512", "2023-28486"},
		{"a subscriber with every update", "sudo", "1.8.31-1ubuntu1.5+esm2", "sudo", "2026-155918", "2023-28486 2025-32462 2026-96512"},
		{"a subscription that has ended", "sudo", "1.8.31-1ubuntu1.5+esm1", "sudo", "2026-155918 2026-96512", "2023-28486 2025-32462"},
		// Nothing in its version says that only subscribers get this kernel.
		{"the last kernel for everybody", "linux-image-5.4.0-216-generic", "5.4.0-216.236", "linux", "2099-0002 2099-0003 2099-0004", "2099-0001"},
		{"a kernel for subscribers", "linux-image-5.4.0-259-generic", "5.4.0-259.279", "linux", "2099-0004", "2099-0001 2099-0002 2099-0003"},
		{"a build without the mark that only subscribers get", "sslh", "1.20-1", "sslh", "2022-4639 2025-52936", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			facts := hostFacts("ubuntu", "20.04", map[string]model.PkgFact{c.binary: pkg(c.version, c.source, "")})
			r := d.Host(facts)
			expect(t, r, c.affected, c.clean, "")
			if got := undecided(r); got != "" {
				t.Errorf("undetermined: %q", got)
			}
			f := d.PlatformFinding(facts, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
			notes := strings.Join(f.Notes, "\n")
			contains(t, "notes", notes, "ubuntu 20.04 has had no security fixes for everybody since 2025-05-31. Flaws found after that day are in the version data", "Nearly all repairs since then are for subscribers of Ubuntu Pro alone.")
			if strings.Contains(notes, "incomplete") || strings.Contains(notes, "does not have the fixes of this release") || strings.Contains(notes, "Is it still attached") != strings.Contains(c.version, "esm") {
				t.Errorf("notes %q", notes)
			}
		})
	}
	f := d.Finding(d.Host(hostFacts("ubuntu", "20.04", map[string]model.PkgFact{"sudo": pkg("1.8.31-1ubuntu1.5", "sudo", "")})), "CVE-2025-32462", nil)
	if f.Affected[0].Subscription == "" || f.FixedVersion != "1.8.31-1ubuntu1.5+esm1" {
		t.Errorf("who gets the repair: %+v", f.Affected)
	}
}

// The table that is released. Its short names (alpine 3.1, rhel 6) must not
// catch other releases.
func TestReleasesOfThePlatformTable(t *testing.T) {
	raw, err := os.ReadFile("../../content/platforms.json")
	if err != nil {
		t.Fatal(err)
	}
	var idx model.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	d, now := New(nil, &idx), time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		distro, version, end string // end is empty while the release is supported
	}{
		{"ubuntu", "24.10", "2025-07-10"}, {"ubuntu", "25.04", "2026-01-15"}, {"ubuntu", "25.10", "2026-07-31"}, {"ubuntu", "12.04", "2017-04-28"},
		{"ubuntu", "24.04", ""}, {"ubuntu", "26.10", ""},
		{"debian", "7", "2018-05-31"}, {"debian", "8", "2020-06-30"}, {"debian", "11", "2026-08-31"}, {"debian", "12", ""},
		{"alpine", "3.16.9", "2024-05-23"}, {"alpine", "3.1.4", "2016-11-01"}, {"alpine", "3.21.10", "2026-11-01"}, {"alpine", "3.22.8", ""},
		{"rhel", "6.10", "2020-11-30"}, {"rhel", "7.9", "2024-06-30"}, {"rhel", "10.2", ""},
	} {
		facts := hostFacts(c.distro, c.version, nil)
		p, ok := d.Support(facts.OS)
		if f := d.PlatformFinding(facts, now); !ok || (f != nil) != (c.end != "") || c.end != "" && p.EndOfSupport != c.end {
			t.Errorf("%s %s: %+v, finding %v", c.distro, c.version, p, f != nil)
		}
	}
}

func TestMark(t *testing.T) {
	_, d := example(t)
	f := &model.Finding{ID: "CVE-2099-0009"}
	d.Mark(f, "CVE-2099-0002") // not in the catalogue
	d.Mark(f, f.ID)
	if !f.KEV || f.Exploited == nil || f.Exploited.Added != "2099-02-03" || f.Exploited.Ransomware {
		t.Errorf("%+v", f)
	}
	f = &model.Finding{ID: "CVE-2099-0002", KEV: true}
	d.Mark(f, f.ID)
	if !f.KEV || f.Exploited != nil {
		t.Error("the catalogue took back what the detection says")
	}
	var none *Data
	none.Mark(f, f.ID)
}

// The real case: Debian lists pam for CVE-2025-8941 and has not decided
// whether its build has the flaw. debsecan names the CVE. A report without a
// word about it would look like a clean host.
func TestUndeterminedIsSaid(t *testing.T) {
	d := data(nil,
		parseRows(t, "debian", "12",
			`{"package":"openssl","fixed":{"3.0.13-1":["2099-0001"]},"undetermined":["2099-0003"]}`,
			`{"package":"pam","not_affected":["2099-0002"],"undetermined":["2025-8941","2099-0001","2099-0003"]}`,
			`{"package":"zlib","not_affected":["2099-0003"]}`),
		parseRows(t, "debian", "13", `{"package":"pam","undetermined":["2099-0007"]}`))
	pkgs := func(ssl string) *model.Facts {
		return hostFacts("debian", "12", map[string]model.PkgFact{
			"libssl3": pkg(ssl, "openssl", ""), "libpam0g": pkg("1.5.2-6+deb12u2", "pam", ""), "zlib1g": pkg("1.2-1", "zlib", "")})
	}
	r := d.Host(pkgs("3.0.11-1"))
	expect(t, r, "2099-0001", "2099-0002", "") // 2099-0007: nobody calls pam affected, so nothing is missing here
	if got := strings.Join(r.IDs(), " "); got != "CVE-2025-8941 CVE-2099-0001 CVE-2099-0003" {
		t.Errorf("ids: %s", got)
	}
	if a, u, n, w := r.Counts(); a != 1 || u != 2 || n != 1 || w != 0 {
		t.Errorf("counts: %d affected, %d undetermined, %d not affected, %d without a row", a, u, n, w)
	}
	f := d.Finding(r, "CVE-2025-8941", nil)
	if f == nil || f.Verdict != model.VerdictVersionUnknown || f.Basis != model.BasisUndetermined || f.Kind != model.FindingRows ||
		f.Package != "libpam0g" || f.InstalledVersion != "1.5.2-6+deb12u2" || f.FixedVersion != "" || len(f.Affected) != 0 || f.MatchedRow != nil {
		t.Fatalf("%+v", f)
	}
	contains(t, "notes", strings.Join(f.Notes, "\n"), "no answer about pam")
	if len(f.References) == 0 || f.References[0].URL != "https://feed.example/CVE-2025-8941" {
		t.Errorf("references %v", f.References)
	}
	if f := d.Finding(r, "CVE-2099-0003", nil); len(f.Notes) != 2 || f.Package != "libssl3" {
		t.Errorf("two undecided packages: %+v", f)
	}
	// An affected package is the more urgent answer, and the other one is
	// still named. A fixed one is not an answer about the other.
	f = d.Finding(r, "CVE-2099-0001", nil)
	if f.Verdict != model.VerdictExposed || len(f.Affected) != 1 || f.Affected[0].Source != "openssl" {
		t.Errorf("%+v", f)
	}
	contains(t, "notes", strings.Join(f.Notes, "\n"), "no answer about pam")
	r = d.Host(pkgs("3.0.13-1"))
	if s := r.State("CVE-2099-0001", nil); s != Undetermined {
		t.Errorf("fixed in one package and undecided in the other: state %d", s)
	}
	if s := r.State("CVE-2099-0001", map[string]bool{"pam": true}); s != NotAffected {
		t.Errorf("without pam: state %d", s)
	}

	// Undecided here and affected in another release: listed, so it is not
	// one of the CVEs without a row.
	more := data(nil, parseRows(t, "debian", "12", `{"package":"pam","undetermined":["2025-8941"]}`), parseRows(t, "debian", "13",
		`{"package":"openssl","unfixed":["2025-8941"]}`, `{"package":"pam","unfixed":["2025-8941","2099-0008"]}`))
	expect(t, more.Host(pkgs("3.0.13-1")), "", "", "2099-0008")

	// The minor release has decided. That the major one has not is no news.
	rhel := data(nil,
		parseRows(t, "rhel", "9", `{"package":"openssh","undetermined":["2099-0001","2099-0002"]}`),
		parseRows(t, "rhel", "9.4", `{"package":"openssh","fixed":{"0:8.7p1-38.el9_4.4":["2099-0001"]}}`))
	r = rhel.Host(hostFacts("rhel", "9.4", map[string]model.PkgFact{"openssh-server": pkg("8.7p1-38.el9_4.4", "openssh", "")}))
	expect(t, r, "", "2099-0001", "")
	if s := r.State("CVE-2099-0002", nil); s != Undetermined {
		t.Errorf("only the major release names it: state %d", s)
	}
}

// A host that calls itself 9.4 and has one package from 9.5. The build of 9.4
// with the fix sorts below every build of 9.5, also below those without it, so
// the row for 9.4 says nothing about that package.
func TestPackageFromALaterMinorRelease(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "9", `{"package":"openssh","fixed":{"0:8.7p1-45.el9_6":["2099-0001"]}}`),
		parseRows(t, "rhel", "9.4", `{"package":"openssh","fixed":{"0:8.7p1-38.el9_4.4":["2099-0001"]}}`),
		parseRows(t, "rhel", "10", `{"package":"openssh","fixed":{"0:9.9p1-12.el10_1":["2099-0001"]}}`),
		parseRows(t, "rhel", "10.0", `{"package":"openssh","fixed":{"0:9.9p1-7.el10_0":["2099-0001"]}}`))
	for _, c := range []struct{ release, installed, affected string }{
		{"9.4", "8.7p1-38.el9_4.4", ""},
		{"9.4", "8.7p1-38.el9_4.1", "2099-0001"},
		{"9.4", "8.7p1-43.el9_5.2", "2099-0001"}, // above the fix of 9.4 and without the fix
		{"9.4", "8.7p1-45.el9_6", ""},
		{"9.4", "8.7p1-38.el9_2.9", "2099-0001"}, // an older branch: the row of the host decides
		{"9.4", "8.7p1-44.el9", "2099-0001"},     // no update of the fix for 9.4, so it was built for the main stream
		{"9.4", "8.7p1-45.el9", "2099-0001"},
		{"9.4", "8.7p1-46.el9", ""},
		{"9.10", "8.7p1-43.el9_5.2", "2099-0001"},
		{"10.0", "9.9p1-9.el10_1.3", "2099-0001"},
		{"10.0", "9.9p1-7.el10_0", ""},
	} {
		r := d.Host(hostFacts("rhel", c.release, map[string]model.PkgFact{"openssh-server": pkg(c.installed, "openssh", "")}))
		clean := "2099-0001"
		if c.affected != "" {
			clean = ""
		}
		t.Run(c.release+" "+c.installed, func(t *testing.T) { expect(t, r, c.affected, clean, "") })
	}
}

// Kernels that the rows of the release say nothing about. One line per kernel
// says so, and none of its CVEs counts as affected or as not affected.
func TestKernelsOfAnotherOrigin(t *testing.T) {
	d := data(nil,
		published(t, "debian", "12", "latest", `{"package":"linux","published":["6.1.176-1"],"fixed":{"6.1.90-1":["2099-0001"]},"unfixed":["2099-0002"],"not_affected":["2099-0003"]}`,
			`{"package":"linux-6.12","published":["6.12.122-1~deb12u1"],"fixed":{"6.12.90-1~deb12u1":["2099-0001"]},"unfixed":["2099-0004"]}`),
		published(t, "debian", "13", "latest", `{"package":"linux","published":["6.12.57-1"],"fixed":{"6.12.41-1":["2099-0001"]},"unfixed":["2099-0002"]}`),
		published(t, "ubuntu", "22.04", "all", `{"package":"linux","published":["5.15.0-25.25","5.15.0-97.107"],"fixed":{"5.15.0-60.66":["2099-0001"]},"unfixed":["2099-0002"]}`),
		parseRows(t, "rhel", "9", `{"package":"kernel","fixed":{"0:5.14.0-503.11.1.el9_5":["2099-0001"]},"unfixed":["2099-0002"]}`, `{"package":"kernel-core","package_kind":"binary","fixed":{"0:5.14.0-503.11.1.el9_5":["2099-0003"]}}`),
		parseRows(t, "rhel", "8", `{"package":"kernel","fixed":{"0:4.18.0-553.el8_10":["2099-0001"]},"unfixed":["2099-0002"]}`))
	from := func(vendor string, p model.PkgFact) model.PkgFact { p.Vendor = vendor; return p }
	for _, c := range []struct {
		name, distro, release, image string
		fact                         model.PkgFact
		affected, clean, why         string
	}{
		{"Raspberry Pi OS", "debian", "12", "linux-image-6.12.25+rpt-rpi-v8", pkg("1:6.12.25-1+rpt1", "linux", ""), "", "", "has the epoch 1"},
		{"Proxmox", "debian", "12", "proxmox-kernel-6.8.12-9-pve-signed", pkg("6.8.12-9", "proxmox-kernel-signed-6.8", ""), "", "", "the feed of the release has no rows for the kernel proxmox-kernel-signed-6.8"},
		{"a plain kernel of Ubuntu", "ubuntu", "22.04", "linux-image-unsigned-5.15.60-051560-generic", pkg("5.15.60-051560.202208110735", "linux", ""), "", "", "is a plain kernel that Ubuntu builds for tests"},
		{"the Kmods group", "rhel", "9.6", "kernel-core", from("CentOS Kmods SIG", pkg("0:6.12.20-1.el9", "kernel", "")), "", "", "was built by CentOS Kmods SIG"},
		{"the same without a vendor", "rhel", "9.6", "kernel-core", pkg("0:6.12.20-1.el9", "kernel", ""), "", "", "is a kernel of the series 6.12"},
		{"RHEL 8, whose file has no line about the binary package, as that of RHEL 9 does", "rhel", "8.10", "kernel-core", from("Red Hat, Inc.", pkg("0:4.18.0-553.5.1.el8_10", "kernel", "")), "2099-0002", "2099-0001", ""},
		{"the one of Debian 13 on 12 is judged by its rows", "debian", "12", "linux-image-6.12.38-amd64", pkg("6.12.38-1", "linux-signed-amd64", "6.12.38+1"), "2099-0001 2099-0002", "", ""},
		{"the one of Debian 12 on a machine that was upgraded to 13 and still runs it", "debian", "13", "linux-image-6.1.0-23-amd64", pkg("6.1.99-1", "linux-signed-amd64", "6.1.99+1"), "2099-0002", "2099-0001 2099-0003", ""},
		{"the same without the fix", "debian", "13", "linux-image-6.1.0-9-amd64", pkg("6.1.27-1", "linux-signed-amd64", "6.1.27+1"), "2099-0001 2099-0002", "2099-0003", ""},
		{"the second one of Debian 12", "debian", "12", "linux-image-6.12.57+deb12-amd64", pkg("6.12.57-1~deb12u1", "linux-signed-6.12-amd64", "6.12.57+1~deb12u1"), "2099-0001 2099-0002 2099-0004", "", ""},
		{"and with a fix", "debian", "12", "linux-image-6.12.95+deb12-amd64", pkg("6.12.95-1~deb12u1", "linux-signed-6.12-amd64", "6.12.95+1~deb12u1"), "2099-0002 2099-0004", "2099-0001", ""},
	} {
		r := d.Host(hostFacts(c.distro, c.release, map[string]model.PkgFact{c.image: c.fact}))
		if got := strings.Join(shown(r, Affected), " "); got != c.affected {
			t.Errorf("%s: affected %q", c.name, got)
		}
		if got := strings.Join(shown(r, NotAffected), " "); got != c.clean {
			t.Errorf("%s: not affected %q", c.name, got)
		}
		said := ""
		for _, n := range r.NotChecked {
			said += n.Package + ": " + n.Reason + "\n"
		}
		if c.why == "" && said != "" || !strings.Contains(said, c.why) || c.affected == "" && len(r.NotChecked) != 1 {
			t.Errorf("%s: not checked %q", c.name, said)
		}
	}
}

// After an upgrade the old kernel runs until the machine is started again. Its own
// release says what flaws it has, and that of the machine whether a restart ends
// them. The number of the new kernel is above every fix of the old one and says
// nothing.
func TestRestartAfterAnUpgrade(t *testing.T) {
	d := data(nil,
		published(t, "debian", "12", "latest", `{"package":"linux","published":["6.1.176-1","6.1.27-1"],"fixed":{"6.1.90-1":["2099-0001","2099-0002","2099-0003"]},"unfixed":["2099-0004"]}`),
		published(t, "debian", "13", "latest", `{"package":"linux","published":["6.12.38-1","6.12.57-1"],"fixed":{"6.12.41-1":["2099-0001"],"6.12.90-1":["2099-0002"]},"not_affected":["2099-0004"]}`))
	image := func(v string) model.PkgFact { return pkg(v, "linux-signed-amd64", strings.Replace(v, "-", "+", 1)) }
	facts := hostFacts("debian", "13", map[string]model.PkgFact{"linux-image-6.1.0-9-amd64": image("6.1.27-1"), "linux-image-6.12.38+deb13-amd64": image("6.12.38-1"), "linux-image-6.12.57+deb13-amd64": image("6.12.57-1")})
	const newer, fixed = "a newer kernel is installed and waits for a restart", "a kernel with the fix is installed and waits for a restart: 6.12.57-1"
	for _, c := range []struct {
		waits bool
		more  string // another kernel that is installed
		want  map[string]string
	}{
		{true, "", map[string]string{"2099-0001": fixed, "2099-0002": newer, "2099-0003": newer, "2099-0004": fixed}},
		// The machine starts this one, and the rows for Debian 13 are about 6.12.
		{true, "6.16.3-1~bpo13+1", map[string]string{"2099-0001": newer, "2099-0002": newer, "2099-0004": newer}},
		{false, "", map[string]string{"2099-0001": "linux-image-6.1.0-9-amd64 6.1.27-1 is a kernel of the series 6.1, and Debian 13 has 6.12"}},
	} {
		facts.Kernel = &model.KernelFact{Release: "6.1.0-9-amd64", Package: "linux-image-6.1.0-9-amd64", PackageVersion: "6.1.27-1", NewerInstalled: boolean(c.waits)}
		delete(facts.Pkg, "linux-image-6.16.3+deb13-amd64")
		if c.more != "" {
			facts.Pkg["linux-image-6.16.3+deb13-amd64"] = hostFacts("debian", "13", map[string]model.PkgFact{"a": image(c.more)}).Pkg["a"]
		}
		r := d.Host(facts)
		for id, want := range c.want {
			f := d.Finding(r, "CVE-"+id, nil)
			if f == nil || f.Verdict != model.VerdictExposed || len(f.Notes) == 0 || f.Notes[0] != want {
				t.Errorf("CVE-%s, waits %v %s: %+v", id, c.waits, c.more, f)
			}
		}
	}
}

// shown returns the CVEs that have a state on a host.
func shown(r *HostResult, s State) []string {
	var out []string
	for _, id := range []string{"2099-0001", "2099-0002", "2099-0003", "2099-0004"} {
		if r.State("CVE-"+id, nil) == s {
			out = append(out, id)
		}
	}
	return out
}
