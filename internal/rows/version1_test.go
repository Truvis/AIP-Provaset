package rows

import (
	"slices"
	"strings"
	"testing"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// The attack on version 1 (docs/REVIEW.md). Versions and rows are those of the feeds
// of 25 December 2026, with invented ids where the number of the CVE does not matter.

const redHat = "Red Hat, Inc."

// both is published for a file with fixes that subscribers got in another version.
func both(t *testing.T, distro, release string, lines ...string) *File {
	t.Helper()
	text := strings.Replace(rowsText(distro, release, lines...), `"schema_version":"1.0"`, `"schema_version":"1.2","published":"all"`, 1)
	f, err := Parse(rowsEntry(distro, release, len(lines)), []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Skipped) > 0 {
		t.Fatalf("skipped %+v", f.Skipped)
	}
	return f
}

type hostCase struct {
	name, distro, release    string
	pkgs                     map[string]model.PkgFact
	kernel                   *model.KernelFact
	affected, clean, unknown string
	not                      string            // part of the one entry in NotChecked, "" for none
	notes                    map[string]string // by CVE, a part of the first note
}

func runs(name, version string, newer bool, installed ...model.KernelImage) *model.KernelFact {
	return &model.KernelFact{Release: strings.TrimPrefix(name, "linux-image-"), Package: name, PackageVersion: version, NewerInstalled: boolean(newer), Installed: installed}
}

func by(vendor string, p model.PkgFact) model.PkgFact { p.Vendor = vendor; return p }

func (c hostCase) check(t *testing.T, d *Data) {
	t.Run(c.name, func(t *testing.T) {
		facts := hostFacts(c.distro, c.release, c.pkgs)
		facts.Kernel = c.kernel
		r := d.Host(facts)
		agree(t, d, r)
		clear(r.withoutRow)
		expect(t, r, c.affected, c.clean, "")
		if got := undecided(r); got != c.unknown {
			t.Errorf("undetermined: %q, want %q", got, c.unknown)
		}
		said := ""
		for _, n := range r.NotChecked {
			said += n.Package + ": " + n.Reason + "\n"
		}
		if c.not == "" && said != "" || !strings.Contains(said, c.not) || c.not != "" && len(r.NotChecked) != 1 {
			t.Errorf("not checked: %q, want %q", said, c.not)
		}
		for id, want := range c.notes {
			if f := d.Finding(r, "CVE-"+id, nil); f == nil || len(f.Notes) == 0 || !strings.Contains(strings.Join(f.Notes, "\n"), want) {
				t.Errorf("CVE-%s: %+v, want a note with %q", id, f, want)
			}
		}
	})
}

const (
	newerWaits = "a newer kernel is installed and waits for a restart"
	fixWaits   = "a kernel with the fix is installed and waits for a restart: "
)

// The second kernel of Debian 12 is a new build of the one of 13. The tracker names it
// for the CVEs of advisories only, and says nothing about a flaw without a fix.
func TestSecondKernelOfDebian(t *testing.T) {
	d := data(nil,
		published(t, "debian", "12", "latest", `{"package":"linux","published":["6.1.195-1"],"fixed":{"6.1.90-1":["2099-0001"]},"unfixed":["2099-0002","2099-0004"]}`,
			`{"package":"linux-6.12","published":["6.12.122-1~deb12u1"],"fixed":{"6.12.115-2~deb12u1":["2099-0003"],"6.12.122-1~deb12u1":["2099-0004"]}}`),
		published(t, "debian", "13", "latest", `{"package":"linux","published":["6.12.122-1"],"fixed":{"6.12.57-1":["2099-0001"],"6.12.115-2":["2099-0003"],"6.12.121-1":["2099-0004"]},"unfixed":["2099-0002"],"undetermined":["2099-0005"]}`))
	image := func(v string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"linux-image-6.12+deb12-amd64": pkg(v, "linux-signed-6.12-amd64", strings.Replace(v, "-", "+", 1))}
	}
	of11 := map[string]model.PkgFact{"linux-image-6.1.0-0.deb11.21-amd64": pkg("6.1.90-1~deb11u1", "linux-signed-6.1-amd64", "6.1.90+1~deb11u1")}
	for _, c := range []hostCase{
		{name: "the newest", distro: "debian", release: "12", pkgs: image("6.12.122-1~deb12u1"), kernel: runs("linux-image-6.12+deb12-amd64", "6.12.122-1~deb12u1", false), affected: "2099-0002", clean: "2099-0001 2099-0003 2099-0004", unknown: "2099-0005",
			notes: map[string]string{"2099-0002": "is a new build of the kernel of Debian 13, whose rows name the flaws that those for linux-6.12 do not"}},
		{name: "after an upgrade", distro: "debian", release: "13", pkgs: image("6.12.122-1~deb12u1"), affected: "2099-0002", clean: "2099-0001 2099-0003 2099-0004", unknown: "2099-0005"},
		// Its own line decides about what it names.
		{name: "an older one", distro: "debian", release: "12", pkgs: image("6.12.121-1~deb12u1"), affected: "2099-0002 2099-0004", clean: "2099-0001 2099-0003", unknown: "2099-0005"},
		{name: "that of Debian 11, for which there are no rows", distro: "debian", release: "12", pkgs: of11, affected: "2099-0002 2099-0004", clean: "2099-0001"},
	} {
		c.check(t, d)
	}
	// A finding ends when a scan has seen another kernel, asked by the name of the installed source.
	facts := hostFacts("debian", "12", map[string]model.PkgFact{"linux-image-6.1.0-59-amd64": pkg("6.1.195-1", "linux-signed-amd64", "6.1.195+1")})
	if a := d.Answer(d.Host(facts), Question{ID: "CVE-2099-0005", Packages: []string{"linux-6.12"}, Distro: "debian", Release: "13", Feed: true}); a.Outcome != Settled {
		t.Errorf("the second kernel is gone: %+v", a)
	}
	r := d.Host(hostFacts("debian", "12", image("6.12.122-1~deb12u1")))
	if a := d.Answer(r, Question{ID: "CVE-2099-0001", Packages: []string{"linux-6.12"}, Distro: "debian", Release: "13", Feed: true}); a.Outcome != Settled || a.Finding.Verdict != model.VerdictNotAffected {
		t.Errorf("fixed in the second kernel: %+v", a)
	}
}

// What starts next decides whether a restart ends a finding.
func TestWhatARestartEnds(t *testing.T) {
	d := data(nil,
		published(t, "ubuntu", "22.04", "all", `{"package":"linux","published":["5.15.0-100.110","5.15.0-217.227"],"fixed":{"5.15.0-130.140":["2099-0001","2099-0002"]},"unfixed":["2099-0003"]}`,
			`{"package":"linux-hwe-6.8","published":["6.8.0-163.163~22.04.1","6.8.0-40.40~22.04.3"],"fixed":{"6.8.0-39.39~22.04.1":["2099-0001"],"6.8.0-90.90~22.04.1":["2099-0002"]},"unfixed":["2099-0004"]}`),
		published(t, "ubuntu", "24.04", "all", `{"package":"linux","published":["6.5.0-9.9","6.8.0-163.163","6.8.0-40.40"],"fixed":{"6.8.0-39.39":["2099-0001"],"6.8.0-90.90":["2099-0002"]},"unfixed":["2099-0004","2099-0005"]}`),
		published(t, "ubuntu", "26.04", "all", `{"package":"linux","published":["6.17.0-5.5","7.0.0-56.56"],"fixed":{"7.0.0-10.10":["2099-0002"]},"unfixed":["2099-0004","2099-0006"]}`),
		parseRows(t, "rhel", "9", `{"package":"kernel","fixed":{"0:5.14.0-741.22.1.el9_9":["2099-0001"],"0:5.14.0-741.40.1.el9_9":["2099-0002"]},"unfixed":["2099-0003"]}`),
		parseRows(t, "rhel", "8", `{"package":"kernel","fixed":{"0:4.18.0-553.el8_10":["2099-0001"]},"unfixed":["2099-0004"]}`),
		published(t, "debian", "12", "latest", `{"package":"linux","published":["6.1.195-1"],"fixed":{"6.1.137-1":["2099-0001"],"6.1.192-1":["2099-0002"]}}`),
		published(t, "debian", "13", "latest", `{"package":"linux","published":["6.12.122-1","6.12.38-1"],"fixed":{"6.12.57-1":["2099-0001","2099-0003"],"6.12.30-1":["2099-0002"]}}`))
	five, five217, hwe, next := pkg("5.15.0-100.110", "linux-signed", ""), pkg("5.15.0-217.227", "linux-signed", ""), pkg("6.8.0-40.40~22.04.3", "linux-signed-hwe-6.8", ""), pkg("6.8.0-40.40", "linux-signed", "")
	const name5 = "linux-image-5.15.0-100-generic"
	six := func(v string) model.PkgFact { return pkg(v, "linux-signed-amd64", strings.Replace(v, "-", "+", 1)) }
	image := func(v, vendor string) model.KernelImage {
		return model.KernelImage{Package: "kernel-core", Version: v, Vendor: vendor}
	}
	core := func(v, vendor string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"kernel-core": by(vendor, pkg(v, "kernel", ""))}
	}
	old, newer := image("5.14.0-741.20.1.el9_9", redHat), image("5.14.0-741.38.1.el9_9", redHat)
	stream, el8 := image("5.14.0-763.el9", "CentOS"), image("4.18.0-553.40.1.el8_10", redHat)
	for _, c := range []hostCase{
		{name: "the highest kernel is one of the next series", distro: "ubuntu", release: "22.04", pkgs: map[string]model.PkgFact{name5: five, "linux-image-5.15.0-217-generic": five217, "linux-image-6.8.0-40-generic": hwe},
			kernel: runs(name5, "5.15.0-100.110", true), affected: "2099-0001 2099-0002 2099-0003",
			notes: map[string]string{"2099-0001": fixWaits + "6.8.0-40.40~22.04.3", "2099-0002": newerWaits, "2099-0003": newerWaits}},
		{name: "a plain kernel of Ubuntu, of which nobody can say anything", distro: "ubuntu", release: "24.04", pkgs: map[string]model.PkgFact{"linux-image-6.8.0-40-generic": next, "linux-image-unsigned-6.8.12-060812-generic": pkg("6.8.12-060812.202405301036", "linux", "")},
			kernel: runs("linux-image-6.8.0-40-generic", "6.8.0-40.40", true), affected: "2099-0002 2099-0004 2099-0005", clean: "2099-0001", notes: map[string]string{"2099-0002": newerWaits}},
		{name: "debug symbols are no kernel", distro: "debian", release: "12", pkgs: map[string]model.PkgFact{"linux-image-6.1.0-47-amd64": six("6.1.170-3"), "linux-image-6.1.0-50-amd64": six("6.1.176-1"), "linux-image-6.1.0-59-amd64-dbg": pkg("6.1.195-1", "linux", "")},
			kernel: runs("linux-image-6.1.0-47-amd64", "6.1.170-3", true), affected: "2099-0002", clean: "2099-0001", notes: map[string]string{"2099-0002": newerWaits}},
		{name: "three kernels after an upgrade of Debian", distro: "debian", release: "13", pkgs: map[string]model.PkgFact{"linux-image-6.1.0-28-amd64": six("6.1.119-1"), "linux-image-6.1.0-37-amd64": six("6.1.140-1"), "linux-image-6.12.38+deb13-amd64": six("6.12.38-1")},
			kernel: runs("linux-image-6.1.0-28-amd64", "6.1.119-1", true), affected: "2099-0001 2099-0002", notes: map[string]string{"2099-0001": newerWaits, "2099-0002": fixWaits + "6.12.38-1"}},
		// rpm keeps the kernels under one name, and the package list has the lowest one.
		{name: "Red Hat", distro: "rhel", release: "9.9", pkgs: core(old.Version, redHat), kernel: runs("kernel-core", old.Version, true, old, newer), affected: "2099-0001 2099-0002 2099-0003",
			notes: map[string]string{"2099-0001": fixWaits + newer.Version, "2099-0002": newerWaits, "2099-0003": newerWaits}},
		{name: "a kernel of CentOS runs beside one of Red Hat", distro: "rhel", release: "9.9", pkgs: core(old.Version, redHat), kernel: runs("kernel-core", stream.Version, false, old, stream), not: "kernel-core 5.14.0-763.el9 was built by CentOS and not by Red Hat"},
		{name: "the kernel of Red Hat runs, and an older one of CentOS is left", distro: "rhel", release: "9.9", pkgs: core("5.14.0-632.el9", "CentOS"), kernel: runs("kernel-core", newer.Version, false, image("5.14.0-632.el9", "CentOS"), newer), affected: "2099-0002 2099-0003", clean: "2099-0001"},
		{name: "RHEL 8 was upgraded to 9, and its own rows answer in full", distro: "rhel", release: "9.9", pkgs: core(el8.Version, redHat), kernel: runs("kernel-core", el8.Version, true, el8, newer), affected: "2099-0004", clean: "2099-0001", notes: map[string]string{"2099-0004": newerWaits}},
		// The rows of the machine are about another kernel, those that name a flaw as well.
		{name: "22.04 was upgraded to 24.04 and runs its old kernel", distro: "ubuntu", release: "24.04", pkgs: map[string]model.PkgFact{name5: five, "linux-image-6.8.0-40-generic": next}, kernel: runs(name5, "5.15.0-100.110", true),
			affected: "2099-0001 2099-0002 2099-0003", notes: map[string]string{"2099-0001": fixWaits + "6.8.0-40.40"}},
		{name: "the same with the kernel of the next series, which has the same name in 24.04", distro: "ubuntu", release: "24.04", pkgs: map[string]model.PkgFact{"linux-image-6.8.0-163-generic": pkg("6.8.0-163.163", "linux-signed", "")},
			kernel: runs("linux-image-6.8.0-163-generic", "6.8.0-163.163~22.04.1", true), affected: "2099-0004", clean: "2099-0001 2099-0002", notes: map[string]string{"2099-0004": newerWaits}},
		{name: "a kernel of 24.04 that is newer than the feed, on 26.04", distro: "ubuntu", release: "26.04", pkgs: map[string]model.PkgFact{"linux-image-6.8.0-170-generic": pkg("6.8.0-170.170", "linux-signed", "")}, affected: "2099-0004 2099-0005", clean: "2099-0001 2099-0002"},
		{name: "the kernel of a release without rows", distro: "ubuntu", release: "26.04", pkgs: map[string]model.PkgFact{"linux-image-6.17.0-14-generic": pkg("6.17.0-14.14", "linux-signed", "")}, not: "There is no data for Ubuntu 25.10, which it is from"},
		{name: "the same in a version from before 26.04 was out", distro: "ubuntu", release: "26.04", pkgs: map[string]model.PkgFact{"linux-image-6.17.0-5-generic": pkg("6.17.0-5.5", "linux-signed", "")}, not: "is a kernel of the series 6.17, and Ubuntu 26.04 has 7.0"},
		{name: "the kernel of Debian 11", distro: "debian", release: "12", pkgs: map[string]model.PkgFact{"linux-image-5.10.0-30-amd64": six("5.10.218-1")}, not: "There is no data for Debian 11, which it is from"},
		{name: "a backport runs, and a newer one waits", distro: "debian", release: "12", pkgs: map[string]model.PkgFact{"linux-image-6.12.38+bpo-amd64": six("6.12.38-1~bpo12+1"), "linux-image-6.12.57+bpo-amd64": six("6.12.57-1~bpo12+1")},
			kernel: runs("linux-image-6.12.38+bpo-amd64", "6.12.38-1~bpo12+1", true), affected: "2099-0001", clean: "2099-0002", notes: map[string]string{"2099-0001": fixWaits + "6.12.57-1~bpo12+1"}},
		{name: "a backport that was kept has the fixes of the version that it was made of", distro: "debian", release: "13", pkgs: map[string]model.PkgFact{"linux-image-6.12.57+bpo-amd64": six("6.12.57-1~bpo12+1")}, clean: "2099-0001 2099-0002 2099-0003"},
	} {
		c.check(t, d)
	}
}

// Alpine names nine flaws of its kernel, the newest from 2023.
func TestKernelOfAlpine(t *testing.T) {
	d := data(nil, published(t, "alpine", "3.22", "latest", `{"package":"linux-lts","published":["6.12.31-r0"],"fixed":{"6.6.13-r1":["2023-46838"],"6.13.1-r0":["2099-0001"]}}`),
		published(t, "alpine", "3.24", "latest", `{"package":"openssl","published":["3.5.4-r0"],"fixed":{"3.5.4-r0":["2099-0002"]}}`))
	for _, c := range []hostCase{
		{name: "with rows", distro: "alpine", release: "3.22.1", affected: "2099-0001", not: "linux-virt: Alpine does not follow the flaws of its kernel"},
		{name: "without rows", distro: "alpine", release: "3.24.0", affected: "2099-0001", not: "linux-virt: Alpine does not follow the flaws of its kernel"},
	} {
		c.pkgs = map[string]model.PkgFact{"linux-virt": pkg("6.12.31-r0", "linux-lts", "")}
		c.kernel = &model.KernelFact{Release: "6.12.31-0-virt", Package: "linux-virt", PackageVersion: "6.12.31-r0", NewerInstalled: boolean(false)}
		c.check(t, d)
	}
}

// The live patch of a kernel of Red Hat is a package of its own.
func TestLivePatchesOfRedHat(t *testing.T) {
	d := data(nil, parseRows(t, "rhel", "9.8", `{"package":"openssl","unfixed":["2099-0003"]}`), parseRows(t, "rhel", "9.4", `{"package":"kernel","fixed":{"0:5.14.0-427.168.1.el9_4":["2099-0001","2099-0002"]}}`,
		`{"package":"kpatch-patch-5_14_0-427_126_1","fixed":{"0:1-18.el9_4":["2099-0001"],"0:1-19.el9_4":["2099-0002"]}}`))
	const patch = "kpatch-patch-5_14_0-427_126_1"
	kernel := func(v string) *model.KernelFact {
		return runs("kernel-core", v, false, model.KernelImage{Package: "kernel-core", Version: v, Vendor: redHat})
	}
	host := func(v, patched string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"kernel-core": by(redHat, pkg(v, "kernel", "")), patch: by(redHat, pkg(patched, patch, ""))}
	}
	for _, c := range []hostCase{
		{name: "it has one of two fixes", pkgs: host("5.14.0-427.126.1.el9_4", "1-18.el9_4"), kernel: kernel("5.14.0-427.126.1.el9_4"), affected: "2099-0002", unknown: "2099-0001",
			notes: map[string]string{"2099-0001": "a live patch with the fix is installed (" + patch + " 1-18.el9_4). Whether it is loaded"}},
		{name: "one for a kernel that does not run says nothing", pkgs: host("5.14.0-427.171.1.el9_4", "1-1.el9_4"), kernel: kernel("5.14.0-427.171.1.el9_4"), clean: "2099-0001 2099-0002"},
	} {
		c.distro, c.release = "rhel", "9.4"
		c.check(t, d)
	}
	// The machine was updated to 9.8, and the kernel of 9.4 with its patch runs until the restart.
	(hostCase{name: "for the kernel of an older minor release", distro: "rhel", release: "9.8", pkgs: host("5.14.0-427.126.1.el9_4", "1-18.el9_4"), kernel: kernel("5.14.0-427.126.1.el9_4"), affected: "2099-0002", unknown: "2099-0001",
		notes: map[string]string{"2099-0001": "a live patch with the fix is installed"}}).check(t, d)
	facts := hostFacts("debian", "12", map[string]model.PkgFact{})
	facts.Kernel = &model.KernelFact{Release: "6.1.0-1-amd64", LivePatches: []string{"livepatch_a"}}
	if r := data(nil, parseRows(t, "debian", "12", `{"package":"a","unfixed":["2099-0001"]}`)).Host(facts); !slices.ContainsFunc(r.Incomplete, func(s string) bool {
		return strings.Contains(s, "a live patch is loaded into the kernel (livepatch_a)")
	}) {
		t.Errorf("incomplete %q", r.Incomplete)
	}
}

// Red Hat's numbers do not go up from one minor release to the next.
func TestBuildsOfAnOlderMinorRelease(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "8", `{"package":"libxslt","fixed":{"0:1.1.32-6.4.el8_10":["2025-10911"]},"not_affected":["2099-0001"]}`, `{"package":"runc","fixed":{"0:1.0.0-73.el8_10":["2099-0002"],"0:1.0.0-70.el8_6":["2099-0003"]}}`,
			`{"package":"webkit2gtk3","fixed":{"0:2.38.5-1.el8_8.3":["2024-23222"]}}`),
		parseRows(t, "rhel", "8.8", `{"package":"libxslt","fixed":{"0:1.1.32-8.el8_8.1":["2025-10911"]}}`, `{"package":"webkit2gtk3","fixed":{"0:2.46.3-1.el8_8":["2024-23222"]}}`))
	host := func(source, v string) map[string]model.PkgFact {
		return map[string]model.PkgFact{source: by(redHat, pkg(v, source, ""))}
	}
	for _, c := range []hostCase{
		{name: "kept from 8.8 without the fix", pkgs: host("libxslt", "1.1.32-8.el8_8"), affected: "2025-10911", clean: "2099-0001", notes: map[string]string{"2025-10911": "libxslt 1.1.32-8.el8_8 was built for Red Hat Enterprise Linux 8.8. That its number is above 0:1.1.32-6.4.el8_10"}},
		{name: "kept with it", pkgs: host("libxslt", "1.1.32-8.el8_8.1"), clean: "2025-10911 2099-0001"},
		{name: "the build of 8.10", pkgs: host("libxslt", "1.1.32-6.4.el8_10"), clean: "2025-10911 2099-0001"},
		{name: "a second fix for the older release", pkgs: host("webkit2gtk3", "2.46.1-1.el8_8"), affected: "2024-23222"},
		{name: "its own release names no fix, and only one of the bounds is from before the build", pkgs: host("runc", "1.0.0-76.el8_8"), clean: "2099-0003", unknown: "2099-0002",
			notes: map[string]string{"2099-0002": "The numbers of two minor releases do not tell which one has a fix"}},
	} {
		c.distro, c.release = "rhel", "8.10"
		c.check(t, d)
	}
	// The same on a host that stays on the older release, for flaws that its rows do not name.
	for _, c := range []hostCase{
		{name: "another build of the same software", pkgs: host("runc", "1.0.0-76.el8_8"), clean: "2099-0003", unknown: "2099-0002",
			notes: map[string]string{"2099-0002": "runc 1.0.0-76.el8_8 was built for Red Hat Enterprise Linux 8.8, and 0:1.0.0-73.el8_10, the fixed version, for a later one"}},
		{name: "newer software", pkgs: host("runc", "1.1.0-2.el8_8"), clean: "2099-0002 2099-0003"},
		{name: "a flaw that its rows name", pkgs: host("libxslt", "1.1.32-8.el8_8.1"), clean: "2025-10911 2099-0001"},
	} {
		c.distro, c.release = "rhel", "8.8"
		c.check(t, d)
	}
}

// "RHEL 8 never had the flaw" and a repair in 8.6 are two statements of Red Hat about one
// flaw. A build from before 8.6 is of the time when the flaw was there, or not yet.
func TestNeverAffectedAndRepairedInAMinorRelease(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "8", `{"package":"conmon","not_affected":["2099-0001"]}`, `{"package":"kernel","fixed":{"0:4.18.0-553.el8_10":["2099-0002"]},"not_affected":["2021-47293"]}`),
		parseRows(t, "rhel", "8.6", `{"package":"conmon","fixed":{"0:2.0.26-4.el8_6":["2099-0001"]}}`, `{"package":"kernel","fixed":{"0:4.18.0-372.111.1.el8_6":["2021-47293"]}}`))
	why := " is a build from before Red Hat Enterprise Linux 8.6, which got a repair of this flaw in "
	one := func(source, v string) map[string]model.PkgFact {
		return map[string]model.PkgFact{source: by(redHat, pkg(v, source, ""))}
	}
	kernel := func(v string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"kernel-core": by(redHat, pkg(v, "kernel", ""))}
	}
	for _, c := range []hostCase{
		{release: "8.5", name: "a release without data of its own", pkgs: one("conmon", "2.0.26-1.el8_5"), unknown: "2099-0001", notes: map[string]string{"2099-0001": "conmon 2.0.26-1.el8_5" + why}},
		{release: "8.6", name: "the release with the repair", pkgs: one("conmon", "2.0.26-1.el8_6"), affected: "2099-0001"},
		{release: "8.10", name: "the newest one", pkgs: one("conmon", "2.1.10-1.el8_10"), clean: "2099-0001"},
		{release: "8.10", name: "kept from before", pkgs: one("conmon", "2.0.26-1.el8_4"), unknown: "2099-0001", notes: map[string]string{"2099-0001": "conmon 2.0.26-1.el8_4" + why}},
		{release: "8.10", name: "without a minor release in its version", pkgs: one("conmon", "2.1.10-1.el8"), clean: "2099-0001"},
		{release: "8.6", name: "a kernel from before that still runs", pkgs: kernel("4.18.0-147.0.2.el8_1"), affected: "2099-0002", unknown: "2021-47293", notes: map[string]string{"2021-47293": "kernel-core 4.18.0-147.0.2.el8_1" + why}},
	} {
		c.distro = "rhel"
		c.check(t, d)
	}
}

// A flaw that only the rows of the minor release name that a kept build is from.
func TestFlawsThatOnlyTheOlderMinorReleaseNames(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "9", `{"package":"skopeo","fixed":{"2:1.18.1-3.el9_6":["2099-0001"]},"not_affected":["2099-0002"]}`),
		parseRows(t, "rhel", "9.6", `{"package":"other","fixed":{"0:3-2.el9_6":["2099-0004"]}}`, `{"package":"skopeo","fixed":{"2:1.22.2-7.el9_6.1":["2026-57231"]}}`))
	old := by(redHat, pkg("2:1.18.1-9.el9_6", "skopeo", ""))
	for _, c := range []hostCase{
		{name: "kept from 9.6", pkgs: map[string]model.PkgFact{"skopeo": old}, affected: "2026-57231", clean: "2099-0001 2099-0002",
			notes: map[string]string{"2026-57231": "skopeo 2:1.18.1-9.el9_6 was built for Red Hat Enterprise Linux 9.6 and was kept. The rows for Red Hat Enterprise Linux 9.8 do not name this flaw"}},
		{name: "kept from 9.6 with the fix", pkgs: map[string]model.PkgFact{"skopeo": by(redHat, pkg("2:1.22.2-7.el9_6.1", "skopeo", ""))}, clean: "2026-57231 2099-0001 2099-0002"},
		{name: "one of its packages was updated", pkgs: map[string]model.PkgFact{"skopeo": by(redHat, pkg("2:1.22.2-8.el9_8", "skopeo", "")), "skopeo-tests": old}, affected: "2026-57231", clean: "2099-0001 2099-0002"},
		{name: "of a program that the rows of the host do not have", pkgs: map[string]model.PkgFact{"other": by(redHat, pkg("3-1.el9_6", "other", ""))}, affected: "2099-0004"},
		{name: "the build of 9.8", pkgs: map[string]model.PkgFact{"skopeo": by(redHat, pkg("2:1.22.2-8.el9_8", "skopeo", ""))}, clean: "2099-0001 2099-0002"},
	} {
		c.distro, c.release = "rhel", "9.8"
		c.check(t, d)
	}
}

// After an update to the next minor release the old kernel runs until the restart. The
// flaws are those of December 2026: the first has its fix in a build for 8.1 with a
// lower number than that for 8.2, and only the data of 8.1 names the second.
func TestKernelOfAnOlderMinorRelease(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "8", `{"package":"kernel","fixed":{"0:4.18.0-193.6.3.el8_2":["2020-12657"],"0:4.18.0-553.40.1.el8_10":["2099-0001"]}}`),
		parseRows(t, "rhel", "8.1", `{"package":"kernel","fixed":{"0:4.18.0-147.20.1.el8_1":["2020-12657"],"0:4.18.0-147.57.1.el8_1":["2019-0136"]}}`))
	const next = "4.18.0-553.40.1.el8_10"
	host := func(runs string) hostCase {
		return hostCase{distro: "rhel", release: "8.10", pkgs: map[string]model.PkgFact{"kernel-core": by(redHat, pkg(runs, "kernel", ""))},
			kernel: &model.KernelFact{Release: runs + ".x86_64", Package: "kernel-core", PackageVersion: runs, NewerInstalled: model.Bool(true),
				Installed: []model.KernelImage{{Package: "kernel-core", Version: runs, Vendor: redHat}, {Package: "kernel-core", Version: next, Vendor: redHat}}}}
	}
	waits := kernels.Waiting(next)
	c := host("4.18.0-147.20.1.el8_1")
	c.name, c.affected, c.clean, c.notes = "with the first fix", "2019-0136 2099-0001", "2020-12657", map[string]string{"2019-0136": "a newer kernel is installed and waits for a restart", "2099-0001": waits}
	c.check(t, d)
	c = host("4.18.0-147.0.2.el8_1")
	c.name, c.affected, c.notes = "without it", "2019-0136 2020-12657 2099-0001", map[string]string{"2020-12657": waits}
	c.check(t, d)
}

// The realtime kernel of RHEL 9 had a source of its own until 9.2. Since then it is
// built from kernel, and kernel-rt-core of both can be on one machine.
func TestRealtimeKernelsOfTwoSources(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "9", `{"package":"kernel","fixed":{"0:5.14.0-427.26.1.el9_4":["2024-26858"]},"unfixed":["2099-0001"],"not_affected":["2099-0002"]}`, `{"package":"kernel-rt","fixed":{"0:5.14.0-284.11.1.rt14.296.el9_2":["2099-0002"]},"not_affected":["2024-26858"]}`))
	image := func(v, source string) model.KernelImage {
		return model.KernelImage{Package: "kernel-rt-core", Version: v, Source: source, Vendor: redHat}
	}
	old, first, fixed := image("5.14.0-284.30.1.rt14.315.el9_2", "kernel-rt"), image("5.14.0-427.13.1.el9_4", "kernel"), image("5.14.0-427.26.1.el9_4", "kernel")
	lowest := map[string]model.PkgFact{"kernel-rt-core": by(redHat, pkg(old.Version, "kernel-rt", ""))}
	for _, c := range []hostCase{
		{name: "the new one runs beside the old one", kernel: runs("kernel-rt-core", first.Version, false, old, first), affected: "2024-26858 2099-0001", clean: "2099-0002"},
		{name: "the same with the fix", kernel: runs("kernel-rt-core", fixed.Version, false, old, fixed), affected: "2099-0001", clean: "2024-26858 2099-0002"},
		{name: "the old one runs", kernel: runs("kernel-rt-core", old.Version, true, old, fixed), clean: "2024-26858 2099-0002"},
	} {
		c.distro, c.release, c.pkgs = "rhel", "9.4", lowest
		c.check(t, d)
	}
	before := image("5.14.0-284.8.1.rt14.293.el9_2", "kernel-rt")
	(hostCase{name: "what a restart ends", distro: "rhel", release: "9.4", pkgs: map[string]model.PkgFact{"kernel-rt-core": by(redHat, pkg(before.Version, "kernel-rt", ""))}, kernel: runs("kernel-rt-core", before.Version, true, before, first),
		affected: "2099-0002", clean: "2024-26858", notes: map[string]string{"2099-0002": fixWaits + first.Version}}).check(t, d)
}

// What an older release of Alpine left on a machine.
func TestWhatAlpineLeavesBehind(t *testing.T) {
	d := data(nil,
		published(t, "alpine", "3.22", "latest", `{"package":"librelp","published":["1.15.0-r0"],"fixed":{"1.15.0-r0":["2026-132888"]}}`, `{"package":"php82","published":["8.2.35-r0"],"fixed":{"8.2.29-r0":["2099-0001"],"8.2.5-r0":["2099-0002"]}}`,
			`{"package":"postgresql15","published":["15.20-r0"],"fixed":{"15.16-r0":["2099-0003"]}}`),
		published(t, "alpine", "3.23", "latest", `{"package":"openssl","published":["3.5.4-r0"],"fixed":{"3.5.4-r0":["2099-0009"]}}`),
		published(t, "alpine", "3.24", "latest", `{"package":"dpkg","published":["1.23.7-r0"],"not_affected":["2026-2219"]}`,
			`{"package":"librelp","published":["1.15.0-r1"],"not_affected":["2026-132888"]}`, `{"package":"perl","published":["5.42.4-r0"],"fixed":{"5.42.2-r0":["2026-4176"]}}`),
		published(t, "alpine", "3.25", "latest", `{"package":"opennebula","published":["7.4.1-r0"],"not_affected":["2025-54955"]}`, `{"package":"perl","published":["5.44.0-r0"],"not_affected":["2026-4176"]}`))
	for _, c := range []hostCase{
		{name: "never affected in the new release, and the build is older than the fix of the last one", release: "3.24.1", pkgs: map[string]model.PkgFact{"librelp": pkg("1.11.0-r2", "librelp", "")}, affected: "2026-132888",
			notes: map[string]string{"2026-132888": "librelp 1.11.0-r2 was built for Alpine 3.22 and was kept"}},
		// Alpine names a flaw for a release only when an update fixes it there.
		{name: "never affected in the new release, and no older one says anything", release: "3.25.0", pkgs: map[string]model.PkgFact{"opennebula": pkg("6.10.2-r0", "opennebula", "")}, unknown: "2025-54955",
			notes: map[string]string{"2025-54955": "opennebula 6.10.2-r0 is a build from before Alpine 3.25. That this release never had the flaw holds for its own builds"}},
		{name: "the same, and another release has the fix", release: "3.25.0", pkgs: map[string]model.PkgFact{"perl": pkg("5.40.2-r0", "perl", "")}, affected: "2026-4176", notes: map[string]string{"2026-4176": "has the fix in a later version"}},
		{name: "the same version of the software as that of the older release", release: "3.24.1", pkgs: map[string]model.PkgFact{"dpkg": pkg("1.22.21-r0", "dpkg", "")}, unknown: "2026-2219"},
		{name: "the first build of the release, which has got a later one since", release: "3.24.1", pkgs: map[string]model.PkgFact{"librelp": pkg("1.12.0-r0", "librelp", "")}, clean: "2026-132888"},
		{name: "the build of the new release", release: "3.24.1", pkgs: map[string]model.PkgFact{"librelp": pkg("1.15.0-r1", "librelp", "")}, clean: "2026-132888"},
		{name: "a program that the new release does not have", release: "3.23.0", pkgs: map[string]model.PkgFact{"php82": pkg("8.2.28-r1", "php82", "")}, affected: "2099-0001", clean: "2099-0002",
			notes: map[string]string{"2099-0001": "is a version of Alpine 3.22"}},
		{name: "the same with versions of two numbers", release: "3.24.1", pkgs: map[string]model.PkgFact{"postgresql15": pkg("15.13-r0", "postgresql15", "")}, affected: "2099-0003"},
		{name: "a version that the last release never reached", release: "3.23.0", pkgs: map[string]model.PkgFact{"php82": pkg("9.0.1-r0", "php82", "")}, not: "Alpine 3.22 is the last release before it with this program, and this is no version that is known of it"},
	} {
		c.distro = "alpine"
		c.check(t, d)
	}
}

// Programs of a release for which there is no version data at all.
func TestProgramsOfAReleaseWithoutData(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12", `{"package":"a-tool","unfixed":["2099-0002"]}`, `{"package":"openssl","fixed":{"3.0.17-1~deb12u2":["2099-0001"]}}`), parseRows(t, "debian", "13", `{"package":"openssl","unfixed":["2099-0001"]}`),
		parseRows(t, "ubuntu", "22.04", `{"package":"openssl","unfixed":["2099-0001"]}`, `{"package":"postgresql-16","unfixed":["2099-0003"]}`, `{"package":"zabbix","unfixed":["2099-0004"]}`), parseRows(t, "ubuntu", "24.04", `{"package":"openssl","unfixed":["2099-0001"]}`),
		parseRows(t, "ubuntu", "26.04", `{"package":"openssl","unfixed":["2099-0001"]}`), parseRows(t, "ubuntu", "28.04", `{"package":"openssl","unfixed":["2099-0001"]}`),
		parseRows(t, "alpine", "3.23", `{"package":"openssl","fixed":{"3.5.4-r0":["2099-0001"]}}`), parseRows(t, "rhel", "8", `{"package":"openssl","unfixed":["2099-0001"]}`))
	for _, c := range []struct{ name, distro, release, source, version, vendor, not string }{
		{"by its mark", "debian", "12", "mystery", "2.7.18-8+deb11u1", "", "mystery 2.7.18-8+deb11u1 was built for Debian 11, for which there is no data"},
		{"by its name", "debian", "12", "python2.7", "2.7.18-8", "", "python2.7 2.7.18-8 is a program that Debian 12 does not have, or not any more. Debian 11 is the last release before it with this program"},
		{"by its name, on Ubuntu", "ubuntu", "24.04", "php7.2", "7.2.24-0ubuntu0.18.04.17", "", "php7.2 7.2.24-0ubuntu0.18.04.17 is a program that Ubuntu 24.04 does not have, or not any more. Ubuntu 18.04 is the last release before it with this program"},
		{"by its name, on Alpine", "alpine", "3.23.0", "php81", "8.1.22-r0", "", "Alpine 3.19 is the last release before it with this program"},
		{"one that is missing in this release and back in a later one", "ubuntu", "24.04", "zabbix", "1:4.0.17+dfsg-1", "", "Ubuntu 22.04 is the last release before it with this program"},
		{"the same, from a release without data", "ubuntu", "22.04", "radare2", "4.2.1+dfsg-2", "", "Ubuntu 20.04 is the last release before it with this program, and there is no data for that one"},
		{"the release that has it again", "ubuntu", "26.04", "zabbix", "1:7.0.10+dfsg-2", "", ""},
		{"a build from before the last release with it, which has no flaw of it", "ubuntu", "24.04", "nvidia-graphics-drivers-340", "340.108-0ubuntu5.20.04.2", "", "That one came out with 340.108-0ubuntu8, and this build is older"},
		{"the build of that release", "ubuntu", "24.04", "nvidia-graphics-drivers-340", "340.108-0ubuntu8", "", ""},
		{"one that the release has too, from before it", "ubuntu", "22.04", "cgal", "5.0.2-3", "", "cgal 5.0.2-3 is older than 5.4-1, with which Ubuntu 22.04 came out"},
		{"the build of the release", "ubuntu", "22.04", "cgal", "5.4-1", "", ""},
		{"one that went from the archive of the release after it came out", "debian", "12", "guix", "1.4.0-3+deb12u2", "", "is a program that Debian 12 does not have, or not any more. Debian 11 is the last release before it"},
		{"a release that came out after the list was made", "ubuntu", "28.04", "php7.4", "7.4.3-4ubuntu2.29", "", "Ubuntu 20.04 is the last release before it with this program"},
		{"one that Debian names for another release only", "debian", "13", "a-tool", "3.0.1-1", "", "a-tool 3.0.1-1 is in no data for Debian 13"},
		{"of RHEL 7", "rhel", "8.10", "mystery", "1.0-1.el7_9", redHat, "was built for Red Hat Enterprise Linux 7"},
		{"of another vendor for EL 7", "rhel", "8.10", "agent", "1.0-1.el7", "Example Corp", ""},
		{"one that only another distribution has a flaw of", "debian", "12", "postgresql-16", "16.4-1", "", ""},
		{"a program without a known flaw", "debian", "12", "mystery", "1.0-1", "", ""},
		{"an update of the release", "debian", "12", "mystery", "1.0-1+deb12u1", "", ""},
		{"Ubuntu names a program only where it has a flaw", "ubuntu", "24.04", "postgresql-16", "16.4-0ubuntu0.24.04.1", "", ""},
		{"one that its last release has no flaw of", "ubuntu", "24.04", "mime-support", "3.66", "", ""},
		{"a version that Ubuntu took over from an older release", "ubuntu", "22.04", "gitlab-shell", "13.19.1-2ubuntu0.20.04.3", "", ""},
	} {
		(hostCase{name: c.name, distro: c.distro, release: c.release, pkgs: map[string]model.PkgFact{c.source: by(c.vendor, pkg(c.version, c.source, ""))}, not: c.not}).check(t, d)
	}
}

// A package that only brings a snap has nothing of the program in it.
func TestSnapsAreNotRead(t *testing.T) {
	d := data(nil, published(t, "ubuntu", "22.04", "all", `{"package":"chromium-browser","published":["1:85.0.4183.83-0ubuntu2.22.04.1"],"unfixed":["2099-0002"]}`, `{"package":"firefox","published":["1:1snap1-0ubuntu2"],"fixed":{"95.0-1":["2099-0001"]}}`))
	for name, version := range map[string]string{"firefox": "1:1snap1-0ubuntu2", "chromium-browser": "1:85.0.4183.83-0ubuntu2.22.04.1"} {
		(hostCase{name: name, distro: "ubuntu", release: "22.04", pkgs: map[string]model.PkgFact{name: pkg(version, name, "")}, not: name + ": the package only brings the snap"}).check(t, d)
	}
	(hostCase{name: "the browser itself, from somebody else", distro: "ubuntu", release: "22.04", pkgs: map[string]model.PkgFact{"chromium-browser": pkg("1:128.0.6613.137-0ubuntu0.22.04.1sav0", "chromium-browser", "")},
		not: "chromium-browser: 1:128.0.6613.137-0ubuntu0.22.04.1sav0 is no version of Ubuntu, whose package only brings the snap"}).check(t, d)
	facts := hostFacts("ubuntu", "22.04", map[string]model.PkgFact{})
	facts.Snaps = []string{"firefox", "nextcloud"}
	if r := d.Host(facts); !slices.Contains(r.Incomplete, "the version of a snap is not read, so nothing is known about firefox, nextcloud") {
		t.Errorf("incomplete %q", r.Incomplete)
	}
}

// The two archives of Ubuntu, and builds that come from neither.
func TestTheTwoArchivesOfUbuntu(t *testing.T) {
	d := data(nil, both(t, "ubuntu", "24.04",
		`{"package":"ffmpeg","published":["7:6.1.1-3ubuntu5","7:6.1.1-3ubuntu5+esm2"],"fixed_subscription":{"7:6.1.1-3ubuntu5+esm2":["2099-0001"]}}`,
		`{"package":"python-apt","published":["2.7.7ubuntu1","2.7.7ubuntu1esm2"],"fixed_subscription":{"2.7.7ubuntu1esm2":["2025-6966"]}}`,
		`{"package":"tomcat10","published":["10.1.16-1","10.1.16-1ubuntu0.1~esm4","10.1.61~us1-0ubuntu1~24.04.2"],"fixed":{"10.1.61~us1-0ubuntu1~24.04.2":["2025-24813","2026-41293","2099-0002"]},"subscribers":{"10.1.16-1ubuntu0.1~esm1":["2025-24813"],"10.1.16-1ubuntu0.1~esm4":["2026-41293"]}}`))
	for _, c := range []struct{ name, source, version, affected, clean, unknown, note string }{
		{"for everybody", "ffmpeg", "7:6.1.1-3ubuntu5.1", "2099-0001", "", "", "does not carry the mark of Ubuntu Pro"},
		{"a build of somebody else is judged as before", "ffmpeg", "7:6.1.1-3ubuntu5.1+sav1", "", "", "2099-0001", `has "sav" in its version`},
		{"one of the FIPS archive", "ffmpeg", "7:6.1.1-3ubuntu5.fips.1", "", "", "2099-0001", "belongs to the fips stream"},
		{"a mark without a sign before it", "python-apt", "2.7.7ubuntu1esm2", "", "2025-6966", "", ""},
		{"everybody got the fix later, and this one is for subscribers", "tomcat10", "10.1.16-1ubuntu0.1~esm4", "2099-0002", "2025-24813 2026-41293", "", ""},
		{"an older one for subscribers", "tomcat10", "10.1.16-1ubuntu0.1~esm2", "2026-41293 2099-0002", "2025-24813", "", ""},
		{"the last one for everybody before the fix", "tomcat10", "10.1.16-1", "2025-24813 2026-41293 2099-0002", "", "", ""},
		{"with the fix for everybody", "tomcat10", "10.1.61~us1-0ubuntu1~24.04.2", "", "2025-24813 2026-41293 2099-0002", "", ""},
	} {
		x := hostCase{name: c.name, distro: "ubuntu", release: "24.04", pkgs: map[string]model.PkgFact{c.source: pkg(c.version, c.source, "")}, affected: c.affected, clean: c.clean, unknown: c.unknown}
		if c.note != "" {
			x.notes = map[string]string{strings.Fields(c.affected + " " + c.unknown)[0]: c.note}
		}
		x.check(t, d)
	}
	r := d.Host(hostFacts("ubuntu", "24.04", map[string]model.PkgFact{"tomcat10": pkg("10.1.16-1ubuntu0.1~esm4", "tomcat10", "")}))
	if f := r.Settled("CVE-2026-41293"); f == nil || f.FixedVersion != "10.1.16-1ubuntu0.1~esm4" || !strings.Contains(strings.Join(f.Notes, ""), "which got the fix in 10.1.16-1ubuntu0.1~esm4") {
		t.Errorf("settled by %+v", f)
	}
	good := `{"package":"a","fixed":{"1-2":["2099-0001"]},"subscribers":{"1-1+esm1":["2099-0001"]}}`
	for _, c := range []struct{ name, head, line, want string }{
		{"an older format", `"1.1","published":"all"`, good, "in a file of version 1.2"},
		{"no fix for everybody", `"1.2"`, `{"package":"a","fixed_subscription":{"1-1+esm1":["2099-0001"]},"subscribers":{"1-1+esm1":["2099-0001"]}}`, "without a fix for everybody"},
		{"twice", `"1.2"`, `{"package":"a","fixed":{"1-2":["2099-0001"]},"subscribers":{"1-1+esm1":["2099-0001"],"1-1+esm2":["2099-0001"]}}`, "stands twice"},
		{"empty", `"1.2"`, `{"package":"a","fixed":{"1-2":["2099-0001"]},"subscribers":{}}`, "or none"},
	} {
		if _, err := Parse(rowsEntry("ubuntu", "24.04", 1), []byte(strings.Replace(rowsText("ubuntu", "24.04", c.line), `"1.0"`, c.head, 1))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}
