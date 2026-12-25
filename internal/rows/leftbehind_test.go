package rows

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// SP7 of SLES began with OpenSSL 3.2, and SUSE says that it never had a flaw of
// 3.0. A library that SP5 left on the machine has it. The rows of SP5 know that
// under the name of the library, those of SP7 under the name of the source.
func TestAPackageThatAnOlderServicePackLeft(t *testing.T) {
	d := data(nil,
		parseSUSE(t, "sles", "15.5",
			`{"package":"libjpeg62","package_kind":"binary","fixed":{"62-150500.3.9.1":["2099-0003"]}}`,
			`{"package":"libopenssl3","package_kind":"binary","fixed":{"3.0.8-150500.5.20.1":["2099-0001"],"3.0.8-150500.5.5.1":["2099-0002"]}}`),
		parseSUSE(t, "sles", "15.7",
			`{"package":"libopenssl3","package_kind":"binary","fixed":{"3.2.3-150700.5.9.1":["2099-0009"]}}`,
			`{"package":"openssl-3","not_affected":["2099-0001","2099-0002"]}`,
			`{"package":"openssl-3","package_kind":"binary","not_affected":["2099-0001","2099-0002"]}`))
	host := func(pkgs map[string]model.PkgFact) *HostResult { return d.Host(suseFacts("sles", "15.7", pkgs)) }

	r := host(map[string]model.PkgFact{"libopenssl3": pkg("3.0.8-150500.5.11.1", "openssl-3", "")})
	expect(t, r, "2099-0001 2099-0009", "2099-0002", "")
	f := d.Finding(r, "CVE-2099-0001", nil)
	if f.FixedVersion != "3.0.8-150500.5.20.1" || f.MatchedRow == nil || f.MatchedRow.Release != "15.5" || f.MatchedRow.Package != "libopenssl3" || f.MatchedRow.PackageKind != model.PackageBinary {
		t.Errorf("fixed in %q by %+v", f.FixedVersion, f.MatchedRow)
	}
	contains(t, "the reason", strings.Join(f.Notes, "\n"), "was built for SUSE Linux Enterprise Server 15.5")

	// The builds of SP7 itself, and one that SP7 took over with every fix.
	expect(t, host(map[string]model.PkgFact{"libopenssl3": pkg("3.2.3-150700.5.9.1", "openssl-3", "")}), "", "2099-0001 2099-0002 2099-0009", "")
	expect(t, host(map[string]model.PkgFact{"libopenssl3": pkg("3.0.8-150500.5.20.1", "openssl-3", "")}), "2099-0009", "2099-0001 2099-0002", "")

	// A package that SP7 does not have at all.
	r = host(map[string]model.PkgFact{"libjpeg62": pkg("62-150500.3.6.1", "libjpeg-turbo", "")})
	expect(t, r, "2099-0003", "", "")
	contains(t, "the reason", strings.Join(d.Finding(r, "CVE-2099-0003", nil).Notes, "\n"), "does not name the package for SUSE Linux Enterprise Server 15.7")
	expect(t, host(map[string]model.PkgFact{"libjpeg62": pkg("62-150500.3.9.1", "libjpeg-turbo", "")}), "", "2099-0003", "")

	// One of SP7 on SP5 is judged by SP7, and never cleared by the numbers of SP5.
	r = d.Host(suseFacts("sles", "15.5", map[string]model.PkgFact{"libopenssl3": pkg("3.2.3-150700.5.5.1", "openssl-3", "")}))
	expect(t, r, "2099-0009", "", "")
	unknown(t, r, "CVE-2099-0001", "CVE-2099-0002")
}

func unknown(t *testing.T, r *HostResult, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if s := r.State(id, nil); s != Undetermined {
			t.Errorf("%s: %v, want undetermined", id, s)
		}
	}
}

func parseRPM(t *testing.T, distro, release string, lines ...string) *File {
	t.Helper()
	f, err := Parse(rowsEntry(distro, release, len(lines)), []byte(strings.Replace(rowsText(distro, release, lines...), `"ecosystem":"deb"`, `"ecosystem":"rpm"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// SLE Micro 5.5 is made of packages of SP5, and they name SP5.
func TestThePackagesOfSLEMicro(t *testing.T) {
	d := data(nil, parseSUSE(t, "sle-micro", "5.5", `{"package":"libopenssl3","package_kind":"binary","fixed":{"3.0.8-150500.5.20.1":["2099-0001"],"3.0.8-150500.5.5.1":["2099-0002"]}}`))
	r := d.Host(suseFacts("sle-micro", "5.5", map[string]model.PkgFact{"libopenssl3": pkg("3.0.8-150500.5.11.1", "openssl-3", "")}))
	expect(t, r, "2099-0001", "2099-0002", "")
	r = d.Host(suseFacts("sle-micro", "5.5", map[string]model.PkgFact{"libopenssl3": pkg("3.2.3-150700.5.5.1", "openssl-3", "")}))
	expect(t, r, "", "", "")
	unknown(t, r, "CVE-2099-0001", "CVE-2099-0002")
}

// "vim-minimal has the fix" must not be said of a build of Rocky Linux on AlmaLinux.
func TestNoFixIsClaimedForAStranger(t *testing.T) {
	d := data(nil, parseRPM(t, "almalinux", "9", `{"package":"vim","fixed":{"8.2-21.el9":["2099-0001"]}}`))
	host := func(vendor string) string {
		old, other := pkg("8.2-20.el9", "vim", ""), pkg("8.2-44.el9_9", "vim", "")
		old.Vendor, other.Vendor = "AlmaLinux", vendor
		r := d.Host(suseFacts("almalinux", "9.2", map[string]model.PkgFact{"vim-filesystem": old, "vim-minimal": other}))
		expect(t, r, "2099-0001", "", "")
		return strings.Join(d.Finding(r, "CVE-2099-0001", nil).Notes, "\n")
	}
	if notes := host("Rocky Enterprise Software Foundation"); strings.Contains(notes, "has the fix") {
		t.Errorf("notes: %s", notes)
	}
	contains(t, "the note", host("AlmaLinux"), "vim-minimal has the fix and vim-filesystem")
}
