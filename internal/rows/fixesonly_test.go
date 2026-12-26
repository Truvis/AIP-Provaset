package rows

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// The two sources of SUSE: the OVAL files, completed with the records of updates, and
// these records alone.
var sourcesOfSUSE = map[string]func(testing.TB, string, string, ...string) *File{"suse-oval": parseSUSE, "suse-osv": parseUpdates}

// SP5 has the flaws that were repaired before SP7 came out, and SP7 does not name them.
func updatesOfSUSE(t *testing.T, parse func(testing.TB, string, string, ...string) *File) *Data {
	return data(nil,
		parse(t, "sles", "15.5",
			`{"package":"libjpeg62","package_kind":"binary","fixed":{"62-150500.3.9.1":["2099-0003"]}}`,
			`{"package":"libopenssl3","package_kind":"binary","fixed":{"3.0.8-150500.5.20.1":["2099-0001"],"3.0.8-150500.5.5.1":["2099-0002"]}}`,
			`{"package":"zlib1","package_kind":"binary","fixed":{"1.2-150000.3.9.1":["2099-0004"]}}`),
		parse(t, "sles", "15.6",
			`{"package":"libopenssl3","package_kind":"binary","fixed":{"3.1.4-150600.5.7.1":["2099-0001"],"3.1.4-150600.5.9.1":["2099-0005"]}}`),
		parse(t, "sles", "15.7",
			`{"package":"libopenssl3","package_kind":"binary","fixed":{"3.2.3-150700.5.9.1":["2099-0009"]}}`))
}

// The same machines as in TestAPackageThatAnOlderServicePackLeft: what the attack on
// the rows with open flaws found must not come back with those that have none.
func TestAnOlderServicePackThatTheHostDoesNotName(t *testing.T) {
	for feed, parse := range sourcesOfSUSE {
		t.Run(feed, func(t *testing.T) { olderServicePack(t, parse) })
	}
}

func olderServicePack(t *testing.T, parse func(testing.TB, string, string, ...string) *File) {
	d := updatesOfSUSE(t, parse)
	host := func(pkgs map[string]model.PkgFact) *HostResult { return d.Host(suseFacts("sles", "15.7", pkgs)) }

	r := host(map[string]model.PkgFact{"libopenssl3": pkg("3.0.8-150500.5.11.1", "openssl-3", "")})
	expect(t, r, "2099-0001 2099-0005 2099-0009", "2099-0002", "")
	f := d.Finding(r, "CVE-2099-0001", nil)
	if f.FixedVersion != "3.0.8-150500.5.20.1" || f.MatchedRow == nil || f.MatchedRow.Release != "15.5" {
		t.Errorf("fixed in %q by %+v", f.FixedVersion, f.MatchedRow)
	}
	contains(t, "the reason", strings.Join(f.Notes, "\n"), "was built for SUSE Linux Enterprise Server 15.5", "does not name this flaw for SUSE Linux Enterprise Server 15.7")
	if notes := strings.Join(d.Finding(r, "CVE-2099-0009", nil).Notes, "\n"); strings.Contains(notes, "was built for") {
		t.Errorf("the row of the host itself needs no remark: %s", notes)
	}

	// The builds of SP7 itself are asked about nothing that SP5 repaired: no row, and no "not affected". They are counted.
	r = host(map[string]model.PkgFact{"libopenssl3": pkg("3.2.3-150700.5.9.1", "openssl-3", "")})
	expect(t, r, "", "2099-0009", "2099-0001 2099-0002 2099-0005")
	// One of SP6 has nothing to do with the rows of SP5.
	expect(t, host(map[string]model.PkgFact{"libopenssl3": pkg("3.1.4-150600.5.7.1", "openssl-3", "")}), "2099-0005 2099-0009", "2099-0001", "2099-0002")

	// A package that no update of SP7 has.
	r = host(map[string]model.PkgFact{"libjpeg62": pkg("62-150500.3.6.1", "libjpeg-turbo", "")})
	expect(t, r, "2099-0003", "", "")
	contains(t, "the reason", strings.Join(d.Finding(r, "CVE-2099-0003", nil).Notes, "\n"), "does not name the package for SUSE Linux Enterprise Server 15.7")
	expect(t, host(map[string]model.PkgFact{"libjpeg62": pkg("62-150500.3.9.1", "libjpeg-turbo", "")}), "", "2099-0003", "")

	// One that names no service pack, or one whose rows are not there.
	for _, version := range []string{"1.2-3.1", "1.2-150000.3.6.1", "1.2-150400.3.6.1"} {
		want, clean := "2099-0004", ""
		if version == "1.2-150400.3.6.1" {
			want, clean = "", "2099-0004" // above the fix, which SP4 has had too
		}
		expect(t, host(map[string]model.PkgFact{"zlib1": pkg(version, "zlib", "")}), want, clean, "")
	}

	// The builds of SLES 16.1 before it came out were "160099": above the fix of 16.0 in number, and without it.
	r = data(nil, parse(t, "sles", "16.0", `{"package":"curl","package_kind":"binary","fixed":{"8.14-160000.5.1":["2099-0001"]}}`),
		parse(t, "sles", "16.1", `{"package":"bash","package_kind":"binary","fixed":{"5-160100.1.1":["2099-0002"]}}`)).
		Host(suseFacts("sles", "16.1", map[string]model.PkgFact{"curl": pkg("8.14-160099.1.2", "curl", "")}))
	expect(t, r, "", "", "2099-0001")

	// One of SP7 on SP5 is judged by SP7, and never cleared by the numbers of SP5.
	r = d.Host(suseFacts("sles", "15.5", map[string]model.PkgFact{"libopenssl3": pkg("3.2.3-150700.5.5.1", "openssl-3", "")}))
	unknown(t, r, "CVE-2099-0001", "CVE-2099-0002")
	// Nobody asks SP5 about a build of somebody else.
	other := pkg("3.0.8-150500.5.11.1", "openssl-3", "")
	other.Vendor = "openSUSE"
	if r = host(map[string]model.PkgFact{"libopenssl3": other}); r.State("CVE-2099-0002", nil) == NotAffected {
		t.Error("a build of another vendor counts as repaired")
	}
}

// A flaw without an update is in no row. The report says so, and nothing calls it
// "not affected".
func TestAFlawWithoutAnUpdateIsNeverNotAffected(t *testing.T) {
	d := data(nil,
		parseUpdates(t, "sles", "16.0",
			`{"package":"libpython3_11-1_0","package_kind":"binary","fixed":{"3.11.9-160000.2.1":["2099-0001","2099-0002"]}}`),
		parseUpdates(t, "sles", "16.1",
			`{"package":"libpython3_11-1_0","package_kind":"binary","fixed":{"3.11.9-160100.2.1":["2099-0001"]}}`,
			`{"package":"libpython3_13-1_0","package_kind":"binary","fixed":{"3.13.1-160100.1.1":["2099-0001"]}}`))
	py11, py13 := pkg("3.11.9-160000.2.1", "python311", ""), pkg("3.13.0-160000.1.1", "python313", "")
	os := suseFacts("sles", "16.0", map[string]model.PkgFact{"libpython3_11-1_0": py11})

	r := d.Host(os)
	expect(t, r, "", "2099-0001 2099-0002", "")
	contains(t, "the report", strings.Join(r.Incomplete, "\n"), "SUSE Linux Enterprise Server 16.0 knows only flaws that an update repairs", "can have flaws without an update")
	if strings.Contains(strings.Join(r.Incomplete, "\n"), "not read in full") || d.Complete(os.OS) {
		t.Errorf("the feed was read, and is not complete: %q", r.Incomplete)
	}

	// Python 3.13 is there too. SUSE has repaired the first flaw in it for 16.1 and says nothing about 16.0.
	r = d.Host(suseFacts("sles", "16.0", map[string]model.PkgFact{"libpython3_11-1_0": py11, "libpython3_13-1_0": py13}))
	expect(t, r, "", "2099-0002", "2099-0001")
	if r.State("CVE-2099-0001", nil) != NoRow || r.Settled("CVE-2099-0001") != nil {
		t.Error("the flaw counts as gone from the machine")
	}
	if _, _, clean, without := r.Counts(); clean != 1 || without != 1 {
		t.Errorf("%d not affected and %d without a row", clean, without)
	}

	// An update still ends the finding about the package that it repairs, and a finding whose row is gone stays.
	before := Question{ID: "CVE-2099-0001", Packages: []string{"libpython3_11-1_0"}, Distro: "sles", Release: "16.0", Feed: true}
	if a := d.Answer(r, before); a.Outcome != Settled || a.Finding.Package != "libpython3_11-1_0" {
		t.Errorf("after the update: %+v", a)
	}
	gone := Question{ID: "CVE-2099-0007", Packages: []string{"libpython3_13-1_0"}, Distro: "sles", Release: "16.0", Feed: true}
	if a := d.Answer(r, gone); a.Outcome != NotLooked || !strings.Contains(a.Reason, "names only flaws that an update repairs") {
		t.Errorf("no row names the flaw any more: %+v", a)
	}

	// The OVAL file of Tumbleweed names no open flaw either.
	d = data(nil, parseFeed(t, "suse-oval-updates", false, "opensuse-tumbleweed", "all", `{"package":"bash","package_kind":"binary","fixed":{"5.3-2.1":["2099-0001"]}}`))
	r = d.Host(suseFacts("opensuse-tumbleweed", "20261220", map[string]model.PkgFact{"bash": pkg("5.3-2.1", "bash", "")}))
	expect(t, r, "", "2099-0001", "")
	contains(t, "the report", strings.Join(r.Incomplete, "\n"), "openSUSE Tumbleweed 20261220 knows only flaws that an update repairs")

	// A feed that names open flaws too says it by its silence.
	d = data(nil, parseSUSE(t, "sles", "16.0", `{"package":"bash","package_kind":"binary","fixed":{"5-160000.1.1":["2099-0001"]}}`))
	if r = d.Host(suseFacts("sles", "16.0", map[string]model.PkgFact{"bash": pkg("5-160000.1.1", "bash", "")})); len(r.Incomplete) != 0 {
		t.Errorf("incomplete: %q", r.Incomplete)
	}
}

// The OVAL files name open flaws, so the report is complete. Their silence about one
// program is still no word about it when they speak about the other.
func TestSilenceAboutAProgramIsNeverNotAffected(t *testing.T) {
	d := data(nil,
		parseSUSE(t, "sles", "16.0",
			`{"package":"libpython3_11-1_0","package_kind":"binary","fixed":{"3.11.9-160000.2.1":["2099-0001","2099-0002","2099-0003"]}}`,
			`{"package":"python313","not_affected":["2099-0002"],"unfixed":["2099-0003"]}`),
		parseSUSE(t, "sles", "16.1",
			`{"package":"libpython3_13-1_0","package_kind":"binary","fixed":{"3.13.1-160100.1.1":["2099-0001","2099-0002","2099-0003"]}}`))
	r := d.Host(suseFacts("sles", "16.0", map[string]model.PkgFact{
		"libpython3_11-1_0": pkg("3.11.9-160000.2.1", "python311", ""), "libpython3_13-1_0": pkg("3.13.0-160000.1.1", "python313", "")}))
	expect(t, r, "2099-0003", "2099-0002", "2099-0001")
	if len(r.Incomplete) != 0 {
		t.Errorf("incomplete: %q", r.Incomplete)
	}
}

// The records forget the binary packages now and then. The line about the source
// answers for those that have none of their own.
func TestAnUpdateThatNamesNoBinaryPackage(t *testing.T) {
	d := data(nil, parseUpdates(t, "sles", "15.7",
		`{"package":"wireshark","fixed":{"3.6.24-150000.3.121.1":["2099-0001"]}}`,
		`{"package":"wireshark-ui-qt","package_kind":"binary","fixed":{"3.6.24-150000.3.121.1":["2099-0001"]}}`))
	host := func(lib, ui string) *HostResult {
		return d.Host(suseFacts("sles", "15.7", map[string]model.PkgFact{"libwireshark15": pkg(lib, "wireshark", ""), "wireshark-ui-qt": pkg(ui, "wireshark", "")}))
	}
	expect(t, host("3.6.24-150000.3.121.1", "3.6.24-150000.3.121.1"), "", "2099-0001", "")
	expect(t, host("3.6.23-150000.3.115.1", "3.6.24-150000.3.121.1"), "2099-0001", "", "")
	expect(t, host("3.6.24-150000.3.121.1", "3.6.23-150000.3.115.1"), "2099-0001", "", "")
}
