package rows

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// published writes a rows file that says which versions the release has.
func published(t testing.TB, distro, release, how string, lines ...string) *File {
	t.Helper()
	text := strings.Replace(rowsText(distro, release, lines...), `"schema_version":"1.0"`, `"schema_version":"1.1","published":"`+how+`"`, 1)
	f := parseText(t, rowsEntry(distro, release, len(lines)), text)
	if len(f.Skipped) > 0 {
		t.Fatalf("%s %s: skipped %+v", distro, release, f.Skipped)
	}
	return f
}

// undecided returns the CVEs that the rows leave open, without "CVE-".
func undecided(r *HostResult) string {
	var out []string
	for id := range r.undecided {
		if len(r.affected[id]) == 0 {
			out = append(out, strings.TrimPrefix(id.String(), "CVE-"))
		}
	}
	return sorted(out)
}

// The builds with which breakers got a wrong "not affected", against the rows
// that the feeds of December 2026 have for them.
func TestBuildsFromElsewhere(t *testing.T) {
	debian := data(nil,
		published(t, "debian", "12", "latest",
			`{"package":"linux","published":["6.1.162-1","6.1.164-1"],"fixed":{"6.1.90-1":["2024-26581"]},"unfixed":["2099-0010"]}`,
			`{"package":"needrestart","published":["3.6-4+deb12u3","3.6-4+deb12u4"],"fixed":{"3.6-1":["2022-30688"],"3.6-4+deb12u2":["2024-48990","2024-48991"]}}`,
			`{"package":"oldpython","published":["3.11.2-6+deb12u6"],"fixed":{"3.11.2-6+deb12u3":["2099-0023"]}}`,
			`{"package":"oldtool","published":["1.0-1"],"unfixed":["2099-0021"]}`,
			`{"package":"openssh","published":["1:9.2p1-2+deb12u7"],"fixed":{"1:9.2p1-2+deb12u2":["2023-48795"],"1:9.2p1-2+deb12u3":["2024-6387"]},"unfixed":["2099-0011"]}`,
			`{"package":"ranged","published":["2.0-1"],"ranges":[{"introduced":"1.5-1","fixed":"1.8-1","ids":["2099-0022"]}]}`,
			`{"package":"systemd","published":["252.39-1~deb12u1"],"fixed":{"252.38-1~deb12u1":["2025-4598"]}}`),
		published(t, "debian", "13", "latest",
			`{"package":"linux","published":["6.12.57-1"],"fixed":{"6.7.7-1":["2024-26581"],"6.12.40-1":["2099-0010"]}}`,
			`{"package":"needrestart","published":["3.11-1","3.11-1.1~deb13u2"],"fixed":{"3.6-1":["2022-30688"],"3.7-3.1":["2024-48990"]}}`,
			`{"package":"newtool","published":["0.2.5-5"],"fixed":{"0.2.5-5":["2099-0020"]}}`,
			`{"package":"openssh","published":["1:10.0p1-7+deb13u1"],"fixed":{"1:10.0p1-7+deb13u1":["2025-61984"],"1:9.6p1-1":["2023-48795"],"1:9.8p1-1":["2024-6387"],"1:9.9p1-1":["2099-0011"]}}`,
			`{"package":"systemd","published":["257.8-1~deb13u2"],"fixed":{"257.6-1":["2025-4598"]}}`))
	ubuntu := data(nil,
		published(t, "ubuntu", "22.04", "all",
			`{"package":"needrestart","published":["3.5-5ubuntu2.2","3.5-5ubuntu2.5"],"fixed":{"3.5-5ubuntu2.2":["2024-48990"]}}`,
			`{"package":"openssl","published":["3.0.2-0ubuntu1","3.0.2-0ubuntu1.31","3.0.2-0ubuntu1.8"],"fixed":{"3.0.2-0ubuntu1.8":["2099-0001"]}}`),
		published(t, "ubuntu", "24.04", "all",
			`{"package":"jruby","published":["9.4.6.0+ds-1ubuntu3"],"unfixed":["2024-27281"]}`,
			`{"package":"needrestart","published":["3.6-7ubuntu4","3.6-7ubuntu4.3"],"fixed":{"3.6-7ubuntu4.3":["2024-48990","2099-0002"]}}`))
	alpine := data(nil,
		published(t, "alpine", "3.23", "latest", `{"package":"nginx","published":["1.28.3-r1"],"fixed":{"1.27.0-r0":["2099-0003"]}}`,
			`{"package":"openssh","published":["10.2_p1-r2"],"fixed":{"10.2_p1-r1":["2026-123158"],"9.6_p1-r0":["2023-48795"]}}`),
		published(t, "alpine", "3.24", "latest", `{"package":"openssh","published":["10.3_p1-r3"],"fixed":{"10.3_p1-r2":["2026-123158"],"9.6_p1-r0":["2023-48795"]}}`))
	rhel := data(nil,
		parseRows(t, "rhel", "10", `{"package":"openssh","fixed":{"0:9.9p1-12.el10_1":["2099-0001"]}}`, `{"package":"systemd","fixed":{"0:257-23.el10":["2025-4598"]}}`),
		parseRows(t, "rhel", "9", `{"package":"openssh","fixed":{"0:8.7p1-34.el9_3.3":["2023-48795"],"0:8.7p1-45.el9_6":["2099-0001"]}}`),
		parseRows(t, "rhel", "9.2", `{"package":"openssh","fixed":{"0:8.7p1-30.el9_2.3":["2023-48795"]}}`),
		parseRows(t, "rhel", "9.5", `{"package":"openssh","fixed":{"0:8.7p1-43.el9_5.2":["2099-0001"]}}`))
	old := data(nil, parseRows(t, "debian", "11", `{"package":"gzip","unfixed":["2099-0030"]}`), published(t, "debian", "12", "latest", `{"package":"coreutils","published":["9.1-1"],"unfixed":["2016-2781"]}`),
		published(t, "debian", "13", "latest", `{"package":"coreutils","published":["9.7-3"],"unfixed":["2016-2781"]}`))
	// A Debian 13 that was upgraded half-way. The rows are those of 26 December 2026.
	half := data(nil,
		published(t, "debian", "12", "latest", `{"package":"coreutils","published":["9.1-1"],"unfixed":["2016-2781"],"not_affected":["2024-0684"]}`,
			`{"package":"pcre2","published":["10.42-1+deb12u2"],"fixed":{"10.42-1+deb12u1":["2026-86145"]},"not_affected":["2025-58050"]}`),
		published(t, "debian", "13", "latest", `{"package":"coreutils","published":["9.7-3"],"fixed":{"9.4-1":["2016-2781"],"9.5-1":["2024-0684"],"9.6-1":["2099-0040"]}}`,
			`{"package":"pcre2","published":["10.46-1~deb13u3"],"fixed":{"10.46-1~deb13u1":["2025-58050"],"10.46-1~deb13u2":["2026-86145"]}}`))
	from := func(vendor string, p model.PkgFact) model.PkgFact { p.Vendor = vendor; return p }
	for _, c := range []struct {
		name                     string
		d                        *Data
		distro, release          string
		pkgs                     map[string]model.PkgFact
		affected, clean, unknown string
		fixed                    string // of the first affected CVE
		note                     string // of the first affected or else unknown CVE
	}{
		{"Debian 12 as it is", debian, "debian", "12", map[string]model.PkgFact{"needrestart": pkg("3.6-4+deb12u3", "needrestart", ""), "openssh-server": pkg("1:9.2p1-2+deb12u7", "openssh", "")},
			"2099-0011", "2022-30688 2023-48795 2024-48990 2024-48991 2024-6387", "", "", ""},
		{"needrestart of testing", debian, "debian", "12", map[string]model.PkgFact{"needrestart": pkg("3.7-3", "needrestart", "")},
			"2024-48990", "2022-30688", "2024-48991", "3.7-3.1", "needrestart 3.7-3 is newer than 3.6-4+deb12u4, the last version known to be published for Debian 12. The row for Debian 13 decides"},
		{"openssh of trixie, which has all its fixes and one that Debian 12 lacks", debian, "debian", "12", map[string]model.PkgFact{"openssh-server": pkg("1:10.0p1-7+deb13u1", "openssh", "")},
			"", "2023-48795 2024-6387 2025-61984 2099-0011", "", "", ""},
		{"openssh of trixie as it came out: a flaw that only its own rows name", debian, "debian", "12", map[string]model.PkgFact{"openssh-server": pkg("1:10.0p1-7~deb13u1", "openssh", "")},
			"2025-61984", "2023-48795 2024-6387 2099-0011", "", "1:10.0p1-7+deb13u1", "was built for Debian 13 and not for Debian 12"},
		{"one package of the source from trixie", debian, "debian", "12", map[string]model.PkgFact{"openssh-client": pkg("1:9.2p1-2+deb12u7", "openssh", ""), "openssh-server": pkg("1:9.4p1-1", "openssh", "")},
			"2023-48795 2024-6387 2099-0011", "", "", "1:9.6p1-1", "openssh-server 1:9.4p1-1 is newer than"},
		{"a kernel of trixie runs on Debian 12", debian, "debian", "12", map[string]model.PkgFact{"linux-image-6.12.30-amd64": pkg("6.12.30-1", "linux-signed-amd64", "6.12.30+1")},
			"2099-0010", "2024-26581", "", "", ""},
		{"a newer one, with a fix that Debian 12 lacks", debian, "debian", "12", map[string]model.PkgFact{"linux-image-6.12.57-amd64": pkg("6.12.57-1", "linux-signed-amd64", "6.12.57+1")},
			"", "2024-26581 2099-0010", "", "", ""},
		{"backports with the fix", debian, "debian", "12", map[string]model.PkgFact{"systemd": pkg("257.6-1~bpo12+1", "systemd", "")}, "", "2025-4598", "", "", ""},
		{"backports without the fix", debian, "debian", "12", map[string]model.PkgFact{"systemd": pkg("257.5-2~bpo12+1", "systemd", "")}, "2025-4598", "", "", "257.6-1", "comes from backports"},
		{"backports made of an update of Debian 13 with the fix", debian, "debian", "12", map[string]model.PkgFact{"openssh-server": pkg("1:10.0p1-7+deb13u1~bpo12+1", "openssh", "")}, "", "2023-48795 2024-6387 2025-61984 2099-0011", "", "", ""},
		{"backports made of an update of Debian 13 without the fix", debian, "debian", "12", map[string]model.PkgFact{"openssh-server": pkg("1:10.0p1-7~deb13u1~bpo12+1", "openssh", "")}, "2025-61984", "2023-48795 2024-6387 2099-0011", "", "1:10.0p1-7+deb13u1", "openssh-server 1:10.0p1-7~deb13u1~bpo12+1 "},
		{"a deb12 build on Debian 11, which has no rows", debian, "debian", "11", map[string]model.PkgFact{"openssh-server": pkg("1:9.2p1-2+deb12u1", "openssh", "")},
			"2023-48795 2024-6387 2099-0011", "", "", "1:9.2p1-2+deb12u2", "was built for Debian 12 and not for Debian 11"},
		{"builds of two other releases", debian, "debian", "11", map[string]model.PkgFact{"openssh-client": pkg("1:9.2p1-2+deb12u2", "openssh", ""), "openssh-server": pkg("1:10.0p1-7~deb13u1", "openssh", "")},
			"2024-6387 2025-61984 2099-0011", "2023-48795", "", "1:9.2p1-2+deb12u3", "openssh-client 1:9.2p1-2+deb12u2 was built for Debian 12"},
		{"two packages of one other release", debian, "debian", "12", map[string]model.PkgFact{"openssh-client": pkg("1:10.0p1-7~deb13u1", "openssh", ""), "openssh-server": pkg("1:10.0p1-7~deb13u1", "openssh", "")},
			"2025-61984", "2023-48795 2024-6387 2099-0011", "", "1:10.0p1-7+deb13u1", ""},
		{"a release without rows, and no mark in the version", debian, "debian", "11", map[string]model.PkgFact{"needrestart": pkg("3.7-3", "needrestart", "")}, "", "", "", "", ""},
		{"the mark of a release without rows", debian, "debian", "12", map[string]model.PkgFact{"openssh-server": pkg("1:9.7p1-3+deb14u1", "openssh", "")},
			"2099-0011", "2023-48795", "2024-6387", "", ""},
		{"a package that only Debian 13 has", debian, "debian", "12", map[string]model.PkgFact{"newtool": pkg("0.2.5-4", "newtool", "")}, "2099-0020", "", "", "0.2.5-5", "was built for Debian 13: Debian 12 does not have this package"},
		{"the same with the fix", debian, "debian", "12", map[string]model.PkgFact{"newtool": pkg("0.2.5-5", "newtool", "")}, "", "2099-0020", "", "", ""},
		{"a version of it that Debian 13 cannot have", debian, "debian", "12", map[string]model.PkgFact{"newtool": pkg("0.2.8-1", "newtool", "")}, "", "", "", "", ""},
		{"coreutils of Debian 11, about which the feed of Debian 11 is silent", old, "debian", "11", map[string]model.PkgFact{"coreutils": pkg("8.32-4", "coreutils", "")}, "", "", "", "", ""},
		{"and the one of Debian 12 there", old, "debian", "11", map[string]model.PkgFact{"coreutils": pkg("9.1-1", "coreutils", "")}, "2016-2781", "", "", "", "is a version of Debian 12"},
		{"another revision of it", old, "debian", "11", map[string]model.PkgFact{"coreutils": pkg("9.1-0.1", "coreutils", "")}, "2016-2781", "", "", "", "was built for Debian 12: Debian 11 does not have this package"},
		{"a package left over from Debian 12", debian, "debian", "13", map[string]model.PkgFact{"oldtool": pkg("1.0-1", "oldtool", "")}, "2099-0021", "", "", "", "is a version of Debian 12"},
		{"one from before its updates, which the list shows by them", debian, "debian", "13", map[string]model.PkgFact{"oldpython": pkg("3.11.2-6", "oldpython", "")}, "2099-0023", "", "", "3.11.2-6+deb12u3", "is a version of Debian 12"},
		{"an older version of it", debian, "debian", "13", map[string]model.PkgFact{"oldtool": pkg("0.9-1", "oldtool", "")}, "", "", "", "", ""},
		{"of another vendor, older than the flaw", debian, "debian", "12", map[string]model.PkgFact{"ranged": pkg("1.4-1~bookworm", "ranged", "")}, "", "2099-0022", "", "", ""},
		{"of another vendor, above the fix", debian, "debian", "12", map[string]model.PkgFact{"ranged": pkg("1.9-1~bookworm", "ranged", "")}, "", "", "2099-0022", "", `has "bookworm" in its version`},
		{"of another vendor, with the flaw", debian, "debian", "12", map[string]model.PkgFact{"ranged": pkg("1.6-1~bookworm", "ranged", "")}, "2099-0022", "", "", "1.8-1", ""},
		{"coreutils of Debian 12 kept on 13: one flaw is younger, one its release does not name", half, "debian", "13", map[string]model.PkgFact{"coreutils": pkg("9.1-1", "coreutils", "")},
			"2016-2781 2099-0040", "2024-0684", "", "9.4-1", "coreutils 9.1-1 is from Debian 12 and was kept."},
		{"pcre2 of Debian 12 with its fixes", half, "debian", "13", map[string]model.PkgFact{"libpcre2-8-0": pkg("10.42-1+deb12u2", "pcre2", "")}, "", "2025-58050 2026-86145", "", "", ""},
		{"pcre2 of Debian 12 without them", half, "debian", "13", map[string]model.PkgFact{"libpcre2-8-0": pkg("10.42-1", "pcre2", "")}, "2026-86145", "2025-58050", "", "10.46-1~deb13u2", ""},
		{"a version that Debian 12 never had", half, "debian", "13", map[string]model.PkgFact{"coreutils": pkg("9.3-1", "coreutils", "")}, "2016-2781 2024-0684 2099-0040", "", "", "9.4-1", ""},
		{"coreutils of Debian 13", half, "debian", "13", map[string]model.PkgFact{"coreutils": pkg("9.7-3", "coreutils", "")}, "", "2016-2781 2024-0684 2099-0040", "", "", ""},
		{"needrestart of 24.04 on 22.04", ubuntu, "ubuntu", "22.04", map[string]model.PkgFact{"needrestart": pkg("3.6-7ubuntu4", "needrestart", "")},
			"2024-48990 2099-0002", "", "", "3.6-7ubuntu4.3", "was published for Ubuntu 24.04 and not for Ubuntu 22.04"},
		{"a package of 24.04 that 22.04 does not have", ubuntu, "ubuntu", "22.04", map[string]model.PkgFact{"jruby": pkg("9.4.6.0+ds-1ubuntu3", "jruby", "")},
			"2024-27281", "", "", "", "is a version of Ubuntu 24.04, and the feed does not name the package for Ubuntu 22.04"},
		{"another version of it, from anywhere", ubuntu, "ubuntu", "22.04", map[string]model.PkgFact{"jruby": pkg("9.4.7.0-1", "jruby", "")}, "", "", "", "", ""},
		{"the FIPS build of openssl", ubuntu, "ubuntu", "22.04", map[string]model.PkgFact{"libssl3": pkg("3.0.2-0ubuntu1.10+Fips1", "openssl", "")}, "", "", "2099-0001", "", "belongs to the fips stream (Fips)"},
		{"an update that is newer than the feed", ubuntu, "ubuntu", "22.04", map[string]model.PkgFact{"libssl3": pkg("3.0.2-0ubuntu1.99", "openssl", "")}, "", "2099-0001", "", "", ""},
		{"openssh 10.3 of Alpine 3.24 on 3.23", alpine, "alpine", "3.23.8", map[string]model.PkgFact{"openssh-server": pkg("10.3_p1-r1", "openssh", "")},
			"2026-123158", "2023-48795", "", "10.3_p1-r2", "is newer than 10.2_p1-r2"},
		{"nginx of nginx.org", alpine, "alpine", "3.23.8", map[string]model.PkgFact{"nginx": from(model.NoVendor, pkg("1.28.0-r1", "nginx", ""))}, "", "", "2099-0003", "", "names no commit"},
		{"openssh of 9.3 on RHEL 9.2", rhel, "rhel", "9.2", map[string]model.PkgFact{"openssh-server": pkg("8.7p1-34.el9", "openssh", "")},
			"2023-48795 2099-0001", "", "", "0:8.7p1-34.el9_3.3", "is no update of 0:8.7p1-30.el9_2.3"},
		{"a build of 9.5 on RHEL 9.4 with the fix for 9.5", rhel, "rhel", "9.4", map[string]model.PkgFact{"openssh-server": pkg("8.7p1-43.el9_5.2", "openssh", "")}, "", "2023-48795 2099-0001", "", "", ""},
		{"an el10 build on RHEL 9", rhel, "rhel", "9.6", map[string]model.PkgFact{"openssh-server": pkg("9.9p1-9.el10", "openssh", "")}, "2099-0001", "", "2023-48795", "0:9.9p1-12.el10_1", "was built for Red Hat Enterprise Linux 10"},
		{"systemd of the Hyperscale group", rhel, "rhel", "10.1", map[string]model.PkgFact{"systemd-udev": from("CentOS Hyperscale SIG", pkg("257.5-1.4.hs+fb.el10", "systemd", ""))}, "", "", "2025-4598", "", "was built by CentOS Hyperscale SIG and not by Red Hat, Inc."},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := c.d.Host(hostFacts(c.distro, c.release, c.pkgs))
			agree(t, c.d, r)
			clear(r.withoutRow) // what only the newer release has a row for is not the point here
			expect(t, r, c.affected, c.clean, "")
			if got := undecided(r); got != c.unknown {
				t.Errorf("undetermined: %q, want %q", got, c.unknown)
			}
			if c.note == "" {
				return
			}
			id := "CVE-" + strings.Fields(c.affected + " " + c.unknown)[0]
			f := c.d.Finding(r, id, nil)
			contains(t, "notes of "+id, strings.Join(f.Notes, "\n"), c.note)
			if f.FixedVersion != c.fixed || c.affected != "" && (f.Verdict != model.VerdictExposed || f.MatchedRow.Fixed != c.fixed) {
				t.Errorf("%s: %s, fixed in %s, row %+v", id, f.Verdict, f.FixedVersion, f.MatchedRow)
			}
			if v := c.pkgs[f.Package].Vendor; (v != "") != slices.ContainsFunc(f.Evidence, func(e model.FactValue) bool { return e.Path == "pkg."+f.Package+".vendor" && e.Value == v }) {
				t.Errorf("%s: vendor %q, evidence %+v", id, v, f.Evidence)
			}
			if c.affected == "" && (f.Verdict != model.VerdictVersionUnknown || f.MatchedRow != nil) {
				t.Errorf("%s: %s by row %+v", id, f.Verdict, f.MatchedRow)
			}
		})
	}
}

// A machine that nobody has updated has the versions that its release came out
// with. The feed names what the release has today, so the bundles add the first
// version (pipeline/provaforge/bundles/published.py). Without it Debian's own
// liblzma5 got "version unknown" on every Debian 12 machine from before May 2025.
// Its number, 0.2, tells the same by now. That of util-linux 2.41-5 tells nothing.
func TestFirstVersionsOfARelease(t *testing.T) {
	const util = `"fixed":{"2.39.3-11":["2024-28085"]}}`
	const xz = `"fixed":{"5.2.5-2.1":["2022-1271"],"5.4.1-1":["2025-31115"],"5.4.1-1+deb12u1":["2026-34743"]},"not_affected":["2024-3094"]}`
	with := func(versions, util13 string) *Data {
		return data(nil,
			published(t, "debian", "12", "latest", `{"package":"xz-utils","published":[`+versions+`"5.4.1-1+deb12u1","5.4.1-1+deb12u2"],`+xz),
			published(t, "debian", "13", "latest", `{"package":"util-linux","published":[`+util13+`"2.41.5-0+deb13u1"],`+util,
				`{"package":"xz-utils","published":["5.8.1-1+deb13u2"],"fixed":{"5.2.5-2.1":["2022-1271"],"5.6.1+really5.4.5-1":["2024-3094"],"5.8.1-1":["2025-31115"],"5.8.1-1+deb13u1":["2026-34743"]}}`),
			published(t, "debian", "sid", "latest", `{"package":"util-linux","published":["2.42.3-1"],`+util, `{"package":"xz-utils","published":["5.8.5-2"],"fixed":{"5.2.5-2.1":["2022-1271"],"5.6.1+really5.4.5-1":["2024-3094"],"5.8.1-1":["2025-31115"],"5.8.3-1":["2026-34743"]}}`))
	}
	told, untold := with(`"5.4.1-0.2",`, `"2.41-5",`), with("", "")
	from := func(vendor string, p model.PkgFact) model.PkgFact { p.Vendor = vendor; return p }
	for _, c := range []struct {
		name, release            string
		d                        *Data
		pkg                      model.PkgFact
		affected, clean, unknown string
	}{
		{"as Debian 12 came out", "12", told, pkg("5.4.1-0.2", "xz-utils", ""), "2025-31115 2026-34743", "2022-1271 2024-3094", ""},
		{"the same, and nobody has told that version", "12", untold, pkg("5.4.1-0.2", "xz-utils", ""), "2025-31115 2026-34743", "2022-1271 2024-3094", ""},
		{"util-linux as Debian 13 came out", "13", told, pkg("2.41-5", "util-linux", ""), "", "2024-28085", ""},
		{"the same, and nobody has told that version", "13", untold, pkg("2.41-5", "util-linux", ""), "", "", "2024-28085"},
		{"a build between the first version and the one of today", "13", told, pkg("2.41.2-1", "util-linux", ""), "", "2024-28085", ""},
		{"the same, and nobody has told the first version", "13", untold, pkg("2.41.2-1", "util-linux", ""), "", "", "2024-28085"},
		{"after the first update", "12", told, pkg("5.4.1-1", "xz-utils", ""), "2026-34743", "2022-1271 2024-3094 2025-31115", ""},
		{"today", "12", told, pkg("5.4.1-1+deb12u2", "xz-utils", ""), "", "2022-1271 2024-3094 2025-31115 2026-34743", ""},
		{"a revision that Debian 12 never had", "12", told, pkg("5.4.1-0", "xz-utils", ""), "2025-31115 2026-34743", "2024-3094", "2022-1271"},
		{"a series that Debian never had", "12", told, pkg("5.3.4-1", "xz-utils", ""), "2025-31115 2026-34743", "2024-3094", "2022-1271"},
		{"the first version, from somebody else", "12", told, from("Example Corp", pkg("5.4.1-0.2", "xz-utils", "")), "2025-31115 2026-34743", "", "2022-1271 2024-3094"},
		{"kept on Debian 13, whose row for one of them names a later version", "13", told, pkg("5.4.1-0.2", "xz-utils", ""), "2025-31115 2026-34743", "2022-1271 2024-3094", ""},
	} {
		r := c.d.Host(hostFacts("debian", c.release, map[string]model.PkgFact{"liblzma5": c.pkg}))
		t.Run(c.name, func(t *testing.T) {
			agree(t, c.d, r)
			clear(r.withoutRow)
			expect(t, r, c.affected, c.clean, "")
			if got := undecided(r); got != c.unknown {
				t.Errorf("undetermined: %q, want %q", got, c.unknown)
			}
		})
	}
}

// Ubuntu has one archive for everybody and one for the subscribers of Pro. An update
// for everybody can come after a fix for subscribers. It has the higher number and
// not the fix. The versions are those of December 2026. On an Ubuntu 22.04 with all
// updates and without a subscription 129 flaws in 20 packages were called not
// affected for this reason.
func TestFixesForSubscribers(t *testing.T) {
	d := data(nil, published(t, "ubuntu", "22.04", "all",
		`{"package":"containerd-app","published":["1.7.28-0ubuntu1~22.04.1","1.7.28-0ubuntu1~22.04.1+esm1","2.2.1-0ubuntu1~22.04.2"],"fixed_subscription":{"1.7.28-0ubuntu1~22.04.1+esm1":["2024-25621"]}}`,
		`{"package":"redis","published":["5:6.0.16-1ubuntu1","5:6.0.16-1ubuntu1+esm1","5:6.0.16-1ubuntu1+esm2","5:6.0.16-1ubuntu1.2"],"fixed":{"5:6.0.16-1ubuntu1.2":["2026-81934"]},"fixed_subscription":{"5:6.0.16-1ubuntu1+esm1":["2022-24834"],"5:6.0.16-1ubuntu1+esm2":["2024-46981"]}}`))
	for _, c := range []struct{ name, build, source, affected, clean, unknown, note string }{
		{"for everybody, with a higher number", "5:6.0.16-1ubuntu1.2", "redis", "2022-24834 2024-46981", "2026-81934", "", "redis-server 5:6.0.16-1ubuntu1.2 does not carry the mark of Ubuntu Pro, and the fix is published only for its subscribers"},
		{"with a lower one", "5:6.0.16-1ubuntu1", "redis", "2022-24834 2024-46981 2026-81934", "", "", "the fixed version of redis is published only for Example Pro"},
		{"for subscribers", "5:6.0.16-1ubuntu1.2+esm1", "redis", "", "2022-24834 2024-46981 2026-81934", "", ""},
		{"for subscribers, without the last fix", "5:6.0.16-1ubuntu1+esm1", "redis", "2024-46981 2026-81934", "2022-24834", "", ""},
		{"a newer version of the software for everybody", "2.2.1-0ubuntu1~22.04.2", "containerd-app", "", "", "2024-25621", "redis-server 2.2.1-0ubuntu1~22.04.2 does not carry the mark of Ubuntu Pro, and the fixed version of Ubuntu 22.04, 1.7.28-0ubuntu1~22.04.1+esm1, is for its subscribers only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := d.Host(hostFacts("ubuntu", "22.04", map[string]model.PkgFact{"redis-server": pkg(c.build, c.source, "")}))
			agree(t, d, r)
			expect(t, r, c.affected, c.clean, "")
			if got := undecided(r); got != c.unknown {
				t.Errorf("undetermined: %q, want %q", got, c.unknown)
			}
			if c.note != "" {
				f := d.Finding(r, "CVE-"+strings.Fields(c.affected + " " + c.unknown)[0], nil)
				contains(t, "notes", strings.Join(f.Notes, "\n"), c.note)
				if c.affected != "" && f.Affected[0].InstalledIsHigher != strings.Contains(c.name, "with a higher number") {
					t.Errorf("affected %+v", f.Affected)
				}
				if c.affected != "" && (f.Affected[0].Subscription != "Example Pro" || f.FixedVersion != "5:6.0.16-1ubuntu1+esm1") {
					t.Errorf("affected %+v", f.Affected)
				}
			}
		})
	}
}

// What the rows of a release have to say about its versions.
func TestPublishedVersionsAreChecked(t *testing.T) {
	good := `{"package":"a","published":["1-1","1-2"],"fixed":{"1-2":["2099-0001"]}}`
	entry := rowsEntry("debian", "12", 1)
	for _, c := range []struct{ name, head, line, want string }{
		{"good", `"1.1","published":"latest"`, good, ""},
		{"an old file", `"1.0"`, `{"package":"a","fixed":{"1-2":["2099-0001"]}}`, ""},
		{"a new key in an old file", `"1.0"`, good, "published needs published in the header"},
		{"the header alone", `"1.0","published":"all"`, good, "in a file of version 1.1"},
		{"another word", `"1.1","published":"some"`, good, "published is all or latest"},
		{"not in order", `"1.1","published":"latest"`, `{"package":"a","published":["1-2","1-1"],"unfixed":["2099-0001"]}`, "ascending order"},
		{"twice", `"1.1","published":"latest"`, `{"package":"a","published":["1-2","1-2"],"unfixed":["2099-0001"]}`, "ascending order"},
		{"empty", `"1.1","published":"latest"`, `{"package":"a","published":[],"unfixed":["2099-0001"]}`, "empty list of versions"},
		{"no version", `"1.1","published":"latest"`, `{"package":"a","published":["1 2"],"unfixed":["2099-0001"]}`, "characters that no version has"},
		{"no statement", `"1.1","published":"latest"`, `{"package":"a","published":["1-2"]}`, "makes no statement"},
		{"the format that also has fixes of subscribers", `"1.2","published":"latest"`, good, ""},
		{"the format of something else than packages", `"1.3"`, good, "header"},
		{"another version of the format", `"1.4"`, good, "schema_version"},
	} {
		text := strings.Replace(rowsText("debian", "12", c.line), `"1.0"`, c.head, 1)
		_, err := Parse(entry, []byte(text))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// What package eval asks about the build of a single detection.
func TestKnownAndClaims(t *testing.T) {
	d := data(nil,
		parseRows(t, "rhel", "9", `{"package":"nodejs","fixed":{"0:18.1-1.el9":["2099-0001"]}}`, `{"package":"nodejs","module":"nodejs:18","fixed":{"0:18.2-1.module+el9":["2099-0001","2099-0002"]},"not_affected":["2099-0003"]}`),
		parseRows(t, "rhel", "8", `{"package":"nodejs","module":"nodejs:18","unfixed":["2099-0001"],"undetermined":["2099-0002"]}`),
		published(t, "debian", "13", "latest", `{"package":"nodejs","published":["20.1-1"],"fixed":{"20.1-1":["2099-0001"]}}`),
		published(t, "debian", "12", "all", `{"package":"nodejs","published":["18.1-1","18.2-1"],"unfixed":["2099-0001"]}`))
	say := func(id, distro, version, module string) string {
		var out []string
		for _, c := range d.Claims(id, distro, origin.Package{Name: "nodejs", Source: "nodejs", Version: version}, module) {
			out = append(out, fmt.Sprintf("%s %s %s", c.Release.Name, c.State, c.Bound))
			if c.Row == nil || c.Row.Release != c.Release.Name || c.Row.Fixed != c.Bound {
				t.Errorf("%s: row %+v for %s", id, c.Row, c.Release.Name)
			}
		}
		return strings.Join(out, ", ")
	}
	for _, c := range [][5]string{
		{"CVE-2099-0001", "rhel", "0:18.1-5.module+el9", "nodejs:18", "8 affected , 9 affected 0:18.2-1.module+el9"},
		{"CVE-2099-0001", "rhel", "0:18.1-5.el9", "", "9 not affected 0:18.1-1.el9"},
		{"CVE-2099-0002", "rhel", "0:18.3-5.module+el9", "nodejs:18", "8 undetermined , 9 not affected 0:18.2-1.module+el9"},
		{"CVE-2099-0003", "rhel", "0:18.3-5.module+el9", "nodejs:18", "9 not affected "},
		{"CVE-2099-0004", "rhel", "0:18.3-5.module+el9", "nodejs:18", ""},
		{"CVE-2099-0001", "debian", "20.1-1~bpo12+1", "", "12 affected , 13 not affected 20.1-1"},
		{"no CVE", "debian", "20.1-1", "", ""},
	} {
		if got := say(c[0], c[1], c[2], c[3]); got != c[4] {
			t.Errorf("%v: %s", c, got)
		}
	}
	known := d.Known("debian", "nodejs")
	if len(known) != 2 || known[0].Name != "12" || !known[0].All || !slices.Equal(known[0].Versions, []string{"18.1-1", "18.2-1"}) || known[1].All {
		t.Errorf("known %+v", known)
	}
	if got := d.Known("rhel", "nodejs"); len(got) != 0 {
		t.Errorf("a file that names no versions tells %+v", got)
	}
	var none *Data
	if none.Known("debian", "nodejs") != nil || none.Claims("CVE-2099-0001", "debian", origin.Package{}, "") != nil {
		t.Error("no data has something to say")
	}
}
