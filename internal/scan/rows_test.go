package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/rows"
)

var rowsTime = time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

// withRows gives a content set version rows. Keys are "distro release", with
// a "-" in front of the distro when the feed was not read in full.
func withRows(t testing.TB, set *content.Set, idx *model.Index, files map[string][]string) *content.Set {
	t.Helper()
	var loaded []rows.Loaded
	for name, lines := range files {
		name, partial := strings.CutPrefix(name, "-")
		distro, release, _ := strings.Cut(name, " ")
		complete := !partial
		e := model.Bundle{Kind: model.BundleRows, Distro: distro, Release: release, Complete: &complete, Records: len(lines),
			Feed: "test-feed", FeedTime: rowsTime, URL: "https://feed.example/{id}", Licence: "CC0-1.0"}
		e.Path = model.BundlePath(e)
		text := fmt.Sprintf(`{"kind":"rows","schema_version":"1.0","distro":%q,"release":%q,"ecosystem":"deb","package_kind":"source","feed":"test-feed","feed_time":"2026-12-23T18:00:00Z","url":"https://feed.example/{id}","licence":"CC0-1.0"}`, distro, release)
		f, err := rows.Parse(e, []byte(text+"\n"+strings.Join(lines, "\n")+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Skipped) > 0 {
			t.Fatalf("%s: %+v", name, f.Skipped)
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	set.Rows = rows.New(loaded, idx)
	return set
}

func scanOne(t *testing.T, set *content.Set, h *fakeHost, edit ...func(*Options)) model.TargetReport {
	t.Helper()
	rep := run(t, set, &lab{hosts: map[string]*fakeHost{"ssh://scan@host": h}}, []string{"ssh://scan@host"}, edit...)
	if rep.Targets[0].Error != "" {
		t.Fatal(rep.Targets[0].Error)
	}
	return rep.Targets[0]
}

func hostWith(release string, pkgs ...[3]string) *fakeHost {
	return &fakeHost{files: map[string]string{"etc/os-release": release, statusFile: dpkg(pkgs...)}}
}

const ubuntu24 = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"

// Rows without any detection.
func TestRowsAlone(t *testing.T) {
	set := withRows(t, contentSet(t), nil, map[string][]string{
		"debian 12":    {`{"package":"demo","fixed":{"2.0-1":["2099-0001","2099-0002"],"0.5-1":["2099-0003"]}}`, `{"package":"other","unfixed":["2099-0009"]}`},
		"ubuntu 24.04": {`{"package":"demo","unfixed":["2099-0004"]}`},
	})
	tr := scanOne(t, set, hostWith(debian12, [3]string{"libdemo1", "1.0-1", "demo"}))
	var ids []string
	for _, f := range tr.Findings {
		ids = append(ids, f.ID)
		if f.Kind != model.FindingRows || f.Verdict != model.VerdictExposed || f.Reviewed || f.Review != "feed data, no one approved the batch" ||
			len(f.Affected) != 1 || f.Affected[0] != (model.AffectedPackage{Source: "demo", Package: "libdemo1", InstalledVersion: "1.0-1", FixedVersion: "2.0-1"}) {
			t.Errorf("%+v", f)
		}
	}
	if strings.Join(ids, " ") != "CVE-2099-0001 CVE-2099-0002" {
		t.Errorf("findings %v", ids)
	}
	if tr.Counts.Exposed != 2 || tr.Counts.NotAffected != 1 || tr.Counts.Total() != 3 {
		t.Errorf("counts %+v", tr.Counts)
	}
	want := model.RowData{Files: []string{"rows/debian-12.jsonl.gz"}, Packages: 1, CVEsAffected: 2, CVEsNotAffected: 1, CVEsWithoutRow: 1}
	if got := *tr.RowData; got.Packages != want.Packages || got.CVEsAffected != 2 || got.CVEsNotAffected != 1 || got.CVEsWithoutRow != 1 || !slices.Equal(got.Files, want.Files) {
		t.Errorf("row data %+v", got)
	}
	if len(tr.Incomplete) != 0 {
		t.Errorf("incomplete %q", tr.Incomplete)
	}
}

// Rule 7: a single detection wins for the platforms and packages it has rows
// for, and for no others.
func TestDetectionAndRows(t *testing.T) {
	const id = "CVE-2099-0001"
	closed := map[string]string{"etc/demo.conf": "Mode closed\n"}
	set := func(files map[string][]string) *content.Set {
		return withRows(t, contentSet(t, detection(t, id, withKV("/etc/demo.conf", "space"))), nil, files)
	}
	host := func(release string, more map[string]string, pkgs ...[3]string) *fakeHost {
		h := hostWith(release, pkgs...)
		for k, v := range more {
			h.files[k] = v
		}
		return h
	}
	demoOld, demoNew := [3]string{"demo", "1.0-1", ""}, [3]string{"demo", "2.0-1", ""}
	bundled := [3]string{"bundler", "1.0-1", ""}
	for _, c := range []struct {
		name     string
		files    map[string][]string
		host     *fakeHost
		verdict  model.Verdict // "" when not listed
		kind     model.FindingKind
		packages string
		counts   model.Counts
		without  int
		note     string
	}{
		{"the detection has a row, the feed says the same package is affected",
			map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}},
			host(debian12, closed, demoOld), model.VerdictAffectedNotExposed, model.FindingDetection, "demo", model.Counts{AffectedNotExposed: 1}, 0, ""},
		{"and when the detection says it is fixed",
			map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}},
			host(debian12, closed, demoNew), "", "", "", model.Counts{NotAffected: 1}, 0, ""},
		{"another package is affected too and is more urgent",
			map[string][]string{"debian 12": {`{"package":"bundler","unfixed":["2099-0001"]}`, `{"package":"demo","unfixed":["2099-0001"]}`}},
			host(debian12, closed, demoOld, bundled), model.VerdictExposed, model.FindingRows, "bundler demo", model.Counts{Exposed: 1}, 0, "says affected_not_exposed for demo"},
		{"another package is affected and the detection is exposed",
			map[string][]string{"debian 12": {`{"package":"bundler","unfixed":["2099-0001"]}`}},
			host(debian12, map[string]string{"etc/demo.conf": "Mode open\n"}, demoOld, bundled), model.VerdictExposed, model.FindingDetection, "demo bundler", model.Counts{Exposed: 1}, 0, "more affected packages: bundler 1.0-1"},
		{"another package is affected and the detection is settled",
			map[string][]string{"debian 12": {`{"package":"bundler","unfixed":["2099-0001"]}`}},
			host(debian12, closed, demoNew, bundled), model.VerdictExposed, model.FindingRows, "bundler", model.Counts{Exposed: 1}, 0, ""},
		{"another release: the row of the feed decides",
			map[string][]string{"ubuntu 24.04": {`{"package":"demo","fixed":{"1.5-1":["2099-0001"]}}`}},
			host(ubuntu24, closed, demoOld), model.VerdictExposed, model.FindingRows, "demo", model.Counts{Exposed: 1}, 0, ""},
		{"another release and the row of the feed says fixed",
			map[string][]string{"ubuntu 24.04": {`{"package":"demo","fixed":{"1.5-1":["2099-0001"]}}`}},
			host(ubuntu24, closed, demoNew), "", "", "", model.Counts{NotAffected: 1}, 0, ""},
		{"another release and a complete feed without a row: counted, not listed",
			map[string][]string{"ubuntu 24.04": {`{"package":"vim","unfixed":["2099-0002"]}`}},
			host(ubuntu24, closed, demoOld), "", "", "", model.Counts{}, 1, ""},
		{"the same with a row for Debian in the feeds: counted once",
			map[string][]string{"ubuntu 24.04": {`{"package":"vim","unfixed":["2099-0002"]}`}, "debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}},
			host(ubuntu24, closed, demoOld), "", "", "", model.Counts{}, 1, ""},
		{"another release and a feed that was not read in full",
			map[string][]string{"-ubuntu 24.04": {`{"package":"vim","unfixed":["2099-0002"]}`}},
			host(ubuntu24, closed, demoOld), model.VerdictVersionUnknown, model.FindingDetection, "", model.Counts{VersionUnknown: 1}, 0, ""},
		{"another release and no row data for it",
			map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}},
			host(ubuntu24, closed, demoOld), model.VerdictVersionUnknown, model.FindingDetection, "", model.Counts{VersionUnknown: 1}, 0, ""},
		{"the feed leaves open what the detection decides",
			map[string][]string{"debian 12": {`{"package":"vim","unfixed":["2099-0002"]}`}, "ubuntu 24.04": {`{"package":"demo","unfixed":["2099-0001"]}`}},
			host(debian12, closed, demoOld), model.VerdictAffectedNotExposed, model.FindingDetection, "demo", model.Counts{AffectedNotExposed: 1}, 0, ""},
		{"nothing of the detection is installed",
			map[string][]string{"debian 12": {`{"package":"bundler","fixed":{"0.9-1":["2099-0001"]}}`}},
			host(debian12, closed, bundled), "", "", "", model.Counts{NotAffected: 1}, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := scanOne(t, set(c.files), c.host)
			if tr.Counts != c.counts || tr.RowData.CVEsWithoutRow != c.without {
				t.Errorf("counts %+v, %d without a row", tr.Counts, tr.RowData.CVEsWithoutRow)
			}
			f := findingOf(tr, id)
			if c.verdict == "" {
				if len(tr.Findings) != 0 {
					t.Errorf("findings %+v", tr.Findings)
				}
				return
			}
			if f == nil || len(tr.Findings) != 1 {
				t.Fatalf("findings %+v", tr.Findings)
			}
			var packages []string
			for _, p := range f.Affected {
				packages = append(packages, p.Source)
			}
			if f.Verdict != c.verdict || f.Kind != c.kind || strings.Join(packages, " ") != c.packages || f.Title != "Synthetic "+id {
				t.Errorf("verdict %s, kind %s, affected %v, title %q", f.Verdict, f.Kind, packages, f.Title)
			}
			if !strings.Contains(strings.Join(f.Notes, "\n"), c.note) {
				t.Errorf("notes %q", f.Notes)
			}
			if f.Verdict == model.VerdictExposed && f.Priority != model.LevelHigh {
				t.Errorf("priority %s", f.Priority)
			}
		})
	}
}

// A detection that fails on a target takes no row away.
func TestFailedDetectionKeepsRows(t *testing.T) {
	set := withRows(t, contentSet(t, detection(t, "CVE-2099-0001")), nil, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}})
	set.Detections[0].Exposure = &model.Condition{Expr: "no such thing("}
	rep := run(t, set, &lab{hosts: map[string]*fakeHost{"ssh://scan@host": debianHost("1.0-1", nil)}}, []string{"ssh://scan@host"})
	tr := rep.Targets[0]
	if len(tr.DetectionsFailed) != 1 || len(tr.Findings) != 1 || tr.Findings[0].Kind != model.FindingRows {
		t.Errorf("failed %+v, findings %+v", tr.DetectionsFailed, tr.Findings)
	}
}

// Every report says for every host what its version checks do not cover.
func TestIncompleteIsSaid(t *testing.T) {
	plain := contentSet(t, detection(t, "PROVASET-TEST-0001"))
	tr := scanOne(t, plain, debianHost("2.0-1", nil))
	if len(tr.Incomplete) != 1 || !strings.Contains(tr.Incomplete[0], "no row data for debian 12") || len(tr.RowData.Files) != 0 {
		t.Errorf("content without bundles: %q, %+v", tr.Incomplete, tr.RowData)
	}
	rocky := hostWith("ID=\"rocky\"\nVERSION_ID=\"9.4\"\n", [3]string{"demo", "1.0-1", ""})
	tr = scanOne(t, withRows(t, plain, nil, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}}), rocky)
	if len(tr.Incomplete) != 1 || !strings.Contains(tr.Incomplete[0], "no row data for rocky 9.4") {
		t.Errorf("a release without rows: %q", tr.Incomplete)
	}
}

func TestPlatformEOL(t *testing.T) {
	idx := &model.Index{Platforms: []model.PlatformSupport{{Distro: "debian", Release: "12", EndOfSupport: "2028-06-30", URL: "https://www.debian.org/releases/"}}}
	set := withRows(t, contentSet(t), idx, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}})
	at := func(year int) func(*Options) {
		return func(o *Options) { o.Now = func() time.Time { return time.Date(year, 7, 1, 0, 0, 0, 0, time.UTC) } }
	}
	if tr := scanOne(t, set, debianHost("1.0-1", nil), at(2027)); findingOf(tr, "PLATFORM-EOL") != nil || len(tr.Incomplete) != 0 {
		t.Errorf("a supported release: %+v %q", tr.Findings, tr.Incomplete)
	}
	tr := scanOne(t, set, debianHost("1.0-1", nil), at(2028))
	f := findingOf(tr, "PLATFORM-EOL")
	if f == nil || f.Kind != model.FindingPlatform || f.Basis != model.BasisPlatformEOL || tr.Counts.Exposed != 2 {
		t.Fatalf("finding %+v, counts %+v", f, tr.Counts)
	}
	if len(tr.Incomplete) != 1 || !strings.Contains(tr.Incomplete[0], "debian 12 has had no security fixes since 2028-06-30") {
		t.Errorf("incomplete %q", tr.Incomplete)
	}
	// The table is enough: no rows, no detections.
	set = contentSet(t)
	set.Rows = rows.New(nil, idx)
	if tr := scanOne(t, set, debianHost("1.0-1", nil), at(2030)); findingOf(tr, "PLATFORM-EOL") == nil || len(tr.Incomplete) != 2 {
		t.Errorf("without rows: %+v %q", tr.Findings, tr.Incomplete)
	}
}

// The kernel fact is read when rows name a kernel and one is installed.
func TestKernelIsAskedFor(t *testing.T) {
	image := [3]string{"linux-image-6.1.0-13-amd64", "6.1.55-1", "linux-signed-amd64 (6.1.55+1)"}
	line := map[string][]string{"debian 12": {`{"package":"linux","fixed":{"6.1.76-1":["2099-0001"]}}`}}
	asked := func(tr model.TargetReport) bool {
		return slices.ContainsFunc(tr.Unknown, func(u model.UnknownFact) bool { return strings.HasPrefix(u.Path, "kernel") }) || slices.Contains(tr.FactsSummary.Facts, "kernel")
	}
	host := hostWith(debian12, image)
	host.offline = true
	tr := scanOne(t, withRows(t, contentSet(t), nil, line), host)
	if f := findingOf(tr, "CVE-2099-0001"); f == nil || f.Affected[0].Source != "linux" || !strings.Contains(strings.Join(f.Notes, " "), "not known whether") {
		t.Errorf("finding %+v", f)
	}
	if !asked(tr) {
		t.Errorf("the kernel fact was not asked for: %+v", tr.Unknown)
	}
	if tr := scanOne(t, withRows(t, contentSet(t), nil, line), hostWith(debian12, [3]string{"linux-libc-dev", "6.1.55-1", "linux"})); asked(tr) || len(tr.Findings) != 0 {
		t.Errorf("a container without a kernel: %+v, findings %+v", tr.Unknown, tr.Findings)
	}
	if tr := scanOne(t, contentSet(t, detection(t, "PROVASET-TEST-0001")), hostWith(debian12, image)); asked(tr) {
		t.Errorf("nothing names a kernel: %+v", tr.Unknown)
	}
}

// A detection with a row for one module stream says nothing about another
// one, and the feed data does.
func TestDecidedByModuleStream(t *testing.T) {
	det := &model.Detection{ID: "CVE-2099-0001", Applicability: model.ApplicabilityRows{Rows: []model.Row{
		{Ecosystem: model.EcosystemRPM, Distro: "rhel", Release: "9", Package: "nodejs", PackageKind: model.PackageSource, Module: "nodejs:18"},
		{Ecosystem: model.EcosystemRPM, Distro: "rhel", Release: "9", Package: "openssl-libs", PackageKind: model.PackageBinary},
		{Ecosystem: model.EcosystemRPM, Distro: "rhel", Release: "8", Package: "bash", PackageKind: model.PackageSource},
	}}}
	for module, want := range map[string]string{"nodejs:18": "nodejs openssl", "nodejs:20": "openssl", "": "openssl"} {
		r := results{facts: &model.Facts{OS: &model.OSFact{ID: "rhel", VersionID: "9.4"}, Pkg: map[string]model.PkgFact{
			"npm": {Version: "1", Source: "nodejs", Module: module}, "openssl-libs": {Version: "1", Source: "openssl"}, "bash": {Version: "1"}}}}
		var got []string
		for name := range r.decidedBy(det) {
			got = append(got, name)
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("stream %q: %v, want %s", module, got, want)
		}
	}
}

// A CVE the feed has not decided about, next to a detection for the same CVE.
func TestUndeterminedRowsAndDetections(t *testing.T) {
	const id = "CVE-2099-0001"
	files := map[string][]string{"debian 12": {`{"package":"demo","undetermined":["2099-0001"]}`, `{"package":"pam","undetermined":["2099-0001"]}`}}
	pam, demoOld, demoNew := [3]string{"libpam0g", "1.5-1", "pam"}, [3]string{"demo", "1.0-1", ""}, [3]string{"demo", "2.0-1", ""}
	for _, c := range []struct {
		name    string
		release string
		files   map[string][]string
		pkgs    [][3]string
		verdict model.Verdict
		kind    model.FindingKind
		counts  model.Counts
		note    string
	}{
		{"nothing the detection knows is installed", debian12, files, [][3]string{pam}, model.VerdictVersionUnknown, model.FindingRows, model.Counts{VersionUnknown: 1}, "no answer about pam"},
		{"the detection says fixed for its own package", debian12, files, [][3]string{pam, demoNew}, model.VerdictVersionUnknown, model.FindingRows, model.Counts{VersionUnknown: 1}, "no answer about pam"},
		{"the detection has an answer and the feed has none", debian12, files, [][3]string{demoNew}, "", "", model.Counts{NotAffected: 1}, ""},
		{"the detection says exposed", debian12, files, [][3]string{pam, demoOld}, model.VerdictExposed, model.FindingDetection, model.Counts{Exposed: 1}, "no answer about pam"},
		{"no row of the detection for this release", ubuntu24, map[string][]string{"ubuntu 24.04": files["debian 12"]}, [][3]string{demoOld}, model.VerdictVersionUnknown, model.FindingRows, model.Counts{VersionUnknown: 1}, "no answer about demo"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := hostWith(c.release, c.pkgs...)
			h.files["etc/demo.conf"] = "Mode open\n"
			set := withRows(t, contentSet(t, detection(t, id, withKV("/etc/demo.conf", "space"))), nil, c.files)
			tr := scanOne(t, set, h)
			f := findingOf(tr, id)
			if c.verdict == "" {
				if f != nil {
					t.Errorf("listed: %+v", f)
				}
			} else if f == nil || f.Verdict != c.verdict || f.Kind != c.kind || !strings.Contains(strings.Join(f.Notes, "\n"), c.note) {
				t.Errorf("finding %+v", f)
			} else if f.Title == id {
				t.Error("the title of the detection is lost")
			}
			if tr.Counts != c.counts {
				t.Errorf("counts %+v, want %+v", tr.Counts, c.counts)
			}
		})
	}
}
