package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/rows"
)

var rowsTime = time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

// withRows gives a content set version rows. Keys are "distro release", with
// a "-" in front of the distro when the feed was not read in full.
func withRows(t testing.TB, set *content.Set, idx *model.Index, files map[string][]string) *content.Set {
	t.Helper()
	set.Rows = rows.New(packageFiles(t, files), idx)
	return set
}

func packageFiles(t testing.TB, files map[string][]string) (loaded []rows.Loaded) {
	t.Helper()
	for name, lines := range files {
		name, partial := strings.CutPrefix(name, "-")
		distro, release, _ := strings.Cut(name, " ")
		complete := !partial
		e := model.Bundle{Kind: model.BundleRows, Distro: distro, Release: release, Complete: &complete, Records: len(lines),
			Feed: "test-feed", FeedTime: rowsTime, URL: "https://feed.example/{id}", Licence: "CC0-1.0"}
		e.Path = model.BundlePath(e)
		eco := model.EcosystemDeb
		if distro == "rhel" {
			eco = model.EcosystemRPM
		}
		text := fmt.Sprintf(`{"kind":"rows","schema_version":"1.0","distro":%q,"release":%q,"ecosystem":%q,"package_kind":"source","feed":"test-feed","feed_time":"2026-12-23T18:00:00Z","url":"https://feed.example/{id}","licence":"CC0-1.0"}`, distro, release, eco)
		f, err := rows.Parse(e, []byte(text+"\n"+strings.Join(lines, "\n")+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Skipped) > 0 {
			t.Fatalf("%s: %+v", name, f.Skipped)
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	return loaded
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
			len(f.Affected) != 1 || f.Affected[0] != (model.AffectedPackage{Source: "demo", Package: "libdemo1", Ecosystem: model.EcosystemDeb, InstalledVersion: "1.0-1", FixedVersion: "2.0-1"}) {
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
	if len(others(tr)) != 0 {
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
		{"the detection says it is fixed, and the feed says that there is no fix",
			map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}},
			host(debian12, closed, demoNew), model.VerdictVersionUnknown, model.FindingDetection, "", model.Counts{VersionUnknown: 1}, 0, "is fixed in demo 2.0-1, and the feed test-feed names no fixed version"},
		{"a second fix that only the feed knows",
			map[string][]string{"debian 12": {`{"package":"demo","fixed":{"2.0-2":["2099-0001"]}}`}},
			host(debian12, closed, demoNew), model.VerdictVersionUnknown, model.FindingDetection, "", model.Counts{VersionUnknown: 1}, 0,
			"the detection says that CVE-2099-0001 is fixed in demo 2.0-1, and the feed test-feed says that it is fixed in 2.0-2. One of the two is outdated: demo 2.0-1 is installed"},
		{"the feed knows an earlier fix",
			map[string][]string{"debian 12": {`{"package":"demo","fixed":{"1.9-1":["2099-0001"]}}`}},
			host(debian12, closed, demoNew), "", "", "", model.Counts{NotAffected: 1}, 0, ""},
		{"a higher fix in another release",
			map[string][]string{"debian 12": {`{"package":"demo","fixed":{"2.0-1":["2099-0001"]}}`}, "debian 13": {`{"package":"demo","fixed":{"2.0-3":["2099-0001"]}}`}},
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
	if len(others(tr)) != 1 || !strings.Contains(tr.Incomplete[0], "no version data for debian 12") || len(tr.RowData.Files) != 0 {
		t.Errorf("content without bundles: %q, %+v", tr.Incomplete, tr.RowData)
	}
	rocky := hostWith("ID=\"rocky\"\nVERSION_ID=\"9.4\"\n", [3]string{"demo", "1.0-1", ""})
	tr = scanOne(t, withRows(t, plain, nil, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}}), rocky)
	if len(others(tr)) != 1 || !strings.Contains(tr.Incomplete[0], "no version data for rocky 9.4") {
		t.Errorf("a release without rows: %q", tr.Incomplete)
	}
}

func TestPlatformEOL(t *testing.T) {
	idx := &model.Index{Platforms: []model.PlatformSupport{{Distro: "debian", Release: "12", EndOfSupport: "2028-06-30", URL: "https://www.debian.org/releases/"}}}
	set := withRows(t, contentSet(t), idx, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0001"]}`}})
	at := func(year int) func(*Options) {
		return func(o *Options) { o.Now = func() time.Time { return time.Date(year, 7, 1, 0, 0, 0, 0, time.UTC) } }
	}
	if tr := scanOne(t, set, debianHost("1.0-1", nil), at(2027)); findingOf(tr, "PLATFORM-EOL") != nil || len(others(tr)) != 0 {
		t.Errorf("a supported release: %+v %q", tr.Findings, tr.Incomplete)
	}
	tr := scanOne(t, set, debianHost("1.0-1", nil), at(2028))
	f := findingOf(tr, "PLATFORM-EOL")
	if f == nil || f.Kind != model.FindingPlatform || f.Basis != model.BasisPlatformEOL || tr.Counts.Exposed != 2 {
		t.Fatalf("finding %+v, counts %+v", f, tr.Counts)
	}
	if len(others(tr)) != 1 || !strings.Contains(tr.Incomplete[0], "debian 12 has had no security fixes for everybody since 2028-06-30") {
		t.Errorf("incomplete %q", tr.Incomplete)
	}
	// The table is enough: no rows, no detections.
	set = contentSet(t)
	set.Rows = rows.New(nil, idx)
	if tr := scanOne(t, set, debianHost("1.0-1", nil), at(2030)); findingOf(tr, "PLATFORM-EOL") == nil || len(others(tr)) != 2 {
		t.Errorf("without rows: %+v %q", tr.Findings, tr.Incomplete)
	}
}

// Ubuntu 20.04 has rows after its end, and they name what only subscribers of Ubuntu Pro get. The report
// said that later flaws are not in the feeds, above a list of them.
func TestRowsAfterTheEndOfARelease(t *testing.T) {
	idx := &model.Index{Platforms: []model.PlatformSupport{{Distro: "ubuntu", Release: "20.04", EndOfSupport: "2025-05-31", URL: "https://ubuntu.com/about/release-cycle"}}}
	host := hostWith("ID=ubuntu\nVERSION_ID=\"20.04\"\n", [3]string{"sudo", "1.8.31-1ubuntu1.5", "sudo"})
	for _, c := range []struct {
		files map[string][]string
		want  string
	}{
		{map[string][]string{"ubuntu 20.04": {`{"package":"sudo","unfixed":["2026-155918"]}`}}, ": repairs of later flaws are for subscribers of Ubuntu Pro alone"},
		{map[string][]string{"ubuntu 24.04": {`{"package":"sudo","unfixed":["2026-155918"]}`}}, ": later flaws are not in the feeds"},
	} {
		tr := scanOne(t, withRows(t, contentSet(t), idx, c.files), host, func(o *Options) { o.Now = func() time.Time { return time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC) } })
		if !slices.Contains(tr.Incomplete, "ubuntu 20.04 has had no security fixes for everybody since 2025-05-31"+c.want) {
			t.Errorf("incomplete %q", tr.Incomplete)
		}
		if (findingOf(tr, "CVE-2026-155918") != nil) != strings.Contains(c.want, "subscribers") || findingOf(tr, "PLATFORM-EOL") == nil {
			t.Errorf("findings %+v", tr.Findings)
		}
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
	// A machine with a kernel that somebody has built looks the same by its packages. Its modules tell.
	built := hostWith(debian12, [3]string{"linux-libc-dev", "6.1.55-1", "linux"})
	built.files["/proc/sys/kernel/osrelease"], built.files["/proc/sys/kernel/version"], built.files["/lib/modules/6.9.1-custom/modules.dep"] = "6.9.1-custom\n", "#1 SMP\n", "x"
	if tr := scanOne(t, withRows(t, contentSet(t), nil, line), built); !asked(tr) || len(tr.RowData.NotChecked) != 1 || !strings.Contains(strings.Join(tr.Incomplete, " "), "the kernel that runs was not checked") {
		t.Errorf("a kernel without a package: %+v, %+v, %q", tr.Unknown, tr.RowData, tr.Incomplete)
	}
	if tr := scanOne(t, contentSet(t, detection(t, "PROVASET-TEST-0001")), hostWith(debian12, image)); asked(tr) {
		t.Errorf("nothing names a kernel: %+v", tr.Unknown)
	}
}

// A detection answers for the packages it can compare. A row that is set aside
// takes nothing away from the feed, and the feed answers what the detection
// leaves open. The case is libxml2 2.9.13-6.el9_5 on a host that calls itself
// 9.4: a row for 9.4 says nothing about it, and the feed has one for 9.
func TestRowsThatAreSetAside(t *testing.T) {
	const id = "CVE-2099-0001"
	rhel := func(release, pkg, module, fixed string) model.Row {
		return model.Row{ID: "rhel-" + release + "-" + module, Ecosystem: model.EcosystemRPM, Distro: "rhel", Release: release, Package: pkg, PackageKind: model.PackageSource,
			Module: module, Fixed: fixed, Status: model.StatusFixed}
	}
	lib := func(v string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"libxml2": {Version: v, Source: "libxml2", Manager: model.ManagerRPM}}
	}
	node := func(v, module string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"nodejs": {Version: v, Source: "nodejs", Module: module, Manager: model.ManagerRPM}}
	}
	minor := rhel("9.4", "libxml2", "", "0:2.9.13-9.el9_4")
	feed := map[string][]string{"rhel 9": {`{"package":"libxml2","fixed":{"0:2.9.13-6.el9_5.2":["2099-0001"]}}`, `{"package":"nodejs","module":"nodejs:20","fixed":{"1:20.16.0-1.module+el9.4.0+1+1":["2099-0001"]}}`}}
	for _, c := range []struct {
		name  string
		row   model.Row
		files map[string][]string
		pkgs  map[string]model.PkgFact
		want  model.Verdict // "" when not listed
		kind  model.FindingKind
		count model.Counts
	}{
		{"the feed says affected", minor, feed, lib("2.9.13-6.el9_5"), model.VerdictExposed, model.FindingDetection, model.Counts{Exposed: 1}},
		{"the feed says fixed", minor, feed, lib("2.9.13-6.el9_5.2"), "", "", model.Counts{NotAffected: 1}},
		{"the feed says nothing", minor, map[string][]string{"rhel 9": {`{"package":"vim","unfixed":["2099-0002"]}`}}, lib("2.9.13-6.el9_5"), model.VerdictVersionUnknown, model.FindingDetection, model.Counts{VersionUnknown: 1}},
		{"the feed says something about another package", minor, map[string][]string{"rhel 9": {`{"package":"nodejs","not_affected":["2099-0001"]}`}},
			map[string]model.PkgFact{"libxml2": lib("2.9.13-6.el9_5")["libxml2"], "nodejs": node("1:22-1.el9", "")["nodejs"]}, model.VerdictVersionUnknown, model.FindingDetection, model.Counts{VersionUnknown: 1}},
		{"a build of the release itself", minor, feed, lib("2.9.13-9.el9_4"), "", "", model.Counts{NotAffected: 1}},
		{"another module stream, affected in the feed", rhel("9", "nodejs", "nodejs:18", "1:18.20.4-1.module+el9.4.0+1+1"), feed, node("1:20.15.1-1.module+el9.4.0+1+1", "nodejs:20"), model.VerdictExposed, model.FindingRows, model.Counts{Exposed: 1}},
		{"another module stream, fixed in the feed", rhel("9", "nodejs", "nodejs:18", "1:18.20.4-1.module+el9.4.0+1+1"), feed, node("1:20.16.0-1.module+el9.4.0+1+1", "nodejs:20"), "", "", model.Counts{NotAffected: 1}},
	} {
		facts := &model.Facts{OS: &model.OSFact{ID: "rhel", VersionID: "9.4"}, Pkg: c.pkgs}
		det := &model.Detection{ID: id, Title: "t", Severity: model.Severity{Label: model.LevelHigh}, Applicability: model.ApplicabilityRows{Rows: []model.Row{c.row}}}
		data := withRows(t, &content.Set{}, nil, c.files).Rows
		opts := eval.Options{Feeds: data}
		f, err := eval.Evaluate(det, facts, opts)
		if err != nil {
			t.Fatal(err)
		}
		r := newResults(data, facts)
		r.answer(det, f, eval.Decides(det, facts, opts))
		var tr model.TargetReport
		r.finish(&tr, rowsTime)
		got := findingOf(tr, id)
		if tr.Counts != c.count || (got == nil) != (c.want == "") || got != nil && (got.Verdict != c.want || got.Kind != c.kind) {
			t.Errorf("%s: counts %+v, %d without a row, finding %+v", c.name, tr.Counts, tr.RowData.CVEsWithoutRow, got)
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

// One check for several CVEs. The real case is CVE-2022-41741, which answers
// for CVE-2022-41742 too: with the module switched off the first one was "not
// exposed" and the row of the feed called the second one "exposed".
func TestAliasesOutrankRows(t *testing.T) {
	const id, alias, third = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"
	aliases := func(names ...string) detOpt { return func(doc map[string]any) { doc["aliases"] = names } }
	open, closed := "Mode open\n", "Mode closed\n"
	files := map[string][]string{"debian 12": {
		`{"package":"bundler","unfixed":["2099-0002"]}`,
		`{"package":"demo","fixed":{"2.0-1":["2099-0001","2099-0002","2099-0003"]}}`,
		`{"package":"pam","undetermined":["2099-0002"]}`}}
	demoOld, demoNew := [3]string{"demo", "1.0-1", ""}, [3]string{"demo", "2.0-1", ""}
	bundled, pam := [3]string{"bundler", "1.0-1", ""}, [3]string{"libpam0g", "1.5-1", "pam"}
	both := [][]byte{detection(t, id, withKV("/etc/demo.conf", "space"), aliases(alias, "nickname"))}
	for _, c := range []struct {
		name  string
		dets  [][]byte
		conf  string
		pkgs  [][3]string
		want  string // finding ids with their verdict
		count model.Counts
	}{
		{"switched off", both, closed, [][3]string{demoOld}, id + " affected_not_exposed, " + third + " exposed", model.Counts{AffectedNotExposed: 1, Exposed: 1}},
		{"switched on", both, open, [][3]string{demoOld}, id + " exposed, " + third + " exposed", model.Counts{Exposed: 2}},
		{"fixed", both, open, [][3]string{demoNew}, "", model.Counts{NotAffected: 2}},
		{"another package has the second flaw", both, closed, [][3]string{demoOld, bundled}, id + " affected_not_exposed, " + alias + " exposed, " + third + " exposed", model.Counts{AffectedNotExposed: 1, Exposed: 2}},
		{"nobody knows about another package", both, closed, [][3]string{demoOld, pam}, id + " affected_not_exposed, " + alias + " version_unknown, " + third + " exposed", model.Counts{AffectedNotExposed: 1, VersionUnknown: 1, Exposed: 1}},
		{"the product of the check is not installed", both, closed, [][3]string{bundled}, alias + " exposed", model.Counts{Exposed: 1, NotApplicable: 1}},
		{"the second CVE has a check of its own for another product", append(both, detection(t, alias, forPackage("bundler"))), closed, [][3]string{demoOld, bundled},
			id + " affected_not_exposed, " + alias + " exposed, " + third + " exposed", model.Counts{AffectedNotExposed: 1, Exposed: 2}},
		{"the same, and that one is fixed, which the feed does not know", append(both, detection(t, alias, forPackage("bundler"))), closed, [][3]string{demoOld, {"bundler", "2.0-1", ""}},
			id + " affected_not_exposed, " + alias + " version_unknown, " + third + " exposed", model.Counts{AffectedNotExposed: 1, VersionUnknown: 1, Exposed: 1}},
		{"a check without a CVE of its own", [][]byte{detection(t, "CHK-2099-0001", withKV("/etc/demo.conf", "space"), aliases(alias))}, closed, [][3]string{demoOld},
			"CHK-2099-0001 affected_not_exposed, " + id + " exposed, " + third + " exposed", model.Counts{AffectedNotExposed: 1, Exposed: 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := hostWith(debian12, c.pkgs...)
			h.files["etc/demo.conf"] = c.conf
			tr := scanOne(t, withRows(t, contentSet(t, c.dets...), nil, files), h)
			var got []string
			for _, f := range tr.Findings {
				got = append(got, f.ID+" "+string(f.Verdict))
				if f.ID == id && f.Kind == model.FindingDetection && !slices.Equal(f.Aliases, []string{alias}) {
					t.Errorf("%s answers for %v", f.ID, f.Aliases)
				}
				if f.ID == alias && f.Kind == model.FindingRows && slices.ContainsFunc(f.Affected, func(p model.AffectedPackage) bool { return p.Source == "demo" }) {
					t.Errorf("the row of the feed speaks for the package of the check: %+v", f.Affected)
				}
			}
			if strings.Join(got, ", ") != c.want || tr.Counts != c.count {
				t.Errorf("findings %s, counts %+v", strings.Join(got, ", "), tr.Counts)
			}
		})
	}
}

// Three ways to take something back. The machine has the flaw in every case.
func TestTakingBack(t *testing.T) {
	const id, alias = "CVE-2099-0001", "CVE-2099-0002"
	files := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"2.0-1":["2099-0001","2099-0002"]}}`}}
	check := detection(t, id, withKV("/etc/demo.conf", "space"), func(doc map[string]any) { doc["aliases"] = []string{alias} })
	for _, c := range []struct {
		name string
		dets [][]byte
		idx  *model.Index
		want string
	}{
		{"nothing", [][]byte{check}, nil, id + " affected_not_exposed"},
		// The loader leaves a revoked detection out (package content).
		{"the check", nil, &model.Index{Revoked: []string{id}}, id + " exposed, " + alias + " exposed"},
		{"the id", nil, &model.Index{Revoked: []string{id}, Withdrawn: []model.Withdrawn{{ID: id, Reason: "rejected"}}}, alias + " exposed"},
		{"one row", nil, &model.Index{Revoked: []string{id}, RevokedRows: []model.RevokedRow{{ID: id, Distro: "debian", Release: "12", Package: "demo"}}}, alias + " exposed"},
	} {
		h := hostWith(debian12, [3]string{"demo", "1.0-1", ""})
		h.files["etc/demo.conf"] = "Mode closed\n"
		var got []string
		for _, f := range scanOne(t, withRows(t, contentSet(t, c.dets...), c.idx, files), h).Findings {
			got = append(got, f.ID+" "+string(f.Verdict))
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s taken back: %s, want %s", c.name, strings.Join(got, ", "), c.want)
		}
	}
}
