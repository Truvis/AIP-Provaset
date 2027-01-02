package report

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/spectest"
)

func rowFinding(id string, priority model.Level, kev bool, affected ...model.AffectedPackage) model.Finding {
	f := model.Finding{
		ID: id, Kind: model.FindingRows, Title: "Synthetic " + id, Verdict: model.VerdictExposed, Basis: model.BasisUnconditional,
		Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: priority}, Priority: priority, Tier: model.TierT2, KEV: kev,
		Review: "feed data, no one approved the batch", Affected: affected,
		MatchedRow: &model.Row{ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: affected[0].Source,
			PackageKind: model.PackageSource, Status: model.StatusUnfixed, Source: model.RowSource{Name: "test-feed", URL: "https://feed.example/", Licence: "CC0-1.0"}},
	}
	f.Normalize()
	return f
}

func affected(source, installed, fixed string) model.AffectedPackage {
	return model.AffectedPackage{Source: source, Package: "lib" + source, InstalledVersion: installed, FixedVersion: fixed}
}

func TestUpdates(t *testing.T) {
	sub := affected("brotli", "1.0-1", "1.0-1+esm1")
	sub.Subscription = "Example Pro"
	module := affected("nodejs", "18-1", "18-2")
	module.Module = "nodejs:18"
	settled := rowFinding("CVE-2099-0099", model.LevelCritical, false, affected("openssl", "3.0.9-1", "9-1"))
	settled.Verdict = model.VerdictVersionUnknown
	findings := []model.Finding{
		// 3.0.10 is above 3.0.9, although it is not above it as text.
		rowFinding("CVE-2099-0001", model.LevelLow, false, affected("openssl", "3.0.1-1", "3.0.9-1")),
		rowFinding("CVE-2099-0002", model.LevelMedium, true, affected("openssl", "3.0.1-1", "3.0.10-1")),
		rowFinding("CVE-2099-0003", model.LevelHigh, false, affected("openssl", "3.0.1-1", "")),
		rowFinding("CVE-2099-0004", model.LevelCritical, false, affected("zlib", "1-1", "1-2"), affected("openssl", "3.0.1-1", "3.0.2-1")),
		rowFinding("CVE-2099-0005", model.LevelHigh, false, sub),
		// One package twice in a finding, as two rows of a detection give it.
		rowFinding("CVE-2099-0006", model.LevelUnknown, false, module, module),
		settled,
	}
	var got []string
	for _, u := range Updates(findings) {
		var ids []string
		for _, f := range u.Findings {
			ids = append(ids, strings.TrimPrefix(f.ID, "CVE-2099-000")+"="+u.Fixed(f))
		}
		got = append(got, fmt.Sprintf("%s %s%s %s>%s %s kev%d [%s]", u.Class, u.Source, u.Module, u.InstalledVersion, u.FixedVersion, u.Priority, u.Exploited, strings.Join(ids, " ")))
	}
	want := []string{
		"update openssl 3.0.1-1>3.0.10-1 critical kev1 [4=3.0.2-1 2=3.0.10-1 1=3.0.9-1]",
		"update zlib 1-1>1-2 critical kev0 [4=1-2]",
		"update nodejsnodejs:18 18-1>18-2 unknown kev0 [6=18-2]",
		"subscription brotli 1.0-1>1.0-1+esm1 high kev0 [5=1.0-1+esm1]",
		"none openssl 3.0.1-1> high kev0 [3=]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if Updates(nil) != nil {
		t.Error("groups without findings")
	}
}

// No update leads from an installed version to a lower one. Ubuntu has a later build for
// subscribers, whose number is not known here.
func TestFixesBelowTheInstalledVersion(t *testing.T) {
	sub := func(source, installed, fixed string, higher bool) model.AffectedPackage {
		a := affected(source, installed, fixed)
		a.Subscription, a.InstalledIsHigher = "Ubuntu Pro", higher
		return a
	}
	findings := []model.Finding{
		rowFinding("CVE-2099-0001", model.LevelHigh, false, sub("netty", "1:4.1.48-4+deb11u2ubuntu0.2", "1:4.1.48-4+deb11u2ubuntu0.1+esm3", true)),
		// One of the fixes came for subscribers of the installed version.
		rowFinding("CVE-2099-0002", model.LevelLow, false, sub("etcd", "3.3.25-7ubuntu0.2", "3.3.25-7ubuntu0.1+esm1", true)),
		rowFinding("CVE-2099-0003", model.LevelLow, false, sub("etcd", "3.3.25-7ubuntu0.2", "3.3.25-7ubuntu0.2+esm3", false)),
		rowFinding("CVE-2099-0004", model.LevelLow, false, sub("etcd", "3.3.25-7ubuntu0.2", "3.3.25-7ubuntu0.1+esm2", true)),
	}
	var b strings.Builder
	if err := WriteTable(&b, rowsReport(findings...)); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"netty    1:4.1.48-4+deb11u2ubuntu0.2  newest build of Ubuntu Pro  1", "etcd     3.3.25-7ubuntu0.2            3.3.25-7ubuntu0.2+esm3      3", "Its number says nothing."} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is not in\n%s", want, out)
		}
	}
	if strings.Contains(out, "ubuntu0.1+esm3") {
		t.Errorf("a target below the installed version:\n%s", out)
	}
	b.Reset()
	if err := WriteTable(&b, rowsReport(findings[2])); err != nil || strings.Contains(b.String(), "says nothing") {
		t.Errorf("%v: a remark without a reason", err)
	}
}

func rowsReport(findings ...model.Finding) *model.Report {
	r := &model.Report{ScannerVersion: "0.2.0", GeneratedAt: time.Unix(0, 0).UTC(), Content: model.ContentInfo{Verified: true, ContentVersion: 1},
		Targets: []model.TargetReport{{Target: "local:", Transport: model.TransportLocal, Findings: findings,
			RowData: &model.RowData{Files: []string{"rows/debian-12.jsonl.gz"}}}}}
	r.Normalize()
	r.Tally()
	return r
}

// Thousands of CVEs are one line per update, and --all lists every one.
func TestTableGroupsByUpdate(t *testing.T) {
	var findings []model.Finding
	for i := range 3000 {
		findings = append(findings, rowFinding(fmt.Sprintf("CVE-2099-%d", 10000+i), model.LevelMedium, i == 7, affected("linux", "6.1.55-1", fmt.Sprintf("6.1.%d-1", 60+i%100))))
	}
	r := rowsReport(findings...)
	out := render(t, r)
	if n := strings.Count(out, "\n"); n > 40 {
		t.Errorf("the table has %d lines for one update", n)
	}
	for _, want := range []string{"1 update would end 3000 findings", "medium    linux    6.1.55-1   6.1.159-1  3000      1", "--all"} {
		if !strings.Contains(out, want) {
			t.Errorf("the table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CVE-2099-10000") {
		t.Error("the short table lists a CVE")
	}
	var all bytes.Buffer
	if err := WriteTableWith(&all, r, TableOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if strings.Count(all.String(), " "+f.ID+" ") != 1 {
			t.Fatalf("--all does not list %s once", f.ID)
		}
	}
	if !strings.Contains(all.String(), "medium    CVE-2099-10007  6.1.67-1   KEV  Synthetic CVE-2099-10007") {
		t.Error("--all lacks the line of the exploited CVE")
	}
}

// Text of a host or a feed cannot leave its line or drive the terminal.
func TestTableWithHostileRows(t *testing.T) {
	const bad = "x\x1b[2J\u202e\nWARNING: y"
	f := rowFinding("CVE-2099-0001", model.LevelHigh, false, model.AffectedPackage{Source: bad, Module: bad, Package: bad, InstalledVersion: bad, FixedVersion: bad, Subscription: bad})
	f.Title, f.Review = bad, bad
	r := rowsReport(f)
	r.Targets[0].Incomplete = []string{bad}
	r.Targets[0].RowData.NotChecked = []model.NotChecked{{Package: bad, Reason: bad}}
	r.Targets[0].RowData.Files = []string{bad}
	r.Content.Bundles = []model.BundleInfo{
		{Path: bad, Kind: model.BundleRows, Status: model.BundleLastGood, Reason: bad, Skipped: []model.SkippedLine{{Line: 2, Name: bad, Reason: bad}}},
		{Path: bad, Kind: model.BundleRows, Status: model.BundleMissing, Reason: bad},
	}
	for _, all := range []bool{false, true} {
		var buf bytes.Buffer
		if err := WriteTableWith(&buf, r, TableOptions{All: all}); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(buf.String(), "\x1b\u202e") {
			t.Errorf("all %v: a control character reached the table", all)
		}
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.HasPrefix(line, "WARNING: y") {
				t.Errorf("all %v: text made a line of its own", all)
			}
		}
	}
}

// The header tells feed data apart from detections that nobody reviewed.
func TestTableReviewLines(t *testing.T) {
	det := rowFinding("CVE-2099-0001", model.LevelHigh, false, affected("openssl", "1-1", "2-1"))
	det.Kind, det.Review = model.FindingDetection, ""
	batch := rowFinding("CVE-2099-0002", model.LevelHigh, false, affected("openssl", "1-1", "2-1"))
	batch.Review = "feed data, batch review by Jane Example"
	out := render(t, rowsReport(det, batch, rowFinding("CVE-2099-0003", model.LevelHigh, false, affected("openssl", "1-1", "2-1"))))
	for _, want := range []string{
		"WARNING: 1 of 1 finding of detections come from detections that no person has reviewed.",
		"NOTE: 1 finding: feed data, batch review by Jane Example. Nobody has reviewed the single rows.",
		"NOTE: 1 finding: feed data, no one approved the batch. Nobody has reviewed the single rows.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the table lacks %q:\n%s", want, out)
		}
	}
}

// Long text is cut to what the schema allows.
func TestWriteJSONFitsRowData(t *testing.T) {
	long := strings.Repeat("ä", 5000)
	f := rowFinding("CVE-2099-0001", model.LevelHigh, false, affected("openssl", "1-1", "2-1"))
	f.Review = long
	r := rowsReport(f)
	r.Targets[0].Incomplete = []string{long, ""}
	r.Targets[0].RowData.NotChecked = []model.NotChecked{{Package: "openssl", Reason: long}, {Package: "zlib"}}
	r.Content.Bundles = []model.BundleInfo{{
		Path: "rows/debian-12.jsonl.gz", Kind: model.BundleRows, Status: model.BundleLastGood, Reason: long, Distro: "debian", Release: "12",
		Feed: "test-feed", FeedTime: time.Unix(0, 0).UTC(), URL: "https://feed.example/{id}", Licence: "CC0-1.0", Skipped: []model.SkippedLine{{Line: 2, Reason: long}, {Line: 3}},
	}}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	mustValidate(t, buf.Bytes())
	if r.Targets[0].Incomplete[0] != long || r.Content.Bundles[0].Skipped[0].Reason != long || r.Targets[0].RowData.NotChecked[0].Reason != long {
		t.Error("WriteJSON changed the report it was given")
	}
}

// A report of version 1.0 is still read, written and shown, and it does not
// turn into one of version 1.1 on the way.
func TestOldReportStaysReadable(t *testing.T) {
	for _, fx := range spectest.ValidFixtures(t, "report") {
		if !bytes.Contains(fx.Data, []byte(`"schema_version": "1.0"`)) {
			continue
		}
		r := decode(t, fx.Data)
		render(t, r)
		var buf bytes.Buffer
		if err := WriteJSON(&buf, r); err != nil {
			t.Fatal(err)
		}
		mustValidate(t, buf.Bytes())
		want, err := spectest.StripNulls(fx.Data)
		if err != nil {
			t.Fatal(err)
		}
		if equal, diff := spectest.JSONEqual(want, buf.Bytes()); !equal {
			t.Errorf("%s changed: %s", fx.Name, diff)
		}
	}
}

// The version of an update ends every finding of its group. A detection can
// decide by the version a program prints, and name a package that the feed
// calls affected too. The scheme of its row says nothing about that package.
func TestUpdateEndsAllItsFindings(t *testing.T) {
	pkg := func(eco model.Ecosystem, fixed string) model.AffectedPackage {
		p := affected("nginx", "1.22.1-9", fixed)
		p.Ecosystem = eco
		return p
	}
	byProduct := func(f model.Finding) model.Finding {
		f.MatchedRow = &model.Row{ID: "product", Ecosystem: model.EcosystemProduct, Package: "nginx", Fixed: "1.31.0", Status: model.StatusFixed}
		return f
	}
	for _, c := range []struct {
		name     string
		findings []model.Finding
		want     string
	}{
		{"the higher one comes from the finding of a detection", []model.Finding{
			rowFinding("CVE-2099-0001", model.LevelHigh, false, pkg(model.EcosystemDeb, "1.22.1-9+deb12u11")),
			byProduct(rowFinding("CVE-2099-0002", model.LevelHigh, false, pkg(model.EcosystemDeb, "1.22.1-9+deb12u12")))}, "1.22.1-9+deb12u12"},
		{"and comes first", []model.Finding{
			byProduct(rowFinding("CVE-2099-0001", model.LevelHigh, false, pkg(model.EcosystemDeb, "1.22.1-9+deb12u12"))),
			rowFinding("CVE-2099-0002", model.LevelHigh, false, pkg(model.EcosystemDeb, "1.22.1-9+deb12u11"))}, "1.22.1-9+deb12u12"},
		{"an old report without the ecosystem", []model.Finding{
			rowFinding("CVE-2099-0001", model.LevelHigh, false, pkg("", "1.22.1-9+deb12u11")),
			rowFinding("CVE-2099-0002", model.LevelHigh, false, pkg("", "1.22.1-9+deb12u12"))}, "1.22.1-9+deb12u12"},
		{"versions that cannot be compared are both named", []model.Finding{
			byProduct(rowFinding("CVE-2099-0001", model.LevelHigh, false, pkg("", "1.22.1-9+deb12u11"))),
			byProduct(rowFinding("CVE-2099-0002", model.LevelHigh, false, pkg("", "1.22.1-9ubuntu3"))),
			byProduct(rowFinding("CVE-2099-0003", model.LevelHigh, false, pkg("", "1.22.1-9+deb12u11")))}, "1.22.1-9+deb12u11 and 1.22.1-9ubuntu3"},
	} {
		got := Updates(c.findings)
		if len(got) != 1 || got[0].FixedVersion != c.want || len(got[0].Findings) != len(c.findings) {
			t.Errorf("%s: %d groups, update to %q", c.name, len(got), got[0].FixedVersion)
		}
	}
}

// CVEs that nobody can decide stand with the reason, once per package.
func TestUndeterminedSaysWhy(t *testing.T) {
	open := func(id, pkg, note string) model.Finding {
		return model.Finding{ID: id, Kind: model.FindingRows, Title: id, Verdict: model.VerdictVersionUnknown, Basis: model.BasisUndetermined,
			Package: pkg, InstalledVersion: "1.0-1", Notes: []string{note, "a note about another package"}}
	}
	const elsewhere = "demo 1.0-1 was built for Debian 13 and not for Debian 12, so this data does not say whether it has the fix"
	const feed = "the feed has no answer about other"
	r := &model.Report{Targets: []model.TargetReport{{Target: "local", Findings: []model.Finding{
		open("CVE-2099-0001", "demo", elsewhere), open("CVE-2099-0002", "demo", elsewhere), open("CVE-2099-0003", "other", feed),
	}}}}
	out := render(t, r)
	want := "  undetermined: 3 CVEs, and the data does not say whether this target has the flaw\n" +
		"    demo 1.0-1: CVE-2099-0002, CVE-2099-0001\n      " + elsewhere + "\n" +
		"    other 1.0-1: CVE-2099-0003\n      " + feed + "\n"
	if !strings.Contains(out, want) {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
}

// The table names the report and the CISA catalogue side by side, and leaves
// the KEV column to the catalogue. Text from outside stays on its line.
func TestTableThreatReports(t *testing.T) {
	threat := model.ThreatReport{
		Publisher: "TRUV.IS", Report: "TT-20261021-129", Title: "A report", URL: "https://tti.truv.is/reports/TT-20261021-129-a.html",
		Activity: model.ActivityExploited, LastReported: "2026-11-02", AsOf: "2026-12-24", Proofs: []string{"https://example.org/"}, LinkedBy: model.LinkedByRule,
	}
	finding := func(id string, kind model.FindingKind) model.Finding {
		return model.Finding{ID: id, Title: "Title", Kind: kind, Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Priority: model.LevelHigh, Tier: model.TierT2,
			Affected: []model.AffectedPackage{{Source: "demo", Package: "demo", Ecosystem: model.EcosystemDeb, InstalledVersion: "1", FixedVersion: "2"}}}
	}
	a, b, c, d := finding("CVE-2099-0001", model.FindingRows), finding("CVE-2099-0002", model.FindingRows), finding("CVE-2099-0003", model.FindingRows), finding("CVE-2099-0004", model.FindingDetection)
	b.ThreatReports = []model.ThreatReport{threat}
	c.ThreatReports, c.KEV, c.Exploited = b.ThreatReports, true, &model.Exploited{Added: "2026-10-26"}
	own := finding("CVE-2099-0005", model.FindingDetection)
	own.ThreatReports = b.ThreatReports
	r := &model.Report{ScannerVersion: "0.3.0", GeneratedAt: time.Unix(0, 0).UTC(), Content: model.ContentInfo{Verified: true},
		Targets: []model.TargetReport{{Target: "local:", Transport: "local", Findings: []model.Finding{a, b, c, d, own}}}}
	r.Normalize()
	var out strings.Builder
	if err := WriteTableWith(&out, r, TableOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"  exploitation: threat reports prove it for 3 findings\n",
		"    CVE-2099-0002  Exploited in the wild, latest activity in the report 2 November 2026, as of 24 December 2026. TRUV.IS TT-20261021-129\n      https://tti.truv.is/reports/TT-20261021-129-a.html\n",
		"      CISA list of known exploited vulnerabilities: added 2026-10-26\n",
		"CVE-2099-0002  2  TT-20261021-129  Title", "CVE-2099-0003  2  KEV  TT-20261021-129  Title", "CVE-2099-0001  2  Title",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks %q:\n%s", want, text)
		}
	}
	// 5 findings in one update, one of them in the CISA catalogue.
	if u := Updates(r.Targets[0].Findings); len(u) != 1 || u[0].Exploited != 3 || u[0].KEV != 1 || u[0].Findings[0].ID != "CVE-2099-0002" || u[0].Findings[3].ID != "CVE-2099-0001" {
		t.Errorf("%+v", u[0])
	}
	if i, j := strings.Index(text, "CVE-2099-0005  exposed"), strings.Index(text, "CVE-2099-0004  exposed"); i < 0 || j < i {
		t.Errorf("the exploited detection does not go first (%d, %d)", i, j)
	}
	r.Targets[0].Findings = []model.Finding{a, d}
	out.Reset()
	if err := WriteTable(&out, r); err != nil || strings.Contains(out.String(), "exploitation:") {
		t.Errorf("%v: a section without a report", err)
	}
}

func deviceFinding(id string, verdict model.Verdict, kev bool, fixed string, newer bool) model.Finding {
	f := rowFinding(id, model.LevelUnknown, kev, model.AffectedPackage{Source: "netscaler", Ecosystem: model.EcosystemDevice, Package: "netscaler", InstalledVersion: "13.1-48.47", FixedVersion: fixed, NewerBranch: newer})
	f.MatchedRow, f.Verdict = nil, verdict
	return f
}

// One version stands behind "UPDATE TO", and it ends every finding that the line counts.
func TestTheUpdateOfADevice(t *testing.T) {
	r := rowsReport(
		deviceFinding("CVE-2099-0001", model.VerdictExposed, false, "13.1-49.13", false), deviceFinding("CVE-2099-0002", model.VerdictExposed, true, "13.1-64.43", false),
		deviceFinding("CVE-2099-0003", model.VerdictExposed, false, "13.1-64.39", false), deviceFinding("CVE-2099-0004", model.VerdictExposed, false, "14.1-8.50", true), deviceFinding("CVE-2099-0005", model.VerdictExposed, false, "", false))
	out := render(t, r)
	for _, want := range []string{
		"updates: 1 update would end 3 findings", "unknown   netscaler  13.1-48.47  13.1-64.43  3         1",
		"no repair for the installed branch: 1 finding in 1 package. Move to a newer branch, and there to its newest version", "FIRST REPAIRED IN", "13.1-48.47  14.1-8.50",
		"no fix published: 1 finding in 1 package",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the table lacks %q:\n%s", want, out)
		}
	}
	// Versions without an order are counted and not cut off.
	var findings []model.Finding
	for _, v := range []string{"15.1X49-D110", "15.1R7-S3", "15.1X53-D59", "15.1F6-S12", "15.1X8.9"} {
		findings = append(findings, deviceFinding("CVE-2099-1"+fmt.Sprint(len(findings)), model.VerdictExposed, false, v, false))
	}
	out = render(t, rowsReport(findings...))
	if !strings.Contains(out, "13.1-48.47  4 versions  5") || !strings.Contains(out, "nobody can say which one of them is the highest") || strings.Contains(out, "...") {
		t.Errorf("%s", out)
	}
}

// What is only possible is named too: a device whose certificate nobody has approved, and a
// library that no process uses.
func TestPossibleFindingsAreInTheTable(t *testing.T) {
	r := rowsReport(deviceFinding("CVE-2099-0001", model.VerdictPotential, true, "13.1-49.13", false), deviceFinding("CVE-2099-0002", model.VerdictPotential, false, "", false),
		rowFinding("CVE-2099-0003", model.LevelLow, false, affected("zlib", "1-1", "1-2")))
	out := render(t, r)
	at, sure := strings.Index(out, "POSSIBLE ONLY, because nobody has approved"), strings.Index(out, "zlib")
	if at < 0 || sure < 0 || sure > at || !strings.Contains(out[at:], "1 update would end 1 finding") || !strings.Contains(out[at:], "netscaler  13.1-48.47  13.1-49.13  1         1") || !strings.Contains(out[at:], "no fix published: 1 finding") {
		t.Errorf("%s", out)
	}
	var all bytes.Buffer
	if err := WriteTableWith(&all, r, TableOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CVE-2099-0001  13.1-49.13  KEV  potential", "CVE-2099-0002  potential"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("--all lacks %q:\n%s", want, all.String())
		}
	}
}

// Nobody has rated the attacked flaw. It stands in front of what somebody calls low.
func TestAttackedFlawsComeFirst(t *testing.T) {
	r := rowsReport(rowFinding("CVE-2099-0001", model.LevelLow, false, affected("aaa", "1-1", "1-2")), rowFinding("CVE-2099-0002", model.LevelUnknown, true, affected("zzz", "1-1", "1-2")))
	if u := Updates(r.Targets[0].Findings); u[0].Source != "zzz" {
		t.Errorf("%s first", u[0].Source)
	}
	var findings []model.Finding
	for i := range 30 {
		f := rowFinding(fmt.Sprintf("CVE-20%d-0001", 60+i), model.LevelUnknown, i < 2, affected("netscaler", "12.1-65.39", ""))
		f.Verdict, f.Basis, f.Affected, f.Package, f.InstalledVersion, f.Notes = model.VerdictVersionUnknown, model.BasisUndetermined, nil, "netscaler", "12.1-65.39", []string{"nobody says anything"}
		findings = append(findings, f)
	}
	out := render(t, rowsReport(findings...))
	if !strings.Contains(out, "netscaler 12.1-65.39: ATTACKED (KEV): CVE-2061-0001, CVE-2060-0001\n") || !strings.Contains(out, "netscaler 12.1-65.39: CVE-2089-0001, CVE-2088-0001,") || !strings.Contains(out, "and 18 more") {
		t.Errorf("%s", out)
	}
}

// What only a check says that nobody has read is an entry of its own, and says so. It changes nothing
// in the entry of anybody else for the same package: neither its version nor how many flaws it ends.
func TestVersionsThatNobodyHasRead(t *testing.T) {
	finding := func(id, fixed string, unread bool) model.Finding {
		f := model.Finding{ID: id, Title: "Title of " + id, Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Priority: model.LevelHigh, Severity: model.Severity{Label: model.LevelHigh}, Package: "sudo", InstalledVersion: "1.0-1", FixedVersion: fixed,
			Affected: []model.AffectedPackage{{Ecosystem: model.EcosystemDeb, Source: "sudo", Package: "sudo", InstalledVersion: "1.0-1", FixedVersion: fixed}}}
		if unread {
			f.Title, f.Review, f.Automatic = model.TitleUnread(f.Title), model.AutomaticReview, &model.Automatic{}
		}
		return f
	}
	maker, unread, open := finding("CVE-2099-0002", "1.1-1", false), finding("CVE-2099-0001", "999-1", true), finding("CVE-2099-0003", "", true)
	for name, c := range map[string]struct {
		findings []model.Finding
		updates  []string
		says     []string
	}{
		"only an unread one":  {[]model.Finding{unread}, []string{"999-1 (not reviewed)"}, []string{"Not reviewed: update sudo 1.0-1 to 999-1"}},
		"and one of a maker":  {[]model.Finding{unread, maker}, []string{"1.1-1", "999-1 (not reviewed)"}, []string{"update sudo 1.0-1 to 1.1-1", "Not reviewed: update sudo 1.0-1 to 999-1"}},
		"without any version": {[]model.Finding{open}, []string{"-"}, []string{"Not reviewed: no update yet from the maker: sudo 1.0-1"}},
	} {
		var updates, says []string
		for _, u := range Updates(c.findings) {
			if updates = append(updates, updateTo(u)); len(u.Findings) != 1 {
				t.Errorf("%s: %d findings in one group", name, len(u.Findings))
			}
		}
		for _, x := range ToFix(c.findings, nil, nil, nil) {
			if says = append(says, toDo(&x)); x.Flaws != 1 {
				t.Errorf("%s: %q ends %d flaws", name, toDo(&x), x.Flaws)
			}
		}
		if !slices.Equal(updates, c.updates) || !slices.Equal(says, c.says) {
			t.Errorf("%s: %q and %q", name, updates, says)
		}
	}
	// A program without a package: nobody is asked to change a setting because of such a check.
	f := finding("CVE-2099-0001", "", true)
	f.Affected = nil
	if x := ToFix([]model.Finding{f}, nil, nil, nil); len(x) != 1 || x[0].Kind != model.ToFixOther || toDo(&x[0]) != "CVE-2099-0001 Not reviewed: Title of CVE-2099-0001" {
		t.Errorf("%+v", x)
	}
}
