package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// packed packs a report and returns it again, with the size of the stored form.
func packed(t *testing.T, rep model.Report) ([]byte, int) {
	t.Helper()
	var p ReportPacker
	for i := range rep.Targets { // the machines end in any order
		i = len(rep.Targets) - 1 - i
		if err := p.Add(i, rep.Targets[i]); err != nil {
			t.Fatal(err)
		}
	}
	head := rep
	head.Targets = nil
	data, err := p.Pack(head)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := WriteScanReport(&out, data); err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), len(data)
}

// The stored report of a scan is much smaller than the report, and what comes
// out is the report to the byte.
func TestStoredScanReport(t *testing.T) {
	cvss := 7.5
	row := func(id, pkg string, edit func(*model.Finding)) model.Finding {
		f := model.Finding{Kind: model.FindingRows, ID: id, Title: "A flaw <b>of</b> " + pkg, Verdict: model.VerdictExposed, Package: pkg, InstalledVersion: "1.0-1",
			Severity: model.Severity{Label: model.LevelHigh, CVSSv3: &cvss}, Priority: model.LevelHigh,
			References: []model.Reference{{URL: "https://tracker.example.org/" + id, Kind: "advisory"}, {URL: "https://example.org/" + id, Kind: "other"}},
			MatchedRow: &model.Row{ID: "debian-12", Package: pkg, Fixed: "1.0-2", Source: model.RowSource{URL: "https://tracker.example.org/" + id}},
			Evidence:   []model.FactValue{{Path: "packages", Value: pkg + " 1.0-1"}}}
		if edit != nil {
			edit(&f)
		}
		return f
	}
	a := []model.Finding{
		row("CVE-2024-0001", "a", nil), row("CVE-2024-0002", "a", nil),
		row("CVE-2024-0003", "a", func(f *model.Finding) { f.KEV, f.Exploited = true, &model.Exploited{Added: "2024-01-02"} }),
		row("CVE-2024-0004", "a", func(f *model.Finding) { f.Priority = model.LevelInfo }),
		{ID: "CVE-2024-0005", Kind: model.FindingDetection, Title: "One of our own", Verdict: model.VerdictExposed},
		row("CVE-2024-0006", "b", nil),
		row("CVE-2024-0007", "a", func(f *model.Finding) {
			f.ThreatReports = []model.ThreatReport{{Publisher: "TRUV.IS", Report: "TT-20990101-1", Proofs: []string{}}}
		}),
	}
	b := []model.Finding{row("CVE-2024-0001", "a", nil), row("CVE-2024-0002", "a", func(f *model.Finding) { f.Title = "The same flaw with another title" })}
	rep := model.Report{ScannerVersion: "1", GeneratedAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Targets: []model.TargetReport{
		{Target: "ssh://a", Findings: a, Counts: model.Counts{Exposed: 6}}, {Target: "ssh://b", Findings: b, Counts: model.Counts{Exposed: 2}},
		{Target: "ssh://c", Error: "refused </script>"}, {Target: "ssh://d"},
	}}
	rep.Normalize()
	rep.Tally()
	want, err := json.Marshal(&rep)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := packed(t, rep)
	if !bytes.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}

	var p ReportPacker
	if err := p.Add(3, rep.Targets[0]); err != nil {
		t.Fatal(err)
	}
	p.Remove(3)
	if p.Len() != 0 {
		t.Error("a machine that was taken out is still there")
	}
	data, err := p.Pack(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteScanReport(&bytes.Buffer{}, data[:len(data)-20]); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("a report that was cut off: %v", err)
	}
}

// TestTriedStaysWithItsFlaw: all flaws of a package share one list of evidence, and a real
// test answers for some of them. The others must not get its answer.
func TestTriedStaysWithItsFlaw(t *testing.T) {
	shared := []model.FactValue{{Path: "packages", Value: "linux 1"}}
	rep := model.Report{ScannerVersion: "1", Targets: []model.TargetReport{{Target: "ssh://a"}}}
	for i := range 4 {
		f := model.Finding{Kind: model.FindingRows, ID: fmt.Sprintf("CVE-2024-000%d", i), Title: "x", Verdict: model.VerdictExposed, Package: "linux", Origin: &model.RowOrigin{Digest: "d"}, Evidence: shared,
			Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, References: []model.Reference{{URL: "https://example.org/x", Kind: "advisory"}}}
		if i%2 == 1 {
			f.Tried = []model.TriedDoor{{Test: "kernel-bpf", Door: "bpf-for-accounts", Result: model.TryOpen, Text: "open"}}
		}
		rep.Targets[0].Findings = append(rep.Targets[0].Findings, f)
	}
	rep.Normalize()
	rep.Tally()
	want, err := json.Marshal(&rep)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := packed(t, rep); !bytes.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// With PROVASET_REPORTS, a report of a real scan or several with a colon
// between them, the stored form is checked with real data.
func TestStoredRealReports(t *testing.T) {
	names := os.Getenv("PROVASET_REPORTS")
	if names == "" {
		t.Skip("PROVASET_REPORTS is not set")
	}
	all := model.Report{}
	for _, name := range strings.Split(names, ":") {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var rep model.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
		all.Targets, all.ScannerVersion, all.Content = append(all.Targets, rep.Targets...), rep.ScannerVersion, rep.Content
	}
	all.Normalize()
	all.Tally()
	want, err := json.Marshal(&all)
	if err != nil {
		t.Fatal(err)
	}
	got, size := packed(t, all)
	if !bytes.Equal(got, want) {
		at := 0
		for at < len(got) && at < len(want) && got[at] == want[at] {
			at++
		}
		t.Errorf("another report at %d:\ngot  %.300s\nwant %.300s", at, got[max(0, at-100):], want[max(0, at-100):])
	}
	fmt.Printf("%d bytes are stored as %d\n", len(want), size)
}
