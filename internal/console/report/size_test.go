package report

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pdfout"
	"provaset/internal/model"
)

// manyFindings adds machines with open findings, without a history.
func (b *bench) manyFindings(t testing.TB, machines, each int) {
	t.Helper()
	b.do(t, func(tx core.Tx) error {
		first := core.Scan{ID: core.NewID(), Trigger: core.TriggerManual, RequestedBy: hale, State: core.ScanCompleted, ContentVersion: 41, CreatedAt: sampleNow.Add(-59 * day), StartedAt: sampleNow.Add(-59 * day), FinishedAt: sampleNow.Add(-59*day + time.Hour)}
		if err := tx.InsertScan(ctx, first, nil); err != nil {
			return err
		}
		b.scans = append(b.scans, first)
		for i := range machines {
			m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("big-%03d.example.internal", i), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://scan@10.9.%d.%d:22", i/250, i%250), Enabled: true, HostKey: core.HostKeyApproved, Owner: "Platform", OS: "Debian GNU/Linux 12 (bookworm)", Importance: core.ImportanceNormal, Internet: core.ReachUnknown,
				LastScanAt: sampleNow, LastGoodScanAt: sampleNow, CreatedBy: hale, CreatedAt: sampleNow.Add(-60 * day)}
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			var changes []core.FindingChange
			for k := range each {
				r := findingForTests
				r.ID, r.Title = fmt.Sprintf("CVE-2026-%05d", k), fmt.Sprintf("Flaw number %d in a package that many machines have", k)
				r.Package, r.InstalledVersion = fmt.Sprintf("package-%d", k%40), "1.2.3-4+deb12u1"
				r.FixedVersion = "1.2.3-4+deb12u" + strconv.Itoa(2+k%7)
				row := *r.MatchedRow
				row.Package, row.Fixed = r.Package, r.FixedVersion
				r.MatchedRow, r.Priority = &row, []model.Level{model.LevelLow, model.LevelMedium, model.LevelHigh, model.LevelCritical}[k%4]
				l := b.life(m, &r, core.OriginFeed, nil)
				l.open(sampleNow.Add(-time.Duration(1+k%50)*day), core.CauseMachine)
				changes = append(changes, core.FindingChange{Finding: l.f, New: true, Result: &r, Events: l.events})
			}
			if err := tx.SaveFindings(ctx, changes, hale); err != nil {
				return err
			}
			b.machines = append(b.machines, m)
		}
		return nil
	})
}

// peak returns the largest memory of the process since the last call of reset,
// in MiB. It exists on Linux only.
func peak(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("no /proc")
	}
	m := regexp.MustCompile(`VmHWM:\s+(\d+) kB`).FindSubmatch(data)
	if m == nil {
		t.Skip("the system does not tell the largest memory of a process")
	}
	n, _ := strconv.Atoi(string(m[1]))
	return n >> 10
}

func resetPeak(t *testing.T) {
	t.Helper()
	debug.FreeOSMemory()
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil {
		t.Skip("the largest memory of the process cannot be reset:", err)
	}
}

// memoryLimit is what the console may need while it makes any one report about
// 50,000 findings, everything else in the process included.
const memoryLimit = 700

// 50,000 open findings: every format is made, inside a fixed amount of memory,
// and the files say how many rows they show.
func TestFiftyThousandFindings(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a minute")
	}
	b := newBench(t, estate{})
	b.manyFindings(t, 500, 100)
	all := custom(core.ReportItem{Section: "technical.findings", Group: core.ByProduct, Sort: "due_at"}, core.ReportItem{Section: "technical.findings", Detail: core.DetailFull}, core.ReportItem{Section: "remediation.updates", Group: core.ByMachine}, core.ReportItem{Section: "changes.new_on_machine"})
	for _, def := range []core.ReportDefinition{{Type: core.ReportTechnical}, {Type: core.ReportTargets}, {Type: core.ReportEvidence}, all} {
		typ := def.Type
		def.Title, def.Formats = "Large", core.ReportFormatsOf(def)
		// How long somebody waits in front of the form.
		if typ != core.ReportEvidence {
			started := time.Now()
			v, err := b.svc.PreviewSize(ctx, operator, def)
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Since(started); d > 2*previewTime && !raceEnabled {
				t.Errorf("%s: the preview took %v", typ, d)
			} else {
				t.Logf("%s: the preview took %.1f s, exact %v, %d pages, %d rows", typ, d.Seconds(), v.Exact, v.Pages, v.TotalRows)
			}
		}
		resetPeak(t)
		started := time.Now()
		rs, err := b.svc.Create(ctx, operator, def)
		if err != nil {
			t.Fatal(err)
		}
		b.svc.step(ctx)
		r := b.report(t, rs[0].ID)
		if r.State != core.ReportReady {
			t.Fatalf("%s: %s", typ, r.Error)
		}
		most := peak(t)
		line := fmt.Sprintf("%s: %.1f s, at most %d MiB", typ, time.Since(started).Seconds(), most)
		for _, f := range r.Files {
			line += fmt.Sprintf(", %s %.1f MB (%d of %d rows)", f.Format, float64(f.Size)/1e6, f.Rows, f.TotalRows)
			if slices.Contains([]core.ReportFormat{core.FormatPDF, core.FormatHTML, core.FormatDOCX, core.FormatPPTX, core.FormatMarkdown}, f.Format) && f.Rows > core.MaxReportRows {
				t.Errorf("%s %s shows %d rows", typ, f.Format, f.Rows)
			}
			if typ == core.ReportTechnical && (f.TotalRows != 50_000 || f.Format == core.FormatCSV && f.Rows != 50_000) {
				t.Errorf("%s: %d of %d rows", f.Format, f.Rows, f.TotalRows)
			}
		}
		t.Log(line)
		if most > memoryLimit && !raceEnabled {
			t.Errorf("%s needed %d MiB, the limit is %d", typ, most, memoryLimit)
		}
	}
}

// The summary for managers fits on two pages, whatever the size of the estate.
func TestSummaryIsShort(t *testing.T) {
	for _, e := range []estate{{}, {3, 60, 2}, {500, 60, 5}} {
		b := newBench(t, e)
		for _, size := range []core.PageSize{core.PageA4, core.PageLetter} {
			r := b.make(t, core.ReportDefinition{Type: core.ReportExecutive, PageSize: size, Formats: []core.ReportFormat{core.FormatPDF}})
			p, err := page.Build(b.document(t, r), core.MaxReportRows)
			if err != nil {
				t.Fatal(err)
			}
			n, err := pdfout.Write(ctx, io.Discard, p, pdfout.Options{Letter: size == core.PageLetter, At: sampleNow})
			if err != nil || n > 2 {
				t.Errorf("%d machines, %s: %d pages, %v", e.machines, size, n, err)
			}
		}
	}
}

// The HTML file works alone, with nothing from outside, and runs no script.
func TestHTMLStandsAlone(t *testing.T) {
	b := newBench(t, estate{machines: 12, days: 40, feed: 3})
	for _, typ := range core.ReportTypes()[:8] {
		html := string(b.download(t, b.make(t, core.ReportDefinition{Type: typ, Formats: []core.ReportFormat{core.FormatHTML}}), core.FormatHTML))
		if !strings.Contains(html, `http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;;`) && !strings.Contains(html, `content="default-src 'none';`) {
			t.Errorf("%s: no policy that forbids everything", typ)
		}
		for _, bad := range []string{"<script", "<link", "<iframe", "@import", " onclick", " onload", "<form", "unsafe-"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s: the file has %q", typ, bad)
			}
		}
		for _, m := range regexp.MustCompile(`(?:src|href|url)\s*[=(]\s*["']?([^"')\s]+)`).FindAllStringSubmatch(html, -1) {
			if !strings.HasPrefix(m[1], "data:") && !strings.HasPrefix(m[1], "https://") || strings.HasPrefix(m[0], "src") && !strings.HasPrefix(m[1], "data:") || strings.HasPrefix(m[0], "url") && !strings.HasPrefix(m[1], "data:") {
				t.Errorf("%s: the file loads %q", typ, m[0])
			}
		}
		if !strings.Contains(html, `<html lang="en">`) || !strings.Contains(html, "<title>") {
			t.Errorf("%s: language or title is missing", typ)
		}
	}
}

// PDF/A wants a flag on every link, which the library does not write. When a new
// version of it writes the dictionary in another way, this test says so. The
// whole file was checked with veraPDF, see docs/CONSOLE_API.md.
func TestLinksInPDF(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	data := b.download(t, b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatPDF}}), core.FormatPDF)
	links := bytes.Count(data, []byte("/Subtype /Link"))
	if flagged := len(regexp.MustCompile(`/Subtype /Link /Rect \[[^]]+\] /Border \[0 0 0\] /F 4 `).FindAll(data, -1)); links == 0 || flagged != links {
		t.Errorf("%d of %d links have the flag", flagged, links)
	}
	for _, need := range []string{"%PDF-1.7", "pdfaid:part>2<", "pdfaid:conformance>B<", "/OutputIntents"} {
		if !bytes.Contains(data, []byte(need)) {
			t.Errorf("the PDF lacks %s", need)
		}
	}
}

// Both paper sizes, a fixed time in the file, and no trace of the machine that
// made it.
func TestPDFProperties(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	for size, box := range map[core.PageSize]string{core.PageA4: "595.28 841.89", core.PageLetter: "612.0 792.0"} {
		data := b.download(t, b.make(t, core.ReportDefinition{Type: core.ReportExecutive, PageSize: size, Formats: []core.ReportFormat{core.FormatPDF}}), core.FormatPDF)
		if !bytes.Contains(data, []byte("/MediaBox [0 0 "+box+"]")) {
			t.Errorf("%s: no page of %s: %q", size, box, regexp.MustCompile(`/MediaBox[^]]*]`).Find(data))
		}
		// Three bytes such as "/JS" can stand in compressed data by chance.
		names := regexp.MustCompile(`(?s)stream\r?\n.*?endstream`).ReplaceAll(data, nil)
		if len(names) == len(data) || !bytes.Contains(names, []byte("/MediaBox")) {
			t.Fatalf("%s: %d of %d bytes are no compressed data", size, len(names), len(data))
		}
		for _, bad := range []string{"/JavaScript", "/JS", "/Launch", "/OpenAction", "/EmbeddedFile", "/AcroForm"} {
			// The name of a font begins with six letters, which can be JSKWQA.
			if regexp.MustCompile(bad + `(?:[^A-Za-z]|$)`).Match(names) {
				t.Errorf("the PDF has %s", bad)
			}
		}
	}
}
