package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/lists"
	"provaset/internal/console/report/page"
	"provaset/internal/model"
)

func sha(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// findingForTests is a result that the tests add by hand.
var findingForTests = model.Finding{ID: "CVE-2026-00001", Title: "A flaw for the tests", Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT1, Package: "pkg", InstalledVersion: "1.0", FixedVersion: "2.0",
	MatchedRow: &model.Row{ID: "debian-12", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "pkg", Fixed: "2.0", Status: model.StatusFixed}}

func (b *bench) rows(t testing.TB, data []byte) [][]string {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// workbook reads the sheets of an XLSX file by name.
func workbook(t testing.TB, data []byte) map[string][][]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string, v any) {
		f, err := z.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := xml.NewDecoder(f).Decode(v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var book struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
		} `xml:"sheets>sheet"`
	}
	read("xl/workbook.xml", &book)
	out := map[string][][]string{}
	for i, s := range book.Sheets {
		var sheet struct {
			Rows []struct {
				Cells []struct {
					Type    string  `xml:"t,attr"`
					Value   string  `xml:"v"`
					Text    string  `xml:"is>t"`
					Formula *string `xml:"f"`
				} `xml:"c"`
			} `xml:"sheetData>row"`
		}
		read(fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1), &sheet)
		for _, r := range sheet.Rows {
			var row []string
			for _, c := range r.Cells {
				if c.Formula != nil {
					t.Errorf("sheet %s has a formula: %s", s.Name, *c.Formula)
				}
				row = append(row, c.Value+c.Text)
			}
			out[s.Name] = append(out[s.Name], row)
		}
	}
	return out
}

// texts are all texts of a page in their order. The words that only one of the
// two writers shows are left out when it is named: the HTML has names for
// drawings, which nobody sees, and the PDF a line at the top of each page.
func texts(p *page.Page, writer ...core.ReportFormat) []string {
	html, pdf := slices.Contains(writer, core.FormatHTML), slices.Contains(writer, core.FormatPDF)
	var out []string
	spans := func(list []page.Span) {
		if len(list) > 0 {
			out = append(out, page.PlainText(list))
		}
	}
	lines := func(list []page.Line) {
		for _, l := range list {
			spans(l.Spans)
		}
	}
	var walk func(list []page.Block)
	walk = func(list []page.Block) {
		for _, b := range list {
			switch x := b.(type) {
			case page.Facts:
				for _, f := range x.Items {
					out = append(out, f.Name)
					spans(f.Text)
				}
			case page.Answer:
				out = append(out, x.Text)
			case page.Para:
				spans(x.Spans)
			case page.Figures:
				for _, f := range x {
					out = append(out, f.Number, f.Label)
				}
			case page.Asks:
				for _, a := range x.Items {
					out = append(out, a.Do, a.Why)
				}
				out = append(out, x.Foot)
			case page.Heading:
				out = append(out, x.Text)
			case page.Columns:
				walk(x.Left)
				walk(x.Right)
			case page.Note:
				lines(x.Items)
			case page.Key:
				for _, k := range x.Items {
					out = append(out, k.Text)
				}
			case *page.Table:
				for _, c := range x.Cols {
					if !c.Silent || !pdf {
						out = append(out, c.Head)
					}
				}
				for _, r := range x.Rows {
					for _, c := range r.Cells {
						lines(c.Lines)
					}
				}
			case *page.Chart:
				if !pdf {
					out = append(out, x.Label)
				}
				for _, p := range x.Plots {
					out = append(out, p.Caption)
					for _, e := range p.Ends {
						out = append(out, e.Strong+" "+e.Text)
					}
				}
			case page.MachineHead:
				spans(x.Name)
				spans(x.Text)
			case page.Finding:
				out = append(out, x.Title)
				for _, m := range x.Meta {
					spans(m)
				}
				for _, l := range x.Links {
					out = append(out, l.Name, l.Verdict)
					spans(l.Check)
					lines(l.Reads)
					lines(l.Rests)
					lines(l.Then)
				}
			}
		}
	}
	if !html {
		out = append(out, p.State)
	}
	out = append(out, p.Title, p.Subtitle, p.Handling, p.Footer, p.Number, p.Brand.Name)
	out = append(out, p.Brand.By...)
	f := p.Front()
	out = append(out, f.Says)
	spans(f.More)
	for _, x := range f.Short {
		out = append(out, x.Name, x.Value)
		spans(x.Text)
	}
	for _, x := range f.Left {
		out = append(out, x.Name)
		spans(x.Text)
	}
	for _, s := range f.Sections {
		out = append(out, s.Name, s.Note)
		walk(s.Blocks)
	}
	return slices.DeleteFunc(out, func(s string) bool { return strings.TrimSpace(s) == "" })
}

var tags = regexp.MustCompile(`<[^>]*>`)

// words are the words of an HTML file, without its style.
func htmlText(data []byte) string {
	s := string(data)
	if i := strings.Index(s, "<body>"); i > 0 {
		s = s[i:]
	}
	for _, m := range regexp.MustCompile(`aria-label="([^"]*)"`).FindAllStringSubmatch(s, -1) {
		s += " " + m[1]
	}
	s = tags.ReplaceAllString(strings.ReplaceAll(s, "<wbr>", ""), " ")
	for _, r := range [][2]string{{"&lt;", "<"}, {"&gt;", ">"}, {"&#34;", `"`}, {"&#39;", "'"}, {"&#43;", "+"}, {"&nbsp;", " "}, {"&amp;", "&"}} {
		s = strings.ReplaceAll(s, r[0], r[1])
	}
	return squeeze(s)
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), "") }

// Every format of one report shows the same numbers, for every type: the
// sentences of the page are in the HTML and in the PDF, the rows of CSV and
// XLSX are those of the document, and the counts that the first section names
// are the numbers of rows in the files.
func TestEveryFormatShowsTheSameNumbers(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 100, feed: 5})
	for _, typ := range core.ReportTypes() {
		if typ == core.ReportEvidence {
			continue // see TestEvidencePack
		}
		r := b.make(t, core.ReportDefinition{Type: typ, Title: "Numbers"})
		doc := b.document(t, r)
		p, err := page.Build(doc, core.MaxReportRows)
		if err != nil {
			t.Fatal(err)
		}
		html := htmlText(b.download(t, r, core.FormatHTML))
		pdf := squeeze(pdfText(t, b.download(t, r, core.FormatPDF)))
		for _, s := range texts(p, core.FormatHTML) {
			for _, line := range strings.Split(s, "\n") {
				if !strings.Contains(html, squeeze(line)) {
					t.Errorf("%s: the HTML lacks %q", typ, line)
				}
			}
		}
		for _, s := range texts(p, core.FormatPDF) {
			// pdftotext writes Arabic and Hebrew in the order in which it is
			// drawn. How it looks is for a person to judge.
			if pdf == "" || strings.ContainsFunc(s, rightToLeft) {
				continue
			}
			for _, line := range strings.Split(s, "\n") {
				if !pdfHas(pdf, squeeze(line)) {
					t.Errorf("%s: the PDF lacks %q", typ, line)
				}
			}
		}
		if typ == core.ReportExecutive {
			continue
		}
		l, _ := lists.Main(doc)
		if l.Len == 0 {
			t.Errorf("%s: the sample has no row for the list", typ)
		}
		rows := b.rows(t, b.download(t, r, core.FormatCSV))
		if len(rows)-1 != l.Len {
			t.Errorf("%s: the CSV has %d rows, the document %d", typ, len(rows)-1, l.Len)
		}
		if !slices.Equal(rows[0], core.ReportColumns(typ)) {
			t.Errorf("%s: columns %v", typ, rows[0])
		}
		sheet := workbook(t, b.download(t, r, core.FormatXLSX))[l.Name]
		if len(sheet) != len(rows) {
			t.Fatalf("%s: the workbook has %d rows, the CSV %d", typ, len(sheet), len(rows))
		}
		for i := range rows {
			for k := range rows[i] {
				c, x := strings.TrimPrefix(rows[i][k], "'"), ""
				if k < len(sheet[i]) {
					x = sheet[i][k]
				}
				if c != x && !sameTime(c, x) && !(c == "true" && x == "1") && !(c == "false" && x == "0") {
					t.Fatalf("%s: row %d, column %s: CSV %q, workbook %q", typ, i, rows[0][k], c, x)
				}
			}
		}
		for _, f := range b.report(t, r.ID).Files {
			if f.Format == core.FormatCSV || f.Format == core.FormatXLSX || f.Format == core.FormatJSON {
				if f.Rows != l.Len || f.TotalRows != l.Len {
					t.Errorf("%s %s: the record says %d of %d rows, the list has %d", typ, f.Format, f.Rows, f.TotalRows, l.Len)
				}
			}
		}
		checkCounts(t, typ, doc, rows)
	}
}

func rightToLeft(r rune) bool { return r >= 0x590 && r <= 0x8FF }

// sameTime compares a time of the CSV with the number of a sheet.
func sameTime(c, x string) bool {
	at, err := time.Parse(time.RFC3339, c)
	if err != nil {
		return false
	}
	days, err := strconv.ParseFloat(x, 64)
	if err != nil {
		return false
	}
	epoch := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	return at.Sub(epoch.Add(time.Duration(days*86400*1e9))).Abs() < 2*time.Second
}

// checkCounts counts the rows of the CSV and compares the sums with the numbers
// that the report prints.
func checkCounts(t *testing.T, typ core.ReportType, doc *frozen.Document, rows [][]string) {
	t.Helper()
	at := map[string]int{}
	for i, name := range rows[0] {
		at[name] = i
	}
	count := func(f func(get func(string) string) bool) (n int) {
		for _, r := range rows[1:] {
			if f(func(name string) string { return r[at[name]] }) {
				n++
			}
		}
		return n
	}
	same := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s: %d rows in the CSV, the report says %d", typ, what, got, want)
		}
	}
	type get = func(string) string
	f := doc.Findings
	switch typ {
	case core.ReportTechnical:
		same("open", count(func(g get) bool { return g("state") == "open" }), f.Open)
		same("exposed", count(func(g get) bool { return g("state") == "open" && g("verdict") == "exposed" }), f.Exposed)
		same("exposed by version", count(func(g get) bool { return g("state") == "open" && g("verdict") == "exposed_by_version" }), f.ByVersion)
		same("accepted", count(func(g get) bool { return g("state") == "accepted" }), f.Accepted)
		same("false alarms", count(func(g get) bool { return g("state") == "false_alarm" }), f.FalseAlarms)
		same("late", count(func(g get) bool { return g("overdue_days") != "" }), f.Overdue)
		same("known exploited", count(func(g get) bool { return g("state") == "open" && g("kev") == "true" }), f.KEV)
		sum := 0
		for _, v := range f.ByVerdict {
			sum += v.Total
			k := 0
			for _, n := range v.Levels {
				k += n
			}
			if k != v.Total {
				t.Errorf("the priorities of %s add up to %d, not %d", v.Verdict, k, v.Total)
			}
		}
		same("sum of the verdicts", sum, f.Open)
	case core.ReportRemediation:
		closes, exposed := 0, 0
		for _, r := range rows[1:] {
			a, _ := strconv.Atoi(r[at["findings_closed"]])
			e, _ := strconv.Atoi(r[at["exposed"]])
			closes, exposed = closes+a, exposed+e
			if n := len(strings.Split(r[at["detection_ids"]], ", ")); n != a {
				t.Errorf("a row closes %d findings and names %d", a, n)
			}
		}
		same("findings of all groups", closes, f.Open)
		same("exposed", exposed, f.Exposed)
	case core.ReportChanges:
		for _, s := range doc.Flow.Steps {
			if s.Kind == frozen.StepVerdict {
				continue // several changes of one finding are one row
			}
			same(s.Kind, count(func(g get) bool { return g("change") == s.Kind }), s.Findings)
		}
	case core.ReportClosed:
		all := doc.Closed.Times[len(doc.Closed.Times)-1]
		same("closed with a fix", count(func(g get) bool { return g("fixed") == "true" }), all.Closed)
		same("still open", all.Open, f.Open)
	case core.ReportTargets:
		same("late", count(func(g get) bool { return g("result") == "late" }), f.Overdue)
		same("met", count(func(g get) bool { return g("result") == "closed_in_time" }), doc.Targets.Met)
		same("left without a fix", count(func(g get) bool { return g("result") == "left_without_fix" }), doc.Targets.NoFix)
	case core.ReportAccepted:
		covered := 0
		for _, r := range rows[1:] {
			n, _ := strconv.Atoi(r[at["findings_covered"]])
			covered += n
		}
		same("covered", covered, f.Accepted+f.FalseAlarms)
	case core.ReportCoverage:
		m := doc.Machines
		for state, n := range map[string]int{"checked": m.Checked, "failed": m.Failed, "late": m.Late, "never": m.Never, "off": m.Off} {
			same(state, count(func(g get) bool { return g("state") == state }), n)
		}
		same("machines", len(rows)-1, m.InScope)
	}
}

// The numbers of a flow add up, and its ends are the findings that the store
// had then. The trend is the one that the store computes from the spans.
func TestFlowAndTrendAgainstTheStore(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 100, feed: 5})
	doc := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportExecutive, Period: core.ReportPeriod{Kind: core.PeriodDays, Days: 60}}))
	all, exposed := doc.Flow.Start.All, doc.Flow.Start.Exposed
	for _, s := range doc.Flow.Steps {
		all, exposed = all+s.All, exposed+s.Exposed
	}
	if all != doc.Flow.End.All || exposed != doc.Flow.End.Exposed {
		t.Errorf("the steps lead to %d (%d exposed), the end is %+v", all, exposed, doc.Flow.End)
	}
	if doc.Flow.End.All != doc.Findings.Open || doc.Flow.End.Exposed != doc.Findings.Exposed {
		t.Errorf("the flow ends with %+v, the report has %d open and %d exposed", doc.Flow.End, doc.Findings.Open, doc.Findings.Exposed)
	}
	for _, kind := range []string{frozen.StepNew, frozen.StepFirstScan, frozen.StepContent, frozen.StepReopened, frozen.StepClosed, frozen.StepGone, frozen.StepAccepted, frozen.StepVerdict} {
		if doc.Flow.Get(kind).Findings == 0 {
			t.Errorf("the sample has no change of the kind %s", kind)
		}
	}
	var want, wantExposed []core.TrendPoint
	b.view(t, func(r core.Reader) (err error) {
		from, to := doc.Trend[0].Day, doc.Trend[len(doc.Trend)-1].Day
		if want, err = r.Trend(ctx, core.SpanFilter{}, from, to, core.FreshDays); err != nil {
			return err
		}
		wantExposed, err = r.Trend(ctx, core.SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, from, to, core.FreshDays)
		return err
	})
	if len(want) != 60 || len(doc.Trend) != 60 {
		t.Fatalf("%d and %d days", len(want), len(doc.Trend))
	}
	for i, d := range doc.Trend {
		if d.Open != want[i].Total() || d.Exposed != wantExposed[i].Total() || d.Machines != want[i].Machines {
			t.Errorf("%s: %+v, the store has %d open, %d exposed, %d machines", d.Day, d, want[i].Total(), wantExposed[i].Total(), want[i].Machines)
		}
		// The store counts a machine as checked for days after a failed scan.
		// The report does not, so it never has more.
		if checked := d.Machines - d.NotChecked; checked > want[i].Checked {
			t.Errorf("%s: %d machines checked, the store has %d", d.Day, checked, want[i].Checked)
		}
	}
	last := doc.Trend[len(doc.Trend)-1]
	if last.NotChecked != doc.Machines.NotChecked() {
		t.Errorf("the last day has %d machines not checked, the report says %d", last.NotChecked, doc.Machines.NotChecked())
	}
}

// The same report about a period that is over, made at its end and made today,
// says the same about the period.
func TestAPeriodInThePast(t *testing.T) {
	b := newBench(t, estate{machines: 40, days: 100, feed: 4})
	end := sampleNow.Add(-20 * day).Truncate(day)
	def := core.ReportDefinition{Type: core.ReportChanges, Period: core.ReportPeriod{Kind: core.PeriodDates, From: end.Add(-30 * day), To: end}}
	doc := b.document(t, b.make(t, def))
	var open, exposed int
	b.view(t, func(r core.Reader) error {
		p, err := r.Trend(ctx, core.SpanFilter{}, core.DayOf(end.Add(-day)), core.DayOf(end.Add(-day)), 8)
		if err != nil {
			return err
		}
		q, err := r.Trend(ctx, core.SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, core.DayOf(end.Add(-day)), core.DayOf(end.Add(-day)), 8)
		open, exposed = p[0].Total(), q[0].Total()
		return err
	})
	if doc.Flow.End.All != open || doc.Flow.End.Exposed != exposed {
		t.Errorf("the period ends with %+v, the store had %d and %d", doc.Flow.End, open, exposed)
	}
	for _, c := range doc.Changes {
		if !c.At.IsZero() && (c.At.Before(doc.Period.From) || !c.At.Before(doc.Period.To)) {
			t.Fatalf("a change of %v is in the period %v to %v", c.At, doc.Period.From, doc.Period.To)
		}
	}
}

func TestEvidencePack(t *testing.T) {
	b := newBench(t, estate{machines: 40, days: 100, feed: 4})
	// A machine that somebody deleted in the period is still evidence.
	gone := b.machines[20]
	b.do(t, func(tx core.Tx) error { return tx.RemoveMachine(ctx, gone.ID, hale, sampleNow.Add(-time.Hour)) })
	r := b.make(t, core.ReportDefinition{Type: core.ReportEvidence, Title: "Evidence"})
	data := b.download(t, r, core.FormatZIP)
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	var names []string
	for _, f := range z.File {
		x, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if files[f.Name], err = io.ReadAll(x); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		names = append(names, f.Name)
	}
	if want := []string{"README.txt", "report.pdf", "scans.csv", "scan_targets.csv", "findings.csv", "finding_events.csv", "exceptions.csv", "machines.csv", "definition.json", "manifest.json"}; !slices.Equal(names, want) {
		t.Fatalf("files %v", names)
	}
	var manifest struct {
		Files []struct {
			Name   string `json:"name"`
			Rows   *int   `json:"rows"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil || len(manifest.Files) != 9 {
		t.Fatalf("manifest: %v, %d files", err, len(manifest.Files))
	}
	pdf := squeeze(pdfText(t, files["report.pdf"]))
	for _, f := range manifest.Files {
		if sha(files[f.Name]) != f.SHA256 || int64(len(files[f.Name])) != f.Size {
			t.Errorf("%s: the manifest does not fit the file", f.Name)
		}
		if f.Rows != nil {
			if n := len(b.rows(t, files[f.Name])) - 1; n != *f.Rows || n == 0 {
				t.Errorf("%s has %d rows, the manifest says %d", f.Name, n, *f.Rows)
			}
			if pdf != "" && !strings.Contains(pdf, f.SHA256[:16]) {
				t.Errorf("the PDF does not name the digest of %s", f.Name)
			}
		}
	}
	// The sum that the document prints is the one of the file.
	var d definition
	if err := json.Unmarshal(files["definition.json"], &d); err != nil {
		t.Fatal(err)
	}
	rows := b.rows(t, files["findings.csv"])
	state := slices.Index(rows[0], "state_at_end")
	by := map[string]int{}
	for _, x := range rows[1:] {
		by[x[state]]++
	}
	n := d.Findings
	if len(rows)-1 != n.Rows || by["open"] != n.Open || by["accepted"] != n.Accepted || by["false_alarm"] != n.FalseAlarm || by["closed"] != n.Closed || by["left_without_fix"] != n.LeftNoFix ||
		n.Open+n.Accepted+n.FalseAlarm+n.Closed+n.LeftNoFix != n.Rows {
		t.Errorf("rows %v, the definition says %+v", by, n)
	}
	if n.Accepted == 0 || n.Closed == 0 || n.LeftNoFix == 0 {
		t.Errorf("the sample is too small: %+v", n)
	}
	// The other reports say the same about the same period.
	closed := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportClosed, Formats: []core.ReportFormat{core.FormatJSON}}))
	if all := closed.Closed.Times[len(closed.Closed.Times)-1]; all.Closed != n.Closed || len(closed.Closed.Rows) != n.Closed+n.LeftNoFix {
		t.Errorf("the report of closed findings has %d with a fix and %d in all, the pack %+v", all.Closed, len(closed.Closed.Rows), n)
	}
	if closed.Findings.Open != n.Open || closed.Findings.Accepted != n.Accepted || closed.Findings.FalseAlarms != n.FalseAlarm {
		t.Errorf("open findings: %+v, the pack %+v", closed.Findings, n)
	}
	if !strings.Contains(string(files["machines.csv"]), gone.Name) || !strings.Contains(string(files["findings.csv"]), "machine_removed") {
		t.Error("the deleted machine is missing")
	}
	readme := string(files["README.txt"])
	for _, f := range names {
		if !strings.Contains(readme, f) {
			t.Errorf("the README does not explain %s", f)
		}
	}
	if !strings.Contains(readme, "does not prove that nobody with access to the database") {
		t.Error("the README does not say what a digest cannot prove")
	}
	if doc := b.document2(t, r); doc.Evidence.Findings != n.Rows {
		t.Error("the frozen document has other numbers")
	}
}

// document2 reads the document of a report that has no JSON format.
func (b *bench) document2(t testing.TB, r core.Report) *frozen.Document {
	t.Helper()
	var doc *frozen.Document
	b.view(t, func(rd core.Reader) error {
		raw, err := rd.ReportDocument(ctx, r.ID)
		if err == nil {
			doc, err = unmarshal(raw)
		}
		return err
	})
	return doc
}

// What the report says about a machine, for every state that one can have. A
// machine whose last scan failed is never counted as checked, however young
// its last good scan is.
func TestMachineStates(t *testing.T) {
	b := newBench(t, estate{})
	type want struct {
		state frozen.MachineState
		why   string
	}
	list := map[string]struct {
		edit func(m *core.Machine)
		want want
	}{
		"checked":       {func(m *core.Machine) {}, want{frozen.Checked, ""}},
		"eight-days":    {func(m *core.Machine) { m.LastGoodScanAt = sampleNow.Add(-8 * day) }, want{frozen.Checked, ""}},
		"nine-days":     {func(m *core.Machine) { m.LastGoodScanAt = sampleNow.Add(-9 * day) }, want{frozen.Late, "No scan was started for more than 8 days."}},
		"failed-now":    {func(m *core.Machine) { m.LastError = "dial tcp: account root refused" }, want{frozen.Failed, "The last scan failed."}},
		"never-started": {func(m *core.Machine) { m.LastGoodScanAt = time.Time{} }, want{frozen.Never, "No scan was started yet."}},
		"never-worked":  {func(m *core.Machine) { m.LastGoodScanAt, m.LastError = time.Time{}, "x" }, want{frozen.Never, "The last scan failed."}},
		"new-key":       {func(m *core.Machine) { m.LastGoodScanAt, m.HostKey = time.Time{}, core.HostKeyWaiting }, want{frozen.Never, "The host key waits for approval."}},
		"other-key":     {func(m *core.Machine) { m.LastError, m.HostKey = "x", core.HostKeyChanged }, want{frozen.Failed, "The host key changed. The login was refused."}},
		"no-login-key":  {func(m *core.Machine) { m.LastGoodScanAt, m.CredentialID = time.Time{}, "" }, want{frozen.Never, "No key was chosen for the login yet."}},
		"off":           {func(m *core.Machine) { m.Enabled, m.DisabledAt = false, sampleNow.Add(-day) }, want{frozen.Off, "Switched off by a person."}},
	}
	b.do(t, func(tx core.Tx) error {
		if err := tx.InsertCredential(ctx, core.Credential{ID: "key", Kind: "ssh_key", Name: "key", CreatedBy: hale, CreatedAt: sampleNow}, core.CredentialSecret{PrivateKey: core.Sealed("x")}); err != nil {
			return err
		}
		for name, x := range list {
			m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessSSH, Target: "ssh://root@" + name + ":22", CredentialID: "key", Enabled: true, HostKey: core.HostKeyApproved, OS: "Debian GNU/Linux 12 (bookworm)", Importance: core.ImportanceNormal, Internet: core.ReachUnknown,
				LastScanAt: sampleNow, LastGoodScanAt: sampleNow, CreatedBy: hale, CreatedAt: sampleNow.Add(-60 * day)}
			x.edit(&m)
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
		}
		return nil
	})
	r := b.make(t, core.ReportDefinition{Type: core.ReportCoverage})
	doc := b.document(t, r)
	for _, m := range doc.MachineList {
		if got := (want{m.State, m.Reason}); got != list[m.Name].want {
			t.Errorf("%s: %+v, want %+v", m.Name, got, list[m.Name].want)
		}
	}
	if m := doc.Machines; m.InScope != 10 || m.Checked != 2 || m.Failed != 2 || m.Late != 1 || m.Never != 4 || m.Off != 1 || m.NotChecked() != 7 {
		t.Errorf("%+v", m)
	}
	html := htmlText(b.download(t, r, core.FormatHTML))
	if !strings.Contains(html, squeeze("2 of 9 machines were checked.")) || strings.Contains(html, "accountroot") {
		t.Error("the answer of the report is wrong, or it has the text of an error")
	}
}

// Under 20 cases no number about time is shown, in no format.
func TestFewCases(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 60, feed: 2})
	for typ, bad := range map[core.ReportType]string{core.ReportTargets: "median", core.ReportClosed: "percent"} {
		r := b.make(t, core.ReportDefinition{Type: typ})
		doc := b.document(t, r)
		p, err := page.Build(doc, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range texts(p) {
			if strings.Contains(s, bad+" ") && !strings.HasPrefix(s, "The median counts") {
				t.Errorf("%s: %q", typ, s)
			}
		}
		if typ == core.ReportClosed {
			if doc.Closed.Curve.Enough || !slices.Contains(texts(p), "Too few") {
				t.Error("the report does not say that there are too few cases")
			}
			for _, row := range workbook(t, b.download(t, r, core.FormatXLSX))["Days open"][1:] {
				if row[3] != "" || row[4] != "" {
					t.Errorf("the workbook has a median of too few cases: %v", row)
				}
			}
		}
	}
}

// A machine without version data was checked, and an empty list of findings
// says little about it. No report may read as if nothing were wrong.
func TestMachinesWithVersionGaps(t *testing.T) {
	b := newBench(t, estate{})
	marks := map[string]core.VersionCheck{
		"covered":   {State: core.VersionFull},
		"partly":    {State: core.VersionPartial, NotCheckedN: 2},
		"none":      {State: core.VersionNone},
		"old":       {State: core.VersionFull, EndOfSupport: "2024-06-30"},
		"old-none":  {State: core.VersionNone, EndOfSupport: "2024-06-30"},
		"web-check": {},
		"web-mute":  {State: core.VersionUndecided, Web: true},
		"unread":    {State: core.VersionUnread},
	}
	b.do(t, func(tx core.Tx) error {
		for name, v := range marks {
			m := core.Machine{ID: core.NewID(), Name: name, Kind: core.AccessSSH, Target: "ssh://root@" + name + ":22", Enabled: true, HostKey: core.HostKeyApproved, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: hale, CreatedAt: sampleNow.Add(-60 * day)}
			if v.Web {
				m.Kind, m.Target = core.AccessWeb, "https://"+name
			}
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			if err := tx.MarkScanned(ctx, m.ID, core.ScanMark{At: sampleNow, OS: "Example Linux 7", Access: core.AccessState{Level: core.AccessFull}, Versions: v,
				OldPrograms: map[string][]core.OldProgram{"covered": {{Name: "sshd", Unit: "ssh.service"}}}[name],
				Containers:  map[string]*model.Containers{"covered": {Count: 12, Engines: []model.ContainerEngine{{Name: model.EngineDocker, Count: 12}}}, "partly": {Unknown: "the processes cannot be listed"}}[name]}); err != nil {
				return err
			}
		}
		return nil
	})
	const tail = "The version data does not cover 5 checked machines in full: for 2 there is none, the packages of 1 could not be read, 2 get no security fixes for everybody any more. Flaws can be missing there. " +
		"Containers run, or may run, on 2 checked machines. The scans did not look into them. 1 web address shows no version that every detection could compare, so its flaws are not known. On 1 machine a program runs since before its update or removal, so the old code is still there."
	for _, typ := range []core.ReportType{core.ReportExecutive, core.ReportTechnical, core.ReportRemediation, core.ReportCoverage} {
		r := b.make(t, core.ReportDefinition{Type: typ})
		doc := b.document(t, r)
		if m := doc.Machines; m.Checked != 8 || m.VersionGaps != 6 || m.NoVersionData != 2 || m.Unsupported != 2 || m.Restart != 1 || m.Undecided != 1 || m.Unread != 1 || m.Containers != 2 || m.Reduced != 2 {
			t.Errorf("%s: %+v", typ, m)
		}
		if html := htmlText(b.download(t, r, core.FormatHTML)); !strings.Contains(html, squeeze(tail)) {
			t.Errorf("the report %s does not say what the version data leaves open", typ)
		}
		if i := slices.IndexFunc(doc.MachineList, func(m frozen.Machine) bool { return m.Name == "covered" }); i < 0 || !strings.Contains(doc.MachineList[i].Restart, "sshd (ssh.service) runs since before it") {
			t.Errorf("%s: no word about the old program: %+v", typ, doc.MachineList)
		}
		if typ != core.ReportCoverage {
			continue
		}
		if len(doc.Coverage.VersionGaps) != 6 {
			t.Errorf("%+v", doc.Coverage.VersionGaps)
		}
		if table := string(b.download(t, r, core.FormatCSV)); !strings.Contains(table, "waits_for_restart,containers") || !strings.Contains(table, "12 containers run here (Docker). This scan did not look into them.") {
			t.Errorf("the table of the coverage report leaves the containers out: %s", table)
		}
		html := htmlText(b.download(t, r, core.FormatHTML))
		for _, want := range []string{"What the version data leaves open", "The version data covers this system only in part.", "The content has no version data for Example Linux 7.",
			"12 containers run here (Docker). This scan did not look into them.", "It is not known whether containers run here: the processes cannot be listed."} {
			if !strings.Contains(html, squeeze(want)) {
				t.Errorf("the coverage report does not have %q", want)
			}
		}
	}
}

// An open finding is no reason to be silent about what was not looked at.
func TestTechnicalReportNamesContainers(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 40, feed: 3})
	var machines []core.Machine
	b.do(t, func(tx core.Tx) error {
		list, err := tx.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{Limit: 10})
		if machines = list.Items; err != nil {
			return err
		}
		return tx.MarkScanned(ctx, machines[0].ID, core.ScanMark{At: sampleNow, OS: machines[0].OS, Access: core.AccessState{Level: core.AccessFull}, Versions: core.VersionCheck{State: core.VersionPartial, NotCheckedN: 2},
			Containers: &model.Containers{Count: 4, Engines: []model.ContainerEngine{{Name: model.EnginePodman, Count: 4}}}})
	})
	r := b.make(t, core.ReportDefinition{Type: core.ReportTechnical})
	doc := b.document(t, r)
	if !slices.ContainsFunc(doc.FindingList, func(f frozen.Finding) bool { return doc.MachineList[f.Machine].ID == machines[0].ID }) {
		t.Fatal("the machine has no open finding")
	}
	html := htmlText(b.download(t, r, core.FormatHTML))
	for _, want := range []string{"Containers run, or may run, on 1 checked machine. The scans did not look into them.", "The version data covers this system only in part.", "4 containers run here (Podman). This scan did not look into them.",
		"The software inside of containers is not in it."} {
		if !strings.Contains(html, squeeze(want)) {
			t.Errorf("the technical report does not have %q", want)
		}
	}
}

// With more findings than a report can hold, those that are exposed by
// version alone are counted and not listed. Every number about the present
// stays the same, and the report says what it leaves out.
func TestSummedReports(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 40, feed: 60})
	b.do(t, func(tx core.Tx) error { // dates for some, so that they count too
		_, _, err := tx.InsertTargetPolicy(ctx, core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: sampleNow.Add(-30 * day), SetBy: hale})
		return err
	})
	types := []core.ReportType{core.ReportExecutive, core.ReportTechnical, core.ReportRemediation, core.ReportChanges, core.ReportClosed, core.ReportTargets, core.ReportAccepted, core.ReportCoverage}
	owner := ""
	for _, typ := range types {
		b.svc.maxFindings = 0
		def := core.ReportDefinition{Type: typ}
		whole := b.document(t, b.make(t, def))
		if whole.Findings.Summed != 0 || whole.Findings.ByVersion < 200 {
			t.Fatalf("%s: %+v", typ, whole.Findings)
		}
		if names := lists.Unlisted(whole); len(names) > 0 {
			t.Errorf("%s: no column shows %q", typ, names)
		}
		for _, m := range whole.MachineList {
			owner = m.Owner
		}
		b.svc.maxFindings = whole.Findings.Open - whole.Findings.ByVersion + 60
		r := b.make(t, def)
		doc := b.document(t, r)
		if doc.Findings.Summed == 0 || doc.Findings.Summed > doc.Findings.ByVersion {
			t.Errorf("%s: %d of %d are only counted", typ, doc.Findings.Summed, doc.Findings.ByVersion)
		}
		summed := doc.Findings.Summed
		doc.Findings.Summed = 0
		if !reflect.DeepEqual(doc.Findings, whole.Findings) || doc.Machines != whole.Machines {
			t.Errorf("%s:\ngot  %+v %+v\nwant %+v %+v", typ, doc.Findings, doc.Machines, whole.Findings, whole.Machines)
		}
		if !reflect.DeepEqual(doc.Groups, whole.Groups) || !reflect.DeepEqual(doc.Coverage, whole.Coverage) || !reflect.DeepEqual(doc.Accepted, whole.Accepted) || !reflect.DeepEqual(doc.Settings, whole.Settings) {
			t.Errorf("%s: other groups, exceptions, settings or another coverage", typ)
		}
		if doc.Targets != nil && (!reflect.DeepEqual(doc.Targets.Ages, whole.Targets.Ages) || doc.Targets.NoDate != whole.Targets.NoDate) {
			t.Errorf("%s: %+v, want %+v", typ, doc.Targets.Ages, whole.Targets.Ages)
		}
		if len(doc.Updates) != len(whole.Updates) {
			t.Fatalf("%s: %d updates, want %d", typ, len(doc.Updates), len(whole.Updates))
		}
		for i, u := range doc.Updates {
			w := whole.Updates[i]
			for k := range w.Machines { // only the ids of the flaws are missing
				w.Machines[k].Detections, u.Machines[k].Detections = nil, nil
			}
			if !reflect.DeepEqual(u, w) {
				t.Errorf("%s:\ngot  %+v\nwant %+v", typ, u, w)
				break
			}
		}
		if len(doc.FindingList) > 0 && len(doc.FindingList)+summed != len(whole.FindingList) {
			t.Errorf("%s: %d findings are listed and %d counted, want %d", typ, len(doc.FindingList), summed, len(whole.FindingList))
		}
		html := htmlText(b.download(t, r, core.FormatHTML))
		if !strings.Contains(html, squeeze("they are counted and not listed one by one")) {
			t.Errorf("the report %s does not say what it leaves out", typ)
		}
	}
	if owner == "" {
		t.Fatal("no machine has an owner")
	}
}

// A package has another name on another system. An exception about one machine
// names the package of that machine.
func TestExceptionNamesItsPackage(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 40, feed: 60})
	doc := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportAccepted}))
	checked := 0
	b.view(t, func(rd core.Reader) error {
		for _, x := range doc.Accepted.Exceptions {
			e, err := rd.Exception(ctx, x.ID)
			if err != nil {
				return err
			}
			if e.Scope != core.ScopeFinding {
				continue
			}
			f, err := rd.Finding(ctx, e.FindingID)
			if err != nil {
				return err
			}
			if x.Package != "" && x.Package != f.Package && x.Package != f.Fix.Package {
				t.Errorf("%s on %s: the exception names %s, the finding %s", x.Detection, x.Machine, x.Package, f.Package)
			}
			checked++
		}
		return nil
	})
	if checked < 3 {
		t.Fatalf("only %d exceptions about one finding", checked)
	}
}
