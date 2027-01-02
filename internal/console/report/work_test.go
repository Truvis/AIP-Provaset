package report

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/txtout"
	"provaset/internal/model"
)

// The reports that count things to fix: their numbers, what they say about machines that
// nobody has scanned, and hostile text in every kind of file.

// whole is a definition of a type with everything that it can have.
func whole(typ core.ReportType, b *bench) core.ReportDefinition {
	def := core.ReportDefinition{Type: typ, Title: core.ReportTypeLabel(typ), Period: core.DefaultPeriod(typ)}
	for _, x := range core.ReportSections(typ) {
		def.Sections = append(def.Sections, x.Name)
	}
	if typ == core.ReportMachine {
		def.Scope.Machines = []string{b.machines[0].ID}
	}
	return def
}

// csvFiles reads a CSV, alone or several in an archive.
func csvFiles(t *testing.T, data []byte) map[string][][]string {
	t.Helper()
	out := map[string][][]string{}
	read := func(name string, data []byte) {
		r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
		rows, err := r.ReadAll()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = rows
	}
	if !bytes.HasPrefix(data, []byte("PK")) {
		read("", data)
		return out
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		part, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		read(f.Name, part)
	}
	return out
}

// TestWorkNumbers: every number of a report comes from the same rows, in every kind of file.
func TestWorkNumbers(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 60, feed: 4})
	r := b.make(t, whole(core.ReportManagement, b))
	list := b.make(t, whole(core.ReportLists, b))
	w, short := b.document(t, list).Work, b.document(t, r).Work
	if short.Numbers != w.Numbers || short.ByAnswer != w.ByAnswer || short.Total != w.Total || len(short.Rows) != 5 {
		t.Errorf("two reports have two sets of numbers: %+v and %+v", short.Numbers, w.Numbers)
	}
	if w.Numbers.ToFix == 0 || w.Total != w.Numbers.ToFix || len(w.Rows) != w.Total {
		t.Fatalf("%d to fix, %d in all and %d rows", w.Numbers.ToFix, w.Total, len(w.Rows))
	}
	late, attacked, answers, levels := 0, 0, core.AnswerCounts{}, core.SeverityCounts{}
	for _, x := range w.Rows {
		if !x.DueAt.IsZero() && x.DueAt.Before(b.clock) {
			late++
		}
		if x.Attacked {
			attacked++
		}
		answers.Add(x.Answer, 1)
		levels.Add(x.Severity)
	}
	if late != w.Numbers.Late || attacked != w.Numbers.Attacked || answers != w.ByAnswer || levels != w.Numbers.Severities {
		t.Errorf("the rows have %d late, %d used in attacks, %v and %v; the numbers say %+v and %+v", late, attacked, answers, levels, w.Numbers, w.ByAnswer)
	}
	things := 0
	for _, x := range short.People {
		things += x.Things
	}
	if things != w.Total {
		t.Errorf("the people have %d of %d", things, w.Total)
	}
	// Each machine stands in one group (MUST-HOLD 23).
	if n := w.Scanned + w.NotScanned + w.NotCompared + w.Paused; n != len(w.Machines) || n != 30 {
		t.Errorf("%d machines in the groups, %d in all", n, len(w.Machines))
	}
	// The lists have the same rows, and the head of each file the same number.
	if rows := csvFiles(t, b.download(t, list, core.FormatCSV))["vulnerabilities.csv"]; len(rows) != w.Total+1 {
		t.Errorf("the CSV has %d rows, want %d", len(rows)-1, w.Total)
	}
	if rows := workbook(t, b.download(t, list, core.FormatXLSX))["Vulnerabilities"]; len(rows) != w.Total+1 {
		t.Errorf("the workbook has %d rows, want %d", len(rows)-1, w.Total)
	}
	says := strconv.Itoa(w.Total)
	for _, f := range []core.ReportFormat{core.FormatText, core.FormatHTML, core.FormatMarkdown} {
		if !strings.Contains(string(b.download(t, r, f)), says) {
			t.Errorf("%s does not say %s", f, says)
		}
	}
	if text := pdfText(t, b.download(t, r, core.FormatPDF)); text != "" && !strings.Contains(squeeze(text), squeeze(r.Outline.Answer)) {
		t.Errorf("the PDF does not open with %q", r.Outline.Answer)
	}
	if r.Outline.Open != w.Total || r.Outline.Checked != w.Scanned || r.Outline.Machines != len(w.Machines) {
		t.Errorf("the outline says %+v", r.Outline)
	}
}

// TestShowIsTheFile: the preview has the pages of the PDF, with the same words.
func TestShowIsTheFile(t *testing.T) {
	b := newBench(t, estate{machines: 12, days: 40, feed: 1})
	for _, typ := range core.ReportKinds() {
		def := whole(typ, b)
		def.Formats = []core.ReportFormat{core.FormatPDF}
		shown, err := b.svc.Show(ctx, operator, def, core.FormatPDF)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		r := b.make(t, def)
		if !shown.About && shown.Pages != r.Outline.Pages {
			t.Errorf("%s: the preview has %d pages, the file %d", typ, shown.Pages, r.Outline.Pages)
		}
		if shown.Says != r.Outline.Answer {
			t.Errorf("%s: the preview says %q, the file %q", typ, shown.Says, r.Outline.Answer)
		}
		text := squeeze(pdfText(t, b.download(t, r, core.FormatPDF)))
		if text == "" {
			continue // no program here reads a PDF
		}
		for _, x := range shown.Sheets[0].Texts {
			if s := squeeze(x.Text); len(s) > 6 && !strings.Contains(text, s) && !strings.Contains(x.Text, "R-") {
				t.Errorf("%s: %q is in the preview and not in the file", typ, x.Text)
			}
		}
		made, err := b.svc.ShowMade(ctx, as(core.RoleViewer), r.ID)
		if err != nil || len(made.Sheets) == 0 || made.Says != shown.Says {
			t.Errorf("%s: a report that was made shows %q, %v", typ, made.Says, err)
		}
	}
	if _, err := b.svc.Show(ctx, as(core.RoleViewer), whole(core.ReportWork, b), core.FormatPDF); core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("a viewer makes a preview: %v", err)
	}
}

// drawnOf are the pages of a document that a test has written.
func drawnOf(t *testing.T, typ core.ReportType, w *frozen.Work, change func(d *frozen.Document)) *page.Page {
	t.Helper()
	d := &frozen.Document{Format: frozen.Format, ID: core.NewID(), Type: typ, Title: core.ReportTypeLabel(typ), AsOf: sampleNow, Zone: "UTC", Sections: core.ReportUsual(typ), MachineList: []frozen.Machine{}, Work: w}
	d.Content.Known, d.Content.Version = true, 42
	for i := range w.Machines {
		w.Machines[i].Machine = i
		d.MachineList = append(d.MachineList, frozen.Machine{ID: core.NewID(), Name: "host-" + strconv.Itoa(i), Owner: "Web"})
	}
	if change != nil {
		change(d)
	}
	p, err := page.Build(d, core.MaxReportRows)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWorkDates: one date kept, three that are over and still open: a quarter was kept
// (MUST-HOLD 10).
func TestWorkDates(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, Quarters: []frozen.WorkQuarter{{Name: "2026-Q4", From: sampleNow.AddDate(0, -2, 0), To: sampleNow.AddDate(0, 0, 7), Met: 1, Passed: 3}}}
	p := drawnOf(t, core.ReportManagement, w, func(d *frozen.Document) { d.Sections = append(d.Sections, core.PartDates) })
	if s := allText(t, p); !strings.Contains(s, "25%") || strings.Contains(s, "100%") {
		t.Errorf("the dates kept: %s", s)
	}
	w.Quarters, w.NoDates = nil, true
	p = drawnOf(t, core.ReportManagement, w, func(d *frozen.Document) { d.Sections = append(d.Sections, core.PartDates) })
	if s := allText(t, p); !strings.Contains(s, "No due dates are set") || strings.Contains(s, "0 late") || strings.Contains(s, "0%") {
		t.Errorf("without due dates: %s", s)
	}
}

// TestQuartersCountThings: a quarter counts each thing to fix once, as the pages do. What is
// still open adds up to the number of late ones, and what scans have closed is what the
// findings themselves say.
func TestQuartersCountThings(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 150, feed: 3})
	dates := 0
	for _, scope := range []core.Scope{{}, {Machines: []string{b.machines[0].ID, b.machines[4].ID}}} {
		def := core.ReportDefinition{Type: core.ReportManagement, Sections: []string{core.PartDates}, Scope: scope}
		doc := b.document(t, b.make(t, def))
		w, open := doc.Work, 0
		if len(w.Quarters) == 0 {
			t.Fatal("no quarter")
		}
		late := map[core.Fix]time.Time{}
		all := whole(core.ReportLists, b)
		all.Scope = scope
		for _, r := range b.document(t, b.make(t, all)).Work.Rows {
			if r.Late(b.clock) {
				fix, err := core.ParseFixKey(r.Key)
				if err != nil {
					t.Fatal(err)
				}
				late[fix] = r.DueAt
			}
		}
		for _, q := range w.Quarters {
			open += q.Passed
			closed := map[core.Fix][2]int{}
			b.view(t, func(r core.Reader) error {
				return each(ctx, func(p core.Page) (core.List[core.Finding], error) {
					return r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingResolved}, Machines: scope.Machines}, core.SortFindingClosed, core.Descending, p)
				}, func(f core.Finding) error {
					if f.DueAt.IsZero() || f.ClosedAt.Before(q.From) || !f.ClosedAt.Before(q.To) {
						return nil
					}
					x := closed[f.Fix.Thing()]
					x[btoi(f.ClosedAt.After(f.DueAt))]++
					closed[f.Fix.Thing()] = x
					return nil
				})
			})
			met, missed := 0, 0
			for fix, x := range closed {
				if due, is := late[fix]; is && due.Before(q.To) {
					continue
				}
				met, missed = met+btoi(x[1] == 0), missed+btoi(x[1] > 0)
			}
			if q.Met != met || q.Missed != missed {
				t.Errorf("%s with %d machines: %d kept and %d late, want %d and %d", q.Name, len(scope.Machines), q.Met, q.Missed, met, missed)
			}
			dates += q.Dates()
		}
		if open != w.Numbers.Late || open != len(late) {
			t.Errorf("%d are still open in the quarters, %d are late, %d in the list", open, w.Numbers.Late, len(late))
		}
	}
	if dates == 0 {
		t.Error("the sample has no due dates")
	}
}

// TestCameBack: what came back is what the history of the findings has.
func TestCameBack(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 150, feed: 3})
	b.view(t, func(r core.Reader) error {
		from, to := b.clock.AddDate(0, 0, -150), b.clock
		back, err := r.CameBack(ctx, from, to)
		if err != nil {
			return err
		}
		events := 0
		err = each(ctx, func(pg core.Page) (core.List[core.FindingChangeRow], error) {
			return r.FindingChanges(ctx, core.ChangeFilter{From: from, To: to, Kinds: []core.EventKind{core.EventReopened}}, pg)
		}, func(core.FindingChangeRow) error { events++; return nil })
		if len(back) != events || events == 0 {
			t.Errorf("%d came back, the history has %d", len(back), events)
		}
		return err
	})
}

// TestWorkWithoutAttackData: when nobody knows what attackers use, no number says zero
// (MUST-HOLD 4).
func TestWorkWithoutAttackData(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, Total: 1}
	w.Numbers.ToFix, w.Numbers.Severities.High = 1, 1
	w.Rows = []core.VulnRow{{Vulnerability: core.Vulnerability{Title: "OpenSSH is out of date", Severity: model.LevelHigh, Answer: core.AnswerYes, Machines: 1}}}
	s := allText(t, drawnOf(t, core.ReportManagement, w, func(d *frozen.Document) { d.Content.AttacksMissing = "not_published" }))
	if !strings.Contains(s, "attack") || regexp.MustCompile(`(?i)(none|no one|0 of 1|not one) (is|are)? ?used in attacks`).MatchString(s) {
		t.Errorf("without attack data: %s", s)
	}
	// With one of the lists, what it names counts, and there can be more.
	w.Numbers.Attacked = 1
	s = allText(t, drawnOf(t, core.ReportManagement, w, func(d *frozen.Document) { d.Content.AttacksMissing = model.AttackOneList }))
	if !strings.Contains(s, "1 of 1 is used in attacks, and there can be more: only CISA's list of attacked flaws was read.") || strings.Contains(s, "no lists about attacks") {
		t.Errorf("with one list: %s", s)
	}
	w.Numbers.Attacked = 0
	if known := allText(t, drawnOf(t, core.ReportManagement, w, nil)); known == s {
		t.Error("with attack data it says the same")
	}
}

// TestWorkNotScanned: a machine that nobody has read is named, in every type, and never looks
// clean (MUST-HOLD 16).
func TestWorkNotScanned(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkNotScanned, Trouble: core.TroubleLogin}}, NotScanned: 1}
	for _, typ := range core.ReportKinds() {
		s := allText(t, drawnOf(t, typ, w, nil))
		if !strings.Contains(s, "host-0") || !regexp.MustCompile(`(?i)not scanned|no scan|not read`).MatchString(s) || regexp.MustCompile(`(?i)nothing to fix|nothing is open|nothing was fixed`).MatchString(s) {
			t.Errorf("%s: %s", typ, s)
		}
	}
	w = &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}, {State: frozen.WorkPaused}, {State: frozen.WorkNotCompared}}, Scanned: 1, Paused: 1, NotCompared: 1, LastScanAt: sampleNow}
	s := allText(t, drawnOf(t, core.ReportManagement, w, nil))
	for _, want := range []string{"host-1", "host-2", "aused", "1 of 3"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q is not in %s", want, s)
		}
	}
}

// TestWorkBeforeTheFirstScan: a time in which nobody scanned is no time without a fix.
func TestWorkBeforeTheFirstScan(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, FirstScan: core.DayOf(sampleNow.AddDate(0, 0, -3))}
	proof := func(from, to int) string {
		return allText(t, drawnOf(t, core.ReportProof, w, func(d *frozen.Document) {
			d.Period = &frozen.Period{Kind: core.PeriodDates, From: sampleNow.AddDate(0, 0, from), To: sampleNow.AddDate(0, 0, to)}
		}))
	}
	if s := proof(-30, -10); !strings.Contains(s, "Nobody scanned in this time") || strings.Contains(s, "Nothing was fixed") || strings.Contains(s, "Nothing came back") {
		t.Errorf("before the first scan: %s", s)
	}
	if s := proof(-30, 0); !strings.Contains(s, "The first scan was on 22 December 2026") {
		t.Errorf("a time that began before it: %s", s)
	}
	if s := proof(-2, 0); strings.Contains(s, "The first scan") || !strings.Contains(s, "Nothing was fixed in this time") {
		t.Errorf("a time after it: %s", s)
	}
}

// TestWorkKeepsTheRating: an answer never lowers what something was rated, and each of the five
// answers has its reason.
func TestWorkKeepsTheRating(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow}
	for i, a := range core.Answers() {
		w.Rows = append(w.Rows, core.VulnRow{Vulnerability: core.Vulnerability{Title: "Thing " + strconv.Itoa(i), Severity: model.LevelCritical, Answer: a, Machines: 1}, Why: "Reason " + strconv.Itoa(i)})
		w.ByAnswer.Add(a, 1)
	}
	w.Total = len(w.Rows)
	w.Numbers.ToFix, w.Numbers.Severities.Critical = w.Total, w.Total
	p := drawnOf(t, core.ReportLists, w, func(d *frozen.Document) { d.Sections = []string{core.PartOpen} })
	n := 0
	for _, s := range p.Sections {
		for _, x := range s.Blocks {
			if table, ok := x.(*page.Table); ok {
				for _, r := range table.Rows {
					row := ""
					for _, c := range r.Cells {
						row += page.CellText(c, " ") + "|"
					}
					if !strings.HasPrefix(row, "Critical|") || !strings.Contains(row, core.Answers()[n].Word()) || !strings.Contains(row, "Reason "+strconv.Itoa(n)) {
						t.Errorf("the row of %s: %s", core.Answers()[n], row)
					}
					n++
				}
			}
		}
	}
	if n != 5 {
		t.Errorf("%d rows", n)
	}
}

// TestWorkNoZero: no zero stands beside a machine that the last scan did not read, as on the
// page of the machines. What is known to be open there stays.
func TestWorkNoZero(t *testing.T) {
	zeros := "0 0 0 0 0"
	about := func(typ core.ReportType, parts []string, x frozen.WorkMachine) (string, [][]any) {
		w := &frozen.Work{Machines: []frozen.WorkMachine{x}, NotScanned: 1, LastScanAt: sampleNow}
		w.Numbers.Severities, w.Numbers.ToFix = x.Severities, x.Severities.Total()
		if x.State == frozen.WorkScanned {
			w.Scanned, w.NotScanned = 1, 0
		}
		var d *frozen.Document
		var out bytes.Buffer
		if err := txtout.Write(&out, drawnOf(t, typ, w, func(doc *frozen.Document) {
			d = doc
			d.Sections, d.MachineList[0].LastGood = parts, sampleNow.AddDate(0, 0, -1)
		})); err != nil {
			t.Fatal(err)
		}
		sheets, err := page.WorkSheets(d)
		if err != nil {
			t.Fatal(err)
		}
		var rows [][]any
		for _, l := range sheets {
			if l.Name == "Machines" || l.Name == "Totals" {
				for i := range l.Len {
					rows = append(rows, l.Row(i))
				}
			}
		}
		return strings.Join(strings.Fields(out.String()), " "), rows
	}
	failed := frozen.WorkMachine{State: frozen.WorkNotScanned, Trouble: core.TroubleNoAnswer}
	known := failed
	known.Severities.High = 2
	both := []string{core.PartTotals, core.PartMachines}
	for _, typ := range []core.ReportType{core.ReportLists, core.ReportMachine} {
		if s, rows := about(typ, both, failed); strings.Contains(s, zeros) || strings.Contains(s, "0 critical") || slices.ContainsFunc(rows, func(r []any) bool {
			return slices.Contains(r[1:], any(0)) && r[0] != "Machines scanned" && r[0] != "Machines paused" && r[0] != "Accepted"
		}) {
			t.Errorf("%s: a machine that was not scanned looks clean: %s\n%v", typ, s, rows)
		}
	}
	if s, _ := about(core.ReportLists, both, known); !strings.Contains(s, "0 2 0 0 0") {
		t.Errorf("what is known to be open is gone: %s", s)
	}
	if s, _ := about(core.ReportLists, both, frozen.WorkMachine{State: frozen.WorkScanned}); !strings.Contains(s, zeros) {
		t.Errorf("a machine that was read has its zeros: %s", s)
	}
}

// TestWorkOfAPreview: a preview reads the vulnerabilities of the first machines only. The others
// are not in its list: with a zero they would look clean.
func TestWorkOfAPreview(t *testing.T) {
	w := &frozen.Work{Machines: make([]frozen.WorkMachine, 3), Scanned: 3, LastScanAt: sampleNow, Cut: 2}
	for i := range w.Machines {
		w.Machines[i].State = frozen.WorkScanned
	}
	s := allText(t, drawnOf(t, core.ReportLists, w, func(d *frozen.Document) { d.Sections = []string{core.PartMachines} }))
	if !strings.Contains(s, "host-1") || strings.Contains(s, "host-2") {
		t.Errorf("the list of a preview: %s", s)
	}
}

// TestWorkCut: a list that is cut says how long it is.
func TestWorkCut(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, Total: core.MaxReportRows + 700}
	w.Numbers.ToFix, w.Numbers.Severities.Low = w.Total, w.Total
	for range w.Total {
		w.Rows = append(w.Rows, core.VulnRow{Vulnerability: core.Vulnerability{Title: "A thing", Severity: model.LevelLow, Answer: core.AnswerYes, Machines: 1}})
	}
	p := drawnOf(t, core.ReportLists, w, func(d *frozen.Document) { d.Sections = []string{core.PartOpen} })
	if s := allText(t, p); !regexp.MustCompile(`[\d,]+ of 20,700 are shown|[\d,]+ of [\d,]+ are shown`).MatchString(s) {
		t.Errorf("the cut list does not name its total: %.300s", s)
	}
	if p.TotalRows != w.Total || p.Rows >= w.Total {
		t.Errorf("%d of %d rows", p.Rows, p.TotalRows)
	}
}

// TestWorkFixed: what was closed stands with the version that a scan has read, and what came
// back stands beside it (MUST-HOLD 24.7).
func TestWorkFixed(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 80, feed: 3})
	def := whole(core.ReportProof, b)
	def.Period = core.ReportPeriod{Kind: core.PeriodDays, Days: 60}
	doc := b.document(t, b.make(t, def))
	w := doc.Work
	if len(w.Fixed) == 0 {
		t.Fatal("nothing was fixed in the sample")
	}
	for _, x := range w.Fixed {
		if len(x.On) == 0 {
			t.Errorf("%s was fixed on no machine", x.Title)
		}
		for _, m := range x.On {
			if m.At.Before(doc.Period.From) || m.At.After(doc.Period.To) {
				t.Errorf("%s was fixed on %s, outside of %s to %s", x.Title, m.At, doc.Period.From, doc.Period.To)
			}
		}
	}
	p, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		t.Fatal(err)
	}
	s := allText(t, p)
	if !strings.Contains(s, "were fixed") && !strings.Contains(s, "was fixed") || !strings.Contains(s, " has ") {
		t.Errorf("the proof: %.400s", s)
	}
	if n := len(w.Back); n > 0 && strings.Contains(s, "Nothing came back") {
		t.Errorf("%d came back and the report says nothing did", n)
	}
}

// TestWorkWithHostileText: a name of a machine is text in every kind of file. It is no
// formula, no markup, no link and no control sign.
func TestWorkWithHostileText(t *testing.T) {
	b := hostileBench(t)
	for _, x := range strings.Fields("details summary caption header footer code i colgroup col") { // of the template plain.html
		ownTags[x] = true
	}
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: `<script>1</script>`, PreparedBy: `"><img src=x>`, Contact: `</style>`, Footer: "=1+1", Accent: "#0a6b80"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range core.ReportKinds() { // the two about one thing are in internal/console/demo
		def := whole(typ, b)
		def.Title, def.BrandID, def.Formats = `=1+1 <script>alert(1)</script>`, brand.ID, core.ReportFormats(typ)
		r := b.make(t, def)
		html := string(b.download(t, r, core.FormatHTML))
		for _, m := range openTag.FindAllStringSubmatch(html, -1) {
			if !ownTags[strings.ToLower(m[2])] {
				t.Errorf("%s: the HTML has a tag <%s that the template does not write", typ, m[2])
			}
		}
		for _, bad := range []string{"<script", "onerror=alert(1)>", "href=\"javascript", "\u202e", "\u200b", "\x00", "scanaccount", "secretlogin", "</style><", "http-equiv=\"refresh"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s: the HTML has %q", typ, bad)
			}
		}
		for name, rows := range csvFiles(t, b.download(t, r, core.FormatCSV)) {
			for _, row := range rows {
				for _, c := range row {
					if c == "" {
						continue
					}
					if _, err := strconv.ParseFloat(c, 64); err != nil && strings.ContainsRune("=+-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20", []rune(c)[0]) {
						t.Errorf("%s %s: a cell begins like a formula: %q", typ, name, c)
					}
					if strings.ContainsAny(c, "\r\x00\u202e") || strings.Contains(c, "scanaccount") || strings.Contains(c, "secretlogin") {
						t.Errorf("%s %s: a cell has %q", typ, name, c)
					}
				}
			}
		}
		workbook(t, b.download(t, r, core.FormatXLSX)) // reads every sheet, and fails on a formula
		for _, f := range []core.ReportFormat{core.FormatDOCX, core.FormatPPTX} {
			o := readOffice(t, b.download(t, r, f)) // every part is XML, and every link leads into the file
			if text := o.text(); strings.Contains(text, "scanaccount") || strings.ContainsAny(text, "\u202e\x00") {
				t.Errorf("%s: the %s has an account or a hidden sign", typ, f)
			}
		}
		if text := string(b.download(t, r, core.FormatText)); strings.ContainsAny(text, "\x1b\x00\u202e\u200b\x07") || strings.Contains(text, "scanaccount") || strings.Contains(text, "secretlogin") {
			t.Errorf("%s: the text has a control sign or an account", typ)
		}
		checkMarkdown(t, string(b.download(t, r, core.FormatMarkdown)))
		if text := pdfText(t, b.download(t, r, core.FormatPDF)); strings.Contains(text, "scanaccount") || strings.Contains(text, "secretlogin") {
			t.Errorf("%s: the PDF names an account", typ)
		}
		if shown, err := b.svc.Show(ctx, operator, def, core.FormatPDF); err != nil || len(shown.Sheets) == 0 {
			t.Errorf("%s has no preview: %v", typ, err)
		} else {
			for _, x := range shown.Sheets[0].Texts {
				if strings.ContainsAny(x.Text, "\u202e\u200b\x00\u00a0") {
					t.Errorf("%s: the preview has %q", typ, x.Text)
				}
			}
		}
	}
}

// TestOldPlansMakeTheNewKinds: a plan of version 1 makes the report of today, and one that
// hands rows to a program stays as it was.
func TestOldPlansMakeTheNewKinds(t *testing.T) {
	b := newBench(t, estate{machines: 6, days: 20})
	save := func(name string, def core.ReportDefinition) core.ReportPlan {
		t.Helper()
		def.Title = name
		x, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: name, Definition: def, Destinations: []string{}, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, x := range []struct {
		name string
		def  core.ReportDefinition
		want core.ReportType
		part string
	}{
		{"Board", core.ReportDefinition{Type: core.ReportExecutive, Formats: []core.ReportFormat{core.FormatPDF}, Period: core.DefaultPeriod(core.ReportExecutive), Sections: []string{"answer", "trend"}}, core.ReportManagement, core.PartTrend},
		{"Fixes", core.ReportDefinition{Type: core.ReportRemediation, Formats: []core.ReportFormat{core.FormatPDF, core.FormatXLSX}}, core.ReportWork, core.PartTasks},
		{"Closed", core.ReportDefinition{Type: core.ReportClosed, Formats: []core.ReportFormat{core.FormatPDF}, Period: core.ReportPeriod{Kind: core.PeriodPreviousMonth}}, core.ReportProof, ""},
		{"Rows", core.ReportDefinition{Type: core.ReportTechnical, Formats: []core.ReportFormat{core.FormatJSON}}, core.ReportTechnical, ""},
		{"Changes", core.ReportDefinition{Type: core.ReportChanges, Formats: []core.ReportFormat{core.FormatPDF}, Period: core.DefaultPeriod(core.ReportChanges)}, core.ReportChanges, ""},
	} {
		made, err := b.svc.RunPlan(ctx, operator, save(x.name, x.def).ID)
		if err != nil || len(made) != 1 {
			t.Fatalf("%s: %v", x.name, err)
		}
		d := made[0].Definition
		if d.Type != x.want || d.Title != x.name || x.part != "" && len(d.Sections) > 0 && !slices.Contains(d.Sections, x.part) || d.Period != x.def.Period && x.want != core.ReportManagement {
			t.Errorf("%s makes %+v", x.name, d)
		}
		b.svc.step(ctx)
		if r := b.report(t, made[0].ID); r.State != core.ReportReady {
			t.Errorf("%s is %s: %s", x.name, r.State, r.Error)
		}
	}
}

// TestMarkAndKeep: what an admin decided holds for the next report, and a mark of its own
// stays.
func TestMarkAndKeep(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 10})
	def := whole(core.ReportManagement, b)
	def.Formats = []core.ReportFormat{core.FormatText}
	has := func(r core.Report, want string) {
		t.Helper()
		if s := string(b.download(t, r, core.FormatText)); !strings.Contains(s, want) {
			t.Errorf("the foot of the report has not %q:\n%s", want, s[max(0, len(s)-300):])
		}
	}
	r := b.make(t, def)
	has(r, "Internal. ")
	if d := r.ExpiresAt.Sub(r.CreatedAt); d != 400*day {
		t.Errorf("it stays %v", d)
	}
	if err := b.svc.SaveSettings(ctx, as(core.RoleAdmin), core.ReportSettings{Mark: core.StampConfidential, KeepDays: 730}); err != nil {
		t.Fatal(err)
	}
	r = b.make(t, def)
	has(r, "Confidential. ")
	if d := r.ExpiresAt.Sub(r.CreatedAt); d != 730*day {
		t.Errorf("it stays %v", d)
	}
	def.Handling = "TLP:AMBER"
	has(b.make(t, def), "TLP:AMBER")
	for _, in := range []core.ReportSettings{{Mark: "Secret"}, {KeepDays: 5}} {
		if err := b.svc.SaveSettings(ctx, as(core.RoleAdmin), in); core.AsError(err).Code != core.CodeInvalid {
			t.Errorf("%+v is stored: %v", in, err)
		}
	}
	if err := b.svc.SaveSettings(ctx, operator, core.ReportSettings{}); core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("an operator decides: %v", err)
	}
}

// TestWorkProgramsAsOnTheirPage: a report says about the programs and ports of a machine what its
// page says. A program whose file was deleted has no update that waits, the installed version is
// not the one that still runs, and what nobody could see is not known.
func TestWorkProgramsAsOnTheirPage(t *testing.T) {
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow}
	w.Software = &frozen.WorkSoftware{Known: true, PortsRead: true, Packages: []frozen.WorkPackage{}, Programs: []frozen.WorkProgram{
		{Name: "worker", Old: true, Gone: true, NoPackage: true}, {Name: "sshd", Package: "openssh-server", Version: "1:9.2p1-2+deb12u3", Old: true, OldFile: true}, {Name: "cron", Package: "cron", Version: "3.0pl1-162", ByName: true}},
		Ports: []frozen.WorkPort{{Port: 22, Proto: "tcp", Program: "sshd", Package: "openssh-server", Likely: true, Reach: "The whole network", Unless: "If no firewall stops it", Who: core.PortNetwork},
			{Port: 9100, Proto: "tcp", NoProgram: true, Reach: "Only this machine", Who: core.PortSelf}}}
	s := regexp.MustCompile(`","Style":\d+,"Link":"[^"]*","Mark":"[^"]*"\},\{"Text":"`).ReplaceAllString(allText(t, drawnOf(t, core.ReportMachine, w, nil)), "") // the parts of a line
	for _, want := range []string{"Its file is gone", "Older than 1:9.2p1-2+deb12u3", "The old version still runs", "Likely cron", "Likely sshd", "If no firewall stops it", "No program of this machine"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q is not in %s", want, s)
		}
	}
	if n := strings.Count(s, "The old version still runs"); n != 1 {
		t.Errorf("%d programs run in an old version: %s", n, s)
	}
}
