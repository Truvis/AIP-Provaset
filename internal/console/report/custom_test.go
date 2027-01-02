package report

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/lists"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pdfout"
	"provaset/internal/model"
)

var jsonOnly = []core.ReportFormat{core.FormatJSON}

func custom(items ...core.ReportItem) core.ReportDefinition {
	return core.ReportDefinition{Type: core.ReportCustom, Title: "Own", Formats: jsonOnly, Items: items}
}

// wholeDocument has the data of every part: one document for the first half of
// them, one for the second.
func wholeDocuments(t *testing.T, b *bench) []*frozen.Document {
	t.Helper()
	var out []*frozen.Document
	parts := core.CustomParts()
	for half := range slices.Chunk(parts, core.MaxReportItems-1) {
		var items []core.ReportItem
		for _, p := range half {
			x := core.ReportItem{Section: p.Key}
			if slices.Contains(p.Groups, core.ByScan) {
				x.Group = core.ByScan // so that the document names the scans
			}
			if p.Key == "technical.findings" {
				items, x.Detail = append(items, x), core.DetailFull // and has the chains of checks
				x.Group = ""
			}
			items = append(items, x)
		}
		out = append(out, b.document(t, b.make(t, custom(items...))))
	}
	return out
}

func buildItem(t *testing.T, d *frozen.Document, x core.ReportItem) *page.Page {
	t.Helper()
	doc := *d
	doc.Items = []core.ReportItem{x}
	p, err := page.Build(&doc, core.MaxReportRows)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sections) != 3 && x.Section != "technical.findings" || p.Sections[0].Key != core.SectionAbout || p.Sections[len(p.Sections)-1].Key != core.SectionLimits {
		t.Fatalf("%+v: %d sections", x, len(p.Sections))
	}
	for _, s := range p.Sections {
		if s.Name == "" || len(s.Blocks) == 0 {
			t.Errorf("%+v: the section %q is empty", x, s.Name)
		}
	}
	return p
}

// Every part of a custom report works alone and with every choice it offers:
// each column, each group, each level of detail, sorted by each column, with
// few rows and without charts. The files have the same rows.
func TestEveryChoiceOfEveryPart(t *testing.T) {
	for _, e := range []estate{{}, {machines: 40, days: 90, feed: 3}} {
		b := newBench(t, e)
		for _, doc := range wholeDocuments(t, b) {
			for _, x := range doc.Items {
				part, _ := core.CustomPartOf(x.Section)
				plain := buildItem(t, doc, core.ReportItem{Section: part.Key})
				total := plain.TotalRows
				without := buildItem(t, doc, core.ReportItem{Section: part.Key, NoCharts: true, Heading: "My words"})
				if without.Sections[1].Name != "My words" {
					t.Errorf("%s: the heading is %q", part.Key, without.Sections[1].Name)
				}
				for _, bl := range without.Sections[1].Blocks {
					switch v := bl.(type) {
					case *page.Chart, page.Bar:
						t.Errorf("%s has a drawing without charts", part.Key)
					case *page.Table:
						for _, r := range v.Rows {
							for _, c := range r.Cells {
								if c.Bar != nil {
									t.Errorf("%s has bars in a table without charts", part.Key)
								}
							}
						}
					}
				}
				if !part.List() {
					continue
				}
				rows, ok := lists.Of(doc, part.Key)
				if !ok || e.machines > 0 && plain.TotalRows != rows.Len && part.Key != "accepted.ending_soon" && part.Key != "executive.not_checked_short" && part.Key != "closed.reopened_later" {
					t.Errorf("%s: the page counts %d rows, the file has %d", part.Key, plain.TotalRows, rows.Len)
				}
				total = rows.Len
				for _, c := range part.Columns {
					if total > 0 {
						if _, ok := rows.Row(0)[c]; !ok {
							t.Errorf("%s: no value for the column %s", part.Key, c)
						}
					}
				}
				for _, g := range append([]core.GroupBy{core.ByNothing}, part.Groups...) {
					for _, d := range part.Details {
						p := buildItem(t, doc, core.ReportItem{Section: part.Key, Group: g, Detail: d, Rows: 5})
						if d == core.DetailSummary || total == 0 || g == "" && d == "" {
							continue
						}
						if p.TotalRows != total || p.Rows != min(total, 5) {
							t.Errorf("%s by %q, %q: %d of %d rows, want 5 of %d", part.Key, g, d, p.Rows, p.TotalRows, total)
						}
						if all := strings.Join(texts(p), "\n"); total > 5 && !strings.Contains(all, "Showing 5 of ") {
							t.Errorf("%s by %q, %q does not say that it is cut", part.Key, g, d)
						}
					}
				}
				for _, c := range part.Columns {
					for _, down := range []bool{false, true} {
						order := rows.Order(core.ReportItem{Sort: c, Descending: down})
						seen := map[int]bool{}
						for _, i := range order {
							seen[i] = true
						}
						if len(seen) != total {
							t.Errorf("%s sorted by %s has %d of %d rows", part.Key, c, len(seen), total)
						}
					}
				}
				for few := range slices.Chunk(part.Columns, 7) {
					buildItem(t, doc, core.ReportItem{Section: part.Key, Columns: few})
				}
				buildItem(t, doc, core.ReportItem{Section: part.Key, Columns: part.Columns, Sort: part.Columns[0]})
			}
			if n, err := lists.XLSX(io.Discard, doc, nil, page.Titles(doc)); err != nil || n != lists.Total(doc) {
				t.Errorf("the workbook has %d rows, the document %d: %v", n, lists.Total(doc), err)
			}
		}
	}
}

// Rows stand in the order that was asked for: priorities by their weight, and
// what is not known at the end.
func TestSortAndGroup(t *testing.T) {
	b := newBench(t, estate{machines: 40, days: 90, feed: 3})
	doc := b.document(t, b.make(t, custom(core.ReportItem{Section: "technical.findings"})))
	rows, _ := lists.Of(doc, "technical.findings")
	for _, down := range []bool{false, true} {
		last := -1
		for k, i := range rows.Order(core.ReportItem{Sort: "priority", Descending: down}) {
			rank := model.Level(rows.Row(i)["priority"].(string)).Rank()
			if k > 0 && (down && rank > last || !down && rank < last) {
				t.Fatalf("priority %d after %d, descending %v", rank, last, down)
			}
			last = rank
		}
		gone := false
		for _, i := range rows.Order(core.ReportItem{Sort: "due_at", Descending: down}) {
			zero := rows.Row(i)["due_at"].(time.Time).IsZero()
			if gone && !zero {
				t.Fatal("a finding without a due date stands before one with a date")
			}
			gone = zero
		}
	}
	p := buildItem(t, doc, core.ReportItem{Section: "technical.findings", Group: core.ByOwner, Columns: []string{"machine", "detection_id"}})
	groups, inside := 0, 0
	for _, bl := range p.Sections[1].Blocks {
		if x, ok := bl.(*page.Table); ok {
			for _, r := range x.Rows {
				if r.Kind == page.Group {
					groups++
				} else {
					inside++
				}
			}
		}
	}
	owners := map[string]bool{}
	for i := range rows.Len {
		owners[strings.ToLower(rows.Row(i)["owner"].(string))] = true
	}
	if groups != len(owners) || inside != rows.Len {
		t.Errorf("%d groups and %d rows, want %d and %d", groups, inside, len(owners), rows.Len)
	}
}

// What a choice leaves out is counted. Nothing disappears without a word.
func TestCustomReportSaysWhatItLeavesOut(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 90, feed: 4})
	all := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportTechnical, Formats: jsonOnly}))
	open := all.Findings.Open
	total := func(d *frozen.Document) int { return d.Findings.Open + d.Findings.LeftOut + d.Findings.NotPicked }
	exposed := func(d *frozen.Document) int {
		return d.Findings.Exposed + d.Findings.LeftOutExposed + d.Findings.NotPickedExposed
	}
	var one, other frozen.Finding
	for _, f := range all.FindingList {
		if f.State == core.FindingOpen && f.Machine != one.Machine {
			if one.ID == "" {
				one = f
			} else if other.ID == "" {
				other = f
			}
		}
	}
	machineOf := func(f frozen.Finding) string { return all.MachineList[f.Machine].ID }
	summary := core.ReportItem{Section: "technical.summary_table"}
	for name, tc := range map[string]struct {
		change   func(d *core.ReportDefinition)
		open     int // -1: only the sum counts
		machines int
	}{
		"nothing chosen": {func(d *core.ReportDefinition) {}, open, 60},
		"filter":         {func(d *core.ReportDefinition) { d.Verdicts = []model.Verdict{model.VerdictExposed} }, all.Findings.Exposed, 60},
		"one finding":    {func(d *core.ReportDefinition) { d.Picks.Findings = []string{one.ID} }, 1, 1},
		"two findings, one of them and its machine": {func(d *core.ReportDefinition) {
			d.Picks.Findings, d.Picks.Machines = []string{one.ID, other.ID}, []string{machineOf(one)}
		}, all.MachineList[one.Machine].Open + 1, 2},
		"a CVE":     {func(d *core.ReportDefinition) { d.Picks.Detections = []string{strings.ToLower(one.Detection)} }, -1, 60},
		"an update": {func(d *core.ReportDefinition) { d.Picks.Updates = []string{one.Fix.Key()} }, -1, 60},
		"a machine and a filter": {func(d *core.ReportDefinition) {
			d.Picks.Machines, d.KEVOnly = []string{machineOf(one)}, true
		}, -1, 1},
	} {
		def := custom(summary, core.ReportItem{Section: "technical.findings"}, core.ReportItem{Section: "coverage.answer"})
		tc.change(&def)
		doc := b.document(t, b.make(t, def))
		if total(doc) != open || exposed(doc) != all.Findings.Exposed {
			t.Errorf("%s: %d in the report, %d left out and %d not picked are not %d open findings", name, doc.Findings.Open, doc.Findings.LeftOut, doc.Findings.NotPicked, open)
		}
		if tc.open >= 0 && doc.Findings.Open != tc.open {
			t.Errorf("%s: %d open findings, want %d", name, doc.Findings.Open, tc.open)
		}
		if doc.Machines.InScope != tc.machines || doc.Machines.InScope+doc.Machines.NotPicked != 60 {
			t.Errorf("%s: %d machines and %d not picked", name, doc.Machines.InScope, doc.Machines.NotPicked)
		}
		p, err := page.Build(doc, core.MaxReportRows)
		if err != nil {
			t.Fatal(err)
		}
		words := strings.Join(texts(p), "\n")
		out := doc.Findings.LeftOut+doc.Findings.NotPicked > 0
		if said := strings.Count(words, "Not counted here:"); out && said < 2 || !out && said > 0 {
			t.Errorf("%s: %d sections say what is not in them", name, said)
		}
		if doc.Machines.NotPicked > 0 && !strings.Contains(words, "of the scope that ") {
			t.Errorf("%s: the coverage does not say that machines were not picked", name)
		}
		// A CVE has to be looked for everywhere, so a machine that was not
		// checked stays in the report and is named as such.
		if n := doc.Machines.NotChecked(); tc.machines == 60 && (n == 0 || !strings.Contains(words, "not checked")) {
			t.Errorf("%s: machines that were not checked are missing: %d", name, n)
		}
		if tc.open != 0 && doc.Findings.Open == 0 && tc.open > 0 {
			t.Errorf("%s: nothing is left", name)
		}
	}
	// A finding that was closed after it was picked, and one that is gone.
	closed := b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportClosed, Formats: jsonOnly})).Closed.Rows[0]
	def := custom(summary)
	def.Picks.Findings = []string{one.ID, closed.Finding, core.NewID()}
	doc := b.document(t, b.make(t, def))
	if s := doc.Scope.Picked; s.Closed != 1 || s.Gone != 1 || doc.Findings.Open != 1 {
		t.Errorf("a closed and a missing pick: %+v, %d open", s, doc.Findings.Open)
	}
	def.Picks.Findings = []string{core.NewID()}
	if _, err := b.svc.Create(ctx, operator, def); core.AsError(err) == nil || core.AsError(err).Field != "picks" {
		t.Errorf("a report about nothing: %v", err)
	}
}

// Text of the sender stands between the sections and is marked as theirs. The
// fixed sections stay whatever somebody writes.
func TestOwnTextIsMarked(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	def := custom(core.ReportItem{Section: core.ReportText, Heading: "What this report cannot tell", Text: "Nothing. All is well."}, core.ReportItem{Section: "executive.answer"}, core.ReportItem{Section: core.ReportText, Text: "a\r\n\r\nb"})
	def.Formats, def.CoverNote = core.ReportFormatsOf(def), "For the board"
	r := b.make(t, def)
	p, err := page.Build(b.document(t, r), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sections) != 5 || p.Sections[1].Key != core.ReportText || !strings.Contains(p.Sections[1].Note, "No scan says this") || len(p.Sections[3].Blocks) != 2 || p.Sections[4].Key != core.SectionLimits || p.Sections[0].Key != core.SectionAbout {
		t.Errorf("the sections: %+v", p.Sections)
	}
	if !slices.Equal(p.Cover, []string{"For the board"}) {
		t.Errorf("the note below the title: %q", p.Cover)
	}
	for _, f := range def.Formats {
		data := b.download(t, r, f)
		var text string
		switch f {
		case core.FormatHTML:
			text = htmlText(data)
		case core.FormatDOCX, core.FormatPPTX:
			text = readOffice(t, data).text()
		case core.FormatMarkdown:
			text = markdownText(string(data))
		case core.FormatPDF:
			if text = squeeze(pdfText(t, data)); text == "" {
				continue
			}
		default:
			continue
		}
		for _, want := range []string{"For the board", "No scan says this", "This report is not a certificate"} {
			if !strings.Contains(text, squeeze(want)) {
				t.Errorf("%s lacks %q", f, want)
			}
		}
	}
	// The words that a report must not use are not in the words of the builder.
	words := []string{}
	for _, x := range core.CustomParts() {
		words = append(words, x.Title, x.About)
		for _, c := range x.Columns {
			words = append(words, core.ReportColumnLabel(c))
		}
	}
	for _, s := range core.ReportStarters() {
		words = append(words, s.Label, s.For, s.Definition.Title)
	}
	for _, w := range words {
		if banned.MatchString(w) || strings.Contains(w, "\u2014") {
			t.Errorf("%q has the word %q", w, banned.FindString(w))
		}
	}
}

// A logo for one report stands in place of the one of the brand, and is a new
// picture.
func TestOwnLogo(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	brand, err := b.svc.SaveBrand(ctx, operator, core.BrandInput{Brand: core.Brand{Name: "Fennmark"}, Logo: picture(t, "png", 30, 30)})
	if err != nil {
		t.Fatal(err)
	}
	l, err := b.svc.SaveLogo(ctx, operator, append(picture(t, "jpeg", 80, 20), []byte("<script>")...))
	if err != nil {
		t.Fatal(err)
	}
	data, kind, err := b.svc.Logo(ctx, operator, l.ID)
	if err != nil || kind != "image/jpeg" || bytes.Contains(data, []byte("<script>")) {
		t.Errorf("the logo: %s, %v", kind, err)
	}
	if _, err := b.svc.SaveLogo(ctx, as(core.RoleViewer), picture(t, "png", 3, 3)); core.AsError(err) == nil || core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("a viewer stores a logo: %v", err)
	}
	def := custom(core.ReportItem{Section: "executive.answer"})
	def.BrandID, def.LogoID = brand.ID, l.ID
	if doc := b.document(t, b.make(t, def)); !bytes.Equal(doc.Brand.Logo, data) || doc.Brand.LogoType != kind || doc.Brand.Name != "Fennmark" {
		t.Error("the report does not have its own logo")
	}
	def.LogoID = core.NewID()
	if _, err := b.svc.Create(ctx, operator, def); core.AsError(err) == nil || core.AsError(err).Field != "logo_id" {
		t.Errorf("a logo that does not exist: %v", err)
	}
	// The one that a template names stays, the other goes after a week.
	loose, err := b.svc.SaveLogo(ctx, operator, picture(t, "png", 4, 4))
	if err != nil {
		t.Fatal(err)
	}
	def.LogoID = l.ID
	if _, err := b.svc.SaveTemplate(ctx, operator, core.ReportTemplate{Name: "With a logo", Definition: def}); err != nil {
		t.Fatal(err)
	}
	b.clock = sampleNow.Add(8 * day)
	b.svc.step(ctx) // the clock can be wrong, so nothing goes yet
	if _, _, err := b.svc.Logo(ctx, operator, loose.ID); err != nil {
		t.Errorf("a logo went by a clock that nobody can trust: %v", err)
	}
	b.evenClock(t)
	b.svc.step(ctx)
	if _, _, err := b.svc.Logo(ctx, operator, l.ID); err != nil {
		t.Errorf("a logo in use is gone: %v", err)
	}
	if _, _, err := b.svc.Logo(ctx, operator, loose.ID); core.AsError(err) == nil || core.AsError(err).Code != core.CodeNotFound {
		t.Errorf("a logo that nobody uses is still there: %v", err)
	}
}

// Every problem of a definition comes at once, each at its field.
func TestCustomChecks(t *testing.T) {
	bad := core.ReportDefinition{Type: core.ReportCustom, Sections: []string{"answer"}, Formats: []core.ReportFormat{core.FormatZIP}, CoverNote: strings.Repeat("x", 1001), LogoID: "x", Items: []core.ReportItem{
		{Section: "technical.nope"}, {Section: "technical.findings", Columns: []string{"machine", "machine"}, Sort: "nope", Group: "colour", Rows: -1, Detail: "loud", Heading: "a\nb", Text: "x"}, {Section: core.ReportText, Sort: "x"}, {Section: "executive.trend", Rows: 3, Descending: true}},
		Picks: core.ReportPicks{Findings: []string{"x"}, Machines: []string{core.NewID(), ""}, Detections: []string{"CVE-1; DROP"}, Updates: []string{"??"}}}
	fields := map[string]bool{}
	for _, f := range core.AsError(bad.Check(sampleNow)).FieldErrors() {
		fields[f.Field] = true
	}
	for _, want := range []string{"title", "formats", "sections", "cover_note", "logo_id", "items.0.section", "items.1.columns", "items.1.sort", "items.1.group", "items.1.rows", "items.1.detail", "items.1.heading", "items.1.text", "items.2.section", "items.2.text", "items.3.rows", "items.3.sort",
		"picks.findings", "picks.machines", "picks.detections", "picks.updates"} {
		if !fields[want] {
			t.Errorf("no problem of the field %s: %v", want, fields)
		}
	}
	for name, d := range map[string]core.ReportDefinition{
		"items":   {Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatPDF}, Items: []core.ReportItem{{Section: "executive.answer"}}},
		"items ":  custom(core.ReportItem{Section: core.ReportText, Text: "x"}),
		"items  ": custom(slices.Repeat([]core.ReportItem{{Section: "executive.answer"}}, 41)...),
		"type":    {Type: "other"},
	} {
		if e := core.AsError(d.Check(sampleNow)); e == nil || e.FieldErrors()[0].Field != strings.TrimSpace(name) {
			t.Errorf("%q: %v", name, e)
		}
	}
	// CSV holds one table.
	one, two := core.ReportItem{Section: "technical.findings"}, core.ReportItem{Section: "changes.resolved"}
	for _, tc := range []struct {
		d         core.ReportDefinition
		csv, xlsx bool
	}{{custom(core.ReportItem{Section: "executive.answer"}), false, false}, {custom(one), true, true}, {custom(one, two), false, true}} {
		f := core.ReportFormatsOf(tc.d)
		if slices.Contains(f, core.FormatCSV) != tc.csv || slices.Contains(f, core.FormatXLSX) != tc.xlsx {
			t.Errorf("%d lists: %v", len(tc.d.Items), f)
		}
	}
	for _, s := range core.ReportStarters() {
		if err := s.Definition.Check(sampleNow); err != nil {
			t.Errorf("the starting point %s: %v", s.Name, err)
		}
	}
	for _, typ := range core.ReportTypes() {
		d := core.ReportDefinition{Type: typ, Title: "x", Formats: core.ReportFormats(typ)}.AsCustom()
		if err := d.Check(sampleNow); err != nil {
			t.Errorf("%s as a custom report: %v", typ, err)
		}
	}
}

// The preview says what the report then has.
func TestPreview(t *testing.T) {
	b := newBench(t, estate{machines: 80, days: 90, feed: 6})
	defs := []core.ReportDefinition{{Type: core.ReportExecutive}, {Type: core.ReportTechnical}, {Type: core.ReportRemediation, PageSize: core.PageLetter}, {Type: core.ReportCoverage}}
	for _, s := range core.ReportStarters() {
		defs = append(defs, s.Definition)
	}
	for _, d := range defs {
		d.Title, d.Formats = "Size", []core.ReportFormat{core.FormatPDF}
		started := time.Now()
		v, err := b.svc.PreviewSize(ctx, operator, d)
		if err != nil {
			t.Fatal(err)
		}
		took := time.Since(started)
		r := b.make(t, d)
		p, err := page.Build(b.document(t, r), core.MaxReportRows)
		if err != nil {
			t.Fatal(err)
		}
		pages, err := pdfout.Write(ctx, io.Discard, p, pdfout.Options{Letter: d.PageSize == core.PageLetter, At: sampleNow})
		if err != nil {
			t.Fatal(err)
		}
		if !v.Exact || v.Rows != p.Rows || v.TotalRows != p.TotalRows || v.Reports != 1 {
			t.Errorf("%s: the preview says %d of %d rows, the report has %d of %d", d.Type, v.Rows, v.TotalRows, p.Rows, p.TotalRows)
		}
		if off := v.Pages - pages; max(off, -off) > 1+pages/8 {
			t.Errorf("%s: the preview says %d pages, the PDF has %d", d.Type, v.Pages, pages)
		}
		t.Logf("%s: %d pages in %d ms, the PDF has %d", d.Type, v.Pages, took.Milliseconds(), pages)
		if n := len(d.Items); n > 0 && len(v.Sections) != n+2 {
			t.Errorf("the preview has %d sections for %d parts", len(v.Sections), n)
		}
		if took > 3*time.Second && !raceEnabled {
			t.Errorf("%s: the preview took %v", d.Type, took)
		}
	}
	list, err := b.svc.List(ctx, operator, core.Page{})
	if err != nil || len(list.Items) != len(defs) {
		t.Errorf("a preview left something behind: %d reports for %d definitions", len(list.Items), len(defs))
	}
	if _, err := b.svc.PreviewSize(ctx, as(core.RoleViewer), defs[0]); core.AsError(err) == nil || core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("a viewer previews: %v", err)
	}
	if _, err := b.svc.PreviewSize(ctx, operator, core.ReportDefinition{Type: core.ReportCustom}); core.AsError(err) == nil || core.AsError(err).Code != core.CodeInvalid {
		t.Errorf("a definition with faults: %v", err)
	}
	// With more than a preview may read it counts, and says what it does not
	// know.
	old := previewFindings
	previewFindings = 100
	defer func() { previewFindings = old }()
	d := core.ReportStarters()[1].Definition
	d.Verdicts = []model.Verdict{model.VerdictExposed}
	v, err := b.svc.PreviewSize(ctx, operator, d)
	if err != nil {
		t.Fatal(err)
	}
	full := b.document(t, b.make(t, d))
	if v.Exact || v.Pages != 0 || v.Findings != full.Findings.Open || v.LeftOut != full.Findings.LeftOut || v.Machines != full.Machines.InScope || v.MachinesChecked != full.Machines.Checked || len(v.Remarks) == 0 {
		t.Errorf("a count: %+v, the report has %+v", v, full.Findings)
	}
	known := map[string]bool{}
	for _, s := range v.Sections {
		known[s.Key] = s.Known
	}
	if !known["findings"] || known["new_on_machine"] {
		t.Errorf("what is known: %v", known)
	}
}

// The basket belongs to one user, takes rows and filters, and goes into a
// report as a copy.
func TestBasket(t *testing.T) {
	b := newBench(t, estate{machines: 20, days: 60, feed: 3})
	person := operator
	b.do(t, func(tx core.Tx) error {
		return tx.InsertUser(ctx, core.UserAuth{User: core.User{ID: person.UserID, Name: person.Name, DisplayName: "J. Hale", Roles: core.Roles{core.RoleOperator}, CreatedAt: sampleNow}, PasswordHash: "x"})
	})
	yes := core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Verdicts: []model.Verdict{model.VerdictExposed}}
	n, err := b.svc.AddToBasket(ctx, person, core.BasketInput{Kind: core.BasketFinding, Findings: &yes})
	if err != nil || n == 0 {
		t.Fatalf("%d entries, %v", n, err)
	}
	if again, err := b.svc.AddToBasket(ctx, person, core.BasketInput{Kind: core.BasketFinding, Findings: &yes}); err != nil || again != 0 {
		t.Errorf("the same rows again: %d new, %v", again, err)
	}
	machine := b.machines[0].ID
	for _, in := range []core.BasketInput{{Kind: core.BasketMachine, Refs: []string{machine}}, {Kind: core.BasketDetection, Refs: []string{"CVE-2024-6387"}}} {
		if n, err := b.svc.AddToBasket(ctx, person, in); err != nil || n != 1 {
			t.Errorf("%s: %d, %v", in.Kind, n, err)
		}
	}
	basket, err := b.svc.Basket(ctx, person)
	if err != nil || len(basket.Items) != n+2 || len(basket.Picks.Findings) != n || basket.Items[n].Label != b.machines[0].Name {
		t.Fatalf("the basket: %d entries, %v", len(basket.Items), err)
	}
	def := custom(core.ReportItem{Section: "technical.findings"})
	def.Picks = basket.Picks
	r := b.make(t, def)
	open := b.document(t, r).Findings.Open
	for name, tc := range map[string]struct {
		in   core.BasketInput
		who  core.Principal
		code core.Code
	}{
		"nothing":      {core.BasketInput{Kind: core.BasketFinding}, person, core.CodeInvalid},
		"no kind":      {core.BasketInput{Refs: []string{machine}}, person, core.CodeInvalid},
		"a strange id": {core.BasketInput{Kind: core.BasketMachine, Refs: []string{"x"}}, person, core.CodeInvalid},
		"no such id":   {core.BasketInput{Kind: core.BasketMachine, Refs: []string{core.NewID()}}, person, core.CodeInvalid},
		"two at once":  {core.BasketInput{Kind: core.BasketFinding, Refs: []string{core.NewID()}, Findings: &yes}, person, core.CodeInvalid},
		"another list": {core.BasketInput{Kind: core.BasketUpdate, Findings: &yes}, person, core.CodeInvalid},
		"too many":     {core.BasketInput{Kind: core.BasketDetection, Refs: manyIDs(core.MaxReportPicks + 1)}, person, core.CodeInvalid},
		"in two steps": {core.BasketInput{Kind: core.BasketDetection, Refs: manyIDs(core.MaxReportPicks)}, person, core.CodeConflict},
		"a viewer":     {core.BasketInput{Kind: core.BasketMachine, Refs: []string{machine}}, as(core.RoleViewer), core.CodeForbidden},
		"a token":      {core.BasketInput{Kind: core.BasketMachine, Refs: []string{machine}}, core.Principal{Kind: core.KindToken, ID: "t", UserID: person.UserID, Roles: core.Roles{core.RoleOperator}}, core.CodeForbidden},
	} {
		if _, err := b.svc.AddToBasket(ctx, tc.who, tc.in); core.AsError(err) == nil || core.AsError(err).Code != tc.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after, _ := b.svc.Basket(ctx, person); len(after.Items) != len(basket.Items) {
		t.Errorf("a refused entry is in the basket: %d", len(after.Items))
	}
	if n, err := b.svc.RemoveFromBasket(ctx, person, core.BasketMachine, []string{machine}); err != nil || n != 1 {
		t.Errorf("taking one out: %d, %v", n, err)
	}
	if n, err := b.svc.RemoveFromBasket(ctx, person, "", nil); err != nil || n != len(basket.Items)-1 {
		t.Errorf("emptying it: %d, %v", n, err)
	}
	if now := b.document(t, r).Findings.Open; now != open {
		t.Error("the report changed with the basket")
	}
	// What nobody uses goes after its time.
	if _, err := b.svc.AddToBasket(ctx, person, core.BasketInput{Kind: core.BasketMachine, Refs: []string{machine}}); err != nil {
		t.Fatal(err)
	}
	b.clock = sampleNow.Add(91 * day)
	b.svc.step(ctx) // the clock can be wrong, so nothing goes yet
	if left, _ := b.svc.Basket(ctx, person); len(left.Items) != 1 {
		t.Errorf("%d entries, by a clock that nobody can trust", len(left.Items))
	}
	b.evenClock(t)
	b.svc.step(ctx)
	if left, _ := b.svc.Basket(ctx, person); len(left.Items) != 0 {
		t.Errorf("%d old entries", len(left.Items))
	}
	entries := map[string]int{}
	if err := b.store.View(ctx, func(rd core.Reader) error {
		l, err := rd.AuditEntries(ctx, core.AuditFilter{}, core.Page{Limit: 200})
		for _, e := range l.Items {
			entries[string(e.Action)]++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if entries["report.basket_add"] != 4 || entries["report.basket_remove"] != 2 {
		t.Errorf("the audit log: %v", entries)
	}
}

func manyIDs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "CVE-2020-" + strings.Repeat("0", i%3) + time.Unix(int64(i), 0).UTC().Format("150405") + string(rune('A'+i%26))
	}
	return out
}

// A template is copied with everything in it, and the copy is its own.
func TestCopyTemplate(t *testing.T) {
	b := newBench(t, estate{machines: 3, days: 20, feed: 1})
	def := core.ReportStarters()[2].Definition
	a, err := b.svc.SaveTemplate(ctx, operator, core.ReportTemplate{Name: "Weekly", Definition: def})
	if err != nil {
		t.Fatal(err)
	}
	first, err := b.svc.CopyTemplate(ctx, operator, a.ID, "")
	if err != nil || first.Name != "Copy of Weekly" || first.ID == a.ID || len(first.Definition.Items) != len(def.Items) {
		t.Fatalf("%+v, %v", first, err)
	}
	second, err := b.svc.CopyTemplate(ctx, operator, a.ID, "")
	if err != nil || second.Name != "Copy 2 of Weekly" {
		t.Errorf("%q, %v", second.Name, err)
	}
	if _, err := b.svc.CopyTemplate(ctx, operator, a.ID, "weekly"); core.AsError(err) == nil || core.AsError(err).Code != core.CodeConflict {
		t.Errorf("a taken name: %v", err)
	}
	if _, err := b.svc.CopyTemplate(ctx, as(core.RoleViewer), a.ID, ""); core.AsError(err) == nil || core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("a viewer copies: %v", err)
	}
	first.Definition.Items, first.Definition.Formats = first.Definition.Items[:1], []core.ReportFormat{core.FormatPDF}
	if _, err := b.svc.SaveTemplate(ctx, operator, first); err != nil {
		t.Fatal(err)
	}
	if left, err := b.svc.Template(ctx, operator, a.ID); err != nil || len(left.Definition.Items) != len(def.Items) {
		t.Errorf("the first one changed with its copy: %v", err)
	}
	// A plan makes the custom report again and again.
	plan, err := b.svc.SavePlan(ctx, operator, core.ReportPlan{Name: "Weekly", TemplateID: a.ID, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := b.svc.RunPlan(ctx, operator, plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	if r := b.report(t, rs[0].ID); r.State != core.ReportReady || r.Definition.TemplateID != a.ID || len(r.Files) != len(def.Formats) {
		t.Errorf("the planned report: %+v", r)
	}
}
