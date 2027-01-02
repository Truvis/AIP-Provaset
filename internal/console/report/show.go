package report

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/docxout"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/htmlout"
	"provaset/internal/console/report/lists"
	"provaset/internal/console/report/mdout"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pdfout"
	"provaset/internal/console/report/pptxout"
	"provaset/internal/console/report/txtout"
)

// The files and the preview of the types that count things to fix.

// renderWork makes one file of them.
func (s *Service) renderWork(ctx context.Context, doc *frozen.Document, format core.ReportFormat) (out renderedFile, err error) {
	out.RenderedFile = core.RenderedFile{ReportFile: core.ReportFile{Format: format, Name: fileName(doc, format), Renderer: brand.Full(), MadeAt: s.time()}}
	p, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		return out, err
	}
	out.Rows, out.TotalRows = p.Rows, p.TotalRows
	letter := doc.PageSize == core.PageLetter
	var b bytes.Buffer
	switch format {
	case core.FormatPDF:
		out.pages, err = pdfout.Write(ctx, &b, p, pdfout.Options{Letter: letter, At: doc.AsOf})
	case core.FormatDOCX:
		err = docxout.Write(ctx, &b, p, docxout.Options{Letter: letter, At: doc.AsOf})
	case core.FormatHTML:
		err = htmlout.Write(&b, p)
	case core.FormatText:
		err = txtout.Write(&b, p)
	case core.FormatMarkdown:
		err = mdout.Write(&b, p.Classic())
	case core.FormatPPTX:
		out.Rows, err = pptxout.Write(ctx, &b, p.Classic(), pptxout.Options{At: doc.AsOf, Every: true})
	case core.FormatXLSX, core.FormatCSV:
		var sheets []lists.List
		if sheets, err = sheetsOf(doc, p, format); err != nil {
			return out, err
		}
		n := 0
		if format == core.FormatXLSX {
			n, err = lists.WriteXLSX(&b, sheets)
			n -= sheets[len(sheets)-1].Len // the sheet about the report
		} else if n, err = lists.WriteCSV(&b, sheets); lists.IsZIP(b.Bytes()) {
			out.Name = strings.TrimSuffix(out.Name, ".csv") + ".zip"
		}
		out.Rows, out.TotalRows = n, n
	default:
		return out, core.Invalidf("format", "This kind of report has no file of this format.")
	}
	out.Contents = b.Bytes()
	return out, err
}

// sheetsOf are the lists of a file: all of them in a workbook, with what the report is about
// at the end, and the long ones for a file with commas.
func sheetsOf(doc *frozen.Document, p *page.Page, format core.ReportFormat) ([]lists.List, error) {
	sheets, err := page.WorkSheets(doc)
	if err != nil {
		return nil, err
	}
	main := slices.ContainsFunc(sheets, func(s page.Sheet) bool { return s.Main })
	var out []lists.List
	for _, s := range sheets {
		if format == core.FormatXLSX || s.Main || !main {
			out = append(out, s.List)
		}
	}
	if format == core.FormatXLSX || len(out) == 0 {
		out = append(out, page.AboutWork(p))
	}
	return out, nil
}

// How much a preview has.
const (
	showRows = showTable // of each list
	// showMachines is more than the pages of a preview have room for, and showAfter is that
	// behind other lists. The list stops there.
	showMachines = 180
	showAfter    = 60
	showTasks    = 24 // of each list on pages, and of a work list, whose rows are long
	showLists    = 18 // of each list on the pages of "All data", which has many of them
	showSheets   = 6  // pages
	showTable    = 27 // rows of a sheet
	showLines    = 160
)

// Show is the report as it would come out.
func (s *Service) Show(ctx context.Context, p core.Principal, def core.ReportDefinition, format core.ReportFormat) (core.ReportPreview, error) {
	var out core.ReportPreview
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	now := s.time()
	if err := def.Check(now); err != nil {
		return out, err
	}
	if !slices.Contains(core.ReportFormatsOf(def), format) {
		return out, core.Invalidf("format", "This kind of report has no file of this format.")
	}
	one, label := core.Report{ID: core.NewID(), RequestedBy: p.Actor(), Trigger: core.TriggerManual, CreatedAt: now}, ""
	err := s.store.View(ctx, func(r core.Reader) error {
		if err := checkReferences(ctx, r, def); err != nil {
			return err
		}
		settings, err := readSettings(ctx, r)
		if err != nil {
			return err
		}
		def.PageSize = paperOf(def, settings, p.Kind == core.KindToken)
		if one.Definition = def; def.PerOwner { // it shows the first one that will be made
			owners, err := ownersFor(ctx, r, def)
			if err != nil {
				return err
			}
			one.Owner, out.Of = owners[0], len(owners)
			label = one.OwnerLabel()
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	quick := showRows
	switch {
	case !def.Type.Counted():
		quick = 0
	case def.Type == core.ReportLists && format != core.FormatXLSX && format != core.FormatCSV:
		quick = showLists
	case def.Type == core.ReportWork || format != core.FormatXLSX && format != core.FormatCSV:
		quick = showTasks
	}
	x, err := s.freeze(ctx, one, now, quick)
	if err != nil {
		return out, err
	}
	of := out.Of
	if out, err = s.picture(ctx, x.doc, format); of > 0 {
		out.Owner, out.Of = label, of
	}
	return out, err
}

// AllData writes the lists of the console. One at a time: a large console has many rows, and
// whoever asks twice waits.
func (s *Service) AllData(ctx context.Context, p core.Principal, format core.ReportFormat, w io.Writer) (core.ReportFile, error) {
	var none core.ReportFile
	if err := p.Require(core.RoleViewer); err != nil {
		return none, err
	}
	if format != core.FormatXLSX && format != core.FormatCSV {
		return none, core.Invalidf("format", "The lists are there as xlsx and csv.")
	}
	select {
	case s.listing <- struct{}{}:
		defer func() { <-s.listing }()
	case <-ctx.Done():
		return none, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, makeLimit)
	defer cancel()
	now := s.time()
	def := core.ReportDefinition{Type: core.ReportLists, Title: core.ReportTypeLabel(core.ReportLists), Formats: []core.ReportFormat{format}}
	r := core.Report{ID: core.NewID(), Definition: def, RequestedBy: p.Actor(), Trigger: core.TriggerManual, CreatedAt: now}
	x, err := s.freeze(ctx, r, now, 0)
	if err != nil {
		return none, err
	}
	file, err := s.renderWork(ctx, x.doc, format)
	if err != nil {
		return none, err
	}
	err = s.store.Update(ctx, func(tx core.Tx) error {
		e := p.Entry(now, actionDownload, core.Object{Kind: "export", Name: def.Title})
		e.Details = map[string]string{"format": string(format), "rows": fmt.Sprint(file.Rows)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return none, err
	}
	file.Size = int64(len(file.Contents))
	_, err = w.Write(file.Contents)
	return file.ReportFile, err
}

// Picture draws a report as it would be now, without asking whether somebody may have it. The
// sample console has nothing else of a report that was made.
func (s *Service) Picture(ctx context.Context, r core.Report, format core.ReportFormat) (core.ReportPreview, error) {
	x, err := s.freeze(ctx, r, s.time(), 0)
	if err != nil {
		return core.ReportPreview{}, err
	}
	return s.picture(ctx, x.doc, format)
}

// Outline is what a report says in short, as it would be now, for the sample console.
func (s *Service) Outline(ctx context.Context, r core.Report) (*core.ReportOutline, error) {
	x, err := s.freeze(ctx, r, s.time(), 0)
	if err != nil {
		return nil, err
	}
	return outlineOf(x.doc)
}

// ShowMade shows a report that was made.
func (s *Service) ShowMade(ctx context.Context, p core.Principal, id string) (core.ReportPreview, error) {
	var out core.ReportPreview
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	r, err := get(ctx, s, func(rd core.Reader) (core.Report, error) { return rd.Report(ctx, id) })
	if err != nil {
		return out, err
	}
	if r.State != core.ReportReady {
		return out, core.Conflictf("This report has no pages yet.")
	}
	raw, err := get(ctx, s, func(rd core.Reader) ([]byte, error) { return rd.ReportDocument(ctx, id) })
	if err != nil {
		return out, err
	}
	doc, err := unmarshal(raw)
	if err != nil {
		return out, err
	}
	format := core.FormatPDF
	if only := r.Definition.Formats; r.Definition.Type.Counted() && len(only) > 0 && !slices.Contains(only, core.FormatPDF) {
		format = only[0]
	}
	return s.picture(ctx, doc, format)
}

// ShowBrand draws the first page of a management summary with a brand that nobody has saved.
func (s *Service) ShowBrand(ctx context.Context, p core.Principal, in core.BrandInput) (core.ReportPreview, error) {
	var out core.ReportPreview
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	b, now := in.Brand, s.time()
	b.Accent = strings.ToLower(strings.TrimSpace(b.Accent))
	var problems core.Problems
	if b.Name = strings.TrimSpace(b.Name); b.Name == "" {
		b.Name = brand.Name // nobody has written it yet
	}
	problems.Add(b.Check())
	logo := in.Logo
	switch {
	case len(logo) > 0:
		data, kind, err := cleanLogo(logo)
		problems.Add(err)
		logo, b.LogoType = data, kind
	case logo == nil && b.ID != "" && b.LogoType != "":
		if err := s.store.View(ctx, func(r core.Reader) (err error) { logo, b.LogoType, err = r.BrandLogo(ctx, b.ID); return err }); err != nil {
			return out, err
		}
	default:
		logo, b.LogoType = nil, ""
	}
	if err := problems.Err(); err != nil {
		return out, err
	}
	def := core.ReportDefinition{Type: core.ReportManagement, Formats: []core.ReportFormat{core.FormatPDF}, Title: core.ReportTypeLabel(core.ReportManagement), Sections: []string{core.PartTotals, core.PartTrend, core.PartDecide, core.PartFirst}}
	x, err := s.freeze(ctx, core.Report{ID: core.NewID(), Definition: def, RequestedBy: p.Actor(), Trigger: core.TriggerManual, CreatedAt: now}, now, showRows)
	if err != nil {
		return out, err
	}
	x.doc.Brand = frozenBrand(b, logo)
	out, err = s.picture(ctx, x.doc, core.FormatPDF)
	if len(out.Sheets) > 1 {
		out.Sheets = out.Sheets[:1]
	}
	return out, err
}

// picture draws the beginning of a document.
func (s *Service) picture(ctx context.Context, doc *frozen.Document, format core.ReportFormat) (out core.ReportPreview, err error) {
	most := core.MaxReportRows
	if doc.Work == nil {
		most = 200 // the first pages are enough
	}
	drawn, err := page.Build(doc, most)
	if err != nil {
		return out, err
	}
	out.Says = drawn.Says
	short := doc.Work != nil && (doc.Work.Short || doc.Work.Cut > 0)
	if doc.Work == nil {
		format = core.FormatPDF
	}
	switch format {
	case core.FormatXLSX, core.FormatCSV:
		sheets, err := sheetsOf(doc, drawn, format)
		if err != nil {
			return out, err
		}
		for _, l := range sheets {
			out.Tables = append(out.Tables, previewOfList(l, doc.Work))
		}
		return out, nil
	case core.FormatText:
		var b bytes.Buffer
		if err := txtout.Write(&b, drawn); err != nil {
			return out, err
		}
		lines := strings.Split(strings.ReplaceAll(b.String(), "\r\n", "\n"), "\n")
		out.Text = strings.Join(lines[:min(len(lines), showLines)], "\n")
		out.About = len(lines) > showLines || short
		return out, nil
	}
	if out.Sheets, out.Pages, err = pdfout.Sheets(ctx, drawn, pdfout.Options{Letter: doc.PageSize == core.PageLetter, At: doc.AsOf}, showSheets); err != nil {
		return out, err
	}
	out.Logo, out.LogoType = drawn.Brand.Logo, drawn.Brand.LogoType
	out.About = format != core.FormatPDF || doc.Work == nil && drawn.Rows < drawn.TotalRows
	if short { // the numbers at the foot would be those of a part
		out.About = true
		out.Pages = guess(out.Pages, drawn, doc.Work)
		for i := range out.Sheets {
			old := fmt.Sprintf("%d of ", i+1)
			for k := range out.Sheets[i].Texts {
				if t := &out.Sheets[i].Texts[k]; strings.HasPrefix(t.Text, old) && t.Y > out.Sheets[i].Height-60 {
					t.Text = fmt.Sprint(i + 1)
					t.X, t.W = t.X+t.W*.7, 0
				}
			}
		}
	}
	return out, nil
}

// guess is about how many pages a report has of which a preview read a part.
func guess(pages int, p *page.Page, w *frozen.Work) int {
	shown, all := 0, 0
	for _, s := range p.Sections {
		shown, all = shown+s.Rows, all+s.Total
	}
	if shown == 0 || all <= shown {
		return pages
	}
	return max(pages, int(float64(pages)*float64(all)/float64(shown)+.5))
}

// previewOfList is the beginning of a list.
func previewOfList(l lists.List, w *frozen.Work) core.SheetTable {
	t := core.SheetTable{Name: l.Name, Columns: l.Columns, Rows: [][]string{}, Total: l.Len}
	switch l.Name {
	case "Vulnerabilities", "Tasks":
		t.Total = w.Total
	case "Waiting for the maker":
		t.Total = w.WaitsTotal
	case "CVEs":
		t.More = w.Short
	}
	numbers := make([]bool, len(l.Columns))
	for i := range min(l.Len, showTable) {
		row := make([]string, len(l.Columns))
		for k, v := range l.Row(i) {
			switch x := v.(type) {
			case string:
				row[k] = core.Visible(x, 200)
			case int:
				row[k], numbers[k] = fmt.Sprint(x), true
			case bool:
				row[k] = map[bool]string{true: "TRUE", false: "FALSE"}[x]
			case time.Time:
				if !x.IsZero() {
					row[k] = x.UTC().Format("2006-01-02 15:04")
				}
			}
		}
		t.Rows = append(t.Rows, row)
	}
	for k, n := range numbers {
		if n {
			t.Numbers = append(t.Numbers, k)
		}
	}
	return t
}

// Render makes a file of a report as it would be now, and stores nothing. The sample console
// has no worker and makes its files with it.
func (s *Service) Render(ctx context.Context, r core.Report, format core.ReportFormat) (core.RenderedFile, *core.ReportOutline, error) {
	x, err := s.freeze(ctx, r, s.time(), 0)
	if err != nil {
		return core.RenderedFile{}, nil, err
	}
	raw, err := marshal(x.doc)
	if err != nil {
		return core.RenderedFile{}, nil, err
	}
	outline, err := outlineOf(x.doc)
	if err != nil {
		return core.RenderedFile{}, nil, err
	}
	file, err := s.render(ctx, x.doc, raw, format)
	outline.Pages = file.pages
	return file.RenderedFile, outline, err
}

// outlineOfWork says in short what is in a report that counts things to fix. Open and the
// numbers beside it count these, and no findings.
func outlineOfWork(doc *frozen.Document) (*core.ReportOutline, error) {
	w := doc.Work
	n := w.Numbers
	out := &core.ReportOutline{Machines: len(w.Machines), Checked: w.Scanned, Open: n.ToFix, Accepted: n.Accepted, KnownExploited: n.Attacked, ContentAt: doc.Content.GeneratedAt, LastScanAt: w.LastScanAt, Sections: []core.ReportPart{}}
	drawn, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		return out, err
	}
	out.Answer, out.More = drawn.Says, page.PlainText(drawn.More)
	for _, s := range drawn.Sections {
		x := core.ReportPart{Name: s.Key, Title: strings.TrimSpace(s.Name)}
		if s.Total > 0 {
			x.Holds = core.Plural(s.Total, "row", "rows")
		}
		out.Sections = append(out.Sections, x)
	}
	return out, nil
}
