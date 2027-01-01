package report

import (
	"bytes"
	"context"
	"fmt"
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
	showRows   = 40 // of each list
	showSheets = 6  // pages
	showTable  = 27 // rows of a sheet
	showLines  = 160
)

// Show is the report as it would come out.
func (s *Service) Show(ctx context.Context, p core.Principal, def core.ReportDefinition, format core.ReportFormat) (core.ReportPreview, error) {
	var out core.ReportPreview
	if err := p.Require(core.RoleOperator); err != nil {
		return out, err
	}
	if !def.Type.Counted() {
		return out, core.Invalidf("type", "There is no preview of this kind of report.")
	}
	now := s.time()
	if err := def.Check(now); err != nil {
		return out, err
	}
	if !slices.Contains(core.ReportFormatsOf(def), format) {
		return out, core.Invalidf("format", "This kind of report has no file of this format.")
	}
	if err := s.store.View(ctx, func(r core.Reader) error { return checkReferences(ctx, r, def) }); err != nil {
		return out, err
	}
	x, err := s.freeze(ctx, core.Report{ID: core.NewID(), Definition: def, RequestedBy: p.Actor(), Trigger: core.TriggerManual, CreatedAt: now}, now, showRows)
	if err != nil {
		return out, err
	}
	doc := x.doc
	drawn, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		return out, err
	}
	out.Says = drawn.Says
	switch format {
	case core.FormatXLSX, core.FormatCSV:
		sheets, err := sheetsOf(doc, drawn, format)
		if err != nil {
			return out, err
		}
		for _, l := range sheets {
			out.Tables = append(out.Tables, previewOfList(l, doc.Work))
		}
	case core.FormatText:
		var b bytes.Buffer
		if err := txtout.Write(&b, drawn); err != nil {
			return out, err
		}
		lines := strings.Split(strings.ReplaceAll(b.String(), "\r\n", "\n"), "\n")
		out.Text = strings.Join(lines[:min(len(lines), showLines)], "\n")
		out.About = len(lines) > showLines || doc.Work.Short
	default:
		if out.Sheets, out.Pages, err = pdfout.Sheets(ctx, drawn, pdfout.Options{Letter: doc.PageSize == core.PageLetter, At: doc.AsOf}, showSheets); err != nil {
			return out, err
		}
		if out.About = format != core.FormatPDF; doc.Work.Short {
			out.About = true
			out.Pages = guess(out.Pages, drawn, doc.Work)
		}
		if doc.Work.Short { // the numbers at the foot would be those of a part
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
