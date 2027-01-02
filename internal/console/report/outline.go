package report

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/htmlout"
	"provaset/internal/console/report/page"
)

// Find lists the reports that a filter leaves.
func (s *Service) Find(ctx context.Context, p core.Principal, f core.ReportFilter, pg core.Page) (core.List[core.Report], error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Report]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.Report], error) { return r.FindReports(ctx, f, pg) })
}

// Count is their number.
func (s *Service) Count(ctx context.Context, p core.Principal, f core.ReportFilter) (int, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return 0, err
	}
	return get(ctx, s, func(r core.Reader) (int, error) { return r.CountReports(ctx, f) })
}

// Sent lists the messages about reports.
func (s *Service) Sent(ctx context.Context, p core.Principal, f core.SentFilter) ([]core.ReportDelivery, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	list, err := get(ctx, s, func(r core.Reader) ([]core.ReportDelivery, error) { return r.ReportDeliveries(ctx, f) })
	for i := range list {
		list[i] = list[i].For(p)
	}
	return list, err
}

// draft freezes the data of a definition as Create would, and stores nothing.
func (s *Service) draft(ctx context.Context, p core.Principal, def core.ReportDefinition) (*frozen.Document, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	now := s.time()
	if err := def.Check(now); err != nil {
		return nil, err
	}
	if err := s.store.View(ctx, func(r core.Reader) error { return checkReferences(ctx, r, def) }); err != nil {
		return nil, err
	}
	def.PerOwner = false // what is in all of them together
	x, err := s.freeze(ctx, core.Report{ID: core.NewID(), Definition: def, RequestedBy: p.Actor(), Trigger: core.TriggerManual, CreatedAt: now}, now, 0)
	return x.doc, err
}

// Preview says what a report would contain now. It reads the same data as the
// report itself, so its numbers are those that the file would have.
func (s *Service) Preview(ctx context.Context, p core.Principal, def core.ReportDefinition) (core.ReportOutline, error) {
	doc, err := s.draft(ctx, p, def)
	if err != nil {
		return core.ReportOutline{}, err
	}
	out, err := outlineOf(doc)
	if err != nil || !def.PerOwner {
		return *out, err
	}
	machines := map[string]int{}
	for _, m := range doc.MachineList {
		if m.RemovedAt.IsZero() {
			machines[m.Owner]++
		}
	}
	owners, err := get(ctx, s, func(r core.Reader) ([]string, error) { return ownersOf(ctx, r, def) })
	for _, o := range owners {
		out.Owners = append(out.Owners, core.OwnerPart{Owner: o, Machines: machines[o]})
	}
	slices.SortStableFunc(out.Owners, func(a, b core.OwnerPart) int {
		return cmp.Or(b.Machines-a.Machines, strings.Compare(strings.ToLower(a.Owner), strings.ToLower(b.Owner)))
	})
	return *out, err
}

// Draft writes the HTML of a definition as it would look now. An evidence pack
// has no HTML, so its draft is the document inside of it.
func (s *Service) Draft(ctx context.Context, p core.Principal, def core.ReportDefinition, w io.Writer) error {
	doc, err := s.draft(ctx, p, def)
	if err != nil {
		return err
	}
	drawn, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		return err
	}
	return htmlout.Write(w, drawn)
}

// updatesOf counts the updates of a document and the findings that they close.
// Rows without an update, for example because the vendor has none, are in the
// same list and are none.
func updatesOf(doc *frozen.Document) (n, closes int) {
	for _, u := range doc.Updates {
		if u.Fix.Kind == core.FixUpdate {
			n++
			closes += u.All
		}
	}
	return n, closes
}

// outlineOf says in short what is in a document.
func outlineOf(doc *frozen.Document) (*core.ReportOutline, error) {
	if doc.Work != nil {
		return outlineOfWork(doc)
	}
	n, m := doc.Findings, doc.Machines
	out := &core.ReportOutline{Machines: m.InScope, Checked: m.Checked, Open: n.Open + n.LeftOut, LeftOut: n.LeftOut, Accepted: n.Accepted, Exposed: n.Exposed, KnownExploited: n.ExposedKEV,
		NotReviewed: n.NotReviewed, FromVersionData: n.FromFeed, ContentAt: doc.Content.GeneratedAt, Sections: []core.ReportPart{}}
	out.Updates, out.Closes = updatesOf(doc)
	for _, x := range doc.MachineList {
		if !x.RemovedAt.IsZero() {
			out.Removed++
		}
		if x.LastScan.After(out.LastScanAt) {
			out.LastScanAt = x.LastScan
		}
	}
	drawn, err := page.Build(doc, core.MaxReportRows)
	if err != nil {
		return out, err
	}
	for _, s := range drawn.Sections {
		for _, b := range s.Blocks {
			if a, ok := b.(page.Answer); ok && out.Answer == "" {
				out.Answer = a.Text
			}
		}
	}
	if out.Answer = cmp.Or(out.Answer, drawn.Says); out.Answer == "" {
		out.Answer = answerFor(doc)
	}
	if n.ExposedKEV > 0 {
		out.More = fmt.Sprintf("%d of the exposed ones are known exploited.", n.ExposedKEV)
	}
	holds := heldBy(doc)
	for _, s := range drawn.Sections {
		if holds[s.Key] == "" {
			holds[s.Key] = drawnIn(s)
		}
	}
	titles := map[string]string{}
	for _, s := range core.ReportSections(doc.Type) {
		titles[s.Name] = s.Title
	}
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionAbout, Title: "About this report"})
	for _, name := range doc.Sections {
		if titles[name] != "" {
			out.Sections = append(out.Sections, core.ReportPart{Name: name, Title: titles[name], Holds: cmp.Or(holds[name], "Nothing to list")})
		}
	}
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionLimits, Title: "What this report cannot tell"})
	if doc.Evidence != nil {
		for _, f := range doc.Evidence.Files {
			out.Contents = append(out.Contents, core.PackedFile{Name: f.Name, Holds: f.What, Rows: max(f.Rows, 0), Size: f.Size, SHA256: f.SHA256})
		}
	}
	return out, nil
}

// drawnIn says what a section holds that has no number of its own.
func drawnIn(s page.Section) string {
	rows, charts := 0, 0
	var count func(blocks []page.Block)
	count = func(blocks []page.Block) {
		for _, b := range blocks {
			switch b := b.(type) {
			case *page.Table:
				rows += len(b.Rows)
			case *page.Chart:
				charts++
			case page.Columns:
				count(b.Left)
				count(b.Right)
			}
		}
	}
	count(s.Blocks)
	switch {
	case s.Empty:
		return "Nothing to list"
	case charts > 0:
		return "A chart"
	case rows > 0:
		return core.Plural(rows, "row", "rows")
	}
	return "Text"
}

// answerFor is the first sentence of a report that has none of its own.
func answerFor(doc *frozen.Document) string {
	n := doc.Findings
	switch doc.Type {
	case core.ReportEvidence:
		return "The lists of the period for " + core.Plural(doc.Machines.InScope, "machine", "machines") + "."
	case core.ReportRemediation:
		updates, closes := updatesOf(doc)
		return fmt.Sprintf("%s for %d of %s.", core.Plural(updates, "update", "updates"), closes, core.Plural(n.Open+n.LeftOut, "open finding", "open findings"))
	case core.ReportClosed:
		if doc.Closed != nil {
			return core.Plural(len(doc.Closed.Rows), "finding was", "findings were") + " closed in the period."
		}
	case core.ReportAccepted:
		if doc.Accepted != nil {
			return core.Plural(len(doc.Accepted.Exceptions), "exception", "exceptions") + " in this report."
		}
	case core.ReportCoverage:
		return fmt.Sprintf("%d of %s were checked.", doc.Machines.Checked, core.Plural(doc.Machines.Enabled(), "machine", "machines"))
	}
	if n.Exposed == 0 {
		in := core.Plural(doc.Machines.InScope, "machine", "machines")
		if n.Open == 0 {
			return "No finding is open on " + in + "."
		}
		if n.Applies.Yes > 0 {
			return core.Plural(n.Open, "finding is", "findings are") + " open on " + in + ", and " + core.Plural(n.Applies.Yes, "applies", "apply") + " there."
		}
		return core.Plural(n.Open, "finding is", "findings are") + " open on " + in + ", and none is known to be exposed."
	}
	out := fmt.Sprintf("%s exposed on %d of %s", core.Plural(n.Exposed, "finding is", "findings are"), n.ExposedOn, core.Plural(doc.Machines.InScope, "machine", "machines"))
	if n.ExposedUnread > 0 {
		out += fmt.Sprintf(", %d of them not reviewed", n.ExposedUnread)
	}
	return out + "."
}

// heldBy says how much is in the sections of which that is a number.
func heldBy(doc *frozen.Document) map[string]string {
	n, m := doc.Findings, doc.Machines
	updates, _ := updatesOf(doc)
	out := map[string]string{
		"answer":            "1 sentence",
		"decide":            core.Plural(len(doc.Asks), "request", "requests"),
		"not_checked_short": core.Plural(m.NotChecked(), "machine", "machines"),
		"machines":          core.Plural(m.InScope, "machine", "machines"),
		"machines_summary":  core.Plural(m.InScope, "machine", "machines"),
		"findings":          core.Plural(len(doc.FindingList), "finding", "findings"),
		"summary_table":     core.Plural(n.Open, "finding", "findings"),
		"first_actions":     core.Plural(updates, "update", "updates"),
		"updates":           core.Plural(updates, "update", "updates"),
		"config_changes":    core.Plural(len(doc.Settings), "setting", "settings"),
	}
	if x := doc.Brief; x != nil {
		out["cve_machines"] = core.Plural(len(x.Machines), "machine", "machines")
		out["attacks"] = core.Plural(len(x.Attacks.Statements), "statement", "statements")
		out["own_reports"] = core.Plural(len(x.Links), "link", "links")
	}
	if doc.Groups != nil {
		out["by_group"] = core.Plural(len(doc.Groups.Rows), "row", "rows")
	}
	if doc.Closed != nil {
		out["closed_list"] = core.Plural(len(doc.Closed.Rows), "finding", "findings")
	}
	if doc.Accepted != nil {
		out["in_force"] = core.Plural(len(doc.Accepted.Exceptions), "exception", "exceptions")
	}
	if doc.Evidence != nil {
		out["files"] = core.Plural(len(doc.Evidence.Files), "file", "files")
	}
	return out
}
