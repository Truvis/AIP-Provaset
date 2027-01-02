package demo

import (
	"cmp"
	"context"
	"fmt"
	"html/template"
	"io"
	"slices"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the pages of reports ask for beyond making and storing them: lists with
// a filter, what is in a report, and whom it reached.

var fixOwners = []string{"Platform", "Web", "Data", "Payments", "Workplace", ""}

func reportID(title, day, owner string) string { return ID("report", title+day+"/"+owner) }

func logo(name string) []byte {
	data, err := files.ReadFile("sample/" + name)
	if err != nil {
		panic(err)
	}
	return data
}

func planned(r core.Report) bool { return r.PlanID != "" || r.Trigger == core.TriggerSchedule }

func coverOf(d core.ReportDefinition) core.ReportCover {
	switch {
	case len(d.Scope.Machines) > 0:
		return core.CoversMachine
	case len(d.Scope.Tags) > 0:
		return core.CoversTag
	case len(d.Scope.Owners) > 0 || d.PerOwner:
		return core.CoversOwner
	}
	return core.CoversAll
}

func (w *World) findReports(f core.ReportFilter) []core.Report {
	w.makeReports()
	var out []core.Report
	for i, r := range w.reports {
		names := append([]string{r.Definition.Title, r.Owner}, append(slices.Clone(r.Definition.Scope.Tags), r.Definition.Scope.Owners...)...)
		for _, id := range r.Definition.Scope.Machines {
			if m := w.machineAt[id]; m != nil {
				names = append(names, m.Name)
			}
		}
		switch {
		case f.Query != "" && !slices.ContainsFunc(names, func(n string) bool { return contains(n, f.Query) }),
			f.Type != "" && f.Type != r.Definition.Type, f.Covers != "" && f.Covers != coverOf(r.Definition), f.PlanID != "" && f.PlanID != r.PlanID,
			f.Planned != nil && *f.Planned != planned(r), f.By != "" && f.By != r.RequestedBy.Name, r.CreatedAt.Before(f.Since),
			!f.Run.IsZero() && !(r.Definition.PerOwner && r.CreatedAt.Equal(f.Run)),
			f.OnePerRun && f.Query == "" && r.Definition.PerOwner && i > 0 && w.reports[i-1].Definition.PerOwner && w.reports[i-1].CreatedAt.Equal(r.CreatedAt) && w.reports[i-1].Definition.Title == r.Definition.Title:
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s reports) Find(ctx context.Context, p core.Principal, f core.ReportFilter, pg core.Page) (core.List[core.Report], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Report]{}, err
	}
	return page("reports", w.findReports(f), pg)
}

func (s reports) Count(ctx context.Context, p core.Principal, f core.ReportFilter) (int, error) {
	w, done := s.open(ctx)
	defer done()
	return len(w.findReports(f)), p.Require(core.RoleViewer)
}

// inScope returns the machines of a definition, and those of one owner of a
// run with one report for each.
func (w *World) inScope(d core.ReportDefinition, owner string, one bool) []*machine {
	var out []*machine
	for _, m := range w.machines {
		has := func(list []string, s string) bool {
			return slices.ContainsFunc(list, func(x string) bool { return fold(x, s) == 0 })
		}
		in := d.Scope.All() || slices.Contains(d.Scope.Machines, m.ID) || has(d.Scope.Owners, m.Owner) || slices.ContainsFunc(m.Tags, func(t string) bool { return has(d.Scope.Tags, t) })
		if in && m.Enabled && !(one && d.PerOwner && fold(m.Owner, owner) != 0) {
			out = append(out, m)
		}
	}
	return out
}

// outline counts what a report contains now. With one it is the report of an
// owner, else the whole run.
func (w *World) outline(d core.ReportDefinition, owner string, one bool) *core.ReportOutline {
	ms := w.inScope(d, owner, one)
	status := w.contentStatus()
	out := &core.ReportOutline{Machines: len(ms), LastScanAt: lastNight, ContentAt: status.Info.GeneratedAt, Sections: []core.ReportPart{}}
	ids, owners := []string{}, map[string]int{}
	exposedOn := map[string]bool{}
	for _, m := range ms {
		ids = append(ids, m.ID)
		owners[m.Owner]++
		out.Checked += btoi(m.LastError == "" && !m.LastGoodScanAt.IsZero())
	}
	accepted, changed := 0, 0
	for _, f := range w.findings {
		if !slices.Contains(ids, f.Machine.ID) {
			continue
		}
		switch x := w.is(f); x.Status {
		case core.FindingAccepted:
			accepted++
		case core.FindingOpen:
			out.Open++
			if x.Origin == core.OriginFeed {
				out.FromVersionData++
			} else {
				out.NotReviewed += btoi(!x.Reviewed)
			}
			out.KnownExploited += btoi(x.KEV && x.Shown() == model.VerdictExposed)
			if x.Shown() == model.VerdictExposed {
				out.Exposed++
				exposedOn[x.Machine.ID] = true
			}
			if len(d.Verdicts) > 0 && !slices.Contains(d.Verdicts, x.Shown()) || len(d.Priorities) > 0 && !slices.Contains(d.Priorities, x.Priority) || d.KEVOnly && !x.KEV {
				out.LeftOut++
			}
		case core.FindingResolved, core.FindingRetired:
			changed++
		}
	}
	out.Accepted = accepted
	groups, _ := w.fixes(core.FindingFilter{Machines: ids})
	settings, none := 0, 0
	for _, g := range groups {
		switch g.Kind {
		case core.FixUpdate:
			out.Updates++
			out.Closes += g.Findings
		case core.FixSetting:
			settings++
		default:
			none += g.Findings
		}
	}
	if len(ids) == 0 {
		out.Updates, out.Closes = 0, 0
	}
	if slices.Contains(d.Formats, core.FormatPDF) {
		out.Pages = map[core.ReportType]int{core.ReportExecutive: 2, core.ReportRemediation: 2 + out.Updates/8, core.ReportTechnical: 3 + out.Open/6}[d.Type]
		out.Pages = max(out.Pages, 2)
	}
	is := " findings are"
	if out.Exposed == 1 {
		is = " finding is"
	}
	out.Answer = fmt.Sprintf("%d%s exposed on %d of %s.", out.Exposed, is, len(exposedOn), many(out.Machines, "machine"))
	holds := map[string]string{"answer": "1 sentence", "decide": "Up to 3 requests", "first_actions": many(min(out.Updates, 5), "update"), "trend": "2 charts", "period_flow": many(changed, "change"), "targets_short": "2 numbers", "by_group": many(len(owners), "owner"),
		"not_checked_short": many(out.Machines-out.Checked, "machine"), "summary_table": many(out.Open-out.LeftOut, "finding"), "machines": many(out.Machines, "machine"), "findings": many(out.Open-out.LeftOut, "finding"),
		"plan_summary": fmt.Sprintf("%s close %d of %s", many(out.Updates, "update"), out.Closes, many(out.Open, "open finding")), "updates": many(out.Updates, "update"), "config_changes": many(settings, "setting"), "no_fix": many(none, "finding"),
		"check_again": "Check again after the update", "machines_summary": many(out.Machines, "machine"), "in_force": many(accepted, "accepted risk"), "closed_list": many(changed, "finding"), "files": "10 files"}
	if d.Type == core.ReportCustom {
		return w.customOutline(d, out, holds)
	}
	if d.Type == core.ReportBrief {
		return w.briefOutline(d, out)
	}
	names := d.Sections
	catalogue := core.ReportSections(d.Type)
	if len(names) == 0 {
		for _, x := range catalogue {
			names = append(names, x.Name)
		}
	}
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionAbout, Title: "About this report"})
	for _, name := range names {
		if i := slices.IndexFunc(catalogue, func(x core.ReportSection) bool { return x.Name == name }); i >= 0 {
			out.Sections = append(out.Sections, core.ReportPart{Name: name, Title: catalogue[i].Title, Holds: holds[name]})
		}
	}
	out.Sections = append(out.Sections, core.ReportPart{Name: core.SectionLimits, Title: "What this report cannot tell"})
	if d.PerOwner && !one {
		for o, n := range owners {
			out.Owners = append(out.Owners, core.OwnerPart{Owner: o, Machines: n})
		}
		slices.SortFunc(out.Owners, func(a, b core.OwnerPart) int { return cmp.Or(b.Machines-a.Machines, fold(a.Owner, b.Owner)) })
	}
	if d.Type == core.ReportEvidence {
		for _, f := range []core.PackedFile{{Name: "README.txt", Holds: "What each file is and what it cannot prove", Size: 4_100}, {Name: "report.pdf", Holds: "This document", Size: 217_088},
			{Name: "scans.csv", Holds: "Every scan of the period, with start, end, state and content version", Rows: len(w.scans), Size: 72_704}, {Name: "scan_targets.csv", Holds: "Every machine of every scan, with its result", Rows: 5982, Size: 1_048_576},
			{Name: "findings.csv", Holds: "Every finding that was open at any time in the period", Rows: len(w.findings), Size: 31_744}, {Name: "finding_events.csv", Holds: "Every change of a finding, with its cause", Rows: 268, Size: 45_056},
			{Name: "exceptions.csv", Holds: "Accepted risks and false alarms", Rows: len(w.exceptions), Size: 2_048}, {Name: "machines.csv", Holds: "Every machine, with the day it was added and removed", Rows: out.Machines, Size: 9_216},
			{Name: "definition.json", Holds: "Scope, filters, time, program and content version", Size: 2_048}, {Name: "manifest.json", Holds: "Name, rows, size and SHA-256 of each file", Size: 3_072}} {
			f.SHA256 = hexOf(f.Name + d.Title)
			out.Contents = append(out.Contents, f)
		}
	}
	out.Answer, out.More = answerOf(d, out)
	return out
}

func many(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + one + "s"
}

func (w *World) filesOf(d core.ReportDefinition, made time.Time, seed string) []core.ReportFile {
	out := []core.ReportFile{}
	for i, f := range d.Formats {
		x := core.ReportFile{Format: f, Name: nameOfFile(d, made, seed, f), Size: int64(48_000 * (i + 1)), SHA256: hexOf(seed + string(f)), Renderer: brand.Version, MadeAt: made.Add(20 * time.Second)}
		if f == core.FormatCSV || f == core.FormatXLSX {
			x.Rows, x.TotalRows = 49, 49
		}
		out = append(out, x)
	}
	return out
}

func (s reports) Preview(ctx context.Context, p core.Principal, d core.ReportDefinition) (core.ReportOutline, error) {
	if d.Type.Counted() {
		return s.real().Preview(ctx, p, d)
	}
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), d.Check(w.now())); err != nil {
		return core.ReportOutline{}, err
	}
	return *w.outline(d, "", false), nil
}

var draft = template.Must(template.New("").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{.Title}}</title></head><body><h1>{{.Title}}</h1><p>{{.Notice}} A real console writes the report here.</p></body></html>
`))

func (s reports) Draft(ctx context.Context, p core.Principal, d core.ReportDefinition, out io.Writer) error {
	if d.Type.Counted() {
		return s.real().Draft(ctx, p, d, out)
	}
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), d.Check(w.now())); err != nil {
		return err
	}
	return draft.Execute(out, map[string]string{"Title": d.Title, "Notice": Notice})
}

func (s reports) Sent(ctx context.Context, p core.Principal, f core.SentFilter) ([]core.ReportDelivery, error) {
	w, done := s.open(ctx)
	defer done()
	out := []core.ReportDelivery{}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	for _, d := range w.deliveries {
		n := d.Notice
		x := core.ReportDelivery{ReportID: n.ReportID, Title: n.Subject, DestinationID: d.DestinationID, DestinationName: d.DestinationName, Attached: len(n.Attach) > 0, State: d.State, Attempts: d.Attempts, LastError: d.LastError, CreatedAt: d.CreatedAt, DeliveredAt: d.DeliveredAt}
		if n.ReportID == "" || len(f.ReportIDs) > 0 && !slices.Contains(f.ReportIDs, n.ReportID) || f.Problems && !x.Problem() || d.CreatedAt.Before(f.Since) {
			continue
		}
		if i := slices.IndexFunc(w.reports, func(r core.Report) bool { return r.ID == n.ReportID }); i >= 0 {
			x.Title, x.Owner = w.reports[i].Definition.Title, w.reports[i].Owner
		}
		out = append(out, x.For(p))
	}
	return out, nil
}

func (s reports) Destinations(ctx context.Context, p core.Principal) ([]core.DestinationRef, error) {
	w, done := s.open(ctx)
	defer done()
	out := []core.DestinationRef{}
	for _, d := range w.destinations {
		out = append(out, core.DestinationRef{ID: d.ID, Name: d.Name, Kind: d.Kind, Enabled: d.Enabled, Files: w.takesFiles(d)})
	}
	return out, p.Require(core.RoleOperator)
}

func (w *World) takesFiles(d core.Destination) bool {
	return d.Kind == core.DestinationSMTP && !slices.ContainsFunc(d.Recipients, func(to string) bool { return !w.reporting.AllowsAttachment(to) })
}

// definitionOf is what a plan makes: its own definition, or that of its
// template as it is now.
func (w *World) definitionOf(x core.ReportPlan) core.ReportDefinition {
	if i := slices.IndexFunc(w.templates, func(t core.ReportTemplate) bool { return t.ID == x.TemplateID }); i >= 0 {
		d := w.templates[i].Definition.Modern()
		d.TemplateID = x.TemplateID
		return d
	}
	return x.Definition.Modern()
}

func (w *World) checkPlan(x core.ReportPlan) error {
	for _, id := range x.Destinations {
		i, err := find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
		if err != nil {
			return core.Invalidf("destinations", "One of the destinations does not exist, or no longer.")
		}
		if d := w.destinations[i]; x.Attach && !w.takesFiles(d) {
			return core.Invalidf("attach", "%s has a recipient in a domain that may not get files. An admin can allow domains in the settings of the reports.", d.Name)
		}
	}
	return nil
}

// answerOf writes the sentence that a report opens with.
func answerOf(d core.ReportDefinition, o *core.ReportOutline) (answer, more string) {
	switch d.Type {
	case core.ReportRemediation:
		answer = fmt.Sprintf("%s close %d of %s.", many(o.Updates, "update"), o.Closes, many(o.Open, "open finding"))
		if o.KnownExploited > 0 {
			more = fmt.Sprintf("%d of the exposed ones are known exploited.", o.KnownExploited)
		}
	case core.ReportCoverage:
		answer = fmt.Sprintf("%d of %s were checked.", o.Checked, many(o.Machines, "machine"))
	case core.ReportAccepted:
		answer = many(o.Accepted, "risk") + " accepted now."
	case core.ReportEvidence:
		answer = fmt.Sprintf("%s, %s, %s.", many(len(o.Contents), "file"), many(o.Contents[2].Rows, "scan"), many(o.Contents[4].Rows, "finding"))
		more = "Every finding that was open at any time in the period is in it once."
	default:
		answer = o.Answer
	}
	return answer, more
}
