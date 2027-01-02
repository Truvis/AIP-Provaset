package demo

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report"
)

// The reports that count things to fix are made by the real service, from the store of the
// sample. So a page shows them as they come out, and somebody can look at every kind of file.
// The older types have a line of text in the place of a file.

// real is the service for the estate of a request.
func (s reports) real() *report.Service {
	all := others(s.services)
	store := deskStore{services: s.services, all: &all}
	now := func() time.Time { return Now }
	things := core.NewVulnService(store, quiet{}, vulnContent{content{services: s.services}}, nil, all.Scans, quiet{}, now)
	return report.New(report.Options{Store: store, Content: content{services: s.services}, Notifier: quiet{}, Vulnerabilities: things, Now: now})
}

func (s reports) Show(ctx context.Context, p core.Principal, def core.ReportDefinition, format core.ReportFormat) (core.ReportPreview, error) {
	return s.real().Show(ctx, p, def, format)
}

func (s reports) AllData(ctx context.Context, p core.Principal, format core.ReportFormat, out io.Writer) (core.ReportFile, error) {
	return s.real().AllData(ctx, p, format, out)
}

func (s reports) ShowBrand(ctx context.Context, p core.Principal, in core.BrandInput) (core.ReportPreview, error) {
	return s.real().ShowBrand(ctx, p, in)
}

// ShowMade draws a report of the sample as it would be now.
func (s reports) ShowMade(ctx context.Context, p core.Principal, id string) (core.ReportPreview, error) {
	r, err := s.Get(ctx, p, id)
	if err != nil || r.State != core.ReportReady {
		return core.ReportPreview{}, cmp.Or(err, error(core.Conflictf("This report has no pages yet.")))
	}
	format := core.FormatPDF
	if only := r.Definition.Formats; r.Definition.Type.Counted() && len(only) > 0 && !slices.Contains(only, core.FormatPDF) {
		format = only[0]
	}
	w := s.world(ctx)
	if known, ok := w.drawn.Load("shows " + r.ID); ok {
		return known.(core.ReportPreview), nil
	}
	shown, err := s.real().Picture(ctx, r, format)
	if err == nil {
		w.drawn.Store("shows "+r.ID, shown)
	}
	return shown, err
}

// makeFile writes a file of a report of these types. ok is false for an older type.
func (s reports) makeFile(ctx context.Context, r core.Report, format core.ReportFormat, out io.Writer) (f core.ReportFile, ok bool, err error) {
	if !r.Definition.Type.Counted() {
		return f, false, nil
	}
	file, _, err := s.real().Render(ctx, r, format)
	if err != nil {
		return f, true, err
	}
	_, err = io.Copy(out, bytes.NewReader(file.Contents))
	return file.ReportFile, true, err
}

// said fills in the answer of a report of these types.
func (s reports) said(ctx context.Context, r core.Report) core.Report {
	if !r.Definition.Type.Counted() || r.State != core.ReportReady || r.Outline != nil {
		return r
	}
	w := s.world(ctx)
	if known, ok := w.drawn.Load("says " + r.ID); ok {
		r.Outline = known.(*core.ReportOutline)
		return r
	}
	if outline, err := s.real().Outline(ctx, r); err == nil {
		r.Outline = outline
		w.drawn.Store("says "+r.ID, outline)
	}
	return r
}

// nameOfFile is the name of a file as the real service makes it.
func nameOfFile(d core.ReportDefinition, made time.Time, id string, f core.ReportFormat) string {
	if !d.Type.Counted() {
		return fmt.Sprintf("provaset-%s-%s.%s", d.Type, made.Format(time.DateOnly), f)
	}
	return strings.ReplaceAll(strings.ToLower(core.ReportTypeLabel(d.Type)), " ", "-") + "-" + made.Format(time.DateOnly) + "-R-" + strings.ToUpper(id[:min(8, len(id))]) + "." + string(f)
}

// ---------- what the store of the sample says for it ----------

func (t *deskTx) AuditEntries(context.Context, core.AuditFilter, core.Page) (core.List[core.AuditEntry], error) {
	return core.List[core.AuditEntry]{Items: []core.AuditEntry{}}, nil // the clock of the sample is right
}

func (t *deskTx) Brand(ctx context.Context, id string) (core.Brand, error) {
	return reports{services: t.store.services}.Brand(ctx, boss, id)
}

func (t *deskTx) BrandLogo(ctx context.Context, id string) ([]byte, string, error) {
	return reports{services: t.store.services}.BrandLogo(ctx, boss, id)
}

func (t *deskTx) ReportTemplate(ctx context.Context, id string) (core.ReportTemplate, error) {
	return reports{services: t.store.services}.Template(ctx, boss, id)
}

func (t *deskTx) ReportPlan(ctx context.Context, id string) (core.ReportPlan, error) {
	return reports{services: t.store.services}.Plan(ctx, boss, id)
}

func (t *deskTx) ReportLogo(ctx context.Context, id string) ([]byte, core.ReportLogo, error) {
	return nil, core.ReportLogo{}, gone("logo")
}

// Inventory is what the sample knows to be installed, with what runs.
func (t *deskTx) Inventory(ctx context.Context, id string) (*core.Inventory, error) {
	w, done := t.open(ctx)
	defer done()
	m := w.machineAt[id]
	if m == nil {
		return nil, gone("machine")
	}
	if m.LastGoodScanAt.IsZero() || m.Kind == core.AccessWeb {
		return nil, nil
	}
	out := &core.Inventory{}
	seen := map[string]bool{}
	add := func(name, version, source string) {
		if seen[name] {
			return
		}
		seen[name] = true
		x := core.InstalledPackage{Name: name, Version: version}
		if source != name {
			x.Source = source
		}
		out.Packages = append(out.Packages, x)
	}
	for name, p := range m.packages {
		add(name, p[0], p[1])
	}
	for _, f := range w.findings {
		if f.machine == m && f.Package != "" && f.State == core.FindingOpen {
			add(f.Package, f.InstalledVersion, f.Fix.Package)
		}
	}
	slices.SortFunc(out.Packages, func(a, b core.InstalledPackage) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// FindingChanges are the events of the sample in a time.
func (t *deskTx) FindingChanges(ctx context.Context, f core.ChangeFilter, _ core.Page) (core.List[core.FindingChangeRow], error) {
	w, done := t.open(ctx)
	defer done()
	out := core.List[core.FindingChangeRow]{Items: []core.FindingChangeRow{}}
	for _, x := range w.findings {
		for _, e := range x.events {
			if slices.Contains(f.Kinds, e.Kind) && !e.At.Before(f.From) && e.At.Before(f.To) {
				out.Items = append(out.Items, core.FindingChangeRow{Event: e, Finding: x.Finding})
			}
		}
	}
	slices.SortStableFunc(out.Items, func(a, b core.FindingChangeRow) int { return a.Event.At.Compare(b.Event.At) })
	return out, nil
}

// TargetPolicies, Discoveries and DiscoveredHosts are for the reports that version 1 had.
func (t *deskTx) TargetPolicies(ctx context.Context, pg core.Page) (core.List[core.TargetPolicy], error) {
	w, done := t.open(ctx)
	defer done()
	return page("policies", w.policies, pg)
}

func (t *deskTx) Discoveries(ctx context.Context, pg core.Page) (core.List[core.Discovery], error) {
	w, done := t.open(ctx)
	defer done()
	return page("discoveries", w.discoveries, pg)
}

func (t *deskTx) DiscoveredHosts(ctx context.Context, id string, pg core.Page) (core.List[core.DiscoveredHost], error) {
	w, done := t.open(ctx)
	defer done()
	return page("hosts", w.hosts[id], pg)
}

// CoveredFindings are the findings under an accepted risk.
func (t *deskTx) CoveredFindings(ctx context.Context, id string, pg core.Page) (core.List[core.CoveredFinding], error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.CoveredFinding
	for _, f := range w.findings {
		if f.ExceptionID == id {
			out = append(out, core.CoveredFinding{ExceptionID: id, FindingID: f.ID, Machine: f.machine.Ref(), Since: f.FirstSeenAt})
		}
	}
	return page("covered", out, pg)
}

// CameBack are the findings of the sample that a scan has found again.
func (t *deskTx) CameBack(ctx context.Context, from, to time.Time) ([]core.CameBack, error) {
	list, err := t.FindingChanges(ctx, core.ChangeFilter{From: from, To: to, Kinds: []core.EventKind{core.EventReopened}}, core.Page{})
	var out []core.CameBack
	for _, x := range list.Items {
		f := x.Finding
		out = append(out, core.CameBack{Machine: f.Machine, Fix: f.Fix, Detection: f.DetectionID, Title: f.Title, At: x.Event.At, Open: f.State == core.FindingOpen})
	}
	return out, err
}

func (t *deskTx) ClosedDates(ctx context.Context, q core.FindingFilter, since, before time.Time) ([]core.ClosedDates, error) {
	w, done := t.open(ctx)
	defer done()
	q.States, q.ClosedSince, q.ClosedBefore = []core.FindingState{core.FindingResolved}, since, before
	list, err := w.matching(q)
	var out []core.ClosedDates
	for _, f := range list {
		if !f.DueAt.IsZero() && !f.Resolution.RuledOut() {
			late := f.ClosedAt.After(f.DueAt)
			out = append(out, core.ClosedDates{Fix: f.Fix, Severity: f.Severity, Attacked: f.KEV, Met: btoi(!late), Missed: btoi(late)})
		}
	}
	return out, err
}

// world is the estate of a request, without its lock.
func (s services) world(ctx context.Context) *World {
	if w, _ := ctx.Value(worldKey{}).(*World); w != nil {
		return w
	}
	return s.usual
}
