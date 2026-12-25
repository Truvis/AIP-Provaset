package demo

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

type reports struct {
	core.UnimplementedReports
	services
}

func (w *World) addSettings() {
	hale := w.person("j.hale")
	w.policies = []core.TargetPolicy{{Version: 1, ValidFrom: at(2026, 9, 14, 8, 0), SetBy: w.person("m.okafor"), Rules: core.SuggestedTargets()}}
	for i := range w.policies[0].Rules {
		w.policies[0].Rules[i].Verdicts = []model.Verdict{model.VerdictExposed}
	}
	w.brands = []core.Brand{
		{ID: ID("brand", "Fennmark"), Name: "Fennmark", PreparedBy: "Operations", Contact: "operations@fennmark.example", Accent: "#0a6b80", CreatedBy: hale, CreatedAt: begin},
		{ID: ID("brand", "Oriel IT services"), Name: "Oriel IT services", PreparedBy: "Oriel IT services, Security desk", Accent: "#7a3b74", Tag: "office", HideProduct: true, CreatedBy: hale, CreatedAt: begin},
		{ID: ID("brand", "Provaset, no logo"), Name: "Provaset, no logo", Accent: "#12191b", CreatedBy: core.System("reports").Actor(), CreatedAt: begin},
	}
	w.reporting = core.ReportSettings{AttachmentDomains: []string{"fennmark.example"}}
	every := []core.NoticeKind{core.NoticeNewKEV, core.NoticeNewExposed, core.NoticeScanFailed, core.NoticeLoginFailed, core.NoticeHostKeyChanged, core.NoticeContentStale}
	daily := []core.NoticeKind{core.NoticeNewExposed, core.NoticeMachineUnheard, core.NoticeLoginFailed, core.NoticeAccessReduced, core.NoticeExceptionEnds, core.NoticeScheduleCut}
	w.destinations = []core.Destination{
		{ID: ID("destination", "Operations chat"), Name: "Operations chat", Kind: core.DestinationWebhook, Address: "https://chat.fennmark.example/hooks/provaset", Events: every, Daily: []core.NoticeKind{}, HasSecret: true, Enabled: true, CreatedBy: hale, CreatedAt: begin},
		{ID: ID("destination", "Mail to operations"), Name: "Mail to operations", Kind: core.DestinationSMTP, Address: "mail.fennmark.example:587", From: "provaset@fennmark.example", Recipients: []string{"ops@fennmark.example"}, Username: "provaset",
			Events: []core.NoticeKind{core.NoticeNewKEV, core.NoticeScanFailed, core.NoticeHostKeyChanged, core.NoticeContentStale}, Daily: daily, DailyAt: core.TimeOfDay{Hour: 6, Minute: 14}, Zone: "Europe/Berlin", HasSecret: true, Enabled: true, CreatedBy: hale, CreatedAt: begin},
		{ID: ID("destination", "Mail to management"), Name: "Mail to management", Kind: core.DestinationSMTP, Address: "mail.fennmark.example:587", From: "provaset@fennmark.example", Recipients: []string{"board@fennmark.example"}, Username: "provaset",
			Events: []core.NoticeKind{core.NoticeNewKEV, core.NoticeReportReady}, Daily: []core.NoticeKind{core.NoticeExceptionEnds}, DailyAt: core.TimeOfDay{Hour: 8}, Zone: "Europe/Berlin", HasSecret: true, Enabled: true, CreatedBy: hale, CreatedAt: begin},
	}
	if w.opts.Size != Usual && w.opts.Size != Large {
		w.destinations, w.brands = nil, w.brands[2:]
		return
	}
	send := func(to string, when time.Time, kind core.NoticeKind, subject string, state core.DeliveryState, tries int, problem string) {
		d := core.Delivery{ID: ID("delivery", to+when.String()+subject), DestinationID: ID("destination", to), DestinationName: to, Notice: core.Notice{Kind: kind, At: when, Subject: subject, Lines: []string{}}, State: state, Attempts: tries, LastError: problem, CreatedAt: when}
		if state == core.DeliveryDelivered {
			d.DeliveredAt = when
		} else {
			d.NextAttemptAt = at(2026, 12, 25, 8, 20)
		}
		w.deliveries = append(w.deliveries, d)
	}
	const chat, ops, board = "Operations chat", "Mail to operations", "Mail to management"
	const waits, sent = core.DeliveryPending, core.DeliveryDelivered
	send(chat, at(2026, 12, 25, 5, 13), core.NoticeNewKEV, "glibc on payments-ledger-reconciliation-worker-03", waits, 6, "403 Forbidden")
	send(chat, at(2026, 12, 25, 5, 13), core.NoticeNewExposed, "2 findings on 2 machines", waits, 6, "403 Forbidden")
	send(chat, at(2026, 12, 25, 5, 13), core.NoticeLoginFailed, "print-gw-02", waits, 6, "403 Forbidden")
	send(chat, at(2026, 12, 24, 5, 20), core.NoticeHostKeyChanged, "legacy-billing-02", sent, 1, "")
	send(chat, at(2026, 12, 24, 5, 14), core.NoticeScanFailed, "Nightly scan, 5 machines failed", sent, 1, "")
	send(chat, at(2026, 12, 22, 14, 3), core.NoticeDestinationTest, "Test message", sent, 1, "")
	send(ops, at(2026, 12, 25, 5, 14), core.NoticeNewExposed, "6 machines not checked, 3 new findings", sent, 1, "")
	send(ops, at(2026, 12, 23, 5, 14), core.NoticeScanFailed, "Nightly scan, 3 machines failed", sent, 2, "")
	send(board, at(2026, 12, 25, 7, 0), core.NoticeReportReady, "Vulnerability summary for management", sent, 1, "")
}

// addReports is the list of finished reports, the newest first.
func (w *World) addReports() {
	hale, planned := w.person("j.hale"), core.System("reports").Actor()
	add := func(title string, t core.ReportType, made time.Time, by core.Actor, scope core.Scope, days int, files ...core.ReportFormat) *core.Report {
		def := core.ReportDefinition{Type: t, Title: title, Formats: files, Scope: scope, PageSize: core.PageA4, BrandID: ID("brand", "Fennmark")}
		r := core.Report{ID: ID("report", title+made.Format(time.DateOnly)), Definition: def, RequestedBy: by, Trigger: core.TriggerManual, State: core.ReportReady, AsOf: made, To: made,
			ContentVersion: 42, CreatedAt: made, FinishedAt: made.Add(20 * time.Second), ExpiresAt: made.AddDate(0, 0, 400)}
		if by.Kind == core.KindSystem {
			r.Trigger = core.TriggerSchedule
		}
		if days > 0 {
			r.Definition.Period = core.ReportPeriod{Kind: core.PeriodDays, Days: days}
			r.From = made.AddDate(0, 0, -days)
		}
		for i, f := range files {
			r.Files = append(r.Files, core.ReportFile{Format: f, Name: fmt.Sprintf("provaset-%s-%s.%s", t, made.Format(time.DateOnly), f), Rows: 49, TotalRows: 49, Size: int64(48_000 * (i + 1)), SHA256: hexOf(title + string(f)), Renderer: brand.Version, MadeAt: r.FinishedAt})
		}
		r.DataSize, r.DataSHA256 = 210_334, hexOf(title)
		w.reports = append(w.reports, r)
		return &w.reports[len(w.reports)-1]
	}
	all := core.Scope{}
	const html, pdf, csvf, xlsx, js, zip = core.FormatHTML, core.FormatPDF, core.FormatCSV, core.FormatXLSX, core.FormatJSON, core.FormatZIP
	busy := add("Findings of the web machines", core.ReportTechnical, at(2026, 12, 25, 7, 39), hale, core.Scope{Tags: []string{"web"}}, 0)
	busy.State, busy.FinishedAt, busy.DataSHA256, busy.DataSize = core.ReportRunning, time.Time{}, "", 0
	busy.Definition.Formats = []core.ReportFormat{html, pdf, xlsx}
	add("Evidence for the last 13 weeks", core.ReportEvidence, at(2026, 12, 25, 7, 2), hale, all, 90, zip).Keep = true
	add("Which machines were checked, and how well", core.ReportCoverage, at(2026, 12, 25, 7, 2), hale, all, 90, html, pdf)
	add("Accepted risks and false alarms", core.ReportAccepted, at(2026, 12, 25, 7, 2), hale, all, 90, html, pdf, csvf, xlsx, js)
	add("Due dates, met and missed", core.ReportTargets, at(2026, 12, 25, 7, 2), hale, all, 90, html, pdf, csvf, xlsx)
	add("Findings closed since September", core.ReportClosed, at(2026, 12, 25, 7, 2), hale, all, 90, html, pdf, xlsx)
	add("Vulnerability summary for management", core.ReportExecutive, at(2026, 12, 25, 7, 0), planned, all, 90, html, pdf)
	add("Changes of the week", core.ReportChanges, at(2026, 12, 25, 7, 0), planned, all, 7, html, pdf, csvf)
	broken := add("Everything about the edge machines", core.ReportTechnical, at(2026, 12, 23, 10, 12), w.person("s.iyer"), core.Scope{Tags: []string{"edge"}}, 0)
	broken.State, broken.Error = core.ReportFailed, "The drawing of the pages took longer than 5 minutes. Choose fewer machines, or leave the PDF out."
	for i, o := range []string{"Platform", "Web", "Data", "Payments", "Workplace"} {
		r := add("Fixes by owner", core.ReportRemediation, at(2026, 12, 21, 6, 30).Add(time.Duration(i)*time.Second), planned, core.Scope{Owners: []string{o}}, 0, html, pdf, xlsx)
		r.ID, r.Owner = ID("report", "Fixes by owner/"+o), o
	}
	def := func(t core.ReportType, title string, sections []string, brand string, formats ...core.ReportFormat) core.ReportDefinition {
		return core.ReportDefinition{Type: t, Title: title, Formats: formats, Sections: sections, BrandID: ID("brand", brand), PageSize: core.PageA4}
	}
	tpl := func(name string, d core.ReportDefinition) {
		w.templates = append(w.templates, core.ReportTemplate{ID: ID("template", name), Name: name, Definition: d, CreatedBy: hale, CreatedAt: at(2026, 9, 20, 9, 0), UpdatedAt: at(2026, 11, 2, 9, 0)})
	}
	owner := def(core.ReportRemediation, "Fixes by owner", []string{"answer", "updates", "machines"}, "Fennmark", html, pdf, xlsx)
	owner.PerOwner = true
	tpl("Fixes for an owner", owner)
	tpl("Board, one page", def(core.ReportExecutive, "Vulnerability summary for management", []string{"answer", "trend"}, "Fennmark", pdf))
	tpl("Monthly report to customers", def(core.ReportChanges, "What changed this month", []string{"answer", "new", "closed", "unchecked"}, "Oriel IT services", html, pdf))
	plan := func(name, template string, d core.ReportDefinition, c *core.Cadence, next, last time.Time, to ...string) *core.ReportPlan {
		x := core.ReportPlan{ID: ID("plan", name), Name: name, Definition: d, Cadence: c, Destinations: []string{}, Enabled: true, NextRunAt: next, LastRunAt: last, CreatedBy: hale, CreatedAt: at(2026, 9, 20, 9, 30)}
		if template != "" {
			x.TemplateID = ID("template", template)
		}
		for _, d := range to {
			x.Destinations = append(x.Destinations, ID("destination", d))
		}
		w.plans = append(w.plans, x)
		return &w.plans[len(w.plans)-1]
	}
	weekly := func(d time.Weekday, h, m int) *core.Cadence {
		return &core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{d}, Hour: h, Minute: m, Zone: "Europe/Berlin"}
	}
	plan("Fixes by owner", "Fixes for an owner", owner, weekly(time.Monday, 7, 30), at(2026, 12, 28, 6, 30), at(2026, 12, 21, 6, 30), "Mail to operations")
	plan("Summary for management", "Board, one page", w.templates[1].Definition, weekly(time.Friday, 8, 0), at(2027, 1, 1, 7, 0), at(2026, 12, 25, 7, 0), "Mail to management")
	plan("Changes of the week", "", def(core.ReportChanges, "Changes of the week", nil, "Fennmark", html, pdf, csvf), weekly(time.Friday, 8, 0), at(2027, 1, 1, 7, 0), at(2026, 12, 25, 7, 0), "Mail to operations")
	plan("Evidence of the quarter", "", def(core.ReportEvidence, "Evidence of the quarter", nil, "Fennmark", zip), &core.Cadence{Kind: core.CadenceQuarterly, Day: 1, Hour: 5, Zone: "Europe/Berlin"}, at(2027, 1, 1, 4, 0), at(2026, 10, 1, 4, 0))
	off := plan("Legacy machines", "", def(core.ReportTechnical, "Legacy machines", nil, "Fennmark", html, pdf), nil, time.Time{}, at(2026, 12, 2, 0, 41), "Mail to operations")
	off.AfterScheduleID, off.Enabled = ID("schedule", "Legacy, once a month"), false
}

func hexOf(text string) string { d := digest(text); return hex.EncodeToString(d[:]) }

func (s reports) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Report], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Report]{}, err
	}
	w.makeReports()
	return page("reports", w.reports, pg)
}

// makeReports finishes a report that somebody asked for on this estate.
func (w *World) makeReports() {
	for i := range w.reports {
		r := &w.reports[i]
		if r.State == core.ReportQueued {
			r.State = core.ReportRunning
			continue
		}
		if r.State != core.ReportRunning || r.CreatedAt.Before(Now) {
			continue
		}
		r.State, r.FinishedAt, r.DataSHA256, r.DataSize = core.ReportReady, r.CreatedAt.Add(20*time.Second), hexOf(r.ID), 190_002
		for _, f := range r.Definition.Formats {
			r.Files = append(r.Files, core.ReportFile{Format: f, Name: fmt.Sprintf("provaset-%s.%s", r.Definition.Type, f), Rows: 49, TotalRows: 49, Size: 52_113, SHA256: hexOf(r.ID + string(f)), Renderer: brand.Version, MadeAt: r.FinishedAt})
		}
	}
}

func (w *World) report(id string) (*core.Report, error) {
	w.makeReports()
	i, err := find(w.reports, "report", func(r core.Report) bool { return r.ID == id })
	if err != nil {
		return nil, err
	}
	return &w.reports[i], nil
}

func (s reports) Get(ctx context.Context, p core.Principal, id string) (core.Report, error) {
	w, done := s.open(ctx)
	defer done()
	r, err := w.report(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.Report{}, err
	}
	return *r, nil
}

func (s reports) Create(ctx context.Context, p core.Principal, def core.ReportDefinition) ([]core.Report, error) {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), checkDefinition(def)); err != nil {
		return nil, err
	}
	return w.queue(p, def, ""), nil
}

func checkDefinition(def core.ReportDefinition) error {
	var p core.Problems
	if !slices.Contains(core.ReportTypes(), def.Type) {
		p.Addf("type", "Choose a kind of report.")
	}
	if n := len([]rune(strings.TrimSpace(def.Title))); n == 0 || n > core.MaxReportTitle {
		p.Addf("title", "A report needs a title with at most %d characters.", core.MaxReportTitle)
	}
	if len(def.Formats) == 0 {
		p.Addf("formats", "Choose at least one file.")
	}
	return p.Err()
}

func (w *World) queue(p core.Principal, def core.ReportDefinition, plan string) []core.Report {
	owners := []string{""}
	if def.PerOwner {
		owners = nil
		for _, m := range w.machines {
			if m.Owner != "" && !slices.Contains(owners, m.Owner) {
				owners = append(owners, m.Owner)
			}
		}
	}
	var out []core.Report
	for _, o := range owners {
		out = append(out, core.Report{ID: core.NewID(), Definition: def, Owner: o, PlanID: plan, RequestedBy: p.Actor(), Trigger: core.TriggerManual, State: core.ReportQueued, AsOf: w.now(), ContentVersion: 42, CreatedAt: w.now(), ExpiresAt: w.now().AddDate(0, 0, 400)})
	}
	w.reports = append(slices.Clone(out), w.reports...)
	w.record(p, "report.create", "report", out[0].ID, def.Title, nil)
	return out
}

func (s reports) Download(ctx context.Context, p core.Principal, id string, format core.ReportFormat, out io.Writer) (core.ReportFile, error) {
	w, done := s.open(ctx)
	defer done()
	r, err := w.report(id)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.ReportFile{}, err
	}
	i, err := find(r.Files, "file of this report", func(f core.ReportFile) bool { return f.Format == format })
	if err != nil {
		return core.ReportFile{}, err
	}
	fmt.Fprintf(out, "This is sample data. A real console makes the file %s here.\n", r.Files[i].Name)
	return r.Files[i], nil
}

func (s reports) Keep(ctx context.Context, p core.Principal, id string, keep bool) error {
	w, done := s.open(ctx)
	defer done()
	r, err := w.report(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	r.Keep = keep
	return nil
}

func (s reports) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	r, err := w.report(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	w.record(p, "report.delete", "report", id, r.Definition.Title, nil)
	w.reports = slices.DeleteFunc(w.reports, func(r core.Report) bool { return r.ID == id })
	return nil
}

func (s reports) Templates(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.ReportTemplate], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.ReportTemplate]{}, err
	}
	return page("templates", w.templates, pg)
}

func (s reports) Template(ctx context.Context, p core.Principal, id string) (core.ReportTemplate, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.templates, "template", func(t core.ReportTemplate) bool { return t.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.ReportTemplate{}, err
	}
	return w.templates[i], nil
}

// put inserts an element without an id or replaces the one with it. names
// must differ.
func put[T any](w *World, list *[]T, what string, in T, id func(*T) *string, name func(T) string) (T, error) {
	key := id(&in)
	for _, x := range *list {
		if *id(&x) != *key && fold(name(x), name(in)) == 0 {
			return in, core.Invalidf("name", "Another %s has the name %s.", what, name(in))
		}
	}
	if strings.TrimSpace(name(in)) == "" {
		return in, core.Invalidf("name", "Give the %s a name.", what)
	}
	if *key == "" {
		*key = core.NewID()
		*list = append(*list, in)
		return in, nil
	}
	i, err := find(*list, what, func(x T) bool { return *id(&x) == *key })
	if err == nil {
		(*list)[i] = in
	}
	return in, err
}

func drop[T any](list *[]T, what string, is func(T) bool) error {
	i, err := find(*list, what, is)
	if err == nil {
		*list = slices.Delete(*list, i, i+1)
	}
	return err
}

func (s reports) SaveTemplate(ctx context.Context, p core.Principal, in core.ReportTemplate) (core.ReportTemplate, error) {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleOperator), checkDefinition(in.Definition)); err != nil {
		return in, err
	}
	in.UpdatedAt, in.CreatedBy, in.CreatedAt = w.now(), p.Actor(), w.now()
	return put(w, &w.templates, "template", in, func(t *core.ReportTemplate) *string { return &t.ID }, func(t core.ReportTemplate) string { return t.Name })
}

func (s reports) DeleteTemplate(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	for _, x := range w.plans {
		if x.TemplateID == id {
			return core.Conflictf("The planned report %s uses this template.", x.Name)
		}
	}
	return drop(&w.templates, "template", func(t core.ReportTemplate) bool { return t.ID == id })
}

func (s reports) Brands(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Brand], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Brand]{}, err
	}
	return page("brands", w.brands, pg)
}

func (s reports) Brand(ctx context.Context, p core.Principal, id string) (core.Brand, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.brands, "brand", func(b core.Brand) bool { return b.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Brand{}, err
	}
	return w.brands[i], nil
}

func (s reports) BrandLogo(ctx context.Context, p core.Principal, id string) ([]byte, string, error) {
	return nil, "", core.NotFoundf("This brand has no logo.")
}

func (s reports) SaveBrand(ctx context.Context, p core.Principal, in core.BrandInput) (core.Brand, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return in.Brand, err
	}
	in.Brand.CreatedBy, in.Brand.CreatedAt = p.Actor(), w.now()
	return put(w, &w.brands, "brand", in.Brand, func(b *core.Brand) *string { return &b.ID }, func(b core.Brand) string { return b.Name })
}

func (s reports) DeleteBrand(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return drop(&w.brands, "brand", func(b core.Brand) bool { return b.ID == id })
}

func (s reports) Plans(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.ReportPlan], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.ReportPlan]{}, err
	}
	return page("plans", w.plans, pg)
}

func (s reports) Plan(ctx context.Context, p core.Principal, id string) (core.ReportPlan, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.plans, "planned report", func(x core.ReportPlan) bool { return x.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.ReportPlan{}, err
	}
	return w.plans[i], nil
}

func (s reports) SavePlan(ctx context.Context, p core.Principal, in core.ReportPlan) (core.ReportPlan, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return in, err
	}
	if in.Cadence != nil {
		if err := in.Cadence.Check(); err != nil {
			return in, err
		}
		in.NextRunAt, _ = core.TimeOfDay{Hour: in.Cadence.Hour, Minute: in.Cadence.Minute}.NextAfter(w.now(), in.Cadence.Zone)
	}
	in.CreatedBy, in.CreatedAt = p.Actor(), w.now()
	return put(w, &w.plans, "planned report", in, func(x *core.ReportPlan) *string { return &x.ID }, func(x core.ReportPlan) string { return x.Name })
}

func (s reports) RunPlan(ctx context.Context, p core.Principal, id string) ([]core.Report, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.plans, "planned report", func(x core.ReportPlan) bool { return x.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return nil, err
	}
	w.plans[i].LastRunAt = w.now()
	return w.queue(p, w.plans[i].Definition, id), nil
}

func (s reports) DeletePlan(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return drop(&w.plans, "planned report", func(x core.ReportPlan) bool { return x.ID == id })
}

func (s reports) Settings(ctx context.Context, p core.Principal) (core.ReportSettings, error) {
	w, done := s.open(ctx)
	defer done()
	return w.reporting, p.Require(core.RoleOperator)
}

func (s reports) SaveSettings(ctx context.Context, p core.Principal, in core.ReportSettings) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return err
	}
	w.reporting = in
	return nil
}
