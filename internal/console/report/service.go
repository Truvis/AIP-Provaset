package report

import (
	"bytes"
	"context"
	"io"
	"log/slog"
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
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Actions in the audit log.
const (
	actionCreate   core.Action = "report.create"
	actionDownload core.Action = "report.download"
	actionKeep     core.Action = "report.keep"
	actionRelease  core.Action = "report.release"
	actionDelete   core.Action = "report.delete"
	actionExpire   core.Action = "report.expire"
	actionFail     core.Action = "report.fail"
	actionTemplate core.Action = "report.template_save"
	actionNoTempl  core.Action = "report.template_delete"
	actionBrand    core.Action = "report.brand_save"
	actionNoBrand  core.Action = "report.brand_delete"
	actionPlan     core.Action = "report.plan_save"
	actionNoPlan   core.Action = "report.plan_delete"
	actionRunPlan  core.Action = "report.plan_run"
	actionSettings core.Action = "report.settings_save"
)

// Options are what the service needs.
type Options struct {
	Store    core.Store
	Content  core.Content
	Notifier core.Notifier
	// Vulnerabilities is the service of the console: it keeps the weeks of the trend. Without
	// it a report has no trend.
	Vulnerabilities *core.VulnService
	// Retention is how long a finished report is kept that nobody marked to be
	// kept (retention.report_days).
	Retention time.Duration
	Now       func() time.Time
	Log       *slog.Logger
}

// Service implements core.Reports, and core.Worker with Worker.
type Service struct {
	core.UnimplementedReports
	store     core.Store
	content   core.Content
	notifier  core.Notifier
	vulns     *core.VulnService
	retention time.Duration
	now       func() time.Time
	log       *slog.Logger
	wake      chan struct{}
	compare   model.CompareFunc
	listing   chan struct{} // see AllData
	// looked is when the worker looked at the plans last, by the clock.
	looked time.Time
	// maxFindings is MaxFindings outside of tests.
	maxFindings int
}

// New makes the service.
func New(o Options) *Service {
	s := &Service{store: o.Store, content: o.Content, notifier: o.Notifier, vulns: o.Vulnerabilities, retention: o.Retention, now: o.Now, log: o.Log, wake: make(chan struct{}, 1), listing: make(chan struct{}, 1), compare: vercmp.OfUpdates}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.retention <= 0 {
		s.retention = 400 * 24 * time.Hour
	}
	return s
}

var _ core.Reports = (*Service)(nil)

// time is the present, as exact as the store keeps it.
func (s *Service) time() time.Time { return s.now().UTC().Truncate(time.Millisecond) }

func get[T any](ctx context.Context, s *Service, f func(r core.Reader) (T, error)) (out T, err error) {
	err = s.store.View(ctx, func(r core.Reader) (err error) { out, err = f(r); return err })
	return out, err
}

func object(r core.Report) core.Object {
	return core.Object{Kind: "report", ID: r.ID, Name: r.Definition.Title}
}

// List returns the reports, the newest first.
func (s *Service) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Report], error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Report]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.Report], error) { return r.Reports(ctx, pg) })
}

// Get returns one report.
func (s *Service) Get(ctx context.Context, p core.Principal, id string) (core.Report, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.Report{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.Report, error) { return r.Report(ctx, id) })
}

// maxPerOwner is the most reports that one run makes.
const maxPerOwner = 200

// Create queues a report, or one for each owner.
func (s *Service) Create(ctx context.Context, p core.Principal, def core.ReportDefinition) ([]core.Report, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	now := s.time()
	if err := def.Check(now); err != nil {
		return nil, err
	}
	trigger := core.TriggerManual
	if p.Kind == core.KindToken {
		trigger = core.TriggerAPI
	}
	var out []core.Report
	err := s.store.Update(ctx, func(tx core.Tx) (err error) {
		if err = checkReferences(ctx, tx, def); err != nil {
			return err
		}
		out, err = s.queue(ctx, tx, p, def, trigger, "", now)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.wakeUp()
	return out, nil
}

// checkReferences looks up what a definition names.
func checkReferences(ctx context.Context, r core.Reader, def core.ReportDefinition) error {
	var p core.Problems
	missing := func(field, what string, err error) error {
		if err == nil {
			return nil
		}
		if core.AsError(err).Code == core.CodeNotFound {
			p.Addf(field, "%s does not exist, or no longer.", what)
			return nil
		}
		return err
	}
	if def.BrandID != "" {
		_, err := r.Brand(ctx, def.BrandID)
		if err := missing("brand_id", "The brand", err); err != nil {
			return err
		}
	}
	if def.TemplateID != "" {
		_, err := r.ReportTemplate(ctx, def.TemplateID)
		if err := missing("template_id", "The template", err); err != nil {
			return err
		}
	}
	if def.LogoID != "" {
		_, _, err := r.ReportLogo(ctx, def.LogoID)
		if err := missing("logo_id", "The logo", err); err != nil {
			return err
		}
	}
	if err := checkPicks(ctx, r, def.Picks, &p); err != nil {
		return err
	}
	for _, id := range def.Scope.Machines {
		m, err := r.Machine(ctx, id)
		if err == nil && m.Removed() {
			err = core.NotFoundf("removed")
		}
		if err := missing("scope", "One of the machines", err); err != nil {
			return err
		}
	}
	if def.Period.Kind == core.PeriodScans {
		for _, id := range []string{def.Period.FromScan, def.Period.ToScan} {
			scan, err := r.Scan(ctx, id)
			if err == nil && !scan.State.Ended() {
				p.Addf("from_scan", "Both scans must have ended.")
			}
			if err := missing("from_scan", "One of the scans", err); err != nil {
				return err
			}
		}
	}
	return p.Err()
}

// queue stores the reports of one run in the transaction.
func (s *Service) queue(ctx context.Context, tx core.Tx, p core.Principal, def core.ReportDefinition, trigger core.ScanTrigger, planID string, now time.Time) ([]core.Report, error) {
	owners := []string{""}
	if def.PerOwner {
		var err error
		if owners, err = ownersFor(ctx, tx, def); err != nil {
			return nil, err
		}
	}
	settings, err := readSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	def.PageSize = paperOf(def, settings, trigger == core.TriggerAPI)
	keep := s.retention
	if settings.KeepDays > 0 {
		keep = time.Duration(settings.KeepDays) * 24 * time.Hour
	}
	var out []core.Report
	for _, o := range owners {
		r := core.Report{ID: core.NewID(), Definition: def, Owner: o, PlanID: planID, RequestedBy: p.Actor(), Trigger: trigger, State: core.ReportQueued, Files: []core.ReportFile{}, CreatedAt: now, ExpiresAt: now.Add(keep)}
		if err := tx.InsertReport(ctx, r); err != nil {
			return nil, err
		}
		e := p.Entry(now, actionCreate, object(r))
		e.Details = map[string]string{"type": string(def.Type)}
		if o != "" {
			e.Details["owner"] = o
		}
		if err := tx.AddAudit(ctx, e); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// paperOf is the paper of a report. What an admin has chosen counts for all of them, also for a
// template or a plan of before, but not for a program that names a paper itself.
func paperOf(def core.ReportDefinition, settings core.ReportSettings, program bool) core.PageSize {
	if settings.PageSize == "" || program && def.PageSize != "" {
		return def.PageSize
	}
	return settings.PageSize
}

// Owners are those that one report for each owner is made for, "" for the one about the
// machines that nobody owns. It comes last.
func (s *Service) Owners(ctx context.Context, def core.ReportDefinition) ([]string, error) {
	return get(ctx, s, func(r core.Reader) ([]string, error) { return ownersFor(ctx, r, def) })
}

func ownersFor(ctx context.Context, r core.Reader, def core.ReportDefinition) ([]string, error) {
	owners, err := ownersOf(ctx, r, def)
	switch n := len(owners); {
	case err != nil:
		return nil, err
	case n == 0 || n == 1 && owners[0] == "":
		return nil, core.Invalidf("per_owner", "None of these machines has an owner, so there is nobody to make a report for.")
	case n > maxPerOwner:
		return nil, core.Invalidf("per_owner", "These machines have %d owners. One run makes at most %d reports.", n, maxPerOwner)
	}
	return owners, nil
}

// ownersOf lists who owns a machine of a scope, and "" at the end when nobody owns one of them:
// every machine is in one of the reports. A report of a type that counts findings is about the
// findings of its owner, who can have one on a machine of somebody else.
func ownersOf(ctx context.Context, r core.Reader, def core.ReportDefinition) ([]string, error) {
	def.PerOwner = false // who is inside does not depend on it
	c := &collector{ctx: ctx, r: r, def: def}
	seen := map[string]bool{}
	var out []string
	free := false
	add := func(name string) {
		if key := strings.ToLower(name); name == "" {
			free = true
		} else if !seen[key] {
			seen[key] = true
			out = append(out, name)
		}
	}
	inside := map[string]bool{}
	err := each(ctx, func(p core.Page) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, p)
	}, func(m core.Machine) error {
		if c.inside(m) {
			inside[m.ID] = true
			add(m.Owner)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var names []string
	if !def.Type.Counted() {
		if names, err = r.Owners(ctx); err != nil {
			return nil, err
		}
	}
	for _, name := range names {
		if seen[strings.ToLower(name)] {
			continue
		}
		err := each(ctx, func(p core.Page) (core.List[core.Finding], error) {
			return r.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Owners: []string{name}}, core.SortFindingUrgency, core.Descending, p)
		}, func(f core.Finding) error {
			if inside[f.Machine.ID] {
				add(name)
				return errStop
			}
			return nil
		})
		if err != nil && err != errStop {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	if free {
		out = append(out, "")
	}
	return out, nil
}

// errStop ends a walk early. It never leaves this package.
var errStop error = core.NotFoundf("stop")

// Download writes a file of a finished report. A format that it does not have
// yet is made from the frozen data and kept.
func (s *Service) Download(ctx context.Context, p core.Principal, id string, format core.ReportFormat, w io.Writer) (core.ReportFile, error) {
	var none core.ReportFile
	if err := p.Require(core.RoleViewer); err != nil {
		return none, err
	}
	r, err := get(ctx, s, func(rd core.Reader) (core.Report, error) { return rd.Report(ctx, id) })
	if err != nil {
		return none, err
	}
	switch r.State {
	case core.ReportQueued, core.ReportRunning:
		return none, core.Conflictf("This report is still being made.")
	case core.ReportFailed:
		return none, core.Conflictf("This report could not be made, so it has no files.")
	}
	if !slices.Contains(core.ReportFormatsOf(r.Definition), format) {
		return none, core.Invalidf("format", "This kind of report has no file of this format.")
	}
	file, data, err := s.file(ctx, r, format)
	if err != nil {
		return none, err
	}
	err = s.store.Update(ctx, func(tx core.Tx) error {
		e := p.Entry(s.time(), actionDownload, object(r))
		e.Details = map[string]string{"format": string(format), "sha256": file.SHA256}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return none, err
	}
	_, err = w.Write(data)
	return file, err
}

// file returns a stored file, or makes it.
func (s *Service) file(ctx context.Context, r core.Report, format core.ReportFormat) (core.ReportFile, []byte, error) {
	read := func() (f core.ReportFile, data []byte, err error) {
		err = s.store.View(ctx, func(rd core.Reader) error { f, data, err = rd.ReportFile(ctx, r.ID, format); return err })
		return f, data, err
	}
	f, data, err := read()
	if err == nil || core.AsError(err).Code != core.CodeNotFound {
		return f, data, err
	}
	raw, err := get(ctx, s, func(rd core.Reader) ([]byte, error) { return rd.ReportDocument(ctx, r.ID) })
	if err != nil {
		return f, nil, err
	}
	doc, err := unmarshal(raw)
	if err != nil {
		return f, nil, err
	}
	made, err := s.render(ctx, doc, raw, format)
	if err != nil {
		return f, nil, err
	}
	err = s.store.Update(ctx, func(tx core.Tx) error { return tx.AddReportFile(ctx, r.ID, made.RenderedFile) })
	if err != nil && core.AsError(err).Code != core.CodeConflict {
		return f, nil, err
	}
	// Read it back: two requests at once get the same file, with its digest.
	return read()
}

// renderedFile is a file, and for a PDF its number of pages.
type renderedFile struct {
	core.RenderedFile
	pages int
}

// render makes one file from a document. raw is the document as it is stored.
func (s *Service) render(ctx context.Context, doc *frozen.Document, raw []byte, format core.ReportFormat) (renderedFile, error) {
	if doc.Work != nil && format != core.FormatJSON {
		return s.renderWork(ctx, doc, format)
	}
	out := renderedFile{}
	out.RenderedFile = core.RenderedFile{ReportFile: core.ReportFile{Format: format, Name: fileName(doc, format), Renderer: brand.Full(), MadeAt: s.time()}}
	var b bytes.Buffer
	switch format {
	case core.FormatJSON:
		out.Contents = raw
		n := lists.Total(doc)
		out.Rows, out.TotalRows = n, n
		return out, nil
	case core.FormatCSV:
		n, err := lists.CSV(&b, doc)
		if err != nil {
			return out, err
		}
		out.Rows, out.TotalRows = n, n
	case core.FormatXLSX:
		p, err := page.Build(doc, 0)
		if err != nil {
			return out, err
		}
		n, err := lists.XLSX(&b, doc, page.Summary(p), page.Titles(doc))
		if err != nil {
			return out, err
		}
		out.Rows, out.TotalRows = n, n
	case core.FormatHTML, core.FormatPDF, core.FormatDOCX, core.FormatPPTX, core.FormatMarkdown:
		p, err := page.Build(doc, core.MaxReportRows)
		if err != nil {
			return out, err
		}
		out.Rows, out.TotalRows = p.Rows, p.TotalRows
		letter := doc.PageSize == core.PageLetter
		switch format {
		case core.FormatHTML:
			err = htmlout.Write(&b, p)
		case core.FormatPDF:
			out.pages, err = pdfout.Write(ctx, &b, p, pdfout.Options{Letter: letter, At: doc.AsOf})
		case core.FormatDOCX:
			err = docxout.Write(ctx, &b, p, docxout.Options{Letter: letter, At: doc.AsOf})
		case core.FormatPPTX:
			out.Rows, err = pptxout.Write(ctx, &b, p, pptxout.Options{At: doc.AsOf, Every: doc.Type == core.ReportCustom})
		default:
			err = mdout.Write(&b, p)
		}
		if err != nil {
			return out, err
		}
	default:
		return out, core.Invalidf("format", "This kind of report has no file of this format.")
	}
	out.Contents = b.Bytes()
	return out, nil
}

// fileName is the name for a download. It says what is inside and which report
// it belongs to, and has no text that people typed.
func fileName(doc *frozen.Document, format core.ReportFormat) string {
	if doc.Work != nil {
		return strings.ReplaceAll(strings.ToLower(core.ReportTypeLabel(doc.Type)), " ", "-") + "-" + doc.AsOf.UTC().Format(time.DateOnly) + "-" + page.Number(doc.ID) + "." + string(format)
	}
	what := string(doc.Type)
	if format == core.FormatCSV && doc.Type != core.ReportCustom {
		what = strings.TrimSuffix(page.ListFile(doc.Type), ".csv")
	}
	return "report-" + page.Number(doc.ID) + "-" + what + "-" + doc.AsOf.UTC().Format(time.DateOnly) + "." + string(format)
}

// Keep holds a report beyond its time, or lets it go.
func (s *Service) Keep(ctx context.Context, p core.Principal, id string, keep bool) error {
	action := actionKeep
	if !keep {
		action = actionRelease
	}
	return s.change(ctx, p, id, action, func(tx core.Tx) error { return tx.KeepReport(ctx, id, keep) })
}

// Delete removes a report with its files.
func (s *Service) Delete(ctx context.Context, p core.Principal, id string) error {
	return s.change(ctx, p, id, actionDelete, func(tx core.Tx) error { return tx.DeleteReport(ctx, id) })
}

func (s *Service) change(ctx context.Context, p core.Principal, id string, action core.Action, f func(core.Tx) error) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		r, err := tx.Report(ctx, id)
		if err != nil {
			return err
		}
		if err := f(tx); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), action, object(r)))
	})
}
