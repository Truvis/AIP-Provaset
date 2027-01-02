package report

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"slices"

	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/page"
	"provaset/internal/console/report/pdfout"
	"provaset/internal/model"
)

// How often the worker looks for planned and for old reports, and how long one
// report may take.
const (
	lookEvery = 30 * time.Second
	makeLimit = 20 * time.Minute
)

// Worker makes queued and planned reports, one after the other, and removes
// old ones.
func (s *Service) Worker() core.Worker { return worker{s} }

type worker struct{ s *Service }

func (worker) Name() string { return "reports" }

func (s *Service) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (w worker) Run(ctx context.Context) error {
	s := w.s
	err := s.store.Update(ctx, func(tx core.Tx) error {
		n, err := tx.RequeueReports(ctx)
		if n > 0 {
			s.log.Info("reports that were not finished are made again", "reports", n)
		}
		return err
	})
	if err != nil && ctx.Err() == nil {
		return err
	}
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		s.step(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-s.wake:
		}
	}
}

// step does everything that is due now. A fault of one part is in the log and
// holds nothing else up.
func (s *Service) step(ctx context.Context) {
	for _, part := range []struct {
		name string
		do   func(context.Context) error
	}{{"plans", s.duePlans}, {"plans after a schedule", s.plansAfterSchedules}, {"queue", s.makeQueued}, {"old reports", s.expire}} {
		if err := part.do(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("reports: "+part.name, "error", err)
		}
	}
}

// duePlans queues the reports of plans whose time has come. A plan whose time
// passed several times while the console was down runs once.
func (s *Service) duePlans(ctx context.Context) error {
	now := s.time().Round(0)                       // see engine.Schedules.look: a clock that was put back has to show
	if s.looked.IsZero() || now.Before(s.looked) { // a start, or the clock was put back
		if err := s.planAgain(ctx, now); err != nil {
			return err
		}
	}
	s.looked = now
	due, err := get(ctx, s, func(r core.Reader) ([]core.ReportPlan, error) { return r.DueReportPlans(ctx, now) })
	if err != nil {
		return err
	}
	for _, plan := range due {
		next, err := plan.Cadence.Next(now)
		if err != nil {
			return err
		}
		if err := s.planned(ctx, plan, next, now); err != nil {
			return err
		}
	}
	return nil
}

// planAgain gives a new time to every plan whose next report was planned by a clock that
// ran ahead.
func (s *Service) planAgain(ctx context.Context, now time.Time) error {
	return s.store.Update(ctx, func(tx core.Tx) error {
		return each(ctx, func(p core.Page) (core.List[core.ReportPlan], error) { return tx.ReportPlans(ctx, p) }, func(plan core.ReportPlan) error {
			if !plan.Enabled {
				return nil
			}
			next, ran, too := plan.NextRunAt, plan.LastRunAt, false
			if plan.Cadence != nil {
				var err error
				if next, too, err = plan.Cadence.TooFar(next, now); err != nil {
					return err
				}
			}
			if core.InFuture(ran, now) {
				ran, too = now, true // a plan after a schedule waits for a scan from later than this
			}
			if !too {
				return nil
			}
			s.log.Warn("the clock of the server ran ahead, and a planned report gets a new time", "plan", plan.ID, "planned", plan.NextRunAt, "next", next)
			return tx.SetReportPlanRun(ctx, plan.ID, ran, next)
		})
	})
}

// planned runs a plan by itself. When that is not possible, for example because
// nobody owns anything in the scope, the plan goes on at its next time and
// somebody hears of it.
func (s *Service) planned(ctx context.Context, plan core.ReportPlan, next, now time.Time) error {
	by := core.System("report plans")
	err := s.store.Update(ctx, func(tx core.Tx) error {
		_, err := s.runPlan(ctx, tx, by, plan, core.TriggerSchedule, next, now)
		return err
	})
	if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeNotFound || e.Code == core.CodeConflict) {
		s.log.Warn("a planned report cannot be made", "plan", plan.ID, "error", err)
		return s.store.Update(ctx, func(tx core.Tx) error {
			if err := tx.SetReportPlanRun(ctx, plan.ID, now, next); err != nil {
				return err
			}
			entry := by.Entry(now, actionRunPlan, core.Object{Kind: "report_plan", ID: plan.ID, Name: plan.Name})
			entry.Outcome, entry.Details = core.OutcomeFailed, map[string]string{"error": e.Message}
			if err := tx.AddAudit(ctx, entry); err != nil {
				return err
			}
			return s.notify(ctx, tx, core.Notice{Kind: core.NoticeReportFailed, At: now, Subject: "The planned report " + plan.Name + " could not be made", Lines: []string{e.Message}, Path: "/reports/plans/" + plan.ID, Destinations: plan.Destinations})
		})
	}
	return err
}

// plansAfterSchedules queues the reports of plans that wait for the end of a
// scan. The scan has to have ended after the last run of the plan.
func (s *Service) plansAfterSchedules(ctx context.Context) error {
	now := s.time()
	ready, err := get(ctx, s, func(r core.Reader) (out []core.ReportPlan, err error) {
		err = each(ctx, func(p core.Page) (core.List[core.Schedule], error) { return r.Schedules(ctx, p) }, func(x core.Schedule) error {
			if x.LastScanID == "" {
				return nil
			}
			plans, err := r.PlansAfterSchedule(ctx, x.ID)
			if err != nil || len(plans) == 0 {
				return err
			}
			scan, err := r.Scan(ctx, x.LastScanID)
			if err != nil {
				return err
			}
			for _, p := range plans {
				// A plan does not run for a scan that had ended before the
				// plan was made.
				if scan.State.Ended() && scan.FinishedAt.After(p.LastRunAt) && scan.FinishedAt.After(p.CreatedAt) {
					out = append(out, p)
				}
			}
			return nil
		})
		return out, err
	})
	if err != nil {
		return err
	}
	for _, plan := range ready {
		if err := s.planned(ctx, plan, time.Time{}, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) makeQueued(ctx context.Context) error {
	for ctx.Err() == nil {
		var r core.Report
		var ok bool
		err := s.store.Update(ctx, func(tx core.Tx) (err error) { r, ok, err = tx.ClaimReport(ctx); return err })
		if err != nil || !ok {
			return err
		}
		if err := s.makeOne(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// makeOne makes a report and stores it, or stores why that was not possible.
func (s *Service) makeOne(ctx context.Context, r core.Report) error {
	started := s.now()
	data, notice, err := s.produce(ctx, r)
	if ctx.Err() != nil {
		return nil // the console ends. The next start makes it again
	}
	now := s.time()
	if err == nil {
		err = s.store.Update(ctx, func(tx core.Tx) error {
			if err := tx.FinishReport(ctx, r.ID, data, now); err != nil {
				return err
			}
			if notice == nil {
				return nil
			}
			return s.notify(ctx, tx, *notice)
		})
	}
	if err == nil {
		s.log.Info("report made", "report", r.ID, "type", r.Definition.Type, "seconds", s.now().Sub(started).Seconds())
		return nil
	}
	e := core.AsError(err)
	if e.Code == core.CodeNotFound || e.Code == core.CodeConflict {
		// Somebody deleted it meanwhile.
		if _, gone := get(ctx, s, func(rd core.Reader) (core.Report, error) { return rd.Report(ctx, r.ID) }); core.AsError(gone) != nil && core.AsError(gone).Code == core.CodeNotFound {
			return nil
		}
	}
	message := e.Message
	if errors.Is(err, context.DeadlineExceeded) {
		message = "This report took longer than the console allows. Choose fewer machines or a shorter period."
	}
	s.log.Error("a report failed", "report", r.ID, "type", r.Definition.Type, "error", err)
	return s.store.Update(ctx, func(tx core.Tx) error {
		if err := tx.FailReport(ctx, r.ID, message, now); err != nil {
			return err
		}
		entry := core.System("reports").Entry(now, actionFail, object(r))
		entry.Outcome, entry.Details = core.OutcomeFailed, map[string]string{"error": message}
		if err := tx.AddAudit(ctx, entry); err != nil {
			return err
		}
		return s.notify(ctx, tx, core.Notice{Kind: core.NoticeReportFailed, At: now, Subject: "The report " + quote(r.Definition.Title) + " could not be made", Lines: []string{message}, Path: "/reports/" + r.ID, Destinations: s.planOf(ctx, tx, r).Destinations})
	})
}

func (s *Service) notify(ctx context.Context, tx core.Tx, n core.Notice) error {
	if s.notifier == nil {
		return nil
	}
	return s.notifier.Notify(ctx, tx, n)
}

// planOf is the plan of a report. It is empty when there is none.
func (s *Service) planOf(ctx context.Context, r core.Reader, x core.Report) core.ReportPlan {
	if x.PlanID == "" {
		return core.ReportPlan{}
	}
	p, err := r.ReportPlan(ctx, x.PlanID)
	if err != nil {
		return core.ReportPlan{}
	}
	return p
}

func quote(s string) string { return "\u201c" + core.Visible(s, 100) + "\u201d" }

// at stores how far a report is, for the page that somebody waits at. That it
// cannot be stored holds no report up.
func (s *Service) at(ctx context.Context, r core.Report, step int) {
	if err := s.store.Update(ctx, func(tx core.Tx) error { return tx.SetReportStep(ctx, r.ID, step) }); err != nil && ctx.Err() == nil {
		s.log.Warn("the step of a report cannot be stored", "report", r.ID, "error", err)
	}
}

// The places in core.ReportSteps. A report starts at the first one.
const (
	stepRead  = 2
	stepPages = 3
	stepLists = 4
)

// writtenIn is the step in which a format is written.
func writtenIn(f core.ReportFormat) int {
	switch f {
	case core.FormatHTML, core.FormatPDF, core.FormatDOCX, core.FormatPPTX, core.FormatMarkdown:
		return stepPages
	}
	return stepLists
}

// produce collects the data once and makes every file from it.
func (s *Service) produce(ctx context.Context, r core.Report) (out core.ReportData, notice *core.Notice, err error) {
	ctx, cancel := context.WithTimeout(ctx, makeLimit)
	defer cancel()
	defer func() {
		if x := recover(); x != nil {
			err = fmt.Errorf("making a report: %v\n%s", x, debug.Stack())
		}
	}()
	now := s.time()
	// An exception that ran out must not cover anything in the report.
	if err = s.store.Update(ctx, func(tx core.Tx) error {
		_, err := tx.EndExpiredExceptions(ctx, now, core.System("exceptions").Actor())
		return err
	}); err != nil {
		return out, nil, err
	}
	data, err := s.freeze(ctx, r, now, 0)
	if err != nil {
		return out, nil, err
	}
	doc, files, plan, quiet := data.doc, data.files, data.plan, data.quiet
	s.at(ctx, r, stepPages)

	if files != nil {
		packed, err := pack(ctx, doc, files, func(w io.Writer) error {
			p, err := page.Build(doc, core.MaxReportRows)
			if err != nil {
				return err
			}
			_, err = pdfout.Write(ctx, w, p, pdfout.Options{Letter: doc.PageSize == core.PageLetter, At: doc.AsOf})
			return err
		})
		if err != nil {
			return out, nil, err
		}
		n := doc.Evidence.Findings
		out.Files = []core.RenderedFile{{ReportFile: core.ReportFile{Format: core.FormatZIP, Name: fileName(doc, core.FormatZIP), Rows: n, TotalRows: n, Renderer: doc.Program, MadeAt: now}, Contents: packed}}
	}
	// The pages come before the lists, whatever the order in the definition. The
	// ZIP file has both, and its digest is all that is left to do.
	formats := slices.Clone(r.Definition.Formats)
	slices.SortStableFunc(formats, func(a, b core.ReportFormat) int { return cmp.Compare(writtenIn(a), writtenIn(b)) })
	writesLists := files != nil
	if writesLists {
		s.at(ctx, r, stepLists)
	}
	if out.Document, err = marshal(doc); err != nil {
		return out, nil, err
	}
	// JSON cannot hold a byte that is no UTF-8 and has U+FFFD in its place. A file
	// that is made now has to say the same as one that is made from the stored
	// document next year.
	if bytes.Contains(out.Document, []byte(`\ufffd`)) || bytes.Contains(out.Document, []byte("\uFFFD")) {
		if doc, err = unmarshal(out.Document); err != nil {
			return out, nil, err
		}
	}
	pages := 0
	for _, f := range formats {
		if f == core.FormatZIP {
			continue
		}
		if writtenIn(f) == stepLists && !writesLists {
			writesLists = true
			s.at(ctx, r, stepLists)
		}
		file, err := s.render(ctx, doc, out.Document, f)
		if err != nil {
			return out, nil, err
		}
		if out.Files = append(out.Files, file.RenderedFile); file.pages > 0 {
			pages = file.pages
		}
	}
	if out.Outline, err = outlineOf(doc); err != nil {
		return out, nil, err
	}
	out.Outline.Pages = pages
	out.ContentVersion, out.AsOf, out.Flaws = doc.Content.Version, doc.AsOf, flawsIn(doc)
	if doc.Period != nil {
		out.From, out.To = doc.Period.From, doc.Period.To
	}
	if quiet {
		return out, nil, nil
	}
	return out, readyNotice(r, doc, plan), nil
}

// frozenData is what freeze reads.
type frozenData struct {
	doc   *frozen.Document
	files []*packFile // of an evidence pack
	plan  core.ReportPlan
	// quiet is true when the plan wants a report of changes only and there are
	// none.
	quiet bool
}

// freeze reads the data of a report from one snapshot.
//
// quick is how many rows of each list a preview wants, 0 for all of them.
func (s *Service) freeze(ctx context.Context, r core.Report, now time.Time, quick int) (out frozenData, err error) {
	in := input{report: r, compare: s.compare, maxFindings: s.maxFindings}
	if in.content, err = s.readContent(ctx, r.Definition.Type.Counted() && !slices.Contains(sectionsOf(r.Definition), core.PartChecks)); err != nil {
		return out, err
	}
	if in.pastWeeks, err = s.weeksOf(ctx, r.Definition); err != nil {
		return out, err
	}
	in.quick = quick
	if r.State == core.ReportRunning {
		s.at(ctx, r, stepRead)
	}
	err = s.store.View(ctx, func(rd core.Reader) error {
		out.plan = s.planOf(ctx, rd, r)
		in.plan = out.plan.Name
		if err := in.readLook(ctx, rd); err != nil {
			return err
		}
		before, err := s.lastOfPlan(ctx, rd, r)
		if err != nil {
			return err
		}
		if in.report.Definition.Period.Kind == core.PeriodSinceLastRun {
			in.report.From = before
		}
		c, err := newCollector(ctx, rd, in, now)
		if err != nil {
			return err
		}
		if out.doc, err = c.collect(); errors.Is(err, errTooLarge) && !in.summed {
			in.summed = true
			if c, err = newCollector(ctx, rd, in, now); err != nil {
				return err
			}
			out.doc, err = c.collect()
		}
		if err != nil {
			return err
		}
		if r.Definition.Type == core.ReportEvidence {
			if out.files, err = c.evidence(); err != nil {
				return err
			}
		}
		if out.plan.OnlyChanges && !before.IsZero() {
			out.quiet, err = c.nothingSince(before)
		}
		return err
	})
	return out, err
}

// readLook reads the brand of the report and its logo. One that was deleted
// meanwhile holds no report up.
func (in *input) readLook(ctx context.Context, rd core.Reader) error {
	def := in.report.Definition
	gone := func(err error) bool { return core.AsError(err) != nil && core.AsError(err).Code == core.CodeNotFound }
	if def.BrandID != "" {
		b, err := rd.Brand(ctx, def.BrandID)
		if err != nil && !gone(err) {
			return err
		}
		if err == nil {
			in.brand = b
			if b.LogoType != "" {
				if in.logo, _, err = rd.BrandLogo(ctx, def.BrandID); err != nil {
					return err
				}
			}
		}
	}
	if def.LogoID != "" {
		data, l, err := rd.ReportLogo(ctx, def.LogoID)
		if err != nil && !gone(err) {
			return err
		}
		if err == nil {
			in.logo, in.brand.LogoType = data, l.Type
		}
	}
	return nil
}

// lastOfPlan is the end of the period of the last finished report of the same
// plan and owner. A report that failed does not count, so its days are in the
// next one.
func (s *Service) lastOfPlan(ctx context.Context, rd core.Reader, r core.Report) (at time.Time, err error) {
	if r.PlanID == "" {
		return at, nil
	}
	err = each(ctx, func(p core.Page) (core.List[core.Report], error) { return rd.Reports(ctx, p) }, func(x core.Report) error {
		if x.PlanID == r.PlanID && x.Owner == r.Owner && x.Definition.PerOwner == r.Definition.PerOwner && x.State == core.ReportReady && x.ID != r.ID {
			if at = x.To; at.IsZero() {
				at = x.AsOf
			}
			return errStop
		}
		return nil
	})
	if err == errStop {
		err = nil
	}
	return at, err
}

// nothingSince reports whether no finding of the report changed after a moment.
func (c *collector) nothingSince(at time.Time) (bool, error) {
	kinds := []core.EventKind{core.EventOpened, core.EventChanged, core.EventResolved, core.EventReopened, core.EventRetired, core.EventAccepted, core.EventAcceptanceEnded, core.EventMachineRemoved}
	err := each(c.ctx, func(p core.Page) (core.List[core.FindingChangeRow], error) {
		return c.r.FindingChanges(c.ctx, core.ChangeFilter{From: at, To: c.now.Add(time.Millisecond), Kinds: kinds}, p)
	}, func(row core.FindingChangeRow) error {
		if c.infoOf(&row.Finding) != nil && (c.passes(snapOf(row.Event.Before)) || c.passes(snapOf(&row.Event.After))) {
			return errStop
		}
		return nil
	})
	if err == errStop {
		return false, nil
	}
	return err == nil, err
}

// readyNotice tells of a finished report: names, counts and a link.
func readyNotice(r core.Report, doc *frozen.Document, plan core.ReportPlan) *core.Notice {
	n := &core.Notice{Kind: core.NoticeReportReady, At: doc.AsOf, Subject: "The report " + quote(doc.Title) + " is ready", Path: "/reports/" + r.ID, ReportID: r.ID, Destinations: plan.Destinations}
	kind := core.ReportTypeLabel(doc.Type)
	if who := r.OwnerLabel(); who != "" && doc.Work != nil {
		kind += ", " + core.Visible(who, 100)
	} else if who != "" {
		kind += ", findings of " + core.Visible(who, 100)
	}
	m, f := doc.Machines, doc.Findings
	n.Lines = []string{kind, fmt.Sprintf("State of %s UTC", doc.AsOf.UTC().Format("2 January 2006, 15:04")), core.SomeMachines(m.Checked, m.Enabled()) + " checked",
		fmt.Sprintf("%d open findings, %d of them exposed", f.Open, f.Exposed)}
	if w := doc.Work; w != nil {
		n.Lines = []string{kind, fmt.Sprintf("State of %s UTC", doc.AsOf.UTC().Format("2 January 2006, 15:04")), core.SomeMachines(w.Scanned, w.Of()) + " scanned"}
		// A message with zeros about machines that nobody has read would be good news.
		if w.Scanned > 0 || w.Numbers.ToFix+w.Numbers.Waiting > 0 {
			n.Lines = append(n.Lines, fmt.Sprintf("%d to fix, %d of them critical", w.Numbers.ToFix, w.Numbers.Severities.Critical))
		}
		if x := w.Numbers; x.Waiting > 0 {
			n.Lines = append(n.Lines, fmt.Sprintf("%s for the maker, %d of them critical", core.Plural(x.Waiting, "waits", "wait"), x.WaitingBy.Critical))
		}
	}
	if plan.Name != "" {
		n.Lines = append(n.Lines, "Made by the plan "+core.Visible(plan.Name, 100))
	}
	if plan.Attach {
		n.Attach = slices.Clone(r.Definition.Formats)
	}
	return n
}

// readContent asks the content service. Without content a report can still be
// made. It says that there was none.
//
// few is set for a report that names no numbers of the content: nobody reads the list then.
func (s *Service) readContent(ctx context.Context, few bool) (c contentState, err error) {
	if s.content == nil {
		return c, nil
	}
	by := core.System("reports")
	if c.status, err = s.content.Status(ctx, by); err != nil {
		if core.AsError(err).Code == core.CodeNotImplemented {
			return contentState{}, nil
		}
		return c, err
	}
	if !c.status.Active {
		return c, nil
	}
	c.attacks, _ = s.content.(core.AttackContent)
	// The flaws that only the version data has are tens of thousands. Nobody
	// studies them one by one, so a count of what was reviewed is not about them.
	if !few {
		err = each(ctx, func(p core.Page) (core.List[core.DetectionRow], error) {
			return s.content.Detections(ctx, by, core.DetectionFilter{Origin: core.OriginDetection}, p)
		}, func(d core.DetectionRow) error { c.rows = append(c.rows, d); return nil })
	}
	if active, ok := s.content.(interface {
		ActiveDetection(id string) *model.Detection
		Automatic(id string) bool
	}); ok {
		// Detection would search all version data as well, for each flaw of the report.
		c.detail, c.automatic = active.ActiveDetection, active.Automatic
		return c, err
	}
	known, automatic := map[string]*model.Detection{}, map[string]bool{}
	c.automatic = func(id string) bool { c.detail(id); return automatic[id] }
	c.detail = func(id string) *model.Detection {
		if d, ok := known[id]; ok {
			return d
		}
		d, err := s.content.Detection(ctx, by, id)
		if err != nil {
			d.Detection = nil // it left the content
		}
		known[id], automatic[id] = d.Detection, d.Row.Automatic
		return d.Detection
	}
	return c, err
}

// expire removes reports whose time is over and that nobody marked to be kept.
func (s *Service) expire(ctx context.Context) error {
	now := s.time()
	return s.store.Update(ctx, func(tx core.Tx) error {
		if sure, err := core.MayDelete(ctx, tx, now); err != nil || !sure {
			return err // the clock may run ahead
		}
		if _, err := tx.PurgeReportExtras(ctx, now.Add(-core.BasketKeep), now.Add(-core.LogoKeep)); err != nil {
			return err
		}
		n, err := tx.DeleteExpiredReports(ctx, now)
		if err != nil || n == 0 {
			return err
		}
		e := core.System("reports").Entry(now, actionExpire, core.Object{Kind: "report"})
		e.Details = map[string]string{"reports": fmt.Sprint(n)}
		return tx.AddAudit(ctx, e)
	})
}
