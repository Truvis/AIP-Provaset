package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/internal/vercmp"
)

// store writes what became of one machine, in one transaction: the findings
// with their history and their spans, the access, the machine, and its place in
// the scan. Either all of it is stored or nothing.
func (e *Engine) store(ctx context.Context, r *run, s core.Scan, t core.ScanTarget, out outcome) error {
	out.report.Target, out.report.Error = t.Target, cut(out.report.Error)
	if out.report.Transport == "" {
		out.report.Transport = transportOf(t.Target)
	}
	// The entry of the report has to be there before anybody can see that the
	// machine has ended: the scan may be closed right after.
	if s.Kind == core.KindScan && !out.cancelled {
		if err := r.report.Add(t.Position, out.report); err != nil {
			return err
		}
	}
	dropped := false
	err := e.opts.Store.Update(ctx, func(tx core.Tx) (err error) {
		dropped, err = e.apply(ctx, tx, r, s, t, out)
		return err
	})
	if err != nil || dropped {
		r.report.Remove(t.Position)
	}
	return err
}

func transportOf(target string) string {
	switch scheme, _, _ := strings.Cut(target, ":"); scheme {
	case "http", "https":
		return model.TransportHTTP
	case "rootfs":
		return model.TransportRootfs
	}
	return model.TransportSSH
}

// apply is the transaction of store. dropped is true when the result does not
// count: somebody cancelled the scan or deleted the machine meanwhile. What
// the store says now decides, and not what it said when the scan began.
func (e *Engine) apply(ctx context.Context, tx core.Tx, r *run, s core.Scan, t core.ScanTarget, out outcome) (dropped bool, err error) {
	now := e.now()
	s, err = tx.Scan(ctx, s.ID)
	if err != nil {
		return false, err
	}
	t.FinishedAt = now
	m, err := tx.Machine(ctx, t.Machine.ID)
	switch gone := errors.Is(err, core.ErrNotFound) || err == nil && m.Removed(); {
	case err != nil && !gone:
		return false, err
	case gone || s.State.Ended() || out.cancelled:
		t.State, t.Error = core.TargetCancelled, out.why
		if gone {
			t.Error = "The machine was deleted during the scan."
			return true, tx.UpdateScanTarget(ctx, t) // and its log goes with it
		}
		if err := tx.UpdateScanTarget(ctx, t); err != nil {
			return true, err
		}
		return true, saveLog(ctx, tx, out, runlog.End{Result: core.LogCancelled}, nil)
	}

	t.State, t.Error, t.ErrorKind = core.TargetCompleted, "", ""
	if out.report.Error != "" {
		t.State, t.Error, t.ErrorKind = core.TargetFailed, out.report.Error, out.kind
		if out.text != "" {
			t.Error = cut(out.text)
		}
		if t.ErrorKind == "" {
			t.ErrorKind = core.ErrorOther
		}
		s.MachinesFailed++
	}
	var state core.AccessState
	var change core.AccessChange
	var found []core.FindingChange
	if out.access != nil {
		a := *out.access
		if a.CheckedAt.IsZero() {
			a.CheckedAt = now
		}
		if state, change, err = core.RecordAccess(ctx, tx, m, a); err != nil {
			return false, err
		}
	} else {
		if t.State == core.TargetCompleted {
			if found, err = e.findings(ctx, tx, r, &s, &t, m, out, now); err != nil {
				return false, err
			}
		}
		t.OS = cmp.Or(osOf(out.report), t.OS)
		read := core.ReadOf(&out.report, t.ErrorKind)
		if out.read != nil {
			read = read.Asked(out.read.Sources)
		}
		state, change = core.NextAccess(m.Access, read, now)
		state = state.After(m, change)
		mark := core.ScanMark{At: now, ScanID: s.ID, Error: t.Error, OS: osOf(out.report), Access: state}
		if t.State == core.TargetCompleted {
			mark.Versions = core.VersionCheckOf(&out.report, r.content.bundles)
			mark.OldPrograms, mark.Services = out.old, out.services
			t.VersionState = mark.Versions.State
			mark.Containers = core.ContainersOf(&out.report)
			t.Containers = mark.Containers
			if !t.VersionState.Blind() {
				s.MachinesCompared++
			}
		}
		if err := tx.MarkScanned(ctx, m.ID, mark); err != nil {
			return false, err
		}
		if err := measure(ctx, tx, &t, out); err != nil {
			return false, err
		}
		if t.State == core.TargetCompleted && out.read != nil {
			out.read.CheckedAt = now
			if err := tx.SetAccessResult(ctx, m.ID, *out.read); err != nil {
				return false, err
			}
		}
		if t.State == core.TargetCompleted {
			if err := core.AfterMachine(ctx, tx, e.opts.Notifier, core.MachineScanned{Machine: m, ScanID: s.ID, ScanAt: s.CreatedAt, StartedAt: t.StartedAt, Now: now, Changes: found}); err != nil {
				return false, err
			}
		}
	}
	t.Access, t.Alert = state.Level, alert(m.Access, state, change)
	if t.State == core.TargetCompleted {
		t.Facts, t.Unknown, t.Lost = state.Facts, state.Unknown, change.Lost
		t.UnknownFacts = len(core.ReadOf(&out.report, "").Unknown)
	}
	if err := tx.UpdateScanTarget(ctx, t); err != nil {
		return false, err
	}
	if err := tx.UpdateScan(ctx, s); err != nil {
		return false, err
	}
	end := runlog.End{Lost: state.Lost, Until: state.ReadUntil, Changes: verdictChanges(found)}
	if t.State == core.TargetFailed {
		end = runlog.End{Result: core.LogFailed, Cause: string(t.ErrorKind), Error: t.Error}
	}
	if out.access != nil {
		end.Needed = []string{"os", "pkg"}
		for _, x := range out.access.Sources {
			end.Needed = append(end.Needed, x.Fact)
		}
	}
	changed := len(end.Changes) - t.Opened - t.Closed
	return false, saveLog(ctx, tx, out, end, &model.TraceEvent{Opened: t.Opened, Closed: t.Closed, Changed: max(changed, 0)})
}

// measure keeps what the page of the scan says about a machine beside its numbers:
// what attackers use of it, or what was open when it could not be checked.
func measure(ctx context.Context, tx core.Tx, t *core.ScanTarget, out outcome) error {
	all, used, err := tx.ExposedOn(ctx, t.Machine.ID)
	if err != nil {
		return err
	}
	if t.State != core.TargetCompleted {
		t.Was = &all
		return nil
	}
	if t.Used = &used; out.took == nil {
		return nil
	}
	return tx.SaveDetectionTimes(ctx, t.Machine.ID, t.ScanID, out.took)
}

// saveLog stores the log of a run in the transaction of its result, so that there is
// no result without one. stored is the line about the storing, nil for a result that
// does not count.
func saveLog(ctx context.Context, tx core.Tx, out outcome, end runlog.End, stored *model.TraceEvent) error {
	if out.log == nil {
		return nil
	}
	if stored != nil {
		stored.Stage, stored.Event, stored.Result, stored.MS = model.StageStore, model.TraceStored, model.TraceOK, time.Since(out.done).Milliseconds()
		end.Stored = stored
	}
	return tx.SaveRunLog(ctx, out.log.Record(end))
}

// verdictChanges are the verdicts that a scan has changed on a machine. Those of
// single detections come first, and then the worst.
func verdictChanges(changes []core.FindingChange) []runlog.Change {
	type change struct {
		runlog.Change
		rank int
	}
	var list []change
	verdicts := model.Verdicts()
	for _, c := range changes {
		if len(c.Events) == 0 {
			continue
		}
		f := c.Finding
		x := change{Change: runlog.Change{ID: f.DetectionID, Was: core.LogNotFound, Now: string(f.Shown())}, rank: slices.Index(verdicts, f.Verdict)}
		if b := c.Events[0].Before; b != nil && b.State == core.FindingOpen {
			x.Was = string(core.ShownVerdict(b.Verdict, f.Origin))
		}
		switch {
		case f.State == core.FindingRetired:
			x.Now = core.LogTakenBack
		case f.State != core.FindingOpen && f.Resolution == core.ResolvedPackageGone:
			x.Now = string(model.VerdictNotApplicable)
		case f.State != core.FindingOpen:
			x.Now = string(model.VerdictNotAffected)
		}
		if x.Was == x.Now {
			continue // another version, or a note
		}
		if f.Origin == core.OriginFeed {
			x.rank += len(verdicts)
		}
		list = append(list, x)
	}
	slices.SortStableFunc(list, func(a, b change) int { return cmp.Or(a.rank-b.rank, strings.Compare(a.ID, b.ID)) })
	out := make([]runlog.Change, len(list))
	for i, x := range list {
		out[i] = x.Change
	}
	return out
}

// findings applies the results to the findings of the machine and returns what
// changed.
func (e *Engine) findings(ctx context.Context, tx core.Tx, r *run, s *core.Scan, t *core.ScanTarget, m core.Machine, out outcome, now time.Time) ([]core.FindingChange, error) {
	current, err := tx.FindingsOfMachine(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	previous, err := tx.LastGoodScan(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	var policy *core.TargetPolicy
	if p, err := tx.TargetPolicy(ctx); err == nil {
		policy = &p
	} else if !errors.Is(err, core.ErrNotFound) {
		return nil, err
	}
	marker := e.opts.Content.currentMarker(r.content)
	result := core.MachineResult{State: core.TargetCompleted, Results: out.results, Report: &out.report, Files: r.content.filesOf(&out.report), Inventory: out.inventory}
	changes := core.ApplyScan(m, current, result, core.ScanStamp{
		ScanID: s.ID, At: now, ReadAt: t.StartedAt, ContentVersion: r.content.version, Strict: out.strict,
		Content: r.content.entry, Compare: vercmp.OfUpdates, Previous: previous, Policy: policy, Used: marker.used,
	}, core.NewID)
	if err := tx.SaveFindings(ctx, changes, self.Actor()); err != nil {
		return nil, err
	}
	if states := marker.newStates(changes); len(states) > 0 {
		if err := tx.AddAttackStates(ctx, states); err != nil {
			return nil, err
		}
	}
	if m.Kind != core.AccessWeb {
		if err := tx.SaveInventory(ctx, m.ID, out.inventory); err != nil {
			return nil, err
		}
	}
	if out.contents != nil {
		out.contents.At = now
	}
	if err := errors.Join(tx.SaveUse(ctx, m.ID, out.uses), tx.SaveContents(ctx, m.ID, out.contents)); err != nil {
		return nil, err
	}
	if t.New, err = news(ctx, tx, m.ID, changes); err != nil {
		return nil, err
	}
	for _, c := range changes {
		if n := len(c.Events); n > 0 {
			was := c.Events[0].Before != nil && c.Events[0].Before.State == core.FindingOpen
			switch is := c.Finding.State == core.FindingOpen; {
			case is && !was:
				t.Opened++
			case was && !is:
				t.Closed++
			}
		}
	}
	if opened, retired := byContent(changes); opened+retired > 0 {
		if err := tx.CountContentEffect(ctx, r.content.version, opened, retired); err != nil {
			return nil, err
		}
	}
	// What the scan has changed is counted in things to fix too, and what the machine has to
	// fix now is kept: the page of an old scan shows the numbers of that day.
	things := core.ThingsOfScan(current, changes, vercmp.OfUpdates)
	if err := tx.SaveScanThings(ctx, s.ID, m.ID, things); err != nil {
		return nil, err
	}
	on, err := core.ThingsOn(ctx, tx, m.ID)
	if err != nil {
		return nil, err
	}
	t.Things = &core.TargetThings{MachineVulns: on, ScanCount: core.CountThings(things)}
	if t.EvaluatedSet, err = tx.SaveDetectionSet(ctx, result.Evaluated(r.content.entry)); err != nil {
		return nil, err
	}
	t.Evaluated, t.Failed, t.WithoutProbe, t.Counts = out.report.DetectionsEvaluated, len(out.report.DetectionsFailed), out.report.DetectionsWithoutProbe, out.report.Counts
	for _, x := range out.results {
		if x.Finding != nil && core.ShownVerdict(x.Finding.Verdict, x.Origin) == core.ExposedByVersion {
			t.ByVersion++
		}
	}
	s.Counts.Merge(t.Counts)
	s.ByVersion += t.ByVersion
	s.NewExposed += t.New.Exposed
	s.NewKEV += t.New.KEV
	s.Opened += t.Opened
	s.Closed += t.Closed
	// One machine can have been scanned after the content ran out, and the
	// ones before it not.
	s.Strict, s.ContentStale = s.Strict || out.strict, s.ContentStale || out.stale
	return changes, nil
}

// news counts what people are told about: findings that are exposed, or known
// to be exploited, and were not before. What an exception covers is left out,
// and so is what is exposed by version alone unless it is known to be
// exploited (decision U1).
func news(ctx context.Context, tx core.Reader, machineID string, changes []core.FindingChange) (core.NewFindings, error) {
	var n core.NewFindings
	exposed := func(state core.FindingState, v model.Verdict, o core.Origin, kev bool) bool {
		return state == core.FindingOpen && v == model.VerdictExposed && (o != core.OriginFeed || kev)
	}
	exploited := func(state core.FindingState, v model.Verdict, kev bool) bool {
		return state == core.FindingOpen && kev && v != model.VerdictAffectedNotExposed
	}
	type candidate struct{ exposed, kev bool }
	found := map[string]candidate{}
	for _, c := range changes {
		if len(c.Events) == 0 {
			continue
		}
		f := c.Finding
		now := candidate{exposed(f.State, f.Verdict, f.Origin, f.KEV), exploited(f.State, f.Verdict, f.KEV)}
		if b := c.Events[0].Before; b != nil {
			now.exposed = now.exposed && !exposed(b.State, b.Verdict, b.Origin, b.KEV)
			now.kev = now.kev && !exploited(b.State, b.Verdict, b.KEV)
		}
		if now.exposed || now.kev {
			found[f.DetectionID] = now
		}
	}
	if len(found) == 0 {
		return n, nil
	}
	// SaveFindings has put new findings under the exceptions that fit them.
	stored, err := tx.FindingsOn(ctx, machineID, slices.Collect(maps.Keys(found)))
	if err != nil {
		return n, err
	}
	for _, id := range slices.Sorted(maps.Keys(found)) {
		if stored[id].Status != core.FindingOpen {
			continue
		}
		if found[id].exposed {
			if n.Exposed++; n.Exposed <= core.MaxNewDetections {
				n.ExposedIn = append(n.ExposedIn, id)
			}
		}
		if found[id].kev {
			if n.KEV++; n.KEV <= core.MaxNewDetections {
				n.KEVIn = append(n.KEVIn, id)
			}
		}
	}
	return n, nil
}

// byContent counts what only the content changed: findings that opened on a
// machine that had been checked before, and findings whose detection is gone.
func byContent(changes []core.FindingChange) (opened, retired int) {
	for _, c := range changes {
		for _, x := range c.Events {
			switch {
			case x.Kind == core.EventOpened && x.Cause == core.CauseContent:
				opened++
			case x.Kind == core.EventRetired:
				retired++
			}
		}
	}
	return opened, retired
}

// alert says which notice the change of the access is worth. A machine that
// stays unreachable is told of once. The service of the host keys tells of a
// key that changed.
func alert(before, after core.AccessState, change core.AccessChange) core.NoticeKind {
	if after.Level == core.AccessNone {
		if before.Level == core.AccessNone && before.ErrorKind == after.ErrorKind {
			return ""
		}
		switch after.ErrorKind {
		case core.ErrorHostKey:
			return ""
		case core.ErrorLogin:
			return core.NoticeLoginFailed
		}
		return core.NoticeMachineUnheard
	}
	if len(change.Lost) > 0 {
		return core.NoticeAccessReduced
	}
	return ""
}

func osOf(r model.TargetReport) string {
	if r.FactsSummary == nil || r.FactsSummary.OS == nil {
		return ""
	}
	os := r.FactsSummary.OS
	if os.PrettyName != "" {
		return core.Visible(os.PrettyName, 100)
	}
	return core.Visible(strings.TrimSpace(os.ID+" "+os.VersionID), 100)
}

// packReport makes the stored report of a scan from the entries of its machines,
// the one that a single run of internal/scan over all of them would have made.
func packReport(s core.Scan, set *activeSet, now time.Time, entries *core.ReportPacker) ([]byte, error) {
	rep := model.Report{ScannerVersion: scan.Version(), GeneratedAt: now.UTC().Truncate(time.Second), Strict: s.Strict, Content: set.set.Info(now)}
	rep.Content.Stale = s.ContentStale
	rep.Normalize()
	return entries.Pack(rep)
}

// retry is when something is tried again.
type retry struct {
	at   time.Time // by the clock of the system
	wait time.Duration
}

// closeScans does what follows the last machine of a scan: its final state, the
// report and the notices. A scan for which that fails is tried again with
// growing pauses, because making its report can be much work.
func (e *Engine) closeScans(ctx context.Context) error {
	var ended []core.Scan
	if err := e.opts.Store.View(ctx, func(r core.Reader) (err error) { ended, err = r.ScansToClose(ctx, 50); return err }); err != nil {
		return err
	}
	var problems []error
	for _, s := range ended {
		again := e.later[s.ID]
		if time.Now().Before(again.at) {
			continue
		}
		if err := e.closeScan(ctx, s); err != nil {
			again.wait = min(max(2*again.wait, e.opts.storeAgain), 5*time.Minute)
			again.at = time.Now().Add(again.wait)
			e.later[s.ID] = again
			problems = append(problems, fmt.Errorf("scan %s: %w", s.ID, err))
			continue
		}
		delete(e.later, s.ID)
	}
	return errors.Join(problems...)
}

func (e *Engine) closeScan(ctx context.Context, s core.Scan) error {
	e.mu.Lock()
	r := e.runs[s.ID]
	e.mu.Unlock()
	now := e.now()
	var targets []core.ScanTarget
	if err := e.opts.Store.View(ctx, func(rd core.Reader) error {
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			list, err := rd.ScanTargets(ctx, s.ID, nil, page)
			if err != nil {
				return err
			}
			targets = append(targets, list.Items...)
			if page.Cursor = list.Next; page.Cursor == "" {
				return nil
			}
		}
	}); err != nil {
		return err
	}
	var report []byte
	// All machines have ended, so nothing is added any more.
	if r != nil && r.content != nil && r.report.Len() > 0 {
		var err error
		if report, err = packReport(s, r.content, now, &r.report); err != nil {
			// The findings are stored. A report that cannot be written must not
			// leave the scan open for ever.
			e.log.Error("the report of a scan could not be made", "scan", s.ID, "error", err)
		}
	}
	err := e.opts.Store.Update(ctx, func(tx core.Tx) error {
		s, err := tx.Scan(ctx, s.ID)
		if err != nil {
			return err
		}
		if !s.State.Ended() {
			s.State, s.Error = finalState(targets)
			for _, t := range targets {
				if t.State == core.TargetCancelled {
					s.MachinesSkipped++
				}
			}
			s.FinishedAt = now
			if s.StartedAt.IsZero() {
				s.StartedAt = now
			}
			if err := tx.UpdateScan(ctx, s); err != nil {
				return err
			}
		}
		if report != nil {
			if err := tx.SaveScanReport(ctx, s.ID, report); err != nil {
				return err
			}
		}
		for _, n := range notices(s, targets, now) {
			if err := core.Tell(ctx, e.opts.Notifier, tx, n); err != nil {
				return err
			}
		}
		if err := core.AfterScan(ctx, tx, s, now); err != nil {
			return err
		}
		return tx.CloseScan(ctx, s.ID)
	})
	if err != nil {
		return err
	}
	e.mu.Lock()
	delete(e.runs, s.ID)
	for _, t := range targets {
		delete(e.early, targetKey(s.ID, t.Position))
	}
	e.mu.Unlock()
	e.log.Info("a scan has ended", "scan", s.ID, "machines", len(targets))
	return nil
}

// finalState follows from the machines. A scan that left machines out is never
// just "completed": what was not checked is not known.
func finalState(targets []core.ScanTarget) (core.ScanState, string) {
	n, stopped := map[core.TargetState]int{}, 0
	for _, t := range targets {
		if n[t.State]++; t.LeftOut() {
			stopped++
		}
	}
	good, bad, left := n[core.TargetCompleted], n[core.TargetFailed], n[core.TargetSkipped]
	switch {
	case good > 0 && bad+left+stopped > 0:
		return core.ScanCompletedWithErrors, ""
	case good > 0:
		return core.ScanCompleted, ""
	case bad > 0:
		return core.ScanFailed, "None of the machines could be checked."
	case left > 0:
		return core.ScanFailed, "The window of the schedule was over before the first machine was started."
	}
	return core.ScanCancelled, "Every machine of this scan was stopped, deleted or paused."
}

// noticeLines bounds the lines of one notice.
const noticeLines = 20

// notices are the messages about a scan. There is one for each kind of event,
// whatever the number of machines.
func notices(s core.Scan, targets []core.ScanTarget, now time.Time) []core.Notice {
	var out []core.Notice
	add := func(kind core.NoticeKind, subject string, lines []string) {
		if n := len(lines); n > noticeLines {
			lines = append(lines[:noticeLines:noticeLines], fmt.Sprintf("and %d more", n-noticeLines))
		}
		out = append(out, core.Notice{Kind: kind, At: now, Subject: subject, Lines: lines, Path: "/scans/" + s.ID})
	}
	// pick makes a line for each machine that f says something about.
	pick := func(f func(t core.ScanTarget) string) (lines []string) {
		for _, t := range targets {
			if text := f(t); text != "" {
				lines = append(lines, core.Visible(t.Machine.Name, core.MaxMachineName)+": "+text)
			}
		}
		return lines
	}
	// found names the detections behind a number of findings.
	found := func(n int, ids []string) string {
		if n == 0 {
			return ""
		}
		names := core.Visible(strings.Join(ids, ", "), 500)
		if n > len(ids) {
			names += " and more"
		}
		return fmt.Sprintf("%d (%s)", n, names)
	}
	if (s.State == core.ScanFailed || s.State == core.ScanInterrupted) && s.Kind == core.KindScan {
		subject, line := "A scan of "+core.Plural(len(targets), "machine", "machines")+" failed", s.Error
		if s.State == core.ScanInterrupted {
			done := 0
			for _, t := range targets {
				if t.State == core.TargetCompleted {
					done++
				}
			}
			subject = "A scan was interrupted because the console stopped"
			line = core.SomeMachines(done, len(targets)) + " checked before that. The rest is not scanned again on its own."
		}
		add(core.NoticeScanFailed, subject, []string{line})
	}
	if s.NewKEV > 0 {
		lines := pick(func(t core.ScanTarget) string { return found(t.New.KEV, t.New.KEVIn) })
		add(core.NoticeNewKEV, core.Plural(s.NewKEV, "new known exploited finding", "new known exploited findings")+" on "+core.Plural(len(lines), "machine", "machines"), lines)
	}
	if s.NewExposed > 0 {
		lines := pick(func(t core.ScanTarget) string { return found(t.New.Exposed, t.New.ExposedIn) })
		add(core.NoticeNewExposed, core.Plural(s.NewExposed, "new exposed finding", "new exposed findings")+" on "+core.Plural(len(lines), "machine", "machines"), lines)
	}
	for _, x := range []struct {
		kind      core.NoticeKind
		one, many string
	}{
		{core.NoticeLoginFailed, "machine refused the login", "machines refused the login"},
		{core.NoticeMachineUnheard, "machine could not be checked", "machines could not be checked"},
		{core.NoticeAccessReduced, "machine is read less well than before", "machines are read less well than before"},
	} {
		lines := pick(func(t core.ScanTarget) string {
			switch {
			case t.Alert != x.kind:
				return ""
			case x.kind == core.NoticeAccessReduced:
				return "no longer readable: " + core.Visible(strings.Join(t.Lost, ", "), 200)
			}
			return core.ErrorKindLabel(t.ErrorKind)
		})
		if len(lines) > 0 {
			add(x.kind, core.Plural(len(lines), x.one, x.many), lines)
		}
	}
	return out
}
