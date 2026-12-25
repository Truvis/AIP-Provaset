package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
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
	var packed []byte
	if s.Kind == core.KindScan && !out.cancelled {
		var err error
		if packed, err = packTarget(out.report); err != nil {
			return err
		}
	}
	keep := func(entry []byte) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if entry == nil {
			delete(r.reports, t.Position)
		} else {
			r.reports[t.Position] = entry
		}
	}
	keep(packed)
	dropped := false
	err := e.opts.Store.Update(ctx, func(tx core.Tx) (err error) {
		dropped, err = e.apply(ctx, tx, r, s, t, out)
		return err
	})
	if err != nil || dropped {
		keep(nil)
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
		t.State = core.TargetCancelled
		if gone {
			t.Error = "The machine was deleted during the scan."
		}
		return true, tx.UpdateScanTarget(ctx, t)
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
			if err := e.findings(ctx, tx, r, &s, &t, m, out, now); err != nil {
				return false, err
			}
		}
		state, change = core.NextAccess(m.Access, core.ReadOf(&out.report, t.ErrorKind), now)
		if err := tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now, Error: t.Error, OS: osOf(out.report), Access: state}); err != nil {
			return false, err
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
	return false, tx.UpdateScan(ctx, s)
}

// findings applies the results to the findings of the machine.
func (e *Engine) findings(ctx context.Context, tx core.Tx, r *run, s *core.Scan, t *core.ScanTarget, m core.Machine, out outcome, now time.Time) error {
	current, err := tx.FindingsOfMachine(ctx, m.ID)
	if err != nil {
		return err
	}
	previous, err := tx.LastGoodScan(ctx, m.ID)
	if err != nil {
		return err
	}
	var policy *core.TargetPolicy
	if p, err := tx.TargetPolicy(ctx); err == nil {
		policy = &p
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	result := core.MachineResult{State: core.TargetCompleted, Results: slices.Concat(out.results, unlisted(current, out, r.content.entry)), Report: &out.report, Feeds: out.rows.Files()}
	changes := core.ApplyScan(m, current, result, core.ScanStamp{
		ScanID: s.ID, At: now, ReadAt: t.StartedAt, ContentVersion: r.content.version, Strict: out.strict,
		Content: r.content.entry, Compare: vercmp.Compare, Previous: previous, Policy: policy,
	}, core.NewID)
	if err := tx.SaveFindings(ctx, changes, self.Actor()); err != nil {
		return err
	}
	if t.New, err = news(ctx, tx, m.ID, changes); err != nil {
		return err
	}
	if opened, retired := byContent(changes); opened+retired > 0 {
		if err := tx.CountContentEffect(ctx, r.content.version, opened, retired); err != nil {
			return err
		}
	}
	if t.EvaluatedSet, err = tx.SaveDetectionSet(ctx, result.Evaluated(r.content.entry)); err != nil {
		return err
	}
	t.Incomplete = nil
	for _, text := range out.report.Incomplete[:min(len(out.report.Incomplete), maxIncomplete)] {
		t.Incomplete = append(t.Incomplete, core.Visible(text, maxErrorText))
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
	// One machine can have been scanned after the content ran out, and the
	// ones before it not.
	s.Strict, s.ContentStale = s.Strict || out.strict, s.ContentStale || out.stale
	return nil
}

// maxIncomplete bounds the sentences that are kept for one machine. The report
// of the scan has all of them.
const maxIncomplete = 20

// unlisted asks what became of open findings that the scan said nothing about. The
// version data has tens of thousands of CVEs, so a scan names only those that the
// machine has. A finding ends when its package was compared and is not affected,
// or is gone. It is retired when the data does not have the CVE any more: then
// there is no result. In every other case it stays, marked as not checked.
func unlisted(current map[string]core.Finding, out outcome, content func(string) (core.ContentEntry, bool)) (more []core.DetectionResult) {
	if out.rows == nil {
		return nil
	}
	told := make(map[string]bool, len(out.results))
	for _, x := range out.results {
		told[x.DetectionID] = true
	}
	for id, f := range current {
		if _, listed := content(id); told[id] || listed || f.State != core.FindingOpen {
			continue
		}
		answer := out.rows.About(id, f.Package, f.Fix.Package)
		switch {
		case answer.Finding != nil:
			more = append(more, core.DetectionResult{DetectionID: id, Finding: answer.Finding, Origin: core.OriginFeed})
		case !answer.Withdrawn && (f.Origin == core.OriginFeed || id == model.PlatformEOLID):
			more = append(more, core.DetectionResult{DetectionID: id, Reason: answer.Reason})
		}
	}
	return more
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
	stored, err := tx.FindingsOfMachine(ctx, machineID)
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

// packTarget is one entry of the report as compressed JSON. The reports of
// hundreds of machines wait in memory for the end of their scan.
func packTarget(tr model.TargetReport) ([]byte, error) {
	one := model.Report{Targets: []model.TargetReport{tr}}
	one.Normalize()
	data, err := json.Marshal(one.Targets[0])
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if _, err := z.Write(data); err != nil {
		return nil, err
	}
	err = z.Close()
	return b.Bytes(), err
}

// packReport joins the entries, in scan order, into the report that one run of
// internal/scan over all machines would have made. It is written as a stream,
// because it can have more than 100 MB.
func packReport(s core.Scan, set *activeSet, now time.Time, entries [][]byte) ([]byte, error) {
	rep := model.Report{ScannerVersion: scan.Version(), GeneratedAt: now.UTC().Truncate(time.Second), Strict: s.Strict, Content: set.set.Info(now)}
	rep.Content.Stale = s.ContentStale
	rep.Normalize()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	// The numbers are known after the entries were read, and the summary
	// stands behind them in the document.
	const mark = `"targets":[]`
	head, err := json.Marshal(&rep)
	if err != nil {
		return nil, err
	}
	before, _, ok := bytes.Cut(head, []byte(mark))
	if !ok {
		return nil, errors.New("the form of the scan report has changed")
	}
	if _, err := z.Write(append(before, mark[:len(mark)-1]...)); err != nil {
		return nil, err
	}
	var sums []model.TargetReport
	for i, entry := range entries {
		in, err := gzip.NewReader(bytes.NewReader(entry))
		if err != nil {
			return nil, err
		}
		if i > 0 {
			if _, err := io.WriteString(z, ","); err != nil {
				return nil, err
			}
		}
		// Only the few fields that the summary needs are decoded.
		var sum struct {
			Error  string       `json:"error"`
			Counts model.Counts `json:"counts"`
		}
		if err := json.NewDecoder(io.TeeReader(in, z)).Decode(&sum); err != nil {
			return nil, err
		}
		if _, err := io.Copy(z, in); err != nil {
			return nil, err
		}
		sums = append(sums, model.TargetReport{Error: sum.Error, Counts: sum.Counts})
	}
	rep.Targets = sums
	rep.Tally()
	summary, err := json.Marshal(rep.Summary)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(z, `],"summary":%s}`, summary); err != nil {
		return nil, err
	}
	err = z.Close()
	return b.Bytes(), err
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
	var entries [][]byte
	if r != nil {
		for _, i := range slices.Sorted(maps.Keys(r.reports)) {
			entries = append(entries, r.reports[i])
		}
	}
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
	if len(entries) > 0 && r.content != nil {
		var err error
		if report, err = packReport(s, r.content, now, entries); err != nil {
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
		return tx.CloseScan(ctx, s.ID)
	})
	if err != nil {
		return err
	}
	e.mu.Lock()
	delete(e.runs, s.ID)
	e.mu.Unlock()
	e.log.Info("a scan has ended", "scan", s.ID, "machines", len(targets))
	return nil
}

// finalState follows from the machines. A scan that left machines out is never
// just "completed": what was not checked is not known.
func finalState(targets []core.ScanTarget) (core.ScanState, string) {
	n := map[core.TargetState]int{}
	for _, t := range targets {
		n[t.State]++
	}
	good, bad, left := n[core.TargetCompleted], n[core.TargetFailed], n[core.TargetSkipped]
	switch {
	case good > 0 && bad+left > 0:
		return core.ScanCompletedWithErrors, ""
	case good > 0:
		return core.ScanCompleted, ""
	case bad > 0:
		return core.ScanFailed, "None of the machines could be checked."
	case left > 0:
		return core.ScanFailed, "The window of the schedule was over before the first machine was started."
	}
	return core.ScanCancelled, "Every machine of this scan was deleted before it was checked."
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
			line = fmt.Sprintf("%d of %s checked before that. The rest is not scanned again on its own.", done, core.Plural(len(targets), "machine was", "machines were"))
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
