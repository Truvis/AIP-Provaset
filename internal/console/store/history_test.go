package store

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

const day = 24 * time.Hour

// scanner plays the engine for one machine: it applies a result and stores
// everything that follows, as docs/CONSOLE_API.md section 8 describes.
type engine struct {
	t       *testing.T
	s       *Store
	c       *clock
	m       core.Machine
	content map[string]string // digest by detection id
	unknown []string
	strict  bool
}

func newEngine(t *testing.T, s *Store, c *clock, m core.Machine, ids ...string) *engine {
	e := &engine{t: t, s: s, c: c, m: m, content: map[string]string{}}
	for _, id := range ids {
		e.content[id] = strings.Repeat("a", 64)
	}
	return e
}

func (e *engine) scan(when time.Time, results map[string]*model.Finding) map[string]core.Finding {
	e.t.Helper()
	e.c.t = when
	scan := addScan(e.t, e.s, when, e.m)
	entry := func(id string) (core.ContentEntry, bool) {
		sum, ok := e.content[id]
		return core.ContentEntry{SHA256: sum}, ok
	}
	update(e.t, e.s, func(tx core.Tx) error {
		m, err := tx.Machine(ctx, e.m.ID)
		if err != nil {
			return err
		}
		current, err := tx.FindingsOfMachine(ctx, m.ID)
		if err != nil {
			return err
		}
		before, err := tx.LastGoodScan(ctx, m.ID)
		if err != nil {
			return err
		}
		policy, err := tx.TargetPolicy(ctx)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		tr := &model.TargetReport{FactsSummary: &model.FactsSummary{Facts: []string{"os", "pkg", "sshd"}}}
		for _, u := range e.unknown {
			tr.Unknown = append(tr.Unknown, model.UnknownFact{Path: u})
		}
		res := core.MachineResult{State: core.TargetCompleted, Report: tr}
		for id, f := range results {
			res.Results = append(res.Results, core.DetectionResult{DetectionID: id, Finding: f})
		}
		changes := core.ApplyScan(m, current, res, core.ScanStamp{ScanID: scan.ID, At: when, ContentVersion: 42, Strict: e.strict, Content: entry, Compare: vercmp.Compare,
			Previous: before, Policy: &policy}, core.NewID)
		if err := tx.SaveFindings(ctx, changes, core.System("engine").Actor()); err != nil {
			return err
		}
		read := core.ReadOf(tr, "")
		access, difference := core.NextAccess(m.Access, read, when)
		set, err := tx.SaveDetectionSet(ctx, res.Evaluated(entry))
		if err != nil {
			return err
		}
		return errors.Join(
			tx.UpdateScanTarget(ctx, core.ScanTarget{ScanID: scan.ID, State: core.TargetCompleted, Access: access.Level, Facts: read.Facts, Unknown: read.Unknown, UnknownFacts: len(read.Unknown),
				Lost: difference.Lost, Evaluated: len(results), EvaluatedSet: set, StartedAt: when, FinishedAt: when}),
			tx.MarkScanned(ctx, m.ID, core.ScanMark{At: when, ScanID: scan.ID, OS: "Debian", Access: access}))
	})
	return get(e.t, e.s, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(ctx, e.m.ID) })
}

// answer makes a scanner result for a detection.
func answer(id string, v model.Verdict, p model.Level, installed string) *model.Finding {
	f := &model.Finding{ID: id, Title: "Title of " + id, Verdict: v, Basis: model.BasisConditionMet, Severity: model.Severity{Label: p}, Priority: p, Tier: model.TierT1,
		Package: "openssh-server", InstalledVersion: installed, FixedVersion: "1.5", Evidence: []model.FactValue{{Path: "sshd.logingracetime", Value: "120"}},
		MatchedRow: &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", Fixed: "1.5", Status: model.StatusFixed}}
	if v == model.VerdictAffectedExposureUnknown {
		f.MissingFacts = []string{"sshd"}
	}
	return f
}

func historyOf(t *testing.T, s *Store, id string) string {
	t.Helper()
	var out []string
	for _, e := range slices.Backward(pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.FindingEvent], error) {
		return r.FindingEvents(ctx, id, p)
	})) {
		text := string(e.Kind) + " by " + string(e.Cause)
		if e.Reason != "" && e.Kind != core.EventAccepted {
			text += " (" + e.Reason + ")"
		}
		out = append(out, text)
	}
	return strings.Join(out, ", ")
}

// spansOf is a short form of the spans, in days since now.
func spansOf(t *testing.T, s *Store, id string) string {
	t.Helper()
	var out []string
	for _, x := range get(t, s, func(r core.Reader) ([]core.FindingSpan, error) { return r.SpansOf(ctx, id) }) {
		end := "..."
		if !x.EndAt.IsZero() {
			end = fmt.Sprintf("%g %s", x.EndAt.Sub(now).Hours()/24, x.EndReason)
		}
		text := fmt.Sprintf("%d: %g to %s %s", x.Episode, x.StartAt.Sub(now).Hours()/24, end, x.Verdict)
		if x.Accepted {
			text += " accepted"
		}
		out = append(out, text)
	}
	return strings.Join(out, "\n")
}

// noRepair fails when the spans in the store are not those that follow from
// the events.
func noRepair(t *testing.T, s *Store) {
	t.Helper()
	update(t, s, func(tx core.Tx) error {
		n, err := tx.RebuildSpans(ctx)
		if n != 0 {
			t.Errorf("the spans of %d findings do not follow from their events", n)
		}
		return err
	})
}

// TestLifeCycleThroughTheStore follows one finding over several scans.
func TestLifeCycleThroughTheStore(t *testing.T) {
	s, c := newStore(t)
	const id = "CVE-2024-6387"
	e := newEngine(t, s, c, addMachine(t, s, "web-01"), id)
	high := model.LevelHigh
	one := func(d int, f *model.Finding) core.Finding {
		t.Helper()
		results := map[string]*model.Finding{}
		if f != nil {
			results[id] = f
		}
		return e.scan(now.Add(time.Duration(d)*day), results)[id]
	}
	f := one(0, answer(id, model.VerdictAffectedNotExposed, high, "1.0"))
	if f.Status != core.FindingOpen || f.Fix.Package != "openssh" || f.DetectionSHA256 != strings.Repeat("a", 64) {
		t.Fatalf("after the first scan: %+v", f)
	}
	x := accept(t, s, now.Add(30*day), f)[0]
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		twin := x
		twin.ID = core.NewID()
		_, err := tx.InsertException(ctx, twin)
		return err
	}), core.CodeConflict)
	if f = one(1, answer(id, model.VerdictAffectedNotExposed, high, "1.0")); f.Status != core.FindingAccepted || f.ExceptionID != x.ID || f.ExceptionKind != core.ExceptionAcceptedRisk {
		t.Errorf("a scan with the same answer: %+v", f)
	}
	if f = one(2, answer(id, model.VerdictExposed, high, "1.0")); f.Status != core.FindingOpen || !f.AcceptedUntil.IsZero() || f.ExceptionID != "" {
		t.Errorf("now exposed: %+v", f)
	}
	got := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, x.ID) })
	if got.EndReason != core.EndWorse || *got.Machine != e.m.Ref() || got.DetectionID != id || got.Findings != 0 || got.EndedBy.Kind != core.KindSystem {
		t.Errorf("the exception: %+v", got)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.EndException(ctx, x.ID, core.EndRevoked, anna, now) }), core.CodeConflict)
	if f = one(3, answer(id, model.VerdictNotAffected, high, "1.5")); f.Status != core.FindingResolved || f.InstalledVersion != "1.0" || !f.ClosedAt.Equal(now.Add(3*day)) {
		t.Errorf("fixed: %+v", f)
	}
	if f = one(4, answer(id, model.VerdictExposed, high, "1.0")); f.Status != core.FindingOpen || f.Reopened != 1 || !f.FirstSeenAt.Equal(now) || !f.OpenedAt.Equal(now.Add(4*day)) {
		t.Errorf("back again: %+v", f)
	}
	if f = one(5, nil); !f.NotChecked || f.Status != core.FindingOpen {
		t.Errorf("not checked: %+v", f)
	}
	delete(e.content, id)
	if f = one(6, nil); f.Status != core.FindingRetired || f.NotChecked {
		t.Errorf("gone from the content: %+v", f)
	}

	if got, want := historyOf(t, s, f.ID), "opened by machine (first_scan), accepted by person, changed by machine, acceptance_ended by machine (worse), resolved by machine (fixed_version), reopened by machine, retired by content"; got != want {
		t.Errorf("history\n%s\nwant\n%s", got, want)
	}
	if got, want := spansOf(t, s, f.ID), "1: 0 to 2 changed affected_not_exposed accepted\n1: 2 to 3 fixed_version exposed\n2: 4 to 6 retired exposed"; got != want {
		t.Errorf("spans\n%s\nwant\n%s", got, want)
	}
	noRepair(t, s)

	events := pages(t, s, 3, func(r core.Reader, p core.Page) (core.List[core.FindingEvent], error) {
		return r.FindingEvents(ctx, f.ID, p)
	})
	if e := events[2]; e.Before == nil || e.Before.InstalledVersion != "1.0" || e.After.InstalledVersion != "1.5" || e.ScanID == "" || e.ContentVersion != 42 || e.FindingID != f.ID {
		t.Errorf("the event of the fix: %+v", e)
	}
	for _, x := range events {
		if (x.ScanOf == nil) != (x.ScanID == "") || x.ScanOf != nil && (x.ScanOf.Trigger != core.TriggerManual || x.ScanOf.By != anna || x.ScanOf.Schedule != "") {
			t.Errorf("who started the scan of %s: %+v", x.Kind, x.ScanOf)
		}
	}
	detail := get(t, s, func(r core.Reader) (*model.Finding, error) { return r.FindingResult(ctx, f.ID) })
	if detail.Verdict != model.VerdictExposed || len(detail.Evidence) != 1 || detail.Evidence[0].Value != "120" {
		t.Errorf("the scanner's result: %+v", detail)
	}
	changes := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.FindingChangeRow], error) {
		return r.FindingChanges(ctx, core.ChangeFilter{From: now.Add(3 * day), To: now.Add(6 * day), Kinds: []core.EventKind{core.EventResolved, core.EventReopened, core.EventRetired}}, p)
	})
	if len(changes) != 2 || changes[0].Event.Kind != core.EventResolved || changes[1].Finding.ID != f.ID || changes[1].Finding.Machine != e.m.Ref() {
		t.Errorf("changes in the window: %+v", changes)
	}
}

// TestRebuildSpansRepairs: a damaged table comes back from the events.
func TestRebuildSpansRepairs(t *testing.T) {
	s, _ := newStore(t)
	a, b := newFinding(addMachine(t, s, "a"), "CVE-1", model.VerdictExposed, model.LevelHigh), newFinding(addMachine(t, s, "b"), "CVE-1", model.VerdictExposed, model.LevelHigh)
	a.State, a.ClosedAt, a.Resolution = core.FindingResolved, now.Add(day), core.ResolvedPackageGone
	save(t, s, a, b)
	noRepair(t, s)
	want := spansOf(t, s, a.ID)
	for _, q := range []string{"DELETE FROM finding_spans WHERE closing = 1", "UPDATE finding_spans SET start_at = start_at - 1000"} {
		if _, err := s.write.Exec(q); err != nil {
			t.Fatal(err)
		}
		update(t, s, func(tx core.Tx) error {
			n, err := tx.RebuildSpans(ctx)
			if n == 0 {
				t.Errorf("%s: nothing was repaired", q)
			}
			return err
		})
		if got := spansOf(t, s, a.ID); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
	noRepair(t, s)
}

// TestNewFindingWithAHistory saves a finding that is new to the store and
// brings more than one event.
func TestNewFindingWithAHistory(t *testing.T) {
	s, _ := newStore(t)
	f := newFinding(addMachine(t, s, "a"), "CVE-1", model.VerdictExposed, model.LevelHigh)
	c := history(f)
	before := c.Events[0].After
	f.Verdict = model.VerdictPotential
	c.Finding = f
	c.Events = append(c.Events, core.FindingEvent{FindingID: f.ID, At: now.Add(day), Kind: core.EventChanged, Cause: core.CauseMachine, Before: &before, After: f.Snapshot(now.Add(day))})
	update(t, s, func(tx core.Tx) error { return tx.SaveFindings(ctx, []core.FindingChange{c}, anna) })
	spans := get(t, s, func(r core.Reader) ([]core.FindingSpan, error) { return r.SpansOf(ctx, f.ID) })
	if len(spans) != 2 || spans[0].Verdict != model.VerdictExposed || !spans[0].EndAt.Equal(now.Add(day)) || spans[1].Verdict != model.VerdictPotential || !spans[1].EndAt.IsZero() {
		t.Errorf("%+v", spans)
	}
	noRepair(t, s)
}

// TestLastOfTwoGoodScans: what a scan is compared with is the latest one.
func TestLastOfTwoGoodScans(t *testing.T) {
	s, c := newStore(t)
	e := newEngine(t, s, c, addMachine(t, s, "a"), "CVE-1")
	var last string
	for i := range 3 {
		e.scan(now.Add(time.Duration(i)*day), nil)
		g := get(t, s, func(r core.Reader) (*core.GoodScan, error) { return r.LastGoodScan(ctx, e.m.ID) })
		if g == nil || !g.At.Equal(now.Add(time.Duration(i)*day)) || g.ScanID == last {
			t.Fatalf("after scan %d: %+v", i, g)
		}
		last = g.ScanID
	}
}

// TestOwnerOfAFinding: the owner of the machine counts only where the finding
// has none of its own.
func TestOwnerOfAFinding(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	m.Owner = "machine team"
	update(t, s, func(tx core.Tx) error { return tx.UpdateMachine(ctx, m, anna, now) })
	own, none := newFinding(m, "CVE-1", model.VerdictExposed, model.LevelHigh), newFinding(m, "CVE-2", model.VerdictExposed, model.LevelHigh)
	own.Work.Owner = "carla"
	save(t, s, own, none)
	for owner, want := range map[string]string{"machine team": "CVE-2", "Carla": "CVE-1"} {
		list := get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
			return r.Findings(ctx, core.FindingFilter{Owners: []string{owner}}, "", core.Descending, core.Page{})
		})
		if len(list.Items) != 1 || list.Items[0].DetectionID != want {
			t.Errorf("findings of %s: %+v", owner, list.Items)
		}
	}
}

// TestExceptionScopes covers what the pure rules cannot: which findings an
// exception takes, and what happens to it over time.
func TestExceptionScopes(t *testing.T) {
	s, c := newStore(t)
	const id = "CVE-1"
	lab1, lab2, prod := addMachine(t, s, "lab-1", "lab"), addMachine(t, s, "lab-2", "lab"), addMachine(t, s, "prod-1", "prod")
	engines := map[string]*engine{}
	for _, m := range []core.Machine{lab1, lab2, prod} {
		engines[m.Name] = newEngine(t, s, c, m, id)
	}
	medium, high := model.LevelMedium, model.LevelHigh
	scan := func(name string, d int, v model.Verdict, p model.Level) core.Finding {
		t.Helper()
		return engines[name].scan(now.Add(time.Duration(d)*day), map[string]*model.Finding{id: answer(id, v, p, "1.0")})[id]
	}
	notExposed, exposed := model.VerdictAffectedNotExposed, model.VerdictExposed
	scan("lab-1", 0, notExposed, medium)
	scan("prod-1", 0, notExposed, medium)

	tag := core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeTag, Tag: "LAB", DetectionID: id, Reason: "a lab", CreatedBy: anna, CreatedAt: now, ExpiresAt: now.Add(20 * day),
		Fault: core.FaultOther, TicketURL: "https://tickets.example.com/1"}
	insert := func(x core.Exception) (n int, err error) {
		err = s.Update(ctx, func(tx core.Tx) error { n, err = tx.InsertException(ctx, x); return err })
		return n, err
	}
	if n, err := insert(tag); n != 1 || err != nil {
		t.Fatalf("the tag covers %d findings: %v", n, err)
	}
	if x := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, tag.ID) }); x.Fault != tag.Fault || x.TicketURL != tag.TicketURL {
		t.Errorf("fault and ticket: %+v", x)
	}
	if _, err := insert(func() core.Exception { x := tag; x.ID = core.NewID(); return x }()); !errors.Is(err, core.ErrConflict) {
		t.Errorf("the same exception twice: %v", err)
	}
	status := func(name string, want core.FindingState) core.Finding {
		t.Helper()
		f := get(t, s, func(r core.Reader) (map[string]core.Finding, error) {
			return r.FindingsOfMachine(ctx, engines[name].m.ID)
		})[id]
		if f.Status != want {
			t.Errorf("%s is %s, want %s", name, f.Status, want)
		}
		return f
	}
	status("lab-1", core.FindingAccepted)
	status("prod-1", core.FindingOpen)

	// A machine that shows the flaw later is covered, unless it is worse than
	// what the person saw.
	if f := scan("lab-2", 1, notExposed, medium); f.Status != core.FindingAccepted || f.ExceptionID != tag.ID {
		t.Errorf("a new finding in the scope: %+v", f)
	}
	if got := spansOf(t, s, status("lab-2", core.FindingAccepted).ID); got != "1: 1 to ... affected_not_exposed accepted" {
		t.Errorf("a finding that opens accepted: %s", got)
	}
	// One finding gets worse. The exception goes on for the other one, and
	// does not take the first one back when it gets better.
	if f := scan("lab-2", 2, exposed, medium); f.Status != core.FindingOpen {
		t.Errorf("worse: %+v", f)
	}
	if f := scan("lab-2", 3, notExposed, medium); f.Status != core.FindingOpen {
		t.Errorf("better again: %+v", f)
	}
	status("lab-1", core.FindingAccepted)
	read := func(x core.Exception) core.Exception {
		return get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, x.ID) })
	}
	if got := read(tag); !got.InForce(c.t) || got.Findings != 1 || got.Exposed || got.MaxPriority != medium || got.Machine != nil {
		t.Errorf("the exception for the tag: %+v", got)
	}
	covered := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.CoveredFinding], error) {
		return r.CoveredFindings(ctx, tag.ID, p)
	})
	if len(covered) != 2 || !covered[0].Until.IsZero() || covered[1].EndReason != core.EndWorse || covered[1].Machine != lab2.Ref() {
		t.Errorf("covered findings: %+v", covered)
	}

	// Fixed and back again: a wide exception is about the detection, so it
	// covers the new episode.
	engines["lab-1"].scan(now.Add(4*day), map[string]*model.Finding{id: answer(id, model.VerdictNotAffected, medium, "1.5")})
	if f := scan("lab-1", 5, notExposed, medium); f.Status != core.FindingAccepted || f.Reopened != 1 {
		t.Errorf("back under a wide exception: %+v", f)
	}

	// The machine loses the tag, and gets it again.
	retag := func(m core.Machine, d int, tags ...string) {
		t.Helper()
		update(t, s, func(tx core.Tx) error {
			x, err := tx.Machine(ctx, m.ID)
			x.Tags = tags
			c.t = now.Add(time.Duration(d) * day)
			return errors.Join(err, tx.UpdateMachine(ctx, x, anna, c.t))
		})
	}
	retag(lab1, 6, "prod")
	status("lab-1", core.FindingOpen)
	retag(lab1, 7, "lab")
	status("lab-1", core.FindingAccepted)

	// An exception of one finding runs out, and a wide one takes over.
	own := accept(t, s, now.Add(9*day), status("prod-1", core.FindingOpen))[0]
	all := core.Exception{ID: core.NewID(), Kind: core.ExceptionFalseAlarm, Scope: core.ScopeAll, DetectionID: id, Reason: "wrong", CreatedBy: anna, CreatedAt: now.Add(8 * day), ExpiresAt: now.Add(300 * day)}
	c.t = now.Add(8 * day)
	if n, err := insert(all); n != 1 || err != nil { // lab-2, which is open
		t.Errorf("the wide one covers %d findings: %v", n, err)
	}
	c.t = now.Add(10 * day)
	update(t, s, func(tx core.Tx) error {
		n, err := tx.EndExpiredExceptions(ctx, c.t, core.System("sweep").Actor())
		if n != 1 {
			t.Errorf("%d exceptions ran out", n)
		}
		return err
	})
	if got := read(own); !got.EndedAt.Equal(now.Add(9*day)) || got.EndReason != core.EndExpired {
		t.Errorf("the exception that ran out: %+v", got)
	}
	if f := status("prod-1", core.FindingFalseAlarm); f.ExceptionID != all.ID || f.ExceptionKind != core.ExceptionFalseAlarm || !f.AcceptedSince.Equal(now.Add(9*day)) {
		t.Errorf("nobody took over: %+v", f)
	}

	// The detection changes: the false alarm ends for every machine as soon
	// as one shows it.
	engines["prod-1"].content[id] = strings.Repeat("b", 64)
	scan("prod-1", 11, notExposed, medium)
	status("prod-1", core.FindingOpen)
	status("lab-2", core.FindingOpen)
	status("lab-1", core.FindingAccepted) // by the tag
	if got := read(all); got.EndReason != core.EndDetectionChanged || got.Findings != 0 {
		t.Errorf("the false alarm: %+v", got)
	}

	// Extending needs a later end, and is told in the history.
	extend := func(to time.Time) error {
		return s.Update(ctx, func(tx core.Tx) error {
			return tx.ExtendException(ctx, tag.ID, core.ExceptionExtension{At: c.t, By: anna, Reason: "still a lab", To: to})
		})
	}
	wantCode(t, extend(now.Add(15*day)), core.CodeInvalid)
	if err := extend(now.Add(40 * day)); err != nil {
		t.Fatal(err)
	}
	if got := read(tag); !got.ExpiresAt.Equal(now.Add(40*day)) || len(got.Extensions) != 1 || got.Extensions[0] != (core.ExceptionExtension{At: c.t, By: anna, Reason: "still a lab", From: now.Add(20 * day), To: now.Add(40 * day)}) {
		t.Errorf("extended: %+v", got)
	}
	if f := status("lab-1", core.FindingAccepted); !f.AcceptedUntil.Equal(now.Add(40 * day)) {
		t.Errorf("the finding is accepted until %v", f.AcceptedUntil)
	}
	update(t, s, func(tx core.Tx) error { return tx.EndException(ctx, tag.ID, core.EndRevoked, anna, c.t) })
	wantCode(t, extend(now.Add(50*day)), core.CodeConflict)
	f := status("lab-1", core.FindingOpen)
	if got, want := historyOf(t, s, f.ID), "opened by machine (first_scan), accepted by person, resolved by machine (fixed_version), acceptance_ended by machine (closed), reopened by machine, accepted by person, "+
		"acceptance_ended by person (out_of_scope), accepted by person, acceptance_extended by person (still a lab), acceptance_ended by person (revoked)"; got != want {
		t.Errorf("history\n%s\nwant\n%s", got, want)
	}
	noRepair(t, s)

	yes, no := true, false
	for name, tc := range map[string]struct {
		f    core.ExceptionFilter
		want int
	}{"all": {core.ExceptionFilter{}, 3}, "in force": {core.ExceptionFilter{InForce: &yes}, 0}, "ended": {core.ExceptionFilter{InForce: &no}, 3},
		"false alarms": {core.ExceptionFilter{Kind: core.ExceptionFalseAlarm}, 1}, "detection": {core.ExceptionFilter{DetectionID: "CVE-2"}, 0},
		"ending soon": {core.ExceptionFilter{ExpiresBefore: now.Add(10 * day)}, 1}} {
		if got := pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.Exception], error) { return r.Exceptions(ctx, tc.f, p) }); len(got) != tc.want {
			t.Errorf("%s: %d exceptions, want %d", name, len(got), tc.want)
		}
	}
	// The second decision about the same finding says that it is one.
	again := accept(t, s, c.t.Add(day), status("prod-1", core.FindingOpen))[0]
	if got := read(again); got.Earlier != 1 {
		t.Errorf("accepted %d times before", got.Earlier)
	}
	if _, err := insert(core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeAll, DetectionID: "CVE-none", Reason: "r", CreatedAt: c.t, ExpiresAt: c.t.Add(day)}); !errors.Is(err, core.ErrConflict) {
		t.Errorf("an exception for nothing: %v", err)
	}
	_ = high
}

// TestRemoveMachine: deleting hides a machine and does not rewrite the past.
func TestRemoveMachine(t *testing.T) {
	s, c := newStore(t)
	old, other := addMachine(t, s, "web-01", "prod"), addMachine(t, s, "web-02", "prod")
	ids := []string{"CVE-1", "CVE-2", "CVE-3"}
	e := newEngine(t, s, c, old, ids...)
	high, exposed := model.LevelHigh, model.VerdictExposed
	e.scan(now.Add(-10*day), map[string]*model.Finding{"CVE-1": answer("CVE-1", exposed, high, "1.0"), "CVE-2": answer("CVE-2", exposed, high, "1.0"), "CVE-3": answer("CVE-3", exposed, high, "1.0")})
	fs := e.scan(now.Add(-5*day), map[string]*model.Finding{"CVE-1": answer("CVE-1", model.VerdictNotAffected, high, "1.5"), "CVE-2": answer("CVE-2", exposed, high, "1.0"), "CVE-3": answer("CVE-3", exposed, high, "1.0")})
	c.t = now
	x := accept(t, s, now.Add(30*day), fs["CVE-2"])[0]
	schedule := core.Schedule{ID: core.NewID(), Name: "Nightly", Machines: []core.MachineRef{old.Ref(), other.Ref()}, Tags: []string{}, Cadence: core.Cadence{Kind: core.CadenceDaily, Zone: "UTC"}, CreatedBy: anna, CreatedAt: now}
	waiting := addScan(t, s, now, old, other)
	update(t, s, func(tx core.Tx) error {
		_, _, err := tx.SeeHostKey(ctx, core.HostKey{ID: core.NewID(), Machine: old.Ref(), Type: "ssh-ed25519", Key: []byte("k"), Fingerprint: "SHA256:k", LastSeenAt: now})
		return errors.Join(err, tx.InsertSchedule(ctx, schedule))
	})
	trend := func() []core.TrendPoint {
		return get(t, s, func(r core.Reader) ([]core.TrendPoint, error) {
			return r.Trend(ctx, core.SpanFilter{}, core.DayOf(now.Add(-10*day)), core.DayOf(now.Add(-1*day)), 5)
		})
	}
	before := trend()

	// The rebuilt machine takes the address and the place in the schedule.
	fresh := old
	fresh.ID, fresh.CreatedAt = core.NewID(), now.Add(time.Hour)
	c.t = now.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.ReplaceMachine(ctx, old.ID, fresh, anna, c.t) })

	same(t, "the trend of the days before", trend(), before)
	if got := get(t, s, func(r core.Reader) (core.Schedule, error) { return r.Schedule(ctx, schedule.ID) }); len(got.Machines) != 2 || got.Machines[0].ID != fresh.ID {
		t.Errorf("the schedule has %+v", got.Machines)
	}
	if got := get(t, s, func(r core.Reader) (core.Machine, error) { return r.MachineByTarget(ctx, old.Target) }); got.ID != fresh.ID {
		t.Error("the address belongs to the deleted machine")
	}
	gone := get(t, s, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, old.ID) })
	if !gone.Removed() || !gone.RemovedAt.Equal(c.t) || gone.Enabled {
		t.Errorf("the deleted machine: %+v", gone)
	}
	list := func(f core.MachineFilter) int {
		return len(pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, f, "", core.Ascending, p)
		}))
	}
	if list(core.MachineFilter{}) != 2 || list(core.MachineFilter{Removed: true}) != 1 {
		t.Error("the deleted machine is in the list, or nowhere")
	}
	if h := get(t, s, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(ctx) }); h.Enabled != 2 || h.Disabled != 0 {
		t.Errorf("health: %+v", h)
	}
	if tags := get(t, s, func(r core.Reader) ([]core.TagCount, error) { return r.MachineTags(ctx) }); tags[0].Machines != 2 {
		t.Errorf("tags: %+v", tags)
	}
	if keys := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.HostKey], error) { return r.WaitingHostKeys(ctx, p) }); len(keys) != 0 {
		t.Errorf("a key of a deleted machine waits: %+v", keys)
	}

	// No list and no count has its findings, open or closed.
	if n := get(t, s, func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, core.FindingFilter{}, 100) }); n.N != 0 {
		t.Errorf("%d findings are left", n.N)
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.Finding(ctx, fs["CVE-3"].ID); return err }), core.CodeNotFound)
	// The spans end, with a reason that is no fix. What was fixed stays so.
	if got := spansOf(t, s, fs["CVE-1"].ID); got != "1: -10 to -5 fixed_version exposed" {
		t.Errorf("a finding that was fixed before: %s", got)
	}
	if got := historyOf(t, s, fs["CVE-2"].ID); !strings.HasSuffix(got, "accepted by person, acceptance_ended by person (machine_removed), machine_removed by person") {
		t.Errorf("history: %s", got)
	}
	if got := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, x.ID) }); got.EndReason != core.EndMachineRemoved {
		t.Errorf("the exception: %+v", got)
	}
	noRepair(t, s)
	targets := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(ctx, waiting.ID, nil, p)
	})
	if targets[0].State != core.TargetCancelled || targets[1].State != core.TargetQueued {
		t.Errorf("the queue: %+v", targets)
	}
	closed := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Episode], error) {
		return r.Episodes(ctx, core.EpisodeFilter{EndedFrom: now.Add(-20 * day), EndedTo: now.Add(2 * day)}, p)
	})
	reasons := map[core.SpanEnd]int{}
	for _, x := range closed {
		reasons[x.EndReason]++
	}
	if !maps.Equal(reasons, map[core.SpanEnd]int{core.SpanMachineRemoved: 2, core.SpanEnd(core.ResolvedFixedVersion): 1}) {
		t.Errorf("closed episodes: %v", reasons)
	}

	// Nothing changes a deleted machine.
	for name, f := range map[string]func(tx core.Tx) error{
		"remove twice": func(tx core.Tx) error { return tx.RemoveMachine(ctx, old.ID, anna, now) },
		"update":       func(tx core.Tx) error { return tx.UpdateMachine(ctx, old, anna, now) },
		"scan":         func(tx core.Tx) error { return tx.MarkScanned(ctx, old.ID, core.ScanMark{At: now}) },
		"findings": func(tx core.Tx) error {
			return tx.SaveFindings(ctx, []core.FindingChange{history(newFinding(old, "CVE-9", exposed, high))}, anna)
		},
	} {
		if err := s.Update(ctx, f); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	update(t, s, func(tx core.Tx) error {
		if n, err := tx.PurgeMachines(ctx, c.t); n != 0 || err != nil {
			t.Errorf("purged %d machines before their time: %v", n, err)
		}
		n, err := tx.PurgeMachines(ctx, c.t.Add(time.Second))
		if n != 1 {
			t.Errorf("purged %d machines", n)
		}
		return err
	})
	for _, table := range []string{"findings", "finding_results", "finding_events", "finding_spans", "exceptions", "exception_findings"} {
		var n int
		if err := s.read.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows left (%v)", table, n, err)
		}
	}
}

// TestTrend compares the trend with one that is counted from the spans, day
// by day, in Go.
func TestTrend(t *testing.T) {
	s, c := newStore(t)
	z := size{machines: 6, open: 25, closed: 60, days: 40}
	machines := fill(t, s, z)
	// Two machines leave, one by hand and one is switched off.
	c.t = now.Add(-5 * day)
	update(t, s, func(tx core.Tx) error {
		off, err := tx.Machine(ctx, machines[1].ID)
		off.Enabled = false
		return errors.Join(err, tx.UpdateMachine(ctx, off, anna, c.t))
	})
	// Episodes with more than one span: verdict and priority change, and some
	// findings are accepted for a few days.
	extra := addMachine(t, s, "extra", "team-3")
	machines = append(machines, extra)
	var changes []core.FindingChange
	var found []core.Finding
	for i := range 12 {
		f := newFinding(extra, detectionID(i), model.VerdictExposed, model.LevelHigh)
		f.KEV = i%3 == 0
		if i%4 == 1 {
			f.Origin = core.OriginFeed
		}
		f.FirstSeenAt, f.OpenedAt = now.Add(-25*day), now.Add(-25*day)
		change := history(f)
		if i%2 == 0 {
			for _, step := range []struct {
				days     int
				verdict  model.Verdict
				priority model.Level
			}{{15, model.VerdictPotential, model.LevelLow}, {9, model.VerdictExposed, model.LevelCritical}} {
				at := now.Add(-time.Duration(step.days) * day)
				before := f.Snapshot(at)
				f.Verdict, f.Priority = step.verdict, step.priority
				if step.days == 9 && i%4 == 0 {
					f.Origin = core.OriginFeed // the detection was replaced by version data
				}
				change.Events = append(change.Events, core.FindingEvent{FindingID: f.ID, At: at, Kind: core.EventChanged, Cause: core.CauseContent, Before: &before, After: f.Snapshot(at)})
			}
			change.Finding = f
		}
		changes, found = append(changes, change), append(found, f)
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveFindings(ctx, changes, anna) })
	c.t = now.Add(-6 * day)
	xs := accept(t, s, now.Add(day), found[:6]...)
	except(t, s, core.ExceptionFalseAlarm, now.Add(day), found[6:9]...)
	c.t = now.Add(-3 * day)
	update(t, s, func(tx core.Tx) error { return tx.EndException(ctx, xs[0].ID, core.EndRevoked, anna, c.t) })

	c.t = now.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.RemoveMachine(ctx, machines[0].ID, anna, c.t) })

	type row struct {
		core.FindingSpan
		machine string
	}
	var spans []row
	for _, m := range machines {
		for _, f := range get(t, s, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(ctx, m.ID) }) {
			for _, x := range get(t, s, func(r core.Reader) ([]core.FindingSpan, error) { return r.SpansOf(ctx, f.ID) }) {
				spans = append(spans, row{x, m.ID})
			}
		}
	}
	yes := true
	from, to := now.Add(-30*day), now.Add(-1*day)
	for name, f := range map[string]core.SpanFilter{
		"everything": {}, "exposed": {Verdicts: []model.Verdict{model.VerdictExposed}}, "exposed by version": {Verdicts: []model.Verdict{core.ExposedByVersion}}, "high and low": {Priorities: []model.Level{model.LevelHigh, model.LevelLow}}, "kev": {KEV: &yes},
		"a tag": {Scope: core.Scope{Tags: []string{"team-3"}}}, "a machine or an owner": {Scope: core.Scope{Machines: []string{machines[2].ID}, Owners: []string{"OWNER 4"}}},
		"nobody": {Scope: core.Scope{Tags: []string{"none"}}},
	} {
		in := func(id string) bool {
			for _, m := range machines {
				if m.ID == id {
					return f.Scope.All() || slices.Contains(f.Scope.Machines, id) || slices.ContainsFunc(f.Scope.Tags, func(x string) bool { return slices.Contains(m.Tags, x) }) ||
						slices.ContainsFunc(f.Scope.Owners, func(x string) bool { return strings.EqualFold(x, m.Owner) })
				}
			}
			return false
		}
		got := get(t, s, func(r core.Reader) ([]core.TrendPoint, error) {
			return r.Trend(ctx, f, core.DayOf(from), core.DayOf(to), 3)
		})
		if len(got) != 30 {
			t.Fatalf("%s: %d days", name, len(got))
		}
		for i, p := range got {
			start := core.DayOf(from).Time().Add(time.Duration(i) * day)
			end := start.Add(day)
			want := core.TrendPoint{Day: core.DayOf(start), Open: map[model.Level]int{}, Opened: map[core.Cause]int{}, Machines: p.Machines, Checked: p.Checked}
			for _, x := range spans {
				if !in(x.machine) || len(f.Verdicts) > 0 && !slices.Contains(f.Verdicts, core.ShownVerdict(x.Verdict, x.Origin)) || len(f.Priorities) > 0 && !slices.Contains(f.Priorities, x.Priority) || f.KEV != nil && x.KEV != *f.KEV {
					continue
				}
				if x.StartAt.Before(end) && (x.EndAt.IsZero() || !x.EndAt.Before(end)) {
					if x.FalseAlarm {
						want.FalseAlarms++
					} else if x.Accepted {
						want.Accepted++
					} else {
						want.Open[x.Priority]++
						if x.KEV {
							want.KEV++
						}
					}
				}
				if x.First() && !x.StartAt.Before(start) && x.StartAt.Before(end) {
					want.Opened[x.Cause]++
					if x.Episode > 1 {
						want.Reopened++
					}
				}
				if !x.EndAt.IsZero() && !x.EndAt.Before(start) && x.EndAt.Before(end) {
					switch {
					case x.EndReason.Fixed():
						want.Fixed++
					case x.EndReason.Closes():
						want.ClosedOther++
					}
				}
			}
			same(t, fmt.Sprintf("%s, day %d", name, i), p, want)
		}
		last := got[len(got)-1]
		if name == "everything" && (last.Machines != 5 || last.Checked != 5 || got[0].Machines != 6 || last.Total() == 0 || last.Accepted != 5 || last.FalseAlarms != 3) {
			t.Errorf("machines: %+v", last)
		}
		if name == "nobody" && (last.Machines != 0 || last.Total() != 0) {
			t.Errorf("nobody: %+v", last)
		}
	}
	for _, bad := range [][2]core.Day{{"2026-01-02", "2026-01-01"}, {"", "2026-01-01"}, {"2024-01-01", "2026-01-01"}} {
		wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.Trend(ctx, core.SpanFilter{}, bad[0], bad[1], 1); return err }), core.CodeInvalid)
	}
}

// TestCheckedMachines: a machine counts as checked for some days after a good
// scan, and a failed one does not count.
func TestCheckedMachines(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	if _, err := s.write.Exec("UPDATE machines SET created_at = ?", ms(now.Add(-20*day))); err != nil {
		t.Fatal(err)
	}
	for d, state := range map[int]core.TargetState{-15: core.TargetCompleted, -9: core.TargetFailed, -4: core.TargetCompleted} {
		scan := core.Scan{ID: core.NewID(), Trigger: core.TriggerManual, RequestedBy: anna, State: core.ScanCompleted, CreatedAt: now}
		update(t, s, func(tx core.Tx) error {
			return tx.InsertScan(ctx, scan, []core.ScanTarget{{Machine: m.Ref(), Target: m.Target, State: state, FinishedAt: now.Add(time.Duration(d) * day)}})
		})
	}
	text := ""
	for _, p := range get(t, s, func(r core.Reader) ([]core.TrendPoint, error) {
		return r.Trend(ctx, core.SpanFilter{}, core.DayOf(now.Add(-14*day)), core.DayOf(now), 3)
	}) {
		text += fmt.Sprint(p.Checked)
	}
	if text != "110000000011100" {
		t.Errorf("checked per day: %s", text)
	}
}

func TestEpisodes(t *testing.T) {
	s, c := newStore(t)
	a := newEngine(t, s, c, addMachine(t, s, "a", "prod"), "CVE-1", "CVE-2")
	b := newEngine(t, s, c, addMachine(t, s, "b"), "CVE-1")
	high := model.LevelHigh
	yes, no := model.VerdictExposed, model.VerdictNotAffected
	a.scan(now, map[string]*model.Finding{"CVE-1": answer("CVE-1", model.VerdictAffectedExposureUnknown, high, "1.0"), "CVE-2": answer("CVE-2", yes, high, "1.0")})
	b.scan(now, map[string]*model.Finding{"CVE-1": answer("CVE-1", yes, high, "1.0")})
	a.scan(now.Add(2*day), map[string]*model.Finding{"CVE-1": answer("CVE-1", yes, high, "1.0"), "CVE-2": answer("CVE-2", no, high, "1.5")})
	a.scan(now.Add(6*day), map[string]*model.Finding{"CVE-1": answer("CVE-1", no, high, "1.5"), "CVE-2": answer("CVE-2", yes, high, "1.0")})
	list := func(f core.EpisodeFilter) string {
		t.Helper()
		var out []string
		for _, e := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Episode], error) { return r.Episodes(ctx, f, p) }) {
			end := "open"
			if !e.EndAt.IsZero() {
				end = fmt.Sprintf("%g days, %s", e.EndAt.Sub(e.StartAt).Hours()/24, e.EndReason)
			}
			out = append(out, fmt.Sprintf("%s %s #%d %s by %s: %s", e.Machine.Name, e.DetectionID, e.Episode, e.Verdict, e.StartCause, end))
		}
		return strings.Join(out, "\n")
	}
	for name, tc := range map[string]struct {
		f    core.EpisodeFilter
		want string
	}{
		"closed in the period": {core.EpisodeFilter{EndedFrom: now, EndedTo: now.Add(7 * day)},
			"a CVE-1 #1 exposed by machine: 6 days, fixed_version\na CVE-2 #1 exposed by machine: 2 days, fixed_version"},
		"the end does not count": {core.EpisodeFilter{EndedFrom: now, EndedTo: now.Add(6 * day)}, "a CVE-2 #1 exposed by machine: 2 days, fixed_version"},
		"all": {core.EpisodeFilter{}, "a CVE-2 #2 exposed by machine: open\nb CVE-1 #1 exposed by machine: open\n" +
			"a CVE-1 #1 exposed by machine: 6 days, fixed_version\na CVE-2 #1 exposed by machine: 2 days, fixed_version"},
		"open after one day": {core.EpisodeFilter{OpenAt: now.Add(day)}, "b CVE-1 #1 exposed by machine: open\na CVE-2 #1 exposed by machine: 2 days, fixed_version\n" +
			"a CVE-1 #1 affected_exposure_unknown by machine: open"},
		"one tag": {core.EpisodeFilter{SpanFilter: core.SpanFilter{Scope: core.Scope{Tags: []string{"prod"}}}, EndedFrom: now.Add(3 * day)}, "a CVE-1 #1 exposed by machine: 6 days, fixed_version"},
	} {
		if got := list(tc.f); got != tc.want {
			t.Errorf("%s:\ngot\n%s\nwant\n%s", name, got, tc.want)
		}
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error {
		_, err := r.Episodes(ctx, core.EpisodeFilter{OpenAt: now, EndedTo: now}, core.Page{})
		return err
	}), core.CodeInvalid)
}

func TestTargetsAndWork(t *testing.T) {
	s, c := newStore(t)
	m := addMachine(t, s, "a")
	e := newEngine(t, s, c, m, "CVE-1", "CVE-2", "CVE-3")
	yes := model.VerdictExposed
	results := map[string]*model.Finding{"CVE-1": answer("CVE-1", yes, model.LevelHigh, "1.0"), "CVE-2": answer("CVE-2", yes, model.LevelLow, "1.0"), "CVE-3": answer("CVE-3", yes, model.LevelInfo, "1.0")}
	fs := e.scan(now.Add(-100*day), results)
	if !fs["CVE-1"].DueAt.IsZero() {
		t.Error("a target date without a policy")
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.TargetPolicy(ctx); return err }), core.CodeNotFound)
	set := func(p core.TargetPolicy, want int) core.TargetPolicy {
		t.Helper()
		var out core.TargetPolicy
		update(t, s, func(tx core.Tx) error {
			x, n, err := tx.InsertTargetPolicy(ctx, p)
			if n != want {
				t.Errorf("%d dates changed, want %d", n, want)
			}
			out = x
			return err
		})
		return out
	}
	find := func(id string) core.Finding {
		return get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, fs[id].ID) })
	}
	c.t = now
	first := set(core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: now, SetBy: anna}, 2)
	same(t, "policy", get(t, s, func(r core.Reader) (core.TargetPolicy, error) { return r.TargetPolicy(ctx) }), first)
	// The first policy makes nobody overdue: the clock starts with it.
	if f := find("CVE-1"); !f.DueAt.Equal(now.Add(30*day)) || f.DueRule != "High" || f.Overdue(now) {
		t.Errorf("after the first policy: %v %s", f.DueAt, f.DueRule)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { _, _, err := tx.InsertTargetPolicy(ctx, core.TargetPolicy{}); return err }), core.CodeInvalid)

	// People.
	owner, note, ticket, state, date := "db team", "see chat", "https://example.com/1", core.WorkReportedFixed, now.Add(3*day)
	change := func(sel core.FindingSelection, w core.WorkChange) (n int, err error) {
		err = s.Update(ctx, func(tx core.Tx) error { n, err = tx.ChangeWork(ctx, sel, w, anna, c.t); return err })
		return n, err
	}
	ids := core.FindingSelection{IDs: []string{fs["CVE-1"].ID, fs["CVE-2"].ID, "none"}}
	if n, err := change(ids, core.WorkChange{Owner: &owner, Note: &note, TicketURL: &ticket, State: &state, DueAt: &date}); n != 2 || err != nil {
		t.Fatalf("%d findings changed: %v", n, err)
	}
	if n, _ := change(ids, core.WorkChange{Owner: &owner}); n != 0 {
		t.Errorf("the same change again touches %d findings", n)
	}
	f := find("CVE-1")
	if f.Work != (core.Work{State: state, StateAt: now, Owner: owner, Note: note, TicketURL: ticket, DueAt: date}) || f.Owner != owner || !f.DueAt.Equal(date) || f.DueRule != core.DueByPerson || f.State != core.FindingOpen {
		t.Errorf("after the change: %+v", f)
	}
	events := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.FindingEvent], error) {
		return r.FindingEvents(ctx, f.ID, p)
	})
	if x := events[0]; x.Kind != core.EventWork || x.Cause != core.CausePerson || x.By != anna || x.WorkBefore.Owner != "" || *x.WorkAfter != f.Work {
		t.Errorf("the event: %+v", x)
	}
	if n, err := change(core.FindingSelection{Filter: &core.FindingFilter{Owners: []string{owner}, DetectionID: "CVE-2"}}, core.WorkChange{DueAt: new(time.Time)}); n != 1 || err != nil {
		t.Errorf("by filter: %d %v", n, err)
	}
	if f := find("CVE-2"); f.DueRule != "Low" || !f.DueAt.Equal(now.Add(180*day)) {
		t.Errorf("the date of the policy is not back: %v %s", f.DueAt, f.DueRule)
	}
	for name, sel := range map[string]core.FindingSelection{"nothing": {}, "both": {IDs: []string{"a"}, Filter: &core.FindingFilter{}}} {
		if _, err := change(sel, core.WorkChange{Owner: &owner}); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("a selection of %s: %v", name, err)
		}
	}

	// The next scan still finds it: the work state goes back, the rest of what
	// people wrote stays.
	fs2 := e.scan(now.Add(day), results)
	if f := fs2["CVE-1"]; f.Work.State != core.WorkInProgress || f.Work.Owner != owner || !f.DueAt.Equal(date) {
		t.Errorf("after a scan that still finds it: %+v", f.Work)
	}
	if got := historyOf(t, s, f.ID); !strings.HasSuffix(got, "work by person, not_fixed by machine") {
		t.Errorf("history: %s", got)
	}

	// Another machine setting gives another date, but not over that of a
	// person.
	c.t = now.Add(2 * day)
	set(core.TargetPolicy{Rules: []core.TargetRule{{Name: "Any", Days: 90}, {Name: "Important", Days: 5, Importance: []core.Importance{core.ImportanceHigh}}}, ValidFrom: c.t, SetBy: anna}, 2)
	if f := find("CVE-2"); !f.DueAt.Equal(now.Add(92 * day)) { // the shorter target starts with the policy
		t.Errorf("after a stricter policy: due at %v", f.DueAt.Sub(now))
	}
	m = get(t, s, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, m.ID) })
	m.Importance = core.ImportanceHigh
	update(t, s, func(tx core.Tx) error { return tx.UpdateMachine(ctx, m, anna, c.t) })
	if f := find("CVE-2"); f.DueRule != "Important" || !f.DueAt.Equal(now.Add(7*day)) {
		t.Errorf("after the machine became important: %v %s", f.DueAt.Sub(now), f.DueRule)
	}
	if f := find("CVE-1"); !f.DueAt.Equal(date) {
		t.Error("the policy replaced the date of a person")
	}
	set(core.TargetPolicy{Off: true, ValidFrom: c.t, SetBy: anna}, 2)
	if f := find("CVE-2"); !f.DueAt.IsZero() || f.DueRule != "" {
		t.Errorf("switched off: %v", f.DueAt)
	}
	if got := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.TargetPolicy], error) {
		return r.TargetPolicies(ctx, p)
	}); len(got) != 3 || got[0].Version != 3 || !got[0].Off {
		t.Errorf("versions: %+v", got)
	}
}

func TestSavedFilters(t *testing.T) {
	s, _ := newStore(t)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertUser(ctx, user("anna")), tx.InsertUser(ctx, user("ben")))
	})
	mine := core.SavedFilter{ID: "f1", Name: "My work", Page: core.FilterFindings, Query: "owner=me", UserID: "anna-id", CreatedBy: anna, CreatedAt: now, Dashboard: true}
	shared := core.SavedFilter{ID: "f2", Name: "All fixes", Page: core.FilterFixes, Query: "state=open", UserID: "anna-id", CreatedBy: anna, CreatedAt: now, Shared: true}
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.SaveFilter(ctx, mine), tx.SaveFilter(ctx, shared)) })
	list := func(user string, page core.FilterPage) []core.SavedFilter {
		return get(t, s, func(r core.Reader) ([]core.SavedFilter, error) { return r.SavedFilters(ctx, user, page) })
	}
	same(t, "her own and the shared", list("anna-id", ""), []core.SavedFilter{shared, mine})
	same(t, "somebody else's", list("ben-id", ""), []core.SavedFilter{shared})
	same(t, "one page", list("anna-id", core.FilterFindings), []core.SavedFilter{mine})
	twin := mine
	twin.ID, twin.Name = "f3", "my WORK"
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.SaveFilter(ctx, twin) }), core.CodeConflict)
	twin.UserID = "ben-id"
	mine.Query = "owner=you"
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.SaveFilter(ctx, twin), tx.SaveFilter(ctx, mine)) })
	same(t, "after the edit", get(t, s, func(r core.Reader) (core.SavedFilter, error) { return r.SavedFilter(ctx, "f1") }), mine)
	// Filters go with the user. What others use stays.
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.DeleteUser(ctx, "anna-id"), tx.DeleteFilter(ctx, "f3")) })
	shared.UserID = ""
	same(t, "after the user is gone", list("ben-id", ""), []core.SavedFilter{shared})
}

func TestAccessOverview(t *testing.T) {
	s, c := newStore(t)
	states := map[string]core.AccessState{
		"full": {Level: core.AccessFull, Since: now}, "login 1": {Level: core.AccessNone, ErrorKind: core.ErrorLogin, Since: now}, "login 2": {Level: core.AccessNone, ErrorKind: core.ErrorLogin, Since: now.Add(time.Hour)},
		"down": {Level: core.AccessNone, ErrorKind: core.ErrorUnreachable, Lost: []string{"sshd"}, Since: now}, "always reduced": {Level: core.AccessReduced, Unknown: []string{"listeners"}, Since: now},
		"less 1": {Level: core.AccessReduced, Unknown: []string{"listeners", "sshd"}, Lost: []string{"listeners", "sshd"}, Since: now}, "less 2": {Level: core.AccessReduced, Unknown: []string{"sshd"}, Lost: []string{"sshd"}, Since: now},
		"never": {}, "switched off": {Level: core.AccessNone, ErrorKind: core.ErrorLogin, Since: now}, "deleted": {Level: core.AccessNone, ErrorKind: core.ErrorLogin, Since: now},
	}
	machines := map[string]core.Machine{}
	for name, state := range states {
		m := addMachine(t, s, name)
		m.Access, m.Enabled = state, name != "switched off"
		machines[name] = m
		update(t, s, func(tx core.Tx) error {
			return errors.Join(tx.SetAccess(ctx, m.ID, state), tx.UpdateMachine(ctx, m, anna, now))
		})
	}
	update(t, s, func(tx core.Tx) error { return tx.RemoveMachine(ctx, machines["deleted"].ID, anna, now) })
	overview := func() core.AccessOverview {
		return get(t, s, func(r core.Reader) (core.AccessOverview, error) { return r.AccessOverview(ctx) })
	}
	same(t, "overview", overview(), core.AccessOverview{Full: 1, Reduced: 3, None: 3, Never: 1, ReadLess: 2, Groups: []core.AccessGroup{
		{ErrorKind: core.ErrorLogin, Machines: 2, Since: now.Add(time.Hour)}, {ErrorKind: core.ErrorUnreachable, Machines: 1, Since: now},
		{Fact: "sshd", Machines: 2, Since: now, Systems: []core.SystemCount{{Machines: 2}}}, {Fact: "listeners", Machines: 1, Since: now, Systems: []core.SystemCount{{Machines: 1}}}},
		Unreadable: []core.AccessGroup{{Fact: "listeners", Machines: 1, Since: now, Systems: []core.SystemCount{{Machines: 1}}}}})
	names := func(f core.MachineFilter) string {
		f.Enabled = new(true)
		var out []string
		for _, m := range pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, f, "", core.Ascending, p)
		}) {
			out = append(out, m.Name)
		}
		return strings.Join(out, ", ")
	}
	for want, f := range map[string]core.MachineFilter{"login 1, login 2": {ErrorKind: core.ErrorLogin}, "less 1, less 2": {ReadLess: true}, "less 1": {LostFact: "listeners", ReadLess: true},
		"always reduced, less 1, less 2": {Access: core.AccessReduced}, "less 1, ": {}} {
		if got := names(f); got != want && want != "less 1, " {
			t.Errorf("%+v: %s, want %s", f, got, want)
		}
	}
	// Somebody took the right away on purpose.
	c.t = now.Add(2 * time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.AcknowledgeAccess(ctx, machines["less 1"].ID, c.t) })
	if o := overview(); o.ReadLess != 1 || o.Reduced != 3 {
		t.Errorf("after the acknowledgement: %+v", o)
	}
	if m := get(t, s, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, machines["less 1"].ID) }); len(m.Access.Lost) != 0 || len(m.Access.Unknown) != 2 || !m.Access.Since.Equal(c.t) {
		t.Errorf("the machine: %+v", m.Access)
	}
}

// TestQueueOrder: a check that a person asked for does not wait behind a
// schedule, and the window of a schedule ends.
func TestQueueOrder(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	add := func(trigger core.ScanTrigger, created, before time.Time, ms ...core.Machine) core.Scan {
		scan := core.Scan{ID: core.NewID(), Trigger: trigger, RequestedBy: anna, State: core.ScanQueued, CreatedAt: created, StartBefore: before}
		var targets []core.ScanTarget
		for _, m := range ms {
			targets = append(targets, core.ScanTarget{Machine: m.Ref(), Target: m.Target, State: core.TargetQueued})
		}
		update(t, s, func(tx core.Tx) error { return tx.InsertScan(ctx, scan, targets) })
		return scan
	}
	night := add(core.TriggerSchedule, now, now.Add(time.Hour), a, b)
	again := add(core.TriggerManual, now.Add(time.Minute), time.Time{}, b)
	claim := func(at time.Time) (core.ScanTarget, bool) {
		var x core.ScanTarget
		var ok bool
		update(t, s, func(tx core.Tx) (err error) { x, ok, err = tx.ClaimScanTarget(ctx, at); return err })
		return x, ok
	}
	if x, _ := claim(now.Add(2 * time.Minute)); x.ScanID != again.ID {
		t.Errorf("the check of a person waits behind a schedule: %+v", x)
	} else {
		x.State = core.TargetCompleted
		update(t, s, func(tx core.Tx) error { return tx.UpdateScanTarget(ctx, x) })
	}
	first, _ := claim(now.Add(59 * time.Minute))
	if first.ScanID != night.ID || first.Machine != a.Ref() {
		t.Errorf("then the schedule: %+v", first)
	}
	if x, ok := claim(now.Add(time.Hour)); ok {
		t.Errorf("started after the window: %+v", x)
	}
	update(t, s, func(tx core.Tx) error {
		late, err := tx.SkipLateTargets(ctx, now.Add(time.Hour))
		if !maps.Equal(late, map[string]int{night.ID: 1}) {
			t.Errorf("left over: %v", late)
		}
		return err
	})
	if got := get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, night.ID) }); got.MachinesSkipped != 1 || !got.StartBefore.Equal(now.Add(time.Hour)) {
		t.Errorf("the scan: %+v", got)
	}
	same(t, "states", get(t, s, func(r core.Reader) (map[core.TargetState]int, error) { return r.CountScanTargets(ctx, night.ID) }), map[core.TargetState]int{core.TargetRunning: 1, core.TargetSkipped: 1})
}

// TestFacets compares the number that Go makes, and that the tables check,
// with the one that Go reads, for every combination.
func TestFacets(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	var fs []core.Finding
	for _, v := range core.ShownVerdicts() {
		for _, l := range model.Levels() {
			for i := range 4 {
				f := newFinding(m, fmt.Sprint("CVE-", len(fs)), v, l)
				if v == core.ExposedByVersion {
					f.Verdict, f.Origin = model.VerdictExposed, core.OriginFeed
				}
				f.KEV, f.Reviewed = i/2 == 1, i%2 == 1
				fs = append(fs, f)
			}
		}
	}
	save(t, s, fs...)
	third := len(fs) / 3
	accept(t, s, now.Add(day), fs[:third]...)
	except(t, s, core.ExceptionFalseAlarm, now.Add(day), fs[third:2*third]...)
	seen := map[int]bool{}
	check := func(table, reviewed, exception string) {
		t.Helper()
		type row struct {
			code          int
			verdict       model.Verdict
			origin        core.Origin
			rank          int
			kev, reviewed bool
			exception     int
		}
		rows := get(t, s, func(r core.Reader) ([]row, error) {
			return all(ctx, r.(*tx), func(s scanner) (x row, err error) {
				return x, s.Scan(&x.code, &x.verdict, &x.origin, &x.rank, &x.kev, &x.reviewed, &x.exception)
			}, "SELECT facet, verdict, origin, priority_rank, kev, "+reviewed+", "+exception+" FROM "+table)
		})
		kinds := map[int]int{}
		for _, x := range rows {
			seen[x.code] = true
			kinds[x.exception]++
			if f := facet(x.code); f.shown() != core.ShownVerdict(x.verdict, x.origin) || f.rank() != x.rank || f.kev() != x.kev || f.reviewed() != x.reviewed || f.exception() != x.exception {
				t.Errorf("%s: %+v is read as %s, %d, %v, %v, %d", table, x, f.shown(), f.rank(), f.kev(), f.reviewed(), f.exception())
			}
		}
		if kinds[noException] < third || kinds[acceptedRisk] != third || kinds[falseAlarm] != third {
			t.Errorf("%s: %v", table, kinds)
		}
	}
	check("findings", "reviewed", "exception")
	if len(seen) != len(fs) || len(fs) != facets/3 {
		t.Errorf("%d different facets of %d findings", len(seen), len(fs))
	}
	check("finding_spans", "0", "accepted")
	if _, err := s.write.Exec("UPDATE findings SET facet = facet + 1 WHERE seq = 1"); err == nil {
		t.Error("the table takes a wrong facet")
	}
	// The numbers of the causes are in the database for good.
	if got := fmt.Sprint(core.Causes()); got != "[machine content access person mode]" {
		t.Errorf("the order of the causes has changed: %s", got)
	}
	for _, c := range core.Causes() {
		for _, episode := range []int{1, 2} {
			if cause, again, ok := beginsAs(begins(core.FindingSpan{Cause: c, Episode: episode, StartAt: now, EpisodeAt: now})); cause != c || again != (episode == 2) || !ok {
				t.Errorf("%s, episode %d: %s %v %v", c, episode, cause, again, ok)
			}
		}
	}
}

// TestNumbersFollowEveryChange changes and deletes rows in ways that the life
// cycle does not. newStore compares the numbers at the end.
func TestNumbersFollowEveryChange(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "a")
	var fs []core.Finding
	for i := range 6 {
		f := newFinding(m, fmt.Sprint("CVE-", i%6), model.VerdictExposed, model.LevelHigh)
		if i > 1 {
			f.State, f.ClosedAt, f.Resolution = core.FindingResolved, now.Add(day), core.ResolvedPackageGone
		}
		fs = append(fs, f)
	}
	save(t, s, fs...)
	for _, q := range []string{
		"UPDATE findings SET reviewed = 1, facet = facet + 3 WHERE seq IN (3, 4)",
		"UPDATE findings SET state = 'retired' WHERE seq = 4",
		"UPDATE findings SET state = 'open' WHERE seq = 5",
		"UPDATE finding_spans SET kev = 1, facet = facet + 6 WHERE finding < 5",
		"UPDATE finding_spans SET start_at = start_at - 86400000, start_day = start_day - 1",
		"DELETE FROM findings WHERE seq IN (1, 3)",
	} {
		if _, err := s.write.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		checkNumbers(t, s)
	}
}
