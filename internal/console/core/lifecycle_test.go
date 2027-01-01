package core

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

var (
	t0      = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	t1      = time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	machine = Machine{ID: "m1", Name: "web-01", Kind: AccessSSH, Importance: ImportanceNormal, Internet: ReachUnknown, Owner: "web team"}
)

const (
	det   = "CVE-2024-6387"
	oldID = "1111111111111111111111111111111111111111111111111111111111111111"
	newID = "2222222222222222222222222222222222222222222222222222222222222222"
)

// stored makes a finding as an earlier scan left it.
func stored(state FindingState, v model.Verdict, prio model.Level) Finding {
	f := Finding{
		ID: "f1", Machine: machine.Ref(), DetectionID: det, Title: "old title", State: state,
		Verdict: v, Origin: OriginDetection, Basis: model.BasisConditionMet, Severity: model.LevelHigh, Priority: prio,
		Tier: model.TierT3, Package: "openssh-server", InstalledVersion: "1.0", FixedVersion: "1.5",
		FirstSeenAt: t0, OpenedAt: t0, LastSeenAt: t0, LastScanID: "s0", DetectionSHA256: oldID, Work: Work{State: WorkNone},
	}
	switch state {
	case FindingResolved:
		f.ClosedAt, f.Resolution = t0.Add(time.Hour), ResolvedFixedVersion
	case FindingRetired:
		f.ClosedAt = t0.Add(time.Hour)
	}
	return f
}

// result makes a scanner result.
func result(v model.Verdict, prio model.Level, installed string) *model.Finding {
	f := &model.Finding{
		ID: det, Title: "new title", Verdict: v, Basis: model.BasisConditionMet,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: prio, Tier: model.TierT3,
		Package: "openssh-server", InstalledVersion: installed, FixedVersion: "1.5",
		MatchedRow: &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", Fixed: "1.5", Status: model.StatusFixed},
	}
	switch v {
	case model.VerdictNotApplicable:
		f.Basis, f.Package, f.InstalledVersion, f.MatchedRow = model.BasisNotInstalled, "", "", nil
	case model.VerdictNotAffected:
		f.Basis = model.BasisVersion
	case model.VerdictAffectedExposureUnknown:
		f.MissingFacts = []string{"sshd"}
	case model.VerdictVersionUnknown:
		f.MatchedRow, f.FixedVersion = nil, ""
	}
	return f
}

func evaluated(f *model.Finding) []DetectionResult {
	return []DetectionResult{{DetectionID: det, Finding: f}}
}

// stamp is a scan with these detections in the content. The machine had a
// good scan before that evaluated det in the same version.
func stamp(inContent ...string) ScanStamp {
	return ScanStamp{
		ScanID: "s1", At: t1, ContentVersion: 42, Compare: vercmp.Compare,
		Content: func(id string) (ContentEntry, bool) {
			return ContentEntry{SHA256: oldID}, slices.Contains(inContent, id)
		},
		Previous: &GoodScan{ScanID: "s0", At: t0, ContentVersion: 41, Evaluated: DetectionSet{det: ShortDigest(oldID)}},
	}
}

func kinds(events []FindingEvent) string {
	s := ""
	for i, e := range events {
		if i > 0 {
			s += ","
		}
		s += string(e.Kind)
	}
	return s
}

// covered puts a finding under an exception that began at t0.
func covered(f Finding, kind ExceptionKind, until time.Time) Finding {
	Exception{ID: "x1", Kind: kind, ExpiresAt: until}.Cover(&f, t0)
	return f
}

// TestLifeCycle has at least one case for every row of the table in
// CONSOLE.md section 8, for every state a finding can be in.
func TestLifeCycle(t *testing.T) {
	accepted := func(f Finding) Finding { return covered(f, ExceptionAcceptedRisk, t1.Add(24*time.Hour)) }
	expired := func(f Finding) Finding { return covered(f, ExceptionAcceptedRisk, t1.Add(-24*time.Hour)) }
	unchecked := func(f Finding) Finding {
		f.NotChecked, f.NotCheckedReason = true, "connection lost"
		return f
	}
	exposed, unknown, notExposed := model.VerdictExposed, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed
	high, medium, critical := model.LevelHigh, model.LevelMedium, model.LevelCritical

	type want struct {
		none       bool // nothing changes
		state      FindingState
		verdict    model.Verdict
		events     string
		left       EndReason
		resolution Resolution
		reopened   int
		notChecked bool
		reason     string // NotCheckedReason
		result     bool   // the stored scanner result is replaced
	}
	for _, tc := range []struct {
		row     int
		name    string
		current *Finding
		state   TargetState
		results []DetectionResult
		content []string
		want    want
	}{
		// Row 1: the machine failed or was cancelled.
		{1, "failed machine, open finding", new(stored(FindingOpen, exposed, high)), TargetFailed, nil, nil, want{none: true}},
		{1, "failed machine with results that must not count", new(stored(FindingOpen, exposed, high)), TargetFailed,
			evaluated(result(model.VerdictNotAffected, high, "2.0")), []string{det}, want{none: true}},
		{1, "cancelled machine", new(stored(FindingOpen, exposed, high)), TargetCancelled, nil, nil, want{none: true}},
		{1, "interrupted machine", new(stored(FindingOpen, exposed, high)), TargetInterrupted, nil, nil, want{none: true}},
		{1, "machine that the window left over", new(stored(FindingOpen, exposed, high)), TargetSkipped, nil, nil, want{none: true}},
		{1, "failed machine, detection left the content", new(stored(FindingOpen, exposed, high)), TargetFailed, nil, []string{}, want{none: true}},
		{1, "failed machine, no finding yet", nil, TargetFailed, evaluated(result(exposed, high, "1.0")), []string{det}, want{none: true}},
		{1, "failed machine, exception that ran out", new(expired(stored(FindingOpen, exposed, high))), TargetFailed, nil, nil, want{none: true}},

		// Row 2: listed verdict, no finding yet.
		{2, "new exposed", nil, TargetCompleted, evaluated(result(exposed, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "opened", result: true}},
		{2, "new affected, exposure unknown", nil, TargetCompleted, evaluated(result(unknown, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: unknown, events: "opened", result: true}},
		{2, "new affected, not exposed", nil, TargetCompleted, evaluated(result(notExposed, medium, "1.0")), []string{det},
			want{state: FindingOpen, verdict: notExposed, events: "opened", result: true}},
		{2, "new version unknown", nil, TargetCompleted, evaluated(result(model.VerdictVersionUnknown, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: model.VerdictVersionUnknown, events: "opened", result: true}},
		{2, "new potential", nil, TargetCompleted, evaluated(result(model.VerdictPotential, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: model.VerdictPotential, events: "opened", result: true}},
		{2, "not affected and no finding", nil, TargetCompleted, evaluated(result(model.VerdictNotAffected, high, "2.0")), []string{det}, want{none: true}},
		{2, "not applicable and no finding", nil, TargetCompleted, evaluated(result(model.VerdictNotApplicable, high, "")), []string{det}, want{none: true}},
		{2, "failed detection and no finding", nil, TargetCompleted, []DetectionResult{{DetectionID: det, Reason: "cost limit"}}, []string{det}, want{none: true}},

		// Row 3: listed verdict, finding is open.
		{3, "same answer", new(stored(FindingOpen, exposed, high)), TargetCompleted, evaluated(result(exposed, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, result: true}},
		{3, "same answer clears the not-checked mark", new(unchecked(stored(FindingOpen, exposed, high))), TargetCompleted,
			evaluated(result(exposed, high, "1.0")), []string{det}, want{state: FindingOpen, verdict: exposed, result: true}},
		{3, "verdict changed", new(stored(FindingOpen, exposed, high)), TargetCompleted, evaluated(result(unknown, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: unknown, events: "changed", result: true}},
		{3, "version changed", new(stored(FindingOpen, exposed, high)), TargetCompleted, evaluated(result(exposed, high, "1.1")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed", result: true}},
		{3, "priority changed", new(stored(FindingOpen, exposed, high)), TargetCompleted, evaluated(result(exposed, critical, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed", result: true}},

		// Row 3 with an exception: it stays, unless the verdict got worse.
		{3, "accepted, same answer", new(accepted(stored(FindingOpen, notExposed, high))), TargetCompleted, evaluated(result(notExposed, high, "1.0")), []string{det},
			want{state: FindingAccepted, verdict: notExposed, result: true}},
		{3, "accepted, better answer", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted, evaluated(result(notExposed, medium, "1.0")), []string{det},
			want{state: FindingAccepted, verdict: notExposed, events: "changed", result: true}},
		{3, "accepted, new version only", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted, evaluated(result(exposed, high, "1.1")), []string{det},
			want{state: FindingAccepted, verdict: exposed, events: "changed", result: true}},
		{3, "accepted, now exposed", new(accepted(stored(FindingOpen, notExposed, high))), TargetCompleted, evaluated(result(exposed, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed,acceptance_ended", left: EndWorse, result: true}},
		{3, "accepted, now potential", new(accepted(stored(FindingOpen, model.VerdictVersionUnknown, high))), TargetCompleted,
			evaluated(result(model.VerdictPotential, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: model.VerdictPotential, events: "changed,acceptance_ended", left: EndWorse, result: true}},
		{3, "accepted, higher priority", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted, evaluated(result(exposed, critical, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed,acceptance_ended", left: EndWorse, result: true}},
		{3, "exception ran out before the scan, same answer", new(expired(stored(FindingOpen, notExposed, high))), TargetCompleted,
			evaluated(result(notExposed, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: notExposed, events: "acceptance_ended", left: EndExpired, result: true}},
		{3, "exception ran out before the scan, now worse", new(expired(stored(FindingOpen, notExposed, high))), TargetCompleted,
			evaluated(result(exposed, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "acceptance_ended,changed", left: EndExpired, result: true}},

		// Row 4: listed verdict, finding was resolved or retired.
		{4, "resolved comes back", new(stored(FindingResolved, exposed, high)), TargetCompleted, evaluated(result(exposed, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: exposed, events: "reopened", reopened: 1, result: true}},
		{4, "retired comes back", new(stored(FindingRetired, exposed, high)), TargetCompleted, evaluated(result(unknown, high, "1.0")), []string{det},
			want{state: FindingOpen, verdict: unknown, events: "reopened", reopened: 1, result: true}},

		// Row 5: evaluated, not_affected or not_applicable.
		{5, "fixed version installed", new(stored(FindingOpen, exposed, high)), TargetCompleted, evaluated(result(model.VerdictNotAffected, high, "1.5")), []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedFixedVersion}},
		{5, "package gone", new(stored(FindingOpen, exposed, high)), TargetCompleted, evaluated(result(model.VerdictNotApplicable, high, "")), []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedPackageGone}},
		{5, "accepted finding is fixed", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted,
			evaluated(result(model.VerdictNotAffected, high, "1.5")), []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved,acceptance_ended", left: EndClosed, resolution: ResolvedFixedVersion}},
		{5, "exception ran out, then fixed", new(expired(stored(FindingOpen, exposed, high))), TargetCompleted,
			evaluated(result(model.VerdictNotAffected, high, "1.5")), []string{det},
			want{state: FindingResolved, verdict: exposed, events: "acceptance_ended,resolved", left: EndExpired, resolution: ResolvedFixedVersion}},
		{5, "retired finding is evaluated again and fixed", new(stored(FindingRetired, exposed, high)), TargetCompleted,
			evaluated(result(model.VerdictNotAffected, high, "1.5")), []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedFixedVersion}},
		{5, "resolved stays resolved with its first reason", new(stored(FindingResolved, exposed, high)), TargetCompleted,
			evaluated(result(model.VerdictNotApplicable, high, "")), []string{det}, want{none: true}},
		{5, "resolved, not checked before and checked now", new(unchecked(stored(FindingResolved, exposed, high))), TargetCompleted,
			evaluated(result(model.VerdictNotApplicable, high, "")), []string{det},
			want{state: FindingResolved, verdict: exposed, resolution: ResolvedFixedVersion}},

		// Row 6: in the content and not evaluated here.
		{6, "evaluation failed", new(stored(FindingOpen, exposed, high)), TargetCompleted, []DetectionResult{{DetectionID: det, Reason: "cost limit"}}, []string{det},
			want{state: FindingOpen, verdict: exposed, notChecked: true, reason: "cost limit"}},
		{6, "skipped at load, so the scan has no result", new(stored(FindingOpen, exposed, high)), TargetCompleted, nil, []string{det},
			want{state: FindingOpen, verdict: exposed, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "accepted finding, not evaluated", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted, nil, []string{det},
			want{state: FindingAccepted, verdict: exposed, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "resolved finding, not evaluated", new(stored(FindingResolved, exposed, high)), TargetCompleted, nil, []string{det},
			want{state: FindingResolved, verdict: exposed, resolution: ResolvedFixedVersion, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "retired finding, back in the content and not evaluated", new(stored(FindingRetired, exposed, high)), TargetCompleted, nil, []string{det},
			want{state: FindingRetired, verdict: exposed, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "marked before with the same reason", new(unchecked(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Reason: "connection lost"}}, []string{det}, want{none: true}},
		{6, "marked before, and the exception ran out", new(unchecked(expired(stored(FindingOpen, exposed, high)))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Reason: "connection lost"}}, []string{det},
			want{state: FindingOpen, verdict: exposed, notChecked: true, reason: "connection lost", events: "acceptance_ended", left: EndExpired}},

		// Row 7: no longer in the content.
		{7, "open finding", new(stored(FindingOpen, exposed, high)), TargetCompleted, nil, []string{"CVE-1"},
			want{state: FindingRetired, verdict: exposed, events: "retired"}},
		{7, "accepted finding", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted, nil, []string{"CVE-1"},
			want{state: FindingRetired, verdict: exposed, events: "retired,acceptance_ended", left: EndClosed}},
		{7, "marked as not checked before", new(unchecked(stored(FindingOpen, exposed, high))), TargetCompleted, nil, []string{"CVE-1"},
			want{state: FindingRetired, verdict: exposed, events: "retired"}},
		{7, "resolved finding stays resolved", new(stored(FindingResolved, exposed, high)), TargetCompleted, nil, []string{"CVE-1"}, want{none: true}},
		{7, "retired finding stays retired", new(stored(FindingRetired, exposed, high)), TargetCompleted, nil, []string{"CVE-1"}, want{none: true}},

		// The machine was deleted meanwhile: nothing comes back to life.
		{0, "finding of a deleted machine", new(stored(FindingRemoved, exposed, high)), TargetCompleted, evaluated(result(exposed, high, "1.0")), []string{det}, want{none: true}},
	} {
		t.Run(fmt.Sprintf("row %d %s", tc.row, tc.name), func(t *testing.T) {
			current := map[string]Finding{}
			if tc.current != nil {
				current[det] = *tc.current
			}
			got := ApplyScan(machine, current, MachineResult{State: tc.state, Results: tc.results}, stamp(tc.content...), func() string { return "new" })
			if tc.want.none {
				if len(got) != 0 {
					t.Fatalf("want no change, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one change, got %d", len(got))
			}
			c, f := got[0], got[0].Finding
			if f.StatusAt(t1) != tc.want.state {
				t.Errorf("state %q, want %q", f.StatusAt(t1), tc.want.state)
			}
			if f.State == FindingAccepted {
				t.Error("accepted must never be a stored state")
			}
			if f.Verdict != tc.want.verdict {
				t.Errorf("verdict %q, want %q", f.Verdict, tc.want.verdict)
			}
			if k := kinds(c.Events); k != tc.want.events {
				t.Errorf("events %q, want %q", k, tc.want.events)
			}
			left := EndReason("")
			if c.Left != nil {
				left = c.Left.Reason
				if c.Left.ExceptionID != "x1" || f.ExceptionID != "" || f.ExceptionKind != "" || !f.AcceptedUntil.IsZero() || !f.AcceptedSince.IsZero() {
					t.Errorf("the finding left %+v and still says it is covered: %+v", c.Left, f)
				}
			} else if tc.current != nil && f.ExceptionID != tc.current.ExceptionID {
				t.Error("the exception went without a word")
			}
			if left != tc.want.left {
				t.Errorf("left the exception because of %q, want %q", left, tc.want.left)
			}
			if f.Resolution != tc.want.resolution {
				t.Errorf("resolution %q, want %q", f.Resolution, tc.want.resolution)
			}
			if (f.State == FindingOpen) != f.ClosedAt.IsZero() {
				t.Errorf("state %q with closed at %v", f.State, f.ClosedAt)
			}
			if tc.current != nil && tc.current.State != FindingOpen && f.State != FindingOpen && !f.ClosedAt.Equal(tc.current.ClosedAt) {
				t.Error("a closed finding was closed a second time")
			}
			if f.Reopened != tc.want.reopened {
				t.Errorf("reopened %d times, want %d", f.Reopened, tc.want.reopened)
			}
			opened := t0
			if tc.current == nil || tc.want.reopened > 0 {
				opened = t1
			}
			if !f.OpenedAt.Equal(opened) {
				t.Errorf("the episode began at %v, want %v", f.OpenedAt, opened)
			}
			if f.NotChecked != tc.want.notChecked || f.NotCheckedReason != tc.want.reason {
				t.Errorf("not checked %v %q, want %v %q", f.NotChecked, f.NotCheckedReason, tc.want.notChecked, tc.want.reason)
			}
			if (c.Result != nil) != tc.want.result {
				t.Errorf("result replaced: %v, want %v", c.Result != nil, tc.want.result)
			}
			if c.New != (tc.current == nil) {
				t.Errorf("new is %v", c.New)
			}
			if tc.current == nil {
				if f.ID != "new" || f.FirstSeenAt != t1 || f.Machine != machine.Ref() || f.DetectionID != det || f.Owner != machine.Owner || f.Work.State != WorkNone {
					t.Errorf("new finding is incomplete: %+v", f)
				}
			} else if f.FirstSeenAt != t0 {
				t.Error("first seen must stay")
			}
			if tc.want.result && (f.LastSeenAt != t1 || f.LastScanID != "s1" || f.Title != "new title") {
				t.Errorf("a listed result must update the row: %+v", f)
			}
			if tc.want.notChecked && (f.LastSeenAt != t0 || f.LastScanID != "s0") {
				t.Error("a detection that was not evaluated must leave last seen and last scan alone")
			}
			last := time.Time{}
			for _, e := range c.Events {
				if e.Reason == string(EndExpired) {
					if !e.At.Equal(tc.current.AcceptedUntil) || e.Cause != CausePerson || e.ScanID != "" {
						t.Errorf("the end of an exception that ran out: %+v", e)
					}
				} else if e.ScanID != "s1" || e.At != t1 || e.ContentVersion != 42 {
					t.Errorf("event without its context: %+v", e)
				}
				if e.FindingID != f.ID || !slices.Contains(Causes(), e.Cause) || !slices.Contains(EventKinds(), e.Kind) {
					t.Errorf("event without its finding, cause or kind: %+v", e)
				}
				if e.At.Before(last) {
					t.Errorf("events are out of order: %+v", c.Events)
				}
				last = e.At
				if (e.Before == nil) != (e.Kind == EventOpened) {
					t.Errorf("event %s: before is %v", e.Kind, e.Before)
				}
			}
		})
	}
}

// TestOnlySeen: the quick way of the store is only for a scan that says the
// same again.
func TestOnlySeen(t *testing.T) {
	first := ApplyScan(machine, nil, MachineResult{State: TargetCompleted, Results: evaluated(result(model.VerdictExposed, model.LevelHigh, "1.0"))}, stamp(det), NewID)
	if len(first) != 1 || first[0].OnlySeen {
		t.Fatalf("a new finding: %+v", first)
	}
	for name, tc := range map[string]struct {
		cur  func(*Finding)
		f    func(*model.Finding)
		want bool
	}{
		"the same":              {nil, nil, true},
		"another title":         {nil, func(f *model.Finding) { f.Title = "x" }, false},
		"now reviewed":          {nil, func(f *model.Finding) { f.Reviewed = true }, false},
		"another version":       {nil, func(f *model.Finding) { f.InstalledVersion = "1.1" }, false},
		"other missing facts":   {nil, func(f *model.Finding) { f.MissingFacts = []string{"sshd"} }, false},
		"not checked before":    {func(f *Finding) { f.NotChecked = true }, nil, false},
		"reported as fixed":     {func(f *Finding) { f.Work.State = WorkReportedFixed }, nil, false},
		"exception has run out": {func(f *Finding) { *f = covered(*f, ExceptionAcceptedRisk, t1) }, nil, false},
	} {
		cur, f := first[0].Finding, result(model.VerdictExposed, model.LevelHigh, "1.0")
		if tc.cur != nil {
			tc.cur(&cur)
		}
		if tc.f != nil {
			tc.f(f)
		}
		s := stamp(det)
		s.At, s.ScanID = t1.Add(time.Hour), "s2"
		got := ApplyScan(machine, map[string]Finding{det: cur}, MachineResult{State: TargetCompleted, Results: evaluated(f)}, s, NewID)
		if len(got) != 1 || got[0].OnlySeen != tc.want || got[0].Finding.LastScanID != "s2" || got[0].Result == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestCauses: the history says whether the machine, the content, the access
// or the mode of the scan is behind a change.
func TestCauses(t *testing.T) {
	exposed, unknown, notExposed := model.VerdictExposed, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed
	high, critical := model.LevelHigh, model.LevelCritical
	type scan struct {
		current *Finding
		f       *model.Finding
		// changed: the content has another version of the detection.
		changed bool
		// unreadable now and before are facts that could not be read.
		now, before []string
		previous    func(*GoodScan) *GoodScan
		strict      bool
	}
	blind := func(f Finding) *Finding { f.MissingFacts = []string{"sshd"}; return &f }
	for name, tc := range map[string]struct {
		scan
		want   Cause
		reason string
	}{
		"new, evaluated before and not there": {scan{f: result(exposed, high, "1.0")}, CauseMachine, ""},
		"new, detection was not in the content": {scan{f: result(exposed, high, "1.0"),
			previous: func(g *GoodScan) *GoodScan { g.Evaluated = DetectionSet{"CVE-1": "x"}; return g }}, CauseContent, ""},
		"new, detection has changed since":        {scan{f: result(exposed, high, "1.0"), changed: true}, CauseContent, ""},
		"new, first good scan of the machine":     {scan{f: result(exposed, high, "1.0"), previous: func(*GoodScan) *GoodScan { return nil }}, CauseMachine, ReasonFirstScan},
		"changed, other version":                  {scan{current: new(stored(FindingOpen, exposed, high)), f: result(exposed, high, "1.1")}, CauseMachine, ""},
		"changed, other version and detection":    {scan{current: new(stored(FindingOpen, exposed, high)), f: result(exposed, critical, "1.1"), changed: true}, CauseMachine, ""},
		"changed, other detection":                {scan{current: new(stored(FindingOpen, exposed, high)), f: result(exposed, critical, "1.0"), changed: true}, CauseContent, ""},
		"changed, a setting":                      {scan{current: new(stored(FindingOpen, exposed, high)), f: result(notExposed, high, "1.0")}, CauseMachine, ""},
		"changed, the fact can no longer be read": {scan{current: new(stored(FindingOpen, exposed, high)), f: result(unknown, high, "1.0"), now: []string{"sshd"}}, CauseAccess, ""},
		"changed, the fact can be read again":     {scan{current: blind(stored(FindingOpen, unknown, high)), f: result(exposed, high, "1.0"), before: []string{"sshd"}}, CauseAccess, ""},
		// The condition failed on a key that the file did not have. The file
		// could be read all the time, so an edit of it is a change of the
		// machine.
		"changed, a key was added to a readable file":     {scan{current: blind(stored(FindingOpen, unknown, high)), f: result(notExposed, high, "1.0")}, CauseMachine, ""},
		"changed, a key was taken out of a readable file": {scan{current: new(stored(FindingOpen, exposed, high)), f: result(unknown, high, "1.0"), now: []string{"nginx"}}, CauseMachine, ""},
		"changed, still blind, higher priority": {scan{current: blind(stored(FindingOpen, unknown, high)), f: result(unknown, critical, "1.0"),
			now: []string{"sshd"}, before: []string{"sshd"}}, CauseMachine, ""},
		"changed, only the priority in a strict scan": {scan{current: new(stored(FindingOpen, notExposed, high)), f: result(notExposed, critical, "1.0"), strict: true}, CauseMode, ""},
		"changed, only the priority in the same mode": {scan{current: new(stored(FindingOpen, notExposed, high)), f: result(notExposed, critical, "1.0")}, CauseMachine, ""},
		"changed, verdict in a strict scan":           {scan{current: new(stored(FindingOpen, notExposed, high)), f: result(exposed, critical, "1.0"), strict: true}, CauseMachine, ""},
		"resolved, fixed version":                     {scan{current: new(stored(FindingOpen, exposed, high)), f: result(model.VerdictNotAffected, high, "1.5")}, CauseMachine, "fixed_version"},
		"resolved, package gone":                      {scan{current: new(stored(FindingOpen, exposed, high)), f: result(model.VerdictNotApplicable, high, "")}, CauseMachine, "package_gone"},
		"resolved, the vendor corrected the row":      {scan{current: new(stored(FindingOpen, exposed, high)), f: result(model.VerdictNotAffected, high, "1.0"), changed: true}, CauseContent, "not_affected"},
		"reopened, older version":                     {scan{current: new(stored(FindingResolved, exposed, high)), f: result(exposed, high, "0.9")}, CauseMachine, ""},
		"reopened, other detection":                   {scan{current: new(stored(FindingResolved, exposed, high)), f: result(exposed, high, "1.0"), changed: true}, CauseContent, ""},
		"retired":                                     {scan{current: new(stored(FindingOpen, exposed, high))}, CauseContent, ""},
	} {
		s := stamp(det)
		s.Strict = tc.strict
		if tc.changed {
			s.Content = func(id string) (ContentEntry, bool) { return ContentEntry{SHA256: newID}, id == det }
		}
		s.Previous.Unknown = tc.before
		if tc.previous != nil {
			s.Previous = tc.previous(s.Previous)
		}
		res := MachineResult{State: TargetCompleted, Report: &model.TargetReport{}}
		for _, u := range tc.now {
			res.Report.Unknown = append(res.Report.Unknown, model.UnknownFact{Path: u, Reason: "permission denied"})
		}
		if tc.f != nil {
			res.Results = evaluated(tc.f)
		} else {
			s.Content = func(string) (ContentEntry, bool) { return ContentEntry{}, false }
		}
		current := map[string]Finding{}
		if tc.current != nil {
			current[det] = *tc.current
		}
		got := ApplyScan(machine, current, res, s, NewID)
		if len(got) != 1 || len(got[0].Events) != 1 {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		if e := got[0].Events[0]; e.Cause != tc.want || e.Reason != tc.reason {
			t.Errorf("%s: %s because of %q with reason %q, want %q and %q", name, e.Kind, e.Cause, e.Reason, tc.want, tc.reason)
		}
		if tc.changed && got[0].Finding.DetectionSHA256 != newID {
			t.Errorf("%s: the finding keeps the digest of the old detection", name)
		}
	}
}

// TestExceptionInAScan covers what the table of the life cycle does not: a
// false alarm, and what an exception does to the target date.
func TestExceptionInAScan(t *testing.T) {
	exposed, high := model.VerdictExposed, model.LevelHigh
	until := t1.Add(30 * 24 * time.Hour)
	changed := stamp(det)
	changed.Content = func(string) (ContentEntry, bool) { return ContentEntry{SHA256: newID}, true }
	for name, tc := range map[string]struct {
		kind  ExceptionKind
		stamp ScanStamp
		f     *model.Finding
		left  EndReason
		kinds string
	}{
		"false alarm, same detection":     {ExceptionFalseAlarm, stamp(det), result(exposed, high, "1.0"), "", ""},
		"false alarm, other detection":    {ExceptionFalseAlarm, changed, result(exposed, high, "1.0"), EndDetectionChanged, "acceptance_ended"},
		"accepted risk, other detection":  {ExceptionAcceptedRisk, changed, result(exposed, high, "1.0"), "", ""},
		"false alarm that is worse now":   {ExceptionFalseAlarm, stamp(det), result(exposed, model.LevelCritical, "1.0"), EndWorse, "changed,acceptance_ended"},
		"false alarm, detection and rank": {ExceptionFalseAlarm, changed, result(exposed, model.LevelCritical, "1.0"), EndDetectionChanged, "changed,acceptance_ended"},
	} {
		cur := covered(stored(FindingOpen, exposed, high), tc.kind, until)
		cur.DueAt, cur.DueRule, cur.DueDays = t0.Add(30*24*time.Hour), "High", 30
		tc.stamp.Policy = &TargetPolicy{Rules: SuggestedTargets(), ValidFrom: t0}
		got := ApplyScan(machine, map[string]Finding{det: cur}, MachineResult{State: TargetCompleted, Results: evaluated(tc.f)}, tc.stamp, NewID)
		if len(got) != 1 {
			t.Fatalf("%s: %d changes", name, len(got))
		}
		c := got[0]
		left := EndReason("")
		if c.Left != nil {
			left = c.Left.Reason
		}
		if left != tc.left || kinds(c.Events) != tc.kinds {
			t.Errorf("%s: left %q with events %q, want %q and %q", name, left, kinds(c.Events), tc.left, tc.kinds)
		}
		if tc.left == EndDetectionChanged && tc.f.Priority == high {
			if e := c.Events[0]; e.Cause != CauseContent {
				t.Errorf("%s: the cause is %q", name, e.Cause)
			}
			// 24 days under the exception do not count.
			if want := cur.DueAt.Add(t1.Sub(t0)); !c.Finding.DueAt.Equal(want) {
				t.Errorf("%s: due at %v, want %v", name, c.Finding.DueAt, want)
			}
		}
	}
}

// TestWorkInAScan: only a scan closes a finding, and it says when a reported
// fix was none.
func TestWorkInAScan(t *testing.T) {
	exposed, high := model.VerdictExposed, model.LevelHigh
	with := func(state FindingState, w WorkState, at time.Time) map[string]Finding {
		f := stored(state, exposed, high)
		f.Work = Work{State: w, StateAt: at, Owner: "db team", Note: "n", TicketURL: "https://example.com/1", DueAt: t1}
		f.DueAt, f.DueRule = t1, DueByPerson
		return map[string]Finding{det: f}
	}
	s := stamp(det)
	s.ReadAt = t1.Add(-10 * time.Minute)
	s.Policy = &TargetPolicy{Rules: SuggestedTargets(), ValidFrom: t0}
	run := func(current map[string]Finding, f *model.Finding) FindingChange {
		t.Helper()
		got := ApplyScan(machine, current, MachineResult{State: TargetCompleted, Results: evaluated(f)}, s, NewID)
		if len(got) != 1 {
			t.Fatalf("%d changes", len(got))
		}
		return got[0]
	}
	c := run(with(FindingOpen, WorkReportedFixed, t0), result(exposed, high, "1.0"))
	if c.Finding.State != FindingOpen || c.Finding.Work.State != WorkInProgress || kinds(c.Events) != "not_fixed" ||
		c.Events[0].WorkBefore.State != WorkReportedFixed || c.Events[0].WorkAfter.State != WorkInProgress {
		t.Errorf("reported as fixed and still there: %+v", c)
	}
	if c.Finding.Work.Owner != "db team" || !c.Finding.DueAt.Equal(t1) || c.Finding.DueRule != DueByPerson {
		t.Errorf("a scan changed what a person set: %+v", c.Finding)
	}
	// Reported while the machine was being read: this scan cannot know.
	c = run(with(FindingOpen, WorkReportedFixed, s.ReadAt.Add(time.Minute)), result(exposed, high, "1.0"))
	if c.Finding.Work.State != WorkReportedFixed || len(c.Events) != 0 {
		t.Errorf("reported during the scan: %+v", c)
	}
	c = run(with(FindingOpen, WorkInProgress, t0), result(exposed, high, "1.0"))
	if c.Finding.Work.State != WorkInProgress || len(c.Events) != 0 {
		t.Errorf("in progress and still there: %+v", c)
	}
	c = run(with(FindingOpen, WorkReportedFixed, t0), result(model.VerdictNotAffected, high, "1.5"))
	if c.Finding.State != FindingResolved || c.Finding.Work.State != WorkNone || c.Finding.Work.Owner != "db team" {
		t.Errorf("reported as fixed and gone: %+v", c.Finding)
	}
	// A new episode has a target of its own. The date of the old one is over.
	c = run(with(FindingResolved, WorkNone, time.Time{}), result(exposed, high, "1.0"))
	if f := c.Finding; f.DueRule != "High" || !f.DueAt.Equal(t1.Add(30*24*time.Hour)) || !f.Work.DueAt.IsZero() || f.Work.Note != "n" {
		t.Errorf("a finding that came back: %+v", f)
	}
}

// TestApplyScanManyFindings checks that the findings of one machine do not
// influence each other and that the order is stable.
func TestApplyScanManyFindings(t *testing.T) {
	current := map[string]Finding{}
	for i, id := range []string{"CVE-A", "CVE-B", "CVE-C", "CVE-D"} {
		f := stored(FindingOpen, model.VerdictExposed, model.LevelHigh)
		f.ID, f.DetectionID = fmt.Sprint("f", i), id
		current[id] = f
	}
	mk := func(id string, v model.Verdict) DetectionResult {
		r := result(v, model.LevelHigh, "1.5")
		r.ID = id
		return DetectionResult{DetectionID: id, Finding: r}
	}
	res := MachineResult{State: TargetCompleted, Results: []DetectionResult{
		mk("CVE-E", model.VerdictExposed), mk("CVE-A", model.VerdictExposed), mk("CVE-B", model.VerdictNotAffected), {DetectionID: "CVE-C", Reason: "x"},
	}}
	s := stamp("CVE-A", "CVE-B", "CVE-C", "CVE-E")
	for range 20 { // map order must not show
		n := 0
		got := ApplyScan(machine, current, res, s, func() string { n++; return fmt.Sprint("new", n) })
		var text string
		for _, c := range got {
			text += c.Finding.DetectionID + "=" + string(c.Finding.State)
			if c.Finding.NotChecked {
				text += "?"
			}
			text += " "
		}
		if want := "CVE-A=open CVE-B=resolved CVE-C=open? CVE-D=retired CVE-E=open "; text != want {
			t.Fatalf("got  %s\nwant %s", text, want)
		}
	}
	// The set for the next scan has what was evaluated, whatever the verdict.
	if got, want := res.Evaluated(s.Content), (DetectionSet{"CVE-A": ShortDigest(oldID), "CVE-B": ShortDigest(oldID), "CVE-E": ShortDigest(oldID)}); !reflect.DeepEqual(got, want) {
		t.Errorf("evaluated %v, want %v", got, want)
	}
}

// TestNoContentCheckNeverRetires: without a statement about the content, a
// missing result is "not checked".
func TestNoContentCheckNeverRetires(t *testing.T) {
	s := stamp()
	s.Content = nil
	got := ApplyScan(machine, map[string]Finding{det: stored(FindingOpen, model.VerdictExposed, model.LevelHigh)},
		MachineResult{State: TargetCompleted}, s, NewID)
	if len(got) != 1 || got[0].Finding.State != FindingOpen || !got[0].Finding.NotChecked {
		t.Fatalf("got %+v", got)
	}
}

// TestWorse covers every pair of listed verdicts and every pair of
// priorities.
func TestWorse(t *testing.T) {
	for _, from := range model.Verdicts() {
		for _, to := range model.Verdicts() {
			if !from.Listed() || !to.Listed() {
				continue
			}
			want := from != to && (to == model.VerdictExposed || to == model.VerdictPotential)
			if got := Worse(FindingSnapshot{Verdict: from, Priority: model.LevelHigh}, FindingSnapshot{Verdict: to, Priority: model.LevelHigh}); got != want {
				t.Errorf("%s to %s: %v, want %v", from, to, got, want)
			}
		}
	}
	levels := model.Levels() // highest first
	for i, from := range levels {
		for j, to := range levels {
			if got := Worse(FindingSnapshot{Verdict: model.VerdictExposed, Priority: from}, FindingSnapshot{Verdict: model.VerdictExposed, Priority: to}); got != (j < i) {
				t.Errorf("%s to %s: %v, want %v", from, to, got, j < i)
			}
		}
	}
}

func TestResolutionOf(t *testing.T) {
	row := func(introduced, fixed string, status model.RowStatus) *model.Row {
		return &model.Row{Ecosystem: model.EcosystemDeb, Introduced: introduced, Fixed: fixed, Status: status}
	}
	na := model.VerdictNotAffected
	for _, tc := range []struct {
		name string
		f    model.Finding
		cmp  model.CompareFunc
		want Resolution
	}{
		{"package gone", model.Finding{Verdict: model.VerdictNotApplicable, Basis: model.BasisNotInstalled}, vercmp.Compare, ResolvedPackageGone},
		{"at the fix", model.Finding{Verdict: na, InstalledVersion: "1.5", MatchedRow: row("", "1.5", model.StatusFixed)}, vercmp.Compare, ResolvedFixedVersion},
		{"above the fix", model.Finding{Verdict: na, InstalledVersion: "1:0.1", MatchedRow: row("1.0", "1.5", model.StatusFixed)}, vercmp.Compare, ResolvedFixedVersion},
		{"below introduced", model.Finding{Verdict: na, InstalledVersion: "0.9", MatchedRow: row("1.0", "1.5", model.StatusFixed)}, vercmp.Compare, ResolvedBelowIntroduced},
		{"below introduced, no fix", model.Finding{Verdict: na, InstalledVersion: "0.9", MatchedRow: row("1.0", "", model.StatusUnfixed)}, vercmp.Compare, ResolvedBelowIntroduced},
		{"vendor says so", model.Finding{Verdict: na, InstalledVersion: "1.2", MatchedRow: row("", "", model.StatusNotAffected)}, vercmp.Compare, ResolvedNotAffected},
		{"banner", model.Finding{Verdict: na, Basis: model.BasisRemoteBanner, InstalledVersion: "1.21.0"}, vercmp.Compare, ResolvedBanner},
		{"no row", model.Finding{Verdict: na, InstalledVersion: "1.5"}, vercmp.Compare, ResolvedOther},
		{"no comparison", model.Finding{Verdict: na, InstalledVersion: "1.5", MatchedRow: row("", "1.5", model.StatusFixed)}, nil, ResolvedOther},
		{"no version", model.Finding{Verdict: na, MatchedRow: row("", "1.5", model.StatusFixed)}, vercmp.Compare, ResolvedOther},
		{"version that does not parse", model.Finding{Verdict: na, InstalledVersion: "not a version", MatchedRow: row("1.0", "1.5", model.StatusFixed)}, vercmp.Compare, ResolvedOther},
		{"version that contradicts the verdict", model.Finding{Verdict: na, InstalledVersion: "1.2", MatchedRow: row("1.0", "1.5", model.StatusFixed)}, vercmp.Compare, ResolvedOther},
	} {
		if got := ResolutionOf(&tc.f, tc.cmp); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestUrgency(t *testing.T) {
	// From the most to the least urgent.
	order := []struct {
		v   model.Verdict
		p   model.Level
		kev bool
		// unread: no person has read the detection.
		unread bool
	}{
		{model.VerdictExposed, model.LevelCritical, true, false},
		{model.VerdictExposed, model.LevelLow, true, false},
		{model.VerdictExposed, model.LevelHigh, true, true},
		{ExposedByVersion, model.LevelCritical, true, false},
		{model.VerdictPotential, model.LevelHigh, true, false},
		{model.VerdictAffectedExposureUnknown, model.LevelMedium, true, false},
		{model.VerdictExposed, model.LevelCritical, false, false},
		{model.VerdictExposed, model.LevelLow, false, false},
		{model.VerdictExposed, model.LevelHigh, false, true},
		{model.VerdictExposed, model.LevelInfo, false, true},
		{ExposedByVersion, model.LevelCritical, false, false},
		{model.VerdictPotential, model.LevelCritical, false, false},
		{model.VerdictAffectedExposureUnknown, model.LevelCritical, false, false},
		{model.VerdictAffectedNotExposed, model.LevelCritical, true, false},
		{model.VerdictAffectedNotExposed, model.LevelHigh, false, false},
		{model.VerdictVersionUnknown, model.LevelCritical, false, false},
		{model.VerdictNotAffected, model.LevelCritical, true, false},
	}
	for i := 1; i < len(order); i++ {
		a, b := order[i-1], order[i]
		if ua, ub := Urgency(a.v, a.p, a.kev, !a.unread), Urgency(b.v, b.p, b.kev, !b.unread); ua <= ub {
			t.Errorf("%v has urgency %d and must come before %v with %d", a, ua, b, ub)
		}
	}
	if Urgency("nonsense", model.LevelCritical, true, true) != 0 {
		t.Error("an unknown verdict must not be urgent")
	}
}

// TestOrigin follows a finding that version data made until somebody writes a
// detection for the flaw.
func TestOrigin(t *testing.T) {
	apply := func(cur map[string]Finding, r DetectionResult) FindingChange {
		t.Helper()
		out := ApplyScan(machine, cur, MachineResult{State: TargetCompleted, Results: []DetectionResult{r}}, stamp(det), func() string { return "f1" })
		if len(out) != 1 {
			t.Fatalf("%d changes", len(out))
		}
		return out[0]
	}
	exposed := result(model.VerdictExposed, model.LevelHigh, "1.0")
	feed := DetectionResult{DetectionID: det, Finding: exposed, Origin: OriginFeed, ApprovedBy: "R. Lindqvist"}
	c := apply(nil, feed)
	f := c.Finding
	if f.Verdict != model.VerdictExposed || f.Shown() != ExposedByVersion || f.Origin != OriginFeed || f.ApprovedBy != "R. Lindqvist" || c.Events[0].After.Origin != OriginFeed {
		t.Errorf("new from version data: %+v", f)
	}
	if c = apply(map[string]Finding{det: f}, feed); !c.OnlySeen {
		t.Errorf("the same answer is a change: %+v", c)
	}

	// An exception goes on: the verdict is the same.
	f.ExceptionID, f.ExceptionKind, f.AcceptedSince, f.AcceptedUntil = "x", ExceptionAcceptedRisk, t0, t1.Add(time.Hour)
	before := f.Snapshot(t0)
	c = apply(map[string]Finding{det: f}, DetectionResult{DetectionID: det, Finding: exposed})
	if got := c.Finding; got.Shown() != model.VerdictExposed || got.Origin != OriginDetection || got.ApprovedBy != "" || got.ExceptionID != "x" || kinds(c.Events) != "changed" {
		t.Errorf("a detection took over: %s %+v", kinds(c.Events), got)
	}
	spans := RebuildSpans([]FindingEvent{{At: t0, Kind: EventOpened, After: before}, c.Events[0]})
	if len(spans) != 2 || spans[0].Origin != OriginFeed || spans[1].Origin != OriginDetection || !spans[1].EpisodeAt.Equal(t0) {
		t.Errorf("spans: %+v", spans)
	}

	// Only "exposed" is shown in another way, and rules for "exposed" hold.
	for _, v := range model.Verdicts() {
		if want := ShownVerdict(v, OriginFeed) != v; want != (v == model.VerdictExposed) || ShownVerdict(v, OriginDetection) != v {
			t.Errorf("%s from version data is shown as %s", v, ShownVerdict(v, OriginFeed))
		}
	}
	for v, want := range map[model.Verdict][2]bool{model.VerdictExposed: {true, true}, ExposedByVersion: {true, false}, model.VerdictPotential: {false, false}} {
		for i, o := range []Origin{OriginFeed, OriginDetection} {
			if got := (TargetRule{Verdicts: []model.Verdict{v}}).matches(Finding{Verdict: model.VerdictExposed, Origin: o}, machine); got != want[i] {
				t.Errorf("a target for %s matches an exposed finding from %s: %v", v, o, got)
			}
		}
	}
	policy := TargetPolicy{Rules: []TargetRule{{Name: "a", Days: 1, Verdicts: ShownVerdicts()}}}
	if err := policy.Check(); err != nil || len(ShownVerdicts()) != 6 {
		t.Errorf("%v %v", ShownVerdicts(), err)
	}
}

func TestStatus(t *testing.T) {
	f := stored(FindingOpen, model.VerdictExposed, model.LevelHigh)
	f.ExceptionID, f.AcceptedUntil = "x", t1
	for kind, want := range map[ExceptionKind]FindingState{ExceptionAcceptedRisk: FindingAccepted, ExceptionFalseAlarm: FindingFalseAlarm} {
		f.ExceptionKind = kind
		if got := f.StatusAt(t0); got != want {
			t.Errorf("%s: %s", kind, got)
		}
		if s := f.Snapshot(t0); !s.Accepted || s.FalseAlarm != (kind == ExceptionFalseAlarm) {
			t.Errorf("%s: %+v", kind, s)
		}
		if s := f.Snapshot(t1); f.StatusAt(t1) != FindingOpen || s.Accepted || s.FalseAlarm {
			t.Errorf("%s, over: %s %+v", kind, f.StatusAt(t1), s)
		}
	}
}

func TestAcceptedIsAMatterOfTime(t *testing.T) {
	f := stored(FindingOpen, model.VerdictExposed, model.LevelHigh)
	f.AcceptedUntil = t1
	for _, tc := range []struct {
		at   time.Time
		want FindingState
	}{{t1.Add(-time.Second), FindingAccepted}, {t1, FindingOpen}, {t1.Add(time.Second), FindingOpen}} {
		if got := f.StatusAt(tc.at); got != tc.want {
			t.Errorf("at %v: %q, want %q", tc.at, got, tc.want)
		}
	}
	f.State = FindingResolved
	if got := f.StatusAt(t1.Add(-time.Hour)); got != FindingResolved {
		t.Errorf("a resolved finding is shown as %q", got)
	}
}
