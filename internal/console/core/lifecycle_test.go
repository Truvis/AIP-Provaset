package core

import (
	"fmt"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

var (
	t0      = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	t1      = time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	machine = MachineRef{ID: "m1", Name: "web-01"}
)

const det = "CVE-2024-6387"

// stored makes a finding as an earlier scan left it.
func stored(state FindingState, v model.Verdict, prio model.Level) Finding {
	f := Finding{
		ID: "f1", Machine: machine, DetectionID: det, Title: "old title", State: state,
		Verdict: v, Basis: model.BasisConditionMet, Severity: model.LevelHigh, Priority: prio,
		Tier: model.TierT3, Package: "openssh-server", InstalledVersion: "1.0", FixedVersion: "1.5",
		FirstSeenAt: t0, LastSeenAt: t0, LastScanID: "s0",
	}
	switch state {
	case FindingResolved:
		f.ResolvedAt, f.Resolution = t0.Add(time.Hour), ResolvedFixedVersion
	case FindingRetired:
		f.RetiredAt = t0.Add(time.Hour)
	}
	return f
}

// result makes a scanner result.
func result(v model.Verdict, prio model.Level, installed string) *model.Finding {
	f := &model.Finding{
		ID: det, Title: "new title", Verdict: v, Basis: model.BasisConditionMet,
		Severity: model.Severity{Label: model.LevelHigh}, Priority: prio, Tier: model.TierT3,
		Package: "openssh-server", InstalledVersion: installed, FixedVersion: "1.5",
	}
	switch v {
	case model.VerdictNotApplicable:
		f.Basis, f.Package, f.InstalledVersion = model.BasisNotInstalled, "", ""
	case model.VerdictNotAffected:
		f.Basis = model.BasisVersion
		f.MatchedRow = &model.Row{Ecosystem: model.EcosystemDeb, Fixed: "1.5", Status: model.StatusFixed}
	}
	return f
}

func stamp(inContent ...string) ScanStamp {
	return ScanStamp{
		ScanID: "s1", At: t1, Compare: vercmp.Compare,
		InContent: func(id string) bool {
			for _, x := range inContent {
				if x == id {
					return true
				}
			}
			return false
		},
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

// TestLifeCycle has at least one case for every row of the table in
// CONSOLE.md section 8, for every state a finding can be in.
func TestLifeCycle(t *testing.T) {
	accepted := func(f Finding) Finding { f.AcceptedUntil = t1.Add(24 * time.Hour); return f }
	expired := func(f Finding) Finding { f.AcceptedUntil = t1.Add(-24 * time.Hour); return f }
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
		end        EndReason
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
		{1, "failed machine, open finding", new(stored(FindingOpen, exposed, high)), TargetFailed,
			nil, nil, want{none: true}},
		{1, "failed machine with results that must not count", new(stored(FindingOpen, exposed, high)), TargetFailed,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotAffected, high, "2.0")}}, []string{det}, want{none: true}},
		{1, "cancelled machine", new(stored(FindingOpen, exposed, high)), TargetCancelled, nil, nil, want{none: true}},
		{1, "interrupted machine", new(stored(FindingOpen, exposed, high)), TargetInterrupted, nil, nil, want{none: true}},
		{1, "failed machine, detection left the content", new(stored(FindingOpen, exposed, high)), TargetFailed, nil, []string{}, want{none: true}},
		{1, "failed machine, no finding yet", nil, TargetFailed,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det}, want{none: true}},

		// Row 2: listed verdict, no finding yet.
		{2, "new exposed", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "opened", result: true}},
		{2, "new affected, exposure unknown", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(unknown, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: unknown, events: "opened", result: true}},
		{2, "new affected, not exposed", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(notExposed, medium, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: notExposed, events: "opened", result: true}},
		{2, "new version unknown", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictVersionUnknown, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: model.VerdictVersionUnknown, events: "opened", result: true}},
		{2, "new potential", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictPotential, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: model.VerdictPotential, events: "opened", result: true}},
		{2, "not affected and no finding", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotAffected, high, "2.0")}}, []string{det}, want{none: true}},
		{2, "not applicable and no finding", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotApplicable, high, "")}}, []string{det}, want{none: true}},
		{2, "failed detection and no finding", nil, TargetCompleted,
			[]DetectionResult{{DetectionID: det, Reason: "cost limit"}}, []string{det}, want{none: true}},

		// Row 3: listed verdict, finding is open.
		{3, "same answer", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, result: true}},
		{3, "same answer clears the not-checked mark", new(unchecked(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, result: true}},
		{3, "verdict changed", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(unknown, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: unknown, events: "changed", result: true}},
		{3, "version changed", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.1")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed", result: true}},
		{3, "priority changed", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, critical, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed", result: true}},

		// Row 3 with an accepted risk: it stays, unless the verdict got worse.
		{3, "accepted, same answer", new(accepted(stored(FindingOpen, notExposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(notExposed, high, "1.0")}}, []string{det},
			want{state: FindingAccepted, verdict: notExposed, result: true}},
		{3, "accepted, better answer", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(notExposed, medium, "1.0")}}, []string{det},
			want{state: FindingAccepted, verdict: notExposed, events: "changed", result: true}},
		{3, "accepted, new version only", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.1")}}, []string{det},
			want{state: FindingAccepted, verdict: exposed, events: "changed", result: true}},
		{3, "accepted, now exposed", new(accepted(stored(FindingOpen, notExposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed,acceptance_ended", end: EndWorse, result: true}},
		{3, "accepted, now potential", new(accepted(stored(FindingOpen, model.VerdictVersionUnknown, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictPotential, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: model.VerdictPotential, events: "changed,acceptance_ended", end: EndWorse, result: true}},
		{3, "accepted, higher priority", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, critical, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed,acceptance_ended", end: EndWorse, result: true}},
		{3, "acceptance ran out before the scan, now worse", new(expired(stored(FindingOpen, notExposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "changed", result: true}},

		// Row 4: listed verdict, finding was resolved or retired.
		{4, "resolved comes back", new(stored(FindingResolved, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "reopened", reopened: 1, result: true}},
		{4, "retired comes back", new(stored(FindingRetired, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(unknown, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: unknown, events: "reopened", reopened: 1, result: true}},
		{4, "resolved with an accepted risk comes back", new(accepted(stored(FindingResolved, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(exposed, high, "1.0")}}, []string{det},
			want{state: FindingOpen, verdict: exposed, events: "reopened,acceptance_ended", end: EndReopened, reopened: 1, result: true}},

		// Row 5: evaluated, not_affected or not_applicable.
		{5, "fixed version installed", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotAffected, high, "1.5")}}, []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedFixedVersion}},
		{5, "package gone", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotApplicable, high, "")}}, []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedPackageGone}},
		{5, "accepted finding is fixed", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotAffected, high, "1.5")}}, []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedFixedVersion}},
		{5, "retired finding is evaluated again and fixed", new(stored(FindingRetired, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotAffected, high, "1.5")}}, []string{det},
			want{state: FindingResolved, verdict: exposed, events: "resolved", resolution: ResolvedFixedVersion}},
		{5, "resolved stays resolved with its first reason", new(stored(FindingResolved, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Finding: result(model.VerdictNotApplicable, high, "")}}, []string{det},
			want{state: FindingResolved, verdict: exposed, resolution: ResolvedFixedVersion}},

		// Row 6: in the content and not evaluated here.
		{6, "evaluation failed", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Reason: "cost limit"}}, []string{det},
			want{state: FindingOpen, verdict: exposed, notChecked: true, reason: "cost limit"}},
		{6, "skipped at load, so the scan has no result", new(stored(FindingOpen, exposed, high)), TargetCompleted,
			nil, []string{det},
			want{state: FindingOpen, verdict: exposed, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "accepted finding, not evaluated", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted,
			nil, []string{det},
			want{state: FindingAccepted, verdict: exposed, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "resolved finding, not evaluated", new(stored(FindingResolved, exposed, high)), TargetCompleted,
			nil, []string{det},
			want{state: FindingResolved, verdict: exposed, resolution: ResolvedFixedVersion, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "retired finding, back in the content and not evaluated", new(stored(FindingRetired, exposed, high)), TargetCompleted,
			nil, []string{det},
			want{state: FindingRetired, verdict: exposed, notChecked: true, reason: "the scan did not evaluate this detection"}},
		{6, "marked before with the same reason", new(unchecked(stored(FindingOpen, exposed, high))), TargetCompleted,
			[]DetectionResult{{DetectionID: det, Reason: "connection lost"}}, []string{det}, want{none: true}},

		// Row 7: no longer in the content.
		{7, "open finding", new(stored(FindingOpen, exposed, high)), TargetCompleted, nil, []string{"CVE-1"},
			want{state: FindingRetired, verdict: exposed, events: "retired"}},
		{7, "accepted finding", new(accepted(stored(FindingOpen, exposed, high))), TargetCompleted, nil, []string{"CVE-1"},
			want{state: FindingRetired, verdict: exposed, events: "retired"}},
		{7, "marked as not checked before", new(unchecked(stored(FindingOpen, exposed, high))), TargetCompleted, nil, []string{"CVE-1"},
			want{state: FindingRetired, verdict: exposed, events: "retired"}},
		{7, "resolved finding stays resolved", new(stored(FindingResolved, exposed, high)), TargetCompleted, nil, []string{"CVE-1"}, want{none: true}},
		{7, "retired finding stays retired", new(stored(FindingRetired, exposed, high)), TargetCompleted, nil, []string{"CVE-1"}, want{none: true}},
	} {
		t.Run(fmt.Sprintf("row %d %s", tc.row, tc.name), func(t *testing.T) {
			current := map[string]Finding{}
			if tc.current != nil {
				current[det] = *tc.current
			}
			got := ApplyScan(machine, current, MachineResult{MachineID: machine.ID, State: tc.state, Results: tc.results},
				stamp(tc.content...), func() string { return "new" })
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
			if c.EndException != tc.want.end {
				t.Errorf("the accepted risk ends with %q, want %q", c.EndException, tc.want.end)
			}
			if tc.want.end != "" && !f.AcceptedUntil.IsZero() {
				t.Error("the accepted risk ended and the finding still says until when it is accepted")
			}
			if f.Resolution != tc.want.resolution {
				t.Errorf("resolution %q, want %q", f.Resolution, tc.want.resolution)
			}
			if (f.State == FindingResolved) != !f.ResolvedAt.IsZero() {
				t.Errorf("state %q with resolved at %v", f.State, f.ResolvedAt)
			}
			if (f.State == FindingRetired) != !f.RetiredAt.IsZero() {
				t.Errorf("state %q with retired at %v", f.State, f.RetiredAt)
			}
			if f.Reopened != tc.want.reopened {
				t.Errorf("reopened %d times, want %d", f.Reopened, tc.want.reopened)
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
				if f.ID != "new" || f.FirstSeenAt != t1 || f.Machine != machine || f.DetectionID != det {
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
			for _, e := range c.Events {
				if e.FindingID != f.ID || e.ScanID != "s1" || e.At != t1 {
					t.Errorf("event without its context: %+v", e)
				}
				if (e.Before == nil) != (e.Kind == EventOpened) {
					t.Errorf("event %s: before is %v", e.Kind, e.Before)
				}
			}
		})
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
		mk("CVE-E", model.VerdictExposed), mk("CVE-A", model.VerdictExposed), mk("CVE-B", model.VerdictNotAffected),
	}}
	for range 20 { // map order must not show
		n := 0
		got := ApplyScan(machine, current, res, stamp("CVE-A", "CVE-B", "CVE-C", "CVE-E"), func() string { n++; return fmt.Sprint("new", n) })
		var s string
		for _, c := range got {
			s += c.Finding.DetectionID + "=" + string(c.Finding.State)
			if c.Finding.NotChecked {
				s += "?"
			}
			s += " "
		}
		if want := "CVE-A=open CVE-B=resolved CVE-C=open? CVE-D=retired CVE-E=open "; s != want {
			t.Fatalf("got  %s\nwant %s", s, want)
		}
	}
}

// TestNoContentCheckNeverRetires: without a statement about the content, a
// missing result is "not checked".
func TestNoContentCheckNeverRetires(t *testing.T) {
	s := stamp()
	s.InContent = nil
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
	}{
		{model.VerdictExposed, model.LevelCritical, true},
		{model.VerdictExposed, model.LevelLow, true},
		{model.VerdictPotential, model.LevelHigh, true},
		{model.VerdictAffectedExposureUnknown, model.LevelMedium, true},
		{model.VerdictExposed, model.LevelCritical, false},
		{model.VerdictExposed, model.LevelUnknown, false},
		{model.VerdictPotential, model.LevelCritical, false},
		{model.VerdictAffectedExposureUnknown, model.LevelCritical, false},
		{model.VerdictAffectedNotExposed, model.LevelCritical, true},
		{model.VerdictAffectedNotExposed, model.LevelHigh, false},
		{model.VerdictVersionUnknown, model.LevelCritical, false},
		{model.VerdictNotAffected, model.LevelCritical, true},
	}
	for i := 1; i < len(order); i++ {
		a, b := order[i-1], order[i]
		if ua, ub := Urgency(a.v, a.p, a.kev), Urgency(b.v, b.p, b.kev); ua <= ub {
			t.Errorf("%v has urgency %d and must come before %v with %d", a, ua, b, ub)
		}
	}
	if Urgency("nonsense", model.LevelCritical, true) != 0 {
		t.Error("an unknown verdict must not be urgent")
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
