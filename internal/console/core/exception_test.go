package core

import (
	"errors"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestExceptionCovers(t *testing.T) {
	base := stored(FindingOpen, model.VerdictAffectedNotExposed, model.LevelMedium)
	x := Exception{ID: "x", Kind: ExceptionAcceptedRisk, Scope: ScopeAll, DetectionID: det, MaxPriority: model.LevelMedium, DetectionSHA256: oldID}
	for _, tc := range []struct {
		name string
		x    func(*Exception)
		f    func(*Finding)
		tags []string
		want bool
	}{
		{"every machine", nil, nil, nil, true},
		{"another detection", nil, func(f *Finding) { f.DetectionID = "CVE-1" }, nil, false},
		{"closed finding", nil, func(f *Finding) { f.State = FindingResolved }, nil, false},
		{"this finding", func(x *Exception) { x.Scope, x.FindingID = ScopeFinding, base.ID }, nil, nil, true},
		{"another finding", func(x *Exception) { x.Scope, x.FindingID = ScopeFinding, "f2" }, nil, nil, false},
		{"machine with the tag", func(x *Exception) { x.Scope, x.Tag = ScopeTag, "Lab" }, nil, []string{"eu", "lab"}, true},
		{"machine without the tag", func(x *Exception) { x.Scope, x.Tag = ScopeTag, "lab" }, nil, []string{"eu"}, false},
		{"exposed, and nobody saw one that was", nil, func(f *Finding) { f.Verdict = model.VerdictExposed }, nil, false},
		{"potential, and nobody saw one that was", nil, func(f *Finding) { f.Verdict = model.VerdictPotential }, nil, false},
		{"exposed, and the person had seen that", func(x *Exception) { x.Exposed = true }, func(f *Finding) { f.Verdict = model.VerdictExposed }, nil, true},
		{"lower priority", nil, func(f *Finding) { f.Priority = model.LevelLow }, nil, true},
		{"higher priority", nil, func(f *Finding) { f.Priority = model.LevelHigh }, nil, false},
		{"accepted risk, other version of the detection", nil, func(f *Finding) { f.DetectionSHA256 = newID }, nil, true},
		{"false alarm, same version", func(x *Exception) { x.Kind = ExceptionFalseAlarm }, nil, nil, true},
		{"false alarm, other version", func(x *Exception) { x.Kind = ExceptionFalseAlarm }, func(f *Finding) { f.DetectionSHA256 = newID }, nil, false},
	} {
		f, y := base, x
		if tc.x != nil {
			tc.x(&y)
		}
		if tc.f != nil {
			tc.f(&f)
		}
		if got := y.Covers(f, tc.tags); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNewExceptionChecks(t *testing.T) {
	day := 24 * time.Hour
	good := NewException{Kind: ExceptionAcceptedRisk, Scope: ScopeFinding, Findings: FindingSelection{IDs: []string{"f"}}, Reason: "behind a firewall", ExpiresAt: t1.Add(MaxExceptionDays * day)}
	alarm := good
	alarm.Kind, alarm.Fault, alarm.TicketURL = ExceptionFalseAlarm, FaultPatched, "https://tickets.example.com/1"
	if err := errors.Join(good.Check(t1), alarm.Check(t1)); err != nil {
		t.Fatal(err)
	}
	// Two mistakes, two sentences.
	unknown, wrongKind := alarm, good
	unknown.Fault, wrongKind.Fault = "data", FaultPatched
	for want, x := range map[string]NewException{"is patched, condition, wrong_value or other": unknown, "for a false alarm only": wrongKind} {
		if e := AsError(x.Check(t1)); e == nil || e.Field != "fault" || !strings.Contains(e.Message, want) {
			t.Errorf("fault %q of %s: %+v, want %q", x.Fault, x.Kind, e, want)
		}
	}
	for _, tc := range []struct {
		field string
		f     func(*NewException)
	}{
		{"kind", func(n *NewException) { n.Kind = "" }},
		{"scope", func(n *NewException) { n.Scope = "" }},
		{"ids", func(n *NewException) { n.Findings.IDs = nil }},
		{"detection_id", func(n *NewException) { n.Scope = ScopeAll }},
		{"tag", func(n *NewException) { n.Scope, n.DetectionID = ScopeTag, det }},
		{"tag", func(n *NewException) { n.Scope, n.DetectionID, n.Tag = ScopeAll, det, "lab" }},
		{"reason", func(n *NewException) { n.Reason = " \n" }},
		{"reason", func(n *NewException) { n.Reason = strings.Repeat("x", MaxReason+1) }},
		{"expires_at", func(n *NewException) { n.ExpiresAt = t1 }},
		{"expires_at", func(n *NewException) { n.ExpiresAt = EndOfDay(t1.Add(MaxExceptionDays * day)).Add(time.Second) }},
		{"fault", func(n *NewException) { n.Fault = FaultPatched }},
		{"fault", func(n *NewException) { n.Kind, n.Fault = ExceptionFalseAlarm, "new" }},
		{"ticket_url", func(n *NewException) { n.TicketURL = "http://tickets.example.com/1" }},
	} {
		n := good
		tc.f(&n)
		if err := n.Check(t1); err == nil || AsError(err).Field != tc.field {
			t.Errorf("%s: %v", tc.field, err)
		}
	}
}

func TestInForce(t *testing.T) {
	x := Exception{ExpiresAt: t1}
	if !x.InForce(t1.Add(-time.Second)) || x.InForce(t1) {
		t.Error("the end is not the limit")
	}
	x.EndedAt = t0
	if x.InForce(t0) {
		t.Error("an ended exception is in force")
	}
}

// TestUncoverMovesTheTarget: the clock of a target stands still under an
// exception. The date of a person does not move.
func TestUncoverMovesTheTarget(t *testing.T) {
	f := stored(FindingOpen, model.VerdictExposed, model.LevelHigh)
	f.DueAt, f.DueRule, f.DueDays = t0.Add(time.Hour), "High", 30
	f = covered(f, ExceptionAcceptedRisk, t1)
	f.Uncover(t1)
	if want := t0.Add(time.Hour).Add(t1.Sub(t0)); !f.DueAt.Equal(want) {
		t.Errorf("due at %v, want %v", f.DueAt, want)
	}
	f = covered(f, ExceptionAcceptedRisk, t1)
	f.DueAt, f.DueRule, f.DueDays = t1, DueByPerson, 0
	f.Uncover(t1.Add(time.Hour))
	if !f.DueAt.Equal(t1) {
		t.Error("the date of a person moved")
	}
}

func TestPlural(t *testing.T) {
	for n, want := range map[int]string{0: "0 days", 1: "1 day", 999: "999 days", 3772: "3,772 days", 1234567: "1,234,567 days", -300: "-300 days", -3000: "-3,000 days"} {
		if got := Plural(n, "day", "days"); got != want {
			t.Errorf("%d is %q, want %q", n, got, want)
		}
	}
}
