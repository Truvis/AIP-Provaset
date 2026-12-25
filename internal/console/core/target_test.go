package core

import (
	"errors"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestTargetPolicy(t *testing.T) {
	day := 24 * time.Hour
	p := &TargetPolicy{ValidFrom: t0, Rules: append(SuggestedTargets(),
		TargetRule{Name: "Important and public", Days: 5, Priorities: []model.Level{model.LevelCritical, model.LevelHigh}, Verdicts: []model.Verdict{model.VerdictExposed},
			Importance: []Importance{ImportanceHigh}, Reachable: []Reach{ReachYes, ReachUnknown}})}
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	f := func(prio model.Level, kev bool) Finding {
		x := stored(FindingOpen, model.VerdictExposed, prio)
		x.KEV = kev
		return x
	}
	important := machine
	important.Importance, important.Internet = ImportanceHigh, ReachYes
	inside := important
	inside.Internet = ReachNo
	for _, tc := range []struct {
		name string
		f    Finding
		m    Machine
		rule string
		days int
	}{
		{"critical", f(model.LevelCritical, false), machine, "Critical", 15},
		{"known exploited wins over critical", f(model.LevelCritical, true), machine, "Known exploited", 14},
		{"known exploited wins over low", f(model.LevelLow, true), machine, "Known exploited", 14},
		{"high", f(model.LevelHigh, false), machine, "High", 30},
		{"no rule", f(model.LevelInfo, false), machine, "", 0},
		{"important and public", f(model.LevelHigh, true), important, "Important and public", 5},
		{"important, not public", f(model.LevelHigh, false), inside, "High", 30},
		{"important and public, another priority", f(model.LevelMedium, false), important, "Medium", 90},
	} {
		x := tc.f
		p.SetDue(&x, tc.m, t0)
		if x.DueRule != tc.rule || x.DueDays != tc.days || !x.DueAt.Equal(map[bool]time.Time{true: t0.Add(time.Duration(tc.days) * day), false: {}}[tc.days > 0]) {
			t.Errorf("%s: %q %d %v", tc.name, x.DueRule, x.DueDays, x.DueAt)
		}
	}
	for name, none := range map[string]*TargetPolicy{"no policy": nil, "off": {Off: true, Rules: p.Rules}} {
		x := f(model.LevelCritical, true)
		x.DueAt, x.DueRule, x.DueDays = t0, "Critical", 15
		none.SetDue(&x, machine, t0)
		if !x.DueAt.IsZero() || x.DueRule != "" || x.DueDays != 0 {
			t.Errorf("%s: the date stays: %+v", name, x)
		}
	}

	// What a change of the days does.
	due := func(prio model.Level, at time.Time, days int) Finding {
		x := f(prio, false)
		x.DueAt, x.DueRule, x.DueDays = at, "old", days
		return x
	}
	for _, tc := range []struct {
		name string
		f    Finding
		at   time.Time
		want time.Time
	}{
		{"the same days: the date stays", due(model.LevelHigh, t0.Add(30*day), 30), t1, t0.Add(30 * day)},
		{"worse: the shorter target starts now", due(model.LevelCritical, t0.Add(90*day), 90), t0.Add(20 * day), t0.Add(35 * day)},
		{"worse, and the old date was sooner", due(model.LevelCritical, t0.Add(30*day), 30), t0.Add(20 * day), t0.Add(30 * day)},
		{"better: the date moves by the difference", due(model.LevelMedium, t0.Add(30*day), 30), t0.Add(20 * day), t0.Add(90 * day)},
		{"a policy that is younger than the finding", due(model.LevelHigh, time.Time{}, 0), t0.Add(-200 * day), t0.Add(30 * day)},
	} {
		x := tc.f
		p.SetDue(&x, machine, tc.at)
		if !x.DueAt.Equal(tc.want) {
			t.Errorf("%s: due at %v, want %v", tc.name, x.DueAt, tc.want)
		}
	}
	mine := due(model.LevelCritical, t1, 0)
	mine.DueRule = DueByPerson
	p.SetDue(&mine, machine, t0)
	if !mine.DueAt.Equal(t1) || mine.DueRule != DueByPerson {
		t.Error("the policy replaced the date of a person")
	}

	for field, bad := range map[string]TargetPolicy{
		"rules":              {},
		"rules.0.name":       {Rules: []TargetRule{{Days: 1}}},
		"rules.1.name":       {Rules: []TargetRule{{Name: "A", Days: 1}, {Name: "a ", Days: 2}}},
		"rules.0.days":       {Rules: []TargetRule{{Name: "A"}}},
		"rules.0.priorities": {Rules: []TargetRule{{Name: "A", Days: 1, Priorities: []model.Level{"x"}}}},
		"rules.0.verdicts":   {Rules: []TargetRule{{Name: "A", Days: 1, Verdicts: []model.Verdict{model.VerdictNotAffected}}}},
		"rules.0.importance": {Rules: []TargetRule{{Name: "A", Days: 1, Importance: []Importance{"x"}}}},
		"rules.0.reachable":  {Rules: []TargetRule{{Name: "A", Days: 1, Reachable: []Reach{"x"}}}},
	} {
		if err := bad.Check(); err == nil || AsError(err).Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
	if err := (&TargetPolicy{Rules: []TargetRule{{Name: DueByPerson, Days: 1}}}).Check(); !errors.Is(err, ErrInvalid) {
		t.Error("a rule can be called like a date of a person")
	}
	if err := (&TargetPolicy{Off: true}).Check(); err != nil {
		t.Errorf("switching off: %v", err)
	}
}

func TestOverdue(t *testing.T) {
	f := stored(FindingOpen, model.VerdictExposed, model.LevelHigh)
	if f.Overdue(t1) {
		t.Error("overdue without a date")
	}
	f.DueAt = t1
	if f.Overdue(t1.Add(-time.Second)) || !f.Overdue(t1) {
		t.Error("the date is not the limit")
	}
	if x := covered(f, ExceptionAcceptedRisk, t1.Add(time.Hour)); x.Overdue(t1) || !x.Overdue(t1.Add(time.Hour)) {
		t.Error("an accepted finding has no target while the exception is in force")
	}
	f.State = FindingResolved
	if f.Overdue(t1) {
		t.Error("a closed finding is overdue")
	}
}

func TestWorkChange(t *testing.T) {
	text := func(s string) *string { return &s }
	when := func(at time.Time) *time.Time { return &at }
	state := func(s WorkState) *WorkState { return &s }
	policy := &TargetPolicy{Rules: SuggestedTargets(), ValidFrom: t0}
	f := stored(FindingOpen, model.VerdictExposed, model.LevelHigh)
	policy.SetDue(&f, machine, t0)
	date := f.DueAt

	if (WorkChange{Owner: text("")}).Apply(&f, machine, policy, t1) || (WorkChange{State: state(WorkNone)}).Apply(&f, machine, policy, t1) {
		t.Error("a change to the same value counts")
	}
	c := WorkChange{Owner: text(" db team "), Note: text("see chat"), TicketURL: text("https://example.com/T-1"), DueAt: when(t1), State: state(WorkInProgress)}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if !c.Apply(&f, machine, policy, t1) || f.Work != (Work{State: WorkInProgress, StateAt: t1, Owner: "db team", Note: "see chat", TicketURL: "https://example.com/T-1", DueAt: t1}) ||
		!f.DueAt.Equal(t1) || f.DueRule != DueByPerson {
		t.Errorf("after the change: %+v", f)
	}
	if !(WorkChange{DueAt: when(time.Time{})}).Apply(&f, machine, policy, t1) || !f.DueAt.Equal(date) || f.DueRule != "High" {
		t.Errorf("the date of the policy does not come back: %v %q", f.DueAt, f.DueRule)
	}
	for field, bad := range map[string]WorkChange{
		"":           {},
		"work":       {State: state("done")},
		"owner":      {Owner: text("a\u202eb")},
		"note":       {Note: text(string(make([]byte, MaxNotes+1)))},
		"ticket_url": {TicketURL: text("http://example.com/1")},
	} {
		if err := bad.Check(); err == nil || AsError(err).Field != field {
			t.Errorf("%q: %v", field, err)
		}
	}
	for name, s := range map[string]FindingSelection{"nothing": {}, "both": {IDs: []string{"a"}, Filter: &FindingFilter{}}, "too many": {IDs: make([]string, MaxSelection+1)}} {
		if s.Check() == nil {
			t.Errorf("a selection of %s is accepted", name)
		}
	}
	if (FindingSelection{Filter: &FindingFilter{}}).Check() != nil || (MachineSelection{IDs: []string{"a"}}).Check() != nil {
		t.Error("a good selection is refused")
	}
}
