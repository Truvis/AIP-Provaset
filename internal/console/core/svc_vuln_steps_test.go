package core_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// stepsStore counts the transactions that write, and does something after one of them.
type stepsStore struct {
	core.Store
	n     int
	after map[int]func()
	fail  map[int]error
}

func (s *stepsStore) Update(ctx context.Context, f func(core.Tx) error) error {
	s.n++
	if err := s.fail[s.n]; err != nil {
		return err
	}
	err := s.Store.Update(ctx, f)
	if do := s.after[s.n]; do != nil {
		do()
	}
	return err
}

type noAttackLists struct{ *benchContent }

func (noAttackLists) AttackSources() ([]model.AttackSource, string) { return nil, "" }

// TestALongDecisionGoesInSteps: others can write in between, it is about what was open when it
// was made, the audit log has one entry, and a browser that leaves stops nothing.
func TestALongDecisionGoesInSteps(t *testing.T) {
	b := newBench(t)
	db := &stepsStore{Store: b.store}
	tasks := core.NewTaskService(db, b.engine, b.notices, "Provaset", "https://console.example/", b.now)
	s := core.NewVulnService(db, b.engine, noAttackLists{b.content}, tasks, nil, b.notices, b.now)
	s.StepOf(3)
	m := b.machine("web-01")
	var found []*model.Finding
	for i := range 7 {
		found = append(found, benchFinding(fmt.Sprintf("CVE-2026-%04d", 1000+i), model.VerdictExposed, model.LevelMedium))
	}
	var key string
	for _, f := range b.scanned(m, "digest-1", found...) {
		if key == "" {
			key = core.VulnKey(f.Fix)
		} else if core.VulnKey(f.Fix) != key {
			t.Fatal("the findings are not one thing to fix")
		}
	}
	begin := func() (context.Context, context.CancelFunc) {
		db.n, db.after, db.fail = 0, nil, nil
		b.wait(time.Hour)
		return context.WithCancel(bg)
	}
	wantState := func(what string, accepted, alarms, open int) {
		t.Helper()
		var a, f, o int
		for _, x := range ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) }) {
			switch {
			case !x.Accepted(b.now()):
				o++
			case x.ExceptionKind == core.ExceptionFalseAlarm:
				f++
			default:
				a++
			}
		}
		if a != accepted || f != alarms || o != open {
			t.Fatalf("%s: %d are accepted, %d false alarms and %d open, want %d, %d, %d", what, a, f, o, accepted, alarms, open)
		}
	}
	entries := func(action core.Action) (out []core.AuditEntry) {
		for _, e := range b.audit() {
			if e.Action == action {
				out = append(out, e)
			}
		}
		return out
	}
	accept := core.VulnChange{Status: new(core.VulnAccepted), Reason: "The window is in January.", Until: benchStart.AddDate(0, 0, 30)}

	// The browser leaves after the first step, and a scan finds one flaw more.
	ctx, cancel := begin()
	db.after = map[int]func(){1: func() {
		wantState("after the first step", 3, 0, 4)
		cancel()
		b.scanned(m, "digest-1", append(found, benchFinding("CVE-2026-2000", model.VerdictExposed, model.LevelMedium))...)
	}}
	no(t, s.Save(ctx, operator, key, accept))
	wantState("accepted", 7, 0, 1)
	if db.n != 3 {
		t.Errorf("%d transactions, want 3", db.n)
	}
	if e := entries(core.ActionVulnAccept); len(e) != 1 || e[0].Details["findings"] != "7" {
		t.Errorf("the audit log has %+v, want one entry about 7 findings", e)
	}

	// The new one too, which is one step. Then another end for all of them.
	ctx, cancel = begin()
	no(t, s.Save(ctx, operator, key, accept))
	cancel()
	wantState("accepted again", 8, 0, 0)
	ctx, cancel = begin()
	longer := accept
	longer.Until = benchStart.AddDate(0, 0, 60)
	no(t, s.Save(ctx, operator, key, longer))
	cancel()
	for _, x := range ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) }) {
		if !x.AcceptedUntil.Equal(longer.Until) {
			t.Errorf("%s is accepted until %s, want %s", x.DetectionID, x.AcceptedUntil, longer.Until)
		}
	}
	if db.n != 3 {
		t.Errorf("%d transactions for another end, want 3", db.n)
	}

	// Another decision: all are open again before the first is called a false alarm.
	ctx, cancel = begin()
	db.after = map[int]func(){3: func() { wantState("between the two decisions", 0, 0, 8) }}
	no(t, s.Save(ctx, operator, key, core.VulnChange{Status: new(core.VulnFalseAlarm), Reason: "The package is not in use."}))
	cancel()
	wantState("called a false alarm", 0, 8, 0)

	// Opened again, and somebody begins.
	ctx, cancel = begin()
	no(t, s.Save(ctx, operator, key, core.VulnChange{Status: new(core.VulnInProgress)}))
	cancel()
	wantState("opened again", 0, 0, 8)
	if d, err := s.Get(bg, operator, key, core.FlawFilter{}, ""); err != nil || d.Status != core.VulnInProgress {
		t.Errorf("it is %s (%v), want in progress", d.Status, err)
	}
	if n := len(entries(core.ActionVulnReopen)); n != 2 {
		t.Errorf("%d entries about opening it again, want 2", n)
	}

	// The same through the answer to a question. One step meets a decision of somebody else: the
	// others are done all the same, and it is said.
	carl := benchUser("carl", core.RoleContributor)
	b.update(func(tx core.Tx) error {
		return tx.InsertUser(bg, core.UserAuth{User: core.User{ID: carl.UserID, Name: carl.Name, Roles: carl.Roles, CreatedAt: benchStart, PasswordChangedAt: benchStart}, PasswordHash: "x"})
	})
	ctx, cancel = begin()
	q, err := s.AskToAccept(ctx, carl, key, "The window is in January.", benchStart.AddDate(0, 0, 40))
	cancel()
	no(t, err)
	ctx, cancel = begin()
	db.fail = map[int]error{2: core.Conflictf("Somebody was quicker.")}
	wantError(t, s.AnswerAsked(ctx, operator, key, q.ID, true, ""), core.CodeConflict, "quicker")
	cancel()
	wantState("answered", 5, 0, 3)

	// Any other trouble ends it.
	ctx, cancel = begin()
	no(t, s.Save(ctx, operator, key, accept))
	cancel()
	ctx, cancel = begin()
	db.fail = map[int]error{2: errors.New("the disk is gone")}
	if err := s.Save(ctx, operator, key, core.VulnChange{Status: new(core.VulnOpen)}); err == nil || db.n != 2 {
		t.Errorf("%v after %d transactions, want the trouble after 2", err, db.n)
	}
	cancel()
}
