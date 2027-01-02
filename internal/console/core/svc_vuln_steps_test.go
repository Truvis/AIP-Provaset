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

// Somebody installs the update, and some flaws of the package still wait for their maker. Every
// page calls that fixed: the one that follows the scan, the list, the history of the machine,
// and it says who did it.
func TestWhatWaitsDoesNotHideARepair(t *testing.T) {
	b := newBench(t)
	tasks := core.NewTaskService(b.store, b.engine, b.notices, "Provaset", "https://console.example/", b.now)
	s := core.NewVulnService(b.store, b.engine, noAttackLists{b.content}, tasks, nil, b.notices, b.now)
	m, other := b.machine("web-01"), b.machine("web-02")
	waits := benchFinding("CVE-2026-2000", model.VerdictExposed, model.LevelHigh)
	waits.FixedVersion, waits.MatchedRow = "", &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", Status: model.StatusUnfixed}
	update := []*model.Finding{benchFinding("CVE-2026-1000", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2026-1001", model.VerdictExposed, model.LevelMedium)}
	var key string
	for _, f := range b.scanned(m, "digest-1", append(update, waits)...) {
		key = core.VulnKey(f.Fix)
	}
	b.scanned(other, "digest-1", waits)
	b.wait(time.Hour)
	no(t, s.Save(bg, operator, key, core.VulnChange{Assignee: &core.AssigneeInput{UserID: operator.UserID}}))
	// web-02 has the update already and waits for the next one. It is not counted, and not asked.
	d, err := s.Get(bg, operator, key, core.FlawFilter{}, "")
	no(t, err)
	if d.Machines != 1 || d.Names[0].ID != m.ID || d.HostsTotal != 2 || len(d.Hosts) != 2 {
		t.Errorf("%d machines need the update, of %d that have a flaw: %+v", d.Machines, d.HostsTotal, d.Names)
	}
	again, err := s.CheckAgain(bg, operator, key)
	no(t, err)
	if again.Machines != 1 {
		t.Errorf("the check scans %d machines, want the one that needs the update", again.Machines)
	}
	b.wait(time.Hour)
	b.scanned(m, "digest-1", waits)

	scans := ask(b, func(r core.Reader) (core.List[core.Scan], error) {
		return r.Scans(bg, core.ScanFilter{}, core.Page{Limit: 1})
	})
	d, err = s.Get(bg, operator, key, core.FlawFilter{}, scans.Items[0].ID)
	no(t, err)
	if d.Kind != core.VulnWaits || d.FixedAt.IsZero() || d.DoneTotal != 1 || d.Done[0].CVEs != 2 {
		t.Errorf("the page: %s, fixed %s, %+v", d.Kind, d.FixedAt, d.Done)
	}
	if d.Scan == nil || len(d.Scan.Gone) != 1 || d.Scan.Gone[0].Machine.ID != m.ID || len(d.Scan.Still) != 0 {
		t.Errorf("the scan that the page follows: %+v", d.Scan)
	}
	var kinds []core.VulnEventKind
	for _, e := range d.Events {
		kinds = append(kinds, e.Kind)
	}
	if len(kinds) < 3 || kinds[0] != core.VulnClosedNow || kinds[1] != core.VulnTask {
		t.Errorf("its activity has %v, and forgets who did it", kinds)
	}
	list, err := s.List(bg, operator, core.VulnFilter{Statuses: []core.VulnStatus{core.VulnFixed}}, 1)
	no(t, err)
	if len(list.Items) != 1 || list.Items[0].Care.Assignee.User == nil || list.Items[0].Care.Assignee.User.ID != operator.UserID {
		t.Errorf("the list of what is fixed: %+v", list.Items)
	}
	// The same for one machine, and none of it for one that the work was not about.
	for id, want := range map[string]int{m.ID: 1, other.ID: 0} {
		if list, err = s.List(bg, operator, core.VulnFilter{Machine: id, Statuses: []core.VulnStatus{core.VulnFixed}}, 1); err != nil || len(list.Items) != want || want == 1 && list.Items[0].Care.Assignee.Nobody() {
			t.Errorf("%d things are fixed on this machine (%v), want %d: %+v", len(list.Items), err, want, list.Items)
		}
	}
	history, err := s.HistoryOf(bg, operator, m.ID)
	no(t, err)
	if len(history) != 2 || history[0].Step != core.ThingFixed || history[0].CVEs != 2 || history[0].Left != 1 || history[1].Step != core.ThingNew {
		t.Errorf("the history of the machine: %+v", history)
	}
	// The proof for an auditor: one machine still needs it, and the two that wait do not.
	b.scanned(b.machine("web-04"), "digest-1", append(update, waits)...)
	proofs := ask(b, func(r core.Reader) ([]core.VulnProof, error) {
		return s.Proven(bg, r, nil, benchStart.Add(-time.Hour), b.now().Add(time.Hour))
	})
	if len(proofs) != 1 || len(proofs[0].On) != 1 || proofs[0].Left != 1 {
		t.Errorf("the proof: %+v", proofs)
	}
}

// A setting that stands in the way of one flaw is named, also where the package has many more: it
// is what somebody has to keep until the update is in.
func TestOneFlawAmongManyIsNamed(t *testing.T) {
	b := newBench(t)
	s := core.NewVulnService(b.store, b.engine, noAttackLists{b.content}, nil, nil, b.notices, b.now)
	m := b.machine("web-03")
	b.feed = map[string]bool{}
	list := []*model.Finding{benchFinding("CVE-2024-6387", model.VerdictAffectedNotExposed, model.LevelHigh)}
	list[0].Applies = &model.Applies{Answer: model.AnswerOnlyIf, Why: "LoginGraceTime is not 0 (read: LoginGraceTime 0)"}
	for i := range 80 {
		f := benchFinding(fmt.Sprintf("CVE-2026-%04d", 1000+i), model.VerdictExposed, model.LevelMedium)
		b.feed[f.ID] = true // the version alone says so, and that is not checked
		list = append(list, f)
	}
	var key string
	for _, f := range b.scanned(m, "digest-1", list...) {
		key = core.VulnKey(f.Fix)
	}
	d, err := s.Get(bg, operator, key, core.FlawFilter{}, "")
	no(t, err)
	if len(d.Hosts) != 1 || d.Hosts[0].Applies.Answer != core.AnswerNotChecked || len(d.Hosts[0].Others) != 1 || d.Hosts[0].Others[0].ID != "CVE-2024-6387" || d.Hosts[0].Others[0].Answer != core.AnswerOnlyIf {
		t.Errorf("the flaw with a setting in the way is not named: %+v", d.Hosts)
	}
}
