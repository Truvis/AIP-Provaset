package core_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// office is a bench with teams and the services of the work.
type office struct {
	*bench
	teams    *core.TeamService
	tasks    *core.TaskService
	comments *core.CommentService
	inbox    *core.InboxService
	requests *core.RequestService
	findings *core.FindingService
	payments core.Team
	data     core.Team
	hand     core.Principal // a contributor of Payments
	mate     core.Principal // another one
	other    core.Principal // a contributor of Data
}

func newOffice(t *testing.T) *office {
	t.Helper()
	o := &office{bench: newBench(t), hand: benchUser("hana", core.RoleContributor), mate: benchUser("milo", core.RoleContributor), other: benchUser("nora", core.RoleContributor)}
	o.update(func(tx core.Tx) error {
		for _, p := range []core.Principal{o.hand, o.mate, o.other} {
			if err := tx.InsertUser(bg, core.UserAuth{User: core.User{ID: p.UserID, Name: p.Name, DisplayName: p.DisplayName, Roles: p.Roles, CreatedAt: benchStart}, PasswordHash: "x"}); err != nil {
				return err
			}
		}
		return nil
	})
	o.teams = core.NewTeamService(o.store, o.now)
	o.tasks = core.NewTaskService(o.store, o.engine, o.notices, "Provaset", "https://console.example/", o.now)
	o.comments = core.NewCommentService(o.store, o.notices, o.now)
	o.inbox = core.NewInboxService(o.store, o.now)
	o.findings = core.NewFindingService(o.store, o.engine, o.content, o.now)
	machines := core.NewMachineService(core.MachineOptions{Store: o.store, Engine: o.engine, Now: o.now})
	o.requests = core.NewRequestService(o.store, o.tasks, machines, o.notices, o.now)
	var err error
	o.payments, err = o.teams.Create(bg, admin, core.TeamInput{Name: "Payments", Members: []string{o.hand.UserID, o.mate.UserID}, Owners: []string{"Payment team"}})
	no(t, err)
	o.data, err = o.teams.Create(bg, admin, core.TeamInput{Name: "Data platform", Members: []string{o.other.UserID}, Tags: []string{"database"}})
	no(t, err)
	return o
}

// owned adds a machine with an owner.
func (o *office) owned(name, owner string, tags ...string) core.Machine {
	o.t.Helper()
	m := o.machine(name, tags...)
	m.Owner = owner
	o.update(func(tx core.Tx) error { return tx.UpdateMachine(bg, m, operator.Actor(), o.now()) })
	return m
}

func (o *office) task(id string) core.TaskDetail {
	o.t.Helper()
	d, err := o.tasks.Get(bg, viewer, id)
	no(o.t, err)
	return d
}

// make makes one task for the package openssh on every machine that needs it.
func (o *office) make(in core.NewTasks) core.Task {
	o.t.Helper()
	if in.Selection.IDs == nil && in.Selection.Filter == nil {
		in.Selection.Filter = &core.FindingFilter{States: []core.FindingState{core.FindingOpen}}
	}
	list, err := o.tasks.Create(bg, operator, in)
	no(o.t, err)
	if len(list) != 1 {
		o.t.Fatalf("%d tasks were made: %+v", len(list), list)
	}
	return list[0]
}

func (o *office) events(id string) string {
	o.t.Helper()
	list, err := o.tasks.History(bg, viewer, id, core.Page{})
	no(o.t, err)
	var out []string
	for _, e := range slices.Backward(list.Items) {
		s := string(e.Kind)
		if e.Kind == core.TaskMoved || e.Kind == core.TaskEnded {
			s += ":" + e.To
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func (o *office) news(p core.Principal) string {
	o.t.Helper()
	f, err := o.inbox.ForMe(bg, p, core.Page{})
	no(o.t, err)
	var out []string
	for _, x := range f.Items.Items {
		out = append(out, string(x.Kind))
	}
	if f.Count.Unread != len(slices.DeleteFunc(slices.Clone(f.Items.Items), func(x core.InboxItem) bool { return x.Read })) {
		o.t.Errorf("%d are unread of %v", f.Count.Unread, out)
	}
	return strings.Join(out, " ")
}

// TestATaskFromStartToProof is the life of a task: only a scan ends it, and a
// repair that did not work brings it back.
func TestATaskFromStartToProof(t *testing.T) {
	o := newOffice(t)
	a, b, c := o.owned("pay-01", "Payments"), o.owned("pay-02", "payment TEAM"), o.owned("pay-03", "Payments")
	flaw, second := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictExposed, model.LevelLow)
	for _, m := range []core.Machine{a, b, c} {
		o.scanned(m, "x", flaw, second)
	}
	plan, err := o.tasks.Plan(bg, operator, core.NewTasks{Selection: core.FindingSelection{Filter: &core.FindingFilter{}}, Split: core.SplitOwner})
	no(t, err)
	if len(plan.Tasks) != 2 || plan.Tasks[0].Task.Assignee.Label() != "Payments" || plan.Tasks[1].Task.Assignee.Label() != "Payments" || plan.Tasks[0].Task.Findings+plan.Tasks[1].Task.Findings != 6 {
		t.Fatalf("the plan by owner: %+v", plan)
	}
	// Whoever chooses one finding gets a task that ends both of the machine, and
	// the plan says so.
	one := core.NewTasks{Selection: core.FindingSelection{IDs: []string{ask(o.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, a.ID) })["CVE-2"].ID}}}
	if plan, err = o.tasks.Plan(bg, operator, one); err != nil || len(plan.Tasks) != 1 || plan.Tasks[0].Task.Findings != 2 || plan.Tasks[0].Task.Exposed != 2 || plan.Tasks[0].Task.Machines != 1 {
		t.Fatalf("the plan for one finding: %+v, %v", plan, err)
	}

	o.wait(time.Hour)
	task := o.make(core.NewTasks{Assignee: core.AssigneeInput{TeamID: o.payments.ID}})
	if task.Title != "Install openssh on 3 machines" || task.State != core.TaskToDo || task.Findings != 6 || task.Machines != 3 || task.Left != 3 || task.Version != "1.5" || task.Exposed != 6 || len(task.Names) != 3 {
		t.Fatalf("the task: %+v", task)
	}
	if got := o.news(o.hand); got != "assigned" {
		t.Errorf("a member of the team has %q", got)
	}
	if got := o.news(o.other); got != "" {
		t.Errorf("another team has %q", got)
	}
	// The same work is not given out twice.
	_, err = o.tasks.Create(bg, operator, core.NewTasks{Selection: core.FindingSelection{Filter: &core.FindingFilter{}}})
	wantError(t, err, core.CodeConflict, "already")

	// Somebody of the team takes it and has it then.
	d, err := o.tasks.Change(bg, o.hand, task.ID, core.TaskChange{State: ptr(core.TaskInProgress)})
	no(t, err)
	if d.Task.State != core.TaskInProgress || d.Task.Assignee.User == nil || d.Task.Assignee.User.ID != o.hand.UserID || !d.MayChange {
		t.Errorf("in progress: %+v", d.Task)
	}
	work := func() string {
		n := map[core.WorkState]int{}
		for _, m := range []core.Machine{a, b, c} {
			for _, f := range ask(o.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) }) {
				if f.State == core.FindingOpen {
					n[f.Work.State]++
				}
			}
		}
		return fmt.Sprint(n)
	}
	if got := work(); got != "map[in_progress:6]" {
		t.Errorf("the findings: %s", got)
	}
	refs, err := o.tasks.OfFindings(bg, viewer, []string{ask(o.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, a.ID) })["CVE-1"].ID})
	no(t, err)
	if len(refs) != 1 {
		t.Errorf("the finding names no task: %v", refs)
	}

	// Nobody can say that it is done.
	for _, p := range []core.Principal{o.hand, operator, admin} {
		_, err = o.tasks.Change(bg, p, task.ID, core.TaskChange{State: ptr(core.TaskDone)})
		wantError(t, err, core.CodeInvalid, "Only a scan")
	}
	o.wait(time.Hour)
	d, err = o.tasks.Change(bg, o.hand, task.ID, core.TaskChange{State: ptr(core.TaskWaiting), Reason: "Installed on all three."})
	no(t, err)
	if d.Task.State != core.TaskWaiting || d.Task.Comments != 1 || work() != "map[reported_fixed:6]" {
		t.Errorf("reported: %+v, findings %s", d.Task, work())
	}

	// A scan that began before the report says nothing about it.
	o.wait(time.Hour)
	o.scanned(a, "x")
	if d = o.task(task.ID); d.Task.State != core.TaskWaiting || d.Task.Proven != 1 || d.Task.Left != 2 {
		t.Errorf("after the first machine: %+v", d.Task)
	}
	// The repair did not work on b: back to "To do", and people hear of it.
	o.scanned(b, "x", flaw)
	if d = o.task(task.ID); d.Task.State != core.TaskToDo || d.Task.NotFixedAt.IsZero() || d.Task.Proven != 1 || work() != "map[none:3]" {
		t.Errorf("after a repair that did not work: %+v, findings %s", d.Task, work())
	}
	if got := o.news(o.hand); !strings.HasPrefix(got, "not_fixed") {
		t.Errorf("the one who repaired it has %q", got)
	}

	// A new flaw of the same package joins, and the version goes up.
	third := benchFinding("CVE-3", model.VerdictExposed, model.LevelHigh)
	third.FixedVersion, third.MatchedRow.Fixed = "1.7", "1.7"
	o.wait(time.Hour)
	o.scanned(b, "x", flaw, third)
	if d = o.task(task.ID); d.Task.Version != "1.7" || d.Task.Findings != 4 {
		t.Errorf("after a new flaw: %+v", d.Task)
	}
	// So does one on a machine that was proven.
	o.scanned(a, "x", third)
	if d = o.task(task.ID); d.Task.Proven != 0 || d.Task.Left != 3 {
		t.Errorf("after the flaw came back: %+v", d.Task)
	}

	// All three are repaired: the scan ends the task, whatever its column was.
	o.wait(time.Hour)
	o.notices.list = nil
	for _, m := range []core.Machine{a, b, c} {
		if d = o.task(task.ID); d.Task.State != core.TaskToDo {
			t.Errorf("before %s: %s", m.Name, d.Task.State)
		}
		o.scanned(m, "x")
	}
	// The page says what the scan has read on a machine that has the update.
	o.update(func(tx core.Tx) error {
		return tx.SaveInventory(bg, a.ID, &core.Inventory{Packages: []core.InstalledPackage{{Name: "openssh-server", Version: "1.7", Source: "openssh"}, {Name: "openssh-client", Version: "1.7", Source: "openssh"}, {Name: "bash", Version: "5"}}})
	})
	for _, m := range o.task(task.ID).Rows {
		if want := map[string]string{a.ID: "1.7"}[m.Machine.ID]; m.Installed != want {
			t.Errorf("%s has %q installed, want %q", m.Machine.Name, m.Installed, want)
		}
	}
	d = o.task(task.ID)
	if d.Task.State != core.TaskDone || d.Task.EndScanID == "" || d.Task.Proven != 3 || d.Task.EndedAt.IsZero() || d.MayChange {
		t.Errorf("at the end: %+v", d.Task)
	}
	if got, want := o.events(task.ID), "created assigned moved:in_progress moved:waiting proved not_fixed joined back joined proved proved proved ended:done"; got != want {
		t.Errorf("the history:\n%s\nwant\n%s", got, want)
	}
	if len(o.notices.list) != 1 || o.notices.list[0].Kind != core.NoticeTaskDone || !strings.HasPrefix(o.notices.list[0].Path, "/vulnerabilities/") {
		t.Errorf("the messages at the end: %+v", o.notices.list)
	}
	if got := o.news(o.hand); !strings.HasPrefix(got, "done") {
		t.Errorf("the one who repaired it has %q", got)
	}
	_, err = o.tasks.Change(bg, operator, task.ID, core.TaskChange{State: ptr(core.TaskToDo)})
	wantError(t, err, core.CodeConflict, "has ended")
	// The database holds the rule too.
	err = o.store.Update(bg, func(tx core.Tx) error {
		x, err := tx.Task(bg, task.ID)
		x.EndScanID = ""
		if err != nil {
			return err
		}
		return tx.UpdateTask(bg, x)
	})
	if err == nil {
		t.Error("a task can be done without a scan")
	}
}

// TestEndsWithoutAProof: an accepted risk, a machine that is gone, a detection
// that was taken back and a person each end a task, and none of it is "done".
func TestEndsWithoutAProof(t *testing.T) {
	o := newOffice(t)
	a, b := o.owned("a", "Payments"), o.owned("b", "Payments")
	flaw := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)
	one := o.scanned(a, "x", flaw)["CVE-1"]
	two := o.scanned(b, "x", flaw)["CVE-1"]
	task := o.make(core.NewTasks{})
	exceptions := core.NewExceptionService(o.store, o.notices, o.now)
	made, _, err := exceptions.Create(bg, operator, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{one.ID, two.ID}}, Reason: "replaced in January", ExpiresAt: o.now().AddDate(0, 0, 30)})
	no(t, err)
	if d := o.task(task.ID); d.Task.State != core.TaskAccepted || d.Task.Accepted != 2 || !d.Task.EndedAt.IsZero() {
		t.Errorf("both accepted: %+v", d.Task)
	}
	if n, err := o.tasks.Sweep(bg, core.System("tasks")); err != nil || n != 0 {
		t.Errorf("the sweep ends %d: %v", n, err)
	}
	// The exception ends, and the task is where it was.
	no(t, exceptions.Revoke(bg, operator, []string{made[0].ID, made[1].ID}))
	if d := o.task(task.ID); d.Task.State != core.TaskToDo {
		t.Errorf("after the end of the exceptions: %s", d.Task.State)
	}
	// A machine that was deleted is no proof.
	o.scanned(a, "x")
	machines := core.NewMachineService(core.MachineOptions{Store: o.store, Engine: o.engine, Now: o.now})
	_, err = machines.Delete(bg, operator, core.MachineSelection{IDs: []string{b.ID}}, "scrapped")
	no(t, err)
	if d := o.task(task.ID); d.Task.State != core.TaskGone || d.Task.Proven != 1 || d.Task.Gone != 1 || !d.Rows[0].Removed {
		t.Errorf("after a machine was deleted: %+v %+v", d.Task, d.Rows)
	}
	if n, err := o.tasks.Sweep(bg, core.System("tasks")); err != nil || n != 1 {
		t.Errorf("the sweep ends %d: %v", n, err)
	}
	if d := o.task(task.ID); d.Task.State != core.TaskGone || d.Task.EndedAt.IsZero() || d.Task.EndReason == "" {
		t.Errorf("after the sweep: %+v", d.Task)
	}
	_, err = o.tasks.Sweep(bg, admin)
	wantError(t, err, core.CodeForbidden)

	// Cancelling needs a reason and sets the findings free.
	o.scanned(a, "x", flaw)
	task = o.make(core.NewTasks{})
	_, err = o.tasks.Change(bg, operator, task.ID, core.TaskChange{State: ptr(core.TaskCancelled)})
	wantError(t, err, core.CodeInvalid, "Say why")
	_, err = o.tasks.Change(bg, operator, task.ID, core.TaskChange{State: ptr(core.TaskInProgress)})
	no(t, err)
	d, err := o.tasks.Change(bg, operator, task.ID, core.TaskChange{State: ptr(core.TaskCancelled), Reason: "The machine is replaced."})
	no(t, err)
	f := ask(o.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, a.ID) })["CVE-1"]
	if d.Task.State != core.TaskCancelled || d.Task.EndReason == "" || f.Work.State != core.WorkNone || f.State != core.FindingOpen {
		t.Errorf("cancelled: %+v, the finding %+v", d.Task, f.Work)
	}
	board, err := o.tasks.Board(bg, viewer, core.TaskFilter{})
	no(t, err)
	for _, c := range board.Columns {
		if c.Total != 0 {
			t.Errorf("%s has %d tasks. Neither a cancelled nor a gone one is on the board", c.State, c.Total)
		}
	}
}

// TestASetting: a setting keeps a flaw off, and the finding stays open as "not
// exposed". That is what a scan has to see.
func TestASetting(t *testing.T) {
	o := newOffice(t)
	a := o.owned("bastion-02", "Data platform")
	id := o.scanned(a, "x", benchFinding("CVE-2024-6387", model.VerdictExposed, model.LevelHigh))["CVE-2024-6387"].ID
	task := o.make(core.NewTasks{Setting: true, Selection: core.FindingSelection{IDs: []string{id}}})
	if task.Title != "Change the setting for CVE-2024-6387 on bastion-02" || task.Kind != core.TaskSetting || task.FixKey != "" {
		t.Errorf("the task: %+v", task)
	}
	o.wait(time.Hour)
	o.scanned(a, "x", benchFinding("CVE-2024-6387", model.VerdictAffectedExposureUnknown, model.LevelHigh))
	if d := o.task(task.ID); d.Task.State != core.TaskToDo || d.Task.Left != 1 {
		t.Errorf("a setting that nobody could read: %+v", d.Task)
	}
	o.scanned(a, "x", benchFinding("CVE-2024-6387", model.VerdictAffectedNotExposed, model.LevelLow))
	if d := o.task(task.ID); d.Task.State != core.TaskDone || d.Task.Proven != 1 {
		t.Errorf("after the setting: %+v", d.Task)
	}
}

// TestContributors: what the role may do ends at the own teams.
func TestContributors(t *testing.T) {
	o := newOffice(t)
	pay, db := o.owned("pay-01", "Payments"), o.machine("db-01", "database")
	flaw := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)
	paid := o.scanned(pay, "x", flaw)["CVE-1"]
	stored := o.scanned(db, "x", flaw)["CVE-1"]
	both := o.make(core.NewTasks{Assignee: core.AssigneeInput{TeamID: o.payments.ID}})

	// Making tasks and taking machines in is for operators.
	_, err := o.tasks.Create(bg, o.hand, core.NewTasks{Selection: core.FindingSelection{IDs: []string{paid.ID}}})
	wantError(t, err, core.CodeForbidden)
	_, err = o.tasks.AddMachines(bg, o.hand, both.ID, []string{db.ID})
	wantError(t, err, core.CodeForbidden)
	// The other team cannot touch it, a viewer cannot at all.
	for _, p := range []core.Principal{o.other, viewer, reviewer, benchUser("aud", core.RoleAuditor)} {
		_, err = o.tasks.Change(bg, p, both.ID, core.TaskChange{Take: true})
		wantError(t, err, core.CodeForbidden)
		_, err = o.tasks.CheckAgain(bg, p, both.ID)
		wantError(t, err, core.CodeForbidden)
	}
	// It cannot be given to people outside, or to somebody who may not work.
	_, err = o.tasks.Change(bg, o.hand, both.ID, core.TaskChange{Assignee: &core.AssigneeInput{TeamID: o.data.ID}})
	wantError(t, err, core.CodeForbidden)
	_, err = o.tasks.Change(bg, operator, both.ID, core.TaskChange{Assignee: &core.AssigneeInput{UserID: viewer.UserID}})
	wantError(t, err, core.CodeInvalid, "cannot work on tasks")
	_, err = o.tasks.Change(bg, o.hand, both.ID, core.TaskChange{Assignee: &core.AssigneeInput{UserID: o.mate.UserID}})
	no(t, err)
	if got := o.news(o.mate); !strings.HasPrefix(got, "assigned") {
		t.Errorf("the colleague has %q", got)
	}
	// "Check again" leaves out the machine of the other team, and nothing else
	// that starts a scan is open to the role.
	scan, err := o.tasks.CheckAgain(bg, o.hand, both.ID)
	no(t, err)
	if scan.Machines != 1 || o.engine.woken != 1 {
		t.Errorf("the scan has %d machines", scan.Machines)
	}
	if e := o.audit(); e[len(e)-1].Action != core.ActionTaskCheck {
		t.Errorf("the audit log ends with %s", e[len(e)-1].Action)
	}
	_, err = o.findings.CheckAgain(bg, o.hand, core.FindingSelection{IDs: []string{paid.ID}})
	wantError(t, err, core.CodeForbidden)
	_, err = o.findings.Change(bg, o.hand, core.FindingSelection{IDs: []string{paid.ID}}, core.WorkChange{State: ptr(core.WorkInProgress)})
	wantError(t, err, core.CodeForbidden)

	// Comments: the own machines and findings, not those of others.
	for on, want := range map[core.On]bool{{Kind: core.OnFinding, ID: paid.ID}: true, {Kind: core.OnFinding, ID: stored.ID}: false, {Kind: core.OnMachine, ID: pay.ID}: true, {Kind: core.OnMachine, ID: db.ID}: false, {Kind: core.OnTask, ID: both.ID}: true} {
		if _, err := o.comments.Add(bg, o.hand, on, "Looking at it."); want != (err == nil) {
			t.Errorf("a comment on %+v: %v", on, err)
		}
	}
	// A finding that was given to the team counts, whatever machine it is on.
	_, err = o.findings.Change(bg, operator, core.FindingSelection{IDs: []string{stored.ID}}, core.WorkChange{Owner: ptr("Payments")})
	no(t, err)
	_, err = o.comments.Add(bg, o.hand, core.On{Kind: core.OnFinding, ID: stored.ID}, "We take it.")
	no(t, err)
	_, err = o.comments.Add(bg, o.other, core.On{Kind: core.OnFinding, ID: stored.ID}, "We had it.")
	wantError(t, err, core.CodeForbidden)
}

// TestTheDateOfThePolicy: a contributor can promise an earlier date than the
// policy asks for, and no later one.
func TestTheDateOfThePolicy(t *testing.T) {
	o := newOffice(t)
	_, _, err := core.NewTargetService(o.store, o.now).Set(bg, admin, []core.TargetRule{{Name: "all", Days: 14}}, false)
	no(t, err)
	a := o.owned("a", "Payments")
	f := o.scanned(a, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))["CVE-1"]
	task := o.make(core.NewTasks{Assignee: core.AssigneeInput{TeamID: o.payments.ID}})
	if task.DueAt.IsZero() || !task.DueAt.Equal(f.DueAt) || task.DueRule != "" || !task.RuleDueAt.Equal(f.DueAt) {
		t.Fatalf("the date of the task is %v, that of the finding %v", task.DueAt, f.DueAt)
	}
	late, soon := core.EndOfDay(f.DueAt.AddDate(0, 0, 5)), core.EndOfDay(o.now().AddDate(0, 0, 3))
	_, err = o.tasks.Change(bg, o.hand, task.ID, core.TaskChange{DueAt: &late})
	wantError(t, err, core.CodeForbidden, "The policy wants this")
	d, err := o.tasks.Change(bg, o.hand, task.ID, core.TaskChange{DueAt: &soon})
	no(t, err)
	stored := ask(o.bench, func(r core.Reader) (core.Finding, error) { return r.Finding(bg, f.ID) })
	if !d.Task.DueAt.Equal(soon.Truncate(time.Millisecond)) || d.Task.DueRule != core.DueByPerson || !stored.DueAt.Equal(d.Task.DueAt) {
		t.Errorf("the task %v, the finding %v", d.Task.DueAt, stored.DueAt)
	}
	d, err = o.tasks.Change(bg, operator, task.ID, core.TaskChange{DueAt: &late})
	no(t, err)
	if !d.Task.DueAt.Equal(late) {
		t.Errorf("an operator sets %v", d.Task.DueAt)
	}
	d, err = o.tasks.Change(bg, o.hand, task.ID, core.TaskChange{DueAt: &time.Time{}})
	no(t, err)
	if !d.Task.DueAt.Equal(f.DueAt) || d.Task.DueRule != "" {
		t.Errorf("back to the policy: %v %q", d.Task.DueAt, d.Task.DueRule)
	}
	o.wait(20 * 24 * time.Hour)
	board, err := o.tasks.Board(bg, o.hand, core.TaskFilter{Overdue: true})
	no(t, err)
	if board.Counts != (core.TaskCounts{Open: 1, Late: 1, MyTeam: 1}) || board.Columns[0].Total != 1 {
		t.Errorf("the board: %+v", board.Counts)
	}
}

// TestCalendar: hostile names cannot add a line, and lines have the length
// that RFC 5545 asks for.
func TestCalendar(t *testing.T) {
	o := newOffice(t)
	_, _, err := core.NewTargetService(o.store, o.now).Set(bg, admin, []core.TargetRule{{Name: "all", Days: 14}}, false)
	no(t, err)
	a := o.owned("ä\r\nEND:VCALENDAR\r\nX;Y,Z\\"+strings.Repeat("ö", 60), "Payments")
	o.scanned(a, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	task := o.make(core.NewTasks{Assignee: core.AssigneeInput{TeamID: o.payments.ID}})
	for name, q := range map[string]core.CalendarQuery{"days": {}, "one": {TaskID: task.ID}, "window": {From: o.now().Add(time.Hour), Minutes: 120}} {
		var b bytes.Buffer
		no(t, o.tasks.Calendar(bg, viewer, q, &b))
		text := b.String()
		lines := strings.Split(strings.TrimSuffix(text, "\r\n"), "\r\n")
		if strings.Count(text, "\nEND:VCALENDAR") != 1 || lines[0] != "BEGIN:VCALENDAR" || lines[len(lines)-1] != "END:VCALENDAR" || strings.Count(text, "BEGIN:VEVENT") != 1 || strings.Contains(strings.ReplaceAll(text, "\r\n", ""), "\n") {
			t.Errorf("%s:\n%s", name, text)
		}
		for _, l := range lines {
			if len(l) > 75 {
				t.Errorf("%s: a line has %d bytes: %q", name, len(l), l)
			}
		}
		whole := strings.ReplaceAll(text, "\r\n ", "")
		if !strings.Contains(whole, "https://console.example/vulnerabilities/"+core.VulnKey(task.Fix)) || !strings.Contains(whole, `X\;Y\,Z\\`) {
			t.Errorf("%s:\n%s", name, whole)
		}
		if name == "window" && !strings.Contains(text, "DTSTART:20261225T110000Z\r\nDTEND:20261225T130000Z\r\n") || name != "window" && !strings.Contains(text, "DTSTART;VALUE=DATE:20270108\r\n") {
			t.Errorf("%s: the time:\n%s", name, text)
		}
	}
	wantError(t, o.tasks.Calendar(bg, viewer, core.CalendarQuery{From: o.now(), Minutes: 9999}, &bytes.Buffer{}), core.CodeInvalid)
}
