package core_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

func TestMentions(t *testing.T) {
	for text, want := range map[string]string{
		"@anna please look":                    "anna",
		"see @Anna, @data-platform.":           "anna data-platform",
		"mail to anna@example.com":             "",
		"(@anna) @anna @ANNA":                  "anna",
		"@@anna ä@anna _@anna":                 "",
		"@j.hale@example.org: done":            "j.hale@example.org",
		"@<script>alert(1)</script> @\u202eok": "",
		"@anna\n@bert":                         "anna bert",
	} {
		if got := strings.Join(core.Mentions(text), " "); got != want {
			t.Errorf("%q names %q, want %q", text, got, want)
		}
	}
	if n := len(core.Mentions(strings.Repeat("@a1 @b2 @c3 ", 50) + many("@u", 90))); n > 20 {
		t.Errorf("%d people can be told by one comment", n)
	}
}

func many(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(" " + prefix + string(rune('a'+i%26)) + string(rune('a'+i/26)))
	}
	return b.String()
}

func TestComments(t *testing.T) {
	o := newOffice(t)
	m := o.owned("pay-01", "Payments")
	f := o.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))["CVE-1"]
	on := core.On{Kind: core.OnFinding, ID: f.ID}
	made, err := o.comments.Add(bg, o.hand, on, " The password is hunter2, @milo and @Data-Platform and @nobody.here \r\nsecond line ")
	no(t, err)
	c := made.Comment
	if c.Text != "The password is hunter2, @milo and @Data-Platform and @nobody.here \nsecond line" || c.Name != "CVE-1 on pay-01" || !c.MayEdit || c.MayRemove {
		t.Errorf("the comment: %+v", c)
	}
	if !slices.Equal(made.Told, []string{"Milo Example", "Data platform"}) || !slices.Equal(made.Unknown, []string{"nobody.here"}) {
		t.Errorf("told %v, unknown %v", made.Told, made.Unknown)
	}
	for p, want := range map[string]string{o.news(o.mate): "mentioned", o.news(o.other): "mentioned", o.news(o.hand): ""} {
		if p != want {
			t.Errorf("somebody has %q, want %q", p, want)
		}
	}
	// The author watches the finding from then on and hears of an answer.
	_, err = o.comments.Add(bg, operator, on, "Take it out.")
	no(t, err)
	if got := o.news(o.hand); got != "comment" {
		t.Errorf("the author has %q", got)
	}
	// Only the author corrects, for ten minutes. A name that is new is told.
	_, err = o.comments.Edit(bg, operator, c.ID, "x")
	wantError(t, err, core.CodeForbidden, "Only the author")
	o.wait(9 * time.Minute)
	edited, err := o.comments.Edit(bg, o.hand, c.ID, "The password is hunter2, @milo and @otto")
	no(t, err)
	if edited.Comment.EditedAt.IsZero() || !slices.Equal(edited.Told, []string{"Otto Example"}) || o.news(o.mate) != "mentioned" {
		t.Errorf("after the correction: %+v", edited)
	}
	o.wait(time.Minute)
	_, err = o.comments.Edit(bg, o.hand, c.ID, "y")
	wantError(t, err, core.CodeConflict, "10 minutes")

	// An admin takes the text out for good: it is in no list, on nobody's page
	// and not in the audit log. The mark stays.
	wantError(t, o.comments.Remove(bg, operator, c.ID), core.CodeForbidden)
	no(t, o.comments.Remove(bg, admin, c.ID))
	wantError(t, o.comments.Remove(bg, admin, c.ID), core.CodeConflict)
	list, err := o.comments.List(bg, admin, on, core.Page{})
	no(t, err)
	if len(list.Items) != 2 || list.Items[0].Text != "" || list.Items[0].RemovedBy.Name != "ada" || list.Items[0].MayRemove || list.Items[1].Text != "Take it out." {
		t.Errorf("after the removal: %+v", list.Items)
	}
	mine, err := o.inbox.ForMe(bg, o.mate, core.Page{})
	no(t, err)
	if mine.Items.Items[0].Text != "" || mine.Items.Items[0].Name != "CVE-1 on pay-01" {
		t.Errorf("the page of somebody who was told: %+v", mine.Items.Items[0])
	}
	for _, e := range o.audit() {
		for k, v := range e.Details {
			if strings.Contains(v, "hunter2") {
				t.Errorf("the audit log has the text: %s %s: %s", e.Action, k, v)
			}
		}
	}
	for name, text := range map[string]string{"empty": " \n ", "long": strings.Repeat("ä", 4001), "zero": "a\x00b", "no text": "a\xff", "many lines": "a" + strings.Repeat("\n", 300) + "b"} {
		if _, err := o.comments.Add(bg, operator, on, text); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	_, err = o.comments.Add(bg, operator, core.On{Kind: core.OnCVE, ID: "CVE-1"}, "x")
	wantError(t, err, core.CodeInvalid)
	_, err = o.comments.Add(bg, operator, core.On{Kind: core.OnFinding, ID: core.NewID()}, "x")
	wantError(t, err, core.CodeNotFound)
	// A comment is only ever added.
	if _, err := o.comments.Add(bg, viewer, on, "x"); err == nil {
		t.Error("a viewer writes comments")
	}
}

// TestNoteIsTheFirstComment: what stands in the field for a note is not lost
// between the comments.
func TestNoteIsTheFirstComment(t *testing.T) {
	o := newOffice(t)
	f := o.scanned(o.owned("pay-01", "Payments"), "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))["CVE-1"]
	on := core.On{Kind: core.OnFinding, ID: f.ID}
	_, err := o.comments.Add(bg, o.hand, on, "A comment")
	no(t, err)
	note, taken := "Waits for the window", core.WorkInProgress
	_, err = o.findings.Change(bg, operator, core.FindingSelection{IDs: []string{f.ID}}, core.WorkChange{Note: &note})
	no(t, err)
	at := o.now()
	o.at = o.at.Add(time.Hour)
	_, err = o.findings.Change(bg, admin, core.FindingSelection{IDs: []string{f.ID}}, core.WorkChange{State: &taken})
	no(t, err)
	list, err := o.comments.List(bg, o.hand, on, core.Page{})
	no(t, err)
	if len(list.Items) != 2 || list.Items[1].Text != "A comment" || list.Items[1].Note {
		t.Fatalf("the comments: %+v", list.Items)
	}
	if c := list.Items[0]; !c.Note || c.Text != note || c.By.Name != operator.Name || !c.At.Equal(at) || c.MayEdit || c.MayRemove || c.ID != "" {
		t.Errorf("the note: %+v", c)
	}
}

func TestWatching(t *testing.T) {
	o := newOffice(t)
	a, b := o.owned("a", "Payments"), o.owned("b", "Payments")
	watch := func(p core.Principal, kind core.ObjectKind, id string) {
		t.Helper()
		no(t, o.inbox.Watch(bg, p, core.On{Kind: kind, ID: id}, true))
	}
	watch(viewer, core.OnCVE, "CVE-2024-6387") // nothing here has it yet
	watch(viewer, core.OnMachine, a.ID)
	told, err := o.inbox.WatchedBy(bg, operator, core.On{Kind: core.OnMachine, ID: a.ID})
	no(t, err)
	if len(told) != 1 || told[0].ID != viewer.UserID {
		t.Errorf("told about the machine: %+v", told)
	}
	if told, err = o.inbox.WatchedBy(bg, viewer, core.On{Kind: core.OnMachine, ID: b.ID}); err != nil || len(told) != 0 {
		t.Errorf("told about the other one: %+v %v", told, err)
	}
	filters := core.NewFilterService(o.store, o.now)
	view, err := filters.Save(bg, viewer, core.SavedFilter{Name: "exposed", Page: core.FilterFindings, Query: "verdict=exposed"})
	no(t, err)
	watch(viewer, core.OnView, view.ID)
	wantError(t, o.inbox.Watch(bg, operator, core.On{Kind: core.OnView, ID: view.ID}, true), core.CodeNotFound)
	wantError(t, o.inbox.Watch(bg, viewer, core.On{Kind: core.OnCVE, ID: "' OR 1=1"}, true), core.CodeInvalid)
	wantError(t, o.inbox.Watch(bg, viewer, core.On{Kind: core.OnTask, ID: core.NewID()}, true), core.CodeNotFound)

	flaw := benchFinding("CVE-2024-6387", model.VerdictExposed, model.LevelHigh)
	o.scanned(a, "x", flaw, benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	o.scanned(b, "x", flaw)
	o.update(func(tx core.Tx) error { return core.AfterScan(bg, tx, core.Scan{Kind: core.KindScan}, o.now()) })
	mine, err := o.inbox.ForMe(bg, viewer, core.Page{})
	no(t, err)
	n := map[core.ObjectKind]int{}
	for _, x := range mine.Items.Items {
		if x.Kind != core.InboxChanged {
			t.Errorf("an item of the kind %s", x.Kind)
		}
		n[x.On.Kind] += x.N
	}
	if n[core.OnCVE] != 2 || n[core.OnMachine] != 2 || n[core.OnView] != 3 || mine.Count.Unread != len(mine.Items.Items) {
		t.Errorf("the changes: %v, %d unread of %d", n, mine.Count.Unread, len(mine.Items.Items))
	}
	// The same again changes nothing, and nobody hears of it.
	before := len(mine.Items.Items)
	o.scanned(b, "x", flaw)
	o.update(func(tx core.Tx) error { return core.AfterScan(bg, tx, core.Scan{Kind: core.KindScan}, o.now()) })
	mine, err = o.inbox.ForMe(bg, viewer, core.Page{})
	no(t, err)
	if len(mine.Items.Items) != before {
		t.Errorf("a scan that changed nothing made %d items", len(mine.Items.Items)-before)
	}
	// Reading is a matter of each person.
	if k, err := o.inbox.Read(bg, operator, []string{mine.Items.Items[0].ID}); err != nil || k != 0 {
		t.Errorf("somebody else marks %d items: %v", k, err)
	}
	if k, err := o.inbox.Read(bg, viewer, []string{mine.Items.Items[0].ID}); err != nil || k != 1 {
		t.Errorf("one: %d %v", k, err)
	}
	if k, err := o.inbox.Read(bg, viewer, nil); err != nil || k != before-1 {
		t.Errorf("the rest: %d %v", k, err)
	}
	if c, err := o.inbox.Count(bg, viewer); err != nil || c != (core.ForMeCount{}) {
		t.Errorf("the number in the header: %+v %v", c, err)
	}
	no(t, o.inbox.Watch(bg, viewer, core.On{Kind: core.OnMachine, ID: a.ID}, false))
	if list, err := o.inbox.Watches(bg, viewer); err != nil || len(list) != 2 {
		t.Errorf("%d watches: %v", len(list), err)
	}
	// What was read is deleted later, what was not stays.
	o.wait(100 * 24 * time.Hour)
	_, err = o.tasks.Sweep(bg, core.System("tasks"))
	no(t, err)
	if mine, err = o.inbox.ForMe(bg, viewer, core.Page{}); err != nil || len(mine.Items.Items) == 0 {
		t.Errorf("items went by a clock that nobody can trust yet: %v", err)
	}
	for range 5 { // days on which the clock goes evenly
		o.update(func(tx core.Tx) error { return core.NoteClock(bg, tx, o.now()) })
		o.wait(20 * time.Hour)
	}
	_, err = o.tasks.Sweep(bg, core.System("tasks"))
	no(t, err)
	if mine, err = o.inbox.ForMe(bg, viewer, core.Page{}); err != nil || len(mine.Items.Items) != 0 {
		t.Errorf("after 100 days: %d %v", len(mine.Items.Items), err)
	}
}

// TestQuestions: a manager with the role viewer asks for a date, the team
// answers, and a date that the policy allows becomes the one of the task.
func TestQuestions(t *testing.T) {
	o := newOffice(t)
	m := o.owned("pay-01", "Payment team")
	free := o.machine("free-01")
	o.scanned(m, "x", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	task := o.make(core.NewTasks{Assignee: core.AssigneeInput{UserID: o.hand.UserID}})
	before := len(o.audit())
	q, err := o.requests.Ask(bg, viewer, core.NewRequest{Kind: core.RequestDate, TaskID: task.ID, Text: "The board asks."})
	no(t, err)
	if q.Team == nil || q.Team.ID != o.payments.ID || q.About != task.Title || len(o.audit()) != before+1 {
		t.Errorf("the question: %+v", q)
	}
	if got := o.news(o.mate); got != "asked" {
		t.Errorf("the team has %q", got)
	}
	_, err = o.requests.Ask(bg, viewer, core.NewRequest{Kind: core.RequestDate, TaskID: task.ID})
	wantError(t, err, core.CodeConflict, "asked this already")
	mine, err := o.inbox.ForMe(bg, o.mate, core.Page{})
	no(t, err)
	if len(mine.Asked) != 1 || mine.Items.Items[0].Text != "The board asks." {
		t.Errorf("the page of the team: %+v", mine)
	}
	_, err = o.requests.Answer(bg, o.other, q.ID, core.RequestAnswer{Text: "Not us."})
	wantError(t, err, core.CodeForbidden)
	_, err = o.requests.Answer(bg, o.mate, q.ID, core.RequestAnswer{})
	wantError(t, err, core.CodeInvalid)
	day := core.EndOfDay(o.now().AddDate(0, 0, 4))
	_, err = o.requests.Answer(bg, o.mate, q.ID, core.RequestAnswer{Date: day, Text: "With the next window."})
	no(t, err)
	if d := o.task(task.ID); !d.Task.DueAt.Equal(day) {
		t.Errorf("the date of the task is %v", d.Task.DueAt)
	}
	if got := o.news(viewer); !strings.Contains(got, "answered") {
		t.Errorf("who asked has %q", got)
	}
	_, err = o.requests.Answer(bg, operator, q.ID, core.RequestAnswer{Text: "again"})
	wantError(t, err, core.CodeConflict)

	// An owner text that means a team finds it, one that means nobody goes to
	// the operators.
	q, err = o.requests.Ask(bg, viewer, core.NewRequest{Kind: core.RequestDate, Owner: "PAYMENTS"})
	no(t, err)
	if q.Team == nil || q.Team.ID != o.payments.ID {
		t.Errorf("asked of an owner: %+v", q)
	}
	_, err = o.requests.Ask(bg, viewer, core.NewRequest{Kind: core.RequestDate, Owner: "Somebody"})
	no(t, err)
	q, err = o.requests.Ask(bg, viewer, core.NewRequest{Kind: core.RequestOwner})
	no(t, err)
	if got := o.news(operator); !strings.HasPrefix(got, "asked asked") {
		t.Errorf("the operators have %q", got)
	}
	for _, bad := range []core.NewRequest{{Kind: core.RequestDate}, {Kind: "x"}, {Kind: core.RequestDate, TeamID: "x"}, {Kind: core.RequestDate, Owner: "a\nb"}, {Kind: core.RequestDate, Owner: "x", Text: strings.Repeat("x", 501)}} {
		if _, err := o.requests.Ask(bg, viewer, bad); err == nil {
			t.Errorf("%+v is accepted", bad)
		}
	}
	// Naming an owner answers it.
	_, err = o.requests.NameOwner(bg, o.hand, core.MachineSelection{Filter: &core.MachineFilter{}}, "Data platform")
	wantError(t, err, core.CodeForbidden)
	named, err := o.requests.NameOwner(bg, operator, core.MachineSelection{Filter: &core.MachineFilter{}}, "Data platform")
	no(t, err)
	got := ask(o.bench, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, free.ID) })
	kept := ask(o.bench, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, m.ID) })
	if named.Machines != 1 || got.Owner != "Data platform" || kept.Owner != "Payment team" {
		t.Errorf("named %+v: %q and %q", named, got.Owner, kept.Owner)
	}
	list, err := o.requests.List(bg, viewer, true)
	no(t, err)
	if i := slices.IndexFunc(list, func(x core.Request) bool { return x.ID == q.ID }); i < 0 || list[i].AnsweredAt.IsZero() {
		t.Errorf("the question about owners has no answer: %+v", list)
	}
}

func TestTeams(t *testing.T) {
	o := newOffice(t)
	o.owned("a", "payments", "database") // the owner counts before the tag
	o.machine("b", "Database")
	o.owned("c", "Somebody")
	list, err := o.teams.List(bg, viewer)
	no(t, err)
	if len(list) != 2 || list[1].Machines != 1 || list[0].Machines != 1 || list[1].Handle != "payments" || !slices.Equal(list[1].Owners, []string{"Payments", "Payment team"}) || len(list[1].Members) != 2 {
		t.Errorf("the teams: %+v", list)
	}
	if mine, err := o.teams.Mine(bg, o.hand); err != nil || len(mine) != 1 || mine[0].ID != o.payments.ID {
		t.Errorf("the own teams: %+v %v", mine, err)
	}
	a, err := o.teams.Assignable(bg, viewer)
	no(t, err)
	var names []string
	for _, p := range a.People {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	if strings.Join(names, " ") != "ada hana milo nora otto" || len(a.Teams) != 2 {
		t.Errorf("who can get work: %v and %v", names, a.Teams)
	}
	for name, in := range map[string]core.TeamInput{
		"the name of a user":        {Name: "Otto"},
		"the same handle":           {Name: "data-platform"},
		"an owner of another team":  {Name: "New", Owners: []string{"PAYMENT TEAM"}},
		"a tag of another team":     {Name: "New", Tags: []string{"Database"}},
		"a member that is not here": {Name: "New", Members: []string{core.NewID()}},
		"no word for a mention":     {Name: "Ä"},
		"control characters":        {Name: "a\u202eb"},
		"a tag with a comma":        {Name: "New", Tags: []string{"a,b"}},
	} {
		if _, err := o.teams.Create(bg, admin, in); err == nil || core.AsError(err).Code == core.CodeInternal {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, p := range []core.Principal{viewer, o.hand, operator} {
		_, err := o.teams.Create(bg, p, core.TeamInput{Name: "New"})
		wantError(t, err, core.CodeForbidden)
		_, err = o.teams.Update(bg, p, o.data.ID, core.TeamInput{Name: "New"})
		wantError(t, err, core.CodeForbidden)
		wantError(t, o.teams.Delete(bg, p, o.data.ID), core.CodeForbidden)
	}
	x, err := o.teams.Update(bg, admin, o.data.ID, core.TeamInput{Name: "Data", Tags: []string{"db"}})
	no(t, err)
	if x.Handle != "data" || len(x.Members) != 0 || x.Machines != 0 || x.ID != o.data.ID {
		t.Errorf("after the change: %+v", x)
	}
	no(t, o.teams.Delete(bg, admin, o.data.ID))
	o.audited(admin, core.ActionTeamDelete)
	_, err = o.teams.Get(bg, viewer, o.data.ID)
	wantError(t, err, core.CodeNotFound)
}
