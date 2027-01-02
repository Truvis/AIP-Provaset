package core_test

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// scanOf records a scan of some machines with what each one brought.
func (o *office) scanOf(name string, at time.Time, targets ...core.ScanTarget) core.Scan {
	o.t.Helper()
	s := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: operator.Actor(), Scope: core.ScanScope{All: name == ""}, State: core.ScanCompleted, CreatedAt: at.Add(-10 * time.Minute), StartedAt: at.Add(-10 * time.Minute), FinishedAt: at, Machines: len(targets), ContentVersion: 42}
	for i := range targets {
		t := &targets[i]
		t.FinishedAt = at
		if t.State == "" {
			t.State = core.TargetCompleted
		}
		if t.State == core.TargetFailed {
			s.MachinesFailed++
			s.State = core.ScanCompletedWithErrors
		}
		s.NewExposed += t.New.Exposed
	}
	o.update(func(tx core.Tx) error { return tx.InsertScan(bg, s, targets) })
	return s
}

func TestActivity(t *testing.T) {
	o := newOffice(t)
	activity := core.NewActivityService(o.store, o.now)
	a, b, c := o.owned("pay-01", "Payments"), o.owned("pay-02\u202e<b>", "Payments"), o.owned("db-01", "Data platform")
	list := func(p core.Principal, f core.ActivityFilter) core.ActivityPage {
		t.Helper()
		page, err := activity.List(bg, p, f, core.Page{Limit: core.MaxPageSize})
		no(t, err)
		return page
	}
	titles := func(page core.ActivityPage) string {
		var out []string
		for _, e := range page.Items {
			out = append(out, string(e.Kind)+": "+e.Title)
		}
		return strings.Join(out, "\n")
	}
	// Three machines with many flaws each: a scan, and no entry for a finding.
	var many []*model.Finding
	for i := range 40 {
		many = append(many, benchFinding(fmt.Sprintf("CVE-%d", i), model.VerdictAffectedExposureUnknown, model.LevelLow))
	}
	var ids []string
	for _, m := range []core.Machine{a, b, c} {
		for _, f := range o.scanned(m, "x", many...) {
			ids = append(ids, f.ID)
		}
	}
	day := o.now()
	o.wait(time.Hour)
	target := func(m core.Machine, x core.ScanTarget) core.ScanTarget {
		x.Machine, x.Target = m.Ref(), m.Target
		return x
	}
	scan := o.scanOf("", o.now(), target(a, core.ScanTarget{New: core.NewFindings{Exposed: 1, ExposedIn: []string{"CVE-1"}}}), target(b, core.ScanTarget{New: core.NewFindings{Exposed: 7, ExposedIn: []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6", "CVE-7"}}}),
		target(c, core.ScanTarget{State: core.TargetFailed, Alert: core.NoticeLoginFailed, ErrorKind: core.ErrorLogin}))
	got := titles(list(viewer, core.ActivityFilter{}))
	for _, want := range []string{"scan: All machines: 2 checked, 1 not", "access: db-01: the login failed", "finding: CVE-1 in openssh is new on 2 machines", "finding: 2 more flaws in the same scan"} {
		if strings.Count(got, want) != 1 {
			t.Errorf("%q is not there once:\n%s", want, got)
		}
	}
	// The audit log has login names. The time line has the names of people.
	if !strings.Contains(got, "person: Ada Example saved a team, 2 times") {
		t.Errorf("the entries of the audit log do not name the person:\n%s", got)
	}

	// What somebody does to 120 findings in one go is one entry.
	o.wait(time.Hour)
	for part := range slices.Chunk(ids, 100) {
		_, err := o.findings.Change(bg, operator, core.FindingSelection{IDs: part}, core.WorkChange{Owner: ptr("Shops")})
		no(t, err)
	}
	o.wait(time.Hour)
	_, err := o.findings.Change(bg, admin, core.FindingSelection{IDs: ids[:1]}, core.WorkChange{State: ptr(core.WorkInProgress)})
	no(t, err)
	// A task tells its own story and not that of its findings.
	o.wait(time.Hour)
	task := o.make(core.NewTasks{Selection: core.FindingSelection{IDs: ids[1:3]}, Assignee: core.AssigneeInput{TeamID: o.payments.ID}})
	_, err = o.tasks.Change(bg, o.hand, task.ID, core.TaskChange{State: ptr(core.TaskWaiting)})
	no(t, err)
	_, err = o.comments.Add(bg, o.hand, core.On{Kind: core.OnTask, ID: task.ID}, "Rolled out \x1b[31mnode by node")
	no(t, err)
	_, err = o.requests.Ask(bg, viewer, core.NewRequest{Kind: core.RequestDate, TeamID: o.data.ID})
	no(t, err)
	got = titles(list(viewer, core.ActivityFilter{}))
	for _, want := range []string{"person: Otto Example set the owner to Shops for OpenSSH on 3 machines", "person: Ada Example works on CVE-", "person: Otto Example made a task: Install openssh on ", "person: Hana Example reported as installed: Install openssh", "person: Hana Example wrote on Install openssh on ", "person: Vera Example asks Data platform for a date"} {
		if strings.Count(got, want) != 1 {
			t.Errorf("%q is not there once:\n%s", want, got)
		}
	}
	if strings.ContainsAny(got, "\u202e\x1b") || strings.Contains(got, "stopped work") {
		t.Errorf("the time line has a character that hides, or the findings of the task:\n%q", got)
	}

	// Sign-ins are for admins and auditors, and nobody else sees an address.
	o.update(func(tx core.Tx) error {
		e := viewer.Entry(o.now(), core.ActionLoginFailed, core.Object{})
		e.Outcome, e.Address = core.OutcomeFailed, "10.0.4.7"
		if err := tx.InsertDiscovery(bg, core.Discovery{ID: core.NewID(), Network: "10.1.0.0/24", State: core.DiscoveryCompleted, RequestedBy: operator.Actor(), Found: 12, New: 3, CreatedAt: o.now(), FinishedAt: o.now()}); err != nil {
			return err
		}
		return tx.AddAudit(bg, e)
	})
	auditor := benchUser("aud", core.RoleAuditor)
	for _, p := range []core.Principal{viewer, o.hand, operator, reviewer, auditor, admin} {
		page := list(p, core.ActivityFilter{})
		all := fmt.Sprintf("%+v", page.Items)
		signs, finds := page.Kinds[core.ActivitySignIn] > 0, page.Kinds[core.ActivityDiscovery] > 0
		if want := p.Roles.HasAny(core.RoleAdmin, core.RoleAuditor); signs != want || strings.Contains(all, "10.0.4.7") != want {
			t.Errorf("%s sees sign-ins: %v", p.Name, signs)
		}
		if finds != p.Roles.Has(core.RoleOperator) {
			t.Errorf("%s sees searches: %v", p.Name, finds)
		}
	}

	// Groups have the entries of the list, and say how many belong to none.
	for _, by := range core.ActivityGroupings() {
		groups, err := activity.Groups(bg, viewer, core.ActivityFilter{}, by, core.Page{})
		no(t, err)
		all, n := list(viewer, core.ActivityFilter{}), 0
		for _, g := range groups.Items {
			if n += g.N; g.Key == "" || g.Name == "" && by != core.ActivityByScan && by != core.ActivityByKind || len(g.First) != min(g.N, core.ActivityFirst) || g.Problems > g.N {
				t.Errorf("by %s: %+v", by, g)
			}
		}
		if groups.Entries != all.Total || groups.Total != len(groups.Items) || by != core.ActivityByMachine && n+groups.Loose != all.Total || by == core.ActivityByKind && groups.Loose != 0 {
			t.Errorf("by %s: %d in groups and %d in none, the list has %d", by, n, groups.Loose, all.Total)
		}
	}
	by, err := activity.Groups(bg, viewer, core.ActivityFilter{Kinds: []core.ActivityKind{core.ActivityAccess}}, core.ActivityByMachine, core.Page{})
	no(t, err)
	if len(by.Items) != 1 || by.Items[0].Name != "db-01" || by.Items[0].Problems != 1 {
		t.Errorf("what happened to db-01: %+v", by.Items)
	}
	if _, err := activity.Groups(bg, viewer, core.ActivityFilter{}, "day", core.Page{}); err == nil {
		t.Error("a group that there is not")
	}
	if found := list(viewer, core.ActivityFilter{Query: "NODE by"}); found.Total != 1 || found.Kinds[core.ActivityPerson] < 2 {
		t.Errorf("a search finds %d entries", found.Total)
	}

	// The numbers beside the list are those of the list behind each of them.
	whole := list(admin, core.ActivityFilter{})
	sum := 0
	for _, k := range core.ActivityKinds() {
		part := list(admin, core.ActivityFilter{Kinds: []core.ActivityKind{k}})
		if part.Total != whole.Kinds[k] || len(part.Items) != part.Total {
			t.Errorf("%s: %d entries, the number says %d", k, part.Total, whole.Kinds[k])
		}
		sum += part.Total
	}
	days := 0
	looks := 0
	for _, d := range whole.Days {
		for _, n := range d.Problems {
			looks += n
		}
		for _, n := range d.Kinds {
			days += n
		}
	}
	if sum != whole.Total || days != whole.Total || len(whole.Days) != core.ActivityDays || whole.Days[core.ActivityDays-1].Day != core.DayOf(o.now()) {
		t.Errorf("%d entries, %d by kind, %d by day, %d days", whole.Total, sum, days, len(whole.Days))
	}
	if p := list(admin, core.ActivityFilter{Problems: true}); p.Total != whole.Problems || p.Total == 0 || looks != p.Total {
		t.Errorf("%d problems, the number says %d", p.Total, whole.Problems)
	}
	for _, x := range whole.People {
		if p := list(admin, core.ActivityFilter{ActorID: x.By.ID}); p.Total < x.N {
			t.Errorf("%s has %d entries, the number says %d", x.By.Name, p.Total, x.N)
		}
	}
	mine := list(o.hand, core.ActivityFilter{Mine: true})
	if text := titles(mine); mine.Total != list(o.hand, core.ActivityFilter{}).Mine || !strings.Contains(text, "Hana Example wrote") || strings.Contains(text, "db-01: the login failed") || !strings.Contains(text, "CVE-1 in openssh is new") {
		t.Errorf("what concerns a member of the team:\n%s", text)
	}

	// Page by page the same entries in the same order.
	var first []string
	for page := (core.Page{Limit: 3}); ; {
		part, err := activity.List(bg, admin, core.ActivityFilter{}, page)
		no(t, err)
		for _, e := range part.Items {
			first = append(first, e.ID)
		}
		if page.Cursor = part.Next; page.Cursor == "" {
			break
		}
	}
	var want []string
	for _, e := range whole.Items {
		want = append(want, e.ID)
	}
	if !slices.Equal(first, want) {
		t.Errorf("page by page:\n%v\nat once:\n%v", first, want)
	}
	if n := len(slices.Compact(slices.Sorted(slices.Values(want)))); n != len(want) {
		t.Errorf("%d entries have %d ids", len(want), n)
	}

	// One machine: its scans, and what happened there.
	page := list(viewer, core.ActivityFilter{MachineID: c.ID})
	if text := titles(page); !strings.Contains(text, "db-01: the login failed") || !strings.Contains(text, "scan: ") || strings.Contains(text, "CVE-1 in openssh") {
		t.Errorf("the machine db-01:\n%s", text)
	}
	if page = list(viewer, core.ActivityFilter{Owner: "payments"}); strings.Contains(titles(page), "db-01") {
		t.Errorf("the machines of Payments:\n%s", titles(page))
	}
	if page = list(viewer, core.ActivityFilter{Days: 1, To: day.Add(-48 * time.Hour)}); page.Total != 0 {
		t.Errorf("before the first day: %s", titles(page))
	}
	_, err = activity.List(bg, viewer, core.ActivityFilter{Days: 93}, core.Page{})
	wantError(t, err, core.CodeInvalid)
	_, err = activity.List(bg, viewer, core.ActivityFilter{}, core.Page{Cursor: "x"})
	wantError(t, err, core.CodeInvalid)

	// The export has the same rows, makes no formula, and is in the audit log.
	var file bytes.Buffer
	n, err := activity.Export(bg, viewer, core.ActivityFilter{}, core.ExportOptions{Format: core.ExportCSV}, &file)
	no(t, err)
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(file.Bytes(), []byte("\ufeff")))).ReadAll()
	no(t, err)
	if len(rows) != n+1 || n != list(viewer, core.ActivityFilter{}).Total {
		t.Errorf("the export says %d and has %d rows", n, len(rows)-1)
	}
	o.audited(viewer, core.ActionActivityExport)
	_ = scan
}

// TestActivityTellsOfAStop: who opens the time line after an emergency sees that
// everything was stopped, by whom and why, and when it went on.
func TestActivityTellsOfAStop(t *testing.T) {
	o := newOffice(t)
	gate := new(core.Gate)
	scans := core.NewScanService(o.store, o.engine, o.now)
	scans.SetStop(core.StopOptions{Gate: gate})
	_, err := scans.StopAll(bg, operator, "The line of plant 2 stands still \u202e<b>")
	no(t, err)
	o.wait(time.Hour)
	_, err = scans.GoOn(bg, operator)
	no(t, err)
	o.wait(time.Hour)
	page, err := core.NewActivityService(o.store, o.now).List(bg, viewer, core.ActivityFilter{Kinds: []core.ActivityKind{core.ActivityPerson}}, core.Page{})
	no(t, err)
	if len(page.Items) != 3 { // and the teams of the office
		t.Fatalf("%d entries: %+v", len(page.Items), page.Items)
	}
	on, stop := page.Items[0], page.Items[1]
	if !strings.HasSuffix(on.Title, "lifted the stop of everything") || on.Problem {
		t.Errorf("the end of the stop: %+v", on)
	}
	if !strings.HasSuffix(stop.Title, "stopped everything") || !stop.Problem || !strings.Contains(stop.Detail, "The line of plant 2 stands still") || strings.Contains(stop.Detail, "\u202e") {
		t.Errorf("the stop: %+v", stop)
	}
}

// TestWorkAfterAClockThatRanAhead: people worked while the clock of the server was 25 days
// ahead. Then it is right again. Nothing of their work is lost or in the way, and the time
// line says that some of it is still to come.
func TestWorkAfterAClockThatRanAhead(t *testing.T) {
	const far = 25 * 24 * time.Hour
	o := newOffice(t)
	activity := core.NewActivityService(o.store, o.now)
	m := o.owned("pay-01", "Payments")
	f := o.scanned(m, "one", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))["CVE-1"]
	later := func() int {
		t.Helper()
		page, err := activity.List(bg, admin, core.ActivityFilter{}, core.Page{Limit: core.MaxPageSize})
		no(t, err)
		return page.Later
	}
	if n := later(); n != 0 {
		t.Errorf("%d entries are still to come", n)
	}
	o.wait(far)
	task := o.make(core.NewTasks{Selection: core.FindingSelection{IDs: []string{f.ID}}, Assignee: core.AssigneeInput{TeamID: o.payments.ID}})
	_, err := o.comments.Add(bg, operator, core.On{Kind: core.OnTask, ID: task.ID}, "@milo please look")
	no(t, err)
	o.scanOf("", o.now(), core.ScanTarget{Machine: m.Ref(), Target: m.Target})
	_, err = o.tasks.Sweep(bg, core.System("tasks"))
	no(t, err)

	o.wait(time.Hour - far)
	if n := later(); n == 0 {
		t.Error("the time line does not say that something is still to come")
	}
	if !strings.Contains(o.news(o.mate), "mention") {
		t.Error("the message about a comment is gone")
	}
	changed, err := o.tasks.Change(bg, o.mate, task.ID, core.TaskChange{Assignee: &core.AssigneeInput{UserID: o.mate.UserID}, State: ptr(core.TaskWaiting)})
	no(t, err)
	if changed.Task.State != core.TaskWaiting || changed.Task.Assignee.User == nil {
		t.Errorf("%+v", changed)
	}
	if _, err := o.comments.Add(bg, o.mate, core.On{Kind: core.OnTask, ID: task.ID}, "done tomorrow"); err != nil {
		t.Error(err)
	}
	_, err = o.tasks.Sweep(bg, core.System("tasks"))
	no(t, err)
	if !strings.Contains(o.news(o.mate), "mention") {
		t.Error("the inbox was emptied")
	}
}
