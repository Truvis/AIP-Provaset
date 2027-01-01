package core

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// What a scan means for the work of people: it alone proves a task, it sends
// one back that was reported and is not repaired, and it tells those who watch.

// MachineScanned is one machine of a scan after its findings were stored.
type MachineScanned struct {
	Machine Machine
	ScanID  string
	// ScanAt is when the scan was made, StartedAt when it began to read the
	// machine. A repair that somebody reported later is not judged by it.
	ScanAt, StartedAt time.Time
	Now               time.Time
	Changes           []FindingChange
}

// AfterMachine brings the tasks of a machine up to date and tells the people
// who watch it. It is part of the transaction that stores the findings.
func AfterMachine(ctx context.Context, tx Tx, n Notifier, in MachineScanned) error {
	tasks, err := tx.OpenTasks(ctx, in.Machine.ID)
	if err != nil {
		return err
	}
	for _, t := range tasks {
		if t, err = movedOn(ctx, tx, t, in); err != nil {
			return err
		}
		if err := judge(ctx, tx, n, t, in); err != nil {
			return err
		}
	}
	return tellWatchers(ctx, tx, in)
}

// movedOn turns a task about something that waited for its maker into one about the update, as
// soon as a scan has seen that there is one. Who had it keeps it.
func movedOn(ctx context.Context, tx Tx, t Task, in MachineScanned) (Task, error) {
	if t.Kind != TaskUpdate || !t.Fix.Kind.Waits() {
		return t, nil
	}
	update := t.Fix.Thing()
	if !slices.ContainsFunc(in.Changes, func(c FindingChange) bool { return c.Finding.State == FindingOpen && c.Finding.Fix == update }) {
		return t, nil
	}
	rows, err := tx.TaskMachines(ctx, t.ID)
	if err != nil {
		return t, err
	}
	machines := make([]MachineRef, len(rows))
	for i, m := range rows {
		machines[i] = m.Machine
	}
	t.Fix = update
	t.Title = thingTitle(update, machines)
	if t.Version, err = wantedVersion(ctx, tx, update.Key()); err != nil {
		return t, err
	}
	if err := tx.UpdateTask(ctx, t); err != nil {
		return t, err
	}
	return tx.Task(ctx, t.ID)
}

// judge looks at one machine of a task.
func judge(ctx context.Context, tx Tx, n Notifier, t Task, in MachineScanned) error {
	rows, err := tx.TaskMachines(ctx, t.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rows, func(m TaskMachine) bool { return m.Machine.ID == in.Machine.ID })
	if i < 0 {
		return nil
	}
	row, ref := rows[i], in.Machine.Ref()
	system := System("scan").Actor()
	event := func(kind TaskEventKind) TaskEvent {
		return TaskEvent{TaskID: t.ID, At: in.Now, Kind: kind, ScanID: in.ScanID, Machine: &ref}
	}
	switch row.State {
	case MachineProven:
		if row.ScanID != "" {
			return nil // it was, and still is
		}
	case MachineAccepted:
		return nil
	case MachineGone:
		proven, retired, err := tx.ClosedOn(ctx, t, in.Machine.ID, t.CreatedAt)
		if err != nil {
			return err
		}
		// A detection that was taken back proves nothing. The same goes for a
		// machine that runs another release now: no scan has seen the update.
		if proven > 0 && retired == 0 {
			if err := tx.MarkTaskMachine(ctx, t.ID, in.Machine.ID, in.ScanID, in.Now); err != nil {
				return err
			}
			if err := tx.AddTaskEvents(ctx, []TaskEvent{event(TaskProved)}); err != nil {
				return err
			}
		}
		if t, err = tx.Task(ctx, t.ID); err != nil {
			return err
		}
		if t.State == TaskDone || t.State == TaskGone {
			return endTask(ctx, tx, n, t, in.ScanID, in.Now)
		}
		return nil
	case MachineLeft:
		if row.ScanID != "" {
			if err := tx.MarkTaskMachine(ctx, t.ID, in.Machine.ID, "", time.Time{}); err != nil {
				return err
			}
			if err := tx.AddTaskEvents(ctx, []TaskEvent{event(TaskBack)}); err != nil {
				return err
			}
		}
		if err := joined(ctx, tx, &t, in, event, system); err != nil {
			return err
		}
		return rejected(ctx, tx, n, t, in, event(TaskNotFixed), system)
	}
	return nil
}

// joined takes in the flaws of the same update that this scan has found.
func joined(ctx context.Context, tx Tx, t *Task, in MachineScanned, event func(TaskEventKind) TaskEvent, system Actor) error {
	if t.Kind != TaskUpdate {
		return nil
	}
	e := event(TaskJoined)
	rule := t.RuleDueAt
	for _, c := range in.Changes {
		if c.Finding.State == FindingOpen && slices.Contains(t.Fix.worked(), c.Finding.Fix) && slices.ContainsFunc(c.Events, func(x FindingEvent) bool { return x.Kind == EventOpened || x.Kind == EventReopened }) {
			e.N++
			if c.Finding.DueRule != DueByPerson {
				rule = earlier(rule, c.Finding.DueAt)
			}
		}
	}
	if e.N == 0 {
		return nil
	}
	version, err := wantedVersion(ctx, tx, t.FixKey)
	if err != nil {
		return err
	}
	if version != t.Version || !rule.Equal(t.RuleDueAt) {
		if version != t.Version {
			e.From, e.To = t.Version, version
		}
		t.Version, t.RuleDueAt = version, rule
		if err := tx.UpdateTask(ctx, *t); err != nil {
			return err
		}
	}
	change := WorkChange{}
	if state := workOf(t.Column); state != WorkNone {
		change.State = &state
	}
	if t.DueRule == DueByPerson {
		change.DueAt = &t.DueAt
	}
	if !change.Empty() {
		if err := workOn(ctx, tx, system, *t, change, []string{in.Machine.ID}, in.Now); err != nil {
			return err
		}
	}
	return tx.AddTaskEvents(ctx, []TaskEvent{e})
}

// rejected sends a task back that was reported as done before the scan read the
// machine. The column "To do" says that a repair did not work.
func rejected(ctx context.Context, tx Tx, n Notifier, t Task, in MachineScanned, e TaskEvent, system Actor) error {
	first := t.Column == TaskWaiting && in.StartedAt.After(t.ReportedAt)
	// The other machines of the same scan come after the first one.
	again := !first && t.Column == TaskToDo && !t.NotFixedAt.IsZero() && !t.NotFixedAt.Before(in.ScanAt) && in.ScanAt.After(t.ReportedAt)
	if !first && !again {
		return nil
	}
	if err := tx.AddTaskEvents(ctx, []TaskEvent{e}); err != nil {
		return err
	}
	if first {
		t.Column, t.StateAt, t.NotFixedAt = TaskToDo, in.Now, in.Now
		if err := tx.UpdateTask(ctx, t); err != nil {
			return err
		}
		rows, err := tx.TaskMachines(ctx, t.ID)
		if err != nil {
			return err
		}
		var ids []string
		for _, m := range rows {
			if m.State == MachineLeft {
				ids = append(ids, m.Machine.ID)
			}
		}
		none := WorkNone
		if err := workOn(ctx, tx, system, t, WorkChange{State: &none}, ids, in.Now); err != nil {
			return err
		}
	}
	return tellTask(ctx, tx, n, t, InboxItem{At: in.Now, Kind: InboxNotFixed, On: On{OnTask, t.ID}, N: 1, ScanID: in.ScanID, Once: "scan/" + in.ScanID + "/not_fixed/" + t.ID}, first,
		Notice{Kind: NoticeTaskBack, At: in.Now, Subject: "A scan still found it: " + t.Title, Path: "/tasks/" + t.ID})
}

// tellTask tells those who watch a task and those who have it. notice goes to
// the team when send is true.
func tellTask(ctx context.Context, tx Tx, n Notifier, t Task, item InboxItem, send bool, notice Notice) error {
	people, err := tx.Watchers(ctx, On{OnTask, t.ID})
	if err != nil {
		return err
	}
	if t.Assignee.User != nil {
		people = append(people, t.Assignee.User.ID)
	}
	var team Team
	if t.Assignee.Team != nil {
		if team, err = tx.Team(ctx, t.Assignee.Team.ID); err != nil {
			return err
		}
		for _, m := range team.Members {
			people = append(people, m.ID)
		}
	}
	if err := tellInbox(ctx, tx, people, "", item); err != nil || !send {
		return err
	}
	return tellTeam(ctx, tx, n, team, notice)
}

// endTask stores the end of a task of which nothing is left: done when a scan
// has proven it on every machine, and gone otherwise.
func endTask(ctx context.Context, tx Tx, n Notifier, t Task, scanID string, now time.Time) error {
	was := t.Column
	t.Column, t.StateAt, t.EndedAt, t.EndScanID, t.EndedBy = t.State, now, now, scanID, System("scan").Actor()
	if t.State == TaskGone {
		t.EndReason = "Nothing is left, but no scan has proven the update on every machine."
	}
	if err := tx.UpdateTask(ctx, t); err != nil {
		return err
	}
	if err := tx.AddTaskEvents(ctx, []TaskEvent{{TaskID: t.ID, At: now, Kind: TaskEnded, ScanID: scanID, From: string(was), To: string(t.State), N: t.Proven, Reason: t.EndReason}}); err != nil {
		return err
	}
	kind, notice := InboxDone, Notice{Kind: NoticeTaskDone, At: now, Subject: "Proven by a scan: " + t.Title, Path: "/tasks/" + t.ID}
	if t.State == TaskGone {
		kind, notice.Subject = InboxEnded, "Ended without a proof: "+t.Title
	}
	return tellTask(ctx, tx, n, t, InboxItem{At: now, Kind: kind, On: On{OnTask, t.ID}, N: t.Proven, ScanID: scanID}, true, notice)
}

// tellWatchers makes one entry for each watched thing and scan, whatever the
// number of findings that changed.
func tellWatchers(ctx context.Context, tx Tx, in MachineScanned) error {
	var findings, flaws []string
	for _, c := range in.Changes {
		if slices.ContainsFunc(c.Events, func(e FindingEvent) bool {
			return e.Kind != EventWork && e.Kind != EventNotFixed && e.Kind != EventAcceptanceEnded
		}) {
			findings, flaws = append(findings, c.Finding.ID), append(flaws, c.Finding.DetectionID)
		}
	}
	if len(findings) == 0 {
		return nil
	}
	tell := func(on On, n int) error {
		people, err := tx.Watchers(ctx, on)
		if err != nil {
			return err
		}
		return tellInbox(ctx, tx, people, "", InboxItem{At: in.Now, Kind: InboxChanged, On: on, N: n, ScanID: in.ScanID, Once: "scan/" + in.ScanID + "/" + string(on.Kind) + "/" + on.ID})
	}
	if err := tell(On{OnMachine, in.Machine.ID}, len(findings)); err != nil {
		return err
	}
	flaws, err := tx.WatchedFlaws(ctx, flaws)
	if err != nil {
		return err
	}
	for _, id := range flaws {
		if err := tell(On{OnCVE, id}, 1); err != nil {
			return err
		}
	}
	if findings, err = tx.WatchedFindings(ctx, findings); err != nil {
		return err
	}
	for _, id := range findings {
		if err := tell(On{OnFinding, id}, 1); err != nil {
			return err
		}
	}
	return nil
}

// TellAttackWatchers tells the people who watch a flaw that something else is
// known about attacks on it, once for each content and flaw.
func TellAttackWatchers(ctx context.Context, tx Tx, changes []AttackChange, version int64, now time.Time) error {
	var ids []string
	for _, c := range changes {
		ids = append(ids, c.DetectionID)
	}
	slices.Sort(ids)
	watched, err := tx.WatchedFlaws(ctx, slices.Compact(ids))
	if err != nil {
		return err
	}
	for _, id := range watched {
		on := On{OnCVE, id}
		people, err := tx.Watchers(ctx, on)
		if err != nil {
			return err
		}
		if err := tellInbox(ctx, tx, people, "", InboxItem{At: now, Kind: InboxAttacks, On: on, N: 1, Once: fmt.Sprintf("attacks/%d/%s", version, id)}); err != nil {
			return err
		}
	}
	return nil
}

// AfterScan looks at the saved filters that somebody watches, once a scan has
// ended, and tells of those with another number of matches.
func AfterScan(ctx context.Context, tx Tx, s Scan, now time.Time) error {
	if s.Kind != KindScan {
		return nil
	}
	views, err := tx.WatchedViews(ctx)
	if err != nil {
		return err
	}
	for _, v := range views {
		total, err := countFilter(ctx, tx, v.Filter)
		if err != nil {
			// A filter that cannot be read any more must not keep a scan open.
			if AsError(err).Code == CodeInvalid {
				continue
			}
			return err
		}
		if total.N == v.Last {
			continue
		}
		if err := tx.SetWatchedView(ctx, v.UserID, v.Filter.ID, total.N); err != nil {
			return err
		}
		if err := tellInbox(ctx, tx, []string{v.UserID}, "", InboxItem{At: now, Kind: InboxChanged, On: On{OnView, v.Filter.ID}, N: total.N - v.Last, ScanID: s.ID}); err != nil {
			return err
		}
	}
	return nil
}
