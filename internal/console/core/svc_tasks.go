package core

import (
	"cmp"
	"context"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Actions of tasks in the audit log.
const (
	ActionTaskCreate Action = "task.create"
	ActionTaskChange Action = "task.change"
	ActionTaskCheck  Action = "task.check"
)

// TaskService implements Tasks.
type TaskService struct {
	UnimplementedTasks
	store    Store
	engine   Engine
	notifier Notifier
	now      func() time.Time
	// product is the name of the console and address its public address, for
	// a calendar.
	product, address string
}

// NewTaskService makes the service. notifier and now may be nil.
func NewTaskService(store Store, engine Engine, notifier Notifier, product, address string, now func() time.Time) *TaskService {
	return &TaskService{store: store, engine: engine, notifier: notifier, product: product, address: strings.TrimSuffix(address, "/"), now: clock(now)}
}

// viewerOf finds the teams of a person and who else is in them.
func viewerOf(ctx context.Context, r Reader, p Principal) (viewer, error) {
	v := viewer{userID: p.UserID}
	if p.UserID == "" {
		return v, nil
	}
	teams, err := r.Teams(ctx)
	for _, t := range teams {
		if !t.has(p.UserID) {
			continue
		}
		v.teams = append(v.teams, t.ID)
		for _, m := range t.Members {
			if m.ID != p.UserID && !slices.Contains(v.mates, m.ID) {
				v.mates = append(v.mates, m.ID)
			}
		}
	}
	return v, err
}

// tasksFor reads the tasks that a filter can leave: the open ones, and those
// that ended lately when the filter does not exclude them. There are at most
// MaxOpenTasks open ones, so the rest is done here and not in SQL.
func tasksFor(ctx context.Context, r Reader, p Principal, f TaskFilter, sort TaskSort, now time.Time) (list []Task, all []Task, v viewer, err error) {
	if v, err = viewerOf(ctx, r, p); err != nil {
		return nil, nil, v, err
	}
	if all, err = r.OpenTasks(ctx, f.MachineID); err != nil {
		return nil, nil, v, err
	}
	list = slices.Clone(all)
	if len(f.States) == 0 || slices.ContainsFunc(f.States, func(s TaskState) bool { return !s.Open() }) {
		ended, err := r.EndedTasks(ctx, now.AddDate(0, 0, -cmp.Or(f.EndedWithin, TaskEndedDays)), maxEndedListed)
		if err != nil {
			return nil, nil, v, err
		}
		if f.MachineID != "" {
			ended = nil // the page of a machine shows what is still to do there
		}
		list = append(list, ended...)
	}
	list = slices.DeleteFunc(list, func(t Task) bool { return !f.matches(t, v, now) })
	sortTasks(list, sort, now)
	return list, all, v, nil
}

// cutPage is one page of a list that is in memory. The cursor is the id of the
// last row, so a row that comes or goes above it repeats and hides nothing.
func cutPage[T any](items []T, page Page, id func(T) string) (List[T], error) {
	from := 0
	if page.Cursor != "" {
		i := slices.IndexFunc(items, func(x T) bool { return id(x) == page.Cursor })
		if i < 0 {
			return List[T]{Items: []T{}}, Invalidf("cursor", "The position in the list is not valid. Open the list again.")
		}
		from = i + 1
	}
	to := min(from+page.Size(), len(items))
	out := List[T]{Items: append([]T{}, items[from:to]...)}
	if to < len(items) {
		out.Next = id(items[to-1])
	}
	return out, nil
}

func (s *TaskService) List(ctx context.Context, p Principal, f TaskFilter, sort TaskSort, page Page) (List[Task], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[Task]{}, err
	}
	if sort == "" {
		sort = SortTaskUrgency
	}
	if !slices.Contains(TaskSorts(), sort) {
		return List[Task]{}, Invalidf("sort", "There is no order %q.", Visible(string(sort), 40))
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Task], error) {
		list, _, _, err := tasksFor(ctx, r, p, f, sort, now)
		if err != nil {
			return List[Task]{Items: []Task{}}, err
		}
		return cutPage(list, page, func(t Task) string { return t.ID })
	})
}

func (s *TaskService) Board(ctx context.Context, p Principal, f TaskFilter) (TaskBoard, error) {
	if err := p.Require(RoleViewer); err != nil {
		return TaskBoard{}, err
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (TaskBoard, error) { return taskBoard(ctx, r, p, f, now) })
}

func taskBoard(ctx context.Context, r Reader, p Principal, f TaskFilter, now time.Time) (TaskBoard, error) {
	var out TaskBoard
	list, all, v, err := tasksFor(ctx, r, p, f, SortTaskUrgency, now)
	if err != nil {
		return out, err
	}
	for _, state := range TaskColumns() {
		c := TaskColumn{State: state, Tasks: []Task{}}
		for _, t := range list {
			if t.State == state {
				if c.Total++; len(c.Tasks) < MaxColumn {
					c.Tasks = append(c.Tasks, t)
				}
			}
		}
		out.Columns = append(out.Columns, c)
	}
	out.Counts = countTasks(all, v, now)
	return out, nil
}

func countTasks(all []Task, v viewer, now time.Time) (n TaskCounts) {
	one := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	for _, t := range all {
		if !t.State.Open() {
			continue
		}
		n.Open++
		n.Late += one(t.Overdue(now))
		n.KEV += one(t.KEV)
		n.Waiting += one(t.State == TaskWaiting)
		n.Mine += one(TaskFilter{Mine: true}.matches(t, v, now))
		n.MyTeam += one(TaskFilter{MyTeam: true}.matches(t, v, now))
		n.Nobody += one(t.Assignee.Nobody())
	}
	return n
}

func (s *TaskService) Get(ctx context.Context, p Principal, id string) (TaskDetail, error) {
	if err := p.Require(RoleViewer); err != nil {
		return TaskDetail{}, err
	}
	if err := checkID(id, "task"); err != nil {
		return TaskDetail{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (TaskDetail, error) { return taskDetail(ctx, r, p, id) })
}

// maxMore is the most machines that a task offers to take in.
const maxMore = 200

func taskDetail(ctx context.Context, r Reader, p Principal, id string) (d TaskDetail, err error) {
	if d.Task, err = r.Task(ctx, id); err != nil {
		return d, err
	}
	if d.Rows, err = r.TaskMachines(ctx, id); err != nil {
		return d, err
	}
	rank := func(m TaskMachine) int {
		return slices.Index([]TaskMachineState{MachineLeft, MachineAccepted, MachineGone, MachineProven}, m.State)
	}
	slices.SortStableFunc(d.Rows, func(a, b TaskMachine) int {
		return cmp.Or(rank(a)-rank(b), cmp.Compare(strings.ToLower(a.Machine.Name), strings.ToLower(b.Machine.Name)))
	})
	ids := make([]string, len(d.Rows))
	for i, m := range d.Rows {
		ids[i] = m.Machine.ID
	}
	teams, err := r.TeamsOfMachines(ctx, ids)
	if err != nil {
		return d, err
	}
	for _, t := range teams {
		if !slices.Contains(d.Teams, t) {
			d.Teams = append(d.Teams, t)
		}
	}
	slices.SortFunc(d.Teams, func(a, b TeamRef) int { return cmp.Compare(a.Name, b.Name) })
	if t := d.Task; t.Kind == TaskUpdate {
		d.Kernel = t.Fix.Kernel()
		installed, err := r.InstalledPackages(ctx, t.Fix, "")
		if err != nil {
			return d, err
		}
		d.Command, d.CommandNote = UpdateOf(t.Fix, installed)
		programs, err := r.ProgramsOf(ctx, []string{t.FixKey}, ids)
		if err != nil {
			return d, err
		}
		restart := RestartOf(t.Fix, programs[t.FixKey])
		d.Restart = &restart
		if t.EndedAt.IsZero() {
			pairs, _, err := r.TaskPairs(ctx, FindingSelection{Filter: &FindingFilter{FixKey: t.FixKey, States: []FindingState{FindingOpen}}}, false)
			if err != nil {
				return d, err
			}
			for _, x := range pairs {
				if !x.InTask && len(d.More) < maxMore {
					d.More = append(d.More, x.Machine)
				}
			}
		}
	}
	if d.Watching, err = r.Watching(ctx, p.UserID, On{OnTask, id}); err != nil {
		return d, err
	}
	if p.Roles.Has(RoleContributor) && d.Task.EndedAt.IsZero() {
		own, err := teamsOf(ctx, r, p)
		if err != nil {
			return d, err
		}
		if d.MayChange, err = own.task(ctx, r, d.Task); err != nil {
			return d, err
		}
	}
	return d, nil
}

func (s *TaskService) History(ctx context.Context, p Principal, id string, page Page) (List[TaskEvent], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[TaskEvent]{}, err
	}
	if err := checkID(id, "task"); err != nil {
		return List[TaskEvent]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[TaskEvent], error) {
		if _, err := r.Task(ctx, id); err != nil {
			return List[TaskEvent]{}, err
		}
		return r.TaskEvents(ctx, id, page)
	})
}

func (s *TaskService) OfFindings(ctx context.Context, p Principal, ids []string) (map[string]TaskRef, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	if len(ids) > MaxPageSize {
		return nil, Invalidf("ids", "At most %d findings can be named in one call.", MaxPageSize)
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (map[string]TaskRef, error) { return r.TasksOfFindings(ctx, ids) })
}

// plan divides a selection into tasks. byTask has the machines of each one.
func plan(ctx context.Context, r Reader, in NewTasks) (out TaskPlan, byTask [][]MachineRef, err error) {
	out.Tasks = []PlannedTask{}
	if err := in.Selection.Check(); err != nil {
		return out, nil, err
	}
	if in.Split != SplitNot && in.Split != SplitOwner {
		return out, nil, Invalidf("split", "Tasks are split by owner or not at all.")
	}
	pairs, closed, err := r.TaskPairs(ctx, in.Selection, in.Setting)
	if err != nil {
		return out, nil, err
	}
	out.Closed = closed
	if in.Thing != nil {
		pairs = oneThing(*in.Thing, pairs)
	} else if !in.Setting {
		if pairs, err = wholeUpdates(ctx, r, pairs); err != nil {
			return out, nil, err
		}
	}
	type key struct{ what, owner string }
	place := map[key]int{}
	for _, x := range pairs {
		switch {
		case in.Thing == nil && !in.Setting && x.Fix.Kind != FixUpdate && x.Fix.Kind != FixSubscription:
			out.NoUpdate += x.Findings
			continue
		case x.InTask:
			out.InTasks++
			continue
		}
		k := key{what: StoredFix(x.Fix)}
		if in.Setting {
			k.what = x.Detection
		}
		if in.Split == SplitOwner {
			k.owner = strings.ToLower(x.Owner)
		}
		i, known := place[k]
		if !known {
			i = len(out.Tasks)
			place[k] = i
			t := Task{Kind: TaskUpdate, Fix: x.Fix, FixKey: x.Fix.Key(), Package: x.Fix.Package, System: FixSystem(x.Fix), Column: TaskToDo}
			if in.Setting {
				t = Task{Kind: TaskSetting, Fix: x.Fix, DetectionID: x.Detection, Package: x.Fix.Package, System: FixSystem(x.Fix), Column: TaskToDo}
			}
			p := PlannedTask{Task: t}
			if in.Split == SplitOwner {
				p.Owner = x.Owner
			}
			out.Tasks, byTask = append(out.Tasks, p), append(byTask, nil)
		}
		out.Tasks[i].Task.add(x)
		byTask[i] = append(byTask[i], x.Machine)
	}
	if in.Setting && len(out.Tasks) > 1 && in.Split == SplitNot {
		return out, nil, Invalidf("setting", "A setting is about one flaw. Choose findings of one detection.")
	}
	for i := range out.Tasks {
		t := &out.Tasks[i].Task
		t.Title = TaskTitle(t.Kind, t.Package, t.DetectionID, byTask[i])
		if in.Thing != nil {
			t.Title = thingTitle(t.Fix, byTask[i])
		}
		t.Names = byTask[i][:min(len(byTask[i]), MaxTaskNames)]
		if !in.DueAt.IsZero() {
			t.DueAt, t.DueRule = in.DueAt, DueByPerson
		}
		if in.Split == SplitOwner && in.Assignee == (AssigneeInput{}) {
			team, err := teamOfOwner(ctx, r, out.Tasks[i].Owner)
			if err != nil {
				return out, nil, err
			}
			t.Assignee.Team = team
		}
		t.Place()
	}
	return out, byTask, nil
}

// oneThing makes one piece of work out of all that a vulnerability has on each machine. The
// task is about what somebody can do there. Only when there is nothing of that it is about
// what waits for the maker, and moves on when the maker has repaired it (movedOn).
func oneThing(thing Fix, pairs []TaskPair) []TaskPair {
	lead := Fix{}
	for _, k := range fixOrder {
		if lead.Kind == "" && slices.ContainsFunc(pairs, func(x TaskPair) bool { return x.Fix.Kind == k }) {
			lead = thing
			if lead.Kind = k; slices.Contains(WorkedKinds(), k) {
				lead.Kind = FixUpdate
			}
		}
	}
	waits := lead.Kind.Waits()
	place := map[string]int{}
	var out []TaskPair
	for _, x := range pairs {
		if x.Fix.Kind.Waits() != waits {
			continue
		}
		i, known := place[x.Machine.ID]
		if x.Fix = lead; !known {
			place[x.Machine.ID] = len(out)
			out = append(out, x)
			continue
		}
		o := &out[i]
		o.Findings, o.Exposed, o.ByVersion, o.KEV, o.InTask = o.Findings+x.Findings, o.Exposed+x.Exposed, o.ByVersion+x.ByVersion, o.KEV || x.KEV, o.InTask || x.InTask
		if x.Attacks.Weight() > o.Attacks.Weight() {
			o.Attacks = x.Attacks
		}
		o.DueAt, o.RuleDueAt = earlier(o.DueAt, x.DueAt), earlier(o.RuleDueAt, x.RuleDueAt)
	}
	return out
}

// wholeUpdates counts everything that an update ends on a machine. Somebody can
// choose one finding of a package, and its task has all of them: their number,
// their earliest date, and whether attackers use one.
func wholeUpdates(ctx context.Context, r Reader, pairs []TaskPair) ([]TaskPair, error) {
	type place struct{ fix, machine string }
	fixes, machines, chosen := map[string]bool{}, map[string]bool{}, map[place]int{}
	for i, x := range pairs {
		if (x.Fix.Kind == FixUpdate || x.Fix.Kind == FixSubscription) && !x.InTask {
			fixes[x.Fix.Key()], machines[x.Machine.ID], chosen[place{StoredFix(x.Fix), x.Machine.ID}] = true, true, i
		}
	}
	if len(chosen) == 0 {
		return pairs, nil
	}
	f := FindingFilter{States: []FindingState{FindingOpen}, Fixes: slices.Sorted(maps.Keys(fixes)), Machines: slices.Sorted(maps.Keys(machines))}
	all, _, err := r.TaskPairs(ctx, FindingSelection{Filter: &f}, false)
	if err != nil {
		return nil, err
	}
	pairs = slices.Clone(pairs)
	for _, x := range all {
		if i, ok := chosen[place{StoredFix(x.Fix), x.Machine.ID}]; ok {
			pairs[i] = x
		}
	}
	return pairs, nil
}

func (s *TaskService) Plan(ctx context.Context, p Principal, in NewTasks) (TaskPlan, error) {
	if err := p.Require(RoleOperator); err != nil {
		return TaskPlan{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (TaskPlan, error) {
		out, _, err := plan(ctx, r, in)
		now := s.now()
		for i := range out.Tasks { // as Create would write them
			t := &out.Tasks[i].Task
			t.CreatedBy, t.CreatedAt, t.StateAt = p.Actor(), now, now
		}
		return out, err
	})
}

// assignee reads who is named. A person must be able to work on a task.
func assignee(ctx context.Context, r Reader, in AssigneeInput) (Assignee, error) {
	switch {
	case in.UserID != "":
		u, err := r.User(ctx, in.UserID)
		if err != nil || !worker(u) {
			if err != nil && AsError(err).Code != CodeNotFound {
				return Assignee{}, err
			}
			return Assignee{}, Invalidf("assignee", "This person cannot work on tasks. The account needs the role contributor or operator.")
		}
		ref := u.Ref()
		return Assignee{User: &ref}, nil
	case in.TeamID != "":
		t, err := r.Team(ctx, in.TeamID)
		if err != nil {
			if AsError(err).Code != CodeNotFound {
				return Assignee{}, err
			}
			return Assignee{}, Invalidf("assignee", "This team does not exist, or no longer.")
		}
		ref := t.Ref()
		return Assignee{Team: &ref}, nil
	}
	return Assignee{}, nil
}

// tellAssigned puts a task on "For me" of the one who got it, or of everybody
// in the team, and sends the team a message.
func tellAssigned(ctx context.Context, tx Tx, n Notifier, p Principal, t Task, now time.Time) error {
	var ids []string
	switch {
	case t.Assignee.User != nil:
		ids = []string{t.Assignee.User.ID}
		if err := watchOwn(ctx, tx, t.Assignee.User.ID, On{OnTask, t.ID}, now); err != nil {
			return err
		}
	case t.Assignee.Team != nil:
		team, err := tx.Team(ctx, t.Assignee.Team.ID)
		if err != nil {
			return err
		}
		for _, m := range team.Members {
			ids = append(ids, m.ID)
		}
		notice := Notice{Kind: NoticeTask, At: now, Subject: "New task for " + team.Name + ": " + t.Title, Path: "/tasks/" + t.ID}
		if !t.DueAt.IsZero() {
			notice.Lines = append(notice.Lines, "Due on "+t.DueAt.UTC().Format("2 January 2006"))
		}
		if t.KEV {
			notice.Lines = append(notice.Lines, "Attackers use a flaw that it ends.")
		}
		if err := tellTeam(ctx, tx, n, team, notice); err != nil {
			return err
		}
	}
	return tellInbox(ctx, tx, ids, p.UserID, InboxItem{At: now, Kind: InboxAssigned, On: On{OnTask, t.ID}, By: p.Actor()})
}

// tellInbox gives an item to people, but not to the one who did it.
func tellInbox(ctx context.Context, tx Tx, userIDs []string, not string, item InboxItem) error {
	var items []InboxItem
	for _, id := range userIDs {
		if id != "" && id != not && !slices.ContainsFunc(items, func(x InboxItem) bool { return x.UserID == id }) {
			item.ID, item.UserID = NewID(), id
			items = append(items, item)
		}
	}
	return tx.AddInbox(ctx, items)
}

func (s *TaskService) Create(ctx context.Context, p Principal, in NewTasks) ([]Task, error) {
	if err := p.Require(RoleOperator); err != nil {
		return nil, err
	}
	now := s.now()
	made := []Task{}
	return made, s.store.Update(ctx, func(tx Tx) (err error) {
		made, err = s.create(ctx, tx, p, in, now)
		return err
	})
}

func (s *TaskService) create(ctx context.Context, tx Tx, p Principal, in NewTasks, now time.Time) ([]Task, error) {
	made := []Task{}
	return made, func() error {
		to, err := assignee(ctx, tx, in.Assignee)
		if err != nil {
			return err
		}
		plan, machines, err := plan(ctx, tx, in)
		switch {
		case err != nil:
			return err
		case len(plan.Tasks) == 0 && plan.InTasks > 0:
			return Conflictf("An open task has all of this already.")
		case len(plan.Tasks) == 0:
			return Conflictf("No update ends one of these findings, so there is nothing to install.")
		case len(plan.Tasks) > MaxNewTasks:
			return Invalidf("ids", "This would make %d tasks, and at most %d can be made in one step. Choose fewer findings.", len(plan.Tasks), MaxNewTasks)
		}
		open, err := tx.OpenTasks(ctx, "")
		if err != nil {
			return err
		}
		if len(open)+len(plan.Tasks) > MaxOpenTasks {
			return Conflictf("There would be more than %d open tasks. Finish or cancel some of them first.", MaxOpenTasks)
		}
		for i, x := range plan.Tasks {
			t := x.Task
			t.ID, t.CreatedBy, t.CreatedAt, t.StateAt = NewID(), p.Actor(), now, now
			if !to.Nobody() {
				t.Assignee = to
			}
			if t.Kind == TaskUpdate {
				if t.Version, err = wantedVersion(ctx, tx, t.FixKey); err != nil {
					return err
				}
			}
			ids := make([]string, len(machines[i]))
			for k, m := range machines[i] {
				ids[k] = m.ID
			}
			if err := tx.InsertTask(ctx, t, ids); err != nil {
				return err
			}
			if err := tx.AddTaskEvents(ctx, []TaskEvent{{TaskID: t.ID, At: now, Kind: TaskCreated, By: p.Actor(), To: t.Assignee.Label(), N: len(ids)}}); err != nil {
				return err
			}
			if err := s.toFindings(ctx, tx, p, t, WorkNone, in.DueAt, ids, now); err != nil {
				return err
			}
			if err := watchOwn(ctx, tx, p.UserID, On{OnTask, t.ID}, now); err != nil {
				return err
			}
			if err := tellAssigned(ctx, tx, s.notifier, p, t, now); err != nil {
				return err
			}
			e := p.Entry(now, ActionTaskCreate, Object{Kind: "task", ID: t.ID, Name: t.Title})
			e.Details = map[string]string{"machines": strconv.Itoa(len(ids)), "assignee": t.Assignee.Label()}
			if err := tx.AddAudit(ctx, e); err != nil {
				return err
			}
			if t, err = tx.Task(ctx, t.ID); err != nil {
				return err
			}
			made = append(made, t)
		}
		return nil
	}()
}

// wantedVersion is what an update has to reach now.
func wantedVersion(ctx context.Context, r Reader, key string) (string, error) {
	list, err := r.FindingsByFix(ctx, FindingFilter{FixKey: key, States: []FindingState{FindingOpen, FindingAccepted, FindingFalseAlarm}}, Page{Limit: 1})
	if err != nil || len(list.Items) == 0 {
		return "", err
	}
	return list.Items[0].FixedVersion, nil
}

// toFindings writes the work state and the date of a task to its open
// findings on some machines. The zero time leaves the dates alone.
func (s *TaskService) toFindings(ctx context.Context, tx Tx, p Principal, t Task, state WorkState, due time.Time, machines []string, now time.Time) error {
	change := WorkChange{State: &state}
	if !due.IsZero() {
		change.DueAt = &due
	}
	return workOn(ctx, tx, p.Actor(), t, change, machines, now)
}

func workOn(ctx context.Context, tx Tx, by Actor, t Task, change WorkChange, machines []string, now time.Time) error {
	change.ByTask = true
	for part := range slices.Chunk(machines, 500) {
		f := t.findings(part...)
		if _, err := tx.ChangeWork(ctx, FindingSelection{Filter: &f}, change, by, now); err != nil {
			return err
		}
	}
	return nil
}

// workOf is the work state of the findings of a task in a column.
func workOf(s TaskState) WorkState {
	switch s {
	case TaskInProgress:
		return WorkInProgress
	case TaskWaiting:
		return WorkReportedFixed
	}
	return WorkNone
}

// ended is the refusal of a change of a task that has ended.
func (t Task) ended() error {
	if t.EndedAt.IsZero() {
		return nil
	}
	return Conflictf("This task has ended: %s. Make a new one when there is more to do.", strings.ToLower(TaskStateLabel(t.State)))
}

func (s *TaskService) Change(ctx context.Context, p Principal, id string, in TaskChange) (TaskDetail, error) {
	if err := p.Require(RoleContributor); err != nil {
		return TaskDetail{}, err
	}
	if err := checkID(id, "task"); err != nil {
		return TaskDetail{}, err
	}
	if err := in.Check(); err != nil {
		return TaskDetail{}, err
	}
	now := s.now()
	var out TaskDetail
	return out, s.store.Update(ctx, func(tx Tx) (err error) {
		if err := s.change(ctx, tx, p, id, in, now); err != nil {
			return err
		}
		out, err = taskDetail(ctx, tx, p, id)
		return err
	})
}

func (s *TaskService) change(ctx context.Context, tx Tx, p Principal, id string, in TaskChange, now time.Time) error {
	t, err := tx.Task(ctx, id)
	if err != nil {
		return err
	}
	if err := t.ended(); err != nil {
		return err
	}
	own, err := teamsOf(ctx, tx, p)
	if err != nil {
		return err
	}
	if ok, err := own.task(ctx, tx, t); err != nil {
		return err
	} else if !ok {
		return notYours("This task")
	}
	rows, err := tx.TaskMachines(ctx, id)
	if err != nil {
		return err
	}
	var machines []string
	for _, m := range rows {
		if !m.Removed {
			machines = append(machines, m.Machine.ID)
		}
	}
	details := map[string]string{}
	var events []TaskEvent
	event := func(kind TaskEventKind, from, to string) {
		events = append(events, TaskEvent{TaskID: id, At: now, Kind: kind, By: p.Actor(), From: from, To: to})
	}
	given := false // to somebody new

	if in.Take {
		if p.UserID == "" {
			return &Error{Code: CodeForbidden, Message: "Only a person can take a task."}
		}
		in.Assignee = &AssigneeInput{UserID: p.UserID}
	}
	if in.State != nil && *in.State == TaskInProgress && in.Assignee == nil && t.Assignee.User == nil && p.UserID != "" && own.user != "" {
		in.Assignee = &AssigneeInput{UserID: p.UserID} // who begins has it
	}
	if in.Assignee != nil {
		to, err := assignee(ctx, tx, *in.Assignee)
		if err != nil {
			return err
		}
		// A contributor gives work to the own teams and not to others.
		if ok, err := own.task(ctx, tx, Task{ID: t.ID, Assignee: to}); err != nil {
			return err
		} else if !ok && !to.Nobody() {
			return notYours("The one you name")
		}
		if from := t.Assignee; from.Label() != to.Label() || from.User == nil != (to.User == nil) {
			event(TaskAssigned, from.Label(), to.Label())
			details["assignee"] = to.Label()
			t.Assignee, given = to, true
		}
	}
	change := WorkChange{}
	if in.DueAt != nil && !in.DueAt.Equal(t.DueAt) {
		due := *in.DueAt
		if !own.all && !t.RuleDueAt.IsZero() && due.After(t.RuleDueAt) {
			return &Error{Code: CodeForbidden, Field: "due_at", Message: "The policy wants this done by " + t.RuleDueAt.UTC().Format("2 January 2006") + ". An operator can set a later date, or accept the risk until then."}
		}
		if !due.IsZero() && due.After(now.AddDate(0, 0, MaxTargetDays)) {
			return Invalidf("due_at", "A date lies at most %d days ahead.", MaxTargetDays)
		}
		event(TaskDated, dayText(t.DueAt), dayText(due))
		details["due_at"] = cmp.Or(dayText(due), "from the policy")
		if t.DueAt, t.DueRule = due, DueByPerson; due.IsZero() {
			t.DueRule = ""
		}
		change.DueAt = &due
	}
	if in.TicketURL != nil && *in.TicketURL != t.TicketURL {
		event(TaskTicket, t.TicketURL, *in.TicketURL)
		details["ticket_url"], t.TicketURL = *in.TicketURL, *in.TicketURL
	}
	was := t.Column
	if in.State != nil && (*in.State != was || *in.State == TaskWaiting) {
		to := *in.State
		details["state"] = string(to)
		t.StateAt = now
		work := workOf(to)
		change.State = &work
		switch to {
		case TaskCancelled:
			t.EndedAt, t.EndedBy, t.EndReason = now, p.Actor(), in.Reason
			events = append(events, TaskEvent{TaskID: id, At: now, Kind: TaskEnded, By: p.Actor(), From: string(was), To: string(to), Reason: in.Reason})
		case TaskWaiting:
			t.ReportedAt, t.ReportedBy, t.NotFixedAt = now, p.Actor(), time.Time{}
			if was != to {
				event(TaskMoved, string(was), string(to))
			}
		default:
			event(TaskMoved, string(was), string(to))
		}
		t.Column = to
	}
	if len(events) == 0 && change.Empty() {
		return nil
	}
	if err := tx.UpdateTask(ctx, t); err != nil {
		return err
	}
	if !change.Empty() {
		if err := workOn(ctx, tx, p.Actor(), t, change, machines, now); err != nil {
			return err
		}
	}
	if err := tx.AddTaskEvents(ctx, events); err != nil {
		return err
	}
	on := On{OnTask, id}
	if err := watchOwn(ctx, tx, p.UserID, on, now); err != nil {
		return err
	}
	if given {
		if err := tellAssigned(ctx, tx, s.notifier, p, t, now); err != nil {
			return err
		}
	}
	if t.Column == TaskCancelled {
		watchers, err := tx.Watchers(ctx, on)
		if err != nil {
			return err
		}
		if err := tellInbox(ctx, tx, watchers, p.UserID, InboxItem{At: now, Kind: InboxCancelled, On: on, By: p.Actor()}); err != nil {
			return err
		}
	} else if in.Reason != "" {
		if _, err := addComment(ctx, tx, s.notifier, p, Comment{ID: NewID(), On: on, At: now, By: p.Actor(), Text: in.Reason, UserID: p.UserID, Name: t.Title}); err != nil {
			return err
		}
	}
	e := p.Entry(now, ActionTaskChange, Object{Kind: "task", ID: id, Name: t.Title})
	e.Details = details
	return tx.AddAudit(ctx, e)
}

// dayText is a date in a history, "" for none.
func dayText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return string(DayOf(t))
}

func (s *TaskService) AddMachines(ctx context.Context, p Principal, id string, machineIDs []string) (TaskDetail, error) {
	var out TaskDetail
	if err := p.Require(RoleOperator); err != nil {
		return out, err
	}
	if err := checkID(id, "task"); err != nil {
		return out, err
	}
	if len(machineIDs) == 0 || len(machineIDs) > MaxSelection {
		return out, Invalidf("machine_ids", "Name 1 to %d machines.", MaxSelection)
	}
	now := s.now()
	return out, s.store.Update(ctx, func(tx Tx) error {
		d, err := taskDetail(ctx, tx, p, id)
		if err != nil {
			return err
		}
		t := d.Task
		if err := t.ended(); err != nil {
			return err
		}
		var refs []MachineRef
		for _, id := range machineIDs {
			i := slices.IndexFunc(d.More, func(m MachineRef) bool { return m.ID == id })
			if i < 0 {
				return Invalidf("machine_ids", "One of the machines does not need this update, or is in a task already.")
			}
			if !slices.Contains(refs, d.More[i]) {
				refs = append(refs, d.More[i])
			}
		}
		ids := make([]string, len(refs))
		for i, m := range refs {
			ids[i] = m.ID
		}
		if err := s.grow(ctx, tx, p, t, ids, now); err != nil {
			return err
		}
		out, err = taskDetail(ctx, tx, p, id)
		return err
	})
}

// grow takes machines into a task.
func (s *TaskService) grow(ctx context.Context, tx Tx, p Principal, t Task, ids []string, now time.Time) error {
	if err := tx.AddTaskMachines(ctx, t.ID, ids); err != nil {
		return err
	}
	rows, err := tx.TaskMachines(ctx, t.ID)
	if err != nil {
		return err
	}
	all := make([]MachineRef, len(rows))
	for i, m := range rows {
		all[i] = m.Machine
	}
	t.Title = TaskTitle(t.Kind, t.Package, t.DetectionID, all)
	if t.Kind == TaskUpdate && t.Fix.Kind != FixUpdate && t.Fix.Kind != FixSubscription {
		t.Title = thingTitle(t.Fix, all)
	}
	if err := tx.UpdateTask(ctx, t); err != nil {
		return err
	}
	if err := tx.AddTaskEvents(ctx, []TaskEvent{{TaskID: t.ID, At: now, Kind: TaskGrew, By: p.Actor(), N: len(ids)}}); err != nil {
		return err
	}
	if err := s.toFindings(ctx, tx, p, t, workOf(t.Column), time.Time{}, ids, now); err != nil {
		return err
	}
	e := p.Entry(now, ActionTaskChange, Object{Kind: "task", ID: t.ID, Name: t.Title})
	e.Details = map[string]string{"machines_added": strconv.Itoa(len(ids))}
	return tx.AddAudit(ctx, e)
}

func (s *TaskService) CheckAgain(ctx context.Context, p Principal, id string) (Scan, error) {
	if err := p.Require(RoleContributor); err != nil {
		return Scan{}, err
	}
	if err := checkID(id, "task"); err != nil {
		return Scan{}, err
	}
	now := s.now()
	var scan Scan
	err := s.store.Update(ctx, func(tx Tx) error {
		t, err := tx.Task(ctx, id)
		if err != nil {
			return err
		}
		if err := t.ended(); err != nil {
			return err
		}
		own, err := teamsOf(ctx, tx, p)
		if err != nil {
			return err
		}
		if ok, err := own.task(ctx, tx, t); err != nil {
			return err
		} else if !ok {
			return notYours("This task")
		}
		rows, err := tx.TaskMachines(ctx, id)
		if err != nil {
			return err
		}
		var ids []string
		for _, m := range rows {
			if m.State == MachineLeft {
				ids = append(ids, m.Machine.ID)
			}
		}
		if len(ids) == 0 {
			return Conflictf("Nothing is left to check.")
		}
		// A task can have machines of other teams. The role contributor starts
		// no scan of these.
		if ids, err = own.machines(ctx, tx, ids); err != nil {
			return err
		}
		if len(ids) == 0 {
			return notYours("None of the machines that are left")
		}
		if scan, err = QueueScan(ctx, tx, p, now, NewScan{MachineIDs: ids}); err != nil {
			return err
		}
		e := p.Entry(now, ActionTaskCheck, Object{Kind: "task", ID: id, Name: t.Title})
		e.Details = map[string]string{"scan": scan.ID, "machines": strconv.Itoa(len(ids))}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return Scan{}, err
	}
	s.engine.Wake()
	return scan, nil
}

func (s *TaskService) Calendar(ctx context.Context, p Principal, q CalendarQuery, w io.Writer) error {
	if err := p.Require(RoleViewer); err != nil {
		return err
	}
	if q.TaskID != "" {
		if err := checkID(q.TaskID, "task"); err != nil {
			return err
		}
	}
	if !q.From.IsZero() && (q.Minutes < 1 || q.Minutes > 24*60) {
		return Invalidf("minutes", "A window has 1 minute to 24 hours.")
	}
	now := s.now()
	tasks, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]Task, error) {
		if q.TaskID != "" {
			t, err := r.Task(ctx, q.TaskID)
			return []Task{t}, err
		}
		q.Filter.States = []TaskState{TaskToDo, TaskInProgress, TaskWaiting}
		list, _, _, err := tasksFor(ctx, r, p, q.Filter, SortTaskDue, now)
		return list, err
	})
	if err != nil {
		return err
	}
	return writeCalendar(w, tasks, s.product, s.address, q.From, q.Minutes, now)
}

func (s *TaskService) Sweep(ctx context.Context, p Principal) (int, error) {
	if p.Kind != KindSystem {
		return 0, &Error{Code: CodeForbidden, Message: "The console does this on its own."}
	}
	now, n := s.now(), 0
	return n, s.store.Update(ctx, func(tx Tx) error {
		n = 0
		open, err := tx.OpenTasks(ctx, "")
		if err != nil {
			return err
		}
		for _, t := range open {
			if t.State != TaskGone && t.State != TaskDone {
				continue
			}
			scan := ""
			if t.State == TaskDone { // the last scan that proved a machine ended it
				rows, err := tx.TaskMachines(ctx, t.ID)
				if err != nil {
					return err
				}
				scan = slices.MaxFunc(rows, func(a, b TaskMachine) int { return a.ProvenAt.Compare(b.ProvenAt) }).ScanID
			}
			if err := endTask(ctx, tx, s.notifier, t, scan, now); err != nil {
				return err
			}
			n++
		}
		if sure, err := MayDelete(ctx, tx, now); err != nil || !sure {
			return err // the clock may run ahead
		}
		_, err = tx.PurgeInbox(ctx, now.AddDate(0, 0, -InboxDays))
		return err
	})
}
