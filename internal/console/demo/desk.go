package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The services for work, activity, groups, the start pages and the appearance
// are the real ones here: what they decide must not be written twice. This file
// is the store behind them. It keeps what is new in memory and asks the other
// stand-ins for machines, findings and scans.

// desk is what the sample has beyond machines and findings.
type desk struct {
	teams    []core.Team
	tasks    []*deskTask // the oldest first
	comments []core.Comment
	inbox    []core.InboxItem // the newest first
	watches  map[string][]core.Watch
	requests []core.Request // the newest first
	looks    map[string]core.Appearance
	settings map[string]core.Setting
	pins     map[string][]core.PinRef
	walls    []core.Wall
	keys     map[[32]byte]string // the id of a wall screen by the hash of its key
	links    []core.OwnReport
	attacks  []core.AttackChange // the newest first
	visit    time.Time           // the end of the last visit of everybody
	// building is true while the sample makes its tasks: they then change no
	// finding and write no audit log, which other parts of the sample have.
	building bool
}

type deskTask struct {
	core.Task
	machines []string
	proven   map[string]proof
	events   []core.TaskEvent // the oldest first
}

type proof struct {
	at   time.Time
	scan string
}

func newDesk() desk {
	return desk{watches: map[string][]core.Watch{}, looks: map[string]core.Appearance{}, settings: map[string]core.Setting{}, pins: map[string][]core.PinRef{}, keys: map[[32]byte]string{}, visit: at(2026, 12, 24, 17, 40)}
}

// deskStore is the store of the new services. It has no transactions: a method
// locks the estate for itself, and what a service has refused has changed
// nothing before.
type deskStore struct {
	services
	all *core.Services
}

func (s deskStore) View(ctx context.Context, f func(core.Reader) error) error {
	return f(&deskTx{store: s})
}
func (s deskStore) Update(ctx context.Context, f func(core.Tx) error) error {
	return f(&deskTx{store: s})
}

// deskTx has the queries and changes that the new services use. A method that
// is missing here is a nil pointer in a test and never in the product.
type deskTx struct {
	core.Tx
	store deskStore
}

func (t *deskTx) open(ctx context.Context) (*World, func()) { return t.store.services.open(ctx) }

func gone(what string) error { return core.NotFoundf("This %s does not exist, or no longer.", what) }

// ---------- settings and people ----------

func (t *deskTx) Setting(ctx context.Context, key string) (core.Setting, error) {
	w, done := t.open(ctx)
	defer done()
	if key == core.SettingReports { // see reports.SaveSettings
		value, err := json.Marshal(w.reporting)
		return core.Setting{Key: key, Value: value}, err
	}
	if s, ok := w.desk.settings[key]; ok {
		return s, nil
	}
	return core.Setting{}, gone("setting")
}

func (t *deskTx) SetSetting(ctx context.Context, s core.Setting) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.settings[s.Key] = s
	return nil
}

func (t *deskTx) AddAudit(ctx context.Context, e core.AuditEntry) error {
	w, done := t.open(ctx)
	defer done()
	if !w.desk.building {
		w.audit = append([]core.AuditEntry{e}, w.audit...)
	}
	return nil
}

func (t *deskTx) Appearance(ctx context.Context, userID string) (core.Appearance, error) {
	w, done := t.open(ctx)
	defer done()
	return w.desk.looks[userID], nil
}

func (t *deskTx) SaveAppearance(ctx context.Context, userID string, a core.Appearance) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.looks[userID] = a
	return nil
}

func (t *deskTx) LastVisit(ctx context.Context, _ string) (time.Time, error) {
	w, done := t.open(ctx)
	defer done()
	return w.desk.visit, nil
}

func (t *deskTx) User(ctx context.Context, id string) (core.User, error) {
	w, done := t.open(ctx)
	defer done()
	u, err := w.user(id)
	if err != nil {
		return core.User{}, gone("user")
	}
	return u.User, nil
}

func (t *deskTx) UserAuthByName(ctx context.Context, name string) (core.UserAuth, error) {
	w, done := t.open(ctx)
	defer done()
	for _, u := range w.users {
		if strings.EqualFold(u.Name, name) {
			return core.UserAuth{User: u.User}, nil
		}
	}
	return core.UserAuth{}, gone("user")
}

func (t *deskTx) Users(ctx context.Context, p core.Page) (core.List[core.User], error) {
	w, done := t.open(ctx)
	defer done()
	list := make([]core.User, len(w.users))
	for i, u := range w.users {
		list[i] = u.User
	}
	slices.SortFunc(list, func(a, b core.User) int { return fold(a.Name, b.Name) })
	return page("users", list, p)
}

func (t *deskTx) Destination(ctx context.Context, id string) (core.Destination, error) {
	return t.store.all.Destinations.Get(ctx, boss, id)
}

// ---------- teams ----------

func (w *World) teamAt(id string) int {
	return slices.IndexFunc(w.desk.teams, func(x core.Team) bool { return x.ID == id })
}

// teamOf finds the team of a machine: the owner counts before a tag.
func (w *World) teamOf(m *machine) int {
	if m.Owner != "" {
		if i := slices.IndexFunc(w.desk.teams, func(x core.Team) bool {
			return slices.ContainsFunc(x.Owners, func(o string) bool { return strings.EqualFold(o, m.Owner) })
		}); i >= 0 {
			return i
		}
	}
	return slices.IndexFunc(w.desk.teams, func(x core.Team) bool {
		return slices.ContainsFunc(x.Tags, func(tag string) bool { return hasTag(m, tag) })
	})
}

func (w *World) teamsNow() []core.Team {
	out := slices.Clone(w.desk.teams)
	for i := range out {
		out[i].Machines = 0
	}
	for _, m := range w.machines {
		if i := w.teamOf(m); i >= 0 && m.Enabled {
			out[i].Machines++
		}
	}
	return out
}

func (t *deskTx) Teams(ctx context.Context) ([]core.Team, error) {
	w, done := t.open(ctx)
	defer done()
	out := w.teamsNow()
	slices.SortFunc(out, func(a, b core.Team) int { return fold(a.Name, b.Name) })
	return out, nil
}

func (t *deskTx) Team(ctx context.Context, id string) (core.Team, error) {
	w, done := t.open(ctx)
	defer done()
	if i := w.teamAt(id); i >= 0 {
		return w.teamsNow()[i], nil
	}
	return core.Team{}, gone("team")
}

func (t *deskTx) TeamsOf(ctx context.Context, userID string) ([]string, error) {
	w, done := t.open(ctx)
	defer done()
	var out []string
	for _, x := range w.desk.teams {
		if slices.ContainsFunc(x.Members, func(m core.PersonRef) bool { return m.ID == userID }) {
			out = append(out, x.ID)
		}
	}
	return out, nil
}

func (t *deskTx) OwnsMachines(ctx context.Context, userID string) (bool, error) {
	ids, err := t.TeamsOf(ctx, userID)
	for _, id := range ids {
		if list, _ := t.MachinesOfTeam(ctx, id); len(list) > 0 {
			return true, nil
		}
	}
	return false, err
}

func (t *deskTx) TeamsOfMachines(ctx context.Context, ids []string) (map[string]core.TeamRef, error) {
	w, done := t.open(ctx)
	defer done()
	out := map[string]core.TeamRef{}
	for _, id := range ids {
		if m := w.machineAt[id]; m != nil {
			if i := w.teamOf(m); i >= 0 {
				out[id] = w.desk.teams[i].Ref()
			}
		}
	}
	return out, nil
}

func (t *deskTx) MachinesOfTeam(ctx context.Context, id string) ([]string, error) {
	w, done := t.open(ctx)
	defer done()
	var out []string
	for _, m := range w.machines {
		if i := w.teamOf(m); i >= 0 && w.desk.teams[i].ID == id {
			out = append(out, m.ID)
		}
	}
	return out, nil
}

func (t *deskTx) SaveTeam(ctx context.Context, x core.Team, members []string) error {
	w, done := t.open(ctx)
	defer done()
	for _, o := range w.desk.teams {
		switch {
		case o.ID == x.ID:
		case strings.EqualFold(o.Name, x.Name) || o.Handle == x.Handle:
			return &core.Error{Code: core.CodeConflict, Field: "name", Message: "There is a team with this name, or with one that a comment could not tell from it."}
		case slices.ContainsFunc(x.Owners, func(s string) bool {
			return slices.ContainsFunc(o.Owners, func(have string) bool { return strings.EqualFold(have, s) })
		}):
			return &core.Error{Code: core.CodeConflict, Field: "owners", Message: "One of these owners means another team already."}
		}
	}
	x.Members = []core.PersonRef{}
	for _, id := range members {
		if u, err := w.user(id); err == nil {
			x.Members = append(x.Members, u.Ref())
		}
	}
	if i := w.teamAt(x.ID); i >= 0 {
		w.desk.teams[i] = x
	} else {
		w.desk.teams = append(w.desk.teams, x)
	}
	return nil
}

func (t *deskTx) DeleteTeam(ctx context.Context, id string) error {
	w, done := t.open(ctx)
	defer done()
	i := w.teamAt(id)
	if i < 0 {
		return gone("team")
	}
	w.desk.teams = slices.Delete(w.desk.teams, i, i+1)
	for _, x := range w.desk.tasks {
		if x.Assignee.Team != nil && x.Assignee.Team.ID == id {
			x.Assignee.Team = nil
		}
	}
	return nil
}

// ---------- tasks ----------

func (x *deskTask) has(f *finding) bool {
	if x.Kind == core.TaskSetting {
		return f.DetectionID == x.DetectionID
	}
	return slices.Contains(x.Fix.WorkedKeys(), f.Fix.Key())
}

// inTask reports whether a finding is one of a task, for the filter "task".
func (w *World) inTask(id string, f *finding) bool {
	return slices.ContainsFunc(w.desk.tasks, func(x *deskTask) bool { return x.ID == id && x.has(f) && slices.Contains(x.machines, f.machine.ID) })
}

// tasksNow computes the numbers of some tasks, and ends those of which a scan
// has proven everything.
func (w *World) tasksNow(which func(*deskTask) bool) []core.Task {
	now := w.now()
	var chosen []*deskTask
	byFix := map[string][]*deskTask{}
	rows := map[*deskTask]map[string]*core.TaskMachine{}
	for _, x := range w.desk.tasks {
		if !which(x) {
			continue
		}
		chosen, rows[x] = append(chosen, x), w.rowsOf(x)
		keys := []string{x.DetectionID}
		if x.Kind == core.TaskUpdate {
			keys = x.Fix.WorkedKeys()
		}
		for _, k := range keys {
			byFix[k] = append(byFix[k], x)
		}
	}
	due, version := map[*deskTask]time.Time{}, map[*deskTask]core.Task{}
	for _, f := range w.findings {
		if f.State != core.FindingOpen {
			continue
		}
		for _, x := range append(slices.Clone(byFix[f.Fix.Key()]), byFix[f.DetectionID]...) {
			r := rows[x][f.machine.ID]
			if r == nil || !x.has(f) || !x.EndedAt.IsZero() {
				continue
			}
			n := version[x]
			if !w.left(x, r, f, now) {
				version[x] = n
				continue
			}
			n.Findings++
			n.Exposed += btoi(f.Shown() == model.VerdictExposed)
			n.ByVersion += btoi(f.Shown() == core.ExposedByVersion)
			n.KEV = n.KEV || f.KEV
			if n.Attacks == "" || f.Attacks.Answer.Weight() > n.Attacks.Weight() {
				n.Attacks = f.Attacks.Answer
			}
			version[x] = n
			if !f.DueAt.IsZero() && (due[x].IsZero() || f.DueAt.Before(due[x])) {
				due[x] = f.DueAt
			}
		}
	}
	var out []core.Task
	for _, x := range chosen {
		c, n := x.Task, version[x]
		c.Findings, c.Exposed, c.ByVersion, c.KEV, c.Attacks, c.Names = n.Findings, n.Exposed, n.ByVersion, n.KEV, n.Attacks, nil
		c.Machines, c.Left, c.Proven, c.Accepted, c.Gone, c.Unreached = 0, 0, 0, 0, 0, 0
		if c.DueRule != core.DueByPerson {
			c.DueAt = due[x]
		}
		for _, id := range x.machines {
			r := rows[x][id]
			c.Machines++
			switch r.State {
			case core.MachineLeft:
				c.Left++
				c.Unreached += btoi(!r.UncheckedSince.IsZero())
				if len(c.Names) < core.MaxTaskNames {
					c.Names = append(c.Names, r.Machine)
				}
			case core.MachineProven:
				c.Proven++
			case core.MachineAccepted:
				c.Accepted++
			default:
				c.Gone++
			}
		}
		for _, id := range x.machines {
			if r := rows[x][id]; r.State != core.MachineLeft && len(c.Names) < core.MaxTaskNames {
				c.Names = append(c.Names, r.Machine)
			}
		}
		for _, m := range w.desk.comments {
			c.Comments += btoi(m.On == core.On{Kind: core.OnTask, ID: x.ID})
		}
		if c.Place(); c.State == core.TaskDone && c.EndedAt.IsZero() {
			last := proof{at: now}
			for id := range x.proven {
				last = x.proven[id]
			}
			for _, id := range x.machines {
				if r := rows[x][id]; r.ProvenAt.After(last.at) || last.scan == "" {
					last = proof{r.ProvenAt, r.ScanID}
				}
			}
			x.Column, x.StateAt, x.EndedAt, x.EndScanID, x.EndedBy = core.TaskDone, last.at, last.at, last.scan, core.System("scan").Actor()
			x.events = append(x.events, core.TaskEvent{TaskID: x.ID, At: last.at, Kind: core.TaskEnded, ScanID: last.scan, To: string(core.TaskDone), N: c.Proven})
			c.Column, c.StateAt, c.EndedAt, c.EndScanID, c.EndedBy = x.Column, x.StateAt, x.EndedAt, x.EndScanID, x.EndedBy
		}
		out = append(out, c)
	}
	return out
}

// left puts a finding into the row of its machine and reports whether it still
// has to be done.
func (w *World) left(x *deskTask, r *core.TaskMachine, f *finding, now time.Time) bool {
	if f.Accepted(now) {
		if r.State != core.MachineLeft {
			r.State = core.MachineAccepted
		}
		return false
	}
	if x.Kind == core.TaskSetting && f.Verdict == model.VerdictAffectedNotExposed {
		return false
	}
	r.State, r.Installed = core.MachineLeft, f.InstalledVersion
	r.Findings++
	r.Exposed += btoi(f.Shown() == model.VerdictExposed)
	r.KEV = r.KEV || f.KEV
	return true
}

// rowsOf are the machines of a task before its open findings are counted.
func (w *World) rowsOf(x *deskTask) map[string]*core.TaskMachine {
	out := map[string]*core.TaskMachine{}
	for _, id := range x.machines {
		m := w.machineAt[id]
		if m == nil {
			out[id] = &core.TaskMachine{Machine: core.MachineRef{ID: id, Name: "a deleted machine"}, State: core.MachineGone, Removed: true}
			continue
		}
		r := &core.TaskMachine{Machine: m.Ref(), Owner: m.Owner, OS: m.OS, State: core.MachineGone}
		if m.LastError != "" {
			r.UncheckedSince = m.LastGoodScanAt
		}
		if p, ok := x.proven[id]; ok {
			r.State, r.ProvenAt, r.ScanID = core.MachineProven, p.at, p.scan
		}
		out[id] = r
	}
	for _, f := range w.findings { // what a scan closed since the task was made
		if r := out[f.machine.ID]; f.State == core.FindingResolved && r != nil && r.State != core.MachineProven && x.has(f) && f.ClosedAt.After(x.CreatedAt) {
			r.State, r.ProvenAt, r.ScanID = core.MachineProven, f.ClosedAt, f.LastScanID
		}
	}
	return out
}

func (t *deskTx) task(ctx context.Context, id string) (*World, func(), *deskTask, error) {
	w, done := t.open(ctx)
	i := slices.IndexFunc(w.desk.tasks, func(x *deskTask) bool { return x.ID == id })
	if i < 0 {
		done()
		return nil, nil, nil, gone("task")
	}
	return w, done, w.desk.tasks[i], nil
}

func (t *deskTx) Task(ctx context.Context, id string) (core.Task, error) {
	w, done, x, err := t.task(ctx, id)
	if err != nil {
		return core.Task{}, err
	}
	defer done()
	return w.tasksNow(func(o *deskTask) bool { return o == x })[0], nil
}

func (t *deskTx) OpenTasks(ctx context.Context, machineID string) ([]core.Task, error) {
	w, done := t.open(ctx)
	defer done()
	list := w.tasksNow(func(x *deskTask) bool {
		return x.EndedAt.IsZero() && (machineID == "" || slices.Contains(x.machines, machineID))
	})
	return slices.DeleteFunc(list, func(x core.Task) bool { return !x.EndedAt.IsZero() }), nil
}

func (t *deskTx) TasksOfFixes(ctx context.Context, keys []string) ([]core.Task, error) {
	list, err := t.OpenTasks(ctx, "")
	return slices.DeleteFunc(list, func(x core.Task) bool { return x.Kind != core.TaskUpdate || !slices.Contains(keys, x.FixKey) }), err
}

func (t *deskTx) EndedTasks(ctx context.Context, since time.Time, limit int) ([]core.Task, error) {
	w, done := t.open(ctx)
	defer done()
	w.tasksNow(func(x *deskTask) bool { return x.EndedAt.IsZero() }) // those that end now
	out := w.tasksNow(func(x *deskTask) bool { return !x.EndedAt.IsZero() && !x.EndedAt.Before(since) })
	slices.SortFunc(out, func(a, b core.Task) int { return b.EndedAt.Compare(a.EndedAt) })
	return out[:min(len(out), limit)], nil
}

func (t *deskTx) CountTasksOf(ctx context.Context, userID string) (int, error) {
	list, err := t.OpenTasks(ctx, "")
	n := 0
	for _, x := range list {
		n += btoi(x.Assignee.User != nil && x.Assignee.User.ID == userID && x.Left > 0)
	}
	return n, err
}

func (t *deskTx) TaskMachines(ctx context.Context, id string) ([]core.TaskMachine, error) {
	w, done, x, err := t.task(ctx, id)
	if err != nil {
		return nil, err
	}
	defer done()
	rows, now := w.rowsOf(x), w.now()
	for _, f := range w.findings {
		if r := rows[f.machine.ID]; r != nil && f.State == core.FindingOpen && x.has(f) {
			w.left(x, r, f, now)
		}
	}
	var out []core.TaskMachine
	for _, id := range x.machines {
		out = append(out, *rows[id])
	}
	return out, nil
}

func (t *deskTx) TaskEvents(ctx context.Context, id string, p core.Page) (core.List[core.TaskEvent], error) {
	_, done, x, err := t.task(ctx, id)
	if err != nil {
		return core.List[core.TaskEvent]{}, err
	}
	defer done()
	list := slices.Clone(x.events)
	slices.Reverse(list)
	return page("events", list, p)
}

func (t *deskTx) TaskPairs(ctx context.Context, sel core.FindingSelection, setting bool) ([]core.TaskPair, int, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.selected(sel)
	if err != nil {
		return nil, 0, err
	}
	now, closed := w.now(), 0
	place := map[string]int{}
	var out []core.TaskPair
	for _, f := range list {
		if f.State != core.FindingOpen || f.Accepted(now) {
			closed++
			continue
		}
		x := w.is(f)
		p := core.TaskPair{Fix: x.Fix, Machine: x.Machine, Owner: x.Owner}
		key := core.StoredFix(x.Fix) + "\n" + x.Machine.ID
		if setting {
			p.Detection, key = x.DetectionID, x.DetectionID+"\n"+x.Machine.ID
		}
		i, known := place[key]
		if !known {
			i = len(out)
			place[key] = i
			p.InTask = slices.ContainsFunc(w.desk.tasks, func(o *deskTask) bool {
				return o.EndedAt.IsZero() && slices.Contains(o.machines, x.Machine.ID) && (o.Kind == core.TaskSetting) == setting && o.has(f)
			})
			out = append(out, p)
		}
		r := &out[i]
		r.Findings++
		r.Exposed += btoi(x.Shown() == model.VerdictExposed)
		r.ByVersion += btoi(x.Shown() == core.ExposedByVersion)
		r.KEV = r.KEV || x.KEV
		if r.Attacks == "" || x.Attacks.Answer.Weight() > r.Attacks.Weight() {
			r.Attacks = x.Attacks.Answer
		}
		if d := x.DueAt; !d.IsZero() {
			if r.DueAt.IsZero() || d.Before(r.DueAt) {
				r.DueAt = d
			}
			if x.DueRule != core.DueByPerson && (r.RuleDueAt.IsZero() || d.Before(r.RuleDueAt)) {
				r.RuleDueAt = d
			}
		}
	}
	slices.SortStableFunc(out, func(a, b core.TaskPair) int {
		return cmp.Or(btoi(b.KEV)-btoi(a.KEV), btoi(b.Exposed > 0)-btoi(a.Exposed > 0), cmp.Compare(core.StoredFix(a.Fix), core.StoredFix(b.Fix)), fold(a.Machine.Name, b.Machine.Name))
	})
	return out, closed, nil
}

func (t *deskTx) TasksOfFindings(ctx context.Context, ids []string) (map[string]core.TaskRef, error) {
	w, done := t.open(ctx)
	defer done()
	out := map[string]core.TaskRef{}
	list := w.tasksNow(func(x *deskTask) bool { return x.EndedAt.IsZero() })
	for _, id := range ids {
		f := w.findingAt[id]
		if f == nil {
			continue
		}
		for _, x := range w.desk.tasks {
			if i := slices.IndexFunc(list, func(o core.Task) bool { return o.ID == x.ID }); i >= 0 && slices.Contains(x.machines, f.machine.ID) && x.has(f) {
				out[id] = list[i].Ref()
			}
		}
	}
	return out, nil
}

func (t *deskTx) InsertTask(ctx context.Context, x core.Task, machines []string) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.tasks = append(w.desk.tasks, &deskTask{Task: x, machines: slices.Clone(machines), proven: map[string]proof{}})
	return nil
}

func (t *deskTx) UpdateTask(ctx context.Context, c core.Task) error {
	_, done, x, err := t.task(ctx, c.ID)
	if err != nil {
		return err
	}
	defer done()
	x.Task = c
	return nil
}

func (t *deskTx) AddTaskMachines(ctx context.Context, id string, machines []string) error {
	_, done, x, err := t.task(ctx, id)
	if err != nil {
		return err
	}
	defer done()
	x.machines = append(x.machines, machines...)
	return nil
}

func (t *deskTx) AddTaskEvents(ctx context.Context, events []core.TaskEvent) error {
	for _, e := range events {
		_, done, x, err := t.task(ctx, e.TaskID)
		if err != nil {
			return err
		}
		x.events = append(x.events, e)
		done()
	}
	return nil
}

func (t *deskTx) ChangeWork(ctx context.Context, sel core.FindingSelection, change core.WorkChange, by core.Actor, now time.Time) (int, error) {
	w, done := t.open(ctx)
	defer done()
	if err := change.Check(); err != nil {
		return 0, err
	}
	if w.desk.building {
		return 0, nil
	}
	list, err := w.selected(sel)
	n := 0
	for _, f := range list {
		if f.State != core.FindingOpen {
			continue
		}
		before, due, snap := f.Work, f.DueAt, f.snapshot(now)
		if !change.Apply(&f.Finding, f.machine.Machine, w.policy(), now) && f.DueAt.Equal(due) {
			continue
		}
		after := f.Work
		f.event(core.FindingEvent{At: now, Kind: core.EventWork, Cause: core.CausePerson, By: by, WorkBefore: &before, WorkAfter: &after, Reason: core.ReasonTask}, snap)
		n++
	}
	return n, err
}

func (t *deskTx) SelectMachines(ctx context.Context, ids, _ []string) ([]core.Machine, error) {
	return t.SelectedMachines(ctx, core.MachineSelection{IDs: ids})
}

// CutOff has nothing: every scan of the sample comes to its end.
func (t *deskTx) CutOff(context.Context) (map[string]time.Time, error) { return nil, nil }

// InsertScan starts a scan, which goes on by itself.
func (t *deskTx) InsertScan(ctx context.Context, c core.Scan, targets []core.ScanTarget) error {
	w, done := t.open(ctx)
	defer done()
	if err := w.halted(); err != nil { // the store would have the stop as a setting
		return err
	}
	var ms []*machine
	for _, x := range targets {
		if m := w.machineAt[x.Machine.ID]; m != nil {
			ms = append(ms, m)
		}
	}
	x := w.newScan(c.ID, w.now(), c.Trigger, c.RequestedBy, ms)
	x.Kind, x.Scope, x.Strict = c.Kind, c.Scope, w.stale()
	x.State, x.StartedAt, x.started = core.ScanRunning, w.now().Add(time.Minute), time.Now()
	w.scans = append([]*scan{x}, w.scans...)
	return nil
}

func (t *deskTx) InstalledPackages(ctx context.Context, fix core.Fix, machineID string) ([]string, error) {
	w, done := t.open(ctx)
	defer done()
	var out []string
	for _, f := range w.findings {
		if f.State == core.FindingOpen && f.Fix == fix && (machineID == "" || f.machine.ID == machineID) {
			for _, name := range w.installed(f) {
				if !slices.Contains(out, name) {
					out = append(out, name)
				}
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// ---------- comments, news, questions ----------

func (t *deskTx) Comment(ctx context.Context, id string) (core.Comment, error) {
	w, done := t.open(ctx)
	defer done()
	i := slices.IndexFunc(w.desk.comments, func(c core.Comment) bool { return c.ID == id })
	if i < 0 {
		return core.Comment{}, gone("comment")
	}
	return w.desk.comments[i], nil
}

func (t *deskTx) Comments(ctx context.Context, on core.On, p core.Page) (core.List[core.Comment], error) {
	w, done := t.open(ctx)
	defer done()
	return page("comments", slices.DeleteFunc(slices.Clone(w.desk.comments), func(c core.Comment) bool { return c.On != on }), p)
}

func (w *World) nameOf(on core.On) (string, error) {
	switch on.Kind {
	case core.OnFinding:
		if f := w.findingAt[on.ID]; f != nil {
			return f.DetectionID + " on " + f.machine.Name, nil
		}
	case core.OnTask:
		if i := slices.IndexFunc(w.desk.tasks, func(x *deskTask) bool { return x.ID == on.ID }); i >= 0 {
			return w.desk.tasks[i].Title, nil
		}
	case core.OnMachine:
		if m := w.machineAt[on.ID]; m != nil {
			return m.Name, nil
		}
	case core.OnException:
		if x, err := w.exception(on.ID); err == nil {
			return "Exception for " + x.DetectionID, nil
		}
	case core.OnView:
		if i := slices.IndexFunc(w.filters, func(f core.SavedFilter) bool { return f.ID == on.ID }); i >= 0 {
			return w.filters[i].Name, nil
		}
	case core.OnCVE:
		return on.ID, nil
	default:
		return "", nil
	}
	return "", gone(string(on.Kind))
}

func (t *deskTx) NameOf(ctx context.Context, on core.On) (string, error) {
	w, done := t.open(ctx)
	defer done()
	return w.nameOf(on)
}

func (t *deskTx) InsertComment(ctx context.Context, c core.Comment) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.comments = append(w.desk.comments, c)
	return nil
}

func (t *deskTx) UpdateComment(ctx context.Context, c core.Comment) error {
	w, done := t.open(ctx)
	defer done()
	for i := range w.desk.comments {
		if w.desk.comments[i].ID == c.ID {
			w.desk.comments[i] = c
		}
	}
	return nil
}

func (t *deskTx) InboxItems(ctx context.Context, userID string, p core.Page) (core.List[core.InboxItem], error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.InboxItem
	for _, x := range w.desk.inbox {
		if x.UserID != userID {
			continue
		}
		x.Name, _ = w.nameOf(x.On)
		if i := slices.IndexFunc(w.desk.comments, func(c core.Comment) bool { return c.ID == x.CommentID }); i >= 0 {
			x.Text = w.desk.comments[i].Text
		}
		if i := slices.IndexFunc(w.desk.requests, func(q core.Request) bool { return q.ID == x.RequestID }); i >= 0 {
			x.Text, x.Name = w.desk.requests[i].Text, cmp.Or(x.Name, w.desk.requests[i].About)
		}
		out = append(out, x)
	}
	return page("inbox", out, p)
}

func (t *deskTx) CountUnread(ctx context.Context, userID string) (int, error) {
	w, done := t.open(ctx)
	defer done()
	n := 0
	for _, x := range w.desk.inbox {
		n += btoi(x.UserID == userID && !x.Read)
	}
	return n, nil
}

func (t *deskTx) AddInbox(ctx context.Context, items []core.InboxItem) error {
	w, done := t.open(ctx)
	defer done()
	for _, x := range items {
		w.desk.inbox = append([]core.InboxItem{x}, w.desk.inbox...)
	}
	return nil
}

func (t *deskTx) ReadInbox(ctx context.Context, userID string, ids []string, _ time.Time) (int, error) {
	w, done := t.open(ctx)
	defer done()
	n := 0
	for i := range w.desk.inbox {
		if x := &w.desk.inbox[i]; x.UserID == userID && !x.Read && (len(ids) == 0 || slices.Contains(ids, x.ID)) {
			x.Read = true
			n++
		}
	}
	return n, nil
}

func (t *deskTx) WatchesOf(ctx context.Context, userID string) ([]core.Watch, error) {
	w, done := t.open(ctx)
	defer done()
	out := []core.Watch{}
	for _, x := range w.desk.watches[userID] {
		var err error
		if x.Name, err = w.nameOf(x.On); err == nil {
			out = append(out, x)
		}
	}
	return out, nil
}

func (t *deskTx) Watching(ctx context.Context, userID string, on core.On) (bool, error) {
	w, done := t.open(ctx)
	defer done()
	return slices.ContainsFunc(w.desk.watches[userID], func(x core.Watch) bool { return x.On == on }), nil
}

func (t *deskTx) Watchers(ctx context.Context, on core.On) ([]string, error) {
	w, done := t.open(ctx)
	defer done()
	var out []string
	for id, list := range w.desk.watches {
		if slices.ContainsFunc(list, func(x core.Watch) bool { return x.On == on }) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (t *deskTx) SaveWatch(ctx context.Context, userID string, x core.Watch) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.watches[userID] = append([]core.Watch{x}, w.desk.watches[userID]...)
	return nil
}

func (t *deskTx) DeleteWatch(ctx context.Context, userID string, on core.On) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.watches[userID] = slices.DeleteFunc(w.desk.watches[userID], func(x core.Watch) bool { return x.On == on })
	return nil
}

func (t *deskTx) SetWatchedView(context.Context, string, string, int) error { return nil }

func (t *deskTx) Request(ctx context.Context, id string) (core.Request, error) {
	w, done := t.open(ctx)
	defer done()
	i := slices.IndexFunc(w.desk.requests, func(q core.Request) bool { return q.ID == id })
	if i < 0 {
		return core.Request{}, gone("question")
	}
	return w.desk.requests[i], nil
}

func (t *deskTx) Requests(ctx context.Context, since time.Time) ([]core.Request, error) {
	w, done := t.open(ctx)
	defer done()
	return slices.DeleteFunc(append([]core.Request{}, w.desk.requests...), func(q core.Request) bool {
		return !q.AnsweredAt.IsZero() && (since.IsZero() || q.AnsweredAt.Before(since))
	}), nil
}

func (t *deskTx) InsertRequest(ctx context.Context, q core.Request) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.requests = append([]core.Request{q}, w.desk.requests...)
	return nil
}

func (t *deskTx) UpdateRequest(ctx context.Context, q core.Request) error {
	w, done := t.open(ctx)
	defer done()
	for i := range w.desk.requests {
		if w.desk.requests[i].ID == q.ID {
			w.desk.requests[i] = q
		}
	}
	return nil
}

// ---------- pins, screens, links ----------

func (t *deskTx) SavedFilter(ctx context.Context, id string) (core.SavedFilter, error) {
	w, done := t.open(ctx)
	defer done()
	i := slices.IndexFunc(w.filters, func(f core.SavedFilter) bool { return f.ID == id })
	if i < 0 {
		return core.SavedFilter{}, gone("saved filter")
	}
	return w.filters[i], nil
}

func (t *deskTx) PinsOf(ctx context.Context, userID string) ([]core.PinRef, error) {
	w, done := t.open(ctx)
	defer done()
	return slices.DeleteFunc(slices.Clone(w.desk.pins[userID]), func(p core.PinRef) bool {
		return p.FilterID != "" && !slices.ContainsFunc(w.filters, func(f core.SavedFilter) bool { return f.ID == p.FilterID })
	}), nil
}

func (t *deskTx) SetPinsOf(ctx context.Context, userID string, pins []core.PinRef) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.pins[userID] = slices.Clone(pins)
	return nil
}

func (t *deskTx) Walls(ctx context.Context) ([]core.Wall, error) {
	w, done := t.open(ctx)
	defer done()
	return append([]core.Wall{}, w.desk.walls...), nil
}

func (t *deskTx) WallByHash(ctx context.Context, hash [32]byte) (core.Wall, error) {
	w, done := t.open(ctx)
	defer done()
	id := w.desk.keys[hash]
	i := slices.IndexFunc(w.desk.walls, func(x core.Wall) bool { return x.ID == id })
	if i < 0 {
		return core.Wall{}, gone("screen")
	}
	return w.desk.walls[i], nil
}

func (t *deskTx) InsertWall(ctx context.Context, x core.Wall, hash [32]byte) error {
	w, done := t.open(ctx)
	defer done()
	w.desk.walls = slices.DeleteFunc(w.desk.walls, func(o core.Wall) bool { return strings.EqualFold(o.Name, x.Name) && !o.Works(x.CreatedAt) })
	if slices.ContainsFunc(w.desk.walls, func(o core.Wall) bool { return strings.EqualFold(o.Name, x.Name) }) {
		return &core.Error{Code: core.CodeConflict, Field: "name", Message: "There is a screen named " + x.Name + " already."}
	}
	w.desk.walls, w.desk.keys[hash] = append(w.desk.walls, x), x.ID
	return nil
}

func (t *deskTx) RevokeWall(ctx context.Context, id string, at time.Time) error {
	return t.wall(ctx, id, func(x *core.Wall) { x.RevokedAt = at })
}

func (t *deskTx) TouchWall(ctx context.Context, id, address string, at time.Time) error {
	return t.wall(ctx, id, func(x *core.Wall) { x.LastUsedAt, x.LastUsedFrom = at, address })
}

func (t *deskTx) wall(ctx context.Context, id string, change func(*core.Wall)) error {
	w, done := t.open(ctx)
	defer done()
	for i := range w.desk.walls {
		if w.desk.walls[i].ID == id {
			change(&w.desk.walls[i])
			return nil
		}
	}
	return gone("screen")
}

func (t *deskTx) OwnReport(ctx context.Context, id string) (core.OwnReport, error) {
	return t.link(ctx, func(x core.OwnReport) bool { return x.ID == id })
}

func (t *deskTx) OwnReportByExternalID(ctx context.Context, name string, kind core.LinkTarget, target string) (core.OwnReport, error) {
	return t.link(ctx, func(x core.OwnReport) bool {
		return x.ExternalID == name && x.TargetKind == kind && strings.EqualFold(x.Target, target)
	})
}

func (t *deskTx) link(ctx context.Context, f func(core.OwnReport) bool) (core.OwnReport, error) {
	w, done := t.open(ctx)
	defer done()
	if i := slices.IndexFunc(w.desk.links, f); i >= 0 {
		return w.desk.links[i], nil
	}
	return core.OwnReport{}, gone("link")
}

func (t *deskTx) OwnReports(ctx context.Context, f core.OwnReportFilter, p core.Page) (core.List[core.OwnReport], error) {
	w, done := t.open(ctx)
	defer done()
	now := w.now()
	var out []core.OwnReport
	for _, x := range slices.Backward(w.desk.links) {
		old := !x.ReviewBy.IsZero() && core.EndOfDay(x.ReviewBy).Before(now)
		if (f.TargetKind == "" || x.TargetKind == f.TargetKind) && (f.Target == "" || strings.EqualFold(x.Target, f.Target)) && (f.Kind == "" || x.Kind == f.Kind) &&
			(f.Query == "" || contains(x.Title, f.Query) || contains(x.Target, f.Query) || contains(x.Owner, f.Query)) && (f.Old == nil || *f.Old == old) {
			out = append(out, x)
		}
	}
	return page("links", out, p)
}

func (t *deskTx) CountOwnReports(ctx context.Context) (int, error) {
	w, done := t.open(ctx)
	defer done()
	return len(w.desk.links), nil
}

func (t *deskTx) OwnReportsFor(ctx context.Context, to core.LinkedTo) ([]core.OwnReport, error) {
	w, done := t.open(ctx)
	defer done()
	in := func(list []string, s string) bool {
		return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, s) })
	}
	var out []core.OwnReport
	for _, x := range w.desk.links {
		if x.TargetKind == core.LinkCVE && in(to.CVEs, x.Target) || x.TargetKind == core.LinkProduct && in(to.Products, x.Target) || x.TargetKind == core.LinkTag && in(to.Tags, x.Target) {
			out = append(out, x)
		}
	}
	return out, nil
}

func (t *deskTx) SaveOwnReport(ctx context.Context, x core.OwnReport) error {
	w, done := t.open(ctx)
	defer done()
	if i := slices.IndexFunc(w.desk.links, func(o core.OwnReport) bool { return o.ID == x.ID }); i >= 0 {
		w.desk.links[i] = x
	} else {
		w.desk.links = append(w.desk.links, x)
	}
	return nil
}

func (t *deskTx) DeleteOwnReports(ctx context.Context, ids []string) (int, error) {
	w, done := t.open(ctx)
	defer done()
	n := len(w.desk.links)
	w.desk.links = slices.DeleteFunc(w.desk.links, func(x core.OwnReport) bool { return slices.Contains(ids, x.ID) })
	return n - len(w.desk.links), nil
}
