package core

import (
	"cmp"
	"context"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

// A task is one update, or one change of a setting, for a chosen set of
// machines, with one assignee and one date (audiences.md 4.3). Its findings
// follow from the update and the machines, so a new flaw of the same package
// joins it. Only a scan makes it done.

// TaskKind says what the task asks for.
type TaskKind string

const (
	TaskUpdate  TaskKind = "update"
	TaskSetting TaskKind = "setting"
)

// TaskState is where a task stands. The first four are the columns of the
// board, the others are ends without a proof.
type TaskState string

const (
	// TaskToDo: nobody works on it, or a repair did not work.
	TaskToDo       TaskState = "todo"
	TaskInProgress TaskState = "in_progress"
	// TaskWaiting: somebody says that it is done. A scan has to prove it.
	TaskWaiting TaskState = "waiting"
	// TaskDone: a scan has proven it on every machine. Nobody can set it.
	TaskDone TaskState = "done"
	// TaskAccepted: every finding that is left is under an exception. When it
	// ends, the task is back in its column.
	TaskAccepted TaskState = "accepted"
	// TaskGone: nothing is left, and no scan has proven all of it: a machine
	// was removed, or a detection was taken back.
	TaskGone TaskState = "gone"
	// TaskCancelled: a person ended it, with a reason.
	TaskCancelled TaskState = "cancelled"
)

// TaskStates returns every state, TaskColumns those of the board.
func TaskStates() []TaskState {
	return append(TaskColumns(), TaskAccepted, TaskGone, TaskCancelled)
}

// TaskColumns are the columns of the board in their order.
func TaskColumns() []TaskState {
	return []TaskState{TaskToDo, TaskInProgress, TaskWaiting, TaskDone}
}

// Open reports whether somebody still has something to do, or a scan.
func (s TaskState) Open() bool { return slices.Contains(TaskColumns()[:3], s) }

// TaskStateLabel is the name of a state for people.
func TaskStateLabel(s TaskState) string {
	switch s {
	case TaskToDo:
		return "To do"
	case TaskInProgress:
		return "In progress"
	case TaskWaiting:
		return "Waiting for a check"
	case TaskDone:
		return "Done"
	case TaskAccepted:
		return "Risk accepted"
	case TaskGone:
		return "Ended without a proof"
	case TaskCancelled:
		return "Cancelled"
	}
	return "Unknown"
}

// Task is a piece of work.
type Task struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Kind  TaskKind `json:"kind"`
	// FixKey is the update, as in /fixes/{key}. DetectionID is set for a
	// setting: the flaw that the setting keeps off.
	FixKey      string `json:"fix,omitempty"`
	Fix         Fix    `json:"-"`
	DetectionID string `json:"detection_id,omitempty"`
	Package     string `json:"package,omitempty"`
	System      string `json:"system,omitempty"`
	// Version is what the update has to reach. It goes up when a new flaw joins.
	Version string `json:"version,omitempty"`

	Assignee Assignee  `json:"assignee,omitzero"`
	State    TaskState `json:"state"`
	StateAt  time.Time `json:"state_at"`
	// DueAt is the date that somebody set for the task, or the earliest one of
	// its findings. DueRule is DueByPerson for the first.
	DueAt   time.Time `json:"due_at,omitzero"`
	DueRule string    `json:"due_rule,omitempty"`
	// RuleDueAt is the earliest date that the target policy gives. A
	// contributor cannot set a later one.
	RuleDueAt time.Time `json:"rule_due_at,omitzero"`
	TicketURL string    `json:"ticket_url,omitempty"`

	// Machines is the number of machines. Each of them counts in one of the
	// next four: something is left, a scan has proven it, the risk is accepted,
	// or it is gone without a proof. Unreached counts those of Left whose last
	// scan failed.
	Machines  int `json:"machines"`
	Left      int `json:"left"`
	Proven    int `json:"proven"`
	Accepted  int `json:"accepted"`
	Gone      int `json:"gone"`
	Unreached int `json:"unreached"`
	// Names are the first machines by name, those with something left first.
	Names []MachineRef `json:"machine_names,omitempty"`
	// Findings is what is open and under no exception. Exposed and ByVersion
	// count parts of it, KEV is true when attackers use one of them.
	Findings  int  `json:"findings"`
	Exposed   int  `json:"exposed"`
	ByVersion int  `json:"by_version"`
	KEV       bool `json:"kev"`
	// Attacks is the most urgent of the four answers for these flaws, "" when
	// nothing is open.
	Attacks  Attack `json:"attacks,omitempty"`
	Comments int    `json:"comments"`

	CreatedBy  Actor     `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	ReportedAt time.Time `json:"reported_at,omitzero"`
	ReportedBy Actor     `json:"reported_by,omitzero"`
	// NotFixedAt is the scan that still found the flaw after somebody had
	// reported the task as done. It is zero again after the next report.
	NotFixedAt time.Time `json:"not_fixed_at,omitzero"`
	// EndedAt is set for a task that is done, cancelled or gone.
	EndedAt   time.Time `json:"ended_at,omitzero"`
	EndedBy   Actor     `json:"ended_by,omitzero"`
	EndReason string    `json:"end_reason,omitempty"`
	EndScanID string    `json:"end_scan_id,omitempty"`

	// Column is the state that people set, or the end that was stored. State
	// follows from it and from the numbers.
	Column TaskState `json:"-"`
}

// Place computes State from what is stored and from the numbers.
func (t *Task) Place() {
	switch {
	case !t.EndedAt.IsZero() || t.Left > 0:
		t.State = t.Column
	case t.Accepted > 0:
		t.State = TaskAccepted
	case t.Machines > 0 && t.Proven == t.Machines:
		t.State = TaskDone
	default:
		t.State = TaskGone
	}
}

// Overdue reports whether the date has passed and something is left.
func (t Task) Overdue(now time.Time) bool {
	return t.State.Open() && !t.DueAt.IsZero() && !t.DueAt.After(now)
}

// Ref names the task.
func (t Task) Ref() TaskRef { return TaskRef{ID: t.ID, Title: t.Title, State: t.State} }

// TaskRef names a task, for the panel of a finding.
type TaskRef struct {
	ID    string    `json:"id"`
	Title string    `json:"title"`
	State TaskState `json:"state"`
}

// findings selects the findings of the task.
func (t Task) findings(machines ...string) FindingFilter {
	f := FindingFilter{Machines: machines, States: []FindingState{FindingOpen, FindingAccepted, FindingFalseAlarm}}
	if t.Kind == TaskSetting {
		f.DetectionID = t.DetectionID
	} else {
		f.Fixes = t.Fix.WorkedKeys()
	}
	return f
}

// TaskMachine is one machine of a task.
type TaskMachine struct {
	Machine MachineRef `json:"machine"`
	Owner   string     `json:"owner,omitempty"`
	OS      string     `json:"os,omitempty"`
	// State is "left", "proven", "accepted" or "gone".
	State TaskMachineState `json:"state"`
	// Findings is what is left, Installed the version that was read last.
	Findings  int    `json:"findings"`
	Exposed   int    `json:"exposed"`
	KEV       bool   `json:"kev"`
	Installed string `json:"installed_version,omitempty"`
	// ProvenAt and ScanID are the scan that proved it.
	ProvenAt time.Time `json:"proven_at,omitzero"`
	ScanID   string    `json:"scan_id,omitempty"`
	// UncheckedSince is the last good scan when the last one failed.
	UncheckedSince time.Time `json:"unchecked_since,omitzero"`
	Removed        bool      `json:"removed,omitempty"`
}

// TaskMachineState says how far one machine is.
type TaskMachineState string

const (
	MachineLeft     TaskMachineState = "left"
	MachineProven   TaskMachineState = "proven"
	MachineAccepted TaskMachineState = "accepted"
	MachineGone     TaskMachineState = "gone"
)

// TaskDetail is everything the page of a task shows.
type TaskDetail struct {
	Task Task `json:"task"`
	// Rows are the machines, those with something left first, then by name.
	Rows []TaskMachine `json:"rows"`
	// Command installs the update, for a person to copy. "" when it is not
	// known. CommandNote is what a person has to know about it, or why there is
	// none. Kernel says that it counts only after a restart.
	Command     string `json:"command,omitempty"`
	CommandNote string `json:"command_note,omitempty"`
	Kernel      bool   `json:"kernel"`
	// Restart is what has to start again on these machines before the update
	// counts. Nil for a setting.
	Restart *Restart `json:"restart,omitempty"`
	// More are machines that need the same update and are in no open task. They
	// do not join on their own, or a task would grow over night.
	More []MachineRef `json:"more,omitempty"`
	// Teams have a machine in it.
	Teams []TeamRef `json:"teams,omitempty"`
	// MayChange is true when the one who asks may work on it.
	MayChange bool `json:"may_change"`
	Watching  bool `json:"watching"`
}

// TaskEventKind is a kind of change in the history of a task.
type TaskEventKind string

const (
	TaskCreated  TaskEventKind = "created"
	TaskMoved    TaskEventKind = "moved"
	TaskAssigned TaskEventKind = "assigned"
	TaskDated    TaskEventKind = "dated"
	TaskTicket   TaskEventKind = "ticket"
	// TaskGrew: a person added machines. TaskJoined: a new flaw of the same
	// update was found on a machine of the task.
	TaskGrew   TaskEventKind = "grew"
	TaskJoined TaskEventKind = "joined"
	// TaskProved: a scan has proven it on a machine. TaskBack: a machine that
	// was proven has the flaw again.
	TaskProved TaskEventKind = "proved"
	TaskBack   TaskEventKind = "back"
	// TaskNotFixed: a scan still found it after somebody had reported it.
	TaskNotFixed TaskEventKind = "not_fixed"
	// TaskEnded: it is done, gone or cancelled. To has which.
	TaskEnded TaskEventKind = "ended"
)

// TaskEvent is one change. Events are only ever added.
type TaskEvent struct {
	TaskID string        `json:"task_id"`
	At     time.Time     `json:"at"`
	Kind   TaskEventKind `json:"kind"`
	By     Actor         `json:"by,omitzero"`
	ScanID string        `json:"scan_id,omitempty"`
	// From and To are the values before and after: a state, an assignee, a day,
	// a version, a link.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Machine is the machine that it is about, N a number of machines or
	// findings.
	Machine *MachineRef `json:"machine,omitempty"`
	N       int         `json:"n,omitempty"`
	Reason  string      `json:"reason,omitempty"`
}

// TaskFilter selects tasks. A zero field selects everything, but tasks that
// have ended only for EndedWithin days.
type TaskFilter struct {
	States []TaskState
	// Mine selects what is given to the user who asks, MyTeam what is given to
	// a team of the user or to somebody in it, Nobody what nobody has.
	Mine   bool
	MyTeam bool
	Nobody bool
	UserID string
	TeamID string
	KEV    *bool
	// Attacks selects by the answer that the task shows.
	Attacks []Attack
	// Overdue and DueWithin are as in FindingFilter.
	Overdue   bool
	DueWithin int
	MachineID string
	FixKey    string
	// NotFixed selects open tasks that a scan has sent back.
	NotFixed bool
	// Query matches a part of the title, the package or the assignee.
	Query string
	// EndedWithin is how many days back ended tasks are listed. 0 means
	// TaskEndedDays.
	EndedWithin int
}

// Limits of tasks.
const (
	// TaskEndedDays is how long an ended task stays on the board.
	TaskEndedDays = 14
	// MaxOpenTasks is the most open tasks there can be, MaxNewTasks the most
	// that one call makes.
	MaxOpenTasks   = 2000
	MaxNewTasks    = 50
	MaxTaskReason  = 500
	MaxTaskNames   = 5
	maxEndedListed = 5000
)

// EncodeTaskFilter and ParseTaskFilter turn it into the query of a URL and
// back. Names: state (repeated), who (mine, team or nobody), user, team, kev, attacks (repeated),
// overdue, not_fixed, due_within, machine, fix, q and ended_within.
func EncodeTaskFilter(f TaskFilter) url.Values {
	q := url.Values{}
	addAll(q, "state", f.States)
	addAll(q, "attacks", f.Attacks)
	who := map[string]bool{"mine": f.Mine, "team": f.MyTeam, "nobody": f.Nobody}
	for name, on := range who {
		if on {
			q.Set("who", name)
		}
	}
	for name, v := range map[string]string{"user": f.UserID, "team": f.TeamID, "machine": f.MachineID, "fix": f.FixKey, "q": f.Query} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if f.KEV != nil {
		q.Set("kev", strconv.FormatBool(*f.KEV))
	}
	for name, on := range map[string]bool{"overdue": f.Overdue, "not_fixed": f.NotFixed} {
		if on {
			q.Set(name, "true")
		}
	}
	for name, v := range map[string]int{"due_within": f.DueWithin, "ended_within": f.EndedWithin} {
		if v != 0 {
			q.Set(name, strconv.Itoa(v))
		}
	}
	return q
}

// ParseTaskFilter reads a filter of tasks.
func ParseTaskFilter(q url.Values, ignore ...string) (TaskFilter, error) {
	var f TaskFilter
	p := filterParser{q: q}
	list(&p, "state", &f.States, TaskStates())
	list(&p, "attacks", &f.Attacks, model.Attacks())
	var who string
	one(&p, "who", &who, []string{"mine", "team", "nobody"})
	f.Mine, f.MyTeam, f.Nobody = who == "mine", who == "team", who == "nobody"
	p.text("user", &f.UserID)
	p.text("team", &f.TeamID)
	p.text("machine", &f.MachineID)
	p.text("fix", &f.FixKey)
	p.text("q", &f.Query)
	p.flag("kev", &f.KEV)
	var late, back *bool
	p.flag("overdue", &late)
	p.flag("not_fixed", &back)
	f.Overdue, f.NotFixed = late != nil && *late, back != nil && *back
	p.days("due_within", &f.DueWithin)
	p.days("ended_within", &f.EndedWithin)
	return f, p.done(ignore)
}

// TaskSort is the order of a list of tasks.
type TaskSort string

const (
	// SortTaskUrgency: used by attackers and late first, then by date.
	SortTaskUrgency TaskSort = "urgency"
	SortTaskDue     TaskSort = "due"
	SortTaskCreated TaskSort = "created"
	SortTaskTitle   TaskSort = "title"
)

// TaskSorts returns every order.
func TaskSorts() []TaskSort {
	return []TaskSort{SortTaskUrgency, SortTaskDue, SortTaskCreated, SortTaskTitle}
}

// viewer is who asks, for the parts of a filter that depend on it.
type viewer struct {
	userID string
	teams  []string
	// mates are the users who share a team with the one who asks.
	mates []string
}

// matches reports whether a filter leaves the task.
func (f TaskFilter) matches(t Task, v viewer, now time.Time) bool {
	user, team := "", ""
	if t.Assignee.User != nil {
		user = t.Assignee.User.ID
	}
	if t.Assignee.Team != nil {
		team = t.Assignee.Team.ID
	}
	text := strings.ToLower(f.Query)
	switch {
	case len(f.States) > 0 && !slices.Contains(f.States, t.State),
		f.Mine && (user == "" || user != v.userID),
		f.MyTeam && !slices.Contains(v.teams, team) && (user == "" || user != v.userID && !slices.Contains(v.mates, user)),
		f.Nobody && !t.Assignee.Nobody(),
		f.UserID != "" && user != f.UserID,
		f.TeamID != "" && team != f.TeamID,
		f.KEV != nil && t.KEV != *f.KEV,
		len(f.Attacks) > 0 && !slices.Contains(f.Attacks, t.Attacks),
		f.Overdue && !t.Overdue(now),
		f.DueWithin > 0 && (!t.State.Open() || t.DueAt.IsZero() || !t.DueAt.Before(now.AddDate(0, 0, f.DueWithin))),
		f.NotFixed && (t.NotFixedAt.IsZero() || !t.State.Open()),
		f.FixKey != "" && t.FixKey != f.FixKey:
		return false
	case text != "" && !strings.Contains(strings.ToLower(t.Title), text) && !strings.Contains(strings.ToLower(t.Package), text) && !strings.Contains(strings.ToLower(t.Assignee.Label()), text):
		return false
	}
	return true
}

// sortTasks orders tasks. Those without a date come last among equals.
func sortTasks(tasks []Task, by TaskSort, now time.Time) {
	date := func(t Task) time.Time {
		if t.DueAt.IsZero() {
			return time.UnixMilli(1 << 52)
		}
		return t.DueAt
	}
	column := func(t Task) int { return slices.Index(TaskStates(), t.State) }
	yes := func(b bool) int {
		if b {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(tasks, func(a, b Task) int {
		tie := cmp.Or(date(a).Compare(date(b)), b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(a.ID, b.ID))
		switch by {
		case SortTaskDue:
			return tie
		case SortTaskCreated:
			return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(a.ID, b.ID))
		case SortTaskTitle:
			return cmp.Or(cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), tie)
		}
		if !a.State.Open() && !b.State.Open() {
			return cmp.Or(b.EndedAt.Compare(a.EndedAt), cmp.Compare(a.ID, b.ID))
		}
		return cmp.Or(yes(a.State.Open())-yes(b.State.Open()), yes(a.KEV)-yes(b.KEV), yes(a.Exposed > 0)-yes(b.Exposed > 0), yes(a.Overdue(now))-yes(b.Overdue(now)), tie, column(a)-column(b))
	})
}

// TaskColumn is one column of the board.
type TaskColumn struct {
	State TaskState `json:"state"`
	// Total is how many tasks are in it, and Tasks the first ones.
	Total int    `json:"total"`
	Tasks []Task `json:"tasks"`
}

// TaskBoard is the board with the numbers above it.
type TaskBoard struct {
	Columns []TaskColumn `json:"columns"`
	Counts  TaskCounts   `json:"counts"`
}

// TaskCounts are the numbers of the open tasks, without a filter.
type TaskCounts struct {
	Open    int `json:"open"`
	Late    int `json:"late"`
	Mine    int `json:"mine"`
	MyTeam  int `json:"my_team"`
	Nobody  int `json:"nobody"`
	Waiting int `json:"waiting"`
	KEV     int `json:"kev"`
}

// MaxColumn is the most tasks of one column of the board.
const MaxColumn = 50

// TaskSplit says into how many tasks an update is divided.
type TaskSplit string

const (
	// SplitNot makes one task for each update.
	SplitNot TaskSplit = ""
	// SplitOwner makes one for each update and owner, and gives it to the team
	// that the owner means.
	SplitOwner TaskSplit = "owner"
)

// NewTasks asks for tasks: one for each update that ends one of the findings
// of the selection.
type NewTasks struct {
	Selection FindingSelection
	// Setting makes one task for the setting that keeps the flaw off. The
	// selection then has findings of one detection only.
	Setting  bool
	Split    TaskSplit
	Assignee AssigneeInput
	// Thing makes one task for a whole vulnerability, whatever ends it: also for one that
	// waits for its maker. Selection then has its findings.
	Thing *Fix
	// DueAt is the date of all of them, zero for that of the findings.
	DueAt time.Time
}

// AssigneeInput names an assignee by id. Both empty means nobody.
type AssigneeInput struct {
	UserID string `json:"user_id,omitempty"`
	TeamID string `json:"team_id,omitempty"`
}

// PlannedTask is a task that NewTasks would make.
type PlannedTask struct {
	Task Task `json:"task"`
	// Owner is the owner of its machines when the tasks are split.
	Owner string `json:"owner,omitempty"`
}

// TaskPlan is the page between the selection and the tasks.
type TaskPlan struct {
	Tasks []PlannedTask `json:"tasks"`
	// InTasks is how many pairs of an update and a machine were left out because
	// an open task has them. NoUpdate is how many findings no update ends, and
	// Closed how many are not open.
	InTasks  int `json:"in_tasks"`
	NoUpdate int `json:"no_update"`
	Closed   int `json:"closed"`
}

// TaskPair is one update that one machine needs, with what it ends there.
type TaskPair struct {
	Fix       Fix
	Detection string // set when the findings of one detection were asked for
	Machine   MachineRef
	Owner     string
	Findings  int
	Exposed   int
	ByVersion int
	KEV       bool
	Attacks   Attack    // the most urgent answer
	DueAt     time.Time // the earliest
	RuleDueAt time.Time // the earliest that no person set
	InTask    bool      // an open task has the pair already
}

// TaskChange is an edit of a task. A nil field stays as it is.
type TaskChange struct {
	// State is todo, in_progress, waiting or cancelled. Nobody can set done.
	State *TaskState
	// Take gives the task to the one who asks.
	Take     bool
	Assignee *AssigneeInput
	// DueAt sets a date of its own. The zero time goes back to the one of the
	// findings.
	DueAt     *time.Time
	TicketURL *string
	// Reason is needed to cancel, and goes with any other change as a comment.
	Reason string
}

// Check reports the problems of the input.
func (c *TaskChange) Check() error {
	var p Problems
	if c.State == nil && !c.Take && c.Assignee == nil && c.DueAt == nil && c.TicketURL == nil {
		return Invalidf("", "Nothing was chosen to change.")
	}
	c.Reason = strings.TrimSpace(c.Reason)
	if utf8.RuneCountInString(c.Reason) > MaxTaskReason {
		p.Addf("reason", "A reason has at most %d characters.", MaxTaskReason)
	}
	if c.State != nil {
		switch *c.State {
		case TaskToDo, TaskInProgress, TaskWaiting:
		case TaskCancelled:
			if c.Reason == "" {
				p.Addf("reason", "Say why the task ends without a proof.")
			}
		case TaskDone:
			p.Addf("state", "Only a scan can set a task to done. Report it as installed and check again.")
		default:
			p.Addf("state", "The state is todo, in_progress, waiting or cancelled.")
		}
	}
	if c.Take && c.Assignee != nil {
		p.Addf("assignee", "Take it yourself or give it to somebody, not both.")
	}
	if c.Assignee != nil && c.Assignee.UserID != "" && c.Assignee.TeamID != "" {
		p.Addf("assignee", "Give it to a person or to a team, not both.")
	}
	if c.TicketURL != nil && *c.TicketURL != "" {
		link, ok := SafeLink(strings.TrimSpace(*c.TicketURL))
		if !ok || len(link) > MaxTicketURL {
			p.Addf("ticket_url", "A ticket link starts with https:// and has at most %d characters.", MaxTicketURL)
		}
		c.TicketURL = &link
	}
	return p.Err()
}

// TaskTitle writes the title of a task: "Install openssh on 6 machines".
func TaskTitle(kind TaskKind, pkg, detection string, machines []MachineRef) string {
	where := Plural(len(machines), "machine", "machines")
	if len(machines) == 1 {
		where = Visible(machines[0].Name, MaxMachineName)
	}
	if kind == TaskSetting {
		return "Change the setting for " + detection + " on " + where
	}
	if pkg == "" {
		pkg = "the update"
	}
	return "Install " + Visible(pkg, 100) + " on " + where
}

// thingTitle is the title of a task for a whole vulnerability.
func thingTitle(f Fix, machines []MachineRef) string {
	switch {
	case f.Work() == VulnWaits:
		title := TaskTitle(TaskUpdate, ProgramName(f.Package), "", machines)
		return "Wait for the repair of " + strings.TrimPrefix(title, "Install ")
	case f.Kind == FixSetting:
		return strings.Replace(TaskTitle(TaskUpdate, ProgramName(f.Package), "", machines), "Install", "Change a setting of", 1)
	case f.Kind == FixRelease:
		return strings.Replace(TaskTitle(TaskUpdate, cmp.Or(ProgramName(f.Package), "the system"), "", machines), "Install", "Replace", 1)
	}
	return TaskTitle(TaskUpdate, f.Package, "", machines)
}

// CalendarQuery says what a calendar file holds.
type CalendarQuery struct {
	// TaskID is one task. Else it has the open tasks with a date that Filter
	// leaves.
	TaskID string
	Filter TaskFilter
	// From and Minutes put everything into one window for the maintenance. The
	// zero time makes a day for each date instead.
	From    time.Time
	Minutes int
}

// Tasks manages tasks. Reading needs viewer. A contributor works on the tasks
// of the own teams: see MayWork. Making tasks needs operator.
// internal/console/core implements it.
//
//console:service
type Tasks interface {
	List(ctx context.Context, p Principal, f TaskFilter, sort TaskSort, page Page) (List[Task], error)
	// Board has the first tasks of each column, by urgency.
	Board(ctx context.Context, p Principal, f TaskFilter) (TaskBoard, error)
	Get(ctx context.Context, p Principal, id string) (TaskDetail, error)
	History(ctx context.Context, p Principal, id string, page Page) (List[TaskEvent], error)
	// OfFindings names the open task of each finding, by the id of the finding.
	// It takes at most MaxPageSize ids.
	OfFindings(ctx context.Context, p Principal, findingIDs []string) (map[string]TaskRef, error)
	// Plan says what Create would make.
	Plan(ctx context.Context, p Principal, in NewTasks) (TaskPlan, error)
	Create(ctx context.Context, p Principal, in NewTasks) ([]Task, error)
	// Change also writes the work state and the date of the findings of the
	// task, in the same transaction, so every filter and report goes on working.
	Change(ctx context.Context, p Principal, id string, in TaskChange) (TaskDetail, error)
	// AddMachines takes in machines that need the same update. It needs operator.
	AddMachines(ctx context.Context, p Principal, id string, machineIDs []string) (TaskDetail, error)
	// CheckAgain scans the machines of the task that nothing has proven yet. A
	// contributor can check those of the own teams and no others.
	CheckAgain(ctx context.Context, p Principal, id string) (Scan, error)
	// Calendar writes an iCalendar file (RFC 5545).
	Calendar(ctx context.Context, p Principal, q CalendarQuery, w io.Writer) error
	// Sweep ends tasks of which nothing is left without a proof. Only the
	// system calls it.
	Sweep(ctx context.Context, p Principal) (int, error)
}

// TaskReader reads tasks. Every task comes with its numbers and its state.
type TaskReader interface {
	Task(ctx context.Context, id string) (Task, error)
	// OpenTasks are those that have not ended. With a machine it returns those
	// that the machine is in.
	OpenTasks(ctx context.Context, machineID string) ([]Task, error)
	// TasksOfFixes are the open tasks for some updates, by the keys of these.
	TasksOfFixes(ctx context.Context, keys []string) ([]Task, error)
	// EndedTasks are those that ended since then, the last one first.
	EndedTasks(ctx context.Context, since time.Time, limit int) ([]Task, error)
	TaskMachines(ctx context.Context, id string) ([]TaskMachine, error)
	TaskEvents(ctx context.Context, id string, page Page) (List[TaskEvent], error)
	// TaskPairs groups the open findings of a selection by update and machine.
	// setting asks for those of one detection by machine. closed is how many
	// findings of the selection are not open.
	TaskPairs(ctx context.Context, sel FindingSelection, setting bool) (pairs []TaskPair, closed int, err error)
	TasksOfFindings(ctx context.Context, findingIDs []string) (map[string]TaskRef, error)
	// ClosedOn counts the findings of a task on a machine that a scan closed
	// since then: with a proof, and without one.
	ClosedOn(ctx context.Context, t Task, machineID string, since time.Time) (proven, retired int, err error)
}

// TaskWriter changes tasks.
type TaskWriter interface {
	InsertTask(ctx context.Context, t Task, machineIDs []string) error
	// UpdateTask stores Title, Version, Assignee, Column, StateAt, the dates,
	// the ticket and the end.
	UpdateTask(ctx context.Context, t Task) error
	AddTaskMachines(ctx context.Context, id string, machineIDs []string) error
	// MarkTaskMachine stores the scan that proved it, or takes the proof back
	// when scanID is "".
	MarkTaskMachine(ctx context.Context, id, machineID, scanID string, at time.Time) error
	AddTaskEvents(ctx context.Context, events []TaskEvent) error
}

// add takes in what is known about the findings of a pair, for the title
// and the marks of a planned task.
func (t *Task) add(p TaskPair) {
	t.Machines++
	t.Left++
	t.Findings += p.Findings
	t.Exposed += p.Exposed
	t.ByVersion += p.ByVersion
	t.KEV = t.KEV || p.KEV
	if t.Attacks == "" || p.Attacks.Weight() > t.Attacks.Weight() {
		t.Attacks = p.Attacks
	}
	t.DueAt, t.RuleDueAt = earlier(t.DueAt, p.DueAt), earlier(t.RuleDueAt, p.RuleDueAt)
}

// earlier is the first of two moments. A zero one does not count.
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}
