package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The work: a board and a list that show the same tasks, one task, and the way
// from updates to tasks. Only a scan makes a task done, so no page offers it.

// taskQuery is what the address of the board or of the list says.
type taskQuery struct {
	filter core.TaskFilter
	list   bool
	// url has the filter alone, for links that keep it.
	url url.Values
}

// taskShortForms are the choices of the form that have no name in the filter.
var taskShortForms = map[string]func(q url.Values, value string){
	"is.due": func(q url.Values, value string) {
		switch value {
		case "late":
			q.Set("overdue", "true")
		case "week":
			q.Set("due_within", "7")
		}
	},
}

func readTaskQuery(q url.Values, ignore ...string) (taskQuery, error) {
	out := taskQuery{list: q.Get("as") == "list"}
	var err error
	if as := q.Get("as"); as != "" && as != "list" && as != "board" {
		return out, core.Invalidf("as", "The work is shown as a board or as a list.")
	}
	out.filter, err = core.ParseTaskFilter(q, append(ignore, "as", "cursor", "from")...)
	out.url = core.EncodeTaskFilter(out.filter)
	return out, err
}

// address is the page with this filter.
func (q taskQuery) address(list bool, change ...string) string {
	v := with(q.url, change...)
	if list {
		v.Set("as", "list")
	}
	return address("/tasks", v)
}

// workPage is the data of pages/work.html.
type workPage struct {
	Head     string
	As       Segments
	List     bool
	Operator bool
	// Whose are the choices "Everyone", "Mine 2", "Nobody's 4".
	Whose  []Choice
	Keep   []Hidden
	Fields []Field
	Tokens []Token
	Clear  string
	Lanes  []lane
	// Open, Done and Other are the tables of the list. Other has what ended
	// without a proof, or is under an accepted risk.
	Open, Done, Other []taskRow
	Pager             Pager
	Total             string
	DoneMore          string
	// Ends says below the board what is on neither of its columns.
	Ends, EndsHref string
	Empty          *Empty
	Next           string
}

func (workPage) Place() string { return "/tasks" }

// lane is a column of the board.
type lane struct {
	ID, Class, Icon, Head, Text string
	N                           int
	Tasks                       []taskRow
	Rest, RestHref              string
}

// taskRow is a task on a card or in a list.
type taskRow struct {
	core.Task
	Href, About string
	Chips       []Chip
	Due         Due
	Who         Person
	Nobody      string
	Bar         *Stack
	Proof       string
	StateText   string
	// Moves are the columns that it can go to, for somebody who may. Seen is what the
	// card showed, for the buttons that change the task.
	Moves []Option
	Seen  string
	// Change and Cancel are the page of the task with one of its forms open, Back
	// is the page that a button of the row comes back to.
	Change, Cancel, Back string
	// Again says that a scan still found the flaw.
	Again *Chip
}

// taskPeople decides who may move a task. The service decides it again: this
// only hides what it would refuse.
type taskPeople struct {
	all, worker bool
	user        string
	team        map[string]bool // ids of the own teams and of everybody in them
}

func (s *Server) taskPeople(ctx context.Context, p core.Principal) (taskPeople, error) {
	out := taskPeople{all: p.Roles.Has(core.RoleOperator), worker: p.Roles.Has(core.RoleContributor), user: p.UserID, team: map[string]bool{}}
	if out.all || !out.worker {
		return out, nil
	}
	teams, err := s.opts.Services.Teams.Mine(ctx, p)
	for _, t := range teams {
		out.team[t.ID] = true
		for _, m := range t.Members {
			out.team[m.ID] = true
		}
	}
	return out, err
}

func (o taskPeople) may(t core.Task) bool {
	return o.all || o.worker && (t.Assignee.User != nil && (t.Assignee.User.ID == o.user || o.team[t.Assignee.User.ID]) || t.Assignee.Team != nil && o.team[t.Assignee.Team.ID])
}

// taskOf makes the row of a task. keep is the filter that its page comes back
// to.
func taskOf(now time.Time, t core.Task, who taskPeople, keep url.Values) taskRow {
	out := taskRow{Task: t, Href: address("/tasks/"+t.ID, keep), Due: dueAt(now, t.DueAt, false), StateText: core.TaskStateLabel(t.State), Change: address("/tasks/"+t.ID, with(keep, "change", "yes")), Cancel: address("/tasks/"+t.ID, with(keep, "change", "cancel")), Back: address("/tasks", keep)}
	out.Title = taskTitle(t)
	out.About = core.Visible(t.System, 60)
	if t.Findings > 0 {
		out.About = strings.TrimPrefix(out.About+". Closes "+count(t.Findings, "finding", "findings"), ". ")
		switch {
		case t.Exposed > 0:
			out.About += ", " + num(t.Exposed) + " exposed"
		case t.ByVersion == t.Findings:
			out.About += ", all by version"
		}
	}
	out.Chips = taskChips(now, t)
	out.Who, out.Nobody = taskWho(t)
	if t.Machines > 0 {
		out.Proof = num(t.Proven) + " of " + num(t.Machines) + " proven"
		bar := newStack("xs", "Machines", 0, Slice{"d", t.Proven, "Proven by a scan"}, Slice{"t", t.Machines - t.Proven, "Not proven yet"})
		if t.Proven == 0 {
			bar = newStack("xs", "Machines", 0)
			bar.Label = "None is proven yet"
		}
		out.Bar = &bar
	}
	if t.State.Open() && who.may(t) {
		out.Moves, out.Seen = taskMoves(t.State), taskForm(t).Seen()
	}
	if t.State.Open() && !t.NotFixedAt.IsZero() {
		out.Again = &Chip{Text: "A scan still found it", Icon: "alert", Kind: "late"}
	}
	return out
}

// taskTitle is the title of a task for a card or a head. The one of a single
// machine has its whole name: the part before the first dot is what people look
// for, and the page of the task has the rest.
func taskTitle(t core.Task) string {
	if len(t.Names) == 1 && t.Machines == 1 {
		if head, dotted := strings.CutSuffix(t.Title, " on "+core.Visible(t.Names[0].Name, core.MaxMachineName)); dotted {
			return core.Visible(head, 300) + " on " + machineNames(t.Names, 1)
		}
	}
	return core.Visible(t.Title, 300)
}

// taskMoves are the columns that a person can put a task into. Done is not one
// of them.
func taskMoves(now core.TaskState) []Option {
	var out []Option
	for _, st := range core.TaskColumns()[:3] {
		if st != now {
			out = append(out, Option{Value: string(st), Text: core.TaskStateLabel(st)})
		}
	}
	return out
}

func taskChips(now time.Time, t core.Task) []Chip {
	var out []Chip
	if t.Attacks == core.AttackUsed || t.Attacks == core.AttackCodePublic {
		out = append(out, attackChip(t.Attacks))
	}
	if !t.State.Open() || t.DueAt.IsZero() {
		return out
	}
	if n := days(t.DueAt, now); n > 0 {
		return append(out, Chip{Text: count(n, "day", "days") + " late", Icon: "clock", Kind: "late"})
	}
	return append(out, Chip{Text: day(now, t.DueAt), Icon: "calendar"})
}

// taskWho names who works on a task.
func taskWho(t core.Task) (Person, string) {
	if t.Assignee.Nobody() && !t.State.Open() {
		return Person{}, "Nobody was named"
	}
	if t.Assignee.Nobody() {
		return Person{}, "Nobody yet"
	}
	return newPerson(t.Assignee.Label(), t.Assignee.Team != nil), ""
}

// laneText are the words above the columns.
var laneText = map[core.TaskState]lane{
	core.TaskToDo:       {ID: "todo", Icon: "list", Head: "To do", Text: "Nobody works on it."},
	core.TaskInProgress: {ID: "doing", Class: "busy", Icon: "again", Head: "In progress", Text: "Somebody has taken it."},
	core.TaskWaiting:    {ID: "wait", Class: "wait", Icon: "wait", Head: "Waiting for a check", Text: "Reported as installed. A scan has to prove it."},
	core.TaskDone:       {ID: "done", Class: "ok", Icon: "v-resolved", Head: "Done in 14 days", Text: "Set only by a scan that proved it on every machine."},
}

// doneShown is how many proven tasks the board has. The list has all of them.
const doneShown = 3

// tasksShown is the length of a page of the list.
const tasksShown = 100

var (
	openTasks  = []core.TaskState{core.TaskToDo, core.TaskInProgress, core.TaskWaiting}
	otherTasks = []core.TaskState{core.TaskAccepted, core.TaskGone, core.TaskCancelled}
)

func (s *Server) taskList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, taskShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readTaskQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, tasks := r.Context(), r.Principal, s.opts.Services.Tasks
	who, err := s.taskPeople(ctx, p)
	if err != nil {
		return err
	}
	board, err := tasks.Board(ctx, p, q.filter)
	if err != nil {
		return err
	}
	page := workPage{List: q.list, Operator: p.Roles.Has(core.RoleOperator), Next: q.address(q.list), Clear: address("/tasks", with(url.Values{}, "as", map[bool]string{true: "list"}[q.list]))}
	page.Head = "One task is one update for a chosen set of machines. " + plural(board.Counts.Open, "1 is open", "%s are open") + plural(board.Counts.Late, ", 1 is late.", ", %s are late.")
	if board.Counts.Late == 0 {
		page.Head = strings.TrimSuffix(page.Head, ", 0 are late.") + "."
	}
	if board.Counts.Open == 0 {
		page.Head = "One task is one update for a chosen set of machines. None is open."
	}
	page.As = Segments{Label: "Show as", Items: []Segment{{Text: "Board", Href: q.address(false), Icon: "work", Current: !q.list}, {Text: "List", Href: q.address(true), Icon: "list", Current: q.list}}}
	other := q.filter
	if other.States = slices.DeleteFunc(slices.Clone(other.States), func(x core.TaskState) bool { return !slices.Contains(otherTasks, x) }); len(q.filter.States) == 0 {
		other.States = otherTasks
	}
	if len(other.States) > 0 {
		list, err := tasks.List(ctx, p, other, core.SortTaskUrgency, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		for _, t := range list.Items {
			page.Other = append(page.Other, taskOf(r.Now, t, who, q.url))
		}
	}
	none := len(page.Other) == 0
	for _, c := range board.Columns {
		none = none && c.Total == 0
	}
	if none && len(q.url) == 0 {
		page.Empty = &Empty{Icon: "work", Head: "Nobody has made a task", Text: "A task is one update for a chosen set of machines, with a person or a team and a date. The console makes the text, and a scan proves the end."}
		if page.Operator {
			page.Empty.Actions = []Button{{Href: "/tasks/new?" + url.Values{"query": {"kev=true"}}.Encode(), Text: "Start with what attackers use", Main: true, Icon: "plus"}}
		}
		return s.Render(w, r, http.StatusOK, "work", "Work", page)
	}
	if err := s.taskFilters(ctx, r, q, board.Counts, &page); err != nil {
		return err
	}
	title := "Work, board"
	if q.list {
		title = "Work, list"
	}
	if none {
		page.Empty = &Empty{Icon: "work", Head: "No task matches these filters", Text: "Tasks that ended more than 14 days ago are not in the list. Their machines and findings have them in the history.", Actions: []Button{{Href: page.Clear, Text: "Clear the filters", Main: true}}}
		return s.Render(w, r, http.StatusOK, "work", title, page)
	}
	if !q.list {
		s.lanes(r, q, board, who, &page)
		return s.Render(w, r, http.StatusOK, "work", title, page)
	}
	if err := s.taskTables(ctx, r, q, who, &page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "work", title, page)
}

// lanes fills the board.
func (s *Server) lanes(r *Request, q taskQuery, board core.TaskBoard, who taskPeople, page *workPage) {
	for _, c := range board.Columns {
		l := laneText[c.State]
		l.N = c.Total
		list := c.Tasks
		if c.State == core.TaskDone {
			list = list[:min(len(list), doneShown)]
			l.RestHref = q.address(true) + "#done"
		} else {
			l.RestHref = q.address(true, "state", string(c.State))
		}
		for _, t := range list {
			l.Tasks = append(l.Tasks, taskOf(r.Now, t, who, q.url))
		}
		if n := c.Total - len(list); n > 0 {
			l.Rest = num(n) + " more"
		}
		page.Lanes = append(page.Lanes, l)
	}
	n := map[core.TaskState]int{}
	for _, t := range page.Other {
		n[t.State]++
	}
	var says []string
	for _, x := range []struct {
		state     core.TaskState
		one, many string
	}{{core.TaskAccepted, "1 task rests on an accepted risk", "%s tasks rest on an accepted risk"}, {core.TaskGone, "1 ended without a proof", "%s ended without a proof"}, {core.TaskCancelled, "1 was cancelled", "%s were cancelled"}} {
		if n[x.state] > 0 {
			says = append(says, plural(n[x.state], x.one, x.many))
		}
	}
	if len(says) > 0 {
		page.Ends, page.EndsHref = "Not on the board: "+strings.Join(says, ", ")+".", q.address(true)+"#other"
	}
}

// taskTables fills the list.
func (s *Server) taskTables(ctx context.Context, r *Request, q taskQuery, who taskPeople, page *workPage) error {
	tasks, p := s.opts.Services.Tasks, r.Principal
	only := func(states []core.TaskState) (core.TaskFilter, bool) {
		f := q.filter
		if len(f.States) == 0 {
			f.States = states
			return f, true
		}
		f.States = slices.DeleteFunc(slices.Clone(f.States), func(x core.TaskState) bool { return !slices.Contains(states, x) })
		return f, len(f.States) > 0
	}
	if f, ok := only(openTasks); ok {
		list, err := tasks.List(ctx, p, f, core.SortTaskUrgency, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: tasksShown})
		if err != nil {
			return err
		}
		for _, t := range list.Items {
			page.Open = append(page.Open, taskOf(r.Now, t, who, q.url))
		}
		page.Pager, page.Total = newPager(r, len(list.Items), list.Next, ""), count(len(list.Items), "task", "tasks")
		if list.Next != "" || page.Pager.First != "" {
			page.Total = ""
		}
	}
	if r.URL.Query().Get("cursor") != "" {
		page.Other = nil // they stand on the first page
		return nil
	}
	if f, ok := only([]core.TaskState{core.TaskDone}); ok {
		list, err := tasks.List(ctx, p, f, core.SortTaskUrgency, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		for _, t := range list.Items {
			page.Done = append(page.Done, taskOf(r.Now, t, who, q.url))
		}
		if list.Next != "" {
			page.DoneMore = "These are the last " + num(core.MaxPageSize) + "."
		}
	}
	return nil
}

// taskFilters fills the form above the board and the words of what is set.
func (s *Server) taskFilters(ctx context.Context, r *Request, q taskQuery, n core.TaskCounts, page *workPage) error {
	teams, err := s.opts.Services.Teams.List(ctx, r.Principal)
	if err != nil {
		return err
	}
	f := q.filter
	whose := map[bool]string{true: "mine"}[f.Mine] + map[bool]string{true: "team"}[f.MyTeam] + map[bool]string{true: "nobody"}[f.Nobody]
	choice := func(value, text string) {
		page.Whose = append(page.Whose, Choice{Name: "who", Value: value, Head: text, On: whose == value})
	}
	choice("", "Everyone")
	choice("mine", "Mine "+num(n.Mine))
	if slices.ContainsFunc(teams, func(t core.Team) bool {
		return slices.ContainsFunc(t.Members, func(m core.PersonRef) bool { return m.ID == r.Principal.UserID })
	}) {
		choice("team", "My team "+num(n.MyTeam))
	}
	choice("nobody", "Nobody\u2019s "+num(n.Nobody))
	if page.List {
		page.Keep = append(page.Keep, Hidden{"as", "list"})
	}
	v := url.Values{"team": {f.TeamID}}
	if len(f.Attacks) == 1 {
		v.Set("attacks", string(f.Attacks[0]))
	}
	if f.Overdue {
		v.Set("is.due", "late")
	} else if f.DueWithin == 7 {
		v.Set("is.due", "week")
	}
	form := NewForm(v)
	names := []Option{{Text: "Any team"}}
	for _, t := range teams {
		names = append(names, Option{Value: t.ID, Text: core.Visible(t.Name, 60)})
	}
	page.Fields = []Field{
		form.Field(Field{ID: "team", Label: "Team", Type: "select", InputClass: "auto", Options: names}),
		form.Field(Field{ID: "attacks", Label: "Attacks", Type: "select", InputClass: "auto", Options: append([]Option{{Text: "Any"}}, attackOptions()...)}),
		form.Field(Field{ID: "due", Name: "is.due", Label: "Due", Type: "select", InputClass: "auto", Options: []Option{{Text: "Any time"}, {Value: "late", Text: "Late"}, {Value: "week", Text: "In 7 days"}}}),
	}
	// What the form has no field for stands below it.
	token := func(name, text string) {
		page.Tokens = append(page.Tokens, Token{Text: text, Href: q.address(q.list, name, "")})
		for _, x := range q.url[name] {
			page.Keep = append(page.Keep, Hidden{name, x})
		}
	}
	if len(f.States) > 0 {
		var words []string
		for _, x := range f.States {
			words = append(words, core.TaskStateLabel(x))
		}
		token("state", "State: "+strings.Join(words, ", "))
	}
	if f.UserID != "" {
		who, err := s.opts.Services.Teams.Assignable(ctx, r.Principal)
		if err != nil {
			return err
		}
		name := "somebody who is gone"
		for _, x := range who.People {
			if x.ID == f.UserID {
				name = core.Visible(cmp.Or(x.DisplayName, x.Name), 60)
			}
		}
		token("user", "Works on it: "+name)
	}
	if f.MachineID != "" {
		name := "one that is gone"
		if m, err := s.opts.Services.Machines.Get(ctx, r.Principal, f.MachineID); err == nil {
			name = core.Visible(m.Name, 60)
		}
		token("machine", "Machine: "+name)
	}
	if f.FixKey != "" {
		name := "one update"
		if x, err := core.ParseFixKey(f.FixKey); err == nil {
			name = core.Visible(x.Package, 60) + " on " + core.Visible(core.FixSystem(x), 60)
		}
		token("fix", "Update: "+name)
	}
	if f.NotFixed {
		token("not_fixed", "Reported as installed, still there")
	}
	if f.KEV != nil {
		token("kev", map[bool]string{true: "Used in attacks", false: "No use in attacks known"}[*f.KEV])
	}
	if len(f.Attacks) > 1 {
		token("attacks", "Attacks: "+strings.Join(texts(f.Attacks, core.AttackLabel), " or "))
	}
	if f.DueWithin > 0 && f.DueWithin != 7 {
		token("due_within", "Due in "+count(f.DueWithin, "day", "days"))
	}
	if f.Query != "" {
		token("q", "Text: "+core.Visible(f.Query, 60))
	}
	if f.EndedWithin > 0 {
		token("ended_within", "Ended in "+count(f.EndedWithin, "day", "days"))
	}
	return nil
}

// ---------- one task ----------

// taskPage is the data of pages/task.html.
type taskPage struct {
	core.TaskDetail
	Bar      Bar
	Name     string
	Version  Version
	Chips    []Chip
	Next     string
	Operator bool
	// Said is the box above everything: proven, waiting, still there, ended.
	Said *taskSaid
	Late *Note
	// What to do.
	Command *Command
	Note    string // what a person has to know about the command, or why there is none
	Restart string
	Setting string // the list with the settings of the flaw
	// The machines. Rest are folded away.
	Proof         string
	Stack         Stack
	First, Rest   []taskMachine
	More          string // "3 more machines need this update"
	MoreFirst     []string
	MoreRest      int
	Flaws         []taskFlaw
	FlawsHead     string
	FlawsMore     string
	FlawsHref     string
	FixHref       string
	Steps         []Step
	Who           Person
	Facts         []Pair
	Teams         []string
	Due           Due
	Form          *Form
	Fields        []Field
	Reason        Field
	OpenChange    bool
	OpenCancel    bool
	Take, Install bool
	Check         bool
	Moves         []Option
	Ask           bool
	Talk          *Talk
	Reports       []core.Linked
	From          string
	Calendar      string
	Export        string
}

func (taskPage) Place() string { return "/tasks" }

type taskSaid struct{ Tone, Icon, Head, Text, Href, Link string }

// taskMachine is a row of the machines of a task.
type taskMachine struct {
	core.TaskMachine
	Host    Host
	Verdict string
	Words   string
	Have    Versions
	Scan    string
	Late    bool
	Href    string
}

// taskFlaw is a flaw that the task ends.
type taskFlaw struct {
	core.DetectionGroup
	Href    string
	N       int
	Exposed int
	Attack  core.Attack
}

const (
	taskMachinesShown = 8
	taskFlawsShown    = 5
)

func (s *Server) taskShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	return s.taskRender(w, r, http.StatusOK, id, nil)
}

// taskRender shows a task. form is the one that was refused, nil for the first
// look.
func (s *Server) taskRender(w http.ResponseWriter, r *Request, status int, id string, form *Form) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	q, err := readTaskQuery(r.URL.Query(), "change")
	if err != nil {
		return err
	}
	d, err := services.Tasks.Get(ctx, p, id)
	if err != nil {
		return err
	}
	t := d.Task
	page := &taskPage{TaskDetail: d, Name: taskTitle(t), Version: Version{Same: core.Visible(t.Version, 120)}, Operator: p.Roles.Has(core.RoleOperator), Next: address("/tasks/"+id, q.url)}
	page.Chips = taskChips(r.Now, t)
	if t.System != "" {
		page.Chips = append(page.Chips, Chip{Text: core.Visible(t.System, 60), Icon: "machines"})
	}
	if t.Kind == core.TaskUpdate {
		page.FixHref = "/fixes/" + t.FixKey
	}
	if page.Bar, err = s.taskBar(ctx, r, t, q); err != nil {
		return err
	}
	page.Said, page.Late = taskSays(r.Now, d)
	if t.State.Open() {
		if d.Command != "" {
			c := newCommand(d.Command)
			page.Command = &c
		}
		page.Note = d.CommandNote
		switch {
		case t.Kind == core.TaskSetting:
			page.Setting = "/findings?" + url.Values{"task": {id}, "state": {string(core.FindingOpen)}, "group": {byNothing}}.Encode()
		case d.Kernel:
			page.Restart = "The new kernel runs only after a restart of the machine, and a scan looks at the one that runs"
		default:
			page.Restart = "A program that runs since before the update has the old code until it is restarted"
			if x := page.TaskDetail.Restart; x != nil && x.Kind == core.RestartService {
				page.Restart = strings.TrimSuffix(restartSentence(*x, t.Machines), ".")
			}
		}
	}
	if err := s.taskMachines(ctx, r, page); err != nil {
		return err
	}
	if err := s.taskFlaws(ctx, r, page); err != nil {
		return err
	}
	if err := s.taskSide(ctx, r, page, q, form); err != nil {
		return err
	}
	changes, err := s.taskHistory(ctx, r, id)
	if err != nil {
		return err
	}
	if page.Talk, err = s.newTalk(ctx, r, core.On{Kind: core.OnTask, ID: id}, page.Next+"#talk", page.Operator || p.Roles.Has(core.RoleContributor) && d.MayChange, changes); err != nil {
		return err
	}
	return s.Render(w, r, status, "task", titleOf(page.Form, page.Name), page)
}

// taskBar is the place of a task among the open ones that the reader came from.
func (s *Server) taskBar(ctx context.Context, r *Request, t core.Task, q taskQuery) (Bar, error) {
	b := Bar{Back: q.address(false), BackText: "Tasks", Here: core.TaskStateLabel(t.State), What: "task"}
	if !t.State.Open() {
		return b, nil
	}
	f := q.filter
	if len(f.States) == 0 {
		f.States = openTasks
	}
	list, err := s.opts.Services.Tasks.List(ctx, r.Principal, f, core.SortTaskUrgency, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return b, err
	}
	i := slices.IndexFunc(list.Items, func(x core.Task) bool { return x.ID == t.ID })
	if i < 0 {
		return b, nil
	}
	b.Position = num(i+1) + " of " + num(len(list.Items))
	if list.Next != "" {
		b.Position = num(i+1) + " of more than " + num(len(list.Items))
	}
	if i > 0 {
		b.Previous = address("/tasks/"+list.Items[i-1].ID, q.url)
	}
	if i+1 < len(list.Items) {
		b.Next = address("/tasks/"+list.Items[i+1].ID, q.url)
	}
	return b, nil
}

// taskSays writes the box above a task, or the line that says how late it is.
func taskSays(now time.Time, d core.TaskDetail) (*taskSaid, *Note) {
	t := d.Task
	scan := func(x *taskSaid, id string) *taskSaid {
		if id != "" {
			x.Href, x.Link = "/scans/"+id, "Open the scan"
		}
		return x
	}
	at := func(t time.Time) string { return longDay(t) + ", " + t.UTC().Format("15:04") + " UTC" }
	switch t.State {
	case core.TaskDone:
		text := "The scan of " + at(t.EndedAt) + ", read the fixed version on " + plural(t.Machines, "the machine", "every one of the %s machines") + "."
		if t.Kind == core.TaskSetting {
			text = "The scan of " + at(t.EndedAt) + ", read a setting that keeps the flaw off on " + plural(t.Machines, "the machine", "every one of the %s machines") + "."
		}
		return scan(&taskSaid{Tone: "d", Icon: "v-resolved", Head: "Done, proven by a scan", Text: text}, t.EndScanID), nil
	case core.TaskAccepted:
		return &taskSaid{Tone: "a", Icon: "v-accepted", Head: "The risk is accepted on every machine that is left", Text: "Nothing has to be installed while the exception lasts. When it ends, the task is open again."}, nil
	case core.TaskGone:
		text := "No scan has read the fixed version on all of them"
		if t.Proven > 0 {
			text = num(t.Proven) + " of " + count(t.Machines, "machine is", "machines are") + " proven. The rest has no proof"
		}
		return &taskSaid{Tone: "u", Icon: "question", Head: "Ended without a proof", Text: text + ": a machine was removed, or the detection is not in the content any more."}, nil
	case core.TaskCancelled:
		text := "Cancelled on " + at(t.EndedAt)
		if by := core.Visible(t.EndedBy.Public(), 100); by != "" {
			text = by + " cancelled it on " + at(t.EndedAt)
		}
		if t.EndReason != "" {
			text += ": " + core.Visible(strings.TrimSuffix(t.EndReason, "."), core.MaxTaskReason)
		}
		return &taskSaid{Tone: "a", Icon: "close", Head: "Cancelled", Text: text + ". The findings stay open."}, nil
	}
	if !t.NotFixedAt.IsZero() {
		return &taskSaid{Tone: "u", Icon: "alert", Head: "A scan still found it", Text: "It was reported as installed. The scan of " + at(t.NotFixedAt) + ", still read the flaw, so the task is back in To do. " + plural(t.Left, "1 machine is", "%s machines are") + " left."}, nil
	}
	if t.State == core.TaskWaiting {
		text := "The next scan proves it, or check again now."
		if by := core.Visible(t.ReportedBy.Public(), 100); by != "" {
			text = by + " reported it " + moment(now, t.ReportedAt) + " UTC. " + text
		}
		if t.Unreached > 0 {
			text += " " + plural(t.Unreached, "The last scan did not reach 1 of them", "The last scan did not reach %s of them") + "."
		}
		return &taskSaid{Tone: "s1", Icon: "wait", Head: num(t.Proven) + " of " + num(t.Machines) + " proven, the rest waits for a scan", Text: text}, nil
	}
	if n := days(t.DueAt, now); !t.DueAt.IsZero() && n > 0 {
		text := "The date was " + longDay(t.DueAt) + "."
		if t.DueRule == core.DueByPerson {
			text = "The date was " + longDay(t.DueAt) + ". A person has set it."
		}
		return nil, &Note{Icon: "clock", Lead: count(n, "day", "days") + " late.", Text: text}
	}
	return nil, nil
}

// worstVerdict is the first verdict in the order of their weight.
func worstVerdict(n map[model.Verdict]int) string {
	for _, v := range core.ShownVerdicts() {
		if n[v] > 0 {
			return string(v)
		}
	}
	return ""
}

func (s *Server) taskMachines(ctx context.Context, r *Request, page *taskPage) error {
	t, id := page.Task, page.Task.ID
	open := map[string]core.MachineGroup{}
	if t.Left+t.Accepted > 0 {
		list, err := everything(ctx, func(ctx context.Context, p core.Page) (core.List[core.MachineGroup], error) {
			return s.opts.Services.Findings.ByMachine(ctx, r.Principal, core.FindingFilter{TaskID: id, States: []core.FindingState{core.FindingOpen}}, p)
		}, core.MaxOpenTasks)
		if err != nil {
			return err
		}
		for _, m := range list {
			open[m.Machine.ID] = m
		}
	}
	for _, m := range page.TaskDetail.Rows {
		row := taskMachine{TaskMachine: m, Host: newHost(m.Machine.Name, "/machines/"+m.Machine.ID), Have: newVersions(m.Installed, t.Version)}
		if m.Removed {
			row.Host.Href = ""
		}
		switch m.State {
		case core.MachineProven:
			row.Words, row.Scan = "Proven", moment(r.Now, m.ProvenAt)
			if m.ScanID != "" {
				row.Href = "/scans/" + m.ScanID
			}
		case core.MachineAccepted:
			row.Verdict = string(core.FindingAccepted)
		case core.MachineGone:
			row.Words = "Gone, without a proof"
			if m.Removed {
				row.Words = "Removed from the console"
			}
		default:
			row.Verdict = worstVerdict(open[m.Machine.ID].Verdicts)
			if row.Verdict == "" {
				row.Words = "Something is left"
			}
			if at := open[m.Machine.ID].CheckedAt; !at.IsZero() {
				row.Scan = moment(r.Now, at)
			}
		}
		if !m.UncheckedSince.IsZero() {
			row.Scan, row.Late = day(r.Now, m.UncheckedSince)+", not checked since", true
		}
		row.Scan = sentence(row.Scan)
		page.First = append(page.First, row)
	}
	// What is worst comes first among the machines that are left.
	weight := func(m taskMachine) int {
		if i := slices.Index(core.ShownVerdicts(), model.Verdict(m.Verdict)); i >= 0 && m.State == core.MachineLeft {
			return i
		}
		return len(core.ShownVerdicts()) + btoi(m.State != core.MachineLeft)
	}
	slices.SortStableFunc(page.First, func(a, b taskMachine) int { return weight(a) - weight(b) })
	n := min(len(page.First), taskMachinesShown)
	page.First, page.Rest = page.First[:n], page.First[n:]
	page.Proof = num(t.Proven) + " of " + count(t.Machines, "machine", "machines") + " proven"
	page.Stack = newStack("", "Machines", 0, Slice{"d", t.Proven, "Proven by a scan"}, Slice{"t", t.Left - t.Unreached, "Not proven yet"}, Slice{"n", t.Unreached, "Not checked"}, Slice{"s", t.Accepted, "Risk accepted"}, Slice{"o", t.Gone, "Gone, without a proof"})
	if n := len(page.TaskDetail.More); n > 0 {
		page.More = plural(n, "1 more machine needs", "%s more machines need") + " this update"
		for _, m := range page.TaskDetail.More[:min(n, taskMachinesShown)] {
			page.MoreFirst = append(page.MoreFirst, m.Name)
		}
		page.MoreRest = max(0, n-taskMachinesShown)
	}
	return nil
}

func (s *Server) taskFlaws(ctx context.Context, r *Request, page *taskPage) error {
	t := page.Task
	if t.Findings == 0 {
		return nil
	}
	open := core.FindingFilter{TaskID: t.ID, States: []core.FindingState{core.FindingOpen}}
	list, err := s.opts.Services.Findings.ByDetection(ctx, r.Principal, open, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	n := num(len(list.Items))
	if list.Next != "" {
		n = "more than " + n
	}
	page.FlawsHead = "It closes " + count(t.Findings, "finding", "findings")
	if len(list.Items) > 0 {
		page.FlawsHead += " of " + n + plural(len(list.Items), " flaw", " flaws")
	}
	base := core.EncodeFindingFilter(open)
	page.FlawsHref = address("/findings", base)
	one := s.mayOpen(r.Principal, "/cve/{id}")
	for _, d := range list.Items[:min(len(list.Items), taskFlawsShown)] {
		f := taskFlaw{DetectionGroup: d, Href: address("/findings", with(base, "detection", d.DetectionID, "group", byNothing)), Exposed: d.Verdicts[model.VerdictExposed]}
		if one && strings.HasPrefix(d.DetectionID, "CVE-") {
			f.Href = "/cve/" + d.DetectionID
		}
		for _, k := range d.Verdicts {
			f.N += k
		}
		if f.Attack, err = s.attackOf(ctx, r, d.DetectionID); err != nil {
			return err
		}
		if d.KEV {
			f.Attack = core.AttackUsed
		}
		page.Flaws = append(page.Flaws, f)
	}
	if rest := len(list.Items) - len(page.Flaws); rest > 0 {
		page.FlawsMore = plural(rest, "1 more flaw", "%s more flaws")
	}
	var cves []string
	for _, d := range list.Items {
		cves = append(cves, d.DetectionID)
	}
	linked, err := s.opts.Services.OwnReports.For(ctx, r.Principal, core.LinkedTo{CVEs: cves, Products: []string{t.Package}})
	if err != nil {
		return err
	}
	page.Reports, page.From = linked.Open[:min(len(linked.Open), 3)], core.Visible(linked.From, 100)
	return nil
}

// taskSide fills the panel about the work and the form behind "Change".
func (s *Server) taskSide(ctx context.Context, r *Request, page *taskPage, q taskQuery, form *Form) error {
	t, p := page.Task, r.Principal
	place := slices.Index(core.TaskColumns(), t.State)
	if place >= 0 {
		for i, x := range []string{"To do", "In progress", "Waiting for a check", "Done, only by a scan"} {
			page.Steps = append(page.Steps, Step{Text: x, Done: i < place, Current: i == place})
		}
	}
	page.Who, _ = taskWho(t)
	page.Due = dueAt(r.Now, t.DueAt, !t.State.Open())
	for _, x := range page.TaskDetail.Teams {
		page.Teams = append(page.Teams, core.Visible(x.Name, core.MaxTeamName))
	}
	ticket := ticketOf(t.TicketURL)
	if ticket.Href != "" {
		ticket.Sub = "A link. Its state is not read"
	}
	page.Facts = []Pair{ticket, {Name: "Made by", Text: cmp.Or(core.Visible(t.CreatedBy.Public(), 100), "The console"), Sub: longDay(t.CreatedAt)}}
	page.Form = form
	if form == nil {
		page.Form = taskForm(t)
		page.OpenChange, page.OpenCancel = q.changeOpen(r, "yes"), q.changeOpen(r, "cancel")
	} else {
		page.OpenCancel = form.Get("do") == "cancel"
		page.OpenChange = !page.OpenCancel && (!form.Button || form.Error("who") != "")
		form.Stored(taskValues(t), taskShared(t))
	}
	page.Ask = !page.MayChange && t.State.Open() && !p.Roles.Has(core.RoleOperator) && t.DueAt.IsZero()
	if t.State.Open() {
		page.Calendar = ""
		if !t.DueAt.IsZero() {
			page.Calendar = "/tasks/calendar?task=" + t.ID
		}
		if t.Findings > 0 {
			page.Export = address("/findings/export", with(core.EncodeFindingFilter(core.FindingFilter{TaskID: t.ID, States: []core.FindingState{core.FindingOpen}}), "format", "csv"))
		}
	}
	page.Form.Name("who", "assignee", "who works on it")
	page.Form.Name("tdue", "due_at", "the date")
	page.Form.Name("tticket", "ticket_url", "the ticket")
	page.Form.Name("reason", "reason", "the reason")
	if !page.MayChange {
		return nil
	}
	page.Take = t.State == core.TaskToDo && (t.Assignee.User == nil || t.Assignee.User.ID != p.UserID) && p.UserID != ""
	page.Install = t.State != core.TaskWaiting
	page.Check = t.State == core.TaskWaiting || !t.NotFixedAt.IsZero()
	page.Moves = taskMoves(t.State)
	people, err := s.assignees(ctx, r)
	if err != nil {
		return err
	}
	hint := "Without one it is the earliest date of its findings"
	if !page.Operator {
		hint = "Not later than the date of the rule"
		if !t.RuleDueAt.IsZero() {
			hint += ", " + longDay(t.RuleDueAt)
		}
	}
	f := page.Form
	page.Fields = []Field{
		f.Field(Field{ID: "who", Label: "Works on it", Type: "select", Options: people}),
		f.Field(Field{ID: "tdue", Label: "Due", Type: "date", Hint: hint}),
		f.Field(Field{ID: "tticket", Label: "Ticket", Type: "url", Placeholder: "https://", MaxLength: core.MaxTicketURL}),
	}
	page.Reason = f.Field(Field{ID: "reason", Label: "Why it ends without a proof", Type: "area", Rows: 2, MaxLength: core.MaxTaskReason, Hint: "Everybody who watches the task reads it"})
	return nil
}

func (q taskQuery) changeOpen(r *Request, what string) bool {
	return r.URL.Query().Get("change") == what
}

// dueByPerson is the date that somebody has set, zero for that of the findings.
func dueByPerson(t core.Task) time.Time {
	if t.DueRule == core.DueByPerson {
		return t.DueAt
	}
	return time.Time{}
}

// assigneeValue is an assignee as a value of a list: "user ID" or "team ID".
func assigneeValue(a core.Assignee) string {
	switch {
	case a.User != nil:
		return "user " + a.User.ID
	case a.Team != nil:
		return "team " + a.Team.ID
	}
	return ""
}

func assigneeOf(value string) (core.AssigneeInput, error) {
	kind, id, _ := strings.Cut(value, " ")
	switch {
	case value == "":
		return core.AssigneeInput{}, nil
	case kind == "user" && core.ValidID(id):
		return core.AssigneeInput{UserID: id}, nil
	case kind == "team" && core.ValidID(id):
		return core.AssigneeInput{TeamID: id}, nil
	}
	return core.AssigneeInput{}, core.Invalidf("assignee", "Choose a person or a team from the list.")
}

// assignees are the people and teams that the reader can give work to. A
// contributor gives it to the own teams and to the people in them.
func (s *Server) assignees(ctx context.Context, r *Request) ([]Option, error) {
	out := []Option{{Text: "Nobody yet"}}
	if r.Principal.Roles.Has(core.RoleOperator) {
		all, err := s.opts.Services.Teams.Assignable(ctx, r.Principal)
		if err != nil {
			return nil, err
		}
		for _, x := range all.People {
			out = append(out, Option{Value: "user " + x.ID, Text: core.Visible(cmp.Or(x.DisplayName, x.Name), 60)})
		}
		for _, x := range all.Teams {
			out = append(out, Option{Value: "team " + x.ID, Text: "The team " + core.Visible(x.Name, 60)})
		}
		return out, nil
	}
	teams, err := s.opts.Services.Teams.Mine(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, t := range teams {
		for _, x := range t.Members {
			if !seen[x.ID] {
				seen[x.ID] = true
				out = append(out, Option{Value: "user " + x.ID, Text: core.Visible(cmp.Or(x.DisplayName, x.Name), 60)})
			}
		}
	}
	for _, t := range teams {
		out = append(out, Option{Value: "team " + t.ID, Text: "The team " + core.Visible(t.Name, 60)})
	}
	return out, nil
}

// maxTaskEvents is how many changes of a task its page reads.
const maxTaskEvents = 400

// taskHistory writes the changes of a task for people. What one scan has proven
// on many machines is one change.
func (s *Server) taskHistory(ctx context.Context, r *Request, id string) ([]TalkEntry, error) {
	events, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.TaskEvent], error) {
		return s.opts.Services.Tasks.History(ctx, r.Principal, id, page)
	}, maxTaskEvents)
	if err != nil {
		return nil, err
	}
	var out []TalkEntry
	for i := 0; i < len(events); {
		n := i + 1
		for n < len(events) && events[n].Kind == events[i].Kind && events[n].ScanID != "" && events[n].ScanID == events[i].ScanID {
			n++
		}
		out = append(out, taskEvent(r.Now, events[i:n]))
		i = n
	}
	return out, nil
}

// taskEvent writes changes of one kind that one scan or one person has made.
func taskEvent(now time.Time, list []core.TaskEvent) TalkEntry {
	e := list[0]
	out := TalkEntry{At: e.At, Icon: "work", Who: core.Visible(e.By.Public(), 100)}
	if e.ScanID != "" {
		out.Who, out.Href = "a scan", "/scans/"+e.ScanID
	}
	var refs []core.MachineRef
	for _, x := range list {
		if x.Machine != nil {
			refs = append(refs, *x.Machine)
		}
	}
	names := machineNames(refs[:min(len(refs), 3)], len(refs))
	state := func(s string) string { return core.TaskStateLabel(core.TaskState(s)) }
	switch e.Kind {
	case core.TaskCreated:
		out.Icon, out.What = "plus", "Made the task for "+count(e.N, "machine", "machines")
		if e.N == 0 {
			out.What = "Made the task"
		}
		if e.To != "" {
			out.What += " and gave it to " + core.Visible(e.To, 100)
		}
	case core.TaskMoved:
		out.Icon, out.What = "work", state(e.From)+" is now "+state(e.To)
		if e.To == string(core.TaskWaiting) {
			out.Icon, out.What = "check", "Reported as installed. A scan has to prove it"
		}
	case core.TaskAssigned:
		if out.Icon, out.What = "user", "Gave it to "+core.Visible(e.To, 100); e.To == "" {
			out.What = "Nobody works on it now"
		}
	case core.TaskDated:
		if out.Icon, out.What = "calendar", "The date is "+longDate(e.To); e.To == "" {
			out.What = "The date is that of the findings again"
		}
	case core.TaskTicket:
		if out.Icon, out.What = "link", "Added the ticket"; e.To == "" {
			out.What = "Took the ticket out"
		} else if e.From != "" {
			out.What = "Changed the ticket"
		}
	case core.TaskGrew:
		out.Icon, out.What = "plus", "Added "+count(e.N, "machine", "machines")
	case core.TaskJoined:
		out.Icon, out.What = "findings", plural(max(1, e.N), "A new finding", "%s new findings")+" of the same update joined"
	case core.TaskProved:
		out.Icon, out.Tone, out.What = "v-resolved", "d", "Proven on "+names
	case core.TaskBack:
		out.Icon, out.Tone, out.What = "v-exposed", "x", "The flaw is back on "+names
	case core.TaskNotFixed:
		out.Icon, out.Tone, out.What = "alert", "u", "Still found on "+plural(max(1, e.N), "1 machine", "%s machines")+". The task is back in To do"
	case core.TaskEnded:
		switch core.TaskState(e.To) {
		case core.TaskDone:
			out.Icon, out.Tone, out.What = "v-resolved", "d", state(e.From)+" is now Done"
			if e.From == "" {
				out.What = "Done"
			}
		case core.TaskCancelled:
			out.Icon, out.What, out.Sub = "close", "Cancelled the task", core.Visible(e.Reason, core.MaxTaskReason)
		default:
			out.Icon, out.What = "question", state(e.To)
		}
	default:
		out.What = "Changed the task"
	}
	return out
}

// longDate writes a stored day: 2027-01-02 is 2 January 2027.
func longDate(s string) string {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return core.Visible(s, 40)
	}
	return longDay(t)
}

// taskChange moves, takes, gives away, dates or cancels a task.
func (s *Server) taskChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	d, err := s.opts.Services.Tasks.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if asked := taskAsked(form, d.Task, r.Principal); asked != nil {
		asked.Lead = "The task was not changed."
		return s.taskRender(w, r, http.StatusConflict, id, asked)
	}
	in, f, err := taskChangeOf(form)
	if err == nil && in.DueAt != nil && isoDate(dueByPerson(d.Task)) == isoDate(*in.DueAt) {
		// The form shows the date that a person has set, and nothing for that of the
		// findings. What nobody has touched is no change.
		in.DueAt = nil
	}
	if err == nil {
		_, err = s.opts.Services.Tasks.Change(r.Context(), r.Principal, id, in)
	}
	// The policy allows a contributor no later date. That is a problem of the
	// field and not of the page.
	if e := core.AsError(err); e != nil && e.Code == core.CodeForbidden && e.Field != "" {
		err = core.Invalidf(e.Field, "%s", e.Message)
	}
	if form.Refuse(err) {
		form.Lead = "The task was not changed."
		return s.taskRender(w, r, http.StatusBadRequest, id, form)
	}
	if err != nil {
		return err
	}
	to := "/tasks/" + id
	if next := SafeNext(form.Get("next")); next != "/" {
		to = next
	}
	return s.Done(w, r, to, f)
}

// taskValues are what people can change about a task, as the form and the buttons have it.
func taskValues(t core.Task) url.Values {
	return url.Values{"state": {string(t.State)}, "who": {assigneeValue(t.Assignee)}, "tdue": {isoDate(dueByPerson(t))}, "tticket": {t.TicketURL}}
}

func taskShared(t core.Task) []Shared {
	return []Shared{{Key: "state", Words: "where the task stands", Now: core.TaskStateLabel(t.State)}, {Key: "who", Words: "who works on it", Now: cmp.Or(core.Visible(t.Assignee.Label(), 80), "nobody")},
		{Key: "tdue", Words: "the date"}, {Key: "tticket", Words: "the ticket"}}
}

func taskForm(t core.Task) *Form { return NewForm(taskValues(t)).Stored(taskValues(t), taskShared(t)) }

// taskAsked returns the form that asks again when somebody else has changed the same
// thing since the page was made, nil when nobody has.
func taskAsked(form *Form, t core.Task, p core.Principal) *Form {
	stored, shared := taskValues(t), taskShared(t)
	if form.Is("do", "change") {
		if form.Rebase(stored, shared[1:]) {
			return nil
		}
		return form
	}
	// A button changes the state, and "Take it" the person too. Everything else stays.
	asked := NewForm(taskValues(t))
	asked.Button = true
	asked.Values.Set(seenField, form.Values.Get(seenField))
	asked.Values.Set("do", form.Get("do"))
	asked.Values.Set("reason", form.Values.Get("reason"))
	switch to := form.Get("state"); {
	case to != "":
		asked.Values.Set("state", to)
	case form.Is("do", "take"):
		asked.Values.Set("state", string(core.TaskInProgress))
		asked.Values.Set("who", "user "+p.UserID)
	case form.Is("do", "installed"):
		asked.Values.Set("state", string(core.TaskWaiting))
	case form.Is("do", "cancel"):
		asked.Values.Set("state", string(core.TaskCancelled))
	}
	if asked.Rebase(stored, shared) {
		return nil
	}
	return asked
}

// taskChangeOf reads what a button or the form asks for, with the words of the
// answer.
func taskChangeOf(form *Form) (core.TaskChange, Flash, error) {
	var in core.TaskChange
	state := func(x core.TaskState) core.TaskChange { return core.TaskChange{State: &x} }
	if to := core.TaskState(form.Get("state")); to != "" {
		in = state(to)
		if to == core.TaskWaiting {
			return in, Flash{Lead: "The task waits for a check.", Text: "It is done when a scan has proven it on every machine."}, nil
		}
		return in, Flash{Lead: "The task is in " + core.TaskStateLabel(to) + " now."}, nil
	}
	switch form.Get("do") {
	case "take":
		in = state(core.TaskInProgress)
		in.Take = true
		return in, Flash{Lead: "The task is yours.", Text: "It stands under In progress and under For me."}, nil
	case "installed":
		return state(core.TaskWaiting), Flash{Lead: "The task waits for a check.", Text: "It is done when a scan has proven it on every machine."}, nil
	case "cancel":
		in = state(core.TaskCancelled)
		in.Reason = form.Get("reason")
		return in, Flash{Lead: "The task is cancelled.", Text: "Its findings stay open."}, nil
	case "change":
	default: // nothing that this page can send, and an empty form would take everything out
		return in, Flash{}, core.Invalidf("do", "Choose what should happen with the task.")
	}
	var problems core.Problems
	to, err := assigneeOf(form.Get("who"))
	if err != nil {
		problems.Addf("assignee", "%s", core.AsError(err).Message)
	}
	due := form.DateEnd("tdue", &problems, "due_at")
	ticket := form.Get("tticket")
	in.Assignee, in.DueAt, in.TicketURL = &to, &due, &ticket
	return in, Flash{Lead: "The task is changed."}, problems.Err()
}

// taskGrow takes in machines that need the same update.
func (s *Server) taskGrow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	list := form.Values["machine"]
	if len(list) == 0 {
		return s.Done(w, r, "/tasks/"+id+"#more", Flash{Stop: true, Lead: "No machine was added.", Text: "Tick the machines that you mean."})
	}
	d, err := s.opts.Services.Tasks.AddMachines(r.Context(), r.Principal, id, list)
	if e := core.AsError(err); e != nil && e.Code == core.CodeInvalid {
		return s.Done(w, r, "/tasks/"+id+"#more", Flash{Stop: true, Lead: "No machine was added.", Text: e.Message})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/tasks/"+id, Flash{Lead: count(len(list), "machine is", "machines are") + " in the task now.", Text: "It has " + count(d.Task.Machines, "machine", "machines") + "."})
}

// taskCheck scans the machines that nothing has proven yet.
func (s *Server) taskCheck(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	to := "/tasks/" + id
	if next := SafeNext(form.Get("next")); next != "/" {
		to = next
	}
	scan, err := s.opts.Services.Tasks.CheckAgain(r.Context(), r.Principal, id)
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict {
		return s.Done(w, r, to, Flash{Stop: true, Lead: "No scan was started.", Text: e.Message})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, to, Flash{Begun: true, Lead: scanBegun(scan), Text: "The task shows what it has read when it is done. This page does not follow it.", Href: "/scans/" + scan.ID, Link: "Open the scan"})
}
