package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// From updates to tasks. A list of updates or of findings, or a link with a
// filter, says what somebody wants to get done. This page says which tasks that
// makes, and makes nothing before the button is pressed.

// taskPick is what the tasks are made from: updates by their keys, a filter of
// findings, or single findings.
type taskPick struct {
	Keys    []string
	Query   string
	IDs     []string
	Setting bool
}

func (p taskPick) empty() bool { return len(p.Keys) == 0 && p.Query == "" && len(p.IDs) == 0 }

// maxTaskKeys is how many updates one page plans. More than MaxNewTasks tasks
// cannot be made at once anyway.
const maxTaskKeys = core.MaxNewTasks

// updatesOffered is how many updates the page offers when nothing was chosen.
const updatesOffered = 25

// readTaskPick reads what was chosen, from an address or from a form.
func (s *Server) readTaskPick(ctx context.Context, r *Request, v url.Values) (taskPick, error) {
	p := taskPick{Keys: slices.Compact(slices.Sorted(slices.Values(v["fix"]))), Query: v.Get("query"), Setting: v.Get("setting") != ""}
	for _, k := range p.Keys {
		if _, err := core.ParseFixKey(k); err != nil {
			return p, core.Invalidf("fix", "One of the updates cannot be read. Go back and choose again.")
		}
	}
	if len(p.Keys) > maxTaskKeys {
		return p, core.Conflictf("These are %s updates. At most %d can become tasks in one step. Go back and choose fewer.", num(len(p.Keys)), maxTaskKeys)
	}
	if len(p.Keys) > 0 {
		return p, nil
	}
	// The selection of a list of findings: single ones, closed groups or a filter.
	sel, err := s.chosenFindings(ctx, r, NewForm(url.Values{"query": {p.Query}, "finding": v["finding"], "group": v["group"], "list": {v.Get("list")}}))
	if err != nil {
		return p, err
	}
	p.IDs, p.Query = sel.IDs, ""
	if sel.Filter != nil {
		p.Query = core.EncodeFindingFilter(*sel.Filter).Encode()
	}
	return p, nil
}

// hidden are the fields that carry the choice along.
func (p taskPick) hidden() []Hidden {
	var out []Hidden
	for _, k := range p.Keys {
		out = append(out, Hidden{"fix", k})
	}
	for _, id := range p.IDs {
		out = append(out, Hidden{"finding", id})
	}
	if p.Query != "" {
		out = append(out, Hidden{"query", p.Query})
	}
	if p.Setting {
		out = append(out, Hidden{"setting", "1"})
	}
	return out
}

var onlyOpen = []core.FindingState{core.FindingOpen}

// filters are the findings of the choice, one filter for each update. Single
// findings have none.
func (p taskPick) filters() ([]core.FindingFilter, error) {
	var out []core.FindingFilter
	for _, k := range p.Keys {
		out = append(out, core.FindingFilter{FixKey: k, States: onlyOpen})
	}
	if p.Query != "" {
		q, err := url.ParseQuery(p.Query)
		if err != nil {
			return nil, core.Invalidf("query", "The filter cannot be read.")
		}
		f, err := core.ParseFindingFilter(q, core.PageParameters()...)
		if err != nil {
			return nil, err
		}
		f.States = onlyOpen
		out = append(out, f)
	}
	return out, nil
}

// planned is one task that would be made, with the findings that it is made of.
type planned struct {
	core.PlannedTask
	sel core.FindingSelection
}

// what names the update or the setting of a task, whatever its machines are.
func (p planned) what() string {
	return cmp.Or(p.Task.FixKey, p.Task.DetectionID)
}

func (p planned) value() string { return p.what() + " " + p.Owner }

// plan asks what the choice would make. The numbers of what is left out are added
// up.
func (s *Server) planTasks(ctx context.Context, r *Request, pick taskPick, split core.TaskSplit) ([]planned, core.TaskPlan, error) {
	var out []planned
	var sum core.TaskPlan
	filters, err := pick.filters()
	if err != nil {
		return nil, sum, err
	}
	sels := []core.FindingSelection{}
	for i := range filters {
		sels = append(sels, core.FindingSelection{Filter: &filters[i]})
	}
	if len(pick.IDs) > 0 {
		sels = append(sels, core.FindingSelection{IDs: pick.IDs})
	}
	var single []core.Finding
	for _, sel := range sels {
		x, err := s.opts.Services.Tasks.Plan(ctx, r.Principal, core.NewTasks{Selection: sel, Split: split, Setting: pick.Setting})
		if err != nil {
			return nil, sum, err
		}
		sum.InTasks, sum.NoUpdate, sum.Closed = sum.InTasks+x.InTasks, sum.NoUpdate+x.NoUpdate, sum.Closed+x.Closed
		if sel.Filter == nil && len(x.Tasks) > 0 {
			if single, err = everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Finding], error) {
				return s.opts.Services.Findings.Selected(ctx, r.Principal, sel, page)
			}, core.MaxSelection); err != nil {
				return nil, sum, err
			}
		}
		for _, t := range x.Tasks {
			p := planned{PlannedTask: t}
			if sel.Filter != nil {
				f := *sel.Filter
				if pick.Setting {
					f.DetectionID = t.Task.DetectionID
				} else {
					f.FixKey = t.Task.FixKey
				}
				if split == core.SplitOwner {
					if f.Owners, f.NoOwner = []string{t.Owner}, false; t.Owner == "" {
						f.Owners, f.NoOwner = nil, true
					}
				}
				p.sel = core.FindingSelection{Filter: &f}
			} else {
				for _, f := range single {
					same := f.Fix.Key() == t.Task.FixKey
					if pick.Setting {
						same = f.DetectionID == t.Task.DetectionID
					}
					if same && (split != core.SplitOwner || strings.EqualFold(f.Owner, t.Owner)) {
						p.sel.IDs = append(p.sel.IDs, f.ID)
					}
				}
			}
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, func(a, b planned) int { return btoi(b.Task.KEV) - btoi(a.Task.KEV) })
	return out, sum, nil
}

// taskNewPage is the data of pages/task-new.html.
type taskNewPage struct {
	Title, Sub string
	Form       *Form
	Pick       []Hidden
	Split      []Choice
	Owners     bool // each task has the machines of one owner
	Rows       []taskNewRow
	// There are the open tasks that have a part of it already.
	There []taskRow
	Left  []string
	// Updates are offered when nothing was chosen.
	Updates []taskUpdate
	Shown   string
	Empty   *Empty
	Back    string
}

func (taskNewPage) Place() string { return "/tasks" }

type taskNewRow struct {
	ID, Value, Title, Sub string
	Version               Version
	Owner                 string
	Closes                int
	Due                   Due
	On                    bool
	Attacks               core.Attack
	Who                   Field
}

// taskUpdate is an update that tasks can be made from.
type taskUpdate struct {
	core.FixGroup
	System string
	Due    Due
	On     bool
	Task   *taskRow
	Tasks  int
	Owners ownersText
}

func (s *Server) taskNew(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	pick, err := s.readTaskPick(r.Context(), r, q)
	if err != nil {
		return err
	}
	if pick.empty() {
		return s.taskUpdates(w, r)
	}
	return s.taskPlan(w, r, http.StatusOK, NewForm(url.Values{"split": {cmp.Or(q.Get("split"), "owner")}}), pick)
}

// taskUpdates offers the updates that ask for a task first.
func (s *Server) taskUpdates(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	list, err := services.Findings.Fixes(ctx, p, ofUpdates(core.FindingFilter{States: onlyOpen}), core.Page{Limit: updatesOffered})
	if err != nil {
		return err
	}
	page := taskNewPage{Title: "Make tasks", Sub: "Choose the updates that somebody should install. Nothing is made yet: the next page says what comes out.", Back: "/tasks", Form: NewForm(nil)}
	if len(list.Items) == 0 {
		page.Sub = ""
		page.Empty = &Empty{Icon: "fixes", Head: "There is no update to install", Text: "A task is made from an update that closes open findings, and there is none now. What no update closes stands below the fixes.", Actions: []Button{{Href: "/fixes", Text: "Fixes", Main: true}}}
		return s.Render(w, r, http.StatusOK, "task-new", page.Title, page)
	}
	open, err := everything(ctx, func(ctx context.Context, x core.Page) (core.List[core.Task], error) {
		return services.Tasks.List(ctx, p, core.TaskFilter{States: openTasks}, core.SortTaskUrgency, x)
	}, core.MaxOpenTasks)
	if err != nil {
		return err
	}
	for _, g := range list.Items {
		u := taskUpdate{FixGroup: g, System: core.FixSystem(g.Fix), Due: dueAt(r.Now, g.DueAt, true), Owners: newOwners(g.Owners)}
		for _, t := range open {
			if t.FixKey == g.Key && t.Kind == core.TaskUpdate {
				if u.Tasks++; u.Task == nil {
					row := taskOf(r.Now, t, taskPeople{}, nil)
					u.Task = &row
				}
			}
		}
		page.Updates = append(page.Updates, u)
	}
	page.Shown = count(len(list.Items), "update", "updates")
	if list.Next != "" {
		page.Shown = "The " + num(len(list.Items)) + " most urgent updates"
	}
	return s.Render(w, r, http.StatusOK, "task-new", page.Title, page)
}

// taskPlan is the page between the choice and the tasks.
func (s *Server) taskPlan(w http.ResponseWriter, r *Request, status int, form *Form, pick taskPick) error {
	ctx := r.Context()
	split := core.TaskSplit(form.Get("split"))
	if split == "none" {
		split = core.SplitNot
	}
	list, sum, err := s.planTasks(ctx, r, pick, split)
	if err != nil {
		return err
	}
	page := taskNewPage{Form: form, Pick: pick.hidden(), Owners: split == core.SplitOwner, Back: "/tasks"}
	if len(pick.Keys) > 0 {
		page.Back = "/fixes"
	}
	page.Split = []Choice{
		{Name: "split", Value: "owner", Head: "One task for each update and team", Text: "Each team sees only its own machines", On: split == core.SplitOwner},
		{Name: "split", Value: "none", Head: "One task for each update", Text: "Several teams share a task", On: split == core.SplitNot},
	}
	if pick.Setting {
		page.Split[0].Head, page.Split[1].Head = "One task for each team", "One task for all of them"
	}
	people, err := s.assignees(ctx, r)
	if err != nil {
		return err
	}
	// After a refusal the page has what was ticked and chosen.
	again := form.Values.Has("made") && form.Get("do") != "plan"
	more := max(0, len(list)-core.MaxNewTasks)
	for i, p := range list[:len(list)-more] {
		t := p.Task
		row := taskNewRow{ID: "t" + itoa(i), Value: p.value(), Title: core.Visible(t.Title, 300), Sub: core.Visible(t.System, 60), Owner: p.Owner, Closes: t.Findings, Due: dueAt(r.Now, t.DueAt, false), Attacks: t.Attacks, On: !again || form.Is("task", p.value())}
		who := "who " + p.value()
		form.Set(who, assigneeValue(t.Assignee))
		row.Who = form.Field(Field{ID: row.ID + "-who", Name: who, Type: "select", InputClass: "auto", Label: "Who works on it", Options: slices.Clone(people)})
		page.Rows = append(page.Rows, row)
	}
	if err := s.tasksThere(ctx, r, pick, &page); err != nil {
		return err
	}
	page.Left = planLeaves(sum, len(page.There) > 0, more)
	n := len(page.Rows)
	from := ""
	switch {
	case len(pick.Keys) > 0:
		from = "From " + count(len(pick.Keys), "update", "updates") + " that you chose."
	case len(pick.IDs) > 0:
		from = "From " + count(len(pick.IDs), "finding", "findings") + " that you chose."
	default:
		from = "From the findings of your filter."
	}
	page.Title, page.Sub = sentence(countWord(n))+plural(n, " task will be made", " tasks will be made"), from+" What an open task has already is left out."
	if n == 0 {
		page.Title = "No task will be made"
		page.Empty = &Empty{Icon: "work", Head: "There is nothing to make", Text: "Every machine that needs one of these updates is in an open task, or no update ends the findings.", Actions: []Button{{Href: "/tasks", Text: "Open the board", Main: true}, {Href: page.Back, Text: "Go back"}}}
		if len(page.There) == 0 && sum.InTasks == 0 {
			page.Empty.Text = "No update ends the findings that you chose, or they are closed by now."
		}
	}
	return s.Render(w, r, status, "task-new", titleOf(form, page.Title), page)
}

// tasksThere finds the open tasks for the same updates.
func (s *Server) tasksThere(ctx context.Context, r *Request, pick taskPick, page *taskNewPage) error {
	keys := pick.Keys
	if len(keys) == 0 {
		filters, err := pick.filters()
		if err != nil {
			return err
		}
		for _, f := range filters {
			if f.FixKey != "" {
				keys = append(keys, f.FixKey)
			}
		}
	}
	if len(keys) == 0 {
		return nil
	}
	open, err := everything(ctx, func(ctx context.Context, x core.Page) (core.List[core.Task], error) {
		return s.opts.Services.Tasks.List(ctx, r.Principal, core.TaskFilter{States: openTasks}, core.SortTaskUrgency, x)
	}, core.MaxOpenTasks)
	if err != nil {
		return err
	}
	for _, t := range open {
		if t.Kind == core.TaskUpdate && slices.Contains(keys, t.FixKey) {
			page.There = append(page.There, taskOf(r.Now, t, taskPeople{}, nil))
		}
	}
	return nil
}

// planLeaves says what the tasks leave out, and why.
func planLeaves(x core.TaskPlan, there bool, more int) []string {
	var out []string
	if x.InTasks > 0 && !there {
		out = append(out, plural(x.InTasks, "One machine is in an open task for its update already.", "%s times a machine is in an open task for its update already."))
	}
	if x.NoUpdate > 0 {
		out = append(out, plural(x.NoUpdate, "1 finding has no update that ends it, so no task has it.", "%s findings have no update that ends them, so no task has them."))
	}
	if x.Closed > 0 {
		out = append(out, plural(x.Closed, "1 finding is closed, or its risk is accepted.", "%s findings are closed, or their risk is accepted."))
	}
	if more > 0 {
		out = append(out, "At most "+num(core.MaxNewTasks)+" tasks can be made in one step. "+num(more)+" more follow when these are made and you come back.")
	}
	return out
}

// countWord writes a number up to twelve as a word, for the beginning of a
// sentence (design/README.md section 6).
func countWord(n int) string {
	words := []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"}
	if n >= 0 && n < len(words) {
		return words[n]
	}
	return num(n)
}

// taskMake makes the tasks that are ticked. With do=plan it shows the page that
// says what will be made, for a selection that a list sends.
func (s *Server) taskMake(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	pick, err := s.readTaskPick(ctx, r, form.Values)
	if err != nil {
		return err
	}
	if pick.empty() {
		to := SafeNext(cmp.Or(form.Get("from"), "/tasks/new"))
		return s.Done(w, r, to, Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the updates that you mean, then make the tasks."})
	}
	form.Set("split", "owner")
	if form.Get("do") == "plan" {
		return s.taskPlan(w, r, http.StatusOK, form, pick)
	}
	split := core.TaskSplit(form.Get("split"))
	if split == "none" {
		split = core.SplitNot
	}
	list, _, err := s.planTasks(ctx, r, pick, split)
	if err != nil {
		return err
	}
	var chosen []planned
	for _, p := range list {
		if form.Is("task", p.value()) {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) == 0 {
		form.Lead = "No task was made."
		form.Refuse(core.Invalidf("", "Tick at least one of them."))
		return s.taskPlan(w, r, http.StatusBadRequest, form, pick)
	}
	var made []core.Task
	for _, p := range chosen {
		to, err := assigneeOf(form.Get("who " + p.value()))
		if err == nil {
			var out []core.Task
			out, err = s.opts.Services.Tasks.Create(ctx, r.Principal, core.NewTasks{Selection: p.sel, Setting: pick.Setting, Assignee: to})
			made = append(made, out...)
		}
		if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
			// What was made before stays, and the page says so.
			form.Lead = "The task \"" + core.Visible(p.Task.Title, 200) + "\" was not made."
			if len(made) > 0 {
				form.Lead += " " + plural(len(made), "1 was made before it.", "%s were made before it.")
			}
			form.Refuse(core.Invalidf("", "%s", e.Message))
			return s.taskPlan(w, r, http.StatusBadRequest, form, pick)
		}
		if err != nil {
			return err
		}
	}
	f := Flash{Lead: sentence(countWord(len(made))) + plural(len(made), " task is", " tasks are") + " made.", Text: "Who got one sees it under For me."}
	if len(made) == 1 {
		return s.Done(w, r, "/tasks/"+made[0].ID, Flash{Lead: "The task is made.", Text: "A scan sets it to Done."})
	}
	return s.Done(w, r, "/tasks", f)
}
