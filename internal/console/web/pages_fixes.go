package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The updates: which one closes how many findings, on which machines, and the
// command for it. Below them stands what no update closes.

// fixRow is one update in the list.
type fixRow struct {
	core.FixGroup
	Href   string
	System string
	Due    Due
	Owners ownersText
	// On are the machines, in the list of one owner.
	On string
	// Tasks are the open tasks of the update, Who has the first one.
	Task  *core.Task
	Who   string
	Tasks int
}

// Restarts is what has to start again, in the words of the list.
func (r fixRow) Restarts() restartText { return restartOf(r.FixGroup.Restart) }

// restartText is what has to start again before an update counts. Quiet is for what
// nobody has looked at.
type restartText struct {
	Text, Sub string
	Quiet     bool
}

// restartOf puts it into a cell. "None" is not among the words: a scan sees the
// programs that a detection asks for, and never that nothing uses a package.
func restartOf(r *core.Restart) restartText {
	switch {
	case r == nil:
		return restartText{}
	case r.Kind == core.RestartMachine:
		return restartText{Text: "Machine"}
	case r.Kind == core.RestartService:
		names := r.Names()
		out := restartText{Text: core.Visible(someOf(names, 2), 80)}
		if len(names) == 1 && len(r.Programs) == 1 {
			out.Sub = core.Visible(r.Programs[0].Unit, 80)
		}
		return out
	}
	return restartText{Text: "Not known", Quiet: true}
}

// Sub is the line below the update: its system and who needs it.
func (r fixRow) Sub() string {
	if r.On != "" {
		return r.System + ", on " + r.On
	}
	return strings.TrimPrefix(r.System+", "+someOf(ownersOf(r.FixGroup.Owners), 2), ", ")
}

// unfixedRow is one group of findings that no update ends.
type unfixedRow struct {
	core.UnfixedPart
	On       string // the system, or the web address
	Href     string
	Next     string
	NeedsSSH bool
}

// unfixedTable is a table of them below the updates.
type unfixedTable struct {
	Head, Text string
	Rows       []unfixedRow
	More       bool
}

// settingRow is a setting that ends an exposure.
type settingRow struct {
	core.SettingFix
	Href string
}

// fixesPage is the data of pages/fixes.html.
type fixesPage struct {
	Title, Lede string
	Report      string
	Saved       []SavedLink
	Filters     FilterForm
	Updates     string
	Export      Export
	// Versions is set when findings by version have a column, OneOwner when the
	// list is the work of one team.
	Versions, OneOwner bool
	Rows               []fixRow
	Pager              Pager
	Bulk               *Bulk
	List, From         string
	Unfixed            []unfixedTable
	Settings           []settingRow
	Empty              *Empty
	Nothing            bool
	Operator           bool
	// Tasks is set when tasks can be made from here.
	Tasks bool
}

func (fixesPage) Place() string { return "/fixes" }

// readFixQuery reads the query of the list of updates. It is that of a list of
// findings, and without a state only what is open counts.
func readFixQuery(q url.Values) (findingQuery, error) {
	out, err := readFindingQuery(q)
	if err != nil {
		return out, err
	}
	if len(q["state"]) == 0 {
		out.filter.States = []core.FindingState{core.FindingOpen}
	}
	out.path = "/fixes"
	return out, nil
}

// ofUpdates narrows a filter to findings that an update ends.
func ofUpdates(f core.FindingFilter) core.FindingFilter {
	f.FixKinds = []core.FixKind{core.FixUpdate}
	return f
}

func (s *Server) fixList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, findingShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readFixQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := fixesPage{Title: "Fixes", Report: "/reports/new?type=remediation", Operator: p.Roles.Has(core.RoleOperator), List: q.encoded().Encode(), From: address("/fixes", q.url), Tasks: s.mayOpen(p, "/tasks/new")}
	saved, err := services.SavedFilters.Counts(ctx, p, core.FilterFixes)
	if err != nil {
		return err
	}
	page.Saved = savedLinks(saved)
	all, err := services.Findings.Total(ctx, p, q.filter)
	if err != nil {
		return err
	}
	if all.N == 0 {
		if page.Empty, err = s.nothingScanned(ctx, r); err != nil {
			return err
		}
		if page.Empty != nil {
			page.Nothing, page.Saved = true, nil
			return s.Render(w, r, http.StatusOK, "fixes", page.Title, page)
		}
	}
	if len(q.filter.Owners) == 1 && !q.filter.NoOwner {
		page.OneOwner, page.Title = true, "Fixes for "+core.Visible(q.filter.Owners[0], 100)
	} else if q.filter.NoOwner && len(q.filter.Owners) == 0 {
		page.OneOwner, page.Title = true, "Fixes without an owner"
	}
	if page.Filters, err = s.fixFilters(ctx, r, q); err != nil {
		return err
	}
	if all.N == 0 {
		if page.Empty, err = s.noMatch(ctx, r, q); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "fixes", page.Title, page)
	}
	if err := s.fixRows(ctx, r, q, all, &page); err != nil {
		return err
	}
	if r.URL.Query().Get("cursor") == "" {
		if err := s.withoutUpdate(ctx, r, q, &page); err != nil {
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "fixes", page.Title, page)
}

// fixRows reads the updates and the numbers above them.
func (s *Server) fixRows(ctx context.Context, r *Request, q findingQuery, all core.FindingTotal, page *fixesPage) error {
	findings, p := s.opts.Services.Findings, r.Principal
	updates := ofUpdates(q.filter)
	list, err := findings.Fixes(ctx, p, updates, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	closes, err := findings.Total(ctx, p, updates)
	if err != nil {
		return err
	}
	tasks, err := s.tasksOfFixes(ctx, p)
	if err != nil {
		return err
	}
	late, used := 0, 0
	for _, g := range list.Items {
		row := fixRow{FixGroup: g, Href: address("/fixes/"+g.Key, q.url), System: core.FixSystem(g.Fix), Due: dueAt(r.Now, g.DueAt, true), Owners: newOwners(g.Owners)}
		if of := tasks[g.Key]; len(of) > 0 {
			row.Task, row.Tasks, row.Who = &of[0], len(of), core.Visible(of[0].Assignee.Label(), 80)
		}
		used += btoi(g.KEV)
		if page.OneOwner {
			row.On = machineNames(g.Names, g.Machines)
		}
		late += btoi(!g.DueAt.IsZero() && !g.DueAt.After(r.Now))
		page.Versions = page.Versions || g.ByVersion > 0
		page.Rows = append(page.Rows, row)
	}
	first := r.URL.Query().Get("cursor") == ""
	n := len(list.Items)
	page.Updates = count(n, "update", "updates")
	if !first || list.Next != "" {
		page.Updates = "More than " + count(core.MaxPageSize, "update", "updates")
	}
	page.Pager = newPager(r, n, list.Next, "")
	if first && list.Next == "" {
		page.Pager.Of = num(n)
	}
	number := func(t core.FindingTotal, one, many string) string {
		if t.More {
			return "more than " + count(t.N, one, many)
		}
		return count(t.N, one, many)
	}
	if n > 0 {
		verb := " close "
		if first && list.Next == "" && n == 1 {
			verb = " closes "
		}
		if page.OneOwner && first && list.Next == "" {
			on, err := findings.ByMachine(ctx, p, updates, core.Page{Limit: core.MaxPageSize})
			if err != nil {
				return err
			}
			machines := count(len(on.Items), "machine", "machines")
			if on.Next != "" {
				machines = "more than " + machines
			}
			page.Lede = page.Updates + verb + number(closes, "finding", "findings") + " on " + machines + ". "
			if late > 0 {
				page.Lede += plural(late, "1 is late. ", "%s are late. ")
			}
			page.Lede += "Install them the way you always do. The next scan sees it, or check again at once."
		} else {
			page.Lede = page.Updates + verb + num(closes.N) + " of " + number(all, "open finding", "open findings") + "."
			if closes.More {
				page.Lede = page.Updates + verb + number(closes, "open finding", "open findings") + "."
			}
			if len(page.Filters.Tokens) > 0 {
				page.Lede = strings.TrimSuffix(page.Lede, ".") + " that match the filter."
			}
			if used > 0 && first {
				page.Lede += " " + sentence(word(used)) + " of them " + plural(used, "closes", "close") + " what attackers use."
			}
		}
	} else {
		page.Lede = "No update closes any of the " + number(all, "open finding", "open findings") + "."
	}
	if page.OneOwner && len(q.filter.Owners) == 1 {
		page.Report += "&owner=" + url.QueryEscape(q.filter.Owners[0])
	}
	export := func(format string) string { return address("/fixes/export", with(q.url, "format", format)) }
	page.Export = Export{What: page.Updates, Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if page.Operator {
		page.Bulk = &Bulk{Many: "updates", Actions: []Option{{Value: "work", Text: "Report as installed", Icon: "check"}, {Value: "again", Text: "Check these machines again", Icon: "again"}}, More: []Option{{Value: "owner", Text: "Set owner"}, {Value: "due", Text: "Set due date"}}}
		if page.Tasks {
			page.Bulk.Actions = append([]Option{{Value: "task", Text: "Make tasks", Icon: "plus", To: "/tasks/new"}}, page.Bulk.Actions...)
		}
	}
	return nil
}

// tasksOfFixes are the open tasks by the key of their update, the most urgent
// first.
func (s *Server) tasksOfFixes(ctx context.Context, p core.Principal) (map[string][]core.Task, error) {
	open := core.TaskFilter{States: []core.TaskState{core.TaskToDo, core.TaskInProgress, core.TaskWaiting}}
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Task], error) {
		return s.opts.Services.Tasks.List(ctx, p, open, core.SortTaskUrgency, page)
	}, core.MaxOpenTasks)
	if err != nil {
		return nil, err
	}
	out := map[string][]core.Task{}
	for _, t := range list {
		if t.FixKey != "" {
			out[t.FixKey] = append(out[t.FixKey], t)
		}
	}
	return out, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// machineNames is "bastion-01, bastion-02 and 4 more".
func machineNames(list []core.MachineRef, n int) string {
	var out []string
	for _, m := range list {
		name, _, _ := strings.Cut(m.Name, ".")
		out = append(out, core.Visible(name, 60))
	}
	text := strings.Join(out, ", ")
	if rest := n - len(out); rest > 0 && text != "" {
		text += " and " + num(rest) + " more"
	}
	return text
}

// withoutUpdate fills the tables below the updates.
func (s *Server) withoutUpdate(ctx context.Context, r *Request, q findingQuery, page *fixesPage) error {
	rest, err := s.opts.Services.Findings.WithoutUpdate(ctx, r.Principal, q.filter)
	if err != nil {
		return err
	}
	base := core.EncodeFindingFilter(q.filter)
	groups := map[bool]*unfixedTable{false: {}, true: {}}
	sums := map[bool]int{}
	for _, u := range rest.Groups {
		needs := u.Why == core.UnfixedSubscription
		row := unfixedRow{UnfixedPart: u, On: core.Visible(u.System, 80)}
		if u.Why == core.UnfixedBanner {
			if row.On = plural(u.Machines, "a web address", "%s web addresses"); u.Machine != nil {
				row.On = core.Visible(u.Machine.Name, 200)
			}
			row.NeedsSSH = page.Operator
		} else if row.On == "" && u.Machine != nil {
			row.On = core.Visible(u.Machine.Name, 200)
		}
		one := with(base, "q", u.Package, "group", byNothing)
		if u.Key != "" {
			one = with(base, "fix", u.Key, "group", byNothing)
		}
		if row.Package == "" {
			row.Package = map[bool]string{true: "Web server", false: cmp.Or(core.Visible(u.System, 80), "The system")}[u.Why == core.UnfixedBanner]
		}
		switch u.Why {
		case core.UnfixedBuild:
			one = with(one, "fix_kind", string(core.FixBuild))
		case core.UnfixedRestart:
			one = with(one, "fix_kind", string(core.FixRestart))
		case core.UnfixedStop:
			one = with(one, "fix_kind", string(core.FixStop))
		case core.UnfixedUnread:
			one = with(one, "fix_kind", string(core.FixUnread))
		case core.UnfixedDisputed:
			one = with(one, "fix_kind", string(core.FixDisputed))
		case core.UnfixedNewer:
			one = with(one, "fix_kind", string(core.FixNewer))
		case core.UnfixedLivePatch:
			one = with(one, "fix_kind", string(core.FixLivePatch))
		case core.UnfixedRelease:
			one = with(one, "fix_kind", string(core.FixRelease))
		case core.UnfixedNoData, core.UnfixedUndecided:
			one = with(one, "fix_kind", string(core.FixUnknown), "verdict", string(model.VerdictVersionUnknown))
		case core.UnfixedBanner:
			one = with(one, "verdict", string(model.VerdictPotential))
		case core.UnfixedNoFix:
			one = with(one, "fix_kind", string(core.FixNone))
		case core.UnfixedSetting:
			one = with(one, "fix_kind", string(core.FixSetting))
		case core.UnfixedSubscription:
			one = with(one, "fix_kind", string(core.FixSubscription))
		}
		if u.Machine != nil {
			one = with(one, "machine", u.Machine.ID)
		}
		row.Href, row.Next = address("/findings", one), plural(u.Findings, "Look at the finding", "Look at the %s findings")
		sums[needs] += u.Findings
		groups[needs].Rows = append(groups[needs].Rows, row)
	}
	paid := "The vendor has a fixed version for customers with a subscription"
	if !slices.ContainsFunc(groups[true].Rows, func(u unfixedRow) bool { return !strings.HasPrefix(u.System, "Ubuntu ") }) {
		paid = "Ubuntu has the fix in Ubuntu Pro only"
	}
	groups[true].Head, groups[true].Text = plural(sums[true], "1 finding needs a subscription", "%s findings need a subscription"), paid
	n := rest.Findings - sums[true]
	groups[false].Head, groups[false].More = plural(n, "1 finding that no update closes today", "%s findings that no update closes today"), rest.More
	for _, needs := range []bool{true, false} {
		if len(groups[needs].Rows) > 0 {
			page.Unfixed = append(page.Unfixed, *groups[needs])
		}
	}
	for _, x := range rest.Settings {
		page.Settings = append(page.Settings, settingRow{SettingFix: x, Href: address("/findings", with(base, "detection", x.DetectionID, "verdict", string(model.VerdictExposed), "group", byNothing))})
	}
	return nil
}

// fixFilters is the form above the updates.
func (s *Server) fixFilters(ctx context.Context, r *Request, q findingQuery) (FilterForm, error) {
	findings, p := s.opts.Services.Findings, r.Principal
	owners, err := findings.Owners(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	tags, err := s.opts.Services.Machines.Tags(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	every, err := findings.UpdateSystems(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	var systems []Option
	for _, x := range every {
		if v := x.Platform(); v != "" && !slices.ContainsFunc(systems, func(o Option) bool { return o.Value == v }) {
			systems = append(systems, Option{Value: v, Text: core.FixSystem(x)})
		}
	}
	slices.SortFunc(systems, func(a, b Option) int { return strings.Compare(a.Text, b.Text) })
	u, f := q.url, q.filter
	form := FilterForm{Action: "/fixes", Text: f.Query, Hint: "Package, CVE, machine", Clear: "/fixes", Tokens: s.findingTokens(ctx, r, q)}
	if len(form.Tokens) > 0 {
		form.Save = address("/fixes/save-filter", u)
	}
	form.Fields = []Field{ownerFilter(&form, owners, f), choose(&form, "attacks", "update_attacks", "Attacks", "Any", attackOptions(), u["update_attacks"]), dueFilter(&form, f)}
	form.Wider = []Field{choose(&form, "platform", "platform", "System", "Any", systems, u["platform"]), tagFilter(&form, tags, u["tag"]),
		choose(&form, "task", "update_task", "Task", "Any", []Option{{Value: "true", Text: "Has one"}, {Value: "false", Text: "Has none"}}, u["update_task"]),
		choose(&form, "restart", "update_restart", "Restart", "Any", restartOptions(), u["update_restart"])}
	form.keepRest(u, "q", "platform", "owner", "tag", "update_attacks", "update_task", "update_restart", "overdue", "no_due", "due_within")
	return form, nil
}

// keepRest carries along what the form does not offer.
func (form *FilterForm) keepRest(u url.Values, offered ...string) {
	for _, name := range sortedKeys(u) {
		if !contains(offered, name) {
			for _, v := range u[name] {
				form.Keep = append(form.Keep, Hidden{name, v})
			}
		}
	}
}

func ownerFilter(form *FilterForm, owners []string, f core.FindingFilter) Field {
	var options []Option
	for _, o := range owners {
		options = append(options, Option{Value: "=" + o, Text: core.Visible(o, 60)})
	}
	options = append(options, Option{Value: "none", Text: "No owner"})
	var set []string
	for _, o := range f.Owners {
		set = append(set, "="+o)
	}
	if f.NoOwner {
		set = append(set, "none")
	}
	return choose(form, "owner", "is.owner", "Owner", "Anyone", options, set)
}

func tagFilter(form *FilterForm, tags []core.TagCount, set []string) Field {
	var options []Option
	for _, t := range tags {
		options = append(options, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
	}
	return choose(form, "tag", "tag", "Tag", "Any", options, set)
}

// restartNames are what an update can ask for, in the words of a filter.
var restartNames = map[core.RestartKind]string{core.RestartMachine: "The machine", core.RestartService: "A service that a scan saw", core.RestartUnknown: "Not known which program"}

func restartOptions() []Option {
	var out []Option
	for _, k := range core.RestartKinds() {
		out = append(out, Option{Value: string(k), Text: restartNames[k]})
	}
	return out
}

func dueFilter(form *FilterForm, f core.FindingFilter) Field {
	var set []string
	switch {
	case f.Overdue:
		set = []string{"late"}
	case f.NoDue:
		set = []string{"none"}
	case f.DueWithin > 0:
		set = []string{itoa(f.DueWithin)}
	}
	return choose(form, "due", "is.due", "Due", "Any time", []Option{{Value: "late", Text: "Late"}, {Value: "7", Text: "In 7 days"}, {Value: "30", Text: "In 30 days"}, {Value: "none", Text: "No due date"}}, set)
}

// ---------- one update ----------

// flawRowOf is one flaw that an update closes.
type fixFlaw struct {
	core.DetectionGroup
	Href  string // the flaw
	List  string // its findings that this update closes
	Fixed string
	// Exposed says how many of the findings are exposed, "by version" when that
	// is all that is known.
	Exposed, Of int
	ByVersion   bool
	Attack      core.Attack
}

// fixMachine is one machine that needs an update.
type fixMachine struct {
	core.MachineGroup
	Now       time.Time // of the request
	Name      Host
	Shown     string
	Installed Version
	Owner     string
	Finding   string // the worst one
	Due       Due
	Checked   string
}

// fixPage is the data of pages/fix.html.
type fixPage struct {
	core.FixGroup
	Bar     Bar
	Title   string
	Lede    string
	Version Version
	System  string
	Update  bool
	Command *Command
	// CommandNote is what a person has to know about the command, or why there is
	// none.
	CommandNote string
	After       string // what happens on the machine after the update
	Restart     string // the command that lists what still has the old version
	Flaws       []fixFlaw
	FlawsSay    string
	MoreFrom    string // the address of all flaws
	Rows        []fixMachine
	// The side: the tasks of the update, who needs it, why it is urgent.
	Tasks    []fixTask
	Lone     int    // machines that no task has
	Make     string // the page that makes a task
	Needs    []fixOwner
	Urgent   string
	Reports  []flawLink
	Pager    Pager
	Bulk     *Bulk
	List     string // the query of the findings that it closes
	From     string
	CSV      string
	Report   string
	Gone     *Empty
	Operator bool
}

// fixTask is an open task of an update.
type fixTask struct {
	core.Task
	Title string
	Who   Person
	Due   Due
}

// fixOwner is an owner with the machines that need the update.
type fixOwner struct {
	Name, Href string
	N          int
}

func (*fixPage) Place() string { return "/fixes" }

const flawsOfFix = 50

func (s *Server) fixShow(w http.ResponseWriter, r *Request) error {
	fix, err := r.PathFix()
	if err != nil {
		return err
	}
	q, err := readFixQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, findings := r.Context(), r.Principal, s.opts.Services.Findings
	key := fix.Key()
	page := &fixPage{System: core.FixSystem(fix), Update: fix.Kind == core.FixUpdate, Operator: p.Roles.Has(core.RoleOperator), From: address("/fixes/"+key, q.url), Report: "/reports/new?type=remediation"}
	page.FixGroup, err = findings.Fix(ctx, p, key)
	if errors.Is(err, core.ErrNotFound) {
		// It was there: somebody has a link to it, and now it is installed.
		page.Fix = fix
		page.fixTitle()
		page.Bar = Bar{Back: address("/fixes", q.url), BackText: "Fixes", What: "fix"}
		page.Gone = &Empty{Head: "Nothing waits for this any more.", Text: "No open finding ends with it. Either the last scan read the fixed version everywhere, or an exception covers what is left.",
			Actions: []Button{{Href: address("/findings/closed", url.Values{"fix": {key}}), Text: "What it closed", Main: true}, {Href: "/fixes", Text: "All fixes"}}}
		return s.Render(w, r, http.StatusOK, "fix", page.Title, page)
	}
	if err != nil {
		return err
	}
	page.fixTitle()
	if err := s.fixBar(ctx, r, q, page); err != nil {
		return err
	}
	here := core.FindingFilter{FixKey: key, States: []core.FindingState{core.FindingOpen}}
	page.List = core.EncodeFindingFilter(here).Encode()
	if err := s.fixFlaws(ctx, r, here, page); err != nil {
		return err
	}
	if err := s.fixMachines(ctx, r, here, page); err != nil {
		return err
	}
	if page.Update {
		page.command()
		if err := s.fixSide(ctx, r, here, page); err != nil {
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "fix", page.Title, page)
}

// fixSide fills the column beside an update: who works on it and who needs it.
func (s *Server) fixSide(ctx context.Context, r *Request, here core.FindingFilter, page *fixPage) error {
	p := r.Principal
	tasks, err := s.tasksOfFixes(ctx, p)
	if err != nil {
		return err
	}
	in := 0
	for _, t := range tasks[page.Key] {
		x := fixTask{Task: t, Title: "Install " + core.Visible(t.Package, 80) + " on " + count(t.Machines, "machine", "machines"), Who: newPerson(t.Assignee.Label(), t.Assignee.Team != nil), Due: dueAt(r.Now, t.DueAt, false)}
		page.Tasks = append(page.Tasks, x)
		in += t.Left
	}
	page.Lone = max(0, page.Machines-in)
	if s.mayOpen(p, "/tasks/new") {
		page.Make = address("/tasks/new", url.Values{"fix": {page.Key}})
	}
	for i, o := range page.Owners {
		if i == 12 {
			page.Needs = append(page.Needs, fixOwner{Name: count(len(page.Owners)-i, "more owner", "more owners"), Href: address("/findings", with(core.EncodeFindingFilter(here), "group", string(core.ByOwner)))})
			break
		}
		page.Needs = append(page.Needs, fixOwner{Name: cmp.Or(core.Visible(o.Owner, 60), "No owner"), N: o.Machines, Href: "/findings?" + narrowed(core.EncodeFindingFilter(here), url.Values{"owner": {o.Owner}}).Encode()})
	}
	if !page.KEV {
		return nil
	}
	var used []string
	for _, f := range page.Flaws {
		if f.KEV {
			used = append(used, f.DetectionID)
		}
	}
	page.Urgent = plural(len(used), "Attackers use a flaw that it closes: ", "Attackers use %s flaws that it closes: ") + someOf(used, 2) + "."
	links, err := s.flawReports(ctx, r, core.LinkedTo{CVEs: used, Products: []string{page.Package}}, "")
	if err != nil {
		return err
	}
	page.Reports = links.Rows[:min(len(links.Rows), 3)]
	return nil
}

// fixTitle says what to do in the words of the kind.
func (p *fixPage) fixTitle() {
	pkg := core.Visible(p.Package, 100)
	on := ""
	if p.System != "" {
		on = " on " + p.System
	}
	p.Version = Version{Same: core.Visible(p.FixedVersion, 120)}
	switch p.Kind {
	case core.FixUpdate:
		p.Title = pkg + on
	case core.FixSetting:
		p.Title = "No fixed version of " + pkg + on + " yet, a setting helps"
	case core.FixSubscription:
		p.Title = "The fix of " + pkg + on + " needs a subscription"
		if of := p.Service(); of != "" {
			p.Title = "The fix of " + pkg + on + " is only in " + of
		}
	case core.FixNone:
		p.Title = "No fixed version of " + pkg + on + " yet"
	default:
		p.Title = "Findings without vendor data"
	}
	if p.Machines == 0 {
		return
	}
	p.Lede = "Closes " + count(p.Findings, "finding", "findings") + " on " + count(p.Machines, "machine", "machines") + ". "
	if p.Kind != core.FixUpdate {
		p.Lede = count(p.Findings, "finding", "findings") + " on " + count(p.Machines, "machine", "machines") + ". "
	}
	switch {
	case p.Exposed > 0:
	case p.ByVersion == p.Findings:
		p.Lede += "All of them rest on version data alone."
	case p.ByVersion > 0:
		p.Lede += num(p.ByVersion) + " are exposed by version alone. "
	default:
		p.Lede += "None of them is exposed today."
	}
}

// fixBar is the place of the update in the list that it was opened from.
func (s *Server) fixBar(ctx context.Context, r *Request, q findingQuery, page *fixPage) error {
	page.Bar = Bar{Back: address("/fixes", q.url), BackText: "Fixes", What: "fix"}
	if !page.Update {
		return nil
	}
	list, err := s.opts.Services.Findings.Fixes(ctx, r.Principal, ofUpdates(q.filter), core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list.Items, func(g core.FixGroup) bool { return g.Key == page.Key })
	if i < 0 {
		return nil
	}
	page.Bar.Position = num(i+1) + " of " + num(len(list.Items))
	if list.Next != "" {
		page.Bar.Position = num(i+1) + " of more than " + num(len(list.Items))
	}
	if i > 0 {
		page.Bar.Previous = address("/fixes/"+list.Items[i-1].Key, q.url)
	}
	if i+1 < len(list.Items) {
		page.Bar.Next = address("/fixes/"+list.Items[i+1].Key, q.url)
	}
	return nil
}

func (s *Server) fixFlaws(ctx context.Context, r *Request, here core.FindingFilter, page *fixPage) error {
	list, err := s.opts.Services.Findings.ByDetection(ctx, r.Principal, here, core.Page{Limit: flawsOfFix})
	if err != nil {
		return err
	}
	exposedOn := 0
	feeds := ""
	for _, g := range list.Items {
		x := fixFlaw{DetectionGroup: g, Href: flawHref(g.DetectionID), List: address("/findings", with(core.EncodeFindingFilter(here), "detection", g.DetectionID, "group", byNothing)), Of: g.Machines, Exposed: g.Verdicts[model.VerdictExposed]}
		if n := g.Verdicts[core.ExposedByVersion]; n > 0 {
			x.ByVersion, x.Exposed = true, n
		}
		if x.Attack, err = s.attackOf(ctx, r, g.DetectionID); err != nil {
			return err
		}
		if g.KEV {
			x.Attack = core.AttackUsed // also when the detection answers for another number
		}
		if w := g.Worst; w != nil {
			if x.Fixed = core.Visible(w.FixedVersion, 120); w.Origin == core.OriginFeed && feeds == "" {
				feeds = " The list comes from version data of the " + feedOf(page.Distro) + "."
				if w.ApprovedBy != "" {
					feeds = " The list comes from version data of the " + feedOf(page.Distro) + ", batch review by " + core.Visible(w.ApprovedBy, 100) + "."
				}
			}
		}
		page.Flaws = append(page.Flaws, x)
	}
	if page.Update && page.FixedVersion != "" {
		page.FlawsSay = plural(page.Detections, "The version above has the fix.", "The version above has the fix for all of them.")
	}
	page.FlawsSay = strings.TrimSpace(page.FlawsSay + feeds)
	if page.Detections > len(page.Flaws) {
		page.MoreFrom = address("/findings", with(core.EncodeFindingFilter(here), "group", byDetection))
	}
	if page.Exposed > 0 {
		f := here
		f.Verdicts = []model.Verdict{model.VerdictExposed}
		on, err := s.opts.Services.Findings.ByMachine(ctx, r.Principal, f, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		exposedOn = len(on.Items)
		where := count(exposedOn, "machine", "machines")
		if on.Next != "" {
			where = "more than " + where
		}
		page.Lede += plural(page.Exposed, "1 is exposed", "%s are exposed") + ", on " + where + "."
	}
	return nil
}

// feedOf is the source of the version data of a distribution.
func feedOf(distro string) string {
	names := map[string]string{"debian": "debian-security-tracker", "ubuntu": "ubuntu-osv", "rhel": "redhat-security-data-api", "alpine": "alpine-secdb"}
	return cmp.Or(feeds[names[distro]], "distribution")
}

func (s *Server) fixMachines(ctx context.Context, r *Request, here core.FindingFilter, page *fixPage) error {
	list, err := s.opts.Services.Findings.ByMachine(ctx, r.Principal, here, core.Page{Cursor: r.URL.Query().Get("cursor")})
	if err != nil {
		return err
	}
	for _, g := range list.Items {
		x := fixMachine{MachineGroup: g, Now: r.Now, Name: newHost(g.Machine.Name, "/machines/"+g.Machine.ID), Due: dueAt(r.Now, g.DueAt, false)}
		if w := g.Worst; w != nil {
			x.Finding = address("/findings/"+w.ID, core.EncodeFindingFilter(here))
			x.Shown, x.Owner, x.Installed = shown(*w), w.Owner, newVersions(w.InstalledVersion, cmp.Or(page.FixedVersion, w.FixedVersion)).Installed
			if w.Work.State == core.WorkReportedFixed {
				x.Due = Due{Text: "Reported fixed"}
			}
		}
		if x.Checked = "Never"; !g.CheckedAt.IsZero() {
			if x.Checked = day(r.Now, g.CheckedAt); days(r.Now, g.CheckedAt) == 0 {
				x.Checked = "Today"
			}
		}
		page.Rows = append(page.Rows, x)
	}
	page.Pager = newPager(r, len(list.Items), list.Next, count(page.Machines, "machine", "machines"))
	page.CSV = "/fixes/" + page.Key + "/export?format=csv"
	if page.Operator {
		page.Bulk = &Bulk{Many: "machines", Actions: []Option{{Value: "work", Text: "Report as installed", Icon: "check"}, {Value: "again", Text: "Check again", Icon: "again"}, {Value: "accept", Text: "Accept the risk", Icon: "v-accepted"}}, More: []Option{{Value: "owner", Text: "Set owner"}, {Value: "due", Text: "Set due date"}, {Value: "note", Text: "Write a note"}}}
		if s.mayOpen(r.Principal, "/tasks/new") {
			page.Bulk.Actions = append([]Option{{Value: "task", Text: "Make a task", Icon: "plus", To: "/tasks/new"}}, page.Bulk.Actions...)
		}
		if list.Next != "" || r.URL.Query().Get("cursor") != "" {
			page.Bulk.All, page.Bulk.AllText = "/findings/selection?"+page.List, "Select all "+num(page.Machines)+" that match the filter"
		}
	}
	return nil
}

// command is what installs the update, and what happens after it.
func (p *fixPage) command() {
	c, note := core.UpdateOf(p.Fix, p.Installed)
	if p.CommandNote = note; c != "" {
		x := newCommand(c)
		p.Command = &x
	}
	switch {
	case p.Package == "openssh":
		p.After = "The ssh server restarts with the update. Open sessions stay."
	case p.Kernel():
		p.After = "The new kernel runs after a restart of the machine."
	case p.FixGroup.Restart != nil && p.FixGroup.Restart.Kind == core.RestartService:
		p.After = restartSentence(*p.FixGroup.Restart, p.Machines)
	default:
		p.After = "Programs that are running keep the old version until they restart."
	}
	if p.Ecosystem == model.EcosystemDeb && !p.Kernel() && p.Package != "openssh" {
		p.Restart = "sudo needrestart -r l"
	}
}

// restartSentence names what runs from the package of an update. A scan sees the
// programs that a detection asks for, so there can be more. machines is how many need
// the update, 0 when the sentence is not about a number of machines.
func restartSentence(r core.Restart, machines int) string {
	var parts []string
	for i, p := range r.Programs {
		if i == 3 {
			parts = append(parts, count(len(r.Programs)-i, "more program", "more programs"))
			break
		}
		name := core.Visible(p.Name, 60)
		if p.Unit != "" {
			name += " (" + core.Visible(p.Unit, 80) + ")"
		}
		if machines > 1 {
			name += " on " + count(p.Machines, "machine", "machines")
		}
		parts = append(parts, name)
	}
	list := strings.Join(parts, ", ")
	if n := len(parts); n > 1 {
		list = strings.Join(parts[:n-1], ", ") + " and " + parts[n-1]
	}
	return "What runs keeps the old version until it restarts. The last scan saw " + list + " run from this package. Other programs can use it too."
}

// ---------- files ----------

// fixExport streams all updates that a filter leaves.
func (s *Server) fixExport(w http.ResponseWriter, r *Request) error {
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	q, err := readFixQuery(query)
	if err != nil {
		return err
	}
	f := ofUpdates(q.filter)
	columns := []string{"package", "ecosystem", "platform", "fixed_version", "known_exploited", "attacks", "restart", "restart_programs", "exposed", "exposed_by_version", "machines", "closes", "detections", "priority", "owners", "due_at", "key"}
	return exportList(s, w, r, exportFile[core.FixGroup]{name: "fixes", sheet: "Updates", format: format, action: "finding.export_updates", filter: core.EncodeFindingFilter(q.filter).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.FixGroup], error) {
			return s.opts.Services.Findings.Fixes(ctx, r.Principal, f, p)
		},
		row: func(g core.FixGroup) []any {
			var owners []string
			for _, o := range g.Owners {
				owners = append(owners, cmp.Or(o.Owner, "no owner")+" "+itoa(o.Machines))
			}
			restart := cmp.Or(g.Restart, &core.Restart{})
			return []any{g.Package, string(g.Ecosystem), g.Platform(), cmp.Or(g.FixedVersion, strings.Join(g.Versions, " ")), g.KEV, string(g.Attacks), string(restart.Kind), strings.Join(restart.Names(), " "), g.Exposed, g.ByVersion, g.Machines, g.Findings, g.Detections, string(g.Priority), strings.Join(owners, ", "), g.DueAt, g.Key}
		}})
}

// fixMachineExport is the list of the machines that need one update.
func (s *Server) fixMachineExport(w http.ResponseWriter, r *Request) error {
	fix, err := r.PathFix()
	if err != nil {
		return err
	}
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	if len(query) > 0 {
		return core.Invalidf(sortedKeys(query)[0], "The machines of one update have no filter.")
	}
	f := core.FindingFilter{FixKey: fix.Key(), States: []core.FindingState{core.FindingOpen}}
	return exportList(s, w, r, exportFile[core.MachineGroup]{name: "machines-of-update", sheet: "Machines", format: format, action: "finding.export_updates", filter: core.EncodeFindingFilter(f).Encode(),
		columns: []string{"machine", "machine_id", "os", "owner", "worst_verdict", "package", "installed_version", "closes", "due_at", "last_good_scan_at"},
		list: func(ctx context.Context, p core.Page) (core.List[core.MachineGroup], error) {
			return s.opts.Services.Findings.ByMachine(ctx, r.Principal, f, p)
		},
		row: func(g core.MachineGroup) []any {
			w := cmp.Or(g.Worst, &core.Finding{})
			return []any{g.Machine.Name, g.Machine.ID, g.OS, w.Owner, string(w.Shown()), w.Package, w.InstalledVersion, g.Findings, g.DueAt, g.CheckedAt}
		}})
}
