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

// The list of findings: two levels of groups in the address, group=owner and
// then=fix, or one flat list. core.Groups makes the groups, with the same four
// numbers for each.

// Ways to group the list that the code names. The others are in core.GroupBys.
const (
	byDetection = string(core.ByDetection)
	byMachine   = string(core.ByMachine)
	byUpdate    = string(core.ByFix)
	byNothing   = "none"
)

const (
	// groupsPerPage is how many groups of the first level a page has, rowsOfGroup
	// how many findings an innermost one shows.
	groupsPerPage = 25
	rowsOfGroup   = 3
	// rowsAlone is the same for groups without a second level.
	rowsAlone = 5
)

// groupTabs are the ways to group in the order of the choice above the list.
var groupTabs = []struct {
	By   core.GroupBy
	Icon string
	// Then are the ways to divide such a group further, the usual one first.
	Then []string
}{
	{core.ByOwner, "team", []string{byUpdate, byMachine, byDetection, byNothing}},
	{core.ByUnit, "unit", []string{byUpdate, string(core.ByOwner), byMachine, byNothing}},
	{core.ByMachine, "machines", []string{byNothing, byUpdate}},
	{core.ByProduct, "box", []string{string(core.BySystem), string(core.ByOwner), byNothing}},
	{core.ByAttacks, "flag", []string{byUpdate, string(core.ByOwner), byNothing}},
	{core.ByDue, "calendar", []string{byUpdate, string(core.ByOwner), byNothing}},
	{core.ByScan, "scans", []string{byUpdate, string(core.ByOwner), byNothing}},
	{core.ByTag, "", []string{byUpdate, byMachine, byNothing}},
	{core.BySystem, "", []string{byUpdate, byMachine, byNothing}},
	{core.ByFix, "", []string{byNothing, string(core.ByOwner), byMachine}},
	{core.ByDetection, "", []string{byNothing, string(core.ByOwner), string(core.BySystem)}},
}

// shownTabs is how many of them stand in the row. The others are in the menu
// behind it.
const shownTabs = 7

// findingQuery is the query of the list of findings: what it shows and how.
// The page of one finding has the same query, so that it knows its place.
type findingQuery struct {
	// path is the page of the list, "" for /findings. The updates and the
	// closed findings have pages of their own.
	path string
	// url is the query without the place in the list.
	url    url.Values
	filter core.FindingFilter
	sort   core.FindingSort
	order  core.Order
	// group and then are the two levels, "" while the page chooses them.
	group, then string
	// in is the innermost group of a list that a finding was opened from, as a
	// query that narrows the filter.
	in url.Values
	// columns are the chosen ones, nil for those of the view.
	columns []string
}

// listStates are the states of what a machine still has: what is open, and what
// is open with an accepted risk. The list of findings has the open ones alone,
// as every number of the start page does, and the exceptions their own page.
func listStates() []core.FindingState {
	return []core.FindingState{core.FindingOpen, core.FindingAccepted}
}

// readFindingQuery reads the query of a list or of a finding opened from one.
func readFindingQuery(q url.Values) (findingQuery, error) {
	out := findingQuery{url: with(q, "cursor", "", "from", "", "open", "", "panel", "", "limit", "", "selected", "", "in", "")}
	var err error
	if out.filter, err = core.ParseFindingFilter(q, append(core.PageParameters(), "selected", "in")...); err != nil {
		return out, err
	}
	if len(out.filter.States) == 0 {
		out.filter.States = []core.FindingState{core.FindingOpen}
	}
	out.sort = core.FindingSort(q.Get("sort"))
	if out.sort != "" && !slices.Contains(core.FindingSorts(), out.sort) {
		return out, core.Invalidf("sort", "Findings cannot be sorted by %q.", core.Visible(string(out.sort), 40))
	}
	if out.order, err = orderOf(q); err != nil {
		return out, err
	}
	known := func(s string) bool {
		return s == "" || s == byNothing || slices.Contains(core.GroupBys(), core.GroupBy(s))
	}
	if out.group = q.Get("group"); out.group == "update" { // the name of version 1
		out.group = byUpdate
		out.url.Set("group", byUpdate)
	}
	out.then = q.Get("then")
	if !known(out.group) || !known(out.then) {
		return out, core.Invalidf("group", "Findings cannot be grouped by %q.", core.Visible(cmp.Or(out.group, out.then), 40))
	}
	if out.then == out.group && out.then != byNothing {
		out.then = ""
		out.url.Del("then")
	}
	if text := q.Get("in"); text != "" {
		if out.in, err = url.ParseQuery(text); err != nil {
			return out, core.Invalidf("in", "The group cannot be read.")
		}
	}
	for _, c := range q["columns"] {
		if _, ok := findingColumns[c]; !ok {
			return out, core.Invalidf("columns", "There is no column %q.", core.Visible(c, 40))
		}
		out.columns = append(out.columns, c)
	}
	return out, nil
}

// orderOf reads the direction of a list. A mistyped one is an error, as every
// other part of a query.
func orderOf(q url.Values) (core.Order, error) {
	switch q.Get("order") {
	case "", "asc":
		return core.Ascending, nil
	case "desc":
		return core.Descending, nil
	}
	return core.Ascending, core.Invalidf("order", "The order is asc or desc.")
}

// href is the address of the list with other values.
func (q findingQuery) href(pairs ...string) string {
	return address(cmp.Or(q.path, "/findings"), with(q.url, pairs...))
}

// one is the address of a finding that is opened from this list. It has the
// whole list in it, so that the page knows its neighbours and the way back.
func (q findingQuery) one(id string) string {
	u := with(q.url, "group", q.group)
	if len(q.in) > 0 {
		u.Set("in", q.in.Encode())
	}
	return address("/findings/"+id, u)
}

// grouped reports whether the list has groups.
func (q findingQuery) grouped() bool { return q.group != "" && q.group != byNothing }

// ordering is the order of the list. Without groups it begins with what is
// due first, in a group with what is most urgent.
func (q findingQuery) ordering() (core.FindingSort, core.Order) {
	switch {
	case q.grouped():
		return core.SortFindingUrgency, core.Descending
	case q.sort == "":
		return core.SortFindingDue, core.Ascending
	}
	return q.sort, q.order
}

// encoded is the filter with its states, for places that know no default: an
// export, a saved filter, "select all that match".
func (q findingQuery) encoded() url.Values { return core.EncodeFindingFilter(q.filter) }

// filtered reports whether something is set that leaves findings out.
func (q findingQuery) filtered() bool {
	for name := range q.url {
		if !slices.Contains(core.PageParameters(), name) {
			return true
		}
	}
	return false
}

// narrowed is a query inside of one group: the parameters of the group take the
// place of those that the list has for the same thing.
func narrowed(list, group url.Values) url.Values {
	out := with(list)
	for name, v := range group {
		out[name] = v
	}
	return out
}

// findingColumns are the columns that a person can choose, by their name in
// the address.
var findingColumns = map[string]Column{
	"machine":    {Text: "Machine"},
	"verdict":    {Text: "Verdict"},
	"priority":   {Text: "Priority"},
	"exploited":  {Text: "Attacks"},
	"installed":  {Text: "Installed"},
	"fixed":      {Text: "Fixed in"},
	"owner":      {Text: "Owner"},
	"due":        {Text: "Due"},
	"first_seen": {Text: "First seen"},
	"severity":   {Text: "Severity"},
	"work":       {Text: "Work"},
	"ticket":     {Text: "Ticket"},
	"checked":    {Text: "Last checked"},
	"who":        {Text: "Works on it"},
}

// usualColumns are those of the list when nobody has chosen any.
var usualColumns = []string{"verdict", "exploited", "priority", "installed", "due", "who"}

// columnOrder is the order of the columns, whatever the address says.
var columnOrder = []string{"machine", "verdict", "exploited", "priority", "severity", "installed", "fixed", "work", "ticket", "owner", "first_seen", "checked", "due", "who"}

// findingCell is one cell of a row: its name decides what stands in it.
type findingCell struct {
	Name, Label string
	Low         bool
}

// findingRow is one finding in a list.
type findingRow struct {
	core.Finding
	// Now is the time of the request: a date of another year has its year.
	Now time.Time
	// Name is the machine that names the row, and nil in a list of one machine,
	// where the flaw does.
	Name     *Host
	Href     string
	On       Host // the machine, for a column of its own
	System   string
	Versions Versions
	Due      Due
	Selected bool
	Cells    []findingCell
	Pick     bool
	// Alone is set in a list without groups: the row has the title then too.
	Alone bool
	// Who works on it, by the task that it is in. "" is nobody.
	Who string
}

// Short is the machine as the row calls it.
func (r findingRow) Short() string { return calledIn(r.Machine.Name) }

// listGroup is one group of the first level.
type listGroup struct {
	ID    string
	Head  Group
	Late  string // "Not checked since ...", for a machine
	Open  bool
	Subs  []listSub
	Rows  []findingRow // without a second level
	Foot  []Segment
	Empty string // why there is nothing in it
	// Key is what a box for the whole group sends, N how many findings that are.
	Key   string
	N     int
	Label string
}

// listSub is one of the second level.
type listSub struct {
	Head Update
	Open bool
	Rows []findingRow
	Foot []Segment
	// Task is the open task of the update, and Make the page that makes one.
	Task  *core.TaskRef
	Who   string
	Make  string
	Key   string
	N     int
	Label string
}

// facetPart is one part of the filters at the side.
type facetPart struct {
	Name, Class string
	Items       []facetItem
}

type facetItem struct {
	Icon, Tone, Text, Href, N string
	On                        bool
}

// findingsPage is the data of pages/findings.html.
type findingsPage struct {
	Saved   []SavedLink
	Facets  []facetPart
	Filters FilterForm
	// Count is the heading of the list, Of what stands behind it.
	Count, Of string
	Tabs      Segments
	More      []Segment // more ways to group
	Then      *Field
	ThenKeep  []Hidden
	Columns   *Columns
	Export    Export
	Head      []Column
	Usual     bool // the widths of the usual columns fit
	Groups    []listGroup
	Rest      string // groups that are not on the page
	Rows      []findingRow
	What      string // the order of a flat list
	Pager     *Pager
	Bulk      *Bulk
	Query     string
	Save      string
	Empty     *Empty
	Nothing   bool
	Operator  bool
	Attacks   bool // say what the four answers mean
	Tasks     bool // tasks can be made from here
}

func (s *Server) findingList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, findingShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readFindingQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := findingsPage{Operator: p.Roles.Has(core.RoleOperator)}
	total, err := services.Findings.Total(ctx, p, q.filter)
	if err != nil {
		return err
	}
	saved, err := services.SavedFilters.Counts(ctx, p, core.FilterFindings)
	if err != nil {
		return err
	}
	page.Saved = savedLinks(saved)
	if total.N == 0 {
		nothing, err := s.nothingScanned(ctx, r)
		if err != nil {
			return err
		}
		if nothing != nil {
			page.Nothing, page.Empty, page.Saved = true, nothing, nil
			return s.Render(w, r, http.StatusOK, "findings", "Findings", page)
		}
	}
	// Closed findings have no groups, and a filter leads to a plain list unless
	// somebody has asked for groups.
	closed := slices.ContainsFunc(q.filter.States, func(x core.FindingState) bool { return x == core.FindingResolved || x == core.FindingRetired })
	switch {
	case closed:
		q.group, q.then = byNothing, ""
	case q.group == "" && !q.filtered():
		q.group = string(core.ByOwner)
	case q.group == "":
		q.group = byNothing
	}
	if q.grouped() && q.then == "" {
		q.then = usualThen(q.group)
	}
	page.Query = with(q.url, "group", q.group, "then", q.then).Encode()
	if page.Filters, err = s.findingFilters(ctx, r, q); err != nil {
		return err
	}
	if page.Facets, err = s.findingFacets(ctx, r, q); err != nil {
		return err
	}
	page.Save = address("/findings/save-filter", with(q.url, "group", q.group, "then", q.then))
	if total.N == 0 {
		if page.Empty, err = s.noMatch(ctx, r, q); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "findings", "Findings", page)
	}
	v := findingView{s: s, r: r, q: q, page: &page, total: total, selected: r.URL.Query()["selected"], now: r.Now, closed: closed}
	if err := v.build(ctx); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "findings", "Findings", page)
}

// usualThen is the second level that a group has without a choice.
func usualThen(group string) string {
	for _, t := range groupTabs {
		if string(t.By) == group {
			return t.Then[0]
		}
	}
	return byNothing
}

// findingView builds the list.
type findingView struct {
	s        *Server
	r        *Request
	q        findingQuery
	page     *findingsPage
	total    core.FindingTotal
	closed   bool
	selected []string
	now      time.Time
	cells    []findingCell
	who      map[string]string        // who works on a finding, by its id
	tasks    map[string]*core.TaskRef // the open task of a finding
	alone    bool                     // there is one group, or none
}

func (v *findingView) build(ctx context.Context) error {
	page, q := v.page, v.q
	names := usualColumns
	if page.Usual = len(q.columns) == 0; !page.Usual {
		names = nil
		for _, c := range columnOrder {
			if contains(q.columns, c) {
				names = append(names, c)
			}
		}
	}
	if page.Operator {
		page.Head = append(page.Head, Column{Pick: true})
	}
	first := Column{Text: "Machine and flaw"}
	if v.ofOneMachine() {
		first.Text = "Flaw"
	}
	page.Head = append(page.Head, first)
	sorts := map[string]core.FindingSort{"verdict": core.SortFindingUrgency, "exploited": core.SortFindingUrgency, "priority": core.SortFindingPriority, "due": core.SortFindingDue, "first_seen": core.SortFindingFirstSeen, "checked": core.SortFindingLastSeen}
	// Without groups the list has an order that a person can change.
	order, desc := q.ordering()
	head := func(c Column, sort core.FindingSort) Column {
		if q.grouped() || sort == "" {
			return c
		}
		down := sort == core.SortFindingUrgency || sort == core.SortFindingPriority || sort == core.SortFindingLastSeen // what matters most first
		// Known exploited comes first in this order, then the verdict.
		if order == sort && !(sort == core.SortFindingUrgency && c.Text == findingColumns["verdict"].Text && contains(names, "exploited")) {
			down = !bool(desc)
			c.Sorted = map[core.Order]string{core.Ascending: "ascending", core.Descending: "descending"}[desc]
		}
		c.Sort = q.href("group", byNothing, "sort", string(sort), "order", map[bool]string{true: "desc"}[down])
		return c
	}
	page.Head[len(page.Head)-1] = head(first, core.SortFindingMachine)
	for _, name := range names {
		c := findingColumns[name]
		cell := findingCell{Name: name, Label: c.Text, Low: page.Usual && name == "installed"}
		if cell.Low {
			c.Cell = "lo"
		}
		page.Head = append(page.Head, head(c, sorts[name]))
		v.cells = append(v.cells, cell)
	}
	v.tools(names)
	if q.grouped() {
		return v.groups(ctx)
	}
	return v.flat(ctx, order, desc)
}

// ofOneMachine reports whether every table of the list is about one machine.
func (v *findingView) ofOneMachine() bool {
	return v.q.group == byMachine || v.q.then == byMachine || v.q.group == byNothing && len(v.q.filter.Machines) == 1
}

// tools are what stands beside the number of findings.
func (v *findingView) tools(on []string) {
	page, q := v.page, v.q
	if !v.closed {
		page.Tabs = Segments{Text: "Group by", Label: "Group by", Small: true}
		for i, t := range groupTabs {
			x := Segment{Text: groupNames[t.By], Icon: t.Icon, Href: q.href("group", string(t.By), "then", "", "sort", "", "order", ""), Current: q.group == string(t.By)}
			// A way that has no place in the row stands there while it is on.
			if i < shownTabs || x.Current {
				page.Tabs.Items = append(page.Tabs.Items, x)
			} else {
				page.More = append(page.More, x)
			}
		}
		page.More = append(page.More, Segment{Text: "Nothing, one list", Href: q.href("group", byNothing, "then", ""), Current: q.group == byNothing})
		for _, t := range groupTabs {
			if string(t.By) != q.group {
				continue
			}
			f := Field{ID: "then", Name: "then", Type: "select", InputClass: "auto"}
			ways := t.Then
			if !contains(ways, q.then) {
				ways = append(slices.Clone(ways), q.then)
			}
			for _, w := range ways {
				f.Options = append(f.Options, Option{Value: w, Text: cmp.Or(groupNames[core.GroupBy(w)], "Nothing"), Selected: w == q.then})
			}
			page.Then, page.ThenKeep = &f, hiddenOf(with(q.url, "group", q.group), "then")
		}
	}
	c := &Columns{Action: "/findings", Keep: hiddenOf(with(q.url, "group", q.group, "then", q.then), "columns")}
	for _, name := range columnOrder[1:] {
		text := findingColumns[name].Text
		if name == "severity" {
			text += " (CVSS)" // the head of the column has no room for it
		}
		c.Choices = append(c.Choices, Option{Value: name, Text: text, Selected: contains(on, name)})
	}
	page.Columns = c
	export := func(format string) string {
		return address("/findings/export", with(q.encoded(), "format", format))
	}
	n := count(v.total.N, "finding", "findings")
	if v.total.More {
		n = "More than " + n
	}
	page.Export = Export{What: n, Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if !page.Operator || v.closed {
		return
	}
	all := "Select all " + num(v.total.N) + " that match the filter"
	if v.total.More {
		all = "Select everything that matches the filter"
	}
	page.Bulk = &Bulk{Many: "findings", All: address("/findings/selection", q.encoded()), AllText: all}
	page.Tasks = v.s.sends(v.r.Principal, "/tasks/new") || v.s.mayOpen(v.r.Principal, "/tasks/new")
}

// people reads who works on some findings: the task of each, and who has it.
func (s *Server) people(ctx context.Context, p core.Principal, findings []core.Finding) (tasks map[string]*core.TaskRef, who map[string]string, err error) {
	tasks, who = map[string]*core.TaskRef{}, map[string]string{}
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	wanted := map[string]bool{}
	for part := range slices.Chunk(ids, core.MaxPageSize) {
		refs, err := s.opts.Services.Tasks.OfFindings(ctx, p, part)
		if err != nil {
			return nil, nil, err
		}
		for id, t := range refs {
			tasks[id], wanted[t.ID] = &t, true
		}
	}
	if len(wanted) == 0 {
		return tasks, who, nil
	}
	names := map[string]string{}
	open := core.TaskFilter{States: []core.TaskState{core.TaskToDo, core.TaskInProgress, core.TaskWaiting}}
	for page := (core.Page{Limit: core.MaxPageSize}); len(names) < len(wanted); {
		list, err := s.opts.Services.Tasks.List(ctx, p, open, core.SortTaskUrgency, page)
		if err != nil {
			return nil, nil, err
		}
		for _, t := range list.Items {
			if wanted[t.ID] {
				names[t.ID] = core.Visible(t.Assignee.Label(), 80)
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	for id, t := range tasks {
		who[id] = names[t.ID]
	}
	return tasks, who, nil
}

// row makes one row of the list. in is the query of the group that it is in.
func (v *findingView) row(f core.Finding, in url.Values) findingRow {
	q := v.q
	q.in = in
	out := findingRow{Finding: f, Now: v.now, Href: q.one(f.ID), System: f.OS, Versions: newVersions(f.InstalledVersion, f.FixedVersion), Due: newDue(v.now, f), Cells: v.cells,
		Selected: contains(v.selected, f.ID), Pick: v.page.Operator, Alone: !v.q.grouped(), Who: v.who[f.ID]}
	if f.Kind == core.AccessWeb {
		out.System = "web address"
	}
	if !v.ofOneMachine() {
		h := newHost(f.Machine.Name, out.Href)
		h.Open = true
		out.Name = &h
	}
	if v.q.group == byMachine {
		out.UncheckedSince = time.Time{} // the head of the group says it
	}
	out.On = newHost(f.Machine.Name, "/machines/"+f.Machine.ID)
	return out
}

// flat is the list without groups.
func (v *findingView) flat(ctx context.Context, order core.FindingSort, desc core.Order) error {
	list, err := v.s.opts.Services.Findings.List(ctx, v.r.Principal, v.q.filter, order, desc, v.r.Page())
	if err != nil {
		return err
	}
	if v.tasks, v.who, err = v.s.people(ctx, v.r.Principal, list.Items); err != nil {
		return err
	}
	for _, f := range list.Items {
		v.page.Rows = append(v.page.Rows, v.row(f, nil))
	}
	words := map[core.FindingSort][2]string{core.SortFindingUrgency: {"The least urgent first", "The most urgent first"}, core.SortFindingPriority: {"The lowest priority first", "The highest priority first"},
		core.SortFindingDue: {"Earliest due date first", "Latest due date first"}, core.SortFindingFirstSeen: {"The oldest first", "The newest first"}, core.SortFindingLastSeen: {"The last checks last", "The last checks first"},
		core.SortFindingClosed: {"By the day they were closed", "The last closed first"}, core.SortFindingDetection: {"By detection", "By detection, backwards"}, core.SortFindingMachine: {"By machine", "By machine, backwards"}}[order]
	if v.page.What = words[0]; desc == core.Descending {
		v.page.What = words[1]
	}
	v.page.Count, v.page.Of = v.ofAll("", ""), plural(v.total.N, "finding", "findings")
	if v.q.filtered() {
		all, err := v.s.opts.Services.Findings.Total(ctx, v.r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingOpen}})
		if err != nil {
			return err
		}
		if open := v.q.filter.States; !slices.ContainsFunc(open, func(x core.FindingState) bool { return x != core.FindingOpen }) || len(v.q.url["state"]) == 0 {
			v.page.Of = "of " + map[bool]string{true: "more than "}[all.More] + num(max(all.N, v.total.N)) + " open findings"
		} else {
			v.page.Of += " match"
		}
	}
	pager := newPager(v.r, len(list.Items), list.Next, v.ofAll("finding", "findings"))
	v.page.Pager = &pager
	return nil
}

func (v *findingView) ofAll(one, many string) string {
	text := num(v.total.N)
	if one != "" {
		text = count(v.total.N, one, many)
	}
	if v.total.More {
		return "more than " + text
	}
	return text
}

// openGroupsOf reads which groups are open: nil for the usual ones.
func openGroupsOf(q url.Values) []string {
	if !q.Has("open") {
		return nil
	}
	out := []string{}
	for _, k := range q["open"] {
		if k == noKey { // the group of what has no owner has no key
			k = ""
		}
		out = append(out, k)
	}
	return out
}

func (v *findingView) groups(ctx context.Context) error {
	page, p, services := v.page, v.r.Principal, v.s.opts.Services
	at := core.Page{Cursor: v.r.URL.Query().Get("cursor"), Limit: groupsPerPage}
	in := core.GroupQuery{Filter: v.q.filter, By: core.GroupBy(v.q.group), Open: openGroupsOf(v.r.URL.Query()), First: rowsOfGroup}
	if v.q.then == byNothing {
		in.First = rowsAlone
	} else {
		in.Then = core.GroupBy(v.q.then)
	}
	// With many groups the first one shows what is in a group. A machine has few
	// findings, so three of them do.
	if in.OpenFirst = 1; in.By == core.ByMachine {
		in.OpenFirst = 3
	}
	list, err := services.Groups.Findings(ctx, p, in, at)
	if err != nil {
		return err
	}
	var all []core.Finding
	for _, g := range list.Items {
		all = append(all, g.First...)
		for _, x := range g.Groups {
			all = append(all, x.First...)
		}
	}
	if v.tasks, v.who, err = v.s.people(ctx, p, all); err != nil {
		return err
	}
	machines := map[string]core.MachineIssue{}
	if in.By == core.ByMachine {
		o, err := services.Dashboard.Overview(ctx, p)
		if err != nil {
			return err
		}
		for _, x := range o.Issues {
			machines[x.Machine.ID] = x
		}
	}
	page.Attacks = in.By == core.ByAttacks
	page.Count, page.Of = num(list.All.Findings), "open "+plural(list.All.Findings, "finding", "findings")+" on "+count(list.All.Machines, "machine", "machines")
	if n := list.All.Accepted + list.All.FalseAlarms; n > 0 {
		page.Of += ", " + num(n) + " more under an exception"
	}
	v.alone = list.Total < 2
	for i, g := range list.Items {
		page.Groups = append(page.Groups, v.group(g, i, list.Total > core.OpenGroups, machines))
	}
	if list.Total > len(list.Items) {
		pager := newPager(v.r, len(list.Items), list.Next, count(list.Total, "group", "groups"))
		page.Pager = &pager
	}
	return nil
}

// sortForWork orders the rows of a group: known exploited, then by verdict,
// then by the target date, then by name.
func sortForWork(list []core.Finding) {
	order := core.ShownVerdicts()
	excepted := func(f core.Finding) int {
		if f.Status == core.FindingOpen {
			return 0
		}
		return 1
	}
	due := func(f core.Finding) int64 {
		if f.DueAt.IsZero() {
			return 1 << 60
		}
		return f.DueAt.Unix()
	}
	known := func(f core.Finding) int {
		if f.KEV {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(list, func(a, b core.Finding) int {
		return cmp.Or(known(a)-known(b), slices.Index(order, a.Shown())-slices.Index(order, b.Shown()), excepted(a)-excepted(b), cmp.Compare(due(a), due(b)), cmp.Compare(a.Machine.Name, b.Machine.Name), cmp.Compare(a.DetectionID, b.DetectionID))
	})
}

// inOf is the query of a group.
func inOf(g core.Group) url.Values { return queryOf(g.Query) }

// plainList is the address of the findings of a group without groups.
func (v *findingView) plainList(g core.Group, pairs ...string) string {
	return address("/findings", with(narrowed(v.q.url, inOf(g)), append([]string{"group", byNothing, "then", "", "columns", ""}, pairs...)...))
}

func numbersOf(n core.GroupNumbers) []Numbered {
	return groupNumbers(n.Exposed, n.Used, n.Late, n.NotChecked)
}

func (v *findingView) group(g core.Group, at int, many bool, machines map[string]core.MachineIssue) listGroup {
	by := core.GroupBy(v.q.group)
	bar := newStack("", "Findings", 0, Slice{Kind: "x", N: g.Verdicts[model.VerdictExposed]}, Slice{Kind: "v", N: g.Verdicts[core.ExposedByVersion]},
		Slice{Kind: "u", N: g.Verdicts[model.VerdictAffectedExposureUnknown] + g.Verdicts[model.VerdictVersionUnknown] + g.Verdicts[model.VerdictPotential]}, Slice{Kind: "s", N: g.Verdicts[model.VerdictAffectedNotExposed]})
	out := listGroup{ID: groupID(by, g.Key), Open: g.Open || !many && at < 3, Head: Group{Name: groupName(by, g.Key), Bar: &bar, Numbers: numbersOf(g.GroupNumbers)}, N: g.Findings, Key: "in:" + g.Query, Label: "Select the " + count(g.Findings, "finding", "findings") + " of this group"}
	findings, where := count(g.Findings, "finding", "findings"), " on "+count(g.Machines, "machine", "machines")
	out.Head.Sub = findings + where
	page := Segment{}
	switch by {
	case core.ByOwner, core.ByUnit, core.ByTag, core.BySystem:
		out.Head.Sub = count(g.Machines, "machine", "machines") + ", " + findings
		if g.Machines == 0 { // somebody gave the findings to an owner who has no machine
			out.Head.Sub = findings
		}
	case core.ByMachine:
		out.Head.Name = calledIn(g.Name)
		out.Head.Sub = findings
		if len(g.First) > 0 {
			out.Head.Sub = strings.Join([]string{cmp.Or(core.Visible(g.First[0].OS, 60), "Web address"), cmp.Or(core.Visible(g.First[0].Machine.Name, 100)), findings}, ", ")
			if out.Head.Name == core.Visible(g.First[0].Machine.Name, 100) {
				out.Head.Sub = cmp.Or(core.Visible(g.First[0].OS, 60), "Web address") + ", " + findings
			}
		}
		if g.NotChecked > 0 {
			out.Late = "Not checked in the last scan"
			if x := machines[g.Key]; !x.LastGoodScanAt.IsZero() {
				out.Late = "Not checked since " + day(v.now, x.LastGoodScanAt)
			}
		}
		page = Segment{Text: "The page of this machine", Href: "/machines/" + g.Key}
	case core.ByAttacks:
		k := core.Attack(g.Key)
		out.Head.Name = core.AttackLabel(k)
		out.Head.Sub = core.AttackMeaning(k) + ". " + findings
	case core.ByDue:
		k := core.DueSpan(g.Key)
		out.Head.Name = dueNames[k]
		out.Head.Sub = dueMeans(v.now, k) + ". " + findings
	case core.ByScan:
		out.Head.Name = "An earlier scan"
		if g.Scan != nil {
			at := g.Scan.FinishedAt
			if at.IsZero() {
				at = g.Scan.CreatedAt
			}
			out.Head.Name = "Scan of " + day(v.now, at) + ", " + at.UTC().Format("15:04")
			page = Segment{Text: "The scan", Href: "/scans/" + g.Key}
		}
		out.Head.Sub = findings + where + " opened by it, still open"
	case core.ByFix:
		out.Head.Name, out.Head.Sub = v.fixHead(g)
		page = Segment{Text: "The update", Href: "/fixes/" + g.Key}
	case core.ByDetection:
		out.Head.Name, out.Head.Sub = title(cmp.Or(g.Title, g.Key), 200), core.Visible(g.Key, 60)+", "+findings+where
		page = Segment{Text: "The flaw", Href: flawHref(g.Key)}
	}
	if n := g.Accepted + g.FalseAlarms; n > 0 {
		out.Head.Sub += ", " + num(n) + " under an exception"
	}
	total := g.Findings + g.Accepted + g.FalseAlarms
	if total == 0 {
		out.Empty = "Nothing is open on the machines that were checked."
		if g.NotChecked == g.Machines {
			out.Empty = "Nothing is known: " + plural(g.Machines, "the machine was", "none of the machines was") + " checked."
		}
		out.Key = ""
		if page.Href != "" {
			out.Foot = append(out.Foot, page)
		}
		return out
	}
	open := address("/findings", with(v.q.url, "group", v.q.group, "then", v.q.then, "cursor", v.r.URL.Query().Get("cursor"), "from", v.r.URL.Query().Get("from"), "open", cmp.Or(g.Key, noKey))) + "#" + out.ID
	if !g.Open {
		out.Open = false
		out.Foot = append(out.Foot, Segment{Text: "Show what is in it", Href: open}, Segment{Text: "All " + count(total, "finding", "findings") + " as one list", Href: v.plainList(g)})
	}
	for _, f := range g.First {
		out.Rows = append(out.Rows, v.row(f, inOf(g)))
	}
	if n := total - len(g.First); g.Open && len(g.Groups) == 0 && n > 0 {
		out.Foot = append(out.Foot, Segment{Text: num(n) + " more", Href: v.plainList(g)})
	}
	// The first parts say what a group is about. The others come with one click, so
	// that the next group is not far. A group that is alone has no next one.
	asked := slices.Contains(openGroupsOf(v.r.URL.Query()), g.Key)
	subs := g.Groups
	if !asked && !v.alone && len(subs)+g.MoreSubs > partsOfGroup+1 {
		subs = subs[:min(len(subs), partsOfGroup)]
	}
	rest := g.Findings
	for i, x := range subs {
		out.Subs = append(out.Subs, v.sub(x, i == 0 && at < 2))
		rest -= x.Findings
	}
	if n := len(g.Groups) - len(subs) + g.MoreSubs; n > 0 {
		words := cmp.Or(partWords[core.GroupBy(v.q.then)], [2]string{"more part", "more parts"})
		more := Segment{Text: count(n, words[0], words[1]), Href: open}
		if rest > 0 {
			more.Text += " with " + count(rest, "finding", "findings")
		}
		out.Foot = append(out.Foot, more)
		if asked && len(openGroupsOf(v.r.URL.Query())) == 1 {
			out.Foot[len(out.Foot)-1].Href = v.plainList(g)
		}
	}
	if page.Href != "" {
		out.Foot = append(out.Foot, page)
	}
	return out
}

// partsOfGroup is how many parts of a group a page shows until somebody asks for
// all of them.
const partsOfGroup = 4

// partWords are the parts of the second level that a page does not show yet.
var partWords = map[core.GroupBy][2]string{
	core.ByFix: {"more update", "more updates"}, core.ByMachine: {"more machine", "more machines"}, core.ByOwner: {"more owner", "more owners"},
	core.ByProduct: {"more product", "more products"}, core.ByDetection: {"more flaw", "more flaws"},
}

// fixHead is the heading of an update, or of what no update ends.
func (v *findingView) fixHead(g core.Group) (name, sub string) {
	name, sub = "No update", count(g.Machines, "machine", "machines")+", "+count(g.Findings, "finding", "findings")
	if g.Fix == nil {
		return name, sub
	}
	system := core.FixSystem(g.Fix.Fix)
	name = core.Visible(g.Fix.Package, 80)
	switch {
	case g.Fix.Kind == core.FixUpdate:
		sub = count(g.Machines, "machine", "machines") + ", closes " + count(g.Findings, "finding", "findings")
	case name == "":
		name = core.FixKindLabel(g.Fix.Kind)
	default:
		sub = core.FixKindLabel(g.Fix.Kind) + ". " + sub
	}
	if system != "" {
		sub = system + ", " + sub
	}
	return name, sub
}

func (v *findingView) sub(g core.Group, open bool) listSub {
	then, findings := core.GroupBy(v.q.then), count(g.Findings, "finding", "findings")
	where := count(g.Machines, "machine", "machines")
	out := listSub{Open: open, Head: Update{Name: groupName(then, g.Key), Sub: where + ", " + findings, Numbers: numbersOf(g.GroupNumbers)}, Key: "in:" + g.Query, N: g.Findings, Label: "Select the " + findings}
	page := Segment{}
	switch then {
	case core.ByFix:
		out.Head.Name, out.Head.Sub = v.fixHead(g)
		if g.Fix != nil && g.Fix.Kind == core.FixUpdate {
			out.Head.Version = Version{Same: core.Visible(g.Fix.FixedVersion, 120)}
			page = Segment{Text: "The update", Href: "/fixes/" + g.Key}
			if v.page.Tasks {
				out.Make = address("/tasks/new", with(narrowed(v.q.encoded(), inOf(g))))
			}
		}
	case core.ByMachine:
		out.Head.Name, out.Head.Sub = calledIn(g.Name), findings
		page = Segment{Text: "The page of this machine", Href: "/machines/" + g.Key}
	case core.ByDetection:
		out.Head.Name, out.Head.Sub = core.Visible(g.Key, 60), title(g.Title, 160)+". "+where
		page = Segment{Text: "The flaw", Href: flawHref(g.Key)}
	}
	for _, f := range g.First {
		out.Rows = append(out.Rows, v.row(f, inOf(g)))
		if t := v.tasks[f.ID]; t != nil && out.Task == nil && then == core.ByFix {
			out.Task, out.Who, out.Make = t, v.who[f.ID], ""
		}
	}
	n := g.Findings + g.Accepted + g.FalseAlarms - len(g.First)
	if n <= 0 {
		out.Key = "" // all of them have a box of their own
	} else {
		out.Foot = append(out.Foot, Segment{Text: num(n) + " more of " + map[bool]string{true: "this update", false: "them"}[then == core.ByFix && page.Href != ""], Href: v.plainList(g)})
	}
	if page.Href != "" {
		out.Foot = append(out.Foot, page)
	}
	return out
}

var dueNames = map[core.DueSpan]string{core.DueLate: "Late", core.DueWeek: "In 7 days", core.DueMonth: "In 8 to 30 days", core.DueLater: "Later", core.DueNever: "No date"}

func dueMeans(now time.Time, d core.DueSpan) string {
	switch d {
	case core.DueLate:
		return "The date has passed"
	case core.DueWeek:
		return "Until " + sinceDay(now, now.AddDate(0, 0, 7))
	case core.DueMonth:
		return "Until " + sinceDay(now, now.AddDate(0, 0, 30))
	case core.DueLater:
		return "After " + sinceDay(now, now.AddDate(0, 0, 30))
	}
	return "Not decided and not exposed findings have no date"
}

// ---------- the filters at the side ----------

// verdictWords are the short names of the marks, as the partial "verdict" has
// them.
var verdictWords = map[model.Verdict]string{model.VerdictExposed: "Exposed", core.ExposedByVersion: "Exposed by version", model.VerdictAffectedExposureUnknown: "Exposure unknown", model.VerdictVersionUnknown: "Version unknown", model.VerdictPotential: "Potential, banner only", model.VerdictAffectedNotExposed: "Not exposed"}

// findingFacets are the filters that are one click away, with their numbers.
// Each number is that of the list behind the link: the filter as it is, with
// this value in the place of the one that is set for the same question.
func (s *Server) findingFacets(ctx context.Context, r *Request, q findingQuery) ([]facetPart, error) {
	if slices.ContainsFunc(q.filter.States, func(x core.FindingState) bool { return x == core.FindingResolved || x == core.FindingRetired }) {
		return nil, nil
	}
	known := map[string]core.GroupedFindings{}
	ask := func(by core.GroupBy, without ...string) (core.GroupedFindings, error) {
		u := q.encoded()
		for _, name := range without {
			delete(u, name)
		}
		key := string(by) + "?" + u.Encode()
		if x, ok := known[key]; ok {
			return x, nil
		}
		f, err := core.ParseFindingFilter(u)
		if err != nil {
			return core.GroupedFindings{}, err
		}
		x, err := s.opts.Services.Groups.Findings(ctx, r.Principal, core.GroupQuery{Filter: f, By: by, Open: []string{}, Numbers: true}, core.Page{Limit: core.MaxPageSize})
		known[key] = x
		return x, err
	}
	link := func(pairs ...string) string { return q.href(append([]string{"sort", "", "order", ""}, pairs...)...) }
	numbers := func(x core.GroupedFindings, key string) int {
		for _, g := range x.Items {
			if g.Key == key {
				return g.Findings + g.Accepted + g.FalseAlarms
			}
		}
		return 0
	}
	var out []facetPart
	add := func(name string, items ...facetItem) {
		part := facetPart{Name: name}
		for _, i := range items {
			if i.N != "0" || i.On {
				part.Items = append(part.Items, i)
			}
		}
		if len(part.Items) > 0 {
			out = append(out, part)
		}
	}
	one := func(set []string, v string) bool { return len(set) == 1 && set[0] == v }
	u := q.url

	x, err := ask(core.ByAttacks, "verdict")
	if err != nil {
		return nil, err
	}
	var verdicts []facetItem
	for _, v := range []struct {
		v          model.Verdict
		icon, tone string
	}{{model.VerdictExposed, "v-exposed", "x"}, {core.ExposedByVersion, "v-byver", "v1"}, {model.VerdictAffectedExposureUnknown, "v-unknown", "u"}, {model.VerdictVersionUnknown, "v-noversion", "u"}, {model.VerdictPotential, "v-banner", "u"}, {model.VerdictAffectedNotExposed, "v-stopped", "s1"}} {
		n := 0
		for _, g := range x.Items {
			n += g.Verdicts[v.v]
		}
		verdicts = append(verdicts, facetItem{Icon: v.icon, Tone: v.tone, Text: verdictWords[v.v], N: num(n), Href: link("verdict", string(v.v)), On: one(u["verdict"], string(v.v))})
	}
	add("Verdict", verdicts...)

	if x, err = ask(core.ByAttacks, "kev", "attacks"); err != nil {
		return nil, err
	}
	var attacks []facetItem
	for _, a := range model.Attacks() {
		look := map[core.Attack][2]string{core.AttackUsed: {"flag-on", "x"}, core.AttackCodePublic: {"code", ""}, core.AttackNoReport: {"eye", ""}, core.AttackNotKnown: {"question", "u"}}[a]
		attacks = append(attacks, facetItem{Icon: look[0], Tone: look[1], Text: core.AttackLabel(a), N: num(numbers(x, string(a))), Href: link("attacks", string(a), "kev", ""), On: one(u["attacks"], string(a)) || a == core.AttackUsed && one(u["kev"], "true")})
	}
	add("Attacks", attacks...)

	if x, err = ask(core.ByDue, "due", "overdue", "due_within", "no_due"); err != nil {
		return nil, err
	}
	var due []facetItem
	for _, d := range core.DueSpans() {
		i := facetItem{Icon: "calendar", Text: dueNames[d], N: num(numbers(x, string(d))), Href: link("due", string(d), "overdue", "", "due_within", "", "no_due", ""), On: one(u["due"], string(d)) || d == core.DueLate && one(u["overdue"], "true")}
		if d == core.DueLate {
			i.Icon, i.Tone = "clock", "u"
		}
		due = append(due, i)
	}
	add("Due", due...)

	all := q.filter
	var origins []facetItem
	for _, o := range []struct {
		o          core.Origin
		icon, text string
	}{{core.OriginDetection, "detections", "Own detection"}, {core.OriginFeed, "layers", "Version data alone"}} {
		all.Origin = o.o
		n, err := s.opts.Services.Findings.Total(ctx, r.Principal, all)
		if err != nil {
			return nil, err
		}
		i := facetItem{Icon: o.icon, Text: o.text, N: num(n.N), Href: link("origin", string(o.o)), On: one(u["origin"], string(o.o))}
		if n.More {
			i.N += "+"
		}
		origins = append(origins, i)
	}
	add("Found by", origins...)
	return out, nil
}

// inGroup narrows a filter to one group of a list, by the key that its box
// sends: "in:" with the parameters of the group.
func inGroup(f core.FindingFilter, key string) (core.FindingFilter, error) {
	bad := core.Invalidf("group", "There is no such group of findings.")
	kind, id, _ := strings.Cut(key, ":")
	switch kind {
	case "in":
		group, err := url.ParseQuery(id)
		if err != nil || len(group) == 0 {
			return f, bad
		}
		out, err := core.ParseFindingFilter(narrowed(core.EncodeFindingFilter(f), group))
		if err != nil {
			return f, bad
		}
		return out, nil
	case "machine":
		if core.ValidID(id) {
			f.Machines = []string{id}
			return f, nil
		}
	case "fix":
		if _, err := core.ParseFixKey(id); err == nil {
			f.FixKey = id
			return f, nil
		}
	case "detection":
		if id != "" && len(id) < 200 {
			f.DetectionID = id
			return f, nil
		}
	}
	return f, bad
}

// ---------- the filters ----------

// findingShortForms turn the choices of the filter form into names of the
// filter.
var findingShortForms = map[string]func(q url.Values, v string){
	"is.owner": func(q url.Values, v string) {
		if v == "none" {
			q.Add("owner", "")
		} else if name, ok := strings.CutPrefix(v, "="); ok {
			q.Add("owner", name)
		}
	},
	"is.state": func(q url.Values, v string) {
		if v == "excepted" {
			for _, x := range []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm} {
				q.Add("state", string(x))
			}
			return
		}
		q.Set("state", v)
	},
	"is.due": func(q url.Values, v string) {
		switch v {
		case "late":
			q.Set("overdue", "true")
		case "none":
			q.Set("no_due", "true")
		default:
			q.Set("due_within", v)
		}
	},
	"is.since": func(q url.Values, v string) {
		if n, ok := strings.CutPrefix(v, "before-"); ok {
			q.Set("opened_before", n)
		} else {
			q.Set("opened_within", v)
		}
	},
	"is.reviewed": func(q url.Values, v string) {
		switch v {
		case "yes":
			q.Set("reviewed", "true")
		case "no":
			q.Set("reviewed", "false")
			q.Set("origin", string(core.OriginDetection))
		case "feed":
			q.Set("origin", string(core.OriginFeed))
		}
	},
	// A field whose filter has more than one value, or one that the form does
	// not offer, keeps what is set.
	"keep": func(q url.Values, v string) {
		if name, value, ok := strings.Cut(v, "="); ok {
			q.Add(name, value)
		}
	},
}

// several is the value of a choice that keeps what is set.
const several = ""

// choose makes a field of the filter form. set are the values that are set
// now. When the field can show them it shows them; when it cannot, a hidden
// field keeps them and the field says so.
func choose(form *FilterForm, id, name, label, anything string, options []Option, set []string) Field {
	f := Field{ID: id, Name: name, Label: label, Type: "select", Options: []Option{{Value: "", Text: anything, Selected: len(set) == 0}}}
	found := false
	for _, o := range options {
		o.Selected = len(set) == 1 && set[0] == o.Value
		found = found || o.Selected
		f.Options = append(f.Options, o)
	}
	if len(set) > 0 && !found {
		f.Options = append([]Option{{Value: several, Text: "As set below", Selected: true}}, f.Options[1:]...)
		f.Options[0].Selected = true
		for _, v := range set {
			form.Keep = append(form.Keep, Hidden{"keep", name + "=" + v})
		}
	}
	return f
}

// token makes the mark of a filter that is set. pairs take it out.
func token(q findingQuery, text string, names ...string) Token {
	var pairs []string
	for _, n := range names {
		pairs = append(pairs, n, "")
	}
	return Token{Text: text, Href: q.href(pairs...)}
}

func (s *Server) findingFilters(ctx context.Context, r *Request, q findingQuery) (FilterForm, error) {
	p, services := r.Principal, s.opts.Services
	owners, err := services.Findings.Owners(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	tags, err := services.Machines.Tags(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	u, f := q.url, q.filter
	form := FilterForm{Action: "/findings", Text: f.Query, Hint: "Machine, CVE, package", Clear: address("/findings", keepView(u))}
	if len(core.EncodeFindingFilter(f)) > 0 {
		form.Save = address("/findings/save-filter", core.EncodeFindingFilter(f))
	}
	for name, values := range keepView(u) {
		for _, v := range values {
			form.Keep = append(form.Keep, Hidden{name, v})
		}
	}
	// What the form does not offer stays as it is.
	for _, name := range []string{"verdict", "kev", "attacks", "ransomware", "own_report", "update_attacks", "update_task", "update_restart", "due", "overdue", "due_within", "no_due", "task", "unit", "with_tag", "system", "product", "importance", "opened_in", "closed_in", "machine", "detection", "fix", "fix_kind", "exception", "not_checked", "due_before", "seen_since", "opened_since", "closed_since", "closed_before", "closed_within", "platform", "resolution", "due_met"} {
		for _, v := range u[name] {
			form.Keep = append(form.Keep, Hidden{name, v})
		}
	}
	option := func(v, t string) Option { return Option{Value: v, Text: t} }
	var owned, tagged []Option
	for _, o := range owners {
		owned = append(owned, option("="+o, core.Visible(o, 60)))
	}
	owned = append(owned, option("none", "No owner"))
	for _, t := range tags {
		tagged = append(tagged, option(t.Tag, core.Visible(t.Tag, 60)))
	}
	var owner, since, reviewed []string
	for _, o := range f.Owners {
		owner = append(owner, "="+o)
	}
	if f.NoOwner {
		owner = append(owner, "none")
	}
	switch {
	case f.OpenedWithin > 0:
		since = []string{itoa(f.OpenedWithin)}
	case f.OpenedBefore > 0:
		since = []string{"before-" + itoa(f.OpenedBefore)}
	}
	switch {
	case f.Origin == core.OriginFeed:
		reviewed = []string{"feed"}
	case f.Reviewed != nil && *f.Reviewed:
		reviewed = []string{"yes"}
	case f.Reviewed != nil:
		reviewed = []string{"no"}
	}
	form.Fields = []Field{
		choose(&form, "priority", "priority", "Priority", "Any", []Option{option("critical", "Critical"), option("high", "High"), option("medium", "Medium"), option("low", "Low")}, u["priority"]),
		choose(&form, "owner", "is.owner", "Owner", "Anyone", owned, owner),
		choose(&form, "tag", "tag", "Tag", "Any", tagged, u["tag"]),
	}
	states := []Option{option("excepted", "Open and under an exception")}
	for _, x := range core.FindingStates()[1:] {
		states = append(states, option(string(x), core.StatusLabel(x)))
	}
	state := u["state"]
	switch {
	case len(state) == 1 && state[0] == string(core.FindingOpen):
		state = nil // what the list has without a choice
	case len(state) == 3 && len(f.States) == 3 && !slices.ContainsFunc(f.States, func(x core.FindingState) bool { return x == core.FindingResolved || x == core.FindingRetired }):
		state = []string{"excepted"}
	}
	var works []Option
	for _, x := range core.WorkStates() {
		works = append(works, option(string(x), core.WorkLabel(x)))
	}
	form.Wider = []Field{
		choose(&form, "state", "is.state", "State", "Open", states, state),
		choose(&form, "work", "work", "Work", "Any", works, u["work"]),
		choose(&form, "in_task", "in_task", "Task", "Any", []Option{option("true", "In an open task"), option("false", "In no open task")}, u["in_task"]),
		choose(&form, "reviewed", "is.reviewed", "Detection", "Any", []Option{option("yes", "Reviewed by a person"), option("no", "Not reviewed"), option("feed", "Version data, batch review")}, reviewed),
		choose(&form, "checked", "checked", "Last scan", "Any", []Option{option("true", "Checked"), option("false", "Not checked")}, u["checked"]),
		choose(&form, "since", "is.since", "First seen", "Any time", []Option{option("7", "In the last 7 days"), option("30", "In the last 30 days"), option("before-30", "Longer ago")}, since),
		choose(&form, "internet", "internet", "Reachable from the internet", "Any", []Option{option("yes", "Yes"), option("no", "No"), option("unknown", "Not known")}, u["internet"]),
	}
	form.Tokens = s.findingTokens(ctx, r, q)
	return form, nil
}

// keepView is what a query says about the view and not about the filter.
func keepView(u url.Values) url.Values {
	out := url.Values{}
	for _, name := range []string{"group", "then", "columns", "sort", "order"} {
		if v := u[name]; len(v) > 0 {
			out[name] = v
		}
	}
	return out
}

// findingTokens are the filters that are set, in the words of the form.
func (s *Server) findingTokens(ctx context.Context, r *Request, q findingQuery) []Token {
	f, u := q.filter, q.url
	var out []Token
	add := func(name string, words []string, params ...string) {
		if len(words) > 0 {
			out = append(out, token(q, name+": "+core.Visible(strings.Join(words, " or "), 120), params...))
		}
	}
	flag := func(name string, v *bool, yes, no, param string) {
		if v != nil {
			add(name, []string{map[bool]string{true: yes, false: no}[*v]}, param)
		}
	}
	if f.Query != "" {
		add("Text", []string{f.Query}, "q")
	}
	if len(u["state"]) > 0 {
		add("State", texts(f.States, core.StatusLabel), "state")
	}
	add("Verdict", texts(f.Verdicts, core.VerdictLabel), "verdict")
	add("Priority", texts(f.Priorities, func(l model.Level) string { return sentence(string(l)) }), "priority")
	flag("Used in attacks", f.KEV, "Yes", "No", "kev")
	add("Attacks", texts(f.Attacks, core.AttackLabel), "attacks")
	flag("Used by ransomware", f.Ransomware, "Yes", "Not known", "ransomware")
	flag("Own report", f.OwnReport, "Yes", "None", "own_report")
	add("Attacks, of the whole update", texts(f.UpdateAttacks, core.AttackLabel), "update_attacks")
	flag("Task for the update", f.UpdateTask, "Has one", "Has none", "update_task")
	add("Has to restart", texts(f.UpdateRestart, func(k core.RestartKind) string { return restartNames[k] }), "update_restart")
	owners := slices.Clone(f.Owners)
	if f.NoOwner {
		owners = append(owners, "No owner")
	}
	add("Owner", owners, "owner")
	add("Tag", f.Tags, "tag")
	if f.Overdue {
		add("Due", []string{"Late"}, "overdue")
	}
	if f.NoDue {
		add("Due", []string{"No due date"}, "no_due")
	}
	if f.DueWithin > 0 {
		add("Due", []string{"In " + count(f.DueWithin, "day", "days")}, "due_within")
	}
	if !f.DueBefore.IsZero() {
		add("Due", []string{"Before " + longDay(f.DueBefore)}, "due_before")
	}
	add("Due", texts(f.Due, func(d core.DueSpan) string { return dueNames[d] }), "due")
	some := func(list []string, none string) []string {
		return texts(list, func(s string) string { return cmp.Or(s, none) })
	}
	add("Unit", some(f.Units, "No unit"), "unit")
	add("Tag", some(f.WithTags, "No tag"), "with_tag")
	add("System", some(f.Systems, "Not known"), "system")
	add("Product", some(f.Products, "No package"), "product")
	add("Importance", texts(f.Importances, importanceLabel), "importance")
	if len(f.OpenedIn) > 0 {
		words := []string{count(len(f.OpenedIn), "scan", "scans")}
		if x, err := s.opts.Services.Scans.Get(ctx, r.Principal, f.OpenedIn[0]); err == nil && len(f.OpenedIn) == 1 {
			words[0] = "The scan of " + day(r.Now, x.CreatedAt) + ", " + x.CreatedAt.UTC().Format("15:04")
		}
		add("Opened by", words, "opened_in")
	}
	if f.TaskID != "" {
		words := []string{"One task"}
		if t, err := s.opts.Services.Tasks.Get(ctx, r.Principal, f.TaskID); err == nil {
			words[0] = t.Task.Title
		}
		add("Task", words, "task")
	}
	flag("Task", f.InTask, "In an open task", "In no open task", "in_task")
	add("Work", texts(f.Work, core.WorkLabel), "work")
	switch {
	case f.Origin == core.OriginFeed:
		add("Detection", []string{"Version data, batch review"}, "origin", "reviewed")
	case f.Reviewed != nil && *f.Reviewed:
		add("Detection", []string{"Reviewed by a person"}, "reviewed", "origin")
	case f.Reviewed != nil:
		add("Detection", []string{"Not reviewed"}, "reviewed", "origin")
	case f.Origin != "":
		add("Detection", []string{"With a file of its own"}, "origin")
	}
	flag("Last scan", f.Checked, "Checked", "Not checked", "checked")
	flag("Checked in the last scan", f.NotChecked, "No", "Yes", "not_checked")
	if f.OpenedWithin > 0 {
		add("First seen", []string{"In the last " + count(f.OpenedWithin, "day", "days")}, "opened_within")
	}
	if f.OpenedBefore > 0 {
		add("First seen", []string{"More than " + count(f.OpenedBefore, "day", "days") + " ago"}, "opened_before")
	}
	if f.ClosedWithin > 0 {
		add("Closed", []string{"In the last " + count(f.ClosedWithin, "day", "days")}, "closed_within")
	}
	for name, t := range map[string]time.Time{"seen_since": f.SeenSince, "opened_since": f.OpenedSince, "closed_since": f.ClosedSince, "closed_before": f.ClosedBefore} {
		if !t.IsZero() {
			add(map[string]string{"seen_since": "Seen since", "opened_since": "Open since", "closed_since": "Closed since", "closed_before": "Closed before"}[name], []string{longDay(t)}, name)
		}
	}
	if f.Internet != "" {
		add("Reachable from the internet", []string{map[core.Reach]string{core.ReachYes: "Yes", core.ReachNo: "No", core.ReachUnknown: "Not known"}[f.Internet]}, "internet")
	}
	if f.DetectionID != "" {
		add("Flaw", []string{f.DetectionID}, "detection")
	}
	if len(f.Machines) > 0 {
		words := []string{count(len(f.Machines), "machine", "machines")}
		if len(f.Machines) == 1 {
			if m, err := s.opts.Services.Machines.Get(ctx, r.Principal, f.Machines[0]); err == nil {
				words[0] = m.Name
			}
		}
		add("Machine", words, "machine")
	}
	if f.FixKey != "" {
		if fix, err := core.ParseFixKey(f.FixKey); err == nil {
			add("Update", []string{strings.TrimSpace(cmp.Or(fix.Package, core.FixKindLabel(fix.Kind)) + " " + core.FixSystem(fix))}, "fix")
		}
	}
	add("Ends with", texts(f.FixKinds, core.FixKindLabel), "fix_kind")
	add("Exception", texts(f.Exceptions, core.ExceptionKindLabel), "exception")
	add("System", texts(f.Platforms, platformName), "platform")
	add("Why", texts(f.Resolutions, core.ResolutionLabel), "resolution")
	flag("Due date", f.DueMet, "In time", "Late", "due_met")
	return out
}

func texts[T any](list []T, name func(T) string) []string {
	var out []string
	for _, x := range list {
		out = append(out, name(x))
	}
	return out
}

// ---------- nothing to show ----------

// nothingScanned is the empty state of a console in which no machine was ever
// checked. nil means that one was.
func (s *Server) nothingScanned(ctx context.Context, r *Request) (*Empty, error) {
	machines, err := s.opts.Services.Machines.Health(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	if machines.Enabled > machines.NeverScanned {
		return nil, nil
	}
	operator := r.Principal.Roles.Has(core.RoleOperator)
	out := &Empty{Head: "Findings appear after the first scan."}
	if machines.Enabled == 0 {
		out.Text = "There is no machine in the list yet. Nothing is scanned before a person has added it and approved its host key."
		if operator {
			out.Actions = []Button{{Href: "/machines/new", Text: "Add a machine", Main: true, Icon: "plus"}}
		}
		return out, nil
	}
	o, err := s.opts.Services.Dashboard.Overview(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	var needs []string
	for _, x := range o.IssueGroups {
		switch x.Trouble {
		case core.TroubleKeyWaits:
			needs = append(needs, plural(x.N, "one needs its host key approved", "%s need their host keys approved"))
		case core.TroubleNotSetUp:
			needs = append(needs, plural(x.N, "one needs the public key installed", "%s need the public key installed"))
		case core.TroubleNeverScanned:
			needs = append(needs, plural(x.N, "one is ready for its first scan", "%s are ready for their first scan"))
		case core.TroubleRepaired:
			needs = append(needs, plural(x.N, "one can be read again and waits for a scan", "%s can be read again and wait for a scan"))
		case core.TroubleOutdated:
			needs = append(needs, plural(x.N, "the last scan of one is old", "the last scans of %s are old"))
		default:
			needs = append(needs, plural(x.N, "one could not be read", "%s could not be read"))
		}
	}
	out.Text = plural(machines.Enabled, "1 machine waits for a step from you", "%s machines wait for a step from you")
	if len(needs) > 0 {
		out.Text += ": " + strings.Join(needs, ", ")
	}
	out.Text += "."
	for i, x := range o.Issues {
		if i < 2 && operator {
			out.Actions = append(out.Actions, Button{Href: nextStepHref(x), Text: core.NextStepLabel(x.Trouble) + ": " + core.Visible(x.Machine.Name, 60), Main: i == 0})
		}
	}
	return out, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return strings.ReplaceAll(many, "%s", num(n))
}

// noMatch is the empty state of a filter that nothing matches: what each
// filter alone would find, and whether a gap in the data can be the reason.
func (s *Server) noMatch(ctx context.Context, r *Request, q findingQuery) (*Empty, error) {
	services := s.opts.Services
	tokens := s.findingTokens(ctx, r, q)
	out := &Empty{Head: "Nothing matches the filter."}
	switch len(tokens) {
	case 0:
		out.Head = "Nothing is open."
	case 1:
	case 2:
		out.Head = "Nothing matches both filters."
	default:
		out.Head = "Nothing matches all " + itoa(len(tokens)) + " filters."
	}
	state, err := services.Dashboard.State(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	var facts []string
	if len(q.filter.Tags) == 1 {
		tag := q.filter.Tags[0]
		list, err := services.Machines.List(ctx, r.Principal, core.MachineFilter{Tag: tag}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return nil, err
		}
		if list.Next == "" && len(list.Items) > 0 {
			owners := map[string]bool{}
			bad := 0
			for _, m := range list.Items {
				owners[m.Owner] = true
				if core.TroubleOf(m) != core.TroubleNone {
					bad++
				}
			}
			n := len(list.Items)
			text := "The tag " + core.Visible(tag, 40) + " has " + count(n, "machine", "machines")
			if o := list.Items[0].Owner; len(owners) == 1 && o != "" && n > 1 {
				text += ", and all of them belong to " + core.Visible(o, 60)
			}
			facts = append(facts, text+".")
			if bad == 0 {
				facts = append(facts, plural(n, "It was checked, so this is not a gap in the data.", "All %s were checked, so this is not a gap in the data."))
			} else {
				facts = append(facts, plural(bad, "1 of them was not checked, so something may be missing here.", "%s of them were not checked, so something may be missing here."))
			}
		}
	}
	if len(facts) == 0 {
		if state.NotChecked == 0 {
			facts = append(facts, "All machines were checked, so this is not a gap in the data.")
		} else {
			facts = append(facts, plural(state.NotChecked, "1 machine was not checked, so something may be missing here.", "%s machines were not checked, so something may be missing here."))
		}
	}
	out.Text = strings.Join(facts, " ")
	if len(tokens) > 1 {
		for _, t := range tokens {
			// Without this one filter.
			u, err := url.Parse(t.Href)
			if err != nil {
				continue
			}
			other, err := readFindingQuery(u.Query())
			if err != nil {
				continue
			}
			if q.path == "/fixes" && len(u.Query()["state"]) == 0 {
				other.filter.States = q.filter.States
			}
			n, err := services.Findings.Total(ctx, r.Principal, other.filter)
			if err != nil {
				return nil, err
			}
			if n.N > 0 && len(out.Actions) < 4 {
				out.Actions = append(out.Actions, Button{Href: t.Href, Text: "Take off " + t.Text + " (" + num(n.N) + ")"})
			}
		}
	}
	if len(tokens) > 0 {
		all := Button{Href: "/findings", Text: "All findings"}
		if q.path == "/fixes" {
			all = Button{Href: "/fixes", Text: "All updates"}
		}
		out.Actions = append(out.Actions, all)
	}
	return out, nil
}
