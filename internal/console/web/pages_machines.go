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

// Ways to group the list of machines.
const (
	groupOwner = "owner"
	groupUnit  = "unit"
	groupTag   = "tag"
	groupOS    = "os"
	groupNone  = "none"
)

// The list has rowsOfMachines on a page. Of the groups the first openGroups are
// open, each with its most urgent machines, and one that somebody opens has
// more of them.
const (
	rowsOfMachines = 25
	openGroups     = 3
	groupPeek      = 4
	groupRows      = 25
	// mostFiltered is how many machines a filter may leave for groups that have
	// the numbers of the findings too.
	mostFiltered = 5000
)

// machineQuery is the query of the list of machines. The page of one machine
// has the same query, so that it knows its place.
type machineQuery struct {
	url     url.Values
	filter  core.MachineFilter
	sort    core.MachineSort
	order   core.Order
	group   string
	columns []string
}

func readMachineQuery(q url.Values) (machineQuery, error) {
	out := machineQuery{url: with(q, "cursor", "", "from", "", "open", "", "limit", "", "selected", "")}
	var err error
	if out.filter, err = core.ParseMachineFilter(q, append(core.PageParameters(), "selected")...); err != nil {
		return out, err
	}
	if out.sort = core.MachineSort(q.Get("sort")); out.sort != "" && !slices.Contains(core.MachineSorts(), out.sort) {
		return out, core.Invalidf("sort", "Machines cannot be sorted by %q.", core.Visible(string(out.sort), 40))
	}
	if out.order, err = orderOf(q); err != nil {
		return out, err
	}
	if out.sort == "" { // the most urgent first
		out.sort, out.order = core.SortMachineFindings, core.Descending
	}
	if out.group = cmp.Or(q.Get("group"), groupNone); !contains([]string{groupNone, groupOwner, groupUnit, groupTag, groupOS}, out.group) {
		return out, core.Invalidf("group", "Machines cannot be grouped by %q.", core.Visible(out.group, 40))
	}
	for _, c := range q["columns"] {
		if _, ok := machineColumns[c]; !ok {
			return out, core.Invalidf("columns", "There is no column %q.", core.Visible(c, 40))
		}
		out.columns = append(out.columns, c)
	}
	return out, nil
}

func (q machineQuery) href(pairs ...string) string {
	return address("/machines", with(q.url, pairs...))
}

// one is the address of a machine that is opened from this list.
func (q machineQuery) one(id string) string {
	return address(machineHref(id), with(q.url, "columns", "", "group", ""))
}

func (q machineQuery) encoded() url.Values { return core.EncodeMachineFilter(q.filter) }

// machineColumns are the columns that a person can choose, by their name in
// the address.
var machineColumns = map[string]Column{
	"findings":   {Text: "Worst finding"},
	"exposed":    {Text: "Exposed", Cell: "r"},
	"late":       {Text: "Late", Cell: "r"},
	"open":       {Text: "Open", Cell: "r"},
	"access":     {Text: "Access"},
	"checked":    {Text: "Last good scan", Cell: "nw"},
	"owner":      {Text: "Owner"},
	"tag":        {Text: "Tag"},
	"address":    {Text: "Address"},
	"key":        {Text: "SSH key"},
	"importance": {Text: "Importance"},
	"internet":   {Text: "Internet"},
	"added":      {Text: "Added"},
	"next":       {Text: "Next scan"},
}

var machineColumnOrder = []string{"findings", "exposed", "late", "open", "access", "checked", "owner", "tag", "address", "key", "importance", "internet", "added", "next"}

// machineRow is one machine in a list.
type machineRow struct {
	core.Machine
	Now      time.Time // of the request
	Host     Host
	System   string
	Worst    string // the verdict of its worst open finding, "" without one
	Gap      string // how far the version data covers it, when that is not in full
	Open     int
	OpenHref string
	Exposed  int
	Late     int
	Used     bool // attackers use one of its flaws
	State    Mark // of the access
	LastGood LastGood
	Next     string
	Pick     bool
	Selected bool
	Cells    []findingCell
}

// machineGroup is one group of the list.
type machineGroup struct {
	ID, Key  string
	Head     Group // its name, the bar of its machines and the four numbers
	Machines int
	Shut     bool
	Open     string
	Rows     []machineRow
	More     int
	MoreHref string
}

// Name is what the links to a group call it.
func (g machineGroup) Name() string { return g.Head.Name }

// machinesPage is the data of pages/machines.html.
type machinesPage struct {
	Sub      string
	Strip    *machineStrip
	Saved    []SavedLink
	Filters  FilterForm
	Total    int
	All      int
	What     string
	Group    Segments
	Columns  *Columns
	Export   Export
	Head     []Column
	Rows     []machineRow
	Groups   []machineGroup
	Pager    Pager
	Bulk     *Bulk
	Query    string
	Empty    *Empty
	Operator bool
	Ways     []Line // to the first machine, while there is none
}

func (s *Server) machineList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, machineShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readMachineQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	all, err := services.Machines.Count(ctx, p, core.MachineFilter{}, core.GroupNothing)
	if err != nil {
		return err
	}
	page := machinesPage{Query: q.url.Encode(), Operator: p.Roles.Has(core.RoleOperator), All: oneCount(all).Machines}
	if page.All == 0 {
		page.Ways = []Line{{Icon: "machines", Tone: "a", Text: "Add one machine", Href: "/machines/new", Sub: "You give the address, run a few commands on the machine and compare its host key. It takes about five minutes"},
			{Icon: "file", Tone: "a", Text: "Import a list", Href: "/machines/import", Sub: "A CSV file with names and addresses. You see every line and its problem before anything is stored"},
			{Icon: "search", Tone: "a", Text: "Look for machines on a network", Href: "/discovery", Sub: "Provaset tries a few ports on the addresses of one network and shows who answers. It logs in nowhere"}}
		return s.Render(w, r, http.StatusOK, "machines-none", "Machines", page)
	}
	if page.Total = page.All; len(q.encoded()) > 0 {
		totals, err := services.Machines.Count(ctx, p, q.filter, core.GroupNothing)
		if err != nil {
			return err
		}
		page.Total = oneCount(totals).Machines
	}
	v := machineView{s: s, r: r, q: q, page: &page, selected: r.URL.Query()["selected"]}
	if v.board, err = services.Groups.Board(ctx, p, core.BoardQuery{By: boardBy[q.group]}); err != nil {
		return err
	}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	page.Sub = machinesSub(r.Now, oneCount(all), v.board, state.LastScanAt)
	saved, err := services.SavedFilters.Counts(ctx, p, core.FilterMachines)
	if err != nil {
		return err
	}
	page.Saved = machineSaved(saved)
	if page.Filters, err = s.machineFilters(ctx, r, q); err != nil {
		return err
	}
	if page.Total == 0 {
		if page.Empty, err = s.noMachineMatch(ctx, r, q); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "machines", "Machines", page)
	}
	if q.group == groupNone {
		page.Strip = newMachineStrip(v.board)
	}
	if err := v.build(ctx); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machines", "Machines", page)
}

// boardBy is the board that has the groups of the list. Without groups it is
// the one by owner, in which every machine stands once.
var boardBy = map[string]core.GroupBy{groupNone: core.ByOwner, groupOwner: core.ByOwner, groupUnit: core.ByUnit, groupTag: core.ByTag, groupOS: core.BySystem}

func oneCount(list []core.MachineCount) core.MachineCount {
	if len(list) == 0 {
		return core.MachineCount{}
	}
	return list[0]
}

// machineSaved are the links above the list. Machines that need a step from a
// person have a page of their own, which sorts them by it.
func machineSaved(list []core.FilterCount) []SavedLink {
	out := savedLinks(list)
	keep := out[:0]
	for i, x := range out {
		switch list[i].Filter.Query {
		case "checked=false":
			x.Href = "/access"
		case "read_less=true":
			x.Href = "/access#reduced"
		}
		if x.N > 0 || list[i].Filter.ID != "" {
			keep = append(keep, x)
		}
	}
	return keep
}

// machineView builds the list.
type machineView struct {
	s        *Server
	r        *Request
	q        machineQuery
	page     *machinesPage
	board    core.Board
	selected []string
	cells    []findingCell
}

func (v *machineView) build(ctx context.Context) error {
	page, q := v.page, v.q
	names, low := []string{"findings", "exposed", "late", "open", "access", "checked", "owner", "tag"}, []string{"tag"}
	standard := names
	if len(q.columns) > 0 {
		names, low = nil, nil
		for _, c := range machineColumnOrder {
			if contains(q.columns, c) {
				names = append(names, c)
			}
		}
	}
	if page.Operator {
		page.Head = append(page.Head, Column{Pick: true})
	}
	sorts := map[string]core.MachineSort{"findings": core.SortMachineFindings, "access": core.SortMachineAccess, "checked": core.SortMachineLastScan, "added": core.SortMachineCreated}
	head := func(c Column, sort core.MachineSort) Column {
		down := sort == core.SortMachineFindings || sort == core.SortMachineCreated
		if q.sort == sort {
			down = !bool(q.order)
			c.Sorted = map[core.Order]string{core.Ascending: "ascending", core.Descending: "descending"}[q.order]
		}
		c.Sort = q.href("sort", string(sort), "order", map[bool]string{true: "desc"}[down])
		return c
	}
	page.Head = append(page.Head, head(Column{Text: "Machine"}, core.SortMachineName))
	for _, name := range names {
		c := machineColumns[name]
		cell := findingCell{Name: name, Label: c.Text, Low: contains(low, name)}
		if cell.Low {
			c.Cell = strings.TrimSpace(c.Cell + " lo")
		}
		if sort := sorts[name]; sort != "" {
			c = head(c, sort)
		}
		page.Head = append(page.Head, c)
		v.cells = append(v.cells, cell)
	}
	v.tools(standard)
	if q.group != groupNone {
		return v.groups(ctx)
	}
	page.What = sortWords(q)
	at := v.r.Page()
	if v.r.URL.Query().Get("limit") == "" {
		if at.Limit = rowsOfMachines; page.Total <= 2*rowsOfMachines { // two pages are more work than one longer one
			at.Limit = 2 * rowsOfMachines
		}
	}
	list, err := v.s.opts.Services.Machines.List(ctx, v.r.Principal, q.filter, q.sort, q.order, at)
	if err != nil {
		return err
	}
	if page.Rows, err = v.rows(ctx, list.Items); err != nil {
		return err
	}
	page.Pager = newPager(v.r, len(list.Items), list.Next, count(page.Total, "machine", "machines"))
	return nil
}

func (v *machineView) tools(standard []string) {
	page, q := v.page, v.q
	segment := func(text, group string) Segment {
		value := group
		if group == groupNone {
			value = ""
		}
		return Segment{Text: text, Href: q.href("group", value), Current: q.group == group}
	}
	page.Group = Segments{Text: "Group by", Label: "Group by", Small: true, Items: []Segment{segment("Nothing", groupNone), segment("Owner", groupOwner), segment("Unit", groupUnit), segment("System", groupOS), segment("Tag", groupTag)}}
	on := standard
	if len(q.columns) > 0 {
		on = q.columns
	}
	page.Columns = &Columns{Action: "/machines", Keep: hiddenOf(q.url, "columns")}
	for _, name := range machineColumnOrder {
		page.Columns.Choices = append(page.Columns.Choices, Option{Value: name, Text: machineColumns[name].Text, Selected: contains(on, name)})
	}
	export := func(format string) string {
		return address("/machines/export", with(q.encoded(), "format", format))
	}
	page.Export = Export{What: count(page.Total, "machine", "machines"), Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if page.Operator {
		page.Bulk = &Bulk{Many: "machines", All: address("/machines/selection", q.encoded()), AllText: "Select all " + num(page.Total) + " that match the filter",
			Actions: []Option{{Value: "again", Text: "Check again"}, {Value: "access", Text: "Check access", Icon: "key"}, {Value: "owner", Text: "Set owner", Icon: "team"}, {Value: "tag", Text: "Add tag"}},
			More: []Option{{Value: "key", Text: "Use another key"}, {Value: "importance", Text: "Set importance"}, {Value: "internet", Text: "Set reachable from the internet"}, {Value: "pause", Text: "Pause scans"},
				{Value: "resume", Text: "Go on with scans"}, {Value: "remove", Text: "Remove"}}}
		if v.s.mayOpen(v.r.Principal, "/reports/basket") {
			page.Bulk.More = slices.Insert(page.Bulk.More, len(page.Bulk.More)-1, Option{Value: "add machine", Text: "Add to the report basket", To: "/reports/basket"})
		}
	}
}

// rows adds to machines what is open on them.
func (v *machineView) rows(ctx context.Context, list []core.Machine) ([]machineRow, error) {
	open, err := v.s.openOn(ctx, v.r, list)
	if err != nil {
		return nil, err
	}
	numbers, err := v.s.numbersOn(ctx, v.r, list)
	if err != nil {
		return nil, err
	}
	out := make([]machineRow, 0, len(list))
	for _, m := range list {
		row := newMachineRow(v.r.Now, m, open[m.ID])
		row.Late, row.Used = numbers[m.ID].Late, numbers[m.ID].Used > 0
		row.Host.Href = v.q.one(m.ID)
		row.Cells, row.Pick, row.Selected = v.cells, v.page.Operator, contains(v.selected, m.ID)
		if slices.ContainsFunc(v.cells, func(c findingCell) bool { return c.Name == "next" }) {
			next, err := v.s.opts.Services.Machines.NextScans(ctx, v.r.Principal, m.ID)
			if err != nil {
				return nil, err
			}
			if len(next) > 0 && !next[0].NextRunAt.IsZero() {
				row.Next = sentence(moment(v.r.Now, next[0].NextRunAt))
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func newMachineRow(now time.Time, m core.Machine, g core.MachineGroup) machineRow {
	row := machineRow{Machine: m, Now: now, Host: newHost(m.Name, machineHref(m.ID)), System: systemOf(m), State: accessMark(m), LastGood: newLastGood(now, m), Open: openIn(g),
		OpenHref: "/findings?machine=" + m.ID, Exposed: g.Verdicts[model.VerdictExposed]}
	if row.Worst = string(worstOf(g)); !m.LastGoodScanAt.IsZero() {
		row.Gap = gapOf(m)
	}
	return row
}

// gapOf says in a few words that a list of findings is not complete, and that an
// empty one says little. "" when the version data covers the machine in full, no
// containers run there and nothing runs since before its update.
func gapOf(m core.Machine) string {
	var gaps []string
	switch {
	case m.VersionState == core.VersionUndecided:
		gaps = append(gaps, "shows no version")
	case m.VersionState == core.VersionUnread:
		gaps = append(gaps, "packages not read")
	case m.VersionState == core.VersionNone:
		gaps = append(gaps, "no version data")
	case m.EndOfSupport != "":
		gaps = append(gaps, "release without support")
	case m.VersionState == core.VersionPartial:
		gaps = append(gaps, "compared in part")
	}
	if c := m.Containers; c.Open() {
		gaps = append(gaps, map[bool]string{true: c.Short() + " not checked", false: c.Short()}[c.Count > 0])
	}
	if len(m.OldPrograms) > 0 {
		waits := "waits for a restart"
		if !slices.ContainsFunc(m.OldPrograms, func(p core.OldProgram) bool { return !p.Removed }) {
			waits = "runs a removed program"
		}
		gaps = append(gaps, waits)
	}
	return sentence(strings.Join(gaps, ", "))
}

// openIn is how many findings of a group no exception covers. The lists show the
// others too, and nothing calls them open.
func openIn(g core.MachineGroup) int { return g.Findings - g.Accepted - g.FalseAlarms }

// worstOf is the most urgent verdict of a group that no exception covers.
func worstOf(g core.MachineGroup) model.Verdict {
	for _, v := range core.ShownVerdicts() {
		if g.Verdicts[v] > 0 {
			return v
		}
	}
	return ""
}

// openOn reads what is open on some machines, by their id.
func (s *Server) openOn(ctx context.Context, r *Request, list []core.Machine) (map[string]core.MachineGroup, error) {
	out := map[string]core.MachineGroup{}
	ids := make([]string, 0, len(list))
	for _, m := range list {
		ids = append(ids, m.ID)
	}
	for part := range slices.Chunk(ids, core.MaxPageSize) {
		groups, err := s.opts.Services.Findings.ByMachine(ctx, r.Principal, core.FindingFilter{States: listStates(), Machines: part}, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return nil, err
		}
		for _, g := range groups.Items {
			out[g.Machine.ID] = g
		}
	}
	return out, nil
}

// sortWords say in which order the list is.
func sortWords(q machineQuery) string {
	down := bool(q.order)
	switch q.sort {
	case core.SortMachineFindings:
		return map[bool]string{true: "the most urgent first", false: "the least urgent first"}[down]
	case core.SortMachineAccess:
		return map[bool]string{true: "those that are read best first", false: "those that could not be read first"}[down]
	case core.SortMachineLastScan:
		return map[bool]string{true: "the last one checked first", false: "the longest not checked first"}[down]
	case core.SortMachineCreated:
		return map[bool]string{true: "the last one added first", false: "the first one added first"}[down]
	}
	return map[bool]string{true: "by name, from Z to A", false: "by name"}[down]
}

// counts are the groups of the list with the number of their machines.
func (v *machineView) counts(ctx context.Context) ([]core.MachineCount, error) {
	machines, p, f := v.s.opts.Services.Machines, v.r.Principal, v.q.filter
	if v.q.group != groupUnit {
		return machines.Count(ctx, p, f, map[string]core.MachineGrouping{groupOwner: core.GroupOwner, groupTag: core.GroupTag, groupOS: core.GroupOS}[v.q.group])
	}
	// A unit is a tag with a name in front.
	tags, err := machines.Count(ctx, p, f, core.GroupTag)
	if err != nil {
		return nil, err
	}
	var out []core.MachineCount
	for _, t := range tags {
		if len(t.Key) > len(core.UnitTag) && strings.EqualFold(t.Key[:len(core.UnitTag)], core.UnitTag) {
			t.Key = t.Key[len(core.UnitTag):]
			out = append(out, t)
		}
	}
	if f.Unit != "" || f.NoUnit { // the filter leaves this one alone
		out = slices.DeleteFunc(out, func(c core.MachineCount) bool { return f.NoUnit || !strings.EqualFold(c.Key, f.Unit) })
		if f.Unit != "" {
			return out, nil
		}
	}
	f.NoUnit = true
	none, err := machines.Count(ctx, p, f, core.GroupNothing)
	if err != nil {
		return nil, err
	}
	if c := oneCount(none); c.Machines > 0 {
		out = append(out, c)
	}
	return out, nil
}

// groups shows the machines by owner, unit, tag or system. The numbers of a
// group count its findings, as those of the list of findings do, and the last
// one its machines without a good last scan.
func (v *machineView) groups(ctx context.Context) error {
	services, p, q := v.s.opts.Services, v.r.Principal, v.q
	counts, err := v.counts(ctx)
	if err != nil {
		return err
	}
	by := boardBy[q.group]
	filter, whole := core.FindingFilter{}, len(q.encoded()) == 0
	if !whole && v.page.Total <= mostFiltered {
		list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
			return services.Machines.List(ctx, p, q.filter, core.SortMachineName, core.Ascending, page)
		}, mostFiltered)
		if err != nil {
			return err
		}
		for _, m := range list {
			filter.Machines = append(filter.Machines, m.ID)
		}
	}
	numbers, place := map[string]core.GroupNumbers{}, map[string]int{}
	if whole || len(filter.Machines) > 0 {
		groups, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Group], error) {
			list, err := services.Groups.Findings(ctx, p, core.GroupQuery{By: by, Filter: filter, Open: []string{}}, page)
			return list.List, err
		}, mostFiltered)
		if err != nil {
			return err
		}
		for i, g := range groups {
			k := core.FoldKey(by, g.Key)
			numbers[k], place[k] = g.GroupNumbers, i
		}
	}
	states := v.states(filter.Machines, whole)
	last := len(place)
	at := func(c core.MachineCount) int {
		if i, ok := place[core.FoldKey(by, c.Key)]; ok {
			return i
		}
		return last // nothing is open there, and every machine was read
	}
	slices.SortStableFunc(counts, func(a, b core.MachineCount) int { return cmp.Or(at(a)-at(b), b.Exposed-a.Exposed) })

	none := map[string]string{groupOwner: "No owner", groupUnit: "No unit", groupTag: "No tag", groupOS: "System not known"}[q.group]
	open := v.r.URL.Query().Get("open")
	for i, c := range counts {
		key := "g." + c.Key
		k := core.FoldKey(by, c.Key)
		n := numbers[k]
		g := machineGroup{ID: "g-" + itoa(i+1), Key: key, Machines: c.Machines, Head: Group{Name: cmp.Or(core.Visible(c.Key, 100), none), Sub: count(c.Machines, "machine", "machines"), Numbers: groupNumbers(n.Exposed, n.Used, n.Late, c.NotChecked)}}
		if len(place) == 0 && !whole { // too many for the numbers of the findings
			g.Head.Numbers = g.Head.Numbers[3:]
		}
		if states[k] != nil {
			bar := stateBar("", states[k])
			g.Head.Bar = &bar
		}
		filter := with(q.url, "group", "")
		filter[q.group] = []string{c.Key}
		g.MoreHref = address("/machines", filter)
		g.Open = q.href("open", key) + "#" + g.ID
		rows := groupPeek
		if g.Shut = i >= openGroups; open != "" {
			g.Shut, rows = key != open, groupRows
		}
		if !g.Shut {
			f, err := core.ParseMachineFilter(filter, core.PageParameters()...)
			if err != nil {
				return err
			}
			list, err := services.Machines.List(ctx, p, f, q.sort, q.order, core.Page{Limit: rows})
			if err != nil {
				return err
			}
			if g.Rows, err = v.rows(ctx, list.Items); err != nil {
				return err
			}
			g.More = max(0, c.Machines-len(g.Rows))
		}
		v.page.Groups = append(v.page.Groups, g)
	}
	v.page.What = count(len(counts), "group", "groups") + ", " + sortWords(q)
	return nil
}

// states are the machines of each group by their worst state. nil is a group
// that is not known: above core.MaxMarks machines the board has no single ones,
// so it says nothing about those that a filter leaves.
func (v *machineView) states(ids []string, whole bool) map[string]map[core.BoardState]int {
	out := map[string]map[core.BoardState]int{}
	if !whole && v.board.Bars {
		return out
	}
	some := map[string]bool{}
	for _, id := range ids {
		some[id] = true
	}
	for _, g := range v.board.Groups {
		n := g.Counts
		if !whole {
			n = map[core.BoardState]int{}
			for _, m := range g.Marks {
				if some[m.ID] {
					n[m.State]++
				}
			}
		}
		if len(n) > 0 {
			out[core.FoldKey(v.board.By, g.Key)] = n
		}
	}
	return out
}

// ---------- the filters ----------

var machineShortForms = map[string]func(q url.Values, v string){
	"is.owner": findingShortForms["is.owner"],
	"is.access": func(q url.Values, v string) {
		switch v {
		case "full", "reduced":
			q.Set("access", v)
		case "less":
			q.Set("read_less", "true")
		case "login":
			q.Set("error", string(core.ErrorLogin))
		case "connection":
			q.Set("error", string(core.ErrorUnreachable))
		case "key":
			q.Set("host_key", string(core.HostKeyChanged))
		case "never":
			q.Set("problem", string(core.ProblemNeverScanned))
		}
	},
	"keep": findingShortForms["keep"],
}

// machineAccessWords names the choices of the field "Access".
var machineAccessWords = []Option{{Value: "full", Text: "Full"}, {Value: "reduced", Text: "Something not read"}, {Value: "less", Text: "Less than before"}, {Value: "login", Text: "Login failed"},
	{Value: "connection", Text: "No connection"}, {Value: "key", Text: "Host key changed"}, {Value: "never", Text: "Never scanned"}}

// accessChoice is the choice that a filter stands for, "" when it is none.
func accessChoice(f core.MachineFilter) string {
	switch {
	case f.ReadLess:
		return "less"
	case f.Access == core.AccessFull, f.Access == core.AccessReduced:
		return string(f.Access)
	case f.ErrorKind == core.ErrorLogin:
		return "login"
	case f.ErrorKind == core.ErrorUnreachable:
		return "connection"
	case f.HostKey == core.HostKeyChanged:
		return "key"
	case f.Problem == core.ProblemNeverScanned:
		return "never"
	}
	return ""
}

var findingsWords = []Option{{Value: string(core.FindingsExposed), Text: "Exposed"}, {Value: string(core.FindingsByVersion), Text: "Exposed by version"}, {Value: string(core.FindingsOther), Text: "Other open findings"},
	{Value: string(core.FindingsNone), Text: "Nothing open"}}

func (s *Server) machineFilters(ctx context.Context, r *Request, q machineQuery) (FilterForm, error) {
	p, services, f, u := r.Principal, s.opts.Services, q.filter, q.url
	owners, err := s.ownerNames(ctx, r)
	if err != nil {
		return FilterForm{}, err
	}
	tags, err := services.Machines.Tags(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	systems, err := services.Machines.Count(ctx, p, core.MachineFilter{}, core.GroupOS)
	if err != nil {
		return FilterForm{}, err
	}
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return FilterForm{}, err
	}
	form := FilterForm{Action: "/machines", Text: f.Query, Hint: "Name, address, note", Clear: address("/machines", keepView(u))}
	if len(q.encoded()) > 0 {
		form.Save = address("/machines/save-filter", q.encoded())
	}
	for _, name := range sortedKeys(keepView(u)) {
		for _, v := range u[name] {
			form.Keep = append(form.Keep, Hidden{name, v})
		}
	}
	for _, name := range []string{"lost", "trouble", "checked", "unit", "restart"} {
		for _, v := range u[name] {
			form.Keep = append(form.Keep, Hidden{name, v})
		}
	}
	access := accessChoice(f)
	if access == "" { // a state that the form does not offer
		for _, name := range []string{"access", "error", "host_key", "problem"} {
			for _, v := range u[name] {
				form.Keep = append(form.Keep, Hidden{name, v})
			}
		}
	}
	option := func(v, t string) Option { return Option{Value: v, Text: t} }
	var owned, tagged, systemed, keyed []Option
	for _, o := range owners {
		owned = append(owned, option("="+o, core.Visible(o, 60)))
	}
	owned = append(owned, option("none", "No owner"))
	for _, t := range tags {
		tagged = append(tagged, option(t.Tag, core.Visible(t.Tag, 60)))
	}
	for _, o := range systems {
		if o.Key != "" {
			systemed = append(systemed, option(o.Key, core.Visible(o.Key, 60)))
		}
	}
	for _, k := range keys {
		keyed = append(keyed, option(k.ID, core.Visible(k.Name, 60)))
	}
	var owner, accessed []string
	if f.Owner != "" {
		owner = []string{"=" + f.Owner}
	} else if f.NoOwner {
		owner = []string{"none"}
	}
	if access != "" {
		accessed = []string{access}
	}
	form.Fields = []Field{
		choose(&form, "findings", "findings", "Open findings", "Any", findingsWords, u["findings"]),
		choose(&form, "access", "is.access", "Access", "Any", machineAccessWords, accessed),
		choose(&form, "owner", "is.owner", "Owner", "Anyone", owned, owner),
	}
	form.Wider = []Field{
		choose(&form, "tag", "tag", "Tag", "Any", tagged, u["tag"]),
		choose(&form, "os", "os", "System", "Any", systemed, u["os"]),
		choose(&form, "support", "unsupported", "Support", "Any", []Option{option("true", "Ended for everybody"), option("false", "Gets security fixes")}, u["unsupported"]),
		choose(&form, "how", "kind", "Reached by", "Any", []Option{option("ssh", "SSH"), option("web", "Web address"), option("rootfs", "Mounted file system")}, u["kind"])}
	if len(keyed) > 0 {
		form.Wider = append(form.Wider, choose(&form, "key", "credential", "SSH key", "Any", keyed, u["credential"]))
	}
	form.Wider = append(form.Wider,
		choose(&form, "importance", "importance", "Importance", "Any", []Option{option("high", "High"), option("normal", "Normal"), option("low", "Low")}, u["importance"]),
		choose(&form, "net", "internet", "On the internet", "Any", []Option{option("yes", "Yes"), option("no", "No"), option("unknown", "Not known")}, u["internet"]),
		choose(&form, "enabled", "enabled", "Scans", "Any", []Option{option("true", "On"), option("false", "Paused")}, u["enabled"]),
		choose(&form, "added", "added_within", "Added", "Any time", []Option{option("7", "In the last 7 days"), option("30", "In the last 30 days")}, u["added_within"]),
		choose(&form, "versions", "versions", "Version data", "Any", versionWords, u["versions"]),
		choose(&form, "containers", "containers", "Containers", "Any", containerWords, u["containers"]))
	form.Tokens = machineTokens(q, keys)
	return form, nil
}

// versionWords say how far the version data covers a machine.
var versionWords = []Option{{Value: string(core.VersionFull), Text: "Covers it"}, {Value: string(core.VersionPartial), Text: "Covers it in part"}, {Value: string(core.VersionNone), Text: "None for its system"},
	{Value: string(core.VersionUnread), Text: "Packages could not be read"}, {Value: string(core.VersionUndecided), Text: "Web server without a version"}}

// containerWords say what a scan noticed of the containers on a machine.
var containerWords = []Option{{Value: string(core.ContainersRun), Text: "Some run"}, {Value: string(core.ContainersNotKnown), Text: "Not known"}}

// machineTokens are the filters that are set, in the words of the form.
func machineTokens(q machineQuery, keys []core.Credential) []Token {
	f := q.filter
	var out []Token
	add := func(name, value string, params ...string) {
		if value == "" {
			return
		}
		pairs := []string{}
		for _, n := range params {
			pairs = append(pairs, n, "")
		}
		out = append(out, Token{Text: name + ": " + core.Visible(value, 100), Href: q.href(pairs...)})
	}
	word := func(list []Option, value string) string {
		for _, o := range list {
			if o.Value == value {
				return o.Text
			}
		}
		return value
	}
	add("Text", f.Query, "q")
	if f.Findings != "" {
		add("Open findings", word(findingsWords, string(f.Findings)), "findings")
	}
	if a := accessChoice(f); a != "" {
		add("Access", word(machineAccessWords, a), "access", "error", "host_key", "problem", "read_less")
	} else {
		if f.Access != "" {
			add("Access", core.AccessLabel(f.Access), "access")
		}
		if f.ErrorKind != "" {
			add("Access", core.ErrorKindLabel(f.ErrorKind), "error")
		}
		if f.HostKey != "" {
			add("Host key", map[core.HostKeyStatus]string{core.HostKeyNone: "Not fetched yet", core.HostKeyWaiting: "Waits for approval", core.HostKeyApproved: "Approved", core.HostKeyRefused: "Refused"}[f.HostKey], "host_key")
		}
		if f.Problem != "" {
			add("Access", "Not read by the last scan", "problem")
		}
	}
	if f.Trouble != "" {
		add("Access", troubleMark(f.Trouble).Text, "trouble")
	}
	if f.Checked != nil {
		add("Last scan", map[bool]string{true: "Checked", false: "Not checked"}[*f.Checked], "checked")
	}
	if f.Versions != "" {
		add("Version data", word(versionWords, string(f.Versions)), "versions")
	}
	if f.Containers != "" {
		add("Containers", word(containerWords, string(f.Containers)), "containers")
	}
	if f.Unsupported != nil {
		add("Support", map[bool]string{true: "Ended for everybody", false: "Gets security fixes"}[*f.Unsupported], "unsupported")
	}
	if f.WaitsForRestart {
		add("Update", "Waits for a restart", "restart")
	}
	if f.LostFact != "" {
		add("No longer readable", sourceName(f.LostFact), "lost")
	}
	add("Owner", f.Owner, "owner")
	if f.NoOwner {
		add("Owner", "No owner", "owner")
	}
	add("Tag", f.Tag, "tag")
	if f.NoTag {
		add("Tag", "No tag", "tag")
	}
	add("Unit", f.Unit, "unit")
	if f.NoUnit {
		add("Unit", "No unit", "unit")
	}
	add("System", f.OS, "os")
	if f.NoOS {
		add("System", "Not known", "os")
	}
	if f.Kind != "" {
		add("Reached by", map[core.AccessKind]string{core.AccessSSH: "SSH", core.AccessWeb: "Web address", core.AccessRootfs: "Mounted file system"}[f.Kind], "kind")
	}
	if f.CredentialID != "" {
		name := "one key"
		for _, k := range keys {
			if k.ID == f.CredentialID {
				name = k.Name
			}
		}
		add("SSH key", name, "credential")
	}
	if f.Importance != "" {
		add("Importance", importanceLabel(f.Importance), "importance")
	}
	if f.Internet != "" {
		add("On the internet", map[core.Reach]string{core.ReachYes: "Yes", core.ReachNo: "No", core.ReachUnknown: "Not known"}[f.Internet], "internet")
	}
	if f.Enabled != nil {
		add("Scans", map[bool]string{true: "On", false: "Paused"}[*f.Enabled], "enabled")
	}
	if f.AddedWithin > 0 {
		add("Added", "In the last "+count(f.AddedWithin, "day", "days"), "added_within")
	}
	return out
}

// noMachineMatch is the empty state of a filter that nothing matches.
func (s *Server) noMachineMatch(ctx context.Context, r *Request, q machineQuery) (*Empty, error) {
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return nil, err
	}
	tokens := machineTokens(q, keys)
	out := &Empty{Head: "No machine matches the filter", Icon: "search"}
	switch len(tokens) {
	case 0, 1:
	case 2:
		out.Head = "No machine matches both filters"
	default:
		out.Head = "No machine matches all " + itoa(len(tokens)) + " filters"
	}
	found := false
	if len(tokens) > 1 {
		for _, t := range tokens {
			u, err := url.Parse(t.Href)
			if err != nil {
				continue
			}
			other, err := readMachineQuery(u.Query())
			if err != nil {
				continue
			}
			list, err := s.opts.Services.Machines.Count(ctx, r.Principal, other.filter, core.GroupNothing)
			if err != nil {
				return nil, err
			}
			if n := oneCount(list).Machines; n > 0 && len(out.Actions) < 4 {
				found = true
				out.Actions = append(out.Actions, Button{Href: t.Href, Text: "Take off " + t.Text + " (" + num(n) + ")"})
			}
		}
	}
	out.Text = "Take a filter off, or look for a part of the name."
	if found {
		out.Text = "With one filter less, some machines match."
	}
	if len(out.Actions) == 0 {
		out.Actions = []Button{{Href: "/machines", Text: "All machines"}}
	}
	return out, nil
}

// machineExport streams the machines that a filter leaves.
func (s *Server) machineExport(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	delete(q, "format")
	f, err := core.ParseMachineFilter(q, core.PageParameters()...)
	if err != nil {
		return err
	}
	return s.export(w, r, "machines", func(opts core.ExportOptions, out *lazyFile) error {
		_, err := s.opts.Services.Machines.Export(r.Context(), r.Principal, f, opts, out)
		return err
	})
}

// export writes a list as a file in the format that the address names.
func (s *Server) export(w http.ResponseWriter, r *Request, what string, write func(opts core.ExportOptions, out *lazyFile) error) error {
	format := core.ExportFormat(cmp.Or(r.URL.Query().Get("format"), string(core.ExportCSV)))
	contentType := exportTypes[format]
	if contentType == "" {
		return core.Invalidf("format", "An export is csv, xlsx or json.")
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: contentType, name: "provaset-" + what + "-" + r.Now.UTC().Format(time.DateOnly) + "." + string(format)}
	if err := write(core.ExportOptions{Format: format}, out); err != nil {
		return err
	}
	out.start() // an export without a row is a file too
	return nil
}
