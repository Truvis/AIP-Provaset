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

// Ways to group the list of findings.
const (
	byDetection = "detection"
	byMachine   = "machine"
	byUpdate    = "update"
	byNothing   = "none"
)

const (
	// manyFindings is how many a page shows with every group open. Above it
	// the groups are closed, one is open, and the list is grouped by update.
	manyFindings = core.MaxPageSize
	// groupsPerPage and rowsOfGroup are for such a list.
	groupsPerPage = 25
	rowsOfGroup   = 12
)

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
	group  string
	// columns are the chosen ones, nil for those of the view.
	columns []string
}

// listStates are the states that the list shows when none is named: what is
// open, and what is open with an accepted risk.
func listStates() []core.FindingState {
	return []core.FindingState{core.FindingOpen, core.FindingAccepted}
}

// readFindingQuery reads the query of a list or of a finding opened from one.
func readFindingQuery(q url.Values) (findingQuery, error) {
	out := findingQuery{url: with(q, "cursor", "", "from", "", "open", "", "panel", "", "limit", "", "selected", "")}
	var err error
	if out.filter, err = core.ParseFindingFilter(q, append(core.PageParameters(), "selected")...); err != nil {
		return out, err
	}
	if len(out.filter.States) == 0 {
		out.filter.States = listStates()
	}
	out.sort = core.FindingSort(q.Get("sort"))
	if out.sort != "" && !slices.Contains(core.FindingSorts(), out.sort) {
		return out, core.Invalidf("sort", "Findings cannot be sorted by %q.", core.Visible(string(out.sort), 40))
	}
	if out.order, err = orderOf(q); err != nil {
		return out, err
	}
	if out.group = q.Get("group"); !contains([]string{"", byDetection, byMachine, byUpdate, byNothing}, out.group) {
		return out, core.Invalidf("group", "Findings cannot be grouped by %q.", core.Visible(out.group, 40))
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
	return address("/findings/"+id, with(q.url, "group", q.group))
}

// ordering is the order of the list. Without groups it begins with what is
// due first, in a group with what is most urgent.
func (q findingQuery) ordering() (core.FindingSort, core.Order) {
	switch {
	case q.group != byNothing:
		return core.SortFindingUrgency, core.Descending
	case q.sort == "":
		return core.SortFindingDue, core.Ascending
	}
	return q.sort, q.order
}

// encoded is the filter with its states, for places that know no default: an
// export, a saved filter, "select all that match".
func (q findingQuery) encoded() url.Values { return core.EncodeFindingFilter(q.filter) }

// findingColumns are the columns that a person can choose, by their name in
// the address.
var findingColumns = map[string]Column{
	"machine":    {Text: "Machine", Class: "c-machine"},
	"verdict":    {Text: "Verdict", Class: "c-verdict"},
	"priority":   {Text: "Priority", Class: "c-prio"},
	"exploited":  {Text: "Exploited", Class: "c-kev"},
	"installed":  {Text: "Installed", Class: "c-ver"},
	"fixed":      {Text: "Fixed in", Class: "c-ver"},
	"owner":      {Text: "Owner", Class: "c-owner"},
	"due":        {Text: "Due", Class: "c-due"},
	"first_seen": {Text: "First seen", Class: "w-104"},
	"severity":   {Text: "Severity", Class: "c-prio"},
	"work":       {Text: "Work", Class: "w-136"},
	"ticket":     {Text: "Ticket", Class: "w-104"},
	"checked":    {Text: "Last checked", Class: "w-128"},
}

// columnsOf are the columns of a view and those that a narrow window leaves
// out.
func columnsOf(group string, panel bool) (names, low []string) {
	switch {
	case panel:
		return []string{"verdict", "priority", "due"}, []string{"priority"}
	case group == byMachine:
		return []string{"verdict", "priority", "fixed", "owner", "due"}, nil
	case group == byNothing:
		return []string{"machine", "verdict", "priority", "exploited", "owner", "due"}, []string{"owner"}
	case group == byUpdate: // the head of the group has the version
		return []string{"machine", "verdict", "priority", "owner", "due"}, []string{"owner"}
	}
	return []string{"verdict", "priority", "installed", "fixed", "owner", "due"}, []string{"installed"}
}

// columnOrder is the order of the columns, whatever the address says.
var columnOrder = []string{"machine", "verdict", "priority", "severity", "exploited", "installed", "fixed", "work", "ticket", "owner", "first_seen", "checked", "due"}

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
	// Name is the machine in a list by detection, and nil where the finding
	// names the row.
	Name *Host
	Href string
	// Open is set beside the panel: the address that shows the finding there.
	Open     string
	On       Host // the machine, for a column of its own
	System   string
	Versions Versions
	Due      Due
	Selected bool
	Here     bool
	Cells    []findingCell
	Pick     bool
}

// findingGroup is one group of the list.
type findingGroup struct {
	ID string
	// Key is what a box for the whole group sends: "detection:CVE-...".
	Key string
	// Title is a detection, Host a machine, Fix an update.
	Title string
	Host  *Host
	Fix   *core.FixGroup
	// Meta are quiet facts beside the title.
	Code           string // a CVE id
	System         string
	CheckedAt      time.Time
	UncheckedSince time.Time
	KEV            bool
	Unreviewed     bool
	Parts          []part
	N, Machines    int
	// Shut is a group whose rows are not on the page, Open the address that
	// shows them.
	Shut bool
	Open string
	Rows []findingRow
	// More is how many rows are left out, and MoreHref where they are.
	More     int
	MoreHref string
	Href     string
}

// findingsPage is the data of pages/findings.html.
type findingsPage struct {
	Saved    []SavedLink
	Filters  FilterForm
	Total    core.FindingTotal
	What     string
	Group    Segments
	Columns  *Columns
	Panel    string // the address that opens or closes the panel, "" without one
	InPanel  bool
	Export   Export
	Head     []Column
	Span     int
	Groups   []findingGroup
	Rows     []findingRow
	Pager    Pager
	Bulk     *Bulk
	Query    string
	Empty    *Empty
	Nothing  bool
	Finding  *findingPage // in the panel
	Close    string
	Operator bool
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
	page := findingsPage{Query: q.url.Encode(), Operator: p.Roles.Has(core.RoleOperator)}
	if page.Total, err = services.Findings.Total(ctx, p, q.filter); err != nil {
		return err
	}
	saved, err := services.SavedFilters.Counts(ctx, p, core.FilterFindings)
	if err != nil {
		return err
	}
	page.Saved = savedLinks(saved)
	if page.Total.N == 0 {
		nothing, err := s.nothingScanned(ctx, r)
		if err != nil {
			return err
		}
		if nothing != nil {
			page.Nothing, page.Empty, page.Saved = true, nothing, nil
			return s.Render(w, r, http.StatusOK, "findings", "Findings", page)
		}
	}
	if page.Filters, err = s.findingFilters(ctx, r, q); err != nil {
		return err
	}
	if page.Total.N == 0 {
		if page.Empty, err = s.noMatch(ctx, r, q); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "findings", "Findings", page)
	}
	many := page.Total.More || page.Total.N > manyFindings
	if q.group == "" {
		q.group = byDetection
		if many {
			q.group = byUpdate
		}
	}
	v := findingView{s: s, r: r, q: q, page: &page, many: many, selected: r.URL.Query()["selected"], now: r.Now}
	v.panel = r.URL.Query().Get("panel") == "1" && q.group == byDetection && !many
	if err := v.build(ctx); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "findings", "Findings", page)
}

// findingView builds the list.
type findingView struct {
	s        *Server
	r        *Request
	q        findingQuery
	page     *findingsPage
	many     bool
	panel    bool
	selected []string
	now      time.Time
	cells    []findingCell
}

func (v *findingView) build(ctx context.Context) error {
	page, q := v.page, v.q
	names, low := columnsOf(q.group, v.panel)
	standard := names
	if len(q.columns) > 0 && !v.panel {
		names = nil
		if q.group == byNothing || q.group == byUpdate {
			names = []string{"machine"}
		}
		for _, c := range columnOrder {
			if contains(q.columns, c) && !contains(names, c) {
				names = append(names, c)
			}
		}
		low = nil
	}
	if page.Operator {
		page.Head = append(page.Head, Column{Class: "c-pick", Pick: true})
	}
	first := Column{Text: "Finding"}
	if q.group == byDetection { // the head of the group names the flaw
		first.Text = "Machine"
	}
	page.Head = append(page.Head, first)
	sorts := map[string]core.FindingSort{"machine": core.SortFindingMachine, "verdict": core.SortFindingUrgency, "exploited": core.SortFindingUrgency, "priority": core.SortFindingPriority, "due": core.SortFindingDue, "first_seen": core.SortFindingFirstSeen, "checked": core.SortFindingLastSeen}
	// Without groups the list has an order that a person can change.
	flat := q.group == byNothing
	order, desc := q.ordering()
	head := func(c Column, sort core.FindingSort) Column {
		if !flat || sort == "" || c.Cell == "lo" {
			return c
		}
		down := sort == core.SortFindingUrgency || sort == core.SortFindingPriority || sort == core.SortFindingLastSeen // what matters most first
		// Known exploited comes first in this order, then the verdict.
		if order == sort && !(sort == core.SortFindingUrgency && c.Text == findingColumns["verdict"].Text && contains(names, "exploited")) {
			down = !bool(desc)
			c.Sorted = map[core.Order]string{core.Ascending: "ascending", core.Descending: "descending"}[desc]
		}
		c.Sort = q.href("sort", string(sort), "order", map[bool]string{true: "desc"}[down])
		return c
	}
	if flat {
		page.Head[len(page.Head)-1] = head(first, core.SortFindingDetection)
	}
	for _, name := range names {
		c := findingColumns[name]
		cell := findingCell{Name: name, Label: c.Text, Low: contains(low, name)}
		if name == "exploited" {
			cell.Label = "Known exploited"
		}
		if cell.Low {
			c.Class, c.Cell = c.Class+" lo", "lo"
		}
		page.Head = append(page.Head, head(c, sorts[name]))
		v.cells = append(v.cells, cell)
	}
	page.Span = len(names) + 1
	v.tools(standard)
	switch {
	case flat:
		return v.flat(ctx, order, desc)
	case v.many:
		return v.closedGroups(ctx)
	}
	return v.openGroups(ctx)
}

// tools are what stands beside the number of findings.
func (v *findingView) tools(standard []string) {
	page, q := v.page, v.q
	items := []Segment{{Text: "Detection", Href: q.href("group", byDetection), Current: q.group == byDetection}, {Text: "Machine", Href: q.href("group", byMachine), Current: q.group == byMachine},
		{Text: "Update", Href: q.href("group", byUpdate), Current: q.group == byUpdate}, {Text: "Nothing", Href: q.href("group", byNothing), Current: q.group == byNothing}}
	page.Group = Segments{Text: "Group by", Label: "Group by", Items: items}
	if !v.panel {
		c := &Columns{Action: "/findings", Keep: hiddenOf(q.url, "columns")}
		on := standard
		if len(q.columns) > 0 {
			on = q.columns
		}
		for _, name := range []string{"verdict", "priority", "installed", "fixed", "owner", "due", "first_seen", "severity", "work", "ticket", "checked"} {
			text := findingColumns[name].Text
			if name == "severity" {
				text += " (CVSS)" // the head of the column has no room for it
			}
			c.Choices = append(c.Choices, Option{Value: name, Text: text, Selected: contains(on, name)})
		}
		page.Columns = c
	}
	if q.group == byDetection && !v.many {
		page.InPanel = v.panel
		if page.Panel = q.href("panel", "1"); v.panel {
			page.Panel = q.href()
		}
	}
	export := func(format string) string {
		return address("/findings/export", with(q.encoded(), "format", format))
	}
	n := count(page.Total.N, "finding", "findings")
	if page.Total.More {
		n = "More than " + n
	}
	page.Export = Export{What: n, Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if page.Operator {
		all := "Select all " + num(page.Total.N) + " that match the filter"
		if page.Total.More {
			all = "Select everything that matches the filter"
		}
		page.Bulk = &Bulk{Many: "findings", All: address("/findings/selection", q.encoded()), AllText: all, Actions: []Option{{Value: "again", Text: "Check again"}, {Value: "owner", Text: "Set owner"},
			{Value: "due", Text: "Set due date"}, {Value: "note", Text: "Add note"}, {Value: "accept", Text: "Accept risk"}, {Value: "alarm", Text: "False alarm"}}}
	}
}

// row makes one row. machine says whether the machine names it.
func (v *findingView) row(f core.Finding, machine bool) findingRow {
	out := findingRow{Finding: f, Now: v.now, Href: v.q.one(f.ID), System: f.OS, Versions: newVersions(f.InstalledVersion, f.FixedVersion), Due: newDue(v.now, f), Cells: v.cells,
		Selected: contains(v.selected, f.ID), Pick: v.page.Operator}
	if f.Kind == core.AccessWeb {
		out.System = "web address"
	}
	if v.panel {
		out.Open = out.Href
		out.Href = v.q.href("panel", "1", "open", f.ID)
	}
	if machine {
		h := newHost(f.Machine.Name, out.Href)
		h.Open = out.Open
		out.Name = &h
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
	for _, f := range list.Items {
		v.page.Rows = append(v.page.Rows, v.row(f, false))
	}
	words := map[core.FindingSort][2]string{core.SortFindingUrgency: {"The least urgent first", "The most urgent first"}, core.SortFindingPriority: {"The lowest priority first", "The highest priority first"},
		core.SortFindingDue: {"Earliest due date first", "Latest due date first"}, core.SortFindingFirstSeen: {"The oldest first", "The newest first"}, core.SortFindingLastSeen: {"The last checks last", "The last checks first"},
		core.SortFindingClosed: {"By the day they were closed", "The last closed first"}, core.SortFindingDetection: {"By detection", "By detection, backwards"}, core.SortFindingMachine: {"By machine", "By machine, backwards"}}[order]
	if v.page.What = words[0]; desc == core.Descending {
		v.page.What = words[1]
	}
	v.page.Pager = newPager(v.r, len(list.Items), list.Next, v.ofAll("finding", "findings"))
	return nil
}

func (v *findingView) ofAll(one, many string) string {
	if v.page.Total.More {
		return "more than " + count(v.page.Total.N, one, many)
	}
	return count(v.page.Total.N, one, many)
}

// openGroups shows every group with all of its rows. It is for lists that fit
// on a page.
func (v *findingView) openGroups(ctx context.Context) error {
	findings, p := v.s.opts.Services.Findings, v.r.Principal
	list, err := findings.List(ctx, p, v.q.filter, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	groups, _, err := v.groups(ctx, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	sortForWork(list.Items)
	place := map[string]int{}
	for i, g := range groups {
		place[g.Key] = i
	}
	for _, f := range list.Items {
		if i, ok := place[v.keyOf(f)]; ok {
			g := &groups[i]
			if v.q.group == byMachine {
				g.UncheckedSince = f.UncheckedSince
				f.UncheckedSince = time.Time{} // the head of the group says it
			}
			g.Rows = append(g.Rows, v.row(f, v.q.group == byDetection))
		}
	}
	v.page.Groups = groups
	v.page.What = v.inGroups(len(groups), false)
	v.page.Pager = Pager{From: 1, To: len(list.Items), Of: v.ofAll("finding", "findings")}
	if v.panel {
		return v.beside(ctx)
	}
	return nil
}

func (v *findingView) inGroups(n int, more bool) string {
	words := map[string][3]string{byDetection: {"in ", "detection", "detections"}, byMachine: {"on ", "machine", "machines"}, byUpdate: {"in ", "group", "groups"}}[v.q.group]
	if more {
		return words[0] + "more than " + count(n, words[1], words[2])
	}
	return words[0] + count(n, words[1], words[2])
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

// keyOf is the key of the group that a finding is in.
func (v *findingView) keyOf(f core.Finding) string {
	switch v.q.group {
	case byMachine:
		return "machine:" + f.Machine.ID
	case byUpdate:
		return "fix:" + f.Fix.Key()
	}
	return "detection:" + f.DetectionID
}

// groups reads one page of groups without their rows.
func (v *findingView) groups(ctx context.Context, page core.Page) (out []findingGroup, next string, err error) {
	findings, p, f := v.s.opts.Services.Findings, v.r.Principal, v.q.filter
	switch v.q.group {
	case byMachine:
		list, err := findings.ByMachine(ctx, p, f, page)
		if err != nil {
			return nil, "", err
		}
		for _, g := range list.Items {
			h := newHost(g.Machine.Name, "/machines/"+g.Machine.ID)
			out = append(out, findingGroup{ID: "m-" + g.Machine.ID, Key: "machine:" + g.Machine.ID, Host: &h, System: cmp.Or(g.OS, "web address"), CheckedAt: g.CheckedAt, UncheckedSince: g.UncheckedSince,
				KEV: g.KEV > 0, Parts: parts(g.Verdicts, g.Accepted, g.FalseAlarms), N: g.Findings, Machines: 1, MoreHref: "/machines/" + g.Machine.ID})
		}
		return out, list.Next, nil
	case byUpdate:
		if len(f.States) == 0 {
			f.States = listStates()
		}
		list, err := findings.Fixes(ctx, p, f, page)
		if err != nil {
			return nil, "", err
		}
		// What stands under an exception is in the list and does not count as
		// exposed, here as everywhere.
		excepted, only := map[string]core.FixGroup{}, f
		if only.States = slices.DeleteFunc(slices.Clone(f.States), func(s core.FindingState) bool { return s != core.FindingAccepted && s != core.FindingFalseAlarm }); len(only.States) > 0 && len(list.Items) > 0 {
			under, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.FixGroup], error) {
				return findings.Fixes(ctx, p, only, page)
			}, core.MaxSelection)
			if err != nil {
				return nil, "", err
			}
			for _, g := range under {
				excepted[g.Key] = g
			}
		}
		for _, g := range list.Items {
			under := excepted[g.Key]
			g.Exposed, g.ByVersion = g.Exposed-under.Exposed, g.ByVersion-under.ByVersion
			x := findingGroup{ID: "f-" + g.Key, Key: "fix:" + g.Key, Fix: &g, System: core.FixSystem(g.Fix), KEV: g.KEV, N: g.Findings, Machines: g.Machines, Href: "/fixes/" + g.Key, MoreHref: "/fixes/" + g.Key}
			if g.Exposed > 0 {
				x.Parts = append(x.Parts, part{g.Exposed, "exposed", true})
			}
			if g.ByVersion > 0 {
				x.Parts = append(x.Parts, part{g.ByVersion, "by version", false})
			}
			if n := g.Findings - g.Exposed - g.ByVersion - under.Findings; n > 0 {
				x.Parts = append(x.Parts, part{n, "other", false})
			}
			if under.Findings > 0 {
				x.Parts = append(x.Parts, part{under.Findings, "under an exception", false})
			}
			out = append(out, x)
		}
		return out, list.Next, nil
	}
	list, err := findings.ByDetection(ctx, p, f, page)
	if err != nil {
		return nil, "", err
	}
	for _, g := range list.Items {
		id := core.Visible(g.DetectionID, 60)
		out = append(out, findingGroup{ID: "d-" + id, Key: "detection:" + g.DetectionID, Title: g.Title, Code: id, KEV: g.KEV, Unreviewed: !g.Reviewed && g.Verdicts[core.ExposedByVersion] == 0,
			Parts: parts(g.Verdicts, g.Accepted, g.FalseAlarms), N: g.Machines, Machines: g.Machines, MoreHref: v.q.href("group", byNothing, "detection", g.DetectionID)})
	}
	return out, list.Next, nil
}

// inGroup narrows a filter to one group.
func inGroup(f core.FindingFilter, key string) (core.FindingFilter, error) {
	kind, id, _ := strings.Cut(key, ":")
	switch kind {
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
	return f, core.Invalidf("group", "There is no such group of findings.")
}

// closedGroups shows a page of groups. The rows of one of them are there: the
// one that the address names, or the first.
func (v *findingView) closedGroups(ctx context.Context) error {
	at := core.Page{Cursor: v.r.URL.Query().Get("cursor"), Limit: groupsPerPage}
	groups, next, err := v.groups(ctx, at)
	if err != nil {
		return err
	}
	open := v.r.URL.Query().Get("open")
	if open == "" && at.Cursor == "" && len(groups) > 0 {
		open = groups[0].Key
	}
	place := with(v.q.url, "cursor", at.Cursor, "from", v.r.URL.Query().Get("from"), "group", v.q.group)
	for i := range groups {
		g := &groups[i]
		g.Shut = g.Key != open
		g.Open = address("/findings", with(place, "open", g.Key)) + "#" + url.PathEscape(g.ID)
		if g.Shut {
			continue
		}
		f, err := inGroup(v.q.filter, g.Key)
		if err != nil {
			return err
		}
		rows, err := v.s.opts.Services.Findings.List(ctx, v.r.Principal, f, core.SortFindingUrgency, core.Descending, core.Page{Limit: rowsOfGroup})
		if err != nil {
			return err
		}
		for _, x := range rows.Items {
			row := v.row(x, v.q.group == byDetection)
			g.Rows = append(g.Rows, row)
		}
		g.More = max(0, g.N-len(rows.Items))
	}
	v.page.Groups = groups
	// How many groups there are, up to one page of them.
	all, more, err := v.groups(ctx, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	v.page.What = v.inGroups(len(all), more != "")
	of := count(len(all), "group", "groups")
	if more != "" {
		of = "more than " + of
	}
	v.page.Pager = newPager(v.r, len(groups), next, of)
	return nil
}

// beside puts the finding that the address names, or the first one, into the
// panel.
func (v *findingView) beside(ctx context.Context) error {
	open := v.r.URL.Query().Get("open")
	var here *findingRow
	for i := range v.page.Groups {
		for j := range v.page.Groups[i].Rows {
			row := &v.page.Groups[i].Rows[j]
			if here == nil && open == "" || row.ID == open {
				if here != nil {
					here.Here = false
				}
				here, row.Here = row, true
			}
		}
	}
	if here == nil {
		return core.NotFoundf("This finding is not in the list any more.")
	}
	h := *here.Name
	h.Here = true
	here.Name = &h
	page, err := v.s.findingData(ctx, v.r, here.ID, v.q)
	if err != nil {
		return err
	}
	page.Full = v.q.one(here.ID)
	v.page.Finding, v.page.Close = page, v.q.href()
	return nil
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
	for _, name := range []string{"machine", "detection", "fix", "fix_kind", "exception", "not_checked", "due_before", "seen_since", "opened_since", "closed_since", "closed_within", "platform", "resolution", "due_met"} {
		for _, v := range u[name] {
			form.Keep = append(form.Keep, Hidden{name, v})
		}
	}
	option := func(v, t string) Option { return Option{Value: v, Text: t} }
	var verdicts, owned, tagged []Option
	for _, v := range core.ShownVerdicts() {
		verdicts = append(verdicts, option(string(v), core.VerdictLabel(v)))
	}
	for _, o := range owners {
		owned = append(owned, option("="+o, core.Visible(o, 60)))
	}
	owned = append(owned, option("none", "No owner"))
	for _, t := range tags {
		tagged = append(tagged, option(t.Tag, core.Visible(t.Tag, 60)))
	}
	var owner, due, since, reviewed []string
	for _, o := range f.Owners {
		owner = append(owner, "="+o)
	}
	if f.NoOwner {
		owner = append(owner, "none")
	}
	switch {
	case f.Overdue:
		due = []string{"late"}
	case f.NoDue:
		due = []string{"none"}
	case f.DueWithin > 0:
		due = []string{itoa(f.DueWithin)}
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
	yesNo := []Option{option("true", "Yes"), option("false", "No")}
	form.Fields = []Field{
		choose(&form, "verdict", "verdict", "Verdict", "Any", verdicts, u["verdict"]),
		choose(&form, "priority", "priority", "Priority", "Any", []Option{option("critical", "Critical"), option("high", "High"), option("medium", "Medium"), option("low", "Low")}, u["priority"]),
		choose(&form, "kev", "kev", "Known exploited", "Any", yesNo, u["kev"]),
		choose(&form, "owner", "is.owner", "Owner", "Anyone", owned, owner),
		choose(&form, "tag", "tag", "Tag", "Any", tagged, u["tag"]),
		choose(&form, "due", "is.due", "Due", "Any time", []Option{option("late", "Late"), option("7", "In 7 days"), option("30", "In 30 days"), option("none", "No due date")}, due),
	}
	var states []Option
	for _, x := range core.FindingStates() {
		states = append(states, option(string(x), core.StatusLabel(x)))
	}
	var works []Option
	for _, x := range core.WorkStates() {
		works = append(works, option(string(x), core.WorkLabel(x)))
	}
	form.Wider = []Field{
		choose(&form, "state", "state", "State", "Open and accepted", states, u["state"]),
		choose(&form, "work", "work", "Work", "Any", works, u["work"]),
		choose(&form, "reviewed", "is.reviewed", "Detection", "Any", []Option{option("yes", "Reviewed by a person"), option("no", "Not reviewed"), option("feed", "Version data, batch review")}, reviewed),
		choose(&form, "checked", "checked", "Last scan", "Any", []Option{option("true", "Checked"), option("false", "Not checked")}, u["checked"]),
		choose(&form, "since", "is.since", "First seen", "Any time", []Option{option("7", "In the last 7 days"), option("30", "In the last 30 days"), option("before-30", "Longer ago")}, since),
		choose(&form, "internet", "internet", "Reachable from the internet", "Any", []Option{option("yes", "Yes"), option("no", "No"), option("unknown", "Not known")}, u["internet"]),
	}
	form.WiderOpen = len(u["state"])+len(u["work"])+len(reviewed)+len(u["checked"])+len(since)+len(u["internet"]) > 0
	form.Tokens = s.findingTokens(ctx, r, q)
	return form, nil
}

// keepView is what a query says about the view and not about the filter.
func keepView(u url.Values) url.Values {
	out := url.Values{}
	for _, name := range []string{"group", "columns", "sort", "order"} {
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
	flag("Known exploited", f.KEV, "Yes", "No", "kev")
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
	for name, t := range map[string]time.Time{"seen_since": f.SeenSince, "opened_since": f.OpenedSince, "closed_since": f.ClosedSince} {
		if !t.IsZero() {
			add(map[string]string{"seen_since": "Seen since", "opened_since": "Open since", "closed_since": "Closed since"}[name], []string{longDay(t)}, name)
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
