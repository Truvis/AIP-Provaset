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
	groupTag   = "tag"
	groupOS    = "os"
	groupNone  = "none"
)

// manyMachines is how many the list shows with every group open. Above it the
// groups are closed and one is open.
const manyMachines = core.MaxPageSize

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
	out.sort = cmp.Or(out.sort, core.SortMachineName)
	if out.order, err = orderOf(q); err != nil {
		return out, err
	}
	if out.group = cmp.Or(q.Get("group"), groupNone); !contains([]string{groupNone, groupOwner, groupTag, groupOS}, out.group) {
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
	"findings":   {Text: "Worst finding", Class: "c-verdict"},
	"open":       {Text: "Open", Class: "c-num", Cell: "r"},
	"access":     {Text: "Access", Class: "w-168"},
	"checked":    {Text: "Last good scan", Class: "w-152"},
	"owner":      {Text: "Owner", Class: "c-owner"},
	"tag":        {Text: "Tag", Class: "w-88"},
	"address":    {Text: "Address", Class: "w-184"},
	"key":        {Text: "SSH key", Class: "w-104"},
	"importance": {Text: "Importance", Class: "w-104"},
	"internet":   {Text: "Internet", Class: "w-128"},
	"added":      {Text: "Added", Class: "w-104"},
	"next":       {Text: "Next scan", Class: "w-152"},
}

var machineColumnOrder = []string{"findings", "open", "access", "checked", "owner", "tag", "address", "key", "importance", "internet", "added", "next"}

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
	Name     string // "" is nobody
	None     string // what stands in the place of an empty name
	Machines int
	Exposed  int
	No       int
	Shut     bool
	Open     string
	Rows     []machineRow
	More     int
	MoreHref string
}

// machinesPage is the data of pages/machines.html.
type machinesPage struct {
	Saved    []SavedLink
	Filters  FilterForm
	Total    int
	All      int
	What     string
	Group    Segments
	Columns  *Columns
	Export   Export
	Head     []Column
	Span     int
	Rows     []machineRow
	Groups   []machineGroup
	Pager    Pager
	Bulk     *Bulk
	Query    string
	Empty    *Empty
	Operator bool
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
	totals, err := services.Machines.Count(ctx, p, q.filter, core.GroupNothing)
	if err != nil {
		return err
	}
	total := oneCount(totals)
	page := machinesPage{Query: q.url.Encode(), Operator: p.Roles.Has(core.RoleOperator), Total: total.Machines, All: total.Machines}
	if len(q.encoded()) > 0 {
		all, err := services.Machines.Count(ctx, p, core.MachineFilter{}, core.GroupNothing)
		if err != nil {
			return err
		}
		page.All = oneCount(all).Machines
	}
	if page.All == 0 {
		return s.Render(w, r, http.StatusOK, "machines-none", "Machines", page)
	}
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
	page.What = num(total.Machines-total.NotChecked) + " checked"
	if state, err := services.Dashboard.State(ctx, p); err != nil {
		return err
	} else if !state.LastScanAt.IsZero() {
		if page.What += " today"; days(r.Now, state.LastScanAt) != 0 {
			page.What = num(total.Machines-total.NotChecked) + " checked in their last scan"
		}
	}
	v := machineView{s: s, r: r, q: q, page: &page, selected: r.URL.Query()["selected"]}
	if err := v.build(ctx); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machines", "Machines", page)
}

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
	selected []string
	cells    []findingCell
}

func (v *machineView) build(ctx context.Context) error {
	page, q := v.page, v.q
	names, low := []string{"findings", "open", "access", "checked", "owner", "tag"}, []string{"open", "owner", "tag"}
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
		page.Head = append(page.Head, Column{Class: "c-pick", Pick: true})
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
		if name == "findings" {
			cell.Label = "Verdict"
		}
		if cell.Low {
			c.Class, c.Cell = c.Class+" lo", strings.TrimSpace(c.Cell+" lo")
		}
		if sort := sorts[name]; sort != "" {
			c = head(c, sort)
		}
		page.Head = append(page.Head, c)
		v.cells = append(v.cells, cell)
	}
	page.Span = len(names) + 1
	v.tools(standard)
	if q.group != groupNone {
		return v.groups(ctx)
	}
	list, err := v.s.opts.Services.Machines.List(ctx, v.r.Principal, q.filter, q.sort, q.order, v.r.Page())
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
	page.Group = Segments{Text: "Group by", Label: "Group by", Items: []Segment{segment("Nothing", groupNone), segment("Owner", groupOwner), segment("Tag", groupTag), segment("System", groupOS)}}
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
			Actions: []Option{{Value: "again", Text: "Check again"}, {Value: "access", Text: "Check access"}, {Value: "owner", Text: "Set owner"}, {Value: "tag", Text: "Add tag"}, {Value: "key", Text: "Use another key"}},
			More: []Option{{Value: "importance", Text: "Set importance"}, {Value: "internet", Text: "Set reachable from the internet"}, {Value: "pause", Text: "Pause scans"},
				{Value: "resume", Text: "Go on with scans"}, {Value: "remove", Text: "Remove"}}}
	}
}

// rows adds to machines what is open on them.
func (v *machineView) rows(ctx context.Context, list []core.Machine) ([]machineRow, error) {
	open, err := v.s.openOn(ctx, v.r, list)
	if err != nil {
		return nil, err
	}
	out := make([]machineRow, 0, len(list))
	for _, m := range list {
		row := newMachineRow(v.r.Now, m, open[m.ID])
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

// groups shows the machines by owner, tag or system.
func (v *machineView) groups(ctx context.Context) error {
	services, p, q := v.s.opts.Services, v.r.Principal, v.q
	by := map[string]core.MachineGrouping{groupOwner: core.GroupOwner, groupTag: core.GroupTag, groupOS: core.GroupOS}[q.group]
	counts, err := services.Machines.Count(ctx, p, q.filter, by)
	if err != nil {
		return err
	}
	none := map[string]string{groupOwner: "No owner", groupTag: "No tag", groupOS: "System not known"}[q.group]
	many := v.page.Total > manyMachines
	open := v.r.URL.Query().Get("open")
	if open == "" && many && len(counts) > 0 {
		open = "g." + counts[0].Key
	}
	var all []machineRow
	if !many {
		list, err := services.Machines.List(ctx, p, q.filter, q.sort, q.order, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		if all, err = v.rows(ctx, list.Items); err != nil {
			return err
		}
	}
	for i, c := range counts {
		key := "g." + c.Key
		g := machineGroup{ID: "g-" + itoa(i+1), Key: key, Name: core.Visible(c.Key, 100), None: none, Machines: c.Machines, Exposed: c.Exposed, No: c.NotChecked, MoreHref: q.href("group", "") + ""}
		filter := with(q.url, "group", "")
		filter[q.group] = []string{c.Key}
		g.MoreHref = address("/machines", filter)
		g.Open = q.href("open", key) + "#" + g.ID
		switch {
		case !many:
			for _, row := range all {
				if inMachineGroup(row.Machine, q.group, c.Key) {
					g.Rows = append(g.Rows, row)
				}
			}
		case key == open:
			f, err := core.ParseMachineFilter(filter, core.PageParameters()...)
			if err != nil {
				return err
			}
			list, err := services.Machines.List(ctx, p, f, q.sort, q.order, core.Page{Limit: rowsOfGroup})
			if err != nil {
				return err
			}
			if g.Rows, err = v.rows(ctx, list.Items); err != nil {
				return err
			}
			g.More = max(0, c.Machines-len(g.Rows))
		default:
			g.Shut = true
		}
		v.page.Groups = append(v.page.Groups, g)
	}
	of := count(v.page.Total, "machine", "machines")
	v.page.Pager = Pager{From: 1, To: v.page.Total, Of: of}
	return nil
}

func inMachineGroup(m core.Machine, group, key string) bool {
	switch group {
	case groupOwner:
		return strings.EqualFold(m.Owner, key)
	case groupOS:
		return m.OS == key
	}
	if key == "" {
		return len(m.Tags) == 0
	}
	return slices.ContainsFunc(m.Tags, func(t string) bool { return strings.EqualFold(t, key) })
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
	for _, name := range []string{"lost", "trouble", "checked"} {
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
		choose(&form, "tag", "tag", "Tag", "Any", tagged, u["tag"]),
		choose(&form, "os", "os", "System", "Any", systemed, u["os"]),
	}
	form.Wider = []Field{
		choose(&form, "how", "kind", "Reached by", "Any", []Option{option("ssh", "SSH"), option("web", "Web address"), option("rootfs", "Mounted file system")}, u["kind"])}
	if len(keyed) > 0 {
		form.Wider = append(form.Wider, choose(&form, "key", "credential", "SSH key", "Any", keyed, u["credential"]))
	}
	form.Wider = append(form.Wider,
		choose(&form, "importance", "importance", "Importance", "Any", []Option{option("high", "High"), option("normal", "Normal"), option("low", "Low")}, u["importance"]),
		choose(&form, "net", "internet", "Reachable from the internet", "Any", []Option{option("yes", "Yes"), option("no", "No"), option("unknown", "Not known")}, u["internet"]),
		choose(&form, "enabled", "enabled", "Scans", "Any", []Option{option("true", "On"), option("false", "Paused")}, u["enabled"]),
		choose(&form, "versions", "versions", "Version data", "Any", versionWords, u["versions"]),
		choose(&form, "containers", "containers", "Containers", "Any", containerWords, u["containers"]),
		choose(&form, "unsupported", "unsupported", "Release", "Any", []Option{option("false", "Gets security fixes"), option("true", "Gets none any more")}, u["unsupported"]),
		choose(&form, "added", "added_within", "Added", "Any time", []Option{option("7", "In the last 7 days"), option("30", "In the last 30 days")}, u["added_within"]))
	form.WiderOpen = len(u["kind"])+len(u["credential"])+len(u["importance"])+len(u["internet"])+len(u["enabled"])+len(u["added_within"])+len(u["versions"])+len(u["containers"])+len(u["unsupported"]) > 0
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
		add("Release", map[bool]string{true: "Gets no security fixes for everybody any more", false: "Gets security fixes"}[*f.Unsupported], "unsupported")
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
		add("Reachable from the internet", map[core.Reach]string{core.ReachYes: "Yes", core.ReachNo: "No", core.ReachUnknown: "Not known"}[f.Internet], "internet")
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
	out := &Empty{Head: "No machine matches the filter."}
	switch len(tokens) {
	case 0, 1:
	case 2:
		out.Head = "No machine matches both filters."
	default:
		out.Head = "No machine matches all " + itoa(len(tokens)) + " filters."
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
	out.Actions = append(out.Actions, Button{Href: "/machines", Text: "All machines"})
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
