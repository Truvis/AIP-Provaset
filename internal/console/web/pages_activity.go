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
)

// The time line: what happened, as events that a person would tell somebody. A
// scan that opens 1,200 findings is one of them. The page has the picture of the
// days, the filters with their numbers beside it, and four ways to group.

// activityPage is the data of pages/activity.html.
type activityPage struct {
	Title, Sub, Save string
	Side             []sideGroup
	Filters          FilterForm
	Heat             *heat
	By               Segments
	Export           Export
	Days             []activityDay
	Groups           []activityGroup
	Loose            string
	More             string // the address of earlier events, or of more groups
	MoreText         string
	First            string
	Empty            *Empty
	Audit            bool // the reader may open the audit log
}

func (activityPage) Place() string { return "/activity" }

// sideGroup is a group of filters beside the list, each with its number.
type sideGroup struct {
	Head  string
	Items []sideItem
}

type sideItem struct {
	Icon, Text, Href string
	N                int
	On, Attend       bool
}

// activityDay is a day of the list.
type activityDay struct {
	Head, Sub string
	Lines     []activityLine
}

// activityLine is one event. When stands before it, a time or a date with it.
type activityLine struct {
	At                    time.Time
	When, Icon, Tone      string
	Text, Sub, Href, Mark string
	Chips                 []Chip
}

type activityGroup struct {
	Name, Sub, Href, All string
	N, Problems          int
	Open                 bool
	Lines                []activityLine
}

// heat is the picture above the list: a row for each kind, a square for each day
// or week. A deeper colour means more, an amber line that somebody should look.
type heat struct {
	Head, Sub, Label, Class string
	Columns                 []string
	Rows                    []heatRow
	Numbers                 Numbers
}

type heatRow struct {
	Name  string
	Cells []heatCell
}

type heatCell struct{ Class, Tip string }

var activityKinds = map[core.ActivityKind][2]string{
	core.ActivityScan: {"Scans", "scans"}, core.ActivityFinding: {"Findings", "findings"}, core.ActivityAccess: {"Access and host keys", "key"}, core.ActivityPerson: {"People", "user"},
	core.ActivityAttackers: {"Attackers", "flag"}, core.ActivityContent: {"Content", "detections"}, core.ActivityReport: {"Reports", "reports"}, core.ActivityDiscovery: {"Discovery", "search"}, core.ActivitySignIn: {"Sign-ins", "lock"},
}

var activityScanKinds = map[core.ActivityScanKind][2]string{
	core.ScanBySSH: {"SSH", "terminal"}, core.ScanByWeb: {"Web", "globe"}, core.ScanForAccess: {"Access check", "key"}, core.ScanByRootfs: {"Offline", "box"},
}

// activityPeriods are the lengths that the form offers.
var activityPeriods = []struct {
	days int
	text string
}{{core.ActivityDays, "Last 14 days"}, {1, "Last 24 hours"}, {7, "Last 7 days"}, {30, "Last 30 days"}, {core.MaxActivityDays, "Last 92 days"}}

const (
	activityShown = 50
	groupsShown   = 25
	groupsOpen    = 3
)

// activityQuery is what the address says.
type activityQuery struct {
	filter core.ActivityFilter
	by     core.ActivityGrouping
	url    url.Values
}

func readActivityQuery(q url.Values) (activityQuery, error) {
	out := activityQuery{by: core.ActivityGrouping(q.Get("group"))}
	if out.by == "day" {
		out.by = ""
	}
	if out.by != "" && !slices.Contains(core.ActivityGroupings(), out.by) {
		return out, core.Invalidf("group", "The time line is grouped by day, machine, scan, person or kind.")
	}
	var err error
	out.filter, err = core.ParseActivityFilter(q, core.PageParameters()...)
	out.url = core.EncodeActivityFilter(out.filter)
	return out, err
}

// address is the page with this filter and another value of some of it.
func (q activityQuery) address(change ...string) string {
	v := with(q.url)
	if q.by != "" {
		v.Set("group", string(q.by))
	}
	return address("/activity", with(v, change...))
}

func (s *Server) activityShow(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readActivityQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, service := r.Context(), r.Principal, s.opts.Services.Activity
	cursor := r.URL.Query().Get("cursor")
	first := core.Page{Cursor: cursor, Limit: activityShown}
	if q.by != "" {
		first = core.Page{Limit: 1} // the numbers are all that is needed of it
	}
	list, err := service.List(ctx, p, q.filter, first)
	if err != nil {
		return err
	}
	days := cmp.Or(q.filter.Days, core.ActivityDays)
	page := activityPage{Title: "Activity", Audit: s.mayOpen(p, "/settings/audit"), Save: address("/activity/save-view", with(q.url, "group", string(q.by)))}
	all := 0
	for _, n := range list.Kinds {
		all += n
	}
	page.Sub = sentence(count(all, "event", "events")) + " in " + count(days, "day", "days") + ". A scan that changes a hundred findings is one of them."
	page.Side = activitySide(q, list)
	if page.Filters, err = s.activityFilters(ctx, r, q, list); err != nil {
		return err
	}
	switch {
	case q.filter.Problems:
		page.Sub = sentence(countWord(list.Total)) + plural(list.Total, " event", " events") + " that somebody should look at."
	case len(page.Filters.Tokens) > 0:
		page.Sub = num(list.Total) + " of " + count(all, "event", "events") + " in " + count(days, "day", "days") + "."
	}
	if n := list.Later; n > 0 {
		page.Sub += " " + plural(n, "One more has a time that is still to come, because the clock of this server was wrong. It is not in this list before that time.", "%s more have a time that is still to come, because the clock of this server was wrong. They are not in this list before that time.")
		if page.Audit {
			page.Sub += " The audit log has what people and the console did."
		}
	}
	page.By = Segments{Text: "Group by", Label: "Group by", Small: true, Items: []Segment{{Text: "Day", Href: q.address("group", ""), Icon: "calendar", Current: q.by == ""}, {Text: "Machine", Href: q.address("group", "machine"), Icon: "machines", Current: q.by == core.ActivityByMachine},
		{Text: "Scan", Href: q.address("group", "scan"), Icon: "scans", Current: q.by == core.ActivityByScan}, {Text: "Person", Href: q.address("group", "person"), Icon: "user", Current: q.by == core.ActivityByPerson}, {Text: "Kind", Href: q.address("group", "kind"), Icon: "list", Current: q.by == core.ActivityByKind}}}
	export := func(format string) string { return address("/activity/export", with(q.url, "format", format)) }
	page.Export = Export{What: count(list.Total, "event", "events"), Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if list.Total == 0 {
		page.Empty = activityEmpty(q, days, all)
		return s.Render(w, r, http.StatusOK, "activity", page.Title, page)
	}
	if f := q.filter; cursor == "" && q.by != core.ActivityByMachine && len(f.Kinds)+len(f.ScanKinds) == 0 && !f.Problems && !f.Mine && f.ActorID == "" && f.Query == "" {
		page.Heat = newHeat(r.Now, list)
	}
	if cursor != "" {
		page.First = q.address()
	}
	if q.by == "" {
		s.activityDays(r, list.Items, &page)
		if list.Next != "" {
			page.More, page.MoreText = q.address("cursor", list.Next), "Earlier events"
		}
		return s.Render(w, r, http.StatusOK, "activity", page.Title, page)
	}
	if err := s.activityGroups(ctx, r, q, cursor, &page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "activity", "Activity by "+string(q.by), page)
}

// activityEmpty says why nothing is there, and where older events are.
func activityEmpty(q activityQuery, days, all int) *Empty {
	out := &Empty{Icon: "activity", Head: "No event matches these filters", Text: "Nothing like it happened in the last " + count(days, "day", "days") + ".", Actions: []Button{{Href: "/activity", Text: "Clear the filters", Main: true}}}
	if all == 0 && len(with(q.url, "days", "")) == 0 {
		out.Head, out.Text, out.Actions = "Nothing has happened yet", "Scans, what people do, new content and reports stand here, one line for each.", nil
	}
	if days < core.MaxActivityDays {
		out.Text += " Something older may be there: the time line goes back " + num(core.MaxActivityDays) + " days."
		out.Actions = append(out.Actions, Button{Href: q.address("days", num(core.MaxActivityDays)), Text: "Look at 92 days"})
	}
	return out
}

// activitySide are the filters with their numbers. A click on one that is set
// takes it away.
func activitySide(q activityQuery, list core.ActivityPage) []sideGroup {
	f := q.filter
	set := func(name, value string, on bool) string {
		if on {
			return q.address(name, "")
		}
		return q.address(name, value)
	}
	kinds := sideGroup{Head: "Kind"}
	for _, k := range core.ActivityKinds() {
		if n, on := list.Kinds[k], slices.Contains(f.Kinds, k); n > 0 || on {
			kinds.Items = append(kinds.Items, sideItem{Icon: activityKinds[k][1], Text: activityKinds[k][0], N: n, On: on, Href: set("kind", string(k), on)})
		}
	}
	scans := sideGroup{Head: "Kind of scan"}
	for _, k := range []core.ActivityScanKind{core.ScanBySSH, core.ScanByWeb, core.ScanForAccess, core.ScanByRootfs} {
		if n, on := list.ScanKinds[k], slices.Contains(f.ScanKinds, k); n > 0 || on {
			scans.Items = append(scans.Items, sideItem{Icon: activityScanKinds[k][1], Text: activityScanKinds[k][0], N: n, On: on, Href: set("scan_kind", string(k), on)})
		}
	}
	only := sideGroup{Head: "Only", Items: []sideItem{{Icon: "alert", Text: "Problems", N: list.Problems, On: f.Problems, Attend: list.Problems > 0, Href: set("problems", "true", f.Problems)}, {Icon: "inbox", Text: "What concerns me", N: list.Mine, On: f.Mine, Href: set("mine", "true", f.Mine)}}}
	who := sideGroup{Head: "Who"}
	for i, x := range list.People {
		if on := f.ActorID == x.By.ID; i < 8 || on {
			who.Items = append(who.Items, sideItem{Icon: "user", Text: core.Visible(x.By.Public(), 60), N: x.N, On: on, Href: set("who", x.By.ID, on)})
		}
	}
	return slices.DeleteFunc([]sideGroup{kinds, scans, only, who}, func(g sideGroup) bool { return len(g.Items) == 0 })
}

func (s *Server) activityFilters(ctx context.Context, r *Request, q activityQuery, list core.ActivityPage) (FilterForm, error) {
	f, p := q.filter, r.Principal
	owners, err := s.opts.Services.Findings.Owners(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	tags, err := s.opts.Services.Machines.Tags(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	form := NewForm(url.Values{"owner": {f.Owner}, "tag": {f.Tag}, "days": {q.url.Get("days")}})
	periods := []Option{}
	known := false
	for _, x := range activityPeriods {
		value := itoa(x.days)
		if x.days == core.ActivityDays {
			value = ""
		}
		known = known || value == q.url.Get("days")
		periods = append(periods, Option{Value: value, Text: x.text})
	}
	if !known {
		periods = append(periods, Option{Value: q.url.Get("days"), Text: "Last " + count(f.Days, "day", "days")})
	}
	whose, tag := []Option{{Text: "Anyone"}}, []Option{{Text: "Any"}}
	for _, o := range owners {
		whose = append(whose, Option{Value: o, Text: core.Visible(o, 60)})
	}
	for _, t := range tags {
		tag = append(tag, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
	}
	out := FilterForm{Action: "/activity", Text: f.Query, Hint: "Machine, person, text", Label: "Machine, person, text", Says: "Filter the events", Clear: address("/activity", with(url.Values{}, "group", string(q.by))), Fields: []Field{
		form.Field(Field{ID: "days", Label: "Period", Type: "select", InputClass: "auto", Options: periods}),
		form.Field(Field{ID: "owner", Label: "Owner", Type: "select", InputClass: "auto", Options: whose}),
		form.Field(Field{ID: "tag", Label: "Tag", Type: "select", InputClass: "auto", Options: tag}),
	}}
	out.Keep = hiddenOf(with(q.url, "group", string(q.by)), "q", "days", "owner", "tag")
	token := func(text string, change ...string) {
		out.Tokens = append(out.Tokens, Token{Text: text, Href: q.address(change...)})
	}
	var words []string
	for _, k := range f.Kinds {
		words = append(words, activityKinds[k][0])
	}
	if len(words) > 0 {
		token("Kind: "+strings.Join(words, ", "), "kind", "")
	}
	words = nil
	for _, k := range f.ScanKinds {
		words = append(words, activityScanKinds[k][0])
	}
	if len(words) > 0 {
		token("Kind of scan: "+strings.Join(words, ", "), "scan_kind", "")
	}
	if f.Problems {
		token("Only problems", "problems", "")
	}
	if f.Mine {
		token("What concerns me", "mine", "")
	}
	if f.ActorID != "" {
		name := "one person"
		for _, x := range list.People {
			if x.By.ID == f.ActorID {
				name = core.Visible(x.By.Public(), 60)
			}
		}
		token("Person: "+name, "who", "")
	}
	if f.MachineID != "" {
		name := "one that is gone"
		if m, err := s.opts.Services.Machines.Get(ctx, p, f.MachineID); err == nil {
			name = core.Visible(m.Name, 60)
		}
		token("Machine: "+name, "machine", "")
	}
	if f.Owner != "" {
		token("Owner: "+core.Visible(f.Owner, 60), "owner", "")
	}
	if f.Tag != "" {
		token("Tag: "+core.Visible(f.Tag, 60), "tag", "")
	}
	if f.Query != "" {
		token("Text: "+core.Visible(f.Query, 60), "q", "")
	}
	if !f.To.IsZero() {
		token("Until "+longDay(f.To), "to", "")
	}
	return out, nil
}

// opens reports whether somebody may open the page at a path with its values in
// it: "/scans/abc". An event can lead to a page that only another role has.
func (s *Server) opens(p core.Principal, to string) bool {
	path, _, _ := strings.Cut(to, "?")
	parts := strings.Split(path, "/")
	return slices.ContainsFunc(s.routes, func(r Route) bool {
		if r.Method != get || r.Handler == nil {
			return false
		}
		want := strings.Split(r.Pattern, "/")
		if len(want) != len(parts) {
			return false
		}
		for i, x := range want {
			if x != parts[i] && !strings.HasPrefix(x, "{") {
				return false
			}
		}
		return r.Access.kind == accessSignedIn || p.Roles.HasAny(r.Access.roles...)
	})
}

// activityLineOf writes an event with its icon and its numbers.
func (s *Server) activityLineOf(p core.Principal, e core.ActivityEntry, when string) activityLine {
	out := activityLine{At: e.At, When: when, Icon: activityKinds[e.Kind][1], Text: withoutDomain(e.Title), Sub: e.Detail, Href: e.Path}
	if id, ok := strings.CutPrefix(e.Path, "/cve/"); ok && !s.mayOpen(p, "/cve/{id}") {
		if name, err := url.PathUnescape(id); err == nil {
			out.Href = "/findings?" + url.Values{"detection": {name}}.Encode()
		}
	}
	if out.Href != "" && !s.opens(p, out.Href) {
		out.Href = ""
	}
	chip := func(n int, one, many, icon, kind string) {
		if n > 0 {
			out.Chips = append(out.Chips, Chip{Text: plural(n, one, many), Icon: icon, Kind: kind})
		}
	}
	what, _, _ := strings.Cut(e.ID, "/")
	switch e.Kind {
	case core.ActivityScan:
		chip(e.Exposed, "1 exposed", "%s exposed", "v-exposed", "used")
		chip(e.Closed, "1 closed", "%s closed", "check", "done")
		chip(e.NotChecked, "1 not checked", "%s not checked", "no-read", "late")
		if e.Problem && e.NotChecked == 0 { // failed, cancelled or interrupted
			out.Tone = "u"
		}
	case core.ActivityFinding:
		switch {
		case e.Exposed > 0:
			out.Icon, out.Tone = "v-exposed", "x"
			chip(e.Exposed, "1 exposed", "%s exposed", "v-exposed", "used")
		case e.Problem:
			out.Icon, out.Tone = "alert", "u"
		default:
			out.Icon, out.Tone = "v-resolved", "d"
		}
	case core.ActivityAccess:
		if e.Problem {
			out.Icon, out.Tone = "no-read", "u"
		}
	case core.ActivityPerson:
		switch what {
		case "comment":
			out.Icon, out.Tone = "comment", "a"
		case "task":
			out.Icon = "work"
		case "request":
			out.Icon = "question"
		}
		if e.Problem {
			out.Icon, out.Tone = "alert", "u"
		}
	case core.ActivityAttackers:
		if e.Problem {
			out.Tone = "x"
		}
	case core.ActivityContent:
		chip(e.N, "1 detection new", "%s detections new", "", "")
	case core.ActivityDiscovery:
		chip(e.N, "1 new to the list", "%s new to the list", "", "")
	case core.ActivityReport, core.ActivitySignIn:
		if e.Problem {
			out.Icon, out.Tone = "alert", "u"
		}
	}
	return out
}

// activityDays puts events under their days.
func (s *Server) activityDays(r *Request, list []core.ActivityEntry, page *activityPage) {
	last := core.Day("")
	for _, e := range list {
		if d := core.DayOf(e.At); d != last {
			last = d
			head, sub := dayHead(r.Now, e.At)
			page.Days = append(page.Days, activityDay{Head: head, Sub: sub})
		}
		d := &page.Days[len(page.Days)-1]
		d.Lines = append(d.Lines, s.activityLineOf(r.Principal, e, e.At.UTC().Format("15:04")))
	}
}

// dayHead is the name of a day: Today, Yesterday, Wednesday, 12 December.
func dayHead(now, t time.Time) (head, sub string) {
	t = t.UTC()
	switch n := -days(now, t); {
	case n == 0:
		return "Today", t.Format("Monday, 2 January")
	case n == 1:
		return "Yesterday", t.Format("Monday, 2 January")
	case n < 7:
		return t.Format("Monday"), t.Format("2 January")
	}
	if t.Year() != now.UTC().Year() {
		return t.Format("2 January"), t.Format("Monday, 2006")
	}
	return t.Format("2 January"), t.Format("Monday")
}

// activityGroups fills the groups of the page.
func (s *Server) activityGroups(ctx context.Context, r *Request, q activityQuery, cursor string, page *activityPage) error {
	list, err := s.opts.Services.Activity.Groups(ctx, r.Principal, q.filter, q.by, core.Page{Cursor: cursor, Limit: groupsShown})
	if err != nil {
		return err
	}
	teams := map[string][]string{}
	if q.by == core.ActivityByPerson {
		all, err := s.opts.Services.Teams.List(ctx, r.Principal)
		if err != nil {
			return err
		}
		for _, t := range all {
			for _, m := range t.Members {
				teams[m.ID] = append(teams[m.ID], core.Visible(t.Name, core.MaxTeamName))
			}
		}
	}
	day := activityQuery{filter: q.filter, url: q.url}
	for i, g := range list.Items {
		x := activityGroup{Name: core.Visible(g.Name, 200), N: g.N, Problems: g.Problems, Open: i < groupsOpen}
		when := func(e core.ActivityEntry) string { return sentence(moment(r.Now, e.At)) }
		switch q.by {
		case core.ActivityByMachine:
			x.Href, x.All = "/machines/"+g.Key, day.address("machine", g.Key)
			switch m, err := s.opts.Services.Machines.Get(ctx, r.Principal, g.Key); {
			case err == nil:
				x.Sub = strings.TrimPrefix(core.Visible(systemName(m.OS), 60)+", "+cmp.Or(core.Visible(m.Owner, 60), "No owner"), ", ")
			case core.AsError(err) != nil && core.AsError(err).Code == core.CodeNotFound:
				x.Sub, x.Href = "Not in the list any more", ""
			default:
				return err
			}
		case core.ActivityByScan:
			if x.Name == "" {
				x.Name = "A scan"
			}
			x.Href = "/scans/" + g.Key
			if len(g.First) > 0 {
				x.Sub = longDay(g.First[0].At) + ", " + g.First[0].At.UTC().Format("15:04") + " UTC"
			}
		case core.ActivityByPerson:
			x.Sub, x.All = andMore(teams[g.Key], 3), day.address("who", g.Key)
		case core.ActivityByKind:
			x.Name, x.All = activityKinds[core.ActivityKind(g.Key)][0], day.address("kind", g.Key)
		}
		if g.N <= len(g.First) {
			x.All = ""
		}
		for _, e := range g.First {
			x.Lines = append(x.Lines, s.activityLineOf(r.Principal, e, when(e)))
		}
		page.Groups = append(page.Groups, x)
	}
	if list.Loose > 0 {
		why := map[core.ActivityGrouping]string{core.ActivityByMachine: "about no machine, or about more than three at once", core.ActivityByScan: "about no scan", core.ActivityByPerson: "nothing that a person did by hand"}[q.by]
		page.Loose = plural(list.Loose, "1 more event is ", "%s more events are ") + why + "."
	}
	if list.Next != "" {
		page.More, page.MoreText = q.address("cursor", list.Next), map[core.ActivityGrouping]string{core.ActivityByMachine: "More machines", core.ActivityByScan: "Earlier scans", core.ActivityByPerson: "More people"}[q.by]
	}
	return nil
}

// newHeat makes the picture of the period. Up to 30 days have a square each,
// more of them a square for each week.
func newHeat(now time.Time, list core.ActivityPage) *heat {
	n := len(list.Days)
	if n < 2 {
		return nil
	}
	step, unit := 1, "day"
	h := &heat{}
	if n > 30 {
		step, unit = 7, "week"
	} else if n > 14 {
		h.Class = "w30"
	} else if n <= 7 {
		h.Class = "w7"
	}
	type column struct {
		from, to    time.Time
		n, problems map[core.ActivityKind]int
	}
	var columns []column
	for i := n; i > 0; i -= step { // whole weeks from the last day back
		from := max(0, i-step)
		c := column{from: list.Days[from].Day.Time(), to: list.Days[i-1].Day.Time(), n: map[core.ActivityKind]int{}, problems: map[core.ActivityKind]int{}}
		for _, d := range list.Days[from:i] {
			for k, x := range d.Kinds {
				c.n[k] += x
			}
			for k, x := range d.Problems {
				c.problems[k] += x
			}
		}
		columns = append(columns, c)
	}
	slices.Reverse(columns)
	h.Numbers.Head = []string{"Kind"}
	names := make([]string, len(columns))
	for i, c := range columns {
		h.Columns = append(h.Columns, c.from.Format("2"))
		names[i] = day(now, c.from)
		if step > 1 {
			names[i] = day(now, c.from) + " to " + day(now, c.to)
			h.Columns[i] = c.from.Format("2/1")
		}
		h.Numbers.Head = append(h.Numbers.Head, day(now, c.from))
	}
	most, mostN := "", 0
	for _, k := range core.ActivityKinds() {
		if list.Kinds[k] == 0 {
			continue
		}
		top := 0
		for _, c := range columns {
			top = max(top, c.n[k])
		}
		name := activityKinds[k][0]
		short, _, _ := strings.Cut(name, " and")
		row, numbers := heatRow{Name: short}, []string{name}
		for i, c := range columns {
			cell := heatCell{Tip: name + ", " + names[i] + "|" + count(c.n[k], "event", "events")}
			if x := c.n[k]; x > 0 {
				cell.Class = "h" + itoa(min(4, 1+3*x/max(top, 4)))
			}
			if x := c.problems[k]; x > 0 {
				cell.Class += " bad"
				cell.Tip += ", " + plural(x, "1 to look at", "%s to look at")
			}
			row.Cells, numbers = append(row.Cells, cell), append(numbers, num(c.n[k]))
		}
		if list.Kinds[k] > mostN {
			most, mostN = name, list.Kinds[k]
		}
		h.Rows, h.Numbers.Rows = append(h.Rows, row), append(h.Numbers.Rows, numbers)
	}
	if len(h.Rows) == 0 {
		return nil
	}
	h.Head = heatHead(list)
	first, last := list.Days[0].Day.Time(), list.Days[n-1].Day.Time()
	h.Sub = first.Format("2 January") + " to " + last.Format("2 January") + ", one square is one " + unit
	if first.Month() == last.Month() {
		h.Sub = first.Format("2") + " to " + last.Format("2 January") + ", one square is one " + unit
	}
	h.Label = "Events of " + count(n, "day", "days") + " by kind. " + most + " has the most, " + num(mostN)
	return h
}

// heatHead is the sentence above the picture. It names a kind whose problems
// grew: at least three in the last three days, and more than in all days before.
func heatHead(list core.ActivityPage) string {
	n := len(list.Days)
	words := map[core.ActivityKind]string{core.ActivityScan: "scans", core.ActivityFinding: "findings", core.ActivityAccess: "access", core.ActivityAttackers: "flaws that attackers use", core.ActivityContent: "the content", core.ActivityReport: "reports", core.ActivityDiscovery: "searches", core.ActivitySignIn: "sign-ins"}
	if n >= 7 {
		best, most := core.ActivityKind(""), 0
		for k := range words {
			late, before := 0, 0
			for i, d := range list.Days {
				if i >= n-3 {
					late += d.Problems[k]
				} else {
					before += d.Problems[k]
				}
			}
			if late >= 3 && late > before && (late > most || late == most && k < best) {
				best, most = k, late
			}
		}
		if best != "" {
			return "Problems with " + words[best] + " grew in the last three days"
		}
	}
	if list.Problems > 0 {
		return plural(list.Problems, "One event asks for a look", "%s events ask for a look")
	}
	return "No event asks for a look"
}

// apiActivityGroups is the time line in groups for programs.
func (s *Server) apiActivityGroups(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseActivityFilter(q, "group", "cursor", "limit")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Activity.Groups(r.Context(), r.Principal, f, cmp.Or(core.ActivityGrouping(q.Get("group")), core.ActivityByMachine), r.Page())
}

// ---------- saved views ----------

// activityViewPage is the data of pages/activity-view.html.
type activityViewPage struct {
	Form     *Form
	Name     Field
	Facts    []Pair
	Who      []Choice
	Pin      Choice
	Query    string
	Back     string
	Saved    []savedRow
	CanShare bool
}

func (activityViewPage) Place() string { return "/activity" }

func (s *Server) activityViewNew(w http.ResponseWriter, r *Request) error {
	return s.activityView(w, r, http.StatusOK, NewForm(url.Values{"query": {r.URL.Query().Encode()}, "pin": {"yes"}}))
}

// activityView is the form that keeps the filter and the grouping of the time
// line under a name.
func (s *Server) activityView(w http.ResponseWriter, r *Request, status int, form *Form) error {
	values, err := url.ParseQuery(form.Get("query"))
	if err != nil {
		return core.Invalidf("query", "The filter cannot be read.")
	}
	q, err := readActivityQuery(values)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Activity.List(r.Context(), r.Principal, q.filter, core.Page{Limit: 1})
	if err != nil {
		return err
	}
	filters, err := s.activityFilters(r.Context(), r, q, list)
	if err != nil {
		return err
	}
	page := activityViewPage{Form: form, Back: q.address(), CanShare: r.Principal.Roles.Has(core.RoleOperator)}
	page.Query = with(q.url, "group", string(q.by)).Encode()
	for _, t := range filters.Tokens {
		name, value, ok := cutToken(t.Text)
		if !ok {
			name, value = "Only", t.Text
		}
		page.Facts = append(page.Facts, Pair{Name: name, Text: value})
	}
	by := "Day"
	if q.by != "" {
		by = sentence(string(q.by))
	}
	page.Facts = append(page.Facts, Pair{Name: "Group by", Text: by}, Pair{Name: "Period", Text: "The last " + count(cmp.Or(q.filter.Days, core.ActivityDays), "day", "days")}, Pair{Name: "Matches now", Text: count(list.Total, "event", "events"), Href: page.Back})
	form.Name("name", "name", "the name")
	page.Name = form.Field(Field{ID: "name", Label: "Name", MaxLength: 100, Required: true, Hint: "Short, because it stands in the navigation"})
	page.Who = []Choice{form.Choice("who", "me", "Only you", "", true), form.Choice("who", "all", "Everybody", "Only you and an admin can change or delete it", false)}
	page.Pin = Choice{Name: "pin", Value: "yes", Head: "Pin it", Text: "It stands in your navigation, at most eight do", On: form.Is("pin", "yes"), Many: true}
	saved, err := s.opts.Services.SavedFilters.List(r.Context(), r.Principal, core.FilterActivity)
	if err != nil {
		return err
	}
	for _, f := range saved {
		if f.ID == "" {
			continue
		}
		row := savedRow{ID: f.ID, Name: core.Visible(f.Name, 60), Href: "/activity?" + f.Query, Who: "Only you", Own: f.UserID == r.Principal.UserID || r.Principal.Roles.Has(core.RoleAdmin)}
		if f.Shared {
			row.Who = "Everybody, from " + core.Visible(f.CreatedBy.Name, 60)
		}
		page.Saved = append(page.Saved, row)
	}
	return s.Render(w, r, status, "activity-view", titleOf(form, "Save this view"), page)
}

func (s *Server) activityViewSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	filters, ctx, p := s.opts.Services.SavedFilters, r.Context(), r.Principal
	if id := form.Get("delete"); id != "" {
		if err := filters.Delete(ctx, p, id); err != nil {
			return err
		}
		return s.Done(w, r, "/activity", Flash{Lead: "The view is deleted."})
	}
	f, err := filters.Save(ctx, p, core.SavedFilter{Name: form.Get("name"), Page: core.FilterActivity, Query: form.Get("query"), Shared: form.Is("who", "all")})
	form.Lead = "The view was not saved."
	if form.Refuse(err) {
		return s.activityView(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	done := Flash{Lead: "The view " + f.Name + " is saved."}
	if form.Is("pin", "yes") {
		pins, err := filters.Pins(ctx, p)
		if err != nil {
			return err
		}
		refs := []core.PinRef{}
		for _, x := range pins {
			refs = append(refs, x.PinRef)
		}
		if _, err = filters.SetPins(ctx, p, append(refs, core.PinRef{FilterID: f.ID})); err == nil {
			done.Text = "It is pinned to your navigation."
		} else if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
			done.Text = "It was not pinned: " + e.Message
		} else {
			return err
		}
	}
	return s.Done(w, r, "/activity?"+f.Query, done)
}
