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

// All logs, in groups by kind, detection, cause or machine, or one run after the
// other. A group shows its first runs, those with a problem first.

// logsPage is the data of pages/scans/logs.html.
type logsPage struct {
	Head, Sub string
	Action    *Segment // the button in the head
	Side      []sideGroup
	Filters   FilterForm
	Runs      int
	Said      string // "in the last 24 hours, 52 with a problem"
	By        Segments
	Export    *Export
	Groups    []logsGroup
	Rows      []logsRow
	Pager     Pager
	Searched  string
	Empty     *Empty
}

func (logsPage) Place() string { return "/logs" }

type logsGroup struct {
	Name, Sub, Href string // Href is a page about the thing itself
	HrefText        string
	Runs, Problems  int
	Say             string // what the second number counts
	Open            bool
	Rows            []logsRow
	More            Segment
}

type logsRow struct {
	Name    Host
	Text    string // the name of a run without a machine
	Href    string
	About   string
	Result  Mark
	What    string
	At      time.Time
	Day     string // of a run that is not from today
	Took    string
	Running bool
}

const (
	logsShown      = 50
	logsGroupsOpen = 2
	byNoLogGroup   = "none"
)

// logPeriods are the lengths that the form offers. Without one the page has a day.
var logPeriods = []struct {
	days int
	text string
}{{1, "Last 24 hours"}, {7, "Last 7 days"}, {30, "Last 30 days"}, {allLogDays, "All that is kept"}}

// logSlower are the times of "Slower than", in seconds.
var logSlower = []struct {
	seconds int
	text    string
}{{1, "1 second"}, {5, "5 seconds"}, {30, "30 seconds"}, {120, "2 minutes"}}

// logResults and logLevels are the words of these filters.
var (
	logResults = map[core.LogResult][2]string{core.LogRead: {"Everything read", "check"}, core.LogPart: {"Something not read", "no-read"}, core.LogFailed: {"Not checked", "alert"}, core.LogCancelled: {"Cancelled", "more"}}
	logLevels  = map[core.LogLevel]string{core.LogSteps: "Steps", core.LogNormal: "Normal", core.LogEverything: "Everything"}
)

type logsQuery struct {
	filter core.LogFilter
	by     string
	url    url.Values
}

func readLogsQuery(q url.Values) (logsQuery, error) {
	out := logsQuery{by: cmp.Or(q.Get("group"), string(core.LogsByKind))}
	if out.by != byNoLogGroup && !slices.Contains(core.LogGroupBys(), core.LogGroupBy(out.by)) {
		return out, core.Invalidf("group", "The logs are grouped by kind, scan, detection, cause or machine.")
	}
	var err error
	out.filter, err = core.ParseLogFilter(q, append(core.PageParameters(), "group", "from")...)
	f := &out.filter
	if f.On != "" {
		f.Days = 0
	}
	if f.Days == 0 && f.On == "" && !f.Last && f.Same == "" && f.ScanID == "" {
		f.Days = 1
	}
	if f.Query != "" { // a text is looked for in one log after the other
		out.by = byNoLogGroup
	}
	out.url = core.EncodeLogFilter(*f)
	return out, err
}

// address is the page with this filter and another value of some of it.
func (q logsQuery) address(change ...string) string {
	v := with(q.url)
	if q.by != string(core.LogsByKind) {
		v.Set("group", q.by)
	}
	v = with(v, change...)
	if v.Get("days") == "1" {
		v.Del("days")
	}
	if v.Get("group") == string(core.LogsByKind) {
		v.Del("group")
	}
	return address("/logs", v)
}

// period says of which time the runs are.
func (q logsQuery) period(now time.Time) string {
	f := q.filter
	switch {
	case f.On != "":
		return "on " + longDay(f.On.Time())
	case f.Days == 1:
		return "in the last 24 hours"
	case f.Days >= allLogDays:
		return "that are kept"
	case f.Days > 0:
		return "in the last " + count(f.Days, "day", "days")
	case f.Last:
		return "the last one of each machine"
	case f.ScanID != "":
		return "of one scan"
	}
	return "that are kept"
}

func (s *Server) logsShow(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, map[string]func(url.Values, string){
		"owner": func(q url.Values, v string) { q.Set("owner", strings.TrimPrefix(v, noKey)) },
		"days": func(q url.Values, v string) {
			if v != "0" && v != "1" {
				q.Set("days", v)
			}
		},
	}); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readLogsQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, logs, now := r.Context(), r.Principal, s.opts.Services.Logs, r.Now
	first := core.Page{Limit: 1} // the numbers are all that is needed of it
	if q.by == byNoLogGroup {
		first = core.Page{Limit: logsShown, Cursor: r.URL.Query().Get("cursor")}
	}
	list, err := logs.List(ctx, p, q.filter, first)
	if err != nil {
		return err
	}
	page := logsPage{Head: "Logs", Sub: "What a scan did on a machine, line by line. A line has names, sizes and results, and never the content of a file.", Runs: list.Total}
	page.Said = q.period(now)
	text := q.filter.Query != ""
	switch {
	case text: // the numbers of the service are those without the text
		page.Runs, page.Said = len(list.Items), "with this text "+page.Said
		if list.Next != "" || r.URL.Query().Get("cursor") != "" {
			page.Said += ", on this page"
		}
	case list.Problems > 0:
		page.Said += ", " + num(list.Problems) + " with a problem"
	}
	page.Side = logsSide(q, list)
	if page.Filters, err = s.logsFilters(ctx, r, q); err != nil {
		return err
	}
	seg := func(text, icon string, by string) Segment {
		return Segment{Text: text, Icon: icon, Href: q.address("group", by), Current: q.by == by}
	}
	page.By = Segments{Text: "Group by", Label: "Group by", Small: true, Items: []Segment{seg("Kind", "scans", "kind"), seg("Scan", "clock", "scan"), seg("Detection", "detections", "detection"), seg("Cause", "alert", "cause"), seg("Machine", "machines", "machine"), seg("Nothing", "list", byNoLogGroup)}}
	if text {
		page.By.Items = nil
	}
	if text && len(list.Items) == 0 && list.Next != "" {
		page.Pager = newPager(r, 0, list.Next, "")
		page.Empty = &Empty{Icon: "search", Head: "Nothing yet", Text: "The text was looked for in the lines of " + count(list.Searched, "log", "logs") + ", and older ones are left.", Actions: []Button{{Href: page.Pager.Next, Text: "Look in the next ones", Main: true}}}
		return s.Render(w, r, http.StatusOK, "logs", page.Head, page)
	}
	if list.Total == 0 || text && len(list.Items) == 0 {
		page.Empty = &Empty{Icon: "log", Head: "No run fits", Text: "Nothing like it ran " + strings.TrimPrefix(q.period(now), "that are kept") + ".", Actions: []Button{{Href: "/logs", Text: "Clear the filters", Main: true}}}
		if q.filter.Days < allLogDays {
			page.Empty.Text = strings.ReplaceAll(page.Empty.Text, " .", ".") + " Something older may be there."
			page.Empty.Actions = append(page.Empty.Actions, Button{Href: q.address("days", itoa(allLogDays), "on", ""), Text: "Look at all that is kept"})
		}
		return s.Render(w, r, http.StatusOK, "logs", page.Head, page)
	}
	file := func(format string) string { return address("/logs/export", with(q.url, "format", format)) }
	page.Export = &Export{What: count(list.Total, "run", "runs"), Links: []Segment{{Text: "CSV", Href: file("csv")}, {Text: "JSON", Href: file("json")}}}
	if text {
		page.Export.What = "Every run with this text"
	}
	if q.by == byNoLogGroup {
		for _, x := range list.Items {
			page.Rows = append(page.Rows, newLogsRow(now, x))
		}
		page.Pager = newPager(r, len(list.Items), list.Next, map[bool]string{false: count(list.Total, "run", "runs")}[text])
		if list.Searched > 0 {
			page.Searched = "The text was looked for in the lines of " + count(list.Searched, "log", "logs") + "."
			if list.Next != "" {
				page.Searched += " The next page goes on with older ones."
			}
		}
		return s.Render(w, r, http.StatusOK, "logs", page.Head, page)
	}
	groups, err := logs.Groups(ctx, p, q.filter, core.LogGroupBy(q.by))
	if err != nil {
		return err
	}
	s.logsGroups(r, q, groups, &page)
	return s.Render(w, r, http.StatusOK, "logs", page.Head, page)
}

func (s *Server) logsGroups(r *Request, q logsQuery, groups core.LogGroups, page *logsPage) {
	p := r.Principal
	open := 0
	for _, g := range groups.Groups {
		if g.Problems > 0 {
			open++
		}
	}
	say := "with a problem"
	switch groups.By {
	case core.LogsByDetection:
		page.Head, say = "Logs by detection", "to look at"
		page.Sub = sentence(countWord(open)) + plural(open, " detection has a line", " detections have a line") + " that somebody should look at. A detection with a clear answer everywhere is not here."
		if open == 0 {
			page.Sub = "Every detection had a clear answer in these runs."
			page.Empty = &Empty{Icon: "check", Head: "Every detection had a clear answer", Text: "None failed, and none is without an answer in these runs."}
		}
	case core.LogsByCause:
		page.Head = "Logs by cause"
		page.Sub = "Why " + plural(groups.Problems, "one run has", "%s runs have") + " something to look at, and what comes next."
		if groups.Problems == 0 {
			page.Sub = "No run has something to look at."
		}
		if s.mayOpen(p, "/access") {
			page.Action = &Segment{Text: "Repair the access", Href: "/access", Icon: "key"}
		}
		if len(groups.Groups) == 0 {
			page.Empty = &Empty{Icon: "check", Head: "Nothing went wrong", Text: "Every machine of these runs was read."}
		}
	case core.LogsByMachine:
		page.Head = "Logs by machine"
	case core.LogsByScan:
		page.Head = "Logs by scan"
	}
	for i, g := range groups.Groups {
		x := logsGroup{Name: core.Visible(g.Title, 120), Runs: g.Runs, Problems: g.Problems, Say: say, Open: i < logsGroupsOpen && g.Problems > 0 || len(groups.Groups) == 1}
		slowest := ""
		if g.SlowestMS > 0 {
			slowest = "The slowest took " + inSeconds(g.SlowestMS)
		}
		switch groups.By {
		case core.LogsByDetection:
			x.Name, x.Sub = core.Visible(g.Key, 60), core.Visible(g.Title, 200)
			if g.Title == g.Key {
				x.Sub = ""
			}
			x.Href, x.HrefText = "/detections/"+url.PathEscape(g.Key)+"/runs", "All runs of this detection"
			x.Runs = 0 // each of them has something to look at
		case core.LogsByCause:
			x.Sub = g.Next
		case core.LogsByMachine:
			x.Sub = slowest
			if core.ValidID(g.Key) {
				x.Href, x.HrefText = "/machines/"+g.Key, "The machine"
			}
		case core.LogsByScan:
			if g.Scan != nil {
				x.Sub = strings.TrimSuffix(sinceDay(r.Now, g.Scan.At)+", "+g.Scan.At.UTC().Format("15:04")+" UTC. "+slowest, ". ")
				x.Href, x.HrefText = "/scans/"+g.Scan.ID, "The scan"
			}
		case core.LogsByKind:
			x.Sub = scansOf(g.Scans)
			switch core.LogKind(g.Key) {
			case core.LogSSH:
			case core.LogWeb:
				x.Sub += ". The version that a web server shows, and nothing of the machine"
			case core.LogRootfs:
				x.Sub += ". No services, ports and programs are known there"
			case core.LogContent:
				x.Sub = "Looks for new detections and version data"
			case core.LogDiscovery:
				x.Sub = "Which addresses of a network answer"
			case core.LogAccess:
				x.Sub += ". Logs in and asks what can be read. No finding changes"
			}
			x.Sub = strings.TrimPrefix(strings.TrimPrefix(x.Sub, ". ")+". "+slowest, ". ")
		}
		for _, y := range g.First {
			row := newLogsRow(r.Now, y)
			if groups.By == core.LogsByDetection {
				row.Name.Href += "?" + url.Values{"detection": {g.Key}}.Encode()
			}
			x.Rows = append(x.Rows, row)
		}
		if g.Runs > len(g.First) {
			v, err := url.ParseQuery(g.Query)
			if err == nil {
				x.More = Segment{Text: num(g.Runs-len(g.First)) + " more", Href: address("/logs", with(v, "group", byNoLogGroup))}
			}
		}
		page.Groups = append(page.Groups, x)
	}
}

// scansOf names the scans that a group of runs belongs to: "Nightly scan, Web and edge
// and 2 scans started by hand".
func scansOf(list []core.LogScans) string {
	var names []string
	for _, x := range list {
		names = append(names, x.Name())
	}
	return someOf(names, 3)
}

// logsExport writes the runs of a filter as a file, one line for each.
func (s *Server) logsExport(w http.ResponseWriter, r *Request) error {
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	q, err := readLogsQuery(query)
	if err != nil {
		return err
	}
	columns := []string{"started_at", "kind", "machine", "machine_id", "object", "system", "owner", "result", "cause", "what_happened", "to_look_at", "detections_without_answer", "lines", "level", "took_ms", "content_version", "scan_id", "log_id"}
	return exportList(s, w, r, exportFile[core.RunLog]{name: "logs", sheet: "Logs", format: format, action: core.ActionLogExport, filter: q.url.Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.RunLog], error) {
			return s.opts.Services.Logs.Runs(ctx, r.Principal, q.filter, p)
		},
		row: func(x core.RunLog) []any {
			object := ""
			if x.Machine.ID == "" {
				object = x.Name
			}
			return []any{x.StartedAt, string(x.Kind), x.Machine.Name, x.Machine.ID, object, x.System, x.Owner, string(x.Result), x.Cause, x.What, x.Problems, x.Unclear, x.Lines, string(x.Level), int(x.TookMS), int(x.ContentVersion), x.ScanID, x.ID}
		}})
}

func newLogsRow(now time.Time, x core.RunLog) logsRow {
	row := logsRow{Href: runHref(x), Result: runResult(x), What: core.Visible(x.What, 300), At: x.StartedAt, Took: inSeconds(x.TookMS), Running: x.Running}
	if isoDate(now) != isoDate(x.StartedAt) {
		row.Day = day(now, x.StartedAt)
	}
	switch {
	case x.Result == core.LogRead && x.Unclear > 0:
		row.What = "Everything was read. " + plural(x.Unclear, "One detection has", "%s detections have") + " no clear answer."
	case x.Kind == core.LogContent:
		row.Text = "Content"
		if x.ContentVersion > 0 {
			row.Text += " " + num(int(x.ContentVersion))
		}
		if row.Result.Kind != "attend" && x.Result == core.LogRead {
			row.Result.Text = "Looked for new content"
		}
	case x.Kind == core.LogDiscovery:
		row.Text = core.Visible(x.Name, 100)
		if row.Result.Kind != "attend" && x.Result == core.LogRead {
			row.Result.Text = "Search ended"
		}
	}
	if row.Text == "" {
		row.Name = newHost(x.Name, row.Href)
		row.About = strings.TrimPrefix(core.Visible(x.System, 60)+", "+cmp.Or(core.Visible(x.Owner, 60), "No owner"), ", ")
	}
	return row
}

// logsSide are the filters with their numbers. A click on one that is set takes it
// away.
func logsSide(q logsQuery, list core.LogPage) []sideGroup {
	f := q.filter
	set := func(name, value string, on bool) string {
		if on {
			return q.address(name, "")
		}
		return q.address(name, value)
	}
	kinds := sideGroup{Head: "Kind of scan"}
	for _, k := range core.LogKinds() {
		if n, on := list.Kinds[k], slices.Contains(f.Kinds, k); n > 0 || on {
			kinds.Items = append(kinds.Items, sideItem{Icon: logKindIcons[k], Text: core.LogKindTitle(k), N: n, On: on, Href: set("kind", string(k), on)})
		}
	}
	results := sideGroup{Head: "Result"}
	for _, x := range core.LogResults() {
		if n, on := list.Results[x], slices.Contains(f.Results, x); n > 0 || on {
			results.Items = append(results.Items, sideItem{Icon: logResults[x][1], Text: logResults[x][0], N: n, On: on, Attend: x == core.LogPart || x == core.LogFailed, Href: set("result", string(x), on)})
		}
	}
	if list.Problems > 0 || f.Problems {
		results.Items = append(results.Items, sideItem{Icon: "eye", Text: "To look at", N: list.Problems, On: f.Problems, Href: set("problems", "true", f.Problems)})
	}
	causes := sideGroup{Head: "Cause"}
	for _, c := range core.LogCauses() {
		if n, on := list.Causes[c], slices.Contains(f.Causes, c); n > 0 || on {
			title, _ := core.LogCauseTitle(c)
			causes.Items = append(causes.Items, sideItem{Icon: map[string]string{core.CauseReadLess: "no-read", core.CauseNotRead: "no-read", core.CauseDetection: "detections"}[c], Text: title, N: n, On: on, Attend: true, Href: set("cause", c, on)})
			if x := &causes.Items[len(causes.Items)-1]; x.Icon == "" {
				x.Icon = "key"
			}
		}
	}
	slices.SortStableFunc(causes.Items, func(a, b sideItem) int { return b.N - a.N })
	dets := sideGroup{Head: "Detection, to look at"}
	for i, d := range list.Detections {
		if on := f.Detection == d.ID; i < 6 || on {
			dets.Items = append(dets.Items, sideItem{Icon: "detections", Text: core.Visible(d.ID, 60), N: d.Runs, On: on, Href: set("detection", d.ID, on)})
		}
	}
	return slices.DeleteFunc([]sideGroup{kinds, results, causes, dets}, func(g sideGroup) bool { return len(g.Items) == 0 })
}

func (s *Server) logsFilters(ctx context.Context, r *Request, q logsQuery) (FilterForm, error) {
	f, p := q.filter, r.Principal
	owners, err := s.opts.Services.Findings.Owners(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	tags, err := s.opts.Services.Machines.Tags(ctx, p)
	if err != nil {
		return FilterForm{}, err
	}
	slow, level := "", ""
	if f.SlowerThan > 0 {
		slow = itoa(f.SlowerThan)
	}
	if len(f.Levels) == 1 {
		level = string(f.Levels[0])
	}
	days := itoa(f.Days)
	if f.On != "" {
		days = ""
	}
	whoseNow := ""
	if f.Owner != nil {
		whoseNow = cmp.Or(*f.Owner, noKey)
	}
	form := NewForm(url.Values{"owner": {whoseNow}, "tag": {f.Tag}, "days": {days}, "slower": {slow}, "level": {level}, "on": {string(f.On)}})
	var periods []Option
	known := false
	for _, x := range logPeriods {
		periods, known = append(periods, Option{Value: itoa(x.days), Text: x.text}), known || x.days == f.Days
	}
	switch {
	case f.On != "":
		periods = append([]Option{{Value: "", Text: longDay(f.On.Time())}}, periods...)
	case f.Days == 0:
		periods = append([]Option{{Value: "0", Text: "Any time"}}, periods...)
	case !known:
		periods = append(periods, Option{Value: days, Text: "Last " + count(f.Days, "day", "days")})
	}
	whose, tag := []Option{{Text: "Anyone"}, {Value: noKey, Text: "No owner"}}, []Option{{Text: "Any"}}
	for _, o := range owners {
		whose = append(whose, Option{Value: o, Text: core.Visible(o, 60)})
	}
	for _, t := range tags {
		tag = append(tag, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
	}
	slower, levels := []Option{{Text: "Any"}}, []Option{{Text: "Any"}}
	for _, x := range logSlower {
		slower = append(slower, Option{Value: itoa(x.seconds), Text: x.text})
	}
	if slow != "" && !slices.ContainsFunc(slower, func(o Option) bool { return o.Value == slow }) {
		slower = append(slower, Option{Value: slow, Text: count(f.SlowerThan, "second", "seconds")})
	}
	for _, l := range core.LogLevels() {
		levels = append(levels, Option{Value: string(l), Text: logLevels[l]})
	}
	hint := "Machine"
	if p.Roles.HasAny(core.RoleOperator, core.RoleAdmin) {
		hint = "Machine, path, command"
	}
	out := FilterForm{Action: "/logs", Text: f.Query, Hint: hint, Label: hint, Says: "Filter the logs", Clear: address("/logs", with(url.Values{}, "group", strings.TrimPrefix(q.by, string(core.LogsByKind)))), Fields: []Field{
		form.Field(Field{ID: "days", Label: "Day", Type: "select", InputClass: "auto", Options: periods}),
		form.Field(Field{ID: "owner", Label: "Owner", Type: "select", InputClass: "auto", Options: whose}),
		form.Field(Field{ID: "slower", Label: "Slower than", Type: "select", InputClass: "auto", Options: slower}),
	}, Wider: []Field{
		form.Field(Field{ID: "tag", Label: "Tag", Type: "select", Options: tag}),
		form.Field(Field{ID: "level", Label: "Level", Type: "select", Options: levels}),
		form.Field(Field{ID: "on", Label: "On one day", Type: "date"}),
	}}
	out.Keep = hiddenOf(with(q.url, "group", q.by), "q", "days", "owner", "slower", "tag", "level", "on")
	token := func(text string, change ...string) {
		out.Tokens = append(out.Tokens, Token{Text: text, Href: q.address(change...)})
	}
	words := func(name, what string, list []string) {
		if len(list) > 0 {
			token(what+": "+strings.Join(list, ", "), name, "")
		}
	}
	var some []string
	for _, k := range f.Kinds {
		some = append(some, core.LogKindTitle(k))
	}
	words("kind", "Kind", some)
	some = nil
	for _, x := range f.Results {
		some = append(some, logResults[x][0])
	}
	words("result", "Result", some)
	some = nil
	for _, c := range f.Causes {
		title, _ := core.LogCauseTitle(c)
		some = append(some, title)
	}
	words("cause", "Cause", some)
	some = nil
	for _, l := range f.Levels {
		some = append(some, logLevels[l])
	}
	words("level", "Level", some)
	if f.Problems {
		token("To look at", "problems", "")
	}
	if f.Last {
		token("The last run of each machine", "last", "")
	}
	if f.Same != "" {
		token("The same problem as one line", "same", "")
	}
	if f.MachineID != "" {
		name := "one that is gone"
		if m, err := s.opts.Services.Machines.Get(ctx, p, f.MachineID); err == nil {
			name = core.Visible(m.Name, 60)
		}
		token("Machine: "+name, "machine", "")
	}
	if f.ScanID != "" {
		name := "one that is gone"
		if x, err := s.opts.Services.Scans.Get(ctx, p, f.ScanID); err == nil {
			schedules, _, err := s.scheduleNames(ctx, r)
			if err != nil {
				return FilterForm{}, err
			}
			name = core.NameOfScan(x, schedules[x.ScheduleID]) + ", " + sinceDay(r.Now, scanStart(x)) + ", " + scanStart(x).UTC().Format("15:04") + " UTC"
		}
		token("Scan: "+name, "scan", "")
	}
	if f.Detection != "" {
		token("Detection: "+core.Visible(f.Detection, 60), "detection", "")
	}
	if f.Owner != nil {
		token("Owner: "+cmp.Or(core.Visible(*f.Owner, 60), "nobody"), "owner", "")
	}
	if f.Tag != "" {
		token("Tag: "+core.Visible(f.Tag, 60), "tag", "")
	}
	if f.SlowerThan > 0 {
		token("Slower than "+count(f.SlowerThan, "second", "seconds"), "slower", "")
	}
	if f.On != "" {
		token("On "+longDay(f.On.Time()), "on", "")
	}
	if f.Query != "" {
		token("Text: "+core.Visible(f.Query, 60), "q", "")
	}
	return out, nil
}
