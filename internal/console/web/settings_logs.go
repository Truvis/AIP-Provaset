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

// Settings, Logs: what each scan did on each machine, the searches and the updates of the
// content, and with the choice "The console" what the console itself has to say. And how much
// the logs of scans hold.

// logsPage is the data of settings-logs.html.
type logsPage struct {
	// Of are the two lists, for who may read both.
	Of      []Segment
	Filters Filters
	Rows    []logsRow
	Foot    Pager
	Nothing string
	// More is set when a text was looked for in some logs, and older ones are left.
	More string
	// Lines are those of the console, Cut how many more fit and Gone how many it has let go.
	Lines   []consoleRow
	Console bool
	Cut     string
	Admin   bool
	Level   Field
	Seen    string
	Kept    []Pair
	Watches []watchRow
}

func (logsPage) Place() string { return "/settings/logs" }

// logsRow is one run in the list.
type logsRow struct {
	Name, Href, What, Result, When string
	Bad                            bool
}

type consoleRow struct {
	When, Text, Values string
	Bad                bool
}

// watchRow is a machine whose next scans write everything down.
type watchRow struct{ Name, Href, Until, By string }

// logLevels are the words for how much is written down.
var logLevels = map[core.LogLevel]string{core.LogSteps: "Steps and problems", core.LogNormal: "Every command", core.LogEverything: "Everything"}

// logLists are the choices for "What".
var logLists = [][2]string{{string(core.LogSSH), "Scans"}, {string(core.LogAccess), "Tries of a login"}, {string(core.LogWeb), "Web addresses"}, {string(core.LogRootfs), "Mounted disks"}, {string(core.LogDiscovery), "Searches"}, {string(core.LogContent), "Detection content"}}

const logsDays = 30 // how far the list looks back when nobody says more

type logsQuery struct {
	filter  core.LogFilter
	console bool
	url     url.Values
}

// readLogsQuery reads the address of the list. What somebody mistypes is an error, as
// everywhere.
func readLogsQuery(q url.Values) (out logsQuery, err error) {
	switch v := q.Get("of"); v {
	case "", "scans":
	case "console":
		out.console = true
	default:
		return out, core.Invalidf("of", "There is no log %q.", core.Visible(v, 40))
	}
	out.filter, err = core.ParseLogFilter(q, append(core.PageParameters(), "of", "group", "from")...)
	out.url = core.EncodeLogFilter(out.filter)
	f := &out.filter
	if f.Days == 0 && f.On == "" && !f.Last && f.Same == "" && f.ScanID == "" && f.MachineID == "" {
		f.Days = logsDays
	}
	return out, err
}

func (s *Server) logsShow(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readLogsQuery(r.URL.Query())
	if err != nil {
		return err
	}
	page := logsPage{Admin: r.Principal.Roles.Has(core.RoleAdmin), Console: q.console}
	if page.Admin {
		page.Of = []Segment{{Text: "Scans", Href: "/settings/logs", Current: !q.console}, {Text: "The console", Href: "/settings/logs?of=console", Current: q.console}}
	}
	if q.console {
		if !page.Admin {
			return core.Forbiddenf("Your account does not have the role for this. It needs admin.")
		}
		err = s.consoleLines(r, &page)
	} else {
		err = s.runLines(r, q, &page)
	}
	if err == nil && page.Admin {
		err = s.logSettings(r, &page)
	}
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-logs", "Logs", page)
}

func (s *Server) runLines(r *Request, q logsQuery, page *logsPage) error {
	ctx, p, now := r.Context(), r.Principal, r.Now
	list, err := s.opts.Services.Logs.List(ctx, p, q.filter, core.Page{Limit: 25, Cursor: r.URL.Query().Get("cursor")})
	if err != nil {
		return err
	}
	text := q.filter.Query != ""
	for _, x := range list.Items {
		page.Rows = append(page.Rows, newLogsRow(now, x))
	}
	page.Foot = newPager(r, len(list.Items), list.Next, map[bool]string{false: count(list.Total, "log", "logs")}[text]) // with a text nobody has counted
	if text && list.Next != "" {
		page.More = count(list.Searched, "log was", "logs were") + " searched, the next page goes on with older ones"
	}
	if len(page.Rows) == 0 {
		page.Nothing = "/settings/logs"
	}
	page.Filters, err = s.logsFilters(ctx, r, q)
	return err
}

func newLogsRow(now time.Time, x core.RunLog) logsRow {
	row := logsRow{Name: core.Visible(x.Name, core.MaxMachineName), Href: "/settings/logs/" + x.ID, Result: runResult(x).Text, When: sentence(moment(now, x.StartedAt)), Bad: x.Result == core.LogFailed || x.Result == core.LogPart || x.Problems > 0}
	if x.ScanID != "" {
		row.Href = runHref(x)
	}
	for _, k := range logLists {
		if k[0] == string(x.Kind) {
			row.What = k[1]
		}
	}
	switch x.Kind {
	case core.LogSSH:
		row.What = "Scan"
	case core.LogAccess:
		row.What = "Try of the login"
	case core.LogDiscovery:
		if row.What = "Search"; x.Result == core.LogRead {
			row.Result = "Done"
		}
	case core.LogContent:
		if row.Name, row.What = "Detection content", "Update"; x.ContentVersion > 0 {
			row.What = "Version " + num(int(x.ContentVersion))
		}
		if x.Result == core.LogRead {
			row.Result = "Done"
		}
	}
	return row
}

func (s *Server) logsFilters(ctx context.Context, r *Request, q logsQuery) (Filters, error) {
	l := listQuery{path: "/settings/logs", q: q.url}
	one := func(g FilterGroup) FilterGroup { g.One = true; return g }
	lists := slices.DeleteFunc(slices.Clone(logLists), func(x [2]string) bool {
		return x[0] == string(core.LogDiscovery) && !r.Principal.Roles.Has(core.RoleOperator)
	})
	out := Filters{Action: l.path, Clear: l.path, Find: &Find{"q", q.url.Get("q")}, Groups: []FilterGroup{
		one(l.group("Result", "problems", [2]string{"true", "With a problem"})), one(l.group("Each machine", "last", [2]string{"true", "Its last one"})),
		one(l.group("When", "days", [2]string{"1", "Last 24 hours"}, [2]string{"7", "Last 7 days"}, [2]string{itoa(allLogDays), "All that are kept"})), l.group("What", "kind", lists...)}}
	out.Tokens = l.tokens(out.Groups)
	out.N = len(out.Tokens)
	add := func(name, text string) {
		out.Keep = append(out.Keep, hiddenOf(url.Values{name: q.url[name]})...)
		out.Tokens = append(out.Tokens, Token{text, l.with(name)})
	}
	f := q.filter
	if f.Query != "" {
		out.Tokens = append(out.Tokens, Token{"“" + core.Visible(f.Query, 60) + "”", l.with("q")})
	}
	if f.MachineID != "" {
		name := "a machine that is gone"
		if m, err := s.opts.Services.Machines.Get(ctx, r.Principal, f.MachineID); err == nil {
			name = core.Visible(m.Name, 60)
		}
		add("machine", "On "+name)
	}
	if f.ScanID != "" {
		add("scan", "Of one scan")
	}
	if f.Detection != "" {
		add("detection", "Without an answer of "+core.Visible(f.Detection, 60))
	}
	if f.Owner != nil {
		add("owner", "Owner: "+cmp.Or(core.Visible(*f.Owner, 60), "nobody"))
	}
	if f.Tag != "" {
		add("tag", "Tag "+core.Visible(f.Tag, 60))
	}
	if f.Same != "" {
		add("same", "The same problem")
	}
	if f.On != "" {
		add("on", "On "+longDay(f.On.Time()))
	}
	if f.SlowerThan > 0 {
		add("slower", "Slower than "+count(f.SlowerThan, "second", "seconds"))
	}
	for _, x := range f.Results {
		add("result", map[core.LogResult]string{core.LogRead: "Everything read", core.LogPart: "Something not read", core.LogFailed: "Not scanned", core.LogCancelled: "Cancelled"}[x])
	}
	for _, x := range f.Causes {
		words, _ := core.LogCauseTitle(x)
		add("cause", words)
	}
	for _, x := range f.Levels {
		add("level", logLevels[x])
	}
	return out, nil
}

const consoleShown = 200

// consoleLines are the last lines of the console itself, the newest first.
func (s *Server) consoleLines(r *Request, page *logsPage) error {
	log, err := s.opts.Services.Logs.Console(r.Context(), r.Principal, 0)
	if err != nil {
		return err
	}
	q := with(r.URL.Query(), "cursor", "", "from", "", "limit", "")
	l := listQuery{path: "/settings/logs", q: q}
	group := l.group("Result", "problems", [2]string{"true", "With a problem"})
	text := strings.TrimSpace(q.Get("q"))
	page.Filters = Filters{Action: l.path, Clear: l.path + "?of=console", Keep: []Hidden{{"of", "console"}}, Find: &Find{"q", q.Get("q")}, Groups: []FilterGroup{group}, Tokens: l.tokens([]FilterGroup{group})}
	if page.Filters.N = len(page.Filters.Tokens); text != "" {
		page.Filters.Tokens = append(page.Filters.Tokens, Token{"“" + core.Visible(text, 60) + "”", l.with("q")})
	}
	fits := 0
	for _, x := range slices.Backward(log.Lines) {
		row := consoleRow{When: sentence(moment(r.Now, x.At)), Text: sentence(core.Visible(x.Text, 500)), Bad: x.Level == "warn" || x.Level == "error"}
		var values []string
		for _, v := range x.Values {
			values = append(values, core.Visible(v.Name, 60)+": "+core.Visible(v.Value, 500))
		}
		row.Values = strings.Join(values, ", ")
		if q.Get("problems") == "true" && !row.Bad || text != "" && !strings.Contains(strings.ToLower(row.Text+" "+row.Values), strings.ToLower(text)) {
			continue
		}
		if fits++; fits <= consoleShown {
			page.Lines = append(page.Lines, row)
		}
	}
	if fits == 0 {
		page.Nothing = page.Filters.Clear
	}
	if fits > consoleShown {
		page.Cut = num(consoleShown) + " of " + num(fits) + " lines"
	}
	return nil
}

func (s *Server) logSettings(r *Request, page *logsPage) error {
	x, err := s.opts.Services.Logs.Settings(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form := NewForm(url.Values{"level": {string(x.Level)}})
	page.Seen = form.Stored(form.Values, levelShared).Seen()
	page.Level = form.Field(Field{ID: "level", Label: "Write down", Type: "select", Options: []Option{{Value: string(core.LogNormal), Text: logLevels[core.LogNormal]}, {Value: string(core.LogSteps), Text: logLevels[core.LogSteps]}}})
	for _, m := range x.Machines {
		page.Watches = append(page.Watches, watchRow{Name: core.Visible(m.Machine.Name, core.MaxMachineName), Href: machineHref(m.Machine.ID), Until: momentUTC(r.Now, m.Until), By: core.Visible(m.By.Public(), 80)})
	}
	kept := func(name string, days int) {
		v := Pair{Name: name, Text: "Always"}
		if days > 0 {
			v.Text = count(days, "day", "days")
		}
		page.Kept = append(page.Kept, v)
	}
	kept("Steps and problems", x.StepDays)
	kept("Every command", cmp.Or(x.DetailDays, x.StepDays))
	return nil
}

var levelShared = []Shared{{Key: "level", Words: "the level"}}

func (s *Server) logUsualSet(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	now, err := s.opts.Services.Logs.Settings(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Rebase(url.Values{"level": {string(now.Level)}}, levelShared) // with two answers nobody can want a third one
	if _, err := s.opts.Services.Logs.SetLevel(r.Context(), r.Principal, core.LogLevel(form.Get("level"))); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/logs", Flash{Lead: "Saved", Text: "The next scans write it down like this."})
}

// logsExport streams the logs that a filter leaves.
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
