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
)

// scansOnPage is how many scans the list has on a page.
const scansOnPage = 25

// scanQuery is the query of the list of scans. The page of a scan carries it,
// so that it knows its place.
type scanQuery struct {
	url    url.Values
	filter core.ScanFilter
}

func readScanQuery(q url.Values) (scanQuery, error) {
	out := scanQuery{url: with(q, "cursor", "", "from", "", "limit", "", "show", "")}
	var err error
	out.filter, err = core.ParseScanFilter(q, append(core.PageParameters(), "show")...)
	// The list is about scans. A check of the access has its own page.
	out.filter.Kind = cmp.Or(out.filter.Kind, core.KindScan)
	return out, err
}

func (q scanQuery) href(pairs ...string) string { return address("/scans", with(q.url, pairs...)) }

func (q scanQuery) one(id string) string { return address("/scans/"+id, q.url) }

// scanName is what a scan is called: what somebody asked for. Host is set for
// a single machine.
type scanName struct {
	Text string
	Host *Host
}

// listed is the name in a list, which has less room: "Tags web and edge".
func (n scanName) listed(x core.Scan) scanName {
	if len(x.Scope.Tags) == 0 || x.Scope.All {
		return n
	}
	var tags []string
	for _, t := range x.Scope.Tags {
		tags = append(tags, core.Visible(t, 60))
	}
	return scanName{Text: plural(len(tags), "Tag ", "Tags ") + someNames(tags, 4)}
}

// resultOf is the state of a scan in a list, with what became of its window.
func resultOf(x core.Scan) Mark {
	switch {
	case x.MachinesSkipped > 0 && x.State == core.ScanCompletedWithErrors:
		return Mark{Text: num(x.MachinesSkipped) + " not started in time", Icon: "alert", Kind: "attend"}
	case x.State == core.ScanCompleted:
		return Mark{Text: "Checked", Icon: "check", Kind: "good"}
	case x.State == core.ScanRunning || x.State == core.ScanQueued:
		return Mark{Text: core.ScanStateLabel(x.State), Icon: "wait"}
	case x.State == core.ScanCancelled:
		return Mark{Text: "Cancelled", Icon: "alert", Kind: "attend"}
	}
	return scanMark(x.State, x.MachinesFailed+x.MachinesSkipped)
}

func nameOfScan(x core.Scan) scanName {
	switch {
	case x.Scope.All:
		return scanName{Text: "All machines"}
	case len(x.Scope.Tags) == 1:
		return scanName{Text: "Machines with the tag " + core.Visible(x.Scope.Tags[0], 60)}
	case len(x.Scope.Tags) > 1:
		var tags []string
		for _, t := range x.Scope.Tags {
			tags = append(tags, core.Visible(t, 60))
		}
		return scanName{Text: "Machines with a tag of " + someNames(tags, 4)}
	case x.Machines == 1 && x.Scope.Machine != "":
		h := newHost(x.Scope.Machine, "")
		return scanName{Host: &h}
	}
	return scanName{Text: count(x.Machines, "machine", "machines")}
}

// short is the name for the title of the tab and for a sentence.
func (n scanName) short() string {
	if n.Host != nil {
		return "one machine"
	}
	return strings.ToLower(n.Text[:1]) + n.Text[1:]
}

type scanRow struct {
	Href    string
	Name    scanName
	Started string
	By      string
	Result  Mark
	Checked string
	Ended   bool
	Opened  int
	Closed  int
	Took    string
}

// scansPage is the data of pages/scans.html.
type scansPage struct {
	Lead     string
	Now      []runningScan
	More     int // that run or wait besides
	Live     bool
	Operator bool
	Filters  FilterForm
	Total    int
	Rows     []scanRow
	Export   Export
	Pager    Pager
	Empty    *Empty
	First    *Empty // no scan at all
	Kept     string
}

// runningScan is a scan that runs, above the list.
type runningScan struct {
	Lead, Text, Href string
	Bar              Stack
}

var scanResults = []Option{{Value: "active", Text: "Running or waiting"}, {Value: "completed", Text: "Checked"}, {Value: "partly", Text: "Not all checked"}, {Value: "failed", Text: "Failed or interrupted"}, {Value: "cancelled", Text: "Cancelled"}}

var scanResultStates = map[string][]core.ScanState{
	"active":    {core.ScanQueued, core.ScanRunning},
	"completed": {core.ScanCompleted},
	"partly":    {core.ScanCompletedWithErrors},
	"failed":    {core.ScanFailed, core.ScanInterrupted},
	"cancelled": {core.ScanCancelled},
}

var scanTriggers = []Option{{Value: string(core.TriggerSchedule), Text: "A schedule"}, {Value: string(core.TriggerManual), Text: "A person"}, {Value: string(core.TriggerAPI), Text: "An API token"}}

var scanSince = []Option{{Value: "0", Text: "Today"}, {Value: "7", Text: "7 days"}, {Value: "30", Text: "30 days"}}

func sinceDays(now time.Time, value string) time.Time {
	return time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day()-number(value, 0, 3650), 0, 0, 0, 0, time.UTC)
}

// scheduleNames are the names of the schedules by id. A viewer may not read
// the schedules and gets none.
func (s *Server) scheduleNames(ctx context.Context, r *Request) (map[string]string, []core.Schedule, error) {
	if !r.Principal.Roles.Has(core.RoleOperator) {
		return nil, nil, nil
	}
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Schedule], error) {
		return s.opts.Services.Schedules.List(ctx, r.Principal, page)
	}, 1000)
	names := map[string]string{}
	for _, x := range list {
		names[x.ID] = x.Name
	}
	return names, list, err
}

func (s *Server) scanList(w http.ResponseWriter, r *Request) error {
	to, sent := clean(r, map[string]func(url.Values, string){
		"is.state": func(q url.Values, v string) {
			for _, x := range scanResultStates[v] {
				q.Add("state", string(x))
			}
		},
		"is.since": func(q url.Values, v string) {
			q.Set("since", core.EncodeScanFilter(core.ScanFilter{Since: sinceDays(r.Now, v)}).Get("since"))
		},
	})
	if sent {
		SeeOther(w, r, to)
		return nil
	}
	q, err := readScanQuery(r.URL.Query())
	if err != nil {
		return err
	}
	ctx, p, scans := r.Context(), r.Principal, s.opts.Services.Scans
	page := scansPage{Operator: p.Roles.Has(core.RoleOperator)}
	list, err := scans.List(ctx, p, q.filter, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: scansOnPage})
	if err != nil {
		return err
	}
	if page.Total, err = scans.Count(ctx, p, q.filter); err != nil {
		return err
	}
	names, schedules, err := s.scheduleNames(ctx, r)
	if err != nil {
		return err
	}
	filtered := len(core.EncodeScanFilter(core.ScanFilter{States: q.filter.States, Trigger: q.filter.Trigger, MachineID: q.filter.MachineID, ScheduleID: q.filter.ScheduleID, Since: q.filter.Since, Query: q.filter.Query})) > 0
	if page.Total == 0 && !filtered {
		if page.First, err = s.noScans(ctx, r); err != nil {
			return err
		}
		return s.Render(w, r, http.StatusOK, "scans", "Scans", page)
	}
	if err := s.scansLead(ctx, r, &page, schedules); err != nil {
		return err
	}
	if err := s.scansNow(ctx, r, &page, names); err != nil {
		return err
	}
	for _, x := range list.Items {
		row, err := s.scanRow(ctx, r, q, x, names[x.ScheduleID])
		if err != nil {
			return err
		}
		page.Rows = append(page.Rows, row)
	}
	if page.Filters, err = s.scanFilters(ctx, r, q, schedules); err != nil {
		return err
	}
	if len(page.Rows) == 0 {
		page.Empty = &Empty{Icon: "search", Head: "No scan matches the filter", Text: "Take a filter off, or look for a part of the name of a machine.", Actions: []Button{{Href: "/scans", Text: "All scans"}}}
	}
	page.Export = Export{What: count(page.Total, "scan", "scans")}
	encoded := core.EncodeScanFilter(q.filter)
	for _, name := range []string{"CSV", "XLSX", "JSON"} {
		page.Export.Links = append(page.Export.Links, Segment{Text: name, Href: address("/scans/export", with(encoded, "format", strings.ToLower(name)))})
	}
	page.Pager = newPager(r, len(page.Rows), list.Next, count(page.Total, "scan", "scans"))
	page.Kept = s.reportsKept()
	return s.Render(w, r, http.StatusOK, "scans", "Scans", page)
}

// scansShown is how many running scans stand above the list.
const scansShown = 3

// scansNow are the scans that run or wait, with how far they are.
func (s *Server) scansNow(ctx context.Context, r *Request, page *scansPage, names map[string]string) error {
	scans := s.opts.Services.Scans
	active := core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanQueued, core.ScanRunning}}
	list, err := scans.List(ctx, r.Principal, active, core.Page{Limit: scansShown})
	if err != nil || len(list.Items) == 0 {
		return err
	}
	all, err := scans.Count(ctx, r.Principal, active)
	if err != nil {
		return err
	}
	page.Live, page.More = true, max(0, all-len(list.Items))
	last, err := s.lastWhole(ctx, r, time.Time{})
	if err != nil {
		return err
	}
	for _, x := range list.Items {
		p, err := scans.Progress(ctx, r.Principal, x.ID)
		if err != nil {
			return err
		}
		n, name := runningScan{Href: "/scans/" + x.ID, Text: "Started by " + startedBy(x, names[x.ScheduleID]) + ".", Bar: progressBar(p)}, nameOfScan(x).listed(x)
		what := name.Text
		if name.Host != nil {
			what = shortName(x.Scope.Machine)
		}
		n.Lead = what + ": " + num(p.Done) + " of " + num(p.Total) + plural(p.Total, " is done", " are done")
		if x.State == core.ScanQueued {
			n.Lead = what + ": waits for its turn"
		}
		if x.Scope.All && last != nil && last.FinishedAt.After(last.StartedAt) {
			n.Text += " The last one took " + longDuration(last.FinishedAt.Sub(last.StartedAt))
			if !x.StartedAt.IsZero() && r.Now.Sub(x.StartedAt) >= time.Second {
				n.Text += ", this one has run for " + longDuration(r.Now.Sub(x.StartedAt))
			}
		}
		page.Now = append(page.Now, n)
	}
	return nil
}

func progressBar(p core.ScanProgress) Stack {
	return newStack("", "Progress", 0, Slice{"d", p.Done, "Done"}, Slice{"t", p.Total - p.Done, "To do"})
}

// reportsKept says how long the report of a scan is there.
func (s *Server) reportsKept() string {
	if s.opts.ScanReportDays <= 0 {
		return "The list of scans stays, and so does the full result of a scan."
	}
	text := "The list of scans stays. The full result of a scan is kept for " + count(s.opts.ScanReportDays, "day", "days")
	if s.opts.ScanReportDays >= 366 {
		text += ", so a yearly audit finds its start"
	}
	return text + "."
}

// scansLead says when all machines were scanned last and will be next.
func (s *Server) scansLead(ctx context.Context, r *Request, page *scansPage, schedules []core.Schedule) error {
	last, err := s.lastWhole(ctx, r, time.Time{})
	if err != nil {
		return err
	}
	if last != nil {
		page.Lead = "The last scan of all machines ran " + strings.TrimSuffix(clock(r.Now, scanStart(*last)), " UTC")
		page.Lead = strings.Replace(page.Lead, " at ", ", ", 1)
		if !last.FinishedAt.IsZero() {
			page.Lead += " to " + last.FinishedAt.UTC().Format("15:04")
		}
		page.Lead += " UTC."
		n, err := s.checkedOf(ctx, r, *last)
		if err != nil {
			return err
		}
		switch {
		case last.Machines == 1 && n == 1:
			page.Lead += " It checked the only machine that there was."
		case n == last.Machines:
			page.Lead += " It checked all " + num(n) + " machines that there were."
		default:
			page.Lead += " It checked " + num(n) + " of " + num(last.Machines) + "."
		}
	}
	var next time.Time
	for _, x := range schedules {
		if x.Enabled && x.All && !x.NextRunAt.IsZero() && (next.IsZero() || x.NextRunAt.Before(next)) {
			next = x.NextRunAt
		}
	}
	if !next.IsZero() {
		page.Lead = strings.TrimSpace(page.Lead + " The next time is " + upcoming(r.Now, next) + ".")
	}
	return nil
}

// upcoming is a time ahead in a sentence: "tomorrow at 05:00 UTC".
func upcoming(now, t time.Time) string {
	at := " at " + t.UTC().Format("15:04") + " UTC"
	switch days(now, t) {
	case 0:
		return "today" + at
	case -1, 1:
		if t.After(now) {
			return "tomorrow" + at
		}
	}
	return "on " + t.UTC().Format("Monday, 2 January") + at
}

// lastWhole is the newest scan of all machines that has ended and began after
// a moment, nil without one.
func (s *Server) lastWhole(ctx context.Context, r *Request, after time.Time) (*core.Scan, error) {
	f := core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanCompleted, core.ScanCompletedWithErrors}, Since: after}
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, f, core.Page{Limit: 100})
	if err != nil {
		return nil, err
	}
	for i, x := range list.Items {
		if x.Scope.All && x.CreatedAt.After(after) {
			return &list.Items[i], nil
		}
	}
	return nil, nil
}

// checkedOf is how many machines of a scan have an answer.
func (s *Server) checkedOf(ctx context.Context, r *Request, x core.Scan) (int, error) {
	switch x.State {
	case core.ScanCompleted, core.ScanCompletedWithErrors:
		return x.Machines - x.MachinesFailed - x.MachinesSkipped, nil
	}
	p, err := s.opts.Services.Scans.Progress(ctx, r.Principal, x.ID)
	return p.Done - p.Failed, err
}

func (s *Server) scanRow(ctx context.Context, r *Request, q scanQuery, x core.Scan, schedule string) (scanRow, error) {
	at := scanStart(x)
	row := scanRow{Href: q.one(x.ID), Name: nameOfScan(x).listed(x), Started: day(r.Now, at) + ", " + at.UTC().Format("15:04"), By: startedBy(x, schedule), Result: resultOf(x), Ended: x.State.Ended(), Opened: x.Opened, Closed: x.Closed}
	n, err := s.checkedOf(ctx, r, x)
	if err != nil {
		return row, err
	}
	row.Checked = num(n) + " of " + num(x.Machines)
	switch {
	case x.StartedAt.IsZero():
	case x.State.Ended():
		row.Took = duration(x.FinishedAt.Sub(x.StartedAt))
	default:
		row.Took = duration(r.Now.Sub(x.StartedAt))
	}
	return row, nil
}

func (s *Server) scanFilters(ctx context.Context, r *Request, q scanQuery, schedules []core.Schedule) (FilterForm, error) {
	f, u := q.filter, q.url
	form := FilterForm{Action: "/scans", Text: f.Query, Label: "Machine", Hint: "Machine", Clear: "/scans"}
	result := ""
	for name, states := range scanResultStates {
		if slices.Equal(slices.Sorted(slices.Values(states)), slices.Sorted(slices.Values(f.States))) {
			result = name
		}
	}
	set := func(v string) []string {
		if v == "" {
			return nil
		}
		return []string{v}
	}
	if result == "" { // states that the form does not offer together
		for _, v := range u["state"] {
			form.Keep = append(form.Keep, Hidden{"state", v})
		}
	}
	since := ""
	for _, o := range scanSince {
		if f.Since.Equal(sinceDays(r.Now, o.Value)) {
			since = o.Value
		}
	}
	if since == "" && !f.Since.IsZero() {
		form.Keep = append(form.Keep, Hidden{"since", u.Get("since")})
	}
	if v := u.Get("machine"); v != "" {
		form.Keep = append(form.Keep, Hidden{"machine", v})
	}
	form.Fields = []Field{choose(&form, "state", "is.state", "Result", "Any", scanResults, set(result)), choose(&form, "by", "trigger", "Started by", "Anyone", scanTriggers, set(string(f.Trigger))), choose(&form, "since", "is.since", "Since", "Any time", scanSince, set(since))}
	name := "A schedule that is gone"
	if len(schedules) > 0 {
		var options []Option
		for _, x := range schedules {
			options = append(options, Option{Value: x.ID, Text: core.Visible(x.Name, 60)})
			if x.ID == f.ScheduleID {
				name = core.Visible(x.Name, 60)
			}
		}
		form.Wider = append(form.Wider, choose(&form, "schedule", "schedule", "Schedule", "Any", options, set(f.ScheduleID)))
	} else if f.ScheduleID != "" {
		form.Keep, name = append(form.Keep, Hidden{"schedule", f.ScheduleID}), "One schedule"
	}
	form.Wider = append(form.Wider, choose(&form, "kind", "kind", "Kind", "Scans", []Option{{Value: string(core.KindAccess), Text: "Access checks"}}, u["kind"]))

	add := func(text string, name string) {
		form.Tokens = append(form.Tokens, Token{Text: text, Href: q.href(name, "")})
	}
	word := func(list []Option, value string) string {
		for _, o := range list {
			if o.Value == value {
				return o.Text
			}
		}
		return core.Visible(value, 60)
	}
	if f.Query != "" {
		add("Machine: "+core.Visible(f.Query, 100), "q")
	}
	if f.MachineID != "" {
		machine := "One machine"
		if m, err := s.opts.Services.Machines.Get(ctx, r.Principal, f.MachineID); err == nil {
			machine = core.Visible(m.Name, 100)
		} else if !errors.Is(err, core.ErrNotFound) {
			return form, err
		}
		add("Machine: "+machine, "machine")
	}
	if len(f.States) > 0 {
		text := word(scanResults, result)
		if result == "" {
			var labels []string
			for _, x := range f.States {
				labels = append(labels, core.ScanStateLabel(x))
			}
			text = strings.Join(labels, " or ")
		}
		add("Result: "+text, "state")
	}
	if f.Trigger != "" {
		add("Started by: "+word(scanTriggers, string(f.Trigger)), "trigger")
	}
	if f.ScheduleID != "" {
		add("Schedule: "+name, "schedule")
	}
	if !f.Since.IsZero() {
		text := word(scanSince, since)
		if since == "" {
			text = longDay(f.Since)
		}
		add("Since: "+text, "since")
	}
	if u.Get("kind") == string(core.KindAccess) {
		add("Access checks", "kind")
	}
	return form, nil
}

// noScans is the page before the first scan.
func (s *Server) noScans(ctx context.Context, r *Request) (*Empty, error) {
	enabled := true
	counts, err := s.opts.Services.Machines.Count(ctx, r.Principal, core.MachineFilter{Enabled: &enabled}, core.GroupTrouble)
	if err != nil {
		return nil, err
	}
	total, ready := 0, 0
	for _, c := range counts {
		if total += c.Machines; c.Key == "" || c.Key == string(core.TroubleNeverScanned) {
			ready += c.Machines
		}
	}
	operator, wait := r.Principal.Roles.Has(core.RoleOperator), total-ready
	out := &Empty{Icon: "scans", Head: "No scan has run yet"}
	about := "A scan needs about a minute for a machine and changes nothing on it."
	if total == 0 {
		out.Text = "No machine is in the list yet. " + about
		if operator {
			out.Actions = []Button{{Href: "/machines/new", Text: "Add a machine", Icon: "plus", Main: true}}
		}
		return out, nil
	}
	out.Text = plural(total, "1 machine is", "%s machines are") + " in the list. "
	switch {
	case wait == 0:
		out.Text += plural(ready, "It is ready. ", "All of them are ready. ")
	case ready == 0:
		out.Text += plural(wait, "It waits for a step from you. ", "They wait for a step from you. ")
	default:
		out.Text += plural(ready, "1 of them is ready, ", "%s of them are ready, ") + plural(wait, "1 waits", "%s wait") + " for a step from you. "
	}
	out.Text += about
	if ready > 0 && operator {
		out.Actions = append(out.Actions, Button{Href: "/scans/new", Text: plural(ready, "Scan the machine that is ready", "Scan the %s machines that are ready"), Icon: "scans", Main: true})
	}
	if wait > 0 {
		out.Actions = append(out.Actions, Button{Href: "/access", Text: "See what " + map[bool]string{true: "the other " + num(wait) + plural(wait, " needs", " need"), false: plural(wait, "it needs", "they need")}[ready > 0]})
	}
	if operator {
		out.Actions = append(out.Actions, Button{Href: "/schedules/new", Text: "Scan every night"})
	}
	return out, nil
}

func (s *Server) scanExport(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	delete(q, "format")
	f, err := core.ParseScanFilter(q, core.PageParameters()...)
	if err != nil {
		return err
	}
	return s.export(w, r, "scans", func(opts core.ExportOptions, out *lazyFile) error {
		_, err := s.opts.Services.Scans.Export(r.Context(), r.Principal, f, opts, out)
		return err
	})
}

// newScanPage is the data of pages/scan-new.html.
type newScanPage struct {
	Form   *Form
	All    Choice
	Tagged Choice
	Tags   []tagBox
	Owned  *Choice
	Owner  Field
	Failed *Choice
	Scan   string // whose machines were not checked
	Named  Choice
	Names  Field
	Strict Choice
	Log    Choice
	// Happens says what a scan does and what not.
	Happens []string
}

func (newScanPage) Place() string { return "/scans" }

type tagBox struct {
	Tag, Name string
	N         int
	On        bool
}

func (s *Server) scanNew(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	form := NewForm(url.Values{})
	for _, name := range []string{"what", "tag"} {
		if v := q[name]; len(v) > 0 {
			form.Values[name] = v
		}
	}
	if form.Has("tag") {
		form.Set("what", "tag")
	}
	return s.scanNewForm(w, r, http.StatusOK, form)
}

func (s *Server) tagBoxes(ctx context.Context, r *Request, form *Form) ([]tagBox, error) {
	tags, err := s.opts.Services.Machines.Tags(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	var out []tagBox
	for _, t := range tags {
		out = append(out, tagBox{Tag: t.Tag, Name: core.Visible(t.Tag, 60), N: t.Machines, On: form.Is("tag", t.Tag)})
	}
	return out, nil
}

func (s *Server) scanNewForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	enabled := true
	counts, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &enabled}, core.GroupNothing)
	if err != nil {
		return err
	}
	last, err := s.lastWhole(ctx, r, time.Time{})
	if err != nil {
		return err
	}
	limits, err := services.Machines.Limits(ctx, p)
	if err != nil {
		return err
	}
	page := newScanPage{Form: form, Strict: Choice{Name: "strict", Value: "1", Many: true, On: form.Is("strict", "1"), Head: "Never lower a priority",
		Text: "A finding that is not exposed can get a lower priority when a person approved that for the detection. With this set, every finding keeps the full priority. It is always set when the content is out of date"}}
	page.Log = Choice{Name: "log", Value: string(core.LogEverything), Many: true, On: form.Is("log", string(core.LogEverything)), Head: "Write everything down", Text: "The log has more steps then, for example each file that was tried and each package that was compared. It has never more secrets. These lines stay for 7 days"}
	page.Happens = []string{"The scan starts at once, also outside the hours of a schedule.", count(max(1, limits.AtOnce), "machine is", "machines are") + " checked at the same time. Results appear machine by machine.",
		"A machine that is in another scan waits until that one is done with it.", "A machine that cannot be checked keeps its findings."}
	took := "They were never scanned all together yet"
	if last != nil && last.FinishedAt.After(last.StartedAt) {
		took = "The last scan of all of them took " + longDuration(last.FinishedAt.Sub(last.StartedAt))
	}
	n := oneCount(counts).Machines
	page.All = form.Choice("what", "all", plural(n, "The one machine", "All %s machines"), took, true)
	page.Tagged = form.Choice("what", "tag", "Machines with a tag", "A machine with two of the tags is scanned once", false)
	if page.Tags, err = s.tagBoxes(ctx, r, form); err != nil {
		return err
	}
	owners, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &enabled}, core.GroupOwner)
	if err != nil {
		return err
	}
	owner := Field{ID: "sowner", Label: "Owner", Type: "select"}
	for _, o := range owners {
		owner.Options = append(owner.Options, Option{Value: "=" + o.Key, Text: cmp.Or(core.Visible(o.Key, 60), "No owner") + ", " + count(o.Machines, "machine", "machines")})
	}
	if len(owners) > 1 {
		c := form.Choice("what", "owner", "Machines of an owner", "", false)
		page.Owned, page.Owner = &c, form.Field(owner)
	}
	if last != nil {
		if missed := last.MachinesFailed + last.MachinesSkipped; missed > 0 {
			c := form.Choice("what", "failed", plural(missed, "The machine that was not checked last time", "The %s machines that were not checked last time"), "Repair the access first, or they fail again", false)
			page.Failed, page.Scan = &c, last.ID
		}
	}
	page.Named = form.Choice("what", "names", "Machines that I name", "One name or address for each line", false)
	if form.Get("what") == "names" {
		form.Name("names", "machine_ids", "the machines")
	}
	page.Names = form.Field(Field{ID: "names", Label: "Machines", Type: "area", Rows: 4, Plain: true})
	return s.Render(w, r, status, "scan-new", titleOf(form, "New scan"), page)
}

// maxNamed is how many machines a person can name on the page.
const maxNamed = 200

// machinesNamed finds the machines that somebody has written down, one name or
// address on a line. Every line that means none or several is a problem.
func (s *Server) machinesNamed(ctx context.Context, r *Request, text string) ([]core.MachineRef, error) {
	var lines []string
	for l := range strings.FieldsFuncSeq(text, func(c rune) bool { return c == '\n' || c == '\r' || c == ',' || c == ';' }) {
		if l = strings.TrimSpace(l); l != "" && !contains(lines, l) {
			lines = append(lines, l)
		}
	}
	switch {
	case len(lines) == 0:
		return nil, core.Invalidf("machine_ids", "Name at least one machine.")
	case len(lines) > maxNamed:
		return nil, core.Invalidf("machine_ids", "At most %d machines can be named here. Give them a tag, or select them in the machine list.", maxNamed)
	}
	var out []core.MachineRef
	var unknown, several []string
	for _, l := range lines {
		list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Query: l}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return nil, err
		}
		var same, short []core.MachineRef
		for _, m := range list.Items {
			switch {
			case strings.EqualFold(m.Name, l), strings.EqualFold(m.Address(), l):
				same = append(same, m.Ref())
			case strings.EqualFold(shortName(m.Name), l):
				short = append(short, m.Ref())
			}
		}
		if len(same) == 0 {
			same = short
		}
		switch len(same) {
		case 0:
			unknown = append(unknown, core.Visible(l, 80))
		case 1:
			if !slices.Contains(out, same[0]) {
				out = append(out, same[0])
			}
		default:
			several = append(several, core.Visible(l, 80))
		}
	}
	var words []string
	if len(unknown) > 0 {
		words = append(words, plural(len(unknown), "This is not in the list of machines: ", "These are not in the list of machines: ")+someNames(unknown, 8)+".")
	}
	if len(several) > 0 {
		words = append(words, plural(len(several), "This means more than one machine: ", "These mean more than one machine: ")+someNames(several, 8)+". Write the whole name.")
	}
	if len(words) > 0 {
		return nil, core.Invalidf("machine_ids", "%s", strings.Join(words, " "))
	}
	return out, nil
}

// machinesOwned are the machines of an owner that are scanned at all. The value
// has "=" in front, so that nobody has a value too.
func (s *Server) machinesOwned(ctx context.Context, r *Request, value string) ([]string, error) {
	owner, ok := strings.CutPrefix(value, "=")
	if !ok {
		return nil, core.Invalidf("what", "Choose an owner.")
	}
	enabled := true
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
		return s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Owner: owner, NoOwner: owner == "", Enabled: &enabled}, core.SortMachineName, core.Ascending, page)
	}, core.MaxSelection+1)
	switch {
	case err != nil:
		return nil, err
	case len(list) == 0:
		return nil, core.Invalidf("what", "This owner has no machine that is scanned.")
	case len(list) > core.MaxSelection:
		return nil, core.Invalidf("what", "One scan takes at most %d machines of an owner. Scan a tag, or all machines.", core.MaxSelection)
	}
	var ids []string
	for _, m := range list {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

func (s *Server) scanCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	in := core.NewScan{Strict: form.Is("strict", "1")}
	if form.Is("log", string(core.LogEverything)) {
		in.LogLevel = core.LogEverything
	}
	form.Lead = "The scan was not started."
	switch form.Get("what") {
	case "", "all":
		in.All = true
	case "tag":
		if in.Tags = slices.DeleteFunc(slices.Clone(form.Values["tag"]), func(t string) bool { return strings.TrimSpace(t) == "" }); len(in.Tags) == 0 {
			err = core.Invalidf("tags", "Choose at least one tag.")
		}
	case "owner":
		in.MachineIDs, err = s.machinesOwned(r.Context(), r, form.Values.Get("sowner"))
	case "failed":
		if in.NotCheckedBy = form.Get("scan"); !core.ValidID(in.NotCheckedBy) {
			return core.NotFoundf("There is no such scan, or no longer.")
		}
	case "names":
		var named []core.MachineRef
		if named, err = s.machinesNamed(r.Context(), r, form.Get("names")); err == nil {
			for _, m := range named {
				in.MachineIDs = append(in.MachineIDs, m.ID)
			}
		}
	default:
		err = core.Invalidf("what", "Choose which machines are scanned.")
	}
	var scan core.Scan
	if err == nil {
		scan, err = s.opts.Services.Scans.Start(r.Context(), r.Principal, in)
		if e := core.AsError(err); e != nil && e.Code == core.CodeConflict { // no machine is left, or the content is too old
			err = core.Invalidf("", "%s", e.Message)
		}
	}
	if form.Refuse(err) {
		return s.scanNewForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	SeeOther(w, r, "/scans/"+scan.ID)
	return nil
}

func (s *Server) scanCancel(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Scans.Cancel(r.Context(), r.Principal, id); err != nil && !errors.Is(err, core.ErrConflict) {
		return err // it may have ended in the meantime
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if machine := cmp.Or(form.Get("machine"), r.URL.Query().Get("machine")); core.ValidID(machine) { // from "Add a machine"
		SeeOther(w, r, wizardHref(machine, stepAccess))
		return nil
	}
	SeeOther(w, r, "/scans/"+id)
	return nil
}

// scanReport writes the full report of a scan. It can have more than 100 MB
// and goes through as it is read.
func (s *Server) scanReport(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: exportTypes[core.ExportJSON], name: "provaset-scan-" + id + ".json"}
	if err := s.opts.Services.Scans.Report(r.Context(), r.Principal, id, out); err != nil {
		if out.started {
			return ignoreWrite(err)
		}
		return err
	}
	return nil
}
