package web

import (
	"cmp"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Settings, Audit log.

// auditPage is the data of pages/audit.html.
type auditPage struct {
	Filters FilterForm
	Total   int
	Since   string
	Days    []auditDay
	Pager   Pager
	Empty   *Empty
	CSV     string
	JSON    string
	Kept    int
}

// auditDay is the entries of one day.
type auditDay struct {
	Head, Sub string
	Rows      []auditRow
}

// auditRow is one entry in words.
type auditRow struct {
	At                 time.Time
	Who, From, What    string
	Login              string
	Object, ObjectHref string
	Details            string
	State              Mark
}

// auditObjects has the pages of the things that an entry names. A thing that
// is gone leads to a page that says so.
var auditObjects = map[string]string{
	"machine": "/machines/", "user": "/settings/users/", "report": "/reports/", "report_template": "/reports/templates/", "report_plan": "/reports/plans/", "brand": "/reports/brands/",
	"scan": "/scans/", "schedule": "/schedules/", "destination": "/settings/notifications/", "exception": "/exceptions/", "finding": "/findings/", "credential": "/credentials/", "discovery": "/discovery/",
	"team": "/settings/teams/", "task": "/tasks/", "own_report": "/own-reports/",
}

// mayFollow reports whether a link leads to a page that is built and that the
// person may open.
func (s *Server) mayFollow(p core.Principal, to string) bool {
	u, err := url.Parse(to)
	if err != nil {
		return false
	}
	_, pattern := s.mux.Handler(&http.Request{Method: http.MethodGet, URL: u, Host: s.opts.PublicURL.Host})
	_, pattern, _ = strings.Cut(pattern, " ")
	return pattern != "" && s.mayOpen(p, pattern)
}

func (s *Server) auditRow(r *Request, e core.AuditEntry) auditRow {
	x := auditRow{At: e.At, From: core.Visible(e.Address, 60), What: core.ActionLabel(e.Action), Object: core.Visible(e.Object.Name, 200), Details: auditDetails(e), State: Mark{Text: core.OutcomeLabel(e.Outcome), Icon: "check"}}
	switch {
	case e.By.ID == "":
		x.Who = "Nobody signed in"
	case e.By.Kind == core.KindSystem:
		x.Who = brand.Name
	case e.By.Kind == core.KindToken:
		x.Who = "Token " + core.Visible(e.By.Name, 100)
	default:
		// The name in the console and not the one for the sign-in, which stands in
		// the title of the cell and in the export.
		x.Who, x.Login = core.Visible(cmp.Or(e.By.DisplayName, e.By.Name), 100), core.Visible(e.By.Name, 100)
	}
	if e.Outcome != core.OutcomeOK {
		x.State.Icon, x.State.Kind = "alert", "attend"
	}
	if e.Object.Kind == "route" {
		route := cmp.Or(e.Object.Name, e.Object.ID)
		x.Object, x.Details = askedFor(route), strings.TrimPrefix(x.Details+". "+core.Visible(route, 100), ". ")
	}
	if to := auditObjects[e.Object.Kind]; to != "" && core.ValidID(e.Object.ID) && !strings.HasSuffix(string(e.Action), "delete") {
		x.ObjectHref = to + e.Object.ID
	}
	switch e.Object.Kind {
	case "content":
		x.ObjectHref = "/settings/content"
	case "target_policy":
		x.ObjectHref, x.Object = "/settings/due-dates", "Version "+core.Visible(e.Object.ID, 20)
	}
	if e.Object.Kind == "detection" && e.Object.ID != "" {
		x.Object, x.ObjectHref = core.Visible(e.Object.ID, 100), "/detections/"+url.PathEscape(e.Object.ID)
	}
	// Only a link that the person may follow: an auditor reads the log and does not
	// open the users.
	if x.ObjectHref != "" && !s.mayFollow(r.Principal, x.ObjectHref) {
		x.ObjectHref = ""
	}
	if x.ObjectHref != "" && x.Object == "" {
		x.Object = "Open it"
	}
	return x
}

// askedFor says in words what a refused request was for. route is a line of
// the route table: "POST /host-keys/{id}/approve-changed".
func askedFor(route string) string {
	if words, ok := proofWords[route]; ok && !strings.Contains(words[0], "{") {
		return words[0]
	}
	method, path, _ := strings.Cut(route, " ")
	place := placeOf(path)
	switch {
	case strings.HasPrefix(path, "/api/"):
		return "The API"
	case place == "":
		return "A page"
	case method == "GET":
		return sentence(place)
	}
	return "A change of " + place
}

// auditDetails writes the details of an entry in words.
func auditDetails(e core.AuditEntry) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(e.Details)) {
		v := core.Visible(e.Details[k], 200)
		if v == "" {
			continue
		}
		switch k {
		case "with":
			out = append(out, "With "+v)
		case "why", "error":
			out = append(out, sentence(v))
		case "needs":
			out = append(out, "Needs the role "+v)
		case "name_hash":
			continue // nobody can read it
		default:
			out = append(out, sentence(strings.ReplaceAll(core.Visible(k, 60), "_", " "))+": "+v)
		}
	}
	return strings.Join(out, ", ")
}

// auditQuery is the filter of the log as an address has it.
type auditQuery struct {
	url    url.Values
	filter core.AuditFilter
	since  string // the words for the time
}

// auditTimes are the choices of the field "when".
var auditTimes = []Option{{Value: "", Text: "Last 7 days"}, {Value: "today", Text: "Today"}, {Value: "30", Text: "Last 30 days"}, {Value: "year", Text: "This year"}, {Value: "two", Text: "Between two days"}, {Value: "any", Text: "Any time"}}

// readAuditQuery reads the filter. An unknown name or value is an error: a
// mistyped filter must not show everything.
func (s *Server) readAuditQuery(r *Request, users []core.User) (auditQuery, error) {
	q := r.URL.Query()
	out := auditQuery{url: url.Values{}}
	var problems core.Problems
	for name, values := range q {
		v := strings.TrimSpace(values[0])
		if v == "" || slices.Contains(core.PageParameters(), name) || name == "format" {
			continue
		}
		switch name {
		case "q":
			out.filter.Query = v
		case "who":
			switch who := core.AuditWho(v); who {
			case core.AuditByToken, core.AuditBySystem, core.AuditByNobody:
				out.filter.Who = who
			default:
				i := slices.IndexFunc(users, func(u core.User) bool { return core.UserNameKey(u.Name) == core.UserNameKey(v) })
				if i < 0 {
					problems.Addf("who", "There is no user %q now.", core.Visible(v, 60))
					continue
				}
				out.filter.ActorID = users[i].ID
			}
		case "area":
			if out.filter.Area = core.AuditArea(v); !slices.Contains(core.AuditAreas(), out.filter.Area) {
				problems.Addf("area", "The audit log has no area %q.", core.Visible(v, 40))
			}
		case "out":
			if out.filter.Outcome = core.Outcome(v); !slices.Contains([]core.Outcome{core.OutcomeOK, core.OutcomeDenied, core.OutcomeFailed}, out.filter.Outcome) {
				problems.Addf("out", "The result is ok, denied or failed.")
			}
		case "when":
			if !slices.ContainsFunc(auditTimes, func(o Option) bool { return o.Value == v }) {
				problems.Addf("when", "There is no time %q.", core.Visible(v, 40))
			}
		case "ip":
			out.filter.Address = v
		case "since", "until":
		default:
			problems.Addf(name, "The audit log has no filter %q.", core.Visible(name, 40))
			continue
		}
		out.url.Set(name, v)
	}
	today := core.DayOf(r.Now).Time()
	switch q.Get("when") {
	case "today":
		out.filter.From, out.since = today, "today"
	case "30":
		out.filter.From = today.AddDate(0, 0, -29)
	case "year":
		out.filter.From = time.Date(today.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
	case "two":
		form := NewForm(q)
		out.filter.From = form.Date("since", &problems, "since")
		if to := form.Date("until", &problems, "until"); !to.IsZero() {
			out.filter.To = to.AddDate(0, 0, 1)
			out.since = "until " + longDay(to)
		}
		if !out.filter.From.IsZero() && !out.filter.To.IsZero() {
			if !out.filter.From.Before(out.filter.To) {
				problems.Addf("since", "The first day lies after the last day.")
			}
			out.since = span(r.Now, out.filter.From, out.filter.To.AddDate(0, 0, -1))
		}
	case "any":
	default:
		out.filter.From = today.AddDate(0, 0, -6)
	}
	if out.since == "" && !out.filter.From.IsZero() {
		out.since = "since " + longDay(out.filter.From)
	}
	return out, problems.Err()
}

// span writes two days: "18 to 25 Dec", "28 Sep to 25 Dec".
func span(now, from, to time.Time) string {
	from, to = from.UTC(), to.UTC()
	if from.Year() == to.Year() && from.Month() == to.Month() {
		if from.Day() == to.Day() {
			return day(now, to)
		}
		return from.Format("2") + " to " + day(now, to)
	}
	return day(now, from) + " to " + day(now, to)
}

func (s *Server) allUsers(r *Request) ([]core.User, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.User], error) {
		return s.opts.Services.Users.List(r.Context(), r.Principal, pg)
	})
}

// peopleOf are the people whose entries somebody can choose. An auditor may not
// list the users. The people who can get work are what everybody may read, and
// the entries of all others are found with the text field.
func (s *Server) peopleOf(r *Request) ([]core.User, error) {
	if r.Principal.Roles.Has(core.RoleAdmin) {
		return s.allUsers(r)
	}
	list, err := s.opts.Services.Teams.Assignable(r.Context(), r.Principal)
	if err != nil {
		return nil, err
	}
	var out []core.User
	for _, p := range list.People {
		out = append(out, core.User{ID: p.ID, Name: p.Name, DisplayName: p.DisplayName})
	}
	return out, nil
}

func (s *Server) auditList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	ctx, p, audit := r.Context(), r.Principal, s.opts.Services.Audit
	users, err := s.peopleOf(r)
	if err != nil {
		return err
	}
	q, err := s.readAuditQuery(r, users)
	if err != nil {
		return err
	}
	page := auditPage{Filters: s.auditFilters(q, users), Since: q.since, Kept: s.opts.AuditDays}
	page.CSV, page.JSON = address("/settings/audit/export", with(q.url, "format", "csv")), address("/settings/audit/export", with(q.url, "format", "json"))
	if page.Total, err = audit.Count(ctx, p, q.filter); err != nil {
		return err
	}
	list, err := audit.List(ctx, p, q.filter, r.Page())
	if err != nil {
		return err
	}
	page.Pager = newPager(r, len(list.Items), list.Next, count(page.Total, "entry", "entries"))
	for _, e := range list.Items {
		d := core.DayOf(e.At)
		if n := len(page.Days); n == 0 || core.DayOf(page.Days[n-1].Rows[0].At) != d {
			head, sub := d.Time().Format("2 January"), "times in UTC"
			switch days(r.Now, e.At) {
			case 0:
				head, sub = "Today", head+", times in UTC"
			case -1:
				head, sub = "Yesterday", head+", times in UTC"
			default:
				if d.Time().Year() != r.Now.UTC().Year() {
					head = longDay(d.Time())
				}
			}
			page.Days = append(page.Days, auditDay{Head: head, Sub: sub})
		}
		last := &page.Days[len(page.Days)-1]
		last.Rows = append(last.Rows, s.auditRow(r, e))
	}
	if page.Total == 0 {
		anyTime := q.filter
		anyTime.From, anyTime.To = time.Time{}, time.Time{}
		n, err := audit.Count(ctx, p, anyTime)
		if err != nil {
			return err
		}
		page.Empty = &Empty{Icon: "audit", Head: "Nothing in this time fits the filters", Text: "The log has no other entry that fits either."}
		if n > 0 {
			page.Empty.Text = "At another time there " + map[bool]string{true: "is one entry", false: "are " + num(n) + " entries"}[n == 1] + " that " + map[bool]string{true: "fits", false: "fit"}[n == 1] + "."
			page.Empty.Actions = append(page.Empty.Actions, Button{Href: address("/settings/audit", with(q.url, "when", "any", "since", "", "until", "")), Text: "The same, any time (" + num(n) + ")"})
		}
		page.Empty.Actions = append(page.Empty.Actions, Button{Href: "/settings/audit", Text: "Clear all"})
	}
	return s.Render(w, r, http.StatusOK, "audit", "Audit log", page)
}

func (s *Server) auditFilters(q auditQuery, users []core.User) FilterForm {
	form := NewForm(q.url)
	who := []Option{{Value: "", Text: "Anyone"}}
	for _, u := range users {
		who = append(who, Option{Value: u.Name, Text: core.Visible(cmp.Or(u.DisplayName, u.Name), core.MaxDisplayName)})
	}
	who = append(who, Option{Value: string(core.AuditByToken), Text: "A token"}, Option{Value: string(core.AuditBySystem), Text: brand.Name + " itself"}, Option{Value: string(core.AuditByNobody), Text: "Nobody signed in"})
	areas := []Option{{Value: "", Text: "Any"}}
	for _, a := range core.AuditAreas() {
		areas = append(areas, Option{Value: string(a), Text: a.Label()})
	}
	out := FilterForm{Action: "/settings/audit", Label: "Object", Says: "Filter the log", Text: q.url.Get("q"), Hint: "Machine, user, report", Clear: "/settings/audit",
		Fields: []Field{form.Field(Field{ID: "who", Label: "Who", Type: "select", InputClass: "auto", Options: who}), form.Field(Field{ID: "area", Label: "Area", Type: "select", InputClass: "auto", Options: areas}),
			form.Field(Field{ID: "out", Label: "Result", Type: "select", InputClass: "auto", Options: []Option{{Value: "", Text: "Any"}, {Value: "ok", Text: "Done"}, {Value: "denied", Text: "Refused"}, {Value: "failed", Text: "Failed"}}}),
			form.Field(Field{ID: "when", Label: "Time", Type: "select", InputClass: "auto", Options: slices.Clone(auditTimes)})},
		Wider: []Field{form.Field(Field{ID: "since", Label: "From", Type: "date"}), form.Field(Field{ID: "until", Label: "To", Type: "date"}), form.Field(Field{ID: "ip", Label: "Address", Placeholder: "10.10.4.9"})}}
	token := func(name, text string) {
		without := with(q.url, name, "")
		if name == "when" {
			without = with(without, "since", "", "until", "")
		}
		out.Tokens = append(out.Tokens, Token{text, address("/settings/audit", without)})
	}
	for _, f := range append(slices.Clone(out.Fields), out.Wider...) {
		if !form.Has(f.ID) || f.ID == "since" || f.ID == "until" {
			continue
		}
		text := core.Visible(f.Value, 60)
		for _, o := range f.Options {
			if o.Selected {
				text = o.Text
			}
		}
		if f.ID == "when" && f.Value == "two" && q.since != "" {
			text = q.since
		}
		token(f.ID, f.Label+": "+text)
	}
	if form.Has("q") {
		token("q", "Object: "+core.Visible(form.Get("q"), 60))
	}
	return out
}

// auditExport streams the entries that a filter leaves. The export becomes an
// entry itself.
func (s *Server) auditExport(w http.ResponseWriter, r *Request) error {
	users, err := s.peopleOf(r)
	if err != nil {
		return err
	}
	q, err := s.readAuditQuery(r, users)
	if err != nil {
		return err
	}
	audit, format := s.opts.Services.Audit, cmp.Or(r.URL.Query().Get("format"), "csv")
	write := map[string]func(io.Writer) error{
		"csv":  func(out io.Writer) error { return audit.Export(r.Context(), r.Principal, q.filter, out) },
		"json": func(out io.Writer) error { return audit.ExportJSON(r.Context(), r.Principal, q.filter, out) },
	}[format]
	if write == nil {
		return core.Invalidf("format", "The audit log is exported as csv or json.")
	}
	s.takeTime(w)
	out := &lazyFile{w: w, contentType: exportTypes[core.ExportFormat(format)], name: "provaset-audit-" + r.Now.UTC().Format(time.DateOnly) + "." + format}
	if err := write(out); err != nil {
		return err
	}
	out.start()
	return nil
}
