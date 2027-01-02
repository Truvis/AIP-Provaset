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

// auditPage is the data of settings-audit.html.
type auditPage struct {
	Filters   Filters
	Total     int
	Rows      []auditRow
	Foot      Pager
	Nothing   string // takes the filter away
	Any       string // the same filter at any time, when something fits there
	AnyN      int
	CSV, JSON string
	// Dates are open when somebody looks between two days.
	Dates  bool
	Fields map[string]Field
}

// auditRow is one entry in words. Login is the name for the login, where the person has another
// one: the log itself keeps only that.
type auditRow struct {
	Who, Login, From, What, Object, Href, Details, When string
	// Bad is set when it was refused or has failed: State says which.
	Bad   bool
	State string
}

// auditObjects has the pages of the things that an entry names. A thing that
// is gone leads to a page that says so.
var auditObjects = map[string]string{
	"machine": "/machines/", "user": "/settings/users/", "report": "/reports/", "report_template": "/reports/templates/", "report_plan": "/reports/plans/", "brand": "/settings/reports/brands/",
	"scan": "/scans/", "schedule": "/scans/plans/", "destination": "/settings/notifications/", "exception": "/exceptions/", "finding": "/findings/", "credential": "/settings/logins/", "discovery": "/settings/discovery/",
	"team": "/settings/teams/", "task": "/tasks/", "own_report": "/settings/content/links/",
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

func (s *Server) auditRow(r *Request, e core.AuditEntry, people []core.User) auditRow {
	x := auditRow{When: sentence(moment(r.Now, e.At)), From: core.Visible(e.Address, 60), What: core.ActionLabel(e.Action), Object: core.Visible(e.Object.Name, 200), Details: auditDetails(e)}
	switch {
	case e.By.ID == "":
		x.Who = "Nobody signed in"
	case e.By.Kind == core.KindSystem:
		x.Who = brand.Name
	case e.By.Kind == core.KindToken:
		x.Who = "Token " + core.Visible(e.By.Name, 100)
	default:
		name := e.By.DisplayName
		if i := slices.IndexFunc(people, func(u core.User) bool { return u.ID == e.By.ID }); i >= 0 {
			name = cmp.Or(people[i].DisplayName, name)
		}
		if x.Who = core.Visible(cmp.Or(name, e.By.Name), 100); name != "" && name != e.By.Name {
			x.Login = core.Visible(e.By.Name, 100)
		}
	}
	if x.Bad = e.Outcome != core.OutcomeOK; x.Bad {
		x.State = core.OutcomeLabel(e.Outcome)
	}
	if e.Object.Kind == "route" {
		route := cmp.Or(e.Object.Name, e.Object.ID)
		x.Object, x.Details = askedFor(route), strings.TrimPrefix(x.Details+". "+core.Visible(route, 100), ". ")
	}
	if to := auditObjects[e.Object.Kind]; to != "" && core.ValidID(e.Object.ID) && !strings.HasSuffix(string(e.Action), "delete") {
		x.Href = to + e.Object.ID
	}
	switch e.Object.Kind {
	case "content":
		if x.Href = "/settings/content"; x.Object == "" && e.Object.ID != "" { // from before the name was written down
			x.Object = "Version " + core.Visible(e.Object.ID, 20)
		}
	case "target_policy":
		x.Href, x.Object = "/settings/due-dates", "Version "+core.Visible(e.Object.ID, 20)
	}
	if e.Object.Kind == "detection" && e.Object.ID != "" {
		if x.Object, x.Href = cmp.Or(x.Object, core.Visible(e.Object.ID, 100)), checkHref(e.Object.ID); core.ValidID(e.Object.ID) { // a decision of the review
			x.Href = ""
		}
	}
	// Only a link that the person may follow: an auditor reads the log and does not open the
	// users.
	if x.Href != "" && !s.mayFollow(r.Principal, x.Href) {
		x.Href = ""
	}
	return x
}

// askedFor says in words what a refused request was for. route is a line of
// the route table: "POST /host-keys/{id}/approve-changed".
func askedFor(route string) string {
	if words := routesOfBefore[route]; words != "" {
		return words
	}
	if words, ok := proofWords[route]; ok {
		return words[1]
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
		case "more":
			out = append(out, v+" more times within "+lengthOf(refusedEvery))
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

// auditTimes are the lengths of time to look back. Without one the log has the last 30 days.
var auditTimes = [][2]string{{"today", "Today"}, {"7", "Last 7 days"}, {"year", "This year"}, {"any", "Any time"}}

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
			if v != "two" && v != "30" && !slices.ContainsFunc(auditTimes, func(o [2]string) bool { return o[0] == v }) {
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
	case "7":
		out.filter.From = today.AddDate(0, 0, -6)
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
		out.filter.From = today.AddDate(0, 0, -29)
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
	page := auditPage{Filters: auditFilters(q, users), Dates: q.url.Get("when") == "two"}
	form := NewForm(q.url)
	page.Fields = fieldsOf(form, Field{ID: "since", Label: "From", Type: "date"}, Field{ID: "until", Label: "To", Type: "date"}, Field{ID: "ip", Label: "Address", InputClass: "mono", Placeholder: "10.10.4.9", Plain: true})
	page.CSV, page.JSON = address("/settings/audit/export", with(q.url, "format", "csv")), address("/settings/audit/export", with(q.url, "format", "json"))
	if page.Total, err = audit.Count(ctx, p, q.filter); err != nil {
		return err
	}
	limit := r.Page()
	limit.Limit = cmp.Or(limit.Limit, 25)
	list, err := audit.List(ctx, p, q.filter, limit)
	if err != nil {
		return err
	}
	page.Foot = newPager(r, len(list.Items), list.Next, count(page.Total, "entry", "entries"))
	for _, e := range list.Items {
		page.Rows = append(page.Rows, s.auditRow(r, e, users))
	}
	if page.Total == 0 {
		page.Nothing = "/settings/audit"
		anyTime := q.filter
		anyTime.From, anyTime.To = time.Time{}, time.Time{}
		if page.AnyN, err = audit.Count(ctx, p, anyTime); err != nil {
			return err
		}
		page.Any = address("/settings/audit", with(q.url, "when", "any", "since", "", "until", ""))
	}
	return s.Render(w, r, http.StatusOK, "settings-audit", "Audit log", page)
}

func auditFilters(q auditQuery, users []core.User) Filters {
	l := listQuery{path: "/settings/audit", q: q.url}
	var who, areas [][2]string
	for _, u := range users {
		who = append(who, [2]string{u.Name, core.Visible(cmp.Or(u.DisplayName, u.Name), core.MaxDisplayName)})
	}
	who = append(who, [2]string{string(core.AuditByToken), "A token"}, [2]string{string(core.AuditBySystem), brand.Name + " itself"}, [2]string{string(core.AuditByNobody), "Nobody signed in"})
	for _, a := range core.AuditAreas() {
		areas = append(areas, [2]string{string(a), a.Label()})
	}
	one := func(g FilterGroup) FilterGroup { g.One = true; return g }
	out := Filters{Action: "/settings/audit", Find: &Find{"q", q.url.Get("q")}, Clear: "/settings/audit", Groups: []FilterGroup{one(l.group("Who", "who", who...)), one(l.group("Result", "out", [2]string{"ok", "Done"}, [2]string{"denied", "Refused"}, [2]string{"failed", "Failed"})),
		one(l.group("When", "when", auditTimes...)), one(l.group("About", "area", areas...))}}
	out.Tokens = l.tokens(out.Groups)
	out.N = len(out.Tokens)
	if q.url.Get("when") == "two" {
		out.Tokens = append(out.Tokens, Token{sentence(cmp.Or(q.since, "between two days")), address("/settings/audit", with(q.url, "when", "", "since", "", "until", ""))})
	}
	if ip := q.url.Get("ip"); ip != "" {
		out.Tokens = append(out.Tokens, Token{"From " + core.Visible(ip, 60), l.with("ip")})
	}
	if text := q.url.Get("q"); text != "" {
		out.Tokens = append(out.Tokens, Token{"“" + core.Visible(text, 60) + "”", l.with("q")})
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
