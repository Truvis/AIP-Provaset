package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Accepted risks and false alarms: which are in force, what they cover, when
// they end, and why others ended.

const (
	// endedDays is how far back the list of ended exceptions goes, endedRows
	// how many of them it has.
	endedDays = 60
	endedRows = 25
	// coveredRows is how many findings the page of one exception names.
	coveredRows = 50
)

// exceptionRow is one exception in a list.
type exceptionRow struct {
	core.Exception
	Href  string
	For   string
	Named bool // For is the name of a machine
	// Covered is the list of the findings that it covers.
	Covered string
	Ends    Due
	// Why and Then say why it ended and what followed.
	Why, Then string
}

// exceptionsPage is the data of pages/exceptions.html.
type exceptionsPage struct {
	Lede     string
	Filters  FilterForm
	Total    int
	OnlyOld  bool // the list of ended ones
	Export   Export
	Rows     []exceptionRow
	Pager    Pager
	Notes    []exceptionNote
	Ended    []exceptionRow
	AllEnded string
	Empty    *Empty
	Operator bool
}

func (exceptionsPage) Place() string { return "/exceptions" }

// exceptionNote is about exceptions that end soon.
type exceptionNote struct{ Lead, Text, Href, Link, After string }

// exceptionShortForms has none yet: every choice is a value of the filter.
var exceptionShortForms = map[string]func(q url.Values, v string){"keep": findingShortForms["keep"]}

func (s *Server) exceptionList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, exceptionShortForms); ok {
		SeeOther(w, r, to)
		return nil
	}
	u := with(r.URL.Query(), "cursor", "", "from", "", "limit", "")
	f, err := core.ParseExceptionFilter(u)
	if err != nil {
		return err
	}
	ctx, p, exceptions := r.Context(), r.Principal, s.opts.Services.Exceptions
	page := exceptionsPage{Operator: p.Roles.Has(core.RoleOperator), OnlyOld: f.InForce != nil && !*f.InForce}
	if f.InForce == nil {
		yes := true
		f.InForce = &yes
	}
	if page.Lede, err = s.exceptionLede(ctx, r); err != nil {
		return err
	}
	if page.Total, err = exceptions.Total(ctx, p, f); err != nil {
		return err
	}
	list, err := exceptions.List(ctx, p, f, r.Page())
	if err != nil {
		return err
	}
	page.Rows = exceptionRows(r, list.Items)
	page.Pager = newPager(r, len(list.Items), list.Next, count(page.Total, "exception", "exceptions"))
	page.Filters = exceptionFilters(f, u)
	export := func(format string) string {
		return address("/exceptions/export", with(core.EncodeExceptionFilter(f), "format", format))
	}
	page.Export = Export{What: count(page.Total, "exception", "exceptions"), Links: []Segment{{Text: "CSV", Href: export("csv")}, {Text: "XLSX", Href: export("xlsx")}, {Text: "JSON", Href: export("json")}}}
	if page.Total == 0 {
		page.Empty = noException(page, len(page.Filters.Tokens) > 0)
	}
	if !page.OnlyOld {
		if err := s.endsSoon(ctx, r, f, &page); err != nil {
			return err
		}
		// Ended ones follow the same filter, except for what only one in force
		// has.
		old := f
		no := false
		old.InForce, old.Covers, old.EndsWithin, old.EndedWithin = &no, nil, 0, endedDays
		ended, err := exceptions.List(ctx, p, old, core.Page{Limit: endedRows})
		if err != nil {
			return err
		}
		page.Ended = exceptionRows(r, ended.Items)
		if ended.Next != "" {
			page.AllEnded = address("/exceptions", with(core.EncodeExceptionFilter(old), "ended_within", ""))
		}
	}
	return s.Render(w, r, http.StatusOK, "exceptions", "Exceptions", page)
}

// exceptionLede says what all of them together do.
func (s *Server) exceptionLede(ctx context.Context, r *Request) (string, error) {
	yes := true
	n, err := s.opts.Services.Exceptions.Total(ctx, r.Principal, core.ExceptionFilter{InForce: &yes})
	if err != nil || n == 0 {
		return "", err
	}
	counts, err := s.opts.Services.Findings.Count(ctx, r.Principal, core.FindingFilter{States: []core.FindingState{core.FindingAccepted, core.FindingFalseAlarm}})
	if err != nil {
		return "", err
	}
	by := map[core.FindingState]int{}
	for _, c := range counts {
		by[c.Status] += c.N
	}
	text := sentence(word(n)) + plural(n, " is in force. ", " are in force. ")
	all := by[core.FindingAccepted] + by[core.FindingFalseAlarm]
	if all == 0 {
		return text + plural(n, "It covers nothing now.", "They cover nothing now."), nil
	}
	var kinds []string
	if k := by[core.FindingAccepted]; k > 0 {
		kinds = append(kinds, count(k, "accepted risk", "accepted risks"))
	}
	if k := by[core.FindingFalseAlarm]; k > 0 {
		kinds = append(kinds, count(k, "false alarm", "false alarms"))
	}
	return text + plural(n, "It takes ", "They take ") + count(all, "finding", "findings") + " off the open list: " + strings.Join(kinds, " and ") + ". Each finding keeps its verdict.", nil
}

func exceptionRows(r *Request, list []core.Exception) []exceptionRow {
	var out []exceptionRow
	for _, x := range list {
		row := exceptionRow{Exception: x, Href: "/exceptions/" + x.ID, Covered: coveredList(x), Ends: dueAt(r.Now, x.ExpiresAt, false)}
		switch {
		case x.Machine != nil:
			row.For, row.Named = core.Visible(x.Machine.Name, 200), true
		case x.Scope == core.ScopeTag:
			row.For = "Tag " + core.Visible(x.Tag, 60)
		default:
			row.For = core.ExceptionScopeLabel(x.Scope)
		}
		if !x.InForce(r.Now) {
			row.Why, row.Then = whyEnded(r.Principal, x)
		}
		out = append(out, row)
	}
	return out
}

// coveredList is the address of the findings that an exception covers.
func coveredList(x core.Exception) string {
	if x.FindingID != "" {
		return "/findings/" + x.FindingID
	}
	state := core.FindingAccepted
	if x.Kind == core.ExceptionFalseAlarm {
		state = core.FindingFalseAlarm
	}
	return address("/findings", core.EncodeFindingFilter(core.FindingFilter{States: []core.FindingState{state}, DetectionID: x.DetectionID, Tags: tagOf(x)}))
}

func tagOf(x core.Exception) []string {
	if x.Scope == core.ScopeTag {
		return []string{x.Tag}
	}
	return nil
}

// whyEnded says why an exception ended and what became of its findings.
func whyEnded(p core.Principal, x core.Exception) (why, then string) {
	reason := x.EndReason
	if reason == "" { // it ran out, and nobody has recorded that yet
		reason = core.EndExpired
	}
	why = core.EndReasonLabel(reason)
	back := plural(x.Returned, "1 finding came back to the open list", "%s findings came back to the open list")
	if x.Returned == 0 {
		back = ""
	}
	switch reason {
	case core.EndExpired:
		return why, cmp.Or(back, "It covered nothing any more")
	case core.EndRevoked:
		who := "By " + core.Visible(x.EndedBy.Public(), 80)
		if x.EndedBy.ID == p.UserID && p.UserID != "" {
			who = "By you"
		}
		if back == "" {
			return why, who + ": it covered nothing any more"
		}
		return why, who + ": " + strings.ToLower(back[:1]) + back[1:]
	case core.EndWorse:
		return why, cmp.Or(back, "The finding was closed later")
	case core.EndClosed:
		return why, "The flaw was gone, so nothing came back"
	case core.EndDetectionChanged:
		return why, cmp.Or(back, "The finding did not come back")
	}
	return why, back
}

// exceptionFilters is the form above the list. u is what the address says.
func exceptionFilters(f core.ExceptionFilter, u url.Values) FilterForm {
	form := FilterForm{Action: "/exceptions", Text: f.Query, Hint: "CVE, machine, tag, reason", Clear: "/exceptions"}
	within := func(name string, days ...int) []Option {
		var out []Option
		for _, d := range days {
			out = append(out, Option{Value: itoa(d), Text: "In " + itoa(d) + " days"})
		}
		return out
	}
	var kinds, scopes []Option
	for _, k := range core.ExceptionKinds() {
		kinds = append(kinds, Option{Value: string(k), Text: core.ExceptionKindLabel(k)})
	}
	for _, x := range core.ExceptionScopes() {
		scopes = append(scopes, Option{Value: string(x), Text: core.ExceptionScopeLabel(x)})
	}
	form.Fields = []Field{
		choose(&form, "kind", "kind", "Kind", "Any", kinds, u["kind"]),
		choose(&form, "scope", "scope", "For", "Any", scopes, u["scope"]),
		choose(&form, "ends", "ends_within", "Ends", "Any time", within("ends_within", 14, 30, 90), u["ends_within"]),
		choose(&form, "covers", "covers", "Covers", "Any", []Option{{Value: "false", Text: "Nothing now"}, {Value: "true", Text: "At least 1 finding"}}, u["covers"]),
	}
	form.keepRest(u, "q", "kind", "scope", "ends_within", "covers")
	add := func(name, text, param string) {
		if text != "" {
			form.Tokens = append(form.Tokens, Token{Text: name + ": " + core.Visible(text, 120), Href: address("/exceptions", with(u, param, ""))})
		}
	}
	add("Text", f.Query, "q")
	if u.Get("state") != "" {
		add("State", map[bool]string{true: "In force", false: "Ended"}[*f.InForce], "state")
	}
	if f.Kind != "" {
		add("Kind", core.ExceptionKindLabel(f.Kind), "kind")
	}
	if f.Scope != "" {
		add("For", core.ExceptionScopeLabel(f.Scope), "scope")
	}
	add("Flaw", f.DetectionID, "detection")
	if f.EndsWithin > 0 {
		add("Ends", "In "+count(f.EndsWithin, "day", "days"), "ends_within")
	}
	if f.EndedWithin > 0 {
		add("Ended", "In the last "+count(f.EndedWithin, "day", "days"), "ended_within")
	}
	if f.Covers != nil {
		add("Covers", map[bool]string{true: "At least 1 finding", false: "Nothing now"}[*f.Covers], "covers")
	}
	return form
}

func noException(page exceptionsPage, filtered bool) *Empty {
	switch {
	case filtered:
		return &Empty{Head: "No exception matches the filter.", Text: "It looks at the flaw, the machine, the tag and the reason.", Actions: []Button{{Href: "/exceptions", Text: "All exceptions"}}}
	case page.OnlyOld:
		return &Empty{Head: "No exception has ended."}
	}
	return &Empty{Head: "No exception is in force.", Text: "Every open finding counts. Make an exception when an update has to wait and the reason holds, or when Provaset is wrong about a machine. It always has a reason and an end date, and it never hides the finding.",
		Actions: []Button{{Href: "/findings", Text: "Choose a finding"}}}
}

// endsSoon looks for exceptions that end soon: those that cover nothing any
// more, and those whose findings are about to come back.
func (s *Server) endsSoon(ctx context.Context, r *Request, f core.ExceptionFilter, page *exceptionsPage) error {
	for _, covers := range []bool{false, true} {
		soon := core.ExceptionFilter{EndsWithin: core.EndsSoonDays, Covers: &covers, Kind: f.Kind, Scope: f.Scope, Query: f.Query, DetectionID: f.DetectionID}
		list, err := s.opts.Services.Exceptions.List(ctx, r.Principal, soon, core.Page{Limit: 1})
		if err != nil {
			return err
		}
		if len(list.Items) == 0 {
			continue
		}
		n, err := s.opts.Services.Exceptions.Total(ctx, r.Principal, soon)
		if err != nil {
			return err
		}
		x := list.Items[0]
		in := "in " + count(days(r.Now, x.ExpiresAt), "day", "days")
		if days(r.Now, x.ExpiresAt) == 0 {
			in = "today"
		}
		note := exceptionNote{Href: "/exceptions/" + x.ID, Link: "Look at it"}
		if n > 1 {
			in, note.Href, note.Link = "within "+itoa(core.EndsSoonDays)+" days", address("/exceptions", core.EncodeExceptionFilter(soon)), "Look at them"
		}
		if !covers {
			note.Lead = plural(n, "1 exception ends "+in+" and covers nothing now.", "%s exceptions end "+in+" and cover nothing now.")
			note.Text, note.After = "The findings for which "+plural(n, "it was", "they were")+" made are closed.", plural(n, ", then end it or let it run out.", ", then end them or let them run out.")
		} else {
			note.Lead = plural(n, "1 exception ends "+in+".", "%s exceptions end "+in+".")
			note.Text, note.After = "What "+plural(n, "it covers goes", "they cover goes")+" back to the open list then.", plural(n, ", then extend it or let it run out.", ", then extend them or let them run out.")
		}
		page.Notes = append(page.Notes, note)
	}
	return nil
}

// exceptionExport streams the exceptions that a filter leaves.
func (s *Server) exceptionExport(w http.ResponseWriter, r *Request) error {
	format, query, err := exportQuery(r)
	if err != nil {
		return err
	}
	f, err := core.ParseExceptionFilter(query)
	if err != nil {
		return err
	}
	columns := []string{"exception_id", "detection_id", "title", "known_exploited", "kind", "scope", "machine", "tag", "state", "covers", "reason", "fault", "ticket_url", "made_by", "made_at", "expires_at", "extended", "last_reason", "ended_at", "ended_by", "end_reason", "came_back"}
	return exportList(s, w, r, exportFile[core.Exception]{name: "exceptions", sheet: "Exceptions", format: format, action: "exception.export", filter: core.EncodeExceptionFilter(f).Encode(), columns: columns,
		list: func(ctx context.Context, p core.Page) (core.List[core.Exception], error) {
			return s.opts.Services.Exceptions.List(ctx, r.Principal, f, p)
		},
		row: func(x core.Exception) []any {
			machine, last, state := "", "", "ended"
			if x.Machine != nil {
				machine = x.Machine.Name
			}
			if n := len(x.Extensions); n > 0 {
				last = x.Extensions[n-1].Reason
			}
			if x.InForce(r.Now) {
				state = "in_force"
			}
			return []any{x.ID, x.DetectionID, x.Title, x.KEV, string(x.Kind), string(x.Scope), machine, x.Tag, state, x.Findings, x.Reason, string(x.Fault), x.TicketURL, x.CreatedBy.Name, x.CreatedAt, x.ExpiresAt, len(x.Extensions), last, x.EndedAt, x.EndedBy.Name, string(x.EndReason), x.Returned}
		}})
}

// ---------- one exception ----------

// oneException is the data of pages/exception.html.
type oneException struct {
	core.Exception
	Attack core.Attack
	Bar    Bar
	Host   *Host
	Alarm  bool
	Force  bool
	Answer string // the strong first sentence
	Text   string
	Reason string // the newest one
	Said   string // by whom and when
	Rows   []findingRow
	More   int
	All    string
	Facts  []Pair
	Repair *Command
	Form   *Form
	Until  Field
	Why    Field
	End    string // what happens when it ends now
	// Talk has the history of the exception and what people say about it.
	Talk *Talk
	Past []activityLine
	Flaw string // the page of the flaw
	// Operator can extend and end it.
	Operator bool
}

func (*oneException) Place() string { return "/exceptions" }

func (s *Server) exceptionShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	page, err := s.exceptionData(r.Context(), r, id, NewForm(nil))
	if err != nil {
		return err
	}
	return s.renderException(w, r, http.StatusOK, page)
}

func (s *Server) renderException(w http.ResponseWriter, r *Request, status int, page *oneException) error {
	title := core.ExceptionKindLabel(page.Kind) + ", " + core.Visible(page.DetectionID, 60)
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "exception", title, page)
}

func (s *Server) exceptionData(ctx context.Context, r *Request, id string, form *Form) (*oneException, error) {
	p, services, now := r.Principal, s.opts.Services, r.Now
	x, err := services.Exceptions.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	attack, err := s.attackOf(ctx, r, x.DetectionID)
	if err != nil {
		return nil, err
	}
	if x.KEV {
		attack = core.AttackUsed
	}
	page := &oneException{Exception: x, Attack: attack, Flaw: flawHref(x.DetectionID), Alarm: x.Kind == core.ExceptionFalseAlarm, Force: x.InForce(now), Form: form, Operator: p.Roles.Has(core.RoleOperator)}
	if x.Machine != nil {
		h := newHost(x.Machine.Name, "/machines/"+x.Machine.ID)
		page.Host = &h
	}
	if err := s.exceptionBar(ctx, r, page); err != nil {
		return nil, err
	}
	covered, err := s.coveredNow(ctx, r, page)
	if err != nil {
		return nil, err
	}
	page.Reason, page.Said = x.Reason, core.Visible(x.CreatedBy.Public(), 80)+", "+longDay(x.CreatedAt)
	if n := len(x.Extensions); n > 0 {
		e := x.Extensions[n-1]
		page.Reason, page.Said = e.Reason, core.Visible(e.By.Public(), 80)+", "+longDay(e.At)+", when it was extended"
	}
	page.answer(p, now)
	if page.Facts, err = s.exceptionFacts(ctx, r, page); err != nil {
		return nil, err
	}
	if page.Alarm && len(covered) > 0 {
		if page.Repair, err = s.repairText(ctx, r, x, covered[0]); err != nil {
			return nil, err
		}
	}
	page.End = endsWith(now, covered, x.Findings)
	may := (page.Operator || p.Roles.Has(core.RoleContributor)) && s.sends(p, "/comments")
	if page.Talk, err = s.newTalk(ctx, r, core.On{Kind: core.OnException, ID: id}, "/exceptions/"+id+"#talk", may, nil); err != nil {
		return nil, err
	}
	last := now.UTC().AddDate(0, 0, core.MaxExceptionDays)
	form.Name("until", "expires_at", "the new end")
	form.Name("why2", "reason", "the reason")
	next := x.ExpiresAt.AddDate(0, 1, 0)
	if next.After(last) {
		next = last
	}
	form.Set("until", isoDate(next))
	form.Stored(exceptionWhole(x), exceptionShared)
	page.Until = form.Field(Field{ID: "until", Label: "New end", Type: "date", Min: isoDate(now.UTC().AddDate(0, 0, 1)), Max: isoDate(last), Hint: "At most " + itoa(core.MaxExceptionDays) + " days from today."})
	page.Why = form.Field(Field{ID: "why2", Label: "Why is it still acceptable?", Type: "area", Rows: 2, MaxLength: core.MaxReason, Hint: "The old reason stays in the history."})
	if page.Alarm {
		page.Why.Label = "Why is it still a false alarm?"
	}
	return page, nil
}

// exceptionWhole is until when it holds and why, which an extension changes.
func exceptionWhole(x core.Exception) url.Values { return wholeOf(x.ExpiresAt, len(x.Extensions)) }

var exceptionShared = wholeShared("this exception")

// exceptionBar is the place among those in force.
func (s *Server) exceptionBar(ctx context.Context, r *Request, page *oneException) error {
	page.Bar = Bar{Back: "/exceptions", BackText: "Exceptions", What: "exception"}
	if !page.Force {
		page.Bar.Position = "ended"
		return nil
	}
	yes := true
	list, err := s.opts.Services.Exceptions.List(ctx, r.Principal, core.ExceptionFilter{InForce: &yes}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list.Items, func(x core.Exception) bool { return x.ID == page.ID })
	if i < 0 || list.Next != "" {
		return nil
	}
	page.Bar.Position = num(i+1) + " of " + num(len(list.Items)) + " in force"
	if i > 0 {
		page.Bar.Previous = "/exceptions/" + list.Items[i-1].ID
	}
	if i+1 < len(list.Items) {
		page.Bar.Next = "/exceptions/" + list.Items[i+1].ID
	}
	return nil
}

// coveredNow reads the findings under an exception, and from those that left
// it a part of its history.
func (s *Server) coveredNow(ctx context.Context, r *Request, page *oneException) ([]core.Finding, error) {
	x, services := page.Exception, s.opts.Services
	list, err := services.Exceptions.Covered(ctx, r.Principal, x.ID, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	var machines []string
	left := []activityLine{}
	for _, c := range list.Items {
		if c.Until.IsZero() {
			machines = append(machines, c.Machine.ID)
		} else if x.EndedAt.IsZero() || c.Until.Before(x.EndedAt) {
			left = append(left, activityLine{At: c.Until, Icon: "findings", Text: "The finding on " + core.Visible(c.Machine.Name, 100) + " left it", Sub: core.EndReasonLabel(c.EndReason), Href: "/findings/" + c.FindingID})
		}
	}
	page.history(r.Now, left)
	if len(machines) == 0 {
		return nil, nil
	}
	// A flaw has one finding on a machine, so the machines name the findings.
	some := machines[:min(len(machines), coveredRows)]
	found, err := services.Findings.List(ctx, r.Principal, core.FindingFilter{DetectionID: x.DetectionID, Machines: some, Exceptions: []core.ExceptionKind{x.Kind}}, core.SortFindingMachine, core.Ascending, core.Page{Limit: coveredRows})
	if err != nil {
		return nil, err
	}
	for _, f := range found.Items {
		h := newHost(f.Machine.Name, "/findings/"+f.ID)
		page.Rows = append(page.Rows, findingRow{Finding: f, Now: r.Now, Name: &h, System: f.OS, Versions: newVersions(f.InstalledVersion, f.FixedVersion)})
	}
	if page.More = x.Findings - len(page.Rows); page.More > 0 {
		page.All = coveredList(x)
	}
	return found.Items, nil
}

// answer is the state of the exception in one sentence.
func (page *oneException) answer(p core.Principal, now time.Time) {
	x := page.Exception
	covers := "It covers nothing now."
	if x.Findings > 0 {
		covers = "It covers " + count(x.Findings, "finding", "findings")
		shownAs := ""
		if len(page.Rows) == x.Findings {
			shownAs = strings.ToLower(core.VerdictLabel(page.Rows[0].Shown()))
			for _, f := range page.Rows {
				if f.Shown() != page.Rows[0].Shown() {
					shownAs = ""
				}
			}
		}
		switch {
		case page.Alarm:
			covers += " and ends early when the detection changes."
		case shownAs != "":
			covers += ", which " + plural(x.Findings, "stays ", "stay ") + shownAs + "."
		default:
			covers += ". Each one keeps its verdict."
		}
	}
	if !page.Force {
		why, then := whyEnded(p, x)
		at := x.EndedAt
		if at.IsZero() {
			at = x.ExpiresAt
		}
		page.Answer, page.Text = "Ended on "+longDay(at), why+"."
		if then != "" {
			page.Text += " " + then + "."
		}
		return
	}
	if page.Alarm {
		page.Answer, page.Text = "Marked as a false alarm until "+longDay(x.ExpiresAt), covers
		return
	}
	left := days(now, x.ExpiresAt)
	page.Answer, page.Text = "We carry this risk until "+longDay(x.ExpiresAt), plural(left, "1 more day", "%s more days")+". "+covers
	if left == 0 {
		page.Answer, page.Text = "We carry this risk until today", covers
	}
}

// exceptionFacts is the side column.
func (s *Server) exceptionFacts(ctx context.Context, r *Request, page *oneException) ([]Pair, error) {
	x := page.Exception
	scope := Pair{Name: "For", Text: core.ExceptionScopeLabel(x.Scope)}
	if x.Scope == core.ScopeTag {
		tags, err := s.opts.Services.Machines.Tags(ctx, r.Principal)
		if err != nil {
			return nil, err
		}
		scope.Text, scope.Sub = "Tag "+core.Visible(x.Tag, 60), "no machine has it today"
		for _, t := range tags {
			if strings.EqualFold(t.Tag, x.Tag) {
				scope.Sub = plural(t.Machines, "1 machine has it today", "%s machines have it today")
			}
		}
	}
	made := Pair{Name: "Made by", Text: core.Visible(x.CreatedBy.Public(), 80), Sub: longDay(x.CreatedAt)}
	if x.Earlier > 0 {
		made.Sub += ", accepted " + times(x.Earlier) + " before"
	}
	ends := Pair{Name: "Ends", Text: longDay(x.ExpiresAt)}
	switch told := x.ExpiresAt.AddDate(0, 0, -core.EndsSoonDays); {
	case !page.Force:
		ends.Name, ends.Text, ends.Sub = "Ended", longDay(cmp.Or(x.EndedAt, x.ExpiresAt)), "was to end on "+longDay(x.ExpiresAt)
	case page.Alarm:
		ends.Sub = "or when the detection changes"
	case told.After(r.Now):
		ends.Sub = "a message goes out on " + told.UTC().Format("2 January")
	}
	out := []Pair{scope, made, ends}
	if !page.Alarm || x.TicketURL != "" {
		out = append(out, ticketOf(x.TicketURL))
	}
	if page.Alarm {
		if x.Fault != "" {
			out = append(out, Pair{Name: "Wrong", Text: core.FaultLabel(x.Fault)})
		}
		out = append(out, Pair{Name: "Detection", Text: core.Visible(x.DetectionID, 60), Href: "/detections/" + url.PathEscape(x.DetectionID), Sub: map[bool]string{true: "not changed since", false: ""}[page.Force]})
	}
	return out, nil
}

// repairText is what a person can send to the support of the product. It names
// no machine and no address.
func (s *Server) repairText(ctx context.Context, r *Request, x core.Exception, f core.Finding) (*Command, error) {
	status, err := s.opts.Services.Content.Status(ctx, r.Principal)
	if err != nil {
		return nil, err
	}
	sha := core.Visible(x.DetectionSHA256, 64)
	if len(sha) == 64 {
		sha = sha[:32] + "\n              " + sha[32:]
	}
	pkg := strings.TrimSpace(cmp.Or(f.Fix.Package, f.Package) + " " + f.InstalledVersion)
	text := brand.Name + " false alarm\n"
	for _, line := range [][2]string{{"Detection", x.DetectionID}, {"sha256", sha}, {"Content", itoa(int(status.Info.ContentVersion))}, {"Platform", f.OS}, {"Package", pkg}, {"Verdict", string(f.Shown())}, {"What is wrong", core.FaultLabel(x.Fault)}} {
		if line[1] == "" {
			continue
		}
		value := line[1]
		if line[0] != "sha256" {
			value = core.Visible(value, 200)
		}
		text += line[0] + strings.Repeat(" ", 14-len(line[0])) + value + "\n"
	}
	c := newCommand(strings.TrimSuffix(text, "\n"))
	c.Label = "Copy the text"
	return &c, nil
}

// endsWith says what happens to the findings when the exception ends now.
func endsWith(now time.Time, covered []core.Finding, n int) string {
	switch {
	case n == 0:
		return "It covers nothing now, so no finding comes back."
	case n > 1 || len(covered) != 1:
		return count(n, "finding goes", "findings go") + " back to the open list. " + "Each one keeps its verdict and gets its due date back, moved by the time that the exception lasted."
	}
	f := covered[0]
	f.Uncover(now)
	switch due := dueAt(now, f.DueAt, false); {
	case due.Date == "":
		return "The finding goes back to the open list. It has no due date."
	case due.Late != "":
		return "The finding goes back to the open list with its due date, " + longDay(f.DueAt) + ". It is then " + due.Late + "."
	default:
		return "The finding goes back to the open list with its due date, " + longDay(f.DueAt) + "."
	}
}

// history is what happened to the exception, the newest first.
func (page *oneException) history(now time.Time, left []activityLine) {
	x := page.Exception
	out := left
	made := activityLine{At: x.CreatedAt, Icon: "v-accepted", Tone: "a", Text: core.Visible(x.CreatedBy.Public(), 80) + " accepted the risk until " + longDay(firstEnd(x))}
	if page.Alarm {
		made.Icon, made.Text = "v-alarm", core.Visible(x.CreatedBy.Public(), 80)+" marked it as a false alarm until "+longDay(firstEnd(x))
	}
	if len(x.Extensions) > 0 { // the newest reason stands at the top
		made.Sub = core.Visible(x.Reason, 300)
	}
	out = append(out, made)
	for i, e := range x.Extensions {
		row := activityLine{At: e.At, Icon: "calendar", Tone: "a", Text: core.Visible(e.By.Public(), 80) + " extended it until " + longDay(e.To)}
		if i < len(x.Extensions)-1 {
			row.Sub = core.Visible(e.Reason, 300)
		}
		out = append(out, row)
	}
	if !x.InForce(now) {
		row := activityLine{At: cmp.Or(x.EndedAt, x.ExpiresAt), Icon: "close", Text: "It ended", Sub: core.EndReasonLabel(cmp.Or(x.EndReason, core.EndExpired))}
		if x.EndedBy.Kind == core.KindUser {
			row.Text = core.Visible(x.EndedBy.Public(), 80) + " ended it"
		}
		out = append(out, row)
	}
	slices.SortStableFunc(out, func(a, b activityLine) int { return b.At.Compare(a.At) })
	for i := range out {
		out[i].When = day(now, out[i].At) + ", " + out[i].At.UTC().Format("15:04")
	}
	page.Past = out
}

// firstEnd is the end that the exception was made with.
func firstEnd(x core.Exception) time.Time {
	if len(x.Extensions) > 0 {
		return x.Extensions[0].From
	}
	return x.ExpiresAt
}

// exceptionIDs reads which exceptions a form names.
func exceptionIDs(form *Form) ([]string, error) {
	ids := form.Values["id"]
	if len(ids) == 0 {
		return nil, core.Invalidf("id", "Choose an exception.")
	}
	for _, id := range ids {
		if !core.ValidID(id) {
			return nil, core.NotFoundf("There is no such exception, or no longer.")
		}
	}
	return ids, nil
}

func (s *Server) exceptionExtend(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ids, err := exceptionIDs(form)
	if err != nil {
		return err
	}
	form.Lead = "The exception was not extended."
	if len(ids) == 1 { // the page of one. A list shows no end that somebody could mean
		x, err := s.opts.Services.Exceptions.Get(r.Context(), r.Principal, ids[0])
		if err != nil {
			return err
		}
		if !form.Rebase(exceptionWhole(x), exceptionShared) {
			page, err := s.exceptionData(r.Context(), r, ids[0], form)
			if err != nil {
				return err
			}
			return s.renderException(w, r, http.StatusConflict, page)
		}
	}
	var problems core.Problems
	until, reason := form.DateEnd("until", &problems, "expires_at"), form.Get("why2")
	at := until
	if problems.Has("expires_at") {
		at = r.Now.Add(24 * time.Hour)
	}
	problems.Add(core.CheckExceptionTerms(reason, at, r.Now))
	if err = problems.Err(); err != nil {
		err = friendly(err, r.Now, core.NewException{Reason: reason, ExpiresAt: until})
	} else {
		err = s.opts.Services.Exceptions.Extend(r.Context(), r.Principal, ids, reason, until)
	}
	if len(ids) == 1 && form.Refuse(err) {
		page, err := s.exceptionData(r.Context(), r, ids[0], form)
		if err != nil {
			return err
		}
		return s.renderException(w, r, http.StatusBadRequest, page)
	}
	if err != nil {
		return err
	}
	to := "/exceptions"
	if len(ids) == 1 {
		to += "/" + ids[0]
	}
	return s.Done(w, r, to, Flash{Lead: plural(len(ids), "The exception goes on until ", "%s exceptions go on until ") + longDay(until) + ".", Text: "The old reason and the new one stand in the history."})
}

func (s *Server) exceptionRevoke(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ids, err := exceptionIDs(form)
	if err != nil {
		return err
	}
	// How many findings come back is known before, and only then.
	n, name := 0, ""
	for _, id := range ids {
		x, err := s.opts.Services.Exceptions.Get(r.Context(), r.Principal, id)
		if err != nil {
			return err
		}
		n, name = n+x.Findings, core.Visible(x.DetectionID, 60)
	}
	if err := s.opts.Services.Exceptions.Revoke(r.Context(), r.Principal, ids); err != nil {
		return err
	}
	f := Flash{Lead: "The exception for " + name + " ended.", Text: plural(n, "1 finding is back in the open list.", "%s findings are back in the open list.") + " The history names you."}
	if len(ids) > 1 {
		f.Lead = num(len(ids)) + " exceptions ended."
	}
	if n == 0 {
		f.Text = "It covered nothing, so no finding came back. The history names you."
	}
	return s.Done(w, r, "/exceptions", f)
}
