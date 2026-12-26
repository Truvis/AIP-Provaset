package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// "For me": the tasks of a person, the questions that wait for an answer, what is
// new, and what the person watches.

// forMePage is the data of pages/for-me.html.
type forMePage struct {
	Sub       string
	Tasks     []taskRow
	TasksHead string
	Team      []taskRow
	TeamHead  string
	Teams     string
	Asked     []askedRow
	AskedHead string
	Mine      []myQuestion
	News      []newsRow
	NewsHead  string
	Unread    []string // the ids of the news on this page that nobody has read
	Pager     *Pager
	Watches   []watchRow
	WatchMore int
	Empty     *Empty
	Works     bool // the person can have tasks
	TeamsPage bool
}

func (forMePage) Place() string { return "/for-me" }

// askedRow is a question to the reader or to one of the own teams.
type askedRow struct {
	core.Request
	Who          Person
	When         string
	Lead, Link   string // "When is", then the thing with its link, then the rest
	Href, Rest   string
	Date, Answer Field
	// Owner is set for the question who has the machines without an owner.
	Owner    bool
	Machines int
	Owners   Field
	Error    string
}

// myQuestion is a question that the reader has asked.
type myQuestion struct {
	What, To, Asked string
	Answer, By      string
	Open            bool
	Href            string
}

// newsRow is one thing that is new.
type newsRow struct {
	Icon, Tone          string
	Before, Link, After string
	Href, Text, At      string
	New                 bool
}

// watchRow is something that the reader watches.
type watchRow struct {
	core.Watch
	Icon, Href, Kind string
}

// refusedAnswer is an answer to a question that was not accepted.
type refusedAnswer struct {
	ID, Message string
	Form        *Form
}

const (
	newsShown    = 20
	watchesShown = 12
)

func (s *Server) forMeShow(w http.ResponseWriter, r *Request) error {
	return s.forMe(w, r, http.StatusOK, nil)
}

func (s *Server) forMe(w http.ResponseWriter, r *Request, status int, refused *refusedAnswer) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	cursor := r.URL.Query().Get("cursor")
	x, err := services.Inbox.ForMe(ctx, p, core.Page{Cursor: cursor, Limit: newsShown})
	if err != nil {
		return err
	}
	who, err := s.taskPeople(ctx, p)
	if err != nil {
		return err
	}
	teams, err := services.Teams.Mine(ctx, p)
	if err != nil {
		return err
	}
	page := forMePage{Works: p.Roles.Has(core.RoleContributor), TeamsPage: s.mayOpen(p, "/settings/teams")}
	var names []string
	for _, t := range teams {
		names = append(names, core.Visible(t.Name, core.MaxTeamName))
	}
	page.Teams = andMore(names, 5)
	for _, t := range x.Tasks {
		page.Tasks = append(page.Tasks, taskOf(r.Now, t, who, nil))
	}
	for _, t := range x.Team {
		page.Team = append(page.Team, taskOf(r.Now, t, who, nil))
	}
	if err := s.asked(r, x.Asked, refused, &page); err != nil {
		return err
	}
	if err := s.myQuestions(r, &page); err != nil {
		return err
	}
	mine := map[string]string{}
	for _, t := range x.Tasks {
		mine[t.ID] = "you"
	}
	for _, t := range x.Team {
		mine[t.ID] = "your team"
	}
	for _, i := range x.Items.Items {
		page.News = append(page.News, s.newsOf(r, i, mine))
		if !i.Read {
			page.Unread = append(page.Unread, i.ID)
		}
	}
	if x.Items.Next != "" || cursor != "" {
		pager := newPager(r, len(x.Items.Items), x.Items.Next, "")
		page.Pager = &pager
	}
	if err := s.watchRows(r, &page); err != nil {
		return err
	}

	page.TasksHead = sentence(countWord(len(page.Tasks))) + plural(len(page.Tasks), " task is yours", " tasks are yours")
	page.TeamHead = sentence(countWord(len(page.Team))) + plural(len(page.Team), " more waits in your team", " more wait in your team")
	page.AskedHead = sentence(countWord(len(page.Asked))) + plural(len(page.Asked), " question waits for an answer", " questions wait for an answer")
	page.NewsHead = "Nothing is new"
	if n := x.Count.Unread; n > 0 {
		page.NewsHead = sentence(countWord(n)) + plural(n, " is new", " are new")
	}
	var says []string
	for _, y := range []struct {
		n         int
		one, many string
	}{{len(page.Tasks), " task", " tasks"}, {len(page.Asked), " question", " questions"}, {x.Count.Unread, " thing that is new", " things that are new"}} {
		if y.n > 0 {
			says = append(says, countWord(y.n)+plural(y.n, y.one, y.many))
		}
	}
	if len(says) > 0 {
		page.Sub = sentence(andMore(says, 3)) + "."
	}
	if len(page.Tasks)+len(page.Team)+len(page.Asked)+len(page.News)+len(page.Mine)+len(page.Watches) == 0 {
		page.Sub = ""
		page.Empty = &Empty{Icon: "inbox", Head: "Nothing waits for you", Text: "Here stands what was assigned to you, where somebody wrote your name, and what changed in what you watch.",
			Actions: []Button{{Href: "/findings?" + url.Values{"kev": {"true"}, "owner": {""}, "state": {string(core.FindingOpen)}}.Encode(), Text: "Used in attacks, without an owner", Main: true}, {Href: "/tasks", Text: "All tasks"}}}
	}
	title := "For me"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "for-me", title, page)
}

// asked fills the questions to the reader, each with the field for its answer.
func (s *Server) asked(r *Request, list []core.Request, refused *refusedAnswer, page *forMePage) error {
	for _, q := range list {
		row := askedRow{Request: q, Who: newPerson(cmp.Or(q.By.Public(), "The console"), false), When: moment(r.Now, q.At)}
		form := NewForm(nil)
		if refused != nil && refused.ID == q.ID {
			form, row.Error = refused.Form, refused.Message
		}
		about := core.Visible(q.About, 200)
		switch {
		case q.Kind == core.RequestOwner:
			row.Owner = true
			n, err := s.opts.Services.Machines.Count(r.Context(), r.Principal, core.MachineFilter{NoOwner: true}, core.GroupNothing)
			if err != nil {
				return err
			}
			if len(n) > 0 {
				row.Machines = n[0].Machines
			}
			row.Lead, row.Link, row.Rest = "Who owns", plural(row.Machines, "the machine", "the %s machines"), "without an owner?"
			row.Href = "/machines?" + core.EncodeMachineFilter(core.MachineFilter{NoOwner: true}).Encode()
			owners, err := s.ownerChoices(r)
			if err != nil {
				return err
			}
			row.Owners = form.Field(Field{ID: "own-" + q.ID, Name: "owner", Label: "Owner", Type: "select", InputClass: "auto", Options: owners})
		case q.TaskID != "":
			row.Lead, row.Link, row.Href, row.Rest = "When is", about, "/tasks/"+q.TaskID, "done?"
		case q.FixKey != "":
			row.Lead, row.Link, row.Href, row.Rest = "When is", about, "/fixes/"+q.FixKey, "installed?"
		default:
			whom := core.Visible(q.Owner, 100)
			if whom == "" && q.Team != nil {
				whom = core.Visible(q.Team.Name, core.MaxTeamName)
			}
			row.Lead, row.Link, row.Rest = "When is what is late at", whom, "repaired?"
			row.Href = "/findings?" + url.Values{"owner": {whom}, "overdue": {"true"}, "state": {string(core.FindingOpen)}}.Encode()
		}
		row.Date = form.Field(Field{ID: "day-" + q.ID, Name: "date", Label: "Day", Type: "date", Min: isoDate(r.Now), InputClass: "auto"})
		row.Answer = form.Field(Field{ID: "say-" + q.ID, Name: "text", Label: "Or a text", MaxLength: core.MaxRequestText, Placeholder: "Or say why there is none"})
		page.Asked = append(page.Asked, row)
	}
	return nil
}

// ownerChoices are the teams, then the owners that are no team.
func (s *Server) ownerChoices(r *Request) ([]Option, error) {
	teams, err := s.opts.Services.Teams.List(r.Context(), r.Principal)
	if err != nil {
		return nil, err
	}
	out := []Option{{Text: "Choose an owner"}}
	seen := map[string]bool{}
	add := func(name string) {
		if key := strings.ToLower(name); name != "" && !seen[key] {
			seen[key] = true
			out = append(out, Option{Value: name, Text: core.Visible(name, 60)})
		}
	}
	for _, t := range teams {
		add(t.Name)
	}
	owners, err := s.opts.Services.Findings.Owners(r.Context(), r.Principal)
	for _, o := range owners {
		add(o)
	}
	return out, err
}

// myQuestions are those that the reader has asked, the open ones and those that
// were answered in the last 30 days.
func (s *Server) myQuestions(r *Request, page *forMePage) error {
	list, err := s.opts.Services.Requests.List(r.Context(), r.Principal, true)
	if err != nil {
		return err
	}
	for _, q := range list {
		if q.By.ID != r.Principal.UserID || r.Principal.UserID == "" {
			continue
		}
		row := myQuestion{Open: q.AnsweredAt.IsZero(), Asked: day(r.Now, q.At), To: "the operators"}
		if q.Team != nil {
			row.To = core.Visible(q.Team.Name, core.MaxTeamName)
		} else if q.Owner != "" {
			row.To = core.Visible(q.Owner, 100)
		}
		if row.What = "A date"; q.Kind == core.RequestOwner {
			row.What = "An owner for the machines without one"
		} else if q.About != "" {
			row.What = "A date for " + core.Visible(q.About, 200)
		}
		if q.TaskID != "" {
			row.Href = "/tasks/" + q.TaskID
		}
		if !row.Open {
			row.By = core.Visible(q.AnsweredBy.Public(), 100)
			if row.Answer = core.Visible(q.Answer, core.MaxRequestText); !q.Date.IsZero() {
				row.Answer = strings.TrimSpace(longDay(q.Date) + ". " + row.Answer)
				if q.Answer == "" {
					row.Answer = longDay(q.Date)
				}
			}
		}
		page.Mine = append(page.Mine, row)
	}
	return nil
}

// pathOf is the page of a thing, "" when there is none that the reader may open.
func (s *Server) pathOf(p core.Principal, on core.On) string {
	if on.Kind == core.OnCVE && !s.mayOpen(p, "/cve/{id}") {
		return "/findings?" + url.Values{"detection": {on.ID}}.Encode()
	}
	return on.Path()
}

// newsOf writes one thing that is new. mine says whose a task is by now.
func (s *Server) newsOf(r *Request, x core.InboxItem, mine map[string]string) newsRow {
	by := core.Visible(cmp.Or(x.By.Public(), "The console"), 100)
	name := withoutDomain(core.Visible(cmp.Or(x.Name, "something that is gone"), 200))
	row := newsRow{Link: name, Href: s.pathOf(r.Principal, x.On), Text: core.Visible(x.Text, 300), At: sentence(moment(r.Now, x.At)), New: !x.Read}
	if x.Name == "" {
		row.Href = ""
	}
	switch x.Kind {
	case core.InboxAssigned:
		row.Icon, row.Before = "work", by+" gave "+cmp.Or(mine[x.On.ID], "you or your team")+" the task"
	case core.InboxMentioned:
		row.Icon, row.Tone, row.Before = "comment", "a", by+" calls you or your team in a comment on"
	case core.InboxComment:
		row.Icon, row.Tone, row.Before = "comment", "a", by+" wrote about"
	case core.InboxNotFixed:
		row.Icon, row.Tone, row.Before = "alert", "u", "A scan still found it:"
		row.Text = "It was reported as installed, and is back in To do. " + plural(max(1, x.N), "1 machine is left", "%s machines are left")
	case core.InboxDone:
		row.Icon, row.Tone, row.Before, row.Text = "v-resolved", "d", "Proven by a scan:", "The task is done"
	case core.InboxEnded:
		row.Icon, row.Before, row.Text = "close", "Ended without a proof:", "Nothing is left to do, and no scan has proven it on every machine"
	case core.InboxChanged:
		row.Icon, row.Before, row.Text = "scans", "A scan changed", "You watch it"
		if x.N > 0 {
			row.Text = count(x.N, "finding", "findings") + ". You watch it"
		}
	case core.InboxAsked:
		row.Icon, row.Tone, row.Before = "question", "a", by+" has a question"
		if row.Link, row.Href = "", ""; x.Name != "" {
			row.Before, row.Link, row.Href = by+" asks about", name, s.pathOf(r.Principal, x.On)
		}
	case core.InboxAnswered:
		row.Icon, row.Tone, row.Before = "comment", "a", by+" answered your question"
		if row.Link, row.Href = "", ""; x.Name != "" {
			row.Before, row.Link, row.Href = by+" answered your question about", name, s.pathOf(r.Principal, x.On)
		}
	case core.InboxCancelled:
		row.Icon, row.Before, row.Text = "close", by+" cancelled", "You watch it. Its findings stay open"
	default:
		row.Icon = "inbox"
	}
	return row
}

func (s *Server) watchRows(r *Request, page *forMePage) error {
	list, err := s.opts.Services.Inbox.Watches(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	var saved []core.SavedFilter
	if slices.ContainsFunc(list, func(w core.Watch) bool { return w.On.Kind == core.OnView }) {
		if saved, err = s.opts.Services.SavedFilters.List(r.Context(), r.Principal, ""); err != nil {
			return err
		}
	}
	for _, x := range list {
		row := watchRow{Watch: x, Href: s.pathOf(r.Principal, x.On)}
		row.Name = core.Visible(cmp.Or(x.Name, x.On.ID), 200)
		switch x.On.Kind {
		case core.OnFinding:
			row.Icon, row.Kind, row.Name = "findings", "Finding", withoutDomain(row.Name)
		case core.OnTask:
			row.Icon, row.Kind, row.Name = "work", "Task", withoutDomain(row.Name)
		case core.OnMachine:
			row.Icon, row.Kind, row.Name = "machines", "Machine", calledIn(row.Name)
		case core.OnCVE:
			row.Icon, row.Kind = "findings", "Flaw"
		case core.OnView:
			row.Icon, row.Kind = "pin", "Saved view"
			for _, f := range saved {
				if f.ID == x.On.ID {
					row.Href = "/" + string(f.Page) + "?" + f.Query
				}
			}
		}
		if x.Auto {
			row.Kind += ", because you worked on it"
		}
		page.Watches = append(page.Watches, row)
	}
	// What the person has chosen comes first. What the console began by itself is
	// folded away.
	chosen := func(w watchRow) int { return btoi(w.Auto) }
	slices.SortStableFunc(page.Watches, func(a, b watchRow) int { return chosen(a) - chosen(b) })
	shown := watchesShown
	if n := slices.IndexFunc(page.Watches, func(w watchRow) bool { return w.Auto }); n > 0 {
		shown = min(shown, n)
	}
	page.WatchMore = max(0, len(page.Watches)-shown)
	return nil
}

// Shown and Folded are the first of what the reader watches, and the rest.
func (p forMePage) Shown() []watchRow { return p.Watches[:len(p.Watches)-p.WatchMore] }

func (p forMePage) Folded() []watchRow { return p.Watches[len(p.Watches)-p.WatchMore:] }

// forMeRead marks news as read: those that the page has shown.
func (s *Server) forMeRead(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ids := form.Values["item"]
	if len(ids) == 0 && form.Get("all") == "" {
		return s.Done(w, r, "/for-me", Flash{Stop: true, Lead: "Nothing was marked.", Text: "Everything on the page is read already."})
	}
	n, err := s.opts.Services.Inbox.Read(r.Context(), r.Principal, ids)
	if err != nil {
		return err
	}
	return s.Done(w, r, "/for-me", Flash{Lead: sentence(count(n, "entry is", "entries are")) + " marked as read."})
}
