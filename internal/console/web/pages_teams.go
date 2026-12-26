package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Settings, Teams: who is in a team, which machines are theirs, and where its
// messages go.

// teamsPage is the data of pages/teams.html.
type teamsPage struct {
	// Nobody is about teams without a member whose machines wait for a name.
	Nobody *Note
	Teams  []teamRow
	Empty  *Empty
}

type teamRow struct {
	Name, Href string
	Members    []string
	// Theirs says which machines belong to the team.
	Theirs   string
	Machines int
	// To is the destination of its messages, "" for none. Gone is set when the
	// destination was deleted.
	To string
}

// theirs says in words which machines belong to a team.
func theirs(t core.Team) string {
	var parts []string
	word := func(one, many string, list []string) {
		var names []string
		for _, x := range list {
			names = append(names, core.Visible(x, 60))
		}
		switch len(names) {
		case 0:
		case 1:
			parts = append(parts, one+" "+names[0])
		default:
			parts = append(parts, many+" "+someNames(names, 3))
		}
	}
	word("owner", "owners", t.Owners)
	word("tag", "tags", t.Tags)
	return sentence(strings.Join(parts, ", "))
}

func memberNames(list []core.PersonRef) []string {
	var out []string
	for _, p := range list {
		out = append(out, nameOf(p))
	}
	return out
}

func nameOf(p core.PersonRef) string {
	if p.DisplayName != "" {
		return core.Visible(p.DisplayName, core.MaxDisplayName)
	}
	return core.Visible(p.Name, core.MaxUserName)
}

func (s *Server) teamList(w http.ResponseWriter, r *Request) error {
	teams, err := s.opts.Services.Teams.List(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	to, err := s.allDestinations(r)
	if err != nil {
		return err
	}
	page := teamsPage{}
	if len(teams) == 0 {
		page.Empty = &Empty{Head: "There is no team yet", Text: "A team gets tasks and questions about its machines. People in it can take a task, write to each other with one word such as @web, and get one message for all of them.",
			Actions: []Button{{Href: "/settings/teams/new", Text: "Add a team", Icon: "plus", Main: true}}}
	}
	var alone []core.Team
	for _, t := range teams {
		row := teamRow{Name: core.Visible(t.Name, core.MaxTeamName), Href: "/settings/teams/" + t.ID, Members: memberNames(t.Members), Theirs: theirs(t), Machines: t.Machines}
		if i := slices.IndexFunc(to, func(d core.Destination) bool { return d.ID == t.Destination }); i >= 0 {
			row.To = core.Visible(to[i].Name, 60)
		}
		page.Teams = append(page.Teams, row)
		if len(t.Members) == 0 {
			alone = append(alone, t)
		}
	}
	switch len(alone) {
	case 0:
	case 1:
		t := alone[0]
		page.Nobody = &Note{Icon: "team", Text: core.Visible(t.Name, core.MaxTeamName) + " has nobody. A task for it would tell no one."}
		if t.Machines > 0 {
			page.Nobody.Text = core.Visible(t.Name, core.MaxTeamName) + " has nobody. Its " + count(t.Machines, "machine and its tasks wait", "machines and its tasks wait") + " for a name."
		}
	default:
		var names []string
		for _, t := range alone {
			names = append(names, core.Visible(t.Name, core.MaxTeamName))
		}
		page.Nobody = &Note{Icon: "team", Text: someNames(names, 4) + " have nobody. A task for them would tell no one."}
	}
	return s.Render(w, r, http.StatusOK, "teams", "Teams", page)
}

// teamPage is the data of pages/team.html.
type teamPage struct {
	Form    *Form
	Fields  map[string]Field
	Bar     Bar
	New     bool
	Action  string
	Head    string
	Lead    string
	Handle  string
	People  []Choice
	Machine string // the list of its machines
}

func (teamPage) Place() string { return "/settings/teams" }

func (s *Server) teamNew(w http.ResponseWriter, r *Request) error {
	return s.teamForm(w, r, http.StatusOK, NewForm(nil), core.Team{})
}

func (s *Server) teamOf(r *Request) (core.Team, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Team{}, err
	}
	return s.opts.Services.Teams.Get(r.Context(), r.Principal, id)
}

func (s *Server) teamPage(w http.ResponseWriter, r *Request) error {
	t, err := s.teamOf(r)
	if err != nil {
		return err
	}
	return s.teamForm(w, r, http.StatusOK, NewForm(teamValues(t)).Stored(teamValues(t), teamShared(t)), t)
}

// teamValues is a team as the form has it. The name of the team always counts as an
// owner and is not said twice.
func teamValues(t core.Team) url.Values {
	owners := slices.DeleteFunc(slices.Clone(t.Owners), func(o string) bool { return strings.EqualFold(o, t.Name) })
	v := url.Values{"tname": {t.Name}, "towner": {strings.Join(owners, ", ")}, "ttags": {strings.Join(t.Tags, ", ")}, "tdest": {t.Destination}}
	for _, p := range t.Members {
		v.Add("member", p.ID)
	}
	return v
}

func teamShared(t core.Team) []Shared {
	var names []string
	for _, p := range t.Members {
		names = append(names, nameOf(p))
	}
	return []Shared{{Key: "tname", Words: "the name"}, {Key: "member", ID: "members", Words: "the members", Box: true, Now: cmp.Or(strings.Join(names, ", "), "nobody")}, {Key: "towner", Words: "the owners"}, {Key: "ttags", Words: "the tags"},
		{Key: "tdest", Words: "the destination", Now: map[bool]string{true: "none", false: "another one"}[t.Destination == ""]}}
}

// teamForm shows one team. One without an id is new.
func (s *Server) teamForm(w http.ResponseWriter, r *Request, status int, form *Form, t core.Team) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	form.Name("tname", "name", "the name")
	form.Name("members", "members", "the members")
	form.Name("towner", "owners", "the owners")
	form.Name("ttags", "tags", "the tags")
	form.Name("tdest", "destination", "the destination")
	page := teamPage{Form: form, New: t.ID == "", Action: "/settings/teams", Head: "Add a team", Handle: t.Handle,
		Bar: Bar{Back: "/settings/teams", BackText: "Teams", Here: "New", What: "team"}}
	if !page.New {
		all, err := services.Teams.List(ctx, p)
		if err != nil {
			return err
		}
		var ids []string
		for _, x := range all {
			ids = append(ids, x.ID)
		}
		page.Action, page.Head = "/settings/teams/"+t.ID, core.Visible(t.Name, core.MaxTeamName)
		page.Bar.Here = page.Head
		page.Bar.place(ids, t.ID, "/settings/teams/")
		page.Lead = "No machine belongs to it. "
		if t.Machines > 0 {
			page.Lead = count(t.Machines, "machine belongs", "machines belong") + " to it. "
		}
		if n := len(t.Members); n > 0 {
			page.Lead += sentence(map[bool]string{true: "one member", false: inWords(n) + " members"}[n == 1]) + "."
		} else {
			page.Lead += "Nobody is in it."
		}
	}
	users, err := s.allUsers(r)
	if err != nil {
		return err
	}
	var people []Option
	for _, u := range users {
		// Somebody who cannot sign in can be taken out, and not taken in.
		if u.Disabled && !form.Is("member", u.ID) {
			continue
		}
		o := Option{Value: u.ID, Text: nameOf(core.PersonRef{Name: u.Name, DisplayName: u.DisplayName})}
		if u.Disabled {
			o.Text += ", disabled"
		}
		people = append(people, o)
	}
	page.People = boxes(form, "member", people)
	to, err := s.allDestinations(r)
	if err != nil {
		return err
	}
	options := []Option{{Value: "", Text: "None yet", Selected: form.Get("tdest") == ""}}
	for _, d := range to {
		text := core.Visible(d.Name, 60)
		if !d.Enabled {
			text += ", switched off"
		}
		options = append(options, Option{Value: d.ID, Text: text, Selected: form.Get("tdest") == d.ID})
	}
	called := "@" + t.Handle
	if page.New {
		called = "@ and its name"
	}
	page.Fields = fieldsOf(form,
		Field{ID: "tname", Label: "Name", MaxLength: core.MaxTeamName, Required: true, Autocomplete: "off"},
		Field{ID: "towner", Label: "Texts of the owner that mean this team", Hint: "Separated by commas. The name of the team always counts.", Autocomplete: "off"},
		Field{ID: "ttags", Label: "Tags", Hint: "Machines with one of them, when they have no owner.", Autocomplete: "off"},
		Field{ID: "tdest", Label: "Destination", Type: "select", Options: options, Hint: "New tasks, repairs that a scan has refused, and where somebody writes " + called + "."})
	return s.Render(w, r, status, "team", titleOf(form, page.Head), page)
}

func teamInput(form *Form) core.TeamInput {
	return core.TeamInput{Name: form.Get("tname"), Members: form.Values["member"], Owners: splitTags(form.Get("towner")), Tags: splitTags(form.Get("ttags")), Destination: form.Get("tdest")}
}

func (s *Server) teamCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No team was added."
	t, err := s.opts.Services.Teams.Create(r.Context(), r.Principal, teamInput(form))
	if form.Refuse(taken(err, "name")) {
		return s.teamForm(w, r, statusOf(err), form, core.Team{})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/teams", Flash{Lead: core.Visible(t.Name, core.MaxTeamName) + " was added.", Text: teamSays(t)})
}

// teamSays is what a team has now, after a change of it.
func teamSays(t core.Team) string {
	switch {
	case len(t.Members) == 0:
		return "Nobody is in it yet, so a task for it would tell no one."
	case t.Machines == 0:
		return "No machine belongs to it."
	}
	return count(t.Machines, "machine belongs", "machines belong") + " to it."
}

func (s *Server) teamChange(w http.ResponseWriter, r *Request) error {
	t, err := s.teamOf(r)
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "The team was not changed."
	if !form.Rebase(teamValues(t), teamShared(t)) {
		return s.teamForm(w, r, http.StatusConflict, form, t)
	}
	now, err := s.opts.Services.Teams.Update(r.Context(), r.Principal, t.ID, teamInput(form))
	if form.Refuse(taken(err, "name")) {
		return s.teamForm(w, r, statusOf(err), form, t)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/teams/"+t.ID, Flash{Lead: core.Visible(now.Name, core.MaxTeamName) + " is stored.", Text: teamSays(now)})
}

func (s *Server) teamDelete(w http.ResponseWriter, r *Request) error {
	t, err := s.teamOf(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.Teams.Delete(r.Context(), r.Principal, t.ID); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/teams", Flash{Lead: core.Visible(t.Name, core.MaxTeamName) + " was deleted.", Text: "Its tasks have nobody now. Its machines keep their owner."})
}
