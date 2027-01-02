package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Settings, Users and teams: who is in a team, which machines are theirs, and where its
// messages go.

type teamRow struct {
	Name, Href, To   string
	People, Machines int
}

func (s *Server) teamRows(r *Request, teams []core.Team) ([]teamRow, error) {
	to, err := s.allDestinations(r)
	if err != nil {
		return nil, err
	}
	var out []teamRow
	for _, t := range teams {
		row := teamRow{Name: core.Visible(t.Name, core.MaxTeamName), Href: "/settings/teams/" + t.ID, People: len(t.Members), Machines: t.Machines}
		if i := slices.IndexFunc(to, func(d core.Destination) bool { return d.ID == t.Destination }); i >= 0 {
			row.To = core.Visible(to[i].Name, 60)
		}
		out = append(out, row)
	}
	return out, nil
}

func nameOf(p core.PersonRef) string {
	if p.DisplayName != "" {
		return core.Visible(p.DisplayName, core.MaxDisplayName)
	}
	return core.Visible(p.Name, core.MaxUserName)
}

// teamPage is the data of settings-team.html.
type teamPage struct {
	Form      *Form
	Fields    map[string]Field
	New       bool
	ID, Title string
	People    []Choice
	// PeopleError stands above the people.
	PeopleError string
	Machines    int
	MachinesAt  string // the list of its machines
}

func (teamPage) Place() string { return "/settings/users" }
func (teamPage) Alone() bool   { return true }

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
		{Key: "tdest", Words: "where its messages go", Now: map[bool]string{true: "none", false: "another one"}[t.Destination == ""]}}
}

// teamForm shows one team. One without an id is new.
func (s *Server) teamForm(w http.ResponseWriter, r *Request, status int, form *Form, t core.Team) error {
	form.Name("tname", "name", "the name")
	form.Name("members", "members", "the members")
	form.Name("towner", "owners", "the owners")
	form.Name("ttags", "tags", "the tags")
	form.Name("tdest", "destination", "where its messages go")
	page := teamPage{Form: form, New: t.ID == "", ID: t.ID, Title: "Add a team", Machines: t.Machines, PeopleError: form.Error("members")}
	if !page.New {
		page.Title = core.Visible(t.Name, core.MaxTeamName)
		if len(t.Owners) <= 1 && len(t.Tags) == 0 { // one filter of the list says which they are
			page.MachinesAt = address("/machines", url.Values{"owner": {t.Name}})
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
	options := []Option{{Value: "", Text: "Nowhere"}}
	for _, d := range to {
		text := core.Visible(d.Name, 60)
		if !d.Enabled {
			text += ", switched off"
		}
		options = append(options, Option{Value: d.ID, Text: text})
	}
	page.Fields = fieldsOf(form,
		Field{ID: "tname", Label: "Name", MaxLength: core.MaxTeamName, Required: true, Autocomplete: "off"},
		Field{ID: "towner", Label: "Other names of the owner that mean this team", Hint: "With a comma between them", Autocomplete: "off"},
		Field{ID: "ttags", Label: "Tags of its machines", Hint: "For machines without an owner", Autocomplete: "off"},
		Field{ID: "tdest", Label: "Its messages go to", Type: "select", Options: options})
	return s.Render(w, r, status, "settings-team", titleOf(form, page.Title), page)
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
	return s.Done(w, r, "/settings/teams/"+t.ID, Flash{Lead: core.Visible(t.Name, core.MaxTeamName) + " was added", Text: teamSays(t)})
}

// teamSays is what a team has now, after a change of it.
func teamSays(t core.Team) string {
	switch {
	case len(t.Members) == 0:
		return "Nobody is in it yet."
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
	return s.Done(w, r, "/settings/teams/"+t.ID, Flash{Lead: "Saved", Text: teamSays(now)})
}

func (s *Server) teamDelete(w http.ResponseWriter, r *Request) error {
	t, err := s.teamOf(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.Teams.Delete(r.Context(), r.Principal, t.ID); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/users", Flash{Lead: core.Visible(t.Name, core.MaxTeamName) + " is deleted", Text: "What it had to fix has nobody now. Its machines keep their owner."})
}
