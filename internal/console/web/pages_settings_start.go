package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Settings: all their pages in groups, each with what it says today.

// settingsPage is the data of pages/settings.html.
type settingsPage struct {
	// Failing is about destinations that do not accept messages, nil without
	// any. Only an admin can change that, so only an admin reads it.
	Failing *Note
	Groups  []settingsGroup
	// Less is set for somebody who does not see all of them.
	Less bool
}

type settingsGroup struct {
	Text string
	Rows []Line
}

// settingFact says in a few words what stands behind an entry. "" leaves the
// words that the entry has without it.
type settingFact struct {
	usual string
	read  func(s *Server, r *Request, page *settingsPage) (string, error)
}

// settingFacts are by the address of the entry.
var settingFacts = map[string]settingFact{
	"/account":                {usual: "Password, one-time code, where you are signed in"},
	"/account/appearance":     {usual: "Colours, light or dark, density, your start page"},
	"/settings/users":         {"Who can sign in, and with which role", factUsers},
	"/settings/teams":         {"Members, machines and a destination", factTeams},
	"/settings/tokens":        {"Programs that use the API", factTokens},
	"/settings/due-dates":     {"How long a finding may stay open", factDueDates},
	"/settings/notifications": {"Mail and webhooks, and what they get", factDestinations},
	"/settings/reports":       {usual: "Domains that may get a file"},
	"/settings/content":       {"What Provaset knows about flaws", factContent},
	"/settings/attacks":       {usual: "Where the answers about attacks come from"},
	"/own-reports":            {"Links to reports of your team", factOwnReports},
	"/settings/appearance":    {"Colours for everybody who has not chosen", factLook},
	"/settings/walls":         {"A board without navigation, for a room", factWalls},
	"/settings/audit":         {usual: "Who did what, from where"},
	"/settings/about":         {usual: "Version " + brand.Version},
	"/settings/log":           {usual: "What the console itself has to say"},
}

func factUsers(s *Server, r *Request, _ *settingsPage) (string, error) {
	list, err := s.allUsers(r)
	admins := 0
	for _, u := range list {
		if u.Roles.Has(core.RoleAdmin) {
			admins++
		}
	}
	return count(len(list), "person", "people") + ", " + count(admins, "admin", "admins"), err
}

func factTeams(s *Server, r *Request, _ *settingsPage) (string, error) {
	list, err := s.opts.Services.Teams.List(r.Context(), r.Principal)
	if len(list) == 0 {
		return "No team yet", err
	}
	return count(len(list), "team", "teams") + " with members, machines and a destination", err
}

func factTokens(s *Server, r *Request, _ *settingsPage) (string, error) {
	list, err := everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.APIToken], error) {
		return s.opts.Services.Tokens.List(r.Context(), r.Principal, pg)
	})
	n := 0
	for _, t := range list {
		if t.RevokedAt.IsZero() && r.Now.Before(t.ExpiresAt) {
			n++
		}
	}
	switch n {
	case 0:
		return "No program uses the API", err
	case 1:
		return "1 program can use the API", err
	}
	return num(n) + " programs can use the API", err
}

func factDueDates(s *Server, r *Request, _ *settingsPage) (string, error) {
	x, err := s.opts.Services.Targets.Current(r.Context(), r.Principal)
	if errors.Is(err, core.ErrNotFound) || err == nil && x.Off {
		return "Off. No finding has a due date", nil
	}
	if err != nil {
		return "", err
	}
	values, _ := dueValues(x.Rules)
	low, high := 0, 0
	for row := 1; row < len(dueRules); row++ {
		if d, err := strconv.Atoi(values.Get(dueID(row, 0))); err == nil {
			if low == 0 || d < low {
				low = d
			}
			high = max(high, d)
		}
	}
	text := ""
	if v := values.Get(dueID(0, 0)); v != "" {
		text = v + " days when attackers use a flaw"
	}
	if high > 0 {
		if text != "" {
			text += ", "
		}
		if text += num(low); low != high {
			text += " to " + num(high)
		}
		if values.Get(dueID(0, 0)) == "" {
			text += " days"
		}
		text += " by priority"
	}
	return cmp.Or(text, "Version "+strconv.FormatInt(x.Version, 10)+" is in force"), nil
}

func factDestinations(s *Server, r *Request, page *settingsPage) (string, error) {
	list, err := s.allDestinations(r)
	if err != nil || len(list) == 0 {
		return "Nobody gets a message", err
	}
	var failing []string
	for _, d := range list {
		if !d.Enabled {
			continue
		}
		sent, err := s.deliveriesOf(r, d.ID, r.Now.AddDate(0, 0, weekAgo))
		if err != nil {
			return "", err
		}
		h := healthOf(sent)
		if h.Failing.IsZero() {
			continue
		}
		if failing = append(failing, d.ID); page.Failing == nil {
			page.Failing = &Note{Icon: "alert", Text: core.Visible(d.Name, 60) + " does not accept messages since " + moment(r.Now, h.Failing) + " UTC.", Href: "/settings/notifications/" + d.ID, Link: "Look at it"}
			if h.Waiting > 0 {
				page.Failing.Text += " " + sentence(inWords(h.Waiting)) + map[bool]string{true: " message waits.", false: " messages wait."}[h.Waiting == 1]
			}
		}
	}
	text := count(len(list), "destination", "destinations")
	switch n := len(failing); {
	case n > 1:
		page.Failing.Text = sentence(inWords(n)) + " destinations do not accept messages now."
		page.Failing.Href = "/settings/notifications"
		text += ", " + inWords(n) + " do not accept messages"
	case n == 1:
		text += ", one does not accept messages"
	}
	return text, nil
}

func factContent(s *Server, r *Request, _ *settingsPage) (string, error) {
	x, err := s.opts.Services.Content.Status(r.Context(), r.Principal)
	if err != nil || !x.Active {
		return "No content yet", err
	}
	return "Content " + strconv.FormatInt(x.Info.ContentVersion, 10) + ", " + age(r.Now, x.Info.GeneratedAt) + " old", nil
}

func factOwnReports(s *Server, r *Request, _ *settingsPage) (string, error) {
	x, err := s.opts.Services.OwnReports.List(r.Context(), r.Principal, core.OwnReportFilter{}, core.Page{Limit: core.MaxPageSize})
	switch n := len(x.Items); {
	case n == 0:
		return "No link to a report of your team yet", err
	case x.Next != "":
		return "More than " + num(n) + " links to reports of your team", err
	default:
		return count(n, "link", "links") + " to reports of your team", err
	}
}

func factLook(s *Server, r *Request, _ *settingsPage) (string, error) {
	x, err := s.opts.Services.Appearances.Organisation(r.Context(), r.Principal)
	if err != nil {
		return "", err
	}
	l := Look{Name: x.Name}
	text := l.PaletteName(cmp.Or(x.Palette, core.PaletteHarbour)) + " for everybody"
	if x.Fixed {
		return text, nil
	}
	return text + ", people may choose", nil
}

func factWalls(s *Server, r *Request, _ *settingsPage) (string, error) {
	list, err := s.opts.Services.Walls.List(r.Context(), r.Principal)
	n := len(slices.DeleteFunc(list, func(w core.Wall) bool { return !w.Works(r.Now) }))
	if n == 0 {
		return "No screen", err
	}
	return count(n, "screen", "screens"), err
}

func (s *Server) settingsStart(w http.ResponseWriter, r *Request) error {
	page := settingsPage{Less: !r.Principal.Roles.Has(core.RoleAdmin)}
	for _, g := range settings {
		group := settingsGroup{Text: g.Text}
		for _, e := range g.Pages {
			if !s.mayOpen(r.Principal, e.Href) {
				continue
			}
			fact := settingFacts[e.Href]
			row := Line{Icon: e.Icon, Tone: "a", Text: e.Text, Href: e.Href, Sub: fact.usual}
			if fact.read != nil {
				// What cannot be read costs the page no more than these words.
				text, err := fact.read(s, r, &page)
				if err != nil && !errors.Is(err, core.ErrNotImplemented) {
					s.log.Error("a line of the settings could not be read", "request", r.ID, "page", e.Href, "error", err)
				}
				if err == nil && text != "" {
					row.Sub = text
				}
			}
			group.Rows = append(group.Rows, row)
		}
		if len(group.Rows) > 0 {
			page.Groups = append(page.Groups, group)
		}
	}
	return s.Render(w, r, http.StatusOK, "settings", "Settings", page)
}

// boxes are the choices of a list of boxes, one for each option.
func boxes(form *Form, name string, options []Option) []Choice {
	var out []Choice
	for _, o := range options {
		c := form.Choice(name, o.Value, o.Text, "", false)
		c.Many = true
		out = append(out, c)
	}
	return out
}
