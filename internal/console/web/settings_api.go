package web

import (
	"net/http"
	"net/url"
	"slices"
	"time"

	"provaset/internal/console/core"
)

// Settings, API and screens: the tokens of programs, and the keys of screens on a wall. Each
// secret stands on one answer and nowhere else.

// apiPage is the data of settings-api.html.
type apiPage struct {
	Tokens, Screens []accessItem
	// Over are those that no longer work.
	OldTokens, OldScreens []string
}

// accessItem is a token or a screen in its list. Soon is set when it ends within two weeks.
type accessItem struct {
	ID, Name, May, Sub, Used, From, Ends string
	Gone                                 string // what ends when it is taken away
	Soon                                 bool
}

const endsSoon = 14 * 24 * time.Hour

// endOf says when something ends.
func endOf(now, t time.Time) (text string, soon bool) {
	if t.Sub(now) < endsSoon {
		return sentence(inDays(days(now, t))), true
	}
	return longDay(t), false
}

func inDays(n int) string {
	switch {
	case n <= 0:
		return "today"
	case n == 1:
		return "tomorrow"
	}
	return "in " + count(n, "day", "days")
}

func (s *Server) apiShow(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	tokens, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.APIToken], error) { return services.Tokens.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	people, err := s.allUsers(r)
	if err != nil {
		return err
	}
	var page apiPage
	for _, t := range tokens {
		name := core.Visible(t.Name, 100)
		switch {
		case !t.RevokedAt.IsZero():
			page.OldTokens = append(page.OldTokens, name+", taken away on "+longDay(t.RevokedAt))
			continue
		case !t.ExpiresAt.After(r.Now):
			page.OldTokens = append(page.OldTokens, name+", ended on "+longDay(t.ExpiresAt))
			continue
		}
		x := accessItem{ID: t.ID, Name: name, May: tokenMay(t.Roles), Gone: "Programs that use " + name + " stop at once."}
		by := core.Visible(t.UserName, core.MaxUserName)
		if i := slices.IndexFunc(people, func(u core.User) bool { return u.ID == t.UserID }); i >= 0 {
			by = nameOf(core.PersonRef{Name: people[i].Name, DisplayName: people[i].DisplayName})
		}
		x.Sub = "Made by " + by
		if !t.LastUsedAt.IsZero() {
			x.Used = sentence(moment(r.Now, t.LastUsedAt))
			if t.LastUsedFrom != "" {
				x.From = "from " + core.Visible(t.LastUsedFrom, 60)
			}
		}
		x.Ends, x.Soon = endOf(r.Now, t.ExpiresAt)
		page.Tokens = append(page.Tokens, x)
	}
	walls, err := services.Walls.List(ctx, p)
	if err != nil {
		return err
	}
	for _, t := range walls {
		name := core.Visible(t.Name, core.MaxTeamName)
		switch {
		case !t.RevokedAt.IsZero():
			page.OldScreens = append(page.OldScreens, name+", taken away on "+longDay(t.RevokedAt))
			continue
		case !t.Works(r.Now):
			page.OldScreens = append(page.OldScreens, name+", ended on "+longDay(t.ExpiresAt))
			continue
		}
		x := accessItem{ID: t.ID, Name: name, May: screenShows(t.Settings), Gone: name + " goes dark within a minute.", Sub: "Names of machines: " + map[bool]string{true: "shown", false: "hidden"}[t.Settings.Names]}
		switch {
		case t.LastUsedAt.IsZero():
		case r.Now.Sub(t.LastUsedAt) < 3*time.Minute:
			x.Used = "Now"
		default:
			x.Used = sentence(moment(r.Now, t.LastUsedAt))
		}
		if x.Used != "" && t.LastUsedFrom != "" {
			x.From = "from " + core.Visible(t.LastUsedFrom, 60)
		}
		x.Ends, x.Soon = endOf(r.Now, t.ExpiresAt)
		page.Screens = append(page.Screens, x)
	}
	page.OldTokens, page.OldScreens = page.OldTokens[:min(len(page.OldTokens), 10)], page.OldScreens[:min(len(page.OldScreens), 10)]
	return s.Render(w, r, http.StatusOK, "settings-api", "API and screens", page)
}

// tokenSays is what a token with a role may do.
var tokenSays = map[core.Role]string{core.RoleViewer: "Read", core.RoleContributor: "Read, and work on what the own teams have to fix", core.RoleOperator: "Read, and start scans", core.RoleReviewer: "Read, and review checks", core.RoleAuditor: "Read, and the audit log", core.RoleAdmin: "Everything that no password is needed for"}

func tokenMay(roles core.Roles) string {
	for _, x := range roleSays {
		if slices.Contains(roles, x.role) {
			return tokenSays[x.role]
		}
	}
	return "Nothing"
}

// secretForm is the data of settings-token.html and settings-screen.html.
type secretForm struct {
	Form   *Form
	Fields map[string]Field
	May    []Choice
	// MayError stands above the choices.
	MayError string
	Names    Choice
	More     bool
}

func (secretForm) Place() string { return "/settings/api" }
func (secretForm) Alone() bool   { return true }

// secretMade is the data of settings-secret.html: a token, or the address with the key of a
// screen. It is on this one answer and nowhere else.
type secretMade struct {
	Title, Text string
	Secret      Command
	Try         *Command
	Facts       []Pair
}

func (secretMade) Place() string { return "/settings/api" }
func (secretMade) Alone() bool   { return true }

func endField(id string) Field { return Field{ID: id, Label: "Ends", Type: "date", Required: true} }

func (s *Server) tokenNew(w http.ResponseWriter, r *Request) error {
	return s.tokenForm(w, r, http.StatusOK, NewForm(url.Values{"role": {string(core.RoleViewer)}, "ends": {isoDate(r.Now.AddDate(0, 6, 0))}}))
}

func (s *Server) tokenForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("name", "name", "the name")
	form.Name("role", "roles", "what it may do")
	form.Name("ends", "expires_at", "the end")
	page := secretForm{Form: form, MayError: form.Error("role"), Fields: fieldsOf(form, Field{ID: "name", Label: "Name", Placeholder: "Inventory export", MaxLength: 100, Required: true, Autocomplete: "off"}, endField("ends"))}
	for _, role := range core.AllRoles() { // only those that the person has
		if r.Principal.Roles.Has(role) {
			page.May = append(page.May, form.Choice("role", string(role), roleWords[role], tokenSays[role], false))
		}
	}
	return s.Render(w, r, status, "settings-token", titleOf(form, "Make a token"), page)
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No token was made."
	var problems core.Problems
	ends := form.DateEnd("ends", &problems, "expires_at")
	roles, err := core.ParseRoles(form.Values["role"])
	problems.Add(err)
	var t core.APIToken
	var text string
	if err = problems.Err(); err == nil {
		t, text, err = s.opts.Services.Tokens.Create(r.Context(), r.Principal, core.NewToken{Name: form.Get("name"), Roles: roles, ExpiresAt: ends})
	}
	if form.Refuse(taken(err, "name")) {
		return s.tokenForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	try := newCommand(`curl -H "Authorization: Bearer $TOKEN" "` + s.opts.PublicURL.Scheme + "://" + s.opts.PublicURL.Host + `/api/v1/vulnerabilities"`)
	return s.Render(w, r, http.StatusOK, "settings-secret", "Token made", secretMade{Title: "Token for " + core.Visible(t.Name, 100), Secret: newCommand(text), Try: &try, Facts: []Pair{{Name: "May", Text: tokenMay(t.Roles)}, {Name: "Ends", Text: longDay(t.ExpiresAt)}}})
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Tokens.Revoke(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/api", Flash{Lead: "The token is taken away", Text: "It stopped working at once."})
}

// ---------- screens on a wall ----------

func screenShows(x core.WallSettings) string {
	switch {
	case x.Tag != "":
		return "Tag " + core.Visible(x.Tag, 60)
	case x.Owner != "":
		return "Owner " + core.Visible(x.Owner, 60)
	}
	return "Everything"
}

func (s *Server) screenNew(w http.ResponseWriter, r *Request) error {
	return s.screenForm(w, r, http.StatusOK, NewForm(url.Values{"ends": {isoDate(r.Now.AddDate(0, 6, 0))}}))
}

func (s *Server) screenForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("name", "name", "the name")
	form.Name("owner", "owner", "the owner")
	form.Name("tag", "tags", "the tag")
	form.Name("ends", "days", "the end")
	owners, err := s.ownerNames(r.Context(), r)
	if err != nil {
		return err
	}
	options := []Option{{Text: "Everything"}}
	for _, o := range owners {
		options = append(options, Option{Value: o, Text: "Owner " + core.Visible(o, 60)})
	}
	page := secretForm{Form: form, More: form.Has("tag") || form.Error("tag") != "", Names: form.Choice("names", "1", "Show the names of machines", "", false), Fields: fieldsOf(form,
		Field{ID: "name", Label: "Name", Placeholder: "Office, second floor", MaxLength: core.MaxTeamName, Required: true, Autocomplete: "off"}, Field{ID: "owner", Label: "Shows", Type: "select", Options: options},
		Field{ID: "tag", Label: "Only machines with the tag", MaxLength: core.MaxTagLength, Autocomplete: "off"}, endField("ends"))}
	return s.Render(w, r, status, "settings-screen", titleOf(form, "Add a screen"), page)
}

func (s *Server) screenCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No screen was added."
	var problems core.Problems
	ends := form.Date("ends", &problems, "days")
	var x core.Wall
	var key string
	if err = problems.Err(); err == nil {
		x, key, err = s.opts.Services.Walls.Create(r.Context(), r.Principal, core.WallInput{Name: form.Get("name"), Days: days(r.Now, ends), Settings: core.WallSettings{Tag: form.Get("tag"), Owner: form.Get("owner"), Names: form.Has("names")}})
	}
	if form.Refuse(err) {
		return s.screenForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-secret", "Screen added", secretMade{Title: core.Visible(x.Name, core.MaxTeamName), Text: "Open this address once in the browser of the screen.",
		Secret: newCommand(s.opts.PublicURL.Scheme + "://" + s.opts.PublicURL.Host + "/wall/open?key=" + url.QueryEscape(key)), Facts: []Pair{{Name: "Shows", Text: screenShows(x.Settings)}, {Name: "Ends", Text: longDay(x.ExpiresAt)}}})
}

func (s *Server) screenRevoke(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Walls.Revoke(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/api", Flash{Lead: "The screen is taken away", Text: "It goes dark within a minute."})
}
