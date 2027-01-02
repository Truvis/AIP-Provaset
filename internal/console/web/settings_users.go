package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Settings, Users and teams: who can sign in, and what each may do.

// usersPage is the data of settings-users.html.
type usersPage struct {
	Users  []userRow
	Foot   PageOf
	Teams  []teamRow
	NTeams int
	// Without are people with many rights and no one-time code.
	Without string
}

type userRow struct{ Href, Name, Login, Team, Role, Last, State string }

const usersOnPage = 25

// roleSays are the roles in the order of a form, with what each may do.
var roleSays = []struct {
	role core.Role
	text string
}{
	{core.RoleAdmin, "Everything but the review of checks"},
	{core.RoleOperator, "Scans, machines and vulnerabilities"},
	{core.RoleContributor, "Status and comments for the own team"},
	{core.RoleReviewer, "Reads everything, approves checks"},
	{core.RoleAuditor, "Reads everything, and the audit log"},
	{core.RoleViewer, "Reads everything"},
}

// roleNames are the roles of somebody, as people call them. What another one includes is
// left out.
func roleNames(roles core.Roles) string {
	var names []string
	for _, x := range roleSays {
		if slices.Contains(roles, x.role) && !slices.ContainsFunc(roles, func(o core.Role) bool { return o != x.role && core.Roles{o}.Has(x.role) }) {
			names = append(names, roleWords[x.role])
		}
	}
	return cmp.Or(strings.Join(names, ", "), "None")
}

// stateOfUser is a word for somebody who cannot sign in as usual, "" for everybody else.
func stateOfUser(u core.User) string {
	switch {
	case u.Disabled:
		return "Disabled"
	case u.MustChangePassword:
		return "Password to choose"
	}
	return ""
}

func (s *Server) userList(w http.ResponseWriter, r *Request) error {
	ctx, p := r.Context(), r.Principal
	all, err := s.allUsers(r)
	if err != nil {
		return err
	}
	teams, err := s.opts.Services.Teams.List(ctx, p)
	if err != nil {
		return err
	}
	of := map[string][]string{}
	for _, t := range teams {
		for _, m := range t.Members {
			of[m.ID] = append(of[m.ID], core.Visible(t.Name, core.MaxTeamName))
		}
	}
	at := pageNumber(r.URL.Query())
	from := min((at-1)*usersOnPage, len(all))
	page := usersPage{NTeams: len(teams)}
	for _, u := range all[from:min(from+usersOnPage, len(all))] {
		x := userRow{Href: "/settings/users/" + u.ID, Name: core.Visible(cmp.Or(u.DisplayName, u.Name), core.MaxDisplayName), Login: core.Visible(u.Name, core.MaxUserName), Team: someNames(of[u.ID], 2), Role: roleNames(u.Roles), State: stateOfUser(u)}
		if !u.LastLoginAt.IsZero() {
			x.Last = sentence(moment(r.Now, u.LastLoginAt))
		}
		page.Users = append(page.Users, x)
	}
	page.Foot = listQuery{path: "/settings/users", q: r.URL.Query()}.pageOf(at, usersOnPage, len(page.Users), len(all))
	var without []string
	for _, u := range all {
		if !u.Disabled && !u.TOTPEnabled && u.Roles.Has(core.RoleOperator) {
			without = append(without, core.Visible(cmp.Or(u.DisplayName, u.Name), 60))
		}
	}
	if len(without) > 0 {
		page.Without = andMore(without, 3)
	}
	if page.Teams, err = s.teamRows(r, teams); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "settings-users", "Users and teams", page)
}

// roleChoices are the boxes of a form with the roles. Somebody can have several: the review
// is never a part of another one.
func roleChoices(form *Form) []Choice {
	var out []Choice
	for _, x := range roleSays {
		c := form.Choice("role", string(x.role), roleWords[x.role], x.text, false)
		c.Many = true
		out = append(out, c)
	}
	return out
}

// userNewPage is the data of settings-user-new.html.
type userNewPage struct {
	Form   *Form
	Fields map[string]Field
	Roles  []Choice
	// RolesError stands above the roles.
	RolesError string
	// Teams are those that the person can join at once.
	Teams []Choice
}

func (userNewPage) Place() string { return "/settings/users" }
func (userNewPage) Alone() bool   { return true }

func (s *Server) userNew(w http.ResponseWriter, r *Request) error {
	return s.userNewForm(w, r, http.StatusOK, NewForm(url.Values{"role": {string(core.RoleViewer)}}))
}

func (s *Server) userNewForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("dn", "display_name", "the name")
	form.Name("name", "name", "the name for the login")
	form.Name("roles", "roles", "the roles")
	teams, err := s.opts.Services.Teams.List(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	var options []Option
	for _, t := range teams {
		options = append(options, Option{Value: t.ID, Text: core.Visible(t.Name, core.MaxTeamName)})
	}
	return s.Render(w, r, status, "settings-user-new", titleOf(form, "Add a person"), userNewPage{Form: form, Roles: roleChoices(form), RolesError: form.Error("roles"), Teams: boxes(form, "team", options), Fields: fieldsOf(form,
		Field{ID: "dn", Label: "Name", Placeholder: "D. Park", MaxLength: core.MaxDisplayName, Required: true, Autocomplete: "off"},
		Field{ID: "name", Label: "Name for the login", Placeholder: "d.park", Hint: "It cannot be changed later", MaxLength: core.MaxUserName, Plain: true, Required: true, Autocomplete: "off"})})
}

// oncePage is the data of settings-user-password.html: a one-time password, on this one
// answer and nowhere else.
type oncePage struct {
	ID, Title, Login, Until string
	Password                Command
	// Missed is a sentence about a team that could not be changed.
	Missed string
}

func (oncePage) Place() string { return "/settings/users" }
func (oncePage) Alone() bool   { return true }

func (s *Server) userCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "Nobody was added."
	roles, err := core.ParseRoles(form.Values["role"])
	var u core.User
	var password string
	if err == nil {
		u, password, err = s.opts.Services.Users.Create(r.Context(), r.Principal, core.NewUser{Name: form.Get("name"), DisplayName: form.Get("dn"), Roles: roles})
	}
	if form.Refuse(taken(err, "name")) {
		return s.userNewForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	return s.showPassword(w, r, u, password, core.Visible(u.DisplayName, core.MaxDisplayName)+" was added", s.joinTeams(r, u, form.Values["team"]))
}

// joinTeams takes a new person into teams. The account is there already, so what does not
// work is said and stops nothing.
func (s *Server) joinTeams(r *Request, u core.User, ids []string) (missed string) {
	var out []string
	for _, id := range ids {
		t, err := s.opts.Services.Teams.Get(r.Context(), r.Principal, id)
		if err != nil {
			out = append(out, "a team that is gone")
			continue
		}
		members := []string{u.ID}
		for _, p := range t.Members {
			members = append(members, p.ID)
		}
		if _, err := s.opts.Services.Teams.Update(r.Context(), r.Principal, t.ID, core.TeamInput{Name: t.Name, Members: members, Owners: t.Owners, Tags: t.Tags, Destination: t.Destination}); err != nil {
			s.log.Error("a new user was not taken into a team", "request", r.ID, "team", t.ID, "error", err)
			out = append(out, core.Visible(t.Name, core.MaxTeamName))
		}
	}
	if len(out) > 0 {
		return "Not taken into " + joinWords(out) + ". Do that on the page of the team."
	}
	return ""
}

func (s *Server) showPassword(w http.ResponseWriter, r *Request, u core.User, password, title, missed string) error {
	return s.Render(w, r, http.StatusOK, "settings-user-password", title, oncePage{ID: u.ID, Title: title, Login: core.Visible(u.Name, core.MaxUserName), Password: newCommand(password), Until: momentUTC(r.Now, r.Now.Add(core.OneTimePasswordLife)), Missed: missed})
}

// userPage is the data of settings-user.html.
type userPage struct {
	Form     *Form
	Fields   map[string]Field
	ID, Name string
	State    string
	Facts    []Pair
	Roles    []Choice
	// RolesError stands above the roles.
	RolesError string
	Sessions   []sessionRow
	Code       string // "On, 8 recovery codes left"
	CodeOn     bool
	Self, Off  bool
	// Stop is set when the last admin would have gone.
	Stop, StopText string
	Audit          string // what the person did
}

func (userPage) Place() string { return "/settings/users" }
func (userPage) Alone() bool   { return true }

func (s *Server) userPage(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	u, err := s.opts.Services.Users.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return s.userForm(w, r, http.StatusOK, userFormOf(u), u, nil)
}

func userFormOf(u core.User) *Form {
	v := url.Values{"dn": {u.DisplayName}}
	for _, role := range u.Roles {
		v.Add("role", string(role))
	}
	return NewForm(v).Stored(v, userShared)
}

var userShared = []Shared{{Key: "dn", Words: "the name"}, {Key: "role", ID: "roles", Words: "the roles", Box: true}}

// userForm shows one user. refusal is why the last action was not possible.
func (s *Server) userForm(w http.ResponseWriter, r *Request, status int, form *Form, u core.User, refusal *core.Error) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	form.Name("dn", "display_name", "the name")
	form.Name("roles", "roles", "the roles")
	name := core.Visible(cmp.Or(u.DisplayName, u.Name), core.MaxDisplayName)
	page := userPage{Form: form, ID: u.ID, Name: name, State: stateOfUser(u), Roles: roleChoices(form), RolesError: form.Error("roles"), Self: u.ID == p.UserID, Off: u.Disabled, CodeOn: u.TOTPEnabled, Code: "Off",
		Fields: fieldsOf(form, Field{ID: "dn", Label: "Name", MaxLength: core.MaxDisplayName, Required: true, Autocomplete: "off"})}
	if u.TOTPEnabled {
		page.Code = "On, " + plural(u.RecoveryCodesLeft, "1 recovery code left", "%s recovery codes left")
	}
	if refusal != nil {
		page.Stop, page.StopText, _ = cutSentence(refusal.Message)
	}
	open, err := services.Users.Sessions(ctx, p, u.ID)
	if err != nil {
		return err
	}
	page.Sessions = sessionRows(r.Now, open)
	page.Facts = []Pair{{Name: "Name for the login", Text: core.Visible(u.Name, core.MaxUserName), Mono: true}, {Name: "Added", Text: longDay(u.CreatedAt)}}
	last := Pair{Name: "Last login", Text: "Never", None: true}
	if !u.LastLoginAt.IsZero() {
		last = Pair{Name: "Last login", Text: sentence(momentUTC(r.Now, u.LastLoginAt))}
	}
	page.Facts = append(page.Facts, last)
	teams, err := services.Teams.List(ctx, p)
	if err != nil {
		return err
	}
	for _, t := range teams {
		if slices.ContainsFunc(t.Members, func(m core.PersonRef) bool { return m.ID == u.ID }) {
			page.Facts = append(page.Facts, Pair{Name: "Team", Text: core.Visible(t.Name, core.MaxTeamName), Href: "/settings/teams/" + t.ID})
		}
	}
	tokens, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.APIToken], error) { return services.Tokens.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	var names []string
	for _, t := range tokens {
		if t.UserID == u.ID && t.RevokedAt.IsZero() && t.ExpiresAt.After(r.Now) {
			names = append(names, core.Visible(t.Name, 100))
		}
	}
	if len(names) > 0 {
		page.Facts = append(page.Facts, Pair{Name: "Tokens", Text: someNames(names, 6), Href: "/settings/api"})
	}
	page.Audit = address("/settings/audit", url.Values{"who": {u.Name}, "when": {"any"}})
	return s.Render(w, r, status, "settings-user", titleOf(form, name), page)
}

// userChange is the form of one user: name and roles, or the account on or off.
func (s *Server) userChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	var in core.UserChange
	say := Flash{Lead: "Saved"}
	switch form.Get("do") {
	case "disable", "enable":
		off := form.Is("do", "disable")
		in.Disabled = &off
		say = map[bool]Flash{true: {Lead: "The account is disabled", Text: "The person is signed out everywhere."}, false: {Lead: "The account works again"}}[off]
	default:
		id, err := r.PathID()
		if err != nil {
			return err
		}
		u, err := s.opts.Services.Users.Get(r.Context(), r.Principal, id)
		if err != nil {
			return err
		}
		if !form.Rebase(userFormOf(u).Values, userShared, map[string]string{"role": roleNames(u.Roles)}) {
			return s.userForm(w, r, http.StatusConflict, form, u, nil)
		}
		name := form.Get("dn")
		roles, err := core.ParseRoles(form.Values["role"])
		if err != nil {
			return err
		}
		in.DisplayName, in.Roles = &name, &roles
	}
	return s.onUser(w, r, form, func(u core.User) error {
		_, err := s.opts.Services.Users.Update(r.Context(), r.Principal, u.ID, in)
		return err
	}, func(u core.User) error {
		return s.Done(w, r, "/settings/users/"+u.ID, say)
	})
}

// onUser does something with the user of the address and shows the page again
// when it was refused.
func (s *Server) onUser(w http.ResponseWriter, r *Request, form *Form, do, done func(core.User) error) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	u, err := s.opts.Services.Users.Get(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	err = do(u)
	e := core.AsError(err)
	switch {
	case err == nil:
		return done(u)
	case form != nil && len(form.Values["dn"]) > 0 && form.Refuse(err):
		return s.userForm(w, r, http.StatusBadRequest, form, u, nil)
	case e.Code == core.CodeConflict || e.Code == core.CodeInvalid:
		return s.userForm(w, r, status(e.Code), userFormOf(u), u, e)
	}
	return err
}

func (s *Server) userResetPassword(w http.ResponseWriter, r *Request) error {
	password := ""
	return s.onUser(w, r, nil, func(u core.User) (err error) {
		password, err = s.opts.Services.Users.ResetPassword(r.Context(), r.Principal, u.ID)
		return err
	}, func(u core.User) error {
		return s.showPassword(w, r, u, password, "New password for "+core.Visible(u.DisplayName, core.MaxDisplayName), "")
	})
}

func (s *Server) userResetCode(w http.ResponseWriter, r *Request) error {
	return s.onUser(w, r, nil, func(u core.User) error {
		return s.opts.Services.Users.ResetTOTP(r.Context(), r.Principal, u.ID)
	}, func(u core.User) error {
		return s.Done(w, r, "/settings/users/"+u.ID, Flash{Lead: "The one-time code of " + u.DisplayName + " is off"})
	})
}

func (s *Server) userEndSessions(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	session := form.Get("session")
	if session == "" && !form.Is("do", "all") {
		return core.Invalidf("session", "Say which session has to end.")
	}
	return s.onUser(w, r, nil, func(u core.User) error {
		return s.opts.Services.Users.EndSessions(r.Context(), r.Principal, u.ID, session)
	}, func(u core.User) error {
		return s.Done(w, r, "/settings/users/"+u.ID, Flash{Lead: map[bool]string{true: "Signed out everywhere", false: "Signed out there"}[session == ""]})
	})
}

func (s *Server) userDelete(w http.ResponseWriter, r *Request) error {
	return s.onUser(w, r, nil, func(u core.User) error {
		return s.opts.Services.Users.Delete(r.Context(), r.Principal, u.ID)
	}, func(u core.User) error {
		return s.Done(w, r, "/settings/users", Flash{Lead: "The account of " + u.DisplayName + " is deleted", Text: "The name stays in the history and in the audit log."})
	})
}
