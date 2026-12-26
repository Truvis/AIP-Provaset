package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Settings, Users and Settings, API tokens.

// everyPage reads a list to its end, at most so many rows. It is for lists
// that are short by their nature: users, tokens, templates, destinations.
func everyPage[T any](ctx context.Context, most int, f func(core.Page) (core.List[T], error)) ([]T, error) {
	var out []T
	page := core.Page{Limit: core.MaxPageSize}
	for {
		list, err := f(page)
		if err != nil {
			return nil, err
		}
		out = append(out, list.Items...)
		if page.Cursor = list.Next; list.Next == "" || len(out) >= most || ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
}

// shortList is the most rows of a list that a page reads as a whole.
const shortList = 1000

// place writes where something stands in its list, and who its neighbours
// are.
func (b *Bar) place(ids []string, id, path string) {
	i := slices.Index(ids, id)
	if i < 0 {
		return
	}
	b.Position = num(i+1) + " of " + num(len(ids))
	if i > 0 {
		b.Previous = path + ids[i-1]
	}
	if i+1 < len(ids) {
		b.Next = path + ids[i+1]
	}
}

// ---------- users ----------

// usersPage is the data of pages/users.html.
type usersPage struct {
	Lead  string
	Users []userRow
	Pager Pager
	Codes string
	Roles []Pair
}

type userRow struct {
	core.User
	Href  string
	Roles string
	// Sessions is the number of places where the person is signed in.
	Sessions int
	State    Mark
}

// roleSays are the roles in the order of a form, with what each may do.
var roleSays = []struct {
	role core.Role
	text string
}{
	{core.RoleViewer, "Reads everything but settings and the commands of a scan. Pins, watches, asks a team for a date"},
	{core.RoleContributor, "Also works on tasks and comments of the own teams. No scans, no settings"},
	{core.RoleOperator, "Also adds machines, scans, makes reports, accepts risks"},
	{core.RoleAuditor, "Reads everything and the audit log. Changes nothing"},
	{core.RoleReviewer, "Reads detections before release and approves them"},
	{core.RoleAdmin, "All of an operator, and users, keys, changed host keys, destinations, the audit log. Not the review"},
}

// stateOfUser is a word for the list. Attend is for somebody who cannot sign in
// as usual.
func stateOfUser(u core.User) Mark {
	switch {
	case u.Disabled:
		return Mark{Text: "Disabled", Kind: "attend"}
	case u.MustChangePassword:
		return Mark{Text: "Has to choose a password", Kind: "attend"}
	case u.LastLoginAt.IsZero():
		return Mark{Text: "Has not signed in yet"}
	}
	return Mark{Text: "Active"}
}

func (s *Server) userList(w http.ResponseWriter, r *Request) error {
	ctx, p, users := r.Context(), r.Principal, s.opts.Services.Users
	all, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.User], error) { return users.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	list, err := users.List(ctx, p, r.Page())
	if err != nil {
		return err
	}
	page := usersPage{Pager: newPager(r, len(list.Items), list.Next, count(len(all), "user", "users"))}
	for _, x := range roleSays {
		page.Roles = append(page.Roles, Pair{Name: sentence(string(x.role)), Text: x.text})
	}
	for _, u := range list.Items {
		row := userRow{User: u, Href: "/settings/users/" + u.ID, Roles: roleNames(u.Roles), State: stateOfUser(u)}
		if !u.Disabled {
			open, err := users.Sessions(ctx, p, u.ID)
			if err != nil {
				return err
			}
			row.Sessions = len(open)
		}
		page.Users = append(page.Users, row)
	}
	can, admins, off, codes := 0, 0, 0, 0
	var without []string
	for _, u := range all {
		if u.Roles.Has(core.RoleAdmin) {
			admins++
			if u.Disabled {
				off++
			}
		}
		if u.Disabled {
			continue
		}
		can++
		if u.TOTPEnabled {
			codes++
		} else if u.Roles.HasAny(core.RoleOperator, core.RoleAdmin) {
			without = append(without, core.Visible(u.DisplayName, 60))
		}
	}
	page.Lead = count(len(all), "person", "people") + ", " + num(can) + " can sign in. " + sentence(map[bool]string{true: "one", false: inWords(admins)}[admins == 1]) + " of them " + map[bool]string{true: "is an admin", false: "are admins"}[admins == 1]
	if off > 0 {
		page.Lead += ", " + map[bool]string{true: "one of these is", false: inWords(off) + " of these are"}[off == 1] + " disabled"
	}
	page.Lead += "."
	page.Codes = num(codes) + " of " + count(can, "person", "people") + " who can sign in " + map[bool]string{true: "protects", false: "protect"}[codes == 1] + " it with a one-time code."
	switch {
	case s.opts.RequireTOTP:
		page.Codes += " This console requires it for admins and operators."
	case len(without) > 0:
		page.Codes += " The configuration can require it for admins and operators. " + andMore(without, 3) + " would then be asked to set it up at the next sign-in."
	}
	return s.Render(w, r, http.StatusOK, "users", "Users", page)
}

// andMore writes names in a sentence: "A, B and 3 more".
func andMore(names []string, most int) string {
	if len(names) > most {
		return strings.Join(names[:most], ", ") + " and " + num(len(names)-most) + " more"
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// roleChoices are the boxes of a form with the roles.
func roleChoices(form *Form) []Choice {
	var out []Choice
	for _, x := range roleSays {
		c := form.Choice("role", string(x.role), sentence(string(x.role)), x.text, false)
		c.Many = true
		out = append(out, c)
	}
	return out
}

// userFormPage is the data of pages/user-new.html.
type userFormPage struct {
	Form   *Form
	Fields map[string]Field
	Roles  []Choice
	// RolesError stands above the roles.
	RolesError string
	// Teams are the teams that the person can join at once.
	Teams []Choice
}

func (s *Server) userNew(w http.ResponseWriter, r *Request) error {
	return s.userNewForm(w, r, http.StatusOK, NewForm(url.Values{"role": {string(core.RoleViewer)}}))
}

const reportName = "Name in reports and in the history"

func (s *Server) userNewForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("name", "name", "the sign-in name")
	form.Name("dn", "display_name", "the name in reports")
	form.Name("roles", "roles", "the roles")
	teams, err := s.opts.Services.Teams.List(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	var options []Option
	for _, t := range teams {
		options = append(options, Option{Value: t.ID, Text: core.Visible(t.Name, core.MaxTeamName)})
	}
	return s.Render(w, r, status, "user-new", titleOf(form, "Add a user"), userFormPage{Form: form, Roles: roleChoices(form), RolesError: form.Error("roles"), Teams: boxes(form, "team", options), Fields: fieldsOf(form,
		Field{ID: "name", Label: "Sign-in name", Hint: "Letters, digits and . _ - @. It cannot be changed later.", MaxLength: core.MaxUserName, Plain: true, Required: true, Autocomplete: "off"},
		Field{ID: "dn", Label: "Name in reports", Hint: "Shown in the history and in reports, for example D. Park.", MaxLength: core.MaxDisplayName, Required: true, Autocomplete: "off"})})
}

// oncePage is the data of pages/user-password.html: a one-time password, on
// this one answer and nowhere else.
type oncePage struct {
	Title    string
	User     core.User
	Roles    string
	Password Command
	Until    time.Time
	New      bool
	// Teams are those that the person is in now, Missed a sentence about a team
	// that could not be changed.
	Teams, Missed string
}

func (oncePage) Place() string { return "/settings/users" }

func (s *Server) userCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No user was added."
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
	teams, missed := s.joinTeams(r, u, form.Values["team"])
	return s.showPassword(w, r, u, password, true, teams, missed)
}

// joinTeams takes a new person into teams. The account is there already, so what
// does not work is said and stops nothing.
func (s *Server) joinTeams(r *Request, u core.User, ids []string) (joined, missed string) {
	var in, out []string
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
		name := core.Visible(t.Name, core.MaxTeamName)
		if _, err := s.opts.Services.Teams.Update(r.Context(), r.Principal, t.ID, core.TeamInput{Name: t.Name, Members: members, Owners: t.Owners, Tags: t.Tags, Destination: t.Destination}); err != nil {
			s.log.Error("a new user was not taken into a team", "request", r.ID, "team", t.ID, "error", err)
			out = append(out, name)
			continue
		}
		in = append(in, name)
	}
	if len(out) > 0 {
		missed = "The person was not taken into " + joinWords(out) + ". Do that on the page of the team."
	}
	return joinWords(in), missed
}

// taken turns a conflict into a problem of the field that has the conflict: a
// name that somebody else has.
func taken(err error, field string) error {
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict {
		return core.Invalidf(cmp.Or(e.Field, field), "%s", e.Message)
	}
	return err
}

func (s *Server) showPassword(w http.ResponseWriter, r *Request, u core.User, password string, isNew bool, teams, missed string) error {
	name := core.Visible(u.DisplayName, core.MaxDisplayName)
	page := oncePage{Title: name + " was added", Teams: teams, Missed: missed, User: u, Roles: roleNames(u.Roles), Password: newCommand(password), Until: r.Now.Add(core.OneTimePasswordLife), New: isNew}
	title := "User added"
	if !isNew {
		page.Title, title = name+" has a new password", "One-time password"
	}
	return s.Render(w, r, http.StatusOK, "user-password", title, page)
}

// userPage is the data of pages/user.html.
type userPage struct {
	Form     *Form
	Fields   map[string]Field
	Bar      Bar
	User     core.User
	RoleText string
	Roles    []Choice
	Sessions []sessionRow
	Limits   string
	Lately   []whenRow
	Tokens   string
	Self     bool
	// Stop is set when the last admin would have gone.
	Stop, StopText string
	// Sub is the line below the name.
	Sub string
}

// whenRow is an entry of the time line with the day in front of each.
type whenRow struct{ When, Icon, Tone, Text, Sub, Href string }

// actionIcon is the sign of something that a person did, by the first word of
// its name in the audit log.
func actionIcon(a core.Action) string {
	kind, what, _ := strings.Cut(string(a), ".")
	switch {
	case strings.Contains(what, "export"):
		return "download"
	case kind == "scan" || kind == "schedule":
		return "scans"
	}
	icon := map[string]string{"user": "user", "auth": "lock", "session": "lock", "totp": "lock", "credential": "key", "host_key": "key", "token": "code", "machine": "machines", "report": "reports", "finding": "findings", "exception": "findings", "team": "team", "task": "work",
		"comment": "work", "content": "detections", "review": "detections", "destination": "inbox"}[kind]
	return cmp.Or(icon, "audit")
}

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

var userShared = []Shared{{Key: "dn", Words: "the name in reports"}, {Key: "role", ID: "roles", Words: "the roles", Box: true}}

// userForm shows one user. refusal is why the last action was not possible.
func (s *Server) userForm(w http.ResponseWriter, r *Request, status int, form *Form, u core.User, refusal *core.Error) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	form.Name("dn", "display_name", "the name in reports")
	form.Name("roles", "roles", "the roles")
	page := userPage{Form: form, User: u, RoleText: roleNames(u.Roles), Roles: roleChoices(form), Limits: s.sessionLimits(), Self: u.ID == p.UserID,
		Bar:    Bar{Back: "/settings/users", BackText: "Users", What: "user", Here: core.Visible(u.DisplayName, core.MaxDisplayName)},
		Fields: fieldsOf(form, Field{ID: "dn", Label: reportName, InputClass: "mid2", Hint: "The sign-in name is never printed in a report.", MaxLength: core.MaxDisplayName, Required: true, Autocomplete: "off"})}
	if refusal != nil {
		page.Stop, page.StopText, _ = cutSentence(refusal.Message)
	}
	all, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.User], error) { return services.Users.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	var ids []string
	for _, x := range all {
		ids = append(ids, x.ID)
	}
	page.Bar.place(ids, u.ID, "/settings/users/")
	open, err := services.Users.Sessions(ctx, p, u.ID)
	if err != nil {
		return err
	}
	page.Sessions = sessionRows(open)
	page.Sub = core.Visible(u.Name, core.MaxUserName) + ", " + strings.ToLower(page.RoleText) + ", "
	switch {
	case u.Disabled:
		page.Sub += "disabled"
	case len(open) > 0:
		page.Sub += "signed in now"
	case u.LastLoginAt.IsZero():
		page.Sub += "has not signed in yet"
	default:
		page.Sub += "last signed in " + moment(r.Now, u.LastLoginAt) + " UTC"
	}
	page.Sub += ". Added on " + longDay(u.CreatedAt) + "."
	log, err := services.Audit.List(ctx, p, core.AuditFilter{ActorID: u.ID}, core.Page{Limit: 5})
	if err != nil {
		return err
	}
	for _, e := range log.Items {
		x := s.auditRow(r, e)
		row := whenRow{When: sentence(moment(r.Now, x.At)), Icon: actionIcon(e.Action), Text: x.What, Sub: x.Object, Href: x.ObjectHref}
		if x.State.Kind != "" {
			row.Tone, row.Text = "u", row.Text+", "+strings.ToLower(x.State.Text)
		}
		page.Lately = append(page.Lately, row)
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
	page.Tokens = someNames(names, 6)
	return s.Render(w, r, status, "user", titleOf(form, core.Visible(u.DisplayName, 100)), page)
}

// userChange is the form of one user: name and roles, or the account on or
// off.
func (s *Server) userChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	var in core.UserChange
	say := "The changes are saved."
	switch form.Get("do") {
	case "disable", "enable":
		off := form.Is("do", "disable")
		in.Disabled = &off
		say = map[bool]string{true: "The account is disabled. All of its sessions have ended.", false: "The account works again."}[off]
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
		return s.Done(w, r, "/settings/users/"+u.ID, Flash{Lead: say})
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
	}, func(u core.User) error { return s.showPassword(w, r, u, password, false, "", "") })
}

func (s *Server) userResetCode(w http.ResponseWriter, r *Request) error {
	return s.onUser(w, r, nil, func(u core.User) error {
		return s.opts.Services.Users.ResetTOTP(r.Context(), r.Principal, u.ID)
	}, func(u core.User) error {
		return s.Done(w, r, "/settings/users/"+u.ID, Flash{Lead: "The one-time code of " + u.DisplayName + " is off.", Text: "The person can set it up again after the next sign-in."})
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
		return s.Done(w, r, "/settings/users/"+u.ID, Flash{Lead: map[bool]string{true: "All sessions were ended.", false: "The session was ended."}[session == ""]})
	})
}

func (s *Server) userDelete(w http.ResponseWriter, r *Request) error {
	return s.onUser(w, r, nil, func(u core.User) error {
		return s.opts.Services.Users.Delete(r.Context(), r.Principal, u.ID)
	}, func(u core.User) error {
		return s.Done(w, r, "/settings/users", Flash{Lead: "The account of " + u.DisplayName + " is deleted.", Text: "The name stays in the history and in the audit log."})
	})
}

// ---------- API tokens ----------

// tokensPage is the data of pages/tokens.html.
type tokensPage struct {
	Form   *Form
	Fields map[string]Field
	Lead   string
	Tokens []tokenRow
	// Over are the tokens that do not work any more, each a sentence.
	Over []string
}

type tokenRow struct {
	core.APIToken
	Role string
	By   string // who made it
	Ends Due
	// Soon is set when it ends within two weeks, Over when it does not work
	// any more.
	Soon, Over bool
	State      string
}

const tokenSoon = 14 * 24 * time.Hour

func (s *Server) tokenList(w http.ResponseWriter, r *Request) error {
	return s.tokenForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) tokenForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, tokens := r.Context(), r.Principal, s.opts.Services.Tokens
	form.Name("name", "name", "the name")
	form.Name("role", "roles", "the role")
	form.Name("ends", "expires_at", "the end")
	page := tokensPage{Form: form, Fields: fieldsOf(form,
		Field{ID: "name", Label: "Name", Hint: "Say which program uses it, so that you can revoke the right one.", MaxLength: 100, Required: true, Autocomplete: "off"},
		Field{ID: "role", Label: "Role", Type: "select", Hint: "Only roles that you have yourself.", Options: tokenRoles(p)},
		Field{ID: "ends", Label: "Ends", Type: "select", Hint: "Every token has an end.", Options: []Option{{Value: "90", Text: "In 90 days"}, {Value: "30", Text: "In 30 days"}, {Value: "365", Text: "In 1 year"}}})}
	all, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.APIToken], error) { return tokens.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	people, err := s.allUsers(r)
	if err != nil {
		return err
	}
	working, soon, next := 0, 0, time.Time{}
	for _, t := range all {
		x := newTokenRow(r.Now, t)
		if x.Over {
			page.Over = append(page.Over, core.Visible(t.Name, 100)+", "+strings.ToLower(x.State[:1])+x.State[1:]+".")
			continue
		}
		if i := slices.IndexFunc(people, func(u core.User) bool { return u.ID == t.UserID }); i >= 0 {
			x.By = nameOf(core.PersonRef{Name: people[i].Name, DisplayName: people[i].DisplayName})
		}
		page.Tokens = append(page.Tokens, x)
		working++
		if x.Soon {
			if soon++; next.IsZero() || t.ExpiresAt.Before(next) {
				next = t.ExpiresAt
			}
		}
	}
	if n := len(page.Over); n > 5 {
		page.Over = append(page.Over[:5], num(n-5)+" more are over.")
	}
	page.Lead = "No program can use the API now."
	if working > 0 {
		page.Lead = sentence(map[bool]string{true: "one program", false: inWords(working) + " programs"}[working == 1]) + " can use the API."
	}
	if soon > 0 {
		page.Lead += " " + sentence(map[bool]string{true: "one token ends", false: num(soon) + " tokens end, the first"}[soon == 1]) + " in " + count(days(r.Now, next), "day", "days") + "."
	}
	return s.Render(w, r, status, "tokens", titleOf(form, "API tokens"), page)
}

func newTokenRow(now time.Time, t core.APIToken) tokenRow {
	x := tokenRow{APIToken: t, By: core.Visible(t.UserName, core.MaxUserName), Role: roleNames(t.Roles), Ends: dueAt(now, t.ExpiresAt, true)}
	switch {
	case !t.RevokedAt.IsZero():
		x.Over, x.State = true, "Revoked on "+longDay(t.RevokedAt)
	case !t.ExpiresAt.After(now):
		x.Over, x.State = true, "Ended on "+longDay(t.ExpiresAt)
	case t.ExpiresAt.Sub(now) < tokenSoon:
		x.Soon = true
		x.Ends.Late = "in " + count(days(now, t.ExpiresAt), "day", "days")
	}
	return x
}

// tokenRoles are the roles that a person can give to a token.
func tokenRoles(p core.Principal) []Option {
	var out []Option
	for _, role := range core.AllRoles() {
		if p.Roles.Has(role) {
			text := sentence(string(role))
			if role == core.RoleViewer {
				text = "Viewer, reads only"
			}
			out = append(out, Option{Value: string(role), Text: text})
		}
	}
	return out
}

// tokenPage is the data of pages/token-made.html: the token, on this one
// answer and nowhere else.
type tokenPage struct {
	Token      core.APIToken
	Text, Try  Command
	Role, Name string
}

func (tokenPage) Place() string { return "/settings/tokens" }

func (s *Server) tokenCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "No token was made."
	roles, err := core.ParseRoles(form.Values["role"])
	var t core.APIToken
	var text string
	if err == nil {
		t, text, err = s.opts.Services.Tokens.Create(r.Context(), r.Principal, core.NewToken{Name: form.Get("name"), Roles: roles, ExpiresAt: r.Now.AddDate(0, 0, number(form.Get("ends"), 1, 365))})
	}
	if form.Refuse(taken(err, "name")) {
		return s.tokenForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	page := tokenPage{Token: t, Name: core.Visible(t.Name, 100), Role: roleNames(t.Roles), Text: newCommand(text),
		Try: newCommand(`curl -H "Authorization: Bearer $TOKEN" "` + s.opts.PublicURL.Scheme + "://" + s.opts.PublicURL.Host + `/api/v1/findings?verdict=exposed"`)}
	return s.Render(w, r, http.StatusOK, "token-made", "Token made", page)
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Tokens.Revoke(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/tokens", Flash{Lead: "The token is revoked.", Text: "It stopped working at once.", Href: "/settings/audit?who=token", Link: "What tokens did"})
}
