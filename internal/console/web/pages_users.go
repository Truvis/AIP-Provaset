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
	May   []mayRow
}

type userRow struct {
	core.User
	Href  string
	Roles string
	// Sessions is the number of places where the person is signed in.
	Sessions int
	State    Mark
}

// mayRow says who may do something, in the order of core.AllRoles.
type mayRow struct {
	What string
	Yes  []bool
}

// may holds the sentences of CONSOLE.md section 5. Who may do what is read
// from the route table: each line names a route that stands for it.
var may = []struct{ what, route string }{
	{"Read findings, machines, scans, reports and detections", "GET /findings"},
	{"Export findings", "GET /findings/export"},
	{"Add machines, scan, plan reports, accept risks", "POST /machines"},
	{"Approve the first host key of a machine", "POST /host-keys/approve"},
	{"Approve a changed host key", "POST /host-keys/{id}/approve-changed"},
	{"SSH keys, users, tokens, destinations, audit log", "POST /settings/users"},
	{"Approve a detection", "POST /review/{id}"},
}

func (s *Server) mayTable() []mayRow {
	var out []mayRow
	for _, x := range may {
		i := slices.IndexFunc(s.routes, func(r Route) bool { return r.name() == x.route })
		if i < 0 {
			continue
		}
		row := mayRow{What: x.what}
		for _, role := range core.AllRoles() {
			row.Yes = append(row.Yes, core.Roles{role}.HasAny(s.routes[i].Access.roles...))
		}
		out = append(out, row)
	}
	return out
}

func stateOfUser(u core.User) Mark {
	switch {
	case u.Disabled:
		return Mark{Text: "Disabled", Icon: "close", Kind: "off"}
	case u.LastLoginAt.IsZero():
		return Mark{Text: "Has not signed in yet", Icon: "clock", Kind: "off"}
	case u.MustChangePassword:
		return Mark{Text: "Has a one-time password", Icon: "clock", Kind: "off"}
	}
	return Mark{Text: "Active", Icon: "check"}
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
	page := usersPage{Pager: newPager(r, len(list.Items), list.Next, count(len(all), "user", "users")), May: s.mayTable()}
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
	can, admins, codes := 0, 0, 0
	var without []string
	for _, u := range all {
		if u.Disabled {
			continue
		}
		can++
		if u.Roles.Has(core.RoleAdmin) {
			admins++
		}
		if u.TOTPEnabled {
			codes++
		} else if u.Roles.HasAny(core.RoleOperator, core.RoleAdmin) {
			without = append(without, core.Visible(u.DisplayName, 60))
		}
	}
	page.Lead = count(len(all), "person", "people") + ", " + num(can) + " can sign in. " + num(admins) + " of them " + map[bool]string{true: "is an admin.", false: "are admins."}[admins == 1]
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
	texts := map[core.Role][2]string{
		core.RoleViewer:   {"Viewer", "Reads everything but settings. Exports findings and opens reports."},
		core.RoleOperator: {"Operator", "Also adds machines, scans, makes reports and accepts risks."},
		core.RoleReviewer: {"Reviewer", "Also reads detections before release and approves them. For the side that writes content."},
		core.RoleAdmin:    {"Admin", "All of an operator, and users, keys, changed host keys, destinations and the audit log. Not the review."},
	}
	var out []Choice
	for _, r := range core.AllRoles() {
		c := form.Choice("role", string(r), texts[r][0], texts[r][1], false)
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
}

func (s *Server) userNew(w http.ResponseWriter, r *Request) error {
	return s.userNewForm(w, r, http.StatusOK, NewForm(url.Values{"role": {string(core.RoleViewer)}}))
}

const reportName = "Name in reports and in the history"

func (s *Server) userNewForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("name", "name", "the sign-in name")
	form.Name("dn", "display_name", "the name in reports")
	form.Name("roles", "roles", "the roles")
	return s.Render(w, r, status, "user-new", titleOf(form, "Add a user"), userFormPage{Form: form, Roles: roleChoices(form), RolesError: form.Error("roles"), Fields: fieldsOf(form,
		Field{ID: "name", Label: "Sign-in name", Hint: "Letters, digits and . _ - @. It cannot be changed later.", MaxLength: core.MaxUserName, Plain: true, Required: true, Autocomplete: "off"},
		Field{ID: "dn", Label: reportName, Hint: "For example D. Park.", MaxLength: core.MaxDisplayName, Required: true, Autocomplete: "off"})})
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
	return s.showPassword(w, r, u, password, true)
}

// taken turns a conflict into a problem of the field that has the conflict: a
// name that somebody else has.
func taken(err error, field string) error {
	if e := core.AsError(err); e != nil && e.Code == core.CodeConflict {
		return core.Invalidf(cmp.Or(e.Field, field), "%s", e.Message)
	}
	return err
}

func (s *Server) showPassword(w http.ResponseWriter, r *Request, u core.User, password string, isNew bool) error {
	name := core.Visible(u.DisplayName, core.MaxDisplayName)
	page := oncePage{Title: name + " was added.", User: u, Roles: roleNames(u.Roles), Password: newCommand(password), Until: r.Now.Add(core.OneTimePasswordLife), New: isNew}
	title := "User added"
	if !isNew {
		page.Title, title = name+" has a new password.", "One-time password"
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
	Lately   []auditRow
	Tokens   []string
	Self     bool
	// Stop is set when the last admin would have gone.
	Stop, StopText string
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
		Bar:    Bar{Back: "/settings/users", BackText: "Users", What: "user"},
		Fields: fieldsOf(form, Field{ID: "dn", Label: reportName, Hint: "The sign-in name is never printed in a report.", MaxLength: core.MaxDisplayName, Required: true, Autocomplete: "off"})}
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
	log, err := services.Audit.List(ctx, p, core.AuditFilter{ActorID: u.ID}, core.Page{Limit: 5})
	if err != nil {
		return err
	}
	for _, e := range log.Items {
		page.Lately = append(page.Lately, s.auditRow(e))
	}
	tokens, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.APIToken], error) { return services.Tokens.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	for _, t := range tokens {
		if t.UserID == u.ID && t.RevokedAt.IsZero() && t.ExpiresAt.After(r.Now) {
			page.Tokens = append(page.Tokens, core.Visible(t.Name, 100))
		}
	}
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
		if !form.Rebase(userFormOf(u).Values, userShared) {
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
	}, func(u core.User) error { return s.showPassword(w, r, u, password, false) })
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
	Pager  Pager
}

type tokenRow struct {
	core.APIToken
	Role string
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
	list, err := tokens.List(ctx, p, r.Page())
	if err != nil {
		return err
	}
	all, err := everyPage(ctx, shortList, func(pg core.Page) (core.List[core.APIToken], error) { return tokens.List(ctx, p, pg) })
	if err != nil {
		return err
	}
	page.Pager = newPager(r, len(list.Items), list.Next, count(len(all), "token", "tokens"))
	for _, t := range list.Items {
		page.Tokens = append(page.Tokens, newTokenRow(r.Now, t))
	}
	working, soon, next := 0, 0, time.Time{}
	for _, t := range all {
		if x := newTokenRow(r.Now, t); !x.Over {
			working++
			if x.Soon {
				if soon++; next.IsZero() || t.ExpiresAt.Before(next) {
					next = t.ExpiresAt
				}
			}
		}
	}
	page.Lead = "No program can use the API now."
	if working > 0 {
		page.Lead = count(working, "program", "programs") + " can use the API."
	}
	if soon > 0 {
		page.Lead += " " + sentence(map[bool]string{true: "one token ends", false: num(soon) + " tokens end, the first"}[soon == 1]) + " in " + count(days(r.Now, next), "day", "days") + "."
	}
	return s.Render(w, r, status, "tokens", titleOf(form, "API tokens"), page)
}

func newTokenRow(now time.Time, t core.APIToken) tokenRow {
	x := tokenRow{APIToken: t, Role: roleNames(t.Roles), Ends: dueAt(now, t.ExpiresAt, true)}
	switch {
	case !t.RevokedAt.IsZero():
		x.Over, x.State = true, "Revoked on "+day(now, t.RevokedAt)
	case !t.ExpiresAt.After(now):
		x.Over, x.State = true, "Ended on "+day(now, t.ExpiresAt)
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
