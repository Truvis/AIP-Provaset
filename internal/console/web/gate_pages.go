package web

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The pages before the sign-in: the first start, the name and the password, the one-time
// code. They name no version, no machine and no user. And the page that asks for the
// password again.

// gatePage is the data of setup.html, login.html and login-code.html.
type gatePage struct {
	Form   *Form
	Fields map[string]Field
	// Next is the page to go to afterwards, "" for the start page.
	Next string
	// Ended says that a session was there and is over, and when that happens by itself.
	Ended *endedPage
	// Wait says when the next try counts, after too many of them.
	Wait string
	// Stop is what is wrong with the account itself, for who has the right password.
	Stop string
	// Recovery asks for a recovery code in place of the one of the phone, Other is the
	// address of the other way.
	Recovery bool
	Other    string
}

// endedPage says where somebody goes on after the end of a session.
type endedPage struct {
	Idle string // "30 minutes", "" when it is not known
	Page bool   // a page waits
}

// fieldsOf fills the fields of a page and gives them out by their id.
func fieldsOf(form *Form, fields ...Field) map[string]Field {
	out := map[string]Field{}
	for _, f := range fields {
		f = form.Field(f)
		out[f.ID] = f
	}
	return out
}

// The fields that more than one page before the sign-in has.
var (
	userField     = Field{ID: "name", Label: "Name", Autocomplete: "username", Plain: true, Required: true}
	passwordField = Field{ID: "pw", Label: "Password", Type: "password", Autocomplete: "current-password", Required: true}
	codeField     = Field{ID: "otp", Label: "Six digits from the app", InputClass: "six", InputMode: "numeric", Autocomplete: "one-time-code", MaxLength: 7, Required: true}
)

// next reads where to go after signing in, from the address or from the form.
func next(r *Request) string {
	to := SafeNext(cmp.Or(r.PostForm.Get("next"), r.URL.Query().Get("next")))
	if to == "/" {
		return ""
	}
	return to
}

// ---------- first start ----------

func (s *Server) setupPage(w http.ResponseWriter, r *Request) error {
	return s.setupForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) setupForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("token", "token", "the token")
	form.Name("dn", "display_name", "your name")
	form.Name("name", "name", "the name for the login")
	form.Name("pw", "password", "the password")
	form.Name("pw2", "again", "the repeated password")
	return s.Render(w, r, status, "setup", titleOf(form, "Set up Provaset"), gatePage{Form: form, Fields: fieldsOf(form,
		Field{ID: "token", Label: "Token", InputClass: "mono", Autocomplete: "off", Plain: true, Required: true},
		Field{ID: "dn", Label: "Your name", Autocomplete: "name", Required: true, MaxLength: core.MaxDisplayName, Placeholder: "Anna Smith"},
		Field{ID: "name", Label: "Name for the login", Autocomplete: "username", Plain: true, Required: true, MaxLength: core.MaxUserName, Placeholder: "anna", Hint: "Letters from a to z, digits and . _ - @"},
		Field{ID: "pw", Label: "Password", Type: "password", Autocomplete: "new-password", MinLength: 12, Required: true, Hint: passwordHint},
		Field{ID: "pw2", Label: "Password again", Type: "password", Autocomplete: "new-password", Required: true})})
}

// titleOf is the title of a page with a form. A reader hears first that
// something is wrong.
func titleOf(form *Form, title string) string {
	if form.Refused {
		return "Error: " + title
	}
	return title
}

func (s *Server) setupAdmin(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "Nothing was set up."
	// The service takes the password once. That it was typed twice in the same
	// way is a question of this form.
	var problems core.Problems
	if form.Values.Get("pw") != form.Values.Get("pw2") {
		problems.Addf("again", "Not the same as above.")
	}
	if !form.Has("dn") {
		problems.Addf("display_name", "Write your name.")
	}
	if problems.Err() != nil { // the service is not asked now. What it would say about the name comes too
		problems.Add(core.CheckUserName(form.Get("name")))
	}
	var in core.SignIn
	if err = problems.Err(); err == nil {
		in, err = s.opts.Services.Setup.CreateAdmin(r.Context(), core.SetupRequest{Token: form.Get("token"), Name: form.Get("name"), DisplayName: form.Get("dn"), Password: form.Values.Get("pw")}, r.Client)
	}
	if form.Refuse(slowed(err, "token")) {
		form.Forget("token") // a secret, like the password
		return s.setupForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	SetSession(w, in)
	SeeOther(w, r, "/account/totp?first=1") // the code from the phone, which can wait
	return nil
}

// slowed turns the answer "slow down" into a problem of a field, so that the
// form stays with everything that was typed.
func slowed(err error, field string) error {
	if e := core.AsError(err); e != nil && e.Code == core.CodeTooMany {
		return core.Invalidf(field, "%s", e.Message)
	}
	return err
}

// statusOf is the status of a form that is shown again.
func statusOf(err error) int {
	if e := core.AsError(err); e != nil && e.Code != core.CodeInternal {
		return status(e.Code)
	}
	return http.StatusBadRequest
}

// ---------- signing in ----------

func (s *Server) loginPage(w http.ResponseWriter, r *Request) error {
	page := gatePage{Form: NewForm(nil), Fields: fieldsOf(NewForm(nil), userField, passwordField), Next: next(r)}
	title := "Sign in"
	if r.URL.Query().Get("ended") != "" {
		title, page.Ended = "Sign in again", &endedPage{Page: page.Next != ""}
		if d := s.opts.IdleLimit; d > 0 {
			page.Ended.Idle = lengthOf(d)
		}
	}
	return s.Render(w, r, http.StatusOK, "login", title, page)
}

// lengthOf writes a length of time out: "30 minutes", "8 hours", "400 days".
func lengthOf(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return count(int(d/time.Second), "second", "seconds")
	case d%time.Hour != 0:
		return count(int(d/time.Minute), "minute", "minutes")
	case d%(24*time.Hour) != 0:
		return count(int(d/time.Hour), "hour", "hours")
	}
	return count(int(d/(24*time.Hour)), "day", "days")
}

func (s *Server) login(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	in, err := s.opts.Services.Auth.Login(r.Context(), form.Get("name"), form.Values.Get("pw"), r.Client)
	if e := core.AsError(err); e != nil {
		// The general answer to "unauthenticated" is a redirect to this page.
		// Here it is the answer itself.
		if e.Code != core.CodeUnauthenticated && e.Code != core.CodeTooMany {
			return err
		}
		// A name that nobody has gets the same answer as a wrong password, and the same wait.
		page := gatePage{Form: form, Next: next(r)}
		again := passwordField
		again.Focus = true // a reader hears the field with what is wrong
		if e.Code == core.CodeTooMany {
			page.Wait = sentence(cmp.Or(tryAgain(e.RetryAfter), "try again in a moment"))
		} else if e.Field == core.FieldAccount {
			page.Stop = e.Message
		} else {
			form.Name("pw", "password", "the password")
			form.Refuse(core.Invalidf("password", "%s", strings.TrimSuffix("Name or password is wrong. "+sentence(tryAgain(e.RetryAfter)), ". ")))
		}
		page.Fields = fieldsOf(form, userField, again)
		return s.Render(w, r, statusOf(err), "login", "Error: Sign in", page)
	}
	SetSession(w, in)
	return s.signedIn(w, r, in.Principal, next(r))
}

// tryAgain says when the next try counts, "" when that is now.
func tryAgain(after time.Duration) string {
	if after <= 0 {
		return ""
	}
	step := time.Second
	if after > 2*time.Minute {
		step = time.Minute
	}
	return "try again in " + lengthOf((after+step-1)/step*step) // never too early
}

// cutSentence takes the first sentence of a text.
func cutSentence(s string) (first, rest string, ok bool) {
	i := strings.Index(s, ". ")
	if i < 0 {
		return s, "", false
	}
	return s[:i+1], s[i+2:], true
}

// signedIn sends somebody on after the password or the code was right.
func (s *Server) signedIn(w http.ResponseWriter, r *Request, p core.Principal, to string) error {
	switch p.Pending {
	case core.PendingCode:
		q := url.Values{}
		if to != "" {
			q.Set("next", to)
		}
		SeeOther(w, r, address("/login/code", q))
	case core.PendingNothing:
		SeeOther(w, r, cmp.Or(to, "/"))
	default:
		SeeOther(w, r, "/account")
	}
	return nil
}

func (s *Server) loginCodePage(w http.ResponseWriter, r *Request) error {
	return s.loginCodeForm(w, r, http.StatusOK, NewForm(nil), r.URL.Query().Get("with") == "recovery")
}

func (s *Server) loginCodeForm(w http.ResponseWriter, r *Request, status int, form *Form, recovery bool) error {
	field, title, other := codeField, "Your code", url.Values{"with": {"recovery"}}
	if recovery {
		form.Name("rec", "code", "the recovery code")
		field, title, other = Field{ID: "rec", Label: "Recovery code", InputClass: "mono", Placeholder: "xxxx-xxxx", Autocomplete: "off", Plain: true, Required: true}, "Recovery code", url.Values{}
	} else {
		form.Name("otp", "code", "the code")
	}
	field.Focus = form.Refused
	page := gatePage{Form: form, Fields: fieldsOf(form, field), Next: next(r), Recovery: recovery}
	if page.Next != "" {
		other.Set("next", page.Next)
	}
	page.Other = address("/login/code", other)
	return s.Render(w, r, status, "login-code", titleOf(form, title), page)
}

func (s *Server) loginCode(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	recovery := form.Has("rec")
	code := form.Get("otp")
	if recovery {
		code = form.Get("rec")
	}
	in, err := s.opts.Services.Auth.LoginCode(r.Context(), r.Principal, code, r.Client)
	if e := (*core.Error)(nil); recovery && errors.As(err, &e) && e.Code == core.CodeInvalid && e.Field == "code" {
		// The service speaks of the code of a phone.
		err = core.Invalidf("code", "This is none of the recovery codes that are left. Each one works once.")
	}
	if form.Refuse(slowed(err, "code")) {
		// The recovery code stays off the page, and so does the wrong code: the
		// next one is another.
		form.Forget("otp")
		form.Forget("rec")
		return s.loginCodeForm(w, r, statusOf(err), form, recovery)
	}
	if err != nil {
		return err
	}
	SetSession(w, in)
	return s.signedIn(w, r, in.Principal, next(r))
}

func (s *Server) logout(w http.ResponseWriter, r *Request) error {
	if err := s.opts.Services.Auth.Logout(r.Context(), r.Principal); err != nil {
		return err
	}
	ClearSession(w)
	return s.Done(w, r, "/login", Flash{Lead: "You are signed out"})
}

// ---------- the password again ----------

// proofPage is the data of reauth.html.
type proofPage struct {
	Form  *Form
	Field Field
	// Action says what happens after the password, and Button does it. Action is "" when the
	// person is only sent back to the page before.
	Action, Button string
	// To is the address of the form that waits, Kept what it had. From is the page that it
	// was on.
	To, From string
	Kept     []Hidden
}

// Place: the page stands between two others and belongs to no entry of the
// navigation, whichever form it holds back.
func (proofPage) Place() string { return "/reauth" }
func (proofPage) Alone() bool   { return true }

// proofWords say what each form with a proof of identity is about to do, and its button.
// {name} is the field "name" of the form, {user} the user of the address.
var proofWords = map[string][2]string{
	"POST /settings/users/new":                    {"You add the person {name}.", "Add the person"},
	"POST /settings/users/{id}":                   {"You change the account of {user}.", "Save"},
	"POST /settings/users/{id}/reset-password":    {"You make a new password for {user}.", "Make the password"},
	"POST /settings/users/{id}/reset-totp":        {"You switch the one-time code of {user} off.", "Switch it off"},
	"POST /settings/users/{id}/delete":            {"You delete the account of {user}.", "Delete the account"},
	"POST /settings/api/tokens/new":               {"You make the token {name}.", "Make the token"},
	"POST /settings/api/screens/new":              {"You add the screen {name}.", "Add the screen"},
	"POST /settings/content/tests/new":            {"You switch tests that touch on for {name}.", "Switch them on"},
	"POST /settings/logins/new":                   {"You add the login {name}.", "Add the login"},
	"POST /settings/logins/{id}/delete":           {"You delete a login.", "Delete the login"},
	"POST /settings/logins/host-keys/{id}/change": {"You accept a new host key.", "Accept the key"},
	"POST /credentials/generate":                  {"You make the key {name}.", "Make the key"},
	"POST /account/totp/disable":                  {"You switch your one-time code off.", "Switch it off"},
	"POST /account/totp/recovery-codes":           {"You make new recovery codes. The old ones stop working.", "Make the codes"},
}

// routesOfBefore are forms that the audit log can name and that are gone.
var routesOfBefore = map[string]string{
	"POST /settings/users": "Add a person", "POST /settings/tokens": "Make a token", "POST /settings/walls": "Add a screen", "POST /credentials/{id}/delete": "Delete a login", "POST /credentials/generate": "Add a login",
	"POST /credentials/import": "Add a login", "POST /host-keys/{id}/approve-changed": "Accept a changed host key", "POST /host-keys/{id}/approve": "Accept a host key", "POST /host-keys/approve": "Accept host keys",
}

// secretField is the name of a field that no page may send back, the same
// rule as in app.js.
var secretField = regexp.MustCompile(`(?i)pass|code|token|secret|key|^pw`)

const keptPrefix = "kept."

// askProof answers a form that was sent without a fresh proof of identity: it
// asks for the password and keeps what the form had, so that the action goes
// on afterwards. It reports false for a form that cannot be kept, because it
// has a file or a secret.
func (s *Server) askProof(w http.ResponseWriter, r *Request) bool {
	if r.PostForm == nil {
		limit := cmp.Or(r.route.MaxBody, DefaultMaxBody)
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
		if kind != "" && kind != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
			return false
		}
	}
	for name, values := range r.PostForm {
		if secretField.MatchString(name) && strings.Join(values, "") != "" {
			return false
		}
	}
	from := "/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Path != "" {
		from = SafeNext(ref.RequestURI())
	}
	err := s.proofForm(w, r, http.StatusForbidden, NewForm(nil), r.URL.Path, from, r.PostForm)
	if err != nil {
		s.log.Error("the page for the password could not be made", "request", r.ID, "error", err)
	}
	return err == nil
}

// waiting finds the route of a form that waits for a proof. Any other address
// is refused: it comes from the browser.
func (s *Server) waiting(to string) (Route, bool) {
	u, err := url.Parse(to)
	if err != nil || SafeNext(to) != to || u.RawQuery != "" {
		return Route{}, false
	}
	_, pattern := s.mux.Handler(&http.Request{Method: http.MethodPost, URL: u, Host: s.opts.PublicURL.Host})
	i := slices.IndexFunc(s.routes, func(x Route) bool { return x.name() == pattern && x.Proof && !x.API() })
	if i < 0 {
		return Route{}, false
	}
	return s.routes[i], true
}

func (s *Server) proofForm(w http.ResponseWriter, r *Request, status int, form *Form, to, from string, kept url.Values) error {
	form.Name("pw", "password", "the password")
	page := proofPage{Form: form, From: from, Button: "Go on"}
	if route, ok := s.waiting(to); ok {
		page.To = to
		for _, h := range hiddenOf(kept) {
			page.Kept = append(page.Kept, Hidden{keptPrefix + h.Name, h.Value})
		}
		words, known := proofWords[route.name()]
		if !known {
			words = [2]string{"You go on with what you have sent.", "Go on"}
		}
		if do := kept.Get("do"); route.Pattern == "/settings/users/{id}" && (do == "disable" || do == "enable") {
			words = [2]string{"You " + do + " the account of {user}.", sentence(do) + " the account"}
		}
		page.Action = strings.ReplaceAll(words[0], "{name}", core.Visible(strings.TrimSpace(kept.Get("name")), 100))
		if strings.Contains(page.Action, "{user}") {
			page.Action = strings.ReplaceAll(page.Action, "{user}", s.userNamed(r, to))
		}
		page.Button = words[1]
	}
	page.Field = form.Field(passwordField)
	page.Field.Focus = true
	return s.Render(w, r, status, "reauth", titleOf(form, "Your password again"), page)
}

// userNamed is the name of the user that an address is about.
func (s *Server) userNamed(r *Request, path string) string {
	parts := strings.Split(path, "/")
	if len(parts) > 3 && core.ValidID(parts[3]) {
		if u, err := s.opts.Services.Users.Get(r.Context(), r.Principal, parts[3]); err == nil {
			return core.Visible(u.DisplayName, 100)
		}
	}
	return "this person"
}

func (s *Server) reauthPage(w http.ResponseWriter, r *Request) error {
	return s.proofForm(w, r, http.StatusOK, NewForm(nil), "", SafeNext(r.URL.Query().Get("next")), nil)
}

// reauth checks the password. The form that waited then goes to its own route
// like any other request: every check in front of the route runs again.
func (s *Server) reauth(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	to, from, kept := form.Get("to"), SafeNext(form.Get("from")), url.Values{}
	for name, values := range form.Values {
		if name, ok := strings.CutPrefix(name, keptPrefix); ok {
			kept[name] = values
		}
	}
	_, err = s.opts.Services.Auth.Prove(r.Context(), r.Principal, form.Values.Get("pw"))
	if form.Refuse(slowed(err, "password")) {
		return s.proofForm(w, r, statusOf(err), form, to, from, kept)
	}
	if err != nil {
		return err
	}
	if _, ok := s.waiting(to); !ok {
		SeeOther(w, r, from)
		return nil
	}
	// The proof is younger than this request: checking the password takes a moment.
	// Seen from its beginning it would lie in the future and count for nothing.
	later := *r
	later.Now = s.now()
	again := r.Request.Clone(context.WithValue(r.Context(), contextKey{}, &later))
	again.URL, again.RequestURI = &url.URL{Path: to}, to
	again.Form, again.PostForm, again.MultipartForm = nil, nil, nil
	body := kept.Encode()
	again.Body, again.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	again.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	again.Header.Set("Referer", s.opts.PublicURL.Scheme+"://"+s.opts.PublicURL.Host+from)
	s.mux.ServeHTTP(w, again)
	return nil
}
