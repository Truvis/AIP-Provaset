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

// The pages before the sign-in: the first start, the name and the password,
// the one-time code. They name the address of the console and nothing else,
// no version, no machine and no user. And the page that asks for the password
// again.

// gatePage is the data of setup.html, login.html and login-code.html.
type gatePage struct {
	Form   *Form
	Fields map[string]Field
	// Host is the address that the person has opened.
	Host string
	// Next is the page to go to afterwards, "" for the start page.
	Next string
	// Ended is set when a session was there and is over.
	Ended *endedPage
	// Name is who gives the one-time code. Recovery asks for a recovery code in
	// place of the one of the phone, Other is the address of the other way.
	Name     string
	Recovery bool
	Other    string
}

// endedPage says where somebody goes on after the end of a session.
type endedPage struct {
	Idle   string // "30 minutes", "" when it is not known
	Most   string // "8 hours", the same
	Page   bool   // a page waits
	Filter bool   // its address has a filter
}

func (s *Server) gate(form *Form, fields ...Field) gatePage {
	return gatePage{Form: form, Host: s.opts.PublicURL.Host, Fields: fieldsOf(form, fields...)}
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
	userField     = Field{ID: "name", Label: "User name", Autocomplete: "username", Plain: true, Required: true}
	passwordField = Field{ID: "pw", Label: "Password", Type: "password", Autocomplete: "current-password", Required: true}
)

const sixDigits = "6 digits, a new one every 30 seconds."

func codeField(label, hint string) Field {
	return Field{ID: "otp", Label: label, Hint: hint, InputClass: "code", InputMode: "numeric", Autocomplete: "one-time-code", MaxLength: 7, Required: true}
}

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
	form.Name("token", "token", "the setup token")
	form.Name("name", "name", "the user name")
	form.Name("pw", "password", "the password")
	form.Name("pw2", "again", "the repeated password")
	return s.Render(w, r, status, "setup", titleOf(form, "Set up this console"), s.gate(form,
		Field{ID: "token", Label: "One-time token", InputClass: "mono", Autocomplete: "off", Plain: true, Required: true},
		Field{ID: "name", Label: "User name", Autocomplete: "username", Plain: true, Required: true, MaxLength: core.MaxUserName},
		Field{ID: "pw", Label: "Password, at least 12 characters", Type: "password", Autocomplete: "new-password", MinLength: 12, Required: true},
		Field{ID: "pw2", Label: "The same password again", Type: "password", Autocomplete: "new-password", Required: true}))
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
	form.Lead = "No user was made."
	// The service takes the password once. That it was typed twice in the same
	// way is a question of this form.
	var problems core.Problems
	if form.Values.Get("pw") != form.Values.Get("pw2") {
		problems.Addf("again", "This is not the same password as above.")
	}
	var in core.SignIn
	if err = problems.Err(); err == nil {
		in, err = s.opts.Services.Setup.CreateAdmin(r.Context(), core.SetupRequest{Token: form.Get("token"), Name: form.Get("name"), Password: form.Values.Get("pw")}, r.Client)
	}
	if form.Refuse(slowed(err, "token")) {
		form.Forget("token") // a secret, like the password
		return s.setupForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	SetSession(w, in)
	return s.Done(w, r, "/", Flash{Lead: "The first admin is made, and you are signed in."})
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
	page := s.gate(NewForm(nil), userField, passwordField)
	page.Next = next(r)
	title := "Sign in"
	if r.URL.Query().Get("ended") != "" {
		title = "Your session has ended"
		page.Ended = &endedPage{Page: page.Next != "", Filter: strings.Contains(page.Next, "?")}
		if d := s.opts.IdleLimit; d > 0 {
			page.Ended.Idle = lengthOf(d)
		}
		if d := s.opts.SessionLimit; d > 0 {
			page.Ended.Most = lengthOf(d)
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
		message := e.Message
		if e.Code == core.CodeUnauthenticated && e.RetryAfter > 0 {
			message += " The wait grows with every wrong try, and no account is locked for good."
		}
		form.Name("pw", "password", "the password")
		form.Refuse(core.Invalidf("password", "%s", message))
		again := passwordField
		again.Focus = true // a reader hears the field with what is wrong
		page := s.gate(form, userField, again)
		page.Next = next(r)
		return s.Render(w, r, statusOf(err), "login", "Error: Sign in", page)
	}
	SetSession(w, in)
	return s.signedIn(w, r, in.Principal, next(r))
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
	field, title, other := codeField("Code", ""), "Your code", url.Values{"with": {"recovery"}}
	if recovery {
		form.Name("rec", "code", "the recovery code")
		field, title, other = Field{ID: "rec", Label: "Recovery code", InputClass: "mono", Autocomplete: "off", Plain: true, Required: true}, "Recovery code", url.Values{}
	} else {
		form.Name("otp", "code", "the code")
	}
	field.Focus = form.Refused
	page := s.gate(form, field)
	page.Next, page.Name, page.Recovery = next(r), r.Principal.Name, recovery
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
	return s.Done(w, r, "/login", Flash{Lead: "You are signed out."})
}

// ---------- the password again ----------

// proofPage is the data of pages/reauth.html.
type proofPage struct {
	Form  *Form
	Field Field
	// Action and Button say what happens after the password. Action is "" when
	// the person is only sent back to the page before.
	Action, Button string
	// To is the address of the form that waits, Kept what it had. From is the
	// page that it was on.
	To, From string
	Kept     []Hidden
	Last     time.Time
	Counts   string
	Name     string
}

// Place: the page stands between two others and belongs to no entry of the
// navigation, whichever form it holds back.
func (proofPage) Place() string { return "/reauth" }

// proofWords say what each form with a proof of identity is about to do.
// {name} is the field "name" of the form.
var proofWords = map[string][2]string{
	"POST /settings/users":                     {"Add the user {name}", "Confirm and add the user"},
	"POST /settings/users/{id}":                {"Change the user {user}", "Confirm and save the changes"},
	"POST /settings/users/{id}/reset-password": {"Make a one-time password for {user}", "Confirm and make the password"},
	"POST /settings/users/{id}/reset-totp":     {"Switch the one-time code of {user} off", "Confirm and switch it off"},
	"POST /settings/users/{id}/delete":         {"Delete the account of {user}", "Confirm and delete the account"},
	"POST /settings/tokens":                    {"Make the API token {name}", "Confirm and make the token"},
	"POST /settings/walls":                     {"Make the key of the screen {name}", "Confirm and make the key"},
	"POST /account/totp/disable":               {"Switch your one-time code off", "Confirm and switch it off"},
	"POST /account/totp/recovery-codes":        {"Make new recovery codes. The old ones stop working", "Confirm and make the codes"},
	"POST /credentials/{id}/delete":            {"Delete an SSH key", "Confirm and delete the key"},
	"POST /credentials/generate":               {"Make the SSH key {name}", "Confirm and make the key"},
	"POST /host-keys/{id}/approve-changed":     {"Trust the new host key of a machine", "Confirm and trust the key"},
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
	page := proofPage{Form: form, From: from, Name: r.Principal.Name, Last: r.Principal.ProofAt, Counts: lengthOf(core.ProofMaxAge), Button: "Confirm"}
	if route, ok := s.waiting(to); ok {
		page.To = to
		for _, h := range hiddenOf(kept) {
			page.Kept = append(page.Kept, Hidden{keptPrefix + h.Name, h.Value})
		}
		words, known := proofWords[route.name()]
		if !known {
			words = [2]string{"Go on with what you have sent", "Confirm and go on"}
		}
		if do := kept.Get("do"); route.Pattern == "/settings/users/{id}" && (do == "disable" || do == "enable") {
			words = [2]string{sentence(do) + " the account of {user}", "Confirm and " + do + " the account"}
		}
		page.Action = strings.ReplaceAll(words[0], "{name}", core.Visible(strings.TrimSpace(kept.Get("name")), 100))
		if strings.Contains(page.Action, "{user}") {
			page.Action = strings.ReplaceAll(page.Action, "{user}", s.userNamed(r, to))
		}
		page.Button = words[1]
	}
	page.Field = form.Field(passwordField)
	page.Field.InputClass, page.Field.Focus = "mid2", form.Refused
	page.Field.Label = "Password of " + r.Principal.Name
	return s.Render(w, r, status, "reauth", titleOf(form, "Enter your password again"), page)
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
