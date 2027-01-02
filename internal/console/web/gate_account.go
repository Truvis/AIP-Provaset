package web

import (
	"cmp"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/qr"
)

// The account of the person who is signed in.

// accountPage is the data of account.html.
type accountPage struct {
	User core.User
	Role string
	// Change is where somebody can change the own name, "" for who may not.
	Change string
	Codes  string // "On, 8 recovery codes left"
	// NoCodes is set when the code is on and no recovery code is left.
	NoCodes bool
	Teams   []Pair
	// Sessions are where the person is signed in, this one first.
	Sessions []sessionRow
	Look     lookForm
}

// sessionRow is one place where somebody is signed in.
type sessionRow struct {
	ID, Browser, Address string
	Current              bool
	Seen                 string
}

func sessionRows(now time.Time, list []core.SessionInfo) []sessionRow {
	out := make([]sessionRow, len(list))
	for i, x := range list {
		out[i] = sessionRow{x.ID, browserName(x.UserAgent), core.Visible(x.Address, 60), x.Current, "Since " + momentUTC(now, x.CreatedAt)}
	}
	slices.SortStableFunc(out, func(a, b sessionRow) int { return btoi(b.Current) - btoi(a.Current) })
	return out
}

// browserName makes a short name of what a browser says about itself, for a
// person who looks for a session of their own. It is a claim of the browser
// and decides nothing.
func browserName(agent string) string {
	has := func(s string) bool { return strings.Contains(agent, s) }
	browser, system := "", ""
	for _, x := range [][2]string{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}, {"curl/", "curl"}} {
		if has(x[0]) {
			browser = x[1]
			break
		}
	}
	for _, x := range [][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"}, {"Macintosh", "Mac"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"}} {
		if has(x[0]) {
			system = x[1]
			break
		}
	}
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case agent == "":
		return "Unknown browser"
	}
	return cmp.Or(browser, core.Visible(agent, 60))
}

const passwordHint = "12 characters or more, a sentence is fine"

// accountPage is the own account. Somebody who has to choose a password or set a code up
// first gets that page and no other.
func (s *Server) accountPage(w http.ResponseWriter, r *Request) error {
	switch r.Principal.Pending {
	case core.PendingPassword:
		return s.passwordForm(w, r, http.StatusOK, NewForm(nil))
	case core.PendingEnrolment:
		return s.totpPage(w, r)
	}
	ctx, p, auth := r.Context(), r.Principal, s.opts.Services.Auth
	account, err := auth.Account(ctx, p)
	if err != nil {
		return err
	}
	u := account.User
	page := accountPage{User: u, Role: roleNames(u.Roles), Codes: "Off", NoCodes: u.TOTPEnabled && u.RecoveryCodesLeft == 0}
	if u.TOTPEnabled {
		page.Codes = "On, " + plural(u.RecoveryCodesLeft, "1 recovery code left", "%s recovery codes left")
		if page.NoCodes {
			page.Codes = "On, no recovery code left"
		}
	}
	if to := "/settings/users/" + u.ID; s.mayOpen(p, "/settings/users/{id}") {
		page.Change = to
	}
	list, err := auth.Sessions(ctx, p)
	if err != nil {
		return err
	}
	page.Sessions = sessionRows(r.Now, list)
	teams, err := s.opts.Services.Teams.Mine(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return err
	}
	for _, t := range teams {
		x := Pair{Text: core.Visible(t.Name, core.MaxTeamName)}
		if s.mayOpen(p, "/settings/teams/{id}") {
			x.Href = "/settings/teams/" + t.ID
		}
		page.Teams = append(page.Teams, x)
	}
	state, err := s.opts.Services.Appearances.State(ctx, p)
	if err != nil {
		return err
	}
	look, err := s.opts.Services.Appearances.Organisation(ctx, p)
	if err != nil {
		return err
	}
	page.Look = newLookForm(state, look.Colour)
	return s.Render(w, r, http.StatusOK, "account", "Your account", page)
}

// passwordPage is the data of account-password.html. First is set for somebody who came in
// with a password that somebody else has made.
type passwordPage struct {
	Form   *Form
	Fields map[string]Field
	First  bool
}

func (passwordPage) Place() string { return "/account" }

func (s *Server) passwordShow(w http.ResponseWriter, r *Request) error {
	return s.passwordForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) passwordForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	form.Name("old", "current", "the password now")
	form.Name("new", "new", "the new password")
	form.Name("rep", "again", "the repeated password")
	page := passwordPage{Form: form, First: r.Principal.Pending == core.PendingPassword, Fields: fieldsOf(form,
		Field{ID: "old", Label: "Password now", Type: "password", Autocomplete: "current-password", Required: true},
		Field{ID: "new", Label: "New password", Type: "password", Hint: passwordHint, Autocomplete: "new-password", MinLength: 12, Required: true},
		Field{ID: "rep", Label: "New password again", Type: "password", Autocomplete: "new-password", MinLength: 12, Required: true})}
	title := "Change the password"
	if page.First {
		title = "Choose your own password"
	}
	return s.Render(w, r, status, "account-password", titleOf(form, title), page)
}

func (s *Server) accountPassword(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "Your password was not changed."
	var problems core.Problems
	if form.Values.Get("new") != form.Values.Get("rep") {
		problems.Addf("again", "Not the same as above.")
	}
	var in core.SignIn
	if err = problems.Err(); err == nil {
		in, err = s.opts.Services.Auth.ChangePassword(r.Context(), r.Principal, form.Values.Get("old"), form.Values.Get("new"), r.Client)
	}
	if form.Refuse(slowed(err, "current")) {
		return s.passwordForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	SetSession(w, in)
	if in.Principal.Pending == core.PendingNothing && r.Principal.Pending != core.PendingNothing {
		return s.Done(w, r, "/", Flash{Lead: "Your password was changed"})
	}
	return s.Done(w, r, "/account", Flash{Lead: "Your password was changed", Text: "You were signed out everywhere else."})
}

func (s *Server) accountSessionsEnd(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	auth := s.opts.Services.Auth
	if form.Is("do", "all") {
		if err := auth.SignOutEverywhere(r.Context(), r.Principal); err != nil {
			return err
		}
		ClearSession(w)
		return s.Done(w, r, "/login", Flash{Lead: "You are signed out everywhere"})
	}
	if form.Is("do", "others") {
		list, err := auth.Sessions(r.Context(), r.Principal)
		if err != nil {
			return err
		}
		n := 0
		for _, x := range list {
			if x.Current {
				continue
			}
			if err := auth.EndSession(r.Context(), r.Principal, x.ID); err != nil && !errors.Is(err, core.ErrNotFound) {
				return err
			}
			n++
		}
		return s.Done(w, r, "/account", Flash{Lead: plural(n, "One other place is signed out", "%s other places are signed out")})
	}
	if err := auth.EndSession(r.Context(), r.Principal, form.Get("session")); err != nil {
		return err
	}
	return s.Done(w, r, "/account", Flash{Lead: "Signed out there", Text: "If that was not you, change your password now."})
}

// ---------- one-time codes ----------

// totpPage is the data of account-code.html: whether the code is on, and the picture for the
// app after somebody has asked for it.
type totpPage struct {
	Form  *Form
	Field Field
	// First is set on the way through the first start, Must when the console asks for the code.
	First, Must bool
	On, Forced  bool
	Left        int
	// Ready has the key in blocks of four, for a phone without a camera, and the code to
	// scan. Path is "" when the address does not fit into one.
	Ready  bool
	Secret Command
	Side   int
	Path   string
}

func (totpPage) Place() string { return "/account" }

// Gate: on the way through the first start nothing stands around the page.
func (p totpPage) Gate() bool { return p.First }

func firstStart(r *Request) bool {
	return r.URL.Query().Get("first") == "1" || r.PostForm.Get("first") == "1"
}

// totpPage says whether the code is on. Nothing begins before somebody presses the button: a
// GET changes nothing.
func (s *Server) totpPage(w http.ResponseWriter, r *Request) error {
	account, err := s.opts.Services.Auth.Account(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	u := account.User
	return s.Render(w, r, http.StatusOK, "account-code", "One-time code", totpPage{Form: NewForm(nil), First: firstStart(r), Must: r.Principal.Pending == core.PendingEnrolment, On: u.TOTPEnabled, Forced: account.CodesRequired, Left: u.RecoveryCodesLeft})
}

func (s *Server) totpBegin(w http.ResponseWriter, r *Request) error {
	if _, err := FormOf(r); err != nil {
		return err
	}
	return s.totpForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) totpForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	// Asked again, the service returns the secret that waits already.
	e, err := s.opts.Services.Auth.BeginTOTP(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Name("otp", "code", "the code")
	page := totpPage{Form: form, Ready: true, First: firstStart(r), Must: r.Principal.Pending == core.PendingEnrolment, Secret: newCommand(blocks(e.Secret, 4)), Field: form.Field(codeField)}
	if code, err := qr.Encode(e.URL); err == nil {
		page.Side, page.Path = qrPath(code)
	}
	return s.Render(w, r, status, "account-code", titleOf(form, "One-time code"), page)
}

// blocks puts a space behind every n characters.
func blocks(s string, n int) string {
	var out []string
	for len(s) > n {
		out, s = append(out, s[:n]), s[n:]
	}
	return strings.Join(append(out, s), " ")
}

// qrPath draws a QR code as one line per run of dark modules, for the path of
// an SVG with a stroke of 1. It has the light border of 4 modules that the
// standard asks for. The result has digits and the letters M, h and m only.
func qrPath(code *qr.Code) (side int, path string) {
	const border = 4
	var b strings.Builder
	for y := range code.Size {
		for x := 0; x < code.Size; x++ {
			from := x
			for code.Dark(x, y) {
				x++
			}
			if x > from {
				b.WriteString("M" + strconv.Itoa(from+border) + " " + strconv.Itoa(y+border) + ".5h" + strconv.Itoa(x-from))
			}
		}
	}
	return code.Size + 2*border, b.String()
}

func (s *Server) totpConfirm(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	codes, err := s.opts.Services.Auth.ConfirmTOTP(r.Context(), r.Principal, form.Get("otp"))
	if form.Refuse(slowed(err, "code")) {
		form.Forget("otp")
		return s.totpForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	return s.showCodes(w, r, codes)
}

// codesPage is the data of account-recovery.html. The codes are on this one answer and
// nowhere else.
type codesPage struct {
	Codes []string
	First bool
}

func (codesPage) Place() string { return "/account" }
func (p codesPage) Gate() bool  { return p.First }

func (s *Server) showCodes(w http.ResponseWriter, r *Request, codes []string) error {
	// Whoever had to set codes up first is free to go on now.
	must := r.Principal.Pending != core.PendingNothing
	r.Principal.Pending = core.PendingNothing
	return s.Render(w, r, http.StatusOK, "account-recovery", "Keep these codes", codesPage{codes, firstStart(r) || must})
}

func (s *Server) recoveryCodesNew(w http.ResponseWriter, r *Request) error {
	codes, err := s.opts.Services.Auth.NewRecoveryCodes(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.showCodes(w, r, codes)
}

var recoveryForm = regexp.MustCompile(`^[a-z0-9-]{6,30}$`)

// recoveryCodesFile gives the codes back that the page has shown, as a file.
// The console cannot look them up: it has only their hashes.
func (s *Server) recoveryCodesFile(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	codes := form.Values["shown"]
	if len(codes) == 0 || len(codes) > 20 {
		return core.Invalidf("", "There are no codes to save. Make new ones in your account.")
	}
	var b strings.Builder
	b.WriteString("Recovery codes for " + s.opts.PublicURL.Host + ", user " + core.Visible(r.Principal.Name, 100) + ", made on " + longDay(r.Now) + ".\r\nEach works once.\r\n\r\n")
	for _, c := range codes {
		if !recoveryForm.MatchString(c) {
			return core.Invalidf("", "This is no recovery code.")
		}
		b.WriteString(c + "\r\n")
	}
	out := &lazyFile{w: w, contentType: "text/plain; charset=utf-8", name: "provaset-recovery-codes.txt"}
	_, err = out.Write([]byte(b.String()))
	return ignoreWrite(err)
}

func (s *Server) totpDisable(w http.ResponseWriter, r *Request) error {
	if err := s.opts.Services.Auth.DisableTOTP(r.Context(), r.Principal); err != nil {
		return err
	}
	return s.Done(w, r, "/account", Flash{Lead: "The one-time code is off", Text: "Take the account out of the app on your phone too."})
}
