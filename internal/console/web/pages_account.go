package web

import (
	"cmp"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/qr"
)

// The account of the person who is signed in.

// accountPage is the data of pages/account.html.
type accountPage struct {
	Form   *Form
	Fields map[string]Field
	User   core.User
	Roles  string
	// Teams are those of the person, each with its machines, or its page for an
	// admin.
	Teams []Pair
	// Sessions are where the person is signed in.
	Sessions []sessionRow
	// Must is what has to be done before anything else: "password" or "totp".
	// The page then has nothing but that.
	Must core.Pending
	// Forced: the configuration does not let this person switch codes off.
	Forced bool
	Limits string
}

// sessionRow is one session in a list.
type sessionRow struct {
	ID, Browser, Address string
	Current              bool
	Since, Seen          time.Time
}

func sessionRows(list []core.SessionInfo) []sessionRow {
	out := make([]sessionRow, len(list))
	for i, x := range list {
		out[i] = sessionRow{x.ID, browserName(x.UserAgent), core.Visible(x.Address, 60), x.Current, x.CreatedAt, x.LastSeenAt}
	}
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

// roleNames writes roles for people: "Reviewer, viewer".
func roleNames(roles core.Roles) string {
	var names []string
	for _, r := range roles {
		names = append(names, string(r))
	}
	if len(names) == 0 {
		return "None"
	}
	return sentence(strings.Join(names, ", "))
}

// sessionLimits is the sentence about when a session ends by itself.
func (s *Server) sessionLimits() string {
	idle, all := s.opts.IdleLimit, s.opts.SessionLimit
	switch {
	case idle > 0 && all > 0:
		return "After " + lengthOf(idle) + " without activity a session ends by itself, and always after " + lengthOf(all) + "."
	case idle > 0:
		return "After " + lengthOf(idle) + " without activity a session ends by itself."
	}
	return "Without activity a session ends by itself."
}

const passwordHint = "At least 12 characters. A sentence is easier to remember than signs. Not your name, not the word Provaset, not one of the common ones."

func (s *Server) accountPage(w http.ResponseWriter, r *Request) error {
	return s.accountForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) accountForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, auth := r.Context(), r.Principal, s.opts.Services.Auth
	form.Name("old", "current", "the password now")
	form.Name("new", "new", "the new password")
	form.Name("rep", "again", "the repeated password")
	page := accountPage{Form: form, Must: p.Pending, Limits: s.sessionLimits(), Fields: fieldsOf(form,
		Field{ID: "old", Label: "Password now", Type: "password", InputClass: "mid2", Autocomplete: "current-password", Required: true},
		Field{ID: "new", Label: "New password", Type: "password", InputClass: "mid2", Hint: passwordHint, Autocomplete: "new-password", MinLength: 12, Required: true},
		Field{ID: "rep", Label: "New password again", Type: "password", InputClass: "mid2", Autocomplete: "new-password", MinLength: 12, Required: true})}
	account, err := auth.Account(ctx, p)
	if err != nil {
		return err
	}
	page.User, page.Roles, page.Forced = account.User, roleNames(account.User.Roles), account.CodesRequired
	title := "Your account"
	switch page.Must {
	case core.PendingPassword:
		title = "Choose a password of your own"
	case core.PendingEnrolment:
		title = "Set up the one-time code"
	default:
		list, err := auth.Sessions(ctx, p)
		if err != nil {
			return err
		}
		page.Sessions = sessionRows(list)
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
	}
	return s.Render(w, r, status, "account", titleOf(form, title), page)
}

func (s *Server) accountPassword(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	form.Lead = "Your password was not changed."
	var problems core.Problems
	if form.Values.Get("new") != form.Values.Get("rep") {
		problems.Addf("again", "This is not the same password as above.")
	}
	var in core.SignIn
	if err = problems.Err(); err == nil {
		in, err = s.opts.Services.Auth.ChangePassword(r.Context(), r.Principal, form.Values.Get("old"), form.Values.Get("new"), r.Client)
	}
	if form.Refuse(slowed(err, "current")) {
		return s.accountForm(w, r, statusOf(err), form)
	}
	if err != nil {
		return err
	}
	SetSession(w, in)
	if in.Principal.Pending == core.PendingNothing && r.Principal.Pending != core.PendingNothing {
		return s.Done(w, r, "/", Flash{Lead: "Your password was changed.", Text: "The one-time password does not work any more."})
	}
	return s.Done(w, r, "/account", Flash{Lead: "Your password was changed.", Text: "Your sessions on other devices were ended. This one goes on."})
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
		return s.Done(w, r, "/login", Flash{Lead: "You are signed out everywhere."})
	}
	if err := auth.EndSession(r.Context(), r.Principal, form.Get("session")); err != nil {
		return err
	}
	return s.Done(w, r, "/account", Flash{Lead: "The session was ended.", Text: "If you did not know it, change your password now."})
}

// ---------- one-time codes ----------

// totpPage is the data of pages/account-code.html.
type totpPage struct {
	Form  *Form
	Field Field
	// Secret is the key in blocks of four, for a phone without a camera.
	Secret Command
	// Side and Path draw the QR code. They are "" when the address does not fit
	// into one.
	Side int
	Path string
}

func (totpPage) Place() string { return "/account" }

func (s *Server) totpBegin(w http.ResponseWriter, r *Request) error {
	return s.totpForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) totpForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	// Asked again, the service returns the secret that waits already.
	e, err := s.opts.Services.Auth.BeginTOTP(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Name("otp", "code", "the code")
	page := totpPage{Form: form, Secret: newCommand(blocks(e.Secret, 4)), Field: form.Field(codeField("Code from the app", sixDigits))}
	if code, err := qr.Encode(e.URL); err == nil {
		page.Side, page.Path = qrPath(code)
	}
	return s.Render(w, r, status, "account-code", titleOf(form, "Set up the one-time code"), page)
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
	return s.showCodes(w, r, codes, "Save these ten codes", "The one-time code is on. Each of these signs you in once when you do not have your phone. They are shown only now.")
}

// codesPage is the data of pages/account-recovery.html. The codes are on this
// one answer and nowhere else.
type codesPage struct {
	Title, Text string
	Codes       []string
}

func (codesPage) Place() string { return "/account" }

func (s *Server) showCodes(w http.ResponseWriter, r *Request, codes []string, title, text string) error {
	// Whoever had to set codes up first is free to go on now.
	r.Principal.Pending = core.PendingNothing
	return s.Render(w, r, http.StatusOK, "account-recovery", "Recovery codes", codesPage{title, text, codes})
}

func (s *Server) recoveryCodesNew(w http.ResponseWriter, r *Request) error {
	codes, err := s.opts.Services.Auth.NewRecoveryCodes(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.showCodes(w, r, codes, "Save these ten codes", "They are new, and the old ones do not work any more. Each signs you in once when you do not have your phone. They are shown only now.")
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
		return core.Invalidf("", "There are no codes to save. Make new ones on the page of your account.")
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
	return s.Done(w, r, "/account", Flash{Lead: "The one-time code is off.", Text: "Take the account out of the app on your phone too. It shows codes that no longer work."})
}
