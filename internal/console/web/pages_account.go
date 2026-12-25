package web

import (
	"net/http"

	"provaset/internal/console/core"
)

// SetupForm makes the first admin.
type SetupForm struct {
	Token       Secret `form:"token" json:"-"`
	Name        string `form:"name" json:"name"`
	DisplayName string `form:"display_name" json:"display_name"`
	Password    Secret `form:"password" json:"-"`
	Repeat      Secret `form:"repeat" json:"-"`
}

// SetupPage is the page of the first start.
type SetupPage struct {
	Form     SetupForm `json:"form"`
	Problems Problems  `json:"problems"`
}

func (s *Server) setupPage(w http.ResponseWriter, r *Request) error {
	return s.Render(w, r, http.StatusOK, "setup", "Set up this console", SetupPage{})
}

func (s *Server) setup(w http.ResponseWriter, r *Request) error {
	var f SetupForm
	err := readForm(r, &f)
	if err == nil && f.Password != f.Repeat {
		err = core.Invalidf("repeat", "The two passwords are not the same.")
	}
	var in core.SignIn
	if err == nil {
		in, err = s.opts.Services.Setup.CreateAdmin(r.Context(), core.SetupRequest{Token: string(f.Token), Name: f.Name, DisplayName: f.DisplayName, Password: string(f.Password)}, r.Client)
	}
	if err != nil {
		return s.again(w, r, signInProblem(err), "setup", "Set up this console", func(p Problems) (any, error) { return SetupPage{f, p}, nil })
	}
	SetSession(w, in)
	SeeOther(w, r, "/")
	return nil
}

// signInProblem makes a refused password or token a problem of the form. The
// general handling of "unauthenticated" is a redirect to the login page, which
// is where this happens.
func signInProblem(err error) error {
	e := core.AsError(err)
	if e.Code != core.CodeUnauthenticated && e.Code != core.CodeForbidden {
		return err
	}
	return &core.Error{Code: core.CodeInvalid, Message: e.Message, Field: e.Field, RetryAfter: e.RetryAfter, Err: e.Err}
}

// LoginForm is name and password.
type LoginForm struct {
	Name     string `form:"name" json:"name"`
	Password Secret `form:"password" json:"-"`
	Next     string `form:"next" json:"next"`
}

// LoginPage is the page to sign in.
type LoginPage struct {
	Form     LoginForm `json:"form"`
	Problems Problems  `json:"problems"`
}

func (s *Server) loginPage(w http.ResponseWriter, r *Request) error {
	return s.Render(w, r, http.StatusOK, "login", "Sign in", LoginPage{Form: LoginForm{Next: SafeNext(r.URL.Query().Get("next"))}})
}

func (s *Server) login(w http.ResponseWriter, r *Request) error {
	var f LoginForm
	err := readForm(r, &f)
	f.Next = SafeNext(f.Next)
	var in core.SignIn
	if err == nil {
		in, err = s.opts.Services.Auth.Login(r.Context(), f.Name, string(f.Password), r.Client)
	}
	if err != nil {
		return s.again(w, r, signInProblem(err), "login", "Sign in", func(p Problems) (any, error) { return LoginPage{f, p}, nil })
	}
	SetSession(w, in)
	switch in.Principal.Pending {
	case core.PendingCode:
		SeeOther(w, r, withNextPath("/login/code", f.Next))
	case core.PendingNothing:
		SeeOther(w, r, f.Next)
	default:
		SeeOther(w, r, "/account")
	}
	return nil
}

// LoginCodeForm is a one-time code or a recovery code: the service tells them
// apart.
type LoginCodeForm struct {
	Code Secret `form:"code" json:"-"`
	Next string `form:"next" json:"next"`
}

// LoginCodePage asks for the one-time code after the password.
type LoginCodePage struct {
	Form     LoginCodeForm `json:"form"`
	Problems Problems      `json:"problems"`
}

func (s *Server) loginCodePage(w http.ResponseWriter, r *Request) error {
	return s.Render(w, r, http.StatusOK, "login-code", "Enter your one-time code", LoginCodePage{Form: LoginCodeForm{Next: SafeNext(r.URL.Query().Get("next"))}})
}

func (s *Server) loginCode(w http.ResponseWriter, r *Request) error {
	var f LoginCodeForm
	err := readForm(r, &f)
	f.Next = SafeNext(f.Next)
	var in core.SignIn
	if err == nil {
		in, err = s.opts.Services.Auth.LoginCode(r.Context(), r.Principal, string(f.Code), r.Client)
	}
	if err != nil {
		// A session that waited too long has ended: that one goes to the login.
		if core.AsError(err).Code == core.CodeUnauthenticated {
			return err
		}
		return s.again(w, r, err, "login-code", "Enter your one-time code", func(p Problems) (any, error) { return LoginCodePage{f, p}, nil })
	}
	SetSession(w, in)
	if in.Principal.Pending != core.PendingNothing {
		f.Next = "/account"
	}
	SeeOther(w, r, f.Next)
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *Request) error {
	if err := s.opts.Services.Auth.Logout(r.Context(), r.Principal); err != nil {
		return err
	}
	ClearSession(w)
	return done(w, r, "/login", "signed_out", 1)
}

// ReauthForm proves who somebody is, before an action that asks for it.
type ReauthForm struct {
	Password Secret `form:"password" json:"-"`
	Next     string `form:"next" json:"next"`
}

// ReauthPage asks for the password again.
type ReauthPage struct {
	Form     ReauthForm `json:"form"`
	Problems Problems   `json:"problems"`
}

func (s *Server) reauthPage(w http.ResponseWriter, r *Request) error {
	return s.Render(w, r, http.StatusOK, "reauth", "Enter your password again", ReauthPage{Form: ReauthForm{Next: SafeNext(r.URL.Query().Get("next"))}})
}

func (s *Server) reauth(w http.ResponseWriter, r *Request) error {
	var f ReauthForm
	err := readForm(r, &f)
	f.Next = SafeNext(f.Next)
	if err == nil {
		_, err = s.opts.Services.Auth.Prove(r.Context(), r.Principal, string(f.Password))
	}
	if err != nil {
		return s.again(w, r, signInProblem(err), "reauth", "Enter your password again", func(p Problems) (any, error) { return ReauthPage{f, p}, nil })
	}
	SeeOther(w, r, f.Next)
	return nil
}

// PasswordForm changes the own password. Current may stay empty right after a
// login with a one-time password.
type PasswordForm struct {
	Current Secret `form:"current" json:"-"`
	New     Secret `form:"new" json:"-"`
	Repeat  Secret `form:"repeat" json:"-"`
}

// AccountPage is the own account. Pending is set when the person has to do
// something before the console opens: "password" or "totp".
type AccountPage struct {
	Account  core.Account       `json:"account"`
	Pending  core.Pending       `json:"pending,omitempty"`
	Sessions []core.SessionInfo `json:"sessions"`
	// Password has the problems of the form for a new password.
	Password Problems `json:"password"`
}

func (s *Server) accountData(r *Request, p Problems) (AccountPage, error) {
	a, err := s.opts.Services.Auth.Account(r.Context(), r.Principal)
	if err != nil {
		return AccountPage{}, err
	}
	sessions, err := s.opts.Services.Auth.Sessions(r.Context(), r.Principal)
	return AccountPage{Account: a, Pending: r.Principal.Pending, Sessions: sessions, Password: p}, err
}

func (s *Server) accountPage(w http.ResponseWriter, r *Request) error {
	data, err := s.accountData(r, Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "account", "Your account", data)
}

func (s *Server) changePassword(w http.ResponseWriter, r *Request) error {
	var f PasswordForm
	err := readForm(r, &f)
	if err == nil && f.New != f.Repeat {
		err = core.Invalidf("repeat", "The two passwords are not the same.")
	}
	var in core.SignIn
	if err == nil {
		in, err = s.opts.Services.Auth.ChangePassword(r.Context(), r.Principal, string(f.Current), string(f.New), r.Client)
	}
	if err != nil {
		return s.again(w, r, err, "account", "Your account", func(p Problems) (any, error) { return s.accountData(r, p) })
	}
	SetSession(w, in)
	return done(w, r, "/account", "password_changed", 1)
}

// EndSessionForm ends one session by its id, or every session of the user
// when ID is empty, this one included.
type EndSessionForm struct {
	ID string `form:"id" json:"id"`
}

func (s *Server) endOwnSession(w http.ResponseWriter, r *Request) error {
	var f EndSessionForm
	if err := readForm(r, &f); err != nil {
		return err
	}
	if f.ID != "" {
		if err := s.opts.Services.Auth.EndSession(r.Context(), r.Principal, f.ID); err != nil {
			return err
		}
		return done(w, r, "/account", "session_ended", 1)
	}
	if err := s.opts.Services.Auth.SignOutEverywhere(r.Context(), r.Principal); err != nil {
		return err
	}
	ClearSession(w)
	return done(w, r, "/login", "signed_out", 1)
}

// AccountCodePage sets one-time codes up. Secret and Picture are shown until
// a code confirms them, and only to the session that asked for them.
type AccountCodePage struct {
	Secret string `json:"secret"`
	URL    string `json:"url"`
	// Picture is a PNG file. A page shows it with the function "picture".
	Picture  []byte   `json:"picture"`
	Problems Problems `json:"problems"`
}

// CodeForm confirms that the app makes the right codes.
type CodeForm struct {
	Code Secret `form:"code" json:"-"`
}

func (s *Server) beginCodes(w http.ResponseWriter, r *Request) error {
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	return s.showCodes(w, r, nil)
}

// showCodes shows the secret. BeginTOTP returns the same one until it is
// confirmed, so a mistyped code does not make the person start again.
func (s *Server) showCodes(w http.ResponseWriter, r *Request, problem error) error {
	data := func(p Problems) (any, error) {
		e, err := s.opts.Services.Auth.BeginTOTP(r.Context(), r.Principal)
		return AccountCodePage{Secret: e.Secret, URL: e.URL, Picture: e.Picture, Problems: p}, err
	}
	if problem != nil {
		return s.again(w, r, problem, "account-code", "Set up the one-time code", data)
	}
	d, err := data(Problems{})
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "account-code", "Set up the one-time code", d)
}

// RecoveryCodesPage shows the ten recovery codes, once.
type RecoveryCodesPage struct {
	Codes []string `json:"codes"`
	// Replaced is true when they took the place of older ones.
	Replaced bool `json:"replaced"`
}

func (s *Server) confirmCodes(w http.ResponseWriter, r *Request) error {
	var f CodeForm
	err := readForm(r, &f)
	var codes []string
	if err == nil {
		codes, err = s.opts.Services.Auth.ConfirmTOTP(r.Context(), r.Principal, string(f.Code))
	}
	if err != nil {
		return s.showCodes(w, r, err)
	}
	return s.Render(w, r, http.StatusOK, "account-recovery", "The one-time code is on", RecoveryCodesPage{Codes: codes})
}

func (s *Server) disableCodes(w http.ResponseWriter, r *Request) error {
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	if err := s.opts.Services.Auth.DisableTOTP(r.Context(), r.Principal); err != nil {
		return err
	}
	return done(w, r, "/account", "codes_off", 1)
}

func (s *Server) newRecoveryCodes(w http.ResponseWriter, r *Request) error {
	if err := readForm(r, &struct{}{}); err != nil {
		return err
	}
	codes, err := s.opts.Services.Auth.NewRecoveryCodes(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "account-recovery", "New recovery codes", RecoveryCodesPage{Codes: codes, Replaced: true})
}
