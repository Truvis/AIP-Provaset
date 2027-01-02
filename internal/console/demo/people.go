package demo

import (
	"cmp"
	"context"
	"encoding/csv"
	"io"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What signs a person in to the sample. These are not secrets: the sample
// holds nothing that is worth one.
const (
	Password = "sample password 41"
	Code     = "123456"
	// UsedCode is refused as a code that was used before, RecoveryCode stands
	// for each of the recovery codes.
	UsedCode     = "000000"
	RecoveryCode = "7hqk-m2vd"
	SetupToken   = "sample-setup-token"
)

type user struct {
	core.User
	enrolling bool
}

// session is one sign-in.
type session struct {
	user    *user
	made    time.Time
	proof   time.Time
	pending core.Pending
	ended   bool
	// seen, address and agent are for the list of sessions.
	seen           time.Time
	address, agent string
}

func (w *World) addPeople() {
	add := func(name, display string, roles core.Roles, code bool, last time.Time) *user {
		u := &user{User: core.User{ID: ID("user", name), Name: name, DisplayName: display, Roles: roles, TOTPEnabled: code, CreatedAt: begin, PasswordChangedAt: begin, LastLoginAt: last}}
		if code {
			u.RecoveryCodesLeft = 10
		}
		w.users = append(w.users, u)
		return u
	}
	const viewer, operator, reviewer, admin = core.RoleViewer, core.RoleOperator, core.RoleReviewer, core.RoleAdmin
	add("m.okafor", "M. Okafor", core.Roles{admin}, true, at(2026, 12, 25, 7, 12))
	add("t.brandt", "T. Brandt", core.Roles{admin}, true, at(2026, 12, 21, 9, 20))
	add("j.hale", "J. Hale", core.Roles{operator}, true, at(2026, 12, 25, 6, 48))
	add("s.iyer", "S. Iyer", core.Roles{operator}, false, at(2026, 12, 25, 5, 50))
	add("r.lindqvist", "R. Lindqvist", core.Roles{reviewer}, true, at(2026, 12, 24, 15, 2))
	add("a.moreau", "A. Moreau", core.Roles{reviewer, viewer}, true, at(2026, 12, 23, 10, 41))
	add("l.costa", "L. Costa", core.Roles{viewer}, false, at(2026, 12, 18, 13, 7))
	add("d.park", "D. Park", core.Roles{viewer}, false, time.Time{}).MustChangePassword = true
	add("audit-2026", "External audit 2026", core.Roles{core.RoleAuditor}, false, at(2026, 11, 2, 8, 15))
	add("t.nakamura", "T. Nakamura", core.Roles{core.RoleContributor}, false, at(2026, 12, 24, 10, 1))
	k := add("k.novak", "K. Novak", core.Roles{operator}, false, at(2026, 11, 30, 16, 22))
	k.Disabled = true
	okafor, hale := w.users[0], w.users[2]
	token := func(name, prefix string, roles core.Roles, by *user, used, ends time.Time) *core.APIToken {
		w.tokens = append(w.tokens, core.APIToken{ID: ID("token", name), Name: name, Prefix: prefix, Roles: roles, UserID: by.ID, UserName: by.Name, CreatedAt: ends.AddDate(0, 0, -365), ExpiresAt: ends, LastUsedAt: used})
		return &w.tokens[len(w.tokens)-1]
	}
	if w.opts.Size == Usual || w.opts.Size == Large {
		token("Data warehouse", "Zx91kT", core.Roles{viewer}, okafor, at(2026, 12, 25, 5, 30), at(2027, 6, 30, 0, 0)).LastUsedFrom = "10.10.0.88"
		token("Monitoring", "b4TnQe", core.Roles{viewer}, hale, at(2026, 12, 25, 7, 35), at(2027, 1, 3, 0, 0)).LastUsedFrom = "10.10.0.70"
		token("Ticket sync", "7Kq2Wd", core.Roles{operator}, okafor, at(2026, 12, 25, 7, 38), at(2027, 3, 31, 0, 0)).LastUsedFrom = "10.10.0.91"
		token("Import test", "mP0sVa", core.Roles{operator}, w.users[1], time.Time{}, at(2027, 3, 20, 0, 0))
		old := token("Old build job", "cc8LrY", core.Roles{viewer}, k, at(2026, 11, 30, 2, 14), at(2027, 2, 1, 0, 0))
		old.LastUsedFrom, old.RevokedAt = "10.50.3.7", at(2026, 12, 1, 8, 0)
	}
	w.openSession("m.okafor", firefox, "10.10.4.9", at(2026, 12, 25, 7, 12), at(2026, 12, 25, 7, 39))
	w.openSession("j.hale", firefox, "10.10.4.17", at(2026, 12, 25, 6, 48), at(2026, 12, 25, 7, 39))
	w.openSession("j.hale", iphone, "10.10.9.203", at(2026, 12, 25, 6, 15), at(2026, 12, 25, 6, 21))
	w.openSession("s.iyer", firefox, "10.10.4.31", at(2026, 12, 25, 5, 50), at(2026, 12, 25, 7, 31))
}

// person is a user as a record names one.
func (w *World) person(name string) core.Actor {
	for _, u := range w.users {
		if u.Name == name {
			return core.Actor{Kind: core.KindUser, ID: u.ID, Name: u.Name, DisplayName: u.DisplayName}
		}
	}
	return core.Actor{Kind: core.KindUser, ID: ID("user", name), Name: name}
}

func (w *World) user(id string) (*user, error) {
	i, err := find(w.users, "user", func(u *user) bool { return u.ID == id || u.Name == id })
	if err != nil {
		return nil, err
	}
	return w.users[i], nil
}

// SignIn makes a session for a user of the sample without a password, for the
// page that opens an estate and for tests. The value goes into the cookie.
func (w *World) SignIn(name string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	u, err := w.user(name)
	if err != nil {
		return "", err
	}
	return w.newSession(u, core.PendingNothing).Value, nil
}

// EndSessions ends every session, as when the time is over.
func (w *World) EndSessions() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.sessions {
		s.ended = true
	}
}

// AgeProof makes every proof of identity older than it may be.
func (w *World) AgeProof() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.sessions {
		s.proof = s.proof.Add(-28 * time.Minute)
	}
}

func (w *World) newSession(u *user, pending core.Pending) core.SignIn {
	if pending == core.PendingNothing && u.MustChangePassword {
		pending = core.PendingPassword
	}
	value := core.NewID() + core.NewID()
	w.sessions[value] = &session{user: u, made: w.now(), proof: w.now(), pending: pending, seen: w.now()}
	return core.SignIn{Value: value, ExpiresAt: time.Now().Add(8 * time.Hour), Principal: w.principal(value, core.Client{})}
}

func (w *World) principal(value string, c core.Client) core.Principal {
	s := w.sessions[value]
	return core.Principal{Kind: core.KindUser, ID: s.user.ID, Name: s.user.Name, DisplayName: s.user.DisplayName, Roles: s.user.Roles, UserID: s.user.ID, SessionHash: digest(value), Address: c.Address, ProofAt: s.proof, Pending: s.pending}
}

type setup struct {
	core.UnimplementedSetup
	services
}

// maxWrongTokens is after how many wrong setup tokens an address has to wait.
const maxWrongTokens = 3

func (s setup) Needed(ctx context.Context) (bool, error) {
	w, done := s.open(ctx)
	defer done()
	return len(w.users) == 0, nil
}

func (s setup) Begin(ctx context.Context) (string, error) { return "", nil }

func (s setup) CreateAdmin(ctx context.Context, in core.SetupRequest, c core.Client) (core.SignIn, error) {
	w, done := s.open(ctx)
	defer done()
	if w.wrongTokens >= maxWrongTokens {
		return core.SignIn{}, &core.Error{Code: core.CodeTooMany, Message: "Too many wrong tokens came from this address. Wait 40 seconds, then try again.", RetryAfter: 40 * time.Second}
	}
	var p core.Problems
	if in.Token != SetupToken {
		w.wrongTokens++
		p.Addf("token", "This is not the setup token of the running console. A restart makes a new one, so take the last one in the log.")
	}
	if in.DisplayName == "" {
		in.DisplayName = "Administrator"
	}
	p.Add(core.CheckUserName(in.Name))
	_, err := core.CheckDisplayName(in.DisplayName, in.Name)
	p.Add(err)
	p.Add(checkPassword("password", in.Password, in.Name))
	if err := p.Err(); err != nil {
		return core.SignIn{}, err
	}
	u := &user{User: core.User{ID: core.NewID(), Name: in.Name, DisplayName: in.DisplayName, Roles: core.Roles{core.RoleAdmin}, CreatedAt: w.now(), PasswordChangedAt: w.now(), LastLoginAt: w.now()}}
	w.users = append(w.users, u)
	w.addKeys()
	return w.newSession(u, core.PendingNothing), nil
}

func checkPassword(field, password, name string) error {
	if len([]rune(password)) < 12 {
		return core.Invalidf(field, "A password has at least 12 characters.")
	}
	if fold(password, name) == 0 {
		return core.Invalidf(field, "The password must not be the user name.")
	}
	return nil
}

type auth struct {
	core.UnimplementedAuth
	services
}

func unauthenticated(text string) error {
	return &core.Error{Code: core.CodeUnauthenticated, Message: text}
}

func (s auth) Login(ctx context.Context, name, password string, c core.Client) (core.SignIn, error) {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(name)
	if err == nil && password == Password && u.Disabled {
		return core.SignIn{}, &core.Error{Code: core.CodeUnauthenticated, Field: core.FieldAccount, Message: "This account is disabled. An administrator can enable it again."}
	}
	if err != nil || password != Password {
		return core.SignIn{}, &core.Error{Code: core.CodeUnauthenticated, Message: "The user name or the password is wrong. Try again in 4 seconds.", RetryAfter: 4 * time.Second}
	}
	u.LastLoginAt = w.now()
	if u.TOTPEnabled {
		return w.newSession(u, core.PendingCode), nil
	}
	return w.newSession(u, core.PendingNothing), nil
}

func (w *World) sessionOf(p core.Principal) (string, *session, error) {
	for value, s := range w.sessions {
		if digest(value) == p.SessionHash {
			return value, s, nil
		}
	}
	return "", nil, unauthenticated("Your session has ended. Sign in again.")
}

func (s auth) LoginCode(ctx context.Context, p core.Principal, code string, c core.Client) (core.SignIn, error) {
	w, done := s.open(ctx)
	defer done()
	old, x, err := w.sessionOf(p)
	if err != nil {
		return core.SignIn{}, err
	}
	switch code = strings.ReplaceAll(code, " ", ""); {
	case code == UsedCode:
		return core.SignIn{}, core.Invalidf("code", "This code was used already. Wait for the next one.")
	case code == RecoveryCode && x.user.RecoveryCodesLeft > 0:
		x.user.RecoveryCodesLeft--
	case code != Code:
		return core.SignIn{}, core.Invalidf("code", "This code does not fit. It may be older than 30 seconds, or the clock of your phone is wrong.")
	}
	delete(w.sessions, old)
	return w.newSession(x.user, core.PendingNothing), nil
}

func (s auth) Logout(ctx context.Context, p core.Principal) error {
	w, done := s.open(ctx)
	defer done()
	value, _, err := w.sessionOf(p)
	if err == nil {
		delete(w.sessions, value)
	}
	return nil
}

func (s auth) SignOutEverywhere(ctx context.Context, p core.Principal) error {
	w, done := s.open(ctx)
	defer done()
	for value, x := range w.sessions {
		if x.user.ID == p.UserID {
			delete(w.sessions, value)
		}
	}
	return nil
}

func (s auth) Session(ctx context.Context, value string, c core.Client, extend bool) (core.Principal, error) {
	w, done := s.open(ctx)
	defer done()
	x := w.sessions[value]
	if x == nil || x.ended || x.user.Disabled {
		return core.Principal{}, unauthenticated("Your session has ended. Sign in again.")
	}
	x.address, x.agent = c.Address, c.UserAgent
	if extend {
		x.seen = w.now()
	}
	return w.principal(value, c), nil
}

// Token accepts the prefix of a token of the sample as the whole token.
func (s auth) Token(ctx context.Context, value string, c core.Client) (core.Principal, error) {
	w, done := s.open(ctx)
	defer done()
	for i := range w.tokens {
		t := &w.tokens[i]
		if u, err := w.user(t.UserID); err == nil && t.Prefix == value && t.RevokedAt.IsZero() && !u.Disabled {
			t.LastUsedAt = w.now()
			return core.Principal{Kind: core.KindToken, ID: t.ID, Name: t.Name, Roles: t.Roles.Intersect(u.Roles), UserID: t.UserID, Address: c.Address}, nil
		}
	}
	return core.Principal{}, unauthenticated("This token is not valid, or no longer.")
}

func (s auth) Prove(ctx context.Context, p core.Principal, password string) (core.Principal, error) {
	w, done := s.open(ctx)
	defer done()
	_, x, err := w.sessionOf(p)
	if err != nil {
		return p, err
	}
	if password != Password {
		return p, core.Invalidf("password", "This is not your password. Nothing was changed.")
	}
	x.proof = w.now()
	p.ProofAt = x.proof
	return p, nil
}

func (s auth) ChangePassword(ctx context.Context, p core.Principal, current, next string, c core.Client) (core.SignIn, error) {
	w, done := s.open(ctx)
	defer done()
	_, x, err := w.sessionOf(p)
	if err != nil {
		return core.SignIn{}, err
	}
	var problems core.Problems
	if current != Password && !(current == "" && p.Pending == core.PendingPassword) {
		problems.Addf("current", "This is not your password. Nothing was changed.")
	}
	problems.Add(checkPassword("new", next, p.Name))
	if err := problems.Err(); err != nil {
		return core.SignIn{}, err
	}
	x.user.MustChangePassword, x.user.PasswordChangedAt = false, w.now()
	for value, y := range w.sessions {
		if y.user == x.user {
			delete(w.sessions, value)
		}
	}
	return w.newSession(x.user, core.PendingNothing), nil
}

func (s auth) BeginTOTP(ctx context.Context, p core.Principal) (core.TOTPEnrolment, error) {
	w, done := s.open(ctx)
	defer done()
	_, x, err := w.sessionOf(p)
	if err != nil {
		return core.TOTPEnrolment{}, err
	}
	x.user.enrolling = true
	const secret = "QZ7M4KXN2WTBY6JC5HRPD3VLGFSEAUO4"
	return core.TOTPEnrolment{Secret: secret, URL: "otpauth://totp/Provaset%20provaset.fennmark.example:" + p.Name + "?algorithm=SHA1&digits=6&issuer=Provaset%20provaset.fennmark.example&period=30&secret=" + secret}, nil
}

func recoveryCodes() []string {
	var out []string
	for range 10 {
		id := core.NewID()
		out = append(out, id[:5]+"-"+id[5:10])
	}
	return out
}

func (s auth) ConfirmTOTP(ctx context.Context, p core.Principal, code string) ([]string, error) {
	w, done := s.open(ctx)
	defer done()
	_, x, err := w.sessionOf(p)
	if err != nil {
		return nil, err
	}
	if !x.user.enrolling {
		return nil, core.Conflictf("Begin again: the secret was not made yet, or too long ago.")
	}
	if code != Code {
		return nil, core.Invalidf("code", "This code is not right. Type the code that the app shows now. If it is refused again, compare the clock of your phone: it may be at most 30 seconds off.")
	}
	x.user.enrolling, x.user.TOTPEnabled, x.user.RecoveryCodesLeft, x.pending = false, true, 10, core.PendingNothing
	return recoveryCodes(), nil
}

func (s auth) DisableTOTP(ctx context.Context, p core.Principal) error {
	w, done := s.open(ctx)
	defer done()
	_, x, err := w.sessionOf(p)
	if err = cmp.Or(p.RequireProof(w.now()), err); err != nil {
		return err
	}
	x.user.TOTPEnabled, x.user.RecoveryCodesLeft = false, 0
	return nil
}

func (s auth) NewRecoveryCodes(ctx context.Context, p core.Principal) ([]string, error) {
	w, done := s.open(ctx)
	defer done()
	return recoveryCodes(), p.RequireProof(w.now())
}

// ---------- users and tokens ----------

type users struct {
	core.UnimplementedUsers
	services
}

func (s users) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.User], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.User]{}, err
	}
	var out []core.User
	for _, u := range w.users {
		out = append(out, u.User)
	}
	return page("users", out, pg)
}

func (s users) Get(ctx context.Context, p core.Principal, id string) (core.User, error) {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(id)
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return core.User{}, err
	}
	return u.User, nil
}

func (s users) Create(ctx context.Context, p core.Principal, in core.NewUser) (core.User, string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now())); err != nil {
		return core.User{}, "", err
	}
	var problems core.Problems
	problems.Add(core.CheckUserName(in.Name))
	display, err := core.CheckDisplayName(in.DisplayName, in.Name)
	problems.Add(err)
	if len(in.Roles) == 0 {
		problems.Addf("roles", "Choose at least one role.")
	}
	if _, err := w.user(in.Name); err == nil {
		problems.Addf("name", "There is a user with this name already.")
	}
	if _, err := w.user(display); err == nil {
		problems.Addf("display_name", "Somebody signs in with this name. Take another one.")
	}
	if err := problems.Err(); err != nil {
		return core.User{}, "", err
	}
	u := &user{User: core.User{ID: core.NewID(), Name: in.Name, DisplayName: display, Roles: in.Roles, MustChangePassword: true, CreatedAt: w.now(), PasswordChangedAt: w.now()}}
	w.users = append(w.users, u)
	w.record(p, core.ActionUserCreate, "user", u.ID, u.Name, nil)
	return u.User, "one-time-" + core.NewID()[:12], nil
}

// lastAdmin refuses to leave the console without an admin.
func (w *World) lastAdmin(u *user) error {
	for _, x := range w.users {
		if x != u && !x.Disabled && !x.MustChangePassword && x.Roles.Has(core.RoleAdmin) {
			return nil
		}
	}
	return core.Conflictf("Nothing was changed. %s is the last admin who can sign in. Without an admin nobody could add a key or a user. Give another person the role admin first.", u.DisplayName)
}

func (s users) Update(ctx context.Context, p core.Principal, id string, in core.UserChange) (core.User, error) {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(id)
	if err = cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now()), err); err != nil {
		return core.User{}, err
	}
	if in.Disabled != nil && *in.Disabled || in.Roles != nil && !in.Roles.Has(core.RoleAdmin) {
		if u.Roles.Has(core.RoleAdmin) {
			if err := w.lastAdmin(u); err != nil {
				return core.User{}, err
			}
		}
	}
	if in.DisplayName != nil {
		display, err := core.CheckDisplayName(*in.DisplayName, u.Name)
		if err != nil {
			return core.User{}, err
		}
		u.DisplayName = display
	}
	u.Roles, u.Disabled = deref(in.Roles, u.Roles), deref(in.Disabled, u.Disabled)
	w.record(p, core.ActionUserUpdate, "user", u.ID, u.Name, nil)
	return u.User, nil
}

func (s users) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(id)
	if err = cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now()), err); err != nil {
		return err
	}
	if u.Roles.Has(core.RoleAdmin) {
		if err := w.lastAdmin(u); err != nil {
			return err
		}
	}
	w.users = slices.DeleteFunc(w.users, func(x *user) bool { return x == u })
	w.record(p, core.ActionUserDelete, "user", u.ID, u.Name, nil)
	return nil
}

func (s users) ResetPassword(ctx context.Context, p core.Principal, name string) (string, error) {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(name)
	if err = cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now()), err); err != nil {
		return "", err
	}
	u.MustChangePassword = true
	w.record(p, core.ActionUserResetPassword, "user", u.ID, u.Name, nil)
	return "one-time-" + core.NewID()[:12], nil
}

func (s users) Admins(ctx context.Context, p core.Principal) ([]string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	var out []string
	for _, u := range w.users {
		if !u.Disabled && u.Roles.Has(core.RoleAdmin) {
			out = append(out, u.DisplayName)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (s users) ResetTOTP(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	u, err := w.user(id)
	if err = cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now()), err); err != nil {
		return err
	}
	u.TOTPEnabled, u.RecoveryCodesLeft = false, 0
	w.record(p, core.ActionUserResetTOTP, "user", u.ID, u.Name, nil)
	return nil
}

type tokens struct {
	core.UnimplementedTokens
	services
}

func (s tokens) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.APIToken], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.APIToken]{}, err
	}
	return page("tokens", w.tokens, pg)
}

func (s tokens) Create(ctx context.Context, p core.Principal, in core.NewToken) (core.APIToken, string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := cmp.Or(p.Require(core.RoleAdmin), p.RequireProof(w.now())); err != nil {
		return core.APIToken{}, "", err
	}
	var problems core.Problems
	if n := len([]rune(strings.TrimSpace(in.Name))); n == 0 || n > core.MaxMachineName {
		problems.Addf("name", "A token needs a name with at most %d characters.", core.MaxMachineName)
	}
	if len(in.Roles) == 0 || len(in.Roles.Intersect(p.Roles)) != len(in.Roles) {
		problems.Addf("roles", "Choose a role that you have yourself.")
	}
	if !in.ExpiresAt.After(w.now()) || in.ExpiresAt.After(w.now().AddDate(1, 0, 1)) {
		problems.Addf("expires_at", "A token ends within a year.")
	}
	if err := problems.Err(); err != nil {
		return core.APIToken{}, "", err
	}
	text := core.NewID() + core.NewID()
	t := core.APIToken{ID: core.NewID(), Name: strings.TrimSpace(in.Name), Prefix: text[:6], Roles: in.Roles, UserID: p.UserID, UserName: p.Name, CreatedAt: w.now(), ExpiresAt: in.ExpiresAt}
	w.tokens = append(w.tokens, t)
	w.record(p, core.ActionTokenCreate, "token", t.ID, t.Name, nil)
	return t, text, nil
}

func (s tokens) Revoke(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.tokens, "token", func(t core.APIToken) bool { return t.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return err
	}
	if !w.tokens[i].RevokedAt.IsZero() {
		return core.Conflictf("This token was revoked already.")
	}
	w.tokens[i].RevokedAt = w.now()
	w.record(p, core.ActionTokenRevoke, "token", id, w.tokens[i].Name, nil)
	return nil
}

// ---------- audit log ----------

type audit struct {
	core.UnimplementedAudit
	services
}

func (w *World) addAudit() {
	add := func(t time.Time, by core.Actor, address string, action core.Action, kind, name string, outcome core.Outcome, details map[string]string) {
		w.audit = append(w.audit, core.AuditEntry{At: t, By: by, Address: address, Action: action, Object: objectOf(kind, name), Outcome: outcome, Details: details})
	}
	clock := func(day, h, m, s int) time.Time { return time.Date(2026, 12, day, h, m, s, 0, time.UTC) }
	okafor, hale, iyer, system := w.person("m.okafor"), w.person("j.hale"), w.person("s.iyer"), core.System("engine").Actor()
	const ok, denied, failed = core.OutcomeOK, core.OutcomeDenied, core.OutcomeFailed
	add(clock(25, 7, 39, 2), hale, "10.10.4.17", "report.create", "report", "Findings of the web machines", ok, nil)
	add(clock(25, 7, 31, 44), iyer, "10.10.4.31", core.ActionDenied, "route", "POST /host-keys/{id}/approve-changed", denied, map[string]string{"needs": "admin"})
	add(clock(25, 7, 20, 15), hale, "10.10.4.17", core.ActionHostKeyCompare, "machine", "legacy-billing-02", ok, map[string]string{"match": "yes"})
	add(clock(25, 7, 12, 8), okafor, "10.10.4.9", core.ActionLogin, "", "", ok, map[string]string{"with": "password and one-time code"})
	add(clock(25, 7, 11, 51), okafor, "10.10.4.9", core.ActionLoginFailed, "user", "m.okafor", failed, map[string]string{"why": "wrong one-time code"})
	add(clock(25, 6, 58, 30), core.Actor{Kind: core.KindToken, ID: ID("token", "Ticket sync"), Name: "Ticket sync"}, "10.10.0.91", "finding.change", "", "", ok, map[string]string{"findings": "3"})
	add(clock(25, 6, 48, 12), hale, "10.10.4.17", core.ActionLogin, "", "", ok, map[string]string{"with": "password and one-time code"})
	add(clock(25, 6, 2, 37), core.Actor{}, "198.51.100.23", core.ActionLoginFailed, "", "", failed, map[string]string{"why": "unknown name"})
	add(clock(25, 5, 0, 0), system, "", "scan.start", "scan", "Nightly scan", ok, map[string]string{"machines": itoa(len(w.machines))})
	add(clock(24, 15, 7, 33), w.person("r.lindqvist"), "10.10.4.40", "review.approve", "detection", "CVE-2024-47176", ok, nil)
	add(clock(24, 14, 5, 10), system, "", "content.pull", "content", "Version 42", ok, map[string]string{"key": "provaset-2026"})
	add(clock(24, 10, 22, 51), okafor, "10.10.4.9", core.ActionAuditExport, "", "", ok, map[string]string{"entries": "1204"})
	add(clock(24, 9, 40, 2), w.person("t.brandt"), "10.10.7.2", core.ActionTokenRevoke, "token", "Old build job", ok, nil)
	add(clock(22, 8, 31, 0), hale, "10.10.4.17", core.ActionMachineCreate, "machine", "dr-standby-01", ok, nil)
	for d := 23; d > 2; d-- {
		add(clock(d, 6, 50, d), hale, "10.10.4.17", core.ActionLogin, "", "", ok, map[string]string{"with": "password and one-time code"})
		add(clock(d, 5, 0, 0), system, "", "scan.start", "scan", "Nightly scan", ok, map[string]string{"machines": itoa(len(w.machines))})
	}
	slices.SortStableFunc(w.audit, func(a, b core.AuditEntry) int { return b.At.Compare(a.At) })
}

func (w *World) entries(f core.AuditFilter) []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range w.audit {
		area, whole := strings.CutSuffix(string(f.Action), ".")
		if (f.Action == "" || e.Action == f.Action || whole && strings.HasPrefix(string(e.Action), area+".")) && (f.ActorID == "" || f.ActorID == e.By.ID) && (f.ObjectID == "" || f.ObjectID == e.Object.ID) &&
			(f.Outcome == "" || f.Outcome == e.Outcome) && !e.At.Before(f.From) && (f.To.IsZero() || e.At.Before(f.To)) && auditMatches(e, f) {
			out = append(out, e)
		}
	}
	return out
}

func (s audit) List(ctx context.Context, p core.Principal, f core.AuditFilter, pg core.Page) (core.List[core.AuditEntry], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin, core.RoleAuditor); err != nil {
		return core.List[core.AuditEntry]{}, err
	}
	return page("audit", w.entries(f), pg)
}

func (s audit) Export(ctx context.Context, p core.Principal, f core.AuditFilter, out io.Writer) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin, core.RoleAuditor); err != nil {
		return err
	}
	c := csv.NewWriter(out)
	c.Write([]string{"time", "who", "address", "action", "what", "object", "outcome"})
	for _, e := range w.entries(f) {
		c.Write([]string{e.At.Format(time.RFC3339), e.By.Name, e.Address, string(e.Action), core.ActionLabel(e.Action), e.Object.Name, string(e.Outcome)})
	}
	c.Flush()
	w.record(p, core.ActionAuditExport, "", "", "", nil)
	return c.Error()
}

func (s audit) Record(ctx context.Context, e core.AuditEntry) error {
	w, done := s.open(ctx)
	defer done()
	w.audit = append([]core.AuditEntry{e}, w.audit...)
	return nil
}
