package auth

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"provaset/internal/console/core"
)

func TestSetup(t *testing.T) {
	w := newWorld(t)
	if needed, err := w.Setup.Needed(ctx); !needed || err != nil {
		t.Fatalf("a new console: %v, %v", needed, err)
	}
	token, err := w.Setup.Begin(ctx)
	check(t, err)
	if len(token) != 26 {
		t.Errorf("the token is %q", token)
	}
	if again, _ := w.Setup.Begin(ctx); again != token {
		t.Error("asked again, the console names another token")
	}
	form := core.SetupRequest{Token: "aaaa", Name: "m.okafor", DisplayName: "M. Okafor", Password: goodPassword}
	stranger := core.Client{Address: "198.51.100.9"}

	// Without the token nobody claims the console, and trying gets slow.
	for i, want := range []time.Duration{0, 0, 2, 4, 8} {
		form.Token = []string{"", token[:25], token + "a", "a" + token[1:], strings.Repeat("x", 100_000)}[i]
		if form.Token == token {
			form.Token = "b" + token[1:]
		}
		_, err := w.Setup.CreateAdmin(ctx, form, stranger)
		if e := wantCode(t, err, core.CodeInvalid, "setup token"); e.Field != "token" || e.RetryAfter != want*time.Second {
			t.Errorf("try %d: %+v", i, e)
		}
		if want > 0 {
			_, err := w.Setup.CreateAdmin(ctx, form, stranger)
			if e := wantCode(t, err, core.CodeTooMany); e.Field != "token" {
				t.Errorf("during the wait: %+v", e)
			}
			// The right token does not wait for the wrong ones of somebody else behind the same
			// address. What is wrong here is only the password.
			_, err = w.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: "m.okafor", DisplayName: "M. Okafor", Password: "short"}, stranger)
			if e := wantCode(t, err, core.CodeInvalid); e.Field != "password" {
				t.Errorf("the right token during the wait: %+v", e)
			}
		}
		w.pass(want * time.Second)
	}
	if n := len(w.auditLog(core.AuditFilter{Action: core.ActionSetupFailed})); n != 5 {
		t.Errorf("%d failed tries in the log", n)
	}
	if needed, _ := w.Setup.Needed(ctx); !needed {
		t.Fatal("somebody has claimed the console")
	}

	// With the token, every problem is named at once.
	// Somebody who has the token and mistypes the rest does not have to wait.
	for range 5 {
		_, err = w.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: "a b", DisplayName: "\u202e", Password: "short"}, desk)
		if got := wantCode(t, err, core.CodeInvalid).FieldErrors(); len(got) != 3 {
			t.Errorf("problems: %+v", got)
		}
	}

	form.Token = " " + strings.ToUpper(token[:10]) + " " + token[10:] + "\n" // copied with spaces
	in, err := w.Setup.CreateAdmin(ctx, form, desk)
	check(t, err)
	p, err := w.session(in)
	check(t, err)
	if p.Name != "m.okafor" || p.DisplayName != "M. Okafor" || !slices.Equal(p.Roles, core.Roles{core.RoleAdmin}) || p.Pending != "" || p.RequireProof(w.time) != nil {
		t.Errorf("the first admin is %+v", p)
	}
	// It works once, also after a restart.
	for range 2 {
		if token, err := w.Setup.Begin(ctx); token != "" || err != nil {
			t.Errorf("a token after the setup: %q, %v", token, err)
		}
		_, err = w.Setup.CreateAdmin(ctx, form, desk)
		wantCode(t, err, core.CodeNotFound)
		form.Token = ""
		_, err = w.Setup.CreateAdmin(ctx, form, desk)
		wantCode(t, err, core.CodeNotFound)
		w.restart()
	}
	w.wantNowhere(token, goodPassword, in.Value)
}

// TestSetupWithoutAToken: before the console has made its token, and after it
// has forgotten it, an empty one is not the right one.
func TestSetupWithoutAToken(t *testing.T) {
	w := newWorld(t)
	for _, token := range []string{"", " "} {
		_, err := w.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: "m.okafor", Password: goodPassword}, desk)
		wantCode(t, err, core.CodeInvalid, "setup token")
	}
}

func TestSetupDefaults(t *testing.T) {
	for name, want := range map[string]string{"root": "Administrator", "Administrator": "First administrator"} {
		w := newWorld(t)
		token, err := w.Setup.Begin(ctx)
		check(t, err)
		in, err := w.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: name, Password: goodPassword}, desk)
		check(t, err)
		if in.Principal.DisplayName != want {
			t.Errorf("%s is called %q in reports", name, in.Principal.DisplayName)
		}
	}
}

// TestSetupRace: two people with the token at the same moment.
func TestSetupRace(t *testing.T) {
	w := newWorld(t)
	token, err := w.Setup.Begin(ctx)
	check(t, err)
	var made atomic.Int32
	var wg sync.WaitGroup
	for _, name := range []string{"anna", "ben", "carla", "dora", "emil"} {
		wg.Go(func() {
			c := core.Client{Address: "10.0.0." + name}
			if _, err := w.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: name, Password: goodPassword}, c); err == nil {
				made.Add(1)
			} else if !errors.Is(err, core.ErrNotFound) && core.AsError(err).Code != core.CodeInvalid {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if made.Load() != 1 {
		t.Errorf("%d first admins", made.Load())
	}
}

func TestSessionLimits(t *testing.T) {
	w := newWorld(t)
	w.admin()
	in := w.login("M.Okafor", goodPassword, desk) // the case does not matter
	if in.ExpiresAt != w.time.Add(8*time.Hour) || len(in.Value) != 43 {
		t.Errorf("the session is %+v", in)
	}
	use := func(extend bool) error { _, err := w.Auth.Session(ctx, in.Value, desk, extend); return err }

	// Activity keeps it alive, and a page that asks for the progress does not.
	for range 4 {
		w.pass(29 * time.Minute)
		check(t, use(true))
	}
	w.pass(29 * time.Minute)
	check(t, use(false))
	w.pass(time.Minute)
	wantCode(t, use(true), core.CodeUnauthenticated, "ended")

	// The absolute limit holds for somebody who never stops.
	in = w.login("m.okafor", goodPassword, desk)
	for range 47 {
		w.pass(10 * time.Minute)
		check(t, use(true))
	}
	w.pass(10*time.Minute - time.Millisecond)
	check(t, use(true))
	w.pass(time.Millisecond)
	wantCode(t, use(true), core.CodeUnauthenticated)

	// Activity is written at most once a minute, and never makes a session
	// last longer than the limit.
	in = w.login("m.okafor", goodPassword, desk)
	w.pass(59 * time.Second)
	check(t, use(true))
	if s, _ := w.Auth.Sessions(ctx, in.Principal); len(s) != 1 || !s[0].LastSeenAt.Equal(w.time.Add(-59*time.Second)) || !s[0].ExpiresAt.Equal(s[0].LastSeenAt.Add(30*time.Minute)) {
		t.Errorf("sessions: %+v", s)
	}
	w.pass(30*time.Minute - 59*time.Second)
	wantCode(t, use(true), core.CodeUnauthenticated)

	for _, value := range []string{"", "x", in.Value + "A", in.Value[:42], in.Value[:42] + "?", strings.Repeat("A", 43), strings.Repeat("A", 1<<20)} {
		_, err := w.Auth.Session(ctx, value, desk, true)
		wantCode(t, err, core.CodeUnauthenticated)
	}
	w.wantNowhere(in.Value)
	// Old sessions are cleared out by the next login.
	w.pass(24 * time.Hour)
	w.login("m.okafor", goodPassword, desk)
	var left []core.Session
	check(t, w.store.View(ctx, func(r core.Reader) (err error) { left, err = r.SessionsOfUser(ctx, in.Principal.UserID); return err }))
	if len(left) != 1 {
		t.Errorf("%d sessions are stored", len(left))
	}
}

func TestSessionsOfAUser(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	w.user(admin.Principal, "j.hale", core.RoleOperator)
	laptop := w.login("j.hale", goodPassword, core.Client{Address: "10.10.4.17", UserAgent: "Firefox\u202e"})
	w.pass(time.Minute)
	phone := w.login("j.hale", goodPassword, core.Client{Address: "10.10.9.203", UserAgent: "Safari"})
	if laptop.Value == phone.Value {
		t.Fatal("two logins have one session")
	}
	list, err := w.Auth.Sessions(ctx, laptop.Principal)
	check(t, err)
	if len(list) != 2 || list[0].Current || !list[1].Current || list[0].Address != "10.10.9.203" || list[1].UserAgent != "Firefox[U+202E]" || !core.ValidID(list[0].ID) || list[0].ID == list[1].ID {
		t.Fatalf("sessions: %+v", list)
	}
	// Nobody ends the session of somebody else over the own account.
	theirs, err := w.Auth.Sessions(ctx, admin.Principal)
	check(t, err)
	wantCode(t, w.Auth.EndSession(ctx, laptop.Principal, theirs[0].ID), core.CodeNotFound)
	wantCode(t, w.Auth.EndSession(ctx, laptop.Principal, ""), core.CodeNotFound)
	check(t, w.Auth.EndSession(ctx, laptop.Principal, list[0].ID))
	if _, err := w.session(phone); err == nil {
		t.Error("the session on the phone goes on")
	}
	if _, err := w.session(laptop); err != nil {
		t.Error(err)
	}
	check(t, w.Auth.Logout(ctx, laptop.Principal))
	if _, err := w.session(laptop); err == nil {
		t.Error("the session goes on after signing out")
	}

	// Sign out everywhere, and the same by an admin.
	for _, end := range []func(core.Principal) error{
		func(p core.Principal) error { return w.Auth.SignOutEverywhere(ctx, p) },
		func(p core.Principal) error { return w.Users.EndSessions(ctx, admin.Principal, p.UserID, "") },
	} {
		a, b := w.login("j.hale", goodPassword, desk), w.login("j.hale", goodPassword, desk)
		check(t, end(a.Principal))
		for _, in := range []core.SignIn{a, b} {
			if _, err := w.session(in); err == nil {
				t.Error("a session goes on")
			}
		}
	}
	if _, err := w.session(admin); err != nil {
		t.Errorf("the session of somebody else has ended: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	w := newWorld(t)
	w.admin()
	here, there := w.login("m.okafor", goodPassword, desk), w.login("m.okafor", goodPassword, desk)
	const next = "another tram, another harbour"

	_, err := w.Auth.ChangePassword(ctx, here.Principal, "not my password", "short", desk)
	if got := wantCode(t, err, core.CodeInvalid).FieldErrors(); len(got) != 2 || got[0].Field != "new" || got[1].Field != "current" {
		t.Errorf("problems: %+v", got)
	}
	w.pass(time.Second)
	_, err = w.Auth.ChangePassword(ctx, here.Principal, "", next, desk) // only after a one-time password
	wantCode(t, err, core.CodeInvalid, "not your password")
	w.pass(2 * time.Second)
	_, err = w.Auth.ChangePassword(ctx, here.Principal, goodPassword, goodPassword, desk)
	wantCode(t, err, core.CodeInvalid, "the password that you have now")
	if _, err := w.session(there); err != nil {
		t.Errorf("a change that failed has ended a session: %v", err)
	}

	in, err := w.Auth.ChangePassword(ctx, here.Principal, goodPassword, next, desk)
	check(t, err)
	for _, old := range []core.SignIn{here, there} {
		if _, err := w.session(old); err == nil {
			t.Error("an old session goes on")
		}
	}
	if p, err := w.session(in); err != nil || p.RequireProof(w.time) != nil {
		t.Errorf("the new session: %+v, %v", p, err)
	}
	_, err = w.Auth.Login(ctx, "m.okafor", goodPassword, desk)
	wantCode(t, err, core.CodeUnauthenticated)
	w.pass(time.Second)
	w.login("m.okafor", next, desk)
	// A session that was ended cannot change the password any more.
	_, err = w.Auth.ChangePassword(ctx, here.Principal, next, "a third tram to the sea", desk)
	wantCode(t, err, core.CodeUnauthenticated)
	w.login("m.okafor", next, desk)
	w.wantNowhere(goodPassword, next, "not my password")
}

func TestOldHashIsUpgraded(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	hashOf := func() string {
		var u core.UserAuth
		check(t, w.store.View(ctx, func(r core.Reader) (err error) { u, err = r.UserAuth(ctx, admin.Principal.UserID); return err }))
		return u.PasswordHash
	}
	before := hashOf()
	w.opts.params = params{memory: 128, passes: 2, lanes: 1}
	w.restart()
	w.fails("m.okafor", desk)
	if hashOf() != before {
		t.Error("a wrong password has changed the hash")
	}
	w.pass(time.Minute)
	w.login("m.okafor", goodPassword, desk)
	after := hashOf()
	if !strings.Contains(after, "$m=128,t=2,p=1$") {
		t.Errorf("the hash is %s", after)
	}
	w.login("m.okafor", goodPassword, desk)
	if hashOf() != after {
		t.Error("the hash is made again at every login")
	}
	if _, err := w.session(admin); err != nil {
		t.Errorf("the upgrade has ended a session: %v", err)
	}
}

func TestProve(t *testing.T) {
	w := newWorld(t)
	in := w.admin()
	w.pass(11 * time.Minute)
	p, err := w.Auth.Session(ctx, in.Value, desk, true)
	check(t, err)
	wantCode(t, p.RequireProof(w.time), core.CodeProofRequired)
	_, err = w.Auth.Prove(ctx, p, "a wrong password")
	if e := wantCode(t, err, core.CodeInvalid, "This is not your password. Nothing was changed."); e.Field != "password" {
		t.Errorf("%+v", e)
	}
	if p, _ := w.session(in); p.RequireProof(w.time) == nil {
		t.Error("a wrong password is a proof")
	}
	// A stolen session does not help to find the password.
	_, err = w.Auth.Prove(ctx, p, goodPassword)
	wantCode(t, err, core.CodeTooMany)
	w.pass(time.Second)
	p, err = w.Auth.Prove(ctx, p, goodPassword)
	check(t, err)
	check(t, p.RequireProof(w.time))
	p, err = w.session(in)
	check(t, err)
	check(t, p.RequireProof(w.time.Add(10*time.Minute)))
	wantCode(t, p.RequireProof(w.time.Add(10*time.Minute+time.Second)), core.CodeProofRequired)
	if n := len(w.auditLog(core.AuditFilter{Action: core.ActionProofFailed, ActorID: p.ID})); n != 1 {
		t.Errorf("%d failed proofs in the log", n)
	}
	check(t, w.Auth.Logout(ctx, p))
	_, err = w.Auth.Prove(ctx, p, goodPassword)
	wantCode(t, err, core.CodeUnauthenticated)
}

func TestOneTimeCodes(t *testing.T) {
	w := newWorld(t)
	first := w.admin()
	p := first.Principal
	e, err := w.Auth.BeginTOTP(ctx, p)
	check(t, err)
	if again, _ := w.Auth.BeginTOTP(ctx, p); !reflect.DeepEqual(again, e) || len(e.Secret) != 32 || !strings.Contains(e.URL, e.Secret) {
		t.Errorf("enrolment: %+v, then %+v", e, again)
	}
	// Another session of the same user, maybe a stolen one, gets another
	// secret and cannot confirm with this one.
	other := w.login("m.okafor", goodPassword, desk)
	theirs, err := w.Auth.BeginTOTP(ctx, other.Principal)
	check(t, err)
	if theirs.Secret == e.Secret {
		t.Error("two sessions see one secret")
	}
	secret, err := secretText.DecodeString(e.Secret)
	check(t, err)
	_, err = w.Auth.ConfirmTOTP(ctx, other.Principal, w.code(secret, 0))
	wantCode(t, err, core.CodeInvalid)
	for _, code := range []string{"", "123", w.code(secret, 5), "abcdef"} {
		_, err := w.Auth.ConfirmTOTP(ctx, p, code)
		if e := wantCode(t, err, core.CodeInvalid); e.Field != "code" {
			t.Errorf("%+v", e)
		}
	}
	if in := w.login("m.okafor", goodPassword, desk); in.Principal.Pending != "" {
		t.Error("codes are asked for before they are confirmed")
	}
	recovery, err := w.Auth.ConfirmTOTP(ctx, p, w.code(secret, 0)[:3]+" "+w.code(secret, 0)[3:])
	check(t, err)
	if len(recovery) != 10 || len(slices.Compact(slices.Sorted(slices.Values(recovery)))) != 10 || len(recovery[0]) != 9 {
		t.Errorf("recovery codes: %v", recovery)
	}
	_, err = w.Auth.BeginTOTP(ctx, p)
	wantCode(t, err, core.CodeConflict)
	_, err = w.Auth.ConfirmTOTP(ctx, other.Principal, "123456")
	wantCode(t, err, core.CodeConflict)

	// The password alone opens nothing but the page for the code.
	in := w.login("m.okafor", goodPassword, desk)
	if in.Principal.Pending != core.PendingCode || in.ExpiresAt != w.time.Add(codePendingLife) {
		t.Fatalf("after the password: %+v", in)
	}
	pending, err := w.session(in)
	check(t, err)
	for name, err := range map[string]error{
		"a role": pending.Require(core.RoleViewer),
		"the password": func() error {
			_, err := w.Auth.ChangePassword(ctx, pending, goodPassword, "another tram, another harbour", desk)
			return err
		}(),
		"a proof":           func() error { _, err := w.Auth.Prove(ctx, pending, goodPassword); return err }(),
		"codes off":         w.Auth.DisableTOTP(ctx, pending),
		"recovery codes":    func() error { _, err := w.Auth.NewRecoveryCodes(ctx, pending); return err }(),
		"the sessions":      func() error { _, err := w.Auth.Sessions(ctx, pending); return err }(),
		"ending a session":  w.Auth.EndSession(ctx, pending, "x"),
		"ending all":        w.Auth.SignOutEverywhere(ctx, pending),
		"a list of users":   func() error { _, err := w.Users.List(ctx, pending, core.Page{}); return err }(),
		"a token":           func() error { _, _, err := w.Tokens.Create(ctx, pending, core.NewToken{}); return err }(),
		"another enrolment": func() error { _, err := w.Auth.BeginTOTP(ctx, pending); return err }(),
	} {
		if core.AsError(err) == nil || core.AsError(err).Code != core.CodeCodeRequired {
			t.Errorf("%s before the code: %v", name, err)
		}
	}
	// The code that confirmed the secret is used up.
	_, err = w.Auth.LoginCode(ctx, pending, w.code(secret, 0), desk)
	wantCode(t, err, core.CodeInvalid, "used already")
	w.pass(30 * time.Second)
	done, err := w.Auth.LoginCode(ctx, pending, w.code(secret, 0), desk)
	check(t, err)
	if done.Value == in.Value || done.Principal.Pending != "" {
		t.Errorf("after the code: %+v", done)
	}
	if _, err := w.session(in); err == nil {
		t.Error("the session from before the code still works")
	}
	if p, err := w.session(done); err != nil || p.Require(core.RoleAdmin) != nil {
		t.Errorf("the new session: %+v, %v", p, err)
	}
	_, err = w.Auth.LoginCode(ctx, done.Principal, w.code(secret, 1), desk)
	wantCode(t, err, core.CodeConflict)

	// Replay: the same code, and an older one, for a new login.
	in = w.login("m.okafor", goodPassword, desk)
	for _, steps := range []int64{0, -1} {
		_, err = w.Auth.LoginCode(ctx, in.Principal, w.code(secret, steps), desk)
		wantCode(t, err, core.CodeInvalid, "used already")
		w.pass(core.AsError(err).RetryAfter)
	}
	// A code of the next 30 seconds is fine, and then the one between is not.
	done, err = w.Auth.LoginCode(ctx, in.Principal, w.code(secret, 1), desk)
	check(t, err)
	in = w.login("m.okafor", goodPassword, desk)
	w.pass(30 * time.Second)
	_, err = w.Auth.LoginCode(ctx, in.Principal, w.code(secret, -1), desk)
	wantCode(t, err, core.CodeInvalid, "used already")

	// An admin switches the codes off while the page for the code is open.
	w.pass(time.Minute)
	in = w.login("m.okafor", goodPassword, desk)
	var sealed core.UserAuth
	check(t, w.store.View(ctx, func(r core.Reader) (err error) { sealed, err = r.UserAuth(ctx, p.UserID); return err }))
	check(t, w.Users.ResetTOTP(ctx, core.System("command line"), "m.okafor"))
	_, err = w.Auth.LoginCode(ctx, in.Principal, w.code(secret, 0), desk)
	wantCode(t, err, core.CodeUnauthenticated)
	check(t, w.store.Update(ctx, func(tx core.Tx) error { return tx.SetTOTP(ctx, p.UserID, sealed.TOTPSecret, sealed.TOTPLastStep) }))

	// The page for the code does not wait for ever.
	w.pass(codePendingLife)
	_, err = w.session(in)
	wantCode(t, err, core.CodeUnauthenticated)
	_, err = w.Auth.LoginCode(ctx, in.Principal, w.code(secret, 0), desk)
	wantCode(t, err, core.CodeUnauthenticated)

	w.wantNowhere(e.Secret, recovery[0], strings.ReplaceAll(recovery[0], "-", ""), string(secret))
	// Off needs a proof, and drops the recovery codes.
	stale := done.Principal
	stale.ProofAt = w.time.Add(-11 * time.Minute)
	wantCode(t, w.Auth.DisableTOTP(ctx, stale), core.CodeProofRequired)
	_, err = w.Auth.NewRecoveryCodes(ctx, stale)
	wantCode(t, err, core.CodeProofRequired)
	stale.ProofAt = w.time
	check(t, w.Auth.DisableTOTP(ctx, stale))
	wantCode(t, w.Auth.DisableTOTP(ctx, stale), core.CodeConflict)
	if in := w.login("m.okafor", goodPassword, desk); in.Principal.Pending != "" {
		t.Error("codes are asked for after they were switched off")
	}
}

func TestRecoveryCodes(t *testing.T) {
	w := newWorld(t)
	p := w.admin().Principal
	_, codes := w.codes(p)
	enter := func(code string) (core.SignIn, error) {
		in := w.login("m.okafor", goodPassword, desk)
		return w.Auth.LoginCode(ctx, in.Principal, code, desk)
	}
	in, err := enter(" " + strings.ToUpper(codes[3]) + " ")
	check(t, err)
	if in.Principal.Pending != "" {
		t.Error("a recovery code does not sign in")
	}
	_, err = enter(codes[3])
	wantCode(t, err, core.CodeInvalid, "recovery codes") // used once
	w.pass(time.Second)
	for _, code := range []string{"", "aaaa-aaaa", codes[0][:8], codes[0] + codes[1], "$argon2id$"} {
		_, err = enter(code)
		wantCode(t, err, core.CodeInvalid)
		w.pass(core.AsError(err).RetryAfter)
	}
	_, err = enter(strings.ReplaceAll(codes[9], "-", ""))
	check(t, err)
	var u core.User
	check(t, w.store.View(ctx, func(r core.Reader) (err error) { u, err = r.User(ctx, p.UserID); return err }))
	if u.RecoveryCodesLeft != 8 {
		t.Errorf("%d codes are left", u.RecoveryCodesLeft)
	}
	// New codes replace the old ones.
	p.ProofAt = w.time
	next, err := w.Auth.NewRecoveryCodes(ctx, p)
	check(t, err)
	_, err = enter(codes[0])
	wantCode(t, err, core.CodeInvalid)
	w.pass(core.AsError(err).RetryAfter)
	_, err = enter(next[0])
	check(t, err)
}

// held keeps every slot for a hash busy while f runs, so that logins that f
// starts have read the user and wait. ready returns when n of them do.
func (w *world) held(f func(ready func(n int32))) {
	w.t.Helper()
	h := w.Auth.hasher
	for range atOnce {
		h.slots <- struct{}{}
	}
	f(func(n int32) {
		for range 1000 {
			if h.waiting.Load() == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		w.t.Errorf("%d logins wait, want %d", h.waiting.Load(), n)
	})
	for range atOnce {
		<-h.slots
	}
}

// TestOneCodeOneLogin: five logins with the same code at the same moment.
func TestOneCodeOneLogin(t *testing.T) {
	w := newWorld(t)
	secret, recovery := w.codes(w.admin().Principal)
	const many = 5
	try := func(name, code string) {
		var ins []core.SignIn
		var clients []core.Client
		for i := range many {
			c := core.Client{Address: "10.0.0." + string(rune('1'+i))}
			ins, clients = append(ins, w.login("m.okafor", goodPassword, c)), append(clients, c)
		}
		var signedIn atomic.Int32
		var wg sync.WaitGroup
		start := func() {
			for i, in := range ins {
				wg.Go(func() {
					if _, err := w.Auth.LoginCode(ctx, in.Principal, code, clients[i]); err == nil {
						signedIn.Add(1)
					}
				})
			}
		}
		if isTOTP(cleanCode(code)) {
			start()
		} else {
			w.held(func(ready func(int32)) { start(); ready(many) })
		}
		wg.Wait()
		if signedIn.Load() != 1 {
			t.Errorf("%s: %d logins with one code", name, signedIn.Load())
		}
		w.pass(2 * time.Hour) // the failed ones are forgotten
	}
	try("recovery code", recovery[0])
	try("one-time code", w.code(secret, 0))
}

// TestAccountChangesDuringLogin: the password is right when the login begins,
// and before it is done somebody has reset it, or has disabled the user.
func TestAccountChangesDuringLogin(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	u := w.user(admin, "j.hale", core.RoleOperator)
	yes := true
	for name, change := range map[string]func(core.Tx) error{
		"another password": func(tx core.Tx) error { return tx.SetPassword(ctx, u.ID, w.Auth.hasher.nobody, true, w.time) },
		"disabled": func(tx core.Tx) error {
			d := u
			d.Disabled = yes
			return tx.UpdateUser(ctx, d)
		},
		"deleted": func(tx core.Tx) error { return tx.DeleteUser(ctx, u.ID) },
	} {
		if _, err := w.Users.Get(ctx, admin, u.ID); err != nil {
			u = w.user(admin, "j.hale", core.RoleOperator)
		}
		result := make(chan error, 1)
		w.held(func(ready func(int32)) {
			go func() {
				_, err := w.Auth.Login(ctx, "j.hale", goodPassword, desk)
				result <- err
			}()
			ready(1)
			check(t, w.store.Update(ctx, change))
		})
		if err := core.AsError(<-result); err == nil || err.Code != core.CodeUnauthenticated {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := w.Users.Get(ctx, admin, u.ID); err == nil {
			check(t, w.store.Update(ctx, func(tx core.Tx) error { return tx.DeleteUser(ctx, u.ID) }))
		}
		w.pass(time.Minute)
	}
}

// TestCodesAreSlowedDown: somebody has the password and guesses codes. A new
// login does not start the count again, and an address from which the user has
// signed in before gives no more tries than another one.
func TestCodesAreSlowedDown(t *testing.T) {
	const patient, stubborn = true, false
	for name, tc := range map[string]struct {
		from core.Client
		// A patient thief waits as long as the answer says, a stubborn one
		// tries every second.
		patient bool
		time    time.Duration
		most    int
	}{
		"another address":                  {core.Client{Address: "198.51.100.7"}, patient, 24 * time.Hour, 310},
		"the address of the user":          {desk, patient, 24 * time.Hour, 310},
		"another address, stubborn":        {core.Client{Address: "198.51.100.7"}, stubborn, 20 * time.Minute, 20},
		"the address of the user stubborn": {desk, stubborn, 20 * time.Minute, 20},
	} {
		w := newWorld(t)
		secret, _ := w.codes(w.admin().Principal)
		tries := 0
		begin := w.time
		for w.time.Sub(begin) < tc.time {
			in, err := w.Auth.Login(ctx, "m.okafor", goodPassword, tc.from)
			check(t, err)
			// About once in a thousand runs of this test 000000 is a right code.
			guess := "000000"
			for steps := int64(-2); steps <= 2; steps++ {
				if w.code(secret, steps) == guess {
					guess = "111111"
				}
			}
			_, err = w.Auth.LoginCode(ctx, in.Principal, guess, tc.from)
			wait := time.Second
			if core.AsError(err).Code != core.CodeTooMany {
				tries++
			}
			if tc.patient {
				wait = max(core.AsError(err).RetryAfter, wait)
			}
			w.pass(wait)
		}
		if tries > tc.most || tries < 5 {
			t.Errorf("%s: %d codes were tried in %s", name, tries, tc.time)
		}
		if tc.from == desk {
			continue
		}
		// The user comes from a known address and gets in.
		in := w.login("m.okafor", goodPassword, desk)
		if _, err := w.Auth.LoginCode(ctx, in.Principal, w.code(secret, 0), desk); err != nil {
			t.Errorf("the user is kept out: %v", err)
		}
	}
}

func TestRequireTOTP(t *testing.T) {
	w := newWorld(t, func(o *Options) { o.RequireTOTP = true })
	in := w.admin()
	if in.Principal.Pending != core.PendingEnrolment {
		t.Fatalf("the first admin: %+v", in.Principal)
	}
	wantCode(t, in.Principal.Require(core.RoleAdmin), core.CodeAccountIncomplete)
	// The page of the account is where the person finishes it.
	if a, err := w.Auth.Account(ctx, in.Principal); err != nil || !a.CodesRequired || a.User.ID != in.Principal.UserID || a.User.TOTPEnabled {
		t.Errorf("the account: %+v, %v", a, err)
	}
	_, err := w.Users.List(ctx, in.Principal, core.Page{})
	wantCode(t, err, core.CodeAccountIncomplete)
	w.codes(in.Principal)
	admin, err := w.session(in)
	check(t, err)
	if admin.Pending != "" {
		t.Errorf("after the enrolment: %+v", admin)
	}
	for role, want := range map[core.Role]core.Pending{core.RoleViewer: "", core.RoleReviewer: "", core.RoleOperator: core.PendingEnrolment, core.RoleAdmin: core.PendingEnrolment} {
		w.user(admin, "u-"+string(role), role)
		if in := w.login("u-"+string(role), goodPassword, desk); in.Principal.Pending != want {
			t.Errorf("%s: %q", role, in.Principal.Pending)
		}
	}
}

// TestTokensAndTheSystemHaveNoAccount: what belongs to a person is closed for
// everybody else.
func TestTokensAndTheSystemHaveNoAccount(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	token := core.Principal{Kind: core.KindToken, ID: "t", UserID: admin.UserID, Roles: admin.Roles}
	for name, p := range map[string]core.Principal{"nobody": {}, "a token": token, "the system": core.System("x"), "a user without a session": {Kind: core.KindUser, UserID: admin.UserID, Roles: admin.Roles}} {
		calls := map[string]error{
			"LoginCode":         func() error { _, err := w.Auth.LoginCode(ctx, p, "123456", desk); return err }(),
			"Logout":            w.Auth.Logout(ctx, p),
			"SignOutEverywhere": w.Auth.SignOutEverywhere(ctx, p),
			"Sessions":          func() error { _, err := w.Auth.Sessions(ctx, p); return err }(),
			"Account":           func() error { _, err := w.Auth.Account(ctx, p); return err }(),
			"EndSession":        w.Auth.EndSession(ctx, p, core.NewID()),
			"Prove":             func() error { _, err := w.Auth.Prove(ctx, p, goodPassword); return err }(),
			"ChangePassword": func() error {
				_, err := w.Auth.ChangePassword(ctx, p, goodPassword, "another tram home", desk)
				return err
			}(),
			"BeginTOTP":        func() error { _, err := w.Auth.BeginTOTP(ctx, p); return err }(),
			"ConfirmTOTP":      func() error { _, err := w.Auth.ConfirmTOTP(ctx, p, "123456"); return err }(),
			"DisableTOTP":      w.Auth.DisableTOTP(ctx, p),
			"NewRecoveryCodes": func() error { _, err := w.Auth.NewRecoveryCodes(ctx, p); return err }(),
		}
		for call, err := range calls {
			if c := core.AsError(err); c == nil || c.Code != core.CodeForbidden && c.Code != core.CodeUnauthenticated {
				t.Errorf("%s calls %s: %v", name, call, err)
			}
		}
	}
	if _, err := w.Auth.Sessions(ctx, admin); err != nil {
		t.Error(err)
	}
}
