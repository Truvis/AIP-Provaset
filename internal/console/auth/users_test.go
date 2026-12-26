package auth

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

func TestUsers(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	_, _, err := w.Users.Create(ctx, admin, core.NewUser{Name: "d park", DisplayName: "", Roles: nil})
	if got := wantCode(t, err, core.CodeInvalid).FieldErrors(); len(got) != 3 {
		t.Errorf("problems: %+v", got)
	}
	_, _, err = w.Users.Create(ctx, admin, core.NewUser{Name: "d.park", DisplayName: "D. Park", Roles: core.Roles{"root"}})
	wantCode(t, err, core.CodeInvalid, "no role")
	u, once, err := w.Users.Create(ctx, admin, core.NewUser{Name: "d.park", DisplayName: "D. Park", Roles: core.Roles{core.RoleViewer}})
	check(t, err)
	if !u.MustChangePassword || u.Disabled {
		t.Errorf("the new user is %+v", u)
	}
	_, _, err = w.Users.Create(ctx, admin, core.NewUser{Name: "D.Park", DisplayName: "Another", Roles: core.Roles{core.RoleViewer}})
	wantCode(t, err, core.CodeConflict)

	// The one-time password is good for one thing: a new password.
	in := w.login("d.park", once, desk)
	if in.Principal.Pending != core.PendingPassword {
		t.Fatalf("%+v", in.Principal)
	}
	wantCode(t, in.Principal.Require(core.RoleViewer), core.CodeAccountIncomplete)
	_, err = w.Auth.ChangePassword(ctx, in.Principal, "", once, desk)
	wantCode(t, err, core.CodeInvalid, "the password that you have now")
	in, err = w.Auth.ChangePassword(ctx, in.Principal, "", goodPassword, desk)
	check(t, err)
	check(t, in.Principal.Require(core.RoleViewer))
	_, err = w.Auth.Login(ctx, "d.park", once, desk)
	wantCode(t, err, core.CodeUnauthenticated)
	w.pass(time.Minute)

	// An older login with a one-time password has to type it again.
	once, err = w.Users.ResetPassword(ctx, admin, u.ID)
	check(t, err)
	if _, err := w.session(in); err == nil {
		t.Error("a session goes on after somebody else has set the password")
	}
	in = w.login("d.park", once, desk)
	w.pass(11 * time.Minute)
	p, err := w.session(in)
	check(t, err)
	_, err = w.Auth.ChangePassword(ctx, p, "", "a second tram to the sea", desk)
	wantCode(t, err, core.CodeInvalid, "not your password")

	// It ends after 48 hours. A wrong password says nothing about that.
	once, err = w.Users.ResetPassword(ctx, core.System("command line"), "D.PARK")
	check(t, err)
	w.pass(48*time.Hour - time.Second)
	w.login("d.park", once, desk)
	w.pass(time.Second)
	_, err = w.Auth.Login(ctx, "d.park", once, desk)
	wantCode(t, err, core.CodeUnauthenticated, "no longer valid")
	_, err = w.Auth.Login(ctx, "d.park", "a wrong password", desk)
	wantCode(t, err, core.CodeUnauthenticated, "name or the password is wrong")
	_, err = w.Users.ResetPassword(ctx, core.System("command line"), "nobody")
	wantCode(t, err, core.CodeNotFound, "no user named nobody")
	w.wantNowhere(once)
}

func TestUserChanges(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	u := w.user(admin, "j.hale", core.RoleOperator)
	yes, no, name := true, false, " J. Hale "
	in := w.login("j.hale", goodPassword, desk)

	// Another name does not end a session, other roles do.
	got, err := w.Users.Update(ctx, admin, u.ID, core.UserChange{DisplayName: &name, Roles: &core.Roles{core.RoleOperator}})
	check(t, err)
	if got.DisplayName != "J. Hale" {
		t.Errorf("%+v", got)
	}
	if _, err := w.session(in); err != nil {
		t.Errorf("the session has ended: %v", err)
	}
	_, err = w.Users.Update(ctx, admin, u.ID, core.UserChange{Roles: &core.Roles{core.RoleReviewer, core.RoleViewer, core.RoleViewer}})
	check(t, err)
	if _, err := w.session(in); err == nil {
		t.Error("a session with the old roles goes on")
	}
	in = w.login("j.hale", goodPassword, desk)
	if in.Principal.Roles.Has(core.RoleOperator) || !in.Principal.Roles.Has(core.RoleReviewer) {
		t.Errorf("roles: %v", in.Principal.Roles)
	}

	// A disabled user is out at once and does not get in.
	_, err = w.Users.Update(ctx, admin, u.ID, core.UserChange{Disabled: &yes})
	check(t, err)
	if _, err := w.session(in); err == nil {
		t.Error("the session of a disabled user goes on")
	}
	_, err = w.Auth.Login(ctx, "j.hale", "a wrong password", desk)
	wantCode(t, err, core.CodeUnauthenticated, "name or the password is wrong")
	w.pass(time.Second)
	_, err = w.Auth.Login(ctx, "j.hale", goodPassword, desk)
	wantCode(t, err, core.CodeUnauthenticated, "disabled")
	_, err = w.Users.Update(ctx, admin, u.ID, core.UserChange{Disabled: &no})
	check(t, err)
	in = w.login("j.hale", goodPassword, desk)
	// Also when the session itself is still there.
	set := func(disabled bool) {
		off, err := w.Users.Get(ctx, admin, u.ID)
		check(t, err)
		off.Disabled = disabled
		check(t, w.store.Update(ctx, func(tx core.Tx) error { return tx.UpdateUser(ctx, off) }))
	}
	set(true)
	_, err = w.session(in)
	wantCode(t, err, core.CodeUnauthenticated)
	set(false)
	_, err = w.session(in)
	check(t, err)

	wantCode(t, w.Users.ResetTOTP(ctx, admin, u.ID), core.CodeConflict)
	w.codes(in.Principal)
	check(t, w.Users.ResetTOTP(ctx, admin, u.ID))
	if in := w.login("j.hale", goodPassword, desk); in.Principal.Pending != "" {
		t.Error("the codes are still on")
	}
	check(t, w.Users.Delete(ctx, admin, u.ID))
	_, err = w.Auth.Login(ctx, "j.hale", goodPassword, desk)
	wantCode(t, err, core.CodeUnauthenticated, "name or the password is wrong")
	wantCode(t, w.Users.Delete(ctx, admin, u.ID), core.CodeNotFound)
}

// TestTheLastAdmin: no way leads to a console without an admin.
func TestTheLastAdmin(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	yes := true
	try := map[string]func(id string) error{
		"disable": func(id string) error {
			_, err := w.Users.Update(ctx, admin, id, core.UserChange{Disabled: &yes})
			return err
		},
		"demote": func(id string) error {
			_, err := w.Users.Update(ctx, admin, id, core.UserChange{Roles: &core.Roles{core.RoleOperator}})
			return err
		},
		"delete": func(id string) error { return w.Users.Delete(ctx, admin, id) },
	}
	second := w.user(admin, "t.brandt", core.RoleAdmin)
	check(t, try["disable"](second.ID)) // a disabled admin does not count
	for name, f := range try {
		wantCode(t, f(admin.UserID), core.CodeConflict, "M. Okafor is the last admin")
		if u, err := w.Users.Get(ctx, admin, admin.UserID); err != nil || u.Disabled || !u.Roles.Has(core.RoleAdmin) {
			t.Fatalf("%s: %+v, %v", name, u, err)
		}
	}
	no := false
	_, err := w.Users.Update(ctx, admin, second.ID, core.UserChange{Disabled: &no})
	check(t, err)
	check(t, try["demote"](admin.UserID))
	wantCode(t, try["demote"](second.ID), core.CodeConflict)
}

// TestWhoMayDoWhat calls every method of Users and Tokens as everybody.
func TestWhoMayDoWhat(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	u := w.user(admin, "j.hale", core.RoleOperator)
	name := "x"
	calls := []struct {
		name  string
		proof bool
		call  func(core.Principal) error
	}{
		{"Users.List", false, func(p core.Principal) error { _, err := w.Users.List(ctx, p, core.Page{}); return err }},
		{"Users.Get", false, func(p core.Principal) error { _, err := w.Users.Get(ctx, p, u.ID); return err }},
		{"Users.Sessions", false, func(p core.Principal) error { _, err := w.Users.Sessions(ctx, p, u.ID); return err }},
		{"Users.EndSessions", false, func(p core.Principal) error { return w.Users.EndSessions(ctx, p, u.ID, "") }},
		{"Users.Create", true, func(p core.Principal) error { _, _, err := w.Users.Create(ctx, p, core.NewUser{}); return err }},
		{"Users.Update", true, func(p core.Principal) error {
			_, err := w.Users.Update(ctx, p, u.ID, core.UserChange{DisplayName: &name})
			return err
		}},
		{"Users.Delete", true, func(p core.Principal) error { return w.Users.Delete(ctx, p, "none") }},
		{"Users.ResetPassword", true, func(p core.Principal) error { _, err := w.Users.ResetPassword(ctx, p, u.ID); return err }},
		{"Users.ResetTOTP", true, func(p core.Principal) error { return w.Users.ResetTOTP(ctx, p, u.ID) }},
		{"Tokens.List", false, func(p core.Principal) error { _, err := w.Tokens.List(ctx, p, core.Page{}); return err }},
		{"Tokens.Create", true, func(p core.Principal) error { _, _, err := w.Tokens.Create(ctx, p, core.NewToken{}); return err }},
		{"Tokens.Revoke", false, func(p core.Principal) error { return w.Tokens.Revoke(ctx, p, "none") }},
	}
	stale := admin
	stale.ProofAt = w.time.Add(-11 * time.Minute)
	token := core.Principal{Kind: core.KindToken, ID: "t", UserID: admin.UserID, Roles: core.Roles{core.RoleAdmin}}
	as := func(roles ...core.Role) core.Principal {
		p := admin
		p.Roles = roles
		return p
	}
	for _, c := range calls {
		wantCode(t, c.call(core.Principal{}), core.CodeUnauthenticated)
		for _, p := range []core.Principal{as(), as(core.RoleViewer), as(core.RoleOperator), as(core.RoleReviewer), as(core.RoleOperator, core.RoleReviewer)} {
			if err := core.AsError(c.call(p)); err == nil || err.Code != core.CodeForbidden {
				t.Errorf("%s with %v: %v", c.name, p.Roles, err)
			}
		}
		for who, p := range map[string]core.Principal{"an old proof": stale, "a token": token} {
			err := core.AsError(c.call(p))
			if got := err != nil && err.Code == core.CodeProofRequired; got != c.proof {
				t.Errorf("%s with %s: %v", c.name, who, err)
			}
		}
		if err := core.AsError(c.call(admin)); err != nil && (err.Code == core.CodeForbidden || err.Code == core.CodeProofRequired) {
			t.Errorf("%s as an admin: %v", c.name, err)
		}
	}
}

func TestTokens(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	boss := w.user(admin, "t.brandt", core.RoleAdmin, core.RoleReviewer)
	p := w.login("t.brandt", goodPassword, desk).Principal
	year := w.time.Add(365 * 24 * time.Hour)

	for name, in := range map[string]core.NewToken{
		"no name":        {Roles: core.Roles{core.RoleViewer}, ExpiresAt: year},
		"a hidden name":  {Name: "a\u202eb", Roles: core.Roles{core.RoleViewer}, ExpiresAt: year},
		"no role":        {Name: "x", ExpiresAt: year},
		"no end":         {Name: "x", Roles: core.Roles{core.RoleViewer}},
		"an end before":  {Name: "x", Roles: core.Roles{core.RoleViewer}, ExpiresAt: w.time},
		"ten years":      {Name: "x", Roles: core.Roles{core.RoleViewer}, ExpiresAt: w.time.AddDate(10, 0, 0)},
		"a foreign role": {Name: "x", Roles: core.Roles{core.RoleReviewer}, ExpiresAt: year},
	} {
		if _, _, err := w.Tokens.Create(ctx, admin, in); core.AsError(err) == nil || core.AsError(err).Code != core.CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	made, value, err := w.Tokens.Create(ctx, p, core.NewToken{Name: "Ticket sync", Roles: core.Roles{core.RoleReviewer, core.RoleOperator}, ExpiresAt: w.time.Add(24 * time.Hour)})
	check(t, err)
	if len(value) != 61 || !strings.HasPrefix(value, "provaset_") || made.Prefix != value[:15] {
		t.Errorf("token %q, shown as %q", value, made.Prefix)
	}
	client := core.Client{Address: "10.10.0.91"}
	got, err := w.Auth.Token(ctx, value, client)
	check(t, err)
	if got.Kind != core.KindToken || got.ID != made.ID || got.UserID != boss.ID || got.Name != "Ticket sync" || !got.Roles.Has(core.RoleReviewer) || got.Roles.Has(core.RoleAdmin) || got.Address != client.Address {
		t.Errorf("the principal is %+v", got)
	}
	wantCode(t, got.RequireProof(w.time), core.CodeProofRequired)
	if list, _ := w.Tokens.List(ctx, admin, core.Page{}); len(list.Items) != 1 || list.Items[0].LastUsedFrom != client.Address || !list.Items[0].LastUsedAt.Equal(w.time) {
		t.Errorf("the list: %+v", list.Items)
	}
	for _, bad := range []string{"", "provaset_", value[:60], value + "a", strings.ToUpper(value), "provaset_" + strings.Repeat("a", 52), value[9:]} {
		_, err := w.Auth.Token(ctx, bad, client)
		wantCode(t, err, core.CodeUnauthenticated)
	}
	w.wantNowhere(value, value[9:])
	var hash [32]byte = sha256.Sum256([]byte(value))
	check(t, w.store.View(ctx, func(r core.Reader) error { _, err := r.APITokenByHash(ctx, hash); return err }))

	// Its owner loses a role, and the token with him.
	_, err = w.Users.Update(ctx, admin, boss.ID, core.UserChange{Roles: &core.Roles{core.RoleViewer, core.RoleReviewer}})
	check(t, err)
	got, err = w.Auth.Token(ctx, value, client)
	check(t, err)
	if got.Roles.Has(core.RoleOperator) || !got.Roles.Has(core.RoleReviewer) {
		t.Errorf("roles after the change: %v", got.Roles)
	}
	// Disabled, enabled again, expired, revoked.
	yes, no := true, false
	refused := func(says string) {
		t.Helper()
		for range 3 {
			_, err := w.Auth.Token(ctx, value, client)
			wantCode(t, err, core.CodeUnauthenticated)
		}
		log := w.auditLog(core.AuditFilter{Action: core.ActionTokenRefused})
		if len(log) == 0 || log[0].Details["why"] != says || log[0].Object.ID != made.ID {
			t.Errorf("the log says %+v, want %q", log, says)
		}
		w.pass(refusedEvery)
	}
	_, err = w.Users.Update(ctx, admin, boss.ID, core.UserChange{Disabled: &yes})
	check(t, err)
	refused("its user is disabled")
	admin.ProofAt = w.time
	_, err = w.Users.Update(ctx, admin, boss.ID, core.UserChange{Disabled: &no})
	check(t, err)
	_, err = w.Auth.Token(ctx, value, client)
	check(t, err)
	w.pass(24 * time.Hour)
	refused("expired")
	check(t, w.Tokens.Revoke(ctx, admin, made.ID))
	check(t, w.Tokens.Revoke(ctx, admin, made.ID)) // twice is fine
	refused("revoked")
	if n := len(w.auditLog(core.AuditFilter{Action: core.ActionTokenRefused})); n != 3 {
		t.Errorf("%d entries about 9 refused requests", n)
	}
	if n := len(w.auditLog(core.AuditFilter{Action: core.ActionTokenRevoke})); n != 1 {
		t.Errorf("%d entries about one revocation", n)
	}
	// Deleting the user deletes the token.
	admin.ProofAt = w.time
	check(t, w.Users.Delete(ctx, admin, boss.ID))
	if list, _ := w.Tokens.List(ctx, admin, core.Page{}); len(list.Items) != 0 {
		t.Errorf("tokens of a deleted user: %+v", list.Items)
	}
}

// TestNew refuses limits that would switch the sessions off.
func TestNew(t *testing.T) {
	w := newWorld(t)
	for _, limits := range [][2]time.Duration{{0, time.Hour}, {time.Hour, time.Minute}, {-1, -1}} {
		o := w.opts
		o.IdleLimit, o.AbsoluteLimit = limits[0], limits[1]
		if _, err := New(ctx, o); err == nil {
			t.Errorf("limits %v are accepted", limits)
		}
	}
	// The key for names stays the same after a restart, so that the same name
	// has the same hash.
	before := w.Auth.nameHash("somebody")
	w.restart()
	if after := w.Auth.nameHash("SOMEBODY"); after != before || len(after) != 16 {
		t.Errorf("%s, then %s", before, after)
	}
}

// TestAdmins: everybody with a role may read whom to ask, and gets the names
// that reports show and never a login name.
func TestAdmins(t *testing.T) {
	w := newWorld(t)
	admin := w.admin().Principal
	u, _, err := w.Users.Create(ctx, admin, core.NewUser{Name: "k.novak", DisplayName: "K. Novak", Roles: core.Roles{core.RoleAdmin}})
	check(t, err)
	_, _, err = w.Users.Create(ctx, admin, core.NewUser{Name: "d.park", DisplayName: "D. Park", Roles: core.Roles{core.RoleOperator}})
	check(t, err)
	names, err := w.Users.Admins(ctx, core.Principal{Kind: core.KindUser, UserID: "x", Roles: core.Roles{core.RoleReviewer}})
	if check(t, err); len(names) != 2 || !strings.Contains(strings.Join(names, ";"), "K. Novak") || strings.Contains(strings.Join(names, ";"), "novak") {
		t.Errorf("%q", names)
	}
	off := true
	_, err = w.Users.Update(ctx, admin, u.ID, core.UserChange{Disabled: &off})
	check(t, err)
	if names, _ = w.Users.Admins(ctx, admin); len(names) != 1 {
		t.Errorf("an account that is switched off: %q", names)
	}
	_, err = w.Users.Admins(ctx, core.Principal{})
	wantCode(t, err, core.CodeUnauthenticated)
}

// roomless is a store on a full disk: what is there can be read.
type roomless struct{ core.Store }

func (roomless) Update(context.Context, func(core.Tx) error) error {
	return &core.Error{Code: core.CodeUnavailable, Message: "The disk of the console is full."}
}

// Nobody is refused because the time of the last use cannot be stored.
func TestAFullDiskCanBeRead(t *testing.T) {
	w := newWorld(t)
	in := w.admin()
	_, value, err := w.Tokens.Create(ctx, in.Principal, core.NewToken{Name: "Monitoring", Roles: core.Roles{core.RoleViewer}, ExpiresAt: w.time.Add(24 * time.Hour)})
	check(t, err)
	w.pass(10 * time.Minute)
	w.opts.Store = roomless{w.store}
	w.Auth.Store = w.opts.Store
	if p, err := w.Auth.Token(ctx, value, desk); err != nil || p.Name != "Monitoring" {
		t.Errorf("a token: %+v, %v", p, err)
	}
	if p, err := w.Auth.Session(ctx, in.Value, desk, true); err != nil || p.UserID != in.Principal.UserID {
		t.Errorf("a session: %+v, %v", p, err)
	}
	// It still ends when nobody has used it for so long, by what is stored.
	w.pass(21 * time.Minute)
	if _, err := w.Auth.Session(ctx, in.Value, desk, true); err == nil {
		t.Error("the session goes on for ever")
	}
}
