package store

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

func user(name string, rs ...core.Role) core.UserAuth {
	return core.UserAuth{
		User:         core.User{ID: name + "-id", Name: name, DisplayName: "Display " + name, Roles: append(core.Roles{}, rs...), CreatedAt: now, PasswordChangedAt: now},
		PasswordHash: "hash of " + name,
	}
}

func TestUsers(t *testing.T) {
	s, _ := newStore(t)
	u := user("Anna", core.RoleAdmin, core.RoleReviewer)
	update(t, s, func(tx core.Tx) error { return tx.InsertUser(ctx, u) })
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		twin := user("aNNa")
		twin.ID = "other"
		return tx.InsertUser(ctx, twin)
	}), core.CodeConflict)

	auth := get(t, s, func(r core.Reader) (core.UserAuth, error) { return r.UserAuthByName(ctx, "ANNA") })
	u.RecoveryHashes = []string{}
	same(t, "login data", auth, u)

	update(t, s, func(tx core.Tx) error {
		if err := tx.SetTOTP(ctx, u.ID, core.Sealed("secret"), 100); err != nil {
			return err
		}
		for step, want := range map[int64]bool{99: false, 100: false} {
			if ok, err := tx.AcceptTOTPStep(ctx, u.ID, step); ok != want || err != nil {
				t.Errorf("step %d: %v %v", step, ok, err)
			}
		}
		if ok, _ := tx.AcceptTOTPStep(ctx, u.ID, 101); !ok {
			t.Error("a new step was refused")
		}
		if ok, _ := tx.AcceptTOTPStep(ctx, u.ID, 101); ok {
			t.Error("a step was accepted twice")
		}
		if err := tx.SetRecoveryCodes(ctx, u.ID, []string{"h1", "h2"}); err != nil {
			return err
		}
		if ok, err := tx.UseRecoveryCode(ctx, u.ID, "h1"); !ok || err != nil {
			t.Errorf("a recovery code was refused: %v", err)
		}
		if ok, _ := tx.UseRecoveryCode(ctx, u.ID, "h1"); ok {
			t.Error("a recovery code was accepted twice")
		}
		if err := tx.SetPassword(ctx, u.ID, "new", true, now.Add(time.Hour)); err != nil {
			return err
		}
		if err := tx.UpgradePasswordHash(ctx, u.ID, "newer"); err != nil {
			return err
		}
		return tx.SetLastLogin(ctx, u.ID, now.Add(2*time.Hour))
	})
	auth = get(t, s, func(r core.Reader) (core.UserAuth, error) { return r.UserAuth(ctx, u.ID) })
	if !auth.TOTPEnabled || string(auth.TOTPSecret) != "secret" || auth.TOTPLastStep != 101 || auth.RecoveryCodesLeft != 1 ||
		auth.PasswordHash != "newer" || !auth.MustChangePassword || !auth.PasswordChangedAt.Equal(now.Add(time.Hour)) || !auth.LastLoginAt.Equal(now.Add(2*time.Hour)) {
		t.Errorf("after the changes: %+v", auth)
	}
	update(t, s, func(tx core.Tx) error { return tx.SetTOTP(ctx, u.ID, nil, 0) })
	if got := get(t, s, func(r core.Reader) (core.User, error) { return r.User(ctx, u.ID) }); got.TOTPEnabled || got.RecoveryCodesLeft != 0 {
		t.Errorf("switching codes off left %+v", got)
	}

	admins := func() int {
		return get(t, s, func(r core.Reader) (int, error) { return r.CountEnabledAdmins(ctx) })
	}
	update(t, s, func(tx core.Tx) error { return tx.InsertUser(ctx, user("ben", core.RoleViewer)) })
	if n := admins(); n != 0 {
		t.Errorf("%d admins, and the only one has a one-time password that ends after two days", n)
	}
	update(t, s, func(tx core.Tx) error { return tx.SetPassword(ctx, u.ID, "own", false, now.Add(3*time.Hour)) })
	if n := admins(); n != 1 {
		t.Errorf("%d admins", n)
	}
	update(t, s, func(tx core.Tx) error {
		return tx.UpdateUser(ctx, core.User{ID: u.ID, Roles: core.Roles{core.RoleAdmin}, Disabled: true})
	})
	if n := admins(); n != 0 {
		t.Errorf("%d enabled admins after the only one was disabled", n)
	}
	names := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.User], error) { return r.Users(ctx, p) })
	if len(names) != 2 || names[0].Name != "Anna" || names[1].Name != "ben" {
		t.Errorf("users: %+v", names)
	}
}

func TestSessionsAndTokens(t *testing.T) {
	s, _ := newStore(t)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertUser(ctx, user("anna", core.RoleAdmin)), tx.InsertUser(ctx, user("ben", core.RoleViewer)))
	})
	mk := func(b byte, userID string, seen time.Time) core.Session {
		return core.Session{Hash: [32]byte{b}, UserID: userID, CreatedAt: now, LastSeenAt: seen, ExpiresAt: now.Add(8 * time.Hour), ProofAt: now,
			CodePending: b == 1, UserAgent: "test", Address: "192.0.2.1"}
	}
	first := mk(1, "anna-id", now)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertSession(ctx, first), tx.InsertSession(ctx, mk(2, "anna-id", now.Add(time.Hour))), tx.InsertSession(ctx, mk(3, "ben-id", now.Add(time.Hour))))
	})
	session := func(b byte) (core.Session, error) {
		var out core.Session
		err := s.View(ctx, func(r core.Reader) (err error) { out, err = r.Session(ctx, [32]byte{b}); return err })
		return out, err
	}
	got, err := session(1)
	if err != nil {
		t.Fatal(err)
	}
	same(t, "session", got, first)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.TouchSession(ctx, [32]byte{1}, now.Add(time.Minute)), tx.TouchSession(ctx, [32]byte{1}, now),
			tx.SetSessionProof(ctx, [32]byte{1}, now.Add(2*time.Minute)))
	})
	if got, _ = session(1); !got.LastSeenAt.Equal(now.Add(time.Minute)) || !got.ProofAt.Equal(now.Add(2*time.Minute)) {
		t.Errorf("after touch and proof: %+v", got)
	}
	if list := get(t, s, func(r core.Reader) ([]core.Session, error) { return r.SessionsOfUser(ctx, "anna-id") }); len(list) != 2 {
		t.Errorf("anna has %d sessions", len(list))
	}
	update(t, s, func(tx core.Tx) error {
		n, err := tx.DeleteOldSessions(ctx, now.Add(time.Hour), now.Add(30*time.Minute))
		if n != 1 {
			t.Errorf("%d idle sessions ended, want 1", n)
		}
		return err
	})
	if _, err = session(1); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("the idle session is still there: %v", err)
	}
	update(t, s, func(tx core.Tx) error {
		n, err := tx.DeleteSessionsOfUser(ctx, "anna-id")
		if n != 1 {
			t.Errorf("%d sessions of anna ended, want 1", n)
		}
		return err
	})

	k := core.APIToken{ID: core.NewID(), Name: "ci", Prefix: "pv_abcd", Roles: core.Roles{core.RoleViewer}, UserID: "ben-id", UserName: "ben", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	update(t, s, func(tx core.Tx) error { return tx.InsertAPIToken(ctx, k, [32]byte{9}) })
	byHash := func() core.APIToken {
		return get(t, s, func(r core.Reader) (core.APIToken, error) { return r.APITokenByHash(ctx, [32]byte{9}) })
	}
	same(t, "token", byHash(), k)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.TouchAPIToken(ctx, k.ID, now.Add(time.Minute), "192.0.2.7"), tx.RevokeAPIToken(ctx, k.ID, now.Add(2*time.Minute)), tx.RevokeAPIToken(ctx, k.ID, now.Add(time.Hour)))
	})
	k.LastUsedAt, k.LastUsedFrom, k.RevokedAt = now.Add(time.Minute), "192.0.2.7", now.Add(2*time.Minute)
	same(t, "revoked token", byHash(), k)
	if list := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.APIToken], error) { return r.APITokens(ctx, p) }); len(list) != 1 {
		t.Errorf("%d tokens", len(list))
	}

	// Deleting a user ends what acts in their name.
	update(t, s, func(tx core.Tx) error { return tx.DeleteUser(ctx, "ben-id") })
	if _, err := session(3); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("a session outlives its user: %v", err)
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.APIToken(ctx, k.ID); return err }), core.CodeNotFound)
}

func TestCredentialsAndMachines(t *testing.T) {
	s, _ := newStore(t)
	c := core.Credential{ID: core.NewID(), Name: "Fleet", Kind: core.CredentialSSHKey, PublicKey: "ssh-ed25519 AAAA", Fingerprint: "SHA256:x", Generated: true,
		HasPassphrase: true, CreatedBy: anna, CreatedAt: now}
	secret := core.CredentialSecret{PrivateKey: core.Sealed("key"), Passphrase: core.Sealed("pass")}
	update(t, s, func(tx core.Tx) error { return tx.InsertCredential(ctx, c, secret) })
	same(t, "secret", get(t, s, func(r core.Reader) (core.CredentialSecret, error) { return r.CredentialSecret(ctx, c.ID) }), secret)
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		twin := c
		twin.ID, twin.Name = core.NewID(), "FLEET"
		return tx.InsertCredential(ctx, twin, secret)
	}), core.CodeConflict)

	m := addMachine(t, s, "web-01", "prod", "web")
	addMachine(t, s, "db-01", "prod")
	m.CredentialID, m.CredentialName, m.Notes, m.Tags = c.ID, c.Name, "note", []string{"eu", "web"}
	m.Importance, m.Internet, m.Owner = core.ImportanceHigh, core.ReachYes, "Web Team"
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.UpdateMachine(ctx, m, anna, now), tx.TouchCredential(ctx, c.ID, now.Add(time.Hour)))
	})
	machine := func() core.Machine {
		return get(t, s, func(r core.Reader) (core.Machine, error) { return r.MachineByTarget(ctx, m.Target) })
	}
	same(t, "machine", machine(), m)
	c.Machines, c.LastUsedAt = 1, now.Add(time.Hour)
	same(t, "key", get(t, s, func(r core.Reader) (core.Credential, error) { return r.Credential(ctx, c.ID) }), c)
	if list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Credential], error) { return r.Credentials(ctx, p) }); len(list) != 1 {
		t.Errorf("%d keys", len(list))
	}
	same(t, "users of the key", get(t, s, func(r core.Reader) ([]core.MachineRef, error) { return r.MachinesUsing(ctx, c.ID, 10) }), []core.MachineRef{m.Ref()})
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.DeleteCredential(ctx, c.ID) }), core.CodeConflict)
	bad := m
	bad.CredentialID = "none"
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.UpdateMachine(ctx, bad, anna, now) }), core.CodeInvalid)
	bad = m
	bad.Importance = "huge"
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.UpdateMachine(ctx, bad, anna, now) }), core.CodeInvalid)

	names := func(f core.MachineFilter) string {
		var out []string
		for _, x := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, f, core.SortMachineName, core.Ascending, p)
		}) {
			out = append(out, x.Name)
		}
		return strings.Join(out, " ")
	}
	yes, no := true, false
	for _, tc := range []struct {
		name string
		f    core.MachineFilter
		want string
	}{
		{"all", core.MachineFilter{}, "db-01 web-01"},
		{"tag", core.MachineFilter{Tag: "PROD"}, "db-01"},
		{"text", core.MachineFilter{Query: "WEB"}, "web-01"},
		{"text in the target", core.MachineFilter{Query: "set@db"}, "db-01"},
		{"a percent sign is no wildcard", core.MachineFilter{Query: "%"}, ""},
		{"an underscore is no wildcard", core.MachineFilter{Query: "web_01"}, ""},
		{"key", core.MachineFilter{CredentialID: c.ID}, "web-01"},
		{"kind", core.MachineFilter{Kind: core.AccessWeb}, ""},
		{"enabled", core.MachineFilter{Enabled: &yes}, "db-01 web-01"},
		{"disabled", core.MachineFilter{Enabled: &no}, ""},
		{"never scanned", core.MachineFilter{Problem: core.ProblemNeverScanned}, "db-01 web-01"},
		{"last failed", core.MachineFilter{Problem: core.ProblemLastFailed}, ""},
		{"host key", core.MachineFilter{HostKey: core.HostKeyNone, Tag: "eu"}, "web-01"},
		{"importance", core.MachineFilter{Importance: core.ImportanceHigh}, "web-01"},
		{"internet", core.MachineFilter{Internet: core.ReachUnknown}, "db-01"},
		{"owner", core.MachineFilter{Owner: "web team"}, "web-01"},
		{"never read", core.MachineFilter{Access: core.AccessFull}, ""},
		{"deleted", core.MachineFilter{Removed: true}, ""},
	} {
		if got := names(tc.f); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error {
		_, err := r.Machines(ctx, core.MachineFilter{}, "id; DROP TABLE machines", core.Ascending, core.Page{})
		return err
	}), core.CodeInvalid)
	same(t, "tags", get(t, s, func(r core.Reader) ([]core.TagCount, error) { return r.MachineTags(ctx) }), []core.TagCount{{Tag: "eu", Machines: 1}, {Tag: "prod", Machines: 1}, {Tag: "web", Machines: 1}})

	for name, sel := range map[string]core.MachineSelection{"ids": {IDs: []string{m.ID, "none"}}, "filter": {Filter: &core.MachineFilter{Tag: "eu"}}} {
		if got := get(t, s, func(r core.Reader) ([]core.Machine, error) { return r.SelectedMachines(ctx, sel) }); len(got) != 1 || got[0].ID != m.ID {
			t.Errorf("selection by %s: %+v", name, got)
		}
	}
	selected := get(t, s, func(r core.Reader) ([]core.Machine, error) {
		return r.SelectMachines(ctx, []string{m.ID}, []string{"web", "prod"})
	})
	if len(selected) != 2 || selected[0].Name != "db-01" {
		t.Errorf("selected %d machines", len(selected))
	}
	if n := get(t, s, func(r core.Reader) ([]core.Machine, error) { return r.SelectMachines(ctx, nil, nil) }); len(n) != 0 {
		t.Errorf("no selection gives %d machines", len(n))
	}

	// Scan marks and the access check.
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.AccessResult(ctx, m.ID); return err }), core.CodeNotFound)
	read, _ := core.NextAccess(core.AccessState{}, core.AccessRead{Facts: []string{"os", "sshd"}, Unknown: []string{"listeners"}}, now)
	refused, _ := core.NextAccess(read, core.AccessRead{ErrorKind: core.ErrorUnreachable}, now.Add(2*time.Hour))
	access := core.AccessResult{CheckedAt: now, Unknown: []model.UnknownFact{{Path: "sshd", Reason: "permission denied"}}, Affected: []string{"CVE-1"}, ContentVersion: 3}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SetAccessResult(ctx, m.ID, access),
			tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now.Add(time.Hour), OS: "Debian GNU/Linux 12", Access: read}),
			tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now.Add(2 * time.Hour), Error: "connection refused", OS: "ignored", Access: refused}))
	})
	same(t, "access", get(t, s, func(r core.Reader) (core.AccessResult, error) { return r.AccessResult(ctx, m.ID) }), access)
	got := machine()
	if !got.LastGoodScanAt.Equal(now.Add(time.Hour)) || !got.LastScanAt.Equal(now.Add(2*time.Hour)) || got.LastError != "connection refused" || got.OS != "Debian GNU/Linux 12" || !got.AccessCheckedAt.Equal(now) {
		t.Errorf("a failed scan must keep the good one: %+v", got)
	}
	same(t, "state of the access", got.Access, refused)
	health := get(t, s, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(ctx) })
	same(t, "health", health, core.MachineHealth{Enabled: 2, NeverScanned: 1, LastFailed: 1, NotChecked: 2, NewestScanAt: now.Add(2 * time.Hour)})

	// Switching a machine off is remembered with its time, and only once.
	for i, enabled := range []bool{false, false, true} {
		got.Enabled = enabled
		update(t, s, func(tx core.Tx) error { return tx.UpdateMachine(ctx, got, anna, now.Add(time.Duration(i+1)*time.Hour)) })
		if x := machine(); x.DisabledAt.IsZero() != enabled || !enabled && !x.DisabledAt.Equal(now.Add(time.Hour)) {
			t.Errorf("enabled %v: disabled at %v", enabled, x.DisabledAt)
		}
	}

	// A key that a deleted machine used can be deleted.
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.RemoveMachine(ctx, m.ID, anna, now), tx.DeleteCredential(ctx, c.ID))
	})
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.Credential(ctx, c.ID); return err }), core.CodeNotFound)
}

func TestHostKeys(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	see := func(name string, when time.Time) (core.HostKey, bool) {
		var k core.HostKey
		var fresh bool
		update(t, s, func(tx core.Tx) (err error) {
			k, fresh, err = tx.SeeHostKey(ctx, core.HostKey{ID: core.NewID(), Machine: m.Ref(), Type: "ssh-ed25519", Key: []byte(name), Fingerprint: "SHA256:" + name, LastSeenAt: when})
			return err
		})
		return k, fresh
	}
	decide := func(k core.HostKey, state core.HostKeyState) {
		update(t, s, func(tx core.Tx) error {
			return tx.DecideHostKey(ctx, k.ID, state, "because of "+k.Fingerprint, anna, now.Add(time.Hour))
		})
	}
	status := func(want core.HostKeyStatus) {
		t.Helper()
		if got := get(t, s, func(r core.Reader) (core.Machine, error) { return r.Machine(ctx, m.ID) }); got.HostKey != want {
			t.Errorf("machine says %q, want %q", got.HostKey, want)
		}
	}
	waiting := func(want int) {
		t.Helper()
		if got := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.HostKey], error) { return r.WaitingHostKeys(ctx, p) }); len(got) != want {
			t.Errorf("%d keys wait, want %d", len(got), want)
		}
	}
	status(core.HostKeyNone)
	old, fresh := see("old", now)
	if !fresh || old.State != core.HostKeyPending || !old.FirstSeenAt.Equal(now) || old.Machine != m.Ref() {
		t.Errorf("first sight: %+v %v", old, fresh)
	}
	status(core.HostKeyWaiting)
	waiting(1)
	if again, fresh := see("old", now.Add(time.Minute)); fresh || again.ID != old.ID || !again.LastSeenAt.Equal(now.Add(time.Minute)) {
		t.Errorf("second sight: %+v %v", again, fresh)
	}
	if old.Compared != nil {
		t.Errorf("nobody has compared the key: %+v", old.Compared)
	}
	compare := func(k core.HostKey, match bool) error {
		return s.Update(ctx, func(tx core.Tx) error {
			return tx.CompareHostKey(ctx, k.ID, core.KeyComparison{Match: match, By: anna, At: now})
		})
	}
	for _, match := range []bool{false, true} {
		if err := compare(old, match); err != nil {
			t.Fatal(err)
		}
		if got := get(t, s, func(r core.Reader) (core.HostKey, error) { return r.HostKey(ctx, old.ID) }); got.Compared == nil || *got.Compared != (core.KeyComparison{Match: match, By: anna, At: now}) {
			t.Errorf("after the comparison: %+v", got.Compared)
		}
	}
	decide(old, core.HostKeyTrusted)
	status(core.HostKeyApproved)
	waiting(0)
	wantCode(t, compare(old, false), core.CodeConflict)
	wantCode(t, compare(core.HostKey{ID: "none"}, false), core.CodeNotFound)
	if got := get(t, s, func(r core.Reader) (core.HostKey, error) { return r.HostKey(ctx, old.ID) }); got.DecidedBy != anna || got.State != core.HostKeyTrusted || got.Reason != "because of SHA256:old" || !got.Compared.Match {
		t.Errorf("after approval: %+v", got)
	}
	changed, _ := see("new", now.Add(time.Hour))
	status(core.HostKeyChanged)
	waiting(1)
	if h := get(t, s, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(ctx) }); h.HostKeyChanged != 1 || h.HostKeyPending != 0 {
		t.Errorf("health: %+v", h)
	}
	decide(changed, core.HostKeyTrusted)
	decide(old, core.HostKeyRejected)
	status(core.HostKeyApproved)
	decide(changed, core.HostKeyRejected)
	status(core.HostKeyRefused)
	if k, fresh := see("new", now.Add(2*time.Hour)); fresh || k.State != core.HostKeyRejected {
		t.Errorf("a rejected key that is seen again must stay rejected: %+v", k)
	}
	if keys := get(t, s, func(r core.Reader) ([]core.HostKey, error) { return r.HostKeysOf(ctx, m.ID) }); len(keys) != 2 || keys[0].ID != changed.ID {
		t.Errorf("keys: %+v", keys)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		_, _, err := tx.SeeHostKey(ctx, core.HostKey{ID: "x", Machine: core.MachineRef{ID: "none"}, Fingerprint: "f", Key: []byte("k"), LastSeenAt: now})
		return err
	}), core.CodeNotFound)
}

func TestScans(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	first, second := addScan(t, s, now, a, b), addScan(t, s, now.Add(time.Second), a)
	claim := func() (core.ScanTarget, bool) {
		var x core.ScanTarget
		var ok bool
		update(t, s, func(tx core.Tx) (err error) { x, ok, err = tx.ClaimScanTarget(ctx, now.Add(time.Minute)); return err })
		return x, ok
	}
	one, _ := claim()
	two, _ := claim()
	if one.ScanID != first.ID || one.Machine != a.Ref() || one.State != core.TargetRunning || two.Machine != b.Ref() {
		t.Errorf("claimed %+v and %+v", one, two)
	}
	if x, ok := claim(); ok {
		t.Errorf("a machine is in two running scans: %+v", x)
	}
	// The database refuses it even when the application gets it wrong.
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		return tx.UpdateScanTarget(ctx, core.ScanTarget{ScanID: second.ID, Position: 0, State: core.TargetRunning})
	}), core.CodeConflict)

	if g := get(t, s, func(r core.Reader) (*core.GoodScan, error) { return r.LastGoodScan(ctx, a.ID) }); g != nil {
		t.Errorf("a good scan before the first one ended: %+v", g)
	}
	one.State, one.FinishedAt, one.Counts, one.Evaluated, one.UnknownFacts = core.TargetCompleted, now.Add(2*time.Minute), model.Counts{Exposed: 1}, 7, 2
	one.Failed, one.WithoutProbe, one.Access, one.Facts, one.Unknown, one.Lost = 1, 2, core.AccessReduced, []string{"os"}, []string{"listeners", "sshd"}, []string{"sshd"}
	one.ByVersion, one.New, one.Alert = 1, core.NewFindings{Exposed: 1, KEV: 1, ExposedIn: []string{"CVE-1"}}, core.NoticeAccessReduced
	set := core.DetectionSet{"CVE-1": "0123456789abcdef", "CVE-2": ""}
	update(t, s, func(tx core.Tx) (err error) {
		if one.EvaluatedSet, err = tx.SaveDetectionSet(ctx, set); err != nil {
			return err
		}
		if again, err := tx.SaveDetectionSet(ctx, maps.Clone(set)); err != nil || again != one.EvaluatedSet {
			t.Errorf("the same set has the names %s and %s (%v)", one.EvaluatedSet, again, err)
		}
		return tx.UpdateScanTarget(ctx, one)
	})
	same(t, "the last good scan", get(t, s, func(r core.Reader) (*core.GoodScan, error) { return r.LastGoodScan(ctx, a.ID) }),
		&core.GoodScan{ScanID: first.ID, At: one.FinishedAt, Evaluated: set, Unknown: one.Unknown})
	if x, ok := claim(); !ok || x.ScanID != second.ID {
		t.Errorf("the waiting scan got %+v %v", x, ok)
	}
	targets := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(ctx, first.ID, nil, p)
	})
	if len(targets) != 2 {
		t.Fatalf("%d targets", len(targets))
	}
	same(t, "target", targets[0], one)
	same(t, "targets that run", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(ctx, first.ID, []core.TargetState{core.TargetRunning, core.TargetQueued}, p)
	}), targets[1:])
	same(t, "states", get(t, s, func(r core.Reader) (map[core.TargetState]int, error) { return r.CountScanTargets(ctx, first.ID) }),
		map[core.TargetState]int{core.TargetCompleted: 1, core.TargetRunning: 1})

	first.State, first.Strict, first.ContentVersion, first.ContentKeyID, first.ContentStale = core.ScanCompletedWithErrors, true, 42, "key-1", true
	first.ByVersion, first.NewExposed, first.NewKEV, first.EndedBy = 1, 2, 3, anna
	first.Opened, first.Closed = 5, 6
	first.Counts, first.MachinesFailed, first.StartedAt, first.FinishedAt = model.Counts{Exposed: 3}, 1, now, now.Add(time.Hour)
	report := bytes.Repeat([]byte(`{"a":1}`), 1000)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.UpdateScan(ctx, first), tx.SaveScanReport(ctx, first.ID, []byte("draft")), tx.SaveScanReport(ctx, first.ID, report))
	})
	first.HasReport, first.Things = true, &core.ScanCount{} // it is counted, and it has changed nothing
	same(t, "scan", get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, first.ID) }), first)
	if got := get(t, s, func(r core.Reader) ([]byte, error) { return r.ScanReport(ctx, first.ID) }); !bytes.Equal(got, report) {
		t.Error("the report came back changed")
	}

	list := func(f core.ScanFilter) int {
		return len(pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Scan], error) { return r.Scans(ctx, f, p) }))
	}
	for _, tc := range []struct {
		f    core.ScanFilter
		want int
	}{{core.ScanFilter{}, 2}, {core.ScanFilter{MachineID: b.ID}, 1}, {core.ScanFilter{State: core.ScanQueued}, 1}, {core.ScanFilter{Trigger: core.TriggerAPI}, 0}, {core.ScanFilter{ScheduleID: "x"}, 0}} {
		if got := list(tc.f); got != tc.want {
			t.Errorf("%+v gives %d scans, want %d", tc.f, got, tc.want)
		}
	}

	// The process ends and starts again.
	update(t, s, func(tx core.Tx) error {
		n, err := tx.InterruptScans(ctx, now.Add(3*time.Hour))
		if n != 1 {
			t.Errorf("%d scans were interrupted, want 1", n)
		}
		return err
	})
	if got := get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, second.ID) }); got.State != core.ScanInterrupted || !got.FinishedAt.Equal(now.Add(3*time.Hour)) {
		t.Errorf("after the restart: %+v", got)
	}
	if _, ok := claim(); ok {
		t.Error("an interrupted scan goes on")
	}

	// A failed scan and an access check are no good scans.
	check := core.Scan{ID: core.NewID(), Kind: core.KindAccess, Trigger: core.TriggerManual, RequestedBy: anna, State: core.ScanCompleted, CreatedAt: now.Add(4 * time.Hour)}
	update(t, s, func(tx core.Tx) error {
		return tx.InsertScan(ctx, check, []core.ScanTarget{{Machine: a.Ref(), Target: a.Target, State: core.TargetCompleted, FinishedAt: now.Add(5 * time.Hour)}})
	})
	failed := core.Scan{ID: core.NewID(), Trigger: core.TriggerManual, RequestedBy: anna, State: core.ScanFailed, CreatedAt: now.Add(4 * time.Hour)}
	update(t, s, func(tx core.Tx) error {
		return tx.InsertScan(ctx, failed, []core.ScanTarget{{Machine: a.Ref(), Target: a.Target, State: core.TargetFailed, FinishedAt: now.Add(6 * time.Hour)}})
	})
	if g := get(t, s, func(r core.Reader) (*core.GoodScan, error) { return r.LastGoodScan(ctx, a.ID) }); g == nil || g.ScanID != first.ID {
		t.Errorf("the last good scan is now %+v", g)
	}
	if list(core.ScanFilter{Kind: core.KindAccess}) != 1 {
		t.Error("the access check is not listed")
	}

	// Cancel what has not started.
	third := addScan(t, s, now.Add(time.Hour), a, b)
	claim()
	update(t, s, func(tx core.Tx) error {
		n, err := tx.CancelQueuedTargets(ctx, third.ID, now)
		if n != 1 {
			t.Errorf("%d targets were cancelled, want 1", n)
		}
		return err
	})

	// Retention removes the report and keeps the scan. A deleted machine
	// leaves its name.
	update(t, s, func(tx core.Tx) error {
		n, err := tx.DeleteScanReports(ctx, now.Add(2*time.Hour))
		if n != 1 {
			t.Errorf("%d reports were removed, want 1", n)
		}
		return errors.Join(err, tx.RemoveMachine(ctx, b.ID, anna, now))
	})
	if g := get(t, s, func(r core.Reader) (*core.GoodScan, error) { return r.LastGoodScan(ctx, a.ID) }); g == nil || len(g.Evaluated) != 2 {
		t.Errorf("the next scan has nothing to compare with: %+v", g)
	}
	update(t, s, func(tx core.Tx) error {
		n, err := tx.PurgeMachines(ctx, now.Add(time.Second))
		if n != 1 {
			t.Errorf("%d machines were purged", n)
		}
		return err
	})
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.ScanReport(ctx, first.ID); return err }), core.CodeNotFound)
	targets = pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(ctx, first.ID, nil, p)
	})
	if targets[1].Machine != (core.MachineRef{Name: "b"}) {
		t.Errorf("a deleted machine in an old scan: %+v", targets[1].Machine)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.SaveScanReport(ctx, "none", report) }), core.CodeNotFound)
}

// TestScanMarks: one letter for each machine, in the order of the scan, also
// after a cancel, a window that is over, and a crash.
func TestScanMarks(t *testing.T) {
	s, _ := newStore(t)
	var ms []core.Machine
	for i := range 9 {
		ms = append(ms, addMachine(t, s, fmt.Sprintf("m%d", i)))
	}
	scan := addScan(t, s, now, ms...)
	marks := func(id string) string {
		return get(t, s, func(r core.Reader) (string, error) { return r.ScanMarks(ctx, id) })
	}
	want := func(id, letters string) {
		t.Helper()
		if got := marks(id); got != letters {
			t.Errorf("the marks are %q, want %q", got, letters)
		}
	}
	want(scan.ID, "wwwwwwwww")
	want("no such scan", "")
	done := func(position int, state core.TargetState, byVersion int, c model.Counts) {
		update(t, s, func(tx core.Tx) error {
			return tx.UpdateScanTarget(ctx, core.ScanTarget{ScanID: scan.ID, Position: position, State: state, ByVersion: byVersion, Counts: c})
		})
	}
	done(0, core.TargetCompleted, 1, model.Counts{Exposed: 2, NotAffected: 5})
	done(1, core.TargetCompleted, 2, model.Counts{Exposed: 2, VersionUnknown: 1})
	done(2, core.TargetCompleted, 0, model.Counts{AffectedNotExposed: 1})
	done(3, core.TargetCompleted, 0, model.Counts{NotAffected: 3, NotApplicable: 4})
	done(4, core.TargetFailed, 0, model.Counts{})
	done(5, core.TargetRunning, 0, model.Counts{})
	want(scan.ID, "xvuknrwww")
	update(t, s, func(tx core.Tx) error { return tx.RemoveMachine(ctx, ms[8].ID, anna, now) })
	want(scan.ID, "xvuknrwwn")
	rows := pages(t, s, 20, func(r core.Reader, p core.Page) (core.List[core.ScanTarget], error) {
		return r.ScanTargets(ctx, scan.ID, nil, p)
	})
	for i, x := range rows {
		if got := marks(scan.ID)[i]; core.Mark(got) != x.Mark() {
			t.Errorf("machine %d has the mark %c and says %c", i, got, x.Mark())
		}
	}

	// A person cancels, and the console dies before the machine that runs has
	// ended. The machine must not stay in that scan for ever.
	scan.State, scan.FinishedAt = core.ScanCancelled, now
	update(t, s, func(tx core.Tx) error {
		if _, err := tx.CancelQueuedTargets(ctx, scan.ID, now); err != nil {
			return err
		}
		return tx.UpdateScan(ctx, scan)
	})
	want(scan.ID, "xvuknrnnn")
	update(t, s, func(tx core.Tx) error { _, err := tx.InterruptScans(ctx, now); return err })
	want(scan.ID, "xvuknnnnn")
	if n := get(t, s, func(r core.Reader) (map[core.TargetState]int, error) { return r.CountScanTargets(ctx, scan.ID) }); n[core.TargetRunning] != 0 || n[core.TargetInterrupted] != 0 || n[core.TargetCancelled] != 4 {
		t.Errorf("after the restart: %v", n)
	}
	if got := get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, scan.ID) }); got.State != core.ScanCancelled {
		t.Errorf("a cancelled scan became %s", got.State)
	}
	again := addScan(t, s, now, ms[5])
	update(t, s, func(tx core.Tx) error {
		x, ok, err := tx.ClaimScanTarget(ctx, now)
		if !ok || x.ScanID != again.ID {
			t.Errorf("the machine cannot be scanned any more: %+v %v", x, ok)
		}
		return err
	})
	want(again.ID, "r")
	update(t, s, func(tx core.Tx) error { _, err := tx.InterruptScans(ctx, now); return err })
	want(again.ID, "n")

	late := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerSchedule, RequestedBy: anna, State: core.ScanQueued, CreatedAt: now, StartBefore: now.Add(time.Minute)}
	update(t, s, func(tx core.Tx) error {
		return tx.InsertScan(ctx, late, []core.ScanTarget{{Machine: ms[0].Ref(), Target: ms[0].Target, State: core.TargetQueued}})
	})
	update(t, s, func(tx core.Tx) error { _, err := tx.SkipLateTargets(ctx, now.Add(time.Hour)); return err })
	want(late.ID, "n")
}

// TestScansToClose: a scan is offered once all of its machines have ended,
// whatever ended them, and until somebody has closed it.
func TestScansToClose(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	one, two := addScan(t, s, now, a, b), addScan(t, s, now.Add(time.Second), a)
	offered := func() []string {
		out := []string{}
		for _, x := range get(t, s, func(r core.Reader) ([]core.Scan, error) { return r.ScansToClose(ctx, 10) }) {
			out = append(out, x.ID)
		}
		return out
	}
	set := func(id string, position int, state core.TargetState) {
		update(t, s, func(tx core.Tx) error {
			return tx.UpdateScanTarget(ctx, core.ScanTarget{ScanID: id, Position: position, State: state})
		})
	}
	same(t, "nothing has ended", offered(), []string{})
	set(one.ID, 0, core.TargetRunning)
	set(one.ID, 1, core.TargetCompleted)
	same(t, "one machine still runs", offered(), []string{})
	set(one.ID, 0, core.TargetFailed)
	update(t, s, func(tx core.Tx) error { _, err := tx.CancelQueuedTargets(ctx, two.ID, now); return err })
	same(t, "both have ended", offered(), []string{one.ID, two.ID})
	if n := len(get(t, s, func(r core.Reader) ([]core.Scan, error) { return r.ScansToClose(ctx, 1) })); n != 1 {
		t.Errorf("the limit of 1 gives %d", n)
	}
	update(t, s, func(tx core.Tx) error { return tx.CloseScan(ctx, one.ID) })
	same(t, "the first is closed", offered(), []string{two.ID})
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.CloseScan(ctx, "none") }), core.CodeNotFound)
}

func TestSchedules(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	x := core.Schedule{ID: core.NewID(), Name: "Nightly", Machines: []core.MachineRef{a.Ref(), b.Ref()}, Tags: []string{"prod"},
		Cadence: core.Cadence{Kind: core.CadenceDaily, Hour: 2, Minute: 30, Zone: "Europe/Berlin"}, LatestStart: &core.TimeOfDay{Hour: 5},
		Strict: true, Enabled: true, NextRunAt: now, CreatedBy: anna, CreatedAt: now, All: true}
	update(t, s, func(tx core.Tx) error { return tx.InsertSchedule(ctx, x) })
	read := func() core.Schedule {
		return get(t, s, func(r core.Reader) (core.Schedule, error) { return r.Schedule(ctx, x.ID) })
	}
	same(t, "schedule", read(), x)
	due := func(at time.Time) int {
		return len(get(t, s, func(r core.Reader) ([]core.Schedule, error) { return r.DueSchedules(ctx, at) }))
	}
	if due(now.Add(-time.Second)) != 0 || due(now) != 1 {
		t.Error("due at the wrong time")
	}
	scan := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerSchedule, RequestedBy: anna, ScheduleID: x.ID, State: core.ScanQueued, CreatedAt: now}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertScan(ctx, scan, nil), tx.SetScheduleRun(ctx, x.ID, now, now.Add(24*time.Hour), scan.ID))
	})
	busy := func() bool {
		return get(t, s, func(r core.Reader) (bool, error) { return r.ScheduleBusy(ctx, x.ID) })
	}
	if !busy() || due(now) != 0 {
		t.Error("the schedule must be busy and not due")
	}
	origin := func() core.ScanOrigin {
		return get(t, s, func(r core.Reader) (core.ScanOrigin, error) { return r.ScanOrigin(ctx, scan.ID) })
	}
	same(t, "who started the scan", origin(), core.ScanOrigin{Trigger: core.TriggerSchedule, By: anna, Schedule: "Nightly"})
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.ScanOrigin(ctx, core.NewID()); return err }), core.CodeNotFound)
	update(t, s, func(tx core.Tx) error {
		scan.State = core.ScanCompleted
		return errors.Join(tx.UpdateScan(ctx, scan), tx.SetScheduleRun(ctx, x.ID, now.Add(time.Hour), now.Add(25*time.Hour), ""))
	})
	if got := read(); busy() || got.LastScanID != scan.ID || !got.LastRunAt.Equal(now.Add(time.Hour)) {
		t.Errorf("after the run: %+v", got)
	}
	update(t, s, func(tx core.Tx) error {
		return tx.SkipScheduleRun(ctx, x.ID, now.Add(2*time.Hour), now.Add(30*time.Hour), "busy")
	})
	if got := read(); got.SkipReason != "busy" || !got.SkippedAt.Equal(now.Add(2*time.Hour)) || !got.LastRunAt.Equal(now.Add(time.Hour)) || !got.NextRunAt.Equal(now.Add(30*time.Hour)) {
		t.Errorf("after a run that was left out: %+v", got)
	}
	update(t, s, func(tx core.Tx) error {
		return tx.SetScheduleRun(ctx, x.ID, now.Add(3*time.Hour), now.Add(30*time.Hour), "")
	})
	if got := read(); got.SkipReason != "" || !got.SkippedAt.IsZero() {
		t.Errorf("after the next run: %+v", got)
	}
	x.Name, x.Machines, x.Tags, x.Enabled, x.LatestStart = "Weekly", []core.MachineRef{b.Ref()}, []string{}, false, nil
	update(t, s, func(tx core.Tx) error { return tx.UpdateSchedule(ctx, x) })
	if got := read(); got.Name != "Weekly" || len(got.Machines) != 1 || got.Enabled || got.LastScanID != scan.ID || got.LatestStart != nil {
		t.Errorf("after the edit: %+v", got)
	}
	bad := x
	bad.Machines = []core.MachineRef{{ID: "none"}}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.UpdateSchedule(ctx, bad) }), core.CodeNotFound)
	bad = x
	bad.ID = core.NewID()
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.InsertSchedule(ctx, bad) }), core.CodeConflict)
	update(t, s, func(tx core.Tx) error { return tx.RemoveMachine(ctx, b.ID, anna, now) })
	if got := read(); len(got.Machines) != 0 {
		t.Errorf("a deleted machine stays in the schedule: %+v", got.Machines)
	}
	update(t, s, func(tx core.Tx) error { return tx.DeleteSchedule(ctx, x.ID) })
	if got := get(t, s, func(r core.Reader) (core.Scan, error) { return r.Scan(ctx, scan.ID) }); got.ScheduleID != "" {
		t.Error("a scan refers to a deleted schedule")
	}
	if list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Schedule], error) { return r.Schedules(ctx, p) }); len(list) != 0 {
		t.Errorf("%d schedules", len(list))
	}
}

// TestFindings stores what ApplyScan returns, reads it back and checks every
// filter against a filter written in Go.
func TestFindings(t *testing.T) {
	s, c := newStore(t)
	web, db := addMachine(t, s, "web-01", "prod", "web"), addMachine(t, s, "db-01", "prod")
	db.Owner = "db team"
	web.Internet = core.ReachYes
	update(t, s, func(tx core.Tx) error {
		// The last scan of db failed, the one before was good.
		return errors.Join(tx.UpdateMachine(ctx, db, anna, now), tx.UpdateMachine(ctx, web, anna, now),
			tx.MarkScanned(ctx, web.ID, core.ScanMark{At: now, OS: "Debian 12", Access: core.AccessState{Level: core.AccessFull}}),
			tx.MarkScanned(ctx, db.ID, core.ScanMark{At: now.Add(-time.Hour), OS: "RHEL 9", Access: core.AccessState{Level: core.AccessFull}}),
			tx.MarkScanned(ctx, db.ID, core.ScanMark{At: now, Error: "no route", Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorUnreachable}}))
	})
	scan := addScan(t, s, now, web, db)

	var all []core.Finding
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictPotential, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	for i := range 60 {
		m := []core.Machine{web, db}[i%2]
		f := newFinding(m, fmt.Sprintf("CVE-2024-%04d", i/2), verdicts[i%5], model.Levels()[i%6])
		if f.OS, f.UncheckedSince = "Debian 12", (time.Time{}); m.ID == db.ID {
			f.OS, f.UncheckedSince = "RHEL 9", now.Add(-time.Hour)
		}
		f.KEV, f.Reviewed, f.NotChecked = i%7 == 0 || i%30 == 4, i%3 == 0, i%11 == 0
		f.State = []core.FindingState{core.FindingOpen, core.FindingOpen, core.FindingResolved, core.FindingOpen, core.FindingRetired}[i/3%5]
		f.Status = f.State
		f.FirstSeenAt, f.LastSeenAt = now.Add(-time.Duration(i+100)*time.Hour), now.Add(-time.Duration(i%4)*time.Hour)
		if i%4 == 1 {
			f.Origin, f.ApprovedBy = core.OriginFeed, "somebody"
		}
		f.OpenedAt = f.FirstSeenAt.Add(time.Duration(i%9) * time.Hour)
		f.LastScanID = scan.ID
		switch f.State {
		case core.FindingResolved:
			f.ClosedAt, f.Resolution = f.OpenedAt.Add(time.Duration(1+i%6)*time.Hour), core.ResolvedPackageGone
		case core.FindingRetired:
			f.ClosedAt = f.OpenedAt.Add(time.Duration(1+i%6) * time.Hour)
		default:
			if i%4 > 0 {
				f.DueAt, f.DueRule, f.DueDays = now.Add(time.Duration(i-30)*time.Hour), "High", 30
			}
			f.Work.State = core.WorkStates()[i%3]
			if i%8 == 0 {
				f.Work.Owner = "web team"
			}
		}
		if f.Owner = f.Work.Owner; f.Owner == "" {
			f.Owner = m.Owner
		}
		if i%5 == 0 {
			f.Package = "100%_odd"
			f.Fix.Package = "odd"
		}
		if i%13 == 0 {
			f.Fix = core.Fix{Kind: core.FixUnknown}
			f.MissingFacts = []string{"sshd"}
		}
		all = append(all, f)
	}
	save(t, s, all...)
	// What is known about attacks: four answers, ransomware, and flaws without a
	// row, which are "not known". The mark of a finding decides about "used".
	states := map[string]core.AttackState{}
	for i := range 30 {
		if i%5 != 4 {
			states[fmt.Sprintf("CVE-2024-%04d", i)] = core.AttackState{Answer: []core.Attack{core.AttackNoReport, core.AttackCodePublic, core.AttackNotKnown, core.AttackUsed}[i%5%4], Listed: i%5 == 3, Ransomware: i%6 == 3, Assessed: i%2 == 0}
		}
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SaveAttackStates(ctx, states), tx.SaveOwnReport(ctx, core.OwnReport{ID: core.NewID(), TargetKind: core.LinkCVE, Target: "cve-2024-0003", Kind: core.LinkReport, Title: "Ours", URL: "https://wiki.example.com/3", CreatedAt: now}),
			tx.SaveOwnReport(ctx, core.OwnReport{ID: core.NewID(), TargetKind: core.LinkProduct, Target: "Odd", Kind: core.LinkReport, Title: "Ours", URL: "https://wiki.example.com/odd", CreatedAt: now}))
	})
	for i := range all {
		f := &all[i]
		f.Attacks = states[f.DetectionID]
		if f.OnList = f.Attacks.Listed; f.Attacks.Answer == "" {
			f.Attacks.Answer = core.AttackNotKnown
		}
		if f.KEV {
			f.Attacks.Answer = core.AttackUsed
		} else if f.Attacks.Used() {
			f.Attacks.Answer = core.AttackCodePublic
		}
	}
	same(t, "one finding", get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, all[7].ID) }), all[7])

	// Accept two open findings, one for a day and one for a week, and call two
	// others false alarms.
	var accepted []int
	for i, f := range all {
		if f.State == core.FindingOpen && len(accepted) < 4 {
			until := now.Add([]time.Duration{24 * time.Hour, 7 * 24 * time.Hour}[len(accepted)%2])
			x := except(t, s, core.ExceptionKinds()[len(accepted)/2], until, f)[0]
			x.Cover(&all[i], now)
			accepted = append(accepted, i)
		}
	}

	yes, no := true, false
	ids := func(fs []core.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.ID)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	status := func(want ...core.FindingState) func(core.Finding) bool {
		return func(f core.Finding) bool { return slices.Contains(want, f.StatusAt(c.t)) }
	}
	attacks := func(want ...core.Attack) func(core.Finding) bool {
		return func(f core.Finding) bool { return slices.Contains(want, f.Attacks.Answer) }
	}
	filters := map[string]struct {
		f    core.FindingFilter
		want func(core.Finding) bool
	}{
		"everything":    {core.FindingFilter{}, func(core.Finding) bool { return true }},
		"open":          {core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, status(core.FindingOpen)},
		"accepted":      {core.FindingFilter{States: []core.FindingState{core.FindingAccepted}}, status(core.FindingAccepted)},
		"false alarm":   {core.FindingFilter{States: []core.FindingState{core.FindingFalseAlarm}}, status(core.FindingFalseAlarm)},
		"open or alarm": {core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingFalseAlarm}}, status(core.FindingOpen, core.FindingFalseAlarm)},
		"both exceptions": {core.FindingFilter{States: []core.FindingState{core.FindingAccepted, core.FindingFalseAlarm}},
			status(core.FindingAccepted, core.FindingFalseAlarm)},
		"exposed": {core.FindingFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, func(f core.Finding) bool {
			return f.Verdict == model.VerdictExposed && f.Origin == core.OriginDetection
		}},
		"exposed by version": {core.FindingFilter{Verdicts: []model.Verdict{core.ExposedByVersion}}, func(f core.Finding) bool { return f.Verdict == model.VerdictExposed && f.Origin == core.OriginFeed }},
		"open and accepted":  {core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted}}, status(core.FindingOpen, core.FindingAccepted)},
		"resolved":           {core.FindingFilter{States: []core.FindingState{core.FindingResolved}}, status(core.FindingResolved)},
		"retired":            {core.FindingFilter{States: []core.FindingState{core.FindingRetired}}, status(core.FindingRetired)},
		"one tag, resolved": {core.FindingFilter{Tags: []string{"web"}, States: []core.FindingState{core.FindingResolved}},
			func(f core.Finding) bool { return f.Machine.ID == web.ID && f.State == core.FindingResolved }},
		"open and resolved": {core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingResolved}}, status(core.FindingOpen, core.FindingResolved)},
		"accepted, resolved, retired": {core.FindingFilter{States: []core.FindingState{core.FindingAccepted, core.FindingResolved, core.FindingRetired}},
			status(core.FindingAccepted, core.FindingResolved, core.FindingRetired)},
		"all states": {core.FindingFilter{States: core.FindingStates()}, func(core.Finding) bool { return true }},
		"verdicts": {core.FindingFilter{Verdicts: []model.Verdict{model.VerdictExposed, model.VerdictPotential}},
			func(f core.Finding) bool { return f.Verdict.Actionable() && f.Shown() != core.ExposedByVersion }},
		"priority":    {core.FindingFilter{Priorities: []model.Level{model.LevelCritical}}, func(f core.Finding) bool { return f.Priority == model.LevelCritical }},
		"kev":         {core.FindingFilter{KEV: &yes}, func(f core.Finding) bool { return f.KEV }},
		"not kev":     {core.FindingFilter{KEV: &no}, func(f core.Finding) bool { return !f.KEV }},
		"used":        {core.FindingFilter{Attacks: []core.Attack{core.AttackUsed}}, attacks(core.AttackUsed)},
		"code public": {core.FindingFilter{Attacks: []core.Attack{core.AttackCodePublic}}, attacks(core.AttackCodePublic)},
		"no report":   {core.FindingFilter{Attacks: []core.Attack{core.AttackNoReport}}, attacks(core.AttackNoReport)},
		"not known":   {core.FindingFilter{Attacks: []core.Attack{core.AttackNotKnown}}, attacks(core.AttackNotKnown)},
		"open, not known or used": {core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Attacks: []core.Attack{core.AttackNotKnown, core.AttackUsed}},
			func(f core.Finding) bool {
				return f.StatusAt(c.t) == core.FindingOpen && attacks(core.AttackNotKnown, core.AttackUsed)(f)
			}},
		"every answer":        {core.FindingFilter{Attacks: model.Attacks()}, func(core.Finding) bool { return true }},
		"ransomware":          {core.FindingFilter{Ransomware: &yes}, func(f core.Finding) bool { return f.Attacks.Ransomware }},
		"no ransomware":       {core.FindingFilter{Ransomware: &no}, func(f core.Finding) bool { return !f.Attacks.Ransomware }},
		"own report":          {core.FindingFilter{OwnReport: &yes}, func(f core.Finding) bool { return f.DetectionID == "CVE-2024-0003" || f.Fix.Package == "odd" }},
		"no own report, prod": {core.FindingFilter{OwnReport: &no, Tags: []string{"prod"}}, func(f core.Finding) bool { return f.DetectionID != "CVE-2024-0003" && f.Fix.Package != "odd" }},
		"reviewed":            {core.FindingFilter{Reviewed: &no}, func(f core.Finding) bool { return !f.Reviewed }},
		"not checked":         {core.FindingFilter{NotChecked: &yes}, func(f core.Finding) bool { return f.NotChecked }},
		"machine":             {core.FindingFilter{Machines: []string{db.ID}}, func(f core.Finding) bool { return f.Machine.ID == db.ID }},
		"two machines":        {core.FindingFilter{Machines: []string{db.ID, web.ID}}, func(core.Finding) bool { return true }},
		// The same urgency on one and on two machines.
		"two machines, not kev": {core.FindingFilter{Machines: []string{db.ID, web.ID}, Tags: []string{"prod"}, KEV: &no}, func(f core.Finding) bool { return !f.KEV }},
		"tag":                   {core.FindingFilter{Tags: []string{"web"}}, func(f core.Finding) bool { return f.Machine.ID == web.ID }},
		"two tags":              {core.FindingFilter{Tags: []string{"web", "prod"}}, func(core.Finding) bool { return true }},
		"unknown tag":           {core.FindingFilter{Tags: []string{"none"}}, func(core.Finding) bool { return false }},
		"detection":             {core.FindingFilter{DetectionID: "CVE-2024-0003"}, func(f core.Finding) bool { return f.DetectionID == "CVE-2024-0003" }},
		"text":                  {core.FindingFilter{Query: "2024-001"}, func(f core.Finding) bool { return strings.Contains(f.DetectionID, "2024-001") }},
		"machine name":          {core.FindingFilter{Query: "DB-0"}, func(f core.Finding) bool { return f.Machine.ID == db.ID }},
		"odd text":              {core.FindingFilter{Query: "%_"}, func(f core.Finding) bool { return f.Package == "100%_odd" }},
		"quote":                 {core.FindingFilter{Query: "' OR '1'='1"}, func(core.Finding) bool { return false }},
		"seen lately":           {core.FindingFilter{SeenSince: now.Add(-time.Hour)}, func(f core.Finding) bool { return !f.LastSeenAt.Before(now.Add(-time.Hour)) }},
		"opened lately":         {core.FindingFilter{OpenedSince: now.Add(-109 * time.Hour)}, func(f core.Finding) bool { return !f.OpenedAt.Before(now.Add(-109 * time.Hour)) }},
		"closed lately":         {core.FindingFilter{ClosedSince: now.Add(-120 * time.Hour)}, func(f core.Finding) bool { return !f.ClosedAt.Before(now.Add(-120 * time.Hour)) }},
		"resolved lately": {core.FindingFilter{States: []core.FindingState{core.FindingResolved}, ClosedSince: now.Add(-130 * time.Hour)},
			func(f core.Finding) bool {
				return f.State == core.FindingResolved && !f.ClosedAt.Before(now.Add(-130*time.Hour))
			}},
		"owner":         {core.FindingFilter{Owners: []string{"DB team"}}, func(f core.Finding) bool { return f.Owner == "db team" }},
		"two owners":    {core.FindingFilter{Owners: []string{"db team", "web team"}}, func(f core.Finding) bool { return f.Owner != "" }},
		"no owner":      {core.FindingFilter{NoOwner: true}, func(f core.Finding) bool { return f.Owner == "" }},
		"owner or none": {core.FindingFilter{NoOwner: true, Owners: []string{"web team"}}, func(f core.Finding) bool { return f.Owner != "db team" }},
		"work":          {core.FindingFilter{Work: []core.WorkState{core.WorkInProgress}}, func(f core.Finding) bool { return f.Work.State == core.WorkInProgress }},
		"overdue":       {core.FindingFilter{Overdue: true}, func(f core.Finding) bool { return f.Overdue(c.t) }},
		"due soon": {core.FindingFilter{DueBefore: now.Add(5 * time.Hour)}, func(f core.Finding) bool {
			return f.State == core.FindingOpen && !f.DueAt.IsZero() && f.DueAt.Before(now.Add(5*time.Hour))
		}},
		"due in a day": {core.FindingFilter{DueWithin: 1}, func(f core.Finding) bool {
			return f.State == core.FindingOpen && !f.DueAt.IsZero() && f.DueAt.Before(c.t.Add(24*time.Hour))
		}},
		"no date":          {core.FindingFilter{NoDue: true}, func(f core.Finding) bool { return f.State == core.FindingOpen && f.DueAt.IsZero() }},
		"version data":     {core.FindingFilter{Origin: core.OriginFeed}, func(f core.Finding) bool { return f.Origin == core.OriginFeed }},
		"from a detection": {core.FindingFilter{Origin: core.OriginDetection, Reviewed: &no}, func(f core.Finding) bool { return f.Origin == core.OriginDetection && !f.Reviewed }},
		"internet":         {core.FindingFilter{Internet: core.ReachYes}, func(f core.Finding) bool { return f.Machine.ID == web.ID }},
		"checked":          {core.FindingFilter{Checked: &yes}, func(f core.Finding) bool { return f.Machine.ID == web.ID && !f.NotChecked }},
		"unchecked":        {core.FindingFilter{Checked: &no}, func(f core.Finding) bool { return f.Machine.ID == db.ID || f.NotChecked }},
		"opened in 5 days": {core.FindingFilter{OpenedWithin: 5}, func(f core.Finding) bool { return !f.OpenedAt.Before(c.t.AddDate(0, 0, -5)) }},
		"open for 5 days":  {core.FindingFilter{OpenedBefore: 5}, func(f core.Finding) bool { return f.OpenedAt.Before(c.t.AddDate(0, 0, -5)) }},
		"closed in 5 days": {core.FindingFilter{ClosedWithin: 5}, func(f core.Finding) bool {
			return !f.ClosedAt.IsZero() && !f.ClosedAt.Before(c.t.AddDate(0, 0, -5))
		}},
		"overdue and resolved":  {core.FindingFilter{Overdue: true, States: []core.FindingState{core.FindingResolved}}, func(core.Finding) bool { return false }},
		"one fix":               {core.FindingFilter{FixKey: all[5].Fix.Key()}, func(f core.Finding) bool { return f.Fix.Package == "odd" }},
		"release of the update": {core.FindingFilter{Platforms: []string{"debian 12", "none 1"}}, func(f core.Finding) bool { return f.Fix.Platform() == "debian 12" }},
		"closed, package gone":  {core.FindingFilter{Resolutions: []core.Resolution{core.ResolvedPackageGone}}, func(f core.Finding) bool { return f.State == core.FindingResolved }},
		"kinds of fix":          {core.FindingFilter{FixKinds: []core.FixKind{core.FixUnknown, core.FixNone}}, func(f core.Finding) bool { return f.Fix.Kind == core.FixUnknown }},
		"exceptions":            {core.FindingFilter{Exceptions: []core.ExceptionKind{core.ExceptionAcceptedRisk}}, func(f core.Finding) bool { return f.StatusAt(c.t) == core.FindingAccepted }},
		"false alarms":          {core.FindingFilter{Exceptions: []core.ExceptionKind{core.ExceptionFalseAlarm}}, func(f core.Finding) bool { return f.StatusAt(c.t) == core.FindingFalseAlarm }},
		"any exception":         {core.FindingFilter{Exceptions: core.ExceptionKinds()}, func(f core.Finding) bool { return f.Accepted(c.t) }},
		"title":                 {core.FindingFilter{Query: "title of cve-2024-0002"}, func(f core.Finding) bool { return f.DetectionID == "CVE-2024-0002" }},
		"combined": {core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{web.ID}, KEV: &no, Priorities: []model.Level{model.LevelHigh, model.LevelCritical, model.LevelInfo}},
			func(f core.Finding) bool {
				return f.StatusAt(c.t) == core.FindingOpen && f.Machine.ID == web.ID && !f.KEV && slices.Contains([]model.Level{model.LevelHigh, model.LevelCritical, model.LevelInfo}, f.Priority)
			}},
	}
	key := map[core.FindingSort]func(f core.Finding) string{
		core.SortFindingUrgency: func(f core.Finding) string {
			return fmt.Sprintf("%05d", core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed))
		},
		core.SortFindingPriority:  func(f core.Finding) string { return fmt.Sprint(f.Priority.Rank()) },
		core.SortFindingFirstSeen: func(f core.Finding) string { return fmt.Sprint(f.FirstSeenAt.UnixMilli()) },
		core.SortFindingLastSeen:  func(f core.Finding) string { return fmt.Sprint(f.LastSeenAt.UnixMilli()) },
		core.SortFindingDetection: func(f core.Finding) string { return f.DetectionID },
		core.SortFindingMachine:   func(f core.Finding) string { return f.Machine.Name },
		core.SortFindingClosed:    func(f core.Finding) string { return fmt.Sprintf("%014d", max(f.ClosedAt.UnixMilli(), 0)) },
		core.SortFindingDue: func(f core.Finding) string {
			if f.DueAt.IsZero() {
				return "no date"
			}
			return fmt.Sprint(f.DueAt.UnixMilli())
		},
	}
	place := map[string]string{} // rows with an equal key keep the order in which they were stored
	for i, f := range all {
		place[f.ID] = fmt.Sprintf(" %03d", i)
	}
	check := func(t *testing.T) {
		for i, name := range slices.Sorted(maps.Keys(filters)) {
			tc := filters[name]
			var want []core.Finding
			for _, f := range all {
				if tc.want(f) {
					want = append(want, f)
				}
			}
			for j, sort := range core.FindingSorts() {
				// Every order with four filters, and one order with the others.
				if every := name == "everything" || name == "open" || name == "combined" || name == "resolved lately"; !every && i%len(core.FindingSorts()) != j {
					continue
				}
				for _, order := range []core.Order{core.Ascending, core.Descending} {
					got := pages(t, s, 7, func(r core.Reader, p core.Page) (core.List[core.Finding], error) {
						return r.Findings(ctx, tc.f, sort, order, p)
					})
					if ids(got) != ids(want) {
						t.Fatalf("%s by %s: %d findings, want %d", name, sort, len(got), len(want))
					}
					for k := 1; k < len(got); k++ {
						a, b := key[sort](got[k-1])+place[got[k-1].ID], key[sort](got[k])+place[got[k].ID]
						if order == core.Descending {
							a, b = b, a
						}
						if a >= b {
							t.Fatalf("%s by %s: rows %d and %d are in the wrong order", name, sort, k-1, k)
						}
					}
					// "Previous" and "next" of a detail page follow the same order.
					for _, k := range []int{0, len(got) / 2, len(got) - 1} {
						if len(got) == 0 {
							break
						}
						want := core.Neighbours{Position: k + 1, Total: core.FindingTotal{N: len(got)}}
						if k > 0 {
							want.Previous = got[k-1].ID
						}
						if k < len(got)-1 {
							want.Next = got[k+1].ID
						}
						same(t, fmt.Sprintf("%s by %s: neighbours of row %d", name, sort, k), get(t, s, func(r core.Reader) (core.Neighbours, error) {
							return r.FindingNeighbours(ctx, got[k].ID, tc.f, sort, order)
						}), want)
					}
				}
			}
			// The numbers and both groupings, against a count by hand.
			counts, byMachine, byDetection := map[core.FindingCount]int{}, map[string]core.MachineGroup{}, map[string]core.DetectionGroup{}
			for _, f := range want {
				counts[core.FindingCount{Status: f.StatusAt(c.t), Verdict: f.Shown(), Priority: f.Priority, KEV: f.KEV, Reviewed: f.Reviewed}]++
				m, ok := byMachine[f.Machine.ID]
				if !ok {
					m = core.MachineGroup{Machine: f.Machine, OS: f.OS, CheckedAt: now, UncheckedSince: f.UncheckedSince, Verdicts: map[model.Verdict]int{}}
					if !m.UncheckedSince.IsZero() {
						m.CheckedAt = m.UncheckedSince
					}
				}
				d, ok := byDetection[f.DetectionID]
				if !ok {
					d = core.DetectionGroup{DetectionID: f.DetectionID, Title: f.Title, Verdicts: map[model.Verdict]int{}}
				}
				m.Findings++
				d.Machines++
				d.Reviewed = d.Reviewed || f.Reviewed
				switch f.StatusAt(c.t) {
				case core.FindingAccepted:
					m.Accepted++
					d.Accepted++
				case core.FindingFalseAlarm:
					m.FalseAlarms++
					d.FalseAlarms++
				default:
					m.Verdicts[f.Shown()]++
					d.Verdicts[f.Shown()]++
				}
				if f.KEV {
					m.KEV++
					d.KEV = true
				}
				if m.Priority == "" || f.Priority.Rank() > m.Priority.Rank() {
					m.Priority = f.Priority
				}
				if d.Priority == "" || f.Priority.Rank() > d.Priority.Rank() {
					d.Priority = f.Priority
				}
				byMachine[f.Machine.ID], byDetection[f.DetectionID] = m, d
			}
			gotCounts := map[core.FindingCount]int{}
			for _, n := range get(t, s, func(r core.Reader) ([]core.FindingCount, error) { return r.CountFindings(ctx, tc.f) }) {
				number := n.N
				n.N = 0
				gotCounts[n] += number
			}
			if !maps.Equal(gotCounts, counts) {
				t.Errorf("%s: counted %v, want %v", name, gotCounts, counts)
			}
			gotMachines, gotDetections := map[string]core.MachineGroup{}, map[string]core.DetectionGroup{}
			// The most urgent group comes first, then the one with more
			// findings, and none comes twice.
			urgency := map[string]int{}
			for _, f := range want {
				for _, id := range []string{f.Machine.ID, f.DetectionID} {
					urgency[id] = max(urgency[id], core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed))
				}
			}
			lastKey := ""
			follows := func(id string, n int, seen bool) {
				t.Helper()
				key := fmt.Sprintf("%05d %05d", urgency[id], n)
				if seen || lastKey != "" && key > lastKey {
					t.Errorf("%s: the group %s with %q comes after %q, seen before: %v", name, id, key, lastKey, seen)
				}
				lastKey = key
			}
			// The page of one update also gets the worst finding of each group.
			worst := func(id, of string, w *core.Finding) {
				t.Helper()
				if (w != nil) != (tc.f.FixKey != "") || w != nil && (of != id || core.Urgency(w.Shown(), w.Priority, w.KEV, w.Reviewed) != urgency[id]) {
					t.Errorf("%s: the worst finding of %s is %+v", name, id, w)
				}
			}
			for _, g := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.MachineGroup], error) {
				return r.FindingsByMachine(ctx, tc.f, p)
			}) {
				_, seen := gotMachines[g.Machine.ID]
				follows(g.Machine.ID, g.Findings, seen)
				due := time.Time{}
				for _, f := range want {
					if tc.f.FixKey != "" && f.Machine.ID == g.Machine.ID && !f.DueAt.IsZero() && (due.IsZero() || f.DueAt.Before(due)) {
						due = f.DueAt
					}
				}
				of := ""
				if g.Worst != nil {
					of = g.Worst.Machine.ID
				}
				if worst(g.Machine.ID, of, g.Worst); !g.DueAt.Equal(due) {
					t.Errorf("%s: %s is due %v, want %v", name, g.Machine.Name, g.DueAt, due)
				}
				g.Worst, g.DueAt = nil, time.Time{}
				gotMachines[g.Machine.ID] = g
			}
			lastKey = ""
			for _, g := range pages(t, s, 4, func(r core.Reader, p core.Page) (core.List[core.DetectionGroup], error) {
				return r.FindingsByDetection(ctx, tc.f, p)
			}) {
				_, seen := gotDetections[g.DetectionID]
				follows(g.DetectionID, g.Machines, seen)
				of := ""
				if g.Worst != nil {
					of = g.Worst.DetectionID
				}
				worst(g.DetectionID, of, g.Worst)
				g.Worst = nil
				gotDetections[g.DetectionID] = g
			}
			same(t, name+": by machine", gotMachines, byMachine)
			same(t, name+": by detection", gotDetections, byDetection)
			limited := get(t, s, func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, tc.f, 1000) })
			if limited != (core.FindingTotal{N: len(want)}) {
				t.Errorf("%s: %v in all, want %d", name, limited, len(want))
			}
			if len(want) > 1 {
				if n := get(t, s, func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, tc.f, len(want)-1) }); n != (core.FindingTotal{N: len(want) - 1, More: true}) {
					t.Errorf("%s: a limited count says %+v", name, n)
				}
			}
			// What a bulk action would touch, by filter and by ids.
			preview, touched, listed := core.SelectionPreview{Findings: len(want), Detections: len(byDetection)}, map[core.MachineRef]bool{}, []string{}
			for _, f := range want {
				touched[f.Machine] = true
				listed = append(listed, f.ID)
				if f.State == core.FindingOpen {
					preview.Open++
				}
				if f.Accepted(c.t) {
					preview.Accepted++
				}
				if f.KEV {
					preview.KEV++
				}
				if f.Overdue(c.t) {
					preview.Overdue++
				}
				if f.Owner != "" {
					preview.Owned++
				}
			}
			preview.Machines = len(touched)
			for _, sel := range []core.FindingSelection{{Filter: &tc.f}, {IDs: listed}} {
				if len(listed) == 0 && sel.Filter == nil {
					continue
				}
				same(t, name+": preview", get(t, s, func(r core.Reader) (core.SelectionPreview, error) { return r.PreviewSelection(ctx, sel) }), preview)
				if got := get(t, s, func(r core.Reader) ([]string, error) { return r.SelectedFindings(ctx, sel) }); len(got) != preview.Open {
					t.Errorf("%s: %d open findings are selected, want %d", name, len(got), preview.Open)
				}
				if got := get(t, s, func(r core.Reader) ([]core.MachineRef, error) { return r.SelectionMachines(ctx, sel) }); len(got) != len(touched) {
					t.Errorf("%s: machines of the selection: %+v", name, got)
				}
			}
		}
	}
	t.Run("now", check)
	// Two days later the first accepted risk is over. No job had to run.
	c.t = now.Add(48 * time.Hour)
	t.Run("two days later", check)
	// The same lists as a database with millions of findings finds them.
	size, many, rare := fewMatches, manyOpen, early
	defer func() { fewMatches, manyOpen, early = size, many, rare }()
	fewMatches, manyOpen, early = 1, 1, 1<<30
	t.Run("the quick way, two days later", check)
	c.t = now
	t.Run("the quick way", check)
	c.t = now.Add(48 * time.Hour)
	if n := len(get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
		return r.Findings(ctx, filters["accepted"].f, "", core.Ascending, core.Page{})
	}).Items); n != 1 {
		t.Errorf("%d accepted findings after two days, want 1", n)
	}

	for _, f := range []func(r core.Reader) error{
		func(r core.Reader) error {
			_, err := r.Findings(ctx, core.FindingFilter{}, "rowid", core.Ascending, core.Page{})
			return err
		},
		func(r core.Reader) error {
			_, err := r.CountFindings(ctx, core.FindingFilter{States: []core.FindingState{"new"}})
			return err
		},
	} {
		wantCode(t, s.View(ctx, f), core.CodeInvalid)
	}
}

func TestFindingGroups(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	b.Owner = "team b"
	update(t, s, func(tx core.Tx) error { return tx.UpdateMachine(ctx, b, anna, now) })
	x := newFinding(a, "CVE-1", model.VerdictExposed, model.LevelMedium)
	y := newFinding(b, "CVE-1", model.VerdictAffectedNotExposed, model.LevelHigh)
	z := newFinding(b, "CVE-2", model.VerdictExposed, model.LevelLow)
	z.KEV = true
	x.FixedVersion, y.FixedVersion, z.FixedVersion = "1:1.0~rc1-2", "1:1.0-1", "9.9" // the epoch decides
	x.DueAt, z.DueAt = now.Add(48*time.Hour), now.Add(24*time.Hour)
	x.DueDays, z.DueDays, x.DueRule, z.DueRule = 1, 1, "r", "r"
	other := newFinding(a, "CVE-3", model.VerdictAffectedExposureUnknown, model.LevelLow)
	other.Fix, other.FixedVersion = core.Fix{Kind: core.FixNone, Ecosystem: "deb", Distro: "debian", Release: "12", Package: "glibc"}, ""
	other.Unread = true
	odd1, odd2 := newFinding(a, "CVE-4", model.VerdictVersionUnknown, model.LevelLow), newFinding(b, "CVE-4", model.VerdictVersionUnknown, model.LevelLow)
	odd1.Fix.Package, odd2.Fix.Package = "odd", "odd"
	odd1.FixedVersion, odd2.FixedVersion = "1.0", "not a version"
	closed := newFinding(b, "CVE-5", model.VerdictExposed, model.LevelCritical)
	closed.State, closed.ClosedAt, closed.Resolution = core.FindingResolved, now.Add(time.Hour), core.ResolvedPackageGone
	save(t, s, x, y, z, other, odd1, odd2, closed)
	open := core.FindingFilter{States: []core.FindingState{core.FindingOpen}, KEV: nil, Verdicts: []model.Verdict{model.VerdictExposed, model.VerdictAffectedNotExposed}}
	same(t, "by detection", get(t, s, func(r core.Reader) (core.List[core.DetectionGroup], error) {
		return r.FindingsByDetection(ctx, open, core.Page{})
	}).Items, []core.DetectionGroup{
		{DetectionID: "CVE-2", Title: "Title of CVE-2", KEV: true, Priority: model.LevelLow, Machines: 1, Verdicts: map[model.Verdict]int{model.VerdictExposed: 1}},
		{DetectionID: "CVE-1", Title: "Title of CVE-1", Priority: model.LevelHigh, Machines: 2,
			Verdicts: map[model.Verdict]int{model.VerdictExposed: 1, model.VerdictAffectedNotExposed: 1}},
	})
	same(t, "by machine", get(t, s, func(r core.Reader) (core.List[core.MachineGroup], error) {
		return r.FindingsByMachine(ctx, open, core.Page{})
	}).Items, []core.MachineGroup{
		{Machine: b.Ref(), KEV: 1, Findings: 2, Priority: model.LevelHigh, Verdicts: map[model.Verdict]int{model.VerdictExposed: 1, model.VerdictAffectedNotExposed: 1}},
		{Machine: a.Ref(), Findings: 1, Priority: model.LevelMedium, Verdicts: map[model.Verdict]int{model.VerdictExposed: 1}},
	})
	fixes := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.FixGroup], error) {
		return r.FindingsByFix(ctx, core.FindingFilter{}, p)
	})
	unknown := &core.Restart{Kind: core.RestartUnknown}
	same(t, "by fix", fixes, []core.FixGroup{
		{Key: x.Fix.Key(), Fix: x.Fix, FixedVersion: "1:1.0-1", Machines: 2, Findings: 3, Detections: 2, Exposed: 2, KEV: true, Attacks: core.AttackUsed, Restart: unknown, Priority: model.LevelHigh, DueAt: z.DueAt, Owners: []core.OwnerCount{{Machines: 1}, {Owner: "team b", Machines: 1}}},
		{Key: odd1.Fix.Key(), Fix: odd1.Fix, Versions: []string{"1.0", "not a version"}, Machines: 2, Findings: 2, Detections: 1, Attacks: core.AttackNotKnown, Restart: unknown, Priority: model.LevelLow, Owners: []core.OwnerCount{{Machines: 1}, {Owner: "team b", Machines: 1}}},
		{Key: other.Fix.Key(), Fix: other.Fix, Machines: 1, Findings: 1, Detections: 1, Attacks: core.AttackNotKnown, Priority: model.LevelLow, Unread: true, Owners: []core.OwnerCount{{Machines: 1}}},
	})
	same(t, "by fix, on one page", get(t, s, func(r core.Reader) (core.List[core.FixGroup], error) {
		return r.FindingsByFix(ctx, core.FindingFilter{}, core.Page{})
	}).Items, fixes)
	same(t, "one fix", get(t, s, func(r core.Reader) (core.List[core.FixGroup], error) {
		return r.FindingsByFix(ctx, core.FindingFilter{FixKey: other.Fix.Key()}, core.Page{})
	}).Items, fixes[2:])
	wantCode(t, s.View(ctx, func(r core.Reader) error {
		_, err := r.FindingsByFix(ctx, core.FindingFilter{FixKey: "%"}, core.Page{})
		return err
	}), core.CodeNotFound)

	// The first findings of many groups are those that a list of each group
	// has, for filters that a small index can answer and for others.
	for name, f := range map[string]core.FindingFilter{"open": open, "every state": {}, "resolved": {States: []core.FindingState{core.FindingResolved}}, "text": {Query: "openssl"}, "one machine": {Machines: []string{b.ID}},
		"no owner": {States: []core.FindingState{core.FindingOpen}, NoOwner: true}, "one fix": {States: []core.FindingState{core.FindingOpen}, FixKey: x.Fix.Key()}, "known exploited": {States: []core.FindingState{core.FindingOpen}, KEV: new(bool)}} {
		for by, ids := range map[core.FindingGroup][]string{core.GroupMachine: {a.ID, b.ID, core.NewID()}, core.GroupDetection: {"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6"}} {
			for _, each := range []int{1, 2, 10} {
				want := map[string][]core.Finding{}
				for _, id := range ids {
					one := f
					if by == core.GroupDetection {
						one.DetectionID = id
					} else if len(f.Machines) > 0 && !slices.Contains(f.Machines, id) {
						continue
					} else {
						one.Machines = []string{id}
					}
					if list := get(t, s, func(r core.Reader) (core.List[core.Finding], error) {
						return r.Findings(ctx, one, core.SortFindingUrgency, core.Descending, core.Page{Limit: each})
					}); len(list.Items) > 0 {
						want[id] = list.Items
					}
				}
				same(t, fmt.Sprintf("the first %d of each %s, %s", each, by, name), get(t, s, func(r core.Reader) (map[string][]core.Finding, error) {
					return r.FirstFindings(ctx, f, by, ids, each)
				}), want)
			}
		}
	}
	same(t, "marks of the machines", get(t, s, func(r core.Reader) ([]core.MachineMark, error) { return r.MachineMarks(ctx) }), []core.MachineMark{
		{Machine: a.Ref(), Tags: []string{}, Packages: []core.PackageMark{{Package: "openssh", Verdict: model.VerdictExposed}, {Package: "glibc", Verdict: model.VerdictAffectedExposureUnknown}, {Package: "odd", Verdict: model.VerdictVersionUnknown}}},
		{Machine: b.Ref(), Owner: "team b", Tags: []string{}, Packages: []core.PackageMark{{Package: "openssh", Verdict: model.VerdictExposed}, {Package: "odd", Verdict: model.VerdictVersionUnknown}}}})

	same(t, "open by detection", get(t, s, func(r core.Reader) (map[string]int, error) {
		return r.OpenByDetection(ctx, []string{"CVE-1", "CVE-3", "CVE-5", "CVE-6"})
	}), map[string]int{"CVE-1": 2, "CVE-3": 1})

	same(t, "search", get(t, s, func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "cve-") }), core.SearchResult{
		Machines: []core.MachineRef{}, Packages: []core.PackageHit{}, Programs: []core.ProgramHit{}, Ports: []core.PortHit{}, Detections: []core.DetectionHit{
			{ID: "CVE-5", Title: "Title of CVE-5"}, {ID: "CVE-4", Title: "Title of CVE-4", Open: 2}, {ID: "CVE-3", Title: "Title of CVE-3", Open: 1},
			{ID: "CVE-2", Title: "Title of CVE-2", Open: 1}, {ID: "CVE-1", Title: "Title of CVE-1", Open: 2}}})
	hits := get(t, s, func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "SSH") })
	if len(hits.Machines) != 2 || len(hits.Packages) != 1 || hits.Packages[0] != (core.PackageHit{Name: "openssh-server", Open: 6}) || hits.More {
		t.Errorf("search for a package and an address: %+v", hits)
	}
	if none := get(t, s, func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "") }); len(none.Machines) != 0 {
		t.Errorf("an empty search finds %+v", none)
	}
}

func TestReviewsAndReports(t *testing.T) {
	s, _ := newStore(t)
	r1 := core.Review{ID: "r1", DetectionID: "CVE-1", SHA256: "aa", Written: "bb", Decision: core.ReviewApproved, Reviewer: anna, Answers: []core.ChecklistAnswer{{Question: "q", Yes: true}}, At: now}
	r2 := r1
	r2.ID, r2.DetectionID, r2.Decision, r2.Comment, r2.At, r2.Written = "r2", "CVE-2", core.ReviewRejected, "wrong setting", now.Add(time.Hour), ""
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.InsertReview(ctx, r1), tx.InsertReview(ctx, r2)) })
	same(t, "reviews", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Review], error) { return r.Reviews(ctx, "", p) }), []core.Review{r2, r1})
	same(t, "approved files", get(t, s, func(r core.Reader) (map[string][]string, error) { return r.ApprovedFiles(ctx) }), map[string][]string{"CVE-1": {"bb"}})
	r3 := r1
	r3.ID, r3.Decision, r3.Written, r3.At = "r3", core.ReviewRejected, "", now.Add(2*time.Hour)
	r4 := r3
	r4.ID, r4.DetectionID = "r0", "CVE-2" // the id alone does not say which one is newer
	undone := errors.New("undone")
	if err := s.Update(ctx, func(tx core.Tx) error {
		latest, err := tx.LatestReviews(ctx)
		same(t, "the newest of each", latest, map[string]core.Review{"CVE-1": r1, "CVE-2": r2})
		if err := errors.Join(err, tx.InsertReview(ctx, r3), tx.InsertReview(ctx, r4)); err != nil {
			return err
		}
		latest, err = tx.LatestReviews(ctx)
		same(t, "the newest of each after two more", latest, map[string]core.Review{"CVE-1": r3, "CVE-2": r4})
		return errors.Join(err, undone)
	}); !errors.Is(err, undone) {
		t.Fatal(err)
	}
	same(t, "reviews of one", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Review], error) { return r.Reviews(ctx, "CVE-1", p) }), []core.Review{r1})

	def := core.ReportDefinition{Type: core.ReportExecutive, Formats: []core.ReportFormat{core.FormatPDF, core.FormatJSON}, Title: "t", Scope: core.Scope{Tags: []string{"prod"}},
		Period: core.ReportPeriod{Kind: core.PeriodDays, Days: 30}}
	brand := core.Brand{ID: "b", Name: "Customer", PreparedBy: "We", Accent: "#1a5fb4", Tag: "prod", LogoType: "image/png", CreatedBy: anna, CreatedAt: now}
	tpl := core.ReportTemplate{ID: "t1", Name: "For the board", Definition: def, CreatedBy: anna, CreatedAt: now, UpdatedAt: now}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SaveBrand(ctx, brand, []byte("PNG")), tx.SaveReportTemplate(ctx, tpl))
	})
	same(t, "brand", get(t, s, func(r core.Reader) (core.Brand, error) { return r.Brand(ctx, "b") }), brand)
	logo := func() (string, error) {
		var data []byte
		err := s.View(ctx, func(r core.Reader) (err error) { data, _, err = r.BrandLogo(ctx, "b"); return err })
		return string(data), err
	}
	brand.Footer = "x"
	update(t, s, func(tx core.Tx) error { return tx.SaveBrand(ctx, brand, nil) })
	if got, err := logo(); got != "PNG" || err != nil {
		t.Errorf("an edit without a logo lost the stored one: %q %v", got, err)
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveBrand(ctx, brand, []byte{}) })
	if _, err := logo(); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("a removed logo: %v", err)
	}
	brand.LogoType = ""
	same(t, "brands", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Brand], error) { return r.Brands(ctx, p) }), []core.Brand{brand})
	tpl.Name, tpl.UpdatedAt = "For the management", now.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.SaveReportTemplate(ctx, tpl) })
	same(t, "template", get(t, s, func(r core.Reader) (core.ReportTemplate, error) { return r.ReportTemplate(ctx, "t1") }), tpl)
	same(t, "templates", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.ReportTemplate], error) {
		return r.ReportTemplates(ctx, p)
	}), []core.ReportTemplate{tpl})

	schedule := core.Schedule{ID: "s1", Name: "Nightly", Cadence: core.Cadence{Kind: core.CadenceDaily, Zone: "UTC"}, CreatedBy: anna, CreatedAt: now}
	plan := core.ReportPlan{ID: "p1", Name: "Monthly", TemplateID: "t1", Cadence: &core.Cadence{Kind: core.CadenceMonthly, Day: core.LastDay, Zone: "UTC"}, Destinations: []string{"d1"},
		Attach: true, OnlyChanges: true, Enabled: true, NextRunAt: now, CreatedBy: anna, CreatedAt: now}
	byHand := core.ReportPlan{ID: "p2", Name: "By hand", Definition: def, Destinations: []string{}, Enabled: true, CreatedBy: anna, CreatedAt: now}
	after := byHand
	after.ID, after.Name, after.AfterScheduleID = "p3", "After the night", "s1"
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertSchedule(ctx, schedule), tx.SaveReportPlan(ctx, plan), tx.SaveReportPlan(ctx, byHand), tx.SaveReportPlan(ctx, after))
	})
	same(t, "plan", get(t, s, func(r core.Reader) (core.ReportPlan, error) { return r.ReportPlan(ctx, "p1") }), plan)
	same(t, "plans", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.ReportPlan], error) { return r.ReportPlans(ctx, p) }), []core.ReportPlan{after, byHand, plan})
	same(t, "due plans", get(t, s, func(r core.Reader) ([]core.ReportPlan, error) { return r.DueReportPlans(ctx, now) }), []core.ReportPlan{plan})
	same(t, "plans after the schedule", get(t, s, func(r core.Reader) ([]core.ReportPlan, error) { return r.PlansAfterSchedule(ctx, "s1") }), []core.ReportPlan{after})
	for name, tc := range map[string]struct {
		f    func(p *core.ReportPlan)
		want core.Code
	}{
		"a taken name":           {func(p *core.ReportPlan) { p.Name = "By hand" }, core.CodeConflict},
		"a time and a schedule":  {func(p *core.ReportPlan) { p.AfterScheduleID = "s1" }, core.CodeInvalid},
		"a template that is not": {func(p *core.ReportPlan) { p.TemplateID = "none" }, core.CodeNotFound},
	} {
		bad := plan
		tc.f(&bad)
		if err := s.Update(ctx, func(tx core.Tx) error { return tx.SaveReportPlan(ctx, bad) }); core.AsError(err).Code != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.DeleteReportTemplate(ctx, "t1") }), core.CodeConflict)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SetReportPlanRun(ctx, "p1", now, now.Add(7*24*time.Hour)), tx.DeleteSchedule(ctx, "s1"), tx.DeleteBrand(ctx, "b"))
	})
	if got := get(t, s, func(r core.Reader) (core.ReportPlan, error) { return r.ReportPlan(ctx, "p3") }); got.AfterScheduleID != "" {
		t.Error("a plan waits for a deleted schedule")
	}

	rep := core.Report{ID: "a", Definition: def, Owner: "db team", PlanID: "p1", RequestedBy: anna, Trigger: core.TriggerSchedule, State: core.ReportQueued, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	later := rep
	later.ID, later.CreatedAt, later.ExpiresAt = "b", now.Add(time.Minute), now.Add(48*time.Hour)
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.InsertReport(ctx, rep), tx.InsertReport(ctx, later)) })
	document, pdf, csv := bytes.Repeat([]byte(`{"a":1} `), 5000), []byte("%PDF"), []byte("a,b")
	file := func(f core.ReportFormat, contents []byte) core.RenderedFile {
		return core.RenderedFile{ReportFile: core.ReportFile{Format: f, Name: "report." + string(f), Rows: 5, TotalRows: 7, Renderer: "0.1.0", MadeAt: now}, Contents: contents}
	}
	data := core.ReportData{Document: document, ContentVersion: 42, From: now.Add(-time.Hour), To: now, AsOf: now, Files: []core.RenderedFile{file(core.FormatPDF, pdf)}}
	update(t, s, func(tx core.Tx) error {
		x, ok, err := tx.ClaimReport(ctx)
		if !ok || x.ID != "a" || x.State != core.ReportRunning {
			t.Errorf("claimed %+v %v", x, ok)
		}
		step := func(want int) {
			if x, _ := tx.Report(ctx, "a"); x.Step != want {
				t.Errorf("the report is at step %d, want %d", x.Step, want)
			}
		}
		step(1)
		tx.SetReportStep(ctx, "a", 3)
		step(3)
		if n, _ := tx.RequeueReports(ctx); n != 1 {
			t.Errorf("%d reports were queued again", n)
		}
		step(0)
		tx.SetReportStep(ctx, "a", 3) // it waits, so there is no step
		step(0)
		tx.ClaimReport(ctx)
		tx.SetReportStep(ctx, "a", 4)
		return errors.Join(err, tx.FinishReport(ctx, "a", data, now.Add(time.Minute)))
	})
	got := get(t, s, func(r core.Reader) (core.Report, error) { return r.Report(ctx, "a") })
	if got.State != core.ReportReady || got.Step != 0 || got.DataSize != int64(len(document)) || len(got.DataSHA256) != 64 || got.ContentVersion != 42 || !got.From.Equal(data.From) || !got.AsOf.Equal(now) ||
		got.Owner != "db team" || got.Trigger != core.TriggerSchedule || len(got.Files) != 1 || got.Files[0].Size != 4 || got.Files[0].TotalRows != 7 || len(got.Files[0].SHA256) != 64 {
		t.Errorf("finished report: %+v", got)
	}
	if x := get(t, s, func(r core.Reader) ([]byte, error) { return r.ReportDocument(ctx, "a") }); !bytes.Equal(x, document) {
		t.Error("the data came back changed")
	}
	// Another format can come later. No file is ever replaced.
	update(t, s, func(tx core.Tx) error { return tx.AddReportFile(ctx, "a", file(core.FormatCSV, csv)) })
	view(t, s, func(r core.Reader) error {
		f, contents, err := r.ReportFile(ctx, "a", core.FormatCSV)
		if string(contents) != "a,b" || f.Name != "report.csv" || f.Rows != 5 {
			t.Errorf("file: %+v %q", f, contents)
		}
		return err
	})
	for name, f := range map[string]func(tx core.Tx) error{
		"finish twice":               func(tx core.Tx) error { return tx.FinishReport(ctx, "a", data, now) },
		"replace a file":             func(tx core.Tx) error { return tx.AddReportFile(ctx, "a", file(core.FormatPDF, csv)) },
		"add to an unfinished one":   func(tx core.Tx) error { return tx.AddReportFile(ctx, "b", file(core.FormatPDF, csv)) },
		"fail a finished one":        func(tx core.Tx) error { return tx.FailReport(ctx, "a", "x", now) },
		"finish one that is waiting": func(tx core.Tx) error { return tx.FinishReport(ctx, "b", data, now) },
	} {
		if err := s.Update(ctx, f); !errors.Is(err, core.ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What was changed behind the back of the console is not handed out.
	packed, _ := pack([]byte("forged"))
	if _, err := s.write.Exec("UPDATE report_files SET contents = ? WHERE format = 'csv'", packed); err != nil {
		t.Fatal(err)
	}
	if err := s.View(ctx, func(r core.Reader) error { _, _, err := r.ReportFile(ctx, "a", core.FormatCSV); return err }); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("a changed file: %v", err)
	}

	update(t, s, func(tx core.Tx) error { return tx.FailReport(ctx, "b", "no content", now) })
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.ReportDocument(ctx, "b"); return err }), core.CodeNotFound)
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, _, err := r.ReportFile(ctx, "b", core.FormatPDF); return err }), core.CodeNotFound)
	expire := func(want int) {
		t.Helper()
		update(t, s, func(tx core.Tx) error {
			n, err := tx.DeleteExpiredReports(ctx, now.Add(time.Hour))
			if n != want {
				t.Errorf("%d reports expired, want %d", n, want)
			}
			return err
		})
	}
	update(t, s, func(tx core.Tx) error { return tx.KeepReport(ctx, "a", true) })
	expire(0)
	update(t, s, func(tx core.Tx) error { return tx.KeepReport(ctx, "a", false) })
	expire(1)
	update(t, s, func(tx core.Tx) error { return tx.DeleteReportPlan(ctx, "p1") })
	list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Report], error) { return r.Reports(ctx, p) })
	if len(list) != 1 || list[0].ID != "b" || list[0].PlanID != "" {
		t.Errorf("reports left: %+v", list)
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.DeleteReport(ctx, "b"), tx.DeleteReportTemplate(ctx, "t1"))
	})
}

func TestDiscoveries(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	d := core.Discovery{ID: "d", Network: "10.0.0.0/24", Ports: []int{22, 443}, State: core.DiscoveryQueued, RequestedBy: anna, Total: 256, CreatedAt: now}
	update(t, s, func(tx core.Tx) error { return tx.InsertDiscovery(ctx, d) })
	d.State, d.StartedAt, d.Done, d.Found, d.New = core.DiscoveryRunning, now, 10, 2, 1
	ref := m.Ref()
	hosts := []core.DiscoveredHost{
		{DiscoveryID: "d", Address: "10.0.0.10", OpenPorts: []int{22}, SeenAt: now},
		{DiscoveryID: "d", Address: "::ffff:10.0.0.9", Name: "web", OpenPorts: []int{22, 443}, Machine: &ref, SeenAt: now},
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.UpdateDiscovery(ctx, d), tx.AddDiscoveredHosts(ctx, hosts), tx.AddDiscoveredHosts(ctx, hosts[:1]))
	})
	same(t, "run", get(t, s, func(r core.Reader) (core.Discovery, error) { return r.Discovery(ctx, "d") }), d)
	hosts[1].Address = "10.0.0.9"
	same(t, "hosts by address", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.DiscoveredHost], error) {
		return r.DiscoveredHosts(ctx, "d", p)
	}),
		[]core.DiscoveredHost{hosts[1], hosts[0]})
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		return tx.AddDiscoveredHosts(ctx, []core.DiscoveredHost{{DiscoveryID: "d", Address: "web"}})
	}), core.CodeInvalid)
	update(t, s, func(tx core.Tx) error {
		n, err := tx.InterruptDiscoveries(ctx, now)
		if n != 1 {
			t.Errorf("%d runs were interrupted", n)
		}
		return err
	})
	if list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Discovery], error) { return r.Discoveries(ctx, p) }); len(list) != 1 || list[0].State != core.DiscoveryInterrupted {
		t.Errorf("runs: %+v", list)
	}
}

func TestDestinations(t *testing.T) {
	s, _ := newStore(t)
	d := core.Destination{ID: "d", Name: "Ops", Kind: core.DestinationSMTP, Address: "mail.example.com:587", From: "a@example.com", Recipients: []string{"b@example.com"},
		Username: "u", Events: []core.NoticeKind{core.NoticeScanFailed, core.NoticeNewKEV}, Daily: []core.NoticeKind{core.NoticeLoginFailed}, DailyAt: core.TimeOfDay{Hour: 7}, Zone: "UTC", HasSecret: true, Enabled: true, CreatedBy: anna, CreatedAt: now}
	update(t, s, func(tx core.Tx) error { return tx.SaveDestination(ctx, d, core.Sealed("pw")) })
	same(t, "destination", get(t, s, func(r core.Reader) (core.Destination, error) { return r.Destination(ctx, "d") }), d)
	d.Name = "Operations"
	update(t, s, func(tx core.Tx) error { return tx.SaveDestination(ctx, d, nil) })
	if got := get(t, s, func(r core.Reader) (core.Sealed, error) { return r.DestinationSecret(ctx, "d") }); string(got) != "pw" {
		t.Error("an edit without a secret lost the stored one")
	}
	subscribed := func(k core.NoticeKind) int {
		return len(get(t, s, func(r core.Reader) ([]core.Destination, error) { return r.SubscribedDestinations(ctx, k) }))
	}
	if subscribed(core.NoticeScanFailed) != 1 || subscribed(core.NoticeLoginFailed) != 1 || subscribed(core.NoticeContentStale) != 0 {
		t.Error("wrong subscriptions")
	}
	y := core.Delivery{ID: "y", DestinationID: "d", DestinationName: "Operations", Notice: core.Notice{Kind: core.NoticeScanFailed, At: now, Subject: "s", Lines: []string{"l"}, Path: "/scans/x"},
		State: core.DeliveryPending, NextAttemptAt: now, CreatedAt: now}
	update(t, s, func(tx core.Tx) error { return tx.InsertDelivery(ctx, y) })
	due := func(at time.Time) []core.Delivery {
		return get(t, s, func(r core.Reader) ([]core.Delivery, error) { return r.DueDeliveries(ctx, at, 10) })
	}
	same(t, "due", due(now), []core.Delivery{y})
	same(t, "one", get(t, s, func(r core.Reader) (core.Delivery, error) { return r.Delivery(ctx, "y") }), y)
	z := y
	z.ID, z.Digest, z.NextAttemptAt = "z", true, now.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.InsertDelivery(ctx, z) })
	same(t, "due with the summary", due(now.Add(time.Hour)), []core.Delivery{y, z})
	update(t, s, func(tx core.Tx) error { z.State = core.DeliveryDelivered; return tx.UpdateDelivery(ctx, z) })
	y.Attempts, y.NextAttemptAt, y.LastError = 1, now.Add(time.Minute), "refused"
	update(t, s, func(tx core.Tx) error { return tx.UpdateDelivery(ctx, y) })
	if len(due(now)) != 0 || len(due(now.Add(time.Minute))) != 1 {
		t.Error("the next attempt is at the wrong time")
	}
	// A clock that ran ahead gave it its time. It does not wait until that day comes.
	y.NextAttemptAt = now.Add(25 * 24 * time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.UpdateDelivery(ctx, y) })
	if len(due(now)) != 1 {
		t.Error("a message waits for a day that a wrong clock has chosen")
	}
	y.NextAttemptAt = now.Add(time.Minute)
	y.State, y.DeliveredAt = core.DeliveryDelivered, now.Add(time.Minute)
	update(t, s, func(tx core.Tx) error { return tx.UpdateDelivery(ctx, y) })
	same(t, "deliveries", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Delivery], error) { return r.Deliveries(ctx, "d", p) }), []core.Delivery{z, y})
	update(t, s, func(tx core.Tx) error {
		n, err := tx.DeleteOldDeliveries(ctx, now.Add(time.Second))
		if n != 1 { // the last one that arrived stays
			t.Errorf("%d deliveries were removed", n)
		}
		return errors.Join(err, tx.DeleteDestination(ctx, "d"))
	})
	if list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Destination], error) { return r.Destinations(ctx, p) }); len(list) != 0 {
		t.Errorf("%d destinations", len(list))
	}
}

// TestDestinationHealth: trouble begins with the first message that did not get through since the
// last one that did, however long ago that is, and it ends with one that arrives. What is deleted
// because of its age changes nothing about that.
func TestDestinationHealth(t *testing.T) {
	s, _ := newStore(t)
	day := func(n int) time.Time { return now.AddDate(0, 0, n) }
	health := func() core.DestinationHealth {
		return get(t, s, func(r core.Reader) (core.DestinationHealth, error) { return r.DestinationHealth(ctx, "d") })
	}
	add := func(id string, n int, state core.DeliveryState, attempts int, problem string) {
		update(t, s, func(tx core.Tx) error {
			x := core.Delivery{ID: id, DestinationID: "d", State: state, Attempts: attempts, LastError: problem, CreatedAt: day(n)}
			if state == core.DeliveryDelivered {
				x.DeliveredAt = day(n).Add(time.Minute)
			}
			if state == core.DeliveryPending {
				x.NextAttemptAt = day(n).Add(time.Hour)
			}
			return tx.InsertDelivery(ctx, x)
		})
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SaveDestination(ctx, core.Destination{ID: "d", Name: "d", Kind: core.DestinationWebhook, Address: "https://example.com", Enabled: true, CreatedBy: anna, CreatedAt: now}, core.Sealed("k")),
			tx.SaveDestination(ctx, core.Destination{ID: "e", Name: "e", Kind: core.DestinationWebhook, Address: "https://example.com", Enabled: true, CreatedBy: anna, CreatedAt: now}, core.Sealed("k")),
			tx.InsertDelivery(ctx, core.Delivery{ID: "other", DestinationID: "e", State: core.DeliveryDelivered, CreatedAt: day(40), DeliveredAt: day(40)}))
	})
	same(t, "without a message", health(), core.DestinationHealth{})
	add("w0", 1, core.DeliveryPending, 0, "")
	same(t, "one on its way", health(), core.DestinationHealth{Any: true})
	add("a", 2, core.DeliveryFailed, 6, "an old reason")
	add("b", 3, core.DeliveryDelivered, 1, "")
	same(t, "one that arrived ends it", health(), core.DestinationHealth{Any: true, LastDelivered: day(3).Add(time.Minute)})
	for i := range 23 {
		add("f"+string(rune('a'+i)), 4+i, core.DeliveryFailed, 6, "connection refused")
	}
	add("p", 30, core.DeliveryPending, 2, "no route")
	want := core.DestinationHealth{Any: true, LastDelivered: day(3).Add(time.Minute), FailingSince: day(4), Error: "no route", Waiting: 1, NextTry: day(30).Add(time.Hour)}
	same(t, "trouble of 26 days", health(), want)
	update(t, s, func(tx core.Tx) error { _, err := tx.DeleteOldDeliveries(ctx, day(60)); return err })
	same(t, "after the old ones are deleted", health(), want)
	if n := len(pages(t, s, 50, func(r core.Reader, p core.Page) (core.List[core.Delivery], error) { return r.Deliveries(ctx, "d", p) })); n != 4 {
		t.Errorf("%d messages are kept, want the last that arrived, the first that did not, and two that wait", n)
	}
}

// A destination with many waiting messages does not hide those of another.
func TestDueDeliveriesOfEachDestination(t *testing.T) {
	s, _ := newStore(t)
	update(t, s, func(tx core.Tx) error {
		for _, id := range []string{"a", "b", "c"} {
			d := core.Destination{ID: id, Name: id, Kind: core.DestinationWebhook, Address: "https://example.com", Enabled: id != "c", CreatedBy: anna, CreatedAt: now}
			if err := tx.SaveDestination(ctx, d, core.Sealed("k")); err != nil {
				return err
			}
			for i := range 5 {
				if id == "b" && i > 0 {
					break
				}
				at := now.Add(time.Duration(-i) * time.Minute)
				if err := tx.InsertDelivery(ctx, core.Delivery{ID: id + string(rune('0'+i)), DestinationID: id, State: core.DeliveryPending, NextAttemptAt: now, CreatedAt: at}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	var ids []string
	for _, x := range get(t, s, func(r core.Reader) ([]core.Delivery, error) { return r.DueDeliveries(ctx, now, 2) }) {
		ids = append(ids, x.ID)
	}
	if want := []string{"a4", "a3", "b0"}; !slices.Equal(ids, want) {
		t.Errorf("due are %v, want %v", ids, want)
	}
}

func TestAudit(t *testing.T) {
	s, _ := newStore(t)
	p := core.Principal{Kind: core.KindUser, ID: "anna-id", Name: "anna", Address: "192.0.2.7"}
	e := p.Entry(now, "machine.create", core.Object{Kind: "machine", ID: "m1", Name: "web-01"})
	e.Details = map[string]string{"target": "ssh://x"}
	login := core.AuditEntry{At: now.Add(time.Hour), By: core.System("login").Actor(), Action: core.ActionLoginFailed, Outcome: core.OutcomeFailed}
	author := core.AuditEntry{At: now.Add(2 * time.Hour), By: p.Actor(), Action: "authority.x", Outcome: core.OutcomeOK}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.AddAudit(ctx, e), tx.AddAudit(ctx, login), tx.AddAudit(ctx, author))
	})
	list := func(f core.AuditFilter) []core.AuditEntry {
		return pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.AuditEntry], error) { return r.AuditEntries(ctx, f, p) })
	}
	same(t, "all, newest first", list(core.AuditFilter{}), []core.AuditEntry{author, login, e})
	for name, tc := range map[string]struct {
		f    core.AuditFilter
		want int
	}{
		"area":                          {core.AuditFilter{Action: "auth."}, 1},
		"action":                        {core.AuditFilter{Action: "machine.create"}, 1},
		"actor":                         {core.AuditFilter{ActorID: "anna-id"}, 2},
		"object":                        {core.AuditFilter{ObjectID: "m1"}, 1},
		"outcome":                       {core.AuditFilter{Outcome: core.OutcomeFailed}, 1},
		"time":                          {core.AuditFilter{From: now.Add(time.Hour), To: now.Add(2 * time.Hour)}, 1},
		"group":                         {core.AuditFilter{Area: core.AuditMachines}, 1},
		"sign-in":                       {core.AuditFilter{Area: core.AuditSignIn}, 1},
		"address":                       {core.AuditFilter{Address: "192.0.2.7"}, 1},
		"name":                          {core.AuditFilter{Query: "WEB-"}, 1},
		"a sign that stands for itself": {core.AuditFilter{Query: "web_01"}, 0},
		"two":                           {core.AuditFilter{Area: core.AuditMachines, Outcome: core.OutcomeFailed}, 0},
	} {
		if got := len(list(tc.f)); got != tc.want {
			t.Errorf("%s: %d entries, want %d", name, got, tc.want)
		}
		if got := get(t, s, func(r core.Reader) (int, error) { return r.CountAudit(ctx, tc.f) }); got != tc.want {
			t.Errorf("%s: %d entries are counted, want %d", name, got, tc.want)
		}
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.CountAudit(ctx, core.AuditFilter{Area: "x"}); return err }), core.CodeInvalid)
	// Nobody changes the log, not even with SQL.
	locked := func() {
		t.Helper()
		for _, q := range []string{"UPDATE audit SET action = 'x'", "DELETE FROM audit"} {
			if _, err := s.write.Exec(q); err == nil || !strings.Contains(err.Error(), "cannot be changed") {
				t.Errorf("%s: %v", q, err)
			}
		}
	}
	locked()
	// Old entries go when their time is over, and only these.
	update(t, s, func(tx core.Tx) error {
		n, err := tx.PurgeAudit(ctx, now.Add(time.Hour))
		if n != 1 {
			t.Errorf("%d entries were purged, want 1", n)
		}
		return err
	})
	same(t, "after the purge", list(core.AuditFilter{}), []core.AuditEntry{author, login})
	update(t, s, func(tx core.Tx) error { return tx.AddAudit(ctx, e) }) // an old one, which only another purge may delete
	locked()
	if _, err := s.write.Exec("DELETE FROM audit WHERE action = 'machine.create'"); err == nil {
		t.Error("an old entry can be deleted without a purge")
	}
}

func TestHistoryCannotBeChanged(t *testing.T) {
	s, _ := newStore(t)
	save(t, s, newFinding(addMachine(t, s, "a"), "CVE-1", model.VerdictExposed, model.LevelHigh))
	update(t, s, func(tx core.Tx) error {
		return tx.InsertReview(ctx, core.Review{ID: "r", DetectionID: "d", Decision: core.ReviewApproved, Reviewer: anna, At: now})
	})
	update(t, s, func(tx core.Tx) error {
		_, _, err := tx.InsertTargetPolicy(ctx, core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: now, SetBy: anna})
		return err
	})
	for _, q := range []string{"UPDATE finding_events SET kind = 'x'", "UPDATE target_policies SET off = 1", "UPDATE reviews SET decision = 'rejected'", "DELETE FROM reviews"} {
		if _, err := s.write.Exec(q); err == nil || !strings.Contains(err.Error(), "cannot be changed") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestContentVersions(t *testing.T) {
	s, _ := newStore(t)
	one := core.ContentVersion{Version: 41, ActivatedAt: now, GeneratedAt: now.Add(-time.Hour), ExpiresAt: now.Add(day), KeyID: "key-1", Detections: 7, Skipped: 1, Added: []string{}, Changed: []string{}, Removed: []string{},
		Files: 38, FilesRemoved: []string{}}
	two := one
	two.Version, two.Compared, two.Added, two.Changed, two.Removed, two.AddedN, two.ChangedN, two.RemovedN = 42, true, []string{"CVE-1"}, []string{"CVE-2"}, []string{"CVE-3"}, 1, 2, 3
	two.FilesChanged, two.FilesRemoved = 5, []string{"rows/debian-9.jsonl.gz"}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.AddContentVersion(ctx, one), tx.AddContentVersion(ctx, two), tx.CountContentEffect(ctx, 42, 5, 1), tx.CountContentEffect(ctx, 42, 1, 0),
			tx.CountContentEffect(ctx, 7, 1, 1), tx.AddContentVersion(ctx, core.ContentVersion{Version: 42, Detections: 8}))
	})
	two.Opened, two.Retired = 6, 1
	two.Detections, two.Skipped = 8, 0 // a file that failed at first came with a later pull
	same(t, "versions", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.ContentVersion], error) {
		return r.ContentVersions(ctx, p)
	}), []core.ContentVersion{two, one})
}

// TestDetectionVersions: since when a detection is in use here, and which
// content changed it last. One that comes back has changed.
func TestDetectionVersions(t *testing.T) {
	s, _ := newStore(t)
	at := func(version int64) time.Time { return now.Add(time.Duration(version) * day) }
	update(t, s, func(tx core.Tx) error {
		var errs []error
		for _, x := range []struct {
			version      int64
			all, changed []string
		}{
			{1, []string{"a", "b"}, nil},
			{2, []string{"a", "b", "c"}, []string{"c"}},
			{3, []string{"b", "c"}, []string{"b"}},
			{4, []string{"a", "b", "c"}, []string{"a"}},
			{4, []string{"a", "b", "c"}, []string{"a"}}, // the same content twice
		} {
			errs = append(errs, tx.AddContentVersion(ctx, core.ContentVersion{Version: x.version, ActivatedAt: at(x.version), KeyID: "k"}), tx.MarkDetections(ctx, x.version, x.all, x.changed))
		}
		return errors.Join(errs...)
	})
	for id, want := range map[string][2]int64{"a": {1, 4}, "b": {1, 3}, "c": {2, 0}, "d": {0, 0}} {
		view(t, s, func(r core.Reader) error {
			first, changed, err := r.DetectionVersions(ctx, id)
			for i, m := range []*core.ContentMark{first, changed} {
				if (m == nil) != (want[i] == 0) || m != nil && (m.Version != want[i] || !m.At.Equal(at(want[i]))) {
					t.Errorf("%s: first %+v, changed %+v, want %v", id, first, changed, want)
				}
			}
			return err
		})
	}
}

// TestContentOfDays: a day names the content of its scans when only one
// version opened findings on it.
func TestContentOfDays(t *testing.T) {
	s, _ := newStore(t)
	start := now.Truncate(day)
	first := start.UnixMilli() / day.Milliseconds()
	update(t, s, func(tx core.Tx) error {
		var errs []error
		for version := range int64(4) {
			errs = append(errs, tx.AddContentVersion(ctx, core.ContentVersion{Version: version + 1, ActivatedAt: start, KeyID: "k"}))
		}
		errs = append(errs, tx.CountContentEffect(ctx, 1, 5, 0), tx.CountContentEffect(ctx, 2, 1, 0), tx.CountContentEffect(ctx, 4, 1, 0))
		return errors.Join(errs...)
	})
	for i, x := range []struct {
		version  int64
		from, to time.Duration // 0: it runs
	}{
		{1, time.Hour, 2 * time.Hour},
		{3, 3 * time.Hour, 4 * time.Hour}, // opened nothing
		{2, day + 23*time.Hour, 2*day + time.Hour},
		{1, 2*day + 2*time.Hour, 2*day + 3*time.Hour},
		{4, 4 * day, 0},
	} {
		ended := int64(0)
		if x.to > 0 {
			ended = start.Add(x.to).UnixMilli()
		}
		if _, err := s.write.Exec("INSERT INTO scans (id, kind, trigger, requested_by, state, content_version, machines, created_at, started_at, finished_at) VALUES (?, 'scan', 'manual', '{}', 'completed', ?, 1, ?, ?, ?)",
			fmt.Sprint(i), x.version, start.UnixMilli(), start.Add(x.from).UnixMilli(), ended); err != nil {
			t.Fatal(err)
		}
	}
	got := get(t, s, func(r core.Reader) (map[int64]int64, error) {
		return r.(*tx).contentOfDays(ctx, []int64{first, first + 1, first + 2, first + 3, first + 4})
	})
	same(t, "content of the days", got, map[int64]int64{first: 1, first + 1: 2, first + 2: 0, first + 3: 0, first + 4: 4})
}

func TestSettings(t *testing.T) {
	s, _ := newStore(t)
	x := core.Setting{Key: "content.last_pull", Value: []byte(`{"ok":true}`), UpdatedAt: now, UpdatedBy: anna}
	y := core.Setting{Key: "vault.check", Sealed: core.Sealed("s"), UpdatedAt: now, UpdatedBy: anna}
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.SetSetting(ctx, x), tx.SetSetting(ctx, y)) })
	for _, want := range []core.Setting{x, y} {
		same(t, want.Key, get(t, s, func(r core.Reader) (core.Setting, error) { return r.Setting(ctx, want.Key) }), want)
	}
	for _, bad := range []core.Setting{{Key: "a"}, {Key: "a", Value: []byte("{")}, {Key: "a", Value: []byte("1"), Sealed: core.Sealed("x")}} {
		if err := s.Update(ctx, func(tx core.Tx) error { return tx.SetSetting(ctx, bad) }); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	update(t, s, func(tx core.Tx) error { return tx.DeleteSetting(ctx, x.Key) })
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.Setting(ctx, x.Key); return err }), core.CodeNotFound)
}

func TestWalkSecrets(t *testing.T) {
	s, _ := newStore(t)
	// Every column of the schema that ends in _sealed is on the list.
	inSchema := map[string]bool{}
	for _, line := range get(t, s, func(r core.Reader) ([]string, error) {
		return all(ctx, r.(*tx), func(row scanner) (x string, err error) { return x, row.Scan(&x) },
			`SELECT m.name || '.' || p.name FROM sqlite_schema m JOIN pragma_table_info(m.name) p WHERE m.type = 'table' AND p.name LIKE '%\_sealed' ESCAPE '\'`)
	}) {
		inSchema[line] = true
	}
	listed := map[string]bool{}
	for _, c := range sealedColumns {
		listed[c.table+"."+c.column] = true
	}
	if !maps.Equal(inSchema, listed) {
		t.Fatalf("schema has %v, the list has %v", inSchema, listed)
	}

	refs := map[core.SecretRef]string{
		core.CredentialKeyRef("c1"):        "key",
		core.CredentialPassphraseRef("c1"): "pass",
		core.CredentialKeyRef("c2"):        "key2",
		core.TOTPSecretRef("anna-id"):      "totp",
		core.DestinationSecretRef("d"):     "mail",
		core.SettingRef("vault.check"):     "check",
	}
	update(t, s, func(tx core.Tx) error {
		u := user("anna", core.RoleAdmin)
		u.TOTPSecret = core.Sealed("totp")
		c := core.Credential{ID: "c1", Name: "one", Kind: core.CredentialSSHKey, CreatedBy: anna, CreatedAt: now}
		c2 := c
		c2.ID, c2.Name = "c2", "two"
		return errors.Join(tx.InsertUser(ctx, u), tx.InsertUser(ctx, user("ben")),
			tx.InsertCredential(ctx, c, core.CredentialSecret{PrivateKey: core.Sealed("key"), Passphrase: core.Sealed("pass")}),
			tx.InsertCredential(ctx, c2, core.CredentialSecret{PrivateKey: core.Sealed("key2")}),
			tx.SaveDestination(ctx, core.Destination{ID: "d", Name: "d", Kind: core.DestinationSMTP, CreatedBy: anna}, core.Sealed("mail")),
			tx.SetSetting(ctx, core.Setting{Key: "vault.check", Sealed: core.Sealed("check"), UpdatedBy: anna}))
	})
	walk := func(change func(string) core.Sealed) (map[core.SecretRef]string, error) {
		seen := map[core.SecretRef]string{}
		err := s.Update(ctx, func(tx core.Tx) error {
			n, err := tx.WalkSecrets(ctx, func(ref core.SecretRef, sealed core.Sealed) (core.Sealed, error) {
				seen[ref] = string(sealed)
				return change(string(sealed)), nil
			})
			if err == nil && n != len(refs) {
				t.Errorf("visited %d secrets, want %d", n, len(refs))
			}
			return err
		})
		return seen, err
	}
	seen, err := walk(func(old string) core.Sealed { return core.Sealed("new " + old) })
	if err != nil {
		t.Fatal(err)
	}
	same(t, "first walk", seen, refs)
	if _, err := walk(func(string) core.Sealed { return nil }); err == nil {
		t.Error("a secret was replaced by nothing")
	}
	seen, err = walk(func(old string) core.Sealed { return core.Sealed(old) })
	if err != nil {
		t.Fatal(err)
	}
	for ref := range refs {
		refs[ref] = "new " + refs[ref]
	}
	same(t, "after the first walk", seen, refs)
}
