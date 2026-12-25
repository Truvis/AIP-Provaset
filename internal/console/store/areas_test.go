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
		User:         core.User{ID: name + "-id", Name: name, Roles: append(core.Roles{}, rs...), CreatedAt: now, PasswordChangedAt: now},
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
		return errors.Join(tx.TouchAPIToken(ctx, k.ID, now.Add(time.Minute)), tx.RevokeAPIToken(ctx, k.ID, now.Add(2*time.Minute)), tx.RevokeAPIToken(ctx, k.ID, now.Add(time.Hour)))
	})
	k.LastUsedAt, k.RevokedAt = now.Add(time.Minute), now.Add(2*time.Minute)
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
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.UpdateMachine(ctx, m), tx.TouchCredential(ctx, c.ID, now.Add(time.Hour)))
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
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.UpdateMachine(ctx, bad) }), core.CodeInvalid)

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
	access := core.AccessResult{CheckedAt: now, Unknown: []model.UnknownFact{{Path: "sshd", Reason: "permission denied"}}, Affected: []string{"CVE-1"}, ContentVersion: 3}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SetAccessResult(ctx, m.ID, access),
			tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now.Add(time.Hour), OS: "Debian GNU/Linux 12"}),
			tx.MarkScanned(ctx, m.ID, core.ScanMark{At: now.Add(2 * time.Hour), Error: "connection refused", OS: "ignored"}))
	})
	same(t, "access", get(t, s, func(r core.Reader) (core.AccessResult, error) { return r.AccessResult(ctx, m.ID) }), access)
	got := machine()
	if !got.LastGoodScanAt.Equal(now.Add(time.Hour)) || !got.LastScanAt.Equal(now.Add(2*time.Hour)) || got.LastError != "connection refused" || got.OS != "Debian GNU/Linux 12" || !got.AccessCheckedAt.Equal(now) {
		t.Errorf("a failed scan must keep the good one: %+v", got)
	}
	health := get(t, s, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(ctx) })
	same(t, "health", health, core.MachineHealth{Enabled: 2, NeverScanned: 1, LastFailed: 1})

	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.DeleteMachine(ctx, m.ID), tx.DeleteCredential(ctx, c.ID))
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
		update(t, s, func(tx core.Tx) error { return tx.DecideHostKey(ctx, k.ID, state, anna, now.Add(time.Hour)) })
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
	decide(old, core.HostKeyTrusted)
	status(core.HostKeyApproved)
	waiting(0)
	if got := get(t, s, func(r core.Reader) (core.HostKey, error) { return r.HostKey(ctx, old.ID) }); got.DecidedBy != anna || got.State != core.HostKeyTrusted {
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

	one.State, one.FinishedAt, one.Counts, one.Evaluated, one.UnknownFacts = core.TargetCompleted, now.Add(2*time.Minute), model.Counts{Exposed: 1}, 7, 2
	update(t, s, func(tx core.Tx) error { return tx.UpdateScanTarget(ctx, one) })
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
	first.Counts, first.MachinesFailed, first.StartedAt, first.FinishedAt = model.Counts{Exposed: 3}, 1, now, now.Add(time.Hour)
	report := bytes.Repeat([]byte(`{"a":1}`), 1000)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.UpdateScan(ctx, first), tx.SaveScanReport(ctx, first.ID, []byte("draft")), tx.SaveScanReport(ctx, first.ID, report))
	})
	first.HasReport = true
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
		return errors.Join(err, tx.DeleteMachine(ctx, b.ID))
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

func TestSchedules(t *testing.T) {
	s, _ := newStore(t)
	a, b := addMachine(t, s, "a"), addMachine(t, s, "b")
	x := core.Schedule{ID: core.NewID(), Name: "Nightly", Machines: []core.MachineRef{a.Ref(), b.Ref()}, Tags: []string{"prod"},
		Cadence: core.Cadence{Kind: core.CadenceDaily, Hour: 2, Minute: 30, Zone: "Europe/Berlin"}, Strict: true, Enabled: true, NextRunAt: now, CreatedBy: anna, CreatedAt: now}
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
	scan := core.Scan{ID: core.NewID(), Trigger: core.TriggerSchedule, RequestedBy: anna, ScheduleID: x.ID, State: core.ScanQueued, CreatedAt: now}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertScan(ctx, scan, nil), tx.SetScheduleRun(ctx, x.ID, now, now.Add(24*time.Hour), scan.ID))
	})
	busy := func() bool {
		return get(t, s, func(r core.Reader) (bool, error) { return r.ScheduleBusy(ctx, x.ID) })
	}
	if !busy() || due(now) != 0 {
		t.Error("the schedule must be busy and not due")
	}
	update(t, s, func(tx core.Tx) error {
		scan.State = core.ScanCompleted
		return errors.Join(tx.UpdateScan(ctx, scan), tx.SetScheduleRun(ctx, x.ID, now.Add(time.Hour), now.Add(25*time.Hour), ""))
	})
	if got := read(); busy() || got.LastScanID != scan.ID || !got.LastRunAt.Equal(now.Add(time.Hour)) {
		t.Errorf("after the run: %+v", got)
	}
	x.Name, x.Machines, x.Tags, x.Enabled = "Weekly", []core.MachineRef{b.Ref()}, []string{}, false
	update(t, s, func(tx core.Tx) error { return tx.UpdateSchedule(ctx, x) })
	if got := read(); got.Name != "Weekly" || len(got.Machines) != 1 || got.Enabled || got.LastScanID != scan.ID {
		t.Errorf("after the edit: %+v", got)
	}
	bad := x
	bad.Machines = []core.MachineRef{{ID: "none"}}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.UpdateSchedule(ctx, bad) }), core.CodeNotFound)
	bad = x
	bad.ID = core.NewID()
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.InsertSchedule(ctx, bad) }), core.CodeConflict)
	update(t, s, func(tx core.Tx) error { return tx.DeleteMachine(ctx, b.ID) })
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
	scan := addScan(t, s, now, web, db)

	var all []core.Finding
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictPotential, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	for i := range 60 {
		m := []core.Machine{web, db}[i%2]
		f := newFinding(m, fmt.Sprintf("CVE-2024-%04d", i/2), verdicts[i%5], model.Levels()[i%6])
		f.KEV, f.Reviewed, f.NotChecked = i%7 == 0, i%3 == 0, i%11 == 0
		f.State = []core.FindingState{core.FindingOpen, core.FindingOpen, core.FindingResolved, core.FindingOpen, core.FindingRetired}[i/3%5]
		f.Status = f.State
		f.FirstSeenAt, f.LastSeenAt = now.Add(-time.Duration(i)*time.Hour), now.Add(-time.Duration(i%4)*time.Hour)
		f.LastScanID = scan.ID
		if i%5 == 0 {
			f.Package = "100%_odd"
		}
		all = append(all, f)
	}
	save(t, s, all...)
	same(t, "one finding", get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, all[7].ID) }), all[7])

	// Accept two open findings, one for a day and one for a week.
	var accepted []int
	for i, f := range all {
		if f.State == core.FindingOpen && len(accepted) < 2 {
			until := now.Add([]time.Duration{24 * time.Hour, 7 * 24 * time.Hour}[len(accepted)])
			update(t, s, func(tx core.Tx) error {
				return tx.InsertException(ctx, core.Exception{ID: fmt.Sprint("x", i), FindingID: f.ID, Reason: "known", CreatedBy: anna, CreatedAt: now, ExpiresAt: until})
			})
			all[i].AcceptedUntil = until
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
	filters := map[string]struct {
		f    core.FindingFilter
		want func(core.Finding) bool
	}{
		"everything":        {core.FindingFilter{}, func(core.Finding) bool { return true }},
		"open":              {core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, status(core.FindingOpen)},
		"accepted":          {core.FindingFilter{States: []core.FindingState{core.FindingAccepted}}, status(core.FindingAccepted)},
		"open and accepted": {core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted}}, status(core.FindingOpen, core.FindingAccepted)},
		"resolved":          {core.FindingFilter{States: []core.FindingState{core.FindingResolved}}, status(core.FindingResolved)},
		"open and resolved": {core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingResolved}}, status(core.FindingOpen, core.FindingResolved)},
		"accepted, resolved, retired": {core.FindingFilter{States: []core.FindingState{core.FindingAccepted, core.FindingResolved, core.FindingRetired}},
			status(core.FindingAccepted, core.FindingResolved, core.FindingRetired)},
		"all states": {core.FindingFilter{States: core.FindingStates()}, func(core.Finding) bool { return true }},
		"verdicts": {core.FindingFilter{Verdicts: []model.Verdict{model.VerdictExposed, model.VerdictPotential}},
			func(f core.Finding) bool { return f.Verdict.Actionable() }},
		"priority":      {core.FindingFilter{Priorities: []model.Level{model.LevelCritical}}, func(f core.Finding) bool { return f.Priority == model.LevelCritical }},
		"kev":           {core.FindingFilter{KEV: &yes}, func(f core.Finding) bool { return f.KEV }},
		"not kev":       {core.FindingFilter{KEV: &no}, func(f core.Finding) bool { return !f.KEV }},
		"reviewed":      {core.FindingFilter{Reviewed: &no}, func(f core.Finding) bool { return !f.Reviewed }},
		"not checked":   {core.FindingFilter{NotChecked: &yes}, func(f core.Finding) bool { return f.NotChecked }},
		"machine":       {core.FindingFilter{Machines: []string{db.ID}}, func(f core.Finding) bool { return f.Machine.ID == db.ID }},
		"two machines":  {core.FindingFilter{Machines: []string{db.ID, web.ID}}, func(core.Finding) bool { return true }},
		"tag":           {core.FindingFilter{Tags: []string{"web"}}, func(f core.Finding) bool { return f.Machine.ID == web.ID }},
		"two tags":      {core.FindingFilter{Tags: []string{"web", "prod"}}, func(core.Finding) bool { return true }},
		"unknown tag":   {core.FindingFilter{Tags: []string{"none"}}, func(core.Finding) bool { return false }},
		"detection":     {core.FindingFilter{DetectionID: "CVE-2024-0003"}, func(f core.Finding) bool { return f.DetectionID == "CVE-2024-0003" }},
		"text":          {core.FindingFilter{Query: "2024-001"}, func(f core.Finding) bool { return strings.Contains(f.DetectionID, "2024-001") }},
		"machine name":  {core.FindingFilter{Query: "DB-0"}, func(f core.Finding) bool { return f.Machine.ID == db.ID }},
		"odd text":      {core.FindingFilter{Query: "%_"}, func(f core.Finding) bool { return f.Package == "100%_odd" }},
		"quote":         {core.FindingFilter{Query: "' OR '1'='1"}, func(core.Finding) bool { return false }},
		"seen lately":   {core.FindingFilter{SeenSince: now.Add(-time.Hour)}, func(f core.Finding) bool { return !f.LastSeenAt.Before(now.Add(-time.Hour)) }},
		"opened lately": {core.FindingFilter{OpenedSince: now.Add(-9 * time.Hour)}, func(f core.Finding) bool { return !f.FirstSeenAt.Before(now.Add(-9 * time.Hour)) }},
		"combined": {core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Machines: []string{web.ID}, KEV: &no, Priorities: []model.Level{model.LevelHigh, model.LevelCritical, model.LevelInfo}},
			func(f core.Finding) bool {
				return f.StatusAt(c.t) == core.FindingOpen && f.Machine.ID == web.ID && !f.KEV && slices.Contains([]model.Level{model.LevelHigh, model.LevelCritical, model.LevelInfo}, f.Priority)
			}},
	}
	key := map[core.FindingSort]func(f core.Finding) string{
		core.SortFindingUrgency:   func(f core.Finding) string { return fmt.Sprintf("%05d", core.Urgency(f.Verdict, f.Priority, f.KEV)) },
		core.SortFindingPriority:  func(f core.Finding) string { return fmt.Sprint(f.Priority.Rank()) },
		core.SortFindingFirstSeen: func(f core.Finding) string { return fmt.Sprint(f.FirstSeenAt.UnixMilli()) },
		core.SortFindingLastSeen:  func(f core.Finding) string { return fmt.Sprint(f.LastSeenAt.UnixMilli()) },
		core.SortFindingDetection: func(f core.Finding) string { return f.DetectionID },
		core.SortFindingMachine:   func(f core.Finding) string { return f.Machine.Name },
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
				// Every order with three filters, and one order with the others.
				if every := name == "everything" || name == "open" || name == "combined"; !every && i%len(core.FindingSorts()) != j {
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
						a, b := key[sort](got[k-1])+got[k-1].ID, key[sort](got[k])+got[k].ID
						if order == core.Descending {
							a, b = b, a
						}
						if a >= b {
							t.Fatalf("%s by %s: rows %d and %d are in the wrong order", name, sort, k-1, k)
						}
					}
				}
			}
			// The counts and both groupings add up to the same number.
			total, machines, detections := 0, 0, 0
			for _, n := range get(t, s, func(r core.Reader) ([]core.FindingCount, error) { return r.CountFindings(ctx, tc.f) }) {
				total += n.N
			}
			for _, g := range pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.MachineGroup], error) {
				return r.FindingsByMachine(ctx, tc.f, p)
			}) {
				machines += g.Findings
			}
			for _, g := range pages(t, s, 4, func(r core.Reader, p core.Page) (core.List[core.DetectionGroup], error) {
				return r.FindingsByDetection(ctx, tc.f, p)
			}) {
				detections += g.Machines
			}
			if total != len(want) || machines != len(want) || detections != len(want) {
				t.Errorf("%s: counted %d, by machine %d, by detection %d, want %d", name, total, machines, detections, len(want))
			}
		}
	}
	t.Run("now", check)
	// Two days later the first accepted risk is over. No job had to run.
	c.t = now.Add(48 * time.Hour)
	t.Run("two days later", check)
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
	x := newFinding(a, "CVE-1", model.VerdictExposed, model.LevelMedium)
	y := newFinding(b, "CVE-1", model.VerdictAffectedNotExposed, model.LevelHigh)
	z := newFinding(b, "CVE-2", model.VerdictExposed, model.LevelLow)
	z.KEV = true
	y.LastSeenAt = now.Add(time.Hour)
	save(t, s, x, y, z)
	same(t, "by detection", get(t, s, func(r core.Reader) (core.List[core.DetectionGroup], error) {
		return r.FindingsByDetection(ctx, core.FindingFilter{}, core.Page{})
	}).Items, []core.DetectionGroup{
		{DetectionID: "CVE-2", Title: "Title of CVE-2", KEV: true, Priority: model.LevelLow, Machines: 1, Verdicts: map[model.Verdict]int{model.VerdictExposed: 1}, LastSeenAt: now},
		{DetectionID: "CVE-1", Title: "Title of CVE-1", Priority: model.LevelHigh, Machines: 2,
			Verdicts: map[model.Verdict]int{model.VerdictExposed: 1, model.VerdictAffectedNotExposed: 1}, LastSeenAt: now.Add(time.Hour)},
	})
	same(t, "by machine", get(t, s, func(r core.Reader) (core.List[core.MachineGroup], error) {
		return r.FindingsByMachine(ctx, core.FindingFilter{}, core.Page{})
	}).Items, []core.MachineGroup{
		{Machine: b.Ref(), KEV: 1, Findings: 2, Priority: model.LevelHigh, Verdicts: map[model.Verdict]int{model.VerdictExposed: 1, model.VerdictAffectedNotExposed: 1}},
		{Machine: a.Ref(), Findings: 1, Priority: model.LevelMedium, Verdicts: map[model.Verdict]int{model.VerdictExposed: 1}},
	})
}

// TestLifeCycleThroughTheStore follows one finding over several scans.
func TestLifeCycleThroughTheStore(t *testing.T) {
	s, c := newStore(t)
	m := addMachine(t, s, "web-01")
	const id = "CVE-2024-6387"
	scanOnce := func(when time.Time, f *model.Finding, content ...string) core.Finding {
		t.Helper()
		c.t = when
		scan := addScan(t, s, when, m)
		update(t, s, func(tx core.Tx) error {
			current, err := tx.FindingsOfMachine(ctx, m.ID)
			if err != nil {
				return err
			}
			res := core.MachineResult{MachineID: m.ID, State: core.TargetCompleted}
			if f != nil {
				res.Results = []core.DetectionResult{{DetectionID: id, Finding: f}}
			}
			changes := core.ApplyScan(m.Ref(), current, res, core.ScanStamp{ScanID: scan.ID, At: when, InContent: func(d string) bool { return slices.Contains(content, d) }}, core.NewID)
			for _, ch := range changes {
				if ch.EndException != "" {
					x, err := tx.ActiveException(ctx, ch.Finding.ID)
					if err != nil {
						return err
					}
					if err := tx.EndException(ctx, x.ID, ch.EndException, core.System("engine").Actor(), when); err != nil {
						return err
					}
				}
			}
			return errors.Join(tx.SaveFindings(ctx, changes), tx.RecordDailyStats(ctx, core.DayOf(when)))
		})
		return get(t, s, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(ctx, m.ID) })[id]
	}
	result := func(v model.Verdict, installed string) *model.Finding {
		return &model.Finding{ID: id, Title: "t", Verdict: v, Basis: model.BasisConditionMet, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh,
			Tier: model.TierT1, InstalledVersion: installed, Evidence: []model.FactValue{{Path: "sshd.logingracetime", Value: "120"}}}
	}
	day := 24 * time.Hour
	f := scanOnce(now, result(model.VerdictAffectedNotExposed, "1.0"), id)
	if f.Status != core.FindingOpen {
		t.Fatalf("after the first scan: %+v", f)
	}
	exc := core.Exception{ID: core.NewID(), FindingID: f.ID, Reason: "behind a firewall", CreatedBy: anna, CreatedAt: now, ExpiresAt: now.Add(30 * day)}
	update(t, s, func(tx core.Tx) error { return tx.InsertException(ctx, exc) })
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		twin := exc
		twin.ID = core.NewID()
		return tx.InsertException(ctx, twin)
	}), core.CodeConflict)
	if f = scanOnce(now.Add(day), result(model.VerdictAffectedNotExposed, "1.0"), id); f.Status != core.FindingAccepted {
		t.Errorf("a scan with the same answer: %q", f.Status)
	}
	if f = scanOnce(now.Add(2*day), result(model.VerdictExposed, "1.0"), id); f.Status != core.FindingOpen || !f.AcceptedUntil.IsZero() {
		t.Errorf("now exposed: %+v", f)
	}
	got := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, exc.ID) })
	if got.EndReason != core.EndWorse || got.Machine != m.Ref() || got.DetectionID != id {
		t.Errorf("the accepted risk: %+v", got)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.EndException(ctx, exc.ID, core.EndRevoked, anna, now) }), core.CodeConflict)
	if f = scanOnce(now.Add(3*day), result(model.VerdictNotAffected, "1.5"), id); f.Status != core.FindingResolved || f.InstalledVersion != "1.0" {
		t.Errorf("fixed: %+v", f)
	}
	if f = scanOnce(now.Add(4*day), result(model.VerdictExposed, "1.0"), id); f.Status != core.FindingOpen || f.Reopened != 1 || !f.FirstSeenAt.Equal(now) {
		t.Errorf("back again: %+v", f)
	}
	if f = scanOnce(now.Add(5*day), nil, id); !f.NotChecked || f.Status != core.FindingOpen {
		t.Errorf("not checked: %+v", f)
	}
	if f = scanOnce(now.Add(6*day), nil, "CVE-other"); f.Status != core.FindingRetired || f.NotChecked {
		t.Errorf("gone from the content: %+v", f)
	}

	events := pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.FindingEvent], error) {
		return r.FindingEvents(ctx, f.ID, p)
	})
	var kinds []string
	for _, e := range slices.Backward(events) {
		kinds = append(kinds, string(e.Kind))
	}
	if got, want := strings.Join(kinds, " "), "opened changed acceptance_ended resolved reopened retired"; got != want {
		t.Errorf("history %q, want %q", got, want)
	}
	if e := events[2]; e.Before == nil || e.Before.InstalledVersion != "1.0" || e.After.InstalledVersion != "1.5" || e.ScanID == "" {
		t.Errorf("the event of the fix: %+v", e)
	}
	detail := get(t, s, func(r core.Reader) (*model.Finding, error) { return r.FindingResult(ctx, f.ID) })
	if detail.Verdict != model.VerdictExposed || len(detail.Evidence) != 1 || detail.Evidence[0].Value != "120" {
		t.Errorf("the scanner's result: %+v", detail)
	}

	changes := pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.FindingChangeRow], error) {
		return r.FindingChanges(ctx, now.Add(3*day), now.Add(6*day), []core.EventKind{core.EventResolved, core.EventReopened, core.EventRetired}, p)
	})
	if len(changes) != 2 || changes[0].Event.Kind != core.EventResolved || changes[1].Finding.ID != f.ID || changes[1].Finding.Machine != m.Ref() {
		t.Errorf("changes in the window: %+v", changes)
	}

	stats := get(t, s, func(r core.Reader) ([]core.DailyStat, error) {
		return r.DailyStats(ctx, core.DayOf(now), core.DayOf(now.Add(4*day)))
	})
	same(t, "trend", stats, []core.DailyStat{
		{Day: "2026-12-25", Verdict: model.VerdictAffectedNotExposed, Priority: model.LevelHigh, Open: 1},
		{Day: "2026-12-26", Verdict: model.VerdictAffectedNotExposed, Priority: model.LevelHigh, Accepted: 1},
		{Day: "2026-12-27", Verdict: model.VerdictExposed, Priority: model.LevelHigh, Open: 1},
		{Day: "2026-12-29", Verdict: model.VerdictExposed, Priority: model.LevelHigh, Open: 1},
	})

	// The machine goes, and its findings, history and accepted risks with it.
	update(t, s, func(tx core.Tx) error { return tx.DeleteMachine(ctx, m.ID) })
	for _, table := range []string{"findings", "finding_results", "finding_events", "exceptions"} {
		var n int
		if err := s.read.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows left (%v)", table, n, err)
		}
	}
}

func TestExceptionsEnd(t *testing.T) {
	s, c := newStore(t)
	f := newFinding(addMachine(t, s, "a"), "CVE-1", model.VerdictExposed, model.LevelHigh)
	save(t, s, f)
	x := core.Exception{ID: "x1", FindingID: f.ID, Reason: "r", CreatedBy: anna, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	update(t, s, func(tx core.Tx) error { return tx.InsertException(ctx, x) })
	list := func(ended bool) int {
		return len(pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Exception], error) {
			return r.Exceptions(ctx, ended, p)
		}))
	}
	if list(false) != 1 || list(true) != 1 {
		t.Error("the accepted risk is not listed")
	}
	c.t = now.Add(2 * time.Hour)
	if list(false) != 0 || list(true) != 1 {
		t.Error("an accepted risk that ran out is listed as in force")
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.ActiveException(ctx, f.ID); return err }), core.CodeNotFound)
	if n := get(t, s, func(r core.Reader) ([]core.Exception, error) { return r.ExpiredExceptions(ctx, c.t, 10) }); len(n) != 1 {
		t.Errorf("%d to sweep", len(n))
	}
	// A new one is possible before the sweep has run.
	x.ID, x.CreatedAt, x.ExpiresAt = "x2", c.t, c.t.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.InsertException(ctx, x) })
	if got := get(t, s, func(r core.Reader) (core.Exception, error) { return r.Exception(ctx, "x1") }); got.EndReason != core.EndExpired || !got.EndedAt.Equal(now.Add(time.Hour)) {
		t.Errorf("the first one: %+v", got)
	}
	update(t, s, func(tx core.Tx) error { return tx.EndException(ctx, "x2", core.EndRevoked, anna, c.t) })
	if got := get(t, s, func(r core.Reader) (core.Finding, error) { return r.Finding(ctx, f.ID) }); got.Status != core.FindingOpen {
		t.Errorf("after the revocation: %q", got.Status)
	}
	wantCode(t, s.Update(ctx, func(tx core.Tx) error {
		return tx.InsertException(ctx, core.Exception{ID: "x3", FindingID: "none", Reason: "r", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	}), core.CodeNotFound)
}

func TestReviewsAndReports(t *testing.T) {
	s, _ := newStore(t)
	r1 := core.Review{ID: "r1", DetectionID: "CVE-1", SHA256: "aa", Decision: core.ReviewApproved, Reviewer: anna, Answers: []core.ChecklistAnswer{{Question: "q", Yes: true}}, At: now}
	r2 := r1
	r2.ID, r2.DetectionID, r2.Decision, r2.Comment, r2.At = "r2", "CVE-2", core.ReviewRejected, "wrong setting", now.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.InsertReview(ctx, r1), tx.InsertReview(ctx, r2)) })
	same(t, "reviews", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Review], error) { return r.Reviews(ctx, "", p) }), []core.Review{r2, r1})
	same(t, "reviews of one", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Review], error) { return r.Reviews(ctx, "CVE-1", p) }), []core.Review{r1})

	plan := core.ReportPlan{ID: "p1", Name: "Monthly", Definition: core.ReportDefinition{Type: core.ReportExecutive, Format: core.FormatPDF, Title: "t", Tags: []string{"prod"}},
		Cadence: &core.Cadence{Kind: core.CadenceWeekly, Weekday: 1, Zone: "UTC"}, Destinations: []string{"d1"}, Enabled: true, NextRunAt: now, CreatedBy: anna, CreatedAt: now}
	byHand := plan
	byHand.ID, byHand.Name, byHand.Cadence = "p2", "By hand", nil
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SaveReportPlan(ctx, plan), tx.SaveReportPlan(ctx, byHand))
	})
	same(t, "plan", get(t, s, func(r core.Reader) (core.ReportPlan, error) { return r.ReportPlan(ctx, "p1") }), plan)
	same(t, "plans", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.ReportPlan], error) { return r.ReportPlans(ctx, p) }), []core.ReportPlan{byHand, plan})
	same(t, "due plans", get(t, s, func(r core.Reader) ([]core.ReportPlan, error) { return r.DueReportPlans(ctx, now) }), []core.ReportPlan{plan})
	plan.Name = "By hand"
	wantCode(t, s.Update(ctx, func(tx core.Tx) error { return tx.SaveReportPlan(ctx, plan) }), core.CodeConflict)
	update(t, s, func(tx core.Tx) error { return tx.SetReportPlanRun(ctx, "p1", now, now.Add(7*24*time.Hour)) })

	rep := core.Report{ID: "a", Definition: plan.Definition, PlanID: "p1", RequestedBy: anna, State: core.ReportQueued, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	later := rep
	later.ID, later.CreatedAt, later.ExpiresAt = "b", now.Add(time.Minute), now.Add(48*time.Hour)
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.InsertReport(ctx, rep), tx.InsertReport(ctx, later)) })
	file := bytes.Repeat([]byte("page "), 5000)
	update(t, s, func(tx core.Tx) error {
		x, ok, err := tx.ClaimReport(ctx)
		if !ok || x.ID != "a" || x.State != core.ReportRunning {
			t.Errorf("claimed %+v %v", x, ok)
		}
		if n, _ := tx.RequeueReports(ctx); n != 1 {
			t.Errorf("%d reports were queued again", n)
		}
		tx.ClaimReport(ctx)
		return errors.Join(err, tx.FinishReport(ctx, "a", file, 42, now.Add(time.Minute)))
	})
	got := get(t, s, func(r core.Reader) (core.Report, error) { return r.Report(ctx, "a") })
	if got.State != core.ReportReady || got.Size != int64(len(file)) || len(got.SHA256) != 64 || got.ContentVersion != 42 {
		t.Errorf("finished report: %+v", got)
	}
	if data := get(t, s, func(r core.Reader) ([]byte, error) { return r.ReportFile(ctx, "a") }); !bytes.Equal(data, file) {
		t.Error("the file came back changed")
	}
	for name, f := range map[string]func(tx core.Tx) error{
		"finish twice":         func(tx core.Tx) error { return tx.FinishReport(ctx, "a", []byte("other"), 1, now) },
		"fail a finished one":  func(tx core.Tx) error { return tx.FailReport(ctx, "a", "x", now) },
		"finish a waiting one": func(tx core.Tx) error { return tx.FinishReport(ctx, "b", []byte("other"), 1, now) },
	} {
		if err := s.Update(ctx, f); !errors.Is(err, core.ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	update(t, s, func(tx core.Tx) error { return tx.FailReport(ctx, "b", "no content", now) })
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.ReportFile(ctx, "b"); return err }), core.CodeNotFound)
	update(t, s, func(tx core.Tx) error {
		n, err := tx.DeleteExpiredReports(ctx, now.Add(time.Hour))
		if n != 1 {
			t.Errorf("%d reports expired", n)
		}
		return errors.Join(err, tx.DeleteReportPlan(ctx, "p1"))
	})
	list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Report], error) { return r.Reports(ctx, p) })
	if len(list) != 1 || list[0].ID != "b" || list[0].PlanID != "" {
		t.Errorf("reports left: %+v", list)
	}
	update(t, s, func(tx core.Tx) error { return tx.DeleteReport(ctx, "b") })
}

func TestDiscoveries(t *testing.T) {
	s, _ := newStore(t)
	m := addMachine(t, s, "web-01")
	d := core.Discovery{ID: "d", Network: "10.0.0.0/24", Ports: []int{22, 443}, State: core.DiscoveryQueued, RequestedBy: anna, Total: 256, CreatedAt: now}
	update(t, s, func(tx core.Tx) error { return tx.InsertDiscovery(ctx, d) })
	d.State, d.StartedAt, d.Done, d.Found = core.DiscoveryRunning, now, 10, 2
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
		Username: "u", Events: []core.NoticeKind{core.NoticeScanFailed, core.NoticeNewKEV}, HasSecret: true, Enabled: true, CreatedBy: anna, CreatedAt: now}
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
	if subscribed(core.NoticeScanFailed) != 1 || subscribed(core.NoticeContentStale) != 0 {
		t.Error("wrong subscriptions")
	}
	y := core.Delivery{ID: "y", DestinationID: "d", DestinationName: "Operations", Notice: core.Notice{Kind: core.NoticeScanFailed, At: now, Subject: "s", Lines: []string{"l"}, Path: "/scans/x"},
		State: core.DeliveryPending, NextAttemptAt: now, CreatedAt: now}
	update(t, s, func(tx core.Tx) error { return tx.InsertDelivery(ctx, y) })
	due := func(at time.Time) []core.Delivery {
		return get(t, s, func(r core.Reader) ([]core.Delivery, error) { return r.DueDeliveries(ctx, at, 10) })
	}
	same(t, "due", due(now), []core.Delivery{y})
	y.Attempts, y.NextAttemptAt, y.LastError = 1, now.Add(time.Minute), "refused"
	update(t, s, func(tx core.Tx) error { return tx.UpdateDelivery(ctx, y) })
	if len(due(now)) != 0 || len(due(now.Add(time.Minute))) != 1 {
		t.Error("the next attempt is at the wrong time")
	}
	y.State, y.DeliveredAt = core.DeliveryDelivered, now.Add(time.Minute)
	update(t, s, func(tx core.Tx) error { return tx.UpdateDelivery(ctx, y) })
	same(t, "deliveries", pages(t, s, 1, func(r core.Reader, p core.Page) (core.List[core.Delivery], error) { return r.Deliveries(ctx, "d", p) }), []core.Delivery{y})
	update(t, s, func(tx core.Tx) error {
		n, err := tx.DeleteOldDeliveries(ctx, now.Add(time.Second))
		if n != 1 {
			t.Errorf("%d deliveries were removed", n)
		}
		return errors.Join(err, tx.DeleteDestination(ctx, "d"))
	})
	if list := pages(t, s, 5, func(r core.Reader, p core.Page) (core.List[core.Destination], error) { return r.Destinations(ctx, p) }); len(list) != 0 {
		t.Errorf("%d destinations", len(list))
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
		"area":    {core.AuditFilter{Action: "auth."}, 1},
		"action":  {core.AuditFilter{Action: "machine.create"}, 1},
		"actor":   {core.AuditFilter{ActorID: "anna-id"}, 2},
		"object":  {core.AuditFilter{ObjectID: "m1"}, 1},
		"outcome": {core.AuditFilter{Outcome: core.OutcomeFailed}, 1},
		"time":    {core.AuditFilter{From: now.Add(time.Hour), To: now.Add(2 * time.Hour)}, 1},
	} {
		if got := len(list(tc.f)); got != tc.want {
			t.Errorf("%s: %d entries, want %d", name, got, tc.want)
		}
	}
	// Nobody changes the log, not even with SQL.
	for _, q := range []string{"UPDATE audit SET action = 'x'", "DELETE FROM audit"} {
		if _, err := s.write.Exec(q); err == nil || !strings.Contains(err.Error(), "cannot be changed") {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestHistoryCannotBeChanged(t *testing.T) {
	s, _ := newStore(t)
	save(t, s, newFinding(addMachine(t, s, "a"), "CVE-1", model.VerdictExposed, model.LevelHigh))
	update(t, s, func(tx core.Tx) error {
		return tx.InsertReview(ctx, core.Review{ID: "r", DetectionID: "d", Decision: core.ReviewApproved, Reviewer: anna, At: now})
	})
	for _, q := range []string{"UPDATE finding_events SET kind = 'x'", "UPDATE reviews SET decision = 'rejected'", "DELETE FROM reviews"} {
		if _, err := s.write.Exec(q); err == nil || !strings.Contains(err.Error(), "cannot be changed") {
			t.Errorf("%s: %v", q, err)
		}
	}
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
