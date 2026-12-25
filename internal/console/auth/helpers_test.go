package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/console/vault"
)

var (
	ctx   = context.Background()
	start = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	// fast is a cost that makes tests quick. TestCost looks at the real one.
	fast = params{memory: 64, passes: 1, lanes: 1}
	desk = core.Client{Address: "10.10.4.9", UserAgent: "Firefox"}
)

const goodPassword = "a tram to the harbour"

// world is a console with everything that this package needs.
type world struct {
	*Services
	t     testing.TB
	dir   string
	store *store.Store
	opts  Options
	time  time.Time
}

func (w *world) pass(d time.Duration) { w.time = w.time.Add(d) }

func newWorld(t testing.TB, change ...func(*Options)) *world {
	t.Helper()
	w := &world{t: t, dir: t.TempDir(), time: start}
	clock := func() time.Time { return w.time }
	var err error
	if w.store, err = store.Open(ctx, filepath.Join(w.dir, "console.db"), store.Options{Now: clock}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.store.Close() })
	file := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghijklmnopqrstuv"))), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(ctx, file, w.store, vault.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	w.opts = Options{Store: w.store, Vault: v, IdleLimit: 30 * time.Minute, AbsoluteLimit: 8 * time.Hour, Host: "scanner.example.com:8443", Now: clock, params: fast}
	for _, f := range change {
		f(&w.opts)
	}
	w.restart()
	return w
}

// restart makes the services again, as a new process does.
func (w *world) restart() {
	w.t.Helper()
	var err error
	if w.Services, err = New(ctx, w.opts); err != nil {
		w.t.Fatal(err)
	}
}

// admin claims the console and returns the first admin.
func (w *world) admin() core.SignIn {
	w.t.Helper()
	token, err := w.Setup.Begin(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	in, err := w.Setup.CreateAdmin(ctx, core.SetupRequest{Token: token, Name: "m.okafor", DisplayName: "M. Okafor", Password: goodPassword}, desk)
	if err != nil {
		w.t.Fatal(err)
	}
	return in
}

// user adds a user who has chosen the password goodPassword.
func (w *world) user(admin core.Principal, name string, roles ...core.Role) core.User {
	w.t.Helper()
	admin.ProofAt = w.time
	u, once, err := w.Users.Create(ctx, admin, core.NewUser{Name: name, DisplayName: "The person " + name, Roles: roles})
	if err != nil {
		w.t.Fatal(err)
	}
	in := w.login(name, once, desk)
	if _, err := w.Auth.ChangePassword(ctx, in.Principal, "", goodPassword, desk); err != nil {
		w.t.Fatal(err)
	}
	if err := w.Users.EndSessions(ctx, admin, u.ID, ""); err != nil {
		w.t.Fatal(err)
	}
	return u
}

func (w *world) login(name, password string, c core.Client) core.SignIn {
	w.t.Helper()
	in, err := w.Auth.Login(ctx, name, password, c)
	if err != nil {
		w.t.Fatal(err)
	}
	return in
}

// session asks for a session without counting as activity.
func (w *world) session(in core.SignIn) (core.Principal, error) {
	return w.Auth.Session(ctx, in.Value, desk, false)
}

func (w *world) codes(p core.Principal) (secret []byte, recovery []string) {
	w.t.Helper()
	e, err := w.Auth.BeginTOTP(ctx, p)
	if err != nil {
		w.t.Fatal(err)
	}
	if secret, err = secretText.DecodeString(e.Secret); err != nil {
		w.t.Fatal(err)
	}
	if recovery, err = w.Auth.ConfirmTOTP(ctx, p, w.code(secret, 0)); err != nil {
		w.t.Fatal(err)
	}
	return secret, recovery
}

// code is the one-time code of now, or of some steps later.
func (w *world) code(secret []byte, steps int64) string {
	return hotp(secret, totpStep(w.time)+steps, totpDigits)
}

func (w *world) auditLog(f core.AuditFilter) []core.AuditEntry {
	w.t.Helper()
	var out core.List[core.AuditEntry]
	if err := w.store.View(ctx, func(r core.Reader) (err error) {
		out, err = r.AuditEntries(ctx, f, core.Page{Limit: core.MaxPageSize})
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return out.Items
}

// wantNowhere checks that none of the secrets is in the audit log or in the
// files of the database.
func (w *world) wantNowhere(secrets ...string) {
	w.t.Helper()
	log, err := json.Marshal(w.auditLog(core.AuditFilter{}))
	if err != nil {
		w.t.Fatal(err)
	}
	files := map[string][]byte{"the audit log": log}
	names, _ := filepath.Glob(filepath.Join(w.dir, "*"))
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			w.t.Fatal(err)
		}
		files[name] = data
	}
	if len(files) < 2 {
		w.t.Fatal("there is no database to look at")
	}
	for name, data := range files {
		for _, s := range secrets {
			if strings.Contains(string(data), s) {
				w.t.Errorf("%s has the secret %q", name, s)
			}
		}
	}
}

func wantCode(t testing.TB, err error, code core.Code, says ...string) *core.Error {
	t.Helper()
	var e *core.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("got error %v, want code %s", err, code)
	}
	for _, s := range says {
		if !strings.Contains(e.Message, s) {
			t.Fatalf("the message is %q and does not say %q", e.Message, s)
		}
	}
	return e
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
