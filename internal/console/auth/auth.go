// Package auth decides who somebody is: the first start, passwords, one-time
// codes, sessions, API tokens and the accounts of the console
// (docs/CONSOLE.md section 5). What a principal may do is decided by the roles
// in internal/console/core.
//
// New builds four services that share one state: Setup, Auth, Users and
// Tokens. The state in memory is small and may be lost at a restart: the
// setup token, the counters of failed attempts, and secrets of one-time codes
// that were not confirmed yet. Everything else is in the store, so that
// "console reset-password" works next to a running console.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"provaset/internal/console/core"
)

// Options are the parts that the services need.
type Options struct {
	Store core.Store
	Vault core.Vault
	// IdleLimit and AbsoluteLimit end a session.
	IdleLimit, AbsoluteLimit time.Duration
	// RequireTOTP makes one-time codes a duty for admins and operators.
	RequireTOTP bool
	// Host is the name of the console in an authenticator app, next to the
	// product name. It tells several consoles apart.
	Host string
	// Log gets what a person has to look into. Nil drops it.
	Log *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// params replaces the cost of a password hash in tests.
	params params
}

// Services are the four parts of this package.
type Services struct {
	Setup  *Setup
	Auth   *Auth
	Users  *Users
	Tokens *Tokens
}

// base is what the services share.
type base struct {
	Options
	hasher   *hasher
	throttle *throttle
	// nameKey makes the hash of a name that was typed in a failed login. The
	// name can be a password that somebody typed into the wrong field, and
	// without a key a short one could be found by trying.
	nameKey []byte
}

const nameKeySetting = "auth.name_key"

// New makes the services.
func New(ctx context.Context, opts Options) (*Services, error) {
	if opts.IdleLimit <= 0 || opts.AbsoluteLimit < opts.IdleLimit {
		return nil, fmt.Errorf("auth: the limits of a session, %s and %s, make no sense", opts.IdleLimit, opts.AbsoluteLimit)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.params == (params{}) {
		opts.params = defaultParams
	}
	b := &base{Options: opts, hasher: newHasher(opts.params), throttle: newThrottle(opts.Now)}
	var err error
	if b.nameKey, err = b.loadNameKey(ctx); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return &Services{Setup: &Setup{base: b}, Auth: &Auth{base: b, enrolments: map[[32]byte]enrolment{}}, Users: &Users{base: b}, Tokens: &Tokens{base: b}}, nil
}

// NewUsers makes Users alone, for a command that changes a password and has no
// master key: a hash of a password is no secret of the vault. Nobody can sign in
// with it.
func NewUsers(opts Options) *Users {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.params == (params{}) {
		opts.params = defaultParams
	}
	return &Users{base: &base{Options: opts, hasher: newHasher(opts.params), throttle: newThrottle(opts.Now)}}
}

// loadNameKey reads the key for names, or makes it at the first start.
func (b *base) loadNameKey(ctx context.Context) ([]byte, error) {
	var stored core.Setting
	read := func(r core.Reader) (err error) { stored, err = r.Setting(ctx, nameKeySetting); return err }
	err := b.Store.View(ctx, read)
	if errors.Is(err, core.ErrNotFound) {
		key := make([]byte, 32)
		rand.Read(key)
		sealed, err := b.Vault.Seal(ctx, core.SettingRef(nameKeySetting), key)
		if err != nil {
			return nil, err
		}
		err = b.Store.Update(ctx, func(tx core.Tx) error {
			// A subcommand may have made it in between. Its key stays.
			if err := read(tx); err == nil || !errors.Is(err, core.ErrNotFound) {
				return err
			}
			stored = core.Setting{Key: nameKeySetting, Sealed: sealed, UpdatedAt: b.Now(), UpdatedBy: core.System("auth").Actor()}
			return tx.SetSetting(ctx, stored)
		})
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return b.Vault.Open(ctx, core.SettingRef(nameKeySetting), stored.Sealed)
}

// nameHash stands for a name in the audit log that belongs to no user.
func (b *base) nameHash(name string) string {
	mac := hmac.New(sha256.New, b.nameKey)
	mac.Write([]byte(core.UserNameKey(name)))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// userObject names a user in the audit log.
func userObject(u core.User) core.Object { return core.Object{Kind: "user", ID: u.ID, Name: u.Name} }

// person returns nil for a user with a session who has given the one-time
// code. The own account is nothing that a token or the system can touch.
func person(p core.Principal) error {
	if p.Kind != core.KindUser || p.UserID == "" || p.SessionHash == [32]byte{} {
		if p.Kind == core.KindToken || p.Kind == core.KindSystem {
			return &core.Error{Code: core.CodeForbidden, Message: "Only a person who is signed in can do this."}
		}
		return &core.Error{Code: core.CodeUnauthenticated, Message: "Sign in first."}
	}
	if p.Pending == core.PendingCode {
		return p.Require() // says that the code is outstanding
	}
	return nil
}

// record writes one entry of its own, for something that failed.
func (b *base) record(ctx context.Context, e core.AuditEntry) {
	// The attempt is recorded also when the client has gone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := b.Store.Update(ctx, func(tx core.Tx) error { return tx.AddAudit(ctx, e) }); err != nil {
		b.Log.Error("an entry of the audit log could not be written", "action", e.Action, "error", err)
	}
}
