package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"provaset/internal/console/core"
)

// Auth implements core.Auth.
type Auth struct {
	core.UnimplementedAuth
	*base

	mu         sync.Mutex
	enrolments map[[32]byte]enrolment // by session

	refused refusals
}

var _ core.Auth = (*Auth)(nil)

// nobodyID stands for the user who does not exist, so that an unknown name
// asks the same questions of the store as a known one.
const nobodyID = "nobody"

// beginPassword counts an attempt on a password, or refuses it. userID is
// nobodyID for a name that does not exist. keys are the counters that it has to
// wait for.
//
// own names something that only this user has: the mark of a browser in which he
// has signed in, or his session. Such an attempt waits for its own failures alone.
// Anybody else waits for three counters: the account at this address, the address,
// and the account. The last two do not hold for an address from which the user has signed in
// before, so nobody there keeps him out. A wrong password is then told to wait like any other
// one at this address, and counts like it: another answer would say which names exist.
func (b *base) beginPassword(ctx context.Context, account, userID, address, own string) (*attempt, []key, error) {
	if own != "" {
		keys := []key{makeKey(passwordPair, account, "own", own)}
		a, err := b.throttle.begin(keys...)
		return a, keys, err
	}
	pair := makeKey(passwordPair, account, addressKey(address))
	keys := []key{pair, makeKey(passwordAddress, addressKey(address)), makeKey(passwordAccount, account)}
	if b.throttle.waiting(keys[1:]...) == 0 {
		a, err := b.throttle.begin(keys...)
		return a, keys, err
	}
	// Whether the user has been here before matters only while one of the two is
	// waiting, and the question costs a query.
	wait := b.throttle.waiting(keys...)
	trusted, err := b.signedInFrom(ctx, userID, address)
	if err != nil {
		return nil, nil, err
	}
	a, err := b.throttle.begin(pair)
	if err != nil || !trusted {
		return nil, keys, tooMany(wait)
	}
	a.hidden = tooMany(wait)
	return a, keys, nil
}

// signedInFrom reports whether one of the last logins of a user came from an
// address. The audit log knows.
func (b *base) signedInFrom(ctx context.Context, userID, address string) (bool, error) {
	var log core.List[core.AuditEntry]
	err := b.Store.View(ctx, func(r core.Reader) (err error) {
		log, err = r.AuditEntries(ctx, core.AuditFilter{Action: core.ActionLogin, ActorID: userID, Outcome: core.OutcomeOK, From: b.Now().AddDate(0, -3, 0)}, core.Page{Limit: core.MaxPageSize})
		return err
	})
	for _, e := range log.Items {
		if addressKey(e.Address) == addressKey(address) {
			return true, err
		}
	}
	return false, err
}

// wrong is the answer to a failed attempt: a sentence, and when the next one
// is possible.
func (b *base) wrong(code core.Code, field, message string, keys []key) *core.Error {
	e := &core.Error{Code: code, Field: field, Message: message}
	if wait := b.throttle.waiting(keys...); wait > 0 {
		e.RetryAfter = roundUp(wait)
		e.Message += " Try again in " + seconds(wait) + "."
	}
	return e
}

// Login checks name and password. A name that does not exist costs the same
// time and gets the same answer as a wrong password.
func (a *Auth) Login(ctx context.Context, name, password string, c core.Client) (core.SignIn, error) {
	var u core.UserAuth
	err := a.Store.View(ctx, func(r core.Reader) (err error) { u, err = r.UserAuthByName(ctx, name); return err })
	known := err == nil
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return core.SignIn{}, err
	}
	stored, userID := a.hasher.nobody, nobodyID
	if known {
		stored, userID = u.PasswordHash, u.ID
	}
	browser := ""
	if known {
		browser = a.knownBrowser(u.ID, c.Browser)
	}
	try, keys, err := a.beginPassword(ctx, core.UserNameKey(name), userID, c.Address, browser)
	if err != nil {
		a.hasher.pause(ctx) // the time of a password that was looked at
		return core.SignIn{}, err
	}
	ok, old, err := a.hasher.verify(ctx, stored, password)
	if err != nil {
		try.cancelled()
		return core.SignIn{}, err
	}
	now := a.Now()
	failed := func(why string) {
		e := core.AuditEntry{At: now, Address: c.Address, Action: core.ActionLoginFailed, Outcome: core.OutcomeFailed, Details: map[string]string{"why": why}}
		if known {
			e.Object = userObject(u.User)
		} else {
			// What was typed could be a password. It is not stored.
			e.Details["name_hash"] = a.nameHash(name)
		}
		a.record(ctx, e)
	}
	if !ok || !known {
		if known {
			failed("wrong password")
		} else {
			failed("unknown name")
		}
		if try.hidden != nil {
			return core.SignIn{}, try.hidden
		}
		return core.SignIn{}, a.wrong(core.CodeUnauthenticated, "", "The user name or the password is wrong.", keys)
	}
	// From here on somebody has the right password, and the answers say more.
	try.succeeded()
	switch {
	case u.Disabled:
		failed("the account is disabled")
		return core.SignIn{}, &core.Error{Code: core.CodeUnauthenticated, Field: core.FieldAccount, Message: "This account is disabled. An administrator can enable it again."}
	case u.MustChangePassword && !now.Before(u.PasswordChangedAt.Add(core.OneTimePasswordLife)):
		failed("the one-time password is too old")
		return core.SignIn{}, &core.Error{Code: core.CodeUnauthenticated, Field: core.FieldAccount, Message: "This one-time password is no longer valid. Ask an administrator for a new one."}
	}
	upgraded := ""
	if old {
		if upgraded, err = a.hasher.hash(ctx, password); err != nil {
			upgraded = "" // the next login tries again
		}
	}
	return a.signIn(ctx, u, c, u.TOTPEnabled, now, func(tx core.Tx, now core.UserAuth) error {
		if upgraded != "" {
			return tx.UpgradePasswordHash(ctx, u.ID, upgraded)
		}
		return nil
	}, "password")
}

// signIn stores a session for a user whose password was right. change runs in
// the same transaction with the user as he is then.
func (b *base) signIn(ctx context.Context, u core.UserAuth, c core.Client, pending bool, now time.Time, change func(core.Tx, core.UserAuth) error, how string) (core.SignIn, error) {
	value, s := b.newSession(u.ID, c, pending, now)
	err := b.Store.Update(ctx, func(tx core.Tx) error {
		// The hash took a while. When the account changed meanwhile, the
		// answer is not about the account as it is now.
		current, err := tx.UserAuth(ctx, u.ID)
		if errors.Is(err, core.ErrNotFound) || err == nil && (current.Disabled || current.PasswordHash != u.PasswordHash) {
			return ended()
		}
		if err != nil {
			return err
		}
		if err := change(tx, current); err != nil {
			return err
		}
		if u, err = tx.UserAuth(ctx, u.ID); err != nil {
			return err
		}
		if err := b.start(ctx, tx, s); err != nil {
			return err
		}
		if pending {
			return nil // the login is recorded when it is complete
		}
		if err := tx.SetLastLogin(ctx, u.ID, now); err != nil {
			return err
		}
		e := b.principal(u.User, s, c.Address).Entry(now, core.ActionLogin, core.Object{})
		e.Details = map[string]string{"with": how}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return core.SignIn{}, err
	}
	u.LastLoginAt = now
	in := core.SignIn{Value: value, ExpiresAt: s.ExpiresAt, Principal: b.principal(u.User, s, c.Address)}
	if !pending {
		in.Browser = b.markBrowser(u.ID, c.Browser)
	}
	return in, nil
}

// LoginCode finishes a login with a one-time code or a recovery code.
func (a *Auth) LoginCode(ctx context.Context, p core.Principal, code string, c core.Client) (core.SignIn, error) {
	if p.Kind != core.KindUser || p.Pending != core.PendingCode {
		if err := person(p); err != nil {
			return core.SignIn{}, err
		}
		return core.SignIn{}, core.Conflictf("You are signed in already.")
	}
	var u core.UserAuth
	if err := a.Store.View(ctx, func(r core.Reader) (err error) { u, err = r.UserAuth(ctx, p.UserID); return err }); err != nil {
		return core.SignIn{}, err
	}
	if !u.TOTPEnabled {
		return core.SignIn{}, ended() // an admin has switched them off in between
	}
	keys := []key{makeKey(codePair, u.ID, addressKey(c.Address))}
	if a.throttle.waiting(makeKey(codeAccount, u.ID)) > 0 {
		trusted, err := a.signedInFrom(ctx, u.ID, c.Address)
		if err != nil {
			return core.SignIn{}, err
		}
		if !trusted {
			keys = append(keys, makeKey(codeAccount, u.ID))
		}
	} else {
		keys = append(keys, makeKey(codeAccount, u.ID))
	}
	try, err := a.throttle.begin(keys...)
	if err != nil {
		return core.SignIn{}, err
	}
	now := a.Now()
	accept, how, err := a.checkCode(ctx, u, cleanCode(code), now)
	var wrong *wrongCode
	if err != nil && !errors.As(err, &wrong) {
		try.cancelled()
		return core.SignIn{}, err
	}
	var in core.SignIn
	if wrong == nil {
		in, err = a.signIn(ctx, u, c, false, now, func(tx core.Tx, current core.UserAuth) error {
			// The waiting session is used up. When it is gone, somebody else
			// has used it or it was ended.
			s, err := tx.Session(ctx, p.SessionHash)
			if err != nil || !s.CodePending || s.UserID != u.ID || !now.Before(s.ExpiresAt) {
				return ended()
			}
			if err := tx.DeleteSession(ctx, p.SessionHash); err != nil {
				return err
			}
			return accept(tx)
		}, how)
		if err == nil {
			try.succeeded()
			return in, nil
		}
		if !errors.As(err, &wrong) {
			try.cancelled()
			return core.SignIn{}, err
		}
	}
	e := p.Entry(now, core.ActionLoginFailed, userObject(u.User))
	e.Outcome, e.Details = core.OutcomeFailed, map[string]string{"why": wrong.why}
	a.record(ctx, e)
	return core.SignIn{}, a.wrong(core.CodeInvalid, "code", wrong.message, keys)
}

// wrongCode is a code that was not accepted.
type wrongCode struct{ why, message string }

func (w *wrongCode) Error() string { return "auth: " + w.why }

// checkCode finds out what a code is worth. accept marks it as used inside the
// transaction of the login: when two logins come with the same code, only one
// of them gets it.
func (b *base) checkCode(ctx context.Context, u core.UserAuth, code string, now time.Time) (accept func(core.Tx) error, how string, err error) {
	used := &wrongCode{"a one-time code that was used already", "This code was used already. Wait for the next one."}
	if isTOTP(code) {
		secret, err := b.Vault.Open(ctx, core.TOTPSecretRef(u.ID), u.TOTPSecret)
		if err != nil {
			return nil, "", err
		}
		defer clear(secret)
		step, ok := matchTOTP(secret, code, now)
		switch {
		case !ok:
			return nil, "", &wrongCode{"wrong one-time code", "This code does not fit. It may be older than 30 seconds, or the clock of your phone is wrong."}
		case step <= u.TOTPLastStep:
			return nil, "", used
		}
		return func(tx core.Tx) error {
			if ok, err := tx.AcceptTOTPStep(ctx, u.ID, step); err != nil || !ok {
				return errors.Join(err, orNil(!ok && err == nil, used))
			}
			return nil
		}, "password and one-time code", nil
	}
	wrong := &wrongCode{"wrong recovery code", "This is neither a code of 6 digits nor one of your unused recovery codes."}
	hash, ok, err := b.hasher.findRecoveryCode(ctx, u.RecoveryHashes, code)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", wrong
	}
	return func(tx core.Tx) error {
		if ok, err := tx.UseRecoveryCode(ctx, u.ID, hash); err != nil || !ok {
			return errors.Join(err, orNil(!ok && err == nil, wrong))
		}
		return nil
	}, "password and recovery code", nil
}

func orNil(yes bool, err error) error {
	if yes {
		return err
	}
	return nil
}

// checkOwn compares a password with the one of the signed-in user. It is
// slowed down like a login, so a stolen session cannot be used to find the
// password.
func (a *Auth) checkOwn(ctx context.Context, p core.Principal, u core.UserAuth, field, password string) error {
	// Whoever has the session has signed in. Others who fail at the same address
	// or with this name do not hold him up.
	try, keys, err := a.beginPassword(ctx, core.UserNameKey(u.Name), u.ID, p.Address, string(p.SessionHash[:]))
	if err != nil {
		return err
	}
	ok, _, err := a.hasher.verify(ctx, u.PasswordHash, password)
	if err != nil {
		try.cancelled()
		return err
	}
	if !ok {
		e := p.Entry(a.Now(), core.ActionProofFailed, userObject(u.User))
		e.Outcome = core.OutcomeFailed
		a.record(ctx, e)
		return a.wrong(core.CodeInvalid, field, "This is not your password. Nothing was changed.", keys)
	}
	try.succeeded()
	return nil
}

func (a *Auth) self(ctx context.Context, p core.Principal) (core.UserAuth, error) {
	var u core.UserAuth
	if err := person(p); err != nil {
		return u, err
	}
	err := a.Store.View(ctx, func(r core.Reader) (err error) { u, err = r.UserAuth(ctx, p.UserID); return err })
	return u, err
}

// Prove checks the password again.
func (a *Auth) Prove(ctx context.Context, p core.Principal, password string) (core.Principal, error) {
	u, err := a.self(ctx, p)
	if err != nil {
		return p, err
	}
	if err := a.checkOwn(ctx, p, u, "password", password); err != nil {
		return p, err
	}
	now := a.Now()
	err = a.Store.Update(ctx, func(tx core.Tx) error { return tx.SetSessionProof(ctx, p.SessionHash, now) })
	if errors.Is(err, core.ErrNotFound) {
		return p, ended()
	}
	if err != nil {
		return p, err
	}
	p.ProofAt = now
	return p, nil
}

// ChangePassword ends every session of the user and starts a new one.
func (a *Auth) ChangePassword(ctx context.Context, p core.Principal, current, next string, c core.Client) (core.SignIn, error) {
	u, err := a.self(ctx, p)
	if err != nil {
		return core.SignIn{}, err
	}
	var problems core.Problems
	problems.Add(checkPassword("new", next, u.Name, u.DisplayName))
	// Whoever has signed in with a one-time password a moment ago has just
	// typed it.
	fresh := p.Pending == core.PendingPassword && current == "" && p.RequireProof(a.Now()) == nil
	if !fresh {
		problems.Add(a.checkOwn(ctx, p, u, "current", current))
	}
	if err := problems.Err(); err != nil {
		return core.SignIn{}, err
	}
	if same, _, err := a.hasher.verify(ctx, u.PasswordHash, next); err != nil {
		return core.SignIn{}, err
	} else if same {
		return core.SignIn{}, core.Invalidf("new", "This is the password that you have now. Take another one.")
	}
	hash, err := a.hasher.hash(ctx, next)
	if err != nil {
		return core.SignIn{}, err
	}
	now := a.Now()
	return a.signIn(ctx, u, c, false, now, func(tx core.Tx, _ core.UserAuth) error {
		// The session that asks may have been ended while the hash was made.
		if _, err := tx.Session(ctx, p.SessionHash); err != nil {
			return ended()
		}
		if err := tx.SetPassword(ctx, u.ID, hash, false, now); err != nil {
			return err
		}
		if _, err := tx.DeleteSessionsOfUser(ctx, u.ID); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, core.ActionPasswordChange, userObject(u.User)))
	}, "a new password")
}
