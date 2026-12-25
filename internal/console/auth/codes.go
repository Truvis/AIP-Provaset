package auth

import (
	"context"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/qr"
)

// enrolment is a secret that waits for its first code.
type enrolment struct {
	secret []byte
	until  time.Time
}

// enrolmentLife is how long that takes at most.
const enrolmentLife = 15 * time.Minute

// BeginTOTP makes a secret for the authenticator app. Asked again it returns
// the same one, so that a page with a wrong code can show it again. It
// belongs to the session and not to the user: another session of the same
// user, which could be a stolen one, does not see it.
func (a *Auth) BeginTOTP(ctx context.Context, p core.Principal) (core.TOTPEnrolment, error) {
	u, err := a.self(ctx, p)
	if err != nil {
		return core.TOTPEnrolment{}, err
	}
	if u.TOTPEnabled {
		return core.TOTPEnrolment{}, core.Conflictf("One-time codes are on already. Switch them off first to use another device.")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	for k, e := range a.enrolments {
		if !now.Before(e.until) {
			clear(e.secret)
			delete(a.enrolments, k)
		}
	}
	e, ok := a.enrolments[p.SessionHash]
	if !ok {
		e = enrolment{secret: newTOTPSecret(), until: now.Add(enrolmentLife)}
		a.enrolments[p.SessionHash] = e
	}
	out := core.TOTPEnrolment{Secret: secretText.EncodeToString(e.secret), URL: totpURL(a.Host, u.Name, e.secret)}
	code, err := qr.Encode(out.URL)
	if err != nil {
		return out, nil // a very long host name: the secret can still be typed
	}
	out.Picture, err = code.PNG(4)
	return out, err
}

// ConfirmTOTP switches one-time codes on when the app shows the right code,
// and returns the recovery codes.
func (a *Auth) ConfirmTOTP(ctx context.Context, p core.Principal, code string) ([]string, error) {
	u, err := a.self(ctx, p)
	if err != nil {
		return nil, err
	}
	if u.TOTPEnabled {
		return nil, core.Conflictf("One-time codes are on already.")
	}
	now := a.Now()
	a.mu.Lock()
	e, ok := a.enrolments[p.SessionHash]
	secret := append([]byte(nil), e.secret...)
	a.mu.Unlock()
	defer clear(secret)
	if !ok || !now.Before(e.until) {
		return nil, core.Conflictf("This took too long. Begin again with a new key for the app.")
	}
	code = cleanCode(code)
	step, ok := int64(0), false
	if isTOTP(code) {
		step, ok = matchTOTP(secret, code, now)
	}
	if !ok {
		return nil, core.Invalidf("code", "This code is not right. Type the code that the app shows now. If it is refused again, compare the clock of your phone: it may be at most 30 seconds off.")
	}
	sealed, err := a.Vault.Seal(ctx, core.TOTPSecretRef(u.ID), secret)
	if err != nil {
		return nil, err
	}
	codes, hashes, err := a.hasher.newRecoveryCodes(ctx)
	if err != nil {
		return nil, err
	}
	err = a.Store.Update(ctx, func(tx core.Tx) error {
		if current, err := tx.User(ctx, u.ID); err != nil {
			return err
		} else if current.TOTPEnabled {
			return core.Conflictf("One-time codes are on already.")
		}
		// The step of this code is used up.
		if err := tx.SetTOTP(ctx, u.ID, sealed, step); err != nil {
			return err
		}
		if err := tx.SetRecoveryCodes(ctx, u.ID, hashes); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, core.ActionTOTPOn, userObject(u.User)))
	})
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	delete(a.enrolments, p.SessionHash)
	a.mu.Unlock()
	return codes, nil
}

// proven is for changes of the own account that need a fresh proof.
func (a *Auth) proven(ctx context.Context, p core.Principal) (core.UserAuth, error) {
	u, err := a.self(ctx, p)
	if err != nil {
		return u, err
	}
	if err := p.RequireProof(a.Now()); err != nil {
		return u, err
	}
	if !u.TOTPEnabled {
		return u, core.Conflictf("One-time codes are off.")
	}
	return u, nil
}

// DisableTOTP switches one-time codes off and drops the recovery codes.
func (a *Auth) DisableTOTP(ctx context.Context, p core.Principal) error {
	u, err := a.proven(ctx, p)
	if err != nil {
		return err
	}
	return a.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.SetTOTP(ctx, u.ID, nil, 0); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(a.Now(), core.ActionTOTPOff, userObject(u.User)))
	})
}

// NewRecoveryCodes replaces the recovery codes. The old ones stop working.
func (a *Auth) NewRecoveryCodes(ctx context.Context, p core.Principal) ([]string, error) {
	u, err := a.proven(ctx, p)
	if err != nil {
		return nil, err
	}
	codes, hashes, err := a.hasher.newRecoveryCodes(ctx)
	if err != nil {
		return nil, err
	}
	err = a.Store.Update(ctx, func(tx core.Tx) error {
		if current, err := tx.User(ctx, u.ID); err != nil {
			return err
		} else if !current.TOTPEnabled {
			return core.Conflictf("One-time codes are off.")
		}
		if err := tx.SetRecoveryCodes(ctx, u.ID, hashes); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(a.Now(), core.ActionRecoveryCodes, userObject(u.User)))
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}
