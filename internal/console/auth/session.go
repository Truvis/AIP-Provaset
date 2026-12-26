package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"provaset/internal/console/core"
)

const (
	sessionBytes = 32
	// codePendingLife is how long the page for the one-time code waits.
	codePendingLife = 10 * time.Minute
	// touchEvery bounds how often the activity of a session is written. The
	// idle limit counts from the last written activity, so a session can end
	// this much early and never late.
	touchEvery = time.Minute
)

var valueText = base64.RawURLEncoding.Strict()

// newSession makes a session and its value. Only the hash is stored.
func (b *base) newSession(userID string, c core.Client, pending bool, now time.Time) (value string, s core.Session) {
	raw := make([]byte, sessionBytes)
	rand.Read(raw)
	value = valueText.EncodeToString(raw)
	s = core.Session{
		Hash: sha256.Sum256([]byte(value)), UserID: userID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(b.AbsoluteLimit), ProofAt: now,
		CodePending: pending, UserAgent: core.Visible(c.UserAgent, 200), Address: c.Address,
	}
	if life := codePendingLife; pending && life < b.AbsoluteLimit {
		s.ExpiresAt = now.Add(life)
	}
	return value, s
}

// start stores a new session and clears old ones out.
func (b *base) start(ctx context.Context, tx core.Tx, s core.Session) error {
	if _, err := tx.DeleteOldSessions(ctx, s.CreatedAt, s.CreatedAt.Add(-b.IdleLimit)); err != nil {
		return err
	}
	return tx.InsertSession(ctx, s)
}

// principal is the user of a session with what is still outstanding.
func (b *base) principal(u core.User, s core.Session, address string) core.Principal {
	p := core.Principal{
		Kind: core.KindUser, ID: u.ID, UserID: u.ID, Name: u.Name, DisplayName: u.DisplayName, Roles: u.Roles,
		SessionHash: s.Hash, Address: address, ProofAt: s.ProofAt,
	}
	switch {
	case s.CodePending:
		p.Pending = core.PendingCode
	case u.MustChangePassword:
		p.Pending = core.PendingPassword
	case b.RequireTOTP && !u.TOTPEnabled && u.Roles.HasAny(core.RoleOperator, core.RoleAdmin):
		p.Pending = core.PendingEnrolment
	}
	return p
}

func ended() *core.Error {
	return &core.Error{Code: core.CodeUnauthenticated, Message: "Your session has ended. Sign in again."}
}

// ends is when a session ends without further activity.
func (b *base) ends(s core.Session) time.Time {
	if idle := s.LastSeenAt.Add(b.IdleLimit); idle.Before(s.ExpiresAt) {
		return idle
	}
	return s.ExpiresAt
}

// Session turns the value of a cookie into a principal. It asks the store
// every time, so whatever ends a session or changes a user counts at once.
func (a *Auth) Session(ctx context.Context, value string, c core.Client, extend bool) (core.Principal, error) {
	if raw, err := valueText.DecodeString(value); err != nil || len(raw) != sessionBytes {
		return core.Principal{}, ended()
	}
	hash := sha256.Sum256([]byte(value))
	var s core.Session
	var u core.User
	err := a.Store.View(ctx, func(r core.Reader) (err error) {
		if s, err = r.Session(ctx, hash); err != nil {
			return err
		}
		u, err = r.User(ctx, s.UserID)
		return err
	})
	if errors.Is(err, core.ErrNotFound) {
		return core.Principal{}, ended()
	}
	if err != nil {
		return core.Principal{}, err
	}
	now := a.Now()
	if u.Disabled || !now.Before(a.ends(s)) {
		return core.Principal{}, ended()
	}
	if extend && now.Sub(s.LastSeenAt) >= min(touchEvery, a.IdleLimit/20) {
		err := a.Store.Update(ctx, func(tx core.Tx) error {
			if err := tx.TouchVisit(ctx, u.ID, now); err != nil {
				return err
			}
			return tx.TouchSession(ctx, hash, now)
		})
		if errors.Is(err, core.ErrNotFound) {
			return core.Principal{}, ended() // it was ended in between
		}
		if err != nil && !core.NotStored(err) {
			return core.Principal{}, err
		}
	}
	return a.principal(u, s, c.Address), nil
}

// sessionID names a session on a page. The cookie does not follow from the
// hash, and the hash does not follow from this.
func sessionID(hash [32]byte) string {
	sum := sha256.Sum256(append([]byte("provaset session id\x00"), hash[:]...))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16]))
}

// sessions lists the sessions of a user that still work.
func (b *base) sessions(ctx context.Context, userID string, current [32]byte) ([]core.SessionInfo, error) {
	var list []core.Session
	if err := b.Store.View(ctx, func(r core.Reader) (err error) {
		if _, err := r.User(ctx, userID); err != nil {
			return err
		}
		list, err = r.SessionsOfUser(ctx, userID)
		return err
	}); err != nil {
		return nil, err
	}
	now := b.Now()
	out := []core.SessionInfo{}
	for _, s := range list {
		if now.Before(b.ends(s)) && !s.CodePending {
			out = append(out, core.SessionInfo{ID: sessionID(s.Hash), Current: s.Hash == current, CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt,
				ExpiresAt: b.ends(s), UserAgent: s.UserAgent, Address: s.Address})
		}
	}
	return out, nil
}

// endSession ends one session of a user, or all when id is "".
func (b *base) endSession(ctx context.Context, userID, id string, entry core.AuditEntry) error {
	return b.Store.Update(ctx, func(tx core.Tx) error {
		if _, err := tx.User(ctx, userID); err != nil {
			return err
		}
		entry.Details = map[string]string{"which": "all"}
		if id == "" {
			if _, err := tx.DeleteSessionsOfUser(ctx, userID); err != nil {
				return err
			}
			return tx.AddAudit(ctx, entry)
		}
		list, err := tx.SessionsOfUser(ctx, userID)
		if err != nil {
			return err
		}
		for _, s := range list {
			if sessionID(s.Hash) == id {
				entry.Details = map[string]string{"which": "one", "address": s.Address, "browser": s.UserAgent}
				if err := tx.DeleteSession(ctx, s.Hash); err != nil {
					return err
				}
				return tx.AddAudit(ctx, entry)
			}
		}
		return core.NotFoundf("This session has ended already.")
	})
}

// Sessions lists where the user is signed in.
func (a *Auth) Sessions(ctx context.Context, p core.Principal) ([]core.SessionInfo, error) {
	if err := person(p); err != nil {
		return nil, err
	}
	return a.sessions(ctx, p.UserID, p.SessionHash)
}

// Account returns the user's own record.
func (a *Auth) Account(ctx context.Context, p core.Principal) (core.Account, error) {
	if err := person(p); err != nil {
		return core.Account{}, err
	}
	var u core.User
	err := a.Store.View(ctx, func(r core.Reader) (err error) { u, err = r.User(ctx, p.UserID); return err })
	return core.Account{User: u, CodesRequired: a.RequireTOTP && u.Roles.HasAny(core.RoleOperator, core.RoleAdmin)}, err
}

// EndSession ends one session of the user.
func (a *Auth) EndSession(ctx context.Context, p core.Principal, id string) error {
	if err := person(p); err != nil {
		return err
	}
	if !core.ValidID(id) {
		return core.NotFoundf("This session has ended already.")
	}
	return a.endSession(ctx, p.UserID, id, p.Entry(a.Now(), core.ActionEndSessions, core.Object{Kind: "user", ID: p.UserID, Name: p.Name}))
}

// SignOutEverywhere ends every session of the user.
func (a *Auth) SignOutEverywhere(ctx context.Context, p core.Principal) error {
	if err := person(p); err != nil {
		return err
	}
	return a.endSession(ctx, p.UserID, "", p.Entry(a.Now(), core.ActionEndSessions, core.Object{Kind: "user", ID: p.UserID, Name: p.Name}))
}

// Logout ends this session. It also works while the one-time code is
// outstanding.
func (a *Auth) Logout(ctx context.Context, p core.Principal) error {
	if p.Kind != core.KindUser || p.SessionHash == [32]byte{} {
		return person(p)
	}
	return a.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.DeleteSession(ctx, p.SessionHash); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(a.Now(), core.ActionLogout, core.Object{}))
	})
}
