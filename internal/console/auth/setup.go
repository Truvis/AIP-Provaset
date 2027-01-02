package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
	"sync"
	"sync/atomic"

	"provaset/internal/console/core"
)

// Setup implements core.Setup.
type Setup struct {
	core.UnimplementedSetup
	*base

	done atomic.Bool // a user exists. That never changes back: the last admin cannot be deleted

	mu    sync.Mutex
	token string
}

var _ core.Setup = (*Setup)(nil)

// firstDisplayName is the name in reports when the form leaves it out.
const firstDisplayName = "Administrator"

// Needed reports whether the console has no user.
func (s *Setup) Needed(ctx context.Context) (bool, error) {
	if s.done.Load() {
		return false, nil
	}
	n := 0
	if err := s.Store.View(ctx, func(r core.Reader) (err error) { n, err = r.CountUsers(ctx); return err }); err != nil {
		return false, err
	}
	if n > 0 {
		s.finish()
	}
	return n == 0, nil
}

func (s *Setup) finish() {
	s.done.Store(true)
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

// Begin makes the one-time token, 130 bits, or returns the one that exists.
// It lives in memory only and ends with the process.
func (s *Setup) Begin(ctx context.Context) (string, error) {
	if needed, err := s.Needed(ctx); err != nil || !needed {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == "" {
		s.token = strings.ToLower(rand.Text())
	}
	return s.token, nil
}

// right compares a typed token. Both sides are hashed, so neither the length
// nor a common start shows in the time.
func (s *Setup) right(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	want, got := sha256.Sum256([]byte(s.token)), sha256.Sum256([]byte(strings.ToLower(strings.Join(strings.Fields(token), ""))))
	return s.token != "" && subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

// CreateAdmin makes the first admin and signs in.
func (s *Setup) CreateAdmin(ctx context.Context, in core.SetupRequest, c core.Client) (core.SignIn, error) {
	finished := core.NotFoundf("The setup of this console is finished.")
	if needed, err := s.Needed(ctx); err != nil {
		return core.SignIn{}, err
	} else if !needed {
		return core.SignIn{}, finished
	}
	// The right token has 130 random bits. Nobody finds it by guessing, so it does not wait for
	// the wrong ones that somebody else sends from the same address, which can be a proxy.
	if !s.right(in.Token) {
		keys := []key{makeKey(setupAddress, addressKey(c.Address))}
		if _, err := s.throttle.begin(keys...); err != nil {
			e := core.AsError(err)
			e.Field = "token"
			return core.SignIn{}, e
		}
		s.record(ctx, core.AuditEntry{At: s.Now(), Address: c.Address, Action: core.ActionSetupFailed, Outcome: core.OutcomeFailed, Details: map[string]string{"why": "wrong setup token"}})
		return core.SignIn{}, s.wrong(core.CodeInvalid, "token", "This is not the setup token of the running console. A restart makes a new one, so take the last one in the log.", keys)
	}

	if strings.TrimSpace(in.DisplayName) == "" {
		in.DisplayName = firstDisplayName
		if core.UserNameKey(in.Name) == core.UserNameKey(firstDisplayName) {
			in.DisplayName = "First " + strings.ToLower(firstDisplayName)
		}
	}
	var problems core.Problems
	problems.Add(core.CheckUserName(in.Name))
	display, err := core.CheckDisplayName(in.DisplayName, in.Name)
	problems.Add(err)
	problems.Add(checkPassword("password", in.Password, in.Name, display))
	if err := problems.Err(); err != nil {
		return core.SignIn{}, err
	}
	hash, err := s.hasher.hash(ctx, in.Password)
	if err != nil {
		return core.SignIn{}, err
	}
	now := s.Now()
	u := core.UserAuth{User: core.User{ID: core.NewID(), Name: in.Name, DisplayName: display, Roles: core.Roles{core.RoleAdmin}, CreatedAt: now, PasswordChangedAt: now}, PasswordHash: hash}
	value, session := s.newSession(u.ID, c, false, now)
	p := s.principal(u.User, session, c.Address)
	err = s.Store.Update(ctx, func(tx core.Tx) error {
		// Two requests with the right token: the second one is too late.
		if n, err := tx.CountUsers(ctx); err != nil {
			return err
		} else if n > 0 {
			return finished
		}
		if err := tx.InsertUser(ctx, u); err != nil {
			return err
		}
		if err := tx.InsertSession(ctx, session); err != nil {
			return err
		}
		if err := tx.SetLastLogin(ctx, u.ID, now); err != nil {
			return err
		}
		if err := tx.AddAudit(ctx, p.Entry(now, core.ActionSetup, userObject(u.User))); err != nil {
			return err
		}
		e := p.Entry(now, core.ActionLogin, core.Object{})
		e.Details = map[string]string{"with": "the setup of the console"}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return core.SignIn{}, err
	}
	s.finish()
	return core.SignIn{Value: value, ExpiresAt: session.ExpiresAt, Principal: p, Browser: s.markBrowser(p.UserID, c.Browser)}, nil
}
