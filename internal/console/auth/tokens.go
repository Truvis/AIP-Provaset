package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// An API token is "provaset_" and 52 letters and digits with 260 random bits.
// The start makes a token that somebody has published by mistake easy to find
// for a person and for tools that look for secrets.
const (
	tokenPrefix = brand.Command + "_"
	tokenLength = len(tokenPrefix) + 52
	// tokenShown is how much of a token a list shows.
	tokenShown = len(tokenPrefix) + 6

	maxTokenName = 100
	// refusedEvery bounds the entries of the audit log about one token that is
	// no longer valid. A program that nobody has told goes on asking.
	refusedEvery = time.Hour
)

// Tokens implements core.Tokens.
type Tokens struct {
	core.UnimplementedTokens
	*base
}

var _ core.Tokens = (*Tokens)(nil)

func (s *Tokens) List(ctx context.Context, p core.Principal, page core.Page) (out core.List[core.APIToken], err error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return out, err
	}
	err = s.Store.View(ctx, func(r core.Reader) (err error) { out, err = r.APITokens(ctx, page); return err })
	return out, err
}

func (s *Tokens) Create(ctx context.Context, p core.Principal, in core.NewToken) (core.APIToken, string, error) {
	fail := func(err error) (core.APIToken, string, error) { return core.APIToken{}, "", err }
	if err := p.Require(core.RoleAdmin); err != nil {
		return fail(err)
	}
	now := s.Now()
	if err := p.RequireProof(now); err != nil {
		return fail(err)
	}
	if err := person(p); err != nil {
		return fail(err) // a token belongs to somebody
	}
	var problems core.Problems
	in.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(in.Name); n == 0 || n > maxTokenName || core.Visible(in.Name, 0) != in.Name {
		problems.Addf("name", "A token needs a name with at most %d visible characters. Say which program uses it.", maxTokenName)
	}
	roles, err := checkRoles(in.Roles)
	problems.Add(err)
	for _, r := range roles {
		if !p.Roles.Has(r) {
			problems.Addf("roles", "You do not have the role %s yourself.", r)
		}
	}
	if !in.ExpiresAt.After(now) || in.ExpiresAt.After(now.Add(core.MaxTokenLife)) {
		problems.Addf("expires_at", "A token needs an end that is not more than a year away.")
	}
	if err := problems.Err(); err != nil {
		return fail(err)
	}
	value := tokenPrefix + strings.ToLower(rand.Text()+rand.Text())
	t := core.APIToken{ID: core.NewID(), Name: in.Name, Prefix: value[:tokenShown], Roles: roles, UserID: p.UserID, UserName: p.Name, CreatedAt: now, ExpiresAt: in.ExpiresAt}
	err = s.Store.Update(ctx, func(tx core.Tx) error {
		if err := tx.InsertAPIToken(ctx, t, sha256.Sum256([]byte(value))); err != nil {
			return err
		}
		e := p.Entry(now, core.ActionTokenCreate, core.Object{Kind: "token", ID: t.ID, Name: t.Name})
		e.Details = map[string]string{"roles": roleNames(roles), "expires": t.ExpiresAt.UTC().Format(time.DateOnly)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return fail(err)
	}
	return t, value, nil
}

// Revoke needs no fresh proof: taking a right away must be quick.
func (s *Tokens) Revoke(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleAdmin); err != nil {
		return err
	}
	return s.Store.Update(ctx, func(tx core.Tx) error {
		t, err := tx.APIToken(ctx, id)
		if err != nil {
			return err
		}
		if !t.RevokedAt.IsZero() {
			return nil
		}
		now := s.Now()
		if err := tx.RevokeAPIToken(ctx, id, now); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, core.ActionTokenRevoke, core.Object{Kind: "token", ID: t.ID, Name: t.Name}))
	})
}

// refusals remembers when a token that is no longer valid was recorded last.
type refusals struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (r *refusals) due(id string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last, ok := r.last[id]; ok && now.Sub(last) < refusedEvery {
		return false
	}
	if r.last == nil {
		r.last = map[string]time.Time{}
	}
	r.last[id] = now
	return true
}

// Token looks an API token up. Its roles are those that its owner still has.
func (a *Auth) Token(ctx context.Context, value string, c core.Client) (core.Principal, error) {
	refuse := &core.Error{Code: core.CodeUnauthenticated, Message: "This API token is not valid. It may have expired, or somebody has revoked it."}
	if len(value) != tokenLength || !strings.HasPrefix(value, tokenPrefix) {
		return core.Principal{}, refuse
	}
	var t core.APIToken
	var u core.User
	err := a.Store.View(ctx, func(r core.Reader) (err error) {
		if t, err = r.APITokenByHash(ctx, sha256.Sum256([]byte(value))); err != nil {
			return err
		}
		u, err = r.User(ctx, t.UserID)
		return err
	})
	if errors.Is(err, core.ErrNotFound) {
		return core.Principal{}, refuse
	}
	if err != nil {
		return core.Principal{}, err
	}
	now := a.Now()
	why := ""
	switch {
	case !t.RevokedAt.IsZero():
		why = "revoked"
	case !now.Before(t.ExpiresAt):
		why = "expired"
	case u.Disabled:
		why = "its user is disabled"
	}
	p := core.Principal{Kind: core.KindToken, ID: t.ID, Name: t.Name, UserID: u.ID, Roles: t.Roles.Intersect(u.Roles), Address: c.Address}
	if why != "" {
		if a.refused.due(t.ID, now) {
			e := p.Entry(now, core.ActionTokenRefused, core.Object{Kind: "token", ID: t.ID, Name: t.Name})
			e.Outcome, e.Details = core.OutcomeDenied, map[string]string{"why": why}
			a.record(ctx, e)
		}
		return core.Principal{}, refuse
	}
	if since := now.Sub(t.LastUsedAt); since >= touchEvery || t.LastUsedFrom != c.Address && since >= touchEvery/10 {
		if err := a.Store.Update(ctx, func(tx core.Tx) error { return tx.TouchAPIToken(ctx, t.ID, now, c.Address) }); err != nil && !errors.Is(err, core.ErrNotFound) && !notStored(err) {
			return core.Principal{}, err
		}
	}
	return p, nil
}

// notStored reports whether something could not be written for want of room. That a token
// or a session was used is no reason to refuse a request that only reads. A session ends
// earlier then, and never later.
func notStored(err error) bool {
	e := core.AsError(err)
	return e != nil && e.Code == core.CodeUnavailable
}
