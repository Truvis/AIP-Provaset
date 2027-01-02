package auth

import (
	"context"
	"errors"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// Users implements core.Users.
type Users struct {
	core.UnimplementedUsers
	*base
}

var _ core.Users = (*Users)(nil)

// allow checks the role, and for a change the fresh proof of identity.
func (s *Users) allow(p core.Principal, change bool) error {
	if err := p.Require(core.RoleAdmin); err != nil || !change {
		return err
	}
	return p.RequireProof(s.Now())
}

func (s *Users) List(ctx context.Context, p core.Principal, page core.Page) (out core.List[core.User], err error) {
	if err := s.allow(p, false); err != nil {
		return out, err
	}
	err = s.Store.View(ctx, func(r core.Reader) (err error) { out, err = r.Users(ctx, page); return err })
	return out, err
}

// Admins may be read by everybody with a role: somebody whose role is not
// enough is told whom to ask. It returns display names only.
func (s *Users) Admins(ctx context.Context, p core.Principal) ([]string, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	out := []string{}
	err := s.Store.View(ctx, func(r core.Reader) error {
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			list, err := r.Users(ctx, page)
			if err != nil {
				return err
			}
			for _, u := range list.Items {
				if !u.Disabled && u.Roles.Has(core.RoleAdmin) {
					out = append(out, u.DisplayName)
				}
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				return nil
			}
		}
	})
	return out, err
}

func (s *Users) Get(ctx context.Context, p core.Principal, id string) (out core.User, err error) {
	if err := s.allow(p, false); err != nil {
		return out, err
	}
	err = s.Store.View(ctx, func(r core.Reader) (err error) { out, err = r.User(ctx, id); return err })
	return out, err
}

func (s *Users) Sessions(ctx context.Context, p core.Principal, id string) ([]core.SessionInfo, error) {
	if err := s.allow(p, false); err != nil {
		return nil, err
	}
	return s.sessions(ctx, id, p.SessionHash)
}

func (s *Users) EndSessions(ctx context.Context, p core.Principal, id, sessionID string) error {
	if err := s.allow(p, false); err != nil {
		return err
	}
	if sessionID != "" && !core.ValidID(sessionID) {
		return core.NotFoundf("This session has ended already.")
	}
	u, err := s.Get(ctx, p, id)
	if err != nil {
		return err
	}
	return s.endSession(ctx, id, sessionID, p.Entry(s.Now(), core.ActionUserEndSessions, userObject(u)))
}

func checkRoles(in core.Roles) (core.Roles, error) {
	names := make([]string, len(in))
	for i, r := range in {
		names[i] = string(r)
	}
	roles, err := core.ParseRoles(names)
	if err != nil {
		return nil, err
	}
	if len(roles) == 0 {
		return nil, core.Invalidf("roles", "Choose at least one role. Without one a user cannot do anything.")
	}
	return roles, nil
}

func roleNames(roles core.Roles) string {
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = string(r)
	}
	return strings.Join(names, ", ")
}

func (s *Users) Create(ctx context.Context, p core.Principal, in core.NewUser) (core.User, string, error) {
	if err := s.allow(p, true); err != nil {
		return core.User{}, "", err
	}
	in.Name = strings.TrimSpace(in.Name)
	var problems core.Problems
	problems.Add(core.CheckUserName(in.Name))
	display, err := core.CheckDisplayName(in.DisplayName, in.Name)
	problems.Add(err)
	roles, err := checkRoles(in.Roles)
	problems.Add(err)
	if err := problems.Err(); err != nil {
		return core.User{}, "", err
	}
	password := oneTimePassword()
	hash, err := s.hasher.hash(ctx, password)
	if err != nil {
		return core.User{}, "", err
	}
	now := s.Now()
	u := core.UserAuth{User: core.User{ID: core.NewID(), Name: in.Name, DisplayName: display, Roles: roles, MustChangePassword: true, CreatedAt: now, PasswordChangedAt: now}, PasswordHash: hash}
	err = s.Store.Update(ctx, func(tx core.Tx) error {
		if err := nobodysLogin(ctx, tx, display, u.ID); err != nil {
			return err
		}
		if err := tx.InsertUser(ctx, u); err != nil {
			return err
		}
		e := p.Entry(now, core.ActionUserCreate, userObject(u.User))
		e.Details = map[string]string{"roles": roleNames(roles)}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return core.User{}, "", err
	}
	return u.User, password, nil
}

// nobodysLogin makes sure that the name of a person is not what somebody else signs in with.
// Two people would be one in every list.
func nobodysLogin(ctx context.Context, r core.Reader, display, id string) error {
	u, err := r.UserAuthByName(ctx, display)
	switch {
	case errors.Is(err, core.ErrNotFound) || err == nil && u.ID == id:
		return nil
	case err != nil:
		return err
	}
	return core.Invalidf("display_name", "Somebody signs in with this name. Take another one.")
}

// keepAdmin makes sure that somebody can still manage the console after a
// change in the same transaction.
func keepAdmin(ctx context.Context, tx core.Tx, u core.User) error {
	n, err := tx.CountEnabledAdmins(ctx)
	if err != nil || n > 0 {
		return err
	}
	return core.Conflictf("Nothing was changed. %s is the last admin who can sign in. Without an admin nobody could add a key or a user. Give another person the role admin first.", u.DisplayName)
}

func (s *Users) Update(ctx context.Context, p core.Principal, id string, in core.UserChange) (core.User, error) {
	if err := s.allow(p, true); err != nil {
		return core.User{}, err
	}
	var u core.User
	err := s.Store.Update(ctx, func(tx core.Tx) error {
		before, err := tx.User(ctx, id)
		if err != nil {
			return err
		}
		u = before
		var problems core.Problems
		details := map[string]string{}
		if in.DisplayName != nil {
			display, err := core.CheckDisplayName(*in.DisplayName, u.Name)
			problems.Add(err)
			if err == nil {
				err = nobodysLogin(ctx, tx, display, id)
				problems.Add(err)
			}
			if err == nil && display != before.DisplayName {
				u.DisplayName, details["display_name"] = display, display
			}
		}
		if in.Roles != nil {
			roles, err := checkRoles(*in.Roles)
			problems.Add(err)
			if err == nil && !slices.Equal(roles, before.Roles) {
				u.Roles, details["roles"], details["roles_before"] = roles, roleNames(roles), roleNames(before.Roles)
			}
		}
		if err := problems.Err(); err != nil {
			return err
		}
		if in.Disabled != nil && *in.Disabled != before.Disabled {
			u.Disabled = *in.Disabled
			details["disabled"] = map[bool]string{true: "yes", false: "no"}[u.Disabled]
		}
		if len(details) == 0 {
			return nil
		}
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
		if before.Roles.Has(core.RoleAdmin) && !before.Disabled && !before.MustChangePassword {
			if err := keepAdmin(ctx, tx, u); err != nil {
				return err
			}
		}
		// Whoever has other rights signs in again.
		if details["roles"] != "" || u.Disabled && !before.Disabled {
			if _, err := tx.DeleteSessionsOfUser(ctx, id); err != nil {
				return err
			}
		}
		e := p.Entry(s.Now(), core.ActionUserUpdate, userObject(u))
		e.Details = details
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return core.User{}, err
	}
	return u, nil
}

func (s *Users) Delete(ctx context.Context, p core.Principal, id string) error {
	if err := s.allow(p, true); err != nil {
		return err
	}
	return s.Store.Update(ctx, func(tx core.Tx) error {
		u, err := tx.User(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteUser(ctx, id); err != nil {
			return err
		}
		if u.Roles.Has(core.RoleAdmin) && !u.Disabled && !u.MustChangePassword {
			if err := keepAdmin(ctx, tx, u); err != nil {
				return err
			}
		}
		return tx.AddAudit(ctx, p.Entry(s.Now(), core.ActionUserDelete, userObject(u)))
	})
}

// find returns a user by id or by name.
func find(ctx context.Context, r core.Reader, user string) (core.User, error) {
	if core.ValidID(user) {
		if u, err := r.User(ctx, user); err == nil || !errors.Is(err, core.ErrNotFound) {
			return u, err
		}
	}
	u, err := r.UserAuthByName(ctx, user)
	if errors.Is(err, core.ErrNotFound) {
		return core.User{}, core.NotFoundf("There is no user named %s.", core.Visible(user, core.MaxUserName))
	}
	return u.User, err
}

func (s *Users) ResetPassword(ctx context.Context, p core.Principal, user string) (string, error) {
	if err := s.allow(p, true); err != nil {
		return "", err
	}
	password := oneTimePassword()
	hash, err := s.hasher.hash(ctx, password)
	if err != nil {
		return "", err
	}
	now := s.Now()
	err = s.Store.Update(ctx, func(tx core.Tx) error {
		u, err := find(ctx, tx, user)
		if err != nil {
			return err
		}
		if err := tx.SetPassword(ctx, u.ID, hash, true, now); err != nil {
			return err
		}
		if _, err := tx.DeleteSessionsOfUser(ctx, u.ID); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, core.ActionUserResetPassword, userObject(u)))
	})
	if err != nil {
		return "", err
	}
	return password, nil
}

func (s *Users) ResetTOTP(ctx context.Context, p core.Principal, user string) error {
	if err := s.allow(p, true); err != nil {
		return err
	}
	return s.Store.Update(ctx, func(tx core.Tx) error {
		u, err := find(ctx, tx, user)
		if err != nil {
			return err
		}
		if !u.TOTPEnabled {
			return core.Conflictf("%s has no one-time codes.", u.DisplayName)
		}
		if err := tx.SetTOTP(ctx, u.ID, nil, 0); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.Now(), core.ActionUserResetTOTP, userObject(u)))
	})
}
