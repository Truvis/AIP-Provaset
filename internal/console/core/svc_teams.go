package core

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Actions of teams in the audit log.
const (
	ActionTeamSave   Action = "team.save"
	ActionTeamDelete Action = "team.delete"
)

// TeamService implements Teams.
type TeamService struct {
	UnimplementedTeams
	store Store
	now   func() time.Time
}

// NewTeamService makes the service. now may be nil.
func NewTeamService(store Store, now func() time.Time) *TeamService {
	return &TeamService{store: store, now: clock(now)}
}

// forEyes takes out what only an admin sees.
func forEyes(p Principal, teams ...Team) []Team {
	out := slices.Clone(teams)
	if !p.Roles.Has(RoleAdmin) {
		for i := range out {
			out[i].Destination = ""
		}
	}
	return out
}

func (s *TeamService) List(ctx context.Context, p Principal) ([]Team, error) {
	if err := p.Require(RoleViewer); err != nil {
		return nil, err
	}
	list, err := query(ctx, s.store, func(ctx context.Context, r Reader) ([]Team, error) { return r.Teams(ctx) })
	return forEyes(p, list...), err
}

func (s *TeamService) Get(ctx context.Context, p Principal, id string) (Team, error) {
	if err := p.Require(RoleViewer); err != nil {
		return Team{}, err
	}
	if err := checkID(id, "team"); err != nil {
		return Team{}, err
	}
	t, err := query(ctx, s.store, func(ctx context.Context, r Reader) (Team, error) { return r.Team(ctx, id) })
	return forEyes(p, t)[0], err
}

func (s *TeamService) Mine(ctx context.Context, p Principal) ([]Team, error) {
	list, err := s.List(ctx, p)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(t Team) bool { return !t.has(p.UserID) }), nil
}

// has reports whether a user is in the team.
func (t Team) has(userID string) bool {
	return userID != "" && slices.ContainsFunc(t.Members, func(m PersonRef) bool { return m.ID == userID })
}

// people reads every user that keep accepts, by name.
func people(ctx context.Context, r Reader, keep func(User) bool) ([]PersonRef, error) {
	out := []PersonRef{}
	for page := (Page{Limit: MaxPageSize}); ; {
		list, err := r.Users(ctx, page)
		if err != nil {
			return nil, err
		}
		for _, u := range list.Items {
			if keep(u) {
				out = append(out, u.Ref())
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			return out, nil
		}
	}
}

// Ref names the user.
func (u User) Ref() PersonRef { return PersonRef{u.ID, u.Name, u.DisplayName} }

// worker reports whether a user can work on a task.
func worker(u User) bool { return !u.Disabled && u.Roles.Has(RoleContributor) }

func (s *TeamService) Assignable(ctx context.Context, p Principal) (Assignable, error) {
	out := Assignable{People: []PersonRef{}, Teams: []TeamRef{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Assignable, error) {
		var err error
		if out.People, err = people(ctx, r, worker); err != nil {
			return out, err
		}
		teams, err := r.Teams(ctx)
		for _, t := range teams {
			out.Teams = append(out.Teams, t.Ref())
		}
		return out, err
	})
}

func (s *TeamService) Create(ctx context.Context, p Principal, in TeamInput) (Team, error) {
	return s.save(ctx, p, "", in)
}

func (s *TeamService) Update(ctx context.Context, p Principal, id string, in TeamInput) (Team, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return Team{}, err
	}
	if err := checkID(id, "team"); err != nil {
		return Team{}, err
	}
	return s.save(ctx, p, id, in)
}

func (s *TeamService) save(ctx context.Context, p Principal, id string, in TeamInput) (Team, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return Team{}, err
	}
	if err := in.Check(); err != nil {
		return Team{}, err
	}
	now := s.now()
	t := Team{ID: NewID(), Name: in.Name, Handle: TeamHandle(in.Name), Owners: in.Owners, Tags: in.Tags, Destination: in.Destination, CreatedBy: p.Actor(), CreatedAt: now}
	return t, s.store.Update(ctx, func(tx Tx) error {
		if id != "" {
			old, err := tx.Team(ctx, id)
			if err != nil {
				return err
			}
			t.ID, t.CreatedBy, t.CreatedAt = old.ID, old.CreatedBy, old.CreatedAt
		} else {
			all, err := tx.Teams(ctx)
			if err != nil {
				return err
			}
			if len(all) >= MaxTeams {
				return Conflictf("There are %d teams, which is the most there can be.", MaxTeams)
			}
		}
		// "@anna" must mean one of them, and a user was there first.
		if _, err := tx.UserAuthByName(ctx, t.Handle); err == nil {
			return Invalidf("name", "A user is called %s, so a comment could not tell the two apart. Choose another name.", t.Handle)
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		for _, m := range in.Members {
			if _, err := tx.User(ctx, m); errors.Is(err, ErrNotFound) {
				return Invalidf("members", "One of the members does not exist, or no longer.")
			} else if err != nil {
				return err
			}
		}
		if t.Destination != "" {
			if _, err := tx.Destination(ctx, t.Destination); errors.Is(err, ErrNotFound) {
				return Invalidf("destination", "This destination does not exist, or no longer.")
			} else if err != nil {
				return err
			}
		}
		if err := tx.SaveTeam(ctx, t, in.Members); err != nil {
			return err
		}
		e := p.Entry(now, ActionTeamSave, Object{Kind: "team", ID: t.ID, Name: t.Name})
		e.Details = map[string]string{"members": strconv.Itoa(len(in.Members)), "owners": strings.Join(t.Owners, ", "), "tags": strings.Join(t.Tags, ", ")}
		if err := tx.AddAudit(ctx, e); err != nil {
			return err
		}
		var err error
		t, err = tx.Team(ctx, t.ID)
		return err
	})
}

func (s *TeamService) Delete(ctx context.Context, p Principal, id string) error {
	if err := p.Require(RoleAdmin); err != nil {
		return err
	}
	if err := checkID(id, "team"); err != nil {
		return err
	}
	now := s.now()
	return s.store.Update(ctx, func(tx Tx) error {
		t, err := tx.Team(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteTeam(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, ActionTeamDelete, Object{Kind: "team", ID: id, Name: t.Name}))
	})
}
