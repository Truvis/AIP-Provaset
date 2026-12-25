package core

import (
	"context"
	"slices"
	"strings"
)

// What a contributor may do depends on the teams (CONSOLE_NEXT.md N9): work on
// tasks and comments of the own teams, and nothing else. An operator works on
// everything. This file is the one place that decides it.

// ownTeams are the teams of a principal. nil means that every team counts as
// the own one, which is so for an operator.
type ownTeams struct {
	all  bool
	user string
	ids  []string
}

func teamsOf(ctx context.Context, r Reader, p Principal) (ownTeams, error) {
	if p.Roles.Has(RoleOperator) {
		return ownTeams{all: true, user: p.UserID}, nil
	}
	ids, err := r.TeamsOf(ctx, p.UserID)
	return ownTeams{user: p.UserID, ids: ids}, err
}

func (o ownTeams) has(t *TeamRef) bool { return o.all || t != nil && slices.Contains(o.ids, t.ID) }

func notYours(what string) error {
	return &Error{Code: CodeForbidden, Message: what + " does not belong to one of your teams. The role contributor works on the tasks of the own teams. Ask an operator, or somebody in that team."}
}

// machines leaves the machines of the own teams.
func (o ownTeams) machines(ctx context.Context, r Reader, ids []string) ([]string, error) {
	if o.all || len(ids) == 0 {
		return ids, nil
	}
	teams, err := r.TeamsOfMachines(ctx, ids)
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool {
		t, ok := teams[id]
		return !ok || !o.has(&t)
	}), err
}

// task reports whether the task belongs to an own team: it is given to the
// person, to the team or to somebody in it. One that nobody has belongs to the
// team when all of its machines do.
func (o ownTeams) task(ctx context.Context, r Reader, t Task) (bool, error) {
	switch {
	case o.all:
		return true, nil
	case t.Assignee.User != nil:
		if t.Assignee.User.ID == o.user {
			return true, nil
		}
		theirs, err := r.TeamsOf(ctx, t.Assignee.User.ID)
		return slices.ContainsFunc(theirs, func(id string) bool { return slices.Contains(o.ids, id) }), err
	case t.Assignee.Team != nil:
		return o.has(t.Assignee.Team), nil
	}
	rows, err := r.TaskMachines(ctx, t.ID)
	if err != nil || len(rows) == 0 {
		return false, err
	}
	ids := make([]string, len(rows))
	for i, m := range rows {
		ids[i] = m.Machine.ID
	}
	own, err := o.machines(ctx, r, ids)
	return len(own) == len(ids), err
}

// may reports whether the person may write about a thing.
func (o ownTeams) may(ctx context.Context, r Reader, on On) (bool, error) {
	if o.all {
		return true, nil
	}
	switch on.Kind {
	case OnTask:
		t, err := r.Task(ctx, on.ID)
		if err != nil {
			return false, err
		}
		return o.task(ctx, r, t)
	case OnMachine:
		own, err := o.machines(ctx, r, []string{on.ID})
		return len(own) == 1, err
	case OnFinding:
		f, err := r.Finding(ctx, on.ID)
		if err != nil {
			return false, err
		}
		if f.Work.Owner != "" { // it was given to somebody else than the machine
			t, err := teamOfOwner(ctx, r, f.Work.Owner)
			return t != nil && o.has(t), err
		}
		own, err := o.machines(ctx, r, []string{f.Machine.ID})
		return len(own) == 1, err
	case OnException:
		x, err := r.Exception(ctx, on.ID)
		if err != nil || x.FindingID == "" {
			return false, err // one for a tag or for all machines concerns every team
		}
		return o.may(ctx, r, On{OnFinding, x.FindingID})
	}
	return false, nil
}

// teamOfOwner finds the team that an owner text means, nil for none.
func teamOfOwner(ctx context.Context, r Reader, owner string) (*TeamRef, error) {
	teams, err := r.Teams(ctx)
	if err != nil || owner == "" {
		return nil, err
	}
	for _, t := range teams {
		if slices.ContainsFunc(t.Owners, func(o string) bool { return strings.EqualFold(o, owner) }) {
			ref := t.Ref()
			return &ref, nil
		}
	}
	return nil, nil
}
