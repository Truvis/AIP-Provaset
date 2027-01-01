package store

import (
	"context"

	"provaset/internal/console/core"
)

func scanPerson(row scanner) (core.PersonRef, error) {
	var p core.PersonRef
	return p, row.Scan(&p.ID, &p.Name, &p.DisplayName)
}

// teams reads teams with everything that belongs to them.
func (t *tx) teams(ctx context.Context, where string, args ...any) ([]core.Team, error) {
	list, err := all(ctx, t, func(row scanner) (x core.Team, err error) {
		return x, row.Scan(&x.ID, &x.Name, &x.Handle, orEmpty{&x.Destination}, fromJSON{&x.CreatedBy}, at{&x.CreatedAt}, &x.Machines, names{&x.Owners}, names{&x.Tags})
	}, `SELECT x.id, x.name, x.handle, x.destination_id, x.created_by, x.created_at,
			(SELECT count(*) FROM machine_teams v JOIN machines m ON m.seq = v.machine WHERE v.team = x.seq AND m.enabled = 1),
			(SELECT json_group_array(owner ORDER BY place) FROM team_owners WHERE team = x.seq), (SELECT json_group_array(tag ORDER BY place) FROM team_tags WHERE team = x.seq)
		FROM teams x`+where+` ORDER BY x.name`, args...)
	if err != nil || len(list) == 0 {
		return list, err
	}
	place := map[string]int{}
	for i := range list {
		list[i].Members = []core.PersonRef{}
		if list[i].Owners == nil {
			list[i].Owners = []string{}
		}
		place[list[i].ID] = i
	}
	type member struct {
		team string
		who  core.PersonRef
	}
	members, err := all(ctx, t, func(row scanner) (m member, err error) {
		m.who, err = scanPerson(prefixed{row, []any{&m.team}})
		return m, err
	}, "SELECT x.id, u.id, u.name, u.display_name FROM team_members m JOIN teams x ON x.seq = m.team JOIN users u ON u.id = m.user_id"+where+" ORDER BY u.name_key", args...)
	for _, m := range members {
		x := &list[place[m.team]]
		x.Members = append(x.Members, m.who)
	}
	return list, err
}

func (t *tx) Teams(ctx context.Context) ([]core.Team, error) { return t.teams(ctx, "") }

func (t *tx) Team(ctx context.Context, id string) (core.Team, error) {
	list, err := t.teams(ctx, " WHERE x.id = ?", id)
	if err == nil && len(list) == 0 {
		err = core.NotFoundf("This team does not exist, or no longer.")
	}
	if err != nil {
		return core.Team{}, err
	}
	return list[0], nil
}

func scanText(row scanner) (s string, err error) { return s, row.Scan(&s) }

func (t *tx) TeamsOf(ctx context.Context, userID string) ([]string, error) {
	return all(ctx, t, scanText, "SELECT x.id FROM team_members m JOIN teams x ON x.seq = m.team WHERE m.user_id = ? ORDER BY x.name", userID)
}

func (t *tx) OwnsMachines(ctx context.Context, userID string) (yes bool, err error) {
	// Nearly nobody is in a team that has none, so the first query decides most
	// of the time.
	if err = t.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM team_members WHERE user_id = ?)", userID).Scan(&yes); err != nil || !yes {
		return false, err
	}
	return yes, t.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM team_members m JOIN team_owners o ON o.team = m.team JOIN machines x ON x.owner = o.owner WHERE m.user_id = ?1 AND x.removed_at = 0)
		OR EXISTS (SELECT 1 FROM team_members m JOIN machine_teams v ON v.team = m.team WHERE m.user_id = ?1)`, userID).Scan(&yes)
}

func (t *tx) TeamsOfMachines(ctx context.Context, machineIDs []string) (map[string]core.TeamRef, error) {
	type row struct {
		machine string
		team    core.TeamRef
	}
	list, err := all(ctx, t, func(s scanner) (r row, err error) { return r, s.Scan(&r.machine, &r.team.ID, &r.team.Name) },
		"SELECT m.id, x.id, x.name FROM machines m JOIN machine_teams v ON v.machine = m.seq JOIN teams x ON x.seq = v.team WHERE m.id IN (SELECT value FROM json_each(?))", asJSON{notNil(machineIDs)})
	out := make(map[string]core.TeamRef, len(list))
	for _, r := range list {
		out[r.machine] = r.team
	}
	return out, err
}

func (t *tx) MachinesOfTeam(ctx context.Context, teamID string) ([]string, error) {
	return all(ctx, t, scanText, "SELECT m.id FROM machine_teams v JOIN machines m ON m.seq = v.machine WHERE m.removed_at = 0 AND v.team = (SELECT seq FROM teams WHERE id = ?) ORDER BY m.name, m.id", teamID)
}

func (t *tx) SaveTeam(ctx context.Context, x core.Team, members []string) error {
	if _, err := t.exec(ctx, `INSERT INTO teams (id, name, handle, destination_id, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, handle = excluded.handle, destination_id = excluded.destination_id`,
		x.ID, x.Name, x.Handle, null(x.Destination), actor(x.CreatedBy), ms(x.CreatedAt)); err != nil {
		return taken(err, "name", "There is a team with this name, or with one that a comment could not tell from it.")
	}
	team, err := t.number(ctx, "teams", x.ID, "team")
	if err != nil {
		return err
	}
	for _, table := range []string{"team_members", "team_owners", "team_tags"} {
		if _, err := t.exec(ctx, "DELETE FROM "+table+" WHERE team = ?", team); err != nil {
			return err
		}
	}
	if _, err := t.exec(ctx, "INSERT INTO team_members (team, user_id) SELECT DISTINCT ?, value FROM json_each(?)", team, asJSON{notNil(members)}); err != nil {
		return err
	}
	if _, err := t.exec(ctx, "INSERT INTO team_owners (owner, team, place) SELECT value, ?, key FROM json_each(?)", team, asJSON{notNil(x.Owners)}); err != nil {
		return taken(err, "owners", "One of these owners means another team already.")
	}
	_, err = t.exec(ctx, "INSERT INTO team_tags (tag, team, place) SELECT value, ?, key FROM json_each(?)", team, asJSON{notNil(x.Tags)})
	return taken(err, "tags", "One of these tags means another team already.")
}

func (t *tx) DeleteTeam(ctx context.Context, id string) error {
	return t.change(ctx, "team", "DELETE FROM teams WHERE id = ?", id)
}

func (t *tx) Appearance(ctx context.Context, userID string) (core.Appearance, error) {
	var a core.Appearance
	err := t.db.QueryRowContext(ctx, "SELECT appearance_json FROM user_settings WHERE user_id = ?", userID).Scan(fromJSON{&a})
	if isNoRows(err) {
		err = nil
	}
	return a, err
}

func (t *tx) SaveAppearance(ctx context.Context, userID string, a core.Appearance) error {
	_, err := t.exec(ctx, "INSERT INTO user_settings (user_id, appearance_json) VALUES (?, ?) ON CONFLICT (user_id) DO UPDATE SET appearance_json = excluded.appearance_json", userID, asJSON{a})
	return err
}
