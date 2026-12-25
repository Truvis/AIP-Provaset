package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

func scanPolicy(row scanner) (core.TargetPolicy, error) {
	var p core.TargetPolicy
	return p, row.Scan(&p.Version, &p.Off, fromJSON{&p.Rules}, at{&p.ValidFrom}, fromJSON{&p.SetBy})
}

const policyColumns = "version, off, rules_json, valid_from, set_by"

func (t *tx) TargetPolicy(ctx context.Context) (core.TargetPolicy, error) {
	p, err := scanPolicy(t.db.QueryRowContext(ctx, "SELECT "+policyColumns+" FROM target_policies ORDER BY version DESC LIMIT 1"))
	return p, missing(err, "target policy")
}

func (t *tx) TargetPolicies(ctx context.Context, page core.Page) (core.List[core.TargetPolicy], error) {
	return paged[core.TargetPolicy]{
		columns: policyColumns, from: "target_policies", name: "version", keys: []string{"version"}, desc: true, scan: scanPolicy,
	}.page(ctx, t, page)
}

// policy is TargetPolicy with nil instead of an error when there is none.
func (t *tx) policy(ctx context.Context) (*core.TargetPolicy, error) {
	p, err := t.TargetPolicy(ctx)
	if isNoRows(err) {
		return nil, nil
	}
	return &p, err
}

func (t *tx) InsertTargetPolicy(ctx context.Context, p core.TargetPolicy) (core.TargetPolicy, int, error) {
	if err := p.Check(); err != nil {
		return p, 0, err
	}
	if p.Rules == nil {
		p.Rules = []core.TargetRule{}
	}
	res, err := t.db.ExecContext(ctx, "INSERT INTO target_policies (off, rules_json, valid_from, set_by) VALUES (?, ?, ?, ?)", p.Off, asJSON{p.Rules}, ms(p.ValidFrom), actor(p.SetBy))
	if err != nil {
		return p, 0, err
	}
	if p.Version, err = res.LastInsertId(); err != nil {
		return p, 0, err
	}
	n, err := t.applyPolicy(ctx, "", p.ValidFrom)
	return p, n, err
}

// applyPolicy gives the open findings of a machine, or of all, the target
// date of the policy in force. It returns how many dates changed. The dates
// follow from the policy and are no event in the history.
func (t *tx) applyPolicy(ctx context.Context, machineID string, when time.Time) (int, error) {
	policy, err := t.policy(ctx)
	if err != nil {
		return 0, err
	}
	where, args := "f.state = 'open' AND f.due_rule != ?", []any{core.DueByPerson}
	if machineID != "" {
		where, args = where+" AND m.id = ?", append(args, machineID)
	}
	type row struct {
		seq int64
		f   core.Finding
		m   core.Machine
	}
	rows, err := all(ctx, t, func(s scanner) (r row, err error) {
		var rank int
		err = s.Scan(&r.seq, &r.f.Verdict, &r.f.Origin, &rank, &r.f.KEV, at{&r.f.DueAt}, &r.f.DueRule, &r.f.DueDays, &r.m.Importance, &r.m.Internet)
		r.f.Priority = levelOfRank(rank)
		return r, err
	}, "SELECT f.seq, f.verdict, f.origin, f.priority_rank, f.kev, f.due_at, f.due_rule, f.due_days, m.importance, m.internet FROM findings f JOIN machines m ON m.seq = f.machine WHERE "+where, args...)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		was := r.f
		policy.SetDue(&r.f, r.m, when)
		if was.DueAt.Equal(r.f.DueAt) && was.DueRule == r.f.DueRule && was.DueDays == r.f.DueDays {
			continue
		}
		n++
		if _, err := t.db.ExecContext(ctx, "UPDATE findings SET due_at = ?, due_rule = ?, due_days = ? WHERE seq = ?", ms(r.f.DueAt), r.f.DueRule, r.f.DueDays, r.seq); err != nil {
			return n, err
		}
	}
	return n, nil
}

const filterColumns = "id, name, page, query, user_id, created_by, created_at, shared, dashboard"

func scanFilter(row scanner) (core.SavedFilter, error) {
	var f core.SavedFilter
	return f, row.Scan(&f.ID, &f.Name, &f.Page, &f.Query, orEmpty{&f.UserID}, fromJSON{&f.CreatedBy}, at{&f.CreatedAt}, &f.Shared, &f.Dashboard)
}

func (t *tx) SavedFilter(ctx context.Context, id string) (core.SavedFilter, error) {
	f, err := scanFilter(t.db.QueryRowContext(ctx, "SELECT "+filterColumns+" FROM saved_filters WHERE id = ?", id))
	return f, missing(err, "saved filter")
}

func (t *tx) SavedFilters(ctx context.Context, userID string, page core.FilterPage) ([]core.SavedFilter, error) {
	return all(ctx, t, scanFilter, "SELECT "+filterColumns+" FROM saved_filters WHERE (user_id = ?1 OR shared = 1) AND (?2 = '' OR page = ?2) ORDER BY name, id", userID, string(page))
}

func (t *tx) SaveFilter(ctx context.Context, f core.SavedFilter) error {
	_, err := t.exec(ctx, "INSERT INTO saved_filters ("+filterColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, page = excluded.page, query = excluded.query, shared = excluded.shared, dashboard = excluded.dashboard`,
		f.ID, f.Name, string(f.Page), f.Query, null(f.UserID), actor(f.CreatedBy), ms(f.CreatedAt), f.Shared, f.Dashboard)
	return taken(err, "name", "You have a filter named %s already.", f.Name)
}

func (t *tx) DeleteFilter(ctx context.Context, id string) error {
	return t.change(ctx, "saved filter", "DELETE FROM saved_filters WHERE id = ?", id)
}

func (t *tx) Search(ctx context.Context, text string) (core.SearchResult, error) {
	out := core.SearchResult{Machines: []core.MachineRef{}, Detections: []core.DetectionHit{}, Packages: []core.PackageHit{}}
	if text == "" {
		return out, nil
	}
	like, prefix := contains(text), startsWith(text)
	machines, err := all(ctx, t, scanRef, `SELECT id, name FROM machines WHERE removed_at = 0 AND (name LIKE ?1 ESCAPE '\' OR target LIKE ?1 ESCAPE '\')
		ORDER BY name LIKE ?2 ESCAPE '\' DESC, name, id LIMIT ?3`, like, prefix, core.MaxSearchHits+1)
	if err != nil {
		return out, err
	}
	detections, err := all(ctx, t, func(row scanner) (d core.DetectionHit, err error) { return d, row.Scan(&d.ID, &d.Title, &d.Open) },
		`SELECT id, title, (SELECT count(*) FROM findings f INDEXED BY findings_open_detection WHERE f.detection = d.seq AND f.state = 'open') FROM (
			SELECT seq, id, title FROM detections WHERE id LIKE ?1 ESCAPE '\' OR title LIKE ?1 ESCAPE '\'
			ORDER BY id LIKE ?2 ESCAPE '\' DESC, id DESC LIMIT ?3) d`, like, prefix, core.MaxSearchHits+1)
	if err != nil {
		return out, err
	}
	packages, err := all(ctx, t, func(row scanner) (p core.PackageHit, err error) { return p, row.Scan(&p.Name, &p.Open) },
		`SELECT p.name, count(*) FROM findings f INDEXED BY findings_open JOIN packages p ON p.seq = f.package WHERE f.state = 'open'
			AND f.package IN (SELECT seq FROM packages WHERE name LIKE ?1 ESCAPE '\')
		GROUP BY f.package ORDER BY p.name LIKE ?2 ESCAPE '\' DESC, count(*) DESC, p.name LIMIT ?3`, like, prefix, core.MaxSearchHits+1)
	if err != nil {
		return out, err
	}
	out.Machines, out.More = cut(machines, out.More)
	out.Detections, out.More = cut(detections, out.More)
	out.Packages, out.More = cut(packages, out.More)
	return out, nil
}

func cut[T any](hits []T, more bool) ([]T, bool) {
	if len(hits) > core.MaxSearchHits {
		return hits[:core.MaxSearchHits], true
	}
	return hits, more
}
