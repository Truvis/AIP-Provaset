package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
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
	groups, err := t.dates(ctx, policy, machineID, when)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, g := range groups {
		if g.was.DueAt.Equal(g.is.DueAt) && g.was.DueRule == g.is.DueRule && g.was.DueDays == g.is.DueDays {
			continue
		}
		n += g.n
		where := g.where()
		if _, err := t.exec(ctx, "UPDATE findings INDEXED BY findings_open_machine SET due_at = ?, due_rule = ?, due_days = ?"+where.where(), append([]any{ms(g.is.DueAt), g.is.DueRule, g.is.DueDays}, where.args...)...); err != nil {
			return n, err
		}
	}
	return n, nil
}

// dated are open findings of one machine that a policy sees as the same. With
// version data a machine has thousands of findings and a handful of these.
type dated struct {
	machine int64
	rank, n int
	was, is core.Finding
}

// where selects them.
func (g dated) where() (c conds) {
	c.add("state = 'open' AND machine = ? AND verdict = ? AND origin = ? AND priority_rank = ? AND kev = ? AND due_at = ? AND due_rule = ? AND due_days = ? AND accepted_until = ?",
		g.machine, string(g.was.Verdict), string(g.was.Origin), g.rank, g.was.KEV, ms(g.was.DueAt), g.was.DueRule, g.was.DueDays, ms(g.was.AcceptedUntil))
	return c
}

// dates compares the dates of the open findings with those that a policy gives
// them. A date that a person set is left out: no policy changes it. was and is
// have only the fields that a date depends on.
func (t *tx) dates(ctx context.Context, policy *core.TargetPolicy, machineID string, when time.Time) ([]dated, error) {
	where, args := "f.state = 'open' AND f.due_rule != ?", []any{core.DueByPerson}
	if machineID != "" {
		where, args = where+" AND f.machine = (SELECT seq FROM machines WHERE id = ?)", append(args, machineID)
	}
	return all(ctx, t, func(s scanner) (g dated, err error) {
		var m core.Machine
		f := &g.was
		err = s.Scan(&g.machine, &f.Verdict, &f.Origin, &g.rank, &f.KEV, at{&f.DueAt}, &f.DueRule, &f.DueDays, at{&f.AcceptedUntil}, &m.Importance, &m.Internet, &g.n)
		f.Priority, f.State = levelOfRank(g.rank), core.FindingOpen
		g.is = g.was
		policy.SetDue(&g.is, m, when)
		return g, err
	}, "SELECT g.machine, g.verdict, g.origin, g.priority_rank, g.kev, g.due_at, g.due_rule, g.due_days, g.accepted_until, m.importance, m.internet, g.n FROM (SELECT f.machine, f.verdict, f.origin, f.priority_rank, f.kev, f.due_at, f.due_rule, f.due_days, f.accepted_until, count(*) AS n FROM findings f WHERE "+where+
		" GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9) g JOIN machines m ON m.seq = g.machine", args...)
}

func (t *tx) PreviewTargetPolicy(ctx context.Context, p core.TargetPolicy) (core.TargetPreview, error) {
	out := core.TargetPreview{Examples: []core.TargetPreviewRow{}}
	overdue, err := t.TotalFindings(ctx, core.FindingFilter{Overdue: true}, 1<<30)
	if err != nil {
		return out, err
	}
	out.OverdueNow, out.OverdueThen = overdue.N, overdue.N
	groups, err := t.dates(ctx, &p, "", t.now)
	if err != nil {
		return out, err
	}
	var changed []dated
	for _, g := range groups {
		if g.was.Overdue(t.now) {
			out.OverdueThen -= g.n
		}
		if g.is.Overdue(t.now) {
			out.OverdueThen += g.n
		}
		switch {
		case g.was.DueAt.Equal(g.is.DueAt):
			continue
		case g.was.DueAt.IsZero():
			out.Added += g.n
		case g.is.DueAt.IsZero():
			out.Removed += g.n
		case g.is.DueAt.Before(g.was.DueAt):
			out.Earlier += g.n
		default:
			out.Later += g.n
		}
		changed = append(changed, g)
	}
	slices.SortStableFunc(changed, func(a, b dated) int {
		if a.is.DueAt.IsZero() != b.is.DueAt.IsZero() { // those that lose their date come last
			return cmp.Compare(boolean(a.is.DueAt.IsZero()), boolean(b.is.DueAt.IsZero()))
		}
		return a.is.DueAt.Compare(b.is.DueAt)
	})
	for _, g := range changed {
		left := core.MaxPreviewRows - len(out.Examples)
		if left == 0 {
			break
		}
		where := g.where()
		list, err := all(ctx, t, t.scanFinding, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE f.seq IN (SELECT seq FROM findings INDEXED BY findings_open_machine"+where.where()+" ORDER BY seq LIMIT ?) ORDER BY f.seq", append(where.args, left)...)
		if err != nil {
			return out, err
		}
		for _, f := range list {
			out.Examples = append(out.Examples, core.TargetPreviewRow{Finding: f, DueAt: g.is.DueAt, DueRule: g.is.DueRule})
		}
	}
	return out, nil
}

func boolean(b bool) int {
	if b {
		return 1
	}
	return 0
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

func (t *tx) PinsOf(ctx context.Context, userID string) ([]core.PinRef, error) {
	return all(ctx, t, func(row scanner) (p core.PinRef, err error) { return p, row.Scan(orEmpty{&p.FilterID}, &p.Standard) },
		"SELECT p.filter_id, p.standard FROM pins p LEFT JOIN saved_filters f ON f.id = p.filter_id WHERE p.user_id = ?1 AND (p.filter_id IS NULL OR f.shared = 1 OR f.user_id = ?1) ORDER BY p.place", userID)
}

func (t *tx) SetPinsOf(ctx context.Context, userID string, pins []core.PinRef) error {
	if _, err := t.exec(ctx, "DELETE FROM pins WHERE user_id = ?", userID); err != nil {
		return err
	}
	for i, p := range pins {
		if _, err := t.exec(ctx, "INSERT INTO pins (user_id, place, filter_id, standard) VALUES (?, ?, ?, ?)", userID, i, null(p.FilterID), p.Standard); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) Search(ctx context.Context, text string) (core.SearchResult, error) {
	out := core.SearchResult{Machines: []core.MachineRef{}, Detections: []core.DetectionHit{}, Packages: []core.PackageHit{}, Programs: []core.ProgramHit{}, Ports: []core.PortHit{}}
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
		`WITH covered AS (`+strings.Replace(coveredBy("detection"), "?", "?4", 1)+`)
		SELECT id, title, (SELECT coalesce(sum(n), 0) FROM open_by_detection WHERE detection = d.seq) - coalesce((SELECT n FROM covered WHERE of = d.seq), 0) FROM (
			SELECT seq, id, title FROM detections WHERE id LIKE ?1 ESCAPE '\' OR title LIKE ?1 ESCAPE '\' OR also LIKE ?1 ESCAPE '\'
			ORDER BY id LIKE ?2 ESCAPE '\' DESC, id DESC LIMIT ?3) d`, like, prefix, core.MaxSearchHits+1, ms(t.now))
	if err != nil {
		return out, err
	}
	packages, err := all(ctx, t, func(row scanner) (p core.PackageHit, err error) { return p, row.Scan(&p.Name, &p.Open) },
		`WITH covered AS (`+strings.Replace(coveredBy("package"), "?", "?4", 1)+`)
		SELECT name, n FROM (SELECT p.name, (SELECT coalesce(sum(n), 0) FROM open_by_package WHERE package = p.seq) - coalesce((SELECT n FROM covered WHERE of = p.seq), 0) AS n
			FROM packages p WHERE p.name LIKE ?1 ESCAPE '\') WHERE n > 0
		ORDER BY name LIKE ?2 ESCAPE '\' DESC, n DESC, name LIMIT ?3`, like, prefix, core.MaxSearchHits+1, ms(t.now))
	if err != nil {
		return out, err
	}
	programs, err := all(ctx, t, func(row scanner) (p core.ProgramHit, err error) {
		return p, row.Scan(&p.Name, &p.Machines, &p.First.ID, &p.First.Name)
	}, `SELECT n.name, count(DISTINCT i.machine), m.id, min(m.name) FROM (SELECT seq, name FROM installed_names x WHERE name LIKE ?1 ESCAPE '\' AND EXISTS (SELECT 1 FROM installed WHERE package = x.seq)
			ORDER BY name LIKE ?2 ESCAPE '\' DESC, length(name), name LIMIT ?3) n
		JOIN installed i ON i.package = n.seq JOIN machines m ON m.seq = i.machine WHERE m.removed_at = 0 GROUP BY n.seq ORDER BY n.name LIKE ?2 ESCAPE '\' DESC, length(n.name), n.name`, like, prefix, core.MaxSearchHits+1)
	if err != nil {
		return out, err
	}
	if port, proto := core.PortOf(text); port > 0 {
		if out.Ports, err = all(ctx, t, func(row scanner) (p core.PortHit, err error) {
			return p, row.Scan(&p.Port, &p.Proto, &p.Program, &p.Machines, &p.First.ID, &p.First.Name)
		}, `SELECT p.value ->> 'port', p.value ->> 'proto', coalesce(p.value ->> 'program', '') AS program, count(DISTINCT m.seq) AS n, m.id, min(m.name) FROM machines m, json_each(m.services_json, '$.ports') p
			WHERE m.removed_at = 0 AND m.services_json != '' AND p.value ->> 'port' = ?1 AND (?2 = '' OR p.value ->> 'proto' = ?2) GROUP BY 2, 3 ORDER BY n DESC, 2, 3 LIMIT ?3`, port, proto, core.MaxSearchHits); err != nil {
			return out, err
		}
	}
	out.Programs, out.More = cut(programs, out.More)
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
