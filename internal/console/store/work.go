package store

import (
	"cmp"
	"context"
	"slices"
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
	n := 0
	err = t.eachDate(ctx, policy, machineID, when, func(seq int64, was, is core.Finding, changed bool) error {
		if !changed {
			return nil
		}
		n++
		_, err := t.db.ExecContext(ctx, "UPDATE findings SET due_at = ?, due_rule = ?, due_days = ? WHERE seq = ?", ms(is.DueAt), is.DueRule, is.DueDays, seq)
		return err
	})
	return n, err
}

// eachDate compares the dates of the open findings with those that a policy
// gives them. A date that a person set is left out: no policy changes it. was
// and is have only the fields that a date depends on.
func (t *tx) eachDate(ctx context.Context, policy *core.TargetPolicy, machineID string, when time.Time, f func(seq int64, was, is core.Finding, changed bool) error) error {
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
		err = s.Scan(&r.seq, &r.f.Verdict, &r.f.Origin, &rank, &r.f.KEV, at{&r.f.DueAt}, &r.f.DueRule, &r.f.DueDays, at{&r.f.AcceptedUntil}, &r.m.Importance, &r.m.Internet)
		r.f.Priority, r.f.State = levelOfRank(rank), core.FindingOpen
		return r, err
	}, "SELECT f.seq, f.verdict, f.origin, f.priority_rank, f.kev, f.due_at, f.due_rule, f.due_days, f.accepted_until, m.importance, m.internet FROM findings f JOIN machines m ON m.seq = f.machine WHERE "+where, args...)
	if err != nil {
		return err
	}
	for _, r := range rows {
		was := r.f
		policy.SetDue(&r.f, r.m, when)
		if err := f(r.seq, was, r.f, !was.DueAt.Equal(r.f.DueAt) || was.DueRule != r.f.DueRule || was.DueDays != r.f.DueDays); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) PreviewTargetPolicy(ctx context.Context, p core.TargetPolicy) (core.TargetPreview, error) {
	out := core.TargetPreview{Examples: []core.TargetPreviewRow{}}
	overdue, err := t.TotalFindings(ctx, core.FindingFilter{Overdue: true}, 1<<30)
	if err != nil {
		return out, err
	}
	out.OverdueNow, out.OverdueThen = overdue.N, overdue.N
	type example struct {
		seq int64
		is  core.Finding
	}
	var examples []example
	if err := t.eachDate(ctx, &p, "", t.now, func(seq int64, was, is core.Finding, _ bool) error {
		if was.Overdue(t.now) {
			out.OverdueThen--
		}
		if is.Overdue(t.now) {
			out.OverdueThen++
		}
		switch {
		case was.DueAt.Equal(is.DueAt):
			return nil
		case was.DueAt.IsZero():
			out.Added++
		case is.DueAt.IsZero():
			out.Removed++
		case is.DueAt.Before(was.DueAt):
			out.Earlier++
		default:
			out.Later++
		}
		examples = append(examples, example{seq, is})
		return nil
	}); err != nil {
		return out, err
	}
	slices.SortStableFunc(examples, func(a, b example) int {
		if a.is.DueAt.IsZero() != b.is.DueAt.IsZero() { // those that lose their date come last
			return cmp.Compare(boolean(a.is.DueAt.IsZero()), boolean(b.is.DueAt.IsZero()))
		}
		return a.is.DueAt.Compare(b.is.DueAt)
	})
	for _, x := range examples[:min(len(examples), core.MaxPreviewRows)] {
		f, err := t.scanFinding(t.db.QueryRowContext(ctx, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE f.seq = ?", x.seq))
		if err != nil {
			return out, err
		}
		out.Examples = append(out.Examples, core.TargetPreviewRow{Finding: f, DueAt: x.is.DueAt, DueRule: x.is.DueRule})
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
		`SELECT name, n FROM (SELECT p.name, (SELECT count(*) FROM findings f INDEXED BY findings_open_package WHERE f.package = p.seq AND f.state = 'open') AS n
			FROM packages p WHERE p.name LIKE ?1 ESCAPE '\') WHERE n > 0
		ORDER BY name LIKE ?2 ESCAPE '\' DESC, n DESC, name LIMIT ?3`, like, prefix, core.MaxSearchHits+1)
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
