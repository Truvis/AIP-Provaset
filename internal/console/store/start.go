package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

func (t *tx) OnTime(ctx context.Context, f core.FindingFilter, closedSince time.Time) (every, exposed []core.OnTimeCell, err error) {
	type key struct {
		importance core.Importance
		rank       int
	}
	type row struct {
		key
		exposed bool
		n       [3]int
	}
	// read adds rows to the cells of all findings and to those of the exposed
	// ones, in the order in which they come.
	cells := [2]map[key]*core.OnTimeCell{{}, {}}
	order := [2][]key{}
	read := func(set func(c *core.OnTimeCell, n [3]int), numbers, from string, args []any) error {
		list, err := all(ctx, t, func(s scanner) (r row, err error) {
			return r, s.Scan(&r.importance, &r.rank, &r.exposed, &r.n[0], &r.n[1], &r.n[2])
		}, "SELECT m.importance, "+rankOfFacet+", "+exposedFacet+", "+numbers+" FROM "+from+" JOIN machines m ON m.seq = f.machine GROUP BY 1, 2, 3 ORDER BY 2 DESC, 1", args...)
		for _, r := range list {
			for i, takes := range []bool{true, r.exposed} {
				if !takes {
					continue
				}
				c := cells[i][r.key]
				if c == nil {
					c = &core.OnTimeCell{Importance: r.importance, Priority: levelOfRank(r.rank)}
					cells[i][r.key], order[i] = c, append(order[i], r.key)
				}
				set(c, r.n)
			}
		}
		return err
	}
	open := f
	open.States = []core.FindingState{core.FindingOpen}
	from, args, err := t.findingRows(ctx, open, "f.machine, f.facet, f.due_at", " AND f.due_at > 0", "")
	if err != nil {
		return nil, nil, err
	}
	if err := read(func(c *core.OnTimeCell, n [3]int) {
		c.Open, c.Late, c.MonthLate = c.Open+n[0], c.Late+n[1], c.MonthLate+n[2]
	}, "count(*), count(*) FILTER (WHERE f.due_at <= ?), count(*) FILTER (WHERE f.due_at <= ?)", from, append([]any{ms(t.now), ms(t.now.AddDate(0, 0, -30))}, args...)); err != nil {
		return nil, nil, err
	}
	closed := f
	closed.States, closed.ClosedSince = []core.FindingState{core.FindingResolved}, closedSince
	if from, args, err = t.findingRows(ctx, closed, "f.machine, f.facet, f.due_at, f.closed_at", " AND f.due_at > 0", ""); err != nil {
		return nil, nil, err
	}
	if err := read(func(c *core.OnTimeCell, n [3]int) { c.Met, c.Missed = c.Met+n[0], c.Missed+n[1] },
		"count(*) FILTER (WHERE f.closed_at <= f.due_at), count(*) FILTER (WHERE f.closed_at > f.due_at), 0", from, args); err != nil {
		return nil, nil, err
	}
	out := [2][]core.OnTimeCell{{}, {}}
	for i := range order {
		for _, k := range order[i] {
			out[i] = append(out[i], *cells[i][k])
		}
	}
	return out[0], out[1], nil
}

func (t *tx) FailedIn(ctx context.Context, scanID string) (machines, detections int, err error) {
	return machines, detections, t.db.QueryRowContext(ctx, "SELECT count(*), coalesce(max(failed), 0) FROM scan_targets WHERE scan_id = ? AND failed > 0", scanID).Scan(&machines, &detections)
}

func (t *tx) Population(ctx context.Context, from, to time.Time) (core.Population, error) {
	p := core.Population{From: core.DayOf(from), To: core.DayOf(to)}
	err := t.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE created_at < ?1 AND (removed_at = 0 OR removed_at >= ?1)), count(*) FILTER (WHERE created_at >= ?1 AND created_at <= ?2),
			count(*) FILTER (WHERE removed_at >= ?1 AND removed_at <= ?2 AND removed_at > 0), count(*) FILTER (WHERE created_at <= ?2 AND (removed_at = 0 OR removed_at > ?2)) FROM machines`, ms(from), ms(to)).
		Scan(&p.Start, &p.Added, &p.Removed, &p.End)
	return p, err
}

func (t *tx) ScanMonths(ctx context.Context, from time.Time) ([]core.CoverageMonth, error) {
	return all(ctx, t, func(row scanner) (m core.CoverageMonth, err error) {
		return m, row.Scan(&m.Month, &m.Scans, &m.Checked, &m.NotChecked, &m.LeftOver)
	}, `SELECT strftime('%Y-%m', finished_at / 1000, 'unixepoch'), count(*), sum(machines - machines_failed - machines_skipped), sum(machines_failed), sum(machines_skipped)
		FROM scans INDEXED BY scans_finished WHERE finished_at > 0 AND finished_at >= ? AND kind = 'scan' AND state IN ('completed', 'completed_with_errors', 'failed') GROUP BY 1 ORDER BY 1 DESC`, ms(from))
}

const wallColumns = "id, name, prefix, settings_json, created_by, created_at, expires_at, revoked_at, last_used_at, last_used_from"

func scanWall(row scanner) (core.Wall, error) {
	var w core.Wall
	return w, row.Scan(&w.ID, &w.Name, &w.Prefix, fromJSON{&w.Settings}, fromJSON{&w.CreatedBy}, at{&w.CreatedAt}, at{&w.ExpiresAt}, at{&w.RevokedAt}, at{&w.LastUsedAt}, &w.LastUsedFrom)
}

func (t *tx) Walls(ctx context.Context) ([]core.Wall, error) {
	return all(ctx, t, scanWall, "SELECT "+wallColumns+" FROM walls ORDER BY name")
}

func (t *tx) WallByHash(ctx context.Context, hash [32]byte) (core.Wall, error) {
	w, err := scanWall(t.db.QueryRowContext(ctx, "SELECT "+wallColumns+" FROM walls WHERE hash = ?", hash[:]))
	return w, missing(err, "screen")
}

// InsertWall takes the place of a screen with the same name whose key is over: the
// room is still there, and the audit log has the old key.
func (t *tx) InsertWall(ctx context.Context, w core.Wall, hash [32]byte) error {
	if _, err := t.exec(ctx, "DELETE FROM walls WHERE name = ? AND (revoked_at > 0 OR expires_at <= ?)", w.Name, ms(w.CreatedAt)); err != nil {
		return err
	}
	_, err := t.exec(ctx, "INSERT INTO walls (hash, "+wallColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", hash[:], w.ID, w.Name, w.Prefix, asJSON{w.Settings}, actor(w.CreatedBy), ms(w.CreatedAt), ms(w.ExpiresAt), ms(w.RevokedAt), ms(w.LastUsedAt), w.LastUsedFrom)
	return taken(err, "name", "There is a screen named %s already.", w.Name)
}

func (t *tx) RevokeWall(ctx context.Context, id string, when time.Time) error {
	return t.change(ctx, "screen", "UPDATE walls SET revoked_at = ? WHERE id = ?", ms(when), id)
}

func (t *tx) TouchWall(ctx context.Context, id, address string, when time.Time) error {
	return t.change(ctx, "screen", "UPDATE walls SET last_used_at = ?, last_used_from = ? WHERE id = ?", ms(when), address, id)
}
