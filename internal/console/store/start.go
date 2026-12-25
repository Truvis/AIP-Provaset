package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

func (t *tx) OnTime(ctx context.Context, f core.FindingFilter, closedSince time.Time) ([]core.OnTimeCell, error) {
	type key struct {
		importance core.Importance
		rank       int
	}
	cells := map[key]*core.OnTimeCell{}
	var order []key
	at := func(k key) *core.OnTimeCell {
		if cells[k] == nil {
			cells[k] = &core.OnTimeCell{Importance: k.importance, Priority: levelOfRank(k.rank)}
			order = append(order, k)
		}
		return cells[k]
	}
	type row struct {
		key
		n [3]int
	}
	read := func(query string, args []any) ([]row, error) {
		return all(ctx, t, func(s scanner) (r row, err error) {
			return r, s.Scan(&r.importance, &r.rank, &r.n[0], &r.n[1], &r.n[2])
		}, query, args...)
	}
	open := f
	open.States = []core.FindingState{core.FindingOpen}
	from, args, err := t.findingRows(ctx, open, "f.machine, f.facet, f.due_at", " AND f.due_at > 0", "")
	if err != nil {
		return nil, err
	}
	now := []any{ms(t.now), ms(t.now.AddDate(0, 0, -30))}
	list, err := read("SELECT m.importance, "+rankOfFacet+", count(*), count(*) FILTER (WHERE f.due_at <= ?), count(*) FILTER (WHERE f.due_at <= ?) FROM "+from+" JOIN machines m ON m.seq = f.machine GROUP BY 1, 2 ORDER BY 2 DESC, 1", append(now, args...))
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		c := at(r.key)
		c.Open, c.Late, c.MonthLate = r.n[0], r.n[1], r.n[2]
	}
	closed := f
	closed.States, closed.ClosedSince = []core.FindingState{core.FindingResolved}, closedSince
	if from, args, err = t.findingRows(ctx, closed, "f.machine, f.facet, f.due_at, f.closed_at", " AND f.due_at > 0", ""); err != nil {
		return nil, err
	}
	if list, err = read("SELECT m.importance, "+rankOfFacet+", count(*) FILTER (WHERE f.closed_at <= f.due_at), count(*) FILTER (WHERE f.closed_at > f.due_at), 0 FROM "+from+" JOIN machines m ON m.seq = f.machine GROUP BY 1, 2 ORDER BY 2 DESC, 1", args); err != nil {
		return nil, err
	}
	for _, r := range list {
		c := at(r.key)
		c.Met, c.Missed = r.n[0], r.n[1]
	}
	out := make([]core.OnTimeCell, len(order))
	for i, k := range order {
		out[i] = *cells[k]
	}
	return out, nil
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

func (t *tx) InsertWall(ctx context.Context, w core.Wall, hash [32]byte) error {
	_, err := t.exec(ctx, "INSERT INTO walls (hash, "+wallColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", hash[:], w.ID, w.Name, w.Prefix, asJSON{w.Settings}, actor(w.CreatedBy), ms(w.CreatedAt), ms(w.ExpiresAt), ms(w.RevokedAt), ms(w.LastUsedAt), w.LastUsedFrom)
	return taken(err, "name", "There is a screen named %s already.", w.Name)
}

func (t *tx) RevokeWall(ctx context.Context, id string, when time.Time) error {
	return t.change(ctx, "screen", "UPDATE walls SET revoked_at = ? WHERE id = ?", ms(when), id)
}

func (t *tx) TouchWall(ctx context.Context, id, address string, when time.Time) error {
	return t.change(ctx, "screen", "UPDATE walls SET last_used_at = ?, last_used_from = ? WHERE id = ?", ms(when), address, id)
}
