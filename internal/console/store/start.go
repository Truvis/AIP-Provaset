package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"provaset/internal/console/core"
)

func (t *tx) OnTime(ctx context.Context, f core.FindingFilter, closedSince, closedBefore time.Time) (every, exposed []core.OnTimeCell, err error) {
	type key struct {
		importance core.Importance
		rank       int
	}
	type row struct {
		key
		exposed bool
		n       [4]int
	}
	// read adds rows to the cells of all findings and to those of the exposed
	// ones, in the order in which they come.
	cells := [2]map[key]*core.OnTimeCell{{}, {}}
	order := [2][]key{}
	read := func(set func(c *core.OnTimeCell, n [4]int), numbers, from string, args []any) error {
		list, err := all(ctx, t, func(s scanner) (r row, err error) {
			return r, s.Scan(&r.importance, &r.rank, &r.exposed, &r.n[0], &r.n[1], &r.n[2], &r.n[3])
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
	end := t.now // of the period, as far as it is over
	if !closedBefore.IsZero() && closedBefore.Before(end) {
		end = closedBefore.Add(-time.Millisecond)
	}
	if err := read(func(c *core.OnTimeCell, n [4]int) {
		c.Open, c.Late, c.MonthLate, c.Passed = c.Open+n[0], c.Late+n[1], c.MonthLate+n[2], c.Passed+n[3]
	}, "count(*), count(*) FILTER (WHERE f.due_at <= ?), count(*) FILTER (WHERE f.due_at <= ?), count(*) FILTER (WHERE f.due_at >= ? AND f.due_at <= ?)", from, append([]any{ms(t.now), ms(t.now.AddDate(0, 0, -30)), ms(closedSince), ms(end)}, args...)); err != nil {
		return nil, nil, err
	}
	closed := f
	closed.States, closed.ClosedSince, closed.ClosedBefore = []core.FindingState{core.FindingResolved}, closedSince, closedBefore
	if from, args, err = t.findingRows(ctx, closed, "f.machine, f.facet, f.due_at, f.closed_at", " AND f.due_at > 0 AND NOT "+ruledOutRow, ""); err != nil {
		return nil, nil, err
	}
	if err := read(func(c *core.OnTimeCell, n [4]int) { c.Met, c.Missed = c.Met+n[0], c.Missed+n[1] },
		"count(*) FILTER (WHERE f.closed_at <= f.due_at), count(*) FILTER (WHERE f.closed_at > f.due_at), 0, 0", from, args); err != nil {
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

// FirstDue goes over all findings of the flaws: the first five of them, in the order of
// a list, need not have the earliest date.
func (t *tx) FirstDue(ctx context.Context, f core.FindingFilter, detectionIDs []string) (map[string]time.Time, error) {
	f.DetectionID, f.Detections = "", notNil(detectionIDs)
	out := map[string]time.Time{}
	if len(detectionIDs) == 0 {
		return out, nil
	}
	from, args, err := t.findingRows(ctx, f, "f.detection, f.due_at", " AND f.due_at > 0", "")
	if err != nil {
		return nil, err
	}
	type first struct {
		id  string
		due time.Time
	}
	list, err := all(ctx, t, func(s scanner) (x first, err error) { return x, s.Scan(&x.id, at{&x.due}) },
		"SELECT d.id, min(f.due_at) FROM "+from+" JOIN detections d ON d.seq = f.detection GROUP BY d.id", args...)
	for _, x := range list {
		out[x.id] = x.due
	}
	return out, err
}

func (t *tx) TaskPlaces(ctx context.Context, taskIDs []string) ([]core.TaskPlace, error) {
	var c conds
	c.add("t.ended_at = 0")
	if taskIDs != nil {
		c.add("t.id IN (SELECT value FROM json_each(?))", asJSON{taskIDs})
	}
	return all(ctx, t, func(s scanner) (p core.TaskPlace, err error) { return p, s.Scan(&p.TaskID, &p.MachineID, &p.Left) },
		`SELECT t.id, m.id, CASE t.kind WHEN 'update' THEN EXISTS (SELECT 1 FROM open_by_machine_fix o WHERE o.machine = m.seq AND o.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND o.facet % 3 = 0)
			ELSE EXISTS (SELECT 1 FROM findings f WHERE f.machine = m.seq AND f.detection = t.detection AND f.state = 'open' AND f.facet % 3 = 0) END
		FROM tasks t JOIN task_machines tm ON tm.task = t.seq JOIN machines m ON m.seq = tm.machine AND m.removed_at = 0`+c.where()+` ORDER BY t.seq, m.seq`, c.args...)
}

// UsedAtEnd reads the periods in which a finding stayed as it was. One that a feed
// gave "exposed" counts too, as in core.FiguresBlock.
func (t *tx) UsedAtEnd(ctx context.Context, scope core.Scope, day core.Day) (n int, err error) {
	var c conds
	c.add("p.kev = 1 AND p.verdict = 'exposed' AND p.accepted = 0 AND p.end_day > ? AND p.start_day <= ?", dayNumber(day), dayNumber(day))
	scopeConds(&c, "p.machine", scope)
	return n, t.db.QueryRowContext(ctx, "SELECT count(DISTINCT p.machine) FROM finding_spans p INDEXED BY finding_spans_used"+c.where(), c.args...).Scan(&n)
}

func (t *tx) LateSince(ctx context.Context, scope core.Scope, from core.Day) (day core.Day, n int, ok bool, err error) {
	var first int64
	err = t.db.QueryRowContext(ctx, "SELECT day FROM late_days WHERE day >= ? AND day < ? ORDER BY day LIMIT 1", dayNumber(from), dayOf(ms(t.now))).Scan(&first)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	var c conds
	c.add("p.day = ?", first)
	scopeConds(&c, "p.machine", scope)
	return dayOfNumber(first), n, true, t.db.QueryRowContext(ctx, "SELECT coalesce(sum(p.n), 0) FROM late_machines p"+c.where(), c.args...).Scan(&n)
}

// lateKept is for how many days late_days answers. A figure looks 30 days back.
const lateKept = 100

func (t *tx) MeasureLate(ctx context.Context) error {
	today := dayOf(ms(t.now))
	if _, err := t.exec(ctx, "DELETE FROM late_days WHERE day = ? OR day < ?", today, today-lateKept); err != nil {
		return err
	}
	if _, err := t.exec(ctx, "INSERT INTO late_days (day, at) VALUES (?, ?)", today, ms(t.now)); err != nil {
		return err
	}
	_, err := t.exec(ctx, "INSERT INTO late_machines (day, machine, n) SELECT ?, f.machine, count(*) FROM findings f INDEXED BY findings_open_due WHERE f.state = 'open' AND f.due_at > 0 AND f.due_at <= ? AND f.accepted_until <= ? AND "+exposedFacet+" GROUP BY f.machine",
		today, ms(t.now), ms(t.now))
	return err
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
