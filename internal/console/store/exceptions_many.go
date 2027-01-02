package store

import (
	"context"
	"slices"
	"time"

	"provaset/internal/console/core"
)

// What the page of a vulnerability decides at once: the kernel of one machine has more than a
// thousand flaws, and each of its findings gets an exception of its own. The single ones of
// exceptions.go ask the database a dozen times for each. These write lists of rows, with the
// same result (TestManyExceptions).

// atOnce is how many findings are in memory at the same time.
const atOnce = 2000

// InsertExceptions makes an exception for one finding each. A finding that has one, or that
// is closed, is left alone. It returns how many it has made.
func (t *tx) InsertExceptions(ctx context.Context, xs []core.Exception) (int, error) {
	if len(xs) == 0 {
		return 0, nil
	}
	if _, err := t.EndExpiredExceptions(ctx, xs[0].CreatedAt, core.System("exceptions").Actor()); err != nil {
		return 0, err
	}
	n := 0
	for list := range slices.Chunk(xs, atOnce) {
		of, ids := map[string]core.Exception{}, make([]string, len(list))
		for i, x := range list {
			if x.Scope != core.ScopeFinding || x.CreatedAt.IsZero() {
				return n, core.Invalidf("scope", "Only exceptions for one finding can be made like this.")
			}
			of[x.FindingID], ids[i] = x, x.FindingID
		}
		fs, err := t.openOf(ctx, "f.exception_id IS NULL AND f.id IN (SELECT value FROM json_each(?))", asJSON{ids})
		if err != nil {
			return n, err
		}
		numbers, err := t.numbersOfFindings(ctx, ids)
		if err != nil {
			return n, err
		}
		var rows, covered jsonRows
		var changes []core.FindingChange
		for _, f := range fs {
			x := of[f.ID]
			if x.DetectionID = f.DetectionID; x.DetectionSHA256 == "" {
				x.DetectionSHA256 = f.DetectionSHA256
			}
			if x.MaxPriority, x.Exposed, x.Unread = f.Priority, f.Verdict.Actionable(), f.Unread; !x.Covers(f, nil) {
				continue
			}
			rows.add(x.ID, string(x.Kind), string(x.Scope), x.DetectionID, numbers[f.ID], "", x.Reason, string(x.Fault), x.TicketURL, actor(x.CreatedBy), ms(x.CreatedAt), ms(x.ExpiresAt), x.DetectionSHA256, x.Exposed, string(x.MaxPriority), x.Unread)
			covered.add(x.ID, numbers[f.ID], ms(x.CreatedAt))
			changes = append(changes, core.CoverFinding(f, x, x.CreatedBy, x.CreatedAt))
		}
		if len(changes) == 0 {
			continue
		}
		if err := t.insertJSON(ctx, "exceptions (id, kind, scope, detection_id, finding, tag, reason, fault, ticket_url, created_by, created_at, expires_at, detection_sha256, exposed, max_priority, unread)", 16, &rows, ""); err != nil {
			return n, taken(err, "", "The same exception is in force already.")
		}
		if err := t.insertJSON(ctx, "exception_findings (exception_id, finding, since)", 3, &covered, ""); err != nil {
			return n, err
		}
		if err := t.writeAll(ctx, changes, xs[0].CreatedBy); err != nil {
			return n, err
		}
		n += len(changes)
	}
	return n, nil
}

// VulnExceptions are those in force on the open findings of a thing.
func (t *tx) VulnExceptions(ctx context.Context, thing core.Fix) ([]string, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (id string, err error) { return id, row.Scan(&id) },
		"SELECT DISTINCT f.exception_id FROM findings f INDEXED BY findings_open_fix WHERE f.state = 'open' AND f.accepted_until > ? AND f.fix IN "+fixesIn(rows)+" ORDER BY 1", ms(t.now))
}

func (t *tx) numbersOfFindings(ctx context.Context, ids []string) (map[string]int64, error) {
	out := make(map[string]int64, len(ids))
	_, err := all(ctx, t, func(row scanner) (x struct{}, err error) {
		var id string
		var n int64
		err = row.Scan(&id, &n)
		out[id] = n
		return x, err
	}, "SELECT id, seq FROM findings WHERE id IN (SELECT value FROM json_each(?))", asJSON{ids})
	return out, err
}

// ExtendExceptions gives exceptions in force another end.
func (t *tx) ExtendExceptions(ctx context.Context, ids []string, e core.ExceptionExtension) error {
	for list := range slices.Chunk(ids, atOnce) {
		var ended, early bool
		if err := t.db.QueryRowContext(ctx, "SELECT count(*) < ?4 OR max(ended_at > 0 OR expires_at <= ?2), coalesce(max(expires_at >= ?3), 0) FROM exceptions WHERE id IN (SELECT value FROM json_each(?1))", asJSON{list}, ms(e.At), ms(e.To), len(list)).Scan(&ended, &early); err != nil {
			return err
		}
		switch {
		case ended:
			return core.Conflictf("This exception has ended. Make a new one.")
		case early:
			return core.Invalidf("expires_at", "The new end must be later than the current one.")
		}
		if _, err := t.exec(ctx, "INSERT INTO exception_extensions (exception_id, at, by_actor, reason, from_at, to_at) SELECT id, ?2, ?3, ?4, expires_at, ?5 FROM exceptions WHERE id IN (SELECT value FROM json_each(?1))",
			asJSON{list}, ms(e.At), actor(e.By), e.Reason, ms(e.To)); err != nil {
			return err
		}
		if _, err := t.exec(ctx, "UPDATE exceptions SET expires_at = ?2 WHERE id IN (SELECT value FROM json_each(?1))", asJSON{list}, ms(e.To)); err != nil {
			return err
		}
		fs, err := t.openOf(ctx, "f.exception_id IN (SELECT value FROM json_each(?))", asJSON{list})
		if err != nil {
			return err
		}
		changes := make([]core.FindingChange, len(fs))
		for i, f := range fs {
			before := f.Snapshot(e.At)
			f.AcceptedUntil = e.To
			changes[i] = core.FindingChange{Finding: f, Events: []core.FindingEvent{{FindingID: f.ID, At: e.At, Kind: core.EventAcceptanceExtended, Cause: core.CausePerson, By: e.By, Before: &before, After: f.Snapshot(e.At), Reason: e.Reason}}}
		}
		if err := t.writeAll(ctx, changes, e.By); err != nil {
			return err
		}
	}
	return nil
}

// EndExceptions ends those of some exceptions that have not ended. Their findings are open
// again, unless one with a wider scope covers them.
func (t *tx) EndExceptions(ctx context.Context, ids []string, reason core.EndReason, by core.Actor, when time.Time) error {
	for list := range slices.Chunk(ids, atOnce) {
		// They are marked as ended first: a finding that leaves them below finds them so.
		if _, err := t.exec(ctx, "UPDATE exceptions SET ended_at = ?2, ended_by = ?3, end_reason = ?4 WHERE ended_at = 0 AND id IN (SELECT value FROM json_each(?1))", asJSON{list}, ms(when), actor(by), string(reason)); err != nil {
			return err
		}
		fs, err := t.openOf(ctx, "f.exception_id IN (SELECT value FROM json_each(?))", asJSON{list})
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, "UPDATE exception_findings SET until = ?2, end_reason = ?3 WHERE until = 0 AND exception_id IN (SELECT value FROM json_each(?1))", asJSON{list}, ms(when), string(reason)); err != nil {
			return err
		}
		changes, free := make([]core.FindingChange, len(fs)), map[string][]core.Finding{}
		for i, f := range fs {
			c := core.LeaveException(f, reason, by, when)
			c.Left = nil // written above, for all at once
			changes[i], free[f.Machine.ID] = c, append(free[f.Machine.ID], c.Finding)
		}
		if err := t.writeAll(ctx, changes, by); err != nil {
			return err
		}
		for machine, list := range free {
			if err := t.coverFindings(ctx, machine, list, by, when); err != nil {
				return err
			}
		}
	}
	return nil
}
