package store

import (
	"context"
	"fmt"
	"time"

	"provaset/internal/console/core"
)

// What the reports that count things to fix ask for and no page does.

// CameBack reads the spans and not the events: an index has the start of each one by machine
// and day, with whether it is a finding that came back.
func (t *tx) CameBack(ctx context.Context, from, to time.Time) ([]core.CameBack, error) {
	return all(ctx, t, func(row scanner) (x core.CameBack, err error) {
		var fix string
		err = row.Scan(&x.Machine.ID, &x.Machine.Name, &fix, &x.Detection, &x.Title, at{&x.At}, &x.Open)
		x.Fix, _ = core.FixFromStored(fix)
		return x, err
	}, `SELECT m.id, m.name, x.fix, d.id, d.title, s.start_at, f.state = 'open'
		FROM machines m CROSS JOIN finding_spans s INDEXED BY finding_spans_start ON s.machine = m.seq AND s.start_day BETWEEN ?1 / 86400000 AND ?2 / 86400000 AND s.begins > 0 AND s.begins % 2 = 0
		JOIN findings f ON f.seq = s.finding JOIN fixes x ON x.seq = f.fix JOIN detections d ON d.seq = f.detection
		WHERE m.removed_at = 0 AND s.start_at >= ?1 AND s.start_at < ?2`, ms(from), ms(to))
}

// KeptDates asks the indexes with the due date and with the day of the end for the time alone,
// where OnTime reads every open finding.
func (t *tx) KeptDates(ctx context.Context, f core.FindingFilter, since, before time.Time) (met, missed, passed int, err error) {
	end := t.now // of the time, as far as it is over
	if !before.IsZero() && before.Before(end) {
		end = before.Add(-time.Millisecond)
	}
	open := f
	open.States = []core.FindingState{core.FindingOpen}
	from, args, err := t.findingRows(ctx, open, "f.machine", fmt.Sprintf(" AND f.due_at > 0 AND f.due_at >= %d AND f.due_at <= %d", ms(since), ms(end)), "findings_open_due")
	if err != nil {
		return 0, 0, 0, err
	}
	if err := t.db.QueryRowContext(ctx, "SELECT count(*) FROM "+from+" JOIN machines m ON m.seq = f.machine", args...).Scan(&passed); err != nil {
		return 0, 0, 0, err
	}
	closed := f
	closed.States, closed.ClosedSince, closed.ClosedBefore = []core.FindingState{core.FindingResolved}, since, before
	if from, args, err = t.findingRows(ctx, closed, "f.machine, f.due_at, f.closed_at", " AND f.due_at > 0", ""); err != nil {
		return 0, 0, 0, err
	}
	err = t.db.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE f.closed_at <= f.due_at), count(*) FILTER (WHERE f.closed_at > f.due_at) FROM "+from+" JOIN machines m ON m.seq = f.machine", args...).Scan(&met, &missed)
	return met, missed, passed, err
}
