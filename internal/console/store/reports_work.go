package store

import (
	"context"
	"time"

	"provaset/internal/console/core"
)

// What the reports that count things to fix ask for and no page does.

// CameBack reads the spans and not the events: an index has the start of each one by machine
// and day, with whether it is a finding that came back. One that was ruled out or taken back
// before was never fixed.
func (t *tx) CameBack(ctx context.Context, from, to time.Time) ([]core.CameBack, error) {
	return all(ctx, t, func(row scanner) (x core.CameBack, err error) {
		var fix string
		err = row.Scan(&x.Machine.ID, &x.Machine.Name, &fix, &x.Detection, &x.Title, at{&x.At}, &x.Open)
		x.Fix, _ = core.FixFromStored(fix)
		return x, err
	}, `SELECT m.id, m.name, x.fix, d.id, d.title, s.start_at, f.state = 'open'
		FROM machines m CROSS JOIN finding_spans s INDEXED BY finding_spans_start ON s.machine = m.seq AND s.start_day BETWEEN ?1 / 86400000 AND ?2 / 86400000 AND s.begins > 0 AND s.begins % 2 = 0
		JOIN findings f ON f.seq = s.finding JOIN fixes x ON x.seq = f.fix JOIN detections d ON d.seq = f.detection
		WHERE m.removed_at = 0 AND s.start_at >= ?1 AND s.start_at < ?2
			AND (SELECT p.closing FROM finding_spans p INDEXED BY finding_spans_finding WHERE p.finding = s.finding AND p.start_at < s.start_at ORDER BY p.start_at DESC LIMIT 1) = 1`, ms(from), ms(to))
}

// ClosedDates asks the index with the day of the end for the time alone. Who has repaired nothing
// has kept no date.
func (t *tx) ClosedDates(ctx context.Context, f core.FindingFilter, since, before time.Time) ([]core.ClosedDates, error) {
	f.States, f.ClosedSince, f.ClosedBefore = []core.FindingState{core.FindingResolved}, since, before
	from, args, err := t.findingRows(ctx, f, "f.fix, f.facet, f.due_at, f.closed_at", " AND f.due_at > 0 AND NOT "+ruledOutRow, "")
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (x core.ClosedDates, err error) {
		var fix string
		var level int
		err = row.Scan(&fix, &level, &x.Attacked, &x.Met, &x.Missed)
		x.Fix, _ = core.FixFromStored(fix)
		x.Severity = levelOfRank(level)
		return x, err
	}, "SELECT (SELECT fix FROM fixes WHERE seq = f.fix), max("+rankOfFacet+"), max("+kevOfFacet+"), count(*) FILTER (WHERE f.closed_at <= f.due_at), count(*) FILTER (WHERE f.closed_at > f.due_at) FROM "+from+" GROUP BY f.fix", args...)
}
