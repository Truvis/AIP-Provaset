package store

import (
	"context"

	"provaset/internal/console/core"
)

// What scans have changed, counted in things to fix. A scan of one machine changes few of
// them, so a page reads the rows of a scan as they are.

// scanCount are the two numbers of core.ScanCount for a scan s, NULL when nobody has counted.
const scanCount = `CASE WHEN s.things_counted = 1 THEN json_object(
		'new', (SELECT count(DISTINCT thing) FROM scan_things x WHERE x.scan = s.seq AND x.gone = 0 AND x.waits = 0),
		'fixed', (SELECT count(DISTINCT thing) FROM scan_things x WHERE x.scan = s.seq AND x.gone = 1 AND x.waits = 0)) ELSE '' END`

func (t *tx) SaveScanThings(ctx context.Context, scanID, machineID string, list []core.ScanThing) error {
	for _, x := range list {
		thing := core.StoredFix(x.Fix.Thing())
		if _, err := t.exec(ctx, "INSERT OR IGNORE INTO fixes (fix) VALUES (?)", thing); err != nil {
			return err
		}
		if _, err := t.exec(ctx, `INSERT INTO scan_things (scan, gone, thing, machine, kind, waits, detection, level, attacked, version, cause)
			VALUES ((SELECT seq FROM scans WHERE id = ?), ?, (SELECT seq FROM fixes WHERE fix = ?), (SELECT seq FROM machines WHERE id = ?), ?, ?, (SELECT seq FROM detections WHERE id = ?), ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`, scanID, x.Gone, thing, machineID, string(x.Fix.Kind), x.Fix.Kind.Waits(), x.DetectionID, max(x.Severity.Rank(), 0), x.Attacked, x.Version, string(x.Cause)); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) ScanThings(ctx context.Context, scanID string) ([]core.ScanThing, error) {
	return all(ctx, t, func(row scanner) (x core.ScanThing, err error) {
		var fix string
		var kind core.FixKind
		var level int
		err = row.Scan(&x.Gone, &fix, &kind, &x.Machine.ID, &x.Machine.Name, &x.DetectionID, &x.Title, &level, &x.Attacked, &x.Version, &x.Cause)
		x.Fix, _ = core.FixFromStored(fix)
		x.Fix.Kind, x.Severity = kind, levelOfRank(level)
		return x, err
	}, `SELECT x.gone, f.fix, x.kind, m.id, m.name, d.id, d.title, x.level, x.attacked, x.version, x.cause
		FROM scan_things x JOIN fixes f ON f.seq = x.thing JOIN machines m ON m.seq = x.machine JOIN detections d ON d.seq = x.detection
		WHERE x.scan = (SELECT seq FROM scans WHERE id = ?) ORDER BY m.name, m.id, x.gone, x.thing`, scanID)
}
