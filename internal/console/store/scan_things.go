package store

import (
	"context"
	"strings"

	"provaset/internal/console/core"
)

// What scans have changed, counted in things to fix. A scan of one machine changes few of
// them, so a page reads the rows of a scan as they are.

// ruledOut is core.ScanThing.RuledOut for a row of scan_things.
const ruledOut = "(gone = 1 AND cause NOT IN ('', '" + string(core.CauseMachine) + "'))"

// scanCount are the numbers of core.ScanCount for a scan s, NULL when nobody has counted.
const scanCount = `CASE WHEN s.things_counted = 1 THEN json_object(
		'new', (SELECT count(DISTINCT thing) FROM scan_things x WHERE x.scan = s.seq AND x.gone = 0 AND x.waits = 0),
		'fixed', (SELECT count(DISTINCT thing) FROM scan_things x WHERE x.scan = s.seq AND x.gone = 1 AND x.waits = 0 AND NOT ` + ruledOut + `),
		'ruled_out', (SELECT count(DISTINCT thing) FROM scan_things x WHERE x.scan = s.seq AND x.gone = 1 AND x.waits = 0 AND ` + ruledOut + `)) ELSE '' END`

func (t *tx) SaveScanThings(ctx context.Context, scanID, machineID string, list []core.ScanThing) error {
	for _, x := range list {
		thing := core.StoredFix(x.Fix.Thing())
		if _, err := t.exec(ctx, "INSERT OR IGNORE INTO fixes (fix) VALUES (?)", thing); err != nil {
			return err
		}
		if _, err := t.exec(ctx, `INSERT INTO scan_things (scan, gone, thing, machine, kind, waits, detection, level, attacked, version, cause, unread)
			VALUES ((SELECT seq FROM scans WHERE id = ?), ?, (SELECT seq FROM fixes WHERE fix = ?), (SELECT seq FROM machines WHERE id = ?), ?, ?, (SELECT seq FROM detections WHERE id = ?), ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`, scanID, x.Gone, thing, machineID, string(x.Fix.Kind), x.Fix.Kind.Waits(), x.DetectionID, max(x.Severity.Rank(), 0), x.Attacked, x.Version, string(x.Cause), boolean(x.Unread)+2*boolean(x.UnreadRating)); err != nil {
			return err
		}
	}
	return nil
}

// ScanThings is core.GroupScanThings in SQL. The first scan of an estate has a row for each
// thing on each machine, which is too many to read for one page.
func (t *tx) ScanThings(ctx context.Context, scanID string) ([]core.ScanThingGroup, error) {
	// The level and the detection are in one number, so that the highest one has both.
	return all(ctx, t, func(row scanner) (g core.ScanThingGroup, err error) {
		var fix, kinds string
		var level int
		var names [][2]string
		if err = row.Scan(&g.Gone, &g.RuledOut, &fix, &kinds, &g.DetectionID, &g.Title, &g.Machines, &level, &g.Attacked, &g.Version, &g.Cause, &g.Unread, &g.UnreadRating, fromJSON{&names}); err != nil {
			return g, err
		}
		g.Fix, _ = core.FixFromStored(fix)
		var of []core.FixKind
		for k := range strings.SplitSeq(kinds, ",") {
			of = append(of, core.FixKind(k))
		}
		g.Fix.Kind, g.Severity = core.FirstKind(of...), levelOfRank(level)
		for _, x := range names {
			g.Names = append(g.Names, core.MachineRef{ID: x[0], Name: x[1]})
		}
		return g, nil
	}, `SELECT x.gone, x.ruled, f.fix, x.kinds, d.id, d.title, x.n, x.level, x.attacked, x.version, x.cause, x.unread, x.rating,
			(SELECT json_group_array(json_array(m.id, m.name)) FROM (SELECT machine FROM scan_things y WHERE y.scan = x.scan AND y.gone = x.gone AND y.waits = x.waits AND y.thing = x.thing AND `+ruledOut+` = x.ruled ORDER BY machine LIMIT ?) y JOIN machines m ON m.seq = y.machine)
		FROM (SELECT scan, gone, waits, thing, `+ruledOut+` AS ruled, group_concat(DISTINCT kind) AS kinds, max((level << 40) + detection) & 0xFFFFFFFFFF AS detection, count(*) AS n, max(level) AS level, max(attacked) AS attacked,
				CASE WHEN min(version) = max(version) THEN min(version) ELSE '' END AS version, CASE WHEN min(cause) = max(cause) THEN min(cause) ELSE '' END AS cause,
				max(unread & 1) AS unread, max(level) > coalesce(max(CASE WHEN unread < 2 THEN level END), -1) AS rating
			FROM scan_things WHERE scan = (SELECT seq FROM scans WHERE id = ?) GROUP BY scan, gone, waits, thing, ruled) x
		JOIN fixes f ON f.seq = x.thing JOIN detections d ON d.seq = x.detection ORDER BY x.gone, x.ruled, x.waits, x.thing`, core.MaxFixNames, scanID)
}
