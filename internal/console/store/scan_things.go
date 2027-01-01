package store

import (
	"context"
	"fmt"
	"strings"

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

// ScanThings is core.GroupScanThings in SQL. The first scan of an estate has a row for each
// thing on each machine, which is too many to read for one page.
func (t *tx) ScanThings(ctx context.Context, scanID string) ([]core.ScanThingGroup, error) {
	type place struct {
		gone, waits bool
		thing       int64
	}
	at := map[place]int{}
	// The level and the detection are in one number, so that the highest one has both.
	out, err := all(ctx, t, func(row scanner) (g core.ScanThingGroup, err error) {
		var p place
		var fix, kinds string
		var level int
		err = row.Scan(&p.gone, &p.waits, &p.thing, &fix, &kinds, &g.DetectionID, &g.Title, &g.Machines, &level, &g.Attacked, &g.Version, &g.Cause)
		at[p] = len(at)
		g.Fix, _ = core.FixFromStored(fix)
		for i, k := range strings.Split(kinds, ",") {
			if i == 0 {
				g.Fix.Kind = core.FixKind(k)
			}
			g.Fix.Kind = core.FirstKind(g.Fix.Kind, core.FixKind(k))
		}
		g.Gone, g.Severity = p.gone, levelOfRank(level)
		return g, err
	}, `SELECT x.gone, x.waits, x.thing, f.fix, x.kinds, d.id, d.title, x.n, x.level, x.attacked, x.version, x.cause FROM (
			SELECT gone, waits, thing, group_concat(DISTINCT kind) AS kinds, max((level << 40) + detection) & 0xFFFFFFFFFF AS detection, count(*) AS n, max(level) AS level, max(attacked) AS attacked,
				CASE WHEN min(version) = max(version) THEN min(version) ELSE '' END AS version, CASE WHEN min(cause) = max(cause) THEN min(cause) ELSE '' END AS cause
			FROM scan_things WHERE scan = (SELECT seq FROM scans WHERE id = ?) GROUP BY gone, waits, thing) x
		JOIN fixes f ON f.seq = x.thing JOIN detections d ON d.seq = x.detection ORDER BY x.gone, x.waits, x.thing`, scanID)
	if err != nil || len(out) == 0 {
		return out, err
	}
	_, err = all(ctx, t, func(row scanner) (x struct{}, err error) {
		var p place
		var m core.MachineRef
		if err = row.Scan(&p.gone, &p.waits, &p.thing, &m.ID, &m.Name); err == nil {
			g := &out[at[p]]
			g.Names = append(g.Names, m)
		}
		return x, err
	}, fmt.Sprintf(`SELECT x.gone, x.waits, x.thing, m.id, m.name FROM (
			SELECT gone, waits, thing, machine, row_number() OVER (PARTITION BY gone, thing, waits ORDER BY machine) AS place FROM scan_things WHERE scan = (SELECT seq FROM scans WHERE id = ?)) x
		JOIN machines m ON m.seq = x.machine WHERE x.place <= %d ORDER BY m.name, m.id`, core.MaxFixNames), scanID)
	return out, err
}
