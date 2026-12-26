package store

import (
	"context"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What scans have measured beside their findings: see core/measured.go.

func targetConds(scanID string, f core.TargetFilter) (c conds) {
	c.add("t.scan_id = ?", scanID)
	in(&c, "t.state", f.States)
	if f.Part {
		c.add("t.state = 'completed' AND t.unknown_json != '[]' AND t.target NOT LIKE 'http%'")
	}
	if f.Used {
		c.add("t.used_exposed + t.used_version > 0")
	}
	if f.WasExposed {
		c.add("t.before_exposed > 0")
	}
	if f.Owner != "" {
		c.add("m.owner = ?", f.Owner)
	}
	if f.NoOwner {
		c.add("m.owner = ''")
	}
	if f.Tag != "" {
		c.add("m.seq IN (SELECT machine FROM machine_tags WHERE tag = ?)", f.Tag)
	}
	if f.Query != "" {
		c.add(`t.machine_name LIKE ? ESCAPE '\'`, contains(f.Query))
	}
	if f.Slower > 0 {
		c.add("t.started_at > 0 AND t.finished_at - t.started_at > ?", int64(f.Slower)*1000)
	}
	return c
}

const targetFrom = "scan_targets t LEFT JOIN machines m ON m.id = t.machine_id"

func (t *tx) TargetsOf(ctx context.Context, scanID string, f core.TargetFilter, page core.Page) (core.List[core.ScanTarget], error) {
	return paged[core.ScanTarget]{
		columns: targetColumns + ", m.owner", from: targetFrom, where: targetConds(scanID, f), name: "position", keys: []string{"t.position"},
		scan: func(row scanner) (core.ScanTarget, error) {
			owner := ""
			x, err := scanTarget(followed{row, []any{orEmpty{&owner}}})
			x.Owner = owner
			return x, err
		},
	}.page(ctx, t, page)
}

func (t *tx) CountTargets(ctx context.Context, scanID string, f core.TargetFilter) (n int, err error) {
	c := targetConds(scanID, f)
	return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM "+targetFrom+c.where(), c.args...).Scan(&n)
}

func (t *tx) ExposedOn(ctx context.Context, machineID string) (all, used core.ExposedCounts, err error) {
	err = t.db.QueryRowContext(ctx, "SELECT coalesce(sum(f.n) FILTER (WHERE "+exposedFacet+"), 0), coalesce(sum(f.n) FILTER (WHERE "+versionFacet+"), 0), coalesce(sum(f.n) FILTER (WHERE "+exposedFacet+" AND "+kevOfFacet+" = 1), 0), coalesce(sum(f.n) FILTER (WHERE "+
		versionFacet+" AND "+kevOfFacet+" = 1), 0) FROM open_by_machine f WHERE f.machine = (SELECT seq FROM machines WHERE id = ?)", machineID).Scan(&all.Exposed, &all.ByVersion, &used.Exposed, &used.ByVersion)
	return all, used, err
}

func (t *tx) SaveDetectionTimes(ctx context.Context, machineID, scanID string, took map[string]time.Duration) error {
	machine, err := t.number(ctx, "machines", machineID, "machine")
	if err != nil {
		return err
	}
	scan, err := t.scanNumber(ctx, scanID)
	if err != nil {
		return err
	}
	us := make(map[string]int64, len(took))
	for id, d := range took {
		us[id] = max(d.Microseconds(), 1) // it ran, so it took some time
	}
	_, err = t.exec(ctx, "INSERT INTO detection_times (machine, scan, times_json) VALUES (?, ?, ?) ON CONFLICT (machine) DO UPDATE SET scan = excluded.scan, times_json = excluded.times_json", machine, scan, asJSON{us})
	return err
}

// lastRuns are the detections that stopped with an error at the last scan of a machine,
// for the machines that the last scan has checked.
func (t *tx) lastRuns() string {
	return "machines m JOIN scans s ON s.seq = m.last_good_scan JOIN run_logs r ON r.scan_id = s.id AND r.machine_id = m.id JOIN run_detections p ON p.run = r.seq AND p.state = 2 WHERE " + t.checkedNow()
}

// checkedNow selects the machines whose last scan has checked them.
func (t *tx) checkedNow() string {
	return "m.enabled = 1 AND m.removed_at = 0 AND NOT (" + t.notChecked() + ")"
}

func (t *tx) FailedDetections(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	_, err := all(ctx, t, func(row scanner) (struct{}, error) {
		var id string
		var n int
		err := row.Scan(&id, &n)
		out[id] = n
		return struct{}{}, err
	}, "SELECT p.detection, count(DISTINCT m.seq) FROM "+t.lastRuns()+" AND p.detection != '' GROUP BY p.detection")
	return out, err
}

func (t *tx) RunsOf(ctx context.Context, detectionID string) (core.DetectionRuns, error) {
	out := core.DetectionRuns{Changed: []core.ChangedAnswer{}, Took: map[string]int64{}}
	if err := t.db.QueryRowContext(ctx, "SELECT count(DISTINCT m.seq) FROM "+t.lastRuns()+" AND p.detection = ?", detectionID).Scan(&out.Failed); err != nil {
		return out, err
	}
	// Machines that are alike share the set of detections that ran on them, so there
	// are few sets, and each is opened once.
	type ran struct {
		set string
		n   int
	}
	sets, err := all(ctx, t, func(row scanner) (x ran, err error) { return x, row.Scan(&x.set, &x.n) },
		`SELECT x.evaluated_set, count(*) FROM machines m JOIN scans s ON s.seq = m.last_good_scan JOIN scan_targets x ON x.scan_id = s.id AND x.machine_id = m.id
			WHERE `+t.checkedNow()+` AND x.evaluated_set IS NOT NULL GROUP BY x.evaluated_set`)
	if err != nil {
		return out, err
	}
	for _, x := range sets {
		set, err := t.DetectionSet(ctx, x.set)
		if err != nil {
			return out, err
		}
		if _, has := set[detectionID]; has {
			out.Machines += x.n
		}
	}
	// Where the last good scan has said something else than the one before. A finding
	// that only has another version keeps its answer.
	changed, err := all(ctx, t, func(row scanner) (x core.ChangedAnswer, err error) {
		var kind core.EventKind
		var was, is string
		if err := row.Scan(&x.Machine.ID, &x.Machine.Name, &x.FindingID, &x.ScanID, at{&x.At}, &kind, orEmpty{&was}, &is); err != nil {
			return x, err
		}
		switch {
		case kind == core.EventOpened || kind == core.EventReopened:
			x.Change = core.AnswerNew
		case kind != core.EventChanged:
			x.Change = core.AnswerGone
		case was != is:
			x.Change = core.AnswerAnother
		}
		return x, nil
	}, `SELECT m.id, m.name, f.id, s.id, e.at, e.kind, json_extract(b.snapshot, '$.verdict'), json_extract(a.snapshot, '$.verdict')
		FROM (SELECT seq FROM findings INDEXED BY findings_open_detection WHERE state = 'open' AND detection = (SELECT seq FROM detections WHERE id = ?1)
			UNION ALL SELECT seq FROM findings INDEXED BY findings_closed_detection WHERE state IN ('resolved', 'retired') AND detection = (SELECT seq FROM detections WHERE id = ?1)) q
		JOIN findings f ON f.seq = q.seq JOIN machines m ON m.seq = f.machine JOIN finding_events e ON e.finding = f.seq AND e.scan = m.last_good_scan JOIN scans s ON s.seq = e.scan
		LEFT JOIN snapshots b ON b.seq = e.before JOIN snapshots a ON a.seq = e.after
		WHERE `+t.checkedNow()+` AND e.kind IN ('opened', 'reopened', 'resolved', 'retired', 'changed') ORDER BY e.at DESC, e.seq DESC`, detectionID)
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for _, x := range changed {
		if x.Change == "" || seen[x.Machine.ID] {
			continue
		}
		seen[x.Machine.ID] = true
		switch x.Change {
		case core.AnswerNew:
			out.New++
		case core.AnswerGone:
			out.Gone++
		default:
			out.Another++
		}
		if len(out.Changed) < core.MaxChangedAnswers {
			out.Changed = append(out.Changed, x)
		}
	}
	took := map[string]int64{}
	_, err = all(ctx, t, func(row scanner) (struct{}, error) {
		var id string
		var us int64
		err := row.Scan(&id, &us)
		took[id] = us
		return struct{}{}, err
	}, "SELECT m.id, d.times_json ->> ? AS us FROM detection_times d JOIN machines m ON m.seq = d.machine WHERE "+t.checkedNow()+" AND d.scan = m.last_good_scan AND us IS NOT NULL", `$."`+strings.ReplaceAll(detectionID, `"`, "")+`"`)
	out.SetTimes(took)
	return out, err
}
