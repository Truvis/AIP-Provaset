package store

import (
	"context"
	"slices"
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

func (t *tx) PackagesWithoutData(ctx context.Context) (core.PackageGaps, error) {
	out := core.PackageGaps{Packages: []core.PackageGap{}}
	const scanned = " FROM machines m WHERE m.enabled = 1 AND m.removed_at = 0"
	// A machine of the web has no list of packages, and one that no scan has read has
	// no answer at all.
	if err := t.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE coalesce(nullif(m.version_json, '') ->> 'not_checked_n', 0) > 0),
			count(*) FILTER (WHERE m.kind != 'web' AND m.version_state NOT IN ('full', 'partial')),
			count(*) FILTER (WHERE coalesce(nullif(m.version_json, '') ->> 'not_checked_n', 0) > ?)`+scanned, core.MaxNotChecked).Scan(&out.Machines, &out.NotAsked, &out.Cut); err != nil {
		return out, err
	}
	type gap struct {
		name, reason string
		m            core.MachineRef
	}
	list, err := all(ctx, t, func(row scanner) (g gap, err error) {
		return g, row.Scan(&g.name, &g.reason, &g.m.ID, &g.m.Name)
	}, `SELECT j.value ->> 'package' AS package, j.value ->> 'reason', m.id, m.name FROM machines m, json_each(coalesce(nullif(m.version_json, ''), '{}'), '$.not_checked') j
		WHERE m.enabled = 1 AND m.removed_at = 0 ORDER BY package, m.name, m.id`)
	if err != nil {
		return out, err
	}
	reasons := map[string]int{}
	for i, g := range list {
		if i == 0 || g.name != list[i-1].name {
			out.Packages, reasons = append(out.Packages, core.PackageGap{Package: g.name, First: []core.MachineRef{}}), map[string]int{}
		}
		x := &out.Packages[len(out.Packages)-1]
		if i == 0 || g.name != list[i-1].name || g.m.ID != list[i-1].m.ID { // two versions of it on one machine
			if x.Machines++; len(x.First) < 3 {
				x.First = append(x.First, g.m)
			}
		}
		if reasons[g.reason]++; x.Reason == "" || reasons[g.reason] > reasons[x.Reason] {
			x.Reason = g.reason
		}
	}
	slices.SortStableFunc(out.Packages, func(a, b core.PackageGap) int { return b.Machines - a.Machines })
	return out, nil
}

// kindsOfData says for each table what a person calls its rows. What is not here is
// core.DataRest. TestEveryTableHasAKind names a new one.
var kindsOfData = map[core.DataKind][]string{
	core.DataFindings: {"findings", "finding_events", "finding_results", "finding_shapes", "finding_spans", "snapshots", "span_days", "detections", "packages", "fixes", "closed_by_detection", "closed_by_machine", "closed_in_all",
		"open_by_detection", "open_by_fix", "open_by_machine", "open_by_machine_fix", "open_by_package", "open_fix_detections", "open_fix_versions", "open_use", "open_use_by_fix", "open_use_flaws", "late_days", "late_machines", "exceptions", "exception_extensions", "exception_findings",
		"tasks", "task_events", "task_machines", "comments", "requests", "watches", "inbox"},
	core.DataMachines: {"machines", "machine_contents", "machine_contents_changes", "machine_inventory", "machine_programs", "machine_tags", "installed", "installed_names", "fix_installed", "host_keys", "left_addresses", "credentials", "discoveries", "discovered_hosts", "discovery_left_out", "discovery_records"},
	core.DataScans:    {"scans", "scan_targets", "scan_reports", "schedules", "schedule_machines", "detection_times", "scan_things"},
	core.DataLogs:     {"run_logs", "run_problems", "run_detections", "log_everything"},
	core.DataFacts:    {"facts_documents"},
	core.DataReports:  {"reports", "report_files", "report_documents", "report_flaws", "report_logos", "report_plans", "report_templates", "report_basket", "brands"},
	core.DataAudit:    {"audit", "audit_purge"},
}

// DataBytes counts pages, those of the indexes of a table with it.
func (t *tx) DataBytes(ctx context.Context) (map[core.DataKind]int64, error) {
	kind := map[string]core.DataKind{}
	out := map[core.DataKind]int64{core.DataRest: 0}
	for k, tables := range kindsOfData {
		out[k] = 0
		for _, name := range tables {
			kind[name] = k
		}
	}
	type table struct {
		name  string
		bytes int64
	}
	list, err := all(ctx, t, func(row scanner) (x table, err error) { return x, row.Scan(&x.name, &x.bytes) },
		"SELECT coalesce(s.tbl_name, d.name), sum(d.pgsize) FROM dbstat d LEFT JOIN sqlite_schema s ON s.name = d.name WHERE d.aggregate = TRUE GROUP BY 1")
	for _, x := range list {
		k, ok := kind[x.name]
		if !ok {
			k = core.DataRest
		}
		out[k] += x.bytes
	}
	return out, err
}
