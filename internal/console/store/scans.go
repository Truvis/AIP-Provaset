package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

const scanColumns = `s.id, s.kind, s.trigger, s.requested_by, s.schedule_id, s.state, s.strict, s.content_version, s.content_key_id, s.content_stale,
	s.counts_json, s.by_version, s.new_exposed, s.new_kev, s.scope_json, s.findings_opened, s.findings_closed, s.machines, s.machines_failed, s.machines_compared, s.machines_skipped, s.start_before, s.error, s.created_at, s.started_at, s.finished_at, s.ended_by,
	s.log_level, s.care, ` + scanCount + `, EXISTS (SELECT 1 FROM scan_reports r WHERE r.scan_id = s.id)`

func scanScan(row scanner) (core.Scan, error) {
	var s core.Scan
	return s, row.Scan(&s.ID, &s.Kind, &s.Trigger, fromJSON{&s.RequestedBy}, orEmpty{&s.ScheduleID}, &s.State, &s.Strict, &s.ContentVersion,
		&s.ContentKeyID, &s.ContentStale, fromJSON{&s.Counts}, &s.ByVersion, &s.NewExposed, &s.NewKEV, fromJSON{&s.Scope}, &s.Opened, &s.Closed, &s.Machines, &s.MachinesFailed, &s.MachinesCompared, &s.MachinesSkipped, at{&s.StartBefore}, &s.Error, at{&s.CreatedAt},
		at{&s.StartedAt}, at{&s.FinishedAt}, fromJSON{&s.EndedBy}, &s.LogLevel, &s.Care, fromJSON{&s.Things}, &s.HasReport)
}

// machineOfTarget is the machine of a target, NULL when it was deleted: its name stays in
// the scan, and nothing leads to it any more.
const machineOfTarget = `(SELECT m.id FROM machines m WHERE m.id = t.machine_id AND m.removed_at = 0)`

const targetColumns = `t.scan_id, t.position, t.turn, ` + machineOfTarget + `, t.machine_name, t.target, t.state, t.error, t.error_kind, t.access_level, t.facts_json,
	t.unknown_facts, t.unknown_json, t.lost_json, t.evaluated, t.failed, t.without_probe, t.evaluated_set, t.counts_json, t.by_version, t.new_json, t.opened, t.closed, t.os, t.before_json, t.version_state, t.containers_json, t.alert, t.started_at, t.finished_at,
	t.used_exposed, t.used_version, t.before_exposed, t.before_version, t.things_json`

func scanTarget(row scanner) (core.ScanTarget, error) {
	var t core.ScanTarget
	var used, before [2]*int
	err := row.Scan(&t.ScanID, &t.Position, &t.Turn, orEmpty{&t.Machine.ID}, &t.Machine.Name, &t.Target, &t.State, &t.Error,
		&t.ErrorKind, &t.Access, names{&t.Facts}, &t.UnknownFacts, names{&t.Unknown}, names{&t.Lost}, &t.Evaluated, &t.Failed, &t.WithoutProbe,
		orEmpty{&t.EvaluatedSet}, fromJSON{&t.Counts}, &t.ByVersion, fromJSON{&t.New}, &t.Opened, &t.Closed, &t.OS, fromJSON{&t.Before}, &t.VersionState, fromJSON{&t.Containers}, &t.Alert, at{&t.StartedAt}, at{&t.FinishedAt},
		&used[0], &used[1], &before[0], &before[1], fromJSON{&t.Things})
	t.Used, t.Was = measured(used), measured(before)
	return t, err
}

// measured are two numbers of a machine, nil when nobody has counted them.
func measured(n [2]*int) *core.ExposedCounts {
	if n[0] == nil || n[1] == nil {
		return nil
	}
	return &core.ExposedCounts{Exposed: *n[0], ByVersion: *n[1]}
}

func unmeasured(c *core.ExposedCounts) (exposed, byVersion any) {
	if c == nil {
		return nil, nil
	}
	return c.Exposed, c.ByVersion
}

func (t *tx) Scan(ctx context.Context, id string) (core.Scan, error) {
	s, err := scanScan(t.db.QueryRowContext(ctx, "SELECT "+scanColumns+" FROM scans s WHERE s.id = ?", id))
	return s, missing(err, "scan")
}

// originColumns are core.ScanOrigin of the scan es with its schedule sch.
const originColumns = "coalesce(es.trigger, ''), coalesce(es.requested_by, ''), coalesce(sch.name, '')"

func (t *tx) ScanOrigin(ctx context.Context, id string) (core.ScanOrigin, error) {
	var of core.ScanOrigin
	err := t.db.QueryRowContext(ctx, "SELECT "+originColumns+" FROM scans es LEFT JOIN schedules sch ON sch.id = es.schedule_id WHERE es.id = ?", id).Scan(&of.Trigger, fromJSON{&of.By}, &of.Schedule)
	return of, missing(err, "scan")
}

func (t *tx) Scans(ctx context.Context, f core.ScanFilter, page core.Page) (core.List[core.Scan], error) {
	return scanList(f).page(ctx, t, page)
}

func (t *tx) CountScans(ctx context.Context, f core.ScanFilter) (n int, err error) {
	c := scanList(f).where
	return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM scans s"+c.where(), c.args...).Scan(&n)
}

func (t *tx) ScanNeighbours(ctx context.Context, id string, f core.ScanFilter) (core.Neighbours, error) {
	return scanList(f).neighbours(ctx, t, "s.id", id)
}

// TargetsOfMachine reads the rows of one machine in some scans.
func (t *tx) TargetsOfMachine(ctx context.Context, machineID string, scanIDs []string) ([]core.ScanTarget, error) {
	return all(ctx, t, scanTarget, "SELECT "+targetColumns+" FROM scan_targets t WHERE t.machine_id = ? AND t.scan_id IN (SELECT value FROM json_each(?))", machineID, asJSON{notNil(scanIDs)})
}

// ChangesOfMachine reads what some scans changed on one machine, the oldest
// first. The findings of a machine have an index, and events one by finding.
func (t *tx) ChangesOfMachine(ctx context.Context, machineID string, scanIDs []string) ([]core.FindingChangeRow, error) {
	p := t.changeRows()
	return all(ctx, t, p.scan, "SELECT "+p.columns+" FROM "+p.from+` WHERE f.machine = (SELECT seq FROM machines WHERE id = ?)
		AND e.scan IN (SELECT seq FROM scans WHERE id IN (SELECT value FROM json_each(?))) ORDER BY e.at, e.seq`, machineID, asJSON{notNil(scanIDs)})
}

// scanList is the list of scans with a filter, the newest first.
func scanList(f core.ScanFilter) paged[core.Scan] {
	var c conds
	if f.Kind != "" {
		c.add("s.kind = ?", string(f.Kind))
	}
	if f.State != "" {
		c.add("s.state = ?", string(f.State))
	}
	if f.Trigger != "" {
		c.add("s.trigger = ?", string(f.Trigger))
	}
	if f.ScheduleID != "" {
		c.add("s.schedule_id = ?", f.ScheduleID)
	}
	if f.MachineID != "" {
		c.add("s.id IN (SELECT scan_id FROM scan_targets WHERE machine_id = ?)", f.MachineID)
	}
	if f.NotAll {
		// Every other way to end leaves machines out.
		states, args := "", []any(nil)
		if len(f.States) > 0 {
			states, args = "s.state IN (SELECT value FROM json_each(?)) OR ", []any{asJSON{f.States}}
		}
		c.add("("+states+"s.state IN ('completed_with_errors', 'failed', 'cancelled', 'interrupted') OR s.state = 'completed' AND s.machines_skipped > 0)", args...)
	} else {
		in(&c, "s.state", f.States)
	}
	if !f.Since.IsZero() {
		c.add("s.created_at >= ?", ms(f.Since))
	}
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`s.id IN (SELECT scan_id FROM scan_targets WHERE machine_name LIKE ? ESCAPE '\' OR target LIKE ? ESCAPE '\')`, like, like)
	}
	return paged[core.Scan]{
		columns: scanColumns, from: "scans s", where: c, name: "created", keys: []string{"s.created_at", "s.id"}, desc: true, scan: scanScan,
	}
}

func (t *tx) ScanTargets(ctx context.Context, scanID string, states []core.TargetState, page core.Page) (core.List[core.ScanTarget], error) {
	p := paged[core.ScanTarget]{
		columns: targetColumns, from: "scan_targets t", name: "position", keys: []string{"t.position"}, scan: scanTarget,
	}
	p.where.add("t.scan_id = ?", scanID)
	in(&p.where, "t.state", states)
	return p.page(ctx, t, page)
}

func (t *tx) ScanTimes(ctx context.Context, scanID string) (core.ScanTimes, error) {
	list, err := all(ctx, t, func(row scanner) (m core.SlowMachine, err error) {
		return m, row.Scan(orEmpty{&m.Machine.ID}, &m.Machine.Name, &m.Took, &m.State, &m.ErrorKind)
	}, `SELECT `+machineOfTarget+`, machine_name, finished_at - started_at, state, error_kind FROM scan_targets t
		WHERE scan_id = ? AND started_at > 0 AND finished_at >= started_at AND state IN ('completed', 'failed') ORDER BY 3 DESC, position`, scanID)
	out := core.ScanTimes{Machines: len(list), Slowest: []core.SlowMachine{}}
	if err != nil || len(list) == 0 {
		return out, err
	}
	out.Median, out.Longest, out.Slowest = list[len(list)/2].Took, list[0].Took, slices.Clone(list[:min(len(list), core.MaxSlowest)])
	return out, nil
}

func (t *tx) CountScanTargets(ctx context.Context, scanID string) (map[core.TargetState]int, error) {
	type count struct {
		state core.TargetState
		n     int
	}
	rows, err := all(ctx, t, func(row scanner) (c count, err error) { return c, row.Scan(&c.state, &c.n) },
		"SELECT state, count(*) FROM scan_targets WHERE scan_id = ? GROUP BY state", scanID)
	out := map[core.TargetState]int{}
	for _, c := range rows {
		out[c.state] = c.n
	}
	return out, err
}

func (t *tx) ScansToClose(ctx context.Context, limit int) ([]core.Scan, error) {
	return all(ctx, t, scanScan, "SELECT "+scanColumns+` FROM scans s WHERE s.closed = 0
		AND NOT EXISTS (SELECT 1 FROM scan_targets t WHERE t.scan_id = s.id AND t.state IN ('queued', 'running')) ORDER BY s.created_at, s.id LIMIT ?`, limit)
}

func (t *tx) CloseScan(ctx context.Context, scanID string) error {
	return t.change(ctx, "scan", "UPDATE scans SET closed = 1 WHERE id = ?", scanID)
}

func (t *tx) ScanReport(ctx context.Context, scanID string) ([]byte, error) {
	var packed []byte
	err := t.db.QueryRowContext(ctx, "SELECT report FROM scan_reports WHERE scan_id = ?", scanID).Scan(&packed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.NotFoundf("This scan has no report. It did not finish, or the report is past its retention time.")
	}
	return packed, err
}

func (t *tx) InsertScan(ctx context.Context, s core.Scan, targets []core.ScanTarget) error {
	if s.Kind == "" {
		s.Kind = core.KindScan
	}
	if _, err := t.exec(ctx, `INSERT INTO scans (id, kind, trigger, requested_by, schedule_id, state, strict, content_version, content_key_id, content_stale,
			counts_json, by_version, new_exposed, new_kev, scope_json, findings_opened, findings_closed, machines, machines_failed, machines_compared, machines_skipped, start_before, error, created_at, started_at, finished_at, log_level, care, things_counted)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
		s.ID, string(s.Kind), string(s.Trigger), actor(s.RequestedBy), null(s.ScheduleID), string(s.State), s.Strict, s.ContentVersion, s.ContentKeyID, s.ContentStale,
		asJSON{s.Counts}, s.ByVersion, s.NewExposed, s.NewKEV, asJSON{s.Scope}, s.Opened, s.Closed, len(targets), s.MachinesFailed, s.MachinesCompared, s.MachinesSkipped, ms(s.StartBefore), s.Error, ms(s.CreatedAt), ms(s.StartedAt), ms(s.FinishedAt), string(s.LogLevel), string(s.Care)); err != nil {
		return err
	}
	into := rows{insert: "INSERT INTO scan_targets (scan_id, position, turn, machine_id, machine_name, target, kind, " + targetValues + ")", width: 7 + targetValueCount}
	for i, x := range targets {
		into.add(append([]any{s.ID, i, x.Turn, null(x.Machine.ID), x.Machine.Name, x.Target, string(s.Kind)}, valuesOf(x)...)...)
	}
	err := t.insertRows(ctx, &into)
	if foreign(err) {
		return core.NotFoundf("A machine of the scan does not exist, or no longer.")
	}
	return err
}

// targetValues are the columns of a target that change while it runs.
const targetValues = `state, mark, error, error_kind, access_level, facts_json, unknown_facts, unknown_json, lost_json, evaluated, failed, without_probe, evaluated_set,
	counts_json, by_version, new_json, opened, closed, os, before_json, version_state, containers_json, alert, started_at, finished_at,
	used_exposed, used_version, before_exposed, before_version, things_json`
const targetValueCount = 30

func valuesOf(x core.ScanTarget) []any {
	var containers any = ""
	if x.Containers != nil {
		containers = asJSON{x.Containers}
	}
	var things any = ""
	if x.Things != nil {
		things = asJSON{x.Things}
	}
	used, usedByVersion := unmeasured(x.Used)
	was, wasByVersion := unmeasured(x.Was)
	return []any{string(x.State), string(x.Mark()), x.Error, string(x.ErrorKind), string(x.Access), asJSON{notNil(x.Facts)}, x.UnknownFacts, asJSON{notNil(x.Unknown)}, asJSON{notNil(x.Lost)},
		x.Evaluated, x.Failed, x.WithoutProbe, null(x.EvaluatedSet), asJSON{x.Counts}, x.ByVersion, asJSON{x.New}, x.Opened, x.Closed, x.OS, asJSON{x.Before}, string(x.VersionState), containers, string(x.Alert), ms(x.StartedAt), ms(x.FinishedAt), used, usedByVersion, was, wasByVersion, things}
}

func (t *tx) UpdateScan(ctx context.Context, s core.Scan) error {
	return t.change(ctx, "scan", `UPDATE scans SET state = ?, strict = ?, content_version = ?, content_key_id = ?, content_stale = ?, counts_json = ?,
			by_version = ?, new_exposed = ?, new_kev = ?, findings_opened = ?, findings_closed = ?, machines_failed = ?, machines_compared = ?, machines_skipped = ?, error = ?, started_at = ?, finished_at = ?, ended_by = ? WHERE id = ?`,
		string(s.State), s.Strict, s.ContentVersion, s.ContentKeyID, s.ContentStale, asJSON{s.Counts},
		s.ByVersion, s.NewExposed, s.NewKEV, s.Opened, s.Closed, s.MachinesFailed, s.MachinesCompared, s.MachinesSkipped, s.Error, ms(s.StartedAt), ms(s.FinishedAt), actor(s.EndedBy), s.ID)
}

func (t *tx) ClaimScanTarget(ctx context.Context, when time.Time) (core.ScanTarget, bool, error) {
	x, err := scanTarget(t.db.QueryRowContext(ctx, "SELECT "+targetColumns+` FROM scans s JOIN scan_targets t ON t.scan_id = s.id
		WHERE s.state IN ('queued', 'running') AND t.state = 'queued' AND (s.start_before = 0 OR s.start_before > ?)
			AND NOT EXISTS (SELECT 1 FROM scan_targets b WHERE b.machine_id = t.machine_id AND b.state = 'running')
		ORDER BY s.trigger = 'schedule', s.created_at, s.id, t.turn, t.position LIMIT 1`, ms(when)))
	if errors.Is(err, sql.ErrNoRows) {
		return x, false, nil
	}
	if err != nil {
		return x, false, err
	}
	x.State, x.StartedAt = core.TargetRunning, when
	if err := t.UpdateScanTarget(ctx, x); err != nil {
		return x, false, err
	}
	_, err = t.exec(ctx, "UPDATE machines SET last_try_at = ? WHERE id = (SELECT machine_id FROM scan_targets WHERE scan_id = ? AND position = ? AND kind = 'scan')", ms(when), x.ScanID, x.Position)
	return x, true, err
}

func (t *tx) CutOff(ctx context.Context) (map[string]time.Time, error) {
	type try struct {
		id string
		at time.Time
	}
	rows, err := all(ctx, t, func(row scanner) (x try, err error) { return x, row.Scan(&x.id, at{&x.at}) },
		"SELECT id, last_try_at FROM machines WHERE last_try_at > last_scan_at AND removed_at = 0")
	out := map[string]time.Time{}
	for _, x := range rows {
		out[x.id] = x.at
	}
	return out, err
}

func (t *tx) UpdateScanTarget(ctx context.Context, x core.ScanTarget) error {
	err := t.change(ctx, "machine in the scan", "UPDATE scan_targets SET ("+targetValues+") = ("+marks(targetValueCount)+") WHERE scan_id = ? AND position = ?",
		append(valuesOf(x), x.ScanID, x.Position)...)
	return taken(err, "", "The machine %s is in another scan right now.", x.Machine.Name)
}

func (t *tx) CancelQueuedTargets(ctx context.Context, scanID string, when time.Time) (int, error) {
	return t.exec(ctx, "UPDATE scan_targets SET state = 'cancelled', mark = 'n', finished_at = ? WHERE scan_id = ? AND state = 'queued'", ms(when), scanID)
}

func (t *tx) SkipLateTargets(ctx context.Context, now time.Time) (map[string]int, error) {
	type late struct {
		scan string
		n    int
	}
	rows, err := all(ctx, t, func(row scanner) (l late, err error) { return l, row.Scan(&l.scan, &l.n) }, `SELECT t.scan_id, count(*) FROM scans s JOIN scan_targets t ON t.scan_id = s.id
		WHERE s.state IN ('queued', 'running') AND s.start_before > 0 AND s.start_before <= ? AND t.state = 'queued' GROUP BY t.scan_id`, ms(now))
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, l := range rows {
		out[l.scan] = l.n
		if _, err := t.exec(ctx, "UPDATE scan_targets SET state = 'skipped', mark = 'n', error = 'The window of the schedule was over before this machine was started.', finished_at = ? WHERE scan_id = ? AND state = 'queued'",
			ms(now), l.scan); err != nil {
			return nil, err
		}
		if _, err := t.exec(ctx, "UPDATE scans SET machines_skipped = machines_skipped + ? WHERE id = ?", l.n, l.scan); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (t *tx) SaveDetectionSet(ctx context.Context, set core.DetectionSet) (string, error) {
	ids := slices.Sorted(maps.Keys(set))
	var b bytes.Buffer
	for _, id := range ids {
		b.WriteString(id + " " + set[id] + "\n")
	}
	sum := sha256.Sum256(b.Bytes())
	name := hex.EncodeToString(sum[:])
	var known bool
	if err := t.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM detection_sets WHERE sha256 = ?)", name).Scan(&known); err != nil || known {
		return name, err
	}
	packed, err := pack(b.Bytes())
	if err != nil {
		return "", err
	}
	_, err = t.exec(ctx, "INSERT INTO detection_sets (sha256, detections, contents) VALUES (?, ?, ?)", name, len(ids), packed)
	return name, err
}

func (t *tx) DetectionSet(ctx context.Context, name string) (core.DetectionSet, error) {
	var packed []byte
	if err := t.db.QueryRowContext(ctx, "SELECT contents FROM detection_sets WHERE sha256 = ?", name).Scan(&packed); err != nil {
		return nil, missing(err, "set of detections")
	}
	data, err := unpack(packed)
	if err != nil {
		return nil, err
	}
	out := core.DetectionSet{}
	for line := range strings.Lines(string(data)) {
		id, digest, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		out[id] = digest
	}
	return out, nil
}

func (t *tx) LastGoodScan(ctx context.Context, machineID string) (*core.GoodScan, error) {
	var g core.GoodScan
	var set string
	err := t.db.QueryRowContext(ctx, `SELECT s.id, t.finished_at, s.content_version, s.strict, t.unknown_json, t.evaluated_set
		FROM scan_targets t INDEXED BY scan_targets_good JOIN scans s ON s.id = t.scan_id
		WHERE t.machine_id = ? AND t.state = 'completed' AND t.kind = 'scan' ORDER BY t.finished_at DESC LIMIT 1`, machineID).
		Scan(&g.ScanID, at{&g.At}, &g.ContentVersion, &g.Strict, names{&g.Unknown}, orEmpty{&set})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if set != "" {
		if g.Evaluated, err = t.DetectionSet(ctx, set); err != nil {
			return nil, err
		}
	}
	g.Inventory, err = t.Inventory(ctx, machineID)
	return &g, err
}

func (t *tx) ScanMarks(ctx context.Context, scanID string) (string, error) {
	// One letter for each row, in the order of the primary key.
	var marks string
	err := t.db.QueryRowContext(ctx, "SELECT coalesce(group_concat(mark, ''), '') FROM (SELECT mark FROM scan_targets WHERE scan_id = ? ORDER BY position)", scanID).Scan(&marks)
	return marks, err
}

func (t *tx) InterruptScans(ctx context.Context, when time.Time) (int, error) {
	// What still ran in a scan that somebody cancelled was cancelled too. Left
	// alone, it would keep its machine out of every later scan.
	if _, err := t.exec(ctx, `UPDATE scan_targets SET state = 'cancelled', mark = 'n', finished_at = ?
		WHERE state IN ('queued', 'running') AND scan_id IN (SELECT id FROM scans WHERE state NOT IN ('queued', 'running'))`, ms(when)); err != nil {
		return 0, err
	}
	if _, err := t.exec(ctx, `UPDATE scan_targets SET state = 'interrupted', mark = 'n', finished_at = ?
		WHERE state IN ('queued', 'running') AND scan_id IN (SELECT id FROM scans WHERE state IN ('queued', 'running'))`, ms(when)); err != nil {
		return 0, err
	}
	return t.exec(ctx, "UPDATE scans SET state = 'interrupted', finished_at = ? WHERE state IN ('queued', 'running')", ms(when))
}

func (t *tx) SaveScanReport(ctx context.Context, scanID string, packed []byte) error {
	_, err := t.exec(ctx, "INSERT INTO scan_reports (scan_id, report) VALUES (?, ?) ON CONFLICT (scan_id) DO UPDATE SET report = excluded.report", scanID, packed)
	if foreign(err) {
		return core.NotFoundf("This scan does not exist, or no longer.")
	}
	return err
}

func (t *tx) DeleteScanReports(ctx context.Context, before time.Time) (int, error) {
	n, err := t.exec(ctx, "DELETE FROM scan_reports WHERE scan_id IN (SELECT id FROM scans WHERE finished_at > 0 AND finished_at < ?)", ms(before))
	if err != nil {
		return n, err
	}
	// The last good scan of a machine keeps its set, however old it is: the
	// next one compares with it.
	if _, err := t.exec(ctx, `UPDATE scan_targets SET evaluated_set = NULL WHERE evaluated_set IS NOT NULL AND finished_at < ?1
			AND EXISTS (SELECT 1 FROM scan_targets n INDEXED BY scan_targets_good
				WHERE n.machine_id = scan_targets.machine_id AND n.state = 'completed' AND n.kind = 'scan' AND n.finished_at > scan_targets.finished_at)`, ms(before)); err != nil {
		return n, err
	}
	_, err = t.exec(ctx, "DELETE FROM detection_sets WHERE sha256 NOT IN (SELECT evaluated_set FROM scan_targets WHERE evaluated_set IS NOT NULL)")
	return n, err
}

const scheduleColumns = `s.id, s.name,
	(SELECT json_group_array(json_object('id', id, 'name', name)) FROM (SELECT m.id, m.name FROM schedule_machines x JOIN machines m ON m.id = x.machine_id
		WHERE x.schedule_id = s.id ORDER BY m.name, m.id)),
	s.all_machines, s.tags_json, s.cadence_json, s.latest_json, s.strict, s.enabled, s.next_run_at, s.last_run_at, s.last_scan_id, s.skipped_at, s.skip_reason, s.created_by, s.created_at, s.changed_by, s.changed_at, s.care`

func scanSchedule(row scanner) (core.Schedule, error) {
	var s core.Schedule
	return s, row.Scan(&s.ID, &s.Name, fromJSON{&s.Machines}, &s.All, fromJSON{&s.Tags}, fromJSON{&s.Cadence}, fromJSON{&s.LatestStart}, &s.Strict, &s.Enabled,
		at{&s.NextRunAt}, at{&s.LastRunAt}, orEmpty{&s.LastScanID}, at{&s.SkippedAt}, &s.SkipReason, fromJSON{&s.CreatedBy}, at{&s.CreatedAt},
		fromJSON{&s.ChangedBy}, at{&s.ChangedAt}, &s.Care)
}

func (t *tx) Schedule(ctx context.Context, id string) (core.Schedule, error) {
	s, err := scanSchedule(t.db.QueryRowContext(ctx, "SELECT "+scheduleColumns+" FROM schedules s WHERE s.id = ?", id))
	return s, missing(err, "schedule")
}

func (t *tx) Schedules(ctx context.Context, page core.Page) (core.List[core.Schedule], error) {
	return paged[core.Schedule]{
		columns: scheduleColumns, from: "schedules s", name: "name", keys: []string{"s.name", "s.id"}, scan: scanSchedule,
	}.page(ctx, t, page)
}

func (t *tx) DueSchedules(ctx context.Context, now time.Time) ([]core.Schedule, error) {
	return all(ctx, t, scanSchedule, "SELECT "+scheduleColumns+" FROM schedules s WHERE s.enabled = 1 AND s.next_run_at > 0 AND s.next_run_at <= ? ORDER BY s.next_run_at, s.id", ms(now))
}

func (t *tx) ScheduleBusy(ctx context.Context, id string) (busy bool, err error) {
	err = t.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM scans WHERE schedule_id = ? AND state IN ('queued', 'running'))", id).Scan(&busy)
	return busy, err
}

func (t *tx) InsertSchedule(ctx context.Context, s core.Schedule) error {
	if _, err := t.exec(ctx, `INSERT INTO schedules (id, name, all_machines, tags_json, cadence_json, latest_json, strict, enabled, next_run_at, last_run_at, created_by, created_at, changed_by, changed_at, care)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.Name, s.All, asJSON{notNil(s.Tags)}, asJSON{s.Cadence}, latest(s), s.Strict, s.Enabled, ms(s.NextRunAt), ms(s.LastRunAt), actor(s.CreatedBy), ms(s.CreatedAt), actor(s.ChangedBy), ms(s.ChangedAt), string(s.Care)); err != nil {
		return taken(err, "name", "There is a schedule named %s already.", s.Name)
	}
	return t.setScheduleMachines(ctx, s)
}

func (t *tx) UpdateSchedule(ctx context.Context, s core.Schedule) error {
	if err := t.change(ctx, "schedule", "UPDATE schedules SET name = ?, all_machines = ?, tags_json = ?, cadence_json = ?, latest_json = ?, strict = ?, enabled = ?, next_run_at = ?, changed_by = ?, changed_at = ?, care = ? WHERE id = ?",
		s.Name, s.All, asJSON{notNil(s.Tags)}, asJSON{s.Cadence}, latest(s), s.Strict, s.Enabled, ms(s.NextRunAt), actor(s.ChangedBy), ms(s.ChangedAt), string(s.Care), s.ID); err != nil {
		return taken(err, "name", "There is a schedule named %s already.", s.Name)
	}
	if _, err := t.exec(ctx, "DELETE FROM schedule_machines WHERE schedule_id = ?", s.ID); err != nil {
		return err
	}
	return t.setScheduleMachines(ctx, s)
}

// latest stores no limit as "".
func latest(s core.Schedule) any {
	if s.LatestStart == nil {
		return ""
	}
	return asJSON{s.LatestStart}
}

func (t *tx) setScheduleMachines(ctx context.Context, s core.Schedule) error {
	for _, m := range s.Machines {
		if _, err := t.exec(ctx, "INSERT INTO schedule_machines (schedule_id, machine_id) VALUES (?, ?) ON CONFLICT DO NOTHING", s.ID, m.ID); err != nil {
			if foreign(err) {
				return core.NotFoundf("A machine of the schedule does not exist, or no longer.")
			}
			return err
		}
	}
	return nil
}

func (t *tx) SetScheduleRun(ctx context.Context, id string, ranAt, next time.Time, scanID string) error {
	return t.change(ctx, "schedule", "UPDATE schedules SET last_run_at = ?, next_run_at = ?, last_scan_id = coalesce(?, last_scan_id), skipped_at = 0, skip_reason = '' WHERE id = ?",
		ms(ranAt), ms(next), null(scanID), id)
}

func (t *tx) SkipScheduleRun(ctx context.Context, id string, when, next time.Time, reason string) error {
	return t.change(ctx, "schedule", "UPDATE schedules SET skipped_at = ?, next_run_at = ?, skip_reason = ? WHERE id = ?", ms(when), ms(next), reason, id)
}

func (t *tx) DeleteSchedule(ctx context.Context, id string) error {
	return t.change(ctx, "schedule", "DELETE FROM schedules WHERE id = ?", id)
}
