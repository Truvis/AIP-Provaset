package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"provaset/internal/console/core"
)

const scanColumns = `s.id, s.trigger, s.requested_by, s.schedule_id, s.state, s.strict, s.content_version, s.content_key_id, s.content_stale,
	s.counts_json, s.machines, s.machines_failed, s.error, s.created_at, s.started_at, s.finished_at,
	EXISTS (SELECT 1 FROM scan_reports r WHERE r.scan_id = s.id)`

func scanScan(row scanner) (core.Scan, error) {
	var s core.Scan
	return s, row.Scan(&s.ID, &s.Trigger, fromJSON{&s.RequestedBy}, orEmpty{&s.ScheduleID}, &s.State, &s.Strict, &s.ContentVersion,
		&s.ContentKeyID, &s.ContentStale, fromJSON{&s.Counts}, &s.Machines, &s.MachinesFailed, &s.Error, at{&s.CreatedAt},
		at{&s.StartedAt}, at{&s.FinishedAt}, &s.HasReport)
}

const targetColumns = `t.scan_id, t.position, t.machine_id, t.machine_name, t.target, t.state, t.phase, t.error, t.unknown_facts,
	t.evaluated, t.not_evaluated, t.counts_json, t.started_at, t.finished_at`

func scanTarget(row scanner) (core.ScanTarget, error) {
	var t core.ScanTarget
	return t, row.Scan(&t.ScanID, &t.Position, orEmpty{&t.Machine.ID}, &t.Machine.Name, &t.Target, &t.State, &t.Phase, &t.Error,
		&t.UnknownFacts, &t.Evaluated, &t.NotEvaluated, fromJSON{&t.Counts}, at{&t.StartedAt}, at{&t.FinishedAt})
}

func (t *tx) Scan(ctx context.Context, id string) (core.Scan, error) {
	s, err := scanScan(t.db.QueryRowContext(ctx, "SELECT "+scanColumns+" FROM scans s WHERE s.id = ?", id))
	return s, missing(err, "scan")
}

func (t *tx) Scans(ctx context.Context, f core.ScanFilter, page core.Page) (core.List[core.Scan], error) {
	var c conds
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
	return paged[core.Scan]{
		columns: scanColumns, from: "scans s", where: c, name: "created", keys: []string{"s.created_at", "s.id"}, desc: true, scan: scanScan,
	}.page(ctx, t, page)
}

func (t *tx) ScanTargets(ctx context.Context, scanID string, states []core.TargetState, page core.Page) (core.List[core.ScanTarget], error) {
	p := paged[core.ScanTarget]{
		columns: targetColumns, from: "scan_targets t", name: "position", keys: []string{"t.position"}, scan: scanTarget,
	}
	p.where.add("t.scan_id = ?", scanID)
	in(&p.where, "t.state", states)
	return p.page(ctx, t, page)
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

func (t *tx) ScanReport(ctx context.Context, scanID string) ([]byte, error) {
	var packed []byte
	err := t.db.QueryRowContext(ctx, "SELECT report FROM scan_reports WHERE scan_id = ?", scanID).Scan(&packed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.NotFoundf("This scan has no report. It did not finish, or the report is past its retention time.")
	}
	if err != nil {
		return nil, err
	}
	return unpack(packed)
}

func (t *tx) InsertScan(ctx context.Context, s core.Scan, targets []core.ScanTarget) error {
	if _, err := t.exec(ctx, `INSERT INTO scans (id, trigger, requested_by, schedule_id, state, strict, content_version, content_key_id, content_stale,
			counts_json, machines, machines_failed, error, created_at, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, string(s.Trigger), actor(s.RequestedBy), null(s.ScheduleID), string(s.State), s.Strict, s.ContentVersion, s.ContentKeyID, s.ContentStale,
		asJSON{s.Counts}, len(targets), s.MachinesFailed, s.Error, ms(s.CreatedAt), ms(s.StartedAt), ms(s.FinishedAt)); err != nil {
		return err
	}
	for i, x := range targets {
		if _, err := t.exec(ctx, `INSERT INTO scan_targets (scan_id, position, machine_id, machine_name, target, state, phase, error, unknown_facts,
				evaluated, not_evaluated, counts_json, started_at, finished_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			s.ID, i, null(x.Machine.ID), x.Machine.Name, x.Target, string(x.State), x.Phase, x.Error, x.UnknownFacts,
			x.Evaluated, x.NotEvaluated, asJSON{x.Counts}, ms(x.StartedAt), ms(x.FinishedAt)); err != nil {
			if foreign(err) {
				return core.NotFoundf("The machine %s does not exist, or no longer.", x.Machine.Name)
			}
			return err
		}
	}
	return nil
}

func (t *tx) UpdateScan(ctx context.Context, s core.Scan) error {
	return t.change(ctx, "scan", `UPDATE scans SET state = ?, strict = ?, content_version = ?, content_key_id = ?, content_stale = ?, counts_json = ?,
			machines_failed = ?, error = ?, started_at = ?, finished_at = ? WHERE id = ?`,
		string(s.State), s.Strict, s.ContentVersion, s.ContentKeyID, s.ContentStale, asJSON{s.Counts},
		s.MachinesFailed, s.Error, ms(s.StartedAt), ms(s.FinishedAt), s.ID)
}

func (t *tx) ClaimScanTarget(ctx context.Context, when time.Time) (core.ScanTarget, bool, error) {
	x, err := scanTarget(t.db.QueryRowContext(ctx, "SELECT "+targetColumns+` FROM scans s JOIN scan_targets t ON t.scan_id = s.id
		WHERE s.state IN ('queued', 'running') AND t.state = 'queued'
			AND NOT EXISTS (SELECT 1 FROM scan_targets b WHERE b.machine_id = t.machine_id AND b.state = 'running')
		ORDER BY s.created_at, s.id, t.position LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return x, false, nil
	}
	if err != nil {
		return x, false, err
	}
	x.State, x.StartedAt = core.TargetRunning, when
	return x, true, t.UpdateScanTarget(ctx, x)
}

func (t *tx) UpdateScanTarget(ctx context.Context, x core.ScanTarget) error {
	err := t.change(ctx, "machine in the scan", `UPDATE scan_targets SET state = ?, phase = ?, error = ?, unknown_facts = ?, evaluated = ?, not_evaluated = ?,
			counts_json = ?, started_at = ?, finished_at = ? WHERE scan_id = ? AND position = ?`,
		string(x.State), x.Phase, x.Error, x.UnknownFacts, x.Evaluated, x.NotEvaluated,
		asJSON{x.Counts}, ms(x.StartedAt), ms(x.FinishedAt), x.ScanID, x.Position)
	return taken(err, "", "The machine %s is in another scan right now.", x.Machine.Name)
}

func (t *tx) CancelQueuedTargets(ctx context.Context, scanID string, when time.Time) (int, error) {
	return t.exec(ctx, "UPDATE scan_targets SET state = 'cancelled', phase = '', finished_at = ? WHERE scan_id = ? AND state = 'queued'", ms(when), scanID)
}

func (t *tx) InterruptScans(ctx context.Context, when time.Time) (int, error) {
	if _, err := t.exec(ctx, `UPDATE scan_targets SET state = 'interrupted', phase = '', finished_at = ?
		WHERE state IN ('queued', 'running') AND scan_id IN (SELECT id FROM scans WHERE state IN ('queued', 'running'))`, ms(when)); err != nil {
		return 0, err
	}
	return t.exec(ctx, "UPDATE scans SET state = 'interrupted', finished_at = ? WHERE state IN ('queued', 'running')", ms(when))
}

func (t *tx) SaveScanReport(ctx context.Context, scanID string, report []byte) error {
	packed, err := pack(report)
	if err != nil {
		return err
	}
	_, err = t.exec(ctx, "INSERT INTO scan_reports (scan_id, report) VALUES (?, ?) ON CONFLICT (scan_id) DO UPDATE SET report = excluded.report", scanID, packed)
	if foreign(err) {
		return core.NotFoundf("This scan does not exist, or no longer.")
	}
	return err
}

func (t *tx) DeleteScanReports(ctx context.Context, before time.Time) (int, error) {
	return t.exec(ctx, "DELETE FROM scan_reports WHERE scan_id IN (SELECT id FROM scans WHERE finished_at > 0 AND finished_at < ?)", ms(before))
}

const scheduleColumns = `s.id, s.name,
	(SELECT json_group_array(json_object('id', id, 'name', name)) FROM (SELECT m.id, m.name FROM schedule_machines x JOIN machines m ON m.id = x.machine_id
		WHERE x.schedule_id = s.id ORDER BY m.name, m.id)),
	s.tags_json, s.cadence_json, s.strict, s.enabled, s.next_run_at, s.last_run_at, s.last_scan_id, s.created_by, s.created_at`

func scanSchedule(row scanner) (core.Schedule, error) {
	var s core.Schedule
	return s, row.Scan(&s.ID, &s.Name, fromJSON{&s.Machines}, fromJSON{&s.Tags}, fromJSON{&s.Cadence}, &s.Strict, &s.Enabled,
		at{&s.NextRunAt}, at{&s.LastRunAt}, orEmpty{&s.LastScanID}, fromJSON{&s.CreatedBy}, at{&s.CreatedAt})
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
	if _, err := t.exec(ctx, `INSERT INTO schedules (id, name, tags_json, cadence_json, strict, enabled, next_run_at, last_run_at, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.Name, asJSON{notNil(s.Tags)}, asJSON{s.Cadence}, s.Strict, s.Enabled, ms(s.NextRunAt), ms(s.LastRunAt), actor(s.CreatedBy), ms(s.CreatedAt)); err != nil {
		return taken(err, "name", "There is a schedule named %s already.", s.Name)
	}
	return t.setScheduleMachines(ctx, s)
}

func (t *tx) UpdateSchedule(ctx context.Context, s core.Schedule) error {
	if err := t.change(ctx, "schedule", "UPDATE schedules SET name = ?, tags_json = ?, cadence_json = ?, strict = ?, enabled = ?, next_run_at = ? WHERE id = ?",
		s.Name, asJSON{notNil(s.Tags)}, asJSON{s.Cadence}, s.Strict, s.Enabled, ms(s.NextRunAt), s.ID); err != nil {
		return taken(err, "name", "There is a schedule named %s already.", s.Name)
	}
	if _, err := t.exec(ctx, "DELETE FROM schedule_machines WHERE schedule_id = ?", s.ID); err != nil {
		return err
	}
	return t.setScheduleMachines(ctx, s)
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
	return t.change(ctx, "schedule", "UPDATE schedules SET last_run_at = ?, next_run_at = ?, last_scan_id = coalesce(?, last_scan_id) WHERE id = ?",
		ms(ranAt), ms(next), null(scanID), id)
}

func (t *tx) DeleteSchedule(ctx context.Context, id string) error {
	return t.change(ctx, "schedule", "DELETE FROM schedules WHERE id = ?", id)
}
