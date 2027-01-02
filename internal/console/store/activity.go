package store

import (
	"context"
	"strconv"
	"strings"

	"provaset/internal/console/core"
)

// maxActivityRows bounds the rows of one kind that the time line reads. A
// period of three months with a scan every hour stays far below it.
const maxActivityRows = 50_000

// noNews is scan_targets.new_json of a machine on which a scan found nothing
// new. The index scan_targets_news leaves these rows out.
const noNews = `{"exposed":0,"known_exploited":0}`

func (t *tx) ActivityRows(ctx context.Context, q core.ActivityQuery) (core.ActivityRows, error) {
	var out core.ActivityRows
	from, to := ms(q.From), ms(q.To)
	var err error
	only, machines := "", []any{}
	if q.Machines != nil {
		only, machines = " AND s.id IN (SELECT scan_id FROM scan_targets WHERE machine_id IN (SELECT value FROM json_each(?)))", append(machines, asJSON{q.Machines})
	}
	within := func(more ...any) []any { return append([]any{from, to}, more...) }

	// The kind of a scan is that of its first machine.
	if out.Scans, err = all(ctx, t, func(row scanner) (r core.ActivityScanRow, err error) {
		r.Scan, err = scanScan(followed{row, []any{orEmpty{&r.Schedule}, &r.Kind}})
		return r, err
	}, `SELECT `+scanColumns+`, (SELECT name FROM schedules WHERE id = s.schedule_id), CASE WHEN s.kind = 'access' THEN 'access' ELSE coalesce((SELECT CASE WHEN t.target LIKE 'http%' THEN 'web' WHEN t.target LIKE 'rootfs:%' THEN 'offline' ELSE 'ssh' END
				FROM scan_targets t WHERE t.scan_id = s.id ORDER BY t.position LIMIT 1), 'ssh') END
			FROM scans s INDEXED BY scans_finished WHERE s.finished_at > 0 AND s.finished_at >= ? AND s.finished_at < ?`+only+` ORDER BY s.finished_at DESC LIMIT `+limit(maxActivityRows), within(machines...)...); err != nil {
		return out, err
	}

	// Machines of a scan that are worth a message, and what was new on them.
	type news struct {
		alert core.ActivityAlertRow
		found core.NewFindings
	}
	var list []news
	if q.Wants(core.ActivityAccess, core.ActivityFinding) {
		list, err = all(ctx, t, func(row scanner) (n news, err error) {
			a := &n.alert
			return n, row.Scan(&a.ScanID, at{&a.At}, orEmpty{&a.Machine.ID}, &a.Machine.Name, &a.Alert, names{&a.Lost}, &a.ErrorKind, fromJSON{&n.found})
		}, `SELECT t.scan_id, t.finished_at, t.machine_id, t.machine_name, t.alert, t.lost_json, t.error_kind, t.new_json FROM scan_targets t INDEXED BY scan_targets_news
		WHERE (t.alert != '' OR t.new_json != '`+noNews+`') AND t.finished_at > 0 AND t.finished_at >= ? AND t.finished_at < ? ORDER BY t.finished_at DESC, t.machine_name LIMIT `+limit(maxActivityRows), within()...)
		if err != nil {
			return out, err
		}
	}
	fresh := map[string]bool{} // the detections of new findings, to find their packages
	for _, n := range list {
		if n.alert.Alert != "" {
			out.Alerts = append(out.Alerts, n.alert)
		}
		for _, id := range n.found.ExposedIn {
			if !q.Wants(core.ActivityFinding) {
				break
			}
			fresh[id] = true
			out.Found = append(out.Found, core.ActivityFoundRow{ScanID: n.alert.ScanID, At: n.alert.At, Kind: core.EventOpened, DetectionID: id, Machine: n.alert.Machine, Exposed: true})
		}
	}
	if out.Found, err = t.withPackages(ctx, out.Found, fresh); err != nil {
		return out, err
	}

	// What came back, was not repaired, or is used by attackers now. The kinds
	// stand there once more by themselves: the index has them, and a finding of
	// each of the 80,000 other events is then not looked up.
	if q.Wants(core.ActivityFinding) {
		events, err := all(ctx, t, func(row scanner) (r core.ActivityFoundRow, err error) {
			var fix string
			var shown facet
			err = row.Scan(&r.ScanID, at{&r.At}, &r.Kind, &r.DetectionID, &r.Machine.ID, &r.Machine.Name, &fix, &shown)
			f, _ := core.FixFromStored(fix)
			r.Package, r.Exposed = f.Package, shown >= 360
			return r, err
		}, `SELECT s.id, e.at, e.kind, d.id, m.id, m.name, x.fix, f.facet FROM scans s INDEXED BY scans_finished JOIN finding_events e INDEXED BY finding_events_scan ON e.scan = s.seq
			JOIN findings f ON f.seq = e.finding JOIN detections d ON d.seq = f.detection JOIN machines m ON m.seq = f.machine JOIN fixes x ON x.seq = f.fix
		WHERE s.finished_at > 0 AND s.finished_at >= ?1 AND s.finished_at < ?2 AND m.removed_at = 0 AND e.kind IN ('reopened', 'not_fixed', 'changed') AND (e.kind = 'reopened' AND f.facet >= 288 OR e.kind = 'not_fixed'
			OR s.new_kev > 0 AND e.kind = 'changed' AND EXISTS (SELECT 1 FROM snapshots a, snapshots b WHERE a.seq = e.before AND b.seq = e.after AND a.snapshot ->> 'kev' = 0 AND b.snapshot ->> 'kev' = 1))
		ORDER BY e.seq DESC LIMIT `+limit(maxActivityRows), from, to)
		if err != nil {
			return out, err
		}
		out.Found = append(out.Found, events...)
	}

	if !q.Wants(core.ActivityPerson) {
		return t.activityOfConsole(ctx, q, out, within())
	}
	if out.Changes, err = all(ctx, t, func(row scanner) (r core.ActivityChangeRow, err error) {
		var work workPair
		var fix string
		err = row.Scan(at{&r.At}, fromJSON{&r.By}, &r.Kind, &r.Reason, fromJSON{&work}, &r.FindingID, &r.DetectionID, &r.Machine.ID, &r.Machine.Name, at{&r.Until}, &fix)
		r.Before, r.After = work.Before, work.After
		r.Fix, _ = core.FixFromStored(fix)
		return r, err
	}, `SELECT e.at, e.by_actor, e.kind, e.reason, e.work_json, f.id, d.id, m.id, m.name, f.accepted_until, coalesce((SELECT fix FROM fixes WHERE seq = f.fix), '') FROM finding_events e INDEXED BY finding_events_person JOIN findings f ON f.seq = e.finding JOIN detections d ON d.seq = f.detection
			JOIN machines m ON m.seq = f.machine
		WHERE e.scan IS NULL AND e.at >= ? AND e.at < ? AND e.kind != 'machine_removed' AND NOT (e.kind = 'work' AND e.reason = '`+core.ReasonTask+`') ORDER BY e.at DESC, e.seq DESC LIMIT `+limit(maxActivityRows), within()...); err != nil {
		return out, err
	}
	if out.Tasks, err = all(ctx, t, func(row scanner) (r core.ActivityTaskRow, err error) {
		r.Event, err = scanTaskEvent(followed{row, []any{&r.Title}})
		return r, err
	}, `SELECT t.id, e.at, e.kind, e.by_actor, s.id, e.was, e.now, m.id, m.name, e.n, e.reason, t.title FROM task_events e INDEXED BY task_events_at JOIN tasks t ON t.seq = e.task LEFT JOIN scans s ON s.seq = e.scan LEFT JOIN machines m ON m.seq = e.machine
		WHERE e.at >= ? AND e.at < ? AND e.kind NOT IN ('proved', 'joined', 'back', 'ticket') ORDER BY e.at DESC, e.seq DESC LIMIT `+limit(maxActivityRows), within()...); err != nil {
		return out, err
	}
	if out.Comments, err = all(ctx, t, scanComment, "SELECT "+commentColumns+" FROM comments c INDEXED BY comments_at WHERE c.at >= ? AND c.at < ? AND c.removed_at = 0 ORDER BY c.at DESC LIMIT "+limit(maxActivityRows), within()...); err != nil {
		return out, err
	}
	if out.Requests, err = all(ctx, t, scanRequest, "SELECT "+requestColumns+" FROM "+requestFrom+" WHERE q.at >= ? AND q.at < ? ORDER BY q.at DESC LIMIT "+limit(maxActivityRows), within()...); err != nil {
		return out, err
	}
	return t.activityOfConsole(ctx, q, out, within())
}

// activityOfConsole adds the rows that are few and that no person has made in
// the work with findings.
func (t *tx) activityOfConsole(ctx context.Context, q core.ActivityQuery, out core.ActivityRows, period []any) (_ core.ActivityRows, err error) {
	if !q.Wants(core.ActivityAttackers) {
	} else if out.Attacks, err = t.attackRows(ctx, period); err != nil {
		return out, err
	}
	if out.Audit, err = t.toldEntries(ctx, q); err != nil || q.Machines != nil {
		return out, err // the rest is about no machine
	}
	if out.Content, err = all(ctx, t, scanVersion, "SELECT "+versionColumns+" FROM content_versions WHERE activated_at >= ? AND activated_at < ? ORDER BY activated_at DESC", period...); err != nil {
		return out, err
	}
	if out.Reports, err = all(ctx, t, scanReport, "SELECT "+reportColumns+" FROM reports r INDEXED BY reports_finished WHERE r.finished_at > 0 AND r.finished_at >= ? AND r.finished_at < ? ORDER BY r.finished_at DESC LIMIT "+limit(maxActivityRows), period...); err != nil {
		return out, err
	}
	if q.Discoveries {
		out.Discoveries, err = all(ctx, t, scanDiscovery, "SELECT "+discoveryColumns+" FROM discoveries INDEXED BY discoveries_finished WHERE finished_at > 0 AND finished_at >= ? AND finished_at < ? ORDER BY finished_at DESC LIMIT "+limit(maxActivityRows), period...)
	}
	return out, err
}

// attackRows are the changes of what is known about attacks, with the machines
// that have the flaws now.
func (t *tx) attackRows(ctx context.Context, period []any) ([]core.ActivityAttackRow, error) {
	changes, err := all(ctx, t, scanAttackChange, "SELECT "+attackChangeColumns+" FROM attack_changes c INDEXED BY attack_changes_at JOIN detections d ON d.seq = c.detection WHERE c.at >= ? AND c.at < ? ORDER BY c.at DESC, c.seq DESC LIMIT "+limit(maxActivityRows), period...)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	var ids []string
	for _, c := range changes {
		ids = append(ids, c.DetectionID)
	}
	type place struct {
		id, fix string
		m       core.MachineRef
	}
	places, err := all(ctx, t, func(row scanner) (p place, err error) { return p, row.Scan(&p.id, &p.m.ID, &p.m.Name, &p.fix) }, `SELECT d.id, m.id, m.name, x.fix FROM detections d CROSS JOIN findings f INDEXED BY findings_open_detection ON f.detection = d.seq
			JOIN machines m ON m.seq = f.machine JOIN fixes x ON x.seq = f.fix
		WHERE f.state = 'open' AND d.id IN (SELECT value FROM json_each(?)) ORDER BY m.name LIMIT `+limit(maxActivityRows), asJSON{ids})
	if err != nil {
		return nil, err
	}
	where, packages := map[string][]core.MachineRef{}, map[string]string{}
	for _, p := range places {
		where[p.id] = append(where[p.id], p.m)
		if fix, _ := core.FixFromStored(p.fix); packages[p.id] == "" {
			packages[p.id] = fix.Package
		}
	}
	out := make([]core.ActivityAttackRow, len(changes))
	for i, c := range changes {
		out[i] = core.ActivityAttackRow{AttackChange: c, Package: packages[c.DetectionID], Where: where[c.DetectionID]}
	}
	return out, nil
}

// toldEntries are the entries of the audit log that the time line shows. The log
// has the login name of a person. The time line shows the other one.
func (t *tx) toldEntries(ctx context.Context, q core.ActivityQuery) ([]core.AuditEntry, error) {
	parts := []string{"action IN (SELECT value FROM json_each(?))"}
	args := []any{ms(q.From), ms(q.To), asJSON{core.ActivityActions()}}
	if q.SignIns {
		for _, area := range core.SignInAreas() {
			parts = append(parts, `action LIKE ? ESCAPE '\'`)
			args = append(args, startsWith(area))
		}
	}
	return all(ctx, t, func(row scanner) (core.AuditEntry, error) {
		shown := ""
		e, err := scanAudit(followed{row, []any{&shown}})
		e.By.DisplayName = shown
		return e, err
	}, "SELECT "+auditColumns+", coalesce((SELECT u.display_name FROM users u WHERE u.id = audit.actor_id), '') FROM audit INDEXED BY audit_at WHERE at >= ? AND at < ? AND ("+strings.Join(parts, " OR ")+") ORDER BY at DESC, seq DESC LIMIT "+limit(maxActivityRows), args...)
}

// withPackages finds the package of each detection: that of the update of one
// of its findings.
func (t *tx) withPackages(ctx context.Context, rows []core.ActivityFoundRow, ids map[string]bool) ([]core.ActivityFoundRow, error) {
	if len(rows) == 0 {
		return rows, nil
	}
	list := make([]string, 0, len(ids))
	for id := range ids {
		list = append(list, id)
	}
	packages := map[string]string{}
	type named struct{ id, fix string }
	found, err := all(ctx, t, func(row scanner) (n named, err error) { return n, row.Scan(&n.id, orEmpty{&n.fix}) },
		"SELECT d.id, (SELECT x.fix FROM findings f JOIN fixes x ON x.seq = f.fix WHERE f.detection = d.seq AND f.state = 'open' LIMIT 1) FROM detections d WHERE d.id IN (SELECT value FROM json_each(?))", asJSON{list})
	for _, n := range found {
		fix, _ := core.FixFromStored(n.fix)
		packages[n.id] = fix.Package
	}
	for i := range rows {
		rows[i].Package = packages[rows[i].DetectionID]
	}
	return rows, err
}

// limit writes a number for LIMIT. It never comes from a request.
func limit(n int) string { return strconv.Itoa(n) }
