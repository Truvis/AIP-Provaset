package store

import (
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The state of a task follows from its findings. What is left on a machine is
// read from open_by_machine_fix, which has it in a handful of rows, so a board
// with hundreds of tasks looks at no finding. An exception that ran out counts
// here once the console has recorded its end, at most ten minutes later.

const taskColumns = `t.seq, t.id, t.title, t.kind, x.fix, d.id, t.version, t.place, t.place_at, u.id, u.name, u.display_name, g.id, g.name, t.due_at, t.rule_due_at, t.ticket_url,
	t.created_by, t.created_at, t.reported_at, t.reported_by, t.not_fixed_at, t.ended_at, t.ended_by, t.end_reason, s.id, (SELECT count(*) FROM comments c WHERE c.task = t.seq),
	CASE WHEN t.ended_at > 0 OR t.due_at > 0 THEN 0 WHEN t.kind = 'update' THEN
		(SELECT f.due_at FROM findings f INDEXED BY findings_open_fix_due WHERE f.state = 'open' AND f.due_at > 0 AND f.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND f.accepted_until = 0
			AND f.machine IN (SELECT machine FROM task_machines WHERE task = t.seq) ORDER BY f.due_at LIMIT 1)
	ELSE (SELECT min(f.due_at) FROM task_machines tm JOIN findings f INDEXED BY findings_machine ON f.machine = tm.machine AND f.detection = t.detection
			WHERE tm.task = t.seq AND f.state = 'open' AND f.due_at > 0 AND f.accepted_until = 0) END`
const taskFrom = `tasks t JOIN fixes x ON x.seq = t.fix LEFT JOIN detections d ON d.seq = t.detection LEFT JOIN users u ON u.id = t.user_id LEFT JOIN teams g ON g.seq = t.team
	LEFT JOIN scans s ON s.seq = t.end_scan`

type taskRow struct {
	seq int64
	core.Task
}

func scanTask(row scanner) (x taskRow, err error) {
	var fix, userID, user, display, teamID, team string
	var due *int64
	err = row.Scan(&x.seq, &x.ID, &x.Title, &x.Kind, &fix, orEmpty{&x.DetectionID}, &x.Version, &x.Column, at{&x.StateAt}, orEmpty{&userID}, orEmpty{&user}, orEmpty{&display}, orEmpty{&teamID}, orEmpty{&team},
		at{&x.DueAt}, at{&x.RuleDueAt}, &x.TicketURL, fromJSON{&x.CreatedBy}, at{&x.CreatedAt}, at{&x.ReportedAt}, fromJSON{&x.ReportedBy}, at{&x.NotFixedAt}, at{&x.EndedAt}, fromJSON{&x.EndedBy}, &x.EndReason, orEmpty{&x.EndScanID}, &x.Comments, &due)
	x.Fix, _ = core.FixFromStored(fix)
	x.Package, x.System = x.Fix.Package, core.FixSystem(x.Fix)
	if x.Kind == core.TaskUpdate {
		x.FixKey = x.Fix.Key()
	}
	if userID != "" {
		x.Assignee.User = &core.PersonRef{ID: userID, Name: user, DisplayName: display}
	}
	if teamID != "" {
		x.Assignee.Team = &core.TeamRef{ID: teamID, Name: team}
	}
	if !x.DueAt.IsZero() {
		x.DueRule = core.DueByPerson
	} else if due != nil && *due > 0 {
		x.DueAt = time.UnixMilli(*due).UTC()
	}
	return x, err
}

// taskNumbers are what is left of a task on one machine.
type taskNumbers struct {
	task      int64
	proven    int64 // when, 0 for never
	scan      string
	removed   bool
	unchecked time.Time
	machine   core.MachineRef
	owner, os string

	left, covered, exposed, byVersion, kev int
}

func (n taskNumbers) state() core.TaskMachineState {
	switch {
	case n.removed:
		return core.MachineGone
	case n.left > 0:
		return core.MachineLeft
	case n.covered > 0:
		return core.MachineAccepted
	case n.proven > 0:
		return core.MachineProven
	}
	return core.MachineGone
}

// numbersOf reads the numbers of the tasks that a condition on t names, those
// of one task together.
func (t *tx) numbersOf(ctx context.Context, where string, args ...any) ([]taskNumbers, error) {
	const columns = `t.seq AS task, m.name AS name, tm.proven_at, s.id, m.removed_at > 0, CASE WHEN m.last_scan_at > m.last_good_scan_at THEN m.last_good_scan_at ELSE 0 END, m.id, m.owner, m.os`
	const from = ` FROM tasks t JOIN task_machines tm ON tm.task = t.seq JOIN machines m ON m.seq = tm.machine LEFT JOIN scans s ON s.seq = tm.scan `
	sums := func(n, left string) string {
		add := func(cond string) string {
			return "coalesce(sum(" + n + ") FILTER (WHERE " + strings.ReplaceAll(cond, "f.", "o.") + "), 0)"
		}
		return ", " + add(left) + ", " + add(kindOfFacet+" > 0") + ", " + add(left+" AND "+exposedFacet) + ", " + add(left+" AND "+versionFacet) + ", " + add(left+" AND "+kevOfFacet+" = 1")
	}
	return all(ctx, t, func(row scanner) (n taskNumbers, err error) {
		return n, row.Scan(&n.task, &n.machine.Name, &n.proven, orEmpty{&n.scan}, &n.removed, at{&n.unchecked}, &n.machine.ID, &n.owner, &n.os, &n.left, &n.covered, &n.exposed, &n.byVersion, &n.kev)
	}, "SELECT "+columns+sums("o.n", kindOfFacet+" = 0")+from+"LEFT JOIN open_by_machine_fix o ON o.machine = tm.machine AND o.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND m.removed_at = 0 WHERE t.kind = 'update' AND "+where+" GROUP BY tm.task, tm.machine"+
		" UNION ALL SELECT "+columns+sums("o.state = 'open'", kindOfFacet+" = 0 AND f.facet / 72 != 1")+from+"LEFT JOIN findings o ON o.machine = tm.machine AND o.detection = t.detection AND o.state = 'open' WHERE t.kind = 'setting' AND "+where+" GROUP BY tm.task, tm.machine"+
		" ORDER BY task, name", append(slices.Clone(args), args...)...)
}

// addNumbersOf adds the numbers of one machine to those of the task.
func addNumbersOf(x *core.Task, n taskNumbers) {
	x.Machines++
	switch n.state() {
	case core.MachineLeft:
		x.Left++
		if !n.unchecked.IsZero() {
			x.Unreached++
		}
	case core.MachineProven:
		x.Proven++
	case core.MachineAccepted:
		x.Accepted++
	default:
		x.Gone++
	}
	if !n.removed {
		x.Findings, x.Exposed, x.ByVersion, x.KEV = x.Findings+n.left, x.Exposed+n.exposed, x.ByVersion+n.byVersion, x.KEV || n.kev > 0
	}
}

func (t *tx) tasks(ctx context.Context, where, order string, args ...any) ([]core.Task, error) {
	rows, err := all(ctx, t, scanTask, "SELECT "+taskColumns+" FROM "+taskFrom+" WHERE "+where+order, args...)
	if err != nil || len(rows) == 0 {
		return []core.Task{}, err
	}
	ids, place := make([]int64, len(rows)), make(map[int64]int, len(rows))
	for i, x := range rows {
		ids[i], place[x.seq] = x.seq, i
	}
	numbers, err := t.numbersOf(ctx, "t.seq IN (SELECT value FROM json_each(?))", asJSON{ids})
	if err != nil {
		return nil, err
	}
	rest := make([][]core.MachineRef, len(rows))
	for _, n := range numbers {
		i := place[n.task]
		x := &rows[i].Task
		if ended := !x.EndedAt.IsZero(); ended {
			// The numbers of a task that has ended are those of its end. What is
			// open on its machines now is another matter.
			x.Machines++
			if n.proven > 0 {
				x.Proven++
			} else {
				x.Gone++
			}
			n.left = 0
		} else {
			addNumbersOf(x, n)
		}
		if n.left > 0 && !n.removed && len(x.Names) < core.MaxTaskNames {
			x.Names = append(x.Names, n.machine)
		} else if len(rest[i]) < core.MaxTaskNames {
			rest[i] = append(rest[i], n.machine)
		}
	}
	var asked []int64 // the others have nothing left, or something that attackers use
	for i := range rows {
		if rows[i].Findings > 0 && !rows[i].KEV {
			asked = append(asked, rows[i].seq)
		}
	}
	attacks, err := t.attacksOfTasks(ctx, asked)
	if err != nil {
		return nil, err
	}
	out := make([]core.Task, len(rows))
	for i := range rows {
		out[i] = rows[i].Task
		switch {
		case out[i].Findings == 0:
		case out[i].KEV: // the mark of the finding decides about "used", as in answerOf
			out[i].Attacks = core.AttackUsed
		default:
			out[i].Attacks = attacks[rows[i].seq]
		}
		out[i].Names = append(out[i].Names, rest[i][:min(len(rest[i]), core.MaxTaskNames-len(out[i].Names))]...)
		out[i].Place()
	}
	return out, nil
}

func (t *tx) Task(ctx context.Context, id string) (core.Task, error) {
	list, err := t.tasks(ctx, "t.id = ?", "", id)
	if err == nil && len(list) == 0 {
		err = core.NotFoundf("This task does not exist, or no longer.")
	}
	if err != nil {
		return core.Task{}, err
	}
	return list[0], nil
}

func (t *tx) OpenTasks(ctx context.Context, machineID string) ([]core.Task, error) {
	if machineID == "" {
		return t.tasks(ctx, "t.ended_at = 0", " ORDER BY t.seq")
	}
	return t.tasks(ctx, "t.ended_at = 0 AND t.seq IN (SELECT task FROM task_machines WHERE machine = (SELECT seq FROM machines WHERE id = ?))", " ORDER BY t.seq", machineID)
}

func (t *tx) TasksOfFixes(ctx context.Context, keys []string) ([]core.Task, error) {
	stored := make([]string, len(keys))
	for i, key := range keys {
		fix, err := core.ParseFixKey(key)
		if err != nil {
			return nil, err
		}
		stored[i] = core.StoredFix(fix)
	}
	return t.tasks(ctx, "t.ended_at = 0 AND t.kind = 'update' AND t.fix IN (SELECT seq FROM fixes WHERE fix IN (SELECT value FROM json_each(?)))", " ORDER BY t.seq", asJSON{stored})
}

func (t *tx) EndedTasks(ctx context.Context, since time.Time, limit int) ([]core.Task, error) {
	return t.tasks(ctx, "t.ended_at > 0 AND t.ended_at >= ?", " ORDER BY t.ended_at DESC, t.seq DESC LIMIT ?", ms(since), limit)
}

func (t *tx) CountTasksOf(ctx context.Context, userID string) (n int, err error) {
	return n, t.db.QueryRowContext(ctx, `SELECT count(*) FROM tasks t WHERE t.user_id = ? AND t.ended_at = 0 AND EXISTS (SELECT 1 FROM task_machines tm JOIN machines m ON m.seq = tm.machine AND m.removed_at = 0
		WHERE tm.task = t.seq AND CASE t.kind WHEN 'update' THEN EXISTS (SELECT 1 FROM open_by_machine_fix o WHERE o.machine = tm.machine AND o.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND o.facet % 3 = 0)
			ELSE EXISTS (SELECT 1 FROM findings f WHERE f.machine = tm.machine AND f.detection = t.detection AND f.state = 'open' AND f.facet % 3 = 0 AND f.facet / 72 != 1) END)`, userID).Scan(&n)
}

func (t *tx) TaskMachines(ctx context.Context, id string) ([]core.TaskMachine, error) {
	seq, err := t.number(ctx, "tasks", id, "task")
	if err != nil {
		return nil, err
	}
	numbers, err := t.numbersOf(ctx, "t.seq = ?", seq)
	if err != nil {
		return nil, err
	}
	versions := map[string]string{}
	type version struct{ machine, version string }
	list, err := all(ctx, t, func(row scanner) (v version, err error) { return v, row.Scan(&v.machine, &v.version) },
		`SELECT m.id, max(f.installed_version) FROM tasks t JOIN task_machines tm ON tm.task = t.seq JOIN machines m ON m.seq = tm.machine JOIN findings f INDEXED BY findings_open_fix ON f.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND f.machine = tm.machine AND f.state = 'open'
			WHERE t.seq = ? AND t.kind = 'update' GROUP BY m.seq
		UNION ALL SELECT m.id, f.installed_version FROM tasks t JOIN task_machines tm ON tm.task = t.seq JOIN machines m ON m.seq = tm.machine JOIN findings f ON f.machine = tm.machine AND f.detection = t.detection WHERE t.seq = ? AND t.kind = 'setting'`, seq, seq)
	if err != nil {
		return nil, err
	}
	for _, v := range list {
		versions[v.machine] = v.version
	}
	if slices.ContainsFunc(numbers, func(n taskNumbers) bool { return n.proven > 0 && versions[n.machine.ID] == "" }) {
		// Nothing is open there any more. The packages of the last scan say what is
		// installed, when all of the source have one version.
		var key string
		if err := t.db.QueryRowContext(ctx, "SELECT coalesce((SELECT x.fix FROM fixes x WHERE x.seq = t.fix AND t.kind = 'update'), '') FROM tasks t WHERE t.seq = ?", seq).Scan(&key); err != nil {
			return nil, err
		}
		if fix, ok := core.FixFromStored(key); ok && fix.Package != "" {
			list, err = all(ctx, t, func(row scanner) (v version, err error) { return v, row.Scan(&v.machine, &v.version) },
				`SELECT m.id, max(i.version) FROM task_machines tm JOIN machines m ON m.seq = tm.machine JOIN installed i ON i.machine = m.seq
					WHERE tm.task = ? AND i.source = (SELECT seq FROM installed_names WHERE name = ?) GROUP BY m.seq HAVING min(i.version) = max(i.version)`, seq, fix.Package)
			for _, v := range list {
				if versions[v.machine] == "" {
					versions[v.machine] = v.version
				}
			}
		}
	}
	out := make([]core.TaskMachine, len(numbers))
	for i, n := range numbers {
		out[i] = core.TaskMachine{Machine: n.machine, Owner: n.owner, OS: n.os, State: n.state(), Findings: n.left, Exposed: n.exposed, KEV: n.kev > 0, Installed: versions[n.machine.ID], ScanID: n.scan, UncheckedSince: n.unchecked, Removed: n.removed}
		if n.proven > 0 {
			out[i].ProvenAt = time.UnixMilli(n.proven).UTC()
		}
	}
	return out, err
}

func (t *tx) TaskEvents(ctx context.Context, id string, page core.Page) (core.List[core.TaskEvent], error) {
	p := paged[core.TaskEvent]{
		columns: "t.id, e.at, e.kind, e.by_actor, s.id, e.was, e.now, m.id, m.name, e.n, e.reason",
		from:    "task_events e JOIN tasks t ON t.seq = e.task LEFT JOIN scans s ON s.seq = e.scan LEFT JOIN machines m ON m.seq = e.machine",
		name:    "event", keys: []string{"e.seq"}, desc: true, scan: scanTaskEvent,
	}
	p.where.add("e.task = (SELECT seq FROM tasks WHERE id = ?)", id)
	return p.page(ctx, t, page)
}

func scanTaskEvent(row scanner) (core.TaskEvent, error) {
	var e core.TaskEvent
	var m core.MachineRef
	err := row.Scan(&e.TaskID, at{&e.At}, &e.Kind, fromJSON{&e.By}, orEmpty{&e.ScanID}, &e.From, &e.To, orEmpty{&m.ID}, orEmpty{&m.Name}, &e.N, &e.Reason)
	if m.ID != "" {
		e.Machine = &m
	}
	return e, err
}

func (t *tx) TaskPairs(ctx context.Context, sel core.FindingSelection, setting bool) (pairs []core.TaskPair, closed int, err error) {
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return nil, 0, err
	}
	detection := "NULL"
	if setting {
		detection = "f.detection"
	}
	for _, p := range parts {
		if p.empty {
			continue
		}
		n := 0
		if err := t.db.QueryRowContext(ctx, "SELECT count(*) FROM findings f"+indexed(p.index)+p.where.where(), p.where.args...).Scan(&n); err != nil {
			return nil, 0, err
		}
		closed += n // what is open is taken off below
		if p.closed {
			continue
		}
		p.where = conds{slices.Clone(p.where.parts), slices.Clone(p.where.args)}
		p.where.add("f.state = 'open' AND f.accepted_until <= ?", ms(t.now))
		list, err := all(ctx, t, func(row scanner) (x core.TaskPair, err error) {
			var fix string
			var weight int
			err = row.Scan(&fix, orEmpty{&x.Detection}, &x.Machine.ID, &x.Machine.Name, &x.Owner, &x.Findings, &x.Exposed, &x.ByVersion, &x.KEV, &weight, at{&x.DueAt}, at{&x.RuleDueAt}, &x.InTask)
			x.Fix, _ = core.FixFromStored(fix)
			x.Attacks = answersByWeight[weight]
			return x, err
		}, `SELECT x.fix, d.id, m.id, m.name, CASE WHEN p.owner != '' THEN p.owner ELSE m.owner END, p.n, p.exposed, p.version, p.kev, p.attacks, coalesce(p.due, 0), coalesce(p.rule_due, 0),
				EXISTS (SELECT 1 FROM task_machines tm JOIN tasks t ON t.seq = tm.task WHERE tm.machine = p.machine AND t.ended_at = 0 AND CASE WHEN p.detection IS NULL THEN t.kind = 'update' AND p.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) ELSE t.detection = p.detection END)
			FROM (SELECT f.fix, `+detection+` AS detection, f.machine, max(f.owner) AS owner, count(*) AS n, count(*) FILTER (WHERE `+exposedFacet+`) AS exposed, count(*) FILTER (WHERE `+versionFacet+`) AS version,
					max(`+kevOfFacet+`) AS kev, max(`+weightOfAnswer+`) AS attacks, min(f.due_at) FILTER (WHERE f.due_at > 0) AS due, min(f.due_at) FILTER (WHERE f.due_at > 0 AND f.due_rule != 'person') AS rule_due
				FROM findings f`+indexed(p.index)+" "+joinAttacks+p.where.where()+` GROUP BY f.fix, 2, f.machine) p
			JOIN fixes x ON x.seq = p.fix JOIN machines m ON m.seq = p.machine LEFT JOIN detections d ON d.seq = p.detection
			ORDER BY p.kev DESC, p.exposed > 0 DESC, coalesce(p.due, 253402300799999), x.fix, m.name`, p.where.args...)
		if err != nil {
			return nil, 0, err
		}
		for _, x := range list {
			closed -= x.Findings
		}
		pairs = append(pairs, list...)
	}
	return pairs, closed, nil
}

func (t *tx) TasksOfFindings(ctx context.Context, ids []string) (map[string]core.TaskRef, error) {
	type row struct{ finding, task string }
	rows, err := all(ctx, t, func(s scanner) (r row, err error) { return r, s.Scan(&r.finding, &r.task) },
		`SELECT f.id, t.id FROM findings f JOIN task_machines tm ON tm.machine = f.machine JOIN tasks t ON t.seq = tm.task
		WHERE f.id IN (SELECT value FROM json_each(?)) AND t.ended_at = 0 AND CASE t.kind WHEN 'update' THEN f.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) ELSE t.detection = f.detection END ORDER BY t.kind`, asJSON{notNil(ids)})
	if err != nil || len(rows) == 0 {
		return map[string]core.TaskRef{}, err
	}
	var named []string
	for _, r := range rows {
		named = append(named, r.task)
	}
	tasks, err := t.tasks(ctx, "t.id IN (SELECT value FROM json_each(?))", "", asJSON{named})
	refs := map[string]core.TaskRef{}
	for _, x := range tasks {
		refs[x.ID] = x.Ref()
	}
	out := map[string]core.TaskRef{}
	for _, r := range rows {
		out[r.finding] = refs[r.task] // that of the update comes last and counts
	}
	return out, err
}

func (t *tx) ClosedOn(ctx context.Context, x core.Task, machineID string, since time.Time) (proven, retired int, err error) {
	machine, err := t.number(ctx, "machines", machineID, "machine")
	if err != nil {
		return 0, 0, err
	}
	if x.Kind == core.TaskSetting {
		// The finding goes on as "affected, not exposed" once the setting is made.
		err = t.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state = 'resolved' AND NOT `+ruledOutRow+` OR state = 'open' AND facet / 72 = 1), count(*) FILTER (WHERE state = 'retired') FROM findings f
			WHERE machine = ? AND detection = (SELECT seq FROM detections WHERE id = ?)`, machine, x.DetectionID).Scan(&proven, &retired)
		return proven, retired, err
	}
	err = t.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state = 'resolved' AND NOT `+ruledOutRow+`), count(*) FILTER (WHERE state = 'retired') FROM findings f
		WHERE machine = ? AND state IN ('resolved', 'retired') AND fix IN (SELECT also FROM fix_work WHERE fix = (SELECT seq FROM fixes WHERE fix = ?)) AND closed_at >= ?`, machine, core.StoredFix(x.Fix), ms(since)).Scan(&proven, &retired)
	return proven, retired, err
}

func (t *tx) InsertTask(ctx context.Context, x core.Task, machineIDs []string) error {
	fix := core.StoredFix(x.Fix)
	if _, err := t.exec(ctx, `INSERT INTO tasks (id, title, kind, fix, detection, version, place, place_at, user_id, team, due_at, rule_due_at, ticket_url, created_by, created_at)
		VALUES (?, ?, ?, (SELECT seq FROM fixes WHERE fix = ?), (SELECT seq FROM detections WHERE id = ?), ?, ?, ?, ?, (SELECT seq FROM teams WHERE id = ?), ?, ?, ?, ?, ?)`,
		x.ID, x.Title, string(x.Kind), fix, null(x.DetectionID), x.Version, string(x.Column), ms(x.StateAt), userOf(x), teamOf(x), dueOf(x), ms(x.RuleDueAt), x.TicketURL, actor(x.CreatedBy), ms(x.CreatedAt)); err != nil {
		return err
	}
	return t.AddTaskMachines(ctx, x.ID, machineIDs)
}

func userOf(x core.Task) any {
	if x.Assignee.User == nil {
		return nil
	}
	return x.Assignee.User.ID
}

func teamOf(x core.Task) any {
	if x.Assignee.Team == nil {
		return nil
	}
	return x.Assignee.Team.ID
}

// dueOf is the date of a task as it is stored: only one that a person set.
func dueOf(x core.Task) int64 {
	if x.DueRule != core.DueByPerson {
		return 0
	}
	return ms(x.DueAt)
}

func (t *tx) UpdateTask(ctx context.Context, x core.Task) error {
	var scan any
	if x.EndScanID != "" {
		var err error
		if scan, err = t.scanNumber(ctx, x.EndScanID); err != nil {
			return err
		}
	}
	return t.change(ctx, "task", `UPDATE tasks SET title = ?, fix = coalesce((SELECT seq FROM fixes WHERE fix = ?), fix), version = ?, place = ?, place_at = ?, user_id = ?, team = (SELECT seq FROM teams WHERE id = ?), due_at = ?, rule_due_at = ?, ticket_url = ?,
		reported_at = ?, reported_by = ?, not_fixed_at = ?, ended_at = ?, ended_by = ?, end_reason = ?, end_scan = ? WHERE id = ?`,
		x.Title, core.StoredFix(x.Fix), x.Version, string(x.Column), ms(x.StateAt), userOf(x), teamOf(x), dueOf(x), ms(x.RuleDueAt), x.TicketURL, ms(x.ReportedAt), actor(x.ReportedBy), ms(x.NotFixedAt), ms(x.EndedAt), actor(x.EndedBy), x.EndReason, scan, x.ID)
}

func (t *tx) AddTaskMachines(ctx context.Context, id string, machineIDs []string) error {
	task, err := t.number(ctx, "tasks", id, "task")
	if err != nil {
		return err
	}
	_, err = t.exec(ctx, "INSERT INTO task_machines (task, machine) SELECT ?, seq FROM machines WHERE id IN (SELECT value FROM json_each(?)) AND removed_at = 0 ON CONFLICT DO NOTHING", task, asJSON{notNil(machineIDs)})
	return err
}

func (t *tx) MarkTaskMachine(ctx context.Context, id, machineID, scanID string, when time.Time) error {
	scan, err := t.scanNumber(ctx, scanID)
	if err != nil {
		return err
	}
	return t.change(ctx, "machine of the task", "UPDATE task_machines SET proven_at = ?, scan = ? WHERE task = (SELECT seq FROM tasks WHERE id = ?) AND machine = (SELECT seq FROM machines WHERE id = ?)", ms(when), scan, id, machineID)
}

func (t *tx) AddTaskEvents(ctx context.Context, events []core.TaskEvent) error {
	for _, e := range events {
		task, err := t.number(ctx, "tasks", e.TaskID, "task")
		if err != nil {
			return err
		}
		scan, err := t.scanNumber(ctx, e.ScanID)
		if err != nil {
			return err
		}
		var machine any
		if e.Machine != nil {
			if machine, err = t.number(ctx, "machines", e.Machine.ID, "machine"); err != nil {
				return err
			}
		}
		if _, err := t.exec(ctx, "INSERT INTO task_events (task, at, kind, by_actor, scan, machine, n, was, now, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			task, ms(e.At), string(e.Kind), actor(e.By), scan, machine, e.N, e.From, e.To, e.Reason); err != nil {
			return err
		}
	}
	return nil
}
