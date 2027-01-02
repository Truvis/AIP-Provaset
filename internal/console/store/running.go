package store

import (
	"context"
	"slices"
	"strconv"

	"provaset/internal/console/core"
)

// What listens and runs on the machines, and what a filter says about an update as a
// whole.

// saveServices replaces what the scan before has seen. Nil is a machine where nobody
// can look, such as a web address.
func (t *tx) saveServices(ctx context.Context, machineID string, s *core.MachineServices) error {
	machine, err := t.number(ctx, "machines", machineID, "machine")
	if err != nil {
		return err
	}
	var text any = ""
	if s != nil {
		text = asJSON{s}
	}
	if _, err := t.exec(ctx, "UPDATE machines SET services_json = ? WHERE seq = ?", text, machine); err != nil {
		return err
	}
	if _, err := t.exec(ctx, "DELETE FROM machine_programs WHERE machine = ?", machine); err != nil || s == nil {
		return err
	}
	r := rows{insert: "INSERT INTO machine_programs (package, machine, program, unit)", then: " ON CONFLICT DO NOTHING", width: 4}
	for _, p := range s.Programs {
		if p.Running == nil || !*p.Running {
			continue // it starts with the new version by itself
		}
		for _, name := range p.Names {
			r.add(name, machine, p.Name, p.Unit)
		}
	}
	return t.insertRows(ctx, &r)
}

func (t *tx) ServicesOf(ctx context.Context, machineID string) (core.MachineServices, error) {
	out := core.MachineServices{Ports: []core.ListeningPort{}, Programs: []core.MachineProgram{}}
	err := t.db.QueryRowContext(ctx, "SELECT services_json FROM machines WHERE id = ?", machineID).Scan(fromJSON{&out})
	return out, missing(err, "machine")
}

func (t *tx) ProgramsOf(ctx context.Context, fixKeys, machineIDs []string) (map[string][]core.RestartProgram, error) {
	stored := make([]string, len(fixKeys))
	for i, key := range fixKeys {
		fix, err := core.ParseFixKey(key)
		if err != nil {
			return nil, err
		}
		stored[i] = core.StoredFix(fix)
	}
	type run struct {
		fix string
		core.RestartProgram
	}
	machines, args := "EXISTS (SELECT 1 FROM open_by_machine_fix o WHERE o.machine = p.machine AND o.fix = x.seq)", []any{asJSON{stored}}
	if len(machineIDs) > 0 {
		machines, args = "p.machine IN ("+machinesByID+")", append(args, asJSON{machineIDs})
	}
	list, err := all(ctx, t, func(row scanner) (r run, err error) {
		return r, row.Scan(&r.fix, &r.Name, &r.Unit, &r.Machines)
	}, "SELECT x.fix, p.program, p.unit, count(DISTINCT p.machine) FROM fixes x JOIN machine_programs p ON p.package = "+packageOfFix+
		" WHERE x.fix IN (SELECT value FROM json_each(?)) AND "+machines+" GROUP BY x.seq, p.program, p.unit", args...)
	out := map[string][]core.RestartProgram{}
	for _, r := range list {
		if fix, ok := core.FixFromStored(r.fix); ok {
			out[fix.Key()] = append(out[fix.Key()], r.RestartProgram)
		}
	}
	return out, err
}

// weightOfAnswer orders the answers of the flaws of one update as model.Attack.Weight
// does, for max(). It stands beside joinAttacks. answersByWeight are the answers.
const weightOfAnswer = "CASE " + answerOf + " WHEN 3 THEN 3 WHEN 2 THEN 2 WHEN 0 THEN 1 ELSE 0 END"

var answersByWeight = []core.Attack{core.AttackNoReport, core.AttackNotKnown, core.AttackCodePublic, core.AttackUsed}

// updateConds adds what a filter says about an update as a whole. The updates are
// looked up first: there are thousands of them at most, and millions of findings. One
// page asks for them several times, so the answers are kept as those about groups.
func (t *tx) updateConds(ctx context.Context, c *conds, f core.FindingFilter) error {
	add := func(only core.FindingFilter, find func() ([]int64, error)) error {
		list, err := keep(t, "updates", only, "", "", find)
		if err == nil {
			c.add("+f.fix IN " + numberList(list))
		}
		return err
	}
	if len(f.UpdateAttacks) > 0 {
		if err := add(f, func() ([]int64, error) {
			rest := f
			rest.UpdateAttacks = nil
			worst, err := t.worstAttacks(ctx, rest)
			return which(worst, func(a core.Attack) bool { return slices.Contains(f.UpdateAttacks, a) }), err
		}); err != nil {
			return err
		}
	}
	if f.UpdateTask != nil {
		if err := add(core.FindingFilter{UpdateTask: f.UpdateTask}, func() ([]int64, error) { return t.withTask(ctx, *f.UpdateTask) }); err != nil {
			return err
		}
	}
	if len(f.UpdateRestart) > 0 {
		return add(core.FindingFilter{UpdateRestart: f.UpdateRestart}, func() ([]int64, error) {
			kinds, err := t.restarts(ctx)
			return which(kinds, func(k core.RestartKind) bool { return slices.Contains(f.UpdateRestart, k) }), err
		})
	}
	return nil
}

// withTask are the updates with an open task, or those without one.
func (t *tx) withTask(ctx context.Context, want bool) ([]int64, error) {
	tasks, err := t.tasks(ctx, "t.ended_at = 0 AND t.kind = 'update'", "")
	if err != nil {
		return nil, err
	}
	open := map[string]bool{}
	for _, x := range tasks {
		if x.State.Open() {
			open[core.StoredFix(x.Fix)] = true
		}
	}
	out := map[int64]bool{}
	_, err = all(ctx, t, func(row scanner) (struct{}, error) {
		var seq int64
		var name string
		err := row.Scan(&seq, &name)
		out[seq] = open[name]
		return struct{}{}, err
	}, "SELECT x.seq, x.fix FROM fixes x WHERE EXISTS (SELECT 1 FROM open_by_fix f WHERE f.fix = x.seq)")
	return which(out, func(has bool) bool { return has == want }), err
}

// which are the keys of the values that a filter wants.
func which[V any](of map[int64]V, want func(V) bool) []int64 {
	out := []int64{}
	for seq, v := range of {
		if want(v) {
			out = append(out, seq)
		}
	}
	slices.Sort(out)
	return out
}

// worstAttacks is the most urgent answer of each update for the findings that a filter
// leaves.
func (t *tx) worstAttacks(ctx context.Context, f core.FindingFilter) (map[int64]core.Attack, error) {
	n, quick, err := t.openNumbers(ctx, f, byFix, byDetection)
	if err == nil && !quick {
		n.from, n.args, err = t.findingRows(ctx, f, "f.fix, f.facet, f.detection", "", "findings_open_fix")
	}
	if err != nil {
		return nil, err
	}
	out := map[int64]core.Attack{}
	_, err = all(ctx, t, func(row scanner) (struct{}, error) {
		var fix int64
		var weight int
		err := row.Scan(&fix, &weight)
		if err == nil {
			out[fix] = answersByWeight[weight]
		}
		return struct{}{}, err
	}, "SELECT f.fix, max("+weightOfAnswer+") FROM "+n.from+" "+joinAttacks+" GROUP BY f.fix", n.args...)
	return out, err
}

// restarts says for each update with an open finding what has to start again.
func (t *tx) restarts(ctx context.Context) (map[int64]core.RestartKind, error) {
	out := map[int64]core.RestartKind{}
	_, err := all(ctx, t, func(row scanner) (struct{}, error) {
		var seq int64
		var name string
		var runs bool
		if err := row.Scan(&seq, &name, &runs); err != nil {
			return struct{}{}, err
		}
		fix, _ := core.FixFromStored(name)
		switch {
		case fix.Kernel():
			out[seq] = core.RestartMachine
		case runs:
			out[seq] = core.RestartService
		default:
			out[seq] = core.RestartUnknown
		}
		return struct{}{}, nil
	}, `SELECT x.seq, x.fix, EXISTS (SELECT 1 FROM machine_programs p JOIN open_by_machine_fix o ON o.machine = p.machine AND o.fix = x.seq WHERE p.package = `+packageOfFix+`)
		FROM fixes x WHERE x.fix >= ? AND x.fix < ? AND EXISTS (SELECT 1 FROM open_by_fix f WHERE f.fix = x.seq)`, string(core.FixUpdate)+"|", string(core.FixUpdate)+"}")
	return out, err
}

// attacksOfTasks is the most urgent answer for what is left of each task. An update
// can close thousands of flaws on hundreds of machines, so the few flaws with an
// answer that matters are looked for on the machines of the task, and not the other
// way round.
//
// SQLite looks at a condition as soon as it knows everything in it. The machines are
// asked for coalesce(a.detection, o.detection), which it knows only when it has the
// answer about the flaw, so they are asked about few flaws and not about all.
func (t *tx) attacksOfTasks(ctx context.Context, tasks []int64) (map[int64]core.Attack, error) {
	if len(tasks) == 0 {
		return nil, nil
	}
	some := func(state string) string {
		return `EXISTS (SELECT 1 FROM open_fix_detections o LEFT JOIN attack_states a ON a.detection = o.detection WHERE o.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND ` + state + `
			AND EXISTS (SELECT 1 FROM task_machines tm CROSS JOIN findings f INDEXED BY findings_machine ON f.machine = tm.machine AND f.detection = coalesce(a.detection, o.detection)
				WHERE tm.task = t.seq AND f.state = 'open' AND f.fix IN (SELECT also FROM fix_work WHERE fix = t.fix) AND ` + kindOfFacet + ` = 0))`
	}
	number := func(a core.Attack) string { return strconv.Itoa(attackNumber(a)) }
	out := map[int64]core.Attack{}
	_, err := all(ctx, t, func(row scanner) (struct{}, error) {
		var task int64
		var answer int
		err := row.Scan(&task, &answer)
		out[task] = attackOfNumber(answer)
		return struct{}{}, err
	}, `SELECT t.seq, CASE WHEN t.kind = 'setting' THEN coalesce((SELECT min(answer, 2) FROM attack_states WHERE detection = t.detection), 0)
			WHEN `+some("a.answer >= "+number(core.AttackCodePublic))+` THEN `+number(core.AttackCodePublic)+` WHEN `+some("coalesce(a.answer, 0) = 0")+` THEN `+number(core.AttackNotKnown)+`
			ELSE `+number(core.AttackNoReport)+` END
		FROM tasks t WHERE t.seq IN (SELECT value FROM json_each(?))`, asJSON{tasks})
	return out, err
}
