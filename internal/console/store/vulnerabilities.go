package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The queries of the area Vulnerabilities. One large estate has millions of open findings,
// and a page has 300 ms, so nearly everything comes from the tables of numbers
// (numbers.go). They have the shown verdict in the facet and beside it the answer to "does
// it apply here?", which the last scan gave (core/applies.go). One verdict needs more: the
// priority of what a setting prevents can be lower than its rating, and only the row has the
// rating. Only detections give this verdict, so there are few, and they are read row by row.
//
// The three that go over a whole estate are kept until something is written (groups_kept.go).

const rowFacets = "f.facet BETWEEN 72 AND 143" // rowVerdicts, by their place in facetVerdicts

var rowVerdicts = []model.Verdict{model.VerdictAffectedNotExposed}

// levelOfRow is the rating of a row as model.Level.Rank.
var levelOfRow = func() string {
	var b strings.Builder
	b.WriteString("CASE f.severity")
	for _, l := range model.Levels() {
		fmt.Fprintf(&b, " WHEN '%s' THEN %d", l, l.Rank())
	}
	return b.String() + " ELSE 0 END"
}()

// notClosed makes the states of a filter explicit: without one, a list has closed ones too.
func notClosed(f core.FindingFilter) core.FindingFilter {
	if len(f.States) == 0 {
		f.States = []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}
	}
	return f
}

// rowsOf are the findings with one of rowVerdicts that a filter leaves. findings_open_read has
// all of them, and nothing else. and is one more condition.
func (t *tx) rowsOf(ctx context.Context, f core.FindingFilter, columns, and string) (string, []any, error) {
	f = notClosed(f)
	f.Verdicts = rowVerdicts
	rest := f
	rest.Fixes, rest.FixKey = nil, ""
	if !aboutPlaces(rest) || len(f.Machines) > 0 && len(f.Fixes) == 0 && f.FixKey == "" { // a machine has an index of its own
		return t.findingRows(ctx, f, columns, and, "")
	}
	owner := f
	f.Owners, f.NoOwner = nil, false
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return "", nil, err
	}
	var queries []string
	var args []any
	for _, p := range parts {
		if len(owner.Owners) > 0 || owner.NoOwner {
			if err := t.openOwnerConds(ctx, &p.where, owner); err != nil {
				return "", nil, err
			}
		}
		p.where.add("(" + rowFacets + ")")
		queries = append(queries, "SELECT "+columns+" FROM findings f"+indexed("findings_open_read")+p.where.where()+and)
		args = append(args, p.where.args...)
	}
	return "(" + strings.Join(queries, " UNION ALL ") + ") f", args, nil
}

// thingsIn says for each fix which of some things it belongs to: [fix, thing].
func (t *tx) thingsIn(ctx context.Context, things []core.Fix) ([][2]int64, error) {
	var stored []string
	of := map[string]int64{}
	for i, x := range things {
		for _, f := range x.Parts() {
			s := core.StoredFix(f)
			stored, of[s] = append(stored, s), int64(i)
		}
	}
	return all(ctx, t, func(row scanner) (x [2]int64, err error) {
		var fix string
		err = row.Scan(&x[0], &fix)
		x[1] = of[fix]
		return x, err
	}, "SELECT seq, fix FROM fixes WHERE fix IN (SELECT value FROM json_each(?))", asJSON{stored})
}

// withThings is a WITH clause with the table "things" from thingsIn.
const withThings = "WITH things(fix, thing) AS MATERIALIZED (SELECT value ->> 0, value ->> 1 FROM json_each(?)) "

func fixesIn(rows [][2]int64) string {
	out := make([]int64, len(rows))
	for i, r := range rows {
		out[i] = r[0]
	}
	return numberList(out)
}

// flawsOfThings is a query for (thing, detection, machine, answer, level, kev, n): what the
// open findings of some things say, from the numbers where they have it. by is byDetection
// or byMachine. The other one of the two columns is 0.
// With exact, n is the number of machines that the filter leaves. Without it only which flaws
// there are is right, and that is much quicker for the machines of an owner.
func (t *tx) flawsOfThings(ctx context.Context, f core.FindingFilter, rows [][2]int64, by string, exact bool) (string, []any, error) {
	f = notClosed(f)
	column := "f.detection AS detection, 0 AS machine"
	if by == byMachine {
		column = "0 AS detection, f.machine AS machine"
	}
	in := " AND f.fix IN " + fixesIn(rows)
	n, quick, err := t.openNumbers(ctx, f, byFix, byAnswer, by)
	if err != nil {
		return "", nil, err
	}
	some := ""
	if !quick && !exact && by == byDetection && len(f.Machines) != 1 { // the rows of one machine are read at once
		if n, some, quick, err = t.flawsOnSome(ctx, f); err != nil {
			return "", nil, err
		}
	}
	if !quick {
		if n.from, n.args, err = t.findingRows(ctx, f, "f.fix, f.detection, f.machine, f.facet, f.answer, 1 AS n", in, "findings_open_fix"); err != nil {
			return "", nil, err
		}
	}
	shut, args, err := t.rowsOf(ctx, f, "f.fix, f.detection, f.machine, f.facet, f.answer, "+levelOfRow+" AS level", in)
	if err != nil {
		return "", nil, err
	}
	return "SELECT things.thing AS thing, " + column + ", f.answer AS answer, " + rankOfFacet + " AS level, " + kevOfFacet + " AS kev, f.n AS n FROM " + n.from + " JOIN things ON things.fix = f.fix WHERE NOT (" + rowFacets + ")" + in + some +
		" UNION ALL SELECT things.thing, " + column + ", f.answer, f.level, " + kevOfFacet + ", 1 FROM " + shut + " JOIN things ON things.fix = f.fix", append(n.args, args...), nil
}

// flawsOnSome are the numbers of all machines, and a condition that leaves the flaws of those
// that a filter is about: one look for each flaw until a machine has it, in place of reading
// all of them.
func (t *tx) flawsOnSome(ctx context.Context, f core.FindingFilter) (n numbers, and string, ok bool, err error) {
	rest := f
	rest.States = nil
	here := machinesIn(f)
	if !aboutPlaces(rest) || len(here.parts) == 0 {
		return n, "", false, nil
	}
	if lapsed, err := t.hasLapsed(ctx); lapsed || err != nil { // the numbers are corrected for it, the rows are not
		return n, "", false, err
	}
	if len(f.Owners) > 0 || f.NoOwner {
		if owned, err := t.someOwned(ctx); owned || err != nil { // a finding with another owner than its machine
			return n, "", false, err
		}
	}
	if n, ok, err = t.openNumbers(ctx, core.FindingFilter{States: f.States}, byFix, byAnswer, byDetection); err != nil || !ok {
		return n, "", false, err
	}
	n.args = append(n.args, here.args...)
	return n, " AND EXISTS (SELECT 1 FROM findings e INDEXED BY findings_machine WHERE e.machine IN (SELECT m.seq FROM machines m" + here.where() + ") AND e.detection = f.detection AND e.fix = f.fix AND e.facet = f.facet AND e.answer = f.answer AND e.state = 'open')", true, nil
}

func statusOfKind(kind int) core.FindingState {
	return [...]core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}[kind]
}

func (t *tx) VulnCells(ctx context.Context, f core.FindingFilter) ([]core.VulnCell, error) {
	return keep(t, "things", f, "", "", func() ([]core.VulnCell, error) { return t.vulnCells(ctx, f) })
}

func (t *tx) vulnCells(ctx context.Context, f core.FindingFilter) ([]core.VulnCell, error) {
	f = notClosed(f)
	n, quick, err := t.openNumbers(ctx, f, byFix, byAnswer)
	if err != nil {
		return nil, err
	}
	if !quick {
		if n.from, n.args, err = t.findingRows(ctx, f, "f.fix, f.facet, f.answer, 1 AS n", "", "findings_open_fix"); err != nil {
			return nil, err
		}
	}
	fixOf := func(stored string) core.Fix { fix, _ := core.FixFromStored(stored); return fix }
	out, err := all(ctx, t, func(row scanner) (c core.VulnCell, err error) {
		var fix string
		var x facet
		var answer int
		err = row.Scan(&fix, &x, &answer, &c.N)
		c.Fix, c.Status, c.Answer, c.Severity, c.Attacked = fixOf(fix), statusOfKind(x.exception()), core.AnswerAt(answer), x.priority(), x.kev()
		return c, err
	}, "SELECT (SELECT fix FROM fixes WHERE seq = f.fix), f.facet, f.answer AS answer, sum(f.n) FROM "+n.from+" WHERE NOT ("+rowFacets+") GROUP BY f.fix, f.facet, answer", n.args...)
	if err != nil {
		return nil, err
	}
	shut, args, err := t.rowsOf(ctx, f, "f.fix, f.facet, f.accepted_until, f.answer, "+levelOfRow+" AS level", "")
	if err != nil {
		return nil, err
	}
	rows, err := all(ctx, t, func(row scanner) (c core.VulnCell, err error) {
		var fix string
		var kind, answer, level int
		err = row.Scan(&fix, &kind, &answer, &level, &c.Attacked, &c.N)
		c.Fix, c.Status, c.Answer, c.Severity = fixOf(fix), statusOfKind(kind), core.AnswerAt(answer), levelOfRank(level)
		return c, err
	}, "SELECT (SELECT fix FROM fixes WHERE seq = f.fix), CASE WHEN f.accepted_until > ? THEN "+kindOfFacet+" ELSE 0 END AS kind, answer, level, "+kevOfFacet+" AS kev, count(*) FROM "+shut+" GROUP BY f.fix, 2, answer, level, kev",
		append([]any{ms(t.now)}, args...)...)
	return append(out, rows...), err
}

func (t *tx) VulnUnread(ctx context.Context, f core.FindingFilter) ([]core.VulnUnread, error) {
	return keep(t, "unread things", f, "", "", func() ([]core.VulnUnread, error) { return t.vulnUnread(ctx, f) })
}

// vulnUnread reads the findings that three small indexes name, one by one. There are none before
// somebody trusts a key that may only add.
func (t *tx) vulnUnread(ctx context.Context, f core.FindingFilter) ([]core.VulnUnread, error) {
	const some = `SELECT seq FROM findings INDEXED BY findings_open_unread WHERE state = 'open' AND unread = 1 UNION SELECT seq FROM findings INDEXED BY findings_open_answer_unread WHERE state = 'open' AND answer_unread = 1
		UNION SELECT seq FROM findings INDEXED BY findings_open_rating_unread WHERE state = 'open' AND rating_unread = 1`
	f.States = []core.FindingState{core.FindingOpen}
	only := f
	only.States, only.Machines, only.Tags, only.Owners, only.NoOwner = nil, nil, nil, nil, false
	owned := false
	if len(f.Owners) > 0 || f.NoOwner { // a finding can have another owner than its machine
		var err error
		if owned, err = t.someOwned(ctx); err != nil {
			return nil, err
		}
	}
	const columns = "f.fix, f.answer, f.unread, f.answer_unread, f.rating_unread, f.facet"
	from, args := "", []any{}
	if owned || !emptyFilter(only) {
		var err error
		if from, args, err = t.findingRows(ctx, f, columns, " AND f.seq IN ("+some+")", ""); err != nil {
			return nil, err
		}
	} else {
		c := machinesIn(f)
		c.add("f.accepted_until <= ?", ms(t.now))
		from, args = "(SELECT "+columns+" FROM ("+some+") s CROSS JOIN findings f ON f.seq = s.seq JOIN machines m ON m.seq = f.machine"+c.where()+") f", c.args
	}
	return all(ctx, t, func(row scanner) (x core.VulnUnread, err error) {
		var fix string
		var answer, level int
		err = row.Scan(&fix, &answer, &level, &x.Own, &x.Says, &x.Rates, &x.N)
		x.Fix, _ = core.FixFromStored(fix)
		x.Answer, x.Severity = core.AnswerAt(answer), levelOfRank(level)
		return x, err
	}, "SELECT (SELECT fix FROM fixes WHERE seq = f.fix), f.answer, "+rankOfFacet+", f.unread, max(f.unread, f.answer_unread), max(f.unread, f.rating_unread), count(*) FROM "+from+" GROUP BY f.fix, 2, 3, 4, 5, 6", args...)
}

func (t *tx) VulnLater(ctx context.Context, f core.FindingFilter, thing core.Fix, versions []string) ([]core.VulnFlaw, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return []core.VulnFlaw{}, err
	}
	from, args, err := t.findingRows(ctx, notClosed(f), "f.detection, f.answer, f.fixed_version", " AND f.fix IN "+fixesIn(rows)+" AND f.unread = 1", "findings_open_unread")
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (x core.VulnFlaw, err error) {
		var answer int
		err = row.Scan(&x.ID, &answer)
		x.Answer = core.AnswerAt(answer)
		return x, err
	}, "SELECT d.id, min(f.answer) FROM "+from+" JOIN detections d ON d.seq = f.detection WHERE f.fixed_version IN (SELECT value FROM json_each(?)) GROUP BY d.id", append(args, asJSON{versions})...)
}

func (t *tx) VulnYesUnread(ctx context.Context, f core.FindingFilter, things []core.Fix) ([]map[string]int, error) {
	out := make([]map[string]int, len(things))
	rows, err := t.thingsIn(ctx, things)
	if err != nil || len(rows) == 0 {
		return out, err
	}
	yes := fmt.Sprint(model.AnswerYes.Place())
	from, args, err := t.findingRows(ctx, notClosed(f), "f.fix, f.detection, f.fixed_version, f.unread, f.answer_unread", " AND f.fix IN "+fixesIn(rows)+" AND f.answer = "+yes, "findings_open_fix")
	if err != nil {
		return nil, err
	}
	_, err = all(ctx, t, func(row scanner) (x struct{}, err error) {
		var thing, n int
		var version string
		if err = row.Scan(&thing, &version, &n); err == nil {
			if out[thing] == nil {
				out[thing] = map[string]int{}
			}
			out[thing][version] = n
		}
		return x, err
	}, withThings+"SELECT thing, version, count(*) FROM (SELECT things.thing AS thing, max(f.fixed_version) AS version FROM "+from+" JOIN things ON things.fix = f.fix GROUP BY things.thing, f.detection HAVING min(max(f.unread, f.answer_unread)) = 1) GROUP BY 1, 2",
		append([]any{asJSON{rows}}, args...)...)
	return out, err
}

// machinesIn are the conditions of a filter about machines m: their ids, tags and owners.
func machinesIn(f core.FindingFilter) (c conds) {
	if len(f.Machines) > 0 {
		c.add("m.seq IN ("+machinesByID+")", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		c.add("m.seq IN ("+machinesByTag+")", asJSON{f.Tags})
	}
	switch {
	case len(f.Owners) > 0 && f.NoOwner:
		c.add("(m.owner = '' OR m.seq IN ("+machinesByOwner+"))", asJSON{f.Owners})
	case len(f.Owners) > 0:
		c.add("m.seq IN ("+machinesByOwner+")", asJSON{f.Owners})
	case f.NoOwner:
		c.add("m.owner = ''")
	}
	return c
}

// VulnTexts are the fixes of open findings whose flaw has the text in its number or its title,
// or whose machine has it in its name.
func (t *tx) VulnTexts(ctx context.Context, text string) ([]core.Fix, error) {
	return all(ctx, t, func(row scanner) (f core.Fix, err error) {
		var stored string
		err = row.Scan(&stored)
		f, _ = core.FixFromStored(stored)
		return f, err
	}, `SELECT fix FROM fixes WHERE seq IN (SELECT fix FROM open_fix_detections WHERE detection IN (SELECT seq FROM detections WHERE instr(lower(id), ?1) > 0 OR instr(lower(title), ?1) > 0 OR instr(lower(also), ?1) > 0)
		UNION SELECT fix FROM open_by_machine_fix WHERE machine IN (SELECT seq FROM machines WHERE removed_at = 0 AND instr(lower(name), ?1) > 0))`, strings.ToLower(text))
}

func (t *tx) VulnDates(ctx context.Context, f core.FindingFilter) ([]core.VulnPlace, error) {
	return keep(t, "dates of things", f, "", "", func() ([]core.VulnPlace, error) { return t.vulnDates(ctx, f) })
}

func (t *tx) vulnDates(ctx context.Context, f core.FindingFilter) ([]core.VulnPlace, error) {
	scan := func(row scanner) (p core.VulnPlace, err error) {
		var fix string
		err = row.Scan(&fix, at{&p.DueAt}, &p.Internet, at{&p.FirstSeen})
		p.Fix, _ = core.FixFromStored(fix)
		return p, err
	}
	only := f
	only.States, only.Fixes, only.Machines, only.Tags, only.Owners, only.NoOwner = nil, nil, nil, nil, nil, false
	owned := false
	if len(f.Owners) > 0 || f.NoOwner { // a finding can have another owner than its machine
		var err error
		if owned, err = t.someOwned(ctx); err != nil {
			return nil, err
		}
	}
	if owned || !emptyFilter(only) {
		f.States = []core.FindingState{core.FindingOpen}
		from, args, err := t.findingRows(ctx, f, "f.fix, f.machine, f.due_at", "", "")
		if err != nil {
			return nil, err
		}
		return all(ctx, t, scan, "SELECT (SELECT fix FROM fixes WHERE seq = f.fix), coalesce(min(f.due_at) FILTER (WHERE f.due_at > 0), 0), max(f.machine IN (SELECT seq FROM machines WHERE internet = 'yes' AND removed_at = 0)), 0 FROM "+from+" GROUP BY f.fix", args...)
	}
	// One look at the index for each fix. Some machines: the index is read until one of them is
	// there, and since when is not asked.
	var args []any
	with, on, which, since := "", "", "SELECT DISTINCT fix FROM open_by_fix", "coalesce((SELECT f.opened_at FROM findings f INDEXED BY findings_open_fix_opened WHERE f.state = 'open' AND f.fix = x.seq ORDER BY f.opened_at LIMIT 1), 0)"
	if c := machinesIn(f); len(c.parts) > 0 {
		with, args = "WITH here(machine) AS MATERIALIZED (SELECT m.seq FROM machines m"+c.where()+") ", c.args
		on, which, since = " AND f.machine IN (SELECT machine FROM here)", "SELECT DISTINCT fix FROM open_by_machine_fix WHERE machine IN (SELECT machine FROM here)", "0"
	}
	args = append(args, ms(t.now))
	where := "x.seq IN (" + which + ")"
	if len(f.Fixes) > 0 {
		c := conds{}
		if err := t.fixConds(ctx, &c, core.FindingFilter{Fixes: f.Fixes}); err != nil {
			return nil, err
		}
		where += " AND " + strings.ReplaceAll(strings.Join(c.parts, " AND "), "f.fix", "x.seq")
		args = append(args, c.args...)
	}
	return all(ctx, t, scan, with+`SELECT x.fix, coalesce((SELECT f.due_at FROM findings f INDEXED BY findings_open_fix_due WHERE f.state = 'open' AND f.due_at > 0 AND f.fix = x.seq AND f.accepted_until <= ?`+on+` ORDER BY f.due_at LIMIT 1), 0),
			EXISTS (SELECT 1 FROM open_by_machine_fix f WHERE f.fix = x.seq AND f.machine IN (SELECT seq FROM machines WHERE internet = 'yes' AND removed_at = 0)`+on+`), `+since+`
		FROM fixes x WHERE `+where, args...)
}

func (t *tx) MachineStates(ctx context.Context) ([]core.MachineState, error) {
	return all(ctx, t, func(row scanner) (m core.MachineState, err error) {
		return m, row.Scan(&m.Machine.ID, &m.Machine.Name, &m.OS, &m.Owner, &m.Kind, &m.Trouble, &m.Versions, at{&m.ReadAt})
	}, "SELECT m.id, m.name, m.os, m.owner, m.kind, "+t.trouble()+", m.version_state, m.last_good_scan_at FROM machines m WHERE m.removed_at = 0 AND m.enabled = 1 ORDER BY m.name, m.id")
}

func (t *tx) MachineLines(ctx context.Context, f core.MachineFilter) ([]core.MachineLine, error) {
	c, err := t.machineConds(f)
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (m core.MachineLine, err error) {
		return m, row.Scan(&m.Machine.ID, &m.Machine.Name, &m.OS, &m.Owner, &m.Kind, &m.Trouble, &m.Versions, at{&m.ReadAt}, &m.Enabled)
	}, "SELECT m.id, m.name, m.os, m.owner, m.kind, "+t.trouble()+", m.version_state, m.last_good_scan_at, m.enabled FROM machines m"+c.where()+" ORDER BY m.name, m.id", c.args...)
}

func (t *tx) MachineEvents(ctx context.Context, machineID string) ([]core.MachineEventRow, error) {
	// The findings of a machine have an index, and so have the events of a finding.
	return all(ctx, t, func(row scanner) (x core.MachineEventRow, err error) {
		var fix string
		var severity int
		err = row.Scan(orEmpty{&x.ScanID}, at{&x.At}, &fix, &x.Opened, &x.Closed, &x.Updated, &x.Ruled, &x.RuledBy, &x.Dropped, &x.Unread, &x.Flaw, &severity)
		x.Fix, _ = core.FixFromStored(fix)
		x.Severity = levelOfRank(severity)
		return x, err
	}, `SELECT (SELECT id FROM scans WHERE seq = g.scan), g.at, (SELECT fix FROM fixes WHERE seq = g.fix), g.opened, g.closed, g.updated, g.ruled, g.ruled_by, g.dropped, g.unread, (SELECT title FROM detections WHERE seq = g.detection), g.severity
		FROM (SELECT e.scan AS scan, e.at AS at, f.fix AS fix, sum(e.kind IN ('opened', 'reopened')) AS opened, sum(e.kind IN ('resolved', 'retired')) AS closed,
				sum(e.kind = 'resolved' AND f.resolution IN ('`+string(core.ResolvedFixedVersion)+`', '`+string(core.ResolvedRelease)+`')) AS updated,
				sum(e.kind = 'resolved' AND e.cause IN ('access', 'content')) AS ruled, max(CASE WHEN e.kind = 'resolved' AND e.cause IN ('access', 'content') THEN e.cause ELSE '' END) AS ruled_by, sum(e.kind = 'retired') AS dropped, sum(f.unread) AS unread, max(f.detection) AS detection, max(`+rankOfFacet+`) AS severity
			FROM findings f JOIN finding_events e INDEXED BY finding_events_finding ON e.finding = f.seq
			WHERE f.machine = (SELECT seq FROM machines WHERE id = ?) AND e.kind IN ('opened', 'reopened', 'resolved', 'retired') GROUP BY e.at, e.scan, f.fix) g ORDER BY g.at`, machineID)
}

// VulnPlaces returns one for each thing, in their order.
func (t *tx) VulnPlaces(ctx context.Context, f core.FindingFilter, things []core.Fix) ([]core.VulnPlace, error) {
	out := make([]core.VulnPlace, len(things))
	rows, err := t.thingsIn(ctx, things)
	if err != nil || len(rows) == 0 {
		return out, err
	}
	query, args, err := t.flawsOfThings(ctx, f, rows, byMachine, true)
	if err != nil {
		return out, err
	}
	on := "on_machine AS MATERIALIZED (SELECT DISTINCT thing, machine FROM (" + query + ")) "
	_, err = all(ctx, t, func(row scanner) (x struct{}, err error) {
		var i, place int
		var m core.MachineRef
		var p core.VulnPlace
		if err = row.Scan(&i, &place, &m.ID, &m.Name, &p.Machines, &p.Paused, &p.NotChecked, &p.Internet); err == nil {
			out[i].Machines, out[i].Paused, out[i].NotChecked, out[i].Internet = p.Machines, p.Paused, p.NotChecked, p.Internet
			out[i].Names = append(out[i].Names, m)
		}
		return x, err
	}, withThings+", "+on+`SELECT * FROM (SELECT o.thing, row_number() OVER (PARTITION BY o.thing ORDER BY m.name, m.id) AS place, m.id, m.name, count(*) OVER w, sum(m.enabled = 0) OVER w, sum(m.enabled = 1 AND `+t.notChecked()+`) OVER w, max(m.internet = 'yes') OVER w
			FROM on_machine o JOIN machines m ON m.seq = o.machine WINDOW w AS (PARTITION BY o.thing)) WHERE place <= `+fmt.Sprint(core.MaxFixNames)+" ORDER BY 1, 2", append([]any{asJSON{rows}}, args...)...)
	if err != nil {
		return out, err
	}
	// Since when, and the dates. The indexes have the first one of each fix.
	_, err = all(ctx, t, func(row scanner) (x struct{}, err error) {
		var i int
		var since, due, rule time.Time
		if err = row.Scan(&i, at{&since}, at{&due}, at{&rule}); err == nil {
			p := &out[i]
			p.FirstSeen, p.DueAt, p.RuleDueAt = first(p.FirstSeen, since), first(p.DueAt, due), first(p.RuleDueAt, rule)
		}
		return x, err
	}, withThings+`SELECT x.thing, coalesce((SELECT f.opened_at FROM findings f INDEXED BY findings_open_fix_opened WHERE f.state = 'open' AND f.fix = x.fix ORDER BY f.opened_at LIMIT 1), 0),
			coalesce((SELECT f.due_at FROM findings f INDEXED BY findings_open_fix_due WHERE f.state = 'open' AND f.due_at > 0 AND f.fix = x.fix AND f.accepted_until <= ?2 ORDER BY f.due_at LIMIT 1), 0),
			coalesce((SELECT f.due_at FROM findings f INDEXED BY findings_open_fix_due WHERE f.state = 'open' AND f.due_at > 0 AND f.fix = x.fix AND f.accepted_until <= ?2 AND f.due_rule != 'person' ORDER BY f.due_at LIMIT 1), 0)
		FROM things x`, asJSON{rows}, ms(t.now))
	if err != nil {
		return out, err
	}
	return out, t.versionsOf(ctx, f, things, rows, out)
}

// unreadVersions are the versions of those fixes, of a list by their numbers and on all machines,
// that also a detection names which no person has read. All others have no second kind.
func (t *tx) unreadVersions(ctx context.Context, fixes []int64) (map[int64]*core.FixVersions, error) {
	out := map[int64]*core.FixVersions{}
	_, err := all(ctx, t, func(row scanner) (x struct{}, err error) {
		var fix int64
		var version string
		var unread bool
		var flaws int
		if err = row.Scan(&fix, &version, &unread, &flaws); err == nil {
			if out[fix] == nil {
				out[fix] = &core.FixVersions{}
			}
			out[fix].Add(version, unread, flaws)
		}
		return x, err
	}, `WITH some(fix) AS MATERIALIZED (SELECT DISTINCT fix FROM findings INDEXED BY findings_open_unread WHERE state = 'open' AND unread = 1 AND fix IN (SELECT value FROM json_each(?)))
		SELECT f.fix, f.fixed_version, f.unread, count(DISTINCT f.detection) FROM some CROSS JOIN findings f INDEXED BY findings_open_fix ON f.fix = some.fix WHERE f.state = 'open' GROUP BY 1, 2, 3`, asJSON{fixes})
	return out, err
}

// versionsOf says which version ends the things, on all machines: the page of one says the same.
func (t *tx) versionsOf(ctx context.Context, f core.FindingFilter, things []core.Fix, rows [][2]int64, out []core.VulnPlace) error {
	f = core.FindingFilter{States: f.States}
	n, quick, err := t.openNumbers(ctx, notClosed(f), byFix, byVersion)
	if err != nil {
		return err
	}
	in := " f.fix IN " + fixesIn(rows)
	if !quick {
		if n.from, n.args, err = t.findingRows(ctx, notClosed(f), "f.fix, f.fixed_version", " AND"+in, "findings_open_fix"); err != nil {
			return err
		}
	}
	fixes, thingOf := make([]int64, len(rows)), map[int64]int{}
	for i, r := range rows {
		fixes[i], thingOf[r[0]] = r[0], int(r[1])
	}
	some, err := t.unreadVersions(ctx, fixes)
	if err != nil {
		return err
	}
	names := make([]core.FixVersions, len(out))
	for fix, v := range some {
		names[thingOf[fix]].AddAll(v)
	}
	if _, err = all(ctx, t, func(row scanner) (x struct{}, err error) {
		var fix int64
		var v string
		if err = row.Scan(&fix, &v); err == nil && some[fix] == nil {
			names[thingOf[fix]].Add(v, false, 0)
		}
		return x, err
	}, "SELECT DISTINCT f.fix, f.fixed_version FROM "+n.from+" WHERE"+in, n.args...); err != nil {
		return err
	}
	for i := range names {
		r := names[i].Reach(things[i].Ecosystem, t.compare)
		out[i].FixedVersion, out[i].Versions, out[i].Unread, out[i].Beyond, out[i].Later = r.Version, r.Versions, r.Unread, r.Beyond, r.Later
	}
	return nil
}

// first is the earlier of two moments. The zero time does not count.
func first(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func (t *tx) VulnOnMachines(ctx context.Context, f core.FindingFilter) ([]core.VulnOnMachine, error) {
	return keep(t, "things on machines", f, "", "", func() ([]core.VulnOnMachine, error) { return t.vulnOnMachines(ctx, f) })
}

func (t *tx) vulnOnMachines(ctx context.Context, f core.FindingFilter) ([]core.VulnOnMachine, error) {
	n, quick, err := t.openNumbers(ctx, f, byMachine, byFix, byAnswer)
	if err != nil {
		return nil, err
	}
	if !quick {
		if n.from, n.args, err = t.findingRows(ctx, f, "f.machine, f.fix, f.facet, f.answer, 1 AS n", "", "findings_open_fix"); err != nil {
			return nil, err
		}
	}
	shut, args, err := t.rowsOf(ctx, f, "f.machine, f.fix, f.facet, f.answer, "+levelOfRow+" AS level", "")
	if err != nil {
		return nil, err
	}
	// What belongs to one thing, and whether somebody can do anything about it, is said in Go.
	things, of := map[core.Fix]int{}, [][3]int64{}
	if _, err := all(ctx, t, func(row scanner) (x struct{}, err error) {
		var seq int64
		var stored string
		err = row.Scan(&seq, &stored)
		f, _ := core.FixFromStored(stored)
		thing := f.Thing()
		if _, known := things[thing]; !known {
			things[thing] = len(things)
		}
		work := int64(1)
		if f.Kind.Waits() {
			work = 0
		}
		of = append(of, [3]int64{seq, int64(things[thing]), work})
		return x, err
	}, "SELECT seq, fix FROM fixes WHERE seq IN (SELECT DISTINCT fix FROM open_by_fix)"); err != nil {
		return nil, err
	}
	// The numbers stand in the order of machine and fix, so the inner groups need no sorting.
	// counting is the worst rating of those whose answer counts.
	counts := fmt.Sprintf(" <= %d", core.AnswerOnlyIf.Place())
	return all(ctx, t, func(row scanner) (x core.VulnOnMachine, err error) {
		var level int
		err = row.Scan(&x.MachineID, &x.Waits, &level, &x.N, &x.Attacked)
		if !x.Waits {
			x.Severity = levelOfRank(level)
		}
		return x, err
	}, "WITH things(fix, thing, work) AS MATERIALIZED (SELECT value ->> 0, value ->> 1, value ->> 2 FROM json_each(?)) SELECT m.id, h.work = 0, CASE h.work WHEN 0 THEN 0 ELSE h.level END AS level, count(*), sum(h.kev) FROM (SELECT g.machine, max(things.work) AS work, coalesce(max(g.counting), max(g.level))"+
		" AS level, max(g.kev) AS kev FROM (SELECT f.machine AS machine, f.fix AS fix, max("+rankOfFacet+") FILTER (WHERE f.answer"+counts+") AS counting, max("+rankOfFacet+") AS level, max("+kevOfFacet+") AS kev FROM "+n.from+" WHERE NOT ("+rowFacets+") GROUP BY f.machine, f.fix UNION ALL SELECT f.machine, f.fix, CASE WHEN f.answer"+counts+" THEN f.level END, f.level, "+kevOfFacet+" FROM "+shut+
		") g JOIN things ON things.fix = g.fix GROUP BY g.machine, things.thing) h JOIN machines m ON m.seq = h.machine GROUP BY 1, 2, 3", append(append([]any{asJSON{of}}, n.args...), args...)...)
}

// eachFlaw has every flaw of a thing once, under its most urgent answer.
const eachFlaw = "SELECT thing, detection, min(answer) AS answer, max(level) AS level, max(kev) AS kev, sum(n) AS n FROM (%s) GROUP BY thing, detection"

func (t *tx) VulnFlawCounts(ctx context.Context, f core.FindingFilter, things []core.Fix) ([]core.VulnFlawCount, error) {
	rows, err := t.thingsIn(ctx, things)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	// A machine has each flaw once, so its numbers are enough. The page of a vulnerability asks
	// for twenty machines one by one.
	by, n, from := byDetection, "count(*)", eachFlaw
	if len(f.Machines) == 1 {
		by, n, from = byMachine, "sum(n)", "%s"
	}
	query, args, err := t.flawsOfThings(ctx, f, rows, by, by == byMachine)
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (c core.VulnFlawCount, err error) {
		var answer, level int
		err = row.Scan(&c.Thing, &answer, &level, &c.Attacked, &c.N)
		c.Answer, c.Severity = core.AnswerAt(answer), levelOfRank(level)
		return c, err
	}, withThings+"SELECT thing, answer, level, kev, "+n+" FROM ("+fmt.Sprintf(from, query)+") GROUP BY 1, 2, 3, 4", append([]any{asJSON{rows}}, args...)...)
}

func (t *tx) VulnFlaws(ctx context.Context, f core.FindingFilter, thing core.Fix) ([]core.VulnFlaw, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return []core.VulnFlaw{}, err
	}
	query, args, err := t.flawsOfThings(ctx, f, rows, byDetection, true)
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (x core.VulnFlaw, err error) {
		var answer, level int
		err = row.Scan(&x.ID, &x.Title, &answer, &level, &x.Attacked, &x.Machines)
		x.Answer, x.Severity = core.AnswerAt(answer), levelOfRank(level)
		return x, err
	}, withThings+"SELECT d.id, d.title, e.answer, e.level, e.kev, e.n FROM ("+fmt.Sprintf(eachFlaw, query)+") e JOIN detections d ON d.seq = e.detection", append([]any{asJSON{rows}}, args...)...)
}

func (t *tx) VulnHosts(ctx context.Context, f core.FindingFilter, thing core.Fix, limit, from int) ([]core.VulnMachine, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return []core.VulnMachine{}, err
	}
	query, args, err := t.flawsOfThings(ctx, f, rows, byMachine, true)
	if err != nil {
		return nil, err
	}
	type host struct {
		core.VulnMachine
		seq    int64
		answer int
	}
	list, err := all(ctx, t, func(row scanner) (h host, err error) {
		var enabled bool
		err = row.Scan(&h.seq, &h.Machine.ID, &h.Machine.Name, &h.OS, &h.Owner, &h.Kind, &enabled, &h.answer, &h.Mixed, &h.CVEs, at{&h.ReadAt}, &h.Trouble, orEmpty{&h.ScanID}, &h.Position)
		h.Paused, h.Applies.Answer = !enabled, core.AnswerAt(h.answer)
		return h, err
	}, withThings+`SELECT m.seq, m.id, m.name, m.os, m.owner, m.kind, m.enabled, e.answer, e.mixed, e.n, m.last_good_scan_at, `+t.trouble()+`, s.id,
			coalesce((SELECT st.position FROM scan_targets st WHERE st.machine_id = m.id AND st.scan_id = s.id LIMIT 1), 0)
		FROM (SELECT machine, min(answer) AS answer, min(answer) != max(answer) AS mixed, sum(n) AS n FROM (`+query+`) GROUP BY machine) e JOIN machines m ON m.seq = e.machine LEFT JOIN scans s ON s.seq = m.last_good_scan
		ORDER BY e.answer, m.name, m.id LIMIT `+fmt.Sprint(cmp.Or(limit, -1))+" OFFSET "+fmt.Sprint(from), append([]any{asJSON{rows}}, args...)...)
	if err != nil {
		return nil, err
	}
	states := conds{}
	if f = notClosed(f); len(f.States) == 1 && f.States[0] == core.FindingOpen {
		states.add("f.accepted_until <= ?", ms(t.now))
	}
	out := make([]core.VulnMachine, len(list))
	for i, h := range list {
		if out[i] = h.VulnMachine; limit == 0 || limit == core.HostsOfReport && i > 0 {
			continue
		}
		var fix string
		// The finding that the answer is about: the worst one with the most urgent answer.
		err := t.db.QueryRowContext(ctx, withThings+"SELECT f.id, d.id, f.installed_version, x.fix FROM things JOIN findings f INDEXED BY findings_open_fix ON f.fix = things.fix JOIN detections d ON d.seq = f.detection JOIN fixes x ON x.seq = f.fix WHERE f.state = 'open' AND f.machine = ? AND f.answer = ?"+
			strings.Replace(states.where(), " WHERE ", " AND ", 1)+" ORDER BY "+kevOfFacet+" DESC, "+rankOfFacet+" DESC, f.urgency DESC, d.id DESC LIMIT 1",
			append([]any{asJSON{rows}, h.seq, h.answer}, states.args...)...).Scan(&out[i].FindingID, &out[i].Flaw, &out[i].Installed, &fix)
		if err != nil {
			return nil, err
		}
		if len(rows) > 1 {
			// What is left to do there is the first of its fixes that somebody can do.
			if fix, err = t.firstFix(ctx, rows, h.seq, thing); err != nil {
				return nil, err
			}
		}
		stored, _ := core.FixFromStored(fix)
		out[i].Part = stored.Kind
	}
	return out, nil
}

func (t *tx) firstFix(ctx context.Context, rows [][2]int64, machine int64, thing core.Fix) (string, error) {
	list, err := all(ctx, t, func(row scanner) (s string, err error) { return s, row.Scan(&s) },
		"SELECT x.fix FROM fixes x WHERE x.seq IN "+fixesIn(rows)+" AND EXISTS (SELECT 1 FROM open_by_machine_fix o WHERE o.machine = ? AND o.fix = x.seq)", machine)
	for _, f := range thing.Parts() {
		if s := core.StoredFix(f); slices.Contains(list, s) {
			return s, err
		}
	}
	return "", err
}

// ruledOutRow is Resolution.RuledOut for a finding f, and repairedOr a number of those findings that
// were repaired, or of all when none was.
const ruledOutRow = "f.resolution IN ('" + string(core.ResolvedRuledOut) + "', '" + string(core.ResolvedNotAffected) + "')"

func repairedOr(what string) string {
	return "coalesce(nullif(" + what + " FILTER (WHERE NOT " + ruledOutRow + "), 0), " + what + ")"
}

func (t *tx) VulnClosedOn(ctx context.Context, thing core.Fix, since time.Time) ([]core.VulnClosed, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return []core.VulnClosed{}, err
	}
	var work []string // what somebody can do. What waits may still be open
	for _, f := range thing.Parts() {
		if !f.Kind.Waits() {
			work = append(work, core.StoredFix(f))
		}
	}
	return all(ctx, t, func(row scanner) (c core.VulnClosed, err error) {
		var fix string
		var level int
		err = row.Scan(&fix, &c.Machine.ID, &c.Machine.Name, at{&c.At}, &c.Version, &c.Resolution, &c.CVEs, &level, &c.Attacked)
		c.Fix, _ = core.FixFromStored(fix)
		c.Severity, c.Machines, c.RuledOut = levelOfRank(level), 1, c.Resolution.RuledOut()
		return c, err
	}, withThings+`SELECT x.fix, m.id, m.name, g.at, coalesce((`+closedVersionOf+`), ''), f.resolution, g.flaws, g.level, g.kev
		FROM (SELECT f.machine AS machine, `+repairedOr("max(f.closed_at)")+` AS at, `+repairedOr("count(DISTINCT f.detection)")+` AS flaws, max(`+rankOfFacet+`) AS level, max(`+kevOfFacet+`) AS kev FROM findings f INDEXED BY findings_closed JOIN things ON things.fix = f.fix
			WHERE f.state IN ('resolved', 'retired') AND f.state = 'resolved' AND f.closed_at >= ?
				AND NOT EXISTS (SELECT 1 FROM open_by_machine_fix o WHERE o.machine = f.machine AND o.fix IN (SELECT seq FROM fixes WHERE fix IN (SELECT value FROM json_each(?))))
			GROUP BY f.machine) g
		JOIN machines m ON m.seq = g.machine AND m.removed_at = 0
		JOIN findings f ON f.seq = (SELECT f.seq FROM findings f JOIN things ON things.fix = f.fix WHERE f.machine = g.machine AND f.state = 'resolved' AND f.closed_at = g.at ORDER BY `+ruledOutRow+` LIMIT 1)
		JOIN fixes x ON x.seq = f.fix ORDER BY g.at DESC, m.name`, asJSON{rows}, ms(since), asJSON{work})
}

// closedVersionOf is the version that the scan has read which closed a finding f.
const closedVersionOf = `SELECT json_extract(s.snapshot, '$.installed_version') FROM finding_events e JOIN snapshots s ON s.seq = e.after WHERE e.finding = f.seq AND e.kind = 'resolved' ORDER BY e.seq DESC LIMIT 1`

func (t *tx) VulnClosedAll(ctx context.Context, f core.FindingFilter, since time.Time) ([]core.VulnClosed, error) {
	f.States, f.ClosedSince = []core.FindingState{core.FindingResolved}, since
	from, args, err := t.findingRows(ctx, f, "f.fix, f.machine, f.closed_at, f.facet, f.detection, f.resolution", "", "")
	if err != nil {
		return nil, err
	}
	return all(ctx, t, func(row scanner) (c core.VulnClosed, err error) {
		var fix string
		var level int
		err = row.Scan(&fix, &c.Machine.ID, &c.Machine.Name, at{&c.At}, &c.Machines, &c.CVEs, &level, &c.Attacked, &c.RuledOut)
		c.Fix, _ = core.FixFromStored(fix)
		c.Severity = levelOfRank(level)
		return c, err
	}, "SELECT (SELECT fix FROM fixes WHERE seq = g.fix), m.id, m.name, g.at, g.machines, g.flaws, g.level, g.kev, g.ruled FROM (SELECT f.fix AS fix, "+repairedOr("max(f.closed_at)")+" AS at, f.machine AS machine, "+repairedOr("count(DISTINCT f.machine)")+" AS machines, "+repairedOr("count(DISTINCT f.detection)")+" AS flaws, max("+
		rankOfFacet+") AS level, max("+kevOfFacet+") AS kev, min("+ruledOutRow+") AS ruled FROM "+from+" GROUP BY f.fix) g JOIN machines m ON m.seq = g.machine ORDER BY g.at DESC", args...)
}

func (t *tx) VulnComments(ctx context.Context, thing core.Fix, limit int) ([]core.Comment, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return []core.Comment{}, err
	}
	// Few things have comments, so the comments are asked which thing they are about.
	return all(ctx, t, scanComment, withThings+"SELECT "+commentColumns+` FROM comments c WHERE c.task IN (SELECT t.seq FROM tasks t JOIN things ON things.fix = t.fix)
			OR c.finding IS NOT NULL AND EXISTS (SELECT 1 FROM findings f JOIN things ON things.fix = f.fix WHERE f.seq = c.finding)
			OR c.exception_id IS NOT NULL AND EXISTS (SELECT 1 FROM exceptions x JOIN findings f ON f.seq = x.finding JOIN things ON things.fix = f.fix WHERE x.id = c.exception_id)
		ORDER BY c.seq DESC LIMIT `+fmt.Sprint(limit), asJSON{rows})
}

// decidedEvents is the condition of the index finding_events_decided.
const decidedEvents = "e.scan IS NULL AND NOT (e.kind = 'work' AND e.reason = 'task') AND e.kind IN ('accepted', 'acceptance_extended', 'acceptance_ended', 'work')"

func (t *tx) VulnDecisions(ctx context.Context, thing core.Fix, limit int) ([]core.VulnEvent, error) {
	rows, err := t.thingsIn(ctx, []core.Fix{thing})
	if err != nil || len(rows) == 0 {
		return []core.VulnEvent{}, err
	}
	return all(ctx, t, func(row scanner) (e core.VulnEvent, err error) {
		var kind core.EventKind
		var reason, note string
		err = row.Scan(at{&e.At}, &kind, fromJSON{&e.By}, &reason, &e.Alarm, &note, &e.Flaw, &e.Machine)
		switch kind {
		case core.EventAccepted, core.EventAcceptanceExtended:
			e.Kind, e.Text = core.VulnAcceptedNow, reason
		case core.EventAcceptanceEnded:
			e.Kind = core.VulnOpenedAgain
		default:
			e.Kind, e.Text = core.VulnNoted, note
		}
		return e, err
	}, withThings+`, decided AS (SELECT e.at, e.kind, e.by_actor, min(e.seq) AS one, count(DISTINCT f.detection) AS flaws, count(DISTINCT f.machine) AS machines FROM finding_events e INDEXED BY finding_events_decided JOIN findings f ON f.seq = e.finding
			WHERE `+decidedEvents+` AND f.fix IN (SELECT fix FROM things)
				AND (e.kind != 'work' OR e.work_json != '' AND coalesce(e.work_json ->> '$.before.note', '') != coalesce(e.work_json ->> '$.after.note', '') AND e.work_json ->> '$.after.note' != '')
			GROUP BY e.at, e.kind, e.by_actor ORDER BY e.at DESC LIMIT `+fmt.Sprint(limit)+`)
		SELECT e.at, e.kind, e.by_actor, e.reason, coalesce(a.snapshot ->> '$.false_alarm', 0), CASE e.kind WHEN 'work' THEN e.work_json ->> '$.after.note' ELSE '' END,
			CASE WHEN d.flaws = 1 AND EXISTS (SELECT 1 FROM findings o WHERE o.fix IN (SELECT fix FROM things) AND o.detection != f.detection) THEN (SELECT id FROM detections WHERE seq = f.detection) ELSE '' END,
			CASE WHEN d.machines = 1 AND EXISTS (SELECT 1 FROM findings o WHERE o.fix IN (SELECT fix FROM things) AND o.machine != f.machine) THEN (SELECT name FROM machines WHERE seq = f.machine) ELSE '' END
		FROM decided d JOIN finding_events e ON e.seq = d.one JOIN findings f ON f.seq = e.finding LEFT JOIN snapshots a ON a.seq = e.after ORDER BY e.at DESC`, asJSON{rows})
}

// VulnHistory goes over all spans once. They are grouped by what is alike first: nearly all
// findings of a fix on alike machines began and ended on the same days.
func (t *tx) VulnHistory(ctx context.Context, days []core.Day) ([]core.SeverityCounts, error) {
	out := make([]core.SeverityCounts, len(days))
	if len(days) == 0 {
		return out, nil
	}
	number := func(d core.Day) int64 { return d.Time().UnixMilli() / 86_400_000 }
	type worst struct{ counting, any int } // ranks, -1 for none
	type key struct {
		thing core.Fix
		day   int
	}
	found := map[key]*worst{}
	_, err := all(ctx, t, func(row scanner) (x struct{}, err error) {
		var stored string
		var f facet
		var answerThen int
		var from, to int64
		if err = row.Scan(&stored, &f, &answerThen, &from, &to); err != nil {
			return x, err
		}
		fix, _ := core.FixFromStored(stored)
		if fix.Kind.Waits() {
			return x, nil
		}
		thing, answer := fix.Thing(), core.AnswerAt(answerThen)
		for i, d := range days {
			if n := number(d); from > n || to <= n {
				continue
			}
			w := found[key{thing, i}]
			if w == nil {
				w = &worst{-1, -1}
				found[key{thing, i}] = w
			}
			if w.any = max(w.any, f.rank()); answer.Counts() {
				w.counting = max(w.counting, f.rank())
			}
		}
		return x, nil
	}, `SELECT (SELECT fix FROM fixes WHERE seq = g.fix), g.facet, g.answer, g.start_day, g.end_day FROM (
			SELECT DISTINCT f.fix AS fix, s.facet AS facet, f.answer AS answer, s.start_day AS start_day, s.end_day AS end_day FROM finding_spans s JOIN findings f ON f.seq = s.finding
			WHERE s.accepted = 0 AND s.end_day > ?) g`, number(days[0]))
	if err != nil {
		return out, err
	}
	for k, w := range found {
		level := w.counting
		if level < 0 {
			level = w.any
		}
		out[k.day].Add(levelOfRank(level))
	}
	return out, nil
}

func (t *tx) FirstScanDay(ctx context.Context) (core.Day, error) {
	when, err := t.FirstScanAt(ctx)
	if err != nil || when.IsZero() {
		return "", err
	}
	return core.DayOf(when), nil
}

func (t *tx) FirstScanAt(ctx context.Context) (when time.Time, err error) {
	return when, t.db.QueryRowContext(ctx, "SELECT coalesce(min(finished_at), 0) FROM scans INDEXED BY scans_finished WHERE finished_at > 0 AND kind = 'scan'").Scan(at{&when})
}

func (t *tx) RequestsOfFix(ctx context.Context, key string) ([]core.Request, error) {
	return all(ctx, t, scanRequest, "SELECT "+requestColumns+" FROM "+requestFrom+" WHERE q.kind = 'accept' AND q.fix_key = ? ORDER BY q.at DESC, q.id", key)
}
