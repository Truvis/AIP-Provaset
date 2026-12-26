package store

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Groups of findings in one or two levels. Whatever the number of groups, a
// page asks one question for their numbers, one for what is late and one for
// their machines. The numbers come from the tables open_by_... when these can
// answer the filter, and from an index over the open findings otherwise.

const scansByID = "SELECT seq FROM scans WHERE id IN (SELECT value FROM json_each(?))"

// dueSpan is core.DueSpanOf in SQL.
func (t *tx) dueSpan() string {
	when := func(days int) string { return strconv.FormatInt(ms(t.now.AddDate(0, 0, days)), 10) }
	return "CASE WHEN f.due_at = 0 THEN 'none' WHEN f.due_at <= " + when(0) + " THEN 'late' WHEN f.due_at <= " + when(7) + " THEN 'week' WHEN f.due_at <= " + when(30) + " THEN 'month' ELSE 'later' END"
}

// level is one level of the groups in SQL. The rows are grouped by key, which is
// a number where there is one: SQLite compares numbers much faster than texts.
// shown is the key that a page has, and name what stands behind it. Both are
// read once for each group, from the table in outer.
type level struct {
	key   string
	joins []string
	shown string // "" when it is key
	name  string // "" for none
	outer string // the join, with # for the column that has key
}

const joinMachines = "JOIN machines m ON m.seq = f.machine"

// attackShown is the word for the number that answerOf gives.
var attackShown = func() string {
	text := "CASE #"
	for i, a := range attackNumbers {
		text += " WHEN " + strconv.Itoa(i) + " THEN '" + string(a) + "'"
	}
	return text + " END"
}()

// levels are the two levels of a query. Of the flaws of an answer about attacks
// the answer is looked up once for each flaw and not for each finding: beside the
// flaw it is enough to group by the mark of the finding.
func (t *tx) levels(by, then core.GroupBy, owned bool) (a, b level) {
	a, b = t.level(by, owned), t.level(then, owned)
	mark := func(flaw string) level {
		return level{key: kevOfFacet, shown: strings.Replace(attackShown, "CASE #", "CASE CASE WHEN # = 1 THEN 3 ELSE min(coalesce(lak.answer, 0), 2) END", 1), outer: "LEFT JOIN attack_states lak ON lak.detection = q." + flaw}
	}
	switch {
	case by == core.ByAttacks && then == core.ByDetection:
		a = mark("s")
	case by == core.ByDetection && then == core.ByAttacks:
		b = mark("k")
	}
	return a, b
}

func (t *tx) level(by core.GroupBy, ownedFindings bool) level {
	switch by {
	case core.ByOwner:
		key := "m.owner"
		if ownedFindings {
			key = "(CASE WHEN f.owner != '' THEN f.owner ELSE m.owner END) COLLATE NOCASE"
		}
		return level{key: key, joins: []string{joinMachines}}
	case core.ByUnit:
		return level{key: "coalesce(substr(u.tag, 6), '') COLLATE NOCASE", joins: []string{"LEFT JOIN machine_tags u ON u.machine = f.machine AND u." + strings.Replace(unitTags, "AND tag", "AND u.tag", 1)}}
	case core.ByTag:
		return level{key: "coalesce(g.tag, '') COLLATE NOCASE", joins: []string{"LEFT JOIN machine_tags g ON g.machine = f.machine"}}
	case core.ByMachine:
		return level{key: "f.machine", shown: "lm.id", name: "lm.name", outer: "JOIN machines lm ON lm.seq = #"}
	case core.BySystem:
		return level{key: "m.os", joins: []string{joinMachines}}
	case core.ByProduct:
		// LIMIT keeps the name of a package from being computed for every row.
		return level{key: "xp.package", joins: []string{"JOIN (SELECT x.seq, " + packageOfFix + " AS package FROM fixes x LIMIT -1) xp ON xp.seq = f.fix"}}
	case core.ByFix:
		return level{key: "f.fix", shown: "lx.fix", outer: "JOIN fixes lx ON lx.seq = #"}
	case core.ByAttacks:
		return level{key: answerOf, joins: []string{joinAttacks}, shown: attackShown}
	case core.ByDue:
		return level{key: t.dueSpan()}
	case core.ByScan:
		return level{key: "p.start_scan", shown: "coalesce(ls.id, '')", joins: []string{"LEFT JOIN finding_spans p ON p.finding = f.seq AND p.start_at = f.opened_at"}, outer: "LEFT JOIN scans ls ON ls.seq = #"}
	case core.ByDetection:
		return level{key: "f.detection", shown: "ld.id", name: "ld.title", outer: "JOIN detections ld ON ld.seq = #"}
	}
	return level{key: "''"}
}

// show wraps a query with the columns k and s into one that has their shown
// keys first. columns come after them, from the alias q. When named is set, the
// name of the innermost level is the third one.
func show(a, b level, inner, columns string, named bool) string {
	place := func(l level, column string) (string, string) {
		if l.shown == "" {
			return "q." + column, ""
		}
		return strings.ReplaceAll(l.shown, "#", "q."+column), " " + strings.ReplaceAll(l.outer, "#", "q."+column)
	}
	first, join := place(a, "k")
	second, more := place(b, "s")
	if named {
		name := cmp.Or(b.name, a.name, "''")
		if b.key != "''" { // that of the first level is not asked for
			name = cmp.Or(b.name, "''")
		}
		columns = name + ", " + columns
	}
	return "SELECT " + first + ", " + second + ", " + columns + " FROM (" + inner + ") q" + join + more
}

// source is a FROM clause with the alias f that a level can use.
type source struct {
	from string
	args []any
	// owned is true when f has the owner of a finding, whole when it has every
	// finding with all columns that a level needs.
	owned, whole bool
	// late leaves only the findings whose date has passed. The source is a whole one.
	late bool
}

// rawColumns are the columns of findings that every level can use. An
// exception that ran out does not count, whether its end was recorded or not.
func (t *tx) rawColumns() string {
	now := strconv.FormatInt(ms(t.now), 10)
	return "f.seq, f.machine, f.fix, f.detection, f.owner, f.due_at, f.opened_at, CASE WHEN f.accepted_until > 0 AND f.accepted_until <= " + now + " THEN f.facet - f.facet % 3 ELSE f.facet END AS facet, 1 AS n, f.due_at > 0 AND f.due_at <= " + now + " AND f.accepted_until <= " + now + " AS late"
}

func (t *tx) raw(ctx context.Context, f core.FindingFilter) (source, error) {
	from, args, err := t.findingRows(ctx, f, t.rawColumns(), "", "")
	return source{from: from, args: args, owned: true, whole: true}, err
}

// sources are where the numbers of a filter come from. The second one, when
// there is one, has the findings with an owner of their own: the first one
// counts them for the owner of the machine.
func (t *tx) sources(ctx context.Context, f core.FindingFilter, by, then core.GroupBy) (main source, owned *source, err error) {
	var columns []string
	need := func(column string) {
		if !slices.Contains(columns, column) {
			columns = append(columns, column)
		}
	}
	for _, g := range []core.GroupBy{by, then} {
		switch g {
		case core.ByDue, core.ByScan:
			main, err = t.raw(ctx, f)
			return main, nil, err
		case core.ByAttacks, core.ByDetection:
			need(byDetection)
		case core.ByProduct, core.ByFix:
			need(byFix)
		case core.ByOwner, core.ByUnit, core.ByTag, core.ByMachine, core.BySystem:
			need(byMachine)
		}
	}
	n, ok, err := t.openNumbers(ctx, f, columns...)
	if err != nil {
		return main, nil, err
	}
	if !ok {
		main, err = t.raw(ctx, f)
		return main, nil, err
	}
	main = source{from: n.from, args: n.args}
	if by != core.ByOwner && then != core.ByOwner {
		return main, nil, nil
	}
	some, err := t.someOwned(ctx)
	if err != nil || !some {
		return main, nil, err
	}
	// Four questions then make the numbers. With few findings the tables are nearly
	// as long as the list of the findings, and one look at all of these is faster.
	few, err := t.few(ctx)
	if err != nil {
		return main, nil, err
	}
	if few {
		main, err = t.raw(ctx, f)
		return main, nil, err
	}
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return main, nil, err
	}
	for _, p := range parts {
		if !p.closed && !p.empty {
			owned = &source{from: "(SELECT " + t.rawColumns() + " FROM findings f INDEXED BY findings_open_owned" + p.where.where() + " AND f.owner != '') f", args: p.where.args, owned: true}
		}
	}
	return main, owned, nil
}

// fewFindings is how many open findings are read faster than their numbers are
// corrected.
var fewFindings = 100_000

func (t *tx) few(ctx context.Context) (bool, error) {
	var open int
	err := t.db.QueryRowContext(ctx, "SELECT coalesce(sum(n), 0) FROM open_by_fix").Scan(&open)
	return open < fewFindings, err
}

func joinsOf(levels ...level) string {
	var out []string
	for _, l := range levels {
		for _, j := range l.joins {
			if !slices.Contains(out, j) {
				out = append(out, j)
			}
		}
	}
	return " " + strings.Join(out, " ")
}

// fixKeyOf turns the stored form of an update into the key of its address.
func fixKeyOf(by core.GroupBy, key string) string {
	if by != core.ByFix {
		return key
	}
	fix, _ := core.FixFromStored(key)
	return fix.Key()
}

func (t *tx) GroupCells(ctx context.Context, f core.FindingFilter, by, then core.GroupBy) ([]core.GroupCell, error) {
	return keep(t, "cells", f, by, then, func() ([]core.GroupCell, error) { return t.groupCells(ctx, f, by, then, true) })
}

// GroupNumbers is GroupCells for one level without what is late: to find that takes a
// look at every finding, while the rest mostly stands in the tables of numbers.
func (t *tx) GroupNumbers(ctx context.Context, f core.FindingFilter, by core.GroupBy) ([]core.GroupCell, error) {
	return keep(t, "numbers", f, by, core.ByNothing, func() ([]core.GroupCell, error) { return t.groupNumbers(ctx, f, by) })
}

func (t *tx) groupNumbers(ctx context.Context, f core.FindingFilter, by core.GroupBy) ([]core.GroupCell, error) {
	if by == core.ByDue && slices.Equal(f.States, []core.FindingState{core.FindingOpen}) {
		if rest := f; len(core.EncodeFindingFilter(withoutStates(rest))) == 0 && f.TaskID == "" && len(f.Fixes)+len(f.Detections) == 0 {
			return t.dueNumbers(ctx)
		}
	}
	return t.groupCells(ctx, f, by, core.ByNothing, false)
}

func withoutStates(f core.FindingFilter) core.FindingFilter {
	f.States = nil
	return f
}

// dueNumbers counts all open findings by their dates, in the index of the dates.
// What is not in it has none.
func (t *tx) dueNumbers(ctx context.Context) ([]core.GroupCell, error) {
	const seen = "f.facet / 72 * 72 + f.facet / 6 % 2 * 6"
	now := ms(t.now)
	due, err := t.packed(ctx, core.ByDue, "", true)
	if err != nil {
		return nil, err
	}
	spans, _ := due.names(ctx, nil)
	numbers := map[[2]int]int{} // by the span and the facet
	ask := func(sign int, query string, args ...any) error {
		return each(ctx, t, func(r scanner) error {
			var k, n int
			err := r.Scan(&k, &n)
			numbers[[2]int{k / facets, k % facets}] += n
			if sign < 0 {
				numbers[[2]int{0, k % facets}] -= n
			}
			return err
		}, query, args...)
	}
	// All of them, first as if none had a date.
	if err := ask(1, "SELECT "+seen+", sum(f.n) FROM open_by_fix f WHERE f.facet % 3 = 0 GROUP BY 1"); err != nil {
		return nil, err
	}
	// An exception whose end has passed and is not recorded yet counts as open.
	if err := ask(1, "SELECT "+seen+", count(*) FROM findings f INDEXED BY findings_open_covered WHERE f.state = 'open' AND f.accepted_until > 0 AND f.accepted_until <= ? AND f.facet % 3 != 0 GROUP BY 1", now); err != nil {
		return nil, err
	}
	if err := ask(-1, "SELECT "+due.number+" * "+strconv.Itoa(facets)+" + "+seen+", count(*) FROM findings f INDEXED BY findings_open_due WHERE f.state = 'open' AND f.due_at > 0 AND f.accepted_until <= ? GROUP BY 1", now); err != nil {
		return nil, err
	}
	var out []core.GroupCell
	for k, n := range numbers {
		if f := facet(k[1]); n > 0 {
			out = append(out, core.GroupCell{Key: spans[k[0]], Verdict: f.shown(), KEV: f.kev(), N: n})
		}
	}
	return out, nil
}

func (t *tx) groupCells(ctx context.Context, f core.FindingFilter, by, then core.GroupBy, withLate bool) ([]core.GroupCell, error) {
	main, owned, err := t.sources(ctx, f, by, then)
	if err != nil {
		return nil, err
	}
	var out []core.GroupCell
	if owned == nil {
		out, err = t.packedCells(ctx, main, by, then)
	} else {
		out, err = t.correctedCells(ctx, main, *owned, by, then)
	}
	if err != nil {
		return nil, err
	}
	if !withLate || main.whole || len(f.States) > 0 && !slices.Contains(f.States, core.FindingOpen) {
		return out, nil // counted already. What an exception covers is not late
	}
	// With few findings one look over all of them is quicker than the index of the
	// dates, which does not have every column.
	late := f
	few, err := t.few(ctx)
	if err != nil {
		return nil, err
	}
	late.Overdue = !few
	s, err := t.raw(ctx, late)
	if err != nil {
		return nil, err
	}
	s.late = true
	list, err := t.packedCells(ctx, s, by, then)
	for _, c := range list {
		out = append(out, core.GroupCell{Key: c.Key, Sub: c.Sub, Late: c.Late})
	}
	return out, err
}

// correctedCells counts with the numbers of the machines, and moves the findings
// with an owner of their own from the owner of the machine to this one.
func (t *tx) correctedCells(ctx context.Context, main, owned source, by, then core.GroupBy) ([]core.GroupCell, error) {
	type cell struct {
		key, sub string
		facet    facet
	}
	numbers := map[cell][2]int{} // findings, and the highest priority
	var order []cell
	// One of the spellings of an owner, a unit or a tag stands for all.
	spelled := map[string]string{}
	fold := func(g core.GroupBy, key string) string {
		k := core.FoldKey(g, key)
		if _, known := spelled[k]; !known {
			spelled[k] = key
		}
		return k
	}
	// Of a facet the groups need the verdict, the attacks and the exception. The
	// rank stays in it: what is taken away must not leave its priority behind.
	const seen = "f.facet - f.facet / 3 % 2 * 3"
	count := func(s source, owned bool, sign int) error {
		a, b := t.levels(by, then, owned)
		return each(ctx, t, func(r scanner) error {
			var c cell
			var n, rank int
			err := r.Scan(&c.key, &c.sub, &c.facet, &n, &rank)
			c.key, c.sub = fold(by, c.key), fold(then, c.sub)
			if _, known := numbers[c]; !known {
				order = append(order, c)
			}
			numbers[c] = [2]int{numbers[c][0] + sign*n, max(numbers[c][1], rank)}
			return err
		}, show(a, b, "SELECT "+a.key+" AS k, "+b.key+" AS s, "+seen+" AS facet, sum(f.n) AS n, max("+rankOfFacet+") AS rank FROM "+s.from+joinsOf(a, b)+" GROUP BY 1, 2, 3", "q.facet, q.n, q.rank", false), s.args...)
	}
	if err := count(main, main.owned, 1); err != nil {
		return nil, err
	}
	if err := count(owned, false, -1); err != nil {
		return nil, err
	}
	if err := count(owned, true, 1); err != nil {
		return nil, err
	}
	out := make([]core.GroupCell, 0, len(order))
	for _, c := range order {
		if n := numbers[c]; n[0] > 0 {
			x := c.facet.cell(n[0], 0, n[1])
			x.Key, x.Sub = fixKeyOf(by, spelled[c.key]), fixKeyOf(then, spelled[c.sub])
			out = append(out, x)
		}
	}
	return out, nil
}

// cell is a cell of groups with the facet and the highest rank of its findings.
func (f facet) cell(n, late, rank int) core.GroupCell {
	return core.GroupCell{Verdict: f.shown(), Priority: levelOfRank(rank), KEV: f.kev(), Exception: []core.ExceptionKind{"", core.ExceptionAcceptedRisk, core.ExceptionFalseAlarm}[f.exception()], N: n, Late: late}
}

// machineScope are the enabled machines that a filter of findings names.
func (t *tx) machineScope(f core.FindingFilter) conds {
	var c conds
	c.add("m.removed_at = 0")
	if len(f.Machines) > 0 {
		c.add("m.id IN (SELECT value FROM json_each(?))", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		c.add("m.seq IN ("+machinesByTag+")", asJSON{f.Tags})
	}
	if len(f.Owners) > 0 || f.NoOwner {
		c.add("(m.owner IN (SELECT value COLLATE NOCASE FROM json_each(?)) AND m.owner != '' OR ? AND m.owner = '')", asJSON{notNil(f.Owners)}, f.NoOwner)
	}
	if f.Internet != "" {
		c.add("m.internet = ?", string(f.Internet))
	}
	placeConds(&c, "m.seq", f)
	return c
}

// notChecked is true for a machine without a current answer.
func (t *tx) notChecked() string { return "(" + t.trouble() + ") != ''" }

// The machines of a group: those that are scanned, those of them without a current
// answer, and those that nobody scans.
func (t *tx) sizeColumns() string {
	return "count(*) FILTER (WHERE m.enabled = 1) AS machines, count(*) FILTER (WHERE m.enabled = 1 AND " + t.notChecked() + ") AS bad, count(*) FILTER (WHERE m.enabled = 0) AS off"
}

func (t *tx) GroupSizes(ctx context.Context, f core.FindingFilter, by, then core.GroupBy) ([]core.GroupSize, error) {
	return keep(t, "sizes", f, by, then, func() ([]core.GroupSize, error) { return t.groupSizes(ctx, f, by, then) })
}

func (t *tx) groupSizes(ctx context.Context, f core.FindingFilter, by, then core.GroupBy) ([]core.GroupSize, error) {
	scan := func(row scanner) (s core.GroupSize, err error) {
		err = row.Scan(&s.Key, &s.Sub, &s.Name, &s.Machines, &s.NotChecked, &s.Paused)
		s.Key, s.Sub = fixKeyOf(by, s.Key), fixKeyOf(then, s.Sub)
		return s, err
	}
	scope := t.machineScope(f)
	if then == core.ByNothing && (by == core.ByOwner || by == core.ByUnit || by == core.ByTag || by == core.ByMachine || by == core.BySystem) {
		l, one := t.levels(by, then, false)
		ofMachine := func(text string) string {
			return strings.ReplaceAll(strings.ReplaceAll(text, joinMachines, ""), "f.machine", "m.seq")
		}
		return all(ctx, t, scan, show(l, one, "SELECT "+ofMachine(l.key)+" AS k, '' AS s, "+t.sizeColumns()+" FROM machines m"+ofMachine(joinsOf(l))+scope.where()+" GROUP BY 1", "q.machines, q.bad, q.off", true), scope.args...)
	}
	main, owned, err := t.sources(ctx, f, by, then)
	if err != nil {
		return nil, err
	}
	if owned != nil { // a machine can then be in the groups of two owners
		if main, err = t.raw(ctx, f); err != nil {
			return nil, err
		}
	}
	if by == core.ByNothing {
		var s core.GroupSize
		if main.from, main.args, err = t.withFindings(ctx, f); err != nil {
			return nil, err
		}
		if err := t.db.QueryRowContext(ctx, "SELECT count(DISTINCT f.machine) FROM "+main.from, main.args...).Scan(&s.Machines); err != nil {
			return nil, err
		}
		return []core.GroupSize{s}, t.db.QueryRowContext(ctx, "SELECT bad, off FROM (SELECT "+t.sizeColumns()+" FROM machines m"+scope.where()+")", scope.args...).Scan(&s.NotChecked, &s.Paused)
	}
	// The number of a machine is in every row that the numbers tables give for a
	// group of machines only when it was asked for.
	if !main.owned {
		if main, err = t.byMachineToo(ctx, f, by, then); err != nil {
			return nil, err
		}
	}
	if list, ok, err := t.packedSizes(ctx, main, by, then); err != nil || ok {
		return list, err
	}
	a, b := t.levels(by, then, main.owned)
	return all(ctx, t, scan, show(a, b, "SELECT k, s, count(*) AS machines, count(*) FILTER (WHERE machine IN (SELECT m.seq FROM machines m WHERE m.enabled = 1 AND "+t.notChecked()+")) AS bad, count(*) FILTER (WHERE machine IN (SELECT seq FROM machines WHERE enabled = 0)) AS off FROM (SELECT "+a.key+" AS k, "+b.key+" AS s, f.machine AS machine FROM "+
		main.from+joinsOf(a, b)+" GROUP BY 1, 2, 3) GROUP BY 1, 2", "q.machines, q.bad, q.off", true), main.args...)
}

// withFindings are the machines with a finding of a filter.
func (t *tx) withFindings(ctx context.Context, f core.FindingFilter) (string, []any, error) {
	n, ok, err := t.openNumbers(ctx, f, byMachine)
	if err != nil || ok {
		return n.from, n.args, err
	}
	s, err := t.raw(ctx, f)
	return s.from, s.args, err
}

// byMachineToo is a source in which every row has its machine.
func (t *tx) byMachineToo(ctx context.Context, f core.FindingFilter, by, then core.GroupBy) (source, error) {
	if slices.ContainsFunc([]core.GroupBy{by, then}, func(g core.GroupBy) bool { return g == core.ByAttacks || g == core.ByDetection }) {
		return t.raw(ctx, f) // the answer belongs to the flaw, and no table has flaw and machine
	}
	columns := []string{byMachine}
	if slices.ContainsFunc([]core.GroupBy{by, then}, func(g core.GroupBy) bool { return g == core.ByFix || g == core.ByProduct }) {
		columns = append(columns, byFix)
	}
	n, ok, err := t.openNumbers(ctx, f, columns...)
	if err != nil || ok {
		return source{from: n.from, args: n.args}, err
	}
	return t.raw(ctx, f)
}

func (t *tx) FirstOf(ctx context.Context, filters []core.FindingFilter, each int) ([][]core.Finding, error) {
	out := make([][]core.Finding, len(filters))
	var queries []string
	var args []any
	for i, f := range filters {
		parts, err := t.findingParts(ctx, f)
		if err != nil {
			return nil, err
		}
		for _, p := range parts {
			if p.closed || p.empty {
				continue
			}
			queries = append(queries, "SELECT * FROM (SELECT "+strconv.Itoa(i)+" AS g, f.urgency AS k, f.seq FROM findings f"+indexed(p.index)+p.where.where()+" ORDER BY f.urgency DESC, f.seq DESC LIMIT "+strconv.Itoa(each)+")")
			args = append(args, p.where.args...)
		}
	}
	if len(queries) == 0 {
		return out, nil
	}
	type placed struct {
		g int
		f core.Finding
	}
	list, err := all(ctx, t, func(row scanner) (x placed, err error) {
		x.f, err = t.scanFinding(followed{row, []any{&x.g}})
		return x, err
	}, "SELECT "+findingColumns+", p.g FROM ("+strings.Join(queries, " UNION ALL ")+") p CROSS JOIN "+strings.Replace(findingFrom, "findings f JOIN", "findings f ON f.seq = p.seq JOIN", 1)+" ORDER BY p.g, p.k DESC, p.seq DESC", args...)
	for _, x := range list {
		out[x.g] = append(out[x.g], x.f)
	}
	return out, err
}

func (t *tx) BoardMachines(ctx context.Context, tag, owner string, paused bool) ([]core.BoardMachine, error) {
	n, _, err := t.openNumbers(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, byMachine)
	if err != nil {
		return nil, err
	}
	// What gets no fixes any more is "exposed" too, and it is no flaw with a number.
	ended, _, err := t.openNumbers(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, FixKinds: []core.FixKind{core.FixRelease}, Verdicts: []model.Verdict{model.VerdictExposed}}, byMachine)
	if err != nil {
		return nil, err
	}
	var where conds
	where.add("m.enabled = ? AND m.removed_at = 0", !paused)
	if tag != "" {
		where.add("m.seq IN (SELECT machine FROM machine_tags WHERE tag = ?)", tag)
	}
	if owner != "" {
		where.add("m.owner = ?", owner)
	}
	sum := func(cond string) string { return "sum(f.n) FILTER (WHERE " + cond + ")" }
	used, not := kevOfFacet+" = 1", kevOfFacet+" = 0"
	safe := facetVerdictNumber(model.VerdictAffectedNotExposed)
	return all(ctx, t, func(row scanner) (m core.BoardMachine, err error) {
		err = row.Scan(&m.Machine.ID, &m.Machine.Name, &m.Owner, &m.OS, names{&m.Tags}, &m.Trouble, at{&m.ReadAt}, &m.Uncovered, &m.OldCode, &m.ReadLess, &m.ExposedUsed, &m.Exposed, &m.VersionUsed, &m.Version, &m.Undecided, &m.NotExposed, &m.Ended)
		m.Checked, m.Read, m.Paused, m.Exposed = m.Trouble == core.TroubleNone, !m.ReadAt.IsZero(), paused, m.Exposed-m.Ended
		return m, err
	}, `SELECT m.id, m.name, m.owner, m.os, (SELECT json_group_array(tag ORDER BY tag) FROM machine_tags WHERE machine = m.seq), `+t.trouble()+`, m.last_good_scan_at, `+uncovered+`, m.old_programs_json != '', m.access_level = 'reduced' AND m.lost_json != '[]',
			coalesce(n.a, 0), coalesce(n.b, 0), coalesce(n.c, 0), coalesce(n.d, 0), coalesce(n.e, 0), coalesce(n.g, 0), coalesce(e.n, 0)
		FROM machines m LEFT JOIN (SELECT f.machine, `+sum(exposedFacet+" AND "+used)+` AS a, `+sum(exposedFacet+" AND "+not)+` AS b, `+sum(versionFacet+" AND "+used)+` AS c, `+sum(versionFacet+" AND "+not)+` AS d,
				`+sum("f.facet < 288 AND f.facet / 72 != "+safe)+` AS e, `+sum("f.facet / 72 = "+safe)+` AS g FROM `+n.from+` GROUP BY f.machine) n ON n.machine = m.seq
			LEFT JOIN (SELECT f.machine, sum(f.n) AS n FROM `+ended.from+` GROUP BY f.machine) e ON e.machine = m.seq`+where.where()+` ORDER BY m.name, m.id`, slices.Concat(n.args, ended.args, where.args)...)
}

// facetVerdictNumber is the place of a verdict in a facet, as text.
func facetVerdictNumber(v model.Verdict) string {
	return strconv.Itoa(slices.Index(facetVerdicts, v))
}
