package store

import (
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

// level is one level of the groups in SQL: the key, what has to be joined for
// it, and where the name of the innermost key is.
type level struct {
	key, name string
	joins     []string
}

const joinMachines = "JOIN machines m ON m.seq = f.machine"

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
		return level{key: "m.id", name: "m.name", joins: []string{joinMachines}}
	case core.BySystem:
		return level{key: "m.os", joins: []string{joinMachines}}
	case core.ByProduct:
		return level{key: packageOfFix, joins: []string{"JOIN fixes x ON x.seq = f.fix"}}
	case core.ByFix:
		return level{key: "x.fix", joins: []string{"JOIN fixes x ON x.seq = f.fix"}}
	case core.ByAttacks:
		return level{key: "CASE " + kevOfFacet + " WHEN 1 THEN '" + string(core.AttackUsed) + "' ELSE '" + string(core.AttackNotKnown) + "' END"}
	case core.ByDue:
		return level{key: t.dueSpan()}
	case core.ByScan:
		return level{key: "coalesce(s.id, '')", joins: []string{"LEFT JOIN finding_spans p ON p.finding = f.seq AND p.start_at = f.opened_at LEFT JOIN scans s ON s.seq = p.start_scan"}}
	case core.ByDetection:
		return level{key: "d.id", name: "d.title", joins: []string{"JOIN detections d ON d.seq = f.detection"}}
	}
	return level{key: "''"}
}

// source is a FROM clause with the alias f that a level can use.
type source struct {
	from string
	args []any
	// owned is true when f has the owner of a finding.
	owned bool
}

// rawColumns are the columns of findings that every level can use. An
// exception that ran out does not count, whether its end was recorded or not.
func (t *tx) rawColumns() string {
	now := strconv.FormatInt(ms(t.now), 10)
	return "f.seq, f.machine, f.fix, f.detection, f.owner, f.due_at, f.opened_at, CASE WHEN f.accepted_until > 0 AND f.accepted_until <= " + now + " THEN f.facet - f.facet % 3 ELSE f.facet END AS facet, 1 AS n"
}

func (t *tx) raw(ctx context.Context, f core.FindingFilter) (source, error) {
	from, args, err := t.findingRows(ctx, f, t.rawColumns(), "", "")
	return source{from, args, true}, err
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
		case core.ByDue, core.ByScan, core.ByDetection:
			main, err = t.raw(ctx, f)
			return main, nil, err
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
	type cell struct {
		key, sub string
		facet    facet
	}
	numbers := map[cell]int{}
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
	add := func(c cell, n int) {
		c.key, c.sub = fold(by, c.key), fold(then, c.sub)
		if _, known := numbers[c]; !known {
			order = append(order, c)
		}
		numbers[c] += n
	}
	count := func(s source, owned bool, sign int) error {
		a, b := t.level(by, owned), t.level(then, owned)
		rows, err := t.db.QueryContext(ctx, "SELECT "+a.key+" AS k, "+b.key+" AS s, f.facet, sum(f.n) FROM "+s.from+joinsOf(a, b)+" GROUP BY 1, 2, 3", s.args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c cell
			var n int
			if err := rows.Scan(&c.key, &c.sub, &c.facet, &n); err != nil {
				return err
			}
			add(c, sign*n)
		}
		return rows.Err()
	}
	main, owned, err := t.sources(ctx, f, by, then)
	if err != nil {
		return nil, err
	}
	if err := count(main, main.owned, 1); err != nil {
		return nil, err
	}
	if owned != nil { // from the owner of the machine to their own
		if err := count(*owned, false, -1); err != nil {
			return nil, err
		}
		if err := count(*owned, true, 1); err != nil {
			return nil, err
		}
	}
	out := make([]core.GroupCell, 0, len(order))
	for _, c := range order {
		if n := numbers[c]; n > 0 {
			out = append(out, core.GroupCell{Key: fixKeyOf(by, spelled[c.key]), Sub: fixKeyOf(then, spelled[c.sub]), Verdict: c.facet.shown(), Priority: c.facet.priority(), KEV: c.facet.kev(),
				Exception: []core.ExceptionKind{"", core.ExceptionAcceptedRisk, core.ExceptionFalseAlarm}[c.facet.exception()], N: n})
		}
	}
	if len(f.States) > 0 && !slices.Contains(f.States, core.FindingOpen) {
		return out, nil // what an exception covers is not late
	}
	late := f
	late.Overdue = true
	s, err := t.raw(ctx, late)
	if err != nil {
		return nil, err
	}
	a, b := t.level(by, true), t.level(then, true)
	list, err := all(ctx, t, func(row scanner) (c core.GroupCell, err error) { return c, row.Scan(&c.Key, &c.Sub, &c.Late) },
		"SELECT "+a.key+" AS k, "+b.key+" AS s, count(*) FROM "+s.from+joinsOf(a, b)+" GROUP BY 1, 2", s.args...)
	for _, c := range list {
		c.Key, c.Sub = fixKeyOf(by, c.Key), fixKeyOf(then, c.Sub)
		out = append(out, c)
	}
	return out, err
}

// machineScope are the enabled machines that a filter of findings names.
func (t *tx) machineScope(f core.FindingFilter) conds {
	var c conds
	c.add("m.enabled = 1 AND m.removed_at = 0")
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

const notChecked = "(" + troubleOf + ") != ''"

func (t *tx) GroupSizes(ctx context.Context, f core.FindingFilter, by, then core.GroupBy) ([]core.GroupSize, error) {
	scan := func(row scanner) (s core.GroupSize, err error) {
		err = row.Scan(&s.Key, &s.Sub, &s.Name, &s.Machines, &s.NotChecked)
		s.Key, s.Sub = fixKeyOf(by, s.Key), fixKeyOf(then, s.Sub)
		return s, err
	}
	scope := t.machineScope(f)
	if then == core.ByNothing && (by == core.ByOwner || by == core.ByUnit || by == core.ByTag || by == core.ByMachine || by == core.BySystem) {
		l := t.level(by, false)
		name := "''"
		if l.name != "" {
			name = "max(" + l.name + ")"
		}
		joins := strings.ReplaceAll(strings.ReplaceAll(joinsOf(l), joinMachines, ""), "f.machine", "m.seq")
		return all(ctx, t, scan, "SELECT "+l.key+", '', "+name+", count(*), count(*) FILTER (WHERE "+notChecked+") FROM machines m"+joins+scope.where()+" GROUP BY 1", scope.args...)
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
		return []core.GroupSize{s}, t.db.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE "+notChecked+") FROM machines m"+scope.where(), scope.args...).Scan(&s.NotChecked)
	}
	a, b := t.level(by, main.owned), t.level(then, main.owned)
	// The number of a machine is in every row that the numbers tables give for a
	// group of machines only when it was asked for.
	if !main.owned {
		if main, err = t.byMachineToo(ctx, f, by, then); err != nil {
			return nil, err
		}
		a, b = t.level(by, main.owned), t.level(then, main.owned)
	}
	name := "''"
	if l := b; then != core.ByNothing && l.name != "" {
		name = "max(" + l.name + ")"
	} else if then == core.ByNothing && a.name != "" {
		name = "max(" + a.name + ")"
	}
	return all(ctx, t, scan, "SELECT k, s, max(name), count(*), sum(bad) FROM (SELECT "+a.key+" AS k, "+b.key+" AS s, "+name+" AS name, f.machine, max("+strings.ReplaceAll(notChecked, "m.", "mm.")+") AS bad FROM "+
		main.from+joinsOf(a, b)+" JOIN machines mm ON mm.seq = f.machine GROUP BY 1, 2, f.machine) GROUP BY 1, 2", main.args...)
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

func (t *tx) BoardMachines(ctx context.Context, tag, owner string) ([]core.BoardMachine, error) {
	n, _, err := t.openNumbers(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, byMachine)
	if err != nil {
		return nil, err
	}
	var where conds
	where.add("m.enabled = 1 AND m.removed_at = 0")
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
		return m, row.Scan(&m.Machine.ID, &m.Machine.Name, &m.Owner, &m.OS, names{&m.Tags}, &m.Checked, &m.Uncovered, &m.ExposedUsed, &m.Exposed, &m.VersionUsed, &m.Version, &m.Undecided, &m.NotExposed)
	}, `SELECT m.id, m.name, m.owner, m.os, (SELECT json_group_array(tag ORDER BY tag) FROM machine_tags WHERE machine = m.seq), NOT (`+notChecked+`), m.version_state IN ('partial', 'none') OR m.end_of_support != '',
			coalesce(n.a, 0), coalesce(n.b, 0), coalesce(n.c, 0), coalesce(n.d, 0), coalesce(n.e, 0), coalesce(n.g, 0)
		FROM machines m LEFT JOIN (SELECT f.machine, `+sum(exposedFacet+" AND "+used)+` AS a, `+sum(exposedFacet+" AND "+not)+` AS b, `+sum(versionFacet+" AND "+used)+` AS c, `+sum(versionFacet+" AND "+not)+` AS d,
				`+sum("f.facet < 288 AND f.facet / 72 != "+safe)+` AS e, `+sum("f.facet / 72 = "+safe)+` AS g FROM `+n.from+` GROUP BY f.machine) n ON n.machine = m.seq`+where.where()+` ORDER BY m.name, m.id`, append(slices.Clone(n.args), where.args...)...)
}

// facetVerdictNumber is the place of a verdict in a facet, as text.
func facetVerdictNumber(v model.Verdict) string {
	return strconv.Itoa(slices.Index(facetVerdicts, v))
}
