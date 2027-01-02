package store

import (
	"context"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/console/core"
)

// While all findings are looked at one by one, sorting them into groups takes
// most of the time. It is quickest by one number, which holds both levels and what
// the groups need of a facet. The texts behind these numbers are read afterwards,
// once each.

// packed is one level of groups as a number below 1<<packedBits.
type packed struct {
	number string // in SQL, from f and the joins
	joins  []string
	table  string // a table in front of the query that a join uses, with one argument
	arg    any
	names  func(ctx context.Context, numbers []int) (map[int]string, error)
	titles func(ctx context.Context, numbers []int) (map[int]string, error) // nil for none
	// top is the highest number, or of is the table that has it.
	top int
	of  string
	// byFlaw is set for the answer about attacks beside a level of flaws: the
	// answer then follows from the flaw and the mark of the finding.
	byFlaw bool
}

const packedBits = 27

// front has the tables in front of a query on packed levels, with their arguments, and
// joins what these levels join.
func front(levels ...packed) (with, joins string, args []any) {
	var tables, list []string // SQLite would read a list again for every finding otherwise
	for _, l := range levels {
		if l.table != "" {
			tables, args = append(tables, l.table), append(args, l.arg)
		}
		for _, j := range l.joins {
			if !slices.Contains(list, j) {
				list = append(list, j)
			}
		}
	}
	if len(tables) > 0 {
		with = "WITH " + strings.Join(tables, ", ") + " "
	}
	return with, " " + strings.Join(list, " "), args
}

// textsOf reads the texts of a level once each. Of the spellings of an owner, a
// unit or a tag the first one stands for all, and an update has the key of its
// address.
func textsOf(ctx context.Context, by core.GroupBy, l packed, set map[int]bool) (map[int]string, error) {
	if l.names == nil {
		return nil, nil
	}
	numbers := make([]int, 0, len(set))
	for n := range set {
		numbers = append(numbers, n)
	}
	slices.Sort(numbers)
	names, err := l.names(ctx, numbers)
	if err != nil {
		return nil, err
	}
	out, spelled := make(map[int]string, len(numbers)), map[string]string{}
	for _, n := range numbers {
		text := fixKeyOf(by, names[n])
		if k := core.FoldKey(by, text); k != text {
			if _, known := spelled[k]; !known {
				spelled[k] = text
			}
			text = spelled[k]
		}
		out[n] = text
	}
	return out, nil
}

// packedCells counts the findings of a source by two levels. What is late is
// known when the source has every finding.
func (t *tx) packedCells(ctx context.Context, s source, by, then core.GroupBy) ([]core.GroupCell, error) {
	a, err := t.packed(ctx, by, "ga", s.owned)
	if err != nil {
		return nil, err
	}
	b, err := t.packed(ctx, then, "gb", s.owned)
	if err != nil {
		return nil, err
	}
	if by == core.ByAttacks && then == core.ByDetection {
		a = packed{number: "0", byFlaw: true}
	} else if then == core.ByAttacks && by == core.ByDetection {
		b = packed{number: "0", byFlaw: true}
	}
	with, joins, args := front(a, b)
	late, only := "0", ""
	if s.whole {
		late = "f.late"
	}
	if s.late {
		only = " WHERE f.late = 1"
	}
	type row struct{ k, n, late, rank int }
	const seen = "f.facet / 72 * 72 + f.facet / 6 % 2 * 6 + f.facet % 3"
	rows, err := all(ctx, t, func(r scanner) (x row, err error) { return x, r.Scan(&x.k, &x.n, &x.late, &x.rank) },
		with+"SELECT k, sum(n), sum(late), max(rank) FROM (SELECT (("+a.number+" << "+strconv.Itoa(packedBits)+") + "+b.number+") * "+strconv.Itoa(facets)+" + "+seen+" AS k, f.n AS n, "+late+" AS late, "+rankOfFacet+" AS rank FROM "+
			s.from+joins+only+") GROUP BY k", append(args, s.args...)...)
	if err != nil {
		return nil, err
	}
	first, second := map[int]bool{}, map[int]bool{}
	split := func(k int) (int, int) { k /= facets; return k >> packedBits, k & (1<<packedBits - 1) }
	for _, x := range rows {
		i, j := split(x.k)
		first[i], second[j] = true, true
	}
	keys, err := textsOf(ctx, by, a, first)
	if err != nil {
		return nil, err
	}
	subs, err := textsOf(ctx, then, b, second)
	if err != nil {
		return nil, err
	}
	answers := map[int]int{} // about attacks, by flaw
	if flaws := map[bool]map[int]bool{true: second, false: first}[a.byFlaw]; a.byFlaw || b.byFlaw {
		list := make([]int, 0, len(flaws))
		for n := range flaws {
			list = append(list, n)
		}
		err := each(ctx, t, func(r scanner) error {
			var flaw, answer int
			err := r.Scan(&flaw, &answer)
			answers[flaw] = answer
			return err
		}, "SELECT detection, answer FROM attack_states WHERE detection IN (SELECT value FROM json_each(?))", asJSON{list})
		if err != nil {
			return nil, err
		}
	}
	answer := func(flaw int, f facet) string {
		if f.kev() {
			return string(core.AttackUsed)
		}
		return string(attackNumbers[min(answers[flaw], attackNumber(core.AttackUsed)-1)])
	}
	// Two numbers can stand for one group: the updates of a product, two spellings
	// of an owner, flaws with the same answer.
	type cell struct {
		key, sub string
		facet    facet
	}
	place := make(map[cell]int, len(rows))
	out := make([]core.GroupCell, 0, len(rows))
	for _, x := range rows {
		if x.n == 0 {
			continue
		}
		k, s := split(x.k)
		c := cell{keys[k], subs[s], facet(x.k % facets)}
		if a.byFlaw {
			c.key = answer(s, c.facet)
		} else if b.byFlaw {
			c.sub = answer(k, c.facet)
		}
		add := c.facet.cell(x.n, x.late, x.rank)
		if i, known := place[c]; known {
			out[i].N, out[i].Late = out[i].N+add.N, out[i].Late+add.Late
			if x.rank > out[i].Priority.Rank() {
				out[i].Priority = add.Priority
			}
			continue
		}
		add.Key, add.Sub, place[c] = c.key, c.sub, len(out)
		out = append(out, add)
	}
	return out, nil
}

// packedSizes counts the machines of groups in one or two levels, from a source that
// has the machine of each finding. It returns false when the numbers do not fit
// into one, or when several of them stand for one group: a machine would then
// count for each.
func (t *tx) packedSizes(ctx context.Context, s source, by, then core.GroupBy) ([]core.GroupSize, bool, error) {
	if by == core.ByProduct || then == core.ByProduct {
		return nil, false, nil
	}
	a, err := t.packed(ctx, by, "ga", s.owned)
	if err != nil {
		return nil, false, err
	}
	b, err := t.packed(ctx, then, "gb", s.owned)
	if err != nil {
		return nil, false, err
	}
	width := func(l packed) (int, error) {
		if l.of != "" {
			err := t.db.QueryRowContext(ctx, "SELECT coalesce(max(seq), 0) FROM "+l.of).Scan(&l.top)
			return bits.Len(uint(l.top)), err
		}
		return bits.Len(uint(l.top)), nil
	}
	high, err := width(a)
	if err != nil {
		return nil, false, err
	}
	middle, err := width(b)
	if err != nil {
		return nil, false, err
	}
	low, err := width(packed{of: "machines"})
	if err != nil || high+middle+low > 62 {
		return nil, false, err
	}
	with, joins, args := front(a, b)
	if with = strings.TrimSuffix(with, " ") + ", "; len(args) == 0 {
		with = "WITH "
	}
	type row struct{ k, machines, bad, off int }
	rows, err := all(ctx, t, func(r scanner) (x row, err error) { return x, r.Scan(&x.k, &x.machines, &x.bad, &x.off) },
		with+"bad AS MATERIALIZED (SELECT m.seq FROM machines m WHERE m.enabled = 1 AND "+t.notChecked()+"), off AS MATERIALIZED (SELECT seq FROM machines WHERE enabled = 0) SELECT s >> "+strconv.Itoa(low)+" AS k, count(*), sum((s & "+strconv.Itoa(1<<low-1)+") IN bad), sum((s & "+strconv.Itoa(1<<low-1)+") IN off) FROM (SELECT DISTINCT ((("+
			a.number+" << "+strconv.Itoa(middle)+") + "+b.number+") << "+strconv.Itoa(low)+") + f.machine AS s FROM "+s.from+joins+") GROUP BY k", append(args, s.args...)...)
	if err != nil {
		return nil, false, err
	}
	split := func(k int) (int, int) { return k >> middle, k & (1<<middle - 1) }
	first, second := map[int]bool{}, map[int]bool{}
	for _, x := range rows {
		i, j := split(x.k)
		first[i], second[j] = true, true
	}
	keys, err := textsOf(ctx, by, a, first)
	if err != nil {
		return nil, false, err
	}
	subs, err := textsOf(ctx, then, b, second)
	if err != nil {
		return nil, false, err
	}
	// The name is that of the inner level.
	inner := packed{names: b.titles}
	if then == core.ByNothing {
		inner, second = packed{names: a.titles}, first
	}
	titles, err := textsOf(ctx, core.ByNothing, inner, second)
	if err != nil {
		return nil, false, err
	}
	out := make([]core.GroupSize, len(rows))
	for i, x := range rows {
		k, s := split(x.k)
		out[i] = core.GroupSize{Key: keys[k], Sub: subs[s], Name: titles[s], Machines: x.machines, NotChecked: x.bad, Paused: x.off}
		if then == core.ByNothing {
			out[i].Name = titles[k]
		}
	}
	return out, true, nil
}

// each hands every row of a query to a function.
func each(ctx context.Context, t *tx, f func(scanner) error, query string, args ...any) error {
	_, err := all(ctx, t, func(r scanner) (struct{}, error) { return struct{}{}, f(r) }, query, args...)
	return err
}

// packed is a level as a number. alias names the table of its texts, when it
// needs one.
func (t *tx) packed(ctx context.Context, by core.GroupBy, alias string, ownedFindings bool) (packed, error) {
	// table reads the texts of the numbers from a table.
	table := func(name, column string) func(context.Context, []int) (map[int]string, error) {
		return func(ctx context.Context, numbers []int) (map[int]string, error) {
			out := make(map[int]string, len(numbers))
			err := each(ctx, t, func(r scanner) error {
				var n int
				var text string
				err := r.Scan(&n, &text)
				out[n] = text
				return err
			}, "SELECT x.seq, "+column+" FROM "+name+" x WHERE x.seq IN (SELECT value FROM json_each(?))", asJSON{numbers})
			return out, err
		}
	}
	// texts numbers the values that a column has. "" is 0. Two values that are the
	// same for the comparison must not both be in the list.
	texts := func(key, collate, values string, joins ...string) (packed, error) {
		list, err := all(ctx, t, func(r scanner) (v string, err error) { return v, r.Scan(&v) }, values)
		if err != nil {
			return packed{}, err
		}
		if len(list) == 0 { // nothing has one
			return packed{number: "0"}, nil
		}
		list = append([]string{""}, list...)
		known := make(map[int]string, len(list))
		for i, v := range list {
			known[i] = v
		}
		return packed{number: "coalesce(" + alias + ".id, 0)", table: alias + " AS MATERIALIZED (SELECT value COLLATE " + collate + " AS v, key AS id FROM json_each(?) WHERE key > 0)", arg: asJSON{list}, top: len(list),
			joins: append(joins, "LEFT JOIN "+alias+" ON "+alias+".v = "+key),
			names: func(context.Context, []int) (map[int]string, error) { return known, nil }}, nil
	}
	switch by {
	case core.ByOwner:
		key := "m.owner"
		if ownedFindings {
			key = "(CASE WHEN f.owner != '' THEN f.owner ELSE m.owner END)"
		}
		return texts(key, "NOCASE", "WITH RECURSIVE own(v) AS (SELECT min(owner) FROM findings INDEXED BY findings_open_owned WHERE state = 'open' AND owner != '' UNION ALL SELECT (SELECT min(f.owner) FROM findings f INDEXED BY findings_open_owned WHERE f.state = 'open' AND f.owner != '' AND f.owner > own.v) FROM own WHERE own.v IS NOT NULL) SELECT min(v) FROM (SELECT v FROM own WHERE v IS NOT NULL UNION ALL SELECT owner FROM machines WHERE owner != '') GROUP BY v COLLATE NOCASE", joinMachines)
	case core.ByUnit:
		return texts("substr(u.tag, 6)", "NOCASE", "SELECT min(substr(tag, 6)) FROM machine_tags WHERE "+unitTags+" GROUP BY substr(tag, 6) COLLATE NOCASE HAVING min(substr(tag, 6)) != ''", "LEFT JOIN machine_tags u ON u.machine = f.machine AND u."+strings.Replace(unitTags, "AND tag", "AND u.tag", 1))
	case core.ByTag:
		return texts("g.tag", "NOCASE", "SELECT min(tag) FROM machine_tags WHERE tag != '' GROUP BY tag COLLATE NOCASE", "LEFT JOIN machine_tags g ON g.machine = f.machine")
	case core.BySystem:
		return texts("m.os", "BINARY", "SELECT DISTINCT os FROM machines WHERE os != ''", joinMachines)
	case core.ByMachine:
		return packed{number: "f.machine", names: table("machines", "x.id"), titles: table("machines", "x.name"), of: "machines"}, nil
	case core.ByProduct:
		return packed{number: "f.fix", names: table("fixes", packageOfFix), of: "fixes"}, nil
	case core.ByFix:
		return packed{number: "f.fix", names: table("fixes", "x.fix"), of: "fixes"}, nil
	case core.ByDetection:
		return packed{number: "f.detection", names: table("detections", "x.id"), titles: table("detections", "x.title"), of: "detections"}, nil
	case core.ByScan:
		return packed{number: "coalesce(p.start_scan, 0)", joins: []string{"LEFT JOIN finding_spans p ON p.finding = f.seq AND p.start_at = f.opened_at"}, names: table("scans", "x.id"), of: "scans"}, nil
	case core.ByAttacks:
		names := map[int]string{}
		for i, a := range attackNumbers {
			names[i] = string(a)
		}
		return packed{number: answerOf, joins: []string{joinAttacks}, top: len(attackNumbers), names: func(context.Context, []int) (map[int]string, error) { return names, nil }}, nil
	case core.ByDue:
		spans := []core.DueSpan{core.DueNever, core.DueLate, core.DueWeek, core.DueMonth, core.DueLater}
		number, names := t.dueSpan(), map[int]string{}
		for i, s := range spans {
			number, names[i] = strings.ReplaceAll(number, "'"+string(s)+"'", strconv.Itoa(i)), string(s)
		}
		return packed{number: "(" + number + ")", top: len(spans), names: func(context.Context, []int) (map[int]string, error) { return names, nil }}, nil
	}
	return packed{number: "0"}, nil
}
