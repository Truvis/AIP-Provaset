package store

import (
	"context"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// With version data there are millions of open findings, and no page may read
// all of them to show a number. The tables open_by_... have the numbers by
// every group that a page shows (migrations/0001_initial.sql). This file finds
// the smallest one that can answer a filter.
//
// Two things are not in the tables and are added as corrections, row by row.
// Both are few:
//
//   - an exception that has run out while nobody has written the end of it into
//     the history yet. The finding is open again from that very moment.
//   - a finding with an owner of its own on a machine of somebody else.

// numbers is a source of counts in SQL. from is a FROM clause with the alias f
// and the columns that it was asked for, facet, urgency and n.
type numbers struct {
	from string
	args []any
}

// Columns that numbers can be asked for.
const (
	byMachine   = "machine"
	byFix       = "fix"
	byDetection = "detection"
	byVersion   = "fixed_version" // only together with byFix
	byUse       = "use"           // only together with byFix, and not with byVersion
	byAnswer    = "answer"        // the same
)

// exceptionKinds are the kinds of exception that a filter leaves, as numbers
// of a facet. none is true when it leaves no open finding at all.
func exceptionKinds(f core.FindingFilter) (kinds []int, none bool) {
	for i, s := range []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm} {
		if len(f.States) == 0 || slices.Contains(f.States, s) {
			kinds = append(kinds, i)
		}
	}
	if len(f.Exceptions) > 0 {
		kinds = slices.DeleteFunc(kinds, func(kind int) bool {
			return !slices.ContainsFunc(f.Exceptions, func(k core.ExceptionKind) bool { return exceptionNumber(k) == kind })
		})
	}
	return kinds, len(kinds) == 0
}

// hasLapsed reports whether there is an exception that has run out and is not
// ended yet.
func (t *tx) hasLapsed(ctx context.Context) (bool, error) {
	if t.lapsed == 0 {
		var some bool
		if err := t.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM findings INDEXED BY findings_open_covered WHERE state = 'open' AND accepted_until > 0 AND accepted_until <= ?)", ms(t.now)).Scan(&some); err != nil {
			return false, err
		}
		if t.lapsed = -1; some {
			t.lapsed = 1
		}
	}
	return t.lapsed > 0, nil
}

// openNumbers returns the numbers of the open findings that a filter leaves,
// by the given columns. ok is false when the tables cannot answer: when the
// filter looks at something else, or for the detections and versions of some
// machines.
func (t *tx) openNumbers(ctx context.Context, f core.FindingFilter, by ...string) (n numbers, ok bool, err error) {
	rest := f
	rest.States, rest.Verdicts, rest.Priorities, rest.KEV, rest.Reviewed, rest.Exceptions = nil, nil, nil, nil, nil, nil
	rest.Machines, rest.Tags, rest.Owners, rest.NoOwner, rest.FixKey, rest.FixKinds = nil, nil, nil, false, "", nil
	rest.Units, rest.WithTags, rest.Systems, rest.Importances, rest.Products, rest.Fixes = nil, nil, nil, nil, nil, nil
	rest.UpdateAttacks, rest.UpdateTask, rest.UpdateRestart = nil, nil, nil
	if !emptyFilter(rest) {
		return n, false, nil
	}
	if len(f.States) > 0 { // a state that only closed findings have
		if err := checkStates(f.States); err != nil {
			return n, false, err
		}
	}
	kinds, none := exceptionKinds(f)
	if none {
		return numbers{from: "(SELECT 0 AS machine, 0 AS fix, 0 AS detection, '' AS fixed_version, 2 AS use, 2 AS answer, 0 AS facet, 0 AS urgency, 0 AS n WHERE 0) f"}, true, nil
	}
	fs := facetsOf(f.Verdicts, f.Priorities, f.KEV, f.Reviewed)
	ofKind := func(kinds []int) []facet {
		if len(kinds) == 3 {
			return fs
		}
		out := []facet{}
		for x := range facet(facets) {
			if slices.Contains(kinds, x.exception()) && (fs == nil || slices.Contains(fs, x)) {
				out = append(out, x)
			}
		}
		return out
	}

	need := map[string]bool{}
	for _, c := range by {
		need[c] = true
	}
	var machine, owned, fix conds
	if len(f.Machines) > 0 {
		machine.add("f.machine IN ("+machinesByID+")", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		machine.add("f.machine IN ("+machinesByTag+")", asJSON{f.Tags})
	}
	placeConds(&machine, "f.machine", f)
	owners := len(f.Owners) > 0 || f.NoOwner
	if owners {
		var parts []string
		var args []any
		if len(f.Owners) > 0 {
			parts, args = append(parts, machinesByOwner), append(args, asJSON{f.Owners})
		}
		if f.NoOwner {
			parts = append(parts, "SELECT seq FROM machines WHERE owner = ''")
		}
		owned.add("f.machine IN ("+strings.Join(parts, " UNION ")+")", args...)
	}
	if f.FixKey != "" || len(f.FixKinds) > 0 || len(f.Products) > 0 || len(f.Fixes) > 0 || len(f.UpdateAttacks) > 0 || f.UpdateTask != nil || len(f.UpdateRestart) > 0 {
		if err := t.fixConds(ctx, &fix, f); err != nil {
			return n, false, err
		}
		need[byFix] = true
	}
	if len(machine.parts) > 0 || owners {
		need[byMachine] = true
	}
	table := ""
	switch {
	case (need[byDetection] || need[byVersion]) && need[byMachine]:
		return n, false, nil
	case (need[byUse] || need[byAnswer]) && need[byDetection]:
		table = "open_use_flaws"
	case (need[byUse] || need[byAnswer]) && need[byMachine]:
		table = "open_use"
	case need[byUse] || need[byAnswer]:
		table = "open_use_by_fix"
	case need[byVersion]:
		table = "open_fix_versions"
	case need[byDetection] && need[byFix]:
		table = "open_fix_detections"
	case need[byDetection]:
		table = "open_by_detection"
	case need[byMachine] && need[byFix]:
		table = "open_by_machine_fix"
	case need[byFix]:
		table = "open_by_fix"
	case need[byMachine]:
		table = "open_by_machine"
	default: // the shortest one
		table = "open_by_fix"
	}
	if table == "open_by_machine_fix" && f.FixKey != "" {
		table += " INDEXED BY open_by_machine_fix_fix"
	}

	columns := "f.facet, f.urgency"
	for _, c := range by {
		columns = "f." + c + ", " + columns
	}
	// The unary plus: without it, SQLite looks up each of up to 144 facets for
	// every machine and update, and reading over the rows is much faster.
	facetIn := func(c *conds, fs []facet) {
		if fs != nil {
			c.add("+f.facet IN " + numberList(fs))
		}
	}
	// counted are the rows of the table.
	var counted conds
	facetIn(&counted, ofKind(kinds))
	counted.join(machine)
	counted.join(owned)
	counted.join(fix)
	query := "SELECT " + columns + ", f.n FROM " + strings.Replace(table, " INDEXED", " f INDEXED", 1)
	if !strings.Contains(table, " INDEXED") {
		query += " f"
	}
	queries, args := []string{query + counted.where()}, slices.Clone(counted.args)

	lapsed, err := t.hasLapsed(ctx)
	if err != nil {
		return n, false, err
	}
	someOwned := false
	if owners {
		if someOwned, err = t.someOwned(ctx); err != nil {
			return n, false, err
		}
	}
	if !lapsed && !someOwned {
		return numbers{"(" + queries[0] + ") f", args}, true, nil
	}
	// effective is the condition for the owner of a single finding.
	effective := conds{}
	if owners {
		t.ownerConds(&effective, f)
	}
	correct := func(n string, columns, index string, c conds) {
		queries = append(queries, "SELECT "+columns+", "+n+" FROM findings f INDEXED BY "+index+c.where())
		args = append(args, c.args...)
	}
	if someOwned {
		// Those of others on the machines of the owner, and those of the owner
		// anywhere.
		var others, own conds
		others.add("f.state = 'open' AND f.owner != ''")
		own.add("f.state = 'open' AND f.owner != ''")
		for _, c := range []*conds{&others, &own} {
			facetIn(c, ofKind(kinds))
			c.join(machine)
			c.join(fix)
		}
		others.join(owned)
		correct("-1", columns, "findings_open_owned", others)
		if len(f.Owners) > 0 {
			own.add("f.owner IN (SELECT value COLLATE NOCASE FROM json_each(?))", asJSON{f.Owners})
			correct("1", columns, "findings_open_owned", own)
		}
	}
	if lapsed {
		base := func() (c conds) {
			c.add("f.state = 'open' AND f.accepted_until > 0 AND f.accepted_until <= ?", ms(t.now))
			c.join(machine)
			c.join(effective)
			c.join(fix)
			return c
		}
		was := base()
		facetIn(&was, ofKind(kinds))
		correct("-1", columns, "findings_open_covered", was)
		if slices.Contains(kinds, noException) {
			is := base()
			if fs != nil {
				is.add("f.facet - " + kindOfFacet + " IN " + numberList(fs))
			}
			correct("1", strings.Replace(columns, "f.facet", "f.facet - "+kindOfFacet+" AS facet", 1), "findings_open_covered", is)
		}
	}
	group := "facet, urgency"
	for _, c := range by {
		group = c + ", " + group
	}
	return numbers{"(SELECT " + group + ", sum(n) AS n FROM (" + strings.Join(queries, " UNION ALL ") + ") GROUP BY " + group + " HAVING sum(n) > 0) f", args}, true, nil
}

// checkStates refuses a state that no list has.
func checkStates(states []core.FindingState) error {
	for _, s := range states {
		if !slices.Contains(core.FindingStates(), s) {
			return core.Invalidf("state", "A finding is open, accepted, a false alarm, resolved or retired.")
		}
	}
	return nil
}

// fixConds adds the conditions about the update.
func (t *tx) fixConds(ctx context.Context, c *conds, f core.FindingFilter) error {
	if f.FixKey != "" {
		fix, err := core.ParseFixKey(f.FixKey)
		if err != nil {
			return err
		}
		c.add("f.fix = (SELECT seq FROM fixes WHERE fix = ?)", core.StoredFix(fix))
	}
	if len(f.FixKinds) > 0 {
		var parts []string
		var args []any
		for _, k := range f.FixKinds {
			// "|" ends the kind, and "}" follows it in ASCII.
			parts, args = append(parts, "fix >= ? AND fix < ?"), append(args, string(k)+"|", string(k)+"}")
		}
		// Nearly every update is of the kind FixUpdate. For the findings of some
		// machines SQLite would look up each of these updates on each machine. The
		// unary plus makes it read the rows of the machines instead.
		column := "f.fix"
		if ofMachines := len(f.Machines)+len(f.Tags)+len(f.WithTags)+len(f.Units)+len(f.Systems)+len(f.Owners)+len(f.Importances) > 0 || f.NoOwner; ofMachines && slices.Contains(f.FixKinds, core.FixUpdate) {
			column = "+f.fix"
		}
		c.add(column+" IN (SELECT seq FROM fixes WHERE "+strings.Join(parts, " OR ")+")", args...)
	}
	if len(f.Fixes) > 0 {
		stored := make([]string, len(f.Fixes))
		for i, key := range f.Fixes {
			fix, err := core.ParseFixKey(key)
			if err != nil {
				return err
			}
			stored[i] = core.StoredFix(fix)
		}
		c.add("f.fix IN (SELECT seq FROM fixes WHERE fix IN (SELECT value FROM json_each(?)))", asJSON{stored})
	}
	if len(f.Products) > 0 {
		c.add("f.fix IN (SELECT seq FROM fixes x WHERE "+packageOfFix+" IN (SELECT value FROM json_each(?)))", asJSON{f.Products})
	}
	return t.updateConds(ctx, c, f)
}

// packageOfFix is what stands behind the last "|" of fixes.fix.
const packageOfFix = "replace(x.fix, rtrim(x.fix, replace(x.fix, '|', '')), '')"

// placeConds adds what a filter says about units, further tags, systems and
// importance. machine is the column with the number of the machine.
func placeConds(c *conds, machine string, f core.FindingFilter) {
	// some adds the machines of a subquery, and with "" in the list those that
	// are in none.
	some := func(list []string, named, none string) {
		if len(list) == 0 {
			return
		}
		cond, args := machine+" IN ("+named+")", []any{asJSON{list}}
		if slices.Contains(list, "") {
			cond = "(" + cond + " OR " + none + ")"
		}
		c.add(cond, args...)
	}
	some(f.Units, "SELECT machine FROM machine_tags WHERE tag IN (SELECT 'unit:' || value FROM json_each(?) WHERE value != '')", machine+" NOT IN (SELECT machine FROM machine_tags WHERE "+unitTags+")")
	some(f.WithTags, "SELECT machine FROM machine_tags WHERE tag IN (SELECT value FROM json_each(?))", machine+" NOT IN (SELECT machine FROM machine_tags)")
	some(f.Systems, "SELECT seq FROM machines WHERE os IN (SELECT value FROM json_each(?))", "0")
	if len(f.Importances) > 0 {
		c.add(machine+" IN (SELECT seq FROM machines WHERE importance IN (SELECT value FROM json_each(?)))", asJSON{f.Importances})
	}
}

// unitTags are the tags with the name of a business unit: ";" follows ":".
const unitTags = "tag > 'unit:' AND tag < 'unit;'"

// someOwned reports whether an open finding has an owner of its own.
func (t *tx) someOwned(ctx context.Context) (some bool, err error) {
	err = t.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM findings INDEXED BY findings_open_owned WHERE state = 'open' AND owner != '')").Scan(&some)
	return some, err
}

// openOwnerConds is ownerConds for open findings. It never reads the owner of
// a finding, which is in few indexes: the findings with one of their own are
// few and have an index. The first condition is there for the indexes that
// have the machine, and follows from the others.
func (t *tx) openOwnerConds(ctx context.Context, c *conds, f core.FindingFilter) error {
	some, err := t.someOwned(ctx)
	if err != nil {
		return err
	}
	const own = "FROM findings INDEXED BY findings_open_owned WHERE state = 'open' AND owner != ''"
	var machines []string
	var args []any
	if len(f.Owners) > 0 {
		machines, args = append(machines, machinesByOwner), append(args, asJSON{f.Owners})
	}
	if f.NoOwner {
		machines = append(machines, "SELECT seq FROM machines WHERE owner = ''")
	}
	theirs := strings.Join(machines, " UNION ")
	if !some {
		c.add("f.machine IN ("+theirs+")", args...)
		return nil
	}
	mine := own + " AND owner IN (SELECT value COLLATE NOCASE FROM json_each(?))"
	if len(f.Owners) == 0 {
		c.add("f.machine IN ("+theirs+") AND f.seq NOT IN (SELECT seq "+own+")", args...)
		return nil
	}
	c.add("f.machine IN ("+theirs+" UNION SELECT machine "+mine+")", append(slices.Clone(args), asJSON{f.Owners})...)
	c.add("(f.machine IN ("+theirs+") AND f.seq NOT IN (SELECT seq "+own+") OR f.seq IN (SELECT seq "+mine+"))", append(slices.Clone(args), asJSON{f.Owners})...)
	return nil
}

// ownerConds adds the condition about the owner that counts: that of the
// finding, or that of its machine.
func (t *tx) ownerConds(c *conds, f core.FindingFilter) {
	var parts []string
	var args []any
	if len(f.Owners) > 0 {
		parts = append(parts, "f.owner IN (SELECT value COLLATE NOCASE FROM json_each(?)) AND f.owner != ''", "f.owner = '' AND f.machine IN ("+machinesByOwner+")")
		args = append(args, asJSON{f.Owners}, asJSON{f.Owners})
	}
	if f.NoOwner {
		parts = append(parts, "f.owner = '' AND f.machine IN (SELECT seq FROM machines WHERE owner = '')")
	}
	c.add("("+strings.Join(parts, " OR ")+")", args...)
}
