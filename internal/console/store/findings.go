package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The findings are by far the largest table, and most of them are closed.
// Every list therefore works in two steps: an index that holds all columns a
// filter looks at gives the rows of the page, and only these are read from
// the table. Which index that is follows from the filter and is written into
// the query, because the planner knows neither the size of a tag nor that a
// page needs fifty rows.
//
// Findings of deleted machines have the state "removed", which no filter can
// name.

const findingFrom = `findings f JOIN machines m ON m.seq = f.machine JOIN detections d ON d.seq = f.detection JOIN packages pk ON pk.seq = f.package JOIN fixes fx ON fx.seq = f.fix
	LEFT JOIN scans s ON s.seq = f.last_scan LEFT JOIN exceptions x ON x.id = f.exception_id`
const findingColumns = `f.id, m.id, m.name, m.os, m.kind, ` + uncheckedSince + `, d.id, d.title, f.state, f.verdict, f.basis, f.severity, f.priority, f.tier, f.reviewed, f.kev, f.origin, f.approved_by,
	pk.name, f.installed_version, f.fixed_version, fx.fix, f.missing_json, f.detection_sha256, f.first_seen_at, f.opened_at, f.last_seen_at, s.id,
	f.not_checked, f.not_checked_reason, f.closed_at, f.resolution, f.reopened, f.accepted_until, f.accepted_since, f.exception_id, x.kind,
	f.work_state, f.work_at, f.owner, f.note, f.ticket_url, f.due_at, f.due_rule, f.due_days, m.owner`

// uncheckedSince is the last good scan of a machine m whose last scan failed.
const uncheckedSince = "CASE WHEN m.last_error != '' THEN m.last_good_scan_at ELSE 0 END"

// scanFinding also fills Status for the time of the transaction.
func (t *tx) scanFinding(row scanner) (core.Finding, error) {
	var f core.Finding
	var fix, kind, machineOwner string
	err := row.Scan(&f.ID, &f.Machine.ID, &f.Machine.Name, &f.OS, &f.Kind, at{&f.UncheckedSince}, &f.DetectionID, &f.Title, &f.State, &f.Verdict, &f.Basis, &f.Severity, &f.Priority,
		&f.Tier, &f.Reviewed, &f.KEV, &f.Origin, &f.ApprovedBy, &f.Package, &f.InstalledVersion, &f.FixedVersion, &fix, fromJSON{&f.MissingFacts}, &f.DetectionSHA256,
		at{&f.FirstSeenAt}, at{&f.OpenedAt}, at{&f.LastSeenAt}, orEmpty{&f.LastScanID}, &f.NotChecked, &f.NotCheckedReason, at{&f.ClosedAt}, &f.Resolution,
		&f.Reopened, at{&f.AcceptedUntil}, at{&f.AcceptedSince}, orEmpty{&f.ExceptionID}, orEmpty{&kind},
		&f.Work.State, at{&f.Work.StateAt}, &f.Work.Owner, &f.Work.Note, &f.Work.TicketURL, at{&f.DueAt}, &f.DueRule, &f.DueDays, &machineOwner)
	f.Fix, _ = core.FixFromStored(fix)
	f.ExceptionKind = core.ExceptionKind(kind)
	f.Owner = f.Work.Owner
	if f.Owner == "" {
		f.Owner = machineOwner
	}
	if f.DueRule == core.DueByPerson {
		f.Work.DueAt = f.DueAt
	}
	f.Status = f.StatusAt(t.now)
	return f, err
}

func (t *tx) Finding(ctx context.Context, id string) (core.Finding, error) {
	f, err := t.scanFinding(t.db.QueryRowContext(ctx, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE f.id = ? AND f.state != 'removed'", id))
	if err != nil {
		return f, missing(err, "finding")
	}
	list := []core.Finding{f}
	err = t.closedVersions(ctx, list)
	return list[0], err
}

// closedVersions fills ClosedVersion of the resolved findings of a page from
// their history. The row keeps the version that had the flaw.
func (t *tx) closedVersions(ctx context.Context, list []core.Finding) error {
	place := map[string]int{}
	var ids []string
	for i, f := range list {
		if f.State == core.FindingResolved {
			place[f.ID], ids = i, append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	type read struct{ id, version string }
	found, err := all(ctx, t, func(row scanner) (r read, err error) { return r, row.Scan(&r.id, orEmpty{&r.version}) }, `
		SELECT f.id, (SELECT json_extract(e.after_json, '$.installed_version') FROM finding_events e WHERE e.finding = f.seq AND e.kind = 'resolved' ORDER BY e.seq DESC LIMIT 1)
		FROM findings f WHERE f.id IN (SELECT value FROM json_each(?))`, asJSON{ids})
	for _, r := range found {
		if f := &list[place[r.id]]; r.version != f.InstalledVersion {
			f.ClosedVersion = r.version
		}
	}
	return err
}

func (t *tx) FindingResult(ctx context.Context, id string) (*model.Finding, error) {
	var f model.Finding
	err := t.db.QueryRowContext(ctx, `SELECT r.result_json FROM findings f JOIN finding_results r ON r.finding = f.seq
		WHERE f.id = ? AND f.state != 'removed'`, id).Scan(fromJSON{&f})
	if err != nil {
		return nil, missing(err, "finding")
	}
	return &f, nil
}

// part is a query over open or over closed findings. A filter that asks for
// both has two, because each has indexes of its own.
type part struct {
	closed bool
	where  conds
	// index holds every column of the conditions.
	index string
	// plain is true when the conditions are about the state alone, dated when
	// they are about the state and closed_at. A smaller index in the order of
	// the list is then enough.
	plain, dated bool
	// empty is true when nothing can match.
	empty bool
}

const (
	openRows   = "f.state = 'open'"
	closedRows = "f.state IN ('resolved', 'retired')"
)

// findingParts turns a filter into one or two parts. It never returns none.
func (t *tx) findingParts(ctx context.Context, f core.FindingFilter) ([]part, error) {
	rest, narrow, empty, err := t.findingConds(ctx, f)
	if err != nil {
		return nil, err
	}
	want := map[core.FindingState]bool{}
	for _, s := range f.States {
		want[s] = true
	}
	all := len(want) == 0
	open, accepted, alarm := all || want[core.FindingOpen], all || want[core.FindingAccepted], all || want[core.FindingFalseAlarm]
	resolved, retired := all || want[core.FindingResolved], all || want[core.FindingRetired]
	for _, s := range core.FindingStates() {
		delete(want, s)
	}
	if len(want) > 0 {
		return nil, core.Invalidf("state", "A finding is open, accepted, a false alarm, resolved or retired.")
	}
	// These fields say nothing about a closed finding.
	if f.Overdue || !f.DueBefore.IsZero() || f.DueWithin > 0 || f.NoDue || len(f.Exceptions) > 0 {
		resolved, retired = false, false
	}
	if !f.ClosedSince.IsZero() || f.ClosedWithin > 0 || len(f.Resolutions) > 0 || f.DueMet != nil {
		open, accepted, alarm = false, false, false
	}
	index := func(name string) string {
		if narrow != "" {
			return narrow
		}
		return name
	}
	plain := len(rest.parts) == 0
	undated := f
	undated.States, undated.ClosedSince, undated.ClosedWithin = nil, time.Time{}, 0
	dated := reflect.ValueOf(undated).IsZero()
	var out []part
	if open || accepted || alarm {
		p := part{index: index("findings_open"), plain: plain, empty: empty}
		p.where.add(openRows)
		inForce := "f.accepted_until > ?"
		if !accepted || !alarm { // one of the two kinds of exception
			kind := acceptedRisk
			if alarm {
				kind = falseAlarm
			}
			inForce = fmt.Sprintf("(f.accepted_until > ? AND %s = %d)", kindOfFacet, kind)
		}
		switch {
		case open && accepted && alarm:
		case !accepted && !alarm:
			p.where.add("f.accepted_until <= ?", ms(t.now))
		case !open:
			p.where.add(inForce, ms(t.now))
		default:
			p.where.add("(f.accepted_until <= ? OR "+inForce+")", ms(t.now), ms(t.now))
		}
		p.where.join(rest)
		out = append(out, p)
	}
	if resolved || retired {
		p := part{index: index("findings_closed"), plain: plain, dated: dated, closed: true, empty: empty}
		p.where.add(closedRows)
		// The unary plus: with a constant state, SQLite no longer sees that an
		// index has the rows in the order of the groups, and sorts them.
		switch {
		case !retired:
			p.where.add("+f.state = 'resolved'")
		case !resolved:
			p.where.add("+f.state = 'retired'")
		}
		p.where.join(rest)
		out = append(out, p)
	}
	if len(out) == 0 { // the filter contradicts itself
		out = append(out, nothing(false))
	}
	for i, p := range out {
		if p.empty {
			out[i] = nothing(p.closed)
		}
	}
	return out, nil
}

// nothing is a part that finds nothing and looks at no row. A plain false
// would leave the index without a use, which SQLite refuses.
func nothing(closed bool) part {
	p := part{index: "findings_open", empty: true}
	rows := openRows
	if closed {
		p.closed, p.index, rows = true, "findings_closed_urgency", closedRows
	}
	p.where.add(rows)
	p.where.add("f.urgency < 0")
	return p
}

// machinesOf is the set of machines that a filter names, as a subquery of
// their numbers.
const (
	machinesByID    = "SELECT seq FROM machines WHERE id IN (SELECT value FROM json_each(?))"
	machinesByTag   = "SELECT machine FROM machine_tags WHERE tag IN (SELECT value FROM json_each(?))"
	machinesByOwner = "SELECT seq FROM machines WHERE owner IN (SELECT value COLLATE NOCASE FROM json_each(?))"
)

// findingConds turns everything but the states into conditions on f. narrow
// is the index of a filter that leaves few findings, open or not. empty is
// true when nothing can match.
func (t *tx) findingConds(ctx context.Context, f core.FindingFilter) (c conds, narrow string, empty bool, err error) {
	if fs := facetsOf(f.Verdicts, f.Priorities, f.KEV, f.Reviewed); fs != nil {
		c.add("f.facet IN " + numberList(fs))
	}
	switch len(f.Machines) {
	case 0:
	case 1: // the page of a machine: "=" leads to its few findings
		c.add("f.machine = (SELECT seq FROM machines WHERE id = ?)", f.Machines[0])
		narrow = "findings_machine"
	default:
		c.add("f.machine IN ("+machinesByID+")", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		c.add("f.machine IN ("+machinesByTag+")", asJSON{f.Tags})
	}
	if f.DetectionID != "" {
		c.add("f.detection = (SELECT seq FROM detections WHERE id = ?)", f.DetectionID)
		if narrow == "" {
			narrow = "findings_detection"
		}
	}
	if f.NotChecked != nil {
		c.add("f.not_checked = ?", *f.NotChecked)
	}
	if len(f.Owners) > 0 || f.NoOwner {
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
	in(&c, "f.work_state", f.Work)
	if f.FixKey != "" {
		fix, err := core.ParseFixKey(f.FixKey)
		if err != nil {
			return c, "", false, err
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
		c.add("f.fix IN (SELECT seq FROM fixes WHERE "+strings.Join(parts, " OR ")+")", args...)
	}
	if len(f.Platforms) > 0 {
		var parts []string
		var args []any
		for _, p := range f.Platforms {
			distro, release, _ := strings.Cut(p, " ")
			parts, args = append(parts, `fix LIKE ? ESCAPE '\'`), append(args, "%"+contains("|" + distro + "|" + release + "|")[1:])
		}
		c.add("f.fix IN (SELECT seq FROM fixes WHERE "+strings.Join(parts, " OR ")+")", args...)
	}
	in(&c, "f.resolution", f.Resolutions)
	if f.DueMet != nil {
		c.add("f.due_at > 0 AND f.closed_at " + map[bool]string{true: "<=", false: ">"}[*f.DueMet] + " f.due_at")
	}
	if len(f.Exceptions) > 0 {
		var kinds []int
		for _, k := range f.Exceptions {
			if slices.Contains(core.ExceptionKinds(), k) {
				kinds = append(kinds, exceptionNumber(k))
			}
		}
		c.add("f.accepted_until > ? AND "+kindOfFacet+" IN "+numberList(kinds), ms(t.now))
	}
	if f.Overdue {
		c.add("f.due_at > 0 AND f.due_at <= ? AND f.accepted_until <= ?", ms(t.now), ms(t.now))
	}
	if !f.DueBefore.IsZero() {
		c.add("f.due_at > 0 AND f.due_at < ?", ms(f.DueBefore))
	}
	if f.DueWithin > 0 {
		c.add("f.due_at > 0 AND f.due_at < ?", ms(t.now.AddDate(0, 0, f.DueWithin)))
	}
	if f.NoDue {
		c.add("f.due_at = 0")
	}
	if f.Origin != "" {
		c.add("f.origin = ?", string(f.Origin))
	}
	if f.Internet != "" {
		c.add("f.machine IN (SELECT seq FROM machines WHERE internet = ?)", string(f.Internet))
	}
	if f.Checked != nil {
		const good = "f.not_checked = 0 AND f.machine IN (SELECT seq FROM machines WHERE last_error = '')"
		if *f.Checked {
			c.add(good)
		} else {
			c.add("NOT (" + good + ")")
		}
	}
	if f.OpenedWithin > 0 {
		c.add("f.opened_at >= ?", ms(t.now.AddDate(0, 0, -f.OpenedWithin)))
	}
	if f.OpenedBefore > 0 {
		c.add("f.opened_at < ?", ms(t.now.AddDate(0, 0, -f.OpenedBefore)))
	}
	if f.ClosedWithin > 0 {
		c.add("f.closed_at >= ?", ms(t.now.AddDate(0, 0, -f.ClosedWithin)))
	}
	if !f.SeenSince.IsZero() {
		c.add("f.last_seen_at >= ?", ms(f.SeenSince))
	}
	if !f.OpenedSince.IsZero() {
		c.add("f.opened_at >= ?", ms(f.OpenedSince))
	}
	if !f.ClosedSince.IsZero() {
		c.add("f.closed_at >= ?", ms(f.ClosedSince))
	}
	if f.Query != "" {
		some, err := t.textFilter(ctx, &c, f.Query)
		if err != nil || !some {
			return c, narrow, true, err
		}
	}
	return c, narrow, false, nil
}

// textFilter looks the text up in the small tables first. A text that is in
// none of them matches nothing, and no finding is looked at.
func (t *tx) textFilter(ctx context.Context, c *conds, text string) (some bool, err error) {
	like := contains(text)
	var parts []string
	var args []any
	for _, x := range []struct{ column, query string }{
		{"f.detection", `SELECT seq FROM detections WHERE id LIKE ?1 ESCAPE '\' OR title LIKE ?1 ESCAPE '\'`},
		{"f.package", `SELECT seq FROM packages WHERE name LIKE ?1 ESCAPE '\'`},
		{"f.machine", `SELECT seq FROM machines WHERE name LIKE ?1 ESCAPE '\'`},
	} {
		// The numbers come back as one text, which is quicker than row by row.
		var numbers string
		if err := t.db.QueryRowContext(ctx, "SELECT coalesce(group_concat(seq), '') FROM ("+x.query+")", like).Scan(&numbers); err != nil {
			return false, err
		}
		if numbers != "" {
			parts, args = append(parts, x.column+" IN (SELECT value FROM json_each(?))"), append(args, "["+numbers+"]")
		}
	}
	if len(parts) > 0 {
		c.add("("+strings.Join(parts, " OR ")+")", args...)
	}
	return len(parts) > 0, nil
}

// order is the order of a finding list.
type order struct {
	sort core.FindingSort
	desc core.Order
	// key is the sort expression. f.seq makes each order exact.
	key string
	// closed is the index with the closed findings in this order, "" when
	// there is none. It also has state and closed_at.
	closed string
}

var findingOrders = map[core.FindingSort]order{
	core.SortFindingUrgency:   {key: "f.urgency", closed: "findings_closed_urgency"},
	core.SortFindingPriority:  {key: "f.priority_rank", closed: "findings_closed_priority"},
	core.SortFindingFirstSeen: {key: "f.first_seen_at", closed: "findings_closed_first_seen"},
	core.SortFindingLastSeen:  {key: "f.last_seen_at", closed: "findings_closed_last_seen"},
	core.SortFindingClosed:    {key: "f.closed_at", closed: "findings_closed"},
	// A closed finding has no target any more. All of them come last.
	core.SortFindingDue:       {key: "CASE WHEN f.state != 'open' OR f.due_at = 0 THEN 9007199254740991 ELSE f.due_at END"},
	core.SortFindingDetection: {key: "(SELECT id FROM detections WHERE seq = f.detection)"},
	core.SortFindingMachine:   {key: "(SELECT name FROM machines WHERE seq = f.machine) COLLATE NOCASE"},
}

func findingOrder(sort core.FindingSort, desc core.Order) (order, error) {
	if sort == "" {
		sort, desc = core.SortFindingUrgency, core.Descending
	}
	o, ok := findingOrders[sort]
	if !ok {
		return o, core.Invalidf("sort", "Findings cannot be sorted by %q.", core.Visible(string(sort), 40))
	}
	o.sort, o.desc = sort, desc
	return o, nil
}

func (o order) collate() string {
	if strings.HasSuffix(o.key, " COLLATE NOCASE") {
		return " COLLATE NOCASE"
	}
	return ""
}

func (o order) direction() string {
	if o.desc {
		return " DESC"
	}
	return " ASC"
}

// priorityOfFacet is priority_rank as the wide indexes hold it.
const priorityOfFacet = rankOfFacet

// firstOf builds the query for the numbers of the first rows of a filtered
// order, behind the position after when that is not nil.
func firstOf(parts []part, o order, after []any, limit int) (string, []any) {
	compare := ">"
	if o.desc {
		compare = "<"
	}
	var queries []string
	var args []any
	for _, p := range parts {
		where := conds{slices.Clone(p.where.parts), slices.Clone(p.where.args)}
		from, key := "findings f INDEXED BY "+p.index, o.key
		tail := " ORDER BY k" + o.collate() + o.direction() + ", f.seq" + o.direction() + " LIMIT ?"
		switch {
		case p.closed && p.dated && o.closed != "":
			from = "findings f INDEXED BY " + o.closed
		case p.plain && o.sort == core.SortFindingMachine:
			// One machine after the other, in the order of their names.
			index := "findings_open_machine"
			if p.closed {
				index = "findings_machine"
			}
			from, key = "machines m CROSS JOIN findings f INDEXED BY "+index+" ON f.machine = m.seq", "m.name"
			tail = " ORDER BY m.name" + o.direction() + ", f.seq" + o.direction() + " LIMIT ?"
		case p.plain && o.sort == core.SortFindingDetection:
			index := "findings_open_detection"
			if p.closed {
				index = "findings_detection"
			}
			from, key = "detections d CROSS JOIN findings f INDEXED BY "+index+" ON f.detection = d.seq", "d.id"
			tail = " ORDER BY d.id" + o.direction() + ", f.seq" + o.direction() + " LIMIT ?"
		case p.closed && p.plain && o.sort == core.SortFindingDue:
			from, key = "findings f NOT INDEXED", "9007199254740991"
			tail = " ORDER BY f.seq" + o.direction() + " LIMIT ?"
		case p.closed && o.sort == core.SortFindingDue:
			key = "9007199254740991"
		case o.sort == core.SortFindingPriority && p.index != "findings_machine" && p.index != "findings_detection":
			key = priorityOfFacet
		}
		if after != nil {
			where.add("("+key+", f.seq) "+compare+" (?, ?)", after...)
		}
		queries = append(queries, "SELECT f.seq AS seq, "+key+" AS k FROM "+from+where.where()+tail)
		args = append(append(args, where.args...), limit)
	}
	if len(queries) == 1 {
		return queries[0], args
	}
	return "SELECT * FROM (" + strings.Join(queries, ") UNION ALL SELECT * FROM (") + ") ORDER BY k" + o.collate() + o.direction() + ", seq" + o.direction() + " LIMIT ?", append(args, limit)
}

func (t *tx) Findings(ctx context.Context, f core.FindingFilter, sort core.FindingSort, desc core.Order, page core.Page) (core.List[core.Finding], error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return core.List[core.Finding]{Items: []core.Finding{}}, err
	}
	return t.findingList(ctx, parts, sort, desc, page)
}

func (t *tx) FindingsOfSelection(ctx context.Context, sel core.FindingSelection, page core.Page) (core.List[core.Finding], error) {
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return core.List[core.Finding]{Items: []core.Finding{}}, err
	}
	return t.findingList(ctx, parts, core.SortFindingUrgency, core.Descending, page)
}

func (t *tx) findingList(ctx context.Context, parts []part, sort core.FindingSort, desc core.Order, page core.Page) (core.List[core.Finding], error) {
	out := core.List[core.Finding]{Items: []core.Finding{}}
	o, err := findingOrder(sort, desc)
	if err != nil {
		return out, err
	}
	name := "f" + string(o.sort)
	if o.desc {
		name += "-"
	}
	var after []any
	if page.Cursor != "" {
		if after, err = decodeCursor(page.Cursor, name, 2); err != nil {
			return out, err
		}
	}
	size := page.Size()
	first, args := firstOf(parts, o, after, size+1)
	rows, err := t.db.QueryContext(ctx, "SELECT "+findingColumns+", p.k, p.seq FROM ("+first+") p CROSS JOIN "+strings.Replace(findingFrom, "findings f JOIN", "findings f ON f.seq = p.seq JOIN", 1)+
		" ORDER BY p.k"+o.collate()+o.direction()+", p.seq"+o.direction(), args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	row := &keyed{rows: rows, keys: make([]any, 2)}
	var last []any
	for rows.Next() {
		if len(out.Items) == size {
			out.Next = encodeCursor(cursor{name, last})
			break
		}
		item, err := t.scanFinding(row)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, item)
		last = append(last[:0:0], row.keys...)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	rows.Close()
	return out, t.closedVersions(ctx, out.Items)
}

func (t *tx) FindingNeighbours(ctx context.Context, id string, f core.FindingFilter, sort core.FindingSort, desc core.Order) (core.Neighbours, error) {
	var out core.Neighbours
	o, err := findingOrder(sort, desc)
	if err != nil {
		return out, err
	}
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return out, err
	}
	at := make([]any, 2)
	if err := t.db.QueryRowContext(ctx, "SELECT "+o.key+", f.seq FROM findings f WHERE f.id = ? AND f.state != 'removed'", id).Scan(&at[0], &at[1]); err != nil {
		return out, missing(err, "finding")
	}
	back := o
	back.desc = !o.desc
	for _, x := range []struct {
		order order
		dest  *string
	}{{o, &out.Next}, {back, &out.Previous}} {
		query, args := firstOf(parts, x.order, at, 1)
		err := t.db.QueryRowContext(ctx, "SELECT f.id FROM ("+query+") p JOIN findings f ON f.seq = p.seq", args...).Scan(x.dest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return out, err
		}
	}
	if out.Total, err = t.TotalFindings(ctx, f, core.MaxTotal); err != nil || out.Total.More {
		return out, err
	}
	out.Position, err = t.position(ctx, parts, o, at)
	return out, err
}

// position is the place of a row in a list, from 1, or 0 when the list does
// not have it. at is its sort key and its number.
func (t *tx) position(ctx context.Context, parts []part, o order, at []any) (int, error) {
	before, found := 0, 0
	compare := "<"
	if o.desc {
		compare = ">"
	}
	for _, p := range parts {
		if p.empty {
			continue
		}
		key := o.key
		if p.closed && o.sort == core.SortFindingDue {
			key = "9007199254740991" // the index of closed findings has no date
		}
		var b, n int
		err := t.db.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE "+key+" "+compare+" ? OR "+key+" = ? AND f.seq "+compare+" ?), count(*) FILTER (WHERE f.seq = ?) FROM findings f INDEXED BY "+
			p.index+p.where.where(), append([]any{at[0], at[0], at[1], at[1]}, p.where.args...)...).Scan(&b, &n)
		if err != nil {
			return 0, err
		}
		before, found = before+b, found+n
	}
	if found == 0 {
		return 0, nil
	}
	return before + 1, nil
}

// findingRows is a FROM clause with the given columns of the findings that a
// filter leaves. and is one more condition. open names an index with the open findings in the order of
// the groups. It is taken when it holds all columns: when the filter is about
// states, verdicts, priorities, flags and machines only.
func (t *tx) findingRows(ctx context.Context, f core.FindingFilter, columns, and, open string) (string, []any, error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return "", nil, err
	}
	var queries []string
	var args []any
	for _, p := range parts {
		index := p.index
		if index == "findings_open" && aboutMachines(f) {
			index = open
		}
		queries = append(queries, "SELECT "+columns+" FROM findings f INDEXED BY "+index+p.where.where()+and)
		args = append(args, p.where.args...)
	}
	return "(" + strings.Join(queries, " UNION ALL ") + ") f", args, nil
}

// aboutFacets reports whether a filter is about nothing but states, verdicts,
// priorities and flags, aboutMachines whether also about machines. There are
// small indexes, and tables of numbers, for these.
func aboutFacets(f core.FindingFilter) bool {
	f.States, f.Verdicts, f.Priorities, f.KEV, f.Reviewed = nil, nil, nil, nil, nil
	return reflect.ValueOf(f).IsZero()
}

func aboutMachines(f core.FindingFilter) bool {
	f.Tags, f.Machines = nil, nil
	return aboutFacets(f)
}

// closedNumbers is the table with the numbers of closed findings that can
// answer a filter, "" when there is none. Its columns have the names of those
// in findings, so the conditions of a part hold for it too. group is
// "machine", "detection" or "" for a sum.
func closedNumbers(p part, f core.FindingFilter, group string) string {
	switch {
	case !p.closed:
		return ""
	case group == "" && aboutFacets(f):
		return "closed_in_all"
	case group == "detection" && aboutFacets(f):
		return "closed_by_detection"
	case group != "detection" && aboutMachines(f):
		return "closed_by_machine"
	}
	return ""
}

// Findings are grouped by detection or machine in two steps, because a page
// shows few of many groups: groupPage finds those of the page in their order,
// and groupDetails what is known about them.
func (t *tx) groupPage(ctx context.Context, f core.FindingFilter, group string, page core.Page) (core.List[int64], error) {
	if group == "detection" && aboutMachines(f) && !aboutFacets(f) {
		return t.detectionPage(ctx, f, page)
	}
	from, args, err := t.groupRows(ctx, f, group, "max(f.urgency) AS urgency", "", "")
	if err != nil {
		return core.List[int64]{}, err
	}
	return paged[int64]{
		columns: "f." + group, from: from, fromArgs: args, group: "f." + group, name: "urgency", keys: []string{"max(f.urgency)", "sum(f.n)", "f." + group}, desc: true,
		scan: func(row scanner) (n int64, err error) { return n, row.Scan(&n) },
	}.page(ctx, t, page)
}

// detectionPage is groupPage for the detections of some machines. No index has
// their closed findings in the order of the detections, so they are grouped
// here and not in SQL (see eachNumber).
func (t *tx) detectionPage(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[int64], error) {
	out := core.List[int64]{Items: []int64{}}
	everywhere := f
	everywhere.Machines, everywhere.Tags = nil, nil
	parts, err := t.findingParts(ctx, everywhere)
	if err != nil {
		return out, err
	}
	var machines conds
	if len(f.Machines) > 0 {
		machines.add("m.seq IN ("+machinesByID+")", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		machines.add("m.seq IN ("+machinesByTag+")", asJSON{f.Tags})
	}
	type sum struct{ urgency, n, seq int64 }
	sums := map[int64]sum{}
	for _, p := range parts {
		if p.empty {
			continue
		}
		index := map[bool]string{false: "findings_open_machine_detection", true: "findings_closed_machine"}[p.closed]
		numbers, err := t.countByMachine(ctx, machines, "f.detection * 1000 + f.urgency", "findings f INDEXED BY "+index, "f.machine", p.where)
		if err != nil {
			return out, err
		}
		for k, n := range numbers {
			x := sums[k/1000]
			sums[k/1000] = sum{max(x.urgency, k%1000), x.n + int64(n), k / 1000}
		}
	}
	less := func(a, b sum) int {
		return -cmp.Or(cmp.Compare(a.urgency, b.urgency), cmp.Compare(a.n, b.n), cmp.Compare(a.seq, b.seq))
	}
	order := slices.SortedFunc(maps.Values(sums), less)
	const name = "urgency by detection"
	if page.Cursor != "" {
		keys, err := decodeCursor(page.Cursor, name, 3)
		if err != nil {
			return out, err
		}
		var after sum
		for i, dest := range []*int64{&after.urgency, &after.n, &after.seq} {
			*dest, _ = keys[i].(int64)
		}
		first, found := slices.BinarySearchFunc(order, after, less)
		if found {
			first++
		}
		order = order[first:]
	}
	if size := page.Size(); len(order) > size {
		order = order[:size]
		last := order[size-1]
		out.Next = encodeCursor(cursor{name, []any{last.urgency, last.n, last.seq}})
	}
	for _, x := range order {
		out.Items = append(out.Items, x.seq)
	}
	return out, nil
}

// groupDetail is one group. A detection has at most one finding on a machine,
// so n is a number of machines or of findings.
type groupDetail struct {
	seq      int64
	id, name string
	n, kev   int
	reviewed bool
	priority model.Level
	verdicts map[model.Verdict]int
	// accepted and alarms are under an exception and in no verdict.
	accepted, alarms int
	// For a machine.
	os                 string
	checked, unchecked time.Time
}

// groupColumns are the columns of a group next to its numbers.
var groupColumns = map[string]string{
	"detection": "g.id, g.title, '', 0, 0",
	"machine":   "g.id, g.name, g.os, g.last_good_scan_at, " + strings.ReplaceAll(uncheckedSince, "m.", "g."),
}

func (t *tx) groupDetails(ctx context.Context, f core.FindingFilter, group string, page []int64) ([]groupDetail, error) {
	if len(page) == 0 {
		return nil, nil
	}
	from, args, err := t.groupRows(ctx, f, group, "f.facet", " AND f."+group+" IN "+numberList(page), ", f.facet")
	if err != nil {
		return nil, err
	}
	out, err := all(ctx, t, func(row scanner) (g groupDetail, err error) {
		var rank int
		var v verdictCounts
		err = row.Scan(append([]any{&g.seq, &g.id, &g.name, &g.os, at{&g.checked}, at{&g.unchecked}, &g.kev, &rank, &g.n, &g.reviewed, &g.accepted, &g.alarms}, v.dest()...)...)
		g.priority, g.verdicts = levelOfRank(rank), v.counts()
		return g, err
	}, "SELECT f."+group+", "+groupColumns[group]+", coalesce(sum(f.n) FILTER (WHERE "+kevOfFacet+" = 1), 0), max("+rankOfFacet+"), sum(f.n), max(f.facet / 3 % 2), "+
		fmt.Sprintf("coalesce(sum(f.x) FILTER (WHERE %[1]s = %[2]d), 0), coalesce(sum(f.x) FILTER (WHERE %[1]s = %[3]d), 0), ", kindOfFacet, acceptedRisk, falseAlarm)+countVerdicts+
		" FROM "+from+" JOIN "+group+"s g ON g.seq = f."+group+" GROUP BY f."+group, args...)
	slices.SortFunc(out, func(a, b groupDetail) int { return slices.Index(page, a.seq) - slices.Index(page, b.seq) })
	return out, err
}

// groupRows is a FROM clause with the findings of a filter, counted as n by
// group and the columns of by, together with column. x is how many of them
// are under an exception. The indexes have the
// rows in the order of the group.
func (t *tx) groupRows(ctx context.Context, f core.FindingFilter, group, column, and, by string) (string, []any, error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return "", nil, err
	}
	var queries []string
	var args []any
	for _, p := range parts {
		from, n, x := closedNumbers(p, f, group)+" f", "sum(f.n)", "0"
		if from == " f" {
			index := p.index
			if index == "findings_open" && aboutMachines(f) {
				index = "findings_open_" + group
			}
			if index == "findings_closed" && aboutMachines(f) {
				index = "findings_closed_machine"
			}
			from, n = "findings f INDEXED BY "+index, "count(*)"
			if !p.closed {
				x = fmt.Sprintf("count(*) FILTER (WHERE f.accepted_until > %d)", ms(t.now))
			}
		}
		queries = append(queries, "SELECT f."+group+", "+column+", "+n+" AS n, "+x+" AS x FROM "+from+p.where.where()+and+" GROUP BY f."+group+by)
		args = append(args, p.where.args...)
	}
	return "(" + strings.Join(queries, " UNION ALL ") + ") f", args, nil
}

func (t *tx) FindingsByDetection(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.DetectionGroup], error) {
	out := core.List[core.DetectionGroup]{Items: []core.DetectionGroup{}}
	groups, err := t.groupPage(ctx, f, "detection", page)
	if err != nil {
		return out, err
	}
	out.Next = groups.Next
	details, err := t.groupDetails(ctx, f, "detection", groups.Items)
	for _, g := range details {
		out.Items = append(out.Items, core.DetectionGroup{DetectionID: g.id, Title: g.name, KEV: g.kev > 0, Priority: g.priority, Machines: g.n,
			Reviewed: g.reviewed, Verdicts: g.verdicts, Accepted: g.accepted, FalseAlarms: g.alarms})
	}
	if err != nil || f.FixKey == "" {
		return out, err
	}
	worst, err := t.worstOf(ctx, f, "detection", groups.Items)
	for i := range out.Items {
		if w, ok := worst[out.Items[i].DetectionID]; ok {
			out.Items[i].Worst = &w.Finding
		}
	}
	return out, err
}

// worst is the most urgent finding of a group and the earliest target date in
// the group.
type worst struct {
	core.Finding
	due time.Time
}

// worstOf finds them for the groups of a page, by the id of the detection or
// of the machine.
func (t *tx) worstOf(ctx context.Context, f core.FindingFilter, group string, page []int64) (map[string]worst, error) {
	if len(page) == 0 {
		return nil, nil
	}
	from, args, err := t.findingRows(ctx, f, "f.seq AS seq, f."+group+" AS g, f.urgency AS urgency, f.due_at AS due", " AND f."+group+" IN "+numberList(page), "findings_open_fix")
	if err != nil {
		return nil, err
	}
	list, err := all(ctx, t, func(row scanner) (w worst, err error) {
		w.Finding, err = t.scanFinding(prefixed{row, []any{at{&w.due}}})
		return w, err
	}, "SELECT p.first_due, "+findingColumns+" FROM (SELECT f.seq, coalesce(min(nullif(f.due, 0)) OVER (PARTITION BY f.g), 0) AS first_due, row_number() OVER (PARTITION BY f.g ORDER BY f.urgency DESC, f.seq) AS place FROM "+
		from+") p JOIN "+strings.Replace(findingFrom, "findings f JOIN", "findings f ON f.seq = p.seq JOIN", 1)+" WHERE p.place = 1", args...)
	out := map[string]worst{}
	for _, w := range list {
		id := w.Machine.ID
		if group == "detection" {
			id = w.DetectionID
		}
		out[id] = w
	}
	return out, err
}

func (t *tx) FindingsByMachine(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.MachineGroup], error) {
	out := core.List[core.MachineGroup]{Items: []core.MachineGroup{}}
	groups, err := t.groupPage(ctx, f, "machine", page)
	if err != nil {
		return out, err
	}
	out.Next = groups.Next
	details, err := t.groupDetails(ctx, f, "machine", groups.Items)
	for _, g := range details {
		out.Items = append(out.Items, core.MachineGroup{Machine: core.MachineRef{ID: g.id, Name: g.name}, KEV: g.kev, Findings: g.n, Priority: g.priority,
			OS: g.os, CheckedAt: g.checked, UncheckedSince: g.unchecked, Verdicts: g.verdicts, Accepted: g.accepted, FalseAlarms: g.alarms})
	}
	if err != nil || f.FixKey == "" {
		return out, err
	}
	worst, err := t.worstOf(ctx, f, "machine", groups.Items)
	for i := range out.Items {
		if w, ok := worst[out.Items[i].Machine.ID]; ok {
			out.Items[i].Worst, out.Items[i].DueAt = &w.Finding, w.due
		}
	}
	return out, err
}

// FirstFindings returns the most urgent findings of many groups with one query.
// Without it a page asks once for each of its groups.
func (t *tx) FirstFindings(ctx context.Context, f core.FindingFilter, by core.FindingGroup, ids []string, each int) (map[string][]core.Finding, error) {
	out := map[string][]core.Finding{}
	group := string(by)
	groups, err := all(ctx, t, func(row scanner) (n int64, err error) { return n, row.Scan(&n) }, "SELECT seq FROM "+group+"s WHERE id IN (SELECT value FROM json_each(?))", asJSON{notNil(ids)})
	if err != nil || len(groups) == 0 {
		return out, err
	}
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return nil, err
	}
	var first string
	var args []any
	if len(parts) == 1 && parts[0].index == "findings_open" && aboutMachines(f) {
		// An index has the open findings of each group in this order, so every
		// group is read until it has enough.
		var queries []string
		for _, g := range groups {
			queries = append(queries, "SELECT * FROM (SELECT f."+group+" AS g, f.urgency AS k, f.seq FROM findings f INDEXED BY findings_open_"+group+parts[0].where.where()+
				" AND f."+group+" = "+strconv.FormatInt(g, 10)+" ORDER BY f.urgency DESC, f.seq DESC LIMIT "+strconv.Itoa(each)+")")
			args = append(args, parts[0].where.args...)
		}
		first = strings.Join(queries, " UNION ALL ")
	} else {
		from, fromArgs, err := t.findingRows(ctx, f, "f."+group+" AS g, f.urgency AS k, f.seq", " AND f."+group+" IN "+numberList(groups), "findings_open_"+group)
		if err != nil {
			return nil, err
		}
		first, args = "SELECT f.g, f.k, f.seq FROM (SELECT f.*, row_number() OVER (PARTITION BY f.g ORDER BY f.k DESC, f.seq DESC) AS place FROM "+from+") f WHERE f.place <= "+strconv.Itoa(each), fromArgs
	}
	list, err := all(ctx, t, t.scanFinding, "SELECT "+findingColumns+" FROM ("+first+") p CROSS JOIN "+strings.Replace(findingFrom, "findings f JOIN", "findings f ON f.seq = p.seq JOIN", 1)+
		" ORDER BY p.g, p.k DESC, p.seq DESC", args...)
	for _, x := range list {
		id := x.DetectionID
		if by == core.GroupMachine {
			id = x.Machine.ID
		}
		out[id] = append(out[id], x)
	}
	return out, err
}

func (t *tx) CountFixes(ctx context.Context, f core.FindingFilter) (groups, byVersion int, err error) {
	from, args, err := t.findingRows(ctx, f, "f.fix, f.facet", "", "findings_open")
	if err != nil {
		return 0, 0, err
	}
	return groups, byVersion, t.db.QueryRowContext(ctx, "SELECT count(*), count(*) FILTER (WHERE version > 0) FROM (SELECT f.fix, count(*) FILTER (WHERE "+versionFacet+") AS version FROM "+from+" GROUP BY f.fix)", args...).Scan(&groups, &byVersion)
}

// FindingsByFix groups open findings by the update that ends them: known
// exploited ones first, then by the number exposed, then by the number of
// findings. The page of the updates says so.
func (t *tx) FindingsByFix(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.FixGroup], error) {
	if len(f.States) == 0 {
		f.States = []core.FindingState{core.FindingOpen}
	}
	// First the groups of the page in their order, then what is known about
	// them. One query for both takes three times as long.
	from, args, err := t.findingRows(ctx, f, "f.fix, f.facet", "", "findings_open_fix")
	if err != nil {
		return core.List[core.FixGroup]{}, err
	}
	groups, err := paged[int64]{
		columns: "f.fix", from: from, fromArgs: args, group: "f.fix", name: "fix", keys: []string{"max(" + kevOfFacet + ")", "count(*) FILTER (WHERE " + exposedFacet + ")", "count(*)", "f.fix"}, desc: true,
		scan: func(row scanner) (n int64, err error) { return n, row.Scan(&n) },
	}.page(ctx, t, page)
	out := core.List[core.FixGroup]{Items: []core.FixGroup{}, Next: groups.Next}
	if err != nil || len(groups.Items) == 0 {
		return out, err
	}
	from, args, err = t.findingRows(ctx, f, "f.fix, f.fixed_version, f.machine, f.detection, f.facet, f.due_at", " AND f.fix IN "+numberList(groups.Items), "findings_open_fix")
	if err != nil {
		return out, err
	}
	known, err := all(ctx, t, t.scanFixGroup, `SELECT f.fix, (SELECT fix FROM fixes WHERE seq = f.fix), group_concat(DISTINCT f.fixed_version), count(DISTINCT f.machine), count(*), count(DISTINCT f.detection),
		count(*) FILTER (WHERE `+exposedFacet+`), count(*) FILTER (WHERE `+versionFacet+`), max(`+kevOfFacet+`), max(`+rankOfFacet+`), coalesce(min(nullif(f.due_at, 0)), 0) FROM `+from+" GROUP BY f.fix", args...)
	if err != nil {
		return out, err
	}
	slices.SortFunc(known, func(a, b fixGroup) int { return slices.Index(groups.Items, a.seq) - slices.Index(groups.Items, b.seq) })
	if from, args, err = t.findingRows(ctx, f, "f.fix, f.machine", " AND f.fix IN "+numberList(groups.Items), "findings_open_fix"); err != nil {
		return out, err
	}
	type share struct {
		fix int64
		core.OwnerCount
	}
	owners, err := all(ctx, t, func(row scanner) (s share, err error) { return s, row.Scan(&s.fix, &s.Owner, &s.Machines) },
		"SELECT f.fix, m.owner, count(DISTINCT f.machine) AS n FROM "+from+" JOIN machines m ON m.seq = f.machine GROUP BY f.fix, m.owner ORDER BY f.fix, n DESC, m.owner", args...)
	if err != nil {
		return out, err
	}
	names := map[int64][]core.MachineRef{}
	if len(f.Owners) == 1 && !f.NoOwner || f.NoOwner && len(f.Owners) == 0 {
		if names, err = t.fixMachines(ctx, f, groups.Items); err != nil {
			return out, err
		}
	}
	for _, g := range known {
		for _, s := range owners {
			if s.fix == g.seq {
				g.Owners = append(g.Owners, s.OwnerCount)
			}
		}
		g.Names = names[g.seq]
		out.Items = append(out.Items, g.FixGroup)
	}
	return out, nil
}

// fixMachines are the first machines of each group by name.
func (t *tx) fixMachines(ctx context.Context, f core.FindingFilter, page []int64) (map[int64][]core.MachineRef, error) {
	from, args, err := t.findingRows(ctx, f, "f.fix, f.machine", " AND f.fix IN "+numberList(page), "findings_open_fix")
	if err != nil {
		return nil, err
	}
	type one struct {
		fix int64
		core.MachineRef
	}
	list, err := all(ctx, t, func(row scanner) (x one, err error) { return x, row.Scan(&x.fix, &x.ID, &x.Name) },
		"SELECT f.fix, m.id, m.name FROM (SELECT DISTINCT f.fix, f.machine FROM "+from+") f JOIN machines m ON m.seq = f.machine ORDER BY m.name, m.id", args...)
	out := map[int64][]core.MachineRef{}
	for _, x := range list {
		if len(out[x.fix]) < core.MaxFixNames {
			out[x.fix] = append(out[x.fix], x.MachineRef)
		}
	}
	return out, err
}

func (t *tx) FindingsWithoutUpdate(ctx context.Context, f core.FindingFilter, limit int) ([]core.UnfixedPart, int, error) {
	if len(f.States) == 0 {
		f.States = []core.FindingState{core.FindingOpen}
	}
	kinds := core.FixKinds()
	if len(f.FixKinds) > 0 {
		kinds = slices.Clone(f.FixKinds)
	}
	f.FixKinds = slices.DeleteFunc(kinds, func(k core.FixKind) bool { return k == core.FixUpdate })
	if len(f.FixKinds) == 0 {
		return []core.UnfixedPart{}, 0, nil
	}
	total, err := t.TotalFindings(ctx, f, core.MaxTotal)
	if err != nil {
		return nil, 0, err
	}
	from, args, err := t.findingRows(ctx, f, "f.fix, f.facet, f.package, f.machine", "", "findings_open_fix")
	if err != nil {
		return nil, 0, err
	}
	// A machine that only answers as a web server has no system. Its findings
	// come from the banner.
	out, err := all(ctx, t, func(row scanner) (u core.UnfixedPart, err error) {
		var fix string
		var potential bool
		var m core.MachineRef
		if err := row.Scan(&u.Package, &u.System, &fix, &potential, &u.Machines, &u.Findings, &m.ID, &m.Name); err != nil {
			return u, err
		}
		x := core.Finding{}
		if x.Fix, _ = core.FixFromStored(fix); potential {
			x.Verdict = model.VerdictPotential
		}
		u.Why, _ = core.WhyUnfixedOf(x)
		if u.Machines == 1 {
			u.Machine = &m
		}
		return u, nil
	}, fmt.Sprintf(`SELECT p.name, CASE WHEN f.facet / 72 = %d THEN '' ELSE m.os END AS system, fx.fix, f.facet / 72 = %[1]d AS potential, count(DISTINCT f.machine), count(*) AS n, m.id, m.name
		FROM `, slices.Index(facetVerdicts, model.VerdictPotential))+from+` JOIN machines m ON m.seq = f.machine JOIN packages p ON p.seq = f.package JOIN fixes fx ON fx.seq = f.fix
		GROUP BY p.name, system, fx.fix, potential ORDER BY potential, n DESC, p.name, system LIMIT ?`, append(args, limit)...)
	return out, total.N, err
}

type fixGroup struct {
	core.FixGroup
	seq int64
}

func (t *tx) scanFixGroup(row scanner) (fixGroup, error) {
	var g fixGroup
	var fix, versions string
	var rank int
	err := row.Scan(&g.seq, &fix, orEmpty{&versions}, &g.Machines, &g.Findings, &g.Detections, &g.Exposed, &g.ByVersion, &g.KEV, &rank, at{&g.DueAt})
	g.Fix, _ = core.FixFromStored(fix)
	g.Key, g.Priority = g.Fix.Key(), levelOfRank(rank)
	var known []string
	for _, v := range strings.Split(versions, ",") {
		if v != "" {
			known = append(known, v)
		}
	}
	if g.Kind == core.FixUpdate {
		highest, ok := core.Highest(g.Ecosystem, known, t.compare)
		if g.FixedVersion = highest; !ok {
			g.Versions = known
		}
	}
	return g, err
}

func (t *tx) CountFindings(ctx context.Context, f core.FindingFilter) ([]core.FindingCount, error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return nil, err
	}
	out := []core.FindingCount{}
	place := map[core.FindingCount]int{} // of each group in out
	add := func(status core.FindingState, x facet, n int) {
		if n == 0 {
			return
		}
		group := core.FindingCount{Status: status, Verdict: x.shown(), Priority: x.priority(), KEV: x.kev(), Reviewed: x.reviewed()}
		i, ok := place[group]
		if !ok {
			i = len(out)
			place[group] = i
			out = append(out, group)
		}
		out[i].N += n
	}
	type row struct {
		state         core.FindingState
		facet         facet
		all, accepted int
	}
	scan := func(s scanner) (r row, err error) { return r, s.Scan(&r.state, &r.facet, &r.all, &r.accepted) }
	for _, p := range parts {
		var rows []row
		where, args := p.where.where(), p.where.args
		switch index := p.index; {
		case p.empty:
			continue
		case closedNumbers(p, f, "") != "":
			rows, err = all(ctx, t, scan, "SELECT f.state, f.facet, sum(f.n), 0 FROM "+closedNumbers(p, f, "")+" f"+where+" GROUP BY f.state, f.facet ORDER BY f.state, f.facet DESC", args...)
		case p.closed:
			rows, err = all(ctx, t, scan, "SELECT f.state, f.facet, count(*), 0 FROM findings f INDEXED BY "+index+where+" GROUP BY f.state, f.facet ORDER BY f.state, f.facet DESC", args...)
		default:
			if index == "findings_open" && aboutMachines(f) {
				index = "findings_open_machine"
				if aboutFacets(f) {
					index = "findings_open_facet"
				}
			}
			rows, err = all(ctx, t, scan, "SELECT f.state, f.facet, count(*), count(*) FILTER (WHERE f.accepted_until > ?) FROM findings f INDEXED BY "+index+where+
				" GROUP BY f.state, f.facet ORDER BY f.state, f.facet DESC", append([]any{ms(t.now)}, args...)...)
		}
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			add(r.state, r.facet, r.all-r.accepted)
			status := core.FindingAccepted
			if r.facet.exception() == falseAlarm {
				status = core.FindingFalseAlarm
			}
			add(status, r.facet, r.accepted)
		}
	}
	return out, nil
}

func (t *tx) TotalFindings(ctx context.Context, f core.FindingFilter, limit int) (core.FindingTotal, error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return core.FindingTotal{}, err
	}
	total := 0
	for _, p := range parts {
		if p.empty || total > limit {
			continue
		}
		query, args := "", slices.Clone(p.where.args)
		if table := closedNumbers(p, f, ""); table != "" {
			query = "SELECT coalesce(sum(f.n), 0) FROM " + table + " f" + p.where.where()
		} else {
			index := p.index
			if index == "findings_open" && aboutMachines(f) {
				index = "findings_open_machine"
			}
			query = "SELECT count(*) FROM (SELECT 1 FROM findings f INDEXED BY " + index + p.where.where() + " LIMIT ?)"
			args = append(args, limit+1-total)
		}
		var n int
		if err := t.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
			return core.FindingTotal{}, err
		}
		total += n
	}
	return core.FindingTotal{N: min(total, limit), More: total > limit}, nil
}

func (t *tx) FindingsOfMachine(ctx context.Context, machineID string) (map[string]core.Finding, error) {
	rows, err := all(ctx, t, t.scanFinding, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE m.id = ?", machineID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]core.Finding, len(rows))
	for _, f := range rows {
		out[f.DetectionID] = f
	}
	return out, nil
}

func (t *tx) Owners(ctx context.Context) ([]string, error) {
	return all(ctx, t, func(row scanner) (s string, err error) { return s, row.Scan(&s) }, `
		SELECT owner AS o FROM machines WHERE owner != '' AND removed_at = 0
		UNION SELECT owner FROM findings INDEXED BY findings_open WHERE state = 'open' AND owner != '' ORDER BY o COLLATE NOCASE`)
}

// selectionFilter is a selection as parts of a query.
func (t *tx) selectionParts(ctx context.Context, sel core.FindingSelection) ([]part, error) {
	if err := sel.Check(); err != nil {
		return nil, err
	}
	if sel.Filter != nil {
		return t.findingParts(ctx, *sel.Filter)
	}
	var p part
	p.index = "findings_id"
	p.where.add("f.id IN (SELECT value FROM json_each(?))", asJSON{sel.IDs})
	p.where.add("f.state != 'removed'")
	return []part{p}, nil
}

func (t *tx) PreviewSelection(ctx context.Context, sel core.FindingSelection) (core.SelectionPreview, error) {
	var out core.SelectionPreview
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return out, err
	}
	machines := map[int64]bool{}
	for _, p := range parts {
		overdue := "0" // a closed finding has no target, and its index no date
		if !p.closed {
			overdue = fmt.Sprintf("count(*) FILTER (WHERE f.state = 'open' AND f.due_at > 0 AND f.due_at <= %[1]d AND f.accepted_until <= %[1]d)", ms(t.now))
		}
		rows, err := all(ctx, t, func(row scanner) (n [7]int64, err error) {
			return n, row.Scan(&n[0], &n[1], &n[2], &n[3], &n[4], &n[5], &n[6])
		},
			"SELECT f.machine, count(*), count(*) FILTER (WHERE f.state = 'open'), count(*) FILTER (WHERE f.state = 'open' AND f.accepted_until > ?), count(*) FILTER (WHERE "+kevOfFacet+" = 1), "+
				overdue+", CASE WHEN (SELECT owner FROM machines WHERE seq = f.machine) != '' THEN count(*) ELSE count(*) FILTER (WHERE f.owner != '') END FROM findings f INDEXED BY "+
				p.index+p.where.where()+" GROUP BY f.machine", append([]any{ms(t.now)}, p.where.args...)...)
		if err != nil {
			return out, err
		}
		for _, r := range rows {
			machines[r[0]] = true
			out.Findings += int(r[1])
			out.Open += int(r[2])
			out.Accepted += int(r[3])
			out.KEV += int(r[4])
			out.Overdue += int(r[5])
			out.Owned += int(r[6])
		}
	}
	out.Machines = len(machines)
	var queries []string
	var args []any
	for _, p := range parts {
		queries, args = append(queries, "SELECT f.detection AS d FROM findings f INDEXED BY "+p.index+p.where.where()), append(args, p.where.args...)
	}
	return out, t.db.QueryRowContext(ctx, "SELECT count(DISTINCT d) FROM ("+strings.Join(queries, " UNION ALL ")+")", args...).Scan(&out.Detections)
}

func (t *tx) SelectedFindings(ctx context.Context, sel core.FindingSelection) ([]string, error) {
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range parts {
		if p.closed {
			continue
		}
		ids, err := all(ctx, t, func(row scanner) (id string, err error) { return id, row.Scan(&id) },
			"SELECT id FROM findings WHERE state = 'open' AND seq IN (SELECT f.seq FROM findings f INDEXED BY "+p.index+p.where.where()+")", p.where.args...)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}

func (t *tx) OpenByDetection(ctx context.Context, detectionIDs []string) (map[string]int, error) {
	type count struct {
		id string
		n  int
	}
	rows, err := all(ctx, t, func(row scanner) (c count, err error) { return c, row.Scan(&c.id, &c.n) },
		`SELECT id, n FROM (SELECT d.id, (SELECT count(*) FROM findings f INDEXED BY findings_open_detection WHERE f.detection = d.seq AND f.state = 'open') AS n
			FROM detections d WHERE d.id IN (SELECT value FROM json_each(?))) WHERE n > 0`, asJSON{detectionIDs})
	out := map[string]int{}
	for _, c := range rows {
		out[c.id] = c.n
	}
	return out, err
}

func (t *tx) SelectionMachines(ctx context.Context, sel core.FindingSelection) ([]core.MachineRef, error) {
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return nil, err
	}
	var queries []string
	var args []any
	for _, p := range parts {
		queries = append(queries, "SELECT f.machine FROM findings f INDEXED BY "+p.index+p.where.where())
		args = append(args, p.where.args...)
	}
	return all(ctx, t, scanRef, "SELECT id, name FROM machines WHERE enabled = 1 AND removed_at = 0 AND seq IN ("+strings.Join(queries, " UNION ")+") ORDER BY name, id", args...)
}

const eventColumns = "ef.id, e.at, e.kind, e.cause, es.id, e.content_version, e.by_actor, e.before_json, e.after_json, e.work_json, e.reason"
const eventFrom = "finding_events e JOIN findings ef ON ef.seq = e.finding LEFT JOIN scans es ON es.seq = e.scan"

// workPair is work_json.
type workPair struct {
	Before *core.Work `json:"before"`
	After  *core.Work `json:"after"`
}

type eventRow struct {
	e    *core.FindingEvent
	work workPair
}

func (r *eventRow) dest() []any {
	e := r.e
	return []any{&e.FindingID, at{&e.At}, &e.Kind, &e.Cause, orEmpty{&e.ScanID}, &e.ContentVersion, fromJSON{&e.By}, fromJSON{&e.Before}, fromJSON{&e.After}, fromJSON{&r.work}, &e.Reason}
}

func (r *eventRow) finish() { r.e.WorkBefore, r.e.WorkAfter = r.work.Before, r.work.After }

func scanEvent(row scanner) (e core.FindingEvent, err error) {
	r := eventRow{e: &e}
	err = row.Scan(r.dest()...)
	r.finish()
	return e, err
}

func (t *tx) FindingEvents(ctx context.Context, findingID string, page core.Page) (core.List[core.FindingEvent], error) {
	p := paged[core.FindingEvent]{columns: eventColumns, from: eventFrom, name: "seq", keys: []string{"e.seq"}, desc: true, scan: scanEvent}
	p.where.add("e.finding = (SELECT seq FROM findings WHERE id = ?)", findingID)
	return p.page(ctx, t, page)
}

func (t *tx) FindingChanges(ctx context.Context, from, to time.Time, kinds []core.EventKind, page core.Page) (core.List[core.FindingChangeRow], error) {
	p := t.changeRows()
	p.where.add("e.at >= ? AND e.at < ?", ms(from), ms(to))
	in(&p.where, "e.kind", kinds)
	return p.page(ctx, t, page)
}

// changeRows lists events with their findings.
func (t *tx) changeRows() paged[core.FindingChangeRow] {
	return paged[core.FindingChangeRow]{
		columns: eventColumns + ", " + findingColumns,
		from:    eventFrom + " JOIN " + strings.Replace(findingFrom, "findings f JOIN", "findings f ON f.seq = e.finding JOIN", 1),
		name:    "at", keys: []string{"e.at", "e.seq"},
		scan: func(row scanner) (core.FindingChangeRow, error) {
			var c core.FindingChangeRow
			var err error
			r := eventRow{e: &c.Event}
			c.Finding, err = t.scanFinding(prefixed{row, r.dest()})
			r.finish()
			return c, err
		},
	}
}

func (t *tx) ScanChanges(ctx context.Context, scanID string, kinds []core.EventKind, page core.Page) (core.ScanChanges, error) {
	out := core.ScanChanges{Counts: map[core.EventKind]int{}}
	var number, from, to int64
	if err := t.db.QueryRowContext(ctx, "SELECT seq, started_at, finished_at FROM scans WHERE id = ?", scanID).Scan(&number, &from, &to); err != nil {
		return out, missing(err, "scan")
	}
	if to == 0 {
		to = forever
	}
	// The events have an index by time and none by scan. A scan is a short time.
	var c conds
	c.add("e.at >= ? AND e.at <= ? AND e.scan = ?", from, to, number)
	type count struct {
		kind core.EventKind
		n    int
	}
	rows, err := all(ctx, t, func(row scanner) (x count, err error) { return x, row.Scan(&x.kind, &x.n) },
		"SELECT e.kind, count(*) FROM finding_events e JOIN findings f ON f.seq = e.finding"+c.where()+" GROUP BY e.kind", c.args...)
	if err != nil {
		return out, err
	}
	for _, x := range rows {
		out.Counts[x.kind] = x.n
	}
	p := t.changeRows()
	p.where = c
	in(&p.where, "e.kind", kinds)
	out.List, err = p.page(ctx, t, page)
	return out, err
}

// prefixed reads some columns before those that the wrapped function reads.
type prefixed struct {
	row  scanner
	dest []any
}

func (p prefixed) Scan(dest ...any) error { return p.row.Scan(append(p.dest, dest...)...) }
