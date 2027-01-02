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

const findingFrom = `findings f JOIN machines m ON m.seq = f.machine JOIN detections d ON d.seq = f.detection JOIN packages pk ON pk.seq = f.package JOIN fixes fx ON fx.seq = f.fix LEFT JOIN attack_states ak ON ak.detection = f.detection
	LEFT JOIN scans s ON s.seq = CASE WHEN f.last_seen_at = 0 THEN m.last_good_scan ELSE f.last_scan END LEFT JOIN exceptions x ON x.id = f.exception_id`
const findingColumns = `f.id, m.id, m.name, m.os, m.kind, ` + uncheckedSince + `, d.id, d.title, f.state, f.verdict, f.basis, f.severity, f.priority, f.tier, f.reviewed, f.kev, f.origin, f.approved_by,
	pk.name, f.installed_version, f.fixed_version, fx.fix, f.missing_json, f.detection_sha256, f.first_seen_at, f.opened_at, CASE WHEN f.last_seen_at = 0 THEN m.last_good_scan_at ELSE f.last_seen_at END, s.id,
	f.not_checked, f.not_checked_reason, f.closed_at, f.resolution, f.reopened, f.accepted_until, f.accepted_since, f.exception_id, x.kind,
	f.work_state, f.work_at, f.owner, f.note, f.ticket_url, f.due_at, f.due_rule, f.due_days, m.owner, f.use, f.use_how, f.use_part, coalesce(ak.answer, 0), coalesce(ak.flags, 0), coalesce(ak.since, ''), f.answer, f.answer_why, f.answer_takes, f.unread, f.rating_unread, f.answer_unread`

// uncheckedSince is the last good scan of a machine m whose last scan failed.
const uncheckedSince = "CASE WHEN m.last_error != '' THEN m.last_good_scan_at ELSE 0 END"

// scanFinding also fills Status for the time of the transaction.
func (t *tx) scanFinding(row scanner) (core.Finding, error) {
	var f core.Finding
	var fix, kind, machineOwner, since string
	var attacked, flags, use, answer int
	var used model.Use
	var why, takes string
	var unread bool
	err := row.Scan(&f.ID, &f.Machine.ID, &f.Machine.Name, &f.OS, &f.Kind, at{&f.UncheckedSince}, &f.DetectionID, &f.Title, &f.State, &f.Verdict, &f.Basis, &f.Severity, &f.Priority,
		&f.Tier, &f.Reviewed, &f.KEV, &f.Origin, &f.ApprovedBy, &f.Package, &f.InstalledVersion, &f.FixedVersion, &fix, fromJSON{&f.MissingFacts}, &f.DetectionSHA256,
		at{&f.FirstSeenAt}, at{&f.OpenedAt}, at{&f.LastSeenAt}, orEmpty{&f.LastScanID}, &f.NotChecked, &f.NotCheckedReason, at{&f.ClosedAt}, &f.Resolution,
		&f.Reopened, at{&f.AcceptedUntil}, at{&f.AcceptedSince}, orEmpty{&f.ExceptionID}, orEmpty{&kind},
		&f.Work.State, at{&f.Work.StateAt}, &f.Work.Owner, &f.Work.Note, &f.Work.TicketURL, at{&f.DueAt}, &f.DueRule, &f.DueDays, &machineOwner, &use, &used.How, &used.Part, &attacked, &flags, &since, &answer, &why, &takes, &f.Unread, &f.UnreadRating, &unread)
	f.Attacks = attackState(attacked, flags, since)
	f.OnList = f.Attacks.Listed
	switch { // the mark of the finding decides, see answerOf
	case f.KEV:
		f.Attacks.Answer = core.AttackUsed
	case f.Attacks.Used():
		f.Attacks.Answer = core.AttackCodePublic
	}
	f.Fix, _ = core.FixFromStored(fix)
	f.ExceptionKind = core.ExceptionKind(kind)
	if used.How != "" {
		used.State = stateOfUse(use)
		f.InUse = &used
	}
	if why != "" || takes != "" || model.AnswerAt(answer) != model.AnswerNotChecked {
		f.Applies = &model.Applies{Answer: model.AnswerAt(answer), Why: why, Takes: core.UnpackTakes(takes), Unread: unread}
	}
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

// keptColumns are read behind findingColumns by scanKept, for a change that is
// written back.
const keptColumns = ", f.seq, f.shape, f.last_seen_at = 0"

func (t *tx) scanKept(row scanner) (core.Finding, error) {
	var k core.KeptFinding
	f, err := t.scanFinding(followed{row, []any{&k.Seq, &k.Shape, &k.Follows}})
	f.Kept = k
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
		SELECT f.id, (SELECT json_extract(ea.snapshot, '$.installed_version') FROM finding_events e JOIN snapshots ea ON ea.seq = e.after WHERE e.finding = f.seq AND e.kind = 'resolved' ORDER BY e.seq DESC LIMIT 1)
		FROM findings f WHERE f.id IN (SELECT value FROM json_each(?))`, asJSON{ids})
	for _, r := range found {
		if f := &list[place[r.id]]; r.version != f.InstalledVersion {
			f.ClosedVersion = r.version
		}
	}
	return err
}

// part is a query over open or over closed findings. A filter that asks for
// both has two, because each has indexes of its own.
type part struct {
	closed bool
	where  conds
	// index is where to look for all matches: findings_open and
	// findings_closed hold every column of the conditions, and the others are
	// for a filter that leaves few findings. "" reads rows by their number.
	index string
	// plain is true when the conditions are about the state alone, dated when
	// they are about the state and closed_at. A smaller index in the order of
	// the list is then enough.
	plain, dated bool
	// empty is true when nothing can match.
	empty bool
	// first replaces the query of a list by the rows that it would give:
	// pairs of sort key and seq.
	first []position
}

// position is the place of a finding in a list.
type position struct{ key, seq any }

// indexed is the hint behind "findings f" for an index of a part.
func indexed(index string) string {
	if index == "" {
		return " NOT INDEXED"
	}
	return " INDEXED BY " + index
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
	if err := checkStates(f.States); err != nil {
		return nil, err
	}
	// These fields say nothing about a closed finding.
	if f.Overdue || !f.DueBefore.IsZero() || f.DueWithin > 0 || f.NoDue || len(f.Exceptions) > 0 || len(f.Due) > 0 {
		resolved, retired = false, false
	}
	if len(f.ClosedIn) > 0 || !f.ClosedSince.IsZero() || !f.ClosedBefore.IsZero() || f.ClosedWithin > 0 || len(f.Resolutions) > 0 || f.DueMet != nil {
		open, accepted, alarm = false, false, false
	}
	plain := len(rest.parts) == 0
	undated := f
	undated.States, undated.ClosedSince, undated.ClosedBefore, undated.ClosedWithin = nil, time.Time{}, time.Time{}, 0
	dated := emptyFilter(undated)
	var out []part
	if open || accepted || alarm {
		p := part{index: narrow.open, plain: plain, empty: empty}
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
			if narrow.open == "findings_open" {
				p.where.add("f.accepted_until > 0") // few are covered
				p.index = "findings_open_covered"
			}
		default:
			p.where.add("(f.accepted_until <= ? OR "+inForce+")", ms(t.now), ms(t.now))
		}
		p.where.join(narrow.hint)
		p.where.join(rest)
		out = append(out, p)
	}
	if resolved || retired {
		p := part{index: narrow.closed, plain: plain, dated: dated, closed: true, empty: empty}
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

// narrowing says where the matches of a filter are found.
type narrowing struct {
	open, closed string
	// hint is a condition that follows from the filter and that a partial
	// index asks for.
	hint conds
}

// findingConds turns everything but the states into conditions on f. empty is
// true when nothing can match.
func (t *tx) findingConds(ctx context.Context, f core.FindingFilter) (c conds, narrow narrowing, empty bool, err error) {
	narrow = narrowing{open: "findings_open", closed: "findings_closed"}
	// use names an index for the open findings unless there is a better one.
	use := func(index string, hint ...string) {
		if narrow.open == "findings_open" {
			narrow.open = index
			for _, h := range hint {
				narrow.hint.add(h)
			}
		}
	}
	if fs := facetsOf(f.Verdicts, f.Priorities, f.KEV, f.Reviewed); fs != nil {
		c.add("f.facet IN " + numberList(fs))
	}
	switch len(f.Machines) {
	case 0:
	case 1: // the page of a machine: "=" leads to its few findings
		c.add("f.machine = (SELECT seq FROM machines WHERE id = ?)", f.Machines[0])
		use("findings_open_machine")
		narrow.closed = "findings_machine"
	default:
		c.add("f.machine IN ("+machinesByID+")", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		c.add("f.machine IN ("+machinesByTag+")", asJSON{f.Tags})
	}
	if f.DetectionID != "" {
		c.add("f.detection = (SELECT seq FROM detections WHERE id = ?)", f.DetectionID)
		use("findings_open_detection")
		if narrow.closed == "findings_closed" {
			narrow.closed = "findings_closed_detection"
		}
	}
	if len(f.Work) > 0 && !slices.Contains(f.Work, core.WorkNone) {
		use("findings_open_work", "f.work_state != 'none'")
	}
	if len(f.Use) > 0 {
		c.add("f.use IN " + numberList(usesOf(f.Use)))
	}
	if len(f.Answers) > 0 {
		c.add("f.answer IN " + numberList(numbersOfAnswers(f.Answers)))
	}
	if f.NotChecked != nil {
		c.add("f.not_checked = ?", *f.NotChecked)
		if *f.NotChecked {
			use("findings_open_unchecked", "f.not_checked = 1")
		}
	}
	if len(f.Owners) > 0 || f.NoOwner {
		t.ownerConds(&c, f)
	}
	in(&c, "f.work_state", f.Work)
	if err := t.fixConds(ctx, &c, f); err != nil {
		return c, narrow, false, err
	}
	if f.FixKey != "" {
		use("findings_open_fix")
	}
	if len(f.Machines) > 1 || len(f.Tags) > 0 {
		use("findings_open_machine")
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
	placeConds(&c, "f.machine", f)
	attackConds(&c, f)
	if len(f.Detections) > 0 {
		c.add("f.detection IN (SELECT seq FROM detections WHERE id IN (SELECT value FROM json_each(?)))", asJSON{f.Detections})
	}
	if len(f.Due) > 0 {
		c.add(t.dueSpan()+" IN (SELECT value FROM json_each(?))", asJSON{f.Due})
	}
	if len(f.OpenedIn) > 0 {
		c.add("f.seq IN (SELECT e.finding FROM finding_events e JOIN findings g ON g.seq = e.finding AND g.opened_at = e.at WHERE e.scan IN ("+scansByID+") AND e.kind IN ('opened', 'reopened'))", asJSON{f.OpenedIn})
	}
	if len(f.ClosedIn) > 0 {
		c.add("f.seq IN (SELECT e.finding FROM finding_events e JOIN findings g ON g.seq = e.finding AND g.closed_at = e.at WHERE e.scan IN ("+scansByID+") AND e.kind IN ('resolved', 'retired'))", asJSON{f.ClosedIn})
	}
	if f.TaskID != "" {
		c.add(`EXISTS (SELECT 1 FROM tasks k JOIN task_machines km ON km.task = k.seq WHERE k.id = ? AND km.machine = f.machine AND CASE k.kind WHEN 'update' THEN f.fix IN (SELECT also FROM fix_work WHERE fix = k.fix) ELSE k.detection = f.detection END)`, f.TaskID)
	}
	if f.InTask != nil {
		c.add(map[bool]string{true: "", false: "NOT "}[*f.InTask] + `EXISTS (SELECT 1 FROM task_machines km JOIN tasks k ON k.seq = km.task WHERE km.machine = f.machine AND k.ended_at = 0 AND CASE k.kind WHEN 'update' THEN f.fix IN (SELECT also FROM fix_work WHERE fix = k.fix) ELSE k.detection = f.detection END)`)
	}
	in(&c, "f.resolution", f.Resolutions)
	if f.DueMet != nil {
		c.add("NOT " + ruledOutRow + " AND f.due_at > 0 AND f.closed_at " + map[bool]string{true: "<=", false: ">"}[*f.DueMet] + " f.due_at")
	}
	if len(f.Exceptions) > 0 {
		var kinds []int
		for _, k := range f.Exceptions {
			if slices.Contains(core.ExceptionKinds(), k) {
				kinds = append(kinds, exceptionNumber(k))
			}
		}
		c.add("f.accepted_until > ? AND "+kindOfFacet+" IN "+numberList(kinds), ms(t.now))
		use("findings_open_covered", "f.accepted_until > 0")
	}
	if f.Overdue {
		c.add("f.due_at > 0 AND f.due_at <= ? AND f.accepted_until <= ?", ms(t.now), ms(t.now))
		use("findings_open_due")
	}
	if !f.DueBefore.IsZero() {
		c.add("f.due_at > 0 AND f.due_at < ?", ms(f.DueBefore))
		use("findings_open_due")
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
		c.add(lastSeen+" >= ?", ms(f.SeenSince))
	}
	if f.WithoutVersion {
		c.add("NOT ("+onlyVersion+")", ms(t.now))
	}
	if !f.OpenedSince.IsZero() {
		c.add("f.opened_at >= ?", ms(f.OpenedSince))
	}
	if !f.ClosedSince.IsZero() {
		c.add("f.closed_at >= ?", ms(f.ClosedSince))
	}
	if !f.ClosedBefore.IsZero() {
		c.add("f.closed_at > 0 AND f.closed_at < ?", ms(f.ClosedBefore))
	}
	if f.Query != "" {
		some, rows, err := t.textFilter(ctx, &c, f.Query)
		if err != nil || !some {
			return c, narrow, true, err
		}
		if len(rows.parts) > 0 && narrow.open == "findings_open" {
			// The few that the text can mean, by their numbers.
			narrow.open, narrow.hint = "", rows
		}
	}
	return c, narrow, false, nil
}

// lastSeen is the time at which a finding was seen last. 0 stands for the last
// good scan of its machine.
const lastSeen = "CASE WHEN f.last_seen_at = 0 THEN (SELECT last_good_scan_at FROM machines WHERE seq = f.machine) ELSE f.last_seen_at END"

// fewMatches is how many open findings a text can hit so that they are looked
// up one by one. It is also the size from which on a list looks for a quick
// way. A variable, so that a test can lower it.
var fewMatches = 30_000

// textFilter looks the text up in the small tables first. A text that is in
// none of them matches nothing, and no finding is looked at. rows is a
// condition with the numbers of the open findings that can match, when they
// are few. It is empty otherwise.
func (t *tx) textFilter(ctx context.Context, c *conds, text string) (some bool, rows conds, err error) {
	like := contains(text)
	var parts, queries []string
	var args, lists []any
	open := 0
	for _, x := range []struct{ column, query, table, index string }{
		{"detection", `SELECT seq FROM detections WHERE id LIKE ?1 ESCAPE '\' OR title LIKE ?1 ESCAPE '\' OR also LIKE ?1 ESCAPE '\'`, "open_by_detection", "findings_open_detection"},
		{"package", `SELECT seq FROM packages WHERE name LIKE ?1 ESCAPE '\'`, "open_by_package", "findings_open_package"},
		{"machine", `SELECT seq FROM machines WHERE name LIKE ?1 ESCAPE '\'`, "open_by_machine", "findings_open_machine"},
	} {
		// The numbers come back as one text, which is quicker than row by row.
		var numbers string
		if err := t.db.QueryRowContext(ctx, "SELECT coalesce(group_concat(seq), '') FROM ("+x.query+")", like).Scan(&numbers); err != nil {
			return false, rows, err
		}
		if numbers == "" {
			continue
		}
		list := "[" + numbers + "]"
		parts, args = append(parts, "f."+x.column+" IN (SELECT value FROM json_each(?))"), append(args, list)
		queries, lists = append(queries, "SELECT seq FROM findings INDEXED BY "+x.index+" WHERE state = 'open' AND "+x.column+" IN (SELECT value FROM json_each(?))"), append(lists, list)
		var n int
		if err := t.db.QueryRowContext(ctx, "SELECT coalesce(sum(n), 0) FROM "+x.table+" WHERE "+x.column+" IN (SELECT value FROM json_each(?))", list).Scan(&n); err != nil {
			return false, rows, err
		}
		open += n
	}
	if len(parts) > 0 {
		c.add("("+strings.Join(parts, " OR ")+")", args...)
		if open <= fewMatches {
			rows.add("f.seq IN ("+strings.Join(queries, " UNION ")+")", lists...)
		}
	}
	return len(parts) > 0, rows, nil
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
	core.SortFindingLastSeen:  {key: lastSeen, closed: "findings_closed_last_seen"},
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

// noDue is the sort key of a finding without a target date. All of them come
// last.
const noDue = 9007199254740991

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
		if p.first != nil {
			var list jsonRows
			for _, x := range p.first {
				list.add(x.key, x.seq)
			}
			text := "[]"
			_ = list.each(func(s string) error { text = s; return nil }) // a page fits into one
			queries, args = append(queries, "SELECT value ->> 1 AS seq, value ->> 0 AS k FROM json_each(?)"), append(args, text)
			continue
		}
		where := conds{slices.Clone(p.where.parts), slices.Clone(p.where.args)}
		from, key := "findings f"+indexed(p.index), o.key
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
				index = "findings_closed_detection"
			}
			from, key = "detections d CROSS JOIN findings f INDEXED BY "+index+" ON f.detection = d.seq", "d.id"
			tail = " ORDER BY d.id" + o.direction() + ", f.seq" + o.direction() + " LIMIT ?"
		case p.closed && p.plain && o.sort == core.SortFindingDue:
			from, key = "findings f NOT INDEXED", strconv.Itoa(noDue)
			tail = " ORDER BY f.seq" + o.direction() + " LIMIT ?"
		case p.closed && o.sort == core.SortFindingDue:
			key = strconv.Itoa(noDue)
		case o.sort == core.SortFindingPriority && p.index != "findings_machine" && p.index != "findings_closed_detection":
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

// early is how many open findings there are at least for each match when a
// list reads them in its own order: it then finds a page of 50 after some
// thousands. When there are fewer matches, all of them are read and sorted.
var early = 200

// manyOpen is the number of open findings from which on quickList is worth its
// many small queries. Reading over fewer in one go is quicker.
var manyOpen = 150_000

// quickList finds the first open findings of a list in an index that has them
// in the order of the list, one group of equal keys after the other. Without
// it, SQLite reads all matches and sorts them, which is right for thousands
// and not for millions. It does nothing when the matches are few.
func (t *tx) quickList(ctx context.Context, f core.FindingFilter, parts []part, o order, after []any, limit int) error {
	var p *part
	for i := range parts {
		if !parts[i].closed && !parts[i].empty {
			p = &parts[i]
		}
	}
	if p == nil {
		return nil
	}
	if o.sort == core.SortFindingLastSeen && p.index == "findings_open" {
		return t.seenList(ctx, p, o, after, limit)
	}
	var total int
	if err := t.db.QueryRowContext(ctx, "SELECT coalesce(sum(n), 0) FROM open_by_machine").Scan(&total); err != nil || total < manyOpen {
		return err
	}
	index := p.index
	if index != "findings_open" {
		var some int
		if err := t.db.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM findings f"+indexed(index)+p.where.where()+" LIMIT ?)", append(slices.Clone(p.where.args), total/early+1)...).Scan(&some); err != nil || some <= total/early {
			return err
		}
	}
	// A filter for one machine or one detection has an index in the order of
	// urgency. For all others the one of all open findings has it.
	ordered := "findings_open"
	if index == "findings_open_detection" || index == "findings_open_machine" && len(f.Machines) == 1 {
		ordered = index
	}
	compare, sign := ">", 1
	if o.desc {
		compare, sign = "<", -1
	}
	var out []position
	// take reads the matches with one key, or in one range of keys.
	take := func(from, key string, c conds) error {
		where := conds{slices.Clone(p.where.parts), slices.Clone(p.where.args)}
		where.join(c)
		tail := " ORDER BY k" + o.direction() + ", f.seq" + o.direction()
		if _, err := strconv.Atoi(key); err == nil {
			// SQLite sorts all rows when one of the terms is a constant.
			tail = " ORDER BY f.seq" + o.direction()
		}
		rows, err := all(ctx, t, func(row scanner) (x position, err error) { return x, row.Scan(&x.seq, &x.key) },
			"SELECT f.seq, "+key+" AS k FROM "+from+where.where()+tail+" LIMIT ?", append(where.args, limit-len(out))...)
		out = append(out, rows...)
		return err
	}
	switch o.sort {
	case core.SortFindingUrgency, core.SortFindingPriority:
		// The keys that come up, from the numbers when they are there.
		type group struct{ key, urgency int64 }
		var groups []group
		n, ok, err := t.openNumbers(ctx, f)
		if err != nil {
			return err
		}
		if !ok {
			n = numbers{from: "open_by_machine f"}
		}
		key := "f.urgency"
		if o.sort == core.SortFindingPriority {
			key = rankOfFacet
		}
		if groups, err = all(ctx, t, func(row scanner) (g group, err error) { return g, row.Scan(&g.key, &g.urgency) }, "SELECT DISTINCT "+key+", f.urgency FROM "+n.from, n.args...); err != nil {
			return err
		}
		slices.SortFunc(groups, func(a, b group) int {
			return sign * cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.urgency, b.urgency))
		})
		for i := 0; i < len(groups) && len(out) < limit; {
			// Findings with one key can have several urgencies. The first ones
			// of each are read and put in order.
			key, before := groups[i].key, len(out)
			var found []position
			for ; i < len(groups) && groups[i].key == key; i++ {
				if after != nil {
					if c := sign * cmp.Compare(key, number(after[0])); c < 0 {
						continue
					}
				}
				var c conds
				c.add("f.urgency = ?", groups[i].urgency)
				if after != nil && key == number(after[0]) {
					c.add("f.seq "+compare+" ?", after[1])
				}
				out = out[:before]
				if err := take("findings f INDEXED BY "+ordered, strconv.FormatInt(key, 10), c); err != nil {
					return err
				}
				found = append(found, out[before:]...)
			}
			slices.SortFunc(found, func(a, b position) int { return sign * cmp.Compare(number(a.seq), number(b.seq)) })
			out = append(out[:before], found[:min(len(found), limit-before)]...)
		}
	case core.SortFindingFirstSeen:
		var c conds
		if after != nil {
			c.add("(f.first_seen_at, f.seq) "+compare+" (?, ?)", after...)
		}
		if err := take("findings f INDEXED BY findings_open_first_seen", "f.first_seen_at", c); err != nil {
			return err
		}
	case core.SortFindingDue:
		// Those with a date, and those without one, which come last.
		dated := func() error {
			var c conds
			c.add("f.due_at > 0")
			if after != nil {
				c.add("(f.due_at, f.seq) "+compare+" (?, ?)", after...)
			}
			return take("findings f INDEXED BY findings_open_due", "f.due_at", c)
		}
		undated := func() error {
			if len(out) >= limit || after != nil && o.desc && number(after[0]) < noDue {
				return nil
			}
			var c conds
			c.add("f.due_at = 0")
			if after != nil && number(after[0]) == noDue {
				c.add("f.seq "+compare+" ?", after[1])
			}
			return take("findings f NOT INDEXED", strconv.Itoa(noDue), c)
		}
		order := []func() error{dated, undated}
		if o.desc {
			slices.Reverse(order)
		}
		for _, f := range order {
			if len(out) < limit {
				if err := f(); err != nil {
					return err
				}
			}
		}
	case core.SortFindingMachine, core.SortFindingDetection:
		if p.plain {
			return nil // firstOf does it
		}
		from, key := "detections d CROSS JOIN findings f INDEXED BY findings_open_detection ON f.detection = d.seq", "d.id"
		if o.sort == core.SortFindingMachine {
			inner := "findings_open_machine"
			if index == "findings_open_fix" {
				inner = index
			}
			from, key = "machines m CROSS JOIN findings f INDEXED BY "+inner+" ON f.machine = m.seq", "m.name"
		}
		var c conds
		if after != nil {
			c.add("("+key+", f.seq) "+compare+" (?, ?)", after...)
		}
		if err := take(from, key, c); err != nil {
			return err
		}
	default:
		return nil
	}
	p.first = append([]position{}, out...)
	return nil
}

// seenList is quickList for the order by last seen. Nearly all open findings
// were seen by the last good scan of their machine, so the machines give the
// order. The few with a time of their own have an index.
func (t *tx) seenList(ctx context.Context, p *part, o order, after []any, limit int) error {
	compare, sign := ">", 1
	if o.desc {
		compare, sign = "<", -1
	}
	out := []position{}
	take := func(from, key, and string, args ...any) error {
		where := conds{slices.Clone(p.where.parts), slices.Clone(p.where.args)}
		where.add(and, args...)
		if after != nil {
			where.add("("+key+", f.seq) "+compare+" (?, ?)", after...)
		}
		rows, err := all(ctx, t, func(row scanner) (x position, err error) { return x, row.Scan(&x.seq, &x.key) },
			"SELECT f.seq, "+key+" FROM "+from+where.where()+" ORDER BY "+key+o.direction()+", f.seq"+o.direction()+" LIMIT ?", append(where.args, limit)...)
		out = append(out, rows...)
		return err
	}
	if err := take("findings f INDEXED BY findings_open_seen", "f.last_seen_at", "f.last_seen_at > 0"); err != nil {
		return err
	}
	type seen struct{ machine, at int64 }
	machines, err := all(ctx, t, func(row scanner) (m seen, err error) { return m, row.Scan(&m.machine, &m.at) },
		"SELECT seq, last_good_scan_at FROM machines WHERE removed_at = 0 ORDER BY last_good_scan_at"+o.direction())
	if err != nil {
		return err
	}
	if after != nil {
		machines = slices.DeleteFunc(machines, func(m seen) bool { return sign*cmp.Compare(m.at, number(after[0])) < 0 })
	}
	// One machine has a page of findings, unless the filter leaves few of them.
	own := len(out)
	for n := 1; len(machines) > 0 && len(out)-own < limit; n *= 4 {
		n = min(n, len(machines))
		for n < len(machines) && machines[n].at == machines[n-1].at {
			n++
		}
		var batch []int64
		for _, m := range machines[:n] {
			batch = append(batch, m.machine)
		}
		machines = machines[n:]
		if err := take("machines m CROSS JOIN findings f INDEXED BY findings_open_machine ON f.machine = m.seq", "m.last_good_scan_at",
			"m.seq IN "+numberList(batch)+" AND f.seq NOT IN (SELECT seq FROM findings INDEXED BY findings_open_seen WHERE state = 'open' AND last_seen_at > 0)"); err != nil {
			return err
		}
	}
	slices.SortFunc(out, func(a, b position) int {
		return sign * cmp.Or(cmp.Compare(number(a.key), number(b.key)), cmp.Compare(number(a.seq), number(b.seq)))
	})
	p.first = out[:min(len(out), limit)]
	return nil
}

// number reads a sort key that is a number, from the database or a cursor.
func number(v any) int64 {
	n, _ := v.(int64)
	return n
}

func (t *tx) Findings(ctx context.Context, f core.FindingFilter, sort core.FindingSort, desc core.Order, page core.Page) (core.List[core.Finding], error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return core.List[core.Finding]{Items: []core.Finding{}}, err
	}
	return t.findingList(ctx, &f, parts, sort, desc, page)
}

func (t *tx) FindingsOfSelection(ctx context.Context, sel core.FindingSelection, page core.Page) (core.List[core.Finding], error) {
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return core.List[core.Finding]{Items: []core.Finding{}}, err
	}
	return t.findingList(ctx, sel.Filter, parts, core.SortFindingUrgency, core.Descending, page)
}

// findingList reads a page of the findings of some parts. f is the filter they
// come from, nil for findings that are named.
func (t *tx) findingList(ctx context.Context, f *core.FindingFilter, parts []part, sort core.FindingSort, desc core.Order, page core.Page) (core.List[core.Finding], error) {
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
	if f != nil {
		if err := t.quickList(ctx, *f, parts, o, after, size+1); err != nil {
			return out, err
		}
	}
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
	at := make([]any, 2)
	if err := t.db.QueryRowContext(ctx, "SELECT "+o.key+", f.seq FROM findings f WHERE f.id = ? AND f.state != 'removed'", id).Scan(&at[0], &at[1]); err != nil {
		return out, missing(err, "finding")
	}
	back := o
	back.desc = !o.desc
	var parts []part
	for _, x := range []struct {
		order order
		dest  *string
	}{{o, &out.Next}, {back, &out.Previous}, {o, nil}} {
		if parts, err = t.findingParts(ctx, f); err != nil {
			return out, err
		}
		if x.dest == nil {
			break // quickList narrows the parts, and the place in the list needs all of them
		}
		if err := t.quickList(ctx, f, parts, x.order, at, 1); err != nil {
			return out, err
		}
		query, args := firstOf(parts, x.order, at, 1)
		err = t.db.QueryRowContext(ctx, "SELECT f.id FROM ("+query+") p JOIN findings f ON f.seq = p.seq", args...).Scan(x.dest)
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
		err := t.db.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE "+key+" "+compare+" ? OR "+key+" = ? AND f.seq "+compare+" ?), count(*) FILTER (WHERE f.seq = ?) FROM findings f"+
			indexed(p.index)+p.where.where(), append([]any{at[0], at[0], at[1], at[1]}, p.where.args...)...).Scan(&b, &n)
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
// filter leaves. and is one more condition. open names an index with the open
// findings in the order of the groups. It is taken when it holds all columns:
// when the filter is about states, verdicts, priorities, flags and machines
// only.
func (t *tx) findingRows(ctx context.Context, f core.FindingFilter, columns, and, open string) (string, []any, error) {
	// The index of open does not have the owner of a finding, so the condition
	// about it takes another form there.
	owner := f
	byOwner := open != "" && (len(f.Owners) > 0 || f.NoOwner) && aboutPlaces(f)
	if byOwner {
		f.Owners, f.NoOwner = nil, false
	}
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return "", nil, err
	}
	for i := range parts {
		if !byOwner || parts[i].empty {
			continue
		}
		if parts[i].closed {
			t.ownerConds(&parts[i].where, owner)
		} else if err := t.openOwnerConds(ctx, &parts[i].where, owner); err != nil {
			return "", nil, err
		}
	}
	var queries []string
	var args []any
	for _, p := range parts {
		index := p.index
		if !p.closed && !p.empty && open != "" && (index == "findings_open" || index == "findings_open_machine") && aboutPlaces(f) {
			index = open
		}
		queries = append(queries, "SELECT "+columns+" FROM findings f"+indexed(index)+p.where.where()+and)
		args = append(args, p.where.args...)
	}
	return "(" + strings.Join(queries, " UNION ALL ") + ") f", args, nil
}

func emptyFilter(f core.FindingFilter) bool { return reflect.ValueOf(f).IsZero() }

// aboutFacets reports whether a filter is about nothing but states, verdicts,
// priorities and flags, aboutMachines whether also about machines. There are
// small indexes, and tables of numbers, for these.
func aboutFacets(f core.FindingFilter) bool {
	f.States, f.Verdicts, f.Priorities, f.KEV, f.Reviewed = nil, nil, nil, nil, nil
	return emptyFilter(f)
}

// aboutPlaces also lets the owner through.
func aboutPlaces(f core.FindingFilter) bool {
	f.Owners, f.NoOwner = nil, false
	return aboutMachines(f)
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
		index := map[bool]string{false: "findings_open_machine", true: "findings_closed_machine"}[p.closed]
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
// group and the columns of by, together with column. x is how many of them are
// under an exception. The numbers come from the tables where that is possible.
// The indexes have the rows in the order of the group.
func (t *tx) groupRows(ctx context.Context, f core.FindingFilter, group, column, and, by string) (string, []any, error) {
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return "", nil, err
	}
	var queries []string
	var args []any
	for _, p := range parts {
		if !p.closed && !p.empty {
			n, ok, err := t.openNumbers(ctx, f, group)
			if err != nil {
				return "", nil, err
			}
			if ok {
				queries = append(queries, "SELECT f."+group+", "+column+", sum(f.n) AS n, coalesce(sum(f.n) FILTER (WHERE "+kindOfFacet+" != 0), 0) AS x FROM "+n.from+" WHERE 1"+and+" GROUP BY f."+group+by)
				args = append(args, n.args...)
				continue
			}
		}
		from, n, x := closedNumbers(p, f, group)+" f", "sum(f.n)", "0"
		if from == " f" {
			index := p.index
			if !p.closed && !p.empty && aboutMachines(f) {
				index = "findings_open_" + group
			}
			if index == "findings_closed" && aboutMachines(f) {
				index = "findings_closed_machine"
			}
			from, n = "findings f"+indexed(index), "count(*)"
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
	some := f
	if by == core.GroupDetection { // nearly all findings of a flaw belong to a few fixes
		some.Fixes = nil
	}
	if len(parts) == 1 && !parts[0].closed && !parts[0].empty && aboutMachines(some) {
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

func (t *tx) CountFixes(ctx context.Context, f core.FindingFilter) (c core.FixCounts, err error) {
	n, _, err := t.fixNumbers(ctx, f)
	if err != nil {
		return c, err
	}
	return c, t.db.QueryRowContext(ctx, "SELECT count(*), count(*) FILTER (WHERE version > 0), coalesce(sum(version), 0) FROM (SELECT f.fix, coalesce(sum(f.n) FILTER (WHERE "+versionFacet+"), 0) AS version FROM "+n.from+" GROUP BY f.fix)", n.args...).Scan(&c.Groups, &c.ByVersion, &c.Versions)
}

// fixNumbers counts open findings by update. quick is true when the tables had
// the answer.
func (t *tx) fixNumbers(ctx context.Context, f core.FindingFilter) (n numbers, quick bool, err error) {
	if n, quick, err = t.openNumbers(ctx, f, byFix); err == nil && !quick {
		n.from, n.args, err = t.findingRows(ctx, f, "f.fix, f.facet, f.urgency, 1 AS n", "", "findings_open_fix")
	}
	return n, quick, err
}

// FindingsByFix groups open findings by the update that ends them: known
// exploited ones first, then by the number exposed, then by the number of
// findings. The page of the updates says so.
func (t *tx) FindingsByFix(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.FixGroup], error) {
	if len(f.States) == 0 {
		f.States = []core.FindingState{core.FindingOpen}
	}
	out := core.List[core.FixGroup]{Items: []core.FixGroup{}}
	n, quick, err := t.fixNumbers(ctx, f)
	if err != nil {
		return out, err
	}
	// First the groups of the page in their order, then what is known about
	// them. One query for both takes three times as long.
	groups, err := paged[int64]{
		columns: "f.fix", from: n.from, fromArgs: n.args, group: "f.fix", name: "fix", desc: true,
		keys: []string{"max(" + kevOfFacet + ")", "coalesce(sum(f.n) FILTER (WHERE " + exposedFacet + "), 0)", "sum(f.n)", "f.fix"},
		scan: func(row scanner) (n int64, err error) { return n, row.Scan(&n) },
	}.page(ctx, t, page)
	out.Next = groups.Next
	if err != nil || len(groups.Items) == 0 {
		return out, err
	}
	out.Items, err = t.fixGroups(ctx, f, n, quick, groups.Items)
	return out, err
}

// fixGroups says what is known about some groups, in their order. n are the numbers of the
// filter, as fixNumbers returns them.
func (t *tx) fixGroups(ctx context.Context, f core.FindingFilter, n numbers, quick bool, seqs []int64) ([]core.FixGroup, error) {
	known, out := map[int64]*core.FixGroup{}, []core.FixGroup{}
	in := " f.fix IN " + numberList(seqs)
	list, err := all(ctx, t, func(row scanner) (g fixGroup, err error) {
		var fix string
		var rank int
		err = row.Scan(&g.seq, &fix, &g.Findings, &g.Exposed, &g.ByVersion, &g.KEV, &rank)
		g.Fix, _ = core.FixFromStored(fix)
		g.Key, g.Priority = g.Fix.Key(), levelOfRank(rank)
		return g, err
	}, "SELECT f.fix, (SELECT fix FROM fixes WHERE seq = f.fix), sum(f.n), coalesce(sum(f.n) FILTER (WHERE "+exposedFacet+"), 0), coalesce(sum(f.n) FILTER (WHERE "+versionFacet+"), 0), max("+kevOfFacet+"), max("+rankOfFacet+") FROM "+
		n.from+" WHERE"+in+" GROUP BY f.fix", n.args...)
	if err != nil {
		return out, err
	}
	for i := range list {
		known[list[i].seq] = &list[i].FixGroup
	}
	if err := t.fixReach(ctx, f, in, quick, known); err != nil {
		return out, err
	}
	owners, names, err := t.fixOwners(ctx, f, seqs, quick)
	if err != nil {
		return out, err
	}
	keys := make([]string, 0, len(known))
	for _, g := range known {
		if g.Kind == core.FixUpdate {
			keys = append(keys, g.Key)
		}
	}
	programs, err := t.ProgramsOf(ctx, keys, nil)
	if err != nil {
		return out, err
	}
	for _, seq := range seqs {
		g := *known[seq]
		g.Owners, g.Names = owners[seq], names[seq]
		if g.Kind == core.FixUpdate {
			restart := core.RestartOf(g.Fix, programs[g.Key])
			g.Restart = &restart
		}
		out = append(out, g)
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
		if x.Fix.Package != "" {
			u.Package, u.Key = x.Fix.Package, x.Fix.Key()
		}
		u.Why, _ = core.WhyUnfixedOf(x)
		if u.Machines == 1 {
			u.Machine = &m
		}
		return u, nil
	}, fmt.Sprintf(`SELECT CASE WHEN fx.fix LIKE '%%|' THEN p.name ELSE '' END AS package, CASE WHEN f.facet / 72 = %d THEN '' ELSE m.os END AS system, fx.fix, f.facet / 72 = %[1]d AS potential, count(DISTINCT f.machine), count(*) AS n, m.id, m.name
		FROM `, slices.Index(facetVerdicts, model.VerdictPotential))+from+` JOIN machines m ON m.seq = f.machine JOIN packages p ON p.seq = f.package JOIN fixes fx ON fx.seq = f.fix
		GROUP BY package, system, fx.fix, potential ORDER BY potential, n DESC, min(p.name), system LIMIT ?`, append(args, limit)...)
	return out, total.N, err
}

// fixOwners are the owners of the machines of each group, the one with the most
// machines first, and the first machines by name when the filter names one
// owner.
func (t *tx) fixOwners(ctx context.Context, f core.FindingFilter, page []int64, quick bool) (map[int64][]core.OwnerCount, map[int64][]core.MachineRef, error) {
	in := " f.fix IN " + numberList(page)
	var n numbers
	var err error
	if quick {
		if n, _, err = t.openNumbers(ctx, f, byFix, byMachine); err == nil {
			n.from += " JOIN machines m ON m.seq = f.machine WHERE" + in
		}
	} else if n.from, n.args, err = t.findingRows(ctx, f, "f.fix, f.machine", " AND"+in, "findings_open_fix"); err == nil {
		n.from += " JOIN machines m ON m.seq = f.machine"
	}
	if err != nil {
		return nil, nil, err
	}
	type share struct {
		fix int64
		core.OwnerCount
	}
	shares, err := all(ctx, t, func(row scanner) (s share, err error) { return s, row.Scan(&s.fix, &s.Owner, &s.Machines) },
		"SELECT f.fix, m.owner, count(DISTINCT f.machine) AS machines FROM "+n.from+" GROUP BY f.fix, m.owner ORDER BY f.fix, machines DESC, m.owner", n.args...)
	if err != nil {
		return nil, nil, err
	}
	owners := map[int64][]core.OwnerCount{}
	for _, s := range shares {
		owners[s.fix] = append(owners[s.fix], s.OwnerCount)
	}
	if one := len(f.Owners) == 1 && !f.NoOwner || f.NoOwner && len(f.Owners) == 0; !one {
		return owners, nil, nil
	}
	names, err := t.fixMachines(ctx, f, page)
	return owners, names, err
}

// fixReach fills what the numbers of a group do not have: how many machines
// and different detections it is about, the version that ends all of it, and
// the first target date.
func (t *tx) fixReach(ctx context.Context, f core.FindingFilter, in string, quick bool, known map[int64]*core.FixGroup) error {
	versions := map[int64][]string{}
	take := func(set func(g *core.FixGroup, seq int64, v any), query string, args []any) error {
		type pair struct {
			fix int64
			v   any
		}
		list, err := all(ctx, t, func(row scanner) (p pair, err error) { return p, row.Scan(&p.fix, &p.v) }, query, args...)
		for _, p := range list {
			if g := known[p.fix]; g != nil {
				set(g, p.fix, p.v)
			}
		}
		return err
	}
	machines := func(g *core.FixGroup, _ int64, v any) { g.Machines = int(number(v)) }
	version := func(_ *core.FixGroup, seq int64, v any) {
		if s, _ := v.(string); s != "" {
			versions[seq] = append(versions[seq], s)
		}
	}
	if quick {
		n, _, err := t.openNumbers(ctx, f, byFix, byMachine)
		if err != nil {
			return err
		}
		if err := take(machines, "SELECT f.fix, count(DISTINCT f.machine) FROM "+n.from+" WHERE"+in+" GROUP BY f.fix", n.args); err != nil {
			return err
		}
	}
	d, some, err := t.openNumbers(ctx, f, byFix, byDetection)
	if err != nil {
		return err
	}
	v, _, err := t.openNumbers(ctx, f, byFix, byVersion)
	if err != nil {
		return err
	}
	if !some {
		// The findings of some machines: the index has them by update and
		// machine.
		if d.from, d.args, err = t.findingRows(ctx, f, "f.fix, f.machine, f.facet, f.detection, f.fixed_version", " AND"+in, "findings_open_fix"); err != nil {
			return err
		}
		if !quick {
			if err := take(machines, "SELECT f.fix, count(DISTINCT f.machine) FROM "+d.from+" GROUP BY f.fix", d.args); err != nil {
				return err
			}
		}
	}
	// One look at the flaws for their number and for what is known about attacks, and
	// for the versions too where no table has them.
	type both struct {
		fix        int64
		detections int
		weight     int
		versions   []string
	}
	ofThese, group := "'[]'", " WHERE"+in+" GROUP BY f.fix"
	if some {
		if err := take(version, "SELECT DISTINCT f.fix, f.fixed_version FROM "+v.from+" WHERE"+in, v.args); err != nil {
			return err
		}
	} else {
		ofThese, group = "json_group_array(DISTINCT f.fixed_version)", " GROUP BY f.fix"
	}
	list, err := all(ctx, t, func(row scanner) (b both, err error) {
		return b, row.Scan(&b.fix, &b.detections, &b.weight, fromJSON{&b.versions})
	}, "SELECT f.fix, count(DISTINCT f.detection), max("+weightOfAnswer+"), "+ofThese+" FROM "+d.from+" "+joinAttacks+group, d.args...)
	if err != nil {
		return err
	}
	for _, b := range list {
		if g := known[b.fix]; g != nil {
			g.Detections, g.Attacks = b.detections, answersByWeight[b.weight]
			for _, v := range b.versions {
				version(g, b.fix, v)
			}
		}
	}
	unread, err := t.unreadVersions(ctx, slices.Collect(maps.Keys(known)))
	if err != nil {
		return err
	}
	for seq, g := range known {
		names := unread[seq]
		if names == nil {
			names = &core.FixVersions{}
			for _, v := range versions[seq] {
				names.Add(v, false, 0)
			}
		}
		r := names.Reach(g.Ecosystem, t.compare)
		if g.Unread = r.Unread; g.Kind == core.FixUpdate || g.Kind == core.FixSubscription {
			g.FixedVersion, g.Versions, g.Beyond = r.Version, r.Versions, r.Beyond
		}
	}
	// The groups are those of the filter already, so the update is left out here.
	f.FixKey, f.FixKinds, f.UpdateAttacks, f.UpdateTask, f.UpdateRestart = "", nil, nil, nil, nil
	due := func(g *core.FixGroup, _ int64, v any) { g.DueAt = time.UnixMilli(number(v)).UTC() }
	if !aboutPlaces(f) {
		// Such a filter leaves few findings, and finding them is the work. They
		// are looked for once.
		from, args, err := t.findingRows(ctx, f, "f.fix, f.due_at", " AND f.due_at > 0 AND"+in, "")
		if err != nil {
			return err
		}
		return take(due, "SELECT f.fix, min(f.due_at) FROM "+from+" GROUP BY f.fix", args)
	}
	// The first date: the index has them in this order, so each group takes
	// one look unless its first findings do not match the filter.
	parts, err := t.findingParts(ctx, f)
	if err != nil {
		return err
	}
	for _, p := range parts {
		if p.closed || p.empty {
			continue
		}
		var queries []string
		var args []any
		for seq := range known {
			queries = append(queries, "SELECT * FROM (SELECT f.fix, f.due_at FROM findings f INDEXED BY findings_open_fix_due"+p.where.where()+" AND f.due_at > 0 AND f.fix = "+strconv.FormatInt(seq, 10)+" ORDER BY f.due_at LIMIT 1)")
			args = append(args, p.where.args...)
		}
		if err := take(due, strings.Join(queries, " UNION ALL "), args); err != nil {
			return err
		}
	}
	return nil
}

type fixGroup struct {
	core.FixGroup
	seq int64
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
			rows, err = all(ctx, t, scan, "SELECT f.state, f.facet, count(*), 0 FROM findings f"+indexed(index)+where+" GROUP BY f.state, f.facet ORDER BY f.state, f.facet DESC", args...)
		default:
			n, ok, nerr := t.openNumbers(ctx, f)
			if nerr != nil {
				return nil, nerr
			}
			if ok {
				rows, err = all(ctx, t, func(s scanner) (r row, err error) {
					r.state = core.FindingOpen
					err = s.Scan(&r.facet, &r.all)
					if r.facet.exception() != noException {
						r.accepted = r.all
					}
					return r, err
				}, "SELECT f.facet, sum(f.n) FROM "+n.from+" GROUP BY f.facet ORDER BY f.facet DESC", n.args...)
				break
			}
			rows, err = all(ctx, t, scan, "SELECT f.state, f.facet, count(*), count(*) FILTER (WHERE f.accepted_until > ?) FROM findings f"+indexed(index)+where+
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
			query = "SELECT count(*) FROM (SELECT 1 FROM findings f" + indexed(p.index) + p.where.where() + " LIMIT ?)"
			args = append(args, limit+1-total)
			if !p.closed {
				n, ok, err := t.openNumbers(ctx, f)
				if err != nil {
					return core.FindingTotal{}, err
				}
				if ok {
					query, args = "SELECT coalesce(sum(f.n), 0) FROM "+n.from, n.args
				}
			}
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
	machine, err := t.number(ctx, "machines", machineID, "machine")
	if err != nil {
		return nil, err
	}
	rows, err := all(ctx, t, t.scanKept, "SELECT "+findingColumns+keptColumns+" FROM "+findingFrom+" WHERE f.machine = ?", machine)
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
		UNION SELECT owner FROM findings INDEXED BY findings_open_owned WHERE state = 'open' AND owner != '' ORDER BY o COLLATE NOCASE`)
}

// UpdateSystems reads the names of the updates with an open finding. There are
// at most as many as packages on all systems, and no finding is read.
func (t *tx) UpdateSystems(ctx context.Context) ([]core.Fix, error) {
	names, err := all(ctx, t, func(row scanner) (s string, err error) { return s, row.Scan(&s) },
		"SELECT x.fix FROM fixes x WHERE x.fix >= ? AND x.fix < ? AND EXISTS (SELECT 1 FROM open_by_fix f WHERE f.fix = x.seq) ORDER BY x.fix", string(core.FixUpdate)+"|", string(core.FixUpdate)+"}")
	if err != nil {
		return nil, err
	}
	out := []core.Fix{}
	for _, s := range names { // in the order of their systems
		if x, ok := core.FixFromStored(s); ok {
			x = core.Fix{Ecosystem: x.Ecosystem, Distro: x.Distro, Release: x.Release}
			if len(out) == 0 || out[len(out)-1] != x {
				out = append(out, x)
			}
		}
	}
	return out, nil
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
	machines := map[int64]int64{} // with the number of findings
	type count struct{ machine, all, open, accepted, kev int64 }
	add := func(list []count) {
		for _, r := range list {
			machines[r.machine] += r.all
			out.Findings += int(r.all)
			out.Open += int(r.open)
			out.Accepted += int(r.accepted)
			out.KEV += int(r.kev)
		}
	}
	scan := func(row scanner) (n count, err error) {
		return n, row.Scan(&n.machine, &n.all, &n.open, &n.accepted, &n.kev)
	}
	var queries []string // the detections
	var args []any
	for _, p := range parts {
		if !p.closed && !p.empty && sel.Filter != nil {
			n, ok, err := t.openNumbers(ctx, *sel.Filter, byMachine)
			if err != nil {
				return out, err
			}
			if ok {
				list, err := all(ctx, t, scan, "SELECT f.machine, sum(f.n), sum(f.n), coalesce(sum(f.n) FILTER (WHERE "+kindOfFacet+" != 0), 0), coalesce(sum(f.n) FILTER (WHERE "+kevOfFacet+" = 1), 0) FROM "+n.from+" GROUP BY f.machine", n.args...)
				if err != nil {
					return out, err
				}
				add(list)
				d, ok, err := t.openNumbers(ctx, *sel.Filter, byDetection)
				if err != nil {
					return out, err
				}
				if ok {
					queries, args = append(queries, "SELECT f.detection AS d FROM "+d.from), append(args, d.args...)
				} else {
					queries, args = append(queries, "SELECT f.detection AS d FROM findings f"+indexed(p.index)+p.where.where()), append(args, p.where.args...)
				}
				continue
			}
		}
		list, err := all(ctx, t, scan, "SELECT f.machine, count(*), count(*) FILTER (WHERE f.state = 'open'), count(*) FILTER (WHERE f.state = 'open' AND f.accepted_until > ?), count(*) FILTER (WHERE "+kevOfFacet+" = 1) FROM findings f"+
			indexed(p.index)+p.where.where()+" GROUP BY f.machine", append([]any{ms(t.now)}, p.where.args...)...)
		if err != nil {
			return out, err
		}
		add(list)
		queries, args = append(queries, "SELECT f.detection AS d FROM findings f"+indexed(p.index)+p.where.where()), append(args, p.where.args...)
	}
	out.Machines = len(machines)
	if out.Overdue, err = t.overdueIn(ctx, sel, parts); err != nil {
		return out, err
	}
	if out.Owned, err = t.ownedIn(ctx, sel, parts, machines); err != nil {
		return out, err
	}
	return out, t.db.QueryRowContext(ctx, "SELECT count(DISTINCT d) FROM ("+strings.Join(queries, " UNION ALL ")+")", args...).Scan(&out.Detections)
}

// overdueIn counts the findings of a selection that are late.
func (t *tx) overdueIn(ctx context.Context, sel core.FindingSelection, parts []part) (n int, err error) {
	if sel.Filter != nil {
		f := *sel.Filter
		f.Overdue = true
		if parts, err = t.findingParts(ctx, f); err != nil {
			return 0, err
		}
	}
	for _, p := range parts {
		if p.closed || p.empty {
			continue
		}
		var some int
		if err := t.db.QueryRowContext(ctx, "SELECT count(*) FROM findings f"+indexed(p.index)+p.where.where()+" AND f.state = 'open' AND f.due_at > 0 AND f.due_at <= ? AND f.accepted_until <= ?",
			append(slices.Clone(p.where.args), ms(t.now), ms(t.now))...).Scan(&some); err != nil {
			return 0, err
		}
		n += some
	}
	return n, nil
}

// ownedIn counts those that have an owner: all on a machine that has one, and
// those with one of their own. machines has the number of findings of each.
func (t *tx) ownedIn(ctx context.Context, sel core.FindingSelection, parts []part, machines map[int64]int64) (n int, err error) {
	owned, err := all(ctx, t, func(row scanner) (seq int64, err error) { return seq, row.Scan(&seq) }, "SELECT seq FROM machines WHERE owner != ''")
	if err != nil {
		return 0, err
	}
	for _, seq := range owned {
		n += int(machines[seq])
	}
	some, err := t.someOwned(ctx)
	if err != nil {
		return 0, err
	}
	for _, p := range parts {
		if p.empty || !p.closed && sel.Filter != nil && !some {
			continue
		}
		var own int
		if err := t.db.QueryRowContext(ctx, "SELECT count(*) FROM findings f"+indexed(p.index)+p.where.where()+" AND f.owner != '' AND f.machine IN (SELECT seq FROM machines WHERE owner = '')", p.where.args...).Scan(&own); err != nil {
			return 0, err
		}
		n += own
	}
	return n, nil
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
			"SELECT id FROM findings WHERE state = 'open' AND seq IN (SELECT f.seq FROM findings f"+indexed(p.index)+p.where.where()+")", p.where.args...)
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
		`SELECT d.id, sum(n.n) FROM detections d JOIN open_by_detection n ON n.detection = d.seq WHERE d.id IN (SELECT value FROM json_each(?)) GROUP BY d.seq`, asJSON{detectionIDs})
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
		if !p.closed && !p.empty && sel.Filter != nil {
			n, ok, err := t.openNumbers(ctx, *sel.Filter, byMachine)
			if err != nil {
				return nil, err
			}
			if ok {
				queries, args = append(queries, "SELECT f.machine FROM "+n.from), append(args, n.args...)
				continue
			}
		}
		queries = append(queries, "SELECT f.machine FROM findings f"+indexed(p.index)+p.where.where())
		args = append(args, p.where.args...)
	}
	return all(ctx, t, scanRef, "SELECT id, name FROM machines WHERE enabled = 1 AND removed_at = 0 AND seq IN ("+strings.Join(queries, " UNION ")+") ORDER BY name, id", args...)
}

const eventColumns = "ef.id, e.at, e.kind, e.cause, es.id, e.content_version, e.by_actor, eb.snapshot, ea.snapshot, e.work_json, e.reason"
const eventFrom = "finding_events e JOIN findings ef ON ef.seq = e.finding JOIN snapshots ea ON ea.seq = e.after LEFT JOIN snapshots eb ON eb.seq = e.before LEFT JOIN scans es ON es.seq = e.scan"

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
	return []any{&e.FindingID, at{&e.At}, &e.Kind, &e.Cause, orEmpty{&e.ScanID}, &e.ContentVersion, fromJSON{&e.By}, orNull{&e.Before}, fromJSON{&e.After}, fromJSON{&r.work}, &e.Reason}
}

func (r *eventRow) finish() { r.e.WorkBefore, r.e.WorkAfter = r.work.Before, r.work.After }

func scanEvent(row scanner) (e core.FindingEvent, err error) {
	r := eventRow{e: &e}
	err = row.Scan(r.dest()...)
	r.finish()
	return e, err
}

func (t *tx) FindingEvents(ctx context.Context, findingID string, page core.Page) (core.List[core.FindingEvent], error) {
	p := paged[core.FindingEvent]{columns: eventColumns + ", " + originColumns, from: eventFrom + " LEFT JOIN schedules sch ON sch.id = es.schedule_id", name: "seq", keys: []string{"e.seq"}, desc: true,
		scan: func(row scanner) (core.FindingEvent, error) {
			var of core.ScanOrigin
			e, err := scanEvent(followed{row, []any{&of.Trigger, fromJSON{&of.By}, &of.Schedule}})
			if e.ScanID != "" {
				e.ScanOf = &of
			}
			return e, err
		}}
	p.where.add("e.finding = (SELECT seq FROM findings WHERE id = ?)", findingID)
	return p.page(ctx, t, page)
}

func (t *tx) FindingChanges(ctx context.Context, f core.ChangeFilter, page core.Page) (core.List[core.FindingChangeRow], error) {
	p := t.changeRows()
	p.where.add("e.at >= ? AND e.at < ?", ms(f.From), ms(f.To))
	in(&p.where, "e.kind", f.Kinds)
	if f.WithoutVersion {
		p.where.add("NOT ("+onlyVersion+")", ms(t.now))
	}
	return p.page(ctx, t, page)
}

// onlyVersion is true for the findings that core.FindingFilter.WithoutVersion
// leaves out.
const onlyVersion = versionFacet + " AND " + kevOfFacet + " = 0 AND f.accepted_until <= ?"

func (t *tx) VersionSums(ctx context.Context, machineID string) ([]core.VersionSum, error) {
	return all(ctx, t, func(row scanner) (s core.VersionSum, err error) {
		var fix string
		var rank, answer int
		err = row.Scan(&s.Owner, &rank, &fix, &s.InstalledVersion, at{&s.DueAt}, &s.DueDays, at{&s.OpenedAt}, &s.ApprovedBy, &answer, &s.N)
		s.Priority, s.Answer = levelOfRank(rank), core.AnswerAt(answer)
		s.Fix, _ = core.FixFromStored(fix)
		return s, err
	}, `SELECT CASE WHEN g.owner = '' THEN m.owner ELSE g.owner END, g.priority_rank, fx.fix, g.installed, g.due_at, g.due_days, g.opened, g.approved_by, g.answer, g.n
		FROM (SELECT f.machine, f.owner, f.priority_rank, f.fix, min(f.installed_version) AS installed, f.due_at, f.due_days, min(f.opened_at) AS opened, f.approved_by, f.answer, count(*) AS n
			FROM findings f INDEXED BY findings_open_machine WHERE f.state = 'open' AND f.machine = (SELECT seq FROM machines WHERE id = ?) AND `+onlyVersion+`
			GROUP BY f.owner, f.priority_rank, f.fix, f.due_at, f.due_days, f.approved_by, f.answer, f.opened_at / 86400000) g
		JOIN machines m ON m.seq = g.machine JOIN fixes fx ON fx.seq = g.fix ORDER BY fx.fix, g.priority_rank DESC, g.owner, g.due_at, g.approved_by, g.opened, g.answer`, machineID, ms(t.now))
}

func (t *tx) FixedVersions(ctx context.Context) (map[string][]string, error) {
	out := map[string][]string{}
	rows, err := all(ctx, t, func(row scanner) (x [2]string, err error) { return x, row.Scan(&x[0], &x[1]) },
		// Without those that only detections name which nobody has read.
		`SELECT DISTINCT fx.fix, v.fixed_version FROM open_fix_versions v JOIN fixes fx ON fx.seq = v.fix WHERE v.fixed_version != ''
			AND (v.fix NOT IN (SELECT fix FROM findings INDEXED BY findings_open_unread WHERE state = 'open' AND unread = 1)
				OR EXISTS (SELECT 1 FROM findings f INDEXED BY findings_open_fix WHERE f.fix = v.fix AND f.state = 'open' AND f.fixed_version = v.fixed_version AND f.unread = 0)) ORDER BY 1, 2`)
	for _, x := range rows {
		if fix, ok := core.FixFromStored(x[0]); ok {
			out[fix.Key()] = append(out[fix.Key()], x[1])
		}
	}
	return out, err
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
	var number int64
	if err := t.db.QueryRowContext(ctx, "SELECT seq FROM scans WHERE id = ?", scanID).Scan(&number); err != nil {
		return out, missing(err, "scan")
	}
	var c conds
	c.add("e.scan = ?", number)
	type count struct {
		kind core.EventKind
		n    int
	}
	rows, err := all(ctx, t, func(row scanner) (x count, err error) { return x, row.Scan(&x.kind, &x.n) },
		"SELECT e.kind, count(*) FROM finding_events e INDEXED BY finding_events_scan"+c.where()+" GROUP BY e.kind", c.args...)
	if err != nil {
		return out, err
	}
	for _, x := range rows {
		out.Counts[x.kind] = x.n
	}
	// Within a scan the events are in the order in which they were written.
	p := t.changeRows()
	p.name, p.keys, p.where = "scan", []string{"e.seq"}, c
	p.from = strings.Replace(p.from, "finding_events e", "finding_events e INDEXED BY finding_events_scan", 1)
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

// followed reads some columns behind those that the wrapped function reads.
type followed struct {
	row  scanner
	dest []any
}

func (p followed) Scan(dest ...any) error { return p.row.Scan(append(dest, p.dest...)...) }
