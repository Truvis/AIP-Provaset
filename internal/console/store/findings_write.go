package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Everything that changes a finding goes through store.write: the row, its
// history and its spans are written together, so that none can be forgotten.
// Which change that is, is decided by the pure functions of core.

// forever is finding_spans.end_at of a span that lasts: the last millisecond
// of the year 9999.
const forever = 253402300799999

// number returns seq of a row by its id. what names the object for the
// message when there is none.
func (t *tx) number(ctx context.Context, table, id, what string) (int64, error) {
	key := table + " " + id
	if n, ok := t.numbers[key]; ok {
		return n, nil
	}
	var n int64
	// The table names come from the code and never from input.
	if err := t.db.QueryRowContext(ctx, "SELECT seq FROM "+table+" WHERE id = ?", id).Scan(&n); err != nil {
		return 0, missing(err, what)
	}
	t.remember(table, id, n)
	return n, nil
}

// scanNumber is number for a scan that may not be named. nil is stored then.
func (t *tx) scanNumber(ctx context.Context, id string) (any, error) {
	if id == "" {
		return nil, nil
	}
	return t.number(ctx, "scans", id, "scan")
}

// liveMachine is number for a machine that must not be deleted.
func (t *tx) liveMachine(ctx context.Context, id string) (int64, error) {
	n, err := t.number(ctx, "machines", id, "machine")
	if err != nil {
		return 0, err
	}
	var removed int64
	if err := t.db.QueryRowContext(ctx, "SELECT removed_at FROM machines WHERE seq = ?", n).Scan(&removed); err != nil {
		return 0, missing(err, "machine")
	}
	if removed > 0 {
		return 0, core.NotFoundf("This machine does not exist, or no longer.")
	}
	return n, nil
}

// SaveFindings writes the changes of any number of findings. With version data
// one scan can bring twenty thousand new findings of one machine or close
// thousands, so the rows of each table go in together.
func (t *tx) SaveFindings(ctx context.Context, changes []core.FindingChange, by core.Actor) error {
	fresh := map[string][]core.Finding{} // by machine: those that a wide exception may cover
	changes = storable(changes)
	shapes, err := t.learnShapes(ctx, changes)
	if err != nil {
		return err
	}
	if err := t.learnNames(ctx, changes); err != nil {
		return err
	}
	var added, changed []int // places in changes
	var seen, reshaped jsonRows
	var results []findingResult
	for i, c := range changes {
		if c.OnlySeen && len(c.Events) == 0 {
			// The same as before, which is so for nearly all findings of nearly
			// every scan. Nothing is written when the row already says "as the
			// last good scan of the machine".
			kept := c.Finding.Kept
			if kept.Seq == 0 {
				if kept.Seq, err = t.findingNumber(ctx, c.Finding.ID); err != nil {
					return err
				}
			}
			if !c.Seen {
				scan, err := t.scanNumber(ctx, c.Finding.LastScanID)
				if err != nil {
					return err
				}
				seen.add(kept.Seq, ms(c.Finding.LastSeenAt), scan)
			} else if !kept.Follows {
				seen.add(kept.Seq, 0, nil)
			}
			switch {
			case c.Result == nil:
			case shapes[i] == 0:
				results = append(results, resultOf(c.Finding.ID, c.Result))
			case shapes[i] != kept.Shape:
				reshaped.add(kept.Seq, shapes[i])
			}
			continue
		}
		if c.New {
			added = append(added, i)
		} else {
			changed = append(changed, i)
		}
		// A finding that opened or came back, or whose own exception ran out,
		// may be covered by one with a wider scope.
		if f := c.Finding; f.State == core.FindingOpen && f.ExceptionID == "" && slices.ContainsFunc(c.Events, func(e core.FindingEvent) bool {
			return e.Kind == core.EventOpened || e.Kind == core.EventReopened || e.Kind == core.EventAcceptanceEnded && e.Reason == string(core.EndExpired)
		}) {
			fresh[f.Machine.ID] = append(fresh[f.Machine.ID], f)
		}
	}
	if err := t.updateJSON(ctx, "findings", "last_seen_at, last_scan", 2, &seen, ""); err != nil {
		return err
	}
	if err := t.updateJSON(ctx, "findings", "shape", 1, &reshaped, ""); err != nil {
		return err
	}
	if err := t.saveResults(ctx, results); err != nil {
		return err
	}
	if err := t.addFindings(ctx, changes, added, shapes, by); err != nil {
		return err
	}
	if len(changed) > 0 {
		list, numbers := make([]core.FindingChange, len(changed)), make([]int64, len(changed))
		for i, at := range changed {
			list[i], numbers[i] = changes[at], shapes[at]
			if _, err := t.liveMachine(ctx, list[i].Finding.Machine.ID); err != nil {
				return err
			}
		}
		if err := t.writeFindings(ctx, list, numbers, by); err != nil {
			return err
		}
	}
	for machineID, fs := range fresh {
		if err := t.coverFindings(ctx, machineID, fs, by, fs[0].LastSeenAt); err != nil {
			return err
		}
	}
	return nil
}

const findingValues = `state, verdict, basis, severity, priority, priority_rank, urgency, tier, reviewed, kev, package, installed_version, fixed_version, fix, missing_json,
	detection_sha256, opened_at, last_seen_at, last_scan, not_checked, not_checked_reason, closed_at, resolution, reopened,
	accepted_until, accepted_since, exception_id, work_state, work_at, owner, note, ticket_url, due_at, due_rule, due_days, origin, approved_by, shape, exception, facet`
const findingValueCount = 40
const eventValues = "finding, at, kind, cause, scan, content_version, by_actor, before, after, work_json, reason, exposed_move"
const eventValueCount = 12
const spanValues = "finding, machine, episode, episode_at, cause, start_at, end_at, verdict, priority_rank, kev, accepted, start_scan, end_scan, end_reason, begins, closing, start_day, end_day, origin, facet"
const spanValueCount = 20

type findingResult struct {
	id     string
	result *model.Finding
}

func resultOf(id string, f *model.Finding) findingResult { return findingResult{id, f} }

// saveResults keeps results whole. One that is the same is not written again.
func (t *tx) saveResults(ctx context.Context, list []findingResult) error {
	var w jsonRows
	for _, r := range list {
		f := *r.result
		f.Normalize()
		w.add(r.id, asJSON{f})
	}
	return w.each(func(list string) error {
		_, err := t.exec(ctx, `INSERT INTO finding_results (finding, result_json) SELECT f.seq, v.value ->> 1 FROM json_each(?) v JOIN findings f ON f.id = v.value ->> 0 WHERE 1
			ON CONFLICT (finding) DO UPDATE SET result_json = excluded.result_json WHERE result_json != excluded.result_json`, list)
		return err
	})
}

// storable replaces bytes in the names of the changes that are no text. The
// names go through JSON on their way into the small tables, which does not
// keep such bytes. A machine that reports a package with one would otherwise
// keep all of its findings out of the database.
func storable(changes []core.FindingChange) []core.FindingChange {
	clean := func(s string) string {
		return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
	}
	out := slices.Clone(changes)
	for i := range out {
		f := &out[i].Finding
		f.DetectionID, f.Title, f.Package = clean(f.DetectionID), clean(f.Title), clean(f.Package)
		f.Fix.Distro, f.Fix.Release, f.Fix.Package = clean(f.Fix.Distro), clean(f.Fix.Release), clean(f.Fix.Package)
	}
	return out
}

// unreadTitle is true for a title of a detection that no person has read, and betterTitle
// for a new title that may take the place of the one that is there.
const (
	unreadTitle = "d.title LIKE '" + model.UnreadTitle + "%'"
	betterTitle = "excluded.title != '' AND (title = '' OR title LIKE '" + model.UnreadTitle + "%' OR excluded.title NOT LIKE '" + model.UnreadTitle + "%')"
)

// learnNames makes sure that the small tables have the detections, packages,
// fixes and snapshots of the changes, and remembers their numbers. It takes a
// few statements, whatever the number of findings.
func (t *tx) learnNames(ctx context.Context, changes []core.FindingChange) error {
	var titles jsonRows
	detections, packages, fixes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var snapshots []core.FindingSnapshot
	var alone []string // answer for one id only, now
	for _, c := range changes {
		if c.OnlySeen && len(c.Events) == 0 {
			continue
		}
		text := ""
		if core.Splits(c.Result) {
			data, err := json.Marshal(core.TextOf(c.Result))
			if err != nil {
				return err
			}
			text = string(data)
		}
		if !detections[c.Finding.DetectionID] {
			also := ""
			if c.Result != nil {
				if also = strings.Join(c.Result.Aliases, " "); also == "" {
					alone = append(alone, c.Finding.DetectionID)
				}
			}
			titles.add(c.Finding.DetectionID, c.Finding.Title, text, also)
		}
		detections[c.Finding.DetectionID], packages[c.Finding.Package], fixes[core.StoredFix(c.Finding.Fix)] = true, true, true
		for _, e := range c.Events {
			if e.Before != nil {
				snapshots = append(snapshots, *e.Before)
			}
			snapshots = append(snapshots, e.After)
		}
	}
	if err := t.learnSnapshots(ctx, snapshots); err != nil || titles.n == 0 {
		return err
	}
	// A finding that somebody works on comes with its title, but an empty one
	// never replaces a title, and neither does one that no person has read replace
	// one of somebody: the flaw has one title for all machines. A detection of our
	// own leaves the text of the version data alone.
	if err := t.insertJSON(ctx, "detections (id, title, text, also)", 4, &titles, `ON CONFLICT (id) DO UPDATE SET title = CASE WHEN `+betterTitle+` THEN excluded.title ELSE title END,
		text = CASE WHEN excluded.text != '' THEN excluded.text ELSE text END, also = CASE WHEN excluded.also != '' THEN excluded.also ELSE also END
		WHERE title != excluded.title AND `+betterTitle+` OR text != excluded.text AND excluded.text != '' OR also != excluded.also AND excluded.also != ''`); err != nil {
		return err
	}
	if len(alone) > 0 {
		if _, err := t.exec(ctx, "UPDATE detections SET also = '' WHERE id IN (SELECT value FROM json_each(?)) AND also != ''", asJSON{alone}); err != nil {
			return err
		}
	}
	for _, x := range []struct {
		table, column string
		values        map[string]bool
	}{{"detections", "id", detections}, {"packages", "name", packages}, {"fixes", "fix", fixes}} {
		values := make([]string, 0, len(x.values))
		for s := range x.values {
			if !t.knows(x.table, s) {
				values = append(values, s)
			}
		}
		if x.table != "detections" {
			if _, err := t.exec(ctx, "INSERT INTO "+x.table+" ("+x.column+") SELECT value FROM json_each(?) WHERE 1 ON CONFLICT DO NOTHING", asJSON{values}); err != nil {
				return err
			}
		}
		if err := t.readNumbers(ctx, x.table, x.table, x.column, values); err != nil {
			return err
		}
	}
	return nil
}

// readNumbers remembers seq of the rows of a small table under a name.
func (t *tx) readNumbers(ctx context.Context, name, table, column string, values []string) error {
	type known struct {
		seq  int64
		name string
	}
	rows, err := all(ctx, t, func(row scanner) (k known, err error) { return k, row.Scan(&k.seq, &k.name) },
		"SELECT seq, "+column+" FROM "+table+" WHERE "+column+" IN (SELECT value FROM json_each(?))", asJSON{notNil(values)})
	for _, k := range rows {
		t.remember(name, k.name, k.seq)
	}
	return err
}

// learnSnapshots gives every snapshot its number.
func (t *tx) learnSnapshots(ctx context.Context, list []core.FindingSnapshot) error {
	texts := map[string]core.FindingSnapshot{}
	for _, s := range list {
		if _, known := t.snapshots[s]; known {
			continue
		}
		if t.snapshots == nil {
			t.snapshots = map[core.FindingSnapshot]int64{}
		}
		t.snapshots[s] = 0
		data, err := json.Marshal(s)
		if err != nil {
			return err
		}
		texts[string(data)] = s
	}
	if len(texts) == 0 {
		return nil
	}
	values := make([]string, 0, len(texts))
	for text := range texts {
		values = append(values, text)
	}
	if _, err := t.exec(ctx, "INSERT INTO snapshots (snapshot) SELECT value FROM json_each(?) WHERE 1 ON CONFLICT DO NOTHING", asJSON{values}); err != nil {
		return err
	}
	type known struct {
		seq  int64
		text string
	}
	rows, err := all(ctx, t, func(row scanner) (k known, err error) { return k, row.Scan(&k.seq, &k.text) },
		"SELECT seq, snapshot FROM snapshots WHERE snapshot IN (SELECT value FROM json_each(?))", asJSON{values})
	if err != nil {
		return err
	}
	if len(rows) != len(texts) {
		return errors.New("a snapshot of a finding was stored as another text")
	}
	for _, k := range rows {
		t.snapshots[texts[k.text]] = k.seq
	}
	return nil
}

func (t *tx) knows(table, name string) bool {
	_, ok := t.numbers[table+" "+name]
	return ok
}

func (t *tx) remember(table, name string, number int64) {
	if t.numbers == nil {
		t.numbers = map[string]int64{}
	}
	t.numbers[table+" "+name] = number
}

// addFindings inserts new findings. places are those of the new ones in
// changes.
func (t *tx) addFindings(ctx context.Context, changes []core.FindingChange, places []int, shapes []int64, by core.Actor) error {
	if len(places) == 0 {
		return nil
	}
	var first int64
	if err := t.db.QueryRowContext(ctx, "SELECT coalesce(max(seq), 0) + 1 FROM findings").Scan(&first); err != nil {
		return err
	}
	var findings, events, spans jsonRows
	var results []findingResult
	next := first
	for _, at := range places {
		c := changes[at]
		f := c.Finding
		machine, err := t.liveMachine(ctx, f.Machine.ID)
		if err != nil {
			return err
		}
		values, err := t.valuesOfFinding(ctx, c, shapes[at])
		if err != nil {
			return err
		}
		number := next
		next++
		findings.add(append([]any{number, f.ID, machine, t.numbers["detections "+f.DetectionID], ms(f.FirstSeenAt)}, values...)...)
		if c.Result != nil && shapes[at] == 0 {
			results = append(results, resultOf(f.ID, c.Result))
		}
		list := slices.Clone(c.Events)
		for i := range list {
			values, scan, err := t.valuesOfEvent(ctx, number, &list[i], by)
			if err != nil {
				return err
			}
			events.add(values...)
			list[i].ScanID = numberOf(scan)
		}
		for _, s := range core.RebuildSpans(list) {
			spans.add(valuesOfSpan(number, machine, s)...)
		}
	}
	// With many of them the triggers would write the same numbers thousands of
	// times. They are switched off, and the new rows are added up once.
	bulk := len(places) > 50
	if bulk {
		if _, err := t.exec(ctx, "UPDATE findings_bulk SET active = 1"); err != nil {
			return err
		}
	}
	if err := t.insertJSON(ctx, "findings (seq, id, machine, detection, first_seen_at, "+findingValues+")", 5+findingValueCount, &findings, ""); err != nil {
		return taken(err, "", "A machine has a finding for one of these detections already.")
	}
	if err := t.insertJSON(ctx, "finding_events ("+eventValues+")", eventValueCount, &events, ""); err != nil {
		return err
	}
	if err := t.insertJSON(ctx, "finding_spans ("+spanValues+")", spanValueCount, &spans, ""); err != nil {
		return err
	}
	if bulk {
		if err := t.addNumbers(ctx, first, next-1); err != nil {
			return err
		}
		if _, err := t.exec(ctx, "UPDATE findings_bulk SET active = 0"); err != nil {
			return err
		}
	}
	return t.saveResults(ctx, results)
}

// openNumbers are the tables with the numbers of open findings and their
// columns before n.
var openNumbers = []struct{ table, columns string }{
	{"open_by_machine", "machine, facet, urgency"},
	{"open_by_fix", "fix, facet, urgency"},
	{"open_by_detection", "detection, facet, urgency"},
	{"open_by_machine_fix", "machine, fix, facet, urgency"},
	{"open_fix_versions", "fix, fixed_version, facet, urgency"},
	{"open_fix_detections", "fix, detection, facet, urgency"},
	{"open_by_package", "package"},
	{"open_use", "machine, fix, use, answer, facet, urgency"},
	{"open_use_by_fix", "fix, use, answer, facet, urgency"},
	{"open_use_flaws", "fix, detection, use, answer, facet, urgency"},
}

// addNumbers does for the findings from first to last what the triggers do for
// one.
func (t *tx) addNumbers(ctx context.Context, first, last int64) error {
	for _, x := range openNumbers {
		if _, err := t.exec(ctx, "INSERT INTO "+x.table+" SELECT "+x.columns+", count(*) FROM findings NOT INDEXED WHERE seq BETWEEN ? AND ? AND state = 'open' GROUP BY "+x.columns+
			" ON CONFLICT DO UPDATE SET n = n + excluded.n", first, last); err != nil {
			return err
		}
	}
	_, err := t.exec(ctx, `INSERT INTO span_days SELECT * FROM (
			SELECT 0, facet, start_day AS day, begins AS what, count(*) FROM finding_spans INDEXED BY finding_spans_finding WHERE finding BETWEEN ?1 AND ?2 GROUP BY facet, day, what
			UNION ALL SELECT 1, facet, end_day AS day, closing AS what, count(*) FROM finding_spans INDEXED BY finding_spans_finding WHERE finding BETWEEN ?1 AND ?2 GROUP BY facet, day, what) WHERE 1
		ON CONFLICT DO UPDATE SET n = n + excluded.n`, first, last)
	return err
}

func (t *tx) valuesOfFinding(ctx context.Context, c core.FindingChange, shape int64) ([]any, error) {
	f := c.Finding
	switch f.State {
	case core.FindingOpen, core.FindingResolved, core.FindingRetired, core.FindingRemoved:
	default:
		return nil, core.Invalidf("state", "A finding is stored as open, resolved, retired or removed, not as %q.", string(f.State))
	}
	if f.Work.State == "" {
		f.Work.State = core.WorkNone
	}
	if f.Origin == "" {
		f.Origin = core.OriginDetection
	}
	if f.OpenedAt.IsZero() {
		f.OpenedAt = f.FirstSeenAt
	}
	seen, scan := any(ms(f.LastSeenAt)), any(nil)
	if c.Seen && f.State == core.FindingOpen {
		seen = 0 // the last good scan of the machine, which is this one
	} else {
		var err error
		if scan, err = t.scanNumber(ctx, f.LastScanID); err != nil {
			return nil, err
		}
	}
	var missingFacts any = ""
	if len(f.MissingFacts) > 0 {
		missingFacts = asJSON{f.MissingFacts}
	}
	pkg, known := t.numbers["packages "+f.Package]
	fix, listed := t.numbers["fixes "+core.StoredFix(f.Fix)]
	if !known || !listed {
		return nil, errors.New("a finding is written before learnNames was called")
	}
	exception := noException
	if f.ExceptionID != "" {
		exception = exceptionNumber(f.ExceptionKind)
	}
	return []any{
		string(f.State), string(f.Verdict), string(f.Basis), string(f.Severity), string(f.Priority), max(f.Priority.Rank(), 0), core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed),
		string(f.Tier), f.Reviewed, f.KEV, pkg, f.InstalledVersion, f.FixedVersion, fix, missingFacts, f.DetectionSHA256,
		ms(f.OpenedAt), seen, scan, f.NotChecked, f.NotCheckedReason, ms(f.ClosedAt), string(f.Resolution), f.Reopened,
		ms(f.AcceptedUntil), ms(f.AcceptedSince), null(f.ExceptionID), string(f.Work.State), ms(f.Work.StateAt), f.Work.Owner, f.Work.Note, f.Work.TicketURL,
		ms(f.DueAt), f.DueRule, f.DueDays, string(f.Origin), f.ApprovedBy, shape, exception, facetOf(f.Shown(), f.Priority, f.KEV, f.Reviewed, exception),
	}, nil
}

// writeFinding stores the change of one finding that exists.
func (t *tx) writeFinding(ctx context.Context, c core.FindingChange, by core.Actor) error {
	return t.writeAll(ctx, []core.FindingChange{c}, by)
}

// writeAll is writeFindings for changes whose names nobody has learned yet.
func (t *tx) writeAll(ctx context.Context, changes []core.FindingChange, by core.Actor) error {
	shapes, err := t.learnShapes(ctx, changes)
	if err != nil {
		return err
	}
	if err := t.learnNames(ctx, changes); err != nil {
		return err
	}
	return t.writeFindings(ctx, changes, shapes, by)
}

// writeFindings stores changes of findings that exist, with their events,
// spans and the end of their exceptions. No finding comes twice.
func (t *tx) writeFindings(ctx context.Context, changes []core.FindingChange, shapes []int64, by core.Actor) error {
	if len(changes) == 0 {
		return nil
	}
	type kept struct {
		seq, machine, shape int64
		id                  string
	}
	ids := make([]string, len(changes))
	for i, c := range changes {
		ids[i] = c.Finding.ID
	}
	list, err := all(ctx, t, func(row scanner) (k kept, err error) { return k, row.Scan(&k.seq, &k.machine, &k.shape, &k.id) },
		"SELECT seq, machine, shape, id FROM findings WHERE id IN (SELECT value FROM json_each(?))", asJSON{ids})
	if err != nil {
		return err
	}
	known := make(map[string]kept, len(list))
	for _, k := range list {
		known[k.id] = k
	}
	var rows, events jsonRows
	var results []findingResult
	var split []int64 // whose result was whole before
	spans := map[int64][]core.FindingEvent{}
	var order []kept
	for i, c := range changes {
		k, ok := known[c.Finding.ID]
		if !ok {
			return core.NotFoundf("This finding does not exist, or no longer.")
		}
		order = append(order, k)
		shape := shapes[i]
		switch {
		case c.Result == nil:
			shape = k.shape // the result stays
		case shape == 0:
			results = append(results, resultOf(c.Finding.ID, c.Result))
		case k.shape == 0:
			split = append(split, k.seq)
		}
		values, err := t.valuesOfFinding(ctx, c, shape)
		if err != nil {
			return err
		}
		rows.add(append([]any{k.seq}, values...)...)
		for _, e := range c.Events {
			values, scan, err := t.valuesOfEvent(ctx, k.seq, &e, by)
			if err != nil {
				return err
			}
			events.add(values...)
			if movesSpans(e.Kind) {
				e.ScanID = numberOf(scan)
				spans[k.seq] = append(spans[k.seq], e)
			}
		}
	}
	if err := t.updateJSON(ctx, "findings", findingValues, findingValueCount, &rows, ""); err != nil {
		return err
	}
	if len(split) > 0 {
		if _, err := t.exec(ctx, "DELETE FROM finding_results WHERE finding IN (SELECT value FROM json_each(?))", asJSON{split}); err != nil {
			return err
		}
	}
	if err := t.saveResults(ctx, results); err != nil {
		return err
	}
	if err := t.insertJSON(ctx, "finding_events ("+eventValues+")", eventValueCount, &events, ""); err != nil {
		return err
	}
	machines := make(map[int64]int64, len(order))
	for _, k := range order {
		machines[k.seq] = k.machine
	}
	if err := t.followSpans(ctx, spans, machines); err != nil {
		return err
	}
	for i, c := range changes {
		if c.Left != nil {
			if err := t.leaveException(ctx, order[i].seq, *c.Left, by); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *tx) findingNumber(ctx context.Context, id string) (int64, error) {
	var n int64
	return n, missing(t.db.QueryRowContext(ctx, "SELECT seq FROM findings WHERE id = ?", id).Scan(&n), "finding")
}

// movesSpans reports whether an event of this kind changes a span.
func movesSpans(k core.EventKind) bool {
	return k != core.EventWork && k != core.EventNotFixed && k != core.EventAcceptanceExtended
}

// valuesOfEvent also returns the number of the scan. learnSnapshots must have
// seen the event.
func (t *tx) valuesOfEvent(ctx context.Context, finding int64, e *core.FindingEvent, by core.Actor) (values []any, scan any, err error) {
	if scan, err = t.scanNumber(ctx, e.ScanID); err != nil {
		return nil, nil, err
	}
	if e.By.IsZero() && e.ScanID == "" {
		e.By = by
	}
	if e.Cause == "" {
		return nil, nil, fmt.Errorf("the event %s of a finding has no cause", e.Kind)
	}
	var before, work any = nil, ""
	if e.Before != nil {
		before = t.snapshots[*e.Before]
	}
	after := t.snapshots[e.After]
	if after == 0 || before == int64(0) {
		return nil, nil, errors.New("an event is written before learnNames was called")
	}
	if e.WorkBefore != nil || e.WorkAfter != nil {
		work = asJSON{workPair{e.WorkBefore, e.WorkAfter}}
	}
	return []any{finding, ms(e.At), string(e.Kind), string(e.Cause), scan, e.ContentVersion, actor(e.By), before, after, work, e.Reason, e.ExposedMove()}, scan, nil
}

// spanRow is a span with its number. The scans in it are numbers as text,
// because core only carries them along.
type spanRow struct {
	seq int64
	core.FindingSpan
}

const spanColumns = "seq, episode, episode_at, cause, start_at, end_at, verdict, priority_rank, kev, accepted, start_scan, end_scan, end_reason, origin"

// numberText reads a number that can be NULL as text.
type numberText struct{ dest *string }

func (n numberText) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*n.dest = ""
	case int64:
		*n.dest = strconv.FormatInt(v, 10)
	default:
		return fmt.Errorf("a number is stored as %T", src)
	}
	return nil
}

// numberOf is the number of a scan as core carries it along, "" for none.
func numberOf(scan any) string {
	if n, ok := scan.(int64); ok {
		return strconv.FormatInt(n, 10)
	}
	return ""
}

func textNumber(s string) any {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return nil
}

// spanEnd reads end_at.
type spanEnd struct{ dest *time.Time }

func (s spanEnd) Scan(src any) error {
	if n, ok := src.(int64); ok && n == forever {
		*s.dest = time.Time{}
		return nil
	}
	return at(s).Scan(src)
}

func scanSpan(row scanner) (spanRow, error) {
	var s spanRow
	var rank, exception int
	err := row.Scan(&s.seq, &s.Episode, at{&s.EpisodeAt}, &s.Cause, at{&s.StartAt}, spanEnd{&s.EndAt}, &s.Verdict, &rank, &s.KEV, &exception,
		numberText{&s.StartScan}, numberText{&s.EndScan}, &s.EndReason, &s.Origin)
	s.Priority, s.Accepted, s.FalseAlarm = levelOfRank(rank), exception != noException, exception == falseAlarm
	return s, err
}

// closing is finding_spans.closing.
func closing(e core.SpanEnd) int {
	switch {
	case e.Fixed():
		return 1
	case e.Closes():
		return 2
	}
	return 0
}

// followSpans applies events to the spans of many findings. The events of one
// finding are in their order, and the scans in them are numbers. machines has
// the machine of each finding.
func (t *tx) followSpans(ctx context.Context, events map[int64][]core.FindingEvent, machines map[int64]int64) error {
	if len(events) == 0 {
		return nil
	}
	type lasting struct {
		finding int64
		row     spanRow
	}
	numbers := make([]int64, 0, len(events))
	for finding := range events {
		numbers = append(numbers, finding)
	}
	slices.Sort(numbers)
	list, err := all(ctx, t, func(row scanner) (l lasting, err error) {
		l.row, err = scanSpan(prefixed{row, []any{&l.finding}})
		return l, err
	}, "SELECT finding, "+spanColumns+" FROM finding_spans WHERE end_at = 253402300799999 AND finding IN (SELECT value FROM json_each(?))", asJSON{numbers})
	if err != nil {
		return err
	}
	last := make(map[int64]*spanRow, len(list))
	for i := range list {
		last[list[i].finding] = &list[i].row
	}
	var ends, starts jsonRows
	for _, finding := range numbers {
		cur := last[finding] // seq is 0 for a span that is not in the table yet
		for _, e := range events[finding] {
			scan := textNumber(e.ScanID)
			var open *core.FindingSpan
			if cur != nil {
				open = &cur.FindingSpan
			}
			change := core.NextSpan(open, e)
			if change.Drop {
				if cur.seq > 0 {
					if _, err := t.exec(ctx, "DELETE FROM finding_spans WHERE seq = ?", cur.seq); err != nil {
						return err
					}
				}
				if change.Closed != "" {
					// The span before it may wait in ends or starts.
					if err := t.writeSpans(ctx, &ends, &starts); err != nil {
						return err
					}
					if _, err := t.exec(ctx, "UPDATE finding_spans SET end_reason = ?, closing = ?, end_scan = ? WHERE finding = ? AND episode = ? AND end_at = ?",
						string(change.Closed), closing(change.Closed), scan, finding, cur.Episode, ms(cur.StartAt)); err != nil {
						return err
					}
				}
				cur = nil
			}
			if x := change.End; x != nil {
				if cur.seq > 0 {
					ends.add(cur.seq, ms(x.EndAt), dayOf(ms(x.EndAt)), scan, string(x.EndReason), closing(x.EndReason))
				} else {
					ended := *x
					ended.EndScan = numberOf(scan)
					starts.add(valuesOfSpan(finding, machines[finding], ended)...)
				}
				cur = nil
			}
			if x := change.Start; x != nil {
				cur = &spanRow{FindingSpan: *x}
			}
		}
		if cur != nil && cur.seq == 0 {
			starts.add(valuesOfSpan(finding, machines[finding], cur.FindingSpan)...)
		}
	}
	return t.writeSpans(ctx, &ends, &starts)
}

func (t *tx) writeSpans(ctx context.Context, ends, starts *jsonRows) error {
	if err := t.updateJSON(ctx, "finding_spans", "end_at, end_day, end_scan, end_reason, closing", 5, ends, ""); err != nil {
		return err
	}
	return t.insertJSON(ctx, "finding_spans ("+spanValues+")", spanValueCount, starts, "")
}

func (t *tx) insertSpan(ctx context.Context, finding, machine int64, s core.FindingSpan) error {
	values := valuesOfSpan(finding, machine, s)
	_, err := t.exec(ctx, "INSERT INTO finding_spans ("+spanValues+") VALUES ("+marks(len(values))+")", values...)
	return err
}

func valuesOfSpan(finding, machine int64, s core.FindingSpan) []any {
	end := int64(forever)
	if !s.EndAt.IsZero() {
		end = ms(s.EndAt)
	}
	return []any{finding, machine, s.Episode, ms(s.EpisodeAt), string(s.Cause), ms(s.StartAt), end, string(s.Verdict), max(s.Priority.Rank(), 0), s.KEV, spanException(s),
		textNumber(s.StartScan), textNumber(s.EndScan), string(s.EndReason), begins(s), closing(s.EndReason), dayOf(ms(s.StartAt)), dayOf(end), string(s.Origin), facetOf(core.ShownVerdict(s.Verdict, s.Origin), s.Priority, s.KEV, false, spanException(s))}
}

func (t *tx) RebuildSpans(ctx context.Context) (int, error) {
	type owner struct{ finding, machine int64 }
	findings, err := all(ctx, t, func(row scanner) (o owner, err error) { return o, row.Scan(&o.finding, &o.machine) }, "SELECT seq, machine FROM findings ORDER BY seq")
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, o := range findings {
		events, err := all(ctx, t, func(row scanner) (e core.FindingEvent, err error) {
			return e, row.Scan(at{&e.At}, &e.Kind, &e.Cause, numberText{&e.ScanID}, fromJSON{&e.After}, &e.Reason)
		}, "SELECT e.at, e.kind, e.cause, e.scan, a.snapshot, e.reason FROM finding_events e JOIN snapshots a ON a.seq = e.after WHERE e.finding = ? ORDER BY e.seq", o.finding)
		if err != nil {
			return changed, err
		}
		have, err := all(ctx, t, scanSpan, "SELECT "+spanColumns+" FROM finding_spans WHERE finding = ? ORDER BY start_at", o.finding)
		if err != nil {
			return changed, err
		}
		want := core.RebuildSpans(events)
		if slices.EqualFunc(have, want, func(a spanRow, b core.FindingSpan) bool { return a.FindingSpan == b }) {
			continue
		}
		changed++
		if _, err := t.exec(ctx, "DELETE FROM finding_spans WHERE finding = ?", o.finding); err != nil {
			return changed, err
		}
		for _, s := range want {
			if err := t.insertSpan(ctx, o.finding, o.machine, s); err != nil {
				return changed, err
			}
		}
	}
	return changed, nil
}

// openOf reads the open findings that a condition on f names, whole, with
// the number of their machine.
func (t *tx) openOf(ctx context.Context, where string, args ...any) ([]core.Finding, error) {
	return all(ctx, t, t.scanKept, "SELECT "+findingColumns+keptColumns+" FROM "+findingFrom+" WHERE f.state = 'open' AND "+where+" ORDER BY f.seq", args...)
}

func (t *tx) ChangeWork(ctx context.Context, sel core.FindingSelection, change core.WorkChange, by core.Actor, when time.Time) (int, error) {
	if err := change.Check(); err != nil {
		return 0, err
	}
	parts, err := t.selectionParts(ctx, sel)
	if err != nil {
		return 0, err
	}
	policy, err := t.policy(ctx)
	if err != nil {
		return 0, err
	}
	machines := map[string]core.Machine{}
	n, reason := 0, ""
	if change.ByTask {
		reason = core.ReasonTask
	}
	for _, p := range parts {
		if p.closed {
			continue
		}
		fs, err := t.openOf(ctx, "f.seq IN (SELECT f.seq FROM findings f"+indexed(p.index)+p.where.where()+")", p.where.args...)
		if err != nil {
			return n, err
		}
		type changed struct {
			f       core.Finding
			was, is core.Work
		}
		var list []changed
		var snapshots []core.FindingSnapshot
		for _, f := range fs {
			m, ok := machines[f.Machine.ID]
			if !ok {
				if m, err = t.Machine(ctx, f.Machine.ID); err != nil {
					return n, err
				}
				machines[f.Machine.ID] = m
			}
			was, date := f.Work, f.DueAt
			if !change.Apply(&f, m, policy, when) && f.DueAt.Equal(date) {
				continue
			}
			list = append(list, changed{f, was, f.Work})
			snapshots = append(snapshots, f.Snapshot(when))
		}
		if err := t.learnSnapshots(ctx, snapshots); err != nil {
			return n, err
		}
		var rows, events jsonRows
		for i, x := range list {
			f := x.f
			// Only these columns: the rest of the row is as it was.
			rows.add(f.Kept.Seq, string(f.Work.State), ms(f.Work.StateAt), f.Work.Owner, f.Work.Note, f.Work.TicketURL, ms(f.DueAt), f.DueRule, f.DueDays)
			values, _, err := t.valuesOfEvent(ctx, f.Kept.Seq, &core.FindingEvent{FindingID: f.ID, At: when, Kind: core.EventWork, Cause: core.CausePerson, By: by,
				Before: &snapshots[i], After: snapshots[i], WorkBefore: &x.was, WorkAfter: &x.is, Reason: reason}, by)
			if err != nil {
				return n, err
			}
			events.add(values...)
		}
		if err := t.updateJSON(ctx, "findings", "work_state, work_at, owner, note, ticket_url, due_at, due_rule, due_days", 8, &rows, ""); err != nil {
			return n, err
		}
		if err := t.insertJSON(ctx, "finding_events ("+eventValues+")", eventValueCount, &events, ""); err != nil {
			return n, err
		}
		n += len(list)
	}
	return n, nil
}

func isNoRows(err error) bool { return errors.Is(missing(err, ""), core.ErrNotFound) }
