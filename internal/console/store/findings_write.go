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

func (t *tx) SaveFindings(ctx context.Context, changes []core.FindingChange, by core.Actor) error {
	// Findings about which a scan said the same as before are nearly all.
	// They get two values that they share.
	type stamp struct {
		at   int64
		scan string
	}
	same := map[stamp][]string{}
	fresh := map[string][]core.Finding{} // by machine: those that a wide exception may cover
	w := newFindingRows()
	changes = storable(changes)
	if err := t.learnNames(ctx, changes); err != nil {
		return err
	}
	for _, c := range changes {
		if c.OnlySeen && len(c.Events) == 0 {
			key := stamp{ms(c.Finding.LastSeenAt), c.Finding.LastScanID}
			same[key] = append(same[key], c.Finding.ID)
			if err := w.result(c.Finding.ID, c.Result); err != nil {
				return err
			}
			continue
		}
		machine, err := t.liveMachine(ctx, c.Finding.Machine.ID)
		if err != nil {
			return err
		}
		if c.New {
			err = t.addFinding(ctx, w, machine, c, by)
		} else {
			err = t.writeFinding(ctx, machine, c, by)
		}
		if err != nil {
			return err
		}
		// A finding that opened or came back, or whose own exception ran out,
		// may be covered by one with a wider scope.
		if f := c.Finding; f.State == core.FindingOpen && f.ExceptionID == "" && slices.ContainsFunc(c.Events, func(e core.FindingEvent) bool {
			return e.Kind == core.EventOpened || e.Kind == core.EventReopened || e.Kind == core.EventAcceptanceEnded && e.Reason == string(core.EndExpired)
		}) {
			fresh[f.Machine.ID] = append(fresh[f.Machine.ID], f)
		}
	}
	if err := t.insertFindings(ctx, w); err != nil {
		return err
	}
	for key, ids := range same {
		scan, err := t.scanNumber(ctx, key.scan)
		if err != nil {
			return err
		}
		if _, err := t.exec(ctx, "UPDATE findings SET last_seen_at = ?, last_scan = ? WHERE id IN (SELECT value FROM json_each(?))", key.at, scan, asJSON{ids}); err != nil {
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
	accepted_until, accepted_since, exception_id, work_state, work_at, owner, note, ticket_url, due_at, due_rule, due_days, origin, approved_by, exception, facet`
const findingValueCount = 39
const eventValues = "finding, at, kind, cause, scan, content_version, by_actor, before_json, after_json, work_json, reason"
const spanValues = "finding, machine, episode, episode_at, cause, start_at, end_at, verdict, priority_rank, kev, accepted, start_scan, end_scan, end_reason, begins, closing, start_day, end_day, origin, facet"

// findingRows are the rows of new findings and of results, table by table.
type findingRows struct {
	findings, events, spans rows
	// results have the id of the finding, because an old one has no number
	// here.
	results []findingResult
	next    int64 // findings.seq of the next new finding
}

// resultsAtOnce bounds the JSON of one statement.
const resultsAtOnce = 200

type findingResult struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

func newFindingRows() *findingRows {
	return &findingRows{
		findings: rows{insert: "INSERT INTO findings (seq, id, machine, detection, first_seen_at, " + findingValues + ")", width: 5 + findingValueCount},
		events:   rows{insert: "INSERT INTO finding_events (" + eventValues + ")", width: 11},
		spans:    rows{insert: "INSERT INTO finding_spans (" + spanValues + ")", width: 20},
	}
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

// learnNames makes sure that the small tables have the detections, packages
// and fixes of the changes, and remembers their numbers. It takes six
// statements, whatever the number of findings.
func (t *tx) learnNames(ctx context.Context, changes []core.FindingChange) error {
	type title struct {
		ID   string `json:"id"`
		Text string `json:"title"`
	}
	var titles []title
	packages, fixes := []string{}, []string{}
	for _, c := range changes {
		if c.OnlySeen && len(c.Events) == 0 {
			continue
		}
		titles = append(titles, title{c.Finding.DetectionID, c.Finding.Title})
		packages = append(packages, c.Finding.Package)
		fixes = append(fixes, core.StoredFix(c.Finding.Fix))
	}
	if len(titles) == 0 {
		return nil
	}
	// A finding that somebody works on comes with its title, but an empty one
	// never replaces a title.
	if _, err := t.exec(ctx, `INSERT INTO detections (id, title) SELECT value ->> 'id', value ->> 'title' FROM json_each(?) WHERE 1
		ON CONFLICT (id) DO UPDATE SET title = excluded.title WHERE title != excluded.title AND excluded.title != ''`, asJSON{titles}); err != nil {
		return err
	}
	ids := make([]string, len(titles))
	for i, x := range titles {
		ids[i] = x.ID
	}
	for _, x := range []struct {
		table, column string
		values        []string
	}{{"detections", "id", ids}, {"packages", "name", packages}, {"fixes", "fix", fixes}} {
		slices.Sort(x.values)
		values := asJSON{slices.Compact(x.values)}
		if x.table != "detections" {
			if _, err := t.exec(ctx, "INSERT INTO "+x.table+" ("+x.column+") SELECT value FROM json_each(?) WHERE 1 ON CONFLICT DO NOTHING", values); err != nil {
				return err
			}
		}
		type known struct {
			seq  int64
			name string
		}
		rows, err := all(ctx, t, func(row scanner) (k known, err error) { return k, row.Scan(&k.seq, &k.name) },
			"SELECT seq, "+x.column+" FROM "+x.table+" WHERE "+x.column+" IN (SELECT value FROM json_each(?))", values)
		if err != nil {
			return err
		}
		for _, k := range rows {
			t.remember(x.table, k.name, k.seq)
		}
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

func (w *findingRows) result(id string, f *model.Finding) error {
	if f == nil {
		return nil
	}
	result := *f
	result.Normalize()
	data, err := json.Marshal(result)
	w.results = append(w.results, findingResult{id, string(data)})
	return err
}

// addFinding collects the rows of a new finding.
func (t *tx) addFinding(ctx context.Context, w *findingRows, machine int64, c core.FindingChange, by core.Actor) error {
	if w.next == 0 {
		if err := t.db.QueryRowContext(ctx, "SELECT coalesce(max(seq), 0) + 1 FROM findings").Scan(&w.next); err != nil {
			return err
		}
	}
	f := c.Finding
	values, err := t.valuesOfFinding(ctx, f)
	if err != nil {
		return err
	}
	number := w.next
	w.next++
	w.findings.add(append([]any{number, f.ID, machine, t.numbers["detections "+f.DetectionID], ms(f.FirstSeenAt)}, values...)...)
	if err := w.result(f.ID, c.Result); err != nil {
		return err
	}
	events := slices.Clone(c.Events)
	for i := range events {
		values, scan, err := t.valuesOfEvent(ctx, number, &events[i], by)
		if err != nil {
			return err
		}
		w.events.add(values...)
		events[i].ScanID = numberOf(scan)
	}
	for _, s := range core.RebuildSpans(events) {
		w.spans.add(valuesOfSpan(number, machine, s)...)
	}
	return nil
}

func (t *tx) insertFindings(ctx context.Context, w *findingRows) error {
	if err := t.insertRows(ctx, &w.findings); err != nil {
		return taken(err, "", "A machine has a finding for one of these detections already.")
	}
	for _, r := range []*rows{&w.events, &w.spans} {
		if err := t.insertRows(ctx, r); err != nil {
			return err
		}
	}
	for part := range slices.Chunk(w.results, resultsAtOnce) {
		// A result that is the same is not written again.
		if _, err := t.exec(ctx, `INSERT INTO finding_results (finding, result_json) SELECT f.seq, r.value ->> 'text' FROM json_each(?) r JOIN findings f ON f.id = r.value ->> 'id' WHERE 1
			ON CONFLICT (finding) DO UPDATE SET result_json = excluded.result_json WHERE result_json != excluded.result_json`, asJSON{part}); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) valuesOfFinding(ctx context.Context, f core.Finding) ([]any, error) {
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
	scan, err := t.scanNumber(ctx, f.LastScanID)
	if err != nil {
		return nil, err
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
		string(f.State), string(f.Verdict), string(f.Basis), string(f.Severity), string(f.Priority), max(f.Priority.Rank(), 0), core.Urgency(f.Shown(), f.Priority, f.KEV),
		string(f.Tier), f.Reviewed, f.KEV, pkg, f.InstalledVersion, f.FixedVersion, fix, missingFacts, f.DetectionSHA256,
		ms(f.OpenedAt), ms(f.LastSeenAt), scan, f.NotChecked, f.NotCheckedReason, ms(f.ClosedAt), string(f.Resolution), f.Reopened,
		ms(f.AcceptedUntil), ms(f.AcceptedSince), null(f.ExceptionID), string(f.Work.State), ms(f.Work.StateAt), f.Work.Owner, f.Work.Note, f.Work.TicketURL,
		ms(f.DueAt), f.DueRule, f.DueDays, string(f.Origin), f.ApprovedBy, exception, facetOf(f.Shown(), f.Priority, f.KEV, f.Reviewed, exception),
	}, nil
}

// writeFinding stores the change of a finding that exists, with its events,
// spans and the end of its exception.
func (t *tx) writeFinding(ctx context.Context, machine int64, c core.FindingChange, by core.Actor) error {
	f := c.Finding
	if !t.knows("detections", f.DetectionID) || !t.knows("packages", f.Package) || !t.knows("fixes", core.StoredFix(f.Fix)) {
		if err := t.learnNames(ctx, []core.FindingChange{c}); err != nil {
			return err
		}
	}
	values, err := t.valuesOfFinding(ctx, f)
	if err != nil {
		return err
	}
	number, err := t.findingNumber(ctx, f.ID)
	if err != nil {
		return err
	}
	if _, err := t.exec(ctx, "UPDATE findings SET ("+findingValues+") = ("+marks(findingValueCount)+") WHERE seq = ?", append(values, number)...); err != nil {
		return err
	}
	w := newFindingRows()
	if err := w.result(f.ID, c.Result); err != nil {
		return err
	}
	if err := t.insertFindings(ctx, w); err != nil {
		return err
	}
	for _, e := range c.Events {
		if err := t.addEvent(ctx, number, machine, e, by); err != nil {
			return err
		}
	}
	if c.Left != nil {
		return t.leaveException(ctx, number, *c.Left, by)
	}
	return nil
}

func (t *tx) findingNumber(ctx context.Context, id string) (int64, error) {
	var n int64
	return n, missing(t.db.QueryRowContext(ctx, "SELECT seq FROM findings WHERE id = ?", id).Scan(&n), "finding")
}

// addEvent writes an event and what follows from it for the spans.
func (t *tx) addEvent(ctx context.Context, finding, machine int64, e core.FindingEvent, by core.Actor) error {
	values, scan, err := t.valuesOfEvent(ctx, finding, &e, by)
	if err != nil {
		return err
	}
	if _, err := t.exec(ctx, "INSERT INTO finding_events ("+eventValues+") VALUES ("+marks(len(values))+")", values...); err != nil {
		return err
	}
	return t.followSpans(ctx, finding, machine, e, scan)
}

// valuesOfEvent also returns the number of the scan.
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
	var before, work any = "", ""
	if e.Before != nil {
		before = asJSON{e.Before}
	}
	if e.WorkBefore != nil || e.WorkAfter != nil {
		work = asJSON{workPair{e.WorkBefore, e.WorkAfter}}
	}
	return []any{finding, ms(e.At), string(e.Kind), string(e.Cause), scan, e.ContentVersion, actor(e.By), before, asJSON{e.After}, work, e.Reason}, scan, nil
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
	return at{s.dest}.Scan(src)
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

func (t *tx) followSpans(ctx context.Context, finding, machine int64, e core.FindingEvent, scan any) error {
	switch e.Kind {
	case core.EventWork, core.EventNotFixed, core.EventAcceptanceExtended:
		return nil
	}
	var cur *spanRow
	row, err := scanSpan(t.db.QueryRowContext(ctx, "SELECT "+spanColumns+" FROM finding_spans WHERE finding = ? AND end_at = 253402300799999", finding))
	switch {
	case err == nil:
		cur = &row
	case !isNoRows(err):
		return err
	}
	e.ScanID = numberOf(scan)
	var open *core.FindingSpan
	if cur != nil {
		open = &cur.FindingSpan
	}
	change := core.NextSpan(open, e)
	if change.Drop {
		if _, err := t.exec(ctx, "DELETE FROM finding_spans WHERE seq = ?", cur.seq); err != nil {
			return err
		}
		if change.Closed != "" {
			if _, err := t.exec(ctx, "UPDATE finding_spans SET end_reason = ?, closing = ?, end_scan = ? WHERE finding = ? AND episode = ? AND end_at = ?",
				string(change.Closed), closing(change.Closed), scan, finding, cur.Episode, ms(cur.StartAt)); err != nil {
				return err
			}
		}
	}
	if x := change.End; x != nil {
		if _, err := t.exec(ctx, "UPDATE finding_spans SET end_at = ?, end_day = ?, end_scan = ?, end_reason = ?, closing = ? WHERE seq = ?",
			ms(x.EndAt), dayOf(ms(x.EndAt)), scan, string(x.EndReason), closing(x.EndReason), cur.seq); err != nil {
			return err
		}
	}
	if x := change.Start; x != nil {
		return t.insertSpan(ctx, finding, machine, *x)
	}
	return nil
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
		}, "SELECT at, kind, cause, scan, after_json, reason FROM finding_events WHERE finding = ? ORDER BY seq", o.finding)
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
	return all(ctx, t, t.scanFinding, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE f.state = 'open' AND "+where+" ORDER BY f.seq", args...)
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
	n := 0
	for _, p := range parts {
		if p.closed {
			continue
		}
		fs, err := t.openOf(ctx, "f.seq IN (SELECT f.seq FROM findings f INDEXED BY "+p.index+p.where.where()+")", p.where.args...)
		if err != nil {
			return n, err
		}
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
			n++
			is := f.Work
			now := f.Snapshot(when)
			number, err := t.findingNumber(ctx, f.ID)
			if err != nil {
				return n, err
			}
			// Only these columns: the rest of the row is as it was.
			if _, err := t.exec(ctx, "UPDATE findings SET work_state = ?, work_at = ?, owner = ?, note = ?, ticket_url = ?, due_at = ?, due_rule = ?, due_days = ? WHERE seq = ?",
				string(f.Work.State), ms(f.Work.StateAt), f.Work.Owner, f.Work.Note, f.Work.TicketURL, ms(f.DueAt), f.DueRule, f.DueDays, number); err != nil {
				return n, err
			}
			if err := t.addEvent(ctx, number, 0, core.FindingEvent{FindingID: f.ID, At: when, Kind: core.EventWork, Cause: core.CausePerson, By: by,
				Before: &now, After: now, WorkBefore: &was, WorkAfter: &is}, by); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func isNoRows(err error) bool { return errors.Is(missing(err, ""), core.ErrNotFound) }
