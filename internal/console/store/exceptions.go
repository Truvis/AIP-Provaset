package store

import (
	"context"
	"strings"
	"time"

	"provaset/internal/console/core"
)

const exceptionFrom = "exceptions x LEFT JOIN findings f ON f.seq = x.finding LEFT JOIN machines m ON m.seq = f.machine LEFT JOIN detections d ON d.id = x.detection_id"
const exceptionColumns = `x.id, x.kind, x.scope, x.detection_id, f.id, m.id, m.name, x.tag, x.reason, x.fault, x.ticket_url, x.created_by, x.created_at, x.expires_at,
	(SELECT json_group_array(json_object('at', at, 'by', json(by_actor), 'reason', reason, 'from', from_at, 'to', to_at)) FROM
		(SELECT * FROM exception_extensions WHERE exception_id = x.id ORDER BY seq)),
	x.detection_sha256, x.exposed, x.max_priority, x.unread, (SELECT count(*) FROM exception_findings c WHERE c.exception_id = x.id AND c.until = 0),
	(SELECT count(*) FROM exceptions e WHERE e.detection_id = x.detection_id AND e.scope = x.scope AND e.tag = x.tag AND e.finding IS x.finding AND e.created_at < x.created_at),
	x.ended_at, x.ended_by, x.end_reason, coalesce(d.title, ''), coalesce((SELECT k.kev FROM findings k WHERE k.detection = d.seq AND k.state = 'open' LIMIT 1),
		(SELECT k.kev FROM findings k WHERE k.detection = d.seq AND k.state IN ('resolved', 'retired') LIMIT 1), 0),
	(SELECT count(*) FROM exception_findings c WHERE c.exception_id = x.id AND x.ended_at > 0 AND c.until >= x.ended_at AND c.end_reason NOT IN ('closed', 'machine_removed'))`

func scanException(row scanner) (core.Exception, error) {
	var x core.Exception
	var m core.MachineRef
	var extensions []struct {
		At     int64      `json:"at"`
		By     core.Actor `json:"by"`
		Reason string     `json:"reason"`
		From   int64      `json:"from"`
		To     int64      `json:"to"`
	}
	err := row.Scan(&x.ID, &x.Kind, &x.Scope, &x.DetectionID, orEmpty{&x.FindingID}, orEmpty{&m.ID}, orEmpty{&m.Name}, &x.Tag, &x.Reason, &x.Fault, &x.TicketURL, fromJSON{&x.CreatedBy},
		at{&x.CreatedAt}, at{&x.ExpiresAt}, fromJSON{&extensions}, &x.DetectionSHA256, &x.Exposed, &x.MaxPriority, &x.Unread, &x.Findings, &x.Earlier,
		at{&x.EndedAt}, fromJSON{&x.EndedBy}, &x.EndReason, &x.Title, &x.KEV, &x.Returned)
	if m.ID != "" {
		x.Machine = &m
	}
	for _, e := range extensions {
		x.Extensions = append(x.Extensions, core.ExceptionExtension{At: time.UnixMilli(e.At).UTC(), By: e.By, Reason: e.Reason,
			From: time.UnixMilli(e.From).UTC(), To: time.UnixMilli(e.To).UTC()})
	}
	return x, err
}

func (t *tx) Exception(ctx context.Context, id string) (core.Exception, error) {
	x, err := scanException(t.db.QueryRowContext(ctx, "SELECT "+exceptionColumns+" FROM "+exceptionFrom+" WHERE x.id = ?", id))
	return x, missing(err, "exception")
}

// exceptionConds turns a filter into conditions on x, and says in which order
// a list has the matches: those in force by their end, the next one first,
// ended ones by it too, the last one first.
func (t *tx) exceptionConds(f core.ExceptionFilter) (c conds, name, key string, desc bool) {
	name, key, desc = "created", "x.created_at", true
	const ended = "CASE WHEN x.ended_at > 0 THEN x.ended_at ELSE x.expires_at END"
	force := f.InForce
	if yes, no := true, false; f.EndsWithin > 0 {
		force = &yes
	} else if f.EndedWithin > 0 {
		force = &no
	}
	switch {
	case force == nil:
	case *force:
		c.add("x.ended_at = 0 AND x.expires_at > ?", ms(t.now))
		name, key, desc = "ends", "x.expires_at", false
	default: // one that ran out counts as ended before that is recorded
		c.add("(x.ended_at > 0 OR x.expires_at <= ?)", ms(t.now))
		name, key = "ended", ended
	}
	if f.InForce != nil && *f.InForce != *force { // the filter contradicts itself
		c.add("0")
	}
	if f.Kind != "" {
		c.add("x.kind = ?", string(f.Kind))
	}
	if f.Scope != "" {
		c.add("x.scope = ?", string(f.Scope))
	}
	if f.DetectionID != "" {
		c.add("x.detection_id = ?", f.DetectionID)
	}
	if !f.ExpiresBefore.IsZero() {
		c.add("x.expires_at < ?", ms(f.ExpiresBefore))
	}
	if f.EndsWithin > 0 {
		c.add("x.expires_at < ?", ms(t.now.AddDate(0, 0, f.EndsWithin)))
	}
	if f.EndedWithin > 0 {
		c.add(ended+" >= ?", ms(t.now.AddDate(0, 0, -f.EndedWithin)))
	}
	if f.Covers != nil {
		not := map[bool]string{true: "", false: "NOT "}[*f.Covers]
		c.add(not + "EXISTS (SELECT 1 FROM exception_findings c WHERE c.exception_id = x.id AND c.until = 0)")
	}
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(x.detection_id LIKE ? ESCAPE '\' OR d.title LIKE ? ESCAPE '\' OR m.name LIKE ? ESCAPE '\' OR x.tag LIKE ? ESCAPE '\' OR x.reason LIKE ? ESCAPE '\')`, like, like, like, like, like)
	}
	return c, name, key, desc
}

func (t *tx) Exceptions(ctx context.Context, f core.ExceptionFilter, page core.Page) (core.List[core.Exception], error) {
	where, name, key, desc := t.exceptionConds(f)
	return paged[core.Exception]{columns: exceptionColumns, from: exceptionFrom, where: where, name: name, keys: []string{key, "x.id"}, desc: desc, scan: scanException}.page(ctx, t, page)
}

func (t *tx) CountExceptions(ctx context.Context, f core.ExceptionFilter) (n int, err error) {
	where, _, _, _ := t.exceptionConds(f)
	return n, t.db.QueryRowContext(ctx, "SELECT count(*) FROM "+exceptionFrom+where.where(), where.args...).Scan(&n)
}

func (t *tx) CoveredFindings(ctx context.Context, exceptionID string, page core.Page) (core.List[core.CoveredFinding], error) {
	p := paged[core.CoveredFinding]{
		columns: "c.exception_id, f.id, m.id, m.name, c.since, c.until, c.end_reason",
		from:    "exception_findings c JOIN findings f ON f.seq = c.finding JOIN machines m ON m.seq = f.machine",
		name:    "machine", keys: []string{"m.name", "f.seq"},
		scan: func(row scanner) (c core.CoveredFinding, err error) {
			return c, row.Scan(&c.ExceptionID, &c.FindingID, &c.Machine.ID, &c.Machine.Name, at{&c.Since}, at{&c.Until}, &c.EndReason)
		},
	}
	p.where.add("c.exception_id = ?", exceptionID)
	return p.page(ctx, t, page)
}

// scopeOf is the condition on f for the open findings in the scope.
func scopeOf(x core.Exception) (string, []any) {
	switch x.Scope {
	case core.ScopeFinding:
		return "f.id = ?", []any{x.FindingID}
	case core.ScopeTag:
		return "d.id = ? AND f.machine IN (SELECT machine FROM machine_tags WHERE tag = ?)", []any{x.DetectionID, x.Tag}
	}
	return "d.id = ?", []any{x.DetectionID}
}

func (t *tx) InsertException(ctx context.Context, x core.Exception) (int, error) {
	// What ran out and was not swept yet makes room.
	if _, err := t.EndExpiredExceptions(ctx, x.CreatedAt, core.System("exceptions").Actor()); err != nil {
		return 0, err
	}
	where, args := scopeOf(x)
	fs, err := t.openOf(ctx, where, args...)
	if err != nil {
		return 0, err
	}
	var cover []core.Finding
	x.MaxPriority, x.Exposed, x.Unread = "", false, true
	for _, f := range fs {
		if f.ExceptionID != "" {
			continue
		}
		cover = append(cover, f)
		if x.MaxPriority == "" || f.Priority.Rank() > x.MaxPriority.Rank() {
			x.MaxPriority = f.Priority
		}
		x.Exposed, x.Unread = x.Exposed || f.Verdict.Actionable(), x.Unread && f.Unread
		if x.DetectionSHA256 == "" {
			x.DetectionSHA256 = f.DetectionSHA256
		}
		x.DetectionID = f.DetectionID
	}
	if len(cover) == 0 {
		if len(fs) > 0 {
			return 0, core.Conflictf("An exception covers this already.")
		}
		return 0, core.Conflictf("There is no open finding to cover.")
	}
	var finding any
	if x.Scope == core.ScopeFinding {
		if finding, err = t.findingNumber(ctx, x.FindingID); err != nil {
			return 0, err
		}
	}
	if _, err := t.exec(ctx, `INSERT INTO exceptions (id, kind, scope, detection_id, finding, tag, reason, fault, ticket_url, created_by, created_at, expires_at, detection_sha256, exposed, max_priority, unread)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.ID, string(x.Kind), string(x.Scope), x.DetectionID, finding, x.Tag, x.Reason, string(x.Fault), x.TicketURL, actor(x.CreatedBy), ms(x.CreatedAt), ms(x.ExpiresAt),
		x.DetectionSHA256, x.Exposed, string(x.MaxPriority), x.Unread); err != nil {
		return 0, taken(err, "", "The same exception is in force already.")
	}
	n := 0
	for _, f := range cover {
		// A false alarm is about one version of the detection. A finding that
		// another version made is not covered.
		if !x.Covers(f, []string{x.Tag}) {
			continue
		}
		if err := t.coverOne(ctx, f, x, x.CreatedBy, x.CreatedAt); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// coverOne puts a finding under an exception.
func (t *tx) coverOne(ctx context.Context, f core.Finding, x core.Exception, by core.Actor, when time.Time) error {
	number, err := t.findingNumber(ctx, f.ID)
	if err != nil {
		return err
	}
	if _, err := t.exec(ctx, `INSERT INTO exception_findings (exception_id, finding, since) VALUES (?, ?, ?)
		ON CONFLICT (exception_id, finding) DO UPDATE SET since = excluded.since, until = 0, end_reason = ''`, x.ID, number, ms(when)); err != nil {
		return err
	}
	return t.saveChange(ctx, core.CoverFinding(f, x, by, when), by)
}

// saveChange writes a change of a finding whose machine is not checked.
func (t *tx) saveChange(ctx context.Context, c core.FindingChange, by core.Actor) error {
	return t.writeFinding(ctx, c, by)
}

// coverFindings puts open findings of one machine under the exceptions with a
// wide scope that fit them.
func (t *tx) coverFindings(ctx context.Context, machineID string, fs []core.Finding, by core.Actor, when time.Time) error {
	wide, err := all(ctx, t, scanException, "SELECT "+exceptionColumns+" FROM "+strings.Replace(exceptionFrom, "exceptions x", "exceptions x INDEXED BY exceptions_wide", 1)+
		" WHERE x.ended_at = 0 AND x.expires_at > ? AND x.scope != 'finding' ORDER BY x.scope DESC, x.created_at, x.id", ms(when))
	if err != nil || len(wide) == 0 {
		return err
	}
	tags, err := all(ctx, t, func(row scanner) (s string, err error) { return s, row.Scan(&s) },
		"SELECT tag FROM machine_tags WHERE machine = (SELECT seq FROM machines WHERE id = ?)", machineID)
	if err != nil {
		return err
	}
	for _, f := range fs {
		if f.ExceptionID != "" {
			continue
		}
		for _, x := range wide { // the narrower scope first
			if !x.Covers(f, tags) {
				continue
			}
			// One that the finding outgrew does not take it back.
			var outgrown bool
			if err := t.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM exception_findings WHERE exception_id = ? AND end_reason = 'worse'
				AND finding = (SELECT seq FROM findings WHERE id = ?))`, x.ID, f.ID).Scan(&outgrown); err != nil {
				return err
			}
			if outgrown {
				continue
			}
			if err := t.coverOne(ctx, f, x, x.CreatedBy, when); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

// leaveException records that a finding left its exception. The exception
// ends with it when it was made for this finding, and for all its findings
// when it is a false alarm and the detection has changed.
func (t *tx) leaveException(ctx context.Context, finding int64, left core.LeftException, by core.Actor) error {
	if _, err := t.exec(ctx, "UPDATE exception_findings SET until = ?, end_reason = ? WHERE exception_id = ? AND finding = ? AND until = 0",
		ms(left.At), string(left.Reason), left.ExceptionID, finding); err != nil {
		return err
	}
	var scope core.ExceptionScope
	var ended int64
	if err := t.db.QueryRowContext(ctx, "SELECT scope, ended_at FROM exceptions WHERE id = ?", left.ExceptionID).Scan(&scope, &ended); err != nil {
		return missing(err, "exception")
	}
	if ended > 0 || scope != core.ScopeFinding && left.Reason != core.EndDetectionChanged {
		return nil
	}
	return t.EndException(ctx, left.ExceptionID, left.Reason, by, left.At)
}

func (t *tx) ExtendException(ctx context.Context, id string, e core.ExceptionExtension) error {
	x, err := t.Exception(ctx, id)
	if err != nil {
		return err
	}
	if !x.InForce(e.At) {
		return core.Conflictf("This exception has ended. Make a new one.")
	}
	if !e.To.After(x.ExpiresAt) {
		return core.Invalidf("expires_at", "The new end must be later than the current one.")
	}
	if _, err := t.exec(ctx, "INSERT INTO exception_extensions (exception_id, at, by_actor, reason, from_at, to_at) VALUES (?, ?, ?, ?, ?, ?)",
		id, ms(e.At), actor(e.By), e.Reason, ms(x.ExpiresAt), ms(e.To)); err != nil {
		return err
	}
	if err := t.change(ctx, "exception", "UPDATE exceptions SET expires_at = ? WHERE id = ?", ms(e.To), id); err != nil {
		return err
	}
	fs, err := t.openOf(ctx, "f.exception_id = ?", id)
	if err != nil {
		return err
	}
	for _, f := range fs {
		before := f.Snapshot(e.At)
		f.AcceptedUntil = e.To
		if err := t.saveChange(ctx, core.FindingChange{Finding: f, Events: []core.FindingEvent{{FindingID: f.ID, At: e.At, Kind: core.EventAcceptanceExtended,
			Cause: core.CausePerson, By: e.By, Before: &before, After: f.Snapshot(e.At), Reason: e.Reason}}}, e.By); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) EndException(ctx context.Context, id string, reason core.EndReason, by core.Actor, when time.Time) error {
	x, err := t.Exception(ctx, id)
	if err != nil {
		return err
	}
	if !x.EndedAt.IsZero() {
		return core.Conflictf("This exception has ended already.")
	}
	// It is marked as ended first: a finding that leaves it below finds it so.
	if err := t.change(ctx, "exception", "UPDATE exceptions SET ended_at = ?, ended_by = ?, end_reason = ? WHERE id = ?",
		ms(when), actor(by), string(reason), id); err != nil {
		return err
	}
	fs, err := t.openOf(ctx, "f.exception_id = ?", id)
	if err != nil {
		return err
	}
	for _, f := range fs {
		c := core.LeaveException(f, reason, by, when)
		if err := t.saveChange(ctx, c, by); err != nil {
			return err
		}
		if err := t.coverFindings(ctx, f.Machine.ID, []core.Finding{c.Finding}, by, when); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) EndExpiredExceptions(ctx context.Context, now time.Time, by core.Actor) (int, error) {
	type due struct {
		id string
		at time.Time
	}
	rows, err := all(ctx, t, func(row scanner) (d due, err error) { return d, row.Scan(&d.id, at{&d.at}) },
		"SELECT id, expires_at FROM exceptions WHERE ended_at = 0 AND expires_at <= ? ORDER BY expires_at, id", ms(now))
	if err != nil {
		return 0, err
	}
	// Each at its own time. Those of one decision end together, and there can be thousands.
	for i := 0; i < len(rows); {
		var ids []string
		at := rows[i].at
		for ; i < len(rows) && rows[i].at.Equal(at); i++ {
			ids = append(ids, rows[i].id)
		}
		if err := t.EndExceptions(ctx, ids, core.EndExpired, by, at); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// syncExceptions follows a change of the tags of a machine: findings leave
// exceptions for a tag that is gone, and come under those for a new one.
func (t *tx) syncExceptions(ctx context.Context, machineID string, by core.Actor, when time.Time) error {
	gone, err := t.openOf(ctx, `m.id = ? AND x.scope = 'tag' AND x.tag NOT IN (SELECT tag FROM machine_tags WHERE machine = f.machine)`, machineID)
	if err != nil {
		return err
	}
	for _, f := range gone {
		if err := t.saveChange(ctx, core.LeaveException(f, core.EndOutOfScope, by, when), by); err != nil {
			return err
		}
	}
	free, err := t.openOf(ctx, `m.id = ? AND f.exception_id IS NULL AND d.id IN (SELECT detection_id FROM exceptions WHERE ended_at = 0 AND scope != 'finding')`, machineID)
	if err != nil {
		return err
	}
	return t.coverFindings(ctx, machineID, free, by, when)
}
