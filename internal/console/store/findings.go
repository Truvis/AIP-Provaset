package store

import (
	"context"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

const findingFrom = "findings f JOIN machines m ON m.id = f.machine_id"
const findingColumns = `f.id, m.id, m.name, f.detection_id, f.title, f.state, f.verdict, f.basis, f.severity, f.priority, f.tier, f.reviewed, f.kev,
	f.package, f.installed_version, f.fixed_version, f.first_seen_at, f.last_seen_at, f.last_scan_id, f.not_checked, f.not_checked_reason,
	f.resolved_at, f.resolution, f.retired_at, f.reopened, f.accepted_until`

// scanFinding also fills Status for the time of the transaction.
func (t *tx) scanFinding(row scanner) (core.Finding, error) {
	var f core.Finding
	err := row.Scan(&f.ID, &f.Machine.ID, &f.Machine.Name, &f.DetectionID, &f.Title, &f.State, &f.Verdict, &f.Basis, &f.Severity, &f.Priority,
		&f.Tier, &f.Reviewed, &f.KEV, &f.Package, &f.InstalledVersion, &f.FixedVersion, at{&f.FirstSeenAt}, at{&f.LastSeenAt},
		orEmpty{&f.LastScanID}, &f.NotChecked, &f.NotCheckedReason, at{&f.ResolvedAt}, &f.Resolution, at{&f.RetiredAt}, &f.Reopened,
		at{&f.AcceptedUntil})
	f.Status = f.StatusAt(t.now)
	return f, err
}

func (t *tx) Finding(ctx context.Context, id string) (core.Finding, error) {
	f, err := t.scanFinding(t.db.QueryRowContext(ctx, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE f.id = ?", id))
	return f, missing(err, "finding")
}

func (t *tx) FindingResult(ctx context.Context, id string) (*model.Finding, error) {
	var f model.Finding
	err := t.db.QueryRowContext(ctx, "SELECT result_json FROM finding_results WHERE finding_id = ?", id).Scan(fromJSON{&f})
	if err != nil {
		return nil, missing(err, "finding")
	}
	return &f, nil
}

// findingConds turns a filter into conditions on f. The machine name is only
// joined when a text is looked for.
func (t *tx) findingConds(f core.FindingFilter) (conds, error) {
	var c conds
	if len(f.States) > 0 {
		now := ms(t.now)
		want := map[core.FindingState]bool{}
		for _, s := range f.States {
			want[s] = true
		}
		open, accepted := want[core.FindingOpen], want[core.FindingAccepted]
		delete(want, core.FindingOpen)
		delete(want, core.FindingAccepted)
		var plain []string
		for _, s := range []core.FindingState{core.FindingResolved, core.FindingRetired} {
			if want[s] {
				plain = append(plain, "'"+string(s)+"'")
				delete(want, s)
			}
		}
		if len(want) > 0 {
			return c, core.Invalidf("state", "A finding is open, accepted, resolved or retired.")
		}
		if open && accepted {
			plain = append(plain, "'open'")
		}
		var parts []string
		var args []any
		switch len(plain) {
		case 0:
		case 1: // "=" lets the index deliver the order
			parts = append(parts, "f.state = "+plain[0])
		default:
			parts = append(parts, "f.state IN ("+strings.Join(plain, ", ")+")")
		}
		if open != accepted {
			compare := "<="
			if accepted {
				compare = ">"
			}
			parts = append(parts, "f.state = 'open' AND f.accepted_until "+compare+" ?")
			args = append(args, now)
		}
		if len(parts) == 1 {
			c.add(parts[0], args...)
		} else {
			c.add("("+parts[0]+" OR "+parts[1]+")", args...)
		}
	}
	in(&c, "f.verdict", f.Verdicts)
	in(&c, "f.priority", f.Priorities)
	switch len(f.Machines) {
	case 0:
	case 1: // the page of a machine: "=" leads to its few findings
		c.add("f.machine_id = ?", f.Machines[0])
	default:
		c.add("f.machine_id IN (SELECT value FROM json_each(?))", asJSON{f.Machines})
	}
	if len(f.Tags) > 0 {
		c.add("f.machine_id IN (SELECT machine_id FROM machine_tags WHERE tag IN (SELECT value FROM json_each(?)))", asJSON{f.Tags})
	}
	if f.DetectionID != "" {
		c.add("f.detection_id = ?", f.DetectionID)
	}
	for _, x := range []struct {
		column string
		want   *bool
	}{{"f.kev", f.KEV}, {"f.reviewed", f.Reviewed}, {"f.not_checked", f.NotChecked}} {
		if x.want != nil {
			c.add(x.column+" = ?", *x.want)
		}
	}
	if f.Query != "" {
		like := contains(f.Query)
		c.add(`(f.detection_id LIKE ? ESCAPE '\' OR f.title LIKE ? ESCAPE '\' OR f.package LIKE ? ESCAPE '\'
			OR f.machine_id IN (SELECT id FROM machines WHERE name LIKE ? ESCAPE '\'))`, like, like, like, like)
	}
	if !f.SeenSince.IsZero() {
		c.add("f.last_seen_at >= ?", ms(f.SeenSince))
	}
	if !f.OpenedSince.IsZero() {
		c.add("f.first_seen_at >= ?", ms(f.OpenedSince))
	}
	return c, nil
}

func (t *tx) Findings(ctx context.Context, f core.FindingFilter, sort core.FindingSort, order core.Order, page core.Page) (core.List[core.Finding], error) {
	none := core.List[core.Finding]{}
	if sort == "" {
		sort, order = core.SortFindingUrgency, core.Descending
	}
	keys := map[core.FindingSort][]string{
		core.SortFindingUrgency:   {"f.urgency", "f.id"},
		core.SortFindingPriority:  {"f.priority_rank", "f.id"},
		core.SortFindingFirstSeen: {"f.first_seen_at", "f.id"},
		core.SortFindingLastSeen:  {"f.last_seen_at", "f.id"},
		core.SortFindingDetection: {"f.detection_id", "f.id"},
		core.SortFindingMachine:   {"m.name", "f.id"},
	}[sort]
	if keys == nil {
		return none, core.Invalidf("sort", "Findings cannot be sorted by %q.", core.Visible(string(sort), 40))
	}
	c, err := t.findingConds(f)
	if err != nil {
		return none, err
	}
	return paged[core.Finding]{
		columns: findingColumns, from: findingFrom, where: c, name: "f" + string(sort), keys: keys, desc: bool(order), scan: t.scanFinding,
	}.page(ctx, t, page)
}

// verdictCounts counts the listed verdicts of a group.
const verdictCounts = `total(f.verdict = 'exposed'), total(f.verdict = 'potential'), total(f.verdict = 'affected_exposure_unknown'),
	total(f.verdict = 'affected_not_exposed'), total(f.verdict = 'version_unknown')`

type verdictDest struct {
	order []model.Verdict
	n     []float64
}

func newVerdictDest() verdictDest {
	order := []model.Verdict{model.VerdictExposed, model.VerdictPotential, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	return verdictDest{order, make([]float64, len(order))}
}

func (v verdictDest) dest() []any {
	out := make([]any, len(v.n))
	for i := range v.n {
		out[i] = &v.n[i]
	}
	return out
}

func (v verdictDest) counts() map[model.Verdict]int {
	out := map[model.Verdict]int{}
	for i, verdict := range v.order {
		if v.n[i] > 0 {
			out[verdict] = int(v.n[i])
		}
	}
	return out
}

func levelOfRank(rank int) model.Level {
	for _, l := range model.Levels() {
		if l.Rank() == rank {
			return l
		}
	}
	return model.LevelUnknown
}

func (t *tx) FindingsByDetection(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.DetectionGroup], error) {
	c, err := t.findingConds(f)
	if err != nil {
		return core.List[core.DetectionGroup]{}, err
	}
	return paged[core.DetectionGroup]{
		columns: "f.detection_id, max(f.title), max(f.kev), max(f.priority_rank), count(*), max(f.last_seen_at), " + verdictCounts,
		from:    "findings f", where: c, group: "f.detection_id", name: "urgency", keys: []string{"max(f.urgency)", "f.detection_id"}, desc: true,
		scan: func(row scanner) (core.DetectionGroup, error) {
			var g core.DetectionGroup
			var rank int
			v := newVerdictDest()
			err := row.Scan(append([]any{&g.DetectionID, &g.Title, &g.KEV, &rank, &g.Machines, at{&g.LastSeenAt}}, v.dest()...)...)
			g.Priority, g.Verdicts = levelOfRank(rank), v.counts()
			return g, err
		},
	}.page(ctx, t, page)
}

func (t *tx) FindingsByMachine(ctx context.Context, f core.FindingFilter, page core.Page) (core.List[core.MachineGroup], error) {
	c, err := t.findingConds(f)
	if err != nil {
		return core.List[core.MachineGroup]{}, err
	}
	return paged[core.MachineGroup]{
		columns: "f.machine_id, (SELECT name FROM machines WHERE id = f.machine_id), total(f.kev), max(f.priority_rank), count(*), " + verdictCounts,
		from:    "findings f", where: c, group: "f.machine_id", name: "urgency", keys: []string{"max(f.urgency)", "f.machine_id"}, desc: true,
		scan: func(row scanner) (core.MachineGroup, error) {
			var g core.MachineGroup
			var kev float64
			var rank int
			v := newVerdictDest()
			err := row.Scan(append([]any{&g.Machine.ID, &g.Machine.Name, &kev, &rank, &g.Findings}, v.dest()...)...)
			g.KEV, g.Priority, g.Verdicts = int(kev), levelOfRank(rank), v.counts()
			return g, err
		},
	}.page(ctx, t, page)
}

func (t *tx) CountFindings(ctx context.Context, f core.FindingFilter) ([]core.FindingCount, error) {
	c, err := t.findingConds(f)
	if err != nil {
		return nil, err
	}
	status := "CASE WHEN f.state = 'open' AND f.accepted_until > ? THEN 'accepted' ELSE f.state END"
	return all(ctx, t, func(row scanner) (n core.FindingCount, err error) {
		return n, row.Scan(&n.Status, &n.Verdict, &n.Priority, &n.KEV, &n.Reviewed, &n.N)
	}, "SELECT "+status+" AS status, f.verdict, f.priority, f.kev, f.reviewed, count(*) FROM findings f"+c.where()+
		" GROUP BY status, f.verdict, f.priority, f.kev, f.reviewed ORDER BY status, f.verdict, f.priority, f.kev, f.reviewed",
		append([]any{ms(t.now)}, c.args...)...)
}

func (t *tx) FindingsOfMachine(ctx context.Context, machineID string) (map[string]core.Finding, error) {
	rows, err := all(ctx, t, t.scanFinding, "SELECT "+findingColumns+" FROM "+findingFrom+" WHERE f.machine_id = ?", machineID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]core.Finding, len(rows))
	for _, f := range rows {
		out[f.DetectionID] = f
	}
	return out, nil
}

const eventColumns = "e.finding_id, e.at, e.kind, e.scan_id, e.by_actor, e.before_json, e.after_json, e.reason"

func eventDest(e *core.FindingEvent) []any {
	return []any{&e.FindingID, at{&e.At}, &e.Kind, orEmpty{&e.ScanID}, fromJSON{&e.By}, fromJSON{&e.Before}, fromJSON{&e.After}, &e.Reason}
}

func (t *tx) FindingEvents(ctx context.Context, findingID string, page core.Page) (core.List[core.FindingEvent], error) {
	p := paged[core.FindingEvent]{
		columns: eventColumns, from: "finding_events e", name: "seq", keys: []string{"e.seq"}, desc: true,
		scan: func(row scanner) (e core.FindingEvent, err error) { return e, row.Scan(eventDest(&e)...) },
	}
	p.where.add("e.finding_id = ?", findingID)
	return p.page(ctx, t, page)
}

func (t *tx) FindingChanges(ctx context.Context, from, to time.Time, kinds []core.EventKind, page core.Page) (core.List[core.FindingChangeRow], error) {
	p := paged[core.FindingChangeRow]{
		columns: eventColumns + ", " + findingColumns,
		from:    "finding_events e JOIN findings f ON f.id = e.finding_id JOIN machines m ON m.id = f.machine_id",
		name:    "at", keys: []string{"e.at", "e.seq"},
		scan: func(row scanner) (core.FindingChangeRow, error) {
			var r core.FindingChangeRow
			var err error
			r.Finding, err = t.scanFinding(prefixed{row, eventDest(&r.Event)})
			return r, err
		},
	}
	p.where.add("e.at >= ? AND e.at < ?", ms(from), ms(to))
	in(&p.where, "e.kind", kinds)
	return p.page(ctx, t, page)
}

// prefixed reads some columns before those that the wrapped function reads.
type prefixed struct {
	row  scanner
	dest []any
}

func (p prefixed) Scan(dest ...any) error { return p.row.Scan(append(p.dest, dest...)...) }

func (t *tx) SaveFindings(ctx context.Context, changes []core.FindingChange) error {
	for _, c := range changes {
		f := c.Finding
		if f.State != core.FindingOpen && f.State != core.FindingResolved && f.State != core.FindingRetired {
			return core.Invalidf("state", "A finding is stored as open, resolved or retired, not as %q.", string(f.State))
		}
		urgency := core.Urgency(f.Verdict, f.Priority, f.KEV)
		rank := max(f.Priority.Rank(), 0)
		var err error
		if c.New {
			_, err = t.exec(ctx, `INSERT INTO findings (id, machine_id, detection_id, title, state, verdict, basis, severity, priority, priority_rank, urgency,
					tier, reviewed, kev, package, installed_version, fixed_version, first_seen_at, last_seen_at, last_scan_id, not_checked, not_checked_reason,
					resolved_at, resolution, retired_at, reopened, accepted_until)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				f.ID, f.Machine.ID, f.DetectionID, f.Title, string(f.State), string(f.Verdict), string(f.Basis), string(f.Severity), string(f.Priority), rank, urgency,
				string(f.Tier), f.Reviewed, f.KEV, f.Package, f.InstalledVersion, f.FixedVersion, ms(f.FirstSeenAt), ms(f.LastSeenAt), null(f.LastScanID),
				f.NotChecked, f.NotCheckedReason, ms(f.ResolvedAt), string(f.Resolution), ms(f.RetiredAt), f.Reopened, ms(f.AcceptedUntil))
			err = taken(err, "", "This machine has a finding for %s already.", f.DetectionID)
		} else {
			// accepted_until belongs to InsertException and EndException.
			err = t.change(ctx, "finding", `UPDATE findings SET title = ?, state = ?, verdict = ?, basis = ?, severity = ?, priority = ?, priority_rank = ?, urgency = ?,
					tier = ?, reviewed = ?, kev = ?, package = ?, installed_version = ?, fixed_version = ?, last_seen_at = ?, last_scan_id = ?,
					not_checked = ?, not_checked_reason = ?, resolved_at = ?, resolution = ?, retired_at = ?, reopened = ?
				WHERE id = ?`,
				f.Title, string(f.State), string(f.Verdict), string(f.Basis), string(f.Severity), string(f.Priority), rank, urgency,
				string(f.Tier), f.Reviewed, f.KEV, f.Package, f.InstalledVersion, f.FixedVersion, ms(f.LastSeenAt), null(f.LastScanID),
				f.NotChecked, f.NotCheckedReason, ms(f.ResolvedAt), string(f.Resolution), ms(f.RetiredAt), f.Reopened, f.ID)
		}
		if err != nil {
			return err
		}
		if c.Result != nil {
			result := *c.Result
			result.Normalize()
			if _, err := t.exec(ctx, "INSERT INTO finding_results (finding_id, result_json) VALUES (?, ?) ON CONFLICT (finding_id) DO UPDATE SET result_json = excluded.result_json",
				f.ID, asJSON{result}); err != nil {
				return err
			}
		}
		for _, e := range c.Events {
			if err := t.AddFindingEvent(ctx, e); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *tx) AddFindingEvent(ctx context.Context, e core.FindingEvent) error {
	var before any = ""
	if e.Before != nil {
		before = asJSON{e.Before}
	}
	_, err := t.exec(ctx, "INSERT INTO finding_events (finding_id, at, kind, scan_id, by_actor, before_json, after_json, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		e.FindingID, ms(e.At), string(e.Kind), null(e.ScanID), actor(e.By), before, asJSON{e.After}, e.Reason)
	return err
}

const exceptionFrom = "exceptions x JOIN findings f ON f.id = x.finding_id JOIN machines m ON m.id = f.machine_id"
const exceptionColumns = `x.id, x.finding_id, f.detection_id, m.id, m.name, x.reason, x.created_by, x.created_at, x.expires_at, x.ended_at, x.ended_by, x.end_reason`

func scanException(row scanner) (core.Exception, error) {
	var x core.Exception
	return x, row.Scan(&x.ID, &x.FindingID, &x.DetectionID, &x.Machine.ID, &x.Machine.Name, &x.Reason, fromJSON{&x.CreatedBy},
		at{&x.CreatedAt}, at{&x.ExpiresAt}, at{&x.EndedAt}, fromJSON{&x.EndedBy}, &x.EndReason)
}

func (t *tx) Exception(ctx context.Context, id string) (core.Exception, error) {
	x, err := scanException(t.db.QueryRowContext(ctx, "SELECT "+exceptionColumns+" FROM "+exceptionFrom+" WHERE x.id = ?", id))
	return x, missing(err, "accepted risk")
}

func (t *tx) ActiveException(ctx context.Context, findingID string) (core.Exception, error) {
	x, err := scanException(t.db.QueryRowContext(ctx, "SELECT "+exceptionColumns+" FROM "+exceptionFrom+" WHERE x.finding_id = ? AND x.ended_at = 0 AND x.expires_at > ?",
		findingID, ms(t.now)))
	return x, missing(err, "accepted risk")
}

func (t *tx) Exceptions(ctx context.Context, ended bool, page core.Page) (core.List[core.Exception], error) {
	p := paged[core.Exception]{
		columns: exceptionColumns, from: exceptionFrom, name: "created", keys: []string{"x.created_at", "x.id"}, desc: true, scan: scanException,
	}
	if !ended {
		p.where.add("x.ended_at = 0 AND x.expires_at > ?", ms(t.now))
	}
	return p.page(ctx, t, page)
}

func (t *tx) ExpiredExceptions(ctx context.Context, now time.Time, limit int) ([]core.Exception, error) {
	return all(ctx, t, scanException, "SELECT "+exceptionColumns+" FROM "+exceptionFrom+" WHERE x.ended_at = 0 AND x.expires_at <= ? ORDER BY x.expires_at, x.id LIMIT ?", ms(now), limit)
}

func (t *tx) InsertException(ctx context.Context, x core.Exception) error {
	// One that ran out and was not swept yet makes room for the next.
	if _, err := t.exec(ctx, "UPDATE exceptions SET ended_at = expires_at, end_reason = 'expired' WHERE finding_id = ? AND ended_at = 0 AND expires_at <= ?",
		x.FindingID, ms(x.CreatedAt)); err != nil {
		return err
	}
	_, err := t.exec(ctx, "INSERT INTO exceptions (id, finding_id, reason, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
		x.ID, x.FindingID, x.Reason, actor(x.CreatedBy), ms(x.CreatedAt), ms(x.ExpiresAt))
	if foreign(err) {
		return core.NotFoundf("This finding does not exist, or no longer.")
	}
	if err != nil {
		return taken(err, "", "The risk of this finding is accepted already.")
	}
	return t.change(ctx, "finding", "UPDATE findings SET accepted_until = ? WHERE id = ?", ms(x.ExpiresAt), x.FindingID)
}

func (t *tx) EndException(ctx context.Context, id string, reason core.EndReason, by core.Actor, when time.Time) error {
	x, err := t.Exception(ctx, id)
	if err != nil {
		return err
	}
	if !x.EndedAt.IsZero() {
		return core.Conflictf("This accepted risk has ended already.")
	}
	if err := t.change(ctx, "accepted risk", "UPDATE exceptions SET ended_at = ?, ended_by = ?, end_reason = ? WHERE id = ?",
		ms(when), actor(by), string(reason), id); err != nil {
		return err
	}
	return t.change(ctx, "finding", "UPDATE findings SET accepted_until = 0 WHERE id = ?", x.FindingID)
}
