package demo

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The numbers behind the groups, the board, the time line and the start pages.
// Machines, findings and scans come from the other stand-ins, so every page has
// the same ones.

// boss asks the other stand-ins. The real services have asked for the role
// before.
var boss = core.Principal{Kind: core.KindSystem, ID: "sample", Name: "sample", Roles: core.Roles{core.RoleAdmin, core.RoleOperator, core.RoleReviewer, core.RoleAuditor}}

// unitsOf are the business units in the tags of a machine.
func unitsOf(m *machine) []string {
	var out []string
	for _, t := range m.Tags {
		if len(t) > 5 && strings.EqualFold(t[:5], "unit:") {
			out = append(out, t[5:])
		}
	}
	return out
}

func orNone(list []string) []string {
	if len(list) == 0 {
		return []string{""}
	}
	return list
}

// keysOf are the groups of a finding, and the name of the machine or the
// detection.
func (w *World) keysOf(f *finding, by core.GroupBy) ([]string, string) {
	one := func(k string) ([]string, string) { return []string{k}, "" }
	switch by {
	case core.ByOwner:
		return one(cmp.Or(f.Work.Owner, f.machine.Owner))
	case core.ByUnit:
		return orNone(unitsOf(f.machine)), ""
	case core.ByTag:
		return orNone(f.machine.Tags), ""
	case core.ByMachine:
		return []string{f.machine.ID}, f.machine.Name
	case core.BySystem:
		return one(f.machine.OS)
	case core.ByProduct:
		return one(f.Fix.Package)
	case core.ByAttacks:
		return one(string(f.Attacks.Answer))
	case core.ByDue:
		return one(string(core.DueSpanOf(f.DueAt, w.now())))
	case core.ByScan:
		return one(openedIn(f))
	case core.ByFix:
		return one(f.Fix.Key())
	case core.ByDetection:
		return []string{f.DetectionID}, f.Title
	}
	return one("")
}

// openedIn is the scan that opened the present episode, "" when the sample has
// forgotten it.
func openedIn(f *finding) string {
	for _, e := range slices.Backward(f.events) {
		if e.Kind == core.EventOpened || e.Kind == core.EventReopened {
			return e.ScanID
		}
	}
	return ""
}

func (t *deskTx) GroupNumbers(ctx context.Context, q core.FindingFilter, by core.GroupBy) ([]core.GroupCell, error) {
	return t.GroupCells(ctx, q, by, core.ByNothing)
}

func (t *deskTx) GroupCells(ctx context.Context, q core.FindingFilter, by, then core.GroupBy) ([]core.GroupCell, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.matching(q)
	if err != nil {
		return nil, err
	}
	place, now := map[core.GroupCell]int{}, w.now()
	var out []core.GroupCell
	add := func(c core.GroupCell, late int) {
		i, known := place[c]
		if !known {
			i = len(out)
			place[c], out = i, append(out, c)
		}
		out[i].N++
		out[i].Late += late
	}
	for _, f := range list {
		c := core.GroupCell{Verdict: f.Shown(), Priority: f.Priority, KEV: f.KEV}
		if f.Accepted(now) {
			c.Exception = f.ExceptionKind
		}
		keys, _ := w.keysOf(f, by)
		subs, _ := w.keysOf(f, then)
		for _, c.Key = range keys {
			for _, c.Sub = range subs {
				add(c, btoi(w.is(f).Overdue(now)))
			}
		}
	}
	return out, nil
}

// placed reports whether a machine is one of those that a filter of findings
// names.
func placed(m *machine, q core.FindingFilter) bool {
	in := func(list []string, of []string) bool {
		return len(list) == 0 || slices.ContainsFunc(list, func(a string) bool {
			return slices.ContainsFunc(orNone(of), func(b string) bool { return strings.EqualFold(a, b) })
		})
	}
	return (len(q.Machines) == 0 || slices.Contains(q.Machines, m.ID)) && (len(q.Tags) == 0 || in(q.Tags, m.Tags)) && in(q.WithTags, m.Tags) && in(q.Units, unitsOf(m)) &&
		(len(q.Systems) == 0 || slices.Contains(q.Systems, m.OS)) && (len(q.Importances) == 0 || slices.Contains(q.Importances, m.Importance)) && (q.Internet == "" || q.Internet == m.Internet) &&
		(len(q.Owners) == 0 && !q.NoOwner || q.NoOwner && m.Owner == "" || m.Owner != "" && in(q.Owners, []string{m.Owner}))
}

func (t *deskTx) GroupSizes(ctx context.Context, q core.FindingFilter, by, then core.GroupBy) ([]core.GroupSize, error) {
	w, done := t.open(ctx)
	defer done()
	bad := func(m *machine) int { _, is := m.Issue(m.waiting); return btoi(is && m.Enabled) }
	ofMachines := then == core.ByNothing && slices.Contains([]core.GroupBy{core.ByOwner, core.ByUnit, core.ByTag, core.ByMachine, core.BySystem}, by)
	type pair struct{ key, sub string }
	place := map[pair]int{}
	seen := map[pair]map[*machine]bool{}
	var out []core.GroupSize
	add := func(p pair, name string, m *machine) {
		i, known := place[p]
		if !known {
			i = len(out)
			place[p], seen[p], out = i, map[*machine]bool{}, append(out, core.GroupSize{Key: p.key, Sub: p.sub, Name: name})
		}
		if !seen[p][m] {
			seen[p][m] = true
			if !m.Enabled {
				out[i].Paused++
			}
			out[i].Machines += btoi(m.Enabled || !ofMachines)
			out[i].NotChecked += bad(m)
		}
	}
	if ofMachines {
		for _, m := range w.machines { // a machine without a finding counts too
			if !placed(m, q) {
				continue
			}
			keys, name := w.keysOf(&finding{machine: m}, by)
			for _, k := range keys {
				add(pair{key: k}, name, m)
			}
		}
		return out, nil
	}
	list, err := w.matching(q)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		keys, name := w.keysOf(f, by)
		subs, inner := w.keysOf(f, then)
		for _, k := range keys {
			for _, s := range subs {
				add(pair{k, s}, cmp.Or(inner, name), f.machine)
			}
		}
	}
	if by == core.ByNothing && then == core.ByNothing {
		if len(out) == 0 {
			out = []core.GroupSize{{}}
		}
		out[0].NotChecked, out[0].Paused = 0, 0
		for _, m := range w.machines {
			if placed(m, q) {
				out[0].NotChecked, out[0].Paused = out[0].NotChecked+bad(m), out[0].Paused+btoi(!m.Enabled)
			}
		}
	}
	return out, nil
}

func (t *deskTx) FirstOf(ctx context.Context, filters []core.FindingFilter, each int) ([][]core.Finding, error) {
	w, done := t.open(ctx)
	defer done()
	out := make([][]core.Finding, len(filters))
	for i, q := range filters {
		list, err := w.pick(q, core.SortFindingUrgency, core.Descending)
		if err != nil {
			return nil, err
		}
		out[i] = w.all(list[:min(len(list), each)])
	}
	return out, nil
}

func (t *deskTx) BoardMachines(ctx context.Context, tag, owner string, paused bool) ([]core.BoardMachine, error) {
	w, done := t.open(ctx)
	defer done()
	now := w.now()
	rows := map[string]*core.BoardMachine{}
	var out []core.BoardMachine
	for _, m := range w.machines {
		if m.Enabled != paused && (tag == "" || hasTag(m, tag)) && (owner == "" || strings.EqualFold(m.Owner, owner)) {
			trouble := core.TroubleNone
			if x, bad := m.Issue(m.waiting); bad {
				trouble = x.Trouble
			}
			rows[m.ID] = &core.BoardMachine{Machine: m.Ref(), Owner: m.Owner, OS: m.OS, Tags: m.Tags, Checked: trouble == core.TroubleNone, Trouble: trouble, Paused: paused, ReadAt: m.LastGoodScanAt, Read: !m.LastGoodScanAt.IsZero(), Uncovered: m.VersionState.Open() || m.EndOfSupport != "" || m.Containers.Open(), OldCode: len(m.OldPrograms) > 0, ReadLess: m.Access.Level == core.AccessReduced && len(m.Access.Lost) > 0}
		}
	}
	for _, f := range w.findings {
		r := rows[f.machine.ID]
		if r == nil || f.State != core.FindingOpen || f.Accepted(now) {
			continue
		}
		switch {
		case f.Shown() == model.VerdictExposed && f.Fix.Kind == core.FixRelease:
			r.Ended++
		case f.Shown() == model.VerdictExposed && f.KEV:
			r.ExposedUsed++
		case f.Shown() == model.VerdictExposed:
			r.Exposed++
		case f.Shown() == core.ExposedByVersion && f.KEV:
			r.VersionUsed++
		case f.Shown() == core.ExposedByVersion:
			r.Version++
		case f.Shown() == model.VerdictAffectedNotExposed:
			r.NotExposed++
		default:
			r.Undecided++
		}
	}
	for _, m := range w.machines {
		if r := rows[m.ID]; r != nil {
			out = append(out, *r)
		}
	}
	return out, nil
}

// ---------- the time line ----------

func (t *deskTx) ActivityRows(ctx context.Context, q core.ActivityQuery) (core.ActivityRows, error) {
	var out core.ActivityRows
	in := func(at time.Time) bool { return !at.IsZero() && !at.Before(q.From) && at.Before(q.To) }
	w, done := t.open(ctx)
	defer done()
	here := func(m string) bool { return q.Machines == nil || slices.Contains(q.Machines, m) }
	alerts := map[core.ErrorKind]core.NoticeKind{core.ErrorHostKey: core.NoticeHostKeyChanged, core.ErrorTimeout: core.NoticeMachineUnheard, core.ErrorUnreachable: core.NoticeMachineUnheard, core.ErrorLogin: core.NoticeLoginFailed}
	told := map[string]bool{} // a machine that has been unreachable for weeks is told once
	for _, x := range slices.Backward(w.scans) {
		if !in(x.FinishedAt) {
			continue
		}
		kind := core.ScanBySSH
		if len(x.targets) > 0 && strings.HasPrefix(x.targets[0].Target, "http") {
			kind = core.ScanByWeb
		} else if len(x.targets) > 0 && strings.HasPrefix(x.targets[0].Target, "rootfs:") {
			kind = core.ScanByRootfs
		}
		if x.Kind == core.KindAccess {
			kind = core.ScanForAccess
		}
		some := false
		for _, g := range x.targets {
			if some = some || here(g.Machine.ID); g.State == core.TargetFailed && !told[g.Machine.ID+string(g.ErrorKind)] {
				told[g.Machine.ID+string(g.ErrorKind)] = true
				out.Alerts = append(out.Alerts, core.ActivityAlertRow{ScanID: x.ID, At: g.FinishedAt, Machine: g.Machine, Alert: cmp.Or(alerts[g.ErrorKind], core.NoticeMachineUnheard), ErrorKind: g.ErrorKind})
			}
		}
		if some {
			name := ""
			if i := slices.IndexFunc(w.schedules, func(s core.Schedule) bool { return s.ID == x.ScheduleID }); i >= 0 {
				name = w.schedules[i].Name
			}
			out.Scans = append(out.Scans, core.ActivityScanRow{Scan: x.Scan, Schedule: name, Kind: kind})
		}
	}
	for _, f := range w.findings {
		for _, e := range f.events {
			if !in(e.At) || f.State == core.FindingRemoved {
				continue
			}
			exposed := f.Shown() == model.VerdictExposed
			switch {
			case e.Kind == core.EventOpened && exposed, e.Kind == core.EventReopened && (exposed || f.Shown() == core.ExposedByVersion), e.Kind == core.EventNotFixed:
				if e.ScanID != "" {
					out.Found = append(out.Found, core.ActivityFoundRow{ScanID: e.ScanID, At: e.At, Kind: e.Kind, DetectionID: f.DetectionID, Package: f.Fix.Package, Machine: f.machine.Ref(), Exposed: exposed})
				}
			case e.By.Kind != "" && e.By.Kind != core.KindSystem && e.ScanID == "" && !(e.Kind == core.EventWork && e.Reason == core.ReasonTask):
				out.Changes = append(out.Changes, core.ActivityChangeRow{At: e.At, By: e.By, Kind: e.Kind, Reason: e.Reason, Before: e.WorkBefore, After: e.WorkAfter, FindingID: f.ID, DetectionID: f.DetectionID, Machine: f.machine.Ref(), Until: f.AcceptedUntil})
			}
		}
	}
	for _, x := range w.desk.tasks {
		for _, e := range x.events {
			if in(e.At) && !slices.Contains([]core.TaskEventKind{core.TaskProved, core.TaskJoined, core.TaskBack, core.TaskTicket}, e.Kind) {
				out.Tasks = append(out.Tasks, core.ActivityTaskRow{Event: e, Title: x.Title})
			}
		}
	}
	for _, c := range w.desk.comments {
		if in(c.At) && c.RemovedAt.IsZero() {
			c.Name, _ = w.nameOf(c.On)
			out.Comments = append(out.Comments, c)
		}
	}
	for _, r := range w.desk.requests {
		if in(r.At) {
			out.Requests = append(out.Requests, r)
		}
	}
	actions := core.ActivityActions()
	for _, e := range w.audit {
		signIn := q.SignIns && slices.ContainsFunc(core.SignInAreas(), func(area string) bool { return strings.HasPrefix(string(e.Action), area) })
		if in(e.At) && (signIn || slices.Contains(actions, e.Action)) {
			out.Audit = append(out.Audit, e)
		}
	}
	if q.Machines != nil {
		return out, nil
	}
	for _, r := range w.reports {
		if in(r.FinishedAt) {
			out.Reports = append(out.Reports, r)
		}
	}
	for _, c := range w.desk.attacks {
		if in(c.At) {
			row := core.ActivityAttackRow{AttackChange: c}
			for _, f := range w.openOf(c.DetectionID) {
				row.Package, row.Where = f.Fix.Package, append(row.Where, f.machine.Ref())
			}
			out.Attacks = append(out.Attacks, row)
		}
	}
	if q.Discoveries {
		for _, d := range w.discoveries {
			if in(d.FinishedAt) {
				out.Discoveries = append(out.Discoveries, d)
			}
		}
	}
	return out, nil
}

// ---------- the start pages ----------

func (t *deskTx) FirstDue(ctx context.Context, q core.FindingFilter, ids []string) (map[string]time.Time, error) {
	w, done := t.open(ctx)
	defer done()
	q.Detections = ids
	list, err := w.matching(q)
	out := map[string]time.Time{}
	for _, f := range list {
		if old, known := out[f.DetectionID]; !f.DueAt.IsZero() && slices.Contains(ids, f.DetectionID) && (!known || f.DueAt.Before(old)) {
			out[f.DetectionID] = f.DueAt
		}
	}
	return out, err
}

func (t *deskTx) TaskPlaces(ctx context.Context, taskIDs []string) ([]core.TaskPlace, error) {
	open, err := t.OpenTasks(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []core.TaskPlace
	for _, x := range open {
		if taskIDs != nil && !slices.Contains(taskIDs, x.ID) {
			continue
		}
		rows, err := t.TaskMachines(ctx, x.ID)
		if err != nil {
			return nil, err
		}
		for _, m := range rows {
			if !m.Removed {
				out = append(out, core.TaskPlace{TaskID: x.ID, MachineID: m.Machine.ID, Left: m.State == core.MachineLeft})
			}
		}
	}
	return out, nil
}

func (t *deskTx) OnTime(ctx context.Context, q core.FindingFilter, since, before time.Time) (all, exposed []core.OnTimeCell, err error) {
	if all, err = t.onTime(ctx, q, since, before); err == nil {
		q.Verdicts = []model.Verdict{model.VerdictExposed}
		exposed, err = t.onTime(ctx, q, since, before)
	}
	return all, exposed, err
}

func (t *deskTx) onTime(ctx context.Context, q core.FindingFilter, since, before time.Time) ([]core.OnTimeCell, error) {
	w, done := t.open(ctx)
	defer done()
	type key struct {
		importance core.Importance
		level      model.Level
	}
	cells, now := map[key]*core.OnTimeCell{}, w.now()
	var order []key
	at := func(f *finding) *core.OnTimeCell {
		k := key{f.machine.Importance, f.Priority}
		if cells[k] == nil {
			cells[k], order = &core.OnTimeCell{Importance: k.importance, Priority: k.level}, append(order, k)
		}
		return cells[k]
	}
	q.States = []core.FindingState{core.FindingOpen}
	open, err := w.matching(q)
	if err != nil {
		return nil, err
	}
	for _, f := range open {
		if f.DueAt.IsZero() {
			continue
		}
		c := at(f)
		c.Open++
		c.Late += btoi(!f.DueAt.After(now))
		c.MonthLate += btoi(!f.DueAt.After(now.AddDate(0, 0, -30)))
		c.Passed += btoi(!f.DueAt.After(now) && !f.DueAt.Before(since) && (before.IsZero() || f.DueAt.Before(before)))
	}
	q.States, q.ClosedSince, q.ClosedBefore = []core.FindingState{core.FindingResolved}, since, before
	closed, err := w.matching(q)
	for _, f := range closed {
		if !f.DueAt.IsZero() {
			c := at(f)
			c.Met += btoi(!f.ClosedAt.After(f.DueAt))
			c.Missed += btoi(f.ClosedAt.After(f.DueAt))
		}
	}
	slices.SortStableFunc(order, func(a, b key) int {
		return cmp.Or(b.level.Rank()-a.level.Rank(), cmp.Compare(a.importance, b.importance))
	})
	out := make([]core.OnTimeCell, len(order))
	for i, k := range order {
		out[i] = *cells[k]
	}
	return out, err
}

// UsedAtEnd and LateSince invent the past of two figures: a little less than now, as
// the drawing has it.
func (t *deskTx) UsedAtEnd(ctx context.Context, scope core.Scope, _ core.Day) (int, error) {
	yes := true
	list, err := t.store.all.Findings.List(ctx, boss, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, KEV: &yes, Verdicts: []model.Verdict{model.VerdictExposed, core.ExposedByVersion}, Owners: scope.Owners, Tags: scope.Tags, Machines: scope.Machines}, core.SortFindingUrgency, core.Descending, core.Page{Limit: core.MaxPageSize})
	names := map[string]bool{}
	for _, f := range list.Items {
		names[f.Machine.ID] = true
	}
	return len(names) - len(names)/4, err
}

func (t *deskTx) LateSince(ctx context.Context, scope core.Scope, from core.Day) (core.Day, int, bool, error) {
	n, err := t.store.all.Findings.Total(ctx, boss, core.FindingFilter{Overdue: true, Verdicts: []model.Verdict{model.VerdictExposed}, Owners: scope.Owners, Tags: scope.Tags, Machines: scope.Machines})
	return from, n.N - n.N/4, err == nil, err
}

func (t *deskTx) MeasureLate(context.Context) error { return nil }

func (t *deskTx) FailedIn(context.Context, string) (int, int, error) { return 0, 0, nil }

func (t *deskTx) Population(ctx context.Context, from, to time.Time) (core.Population, error) {
	w, done := t.open(ctx)
	defer done()
	p := core.Population{From: core.DayOf(from), To: core.DayOf(to)}
	for _, m := range w.machines {
		p.Start += btoi(m.CreatedAt.Before(from))
		p.Added += btoi(!m.CreatedAt.Before(from) && !m.CreatedAt.After(to))
	}
	p.End = p.Start + p.Added
	return p, nil
}

// ScanMonths invents a year with a scan every night. The sample keeps its scans
// for ten days.
func (t *deskTx) ScanMonths(ctx context.Context, from time.Time) ([]core.CoverageMonth, error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.CoverageMonth
	if len(w.scans) == 0 {
		return out, nil
	}
	bad := len(w.issues())
	for m, i := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), 0; !m.Before(from); m, i = m.AddDate(0, -1, 0), i+1 {
		nights := m.AddDate(0, 1, -1).Day()
		if i == 0 {
			nights = Now.Day()
		}
		all := len(w.machines) - i*len(w.machines)/60
		out = append(out, core.CoverageMonth{Month: m.Format("2006-01"), Scans: nights, Checked: nights * (all - bad), NotChecked: nights * bad, LeftOver: i % 3})
	}
	return out, nil
}

// ---------- what the other stand-ins have ----------

func (t *deskTx) TargetPolicy(ctx context.Context) (core.TargetPolicy, error) {
	return t.store.all.Targets.Current(ctx, boss)
}
func (t *deskTx) Findings(ctx context.Context, f core.FindingFilter, sort core.FindingSort, order core.Order, p core.Page) (core.List[core.Finding], error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.pick(f, sort, order)
	if err != nil {
		return core.List[core.Finding]{}, err
	}
	cut, err := page("f"+string(sort), list, p)
	return core.List[core.Finding]{Items: w.all(cut.Items), Next: cut.Next}, err
}
func (t *deskTx) Finding(ctx context.Context, id string) (core.Finding, error) {
	w, done := t.open(ctx)
	defer done()
	f, err := w.finding(id)
	if err != nil {
		return core.Finding{}, err
	}
	return w.is(f), nil
}
func (t *deskTx) ContentsOfMachine(ctx context.Context, id string) (*core.MachineContents, error) {
	w, done := t.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err != nil {
		return nil, err
	}
	c := w.contentsOf(m)
	return &c, nil
}
func (t *deskTx) GroundsOfMachine(ctx context.Context, id string) (core.Grounds, error) {
	w, done := t.open(ctx)
	defer done()
	m, err := w.machine(id)
	if err != nil {
		return core.Grounds{}, err
	}
	return core.Grounds{At: m.LastGoodScanAt, Conditions: w.conditionsOf(m), Tried: w.triedOn(m)}, nil
}
func (t *deskTx) FindingResult(ctx context.Context, id string) (*model.Finding, error) {
	w, done := t.open(ctx)
	defer done()
	f, err := w.finding(id)
	if err != nil {
		return nil, err
	}
	return f.result, nil
}
func (t *deskTx) FindingsByFix(ctx context.Context, f core.FindingFilter, p core.Page) (core.List[core.FixGroup], error) {
	return t.store.all.Findings.Fixes(ctx, boss, f, p)
}
func (t *deskTx) FindingsByDetection(ctx context.Context, f core.FindingFilter, p core.Page) (core.List[core.DetectionGroup], error) {
	return t.store.all.Findings.ByDetection(ctx, boss, f, p)
}
func (t *deskTx) FirstFindings(ctx context.Context, f core.FindingFilter, by core.FindingGroup, ids []string, each int) (map[string][]core.Finding, error) {
	return t.store.all.Findings.First(ctx, boss, f, by, ids, each)
}
func (t *deskTx) FindingsWithoutUpdate(ctx context.Context, f core.FindingFilter, limit int) ([]core.UnfixedPart, int, error) {
	out, err := t.store.all.Findings.WithoutUpdate(ctx, boss, f)
	return out.Groups[:min(len(out.Groups), limit)], out.Findings, err
}
func (t *deskTx) TotalFindings(ctx context.Context, f core.FindingFilter, _ int) (core.FindingTotal, error) {
	return t.store.all.Findings.Total(ctx, boss, f)
}
func (t *deskTx) CountFixes(ctx context.Context, f core.FindingFilter) (c core.FixCounts, err error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.fixes(f)
	for _, g := range list {
		c.Groups++
		c.ByVersion += btoi(g.ByVersion > 0)
		c.Versions += g.ByVersion
	}
	return c, err
}
func (t *deskTx) Trend(ctx context.Context, f core.SpanFilter, from, to core.Day, _ int) ([]core.TrendPoint, error) {
	return t.store.all.Dashboard.Trend(ctx, boss, f, from, to)
}

// ExposedMoves has nothing: the sample invents its past as a whole, see
// startPages.
func (t *deskTx) ExposedMoves(context.Context, time.Time, time.Time) ([]core.ExposedMove, error) {
	return nil, nil
}
func (t *deskTx) Machines(ctx context.Context, f core.MachineFilter, sort core.MachineSort, order core.Order, p core.Page) (core.List[core.Machine], error) {
	return t.store.all.Machines.List(ctx, boss, f, sort, order, p)
}
func (t *deskTx) Machine(ctx context.Context, id string) (core.Machine, error) {
	return t.store.all.Machines.Get(ctx, boss, id)
}
func (t *deskTx) CountMachines(ctx context.Context, f core.MachineFilter, by core.MachineGrouping) ([]core.MachineCount, error) {
	return t.store.all.Machines.Count(ctx, boss, f, by)
}
func (t *deskTx) SelectedMachines(ctx context.Context, sel core.MachineSelection) ([]core.Machine, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.selection(sel)
	out := make([]core.Machine, len(list))
	for i, m := range list {
		out[i] = m.Machine
	}
	return out, err
}
func (t *deskTx) Exceptions(ctx context.Context, f core.ExceptionFilter, p core.Page) (core.List[core.Exception], error) {
	return t.store.all.Exceptions.List(ctx, boss, f, p)
}
func (t *deskTx) Exception(ctx context.Context, id string) (core.Exception, error) {
	return t.store.all.Exceptions.Get(ctx, boss, id)
}
func (t *deskTx) CountExceptions(ctx context.Context, f core.ExceptionFilter) (int, error) {
	return t.store.all.Exceptions.Total(ctx, boss, f)
}
func (t *deskTx) Scans(ctx context.Context, f core.ScanFilter, p core.Page) (core.List[core.Scan], error) {
	return t.store.all.Scans.List(ctx, boss, f, p)
}
func (t *deskTx) Scan(ctx context.Context, id string) (core.Scan, error) {
	return t.store.all.Scans.Get(ctx, boss, id)
}
func (t *deskTx) Schedules(ctx context.Context, p core.Page) (core.List[core.Schedule], error) {
	return t.store.all.Schedules.List(ctx, boss, p)
}
func (t *deskTx) Reports(ctx context.Context, p core.Page) (core.List[core.Report], error) {
	return t.store.all.Reports.List(ctx, boss, p)
}
func (t *deskTx) ReportPlans(ctx context.Context, p core.Page) (core.List[core.ReportPlan], error) {
	return t.store.all.Reports.Plans(ctx, boss, p)
}
func (t *deskTx) ContentVersions(ctx context.Context, p core.Page) (core.List[core.ContentVersion], error) {
	return t.store.all.Content.Versions(ctx, boss, p)
}
func (t *deskTx) WaitingHostKeys(ctx context.Context, p core.Page) (core.List[core.HostKey], error) {
	return t.store.all.HostKeys.Waiting(ctx, boss, p)
}
func (t *deskTx) FindingEvents(ctx context.Context, id string, p core.Page) (core.List[core.FindingEvent], error) {
	return t.store.all.Findings.History(ctx, boss, id, p)
}
