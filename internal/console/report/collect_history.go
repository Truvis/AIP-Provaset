package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/metrics"
	"provaset/internal/model"
)

func percentile(values []float64, p float64) float64 { return metrics.Percentile(values, p) }

// attempt is one scan of one machine that ended, well or not.
type attempt struct {
	at                        time.Time
	ok                        bool
	kind                      core.ErrorKind
	access                    core.AccessLevel
	lost                      []string
	scan                      string
	content                   int64
	strict                    bool
	evaluated, failed, notRun int
}

// readAttempts reads which scans the machines had: in the period, and long
// enough before it to know the state at its start.
func (c *collector) readAttempts() error {
	c.attempts = map[string][]attempt{}
	since := c.now
	if c.doc.Period != nil {
		since = c.doc.Period.From
	}
	since = since.AddDate(0, 0, -frozen.CheckedDays-1)
	stop := core.NotFoundf("end of the scans")
	err := each(c.ctx, func(p core.Page) (core.List[core.Scan], error) {
		return c.r.Scans(c.ctx, core.ScanFilter{Kind: core.KindScan}, p)
	}, func(s core.Scan) error {
		// A scan takes hours, seldom a day. Scans are listed by the time they
		// were asked for.
		if s.CreatedAt.Before(since.AddDate(0, 0, -2)) {
			return stop
		}
		return each(c.ctx, func(p core.Page) (core.List[core.ScanTarget], error) {
			return c.r.ScanTargets(c.ctx, s.ID, []core.TargetState{core.TargetCompleted, core.TargetFailed}, p)
		}, func(t core.ScanTarget) error {
			if _, ok := c.index[t.Machine.ID]; !ok || t.FinishedAt.IsZero() || t.FinishedAt.Before(since) {
				return nil
			}
			c.attempts[t.Machine.ID] = append(c.attempts[t.Machine.ID], attempt{at: t.FinishedAt, ok: t.State == core.TargetCompleted, kind: t.ErrorKind, access: t.Access, lost: t.Lost, scan: s.ID,
				content: s.ContentVersion, strict: s.Strict, evaluated: t.Evaluated, failed: t.Failed, notRun: t.WithoutProbe})
			return nil
		})
	})
	if err != nil && err != error(stop) {
		return err
	}
	for _, list := range c.attempts {
		slices.SortFunc(list, func(a, b attempt) int { return a.at.Compare(b.at) })
	}
	return nil
}

// last is the last attempt up to a moment, nil without one.
func last(list []attempt, at time.Time) *attempt {
	i, _ := slices.BinarySearchFunc(list, at, func(a attempt, t time.Time) int {
		if a.at.After(t) {
			return 1
		}
		return -1
	})
	if i == 0 {
		return nil
	}
	return &list[i-1]
}

func lastGood(list []attempt, at time.Time) *attempt {
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].ok && !list[i].at.After(at) {
			return &list[i]
		}
	}
	return nil
}

// checkedAt reports whether a machine counted as checked at a moment: its last
// scan had worked and was at most CheckedDays old.
func checkedAt(list []attempt, at time.Time) bool {
	a := last(list, at)
	return a != nil && a.ok && at.Sub(a.at) <= frozen.CheckedDays*24*time.Hour
}

// history is what happened to the findings from the start of the period until
// now.
type history struct {
	events []event // the oldest first
	// atStart and atEnd are the findings at the two ends of the period, those
	// that were open.
	atStart, atEnd map[string]snap
}

type event struct {
	x             *info
	at            time.Time
	kind          core.EventKind
	cause         core.Cause
	reason, scan  string
	by            string
	content       int64
	before, after snap
	fixed         string
}

func (c *collector) readHistory() error {
	h := &history{atStart: map[string]snap{}, atEnd: map[string]snap{}}
	c.history = h
	from, to := c.doc.Period.From, c.doc.Period.To
	kinds := []core.EventKind{core.EventOpened, core.EventChanged, core.EventResolved, core.EventReopened, core.EventRetired, core.EventAccepted, core.EventAcceptanceEnded, core.EventMachineRemoved}
	err := each(c.ctx, func(p core.Page) (core.List[core.FindingChangeRow], error) {
		return c.r.FindingChanges(c.ctx, core.ChangeFilter{From: from, To: c.now.Add(time.Millisecond), Kinds: kinds, WithoutVersion: c.summed}, p)
	}, func(row core.FindingChangeRow) error {
		x := c.add(&row.Finding)
		if x == nil {
			return nil
		}
		if len(h.events) == 2*c.maxFindings {
			return c.tooLarge("changes")
		}
		e := row.Event
		h.events = append(h.events, event{x: x, at: e.At, kind: e.Kind, cause: e.Cause, reason: e.Reason, scan: e.ScanID, by: e.By.Public(), content: e.ContentVersion, before: snapOf(e.Before), after: snapOf(&e.After), fixed: e.After.FixedVersion})
		return nil
	})
	if err != nil {
		return err
	}
	// Go back from now: take away what happened after the end of the period,
	// then what happened in it.
	cur := map[string]snap{}
	for _, x := range c.open {
		cur[x.id] = x.now
	}
	i := len(h.events) - 1
	back := func(until time.Time) map[string]snap {
		for ; i >= 0 && !h.events[i].at.Before(until); i-- {
			if e := h.events[i]; e.before.open {
				cur[e.x.id] = e.before
			} else {
				delete(cur, e.x.id)
			}
		}
		out := make(map[string]snap, len(cur))
		for id, s := range cur {
			out[id] = s
		}
		return out
	}
	h.atEnd = back(to)
	h.events = h.events[:i+1]
	h.atStart = back(from)
	return nil
}

// stepOf says which step of the flow an event belongs to.
func stepOf(e event) string {
	switch e.kind {
	case core.EventOpened:
		switch {
		case e.reason == core.ReasonFirstScan:
			return frozen.StepFirstScan
		case e.cause == core.CauseContent:
			return frozen.StepContent
		case e.cause == core.CauseAccess:
			return frozen.StepReadable
		}
		return frozen.StepNew
	case core.EventReopened:
		return frozen.StepReopened
	case core.EventChanged:
		return frozen.StepVerdict
	case core.EventResolved:
		if fixedBy(core.SpanEnd(e.reason)) {
			return frozen.StepClosed
		}
		return frozen.StepGone
	case core.EventRetired:
		return frozen.StepRetired
	case core.EventMachineRemoved:
		return frozen.StepRemoved
	case core.EventAccepted:
		if e.after.alarm {
			return frozen.StepFalseAlarm
		}
		return frozen.StepAccepted
	}
	return frozen.StepAcceptEnded
}

// fixedBy reports whether an episode ended because a scan read a version
// without the flaw. A package that is gone, a server that announces another
// version and a vendor who changed the answer are no such proof.
func fixedBy(end core.SpanEnd) bool {
	return end == core.SpanEnd(core.ResolvedFixedVersion) || end == core.SpanEnd(core.ResolvedBelowIntroduced)
}

// steps in the order in which a report lists them.
var steps = []string{frozen.StepNew, frozen.StepFirstScan, frozen.StepContent, frozen.StepReadable, frozen.StepReopened, frozen.StepAcceptEnded, frozen.StepVerdict,
	frozen.StepClosed, frozen.StepGone, frozen.StepAccepted, frozen.StepFalseAlarm, frozen.StepRetired, frozen.StepRemoved}

func (c *collector) pair(s snap) (p frozen.Pair) {
	if c.selected(s) {
		p.All = 1
		if s.verdict == model.VerdictExposed {
			p.Exposed = 1
		}
	}
	return p
}

func (c *collector) sum(at map[string]snap) (p frozen.Pair) {
	for _, s := range at {
		q := c.pair(s)
		p.All += q.All
		p.Exposed += q.Exposed
	}
	return p
}

// flow adds up what changed. Every event counts by what it did to the number
// of open findings, so the steps always lead from the start to the end.
func (c *collector) flow() *frozen.Flow {
	f := &frozen.Flow{Start: c.sum(c.history.atStart), End: c.sum(c.history.atEnd)}
	by := map[string]*frozen.Step{}
	for _, name := range steps {
		by[name] = &frozen.Step{Kind: name}
	}
	for _, e := range c.history.events {
		a, b, s := c.pair(e.before), c.pair(e.after), by[stepOf(e)]
		s.All += b.All - a.All
		s.Exposed += b.Exposed - a.Exposed
		if a != b || c.passes(e.before) && e.kind != core.EventChanged && e.kind != core.EventOpened {
			s.Findings++
		}
	}
	for _, name := range steps {
		if s := by[name]; s.Findings != 0 || s.All != 0 || s.Exposed != 0 || slices.Contains([]string{frozen.StepNew, frozen.StepContent, frozen.StepReopened, frozen.StepClosed}, name) {
			f.Steps = append(f.Steps, *s)
		}
	}
	return f
}

// trend makes one point per day of the period, in the zone of the report.
func (c *collector) trend() {
	y, m, d := c.doc.Period.From.In(c.loc).Date()
	var ends []time.Time // the first moment after each day
	for i := 1; ; i++ {
		end := time.Date(y, m, d+i, 0, 0, 0, 0, c.loc)
		if !end.Before(c.doc.Period.To) {
			ends = append(ends, c.doc.Period.To)
			break
		}
		ends = append(ends, end)
	}
	cur := c.sum(c.history.atEnd)
	days := make([]frozen.Day, len(ends))
	i := len(c.history.events) - 1
	for k := len(ends) - 1; k >= 0; k-- {
		for ; i >= 0 && !c.history.events[i].at.Before(ends[k]); i-- {
			a, b := c.pair(c.history.events[i].before), c.pair(c.history.events[i].after)
			cur.All -= b.All - a.All
			cur.Exposed -= b.Exposed - a.Exposed
		}
		at := ends[k].Add(-time.Millisecond)
		days[k] = frozen.Day{Day: core.Day(at.In(c.loc).Format(time.DateOnly)), Open: cur.All, Exposed: cur.Exposed}
		for j, m := range c.machines {
			if m.CreatedAt.After(at) || gone(m, at) {
				continue
			}
			days[k].Machines++
			ok := checkedAt(c.attempts[m.ID], at)
			if !at.Before(c.now) {
				ok = c.doc.MachineList[j].State == frozen.Checked // the same answer as in every other number
			}
			if !ok {
				days[k].NotChecked++
			}
		}
	}
	// The first scan with new content of each day.
	type change struct {
		at      time.Time
		version int64
	}
	var changes []change
	for _, list := range c.attempts {
		for _, a := range list {
			changes = append(changes, change{a.at, a.content})
		}
	}
	slices.SortFunc(changes, func(a, b change) int { return a.at.Compare(b.at) })
	var highest int64
	for _, x := range changes {
		if x.version > highest {
			if highest > 0 {
				if k := slices.IndexFunc(ends, func(e time.Time) bool { return x.at.Before(e) }); k >= 0 && !x.at.Before(c.doc.Period.From) {
					days[k].Content = x.version
				}
			}
			highest = x.version
		}
	}
	c.doc.Trend = days
}

// gone reports whether a machine was deleted or switched off at a moment.
func gone(m core.Machine, at time.Time) bool {
	return !m.RemovedAt.IsZero() && !m.RemovedAt.After(at) || !m.DisabledAt.IsZero() && !m.DisabledAt.After(at) || !m.Enabled && m.DisabledAt.IsZero()
}

// episodeStart is when the episode began that an event belongs to.
func (c *collector) episodeStart(e event, opened map[string]time.Time) (time.Time, error) {
	if at, ok := opened[e.x.id]; ok {
		return at, nil
	}
	if e.x.reopened+1 == max(e.before.episode, 1) {
		return e.x.openedAt, nil
	}
	spans, err := c.r.SpansOf(c.ctx, e.x.id)
	if err != nil {
		return time.Time{}, err
	}
	for _, s := range spans {
		if s.Episode == e.before.episode {
			return s.EpisodeAt, nil
		}
	}
	return e.x.openedAt, nil
}

// closedRows are the episodes that ended in the period, the last one first,
// and the cases for the estimate of how long it takes.
func (c *collector) closedRows() (rows []frozen.ClosedRow, cases []metrics.Case, err error) {
	from, to := c.doc.Period.From, c.doc.Period.To
	opened := map[string]time.Time{} // episodes that began in the period
	accepted := map[string]time.Time{}
	entry := func(start time.Time) float64 { return float64(frozen.Days(start, from)) }
	latest := map[string]int{}
	for _, e := range c.history.events {
		switch e.kind {
		case core.EventOpened, core.EventReopened:
			opened[e.x.id] = e.at
			if i, ok := latest[e.x.id]; ok && rows[i].Again.IsZero() {
				rows[i].Again = e.at
			}
		case core.EventAccepted:
			accepted[e.x.id] = e.at
		case core.EventAcceptanceEnded:
			delete(accepted, e.x.id)
		case core.EventResolved, core.EventRetired, core.EventMachineRemoved:
			if !c.passes(e.before) || !e.before.open {
				continue
			}
			start, err := c.episodeStart(e, opened)
			if err != nil {
				return nil, nil, err
			}
			x := e.x
			row := frozen.ClosedRow{
				Finding: x.id, Machine: x.machine, Owner: x.owner, Detection: x.detection, Title: x.title, Package: x.pkg, Source: x.fix.Package, Verdict: e.before.verdict, Priority: e.before.priority, KEV: e.before.kev,
				Before: e.before.installed, After: e.after.installed, Fixed: x.fixed, FirstSeen: x.firstSeen, OpenedAt: start, ClosedAt: e.at, Days: frozen.Days(start, e.at), Scan: e.scan, Accepted: e.before.accepted,
			}
			switch e.kind {
			case core.EventResolved:
				if row.End = core.SpanEnd(e.reason); row.End == "" {
					row.End = core.SpanEnd(core.ResolvedOther)
				}
			case core.EventRetired:
				row.End, row.After = core.SpanRetired, ""
			default:
				row.End, row.After = core.SpanMachineRemoved, ""
			}
			if x.closedAt.Equal(e.at) || x.reopened+1 == e.before.episode && !x.now.open {
				row.DueAt = x.dueAt
			}
			latest[x.id] = len(rows)
			rows = append(rows, row)
			if len(rows) > c.maxFindings {
				return nil, nil, c.tooLarge("closed findings")
			}
			cases = append(cases, metrics.Case{Days: float64(row.Days), Entry: entry(start), Closed: fixedBy(row.End)})
			delete(opened, x.id)
			delete(accepted, x.id)
		}
	}
	// What came back after the end of the period is still worth a line.
	for id, i := range latest {
		if x := c.findings[id]; rows[i].Again.IsZero() && x.now.open && x.openedAt.After(rows[i].ClosedAt) {
			rows[i].Again = x.openedAt
		}
	}
	for id, s := range c.history.atEnd {
		if !c.passes(s) {
			continue
		}
		x := c.findings[id]
		start, ok := opened[id]
		if !ok {
			if start, err = c.episodeStart(event{x: x, before: s}, opened); err != nil {
				return nil, nil, err
			}
		}
		end := to
		if s.accepted {
			// It leaves the count on the day the risk was accepted.
			if at, ok := accepted[id]; ok {
				end = at
			} else if !x.acceptedSince.IsZero() && x.acceptedSince.Before(to) {
				end = x.acceptedSince
			}
			if end.Before(from) {
				continue // it was no open case on any day of the period
			}
		}
		cases = append(cases, metrics.Case{Days: float64(frozen.Days(start, end)), Entry: entry(start)})
	}
	slices.Reverse(rows)
	return rows, cases, nil
}

func (c *collector) closed() error {
	rows, cases, err := c.closedRows()
	if err != nil {
		return err
	}
	x := &frozen.Closed{Rows: rows, Curve: metrics.Survival(cases)}
	open := map[string]int{}
	for _, s := range c.history.atEnd {
		if c.selected(s) {
			open["all"]++
			open[urgencyName(s.kev, s.priority)]++
		}
	}
	days := map[string][]float64{}
	for _, r := range rows {
		if fixedBy(r.End) {
			days["all"] = append(days["all"], float64(r.Days))
			k := urgencyName(r.KEV, r.Priority)
			days[k] = append(days[k], float64(r.Days))
		}
	}
	for _, name := range append(urgencyNames(), "all") {
		if name == "all" || len(days[name]) > 0 || open[name] > 0 {
			x.Times = append(x.Times, frozen.CloseTimes{Name: name, Closed: len(days[name]), Open: open[name], Median: median(days[name]), P90: percentile(days[name], 90)})
		}
	}
	c.doc.Closed = x
	return nil
}

// urgencyName puts a finding into one row of a table by urgency: known
// exploited ones apart, the others by priority.
func urgencyName(kev bool, p model.Level) string {
	if kev {
		return "kev"
	}
	return string(p)
}

func urgencyNames() []string {
	out := []string{"kev"}
	for _, l := range model.Levels() {
		out = append(out, string(l))
	}
	return out
}

// changes lists what happened, one line for each finding and kind of change.
func (c *collector) changes() error {
	h := c.history
	closedAt := map[string]time.Time{}
	verdicts := map[string]int{} // position of a line about a changed verdict
	touched := map[string]bool{}
	out := []frozen.Change{}
	for _, e := range h.events {
		x, step := e.x, stepOf(e)
		if e.kind == core.EventResolved || e.kind == core.EventRetired {
			closedAt[x.id] = e.at
		}
		if !c.passes(e.before) && !c.passes(e.after) {
			continue
		}
		row := frozen.Change{Kind: step, At: e.at, Finding: x.id, Machine: x.machine, Owner: x.owner, Detection: x.detection, Title: x.title, Package: x.pkg, KEV: e.after.kev,
			After: e.after.state(), Cause: e.cause, Reason: core.Visible(e.reason, core.MaxReason), Scan: e.scan, FirstSeen: x.firstSeen, Fixed: x.fixed}
		if e.before.open || e.kind == core.EventReopened {
			b := e.before.state()
			row.Before = &b
		}
		switch step {
		case frozen.StepVerdict:
			if i, ok := verdicts[x.id]; ok {
				// Several steps are one line: from the first to the last.
				out[i].At, out[i].After, out[i].Cause, out[i].Scan, out[i].KEV = e.at, row.After, e.cause, e.scan, e.after.kev
				continue
			}
			if e.before.verdict == e.after.verdict && e.before.priority == e.after.priority {
				continue // another version, and the answer is the same
			}
			verdicts[x.id] = len(out)
		case frozen.StepReopened:
			row.ClosedBefore = closedAt[x.id]
			if row.ClosedBefore.IsZero() {
				var err error
				if row.ClosedBefore, err = c.closedBefore(x.id, e.at); err != nil {
					return err
				}
			}
			delete(verdicts, x.id)
		case frozen.StepAccepted, frozen.StepFalseAlarm:
			row.By = e.by
			if x.full != nil && x.now.accepted {
				row.Until = x.full.AcceptedUntil
			}
		case frozen.StepAcceptEnded:
			row.By = e.by
			row.Reason = core.EndReasonLabel(core.EndReason(e.reason))
		}
		touched[x.id] = true
		out = append(out, row)
		if len(out) > c.maxFindings {
			return c.tooLarge("changes")
		}
	}
	out = slices.DeleteFunc(out, func(r frozen.Change) bool {
		return r.Kind == frozen.StepVerdict && r.Before != nil && r.Before.Verdict == r.After.Verdict && r.Before.Priority == r.After.Priority
	})
	end := c.doc.Period.To.Add(-time.Millisecond)
	cmpr := c.comparison()
	var same []frozen.Change
	for id, s := range h.atEnd {
		if !c.selected(s) {
			continue
		}
		x := c.findings[id]
		if !c.checked(x.machine, end) {
			b := s.state()
			same = append(same, frozen.Change{Kind: frozen.ChangeNotComparable, Finding: id, Machine: x.machine, Owner: x.owner, Detection: x.detection, Title: x.title, Package: x.pkg, KEV: s.kev,
				Before: &b, After: b, FirstSeen: x.firstSeen, Fixed: x.fixed})
		} else if !touched[id] {
			cmpr.Unchanged++
		}
	}
	c.doc.Changes = append(out, same...)
	order := map[string]int{frozen.ChangeNotComparable: len(steps)}
	for i, s := range steps {
		order[s] = i
	}
	slices.SortStableFunc(c.doc.Changes, func(a, b frozen.Change) int {
		return cmp.Or(cmp.Compare(order[a.Kind], order[b.Kind]), -cmp.Compare(core.Urgency(a.After.Verdict, a.After.Priority, a.KEV, true), core.Urgency(b.After.Verdict, b.After.Priority, b.KEV, true)),
			strings.Compare(c.doc.MachineList[a.Machine].Name, c.doc.MachineList[b.Machine].Name), strings.Compare(a.Detection, b.Detection), a.At.Compare(b.At))
	})
	c.doc.Compare = cmpr
	return nil
}

// closedBefore looks up when a finding had been closed before it came back.
func (c *collector) closedBefore(id string, at time.Time) (closed time.Time, err error) {
	spans, err := c.r.SpansOf(c.ctx, id)
	for _, s := range spans {
		if s.EndReason.Closes() && s.EndAt.Before(at) {
			closed = s.EndAt
		}
	}
	return closed, err
}

// checked reports whether a machine was checked at a moment. For now it is the
// state that the whole report uses.
func (c *collector) checked(machine int, at time.Time) bool {
	if !at.Before(c.now) {
		return c.doc.MachineList[machine].State == frozen.Checked
	}
	return checkedAt(c.attempts[c.machines[machine].ID], at)
}

// comparison says what else differs between the two ends of the period.
func (c *collector) comparison() *frozen.Comparison {
	start, end := c.doc.Period.From.Add(-time.Millisecond), c.doc.Period.To.Add(-time.Millisecond)
	x := &frozen.Comparison{ByNewDetection: c.doc.Flow.Get(frozen.StepContent).All}
	for i, m := range c.machines {
		list := c.attempts[m.ID]
		a, b := lastGood(list, start), lastGood(list, end)
		if a != nil {
			x.ContentBefore = max(x.ContentBefore, a.content)
			x.StrictBefore = x.StrictBefore || a.strict
		}
		if b != nil {
			x.ContentAfter = max(x.ContentAfter, b.content)
			x.StrictAfter = x.StrictAfter || b.strict
		}
		there, now := !m.CreatedAt.After(start) && !gone(m, start), !m.CreatedAt.After(end) && !gone(m, end)
		was, is := there && checkedAt(list, start), now && c.checked(i, end)
		if was {
			x.CheckedBefore++
		}
		if is {
			x.CheckedAfter++
		}
		switch {
		case !there && now:
			x.Added = append(x.Added, i)
		case there && !now:
			x.Removed = append(x.Removed, i)
		case was && !is:
			x.LostSince = append(x.LostSince, i)
		case there && !was && is:
			x.NotThen = append(x.NotThen, i)
		}
		if was && is && b != nil && len(b.lost) > 0 && len(a.lost) < len(b.lost) {
			x.ReadLess = append(x.ReadLess, i)
		}
	}
	return x
}

// targets counts the target dates that lay in the period. A date counts as met
// when a scan read a fixed version up to that day. A finding that left without
// a fix is in no share.
func (c *collector) targets() error {
	t := &frozen.Targets{}
	c.doc.Targets = t
	from, to := c.doc.Period.From, c.doc.Period.To
	var longest int
	err := each(c.ctx, func(p core.Page) (core.List[core.TargetPolicy], error) { return c.r.TargetPolicies(c.ctx, p) }, func(p core.TargetPolicy) error {
		if n := len(t.Policies); n > 0 && !t.Policies[n-1].From.After(from) {
			return nil // it had ended before the period
		}
		t.Policies = append(t.Policies, frozen.Policy{Version: p.Version, Off: p.Off, Rules: p.Rules, From: p.ValidFrom, SetBy: p.SetBy.Public()})
		for _, r := range p.Rules {
			longest = max(longest, r.Days)
		}
		return nil
	})
	if err != nil {
		return err
	}
	type cell struct {
		frozen.TargetCell
		days []float64
	}
	cells := map[[2]string]*cell{}
	rowDays := map[string]map[int]bool{}
	count := func(x *info, s snap, closed, fixed bool, at time.Time) {
		name := urgencyName(s.kev, s.priority)
		k := [2]string{name, string(c.machines[x.machine].Importance)}
		if cells[k] == nil {
			cells[k] = &cell{}
		}
		if rowDays[name] == nil {
			rowDays[name] = map[int]bool{}
		}
		if x.dueDays > 0 {
			rowDays[name][x.dueDays] = true
		}
		z := cells[k]
		z.Cases++
		t.Cases++
		if closed {
			z.Closed++
			z.days = append(z.days, float64(frozen.Days(x.openedAt, at)))
		}
		switch {
		case closed && fixed && !at.After(x.dueAt):
			z.Met++
			t.Met++
		case !closed:
			z.OpenLate++
		}
	}
	within := func(at time.Time) bool { return !at.IsZero() && !at.Before(from) && at.Before(to) }
	for x := range c.allOpen() {
		s := x.now
		if !c.selected(s) {
			continue
		}
		switch {
		case x.dueAt.IsZero():
			t.NoDate += x.weight()
		case within(x.dueAt) && !x.dueAt.After(c.now):
			if x.n == 0 { // no share has the sums: those that were closed in time are not known
				count(x, s, false, false, time.Time{})
			}
			if c.doc.MachineList[x.machine].State != frozen.Checked {
				t.LateUnconfirmed += x.weight()
			}
		case !x.dueAt.After(c.now) && c.doc.MachineList[x.machine].State != frozen.Checked:
			t.LateUnconfirmed += x.weight()
		}
	}
	// A finding whose date lies in the period can have been closed long before.
	seen := map[string]bool{}
	if longest > 0 || len(t.Policies) > 0 || c.anyDate() {
		longest = min(max(longest, 180), core.MaxReportDays)
		kinds := []core.EventKind{core.EventResolved, core.EventRetired, core.EventMachineRemoved}
		err = each(c.ctx, func(p core.Page) (core.List[core.FindingChangeRow], error) {
			return c.r.FindingChanges(c.ctx, core.ChangeFilter{From: from.AddDate(0, 0, -longest), To: c.now.Add(time.Millisecond), Kinds: kinds, WithoutVersion: c.summed}, p)
		}, func(row core.FindingChangeRow) error {
			f := &row.Finding
			if !within(f.DueAt) || seen[f.ID] || f.State == core.FindingOpen {
				return nil
			}
			x := c.add(f)
			s := snapOf(row.Event.Before)
			if x == nil || !c.passes(s) || f.Episode() != s.episode {
				return nil
			}
			seen[f.ID] = true
			if c.def.Type == core.ReportTargets {
				end := core.SpanEnd(f.Resolution)
				switch f.State {
				case core.FindingRetired:
					end = core.SpanRetired
				case core.FindingRemoved:
					end = core.SpanMachineRemoved
				}
				if len(t.ClosedRows) == c.maxFindings {
					return c.tooLarge("closed findings")
				}
				t.ClosedRows = append(t.ClosedRows, frozen.ClosedRow{Finding: x.id, Machine: x.machine, Owner: x.owner, Detection: x.detection, Title: x.title, Package: x.pkg, Source: x.fix.Package, Verdict: s.verdict, Priority: s.priority, KEV: s.kev,
					FirstSeen: x.firstSeen, OpenedAt: x.openedAt, ClosedAt: row.Event.At, Days: frozen.Days(x.openedAt, row.Event.At), DueAt: x.dueAt, End: end, Scan: row.Event.ScanID})
			}
			if f.State != core.FindingResolved || !fixedBy(core.SpanEnd(f.Resolution)) {
				t.NoFix++
				return nil
			}
			count(x, s, true, true, row.Event.At)
			return nil
		})
		if err != nil {
			return err
		}
	}
	for _, name := range urgencyNames() {
		row := frozen.TargetRow{Name: name}
		found := false
		for _, imp := range core.Importances() {
			z := frozen.TargetCell{Importance: imp}
			if x := cells[[2]string{name, string(imp)}]; x != nil {
				found = true
				z = x.TargetCell
				z.Importance, z.Median = imp, median(x.days)
			}
			row.Cells = append(row.Cells, z)
		}
		for d := range rowDays[name] {
			row.Days = append(row.Days, d)
		}
		slices.Sort(row.Days)
		if found {
			t.Matrix = append(t.Matrix, row)
		}
	}
	c.ages(t)
	return nil
}

func (c *collector) anyDate() bool {
	for x := range c.allOpen() {
		if !x.dueAt.IsZero() {
			return true
		}
	}
	return false
}

// ages puts the open findings into bands by the days since they opened.
func (c *collector) ages(t *frozen.Targets) {
	t.Ages = []frozen.Age{{From: 0, To: 7}, {From: 8, To: 30}, {From: 31, To: 90}, {From: 91, To: 180}, {From: 181}}
	for x := range c.allOpen() {
		p := c.pair(x.now)
		if p.All == 0 {
			continue
		}
		days := frozen.Days(x.openedAt, c.now)
		for i := range t.Ages {
			if a := &t.Ages[i]; days >= a.From && (a.To == 0 || days <= a.To) {
				a.All += p.All * x.weight()
				a.Exposed += p.Exposed * x.weight()
			}
		}
	}
}
