package demo

import (
	"cmp"
	"context"
	"iter"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// The store behind the area Vulnerabilities, which is the real service here. These are the
// queries of internal/console/store/vulnerabilities.go in Go.

// vulnContent are the detections of the sample, and its lists about attacks.
type vulnContent struct{ content }

// vulnerabilities is the real service. It remembers the past of one estate, and the sample
// has several, so the dashboard gets a new one each time.
type vulnerabilities struct {
	core.Vulnerabilities
	fresh func() core.Vulnerabilities
}

func (v vulnerabilities) Home(ctx context.Context, p core.Principal) (core.Home, error) {
	return v.fresh().Home(ctx, p)
}

func (w *World) openOrDecided(q core.FindingFilter) ([]*finding, error) {
	if len(q.States) == 0 {
		q.States = []core.FindingState{core.FindingOpen, core.FindingAccepted, core.FindingFalseAlarm}
	}
	return w.matching(q)
}

func (t *deskTx) VulnCells(ctx context.Context, q core.FindingFilter) ([]core.VulnCell, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.openOrDecided(q)
	if err != nil {
		return nil, err
	}
	n := map[core.VulnCell]int{}
	for _, f := range list {
		x := w.is(f)
		n[core.VulnCell{Fix: x.Fix, Status: x.Status, Answer: x.Answer(), Severity: x.Severity, Attacked: x.KEV}]++
	}
	out := make([]core.VulnCell, 0, len(n))
	for c, n := range n {
		c.N = n
		out = append(out, c)
	}
	return out, nil
}

func (t *deskTx) VulnUnread(ctx context.Context, q core.FindingFilter) ([]core.VulnUnread, error) {
	w, done := t.open(ctx)
	defer done()
	q.States = []core.FindingState{core.FindingOpen}
	list, err := w.matching(q)
	n := map[core.VulnUnread]int{}
	for _, f := range list {
		if x := (core.VulnUnread{Fix: f.Fix, Answer: f.Answer(), Severity: f.Severity, Own: f.Unread, Says: f.Unread || f.Applies != nil && f.Applies.Unread, Rates: f.Unread || f.UnreadRating}); x.Says || x.Rates {
			n[x]++
		}
	}
	out := make([]core.VulnUnread, 0, len(n))
	for c, n := range n {
		c.N = n
		out = append(out, c)
	}
	return out, err
}

func (t *deskTx) VulnLater(ctx context.Context, q core.FindingFilter, thing core.Fix, versions []string) ([]core.VulnFlaw, error) {
	w, done := t.open(ctx)
	defer done()
	lists, err := w.ofThings(q, []core.Fix{thing})
	if err != nil {
		return nil, err
	}
	return w.eachFlaw(slices.DeleteFunc(lists[0], func(f *finding) bool { return !f.Unread || !slices.Contains(versions, f.FixedVersion) })), nil
}

func (t *deskTx) VulnYesUnread(ctx context.Context, q core.FindingFilter, things []core.Fix) ([]map[string]int, error) {
	w, done := t.open(ctx)
	defer done()
	out := make([]map[string]int, len(things))
	lists, err := w.ofThings(q, things)
	if err != nil {
		return nil, err
	}
	for i, list := range lists {
		version, others := map[string]string{}, map[string]bool{}
		for _, f := range list {
			if f.Answer() == core.AnswerYes {
				version[f.DetectionID] = max(version[f.DetectionID], f.FixedVersion)
				others[f.DetectionID] = others[f.DetectionID] || !f.Unread && (f.Applies == nil || !f.Applies.Unread)
			}
		}
		out[i] = map[string]int{}
		for id, v := range version {
			if !others[id] {
				out[i][v]++
			}
		}
	}
	return out, nil
}

func (t *deskTx) VulnTexts(ctx context.Context, text string) ([]core.Fix, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.openOrDecided(core.FindingFilter{})
	if err != nil {
		return nil, err
	}
	var out []core.Fix
	for _, f := range list {
		if (contains(f.DetectionID, text) || contains(f.Title, text) || contains(f.Machine.Name, text)) && !slices.Contains(out, f.Fix) {
			out = append(out, f.Fix)
		}
	}
	return out, nil
}

func (t *deskTx) VulnDates(ctx context.Context, q core.FindingFilter) ([]core.VulnPlace, error) {
	w, done := t.open(ctx)
	defer done()
	q.States = []core.FindingState{core.FindingOpen}
	list, err := w.matching(q)
	if err != nil {
		return nil, err
	}
	at := map[core.Fix]*core.VulnPlace{}
	for _, f := range list {
		p := at[f.Fix]
		if p == nil {
			p = &core.VulnPlace{Fix: f.Fix}
			at[f.Fix] = p
		}
		p.FirstSeen = soonest(p.FirstSeen, f.OpenedAt)
		p.DueAt, p.Internet = soonest(p.DueAt, f.DueAt), p.Internet || f.machine.Internet == core.ReachYes
	}
	var out []core.VulnPlace
	for _, p := range at {
		out = append(out, *p)
	}
	return out, nil
}

func (t *deskTx) MachineStates(ctx context.Context) ([]core.MachineState, error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.MachineState
	for _, m := range w.machines {
		if !m.Enabled {
			continue
		}
		x := core.MachineState{Machine: m.Ref(), OS: m.OS, Owner: m.Owner, Kind: m.Kind, ReadAt: m.LastGoodScanAt, Versions: m.VersionState}
		if issue, bad := m.Issue(m.waiting); bad {
			x.Trouble = issue.Trouble
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b core.MachineState) int { return fold(a.Machine.Name, b.Machine.Name) })
	return out, nil
}

func (t *deskTx) MachineLines(ctx context.Context, f core.MachineFilter) ([]core.MachineLine, error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.MachineLine
	for _, m := range w.machines {
		if !w.matchMachine(m, f) {
			continue
		}
		out = append(out, core.LineOf(m.Machine))
	}
	slices.SortFunc(out, func(a, b core.MachineLine) int { return fold(a.Machine.Name, b.Machine.Name) })
	return out, nil
}

func (t *deskTx) MachineEvents(ctx context.Context, machineID string) ([]core.MachineEventRow, error) {
	w, done := t.open(ctx)
	defer done()
	type key struct {
		scan string
		at   int64
		fix  core.Fix
	}
	rows := map[key]*core.MachineEventRow{}
	for _, f := range w.findings {
		if f.Machine.ID != machineID {
			continue
		}
		for _, e := range f.events {
			opened := e.Kind == core.EventOpened || e.Kind == core.EventReopened
			if !opened && e.Kind != core.EventResolved && e.Kind != core.EventRetired {
				continue
			}
			k := key{e.ScanID, e.At.UnixMilli(), f.Fix}
			x := rows[k]
			if x == nil {
				x = &core.MachineEventRow{ScanID: e.ScanID, At: e.At, Fix: f.Fix, Flaw: f.Title, Severity: model.LevelUnknown}
				rows[k] = x
			}
			if f.Severity.Rank() > x.Severity.Rank() {
				x.Severity = f.Severity
			}
			x.Unread += btoi(f.Unread)
			if opened {
				x.Opened++
			} else {
				x.Closed++
				x.Dropped += btoi(e.Kind == core.EventRetired)
				x.Updated += btoi(e.Kind == core.EventResolved && (f.Resolution == core.ResolvedFixedVersion || f.Resolution == core.ResolvedRelease))
				if e.Kind == core.EventResolved && (e.Cause == core.CauseAccess || e.Cause == core.CauseContent) {
					x.Ruled, x.RuledBy = x.Ruled+1, max(x.RuledBy, e.Cause)
				}
			}
		}
	}
	var out []core.MachineEventRow
	for _, x := range rows {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b core.MachineEventRow) int {
		return cmp.Or(a.At.Compare(b.At), strings.Compare(a.Fix.Key(), b.Fix.Key()))
	})
	return out, nil
}

func soonest(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// ofThings are the findings of some things, by their place.
func (w *World) ofThings(q core.FindingFilter, things []core.Fix) ([][]*finding, error) {
	list, err := w.openOrDecided(q)
	out := make([][]*finding, len(things))
	place := map[core.Fix]int{}
	for i, x := range things {
		place[x] = i
	}
	for _, f := range list {
		if i, known := place[f.Fix.Thing()]; known {
			out[i] = append(out[i], f)
		}
	}
	return out, err
}

// reachOf is what the update of some findings has to reach.
func reachOf(list iter.Seq[*core.Finding], eco model.Ecosystem) core.FixReach {
	var v core.FixVersions
	seen := map[[2]string]bool{}
	for f := range list {
		k := [2]string{f.FixedVersion, f.DetectionID}
		v.Add(f.FixedVersion, f.Unread, btoi(!seen[k]))
		seen[k] = true
	}
	return v.Reach(eco, vercmp.Compare)
}

func (t *deskTx) VulnPlaces(ctx context.Context, q core.FindingFilter, things []core.Fix) ([]core.VulnPlace, error) {
	w, done := t.open(ctx)
	defer done()
	lists, err := w.ofThings(q, things)
	if err != nil {
		return nil, err
	}
	out := make([]core.VulnPlace, len(things))
	for i, list := range lists {
		p := &out[i]
		p.Fix = things[i]
		seen := map[*machine]bool{}
		for _, f := range list {
			p.DueAt, p.FirstSeen = soonest(p.DueAt, f.DueAt), soonest(p.FirstSeen, f.OpenedAt)
			if f.DueRule != core.DueByPerson {
				p.RuleDueAt = soonest(p.RuleDueAt, f.DueAt)
			}
			if m := f.machine; !seen[m] {
				seen[m] = true
				p.Machines++
				p.Internet = p.Internet || m.Internet == core.ReachYes
				p.Names = append(p.Names, m.Ref())
				if _, bad := m.Issue(m.waiting); !m.Enabled {
					p.Paused++
				} else if bad {
					p.NotChecked++
				}
			}
		}
		slices.SortFunc(p.Names, func(a, b core.MachineRef) int { return cmp.Or(fold(a.Name, b.Name), strings.Compare(a.ID, b.ID)) })
		p.Names = p.Names[:min(len(p.Names), core.MaxFixNames)]
		r := reachOf(func(yield func(*core.Finding) bool) {
			for _, f := range list {
				if !yield(&f.Finding) {
					return
				}
			}
		}, things[i].Ecosystem)
		p.FixedVersion, p.Versions, p.Unread, p.Beyond, p.Later = r.Version, r.Versions, r.Unread, r.Beyond, r.Later
	}
	return out, nil
}

func (t *deskTx) VulnOnMachines(ctx context.Context, q core.FindingFilter) ([]core.VulnOnMachine, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.matching(q)
	type place struct {
		m     *machine
		thing core.Fix
	}
	type worst struct {
		counting, any  int
		attacked, work bool
	}
	at := map[place]*worst{}
	for _, f := range list {
		p := place{f.machine, f.Fix.Thing()}
		x := at[p]
		if x == nil {
			x = &worst{counting: -1, any: -1}
			at[p] = x
		}
		x.any, x.attacked, x.work = max(x.any, f.Severity.Rank()), x.attacked || f.KEV, x.work || !f.Fix.Kind.Waits()
		if f.Answer().Counts() {
			x.counting = max(x.counting, f.Severity.Rank())
		}
	}
	var out []core.VulnOnMachine
	for p, x := range at {
		one := core.VulnOnMachine{MachineID: p.m.ID, Waits: !x.work, N: 1, Attacked: btoi(x.attacked)}
		if x.counting < 0 {
			x.counting = x.any
		}
		if x.work {
			for _, l := range model.Levels() {
				if l.Rank() == x.counting {
					one.Severity = l
				}
			}
		}
		out = append(out, one)
	}
	return out, err
}

// eachFlaw has every flaw of some findings once, under its most urgent answer.
func (w *World) eachFlaw(list []*finding) []core.VulnFlaw {
	at := map[string]int{}
	var out []core.VulnFlaw
	for _, f := range list {
		i, known := at[f.DetectionID]
		if !known {
			i = len(out)
			at[f.DetectionID], out = i, append(out, core.VulnFlaw{ID: f.DetectionID, Title: f.Title, Answer: f.Answer(), Severity: f.Severity})
		}
		x := &out[i]
		if x.Machines++; f.Answer().Place() < x.Answer.Place() {
			x.Answer = f.Answer()
		}
		if x.Attacked = x.Attacked || f.KEV; f.Severity.Rank() > x.Severity.Rank() {
			x.Severity = f.Severity
		}
	}
	return out
}

func (t *deskTx) VulnFlawCounts(ctx context.Context, q core.FindingFilter, things []core.Fix) ([]core.VulnFlawCount, error) {
	w, done := t.open(ctx)
	defer done()
	lists, err := w.ofThings(q, things)
	var out []core.VulnFlawCount
	for i, list := range lists {
		n := map[core.VulnFlawCount]int{}
		for _, x := range w.eachFlaw(list) {
			n[core.VulnFlawCount{Thing: i, Answer: x.Answer, Severity: x.Severity, Attacked: x.Attacked}]++
		}
		for c, n := range n {
			c.N = n
			out = append(out, c)
		}
	}
	return out, err
}

func (t *deskTx) VulnFlaws(ctx context.Context, q core.FindingFilter, thing core.Fix) ([]core.VulnFlaw, error) {
	w, done := t.open(ctx)
	defer done()
	lists, err := w.ofThings(q, []core.Fix{thing})
	if err != nil {
		return nil, err
	}
	return w.eachFlaw(lists[0]), nil
}

func (t *deskTx) VulnHosts(ctx context.Context, q core.FindingFilter, thing core.Fix, limit, from int) ([]core.VulnMachine, error) {
	w, done := t.open(ctx)
	defer done()
	lists, err := w.ofThings(q, []core.Fix{thing})
	if err != nil {
		return nil, err
	}
	on := map[*machine][]*finding{}
	var out []core.VulnMachine
	for _, f := range lists[0] {
		on[f.machine] = append(on[f.machine], f)
	}
	for _, m := range w.machines {
		list := on[m]
		if len(list) == 0 {
			continue
		}
		// The worst one with the most urgent answer.
		best := slices.MinFunc(list, func(a, b *finding) int {
			return cmp.Or(a.Answer().Place()-b.Answer().Place(), btoi(b.KEV)-btoi(a.KEV), b.Severity.Rank()-a.Severity.Rank(), strings.Compare(b.DetectionID, a.DetectionID))
		})
		h := core.VulnMachine{Machine: m.Ref(), OS: m.OS, Owner: m.Owner, Kind: m.Kind, CVEs: len(list), Applies: core.AppliesHere{Answer: best.Answer()}, Flaw: best.DetectionID, FindingID: best.ID,
			Installed: best.InstalledVersion, ReadAt: m.LastGoodScanAt, Paused: !m.Enabled, Mixed: slices.ContainsFunc(list, func(f *finding) bool { return f.Answer() != best.Answer() })}
		if issue, bad := m.Issue(m.waiting); bad {
			h.Trouble = issue.Trouble
		}
		for _, f := range thing.Parts() {
			if h.Part == "" && slices.ContainsFunc(list, func(x *finding) bool { return x.Fix == f }) {
				h.Part = f.Kind
			}
		}
		for _, x := range w.scans {
			if i := slices.IndexFunc(x.targets, func(t core.ScanTarget) bool { return t.Machine.ID == m.ID && t.State == core.TargetCompleted }); i >= 0 && h.ScanID == "" {
				h.ScanID, h.Position = x.ID, x.targets[i].Position
				break
			}
		}
		out = append(out, h)
	}
	slices.SortStableFunc(out, func(a, b core.VulnMachine) int {
		return cmp.Or(a.Applies.Answer.Place()-b.Applies.Answer.Place(), fold(a.Machine.Name, b.Machine.Name))
	})
	if out = out[min(from, len(out)):]; limit > 0 {
		out = out[:min(len(out), limit)]
	}
	return out, nil
}

func (t *deskTx) VulnClosedOn(ctx context.Context, thing core.Fix, since time.Time) ([]core.VulnClosed, error) {
	w, done := t.open(ctx)
	defer done()
	open := map[*machine]bool{}
	last := map[*machine]*core.VulnClosed{}
	for _, f := range w.findings {
		if f.Fix.Thing() != thing {
			continue
		}
		switch x := w.is(f); {
		case x.State == core.FindingOpen:
			open[f.machine] = open[f.machine] || !f.Fix.Kind.Waits()
		case x.State == core.FindingResolved && !x.ClosedAt.Before(since):
			c := last[f.machine]
			ruled := x.Resolution.RuledOut()
			if c == nil || c.RuledOut && !ruled { // what was repaired counts alone
				c = &core.VulnClosed{Fix: f.Fix, VulnDone: core.VulnDone{Machine: f.machine.Ref()}, Machines: 1, RuledOut: ruled}
				last[f.machine] = c
			} else if ruled && !c.RuledOut {
				continue
			}
			if c.CVEs++; x.ClosedAt.After(c.At) {
				c.At, c.Version, c.Resolution = x.ClosedAt, x.ClosedVersion, x.Resolution
			}
			c.Attacked = c.Attacked || x.KEV
			if x.Severity.Rank() > c.Severity.Rank() {
				c.Severity = x.Severity
			}
		}
	}
	out := []core.VulnClosed{}
	for m, c := range last {
		if !open[m] {
			out = append(out, *c)
		}
	}
	slices.SortFunc(out, func(a, b core.VulnClosed) int {
		return cmp.Or(b.At.Compare(a.At), fold(a.Machine.Name, b.Machine.Name))
	})
	return out, nil
}

func (t *deskTx) VulnClosedAll(ctx context.Context, q core.FindingFilter, since time.Time) ([]core.VulnClosed, error) {
	w, done := t.open(ctx)
	defer done()
	q.States, q.ClosedSince = []core.FindingState{core.FindingResolved}, since
	list, err := w.matching(q)
	at := map[core.Fix]*core.VulnClosed{}
	machines, flaws := map[core.Fix]map[*machine]bool{}, map[core.Fix]map[string]bool{}
	for _, f := range list {
		c, ruled := at[f.Fix], f.Resolution.RuledOut()
		if c == nil || c.RuledOut && !ruled {
			c = &core.VulnClosed{Fix: f.Fix, RuledOut: ruled}
			at[f.Fix], machines[f.Fix], flaws[f.Fix] = c, map[*machine]bool{}, map[string]bool{}
		} else if ruled && !c.RuledOut {
			continue
		}
		machines[f.Fix][f.machine], flaws[f.Fix][f.DetectionID] = true, true
		if c.Machines, c.CVEs = len(machines[f.Fix]), len(flaws[f.Fix]); f.ClosedAt.After(c.At) {
			c.At, c.Machine = f.ClosedAt, f.machine.Ref()
		}
		if c.Attacked = c.Attacked || f.KEV; f.Severity.Rank() > c.Severity.Rank() {
			c.Severity = f.Severity
		}
	}
	out := []core.VulnClosed{}
	for _, c := range at {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b core.VulnClosed) int {
		return cmp.Or(b.At.Compare(a.At), strings.Compare(a.Fix.Key(), b.Fix.Key()))
	})
	return out, err
}

func (t *deskTx) VulnComments(ctx context.Context, thing core.Fix, limit int) ([]core.Comment, error) {
	w, done := t.open(ctx)
	defer done()
	var out []core.Comment
	for _, c := range w.desk.comments {
		about := false
		switch c.On.Kind {
		case core.OnFinding:
			f := w.findingAt[c.On.ID]
			about = f != nil && f.Fix.Thing() == thing
		case core.OnTask:
			about = slices.ContainsFunc(w.desk.tasks, func(x *deskTask) bool { return x.ID == c.On.ID && x.Fix.Thing() == thing })
		}
		if about {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b core.Comment) int { return b.At.Compare(a.At) })
	return out[:min(len(out), limit)], nil
}

func (t *deskTx) VulnDecisions(ctx context.Context, thing core.Fix, limit int) ([]core.VulnEvent, error) {
	w, done := t.open(ctx)
	defer done()
	type same struct {
		at   time.Time
		kind core.EventKind
		by   string
	}
	seen := map[same]bool{}
	out := []core.VulnEvent{}
	for _, f := range w.findings {
		if f.Fix.Thing() != thing {
			continue
		}
		for _, x := range f.events {
			e := core.VulnEvent{At: x.At, By: x.By}
			switch x.Kind {
			case core.EventAccepted, core.EventAcceptanceExtended:
				e.Kind, e.Text, e.Alarm = core.VulnAcceptedNow, x.Reason, x.After.FalseAlarm
			case core.EventAcceptanceEnded:
				e.Kind = core.VulnOpenedAgain
			case core.EventWork:
				if x.WorkAfter == nil || x.WorkAfter.Note == "" || x.WorkBefore != nil && x.WorkBefore.Note == x.WorkAfter.Note {
					continue
				}
				e.Kind, e.Text = core.VulnNoted, x.WorkAfter.Note
			default:
				continue
			}
			if k := (same{x.At, x.Kind, x.By.ID}); !seen[k] {
				seen[k] = true
				out = append(out, e)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b core.VulnEvent) int { return b.At.Compare(a.At) })
	return out[:min(len(out), limit)], nil
}

func (t *deskTx) VulnHistory(ctx context.Context, days []core.Day) ([]core.SeverityCounts, error) {
	w, done := t.open(ctx)
	defer done()
	out := make([]core.SeverityCounts, len(days))
	for i, d := range days {
		end := d.Time().AddDate(0, 0, 1)
		worst := map[core.Fix]model.Level{}
		for _, f := range w.findings {
			if f.Fix.Kind.Waits() || f.State == core.FindingRemoved || !f.FirstSeenAt.Before(end) || !f.ClosedAt.IsZero() && f.ClosedAt.Before(end) {
				continue
			}
			if l, known := worst[f.Fix.Thing()]; !known || f.Severity.Rank() > l.Rank() {
				worst[f.Fix.Thing()] = f.Severity
			}
		}
		for _, l := range worst {
			out[i].Add(l)
		}
	}
	return out, nil
}

func (t *deskTx) FirstScanDay(ctx context.Context) (core.Day, error) {
	w, done := t.open(ctx)
	defer done()
	first := time.Time{}
	for _, x := range w.scans {
		if x.Kind == core.KindScan {
			first = soonest(first, x.FinishedAt)
		}
	}
	for _, f := range w.findings { // the list of the scans of the sample is shorter than its history
		first = soonest(first, f.FirstSeenAt)
	}
	if first.IsZero() {
		return "", nil
	}
	return core.DayOf(first), nil
}

// FirstScanAt is the end of that day: the sample has no scan of its own behind its oldest findings.
func (t *deskTx) FirstScanAt(ctx context.Context) (time.Time, error) {
	day, err := t.FirstScanDay(ctx)
	if err != nil || day == "" {
		return time.Time{}, err
	}
	return day.Time().AddDate(0, 0, 1).Add(-time.Millisecond), nil
}

func (t *deskTx) RequestsOfFix(ctx context.Context, key string) ([]core.Request, error) {
	w, done := t.open(ctx)
	defer done()
	out := []core.Request{}
	for _, q := range w.desk.requests {
		if q.Kind == core.RequestAccept && q.FixKey == key {
			out = append(out, q)
		}
	}
	slices.SortStableFunc(out, func(a, b core.Request) int { return b.At.Compare(a.At) })
	return out, nil
}

// ---------- what the service changes ----------

func (t *deskTx) SelectedFindings(ctx context.Context, sel core.FindingSelection) ([]string, error) {
	w, done := t.open(ctx)
	defer done()
	list, err := w.selected(sel)
	var out []string
	for _, f := range list {
		if f.State == core.FindingOpen {
			out = append(out, f.ID)
		}
	}
	return out, err
}

func (t *deskTx) ScanTargets(ctx context.Context, id string, states []core.TargetState, p core.Page) (core.List[core.ScanTarget], error) {
	return t.store.all.Scans.Targets(ctx, boss, id, states, p)
}

func (t *deskTx) EndExpiredExceptions(context.Context, time.Time, core.Actor) (int, error) {
	return 0, nil
}

func (t *deskTx) InsertExceptions(ctx context.Context, xs []core.Exception) (int, error) {
	w, done := t.open(ctx)
	defer done()
	n := 0
	for _, x := range xs {
		f := w.findingAt[x.FindingID]
		if f == nil || f.ExceptionID != "" {
			continue
		}
		e := &exception{Exception: x}
		e.DetectionID, e.DetectionSHA256 = f.DetectionID, f.DetectionSHA256
		e.Machine, e.Exposed, e.MaxPriority = ref(f), f.Verdict.Actionable(), f.Priority
		w.cover(e, f, w.now())
		w.exceptions = append(w.exceptions, e)
		n++
	}
	return n, nil
}

func (t *deskTx) VulnExceptions(ctx context.Context, thing core.Fix) ([]string, error) {
	w, done := t.open(ctx)
	defer done()
	lists, err := w.ofThings(core.FindingFilter{States: []core.FindingState{core.FindingAccepted, core.FindingFalseAlarm}}, []core.Fix{thing})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range lists[0] {
		if f.ExceptionID != "" && !slices.Contains(out, f.ExceptionID) {
			out = append(out, f.ExceptionID)
		}
	}
	return out, nil
}

func (t *deskTx) ExtendExceptions(ctx context.Context, ids []string, e core.ExceptionExtension) error {
	return t.store.all.Exceptions.Extend(ctx, boss, ids, e.Reason, e.To)
}

func (t *deskTx) EndExceptions(ctx context.Context, ids []string, _ core.EndReason, _ core.Actor, _ time.Time) error {
	return t.store.all.Exceptions.Revoke(ctx, boss, ids)
}
