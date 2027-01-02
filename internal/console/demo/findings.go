package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

type findings struct {
	core.UnimplementedFindings
	services
}

// is is the finding as it is now: the exceptions that ran out and the state
// that a page shows.
func (w *World) is(f *finding) core.Finding {
	out := f.Finding
	out.Status = out.StatusAt(w.now())
	out.Owner = cmp.Or(out.Work.Owner, f.machine.Owner)
	if n := len(f.events); out.State == core.FindingResolved && n > 0 && f.events[n-1].After.InstalledVersion != out.InstalledVersion {
		out.ClosedVersion = f.events[n-1].After.InstalledVersion
	}
	return out
}

// match is core.FindingFilter in Go.
func (w *World) match(f *finding, q core.FindingFilter) bool {
	x, now := w.is(f), w.now()
	flag := func(want *bool, is bool) bool { return want == nil || *want == is }
	closed := x.State != core.FindingOpen
	if !w.matchMore(f, q) {
		return false
	}
	return x.State != core.FindingRemoved &&
		(len(q.States) == 0 || slices.Contains(q.States, x.Status)) &&
		(len(q.Verdicts) == 0 || slices.Contains(q.Verdicts, x.Shown())) &&
		(len(q.Priorities) == 0 || slices.Contains(q.Priorities, x.Priority)) &&
		(len(q.Machines) == 0 || slices.Contains(q.Machines, x.Machine.ID)) &&
		(len(q.Tags) == 0 || slices.ContainsFunc(q.Tags, func(t string) bool { return hasTag(f.machine, t) })) &&
		(q.DetectionID == "" || q.DetectionID == x.DetectionID) &&
		(len(q.Attacks) == 0 || slices.Contains(q.Attacks, x.Attacks.Answer)) && flag(q.Ransomware, x.Attacks.Ransomware) && flag(q.OwnReport, w.linked(x)) &&
		(q.InTask == nil || *q.InTask == w.inOpenTask(f)) &&
		flag(q.KEV, x.KEV) && flag(q.Reviewed, x.Reviewed) && flag(q.NotChecked, x.NotChecked) &&
		flag(q.Checked, !x.NotChecked && f.machine.LastError == "") &&
		(q.Origin == "" || q.Origin == x.Origin) && (q.Internet == "" || q.Internet == f.machine.Internet) &&
		(len(q.Owners) == 0 && !q.NoOwner || q.NoOwner && x.Owner == "" || x.Owner != "" && slices.ContainsFunc(q.Owners, func(o string) bool { return strings.EqualFold(o, x.Owner) })) &&
		(len(q.Work) == 0 || slices.Contains(q.Work, x.Work.State)) &&
		(!q.Overdue || x.Overdue(now)) && (!q.NoDue || !closed && x.DueAt.IsZero()) &&
		(q.DueWithin == 0 || !closed && !x.DueAt.IsZero() && x.DueAt.Before(now.AddDate(0, 0, q.DueWithin))) &&
		(q.DueBefore.IsZero() || !closed && !x.DueAt.IsZero() && x.DueAt.Before(q.DueBefore)) &&
		(q.TaskID == "" || w.inTask(q.TaskID, f)) &&
		(q.FixKey == "" || q.FixKey == x.Fix.Key()) && (len(q.FixKinds) == 0 || slices.Contains(q.FixKinds, x.Fix.Kind)) && (len(q.Use) == 0 || slices.Contains(q.Use, x.InUse.StateOf())) && (len(q.Answers) == 0 || slices.Contains(q.Answers, x.Applies.AnswerOf())) &&
		(len(q.Exceptions) == 0 || x.Accepted(now) && slices.Contains(q.Exceptions, x.ExceptionKind)) &&
		(q.Query == "" || contains(x.DetectionID, q.Query) || contains(x.Title, q.Query) || contains(x.Package, q.Query) || contains(x.Fix.Package, q.Query) || contains(x.Machine.Name, q.Query)) &&
		!x.LastSeenAt.Before(q.SeenSince) && !x.OpenedAt.Before(q.OpenedSince) &&
		(q.OpenedWithin == 0 || !x.OpenedAt.Before(now.AddDate(0, 0, -q.OpenedWithin))) &&
		(q.OpenedBefore == 0 || x.OpenedAt.Before(now.AddDate(0, 0, -q.OpenedBefore))) &&
		(q.ClosedBefore.IsZero() || !x.ClosedAt.IsZero() && x.ClosedAt.Before(q.ClosedBefore)) &&
		(q.ClosedSince.IsZero() || !x.ClosedAt.IsZero() && !x.ClosedAt.Before(q.ClosedSince)) &&
		(len(q.Platforms) == 0 || slices.ContainsFunc(q.Platforms, func(p string) bool { return p == x.Fix.Platform() })) &&
		(len(q.Resolutions) == 0 || x.State == core.FindingResolved && slices.Contains(q.Resolutions, x.Resolution)) &&
		(q.DueMet == nil || closed && !x.DueAt.IsZero() && *q.DueMet == !x.ClosedAt.After(x.DueAt)) &&
		(q.ClosedWithin == 0 || !x.ClosedAt.IsZero() && !x.ClosedAt.Before(now.AddDate(0, 0, -q.ClosedWithin)))
}

// matchMore has the parts of the filter that groups and scans need.
func (w *World) matchMore(f *finding, q core.FindingFilter) bool {
	same := func(list, of []string) bool {
		return len(list) == 0 || slices.ContainsFunc(list, func(a string) bool {
			return slices.ContainsFunc(orNone(of), func(b string) bool { return strings.EqualFold(a, b) })
		})
	}
	closedIn := ""
	if n := len(f.events); f.State != core.FindingOpen && n > 0 {
		closedIn = f.events[n-1].ScanID
	}
	return same(q.Units, unitsOf(f.machine)) && same(q.WithTags, f.machine.Tags) &&
		(len(q.Systems) == 0 || slices.Contains(q.Systems, f.machine.OS)) && (len(q.Products) == 0 || slices.Contains(q.Products, f.Fix.Package)) &&
		(len(q.Importances) == 0 || slices.Contains(q.Importances, f.machine.Importance)) &&
		(len(q.Due) == 0 || f.State == core.FindingOpen && slices.Contains(q.Due, core.DueSpanOf(f.DueAt, w.now()))) &&
		(len(q.OpenedIn) == 0 || slices.Contains(q.OpenedIn, openedIn(f))) && (len(q.ClosedIn) == 0 || closedIn != "" && slices.Contains(q.ClosedIn, closedIn)) &&
		(len(q.Fixes) == 0 || slices.Contains(q.Fixes, f.Fix.Key())) && (len(q.Detections) == 0 || slices.Contains(q.Detections, f.DetectionID)) &&
		(q.TaskID == "" || slices.ContainsFunc(w.desk.tasks, func(x *deskTask) bool {
			return x.ID == q.TaskID && slices.Contains(x.machines, f.machine.ID) && x.has(f)
		}))
}

func hasTag(m *machine, tag string) bool {
	return slices.ContainsFunc(m.Tags, func(t string) bool { return strings.EqualFold(t, tag) })
}

// some returns the findings of a filter in an order.
func (w *World) some(q core.FindingFilter, sort core.FindingSort, order core.Order) ([]core.Finding, error) {
	found, err := w.pick(q, sort, order)
	if err != nil {
		return nil, err
	}
	return w.all(found), nil
}

func (w *World) all(found []*finding) []core.Finding {
	out := make([]core.Finding, len(found))
	for i, f := range found {
		out[i] = w.is(f)
	}
	return out
}

// matching returns the findings of a filter as they were stored.
func (w *World) matching(q core.FindingFilter) ([]*finding, error) {
	for _, s := range q.States {
		if !slices.Contains(core.FindingStates(), s) {
			return nil, core.Invalidf("state", "A finding is open, accepted, a false alarm, resolved or retired.")
		}
	}
	updates, err := w.updates(q)
	if err != nil {
		return nil, err
	}
	var out []*finding
	for _, f := range w.findings {
		if w.match(f, q) && (updates == nil || updates[f.Fix]) {
			out = append(out, f)
		}
	}
	return out, nil
}

// pick is some without the copies: a list of 50,000 is asked for one page.
func (w *World) pick(q core.FindingFilter, sort core.FindingSort, order core.Order) ([]*finding, error) {
	if sort == "" {
		sort, order = core.SortFindingUrgency, core.Descending
	}
	if !slices.Contains(core.FindingSorts(), sort) {
		return nil, core.Invalidf("sort", "Findings cannot be sorted by %q.", core.Visible(string(sort), 40))
	}
	out, err := w.matching(q)
	if err != nil {
		return nil, err
	}
	urgency := map[*finding]int{}
	if sort == core.SortFindingUrgency {
		for _, f := range out {
			urgency[f] = core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed)
		}
	}
	late := func(f *finding) time.Time {
		if f.State != core.FindingOpen || f.DueAt.IsZero() {
			return time.Unix(1<<40, 0)
		}
		return f.DueAt
	}
	compare := func(a, b *finding) int {
		d := 0
		switch sort {
		case core.SortFindingUrgency:
			d = urgency[a] - urgency[b]
		case core.SortFindingPriority:
			d = a.Priority.Rank() - b.Priority.Rank()
		case core.SortFindingDue:
			d = late(a).Compare(late(b))
		case core.SortFindingFirstSeen:
			d = a.FirstSeenAt.Compare(b.FirstSeenAt)
		case core.SortFindingLastSeen:
			d = a.LastSeenAt.Compare(b.LastSeenAt)
		case core.SortFindingClosed:
			d = a.ClosedAt.Compare(b.ClosedAt)
		case core.SortFindingDetection:
			d = cmp.Compare(a.DetectionID, b.DetectionID)
		case core.SortFindingMachine:
			d = fold(a.Machine.Name, b.Machine.Name)
		}
		if d = cmp.Or(d, a.place-b.place); order == core.Descending {
			return -d
		}
		return d
	}
	slices.SortFunc(out, compare)
	return out, nil
}

func (s findings) List(ctx context.Context, p core.Principal, f core.FindingFilter, sort core.FindingSort, order core.Order, pg core.Page) (core.List[core.Finding], error) {
	if err := s.broken(ctx); err != nil {
		return core.List[core.Finding]{}, err
	}
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.Finding]{}, err
	}
	found, err := w.pick(f, sort, order)
	if err != nil {
		return core.List[core.Finding]{}, err
	}
	list, err := page("f"+string(sort), found, pg)
	return core.List[core.Finding]{Items: w.all(list.Items), Next: list.Next}, err
}

// tally adds a finding to the numbers of a group.
func tally(x core.Finding, verdicts map[model.Verdict]int, accepted, alarms *int) {
	switch x.Status {
	case core.FindingAccepted:
		*accepted++
	case core.FindingFalseAlarm:
		*alarms++
	default:
		verdicts[x.Shown()]++
	}
}

func higher(a, b model.Level) model.Level {
	if b.Rank() > a.Rank() || a == "" {
		return b
	}
	return a
}

// grouped gathers findings under keys and orders the groups by urgency and
// size.
func grouped(list []core.Finding, key func(core.Finding) string) [][]core.Finding {
	groups := map[string][]core.Finding{}
	for _, f := range list {
		groups[key(f)] = append(groups[key(f)], f)
	}
	urgency := func(g []core.Finding) int {
		n := 0
		for _, f := range g {
			n = max(n, core.Urgency(f.Shown(), f.Priority, f.KEV, f.Reviewed))
		}
		return n
	}
	return slices.SortedFunc(maps.Values(groups), func(a, b []core.Finding) int {
		return cmp.Or(urgency(b)-urgency(a), len(b)-len(a), cmp.Compare(key(a[0]), key(b[0])))
	})
}

func (s findings) ByDetection(ctx context.Context, p core.Principal, f core.FindingFilter, pg core.Page) (core.List[core.DetectionGroup], error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.some(f, "", core.Ascending)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.DetectionGroup]{}, err
	}
	var out []core.DetectionGroup
	for _, g := range grouped(list, func(f core.Finding) string { return f.DetectionID }) {
		d := core.DetectionGroup{DetectionID: g[0].DetectionID, Title: g[0].Title, Machines: len(g), Verdicts: map[model.Verdict]int{}}
		for _, x := range g {
			d.KEV, d.Reviewed, d.Priority = d.KEV || x.KEV, d.Reviewed || x.Reviewed, higher(d.Priority, x.Priority)
			tally(x, d.Verdicts, &d.Accepted, &d.FalseAlarms)
		}
		if f.FixKey != "" {
			d.Worst = &g[0]
		}
		out = append(out, d)
	}
	return page("detections", out, pg)
}

func (s findings) First(ctx context.Context, p core.Principal, f core.FindingFilter, by core.FindingGroup, ids []string, each int) (map[string][]core.Finding, error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.some(f, core.SortFindingUrgency, core.Descending)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return nil, err
	}
	out := map[string][]core.Finding{}
	for _, x := range list {
		id := x.DetectionID
		if by == core.GroupMachine {
			id = x.Machine.ID
		}
		if slices.Contains(ids, id) && len(out[id]) < each {
			out[id] = append(out[id], x)
		}
	}
	return out, nil
}

func (s findings) ByMachine(ctx context.Context, p core.Principal, f core.FindingFilter, pg core.Page) (core.List[core.MachineGroup], error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.some(f, "", core.Ascending)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.MachineGroup]{}, err
	}
	var out []core.MachineGroup
	for _, g := range grouped(list, func(f core.Finding) string { return f.Machine.ID }) {
		m := w.machineAt[g[0].Machine.ID]
		d := core.MachineGroup{Machine: m.Ref(), OS: m.OS, CheckedAt: m.LastGoodScanAt, UncheckedSince: g[0].UncheckedSince, Findings: len(g), Verdicts: map[model.Verdict]int{}}
		for _, x := range g {
			if d.Priority = higher(d.Priority, x.Priority); x.KEV {
				d.KEV++
			}
			tally(x, d.Verdicts, &d.Accepted, &d.FalseAlarms)
			if f.FixKey != "" && !x.DueAt.IsZero() && (d.DueAt.IsZero() || x.DueAt.Before(d.DueAt)) {
				d.DueAt = x.DueAt
			}
		}
		if f.FixKey != "" {
			d.Worst = &g[0]
		}
		out = append(out, d)
	}
	return page("machines", out, pg)
}

// fixes groups findings by the update that ends them.
func (w *World) fixes(f core.FindingFilter) ([]core.FixGroup, error) {
	if len(f.States) == 0 {
		f.States = []core.FindingState{core.FindingOpen}
	}
	list, err := w.some(f, "", core.Ascending)
	if err != nil {
		return nil, err
	}
	var out []core.FixGroup
	for _, g := range grouped(list, func(f core.Finding) string { return core.StoredFix(f.Fix) }) {
		x := core.FixGroup{Key: g[0].Fix.Key(), Fix: g[0].Fix, Findings: len(g)}
		var versions, owners []string
		machines, detections := map[string]bool{}, map[string]bool{}
		for _, f := range g {
			detections[f.DetectionID] = true
			if !machines[f.Machine.ID] {
				machines[f.Machine.ID] = true
				owners = append(owners, w.machineAt[f.Machine.ID].Owner)
			}
			if f.FixedVersion != "" && !slices.Contains(versions, f.FixedVersion) {
				versions = append(versions, f.FixedVersion)
			}
			switch f.Shown() {
			case model.VerdictExposed:
				x.Exposed++
			case core.ExposedByVersion:
				x.ByVersion++
			}
			x.KEV, x.Priority = x.KEV || f.KEV, higher(x.Priority, f.Priority)
			if x.Attacks == "" || f.Attacks.Answer.Weight() > x.Attacks.Weight() {
				x.Attacks = f.Attacks.Answer
			}
			if !f.DueAt.IsZero() && (x.DueAt.IsZero() || f.DueAt.Before(x.DueAt)) {
				x.DueAt = f.DueAt
			}
		}
		x.Machines, x.Detections, x.Owners = len(machines), len(detections), core.CountOwners(owners)
		if len(f.Owners) == 1 && !f.NoOwner || f.NoOwner && len(f.Owners) == 0 {
			for id := range machines {
				x.Names = append(x.Names, w.machineAt[id].Ref())
			}
			slices.SortFunc(x.Names, func(a, b core.MachineRef) int { return fold(a.Name, b.Name) })
			x.Names = x.Names[:min(len(x.Names), core.MaxFixNames)]
		}
		if x.Kind == core.FixUpdate {
			slices.Sort(versions)
			highest, ok := core.Highest(x.Ecosystem, versions, vercmp.OfUpdates)
			if x.FixedVersion = highest; !ok {
				x.Versions = versions
			}
			restart := core.RestartOf(x.Fix, w.programsOf(x.Fix, nil))
			x.Restart = &restart
		}
		out = append(out, x)
	}
	slices.SortStableFunc(out, func(a, b core.FixGroup) int {
		return cmp.Or(btoi(b.KEV)-btoi(a.KEV), b.Exposed-a.Exposed, b.Findings-a.Findings, cmp.Compare(core.FixSystem(a.Fix), core.FixSystem(b.Fix)))
	})
	return out, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s findings) Fixes(ctx context.Context, p core.Principal, f core.FindingFilter, pg core.Page) (core.List[core.FixGroup], error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.fixes(f)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.FixGroup]{}, err
	}
	return page("fixes", list, pg)
}

func (s findings) Fix(ctx context.Context, p core.Principal, key string) (core.FixGroup, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.FixGroup{}, err
	}
	list, err := w.fixes(core.FindingFilter{FixKey: key})
	if err != nil {
		return core.FixGroup{}, err
	}
	if len(list) == 0 {
		return core.FixGroup{}, core.NotFoundf("No open finding ends with this update. It may be installed everywhere.")
	}
	waiting, err := w.some(core.FindingFilter{FixKey: key, States: []core.FindingState{core.FindingOpen}}, "", core.Ascending)
	for _, f := range waiting {
		for _, name := range w.installed(w.findingAt[f.ID]) {
			if !slices.Contains(list[0].Installed, name) {
				list[0].Installed = append(list[0].Installed, name)
			}
		}
	}
	slices.Sort(list[0].Installed)
	return list[0], err
}

func (w *World) count(f core.FindingFilter) ([]core.FindingCount, error) {
	list, err := w.some(f, "", core.Ascending)
	n := map[core.FindingCount]int{}
	for _, x := range list {
		n[core.FindingCount{Status: x.Status, Verdict: x.Shown(), Priority: x.Priority, KEV: x.KEV, Reviewed: x.Reviewed}]++
	}
	out := []core.FindingCount{}
	for c, k := range n {
		c.N = k
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b core.FindingCount) int {
		return cmp.Or(cmp.Compare(a.Status, b.Status), core.Urgency(b.Verdict, b.Priority, b.KEV, b.Reviewed)-core.Urgency(a.Verdict, a.Priority, a.KEV, a.Reviewed), btoi(a.Reviewed)-btoi(b.Reviewed))
	})
	return out, err
}

func (s findings) Count(ctx context.Context, p core.Principal, f core.FindingFilter) ([]core.FindingCount, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	return w.count(f)
}

func (w *World) total(f core.FindingFilter) (core.FindingTotal, error) {
	list, err := w.matching(f)
	return core.FindingTotal{N: min(len(list), core.MaxTotal), More: len(list) > core.MaxTotal}, err
}

func (s findings) Total(ctx context.Context, p core.Principal, f core.FindingFilter) (core.FindingTotal, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.FindingTotal{}, err
	}
	return w.total(f)
}

func (w *World) finding(id string) (*finding, error) {
	f := w.findingAt[id]
	if f == nil || f.State == core.FindingRemoved {
		return nil, core.NotFoundf("There is no such finding, or no longer.")
	}
	return f, nil
}

func (s findings) Get(ctx context.Context, p core.Principal, id string) (core.FindingDetail, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.FindingDetail{}, err
	}
	f, err := w.finding(id)
	if err != nil {
		return core.FindingDetail{}, err
	}
	out := core.FindingDetail{Finding: w.is(f), Result: f.result, Detection: w.det(f.DetectionID), Automatic: w.automatic(f.DetectionID)}
	out.Conditions = core.Taken(w.conditionsOf(f.machine), f.Applies)
	out.Tried = core.Grounds{At: f.machine.LastGoodScanAt, Tried: w.triedOn(f.machine)}.TriedFor(f.DetectionID)
	for _, x := range w.exceptions {
		if x.ID == f.ExceptionID && x.InForce(w.now()) {
			out.Exception = &x.Exception
		}
	}
	out.Installed = w.installed(f)
	out.LastScan = w.scanOf(out.Finding.LastScanID)
	out.Running = w.running(f.machine)
	return out, nil
}

// scanOf says who started a scan, nil for one that the sample does not have.
func (w *World) scanOf(id string) *core.ScanOrigin {
	for _, x := range w.scans {
		if x.ID != id || id == "" {
			continue
		}
		of := &core.ScanOrigin{Trigger: x.Trigger, By: x.RequestedBy}
		for _, y := range w.schedules {
			if y.ID == x.ScheduleID {
				of.Schedule = y.Name
			}
		}
		return of
	}
	return nil
}

func (s findings) Neighbours(ctx context.Context, p core.Principal, id string, f core.FindingFilter, sort core.FindingSort, order core.Order) (core.Neighbours, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.Neighbours{}, err
	}
	list, err := w.pick(f, sort, order)
	if err != nil {
		return core.Neighbours{}, err
	}
	out := core.Neighbours{Total: core.FindingTotal{N: len(list)}}
	if i := slices.IndexFunc(list, func(x *finding) bool { return x.ID == id }); i >= 0 {
		out.Position = i + 1
		if i > 0 {
			out.Previous = list[i-1].ID
		}
		if i < len(list)-1 {
			out.Next = list[i+1].ID
		}
	}
	return out, nil
}

func (s findings) History(ctx context.Context, p core.Principal, id string, pg core.Page) (core.List[core.FindingEvent], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.FindingEvent]{}, err
	}
	f, err := w.finding(id)
	if err != nil {
		return core.List[core.FindingEvent]{}, err
	}
	events := slices.Clone(f.events)
	slices.Reverse(events)
	for i := range events {
		events[i].ScanOf = w.scanOf(events[i].ScanID)
	}
	return page("events", events, pg)
}

func (s findings) Owners(ctx context.Context, p core.Principal) ([]string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, m := range w.machines {
		names[m.Owner] = true
	}
	for _, f := range w.findings {
		names[f.Work.Owner] = true
	}
	delete(names, "")
	return slices.SortedFunc(maps.Keys(names), fold), nil
}

func (s findings) UpdateSystems(ctx context.Context, p core.Principal) ([]core.Fix, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return nil, err
	}
	out := []core.Fix{}
	for _, f := range w.findings {
		x := core.Fix{Ecosystem: f.Fix.Ecosystem, Distro: f.Fix.Distro, Release: f.Fix.Release}
		if f.State == core.FindingOpen && f.Fix.Kind == core.FixUpdate && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b core.Fix) int { return strings.Compare(a.Platform(), b.Platform()) })
	return out, nil
}

// selected returns the findings of a selection, the most urgent first.
func (w *World) selected(sel core.FindingSelection) ([]*finding, error) {
	if err := sel.Check(); err != nil {
		return nil, err
	}
	f := core.FindingFilter{}
	if sel.Filter != nil {
		f = *sel.Filter
	}
	list, err := w.some(f, "", core.Ascending)
	var out []*finding
	for _, x := range list {
		if sel.Filter != nil || slices.Contains(sel.IDs, x.ID) {
			out = append(out, w.findingAt[x.ID])
		}
	}
	return out, err
}

func (s findings) Preview(ctx context.Context, p core.Principal, sel core.FindingSelection) (core.SelectionPreview, error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.selected(sel)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.SelectionPreview{}, err
	}
	out := core.SelectionPreview{Findings: len(list)}
	machines, detections := map[string]bool{}, map[string]bool{}
	for _, f := range list {
		x := w.is(f)
		machines[x.Machine.ID], detections[x.DetectionID] = true, true
		out.Open += btoi(x.State == core.FindingOpen)
		out.Accepted += btoi(x.Accepted(w.now()))
		out.KEV += btoi(x.KEV)
		out.Overdue += btoi(x.Overdue(w.now()))
		out.Owned += btoi(x.Owner != "")
	}
	out.Machines, out.Detections = len(machines), len(detections)
	return out, nil
}

func (s findings) Selected(ctx context.Context, p core.Principal, sel core.FindingSelection, pg core.Page) (core.List[core.Finding], error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.selected(sel)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return core.List[core.Finding]{}, err
	}
	out := make([]core.Finding, len(list))
	for i, f := range list {
		out[i] = w.is(f)
	}
	return page("selected", out, pg)
}

func (s findings) Change(ctx context.Context, p core.Principal, sel core.FindingSelection, change core.WorkChange) (int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return 0, err
	}
	if err := change.Check(); err != nil {
		return 0, err
	}
	list, err := w.selected(sel)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range list {
		if f.State != core.FindingOpen {
			continue
		}
		before, due, snap := f.Work, f.DueAt, f.snapshot(w.now())
		if !change.Apply(&f.Finding, f.machine.Machine, w.policy(), w.now()) && f.DueAt.Equal(due) {
			continue
		}
		after := f.Work
		f.event(core.FindingEvent{At: w.now(), Kind: core.EventWork, Cause: core.CausePerson, By: p.Actor(), WorkBefore: &before, WorkAfter: &after}, snap)
		n++
	}
	w.record(p, "finding.change", "finding", "", "", map[string]string{"findings": itoa(n)})
	return n, nil
}

func (s findings) CheckAgain(ctx context.Context, p core.Principal, sel core.FindingSelection) (core.Scan, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Scan{}, err
	}
	if err := w.halted(); err != nil {
		return core.Scan{}, err
	}
	list, err := w.selected(sel)
	if err != nil {
		return core.Scan{}, err
	}
	var ms []*machine
	for _, f := range list {
		if !slices.Contains(ms, f.machine) {
			ms = append(ms, f.machine)
		}
	}
	if len(ms) == 0 {
		return core.Scan{}, core.Conflictf("None of these findings is on a machine that can be scanned.")
	}
	return w.startScan(p, core.KindScan, core.TriggerManual, "", false, ms), nil
}

func (s findings) Export(ctx context.Context, p core.Principal, f core.FindingFilter, opts core.ExportOptions, out io.Writer) (int, error) {
	w, done := s.open(ctx)
	defer done()
	list, err := w.some(f, "", core.Ascending)
	if err = cmp.Or(p.Require(core.RoleViewer), err); err != nil {
		return 0, err
	}
	w.record(p, core.ActionFindingExport, "finding", "", "", map[string]string{"rows": itoa(len(list)), "format": string(opts.Format)})
	if opts.Begin != nil {
		opts.Begin(len(list))
	}
	names := []string{"detection", "title", "machine", "state", "verdict", "priority", "known_exploited", "installed", "fixed_in", "owner", "due", "first_seen", "closed", "version_now"}
	row := func(x core.Finding) []any {
		return []any{x.DetectionID, x.Title, x.Machine.Name, string(x.Status), string(x.Shown()), string(x.Priority), x.KEV, x.InstalledVersion, x.FixedVersion, x.Owner, x.DueAt, x.FirstSeenAt, x.ClosedAt, x.ClosedVersion}
	}
	var t core.TableWriter
	switch opts.Format {
	case core.ExportJSON:
		return len(list), json.NewEncoder(out).Encode(list)
	case core.ExportXLSX:
		book := core.NewWorkbook(out)
		if t, err = book.Sheet("Findings", names); err != nil {
			return 0, err
		}
		defer book.Close()
	default:
		if t, err = core.NewCSV(out, names); err != nil {
			return 0, err
		}
	}
	for _, x := range list {
		if err := t.Row(row(x)...); err != nil {
			return 0, err
		}
	}
	return len(list), t.Close()
}
