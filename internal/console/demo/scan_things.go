package demo

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// thingsOn is what each machine has to fix now, counted by the service.
func (w *World) thingsOn(ms ...*machine) map[string]core.MachineVulns {
	return w.thingsAt(w.now(), ms...)
}

// thingsAt is the same for a moment of the past: what was fixed or accepted later was open then.
func (w *World) thingsAt(when time.Time, ms ...*machine) map[string]core.MachineVulns {
	open := func(f *finding) bool {
		if f.FirstSeenAt.After(when) || f.State != core.FindingOpen && !f.ClosedAt.After(when) {
			return false
		}
		return !f.Accepted(w.now()) || !slices.ContainsFunc(f.events, func(e core.FindingEvent) bool { return e.Kind == core.EventAccepted && !e.At.After(when) })
	}
	out := map[string]core.MachineVulns{}
	type worst struct {
		counting, any  int
		attacked, work bool
	}
	type place struct {
		id    string
		thing core.Fix
	}
	at := map[place]*worst{}
	for _, f := range w.findings {
		if !open(f) || len(ms) > 0 && !slices.Contains(ms, f.machine) {
			continue
		}
		p := place{f.Machine.ID, f.Fix.Thing()}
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
	for p, x := range at {
		m := out[p.id]
		if x.counting < 0 {
			x.counting = x.any
		}
		if x.work {
			m.Severities.Put(levelOf(x.counting), 1)
			m.Attacked += btoi(x.attacked)
		} else {
			m.Waiting++
		}
		out[p.id] = m
	}
	return out
}

func levelOf(rank int) model.Level {
	for _, l := range model.Levels() {
		if l.Rank() == rank {
			return l
		}
	}
	return model.LevelUnknown
}

// changedBy are the things to fix that scans have found on machines without them, and closed:
// what the engine writes down for a real scan, here from the history of the findings.
func (w *World) changedBy() map[string][]core.ScanThing {
	type place struct {
		m     *machine
		thing core.Fix
	}
	of := map[place][]*finding{}
	for _, f := range w.findings {
		p := place{f.machine, f.Fix.Thing()}
		of[p] = append(of[p], f)
	}
	open := func(f *finding, t time.Time) bool { // right before a moment
		return f.FirstSeenAt.Before(t) && (f.State == core.FindingOpen || !f.ClosedAt.Before(t))
	}
	out := map[string][]core.ScanThing{}
	for p, list := range of {
		seen := map[string]bool{}
		for _, f := range list {
			for _, e := range f.events {
				gone := e.Kind == core.EventResolved
				if e.ScanID == "" || seen[e.ScanID] || !gone && e.Kind != core.EventOpened && e.Kind != core.EventReopened {
					continue
				}
				if !gone && slices.ContainsFunc(list, func(g *finding) bool { return g != f && open(g, e.At) }) || gone && slices.ContainsFunc(list, func(g *finding) bool {
					return open(g, e.At.Add(time.Second)) && (f.Fix.Kind.Waits() || !g.Fix.Kind.Waits())
				}) {
					continue
				}
				seen[e.ScanID] = true
				x := core.ScanThing{Machine: p.m.Ref(), Fix: f.Fix, Gone: gone, Cause: e.Cause}
				var names core.FixVersions
				read := map[int]bool{} // the ratings that not only an unread check gives
				worst := -1            // what does not apply here counts only when nothing does, as in the list
				for _, g := range list {
					if gone && !open(g, e.At) || !gone && !open(g, e.At.Add(time.Second)) {
						continue // not what this scan has found or closed
					}
					rank := g.Severity.Rank() + 10*btoi(g.Answer().Counts())
					names.Add(g.FixedVersion, g.Unread, 1)
					read[rank] = read[rank] || !g.Unread
					if rank > worst {
						worst = rank
						kind := x.Fix.Kind
						x.DetectionID, x.Title, x.Severity, x.Fix, x.Version = g.DetectionID, g.Title, g.Severity, g.Fix, g.FixedVersion
						if x.Fix.Kind.Waits() && !kind.Waits() {
							x.Fix.Kind = kind
						}
					} else if x.Fix.Kind.Waits() {
						x.Fix.Kind = g.Fix.Kind
					}
					if x.Attacked = x.Attacked || g.KEV; gone {
						x.Version = cmp.Or(g.ClosedVersion, e.After.InstalledVersion)
					}
				}
				if x.UnreadRating = !read[worst]; !gone {
					r := names.Reach(x.Fix.Ecosystem, vercmp.OfUpdates)
					x.Version, x.Unread = r.Version, r.Unread
				}
				out[e.ScanID] = append(out[e.ScanID], x)
			}
		}
	}
	for _, list := range out {
		slices.SortFunc(list, func(a, b core.ScanThing) int {
			return cmp.Or(fold(a.Machine.Name, b.Machine.Name), strings.Compare(a.Fix.Key(), b.Fix.Key()))
		})
	}
	return out
}

// countThings fills in the numbers of scans, and of their machines. Older ones were made by a
// version that did not count.
func (w *World) countThings(list ...*scan) {
	w.changed = w.changedBy()
	for _, x := range list {
		if x.Kind != core.KindScan || x.CreatedAt.Before(measuredSince) {
			continue
		}
		on := w.thingsAt(x.FinishedAt)
		// The history names a scan for what it knows of a machine, also where that scan did not
		// read it.
		read := map[string]bool{}
		for _, t := range x.targets {
			read[t.Machine.ID] = t.State == core.TargetCompleted
		}
		w.changed[x.ID] = slices.DeleteFunc(w.changed[x.ID], func(c core.ScanThing) bool { return !read[c.Machine.ID] })
		type key struct {
			thing       core.Fix
			gone, ruled bool
		}
		things, by := map[key]bool{}, map[string][]core.ScanThing{}
		for _, c := range w.changed[x.ID] {
			if by[c.Machine.ID] = append(by[c.Machine.ID], c); !c.Fix.Kind.Waits() {
				things[key{c.Fix.Thing(), c.Gone, c.RuledOut()}] = true
			}
		}
		x.Things = &core.ScanCount{}
		for k := range things {
			switch {
			case k.ruled:
				x.Things.RuledOut++
			case k.gone:
				x.Things.Fixed++
			default:
				x.Things.New++
			}
		}
		for i := range x.targets {
			t := &x.targets[i]
			if t.State != core.TargetCompleted {
				continue
			}
			t.Things = &core.TargetThings{MachineVulns: on[t.Machine.ID], ScanCount: core.CountThings(by[t.Machine.ID])}
		}
	}
}

func (t *deskTx) ScanThings(ctx context.Context, scanID string) ([]core.ScanThingGroup, error) {
	w, done := t.open(ctx)
	defer done()
	return core.GroupScanThings(w.changed[scanID]), nil
}

func (s scans) CancelMachine(ctx context.Context, p core.Principal, id string, position int) error {
	w, done := s.open(ctx)
	defer done()
	x, err := w.scan(id)
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	w.goOn()
	switch {
	case x.State.Ended():
		return core.Conflictf("This scan has ended already.")
	case position < 0 || position >= len(x.targets):
		return core.NotFoundf("This scan has no such machine.")
	case x.targets[position].State.Ended():
		return core.Conflictf("The scan is done with this machine already.")
	}
	t := &x.targets[position]
	t.State, t.Phase, t.Error, t.FinishedAt = core.TargetCancelled, core.PhaseNone, "Stopped by "+p.Actor().Public()+".", w.now()
	w.record(p, "scan.cancel", "scan", id, "", map[string]string{"machine": t.Machine.Name})
	return nil
}

func (t *deskTx) CountScanTargets(ctx context.Context, scanID string) (map[core.TargetState]int, error) {
	w, done := t.open(ctx)
	defer done()
	x, err := w.scan(scanID)
	out := map[core.TargetState]int{}
	if err == nil {
		for _, at := range x.targets {
			out[at.State]++
		}
	}
	return out, err
}
