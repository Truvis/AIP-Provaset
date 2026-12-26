package store

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// The size that CONSOLE.md section 14 names: 500 machines, 50,000 open and
// 500,000 closed findings, 10 people while a scan writes.
const (
	manyMachines = 500
	openOnEach   = 100
	closedOnEach = 1000
	historyDays  = 400
	people       = 10
)

// size is a database of a certain size.
type size struct{ machines, open, closed, days int }

var fullSize = size{manyMachines, openOnEach, closedOnEach, historyDays}

// The shape is that of a real inventory: four releases, 200 source packages,
// some detections on nearly every machine, few findings exposed, one in
// twenty known to be exploited, and most findings closed long ago.
var releases = []core.Fix{
	{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12"},
	{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "22.04"},
	{Kind: core.FixUpdate, Ecosystem: model.EcosystemRPM, Distro: "rhel", Release: "9"},
	{Kind: core.FixUpdate, Ecosystem: model.EcosystemAPK, Distro: "alpine", Release: "3.20"},
}

func detectionID(n int) string { return fmt.Sprintf("CVE-%d-%d", 2019+n%8, 10000+n) }

// madeFinding is detection n on a machine, as a scan would report it.
func madeFinding(machine, n int) *model.Finding {
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictPotential, model.VerdictAffectedExposureUnknown, model.VerdictAffectedExposureUnknown,
		model.VerdictAffectedNotExposed, model.VerdictAffectedNotExposed, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	levels := []model.Level{model.LevelCritical, model.LevelHigh, model.LevelHigh, model.LevelMedium, model.LevelMedium, model.LevelLow, model.LevelUnknown}
	release := releases[machine%len(releases)]
	pkg := fmt.Sprintf("package-%03d", n%200)
	f := &model.Finding{ID: detectionID(n), Title: fmt.Sprintf("Flaw %d in the handling of requests by %s", n, pkg), Verdict: verdicts[(n*7+machine)%len(verdicts)], Basis: model.BasisConditionMet,
		Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: levels[n%len(levels)]}, Priority: levels[n%len(levels)], Tier: model.TierT2, KEV: n%20 == 0, Reviewed: n%3 != 0,
		Package: pkg + "-common", InstalledVersion: "1.2.3-1", FixedVersion: fmt.Sprintf("1.%d.%d-1", 3+n%9, n%7),
		Evidence: []model.FactValue{{Path: "os.id", Value: release.Distro}, {Path: "pkg." + pkg + "-common.version", Value: "1.2.3-1"}},
		MatchedRow: &model.Row{ID: release.Distro + "-" + release.Release, Ecosystem: release.Ecosystem, Distro: release.Distro, Release: release.Release, Package: pkg, PackageKind: model.PackageSource,
			Status: model.StatusFixed, Source: model.RowSource{Name: "tracker", URL: "https://example.com/tracker/" + detectionID(n), Licence: "unstated"}},
		References: []model.Reference{{URL: "https://example.com/" + detectionID(n), Kind: model.RefAdvisory}}}
	f.MatchedRow.Fixed = f.FixedVersion
	if n%25 == 0 {
		f.FixedVersion, f.MatchedRow.Fixed, f.MatchedRow.Status = "", "", model.StatusUnfixed
	}
	return f
}

// originOf makes three of four findings come from version data.
func originOf(n int) core.Origin {
	if n%4 == 0 {
		return core.OriginDetection
	}
	return core.OriginFeed
}

// detectionsOf lists the detections with a finding on a machine, the open
// ones first. 4 machines of 5 share most of them.
func detectionsOf(machine int, z size) []int {
	rnd := rand.New(rand.NewPCG(uint64(machine), 2))
	seen := map[int]bool{}
	var out []int
	for len(out) < z.open+z.closed {
		n := rnd.IntN(1500)
		if rnd.IntN(3) == 0 {
			n = rnd.IntN(8000)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// fill makes the database. It goes through SaveFindings, so the history and
// the spans are what the console would have written.
func fill(t testing.TB, s *Store, z size) []core.Machine {
	t.Helper()
	day := 24 * time.Hour
	start := now.Add(-time.Duration(z.days) * day)
	policy := core.TargetPolicy{Rules: core.SuggestedTargets(), ValidFrom: start, SetBy: anna}
	update(t, s, func(tx core.Tx) error { _, _, err := tx.InsertTargetPolicy(ctx, policy); return err })
	var machines []core.Machine
	for i := range z.machines {
		tags := []string{[]string{"prod", "test", "dev"}[i%3], fmt.Sprint("team-", i%10)}
		m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("host-%03d", (i*337)%z.machines), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@host-%03d:22", i),
			Tags: tags, Enabled: true, HostKey: core.HostKeyApproved, LastScanAt: now, LastGoodScanAt: now, OS: "Debian GNU/Linux 12", Owner: fmt.Sprint("owner ", i%7),
			Importance: core.Importances()[i%3], Internet: core.ReachUnknown, CreatedBy: anna, CreatedAt: start}
		machines = append(machines, m)
		rnd := rand.New(rand.NewPCG(uint64(i), 1))
		var changes []core.FindingChange
		for j, n := range detectionsOf(i, z) {
			result := madeFinding(i, n)
			opened := start.Add(time.Duration(rnd.Int64N(int64(z.days)*24)) * time.Hour)
			f := core.Finding{ID: core.NewID(), Machine: m.Ref(), DetectionID: result.ID, Title: result.Title, State: core.FindingOpen, Verdict: result.Verdict, Origin: originOf(n), Basis: result.Basis,
				Severity: result.Severity.Label, Priority: result.Priority, Tier: result.Tier, Reviewed: result.Reviewed, KEV: result.KEV, Package: result.Package,
				InstalledVersion: result.InstalledVersion, FixedVersion: result.FixedVersion, Fix: core.FixOf(result, false), DetectionSHA256: strings.Repeat("a", 64),
				FirstSeenAt: opened, OpenedAt: opened, LastSeenAt: now.Add(-time.Duration(rnd.IntN(24)) * time.Hour), Work: core.Work{State: core.WorkNone}}
			if j >= z.open {
				f.ClosedAt = opened.Add(time.Duration(1+rnd.Int64N(max(1, int64(now.Sub(opened).Hours())))) * time.Hour)
				f.LastSeenAt = f.ClosedAt
				f.State, f.Resolution = core.FindingResolved, core.ResolvedFixedVersion
				if j%50 == 0 {
					f.State, f.Resolution = core.FindingRetired, ""
				}
			} else {
				policy.SetDue(&f, m, opened)
				if j%15 == 0 {
					f.Work.State, f.Work.Owner = core.WorkInProgress, "db team"
				}
			}
			c := history(f)
			c.Result = result
			changes = append(changes, c)
		}
		update(t, s, func(tx core.Tx) error {
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			return tx.SaveFindings(ctx, changes, anna)
		})
	}
	// What is known about attacks. Most flaws have no report, one in eight has
	// public code, and one in fifty was never looked up.
	states := map[string]core.AttackState{}
	for n := range 8000 {
		a := core.AttackState{Answer: core.AttackNoReport, Assessed: n%2 == 0}
		switch {
		case n%20 == 0:
			a = core.AttackState{Answer: core.AttackUsed, Listed: true, Assessed: true, Ransomware: n%100 == 0, Since: "2025-03-01"}
		case n%50 == 1:
			continue
		case n%8 == 3:
			a.Answer = core.AttackCodePublic
		}
		states[detectionID(n)] = a
	}
	update(t, s, func(tx core.Tx) error { return tx.SaveAttackStates(ctx, states) })
	// Risks that were accepted: one detection everywhere, one on a tag, and
	// single findings.
	update(t, s, func(tx core.Tx) error {
		list, err := tx.Findings(ctx, core.FindingFilter{States: []core.FindingState{core.FindingOpen}}, core.SortFindingFirstSeen, core.Ascending, core.Page{Limit: 200})
		if err != nil {
			return err
		}
		for i, f := range list.Items {
			x := core.Exception{ID: core.NewID(), Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, FindingID: f.ID, DetectionID: f.DetectionID, Reason: "behind a firewall",
				CreatedBy: anna, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(30 * day)}
			if i%20 == 0 {
				x.Scope, x.FindingID = core.ScopeAll, ""
			}
			if _, err := tx.InsertException(ctx, x); err != nil && core.AsError(err).Code != core.CodeConflict {
				return err
			}
		}
		return nil
	})
	// One scan of everything a day.
	update(t, s, func(tx core.Tx) error {
		set := core.DetectionSet{}
		for n := range 3000 {
			set[detectionID(n)] = strings.Repeat("a", core.DigestLength)
		}
		name, err := tx.SaveDetectionSet(ctx, set)
		if err != nil {
			return err
		}
		for d := range z.days {
			at := start.Add(time.Duration(d)*day + 2*time.Hour)
			scan := core.Scan{ID: core.NewID(), Trigger: core.TriggerSchedule, RequestedBy: anna, State: core.ScanCompleted, CreatedAt: at, StartedAt: at, FinishedAt: at.Add(time.Hour)}
			var targets []core.ScanTarget
			for i, m := range machines {
				x := core.ScanTarget{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, Access: core.AccessFull, Facts: []string{"os", "pkg", "sshd"}, Evaluated: 3000,
					EvaluatedSet: name, StartedAt: at, FinishedAt: at.Add(time.Duration(i) * time.Second)}
				if (i+d)%37 == 0 {
					x.State, x.Error, x.ErrorKind, x.Access, x.EvaluatedSet = core.TargetFailed, "connection refused", core.ErrorUnreachable, core.AccessNone, ""
				}
				targets = append(targets, x)
			}
			if err := tx.InsertScan(ctx, scan, targets); err != nil {
				return err
			}
			if err := tx.CloseScan(ctx, scan.ID); err != nil {
				return err
			}
		}
		for i := range 20_000 {
			if err := tx.AddAudit(ctx, core.AuditEntry{At: now.Add(time.Duration(i) * time.Second), By: anna, Action: "finding.export", Outcome: core.OutcomeOK}); err != nil {
				return err
			}
		}
		return nil
	})
	if _, err := s.write.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	return machines
}

// rescan is what the engine does with one machine after a scan that found
// little new: two findings are gone, two are new, the rest is as it was.
func rescan(tx core.Tx, scanID string, m core.Machine, index, round int, z size, at time.Time) error {
	current, err := tx.FindingsOfMachine(ctx, m.ID)
	if err != nil {
		return err
	}
	before, err := tx.LastGoodScan(ctx, m.ID)
	if err != nil {
		return err
	}
	res := core.MachineResult{State: core.TargetCompleted}
	fixed := 0
	for id, f := range current {
		var n int
		fmt.Sscanf(id[len(id)-5:], "%d", &n)
		r := madeFinding(index, n)
		r.Verdict = f.Verdict
		if f.State != core.FindingOpen || fixed < 2 {
			if f.State == core.FindingOpen {
				fixed++
			}
			r.Verdict, r.InstalledVersion = model.VerdictNotAffected, "9.9.9-1"
		}
		res.Results = append(res.Results, core.DetectionResult{DetectionID: id, Finding: r, Origin: originOf(n)})
	}
	for i := range 2 {
		r := madeFinding(index, 10_000+round*manyMachines*2+index*2+i)
		res.Results = append(res.Results, core.DetectionResult{DetectionID: r.ID, Finding: r})
	}
	changes := core.ApplyScan(m, current, res, core.ScanStamp{ScanID: scanID, At: at, Previous: before, Compare: vercmp.Compare,
		Content: func(string) (core.ContentEntry, bool) {
			return core.ContentEntry{SHA256: strings.Repeat("a", 64)}, true
		}}, core.NewID)
	if err := tx.SaveFindings(ctx, changes, anna); err != nil {
		return err
	}
	return tx.MarkScanned(ctx, m.ID, core.ScanMark{At: at, ScanID: scanID, OS: "Debian GNU/Linux 12", Access: core.AccessState{Level: core.AccessFull, Facts: []string{"os"}, Since: at}})
}

// query is one question to the store. A page asks one or several.
type query struct {
	name string
	run  func(r core.Reader, page core.Page) (next string, err error)
}

// webPage is a page with all its queries, in one View, as a handler does it.
type webPage struct {
	name    string
	queries []query
}

func findingsQuery(f core.FindingFilter, sort core.FindingSort, order core.Order) query {
	return query{"findings", func(r core.Reader, p core.Page) (string, error) {
		l, err := r.Findings(ctx, f, sort, order, p)
		return l.Next, err
	}}
}

func paging[T any](f func(r core.Reader, p core.Page) (core.List[T], error)) func(core.Reader, core.Page) (string, error) {
	return func(r core.Reader, p core.Page) (string, error) { l, err := f(r, p); return l.Next, err }
}

func plain[T any](f func(r core.Reader) (T, error)) func(core.Reader, core.Page) (string, error) {
	return func(r core.Reader, _ core.Page) (string, error) { _, err := f(r); return "", err }
}

// webPages are the lists of the console with the filters that cost most.
func webPages(machines []core.Machine) []webPage {
	yes := true
	open := []core.FindingState{core.FindingOpen}
	resolved := []core.FindingState{core.FindingResolved}
	m := machines[len(machines)/2]
	quarter := now.Add(-90 * 24 * time.Hour)
	// The list of findings shows the rows, the numbers for the filter bar, and
	// whether there are more than MaxTotal.
	list := func(name string, f core.FindingFilter, sort core.FindingSort, order core.Order) webPage {
		return webPage{"findings " + name, []query{findingsQuery(f, sort, order),
			{"total", plain(func(r core.Reader) (core.FindingTotal, error) { return r.TotalFindings(ctx, f, core.MaxTotal) })}}}
	}
	counts := func(f core.FindingFilter) query {
		return query{"counts", plain(func(r core.Reader) ([]core.FindingCount, error) { return r.CountFindings(ctx, f) })}
	}
	fixes := func(f core.FindingFilter) query {
		return query{"fixes", paging(func(r core.Reader, p core.Page) (core.List[core.FixGroup], error) { return r.FindingsByFix(ctx, f, p) })}
	}
	trend := func(f core.SpanFilter, days int) query {
		return query{"trend", plain(func(r core.Reader) ([]core.TrendPoint, error) {
			return r.Trend(ctx, f, core.DayOf(now.Add(-time.Duration(days)*24*time.Hour)), core.DayOf(now), core.FreshDays)
		})}
	}
	groups := func(f core.FindingFilter) query {
		return query{"rows of the groups", plain(func(r core.Reader) (int, error) {
			page, err := r.FindingsByDetection(ctx, f, core.Page{Limit: 25})
			if err != nil {
				return 0, err
			}
			var ids []string
			for _, g := range page.Items {
				ids = append(ids, g.DetectionID)
			}
			first, err := r.FirstFindings(ctx, f, core.GroupDetection, ids, 10)
			return len(first), err
		})}
	}
	return []webPage{
		{"findings grouped, with rows", []query{groups(core.FindingFilter{States: open}), counts(core.FindingFilter{States: open})}},
		{"findings of an owner grouped, with rows", []query{groups(core.FindingFilter{States: open, Owners: []string{"Platform"}})}},
		{"picture of all machines", []query{{"marks", plain(func(r core.Reader) ([]core.MachineMark, error) { return r.MachineMarks(ctx) })}}},
		{"dashboard", []query{counts(core.FindingFilter{States: []core.FindingState{core.FindingOpen, core.FindingAccepted}}), fixes(core.FindingFilter{}),
			{"overdue", plain(func(r core.Reader) (core.FindingTotal, error) {
				return r.TotalFindings(ctx, core.FindingFilter{Overdue: true}, core.MaxTotal)
			})},
			{"exposed machines", plain(func(r core.Reader) (core.SelectionPreview, error) {
				return r.PreviewSelection(ctx, core.FindingSelection{Filter: &core.FindingFilter{States: open, Verdicts: []model.Verdict{model.VerdictExposed}}})
			})},
			{"health", plain(func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(ctx) })},
			{"access", plain(func(r core.Reader) (core.AccessOverview, error) { return r.AccessOverview(ctx) })}}},
		{"trend of 90 days", []query{trend(core.SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, 89)}},
		{"trend of 90 days, every verdict", []query{trend(core.SpanFilter{}, 89)}},
		{"trend of 90 days, one tag", []query{trend(core.SpanFilter{Scope: core.Scope{Tags: []string{"team-3"}}}, 89)}},
		{"fixes", []query{fixes(core.FindingFilter{}), counts(core.FindingFilter{States: open})}},
		{"fixes, one tag", []query{fixes(core.FindingFilter{Tags: []string{"team-3"}})}},
		{"fix, its findings and machines", []query{findingsQuery(core.FindingFilter{States: open, FixKey: core.Fix{Kind: core.FixUpdate, Ecosystem: "deb", Distro: "debian", Release: "12", Package: "package-007"}.Key()}, core.SortFindingMachine, core.Ascending),
			{"machines", paging(func(r core.Reader, p core.Page) (core.List[core.MachineGroup], error) {
				return r.FindingsByMachine(ctx, core.FindingFilter{States: open, FixKey: core.Fix{Kind: core.FixUpdate, Ecosystem: "deb", Distro: "debian", Release: "12", Package: "package-007"}.Key()}, p)
			})}}},
		{"findings, with the numbers of the filter bar", []query{findingsQuery(core.FindingFilter{States: open}, core.SortFindingUrgency, core.Descending), counts(core.FindingFilter{States: open})}},
		list("open, by priority", core.FindingFilter{States: open}, core.SortFindingPriority, core.Descending),
		list("open, by target date", core.FindingFilter{States: open}, core.SortFindingDue, core.Ascending),
		list("open, by first seen", core.FindingFilter{States: open}, core.SortFindingFirstSeen, core.Descending),
		list("open, by last seen", core.FindingFilter{States: open}, core.SortFindingLastSeen, core.Ascending),
		list("open, by detection", core.FindingFilter{States: open}, core.SortFindingDetection, core.Ascending),
		list("open, by machine", core.FindingFilter{States: open}, core.SortFindingMachine, core.Ascending),
		list("accepted", core.FindingFilter{States: []core.FindingState{core.FindingAccepted}}, core.SortFindingUrgency, core.Descending),
		list("overdue", core.FindingFilter{Overdue: true}, core.SortFindingDue, core.Ascending),
		list("open, one owner, in progress", core.FindingFilter{States: open, Owners: []string{"db team"}, Work: []core.WorkState{core.WorkInProgress}}, core.SortFindingUrgency, core.Descending),
		list("open, exposed, critical, KEV", core.FindingFilter{States: open, Verdicts: []model.Verdict{model.VerdictExposed}, Priorities: []model.Level{model.LevelCritical}, KEV: &yes}, core.SortFindingUrgency, core.Descending),
		list("open, one tag", core.FindingFilter{States: open, Tags: []string{"team-3"}}, core.SortFindingUrgency, core.Descending),
		list("open, text", core.FindingFilter{States: open, Query: "host-12"}, core.SortFindingUrgency, core.Descending),
		list("every state, text that hits nothing", core.FindingFilter{Query: "no such text"}, core.SortFindingUrgency, core.Descending),
		list("every state, by urgency", core.FindingFilter{}, core.SortFindingUrgency, core.Descending),
		list("every state, by machine", core.FindingFilter{}, core.SortFindingMachine, core.Ascending),
		list("resolved, last first", core.FindingFilter{States: resolved}, core.SortFindingClosed, core.Descending),
		list("resolved in 90 days, by priority", core.FindingFilter{States: resolved, ClosedSince: quarter}, core.SortFindingPriority, core.Descending),
		list("resolved, by priority", core.FindingFilter{States: resolved}, core.SortFindingPriority, core.Descending),
		list("resolved, one tag, KEV, critical", core.FindingFilter{States: resolved, Tags: []string{"team-3"}, KEV: &yes, Priorities: []model.Level{model.LevelCritical}}, core.SortFindingClosed, core.Descending),
		list("resolved, text", core.FindingFilter{States: resolved, Query: "package-01"}, core.SortFindingClosed, core.Descending),
		list("every state, one machine", core.FindingFilter{Machines: []string{m.ID}}, core.SortFindingUrgency, core.Descending),
		list("every state, one detection", core.FindingFilter{DetectionID: detectionID(7)}, core.SortFindingUrgency, core.Descending),
		{"findings grouped by detection", []query{{"groups", paging(func(r core.Reader, p core.Page) (core.List[core.DetectionGroup], error) {
			return r.FindingsByDetection(ctx, core.FindingFilter{States: open}, p)
		})}}},
		{"findings grouped by machine", []query{{"groups", paging(func(r core.Reader, p core.Page) (core.List[core.MachineGroup], error) {
			return r.FindingsByMachine(ctx, core.FindingFilter{States: open}, p)
		})}}},
		{"resolved findings grouped by detection", []query{{"groups", paging(func(r core.Reader, p core.Page) (core.List[core.DetectionGroup], error) {
			return r.FindingsByDetection(ctx, core.FindingFilter{States: resolved}, p)
		})}}},
		{"resolved findings of one tag grouped by detection", []query{{"groups", paging(func(r core.Reader, p core.Page) (core.List[core.DetectionGroup], error) {
			return r.FindingsByDetection(ctx, core.FindingFilter{States: resolved, Tags: []string{"team-3"}}, p)
		})}}},
		{"findings of every state grouped by machine", []query{{"groups", paging(func(r core.Reader, p core.Page) (core.List[core.MachineGroup], error) {
			return r.FindingsByMachine(ctx, core.FindingFilter{}, p)
		})}}},
		{"numbers of every state", []query{counts(core.FindingFilter{})}},
		{"numbers of every state, one tag", []query{counts(core.FindingFilter{Tags: []string{"team-3"}})}},
		{"changes of 30 days", []query{{"changes", paging(func(r core.Reader, p core.Page) (core.List[core.FindingChangeRow], error) {
			return r.FindingChanges(ctx, core.ChangeFilter{From: now.Add(-30 * 24 * time.Hour), To: now}, p)
		})}}},
		{"closed episodes of 30 days", []query{{"episodes", paging(func(r core.Reader, p core.Page) (core.List[core.Episode], error) {
			return r.Episodes(ctx, core.EpisodeFilter{EndedFrom: now.Add(-30 * 24 * time.Hour), EndedTo: now}, p)
		})}}},
		{"exceptions", []query{{"exceptions", paging(func(r core.Reader, p core.Page) (core.List[core.Exception], error) {
			return r.Exceptions(ctx, core.ExceptionFilter{InForce: &yes}, p)
		})}}},
		{"machines", []query{{"machines", paging(func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, p)
		})}, {"tags", plain(func(r core.Reader) ([]core.TagCount, error) { return r.MachineTags(ctx) })}}},
		{"machines, tag and text", []query{{"machines", paging(func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
			return r.Machines(ctx, core.MachineFilter{Tag: "prod", Query: "host"}, core.SortMachineLastScan, core.Descending, p)
		})}}},
		{"access", []query{{"access", plain(func(r core.Reader) (core.AccessOverview, error) { return r.AccessOverview(ctx) })}}},
		{"scans", []query{{"scans", paging(func(r core.Reader, p core.Page) (core.List[core.Scan], error) {
			return r.Scans(ctx, core.ScanFilter{}, p)
		})}}},
		{"a scan, its progress and what it changed", []query{{"changes", func(r core.Reader, p core.Page) (string, error) {
			last, err := r.Scans(ctx, core.ScanFilter{}, core.Page{Limit: 1})
			if err != nil || len(last.Items) == 0 {
				return "", err
			}
			if _, err := r.ScanMarks(ctx, last.Items[0].ID); err != nil {
				return "", err
			}
			c, err := r.ScanChanges(ctx, last.Items[0].ID, nil, p)
			return c.List.Next, err
		}}}},
		{"detections, with their findings", []query{{"open", plain(func(r core.Reader) (map[string]int, error) {
			var ids []string
			for i := range 3000 {
				ids = append(ids, detectionID(i))
			}
			return r.OpenByDetection(ctx, ids)
		})}}},
		{"scans of one machine", []query{{"scans", paging(func(r core.Reader, p core.Page) (core.List[core.Scan], error) {
			return r.Scans(ctx, core.ScanFilter{MachineID: m.ID}, p)
		})}}},
		{"search box, a CVE", []query{{"search", plain(func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "CVE-2024-00") })}}},
		{"search box, a package", []query{{"search", plain(func(r core.Reader) (core.SearchResult, error) { return r.Search(ctx, "package-0") })}}},
		{"owners, for the filter", []query{{"owners", plain(func(r core.Reader) ([]string, error) { return r.Owners(ctx) })}}},
		{"audit log", []query{{"audit", paging(func(r core.Reader, p core.Page) (core.List[core.AuditEntry], error) {
			return r.AuditEntries(ctx, core.AuditFilter{Action: "finding."}, p)
		})}}},
	}
}

// timingEnv turns the speed test on. Its value is 1, or the path of a file in
// which the filled database is kept for the next run.
//
//	PROVASET_TIMING=1 go test ./internal/console/store -run TestPageTimes -v
const timingEnv = "PROVASET_TIMING"

// bar is the time a whole list page may take at the 95th percentile.
const bar = 300 * time.Millisecond

// TestFillForPages only fills a file, for TestTimesOfThePages of
// internal/console on a machine with little room: the 500 machines and 50,000
// open findings, but 30,000 closed ones, which make 200 MB instead of 1.4 GB.
//
//	PROVASET_FILL=/path/to/pages.db go test ./internal/console/store -run TestFillForPages -timeout 30m
func TestFillForPages(t *testing.T) {
	path := os.Getenv("PROVASET_FILL")
	if path == "" {
		t.Skip("set PROVASET_FILL to the file that should be made")
	}
	s := openAt(t, path, &clock{now})
	fill(t, s, size{manyMachines, openOnEach, 60, 120})
	// What fill writes has no scan behind it, and the time line would take it for
	// the work of people. The history cannot be changed, so its guard goes away
	// for a moment.
	var guard, name string
	if err := s.write.QueryRow("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'finding_events' AND sql LIKE '%BEFORE UPDATE%'").Scan(&name, &guard); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"DROP TRIGGER " + name,
		"CREATE TEMP TABLE days AS SELECT seq, finished_at AS ended FROM scans", "CREATE INDEX temp.days_ended ON days(ended)",
		"UPDATE finding_events SET scan = (SELECT seq FROM days WHERE ended <= finding_events.at ORDER BY ended DESC LIMIT 1) WHERE kind IN ('opened', 'resolved', 'retired')",
		"UPDATE finding_spans SET start_scan = (SELECT seq FROM days WHERE ended <= finding_spans.start_at ORDER BY ended DESC LIMIT 1)",
		guard, "PRAGMA wal_checkpoint(TRUNCATE)",
	} {
		if _, err := s.write.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
}

// TestPageTimes is the speed test of CONSOLE.md section 14. It is off by
// default: it takes minutes, and another program on the same cores or the
// race detector can make it fail.
func TestPageTimes(t *testing.T) {
	keep := os.Getenv(timingEnv)
	if keep == "" {
		t.Skipf("set %s=1 to fill a database with %d findings and time every page", timingEnv, manyMachines*(openOnEach+closedOnEach))
	}
	path := filepath.Join(t.TempDir(), "console.db")
	if keep != "1" {
		path = keep
	}
	_, err := os.Stat(path)
	fresh := err != nil
	s := openAt(t, path, &clock{now})
	if fresh {
		start := time.Now()
		fill(t, s, fullSize)
		t.Logf("filled in %s", time.Since(start).Round(time.Second))
	}
	fi, _ := os.Stat(path)
	machines := pages(t, s, 200, func(r core.Reader, p core.Page) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, core.SortMachineCreated, core.Ascending, p)
	})
	for _, c := range []struct {
		state core.FindingState
		least int
	}{{core.FindingOpen, manyMachines * openOnEach * 9 / 10}, {core.FindingResolved, manyMachines * closedOnEach * 9 / 10}} {
		n := get(t, s, func(r core.Reader) (core.FindingTotal, error) {
			return r.TotalFindings(ctx, core.FindingFilter{States: []core.FindingState{c.state}}, 1<<30)
		})
		t.Logf("%s: %d", c.state, n.N)
		if n.N < c.least {
			t.Fatalf("only %d findings are %s", n.N, c.state)
		}
	}
	t.Logf("database of %d MB, load of the machine %s", fi.Size()>>20, loadAverage())
	list := webPages(machines)

	const rounds = 20
	used := cores()
	alone := measure(t, s, list, 1, rounds, 0, nil)
	_, seconds := used()
	t.Logf("one page after the other: %.0f ms of processor time for a page on average", seconds*1000/float64(rounds*len(list)))
	t.Logf("%-52s %10s %10s", "alone, in ms", "50%", "95%")
	for i, p := range list {
		t.Logf("%-52s %10.1f %10.1f", p.name, at50(alone[i]), at95(alone[i]))
	}
	// Ten people, once without a pause and once with a second to look at each
	// page, while a scan writes one machine after the other.
	round := 0
	for _, pause := range []time.Duration{0, time.Second} {
		var writes []time.Duration
		used := cores()
		busy := measure(t, s, list, people, 40, pause, func(stop <-chan struct{}) {
			scan := addScan(t, s, now, machines...)
			for ; ; round++ {
				for i, m := range machines { // in the order in which fill made them, or close to it
					select {
					case <-stop:
						return
					default:
					}
					begin := time.Now()
					if err := s.Update(ctx, func(tx core.Tx) error {
						return rescan(tx, scan.ID, m, i, round, fullSize, now.Add(time.Duration(round)*time.Hour))
					}); err != nil {
						t.Errorf("the scan could not write: %v", err)
						return
					}
					writes = append(writes, time.Since(begin))
				}
			}
		})
		others, _ := used()
		slices.Sort(writes)
		t.Logf("%d people with a pause of %s; the scan wrote %d machines, each in %.0f ms (50%%) and %.0f ms (95%%); other programs used %.1f of %d cores",
			people, pause, len(writes), at50(writes), at95(writes), others, runtime.NumCPU())
		t.Logf("%-52s %10s %10s", "in ms", "50%", "95%")
		for i, p := range list {
			t.Logf("%-52s %10.1f %10.1f", p.name, at50(busy[i]), at95(busy[i]))
			if at95(busy[i]) > float64(bar.Milliseconds()) {
				t.Errorf("%s takes longer than %s", p.name, bar)
			}
		}
	}
	checkNumbers(t, s)
}

func loadAverage() string {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "not known"
	}
	return strings.Join(strings.Fields(string(data))[:3], " ")
}

// cores starts to measure. The function that it returns gives the number of
// cores that other programs kept busy since then, and the processor time of
// this test in seconds. Both are 0 when the system does not tell.
func cores() func() (others, own float64) {
	const perSecond = 100 // ticks in /proc
	ticks := func() (all, own float64) {
		read := func(path string, first, last int) (n float64) {
			data, _ := os.ReadFile(path)
			line, _, _ := strings.Cut(string(data), "\n")
			fields := strings.Fields(line)
			for i := first; i <= last && i < len(fields); i++ {
				v, _ := strconv.ParseFloat(fields[i], 64)
				n += v
			}
			return n / perSecond
		}
		// user, nice and system; then the user and system time of this test.
		return read("/proc/stat", 1, 3), read("/proc/self/stat", 13, 14)
	}
	all, own := ticks()
	begin := time.Now()
	return func() (float64, float64) {
		allNow, ownNow := ticks()
		return max(0, (allNow-all)-(ownNow-own)) / time.Since(begin).Seconds(), ownNow - own
	}
}

func at50(d []time.Duration) float64 { return float64(d[len(d)/2].Microseconds()) / 1000 }
func at95(d []time.Duration) float64 { return float64(d[(len(d)*95+99)/100-1].Microseconds()) / 1000 }

// measure lets n people open the pages one after the other, in another order
// in each round, and look at each page for a while. writer runs meanwhile.
func measure(t *testing.T, s *Store, list []webPage, n, rounds int, pause time.Duration, writer func(stop <-chan struct{})) [][]time.Duration {
	t.Helper()
	stop := make(chan struct{})
	var writing sync.WaitGroup
	if writer != nil {
		writing.Go(func() { writer(stop) })
	}
	times := make([][]time.Duration, len(list))
	var mu sync.Mutex
	var reading sync.WaitGroup
	next := make(chan int)
	go func() {
		rnd := rand.New(rand.NewPCG(3, 4))
		for range rounds {
			for _, i := range rnd.Perm(len(list)) {
				next <- i
			}
		}
		close(next)
	}()
	for range n {
		reading.Go(func() {
			for i := range next {
				begin := time.Now()
				err := s.View(ctx, func(r core.Reader) error {
					for _, q := range list[i].queries {
						if _, err := q.run(r, core.Page{Limit: core.DefaultPageSize}); err != nil {
							return fmt.Errorf("%s, %s: %w", list[i].name, q.name, err)
						}
					}
					return nil
				})
				took := time.Since(begin)
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				times[i] = append(times[i], took)
				mu.Unlock()
				time.Sleep(pause)
			}
		})
	}
	reading.Wait()
	close(stop)
	writing.Wait()
	for _, d := range times {
		slices.Sort(d)
	}
	return times
}

// TestPagesOfASmallDatabase runs every query of the speed test on a small
// database, so that the test itself does not rot, and checks that deep pages
// work.
func TestPagesOfASmallDatabase(t *testing.T) {
	s, _ := newStore(t)
	z := size{machines: 8, open: 30, closed: 60, days: 20}
	machines := fill(t, s, z)
	scan := addScan(t, s, now, machines...)
	for i, m := range machines {
		update(t, s, func(tx core.Tx) error { return rescan(tx, scan.ID, m, i, 0, z, now) })
	}
	for _, p := range webPages(machines) {
		for _, q := range p.queries {
			page := core.Page{Limit: 7}
			for range 3 {
				var next string
				view(t, s, func(r core.Reader) (err error) { next, err = q.run(r, page); return err })
				if next == "" {
					break
				}
				page.Cursor = next
			}
		}
	}
	if n := get(t, s, func(r core.Reader) (core.FindingTotal, error) {
		return r.TotalFindings(ctx, core.FindingFilter{}, 1<<30)
	}); n.N != z.machines*(z.open+z.closed+2) {
		t.Errorf("%d findings", n.N)
	}
	update(t, s, func(tx core.Tx) error {
		n, err := tx.RebuildSpans(ctx)
		if n != 0 {
			t.Errorf("the spans of %d findings do not follow from their events", n)
		}
		return err
	})
}

func BenchmarkPages(b *testing.B) {
	path := os.Getenv(timingEnv)
	if path == "" || path == "1" {
		b.Skipf("set %s to a database that TestPageTimes has filled", timingEnv)
	}
	s := openAt(b, path, &clock{now})
	list := get(b, s, func(r core.Reader) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, "", core.Ascending, core.Page{})
	})
	for _, p := range webPages(list.Items) {
		b.Run(p.name, func(b *testing.B) {
			for b.Loop() {
				view(b, s, func(r core.Reader) error {
					for _, q := range p.queries {
						if _, err := q.run(r, core.Page{Limit: 50}); err != nil {
							return err
						}
					}
					return nil
				})
			}
		})
	}
}

// TestGroupsAnswerTheSame: the numbers of a group come from the tables that are
// corrected, or from a look at every finding. Both must say the same for every
// pair of levels.
func TestGroupsAnswerTheSame(t *testing.T) {
	s := openAt(t, filepath.Join(t.TempDir(), "console.db"), &clock{now})
	fill(t, s, size{12, 40, 20, 30})
	defer func(n int) { fewFindings = n }(fewFindings)
	yes := true
	for i, f := range []core.FindingFilter{{}, {}, {Tags: []string{"prod"}}, {Owners: []string{"DB TEAM", "owner 3"}}, {NoOwner: true}, {KEV: &yes}, {Attacks: []core.Attack{core.AttackCodePublic, core.AttackNotKnown}}} {
		if f.States = []core.FindingState{core.FindingOpen}; i > 0 { // groups have open findings only
			f.States = append(f.States, core.FindingAccepted, core.FindingFalseAlarm)
		}
		for _, by := range append([]core.GroupBy{core.ByNothing}, core.GroupBys()...) {
			for _, then := range append([]core.GroupBy{core.ByNothing}, core.GroupBys()...) {
				if by == then && by != core.ByNothing || by == core.ByNothing && then != by {
					continue
				}
				var got [2]map[core.GroupCell]int
				var sizes [2][]core.GroupSize
				for i, few := range []int{0, 1 << 30} {
					fewFindings, got[i] = few, map[core.GroupCell]int{}
					for _, c := range get(t, s, func(r core.Reader) ([]core.GroupCell, error) { return r.GroupCells(ctx, f, by, then) }) {
						n, late := c.N, c.Late
						if c.N, c.Late, c.Priority = 0, 0, ""; n > 0 {
							got[i][c] += n
						}
						if late > 0 {
							got[i][core.GroupCell{Key: c.Key, Sub: c.Sub, Verdict: "late"}] += late
						}
					}
					sizes[i] = get(t, s, func(r core.Reader) ([]core.GroupSize, error) { return r.GroupSizes(ctx, f, by, then) })
				}
				if len(got[0]) == 0 && f.KEV == nil && !f.NoOwner {
					t.Errorf("tags %v, owners %v, by %s and %s: no numbers", f.Tags, f.Owners, by, then)
				}
				if !maps.Equal(got[0], got[1]) {
					differ := []core.GroupCell{}
					for c := range got[1] {
						if got[0][c] != got[1][c] {
							differ = append(differ, c)
						}
					}
					t.Errorf("tags %v, owners %v, by %s and %s: the tables and the findings have %d and %d cells, and %d differ: %+v", f.Tags, f.Owners, by, then, len(got[0]), len(got[1]), len(differ), differ[:min(1, len(differ))])
				}
				if then == core.ByNothing { // the numbers alone, without what is late
					alone := map[core.GroupCell]int{}
					for _, c := range get(t, s, func(r core.Reader) ([]core.GroupCell, error) { return r.GroupNumbers(ctx, f, by) }) {
						n := c.N
						c.N, c.Late, c.Priority = 0, 0, ""
						alone[c] += n
					}
					for c, n := range got[1] {
						if c.Verdict != "late" && alone[c] != n {
							t.Errorf("tags %v, by %s: %+v has %d findings, and %d in the numbers alone", f.Tags, by, c, n, alone[c])
						}
						delete(alone, c)
					}
					if len(alone) > 0 {
						t.Errorf("tags %v, by %s: the numbers alone have more: %+v", f.Tags, by, alone)
					}
				}
				if !slices.Equal(sizes[0], sizes[1]) {
					t.Errorf("tags %v, owners %v, by %s and %s: %d and %d sizes", f.Tags, f.Owners, by, then, len(sizes[0]), len(sizes[1]))
				}
			}
		}
	}
}
