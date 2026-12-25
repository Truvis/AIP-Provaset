package store

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The size that CONSOLE.md section 14 names.
const (
	manyMachines   = 500
	findingsOnEach = 100
)

// fill makes 500 machines with 100 findings each. The shape is that of a real
// inventory: 400 detections, some of them on nearly every machine, most
// findings open, few exposed, one in twenty known to be exploited.
func fill(t testing.TB, s *Store) {
	t.Helper()
	rnd := rand.New(rand.NewPCG(1, 2))
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictPotential, model.VerdictAffectedExposureUnknown, model.VerdictAffectedExposureUnknown,
		model.VerdictAffectedNotExposed, model.VerdictAffectedNotExposed, model.VerdictAffectedNotExposed, model.VerdictVersionUnknown}
	levels := []model.Level{model.LevelCritical, model.LevelHigh, model.LevelHigh, model.LevelMedium, model.LevelMedium, model.LevelLow, model.LevelUnknown}
	evidence := []model.FactValue{{Path: "os.id", Value: "debian"}, {Path: "pkg.openssh-server.version", Value: "1:9.2p1-2+deb12u2"},
		{Path: "unit.ssh.service.enabled", Value: true}, {Path: "sshd.logingracetime", Value: "120"}}
	for i := range manyMachines {
		tags := []string{[]string{"prod", "test", "dev"}[i%3], fmt.Sprint("team-", i%10)}
		m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("host-%03d", (i*337)%manyMachines), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@host-%03d:22", i),
			Tags: tags, Enabled: true, HostKey: core.HostKeyApproved, LastScanAt: now, LastGoodScanAt: now, OS: "Debian GNU/Linux 12", CreatedBy: anna, CreatedAt: now}
		update(t, s, func(tx core.Tx) error {
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			var changes []core.FindingChange
			for j := range findingsOnEach {
				d := (j*4 + i%4 + i/4) % 400
				f := newFinding(m, fmt.Sprintf("CVE-2024-%04d", d), verdicts[rnd.IntN(len(verdicts))], levels[d%len(levels)])
				f.KEV, f.Reviewed = d%20 == 0, d%3 != 0
				f.FirstSeenAt = now.Add(-time.Duration(rnd.IntN(90*24)) * time.Hour)
				f.LastSeenAt = now.Add(-time.Duration(rnd.IntN(24)) * time.Hour)
				switch rnd.IntN(10) {
				case 0, 1:
					f.State, f.ResolvedAt, f.Resolution = core.FindingResolved, now, core.ResolvedFixedVersion
				case 2:
					f.State, f.RetiredAt = core.FindingRetired, now
				case 3:
					f.AcceptedUntil = now.Add(30 * 24 * time.Hour)
				}
				changes = append(changes, core.FindingChange{Finding: f, New: true,
					Result: &model.Finding{ID: f.DetectionID, Title: f.Title, Verdict: f.Verdict, Evidence: evidence},
					Events: []core.FindingEvent{{FindingID: f.ID, At: f.FirstSeenAt, Kind: core.EventOpened, After: f.Snapshot()}}})
			}
			return tx.SaveFindings(ctx, changes)
		})
	}
	for i := range 200 {
		addScan(t, s, now.Add(-time.Duration(i)*time.Hour))
	}
	update(t, s, func(tx core.Tx) error {
		for i := range 20_000 {
			if err := tx.AddAudit(ctx, core.AuditEntry{At: now.Add(time.Duration(i) * time.Second), By: anna, Action: "finding.export", Outcome: core.OutcomeOK}); err != nil {
				return err
			}
		}
		return tx.RecordDailyStats(ctx, core.DayOf(now))
	})
}

type listQuery struct {
	name string
	run  func(r core.Reader, page core.Page) (next string, err error)
}

// listQueries are the queries behind every list page, with the filters that
// cost most.
func listQueries(machineID string) []listQuery {
	yes := true
	open := []core.FindingState{core.FindingOpen}
	findings := func(name string, f core.FindingFilter, sort core.FindingSort, order core.Order) listQuery {
		return listQuery{"findings " + name, func(r core.Reader, p core.Page) (string, error) {
			l, err := r.Findings(ctx, f, sort, order, p)
			return l.Next, err
		}}
	}
	out := []listQuery{
		findings("default: open, most urgent first", core.FindingFilter{States: open}, core.SortFindingUrgency, core.Descending),
		findings("open, by priority", core.FindingFilter{States: open}, core.SortFindingPriority, core.Descending),
		findings("open, by last seen", core.FindingFilter{States: open}, core.SortFindingLastSeen, core.Descending),
		findings("open, by first seen", core.FindingFilter{States: open}, core.SortFindingFirstSeen, core.Descending),
		findings("open, by detection", core.FindingFilter{States: open}, core.SortFindingDetection, core.Ascending),
		findings("open, by machine", core.FindingFilter{States: open}, core.SortFindingMachine, core.Ascending),
		findings("every state, by urgency", core.FindingFilter{}, core.SortFindingUrgency, core.Descending),
		findings("every state, by machine", core.FindingFilter{}, core.SortFindingMachine, core.Descending),
		findings("accepted", core.FindingFilter{States: []core.FindingState{core.FindingAccepted}}, core.SortFindingUrgency, core.Descending),
		findings("resolved and retired", core.FindingFilter{States: []core.FindingState{core.FindingResolved, core.FindingRetired}}, core.SortFindingLastSeen, core.Descending),
		findings("open, exposed, critical, KEV", core.FindingFilter{States: open, Verdicts: []model.Verdict{model.VerdictExposed}, Priorities: []model.Level{model.LevelCritical}, KEV: &yes}, core.SortFindingUrgency, core.Descending),
		findings("open, by tag", core.FindingFilter{States: open, Tags: []string{"team-3"}}, core.SortFindingUrgency, core.Descending),
		findings("open, one machine", core.FindingFilter{States: open, Machines: []string{machineID}}, core.SortFindingUrgency, core.Descending),
		findings("open, one detection", core.FindingFilter{States: open, DetectionID: "CVE-2024-0004"}, core.SortFindingUrgency, core.Descending),
		findings("text that hits", core.FindingFilter{States: open, Query: "host-12"}, core.SortFindingUrgency, core.Descending),
		findings("text that hits nothing", core.FindingFilter{Query: "no such text"}, core.SortFindingUrgency, core.Descending),
		{"findings grouped by detection", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.FindingsByDetection(ctx, core.FindingFilter{States: open}, p)
			return l.Next, err
		}},
		{"findings grouped by machine", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.FindingsByMachine(ctx, core.FindingFilter{States: open}, p)
			return l.Next, err
		}},
		{"finding counts, every state", func(r core.Reader, _ core.Page) (string, error) {
			_, err := r.CountFindings(ctx, core.FindingFilter{})
			return "", err
		}},
		{"finding counts, by tag", func(r core.Reader, _ core.Page) (string, error) {
			_, err := r.CountFindings(ctx, core.FindingFilter{States: open, Tags: []string{"team-3"}})
			return "", err
		}},
		{"changes of 30 days", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.FindingChanges(ctx, now.Add(-30*24*time.Hour), now, nil, p)
			return l.Next, err
		}},
		{"findings of one machine, for the life cycle", func(r core.Reader, _ core.Page) (string, error) {
			_, err := r.FindingsOfMachine(ctx, machineID)
			return "", err
		}},
		{"machines by name", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.Machines(ctx, core.MachineFilter{}, core.SortMachineName, core.Ascending, p)
			return l.Next, err
		}},
		{"machines with tag and text", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.Machines(ctx, core.MachineFilter{Tag: "prod", Query: "host"}, core.SortMachineLastScan, core.Descending, p)
			return l.Next, err
		}},
		{"machine health", func(r core.Reader, _ core.Page) (string, error) { _, err := r.MachineHealth(ctx); return "", err }},
		{"scans", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.Scans(ctx, core.ScanFilter{}, p)
			return l.Next, err
		}},
		{"audit log", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.AuditEntries(ctx, core.AuditFilter{}, p)
			return l.Next, err
		}},
		{"audit log, one area", func(r core.Reader, p core.Page) (string, error) {
			l, err := r.AuditEntries(ctx, core.AuditFilter{Action: "finding."}, p)
			return l.Next, err
		}},
	}
	return out
}

// timingEnv turns TestListTimes on. It fills a database of the full size and
// fails when a list takes longer than the bar, which a loaded machine or the
// race detector can cause. BenchmarkLists measures without a bar.
//
//	PROVASET_TIMING=1 go test ./internal/console/store -run TestListTimes -v
const timingEnv = "PROVASET_TIMING"

// bar is the time a whole list page may take (CONSOLE.md section 14).
const bar = 300 * time.Millisecond

func TestListTimes(t *testing.T) {
	if os.Getenv(timingEnv) == "" {
		t.Skipf("set %s=1 to fill a database with %d findings and time every list", timingEnv, manyMachines*findingsOnEach)
	}
	path := filepath.Join(t.TempDir(), "console.db")
	s := openAt(t, path, &clock{now})
	start := time.Now()
	fill(t, s)
	fi, _ := os.Stat(path)
	t.Logf("filled in %s, %d MB", time.Since(start).Round(time.Millisecond), fi.Size()>>20)
	list := get(t, s, func(r core.Reader) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, "", core.Ascending, core.Page{})
	})
	counts := get(t, s, func(r core.Reader) ([]core.FindingCount, error) { return r.CountFindings(ctx, core.FindingFilter{}) })
	total := 0
	for _, c := range counts {
		total += c.N
	}
	if total != manyMachines*findingsOnEach {
		t.Fatalf("%d findings", total)
	}
	t.Logf("%-46s %10s %10s %10s", "median of 9, pages of 50 and 200", "first 50", "first 200", "third 200")
	for _, q := range listQueries(list.Items[0].ID) {
		var next string
		times := func(page core.Page) time.Duration {
			var all []time.Duration
			for range 9 {
				begin := time.Now()
				view(t, s, func(r core.Reader) (err error) { next, err = q.run(r, page); return err })
				all = append(all, time.Since(begin))
			}
			slices.Sort(all)
			return all[len(all)/2]
		}
		small := times(core.Page{Limit: 50})
		large := times(core.Page{Limit: 200})
		deep := time.Duration(0)
		if next != "" {
			view(t, s, func(r core.Reader) (err error) { next, err = q.run(r, core.Page{Limit: 200, Cursor: next}); return err })
			if next != "" {
				deep = times(core.Page{Limit: 200, Cursor: next})
			}
		}
		t.Logf("%-46s %10s %10s %10s", q.name, small.Round(10*time.Microsecond), large.Round(10*time.Microsecond), deep.Round(10*time.Microsecond))
		if max(small, large, deep) > bar {
			t.Errorf("%s takes longer than %s", q.name, bar)
		}
	}
}

func BenchmarkLists(b *testing.B) {
	s := openAt(b, filepath.Join(b.TempDir(), "console.db"), &clock{now})
	fill(b, s)
	list := get(b, s, func(r core.Reader) (core.List[core.Machine], error) {
		return r.Machines(ctx, core.MachineFilter{}, "", core.Ascending, core.Page{})
	})
	for _, q := range listQueries(list.Items[0].ID) {
		b.Run(q.name, func(b *testing.B) {
			for b.Loop() {
				view(b, s, func(r core.Reader) error { _, err := q.run(r, core.Page{Limit: 200}); return err })
			}
		})
	}
}
