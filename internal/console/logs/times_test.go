package logs

import (
	"context"
	"fmt"
	"io"
	"os"
	"syscall"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/runlog"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestTimes measures the service with 500 machines and the logs of 30 nights:
//
//	PROVASET_LOG_TIMES=/path/to/logs.db go test ./internal/console/logs -run TestTimes -v -timeout 30m
//
// The file is made when it is not there, and has about 110 MB.
// Every machine has 400 packages and facts of its own, which is the worst case for the
// answers about all machines: in an inventory many are alike.
func TestTimes(t *testing.T) {
	file := os.Getenv("PROVASET_LOG_TIMES")
	if file == "" {
		t.Skip("set PROVASET_LOG_TIMES to the file with the logs")
	}
	const machines, nights = 500, 30
	_, err := os.Stat(file)
	there := err == nil
	b := benchOn(t, file)
	var lines []string
	for i := range 400 {
		lines = append(lines, fmt.Sprintf(`{"package":"package-%03d","unfixed":["2097-%04d"],"fixed":{"2.0-1":["2097-%04d"]}}`, i, 2000+i, 5000+i))
	}
	b.set(42, map[string][]string{"debian 12": append(append([]string{sample["debian 12"][0]}, lines...), sample["debian 12"][1:]...)})

	rec := runlog.New(core.RunLog{Kind: core.LogSSH})
	var facts model.Facts
	_, err = scan.Run(bg, b.sets[42], []string{"rootfs:" + debian(t, nil)}, scan.Options{Trace: func(string) *model.Tracer { return rec.Tracer() }, OnFacts: func(_ string, f *model.Facts) { facts = *f }})
	no(t, err)
	made := rec.Record(runlog.End{Stored: &model.TraceEvent{Stage: model.StageStore, Event: model.TraceStored, Result: model.TraceOK}})
	packages := facts.Pkg
	var list []core.Machine
	docs := map[string][]byte{}
	for i := range machines {
		if there {
			break
		}
		m := b.machine(fmt.Sprintf("host-%03d", i), core.AccessSSH, fmt.Sprintf("ssh://scan@host-%03d:22", i), []string{"prod", "test"}[i%2])
		list = append(list, m)
		facts.Pkg = map[string]model.PkgFact{}
		for name, p := range packages {
			facts.Pkg[name] = p
		}
		for n := range 400 {
			facts.Pkg[fmt.Sprintf("package-%03d", n)] = model.PkgFact{Version: fmt.Sprintf("1.%d-%d", n%9, i), Source: fmt.Sprintf("package-%03d", n), Manager: model.ManagerDpkg}
		}
		docs[m.ID], err = runlog.FactsDocument(&facts)
		no(t, err)
	}
	writing := time.Duration(0)
	last := core.Scan{}
	for night := range nights {
		if there {
			break
		}
		b.at = start.AddDate(0, 0, night-nights+1)
		s := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerSchedule, RequestedBy: operator.Actor(), State: core.ScanCompleted, ContentVersion: 42, CreatedAt: b.at, StartedAt: b.at, FinishedAt: b.at}
		var targets []core.ScanTarget
		for _, m := range list {
			targets = append(targets, core.ScanTarget{Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted})
		}
		b.update(func(tx core.Tx) error { return tx.InsertScan(bg, s, targets) })
		for i, m := range list {
			r := made
			r.RunLog = core.RunLog{ID: core.NewID(), Kind: core.LogSSH, ScanID: s.ID, Position: i, Machine: m.Ref(), Name: m.Name, Level: core.LogNormal, Engine: scan.Version(), ContentVersion: 42, StartedAt: b.at.Add(time.Duration(i) * time.Second), TookMS: 600}
			r.FactsJSON, r.Extra = docs[m.ID], nil
			if i%23 == night%23 {
				r.Result, r.Cause, r.FactsJSON = core.LogFailed, string(core.ErrorLogin), nil
			}
			runlog.Summarise(&r)
			begin := time.Now()
			b.update(func(tx core.Tx) error { return tx.SaveRunLog(bg, r) })
			writing += time.Since(begin)
		}
		last = s
	}
	b.at = start.Add(time.Hour)
	if there {
		_, err = read(bg, b.Service, func(ctx context.Context, r core.Reader) (_ bool, err error) {
			if list, err = r.SelectedMachines(ctx, core.MachineSelection{Filter: &core.MachineFilter{}}); err == nil {
				runs, e := r.RunLogs(ctx, core.LogFilter{}, core.Page{Limit: 1})
				last.ID, err = runs.Items[0].ScanID, e
			}
			return false, err
		})
		no(t, err)
	}
	t.Logf("%d logs of %d lines, writing one took %.2f ms", machines*nights, made.Lines, float64(writing.Microseconds())/1000/float64(machines*nights))

	cpu := func() time.Duration {
		var u syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	measure := func(name string, n int, f func() error) {
		t.Helper()
		from, begin := cpu(), time.Now()
		for range n {
			no(t, f())
		}
		used, passed := (cpu()-from)/time.Duration(n), time.Since(begin)/time.Duration(n)
		t.Logf("%-45s %6.1f ms processor, %6.1f ms on the clock", name, float64(used.Microseconds())/1000, float64(passed.Microseconds())/1000)
	}
	all := func(f core.LogFilter) func() error {
		return func() error { _, err := b.List(bg, operator, f, core.Page{}); return err }
	}
	measure("the list", 20, all(core.LogFilter{}))
	measure("the list, problems of the last run", 20, all(core.LogFilter{Problems: true, Last: true}))
	measure("the list, one cause and one tag", 20, all(core.LogFilter{Causes: []string{"login"}, Tag: "prod"}))
	measure("the list, one detection", 20, all(core.LogFilter{Detection: "CVE-2024-6387"}))
	measure("the list, a part of a name", 20, all(core.LogFilter{Query: "host-12"}))
	measure("the list, a text that no line has", 3, all(core.LogFilter{Query: "no-such-thing"}))
	for _, by := range core.LogGroupBys() {
		measure("groups by "+string(by), 10, func() error { _, err := b.Groups(bg, viewer, core.LogFilter{}, by); return err })
	}
	measure("one log", 20, func() error { _, err := b.Of(bg, operator, last.ID, 7, core.LogQuery{}); return err })
	measure("one log, all lines", 20, func() error { _, err := b.Of(bg, operator, last.ID, 7, core.LogQuery{All: true}); return err })
	measure("compared with the last good one", 20, func() error { _, err := b.Compare(bg, viewer, last.ID, 7); return err })
	measure("why, one machine", 20, func() error { _, err := b.Why(bg, viewer, list[7].ID, "CVE-2024-6387"); return err })
	measure("why, all machines, for the first time", 1, func() error {
		_, err := b.WhyAll(bg, viewer, "CVE-2097-2007", core.WhyFilter{}, core.Page{})
		return err
	})
	measure("why, all machines, another CVE", 1, func() error {
		_, err := b.WhyAll(bg, viewer, "CVE-2024-6387", core.WhyFilter{}, core.Page{})
		return err
	})
	measure("why, all machines, again", 10, func() error {
		_, err := b.WhyAll(bg, viewer, "CVE-2024-6387", core.WhyFilter{}, core.Page{})
		return err
	})
	measure("the bound of one machine, for all of them", 5, func() error {
		return b.store.Update(bg, func(tx core.Tx) error {
			_, err := tx.PurgeLogs(bg, core.LogKeep{MachineBytes: core.MaxMachineLogs})
			return err
		})
	})
	measure("a support bundle with the facts", 10, func() error {
		return b.WriteBundle(bg, operator, last.ID, 7, core.BundleQuery{CVEs: []string{"CVE-2024-6387"}, Facts: true}, io.Discard)
	})
}
