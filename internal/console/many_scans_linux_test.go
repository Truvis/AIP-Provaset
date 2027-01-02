package console

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

const nights = 90 // scans of all machines in the history

// fillScans writes 500 machines with 60 things to fix each, the scan that has found them, and a
// scan for each night since then. It returns the first scan and the last one.
func fillScans(t *testing.T, file string) (first, last string) {
	t.Helper()
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Minute)
	s, err := store.Open(ctx, file, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	by := core.Actor{Kind: core.KindSystem, Name: "test"}
	var machines []core.Machine
	found := map[string][]core.Finding{}
	for i := range manyMachines {
		m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("host-%03d", i), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@127.9.%d.%d:22", i/200, 1+i%200), Enabled: true, HostKey: core.HostKeyApproved, LastScanAt: now, LastGoodScanAt: now,
			Owner: fmt.Sprint("Team ", i%7), Tags: []string{fmt.Sprint("zone-", i%4)}, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: by, CreatedAt: now.AddDate(0, 0, -100)}
		list := manyFindings(i, m, now)
		m.OS, found[m.ID] = list[0].OS, list[kernelFlaws:]
		machines = append(machines, m)
	}
	scanOf := func(n int) core.Scan {
		at := now.AddDate(0, 0, -n)
		return core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: by, State: core.ScanCompletedWithErrors, Scope: core.ScanScope{All: true}, Machines: manyMachines, MachinesFailed: 10, MachinesCompared: manyMachines - 10, CreatedAt: at, StartedAt: at, FinishedAt: at.Add(40 * time.Minute)}
	}
	targets := func(x core.Scan, fresh bool) (out []core.ScanTarget) {
		for i, m := range machines {
			at := core.ScanTarget{ScanID: x.ID, Position: i, Turn: i, Machine: m.Ref(), Target: m.Target, State: core.TargetCompleted, OS: m.OS, Facts: []string{"os", "pkg", "sshd"}, Unknown: []string{"cups_browsed"}, UnknownFacts: 1, StartedAt: x.StartedAt, FinishedAt: x.StartedAt.Add(time.Duration(20+i%50) * time.Second),
				Things: &core.TargetThings{MachineVulns: core.MachineVulns{Severities: core.SeverityCounts{Critical: i % 3, High: 20, Medium: 30, Low: 7}, Waiting: 1}}}
			if at.Things.New = 0; fresh {
				at.Things.New = updates
			}
			if i%55 == 0 {
				at.State, at.Error, at.ErrorKind, at.Things = core.TargetFailed, "the login was refused", core.ErrorLogin, nil
			}
			out = append(out, at)
		}
		return out
	}
	x := scanOf(nights + 1)
	first = x.ID
	if err := s.Update(ctx, func(tx core.Tx) error {
		for _, m := range machines {
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
		}
		return tx.InsertScan(ctx, x, targets(x, true))
	}); err != nil {
		t.Fatal(err)
	}
	for _, m := range machines {
		if err := s.Update(ctx, func(tx core.Tx) error {
			var changes []core.FindingChange
			for _, f := range found[m.ID] {
				f.OpenedAt, f.FirstSeenAt = x.StartedAt, x.StartedAt
				changes = append(changes, core.FindingChange{Finding: f, New: true, Result: &model.Finding{ID: f.DetectionID, Title: f.Title, Verdict: f.Verdict, Package: f.Package, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion},
					Events: []core.FindingEvent{{FindingID: f.ID, At: f.OpenedAt, Kind: core.EventOpened, Cause: core.CauseMachine, ScanID: x.ID, After: f.Snapshot(f.OpenedAt)}}})
			}
			if err := tx.SaveFindings(ctx, changes, by); err != nil {
				return err
			}
			return tx.SaveScanThings(ctx, x.ID, m.ID, core.ThingsOfScan(nil, changes, vercmp.OfUpdates))
		}); err != nil {
			t.Fatal(err)
		}
	}
	for n := nights; n >= 0; n-- {
		y := scanOf(n)
		last = y.ID
		if err := s.Update(ctx, func(tx core.Tx) error { return tx.InsertScan(ctx, y, targets(y, false)) }); err != nil {
			t.Fatal(err)
		}
	}
	return first, last
}

// TestScansOfManyMachines asks the real program for the pages of the area Scans with 500
// machines and 45,000 places in scans. Half of the answers have to be there within 300 ms.
//
//	PROVASET_TIMING_DIR=/some/dir go test ./internal/console -run TestScansOfManyMachines -v
func TestScansOfManyMachines(t *testing.T) {
	dir := os.Getenv(timingDir)
	if dir == "" {
		t.Skipf("set %s to a directory with 300 MB of space", timingDir)
	}
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	dir = filepath.Join(dir, "scans-"+core.NewID())
	must(Init(dir))
	public, private, err := content.GenerateKeyPair("test-1")
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg, err := ReadConfig(filepath.Join(dir, "console.yaml"))
	must(err)
	cfg.Content.Source = filepath.Join(t.TempDir(), "content")
	signSample(t, cfg.Content.Source, private, 1)
	must(os.MkdirAll(cfg.DataDir, 0o700))
	begin := time.Now()
	first, last := fillScans(t, cfg.DatabaseFile())
	if fi, err := os.Stat(cfg.DatabaseFile()); err == nil {
		t.Logf("a database of %d MB in %s", fi.Size()>>20, time.Since(begin).Round(time.Second))
	}
	r := runWithin(t, cfg, nil, patient)
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: newTracker(t, r)}
	c.page("/setup").submit("/setup", url.Values{"token": {setupToken(r)}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
	c.page("/scans/"+first, "New ", "Fixed 0", "Show all", "490 of 500 machines")
	time.Sleep(3 * time.Second) // the keeper computes the past weeks
	running := ""
	for _, path := range []string{"/scans", "/scans?page=4", "/scans?st=not", "/scans/" + first, "/scans/" + first + "?news=all", "/scans/" + last, "/scans/" + last + "?show=not", "/scans/" + last + "?page=20", "/scans/new", "(runs)", "(runs)?page=9", "/scans", "/stop"} {
		// What a scan that runs asks of the processor is in the numbers from here on.
		if name, query, yes := strings.Cut(path, "(runs)"); yes && name == "" {
			if running == "" {
				running = text(c.call("POST", "/api/v1/scans", map[string]any{"all": true, "care": "careful"}, 201), "id")
			}
			path = "/scans/" + running + query
		}
		var took []time.Duration
		size, before := 0, processorTime()
		for range 9 {
			begin := time.Now()
			a := c.send("GET", path, "", nil)
			took = append(took, time.Since(begin))
			if size = len(a.body); a.status != 200 {
				t.Errorf("%s: %d %s", path, a.status, a.main())
			}
		}
		slices.Sort(took)
		processor := (processorTime() - before) / 9
		t.Logf("%-50s half %5d ms, all %5d ms, processor %5d ms, %4d KB", strings.ReplaceAll(path, cmp.Or(running, "-"), "(runs)"), took[len(took)/2].Milliseconds(), took[len(took)-1].Milliseconds(), processor.Milliseconds(), size>>10)
		if min(took[len(took)/2], processor) > 300*time.Millisecond {
			t.Errorf("%s takes %d ms", path, min(took[len(took)/2], processor).Milliseconds())
		}
	}
	c.send("POST", "/scans/"+running+"/stop", "application/x-www-form-urlencoded", nil)
}
