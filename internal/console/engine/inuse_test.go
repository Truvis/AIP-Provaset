package engine

import (
	"context"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestWhatIsInUse follows one machine through three scans: a flaw in something that runs, the
// same after somebody has stopped it, and a scan that could not look.
func TestWhatIsInUse(t *testing.T) {
	b := newBench(t)
	b.start()
	m := b.machine("web-01")
	svc := core.NewInUseService(b.store, b.time)
	scanned := func(use *model.Use, inv *model.Inventory) {
		t.Helper()
		b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
			f := result("CVE-1", model.VerdictExposed)
			f.InUse = use
			a := finds(f)(ctx, set, o)
			a.inventory = inv
			if inv != nil {
				a.toFix = []model.ToFix{{Kind: model.ToFixUpdate, Package: "openssh", How: model.HowRuns, Part: "sshd", Places: []string{"/opt/a", "/opt/b"}, Programs: []string{"sshd"}, Reach: model.ReachAll, Restart: model.StartPrograms}}
			}
			return a
		})
		if x := b.targets(b.scan(m).ID)[0]; x.State != core.TargetCompleted {
			t.Fatalf("the scan: %s, %s", x.State, x.Error)
		}
		b.wait(time.Hour)
	}
	one := func() core.FixGroup {
		t.Helper()
		list, err := svc.ToFix(bg, viewer, core.FindingFilter{Machines: []string{m.ID}}, core.Page{})
		no(t, err)
		if len(list.Items) != 1 || list.Items[0].Findings != 1 || list.Items[0].InUse == nil {
			t.Fatalf("%d things to fix: %+v", len(list.Items), list.Items)
		}
		return list.Items[0]
	}
	sshd := model.RunningProgram{Name: "sshd", Package: "openssh-server", Version: "1.0", Account: "root", Processes: 1, Unit: "ssh.service", Ports: []model.OpenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 22}}}
	packages := []model.InventoryPackage{{Name: "openssh-server", Version: "1.0", Source: "openssh"}}

	scanned(&model.Use{State: model.UseNow, How: model.HowRuns, Part: "sshd"}, &model.Inventory{Complete: true, Programs: []model.RunningProgram{sshd}, Packages: packages})
	g := one()
	if u := g.InUse; !u.Now || u.Severity != model.LevelHigh || u.Flaws.InUse != 1 || u.Machines != 1 || u.Since.IsZero() || len(u.Programs) != 1 || u.Reach != model.ReachAll || u.Restart != model.StartPrograms {
		t.Errorf("a flaw in something that runs: %+v", *u)
	}
	if u := g.InUse; u.How != model.HowRuns || u.Part != "sshd" || len(u.Places) != 2 {
		t.Errorf("how it is used, and where it lies: %+v", *u)
	}
	since := g.InUse.Since
	f := b.findings(m)["CVE-1"]
	if f.InUse == nil || f.InUse.State != model.UseNow || f.InUse.Part != "sshd" {
		t.Errorf("the finding: %+v", f.InUse)
	}
	if r := ask(b, func(r core.Reader) (*model.Finding, error) { return r.FindingResult(bg, f.ID) }); r.InUse != nil {
		t.Errorf("the stored result has it too, and would be another one after each scan: %+v", r.InUse)
	}
	d, err := core.NewFindingService(b.store, b.engine, nil, b.time).Get(bg, viewer, f.ID)
	if err != nil || d.Result.InUse == nil {
		t.Errorf("the page of the finding does not have it: %v", err)
	}

	// Somebody stops it. The flaw is there all the same, with the same verdict and priority.
	scanned(&model.Use{State: model.UseOnDisk, How: model.HowNotRunning}, &model.Inventory{Complete: true, Programs: []model.RunningProgram{}, Packages: packages})
	g = one()
	if u := g.InUse; u.Now || u.Severity != model.LevelHigh || u.Flaws.OnDisk != 1 || !u.Since.Equal(since) {
		t.Errorf("a flaw in something that does not run: %+v", *u)
	}
	if now := b.findings(m)["CVE-1"]; now.State != core.FindingOpen || now.Verdict != f.Verdict || now.Priority != f.Priority {
		t.Errorf("the finding has changed: %+v", now)
	}
	changes, err := svc.Changes(bg, viewer, m.ID, core.Page{})
	no(t, err)
	if len(changes.Items) != 1 || changes.Items[0].N != 2 || changes.Items[0].Changes[0].Kind != core.ContentsPort || changes.Items[0].Changes[1].Step != core.ContentsWent {
		t.Errorf("what changed: %+v", changes.Items)
	}

	// Nobody could look. That counts like in use, and what was there before says nothing.
	scanned(nil, nil)
	if u := one().InUse; !u.Now || u.Flaws.NotKnown != 1 {
		t.Errorf("a flaw of which nobody knows: %+v", *u)
	}
	if c, err := svc.Contents(bg, viewer, m.ID); err != nil || c.Measured {
		t.Errorf("the contents: %+v, %v", c, err)
	}
	n, err := svc.CountToFix(bg, viewer, core.FindingFilter{})
	if want := (core.ToFixCounts{Things: 1, Now: 1, Findings: model.UseCounts{NotKnown: 1}}); err != nil || n != want {
		t.Errorf("the numbers: %+v, %v", n, err)
	}
}
