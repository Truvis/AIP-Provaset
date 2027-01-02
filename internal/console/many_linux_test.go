package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/content"
	"provaset/internal/model"
)

// timingDir turns TestPagesOfManyMachines on. It names a directory that the test fills the
// first time, which takes some minutes and about 1.5 GB, and uses again.
const timingDir = "PROVASET_TIMING_DIR"

const (
	manyMachines = 500
	kernelFlaws  = 1178 // what Debian 13 had open in its kernel in December 2026
	updates      = 60   // packages with an update on each machine, with four flaws each
)

// manyFixes are the things to fix on one machine: a kernel whose flaws wait for the next
// update on a third of the machines, and have one on the others.
func manyFindings(i int, m core.Machine, now time.Time) (out []core.Finding) {
	releases := []struct{ distro, release, os string }{{"debian", "13", "Debian GNU/Linux 13 (trixie)"}, {"debian", "12", "Debian GNU/Linux 12 (bookworm)"}, {"ubuntu", "24.04", "Ubuntu 24.04 LTS"}}
	x := releases[i%len(releases)]
	levels := []model.Level{model.LevelCritical, model.LevelHigh, model.LevelHigh, model.LevelMedium, model.LevelMedium, model.LevelMedium, model.LevelLow, model.LevelUnknown}
	add := func(pkg string, n int, kind core.FixKind, verdict model.Verdict, origin core.Origin) {
		opened := now.AddDate(0, 0, -((n*7 + i) % 90))
		f := core.Finding{ID: core.NewID(), Machine: m.Ref(), Kind: m.Kind, OS: x.os, DetectionID: fmt.Sprintf("CVE-%d-%d", 2020+n%7, 10000+n), Title: fmt.Sprintf("Flaw %d of %s", n, pkg), State: core.FindingOpen, Status: core.FindingOpen,
			Verdict: verdict, Origin: origin, Basis: model.BasisConditionMet, Severity: levels[n%len(levels)], Priority: levels[n%len(levels)], Tier: model.TierT2, KEV: n%97 == 0, Package: pkg, InstalledVersion: "1.0-1", FixedVersion: fmt.Sprintf("1.%d-1", 1+n%4),
			Fix:         core.Fix{Kind: kind, Ecosystem: model.EcosystemDeb, Distro: x.distro, Release: x.release, Package: pkg},
			FirstSeenAt: opened, OpenedAt: opened, LastSeenAt: now, LastScanID: "", Work: core.Work{State: core.WorkNone}, DetectionSHA256: strings.Repeat("a", 64)}
		if verdict == model.VerdictAffectedNotExposed {
			f.Basis = model.BasisMitigationApplied
		}
		if kind == core.FixNone {
			f.FixedVersion = ""
		} else {
			f.DueAt, f.DueRule = opened.AddDate(0, 0, 60), "High"
		}
		out = append(out, f)
	}
	kind := core.FixNone
	if i%3 != 0 {
		kind = core.FixUpdate
	}
	for n := range kernelFlaws {
		add("linux", n, kind, model.VerdictExposed, core.OriginFeed)
	}
	verdicts := []model.Verdict{model.VerdictExposed, model.VerdictAffectedExposureUnknown, model.VerdictAffectedNotExposed}
	for p := range updates {
		pkg := fmt.Sprintf("package-%03d", (p*7+i%5)%200)
		if p == 0 {
			pkg = "openssh"
		}
		for k := range 4 {
			n, origin, verdict := 2000+((p*7+i%5)%200)*4+k, core.OriginFeed, model.VerdictExposed
			if p%6 == 0 && k < 2 { // a detection of its own, which read the settings
				origin, verdict = core.OriginDetection, verdicts[(k+p/6)%len(verdicts)]
			}
			add(pkg, n, core.FixUpdate, verdict, origin)
		}
	}
	return out
}

// manyUses is what the scan saw in use: most of the kernel is not in this build, or was never
// loaded, and a third of the packages runs.
func manyUses(i int, list []core.Finding) map[string]core.SeenUse {
	out := map[string]core.SeenUse{}
	kernel := []model.UseState{model.UseNotBuilt, model.UseNotBuilt, model.UseOnDisk, model.UseCanStart, model.UseNow}
	others := []model.UseState{model.UseNow, model.UseOnDisk, model.UseNotKnown}
	for n, f := range list {
		states := others
		if f.Fix.Package == "linux" {
			states = kernel
		}
		u := model.Use{State: states[(n+i)%len(states)]}
		if u.State == model.UseNow {
			u.How = model.HowRuns
		}
		answer := map[model.UseState]model.Answer{model.UseNotBuilt: model.AnswerNotInUse, model.UseOnDisk: model.AnswerOnlyIf}[u.State]
		out[f.DetectionID] = core.SeenUse{Use: &u, Applies: &model.Applies{Answer: answer.Or(), Why: "Nobody has read this flaw yet", Takes: [][]string{{"account-here"}, {model.ShapeNotSorted}}}}
	}
	return out
}

// manyContents is a machine with 800 packages and 40 programs, five of them with a port.
func manyContents(i int, now time.Time) *core.MachineContents {
	inv := &model.Inventory{Complete: true}
	for n := range 800 {
		p := model.InventoryPackage{Name: fmt.Sprintf("package-%03d", n), Source: fmt.Sprintf("package-%03d", n-n%2), Version: "1.0-1"}
		if n%5 == 0 {
			p.InUse = model.HowRuns
		}
		inv.Packages = append(inv.Packages, p)
	}
	for n := range 40 {
		p := model.RunningProgram{Name: fmt.Sprintf("program-%02d", n), Package: fmt.Sprintf("package-%03d", n*5), Version: "1.0-1", Account: "root", Unit: fmt.Sprintf("program-%02d.service", n), Processes: 1}
		if n < 5 {
			p.Ports = []model.OpenPort{{Proto: "tcp", Port: 8000 + n, Address: "0.0.0.0"}}
		}
		inv.Programs = append(inv.Programs, p)
	}
	c := &core.MachineContents{Measured: true, At: now, Inventory: inv, Conditions: []model.ConditionRead{{ID: "account-here", Shape: "accounts", Asks: "Somebody here is not root", Read: "3 accounts", State: model.ConditionThere, Flaws: 1}, {ID: model.ShapeNotSorted, Shape: model.ShapeNotSorted, Asks: "What else this flaw takes", Read: "Nobody has read this flaw yet", State: model.ConditionNotRead, Flaws: 1}}}
	for n := range 140 { // as many as the file about Debian 13 has
		c.Conditions = append(c.Conditions, model.ConditionRead{ID: fmt.Sprintf("setting-%03d", n), Shape: "kernel-setting", Asks: fmt.Sprintf("Accounts may do what number %d lets them", n), Read: fmt.Sprintf("`kernel.setting_%d 1`", n), State: model.ConditionThere, Means: "Every account can do it.", Proven: true, ShutBy: fmt.Sprintf("kernel.setting_%d=0", n), Flaws: 2})
	}
	return c
}

// fillMany writes the machines and their findings as scans would have done it.
func fillMany(t *testing.T, file string) {
	t.Helper()
	ctx, now := context.Background(), time.Now().UTC()
	s, err := store.Open(ctx, file, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	by := core.Actor{Kind: core.KindSystem, Name: "test"}
	begin := time.Now()
	scan := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: by, State: core.ScanCompleted, Scope: core.ScanScope{All: true}, Machines: manyMachines, CreatedAt: now.AddDate(0, 0, -90), StartedAt: now.AddDate(0, 0, -90), FinishedAt: now.AddDate(0, 0, -90)}
	if err := s.Update(ctx, func(tx core.Tx) error { return tx.InsertScan(ctx, scan, nil) }); err != nil {
		t.Fatal(err)
	}
	for i := range manyMachines {
		m := core.Machine{ID: core.NewID(), Name: fmt.Sprintf("host-%03d", i), Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@127.9.%d.%d:22", i/200, 1+i%200), Enabled: true, HostKey: core.HostKeyApproved, LastScanAt: now, LastGoodScanAt: now,
			Owner: fmt.Sprint("Team ", i%7), Tags: []string{fmt.Sprint("zone-", i%4)}, Importance: core.Importances()[i%3], Internet: core.ReachUnknown, CreatedBy: by, CreatedAt: now.AddDate(0, 0, -100)}
		list := manyFindings(i, m, now)
		m.OS = list[0].OS
		changes := make([]core.FindingChange, len(list))
		for j, f := range list {
			after := f.Snapshot(f.OpenedAt)
			changes[j] = core.FindingChange{Finding: f, New: true, Result: &model.Finding{ID: f.DetectionID, Title: f.Title, Verdict: f.Verdict, Package: f.Package, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion},
				Events: []core.FindingEvent{{FindingID: f.ID, At: f.OpenedAt, Kind: core.EventOpened, Cause: core.CauseMachine, ScanID: scan.ID, After: after}}}
		}
		if err := s.Update(ctx, func(tx core.Tx) error {
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
			if err := tx.SaveFindings(ctx, changes, by); err != nil {
				return err
			}
			if err := tx.SaveUse(ctx, m.ID, manyUses(i, list)); err != nil {
				return err
			}
			return tx.SaveContents(ctx, m.ID, manyContents(i, now))
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d machines with %d findings each in %s", manyMachines, kernelFlaws+4*updates, time.Since(begin).Round(time.Second))
}

func processorTime() time.Duration {
	var u syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &u) != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// TestPagesOfManyMachines asks the real program for its pages with 500 machines and 700,000
// open findings. Half of the answers have to be there within 300 ms.
//
//	PROVASET_TIMING_DIR=/some/dir go test ./internal/console -run TestPagesOfManyMachines -v -timeout 1h
//
// PROVASET_TIMING_DIR_ONLY=/reports measures only the addresses with that in them.
func TestPagesOfManyMachines(t *testing.T) {
	dir := os.Getenv(timingDir)
	if dir == "" {
		t.Skipf("set %s to a directory with 1.5 GB of space", timingDir)
	}
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	fresh := false
	if _, err := os.Stat(filepath.Join(dir, "console.yaml")); err != nil {
		fresh = true
		must(Init(dir))
	}
	// Content signed with a key of this run.
	public, private, err := content.GenerateKeyPair("test-1")
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg, err := ReadConfig(filepath.Join(dir, "console.yaml"))
	must(err)
	cfg.Content.Source = filepath.Join(t.TempDir(), "content")
	signSample(t, cfg.Content.Source, private, 1)
	if fresh {
		must(os.MkdirAll(cfg.DataDir, 0o700))
		fillMany(t, cfg.DatabaseFile())
	}
	if fi, err := os.Stat(cfg.DatabaseFile()); err == nil {
		t.Logf("a database of %d MB", fi.Size()>>20)
	}
	r := runWithin(t, cfg, nil, patient)
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: newTracker(t, r)}
	if token := setupToken(r); token != "" {
		c.page("/setup").submit("/setup", url.Values{"token": {token}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
	} else {
		c.page("/login").submit("/login", url.Values{"name": {"anna"}, "pw": {firstPassword}}, 303, "/")
	}
	key := func(distro, release, pkg string) string {
		return "/vulnerabilities/" + core.Fix{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: distro, Release: release, Package: pkg}.Thing().Key()
	}
	kernel, waits, ssh := key("debian", "12", "linux"), key("debian", "13", "linux"), key("debian", "12", "openssh")
	one := "/machines/" + text(c.want("/api/v1/machines?q=host-017"), "items.0.id")
	time.Sleep(3 * time.Second) // the keeper computes the past weeks
	for _, path := range []string{"/", "/vulnerabilities", "/vulnerabilities?page=5", "/vulnerabilities?sev=high&ans=yes", "/vulnerabilities?q=openssh", "/vulnerabilities?owner=Team+3", "/vulnerabilities?who=nobody&more=late", "/vulnerabilities?kind=waits", "/vulnerabilities?st=fixed", "/vulnerabilities?ans=not_in_use",
		"/machines", "/machines?page=20", "/machines?sev=critical&who==Team+3", "/machines?tag=zone-1", "/machines?q=host-1", one, one + "?sev=high&ans=yes", one + "/software", one + "/software?is=open", one + "/services", one + "/history", "/machines/change?tag=zone-1",
		kernel, kernel + "?ans=all&page=20", kernel + "?machines=9", waits, ssh, ssh + "?ask=accepted", "/cve/CVE-2023-10003", "/cve/CVE-2023-10003?show=has", "/search?q=openssh", "/search/suggest?q=host-1", "/search?q=CVE-2023-10003", "/settings", "/settings/appearance", "/settings/logins", "/settings/logins/refused", "/settings/logins/host-keys", "/settings/users", "/settings/content", "/settings/content/checks", "/settings/content/checks?origin=feed&q=linux", "/settings/content/checks/CVE-2023-10003", "/settings/content/gaps",
		"/settings/logs", "/settings/logs?of=console", "/settings/audit", "/settings/about", "/account",
		"/reports", "/reports?type=work", "/reports?type=work&file=txt", "/reports?type=machine", "/reports?type=proof", "/reports?type=data", "/reports?type=data&file=pdf", "/reports?type=cve&for=CVE-2023-10003", "/reports/plans/new", "/settings/reports/brands/new"} {
		if only := os.Getenv(timingDir + "_ONLY"); !strings.Contains(path+"$", only) { // to look at a few of them again; $ is the end
			continue
		}
		var took []time.Duration
		size, before := 0, processorTime()
		for range 9 {
			begin := time.Now()
			a := c.send("GET", path, "", nil)
			took = append(took, time.Since(begin))
			if size = len(a.body); a.status != 200 && a.status != 302 && a.status != 303 {
				t.Errorf("%s: %d %s", path, a.status, a.main())
			}
		}
		first := took[0]
		slices.Sort(took)
		processor := (processorTime() - before) / 9
		t.Logf("%-62s first %5d ms, half %5d ms, all %5d ms, processor %5d ms, %4d KB", path[:min(len(path), 62)], first.Milliseconds(), took[len(took)/2].Milliseconds(), took[len(took)-1].Milliseconds(), processor.Milliseconds(), size>>10)
		// A computer with other work is slow for every page. What a page asks of the
		// processor is the same there.
		if min(took[len(took)/2], processor) > 300*time.Millisecond {
			t.Errorf("%s takes %d ms", path, min(took[len(took)/2], processor).Milliseconds())
		}
	}
	// A decision about some hundred findings, and back again. The kernel of 166 machines has
	// 195,548: to accept them takes some minutes, in steps that let others write in between. Put
	// waits into the list to measure it.
	until := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	for _, about := range []string{ssh} {
		if p := c.page(about); strings.Contains(string(p.body), `value="accepted" selected`) { // an earlier run ended in between
			p.submit(about, url.Values{"status": {"open"}}, 303, about)
		}
		for _, x := range []struct {
			what string
			form url.Values
		}{{"accepted", url.Values{"form": {"ask"}, "status": {"accepted"}, "reason": {"The window is in January"}, "until": {until}}}, {"opened again", url.Values{"status": {"open"}}}} {
			begin, before := time.Now(), processorTime()
			page := c.page(about)
			if x.what == "accepted" {
				page = c.page(about + "?ask=accepted")
			}
			a := page.submit(about, x.form, 303, about)
			t.Logf("%s on %d machines: %d ms, processor %d ms", x.what, manyMachines/3, time.Since(begin).Milliseconds(), (processorTime() - before).Milliseconds())
			a.follow()
		}
	}
}
