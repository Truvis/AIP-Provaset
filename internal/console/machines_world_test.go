package console

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/content"
	"provaset/internal/model"
)

// worldMachine is a machine that lies in the store as a scan has left it. The sample of the
// demo has none of these cases, and on a real machine each of them is common.
type worldMachine struct {
	name   string
	change func(*core.Machine)
	flaws  []worldFlaw
	have   *model.Inventory
}

type worldFlaw struct {
	id, pkg string
	kind    core.FixKind
	level   model.Level
}

// aWorld stores machines with their findings and starts the real program on them. It returns
// the address of each.
func aWorld(t *testing.T, machines []worldMachine) (*client, map[string]string) {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	must(Init(dir))
	public, private, err := content.GenerateKeyPair("test-1")
	must(err)
	data, _ := json.Marshal(public)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg, err := ReadConfig(filepath.Join(dir, "console.yaml"))
	must(err)
	cfg.Content.Source = filepath.Join(t.TempDir(), "content")
	signSample(t, cfg.Content.Source, private, 1)
	must(os.MkdirAll(cfg.DataDir, 0o700))

	now, ctx := time.Now().UTC(), context.Background()
	s, err := store.Open(ctx, cfg.DatabaseFile(), store.Options{})
	must(err)
	by := core.Actor{Kind: core.KindSystem, Name: "test"}
	scan := core.Scan{ID: core.NewID(), Kind: core.KindScan, Trigger: core.TriggerManual, RequestedBy: by, State: core.ScanCompleted, Scope: core.ScanScope{All: true}, Machines: len(machines), CreatedAt: now.Add(-time.Hour), StartedAt: now.Add(-time.Hour), FinishedAt: now.Add(-30 * time.Minute)}
	at := map[string]string{}
	var stored []core.Machine
	var targets []core.ScanTarget
	for i, x := range machines {
		m := core.Machine{ID: core.NewID(), Name: x.name, Kind: core.AccessSSH, Target: fmt.Sprintf("ssh://provaset@10.9.0.%d:22", 1+i), Enabled: true, HostKey: core.HostKeyApproved, LastScanAt: now.Add(-40 * time.Minute), LastGoodScanAt: now.Add(-40 * time.Minute),
			Owner: "Platform", Tags: []string{}, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: by, CreatedAt: now.AddDate(0, 0, -20), OS: "Debian GNU/Linux 12 (bookworm)", VersionState: core.VersionFull, Access: core.AccessState{Level: core.AccessFull}}
		if x.change != nil {
			x.change(&m)
		}
		at[m.Name] = "/machines/" + m.ID
		state := core.TargetCompleted
		if m.LastError != "" {
			state = core.TargetFailed
		}
		stored = append(stored, m)
		targets = append(targets, core.ScanTarget{ScanID: scan.ID, Position: i, Turn: i, Machine: m.Ref(), Target: m.Target, State: state, Error: m.LastError, ErrorKind: m.Access.ErrorKind, Access: m.Access.Level, StartedAt: now.Add(-time.Hour), FinishedAt: now.Add(-40 * time.Minute), OS: m.OS, VersionState: m.VersionState})
	}
	must(s.Update(ctx, func(tx core.Tx) error {
		for _, m := range stored {
			if err := tx.InsertMachine(ctx, m); err != nil {
				return err
			}
		}
		return tx.InsertScan(ctx, scan, targets)
	}))
	for i, x := range machines {
		m := stored[i]
		must(s.Update(ctx, func(tx core.Tx) error {
			mark := core.ScanMark{At: m.LastGoodScanAt, ScanID: scan.ID, OS: m.OS, Access: core.AccessState{Level: core.AccessFull}, OldPrograms: m.OldPrograms, Versions: core.VersionCheck{State: m.VersionState, Files: []string{}, NotChecked: []model.NotChecked{}, Reasons: []string{}}}
			if m.Versions != nil {
				mark.Versions = *m.Versions
			}
			if err := tx.MarkScanned(ctx, m.ID, mark); err != nil || m.LastError == "" {
				return err
			}
			return tx.MarkScanned(ctx, m.ID, core.ScanMark{At: m.LastScanAt, ScanID: scan.ID, Error: m.LastError, Access: m.Access})
		}))
		var changes []core.FindingChange
		uses := map[string]core.SeenUse{}
		for _, f := range x.flaws {
			opened := now.AddDate(0, 0, -10)
			y := core.Finding{ID: core.NewID(), Machine: m.Ref(), Kind: m.Kind, OS: m.OS, DetectionID: f.id, Title: "Flaw in " + f.pkg, State: core.FindingOpen, Status: core.FindingOpen, Verdict: model.VerdictExposed, Origin: core.OriginFeed, Basis: model.BasisUnconditional, Severity: f.level, Priority: f.level, Tier: model.TierT2, Package: f.pkg, InstalledVersion: "1.0-1", FixedVersion: "1.1-1",
				Fix: core.Fix{Kind: f.kind, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: f.pkg}, FirstSeenAt: opened, OpenedAt: opened, LastSeenAt: now, LastScanID: scan.ID, Work: core.Work{State: core.WorkNone}, DetectionSHA256: strings.Repeat("a", 64)}
			if f.kind == core.FixNone {
				y.FixedVersion = ""
			}
			if f.kind == core.FixSetting {
				y.Origin, y.Basis, y.Tier = core.OriginDetection, model.BasisConditionMet, model.TierT1
			}
			uses[f.id] = core.SeenUse{Use: &model.Use{State: model.UseNow, How: model.HowRuns, Part: "sshd"}}
			changes = append(changes, core.FindingChange{Finding: y, New: true, Result: &model.Finding{ID: y.DetectionID, Title: y.Title, Verdict: y.Verdict, Package: y.Package, InstalledVersion: y.InstalledVersion, FixedVersion: y.FixedVersion},
				Events: []core.FindingEvent{{FindingID: y.ID, At: opened, Kind: core.EventOpened, Cause: core.CauseMachine, ScanID: scan.ID, After: y.Snapshot(opened)}}})
		}
		must(s.Update(ctx, func(tx core.Tx) error {
			if err := tx.SaveFindings(ctx, changes, by); err != nil || x.have == nil {
				return err
			}
			if err := tx.SaveUse(ctx, m.ID, uses); err != nil {
				return err
			}
			return tx.SaveContents(ctx, m.ID, &core.MachineContents{Measured: true, At: m.LastGoodScanAt, ScanID: scan.ID, Inventory: x.have})
		}))
	}
	must(s.Close())
	r := runWithin(t, cfg, nil, patient)
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: newTracker(t, r)}
	c.page("/setup").submit("/setup", map[string][]string{"token": {setupToken(r)}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
	return c, at
}

// TestNoMachineLooksCleanThatIsNot: what waits, what nobody has rated, what was not compared and
// what somebody has accepted are said on every page of a machine and in the list, and zeros stand
// only where somebody has looked.
func TestNoMachineLooksCleanThatIsNot(t *testing.T) {
	sshd := model.RunningProgram{Name: "sshd", Package: "openssh-server", Version: "1:9.2p1-2", Account: "root", Processes: 1, Unit: "ssh.service", Ports: []model.OpenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 22}}}
	pack := func(name, source, version string) model.InventoryPackage {
		return model.InventoryPackage{Name: name, Source: source, Version: version, Arch: "amd64"}
	}
	inv := func(more ...model.InventoryPackage) *model.Inventory {
		return &model.Inventory{Complete: true, Programs: []model.RunningProgram{sshd}, Packages: append([]model.InventoryPackage{pack("bash", "", "5.2"), pack("libssl3", "openssl", "3.0.11"), pack("openssh-server", "openssh", "1:9.2p1-2")}, more...)}
	}
	now := time.Now().UTC()
	old := inv()
	old.Programs[0].Old, old.Programs[0].OldFile, old.Packages[2].Old, old.Packages[2].InUse = true, true, true, model.HowRuns
	many := inv()
	var flaws []worldFlaw
	for n := range 60 {
		kind := core.FixUpdate
		if n%2 == 1 {
			kind = core.FixNone
		}
		name := fmt.Sprintf("package-%02d", n)
		many.Packages = append(many.Packages, pack(name, "", "1.0"))
		flaws = append(flaws, worldFlaw{fmt.Sprintf("CVE-2026-%d", 2000+n), name, kind, model.LevelHigh})
	}
	c, where := aWorld(t, []worldMachine{
		{name: "a-clean", have: inv()},
		{name: "b-waits", have: inv(), flaws: []worldFlaw{{"CVE-2026-1001", "openssl", core.FixNone, model.LevelCritical}}},
		{name: "c-blind", have: inv(), change: func(m *core.Machine) {
			m.VersionState, m.Versions = core.VersionNone, &core.VersionCheck{State: core.VersionNone, Platform: "debian 14", Reasons: []string{}}
		}},
		{name: "d-part", have: inv(pack("php7.4", "", "7.4.33")), change: func(m *core.Machine) {
			m.VersionState = core.VersionPartial
			m.Versions = &core.VersionCheck{State: core.VersionPartial, Platform: "debian 12", NotCheckedN: 1, NotChecked: []model.NotChecked{{Package: "php7.4", Reason: "Debian 12 does not have it."}}, Reasons: []string{}}
		}},
		{name: "e-accepted", have: inv(), flaws: []worldFlaw{{"CVE-2026-1002", "openssl", core.FixUpdate, model.LevelCritical}}},
		{name: "f-not-rated", have: inv(), flaws: []worldFlaw{{"CVE-2026-1010", "openssl", core.FixUpdate, model.LevelUnknown}}},
		{name: "g-two-kinds", have: inv(), flaws: []worldFlaw{{"CVE-2026-1011", "openssh", core.FixUpdate, model.LevelLow}, {"CVE-2026-1012", "openssh", core.FixSetting, model.LevelCritical}}},
		{name: "h-failed", have: inv(), change: func(m *core.Machine) {
			m.LastGoodScanAt, m.LastError, m.Access = now.AddDate(0, 0, -3), "login refused", core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorLogin}
		}},
		{name: "i-paused", have: inv(), change: func(m *core.Machine) { m.Enabled, m.DisabledAt, m.LastGoodScanAt = false, now, now.AddDate(0, 0, -3) }},
		{name: "j-old", have: old, change: func(m *core.Machine) { m.OldPrograms = core.WithOldOf(nil, old) }},
		{name: "k-public", have: inv(), change: func(m *core.Machine) { m.Target = "ssh://provaset@203.0.113.9:22" }},
		{name: "l-many", have: many, flaws: flaws},
	})
	list := c.page("/machines")
	for name, words := range map[string]string{"b-waits": `aria-label="1 waiting"`, "f-not-rated": `aria-label="1 not rated"`, "a-clean": `aria-label="Nothing to fix"`} {
		_, rest, _ := strings.Cut(string(list.body), ">"+name+"</a>")
		if line, _, _ := strings.Cut(rest, "</tr>"); !strings.Contains(line, words) {
			t.Errorf("%s has no %s: %s", name, words, line)
		}
	}
	for _, name := range []string{"c-blind", "h-failed", "i-paused"} { // nobody has looked, and nobody reads zeros
		_, rest, _ := strings.Cut(string(list.body), ">"+name+"</a>")
		if line, _, _ := strings.Cut(rest, "</tr>"); strings.Contains(line, `class="scale"`) {
			t.Errorf("%s has zeros: %s", name, line)
		}
		if a := c.page(where[name]); strings.Contains(string(a.body), `<div class="mid">`) {
			t.Errorf("%s has zeros in its head", name)
		}
	}
	if b := strings.Index(string(list.body), ">b-waits</a>"); b > strings.Index(string(list.body), ">a-clean</a>") {
		t.Error("a machine with something that waits stands below one with nothing")
	}
	c.page("/machines?sev=unknown", "f-not-rated", "Not rated 1").hasNot("a-clean")
	c.page(where["f-not-rated"], "Not rated")
	c.page(where["j-old"], "An update waits for a restart: sshd")
	c.page("/machines?restart=true", "j-old", "Restart needed")

	// The software: "None" is said of what was compared, and of nothing else.
	software := func(name string, words ...string) answer { return c.page(where[name]+"/software", words...) }
	software("a-clean", "None")
	software("c-blind", "Not compared", "no version data").hasNot("None")
	software("d-part", "1 installed package could not be compared with the version data: php7.4.", "php7.4 7.4.33 Not seen Not compared", "None")
	software("g-two-kinds", "openssh-server: Critical 2 to fix")
	software("j-old", "The old version still runs")
	open, _ := at(c.want("/api/v1/findings?machine="+strings.TrimPrefix(where["e-accepted"], "/machines/")+"&state=open"), "items").([]any)
	for _, x := range open {
		c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "accepted_risk", "scope": "finding", "ids": []string{text(x, "id")}, "reason": "Only the lab can reach it", "expires_at": now.AddDate(0, 0, 30).Format(time.DateOnly)}, 201)
	}
	software("e-accepted", "libssl3: Accepted")

	c.page(where["j-old"]+"/services", "Restart sshd", "Older than")
	c.page(where["k-public"]+"/services", "Everybody in the internet", "If no firewall stops it")
	// What waits is named on every page of the list, and not only behind the last one.
	c.page(where["l-many"], "1 to 25 of 30", "30 packages wait for an update from Debian")
}
