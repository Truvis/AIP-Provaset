package web

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

func TestOverview(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/").has(t, 200, "16 findings are exposed on 14 of 41 machines.", "Start with the 4 that attackers are known to use. 6 machines were not checked, so the real number may be higher.",
		"4 known exploited", "All 16 updates", "legacy-billing-02", "Compare the two keys", "2 more machines were read less well than before.", "Exposed 13", "Why the number moved in 7 days", "Scan all machines")
	v.as("l.costa") // a viewer reads everything and is offered no change
	v.get("/").hasNot(t, "Scan all machines", "New report")
	visit(t, demo.Options{Size: demo.Large}, "j.hale").get("/").has(t, 200, "54 findings are exposed on 50 of 500 machines.", "3,258 findings by version", "One mark is one machine", "38 of 500 not checked")
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/").has(t, 200, "1 of 3 machines is checked", "Your machines", "The chart starts tomorrow.")
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/").has(t, 200, "Nothing is known yet. Add the first machine.")
	visit(t, demo.Options{Stale: true}, "j.hale").get("/").has(t, 200, "The detection content is 9 days old.")
}

// TestNamedMachines: the small overview calls a machine by its state. One that
// has no current answer is never drawn as one without findings, whatever was
// known before, and neither is one that was compared in part.
func TestNamedMachines(t *testing.T) {
	at := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	x := core.PackageMark{Package: "openssh", Verdict: model.VerdictExposed}
	mark := func(name string, f func(*core.MachineMark)) core.MachineMark {
		m := core.MachineMark{Machine: core.MachineRef{ID: name, Name: name}, Checked: true, LastGoodScanAt: at}
		f(&m)
		return m
	}
	marks := []core.MachineMark{
		mark("clean", func(*core.MachineMark) {}),
		mark("exposed", func(m *core.MachineMark) { m.Packages = []core.PackageMark{x} }),
		mark("both", func(m *core.MachineMark) {
			m.Packages, m.ByVersion = []core.PackageMark{x, {Package: "pam", Verdict: model.VerdictVersionUnknown}, {Package: "xz-utils", Verdict: model.VerdictVersionUnknown}}, 347
		}),
		mark("versions", func(m *core.MachineMark) {
			m.Packages, m.ByVersion = []core.PackageMark{{Package: "pam", Verdict: model.VerdictVersionUnknown}}, 290
		}),
		mark("part", func(m *core.MachineMark) { m.Uncovered = true }),
		mark("off", func(m *core.MachineMark) { m.Checked, m.Packages = false, []core.PackageMark{x} }),
		mark("quiet", func(m *core.MachineMark) { m.Checked = false }),
		mark("new", func(m *core.MachineMark) { m.Checked, m.LastGoodScanAt = false, time.Time{} }),
	}
	var o core.Overview
	for _, name := range []string{"off", "quiet"} {
		o.Issues = append(o.Issues, core.MachineIssue{Machine: core.MachineRef{ID: name, Name: name}, Trouble: core.TroubleNoAnswer, Port: 22, Step: core.StepDone, LastGoodScanAt: at})
	}
	o.Issues = append(o.Issues, core.MachineIssue{Machine: core.MachineRef{ID: "new", Name: "new"}, Trouble: core.TroubleKeyWaits, Step: core.StepHostKey})
	got := map[string]namedMachine{}
	for _, m := range named(core.Principal{}, at.Add(24*time.Hour), o, marks) {
		got[m.Host.Name] = m
	}
	for name, want := range map[string]struct {
		unchecked, uncovered bool
		shown, found         string
	}{
		"clean":    {false, false, "", "Every check ran, and nothing is open."},
		"exposed":  {false, false, "exposed", "Found in openssh."},
		"both":     {false, false, "exposed", "Found in openssh. Version unknown: pam and xz-utils. 347 findings by version."},
		"versions": {false, false, "exposed_by_version", "290 findings by version. Version unknown: pam."},
		"part":     {false, true, "", "Nothing is open in what could be compared."},
		"off":      {true, false, "", "No answer on port 22. From 24 December 2026: openssh exposed."},
		"quiet":    {true, false, "", "No answer on port 22."},
		"new":      {true, false, "", "host key"},
	} {
		if m := got[name]; m.Unchecked != want.unchecked || m.Uncovered != want.uncovered || m.Shown != want.shown || !strings.Contains(m.Found, want.found) {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

// versionsOverview changes the numbers of the findings by version alone.
type versionsOverview struct {
	core.Dashboard
	updates, closed int
}

func (d versionsOverview) Overview(ctx context.Context, p core.Principal) (core.Overview, error) {
	o, err := d.Dashboard.Overview(ctx, p)
	o.Counts = slices.DeleteFunc(slices.Clone(o.Counts), func(c core.FindingCount) bool { return c.Verdict == core.ExposedByVersion })
	o.Counts = append(o.Counts, core.FindingCount{Status: core.FindingOpen, Verdict: core.ExposedByVersion, Priority: model.LevelLow, N: 499})
	o.UpdatesByVersion, o.VersionsWithUpdate = d.updates, d.closed
	return o, err
}

// The overview never says that updates close what has no fix.
func TestOverviewCountsWhatUpdatesClose(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	for want, d := range map[string]versionsOverview{
		"Behind these stand 499 findings by version alone, closed by 3 updates.":         {updates: 3, closed: 499},
		"Behind these stand 499 findings by version alone. 1 update closes 332 of them.": {updates: 1, closed: 332},
		"Behind these stand 499 findings by version alone, and no update closes them.":   {},
	} {
		d.Dashboard = services.Dashboard
		v.s.opts.Services.Dashboard = d
		v.get("/").has(t, 200, want)
	}
}

// oldMachines are machines on which sshd runs since before its update.
type oldMachines struct{ core.Machines }

func (m oldMachines) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	x, err := m.Machines.Get(ctx, p, id)
	x.OldPrograms = []core.OldProgram{{Name: "sshd", Unit: "ssh.service" + demo.Hostile}}
	return x, err
}

type oldOverview struct{ core.Dashboard }

func (d oldOverview) Overview(ctx context.Context, p core.Principal) (core.Overview, error) {
	o, err := d.Dashboard.Overview(ctx, p)
	o.Machines.WaitForRestart = 2
	return o, err
}

// A package that has the fix is not all: what runs since before the update has
// the old code. The pages say so where they know it, and never that nothing
// keeps the flaw alive.
func TestAnUpdateThatWaitsForARestart(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	closed := v.get("/findings/closed").Body
	m := regexp.MustCompile(`href="(/findings/[a-z2-7]{26})[?"]`).FindStringSubmatch(closed)
	if m == nil {
		t.Fatal("the sample has no closed finding")
	}
	v.get(m[1]).has(t, 200, "A program that runs since before the update has the old code until it is restarted.")
	host := regexp.MustCompile(`href="(/machines/[a-z2-7]{26})"`).FindStringSubmatch(v.get("/machines").Body)
	v.s.opts.Services.Machines = oldMachines{services.Machines}
	v.get(m[1]).has(t, 200, "An update waits for a restart: sshd (ssh.service", "What runs has the old code until then.")
	v.checkPage(v.get(host[1]).has(t, 200, "An update waits for a restart: sshd (ssh.service"))
	v.get("/").hasNot(t, "since before its update")
	v.s.opts.Services.Dashboard = oldOverview{services.Dashboard}
	v.checkPage(v.get("/").has(t, 200, "On 2 machines a program runs since before its update. See what waits for a restart"))
	v.get("/machines?restart=true").has(t, 200, "Update: Waits for a restart")
}
