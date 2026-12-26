package web

import (
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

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
		mark("silent", func(m *core.MachineMark) { m.Uncovered, m.Versions = true, core.VersionUndecided }),
		mark("unread", func(m *core.MachineMark) { m.Uncovered, m.Versions = true, core.VersionUnread }),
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
		"silent":   {false, true, "", "The server shows no version"},
		"unread":   {false, true, "", "The packages or the release could not be read"},
		"off":      {true, false, "", "No answer on port 22. From 24 December 2026: openssh exposed."},
		"quiet":    {true, false, "", "No answer on port 22."},
		"new":      {true, false, "", "host key"},
	} {
		if m := got[name]; m.Unchecked != want.unchecked || m.Uncovered != want.uncovered || m.Shown != want.shown || !strings.Contains(m.Found, want.found) {
			t.Errorf("%s: %+v", name, m)
		}
	}
}
