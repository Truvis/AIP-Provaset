package report

import (
	"slices"
	"strings"
	"testing"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

func flaw(id string, level model.Level, kev bool, state model.UseState, source, fixed string) model.Finding {
	f := model.Finding{ID: id, Title: "Title of " + id, Kind: model.FindingRows, Verdict: model.VerdictExposed, Priority: level, KEV: kev,
		MatchedRow: &model.Row{Ecosystem: model.EcosystemDeb, Package: source},
		Affected:   []model.AffectedPackage{{Source: source, Package: source, Ecosystem: model.EcosystemDeb, InstalledVersion: "1.0-1", FixedVersion: fixed}}}
	if state != "" {
		f.InUse = &model.Use{State: state, How: model.HowLoaded}
	}
	return f
}

func names(list []model.ToFix) []string {
	var out []string
	for _, x := range list {
		out = append(out, string(x.Kind)+" "+x.Package+" "+string(x.Severity))
	}
	return out
}

func TestToFixOrder(t *testing.T) {
	list := ToFix([]model.Finding{
		// The one critical flaw of this package is in something that is not in use.
		flaw("CVE-2099-0001", model.LevelCritical, false, model.UseOnDisk, "big", "2.0-1"),
		flaw("CVE-2099-0002", model.LevelMedium, false, model.UseNow, "big", "1.5-1"),
		flaw("CVE-2099-0003", model.LevelCritical, false, model.UseOnDisk, "asleep", "2.0-1"),
		flaw("CVE-2099-0004", model.LevelHigh, false, model.UseNotKnown, "unseen", "2.0-1"),
		flaw("CVE-2099-0005", model.LevelLow, true, model.UseNow, "attacked", "2.0-1"),
		flaw("CVE-2099-0006", model.LevelHigh, false, model.UseNow, "waits", ""),
		flaw("CVE-2099-0007", model.LevelHigh, false, "", "nobody-looked", "2.0-1"),
		flaw("CVE-2099-0008", model.LevelMedium, true, model.UseOnDisk, "attacked-on-disk", "2.0-1"),
		flaw("CVE-2099-0009", model.LevelCritical, true, model.UseNotBuilt, "not-there", "2.0-1"),
	}, nil, nil)
	want := []string{"update attacked-on-disk medium", "update attacked low", "update nobody-looked high", "update unseen high", "none waits high", "update big medium", "update asleep critical", "update not-there critical"}
	if got := names(list); !slices.Equal(got, want) {
		t.Errorf("order\n%q\nwant\n%q", got, want)
	}
	for _, x := range list {
		if x.Use.Total() != x.Flaws {
			t.Errorf("%s: %d flaws and %d states", x.Package, x.Flaws, x.Use.Total())
		}
		if x.Package == "big" && (x.Highest != model.LevelCritical || x.FixedVersion != "2.0-1" || x.Flaws != 2 || x.Use.InUse != 1 || x.Use.OnDisk != 1 || x.First[0] != "CVE-2099-0002") {
			t.Errorf("the entry ends all of its flaws, whatever is in use: %+v", x)
		}
		if x.Package == "attacked-on-disk" && (!x.InUseNow || x.Attacked != 1 || x.AttackedUse.OnDisk != 1 || x.AttackedIDs[0] != "CVE-2099-0008") {
			t.Errorf("attackers load a part themselves: %+v", x)
		}
		if x.Package == "not-there" && x.InUseNow {
			t.Errorf("a part that this kernel does not have: %+v", x)
		}
	}
}

func TestToFixKinds(t *testing.T) {
	restart := flaw("CVE-2099-0010", model.LevelHigh, false, model.UseNow, "linux", "6.12.117-1")
	restart.Notes = []string{kernels.Waiting("6.12.117-1")}
	kernel := flaw("CVE-2099-0011", model.LevelHigh, false, model.UseNow, "linux", "6.12.122-1")
	setting := flaw("CVE-2099-0012", model.LevelHigh, false, model.UseNow, "openssh", "")
	paid := flaw("CVE-2099-0013", model.LevelHigh, false, model.UseNow, "vim", "9")
	paid.Affected[0].Subscription, paid.Affected[0].InstalledIsHigher = "Ubuntu Pro", true
	eol := model.Finding{ID: model.PlatformEOLID, Kind: model.FindingPlatform, Verdict: model.VerdictExposed, Priority: model.LevelHigh, Title: model.PlatformEOLTitle}
	possible := flaw("CVE-2099-0014", model.LevelCritical, false, "", "device", "2")
	possible.Verdict = model.VerdictPotential
	open := flaw("CVE-2099-0015", model.LevelHigh, false, "", "pam", "")
	open.Verdict = model.VerdictVersionUnknown
	users := func(source, _ string) ([]string, model.Reach, bool) {
		if source == "openssl" {
			return []string{"nginx"}, model.ReachAll, false
		}
		return nil, "", false
	}
	list := ToFix([]model.Finding{restart, kernel, setting, paid, eol, possible, open, flaw("CVE-2099-0016", model.LevelHigh, false, model.UseNow, "openssl", "3")}, func(id string) bool { return id == "CVE-2099-0012" }, users)
	got := map[string]model.ToFix{}
	for _, x := range list {
		got[string(x.Kind)+" "+x.Package] = x
	}
	if len(list) != 7 || got["restart linux"].Restart != model.StartMachine || got["update linux"].Restart != model.StartMachine || !got["update linux"].Kernel || got["setting openssh"].First[0] != "CVE-2099-0012" ||
		got["subscription vim"].Subscription != "Ubuntu Pro" || !got["subscription vim"].InstalledIsHigher || got["release "].Title != model.PlatformEOLTitle || !got["update device"].Possible {
		t.Errorf("%q", names(list))
	}
	if x := got["update openssl"]; x.Restart != model.StartPrograms || x.Reach != model.ReachAll || !slices.Equal(x.Programs, []string{"nginx"}) {
		t.Errorf("who uses it: %+v", x)
	}
	if last := list[len(list)-1]; !last.Possible {
		t.Errorf("what is only possible stands last: %q", names(list))
	}
}

// The first lines about a machine are what there is to do. No CVE stands above them.
func TestTableBeginsWithWhatToDo(t *testing.T) {
	findings := []model.Finding{flaw("CVE-2099-0001", model.LevelCritical, true, model.UseNow, "linux", "2.0-1"), flaw("CVE-2099-0002", model.LevelHigh, false, model.UseOnDisk, "linux", "2.0-1")}
	rep := &model.Report{Targets: []model.TargetReport{{Target: "ssh://a@b", Transport: "ssh", FactsSummary: &model.FactsSummary{Packages: 3}, Findings: findings, ToFix: ToFix(findings, nil, nil),
		Inventory: &model.Inventory{Programs: []model.RunningProgram{{Name: "nginx\x1b[2J", Package: "nginx", Processes: 1, Ports: []model.OpenPort{{Proto: "tcp", Address: "::", Port: 80}}}}}}}}
	var b, all strings.Builder
	if err := WriteTable(&b, rep); err != nil {
		t.Fatal(err)
	}
	text := b.String()
	if at, cve := strings.Index(text, "update linux 1.0-1 to 2.0-1"), strings.Index(text, "CVE-"); at < 0 || cve >= 0 {
		t.Errorf("a CVE before what to do, or nothing to do:\n%s", text)
	}
	for _, want := range []string{"1, 1 in use", "linux, 2 flaws: 1 in parts that are loaded or built in, 1 in parts on the disk that are not loaded. One update ends all of them", "[::]:80/tcp"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Error("a control character of a machine reaches the terminal")
	}
	if err := WriteTableWith(&all, rep, TableOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CVE-2099-0001  in use", "CVE-2099-0002  on disk"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("%q is missing in\n%s", want, all.String())
		}
	}
}
