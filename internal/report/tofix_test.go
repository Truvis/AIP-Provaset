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

// Two installations of one program are one entry, and it names both directories: who updates
// the first one alone is not done. Each entry says in words how it is used or why nobody knows.
func TestTableNamesPlacesAndReasons(t *testing.T) {
	twice := flaw("CVE-2099-0021", model.LevelHigh, true, "", "confluence", "8.5.31")
	twice.Affected[0].Place, twice.Affected[0].Ecosystem = "/opt/b", model.EcosystemProgram
	twice.Affected = append(twice.Affected, twice.Affected[0], twice.Affected[0])
	twice.Affected[1].Place = "/opt/a"
	twice.InUse = &model.Use{State: model.UseOnDisk, How: model.HowNotRunning}
	with := func(id, source string, u model.Use) model.Finding {
		f := flaw(id, model.LevelHigh, false, "", source, "2")
		f.InUse = &u
		return f
	}
	findings := []model.Finding{twice, with("CVE-2099-0022", "curl", model.Use{State: model.UseNow, How: model.HowScheduled, Part: "curl"}), with("CVE-2099-0023", "realmd", model.Use{State: model.UseCanStart, How: model.HowAnyAccount, Part: "realmd"}),
		with("CVE-2099-0024", "git", model.Use{State: model.UseNotKnown, How: model.HowNamed, Part: "deploy.sh"}), with("CVE-2099-0025", "binutils", model.Use{State: model.UseOnDisk, How: model.HowNotRunning})}
	list := ToFix(findings, nil, nil)
	if len(list) != 5 || !slices.Equal(list[0].Places, []string{"/opt/a", "/opt/b"}) || list[0].Flaws != 1 || !list[0].InUseNow {
		t.Errorf("%d entries, the first is %+v", len(list), list[0])
	}
	if order := names(list); order[4] != "update binutils high" {
		t.Errorf("what every account can start counts, and what rests stands last: %q", order)
	}
	var b strings.Builder
	if err := WriteTable(&b, &model.Report{Targets: []model.TargetReport{{Target: "ssh://a@b", Transport: "ssh", FactsSummary: &model.FactsSummary{Packages: 5}, Findings: findings, ToFix: list}}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"update confluence 1.0-1 to 8.5.31 in 2 places: /opt/a, /opt/b", "Cron or a timer starts it: curl", "Every account can start it with more rights: realmd", "Not known, something that starts on its own names it: deploy.sh",
		"IN USE, CAN BE STARTED, or not known: 4 things", "NOT RUNNING WHEN WE LOOKED: 1 thing", "Not running when we looked\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q is missing in\n%s", want, b.String())
		}
	}
	if strings.Contains(strings.ToLower(b.String()), "not in use") {
		t.Errorf("nobody knows that something is not in use:\n%s", b.String())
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
	for _, want := range []string{"1, 1 in use", "linux, 2 flaws: 1 in parts that are loaded or built in, 1 in parts on the disk that were not loaded. One update ends all of them", "[::]:80/tcp"} {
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
