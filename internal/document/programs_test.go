package document

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

func answer(t *testing.T, v any) Answer {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Answer{State: StateOK, Value: raw}
}

// lines writes the parts and what is unknown about programs, one line for each.
func lines(f *model.Facts) (parts, unknown []string) {
	for _, p := range f.Parts {
		s := p.Name + " " + p.Version
		if p.Version == "" {
			s = p.Name + " ?"
		}
		if p.Instance != "" {
			s += " [" + p.Instance + "]"
		}
		if p.Patches != nil {
			s += " no patch"
		}
		parts = append(parts, s)
	}
	for _, u := range f.Unknown {
		if strings.HasPrefix(u.Path, "parts") {
			unknown = append(unknown, strings.TrimPrefix(u.Path, "parts.windows-program."))
		}
	}
	slices.Sort(parts)
	slices.Sort(unknown)
	return parts, slices.Compact(unknown)
}

// The machine has one of everything. Its file was written by the recorder from invented
// answers (scripts/windows/tests), and not by a real Windows.
func TestProgramsOfARecordedMachine(t *testing.T) {
	f := load(t, "server-2022-programs").Facts("x")
	parts, unknown := lines(f)
	want := []string{
		"7-zip 23.01.00.0", "7-zip 24.08", "acrobat-11 11.0.23", "apex-one 14.0.0.14039", "app-installer 1.15.10010.0", "backup-exec-agent 21.0.1200.1204", "defender-engine 1.1.26030.1", "defender-platform 4.18.26030.3011",
		"dell-dbutil 2.3", "dotnet-framework 4.8 [windows-server-2022 windows-x64 3.5+4.8]", "dotnet-framework 4.8 [windows-server-2022 windows-x64 4.8]", "dotnet-runtime 6.0.36", "dotnet-runtime 8.0.7", "exchange-15.2 15.2.1748.37",
		"flash-player 32.0.0.465", "intel-iqvw64 1.3.0.7", "kaseya-vsa ?", "moveit-transfer 15.0.0.49", "mssql-2017 ? [instance 3]", "mssql-2019 15.0.4420.2 [instance 1]", "mssql-2022 16.0.1110.1 [instance 2]",
		"office-2016-excel 16.0.5469.1000", "office-2016-word 16.0.5569.1003", "office-equation-editor 2000.11.9.0", "prtg ?", "screenconnect 23.9.7.8804", "screenconnect-client 25.2.4.9229", "sharepoint-2019 16.0.10417.20198",
		"smartermail 100.0.9406.16812", "teamviewer ?", "telerik-ui 2013.2.717.40", "telerik-ui 2016.1.225.45 no patch", "veeam-backup-replication 12.1.1.56", "visual-studio 17.14.3", "winrar 6.11.0", "wps-office 12.2.0.13201",
	}
	if !slices.Equal(parts, want) {
		t.Errorf("the programs are\n%s\nwant\n%s", strings.Join(parts, "\n"), strings.Join(want, "\n"))
	}
	// One entry of the 64 bit list was refused, so nobody can say that anything is not there.
	for _, w := range []string{"parts.windows-program", "office-2016-outlook", "sharepoint-2019", "wps-office", "dotnet-runtime", "telerik-ui"} {
		if !slices.Contains(unknown, w) {
			t.Errorf("%s is not named as unknown: %v", w, unknown)
		}
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"MARKER", "ustermann", "MUSTERMANN", "S-1-5-21", "inetpub", `:\\`} {
		if strings.Contains(string(raw), word) {
			t.Errorf("the facts hold %q", word)
		}
	}
}

func TestVersionsGetTheFormOfTheRows(t *testing.T) {
	for _, c := range []struct{ id, list, want string }{
		{"moveit-transfer", "2023.0.1", "moveit-transfer 15.0.1"}, {"moveit-transfer", "15.0.1", "moveit-transfer 15.0.1"}, // 2023.0 and 15.0 are the same
		{"whatsup-gold", "2024.0.2", "whatsup-gold 24.0.2"}, {"whatsup-gold", "23.1.3", "whatsup-gold 23.1.3"},
		{"smartermail", "9511", "smartermail 100.0.9511"}, {"smartermail", "100.0.9511", "smartermail 100.0.9511"}, {"smartermail", "17.0", "smartermail 17.0"},
		{"backup-exec", "21.0.1200", "backup-exec ?"}, {"backup-exec", "21.0.1200.1930", "backup-exec 21.0.1200.1930"}, {"backup-exec", "22.0.1193", "backup-exec 22.0.1193"},
		{"kaseya-vsa", "7.0.0.0", "kaseya-vsa ?"}, {"acrobat", "21.001.20150", "acrobat 21.001.20150"}, {"acrobat", "20.005.30516", "acrobat-2020 20.005.30516"}, {"acrobat-2017", "2017.011.30194", "acrobat-2017 17.011.30194"}, {"7-zip", "24.08.00.0", "7-zip 24.08.00.0"},
	} {
		d := altered(load(t, "server-2022-administrator"), "programs.list_64", answer(t, programList{Programs: []listedProgram{{Program: c.id, Version: c.list}}}))
		if parts, _ := lines(d.Facts("x")); !slices.Contains(parts, c.want) {
			t.Errorf("%s %s: %v", c.id, c.list, parts)
		}
	}
	for file, want := range map[string]string{"2019.150.4420.2": "15.0.4420.2", "2014.120.6449.1": "12.0.6449.1", "15.0.4420.2": "15.0.4420.2", "2019.15.1.1": "", "2019.151.1.1": ""} {
		if got, why := sqlVersion(file); got != want || (got == "") != (why != "") {
			t.Errorf("%s: %q %q", file, got, why)
		}
	}
}

// Word is new and Excel is old, and Office that updates itself is another program.
func TestOffice(t *testing.T) {
	base := load(t, "server-2022-administrator")
	for _, c := range []struct {
		version string
		kinds   []string
		want    string
	}{
		{"16.0.19328.20190", []string{"subscription"}, "microsoft-365-apps 16.0.19328.20190"},
		{"16.0.19328.20190", []string{"retail-2021"}, "microsoft-365-apps 16.0.19328.20190"},
		{"16.0.14334.20906", []string{"volume-2021"}, "office-ltsc-2021 16.0.14334.20906"},
		// A Visio with a volume licence beside a subscription: all programs have the build of the subscription.
		{"16.0.19328.20190", []string{"subscription", "volume-2021"}, "microsoft-365-apps 16.0.19328.20190"},
		{"16.0.17932.20976", []string{"volume-2024"}, "office-ltsc-2024 16.0.17932.20976"},
		{"16.0.10417.20083", []string{"volume-2019"}, "office-2019 16.0.10417.20083"},
	} {
		d := altered(altered(base, "programs.office_c2r", answer(t, c.version)), "programs.office_c2r_kinds", answer(t, c.kinds))
		if parts, _ := lines(d.Facts("x")); !slices.Contains(parts, c.want) {
			t.Errorf("%s %v: %v", c.version, c.kinds, parts)
		}
	}
	d := altered(altered(base, "programs.office_c2r", answer(t, "16.0.19328.20190")), "programs.office_c2r_kinds", Answer{State: StateRefused})
	if parts, _ := lines(d.Facts("x")); !slices.Contains(parts, "microsoft-365-apps ?") {
		t.Error(parts)
	}
	d = altered(base, "programs.office_word", answer(t, "16.0.19328.20190"))
	if parts, _ := lines(d.Facts("x")); !slices.Contains(parts, "office-2016-word ?") {
		t.Errorf("a file of another Office is taken for Word 2016: %v", parts)
	}
}

func TestDotnetAndVisualStudio(t *testing.T) {
	base := load(t, "server-2022-administrator")
	for release, want := range map[int][]string{533320: {"4.8.1"}, 528449: {"4.8"}, 461814: nil /* never on Server 2022 */, 378389: nil} {
		parts, unknown := lines(altered(base, "rights.net_framework", answer(t, release)).Facts("x"))
		found := slices.DeleteFunc(parts, func(s string) bool { return !strings.HasPrefix(s, "dotnet-framework") })
		if len(want) == 0 && (len(found) > 0 || !slices.Contains(unknown, "dotnet-framework")) || len(want) > 0 && (len(found) != 2 || !strings.HasSuffix(found[1], "windows-x64 "+want[0]+"]")) {
			t.Errorf("%d: %v %v", release, found, unknown)
		}
	}
	// An older Windows has a branch for each package of that time.
	parts, _ := lines(altered(load(t, "server-2019"), "rights.net_framework", answer(t, 461814)).Facts("x"))
	if found := slices.DeleteFunc(parts, func(s string) bool { return !strings.HasPrefix(s, "dotnet-framework") }); len(found) != 2 || !strings.HasSuffix(found[0], "windows-x64 3.5+4.7.2]") || !strings.HasSuffix(found[1], "windows-x64 4.7.2]") {
		t.Error(found)
	}
	// Microsoft names its updates for Server 2025 only for version 3.5 and 4 together.
	parts, _ = lines(load(t, "server-2025-hotpatch").Facts("x"))
	if found := slices.DeleteFunc(parts, func(s string) bool { return !strings.HasPrefix(s, "dotnet-framework") }); len(found) != 1 || !strings.Contains(found[0], "[windows-server-2025 windows-core-x64 3.5+") {
		t.Error(found)
	}
	for version, want := range map[string]string{"17.14.3": "visual-studio 17.14.3", "17.14.36203.30": "visual-studio ?"} {
		if parts, _ := lines(altered(base, "programs.visual_studio", answer(t, []string{version})).Facts("x")); !slices.Contains(parts, want) {
			t.Errorf("%s: %v", version, parts)
		}
	}
}

func TestSharePointAndItsWizard(t *testing.T) {
	base := load(t, "server-2022-administrator")
	for build, name := range map[string]string{"16.0.5565.1001": "sharepoint-2016", "16.0.10417.20198": "sharepoint-2019", "16.0.20326.20440": "sharepoint-se", "15.0.5415.1000": ""} {
		for due, unsure := range map[any]bool{true: true, false: false, nil: true} {
			d := altered(base, "programs.sharepoint", answer(t, build))
			wizard := Answer{State: StateFailed, Why: "NoSetupType"}
			if due != nil {
				wizard = answer(t, due)
			}
			parts, unknown := lines(altered(d, "programs.sharepoint_wizard_due", wizard).Facts("x"))
			if name == "" {
				if slices.ContainsFunc(parts, func(s string) bool { return strings.HasPrefix(s, "sharepoint") }) || len(unknown) != 3 {
					t.Errorf("%s: %v %v", build, parts, unknown)
				}
				continue
			}
			if !slices.Contains(parts, name+" "+build) || slices.Contains(unknown, name) != unsure {
				t.Errorf("%s, wizard due %v: %v, unknown %v", build, due, parts, unknown)
			}
		}
	}
}

// A file of the recorder before 1.2 says nothing about programs, and one of a private PC
// that it did not keep them.
func TestNobodyLookedForPrograms(t *testing.T) {
	d := load(t, "server-2022-administrator")
	old, private := *d, *d
	old.Answers, private.Answers = map[string]Answer{}, map[string]Answer{}
	for id, a := range d.Answers {
		if !strings.HasPrefix(id, "programs.") {
			old.Answers[id], private.Answers[id] = a, a
		} else {
			private.Answers[id] = Answer{State: StateFailed, Why: "NotKept"}
		}
	}
	if f := old.Facts("x"); f.Parts != nil || strings.Contains(fmt.Sprint(f.Unknown), "parts") {
		t.Errorf("parts %v, unknown %v", f.Parts, f.Unknown)
	}
	f := private.Facts("x")
	i := slices.IndexFunc(f.Unknown, func(u model.UnknownFact) bool { return u.Path == "parts.windows-program" })
	if i < 0 || !strings.Contains(f.Unknown[i].Reason, "did not keep it") {
		t.Errorf("unknown %v", f.Unknown)
	}
}

// Every answer that says something else than the recorder would is refused as a whole.
func TestFormsOfPrograms(t *testing.T) {
	for id, bad := range map[string][]string{
		"programs.list_64":          {`{"programs":[{"program":"payroll","version":"1"}],"unread":0}`, `{"programs":[{"program":"7-zip"}],"unread":0}`, `{"programs":[{"program":"7-zip","version":"24.08 beta"}],"unread":0}`, `{"programs":[],"unread":-1}`, `{"programs":[],"unread":0,"names":["x"]}`, `{"programs":[{"program":"7-zip","version":"1","why":"x"}],"unread":0}`},
		"programs.sql_server":       {`[{"instance":1,"line":"MSSQL16.ERIKA","version":"1.2.3.4"}]`, `[{"instance":1,"name":"ERIKA","why":"x"}]`, `[{"instance":1}]`},
		"programs.telerik_ui":       {`{"applications":[{"application":1,"version":"1.2.3.4"}],"unread":0}`, `{"applications":[{"application":1,"version":"C:\\x","patched":true}],"unread":0}`},
		"programs.defender":         {`{"engine":"x","on":true}`, `{"on":"yes"}`},
		"programs.dotnet":           {`{"versions":["9.0.0-rc.2"],"unread":0}`},
		"programs.office_c2r_kinds": {`["ErikaRetail"]`, `"subscription"`},
		"programs.visual_studio":    {`["C:\\VS"]`},
	} {
		for _, raw := range bad {
			if err := (Answer{State: StateOK, Value: []byte(raw)}).check(questions[id]); err == nil {
				t.Errorf("%s accepts %s", id, raw)
			}
		}
	}
}
