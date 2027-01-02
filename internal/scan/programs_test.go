package scan

import (
	"encoding/json/v2"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"provaset/internal/document"
	"provaset/internal/model"
	"provaset/internal/windows"
)

// programRows is a file of format 1.3 about programs. more goes into the header, body has
// the lines.
func programRows(distro, scheme, more, body string) string {
	return `{"kind":"rows","schema_version":"1.3","distro":"` + distro + `","release":"all","ecosystem":"program","package_kind":"binary","scheme":"` + scheme + `",` + more +
		`"feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use"}` + "\n" + body + "\n"
}

// The lines are cut out of the real rows of 2026-12-26 for the traps that the plan names
// (docs/ATTACKED_FIRST.md 4.3).
func trapRows() []string {
	return []string{
		programRows("windows-programs", "dotted", "", strings.Join([]string{
			`{"package":"7-zip","name":"7-Zip","ranges":[{"introduced":"0","fixed":"24.09","ids":["2025-0411"]}],"repaired":[{"from":"24.09","ids":["2025-0411"]}]}`,
			`{"package":"kaseya-vsa","name":"Kaseya VSA","ranges":[{"introduced":"0","fixed":"9.5.7","ids":["2021-30116"]}],"else_unknown":["2021-30116"]}`,
			`{"package":"telerik-ui","name":"Telerik UI","ranges":[{"introduced":"0","fixed":"2017.2.711","ids":["2017-11317"]}],"repaired":[{"from":"2017.2.711","ids":["2017-11317"]}],"unless":[{"patch":"patch of August 2017","where":"The description of the file","ids":["2017-11317"]}]}`,
			`{"package":"veeam-backup-replication","name":"Veeam Backup & Replication","ranges":[{"introduced":"0","fixed":"12.2.0.334","ids":["2024-40711"]},{"introduced":"12.0","fixed":"12.0.0.1421","ids":["2023-27532"]}],"repaired":[{"from":"12.0.0.1421","ids":["2023-27532"]},{"from":"12.2.0.334","ids":["2024-40711"]}]}`,
			`{"package":"wps-office","name":"WPS Office","ranges":[{"introduced":"12.2.0.13110","fixed":"12.2.0.16412","ids":["2024-7262"]}],"else_unknown":["2024-7262"]}`,
		}, "\n")),
		programRows("sharepoint-2019", "numbers", `"name":"SharePoint Server 2019",`, `{"package":"all","name":"SharePoint Server 2019","from":"16.0.10338.12107","fixed":{"16.0.10417.20037":["2025-53770"]}}`),
		programRows("mssql-2019", "numbers", `"name":"SQL Server 2019",`, `{"package":"sp0-gdr","name":"security updates only","from":"15.0.2000.5","fixed":{"15.0.2220.5":["2099-0101"]}}`+"\n"+
			`{"package":"sp0-cu","name":"cumulative updates","from":"15.0.4003.23","fixed":{"15.0.4520.7":["2099-0101"]}}`),
		programRows("mssql-2022", "numbers", `"name":"SQL Server 2022",`, `{"package":"sp0-gdr","name":"security updates only","from":"16.0.1000.6","fixed":{"16.0.1105.1":["2099-0102"],"16.0.1121.4":["2099-0103"]}}`+"\n"+
			`{"package":"sp0-cu","name":"cumulative updates","from":"16.0.4003.1","fixed":{"16.0.4080.1":["2099-0102"],"16.0.4130.1":["2099-0103"]}}`),
		programRows("office-2016-word", "numbers", `"name":"Microsoft Word 2016",`, `{"package":"all","name":"Word 2016","from":"16.0.4266.1000","fixed":{"16.0.5530.1000":["2099-0104"]}}`),
		programRows("office-2016-excel", "numbers", `"name":"Microsoft Excel 2016",`, `{"package":"all","name":"Excel 2016","from":"16.0.4266.1000","fixed":{"16.0.5530.1000":["2099-0105"]}}`),
	}
}

func verdictsByCVE(tr model.TargetReport) map[string]model.Verdict {
	out := map[string]model.Verdict{}
	for _, f := range tr.Findings {
		out[strings.TrimPrefix(f.ID, "CVE-")] = f.Verdict
	}
	return out
}

func TestTheTrapsOfProgramsOnWindows(t *testing.T) {
	tr := scanRecorded(t, "facts:server-2022-programs", makerFiles(t, nil, trapRows()...), nil)
	said := strings.Join(tr.Incomplete, "\n")
	want := map[string]model.Verdict{
		"2024-40711": model.VerdictExposed, // Veeam 12.1.1.56, which the record calls good
		"2025-0411":  model.VerdictExposed, // two copies of 7-Zip, both old
		"2017-11317": model.VerdictExposed, // one patched copy of Telerik and one without the patch
		"2024-7262":  model.VerdictExposed,
		"2099-0101":  model.VerdictExposed, // the line of cumulative updates, whose number is above the repair of the other line
		"2099-0103":  model.VerdictExposed, // the line of security updates only
		"2099-0105":  model.VerdictExposed, // Excel is old, Word is new
	}
	if got := verdictsByCVE(tr); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v\n%s", got, want, said)
	}
	for _, f := range tr.Findings {
		notes := strings.Join(f.Notes, "\n")
		switch f.ID {
		case "CVE-2025-0411":
			if len(f.Affected) != 2 || f.FixedVersion != "24.09" {
				t.Errorf("two installations are one finding with two places: %+v", f.Affected)
			}
		case "CVE-2017-11317":
			if !strings.Contains(notes, "unless the patch") || !strings.Contains(notes, "The description of the file") {
				t.Errorf("a patched copy lies there: %s", notes)
			}
		}
	}
	// Nothing about a program is called good before test W6, whatever its version is.
	if tr.Counts.NotAffected != 0 {
		t.Errorf("%d CVEs are called not affected", tr.Counts.NotAffected)
	}
	for _, words := range []string{
		"sharepoint-2019 in SharePoint", "has not run since the last update", // its file is new
		"office-2016-word, veeam-backup-replication", "nobody has tried on a real machine yet", // held back
		"the version of kaseya-vsa in the list of installed programs, 32 bit is not known: the list of installed programs shows a wrong version",
		"nobody could look for programs on Windows: 1 entries of the list of installed programs, 64 bit could not be read",
	} {
		if !strings.Contains(said, words) {
			t.Errorf("the report does not say %q:\n%s", words, said)
		}
	}
	if strings.Contains(said, "exchange-15") {
		t.Errorf("a program without rows is named:\n%s", said)
	}
}

// After test W6 a name on the list may be called good, and what is unknown about a program
// still holds it back.
func TestATriedProgramCanBeGood(t *testing.T) {
	old := windows.Proven
	defer func() { windows.Proven = old }()
	windows.Proven.Programs = []string{"office-2016-word", "sharepoint-2019", "veeam-backup-replication", "mssql-2022"}
	answer := func(facts string) (model.TargetReport, []string) {
		var good []string
		tr := scanRecorded(t, "facts:server-2022-programs", makerFiles(t, nil, trapRows()...), func(o *Options) {
			o.FactsDir = facts
			o.Earlier = func(string) (e []Earlier) {
				for _, x := range [][2]string{{"2099-0104", "office-2016-word"}, {"2025-53770", "sharepoint-2019"}, {"2023-27532", "veeam-backup-replication"}, {"2099-0102", "mssql-2022"}} {
					e = append(e, Earlier{ID: "CVE-" + x[0], Distro: x[1], Release: "all", Packages: []string{x[1]}, Feed: true})
				}
				return e
			}
			o.OnResult = func(_ string, r Result) {
				if r.Finding != nil && r.Finding.Verdict == model.VerdictNotAffected {
					good = append(good, r.DetectionID)
				}
			}
		})
		if said := strings.Join(tr.Incomplete, "\n"); !strings.Contains(said, "the configuration wizard of SharePoint has not run") {
			t.Error(said)
		}
		return tr, good
	}
	// One entry of the list of programs was refused. It can be a second copy of any program, so none is good on this
	// machine, and no earlier finding ends.
	if tr, good := answer("../document/testdata"); tr.Counts.NotAffected != 0 || len(good) != 0 {
		t.Errorf("%d not affected, ended %v", tr.Counts.NotAffected, good)
	}
	raw, err := os.ReadFile("../document/testdata/server-2022-programs.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/server-2022-programs.json", []byte(strings.ReplaceAll(string(raw), `"unread":1`, `"unread":0`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if tr, good := answer(dir); tr.Counts.NotAffected != 3 || len(good) != 3 {
		t.Errorf("%d not affected, ended %v", tr.Counts.NotAffected, good)
	}
}

// Every release that ended gets one line with the flaws that name it, and no flaw of its own.
func TestReleasesThatEnded(t *testing.T) {
	idx := &model.Index{Platforms: []model.PlatformSupport{{Distro: "windows-server", Release: "2012-r2", EndOfSupport: "2023-10-10", URL: "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012-r2", Attacked: []string{"2017-0144", "2019-0708"}}},
		Retired: []model.Retired{{ID: "office-2010", Kind: model.RetiredProgram, Name: "Microsoft Office 2010", Matches: []string{"office-2010"}, EndOfSupport: "2020-10-13", URL: "https://learn.microsoft.com/en-us/lifecycle/products/microsoft-office-2010", Attacked: []string{"2017-11882"}},
			{ID: "silverlight", Kind: model.RetiredProgram, Name: "Microsoft Silverlight", Matches: []string{"silverlight"}, EndOfSupport: "2021-10-12", URL: "https://learn.microsoft.com/en-us/lifecycle/products/silverlight-5"}}}
	tr := scanRecorded(t, "facts:server-2012-r2", makerFiles(t, idx, trapRows()...), nil)
	var ids []string
	for _, f := range tr.Findings {
		ids = append(ids, f.ID)
		notes := strings.Join(f.Notes, " ")
		if f.ID == model.PlatformEOLID && (f.Title != model.PlatformEOLTitle || !strings.HasPrefix(notes, "Windows Server 2012 R2 has had no security fixes for everybody since 2023-10-10. ") || !strings.Contains(notes, "names it 2 times") || strings.Contains(notes, "2017-0144")) {
			t.Errorf("%s: %s", f.Title, notes)
		}
	}
	if slices.Sort(ids); !slices.Equal(ids, []string{"PLATFORM-EOL", "PROGRAM-EOL-office-2010", "PROGRAM-EOL-silverlight"}) {
		t.Errorf("%v\n%s", ids, strings.Join(tr.Incomplete, "\n"))
	}
}

// A machine whose number is on no list of programs says nothing of the sort.
func TestAnOlderRecorderSaysNothingAboutPrograms(t *testing.T) {
	raw, err := os.ReadFile("../document/testdata/server-2022-administrator.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := document.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(doc.Answers, func(id string, _ document.Answer) bool { return strings.HasPrefix(id, "programs.") })
	dir := t.TempDir()
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tr := scanRecorded(t, "facts:old", makerFiles(t, nil, trapRows()...), func(o *Options) { o.FactsDir = dir })
	if said := strings.Join(tr.Incomplete, "\n"); !strings.Contains(said, "No program was checked") {
		t.Error(said)
	}
}
