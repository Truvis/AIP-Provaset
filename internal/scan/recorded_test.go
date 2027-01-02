package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/schema"
)

// inventedRows are rows about Windows with invented ids and the builds of two months.
func inventedRows(distro, release, line, months, body string) string {
	return `{"kind":"rows","schema_version":"1.3","distro":"` + distro + `","release":"` + release + `","ecosystem":"windows","package_kind":"binary","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use","line":"` + line + `","months":` + months + "}\n" + body + "\n"
}

// makerFiles puts files of format 1.3 into the data of a content set.
func makerFiles(t testing.TB, idx *model.Index, texts ...string) *rows.Data {
	t.Helper()
	return rows.New(makerLoaded(t, texts...), idx)
}

// both puts rows about packages beside them.
func both(t testing.TB, files map[string][]string, texts ...string) *rows.Data {
	t.Helper()
	return rows.New(append(packageFiles(t, files), makerLoaded(t, texts...)...), nil)
}

func makerLoaded(t testing.TB, texts ...string) (loaded []rows.Loaded) {
	t.Helper()
	for _, text := range texts {
		var h struct {
			Distro, Release, Feed, URL, Licence string
			FeedTime                            time.Time `json:"feed_time"`
		}
		if err := json.Unmarshal([]byte(text[:strings.IndexByte(text, '\n')]), &h); err != nil {
			t.Fatal(err)
		}
		no := false
		e := model.Bundle{Kind: model.BundleRows, Distro: h.Distro, Release: h.Release, Complete: &no, Records: strings.Count(text, "\n") - 1, Feed: h.Feed, FeedTime: h.FeedTime, URL: h.URL, Licence: h.Licence}
		e.Path = model.BundlePath(e)
		f, err := rows.Parse(e, []byte(text))
		if err != nil {
			t.Fatalf("%s: %v", e.Path, err)
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	return loaded
}

func scanRecorded(t *testing.T, target string, data *rows.Data, change func(*Options)) model.TargetReport {
	t.Helper()
	opts := Options{FactsDir: "../document/testdata", Now: func() time.Time { return time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC) }}
	if change != nil {
		change(&opts)
	}
	rep, err := Run(context.Background(), &content.Set{Rows: data}, []string{target}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return checked(t, rep).Targets[0]
}

// checked makes sure that a report has the form that its schema describes.
func checked(t *testing.T, rep *model.Report) *model.Report {
	t.Helper()
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(schema.ReportID, raw); err != nil {
		t.Errorf("the report does not pass the schema: %v", err)
	}
	return rep
}

func answersOf(tr model.TargetReport) string {
	var out []string
	for _, f := range tr.Findings {
		out = append(out, strings.TrimPrefix(f.ID, "CVE-2099-000")+" "+string(f.Verdict))
	}
	return strings.Join(out, ", ")
}

func TestRecordedWindowsMachines(t *testing.T) {
	data := makerFiles(t, nil,
		inventedRows("windows-server", "2022", "10.0.20348", `{"10.0.20348.5870":"2026-11","10.0.20348.6016":"2026-12"}`,
			`{"package":"windows-x64","fixed":{"10.0.20348.5870":["2099-0001"],"10.0.20348.6016":["2099-0002"]},"undetermined":["2099-0003"]}`),
		inventedRows("windows-server", "2025", "10.0.26100", `{"10.0.26100.32230":"2026-01","10.0.26100.32370":"2026-02","10.0.26100.32522":"2026-03"}`,
			`{"package":"windows-core-x64","fixed":{"10.0.26100.32230":["2099-0001"],"10.0.26100.32370":["2099-0002"],"10.0.26100.32522":["2099-0004"]}}`),
		inventedRows("windows-client", "11-26h2", "10.0.26300", `{"10.0.26300.6500":"2026-10","10.0.26300.6750":"2026-11","10.0.26300.7000":"2026-12"}`,
			`{"package":"windows-x64","fixed":{"10.0.26300.6500":["2099-0001"],"10.0.26300.6750":["2099-0002"],"10.0.26300.7000":["2099-0004"]},"undetermined":["2099-0003"]}`))
	for name, want := range map[string]struct {
		verdicts, says string
		held           bool
	}{
		"server-2022-administrator": {"3 version_unknown", `They are not called "not affected"`, true},
		"server-2022-standard":      {"3 version_unknown", `They are not called "not affected"`, true},
		"server-2022-restart-due":   {"2 exposed, 3 version_unknown", "an update waits for a restart", true},
		"server-2025-hotpatch":      {"2 version_unknown, 4 exposed", "does not say how long Windows Server 2025 gets updates", true},
		// Everything is installed, and the last update came outside of the cycle.
		"windows-11-26h2-standard": {"3 version_unknown", "has the repairs of 3 CVEs", true},
		// Windows 11 24H2 has the build line of Server 2025 and a lower number.
		"windows-11-24h2-arm64": {"", "there is no version data for Windows 11, version 24H2", false},
		"server-2019":           {"", "there is no version data for Windows Server 2019", false},
		"planted":               {"", "nothing was compared: the release of Windows is not known", false},
	} {
		tr := scanRecorded(t, "facts:"+name, data, nil)
		said := strings.Join(tr.Incomplete, "\n")
		if tr.Error != "" || answersOf(tr) != want.verdicts || !strings.Contains(said, want.says) {
			t.Errorf("%s: %q %q\n%s", name, tr.Error, answersOf(tr), said)
		}
		if tr.Counts.NotAffected != 0 {
			t.Errorf("%s: %d CVEs are called not affected before test W5", name, tr.Counts.NotAffected)
		}
		if tr.RowData == nil || len(tr.RowData.NotChecked) == 0 || !strings.Contains(said, "Any other program was not looked at") || tr.Transport != model.TransportFacts {
			t.Errorf("%s: the report does not say what was not checked: %+v", name, tr.RowData)
		}
	}
}

func TestARecordedFileThatIsOldIsNotChecked(t *testing.T) {
	tr := scanRecorded(t, "facts:server-2022-administrator", nil, func(o *Options) {
		o.Now = func() time.Time { return time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC) }
	})
	if !strings.Contains(tr.Error, "not checked") || len(tr.Findings) != 0 {
		t.Errorf("%q, %d findings", tr.Error, len(tr.Findings))
	}
	tr = scanRecorded(t, "facts:server-2022-administrator", nil, func(o *Options) {
		o.Now = func() time.Time { return time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC) }
		o.FactsMaxAge = 60 * 24 * time.Hour
	})
	if tr.Error != "" {
		t.Error(tr.Error)
	}
}

func TestARecordedTargetThatCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"kind":"provaset-facts"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{"facts:none": "there is no recorded file", "facts:bad": "format"} {
		tr := scanRecorded(t, target, nil, func(o *Options) { o.FactsDir = dir })
		if !strings.Contains(tr.Error, want) {
			t.Errorf("%s: %q", target, tr.Error)
		}
	}
	if tr := scanRecorded(t, "facts:none", nil, func(o *Options) { o.FactsDir = "" }); !strings.Contains(tr.Error, "--facts-dir") {
		t.Error(tr.Error)
	}
	for _, target := range []string{"facts:", "facts:../x", "facts:/etc/x"} {
		if CheckTarget(target) == nil {
			t.Errorf("%s is accepted", target)
		}
	}
	f, err := Facts(context.Background(), "facts:server-2019", nil, Options{FactsDir: "../document/testdata"})
	if err != nil || f.OS.VersionID != "2019" {
		t.Error(f, err)
	}
}

func TestSupportOfWindows(t *testing.T) {
	s := newScanner(nil, Options{})
	s.started = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	s.data = dataWithPlatforms(
		model.PlatformSupport{Distro: "windows-client", Release: "10-21h2", EndOfSupport: "2023-06-13", URL: "https://example.org/c"},
		model.PlatformSupport{Distro: "windows-client", Release: "10-21h2-enterprise", EndOfSupport: "2024-06-11", URL: "https://example.org/a"},
		model.PlatformSupport{Distro: "windows-client", Release: "10-21h2-ltsc", EndOfSupport: "2027-01-12", URL: "https://example.org/b"},
	)
	// Home and Pro, companies and schools, and the edition for long-term servicing each have a day of their own. An
	// edition that nobody knows gets the later one of the first two.
	for edition, day := range map[string]string{"Professional": "2023-06-13", "Core": "2023-06-13", "Enterprise": "2024-06-11", "Education": "2024-06-11", "": "2024-06-11", "EnterpriseS": ""} {
		want := min(len(day), 1)
		tr := &model.TargetReport{}
		s.support(tr, &model.Facts{OS: &model.OSFact{ID: "windows-client", Family: model.FamilyWindows, VersionID: "10-21h2", PrettyName: "Windows 10, version 21H2", Edition: edition}})
		if len(tr.Findings) != want {
			t.Errorf("%s: %+v", edition, tr.Findings)
		}
		if len(tr.Findings) == 1 && (rows.FirstSentence(&tr.Findings[0]) != "Windows 10, version 21H2 has had no security fixes for everybody since "+day || !strings.Contains(strings.Join(tr.Findings[0].Notes, " "), "or only for customers who pay for them")) {
			t.Error(tr.Findings[0].Notes)
		}
	}
}

func dataWithPlatforms(p ...model.PlatformSupport) *rows.Data {
	return rows.New(nil, &model.Index{Platforms: p})
}

// A repair that is held back until test W5 has run ends no finding.
func TestAnEarlierFindingOfWindowsStays(t *testing.T) {
	data := makerFiles(t, nil, inventedRows("windows-server", "2022", "10.0.20348", `{"10.0.20348.5870":"2026-11","10.0.20348.6016":"2026-12"}`, `{"package":"windows-x64","fixed":{"10.0.20348.5870":["2099-0001"]}}`))
	var got []string
	scanRecorded(t, "facts:server-2022-administrator", data, func(o *Options) {
		o.Earlier = func(string) []Earlier {
			return []Earlier{{ID: "CVE-2099-0001", Distro: "windows-server", Release: "2022", Packages: []string{"windows"}, Feed: true}, {ID: "CVE-2099-0002", Distro: "exchange-15.2", Release: "all", Packages: []string{"exchange-15.2"}, Feed: true}}
		}
		o.OnResult = func(_ string, r Result) { got = append(got, became(r)+" "+r.Reason) }
	})
	// Exchange was looked for, and it is not there any more.
	if len(got) != 2 || !strings.Contains(got[0], "0001 ? it could not be compared: the build has the repairs of 1 CVEs") || !strings.Contains(got[1], "0002 gone") {
		t.Errorf("%q", got)
	}
}
