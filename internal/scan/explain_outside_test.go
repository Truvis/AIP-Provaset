package scan

import (
	"strings"
	"testing"

	"provaset/internal/content"
	"provaset/internal/document"
	"provaset/internal/model"
)

// The page "Why does this machine not have it?" speaks about programs outside of
// packages too. Without that it would say "no version data names this CVE" about a flaw
// of Confluence, next to a Confluence.
func TestExplainAProgramOutsideOfPackages(t *testing.T) {
	data := both(t, map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0777"]}}`}},
		programRows("maker-example", "dotted", "", `{"package":"confluence","name":"Confluence","ranges":[{"introduced":"8.0.0","fixed":"8.5.2","ids":["2099-0001"]}],"repaired":[{"from":"8.5.2","ids":["2099-0001"]}]}`))
	set := &content.Set{Rows: data}
	host := func(parts []model.Part, unknown ...model.UnknownFact) *model.Facts {
		return &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Pkg: map[string]model.PkgFact{"demo": {Version: "1.0-1", Manager: model.ManagerDpkg}}, Parts: parts, Unknown: unknown}
	}
	program := func(version, why string) []model.Part {
		return []model.Part{{Kind: model.PartProgram, Name: "confluence", Version: version, Why: why, Place: "/opt/atlassian/confluence"}}
	}
	for name, c := range map[string]struct {
		facts  *model.Facts
		id     string
		answer model.WhyAnswer
		says   string
	}{
		"has it":                {host(program("8.5.1", "")), "CVE-2099-0001", model.AnswerHasIt, "This machine has it: confluence 8.5.1, fixed in 8.5.2."},
		"repaired":              {host(program("8.5.2", "")), "CVE-2099-0001", model.AnswerNotAffected, "Installed is confluence 8.5.2. By its version it is repaired"},
		"version not read":      {host(program("", "the file says nothing")), "CVE-2099-0001", model.AnswerNotCompared, "its version is not known: the file says nothing"},
		"another place was not": {host(program("8.5.2", ""), model.UnknownFact{Path: model.UnknownParts(model.PartProgram, ""), Reason: "there are 2001 units"}), "CVE-2099-0001", model.AnswerNotCompared, "2001 units"},
		"nobody has looked":     {host(nil), "CVE-2099-0001", model.AnswerNoStatement, "no scan of this machine has looked for programs outside of packages"},
		"not found":             {host([]model.Part{}), "CVE-2099-0001", model.AnswerNoStatement, "the last scan has not found that outside of the packages"},
		"about a package":       {host([]model.Part{}), "CVE-2099-0777", model.AnswerRepaired, "Installed is demo 1.0-1"},
		"nobody names it":       {host([]model.Part{}), "CVE-2099-0999", model.AnswerNoData, "No detection and no version data name this CVE"},
	} {
		got, err := Explain(t.Context(), set, c.facts, c.id, false)
		if err != nil || got.Answer != c.answer || !strings.Contains(got.Sentence, c.says) {
			t.Errorf("%s: %s, %q, %v", name, got.Answer, got.Sentence, err)
		}
	}
}

// Windows and its programs have no list of packages. That is no part of the machine that
// was not read.
func TestExplainAWindowsMachine(t *testing.T) {
	data := makerFiles(t, nil, trapRows()...)
	set := &content.Set{Rows: data}
	tr := scanRecorded(t, "facts:server-2022-programs", data, nil)
	doc, err := document.Open("../document/testdata", "facts:server-2022-programs")
	if err != nil {
		t.Fatal(err)
	}
	facts := doc.Facts("server-2022-programs")
	if len(tr.Findings) < 5 {
		t.Fatalf("%d findings", len(tr.Findings))
	}
	for _, f := range tr.Findings {
		got, err := Explain(t.Context(), set, facts, f.ID, false)
		if err != nil || got.Mark != model.MarkHas || got.Verdict != f.Verdict || got.Installed != f.InstalledVersion || got.Fixed != f.FixedVersion {
			t.Errorf("%s: %+v, %v", f.ID, got, err)
		}
	}
	// The scan calls none of the others good, and neither does this.
	for _, id := range []string{"CVE-2025-53770", "CVE-2021-30116", "CVE-2099-0104", "CVE-2099-0999", "PLATFORM-EOL", "PROGRAM-EOL-flash-player"} {
		got, err := Explain(t.Context(), set, facts, id, false)
		if err != nil || got.Mark != model.MarkUnknown || got.Answer == model.AnswerNotRead {
			t.Errorf("%s: %s %q, %v", id, got.Answer, got.Sentence, err)
		}
	}
}

// The page of a program without support has the id of its finding in it.
func TestExplainAProgramWithoutSupport(t *testing.T) {
	data := makerFiles(t, &model.Index{Retired: []model.Retired{{ID: "flash-player", Name: "Flash Player", Kind: model.RetiredProgram, Matches: []string{"flash-player"}, EndOfSupport: "2020-12-31", URL: "https://example.org/"}}}, trapRows()...)
	e := NewExplainer(&content.Set{Rows: data}, false)
	id, err := e.ParseID("PROGRAM-EOL-flash-player")
	if err != nil || id != "PROGRAM-EOL-flash-player" {
		t.Fatalf("%q, %v", id, err)
	}
	if _, err := e.ParseID("PROGRAM-EOL-<script>"); err == nil {
		t.Error("something else than a name")
	}
	facts := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Pkg: map[string]model.PkgFact{}, Parts: []model.Part{{Kind: model.PartProgram, Name: "flash-player", Version: "32.0", Place: "/opt/flash"}}}
	if got, err := e.Explain(t.Context(), facts, id); err != nil || got.Answer != model.AnswerHasIt {
		t.Errorf("%+v, %v", got, err)
	}
	facts.Parts = []model.Part{}
	if got, err := e.Explain(t.Context(), facts, id); err != nil || got.Mark != model.MarkUnknown {
		t.Errorf("%+v, %v", got, err)
	}
}
