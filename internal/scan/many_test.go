package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// A program whose files are all over a machine: every account can put copies into its own
// directories, and the report must stay small and true.

func programAt(version, place string) model.Part {
	return model.Part{Kind: model.PartProgram, Name: "confluence", Version: version, Place: place, Found: "manifest"}
}

func scanParts(t *testing.T, parts []model.Part, unknown ...model.UnknownFact) model.TargetReport {
	t.Helper()
	found(t, model.PartProgram, parts, unknown...)
	debianRows := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0003"]}}`}}
	set := contentSet(t)
	set.Rows = both(t, debianRows, makerFile("maker-x", "program", "early2", "", confluence))
	return scanOne(t, set, hostWith(debian12, [3]string{"demo", "1.0-1", ""}))
}

func TestAProgramInManyPlaces(t *testing.T) {
	var parts []model.Part
	for i := range 1490 {
		parts = append(parts, programAt("8.5.1", fmt.Sprintf("~/c%d", i)))
	}
	tr := scanParts(t, parts)
	if len(tr.Findings) != 2 {
		t.Fatalf("%+v", tr.Findings)
	}
	for _, f := range tr.Findings {
		if len(f.Affected) != maxNamed || len(f.Evidence) > maxProofs || !strings.Contains(strings.Join(f.Notes, "\n"), "It leaves out 1390 more") {
			t.Errorf("%d places, %d values, %q", len(f.Affected), len(f.Evidence), f.Notes)
		}
	}
	if text, _ := json.Marshal(tr); len(text) > 100_000 {
		t.Errorf("the report has %d bytes", len(text))
	}
}

func TestManyVersionsOfAProgram(t *testing.T) {
	// The lowest ones are compared, and none is called repaired: the ones that are left out can be old.
	var parts []model.Part
	for i := range maxVersions + 50 {
		parts = append(parts, programAt(fmt.Sprintf("8.5.%d", 200-i), fmt.Sprintf("/opt/%d", i)))
	}
	tr := scanParts(t, parts)
	if got := answersOf(tr); got != "" || tr.Counts.NotAffected != 1 { // the package of Debian
		t.Errorf("%s, %+v", got, tr.Counts)
	}
	if said := strings.Join(tr.Incomplete, "\n"); !strings.Contains(said, "there are 150 versions of it, and only the 100 lowest ones were compared") || strings.Count(said, "\n") > 5 {
		t.Errorf("%s", said)
	}
	parts = append(parts, programAt("8.5.0", "/srv/old"))
	if got := answersOf(scanParts(t, parts)); got != "1 exposed, 2 exposed" {
		t.Errorf("the old one is not found: %s", got)
	}
}

// A place that nobody could look into can hold another installation. What is known of the
// first one does not end a flaw then.
func TestWhatNobodyLookedAtHoldsBack(t *testing.T) {
	place := func(name, reason string) model.UnknownFact {
		return model.UnknownFact{Path: model.UnknownParts(model.PartProgram, name), Reason: reason}
	}
	for _, c := range []struct {
		name    string
		unknown []model.UnknownFact
		clean   int
		says    string
	}{
		{"everything was looked at", nil, 3, ""},
		{"a limit for all programs", []model.UnknownFact{place("", "there are 2001 units")}, 1, "because there can be another installation: there are 2001 units"},
		{"a limit for this one", []model.UnknownFact{place("confluence", "too many directories")}, 1, `They are not called "not affected": too many directories`},
		{"a limit for another one", []model.UnknownFact{place("tomcat", "too many directories")}, 3, ""},
		{"a limit for libraries", []model.UnknownFact{{Path: model.UnknownParts(model.PartMaven, ""), Reason: "x"}}, 3, ""},
		{"what runs in a container is another machine", []model.UnknownFact{place("", "2 processes run in containers: "+model.ScanTheContainer)}, 3, ""},
		{"a container and a limit", []model.UnknownFact{place("", "2 processes run in containers: "+model.ScanTheContainer+"; there are 2001 units")}, 1, "2001 units"},
	} {
		tr := scanParts(t, []model.Part{programAt("8.5.2", "/opt/a")}, c.unknown...)
		if tr.Counts.NotAffected != c.clean || len(tr.Findings) != 0 || !strings.Contains(strings.Join(tr.Incomplete, "\n"), c.says) {
			t.Errorf("%s: %+v\n%q", c.name, tr.Counts, tr.Incomplete)
		}
	}
}

func TestAProgramThatNobodyRuns(t *testing.T) {
	old, now := programAt("8.5.1", "/opt/a.bak"), programAt("8.5.2", "/opt/a")
	old.Open, now.Open = model.Bool(false), model.Bool(true)
	tr := scanParts(t, []model.Part{old, now})
	if answersOf(tr) != "1 exposed, 2 exposed" || !slices.Contains(tr.Findings[0].Notes, "no running process is known to belong to confluence in /opt/a.bak") {
		t.Errorf("%s %q", answersOf(tr), tr.Findings[0].Notes)
	}
}

// The time of a target ends the comparison too, and what was compared until then is no report.
func TestTheTimeEndsWhileThePartsAreCompared(t *testing.T) {
	var parts []model.Part
	for i := range 90 {
		parts = append(parts, programAt(fmt.Sprintf("8.5.%d", i), fmt.Sprintf("/opt/%d", i)))
	}
	found(t, model.PartProgram, parts)
	set := contentSet(t)
	set.Rows = both(t, nil, makerFile("maker-x", "program", "early2", "", confluence))
	s := newScanner(nil, Options{})
	s.data = set.Rows
	j := newJudged(s)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	begin := time.Now()
	if j.parts(ctx, &model.Facts{Parts: parts}); len(j.findings) != 0 || time.Since(begin) > time.Second {
		t.Errorf("%d findings after %s", len(j.findings), time.Since(begin))
	}
}
