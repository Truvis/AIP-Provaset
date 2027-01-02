package applies

import (
	"cmp"
	"slices"
	"testing"

	"provaset/internal/model"
)

// shutMachine is a Debian 13 with one package where everything that the file can ask for has a
// value that shuts the door, and nobody but root.
func shutMachine(file *File, source, version string) *model.Facts {
	facts := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "13"}, Readings: map[string]model.Reading{},
		Pkg: map[string]model.PkgFact{"a-package": {Version: version, Source: source, SourceVersion: version, Arch: "amd64"}, "dpkg": {Version: "1", Arch: "amd64"}}}
	for _, c := range file.Conditions {
		if c.Fact == nil {
			continue
		}
		value := cmp.Or(slices.Concat(c.Shut, c.Loose)[0], "0")
		if len(value) > 1 && (value[0] == '>' || value[0] == '<') {
			value = map[byte]string{'>': "999999", '<': "-999999"}[value[0]]
		}
		facts.Readings[c.Fact.Reading()] = model.ReadValue(value, "")
	}
	return facts
}

// Answers of a packet go out without a checker until a lot of them was clean (docs/READINGS.md).
// The engine makes "Only if" of them by itself: here with every flaw of a program that was read,
// each on the machine that shuts the most. The same lines with a checker are the other half of
// the proof, because a judge that never says "Protected" would pass the first one too.
func TestALineWithoutACheckerSaysAtMostOnlyIf(t *testing.T) {
	file := shipped(t)
	calm, flaws := 0, 0
	for source, ids := range file.byID {
		if source == "linux" { // what its build rules say is proven for every flaw, whoever has read it
			continue
		}
		for id, at := range ids {
			for _, n := range at {
				l := &file.lines[n]
				version := l.Versions[len(l.Versions)-1]
				answer := func(checked []string) model.Answer {
					was := l.CheckedBy
					defer func() { l.CheckedBy = was }()
					l.CheckedBy = checked
					x := model.Finding{ID: id.String(), Verdict: model.VerdictExposed, Kind: model.FindingRows, Basis: model.BasisUnconditional,
						InUse: &model.Use{State: model.UseNow, How: model.HowRuns, Part: "it"}, Affected: []model.AffectedPackage{{Package: "a-package", Source: source, InstalledVersion: version}}}
					return New(file, shutMachine(file, source, version), nil).Of(&x).Answer
				}
				flaws++
				if a := answer(nil); !a.Counts() {
					t.Errorf("%s of %s: %s, and nobody has checked it", id, source, a)
				}
				if !answer([]string{"checker"}).Counts() {
					calm++
				}
			}
		}
	}
	if flaws < 300 || calm < 50 {
		t.Errorf("%d flaws, and %d of them are shut with a checker: this test looks at nothing", flaws, calm)
	}
}
