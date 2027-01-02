package scan

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/applies"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/spectest"
)

// What stands behind the word, for every detection of the repository and every machine of its
// own tests. Behind "Only if" stands what would have to be so, and never what is so: who reads
// "Only if LoginGraceTime 0" changes the setting that protects. Behind "Yes" and "Protected"
// stands what was read, and never the name of the system.
func TestReasonsOfEveryDetection(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(spectest.RepoRoot(t), "content", "detections", "*.json"))
	if err != nil || len(files) < 15 {
		t.Fatalf("%d detections, %v", len(files), err)
	}
	set := samples(t)
	seen := map[model.Answer]int{}
	system := regexp.MustCompile(`\b(os|pkg|unit|proc|instances|product)\.|exited|kv\.|ini\.`)
	for _, det := range set.Detections {
		for _, test := range det.Tests {
			facts := &test.Facts
			for _, path := range test.Unknown {
				facts.AddUnknown(path, "the test says so")
			}
			f, err := eval.Evaluate(det, facts, eval.Options{})
			if err != nil || !f.Verdict.Listed() {
				continue
			}
			for _, reviewed := range []bool{false, true} {
				if f.Reviewed = reviewed; reviewed {
					f.Tier = model.TierT1
				}
				a := applies.New(nil, facts, nil).Of(f)
				seen[a.Answer]++
				if testing.Verbose() {
					t.Logf("%s, %s: %s, %s", det.ID, test.Name, a.Answer.Word(), a.Why)
				}
				what := det.ID + ", " + test.Name + ": " + a.Answer.Word() + ", " + a.Why
				if a.Why == "" || system.MatchString(a.Why) {
					t.Errorf("%s: no reason that a person can use", what)
				}
				read := f.Reason.Read
				switch {
				case a.Answer == model.AnswerProtected && read != "" && a.Why != read:
					t.Errorf("%s: the setting is %q", what, read)
				case a.Answer == model.AnswerOnlyIf:
					must, _, _ := strings.Cut(a.Why, " (read: ")
					if must == "" || read != "" && strings.Contains(strings.ToLower(must), strings.ToLower(read)) {
						t.Errorf("%s: that is so on the machine", what)
					}
					for _, so := range saysItIsSo(det) {
						if strings.EqualFold(must, so) {
							t.Errorf("%s: that is what the detection says about a machine like this one", what)
						}
					}
				}
			}
		}
	}
	for _, a := range []model.Answer{model.AnswerYes, model.AnswerOnlyIf, model.AnswerProtected, model.AnswerNotInUse, model.AnswerNotChecked} {
		if seen[a] < 3 {
			t.Errorf("%s was seen %d times", a, seen[a])
		}
	}
}

// saysItIsSo are the sentences of a detection about a machine that the flaw does not reach.
func saysItIsSo(det *model.Detection) (out []string) {
	if det.Exposure != nil {
		out = append(out, model.FirstSentence(det.Exposure.NotMet))
	}
	for _, m := range det.Mitigations {
		out = append(out, model.FirstSentence(m.Met), m.Setting)
	}
	return out
}
