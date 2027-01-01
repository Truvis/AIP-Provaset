package core

import (
	"testing"

	"provaset/internal/model"
)

// The table of DECISIONS 1 of design A. Each state can only make the answer less than "Yes"
// when something was read, and what was not read says so.
func TestJudge(t *testing.T) {
	version := Condition{State: ConditionThere, Needs: "The fix is missing", Read: "1:9.2p1-2"}
	there := Condition{State: ConditionThere, Needs: "sshd waits for logins", Read: "Port 22"}
	setting := Condition{State: ConditionNotThere, Proven: true, Word: AnswerProtected, Read: "LoginGraceTime 0"}
	unused := Condition{State: ConditionNotThere, Proven: true, Word: AnswerNotInUse, Read: "Not running"}
	claimed := Condition{State: ConditionNotThere, Word: AnswerProtected, Read: "LoginGraceTime 0"}
	unread := Condition{State: ConditionNotRead, Needs: "Logins with GSSAPI are on", Read: "sshd_config could not be opened"}
	person := Condition{State: ConditionPerson, Needs: "Somebody unpacks a strange archive"}
	for _, tc := range []struct {
		name string
		in   []Condition
		all  bool
		want Answer
		why  string
	}{
		{"every condition is there", []Condition{version, there}, false, AnswerYes, "Port 22"},
		{"only the version is known", []Condition{version}, false, AnswerNotChecked, ""},
		{"nothing is known", nil, false, AnswerNotChecked, ""},
		{"a person has looked, and it takes nothing else", []Condition{version}, true, AnswerYes, ""},
		{"a proven setting stands in the way", []Condition{version, there, setting}, false, AnswerProtected, "LoginGraceTime 0"},
		{"proven that nothing uses it", []Condition{version, unused}, false, AnswerNotInUse, "Not running"},
		{"in the way, and nobody has shown that it protects", []Condition{version, there, claimed}, false, AnswerOnlyIf, "LoginGraceTime 0"},
		{"a condition was not read", []Condition{version, there, unread}, false, AnswerNotChecked, "sshd_config could not be opened"},
		{"somebody has to do something", []Condition{version, there, person}, false, AnswerOnlyIf, "Somebody unpacks a strange archive"},
		{"what is proven decides before what was not read", []Condition{version, unread, setting}, false, AnswerProtected, "LoginGraceTime 0"},
		{"not read comes before a person", []Condition{version, person, unread}, false, AnswerNotChecked, "sshd_config could not be opened"},
		{"a proof without a word is none", []Condition{version, {State: ConditionNotThere, Proven: true, Read: "x"}}, false, AnswerOnlyIf, "x"},
	} {
		if got := Judge(tc.in, tc.all); got.Answer != tc.want || got.Why != tc.why {
			t.Errorf("%s: %s %q, want %s %q", tc.name, got.Answer, got.Why, tc.want, tc.why)
		}
	}
}

// What the store counts by. A wrong "Protected" or "Not in use" is the worst error, so they
// take a detection of the first tier that a person has read.
func TestAnswerOf(t *testing.T) {
	for _, v := range append(model.Verdicts(), ExposedByVersion, model.Verdict("something new")) {
		for _, tier := range []model.Tier{model.TierT1, model.TierT2, model.TierT3, ""} {
			for _, reviewed := range []bool{true, false} {
				for _, basis := range []model.Basis{model.BasisMitigationApplied, model.BasisPreconditionFalse, ""} {
					if got := AnswerOf(v, ProvenBy(tier, reviewed), basis, false); got == AnswerYes {
						t.Errorf("%s: something was not read, and the answer is Yes", v)
					}
					got := AnswerOf(v, ProvenBy(tier, reviewed), basis, true)
					want := AnswerNotChecked
					switch {
					case v == model.VerdictExposed:
						want = AnswerYes
					case v == model.VerdictAffectedNotExposed && (tier != model.TierT1 || !reviewed):
						want = AnswerOnlyIf
					case v == model.VerdictAffectedNotExposed && basis == model.BasisMitigationApplied:
						want = AnswerProtected
					case v == model.VerdictAffectedNotExposed:
						want = AnswerNotInUse
					}
					if got != want {
						t.Errorf("%s %s %v %s: %s, want %s", v, tier, reviewed, basis, got, want)
					}
				}
			}
		}
	}
	for i, a := range Answers() {
		if a.Place() != i+1 || AnswerAt(i+1) != a || a.Word() == "" || a.Counts() != (i < 3) {
			t.Errorf("%s: %d %s %v", a, a.Place(), a.Word(), a.Counts())
		}
	}
	if AnswerAt(0) != AnswerNotChecked || AnswerAt(6) != AnswerNotChecked || Answer("no").Place() != 2 {
		t.Error("what nobody knows is not called \"Not checked\"")
	}
}

// One vulnerability is the same whatever is left of it, and a link that somebody kept goes on
// working.
func TestThing(t *testing.T) {
	update := Fix{Kind: FixUpdate, Ecosystem: "deb", Distro: "debian", Release: "13", Package: "linux"}
	for _, k := range fixOrder {
		f := update
		f.Kind = k
		if own := k == FixSetting || k == FixRelease; (f.Thing() == update) == (own || k == FixUpdate) && k != FixUpdate {
			t.Errorf("%s: %+v", k, f.Thing())
		}
		back, err := ParseFixKey(VulnKey(f))
		if err != nil || back != f.Thing() {
			t.Errorf("%s: %v %v", k, back, err)
		}
		if !containsFix(f.Thing().Parts(), f) {
			t.Errorf("%s is not a part of its own thing", k)
		}
	}
}

func containsFix(list []Fix, f Fix) bool {
	for _, x := range list {
		if x == f {
			return true
		}
	}
	return false
}

// Two installed versions of one program, and a severity that nobody has given.
func TestSeverityCounts(t *testing.T) {
	var c SeverityCounts
	for _, l := range append(model.Levels(), "", "strange") {
		c.Add(l)
	}
	if c.Critical != 1 || c.Info != 1 || c.NotRated != 3 || c.Total() != len(model.Levels())+2 {
		t.Errorf("%+v", c)
	}
}
