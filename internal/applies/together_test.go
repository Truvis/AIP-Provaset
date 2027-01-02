package applies

import (
	"testing"

	"provaset/internal/model"
)

// What a detection looked at, what the scan saw in use, what the content says that a flaw
// takes, and what a harmless test found out meet in one list. This is every combination of
// them, against the rule in other words (docs/SPEC.md section 5.6).
func TestEverythingTogether(t *testing.T) {
	file := testFile(t)
	type use struct {
		u *model.Use
		// says is what it says about a flaw that nobody has read. shut is true when it is proven
		// for this machine.
		says model.Answer
		shut bool
	}
	uses := []use{
		{nil, model.AnswerNotChecked, false},
		{&model.Use{State: model.UseNow, How: model.HowRuns, Part: "x"}, model.AnswerNotChecked, false},
		{&model.Use{State: model.UseNow, How: model.HowLoaded, Part: "x"}, model.AnswerNotChecked, false},
		{&model.Use{State: model.UseNotKnown, How: model.HowNamed, Part: "x"}, model.AnswerNotChecked, false},
		{&model.Use{State: model.UseCanStart, How: model.HowAnyAccount}, model.AnswerNotChecked, false}, // somebody here is not root, and does it himself
		{&model.Use{State: model.UseOnDisk, How: model.HowNotRunning}, model.AnswerOnlyIf, false},
		{&model.Use{State: model.UseBlocked, How: model.HowBlocked, Part: "x"}, model.AnswerProtected, true},
		{&model.Use{State: model.UseNotInstalled, How: model.HowNoPackage, Part: "x"}, model.AnswerNotInUse, true},
		{&model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "x"}, model.AnswerNotInUse, true},
	}
	// What a test found out. An answer of the flaw itself wins, and nothing that a test says can
	// make an answer less urgent. That a test was shut, or was not sure, is no case: the judge is
	// never told of it.
	trials := []struct {
		open []Opened
		read model.Trial
	}{
		{nil, model.TrialNone},
		{[]Opened{{Door: "some-door", Seen: "it was open"}}, model.TrialNone}, // the flaw needs more than this door
		{[]Opened{{Door: "some-door", Seen: "it was open", Alone: []string{"CVE-2099-9999", "CVE-2099-0001", "CVE-2099-0009"}}}, model.TrialUnread},
		{[]Opened{{Door: "some-door", Seen: "it was open", Reviewed: true, Alone: []string{"CVE-2099-9999", "CVE-2099-0001", "CVE-2099-0009"}}}, model.TrialRead},
	}
	lines := map[string]model.Answer{"9999": "", "0001": model.AnswerProtected, "0009": model.AnswerOnlyIf} // no line, one with a proven setting that is shut, one with a person
	seen := 0
	for _, kind := range []model.FindingKind{model.FindingRows, model.FindingDetection} {
		for _, v := range model.Verdicts() {
			if !v.Listed() {
				continue
			}
			for _, basis := range []model.Basis{model.BasisUnconditional, model.BasisConditionMet, model.BasisPreconditionFalse, model.BasisMitigationApplied, model.BasisExposureUnknown, model.BasisPlatformEOL} {
				for _, proven := range []bool{true, false} {
					for _, trial := range trials {
						for _, unread := range []string{"", "a fact", "a setting"} {
							for _, x := range uses {
								for line, says := range lines {
									f := finding("CVE-2099-"+line, x.u)
									f.Kind, f.Verdict, f.Basis, f.Reviewed, f.Tier = kind, v, basis, proven, map[bool]model.Tier{true: model.TierT1, false: model.TierT3}[proven]
									switch unread {
									case "a fact":
										f.MissingFacts = []string{"sshd.logingracetime"}
									case "a setting":
										f.Notes = []string{"mitigation timeout could not be evaluated: unknown facts: sshd.logingracetime"}
									}
									// The rule in other words.
									var want model.Answer
									word := model.AnswerNotInUse
									if basis == model.BasisMitigationApplied {
										word = model.AnswerProtected
									}
									missing := unread == "a fact" || unread == "a setting" && v == model.VerdictExposed
									switch {
									case v == model.VerdictVersionUnknown || v == model.VerdictPotential:
										want = model.AnswerNotChecked
									case basis == model.BasisPlatformEOL:
										want = model.AnswerYes
									case v == model.VerdictAffectedNotExposed && proven:
										want = word
									case v == model.VerdictAffectedNotExposed:
										want = model.AnswerOnlyIf
									case v == model.VerdictAffectedExposureUnknown:
										if want = model.AnswerNotChecked; x.says == model.AnswerOnlyIf {
											want = model.AnswerOnlyIf
										}
									case missing:
										want = model.AnswerNotChecked
									case basis == model.BasisConditionMet:
										want = model.AnswerYes
									case says != "": // somebody has read the flaw
										want = says
									case kind == model.FindingDetection && basis == model.BasisUnconditional:
										if want = model.AnswerYes; x.says == model.AnswerOnlyIf {
											want = model.AnswerOnlyIf
										}
									default:
										want = x.says
									}
									if early := v == model.VerdictVersionUnknown || v == model.VerdictPotential || basis == model.BasisPlatformEOL; x.shut && !early && want.Counts() {
										want = x.says // proven for this machine, whatever else is there
									} else if x.shut && !early && v == model.VerdictExposed && !missing && basis != model.BasisConditionMet && says == model.AnswerProtected {
										want = x.says // both are proven, and what belongs to the machine stands first
									}
									if trial.read != model.TrialNone && v == model.VerdictExposed && basis != model.BasisPlatformEOL {
										// What says no is what is proven for this machine, and for a flaw without a
										// condition of its own also what its line says and that it did not run.
										own := basis == model.BasisConditionMet || missing
										no := x.shut || !own && (says == model.AnswerProtected || says == "" && x.says == model.AnswerOnlyIf)
										if want = model.AnswerYes; trial.read == model.TrialUnread && no {
											want = model.AnswerNotChecked
										}
									}
									j := New(file, machine("1", "0", "0", "none"), nil)
									for _, o := range trial.open {
										j.Open(o)
									}
									got := j.Of(&f)
									if seen++; got.Answer != want {
										t.Fatalf("%s, %s, %s, proven %v, unread %q, used %+v, line %s, tried %+v: %+v, want %s", kind, v, basis, proven, unread, x.u, line, trial, got, want)
									}
									if got.Answer == model.AnswerYes && missing && basis != model.BasisPlatformEOL && trial.read == model.TrialNone {
										t.Fatalf("%s %s: something was not read, and the answer is Yes", v, basis)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if seen < 20000 {
		t.Errorf("only %d combinations", seen)
	}
}

// Each reason is one short line, and says what decided.
func TestReasonsOfADetection(t *testing.T) {
	for _, c := range []struct {
		change func(f *model.Finding)
		answer model.Answer
		why    string
	}{
		{func(f *model.Finding) {
			f.Basis = model.BasisConditionMet
			f.Evidence = []model.FactValue{{Path: "sshd.logingracetime", Value: 120}}
		}, model.AnswerYes, "sshd.logingracetime 120"},
		{func(f *model.Finding) {
			f.Verdict, f.Basis, f.MissingFacts = model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, []string{"sshd.logingracetime"}
		}, model.AnswerNotChecked, "sshd.logingracetime could not be read"},
		{func(f *model.Finding) { f.Verdict = model.VerdictPotential }, model.AnswerNotChecked, "Only seen from outside"},
		{func(f *model.Finding) { f.InUse = &model.Use{State: model.UseNotBuilt, How: model.HowNoSetting} }, model.AnswerNotInUse, "Not built into this kernel"},
	} {
		f := finding("CVE-2099-9999", nil)
		f.Kind = model.FindingDetection
		c.change(&f)
		if a := New(nil, machine("", "", "", ""), nil).Of(&f); a.Answer != c.answer || a.Why != c.why {
			t.Errorf("%+v, want %s: %s", a, c.answer, c.why)
		}
	}
}
