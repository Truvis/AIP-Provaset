package core

import (
	"testing"

	"provaset/internal/model"
)

// The table of DECISIONS 1 of design A. Each state can only make the answer less than "Yes"
// when something was read, and what was not read says so.
func TestJudge(t *testing.T) {
	version := AppliesCondition{State: ConditionThere, Needs: "The fix is missing", Read: "1:9.2p1-2"}
	there := AppliesCondition{State: ConditionThere, Needs: "sshd waits for logins", Read: "Port 22"}
	setting := AppliesCondition{State: ConditionNotThere, Proven: true, Word: AnswerProtected, Read: "LoginGraceTime 0"}
	unused := AppliesCondition{State: ConditionNotThere, Proven: true, Word: AnswerNotInUse, Read: "Not running"}
	claimed := AppliesCondition{State: ConditionNotThere, Word: AnswerProtected, Read: "LoginGraceTime 0"}
	unread := AppliesCondition{State: ConditionNotRead, Needs: "Logins with GSSAPI are on", Read: "sshd_config could not be opened"}
	person := AppliesCondition{State: ConditionPerson, Needs: "Somebody unpacks a strange archive"}
	for _, tc := range []struct {
		name string
		in   []AppliesCondition
		all  bool
		want Answer
		why  string
	}{
		{"every condition is there", []AppliesCondition{version, there}, false, AnswerYes, "Port 22"},
		{"only the version is known", []AppliesCondition{version}, false, AnswerNotChecked, ""},
		{"nothing is known", nil, false, AnswerNotChecked, ""},
		{"a person has looked, and it takes nothing else", []AppliesCondition{version}, true, AnswerYes, ""},
		{"a proven setting stands in the way", []AppliesCondition{version, there, setting}, false, AnswerProtected, "LoginGraceTime 0"},
		{"proven that nothing uses it", []AppliesCondition{version, unused}, false, AnswerNotInUse, "Not running"},
		{"in the way, and nobody has shown that it protects", []AppliesCondition{version, there, claimed}, false, AnswerOnlyIf, "somebody changes LoginGraceTime 0"},
		{"the part with the flaw is not in use now", []AppliesCondition{version, {State: ConditionNotThere, Needs: "A browser for printers is set to start", Read: "cups-browsed does not run"}}, false, AnswerOnlyIf, "a browser for printers is set to start"},
		{"a condition was not read", []AppliesCondition{version, there, unread}, false, AnswerNotChecked, "sshd_config could not be opened"},
		{"somebody has to do something", []AppliesCondition{version, there, person}, false, AnswerOnlyIf, "somebody unpacks a strange archive"},
		{"what is proven decides before what was not read", []AppliesCondition{version, unread, setting}, false, AnswerProtected, "LoginGraceTime 0"},
		{"not read comes before a person", []AppliesCondition{version, person, unread}, false, AnswerNotChecked, "sshd_config could not be opened"},
		{"a proof without a word is none", []AppliesCondition{version, {State: ConditionNotThere, Proven: true, Read: "x"}}, false, AnswerOnlyIf, "x"},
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
					if got := AnswerOf(v, ProvenBy(tier, reviewed), basis, false, ""); got == AnswerYes {
						t.Errorf("%s: something was not read, and the answer is Yes", v)
					}
					got := AnswerOf(v, ProvenBy(tier, reviewed), basis, true, "")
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

// What a scan saw in use is one more condition, and nothing else. What is not in this build of
// a kernel is the only thing that it rules out, and that something runs is no "Yes".
func TestUseIsACondition(t *testing.T) {
	use := func(s model.UseState, h model.UseHow) *model.Use { return &model.Use{State: s, How: h, Part: "x"} }
	uses := []*model.Use{nil, use(model.UseNow, model.HowRuns), use(model.UseNow, model.HowLoaded), use(model.UseNotKnown, model.HowNamed), use(model.UseCanStart, model.HowAnyAccount), use(model.UseCanStart, model.HowLoadable),
		use(model.UseOnDisk, model.HowNotRunning), use(model.UseBlocked, model.HowBlocked), use(model.UseNotInstalled, model.HowNoPackage), use(model.UseNotBuilt, model.HowNoSetting)}
	byVersion := map[model.UseState]Answer{"": AnswerNotChecked, model.UseNow: AnswerNotChecked, model.UseNotKnown: AnswerNotChecked, model.UseCanStart: AnswerOnlyIf,
		model.UseOnDisk: AnswerOnlyIf, model.UseBlocked: AnswerNotChecked, model.UseNotInstalled: AnswerNotInUse, model.UseNotBuilt: AnswerNotInUse}
	for _, v := range append(model.Verdicts(), model.VerdictPotential) {
		if !v.Listed() {
			continue
		}
		for _, origin := range []Origin{OriginFeed, OriginDetection} {
			for _, u := range uses {
				state := model.UseState("")
				if u != nil {
					state = u.State
				}
				f := Finding{Verdict: v, Origin: origin, InUse: u, Package: "x", Fix: Fix{Kind: FixUpdate, Package: "x"}}
				if v == model.VerdictAffectedNotExposed {
					f.Basis = model.BasisPreconditionFalse
				}
				got, conditions := f.Answer(), Applies{}
				if origin == OriginFeed && v != model.VerdictAffectedNotExposed {
					list, all := ConditionsOf(f, nil, nil, "")
					if conditions = Judge(list, all); conditions.Answer != got {
						t.Errorf("%s with %s: the conditions say %s, the list says %s", f.Shown(), state, conditions.Answer, got)
					}
				}
				switch shown := f.Shown(); {
				case !useAsked(shown):
					if got != AnswerNotChecked {
						t.Errorf("%s with %s is %s, and nobody knows whether the version has the flaw", shown, state, got)
					}
				case shown == ExposedByVersion || shown == model.VerdictAffectedExposureUnknown:
					if got != byVersion[state] {
						t.Errorf("%s with %q is %s, want %s", shown, state, got, byVersion[state])
					}
				}
				if got == AnswerYes && origin == OriginFeed {
					t.Errorf("%s with %s: a version alone says Yes", f.Shown(), state)
				}
			}
		}
	}
	// A detection that has found its own condition there has the answer, whatever runs.
	for _, x := range []struct {
		basis model.Basis
		use   model.UseState
		want  Answer
	}{{model.BasisConditionMet, model.UseOnDisk, AnswerYes}, {model.BasisConditionMet, model.UseCanStart, AnswerYes}, {model.BasisConditionMet, model.UseNotBuilt, AnswerNotInUse},
		{model.BasisUnconditional, model.UseOnDisk, AnswerOnlyIf}, {model.BasisUnconditional, model.UseNow, AnswerYes}, {model.BasisUnconditional, model.UseNotKnown, AnswerYes}, {model.BasisPlatformEOL, "", AnswerYes}} {
		if got := AnswerOf(model.VerdictExposed, false, x.basis, true, x.use); got != x.want {
			t.Errorf("exposed, %s, %s: %s, want %s", x.basis, x.use, got, x.want)
		}
	}
	// The reason is what would have to change, and what the scan has seen stands beside it.
	list, all := ConditionsOf(Finding{Verdict: model.VerdictExposed, Origin: OriginFeed, InUse: use(model.UseOnDisk, model.HowNotRunning)}, nil, nil, "")
	if a := Judge(list, all); a.Why != "somebody starts it" || len(a.Conditions) != 2 || a.Conditions[1].Read != "Not running when we looked: x" {
		t.Errorf("%+v", a)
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

// What was read and what was not, in words. A value that nobody knows is no value.
func TestReadInWords(t *testing.T) {
	for want, missing := range map[string][]string{
		"Could not be read":                                             nil,
		"/etc/ssh/ssh_config could not be opened":                       {"instances.sshd.complete", "kv./etc/ssh/ssh_config.verifyhostkeydns"},
		"/etc/ssh/sshd_config could not be opened":                      {"sshd.logingracetime"},
		"Whether sshd runs, and with which settings, could not be read": {"instances.sshd.complete", "proc.sshd"},
		"Whether cups-browsed starts by itself could not be read":       {"unit.cups-browsed.service.enabled"},
		"kernel.unprivileged_bpf_disabled could not be read":            {"sysctl.kernel.unprivileged_bpf_disabled"},
		"The open ports could not be read":                              {"listening(631, \"udp\")"},
	} {
		if got := NotReadText(missing); got != want {
			t.Errorf("%v: %q, want %q", missing, got, want)
		}
	}
	l := ChainLink{Kind: LinkMitigation, Outcome: ChainOpen, Reads: []ChainRead{{Path: "sshd.logingracetime", Value: "60"}, {Path: "instances.sshd.logingracetime"}}}
	if text, code := l.ReadText(&model.Detection{Summary: "within LoginGraceTime."}); text != "LoginGraceTime 60" || !code {
		t.Errorf("a setting: %q %v", text, code)
	}
}

// What something is called says what is wrong with it. What gets no fixes any more is no
// program that is out of date (line 13 of MUST-HOLD), and what could not be read is not said
// to be there.
func TestTitleOfEachKind(t *testing.T) {
	for _, x := range []struct {
		v         Vulnerability
		title, do string
	}{
		{Vulnerability{Name: "OpenSSH", FixedVersion: "1:9.2p1-2+deb12u5", Fix: Fix{Kind: FixUpdate, Package: "openssh"}}, "OpenSSH is out of date", "Update to 1:9.2p1-2+deb12u5"},
		{Vulnerability{Name: "Linux kernel", Fix: Fix{Kind: FixRestart, Ecosystem: model.EcosystemDeb, Distro: "debian", Package: "linux"}}, "Linux kernel is out of date", "Restart the machine"},
		{Vulnerability{Name: "Debian 10", Fix: Fix{Kind: FixRelease, Distro: "debian", Release: "10"}}, "The system gets no security fixes any more", "Move to a release that still gets them"},
		{Vulnerability{Name: "PHP", Fix: Fix{Kind: FixRelease, Package: "php"}}, "PHP gets no security fixes any more", "Move to a version that still gets them"},
		{Vulnerability{Flaw: "A password is not asked for.", Name: "Redis", Fix: Fix{Kind: FixSetting, Package: "redis"}}, "A password is not asked for", "Change a setting"},
		{Vulnerability{Flaw: "glibc dynamic loader buffer overflow", Fix: Fix{Kind: FixUnread}}, "Installed software could not be read", "Let the scanner read what is installed"},
		{Vulnerability{Name: "nginx", Fix: Fix{Kind: FixUnread, Package: "nginx"}}, "nginx could not be read", "Let the scanner read what is installed"},
		{Vulnerability{Name: "expat", Fix: Fix{Kind: FixNone, Distro: "debian", Package: "expat"}}, "expat", "No update from Debian yet"},
		{Vulnerability{Flaw: "A flaw", Fix: Fix{Kind: FixUpdate}}, "A flaw is out of date", "Install the update"}, // never without a name
	} {
		x.v.say("")
		if x.v.Title != x.title || x.v.Do != x.do {
			t.Errorf("%s: %q, %q, want %q, %q", x.v.Fix.Kind, x.v.Title, x.v.Do, x.title, x.do)
		}
	}
}

// A file that was read and does not have the setting is no file that could not be opened:
// whoever gives the scanner more rights for it has worked for nothing. The answer stays open.
func TestASettingThatIsNotInItsFile(t *testing.T) {
	const file = "/etc/ssh/ssh_config"
	det := &model.Detection{Summary: "Only with VerifyHostKeyDNS.", Exposure: &model.Condition{Expr: `kv["` + file + `"]["verifyhostkeydns"][0] == "yes"`, Description: "True when VerifyHostKeyDNS is on."}}
	f := Finding{Verdict: model.VerdictAffectedExposureUnknown, Basis: model.BasisExposureUnknown, Origin: OriginDetection, InstalledVersion: "1", Fix: Fix{Kind: FixUpdate, Package: "openssh"}}
	r := &model.Finding{Verdict: f.Verdict, Basis: f.Basis, MissingFacts: []string{"kv." + file}, Evidence: []model.FactValue{{Path: "kv." + file + ".verifyhostkeydns", Value: false}}}
	for _, x := range []struct {
		name    string
		missing []string
		read    []model.FactValue
		want    string
		command bool
	}{
		{"read, and not in it", r.MissingFacts, r.Evidence, "VerifyHostKeyDNS is not set in " + file + ". What counts then is not known", false},
		{"not read", r.MissingFacts, nil, file + " could not be opened", true},
		{"one of two was not read", []string{"kv." + file, "kv./etc/ssh/other.x"}, r.Evidence, "/etc/ssh/other could not be opened", true},
	} {
		r.MissingFacts, r.Evidence = x.missing, x.read
		list, all := ConditionsOf(f, r, det, "provaset")
		a := Judge(list, all)
		if a.Answer != AnswerNotChecked || a.Why != x.want || (list[1].Command != "") != x.command {
			t.Errorf("%s: %s, %q, command %q", x.name, a.Answer, a.Why, list[1].Command)
		}
	}
}

// Who has installed the update and not restarted the program reads that, and not that a
// version could not be compared.
func TestWhatIsLeftIsTheReason(t *testing.T) {
	for kind, want := range map[FixKind]string{FixRestart: "The update is installed, the old version still runs", FixStop: "The package is gone, and its program still runs", FixBuild: "The version could not be compared"} {
		f := Finding{Verdict: model.VerdictVersionUnknown, Origin: OriginDetection, Fix: Fix{Kind: kind, Package: "openssh"}}
		list, all := ConditionsOf(f, &model.Finding{Verdict: f.Verdict, Notes: []string{"openssh-client 3 and sshd are not the same"}}, nil, "")
		if a := Judge(list, all); a.Answer != AnswerNotChecked || a.Why != want || list[0].Read == "" {
			t.Errorf("%s: %s, %q, read %q", kind, a.Answer, a.Why, list[0].Read)
		}
	}
}
