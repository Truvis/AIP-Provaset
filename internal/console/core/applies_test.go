package core

import (
	"slices"
	"testing"

	"provaset/internal/model"
)

// The table of DECISIONS 1 of design A, in the form of a page. Each state can only make the
// answer less than "Yes" when something was read, and what was not read says so.
func TestJudge(t *testing.T) {
	version := AppliesCondition{State: ConditionThere, Needs: "The fix is missing", Read: "1:9.2p1-2"}
	there := AppliesCondition{State: ConditionThere, Needs: "sshd waits for logins", Read: "Port 22"}
	setting := AppliesCondition{State: ConditionNotThere, Proven: true, Word: AnswerProtected, Read: "LoginGraceTime 0"}
	unused := AppliesCondition{State: ConditionNotThere, Proven: true, Word: AnswerNotInUse, Read: "Not running"}
	claimed := AppliesCondition{State: ConditionNotThere, Word: AnswerProtected, Needs: "LoginGraceTime is not 0 for every ssh server", Read: "LoginGraceTime 0"}
	unread := AppliesCondition{State: ConditionNotRead, Needs: "Logins with GSSAPI are on", Read: "sshd_config could not be opened"}
	person := AppliesCondition{State: ConditionPerson, Needs: "Somebody unpacks a strange archive"}
	step := AppliesCondition{State: ConditionThere, Needs: "Accounts may make a network of their own", Read: "unprivileged_userns_clone 1", ShutBy: "kernel.unprivileged_userns_clone=0"}
	for _, tc := range []struct {
		name string
		in   []AppliesCondition
		want Answer
		why  string
	}{
		{"every condition is there", []AppliesCondition{version, there}, AnswerYes, "Port 22"},
		{"what somebody can change is the reason", []AppliesCondition{version, step, there}, AnswerYes, "unprivileged_userns_clone 1"},
		{"nothing is known", nil, AnswerNotChecked, ""},
		{"a proven setting stands in the way", []AppliesCondition{version, there, setting}, AnswerProtected, "LoginGraceTime 0"},
		{"proven that nothing uses it", []AppliesCondition{version, unused}, AnswerNotInUse, "Not running"},
		{"in the way, and nobody has shown that it protects", []AppliesCondition{version, there, claimed}, AnswerOnlyIf, "LoginGraceTime is not 0 for every ssh server (read: LoginGraceTime 0)"},
		{"a condition was not read", []AppliesCondition{version, there, unread}, AnswerNotChecked, "sshd_config could not be opened"},
		{"somebody has to do something", []AppliesCondition{version, there, person}, AnswerOnlyIf, "Somebody unpacks a strange archive"},
		{"what is proven decides before what was not read", []AppliesCondition{version, unread, setting}, AnswerProtected, "LoginGraceTime 0"},
		{"not read comes before a person", []AppliesCondition{version, person, unread}, AnswerNotChecked, "sshd_config could not be opened"},
		{"a proof without a word is none", []AppliesCondition{version, {State: ConditionNotThere, Proven: true, Needs: "A program uses it", Read: "x"}}, AnswerOnlyIf, "a program uses it (read: x)"},
	} {
		if got := AnswerOfLines(tc.in); got.Answer != tc.want || got.Why != tc.why {
			t.Errorf("%s: %s %q, want %s %q", tc.name, got.Answer, got.Why, tc.want, tc.why)
		}
	}
}

// A page says the answer of the scan and no other one, with the conditions that the scan read.
// No line looks as if it shut the flaw out when the scan does not say so.
func TestConditionsOfAPage(t *testing.T) {
	f := Finding{Verdict: model.VerdictExposed, Origin: OriginFeed, InstalledVersion: "6.12.90-1", Package: "linux-image", Fix: Fix{Kind: FixUpdate, Package: "linux"}}
	account := model.ConditionRead{ID: "account-here", Shape: "accounts", Asks: "Somebody here is not root", Read: "3 accounts", State: ConditionThere}
	bpf := model.ConditionRead{ID: "bpf", Shape: "kernel-setting", Asks: "Accounts may load BPF programs", Read: "`kernel.unprivileged_bpf_disabled 2`", State: ConditionNotThere, Proven: true, Keep: "Keep `kernel.unprivileged_bpf_disabled 2`."}
	perf := model.ConditionRead{ID: "perf", Shape: "kernel-setting", Asks: "Accounts may watch other programs", Read: "`kernel.perf_event_paranoid 3`", State: ConditionNotThere, Proven: true}
	person := model.ConditionRead{ID: "file", Shape: model.ShapePerson, Asks: "Somebody opens a strange file", Read: "The machine cannot show it", State: ConditionPerson}
	rest := model.ConditionRead{ID: "not-read-yet", Shape: model.ShapeNotSorted, Asks: "What else this flaw takes", Read: "Nobody has read this flaw yet", State: ConditionNotRead}
	all := []model.ConditionRead{account, bpf, perf, person, rest}
	for _, c := range []struct {
		what  string
		said  *model.Applies
		lines []AppliesCondition
		why   string
	}{
		{"no scan has asked", nil, []AppliesCondition{{State: ConditionNotRead, Needs: "What else it takes", Read: "No scan has asked yet"}}, "No scan has asked yet"},
		{"protected", &model.Applies{Answer: AnswerProtected, Why: "unprivileged_bpf_disabled 2", Takes: [][]string{{"account-here"}, {"bpf"}}}, []AppliesCondition{
			{State: ConditionThere, Needs: "Somebody here is not root", Read: "3 accounts"},
			{State: ConditionNotThere, Needs: "Accounts may load BPF programs", Read: "kernel.unprivileged_bpf_disabled 2", Code: true, Proven: true, Word: AnswerProtected, Keep: "kernel.unprivileged_bpf_disabled 2"}}, "unprivileged_bpf_disabled 2"},
		{"one reader alone", &model.Applies{Answer: AnswerOnlyIf, Why: "accounts may load BPF programs", Takes: [][]string{{"bpf"}}}, []AppliesCondition{
			{State: ConditionNotThere, Needs: "Accounts may load BPF programs", Read: "kernel.unprivileged_bpf_disabled 2", Code: true, Keep: "kernel.unprivileged_bpf_disabled 2"}}, "accounts may load BPF programs"},
		{"one of two is enough", &model.Applies{Answer: AnswerProtected, Why: "both are shut", Takes: [][]string{{"bpf", "perf"}}}, []AppliesCondition{
			{State: ConditionNotThere, Needs: "Accounts may load BPF programs, or accounts may watch other programs", Read: "kernel.unprivileged_bpf_disabled 2", Code: true, Proven: true, Word: AnswerProtected, Keep: "kernel.unprivileged_bpf_disabled 2"}}, "both are shut"},
		{"a person", &model.Applies{Answer: AnswerOnlyIf, Why: "somebody opens a strange file", Takes: [][]string{{"file"}}}, []AppliesCondition{{State: ConditionPerson, Needs: "Somebody opens a strange file"}}, "somebody opens a strange file"},
		{"nobody has read it", &model.Applies{Answer: AnswerNotChecked, Why: "Nobody has read this flaw yet", Takes: [][]string{{"not-read-yet"}}}, []AppliesCondition{{State: ConditionNotRead, Needs: "What else this flaw takes", Read: "Nobody has read this flaw yet"}}, "Nobody has read this flaw yet"},
		{"what a machine does not have any more", &model.Applies{Answer: AnswerYes, Why: "x", Takes: [][]string{{"gone"}}}, nil, "x"},
	} {
		f.Applies = c.said
		list := ConditionsOf(f, nil, nil, "", Taken(all, c.said))
		if len(list) != len(c.lines)+1 || list[0].Read != "6.12.90-1" || !slices.Equal(list[1:], c.lines) {
			t.Errorf("%s:\n%+v\nwant\n%+v", c.what, list[1:], c.lines)
		}
		a := Explain(f, list)
		if a.Answer != f.Answer() || a.Why != c.why {
			t.Errorf("%s: %s %q, want %s %q", c.what, a.Answer, a.Why, f.Answer(), c.why)
		}
		if own := AnswerOfLines(list).Answer; own != a.Answer && len(c.lines) > 0 {
			t.Errorf("%s: the lines say %s, the answer is %s", c.what, own, a.Answer)
		}
	}
	// Nobody knows whether the version has the flaw: nothing else is a question.
	f.Verdict, f.Applies = model.VerdictVersionUnknown, &model.Applies{Answer: AnswerNotChecked, Takes: [][]string{{"bpf"}}}
	if list := ConditionsOf(f, nil, nil, "", Taken(all, f.Applies)); len(list) != 1 || list[0].State != ConditionNotRead {
		t.Errorf("an unknown version: %+v", list)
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
