package applies

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

const (
	head = `{"kind":"applies","schema_version":"1.1","distro":"debian","release":"13","architectures":["amd64"],"feed":"readers","feed_time":"2026-12-26T00:00:00Z","url":"https://example.com/","licence":"LicenseRef-Test","conditions":%d,"builds":[` + builds + `]}`
	// Two builds that were read, and one that answers were carried to. Nobody has read the
	// settings of 6.12.121-1.
	builds = `{"package":"linux","version":"6.12.121-1"},{"package":"linux","version":"6.12.122-1","settings":{"amd64":"` + debians + `"}},{"package":"linux","version":"6.12.123-1","settings":{"amd64":"` + debians + `"},"rules_of":"6.12.122-1"},` +
		`{"package":"linux","version":"6.12.124-1","source":"` + others + `","settings":{"amd64":"` + debians + `"},"shown":{"6.12.123-1":"` + others + `"},"rules_of":"6.12.123-1"}`
	debians  = "1111111111111111111111111111111111111111111111111111111111111111" // the digest of the settings that were read
	others   = "2222222222222222222222222222222222222222222222222222222222222222"
	sources  = `"sources":[{"url":"https://example.com/a","says":"it is so","seen":"2026-12-26"}],"read_by":["reader"],"checked_by":["checker"]`
	provenIn = `"proven":{"how":"lab","where":"a virtual machine","on":"2026-12-26","states":["0: in","1: refused"]},"approved_by":null}`
	notYet   = `"proven":null,"approved_by":null}`
)

// condition makes a line. shut is a list in JSON.
func condition(id, shape, fact, open, shut, word, more, proof string) string {
	return fmt.Sprintf(`{"condition":%q,"shape":%q,"fact":%s,"open":%s,"shut":%s,"asks":"The door %s is open","shown":%q,"true":"It is open.","false":"It is shut.","unread":"Nobody could look at it.","word":%q,%s%s,%s`,
		id, shape, fact, open, shut, id, "`"+id+" {value}`", word, more, sources, proof)
}

func person(id string) string {
	return fmt.Sprintf(`{"condition":%q,"shape":"person","asks":"Somebody opens a strange file","true":"Somebody does.","false":"Nobody can know.","unread":"The machine cannot show it.","word":"only_if",%s,%s`, id, sources, notYet)
}

func flaw(id, takes, checked string) string {
	return fmt.Sprintf(`{"package":"linux","versions":["6.12.122-1"],"ids":[%q],"all":%s,"needs":"Somebody needs an account.","read_by":["reader"],"checked_by":%s}`, id, takes, checked)
}

func testLines() (conditions, flaws []string) {
	sysctl := func(key string) string { return `{"fact":"sysctl","key":"kernel.` + key + `"}` }
	conditions = []string{
		condition("a-proven", "kernel-setting", sysctl("a"), `["0"]`, `["1",">5"]`, "protected", `"keep":"Keep `+"`kernel.a {value}`"+`.","shut_by":"kernel.a=1","doors":["a-way-in","b-way-in"],`, provenIn),
		condition("b-not-proven", "kernel-setting", sysctl("b"), `["0"]`, `["1"]`, "protected", `"shut_by":"kernel.b=1",`, notYet),
		condition("c-proven", "kernel-setting", sysctl("c"), `["0"]`, `["1"]`, "not_in_use", `"short":"Not here at all","shut_by":"kernel.c=1",`, provenIn),
		condition("d-loose", "service-used", `{"fact":"applets","names":["httpd"]}`, `["runs"]`, `["never"],"loose":["none"]`, "protected", "", provenIn),
		condition("e-part", "device", `{"fact":"kernel_part"}`, `["loaded","built in","loads by itself"]`, `["waits for a device","blocked","not on this machine","not in this build"],"loose":["waits for a plug"]`, "not_in_use", "", provenIn),
		person("f-person"),
		condition("g-package", "package-part", `{"fact":"pkg_any","names":["qemu-system-*"]}`, `["some"]`, `["none"]`, "not_in_use", "", provenIn),
	}
	flaws = []string{
		flaw("2099-0001", `["a-proven"]`, `["checker"]`), flaw("2099-0002", `["b-not-proven"]`, `["checker"]`), flaw("2099-0003", `["a-proven","f-person"]`, `["checker"]`), flaw("2099-0004", `[["a-proven","c-proven"]]`, `["checker"]`),
		flaw("2099-0005", `["a-proven"]`, `[]`), flaw("2099-0006", `["d-loose"]`, `["checker"]`), flaw("2099-0007", `["e-part"]`, `["checker"]`), flaw("2099-0008", `["b-not-proven","c-proven"]`, `["checker"]`),
		flaw("2099-0009", `["f-person"]`, `["checker"]`), flaw("2099-0010", `["g-package"]`, `["checker"]`), flaw("2099-0011", `[["a-proven","b-not-proven"]]`, `["checker"]`),
	}
	return conditions, flaws
}

func entryOf(raw []byte) model.Bundle {
	return model.Bundle{Kind: model.BundleApplies, Distro: "debian", Release: "13", Feed: "readers", FeedTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), URL: "https://example.com/", Licence: "LicenseRef-Test", Records: bytes.Count(raw, []byte{'\n'}) - 1}
}

func text(conditions, flaws []string) []byte {
	return []byte(fmt.Sprintf(head, len(conditions)) + "\n" + strings.Join(slices.Concat(conditions, flaws), "\n") + "\n")
}

func testFile(t testing.TB) *File {
	t.Helper()
	raw := text(testLines())
	f, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// machine is a Debian 13 with the given values of kernel.a and the others, "" for one that
// nobody could read.
func machine(a, b, c, httpd string) *model.Facts {
	f := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "13"}, Kernel: &model.KernelFact{Release: "6.12.122+deb13-amd64", Package: "linux-image-6.12.122+deb13-amd64", PackageVersion: "6.12.122-1"},
		Pkg:         map[string]model.PkgFact{"linux-image-6.12.122+deb13-amd64": {Version: "6.12.122-1", Manager: model.ManagerDpkg, Arch: "amd64", Source: "linux-signed-amd64", SourceVersion: "6.12.122+1"}},
		KernelParts: &model.KernelPartsFact{Release: "6.12.122+deb13-amd64", Proven: true, Settings: debians}, Readings: map[string]model.Reading{"accounts": model.ReadValue(model.ReadSome, "3 accounts")}}
	for name, v := range map[string]string{"sysctl:kernel.a": a, "sysctl:kernel.b": b, "sysctl:kernel.c": c, "applets:httpd": httpd} {
		if v != "" {
			f.Readings[name] = model.ReadValue(v, "")
		} else {
			f.Readings[name] = model.NotRead("This account may not read it.")
		}
	}
	return f
}

func finding(id string, use *model.Use) model.Finding {
	return model.Finding{ID: id, Verdict: model.VerdictExposed, Kind: model.FindingRows, Basis: model.BasisUnconditional, InUse: use,
		Affected: []model.AffectedPackage{{Ecosystem: model.EcosystemDeb, Source: "linux", Package: "linux-image-6.12.122+deb13-amd64", InstalledVersion: "6.12.122-1"}}}
}

func TestJudge(t *testing.T) {
	file := testFile(t)
	now, disk := &model.Use{State: model.UseNow, How: model.HowBuiltIn}, &model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "bnxt_en"}
	device := func(name string, value string) func(*model.Facts) {
		return func(f *model.Facts) { f.Readings["kmod:"+name] = model.ReadValue(value, "not loaded") }
	}
	for _, c := range []struct {
		what, id   string
		a, b, c, d string
		use        *model.Use
		more       func(*model.Facts)
		want       model.Answer
		why        string
	}{
		{"a proven condition that is not there", "0001", "1", "", "", "", now, nil, model.AnswerProtected, "a-proven 1"},
		{"a number above a bound", "0001", "7", "", "", "", now, nil, model.AnswerProtected, "a-proven 7"},
		{"it is there", "0001", "0", "", "", "", now, nil, model.AnswerYes, "a-proven 0"},
		{"a value that nobody has looked at", "0001", "3", "", "", "", now, nil, model.AnswerNotChecked, "a-proven 3"},
		{"nobody could read it", "0001", "", "", "", "", now, nil, model.AnswerNotChecked, "This account may not read it"},
		{"not there, and nobody has proven it", "0002", "", "1", "", "", now, nil, model.AnswerOnlyIf, "the door b-not-proven is open (read: b-not-proven 1)"},
		{"a step that shuts it is the reason", "0002", "", "0", "", "", now, nil, model.AnswerYes, "b-not-proven 0"},
		{"a person has to do something", "0003", "0", "", "", "", now, nil, model.AnswerOnlyIf, "somebody opens a strange file"},
		{"a proof counts before a person", "0003", "1", "", "", "", now, nil, model.AnswerProtected, "a-proven 1"},
		{"one of two is enough", "0004", "1", "", "0", "", now, nil, model.AnswerYes, "c-proven 0"},
		{"both are shut", "0004", "1", "", "1", "", now, nil, model.AnswerProtected, "a-proven 1"},
		{"one of two could not be read", "0004", "1", "", "", "", now, nil, model.AnswerNotChecked, "This account may not read it"},
		{"one of two has no proof", "0011", "1", "1", "", "", now, nil, model.AnswerOnlyIf, "the door a-proven is open (read: a-proven 1)"},
		{"one reader alone", "0005", "1", "", "", "", now, nil, model.AnswerOnlyIf, "the door a-proven is open (read: a-proven 1)"},
		{"it does not run now", "0006", "", "", "", "none", now, nil, model.AnswerOnlyIf, "the door d-loose is open"},
		{"it runs", "0006", "", "", "", "runs", now, nil, model.AnswerYes, "The door d-loose is open"},
		{"the proven one counts, wherever it stands", "0008", "", "1", "1", "", now, nil, model.AnswerNotInUse, "Not here at all"},
		{"a person and nothing else", "0009", "", "", "", "", now, nil, model.AnswerOnlyIf, "somebody opens a strange file"},
		{"no such package", "0010", "", "", "", "", now, nil, model.AnswerNotInUse, "It is shut"},
		{"a card that is not here", "0007", "", "", "", "", disk, device("bnxt_en", model.ModuleDevice), model.AnswerNotInUse, "It is shut"},
		{"something that is plugged in", "0007", "", "", "", "", disk, device("bnxt_en", model.ModulePlug), model.AnswerOnlyIf, "the door e-part is open"},
		{"an account can have it loaded", "0007", "", "", "", "", disk, device("bnxt_en", model.ModuleAccounts), model.AnswerYes, "The door e-part is open"},
		{"nobody asked who can load it", "0007", "", "", "", "", disk, nil, model.AnswerNotChecked, "By whom bnxt_en can be loaded could not be read"},
		{"rules of another kernel", "0007", "", "", "", "", disk, func(f *model.Facts) { device("bnxt_en", model.ModuleDevice)(f); f.KernelParts.Proven = false }, model.AnswerNotChecked, "The build rules at hand are not those of this kernel"},
		{"the card is here", "0007", "", "", "", "", &model.Use{State: model.UseNow, How: model.HowLoaded, Part: "bnxt_en"}, nil, model.AnswerYes, "The door e-part is open"},
		{"not built, whatever a line says", "0002", "", "0", "", "", &model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}, nil, model.AnswerNotInUse, "Not built into this kernel"},
		{"blocked, and the rules fit", "0002", "", "0", "", "", &model.Use{State: model.UseBlocked, How: model.HowBlocked, Part: "sctp"}, nil, model.AnswerProtected, "Modprobe is told not to load it: sctp"},
		{"blocked, and the rules do not fit", "0002", "", "0", "", "", &model.Use{State: model.UseBlocked, How: model.HowBlocked, Part: "sctp"}, func(f *model.Facts) { f.KernelParts.Proven = false }, model.AnswerYes, "b-not-proven 0"},

		// Flaws that nobody has read.
		{"unread and in use", "9999", "", "", "", "", now, nil, model.AnswerNotChecked, "Nobody has read this flaw yet"},
		{"unread and not loaded", "9999", "", "", "", "", disk, nil, model.AnswerOnlyIf, "a device or root has bnxt_en loaded"},
		{"unread, and every account can have it loaded", "9999", "", "", "", "", &model.Use{State: model.UseCanStart, How: model.HowLoadable, Part: "sctp"}, nil, model.AnswerNotChecked, "Nobody has read this flaw yet"},
		{"unread, and there is no account", "9999", "", "", "", "", &model.Use{State: model.UseCanStart, How: model.HowLoadable, Part: "sctp"}, func(f *model.Facts) { f.Readings["accounts"] = model.ReadValue(model.ReadNone, "") }, model.AnswerOnlyIf, "somebody here is not root"},
		{"unread, and nobody could look", "9999", "", "", "", "", nil, nil, model.AnswerNotChecked, "Not known, this account may not look at everything"},
		{"unread and not installed", "9999", "", "", "", "", &model.Use{State: model.UseNotInstalled, How: model.HowNoPackage, Part: "x"}, nil, model.AnswerNotInUse, "The package with the part is not installed"},
	} {
		facts := machine(c.a, c.b, c.c, c.d)
		if c.more != nil {
			c.more(facts)
		}
		findings := []model.Finding{finding("CVE-2099-"+c.id, c.use)}
		j := New(file, facts, func(string) ([]string, bool) { return []string{"bnxt_en"}, true })
		read := j.Mark(findings)
		a := findings[0].Applies
		if a == nil || a.Answer != c.want || a.Why != c.why {
			t.Errorf("%s: %+v, want %s: %s", c.what, a, c.want, c.why)
			continue
		}
		for _, names := range a.Takes {
			for _, name := range names {
				if !slices.ContainsFunc(read, func(x model.ConditionRead) bool { return x.ID == name && x.Flaws == 1 }) {
					t.Errorf("%s: the condition %s is not in the list", c.what, name)
				}
			}
		}
		if (a.Answer == model.AnswerProtected || a.Answer == model.AnswerNotInUse) && !slices.ContainsFunc(read, func(x model.ConditionRead) bool { return x.Proven && x.State == model.ConditionNotThere }) {
			t.Errorf("%s: %s without a proof", c.what, a.Answer)
		}
	}
}

// A new build of the package gets no answer from a line that was read for the one before. The
// reason names the version that was read and the answer there, and it stays a reason.
func TestAnotherBuildIsNotRead(t *testing.T) {
	file := testFile(t)
	facts := machine("1", "1", "1", "none")
	facts.Kernel.PackageVersion = "6.12.123-1"
	facts.Pkg["linux-image-6.12.122+deb13-amd64"] = model.PkgFact{Version: "6.12.123-1", Manager: model.ManagerDpkg, Source: "linux", Arch: "amd64"}
	seen := map[string]bool{}
	for n := 1; n <= 11; n++ {
		id := fmt.Sprintf("CVE-2099-%04d", n)
		use := func() *model.Use { return &model.Use{State: model.UseNow, How: model.HowBuiltIn} }
		before := []model.Finding{finding(id, use())}
		New(file, machine("1", "1", "1", "none"), nil).Mark(before)
		there := before[0].Applies.Answer
		findings := []model.Finding{finding(id, use())}
		read := New(file, facts, nil).Mark(findings)
		want := "Read for 6.12.122-1 (there: " + there.Word() + "), not for 6.12.123-1"
		if there == model.AnswerNotChecked {
			want = "Read for 6.12.122-1, not for 6.12.123-1"
		}
		if a := findings[0].Applies; a.Answer != model.AnswerNotChecked || a.Why != want {
			t.Errorf("%s: %+v, want %s", id, a, want)
		}
		for _, c := range read { // what was looked up for the other version stands in no list
			if c.State == model.ConditionNotThere || c.Flaws != 1 {
				t.Errorf("%s: the condition %+v has no place here", id, c)
			}
		}
		seen[string(there)] = true
	}
	for _, a := range []model.Answer{model.AnswerProtected, model.AnswerNotInUse, model.AnswerOnlyIf} {
		if !seen[string(a)] {
			t.Errorf("no flaw of the test is %s in the version that was read", a)
		}
	}

	// A name that is too long is left out, and never the word "not".
	long := finding("CVE-2099-0001", &model.Use{State: model.UseNow, How: model.HowBuiltIn})
	facts.Kernel.PackageVersion = "6.12.123-1" + strings.Repeat("~a", 40)
	New(file, facts, nil).Mark([]model.Finding{long})
	findings := []model.Finding{long}
	New(file, facts, nil).Mark(findings)
	if a := findings[0].Applies; !strings.HasSuffix(a.Why, ", not for this version") {
		t.Errorf("a long version: %+v", a)
	}
}

// A door that a real test went through is open, whatever the settings say, when a person has
// read the test. Nothing that a test says can shut one.
func TestAnOpenDoorCountsMore(t *testing.T) {
	file := testFile(t)
	const seen = "an account has loaded a program"
	for _, c := range []struct {
		what   string
		a      string // what kernel.a says
		open   Opened
		answer model.Answer
		state  model.ConditionState
		read   string
		why    string
	}{
		{what: "a setting says shut, and a read test got in", a: "1", open: Opened{Door: "a-proven", Seen: seen, Reviewed: true}, answer: model.AnswerYes, state: model.ConditionThere, read: "`a-proven 1` was read, and a test got in: " + seen, why: "The door a-proven is open"},
		{what: "the same with a test that nobody has read", a: "1", open: Opened{Door: "a-proven", Seen: seen}, answer: model.AnswerNotChecked, state: model.ConditionNotRead, read: "`a-proven 1` was read, and a test that no person has read got in: " + seen},
		{what: "the setting says the same", a: "0", open: Opened{Door: "a-proven", Seen: seen}, answer: model.AnswerYes, state: model.ConditionThere, read: "`a-proven 0`"},
		{what: "nobody could read the setting", a: "", open: Opened{Door: "a-proven", Seen: seen}, answer: model.AnswerYes, state: model.ConditionThere, read: seen},
		{what: "a door that the condition names", a: "1", open: Opened{Door: "a-way-in", Seen: seen, Reviewed: true}, answer: model.AnswerYes, state: model.ConditionThere, read: "`a-proven 1` was read, and a test got in: " + seen, why: "The door a-proven is open"},
		{what: "another door", a: "1", open: Opened{Door: "another", Seen: seen, Reviewed: true}, answer: model.AnswerProtected, state: model.ConditionNotThere, read: "`a-proven 1`"},
		{what: "the flaw itself has answered", a: "1", open: Opened{Door: "another", Seen: seen, Reviewed: true, Alone: []string{"CVE-2099-0001"}}, answer: model.AnswerYes, state: model.ConditionNotThere, read: "`a-proven 1`", why: seen},
		{what: "it has answered to a test that nobody has read", a: "1", open: Opened{Door: "a-proven", Seen: seen, Alone: []string{"CVE-2099-0001"}}, answer: model.AnswerNotChecked, state: model.ConditionNotThere, read: "`a-proven 1`", why: "A test that no person has read got in, and what was read says no"},
		{what: "the same, and nothing says no", a: "", open: Opened{Door: "a-proven", Seen: seen, Alone: []string{"CVE-2099-0001"}}, answer: model.AnswerYes, state: model.ConditionNotRead, read: "This account may not read it.", why: seen},
	} {
		findings := []model.Finding{finding("CVE-2099-0001", nil), finding("CVE-2099-0008", nil)}
		j := New(file, machine(c.a, "1", "1", ""), nil)
		j.Open(c.open)
		read := j.Mark(findings)
		a := findings[0].Applies
		if a.Answer != c.answer || c.why != "" && a.Why != c.why {
			t.Errorf("%s: %+v, want %s: %s", c.what, a, c.answer, c.why)
		}
		i := slices.IndexFunc(read, func(x model.ConditionRead) bool { return x.ID == "a-proven" })
		if i < 0 || read[i].State != c.state || read[i].Read != c.read {
			t.Errorf("%s: the condition is %+v", c.what, read)
		}
		if value, _ := read[i].ValueRead(); c.a != "" && value != "`a-proven "+c.a+"`" { // the history compares it
			t.Errorf("%s: the value of the setting is lost: %q", c.what, value)
		}
		if a := findings[1].Applies; a.Answer != model.AnswerNotInUse {
			t.Errorf("%s: another flaw is not opened by it: %+v", c.what, a)
		}
	}
}

// A detection that no person has read and a line of the content that persons have read can say
// the opposite. Then nobody knows, and neither of them wins.
func TestACheckThatNobodyHasRead(t *testing.T) {
	file := testFile(t)
	for _, c := range []struct {
		what   string
		id     string
		auto   bool
		use    *model.Use
		answer model.Answer
		why    string
	}{
		{"read by persons", "CVE-2099-0001", false, nil, model.AnswerYes, ""},
		{"read by nobody, against a setting that is proven to shut it", "CVE-2099-0001", true, nil, model.AnswerNotChecked, "A check that no person has read says yes, and what was read says no"},
		{"read by nobody, and the content says nothing about the flaw", "CVE-2099-9999", true, nil, model.AnswerYes, ""},
		{"this kernel does not have the part", "CVE-2099-0001", true, &model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "net/x"}, model.AnswerNotInUse, ""},
	} {
		f := finding(c.id, c.use)
		f.Basis = model.BasisConditionMet
		if c.auto {
			f.Automatic = &model.Automatic{Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Text: "It is on"}
		}
		if a := New(file, machine("1", "1", "1", ""), nil).Of(&f); a.Answer != c.answer || c.why != "" && a.Why != c.why {
			t.Errorf("%s: %+v, want %s", c.what, a, c.answer)
		}
	}
}

// What such a detection says is less never counts where persons have read the flaw, and for a flaw
// that they have not it counts for the packages that it is about, and for no other one.
func TestACheckThatNobodyHasReadTakesNothingAway(t *testing.T) {
	shut := func(f *model.Finding) *model.Finding {
		found := *f
		found.Kind, found.Verdict, found.Basis = model.FindingDetection, model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown
		found.Reason = model.Reason{Takes: "It is on", Read: "it off", Shut: true}
		f.Automatic = &model.Automatic{Verdict: found.Verdict, Basis: found.Basis, HeldBack: model.VerdictAffectedNotExposed, Found: &found}
		return f
	}
	file := testFile(t)
	for n := 1; n <= 11; n++ {
		f := finding(fmt.Sprintf("CVE-2099-%04d", n), nil)
		want := *New(file, machine("1", "1", "1", ""), nil).Of(&f)
		if a := New(file, machine("1", "1", "1", ""), nil).Of(shut(&f)); a.Answer != want.Answer || a.Why != want.Why {
			t.Errorf("%s: %s %q, and without the check %s %q", f.ID, a.Answer, a.Why, want.Answer, want.Why)
		}
	}
	// A line that was read for another build of the kernel, or for another kind of it, is a line too. Its
	// flaw stays "Not checked", and no word of such a check makes it count less.
	for what, change := range map[string]func(*model.Facts, *model.Finding){
		"another build": func(facts *model.Facts, f *model.Finding) {
			facts.Kernel.PackageVersion, f.Affected[0].InstalledVersion = "6.12.125-1", "6.12.125-1"
			p := facts.Pkg["linux-image-6.12.122+deb13-amd64"]
			p.Version, p.SourceVersion = "6.12.125-1", "6.12.125+1"
			facts.Pkg["linux-image-6.12.122+deb13-amd64"] = p
		},
		"another kind": func(facts *model.Facts, _ *model.Finding) { facts.KernelParts.Settings = others },
	} {
		facts, f := machine("1", "1", "1", ""), finding("CVE-2099-0001", &model.Use{State: model.UseNow, How: model.HowBuiltIn})
		change(facts, &f)
		want := *New(file, facts, nil).Of(&f)
		if a := New(file, facts, nil).Of(shut(&f)); a.Answer != model.AnswerNotChecked || a.Why != want.Why || a.Unread || !strings.Contains(a.Why, "(there: Protected)") {
			t.Errorf("%s: %+v, and without the check %+v", what, a, want)
		}
	}
	f := finding("CVE-2099-9999", nil)
	if a := New(file, machine("1", "1", "1", ""), nil).Of(shut(&f)); a.Answer != model.AnswerOnlyIf || a.Why != "it is on (read: it off). Not reviewed" {
		t.Errorf("%+v", a)
	}
	f.Affected = append(f.Affected, model.AffectedPackage{Source: "other", Ecosystem: model.EcosystemDeb, Package: "other", InstalledVersion: "1"})
	if a := New(file, machine("1", "1", "1", ""), nil).Of(&f); a.Answer != model.AnswerNotChecked {
		t.Errorf("nobody has looked at the other package: %+v", a)
	}
}

// What nobody could read never makes an answer that counts less.
func TestUnreadNeverProtects(t *testing.T) {
	file := testFile(t)
	for n := 1; n <= 11; n++ {
		if n == 10 { // it asks the list of packages alone
			continue
		}
		findings := []model.Finding{finding(fmt.Sprintf("CVE-2099-%04d", n), nil)}
		facts := machine("", "", "", "")
		facts.Readings = nil
		New(file, facts, nil).Mark(findings)
		if a := findings[0].Applies; !a.Answer.Counts() {
			t.Errorf("%s: %+v, and nothing was read", findings[0].ID, a)
		}
	}
	findings := []model.Finding{finding("CVE-2099-0010", nil)}
	New(file, &model.Facts{}, nil).Mark(findings)
	if a := findings[0].Applies; !a.Answer.Counts() {
		t.Errorf("without a list of packages: %+v", a)
	}
}

func TestWantsAsksOnce(t *testing.T) {
	file := testFile(t)
	findings := []model.Finding{finding("CVE-2099-0001", nil), finding("CVE-2099-0003", nil), finding("CVE-2099-0007", nil), finding("CVE-2099-0010", nil)}
	var got []string
	for _, a := range Wants(file, findings, func(string) ([]string, bool) { return []string{"bnxt_en", "bnxt_re", "x;rm"}, true }) {
		if err := a.Check(); err != nil {
			t.Error(err)
		}
		got = append(got, a.Reading())
	}
	if want := []string{"accounts", "kmod:bnxt_en", "kmod:bnxt_re", "sysctl:kernel.a"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	if Wants(file, nil, nil) != nil {
		t.Error("a machine without a flaw is asked nothing")
	}
}

func TestShutBy(t *testing.T) {
	file := testFile(t)
	findings := []model.Finding{finding("CVE-2099-0001", nil), finding("CVE-2099-0002", nil), finding("CVE-2099-0005", nil), finding("CVE-2099-0008", nil), finding("CVE-2099-0011", nil)}
	conditions := New(file, machine("0", "0", "0", ""), nil).Mark(findings)
	var list []*model.Finding
	for i := range findings {
		list = append(list, &findings[i])
	}
	got := ShutBy(list, conditions)
	// 0002: nobody has proven that the step shuts it. 0005: one reader alone. 0011: open in two
	// ways, so one step leaves the other one.
	if want := []model.ShutBy{{Do: "kernel.a=1", Condition: "a-proven", Flaws: 1}, {Do: "kernel.c=1", Condition: "c-proven", Flaws: 1}}; !slices.Equal(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// A build that has the repair, or another way in, takes something else than the one before. The
// flaw has two lines then, each about its own versions, and a build in neither of them gets the
// reason of the newest.
func TestAnotherConditionInAnotherBuild(t *testing.T) {
	conditions, flaws := testLines()
	next := strings.Replace(flaw("2099-0001", `["c-proven"]`, `["checker"]`), "6.12.122-1", `6.12.123-1","6.12.124-1`, 1)
	raw := text(conditions, append(flaws, next))
	file, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]struct {
		answer model.Answer
		why    string
	}{
		"6.12.122-1": {model.AnswerProtected, "a-proven 1"},
		"6.12.123-1": {model.AnswerNotInUse, "Not here at all"},
		"6.12.124-1": {model.AnswerNotInUse, "Not here at all"},
		"6.12.125-1": {model.AnswerNotChecked, "Read for 6.12.124-1 (there: Not in use), not for 6.12.125-1"},
	} {
		facts := machine("1", "1", "1", "none")
		facts.Kernel.PackageVersion = version
		facts.Pkg["linux-image-6.12.122+deb13-amd64"] = model.PkgFact{Version: version, Manager: model.ManagerDpkg, Source: "linux", Arch: "amd64"}
		f := finding("CVE-2099-0001", &model.Use{State: model.UseNow, How: model.HowBuiltIn})
		asks := []string{}
		for _, a := range Wants(file, []model.Finding{f}, nil) {
			asks = append(asks, a.Reading())
		}
		if !slices.Contains(asks, "sysctl:kernel.a") || !slices.Contains(asks, "sysctl:kernel.c") {
			t.Errorf("%s: asked for %q", version, asks)
		}
		if got := New(file, facts, nil).Of(&f); got.Answer != want.answer || got.Why != want.why {
			t.Errorf("%s: %+v, want %+v", version, got, want)
		}
	}
	for _, versions := range []string{`6.12.122-1`, `6.12.121-1","6.12.122-1`} {
		raw := text(conditions, append(flaws, strings.Replace(next, `6.12.123-1","6.12.124-1`, versions, 1)))
		if _, err := Parse(entryOf(raw), raw); err == nil || !strings.Contains(err.Error(), "stands twice") {
			t.Errorf("two lines about 6.12.122-1: %v", err)
		}
	}
}

// One version of Debian's kernel is three kernels, and everybody can build a fourth. What was
// read holds for the settings that were read.
func TestAnotherKindOfTheSameKernel(t *testing.T) {
	file := testFile(t)
	for what, c := range map[string]struct {
		change func(*model.Facts)
		want   string
	}{
		"the kernel that was read":     {func(*model.Facts) {}, ""},
		"the cloud kernel":             {func(f *model.Facts) { f.KernelParts.Settings = others }, "Read for another kind of the kernel 6.12.122-1 (there: Protected)"},
		"the settings cannot be read":  {func(f *model.Facts) { f.KernelParts.Settings = "" }, "The settings that this kernel was built with could not be read"},
		"nobody looked at the kernel":  {func(f *model.Facts) { f.KernelParts = nil }, "The settings that this kernel was built with could not be read"},
		"uname names no version":       {func(f *model.Facts) { f.Kernel.PackageVersion = "" }, "Nobody knows which build of the kernel runs"},
		"it runs a kernel of somebody": {func(f *model.Facts) { f.Kernel = &model.KernelFact{Release: "6.12.122"} }, "Nobody knows which build of the kernel runs"},
	} {
		facts := machine("1", "1", "1", "none")
		c.change(facts)
		f := finding("CVE-2099-0001", &model.Use{State: model.UseNow, How: model.HowBuiltIn})
		got := New(file, facts, nil).Of(&f)
		if c.want == "" && got.Answer != model.AnswerProtected || c.want != "" && (got.Answer != model.AnswerNotChecked || got.Why != c.want) {
			t.Errorf("%s: %+v, want %q", what, got, c.want)
		}
		// What the settings of this kernel leave out is proven for it, whatever was read.
		f = finding("CVE-2099-0001", &model.Use{State: model.UseNotBuilt, How: model.HowNoSetting})
		if got := New(file, facts, nil).Of(&f); got.Answer != model.AnswerNotInUse {
			t.Errorf("%s, and the part is not built: %+v", what, got)
		}
	}

	conditions, flaws := testLines()
	for version, want := range map[string]string{"6.12.121-1": "Nobody wrote down which kind of this kernel was read", "6.12.120-1": "What was read does not hold for this version"} {
		raw := text(conditions, append(flaws, strings.Replace(flaw("2099-0012", `["a-proven"]`, `["checker"]`), `["6.12.122-1"]`, `["6.12.121-1"],"not":["6.12.120-1"]`, 1)))
		file, err := Parse(entryOf(raw), raw)
		if err != nil {
			t.Fatal(err)
		}
		facts := machine("1", "1", "1", "none")
		facts.Kernel.PackageVersion = version
		f := finding("CVE-2099-0012", &model.Use{State: model.UseNow, How: model.HowBuiltIn})
		if got := New(file, facts, nil).Of(&f); got.Answer != model.AnswerNotChecked || got.Why != want {
			t.Errorf("%s: %+v, want %q", version, got, want)
		}
	}
}

// The build rules are those of one source. They are believed for another build only when
// somebody has compared one after the other.
func TestBuildRulesOfABuild(t *testing.T) {
	file := testFile(t)
	for _, c := range []struct {
		version, tree string
		shown, asked  bool
	}{
		{"6.12.124-1", "6.12.124", true, true}, // the tree is this source
		{"6.12.124-2", "6.12.124", true, true},
		{"6.12.122-1", "6.12.124", true, true}, // and these are like it, one after the other
		{"6.12.123-1", "6.12.122", true, true},
		{"6.12.121-1", "6.12.124", false, true},
		{"6.12.125-1", "6.12.124", false, true},
		{"6.12.124-1", "6.12.130", false, true},
		{"6.12.124-1", "", false, true},
	} {
		if shown, asked := file.Rules("linux", c.version, c.tree); shown != c.shown || asked != c.asked {
			t.Errorf("%s with the rules of %s: %v %v", c.version, c.tree, shown, asked)
		}
	}
	if _, asked := file.Rules("linux-6.1", "6.1.1-1", "6.1.1"); asked {
		t.Error("the file knows no build of this kernel")
	}
	if _, asked := (*File)(nil).Rules("linux", "6.12.124-1", "6.12.124"); asked {
		t.Error("there is no file")
	}

	// Nobody has compared all rules of 6.12.125-1, or one of them is another one. Code carries a
	// flaw there only when those of its own files are the same, back to a build that has the rules
	// at hand. What somebody has read there can have other ones, and so can what nobody has read.
	conditions, flaws := testLines()
	line := func(id, versions string) string {
		return strings.Replace(flaw(id, `["e-part"]`, `["checker"]`), `["6.12.122-1"]`, versions, 1)
	}
	raw := text(conditions, append(flaws, line("2099-0021", `["6.12.122-1","6.12.125-1"],"carried":["6.12.125-1"]`), line("2099-0022", `["6.12.125-1"]`), line("2099-0023", `["6.12.122-1","6.12.121-1","6.12.125-1"],"carried":["6.12.125-1"]`)))
	raw = bytes.Replace(raw, []byte(`"builds":[`), []byte(`"builds":[{"package":"linux","version":"6.12.125-1","settings":{"amd64":"`+debians+`"}},`), 1)
	file, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	facts := machine("1", "1", "1", "none")
	facts.Kernel.PackageVersion = "6.12.125-1"
	facts.KernelParts.NotCompared, facts.KernelParts.TreeVersion = true, "6.12.124"
	parts := func(string) ([]string, bool) { return []string{"sctp"}, true }
	facts.Readings[Ask{Fact: FactKmod, Name: "sctp"}.Reading()] = model.ReadValue(model.ModuleBlocked, "")
	for id, want := range map[string]map[model.UseHow]model.Answer{
		"CVE-2099-0021": {model.HowNewBuild: model.AnswerNotInUse, model.HowBlocked: model.AnswerNotInUse},
		"CVE-2099-0022": {model.HowNewBuild: model.AnswerNotChecked, model.HowBlocked: model.AnswerNotChecked},
		"CVE-2099-0023": {model.HowNewBuild: model.AnswerNotChecked, model.HowBlocked: model.AnswerNotChecked},
		"CVE-2099-0099": {model.HowNewBuild: model.AnswerNotChecked, model.HowBlocked: model.AnswerOnlyIf}, // nobody has read it
	} {
		for how, answer := range want {
			use := &model.Use{State: model.UseNotKnown, How: how, Part: "sctp"}
			if how == model.HowBlocked {
				use.State = model.UseBlocked
			}
			f := finding(id, use)
			if got := New(file, facts, parts).Of(&f); got.Answer != answer {
				t.Errorf("%s with %s: %+v, want %s", id, how, got, answer)
			}
		}
	}
}

// An answer that was carried to an older build comes from the first build after it that somebody has
// read. When its own build rules are not those at hand, those of that build decide, and never a
// build that has nothing to do with it.
func TestBuildRulesOfAnOlderBuild(t *testing.T) {
	conditions, flaws := testLines()
	line := func(id, versions string) string {
		return strings.Replace(flaw(id, `["e-part"]`, `["checker"]`), `["6.12.122-1"]`, versions, 1)
	}
	flaws = append(flaws,
		line("2099-0031", `["6.12.119-1","6.12.122-1"],"carried":["6.12.119-1"]`), // from a build with the rules at hand
		line("2099-0032", `["6.12.119-1","6.12.120-1"],"carried":["6.12.119-1"]`), // from one with other rules
		line("2099-0033", `["6.12.119-1","6.12.120-1","6.12.122-1"],"carried":["6.12.119-1","6.12.120-1"]`))
	raw := text(conditions, flaws)
	older := `{"package":"linux","version":"6.12.119-1","settings":{"amd64":"` + debians + `"}},{"package":"linux","version":"6.12.120-1","settings":{"amd64":"` + debians + `"}},`
	raw = bytes.Replace(raw, []byte(`"builds":[`), []byte(`"builds":[`+older), 1)
	file, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	facts := machine("1", "1", "1", "none")
	facts.Kernel.PackageVersion = "6.12.119-1"
	facts.KernelParts.NotCompared, facts.KernelParts.TreeVersion = true, "6.12.124"
	facts.Readings[Ask{Fact: FactKmod, Name: "sctp"}.Reading()] = model.ReadValue(model.ModuleBlocked, "")
	parts := func(string) ([]string, bool) { return []string{"sctp"}, true }
	for id, want := range map[string]model.Answer{"CVE-2099-0031": model.AnswerNotInUse, "CVE-2099-0032": model.AnswerNotChecked, "CVE-2099-0033": model.AnswerNotInUse} {
		f := finding(id, &model.Use{State: model.UseBlocked, How: model.HowBlocked, Part: "sctp"})
		if got := New(file, facts, parts).Of(&f); got.Answer != want {
			t.Errorf("%s: %+v, want %s", id, got, want)
		}
	}
	if shown, _ := file.Rules("linux", "", "6.12.124"); shown {
		t.Error("nobody knows which build it is, and it has the rules of a tree")
	}
}

// The builds of Ubuntu have another number than the tree that they are from. The content names the
// tree at the build against which its rules were checked.
func TestBuildRulesThatWereCheckedAgainstABuild(t *testing.T) {
	conditions, flaws := testLines()
	raw := text(conditions, flaws)
	build := func(version, more string) string {
		return `{"package":"linux","version":"` + version + `","settings":{"generic":"` + debians + `"}` + more + `}`
	}
	list := strings.Join([]string{build("6.8.0-151.151", `,"rules_of":"6.8.0-151.151"`), build("6.8.0-155.155", `,"rules_of":"6.8.12"`), build("6.8.0-163.163", `,"rules_of":"6.8.0-155.155"`)}, ",")
	raw = regexp.MustCompile(`"builds":\[.*?\]`).ReplaceAll(raw, []byte(`"builds":[`+list+`]`))
	file, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]bool{"6.8.0-163.163": true, "6.8.0-155.155": true, "6.8.0-151.151": false, "6.8.0-166.166": false} {
		if shown, asked := file.Rules("linux", version, "6.8.12"); shown != want || !asked {
			t.Errorf("%s: %v %v, want %v", version, shown, asked, want)
		}
		if shown, _ := file.Rules("linux", version, "6.8.13"); shown {
			t.Errorf("%s has the rules of a tree that nobody has compared it with", version)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	conditions, flaws := testLines()
	with := func(at int, old, new string) func() []byte {
		return func() []byte {
			c, f := slices.Clone(conditions), slices.Clone(flaws)
			if at < len(c) {
				c[at] = strings.Replace(c[at], old, new, 1)
			} else {
				f[at-len(c)] = strings.Replace(f[at-len(c)], old, new, 1)
			}
			return text(c, f)
		}
	}
	first := len(conditions)
	for what, make := range map[string]func() []byte{
		"an unknown fact":                    with(0, `"fact":"sysctl"`, `"fact":"command"`),
		"a fact of another shape":            with(0, `"kernel-setting"`, `"mount"`),
		"a key with a way out":               with(0, `kernel.a"`, `kernel.../../etc/shadow"`),
		"a value in two lists":               with(0, `["1",">5"]`, `["0",">5"]`),
		"a value below a bound of the other": with(0, `"open":["0"]`, `"open":["7"]`),
		"an unknown word":                    with(0, `"word":"protected"`, `"word":"fixed"`),
		"an unknown member":                  with(0, `"word":`, `"command":"id","word":`),
		"no source":                          with(0, `[{"url":"https://example.com/a","says":"it is so","seen":"2026-12-26"}]`, `[]`),
		"a source without an address":        with(0, `https://example.com/a`, `a book`),
		"nobody has read it":                 with(0, `"read_by":["reader"]`, `"read_by":[]`),
		"a name of a person as a reader":     with(0, `"read_by":["reader"]`, `"read_by":["Jane Doe"]`),
		"a proof without a state":            with(0, `"states":["0: in","1: refused"]`, `"states":[]`),
		"a proof of another kind":            with(0, `"how":"lab"`, `"how":"trust me"`),
		"an em dash":                         with(0, `It is shut.`, "It is \u2014 shut."),
		"a control character":                with(0, `It is shut.`, "It is \\u001b[2J shut."),
		"a person with a fact":               with(5, `"shape":"person"`, `"shape":"person","fact":{"fact":"accounts"}`),
		"a person that protects":             with(5, `"word":"only_if"`, `"word":"protected"`),
		"a proof without a value that shuts": with(3, `"shut":["never"],`, ``),
		"a pattern of packages with a space": with(6, `qemu-system-*`, `qemu system`),
		"the wrong order":                    func() []byte { c := slices.Clone(conditions); c[0], c[1] = c[1], c[0]; return text(c, flaws) },
		"a condition that no flaw takes": func() []byte {
			return text(conditions, slices.DeleteFunc(slices.Clone(flaws), func(s string) bool { return strings.Contains(s, "g-package") }))
		},
		"a flaw with an unknown condition": with(first, `"a-proven"`, `"z-unknown"`),
		"a flaw without a condition":       with(first, `["a-proven"]`, `[]`),
		"a flaw that stands twice":         with(first+1, `2099-0002`, `2099-0001`),
		"a person as one of several":       with(first+3, `["a-proven","c-proven"]`, `["a-proven","f-person"]`),
		"no version":                       with(first, `["6.12.122-1"]`, `[]`),
		"nobody has read any version":      with(first, `["6.12.122-1"]`, `["6.12.122-1"],"carried":["6.12.122-1"]`),
		"it was carried to another one":    with(first, `["6.12.122-1"]`, `["6.12.122-1","6.12.123-1"],"carried":["6.12.124-1"]`),
		"it was taken back and holds":      with(first, `["6.12.122-1"]`, `["6.12.122-1"],"not":["6.12.122-1"]`),
		"a build that stands twice": func() []byte {
			return bytes.Replace(text(conditions, flaws), []byte(`"version":"6.12.123-1"`), []byte(`"version":"6.12.122-1"`), 1)
		},
		"settings without a digest":       func() []byte { return bytes.Replace(text(conditions, flaws), []byte(debians), []byte("any"), 1) },
		"an id that is none":              with(first, `2099-0001`, `2099-1`),
		"a cut-off file":                  func() []byte { raw := text(conditions, flaws); return raw[:len(raw)-9] },
		"fewer lines than the index says": func() []byte { return text(conditions, flaws[:len(flaws)-1]) },
		"another release than the index says": func() []byte {
			return bytes.Replace(text(conditions, flaws), []byte(`"release":"13"`), []byte(`"release":"12"`), 1)
		},
	} {
		raw := make()
		if bytes.Equal(raw, text(conditions, flaws)) {
			t.Errorf("%s: the test changes nothing", what)
		}
		if _, err := Parse(entryOf(text(conditions, flaws)), raw); err == nil {
			t.Errorf("%s was taken", what)
		}
	}
}

// A file of the version 1.0 is one that engine 0.6.0 reads. What that engine does not know asks for
// the version 1.1, and that one for engine 0.7.0.
func TestTheFormThatAnOlderEngineReads(t *testing.T) {
	conditions, flaws := testLines()
	plain := func(flaws ...string) []byte {
		raw := bytes.Replace(text(conditions, flaws), []byte(`"schema_version":"1.1"`), []byte(`"schema_version":"1.0"`), 1)
		return bytes.Replace(raw, []byte(`,"builds":[`+builds+`]`), nil, 1)
	}
	more := func(add string) []string {
		out := slices.Clone(flaws)
		out[0] = strings.Replace(out[0], `"versions":["6.12.122-1"]`, `"versions":["6.12.121-1","6.12.122-1"],`+add, 1)
		return out
	}
	later := strings.Replace(flaws[0], "6.12.122-1", "6.12.123-1", 1)
	if _, err := Parse(entryOf(plain(flaws...)), plain(flaws...)); err != nil {
		t.Errorf("the plain form: %v", err)
	}
	for what, raw := range map[string][]byte{
		"builds":                bytes.Replace(text(conditions, flaws), []byte(`"schema_version":"1.1"`), []byte(`"schema_version":"1.0"`), 1),
		"carried":               plain(more(`"carried":["6.12.122-1"]`)...),
		"taken back":            plain(more(`"not":["6.12.123-1"]`)...),
		"two lines for a flaw":  plain(append(slices.Clone(flaws), later)...),
		"a version of tomorrow": bytes.Replace(plain(flaws...), []byte(`"schema_version":"1.0"`), []byte(`"schema_version":"1.2"`), 1),
	} {
		if _, err := Parse(entryOf(raw), raw); err == nil {
			t.Errorf("%s: a file that calls itself 1.0 was taken", what)
		}
		raw = bytes.Replace(raw, []byte(`"schema_version":"1.0"`), []byte(`"schema_version":"1.1"`), 1)
		if _, err := Parse(entryOf(raw), raw); (err != nil) != (what == "a version of tomorrow") {
			t.Errorf("%s in 1.1: %v", what, err)
		}
	}
}

// shipped is the file about Debian 13 that comes with the pipeline.
func shipped(t *testing.T) *File {
	t.Helper()
	raw, err := os.ReadFile("../../pipeline/provaforge/data/applies/debian-13.jsonl")
	if err != nil {
		t.Skip(err)
	}
	line, _, _ := bytes.Cut(raw, []byte{'\n'})
	var h header
	if err := json.Unmarshal(line, &h); err != nil {
		t.Fatal(err)
	}
	f, err := Parse(model.Bundle{Kind: model.BundleApplies, Distro: h.Distro, Release: h.Release, Feed: h.Feed, FeedTime: h.FeedTime, URL: h.URL, Licence: h.Licence, Records: bytes.Count(raw, []byte{'\n'}) - 1}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The file that comes with the pipeline is one that the scanner takes, and every reading that
// it can ask for is one of the list.
func TestShippedFiles(t *testing.T) {
	f := shipped(t)
	if f.Len() < 1000 {
		t.Errorf("%d flaws", f.Len())
	}
	for id, c := range f.Conditions {
		if c.ApprovedBy != nil {
			t.Errorf("%s: no person has approved a condition yet", id)
		}
	}
}

// Three flaws of OpenSSH need a tunnel and one more thing, which their own sentence names. With
// the tunnel alone they were "Yes", and one command on the machine said the opposite.
func TestBothThingsThatAFlawNeeds(t *testing.T) {
	f := shipped(t)
	const version = "1:10.0p1-7+deb13u4"
	for _, c := range []struct {
		cve, tunnel, forwarding string
		want                    model.Answer
		why                     string
	}{
		{"CVE-2026-59999", "yes", "no", model.AnswerOnlyIf, "sshd has the setting DisableForwarding yes (read: DisableForwarding no)"},
		{"CVE-2026-59999", "yes", "yes", model.AnswerYes, ""},
		{"CVE-2026-59999", "yes", "?", model.AnswerNotChecked, ""},
		{"CVE-2026-59999", "no", "yes", model.AnswerProtected, ""},
		{"CVE-2026-73283", "yes", "no", model.AnswerOnlyIf, "somebody has a key that the word restrict limits"},
		{"CVE-2026-106586", "yes", "yes", model.AnswerOnlyIf, "somebody has a key that the word restrict limits"},
		{"CVE-2026-106586", "?", "no", model.AnswerNotChecked, ""},
		{"CVE-2026-106586", "no", "no", model.AnswerProtected, ""},
	} {
		facts := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "13"}, Readings: map[string]model.Reading{},
			Pkg: map[string]model.PkgFact{"openssh-server": {Version: version, Source: "openssh", SourceVersion: version, Arch: "amd64"}, "dpkg": {Version: "1", Arch: "amd64"}}}
		for key, value := range map[string]string{"permittunnel": c.tunnel, "disableforwarding": c.forwarding} {
			r := model.ReadValue(value, "")
			if value == "?" {
				r = model.NotRead("permission denied")
			}
			facts.Readings[Ask{Fact: FactInstances, Name: "sshd", Key: key}.Reading()] = r
		}
		x := finding(c.cve, &model.Use{State: model.UseNow, How: model.HowRuns, Part: "sshd"})
		x.Package, x.InstalledVersion = "openssh-server", version
		x.Affected = []model.AffectedPackage{{Package: "openssh-server", Source: "openssh", InstalledVersion: version}}
		got := New(f, facts, nil).Of(&x)
		if got.Answer != c.want || c.why != "" && got.Why != c.why {
			t.Errorf("%s with PermitTunnel %s and DisableForwarding %s: %s, %s. Want %s, %s", c.cve, c.tunnel, c.forwarding, got.Answer, got.Why, c.want, c.why)
		}
	}
}

func FuzzParse(f *testing.F) {
	raw := text(testLines())
	f.Add(raw)
	entry := entryOf(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		file, err := Parse(entry, raw)
		if err != nil {
			return
		}
		findings := []model.Finding{finding("CVE-2099-0001", nil)}
		New(file, machine("1", "0", "", "none"), nil).Mark(findings)
	})
}

// What was read from the builds for one processor says nothing about those for another one.
func TestAnotherProcessorIsNotRead(t *testing.T) {
	file := testFile(t)
	for arch, want := range map[string]model.Answer{"amd64": model.AnswerProtected, "arm64": model.AnswerNotChecked, "": model.AnswerNotChecked} {
		facts := machine("1", "1", "1", "none")
		for name, p := range facts.Pkg {
			p.Arch = arch
			facts.Pkg[name] = p
		}
		f := finding("CVE-2099-0001", &model.Use{State: model.UseNow, How: model.HowBuiltIn})
		if got := New(file, facts, nil).Of(&f); got.Answer != want {
			t.Errorf("%q: %s (%s), want %s", arch, got.Answer, got.Why, want)
		}
	}
	// A package that is the same for every processor is as good as the rest of the machine.
	facts := machine("1", "1", "1", "none")
	facts.Pkg["libc6"] = model.PkgFact{Version: "1", Arch: "amd64"}
	facts.Pkg["libx"] = model.PkgFact{Version: "1", Arch: "i386"}
	facts.Pkg["liby"] = model.PkgFact{Version: "1", Arch: "amd64"}
	j := New(file, facts, nil)
	for name, want := range map[string]string{"libx": "i386", "docs": "amd64", "liby": "amd64"} {
		if got := j.architecture(model.AffectedPackage{Package: name}); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// A line for modprobe stops a part that is not loaded yet, and nothing else. It was tried: with
// the line written and sctp loaded, an ordinary account still opened the socket.
func TestStepsForAPartOfTheKernel(t *testing.T) {
	const line = "`install sctp /bin/false` in /etc/modprobe.d"
	conditions := []string{condition("h-module", "kernel-module", `{"fact":"kernel_part"}`, `["loaded","built in","loads by itself"]`, `["blocked","not on this machine","not in this build"]`, "protected", `"shut_by":"`+line+`",`, provenIn)}
	flaws := []string{flaw("2099-0021", `["h-module"]`, `["checker"]`), flaw("2099-0022", `["h-module"]`, `["checker"]`)}
	raw := text(conditions, flaws)
	file, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	use := func(how model.UseHow, state model.UseState, part string) *model.Use {
		return &model.Use{State: state, How: how, Part: part}
	}
	for what, c := range map[string]struct {
		first, second *model.Use
		readings      map[string]model.Reading
		want          []model.ShutBy
		read          string
	}{
		"nothing is loaded": {use(model.HowLoadable, model.UseCanStart, "sctp"), use(model.HowLoadable, model.UseCanStart, "sctp_diag"), nil, []model.ShutBy{{Do: line, Condition: "h-module-sctp", Flaws: 2}}, "every account can have sctp loaded"},
		"it is loaded":      {use(model.HowLoaded, model.UseNow, "sctp"), use(model.HowLoaded, model.UseNow, "sctp"), nil, []model.ShutBy{{Do: line + " with a restart", Condition: "h-module-sctp", Flaws: 2}}, "sctp is loaded"},
		"one of two is":     {use(model.HowLoaded, model.UseNow, "sctp"), use(model.HowLoadable, model.UseCanStart, "sctp_diag"), nil, []model.ShutBy{{Do: line + " with a restart", Condition: "h-module-sctp", Flaws: 2}}, "sctp is loaded"},
		"the line is there": {use(model.HowLoaded, model.UseNow, "sctp"), use(model.HowLoaded, model.UseNow, "sctp"), map[string]model.Reading{"kmod:sctp": {Values: []string{model.ModuleLoaded, model.ModuleBlocked}, Shown: "loaded, and modprobe holds it off after a restart"}},
			[]model.ShutBy{{Do: "A restart of the machine, now that `install sctp /bin/false` is in /etc/modprobe.d,", Condition: "h-module-sctp", Flaws: 2}}, "sctp is loaded, and modprobe holds it off after a restart"},
		"it is in the kernel itself": {use(model.HowBuiltIn, model.UseNow, "sctp"), use(model.HowBuiltIn, model.UseNow, "sctp"), nil, []model.ShutBy{}, "it is in the kernel itself"},
	} {
		facts := machine("1", "1", "1", "none")
		for name, r := range c.readings {
			facts.Readings[name] = r
		}
		findings := []model.Finding{finding("CVE-2099-0021", c.first), finding("CVE-2099-0022", c.second)}
		read := New(file, facts, nil).Mark(findings)
		got := ShutBy([]*model.Finding{&findings[0], &findings[1]}, read)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %+v, want %+v", what, got, c.want)
		}
		if findings[0].Applies.Answer != model.AnswerYes || !slices.ContainsFunc(read, func(x model.ConditionRead) bool { return x.ID == "h-module-sctp" && strings.Contains(x.Read, c.read) }) {
			t.Errorf("%s: %+v, %+v", what, findings[0].Applies, read)
		}
	}
}

// Nobody looks at what runs on a machine with Windows or behind a web address. The reason must
// not say that another account would see more.
func TestNobodyLooksAtWhatRuns(t *testing.T) {
	j := New(nil, &model.Facts{}, nil)
	j.NotLooked()
	f := finding("CVE-2099-0001", nil)
	if a := j.Of(&f); a.Answer != model.AnswerNotChecked || a.Why != "Not known, the scan does not read what runs there" {
		t.Errorf("%+v", a)
	}
}
