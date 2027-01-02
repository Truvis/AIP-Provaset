package core

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// TestAnswerForOneMachine: every way to an answer. The rule behind all of them:
// a machine is clear only when a scan has compared it, or when the vendor says
// so about the installed package.
func TestAnswerForOneMachine(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	good := now.Add(-3 * time.Hour)
	debian := Release{"debian", "12"}
	flaw := Flaw{ID: "CVE-2099-0001", Detections: []string{"CVE-2099-0001"}, Package: "openssl", Covered: []Release{debian}, Partly: []Release{{"debian", "11"}}, Statements: []FlawStatement{
		{Release: debian, Package: "openssl", Status: model.StatusFixed, Fixed: "3.0.12-1", Ecosystem: model.EcosystemDeb},
		{Release: Release{"debian", "13"}, Package: "openssl", Status: model.StatusNotAffected, Ecosystem: model.EcosystemDeb},
		{Release: Release{"debian", "11"}, Package: "openssl", Status: model.StatusFixed, Fixed: "1.1.1-9", Ecosystem: model.EcosystemDeb},
	}}
	row := func(platform, version string, change ...func(*CVEMachineRow)) CVEMachineRow {
		m := CVEMachineRow{Machine: MachineRef{"id", "web-01"}, Kind: AccessSSH, OS: "Debian", Platform: platform, LastGoodScanAt: good, ContentVersion: 7, Versions: VersionFull}
		if version != "" {
			m.Installed = []InstalledPackage{{Name: "libssl3", Version: version, Source: "openssl"}}
		}
		for _, f := range change {
			f(&m)
		}
		return m
	}
	finding := func(state FindingState, v model.Verdict, change ...func(*Finding)) func(*CVEMachineRow) {
		return func(m *CVEMachineRow) {
			f := Finding{ID: "f", State: state, Status: state, Verdict: v, Origin: OriginDetection, Package: "libssl3", InstalledVersion: "3.0.11-1", FixedVersion: "3.0.12-1"}
			for _, c := range change {
				c(&f)
			}
			m.Finding = &f
		}
	}
	resolved := func(r Resolution) func(*Finding) { return func(f *Finding) { f.Resolution, f.ClosedAt = r, good } }
	for name, c := range map[string]struct {
		row    CVEMachineRow
		answer model.WhyAnswer
		state  CVEState
		says   string
	}{
		"exposed":                        {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictExposed)), model.AnswerHasIt, CVEExposed, "nothing prevents"},
		"by version":                     {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictExposed, func(f *Finding) { f.Origin = OriginFeed })), model.AnswerHasIt, CVEByVersion, "Nobody has looked at a setting"},
		"a setting keeps it off":         {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictAffectedNotExposed)), model.AnswerHasIt, CVENotExposed, "setting keeps it"},
		"a setting was not read":         {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictAffectedExposureUnknown)), model.AnswerHasIt, CVEUndecided, "could not be read"},
		"accepted":                       {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictExposed, func(f *Finding) { f.AcceptedUntil, f.ExceptionKind = now.AddDate(0, 1, 0), ExceptionAcceptedRisk })), model.AnswerHasIt, CVEAccepted, "until 25 January 2027"},
		"an exception that is over":      {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictExposed, func(f *Finding) { f.AcceptedUntil, f.ExceptionKind = now.Add(-time.Minute), ExceptionAcceptedRisk })), model.AnswerHasIt, CVEExposed, "nothing prevents"},
		"version not comparable":         {row("debian 12", "x", finding(FindingOpen, model.VerdictVersionUnknown)), model.AnswerNotCompared, "", "cannot be held"},
		"has it, and is not reached now": {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictExposed), func(m *CVEMachineRow) { m.Trouble = TroubleTimeout }), model.AnswerHasIt, CVEExposed, "did not get in"},
		"has it, and the scan is old":    {row("debian 12", "3.0.11-1", finding(FindingOpen, model.VerdictExposed), func(m *CVEMachineRow) { m.Trouble = TroubleOutdated }), model.AnswerHasIt, CVEExposed, "more than 8 days ago"},
		"repaired, and the scan is old":  {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) { m.Trouble = TroubleOutdated }), model.AnswerNotRead, "", "more than 8 days ago"},
		"removed, and it still runs":     {row("debian 12", "", finding(FindingOpen, model.VerdictVersionUnknown, func(f *Finding) { f.Fix.Kind = FixStop })), model.AnswerNotCompared, "", "still runs"},
		"what is installed is not known": {row("debian 12", "", finding(FindingOpen, model.VerdictVersionUnknown, func(f *Finding) { f.Fix.Kind = FixUnread })), model.AnswerNotRead, "", "could not be read"},
		"no statement for the release":   {row("rocky 9.3", "", finding(FindingOpen, model.VerdictVersionUnknown, func(f *Finding) { f.Basis = model.BasisNoRow })), model.AnswerNoStatement, "", "for rocky 9.3"},
		"the release was not read":       {row("", "3.0.12-1", func(m *CVEMachineRow) { m.Versions = VersionUnread }), model.AnswerNotRead, "", "or the release could not be read"},
		"never read":                     {row("", "", func(m *CVEMachineRow) { m.LastGoodScanAt = time.Time{} }), model.AnswerNotRead, "", "never read"},
		"repaired, and not reached now":  {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) { m.Trouble = TroubleLogin }), model.AnswerNotRead, "", "did not get in"},
		"closed by a scan":               {row("debian 12", "3.0.12-1", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedFixedVersion))), model.AnswerRepaired, "", "Repaired on"},
		"package gone":                   {row("debian 12", "", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedPackageGone))), model.AnswerNotInstalled, "", "gone since"},
		// What was closed once is no answer for a machine that is not read as it was then.
		"closed, and the packages were not read now": {row("debian 12", "", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedFixedVersion)), func(m *CVEMachineRow) { m.Unread = true }), model.AnswerNotRead, "", "could not be read"},
		"closed, and now it is a build of somebody else": {row("debian 12", "3.0.12-1", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedFixedVersion)), func(m *CVEMachineRow) {
			m.NotCompared = []model.NotChecked{{Package: "libssl3", Reason: "built by somebody else"}}
		}), model.AnswerNotCompared, "", "somebody else"},
		"closed, and the machine has another release now": {row("alpine 3.22", "", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedPackageGone))), model.AnswerNoStatement, "", "nothing about this CVE"},
		"a web address that shows another version now":    {row("", "", finding(FindingResolved, model.VerdictPotential, resolved(ResolvedBanner)), func(m *CVEMachineRow) { m.Kind = AccessWeb }), model.AnswerNotRun, "", "That proves no fix"},
		"installed with the fix":                          {row("debian 12", "3.0.12-1"), model.AnswerRepaired, "", ""},
		"not installed":                                   {row("debian 12", ""), model.AnswerNotInstalled, "", ""},
		"the vendor says no":                              {row("debian 13", "3.0.11-1"), model.AnswerNotAffected, "", ""},
		"no statement for the system":                     {row("alpine 3.22", ""), model.AnswerNoStatement, "", ""},
		"a scan has compared it":                          {row("debian 12", "3.0.11-1"), model.AnswerNotAffected, "", "The last scan has compared it"},
		"data newer than the scan":                        {row("debian 12", "3.0.11-1", func(m *CVEMachineRow) { m.ContentVersion = 6 }), model.AnswerNotRun, "", "newer than the last scan"},
		"the packages were not read":                      {row("debian 12", "", func(m *CVEMachineRow) { m.Unread = true }), model.AnswerNotRead, "", "could not be read"},
		"too many were not compared":                      {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) { m.Versions, m.NotComparedN = VersionPartial, 212 }), model.AnswerNotCompared, "", "could not compare 212 packages"},
		"a web address":                                   {row("", "", func(m *CVEMachineRow) { m.Kind = AccessWeb }), model.AnswerNotRun, "", "web address"},
		"the package was not compared": {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) {
			m.NotCompared = []model.NotChecked{{Package: "openssl", Reason: "built by somebody else"}}
		}), model.AnswerNotCompared, "", "somebody else"},
	} {
		x := flaw.AnswerFor(c.row, 7, vercmp.Compare, now)
		if x.Answer != c.answer || x.State != c.state || !strings.Contains(x.Reason, c.says) || x.Reason == "" || x.Mark != x.Answer.Mark() {
			t.Errorf("%s: %s %q %q, want %s %q %q", name, x.Answer, x.State, x.Reason, c.answer, c.state, c.says)
		}
	}
	// Two ranges for one release, in any order.
	other := FlawStatement{Release: debian, Package: "libssl3", Status: model.StatusFixed, Introduced: "3.2-1", Fixed: "3.2-7", Ecosystem: model.EcosystemDeb}
	for _, list := range [][]FlawStatement{{flaw.Statements[0], other}, {other, flaw.Statements[0]}} {
		two := Flaw{ID: flaw.ID, Detections: flaw.Detections, Package: "openssl", Covered: flaw.Covered, Statements: list}
		if x := two.AnswerFor(row("debian 12", "3.0.12-1"), 7, vercmp.Compare, now); x.Answer != model.AnswerRepaired || x.Fixed != "3.0.12-1" {
			t.Errorf("the fix of one range: %+v", x)
		}
		two.Statements = []FlawStatement{other}
		if x := two.AnswerFor(row("debian 12", "3.0.12-1"), 7, vercmp.Compare, now); x.Answer != model.AnswerNotAffected || !strings.Contains(x.Reason, "older than the flaw") || x.Fixed != "" {
			t.Errorf("older than the flaw: %+v", x)
		}
	}
	// A list of packages has no word about whose build one is, of which stream, or which
	// kernel runs. Then the facts decide, and without them nobody knows.
	kernel := Flaw{ID: "CVE-2099-0002", Statements: []FlawStatement{{Release: debian, Package: "linux", Status: model.StatusFixed, Fixed: "6.1.90-1", Ecosystem: model.EcosystemDeb}}}
	stream := Flaw{ID: "CVE-2099-0003", Statements: []FlawStatement{{Release: Release{"rhel", "9"}, Package: "nodejs", Module: "nodejs:18", Status: model.StatusFixed, Fixed: "1:18.2-1.el9", Ecosystem: model.EcosystemRPM}}}
	program := Flaw{ID: "CVE-2099-0004", Studied: "CVE-2099-0004", Statements: []FlawStatement{{Package: "tomcat", Status: model.StatusFixed, Fixed: "10.1.1", Ecosystem: model.EcosystemProduct}, {Release: debian, Package: "tomcat10", Status: model.StatusFixed, Fixed: "10.1.1-1", Ecosystem: model.EcosystemDeb}}}
	old := func(m *CVEMachineRow) { m.ContentVersion = 6 }
	node := func(m *CVEMachineRow) { m.Installed = []InstalledPackage{{Name: "nodejs", Version: "1:18.3-1.el9"}} }
	for name, c := range map[string]struct {
		flaw   Flaw
		row    CVEMachineRow
		unsure bool
		answer model.WhyAnswer // without facts
	}{
		"the same data":                                {flaw, row("debian 12", "3.0.12-1"), false, model.AnswerRepaired},
		"newer data, and a version with the fix":       {flaw, row("debian 12", "3.0.12-1", old), true, model.AnswerNotRun},
		"newer data, and no package":                   {flaw, row("debian 12", "", old), false, model.AnswerNotInstalled},
		"newer data about a kernel, and no package":    {kernel, row("debian 12", "", old), true, model.AnswerNotRun},
		"a kernel, and no package":                     {kernel, row("debian 12", ""), false, model.AnswerNotInstalled},
		"a package with streams":                       {stream, row("rhel 9.4", "", node), true, model.AnswerNotRun},
		"newer data about a program without a package": {program, row("debian 12", "", old), true, model.AnswerNotRun},
		"a program without a package":                  {program, row("debian 12", ""), false, model.AnswerNotInstalled},
		"a program, and the detection has failed":      {program, row("debian 12", "", func(m *CVEMachineRow) { m.Failed = 1 }), false, model.AnswerNotRun},
		"a kernel that belongs to no package": {kernel, row("debian 12", "", func(m *CVEMachineRow) {
			m.NotCompared = []model.NotChecked{{Package: model.RunningKernel, Reason: "the kernel that runs is another one"}}
		}), false, model.AnswerNotCompared},
	} {
		x := c.flaw.AnswerFor(c.row, 7, vercmp.Compare, now)
		if (x.Unsure() != "") != c.unsure || c.unsure && x.Mark != model.MarkHasNot {
			t.Errorf("%s: %s, unsure %q", name, x.Answer, x.Unsure())
		}
		for _, sure := range []model.Explanation{{Answer: model.AnswerRepaired}, {Answer: model.AnswerHasIt, Package: "p"}, {Answer: model.AnswerNoStatement}, {Answer: model.AnswerNotCompared, Reason: "/etc/x: built by somebody else"}} {
			y := x
			if y.settle(&sure); !c.unsure {
				if y.Answer != x.Answer || y.Reason != x.Reason {
					t.Errorf("%s: an answer that stands was replaced: %+v", name, y)
				}
				continue
			}
			if sure.Answer == model.AnswerHasIt {
				sure.Answer = model.AnswerNotRun // the list of findings does not have it yet
			}
			if y.Answer != sure.Answer || y.Mark != y.Answer.Mark() || y.Reason == "" || strings.Contains(y.Reason, "/etc") || y.Unsure() != "" {
				t.Errorf("%s: %s becomes %+v", name, sure.Answer, y)
			}
		}
		if x.settle(nil); x.Answer != c.answer || x.Mark != c.answer.Mark() || x.Reason == "" {
			t.Errorf("%s: without facts %s, %q", name, x.Answer, x.Reason)
		}
	}
	// Without a word about the flaw nothing is clear, whatever is installed.
	for _, f := range []Flaw{{ID: "CVE-2099-7777"}, {ID: "CVE-2099-7777", TakenBack: true}} {
		for _, m := range []CVEMachineRow{row("debian 12", ""), row("debian 12", "3.0.12-1"), row("alpine 3.22", "")} {
			if x := f.AnswerFor(m, 7, vercmp.Compare, now); x.Answer != model.AnswerNoData || x.Mark != model.MarkUnknown {
				t.Errorf("%+v", x)
			}
		}
	}
}

func TestGroupsOfOneFlaw(t *testing.T) {
	at := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	list := []CVEMachine{
		{Machine: MachineRef{"1", "a"}, Mark: model.MarkHasNot, Answer: model.AnswerRepaired, Platform: "debian 12", CheckedAt: at}, {Machine: MachineRef{"2", "b"}, Mark: model.MarkUnknown, Answer: model.AnswerNotRead, Reason: "never"},
		{Machine: MachineRef{"3", "c"}, Mark: model.MarkUnknown, Answer: model.AnswerNotRead, Trouble: TroubleLogin, CheckedAt: at}, {Machine: MachineRef{"4", "d"}, Mark: model.MarkHas, Answer: model.AnswerHasIt, State: CVEByVersion, CheckedAt: at},
		{Machine: MachineRef{"5", "e"}, Mark: model.MarkHas, Answer: model.AnswerHasIt, State: CVEExposed, Late: true, CheckedAt: at, urgency: 9},
	}
	SortCVEMachines(list)
	groups := GroupCVEMachines(list)
	var titles []string
	for _, g := range groups {
		titles = append(titles, g.Title+" "+g.Query)
	}
	want := []string{"Have it, exposed answer=has_it&state=exposed", "Have it, by version answer=has_it&state=by_version", "Not known: never read answer=not_read&paused=false&read=false", "Not known: not read by the last scan answer=not_read&paused=false&read=true", "Repaired answer=repaired"}
	if strings.Join(titles, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(titles, "\n"), strings.Join(want, "\n"))
	}
	if groups[0].Late != 1 || groups[4].Parts[0] != (CVEPart{"debian 12", 1}) {
		t.Errorf("%+v", groups)
	}
}

// sureContent knows the answers of the facts by CVE and machine.
type sureContent struct {
	AttackContent
	answers map[string]map[string]model.Explanation
	asked   []string
}

func (c *sureContent) Explained(_ context.Context, _ Reader, cve string, ids []string) (map[string]model.Explanation, error) {
	c.asked = append(c.asked, cve+" "+strings.Join(ids, " "))
	out := map[string]model.Explanation{}
	for _, id := range ids {
		if x, ok := c.answers[cve][id]; ok {
			out[id] = x
		}
	}
	return out, nil
}

// TestFactsSettleWhatIsUnsure: only the machines that nobody is sure about are asked, and
// where another entry stands for the flaw, the answer is that of the entry.
func TestFactsSettleWhatIsUnsure(t *testing.T) {
	list := func() []CVEMachine {
		clear := func(id, unsure string) CVEMachine {
			return CVEMachine{Machine: MachineRef{ID: id}, Mark: model.MarkHasNot, Answer: model.AnswerRepaired, Reason: "The installed version has the fix", unsure: unsure}
		}
		return []CVEMachine{clear("a", ""), clear("b", newerData), clear("c", newerData), clear("d", newerData), {Machine: MachineRef{ID: "e"}, Mark: model.MarkHas, Answer: model.AnswerHasIt}}
	}
	got := func(content AttackContent) string {
		t.Helper()
		l := list()
		if err := settle(t.Context(), nil, content, "CVE-2022-41742", l); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range l {
			out = append(out, string(m.Answer))
			if m.Mark != m.Answer.Mark() || m.unsure != "" {
				t.Errorf("%+v", m)
			}
		}
		return strings.Join(out, " ")
	}
	other := model.Explanation{Answer: model.AnswerOtherEntry, Through: "CVE-2022-41741"}
	c := &sureContent{answers: map[string]map[string]model.Explanation{
		"CVE-2022-41742": {"b": other, "c": {Answer: model.AnswerNotCompared, Reason: "built by somebody else"}},
		"CVE-2022-41741": {"b": {Answer: model.AnswerRepaired}},
	}}
	if s := got(c); s != "repaired repaired not_compared not_run has_it" {
		t.Errorf("with facts: %s", s)
	}
	if want := []string{"CVE-2022-41742 b c d", "CVE-2022-41741 b"}; !slices.Equal(c.asked, want) {
		t.Errorf("asked %q", c.asked)
	}
	if s := got(nil); s != "repaired not_run not_run not_run has_it" {
		t.Errorf("without anybody who reads facts: %s", s)
	}
}

func TestWithoutPaths(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/x.conf: permission denied":                                    "a file: permission denied",
		"kv./etc/x.conf: /etc/y/z.conf: permission denied; listeners: none": "a file: permission denied; listeners: none",
		`the program C:\Users\anna\x, and /srv/a b/c.`:                      "the program a file, and a file.",
		"openssl 3.0.12-1 was built by Acme":                                "openssl 3.0.12-1 was built by Acme",
		"":                                                                  "",
	} {
		if got := WithoutPaths(in); got != want {
			t.Errorf("%q becomes %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"file./etc/acme/payroll.key": "Files: owner and rights, payroll.key", "kv./etc/acme/payroll.key": "Settings in payroll.key", "instances.nginx./srv/acme": "Places that start a server, acme", "unit.ssh.service": "Services: enabled and running, ssh.service",
	} {
		if got := FactPlain(in); got != want {
			t.Errorf("%q is %q", in, got)
		}
	}
}
