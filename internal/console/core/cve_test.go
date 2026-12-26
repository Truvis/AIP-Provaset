package core

import (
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
		"never read":                     {row("", "", func(m *CVEMachineRow) { m.LastGoodScanAt = time.Time{} }), model.AnswerNotRead, "", "never read"},
		"repaired, and not reached now":  {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) { m.Trouble = TroubleLogin }), model.AnswerNotRead, "", "did not get in"},
		"closed by a scan":               {row("debian 12", "3.0.12-1", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedFixedVersion))), model.AnswerRepaired, "", "Repaired on"},
		"package gone":                   {row("debian 12", "", finding(FindingResolved, model.VerdictExposed, resolved(ResolvedPackageGone))), model.AnswerNotInstalled, "", "gone since"},
		"installed with the fix":         {row("debian 12", "3.0.12-1"), model.AnswerRepaired, "", ""},
		"not installed":                  {row("debian 12", ""), model.AnswerNotInstalled, "", ""},
		"the vendor says no":             {row("debian 13", "3.0.11-1"), model.AnswerNotAffected, "", ""},
		"no statement for the system":    {row("alpine 3.22", ""), model.AnswerNoStatement, "", ""},
		"a scan has compared it":         {row("debian 12", "3.0.11-1"), model.AnswerNotAffected, "", "The last scan has compared it"},
		"data newer than the scan":       {row("debian 12", "3.0.11-1", func(m *CVEMachineRow) { m.ContentVersion = 6 }), model.AnswerNotRun, "", "newer than the last scan"},
		"the packages were not read":     {row("debian 12", "", func(m *CVEMachineRow) { m.Unread = true }), model.AnswerNotRead, "", "could not be read"},
		"too many were not compared":     {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) { m.Versions, m.NotComparedN = VersionPartial, 212 }), model.AnswerNotCompared, "", "could not compare 212 packages"},
		"a web address":                  {row("", "", func(m *CVEMachineRow) { m.Kind = AccessWeb }), model.AnswerNotRun, "", "web address"},
		"the package was not compared": {row("debian 12", "3.0.12-1", func(m *CVEMachineRow) {
			m.NotCompared = []model.NotChecked{{Package: "openssl", Reason: "built by somebody else"}}
		}), model.AnswerNotCompared, "", "somebody else"},
	} {
		x := flaw.AnswerFor(c.row, 7, vercmp.Compare, now)
		if x.Answer != c.answer || x.State != c.state || !strings.Contains(x.Reason, c.says) || x.Reason == "" || x.Mark != x.Answer.Mark() {
			t.Errorf("%s: %s %q %q, want %s %q %q", name, x.Answer, x.State, x.Reason, c.answer, c.state, c.says)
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
	want := []string{"Have it, exposed answer=has_it&state=exposed", "Have it, by version answer=has_it&state=by_version", "Not known: never read answer=not_read&read=false", "Not known: not read by the last scan answer=not_read&read=true", "Repaired answer=repaired"}
	if strings.Join(titles, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(titles, "\n"), strings.Join(want, "\n"))
	}
	if groups[0].Late != 1 || groups[4].Parts[0] != (CVEPart{"debian 12", 1}) {
		t.Errorf("%+v", groups)
	}
}
