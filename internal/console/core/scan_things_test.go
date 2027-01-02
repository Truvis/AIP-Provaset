package core

import (
	"testing"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// TestThingsOfScan: one thing to fix is new on a machine that had nothing of it, and gone when
// the last finding of it is closed. Everything in between changes no number.
func TestThingsOfScan(t *testing.T) {
	linux := Fix{Kind: FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "13", Package: "linux"}
	kind := func(f Fix, k FixKind) Fix { f.Kind = k; return f }
	setting := Fix{Kind: FixSetting, Package: "redis"}
	finding := func(id string, fix Fix, level model.Level, state FindingState) Finding {
		return Finding{ID: id, DetectionID: "CVE-" + id, Title: "Title of " + id, Fix: fix, Severity: level, State: state, Verdict: model.VerdictAffectedExposureUnknown, FixedVersion: "2", InstalledVersion: "1"}
	}
	to := func(f Finding, state FindingState, cause Cause, version string) FindingChange {
		c := FindingChange{Finding: f, Events: []FindingEvent{{Cause: cause, After: FindingSnapshot{State: state, InstalledVersion: version}}}}
		c.Finding.State = state
		return c
	}
	old, worse := finding("1", linux, model.LevelHigh, FindingOpen), finding("2", linux, model.LevelCritical, FindingOpen)
	waits := finding("3", kind(linux, FixNone), model.LevelLow, FindingOpen)
	more := finding("5", kind(linux, FixNone), model.LevelLow, FindingOpen)
	// The worst one is repaired first, and that version leaves the other one open.
	later := finding("6", linux, model.LevelLow, FindingOpen)
	later.FixedVersion = "10"
	other := finding("7", linux, model.LevelLow, FindingOpen)
	other.FixedVersion = "no version"
	redis := finding("4", setting, model.LevelCritical, FindingOpen)
	named := func(f Finding, version string, unread bool) Finding {
		f.FixedVersion, f.Unread = version, unread
		return f
	}
	for name, x := range map[string]struct {
		before  []Finding
		changes []FindingChange
		want    []ScanThing
	}{
		"nothing": {before: []Finding{old}},
		"the first ones, and the worst speaks": {changes: []FindingChange{to(old, FindingOpen, CauseMachine, "1"), to(worse, FindingOpen, CauseContent, "1"), to(redis, FindingOpen, CauseMachine, "")},
			want: []ScanThing{{Fix: setting, DetectionID: "CVE-4", Title: "Title of 4", Severity: model.LevelCritical, Version: "2", Cause: CauseMachine}, {Fix: linux, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "2", Cause: CauseContent}}},
		// An update is there when all of it is repaired, and not when its worst flaw is.
		"the worst one is repaired before the others": {changes: []FindingChange{to(named(worse, "1.5", false), FindingOpen, CauseMachine, "1"), to(old, FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "2", Cause: CauseMachine}}},
		"only an unread check names it": {changes: []FindingChange{to(named(worse, "9", true), FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "9", Cause: CauseMachine, Unread: true, UnreadRating: true}}},
		"the version of an unread check gives way, and its rating is the worst": {changes: []FindingChange{to(named(worse, "9", true), FindingOpen, CauseMachine, "1"), to(old, FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "2", Cause: CauseMachine, UnreadRating: true}}},
		"somebody else rates it as high": {changes: []FindingChange{to(named(worse, "9", true), FindingOpen, CauseMachine, "1"), to(named(finding("0", linux, model.LevelCritical, FindingOpen), "3", false), FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-0", Title: "Title of 0", Severity: model.LevelCritical, Version: "3", Cause: CauseMachine}}},
		"two that different versions end": {changes: []FindingChange{to(worse, FindingOpen, CauseMachine, "1"), to(later, FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "10", Cause: CauseMachine}}},
		"two that nobody can compare": {changes: []FindingChange{to(worse, FindingOpen, CauseMachine, "1"), to(other, FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Cause: CauseMachine}}},
		"one more CVE of what is open": {before: []Finding{old}, changes: []FindingChange{to(worse, FindingOpen, CauseContent, "1")}},
		"one of two is gone":           {before: []Finding{old, worse}, changes: []FindingChange{to(old, FindingResolved, CauseMachine, "2")}},
		"all are gone": {before: []Finding{old, worse}, changes: []FindingChange{to(old, FindingResolved, CauseMachine, "2"), to(worse, FindingResolved, CauseMachine, "2")},
			want: []ScanThing{{Fix: linux, Gone: true, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "2", Cause: CauseMachine}}},
		// Nobody has touched the machine, so nothing was repaired.
		"the content says that it was never there": {before: []Finding{old, worse}, changes: []FindingChange{to(old, FindingResolved, CauseContent, "1"), to(worse, FindingResolved, CauseContent, "1")},
			want: []ScanThing{{Fix: linux, Gone: true, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "1", Cause: CauseContent}}},
		"somebody can read it now": {before: []Finding{redis}, changes: []FindingChange{to(redis, FindingResolved, CauseAccess, "1")},
			want: []ScanThing{{Fix: setting, Gone: true, DetectionID: "CVE-4", Title: "Title of 4", Severity: model.LevelCritical, Version: "1", Cause: CauseAccess}}},
		"an update and a new content": {before: []Finding{old, worse}, changes: []FindingChange{to(old, FindingResolved, CauseMachine, "2"), to(worse, FindingResolved, CauseContent, "2")},
			want: []ScanThing{{Fix: linux, Gone: true, DetectionID: "CVE-2", Title: "Title of 2", Severity: model.LevelCritical, Version: "2", Cause: CauseMachine}}},
		"the content took it back": {before: []Finding{old}, changes: []FindingChange{to(old, FindingRetired, CauseContent, "1")}},
		"the update is in, and the rest waits for the maker": {before: []Finding{old, waits}, changes: []FindingChange{to(old, FindingResolved, CauseMachine, "2")},
			want: []ScanThing{{Fix: linux, Gone: true, DetectionID: "CVE-1", Title: "Title of 1", Severity: model.LevelHigh, Version: "2", Cause: CauseMachine}}},
		"one of two that wait is gone": {before: []Finding{waits, more}, changes: []FindingChange{to(waits, FindingResolved, CauseMachine, "2")}},
		"what waits alone is not work": {changes: []FindingChange{to(waits, FindingOpen, CauseMachine, "1")}, want: []ScanThing{{Fix: kind(linux, FixNone), DetectionID: "CVE-3", Title: "Title of 3", Severity: model.LevelLow, Version: "2", Cause: CauseMachine}}},
		"another closed one counts nothing": {before: []Finding{finding("9", linux, model.LevelHigh, FindingResolved)}, changes: []FindingChange{to(old, FindingOpen, CauseMachine, "1")},
			want: []ScanThing{{Fix: linux, DetectionID: "CVE-1", Title: "Title of 1", Severity: model.LevelHigh, Version: "2", Cause: CauseMachine}}},
	} {
		before := map[string]Finding{}
		for _, f := range x.before {
			before[f.DetectionID] = f
		}
		got := ThingsOfScan(before, x.changes, vercmp.OfUpdates)
		if len(got) != len(x.want) {
			t.Errorf("%s: %+v, want %+v", name, got, x.want)
			continue
		}
		for i := range got {
			if got[i] != x.want[i] {
				t.Errorf("%s:\n%+v, want\n%+v", name, got[i], x.want[i])
			}
		}
		if n, want := CountThings(got), map[string]ScanCount{"the first ones, and the worst speaks": {New: 2}, "all are gone": {Fixed: 1}, "the update is in, and the rest waits for the maker": {Fixed: 1}, "an update and a new content": {Fixed: 1}, "another closed one counts nothing": {New: 1}, "the worst one is repaired before the others": {New: 1}, "only an unread check names it": {New: 1},
			"the version of an unread check gives way, and its rating is the worst": {New: 1}, "somebody else rates it as high": {New: 1}, "two that different versions end": {New: 1}, "two that nobody can compare": {New: 1},
			"the content says that it was never there": {RuledOut: 1}, "somebody can read it now": {RuledOut: 1}}[name]; n != want {
			t.Errorf("%s: %+v, want %+v", name, n, want)
		}
	}
}

func TestOnce(t *testing.T) {
	c := Cadence{Kind: CadenceOnce, On: "2027-03-28", Hour: 2, Minute: 30, Zone: "Europe/Berlin"}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	// The clocks go over 02:30 in that night.
	at, err := c.Next(t1)
	if want := "2027-03-28T01:00:00Z"; err != nil || at.UTC().Format("2006-01-02T15:04:05Z07:00") != want {
		t.Errorf("%s, %v, want %s", at, err, want)
	}
	if next, err := c.Next(at); err != nil || !next.IsZero() {
		t.Errorf("after its time: %s, %v", next, err)
	}
	if last, err := c.Latest(at, at.AddDate(0, 0, 3)); err != nil || !last.Equal(at) {
		t.Errorf("missed: %s, %v", last, err)
	}
	if _, too, err := c.TooFar(at, t1); too || err != nil {
		t.Errorf("planned too far: %v, %v", too, err)
	}
	for _, bad := range []Day{"", "2027-02-30", "tomorrow"} {
		if c.On = bad; c.Check() == nil {
			t.Errorf("%q is taken as a day", bad)
		}
	}
	plan := ReportPlan{Name: "x", TemplateID: NewID(), Cadence: &Cadence{Kind: CadenceOnce, On: "2027-03-28", Zone: "UTC"}}
	if AsError(plan.Check(t1)) == nil {
		t.Error("a report has a plan for one time")
	}
}

func TestCareOfAPlan(t *testing.T) {
	for _, c := range []struct {
		care CareProfile
		kind CadenceKind
		ok   bool
	}{{"", CadenceDaily, true}, {CareCareful, CadenceDaily, true}, {CareThorough, CadenceOnce, true}, {CareThorough, CadenceDaily, false}, {CareListsOnly, CadenceOnce, false}, {"x", CadenceOnce, false}} {
		if err := CheckPlanCare(c.care, c.kind); (err == nil) != c.ok {
			t.Errorf("%q %s: %v", c.care, c.kind, err)
		}
	}
}

// Of twenty-two new things on a fresh Debian one applies there, and the page of the scan shows
// six: that one is among them.
func TestTheNewsBeginWithWhatApplies(t *testing.T) {
	thing := func(name string, level model.Level, attacked bool) ScanThingGroup {
		return ScanThingGroup{Fix: Fix{Kind: FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: name}, Severity: level, Attacked: attacked, Machines: 1}
	}
	list := []ScanThingGroup{thing("apt", model.LevelHigh, false), thing("zlib", model.LevelMedium, true), thing("glibc", model.LevelHigh, false), thing("openssh", model.LevelHigh, false), thing("sudo", model.LevelHigh, true)}
	sortNews(list, map[Fix]Answer{list[0].Fix.Thing(): AnswerNotChecked, list[1].Fix.Thing(): AnswerYes, list[2].Fix.Thing(): AnswerOnlyIf, list[3].Fix.Thing(): AnswerYes, list[4].Fix.Thing(): AnswerNotChecked})
	got := ""
	for _, g := range list {
		got += " " + g.Fix.Package
	}
	if got != " sudo openssh apt glibc zlib" {
		t.Errorf("the order is%s", got)
	}
}
