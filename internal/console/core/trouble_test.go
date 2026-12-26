package core

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var later = t1.Add(time.Hour)

// TestTrouble: every machine without a current answer has a cause and a next
// step, and a machine with one has neither.
func TestTrouble(t *testing.T) {
	good := Machine{ID: "m", Name: "m", Kind: AccessSSH, CredentialID: "c", HostKey: HostKeyApproved, AccessCheckedAt: t0, LastGoodScanAt: t0, CreatedAt: t0.Add(-24 * time.Hour)}
	with := func(f func(*Machine)) Machine { m := good; f(&m); return m }
	failed := func(kind ErrorKind, text string) Machine {
		return with(func(m *Machine) {
			m.LastError, m.Access = text, AccessState{Level: AccessNone, ErrorKind: kind, Since: t1}
		})
	}
	for _, tc := range []struct {
		name  string
		m     Machine
		want  Trouble
		since time.Time
	}{
		{"checked", good, TroubleNone, time.Time{}},
		{"scanned too long ago", with(func(m *Machine) { m.Outdated = true }), TroubleOutdated, t0},
		{"too long ago, and refused since", with(func(m *Machine) {
			m.Outdated, m.Access = true, AccessState{Level: AccessNone, ErrorKind: ErrorLogin, Since: t1}
		}), TroubleLogin, t1},
		{"another host key", with(func(m *Machine) { m.HostKey = HostKeyChanged }), TroubleKeyChanged, later},
		{"no key yet", with(func(m *Machine) { m.CredentialID, m.LastGoodScanAt = "", time.Time{} }), TroubleNotSetUp, good.CreatedAt},
		{"key not tried", with(func(m *Machine) { m.AccessCheckedAt, m.LastGoodScanAt = time.Time{}, time.Time{} }), TroubleNotSetUp, good.CreatedAt},
		{"host key waits", with(func(m *Machine) { m.HostKey, m.LastGoodScanAt = HostKeyWaiting, time.Time{} }), TroubleKeyWaits, later},
		{"no answer, so no host key", with(func(m *Machine) {
			m.HostKey, m.LastGoodScanAt, m.LastError, m.Access = HostKeyNone, time.Time{}, "connect: no route to host", AccessState{Level: AccessNone, ErrorKind: ErrorUnreachable, Since: t1}
		}), TroubleNoAnswer, t1},
		{"host key not fetched yet", with(func(m *Machine) { m.HostKey, m.LastGoodScanAt = HostKeyNone, time.Time{} }), TroubleKeyWaits, later},
		{"never scanned", with(func(m *Machine) { m.LastGoodScanAt = time.Time{} }), TroubleNeverScanned, good.CreatedAt},
		{"refused before the first scan", with(func(m *Machine) {
			m.LastGoodScanAt, m.Access = time.Time{}, AccessState{Level: AccessNone, ErrorKind: ErrorLogin, Since: t1}
		}), TroubleLogin, t1},
		{"repaired before the first good scan", with(func(m *Machine) {
			m.LastGoodScanAt, m.LastError, m.Access = time.Time{}, "x", AccessState{Level: AccessFull}
		}), TroubleNeverScanned, good.CreatedAt},
		{"scanned without a check of its access", with(func(m *Machine) {
			m.LastGoodScanAt, m.AccessCheckedAt, m.LastError, m.Access = time.Time{}, time.Time{}, "x", AccessState{Level: AccessNone, ErrorKind: ErrorTimeout, Since: t1}
		}), TroubleTimeout, t1},
		{"refused after a good scan", failed(ErrorLogin, ""), TroubleLogin, t1},
		{"login", failed(ErrorLogin, "unable to authenticate"), TroubleLogin, t1},
		{"silence", failed(ErrorUnreachable, "i/o timeout"), TroubleNoAnswer, t1},
		{"closed port", failed(ErrorUnreachable, "connect: connection refused"), TroubleRefused, t1},
		{"too slow", failed(ErrorTimeout, "x"), TroubleTimeout, t1},
		{"unknown", failed("", "x"), TroubleOther, t1},
		{"off during the scan, and read again since", with(func(m *Machine) {
			m.LastError, m.Access = "connect: connection refused", AccessState{Level: AccessReduced, Since: t1}
		}), TroubleRepaired, t1},
		{"the scan failed after the login", with(func(m *Machine) {
			m.LastError, m.Access = "x", AccessState{Level: AccessFull, ErrorKind: ErrorOther, Since: t1}
		}), TroubleOther, t1},
	} {
		if got := TroubleOf(tc.m); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
		if issue, ok := tc.m.Issue(later); ok != (tc.want != TroubleNone) || !issue.Since.Equal(tc.since) || issue.Trouble != tc.want {
			t.Errorf("%s: %v %+v", tc.name, ok, issue)
		}
	}
	for _, x := range Troubles() {
		if TroubleLabel(x) == "" || NextStepLabel(x) == "" || x != TroubleOther && x != TroublePlatform && x != TroubleNoFacts && NextStepLabel(x) == NextStepLabel(TroubleOther) {
			t.Errorf("%s has no words", x)
		}
	}
}

func TestGroupIssues(t *testing.T) {
	issue := func(name string, x Trouble, owner string, last time.Time) MachineIssue {
		return MachineIssue{Machine: MachineRef{ID: name, Name: name}, Trouble: x, Owner: owner, LastGoodScanAt: last}
	}
	list := []MachineIssue{issue("d", TroubleNoAnswer, "Web", t1), issue("a", TroubleRefused, "Data", t0), issue("c", TroubleNoAnswer, "Web", later), issue("b", TroubleNoAnswer, "Web", t1),
		issue("n", TroubleKeyWaits, "", time.Time{}), issue("k", TroubleKeyChanged, "", t0)}
	got := GroupIssues(list)
	if len(got) != 3 || got[0].Trouble != TroubleKeyChanged || got[1].Trouble != TroubleNoAnswer || got[2].Trouble != TroubleKeyWaits || !got[2].LastGoodTo.IsZero() {
		t.Fatalf("%+v", got)
	}
	g := got[1]
	if g.N != 4 || len(g.Machines) != 3 || g.Machines[0].Name != "b" || g.Owners[0] != (OwnerCount{"Web", 3}) || g.Owners[1] != (OwnerCount{"Data", 1}) || g.LastGoodFrom != t0 || g.LastGoodTo != later {
		t.Errorf("%+v", g)
	}
	if list[0].Machine.Name != "k" {
		t.Errorf("the list is not in the order of the page: %+v", list)
	}
}

func TestAddNote(t *testing.T) {
	text := func(s string) *string { return &s }
	f := Finding{State: FindingOpen, Work: Work{Note: "old"}}
	c := WorkChange{AddNote: text("  new ")}
	if err := c.Check(); err != nil || !c.Apply(&f, Machine{}, nil, t0) || f.Work.Note != "new\nold" {
		t.Errorf("%v %q", err, f.Work.Note)
	}
	f.Work.Note = strings.Repeat("ü", MaxNotes)
	if c.Apply(&f, Machine{}, nil, t0); utf8.RuneCountInString(f.Work.Note) != MaxNotes || !strings.HasPrefix(f.Work.Note, "new\nü") {
		t.Errorf("a long note: %d characters", utf8.RuneCountInString(f.Work.Note))
	}
	for _, bad := range []WorkChange{{AddNote: text(" ")}, {AddNote: text("a"), Note: text("b")}, {AddNote: text(strings.Repeat("x", MaxNotes+1))}} {
		if err := bad.Check(); err == nil || AsError(err).Field != "note" {
			t.Errorf("%v", err)
		}
	}
}

func TestMarkKind(t *testing.T) {
	x, u := PackageMark{"a", "exposed"}, PackageMark{"b", "version_unknown"}
	for want, m := range map[MarkKind]MachineMark{
		MachineExposed: {Checked: true, Packages: []PackageMark{x, u}, ByVersion: 3}, MachineByVersion: {Checked: true, Packages: []PackageMark{u}, ByVersion: 1},
		MachineOther: {Checked: true, Packages: []PackageMark{u}}, MachineUncovered: {Checked: true, Uncovered: true}, MachineNothing: {Checked: true}, MachineNotChecked: {Packages: []PackageMark{x}},
	} {
		if got := m.Kind(); got != want {
			t.Errorf("%+v is %s, want %s", m, got, want)
		}
	}
}
