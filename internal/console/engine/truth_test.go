package engine

import (
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Two attackers looked for numbers and sentences that are not true, with 500 made
// machines and their scans over 58 days. The tests of this file, and those with the same
// words in core, store and report, hold what they found.

// pause switches a machine off, as a person does.
func (b *bench) pause(m core.Machine) {
	b.t.Helper()
	b.update(func(tx core.Tx) error {
		now, err := tx.Machine(bg, m.ID)
		if err != nil {
			return err
		}
		now.Enabled = false
		return tx.UpdateMachine(bg, now, operator.Actor(), b.time())
	})
}

// An attacked flaw on two paused machines was "found on no machine", with a zero on the
// page, in the export and in the brief.
func TestPausedMachinesStayOnThePageOfAFlaw(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, attackSet(t, 1, []string{listed("2099-0001", "true")}, []string{assessed("2099-0003", "poc")}))
	b.start()
	for name, pkg := range map[string]string{"has": "libssl3 openssl 3.0.11-1", "had": "libssl3 openssl 3.0.11-1", "without": "zlib1g zlib 1.3-1"} {
		m, d := b.disk(name)
		d.write("12", pkg)
		if b.scan(m); name != "has" {
			b.pause(m)
		}
	}
	never, _ := b.disk("never")
	b.pause(never)
	s := core.NewAttackService(b.store, b.content, vercmp.Compare, b.time)
	p, err := s.CVE(bg, operator, "CVE-2099-0001")
	no(t, err)
	if p.Machines != 4 || p.Have != 2 || p.Paused != 3 || p.HavePaused != 1 || p.Unknown != 2 || p.Clear != 0 || p.NotRead != 2 || p.Fixed[0].Need != 2 {
		t.Errorf("%+v", p)
	}
	for name, want := range map[string]struct{ answer, says string }{
		"has": {"has_it", ""}, "had": {"has_it", "The machine is paused, and was read last on "}, "without": {"not_read", "The machine is paused, and was read last on "}, "never": {"not_read", "no scan has ever read it"},
	} {
		list, err := s.Machines(bg, operator, "CVE-2099-0001", core.CVEMachineFilter{Query: name}, core.Page{})
		no(t, err)
		if len(list.Items) != 1 || string(list.Items[0].Answer) != want.answer || !strings.Contains(list.Items[0].Reason, want.says) || list.Items[0].Paused != (name != "has") {
			t.Errorf("%s: %+v", name, list.Items)
		}
	}
	paused := 0
	for _, g := range p.Groups {
		if g.Mark != model.MarkUnknown {
			continue
		}
		f := core.CVEMachineFilter{Answers: []model.WhyAnswer{g.Answer}, Paused: model.Bool(strings.Contains(g.Query, "paused=true"))}
		list, err := s.Machines(bg, operator, "CVE-2099-0001", f, core.Page{})
		no(t, err)
		if len(list.Items) != g.N {
			t.Errorf("the group says %d machines and its list has %d: %+v", g.N, len(list.Items), g)
		}
		if g.Title == "Not known: paused" {
			paused = g.N
		}
	}
	if paused != 2 {
		t.Errorf("%d paused machines in a group of their own: %+v", paused, p.Groups)
	}
}

// "Nothing in the content names this CVE" stood on the page of a flaw of a program that
// the version data names, and "the package is not on the machine" would be wrong next to it.
func TestTheFlawOfAProgramOutsideOfPackages(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, map[string][]string{"debian 12": {attackRows}, "programs": ofPrograms})
	b.start()
	m, d := b.disk("web-01")
	d.write("12", "libssl3 openssl 3.0.12-1")
	b.scan(m)
	s := core.NewAttackService(b.store, b.content, vercmp.Compare, b.time)
	p, err := s.CVE(bg, operator, "CVE-2099-0900")
	no(t, err)
	if !p.Known || p.Package != "example-server" || p.Have != 0 || p.Clear != 0 || p.Unknown != 1 {
		t.Errorf("%+v", p)
	}
	if x := p.Groups[0].First[0]; strings.Contains(x.Reason, "Nothing in the content") || !strings.Contains(x.Reason, "example-server") {
		t.Errorf("%+v", x)
	}
}

// "19 Nov, late" stood in the brief about a risk that somebody carries, and "No date" on
// the page of the flaw.
func TestAnAcceptedFindingHasNoDate(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, attackSet(t, 1, []string{listed("2099-0001", "true")}, []string{assessed("2099-0003", "poc")}))
	b.start()
	admin := operator
	admin.Roles, admin.ProofAt = core.Roles{core.RoleAdmin}, b.time()
	_, _, err := core.NewTargetService(b.store, b.time).Set(bg, admin, []core.TargetRule{{Name: "all", Verdicts: []model.Verdict{core.ExposedByVersion}, Days: 3}}, false)
	no(t, err)
	m, d := b.disk("one")
	d.write("12", "libssl3 openssl 3.0.11-1")
	b.scan(m)
	s := core.NewAttackService(b.store, b.content, vercmp.Compare, b.time)
	at := func() core.CVEMachine {
		t.Helper()
		list, err := s.Machines(bg, operator, "CVE-2099-0001", core.CVEMachineFilter{}, core.Page{})
		no(t, err)
		if len(list.Items) != 1 {
			t.Fatalf("%+v", list.Items)
		}
		return list.Items[0]
	}
	if x := at(); x.DueAt.IsZero() {
		t.Fatalf("no date before: %+v", x)
	}
	_, _, err = core.NewExceptionService(b.store, b.notices, b.time).Create(bg, operator, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{at().FindingID}}, Reason: "x", ExpiresAt: b.time().AddDate(0, 0, 30)})
	no(t, err)
	if x := at(); !x.DueAt.IsZero() || x.Late {
		t.Errorf("%+v", x)
	}
}
