package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestExceptions: an exception ends by time, by hand, when the detection of a
// false alarm changes, and when the verdict gets worse. Each time the finding
// is back in the open list.
func TestExceptions(t *testing.T) {
	b := newBench(t)
	s := core.NewExceptionService(b.store, b.notices, b.now)
	m := b.machine("web-01")
	unknown := func(id string) *model.Finding {
		return benchFinding(id, model.VerdictAffectedExposureUnknown, model.LevelMedium)
	}
	ids := []string{"CVE-time", "CVE-hand", "CVE-alarm", "CVE-worse", "CVE-open"}
	var list []*model.Finding
	for _, id := range ids {
		list = append(list, unknown(id))
	}
	fs := b.scanned(m, "digest-1", list...)
	accept := func(id string, kind core.ExceptionKind, days int) core.Exception {
		t.Helper()
		made, n, err := s.Create(bg, operator, core.NewException{Kind: kind, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{fs[id].ID}},
			Reason: "  Behind the wall.  ", ExpiresAt: b.now().Add(time.Duration(days) * 24 * time.Hour)})
		if err != nil || n != 1 || len(made) != 1 {
			t.Fatalf("%s: %+v, %d findings, %v", id, made, n, err)
		}
		return made[0]
	}
	byTime := accept("CVE-time", core.ExceptionAcceptedRisk, 2)
	if e := b.audited(operator, core.ActionExceptionCreate); byTime.Reason != "Behind the wall." || e.Details["reason"] != byTime.Reason || e.Details["machine"] != "web-01" || e.Object.ID != byTime.ID {
		t.Errorf("made %+v, recorded %+v", byTime, e)
	}
	byHand, alarm, worse := accept("CVE-hand", core.ExceptionAcceptedRisk, 100), accept("CVE-alarm", core.ExceptionFalseAlarm, 100), accept("CVE-worse", core.ExceptionAcceptedRisk, 100)
	open := func() string {
		var out []string
		for _, f := range ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) }) {
			if f.Status == core.FindingOpen {
				out = append(out, f.DetectionID)
			}
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	ended := func(id string, reason core.EndReason) {
		t.Helper()
		if x, err := s.Get(bg, viewer, id); err != nil || x.EndReason != reason || x.Findings != 0 {
			t.Errorf("the exception ended with %q and covers %d, want %q, %v", x.EndReason, x.Findings, reason, err)
		}
	}
	if open() != "CVE-open" {
		t.Errorf("open: %s", open())
	}
	no(t, s.Revoke(bg, operator, []string{byHand.ID, byHand.ID}))
	b.audited(operator, core.ActionExceptionRevoke)
	ended(byHand.ID, core.EndRevoked)

	b.wait(time.Hour)
	b.scanned(m, "digest-1", list...)
	if open() != "CVE-hand CVE-open" {
		t.Errorf("a scan with the same answers leaves open: %s", open())
	}
	b.wait(time.Hour)
	list[3] = benchFinding("CVE-worse", model.VerdictExposed, model.LevelMedium)
	b.scanned(m, "digest-1", list...)
	ended(worse.ID, core.EndWorse)
	b.wait(time.Hour)
	b.scanned(m, "digest-2", list...)
	ended(alarm.ID, core.EndDetectionChanged)
	if open() != "CVE-alarm CVE-hand CVE-open CVE-worse" {
		t.Errorf("open: %s", open())
	}
	b.wait(47 * time.Hour)
	if open() != "CVE-alarm CVE-hand CVE-open CVE-time CVE-worse" {
		t.Errorf("after two days, before any sweep: %s", open())
	}
	n, err := s.Sweep(bg, core.System("exceptions"))
	if err != nil || n != 1 {
		t.Errorf("the sweep ended %d, %v", n, err)
	}
	ended(byTime.ID, core.EndExpired)
	if x, _ := s.Get(bg, viewer, byTime.ID); !x.EndedAt.Equal(byTime.ExpiresAt) {
		t.Errorf("it ended at %s and ran out at %s", x.EndedAt, byTime.ExpiresAt)
	}
	_, err = s.Sweep(bg, admin)
	wantError(t, err, core.CodeForbidden)
	covered, err := s.Covered(bg, viewer, worse.ID, core.Page{})
	if err != nil || len(covered.Items) != 1 || covered.Items[0].EndReason != core.EndWorse {
		t.Errorf("covered: %+v, %v", covered, err)
	}
}

func TestExceptionInput(t *testing.T) {
	b := newBench(t)
	s := core.NewExceptionService(b.store, b.notices, b.now)
	fs := b.scanned(b.machine("a", "web"), "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	more := b.scanned(b.machine("b", "web"), "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	good := func() core.NewException {
		return core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{fs["CVE-1"].ID, more["CVE-1"].ID}},
			Reason: "r", ExpiresAt: b.now().Add(24 * time.Hour)}
	}
	for name, tt := range map[string]struct {
		change func(*core.NewException)
		code   core.Code
		field  string
	}{
		"no reason":             {func(x *core.NewException) { x.Reason = " \n" }, core.CodeInvalid, "reason"},
		"no end":                {func(x *core.NewException) { x.ExpiresAt = time.Time{} }, core.CodeInvalid, "expires_at"},
		"an end in the past":    {func(x *core.NewException) { x.ExpiresAt = b.now() }, core.CodeInvalid, "expires_at"},
		"more than a year":      {func(x *core.NewException) { x.ExpiresAt = b.now().Add(366 * 24 * time.Hour) }, core.CodeInvalid, "expires_at"},
		"two detections":        {func(x *core.NewException) { x.Findings.IDs = []string{fs["CVE-1"].ID, fs["CVE-2"].ID} }, core.CodeInvalid, "findings"},
		"two detections, all":   {func(x *core.NewException) { x.Findings = core.FindingSelection{Filter: &core.FindingFilter{}} }, core.CodeInvalid, "findings"},
		"nothing selected":      {func(x *core.NewException) { x.Findings = core.FindingSelection{} }, core.CodeInvalid, "ids"},
		"no such finding":       {func(x *core.NewException) { x.Findings.IDs = []string{core.NewID()} }, core.CodeConflict, ""},
		"no detection":          {func(x *core.NewException) { x.Scope = core.ScopeAll }, core.CodeInvalid, "detection_id"},
		"a tag that nobody has": {func(x *core.NewException) { x.Scope, x.Tag, x.DetectionID = core.ScopeTag, "db", "CVE-1" }, core.CodeConflict, ""},
	} {
		x := good()
		tt.change(&x)
		_, _, err := s.Create(bg, operator, x)
		wantError(t, err, tt.code)
		if e := core.AsError(err); e.Field != tt.field {
			t.Errorf("%s: the field is %q, want %q (%v)", name, e.Field, tt.field, err)
		}
	}
	if n := len(b.audit()); n != 0 {
		t.Errorf("%d entries for things that did not happen", n)
	}

	// One of two is covered already: the other one gets its own.
	one := good()
	one.Findings.IDs = one.Findings.IDs[:1]
	made, n, err := s.Create(bg, operator, one)
	if err != nil || len(made) != 1 || n != 1 {
		t.Fatalf("made %+v, %d, %v", made, n, err)
	}
	if rest, n, err := s.Create(bg, operator, good()); err != nil || len(rest) != 1 || n != 1 || rest[0].FindingID != more["CVE-1"].ID {
		t.Fatalf("made %+v, %d, %v", rest, n, err)
	} else {
		no(t, s.Revoke(bg, operator, []string{made[0].ID, rest[0].ID}))
	}
	made, n, err = s.Create(bg, operator, good())
	if err != nil || len(made) != 2 || n != 2 || made[0].Machine.Name == made[1].Machine.Name {
		t.Fatalf("made %+v, %d, %v", made, n, err)
	}
	_, _, err = s.Create(bg, operator, good())
	wantError(t, err, core.CodeConflict, "already")

	// One for a tag also covers what opens later, and not what is worse than
	// what the person saw.
	wide := core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeTag, Tag: " web ", DetectionID: "CVE-2", Reason: "r", ExpiresAt: b.now().Add(24 * time.Hour)}
	if made, n, err = s.Create(bg, operator, wide); err != nil || n != 1 || made[0].Tag != "web" {
		t.Fatalf("%+v, %d, %v", made, n, err)
	}
	later := b.scanned(b.machine("c", "web"), "d", benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))["CVE-2"]
	higher := b.scanned(b.machine("d", "web"), "d", benchFinding("CVE-2", model.VerdictExposed, model.LevelCritical))["CVE-2"]
	if later.Status != core.FindingAccepted || higher.Status != core.FindingOpen {
		t.Errorf("a later finding is %s, a worse one %s", later.Status, higher.Status)
	}

	// All or nothing.
	end := b.now().Add(48 * time.Hour)
	wantError(t, s.Extend(bg, operator, []string{made[0].ID, core.NewID()}, "still true", end), core.CodeNotFound)
	if x, _ := s.Get(bg, viewer, made[0].ID); len(x.Extensions) != 0 {
		t.Error("one of two was extended")
	}
	wantError(t, s.Extend(bg, operator, []string{made[0].ID}, "", end), core.CodeInvalid)
	wantError(t, s.Extend(bg, operator, []string{made[0].ID}, "shorter", b.now().Add(time.Hour)), core.CodeInvalid)
	wantError(t, s.Extend(bg, operator, nil, "r", end), core.CodeInvalid)
	no(t, s.Extend(bg, operator, []string{made[0].ID}, "still true", end))
	if x, _ := s.Get(bg, viewer, made[0].ID); len(x.Extensions) != 1 || x.Extensions[0].Reason != "still true" || !x.ExpiresAt.Equal(end) {
		t.Errorf("extended: %+v", x)
	}
	b.wait(49 * time.Hour)
	wantError(t, s.Extend(bg, operator, []string{made[0].ID}, "too late", b.now().Add(time.Hour)), core.CodeConflict, "ended")
	wantError(t, s.Revoke(bg, operator, []string{made[0].ID}), core.CodeConflict, "ended")
}

// TestExceptionsThatEndSoon: people are told once, two weeks before, and again
// when the end was moved.
func TestExceptionsThatEndSoon(t *testing.T) {
	b := newBench(t)
	s := core.NewExceptionService(b.store, b.notices, b.now)
	fs := b.scanned(b.machine("web-01"), "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	accept := func(id string, days int) core.Exception {
		made, _, err := s.Create(bg, operator, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{fs[id].ID}},
			Reason: "a secret reason", ExpiresAt: b.now().Add(time.Duration(days) * 24 * time.Hour)})
		no(t, err)
		return made[0]
	}
	sweep := func(want int) {
		t.Helper()
		b.notices.list = nil
		_, err := s.Sweep(bg, core.System("exceptions"))
		no(t, err)
		if len(b.notices.list) != want {
			t.Errorf("on day %g: %d notices, want %d: %+v", b.now().Sub(benchStart).Hours()/24, len(b.notices.list), want, b.notices.list)
		}
	}
	long := accept("CVE-1", 30)
	accept("CVE-2", 3) // whoever makes one for three days knows its end
	sweep(0)
	b.wait(15 * 24 * time.Hour)
	sweep(0)
	b.wait(24 * time.Hour)
	sweep(1)
	n := b.notices.list[0]
	if n.Kind != core.NoticeExceptionEnds || n.Subject != "1 exception ends within 14 days" || n.Path != "/vulnerabilities/"+core.VulnKey(ask(b, func(r core.Reader) (core.Finding, error) { return r.Finding(bg, long.FindingID) }).Fix) || len(n.Lines) != 1 || !strings.Contains(n.Lines[0], "CVE-1 on web-01") || strings.Contains(n.Lines[0], "secret") {
		t.Errorf("the notice is %+v", n)
	}
	sweep(0)
	b.wait(24 * time.Hour)
	sweep(0)
	no(t, s.Extend(bg, operator, []string{long.ID}, "again", b.now().Add(20*24*time.Hour)))
	sweep(0)
	b.wait(13 * 24 * time.Hour)
	sweep(1)
	// Whoever moves the end by a few days knows it too.
	b.wait(6 * 24 * time.Hour)
	no(t, s.Extend(bg, operator, []string{long.ID}, "until the weekend", b.now().Add(5*24*time.Hour)))
	sweep(0)
	b.wait(24 * time.Hour)
	sweep(0)

	// A console without notifications sweeps as well.
	b.notices.err = core.NotImplemented("Notifier")
	accept("CVE-2", 16)
	b.wait(3 * 24 * time.Hour)
	sweep(1)
	b.notices.err = errors.New("broken")
	no(t, s.Extend(bg, operator, []string{long.ID}, "again", b.now().Add(15*24*time.Hour)))
	b.wait(2 * 24 * time.Hour)
	if _, err := s.Sweep(bg, core.System("exceptions")); err == nil {
		t.Error("a notice was lost without a word")
	}
}

func TestTargets(t *testing.T) {
	b := newBench(t)
	s := core.NewTargetService(b.store, b.now)
	_, err := s.Current(bg, viewer)
	wantError(t, err, core.CodeNotFound)
	m := b.machine("web-01")
	b.scanned(m, "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelCritical), benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	b.wait(100 * 24 * time.Hour)
	p, n, err := s.Set(bg, admin, core.SuggestedTargets(), false)
	if err != nil || n != 2 || p.Version != 1 {
		t.Fatalf("%+v, %d dates, %v", p, n, err)
	}
	if e := b.audited(admin, core.ActionTargetPolicy); e.Object.ID != "1" || e.Details["dates_changed"] != "2" {
		t.Errorf("the entry is %+v", e)
	}
	f := ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) })["CVE-1"]
	if !f.DueAt.Equal(b.now().Add(15*24*time.Hour)) || f.Overdue(b.now()) {
		t.Errorf("due %s on the day the targets were switched on", f.DueAt)
	}
	_, _, err = s.Set(bg, admin, []core.TargetRule{{Name: "x"}}, false)
	wantError(t, err, core.CodeInvalid)
	if _, n, err = s.Set(bg, admin, nil, true); err != nil || n != 2 {
		t.Errorf("switched off: %d, %v", n, err)
	}
	if h, err := s.History(bg, viewer, core.Page{}); err != nil || len(h.Items) != 2 || !h.Items[0].Off {
		t.Errorf("history: %+v, %v", h, err)
	}
}

// TestTargetPreview: what the page says before somebody sets a policy is what
// then happens.
func TestTargetPreview(t *testing.T) {
	b := newBench(t)
	s := core.NewTargetService(b.store, b.now)
	findings := core.NewFindingService(b.store, b.engine, nil, b.now)
	m := b.machine("web-01")
	fs := b.scanned(m, "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelCritical), benchFinding("CVE-2", model.VerdictExposed, model.LevelHigh),
		benchFinding("CVE-3", model.VerdictExposed, model.LevelMedium), benchFinding("CVE-4", model.VerdictExposed, model.LevelLow), benchFinding("CVE-5", model.VerdictExposed, model.LevelLow))
	rule := func(l model.Level, days int) core.TargetRule {
		return core.TargetRule{Name: string(l), Days: days, Priorities: []model.Level{l}}
	}
	_, _, err := s.Set(bg, admin, []core.TargetRule{rule(model.LevelCritical, 10), rule(model.LevelHigh, 30), rule(model.LevelMedium, 60)}, false)
	no(t, err)
	mine := b.now().Add(24 * time.Hour)
	_, err = findings.Change(bg, operator, core.FindingSelection{IDs: []string{fs["CVE-5"].ID}}, core.WorkChange{DueAt: &mine})
	no(t, err)
	b.wait(20 * 24 * time.Hour)
	overdue := func() int {
		n, err := findings.Total(bg, viewer, core.FindingFilter{Overdue: true})
		no(t, err)
		return n.N
	}
	dates := func() map[string]time.Time {
		out := map[string]time.Time{}
		for id, f := range ask(b, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) }) {
			out[id] = f.DueAt
		}
		return out
	}
	rules := []core.TargetRule{rule(model.LevelCritical, 40), rule(model.LevelHigh, 5), rule(model.LevelLow, 90)}
	before, old := overdue(), dates()
	p, err := s.Preview(bg, admin, rules, false)
	no(t, err)
	if !reflect.DeepEqual(dates(), old) {
		t.Fatal("the preview changed a date")
	}
	_, n, err := s.Set(bg, admin, rules, false)
	no(t, err)
	if p.Earlier != 1 || p.Later != 1 || p.Added != 1 || p.Removed != 1 || p.OverdueNow != before || p.OverdueThen != overdue() || n != 4 {
		t.Errorf("the preview said %+v, %d dates changed, %d and then %d are overdue", p, n, before, overdue())
	}
	now := dates()
	if len(p.Examples) != 4 || p.Examples[0].Finding.DetectionID != "CVE-2" || p.Examples[3].Finding.DetectionID != "CVE-3" || !p.Examples[3].DueAt.IsZero() {
		t.Errorf("examples: %+v", p.Examples)
	}
	for _, x := range p.Examples {
		if !x.DueAt.Equal(now[x.Finding.DetectionID]) {
			t.Errorf("%s was to be due on %s and is due on %s", x.Finding.DetectionID, x.DueAt, now[x.Finding.DetectionID])
		}
	}
	if !now["CVE-5"].Equal(mine) {
		t.Error("a date that a person set moved")
	}
	_, err = s.Preview(bg, admin, nil, false)
	wantError(t, err, core.CodeInvalid)
	_, err = s.Preview(bg, operator, rules, false)
	wantError(t, err, core.CodeForbidden)
}

func TestSavedFilters(t *testing.T) {
	b := newBench(t)
	s := core.NewFilterService(b.store, b.now)
	mine, err := s.Save(bg, viewer, core.SavedFilter{Name: " Web ", Page: core.FilterFindings, Query: "?tag=web&cursor=abc&limit=5&sort=due", Dashboard: true, UserID: admin.UserID})
	if err != nil || mine.Name != "Web" || mine.Query != "sort=due&state=open&tag=web" || mine.UserID != viewer.UserID {
		t.Fatalf("%+v, %v", mine, err)
	}
	b.audited(viewer, core.ActionFilterSave)
	for name, f := range map[string]core.SavedFilter{
		"a wrong name of a filter": {Name: "x", Page: core.FilterFindings, Query: "tagg=web"},
		"a filter of another page": {Name: "x", Page: core.FilterMachines, Query: "verdict=exposed"},
		"no page":                  {Name: "x", Query: "tag=web"},
		"no name":                  {Page: core.FilterFindings},
	} {
		if _, err := s.Save(bg, viewer, f); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = s.Save(bg, viewer, core.SavedFilter{Name: "web", Page: core.FilterFindings})
	wantError(t, err, core.CodeConflict, "already")
	_, err = s.Save(bg, viewer, core.SavedFilter{Name: "For all", Page: core.FilterFindings, Shared: true})
	wantError(t, err, core.CodeForbidden, "operator")
	mine.Shared = true
	_, err = s.Save(bg, viewer, mine)
	wantError(t, err, core.CodeForbidden, "operator")

	shared, err := s.Save(bg, operator, core.SavedFilter{Name: "Late", Page: core.FilterFindings, Query: "overdue=true", Shared: true})
	no(t, err)
	// Whoever lost the role no longer changes what others see.
	was := operator
	was.Roles = core.Roles{core.RoleViewer}
	mineOnce := shared
	mineOnce.Query, mineOnce.Shared = "", false
	_, err = s.Save(bg, was, mineOnce)
	wantError(t, err, core.CodeForbidden, "operator")

	names := func(p core.Principal, page core.FilterPage) string {
		list, err := s.List(bg, p, page)
		no(t, err)
		var out []string
		for _, f := range list {
			out = append(out, f.Name)
		}
		return strings.Join(out, " ")
	}
	if names(viewer, "") != "Late Web" || names(admin, "") != "Late" || names(viewer, core.FilterMachines) != "" {
		t.Errorf("viewer sees %q, admin %q", names(viewer, ""), names(admin, ""))
	}
	_, err = s.List(bg, viewer, "reports")
	wantError(t, err, core.CodeInvalid)

	// Somebody else's private filter does not exist, for an admin too. A
	// shared one belongs to its owner and to an admin.
	mine.Shared = false
	_, err = s.Save(bg, admin, mine)
	wantError(t, err, core.CodeNotFound)
	wantError(t, s.Delete(bg, admin, mine.ID), core.CodeNotFound)
	shared.Name = "Mine now"
	_, err = s.Save(bg, viewer, shared)
	wantError(t, err, core.CodeForbidden, "otto")
	wantError(t, s.Delete(bg, viewer, shared.ID), core.CodeForbidden, "otto")
	changed, err := s.Save(bg, admin, shared)
	if err != nil || changed.UserID != operator.UserID || changed.CreatedBy.Name != "otto" {
		t.Errorf("after the change of an admin: %+v, %v", changed, err)
	}
	no(t, s.Delete(bg, admin, shared.ID))
	b.audited(admin, core.ActionFilterDelete)
	no(t, s.Delete(bg, viewer, mine.ID))
	for i := range core.MaxSavedFilters {
		_, err := s.Save(bg, viewer, core.SavedFilter{Name: fmt.Sprint("f", i), Page: core.FilterFindings})
		no(t, err)
	}
	_, err = s.Save(bg, viewer, core.SavedFilter{Name: "one more", Page: core.FilterFindings})
	wantError(t, err, core.CodeConflict, "100")
	_, err = s.Save(bg, core.System("x"), core.SavedFilter{Name: "x", Page: core.FilterFindings})
	wantError(t, err, core.CodeForbidden)
}

// TestOverviewIsNotGreen: the page may show a green state only when everything
// is known and nothing is open.
func TestOverviewIsNotGreen(t *testing.T) {
	fresh := core.ContentStatus{Active: true}
	type state struct {
		change func(b *bench, m core.Machine)
		want   bool
	}
	versions := func(v core.VersionCheck, want bool) state {
		return state{func(b *bench, m core.Machine) {
			b.update(func(tx core.Tx) error {
				return tx.MarkScanned(bg, m.ID, core.ScanMark{At: b.now(), Access: core.AccessState{Level: core.AccessFull}, Versions: v})
			})
		}, want}
	}
	for name, tt := range map[string]state{
		"everything is known": {func(*bench, core.Machine) {}, true},
		"a finding": {func(b *bench, m core.Machine) {
			b.scanned(m, "d", benchFinding("CVE-1", model.VerdictVersionUnknown, model.LevelLow))
		}, false},
		"a finding that was fixed": {func(b *bench, m core.Machine) {
			b.scanned(m, "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelLow))
			b.scanned(m, "d")
		}, true},
		"a machine without a scan": {func(b *bench, _ core.Machine) { b.machine("new") }, false},
		"one that is off": {func(b *bench, _ core.Machine) {
			x := b.machine("off")
			x.Enabled = false
			b.update(func(tx core.Tx) error { return tx.UpdateMachine(bg, x, admin.Actor(), b.now()) })
		}, true},
		"a scan that is old":  {func(b *bench, _ core.Machine) { b.wait(9 * 24 * time.Hour) }, false},
		"a scan of last week": {func(b *bench, _ core.Machine) { b.wait(7 * 24 * time.Hour) }, true},
		"a last scan that failed": {func(b *bench, m core.Machine) {
			b.update(func(tx core.Tx) error {
				return tx.MarkScanned(bg, m.ID, core.ScanMark{At: b.now(), Error: "no route", Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorUnreachable}})
			})
		}, false},
		"a fact that was lost": {func(b *bench, m core.Machine) {
			b.update(func(tx core.Tx) error {
				return tx.SetAccess(bg, m.ID, core.AccessState{Level: core.AccessReduced, Unknown: []string{"sshd"}, Lost: []string{"sshd"}})
			})
		}, false},
		"a system without version data":        versions(core.VersionCheck{State: core.VersionNone}, false),
		"packages that were not compared":      versions(core.VersionCheck{State: core.VersionPartial, NotCheckedN: 1}, false),
		"a release without security fixes":     versions(core.VersionCheck{State: core.VersionFull, EndOfSupport: "2024-06-30"}, false),
		"version data for everything":          versions(core.VersionCheck{State: core.VersionFull}, true),
		"a web address, which has no packages": versions(core.VersionCheck{}, true),
		"packages that could not be read":      versions(core.VersionCheck{State: core.VersionUnread}, false),
		"a web server without a version": {func(b *bench, _ core.Machine) {
			web := core.Machine{ID: core.NewID(), Name: "shop", Kind: core.AccessWeb, Target: "https://shop.example.com", Enabled: true, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: admin.Actor(), CreatedAt: b.now()}
			b.update(func(tx core.Tx) error {
				return errors.Join(tx.InsertMachine(bg, web), tx.MarkScanned(bg, web.ID, core.ScanMark{At: b.now(), Access: core.AccessState{Level: core.AccessFull}, Versions: core.VersionCheck{State: core.VersionUndecided, Web: true}}))
			})
		}, false},
		"a host key that waits": {func(b *bench, m core.Machine) {
			b.update(func(tx core.Tx) error {
				_, _, err := tx.SeeHostKey(bg, core.HostKey{ID: core.NewID(), Machine: m.Ref(), Type: "ssh-ed25519", Key: []byte("k"), Fingerprint: "SHA256:k", State: core.HostKeyPending, FirstSeenAt: b.now(), LastSeenAt: b.now()})
				return err
			})
		}, false},
		"another host key":        {func(b *bench, m core.Machine) { b.changedKey(m) }, false},
		"stale content":           {func(b *bench, _ core.Machine) { b.content.status.Info.Stale = true }, false},
		"content that is too old": {func(b *bench, _ core.Machine) { b.content.status.Refused = true }, false},
		"no content":              {func(b *bench, _ core.Machine) { b.content.status = core.ContentStatus{} }, false},
		"a detection that was left": {func(b *bench, _ core.Machine) {
			b.content.status.Info.DetectionsSkipped = []model.SkippedDetection{{ID: "CVE-9"}}
		}, false},
		"no machine at all": {func(b *bench, m core.Machine) {
			b.update(func(tx core.Tx) error { return tx.RemoveMachine(bg, m.ID, admin.Actor(), b.now()) })
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.content.status = fresh
			m := b.machine("web-01")
			b.scanned(m, "d")
			tt.change(b, m)
			o, err := core.NewDashboardService(b.store, b.content, nil, b.now).Overview(bg, viewer)
			if err != nil || o.Clean != tt.want {
				t.Errorf("clean is %v, want %v, %v", o.Clean, tt.want, err)
			}
		})
	}
}

// changedKey makes a machine show another host key than the approved one.
func (b *bench) changedKey(m core.Machine) {
	b.update(func(tx core.Tx) error {
		for i, key := range []string{"one", "two"} {
			k, _, err := tx.SeeHostKey(bg, core.HostKey{ID: core.NewID(), Machine: m.Ref(), Type: "ssh-ed25519", Key: []byte(key), Fingerprint: "SHA256:" + key, State: core.HostKeyPending, FirstSeenAt: b.now(), LastSeenAt: b.now()})
			if err != nil {
				return err
			}
			if i == 0 {
				if err := tx.DecideHostKey(bg, k.ID, core.HostKeyTrusted, "", admin.Actor(), b.now()); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func TestOverview(t *testing.T) {
	b := newBench(t)
	d := core.NewDashboardService(b.store, b.content, nil, b.now)
	filters := core.NewFilterService(b.store, b.now)
	web, db, fresh := b.machine("web-01", "web"), b.machine("db-01"), b.machine("new-01")
	kev := benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh)
	kev.KEV = true
	b.scanned(web, "d", benchFinding("CVE-9", model.VerdictExposed, model.LevelHigh)) // fixed by the next scan
	b.scanned(web, "d", kev, benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	b.scanned(db, "d")
	b.update(func(tx core.Tx) error {
		return tx.MarkScanned(bg, db.ID, core.ScanMark{At: b.now(), Error: "ssh: unable to authenticate", Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorLogin}})
	})
	for _, f := range []core.SavedFilter{{Name: "Web", Page: core.FilterFindings, Query: "tag=web", Dashboard: true}, {Name: "Fixes", Page: core.FilterFixes, Query: "tag=web", Dashboard: true},
		{Name: "Broken", Page: core.FilterMachines, Query: "problem=last_failed", Dashboard: true}, {Name: "Hidden", Page: core.FilterFindings}} {
		_, err := filters.Save(bg, viewer, f)
		no(t, err)
	}
	_, err := filters.Save(bg, operator, core.SavedFilter{Name: "Of somebody else", Page: core.FilterFindings, Shared: true, Dashboard: true})
	no(t, err)
	_, _, err = core.NewTargetService(b.store, b.now).Set(bg, admin, []core.TargetRule{{Name: "All", Days: 1}}, false)
	no(t, err)
	b.wait(25 * time.Hour)
	scan, err := core.NewScanService(b.store, b.engine, b.now).Start(bg, operator, core.NewScan{MachineIDs: []string{web.ID}})
	no(t, err)

	o, err := d.Overview(bg, viewer)
	no(t, err)
	if o.ExposedMachines != 1 {
		t.Errorf("something is exposed on %d machines", o.ExposedMachines)
	}
	if o.Overdue != 2 || len(o.Fixes) != 1 || !o.Fixes[0].KEV || len(o.Running) != 1 || o.Running[0].ID != scan.ID || o.Machines.Enabled != 3 {
		t.Errorf("overview: %+v", o)
	}
	var issues []string
	for _, i := range o.Issues {
		issues = append(issues, i.Machine.Name+": "+string(i.Trouble))
	}
	if want := []string{"db-01: login", "new-01: not_set_up"}; !slices.Equal(issues, want) {
		t.Errorf("issues: %q", issues)
	}
	if o.Updates != 1 || o.UpdatesByVersion != 0 || len(o.IssueGroups) != 2 || o.IssueGroups[0].N != 1 || len(o.ReadLess) != 0 {
		t.Errorf("updates and causes: %+v", o)
	}
	if o.Issues[0].LastGoodScanAt.IsZero() || !o.Issues[1].LastGoodScanAt.IsZero() || fresh.ID != o.Issues[1].Machine.ID {
		t.Errorf("issues: %+v", o.Issues)
	}
	var numbers []string
	for _, f := range o.Filters {
		numbers = append(numbers, fmt.Sprint(f.Filter.Name, " ", f.Total.N))
	}
	if want := []string{"known exploited 1", "past the due date 2", "without an owner 2", "reported fixed 0", "Broken 1", "Fixes 2", "Web 2"}; !slices.Equal(numbers, want) {
		t.Errorf("filters: %q", numbers)
	}

	for name, tt := range map[string]struct {
		f        core.SpanFilter
		from, to core.Day
		ok       bool
	}{
		"a week":          {core.SpanFilter{}, "2026-12-20", "2026-12-26", true},
		"one day":         {core.SpanFilter{Verdicts: []model.Verdict{core.ExposedByVersion}}, "2026-12-25", "2026-12-25", true},
		"backwards":       {core.SpanFilter{}, "2026-12-26", "2026-12-25", false},
		"401 days":        {core.SpanFilter{}, "2025-11-20", "2026-12-25", false},
		"no day":          {core.SpanFilter{}, "", "2026-12-25", false},
		"a wrong verdict": {core.SpanFilter{Verdicts: []model.Verdict{"bad"}}, "2026-12-25", "2026-12-25", false},
	} {
		points, err := d.Trend(bg, viewer, tt.f, tt.from, tt.to)
		if (err == nil) != tt.ok || err != nil && !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %d points, %v", name, len(points), err)
		}
	}
	points, err := d.Trend(bg, viewer, core.SpanFilter{}, "2026-12-24", "2026-12-26")
	if err != nil || len(points) != 3 || points[0].Total() != 0 || points[1].Total() != 2 || points[1].Checked != 2 || points[1].Machines != 3 {
		t.Errorf("trend: %+v, %v", points, err)
	}
	if r, err := d.Search(bg, viewer, "  web  "); err != nil || len(r.Machines) != 1 {
		t.Errorf("search: %+v, %v", r, err)
	}
	_, err = d.Search(bg, viewer, strings.Repeat("x", 201))
	wantError(t, err, core.CodeInvalid)
}

// The review workspace.

func reviewDir(t *testing.T) (dir string, raw []byte) {
	t.Helper()
	dir = t.TempDir()
	raw, err := os.ReadFile("../../../content/detections/CVE-2024-6387.json")
	no(t, err)
	if len(core.NewID()) == 0 || bytes.Contains(raw, []byte("Example")) {
		t.Fatal("the sample has a name in it already")
	}
	no(t, os.WriteFile(filepath.Join(dir, "CVE-2024-6387.json"), raw, 0o640))
	return dir, raw
}

func (b *bench) reviews(dir string) *core.ReviewService {
	return core.NewReviewService(b.store, b.engine, core.ReviewOptions{Dir: dir, Lint: scan.Validate, Now: b.now,
		Test: func(det *model.Detection) []model.TestResult { return eval.RunTests(det) },
		Evaluate: func(ctx context.Context, det *model.Detection, facts *model.Facts) (*model.Finding, error) {
			return eval.EvaluateContext(ctx, det, facts, eval.Options{})
		}})
}

func allYes() []core.ChecklistAnswer {
	var out []core.ChecklistAnswer
	for _, q := range core.ReviewChecklist() {
		out = append(out, core.ChecklistAnswer{Question: q, Yes: true})
	}
	return out
}

func reviewIDs(t *testing.T, s *core.ReviewService) []string {
	t.Helper()
	list, err := s.List(bg, reviewer)
	no(t, err)
	out := []string{}
	for _, i := range list {
		out = append(out, i.DetectionID)
	}
	return out
}

func TestReviewApproves(t *testing.T) {
	b := newBench(t)
	dir, raw := reviewDir(t)
	s := b.reviews(dir)
	list, err := s.List(bg, reviewer)
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v, %v", list, err)
	}
	item := list[0]
	if time.Since(item.ModifiedAt) > time.Minute {
		t.Errorf("the file was written at %s", item.ModifiedAt)
	}
	if !item.Ready || item.Changed || item.TestsTotal == 0 || item.TestsPassed != item.TestsTotal || item.Title == "" || model.HasErrors(item.Issues) {
		t.Errorf("the file: %+v", item)
	}
	if item.Conditions != 2 || item.ModelConditions != 1 || item.Last != nil {
		t.Errorf("%d of %d conditions by a model, last %+v", item.ModelConditions, item.Conditions, item.Last)
	}
	d, err := s.Get(bg, reviewer, item.DetectionID)
	if err != nil || d.Detection == nil || len(d.Tests) != item.TestsTotal || len(d.Earlier) != 0 || len(d.Checklist) == 0 {
		t.Errorf("detail: %+v, %v", d.Item, err)
	}

	in := core.ReviewInput{DetectionID: item.DetectionID, SHA256: item.SHA256, Decision: core.ReviewApproved, Answers: allYes()}
	r, err := s.Decide(bg, reviewer, in)
	no(t, err)
	now, err := os.ReadFile(filepath.Join(dir, "CVE-2024-6387.json"))
	no(t, err)
	if want := bytes.Replace(raw, []byte(`"reviewed_by": []`), []byte(`"reviewed_by": ["Rita Example"]`), 1); !bytes.Equal(now, want) || bytes.Equal(now, raw) {
		t.Error("more or less than the name was changed in the file")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "CVE-2024-6387.json")); fi.Mode().Perm() != 0o640 {
		t.Errorf("the file has the mode %o now", fi.Mode().Perm())
	}
	if r.Reviewer != reviewer.Actor() || r.SHA256 != item.SHA256 || r.Written == "" || r.Written == r.SHA256 {
		t.Errorf("the record: %+v", r)
	}
	if e := b.audited(reviewer, core.ActionReviewApprove); e.Object.ID != item.DetectionID || e.Details["sha256"] != item.SHA256 || e.Details["written_sha256"] != r.Written {
		t.Errorf("the entry: %+v", e)
	}
	if left := reviewIDs(t, s); len(left) != 0 {
		t.Errorf("%v still waits", left)
	}
	in.SHA256 = r.Written
	_, err = s.Decide(bg, reviewer, in)
	wantError(t, err, core.CodeConflict, "review already", "Rita Example")
	names, err := filepath.Glob(filepath.Join(dir, "*"))
	hidden, _ := filepath.Glob(filepath.Join(dir, ".*"))
	if err != nil || len(names) != 1 || len(hidden) != 0 {
		t.Errorf("the directory has %v and %v", names, hidden)
	}

	// Decision U10: another file with the name still in it waits again, and
	// approving it replaces the name.
	changed := append(now[:len(now):len(now)], '\n')
	no(t, os.WriteFile(filepath.Join(dir, "CVE-2024-6387.json"), changed, 0o640))
	list, err = s.List(bg, reviewer)
	if err != nil || len(list) != 1 || !list[0].Changed || !slices.Equal(list[0].ReviewedBy, []string{"Rita Example"}) {
		t.Fatalf("a file that changed after its review: %+v, %v", list, err)
	}
	if l := list[0].Last; l == nil || l.Decision != core.ReviewApproved || l.SHA256 != item.SHA256 || l.Reviewer.DisplayName != "Rita Example" || list[0].Rejected() {
		t.Errorf("its last decision: %+v", l)
	}
	other := benchUser("olga", core.RoleReviewer)
	in.SHA256 = list[0].SHA256
	_, err = s.Decide(bg, other, in)
	no(t, err)
	now, _ = os.ReadFile(filepath.Join(dir, "CVE-2024-6387.json"))
	if !bytes.Contains(now, []byte(`"reviewed_by": ["Olga Example"]`)) || bytes.Contains(now, []byte("Rita")) {
		t.Error("the name was not replaced")
	}
	if h, err := s.History(bg, reviewer, core.Page{}); err != nil || len(h.Items) != 2 {
		t.Errorf("history: %+v, %v", h, err)
	}
	// The file of the first approval counts again when git brings it back.
	no(t, os.WriteFile(filepath.Join(dir, "CVE-2024-6387.json"), bytes.Replace(raw, []byte(`"reviewed_by": []`), []byte(`"reviewed_by": ["Rita Example"]`), 1), 0o640))
	if left := reviewIDs(t, s); len(left) != 0 {
		t.Errorf("%v waits, and was approved with these bytes", left)
	}
	// A name that came with git counts, because the console knows no better.
	no(t, os.WriteFile(filepath.Join(dir, "CVE-2023-4911.json"), []byte(`{"id":"CVE-2023-4911","provenance":{"reviewed_by":["Somebody"]}}`), 0o644))
	if left := reviewIDs(t, s); len(left) != 0 {
		t.Errorf("%v waits", left)
	}
}

func TestReviewRefuses(t *testing.T) {
	b := newBench(t)
	dir, raw := reviewDir(t)
	file := filepath.Join(dir, "CVE-2024-6387.json")
	s := b.reviews(dir)
	list, err := s.List(bg, reviewer)
	no(t, err)
	good := func() core.ReviewInput {
		return core.ReviewInput{DetectionID: "CVE-2024-6387", SHA256: list[0].SHA256, Decision: core.ReviewApproved, Answers: allYes()}
	}
	token := reviewer
	token.Kind = core.KindToken
	for name, tt := range map[string]struct {
		p      core.Principal
		change func(*core.ReviewInput)
		code   core.Code
		word   string
	}{
		"no answer":               {reviewer, func(in *core.ReviewInput) { in.Answers = nil }, core.CodeInvalid, "no answer"},
		"one answer missing":      {reviewer, func(in *core.ReviewInput) { in.Answers = in.Answers[1:] }, core.CodeInvalid, "Question 1 "},
		"one answer is no":        {reviewer, func(in *core.ReviewInput) { in.Answers[4].Yes = false }, core.CodeInvalid, "Question 5 "},
		"a question of their own": {reviewer, func(in *core.ReviewInput) { in.Answers[0].Question = "Is it fine?" }, core.CodeInvalid, "Is it fine"},
		"bytes nobody showed":     {reviewer, func(in *core.ReviewInput) { in.SHA256 = strings.Repeat("0", 64) }, core.CodeConflict, "changed"},
		"no digest":               {reviewer, func(in *core.ReviewInput) { in.SHA256 = "" }, core.CodeConflict, "changed"},
		"no such file":            {reviewer, func(in *core.ReviewInput) { in.DetectionID = "CVE-1" }, core.CodeNotFound, "file"},
		"a path":                  {reviewer, func(in *core.ReviewInput) { in.DetectionID = "../" + filepath.Base(dir) + "/CVE-2024-6387" }, core.CodeNotFound, "file"},
		"no decision":             {reviewer, func(in *core.ReviewInput) { in.Decision = "" }, core.CodeInvalid, "approved or rejected"},
		"no reason to reject":     {reviewer, func(in *core.ReviewInput) { in.Decision = core.ReviewRejected }, core.CodeInvalid, "wrong"},
		"a token":                 {token, func(*core.ReviewInput) {}, core.CodeForbidden, "person"},
		"an admin":                {admin, func(*core.ReviewInput) {}, core.CodeForbidden, "reviewer"},
		"the console itself":      {core.System("x"), func(*core.ReviewInput) {}, core.CodeForbidden, "reviewer"},
	} {
		in := good()
		tt.change(&in)
		_, err := s.Decide(bg, tt.p, in)
		t.Run(name, func(t *testing.T) { wantError(t, err, tt.code, tt.word) })
	}
	reject := core.ReviewInput{DetectionID: "CVE-2024-6387", SHA256: list[0].SHA256, Decision: core.ReviewRejected, Comment: "The key is in another file."}
	_, err = s.Decide(bg, reviewer, reject)
	no(t, err)
	b.audited(reviewer, core.ActionReviewReject)
	if d, err := s.Get(bg, reviewer, "CVE-2024-6387"); err != nil || len(d.Earlier) != 1 || d.Earlier[0].Comment != reject.Comment {
		t.Errorf("after the rejection: %+v, %v", d.Earlier, err)
	} else if !d.Item.Rejected() || d.Item.Last.Comment != reject.Comment {
		t.Errorf("the page of the file does not know that it was rejected: %+v", d.Item.Last)
	}
	if list, err := s.List(bg, reviewer); err != nil || len(list) != 1 || !list[0].Rejected() {
		t.Errorf("the list does not know that the file was rejected: %+v, %v", list, err)
	}
	if now, _ := os.ReadFile(file); !bytes.Equal(now, raw) {
		t.Fatal("the file was changed")
	}

	// A file whose tests fail or that the lint refuses cannot be approved.
	for name, change := range map[string][2]string{
		"a test that fails":   {`"verdict": "exposed"`, `"verdict": "not_affected"`},
		"an unknown field":    {`"provenance": {`, `"approved": true, "provenance": {`},
		"another id":          {`"id": "CVE-2024-6387"`, `"id": "CVE-2024-6388"`},
		"no JSON":             {`"provenance": {`, `"provenance": `},
		"a second provenance": {`"provenance": {`, `"provenance": {}, "provenance": {`},
	} {
		bad := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(bad, raw) {
			t.Fatalf("%s: the sample has no %s", name, change[0])
		}
		no(t, os.WriteFile(file, bad, 0o640))
		list, err = s.List(bg, reviewer)
		no(t, err)
		if len(list) != 1 {
			t.Fatalf("%s: a broken file must be listed: %+v", name, list)
		}
		if list[0].Last == nil || list[0].Rejected() {
			t.Errorf("%s: another file was rejected and not this one: %+v", name, list[0].Last)
		}
		if name != "a second provenance" && (list[0].Ready || !model.HasErrors(list[0].Issues) && list[0].TestsPassed == list[0].TestsTotal) {
			t.Errorf("%s: %+v", name, list[0])
		}
		_, err := s.Decide(bg, reviewer, good())
		t.Run(name, func(t *testing.T) { wantError(t, err, core.CodeConflict) })
		if now, _ := os.ReadFile(file); !bytes.Equal(now, bad) {
			t.Fatalf("%s: the file was changed", name)
		}
	}
	if n := len(ask(b, func(r core.Reader) (core.List[core.Review], error) { return r.Reviews(bg, "", core.Page{}) }).Items); n != 1 {
		t.Errorf("%d reviews are recorded, want the rejection alone", n)
	}
}

// TestReviewDirectory: only plain detection files inside the directory are
// seen. Nothing outside of it is read or written, whatever a link says.
func TestReviewDirectory(t *testing.T) {
	b := newBench(t)
	dir, raw := reviewDir(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "CVE-2020-0001.json")
	no(t, os.WriteFile(secret, raw, 0o644))
	no(t, os.Mkdir(filepath.Join(dir, "drafts"), 0o755))
	no(t, os.WriteFile(filepath.Join(dir, "drafts", "in.json"), bytes.Replace(raw, []byte("CVE-2024-6387"), []byte("CVE-2024-0002"), 1), 0o644))
	for name, to := range map[string]string{
		"CVE-2020-0001.json": secret,                                                 // absolute
		"CVE-2020-0002.json": "../" + filepath.Base(outside) + "/CVE-2020-0001.json", // relative
		"CVE-2020-0003.json": "CVE-2020-0004.json",                                   // a loop
		"CVE-2020-0004.json": "CVE-2020-0003.json",
		"CVE-2020-0005.json": "out/CVE-2020-0001.json", // through a directory
		"out":                outside,
		"CVE-2020-0006.json": "nowhere",
		"CVE-2024-0002.json": "drafts/in.json", // stays inside
	} {
		no(t, os.Symlink(to, filepath.Join(dir, name)))
	}
	no(t, os.Mkdir(filepath.Join(dir, "CVE-2020-0007.json"), 0o755))
	for _, name := range []string{"README.md", ".hidden.json", "notes.json.swp", "-rf.json"} {
		no(t, os.WriteFile(filepath.Join(dir, name), raw, 0o644))
	}
	no(t, os.WriteFile(filepath.Join(dir, "large.json"), bytes.Repeat([]byte(" "), model.MaxDetectionBytes+1), 0o644))
	s := b.reviews(dir)
	if got, want := reviewIDs(t, s), []string{"CVE-2024-0002", "CVE-2024-6387", "large"}; !slices.Equal(got, want) {
		t.Fatalf("the list has %v, want %v", got, want)
	}
	for _, id := range []string{"CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0005", "../" + filepath.Base(outside) + "/CVE-2020-0001", secret, "drafts/in", "out/CVE-2020-0001", ".hidden", ""} {
		_, err := s.Get(bg, reviewer, id)
		wantError(t, err, core.CodeNotFound)
	}

	// A link that stays inside stays a link: the file behind it gets the name.
	d, err := s.Get(bg, reviewer, "CVE-2024-0002")
	no(t, err)
	_, err = s.Decide(bg, reviewer, core.ReviewInput{DetectionID: "CVE-2024-0002", SHA256: d.Item.SHA256, Decision: core.ReviewApproved, Answers: allYes()})
	no(t, err)
	if fi, err := os.Lstat(filepath.Join(dir, "CVE-2024-0002.json")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced by a file")
	}
	if now, _ := os.ReadFile(filepath.Join(dir, "drafts", "in.json")); !bytes.Contains(now, []byte("Rita Example")) {
		t.Error("the file behind the link has no name")
	}
	if now, _ := os.ReadFile(secret); !bytes.Equal(now, raw) {
		t.Error("a file outside of the directory was changed")
	}
}

// TestReviewIsStoredWithTheFile: no name without a record and no record
// without a name.
func TestReviewIsStoredWithTheFile(t *testing.T) {
	b := newBench(t)
	dir, raw := reviewDir(t)
	file := filepath.Join(dir, "CVE-2024-6387.json")
	s := b.reviews(dir)
	list, err := s.List(bg, reviewer)
	no(t, err)
	in := core.ReviewInput{DetectionID: "CVE-2024-6387", SHA256: list[0].SHA256, Decision: core.ReviewApproved, Answers: allYes()}

	broken := core.NewReviewService(commitFails{b.store}, b.engine, core.ReviewOptions{Dir: dir, Lint: scan.Validate, Now: b.now, Test: eval.RunTests})
	if _, err := broken.Decide(bg, reviewer, in); err == nil {
		t.Fatal("the commit failed and the decision did not")
	}
	if now, _ := os.ReadFile(file); !bytes.Equal(now, raw) {
		t.Error("the file has a name and there is no record")
	}
	if os.Geteuid() != 0 { // root writes everywhere
		no(t, os.Chmod(dir, 0o555))
		defer os.Chmod(dir, 0o755)
		_, err = s.Decide(bg, reviewer, in)
		wantError(t, err, core.CodeUnavailable, "write")
	}
	if n := len(ask(b, func(r core.Reader) (core.List[core.Review], error) { return r.Reviews(bg, "", core.Page{}) }).Items); n != 0 {
		t.Errorf("%d reviews are recorded", n)
	}
}

// TestReviewOfAFileThatChanges: somebody writes the file while the decision is
// on its way. Their bytes stay, and nothing is recorded.
func TestReviewOfAFileThatChanges(t *testing.T) {
	b := newBench(t)
	dir, raw := reviewDir(t)
	file := filepath.Join(dir, "CVE-2024-6387.json")
	theirs := append(bytes.Clone(raw), '\n')
	s := core.NewReviewService(b.store, b.engine, core.ReviewOptions{Dir: dir, Now: b.now, Test: eval.RunTests, Lint: func(data []byte) (*model.Detection, []model.Issue) {
		if bytes.Contains(data, []byte("Rita Example")) { // the last check before the file is written
			no(t, os.WriteFile(file, theirs, 0o640))
		}
		return scan.Validate(data)
	}})
	list, err := s.List(bg, reviewer)
	no(t, err)
	_, err = s.Decide(bg, reviewer, core.ReviewInput{DetectionID: "CVE-2024-6387", SHA256: list[0].SHA256, Decision: core.ReviewApproved, Answers: allYes()})
	wantError(t, err, core.CodeConflict, "changed since you opened it")
	if now, _ := os.ReadFile(file); !bytes.Equal(now, theirs) {
		t.Error("the bytes of somebody else are gone")
	}
	if n := len(ask(b, func(r core.Reader) (core.List[core.Review], error) { return r.Reviews(bg, "", core.Page{}) }).Items); n != 0 {
		t.Errorf("%d reviews are recorded", n)
	}
	if names, _ := filepath.Glob(filepath.Join(dir, ".*")); len(names) != 0 {
		t.Errorf("left behind: %v", names)
	}
}

// commitFails does everything and stores nothing.
type commitFails struct{ core.Store }

func (c commitFails) Update(ctx context.Context, f func(core.Tx) error) error {
	failed := errors.New("the disk is gone")
	err := c.Store.Update(ctx, func(tx core.Tx) error {
		if err := f(tx); err != nil {
			return err
		}
		return failed
	})
	return err
}

func TestReviewEvaluate(t *testing.T) {
	b := newBench(t)
	dir, raw := reviewDir(t)
	s := b.reviews(dir)
	m := b.machine("web-01")
	b.engine.facts = func(got core.Machine, det *model.Detection) (*model.Facts, error) {
		if got.ID != m.ID || det.ID != "CVE-2024-6387" {
			t.Errorf("facts of %s for %s", got.Name, det.ID)
		}
		return &det.Tests[0].Facts, nil
	}
	f, err := s.Evaluate(bg, reviewer, "CVE-2024-6387", m.ID)
	if err != nil || f.ID != "CVE-2024-6387" || f.Verdict == "" {
		t.Errorf("%+v, %v", f, err)
	}
	b.audited(reviewer, core.ActionReviewEvaluate)
	_, err = s.Evaluate(bg, reviewer, "CVE-2024-6387", core.NewID())
	wantError(t, err, core.CodeNotFound, "machine")
	b.engine.facts = func(core.Machine, *model.Detection) (*model.Facts, error) {
		t.Error("a machine was asked")
		return nil, nil
	}
	bad := bytes.Replace(raw, []byte(`"fact": "sshd"`), []byte(`"fact": "shadow"`), 1)
	if bytes.Equal(bad, raw) {
		t.Fatal("the sample has no sshd request")
	}
	no(t, os.WriteFile(filepath.Join(dir, "CVE-2024-6387.json"), bad, 0o640))
	_, err = s.Evaluate(bg, reviewer, "CVE-2024-6387", m.ID)
	wantError(t, err, core.CodeConflict, "lint")
}

func TestReviewIsOff(t *testing.T) {
	b := newBench(t)
	s := b.reviews("")
	_, err := s.List(bg, reviewer)
	wantError(t, err, core.CodeNotImplemented, "review.dir")
	_, err = s.Decide(bg, reviewer, core.ReviewInput{})
	wantError(t, err, core.CodeNotImplemented)
	_, err = s.History(bg, reviewer, core.Page{})
	wantError(t, err, core.CodeNotImplemented)
	_, err = b.reviews(filepath.Join(t.TempDir(), "gone")).List(bg, reviewer)
	wantError(t, err, core.CodeUnavailable)
}

// TestChecklist holds the questions against docs/AUTHORING.md section 8.
func TestChecklist(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/AUTHORING.md")
	no(t, err)
	_, section, ok := strings.Cut(string(doc), "\n## 8. Review checklist\n")
	if !ok {
		t.Fatal("docs/AUTHORING.md has no section 8 any more")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var want []string
	for line := range strings.Lines(section) {
		if q, ok := strings.CutPrefix(strings.TrimSpace(line), "- [ ] "); ok {
			want = append(want, q)
		}
	}
	if n := len(want); n == 0 || want[n-1] != "Your name is in `provenance.reviewed_by`." {
		t.Fatalf("the last question is not about the name: %q", want)
	}
	if got := core.ReviewChecklist(); !slices.Equal(got, want[:len(want)-1]) {
		t.Errorf("the console asks\n%s\nand the document says\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestWriteReviewer(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1,"provenance":{"reviewed_by":[],"x":{"reviewed_by":[]}},"reviewed_by":[]}`:    `{"a":1,"provenance":{"reviewed_by":["R & <S>"],"x":{"reviewed_by":[]}},"reviewed_by":[]}`,
		"{\n  \"provenance\" : {\n    \"reviewed_by\" :\n [ \"A\", \"B\" ] ,\n \"z\": 1}}\n": "{\n  \"provenance\" : {\n    \"reviewed_by\" :\n [\"R & <S>\"] ,\n \"z\": 1}}\n",
		`{"provenance":{"z":1}}`:                                    `{"provenance":{"reviewed_by": ["R & <S>"], "z":1}}`,
		`{"x":"{\"provenance\":{","provenance":{"reviewed_by":[]}}`: `{"x":"{\"provenance\":{","provenance":{"reviewed_by":["R & <S>"]}}`,
	} {
		out, err := core.WriteReviewer([]byte(in), " R & <S> ")
		if err != nil || string(out) != want {
			t.Errorf("%s\nbecomes %s, %v\nwant    %s", in, out, err, want)
		}
		if !json.Valid(out) {
			t.Errorf("%s is no JSON", out)
		}
	}
	for _, in := range []string{``, `[]`, `{}`, `{"provenance":[]}`, `{"provenance":{}}`, `{"provenance":{"reviewed_by":[],"reviewed_by":[]}}`, `{"provenance":{"reviewed_by":[]},"provenance":{}}`, `{"provenance":{"reviewed_by":[}`} {
		if out, err := core.WriteReviewer([]byte(in), "R"); err == nil {
			t.Errorf("%s becomes %s", in, out)
		}
	}
	for _, name := range []string{"", " ", "a\nb", "a\u202eb", strings.Repeat("x", 201)} {
		if _, err := core.WriteReviewer([]byte(`{"provenance":{"reviewed_by":[]}}`), name); err == nil {
			t.Errorf("the name %q is written", name)
		}
	}
}
