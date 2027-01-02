package core_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestRolesOfTheServices calls every method with every role, without one, and
// with a user who has something else to do first. Who may do what is written
// here again, on purpose, from the table of CONSOLE.md section 5.
func TestRolesOfTheServices(t *testing.T) {
	b := newBench(t)
	scans, findings := core.NewScanService(b.store, b.engine, b.now), core.NewFindingService(b.store, b.engine, b.content, b.now)
	exceptions, targets := core.NewExceptionService(b.store, b.notices, b.now), core.NewTargetService(b.store, b.now)
	filters, dashboard := core.NewFilterService(b.store, b.now), core.NewDashboardService(b.store, b.content, nil, b.now)
	reviews := core.NewReviewService(b.store, b.engine, core.ReviewOptions{Dir: t.TempDir()})
	id, page := core.NewID(), core.Page{}
	sel := core.FindingSelection{IDs: []string{id}}
	type call = func(p core.Principal) error
	calls := map[core.Role]map[string]call{
		core.RoleViewer: {
			"scans":    func(p core.Principal) error { _, err := scans.List(bg, p, core.ScanFilter{}, page); return err },
			"scan":     func(p core.Principal) error { _, err := scans.Get(bg, p, id); return err },
			"targets":  func(p core.Principal) error { _, err := scans.Targets(bg, p, id, nil, page); return err },
			"progress": func(p core.Principal) error { _, err := scans.Progress(bg, p, id); return err },
			"findings": func(p core.Principal) error {
				_, err := findings.List(bg, p, core.FindingFilter{}, "", false, page)
				return err
			},
			"by det": func(p core.Principal) error {
				_, err := findings.ByDetection(bg, p, core.FindingFilter{}, page)
				return err
			},
			"by machine": func(p core.Principal) error {
				_, err := findings.ByMachine(bg, p, core.FindingFilter{}, page)
				return err
			},
			"fixes": func(p core.Principal) error { _, err := findings.Fixes(bg, p, core.FindingFilter{}, page); return err },
			"fix": func(p core.Principal) error {
				_, err := findings.Fix(bg, p, core.Fix{Kind: core.FixNone}.Key())
				return err
			},
			"count":   func(p core.Principal) error { _, err := findings.Count(bg, p, core.FindingFilter{}); return err },
			"total":   func(p core.Principal) error { _, err := findings.Total(bg, p, core.FindingFilter{}); return err },
			"finding": func(p core.Principal) error { _, err := findings.Get(bg, p, id); return err },
			"neighbours": func(p core.Principal) error {
				_, err := findings.Neighbours(bg, p, id, core.FindingFilter{}, "", false)
				return err
			},
			"history": func(p core.Principal) error { _, err := findings.History(bg, p, id, page); return err },
			"owners":  func(p core.Principal) error { _, err := findings.Owners(bg, p); return err },
			"export": func(p core.Principal) error {
				_, err := findings.Export(bg, p, core.FindingFilter{}, core.ExportOptions{Format: core.ExportCSV}, io.Discard)
				return err
			},
			"exceptions": func(p core.Principal) error {
				_, err := exceptions.List(bg, p, core.ExceptionFilter{}, page)
				return err
			},
			"exception": func(p core.Principal) error { _, err := exceptions.Get(bg, p, id); return err },
			"covered":   func(p core.Principal) error { _, err := exceptions.Covered(bg, p, id, page); return err },
			"policy":    func(p core.Principal) error { _, err := targets.Current(bg, p); return err },
			"policies":  func(p core.Principal) error { _, err := targets.History(bg, p, page); return err },
			"filters":   func(p core.Principal) error { _, err := filters.List(bg, p, ""); return err },
			"save filter": func(p core.Principal) error {
				_, err := filters.Save(bg, p, core.SavedFilter{Page: core.FilterFindings})
				return err
			},
			"delete filter": func(p core.Principal) error { return filters.Delete(bg, p, id) },
			"overview":      func(p core.Principal) error { _, err := dashboard.Overview(bg, p); return err },
			"trend":         func(p core.Principal) error { _, err := dashboard.Trend(bg, p, core.SpanFilter{}, "", ""); return err },
			"search":        func(p core.Principal) error { _, err := dashboard.Search(bg, p, "x"); return err },
		},
		core.RoleOperator: {
			"start":            func(p core.Principal) error { _, err := scans.Start(bg, p, core.NewScan{}); return err },
			"cancel":           func(p core.Principal) error { return scans.Cancel(bg, p, id) },
			"preview":          func(p core.Principal) error { _, err := findings.Preview(bg, p, sel); return err },
			"change":           func(p core.Principal) error { _, err := findings.Change(bg, p, sel, core.WorkChange{}); return err },
			"check again":      func(p core.Principal) error { _, err := findings.CheckAgain(bg, p, sel); return err },
			"create exception": func(p core.Principal) error { _, _, err := exceptions.Create(bg, p, core.NewException{}); return err },
			"extend":           func(p core.Principal) error { return exceptions.Extend(bg, p, []string{id}, "", time.Time{}) },
			"revoke":           func(p core.Principal) error { return exceptions.Revoke(bg, p, []string{id}) },
		},
		core.RoleAdmin: {
			"set policy": func(p core.Principal) error { _, _, err := targets.Set(bg, p, nil, false); return err },
		},
		core.RoleReviewer: {
			"reviews":        func(p core.Principal) error { _, err := reviews.List(bg, p); return err },
			"review":         func(p core.Principal) error { _, err := reviews.Get(bg, p, "CVE-1"); return err },
			"evaluate":       func(p core.Principal) error { _, err := reviews.Evaluate(bg, p, "CVE-1", id); return err },
			"decide":         func(p core.Principal) error { _, err := reviews.Decide(bg, p, core.ReviewInput{}); return err },
			"review history": func(p core.Principal) error { _, err := reviews.History(bg, p, page); return err },
		},
	}
	may := map[core.Role][]core.Role{
		core.RoleViewer: {core.RoleViewer}, core.RoleOperator: {core.RoleViewer, core.RoleOperator},
		core.RoleContributor: {core.RoleViewer}, core.RoleAuditor: {core.RoleViewer},
		core.RoleReviewer: {core.RoleViewer, core.RoleReviewer}, core.RoleAdmin: {core.RoleViewer, core.RoleOperator, core.RoleAdmin},
	}
	refusals := []core.Code{core.CodeForbidden, core.CodeUnauthenticated, core.CodeAccountIncomplete}
	for needs, list := range calls {
		for name, call := range list {
			for role, allowed := range may {
				err := call(benchUser("x", role))
				var e *core.Error
				refused := errors.As(err, &e) && slices.Contains(refusals, e.Code)
				if refused == slices.Contains(allowed, needs) {
					t.Errorf("%s as %s: %v", name, role, err)
				}
			}
			wantError(t, call(core.Principal{}), core.CodeUnauthenticated)
			pending := benchUser("x", core.RoleAdmin, core.RoleReviewer)
			pending.Pending = core.PendingPassword
			wantError(t, call(pending), core.CodeAccountIncomplete)
		}
	}
}

func TestStartScans(t *testing.T) {
	b := newBench(t)
	s := core.NewScanService(b.store, b.engine, b.now)
	web1, web2, db := b.machine("web-01", "web"), b.machine("web-02", "web"), b.machine("db-01")
	off := b.machine("old-01", "web")
	off.Enabled = false
	b.update(func(tx core.Tx) error { return tx.UpdateMachine(bg, off, operator.Actor(), b.now()) })
	gone := b.machine("gone")
	b.update(func(tx core.Tx) error { return tx.RemoveMachine(bg, gone.ID, operator.Actor(), b.now()) })

	scan, err := s.Start(bg, operator, core.NewScan{Tags: []string{"web"}, MachineIDs: []string{db.ID, off.ID}, ScheduleID: "a schedule", StartBefore: b.now().Add(time.Hour)})
	no(t, err)
	if scan.State != core.ScanQueued || scan.Machines != 3 || scan.Trigger != core.TriggerManual || scan.Kind != core.KindScan || scan.RequestedBy != operator.Actor() {
		t.Errorf("the scan is %+v", scan)
	}
	if scan.ScheduleID != "" || !scan.StartBefore.IsZero() {
		t.Error("a person can give a scan a schedule or a window")
	}
	targets, err := s.Targets(bg, viewer, scan.ID, nil, core.Page{})
	no(t, err)
	var names []string
	for _, x := range targets.Items {
		names = append(names, x.Machine.Name)
	}
	if want := []string{"db-01", "web-01", "web-02"}; !slices.Equal(names, want) {
		t.Errorf("the scan has the machines %v, want %v", names, want)
	}
	if b.engine.woken != 1 {
		t.Errorf("the engine was woken %d times", b.engine.woken)
	}
	if e := b.audited(operator, core.ActionScanStart); e.Object.ID != scan.ID || e.Details["machines"] != "3" || e.Details["tags"] != "web" {
		t.Errorf("the entry is %+v", e)
	}
	if all, err := s.Start(bg, operator, core.NewScan{All: true}); err != nil || all.Machines != 3 {
		t.Errorf("all machines: %+v, %v", all, err)
	}
	token := operator
	token.Kind = core.KindToken
	if scan, err = s.Start(bg, token, core.NewScan{Kind: core.KindAccess, MachineIDs: []string{web1.ID}}); err != nil || scan.Trigger != core.TriggerAPI || scan.Kind != core.KindAccess {
		t.Errorf("by token: %+v, %v", scan, err)
	}

	before := b.engine.woken
	for name, tt := range map[string]struct {
		in   core.NewScan
		code core.Code
		word string
	}{
		"all and one":          {core.NewScan{All: true, MachineIDs: []string{db.ID}}, core.CodeInvalid, "not both"},
		"nothing named":        {core.NewScan{}, core.CodeInvalid, "at least one"},
		"a tag nobody has":     {core.NewScan{Tags: []string{"none"}}, core.CodeConflict, "no machine"},
		"only one that is off": {core.NewScan{MachineIDs: []string{off.ID}}, core.CodeConflict, "old-01 is paused"},
		"one that is no more":  {core.NewScan{MachineIDs: []string{web2.ID, gone.ID}}, core.CodeNotFound, "machine"},
		"one that never was":   {core.NewScan{MachineIDs: []string{web2.ID, core.NewID()}}, core.CodeNotFound, "machine"},
		"another kind":         {core.NewScan{Kind: "deep", MachineIDs: []string{web2.ID}}, core.CodeInvalid, "kind"},
		"too many ids":         {core.NewScan{MachineIDs: make([]string, core.MaxSelection+1)}, core.CodeInvalid, "tag"},
	} {
		_, err := s.Start(bg, operator, tt.in)
		t.Run(name, func(t *testing.T) { wantError(t, err, tt.code, tt.word) })
	}
	if b.engine.woken != before {
		t.Error("the engine was woken for nothing")
	}
	if n := len(ask(b, func(r core.Reader) (core.List[core.Scan], error) { return r.Scans(bg, core.ScanFilter{}, core.Page{}) }).Items); n != 3 {
		t.Errorf("there are %d scans, want 3", n)
	}

	// The same form sent twice is one scan. Another person, another level, other machines and a
	// later press are another one, and so is everything that does not come from a form.
	form := core.NewScan{MachineIDs: []string{web1.ID, db.ID}, Care: core.CareCareful, Once: true}
	start := func(p core.Principal, in core.NewScan) string {
		t.Helper()
		x, err := s.Start(bg, p, in)
		no(t, err)
		return x.ID
	}
	first := start(operator, form)
	turned := form
	turned.MachineIDs = []string{db.ID, web1.ID}
	if start(operator, form) != first || start(operator, turned) != first {
		t.Error("the same form has made two scans")
	}
	everything := start(operator, core.NewScan{All: true, Care: core.CareCareful, Once: true})
	if start(operator, core.NewScan{All: true, Care: core.CareCareful, Once: true}) != everything {
		t.Error("the same form for all machines has made two scans")
	}
	level, other, plain := form, form, form
	level.Care, other.MachineIDs, plain.Once = core.CareNormal, []string{web1.ID, web2.ID}, false
	seen := map[string]bool{first: true, everything: true}
	for name, x := range map[string]string{"another person": start(benchUser("nele", core.RoleOperator), form), "another level": start(operator, level), "another machine": start(operator, other), "the API": start(operator, plain)} {
		if seen[x] {
			t.Errorf("%s gets the scan of somebody else", name)
		}
		seen[x] = true
	}
	no(t, s.Cancel(bg, operator, first))
	if start(operator, form) == first {
		t.Error("a scan that was stopped is not started again")
	}
	b.wait(time.Minute)
	if seen[start(operator, core.NewScan{All: true, Care: core.CareCareful, Once: true})] {
		t.Error("a minute later it is the same form")
	}
}

// TestCancelScan: the state is final at once, waiting machines are cancelled,
// and the engine is told.
func TestCancelScan(t *testing.T) {
	b := newBench(t)
	s := core.NewScanService(b.store, b.engine, b.now)
	one, two := b.machineTried("a", benchStart.AddDate(0, 0, -2)), b.machineTried("b", benchStart.AddDate(0, 0, -1))
	scan, err := s.Start(bg, operator, core.NewScan{MachineIDs: []string{one.ID, two.ID}})
	no(t, err)
	b.update(func(tx core.Tx) error { _, _, err := tx.ClaimScanTarget(bg, b.now()); return err })
	b.wait(90 * time.Second)
	b.engine.phases = map[int]core.ScanPhase{0: core.PhaseRead}
	p, err := s.Progress(bg, viewer, scan.ID)
	no(t, err)
	if p.Marks != "rw" || p.Done != 0 || p.Total != 2 || p.Counts.Running != 1 || p.Counts.Waiting != 1 {
		t.Errorf("progress: %+v", p)
	}
	if want := []core.TargetProgress{{ID: one.ID, Name: "a", State: core.TargetRunning, Step: 2, Phase: "Reading packages and settings", Since: 90}}; !reflect.DeepEqual(p.Targets, want) {
		t.Errorf("running: %+v, want %+v", p.Targets, want)
	}
	list, err := s.Targets(bg, viewer, scan.ID, []core.TargetState{core.TargetRunning}, core.Page{})
	if err != nil || len(list.Items) != 1 || list.Items[0].Phase != core.PhaseRead {
		t.Errorf("targets: %+v, %v", list, err)
	}

	no(t, s.Cancel(bg, operator, scan.ID))
	b.audited(operator, core.ActionScanCancel)
	if scan, err = s.Get(bg, viewer, scan.ID); err != nil || scan.State != core.ScanCancelled || !scan.FinishedAt.Equal(b.now()) || scan.EndedBy.Name != "otto" {
		t.Errorf("after the cancel: %+v, %v", scan, err)
	}
	if p, err = s.Progress(bg, viewer, scan.ID); err != nil || p.Marks != "rn" {
		t.Errorf("a machine that waited is not cancelled: %+v, %v", p, err)
	}
	if !slices.Equal(b.engine.cancelled, []string{scan.ID}) {
		t.Errorf("the engine was told %v", b.engine.cancelled)
	}
	b.update(func(tx core.Tx) error {
		if x, ok, err := tx.ClaimScanTarget(bg, b.now()); ok || err != nil {
			t.Errorf("a machine of a cancelled scan starts: %+v, %v", x, err)
		}
		return nil
	})
	wantError(t, s.Cancel(bg, operator, scan.ID), core.CodeConflict, "ended")
	wantError(t, s.Cancel(bg, operator, "../etc/passwd"), core.CodeNotFound)
	wantError(t, s.Cancel(bg, operator, core.NewID()), core.CodeNotFound)
}

// TestScanMark: the worst finding gives the letter, and a machine that was not
// read never has the one for "nothing found".
func TestScanMark(t *testing.T) {
	for state, want := range map[core.TargetState]core.Mark{
		core.TargetQueued: 'w', core.TargetRunning: 'r', core.TargetFailed: 'n', core.TargetCancelled: 'n', core.TargetInterrupted: 'n', core.TargetSkipped: 'n', core.TargetCompleted: 'k',
	} {
		if got := (core.ScanTarget{State: state}).Mark(); got != want {
			t.Errorf("%s: %c, want %c", state, got, want)
		}
	}
	for _, tt := range []struct {
		counts    model.Counts
		byVersion int
		want      core.Mark
	}{
		{model.Counts{Exposed: 1}, 0, 'x'}, {model.Counts{Exposed: 2, VersionUnknown: 1}, 1, 'x'}, {model.Counts{Exposed: 2, Potential: 9}, 2, 'v'},
		{model.Counts{Potential: 1}, 0, 'u'}, {model.Counts{AffectedExposureUnknown: 1}, 0, 'u'}, {model.Counts{AffectedNotExposed: 1}, 0, 'u'}, {model.Counts{VersionUnknown: 1}, 0, 'u'},
		{model.Counts{NotAffected: 5, NotApplicable: 5}, 0, 'k'},
	} {
		if got := (core.ScanTarget{State: core.TargetCompleted, Counts: tt.counts, ByVersion: tt.byVersion}).Mark(); got != tt.want {
			t.Errorf("%+v, %d by version: %c, want %c", tt.counts, tt.byVersion, got, tt.want)
		}
	}
	p := core.NewProgress(core.Scan{ID: "s", State: core.ScanRunning}, "xxvvvukkkknrww", nil, benchStart)
	if want := (core.ProgressCounts{Exposed: 2, ByVersion: 3, Other: 1, None: 4, Running: 1, Waiting: 2}); p.Counts != want || p.Failed != 1 || p.Done != 11 || p.Total != 14 {
		t.Errorf("progress: %+v", p)
	}
}

// TestProgressMatchesTheDesign: app.js of the design reads these names.
func TestProgressMatchesTheDesign(t *testing.T) {
	data, err := json.Marshal(core.NewProgress(core.Scan{ID: "s1", State: core.ScanRunning}, "rw", []core.ScanTarget{{Machine: core.MachineRef{ID: "m", Name: "n"}, State: core.TargetRunning, StartedAt: benchStart}}, benchStart))
	no(t, err)
	var got map[string]any
	no(t, json.Unmarshal(data, &got))
	keys := func(m any) []string { return slices.Sorted(mapKeys(m.(map[string]any))) }
	if want := []string{"counts", "done", "failed", "id", "marks", "state", "targets", "total"}; !slices.Equal(keys(got), want) {
		t.Errorf("the answer has %v", keys(got))
	}
	if want := []string{"byversion", "exposed", "none", "other", "running", "waiting"}; !slices.Equal(keys(got["counts"]), want) {
		t.Errorf("the counts have %v", keys(got["counts"]))
	}
	if want := []string{"id", "name", "phase", "since", "state", "step"}; !slices.Equal(keys(got["targets"].([]any)[0]), want) {
		t.Errorf("a machine has %v", keys(got["targets"].([]any)[0]))
	}
}

func mapKeys(m map[string]any) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// TestQueryTimeout: a list that takes too long is stopped with a message for
// people, and a client that went away is not blamed on the list.
func TestQueryTimeout(t *testing.T) {
	defer core.SetQueryTimeout(20 * time.Millisecond)()
	s := core.NewScanService(slowStore{}, &benchEngine{}, nil)
	_, err := s.List(bg, viewer, core.ScanFilter{}, core.Page{})
	wantError(t, err, core.CodeUnavailable, "longer than 10 seconds")
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err = s.List(ctx, viewer, core.ScanFilter{}, core.Page{}); !errors.Is(err, context.Canceled) {
		t.Errorf("a client that is gone gives %v", err)
	}
	ctx, cancel = context.WithTimeout(bg, time.Millisecond)
	defer cancel()
	if _, err = s.List(ctx, viewer, core.ScanFilter{}, core.Page{}); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, core.ErrUnavailable) {
		t.Errorf("a caller with a shorter time of its own gets %v", err)
	}
}

type slowStore struct{ core.Store }

func (slowStore) View(ctx context.Context, _ func(core.Reader) error) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestFindingDetailAndFixes(t *testing.T) {
	b := newBench(t)
	s := core.NewFindingService(b.store, b.engine, b.content, b.now)
	x := core.NewExceptionService(b.store, b.notices, b.now)
	m := b.machine("web-01")
	fs := b.scanned(m, "d1", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictExposed, model.LevelLow))
	b.content.dets = map[string]*model.Detection{"CVE-1": {ID: "CVE-1", Title: "active"}}

	d, err := s.Get(bg, viewer, fs["CVE-1"].ID)
	no(t, err)
	if d.Finding.Machine != m.Ref() || d.Result.Package != "openssh-server" || d.Detection.Title != "active" || d.Exception != nil {
		t.Errorf("detail: %+v", d)
	}
	if len(d.Chain.Links) != 3 || d.Chain.Links[0].Kind != core.LinkVersion || d.Chain.Links[1].Kind != core.LinkCondition || d.Chain.Links[2].Outcome != core.ChainNone {
		t.Errorf("the chain of checks: %+v", d.Chain)
	}
	if d, err = s.Get(bg, viewer, fs["CVE-2"].ID); err != nil || d.Detection != nil {
		t.Errorf("a detection that left the content: %+v, %v", d.Detection, err)
	}
	made, _, err := x.Create(bg, operator, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: core.FindingSelection{IDs: []string{fs["CVE-1"].ID}}, Reason: "Behind a wall", ExpiresAt: b.now().Add(48 * time.Hour)})
	no(t, err)
	if d, err = s.Get(bg, viewer, fs["CVE-1"].ID); err != nil || d.Exception == nil || d.Exception.ID != made[0].ID || d.Finding.Status != core.FindingAccepted {
		t.Errorf("with an exception: %+v, %v", d, err)
	}
	h, err := s.History(bg, viewer, fs["CVE-1"].ID, core.Page{})
	if err != nil || len(h.Items) != 2 {
		t.Errorf("history: %+v, %v", h, err)
	}

	fixes, err := s.Fixes(bg, viewer, core.FindingFilter{}, core.Page{})
	no(t, err)
	if len(fixes.Items) != 1 || fixes.Items[0].Findings != 1 {
		t.Errorf("the page of fixes counts findings that are not open: %+v", fixes.Items)
	}
	fix, err := s.Fix(bg, viewer, fixes.Items[0].Key)
	if err != nil || fix.Package != "openssh" || fix.FixedVersion != "1.5" {
		t.Errorf("fix: %+v, %v", fix, err)
	}
	b.scanned(m, "d1")
	_, err = s.Fix(bg, viewer, fix.Key)
	wantError(t, err, core.CodeNotFound, "waits")
	_, err = s.Fix(bg, viewer, "%%")
	wantError(t, err, core.CodeNotFound)
	_, err = s.Get(bg, viewer, "1")
	wantError(t, err, core.CodeNotFound)
	_, err = s.History(bg, viewer, core.NewID(), core.Page{})
	wantError(t, err, core.CodeNotFound)
}

// TestChangeInParts: a large change is done in parts, has one entry in the
// audit log, follows the selection as it was at the start, and says how far it
// came when a part fails.
func TestChangeInParts(t *testing.T) {
	defer core.SetChangePart(3)()
	b := newBench(t)
	s := core.NewFindingService(b.store, b.engine, nil, b.now)
	var list []*model.Finding
	for i := range 10 {
		list = append(list, benchFinding(fmt.Sprintf("CVE-%02d", i), model.VerdictExposed, model.LevelHigh))
	}
	b.scanned(b.machine("web-01"), "d1", list...)
	owner := func(name string) *string { return &name }
	all := core.FindingSelection{Filter: &core.FindingFilter{NoOwner: true}}

	p, err := s.Preview(bg, operator, all)
	if err != nil || p.Findings != 10 || p.Open != 10 || p.Machines != 1 || p.Detections != 10 {
		t.Errorf("preview: %+v, %v", p, err)
	}
	entries := len(b.audit())
	// The change takes the findings out of its own filter: no part may skip any.
	n, err := s.Change(bg, operator, all, core.WorkChange{Owner: owner(" platform ")})
	if err != nil || n != 10 {
		t.Fatalf("%d findings were changed, %v", n, err)
	}
	if got := len(b.audit()) - entries; got != 1 {
		t.Errorf("%d entries in the audit log, want 1", got)
	}
	if e := b.audited(operator, core.ActionFindingChange); e.Details["findings"] != "10" || e.Details["owner"] != "platform" || e.Details["filter"] != "owner=" {
		t.Errorf("the entry is %+v", e)
	}
	left, err := s.Total(bg, viewer, core.FindingFilter{NoOwner: true})
	if err != nil || left.N != 0 {
		t.Errorf("%d findings have no owner still, %v", left.N, err)
	}

	f := failingStore{Store: b.store, after: 2}
	n, err = core.NewFindingService(&f, b.engine, nil, b.now).Change(bg, operator, core.FindingSelection{Filter: &core.FindingFilter{}}, core.WorkChange{Owner: owner("web")})
	wantError(t, err, core.CodeUnavailable, "6 of 10", "again for the rest", "disk")
	if n != 6 {
		t.Errorf("%d findings were changed before the disk was full, want 6", n)
	}
	n, err = s.Change(bg, operator, core.FindingSelection{Filter: &core.FindingFilter{}}, core.WorkChange{Owner: owner("web")})
	if err != nil || n != 4 {
		t.Errorf("doing it again changed %d findings, want 4, %v", n, err)
	}

	secret := "the password of the old server is hunter2"
	id := ask(b, func(r core.Reader) ([]string, error) {
		return r.SelectedFindings(bg, core.FindingSelection{Filter: &core.FindingFilter{}})
	})[0]
	_, err = s.Change(bg, operator, core.FindingSelection{IDs: []string{id}}, core.WorkChange{Note: &secret})
	no(t, err)
	if e := b.audited(operator, core.ActionFindingChange); e.Object.ID != id || strings.Contains(fmt.Sprint(e.Details), "hunter2") {
		t.Errorf("the entry of a note: %+v", e)
	}
	_, err = s.Change(bg, operator, core.FindingSelection{}, core.WorkChange{})
	wantError(t, err, core.CodeInvalid)
	b.scanned(ask(b, func(r core.Reader) (core.Machine, error) { return r.MachineByTarget(bg, "ssh://provaset@web-01:22") }), "d1")
	_, err = s.Change(bg, operator, core.FindingSelection{Filter: &core.FindingFilter{}}, core.WorkChange{Owner: owner("x")})
	wantError(t, err, core.CodeConflict, "open")
}

// failingStore has a full disk after some updates.
type failingStore struct {
	core.Store
	after int
}

func (f *failingStore) Update(ctx context.Context, g func(core.Tx) error) error {
	if f.after--; f.after < 0 {
		return &core.Error{Code: core.CodeUnavailable, Message: "The disk of the console is full."}
	}
	return f.Store.Update(ctx, g)
}

func TestCheckAgain(t *testing.T) {
	b := newBench(t)
	s := core.NewFindingService(b.store, b.engine, nil, b.now)
	web, db := b.machine("web-01"), b.machine("db-01")
	fs := b.scanned(web, "d1", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictExposed, model.LevelHigh))
	b.scanned(db, "d1", benchFinding("CVE-3", model.VerdictExposed, model.LevelHigh))
	scan, err := s.CheckAgain(bg, operator, core.FindingSelection{IDs: []string{fs["CVE-1"].ID, fs["CVE-2"].ID}})
	if err != nil || scan.Machines != 1 || scan.Trigger != core.TriggerManual || scan.State != core.ScanQueued || b.engine.woken != 1 {
		t.Errorf("%+v, %v, woken %d", scan, err, b.engine.woken)
	}
	if scan, err = s.CheckAgain(bg, operator, core.FindingSelection{Filter: &core.FindingFilter{}}); err != nil || scan.Machines != 2 {
		t.Errorf("%+v, %v", scan, err)
	}
	b.update(func(tx core.Tx) error {
		m, err := tx.Machine(bg, web.ID)
		m.Enabled = false
		return errors.Join(err, tx.UpdateMachine(bg, m, operator.Actor(), b.now()))
	})
	_, err = s.CheckAgain(bg, operator, core.FindingSelection{IDs: []string{fs["CVE-1"].ID}})
	wantError(t, err, core.CodeConflict, "paused or deleted")
}

func TestExport(t *testing.T) {
	b := newBench(t)
	s := core.NewFindingService(b.store, b.engine, nil, b.now)
	evil := benchFinding("CVE-1", model.VerdictExposed, model.LevelCritical)
	evil.Title, evil.Package = "=HYPERLINK(\"https://example.com\")", "two\nlines \u202e"
	list := []*model.Finding{evil}
	for i := range 249 { // more than one page of the store
		list = append(list, benchFinding(fmt.Sprintf("CVE-2-%03d", i), model.VerdictExposed, model.LevelLow))
	}
	b.feed = map[string]bool{"CVE-2-007": true}
	b.scanned(b.machine("+web"), "d1", list...)

	export := func(f core.FindingFilter, opts core.ExportOptions) ([]byte, int, error) {
		var out bytes.Buffer
		announced := -1
		opts.Begin = func(n int) {
			if announced = n; out.Len() > 0 {
				t.Error("the number comes after the first byte")
			}
		}
		n, err := s.Export(bg, viewer, f, opts, &out)
		if err == nil && announced != n {
			t.Errorf("%d rows were announced and %d written", announced, n)
		}
		return out.Bytes(), n, err
	}
	data, n, err := export(core.FindingFilter{}, core.ExportOptions{Format: core.ExportCSV})
	no(t, err)
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil || n != 250 || len(rows) != 251 || !slices.Equal(rows[0], core.ExportColumns()) {
		t.Fatalf("%d rows, %d lines, %v", n, len(rows), err)
	}
	if lines := bytes.Count(data, []byte("\r\n")); lines != 251 {
		t.Errorf("%d lines, so a finding is not on one line", lines)
	}
	cell := func(row []string, name string) string { return row[slices.Index(core.ExportColumns(), name)] }
	if got := cell(rows[1], "title"); got != "'"+evil.Title {
		t.Errorf("a formula in a title: %q", got)
	}
	if got := cell(rows[1], "machine"); got != "'+web" {
		t.Errorf("a formula in a name: %q", got)
	}
	if got := cell(rows[1], "package"); got != "two lines [U+202E]" {
		t.Errorf("a name with a line break: %q", got)
	}
	if got := cell(rows[1], "first_seen_at"); got != "2026-12-25T10:00:00Z" || cell(rows[1], "closed_at") != "" {
		t.Errorf("times: %q and %q", got, cell(rows[1], "closed_at"))
	}
	byVersion := 0
	for _, row := range rows[1:] {
		if cell(row, "verdict") == string(core.ExposedByVersion) {
			byVersion++
			if cell(row, "detection_id") != "CVE-2-007" || cell(row, "origin") != "feed" {
				t.Errorf("exposed by version: %q", row)
			}
		}
	}
	if byVersion != 1 {
		t.Errorf("%d findings are exposed by version, want 1", byVersion)
	}
	if e := b.audited(viewer, core.ActionFindingExport); e.Details["rows"] != "250" || e.Details["format"] != "csv" {
		t.Errorf("the entry is %+v", e)
	}

	columns := []string{"machine", "detection_id", "known_exploited"}
	yes := core.FindingFilter{Priorities: []model.Level{model.LevelCritical}}
	if data, n, err = export(yes, core.ExportOptions{Format: core.ExportJSON, Columns: columns}); err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
	var doc struct {
		About    struct{ Rows int }
		Findings []map[string]any
	}
	no(t, json.Unmarshal(data, &doc))
	if want := (map[string]any{"machine": "+web", "detection_id": "CVE-1", "known_exploited": false}); doc.About.Rows != 1 || len(doc.Findings) != 1 || !reflect.DeepEqual(doc.Findings[0], want) {
		t.Errorf("JSON: %+v", doc)
	}
	if data, n, err = export(core.FindingFilter{Query: "nothing has this"}, core.ExportOptions{Format: core.ExportJSON}); err != nil || n != 0 || json.Unmarshal(data, &doc) != nil {
		t.Errorf("an empty export: %s, %v", data, err)
	}
	if data, n, err = export(core.FindingFilter{}, core.ExportOptions{Format: core.ExportXLSX, Columns: columns}); err != nil || n != 250 {
		t.Fatalf("%d, %v", n, err)
	}
	if sheet := unzip(t, data)["xl/worksheets/sheet2.xml"]; strings.Count(sheet, "<row>") != 251 || !strings.Contains(sheet, ">+web<") {
		t.Errorf("the sheet: %.300s", sheet)
	}
	_, _, err = export(core.FindingFilter{}, core.ExportOptions{Format: "pdf"})
	wantError(t, err, core.CodeInvalid, "csv, xlsx or json")
	_, _, err = export(core.FindingFilter{}, core.ExportOptions{Format: core.ExportCSV, Columns: []string{"note", "password"}})
	wantError(t, err, core.CodeInvalid, "password")

	// Two clients that read nothing do not take the database away.
	block, done := make(chan struct{}), make(chan error, 2)
	started := make(chan struct{}, 2)
	for range 2 {
		go func() {
			_, err := s.Export(bg, viewer, yes, core.ExportOptions{Format: core.ExportCSV, Begin: func(int) { started <- struct{}{}; <-block }}, io.Discard)
			done <- err
		}()
	}
	<-started
	<-started
	_, _, err = export(yes, core.ExportOptions{Format: core.ExportCSV})
	wantError(t, err, core.CodeTooMany)
	close(block)
	no(t, errors.Join(<-done, <-done))
}

func unzip(t *testing.T, data []byte) map[string]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	no(t, err)
	out := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		no(t, err)
		text, err := io.ReadAll(r)
		no(t, err)
		out[f.Name] = string(text)
	}
	return out
}

// TestInertCell has the signs that CONSOLE.md section 9 names, and their
// relatives.
func TestInertCell(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "plain": "plain", "a=b": "a=b", "1:9.2p1-2": "1:9.2p1-2",
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@SUM(1)": "'@SUM(1)", "\t=1": "' =1", "\r=1": "' =1", "\n=1": "' =1", "\ttext": "' text",
		" =1": "' =1", "\uff1d1": "'\uff1d1", "\x00=1": "[U+0000]=1",
	} {
		if got := core.InertCell(in); got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
}

// TestWorkbook: a table that is longer than a sheet goes on in the next one,
// and nothing is lost without a word.
func TestWorkbook(t *testing.T) {
	defer core.SetSheetRows(4)()
	var out bytes.Buffer
	b := core.NewWorkbook(&out)
	s, err := b.Sheet("List <1>", []string{"n", "text"})
	no(t, err)
	if _, err := b.Sheet("other", nil); err == nil {
		t.Error("a second sheet starts inside of the first")
	}
	for i := range 7 {
		no(t, s.Row(i, "a & b \x01"))
	}
	if s.Row(1) == nil || s.Row(1.5, "") == nil {
		t.Error("a row that does not fit is written")
	}
	if b.Close() == nil {
		t.Error("the workbook ends with an open sheet")
	}
	no(t, errors.Join(s.Close(), b.Close()))
	parts := unzip(t, out.Bytes())
	total := 0
	for i := range 3 {
		sheet := parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)]
		rows := strings.Count(sheet, "<row>")
		if rows > 4 || !strings.HasSuffix(sheet, fmt.Sprintf(`</sheetData><autoFilter ref="A1:B%d"/></worksheet>`, rows)) || !strings.Contains(sheet, "a &amp; b [U+0001]") {
			t.Errorf("sheet %d: %s", i+1, sheet)
		}
		total += rows - 1
	}
	if total != 7 || !strings.Contains(parts["xl/workbook.xml"], `name="List &lt;1&gt; 3"`) {
		t.Errorf("%d rows of 7, %s", total, parts["xl/workbook.xml"])
	}
}
