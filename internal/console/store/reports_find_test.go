package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// TestFindReports goes through every field of the filter, the runs with one
// report for each owner and the messages about reports.
func TestFindReports(t *testing.T) {
	s, _ := newStore(t)
	bob := core.Actor{Kind: core.KindUser, ID: "bob-id", Name: "bob"}
	web := core.Machine{ID: "m1", Kind: core.AccessSSH, Name: "web-01", Target: "ssh://web-01", Enabled: true, Internet: core.ReachNo, Importance: core.ImportanceNormal, CreatedAt: now}
	plan := core.ReportPlan{ID: "p1", Name: "Weekly", Definition: core.ReportDefinition{Type: core.ReportRemediation, Title: "Fixes"}, Destinations: []string{}, Enabled: true, CreatedBy: anna, CreatedAt: now}
	perOwner := core.ReportDefinition{Type: core.ReportRemediation, Title: "Fixes", PerOwner: true}
	add := func(id string, hours int, by core.Actor, def core.ReportDefinition, owner, plan string) core.Report {
		return core.Report{ID: id, Definition: def, Owner: owner, PlanID: plan, RequestedBy: by, Trigger: core.TriggerManual, State: core.ReportQueued, CreatedAt: now.Add(time.Duration(hours) * time.Hour), ExpiresAt: now.AddDate(1, 0, 0)}
	}
	all := []core.Report{
		add("a", 5, anna, core.ReportDefinition{Type: core.ReportExecutive, Title: "For the board, 100%"}, "", ""),
		add("b", 4, bob, core.ReportDefinition{Type: core.ReportTechnical, Title: "Web machines", Scope: core.Scope{Tags: []string{"web"}}}, "", ""),
		add("c3", 3, anna, perOwner, "Data", "p1"), add("c2", 3, anna, perOwner, "Web", "p1"), add("c1", 3, anna, perOwner, "", "p1"),
		add("d", 2, bob, core.ReportDefinition{Type: core.ReportTechnical, Title: "One of them", Scope: core.Scope{Machines: []string{"m1"}}}, "", ""),
		add("e", 1, bob, core.ReportDefinition{Type: core.ReportRemediation, Title: "For Data", Scope: core.Scope{Owners: []string{"Data"}}}, "", ""),
	}
	update(t, s, func(tx core.Tx) error {
		err := errors.Join(tx.InsertMachine(ctx, web), tx.SaveReportPlan(ctx, plan))
		for _, r := range all {
			err = errors.Join(err, tx.InsertReport(ctx, r))
		}
		return err
	})
	yes, no := true, false
	for name, x := range map[string]struct {
		f    core.ReportFilter
		want []string
	}{
		"everything":         {core.ReportFilter{}, []string{"a", "b", "c3", "c2", "c1", "d", "e"}},
		"one of each run":    {core.ReportFilter{OnePerRun: true}, []string{"a", "b", "c3", "d", "e"}},
		"a run":              {core.ReportFilter{Run: now.Add(3 * time.Hour)}, []string{"c3", "c2", "c1"}},
		"no run at a moment": {core.ReportFilter{Run: now.Add(4 * time.Hour)}, nil},
		"a type":             {core.ReportFilter{Type: core.ReportTechnical}, []string{"b", "d"}},
		"all machines":       {core.ReportFilter{Covers: core.CoversAll}, []string{"a"}},
		"an owner":           {core.ReportFilter{Covers: core.CoversOwner}, []string{"c3", "c2", "c1", "e"}},
		"a tag":              {core.ReportFilter{Covers: core.CoversTag}, []string{"b"}},
		"a machine":          {core.ReportFilter{Covers: core.CoversMachine}, []string{"d"}},
		"a plan":             {core.ReportFilter{PlanID: "p1", OnePerRun: true}, []string{"c3"}},
		"planned":            {core.ReportFilter{Planned: &yes}, []string{"c3", "c2", "c1"}},
		"not planned":        {core.ReportFilter{Planned: &no}, []string{"a", "b", "d", "e"}},
		"a person":           {core.ReportFilter{By: "bob"}, []string{"b", "d", "e"}},
		"since":              {core.ReportFilter{Since: now.Add(4 * time.Hour)}, []string{"a", "b"}},
		"a title":            {core.ReportFilter{Query: "100%"}, []string{"a"}},
		"a wildcard":         {core.ReportFilter{Query: "w_b"}, nil},
		"a machine by name":  {core.ReportFilter{Query: "web-0"}, []string{"d"}},
		"an owner by name":   {core.ReportFilter{Query: "data", OnePerRun: true}, []string{"c3", "e"}},
		"two fields":         {core.ReportFilter{Query: "web", By: "bob"}, []string{"b", "d"}},
	} {
		var got []string
		for _, r := range pages(t, s, 2, func(r core.Reader, p core.Page) (core.List[core.Report], error) { return r.FindReports(ctx, x.f, p) }) {
			got = append(got, r.ID)
		}
		n := get(t, s, func(r core.Reader) (int, error) { return r.CountReports(ctx, x.f) })
		if !slices.Equal(got, x.want) || n != len(x.want) {
			t.Errorf("%s: %v, counted %d, want %v", name, got, n, x.want)
		}
	}
	wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.CountReports(ctx, core.ReportFilter{Covers: "x"}); return err }), core.CodeInvalid)

	// The outline is stored with the data, and a report without one has none.
	outline := &core.ReportOutline{Answer: "16 updates close 39 of 50 open findings.", Machines: 41, Sections: []core.ReportPart{{Name: "about", Title: "About this report"}}}
	update(t, s, func(tx core.Tx) error {
		_, _, err := tx.ClaimReport(ctx) // the oldest: e
		return errors.Join(err, tx.FinishReport(ctx, "e", core.ReportData{Document: []byte("{}"), Outline: outline, AsOf: now}, now))
	})
	same(t, "outline", get(t, s, func(r core.Reader) (core.Report, error) { return r.Report(ctx, "e") }).Outline, outline)
	if r := get(t, s, func(r core.Reader) (core.Report, error) { return r.Report(ctx, "a") }); r.Outline != nil {
		t.Errorf("a report that is not made has the outline %+v", r.Outline)
	}

	mail := core.Destination{ID: "d1", Name: "Mail", Kind: core.DestinationSMTP, Address: "mail.example.com:587", Recipients: []string{"a@example.com"}, Events: []core.NoticeKind{}, Daily: []core.NoticeKind{}, Enabled: true, CreatedBy: anna, CreatedAt: now}
	send := func(id, report string, kind core.NoticeKind, state core.DeliveryState, problem string, hours int) core.Delivery {
		return core.Delivery{ID: id, DestinationID: "d1", Notice: core.Notice{Kind: kind, At: now, Subject: "The report is ready", ReportID: report, Attach: []core.ReportFormat{core.FormatPDF}}, State: state, Attempts: 2, LastError: problem, CreatedAt: now.Add(time.Duration(hours) * time.Hour)}
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SaveDestination(ctx, mail, nil), tx.InsertDelivery(ctx, send("y1", "c2", core.NoticeReportReady, core.DeliveryFailed, "550 unknown", 3)),
			tx.InsertDelivery(ctx, send("y2", "a", core.NoticeReportReady, core.DeliveryDelivered, "", 5)), tx.InsertDelivery(ctx, send("y3", "gone", core.NoticeReportReady, core.DeliveryDelivered, "", 1)),
			tx.InsertDelivery(ctx, send("y4", "", core.NoticeScanFailed, core.DeliveryFailed, "x", 6)))
	})
	sent := func(f core.SentFilter) (out []string) {
		for _, d := range get(t, s, func(r core.Reader) ([]core.ReportDelivery, error) { return r.ReportDeliveries(ctx, f) }) {
			out = append(out, d.Title+"/"+d.Owner+"/"+d.DestinationName+"/"+d.LastError)
		}
		return out
	}
	for name, x := range map[string]struct {
		f    core.SentFilter
		want []string
	}{
		"all":            {core.SentFilter{}, []string{"For the board, 100%//Mail/", "Fixes/Web/Mail/550 unknown", "The report is ready//Mail/"}},
		"some reports":   {core.SentFilter{ReportIDs: []string{"a", "b"}}, []string{"For the board, 100%//Mail/"}},
		"problems":       {core.SentFilter{Problems: true}, []string{"Fixes/Web/Mail/550 unknown"}},
		"problems since": {core.SentFilter{Problems: true, Since: now.Add(4 * time.Hour)}, nil},
	} {
		if got := sent(x.f); !slices.Equal(got, x.want) {
			t.Errorf("messages, %s: %q, want %q", name, got, x.want)
		}
	}
	if !get(t, s, func(r core.Reader) ([]core.ReportDelivery, error) {
		return r.ReportDeliveries(ctx, core.SentFilter{ReportIDs: []string{"a"}})
	})[0].Attached {
		t.Error("the message does not say that it had a file")
	}

	// One brand is the default.
	brand := func(id string, isDefault bool) core.Brand {
		return core.Brand{ID: id, Name: id, Default: isDefault, CreatedBy: anna, CreatedAt: now}
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.SaveBrand(ctx, brand("one", true), nil), tx.SaveBrand(ctx, brand("two", true), nil), tx.SaveBrand(ctx, brand("three", false), nil))
	})
	for _, b := range get(t, s, func(r core.Reader) (core.List[core.Brand], error) { return r.Brands(ctx, core.Page{}) }).Items {
		if b.Default != (b.ID == "two") {
			t.Errorf("the brand %s: default %v", b.ID, b.Default)
		}
	}
}

// TestAuditByKind: tokens, the console itself and nobody.
func TestAuditByKind(t *testing.T) {
	s, _ := newStore(t)
	entry := func(by core.Actor, action core.Action, name, address string) core.AuditEntry {
		return core.AuditEntry{At: now, By: by, Action: action, Object: core.Object{Kind: "machine", ID: name, Name: name}, Address: address, Outcome: core.OutcomeOK}
	}
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.AddAudit(ctx, entry(anna, core.ActionMachineCreate, "web-01", "10.0.0.1")), tx.AddAudit(ctx, entry(core.Actor{Kind: core.KindToken, ID: "t", Name: "sync"}, "finding.change", "", "10.0.0.2")),
			tx.AddAudit(ctx, entry(core.System("engine").Actor(), "scan.start", "nightly", "")), tx.AddAudit(ctx, entry(core.Actor{}, core.ActionLoginFailed, "", "198.51.100.7")))
	})
	for name, x := range map[string]struct {
		f    core.AuditFilter
		want []core.Action
	}{
		"a token": {core.AuditFilter{Who: core.AuditByToken}, []core.Action{"finding.change"}}, "the console": {core.AuditFilter{Who: core.AuditBySystem}, []core.Action{"scan.start"}},
		"nobody": {core.AuditFilter{Who: core.AuditByNobody}, []core.Action{core.ActionLoginFailed}}, "an area": {core.AuditFilter{Area: core.AuditMachines}, []core.Action{core.ActionMachineCreate}},
		"an object": {core.AuditFilter{Query: "WEB"}, []core.Action{core.ActionMachineCreate}}, "an address": {core.AuditFilter{Address: "10.0.0.2"}, []core.Action{"finding.change"}},
	} {
		var got []core.Action
		for _, e := range get(t, s, func(r core.Reader) (core.List[core.AuditEntry], error) { return r.AuditEntries(ctx, x.f, core.Page{}) }).Items {
			got = append(got, e.Action)
		}
		if n := get(t, s, func(r core.Reader) (int, error) { return r.CountAudit(ctx, x.f) }); !slices.Equal(got, x.want) || n != len(x.want) {
			t.Errorf("%s: %v, counted %d, want %v", name, got, n, x.want)
		}
	}
	for _, f := range []core.AuditFilter{{Who: "x"}, {Area: "x"}} {
		wantCode(t, s.View(ctx, func(r core.Reader) error { _, err := r.CountAudit(ctx, f); return err }), core.CodeInvalid)
	}
}
