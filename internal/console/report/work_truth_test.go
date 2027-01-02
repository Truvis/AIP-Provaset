package report

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/console/report/page"
	"provaset/internal/model"
)

// What a report must not leave out: what waits for its maker, machines without an owner,
// questions, and the other half of something that is fixed in part.

// thing is a row of a report that a test has written.
func thing(title string, l model.Level, a core.Assignee) core.VulnRow {
	r := core.VulnRow{Vulnerability: core.Vulnerability{Key: title, Title: title, Severity: l, Answer: core.AnswerYes, Machines: 1}}
	r.Care.Assignee = a
	return r
}

// TestWaitingIsInEveryHead: a critical flaw that waits for its maker is open too. No head may
// read as if nothing critical were there, whatever else can be fixed.
func TestWaitingIsInEveryHead(t *testing.T) {
	work := func(fix, waits, critical int) *frozen.Work {
		w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, Total: fix, WaitsTotal: waits, WaitsAttacked: 1}
		w.Numbers.ToFix, w.Numbers.Severities.Medium, w.Numbers.Waiting, w.Numbers.WaitingBy.Critical, w.Numbers.WaitingBy.High = fix, fix, waits, critical, waits-critical
		for i := range fix {
			w.Rows = append(w.Rows, thing("Thing "+strconv.Itoa(i), model.LevelMedium, core.Assignee{}))
		}
		return w
	}
	good := regexp.MustCompile(`(?i)not critical|none is critical|nothing to fix[".]|nothing of this is open`)
	for _, typ := range core.ReportKinds() {
		for _, fix := range []int{0, 1, 3} {
			s := allText(t, drawnOf(t, typ, work(fix, 8, 2), func(d *frozen.Document) {
				d.Sections = []string{core.PartTotals}
				d.Period = &frozen.Period{Kind: core.PeriodDays, From: sampleNow.AddDate(0, 0, -30), To: sampleNow}
			}))
			if !strings.Contains(s, "8 packages have no known update, 2 of them critical and 1 used in attacks") || good.MatchString(s) {
				t.Errorf("%s with %d to fix and two critical ones that wait: %s", typ, fix, s)
			}
		}
	}
	head := func(w *frozen.Work) string {
		p := drawnOf(t, core.ReportManagement, w, nil)
		return p.Says + ". " + page.PlainText(p.More)
	}
	w := work(3, 5, 0)
	w.WaitsAttacked = 0
	if s := head(w); !strings.HasPrefix(s, "3 vulnerabilities to fix, none is critical. ") || !strings.Contains(s, "5 packages have no known update.") {
		t.Errorf("nothing critical: %s", s)
	}
	if s := head(work(0, 1, 1)); !strings.HasPrefix(s, "Nothing to fix yet. 1 package has no known update. It is critical and used in attacks.") {
		t.Errorf("one that waits: %s", s)
	}
	// What nobody has rated can be critical.
	for _, c := range []struct {
		critical, notRated, waits int
		want                      string
	}{
		{0, 27, 0, "28 vulnerabilities to fix, 27 are not rated. "},
		{0, 1, 0, "28 vulnerabilities to fix, 1 is not rated. "},
		{2, 20, 0, "2 critical vulnerabilities to fix, 20 are not rated. "},
		{0, 0, 3, "28 vulnerabilities to fix. "},
		{0, 0, 0, "28 vulnerabilities to fix, none is critical. "},
	} {
		w := work(28, c.waits, 0)
		w.Numbers.Severities = core.SeverityCounts{Critical: c.critical, NotRated: c.notRated, High: 28 - c.critical - c.notRated}
		w.Numbers.WaitingBy = core.SeverityCounts{NotRated: c.waits}
		if s := head(w); !strings.HasPrefix(s, c.want) {
			t.Errorf("%+v: %s", c, s)
		}
	}
	w = work(1, 0, 0)
	w.Numbers.Severities = core.SeverityCounts{NotRated: 1}
	if s := head(w); !strings.HasPrefix(s, "1 vulnerability to fix, and it is not rated. ") {
		t.Errorf("one that nobody has rated: %s", s)
	}
	// An answer that only a check gives which nobody has read says so beside its number.
	w = work(9, 0, 0)
	w.ByAnswer, w.ByAnswerUnread = core.AnswerCounts{Yes: 7, NotChecked: 2}, core.AnswerCounts{Yes: 7, NotChecked: 1}
	if s := allText(t, drawnOf(t, core.ReportManagement, w, func(d *frozen.Document) { d.Sections = []string{core.PartApplies} })); !strings.Contains(s, "Everything that the flaw takes is there. Not reviewed") || !strings.Contains(s, "only the version is known. 1 not reviewed") {
		t.Errorf("whose answers they are: %s", s)
	}
	// Five zeros would stand below it.
	if s := allText(t, drawnOf(t, core.ReportManagement, work(0, 8, 2), func(d *frozen.Document) { d.Sections = []string{core.PartTotals} })); !strings.Contains(s, `"N":2,"Name":"Critical"`) || !strings.Contains(s, `"Name":"Waiting for the maker"`) {
		t.Errorf("the numbers of what waits: %s", s)
	}
	w = work(0, 0, 0)
	if s := head(w); !strings.HasPrefix(s, "Nothing to fix. ") || strings.Contains(s, "wait") {
		t.Errorf("nothing at all: %s", s)
	}
}

// TestWaitingInTheReport: the list of what waits is offered in every kind that lists things,
// whole in the files, and the message about a report names it.
func TestWaitingInTheReport(t *testing.T) {
	for _, typ := range []core.ReportType{core.ReportManagement, core.ReportWork, core.ReportMachine, core.ReportLists} {
		if !slices.ContainsFunc(core.ReportSections(typ), func(s core.ReportSection) bool { return s.Name == core.PartWaiting }) {
			t.Errorf("%s does not offer what waits for its maker", typ)
		}
	}
	if !slices.Contains(core.ReportUsual(core.ReportLists), core.PartWaiting) {
		t.Error("all data leaves out what waits for its maker")
	}
	b := newBench(t, estate{machines: 30, days: 60, feed: 14})
	all := b.document(t, b.make(t, whole(core.ReportLists, b))).Work
	if all.WaitsTotal <= mostFirst {
		t.Fatalf("only %d wait in the sample", all.WaitsTotal)
	}
	w := b.document(t, b.make(t, whole(core.ReportManagement, b))).Work
	if len(w.Waits) != all.WaitsTotal || len(w.Rows) != mostFirst {
		t.Errorf("the management summary has %d of %d that wait, and %d first rows", len(w.Waits), all.WaitsTotal, len(w.Rows))
	}
	w = b.document(t, b.make(t, core.ReportDefinition{Type: core.ReportManagement, Sections: []string{core.PartFirst}})).Work
	if len(w.Waits) != 0 || w.WaitsTotal != all.WaitsTotal {
		t.Errorf("without the part: %d rows, %d in all", len(w.Waits), w.WaitsTotal)
	}
	doc := &frozen.Document{Type: core.ReportManagement, AsOf: sampleNow, Work: &frozen.Work{Scanned: 1}}
	doc.Work.Numbers.ToFix, doc.Work.Numbers.Waiting, doc.Work.Numbers.WaitingBy.Critical = 1, 8, 8
	if s := strings.Join(readyNotice(core.Report{ID: core.NewID()}, doc, core.ReportPlan{}).Lines, "; "); !strings.Contains(s, "8 wait for the maker, 8 of them critical") {
		t.Errorf("the message: %s", s)
	}
	doc.Work.Scanned, doc.Work.Numbers = 0, core.VulnNumbers{}
	if s := strings.Join(readyNotice(core.Report{ID: core.NewID()}, doc, core.ReportPlan{}).Lines, "; "); strings.Contains(s, "0 to fix") {
		t.Errorf("the message about machines that nobody has read: %s", s)
	}
}

// TestProofCountsApart: what is fixed on a part of its machines is no fixed vulnerability. The
// first number is that of the filter "Fixed" on the page.
func TestProofCountsApart(t *testing.T) {
	at := sampleNow.AddDate(0, 0, -3)
	done := func(version string) []core.VulnDone {
		return []core.VulnDone{{Machine: core.MachineRef{Name: "web-01"}, At: at, Version: version, Resolution: core.ResolvedFixedVersion}}
	}
	head := func(toFix int, list ...core.VulnProof) string {
		w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, Fixed: list, FirstScan: core.DayOf(sampleNow.AddDate(0, -6, 0))}
		w.Numbers.ToFix, w.Numbers.Severities.Low = toFix, toFix
		p := drawnOf(t, core.ReportProof, w, func(d *frozen.Document) {
			d.Period = &frozen.Period{Kind: core.PeriodDays, From: sampleNow.AddDate(0, 0, -30), To: sampleNow}
		})
		return p.Says + ". " + page.PlainText(p.More)
	}
	gone := done("")
	gone[0].Resolution = core.ResolvedPackageGone
	for _, x := range []struct {
		name string
		got  string
		want []string
		not  []string
	}{
		{"all of it", head(0, core.VulnProof{Title: "A", On: done("2")}, core.VulnProof{Title: "B", On: done("3")}), []string{"2 vulnerabilities were fixed. ", "A scan read each repaired version."}, []string{"part", "still"}},
		{"a part", head(16, core.VulnProof{Title: "A", On: done("2")}, core.VulnProof{Title: "B", On: done("3"), Left: 2}, core.VulnProof{Title: "C", On: done("3"), Left: 1}),
			[]string{"1 vulnerability was fixed everywhere, 2 on a part of their machines. ", "16 are still to fix, these 2 among them."}, []string{"3 vulnerabilities"}},
		{"a part alone", head(1, core.VulnProof{Title: "B", On: done("3"), Left: 2}), []string{"1 vulnerability was fixed on a part of its machines. ", "1 is still to fix, this one among them."}, []string{"were fixed"}},
		{"the rest is accepted", head(4, core.VulnProof{Title: "B", On: done("3"), Decided: 1}, core.VulnProof{Title: "A", On: done("3")}), []string{"1 vulnerability was fixed everywhere, 1 on a part of its machines. ", "4 are still to fix."}, []string{"among them"}},
		{"a package that is gone", head(0, core.VulnProof{Title: "A", On: done("2")}, core.VulnProof{Title: "B", On: gone}), []string{"2 vulnerabilities were fixed. ", "A scan checked each of them."}, []string{"repaired version"}},
	} {
		for _, want := range x.want {
			if !strings.Contains(x.got, want) {
				t.Errorf("%s: %q is not in %q", x.name, want, x.got)
			}
		}
		for _, not := range x.not {
			if strings.Contains(x.got, not) {
				t.Errorf("%s: %q is in %q", x.name, not, x.got)
			}
		}
	}
	// With the real store, and the number of the page.
	b := newBench(t, estate{machines: 30, days: 80, feed: 3})
	def := whole(core.ReportProof, b)
	def.Period = core.ReportPeriod{Kind: core.PeriodDays, Days: core.VulnFixedDays}
	w := b.document(t, b.make(t, def)).Work
	whole, part := 0, 0
	for _, x := range w.Fixed {
		if x.Everywhere() {
			whole++
		} else {
			part++
		}
	}
	things := core.NewVulnService(b.store, nil, contentOfReport{}, nil, nil, nil, func() time.Time { return b.clock })
	list, err := things.List(ctx, operator, core.VulnFilter{Statuses: []core.VulnStatus{core.VulnFixed}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if whole != list.Total || whole == 0 || part == 0 {
		t.Errorf("the proof has %d that are fixed everywhere and %d in part, the page %d", whole, part, list.Total)
	}
}

// TestEveryMachineInOneReport: one report for each owner leaves no machine out, and the preview
// is one of those that will be made.
func TestEveryMachineInOneReport(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 4})
	def := core.ReportDefinition{Type: core.ReportWork, Title: "Fixes", Sections: core.ReportUsual(core.ReportWork), PerOwner: true, Formats: []core.ReportFormat{core.FormatText}}
	made, err := b.svc.Create(ctx, operator, def)
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	in, tasks, free := map[string]int{}, map[string]bool{}, 0
	for _, r := range made {
		d := b.document2(t, b.report(t, r.ID))
		for _, m := range d.MachineList {
			in[m.ID]++
			if !strings.EqualFold(m.Owner, r.Owner) {
				t.Errorf("%s of %q is in the report of %q", m.Name, m.Owner, r.Owner)
			}
		}
		for _, x := range d.Work.Rows {
			tasks[x.Key] = true
		}
		if r.Owner == "" {
			free++
			if len(d.MachineList) == 0 || r.OwnerLabel() != "no owner" || !strings.Contains(string(b.download(t, b.report(t, r.ID), core.FormatText)), "Fixes, no owner") {
				t.Errorf("the report about machines without an owner: %d machines", len(d.MachineList))
			}
		}
	}
	all := b.document(t, b.make(t, whole(core.ReportLists, b)))
	for _, m := range all.MachineList {
		if in[m.ID] != 1 {
			t.Errorf("%s of %q is in %d reports", m.Name, m.Owner, in[m.ID])
		}
	}
	for _, x := range all.Work.Rows {
		if !tasks[x.Key] {
			t.Errorf("%s is in no report", x.Title)
		}
	}
	if free != 1 {
		t.Errorf("%d reports about the machines without an owner", free)
	}
	shown, err := b.svc.Show(ctx, operator, def, core.FormatText)
	if err != nil || shown.Of != len(made) || shown.Owner != made[0].Owner || !strings.Contains(shown.Text, "Fixes, "+made[0].Owner) {
		t.Errorf("the preview is the one of %q, %d of %d, %v:\n%.200s", shown.Owner, shown.Of, len(made), err, shown.Text)
	}
	if first := string(b.download(t, b.report(t, made[0].ID), core.FormatText)); !strings.Contains(first, shown.Says) {
		t.Errorf("the preview says %q, and the report does not", shown.Says)
	}
	// The same for the types that count findings.
	old, err := b.svc.Create(ctx, operator, core.ReportDefinition{Type: core.ReportChanges, Title: "Changes", PerOwner: true, Period: core.DefaultPeriod(core.ReportChanges), Formats: []core.ReportFormat{core.FormatHTML}})
	if err != nil || old[len(old)-1].Owner != "" {
		t.Fatalf("the last of %d reports is about %q, %v", len(old), old[len(old)-1].Owner, err)
	}
	b.svc.step(ctx)
	if r := b.report(t, old[len(old)-1].ID); r.State != core.ReportReady || r.Outline.Machines == 0 {
		t.Errorf("%s with %+v: %s", r.State, r.Outline, r.Error)
	}
	for _, m := range b.document2(t, b.report(t, old[len(old)-1].ID)).MachineList {
		if m.Owner != "" {
			t.Errorf("%s of %s is in the report about what nobody owns", m.Name, m.Owner)
		}
	}
	// "No owner" can be chosen alone too.
	def.PerOwner, def.Scope.Owners = false, []string{""}
	d := b.document2(t, b.make(t, def))
	if len(d.MachineList) == 0 || slices.ContainsFunc(d.MachineList, func(m frozen.Machine) bool { return m.Owner != "" }) {
		t.Errorf("machines without an owner: %d", len(d.MachineList))
	}
}

// TestQuestionsOfAReport: a report has every question about its own things and no other one.
func TestQuestionsOfAReport(t *testing.T) {
	b := newBench(t, estate{machines: 60, days: 60, feed: 14})
	lists := whole(core.ReportLists, b)
	all := b.document(t, b.make(t, lists)).Work
	lists.Scope.Owners = []string{"Web"}
	own := b.document(t, b.make(t, lists)).Work
	mine := map[string]bool{}
	for _, r := range append(slices.Clone(own.Rows), own.Waits...) {
		mine[r.Key] = true
	}
	i := slices.IndexFunc(all.Rows, func(r core.VulnRow) bool { return !mine[r.Key] })
	if i < 0 || len(own.Rows) < 8 || len(own.Waits) == 0 {
		t.Fatalf("the sample is too small: %d, %d and %d", i, len(own.Rows), len(own.Waits))
	}
	for text, key := range map[string]string{"THIRD": own.Rows[2].Key, "EIGHTH": own.Rows[7].Key, "WAITS": own.Waits[0].Key, "OTHER": all.Rows[i].Key} {
		b.do(t, func(tx core.Tx) error {
			return tx.InsertRequest(ctx, core.Request{ID: core.NewID(), Kind: core.RequestAccept, FixKey: key, About: "x", Text: text, By: hale, At: b.clock.Add(-time.Hour)})
		})
	}
	asked := func(r core.Report) string {
		var out []string
		for _, x := range b.document2(t, b.report(t, r.ID)).Work.Asked {
			out = append(out, x.Text)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	def := core.ReportDefinition{Type: core.ReportManagement, Title: "x", Sections: core.ReportUsual(core.ReportManagement)}
	if s := asked(b.make(t, def)); s != "EIGHTH OTHER THIRD WAITS" {
		t.Errorf("about all machines: %s", s)
	}
	def.Scope.Owners = []string{"Web"}
	if s := asked(b.make(t, def)); s != "EIGHTH THIRD WAITS" {
		t.Errorf("about the machines of Web: %s", s)
	}
	def.Scope, def.PerOwner, def.Formats = core.Scope{}, true, []core.ReportFormat{core.FormatText}
	made, err := b.svc.Create(ctx, operator, def)
	if err != nil {
		t.Fatal(err)
	}
	b.svc.step(ctx)
	for _, r := range made {
		if s := asked(r); r.Owner == "Web" && s != "EIGHTH THIRD WAITS" {
			t.Errorf("the one of Web: %s", s)
		}
	}
}

// TestTwoOfOneName: two people with the same name, and a team called like a person, keep their
// own tasks.
func TestTwoOfOneName(t *testing.T) {
	who := []core.Assignee{{User: &core.PersonRef{ID: "u1", Name: "kim1", DisplayName: "Kim Lee"}}, {User: &core.PersonRef{ID: "u2", Name: "kim2", DisplayName: "Kim Lee"}}, {Team: &core.TeamRef{ID: "t1", Name: "kim lee"}}, {User: &core.PersonRef{ID: "u3", Name: "ada", DisplayName: "Ada"}}}
	w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow, Total: len(who)}
	w.Numbers.ToFix, w.Numbers.Severities.Medium = len(who), len(who)
	for i, a := range who {
		w.Rows = append(w.Rows, thing("THING-"+strconv.Itoa(i), model.LevelMedium, a))
		w.People = append(w.People, core.VulnTally{Assignee: a, Things: 1})
	}
	var d *frozen.Document
	s := allText(t, drawnOf(t, core.ReportWork, w, func(x *frozen.Document) { d = x }))
	for i := range who {
		if n := strings.Count(s, "THING-"+strconv.Itoa(i)); n != 1 {
			t.Errorf("task %d stands %d times", i, n)
		}
	}
	for _, want := range []string{"Kim Lee (kim1)", "Kim Lee (kim2)", "kim lee (team)", `"Ada"`} {
		if !strings.Contains(s, want) {
			t.Errorf("%s is not in %s", want, s)
		}
	}
	sheets, err := page.WorkSheets(d)
	if err != nil || sheets[0].Row(1)[0] != "Kim Lee (kim2)" {
		t.Errorf("the sheet: %v", err)
	}
}

// TestNoDueDates: without due dates nothing is "not late" (MUST-HOLD 24.9).
func TestNoDueDates(t *testing.T) {
	b := newBench(t, estate{machines: 6, days: 20, feed: 3})
	def := core.ReportDefinition{Type: core.ReportWork, Title: "x", Sections: core.ReportUsual(core.ReportWork), Formats: []core.ReportFormat{core.FormatText}}
	if s := string(b.download(t, b.make(t, def), core.FormatText)); strings.Contains(s, "No due dates are set") {
		t.Errorf("with a rule: %.400s", s)
	}
	b.do(t, func(tx core.Tx) error {
		_, _, err := tx.InsertTargetPolicy(ctx, core.TargetPolicy{Version: 2, Off: true, ValidFrom: b.clock.Add(-time.Hour), SetBy: okafor})
		return err
	})
	s := string(b.download(t, b.make(t, def), core.FormatText))
	if !strings.Contains(s, "No due dates are set.") || strings.Contains(s, "Nothing is late") {
		t.Errorf("without one: %.400s", s)
	}
}

// TestReasonsFit: a head and a request name the reason that is there.
func TestReasonsFit(t *testing.T) {
	failed := frozen.WorkMachine{State: frozen.WorkNotScanned, Trouble: core.TroubleLogin}
	paused := frozen.WorkMachine{State: frozen.WorkPaused}
	for _, x := range []struct {
		name  string
		list  []frozen.WorkMachine
		want  string
		empty bool
	}{
		{"all paused", []frozen.WorkMachine{paused, paused}, "All machines are paused", false}, {"one paused", []frozen.WorkMachine{paused}, "The machine is paused", false},
		{"login refused", []frozen.WorkMachine{failed, failed}, "No machine was scanned", false}, {"one of each", []frozen.WorkMachine{failed, paused}, "No machine was scanned", false},
		{"not compared", []frozen.WorkMachine{{State: frozen.WorkNotCompared}, failed}, "Nothing could be compared", false},
	} {
		w := &frozen.Work{Machines: x.list, LastScanAt: sampleNow.AddDate(0, 0, -3)}
		for _, m := range x.list {
			w.Paused += btoi(m.State == frozen.WorkPaused)
			w.NotScanned += btoi(m.State == frozen.WorkNotScanned)
			w.NotCompared += btoi(m.State == frozen.WorkNotCompared)
		}
		for _, typ := range []core.ReportType{core.ReportManagement, core.ReportWork, core.ReportLists} {
			p := drawnOf(t, typ, w, func(d *frozen.Document) {
				for i := range d.MachineList {
					d.MachineList[i].LastGood = sampleNow.AddDate(0, 0, -3)
				}
			})
			if p.Says != x.want {
				t.Errorf("%s, %s: %q", x.name, typ, p.Says)
			}
		}
	}
	scan := func(troubles ...core.Trouble) string {
		w := &frozen.Work{Machines: []frozen.WorkMachine{{State: frozen.WorkScanned}}, Scanned: 1, LastScanAt: sampleNow}
		for _, x := range troubles {
			w.Machines, w.NotScanned = append(w.Machines, frozen.WorkMachine{State: frozen.WorkNotScanned, Trouble: x}), w.NotScanned+1
		}
		w.Numbers.Late, w.LatestTitle, w.LatestDue = 1, "OpenSSH is out of date", sampleNow.AddDate(0, 0, -67)
		return allText(t, drawnOf(t, core.ReportManagement, w, func(d *frozen.Document) { d.Sections = []string{core.PartDecide} }))
	}
	if s := scan(core.TroubleNeverScanned); !strings.Contains(s, "Nobody has looked there yet") || strings.Contains(s, "for days") || !strings.Contains(s, "Late the longest: OpenSSH is out of date, 67 days") {
		t.Errorf("a machine that was added just now: %s", s)
	}
	if s := scan(core.TroubleOutdated, core.TroubleOutdated); !strings.Contains(s, "Nobody has looked there for days") {
		t.Errorf("two old ones: %s", s)
	}
	if s := scan(core.TroubleOutdated, core.TroubleNeverScanned); !strings.Contains(s, "1 never scanned and 1 not scanned for days") {
		t.Errorf("one of each: %s", s)
	}
}

// TestFilterOfTheList: what is late and what somebody has to do can be chosen for a report, and
// it has the numbers of the page.
func TestFilterOfTheList(t *testing.T) {
	b := newBench(t, estate{machines: 30, days: 80, feed: 14})
	things := core.NewVulnService(b.store, nil, contentOfReport{}, nil, nil, nil, func() time.Time { return b.clock })
	found := 0
	for _, f := range []core.VulnFilter{{Late: true}, {Late: true, Severities: []model.Level{model.LevelHigh}}, {Kinds: []core.VulnKind{core.VulnSetting}}, {Kinds: []core.VulnKind{core.VulnUpdate}, Late: true}, {Kinds: []core.VulnKind{core.VulnWaits}}} {
		list, err := things.List(ctx, operator, f, 1)
		if err != nil {
			t.Fatal(err)
		}
		def := whole(core.ReportLists, b)
		def.LateOnly, def.Kinds, def.Severities = f.Late, f.Kinds, f.Severities
		w := b.document(t, b.make(t, def)).Work
		got, want := w.Total+w.WaitsTotal, list.Total+list.WaitsTotal
		if got != want || len(w.Rows)+len(w.Waits) != want {
			t.Errorf("%+v: the report has %d, the page %d", f, got, want)
		}
		if p, _ := page.Build(b.document(t, b.make(t, def)), core.MaxReportRows); f.Late && !strings.Contains(strings.ToLower(page.PlainText(p.More)), "late") {
			t.Errorf("the head does not name the filter: %s", page.PlainText(p.More))
		}
		found += want
	}
	if found == 0 {
		t.Error("the sample has nothing of it")
	}
	if err := (core.ReportDefinition{Type: core.ReportProof, LateOnly: true, Formats: []core.ReportFormat{core.FormatPDF}, Title: "x"}).Check(b.clock); err == nil {
		t.Error("a proof of what is late is no report")
	}
}

// TestPaperOfAllReports: the paper that an admin chose is that of every report, also of a
// template of before, and a program that names one gets it.
func TestPaperOfAllReports(t *testing.T) {
	b := newBench(t, estate{machines: 2, days: 5})
	size := func(p core.Principal, paper core.PageSize) core.PageSize {
		t.Helper()
		def := whole(core.ReportManagement, b)
		def.PageSize, def.Formats = paper, []core.ReportFormat{core.FormatPDF}
		made, err := b.svc.Create(ctx, p, def)
		if err != nil {
			t.Fatal(err)
		}
		b.svc.step(ctx)
		shown, err := b.svc.ShowMade(ctx, operator, made[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if x := b.document2(t, b.report(t, made[0].ID)).PageSize; (shown.Sheets[0].Width > 600) != (x == core.PageLetter) {
			t.Errorf("the pages are %v wide, and the paper is %s", shown.Sheets[0].Width, x)
		}
		return b.document2(t, b.report(t, made[0].ID)).PageSize
	}
	program := operator
	program.Kind = core.KindToken
	if size(operator, "") != core.PageA4 || size(operator, core.PageLetter) != core.PageLetter {
		t.Error("without a choice of an admin it is the paper of the definition, or A4")
	}
	if err := b.svc.SaveSettings(ctx, as(core.RoleAdmin), core.ReportSettings{PageSize: core.PageLetter}); err != nil {
		t.Fatal(err)
	}
	if size(operator, "") != core.PageLetter || size(operator, core.PageA4) != core.PageLetter || size(program, core.PageA4) != core.PageA4 || size(program, "") != core.PageLetter {
		t.Error("the choice of an admin does not count")
	}
	def := whole(core.ReportManagement, b)
	def.PageSize, def.Formats = core.PageA4, []core.ReportFormat{core.FormatPDF}
	if shown, err := b.svc.Show(ctx, operator, def, core.FormatPDF); err != nil || shown.Sheets[0].Width < 600 {
		t.Errorf("the preview has another paper: %v", err)
	}
	if err := b.svc.SaveSettings(ctx, as(core.RoleAdmin), core.ReportSettings{PageSize: "a3"}); core.AsError(err).Code != core.CodeInvalid {
		t.Errorf("a3: %v", err)
	}
}

// TestAllDataForEverybody: a viewer gets the lists in the words and with the numbers of the
// report "All data", and nothing of it is kept.
func TestAllDataForEverybody(t *testing.T) {
	b := newBench(t, estate{machines: 12, days: 40, feed: 6})
	var out bytes.Buffer
	file, err := b.svc.AllData(ctx, as(core.RoleViewer), core.FormatXLSX, &out)
	if err != nil {
		t.Fatal(err)
	}
	got, want := workbook(t, out.Bytes()), workbook(t, b.download(t, b.make(t, whole(core.ReportLists, b)), core.FormatXLSX))
	for name, rows := range want {
		if len(got[name]) != len(rows) {
			t.Errorf("%s has %d rows, and %d in the report", name, len(got[name]), len(rows))
		}
	}
	for _, name := range []string{"Vulnerabilities", "CVEs", "Machines", "Fixes", "Accepted risks", "Waiting for the maker", "Scans", "Checks"} {
		if _, ok := got[name]; !ok {
			t.Errorf("there is no %s", name)
		}
	}
	if len(got["Scans"]) < 2 || len(got["Checks"]) < 2 || !strings.HasPrefix(file.Name, "all-data-") {
		t.Errorf("%s: %d scans and %d checks", file.Name, len(got["Scans"]), len(got["Checks"]))
	}
	out.Reset()
	if file, err = b.svc.AllData(ctx, as(core.RoleViewer), core.FormatCSV, &out); err != nil || file.ContentType() != "application/zip" {
		t.Errorf("as CSV: %s, %v", file.ContentType(), err)
	}
	for name, rows := range csvFiles(t, out.Bytes()) {
		if s := strings.Join(slices.Concat(rows...), " "); regexp.MustCompile(`\bexposed|known_exploited|verdict|ssh://`).MatchString(s) {
			t.Errorf("%s has words of before", name)
		}
	}
	if _, err := b.svc.AllData(ctx, as(core.RoleViewer), core.FormatPDF, &out); core.AsError(err).Code != core.CodeInvalid {
		t.Errorf("as PDF: %v", err)
	}
	if _, err := b.svc.AllData(ctx, core.Principal{}, core.FormatCSV, &out); err == nil {
		t.Errorf("without a role: %v", err)
	}
	// The scans of a part of the machines are those in which one of them was.
	def := core.ReportDefinition{Type: core.ReportLists, Sections: []string{core.PartScans}, Scope: core.Scope{Machines: []string{b.machines[0].ID}}}
	part := b.document(t, b.make(t, def)).Work.Scans
	if n := len(part); n == 0 || n > len(want["Scans"])-1 {
		t.Errorf("%d scans of one machine, %d in all", n, len(want["Scans"])-1)
	}
}
