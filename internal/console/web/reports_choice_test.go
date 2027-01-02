package web

import (
	"archive/zip"
	"encoding/csv"
	"fmt"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/tools/webform"
)

// What somebody chooses for a report holds from one page to the next: what the page chose
// itself goes again, what a person typed stays, and a filter is never dropped without a word.

// choose sends the choice of the page Reports without a script, with the button "Show".
func (v *visitor) choose(page answer, fill url.Values) answer {
	v.t.Helper()
	return v.get(address("/reports", v.fields(page, "/reports", fill)))
}

// fields are what the form of a page sends that can go to an address.
func (v *visitor) fields(page answer, action string, fill url.Values) url.Values {
	v.t.Helper()
	for _, f := range webform.Parse(page.Body) {
		if f.Sends(action) || f.Action == action {
			for name, x := range fill {
				if _, there := f.Names[name]; !there {
					v.t.Fatalf("%s has no field %s", page.Path, name)
				}
				if f.Values[name] = x; len(x) == 0 {
					delete(f.Values, name)
				}
			}
			return f.Values
		}
	}
	v.t.Fatalf("%s has no form for %s", page.Path, action)
	return nil
}

func (a answer) chosen(t *testing.T, field string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<select[^>]* name="` + field + `"[^>]*>(.*?)</select>`).FindStringSubmatch(a.Body)
	if m == nil {
		t.Fatalf("%s has no list %s", a.Path, field)
	}
	x := regexp.MustCompile(`<option value="([^"]*)" selected>`).FindStringSubmatch(m[1])
	if x == nil {
		return "nothing"
	}
	return x[1]
}

// TestMachineThatThePageChose: a report about one machine opens with the first one. Who looks at
// it and goes on to another kind has chosen no machine, and gets no all-clear about it.
func TestMachineThatThePageChose(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	kind := func(x string) url.Values { return url.Values{"type": {x}} }
	backup := "machine:" + machineOf("backup-01")
	start := v.get("/reports")
	a := v.choose(start, kind("machine"))
	a.shows(t, "backup-01")
	if a.chosen(t, "on") != backup {
		t.Errorf("the machine is %s", a.chosen(t, "on"))
	}
	a = v.choose(a, url.Values{"part": {"totals"}}) // another choice in between changes nothing
	for _, x := range []string{"work", "proof", "data", "management"} {
		b := v.choose(a, kind(x))
		if b.chosen(t, "on") != "" {
			t.Errorf("%s is about %s", x, b.chosen(t, "on"))
		}
	}
	v.choose(a, kind("management")).shows(t, "16 vulnerabilities to fix")
	// The machines of an owner come back too, and the machine is one of them.
	web := v.choose(v.choose(start, url.Values{"on": {"owner:Web"}}), kind("machine"))
	web.shows(t, ", Web. Scanned ")
	if on := v.choose(web, kind("work")).chosen(t, "on"); on != "owner:Web" {
		t.Errorf("the work list is about %s", on)
	}
	// What a person chose stays.
	own := v.choose(a, url.Values{"on": {"machine:" + machineOf("web-01")}})
	if on := v.choose(own, kind("work")).chosen(t, "on"); on != "machine:"+machineOf("web-01") {
		t.Errorf("the machine that somebody chose is gone: %s", on)
	}
	// From one report for each owner too. It had no preview and no reason.
	each := v.choose(v.choose(start, url.Values{"on": {"each"}}), kind("machine")).has(t, 200, "Make PDF")
	each.hasNot(t, "There is no preview.")
	if on := v.choose(each, kind("management")).chosen(t, "on"); on != "each" {
		t.Errorf("the management summary is about %s", on)
	}
	v.get("/reports?type=machine&on=each").has(t, 200, "backup-01")
	// Sent off without a machine: the field says so, and no machine looks chosen.
	a = v.post("/reports", url.Values{"type": {"machine"}, "on": {"each"}, "file": {"pdf"}}).has(t, 422, "No report was made.", "Choose the machine that the report is about.")
	if on := a.chosen(t, "on"); on != "" {
		t.Errorf("%s looks chosen", on)
	}
	v.checkPage(a)
}

// TestOneReportForEachOwnerShown: the preview is one of the reports that come out, and no
// machine is missing in them.
func TestOneReportForEachOwnerShown(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports?type=work&on=each").has(t, 200, "Report 1 of 6: Data")
	a.shows(t, "Work list, Data")
	a.showsNot(t, "web-01")
	a = v.post("/reports", url.Values{"type": {"work"}, "of": {"work"}, "part": {"tasks"}, "on": {"each"}, "brand": {""}, "file": {"pdf"}})
	a.has(t, 200, "6 reports are being made, one for each owner", "One is about the machines without an owner.", "Work list, no owner", "Work list, Data", "Work list, Web")
	ctx := demo.With(t.Context(), v.w)
	made, err := v.s.opts.Services.Reports.Find(ctx, v.who, core.ReportFilter{}, core.Page{Limit: 6})
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string]bool{}
	for _, x := range made.Items {
		owners[strings.ToLower(x.Owner)] = x.Definition.PerOwner
	}
	list, err := v.s.opts.Services.Machines.List(ctx, v.who, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list.Items {
		if !owners[strings.ToLower(m.Owner)] {
			t.Errorf("%s of %q is in no report", m.Name, m.Owner)
		}
	}
	// The machines that nobody owns can be chosen alone.
	a = v.get("/reports?type=work&on=owner:")
	a.showsNot(t, "No machine belongs to this report")
	a.shows(t, "Work list, no owner")
	h := visit(t, demo.Options{Hostile: true}, "j.hale")
	a = h.get("/reports?type=work&on=each").has(t, 200, "Report 1 of ")
	h.checkPage(a)
	if raw := rawHostile(a.Body); raw != "" {
		t.Errorf("the page has the raw text %q", raw)
	}
	// Where nobody owns a machine there is nobody to make a report for, and the page says it.
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/reports?type=work&on=each").has(t, 422, "There is no preview.", "None of these machines has an owner")
}

// TestPortsOfTheReportAndThePage: the report about a machine has the rows of its page, with the
// same programs and the same words about who gets there.
func TestPortsOfTheReportAndThePage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	row := regexp.MustCompile(`(?s)<tr\b.*?</tr>`)
	cells := regexp.MustCompile(`(?s)<td\b[^>]*>(.*?)</td>`)
	inet, rows := 0, 0
	for _, name := range []string{"edge-lb-01", "web-01", "print-gw-01", "db-replica-01", "backup-01", "vault-01", "kiosk-lobby-01"} {
		id := machineOf(name)
		page := v.get("/machines/" + id + "/services")
		var want []string
		if at := strings.Index(page.Body, `<table`); at >= 0 {
			table, _, _ := strings.Cut(page.Body[at:], "</table>")
			for _, r := range row.FindAllString(table, -1) {
				c := cells.FindAllStringSubmatch(r, -1)
				if len(c) < 3 || !regexp.MustCompile(`^\d+ `).MatchString(webform.Text(c[0][1])) {
					continue
				}
				want = append(want, webform.Text(r))
			}
		}
		shown, err := v.s.opts.Services.Reports.Show(demo.With(t.Context(), v.w), v.who, core.ReportDefinition{Type: core.ReportMachine, Title: name, Scope: core.Scope{Machines: []string{id}}, Sections: []string{core.PartServices, core.PartSoftware}, Formats: []core.ReportFormat{core.FormatXLSX}}, core.FormatXLSX)
		if err != nil {
			t.Fatal(err)
		}
		var got [][]string
		for _, x := range shown.Tables {
			if x.Name == "Services and ports" {
				got = x.Rows
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: the report has %d ports and the page %d\n%v\n%v", name, len(got), len(want), got, want)
			continue
		}
		for i, r := range got {
			port, proto, program, reach := r[0], r[1], r[2], r[6]
			if program == "" {
				program = "Not known"
			}
			for _, x := range []string{port, proto, program, reach} {
				if !strings.Contains(want[i], x) {
					t.Errorf("%s: %q of the report is not in the row %q of the page", name, x, want[i])
				}
			}
			inet += btoi(reach == "Everybody in the internet")
			rows++
		}
	}
	if inet == 0 || rows < 4 {
		t.Errorf("%d rows, %d of them reachable from the internet: the sample says too little", rows, inet)
	}
	v.get("/reports?type=machine&on=machine:"+machineOf("edge-lb-01")).shows(t, "Everybody in the internet")
}

// TestReportHasTheFilterOfTheList: where the list offers a report, this has the same things in
// it. Where no report can have the filter, there is no button.
func TestReportHasTheFilterOfTheList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	offers := regexp.MustCompile(`href="(/reports\?[^"]*)"`)
	iyer, hale := demo.ID("user", "s.iyer"), demo.ID("user", "j.hale")
	found := 0
	for _, q := range []string{"more=late", "more=late&owner=Web", "more=late&sev=high", "kind=setting", "kind=update&more=attacked", "kind=waits", "sev=high&sev=medium", "ans=not_checked&ans=yes", "who=" + iyer, "who=" + iyer + "&more=late", "tag=edge&more=late", "machine=" + machineOf("web-01"), "st=fixed", "st=fixed&owner=Web"} {
		page := v.get("/vulnerabilities?" + q)
		m := offers.FindStringSubmatch(page.Body)
		if m == nil {
			t.Errorf("%s offers no report", q)
			continue
		}
		f, _, err := readVulnQuery(&Request{Request: httptest.NewRequest("GET", page.Path, nil), Principal: v.who})
		if err != nil {
			t.Fatal(err)
		}
		list := v.list(f)
		to := strings.ReplaceAll(m[1], "&amp;", "&")
		a := v.get(to)
		if strings.Contains(to, "type=proof") {
			if !regexp.MustCompile(fmt.Sprintf(`\b%d vulnerabilit(y was|ies were) fixed`, list.Total)).MatchString(a.drawn()) && list.Total > 0 {
				t.Errorf("%s leads to %s: %d are fixed\n%.400s", q, to, list.Total, a.drawn())
			}
			continue
		}
		r := httptest.NewRequest("GET", a.Path, nil)
		c, err := v.s.readChoice(&Request{Request: r.WithContext(demo.With(r.Context(), v.w)), Principal: v.who}, r.URL.Query())
		if err != nil {
			t.Fatalf("%s: %v", to, err)
		}
		c.Def.Title = "x"
		c.Def.Formats = []core.ReportFormat{core.FormatXLSX}
		c.Def.Sections = []string{core.PartWaiting}
		if slices.ContainsFunc(core.ReportSections(c.Def.Type), func(s core.ReportSection) bool { return s.Name == core.PartOpen }) {
			c.Def.Sections = []string{core.PartOpen, core.PartWaiting}
		} else if c.Def.Type == core.ReportWork {
			c.Def.Sections = []string{core.PartTasks, core.PartWaiting}
		}
		shown, err := v.s.opts.Services.Reports.Show(demo.With(t.Context(), v.w), v.who, c.Def, core.FormatXLSX)
		if err != nil {
			t.Fatalf("%s: %v", to, err)
		}
		n := 0
		for _, x := range shown.Tables {
			if x.Name != "About this report" {
				n += x.Total
			}
		}
		if n != list.Total+list.WaitsTotal {
			t.Errorf("%s leads to %s: %d in the report, %d in the list", q, to, n, list.Total+list.WaitsTotal)
		}
		found += list.Total
	}
	if found < 10 {
		t.Errorf("the filters leave %d", found)
	}
	for _, q := range []string{"q=ssh", "st=accepted", "st=fixed&sev=high", "st=open", "who=" + iyer + "&who=" + hale, "owner=Web&tag=edge"} {
		if a := v.get("/vulnerabilities?"+q).has(t, 200); offers.MatchString(a.Body) {
			t.Errorf("%s offers the report %s", q, offers.FindStringSubmatch(a.Body)[1])
		}
	}
	if to := v.get("/vulnerabilities").href(t, "/reports"); to != "/reports" {
		t.Errorf("without a filter it is %s", to)
	}
	// Every filter that has no field can be taken away, and the rest stays.
	a := v.get("/reports?type=data&on=owner:Web&attacked=1&late=1&ans=yes&kind=update").has(t, 200, "Used in attacks", "Late", "Yes", "Install an update")
	away := regexp.MustCompile(`<a class="on" href="([^"]*)">([^<]*)<`).FindAllStringSubmatch(a.Body, -1)
	if len(away) != 4 {
		t.Fatalf("%d filters can go", len(away))
	}
	for _, x := range away {
		b := v.get(strings.ReplaceAll(x[1], "&amp;", "&")).has(t, 200)
		if n := strings.Count(b.Body, `<a class="on" `); n != 3 || b.chosen(t, "on") != "owner:Web" || strings.Contains(b.Body, `>`+x[2]+`<span class="sr">`) {
			t.Errorf("without %q there are %d, and the machines are %s", x[2], n, b.chosen(t, "on"))
		}
	}
}

// TestPlanToNobody: a plan that reaches nobody does not say that it sends something.
func TestPlanToNobody(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	page := v.get("/reports/plans/new?type=work")
	a := v.press(page, "/reports/plans", "", url.Values{"name": {"For the drawer"}}).has(t, 200, "Saved", "The next one is made on 28 December 2026, and nobody gets it")
	a.hasNot(t, "is sent on")
	v.press(page, "/reports/plans", "", url.Values{"name": {"By hand"}, "when": {"hand"}}).has(t, 200, "Saved", "Nobody gets it")
	board := demo.ID("destination", "Mail to management")
	v.press(page, "/reports/plans", "", url.Values{"name": {"For the board"}, "to": {board}}).has(t, 200, "Saved", "The next one is sent on 28 December 2026")
	// An address that is switched off gets nothing either.
	v.as("m.okafor")
	ctx := demo.With(t.Context(), v.w)
	list, err := v.s.opts.Services.Destinations.List(ctx, v.who, core.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list.Items {
		if d.ID == board {
			d.Enabled = false
			if _, err := v.s.opts.Services.Destinations.Save(ctx, v.who, core.DestinationInput{Destination: d}); err != nil {
				t.Fatal(err)
			}
		}
	}
	v.as("j.hale")
	v.press(page, "/reports/plans", "", url.Values{"name": {"For nobody"}, "to": {board}}).has(t, 200, "nobody gets it")
}

// TestPlanKeepsWhatWasTyped: who looks at the contents in the middle of a form loses nothing of
// it, and what somebody else has changed meanwhile is still noticed.
func TestPlanKeepsWhatWasTyped(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	id := "/reports/plans/" + demo.ID("plan", "Changes of the week")
	board := demo.ID("destination", "Mail to management")
	typed := url.Values{"when": {"daily"}, "at": {"11:20"}, "zone": {"Europe/Oslo"}, "to": {board}, "name": {"Every day"}, "changed": {"1"}}
	// The button sends the form to the page Reports, as an address.
	form := v.get(id).has(t, 200, "See it and choose the contents")
	if !regexp.MustCompile(`<button class="as-link" type="submit" formmethod="get" formaction="/reports" name="edit" value="[a-z0-9]{26}"`).MatchString(form.Body) {
		t.Error("the way to the contents does not send the form")
	}
	if first := regexp.MustCompile(`<button\b[^>]*>([^<]*)`).FindStringSubmatch(form.Body[strings.Index(form.Body, `id="plan"`):]); first[1] != "Save" {
		t.Errorf("the Enter key presses %q", first[1])
	}
	look := func(page answer, edit string, fill url.Values) answer {
		to := id
		if edit == "new" {
			to = "/reports/plans"
		}
		q := v.fields(page, to, fill)
		q.Set("edit", edit)
		return v.get(address("/reports", q))
	}
	same := func(a answer) {
		t.Helper()
		path, _, _ := strings.Cut(a.Path, "?")
		got := v.fields(a, strings.TrimSuffix(path, "/new"), nil)
		if got.Get("when") != "daily" || got.Get("at") != "11:20" || got.Get("zone") != "Europe/Oslo" || got.Get("name") != "Every day" {
			t.Errorf("%s: %v", a.Path, got)
		}
		to := regexp.MustCompile(`name="to" value="([^"]*)" checked`).FindAllStringSubmatch(a.Body, -1)
		if len(to) != 1 || to[0][1] != board || !strings.Contains(a.Body, `name="changed" value="1" checked`) || strings.Contains(a.Body, `name="attach" value="1" checked`) {
			t.Errorf("%s: it goes to %v", a.Path, to)
		}
	}
	back := func(a answer) answer { // the button "Use it for the plan"
		t.Helper()
		m := regexp.MustCompile(`formaction="([^"]*)">[^/]*(?:<[^>]*>[^<]*)*Use it for the plan`).FindStringSubmatch(a.Body)
		if m == nil {
			t.Fatalf("%s has no way back to the plan", a.Path)
		}
		return v.get(address(m[1], v.fields(a, "/reports", nil)))
	}
	plan := strings.TrimPrefix(id, "/reports/plans/")
	a := look(form, plan, typed).has(t, 200, "Use it for the plan")
	// Another choice on the page, and another kind: the fields go along.
	a = v.choose(a, url.Values{"file": {"pdf"}})
	same(back(a))
	a = v.choose(a, url.Values{"type": {"work"}}).has(t, 200, "Changes of the week", "Sent regularly")
	b := back(a)
	same(b)
	if b.chosen(t, "type") != "work" {
		t.Errorf("the plan is about %s", b.chosen(t, "type"))
	}
	// Somebody else has changed the plan meanwhile.
	v.press(v.get(id), id, "", url.Values{"when": {"weekly:2"}}).has(t, 200, "Saved")
	v.press(b, id, "", nil).has(t, 409, "Nothing was saved.")
	// A new plan, and a box that was taken away.
	n := v.get("/reports/plans/new?type=work")
	same(back(look(n, "new", typed)))
	v.press(back(look(n, "new", typed)), "/reports/plans", "", nil).has(t, 200, "Saved", "Every day")
}

// TestViewerAndReports: who may only look finds no login, no mail address and no inner machine,
// and has the lists in the words of the reports.
func TestViewerAndReports(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	failed := reportNamed("Fixes by owner", "2026-12-21", "Workplace")
	v.get(failed).has(t, 200, "Not delivered").hasNot(t, "550", "office@", "refused the address")
	for _, role := range []string{"audit-2026", "r.lindqvist", "t.nakamura"} {
		v.as(role)
		v.get(failed).hasNot(t, "office@")
	}
	v.as("j.hale")
	v.get(failed).has(t, 200, "550 5.1.1 User unknown")
	if a := v.get("/reports/data/machines?format=csv"); !strings.Contains(a.Body, "ssh://provaset@") {
		t.Error("an operator has no login in the list any more")
	}
	v.as("l.costa")
	if a := v.get("/reports/data/machines?format=csv"); a.Status != 200 || strings.Contains(a.Body, "provaset@") || !strings.Contains(a.Body, "ssh://10.") {
		t.Errorf("the list of the machines for a viewer: %d\n%.400s", a.Status, a.Body)
	}
	page := v.get("/reports").has(t, 200, "All data")
	page.hasNot(t, "Lists as files", "CVEs by machine", "Updates")
	if x := v.get(page.href(t, "/reports/data/all?format=xlsx")); x.Status != 200 || x.Header.Get("Content-Type") != core.FormatXLSX.ContentType() || !strings.HasPrefix(x.Body, "PK") {
		t.Errorf("the workbook: %d %v", x.Status, x.Header)
	}
	x := v.get(page.href(t, "/reports/data/all?format=csv"))
	z, err := zip.NewReader(strings.NewReader(x.Body), int64(len(x.Body)))
	if err != nil || !strings.Contains(x.Header.Get("Content-Disposition"), ".zip") {
		t.Fatalf("%d %v %v", x.Status, x.Header, err)
	}
	names := []string{}
	for _, f := range z.File {
		names = append(names, f.Name)
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(r).ReadAll()
		if err != nil || len(rows) < 2 {
			t.Errorf("%s has %d rows, %v", f.Name, len(rows), err)
		}
		for _, r := range rows {
			if s := strings.Join(r, " "); strings.Contains(s, "provaset@") || regexp.MustCompile(`\bexposed\b|known_exploited`).MatchString(s) {
				t.Errorf("%s: %s", f.Name, s)
			}
		}
	}
	for _, want := range []string{"vulnerabilities.csv", "cves.csv", "machines.csv", "scans.csv", "checks.csv", "accepted-risks.csv"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s is not among %v", want, names)
		}
	}
	// Who can make a report has them there, and no second way.
	v.as("j.hale")
	v.get("/reports").hasNot(t, "Lists as files", "/reports/data/all")
	v.get("/reports?type=data&of=data&part=scans&part=checks").has(t, 200, "3 sheets", "Started by", "What it looks for")
}

// TestReportsThatAreLimited: a list of reports that shows a part of them says which, and leads
// back to all.
func TestReportsThatAreLimited(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	plan := demo.ID("plan", "Fixes by owner")
	all := `<a class="all" href="/reports#made">All reports</a>`
	for path, want := range map[string]string{"/reports?made-by=" + plan: "Fixes by owner", "/reports?q=summary": "“summary”", "/reports?q=nothing-has-this": "“nothing-has-this”"} {
		a := v.get(path).has(t, 200, want)
		at := strings.Index(a.Body, `id="made"`)
		if at < 0 {
			t.Errorf("%s has no list", path)
			continue
		}
		head, _, _ := strings.Cut(a.Body[at:], "<table")
		if !strings.Contains(head, all) || !strings.Contains(webform.Text(head), want) {
			t.Errorf("%s does not say what it shows: %s", path, head)
		}
	}
	if a := v.get("/reports"); strings.Contains(a.Body, all) || !strings.Contains(a.text(), "Made before") {
		t.Error("the whole list says that it is a part")
	}
	// A report that was not made can be made with fewer machines.
	failed := v.get(reportNamed("Everything about the edge machines", "2026-12-23", ""))
	main := regexp.MustCompile(`<a class="btn main" href="(/reports\?again=[^"]*)">`).FindStringSubmatch(failed.Body)
	if main == nil {
		t.Fatal("there is no way to choose fewer machines")
	}
	v.get(main[1]).has(t, 200, "Everything about the edge machines", "Make PDF")
	v.as("l.costa")
	v.get("/reports?made-by="+plan).has(t, 200, "Fixes by owner", "All reports")
}

// TestPaperOfReports: an admin chooses the paper once for all reports.
func TestPaperOfReports(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	wide := func(path string) bool { return strings.Contains(v.get(path).Body, `viewBox="0 0 612 792"`) }
	page := v.get("/settings/reports/brands").has(t, 200, "Paper", "A4", "Letter")
	if page.chosen(t, "paper") != "a4" || wide("/reports") {
		t.Error("nobody has chosen yet, and it is not A4")
	}
	v.press(page, "/settings/reports", "", url.Values{"keep": {"730"}}).has(t, 200, "Saved")
	if in, _ := v.s.opts.Services.Reports.Settings(demo.With(t.Context(), v.w), v.who); in.PageSize != "" {
		t.Errorf("another change has chosen %s", in.PageSize)
	}
	v.press(v.get("/settings/reports/brands"), "/settings/reports", "", url.Values{"paper": {"letter"}}).has(t, 200, "Saved")
	if v.get("/settings/reports/brands").chosen(t, "paper") != "letter" || !wide("/reports") || !wide("/reports?template="+demo.ID("template", "Board, one page")) {
		t.Error("the reports have another paper than the one that was chosen")
	}
	v.post("/settings/reports", url.Values{"paper": {"a3"}, "mark": {"Internal"}, "keep": {"730"}}).has(t, 422, "Nothing was")
}

// TestPeopleWithOneName: a list of people tells two of them apart.
func TestPeopleWithOneName(t *testing.T) {
	list := core.Assignable{Teams: []core.TeamRef{{ID: "t1", Name: "Web"}, {ID: "t2", Name: "Data"}}, People: []core.PersonRef{{ID: "u1", Name: "kim1", DisplayName: "Kim Lee"}, {ID: "u2", Name: "kim2", DisplayName: "Kim Lee"}, {ID: "u3", Name: "web"}, {ID: "u4", Name: "ada", DisplayName: "Ada"}}}
	var got []string
	for _, x := range whoNames(list) {
		got = append(got, x.Value+" "+x.Text)
	}
	if s := strings.Join(got, "; "); s != "t1 Web (team); t2 Data; u1 Kim Lee (kim1); u2 Kim Lee (kim2); u3 web; u4 Ada" {
		t.Error(s)
	}
}
