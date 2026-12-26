package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// Tests of the pages about reports, settings, the account and the sign-in.

func reportNamed(title, day, owner string) string {
	return "/reports/" + demo.ID("report", title+day+"/"+owner)
}

// reportPages are the pages of this area by the role that they need. Whoever
// builds a page adds it here with every state that an address can lead to.
func reportPages() map[string][]string {
	at := func(area, kind, name string) string { return area + demo.ID(kind, name) }
	return map[string][]string{
		"l.costa": {"/reports", "/reports?q=summary&type=executive&covers=all&since=30&by=planned", "/reports?q=nothing-has-this-name", "/reports?columns=type&columns=kept&columns=pages&columns=brand", "/reports?by=s.iyer", "/reports?since=year&by=j.hale",
			reportNamed("What to install, and where", "2026-12-25", ""), reportNamed("Findings of the web machines", "2026-12-25", ""), reportNamed("Everything about the edge machines", "2026-12-23", ""), reportNamed("Evidence for the last 13 weeks", "2026-12-25", ""), reportNamed("Fixes by owner", "2026-12-21", "Web"), reportNamed("Vulnerability summary for management", "2026-12-25", "")},
		"j.hale": {"/reports/new", "/reports/new?type=technical", "/reports/new?type=remediation&scope=each&when=plan", "/reports/new?type=changes&period=dates&from=2026-12-01&to=2026-12-20", "/reports/new?type=closed", "/reports/new?type=targets", "/reports/new?type=accepted", "/reports/new?type=coverage", "/reports/new?type=evidence", "/reports/new?tag=web",
			"/reports/new?template=" + demo.ID("template", "Board, one page"), "/reports/new?plan=" + demo.ID("plan", "Fixes by owner"), "/reports/new?plan=" + demo.ID("plan", "Evidence of the quarter"), "/reports/new?plan=" + demo.ID("plan", "Legacy machines"),
			"/reports/templates", "/reports/brands", "/reports/templates/new", "/reports/templates/new?from=evidence", at("/reports/templates/", "template", "Fixes for an owner"), at("/reports/templates/", "template", "Monthly report to customers"), "/reports/brands/new", at("/reports/brands/", "brand", "Fennmark"), at("/reports/brands/", "brand", "Oriel IT services"),
			"/reports/plans", at("/reports/plans/", "plan", "Fixes by owner"), at("/reports/plans/", "plan", "Summary for management"), at("/reports/plans/", "plan", "Legacy machines"), at("/reports/plans/", "plan", "Evidence of the quarter")},
	}
}

// TestReportPages opens every page of the area in every estate, two of them
// with hostile text, and holds it to the rules of all pages.
func TestReportPages(t *testing.T) { openEverywhere(t, reportPages()) }

func TestReportList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports")
	a.has(t, 200, "15 reports the newest first", "Being made, step 2 of 4", "Failed See why", "6 owners, 6 reports", "Open the 6 reports", "The report Fixes by owner did not reach Workplace on 21 December.", "28 Dec, Fixes by owner", "4 planned")
	run := regexp.MustCompile(`value="(run-\d+)"`).FindStringSubmatch(a.Body)
	if run == nil {
		t.Fatal("the run cannot be selected")
	}
	v.get("/reports?run="+strings.TrimPrefix(run[1], "run-")).has(t, 200, "6 reports the newest first", "Machines of Web")
	v.get("/reports?type=executive&by=planned").has(t, 200, "1 report the newest first", "Type: Executive summary", "Made by: Planned")
	v.get("/reports?q=no-such-title").has(t, 200, "No report fits these filters.")
	for _, bad := range []string{"type=x", "covers=x", "since=x", "run=x", "plan=x", "nonsense=1"} {
		v.get("/reports?"+bad).has(t, 400)
	}

	// One archive with every file of a selection. The names in it are made by
	// the console and never by a title.
	summary := strings.TrimPrefix(reportNamed("Vulnerability summary for management", "2026-12-25", ""), "/reports/")
	a = v.post("/reports/selection", url.Values{"do": {"zip"}, "report": {summary, run[1]}})
	z, err := zip.NewReader(strings.NewReader(a.Body), int64(len(a.Body)))
	if err != nil || a.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("the archive: %v %v", err, a.Header)
	}
	if len(z.File) != 2+6*3 {
		t.Errorf("the archive has %d files", len(z.File))
	}
	for _, f := range z.File {
		if !regexp.MustCompile(`^2026-12-\d\d-[a-z]+-[a-z2-7]{8}/provaset-[a-z]+-[0-9-]+\.[a-z]+$`).MatchString(f.Name) {
			t.Errorf("a file is called %q", f.Name)
		}
	}
	v.post("/reports/selection", url.Values{"do": {"zip"}}).has(t, 200, "Nothing is selected.")
	v.post("/reports/selection", url.Values{"do": {"keep"}, "report": {summary}}).has(t, 200, "1 report is kept without end.")
	v.post("/reports/selection", url.Values{"do": {"delete"}, "report": {summary, run[1]}, "list": {"type=remediation"}}).has(t, 200, "7 reports were deleted.")
	v.post("/reports/selection", url.Values{"do": {"delete"}, "report": {"../x"}}).has(t, 400)
	v.as("l.costa")
	v.post("/reports/selection", url.Values{"do": {"delete"}, "report": {summary}}).has(t, 403)
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/reports").has(t, 200, "There is no report yet.", "Good first reports")
}

func TestReport(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	plan := reportNamed("What to install, and where", "2026-12-25", "")
	v.get(plan).has(t, 200, "16 updates close", "4 of the exposed ones are known exploited.", "Handing over. 4 pages, A4", "Since it was made nothing was scanned again", "Earlier ones", "What changed since", "What is in it", "Nobody got this report from Provaset.")
	v.get(reportNamed("Evidence for the last 13 weeks", "2026-12-25", "")).has(t, 200, "File in the ZIP", "manifest.json", "sha256sum findings.csv", "Without end", "Let it go at its time")
	v.get(reportNamed("Everything about the edge machines", "2026-12-23", "")).has(t, 200, "This report was not made.", "Make it again", "What to do")
	v.get(reportNamed("Fixes by owner", "2026-12-21", "Workplace")).has(t, 200, "Given up after 12 tries", "550 5.1.1 User unknown", "Machines of Workplace")
	for _, format := range []string{"html", "pdf", "csv"} {
		a := v.get(plan + "/files/" + format)
		if a.Status != 200 || a.Header.Get("Content-Type") != core.ReportFormat(format).ContentType() || !strings.HasPrefix(a.Header.Get("Content-Disposition"), `attachment; filename="provaset-remediation-2026-12-25.`) || a.Header.Get("Content-Security-Policy") != contentSecurityPolicy {
			t.Errorf("%s: %d %v", format, a.Status, a.Header)
		}
	}
	v.get(plan+"/files/exe").has(t, 404)
	v.post(plan, url.Values{"action": {"keep"}}).has(t, 200, "This report is kept without end.")
	v.post(plan, url.Values{"action": {"release"}}).has(t, 200, "removed when its time is over")
	v.post(plan, url.Values{"action": {"nonsense"}}).has(t, 400)
	v.post(reportNamed("Everything about the edge machines", "2026-12-23", ""), url.Values{"action": {"again"}}).has(t, 200, "being made", "Freeze the data")
	v.post(reportNamed("Findings of the web machines", "2026-12-25", ""), url.Values{"action": {"cancel"}}).has(t, 200, "Findings of the web machines was cancelled.")
	v.as("l.costa")
	v.get(plan).has(t, 200, "Download the report").hasNot(t, "Keep without end", "Make it again")
	v.post(plan, url.Values{"action": {"delete"}}).has(t, 403)
}

// TestReportProgress follows a report from the form to its files.
func TestReportProgress(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.send("POST", "/reports", strings.NewReader(reportForm(nil).Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
	to := a.Header.Get("Location")
	if a.Status != 303 || !strings.HasPrefix(to, "/reports/") {
		t.Fatalf("%d %s\n%s", a.Status, to, a.text())
	}
	a = v.get(to).has(t, 200, "This report", "being made", "Cancel the report")
	if !strings.Contains(a.Body, `id="state" data-poll`) || !strings.Contains(a.Body, `id="steps" data-poll`) {
		t.Error("the page does not ask for itself again")
	}
	for range 10 {
		a = v.get(to)
	}
	a.has(t, 200, "Download the report", "A summary")
	if strings.Contains(a.Body, "data-poll") {
		t.Error("the page of a finished report still asks")
	}
	// The question that the page asks by itself ends with a sentence.
	a = v.send("GET", to, nil, map[string]string{"Provaset-Live": "1"})
	a.has(t, 200, "The report is ready. Open the report", "Done")
	if strings.Contains(a.Body, "data-poll") || !strings.Contains(a.Body, `id="state" role="status"`) || !strings.Contains(a.Body, `id="steps"`) {
		t.Error("the last answer to the page has not both parts, or it goes on asking")
	}
	v.checkPage(a)
	failed := reportNamed("Everything about the edge machines", "2026-12-23", "")
	v.send("GET", failed, nil, map[string]string{"Provaset-Live": "1"}).has(t, 200, "This report was not made. See why")
}

// reportForm is the form of a new report as a browser sends it, with changes.
func reportForm(change url.Values) url.Values {
	v := url.Values{"type": {"executive"}, "shown": {"executive"}, "order": {"answer,first_actions,trend,period_flow,targets_short,by_group,not_checked_short"}, "section": {"answer", "trend"}, "scope": {"all"}, "period": {"30"}, "title": {"A summary"}, "zone": {"Europe/Berlin"}, "size": {"a4"},
		"format": {"html", "pdf"}, "when": {"now"}, "every": {"week"}, "day": {"1"}, "mday": {"1"}, "time": {"07:30"}, "dest": {nobody}, "send": {"link"}, "accepted": {"1"}}
	for k, x := range change {
		v[k] = x
	}
	return v
}

func TestReportForm(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports/new")
	a.has(t, 200, "from one of 3 templates", "16 findings are exposed on 14 of 41 machines.", "50 open, 1 accepted", "6 machines were not checked", "What this report cannot tell", "Fennmark", "An admin has allowed this for fennmark.example")
	draft := regexp.MustCompile(`href="(/reports/draft\?[^"]+)"`).FindStringSubmatch(a.Body)
	if draft == nil {
		t.Fatal("the pages cannot be looked at before")
	}
	if d := v.get(strings.ReplaceAll(draft[1], "&amp;", "&")); d.Status != 200 || d.Header.Get("Content-Disposition") != `attachment; filename="provaset-draft-executive.html"` {
		t.Errorf("the draft: %d %v", d.Status, d.Header)
	}

	// Without a script: the arrows, another type, the preview.
	a = v.post("/reports", reportForm(url.Values{"down": {"answer"}}))
	a.has(t, 200, "New report")
	if !strings.Contains(a.Body, `name="order" value="first_actions,answer,trend,period_flow,targets_short,by_group,not_checked_short"`) || strings.Count(a.Body, `name="section" value="trend" checked`) != 1 || strings.Contains(a.Body, `name="section" value="by_group" checked`) {
		t.Error("the section did not move, or the choice of the sections is lost")
	}
	a = v.post("/reports", reportForm(url.Values{"type": {"remediation"}, "do": {"preview"}, "title": {reportTitles[core.ReportExecutive]}, "scope": {"each"}}))
	a.has(t, 200, "This type has no period.", "16 updates close", "6 reports. The largest is Platform", "Columns, 22 of 22", "XLSX")
	if !strings.Contains(a.Body, `value="What to install, and where"`) {
		t.Error("the usual title of the type did not change with it")
	}
	v.checkPage(a)

	// Everything that is wrong at once, and nothing is lost.
	a = v.post("/reports", reportForm(url.Values{"period": {"dates"}, "from": {"2026-12-25"}, "to": {"2026-12-01"}, "scope": {"one"}, "machine": {"no-such-machine"}, "title": {""}, "zone": {"Mars/Olympus"}, "format": nil, "intro": {"Dear reader"}}))
	a.has(t, 400, "Nothing was made yet. 5 fields need a look: the machine, the period, the title, the time zone and the files.", "The first day lies after the last day.", "No machine has the name or address no-such-machine.", "Dear reader")
	v.checkPage(a)
	v.post("/reports", reportForm(url.Values{"scope": {"one"}, "machine": {"web-0"}})).has(t, 400, "Several machines fit: web-01, web-02")
	v.post("/reports", reportForm(url.Values{"intro": {strings.Repeat("x", 2001)}})).has(t, 400, "the introduction")
	v.post("/reports", reportForm(url.Values{"scope": {"each"}, "type": {"remediation"}, "shown": {"remediation"}})).has(t, 200, "6 reports are being made, one for each owner.")

	// A template from the form, with a name that is free.
	v.post("/reports", reportForm(url.Values{"do": {"template"}, "title": {"Quarterly board"}})).has(t, 200, "The template is saved.", "Quarterly board")
	v.post("/reports", reportForm(url.Values{"do": {"template"}, "title": {"Quarterly board"}})).has(t, 400, "Another template has the name Quarterly board.")
	v.as("l.costa")
	v.post("/reports", reportForm(nil)).has(t, 403)
}

func TestReportDefinitionRoundTrip(t *testing.T) {
	// What a form shows and somebody saves without a change is the same
	// definition again.
	v := visit(t, demo.Options{}, "j.hale")
	var plans core.List[core.ReportPlan]
	v.json("GET", "/api/v1/report-plans", "", &plans)
	for _, x := range plans.Items {
		if x.TemplateID != "" {
			continue
		}
		form := formOn(v.get("/reports/new?plan="+x.ID).has(t, 200, "Save the changes"), "/reports/plans/"+x.ID)
		v.post("/reports/plans/"+x.ID, form).has(t, 200, "The changes are saved.")
		var after core.List[core.ReportPlan]
		v.json("GET", "/api/v1/report-plans", "", &after)
		i := slices.IndexFunc(after.Items, func(y core.ReportPlan) bool { return y.ID == x.ID })
		y := after.Items[i]
		before, _ := json.Marshal([]any{x.Name, x.Cadence, x.AfterScheduleID, x.Destinations, x.Attach, x.OnlyChanges, x.Enabled})
		now, _ := json.Marshal([]any{y.Name, y.Cadence, y.AfterScheduleID, y.Destinations, y.Attach, y.OnlyChanges, y.Enabled})
		if !sameDefinition(x.Definition, y.Definition) || !bytes.Equal(before, now) {
			t.Errorf("%s changed:\n%+v\n%+v\n%s\n%s", x.Name, x.Definition, y.Definition, before, now)
		}
	}
}

func TestReportPlans(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/reports/plans").has(t, 200, "4 of 5 are on. The next one is made on Monday.", "Every Monday, 07:30 Berlin", "1 of 6 not delivered", "Every quarter, day 1, 05:00 Berlin", "After Legacy, once a month", "Workplace did not get the report Fixes by owner on 21 December.")
	fixes := "/reports/plans/" + demo.ID("plan", "Fixes by owner")
	v.get(fixes).has(t, 200, "The next run is on Monday, 28 December, at 07:30 in Berlin.", "Report of 21 December", "No owner", "550 5.1.1 User unknown", "One report for each owner")
	v.post(fixes, url.Values{"do": {"off"}}).has(t, 200, "Fixes by owner is switched off.", "It is switched off.")
	v.post(fixes, url.Values{"do": {"on"}}).has(t, 200, "Fixes by owner is switched on.")
	v.post(fixes+"/run", nil).has(t, 200, "6 reports are being made, one for each owner.")

	a := v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {""}, "time": {"half past"}, "send": {"file"}, "dest": {nobody}}))
	a.has(t, 400, "Nothing was saved. 3 fields need a look: the time, the name of the planned report and the way of sending.", "Plan the report")
	a = v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {"Monthly board"}, "every": {"month"}, "mday": {"-1"}, "dest": {demo.ID("destination", "Mail to management")}, "send": {"file"}, "changed": {"1"}}))
	a.has(t, 200, "The report Monthly board is planned.", "Every month, last day, 07:30 Berlin", "The files go to Mail to management as an attachment.", "Something changed")
	v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {"Monthly board"}})).has(t, 400, "Another planned report has the name Monthly board.")
	v.post("/reports", reportForm(url.Values{"when": {"plan"}, "pname": {"After the scan"}, "every": {"after"}})).has(t, 400, "the scan schedule")
	v.post(fixes+"/delete", nil).has(t, 200, "The planned report Fixes by owner is deleted.")
	v.get(fixes).has(t, 404)

	small := visit(t, demo.Options{Size: demo.Small}, "j.hale")
	small.get("/reports/plans").has(t, 200, "No report is planned.", "Plan the fixes for each owner")
}

func TestReportTemplates(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/reports/templates").has(t, 200, "Fixes for an owner", "5 of 7", "1 planned report", "Oriel IT services", "Provaset, no logo", "Built in", "Evidence pack")
	id := "/reports/templates/" + demo.ID("template", "Fixes for an owner")
	a := v.get(id)
	a.has(t, 200, "5 of 7 are on.", "The next run of Fixes by owner uses what you save here.", "Used in attacks, then exposed")
	form := formOn(a, id)
	form.Set("up", "updates")
	if a := v.post(id, form); !strings.Contains(a.Body, `name="order" value="updates,plan_summary,`) {
		t.Error("the section did not move up")
	}
	form.Del("up")
	form.Set("name", "")
	form["format"] = nil
	v.post(id, form).has(t, 400, "The template was not saved. 2 fields need a look: the name and the files.")
	form.Set("name", "Fixes, short")
	form.Set("format", "pdf")
	form["section"] = []string{"updates"}
	v.post(id, form).has(t, 200, "The template Fixes, short is saved.", "3 of 7 are on.")
	form.Set("do", "copy")
	v.post(id, form).has(t, 400, "Another template has the name Fixes, short.")
	form.Set("name", "A copy")
	v.post(id, form).has(t, 200, "The template A copy is saved.", "A copy")
	v.post(id, url.Values{"do": {"delete"}}).has(t, 409, "Nothing was deleted.", "The planned report Fixes by owner uses this template.")
	v.post("/reports/templates/"+demo.ID("template", "Monthly report to customers")+"/delete", nil).has(t, 200, "The template Monthly report to customers is deleted.")
}

func TestBrands(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	id := "/reports/brands/" + demo.ID("brand", "Fennmark")
	v.get(id).has(t, 200, "The default brand", "2 templates use it", "Contrast on white 6.1 to 1.", "Show it above")
	logo := v.get("/reports/brands/logo/" + demo.ID("brand", "Fennmark"))
	if logo.Status != 200 || logo.Header.Get("Content-Type") != "image/png" || !strings.HasPrefix(logo.Body, "\x89PNG") {
		t.Errorf("the logo: %d %v", logo.Status, logo.Header)
	}
	send := func(path string, fields map[string]string, file []byte) answer {
		t.Helper()
		var b bytes.Buffer
		const line = "line-between-the-parts"
		for k, x := range fields {
			fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n", line, k, x)
		}
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"logo\"; filename=\"x.png\"\r\nContent-Type: image/png\r\n\r\n%s\r\n--%s--\r\n", line, file, line)
		a := v.send("POST", path, &b, map[string]string{"Content-Type": "multipart/form-data; boundary=" + line, "Sec-Fetch-Site": "same-origin"})
		if a.Status == 303 {
			return v.get(a.Header.Get("Location"))
		}
		return a
	}
	light := map[string]string{"name": "Fennmark", "by": "Night <b>shift</b>", "colour": "#5fb8c9"}
	a := send(id, light, nil)
	a.has(t, 400, "The brand was not saved. 1 field needs a look: the colour.", "2.2 to 1", "The nearest colour that works is #", "Night <b>shift</b>")
	v.checkPage(a)
	better := regexp.MustCompile(`#[0-9a-f]{6}</span>\.</b> It is the same colour`).FindString(a.Body)
	if better == "" {
		t.Fatal("no darker colour is proposed")
	}
	if c, err := core.ContrastToWhite(better[:7]); err != nil || c < core.MinAccentContrast || c > 5.2 {
		t.Errorf("the proposed colour %s has the contrast %v", better[:7], c)
	}
	// Looking at it stores nothing.
	send(id, map[string]string{"name": "Another", "colour": "#123456", "do": "preview"}, []byte("x")).has(t, 200, "The new logo is not in the picture above.", "Another")
	v.get(id).has(t, 200, "Fennmark")
	send(id, map[string]string{"name": "Fennmark", "colour": "#0a6b80"}, []byte("<svg onload=alert(1)>")).has(t, 400, "The logo must be a PNG or a JPEG picture.")
	png, err := os.ReadFile("testdata/logo-oriel.png")
	if err != nil {
		t.Fatal(err)
	}
	send("/reports/brands", map[string]string{"name": "New one", "colour": "#0a6b80", "default": "1"}, png).has(t, 200, "The brand New one is saved.", "The default brand")
	if n := strings.Count(v.get("/reports/templates").text(), "The default"); n != 1 {
		t.Errorf("%d brands are the default", n)
	}
	send("/reports/brands", map[string]string{"name": "new one", "colour": "#0a6b80"}, nil).has(t, 400, "Another brand has the name")
	send(id, map[string]string{"name": "Fennmark", "colour": "red"}, nil).has(t, 400, "Write the colour as #")
	send(id, map[string]string{"do": "delete"}, nil).has(t, 409, "Nothing was deleted.", "still used by the template")
	if a := send(id, map[string]string{"name": strings.Repeat("x", LogoMaxBody)}, nil); a.Status != 413 {
		t.Errorf("a form over the limit: %d", a.Status)
	}
}

func TestOfficeAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var list core.List[core.Report]
	v.json("GET", "/api/v1/reports?type=changes&limit=1", "", &list)
	if len(list.Items) != 1 || list.Next == "" || list.Items[0].Outline == nil {
		t.Fatalf("%d reports, next %q", len(list.Items), list.Next)
	}
	id := list.Items[0].ID
	var x core.Report
	if v.json("GET", "/api/v1/reports/"+id, "", &x); x.ID != id {
		t.Errorf("got the report %q", x.ID)
	}
	if v.json("PATCH", "/api/v1/reports/"+id, `{"keep":true}`, &x); !x.Keep {
		t.Error("the report is not kept")
	}
	if a := v.json("GET", "/api/v1/reports/"+id+"/files/html", "", nil); a.Status != 200 || a.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("the file: %d %v", a.Status, a.Header)
	}
	var made ReportsMade
	a := v.json("POST", "/api/v1/reports", `{"type":"executive","title":"By a program","formats":["pdf"],"period":{"kind":"last_days","days":30}}`, &made)
	if a.Status != 201 || len(made.Reports) != 1 || a.Header.Get("Location") != "/api/v1/reports/"+made.Reports[0].ID {
		t.Errorf("create: %d %v", a.Status, a.Header)
	}
	if a := v.json("DELETE", "/api/v1/reports/"+id, "", nil); a.Status != 204 {
		t.Errorf("delete: %d", a.Status)
	}
	var templates core.List[core.ReportTemplate]
	if v.json("GET", "/api/v1/report-templates", "", &templates); len(templates.Items) != 3 {
		t.Errorf("%d templates", len(templates.Items))
	}
	if a := v.json("POST", "/api/v1/report-plans/"+demo.ID("plan", "Fixes by owner")+"/run", "", &made); a.Status != 201 || len(made.Reports) != 6 {
		t.Errorf("run: %d with %d reports", a.Status, len(made.Reports))
	}
	var status core.ContentStatus
	if v.json("GET", "/api/v1/content", "", &status); status.Info.ContentVersion != 42 {
		t.Errorf("the content has version %d", status.Info.ContentVersion)
	}
	if a := v.json("POST", "/api/v1/content/pull", "", &status); a.Status != 200 {
		t.Errorf("pull: %d", a.Status)
	}
	var policy core.TargetPolicy
	if v.json("GET", "/api/v1/targets", "", &policy); policy.Version != 1 || len(policy.Rules) != 5 {
		t.Errorf("the policy %+v", policy)
	}
	for _, x := range []struct {
		method, path, body string
		status             int
		field              string
	}{
		{"GET", "/api/v1/reports?type=x", "", 400, "type"}, {"GET", "/api/v1/reports/x", "", 404, ""}, {"PATCH", "/api/v1/reports/" + id, `{}`, 400, "keep"}, {"POST", "/api/v1/reports", `{"type":"x"}`, 400, "type"},
		{"POST", "/api/v1/reports", `{"type":"executive","title":"","formats":["csv"]}`, 400, "formats"}, {"POST", "/api/v1/targets", `{"rules":[]}`, 403, ""}, {"POST", "/api/v1/reports", `{"type":"executive","nonsense":1}`, 400, ""},
	} {
		var e ErrorBody
		if a := v.json(x.method, x.path, x.body, &e); a.Status != x.status || x.field != "" && e.Error.Field != x.field {
			t.Errorf("%s %s: %d %+v, want %d and the field %q", x.method, x.path, a.Status, e.Error, x.status, x.field)
		}
	}
	v.as("l.costa")
	if a := v.json("POST", "/api/v1/reports", `{"type":"executive","title":"x","formats":["pdf"]}`, nil); a.Status != 403 {
		t.Errorf("a viewer made a report: %d", a.Status)
	}
}

func TestWordsOfReports(t *testing.T) {
	// Every section and every column has words, and none of them claims more
	// than a scan can.
	bannedWords := regexp.MustCompile(`(?i)\b(pci|compliant|compliance|certified|passed|safe|secure|clean)\b|\x{2014}`)
	for _, typ := range core.ReportTypes() {
		if reportAnswers[typ] == "" || reportTitles[typ] == "" {
			t.Errorf("%s has no words", typ)
		}
		for _, x := range core.ReportSections(typ) {
			if sectionTexts[x.Name] == "" || bannedWords.MatchString(sectionTexts[x.Name]) {
				t.Errorf("the section %s: %q", x.Name, sectionTexts[x.Name])
			}
		}
		if s := listSection[typ]; s != "" && !slices.ContainsFunc(core.ReportSections(typ), func(x core.ReportSection) bool { return x.Name == s }) {
			t.Errorf("%s has no section %s for its columns", typ, s)
		}
	}
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC) }
	for got, want := range map[string]string{fileSize(900): "900 bytes", fileSize(58 << 10): "58 KB", fileSize(1_468_006): "1.4 MB", span(now, at(18, 0), at(25, 0)): "18 to 25 Dec", span(now, time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC), at(25, 0)): "28 Sep to 25 Dec", contrastText(4.49): "4.4",
		lengthOf(30 * time.Minute): "30 minutes", lengthOf(8 * time.Hour): "8 hours", lengthOf(30 * 24 * time.Hour): "30 days", browserName("curl/8.5.0"): "curl", andMore([]string{"a", "b", "c"}, 3): "a, b and c"} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// TestLargePreview: nobody waits long for the form of a report, and a report can
// be made that is too large for a preview.
func TestLargePreview(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.PreviewLimit = 20 * time.Millisecond
	v.s.opts.Services.Reports = slowPreview{v.s.opts.Services.Reports}
	begin := time.Now()
	a := v.get("/reports/new?type=technical").has(t, 200, "This report has too many findings for a preview.", "It is made in the background", "What this report cannot tell", "Make the report")
	v.checkPage(a)
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("the form took %s", took)
	}
}

// A report has more formats than files: the others are made from its data.
func TestEveryFormatOfAReport(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	path := reportNamed("Fixes by owner", "2026-12-21", "Web")
	v.get(path).has(t, 200, "Other files can be made from the same data")
	for _, f := range []string{"html", "pdf", "xlsx", "csv", "json"} {
		if a := v.get(path + "/files/" + f); a.Status != 200 {
			t.Errorf("%s: status %d", f, a.Status)
		}
	}
}
