package web

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"html"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
	"provaset/internal/tools/webform"
)

// Tests of the area Reports: what somebody chooses stands in the preview, the numbers are those
// of the pages, and nothing of version 1 is lost.

func reportNamed(title, day, owner string) string {
	return "/reports/" + demo.ID("report", title+day+"/"+owner)
}

// TestReportsWalk goes along every link of the area.
func TestReportsWalk(t *testing.T) {
	pages := []string{"/reports", "/reports?type=work", "/reports?type=machine&file=docx", "/reports?type=proof&time=month", "/reports?type=data", "/reports?type=data&file=csv", "/reports?type=work&file=txt", "/reports?type=data&attacked=1&late=1&kind=update", "/reports?q=summary", "/reports?type=cve&for=CVE-2024-6387", "/reports/plans/new", "/reports/templates/new", "/settings/reports/brands", "/settings/reports/brands/new"}
	walk(t, pages, `^/(reports($|\?|/[a-z0-9]{26}$|/plans/|/templates/)|settings/reports)`)
}

// drawn is the text of the pages in the preview, as the eye reads it.
func (a answer) drawn() string {
	var out []string
	for _, m := range regexp.MustCompile(`<text\b[^>]*>([^<]*)</text>`).FindAllStringSubmatch(a.Body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return spaces.ReplaceAllString(strings.Join(out, " "), " ")
}

func (a answer) shows(t *testing.T, texts ...string) {
	t.Helper()
	page := a.drawn()
	for _, x := range texts {
		if !strings.Contains(page, x) {
			t.Errorf("%s: %q is not on the pages of the preview\n%.2400s", a.Path, x, page)
		}
	}
}

func (a answer) showsNot(t *testing.T, texts ...string) {
	t.Helper()
	page := a.drawn()
	for _, x := range texts {
		if strings.Contains(page, x) {
			t.Errorf("%s: %q is on the pages of the preview", a.Path, x)
		}
	}
}

// press sends the form of a page as a browser does, with one of its buttons and some fields
// filled in.
func (v *visitor) press(page answer, action, button string, fill url.Values) answer {
	v.t.Helper()
	for _, f := range webform.Parse(page.Body) {
		if !f.Sends(action) {
			continue
		}
		if err := f.Fill(fill); err != nil {
			v.t.Fatalf("%s: %v", page.Path, err)
		}
		if button != "" {
			name, value, _ := strings.Cut(button, "=")
			f.Values.Set(name, value)
		}
		return v.post(action, f.Values)
	}
	v.t.Fatalf("%s has no form that goes to %s", page.Path, action)
	return answer{}
}

// TestReportShowsWhatWasChosen: the kind, the contents, the machines and the kind of file
// stand in the preview, and a choice goes along to the next one.
func TestReportShowsWhatWasChosen(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports").has(t, 200, "Management summary", "Work list", "One machine", "Proof of fixes", "All data", "Make PDF", "Send it regularly", "Keep as template")
	a.shows(t, "16 vulnerabilities to fix, none is critical", "5 packages have no known update, 2 of them used in attacks", "Needs a decision", "Fix these first", "Machines not scanned")
	a.showsNot(t, "Who does what")
	if !strings.Contains(a.Body, `<button class="btn nojs" type="submit">`) {
		t.Error("without a script nothing shows the choice")
	}
	a = v.get("/reports?type=management&of=management&part=totals&part=who&file=pdf").has(t, 200, "1 page")
	a.shows(t, "Who does what", "S. Iyer", "Nobody yet")
	a.showsNot(t, "Fix these first", "Needs a decision")
	// Another kind has its own contents again, and its own best file.
	a = v.get("/reports?type=data&of=management&part=totals&file=pdf").has(t, 200, "Make Excel", "5 sheets", "CVEs", "Machines", "Waiting for the maker", "Scans", "Checks")
	if n := strings.Count(a.Body, `name="part"`); n != 8 {
		t.Errorf("All data has %d boxes", n)
	}
	v.get("/reports?type=data&of=data&part=open&file=csv").has(t, 200, "Make CSV", "1 file", "GNU C library is out of date")
	v.get("/reports?type=work&file=txt").has(t, 200, "Make Text", "16 tasks for 3 people and 1 team", "sudo apt-get install --only-upgrade nginx-common")
	v.get("/reports?type=work&file=docx").has(t, 200, "Make Word", "About ")

	// The machines of one owner, of a tag and one alone.
	a = v.get("/reports?type=work&on=owner:Web")
	a.shows(t, "web-01")
	a.showsNot(t, "db-replica-01")
	v.get("/reports?type=machine&on=machine:"+machineOf("web-01")).has(t, 200, "web-01").shows(t, "web-01", "Ubuntu 22.04", "Services and ports", "sshd")
	// What an ordinary account may not see is said in the report as on the page of the machine.
	v.get("/reports?type=machine&on=machine:"+machineOf("media-01")).has(t, 200).shows(t, "Likely sshd", "If no firewall stops it", "Who can reach it", "This account may not look into 4 of 4 programs")
	// Without a machine the first one stands there, and never an empty page.
	v.get("/reports?type=machine").shows(t, "Scanned today")
	// One severity, and what a link chose.
	a = v.get("/reports?type=work&sev=medium").has(t, 200, "Medium")
	a.shows(t, "5 tasks")
	a = v.get("/reports?type=data&file=pdf&attacked=1").has(t, 200, "Used in attacks")
	a.shows(t, "3 vulnerabilities")
	// The brand for the machines with a tag comes with them, and goes again, until somebody
	// chooses one.
	oriel, usual := brandNamed(t, v, "Oriel IT services"), brandNamed(t, v, "Fennmark")
	chosen := func(path, want string) {
		t.Helper()
		if a := v.get(path); !strings.Contains(a.Body, `value="`+want+`" selected`) {
			t.Errorf("%s has not the brand %s", path, want)
		}
	}
	chosen("/reports?type=work&on=tag:office", oriel)
	chosen("/reports?type=work&of=work&part=tasks&on=tag:office&was=&brand="+usual, oriel)
	chosen("/reports?type=work&of=work&part=tasks&on=owner:Web&was=tag:office&brand="+oriel, usual)
	chosen("/reports?type=work&of=work&part=tasks&on=tag:office&was=tag:office&brand="+usual, usual)
	// One for each owner.
	v.post("/reports", url.Values{"type": {"work"}, "of": {"work"}, "part": {"tasks"}, "on": {"each"}, "brand": {""}, "file": {"pdf"}}).has(t, 200, "reports are being made, one for each owner")
	// Nothing chosen is a problem that the page says, and no error.
	a = v.get("/reports?type=management&of=management").has(t, 422, "There is no preview.", "Choose at least one part.")
	v.checkPage(a)
	v.get("/reports?type=nonsense").has(t, 400)
	v.get("/reports?template="+demo.ID("template", "nobody has this")).has(t, 404)
}

// TestReportNumbers: a report says the same numbers as the pages (MUST-HOLD 4 and 23).
func TestReportNumbers(t *testing.T) {
	for _, opts := range []demo.Options{{}, {Size: demo.Small}, {Size: demo.One}, {Size: demo.Waiting}, {Hostile: true}, {AllRead: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v read=%v", opts.Size, opts.Hostile, opts.AllRead), func(t *testing.T) {
			v := visit(t, opts, "j.hale")
			ctx := demo.With(t.Context(), v.w)
			list, err := v.s.opts.Services.Vulnerabilities.List(ctx, v.who, core.VulnFilter{}, 1)
			if err != nil {
				t.Fatal(err)
			}
			n := list.Numbers
			all := make([]string, 0, 12)
			for _, x := range core.ReportSections(core.ReportManagement) {
				all = append(all, x.Name)
			}
			shown, err := v.s.opts.Services.Reports.Show(ctx, v.who, core.ReportDefinition{Type: core.ReportManagement, Title: "x", Formats: []core.ReportFormat{core.FormatXLSX}, Sections: all}, core.FormatXLSX)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, x := range shown.Tables {
				if x.Name == "Totals" {
					for _, r := range x.Rows {
						got[r[0]] = r[1]
					}
				}
			}
			for name, want := range map[string]int{"Critical": n.Severities.Critical, "High": n.Severities.High, "Medium": n.Severities.Medium, "Low": n.Severities.Low, "Info": n.Severities.Info, "To fix, all": n.ToFix, "Used in attacks": n.Attacked, "Late": n.Late, "Accepted": n.Accepted, "Waiting for the maker": n.Waiting} {
				if got[name] != strconv.Itoa(want) {
					t.Errorf("%s is %q in the report and %d on the page\n%v", name, got[name], want, got)
				}
			}
			home := v.get("/").text()
			if n.ToFix > 0 && !strings.Contains(shown.Says, strconv.Itoa(n.ToFix)) && !strings.Contains(shown.Says, strconv.Itoa(n.Severities.Critical)) {
				t.Errorf("the report opens with %q, the page has %d", shown.Says, n.ToFix)
			}
			if n.ToFix > 1 && !strings.Contains(home, num(n.ToFix)+" open") {
				t.Errorf("the dashboard does not say %d", n.ToFix)
			}
		})
	}
}

// TestReportSaysWhatWasNotRead: a machine without a scan is named, and nothing about it looks
// clean (MUST-HOLD 16 and 18).
func TestReportSaysWhatWasNotRead(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/reports").shows(t, "35 of 41 machines were scanned", "build-runner-07", "kiosk-lobby-01", "Never", "Login refused")
	// Without that part the last line names them.
	v.get("/reports?type=management&of=management&part=totals").shows(t, "Not scanned or not compared:", "build-runner-07")
	for _, name := range []string{"kiosk-lobby-01", "dr-standby-01"} {
		a := v.get("/reports?type=machine&on=machine:" + machineOf(name))
		a.shows(t, name)
		if x := a.drawn(); !regexp.MustCompile(`(?i)not scanned|never|no scan`).MatchString(x) || regexp.MustCompile(`(?i)nothing to fix|nothing is open`).MatchString(x) {
			t.Errorf("%s: %s", name, x)
		}
	}
	// Before the first scan nobody looked: that is no time without a fix.
	v.get("/reports?type=proof&time=quarter").shows(t, "1 July to 30 September 2026", "The first scan was on 14 September 2026")
	// What the severity was rated stays, whatever the answer is: this machine is protected.
	v.get("/reports?type=cve&for=CVE-2024-6387").shows(t, "CVE-2024-6387: 8 machines have it, 9 not known", "bastion-02", "Protected", "High.")
}

// TestReportFromOtherPages: a report about one thing begins on the page of it.
func TestReportFromOtherPages(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	to := v.get("/cve/CVE-2024-6387").href(t, "/reports?type=cve")
	v.get(to).has(t, 200, "One CVE").shows(t, "What to do", "Has it", "Does not have it")
	list, err := v.s.opts.Services.Vulnerabilities.List(demo.With(t.Context(), v.w), v.who, core.VulnFilter{}, 1)
	if err != nil || len(list.Items) == 0 {
		t.Fatal(err)
	}
	to = v.get(vulnHref(list.Items[0].Key)).href(t, "/reports?type=vulnerability")
	a := v.get(to).has(t, 200, "One vulnerability", core.Visible(list.Items[0].Title, 80))
	a.shows(t, "The fix", "Does it apply here")
	if strings.Contains(a.Body, `name="on"`) {
		t.Error("a report about one vulnerability asks for machines")
	}
	// A machine leads to the report about it, with the same number to fix.
	to = v.get("/machines/"+demo.ID("machine", "db-replica-01")).href(t, "/reports?type=machine")
	v.get(to).has(t, 200, "All about it").shows(t, "db-replica-01", "2 to fix")
	v.get("/tasks/calendar").has(t, 200, "Tasks for each person")
	// The filter of a list goes along: the work of one person, and the data of the rest.
	to = v.get("/vulnerabilities?who="+demo.ID("user", "s.iyer")).href(t, "/reports?type=work")
	v.get(to).has(t, 200, "Tasks for each person").shows(t, "2 tasks", "S. Iyer")
	to = v.get("/vulnerabilities?who=me").href(t, "/reports?type=work")
	v.get(to).shows(t, "1 task", "J. Hale")
	to = v.get("/vulnerabilities?owner=Web&sev=high&more=attacked").href(t, "/reports?")
	a = v.get(to).has(t, 200, "Used in attacks", "Make Excel")
	if !strings.Contains(a.Body, `value="owner:Web" selected`) || !strings.Contains(a.Body, `value="high" selected`) {
		t.Errorf("%s does not carry the filter", to)
	}
	v.as("l.costa")
	for _, path := range []string{"/cve/CVE-2024-6387", vulnHref(list.Items[0].Key)} {
		v.get(path).hasNot(t, "Make a report")
	}
}

// TestReportIsMade follows a report from the page to its files.
func TestReportIsMade(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	form := url.Values{"type": {"work"}, "of": {"work"}, "on": {"owner:Web"}, "who": {""}, "sev": {""}, "part": {"tasks", "steps"}, "brand": {""}, "file": {"xlsx"}}
	a := v.send("POST", "/reports", strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"})
	to := a.Header.Get("Location")
	if a.Status != 303 || !strings.HasPrefix(to, "/reports/") {
		t.Fatalf("%d %s\n%s", a.Status, to, a.text())
	}
	for range 10 {
		a = v.get(to)
	}
	a.has(t, 200, "Work list, Web", "Excel, ", "Made by", "J. Hale", "Last scan", "Machines", "Kept until", "Make it again", "Delete", "It cannot be brought back.")
	v.checkPage(a)
	if f := v.get(to + "/files/xlsx"); f.Status != 200 || f.Header.Get("Content-Type") != core.FormatXLSX.ContentType() || !regexp.MustCompile(`filename="work-list-2026-12-25-R-[A-Z0-9]+\.xlsx"`).MatchString(f.Header.Get("Content-Disposition")) {
		t.Errorf("the file: %d %v", f.Status, f.Header)
	}
	// A kind of file that nobody has asked for is made from the same data.
	if f := v.get(to + "/files/pdf"); f.Status != 200 || !strings.HasPrefix(f.Body, "%PDF-") {
		t.Errorf("the PDF: %d", f.Status)
	}
	// Several lists with commas are an archive, and it says so.
	if f := v.get(to + "/files/csv"); f.Status != 200 || f.Header.Get("Content-Type") != core.FormatZIP.ContentType() && !strings.HasPrefix(f.Header.Get("Content-Type"), "text/csv") {
		t.Errorf("CSV: %d %v", f.Status, f.Header)
	} else if f.Header.Get("Content-Type") == core.FormatZIP.ContentType() {
		if _, err := zip.NewReader(strings.NewReader(f.Body), int64(len(f.Body))); err != nil || !strings.Contains(f.Header.Get("Content-Disposition"), ".zip") {
			t.Errorf("the archive: %v %v", err, f.Header)
		}
	}
	v.get(to+"/files/exe").has(t, 404)
	v.post(to, url.Values{"action": {"keep"}}).has(t, 200, "Kept until somebody deletes it", "Somebody deletes it")
	v.post(to, url.Values{"action": {"release"}}).has(t, 200, "Kept until ")
	v.post(to, url.Values{"action": {"nonsense"}}).has(t, 400)
	v.get("/reports").has(t, 200, "Work list, Web")
	// What is wrong stands on the page, with everything that was chosen.
	form.Del("part")
	v.post("/reports", form).has(t, 422, "No report was made.", "Choose at least one part.")

	failed := reportNamed("Everything about the edge machines", "2026-12-23", "")
	v.get(failed).has(t, 200, "This report was not made", "took longer than the console allows", "Make it again")
	busy := reportNamed("Work list, Web", "2026-12-25", "")
	a = v.get(busy).has(t, 200, "The report is being made", "Take the data", "Cancel")
	if !strings.Contains(a.Body, "data-follow") {
		t.Error("the page of a report in the making does not ask again")
	}
	v.as("l.costa")
	a = v.get(to).has(t, 200, "Work list, Web")
	a.hasNot(t, "Make it again", "Keep for ever", "Delete")
	v.post(to, url.Values{"action": {"delete"}}).has(t, 403)
	v.post("/reports", form).has(t, 403)
	v.get("/reports").has(t, 200, "Made before", "All data").hasNot(t, "Make PDF", "Templates", "Sent regularly 5")
	v.as("j.hale")
	v.post(to, url.Values{"action": {"delete"}}).has(t, 200, "Deleted")
	v.get(to).has(t, 404)
}

// TestReportsOfBefore: what version 1 made opens, with its pages, its files and its archive.
func TestReportsOfBefore(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	v.get(reportNamed("What to install, and where", "2026-11-18", "")).has(t, 200, "What to install, and where", "PDF, ", "Excel, ", "HTML, ", "CSV, ", "More files")
	v.get(reportNamed("Evidence of the quarter", "2026-10-01", "")).has(t, 200, "In the archive", "manifest.json", "ZIP, ")
	path := reportNamed("Fixes by owner", "2026-12-21", "Web")
	for _, f := range []string{"html", "pdf", "xlsx", "csv", "json", "docx", "txt", "pptx", "md"} {
		if a := v.get(path + "/files/" + f); a.Status != 200 {
			t.Errorf("%s: status %d", f, a.Status)
		}
	}
	v.as("j.hale")
	v.get(reportNamed("Fixes by owner", "2026-12-21", "Workplace")).has(t, 200, "Fixes by owner, Workplace", "Not delivered", "550 5.1.1 User unknown")
	// Nobody has to choose again to make the same report, in the kind of today.
	a := v.get("/reports?again="+strings.TrimPrefix(reportNamed("What to install, and where", "2026-11-18", ""), "/reports/")).has(t, 200, "What to install, and where", "Made before", "Steps and commands")
	if !strings.Contains(a.Body, `class="th t-work"`) || strings.Contains(a.Body, "findings are exposed") {
		t.Error("it is not a work list")
	}
}

// TestTemplatesOfBefore: every template that version 1 can have is there, opens, and stays
// what it was when somebody only gives it another name.
func TestTemplatesOfBefore(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	ctx := demo.With(t.Context(), v.w)
	reports := v.s.opts.Services.Reports
	old := map[core.ReportType]core.ReportTemplate{}
	for _, typ := range core.AllReportTypes() {
		if typ == core.ReportCustom || typ.Counted() {
			continue
		}
		def := core.ReportDefinition{Type: typ, Title: "Old " + string(typ), Formats: core.ReportFormats(typ)[:1], Period: core.DefaultPeriod(typ), Handling: "Only for us"}
		if typ == core.ReportBrief {
			def.CVE = "CVE-2024-6387"
		}
		if typ == core.ReportTechnical {
			def.Priorities, def.Scope.Tags = []model.Level{model.LevelHigh}, []string{"web", "office"}
		}
		x, err := reports.SaveTemplate(ctx, v.who, core.ReportTemplate{Name: "Kept " + string(typ), Definition: def})
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		old[typ] = x
	}
	page := v.get("/reports").has(t, 200, "Templates")
	for typ, x := range old {
		if !strings.Contains(page.Body, `value="template:`+x.ID+`"`) {
			t.Errorf("the template of the type %s is not on the page", typ)
		}
		a := v.get("/reports?type=template:"+x.ID).has(t, 200, "Kept "+string(typ), "Change the template")
		v.checkPage(a)
		if a.drawn() == "" && !strings.Contains(a.Body, `class="xl"`) {
			t.Errorf("%s has no preview", typ)
		}
		edit := "/reports/templates/" + x.ID
		v.press(v.get(edit).has(t, 200, "Kept "+string(typ)), edit, "", url.Values{"name": {"Still " + string(typ)}}).has(t, 200, "Saved")
		now, err := reports.Template(ctx, v.who, x.ID)
		if err != nil || now.Name != "Still "+string(typ) || now.Definition.Type != typ || !slices.Equal(now.Definition.Formats, x.Definition.Formats) {
			t.Errorf("%s became %+v, %v", typ, now.Definition, err)
		}
	}
	v.get("/reports?type=template:"+old[core.ReportTechnical].ID).has(t, 200, "High", "web and office")
}

// TestReportTemplates keeps a choice under a name, changes it and takes it away.
func TestReportTemplates(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/reports/templates/new?type=proof&of=proof&part=fixed&part=dates&time=quarter&file=docx&on=tag:web&brand=").has(t, 200, "Keep as template", "Proof of fixes", "Fixes with date and check and Due dates kept", "Word")
	a = v.press(a, "/reports/templates", "", url.Values{"name": {"For the audit"}}).has(t, 200, "Saved", "For the audit", "The quarter before", "Make Word")
	id := regexp.MustCompile(`value="(template:[a-z0-9]+)" checked`).FindStringSubmatch(a.Body)
	if id == nil {
		t.Fatal("the new template is not the one that is open")
	}
	if !strings.Contains(a.Body, `value="tag:web" selected`) {
		t.Error("the machines of the template are not chosen")
	}
	v.press(v.get("/reports/templates/new?type=work"), "/reports/templates", "", url.Values{"name": {"For the audit"}}).has(t, 422, "Nothing was saved.", "For the audit")
	// A template that a plan uses is not deleted, and the page says which plan.
	used := "/reports/templates/" + demo.ID("template", "Fixes for an owner")
	v.press(v.get(used), used+"/delete", "action=delete", nil).has(t, 409, "Nothing was deleted.", "Fixes by owner")
	edit := strings.Replace(id[1], "template:", "/reports/templates/", 1)
	// Two people at once: the second one is asked.
	first, second := v.get(edit), v.get(edit)
	v.press(first, edit, "", url.Values{"name": {"For the auditor"}}).has(t, 200, "Saved")
	v.press(second, edit, "", url.Values{"name": {"Mine"}}).has(t, 409, "Nothing was saved.")
	v.press(v.get(edit), edit+"/delete", "action=delete", nil).has(t, 200, "Deleted")
	v.get(edit).has(t, 404)
}

// TestReportPlans: a plan says when, to whom, and in clear words when nobody got it.
func TestReportPlans(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/reports").has(t, 200, "Sent regularly 5", "Every Monday, 07:30 Berlin", "1 of 6 not delivered", "First day of each quarter, 05:00 Berlin", "After each scan Legacy, once a month", "Delivered 25 Dec", "Switched off", "Mail to operations", "Nobody")
	fixes := "/reports/plans/" + demo.ID("plan", "Fixes by owner")
	page := v.get(fixes).has(t, 200, "Last time", "1 of 6 not delivered", "Fixes by owner, Workplace", "Not delivered", "550 5.1.1 User unknown", "Send now")
	// Nothing but the day changes, and everything else of a plan of before stays.
	ctx := demo.With(t.Context(), v.w)
	before, err := v.s.opts.Services.Reports.Plan(ctx, v.who, demo.ID("plan", "Fixes by owner"))
	if err != nil {
		t.Fatal(err)
	}
	v.press(page, fixes, "", url.Values{"when": {"weekly:3"}}).has(t, 200, "Saved", "The next one is sent on 30 December")
	after, err := v.s.opts.Services.Reports.Plan(ctx, v.who, before.ID)
	if err != nil || after.TemplateID != before.TemplateID || after.Cadence.Weekdays[0] != time.Wednesday || after.Cadence.Zone != before.Cadence.Zone || !slices.Equal(after.Destinations, before.Destinations) {
		t.Errorf("the plan was %+v and is %+v, %v", before, after, err)
	}
	stale := v.get(fixes)
	v.press(v.get(fixes), fixes, "", url.Values{"at": {"09:15"}}).has(t, 200, "Saved")
	v.press(stale, fixes, "", url.Values{"at": {"10:45"}}).has(t, 409, "Nothing was saved.")
	v.press(v.get(fixes), fixes, "do=off", nil).has(t, 200, "Switched off", "Switch on")
	v.press(v.get(fixes), fixes, "do=on", nil).has(t, 200, "Switched on")
	v.post(fixes+"/run", nil).has(t, 200, "6 reports are being made, one for each owner")

	// From the page Reports to a new plan, with what was chosen there.
	page = v.get("/reports/plans/new?type=work&of=work&part=tasks&on=owner:Web&file=xlsx&brand=").has(t, 200, "Send a report regularly", "Every Monday", "Mail to management")
	board := demo.ID("destination", "Mail to management")
	a := v.press(page, "/reports/plans", "", url.Values{"when": {"monthly:-1"}, "to": {board}, "zone": {"Europe/Berlin"}})
	a.has(t, 200, "Saved", "Work list, Web")
	list, err := v.s.opts.Services.Reports.Plans(ctx, v.who, core.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list.Items, func(x core.ReportPlan) bool { return x.Name == "Work list, Web" })
	if i < 0 {
		t.Fatalf("the plan is not there: %+v", list.Items)
	}
	x := list.Items[i]
	if x.Cadence == nil || x.Cadence.Day != core.LastDay || x.Definition.Type != core.ReportWork || !slices.Equal(x.Definition.Sections, []string{core.PartTasks}) || !slices.Equal(x.Definition.Scope.Owners, []string{"Web"}) || !slices.Equal(x.Destinations, []string{board}) || x.Definition.Formats[0] != core.FormatXLSX {
		t.Errorf("the plan is %+v", x)
	}
	v.press(page, "/reports/plans", "", url.Values{"to": {board}}).has(t, 422, "Nothing was saved.", "Work list, Web")
	v.press(page, "/reports/plans", "", url.Values{"name": {"Broken"}, "at": {"half past"}, "zone": {"Nowhere/Land"}}).has(t, 422, "Nothing was saved.")
	id := "/reports/plans/" + x.ID
	v.get("/reports?plan="+x.ID).has(t, 200, "Use it for the plan", "Sent regularly")
	v.press(v.get(id), id+"/delete", "action=delete", nil).has(t, 200, "Deleted")
	v.get(id).has(t, 404)

	small := visit(t, demo.Options{Size: demo.Small}, "j.hale")
	small.get("/reports/plans/new").has(t, 200, "No mail address is set up yet.")
}

// TestReportBrands: the preview is the first page as it comes out, and a colour that nobody
// can read is refused.
func TestReportBrands(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/settings/reports/brands").has(t, 200, "Fennmark", "New reports, 2 templates and 5 plans", "Oriel IT services").hasNot(t, "Mark of new reports")
	id := "/settings/reports/brands/" + demo.ID("brand", "Fennmark")
	a := v.get(id).has(t, 200, "First page")
	a.shows(t, "Fennmark", "Prepared by Operations", "Fennmark Operations", "16 vulnerabilities to fix")
	logo := v.get("/settings/reports/brands/logo/" + demo.ID("brand", "Fennmark"))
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
	a = send(id, map[string]string{"name": "Fennmark", "by": "Night <b>shift</b>", "colour": "#5fb8c9"}, nil)
	a.has(t, 400, "Nothing was saved.", "can be read on white.")
	if !strings.Contains(a.Body, `value="Night &lt;b&gt;shift&lt;/b&gt;"`) {
		t.Error("what was typed is gone")
	}
	v.checkPage(a)
	better := regexp.MustCompile(`#[0-9a-f]{6} can be read on white`).FindString(a.text())
	if better == "" {
		t.Fatal("no darker colour is proposed")
	}
	if c, err := core.ContrastToWhite(better[:7]); err != nil || c < core.MinAccentContrast || c > 5.2 {
		t.Errorf("the proposed colour %s has the contrast %v", better[:7], c)
	}
	// Looking at it stores nothing.
	png, err := os.ReadFile("testdata/logo-oriel.png")
	if err != nil {
		t.Fatal(err)
	}
	a = send(id, map[string]string{"name": "Another", "colour": "#123456", "foot": "Made for Another", "do": "preview"}, png).has(t, 200)
	a.shows(t, "Another", "Made for Another")
	if !strings.Contains(a.Body, "data-new-logo") || !strings.Contains(a.Body, "#123456") {
		t.Error("the preview has not the new picture or the new colour")
	}
	v.get(id).has(t, 200, "Fennmark")
	send(id, map[string]string{"name": "Fennmark", "colour": "#0a6b80"}, []byte("<svg onload=alert(1)>")).has(t, 400, "The logo must be a PNG or a JPEG picture.")
	send("/settings/reports/brands", map[string]string{"name": "New one", "colour": "#0a6b80", "default": "1"}, png).has(t, 200, "Saved", "New one")
	if n := strings.Count(v.get("/settings/reports/brands").text(), "New reports"); n != 1 {
		t.Errorf("%d brands are the one of new reports", n)
	}
	if a := v.get("/reports"); !strings.Contains(a.Body, `value="`+brandNamed(t, v, "New one")+`" selected`) {
		t.Error("a new report has not the brand of new reports")
	}
	send("/settings/reports/brands", map[string]string{"name": "new one", "colour": "#0a6b80"}, nil).has(t, 400, "Another brand has the name")
	send(id, map[string]string{"name": "Fennmark", "colour": "red"}, nil).has(t, 400, "Write the colour as #")
	v.press(v.get(id), id+"/delete", "action=delete", nil).has(t, 409, "Nothing was deleted.", "still used by the template")
	if a := send(id, map[string]string{"name": strings.Repeat("x", LogoMaxBody)}, nil); a.Status != 413 {
		t.Errorf("a form over the limit: %d", a.Status)
	}

	// What an admin decides for all reports.
	v.as("m.okafor")
	v.s.opts.ReportDays = 400
	a = v.get("/settings/reports/brands").has(t, 200, "Mark of new reports", "Keep reports", "400 days", "Files by mail may go to")
	v.press(a, "/settings/reports", "", url.Values{"mark": {"Confidential"}, "keep": {"730"}, "dom": {"@Fennmark.example, oriel.example"}}).has(t, 200, "Saved", "Two years")
	v.get("/reports").shows(t, "Confidential")
	v.press(a, "/settings/reports", "", url.Values{"mark": {"None"}}).has(t, 409, "Nothing was saved.")
	v.press(v.get("/settings/reports/brands"), "/settings/reports", "", url.Values{"dom": {"no domain"}}).has(t, 422, "Nothing was saved.")
}

func brandNamed(t *testing.T, v *visitor, name string) string {
	t.Helper()
	list, err := v.s.opts.Services.Reports.Brands(demo.With(t.Context(), v.w), v.who, core.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range list.Items {
		if b.Name == name {
			return b.ID
		}
	}
	return ""
}

// TestOldReportAddresses: an address of version 1 opens the same choice.
func TestOldReportAddresses(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	web := machineOf("web-01")
	for from, to := range map[string]string{
		"/reports/new": "/reports", "/reports/new?type=executive": "/reports?type=management", "/reports/new?type=technical&machine=" + web: "/reports?on=machine%3A" + web + "&type=machine", "/reports/draft?type=technical&machine=web-01": "/reports?on=machine%3A" + web + "&type=machine", "/reports/draft?type=technical&machine=gone-99": "/reports?type=machine",
		"/reports/new?type=closed":                "/reports?type=proof",
		"/reports/new?type=remediation&owner=Web": "/reports?on=owner%3AWeb&type=work", "/reports/new?type=changes": "/reports", "/reports/new?template=" + demo.ID("template", "Board, one page"): "/reports?type=template%3A" + demo.ID("template", "Board, one page"),
		"/reports/builder?report=abc": "/reports?type=again%3Aabc", "/reports/new?plan=" + demo.ID("plan", "Fixes by owner"): "/reports/plans/" + demo.ID("plan", "Fixes by owner"), "/reports/basket": "/reports", "/reports/plans": "/reports#plans", "/settings/reports": "/settings/reports/brands",
		"/reports/new?type=brief&cve=CVE-2024-6387": "/reports?for=CVE-2024-6387&type=cve",
	} {
		if a := v.send("GET", from, nil, nil); a.Status != 301 || a.Header.Get("Location") != to {
			t.Errorf("%s leads to %q with %d, want %q", from, a.Header.Get("Location"), a.Status, to)
		}
	}
}

// slowShow is a service that needs longer for a preview than anybody waits.
type slowShow struct{ core.Reports }

func (slowShow) Show(ctx context.Context, _ core.Principal, _ core.ReportDefinition, _ core.ReportFormat) (core.ReportPreview, error) {
	<-ctx.Done()
	return core.ReportPreview{}, ctx.Err()
}

// TestLargePreview: nobody waits long for the page, and a report can be made that is too large
// for a preview.
func TestLargePreview(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.PreviewLimit = 20 * time.Millisecond
	v.s.opts.Services.Reports = slowShow{v.s.opts.Services.Reports}
	a := v.get("/reports?type=data").has(t, 200, "This report is too large to show here. It can be made.", "Make Excel")
	v.checkPage(a)
}

func TestWordsOfReports(t *testing.T) {
	// No part of a report claims more than a scan can.
	bannedWords := regexp.MustCompile(`(?i)\b(pci|compliant|compliance|certified|passed|safe|secure|clean|finding|findings|verdict|exposed)\b|\x{2014}`)
	for _, typ := range append(core.ReportKinds(), core.ReportThing, core.ReportFlaw) {
		if core.ReportTypeLabel(typ) == "" || kindCards[typ][0] == "" {
			t.Errorf("%s has no words", typ)
		}
		for _, x := range core.ReportSections(typ) {
			if x.Title == "" || bannedWords.MatchString(x.Title) {
				t.Errorf("the part %s: %q", x.Name, x.Title)
			}
		}
		for _, f := range fileFormats {
			if !slices.Contains(core.ReportFormats(typ), f) {
				t.Errorf("%s has no file %s", typ, f)
			}
		}
	}
	at := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC) }
	for got, want := range map[string]string{fileSize(900): "900 bytes", fileSize(58 << 10): "58 KB", fileSize(1_468_006): "1.4 MB", fileSize(31 << 30): "31.0 GB", span(now, at(18, 0), at(25, 0)): "18 to 25 Dec", span(now, time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC), at(25, 0)): "28 Sep to 25 Dec",
		lengthOf(30 * time.Minute): "30 minutes", lengthOf(8 * time.Hour): "8 hours", lengthOf(30 * 24 * time.Hour): "30 days", browserName("curl/8.5.0"): "curl", andMore([]string{"a", "b", "c"}, 3): "a, b and c", column(0): "A", column(25): "Z", column(26): "AA", keepWords(730): "2 years", keepWords(400): "400 days"} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestOfficeAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var list core.List[core.Report]
	if v.json("GET", "/api/v1/reports?limit=1", "", &list); len(list.Items) != 1 || list.Next == "" {
		t.Fatalf("%d reports, next %q", len(list.Items), list.Next)
	}
	list = core.List[core.Report]{}
	v.json("GET", "/api/v1/reports?type=changes&limit=1", "", &list)
	if len(list.Items) != 1 || list.Items[0].Outline == nil {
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
