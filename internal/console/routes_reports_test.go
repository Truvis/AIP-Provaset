package console

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"image"
	"image/png"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// reportsAndMessages makes reports in every format, plans one, and sends
// messages to a server whose certificate nobody knows.
func reportsAndMessages(t *testing.T, c *client, machine, schedule string) {
	t.Helper()
	ready := func(id string) {
		t.Helper()
		eventually(t, "the report", func() bool {
			r := c.want("/api/v1/reports/" + id)
			if text(r, "state") == "failed" {
				t.Fatalf("the report failed: %v", r)
			}
			return text(r, "state") == "ready"
		})
	}
	c.page("/reports", "There is no report yet")
	blank := c.page("/reports/new?type=technical&machine=" + machine)
	blank.submit("/reports", url.Values{"title": {""}, "zone": {"Moon/Crater"}}, 400, "").has("2 fields need a look: the title and the time zone")
	draft := blank.submit("/reports", url.Values{"do": {"preview"}}, 200, "").has("What it will hold 1 finding is exposed on 1 of 1 machine.").find(`"(/reports/draft\?[^"]+)"`)
	if a := c.send("GET", draft, "", nil); a.status != 200 || !strings.Contains(string(a.body), "web-01") {
		t.Errorf("the draft: %d %s", a.status, a.main())
	}
	a := blank.submit("/reports", url.Values{"format": {"pdf", "html"}}, 303, "/reports/"+anID)
	id := a.id()
	a.follow("Findings of web-01, in detail")
	ready(id)
	c.page("/reports/"+id, "1 finding is exposed on 1 of 1 machine", "3 pages, A4", "Nobody got this report from Provaset")
	for format, begins := range map[string]string{"pdf": "%PDF-", "html": "<!doctype html>", "csv": "report_id,", "xlsx": "PK", "json": "{"} {
		a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil)
		if a.status != 200 || !strings.HasPrefix(strings.ToLower(string(a.body)), strings.ToLower(begins)) || a.header.Get("Provaset-SHA256") != fmt.Sprintf("%x", sha256.Sum256(a.body)) ||
			!strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %v %.60q", format, a.status, a.header, a.body)
		}
	}
	c.page("/reports/"+id).submit("/reports/"+id, url.Values{"action": {"keep"}}, 303, "/reports/"+id)
	c.page("/reports", "1 report the newest first")
	c.want("/api/v1/reports")
	one := text(c.call("POST", "/api/v1/reports", map[string]any{"type": "executive", "title": "Summary", "formats": []string{"html"}}, 201), "reports.0.id")
	ready(one)
	if a := c.send("GET", "/api/v1/reports/"+one+"/files/html", "", nil); a.status != 200 {
		t.Errorf("a file through the API: %d", a.status)
	}
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{"keep": true}, 200)
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{}, 400)
	c.page("/reports").submit("/reports/selection", url.Values{"report": {one}, "do": {"keep"}}, 303, "/reports")
	zip := c.page("/reports").submit("/reports/selection", url.Values{"report": {one, id}, "do": {"zip"}}, 200, "")
	if !bytes.HasPrefix(zip.body, []byte("PK")) {
		t.Errorf("two reports in one file: %v %.100q", zip.header, zip.body)
	}
	if a := c.send("DELETE", "/api/v1/reports/"+one, "", nil); a.status != 204 {
		t.Errorf("deleting a report: %d %s", a.status, a.body)
	}

	// A brand with a logo, a template with the brand, a plan with the template.
	blank = c.page("/reports/brands/new")
	blank.submit("/reports/brands", url.Values{"name": {"Fennmark"}, "colour": {"yellow"}}, 400, "").has("The brand was not saved", "Write the colour as # and six digits")
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	made := blank.submit("/reports/brands", url.Values{"name": {"Fennmark"}, "colour": {"#1f4e79"}}, 303, "/reports/brands/"+anID, upload{"logo", "logo.png", logo.Bytes()})
	brand := made.id()
	made.follow("The brand Fennmark is saved")
	c.page("/reports/brands", "There is no template yet", "Fennmark")
	if a := c.send("GET", "/settings/reports/brands/logo/"+brand, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo: %d %v", a.status, a.header)
	}
	c.page("/reports/brands/"+brand).submit("/reports/brands/"+brand, url.Values{"foot": {"Internal"}, "nologo": {"1"}}, 303, "/reports/brands/"+brand)
	if a := c.send("GET", "/settings/reports/brands/logo/"+brand, "", nil); a.status != 404 {
		t.Errorf("a removed logo: %d", a.status)
	}
	blank = c.page(c.page("/reports/templates").find(`"(/reports/templates/new\?[^"]*remediation[^"]*)"`), "Remediation plan")
	blank.submit("/reports/templates", url.Values{"name": {""}}, 400, "").has("The template was not saved")
	made = blank.submit("/reports/templates", url.Values{"name": {"Fixes for an owner"}, "brand": {brand}, "format": {"pdf"}}, 303, "/reports/templates/"+anID)
	template := made.id()
	made.follow("The template Fixes for an owner is saved")
	c.want("/api/v1/report-templates")
	c.page("/reports/templates/"+template).submit("/reports/templates/"+template, nil, 303, ".*")
	c.page("/reports/brands/"+brand, "1 template uses it").submit("/reports/brands/"+brand, url.Values{"do": {"delete"}}, 409, "").has("Nothing was deleted", "Fixes for an owner")

	// Plans.
	if a := c.send("POST", "/reports/plans", "application/x-www-form-urlencoded", strings.NewReader("type=executive")); a.status != 400 {
		t.Errorf("a plan without a name: %d %s", a.status, a.main())
	}
	plan := c.page("/reports/new?when=plan&template="+template, "From the template Fixes for an owner")
	plan.submit("/reports", url.Values{"when": {"plan"}, "pname": {""}}, 400, "").has("1 field needs a look: the name of the planned report")
	after := plan.submit("/reports", url.Values{"when": {"plan"}, "every": {"after"}, "after": {schedule}, "pname": {"After the nightly scan"}}, 303, "/reports/plans/"+anID).id()
	c.page("/reports/plans/"+after, "It runs when the scan of the schedule has ended")
	monthly := c.page("/reports/new?type=executive").submit("/reports", url.Values{"when": {"plan"}, "every": {"month"}, "mday": {"1"}, "time": {"07:00"}, "pname": {"Every month"}, "period": {"month"}, "format": {"html"}}, 303, "/reports/plans/"+anID)
	to := "/reports/plans/" + monthly.id()
	next := time.Now().UTC()
	if next = time.Date(next.Year(), next.Month(), 1, 7, 0, 0, 0, time.UTC); !next.After(time.Now()) {
		next = next.AddDate(0, 1, 0)
	}
	monthly.follow("The report Every month is planned", next.Format("2 January"))
	c.page("/reports/plans", "Two of 2 are on")
	c.page(to).submit(to, url.Values{"do": {"off"}}, 303, to)
	c.page(to, "Switch on").submit(to, url.Values{"do": {"on"}}, 303, to)
	c.page(c.page(to).find(`"(/reports/new\?plan=[^"]*)"`)).submit(to, url.Values{"time": {"08:00"}}, 303, to)
	run := c.page(to).submit(to+"/run", nil, 303, "/reports/"+anID)
	ready(run.id())
	c.want("/api/v1/report-plans")
	ready(text(c.call("POST", "/api/v1"+strings.Replace(to, "/reports/plans", "/report-plans", 1)+"/run", nil, 201), "reports.0.id"))
	c.page(to, "Earlier runs").submit(to+"/delete", nil, 303, "/reports/plans")
	c.page("/reports/templates/"+template, "Not possible while a plan uses it") // the other one does
	refused := c.send("POST", "/reports/templates/"+template, "application/x-www-form-urlencoded", strings.NewReader("do=delete"), "Origin", c.r.cfg.Server.PublicURL.String())
	if refused.has("Nothing was deleted", "After the nightly scan"); refused.status != 409 {
		t.Errorf("a template that a plan uses: %d", refused.status)
	}
	c.page("/reports/plans/"+after).submit("/reports/plans/"+after+"/delete", nil, 303, "/reports/plans")
	if a := c.send("POST", "/reports/templates/"+template+"/delete", "application/x-www-form-urlencoded", nil); a.status != 303 {
		t.Errorf("deleting a template: %d %s", a.status, a.main())
	}
	if a := c.send("POST", "/reports/brands/"+brand+"/delete", "application/x-www-form-urlencoded", nil); a.status != 303 {
		t.Errorf("deleting a brand: %d %s", a.status, a.main())
	}
	customReport(t, c, machine, id, ready)
	mail := c.page("/settings/reports")
	mail.submit("/settings/reports", url.Values{"dom": {"not a domain"}}, 400, "").has("Nothing was changed", "is no mail domain")
	mail.submit("/settings/reports", url.Values{"dom": {"example.com\nexample.org"}}, 303, "/settings/reports").follow("Reports can go as a file to example.com, example.org")

	// Messages.
	hook := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(hook.Close)
	hook.Config.ErrorLog = log.New(io.Discard, "", 0)
	c.page("/settings/notifications/new?kind=smtp").submit("/settings/notifications", url.Values{"name": {"Mail"}, "srv": {"mail example"}, "from": {"nobody"}, "to": {"x"}}, 400, "").has("Nothing was saved")
	blank = c.page("/settings/notifications/new?kind=webhook")
	blank.submit("/settings/notifications", url.Values{"name": {"Chat"}, "url": {"http://127.0.0.1/"}}, 400, "").has("2 fields need a look: the address and the secret")
	made = blank.submit("/settings/notifications", url.Values{"name": {"Chat"}, "url": {hook.URL + "/hook"}, "sec": {"a shared key of enough letters"}, "event-report-ready": {"now"}, "event-finding-exposed": {"daily"}}, 303, "/settings/notifications/"+anID)
	to = "/settings/notifications/" + made.id()
	made.follow("Chat is added", "No message")
	c.page(to).submit(to, url.Values{"name": {"Chat room"}}, 303, to) // an empty secret keeps what is stored
	tried := c.page(to).submit(to+"/test", nil, 303, to).follow("The test message did not arrive", "signed by nobody whom this console trusts", "Given up after 1 try")
	if strings.Contains(tried.text, "trusts..") {
		t.Error("two full stops after what the server said")
	}
	c.page("/settings/notifications", "does not accept messages now").submit("/settings/notifications", url.Values{"at": {"08:30"}, "zone": {"Europe/Berlin"}}, 303, "/settings/notifications")
	if a := c.page("/settings/notifications"); !strings.Contains(string(a.body), `value="08:30"`) {
		t.Errorf("the time of the daily summary: %s", a.main())
	}
	// A report that is ready is a reason for a message, and that fails as well.
	ready(text(c.call("POST", "/api/v1/reports", map[string]any{"type": "coverage", "title": "Coverage", "formats": []string{"html"}}, 201), "reports.0.id"))
	eventually(t, "the message about the report", func() bool { return strings.Contains(string(c.page(to).body), `action="`+to+`/resend"`) })
	c.page(to, "The report “Coverage” is ready").submit(to+"/resend", nil, 303, to).follow("The message is sent again")
	c.page(to).submit(to, url.Values{"do": {"delete"}}, 303, "/settings/notifications")
	if a := c.send("POST", to+"/delete", "application/x-www-form-urlencoded", nil); a.status != 404 {
		t.Errorf("deleting what is deleted: %d", a.status)
	}
}

// customReport collects a basket from the lists, and makes, saves, copies and
// plans a report of its own parts, through the API and in the builder. The pages
// for the nine types must neither show such a report wrongly nor take its parts
// away.
func customReport(t *testing.T, c *client, machine, technical string, ready func(id string)) {
	t.Helper()
	finding := text(c.want("/api/v1/findings?limit=1"), "items.0.id")
	send := func(fill url.Values, status int, to string) answer {
		t.Helper()
		a := c.send("POST", "/reports/basket", "application/x-www-form-urlencoded", strings.NewReader(fill.Encode()))
		if a.status != status || a.header.Get("Location") != to {
			t.Errorf("the basket gets %v: %d to %q %s", fill, a.status, a.header.Get("Location"), a.main())
		}
		return a
	}
	send(url.Values{"do": {"add finding"}, "finding": {finding}}, 303, "/reports/basket")
	send(url.Values{"do": {"add finding"}, "query": {"state=open"}, "next": {"/findings"}}, 303, "/findings")
	send(url.Values{"do": {"add machine"}, "machine": {machine}, "next": {"//evil.example"}}, 303, "/")
	send(url.Values{"do": {"add detection"}, "detection": {"CVE-2024-6387"}}, 303, "/reports/basket")
	send(url.Values{"do": {"add"}, "finding": {finding}}, 400, "")
	send(url.Values{"do": {"add update"}}, 400, "")
	if n := len(at(c.want("/api/v1/report-basket"), "items").([]any)); n < 3 {
		t.Errorf("%d entries in the basket", n)
	}
	c.call("POST", "/api/v1/report-basket", map[string]any{"kind": "machine", "filter": "tag=nowhere"}, 200)
	c.call("POST", "/api/v1/report-basket", map[string]any{"kind": "update", "ids": []string{"x"}}, 400)
	if a := c.send("DELETE", "/api/v1/report-basket?kind=detection&id=CVE-2024-6387", "", nil); a.status != 200 {
		t.Errorf("taking an entry out: %d %s", a.status, a.body)
	}
	if n := len(at(c.want("/api/v1/report-catalogue"), "starters").([]any)); n != 3 {
		t.Errorf("%d starting points", n)
	}

	definition := map[string]any{"type": "custom", "title": "Only what we chose", "cover_note": "For Monday", "formats": []string{"pdf", "docx", "pptx", "md", "xlsx"},
		"items": []any{map[string]any{"section": "technical.findings", "group": "attacks", "detail": "summary"}, map[string]any{"section": "text", "text": "Hello"}, map[string]any{"section": "executive.answer"}}}
	if size := c.call("POST", "/api/v1/reports/preview", definition, 200); at(size, "exact") != true || at(size, "pages") == 0.0 || len(at(size, "sections").([]any)) != 5 {
		t.Errorf("the preview: %v", size)
	}
	c.call("POST", "/api/v1/reports/preview", map[string]any{"type": "custom"}, 400)
	id := text(c.call("POST", "/api/v1/reports", definition, 201), "reports.0.id")
	ready(id)
	for format, begins := range map[string]string{"docx": "PK", "pptx": "PK", "md": "# Only what we chose"} {
		if a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %.60q", format, a.status, a.body)
		}
	}
	c.page("/reports/"+id, "Own report", "Only what we chose", "Going on writing in it")
	c.page("/reports?type=custom", "Only what we chose", "1 report")

	// One of the nine types as a Word document, from its page.
	c.page("/reports/"+technical, "Word", "Markdown")
	if a := c.send("GET", "/reports/"+technical+"/files/docx", "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "PK") {
		t.Errorf("a report as a Word document: %d %.60q", a.status, a.body)
	}

	// Saved and planned.
	made := text(c.call("POST", "/api/v1/report-templates", map[string]any{"name": "Nightly", "definition": definition}, 201), "id")
	c.want("/api/v1/report-templates/" + made)
	c.call("PATCH", "/api/v1/report-templates/"+made, map[string]any{"name": "Every night"}, 200)
	copied := text(c.call("POST", "/api/v1/report-templates/"+made+"/copy", map[string]any{}, 201), "id")
	again := c.send("POST", "/reports/templates/"+made+"/copy", "application/x-www-form-urlencoded", strings.NewReader("name="))
	if again.status != 303 || !strings.HasPrefix(again.header.Get("Location"), "/reports/builder?template=") {
		t.Errorf("a copy: %d to %q", again.status, again.header.Get("Location"))
	}
	c.page("/reports/templates", "Every night", "Copy of Every night", "3 parts")
	plan := text(c.call("POST", "/api/v1/report-plans", map[string]any{"name": "By a program", "template_id": made, "by_hand": true}, 201), "id")
	c.want("/api/v1/report-plans/" + plan)
	c.page("/reports/plans/"+plan, "Own report", "3 parts")
	c.call("PATCH", "/api/v1/report-plans/"+plan, map[string]any{"definition": definition}, 200)
	// The forms of the nine types do not know the parts. They lead to the builder,
	// whether somebody opens them or sends them.
	for from, to := range map[string]string{"GET /reports/new?template=" + made: "template=" + made, "GET /reports/new?plan=" + plan: "plan=" + plan, "GET /reports/new?report=" + id: "report=" + id, "GET /reports/templates/" + made: "template=" + made,
		"POST /reports/templates/" + made: "template=" + made, "POST /reports/plans/" + plan: "plan=" + plan} {
		method, path, _ := strings.Cut(from, " ")
		if a := c.send(method, path, "application/x-www-form-urlencoded", strings.NewReader("name=Lost&pname=Lost&type=executive&title=Lost")); a.status != 303 || a.header.Get("Location") != "/reports/builder?"+to {
			t.Errorf("%s: %d to %q", from, a.status, a.header.Get("Location"))
		}
	}
	for path, items := range map[string]string{"/api/v1/report-plans/" + plan: "definition.items", "/api/v1/report-templates/" + made: "definition.items"} {
		if n := len(at(c.want(path), items).([]any)); n != 3 {
			t.Errorf("%s has %d parts after the forms were sent", path, n)
		}
	}

	// The builder begins with a template and the basket, takes one more part, and
	// makes the report.
	c.page("/reports/basket", "Make a report", "Take out")
	first := c.page("/reports/builder?template="+made+"&basket=1", "Build a report", "The template Every night")
	first.submit("/reports/builder", url.Values{"do": {"preview"}}, 200, "").has("Look at the pages")
	more := first.submit("/reports/builder", url.Values{"do": {"add"}, "add": {"executive.decide"}}, 200, "").has("What we ask you to decide", "Your own text")
	built := more.submit("/reports/builder", url.Values{"do": {"create"}, "title": {"From the builder"}}, 303, "/reports/"+anID).id()
	ready(built)
	c.page("/reports/"+built, "From the builder", "only what was picked")

	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	picture := text(c.call("POST", "/api/v1/report-logos", map[string]any{"data": logo.Bytes()}, 201), "id")
	if a := c.send("GET", "/reports/logos/"+picture, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo of a report: %d %v", a.status, a.header)
	}
	c.call("POST", "/api/v1/report-logos", map[string]any{"data": []byte("GIF89a")}, 400)
	for _, path := range []string{"/api/v1/report-plans/" + plan, "/api/v1/report-templates/" + made, "/api/v1/report-templates/" + copied} {
		if a := c.send("DELETE", path, "", nil); a.status != 204 {
			t.Errorf("deleting %s: %d %s", path, a.status, a.body)
		}
	}
	send(url.Values{"do": {"remove finding"}, "finding": {finding}}, 303, "/reports/basket")
	send(url.Values{"do": {"clear"}}, 303, "/reports/basket")
	if n := len(at(c.want("/api/v1/report-basket"), "items").([]any)); n != 0 {
		t.Errorf("%d entries are left in the basket", n)
	}
}
