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
	page := c.page("/reports?type=machine&on=machine:"+machine, "web-01", "Make PDF", "Services and ports")
	page.submit("/reports", url.Values{"part": nil}, 422, "").has("No report was made.", "Choose at least one part.")
	made := page.submit("/reports", url.Values{"part": {"totals", "applies", "open", "services"}}, 303, "/reports/"+anID)
	id := made.id()
	made.follow("web-01")
	ready(id)
	c.page("/reports/"+id, "web-01", "Made by", "Last scan", "1 of 1 scanned", "More files", "1 page")
	for format, begins := range map[string]string{"pdf": "%PDF-", "html": "<!doctype html>", "csv": "PK", "xlsx": "PK", "json": "{", "txt": "web-01", "docx": "PK", "pptx": "PK", "md": "#"} {
		a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil)
		if a.status != 200 || !strings.HasPrefix(strings.ToLower(string(a.body)), strings.ToLower(begins)) || a.header.Get("Provaset-SHA256") != fmt.Sprintf("%x", sha256.Sum256(a.body)) ||
			!strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %v %.60q", format, a.status, a.header, a.body)
		}
	}
	c.page("/reports/"+id).submit("/reports/"+id, url.Values{"action": {"keep"}}, 303, "/reports/"+id)
	c.page("/reports", "Made before", "web-01")
	c.page(c.page("/reports/"+id).find(`"(/reports\?again=[^"]+)"`), "web-01", "Made before")
	c.want("/api/v1/reports")
	// Every kind and every kind of file as the page shows it, with real data.
	for _, x := range []string{"type=management", "type=management&file=docx", "type=work", "type=work&file=txt", "type=proof", "type=proof&time=quarter&file=csv", "type=data", "type=data&file=pdf", "type=machine", "type=data&of=data&part=scans&part=checks", "type=data&late=1&kind=update", "type=management&of=management&part=dates&part=waiting&file=txt"} {
		c.page("/reports?"+x, "Make ")
	}
	// The lists for who cannot make a report.
	for format, begins := range map[string]string{"xlsx": "PK", "csv": "PK"} {
		if a := c.send("GET", "/reports/data/all?format="+format, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), begins) || !strings.Contains(a.header.Get("Content-Disposition"), "provaset-all-data-") {
			t.Errorf("all data as %s: %d %v %.60q", format, a.status, a.header, a.body)
		}
	}
	if a := c.send("GET", "/reports/data/all?format=pdf", "", nil); a.status != 400 {
		t.Errorf("all data as a PDF: %d", a.status)
	}
	one := text(c.call("POST", "/api/v1/reports", map[string]any{"type": "executive", "title": "Summary", "formats": []string{"html"}}, 201), "reports.0.id")
	ready(one)
	c.page("/reports/"+one, "Summary", "HTML, ") // one of the kinds of version 1, with its pages
	if a := c.send("GET", "/api/v1/reports/"+one+"/files/html", "", nil); a.status != 200 {
		t.Errorf("a file through the API: %d", a.status)
	}
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{"keep": true}, 200)
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{}, 400)
	if a := c.send("DELETE", "/api/v1/reports/"+one, "", nil); a.status != 204 {
		t.Errorf("deleting a report: %d %s", a.status, a.body)
	}

	// A brand with a logo, a template with the brand, a plan with the template.
	const brands = "/settings/reports/brands"
	blank := c.page(brands + "/new")
	blank.submit(brands, url.Values{"name": {"Fennmark"}, "colour": {"yellow"}}, 400, "").has("Nothing was saved", "Write the colour as # and six digits")
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	blank.submit(brands, url.Values{"name": {"Fennmark"}, "colour": {"#1f4e79"}, "do": {"preview"}}, 200, "", upload{"logo", "logo.png", logo.Bytes()})
	blank.submit(brands, url.Values{"name": {"Fennmark"}, "colour": {"#1f4e79"}}, 303, brands, upload{"logo", "logo.png", logo.Bytes()}).follow("Saved", "Fennmark")
	edit := c.page(brands).find(`"(/settings/reports/brands/[a-z2-7]{26})"`)
	brand := edit[strings.LastIndexByte(edit, '/')+1:]
	if a := c.send("GET", brands+"/logo/"+brand, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo: %d %v", a.status, a.header)
	}
	marked := c.page("/reports?type=management&brand="+brand).submit("/reports", nil, 303, "/reports/"+anID).id()
	ready(marked)
	c.page("/reports/" + marked)
	if a := c.send("GET", "/reports/pictures/"+marked, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo of a report: %d %v", a.status, a.header)
	}
	c.page(edit).submit(edit, url.Values{"foot": {"Internal"}, "nologo": {"1"}}, 303, brands)
	if a := c.send("GET", brands+"/logo/"+brand, "", nil); a.status != 404 {
		t.Errorf("a removed logo: %d", a.status)
	}
	blank = c.page("/reports/templates/new?type=work&brand="+brand, "Keep as template", "Work list")
	blank.submit("/reports/templates", url.Values{"name": {"Fixes for an owner"}}, 303, "/reports").follow("Saved", "Fixes for an owner")
	template := strings.TrimPrefix(c.page("/reports").find(`"(template:[a-z2-7]{26})"`), "template:")
	c.want("/api/v1/report-templates")
	c.page("/reports/templates/"+template).submit("/reports/templates/"+template, url.Values{"name": {"Fixes for us"}}, 303, ".*")
	c.page(edit).submit(edit+"/delete", nil, 409, "").has("Nothing was deleted", "Fixes for us")

	// Plans.
	c.page("/reports/plans/new").submit("/reports/plans", url.Values{"at": {"25 o'clock"}}, 422, "").has("Nothing was saved")
	plan := c.page("/reports/plans/new?type=template:"+template, "Send a report regularly", "Fixes for us")
	after := plan.submit("/reports/plans", url.Values{"when": {"after:" + schedule}, "name": {"After the nightly scan"}}, 303, "/reports/plans/"+anID).id()
	c.page("/reports/plans/"+after, "After each scan")
	monthly := c.page("/reports/plans/new?type=management&file=html").submit("/reports/plans", url.Values{"when": {"monthly:1"}, "at": {"07:00"}, "name": {"Every month"}}, 303, "/reports/plans/"+anID)
	to := "/reports/plans/" + monthly.id()
	next := time.Now().UTC()
	if next = time.Date(next.Year(), next.Month(), 1, 7, 0, 0, 0, time.UTC); !next.After(time.Now()) {
		next = next.AddDate(0, 1, 0)
	}
	monthly.follow("Saved", next.Format("2 January"))
	c.page("/reports", "Sent regularly", "First day of each month", "After each scan")
	c.page(to).submit(to, url.Values{"do": {"off"}}, 303, to)
	c.page(to, "Switch on").submit(to, url.Values{"do": {"on"}}, 303, to)
	c.page(to).submit(to, url.Values{"at": {"08:00"}}, 303, to)
	run := c.page(to).submit(to+"/run", nil, 303, "/reports/"+anID)
	ready(run.id())
	c.want("/api/v1/report-plans")
	ready(text(c.call("POST", "/api/v1"+strings.Replace(to, "/reports/plans", "/report-plans", 1)+"/run", nil, 201), "reports.0.id"))
	c.page(to, "Last time", "Made ").submit(to+"/delete", nil, 303, "/reports")
	c.page("/reports/templates/"+template).submit("/reports/templates/"+template+"/delete", nil, 409, "").has("Nothing was deleted", "After the nightly scan")
	c.page("/reports/plans/"+after).submit("/reports/plans/"+after+"/delete", nil, 303, "/reports")
	c.page("/reports/templates/"+template).submit("/reports/templates/"+template+"/delete", nil, 303, "/reports")
	c.page(edit).submit(edit+"/delete", nil, 303, brands)
	customReport(t, c, machine, id, ready)
	decided := c.page(brands, "Mark of new reports", "Keep reports", "Paper")
	decided.submit("/settings/reports", url.Values{"dom": {"not a domain"}}, 422, "").has("Nothing was saved", "is no mail domain")
	decided.submit("/settings/reports", url.Values{"dom": {"example.com, example.org"}, "mark": {"Confidential"}, "keep": {"730"}, "paper": {"letter"}}, 303, brands).follow("Saved", "Two years")
	if a := c.page("/reports"); !strings.Contains(string(a.body), ">Confidential. Provaset<") || !strings.Contains(string(a.body), `viewBox="0 0 612 792"`) {
		t.Error("a new report has not the mark and the paper that an admin chose")
	}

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

// customReport collects a basket, and makes, saves, copies and plans a report of its own parts
// through the API. The pages must neither show such a report wrongly nor take its parts away.
func customReport(t *testing.T, c *client, machine, technical string, ready func(id string)) {
	t.Helper()
	finding := text(c.want("/api/v1/findings?limit=1"), "items.0.id")
	for kind, ref := range map[string]string{"finding": finding, "machine": machine, "detection": "CVE-2024-6387"} {
		c.call("POST", "/api/v1/report-basket", map[string]any{"kind": kind, "ids": []string{ref}}, 200)
	}
	if n := len(at(c.want("/api/v1/report-basket"), "items").([]any)); n != 3 {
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
	if a := c.page("/reports/"+id, "Own report", "Only what we chose"); !strings.Contains(string(a.body), "For Monday") {
		t.Error("the note of the sender is not on the pages of the report")
	}
	c.page("/reports/"+technical, "Word", "Markdown")

	// Saved and planned.
	made := text(c.call("POST", "/api/v1/report-templates", map[string]any{"name": "Nightly", "definition": definition}, 201), "id")
	c.want("/api/v1/report-templates/" + made)
	c.call("PATCH", "/api/v1/report-templates/"+made, map[string]any{"name": "Every night"}, 200)
	copied := text(c.call("POST", "/api/v1/report-templates/"+made+"/copy", map[string]any{}, 201), "id")
	c.page("/reports?type=template:"+made, "Every night", "Copy of Every night", "Make PDF")
	c.page("/reports/templates/"+made, "3 parts").submit("/reports/templates/"+made, url.Values{"name": {"Each night"}}, 303, "/reports")
	plan := text(c.call("POST", "/api/v1/report-plans", map[string]any{"name": "By a program", "template_id": made, "by_hand": true}, 201), "id")
	c.want("/api/v1/report-plans/" + plan)
	c.page("/reports/plans/"+plan, "Only what we chose").submit("/reports/plans/"+plan, url.Values{"when": {"daily"}}, 303, "/reports/plans/"+plan)
	c.call("PATCH", "/api/v1/report-plans/"+plan, map[string]any{"definition": definition}, 200)
	for path, items := range map[string]string{"/api/v1/report-plans/" + plan: "definition.items", "/api/v1/report-templates/" + made: "definition.items"} {
		if n := len(at(c.want(path), items).([]any)); n != 3 {
			t.Errorf("%s has %d parts after the forms were sent", path, n)
		}
	}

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
	for kind, ref := range map[string]string{"finding": finding, "machine": machine} {
		c.send("DELETE", "/api/v1/report-basket?kind="+kind+"&id="+ref, "", nil)
	}
	if n := len(at(c.want("/api/v1/report-basket"), "items").([]any)); n != 0 {
		t.Errorf("%d entries are left in the basket", n)
	}
}
