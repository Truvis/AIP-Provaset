package web

import (
	"bytes"
	"mime/multipart"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

func machineOf(name string) string { return demo.ID("machine", name) }

// machinePages are pages of this area with states that a walk along the links does not reach.
func machinePages() []string {
	web, long, waits, changed, refused := machineHref(machineOf("web-01")), machineOf(demo.LongName), machineOf("kiosk-lobby-01"), machineOf("legacy-billing-02"), machineOf("print-gw-02")
	return []string{
		"/machines", web, web + "/software", web + "/services", web + "/history", web + "/edit", web + "/remove",
		"/machines?sev=critical", "/machines?st=not_scanned", "/machines?st=paused", "/machines?sys=none&who=none", "/machines?sys==Debian+12&who==Web", "/machines?q=nothing-has-this-name", "/machines?page=99",
		"/machines?group=owner&sort=name&open=g.Web", "/machines?unsupported=true", "/machines?tag=payments&owner=Web", "/machines?unit=",
		machineHref(long) + "/history?page=2", machineHref(long) + "/software?q=ssh&is=used", machineHref(long) + "/software?is=open&page=7", machineHref(long) + "/services?q=zzz",
		"/machines/new", "/machines/new?like=" + long, "/machines/new?machine=" + long + "&step=key", "/machines/new?machine=" + long + "&step=identity", "/machines/new?machine=" + long + "&step=access", "/machines/new?machine=" + long,
		"/machines/new?machine=" + waits, "/machines/new?machine=" + changed + "&step=identity", "/machines/new?machine=" + refused + "&step=access",
		"/machines/import", "/machines/change?machine=" + long + "&machine=" + waits, "/machines/change", "/machines/selection",
	}
}

func TestMachinePages(t *testing.T) { walk(t, machinePages(), `^/machines\b`) }

// TestAccessAPI calls every address of the area once, and some with a mistake.
func TestAccessAPI(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	var made core.Machine
	v.json("POST", "/api/v1/machines", `{"kind":"ssh","address":"10.20.1.15","name":"web-05","tags":["web"]}`, &made).has(t, 201)
	if made.Name != "web-05" {
		t.Errorf("made %+v", made)
	}
	v.json("POST", "/api/v1/machines", `{"address":"10.20.1.15","adress":"x"}`, nil).has(t, 400, "adress")
	var bad ErrorBody
	v.json("POST", "/api/v1/machines", `{"address":"8.8.8.8","user":"a b","name":"`+strings.Repeat("n", 200)+`"}`, &bad).has(t, 400)
	if len(bad.Error.Fields) != 3 {
		t.Errorf("fields with a problem: %+v", bad.Error.Fields)
	}
	v.json("PATCH", "/api/v1/machines/"+made.ID, `{"owner":"Web"}`, &made).has(t, 200)
	if made.Owner != "Web" || made.Name != "web-05" {
		t.Errorf("changed %+v", made)
	}
	v.json("PATCH", "/api/v1/machines", `{"ids":["`+made.ID+`"],"add_tags":["blue"]}`, nil).has(t, 200, `"changed":1`)
	v.json("PATCH", "/api/v1/machines", `{"filter":"tag=blue"}`, nil).has(t, 400, "changes nothing")
	v.json("PATCH", "/api/v1/machines", `{"filter":"nonsense=1","owner":"x"}`, nil).has(t, 400)
	v.json("GET", "/api/v1/machines?tag=blue", "", nil).has(t, 200, "web-05")
	v.json("GET", "/api/v1/machines/"+made.ID, "", nil).has(t, 200, "web-05")
	v.json("DELETE", "/api/v1/machines/"+made.ID+"?reason=test", "", nil).has(t, 204)
	v.json("DELETE", "/api/v1/machines/"+made.ID, "", nil).has(t, 404)

	v.json("GET", "/api/v1/access", "", nil).has(t, 200, `"groups"`)
	v.json("POST", "/api/v1/access/check", `{"ids":["`+machineOf("print-gw-02")+`"]}`, nil).has(t, 201, `"kind":"access"`)
	v.json("POST", "/api/v1/access/check", `{}`, nil).has(t, 400, "Nothing is selected.")
	v.json("POST", "/api/v1/access/acknowledge", `{"ids":["`+machineOf("print-gw-01")+`"]}`, nil).has(t, 200, `"changed":1`)
	v.json("GET", "/api/v1/credentials", "", nil).has(t, 200, "public_key").hasNot(t, "PRIVATE")

	var scan core.Scan
	v.json("POST", "/api/v1/scans", `{"tags":["web"]}`, &scan).has(t, 201)
	if scan.Trigger != core.TriggerAPI {
		t.Errorf("started by %q", scan.Trigger)
	}
	at := "/api/v1/scans/" + scan.ID
	v.json("POST", "/api/v1/scans", `{"all":true,"tags":["web"]}`, nil).has(t, 400)
	v.json("GET", at, "", nil).has(t, 200, `"machines"`)
	v.json("GET", at+"/targets?state=queued&state=running", "", nil).has(t, 200, `"items"`)
	v.json("GET", at+"/targets?state=lost", "", nil).has(t, 400)
	v.json("GET", at+"/progress", "", nil).has(t, 200, `"marks"`)
	v.json("GET", at+"/report", "", nil).has(t, 404)
	v.json("POST", at+"/cancel", "", nil).has(t, 200, `"cancelled"`)
	v.json("POST", at+"/cancel", "", nil).has(t, 409)
	v.json("GET", "/api/v1/scans?state=cancelled", "", nil).has(t, 200, scan.ID)
	report := v.json("GET", "/api/v1/scans/"+demo.ID("scan", "nightly 25")+"/report", "", nil).has(t, 200, `"targets"`)
	if !strings.Contains(report.Header.Get("Content-Disposition"), "attachment") {
		t.Error("the report is no download")
	}

	var x core.Schedule
	v.json("POST", "/api/v1/schedules", `{"name":"API","tags":["web"],"cadence":{"kind":"daily","hour":4,"zone":"UTC"}}`, &x).has(t, 201)
	if !x.Enabled {
		t.Error("a schedule that does not say so is off")
	}
	v.json("PATCH", "/api/v1/schedules/"+x.ID, `{"latest_start":{"hour":5,"minute":30}}`, &x).has(t, 200)
	if x.LatestStart == nil || x.LatestStart.Hour != 5 || x.Name != "API" || len(x.Tags) != 1 {
		t.Errorf("changed %+v", x)
	}
	x = core.Schedule{}
	v.json("PATCH", "/api/v1/schedules/"+x.ID+"x", `{}`, nil).has(t, 404)
	v.json("GET", "/api/v1/schedules", "", nil).has(t, 200, `"API"`)
	v.as("l.costa")
	v.json("POST", "/api/v1/scans", `{"all":true}`, nil).has(t, 403)
	v.json("GET", "/api/v1/schedules", "", nil).has(t, 403)
	v.json("GET", "/api/v1/credentials", "", nil).has(t, 403)
	v.json("GET", "/api/v1/scans", "", nil).has(t, 200)
}

// TestInventoryExports: a list as a file has every row of its filter.
func TestInventoryExports(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large, Hostile: true}, "l.costa")
	for _, tc := range []struct{ path, kind, start string }{
		{"/machines/export?tag=database", "text/csv", "name,target,os"},
		{"/machines/export?format=json", "application/json", "[{"},
		{"/machines/export?format=xlsx", "application/vnd.openxmlformats", "PK"},
		{"/scans/export", "text/csv", "id,kind,state"},
		{"/scans/export?format=xlsx&state=completed", "application/vnd.openxmlformats", "PK"},
	} {
		a := v.get(tc.path)
		if a.Status != 200 || !strings.HasPrefix(a.Header.Get("Content-Type"), tc.kind) || !strings.HasPrefix(strings.TrimPrefix(a.Body, "\ufeff"), tc.start) || !strings.Contains(a.Header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %s %q %.40q", tc.path, a.Status, a.Header.Get("Content-Type"), a.Header.Get("Content-Disposition"), a.Body)
		}
		// A cell that begins like a formula is a text.
		if strings.HasPrefix(tc.kind, "text/csv") && regexp.MustCompile(`(?m)(^|,)"?[=+@]`).MatchString(a.Body) {
			t.Errorf("%s has a cell that a spreadsheet would run", tc.path)
		}
	}
	if n := strings.Count(v.get("/machines/export").Body, "\n"); n < 500 {
		t.Errorf("%d rows for 500 machines", n)
	}
	v.get("/machines/export?format=exe").has(t, 400)
	v.get("/machines/export?nonsense=1").has(t, 400)
}

// TestImportFile sends a file the way a browser does.
func TestImportFile(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	send := func(content string) answer {
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		part, err := w.CreateFormFile("csv", "../../machines.csv")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte(content))
		_ = w.WriteField("lines", "")
		_ = w.WriteField("dkey", "none")
		_ = w.WriteField("dtag", "new")
		_ = w.Close()
		return v.send("POST", "/machines/import", &body, map[string]string{"Content-Type": w.FormDataContentType(), "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	}
	send("\ufeffaddress,name\r\n10.20.1.15,web-05\r\n").has(t, 200, "1 line", "web-05", "new", "Add 1 machine")
	send(strings.Repeat("x", ImportMaxBody+1)).has(t, 413)
	send("\x00\x01\x02PK\x03\x04").has(t, 400, "Nothing was stored.")
}

// A form never says that a password is still there.
func TestWhatARefusedFormKeeps(t *testing.T) {
	const kept, lost = "Everything you typed is still here.", "Passwords, codes and keys have to be typed again."
	v := visit(t, demo.Options{}, "m.okafor")
	v.post("/account/password", url.Values{"old": {"wrong"}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 400, lost).hasNot(t, kept)
	v.post("/settings/logins/new", url.Values{"how": {"own"}, "name": {"x"}, "private_key": {"no key"}}).has(t, 400, lost).hasNot(t, kept)
	v.post("/schedules", url.Values{"name": {""}, "do": {"save"}}).has(t, 400, kept).hasNot(t, lost)
	v.post("/settings/notifications/new", url.Values{"kind": {"smtp"}, "port": {"0"}}).has(t, 400, "Give the destination a name.", "Name the mail server, for example mail.example.com.", "The port is a number", "Give at least one address.")
}
