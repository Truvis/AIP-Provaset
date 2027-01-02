package console

import (
	"fmt"
	"net/url"
	"strings"
)

// firstScan starts a scan and looks at its progress and at what it found.
func (w *tour) firstScan() {
	t, c := w.t, w.c
	c.page("/scans/new", "Gentle", "Changes nothing on a machine").submit("/scans", url.Values{"m": {"some"}}, 422, "").has("Choose at least one machine")
	started := c.page("/scans/new").submit("/scans", url.Values{"m": {"tag"}, "tag": {"web"}}, 303, "/scans/"+anID)
	scanID := started.id()
	started.follow("Tag web")
	c.want("/api/v1/scans/" + scanID + "/progress")
	eventually(t, "the end of the scan", w.ended(scanID))
	// What the scanner has found is in its report, and every page has to agree
	// with it. How many that are follows from the rules of the scanner.
	all, onWeb := 0, 0
	for _, target := range at(c.want("/api/v1/scans/"+scanID+"/report"), "targets").([]any) {
		n := len(at(target, "findings").([]any))
		if all += n; strings.HasSuffix(text(target, "target"), "debian12") {
			onWeb = n
		}
	}
	if all < 10 {
		t.Fatalf("the scanner has found %d flaws on three machines", all)
	}
	if s := c.want("/api/v1/scans/" + scanID); text(s, "state") != "completed" || at(s, "opened") != float64(all) || at(s, "scope.tags.0") != "web" {
		t.Errorf("the scan: %v", s)
	}
	// Counted in things to fix, the page of the scan, the list, the dashboard and the API have
	// one number.
	news := c.want("/api/v1/scans/" + scanID + "/news")
	things := len(at(news, "new").([]any))
	if s := c.want("/api/v1/scans/" + scanID); things == 0 || at(s, "things.new") != float64(things) || at(s, "things.fixed") != 0.0 || text(s, "care") != "careful" {
		t.Errorf("%d new things, and the scan: %v", things, s)
	}
	c.page("/scans/"+scanID, "3 machines", fmt.Sprint("New ", things), "Fixed 0", text(news, "new.0.title"), "not read")
	// The content of this test has no version data for two of the systems, and the list says so.
	c.page("/scans?st=done", "Tag web", fmt.Sprintf("3 of 3 machines 2 not compared %d new 0 fixed", things))
	onEach := 0
	for _, x := range at(c.want("/api/v1/scans/"+scanID+"/targets"), "items").([]any) {
		onEach += int(at(x, "things.new").(float64))
		if at(x, "things.severities.critical") == nil || at(x, "things.fixed") != 0.0 {
			t.Errorf("a machine of the scan: %v", at(x, "things"))
		}
	}
	if onEach < things {
		t.Errorf("%d new things, and %d on the machines together", things, onEach)
	}
	c.want("/api/v1/scans/" + scanID + "/targets?state=completed")
	c.want("/api/v1/scans/" + scanID + "/targets?used=true&slower=1")
	c.page("/scans/"+scanID+"?in=web-", "web-01")
	if a := c.send("GET", "/reports/data/scan?format=csv&id="+scanID, "", nil); a.status != 200 || strings.Count(string(a.body), "completed") < 3 || !strings.Contains(string(a.body), "exposed_used_in_attacks") {
		t.Errorf("the machines of a scan as a file: %d %.300s", a.status, a.body)
	}
	c.want("/api/v1/scans/" + scanID + "/changes?kind=opened")
	c.want("/api/v1/scans/" + scanID + "/progress")
	c.want("/api/v1/scans?kind=scan")
	for _, path := range []string{"/scans/" + scanID + "/report", "/api/v1/scans/" + scanID + "/report"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || !strings.Contains(a.header.Get("Content-Disposition"), "attachment") || at(a.data, "targets.0.findings") == nil {
			t.Errorf("%s: %d %.200s", path, a.status, a.body)
		}
	}
	w.scanID, w.all, w.onWeb = scanID, all, onWeb
}

// emergency stops everything and lifts the stop.
func (w *tour) emergency() {
	c := w.c
	// An emergency: everything is stopped, seen on every page, and lifted.
	halt := c.page("/stop", "Stop all scans", "No scan runs now")
	halt.submit("/stop", url.Values{"reason": {""}}, 422, "").has("Nothing was stopped")
	halt.submit("/stop", url.Values{"reason": {"storage alarm"}}, 303, "/stop").follow("Nothing is connected to a machine any more", "All scans are stopped")
	c.page("/vulnerabilities", "storage alarm", "All scans are stopped")
	c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 409)
	c.page("/stop").submit("/stop/lift", nil, 303, "/scans").follow("Scans can start again").hasNot("All scans are stopped")
	c.page("/settings/audit", "Stopped everything", "Lifted the stop of everything")
}

// schedules makes schedules and lets them run.
func (w *tour) schedules() {
	t, c := w.t, w.c
	mounts := w.mounts
	plan := c.page("/scans/new?s=rep")
	plan.submit("/scans", url.Values{"s": {"rep"}, "m": {"tag"}, "at": {"25:99"}, "zone": {"Moon/Crater"}}, 422, "").has("Nothing was planned", "Choose at least one tag", "Give a time with 24 hours", "There is no time zone")
	weekly := url.Values{"m": {"tag"}, "tag": {"web"}, "s": {"rep"}, "often": {"mon"}, "at": {"02:30"}, "zone": {"Europe/Berlin"}, "until": {"06:00"}}
	plan.submit("/scans", weekly, 303, "/scans").follow("Planned: Monday", "Weekly scan, web")
	schedule := text(c.want("/api/v1/schedules"), "items.0.id")
	nightly := c.page("/scans/plans/"+schedule, "Weekly scan, web", "Pause", "Delete")
	nightly.submit("/scans/plans/"+schedule, url.Values{"name": {"Nightly"}, "until": {"05:00"}}, 303, ".*")
	// One time is a plan too, and it is refused when it has passed.
	later := c.page("/scans/new?s=once")
	later.submit("/scans", url.Values{"s": {"once"}, "m": {"all"}, "day": {"2020-01-01"}, "time": {"22:00"}}, 422, "").has("This time has passed")
	later.submit("/scans", url.Values{"s": {"once"}, "m": {"all"}, "day": {"2199-01-01"}, "time": {"22:00"}, "care": {"thorough"}}, 303, "/scans").follow("Scan on 1 January 2199, 22:00", "Planned")
	for _, x := range at(c.want("/api/v1/schedules"), "items").([]any) {
		if text(x, "cadence.kind") == "once" {
			if text(x, "care") != "thorough" || text(x, "cadence.on") != "2199-01-01" {
				t.Errorf("a plan for one time: %v", x)
			}
			at := "/scans/plans/" + text(x, "id")
			c.page(at).submit(at, url.Values{"do": {"delete"}}, 200, "").has("Delete Scan on 1 January 2199, 22:00?").submit(at, url.Values{"sure": {"1"}, "do": {"delete"}}, 303, "/scans")
		}
	}
	eventually(t, "the run of the schedule", w.ended(text(c.call("POST", "/api/v1/schedules/"+schedule+"/run", nil, 201), "id")))
	x2 := c.call("PATCH", "/api/v1/schedules/"+schedule, map[string]any{"cadence": map[string]any{"kind": "daily", "hour": 3, "zone": "UTC"}}, 200)
	if text(x2, "name") != "Nightly" || at(x2, "cadence.weekdays") != nil || at(x2, "enabled") != true {
		t.Errorf("a schedule after a change of its cadence: %v", x2)
	}
	c.want("/api/v1/schedules/" + schedule)
	eventually(t, "the run of the schedule", w.ended(text(c.call("POST", "/api/v1/schedules/"+schedule+"/run", nil, 201), "id")))
	other := text(c.call("POST", "/api/v1/schedules", map[string]any{"name": "Monthly", "all": true, "cadence": map[string]any{"kind": "monthly", "day": -1, "zone": "UTC"}}, 201), "id")
	if a := c.send("DELETE", "/api/v1/schedules/"+other, "", nil); a.status != 204 {
		t.Errorf("deleting a schedule: %d", a.status)
	}
	c.page("/machines/"+mounts["debian12"]+"/scans", "Scanned", "Nightly")
	big := text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
	c.page("/scans/"+big, "All machines").submit("/scans/"+big+"/stop", nil, 303, "/scans/"+big)
	eventually(t, "the end of the cancelled scan", w.ended(big))
	big = text(c.call("POST", "/api/v1/scans", map[string]any{"all": true, "care": "careful"}, 201), "id")
	// One machine is taken out. It may be done by now.
	if a := c.send("POST", "/api/v1/scans/"+big+"/targets/2/cancel", "", nil); a.status != 200 && a.status != 409 {
		t.Errorf("one machine of a scan: %d %.200s", a.status, a.body)
	}
	c.send("POST", "/scans/"+big+"/machines/1/stop", "application/x-www-form-urlencoded", nil)
	c.send("POST", "/api/v1/scans/"+big+"/cancel", "", nil)
	eventually(t, "the end of the cancelled scan", w.ended(big))
	w.schedule = schedule
}

// endOfSchedule is the last thing: the reports needed it.
func (w *tour) endOfSchedule() {
	c := w.c
	schedule := w.schedule
	at := "/scans/plans/" + schedule
	c.page(at).submit(at, url.Values{"do": {"pause"}}, 303, at).follow("Paused").submit(at, url.Values{"do": {"go"}}, 303, at)
	c.page(at).submit(at, url.Values{"do": {"delete"}}, 200, "").has("Delete Nightly?").submit(at, url.Values{"sure": {"1"}, "do": {"delete"}}, 303, "/scans")
}
