package console

import (
	"fmt"
	"net/url"
	"strings"
)

// firstScan starts a scan and looks at its progress and at what it found.
func (w *tour) firstScan() {
	t, c := w.t, w.c
	c.page("/scans/new").submit("/scans", url.Values{"what": {"names"}}, 400, "").has("Name at least one machine")
	started := c.page("/scans/new").submit("/scans", url.Values{"what": {"tag"}, "tag": {"web"}}, 303, "/scans/"+anID)
	scanID := started.id()
	started.follow("Machines with the tag web")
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
	c.page("/scans/"+scanID, "All 3 machines were checked", fmt.Sprint(all, " findings are new"), "read in part")
	c.page("/scans?state=completed", "Tag web", fmt.Sprintf("3 of 3 %d 0", all))
	c.want("/api/v1/scans/" + scanID + "/targets?state=completed")
	c.want("/api/v1/scans/" + scanID + "/targets?used=true&slower=1")
	c.page("/scans/"+scanID+"?show=checked&q=debian", "Text: debian")
	if a := c.send("GET", "/scans/"+scanID+"/machines/export?format=csv", "", nil); a.status != 200 || strings.Count(string(a.body), "completed") < 3 || !strings.Contains(string(a.body), "exposed_used_in_attacks") {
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
	halt := c.page("/stop", "Stop everything", "No scan runs or waits now.")
	halt.submit("/stop", url.Values{"reason": {""}}, 400, "").has("Nothing was stopped")
	halt.submit("/stop", url.Values{"reason": {"storage alarm"}}, 303, "/stop").follow("Every connection to a machine is closed", "The stop has ended no scan")
	c.page("/findings", "Everything is stopped since", "by anna: storage alarm. No machine is contacted.")
	c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 409)
	c.page("/stop").submit("/stop/lift", nil, 303, "/scans").follow("Goes on since", "Nothing has started by that").hasNot("Everything is stopped")
	c.page("/settings/audit", "Stopped everything", "Lifted the stop of everything")
}

// schedules makes schedules and lets them run.
func (w *tour) schedules() {
	t, c := w.t, w.c
	mounts := w.mounts
	plan := c.page("/schedules/new")
	plan.submit("/schedules", url.Values{"what": {"tag"}, "cadence": {"weekly"}, "time": {"25:99"}, "zone": {"Moon/Crater"}, "do": {"save"}}, 400, "").has("4 fields need a look: Tags , Days , Start at and Time zone")
	weekly := url.Values{"name": {"Nightly"}, "what": {"tag"}, "tag": {"web"}, "cadence": {"weekly"}, "day": {"mon", "thu"}, "time": {"02:30"}, "zone": {"Europe/Berlin"}, "until": {"06:00"}, "do": {"preview"}}
	plan.submit("/schedules", weekly, 200, "").has("The next runs In Berlin UTC").submit("/schedules", url.Values{"do": {"save"}}, 303, "/schedules").follow("The schedule Nightly is saved")
	schedule := text(c.want("/api/v1/schedules"), "items.0.id")
	nightly := c.page("/schedules/"+schedule, "It scans 2 machines")
	nightly.submit("/schedules/"+schedule, url.Values{"until": {"05:00"}, "do": {"save"}}, 303, ".*")
	nightly.submit("/schedules/"+schedule+"/run", nil, 303, "/scans/"+anID).follow("Nightly")
	eventually(t, "the run of the schedule", w.idle)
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
	c.page("/machines/"+mounts["debian12"]+"/scans", "Nightly", "Why this one It has the tag web")
	big := text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
	c.page("/scans/" + big)
	c.send("POST", "/scans/"+big+"/cancel", "application/x-www-form-urlencoded", nil)
	eventually(t, "the end of the cancelled scan", w.ended(big))
	big = text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
	c.send("POST", "/api/v1/scans/"+big+"/cancel", "", nil)
	eventually(t, "the end of the cancelled scan", w.ended(big))
	w.schedule = schedule
}

// endOfSchedule is the last thing: the reports needed it.
func (w *tour) endOfSchedule() {
	c := w.c
	schedule := w.schedule
	c.page("/schedules/"+schedule).submit("/schedules/"+schedule, url.Values{"do": {"off"}}, 303, "/schedules/"+schedule)
	c.page("/schedules/"+schedule).submit("/schedules/"+schedule+"/delete", nil, 303, "/schedules")
}
