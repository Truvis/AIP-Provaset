package web

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

func TestLogLists(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/logs").has(t, 200, "in the last 24 hours", "with a problem", "Kind of scan", "Scans over SSH", "Content updates", "Searches of networks")
	// A group says which scans its runs come from, by their names.
	a.has(t, 200, "Nightly scan, Web and edge, weekdays and")
	v.checkPage(v.get("/logs?group=scan&days=7").has(t, 200, "Logs by scan", "Nightly scan", "24 December, 13:50 UTC", "The scan"))
	last := v.lastLog("web-01")
	scan := strings.Split(last, "/")[2]
	one := v.get("/logs?group=none&scan="+scan).has(t, 200, "Scan: Nightly scan, ", "of one scan", "web-01")
	one.hasNot(t, "24 Dec")
	v.get("/logs?scan=nonsense").has(t, 400)
	v.get("/scans/"+scan).has(t, 200, "Log of ")
	file := v.get("/logs/export?format=csv&scan="+scan).has(t, 200, "started_at", "web-01")
	table, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(file.Body, "\ufeff"))).ReadAll()
	var list core.List[core.RunLog]
	v.json("GET", "/api/v1/logs?limit=200&scan="+scan, "", &list)
	if err != nil || len(table) < 2 || len(list.Items) != len(table)-1 {
		t.Errorf("%v: %d rows in the file, %d in the API", err, len(table)-1, len(list.Items))
	}
	for _, x := range list.Items {
		if x.ScanID != scan {
			t.Errorf("a run of the scan %s", x.ScanID)
		}
	}
	if j := v.get("/logs/export?format=json&days=7&kind=ssh").has(t, 200); !json.Valid([]byte(j.Body)) || !strings.Contains(j.Body, `"what_happened"`) {
		t.Errorf("the JSON file: %.200s", j.Body)
	}
	v.get("/logs/export?format=csv&colour=red").has(t, 400)
	v.get("/logs?group=detection").has(t, 200, "Logs by detection", "detections have a line that somebody should look at", "CVE-2025-26465", "All runs of this detection")
	v.get("/logs?group=cause").has(t, 200, "Logs by cause", "Read less well than before", "Repair the access")
	v.get("/logs?group=none&kind=ssh&result=failed").has(t, 200, "Kind: Scans over SSH", "Result: Not checked", "runs")
	// The form drops what is empty, and "no owner" is a value of its own.
	if a := v.get("/logs?filter=form&q=&days=1&owner=-&slower="); a.Status != 303 || a.Header.Get("Location") != "/settings/logs?owner=" {
		t.Errorf("the form leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/logs?owner=").has(t, 200, "Owner: nobody", "legacy-billing-02")
	v.get("/logs?q=nothing-has-this-name").has(t, 200, "No run fits", "Something older may be there")
	v.get("/logs?group=colour").has(t, 400)
	v.as("l.costa")
	v.get("/logs").has(t, 200, "Scans over SSH").hasNot(t, "Searches of networks", "Machine, path, command")
	// A file has no more than the page of the same person.
	v.get("/logs/export?format=csv&days=30").hasNot(t, "discovery", "192.168.")
}
