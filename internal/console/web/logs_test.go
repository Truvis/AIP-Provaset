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
	v.get("/logs").has(t, 200, "With a problem", "Last 24 hours", "All that are kept", "Tries of a login", "Detection content", "Searches")
	last := v.lastLog("web-01")
	scan := strings.Split(last, "/")[2]
	one := v.get("/logs?group=none&scan="+scan).has(t, 200, "Of one scan", "web-01")
	one.hasNot(t, "24 Dec,")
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
	v.get("/logs?detection=CVE-2025-26465").has(t, 200, "Without an answer of CVE-2025-26465")
	v.get("/logs?kind=ssh&result=failed").has(t, 200, "Not scanned", "The login was refused").hasNot(t, "Everything read")
	// The form drops what is empty, and "no owner" is a value of its own.
	if a := v.get("/logs?filter=form&q=&days=1&owner=-&slower="); a.Status != 303 || a.Header.Get("Location") != "/settings/logs?days=1&owner=-" {
		t.Errorf("the form leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/logs?owner=").has(t, 200, "legacy-billing-02").hasNot(t, "web-01")
	v.get("/logs?q=nothing-has-this-name").has(t, 200, "Nothing matches")
	v.get("/logs?colour=red").has(t, 400)
	v.as("l.costa")
	v.get("/logs").has(t, 200, "Tries of a login").hasNot(t, "Searches", "10.20.1.0/24")
	// A file has no more than the page of the same person.
	v.get("/logs/export?format=csv&days=30").hasNot(t, "discovery", "192.168.")
}
