package web

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

func TestScans(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.get("/scans").has(t, 200, "All machines were last scanned today, 05:00 to 05:12 UTC.", "newest first", "Export")
	v.get("/scans?state=nonsense").has(t, 400)
	v.get("/scans?filter=form&is.state=failed&is.since=30&q=").has(t, 303)
	v.post("/scans", url.Values{"what": {"tag"}}).has(t, 400, "The scan was not started.", "Choose at least one tag.")
	v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01\n<script>alert(1)</script>\nnobody"}}).has(t, 400, "These are not in the list of machines: <script>alert(1)</script> and nobody.", "the machines")
	v.post("/scans", url.Values{"what": {"tag"}, "tag": {"no-such-tag"}}).has(t, 400, "There is no machine to scan.")
	run := v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01\r\n10.20.1.12\r\nweb-01\r\n"}}).has(t, 200, "2 machines, 25 December", "Being checked now", "Cancel the scan")
	if !strings.Contains(run.Body, `data-progress="/api/v1`+run.Path+`/progress"`) {
		t.Error("the page does not say where its progress is")
	}
	var p core.ScanProgress
	v.json("GET", "/api/v1"+run.Path+"/progress", "", &p).has(t, 200)
	if p.Total != 2 || len(p.Marks) != 2 {
		t.Errorf("progress %+v", p)
	}
	v.post(run.Path+"/cancel", nil).has(t, 200, "Cancelled by j.hale", "Scan the 2 now")
	v.as("l.costa")
	v.get(run.Path).has(t, 200, "Cancelled by j.hale").hasNot(t, "Scan the 2 now")
	v.post("/scans", url.Values{"what": {"all"}}).has(t, 403)
}

func TestSchedules(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.get("/schedules").has(t, 200, "4 of 5 are on.", "Every day at 06:00", "Monday to Friday at 12:00", "On day 1 at 23:00", "Every 8 hours from 00:00", "not started in time")
	bad := url.Values{"name": {"Web"}, "what": {"tag"}, "tag": {"web"}, "cadence": {"weekly"}, "time": {"12:00"}, "until": {"11:30"}, "zone": {"Europe/Berln"}, "on": {"1"}}
	a := v.post("/schedules", bad).has(t, 400, "The schedule was not created.", "3 fields need a look", "Choose at least one day.", "This is 30 minutes before the start.", "Did you mean Europe/Berlin?", "They cannot be worked out until the 3 marked fields are right.")
	v.checkPage(a)
	good := func(pairs ...string) url.Values {
		f := url.Values{"name": {"Test"}, "what": {"tag"}, "tag": {"web"}, "cadence": {"daily"}, "time": {"06:00"}, "zone": {"Europe/Berlin"}, "on": {"1"}}
		for i := 0; i < len(pairs); i += 2 {
			f.Set(pairs[i], pairs[i+1])
		}
		return f
	}
	for _, tc := range []struct {
		form url.Values
		want string
	}{
		{good("do", "preview"), "Saturday, 26 December, 06:00"},
		{good("do", "preview"), "From 28 March 2027 the run starts at 04:00 UTC, because the clocks in Berlin change that night."},
		{good("do", "preview", "cadence", "weekly", "day", "mon"), "Monday, 28 December, 06:00"},
		{good("do", "preview", "cadence", "monthly", "mday", "last"), "Thursday, 31 December, 06:00"},
		{good("do", "preview", "cadence", "weekday", "week", "first", "wday", "sun"), "Sunday, 3 January 2027, 06:00"},
		{good("do", "preview", "cadence", "hours", "hours", "8"), "Friday, 25 December, 16:00"},
		{good("do", "preview", "time", "23:00", "until", "02:00"), "until Saturday, 02:00"},
	} {
		v.post("/schedules", tc.form).has(t, 200, tc.want)
	}
	v.post("/schedules", good("name", "", "time", "25:00", "cadence", "hours", "hours", "99")).has(t, 400, "Give the schedule a name.", "for example 06:30", "Write a number from 1 to 23.")
	v.post("/schedules", good("name", "Nightly scan")).has(t, 400, "The schedule was not created.")
	v.get("/schedules").has(t, 200, "4 of 5 are on.")
	v.post("/schedules", good("name", `<i>Test</i>`)).has(t, 200, "The schedule <i>Test</i> is saved.", "Its first run is tomorrow at 05:00 UTC.")
	id := demo.ID("schedule", "Nightly scan")
	v.get("/schedules/"+id).has(t, 200, "The next run is tomorrow, 26 December, at 06:00 in Berlin.", "That is 05:00 UTC. It scans all 41 machines.", "Last runs")
	v.post("/schedules/"+id, url.Values{"do": {"off"}}).has(t, 200, "The schedule Nightly scan is off.", "This schedule is off.")
	v.post("/schedules/"+id, url.Values{"do": {"on"}}).has(t, 200, "The schedule Nightly scan is on.")
	v.post("/schedules/"+id+"/run", nil).has(t, 200, "All machines, 25 December", "Being checked now")
	v.post("/schedules/"+id+"/delete", nil).has(t, 200, "The schedule Nightly scan is deleted.")
	v.get("/schedules/"+id).has(t, 404)
	v.as("l.costa")
	v.get("/schedules").has(t, 403)
}

// manyChanges is a scan that has found much more than its page can show. What
// matters most was written last.
type manyChanges struct {
	core.Scans
	list []core.FindingChangeRow
}

func (m manyChanges) Changes(_ context.Context, _ core.Principal, _ string, _ []core.EventKind, page core.Page) (core.ScanChanges, error) {
	from, _ := strconv.Atoi(page.Cursor)
	to, next := min(from+page.Limit, len(m.list)), ""
	if to < len(m.list) {
		next = strconv.Itoa(to)
	}
	return core.ScanChanges{Counts: map[core.EventKind]int{core.EventOpened: len(m.list)}, List: core.List[core.FindingChangeRow]{Items: m.list[from:to], Next: next}}, nil
}

func TestFirstScanOfAnOldMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
	run := v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01"}})
	time.Sleep(20 * time.Millisecond)
	var list []core.FindingChangeRow
	for i := range 351 {
		f := core.Finding{ID: demo.ID("finding", strconv.Itoa(i)), DetectionID: fmt.Sprintf("CVE-2023-%04d", i), Title: fmt.Sprintf("A flaw %d", i), Origin: core.OriginFeed, Verdict: model.VerdictExposed, Priority: model.LevelMedium, Package: "openssl"}
		if i == 350 {
			f.DetectionID, f.Origin, f.Priority, f.Package = "CVE-2024-6387", core.OriginDetection, model.LevelHigh, "openssh"
		}
		list = append(list, core.FindingChangeRow{Finding: f, Event: core.FindingEvent{Kind: core.EventOpened, After: core.FindingSnapshot{State: core.FindingOpen, Verdict: f.Verdict, Origin: f.Origin, InstalledVersion: "1.0-1"}}})
	}
	v.s.opts.Services.Scans = manyChanges{v.s.opts.Services.Scans, list}
	a := v.get(run.Path).has(t, 200, "351 findings are new.", "These are the most urgent ones.", "All open findings of this machine")
	v.checkPage(a)
	_, table, _ := strings.Cut(a.Body, "Before and now")
	rows := regexp.MustCompile(`<small class="mono">(CVE-[0-9-]+)</small>`).FindAllStringSubmatch(table, -1)
	if len(rows) < comparedRows || len(rows) > 2*comparedRows || rows[0][1] != "CVE-2024-6387" {
		t.Errorf("the table has %d rows and begins with %v", len(rows), rows[:min(3, len(rows))])
	}
}
