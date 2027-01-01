package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

func TestScanPages(t *testing.T) {
	walk(t, []string{"/scans", "/scans?state=completed", "/scans?trigger=api", "/scans?q=web", "/scans?q=nothing-has-this-name", "/scans/new", "/scans/new?tag=web", "/stop", "/scans/plans", "/scans/plans/new", "/scans/plans/new?tag=web"}, `^/(scans|stop)\b`)
}

func TestScans(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.get("/scans").has(t, 200, "The last scan of all machines ran today, 05:00 to 05:12 UTC. It checked ", "newest first", "Export")
	v.get("/scans?state=nonsense").has(t, 400)
	v.get("/scans?filter=form&is.state=failed&is.since=30&q=").has(t, 303)
	v.post("/scans", url.Values{"what": {"tag"}}).has(t, 400, "The scan was not started.", "Choose at least one tag.")
	v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01\n<script>alert(1)</script>\nnobody"}}).has(t, 400, "These are not in the list of machines: <script>alert(1)</script> and nobody.", "the machines")
	v.post("/scans", url.Values{"what": {"tag"}, "tag": {"no-such-tag"}}).has(t, 400, "There is no machine to scan.")
	run := v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01\r\n10.20.1.12\r\nweb-01\r\n"}}).has(t, 200, "2 machines, 25 December", "being checked now", "Cancel the scan")
	if !strings.Contains(run.Body, `data-progress="/api/v1`+run.Path+`/progress"`) {
		t.Error("the page does not say where its progress is")
	}
	var p core.ScanProgress
	v.json("GET", "/api/v1"+run.Path+"/progress", "", &p).has(t, 200)
	if p.Total != 2 || len(p.Marks) != 2 {
		t.Errorf("progress %+v", p)
	}
	v.post(run.Path+"/cancel", nil).has(t, 200, "cancelled by J. Hale", "Scan the 2 now")
	v.post("/scans", url.Values{"what": {"owner"}, "sowner": {"Web"}}).has(t, 400, "Choose an owner.")
	v.post("/scans", url.Values{"what": {"owner"}, "sowner": {"=Nobody has this"}}).has(t, 400, "This owner has no machine that is scanned.")
	v.post("/scans", url.Values{"what": {"owner"}, "sowner": {"=Payments"}}).has(t, 200, "3 machines, 25 December")
	v.get("/scans").has(t, 200, "3 machines: 0 of 3 are done", "Started by J. Hale.", "the newest first", "More filters")
	v.as("l.costa")
	v.get(run.Path).has(t, 200, "cancelled by J. Hale").hasNot(t, "Scan the 2 now")
	v.post("/scans", url.Values{"what": {"all"}}).has(t, 403)
}

// TestScanResult: what a scan found and changed, and the machines of each kind.
func TestScanResult(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	list, err := v.s.opts.Services.Scans.List(t.Context(), v.who, core.ScanFilter{Kind: core.KindScan}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		t.Fatal(err)
	}
	of := func(state core.ScanState) string {
		for _, x := range list.Items {
			if x.State == state && x.Machines > 1 {
				return "/scans/" + x.ID
			}
		}
		t.Fatalf("no scan is %s", state)
		return ""
	}
	at := of(core.ScanCompletedWithErrors)
	page := v.get(at).has(t, 200, "Nightly scan, 25 December, 05:00 UTC", "462 of 500 machines were checked in 12 minutes. 38 were not, and their findings stay as they are.", "What it found, one mark for each machine", "Exposed, used in attacks 6", "Exposed 41", "Old version, attackers use the flaw 12", "By version 277", "Not checked, exposed before 3", "Not checked 35", "2 exposed before",
		"What it changed", "38 machines were not checked", "38 in the scan before", "This scan", "The slowest five", "Half of the machines took ", "All 38 of them", "By cause: ", "The 462 machines that were checked", "17 machines were read in part", "Make it readable")
	v.checkPage(page)
	if n := strings.Count(page.Body, "data-target="); n != failedOnPage {
		t.Errorf("%d machines that were not checked have a row", n)
	}
	v.checkPage(v.get(at+"?show=checked").has(t, 200, "462 machines were checked", "By Nightly scan, 25 December, 05:00 UTC.", "Not checked 38", "Read in part 17", "1 to 25 of 462 machines"))
	v.checkPage(v.get(at+"?show=failed").has(t, 200, "38 machines were not checked", "Their findings stay as they were."))
	v.checkPage(v.get(at+"?show=part").has(t, 200, "17 machines were read in part", "unknown never counts as good", "1 to 17 of 17 machines"))
	v.get(at+"?show=nothing").has(t, 400)
	// The filters, their numbers beside each list, and the same machines as a file.
	used := v.get(at+"?show=checked&used=true").has(t, 200, "machines were checked", "Something open is used in attacks", "Owner and tag are those of today.")
	v.checkPage(used)
	v.checkPage(v.get(at+"?show=failed&was_exposed=true").has(t, 200, "3 machines were not checked", "Not checked 3", "db-shard-13", "2 exposed before", "19 Dec"))
	v.get(at+"?show=checked&owner=Web&q=web-0").has(t, 200, "Owner: Web", "Text: web-0", "Export")
	v.get(at+"?show=checked&owner=nobody-has-this").has(t, 200, "No machine of this list matches the filter.", "Clear the filter")
	v.get(at+"?show=checked&slower=0").has(t, 400)
	if a := v.get(at + "?filter=form&show=checked&is.owner=%3DWeb&tag=&q=&slower=5"); a.Status != 303 || a.Header.Get("Location") != at+"?owner=Web&show=checked&slower=5" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	var file struct {
		Items []map[string]any
		About struct{ Rows int }
	}
	if err := json.Unmarshal([]byte(v.get(at+"/machines/export?format=json&show=failed&was_exposed=true").Body), &file); err != nil || len(file.Items) != 3 || file.About.Rows != 3 {
		t.Fatalf("%v, %+v", err, file)
	}
	for _, x := range file.Items {
		// What was not measured, or cannot be, is empty and not zero.
		if x["state"] != "failed" || x["exposed_before"] == 0.0 || x["exposed_before"] == nil || x["exposed"] != nil || x["exposed_used_in_attacks"] != nil {
			t.Errorf("%v", x)
		}
	}
	v.get(at+"/machines/export?format=csv&show=failed").has(t, 200, "took_ms", "db-shard-13")
	v.get(at+"/machines/export?format=xlsx").has(t, 200)
	v.get(at+"/machines/export?format=csv&nothing=1").has(t, 400)
	// A scan of an older version did not measure that, and its page says so.
	for _, x := range list.Items {
		if x.CreatedAt.Before(demo.Now.AddDate(0, 0, -8)) && x.State == core.ScanCompletedWithErrors {
			v.get("/scans/"+x.ID).has(t, 200, "The marks of this scan do not say what attackers use").hasNot(t, "Exposed, used in attacks")
			break
		}
	}
	v.get(of(core.ScanCancelled)).has(t, 200, "cancelled by M. Okafor after 4 minutes.", "Nothing changed on the other 489, and none of their findings was closed.", "11 were checked, 489 were not", "Not checked by this scan 488", "Scan the other 489", "has checked them since, except for those that could not be reached.")
	v.get(of(core.ScanInterrupted)).has(t, 200, "Interrupted", "The console stopped during the scan. 17 of 462 machines were checked before that", "A scan is never continued on its own after a restart", "Not checked by this scan")
	v.get(of(core.ScanFailed)).has(t, 200, "Failed, no machine was checked", "Nothing was changed, and every finding stayed as it was.", "What to do", "Find out why no content came before. Detection content")
}

func TestSchedules(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.get("/schedules").has(t, 200, "Four of 5 are on.", "Every day at 06:00", "Monday to Friday at 12:00", "On day 1 at 23:00", "Every 8 hours from 00:00", "Switched off", "not started in time", "Give the schedule more time", "A run that was missed", "Two at the same time")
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
		{good("do", "preview"), "From 28 March 2027 it starts at 04:00 UTC, because the clocks in Berlin change that night."},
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
	v.get("/schedules").has(t, 200, "Four of 5 are on.")
	v.post("/schedules", good("name", `<i>Test</i>`)).has(t, 200, "The schedule <i>Test</i> is saved.", "Its first run is tomorrow at 05:00 UTC.")
	id := demo.ID("schedule", "Nightly scan")
	v.get("/schedules/"+id).has(t, 200, "The next run is tomorrow at 06:00 in Berlin, which is 05:00 UTC. It scans all 41 machines.", "Its last runs", "Delete it")
	v.post("/schedules/"+id, url.Values{"do": {"off"}}).has(t, 200, "The schedule Nightly scan is off.", "This schedule is off.")
	v.post("/schedules/"+id, url.Values{"do": {"on"}}).has(t, 200, "The schedule Nightly scan is on.")
	v.post("/schedules/"+id+"/run", nil).has(t, 200, "All machines, 25 December", "being checked now")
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
	rows := regexp.MustCompile(`<(?:a|span) class="cve"[^>]*>(CVE-[0-9-]+)</`).FindAllStringSubmatch(table, -1)
	if len(rows) < comparedRows || len(rows) > 2*comparedRows || rows[0][1] != "CVE-2024-6387" {
		t.Errorf("the table has %d rows and begins with %v", len(rows), rows[:min(3, len(rows))])
	}
}

// unchangedScan changed nothing on a machine with more open findings than one page of
// their list has.
type unchangedScan struct {
	core.Scans
	report []model.Finding
}

type noFindings struct{ core.Findings }

func (unchangedScan) Changes(context.Context, core.Principal, string, []core.EventKind, core.Page) (core.ScanChanges, error) {
	return core.ScanChanges{Counts: map[core.EventKind]int{}, List: core.List[core.FindingChangeRow]{Items: []core.FindingChangeRow{}}}, nil
}

func (m unchangedScan) Report(_ context.Context, _ core.Principal, _ string, to io.Writer) error {
	return json.NewEncoder(to).Encode(model.Report{Targets: []model.TargetReport{{Findings: m.report}}})
}

func (noFindings) List(context.Context, core.Principal, core.FindingFilter, core.FindingSort, core.Order, core.Page) (core.List[core.Finding], error) {
	return core.List[core.Finding]{Items: []core.Finding{}}, nil
}

// TestVersionsOfAnUnchangedMachine: a flaw that only the version data names is
// exposed by version in the table of the scan too, also when the list of findings
// had no room for it.
func TestVersionsOfAnUnchangedMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
	run := v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01"}})
	time.Sleep(20 * time.Millisecond)
	s := &v.s.opts.Services
	flaw := func(id string, kind model.FindingKind) model.Finding {
		return model.Finding{ID: id, Kind: kind, Title: "A flaw", Verdict: model.VerdictExposed, Priority: model.LevelMedium, Package: "openssl", InstalledVersion: "3.0.1"}
	}
	s.Scans = unchangedScan{s.Scans, []model.Finding{flaw("CVE-2023-0001", model.FindingRows), flaw("CVE-2023-0002", model.FindingDetection)}}
	s.Findings = noFindings{s.Findings}
	a := v.get(run.Path).has(t, 200, "Before and now")
	_, table, _ := strings.Cut(a.Body, "Before and now")
	first, second := strings.Index(table, "CVE-2023-0002"), strings.Index(table, "CVE-2023-0001")
	if first < 0 || second < first || strings.Contains(table[first:second], "xposed by version") || !strings.Contains(table[second:], "xposed by version") {
		t.Errorf("the table:\n%s", table)
	}
}
