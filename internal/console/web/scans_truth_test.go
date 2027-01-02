package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// What somebody found who looked at the area Scans with fresh eyes, each as a test.

// pause stops the scans of a machine, drop deletes it.
func (v *visitor) pause(names ...string) {
	v.t.Helper()
	for _, name := range names {
		v.json("PATCH", "/api/v1/machines/"+machineOf(name), `{"enabled":false}`, nil).has(v.t, 200)
	}
}

func (v *visitor) drop(name string) {
	v.t.Helper()
	v.json("DELETE", "/api/v1/machines/"+machineOf(name)+"?reason=test", "", nil).has(v.t, 204)
}

// names are the machines of the estate.
func (v *visitor) names() (out []string) {
	v.t.Helper()
	var list core.List[core.Machine]
	v.json("GET", "/api/v1/machines?limit=200", "", &list).has(v.t, 200)
	for _, m := range list.Items {
		out = append(out, m.Name)
	}
	return out
}

// TestOneClock: one scan has one time, on its page, in its log, on the dashboard, in the list of
// machines, in the head of a machine and in its history. It is the time of the reader, and while
// nobody knows the zone each of them says that it is UTC.
func TestOneClock(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	machine := "/machines/" + machineOf("web-01")
	pages := []string{v.scanOf("nightly 25"), "/scans", v.lastLog("web-01") + "log", "/", "/machines", machine, machine + "/history", "/vulnerabilities?st=fixed", "/cve/CVE-2024-6387"}
	clock := regexp.MustCompile(`\d\d:\d\d( UTC)?`)
	for _, path := range pages {
		a := v.get(path).has(t, 200)
		if strings.Contains(a.text(), "times in UTC") { // the history says it once
			continue
		}
		for _, x := range clock.FindAllString(withoutLog(a.text()), -1) {
			if !strings.HasSuffix(x, " UTC") && !strings.Contains(a.text(), x+" to ") {
				t.Errorf("%s: %s does not say that it is UTC", path, x)
			}
		}
		if !strings.Contains(a.Body, "data-zone") {
			t.Errorf("%s does not ask for the time zone", path)
		}
	}
	v.get(machine+"/history").has(t, 200, "Today, times in UTC", "05:0", "Thursday, 24 December")

	// 05:00 UTC is nine in the evening of the day before.
	v.inZone("America/Los_Angeles")
	for _, path := range pages {
		a := v.get(path)
		a.hasNot(t, " UTC", "05:00", "05:01", "05:12")
		if strings.Contains(a.Body, "data-zone") {
			t.Errorf("%s asks for what it knows", path)
		}
	}
	v.get(pages[0]).has(t, 200, "Today, 21:00 to 21:12")
	v.get("/").has(t, 200, "Thursday, 24 December 2026", "Today, 21:12")
	v.get("/machines").has(t, 200, "Today, 21:0")
	v.get(machine).has(t, 200, "Scanned today, 21:0")
	v.get(machine+"/history").has(t, 200, "Today21:0", "Wednesday, 23 December")
	v.get(v.lastLog("web-01")+"log").has(t, 200, "Today, 21:0")

	// A day that somebody has set is the same everywhere.
	at := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	west, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	if got := dueDay(demo.Now.In(west), at); got != "31 Dec" {
		t.Errorf("due on %s", got)
	}
	if got := dayIn(demo.Now.In(west), at); got != "30 Dec" {
		t.Errorf("the day of a time is %s", got)
	}
}

// withoutLog takes the lines of a log away: their clock has seconds, and the head of the page
// has the zone. An address of the network can look like a clock too.
func withoutLog(s string) string {
	return regexp.MustCompile(`[\d.]+:\d\d:\d\d|[\d.]{7,}:\d+`).ReplaceAllString(s, "")
}

// TestPagesHaveOneClock looks through the code of the pages of design A for a time that stays
// in UTC for a reader whose zone is known. A screen on a wall belongs to nobody, and the pages
// of before the design have UTC in their heads and go.
func TestPagesHaveOneClock(t *testing.T) {
	look := func(pattern, old, wrong, help string) {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatal(files, err)
		}
		for _, f := range files {
			if old != "" && regexp.MustCompile(old).MatchString(f) {
				continue
			}
			code, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range strings.Split(string(code), "\n") {
				if m := regexp.MustCompile(wrong).FindString(line); m != "" {
					t.Errorf("%s:%d %s: %s", f, i+1, help, m)
				}
			}
		}
	}
	look("*.go", `^(pages_report|finding_|api|export|flaw_parts\.go|words_reports\.go|parts\.go|settings_wall\.go|view\.go)|_test\.go$`, `\bmoment\(.*\+ " UTC|UTC\(\)\.Format\("[^"]*15:04.{0,12}`, "has a time in UTC, where whenIn, atTime or momentIn has the zone of the reader")
	look("templates/areas/*/*.html", "", `.{0,20}\bUTC\b`, "has a fixed UTC, where {{zone $.Now}} or {{zoneword $.Now}} knows better")
}

// List and Get of blindScans: nothing could be compared with the content.
func (s blindScans) List(ctx context.Context, p core.Principal, f core.ScanFilter, page core.Page) (core.List[core.Scan], error) {
	list, err := s.Scans.List(ctx, p, f, page)
	for i := range list.Items {
		if list.Items[i].MachinesCompared = 0; s.nothing && list.Items[i].Things != nil {
			list.Items[i].Things = &core.ScanCount{}
		}
	}
	return list, err
}

type homeWith struct {
	core.Vulnerabilities
	home func(*core.Home)
	news *core.ScanNews
}

func (s homeWith) Home(ctx context.Context, p core.Principal) (core.Home, error) {
	h, err := s.Vulnerabilities.Home(ctx, p)
	if s.home != nil {
		s.home(&h)
	}
	return h, err
}

func (s homeWith) OfScan(ctx context.Context, p core.Principal, id string) (core.ScanNews, error) {
	if s.news != nil {
		return *s.news, nil
	}
	return s.Vulnerabilities.OfScan(ctx, p, id)
}

// TestScanThatComparedNothing: nobody reads zero when nobody looked, in the list and on the
// dashboard as little as on the page of the scan.
func TestScanThatComparedNothing(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	scans := v.s.opts.Services.Scans
	// What a detection of its own has found or closed is known, and stands there.
	v.s.opts.Services.Scans = blindScans{Scans: scans}
	_, rows := v.get("/scans").rows()
	if got := rows[v.scanOf("of 2026-12-22")]; !strings.Contains(got, "35 not compared1 new1 fixed") {
		t.Errorf("the row: %s", got)
	}
	v.s.opts.Services.Scans = blindScans{Scans: scans, nothing: true}
	a := v.get("/scans").has(t, 200, "35 not compared")
	_, rows = a.rows()
	if got := rows[v.scanOf("of 2026-12-22")]; !strings.Contains(got, "Done35 of 35 machines35 not comparedNot countedNot counted") {
		t.Errorf("the row: %s", got)
	}
	if strings.Contains(a.Body, `class="pill on"`) {
		t.Error("a scan that compared nothing is good news")
	}
	v.checkPage(a)

	vulns := v.s.opts.Services.Vulnerabilities
	v.s.opts.Services.Vulnerabilities = homeWith{Vulnerabilities: vulns, home: func(h *core.Home) { h.LastScan.Compared = 0 }}
	v.get("/").has(t, 200, "35 of 41 machines", "Nothing could be compared").hasNot(t, "0 new", "0 fixed")
	v.s.opts.Services.Vulnerabilities = homeWith{Vulnerabilities: vulns, home: func(h *core.Home) { h.LastScan.Compared, h.LastScan.Fixed = 0, 1 }}
	v.get("/").has(t, 200, "35 of 41 machines. 1 fixed").hasNot(t, "0 new", "Nothing could be compared")
	v.s.opts.Services.Vulnerabilities = homeWith{Vulnerabilities: vulns, home: func(h *core.Home) { h.LastScan.Read, h.LastScan.Compared, h.LastScan.On = 0, 0, "mail-01" }}
	v.get("/").has(t, 200, "mail-01 was not read").hasNot(t, "0 new", "0 fixed", "could be compared")
	v.s.opts.Services.Vulnerabilities = vulns
	v.get("/").has(t, 200, "0 new, 0 fixed") // somebody has looked
}

// TestNobodyHasRepairedIt: what is gone because the content says something else, or because it
// could be read for the first time, is not fixed, and nothing of it says that an update is in.
func TestNobodyHasRepairedIt(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	row := func(cause core.Cause, title string) core.ScanNewsRow {
		return core.ScanNewsRow{Key: "x", Title: title, Do: "Update to 3.0.11", Kind: core.VulnUpdate, Severity: model.LevelMedium, Machines: 1, Names: []core.MachineRef{{Name: "debian12"}}, Version: "3.0.11-1~deb12u2", Cause: cause}
	}
	news := core.ScanNews{Counted: true, RuledOut: []core.ScanNewsRow{row(core.CauseContent, "OpenSSL is out of date"), row(core.CauseAccess, "CUPS is out of date"), row("", "sudo is out of date")}}
	v.s.opts.Services.Vulnerabilities = homeWith{Vulnerabilities: v.s.opts.Services.Vulnerabilities, news: &news}
	a := v.get(v.scanOf("nightly 25")).has(t, 200, "New 0", "Fixed 0", "Ruled out 3", "OpenSSL is out of date", "The content says now that it is not affected", "Read for the first time. It is not affected")
	a.hasNot(t, "is installed", "Nothing new", "Update to 3.0.11")
	v.checkPage(a)
}

// timePassed is a console on which the one time of a plan is over.
type timePassed struct {
	core.Schedules
	before core.Day
}

func (s timePassed) Update(ctx context.Context, p core.Principal, id string, in core.ScheduleInput) (core.Schedule, error) {
	if in.Enabled && in.Cadence.Kind == core.CadenceOnce && in.Cadence.On < s.before {
		return core.Schedule{}, core.Invalidf("on", "This time has passed. Choose a later one.")
	}
	return s.Schedules.Update(ctx, p, id, in)
}

// plan makes a plan with the form and returns its address.
func (v *visitor) plan(form url.Values) string {
	v.t.Helper()
	a := v.post("/scans", form).has(v.t, 200, "Planned: ")
	return regexp.MustCompile(`href="(/scans/plans/[a-z2-7]{26})">Open the plan`).FindStringSubmatch(a.Body)[1]
}

// TestPlanForOneTime: a plan for one time can be paused over its time and go on at another one,
// two people do not move it against each other, and its name has the day that it has.
func TestPlanForOneTime(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.inZone("UTC")
	once := url.Values{"m": {"all"}, "care": {"careful"}, "s": {"once"}, "day": {"2026-12-27"}, "time": {"22:00"}, "often": {"day"}, "at": {"22:00"}, "zone": {"UTC"}}
	at := v.plan(once)
	v.post(at, url.Values{"do": {"pause"}}).has(t, 200, "is paused")
	schedules := v.s.opts.Services.Schedules
	v.s.opts.Services.Schedules = timePassed{schedules, "2027-01-02"}
	for name, send := range map[string]func() answer{
		"the button alone": func() answer { return v.post(at, url.Values{"do": {"go"}}) },
		"with the form": func() answer {
			form := formOn(v.get(at), at)
			form.Set("do", "go")
			return v.post(at, form)
		},
	} {
		a := send().has(t, 422, "It is still paused.", "This time has passed. Choose a later one.", "Scan on 27 December 2026, 22:00", "Delete")
		form := formOn(a, at) // it has the address of the plan
		if form.Get("name") != "Scan on 27 December 2026, 22:00" || form.Get("day") != "2026-12-27" || form.Get("seen") == "" {
			t.Errorf("%s: the form has %v", name, form)
		}
		v.checkPage(a)
		if name == "the button alone" {
			form.Set("day", "2027-01-05")
			v.post(at, form).has(t, 200, "Saved", "It is still paused.", "Scan on 5 January 2027, 22:00")
			form = formOn(v.get(at), at)
			form.Set("day", "2026-12-27")
			v.post(at, form).has(t, 200, "Saved")
			continue
		}
		form.Set("day", "2027-01-05")
		form.Set("do", "go")
		v.post(at, form).has(t, 200, "Scan on 5 January 2027, 22:00 goes on", "Next: Tuesday, 5 January, 22:00").hasNot(t, "Paused")
		v.post(at, url.Values{"do": {"pause"}})
		form.Set("do", "")
		form.Set("day", "2026-12-27")
		delete(form, "seen")
		v.post(at, form)
	}
	v.s.opts.Services.Schedules = schedules

	// Two people have the page open, and both move it.
	first, second := formOn(v.get(at), at), formOn(v.get(at), at)
	first.Set("time", "04:00")
	v.post(at, first).has(t, 200, "Saved")
	second.Set("day", "2027-02-08")
	second.Set("time", "05:00")
	a := v.post(at, second).has(t, 409, "Nothing was saved.", "Somebody else has changed the time", "04:00")
	v.checkPage(a)
	if x := v.schedule(at); x.Cadence.On != "2026-12-27" || x.Cadence.Hour != 4 {
		t.Errorf("the plan of the first one is gone: %+v", x.Cadence)
	}
	// The name that the form has made follows, and it follows to another kind of plan too.
	form := formOn(a, at)
	v.post(at, form).has(t, 200, "Saved")
	if x := v.schedule(at); x.Name != "Scan on 8 February 2027, 05:00" {
		t.Errorf("the plan is called %q and runs on %s", x.Name, x.Cadence.On)
	}
	form = formOn(v.get(at), at)
	form.Set("s", "rep")
	form.Set("often", "sun")
	form.Set("at", "12:00")
	v.post(at, form).has(t, 200, "Weekly scan")
	form = formOn(v.get(at), at)
	form.Set("name", "Before the audit")
	form.Set("often", "mon")
	v.post(at, form).has(t, 200, "Before the audit")
	form = formOn(v.get(at), at)
	form.Set("often", "day")
	v.post(at, form).has(t, 200, "Before the audit").hasNot(t, "Daily scan")
}

func (v *visitor) schedule(path string) core.Schedule {
	v.t.Helper()
	x, err := v.s.opts.Services.Schedules.Get(demo.With(v.t.Context(), v.w), v.who, strings.Split(path, "/")[3])
	if err != nil {
		v.t.Fatal(err)
	}
	return x
}

// TestAllMachinesPaused: nobody is asked to add a machine that is there.
func TestAllMachinesPaused(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.One}, "j.hale")
	v.pause(v.names()...)
	v.s.opts.Services.Scans, v.s.opts.Services.Schedules = noHistory{v.s.opts.Services.Scans}, noPlans{v.s.opts.Services.Schedules}
	a := v.get("/scans").has(t, 200, "The scans of all machines are paused", "Open the machines")
	a.hasNot(t, "No machine yet", "Add a machine")
	v.checkPage(a)
	a = v.get("/scans/new").has(t, 200, "All machines are paused")
	a.hasNot(t, "No machine yet")
	if !regexp.MustCompile(`when-now" type="submit" disabled>`).MatchString(a.Body) {
		t.Error("the button looks as if a scan could start")
	}
	v.checkPage(a)
	v.post("/scans", url.Values{"m": {"all"}, "s": {"now"}}).has(t, 422, "There is no machine to scan, or all of them are paused.")
	v = visit(t, demo.Options{Size: demo.Empty}, "j.hale")
	v.get("/scans/new").has(t, 200, "No machine yet").hasNot(t, "are paused")
}

// TestScanTheOthers: the button promises the machines that it scans. What was paused or deleted
// since is not among them, and without one there is no button.
func TestScanTheOthers(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Small, Pace: time.Hour}, "m.okafor")
	names := v.names()
	run := v.running(url.Values{"m": {"all"}})
	v.post(run.Path+"/stop", nil).has(t, 200, "Scan again")
	v.pause(names[0])
	v.drop(names[1])
	n := len(names)
	a := v.get(run.Path).has(t, 200, "Scan "+itoa(n-2)+" of "+itoa(n)+" again")
	// The deleted machine keeps its name, and nothing leads to where it was.
	if strings.Contains(a.Body, "/machines/"+machineOf(names[1])) || !strings.Contains(a.text(), names[1]) {
		t.Errorf("a link to %s, which is gone", names[1])
	}
	again := v.post("/scans", url.Values{"m": {"rest"}, "scan": {strings.Split(run.Path, "/")[2]}})
	if x := v.scan(again.Path); x.Machines != n-2 {
		t.Errorf("%d machines are scanned", x.Machines)
	}
	v.post(again.Path+"/stop", nil)
	v.pause(names[2:]...)
	v.get(run.Path).has(t, 200, "Stopped by").hasNot(t, "again", "Scan the other")
	for _, x := range []struct {
		read, missing, left int
		want                string
	}{{0, 41, 41, "Scan again"}, {0, 4, 2, "Scan 2 of 4 again"}, {35, 6, 6, "Scan the other 6"}, {35, 6, 4, "Scan 4 of the other 6"}, {0, 1, 0, ""}} {
		if got := againText(x.read, x.missing, x.left); got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
}

// TestScanOfWhatWaits: five zeros and a tick are no answer for a machine on which packages wait
// for their maker.
func TestScanOfWhatWaits(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Waiting, Pace: time.Millisecond}, "j.hale")
	a := v.get("/scans").has(t, 200)
	order, _ := a.rows()
	i := slices.IndexFunc(order, func(to string) bool { return !strings.Contains(to, "/plans/") })
	a = v.get(order[i]).has(t, 200, "Nothing new and nothing fixed", " wait for the maker")
	if strings.Contains(a.Body, `calm-l"><svg class="i" aria-hidden="true"><use href="#i-check"`) {
		t.Error("the scan has a tick")
	}
	v.checkPage(a)
	tile := newTile(core.ScanTarget{State: core.TargetCompleted, Things: &core.TargetThings{MachineVulns: core.MachineVulns{Waiting: 9}}})
	if tile.Words != "9 wait for the maker" {
		t.Errorf("the tile: %+v", tile)
	}
}

// skipped is a console on which plans did not start.
type skipped struct {
	core.Schedules
	why string
}

func (s skipped) List(ctx context.Context, p core.Principal, page core.Page) (core.List[core.Schedule], error) {
	list, err := s.Schedules.List(ctx, p, page)
	for i := range list.Items {
		list.Items[i].SkippedAt, list.Items[i].SkipReason = demo.Now.Add(-time.Hour), s.why
	}
	return list, err
}

// TestPlanThatTheStopKeptBack: after a stop no plan says that everything is stopped.
func TestPlanThatTheStopKeptBack(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	schedules := v.s.opts.Services.Schedules
	stop := core.Stop{Since: demo.Now, By: core.Actor{Name: "j.hale"}, Reason: "storage alarm"}
	for _, why := range []string{core.SkippedByStop, core.AsError(stop.Err()).Message} { // an older version kept the sentence of the stop
		v.s.opts.Services.Schedules = skipped{schedules, why}
		a := v.get("/scans").has(t, 200, "Did not start today, 06:40 UTC: all scans were stopped")
		a.hasNot(t, "is stopped", "Nothing is scanned before", "j.hale")
		v.checkPage(a)
	}
}

// TestScansWithGaps: "Not all scanned" finds every scan that says so, whoever has ended it.
func TestScansWithGaps(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	_, all := v.get("/scans").rows()
	_, more := v.get("/scans?page=2").rows()
	_, got := v.get("/scans?st=not").has(t, 200).rows()
	for _, rows := range []map[string]string{all, more} {
		for to, text := range rows {
			if want := strings.Contains(text, " not scanned") && !strings.Contains(to, "/plans/"); want != (got[to] != "") {
				t.Errorf("%s: %v in the filter", text, !want)
			}
		}
	}
	if got[v.scanOf("stopped 24")] == "" {
		t.Error("the scan that somebody has stopped is not there")
	}
	// With another choice beside it there are both.
	_, both := v.get("/scans?st=not&st=done").rows()
	if both[v.scanOf("stopped 24")] == "" || both[v.scanOf("of 2026-12-22")] == "" {
		t.Errorf("%v", both)
	}
}

// TestListOfOnePlan: a list of one plan, of one machine or of one state has nothing else in it,
// also not on top, and a page behind the end is the last one.
func TestListOfOnePlan(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	run := v.running(url.Values{"m": {"some"}, "machine": {machineOf("web-01")}})
	for query, want := range map[string]bool{"": true, "?plan=" + planID("Nightly scan"): false, "?machine=" + machineOf("web-01"): true, "?machine=" + machineOf("bastion-02"): false, "?st=done": false} {
		a := v.get("/scans"+query).has(t, 200, "Stop all scans") // which ends all of them
		if got := strings.Contains(a.Body, `href="`+run.Path+`"`); got != want {
			t.Errorf("/scans%s shows the scan of web-01: %v", query, got)
		}
		v.checkPage(a)
	}
	v.get("/scans?page=3").has(t, 200, "26 to 36 of 36")
	v.get("/scans?page=99&st=plan").has(t, 200, "Nightly scan")
	v.get(v.scanOf("nightly 25")+"?page=9").has(t, 200, "26 to 41 of 41")
}

// TestWordsOfManyScans: how many run, wait, were stopped and were left out is counted.
func TestWordsOfManyScans(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	names := []string{"web-01", "bastion-02", "print-gw-01", "build-runner-07", "web-02"}
	var runs []answer
	for _, name := range names {
		runs = append(runs, v.running(url.Values{"m": {"some"}, "machine": {machineOf(name)}}))
	}
	a := v.get("/scans").has(t, 200, "2 more scans run") // in the sample all of them do
	a.hasNot(t, "more scans wait")
	both := v.running(url.Values{"m": {"some"}, "machine": {machineOf("web-01"), machineOf("bastion-02")}})
	v.post(both.Path+"/machines/0/stop", nil).has(t, 200, "Stopped for this machine", "The others go on.")
	v.post(both.Path+"/machines/1/stop", nil).has(t, 200, "Stopped for this machine", "It was the last one.").hasNot(t, "The others go on.")

	a = v.post("/stop", url.Values{"reason": {"storage"}}).has(t, 200, "5 machines", "in 6 scans")
	v.checkPage(a)
	a = v.post("/stop/lift", nil).has(t, 200, "5 machines were not scanned.")
	if a.Path != "/scans?st=stop" || !strings.Contains(a.text(), "Stopped by J. Hale") {
		t.Errorf("after the stop of several scans: %s", a.Path)
	}

	// A machine that was being read has a log, or a page that says what happened.
	a = v.get(runs[0].Path)
	a.href(t, runs[0].Path+"/machines/0/log")
	v.s.opts.Services.Logs = noLogs{v.s.opts.Services.Logs}
	v.get(runs[0].Path+"/machines/0/log").has(t, 200, "The scan was stopped while it read this machine").hasNot(t, "did not come")
	v.s.opts.Services.Scans = cutOff{v.s.opts.Services.Scans}
	v.get(v.scanOf("nightly 20")+"/machines/30/log").has(t, 200, "The scan was cut off while it read this machine")
	v.get(v.scanOf("nightly 20")).href(t, v.scanOf("nightly 20")+"/machines/30/log")
}

// cutOff is a console that ended while it read the machines.
type cutOff struct{ core.Scans }

func (s cutOff) Targets(ctx context.Context, p core.Principal, id string, states []core.TargetState, page core.Page) (core.List[core.ScanTarget], error) {
	list, err := s.Scans.Targets(ctx, p, id, states, page)
	for i := range list.Items {
		if x := &list.Items[i]; x.State == core.TargetInterrupted {
			x.StartedAt = demo.Now.AddDate(0, 0, -5)
		}
	}
	return list, err
}

// TestOneServerThatRefuses: the owner of one server reads the reason once, with what repairs it
// first, and no "other" machine.
func TestOneServerThatRefuses(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
	run := v.running(url.Values{"m": {"some"}, "machine": {machineOf("print-gw-02")}})
	time.Sleep(20 * time.Millisecond)
	a := v.get(run.Path).has(t, 200, "0 of 1 machine", "Scan again", "Not scanned", "Login refused", "print-gw-02. What was open on it still is.", "Fix", "Log")
	a.hasNot(t, "the other", "was not scanned")
	if n := strings.Count(a.text(), "Login refused") - strings.Count(a.text(), ": Login refused"); n != 1 { // the button says it to who hears it
		t.Errorf("the page says %d times that the login was refused", n)
	}
	if strings.Contains(a.Body, "<table") || strings.Contains(a.Body, `btn main" type="submit"`) {
		t.Error("the page has a table of one machine, or the button that repeats it leads")
	}
	a.href(t, "/settings/logins/refused/"+machineOf("print-gw-02"))
	a.href(t, "/machines/"+machineOf("print-gw-02"))
	v.checkPage(a)
	// With several machines a reason that names all of them does not stand in their rows again.
	a = v.get(v.scanOf("nightly 25"))
	rows := regexp.MustCompile(`(?s)<tr><td class="wide">.*?</tr>`).FindAllString(a.Body, -1)
	for _, row := range rows[:6] {
		if strings.Contains(row, "why-t") {
			t.Errorf("the reason stands twice: %s", answer{Body: row}.text())
		}
	}
	log := v.get(run.Path+"/machines/0/log").has(t, 200, "Login refused")
	if n := strings.Count(strings.ToLower(log.text()), "login refused"); n != 1 {
		t.Errorf("the log says it %d times", n)
	}
	log.hasNot(t, "The page of the access")
}

// TestTimesOfEachCare: how long a scan took is said for the care that it had, and nothing is
// guessed for one that nobody has tried.
func TestTimesOfEachCare(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
	a := v.get("/scans/new").has(t, 200)
	sum := regexp.MustCompile(`<p data-sum data-all="41 machines" data-careful="([^"]*)" data-normal="([^"]*)" data-thorough="([^"]*)" aria-live="polite">41 machines</p>`)
	if m := sum.FindStringSubmatch(a.Body); m == nil || m[1] != "" || m[2] != "12 min" || m[3] != "" {
		t.Errorf("the line above the button: %q", m)
	}
	v.running(url.Values{"m": {"all"}, "care": {"careful"}})
	time.Sleep(50 * time.Millisecond)
	if m := sum.FindStringSubmatch(v.get("/scans/new").Body); m == nil || m[1] == "" || m[2] != "12 min" || m[3] != "" {
		t.Errorf("after a gentle scan: %q", m)
	}
	a.has(t, 200, "No start after").hasNot(t, "Last start")
}

// TestFormThatIsSentTwice: the second press of a button starts nothing and plans nothing.
func TestFormThatIsSentTwice(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	two := url.Values{"m": {"some"}, "machine": {machineOf("web-01"), machineOf("bastion-02")}, "care": {"careful"}}
	first, second := v.running(two), v.running(two)
	if first.Path != second.Path {
		t.Error("the same scan runs twice")
	}
	two.Set("care", "normal")
	if third := v.running(two); third.Path == first.Path {
		t.Error("another scan is taken for the same one")
	}
	plan := url.Values{"m": {"all"}, "care": {"careful"}, "s": {"rep"}, "often": {"sun"}, "at": {"03:00"}, "zone": {"UTC"}}
	if a, b := v.plan(plan), v.plan(plan); a != b {
		t.Error("the same plan is there twice")
	}
}

// TestFileOfAScan: the full result names files and settings of the machines, which the log
// keeps from who only reads. So does this.
func TestFileOfAScan(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	file := v.scanOf("nightly 25") + "/report"
	for name, may := range map[string]bool{"m.okafor": true, "j.hale": true, "t.nakamura": false, "l.costa": false, "r.lindqvist": false, "audit-2026": false} {
		v.as(name)
		if a := v.get(v.scanOf("nightly 25")).has(t, 200); strings.Contains(a.Body, file) != may {
			t.Errorf("%s is offered the file: %v", name, !may)
		}
		want := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[may]
		for _, path := range []string{file, "/api/v1" + file} {
			if a := v.get(path); a.Status != want {
				t.Errorf("%s gets %d from %s", name, a.Status, path)
			}
		}
	}
}
