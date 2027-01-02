package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// The area Scans. What the pages have to hold is in design-a/MUST-HOLD.md and in
// docs/SCAN_CONTROL.md.

// inZone makes the browser of the visitor one of this time zone.
func (v *visitor) inZone(zone string) { v.cookies[ZoneCookie] = zone }

func (v *visitor) scanOf(name string) string { return "/scans/" + demo.ID("scan", name) }

// running starts a scan that does not end and returns its address.
func (v *visitor) running(form url.Values) answer {
	v.t.Helper()
	a := v.post("/scans", form)
	if a.Status != 200 || !strings.HasPrefix(a.Path, "/scans/") {
		v.t.Fatalf("no scan: %d %s %.300s", a.Status, a.Path, a.text())
	}
	return a
}

// TestScanPages goes along every link of the area, in every estate.
func TestScanPages(t *testing.T) {
	walk(t, []string{"/scans", "/scans/new", "/scans?st=plan", "/scans?st=not", "/scans?st=stop&st=done", "/scans?page=99", "/stop"}, `^/(scans|stop)\b`)
}

// TestHostileScans: the names of machines, plans and people are text on every page of the area,
// also while a scan runs and in the forms.
func TestHostileScans(t *testing.T) {
	for _, size := range []demo.Size{demo.Usual, demo.Large} {
		v := visit(t, demo.Options{Size: size, Hostile: true, Pace: time.Hour}, "m.okafor")
		run := v.running(url.Values{"m": {"all"}})
		pages := []string{"/scans", run.Path, run.Path + "?page=2", v.scanOf("nightly 25"), v.scanOf("nightly 25") + "?news=all&show=not&in=%3Cscript%3E", "/scans/new?machine=" + machineOf("web-01"), "/stop", v.lastLog("web-01") + "log?lines=all", v.lastLog("web-01") + "bundle?facts=true"}
		for _, p := range pages {
			a := v.get(p).has(t, 200)
			v.checkPage(a)
			if raw := rawHostile(a.Body); raw != "" {
				t.Errorf("%s has the raw text %q", p, raw)
			}
		}
		a := v.post("/stop", url.Values{"reason": {demo.Hostile}})
		v.checkPage(a)
		if raw := rawHostile(a.Body + v.get("/scans").Body); raw != "" {
			t.Errorf("the stop has the raw text %q", raw)
		}
	}
}

// lastLog is the address of the last log of a machine, without its last word.
func (v *visitor) lastLog(name string) string {
	v.t.Helper()
	var list core.LogPage
	v.json("GET", "/api/v1/logs?last=true&machine="+machineOf(name), "", &list)
	if len(list.Items) == 0 {
		v.t.Fatalf("%s has no log", name)
	}
	return "/scans/" + list.Items[0].ScanID + "/machines/" + itoa(list.Items[0].Position) + "/"
}

var scanRow = regexp.MustCompile(`(?s)<tr><td class="wide"><a class="row" href="([^"]+)">.*?</tr>`)

// rows are the rows of the list, as text, by their address.
func (a answer) rows() (order []string, text map[string]string) {
	text = map[string]string{}
	for _, m := range scanRow.FindAllStringSubmatch(a.Body, -1) {
		order, text[m[1]] = append(order, m[1]), strings.TrimSpace(answer{Body: m[0]}.text())
	}
	return order, text
}

// TestScanList: what runs is on top with its progress and the stop, then what is planned, the
// next one first, and then what is done. Nothing that was not read has a good word or a zero.
func TestScanList(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	a := v.get("/scans").has(t, 200, "New scan", "1 to 25 of 36")
	a.hasNot(t, "Stop all scans")
	order, rows := a.rows()
	if len(order) != 25 || !strings.HasPrefix(order[0], "/scans/plans/") || rows[order[0]] != "Web and edge, weekdaysTags edge and webToday, 11:00 UTCPlannedNot scanned yetNot countedNot countedNo time" {
		t.Errorf("%d rows, the first one is %s: %q", len(order), order[0], rows[order[0]])
	}
	plans := 0
	for _, to := range order {
		if !strings.HasPrefix(to, "/scans/plans/") {
			break
		}
		plans++
	}
	if plans != 5 || order[5] != v.scanOf("nightly 25") || !strings.Contains(rows[order[4]], "Paused") {
		t.Errorf("%d plans, then %s", plans, order[5])
	}
	for name, want := range map[string]string{
		"nightly 25":    "Nightly scanAll machinesToday, 05:00 UTCDone35 of 41 machines6 not scanned0 new0 fixed12 min",
		"stopped 24":    "All machinesStopped by M. OkaforYesterday, 13:50 UTCStopped11 of 41 machines30 not scanned0 new0 fixed4 min",
		"nightly 20":    "Nightly scanAll machines20 December, 05:00 UTCCut off17 of 35 machines18 not scanned0 new0 fixed5 min",
		"of 2026-12-22": "Nightly scanAll machines22 December, 05:00 UTCDone35 of 35 machines1 new1 fixed11 min",
		"office 23":     "Offices, in the eveningTag office23 December, 18:00 UTCDone2 of 5 machines3 not scanned0 new0 fixed2 h",
		// Nobody has counted this one, and the last one read nothing. Neither has a zero.
		"of 2026-12-15": "Nightly scanAll machines15 December, 05:00 UTCDone35 of 35 machinesNot countedNot counted11 min",
		"deploy 16":     "Tag webBy the API token Ticket sync16 December, 09:30 UTCFailed0 of 7 machines7 not scannedNot countedNot countedNo time",
	} {
		if got := rows[v.scanOf(name)]; got != want {
			t.Errorf("%s:\n%q, want\n%q", name, got, want)
		}
	}
	// Only what is whole has the mark of good news.
	for _, row := range scanRow.FindAllStringSubmatch(a.Body, -1) {
		if good := strings.Contains(row[0], `class="pill on"`); good && strings.Contains(row[0], "not scanned") || !good && strings.Contains(row[0], "35 of 35") && !strings.Contains(row[0], "17 of") {
			t.Errorf("good news: %v in %s", good, answer{Body: row[0]}.text())
		}
	}
	if order, _ := v.get("/scans?page=2").has(t, 200, "26 to 36 of 36").rows(); len(order) != 11 || strings.HasPrefix(order[0], "/scans/plans/") {
		t.Errorf("the second page: %v", order)
	}

	run := v.running(url.Values{"m": {"all"}})
	a = v.get("/scans").has(t, 200, "Stop all scans", "Started by J. Hale, today, ", "0 scanned, 41 to go", "37 wait")
	if top, list := strings.Index(a.Body, `class="card run"`), strings.Index(a.Body, "<table"); top < 0 || top > list || !strings.Contains(a.Body, `action="`+run.Path+`/stop" method="post"`) || !strings.Contains(a.Body, "data-follow") {
		t.Error("what runs does not stand on top with its stop")
	}
	if _, rows := a.rows(); rows[run.Path] != "" {
		t.Error("what runs is in the list of what is done too")
	}
	v.checkPage(a)

	// Somebody who reads gets no plan and no button.
	v.as("l.costa")
	a = v.get("/scans").has(t, 200, "All machines", "As planned", "0 scanned, 41 to go")
	a.hasNot(t, "New scan", "Stop all", "StopAll", "Nightly scan", "Paused")
	v.checkPage(a)
}

func TestScanFilter(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	for query, want := range map[string][2]string{
		"st=plan":                        {"Planned", "Done"},
		"st=stop":                        {"Stopped by M. Okafor", "Nightly scan"},
		"st=not":                         {"Cut off", "35 of 35"},
		"st=done":                        {"35 of 35", "Cut off"},
		"plan=" + planID("Offices"):      {"Offices, in the evening", "All machines"},
		"machine=" + machineOf("web-01"): {"On web-01", "Offices, in the evening"},
	} {
		a := v.get("/scans?"+query).has(t, 200, want[0], "take this filter away")
		for _, row := range scanRow.FindAllStringSubmatch(a.Body, -1) {
			if strings.Contains(answer{Body: row[0]}.text(), want[1]) {
				t.Errorf("%s has %s", query, answer{Body: row[0]}.text())
			}
		}
		v.checkPage(a)
	}
	v.get("/scans?st=plan&plan="+planID("Nightly scan")+"&machine="+machineOf("web-01")).has(t, 200, "Nothing matches")
	for _, bad := range []string{"st=x", "plan=1", "machine=x", "colour=red"} {
		v.get("/scans?"+bad).has(t, 400)
	}
	// An address of before the design keeps what it meant.
	for old, now := range map[string]string{
		"state=cancelled": "/scans?st=stop", "state=failed&state=interrupted": "/scans?st=not", "state=completed&since=2026-12-20T00:00:00Z": "/scans?st=done", "trigger=api": "/scans", "q=web": "/scans",
		"schedule=" + planID("Nightly scan"): "/scans?plan=" + planID("Nightly scan"),
	} {
		if a := v.send("GET", "/scans?"+old, nil, nil); a.Header.Get("Location") != now {
			t.Errorf("%s leads to %q, want %q", old, a.Header.Get("Location"), now)
		}
	}
}

func planID(name string) string {
	return demo.ID("schedule", map[string]string{"Offices": "Offices, in the evening"}[name]+map[bool]string{true: name}[name != "Offices"])
}

// noHistory is a console in which nothing was planned and nothing done.
type noHistory struct{ core.Scans }

func (noHistory) List(context.Context, core.Principal, core.ScanFilter, core.Page) (core.List[core.Scan], error) {
	return core.List[core.Scan]{}, nil
}
func (noHistory) Count(context.Context, core.Principal, core.ScanFilter) (int, error) { return 0, nil }

type noPlans struct{ core.Schedules }

func (noPlans) List(context.Context, core.Principal, core.Page) (core.List[core.Schedule], error) {
	return core.List[core.Schedule]{}, nil
}

// TestFirstStepOfScans: with nothing planned and nothing done there is one clear next step.
func TestFirstStepOfScans(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Empty}, "j.hale")
	a := v.get("/scans").has(t, 200, "No machine yet", "Add a machine")
	a.hasNot(t, "New scan", "Filter")
	v = visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Scans, v.s.opts.Services.Schedules = noHistory{v.s.opts.Services.Scans}, noPlans{v.s.opts.Services.Schedules}
	a = v.get("/scans").has(t, 200, "No scan yet", " machines are ready", "New scan")
	if strings.Count(a.text(), "New scan") != 1 || strings.Contains(a.Body, "<table") {
		t.Error("more than one way begins here")
	}
	v.checkPage(a)
	v.as("l.costa")
	v.checkPage(v.get("/scans").has(t, 200, "No scan yet"))
	v.get("/scans").hasNot(t, "New scan")
}

// TestNewScan: one form for now, later and again and again. It begins gentle, says what a scan
// does, and a mistake stands at its field with everything that was typed.
func TestNewScan(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	a := v.get("/scans/new").has(t, 200, "All machines41", "Some machines", "Machines with a tag", "Gentle", "Normal", "Fast", "Changes nothing on a machine", "Start the scan", "41 machines")
	// Nothing in the product does more than ask, so nothing of that kind is named.
	a.hasNot(t, "touch", "exploit", "attack", "intrusive")
	v.checkPage(a)
	form := formOn(a, "/scans")
	if form.Get("care") != "careful" || form.Get("s") != "now" || form.Get("m") != "all" {
		t.Errorf("the form begins with %v", form)
	}
	if a := v.get("/scans/new?machine=" + machineOf("web-01")); formOn(a, "/scans").Get("m") != "some" || formOn(a, "/scans").Get("machine") != machineOf("web-01") {
		t.Error("a machine of the address is not chosen")
	}
	with := func(pairs ...string) url.Values {
		f := url.Values{}
		for k, x := range form {
			f[k] = slices.Clone(x)
		}
		for i := 0; i < len(pairs); i += 2 {
			f.Set(pairs[i], pairs[i+1])
		}
		return f
	}
	for _, x := range []struct {
		form  url.Values
		words []string
	}{
		{with("m", "some"), []string{"Nothing was started.", "Choose at least one machine."}},
		{with("m", "tag"), []string{"Choose at least one tag."}},
		{with("m", "tag", "tag", "no-such-tag"), []string{"There is no machine to scan"}},
		{with("m", "nonsense"), []string{"Choose which machines are scanned."}},
		{with("care", "reckless"), []string{"The care is careful, normal or thorough."}},
		{with("s", "once", "day", "2026-12-24", "time", "22:00"), []string{"Nothing was planned.", "This time has passed. Choose a later one."}},
		{with("s", "once", "day", ""), []string{"Choose a day."}},
		{with("s", "once", "time", "25:00"), []string{"Give a time with 24 hours"}},
		{with("s", "rep", "zone", "Europe/Berln"), []string{"Did you mean Europe/Berlin?"}},
		{with("s", "rep", "at", "22:00", "until", "21:30"), []string{"This is 30 minutes before the start."}},
		{with("s", "rep", "care", "thorough"), []string{"Fast is for one scan. Choose gentle or normal for one that repeats."}},
		{with("s", "rep", "often", "sometimes"), []string{"Choose how often."}},
	} {
		a := v.post("/scans", x.form).has(t, 422, x.words...)
		if back := formOn(a, "/scans"); back.Get("s") != x.form.Get("s") || back.Get("zone") != x.form.Get("zone") {
			t.Errorf("%v: what was typed is gone: %v", x.form, back)
		}
		v.checkPage(a)
	}
	run := v.post("/scans", with("m", "some", "machine", machineOf("web-01")))
	if x := v.scan(run.Path); x.Machines != 1 || x.Care != core.CareCareful || x.Scope.Machine != "web-01" {
		t.Errorf("%+v", x)
	}
	v.post("/scans", with("m", "tag", "tag", "web", "care", "thorough")).has(t, 200, "Tag web")

	// Later and again and again are plans. They get a name that nobody has yet.
	v.inZone("Europe/Berlin")
	once := with("s", "once", "day", "2026-12-27", "time", "22:00", "zone", "Europe/Berlin")
	v.post("/scans", once).has(t, 200, "Planned: Sunday, 27 December, 22:00", "Scan on 27 December 2026, 22:00", "Planned")
	v.post("/scans", with("s", "rep", "often", "sun", "at", "03:00", "zone", "Europe/Berlin", "until", "06:00")).has(t, 200, "Planned: Sunday, 27 December, 03:00", "Weekly scan")
	v.post("/scans", with("s", "rep", "often", "day", "at", "23:00", "zone", "Europe/Berlin")).has(t, 200, "Planned: today, 23:00", "Nightly scan 2")
	v.post("/scans", with("m", "tag", "tag", "web", "s", "rep", "often", "last", "at", "12:00", "zone", "Europe/Berlin")).has(t, 200, "Monthly scan, web")

	// Nothing starts during a stop, and the form says why.
	v.post("/stop", url.Values{"reason": {"storage"}})
	a = v.get("/scans/new").has(t, 200, "All scans are stopped")
	if !regexp.MustCompile(`<button class="btn main when-now" type="submit" disabled>`).MatchString(a.Body) {
		t.Error("the button looks as if a scan could start")
	}
	v.post("/scans", form).has(t, 422, "All scans are stopped. Somebody has to let them go on first.")
	v.as("l.costa")
	v.get("/scans/new").has(t, 403)
	v.post("/scans", form).has(t, 403)
}

func (v *visitor) scan(path string) core.Scan {
	v.t.Helper()
	x, err := v.s.opts.Services.Scans.Get(demo.With(v.t.Context(), v.w), v.who, strings.Split(path, "/")[2])
	if err != nil {
		v.t.Fatal(err)
	}
	return x
}

// TestScanThatRuns: which machine is at which step, what waits and why, and the stop of one
// machine and of all.
func TestScanThatRuns(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	one := v.running(url.Values{"m": {"some"}, "machine": {machineOf("web-01")}})
	one.has(t, 200, "web-01", "0 scanned, 1 to go", "Logs in")
	if strings.Contains(one.Body, "/machines/0/stop") {
		t.Error("a scan of one machine has two buttons that do the same")
	}
	a := v.running(url.Values{"m": {"all"}}).has(t, 200, "All machines", "Started by J. Hale", "0 scanned, 41 to go", "Logs in", "Waits", "1 to 25 of 41")
	v.checkPage(a)
	if strings.Count(a.Body, "Logs in</span>") != 4 || !strings.Contains(a.Body, "data-follow") {
		t.Errorf("%d machines are being read", strings.Count(a.Body, "Logs in</span>"))
	}
	found := false
	for _, page := range []string{"", "?page=2"} {
		found = found || strings.Contains(v.get(a.Path+page).text(), "Waits, another scan reads it")
	}
	if !found {
		t.Error("nobody learns that web-01 waits for the other scan")
	}
	// One machine is taken out, and the others go on.
	to := a.href(t, a.Path+"/machines/")
	to = strings.TrimSuffix(to, "log") + map[bool]string{true: "stop"}[strings.HasSuffix(to, "log")]
	v.post(to, nil).has(t, 200, "Stopped for this machine", "1 not scanned", "40 to go", "Stopped by J. Hale")
	v.post(to, nil).has(t, 200, "It was over before")
	v.post(a.Path+"/machines/99/stop", nil).has(t, 404)
	v.post(a.Path+"/nonsense", nil).has(t, 404)

	v.as("l.costa")
	page := v.get(a.Path).has(t, 200, "Logs in", "Log")
	page.hasNot(t, "Stop all", "StopStop")
	if strings.Contains(page.Body, `method="post"`) && strings.Contains(page.Body, "/stop") {
		t.Error("somebody who only reads is offered a stop")
	}
	v.post(to, nil).has(t, 403)
	v.post(a.Path+"/stop", nil).has(t, 403)

	v.as("j.hale")
	end := v.post(a.Path+"/stop", nil).has(t, 200, "Stopped by J. Hale", "What was open on the machines still is.", "Scan again", "0 of 41 machines")
	end.hasNot(t, "Nothing new", "New 0", "Fixed 0")
	v.checkPage(end)
	again := v.post("/scans", url.Values{"m": {"rest"}, "scan": {strings.Split(a.Path, "/")[2]}}).has(t, 200, "to go")
	if again.Path == a.Path || !strings.HasPrefix(again.Path, "/scans/") {
		t.Errorf("the others: %s", again.Path)
	}
	// The address of before the design, also from "Add a machine".
	v.post(again.Path+"/cancel", nil).has(t, 200, "Stopped by J. Hale")
}

// TestScanThatIsOver: what was not read and how to repair it, what is new and what is fixed
// with the numbers of the list, and what each machine had then.
func TestScanThatIsOver(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get(v.scanOf("nightly 25")).has(t, 200, "Nightly scan", "Today, 05:00 to 05:12 UTC", "35 of 41 machines", "Scan the other 6", "Not scanned", "Login refusedprint-gw-02", "The port is closedbuild-runner-07", "No answeredge-lb-03",
		"dr-standby-01, kiosk-lobby-01 and legacy-billing-02", "Nothing new and nothing fixed on 35 machines", "1 thing not read", "1 to 25 of 41", "About this scan", "Everything as a file")
	v.checkPage(a)
	for _, to := range []string{"/settings/logins/refused/" + machineOf("print-gw-02"), "/settings/logins/host-keys"} {
		a.href(t, to) // each reason has its way out
	}
	if strings.Contains(a.Body, `calm-l"><svg class="i" aria-hidden="true"><use href="#i-check"`) {
		t.Error("a scan that missed machines has a tick")
	}
	a.hasNot(t, ">New<", ">Fixed<") // no column that is empty on every row
	// The machines that were not read stand first, and none of them has numbers.
	first := regexp.MustCompile(`(?s)<tr><td class="wide">.*?</tr>`).FindAllString(a.Body, -1)
	for i, row := range first {
		if not := strings.Contains(row, "Not scanned"); not != (i < 6) || not && strings.Contains(row, `class="scale"`) {
			t.Errorf("row %d: %s", i, answer{Body: row}.text())
		}
	}

	// What it changed has the numbers of the list and of the service.
	at := v.scanOf("of 2026-12-22")
	a = v.get(at).has(t, 200, "New 1", "Fixed 1", "is installed", "OpenSSH is out of date", "35 machines")
	a.hasNot(t, "Not scanned", "Scan the other")
	// The machines on which something has changed stand first.
	marks := ""
	for _, row := range regexp.MustCompile(`(?s)<tr><td class="wide">.*?</tr>`).FindAllString(a.Body, -1) {
		marks += map[bool]string{true: "x", false: "-"}[regexp.MustCompile(`class="num">\d+<span class="phone-w"> (new|fixed)`).MatchString(row)]
	}
	if !regexp.MustCompile(`^x+-+$`).MatchString(marks) {
		t.Errorf("the machines: %s", marks)
	}
	v.checkPage(a)
	news, err := v.s.opts.Services.Vulnerabilities.OfScan(demo.With(t.Context(), v.w), v.who, demo.ID("scan", "of 2026-12-22"))
	if x := v.scan(at); err != nil || len(news.New) != x.Things.New || len(news.Fixed) != x.Things.Fixed {
		t.Errorf("%+v and %+v, %v", x.Things, news, err)
	}
	for _, x := range news.New {
		if x.Known != strings.Contains(a.Body, vulnHref(x.Key)) {
			t.Errorf("%s: a page %v, a link %v", x.Title, x.Known, !x.Known)
		}
	}
	// A new thing has the level that it has on the machine.
	targets, err := v.s.opts.Services.Scans.Targets(demo.With(t.Context(), v.w), v.who, demo.ID("scan", "of 2026-12-22"), nil, core.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range news.New {
		if !slices.ContainsFunc(targets.Items, func(at core.ScanTarget) bool {
			return at.Machine.ID == x.Names[0].ID && at.State == core.TargetCompleted
		}) {
			t.Errorf("%s is new on %s, which the scan did not read", x.Title, x.Names[0].Name)
		}
		for _, at := range targets.Items {
			if at.Machine.ID == x.Names[0].ID && at.Things.Severities.Get(x.Severity) == 0 {
				t.Errorf("%s is %s, and %s has %+v", x.Title, x.Severity, at.Machine.Name, at.Things.Severities)
			}
		}
	}
	// The dashboard says the same about its last scan.
	home, err := v.s.opts.Services.Vulnerabilities.Home(demo.With(t.Context(), v.w), v.who)
	if last := v.scan(v.scanOf("nightly 25")); err != nil || home.LastScan.New != last.Things.New || home.LastScan.Fixed != last.Things.Fixed {
		t.Errorf("the dashboard has %+v, the scan %+v, %v", home.LastScan, last.Things, err)
	}
	v.get(at+"?show=changed").has(t, 200, "New or fixed", "desk-ops-14").hasNot(t, "bastion-02")
	v.get(at+"?in=web").has(t, 200, "web-01").hasNot(t, "bastion-02")
	v.get(at+"?in=nothing-has-this-name").has(t, 200, "Nothing matches")

	// Nobody has counted the changes of this one, so it has no number for them.
	a = v.get(v.scanOf("of 2026-12-15")).has(t, 200, "35 machines", "Scanned")
	a.hasNot(t, "New 0", "Fixed 0", "Nothing new", "class=\"scale\"")
	// A scan that did not come to its end says why, and that nothing was closed by it.
	a = v.get(v.scanOf("nightly 20")).has(t, 200, "The console stopped during this scan", "17 of 35 machines were scanned before. What was open on the others still is.", "Scan the other 18")
	a.hasNot(t, "fixed on 35")
	a = v.get(v.scanOf("deploy 16")).has(t, 200, "No scan starts with old detection content", "What was open on the machines still is.", "0 of 7 machines", "By the API token Ticket sync")
	a.hasNot(t, "Nothing new", "New 0", "Everything as a file", "Stopped") // nobody has stopped it
	v.get(v.scanOf("stopped 24")).has(t, 200, "Stopped by M. Okafor, yesterday, 13:54", "11 of 41 machines were scanned before.", "Scan the other 30")
	v.get(v.scanOf("office 23")).has(t, 200, "The time of the plan was over", "No start after23 December, 20:00")
	file := v.get(v.scanOf("nightly 25") + "/report")
	if file.Status != 200 || !strings.HasPrefix(file.Header.Get("Content-Type"), "application/json") {
		t.Errorf("the file: %d %s", file.Status, file.Header.Get("Content-Type"))
	}
	v.as("l.costa")
	v.get(v.scanOf("nightly 25")).has(t, 200, "Not scanned", "Nothing new").hasNot(t, "Scan the other")
	v.get("/scans/"+strings.Repeat("a", 26)).has(t, 404)
}

// TestScanOfAMachineThatHidesSomething: numbers of a machine that was not read in full never
// stand alone.
func TestScanOfAMachineThatHidesSomething(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	scans := v.s.opts.Services.Scans
	v.s.opts.Services.Scans = holdingScans{scans, []*model.Containers{docker, noOne}}
	a := v.get(v.scanOf("nightly 25")+"?show=part").has(t, 200, "12 containers, not scanned", "containers not known")
	v.checkPage(a)
	// What detections of their own have found stands there, with the word that the rest was not
	// compared. Without a finding there is no row of zeros.
	v.s.opts.Services.Scans = blindScans{Scans: scans}
	a = v.get(v.scanOf("nightly 25")).has(t, 200, "Not compared", "No version data for this system")
	if seen := strings.Count(a.Body, `class="scale`); seen == 0 || seen > strings.Count(a.Body, `<span class="pill">Not compared</span>`) {
		t.Errorf("%d machines with numbers", seen)
	}
	a.hasNot(t, "Nothing new", "nothing fixed") // no good news without a comparison
	v.s.opts.Services.Scans = blindScans{Scans: scans, nothing: true}
	if a = v.get(v.scanOf("nightly 25")).has(t, 200, "Not compared"); strings.Contains(a.Body, `class="scale`) {
		t.Error("a machine that could not be compared has zeros")
	}
}

// blindScans could compare nothing with version data on any machine. With nothing, no detection
// has found anything either.
type blindScans struct {
	core.Scans
	nothing bool
}

func (s blindScans) Targets(ctx context.Context, p core.Principal, id string, states []core.TargetState, page core.Page) (core.List[core.ScanTarget], error) {
	list, err := s.Scans.Targets(ctx, p, id, states, page)
	for i := range list.Items {
		if list.Items[i].VersionState = core.VersionNone; s.nothing {
			list.Items[i].Things = &core.TargetThings{}
		}
	}
	return list, err
}

// TestPlan: the same form with pause and delete. What a plan has from the API and the form has
// no field for stays as it is.
func TestPlan(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.inZone("Europe/Berlin")
	at := "/scans/plans/" + planID("Nightly scan")
	a := v.get(at).has(t, 200, "Nightly scan", "NextTomorrow, 06:00", "LastToday, 06:00", "All of this plan", "Pause", "Delete")
	v.checkPage(a)
	form := formOn(a, at)
	if form.Get("care") != "normal" || form.Get("s") != "rep" || form.Get("often") != "day" || form.Get("at") != "06:00" || form.Get("until") != "06:30" || form.Get("zone") != "Europe/Berlin" || form.Get("seen") == "" {
		t.Errorf("%v", form)
	}
	form.Set("often", "mon")
	form.Set("care", "careful")
	form.Set("name", "Every <b>Monday</b>")
	v.post(at, form).has(t, 200, "Saved", "Next: Monday, 28 December, 06:00.", "Every <b>Monday</b>", "Every Monday")
	// A second person had the old page open and changes the same field.
	form.Set("care", "normal")
	old := formOn(a, at)
	old.Set("often", "fri")
	v.post(at, old).has(t, 409, "Nothing was saved.", "Somebody else has changed how often it runs")
	v.post(at, url.Values{"do": {"pause"}}).has(t, 200, "is paused", "Paused", "Go on").hasNot(t, "Next")
	v.get("/scans").has(t, 200, "Paused")
	v.post(at, url.Values{"do": {"go"}}).has(t, 200, "goes on", "Next: Monday, 28 December, 06:00.")
	// Nothing is deleted with one press.
	v.checkPage(v.post(at, url.Values{"do": {"delete"}}).has(t, 200, "Delete Every <b>Monday</b>?", "Its scans stay in the list."))
	v.get(at).has(t, 200)
	v.post(at, url.Values{"do": {"delete"}, "sure": {"1"}}).has(t, 200, "is deleted", "Its scans stay in the list.")
	v.get(at).has(t, 404)

	// Every few hours has no word in the form, and saving keeps it.
	hours := "/scans/plans/" + planID("Build machines, every 8 hours")
	a = v.get(hours).has(t, 200, "Every 8 hours", "Paused")
	v.post(hours, formOn(a, hours)).has(t, 200, "Saved", "Paused", "Every 8 hours")
	x, err := v.s.opts.Services.Schedules.Get(demo.With(t.Context(), v.w), v.who, planID("Build machines, every 8 hours"))
	if err != nil || x.Cadence.Kind != core.CadenceHours || x.Cadence.Hours != 8 || x.Enabled {
		t.Errorf("%+v, %v", x, err)
	}
	v.as("l.costa")
	v.get(hours).has(t, 403)
}

// TestReaderZone: times are in the zone of the browser, over midnight and over a change of the
// clocks too, and say that they are UTC while nobody knows the zone.
func TestReaderZone(t *testing.T) {
	at := func(s string) time.Time {
		x, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	in := func(zone, now string) time.Time {
		r, _ := http.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: ZoneCookie, Value: zone})
		return readerNow(at(now), r)
	}
	for _, x := range []struct{ zone, now, from, to, want string }{
		{"UTC", "2026-12-25T07:40:00Z", "2026-12-25T05:00:00Z", "2026-12-25T05:12:00Z", "Today, 05:00 to 05:12 UTC"},
		{"Europe/Berlin", "2026-12-25T07:40:00Z", "2026-12-25T05:00:00Z", "2026-12-25T05:12:00Z", "Today, 06:00 to 06:12"},
		{"Europe/Berlin", "2026-12-25T07:40:00Z", "2026-12-24T22:40:00Z", "2026-12-25T00:10:00Z", "Yesterday, 23:40, to today, 01:10"},
		{"America/Los_Angeles", "2026-12-25T07:40:00Z", "2026-12-25T05:00:00Z", "2026-12-25T05:12:00Z", "Today, 21:00 to 21:12"},
		{"Asia/Kolkata", "2026-12-25T20:00:00Z", "2026-12-25T18:29:00Z", "2026-12-25T18:31:00Z", "Yesterday, 23:59, to today, 00:01"},
		// The clocks went back in this night, so 02:40 came twice.
		{"Europe/Berlin", "2026-10-25T09:00:00Z", "2026-10-25T00:40:00Z", "2026-10-25T01:20:00Z", "Today, 02:40 CEST to 02:20 CET"},
		{"Europe/Berlin", "2027-03-28T09:00:00Z", "2027-03-28T00:50:00Z", "2027-03-28T01:10:00Z", "Today, 01:50 CET to 03:10 CEST"},
		{"Europe/Berlin", "2027-08-01T09:00:00Z", "2026-12-24T05:00:00Z", "2026-12-24T05:00:20Z", "24 December 2026, 06:00"},
		{"../../etc/passwd", "2026-12-25T07:40:00Z", "2026-12-25T05:00:00Z", "2026-12-25T05:12:00Z", "Today, 05:00 to 05:12 UTC"},
		{"Nowhere/Nothing", "2026-12-25T07:40:00Z", "2026-12-25T05:00:00Z", "2026-12-25T05:12:00Z", "Today, 05:00 to 05:12 UTC"},
	} {
		if got := whenSpan(in(x.zone, x.now), at(x.from), at(x.to)); got != x.want {
			t.Errorf("%s: %q, want %q", x.zone, got, x.want)
		}
	}
	for d, want := range map[time.Duration]string{400 * time.Millisecond: "1 s", 15 * time.Second: "15 s", 253 * time.Second: "4 min 13 s", 4 * time.Minute: "4 min", 12*time.Minute + 20*time.Second: "12 min", 65 * time.Minute: "1 h 5 min", 26 * time.Hour: "26 h"} {
		if got := tookWords(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/scans").has(t, 200, "Today, 05:00 UTC", "Tomorrow, 05:00 UTC")
	// A page whose times can be better asks the browser once. The answer to a form does not: it
	// would be sent again.
	for _, path := range []string{"/scans", "/scans/new", v.scanOf("nightly 25"), "/scans/plans/" + planID("Nightly scan"), "/stop", v.lastLog("web-01") + "log"} {
		if !strings.Contains(v.get(path).Body, "data-zone") {
			t.Errorf("%s does not ask for the time zone", path)
		}
	}
	if a := v.post("/scans", url.Values{"m": {"some"}}).has(t, 422); strings.Contains(a.Body, "data-zone") {
		t.Error("the answer to a form would come a second time")
	}
	v.inZone("Pacific/Auckland") // it is the evening of the same day there
	a := v.get("/scans").has(t, 200, "Today, 18:00", "Tomorrow, 18:00")
	a.hasNot(t, "UTC")
	if strings.Contains(a.Body, "data-zone") {
		t.Error("it asks again")
	}
	v.get(v.scanOf("nightly 25")).has(t, 200, "Today, 18:00 to 18:12")
	v.get("/").has(t, 200, "Today, 18:12")
	v.post("/stop", url.Values{"reason": {"storage"}}).has(t, 200, "J. Hale, today, 20:40: storage")
	v.get("/machines").has(t, 200, "J. Hale, today, 20:40: storage")
}

// TestLargeScan: 500 machines have pages of 25, and nothing is counted twice or left out.
func TestLargeScan(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large, Pace: time.Hour}, "j.hale")
	a := v.get(v.scanOf("nightly 25")).has(t, 200, "462 of 500 machines", "Scan the other 38", "1 to 25 of 500", " and 1")
	v.checkPage(a)
	seen := map[string]bool{}
	name := regexp.MustCompile(`<div class="mi">.*?href="(/machines/[a-z2-7]{26})"`)
	for page := 1; page <= 20; page++ {
		for _, m := range name.FindAllStringSubmatch(v.get(fmt.Sprintf("%s?page=%d", v.scanOf("nightly 25"), page)).Body, -1) {
			if seen[m[1]] {
				t.Errorf("%s is there twice", m[1])
			}
			seen[m[1]] = true
		}
	}
	if len(seen) != 500 {
		t.Errorf("%d machines", len(seen))
	}
	v.get(v.scanOf("nightly 25")+"?show=not").has(t, 200, "1 to 25 of 38", "Not scanned")
	run := v.running(url.Values{"m": {"all"}}).has(t, 200, "0 scanned, 500 to go", "1 to 25 of 500")
	list := v.get("/scans").has(t, 200, "496 wait")
	if n := strings.Count(list.Body, `<li class="tl`); n != 4 {
		t.Errorf("%d tiles for 500 machines", n)
	}
	v.checkPage(run)
	if n := len(v.get("/scans/new").Body); n > 300_000 {
		t.Errorf("the form has %d bytes", n)
	}
}

// A scan that was stopped before the first answer has one kind of machine only: no empty row
// stands above its list.
func TestNothingToChooseInAScan(t *testing.T) {
	targets := make([]core.ScanTarget, 8)
	for i := range targets {
		targets[i].State, targets[i].Machine.Name = core.TargetCancelled, fmt.Sprintf("web-%02d", i+1)
	}
	table := func() *scanPage {
		r := &Request{Request: httptest.NewRequest("GET", "/scans/x", nil)}
		page := &scanPage{}
		(&Server{}).scanTable(r, page, listQuery{path: "/scans/x", q: url.Values{}}, core.ScanCancelled, targets)
		return page
	}
	if page := table(); page.Filters != nil {
		t.Errorf("the row of filters is there: %+v", page.Filters)
	}
	targets[0].State = core.TargetCompleted
	if page := table(); page.Filters == nil {
		t.Error("two kinds of machines, and no way to choose")
	}
}
