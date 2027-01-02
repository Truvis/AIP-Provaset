package console

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// timingVariable names a database that TestPageTimes of the store has filled:
//
//	PROVASET_TIMING=/path/to/keep.db go test ./internal/console/store -run TestPageTimes -timeout 60m
//	PROVASET_PAGE_TIMING=/path/to/keep.db go test ./internal/console -run TestTimesOfThePages -v -timeout 30m
const timingVariable = "PROVASET_PAGE_TIMING"

// contentVariable names a directory with signed content that the console uses
// in the place of the sample. With version data of real lists some pages have
// more to look up.
const contentVariable = "PROVASET_PAGE_CONTENT"

//	PROVASET_FILL=/path/to/small.db go test ./internal/console/store -run TestFillForPages -timeout 30m
//
// makes a smaller file with as many open findings and 30,000 closed ones.
//
// TestTimesOfThePages measures whole pages with 500 machines, 50,000 open and
// 500,000 closed findings: the checks in front of the handler, all of its
// queries and the HTML. CONSOLE.md section 14 asks for 300 ms.
//
// Other programs change how long a page takes, and not how much processor time
// it needs, so the limit is on that. The time on the clock is printed.
func TestTimesOfThePages(t *testing.T) {
	from := os.Getenv(timingVariable)
	if from == "" {
		t.Skipf("set %s to a database that the store test has filled", timingVariable)
	}
	c := onCopyOf(t, from)

	fix := text(c.want("/api/v1/fixes"), "items.0.key")
	finding := text(c.want("/api/v1/findings?state=open"), "items.0.id")
	machine := text(c.want("/api/v1/machines"), "items.0.id")
	detection := text(c.want("/api/v1/findings?state=open"), "items.0.detection_id")
	pages := []string{"/", "/fixes", "/fixes/" + fix, "/findings", "/findings?group=machine", "/findings?group=none", "/findings?verdict=exposed&kev=true", "/findings?q=openssl", "/findings/closed", "/findings/" + finding + "?state=open",
		"/exceptions", "/exceptions/new?finding=" + finding, "/machines", "/machines?sort=last_scan&limit=200", "/machines/" + machine, "/machines/" + machine + "/scans", "/access", "/host-keys", "/scans", "/search?q=openssl", "/search?q=CVE-2024",
		"/detections/" + detection, "/reports", "/reports/new", "/reports/new?type=technical", "/reports/new?type=remediation", "/reports/new?type=closed", "/reports/new?type=coverage", "/schedules", "/detections", "/settings/audit", "/api/v1/findings", "/api/v1/findings/counts", "/api/v1/fixes", "/api/v1/machines", "/api/v1/trend"}
	pages = slices.DeleteFunc(pages, func(p string) bool { // a detection that the sample content does not have
		return strings.HasPrefix(p, "/detections/") && c.send("GET", p, "", nil).status != 200
	})
	work := workPages(t, c)
	switch html := newPages(c, machine, finding, detection); os.Getenv(timingVariable + "_ONLY") {
	case "work": // the answers behind the pages of CONSOLE_NEXT.md
		pages = work
	case "pages": // these pages themselves
		pages = html
	default:
		pages = slices.Concat(pages, html, work)
	}
	if only := os.Getenv("PROVASET_PAGE_ONLY"); only != "" { // to look at one page, with -cpuprofile
		pages = strings.Split(only, " ")
	}
	task := text(c.want("/api/v1/tasks"), "items.0.id")
	measure(t, c, pages, func() { c.call("POST", "/api/v1/comments", map[string]any{"on": "task", "id": task, "text": "x"}, 201) }, strings.NewReplacer("/api/v1", "API ", fix, "{key}", finding, "{id}", machine, "{id}"))
}

// TestTimesOfTheLogs does the same for the pages of the logs, with the database that
// TestTimes of the package logs makes: 500 machines and the logs of 30 nights.
//
//	PROVASET_LOG_TIMES=/path/to/logs.db go test ./internal/console -run TestTimesOfTheLogs -v -timeout 30m
func TestTimesOfTheLogs(t *testing.T) {
	from := os.Getenv("PROVASET_LOG_TIMES")
	if from == "" {
		t.Skip("set PROVASET_LOG_TIMES to the file that TestTimes of the logs has made")
	}
	c := onCopyOf(t, from)
	log := text(c.want("/api/v1/logs?days=92"), "items.0.id")
	machine := text(c.want("/api/v1/machines"), "items.0.id")
	pages := []string{"/logs?days=92", "/logs?days=92&group=detection", "/logs?days=92&group=cause", "/logs?days=92&group=machine", "/logs?days=92&group=none", "/logs?days=92&group=none&q=no-such-text", "/logs/" + log, "/machines/" + machine + "/findings"}
	if only := os.Getenv("PROVASET_PAGE_ONLY"); only != "" {
		pages = strings.Split(only, " ")
	}
	measure(t, c, pages, func() {
		c.call("PATCH", "/api/v1/machines/"+machine, map[string]any{"owner": fmt.Sprint(time.Now().UnixNano() % 1000)}, 200)
	}, strings.NewReplacer(log, "{id}", machine, "{id}"))
}

// measure opens each page many times and prints how long that takes. write changes
// something.
func measure(t *testing.T, c *client, pages []string, write func(), names *strings.Replacer) {
	const rounds, fresh = 20, 5
	open := func(path string) {
		if a := c.send("GET", path, "", nil); a.status != 200 {
			t.Fatalf("%s: %d %s\n%s", path, a.status, a.main(), c.r.log)
		}
	}
	used := func() time.Duration {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			t.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	// After the start the engine looks through its old scans. That is no work of
	// a page.
	for range 120 {
		before := used()
		if time.Sleep(500 * time.Millisecond); used()-before < 20*time.Millisecond {
			break
		}
	}
	var table strings.Builder
	fmt.Fprintf(&table, "%-66s %8s %8s %8s %8s\n", "page", "first", "cpu", "50%", "95%")
	for _, p := range pages {
		open(p)
		// The test compares an answer with its description once. That is no work
		// of the console.
		described := c.tracker.schemas
		c.tracker.schemas = nil
		// The numbers of groups are kept until something is written. The first
		// column is the page right after that.
		var first time.Duration
		for range fresh {
			write()
			before := used()
			open(p)
			first += used() - before
		}
		var took []time.Duration
		cpu := used()
		for range rounds {
			begin := time.Now()
			open(p)
			took = append(took, time.Since(begin))
		}
		each := (used() - cpu) / rounds
		c.tracker.schemas = described
		slices.Sort(took)
		name := names.Replace(p)
		fmt.Fprintf(&table, "%-66s %8s %8s %8s %8s\n", name, (first / fresh).Round(time.Millisecond), each.Round(time.Millisecond), took[rounds/2].Round(time.Millisecond), took[rounds*95/100].Round(time.Millisecond))
		limit := 300 * time.Millisecond
		if strings.HasPrefix(p, "/reports/new") {
			// The form counts what the report would hold, for two seconds at most.
			limit = 2500 * time.Millisecond
		}
		if each >= limit {
			t.Errorf("%s needs %s of processor time", name, each)
		}
	}
	t.Logf("%s", table.String())
}

// workPages gives the database teams, tasks, comments and pins, and returns the
// addresses that answer the questions of the pages for work, activity, groups
// and the start.
func workPages(t *testing.T, c *client) []string {
	me := text(c.want("/api/v1/assignees"), "people.0.id")
	team := ""
	for i := range 7 {
		team = text(c.call("POST", "/api/v1/teams", map[string]any{"name": fmt.Sprint("Team ", i), "members": []string{me}, "owners": []string{fmt.Sprint("owner ", i)}}, 201), "id")
	}
	tasks := []string{}
	fixes := at(c.want("/api/v1/fixes?limit=25"), "items").([]any)
	for i, f := range fixes {
		if a := c.send("POST", "/api/v1/tasks", "application/json", strings.NewReader(fmt.Sprintf(`{"filter":"state=open&fix=%s","split":"owner"%s}`, text(f, "key"), map[bool]string{true: `,"team_id":"` + team + `"`}[i%3 == 0]))); a.status == 201 {
			for _, x := range at(a.data, "tasks").([]any) {
				tasks = append(tasks, text(x, "id"))
			}
		}
	}
	t.Logf("%d tasks", len(tasks))
	for i := range 200 {
		c.call("POST", "/api/v1/comments", map[string]any{"on": "task", "id": tasks[i%20], "text": fmt.Sprint("Comment ", i)}, 201)
	}
	c.call("PATCH", "/api/v1/tasks/"+tasks[0], map[string]any{"take": true, "state": "in_progress"}, 200)
	pins := []any{}
	for _, v := range core.StandardViews() {
		pins = append(pins, map[string]any{"standard": v.Key})
	}
	c.call("POST", "/api/v1/views/pins", map[string]any{"pins": pins}, 200)

	out := []string{"/api/v1/tasks", "/api/v1/tasks/board", "/api/v1/tasks/" + tasks[0], "/api/v1/findings?task=" + tasks[0], "/api/v1/for-me", "/api/v1/for-me/count", "/api/v1/activity", "/api/v1/activity?days=92&tag=prod", "/api/v1/activity?mine=true", "/api/v1/views", "/api/v1/teams",
		"/api/v1/board", "/api/v1/board?group=system", "/api/v1/start?view=management&owner=owner 3", "/api/v1/start?view=security&tag=prod", "/api/v1/start?view=programme&team=" + team}
	for _, v := range core.StartViews() {
		out = append(out, "/api/v1/start?view="+string(v))
	}
	for _, by := range core.GroupBys() {
		out = append(out, "/api/v1/findings/groups?group="+string(by)+"&first=3")
	}
	for _, two := range [][2]core.GroupBy{{core.ByProduct, core.ByFix}, {core.ByOwner, core.ByFix}, {core.ByMachine, core.ByDetection}, {core.ByAttacks, core.ByDetection}, {core.ByScan, core.ByMachine}, {core.ByDue, core.ByOwner}, {core.ByTag, core.ByDue}} {
		out = append(out, "/api/v1/findings/groups?group="+string(two[0])+"&then="+string(two[1])+"&first=3")
	}
	out = append(out, "/api/v1/findings/groups?group=owner&then=fix&q=openssl", "/api/v1/findings/groups?group=product&then=fix&tag=prod&kev=true")
	for i := range out {
		out[i] = strings.ReplaceAll(out[i], " ", "%20")
	}
	return out
}

// newPages are the pages of CONSOLE_NEXT.md, with every query and the HTML.
func newPages(c *client, machine, finding, detection string) []string {
	scan := text(c.want("/api/v1/scans?state=completed"), "items.0.id")
	task := text(c.want("/api/v1/tasks"), "items.0.id")
	fix := text(c.want("/api/v1/fixes"), "items.0.key")
	owner := url.QueryEscape(text(c.want("/api/v1/machines"), "items.0.owner"))
	for _, x := range at(c.want("/api/v1/findings?state=open&limit=200"), "items").([]any) { // one that the CVE list could have
		if id := text(x, "detection_id"); core.IsCVE(id) {
			detection = id
			break
		}
	}
	out := []string{"/?view=management", "/?view=programme", "/?view=security", "/?view=work", "/?view=audit", "/?view=security&by=system",
		"/findings?group=owner", "/findings?group=attacks", "/findings?group=due", "/findings?group=product", "/findings?group=scan", "/findings?group=owner&owner=" + owner, "/findings?attacks=exploited", "/findings/" + finding, "/findings/save-filter?owner=" + owner, "/findings/selection?verdict=exposed",
		"/fixes", "/fixes/" + fix, "/cve/" + detection, "/cve/" + detection + "?mark=not_known", "/exceptions", "/findings/closed",
		"/machines", "/machines?group=owner", "/machines/" + machine, "/machines/" + machine + "/findings", "/machines/" + machine + "/access", "/machines/" + machine + "/scans", "/machines/" + machine + "/activity", "/machines/" + machine + "/edit", "/machines/" + machine + "/why?cve=" + detection,
		"/access", "/scans", "/scans/" + scan, "/scans/" + scan + "?show=checked", "/scans/new", "/schedules", "/discovery", "/logs", "/logs?group=detection", "/logs?group=none&days=30",
		"/tasks", "/tasks?as=list", "/tasks/" + task, "/tasks/new", "/for-me", "/activity", "/activity?group=machine", "/activity?days=92",
		"/reports", "/reports/builder", "/reports/basket", "/detections", "/detections?q=openssl", "/detections/quality", "/settings", "/settings/content", "/settings/attacks", "/attacks/changes", "/settings/log", "/settings/about", "/settings/audit", "/settings/users", "/settings/teams", "/settings/notifications", "/own-reports", "/search?q=openssl", "/search?q=" + detection, "/account"}
	return slices.DeleteFunc(out, func(p string) bool { return c.send("GET", p, "", nil).status != 200 })
}

// onCopyOf starts a console without content on a copy of a database, "" for a
// new one, and signs somebody in.
func onCopyOf(t *testing.T, from string) *client {
	t.Helper()
	_, cfg := environment(t)
	if dir := os.Getenv(contentVariable); dir != "" {
		cfg.Content.Source, cfg.Content.TrustDir = dir, filepath.Join(dir, "keys")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if from != "" {
		src, err := os.Open(from)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		dst, err := os.OpenFile(cfg.DatabaseFile(), os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(dst, src); err != nil {
			t.Fatal(err)
		}
		dst.Close()
	}
	r := runWithin(t, cfg, nil, patient)
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: newTracker(t, r)}
	c.page("/setup").submit("/setup", url.Values{"token": {setupToken(r)}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
	return c
}
