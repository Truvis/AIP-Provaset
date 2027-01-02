package console

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/discover"
	"provaset/internal/content"
	"provaset/internal/model"
)

// The walk opens every page that a link of the console leads to, with the real
// services and the real scanner behind it, on an estate of 0, 3 and more
// machines. A page with an error, an empty field or a word that nobody has
// turned into a sentence fails it.
//
//	PROVASET_WALK=500 go test ./internal/console -run TestWalk -v -timeout 30m
//	PROVASET_WALK_DIR=/tmp/pages ...   keeps the pages, one file for each
const (
	walkMachines = "PROVASET_WALK"
	walkDir      = "PROVASET_WALK_DIR"
)

func TestWalk(t *testing.T) {
	sizes := []int{0, 3}
	if n, _ := strconv.Atoi(os.Getenv(walkMachines)); n > 0 {
		sizes = append(sizes, n)
	}
	for _, n := range sizes {
		t.Run(strconv.Itoa(n), func(t *testing.T) { walk(t, n) })
	}
}

// walked is a console with a life behind it: machines that were scanned more
// than once, one that is gone, new content, exceptions, reports and messages.
func walked(t *testing.T, n int) *client {
	dir, cfg := environment(t)
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	public, private, err := content.GenerateKeyPair("test-1")
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg.Content.Source = filepath.Join(dir, "content")
	signSample(t, cfg.Content.Source, private, 1)
	cfg.ReviewDir = filepath.Join(dir, "review")
	must(os.CopyFS(cfg.ReviewDir, os.DirFS("../../content/detections")))
	here := netip.MustParsePrefix("127.91.0.0/24")
	cfg.Network.Allowed = append(cfg.Network.Allowed, here)
	cfg.Network.Discovery = discover.Careful(here)
	cfg.Network.Notification = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	systems := []string{"debian12", "rocky9", "alpine319"}
	status := func(i int) string {
		return filepath.Join(dir, "mounts", fmt.Sprintf("m%04d", i), "var/lib/dpkg/status")
	}
	for i := range n {
		name := fmt.Sprintf("m%04d", i)
		must(os.CopyFS(filepath.Join(dir, "mounts", name), os.DirFS("../collect/testdata/rootfs/"+systems[i%3])))
		cfg.Mounts = append(cfg.Mounts, Mount{Name: name, Path: filepath.Join(dir, "mounts", name)})
		if i%3 == 0 {
			f, err := os.OpenFile(status(i), os.O_APPEND|os.O_WRONLY, 0)
			must(err)
			for _, name := range []string{"libssl3", "openssl"} {
				fmt.Fprintf(f, "\nPackage: %s\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n", name)
			}
			must(f.Close())
		}
	}
	target := sshServer(t, "127.91.0.10:0")

	r := runWithin(t, cfg, nil, patient)
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: newTracker(t, r)}
	c.page("/setup").submit("/setup", url.Values{"token": {setupToken(r)}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
	eventually(t, "the first pull of the content", func() bool { return at(c.want("/api/v1/content"), "active") == true })

	// Somebody who may do and read everything.
	ctx, s := context.Background(), r.parts.services
	people, err := s.Users.List(ctx, core.Principal{Kind: core.KindUser, Name: "x", Roles: core.Roles{core.RoleAdmin}}, core.Page{})
	must(err)
	p := core.Principal{Kind: core.KindUser, ID: people.Items[0].ID, UserID: people.Items[0].ID, Name: "anna", DisplayName: "anna", Roles: core.Roles{core.RoleAdmin, core.RoleOperator, core.RoleReviewer}, ProofAt: time.Now()}
	_, err = s.Users.Update(ctx, p, p.UserID, core.UserChange{Roles: &p.Roles})
	must(err)
	c.cookies = map[string]string{}
	c.page("/login").submit("/login", url.Values{"name": {"anna"}, "pw": {firstPassword}}, 303, "/")
	if n == 0 {
		return c
	}

	owners, words, importance := []string{"Platform", "Web", "Data", ""}, []string{"web", "production", "build", "customer-a"}, core.Importances()
	var machines []core.Machine
	for i := range n {
		m, err := s.Machines.Create(ctx, p, core.NewMachine{Kind: core.AccessRootfs, Mount: fmt.Sprintf("m%04d", i), Name: fmt.Sprintf("%s-%03d", []string{"web", "build", "edge"}[i%3], i), Owner: owners[i%4],
			Tags: []string{words[i%4], words[(i+1)%4]}, Importance: importance[i%3], Internet: []core.Reach{core.ReachYes, core.ReachNo, core.ReachUnknown}[i%3]})
		must(err)
		machines = append(machines, m)
	}
	key, err := s.Credentials.Generate(ctx, p, "fleet")
	must(err)
	port, _ := strconv.Atoi(target.port)
	refused, err := s.Machines.Create(ctx, p, core.NewMachine{Kind: core.AccessSSH, Address: "127.91.0.10", Port: port, Name: "db-replica-03", CredentialID: key.ID, Owner: "Data", Tags: []string{"production"}})
	must(err)
	_, err = s.Machines.Create(ctx, p, core.NewMachine{Kind: core.AccessSSH, Address: "127.91.0.77", Name: "mail-01", CredentialID: key.ID})
	must(err)
	_, err = s.Machines.Create(ctx, p, core.NewMachine{Kind: core.AccessSSH, Address: "127.91.0.78", Name: "new-01"})
	must(err)
	shown, err := s.HostKeys.Fetch(ctx, p, refused.ID)
	must(err)
	_, err = s.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: []core.SeenKey{{ID: shown.ID, Fingerprint: shown.Fingerprint}}, ByHand: true})
	must(err)
	scan := func(in core.NewScan) core.Scan {
		t.Helper()
		x, err := s.Scans.Start(ctx, p, in)
		must(err)
		for range 12000 {
			if x, err = s.Scans.Get(ctx, p, x.ID); err != nil || x.State.Ended() {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil || !x.State.Ended() {
			t.Fatalf("the scan is %s: %v", x.State, err)
		}
		return x
	}
	first := scan(core.NewScan{All: true})

	// One machine gets the fix, one is gone, one can be read less well.
	raw, err := os.ReadFile(status(0))
	must(err)
	must(os.WriteFile(status(0), []byte(strings.ReplaceAll(string(raw), "3.0.11-1~deb12u2", "3.0.99-1~deb12u9")), 0o644))
	must(os.RemoveAll(filepath.Join(dir, "mounts", "m0001")))
	must(os.Chmod(filepath.Join(dir, "mounts", "m0002", "etc"), 0o755))
	os.Remove(filepath.Join(dir, "mounts", "m0002", "etc/ssh/sshd_config"))

	// Work between two scans.
	open, err := s.Findings.List(ctx, p, core.FindingFilter{States: []core.FindingState{core.FindingOpen}, Verdicts: []model.Verdict{model.VerdictExposed}}, "", core.Ascending, core.Page{})
	must(err)
	if len(open.Items) < 2 {
		t.Fatalf("%d exposed findings after the first scan", len(open.Items))
	}
	ids := func(f core.Finding) core.FindingSelection { return core.FindingSelection{IDs: []string{f.ID}} }
	_, _, err = s.Exceptions.Create(ctx, p, core.NewException{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, Findings: ids(open.Items[0]), Reason: "The service is switched off on Sunday.", ExpiresAt: time.Now().AddDate(0, 0, 10)})
	must(err)
	_, _, err = s.Exceptions.Create(ctx, p, core.NewException{Kind: core.ExceptionFalseAlarm, Fault: core.FaultPatched, Scope: core.ScopeFinding, Findings: ids(open.Items[1]), Reason: "We built the package with the patch.", ExpiresAt: time.Now().AddDate(0, 0, 90)})
	must(err)
	_, _, err = s.Targets.Set(ctx, p, core.SuggestedTargets(), false)
	must(err)
	_, err = s.SavedFilters.Save(ctx, p, core.SavedFilter{Name: "Web machines", Page: core.FilterMachines, Query: "tag=web", Dashboard: true, Shared: true})
	must(err)
	_, err = s.Schedules.Create(ctx, p, core.ScheduleInput{Name: "Every night", All: true, Cadence: core.Cadence{Kind: core.CadenceDaily, Hour: 2, Zone: "Europe/Berlin"}, LatestStart: &core.TimeOfDay{Hour: 5}, Enabled: true})
	must(err)
	_, err = s.Destinations.Save(ctx, p, core.DestinationInput{Destination: core.Destination{Name: "Chat", Kind: core.DestinationWebhook, Address: "https://127.0.0.1:1/x", Events: core.NoticeKinds(), Enabled: true}, Secret: []byte("a shared key of enough letters")})
	must(err)
	c.page("/settings/api/tokens/new").submit("/settings/api/tokens/new", url.Values{"name": {"ci"}, "role": {"viewer"}}, 200, "")
	_, _, err = s.Users.Create(ctx, p, core.NewUser{Name: "vera", DisplayName: "V. Example", Roles: core.Roles{core.RoleViewer}})
	must(err)

	// New content: a detection has changed.
	signSample(t, cfg.Content.Source, private, 2, "CVE-2024-6387")
	_, err = s.Content.Pull(ctx, p)
	must(err)
	last := scan(core.NewScan{All: true})
	if first.Opened == 0 || last.Closed == 0 {
		t.Fatalf("%d findings opened, %d closed", first.Opened, last.Closed)
	}
	_, err = s.Machines.CheckAccess(ctx, p, refused.ID)
	must(err)

	d, err := s.Discoveries.Start(ctx, p, core.NewDiscovery{Network: "127.91.0.8/29", Ports: []int{port}})
	must(err)
	plan, err := s.Reports.SavePlan(ctx, p, core.ReportPlan{Name: "Monday summary", Definition: core.ReportDefinition{Type: core.ReportExecutive, Title: "Summary", Formats: []core.ReportFormat{core.FormatHTML}}, Cadence: &core.Cadence{Kind: core.CadenceWeekly, Weekdays: []time.Weekday{time.Monday}, Hour: 6, Zone: "UTC"}, Enabled: true})
	must(err)
	_, err = s.Reports.RunPlan(ctx, p, plan.ID)
	must(err)
	_, err = s.Reports.SaveTemplate(ctx, p, core.ReportTemplate{Name: "Fixes by owner", Definition: core.ReportDefinition{Type: core.ReportRemediation, Title: "Fixes", Formats: []core.ReportFormat{core.FormatHTML, core.FormatCSV}}})
	must(err)
	reports, err := s.Reports.Create(ctx, p, core.ReportDefinition{Type: core.ReportTechnical, Title: "One machine", Formats: []core.ReportFormat{core.FormatHTML, core.FormatCSV}, Scope: core.Scope{Machines: []string{machines[0].ID}}})
	must(err)
	_, err = s.Reviews.Decide(ctx, p, core.ReviewInput{DetectionID: "CVE-2023-4911", SHA256: sha256Of(filepath.Join(cfg.ReviewDir, "CVE-2023-4911.json")), Decision: core.ReviewRejected, Comment: "A row is missing."})
	must(err)
	eventually(t, "the report and the discovery", func() bool {
		x, err := s.Reports.Get(ctx, p, reports[0].ID)
		y, err2 := s.Discoveries.Get(ctx, p, d.ID)
		return err == nil && err2 == nil && x.State == core.ReportReady && y.State.Ended()
	})
	return c
}

// empty are fields of a page with nothing in them.
var empty = regexp.MustCompile(`(?s)<(dd|dt|td|h1|h2|h3|li|b|summary|label|option|a|button|figcaption|caption)(?: [^>]*)?>\s*</`)

// choices are lists of values behind a text field, which have a value and
// nothing else, and the patterns that the script fills.
var choices = regexp.MustCompile(`(?s)<datalist.*?</datalist>|<template.*?</template>|<div class="xs".*?</table>`)

// loose are the seams of a sentence that had a value to fill in and got none.
// Tags are gone without a trace before it looks, so that a full stop behind a
// link is where it stands.
var loose = regexp.MustCompile(`\(\)|“”|\w [,.](?:\s|$)|, ,|: \.|\b(?:by|of|in|on|since|from) \.|\b[Cc]ontent 0\b|\bVersion 0\b`)

var tags = regexp.MustCompile(`(?s)<svg.*?</svg>|<[^>]*>`)

var links = regexp.MustCompile(`<a [^>]*href="([^"]+)"`)

func walk(t *testing.T, n int) {
	crawl(t, walked(t, n), n)
}

// TestWalkWithoutContent opens the pages of a console that was installed a
// minute ago: no machine, and no content yet. No page may name a version or a
// day of content that does not exist.
func TestWalkWithoutContent(t *testing.T) {
	c := onCopyOf(t, "")
	crawl(t, c, 0)
	// An empty date reads as 1 January 0001 or 1970. Today can be 1 January too.
	for _, path := range []string{"/detections", "/detections?q=CVE-2024-9999", "/settings/content", "/"} {
		if page := c.page(path).main(); strings.Contains(page, "Content 0") || strings.Contains(page, "1970") || strings.Contains(page, "0001") {
			t.Errorf("%s names content that is not there: %s", path, page)
		}
	}
	if page := c.page("/detections?q=CVE-2024-9999").main(); !strings.Contains(page, "No check knows CVE-2024-9999") {
		t.Errorf("the answer about a flaw without content: %s", page)
	}
}

// TestWalkOfHistory opens the pages on a database with months behind it, which
// TestPageTimes of the store has filled: the trend, the closed findings and the
// lists with more than one page.
func TestWalkOfHistory(t *testing.T) {
	from := os.Getenv(timingVariable)
	if from == "" {
		t.Skipf("set %s to a database that the store test has filled", timingVariable)
	}
	crawl(t, onCopyOf(t, from), 0)
}

func crawl(t *testing.T, c *client, n int) {
	keep := os.Getenv(walkDir)
	queue, seen := []string{"/", "/access", "/host-keys", "/search?q=openssl", "/search?q=CVE-2024-6387", "/findings/closed", "/settings", "/settings/due-dates", "/settings/reports", "/account", "/machines/import", "/reports/new", "/reports/brands", "/reauth", "/fixes/save-filter?owner=Web", "/findings?group=update", "/findings?group=none", "/findings?group=machine"}, map[string]bool{}
	visited := map[string]int{} // pages of a route
	shape := func(path string) string {
		route := strings.SplitN(path, "?", 2)
		u, err := url.Parse(path)
		if err != nil {
			t.Fatal(err)
		}
		return regexp.MustCompile(`[a-z2-7]{26}|CVE-[0-9-]+`).ReplaceAllString(route[0], "{id}") + "?" + strings.Join(slices.Sorted(func(yield func(string) bool) {
			for k := range u.Query() {
				if !yield(k) {
					return
				}
			}
		}), "&")
	}
	// How many pages of one shape are opened, and of one route.
	perShape, perRoute := 2, 20
	if keep != "" {
		perShape, perRoute = 3, 60
	}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		route, _, _ := strings.Cut(shape(path), "?")
		if seen[path] || visited[shape(path)] >= perShape || visited[route] >= perRoute {
			continue
		}
		seen[path] = true
		visited[shape(path)]++
		visited[route]++
		a := c.send("GET", path, "", nil)
		if a.status == 301 || a.status == 302 || a.status == 303 {
			queue = append(queue, a.header.Get("Location"))
			continue
		}
		if a.status != 200 {
			t.Errorf("%s: %d %s", path, a.status, a.main())
			continue
		}
		if !strings.HasPrefix(a.header.Get("Content-Type"), "text/html") || a.header.Get("Content-Disposition") != "" {
			continue
		}
		page := string(a.body)
		if keep != "" {
			name := strings.Trim(regexp.MustCompile(`[^a-zA-Z0-9=&_-]+`).ReplaceAllString(regexp.MustCompile(`[a-z2-7]{26}`).ReplaceAllString(path, "ID"), "_"), "_")
			file := filepath.Join(keep, fmt.Sprintf("%d-%s-%d.html", n, name[:min(len(name), 90)], visited[shape(path)]))
			if err := os.WriteFile(file, a.body, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, main, _ := strings.Cut(page, "<main")
		main = choices.ReplaceAllString(main, "")
		for _, m := range empty.FindAllStringIndex(main, -1) {
			if tag := main[m[0]:m[1]]; !strings.Contains(tag, "aria-live") && !strings.Contains(tag, "c-pick") { // no box in this row
				t.Errorf("%s has an empty field: %s", path, strings.Join(strings.Fields(main[max(0, m[0]-160):min(len(main), m[1]+60)]), " "))
			}
		}
		text := html.UnescapeString(tags.ReplaceAllString(main, ""))
		if m := loose.FindStringIndex(strings.ReplaceAll(text, "digits and . _ - @", "")); m != nil {
			t.Errorf("%s has a sentence with a hole: %q", path, text[max(0, m[0]-80):min(len(text), m[1]+40)])
		}
		for _, m := range links.FindAllStringSubmatch(page, -1) {
			to := html.UnescapeString(m[1])
			if strings.HasPrefix(to, "?") {
				to = strings.SplitN(path, "?", 2)[0] + to
			}
			to, _, _ = strings.Cut(to, "#")
			if strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "/static/") && !seen[to] {
				queue = append(queue, to)
			}
		}
	}
	if n > 0 {
		// What a closed finding was compared with, and under which content.
		closed := text(c.want("/api/v1/findings?state=resolved"), "items.0.id")
		if a := c.send("GET", "/findings/"+closed+"/evidence", "", nil); a.status != 200 || !strings.Contains(string(a.body), "3.0.99-1~deb12u9") {
			t.Errorf("the evidence of a closed finding: %d %.2000s", a.status, a.body)
		}
	}
	if n > 0 {
		// The pages while a scan runs.
		id := text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
		for _, path := range []string{"/scans/" + id, "/", "/scans", "/machines", "/access", "/findings", "/fixes", "/scans/" + id} {
			a := c.page(path)
			if m := empty.FindString(choices.ReplaceAllString(string(a.body), "")); m != "" && !strings.Contains(m, "aria-live") && !strings.Contains(m, "c-pick") {
				t.Errorf("%s has an empty field while a scan runs: %s", path, m)
			}
			if p := c.want("/api/v1/scans/" + id + "/progress"); len(text(p, "marks")) != n+3 || at(p, "total") != float64(n+3) {
				t.Errorf("the progress: %v", p)
			}
		}
	}
	// Every page of the route table was open, except those that need a state
	// that this estate does not have.
	need := map[string]bool{}
	for name, route := range c.tracker.routes {
		if route.Method == "GET" && !strings.HasPrefix(route.Pattern, "/api/") && !strings.HasPrefix(route.Pattern, "/static/") && !c.tracker.called[name] {
			need[route.Pattern] = true
		}
	}
	var left []string
	for pattern := range need {
		left = append(left, pattern)
	}
	slices.Sort(left)
	t.Logf("%d machines: %d pages, not opened: %s", n, len(seen), strings.Join(left, " "))
}

func sha256Of(file string) string {
	data, err := os.ReadFile(file)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
