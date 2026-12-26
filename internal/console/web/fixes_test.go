package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// fixKey is the key of an update of the sample.
func fixKey(eco model.Ecosystem, distro, release, pkg string) string {
	return core.Fix{Kind: core.FixUpdate, Ecosystem: eco, Distro: distro, Release: release, Package: pkg}.Key()
}

func exceptionID(detection, rest string) string { return demo.ID("exception", detection+"/"+rest) }

// fixPages are the pages about the work on findings, with every state that an
// address can lead to.
func fixPages() []string {
	openssh := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	return []string{
		"/fixes", "/fixes?owner=Platform", "/fixes?owner=", "/fixes?q=nothing-has-this-name", "/fixes?platform=debian+12&kev=false&overdue=true", "/fixes?fix_kind=unknown", "/fixes/save-filter?owner=Platform", "/fixes?update_attacks=exploit_public", "/fixes?update_task=false&update_restart=service", "/fixes?update_restart=not_known&update_attacks=none_stated&update_attacks=not_looked",
		"/fixes/" + openssh, "/fixes/" + openssh + "?owner=Platform", "/fixes/" + fixKey(model.EcosystemDeb, "debian", "12", "not-there"), "/fixes/" + fixKey(model.EcosystemDeb, "debian", "12", "expat"),
		"/fixes/" + core.Fix{Kind: core.FixUnknown}.Key(),
		"/findings/closed", "/findings/closed?closed_within=90", "/findings/closed?closed_within=7&due_met=false", "/findings/closed?why=machine_removed", "/findings/closed?resolution=package_gone&closed_within=90", "/findings/closed?closed_since=2026-01-01&verdict=exposed&owner=Web",
		"/findings/save-filter", "/findings/save-filter?state=resolved&closed_within=30",
		"/exceptions", "/exceptions?kind=false_alarm", "/exceptions?ends_within=14&covers=false", "/exceptions?state=ended", "/exceptions?q=nothing-has-this-name",
		"/exceptions/" + exceptionID("CVE-2021-3156", findingID("CVE-2021-3156", "legacy-erp-01")), "/exceptions/" + exceptionID("CVE-2023-4911", "web"), "/exceptions/" + exceptionID("CVE-2022-41741", "build"),
	}
}

func TestFixPages(t *testing.T) { openForAll(t, fixPages(), nil) }

// TestUpdatesSayWhatIsKnown: an update shows the most urgent of the four answers about
// attacks, what has to start again, and both can be filtered for.
func TestUpdatesSayWhatIsKnown(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	all := v.get("/fixes").has(t, 200, "51 updates close 3,419 of 3,434 open findings.", "Used", "Code public", "No report", "sshd", "ssh.service", "nginx.service", "Not known")
	all.hasNot(t, "No use known")
	inOrder(t, all.text(), "openssh to 1:9.2p1-2+deb12u5", "Code public", "sshd")
	// The filter and the word in the row are the same.
	marks := map[core.Attack]string{core.AttackUsed: `class="att att-used"`, core.AttackCodePublic: `class="att att-code"`, core.AttackNoReport: `class="att att-none"`}
	for answer, mark := range marks {
		a := v.get("/fixes?update_attacks="+string(answer)).has(t, 200, "Attacks, of the whole update: "+core.AttackLabel(answer))
		rows := strings.Count(a.Body, `data-l="Earliest date"`)
		if n := strings.Count(a.Body, mark); rows == 0 || n != rows {
			t.Errorf("%s: %d rows, and %d of them say it", answer, rows, n)
		}
		for other, name := range marks {
			if other != answer && strings.Contains(a.Body, name) {
				t.Errorf("the filter %s leaves an update that says %s", answer, other)
			}
		}
	}
	v.get("/fixes?update_task=true").has(t, 200, "Task for the update: Has one", "In progress")
	if a := v.get("/fixes?update_task=false").has(t, 200, "Has none"); strings.Contains(a.Body, `data-l="Task"><a `) {
		t.Error("an update with a task has none")
	}
	v.get("/fixes?update_restart=service").has(t, 200, "Has to restart: A service that a scan saw", "sshd", "nginx").hasNot(t, "glibc")
	v.get("/fixes?update_restart=perhaps").has(t, 400)
	key := fixKey(model.EcosystemDeb, "debian", "11", "nginx")
	v.get("/fixes/"+key).has(t, 200, "What runs keeps the old version until it restarts. The last scan saw nginx (nginx.service) on", "Other programs can use it too.", "sudo needrestart -r l")
	file := v.get("/fixes/export?format=csv&update_restart=service")
	table, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(file.Body, "\ufeff"))).ReadAll()
	if err != nil || len(table) < 3 {
		t.Fatalf("%v, %d rows", err, len(table))
	}
	place := func(name string) int {
		for i, x := range table[0] {
			if x == name {
				return i
			}
		}
		t.Fatalf("no column %s in %v", name, table[0])
		return 0
	}
	for _, row := range table[1:] {
		if row[place("restart")] != "service" || row[place("restart_programs")] == "" || row[place("attacks")] == "" {
			t.Errorf("%v", row)
		}
	}
	// Findings of which nobody takes care, as a filter of the findings.
	in, out := v.get("/findings?in_task=true&state=open&group=none").has(t, 200, "Task: In an open task"), v.get("/findings?in_task=false&state=open&group=none").has(t, 200, "Task: In no open task")
	if in.Body == out.Body {
		t.Error("both lists are the same")
	}
}

func TestFixes(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/fixes").has(t, 200, "16 updates close 39 of 50 open findings. Three of them close what attackers use.", "11 findings that no update closes today", "settings end an exposure until the update is there", "glibc to 2.36-9+deb12u3Debian 12, Payments", "In progressT. Nakamura", "To doNobody yet", "LoginGraceTime 0", "1 to 16 of 16End of the list")
	v.get("/fixes?owner=Platform").has(t, 200, "Owner: Platform", "bastion-01")
	v.get("/fixes?q=nothing-has-this-name").has(t, 200, "0 updates match")
	v.get("/fixes?kev=perhaps").has(t, 400)
	v.get("/fixes?cursor=nonsense").has(t, 400)
	if a := v.get("/fixes?filter=form&q=&is.owner=none&kev="); a.Status != 303 || a.Header.Get("Location") != "/fixes?owner=" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	key := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	v.get("/fixes/"+key).has(t, 200, "Install openssh 1:9.2p1-2+deb12u5 on Debian 12", "Closes 9 findings on 6 machines. 3 are exposed, on 3 machines.", "sudo apt-get update && sudo apt-get install --only-upgrade openssh-client openssh-server", "CVE-2025-26465", "Check all 6 again", "6 machines need it", "Install openssh on 3 machines", "0 of 3", "1 more machine needs it and is in no task. Make a task for it", "Who needs it", "Calendar file")
	v.get("/fixes/"+fixKey(model.EcosystemDeb, "debian", "12", "glibc")).has(t, 200, "Why it is urgent", "Attackers use a flaw that it closes: CVE-2023-4911.", "Loader review, payments cluster")
	v.get("/fixes/"+fixKey(model.EcosystemDeb, "debian", "12", "expat")).has(t, 200, "expat on Debian 12", "Nothing waits for this any more.")
	v.get("/fixes/nonsense").has(t, 404)

	// Several updates of the list, and all machines of one, become a scan.
	list := v.get("/fixes")
	keys := regexp.MustCompile(`name="group" value="(fix:[^"]+)"`).FindAllStringSubmatch(list.Body, -1)
	if len(keys) != 16 {
		t.Fatalf("%d updates can be chosen, want 16", len(keys))
	}
	v.post("/findings/selection", url.Values{"do": {"owner"}, "group": {keys[0][1], keys[1][1]}, "from": {"/fixes"}}).has(t, 200, "3 findings")

	// A viewer reads it and is offered no change.
	v.as("l.costa")
	v.get("/fixes").has(t, 200, "16 updates").hasNot(t, "Make a remediation plan")
	v.get("/fixes/"+key).has(t, 200, "Install openssh").hasNot(t, "Check all 6 again", "Report as installed", "Make a task")
	v.as("")
	if a := v.get("/fixes"); a.Status != 303 || !strings.HasPrefix(a.Header.Get("Location"), "/login") {
		t.Errorf("without a session: %d %s", a.Status, a.Header.Get("Location"))
	}
}

func TestClosedFindings(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	v.get("/findings/closed").has(t, 200, "17 findings closed in the last 30 days, the newest first", "In time", "44 days late", "Gone without a fix", "The machine was taken off the list")
	v.get("/findings/closed?closed_within=90&due_met=false").has(t, 200, "Due date: Late").hasNot(t, "In time 25")
	v.get("/findings/closed?why=machine_removed&closed_within=90").has(t, 200, "2 findings left with their machines", "web-05")
	v.get("/findings/closed?q=nothing-has-this-name").has(t, 200, "No finding was closed in the last 30 days.")
	v.get("/findings/closed?closed_within=forever").has(t, 400)
	v.get("/findings/closed?due_met=perhaps").has(t, 400)
	v.get("/findings/closed?why=nonsense").has(t, 400)
}

func TestExceptionList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/exceptions").has(t, 200, "Four are in force. They take 4 findings off the open list: 1 accepted risk and 3 false alarms.", "4 in force the next to end comes first", "Ended", "The date was reached", "20 findings came back to the open list")
	v.get("/exceptions?kind=false_alarm").has(t, 200, "Kind: False alarm", "mail-relay-01").hasNot(t, "legacy-erp-01")
	v.get("/exceptions?state=ended").has(t, 200, "5 ended the last one first")
	v.get("/exceptions?covers=nothing").has(t, 400)
	v.get("/exceptions?q=nothing-has-this-name").has(t, 200, "No exception matches")
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/exceptions").has(t, 200, "New exception")

	risk, unused := exceptionID("CVE-2021-3156", findingID("CVE-2021-3156", "legacy-erp-01")), exceptionID("CVE-2022-41741", "build")
	v.get("/exceptions/"+risk).has(t, 200, "We carry this risk until 31 January 2027", "37 more days. It covers 1 finding, which stays exposed.", "Nobody has written anything yet.", "The vendor replaces this machine on 31 January.", "OPS-2174", "Why is it still acceptable?")
	v.get("/exceptions/"+exceptionID("CVE-2023-4911", "web")).has(t, 200, "Provaset false alarm", "web-01", "sha256")
	v.get("/exceptions/aaaaaaaaaaaaaaaaaaaaaaaaaa").has(t, 404)
	v.get("/exceptions/nonsense").has(t, 404)

	// Both fields are wrong: the page says it once for both, and keeps what
	// was typed.
	a := v.post("/exceptions/extend", url.Values{"id": {risk}, "until": {"2020-01-01"}, "why2": {" "}})
	a.has(t, 400, "2 fields need a look: ")
	if !strings.Contains(a.Body, `value="2020-01-01"`) {
		t.Error("the date that was typed is gone")
	}
	v.checkPage(a)
	v.post("/exceptions/extend", url.Values{"id": {risk}, "until": {"2030-01-01"}, "why2": {"The new machine comes later."}}).has(t, 400, "1 field needs a look")
	v.post("/exceptions/extend", url.Values{"id": {"nonsense"}, "until": {"2027-03-01"}, "why2": {"Later."}}).has(t, 404)
	v.post("/exceptions/extend", url.Values{"id": {risk}, "until": {"2027-03-01"}, "why2": {"The new machine <b>comes</b> later."}}).has(t, 200, "The exception goes on until 1 March 2027.")
	v.get("/exceptions/"+risk).has(t, 200, "We carry this risk until 1 March 2027", "The new machine <b>comes</b> later.", "J. Hale extended it until 1 March 2027")

	v.post("/exceptions/revoke", url.Values{}).has(t, 400)
	v.post("/exceptions/revoke", url.Values{"id": {unused}}).has(t, 200, "The exception for CVE-2022-41741 ended. It covered nothing, so no finding came back.", "3 in force")
	v.post("/exceptions/revoke", url.Values{"id": {risk}}).has(t, 200, "1 finding is back in the open list.")
	v.get("/exceptions/"+risk).has(t, 200, "Ended by a person").hasNot(t, "End it now")

	v.as("l.costa")
	other := exceptionID("CVE-2023-4911", "web")
	v.get("/exceptions/"+other).has(t, 200).hasNot(t, "End it now", "Extend it")
	v.post("/exceptions/extend", url.Values{"id": {other}, "until": {"2027-03-01"}, "why2": {"x"}}).has(t, 403)
	v.post("/exceptions/revoke", url.Values{"id": {other}}).has(t, 403)
}

func TestSavedFilters(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings/save-filter").has(t, 200, "Nobody has saved a view yet.")
	v.post("/filters", url.Values{"name": {"Too late"}, "page": {"findings"}, "query": {"closed_within=30&due_met=false&state=resolved"}}).has(t, 200, "The view Too late is saved.", "Closed findings")
	v.get("/fixes/save-filter?owner=Platform").has(t, 200, "Back to the fixes", "OwnerPlatform")
	v.post("/filters", url.Values{"name": {"Platform"}, "page": {"fixes"}, "query": {"owner=Platform"}, "who": {"all"}}).has(t, 200, "The view Platform is saved.", "Owner: Platform", "Change or delete")
	a := v.get("/findings/save-filter").has(t, 200, "Saved views", "Too late", "Platform", "Only you", "Everybody, from J. Hale")
	del := regexp.MustCompile(`action="(/filters/[a-z2-7]+/delete)"`).FindAllStringSubmatch(a.Body, -1)
	if len(del) != 2 {
		t.Fatalf("%d filters can be deleted, want 2", len(del))
	}
	if m := regexp.MustCompile(`data-l="Matches now">(\d+)<`).FindAllStringSubmatch(a.Body, -1); len(m) != 2 || m[0][1] == "0" || m[1][1] == "0" {
		t.Errorf("the filters match %q findings", m)
	}
	// Somebody else sees what is shared, and cannot delete it.
	v.as("s.iyer")
	b := v.get("/findings/save-filter").has(t, 200, "Everybody, from J. Hale")
	b.hasNot(t, "Too late", "Delete the view")
	for _, x := range del {
		if a := v.post(x[1], nil); a.Status != 403 && a.Status != 404 {
			t.Errorf("s.iyer deletes a filter of j.hale: %d", a.Status)
		}
	}
	v.as("t.brandt") // an admin can
	v.get("/findings/save-filter").has(t, 200, "Delete the view Platform")
	v.as("j.hale")
	for _, x := range del {
		v.post(x[1], nil).has(t, 200, "The view is deleted.")
	}
	v.get("/findings/save-filter").has(t, 200, "Nobody has saved a view yet.")
	v.get("/findings/save-filter?verdict=nonsense").has(t, 400)
	v.post("/filters", url.Values{"name": {"x"}, "query": {"%zz"}}).has(t, 400)
}

func TestListExports(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	openssh := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	for _, x := range []struct {
		path, name string
		rows       int
	}{{"/fixes/export?", "fixes", 16}, {"/fixes/" + openssh + "/export?", "", 6}, {"/exceptions/export?", "exceptions", 9}, {"/exceptions/export?kind=false_alarm&", "exceptions", 0}, {"/detections/export?", "detections", 7}, {"/findings/export?state=resolved&closed_within=30&", "findings", 17}} {
		for format, kind := range map[string]string{"csv": "text/csv; charset=utf-8", "json": "application/json", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"} {
			a := v.get(x.path + "format=" + format)
			if a.Status != 200 || a.Header.Get("Content-Type") != kind || !strings.HasPrefix(a.Header.Get("Content-Disposition"), `attachment; filename="provaset-`+x.name) || !strings.Contains(a.Header.Get("Content-Disposition"), "."+format) {
				t.Errorf("%s%s: %d %v\n%.200s", x.path, format, a.Status, a.Header, a.Body)
				continue
			}
			switch format {
			case "csv":
				rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(a.Body, "\ufeff"))).ReadAll()
				if err != nil || x.rows > 0 && len(rows) != x.rows+1 {
					t.Errorf("%scsv: %d rows with the head, want %d: %v", x.path, len(rows), x.rows+1, err)
				}
			case "json":
				if !json.Valid([]byte(a.Body)) {
					t.Errorf("%sjson is no JSON: %.200s", x.path, a.Body)
				}
			case "xlsx":
				z, err := zip.NewReader(bytes.NewReader([]byte(a.Body)), int64(len(a.Body)))
				if err != nil {
					t.Errorf("%sxlsx: %v", x.path, err)
					continue
				}
				for _, f := range z.File {
					if r, err := f.Open(); err != nil {
						t.Error(err)
					} else if _, err := io.Copy(io.Discard, r); err != nil {
						t.Error(err)
					}
				}
			}
		}
		v.get(x.path+"format=exe").has(t, 400, "An export is csv, xlsx or json.")
	}
	v.get("/fixes/export?format=csv&verdict=nonsense").has(t, 400)
	v.get("/fixes/nonsense/export?format=csv").has(t, 404)

	// A cell that begins like a formula is text in a spreadsheet, and the
	// export stands in the audit log.
	h := visit(t, demo.Options{Hostile: true}, "j.hale")
	h.post("/exceptions/extend", url.Values{"id": {exceptionID("CVE-2023-4911", "web")}, "until": {"2027-03-01"}, "why2": {`=HYPERLINK("https://example.com")`}}).has(t, 200)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(h.get("/exceptions/export?format=csv").Body, "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+@", rune(cell[0])) {
				t.Errorf("a cell of the export is a formula: %q", cell)
			}
		}
	}
}

func TestWorkAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var fixes core.List[core.FixGroup]
	v.json("GET", "/api/v1/fixes?limit=5", "", &fixes)
	if len(fixes.Items) != 5 || fixes.Next == "" {
		t.Errorf("%d updates, next %q", len(fixes.Items), fixes.Next)
	}
	var fix core.FixGroup
	if v.json("GET", "/api/v1/fixes/"+fixKey(model.EcosystemDeb, "debian", "12", "openssh"), "", &fix); fix.Findings != 9 || fix.Machines != 6 {
		t.Errorf("the update closes %d findings on %d machines", fix.Findings, fix.Machines)
	}
	var list core.List[core.Exception]
	if v.json("GET", "/api/v1/exceptions?state=in_force", "", &list); len(list.Items) != 4 {
		t.Fatalf("%d exceptions in force", len(list.Items))
	}
	id := exceptionID("CVE-2023-4911", "web")
	var x core.Exception
	if v.json("GET", "/api/v1/exceptions/"+id, "", &x); x.ID != id || x.Findings != 2 {
		t.Errorf("got the exception %q with %d findings", x.ID, x.Findings)
	}
	var covered core.List[core.CoveredFinding]
	if v.json("GET", "/api/v1/exceptions/"+id+"/findings", "", &covered); len(covered.Items) != 2 {
		t.Errorf("%d findings are covered", len(covered.Items))
	}
	a := v.json("POST", "/api/v1/exceptions/extend", `{"ids": ["nonsense"], "reason": "", "expires_at": "2020-01-01"}`, nil)
	if a.Status != 400 || !strings.Contains(a.Body, "ids") || !strings.Contains(a.Body, "reason") || !strings.Contains(a.Body, "expires_at") {
		t.Errorf("three wrong fields: %d %s", a.Status, a.Body)
	}
	if a := v.json("POST", "/api/v1/exceptions/extend", `{"ids": ["`+id+`"], "reason": "The new image comes later.", "expires_at": "2027-07-30"}`, nil); a.Status != 200 || strings.TrimSpace(a.Body) != `{"changed":1}` {
		t.Errorf("extend: %d %s", a.Status, a.Body)
	}
	if a := v.json("POST", "/api/v1/exceptions/revoke", `{"ids": ["`+id+`"]}`, nil); a.Status != 200 || strings.TrimSpace(a.Body) != `{"changed":1}` {
		t.Errorf("revoke: %d %s", a.Status, a.Body)
	}
	if v.json("GET", "/api/v1/exceptions/"+id, "", &x); x.EndReason != core.EndRevoked {
		t.Errorf("the exception ended with %q", x.EndReason)
	}
	var rows core.List[core.DetectionRow]
	if v.json("GET", "/api/v1/detections?severity=high", "", &rows); len(rows.Items) != 5 {
		t.Errorf("%d detections of severity high", len(rows.Items))
	}
	var one core.DetectionDetail
	if v.json("GET", "/api/v1/detections/CVE-2024-6387", "", &one); one.Row.ID != "CVE-2024-6387" || len(one.Platforms) != 15 {
		t.Errorf("the detection %q has %d platforms", one.Row.ID, len(one.Platforms))
	}
	if a := v.json("GET", "/api/v1/search?q=nginx", "", nil); a.Status != 200 || !strings.Contains(a.Body, "CVE-2021-23017") {
		t.Errorf("search: %d %.200s", a.Status, a.Body)
	}
	for path, want := range map[string]int{"/api/v1/search": 400, "/api/v1/fixes?verdict=nonsense": 400, "/api/v1/fixes/nonsense": 404, "/api/v1/exceptions?kind=nonsense": 400, "/api/v1/exceptions/aaaaaaaaaaaaaaaaaaaaaaaaaa": 404, "/api/v1/detections?severity=nonsense": 400, "/api/v1/detections/nonsense": 404} {
		if a := v.json("GET", path, "", nil); a.Status != want {
			t.Errorf("%s: %d, want %d", path, a.Status, want)
		}
	}
	v.as("l.costa")
	for _, path := range []string{"/api/v1/exceptions/extend", "/api/v1/exceptions/revoke"} {
		if a := v.json("POST", path, `{"ids": ["`+id+`"]}`, nil); a.Status != 403 {
			t.Errorf("%s as a viewer: %d", path, a.Status)
		}
	}
}

// vendorFindings answers like a vendor whose fixes cost money. No version row
// says so today, so the sample has none.
type vendorFindings struct{ core.Findings }

func (f vendorFindings) WithoutUpdate(context.Context, core.Principal, core.FindingFilter) (core.WithoutUpdate, error) {
	return core.WithoutUpdate{Findings: 6, Groups: []core.UnfixedPart{
		{Package: "expat", System: "Ubuntu 20.04", Why: core.UnfixedSubscription, Machines: 3, Findings: 4},
		{Package: "xz-utils", System: "Debian 12", Why: core.UnfixedNoFix, Machines: 1, Findings: 1},
		{Package: "cups" + demo.Hostile, System: "Debian 12", Why: core.UnfixedSetting, Machines: 1, Findings: 1}}}, nil
}

func (f vendorFindings) Fix(context.Context, core.Principal, string) (core.FixGroup, error) {
	return core.FixGroup{Fix: core.Fix{Kind: core.FixSubscription, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "20.04", Package: "expat"}, FixedVersion: "2.2.9-1ubuntu0.8+esm1", Findings: 4, Machines: 3}, nil
}

func TestFixNeedsSubscription(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	v.s.opts.Services.Findings = vendorFindings{services.Findings}
	a := v.get("/fixes")
	a.has(t, 200, "4 findings need a subscription", "Ubuntu has the fix in Ubuntu Pro only", "expatUbuntu 20.04", "2 findings that no update closes today", "xz-utilsDebian 12")
	v.checkPage(a)
	one := v.get("/fixes/" + core.Fix{Kind: core.FixSubscription, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "20.04", Package: "expat"}.Key())
	one.has(t, 200, "The fix of expat on Ubuntu 20.04 is only in Ubuntu Pro").hasNot(t, "apt-get")
	v.checkPage(one)
}

// Every reason why there is no update has its own words, on the list below the
// updates and in the column where the fixed version would stand.
func TestReasonsWithoutAnUpdate(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Findings = unfixedFindings{v.s.opts.Services.Findings}
	a := v.get("/fixes")
	a.has(t, 200, "nginxDebian 12Another build than the vendor data is for", "opensslDebian 12The vendor has not decided yet", "sudoCentOS 7This release gets no fixes for everybody any more", "vimRocky 9No vendor data for this release")
	v.checkPage(a)
	for _, kind := range []core.FixKind{core.FixBuild, core.FixRelease} {
		if !strings.Contains(a.Body, "fix_kind="+string(kind)) {
			t.Errorf("no link leads to the findings that end with %s", kind)
		}
	}
}

type unfixedFindings struct{ core.Findings }

func (f unfixedFindings) WithoutUpdate(context.Context, core.Principal, core.FindingFilter) (core.WithoutUpdate, error) {
	return core.WithoutUpdate{Findings: 5, Groups: []core.UnfixedPart{
		{Package: "nginx", System: "Debian 12", Why: core.UnfixedBuild, Machines: 1, Findings: 2},
		{Package: "openssl", System: "Debian 12", Why: core.UnfixedUndecided, Machines: 1, Findings: 1},
		{Package: "sudo", System: "CentOS 7", Why: core.UnfixedRelease, Machines: 1, Findings: 1},
		{Package: "vim", System: "Rocky 9", Why: core.UnfixedNoData, Machines: 1, Findings: 1}}}, nil
}
