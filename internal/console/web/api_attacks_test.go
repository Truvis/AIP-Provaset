package web

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// TestAttacksOverTheAPI reads everything about one flaw and about the lists, in
// estates of every size and with hostile text in names and sources.
func TestAttacksOverTheAPI(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Large, Hostile: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v", opts.Size, opts.Hostile), func(t *testing.T) {
			v := visit(t, opts, "m.okafor")
			for _, r := range v.s.attackRoutes() {
				if r.Method != get || strings.Contains(r.Pattern, "/scans/") {
					continue
				}
				a := v.json("GET", strings.ReplaceAll(r.Pattern, "{id}", "cve-2024-6387"), "", nil)
				if a.Status != 200 {
					t.Errorf("GET %s: %d %.300s", r.Pattern, a.Status, a.Body)
				}
				if r.Doc.File == "" && r.API() && (strings.Contains(a.Body, "<script") || strings.Contains(a.Body, "<img")) {
					t.Errorf("GET %s could be read as a page", r.Pattern)
				}
				if len(r.Doc.Query) > 0 && r.Doc.File == "" {
					if a := v.json("GET", strings.ReplaceAll(r.Pattern, "{id}", "CVE-2024-6387")+"?onwer=x", "", nil); a.Status != 400 {
						t.Errorf("GET %s with a mistyped parameter: %d", r.Pattern, a.Status)
					}
				}
			}
			var page core.CVEPage
			v.json("GET", "/api/v1/cves/CVE-2024-6387", "", &page)
			seen, marks := map[string]bool{}, map[model.WhyMark]int{}
			for next := "first"; next != ""; {
				path := "/api/v1/cves/CVE-2024-6387/machines?limit=17"
				if next != "first" {
					path += "&cursor=" + next
				}
				var list core.List[core.CVEMachine]
				if a := v.json("GET", path, "", &list); a.Status != 200 {
					t.Fatalf("%d %s", a.Status, a.Body)
				}
				for _, m := range list.Items {
					if seen[m.Machine.ID] || m.Reason == "" {
						t.Errorf("%s stands twice or has no reason: %q", m.Machine.Name, m.Reason)
					}
					seen[m.Machine.ID] = true
					marks[m.Mark]++
				}
				next = list.Next
			}
			if len(seen) != page.Machines || marks[model.MarkHas] != page.Have || marks[model.MarkHasNot] != page.Clear || page.Have+page.Unknown+page.Clear != page.Machines {
				t.Errorf("the list has %d machines %v, the page says %d: %d, %d, %d", len(seen), marks, page.Machines, page.Have, page.Unknown, page.Clear)
			}
			for _, g := range page.Groups { // the link of a part leads to as many machines
				var list core.List[core.CVEMachine]
				if a := v.json("GET", "/api/v1/cves/CVE-2024-6387/machines?limit=200&"+g.Query, "", &list); a.Status != 200 || len(list.Items) != min(g.N, 200) {
					t.Errorf("%s: %d machines, the part says %d (%d)", g.Query, len(list.Items), g.N, a.Status)
				}
			}
			file := v.json("GET", "/api/v1/cves/CVE-2024-6387/machines/export?format=csv", "", nil)
			rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(file.Body, "\ufeff"))).ReadAll()
			if err != nil || len(rows) != page.Machines+1 {
				t.Errorf("the file has %d rows: %v", len(rows)-1, err)
			}
		})
	}
}

func TestAttackAnswersOverTheAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	for _, path := range []string{"/api/v1/cves/openssl", "/api/v1/cves/CVE-2024-6387;x/machines", "/api/v1/cves/CVE-24-1/attacks", "/cve/openssl/export"} {
		if a := v.json("GET", path, "", nil); a.Status != 404 {
			t.Errorf("GET %s: %d", path, a.Status)
		}
	}
	if a := v.json("GET", "/api/v1/cves/CVE-2024-6387/machines?mark=clean", "", nil); a.Status != 400 || !strings.Contains(a.Body, "has_not") {
		t.Errorf("a mark that is not there: %d %s", a.Status, a.Body)
	}
	// Nothing knows this flaw. No machine is called clear.
	var page core.CVEPage
	v.json("GET", "/api/v1/cves/CVE-2099-0001", "", &page)
	if page.Known || page.Clear != 0 || page.Unknown != page.Machines || page.Attacks.Answer != core.AttackNotKnown {
		t.Errorf("%+v", page)
	}
	// Findings filter by the answer, and the groups by attacks have the same
	// numbers as the overview.
	var o core.AttackOverview
	v.json("GET", "/api/v1/attacks", "", &o)
	for _, c := range o.Counts {
		var list core.List[core.Finding]
		v.json("GET", "/api/v1/findings?state=open&limit=200&attacks="+string(c.Answer), "", &list)
		if len(list.Items) != c.Findings {
			t.Errorf("%s: %d findings in the list, %d in the overview", c.Answer, len(list.Items), c.Findings)
		}
	}
	if a := v.json("GET", "/api/v1/findings?attacks=safe", "", nil); a.Status != 400 {
		t.Errorf("an answer that is not there: %d", a.Status)
	}
	if a := v.json("POST", "/api/v1/attacks/settings", `{"threat_reports":false}`, nil); a.Status != 403 {
		t.Errorf("a viewer changes the settings: %d", a.Status)
	}
	v.as("m.okafor")
	if a := v.json("POST", "/api/v1/attacks/settings", `{"threat_reports":false}`, nil); a.Status != 200 {
		t.Errorf("an admin changes the settings: %d %s", a.Status, a.Body)
	}
	var r core.AttackRecord
	v.json("GET", "/api/v1/cves/CVE-2026-109618/attacks", "", &r)
	if len(r.Statements) != 1 || r.Statements[0].Publisher != "CISA" || r.Answer != core.AttackUsed {
		t.Errorf("%+v", r.Statements)
	}
	if a := v.json("GET", "/api/v1/activity?kind=attackers&days=30", "", nil); !strings.Contains(a.Body, "CVE-2025-26465") {
		t.Errorf("the time line does not tell it: %.400s", a.Body)
	}
}

// TestSmallThingsBesideTheLists: the slowest machines of a scan, the question to
// every owner, and the disk of the console.
func TestSmallThingsBesideTheLists(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	var scans core.List[core.Scan]
	v.json("GET", "/api/v1/scans?limit=5", "", &scans)
	slow := 0
	for _, x := range scans.Items {
		var times core.ScanTimes
		if a := v.json("GET", "/api/v1/scans/"+x.ID+"/times", "", &times); a.Status != 200 || len(times.Slowest) > core.MaxSlowest || times.Machines > 0 && times.Longest != times.Slowest[0].Took {
			t.Errorf("%d %+v", a.Status, times)
		}
		slow += len(times.Slowest)
	}
	if slow == 0 {
		t.Error("no scan of the sample took any time")
	}
	for path, method := range map[string]string{"/api/v1/about": "GET", "/api/v1/requests/access": "POST"} {
		if a := v.json(method, path, "", nil); a.Status != 403 {
			t.Errorf("a viewer calls %s: %d", path, a.Status)
		}
	}
	v.as("j.hale")
	var asked, again core.AccessAsked
	v.json("POST", "/api/v1/requests/access", "", &asked)
	v.json("POST", "/api/v1/requests/access", "", &again)
	if asked.Owners == 0 || asked.Machines < asked.Owners || again.Owners != 0 || again.Before != asked.Owners+asked.Before {
		t.Errorf("asked %+v, and again %+v", asked, again)
	}
	var about core.ConsoleAbout
	if v.json("GET", "/api/v1/about", "", &about); about.Version == "" || !about.DiskKnown || about.BackupAt.IsZero() {
		t.Errorf("%+v", about)
	}
}
