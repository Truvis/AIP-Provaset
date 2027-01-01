package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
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
	v.get("/reports/data/nonsense").has(t, 404)

	// A cell that begins like a formula is text in a spreadsheet, and the
	// export stands in the audit log.
	h := visit(t, demo.Options{Hostile: true}, "j.hale")
	if err := h.extendTo(exceptionID("CVE-2023-4911", "web"), `=HYPERLINK("https://example.com")`); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(h.get("/reports/data/exceptions?format=csv").Body, "\ufeff"))).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatal(err, len(rows))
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

type unfixedFindings struct{ core.Findings }

func (f unfixedFindings) WithoutUpdate(context.Context, core.Principal, core.FindingFilter) (core.WithoutUpdate, error) {
	return core.WithoutUpdate{Findings: 5, Groups: []core.UnfixedPart{
		{Package: "nginx", System: "Debian 12", Why: core.UnfixedBuild, Machines: 1, Findings: 2},
		{Package: "openssl", System: "Debian 12", Why: core.UnfixedUndecided, Machines: 1, Findings: 1},
		{Package: "sudo", System: "CentOS 7", Why: core.UnfixedRelease, Machines: 1, Findings: 1},
		{Package: "vim", System: "Rocky 9", Why: core.UnfixedNoData, Machines: 1, Findings: 1}}}, nil
}
