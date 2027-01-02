package web

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

func findingID(flaw, machine string) string { return demo.ID("finding", flaw+"/"+machine) }

// samplePages are the pages that are built, with every state that an address
// can lead to. Whoever builds a page adds it here.
func samplePages() []string {
	long := demo.LongName
	return []string{
		"/findings", "/findings?group=machine", "/findings?group=machine&then=fix", "/findings?group=update", "/findings?group=none", "/findings?group=none&sort=due&order=asc", "/findings?group=unit", "/findings?group=product", "/findings?group=attacks&then=owner", "/findings?group=due", "/findings?group=scan",
		"/findings?group=tag&then=none", "/findings?group=system&then=machine", "/findings?group=detection&open=CVE-2024-6387", "/findings?group=owner&then=detection&open=-", "/findings?group=owner&open=", "/findings?group=owner&state=open&state=accepted&state=false_alarm",
		"/findings?verdict=exposed&due=late&due=week&unit=x&system=Debian+12&product=openssh&with_tag=&importance=high",
		"/findings?panel=1", "/findings?state=resolved&group=none", "/findings?tag=payments&owner=Web", "/findings?q=nothing-has-this-name", "/findings?kev=true&verdict=exposed&state=open",
		"/findings?columns=verdict&columns=ticket&columns=work&columns=first_seen&columns=checked&columns=severity",
		"/findings/selection", "/findings/save-filter?kev=true",
		"/exceptions/new", "/exceptions/new?finding=" + findingID("CVE-2024-6387", long),
		"/findings/" + findingID("CVE-2024-6387", long), "/findings/" + findingID("CVE-2024-6387", "bastion-02"), "/findings/" + findingID("CVE-2024-47176", "print-gw-01"),
		"/findings/" + findingID("CVE-2021-3156", "legacy-erp-01"), "/findings/" + findingID("CVE-2021-3156", "legacy-billing-02"), "/findings/" + findingID("CVE-2021-23017", "shop.example.com"),
		"/findings/" + findingID("CVE-2024-6387", "web-03"), "/stop",
	}
}

// with1 adds a parameter to an address, in the place of the one that it has.
func with1(address, pair string) string {
	path, query, _ := strings.Cut(address, "?")
	q, _ := url.ParseQuery(query)
	name, v, _ := strings.Cut(pair, "=")
	q.Set(name, v)
	return path + "?" + q.Encode()
}

func TestExport(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	for format, kind := range map[string]string{"csv": "text/csv; charset=utf-8", "json": "application/json"} { // the sample writes no xlsx
		for _, path := range []string{"/api/v1/findings/export?kev=true&format="} {
			a := v.get(path + format)
			if a.Status != 200 || a.Header.Get("Content-Type") != kind || a.Header.Get("Content-Disposition") != `attachment; filename="provaset-findings-2026-12-25-17-rows.`+format+`"` || a.Body == "" {
				t.Errorf("%s%s: %d %v", path, format, a.Status, a.Header)
			}
		}
	}
	v.get("/api/v1/findings/export?format=exe").has(t, 400, "An export is csv, xlsx or json.")
	v.get("/api/v1/findings/export?verdict=nonsense").has(t, 400)
}

func TestFindingAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var list core.List[core.Finding]
	v.json("GET", "/api/v1/findings?verdict=exposed&state=open&limit=10", "", &list)
	if len(list.Items) != 10 || list.Next == "" {
		t.Fatalf("%d items, next %q", len(list.Items), list.Next)
	}
	var rest core.List[core.Finding]
	v.json("GET", "/api/v1/findings?verdict=exposed&state=open&limit=10&cursor="+url.QueryEscape(list.Next), "", &rest)
	if len(rest.Items) != 6 || rest.Next != "" || rest.Items[0].ID == list.Items[9].ID {
		t.Errorf("the second page has %d items, next %q", len(rest.Items), rest.Next)
	}
	id := list.Items[0].ID
	var detail core.FindingDetail
	if v.json("GET", "/api/v1/findings/"+id, "", &detail); detail.Finding.ID != id {
		t.Errorf("got the finding %q", detail.Finding.ID)
	}
	var changed Changed
	v.json("PATCH", "/api/v1/findings/"+id, `{"owner":"Night shift","due_at":"2027-02-01"}`, &detail)
	if detail.Finding.Owner != "Night shift" || detail.Finding.DueAt.Format(time.DateOnly) != "2027-02-01" {
		t.Errorf("after the change: %q %v", detail.Finding.Owner, detail.Finding.DueAt)
	}
	// The day that somebody names counts as a whole.
	if detail.Finding.DueAt.Format(time.TimeOnly) != "23:59:59" {
		t.Errorf("due at %v", detail.Finding.DueAt)
	}
	v.json("PATCH", "/api/v1/findings", `{"filter":"owner=Night+shift","work":"in_progress"}`, &changed)
	if changed.Changed != 1 {
		t.Errorf("%d findings were changed through a filter", changed.Changed)
	}
	var history core.List[core.FindingEvent]
	if v.json("GET", "/api/v1/findings/"+id+"/history", "", &history); len(history.Items) < 3 {
		t.Errorf("the history has %d entries", len(history.Items))
	}
	var counts struct{ Counts []core.FindingCount }
	if v.json("GET", "/api/v1/findings/counts?state=open&verdict=exposed", "", &counts); len(counts.Counts) == 0 {
		t.Error("no counts")
	}
	var scan core.Scan
	if a := v.json("POST", "/api/v1/findings/check", `{"ids":["`+id+`"]}`, &scan); a.Status != 201 || a.Header.Get("Location") != "/api/v1/scans/"+scan.ID {
		t.Errorf("check: %d %v", a.Status, a.Header)
	}
	var trend TrendAnswer
	if v.json("GET", "/api/v1/trend?verdict=exposed", "", &trend); len(trend.Days) != 30 || trend.Days[29].Total() != 16 {
		t.Errorf("the trend has %d days", len(trend.Days))
	}
	var made struct {
		Exceptions []core.Exception
		Findings   int
	}
	if a := v.json("POST", "/api/v1/exceptions", `{"kind":"accepted_risk","scope":"finding","ids":["`+id+`"],"reason":"The port is closed.","expires_at":"2027-03-01"}`, &made); a.Status != 201 || made.Findings != 1 {
		t.Errorf("exception: %d %+v", a.Status, made)
	}

	for _, x := range []struct {
		method, path, body string
		status             int
		field              string
	}{
		{"GET", "/api/v1/findings?verdict=nonsense", "", 400, "verdict"}, {"GET", "/api/v1/findings?nonsense=1", "", 400, "nonsense"},
		{"GET", "/api/v1/findings/" + strings.Repeat("a", 26), "", 404, ""}, {"GET", "/api/v1/findings/x", "", 404, ""},
		{"PATCH", "/api/v1/findings", `{"work":"in_progress"}`, 400, ""}, {"PATCH", "/api/v1/findings", `{"filter":"%zz","work":"none"}`, 400, "filter"},
		{"PATCH", "/api/v1/findings/" + id, `{"due_at":"soon"}`, 400, "due_at"}, {"PATCH", "/api/v1/findings/" + id, `{"nonsense":1}`, 400, ""},
		{"POST", "/api/v1/exceptions", `{"kind":"accepted_risk","scope":"finding","ids":["` + id + `"]}`, 400, "reason"},
		{"GET", "/api/v1/trend?from=x", "", 400, "from"}, {"GET", "/api/v1/trend?package=openssh", "", 400, "package"},
	} {
		var e ErrorBody
		if a := v.json(x.method, x.path, x.body, &e); a.Status != x.status || x.field != "" && e.Error.Field != x.field {
			t.Errorf("%s %s: %d %+v, want %d and the field %q", x.method, x.path, a.Status, e.Error, x.status, x.field)
		}
	}
	v.as("l.costa")
	if a := v.json("PATCH", "/api/v1/findings/"+id, `{"owner":"x"}`, nil); a.Status != 403 {
		t.Errorf("a viewer changed a finding: %d", a.Status)
	}
}

func TestCommandsShowEverything(t *testing.T) {
	c := newCommand("echo 'a\u202eb\x1b[31m'\nsudo true")
	text := ""
	for _, p := range c.Parts {
		text += p.Text
	}
	if text != "echo 'a[U+202E]b[U+001B][31m'\nsudo true" {
		t.Errorf("%q", text)
	}
}

func TestAChainIsShort(t *testing.T) {
	for text, want := range map[string]string{
		"An sshd server is set to start (ssh.service, sshd.service, ssh.socket or sshd.socket is enabled) or an sshd process is running. False when it is not.": "An sshd server is set to start or an sshd process is running.",
		"LoginGraceTime is 0 in the effective sshd configuration, so sshd never drops a connection for not authenticating in time. The vendors say more.":       "LoginGraceTime is 0 in the effective sshd configuration.",
		"The parsed nginx configuration (includes followed) contains a resolver directive.":                                                                     "The parsed nginx configuration (includes followed) contains a resolver directive.",
	} {
		if got := shortly(text); got != want {
			t.Errorf("%q", got)
		}
	}
}

// Decision U16: a link has the short text of the detection for its outcome, and
// the description when the author wrote none.
func TestAChainHasTheShortTexts(t *testing.T) {
	c := model.Condition{Expr: `kv["/etc/x"]["mode"] == ["open"]`, Description: "The mode is open.", Met: "The mode is open here.", NotMet: "The mode is closed here."}
	m := model.Mitigation{ID: "m1", Condition: model.Condition{Expr: `kv["/etc/x"]["guard"] == ["on"]`, Description: "The guard is on.", Met: "The guard stands.", NotMet: "No guard stands."}, SideEffect: "It is slower."}
	bareC, bareM := c, m
	bareC.Met, bareC.NotMet, bareM.Met, bareM.NotMet, bareM.SideEffect = "", "", "", "", ""
	guard := []model.FactValue{{Path: "kv./etc/x.mode", Value: "open"}, {Path: "kv./etc/x.guard", Value: "on"}}
	for name, tt := range map[string]struct {
		verdict     model.Verdict
		basis       model.Basis
		bare        bool
		first, next string
	}{
		"exposed":                {model.VerdictExposed, model.BasisConditionMet, false, "Met. The mode is open here.", "Not in place. No guard stands."},
		"exposed, no texts":      {model.VerdictExposed, model.BasisConditionMet, true, "Met. The mode is open.", "Not in place. This would prevent it: The guard is on."},
		"not met":                {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse, false, "Not met. The mode is closed here.", "Not in place. No guard stands."},
		"not met, no texts":      {model.VerdictAffectedNotExposed, model.BasisPreconditionFalse, true, "Not met. It asks: The mode is open.", "Not in place. This would prevent it: The guard is on."},
		"prevented":              {model.VerdictAffectedNotExposed, model.BasisMitigationApplied, false, "Met. The mode is open here.", "In place. The guard stands."},
		"prevented, no texts":    {model.VerdictAffectedNotExposed, model.BasisMitigationApplied, true, "Met. The mode is open.", "In place. The guard is on."},
		"not known":              {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, false, "Not known. It asks: The mode is open.", "Not in place. No guard stands."},
		"the guard is unknown":   {model.VerdictExposed, model.BasisConditionMet, false, "Met. The mode is open here.", "Not known. The setting could not be read. An unknown mitigation does not lower a verdict."},
		"one value decides both": {model.VerdictExposed, model.BasisConditionMet, false, "Met. The mode is open here.", "Not in place. No guard stands."},
		"nothing is known":       {model.VerdictAffectedExposureUnknown, model.BasisExposureUnknown, false, "Not known. It asks: The mode is open.", "Not known. It depends on the same value."},
	} {
		det := &model.Detection{Exposure: &c, Mitigations: []model.Mitigation{m}}
		if tt.bare {
			det = &model.Detection{Exposure: &bareC, Mitigations: []model.Mitigation{bareM}}
		}
		r := &model.Finding{Verdict: tt.verdict, Basis: tt.basis, Evidence: guard}
		if tt.basis == model.BasisMitigationApplied {
			r.MitigationsApplied = []string{"m1"}
		}
		switch name {
		case "nothing is known":
			r.Evidence, r.MissingFacts = nil, []string{"kv./etc/x"}
		case "the guard is unknown":
			r.Evidence = guard[:1]
		case "one value decides both":
			det.Mitigations[0].Expr = `kv["/etc/x"]["mode"] == ["shut"]`
			r.Evidence = guard[:1]
		}
		chain := newChain(chainInput{detail: core.FindingDetail{Finding: core.Finding{Verdict: tt.verdict, Basis: tt.basis}, Result: r, Detection: det}})
		if got := chain[1].State + " " + chain[1].Text; got != tt.first {
			t.Errorf("%s: the condition is %q, want %q", name, got, tt.first)
		}
		if got := chain[2].State + " " + chain[2].Text; got != tt.next {
			t.Errorf("%s: the mitigation is %q, want %q", name, got, tt.next)
		}
		if side := slices.Contains(chain[2].Also, "Side effect: It is slower."); side != (name == "prevented") {
			t.Errorf("%s: what else is said: %q", name, chain[2].Also)
		}
		// The API and the reports say the same.
		links := core.ChainOf(r, det, "").Links
		want := map[string][2]string{"exposed": {c.Met, m.NotMet}, "not met": {c.NotMet, m.NotMet}, "prevented": {c.Met, m.Met}, "not known": {"", m.NotMet}, "the guard is unknown": {c.Met, ""}, "one value decides both": {c.Met, m.NotMet}}[name]
		if links[1].Short != want[0] || links[2].Short != want[1] || links[1].Text != c.Description {
			t.Errorf("%s: %+v", name, links)
		}
	}
}

// "LoginGraceTime is not 0" stood above the 0 that was read: the setting of a mounted
// disk is in its file, and nobody can list there what else runs. The page says that this
// is not known, and it names no command that did not run.
func TestASettingThatIsNotEnough(t *testing.T) {
	det := &model.Detection{Exposure: &model.Condition{Expr: `unit["ssh.service"].enabled`, Description: "A server starts.", Met: "A server starts."},
		Mitigations: []model.Mitigation{{ID: "m1", Condition: model.Condition{Expr: `sshd["logingracetime"] == "0" && every_instance("sshd", i, true)`, Description: "LoginGraceTime is 0.", Met: "It is 0.", NotMet: "LoginGraceTime is not 0 for every ssh server."}}}}
	r := &model.Finding{Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Notes: []string{"mitigation m1 could not be evaluated: unknown facts: instances.sshd.complete"},
		Evidence: []model.FactValue{{Path: "unit.ssh.service.enabled", Value: true}, {Path: "sshd.logingracetime", Value: "0"}}}
	link := newChain(chainInput{machine: core.Machine{Kind: core.AccessRootfs}, detail: core.FindingDetail{Finding: core.Finding{Verdict: r.Verdict, Basis: r.Basis}, Result: r, Detection: det}})[2]
	if link.State != "Not known." || strings.Contains(link.Text, "not 0") || len(link.Reads) != 2 || link.Reads[0].Value != "0" || link.Reads[0].From != "the files of sshd" || link.Reads[1].Path != "everything that runs sshd" || !link.Reads[1].Missing {
		t.Errorf("%+v", link)
	}
	if l := core.ChainOf(r, det, "").Links[2]; l.Outcome != core.ChainUnknown || l.Short != "" || len(l.Reads) != 1 || !slices.Equal(l.Missing, []string{"instances.sshd.complete"}) {
		t.Errorf("the API: %+v", l)
	}
}

// A list says that the version data does not cover a machine, whether something
// is open on it or not. A machine that nobody has read says so in another way.
func TestAMachineWithoutVersionData(t *testing.T) {
	read := demo.Now.AddDate(0, 0, -1)
	for name, tt := range map[string]struct {
		m    core.Machine
		open map[model.Verdict]int
		want string
	}{
		"covered":                 {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull}, nil, ""},
		"no data, nothing open":   {core.Machine{LastGoodScanAt: read, VersionState: core.VersionNone}, nil, "No version data"},
		"no data, something open": {core.Machine{LastGoodScanAt: read, VersionState: core.VersionNone}, map[model.Verdict]int{model.VerdictExposed: 1}, "No version data"},
		"in part":                 {core.Machine{LastGoodScanAt: read, VersionState: core.VersionPartial}, nil, "Compared in part"},
		"an old release":          {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, EndOfSupport: "2024-06-30"}, nil, "Release without support"},
		"an old program":          {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "Waits for a restart"},
		"both":                    {core.Machine{LastGoodScanAt: read, VersionState: core.VersionNone, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "No version data, waits for a restart"},
		"never read":              {core.Machine{VersionState: core.VersionNone}, nil, ""},
		"containers":              {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, Containers: &model.Containers{Count: 1}}, nil, "1 container not checked"},
		"at least two":            {core.Machine{LastGoodScanAt: read, VersionState: core.VersionPartial, Containers: &model.Containers{Count: 2, Unknown: "x"}}, nil, "Compared in part, at least 2 containers not checked"},
		"containers not known":    {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, Containers: &model.Containers{Unknown: "x"}, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "Containers not known, waits for a restart"},
	} {
		if got := newMachineRow(demo.Now, tt.m, core.MachineGroup{Verdicts: tt.open, Findings: len(tt.open)}).Gap; got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// A setting that is not there is "not set". "false" would be its value.
func TestASettingThatIsNotThere(t *testing.T) {
	rows, also := readings([]model.FactValue{{Path: "kv./etc/ssh/ssh_config.verifyhostkeydns", Value: false}, {Path: "nginx.resolver", Value: true}, {Path: "kv./etc/x.mode", Value: []string{"on"}}, {Path: "unit.a.service.enabled", Value: false}, {Path: "proc.a.running", Value: true}}, nil, model.EcosystemDeb)
	var got []string
	for _, r := range rows {
		got = append(got, r.Path+" "+r.Value)
	}
	if want := []string{"verifyhostkeydns in /etc/ssh/ssh_config not set", "nginx.resolver set", "mode in /etc/x on", "proc.a.running true"}; !slices.Equal(got, want) || len(also) != 1 || !strings.Contains(also[0], "a.service") {
		t.Errorf("%q, %q", got, also)
	}
	links := core.ChainOf(&model.Finding{Verdict: model.VerdictAffectedNotExposed, Evidence: []model.FactValue{{Path: "kv./etc/ssh/ssh_config.verifyhostkeydns", Value: false}}}, nil, "").Links
	if len(links) != 3 || len(links[1].Reads) != 1 || links[1].Reads[0].Value != "not set" {
		t.Errorf("the API and the reports: %+v", links)
	}
}

type manyFindingsOfOne struct{ core.Findings }

func (manyFindingsOfOne) Count(context.Context, core.Principal, core.FindingFilter) ([]core.FindingCount, error) {
	return []core.FindingCount{{Status: core.FindingOpen, Verdict: model.VerdictExposed, Priority: model.LevelHigh, N: 400}, {Status: core.FindingOpen, Verdict: model.VerdictExposed, Priority: model.LevelLow, N: 33}}, nil
}

func TestTitlesKeepTheDotsOfACut(t *testing.T) {
	for text, want := range map[string]string{"A flaw.": "A flaw", "the old ones and any...": "the old ones and any...", "No stop": "No stop"} {
		if got := title(text, 0); got != want {
			t.Errorf("%q became %q", text, got)
		}
	}
}

// Ubuntu has versions for everybody that are above the fix for subscribers and do not
// have it. "Installed 1.2, fixed in 1+esm2" alone would read like a mistake.
func TestChainOfAFixForSubscribers(t *testing.T) {
	r := &model.Finding{Verdict: model.VerdictExposed, FixedVersion: "5:6.0.16-1ubuntu1+esm2",
		Affected:   []model.AffectedPackage{{Source: "redis", Package: "redis-server", InstalledVersion: "5:6.0.16-1ubuntu1.2", FixedVersion: "5:6.0.16-1ubuntu1+esm2", Subscription: "Ubuntu Pro", InstalledIsHigher: true}},
		MatchedRow: &model.Row{Distro: "ubuntu", Release: "22.04", Package: "redis", Fixed: "5:6.0.16-1ubuntu1+esm2"}}
	fix := core.Fix{Kind: core.FixSubscription, Ecosystem: model.EcosystemDeb, Distro: "ubuntu", Release: "22.04", Package: "redis"}
	c := newChain(chainInput{detail: core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictExposed, Origin: core.OriginFeed, Fix: fix, FixedVersion: r.FixedVersion}, Result: r}})[0]
	if c.State != "Without the fix." || c.Text != "The fix is only in Ubuntu Pro." || !strings.Contains(c.Says, "does not have this fix, also when its number is higher") || c.Pair == nil || c.Pair.Second != "Fixed for subscribers in" {
		t.Errorf("%+v %+v", c, c.Pair)
	}
	fix.Distro = "example"
	if w := core.WordsOfPaid(fix); strings.Contains(w.Where+w.Number+w.Do, "Ubuntu") {
		t.Errorf("another vendor: %+v", w)
	}
}

// A door that was tried and found open has decided the verdict. The page says so, and does not say
// that a setting was met which the machine does not have.
func TestChainOfAnOpenDoor(t *testing.T) {
	det := &model.Detection{Exposure: &model.Condition{Description: "sshd takes compression", Met: "Compression is on.", NotMet: "Compression is off.", Expr: "kv.x == true"},
		Mitigations: []model.Mitigation{{ID: "m", Condition: model.Condition{Description: "a limit", Met: "The limit is set.", NotMet: "No limit is set.", Expr: "kv.y == true"}}}}
	r := &model.Finding{Verdict: model.VerdictExposed, Basis: model.BasisTriedOpen, MitigationsApplied: []string{"m"}, Evidence: []model.FactValue{{Path: "kv.x", Value: false}},
		Tried: []model.TriedDoor{{Test: "a", Result: model.TryShut, Text: "Shut for us."}, {Test: "b", Result: model.TryOpen, Text: "sshd offers compression."}}}
	f := core.Finding{Verdict: r.Verdict, Basis: r.Basis, Severity: model.LevelHigh, Priority: model.LevelHigh}
	const want = "A real test found the door open. sshd offers compression. The test was made automatically and not reviewed."
	for _, d := range []*model.Detection{det, nil} {
		text := fmt.Sprintf("%+v", newChain(chainInput{detail: core.FindingDetail{Finding: f, Result: r, Detection: d}}))
		if !strings.Contains(text, want) || strings.Contains(text, "Compression is on") || strings.Contains(text, "No limit is set") || d != nil && !strings.Contains(text, core.SetAndOpen) {
			t.Errorf("the page says %s", text)
		}
		links := core.ChainOf(r, d, "").Links
		if x := links[1]; x.Kind != core.LinkCondition || x.Outcome != core.ChainHolds || x.Short != want {
			t.Errorf("the report says %+v", x)
		}
		if d != nil && (links[2].Short != core.SetAndOpen || links[2].Outcome != core.ChainOpen) {
			t.Errorf("the report says %+v", links[2])
		}
	}
	// The answer is that of the scan, and its reason what the test says.
	f.Applies = &model.Applies{Answer: model.AnswerYes, Why: "sshd offers compression.", Takes: [][]string{{model.TriedPrefix + "sshd-compression"}, {"check-a"}}}
	for _, d := range []*model.Detection{det, nil} {
		if a := core.Explain(f, core.ConditionsOf(f, r, d, "", nil)); a.Answer != core.AnswerYes || !strings.HasPrefix(a.Why, "sshd offers compression") {
			t.Errorf("the answer is %+v", a)
		}
	}
}

// What a real test has found stands on the page of the vulnerability, of the machine and of the
// CVE: what was asked, the answer, when, and who has read the test.
func TestTriedOnThePages(t *testing.T) {
	now := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
	rows := triedRows(now, []model.Tried{
		{Title: "Does it answer?", Result: model.TryOpen, Text: "It answered", At: now.Add(-time.Hour), Flaws: []string{"CVE-2099-0001"}, Reviewed: true, Repeat: "true"},
		{Title: "Does it answer?", Result: model.TryOpen, Text: "It answered", Doubt: "The machine does not say which program has port 80.", At: now.Add(-time.Hour), Flaws: []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004", "CVE-2099-0005", "CVE-2099-0006"}},
		{Title: "Does it answer?", Result: model.TryShut, Text: "It refused", At: now.Add(-time.Hour), Flaws: []string{"CVE-2099-0001"}},
		{Title: "Does it answer?", Result: model.TryNotChecked, Reason: "switched off", At: now, Flaws: []string{"CVE-2099-0002"}},
	}, "CVE-2099-0001")
	for i, want := range []TriedRow{
		{Class: "y", Said: "Open", Answer: "It answered.", About: "Today, 14:00. A person has read this test."},
		{Class: "q", Said: "Open", Answer: "It answered. The machine does not say which program has port 80.", About: "Today, 14:00. Made automatically, not reviewed."},
		{Class: "u", Said: "Shut for us", Answer: "It refused.", About: "Today, 14:00. Made automatically, not reviewed."},
		{Class: "q", Said: "Not checked", Answer: "Switched off.", About: "Made automatically, not reviewed."},
	} {
		if x := rows[i]; x.Class != want.Class || x.Said != want.Said || x.Answer != want.Answer || x.About != want.About {
			t.Errorf("row %d is %+v, want %+v", i, x, want)
		}
	}
	if len(rows[0].For) != 0 || len(rows[1].For) != maxTriedFlaws+1 || rows[1].For[maxTriedFlaws].Text != "2 more CVEs" || len(rows[3].For) != 1 || rows[0].Repeat == nil {
		t.Errorf("the CVEs are %+v", rows)
	}

	v := visit(t, demo.Options{}, "j.hale")
	vulns := demo.Services(v.w).Vulnerabilities
	list, err := vulns.List(t.Context(), v.who, core.VulnFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, x := range list.Items {
		d, err := vulns.Get(t.Context(), v.who, x.Key, core.FlawFilter{}, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range d.Hosts {
			for _, y := range h.Tried {
				if seen++; seen > 1 {
					continue
				}
				for _, path := range []string{vulnHref(x.Key), "/machines/" + h.Machine.ID + "/services", "/cve/" + y.Flaws[0]} {
					a := v.get(path)
					page := html.UnescapeString(a.Body)
					for _, want := range []string{core.Visible(y.Text, 400), map[bool]string{true: "A person has read this test", false: core.AutomaticDetection}[y.Reviewed]} {
						if !strings.Contains(page, want) {
							t.Errorf("%s does not say %q", path, want)
						}
					}
				}
			}
		}
	}
	if seen == 0 {
		t.Error("the sample has no real test")
	}
}

// The page says why a version cannot be judged, in the words of the scanner.
func TestWhyAVersionIsUnknown(t *testing.T) {
	f := core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictVersionUnknown}, Result: &model.Finding{Verdict: model.VerdictVersionUnknown,
		Notes: []string{"openssl 3.5.0-1 was built for Debian 13 and not for Debian 12, so this data does not say whether it has the fix"}}}
	if c := newChain(chainInput{detail: f}); c[0].Says != f.Result.Notes[0]+"." {
		t.Errorf("%+v", c[0])
	}
	// A release without support is no package and has no version.
	old := core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL}, Result: &model.Finding{Kind: model.FindingPlatform, Verdict: model.VerdictExposed, Basis: model.BasisPlatformEOL,
		Evidence: []model.FactValue{{Path: "os.id", Value: "debian"}, {Path: "os.version_id", Value: "11"}}, Notes: []string{"debian 11 has had no security fixes for everybody since 2026-08-31."}}}
	if c := newChain(chainInput{detail: old}); len(c) != 2 || c[0].Name != "Release" || c[0].Pair != nil || len(c[0].Reads) != 2 || c[0].Says != old.Result.Notes[0] || !c[1].End {
		t.Errorf("%+v", c)
	}
	f.Result.Notes, f.Detection = nil, &model.Detection{}
	if c := newChain(chainInput{detail: f}); !strings.Contains(c[0].Says, "The detection has data for 0 releases") {
		t.Errorf("%+v", c[0])
	}
	if !asksFor(`any_instance( "sshd", i, i.running)`, model.FactRequest{Fact: model.FactInstances, Name: "sshd"}) || asksFor(`any_instance("nginx", i, true)`, model.FactRequest{Fact: model.FactInstances, Name: "sshd"}) {
		t.Error("which server an expression asks for")
	}
	if row := newSourceRow(core.AccessSource{Fact: "instances.sshd", Read: true, N: 2}, model.EcosystemDeb); row.Name != "Places that start a server, sshd" || row.Result.Text != "2 places" || row.From == "" {
		t.Errorf("%+v", row)
	}
}

func TestTheNameOfASource(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.openssh.com/txt/release-9.8":                   "OpenSSH",
		"https://www.cve.org/CVERecord?id=CVE-2024-6387":            "CVE record",
		"https://security-tracker.debian.org/tracker/CVE-2024-6387": "Debian tracker",
		"https://www.example.org/advisory":                          "example.org",
		"https://openssh.com.example.net/looks-like-it":             "openssh.com.example.net",
	} {
		if got := siteOf(in); got != want {
			t.Errorf("siteOf(%q) = %q, want %q", in, got, want)
		}
	}
}
