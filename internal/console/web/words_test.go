package web

import (
	"context"
	"fmt"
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

// The smaller promises of the pages, each of which was broken once.

func inOrder(t *testing.T, text string, words ...string) {
	t.Helper()
	at := 0
	for _, w := range words {
		i := strings.Index(text[at:], w)
		if i < 0 {
			t.Errorf("%q does not follow in\n%.600s", w, text)
			return
		}
		at += i + len(w)
	}
}

func TestNewestFirst(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	path := "/findings/" + findingID("CVE-2024-6387", demo.LongName)
	a := v.post(path, url.Values{"work": {"reported_fixed"}}).has(t, 200, "The changes are saved.")
	_, history, _ := strings.Cut(a.text(), "What changed")
	inOrder(t, history, "07:40", "Reported fixed", "05:12", "Checked, no change", "24 Dec, 16:20", "First seen, exposed")
}

func TestWordsOfAnEmptyList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/findings?tag=payments&owner=Web").has(t, 200, "Nothing matches both filters.", "Take off Owner: Web (3)", "Take off Tag: payments")
	v.get("/machines?tag=payments&owner=Web").has(t, 200, "No machine matches both filters.", "Take off Owner: Web (3)", "With one filter less, some machines match.")
}

func TestOneMessageForOneScan(t *testing.T) {
	v := visit(t, demo.Options{Pace: 1 << 40}, "j.hale")
	a := v.post("/machines/"+machineOf("web-03")+"/check", nil).has(t, 200, "This machine is being checked now.")
	if n := strings.Count(a.Body, "Open the scan"); n != 1 {
		t.Errorf("%d buttons lead to the scan", n)
	}
}

// TestButtonsFollowTheCheck: a page that waits for a check asks for its buttons
// too. Else "Check again" is missing until somebody loads the page again.
func TestButtonsFollowTheCheck(t *testing.T) {
	const asks, button = `id="acts" data-poll>`, "Check again</button>"
	for _, page := range []string{"/machines/" + machineOf("web-03"), "/findings/" + findingID("CVE-2024-6387", "web-03")} {
		v := visit(t, demo.Options{Pace: 1 << 40}, "j.hale")
		v.get(page).has(t, 200)
		v.post(page+"/check", nil)
		if a := v.get(page); !strings.Contains(a.Body, asks) || strings.Contains(a.Body, button) {
			t.Errorf("%s: the buttons do not wait for the check", page)
		}
		v = visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
		v.post(page+"/check", nil)
		time.Sleep(20 * time.Millisecond)
		if a := v.send("GET", page, nil, map[string]string{"Provaset-Live": "1"}); !strings.Contains(a.Body, `id="acts">`) || !strings.Contains(a.Body, button) {
			t.Errorf("%s: no button after the check", page)
		}
	}
}

func TestMessageBesideWork(t *testing.T) {
	w := &Working{Running: true, Href: "/scans/x"}
	if f := beside(&Flash{Lead: "The key is trusted.", Href: "/scans/x", Link: "Open the scan"}, w); f == nil || f.Href != "" || f.Lead == "" {
		t.Errorf("a message with the same button: %+v", f)
	}
	if f := beside(&Flash{Begun: true, Href: "/scans/x"}, w); f != nil {
		t.Errorf("a message that says the same: %+v", f)
	}
	for _, f := range []*Flash{beside(&Flash{Href: "/scans/y"}, w), beside(&Flash{Href: "/scans/x"}, nil), beside(&Flash{Href: "/scans/x"}, &Working{Href: "/scans/x"})} {
		if f == nil || f.Href == "" {
			t.Errorf("another message lost its button: %+v", f)
		}
	}
	if beside(nil, w) != nil {
		t.Error("no message became one")
	}
}

func TestNobodyIsAskedForTheOwnerThatIsNotThere(t *testing.T) {
	for n, want := range map[int]string{0: "None of them has an owner now.", 1: "1 of them has an owner now. It is replaced.", 3: "3 of them have an owner now. It is replaced."} {
		if got := ownedNow(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}

func TestRecoveryCodeHasItsOwnWords(t *testing.T) {
	v := visit(t, demo.Options{}, "")
	v.post("/login", url.Values{"name": {"j.hale"}, "pw": {demo.Password}})
	v.post("/login/code", url.Values{"rec": {"wrong"}}).has(t, 400, "This is none of the recovery codes that are left.").hasNot(t, "the clock of your phone")
	v.post("/login/code", url.Values{"otp": {"111111"}}).has(t, 400, "the clock of your phone")
}

// A form never says that a password is still there.
func TestWhatARefusedFormKeeps(t *testing.T) {
	const kept, lost = "Everything you typed is still here.", "Passwords, codes and keys have to be typed again."
	v := visit(t, demo.Options{}, "m.okafor")
	v.post("/account/password", url.Values{"old": {"wrong"}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 400, lost).hasNot(t, kept)
	v.post("/credentials/import", url.Values{"name": {"x"}, "private_key": {"no key"}}).has(t, 400, lost).hasNot(t, kept)
	v.post("/schedules", url.Values{"name": {""}, "do": {"save"}}).has(t, 400, kept).hasNot(t, lost)
	v.post("/settings/notifications", url.Values{"kind": {"smtp"}, "port": {"0"}}).has(t, 400, "Give the destination a name.", "Name the mail server.", "The port is a number", "Give at least one address.", "5 fields need a look")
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
		"containers":              {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, Containers: &model.Containers{Count: 1}}, nil, "1 container not checked"},
		"at least two":            {core.Machine{LastGoodScanAt: read, VersionState: core.VersionPartial, Containers: &model.Containers{Count: 2, Unknown: "x"}}, nil, "Compared in part, at least 2 containers not checked"},
		"containers not known":    {core.Machine{LastGoodScanAt: read, VersionState: core.VersionFull, Containers: &model.Containers{Unknown: "x"}, OldPrograms: []core.OldProgram{{Name: "sshd"}}}, nil, "Containers not known, waits for a restart"},
		"never read":              {core.Machine{VersionState: core.VersionNone}, nil, ""},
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

// A message that nobody has tried does not show the answer to another one.
func TestAMessageBehindAnotherOne(t *testing.T) {
	for want, x := range map[string]core.Delivery{
		"Waits behind another one":    {State: core.DeliveryPending, LastError: "connection refused"},
		"On its way":                  {State: core.DeliveryPending},
		"Waits for the next try":      {State: core.DeliveryPending, Attempts: 1, LastError: "connection refused"},
		"Waits for the daily summary": {State: core.DeliveryPending, Digest: true},
	} {
		if row := newSentRow(x); row.Mark.Text != want || (row.LastError != "") != (x.Attempts > 0) {
			t.Errorf("%q: %+v", want, row)
		}
	}
}

// A history names the scan by its schedule, or by who asked for it.
func TestAScanHasAName(t *testing.T) {
	anna := core.Actor{Kind: core.KindUser, Name: "anna"}
	for want, of := range map[string]*core.ScanOrigin{
		"Scan": nil, "Every night": {Trigger: core.TriggerSchedule, By: anna, Schedule: "Every night"}, "Scan of a schedule": {Trigger: core.TriggerSchedule},
		"Scan by anna": {Trigger: core.TriggerManual, By: anna},
	} {
		if got := scanOfText(of); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	v := visit(t, demo.Options{}, "j.hale")
	m := regexp.MustCompile(`href="(/findings/[a-z2-7]{26})[?"]`).FindStringSubmatch(v.get("/findings?group=none").Body)
	v.get(m[1]).has(t, 200, "Checked, no changeNightly scan")
}

// An exception does not change a verdict, so "none is known to be exposed" is
// wrong where the exposed ones are accepted.
func TestAnswerAboutACVE(t *testing.T) {
	for want, tt := range map[string]struct {
		n                 map[model.Verdict]int
		accepted, covered int
	}{
		"Yes, CVE-1 is on your machines. 300 of 500 are exposed.":                        {map[model.Verdict]int{model.VerdictExposed: 300}, 2, 2},
		"Yes, CVE-1 is on your machines. 1 of 500 is exposed by version.":                {map[model.Verdict]int{core.ExposedByVersion: 1}, 0, 0},
		"Yes, CVE-1 is on your machines. The one that is exposed is under an exception.": {map[model.Verdict]int{model.VerdictVersionUnknown: 1}, 1, 1},
		"Yes, CVE-1 is on your machines. All 2 that are exposed are under an exception.": {nil, 3, 2},
		"CVE-1 was found on your machines, and none of them is known to be exposed.":     {map[model.Verdict]int{model.VerdictAffectedNotExposed: 1}, 1, 0},
	} {
		if _, lead, text := cveWords("CVE-1", tt.n, tt.accepted, tt.covered, core.DataState{Machines: 500}); lead != want || tt.accepted > 0 && !strings.Contains(text, "under an exception") {
			t.Errorf("%q, want %q. Then %q", lead, want, text)
		}
	}
	// The numbers are those of all machines, and not of one page.
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	v.s.opts.Services.Findings = manyFindingsOfOne{v.s.opts.Services.Findings}
	v.get("/search?q=CVE-2024-6387").has(t, 200, "433 of 500 are exposed.")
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

func TestWhatWasRefused(t *testing.T) {
	for route, want := range map[string]string{"POST /host-keys/{id}/approve-changed": "Trust the new host key of a machine", "GET /settings/audit": "The audit log", "POST /exceptions": "A change of the exceptions",
		"PATCH /api/v1/findings": "The API", "POST /settings/users": "A change of the users", "GET /nothing": "A page"} {
		if got := askedFor(route); got != want {
			t.Errorf("%s is called %q, want %q", route, got, want)
		}
	}
	visit(t, demo.Options{}, "m.okafor").get("/settings/audit").has(t, 200, "Trust the new host key of a machine", "Needs the role admin. POST /host-keys/{id}/approve-changed")
}

func TestApprovedKeyWaitsForTheScan(t *testing.T) {
	m := core.Machine{Kind: core.AccessSSH, Enabled: true, HostKey: core.HostKeyApproved, CredentialID: "x", LastGoodScanAt: demo.Now.AddDate(0, 0, -9), LastError: "the host key changed", Access: core.AccessState{ErrorKind: core.ErrorHostKey}}
	if got := accessMark(m).Text; got != "Next scan waits" {
		t.Errorf("an approved key: %q", got)
	}
	m.HostKey = core.HostKeyWaiting
	if got := accessMark(m).Text; got != "Host key waits" {
		t.Errorf("a new key: %q", got)
	}
}

// A report has more formats than files: the others are made from its data.
func TestEveryFormatOfAReport(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	path := reportNamed("Fixes by owner", "2026-12-21", "Web")
	v.get(path).has(t, 200, "Other files can be made from the same data")
	for _, f := range []string{"html", "pdf", "xlsx", "csv", "json"} {
		if a := v.get(path + "/files/" + f); a.Status != 200 {
			t.Errorf("%s: status %d", f, a.Status)
		}
	}
}

// A CVE that a detection answers for under an alias has one answer: that of
// the detection, and never "found nowhere".
func TestAnotherDetectionAnswers(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	a := v.get("/detections/CVE-2022-41742").has(t, 200, "The detection CVE-2022-41741 answers for this CVE.", "Open CVE-2022-41741")
	if strings.Contains(a.text(), "Found on none") {
		t.Error("the page says that no machine has it")
	}
	v.get("/detections?q=CVE-2022-41742").has(t, 200, "See CVE-2022-41741")
	v.get("/search?q=CVE-2022-41742").has(t, 200, "Yes, CVE-2022-41742 is on your machines.", "The detection CVE-2022-41741 answers for this CVE too.")
	v.get("/search?q=mp4").has(t, 200, "See CVE-2022-41741")
	v.get("/detections/CVE-2022-41741").has(t, 200, "Also called CVE-2022-41742", "Your machines")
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
	if got := answerOf(f); !strings.Contains(got, "a real test found the door open") || strings.Contains(got, "nothing on it prevents") {
		t.Errorf("the answer is %q", got)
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

// A page that does not ask again says something that stays true while it is open.
func TestAScanFromAPageThatDoesNotFollowIt(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
	fix := v.get("/fixes/"+fixKey(model.EcosystemDeb, "debian", "12", "openssh")).has(t, 200, "Check all")
	for _, a := range []answer{
		v.post("/findings/check", url.Values{"query": {fix.value(t, "query")}, "from": {fix.value(t, "from")}}),
		v.post("/machines/change", url.Values{"machine": {machineOf("web-03")}, "do": {"again"}}),
	} {
		a.has(t, 200, "has begun.", "This page does not follow it.", "Open the scan").hasNot(t, "being checked now")
	}
}
