package web

import (
	"net/url"
	"strings"
	"testing"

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

// The page says why a version cannot be judged, in the words of the scanner.
func TestWhyAVersionIsUnknown(t *testing.T) {
	f := core.FindingDetail{Finding: core.Finding{Verdict: model.VerdictVersionUnknown}, Result: &model.Finding{Verdict: model.VerdictVersionUnknown,
		Notes: []string{"openssl 3.5.0-1 was built for Debian 13 and not for Debian 12, so nobody can say whether it has the fix"}}}
	if c := newChain(chainInput{detail: f}); c[0].Says != f.Result.Notes[0]+"." {
		t.Errorf("%+v", c[0])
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
