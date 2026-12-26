package web

import (
	"net/url"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

func attackPages() []string {
	return []string{"/settings/attacks", "/attacks/changes", "/attacks/changes?cve=CVE-2025-26465", "/cve/CVE-2023-4911", "/cve/CVE-2024-6387?mark=not_known", "/cve/CVE-2025-48384", "/cve/CVE-2026-990012", "/findings?attacks=exploit_public", "/findings?attacks=none_stated&ransomware=false&own_report=true", "/detections?attacks=exploited"}
}

func TestAttackPages(t *testing.T) { openEverywhere(t, map[string][]string{"l.costa": attackPages()}) }

// The lists with their age, what they say about the open findings, and the switch.
func TestAttackData(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	a := v.get("/settings/attacks").has(t, 200, "CISA, known exploited", "Used in attacks", "1,867 flaws", "TRUV.IS", "Reports with proof of active use", "Data of 23 December 2026, read on 24 December 2026", "Four answers and no fifth.", "It does not say that nobody uses the flaw.", "Exploit code for CVE-2025-26465 is public. 21 machines have it",
		"Links to reports of TRUV.IS are shown, and they count as a source. An admin decides that.", "GreyNoise", "Its terms allow internal use only", "The MITRE Corporation (MITRE) hereby grants you")
	if strings.Contains(a.Body, `action="/settings/attacks"`) {
		t.Error("a viewer has the switch")
	}
	v.post("/settings/attacks", url.Values{"threat_reports": {"on"}}).has(t, 403)
	v.as("m.okafor")
	v.post("/settings/attacks", url.Values{}).has(t, 200, "Links to reports of TRUV.IS are switched off.").hasNot(t, "351 reports")
	v.post("/settings/attacks", url.Values{"threat_reports": {"on"}}).has(t, 200, "Links to reports of TRUV.IS are shown and count.")
	v.get("/attacks/changes").has(t, 200, "What became known about attacks", "Exploit code for CVE-2025-26465 is public.")
	v.get("/attacks/changes?cve=cve-2024-6387").has(t, 200, "on CVE-2024-6387", "Nothing has changed since this console compares the lists for this flaw.")
	v.get("/attacks/changes?cve=openssh").has(t, 400)
}

// A record in every answer: the words are those of the service, a proposal says that
// nobody has read it, and no page calls a flaw safe.
func TestFlawAttacks(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	for _, id := range []string{"CVE-2023-4911", "CVE-2024-6387", "CVE-2025-48384", "CVE-2024-47176", "CVE-2026-990012"} {
		record, err := v.s.opts.Services.Attacks.Record(t.Context(), v.who, id)
		if err != nil {
			t.Fatal(err)
		}
		x := newFlawAttacks(record)
		if x.Lead+" "+x.Text != strings.TrimSpace(record.Sentence+" "+record.Need) && x.Lead != record.Sentence {
			t.Errorf("%s: the page says %q, the service %q", id, x.Lead+" "+x.Text, record.Sentence)
		}
		if len(x.Says) != len(record.Statements)+len(record.Looked)+len(record.Code) {
			t.Errorf("%s: %d sources on the page", id, len(x.Says))
		}
		a := v.get("/cve/"+id).has(t, 200, "This says what attackers do elsewhere. It does not say that you were attacked.", "Whether a machine keeps such logs is not read")
		a.hasNot(t, "not exploited", "is safe", "no threat")
	}
	for _, a := range []core.Attack{"", "perhaps"} {
		if attackWord(a) != "unknown" {
			t.Errorf("%q is shown as %q", a, attackWord(a))
		}
	}
}

// The log of the console itself, and the level of the logs of scans.
func TestConsoleLog(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	v.get("/settings/log").has(t, 200, "The last 2,000 lines of what the console itself has to say.", "A message could not be delivered", "destination: Operations", "New content is in use", "print-gw-01", "Today, 18:00 UTC", "30 days")
	v.get("/settings/log?show=problems").has(t, 200, "The content could not be updated").hasNot(t, "New content is in use")
	v.get("/settings/log?q=operations").has(t, 200, "A message could not be delivered").hasNot(t, "New content is in use")
	v.get("/settings/log?q=nothing-like-it").has(t, 200, "No line fits.")
	v.post("/settings/log", url.Values{"level": {"steps"}}).has(t, 200, "The logs of scans have the level “steps” from now on.")
	v.post("/settings/log", url.Values{"level": {"everything"}}).has(t, 400)
	v.as("j.hale")
	v.get("/settings/log").has(t, 403)
}

// Small things that lead to a service of their own.
func TestAskOwnersAndTellMe(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/access").has(t, 200, "Send each owner the list")
	v.post("/access/ask", nil).has(t, 200, "owners have the list now")
	v.post("/access/ask", nil).has(t, 200, "Nobody was asked. Everybody was asked in the last 24 hours already.")
	v.post("/filters", url.Values{"page": {"findings"}, "query": {"owner=Web"}, "name": {"Web, all"}, "who": {"me"}, "tell": {"yes"}}).has(t, 200, "The view Web, all is saved.", "You are told when its number changes.")
	v.get("/findings/save-filter").has(t, 200, "Stop telling me when the number of Web, all changes")
	v.get("/scans/new").has(t, 200, "Write everything down")
	v.post("/scans", url.Values{"what": {"all"}, "log": {"everything"}}).has(t, 200)
	v.get("/machines/"+machineOf("print-gw-01")+"/edit").has(t, 200, "Its scans write everything down until today, 18:00 UTC.")
	v.as("l.costa")
	v.get("/access").has(t, 200).hasNot(t, "Send each owner the list")
	v.post("/access/ask", nil).has(t, 403)
	v.as("m.okafor")
	v.get("/settings/about").has(t, 200, "Disk", "free of", "Backup")
}
