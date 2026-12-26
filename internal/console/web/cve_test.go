package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"provaset/internal/console/demo"
)

func TestCVEPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/cve/CVE-2024-6387").has(t, 200, "OpenSSH sshd signal handler race condition", "10machines have it7 exposed", "could not be read", "Read, and nothing was found", "Have it, exposed", "Not known: never read", "This page cannot tell these apart yet, so it does not call them clear.", "Fixed in", "By A. Moreau", "Attacks: not known", "It does not say that you were attacked.", "Check these 10 again", "Watch")
	a.hasNot(t, "do not have it", "Repaired", "Make a threat brief", "Export")

	// Nothing knows the flaw: every machine is "not known", and none is clear.
	v.get("/cve/CVE-2026-990012").has(t, 200, "The detection content does not name this flaw", "41not known", "35 were not compared", "Provaset has no detection for CVE-2026-990012. That says nothing about your machines.", "Not known: nobody looked for it", "The record at cve.org").hasNot(t, "without a finding", "Look for newer content")
	v.get("/cve/nonsense").has(t, 404)
	v.get("/cve/"+strings.Repeat("x", 201)).has(t, 404)

	// The box "Are we affected by it?".
	for from, to := range map[string]string{"/cve?q=cve-2024-6387": "/cve/CVE-2024-6387", "/cve/cve-2024-6387": "/cve/CVE-2024-6387", "/cve?q=open+ssh": "/search?q=open+ssh"} {
		if a := v.get(from).has(t, 303); a.Header.Get("Location") != to {
			t.Errorf("%s goes to %s, want %s", from, a.Header.Get("Location"), to)
		}
	}

	v.post("/watches", url.Values{"on": {"cve"}, "id": {"CVE-2024-6387"}, "watch": {"yes"}, "next": {"/cve/CVE-2024-6387"}}).has(t, 200, "You watch it.", "Stop watching")
	v.post("/findings/check", url.Values{"query": {"detection=CVE-2024-6387&state=open"}, "from": {"/cve/CVE-2024-6387"}}).has(t, 200, "being checked now", "machines have it")
	v.as("l.costa")
	v.get("/cve/CVE-2024-6387").has(t, 200, "machines have it").hasNot(t, "Check these", "Add a link")

	// No finding, and two of three machines were not read.
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/cve/CVE-2024-47176").has(t, 200, "0machines have itNothing was found", "2not known", "1without a finding", "Nothing was found on the machines that were read. For 2 machines nobody can say.")
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/cve/CVE-2024-6387").has(t, 200, "No machine is switched on for checks.")
}

// Every machine counts once, whatever the size, also for a flaw that a
// detection has under another number.
func TestCVENumbers(t *testing.T) {
	for _, size := range []demo.Size{demo.Small, demo.Usual, demo.Large} {
		v := visit(t, demo.Options{Size: size}, "j.hale")
		for _, id := range []string{"CVE-2024-6387", "CVE-2022-41742", "CVE-2022-41741", "CVE-2021-3156", "CVE-2026-990012"} {
			r := &Request{Request: httptest.NewRequest("GET", "/cve/"+id, nil), Now: demo.Now, Principal: v.who}
			page, err := v.s.cveData(r.Context(), r, id)
			if err != nil {
				t.Fatal(err)
			}
			sum := 0
			for _, g := range page.Groups {
				sum += g.N
			}
			if page.Have+page.Unknown+page.Rest != page.Machines || sum != page.Machines {
				t.Errorf("%v %s: %d have it, %d not known, %d without a finding, %d in groups, of %d", size, id, page.Have, page.Unknown, page.Rest, sum, page.Machines)
			}
			if id == "CVE-2022-41742" && size == demo.Large && page.Have == 0 {
				t.Error("the machines that a detection answers for are missing")
			}
		}
	}
}
