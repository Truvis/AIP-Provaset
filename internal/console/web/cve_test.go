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
	v.get("/cve/CVE-2024-6387").has(t, 200, "OpenSSH sshd signal handler race condition", "8machines have it7 exposed, 1 not exposed. 2 late", "9not known6 could not be read", "24do not have itEach with its reason",
		"Have it, exposed", "Not known: never read", "Repaired", "Not affected", "Make a threat brief", "CSV",
		"Exploit code is public. No report of attacks was found in 3 sources", "It works over the network, and no account is needed.", "Trend Micro", "we did not notice any trend change", "a proof of concept is public", "T1190", "Whether a machine keeps such logs is not read", "This says what attackers do elsewhere. It does not say that you were attacked.",
		"Fixed in", "Debian 12", "First seen here on monitor-01", "By A. Moreau").hasNot(t, "not exploited")
	v.get("/cve/CVE-2023-4911").has(t, 200, "Used in attacks. Aqua Security saw it and reported it on 3 November 2023.", "saw it first hand", "Known exploited. Ransomware use: not known to CISA. Date for US agencies: 12 Dec 2023.", "The assessment of CISA says the same as one above and is not counted.", "Loader review, payments cluster", "TLP:AMBER", "more reports of this console").hasNot(t, "Kinsing")

	// The list of the machines, each with its reason.
	v.get("/cve/CVE-2024-6387?mark=not_known").has(t, 200, "All answers in groups", "The last scan did not get in.", "The machine was never read", "Each step", "1 to 9")
	v.get("/cve/CVE-2024-6387?answer=repaired&owner=Data").has(t, 200, "Repaired")
	v.get("/cve/CVE-2024-6387?all=1&q=no-such-machine").has(t, 200, "No machine has this answer.")
	v.get("/cve/CVE-2024-6387?mark=perhaps").has(t, 400)
	for from, to := range map[string]string{"answer=never": "answer=not_read&read=false", "answer=not_read": "answer=not_read&read=true", "answer=exposed": "state=exposed", "answer=has_not": "mark=has_not", "answer=repaired": "answer=repaired"} {
		if a := v.get("/cve/CVE-2024-6387?filter=form&all=1&q=&owner=&"+from).has(t, 303); a.Header.Get("Location") != "/cve/CVE-2024-6387?"+sorted("all=1&"+to) {
			t.Errorf("%s leads to %s", from, a.Header.Get("Location"))
		}
	}
	if a := v.get("/cve/CVE-2024-6387/export?format=csv&mark=has"); a.Status != 200 || strings.Count(a.Body, "\n") != 9 {
		t.Errorf("the file: %d\n%.600s", a.Status, a.Body)
	}

	// Nothing knows the flaw: every machine is "not known", and none is clear.
	v.get("/cve/CVE-2026-990012").has(t, 200, "The detection content does not name this flaw", "41not known", "0do not have itNobody can say it of a machine", "Provaset has no data about CVE-2026-990012. That says nothing about your machines.", "For 41 machines nobody can say.", "Not known. Nothing in the content names this flaw, so no list was asked for it.").hasNot(t, "Repaired")
	v.get("/cve/nonsense").has(t, 404)
	v.get("/cve/"+strings.Repeat("x", 201)).has(t, 404)

	// The box "Are we affected by it?".
	for from, to := range map[string]string{"/cve?q=cve-2024-6387": "/cve/CVE-2024-6387", "/cve/cve-2024-6387": "/cve/CVE-2024-6387", "/cve?q=open+ssh": "/search?q=open+ssh"} {
		if a := v.get(from).has(t, 303); a.Header.Get("Location") != to {
			t.Errorf("%s goes to %s, want %s", from, a.Header.Get("Location"), to)
		}
	}

	v.post("/watches", url.Values{"on": {"cve"}, "id": {"CVE-2024-6387"}, "watch": {"yes"}, "next": {"/cve/CVE-2024-6387"}}).has(t, 200, "You watch it.", "Stop watching")
	v.post("/findings/check", url.Values{"query": {"detection=CVE-2024-6387&state=open"}, "from": {"/cve/CVE-2024-6387"}}).has(t, 200, "has begun.", "This page does not follow it.", "machines have it")
	v.as("l.costa")
	v.get("/cve/CVE-2024-6387").has(t, 200, "machines have it").hasNot(t, "Check these", "Add a link")

	// No finding, and two of three machines were not read.
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/cve/CVE-2024-47176").has(t, 200, "0machines have itNone of those that were read", "2not known", "1does not have it", "Nothing was found on the machines that were read. For 2 machines nobody can say.")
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
			if page.Have+page.Unknown+page.Clear != page.Machines || sum != page.Machines {
				t.Errorf("%v %s: %d have it, %d not known, %d do not have it, %d in groups, of %d", size, id, page.Have, page.Unknown, page.Clear, sum, page.Machines)
			}
			if id == "CVE-2022-41742" && size == demo.Large && page.Have == 0 {
				t.Error("the machines that a detection answers for are missing")
			}
		}
	}
}

// sorted is a query in the order in which an address has it.
func sorted(query string) string {
	q, _ := url.ParseQuery(query)
	return q.Encode()
}
