package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// TestLog: one list that answers "why did it fail" first. Each problem has the command that
// repairs it, and a filter takes the place of the five groups.
func TestLog(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	base := v.lastLog("print-gw-01")
	a := v.get(base+"log").has(t, 200, "Log of print-gw-01", "Nightly scan", "one thing was not read", "Save as a file", "Save for support",
		"Settings of cups-browsed: permission denied. Could be read until 23 December 2026", "Let the scanner read it", "sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf")
	inOrder(t, a.text(), "Logs in", "Reads", "Compares", "Saves")
	a.hasNot(t, "exposed", "by version", "Kind of scan")
	v.checkPage(a)
	a = v.get(base+"log?lines=all").has(t, 200, "cat /etc/os-release", "CVE-2023-4911", "Does not have it", "Every line")
	v.checkPage(a)
	a = v.get(base+"log?lines=problems").has(t, 200, "What went wrong", "cups-browsed", "setfacl")
	a.hasNot(t, "System and release", "The host key is the approved one")
	v.get(base+"log?part=pkg&lines=all").has(t, 200, "Installed packages", "/var/lib/dpkg/status").hasNot(t, "cups-browsed.conf")
	v.get(base+"log?q=no-line-has-this").has(t, 200, "Nothing matches")
	v.get(base+"log?lines=some").has(t, 400)
	v.get(base+"log?colour=red").has(t, 400)

	// The machine was not read: the reason and the way out stand above everything.
	refused := v.get(v.lastLog("print-gw-02")+"log").has(t, 200, "Login refused", "Put the public key back", "Fix the login")
	inOrder(t, refused.text(), "Login refused", "Fix the login", "Logs in")
	refused.href(t, "/settings/logins/refused/"+machineOf("print-gw-02"))
	v.checkPage(refused)
	v.get(v.lastLog("legacy-billing-02")+"log").has(t, 200, "Its host key has changed", "Compare the host key")
	v.get(v.lastLog("edge-lb-03")+"log").has(t, 200, "No answer", "Look whether the machine runs")

	// Who only reads sees what went wrong, and neither a command nor a path.
	v.as("l.costa")
	a = v.get(base+"log").has(t, 200, "Settings of cups-browsed")
	a.hasNot(t, "setfacl", "/etc/cups", "Save for support", "Save as a file")
	v.get(v.lastLog("print-gw-02")+"log").has(t, 200, "Login refused")
	v.get(base+"bundle").has(t, 403)
	v.get("/scans/"+strings.Repeat("a", 26)+"/machines/0/log").has(t, 404)
	v.get(strings.Replace(base, "/machines/", "/machines/9", 1)+"log").has(t, 404)
}

// TestLogShowsNoPathToAReviewer: the service decides what a role sees, and the field for the
// search tells no more than the lines do.
func TestLogShowsNoPathToAReviewer(t *testing.T) {
	v := visit(t, demo.Options{}, "r.lindqvist")
	base := v.lastLog("print-gw-01")
	for _, q := range []string{"/etc/cups", "/etc/ssh", "setfacl", "cat /etc/os-release", "/var/lib/dpkg/status"} {
		a := v.get(base+"log?"+url.Values{"lines": {"all"}, "q": {q}}.Encode()).has(t, 200, "Nothing matches")
		if n := strings.Count(a.text(), q); n > 0 { // it stands in the field alone
			t.Errorf("%q stands on the page %d times", q, n)
		}
	}
	v.get(base+"log?lines=all").hasNot(t, "/etc/", "/var/")
}

// TestLogOfARunningScan: the log is there from the first line on, and the page follows it.
func TestLogOfARunningScan(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	a := v.running(url.Values{"m": {"some"}, "machine": {machineOf("web-01")}})
	b := v.get(a.Path+"/machines/0/log").has(t, 200, "Log of web-01", "runs now")
	if !strings.Contains(b.Body, "data-follow") {
		t.Error("the page does not follow the scan")
	}
	b.hasNot(t, "Save as a file")
	v.checkPage(b)
}

type noLogs struct{ core.Logs }

func (noLogs) Of(context.Context, core.Principal, string, int, core.LogQuery) (core.MachineLog, error) {
	return core.MachineLog{}, core.NotFoundf("This log does not exist, or no longer.")
}

// TestScanWithoutALog: links to a log stand on many pages, and each of them leads to a page,
// also when the log is gone.
func TestScanWithoutALog(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Logs = noLogs{v.s.opts.Services.Logs}
	for _, who := range []string{"j.hale", "l.costa"} {
		v.as(who)
		v.checkPage(v.get(v.scanOf("nightly 25")+"/machines/3/log").has(t, 200, "There is no log any more", "Open the scan"))
		v.get(v.scanOf("stopped 24")+"/machines/30/log").has(t, 200, "The scan did not come to this machine")
	}
	v.get(v.scanOf("nightly 25")+"/machines/4000/log").has(t, 404)
}

// TestLogOfASearch: a search of a network and an update of the content have a log without a
// machine, below the settings.
func TestLogOfASearch(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	for kind, head := range map[string]string{"content": "Update of the detection content", "discovery": "Search in "} {
		var list core.LogPage
		v.json("GET", "/api/v1/logs?days=400&kind="+kind, "", &list)
		if len(list.Items) == 0 {
			t.Fatalf("no log of %s", kind)
		}
		v.checkPage(v.get("/settings/logs/"+list.Items[0].ID).has(t, 200, head))
	}
	last := v.lastLog("web-01")
	var list core.LogPage
	v.json("GET", "/api/v1/logs?last=true&machine="+machineOf("web-01"), "", &list)
	if a := v.send("GET", "/settings/logs/"+list.Items[0].ID, nil, nil); a.Header.Get("Location") != last+"log" {
		t.Errorf("the log of a machine is at %q, want %q", a.Header.Get("Location"), last+"log")
	}
}

// TestSaveForSupport: everybody sees what is in the file before it is saved, and what never is.
func TestSaveForSupport(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	base := v.lastLog("print-gw-01")
	a := v.get(base+"bundle?cve=CVE-2024-47176").has(t, 200, "Save for support", "Names and addresses are replaced.", "In the file", "log.jsonl", "why.json", "Not in the file", "Private keys, passphrases, tokens and cookies", "Save the file")
	v.checkPage(a)
	_, files, _ := strings.Cut(a.Body, "In the file")
	for _, name := range []string{"192.168.8.20", "print-gw-01"} {
		if strings.Contains(files, name) {
			t.Errorf("the text of the file has %s", name)
		}
	}
	if got := formOn(a, base+"bundle/file"); got.Get("cve") != "CVE-2024-47176" {
		t.Errorf("what is saved is not what is shown: %v", got)
	}
	v.get(base+"bundle").hasNot(t, "facts.json ", "Real names")
	v.get(base+"bundle?facts=true").has(t, 200, "facts.json")
	v.get(base+"bundle?cve=nonsense").has(t, 422, "The file was not made.").hasNot(t, "Not in the file")
	v.get(base+"bundle?real_names=true").has(t, 403)
	file := v.send("POST", base+"bundle/file", strings.NewReader("cve=CVE-2024-47176"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if file.Status != 200 || file.Header.Get("Content-Type") != "application/zip" || !strings.HasPrefix(file.Body, "PK") {
		t.Errorf("the file: %d %s", file.Status, file.Header.Get("Content-Type"))
	}
	v.as("m.okafor")
	v.get(base+"bundle?real_names=true").has(t, 200, "Names and addresses are in it as they are.", "Real names and addresses")
}
