package web

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// lastLog is the address of the last log of a machine, without its last word.
func (v *visitor) lastLog(name string) string {
	v.t.Helper()
	var list core.LogPage
	v.json("GET", "/api/v1/logs?last=true&machine="+machineOf(name), "", &list)
	if len(list.Items) == 0 {
		v.t.Fatalf("%s has no log", name)
	}
	return "/scans/" + list.Items[0].ScanID + "/machines/" + itoa(list.Items[0].Position) + "/"
}

func logPages() []string {
	print := "/machines/" + machineOf("print-gw-01")
	return []string{
		"/logs", "/logs?group=detection", "/logs?group=cause", "/logs?group=machine", "/logs?group=scan&days=30", "/logs?group=none", "/logs?group=none&days=30&problems=true", "/logs?days=400", "/logs?kind=content&kind=discovery", "/logs?result=part&owner=Web", "/logs?owner=",
		"/logs?q=sshd&group=none", "/logs?slower=5", "/logs?on=2026-12-24&group=none", "/logs?machine=" + machineOf("print-gw-01") + "&days=30&group=none", "/logs?detection=CVE-2024-6387", "/logs?cause=login&tag=office", "/logs?level=everything", "/logs?q=nothing-has-this-name",
		print + "/why", print + "/why?cve=CVE-2024-47176", print + "/why?cve=CVE-2023-4911", print + "/why?cve=CVE-2021-23017", print + "/why?cve=CVE-2026-990012", print + "/why?cve=cve-2024-6387",
	}
}

// TestLogPages opens the lists and the answers in every estate, with hostile text
// in two of them.
func TestLogPages(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Large}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}} {
		t.Run(string(opts.Size), func(t *testing.T) {
			v := visit(t, opts, "j.hale")
			names := []string{"j.hale", "l.costa", "r.lindqvist", "m.okafor"}
			if opts != (demo.Options{Size: demo.Usual}) {
				names = names[:2]
			}
			for _, name := range names {
				v.as(name)
				for _, path := range logPages() {
					a := v.get(path)
					gone := strings.HasPrefix(path, "/machines/") && (opts.Size == demo.Empty || opts.Size == demo.Small) || strings.Contains(path, "machine=") && a.Status == 404
					if a.Status != 200 && !(gone && a.Status == 404) {
						t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
						continue
					}
					v.checkPage(a)
					if raw := rawHostile(a.Body); raw != "" {
						t.Errorf("%s has the raw text %q", path, raw)
					}
				}
				var list core.LogPage
				v.json("GET", "/api/v1/logs?days=30&limit=30", "", &list)
				if opts.Size != demo.Usual {
					list.Items = list.Items[:min(12, len(list.Items))]
				}
				for _, x := range list.Items {
					base := strings.TrimSuffix(runHref(x), "log")
					paths := []string{runHref(x), runHref(x) + "?lines=all"}
					if x.ScanID != "" && name != "l.costa" && name != "r.lindqvist" {
						paths = append(paths, base+"bundle?cve=CVE-2024-6387&facts=true")
						if x.Facts {
							paths = append(paths, base+"facts")
						}
					}
					for _, path := range paths {
						a := v.get(path)
						if a.Status != 200 {
							t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
							continue
						}
						v.checkPage(a)
						if raw := rawHostile(a.Body); raw != "" {
							t.Errorf("%s has the raw text %q", path, raw)
						}
					}
				}
			}
		})
	}
}

func TestLogOfAMachine(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	base := v.lastLog("print-gw-01")
	a := v.get(base+"log").has(t, 200, "One part could not be read", "Runs of this machine", "Problems and steps", "All lines",
		"Settings of cups-browsed. Permission denied. Could be read until 23 December 2026", "Asked for by CVE-2024-47176. What depends on it is not known.", "sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf",
		"not known", "cups-browsed 1.28.17-3 < 1.28.17-3+deb12u1; 2 conditions could not be decided", "Its answer is not known, and that never counts as good. What is missing",
		"The same line elsewhere", "Keys, passwords, the output of commands and the content of files are never written here, at any level.", "Download", "Support bundle", "2 commands")
	inOrder(t, a.text(), "Connect", "Log in", "Read", "Decide", "Store")
	// What stands behind a line is one step away, and then on the page.
	a = v.get(base+"log?lines=all").has(t, 200, "cat /etc/os-release", "267 bytes", "CVE-2023-4911 libc6", "repaired", "libc6 2.36-9+deb12u10 >= 2.36-9+deb12u3")
	if !strings.Contains(a.Body, `<details id="l6-d">`) {
		t.Error("the commands of a part are not folded")
	}
	v.get(base+"log?part=pkg&lines=all").has(t, 200, "Installed packages", "/var/lib/dpkg/status").hasNot(t, "cups-browsed.conf")
	v.get(base+"log?q=no-line-has-this").has(t, 200, "No line of this log fits")
	v.get(base+"log?lines=some").has(t, 400, "The lines are problems or all")

	// A viewer reads what went wrong, and neither a command nor a path.
	v.as("l.costa")
	a = v.get(base+"log").has(t, 200, "Settings of cups-browsed", "The same line elsewhere")
	a.hasNot(t, "setfacl", "/etc/cups", "Support bundle", "Download", "Everything next time", "What was read")
	v.get(base+"bundle").has(t, 403)
	v.get(base+"facts").has(t, 403)

	// A machine that was not reached. The findings stay.
	v.as("j.hale")
	v.get(v.lastLog("print-gw-02")+"log").has(t, 200, "The key did not open the machine", "Not reached", "The login was refused", "The commands that put the key back")
	v.get(v.lastLog("legacy-billing-02")+"log").has(t, 200, "The host key was refused, and nothing was sent", "Compare the two keys")
	v.get("/scans/"+strings.Repeat("a", 26)+"/machines/0/log").has(t, 404)
	v.get(strings.Replace(base, "/machines/", "/machines/9", 1)+"log").has(t, 404)
}

func TestEverythingNextTime(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	base, id := v.lastLog("web-01"), machineOf("web-01")
	v.get(base+"log").has(t, 200, "Everything next time")
	v.post("/machines/"+id+"/log-level", url.Values{"hours": {"24"}, "back": {base + "log"}}).has(t, 200, "Every scan of web-01 writes everything down until", "The scans of this machine write everything down until", "Usual level again")
	v.post("/machines/"+id+"/log-level", url.Values{"hours": {"0"}, "back": {base + "log"}}).has(t, 200, "The next logs of web-01 have the usual level again.", "Everything next time")
	// Another address than one of this console is no way back.
	if a := v.send("POST", "/machines/"+id+"/log-level", strings.NewReader("hours=0&back=//evil.example/scans/"), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"}); a.Header.Get("Location") != "/machines/"+id {
		t.Errorf("the way back is %q", a.Header.Get("Location"))
	}
	v.as("l.costa")
	v.post("/machines/"+id+"/log-level", url.Values{"hours": {"24"}}).has(t, 403)
}

func TestLogLists(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/logs").has(t, 200, "in the last 24 hours", "with a problem", "Kind of scan", "Scans over SSH", "Content updates", "Searches of networks")
	// A group says which scans its runs come from, by their names.
	a.has(t, 200, "Nightly scan, Web and edge, weekdays and")
	v.checkPage(v.get("/logs?group=scan&days=7").has(t, 200, "Logs by scan", "Nightly scan", "24 December, 13:50 UTC", "The scan"))
	last := v.lastLog("web-01")
	scan := strings.Split(last, "/")[2]
	one := v.get("/logs?group=none&scan="+scan).has(t, 200, "Scan: Nightly scan, ", "of one scan", "web-01")
	one.hasNot(t, "24 Dec")
	v.get("/logs?scan=nonsense").has(t, 400)
	v.get("/scans/"+scan).has(t, 200, "Logs")
	file := v.get("/logs/export?format=csv&scan="+scan).has(t, 200, "started_at", "web-01")
	table, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(file.Body, "\ufeff"))).ReadAll()
	var list core.List[core.RunLog]
	v.json("GET", "/api/v1/logs?limit=200&scan="+scan, "", &list)
	if err != nil || len(table) < 2 || len(list.Items) != len(table)-1 {
		t.Errorf("%v: %d rows in the file, %d in the API", err, len(table)-1, len(list.Items))
	}
	for _, x := range list.Items {
		if x.ScanID != scan {
			t.Errorf("a run of the scan %s", x.ScanID)
		}
	}
	if j := v.get("/logs/export?format=json&days=7&kind=ssh").has(t, 200); !json.Valid([]byte(j.Body)) || !strings.Contains(j.Body, `"what_happened"`) {
		t.Errorf("the JSON file: %.200s", j.Body)
	}
	v.get("/logs/export?format=csv&colour=red").has(t, 400)
	v.get("/logs?group=detection").has(t, 200, "Logs by detection", "detections have a line that somebody should look at", "CVE-2025-26465", "All runs of this detection")
	v.get("/logs?group=cause").has(t, 200, "Logs by cause", "Read less well than before", "Repair the access")
	v.get("/logs?group=none&kind=ssh&result=failed").has(t, 200, "Kind: Scans over SSH", "Result: Not checked", "runs")
	// The form drops what is empty, and "no owner" is a value of its own.
	if a := v.get("/logs?filter=form&q=&days=1&owner=-&slower="); a.Status != 303 || a.Header.Get("Location") != "/logs?owner=" {
		t.Errorf("the form leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/logs?owner=").has(t, 200, "Owner: nobody", "legacy-billing-02")
	v.get("/logs?q=nothing-has-this-name").has(t, 200, "No run fits", "Something older may be there")
	v.get("/logs?group=colour").has(t, 400)
	v.as("l.costa")
	v.get("/logs").has(t, 200, "Scans over SSH").hasNot(t, "Searches of networks", "Machine, path, command")
	// A file has no more than the page of the same person.
	v.get("/logs/export?format=csv&days=30").hasNot(t, "discovery", "192.168.")
}

func TestWhyNot(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	why := "/machines/" + machineOf("print-gw-01") + "/why"
	a := v.get(why).has(t, 200, "Why does print-gw-01 not have a CVE?", "Three say that a machine does not have a flaw, and five say that nobody knows.")
	if n := strings.Count(a.Body, `class="say3 open"`); n != 5 {
		t.Errorf("%d of the ten answers say that nobody knows, want 5", n)
	}
	if n := strings.Count(a.Body, `class="say3 not"`); n != 3 {
		t.Errorf("%d of the ten answers say that a machine does not have it, want 3", n)
	}
	v.get(why+"?cve=CVE-2023-4911").has(t, 200, "Why does print-gw-01 not have CVE-2023-4911?", "Does not have it: repaired", "Installed is libc6 2.36-9+deb12u10, and the flaw is fixed since 2.36-9+deb12u3.", "Debian security tracker", "Its log", "What was compared")
	v.get(why+"?cve=CVE-2021-23017").has(t, 200, "Does not have it: not installed", "Not on this machine")
	// What nobody knows is never green.
	a = v.get(why+"?cve=CVE-2026-990012").has(t, 200, "Not known: Provaset has no data about it", "That says nothing about this machine.", "Watch it, and you are told when a machine here has it.")
	if !strings.Contains(a.Body, `class="verdict u"`) {
		t.Error("an answer that nobody knows has another colour")
	}
	v.get(why+"?cve=CVE-2024-47176").has(t, 200, "Does print-gw-01 have CVE-2024-47176?", "Has it", "Whether a setting prevents it is not known", "Not read", "Settings of cups-browsed")
	v.get("/machines/"+machineOf("print-gw-02")+"/why?cve=CVE-2024-6387").has(t, 200, "Repair the access")
	v.get(why+"?cve=anything+else").has(t, 400, "Why does print-gw-01 not have a CVE?")
	v.as("l.costa")
	v.get(why+"?cve=CVE-2024-47176").has(t, 200, "Has it").hasNot(t, "Support bundle", "Check again", "/etc/cups")
}

func TestBundlePage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	base := v.lastLog("print-gw-01")
	a := v.get(base+"bundle?cve=CVE-2024-47176").has(t, 200, "You make it, look at it and send it yourself.", "It never holds", "log.jsonl", "why.json", "Make and download", "names were replaced", "Only an admin can leave them as they are.")
	a.hasNot(t, "facts.json, ")
	// The text that would leave has the names replaced. The table beside it has them.
	if files, _, _ := strings.Cut(a.Body, "This table does not go in"); strings.Contains(files[strings.Index(files, "Look at it first"):], "192.168.8.20") {
		t.Error("the text of the bundle has an address")
	}
	v.get(base+"bundle?facts=true").has(t, 200, "facts.json")
	v.get(base+"bundle?cve=nonsense").has(t, 400, "The bundle was not made.").hasNot(t, "Make and download")
	v.get(base+"bundle?real_names=true").has(t, 403)
	file := v.send("POST", base+"bundle/file", strings.NewReader("cve=CVE-2024-47176&facts=&real_names="), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if file.Status != 200 || file.Header.Get("Content-Type") != "application/zip" || !strings.HasPrefix(file.Body, "PK") {
		t.Errorf("the file: %d %s", file.Status, file.Header.Get("Content-Type"))
	}
	v.as("m.okafor")
	v.get(base+"bundle").has(t, 200, "As they are")
	v.get(base+"facts").has(t, 200, "What was read on print-gw-01", "SHA-256", "As a file", "Parts")
	v.as("j.hale")
	v.get(base+"facts").has(t, 200, "What was read on print-gw-01").hasNot(t, "As a file")
}

type noLogs struct{ core.Logs }

func (noLogs) Of(context.Context, core.Principal, string, int, core.LogQuery) (core.MachineLog, error) {
	return core.MachineLog{}, core.NotFoundf("This log does not exist, or no longer.")
}

// TestScanWithoutALog: a scan of an older version has no log. Links to it stand on
// many pages, and each of them leads to a page that says so.
func TestScanWithoutALog(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Logs = noLogs{v.s.opts.Services.Logs}
	at := "/scans/" + demo.ID("scan", "nightly 25") + "/machines/"
	for _, who := range []string{"j.hale", "l.costa"} {
		v.as(who)
		a := v.get(at+"3/log").has(t, 200, "This scan has left no log here", "What it has found is still there.", "Show the scan")
		v.checkPage(a)
	}
	v.get(at+"4000/log").has(t, 404)
	v.get("/scans/"+strings.Repeat("a", 26)+"/machines/0/log").has(t, 404)
}
