package console

import (
	"fmt"
	"net/url"
	"strings"
)

// logsOnPages does with the pages about logs, answers and attacks what logsAndWhy and
// attacksAndOneFlaw have done with the API.
func (w *tour) logsOnPages() {
	c := w.c
	debian := w.mounts["debian12"]
	last := c.want("/api/v1/logs?last=true&machine=" + debian)
	run := fmt.Sprintf("/scans/%s/machines/%v/", text(last, "items.0.scan_id"), at(last, "items.0.position"))

	c.page("/logs", "in the last 24 hours", "Offline, mounted disks")
	c.page("/logs?group=detection&days=30", "Logs by detection")
	c.page("/logs?group=cause", "Logs by cause", "The login was refused")
	c.page("/logs?group=none&machine="+debian+"&days=30", "Machine: ")
	c.page("/logs?group=scan&days=30", "Logs by scan", "Machines with the tag web")
	c.page("/logs?group=none&scan="+text(last, "items.0.scan_id"), "Scan: ", "of one scan")
	for _, format := range []string{"csv", "json"} {
		if a := c.send("GET", "/logs/export?days=30&format="+format, "", nil); a.status != 200 || !strings.Contains(string(a.body), text(last, "items.0.id")) || !strings.Contains(a.header.Get("Content-Disposition"), "."+format) {
			c.t.Errorf("the runs as %s: %d", format, a.status)
		}
	}
	update := text(c.want("/api/v1/logs?kind=content"), "items.0.id")
	c.page("/logs/"+update, "Look for new content")

	c.page(run+"log", "Runs of this machine", "Problems and steps", "Installed packages", "Nothing opened, nothing closed").has("Support bundle")
	c.page(run+"log?lines=all", "/var/lib/dpkg/status")
	c.page(run+"facts", "What was read on", "Parts")
	c.page(run+"bundle?cve=CVE-2024-6387", "Look at it first", "why.json", "Make and download")
	watch := "/machines/" + debian + "/log-level" // logsAndWhy has switched it on
	c.page(run+"log", "Usual level again").submit(watch, nil, 303, run+"log").follow("have the usual level again", "Everything next time").submit(watch, nil, 303, run+"log").follow("writes everything down until", "Usual level again")

	why := "/machines/" + debian + "/why"
	c.page(why, "Three say that a machine does not have a flaw, and five say that nobody knows.")
	c.page(why+"?cve=CVE-2024-6387", "How we know", "Decided by")
	c.page(why+"?cve=CVE-2099-99999", "Not known: Provaset has no data about it")
	c.page("/machines/"+debian+"/findings", "Is another flaw on it?")
	c.page("/machines/"+debian+"/activity", "What happened here")

	c.page("/settings/attacks", "Four answers and no fifth.", "Links to threat reports").submit("/settings/attacks", url.Values{"threat_reports": {}}, 303, "/settings/attacks").follow("switched off").
		submit("/settings/attacks", url.Values{"threat_reports": {"on"}}, 303, "/settings/attacks").follow("are shown and count")
	c.page("/attacks/changes", "What became known about attacks")
	c.page("/settings/log", "The last 2,000 lines").submit("/settings/log", url.Values{"level": {"steps"}}, 303, "/settings/log").follow("the level “steps” from now on").
		submit("/settings/log", url.Values{"level": {"normal"}}, 303, "/settings/log")
	c.page("/access", "Send each owner the list").submit("/access/ask", nil, 303, "/access")
}
