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
		if a := c.send("GET", "/settings/logs/export?days=30&format="+format, "", nil); a.status != 200 || !strings.Contains(string(a.body), text(last, "items.0.id")) || !strings.Contains(a.header.Get("Content-Disposition"), "."+format) {
			c.t.Errorf("the runs as %s: %d", format, a.status)
		}
	}
	update := text(c.want("/api/v1/logs?kind=content"), "items.0.id")
	c.page("/logs/"+update, "Update of the detection content")

	c.page(run+"log", "Log of ", "Installed packages", "Nothing opened, nothing closed", "Save for support")
	c.page(run+"log?lines=all", "/var/lib/dpkg/status")
	c.page(run+"log?lines=problems", "What went wrong")
	c.page(run+"bundle?cve=CVE-2024-6387", "In the file", "why.json", "Not in the file", "Save the file")
	watch := "/machines/" + debian + "/log-level" // logsAndWhy has switched it on
	c.send("POST", watch, "application/x-www-form-urlencoded", strings.NewReader("hours=0"))

	c.page("/machines/"+debian+"/why?cve=CVE-2024-6387", "web-01")
	c.page("/machines/"+debian+"/why?cve=CVE-2099-99999", "Nobody knows yet")

	c.page("/settings/log", "The last 2,000 lines").submit("/settings/log", url.Values{"level": {"steps"}}, 303, "/settings/log").follow("the level “steps” from now on").
		submit("/settings/log", url.Values{"level": {"normal"}}, 303, "/settings/log")
}
