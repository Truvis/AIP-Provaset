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

	c.page("/logs", "web-01", "The login was refused", "Detection content", "Mounted disks")
	c.page("/settings/logs?problems=true", "With a problem", "The login was refused")
	c.page("/settings/logs?machine="+debian+"&days=30", "On web-01")
	c.page("/settings/logs?scan="+text(last, "items.0.scan_id"), "Of one scan", "web-01")
	for _, format := range []string{"csv", "json"} {
		if a := c.send("GET", "/settings/logs/export?days=30&format="+format, "", nil); a.status != 200 || !strings.Contains(string(a.body), text(last, "items.0.id")) || !strings.Contains(a.header.Get("Content-Disposition"), "."+format) {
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

	c.page("/machines/"+debian+"/why?cve=CVE-2024-6387", "web-01")
	c.page("/machines/"+debian+"/why?cve=CVE-2099-99999", "Nobody knows yet")

	c.page("/settings/logs?of=console", "The console").submit("/settings/logs", url.Values{"level": {"steps"}}, 303, "/settings/logs").follow("Saved").
		submit("/settings/logs", url.Values{"level": {"normal"}}, 303, "/settings/logs")
}
