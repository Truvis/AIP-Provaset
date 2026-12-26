package console

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// workOnPages does with the pages about work what workAndLook has done with the
// API: tasks from updates, one task from the first to the last button, comments,
// what somebody watches, and questions.
func workOnPages(t *testing.T, c *client) {
	t.Helper()
	c.page("/tasks", "One task is one update for a chosen set of machines", "To do", "Waiting for a check", "Set only by a scan")
	c.page("/tasks?as=list&who=mine", "Open", "A scan still found it")
	if a := c.send("GET", "/tasks?filter=form&who=nobody&team=&kev=&is.due=", "", nil); a.status != 303 || a.header.Get("Location") != "/tasks?who=nobody" {
		t.Errorf("the filter of the tasks: %d to %q", a.status, a.header.Get("Location"))
	}

	// From an update to a task.
	offer := c.page("/tasks/new", "Choose the updates that somebody should install", "openssh")
	plan := c.page("/tasks/new?fix="+url.QueryEscape(offer.find(`name="fix" value="([^"]+)" data-item="openssh" aria-label="Select openssh on Alpine`)), "One task will be made", "Install openssh on", "Only a scan sets it to Done")
	plan.submit("/tasks", url.Values{"do": {"plan"}, "split": {"none"}}, 200, "").has("Install openssh on")
	made := plan.submit("/tasks", url.Values{"do": {"make"}}, 303, "/tasks/"+anID)
	task := "/tasks/" + made.id()
	made.follow("The task is made.", "Install openssh on", "One command on each machine", "0 of", "Made the task for 1 machine", "It closes")

	// Its buttons and its form.
	c.page(task).submit(task, url.Values{"do": {"take"}}, 303, task).follow("The task is yours.")
	later := time.Now().UTC().AddDate(0, 0, 12).Format(time.DateOnly)
	c.page(task+"?change=yes").submit(task, url.Values{"do": {"change"}, "tticket": {"ftp://tickets.example/1"}}, 400, "").has("The task was not changed", "A ticket link starts with https://")
	c.page(task).submit(task, url.Values{"do": {"change"}, "tticket": {"https://tickets.example/OPS-7"}, "tdue": {later}}, 303, task).follow("The task is changed.", "OPS-7")
	c.page(task).submit(task, url.Values{"state": {"waiting"}}, 303, task).follow("The task waits for a check.", "the rest waits for a scan")
	scan := c.page(task).submit(task+"/check", nil, 303, task).follow("The task shows what it has read when it is done. This page does not follow it.").find(`href="/scans/([a-z2-7]{26})">Open the scan`)
	eventually(t, "the check of a task", func() bool { return text(c.want("/api/v1/scans/"+scan), "finished_at") != "" })
	c.page(task, "A scan still found it", "back in To do")

	// More machines, when there are some. Here nothing is chosen.
	if a := c.send("POST", task+"/machines", "application/x-www-form-urlencoded", strings.NewReader(""), "Origin", c.r.cfg.Server.PublicURL.String()); a.status != 303 {
		t.Errorf("no machine for a task: %d %s", a.status, a.main())
	}

	// Comments: written, corrected, refused, removed.
	c.page(task).submit("/comments", url.Values{"text": {"Sunday, @anna and @nobody-here"}}, 303, task).follow("The comment is written.", "Nobody has the name @nobody-here", "Sunday, @anna")
	c.page(task).submit("/comments", url.Values{"text": {" "}}, 400, "").has("The comment was not written", "Write a text with 1 to 4000 characters")
	edit := c.page(task).find(`action="(/comments/[a-z2-7]{26})"`)
	c.page(task).submit(edit, url.Values{"text": {"Monday"}}, 303, task).follow("The comment is corrected.", "Monday")
	c.page(task).submit(edit+"/remove", nil, 303, task).follow("gone for good", "The text was removed by")

	// Watching, and what is new.
	c.page(task).submit("/watches", nil, 303, task).follow("You do not watch it any more.")
	c.page(task).submit("/watches", nil, 303, task).follow("You watch it.")
	mine := c.page("/for-me", "What you watch", "CVE-2024-6387")
	if strings.Contains(string(mine.body), `action="/for-me/read"`) {
		mine.submit("/for-me/read", nil, 303, "/for-me").follow("marked as read")
	} else {
		c.send("POST", "/for-me/read", "application/x-www-form-urlencoded", strings.NewReader("all=1"), "Origin", c.r.cfg.Server.PublicURL.String())
	}

	// A question about an owner, with the answer: the machines get one.
	origin := []string{"Origin", c.r.cfg.Server.PublicURL.String()}
	form := func(path string, v url.Values) answer {
		return c.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader(v.Encode()), origin...)
	}
	if a := form("/requests", url.Values{"kind": {"owner"}, "text": {"Who has them?"}}); a.status != 303 {
		t.Fatalf("a question: %d %s", a.status, a.main())
	}
	asked := c.page("/for-me", "Who has them?")
	answerTo := asked.find(`action="(/requests/[a-z2-7]{26})"`)
	asked.submit(answerTo, nil, 400, "").has("Name a day, or write why there is none")
	if a := form("/owners", url.Values{"owner": {""}}); a.status != 303 {
		t.Errorf("no owner: %d", a.status)
	}
	c.page("/for-me").submit(answerTo, url.Values{"text": {"The team Platform"}}, 303, "/for-me").follow("The question is answered.", "The team Platform")

	// The time line has all of it, by day and in groups.
	c.page("/activity", "Today", "It does not say that it is complete").find(`made (a task: Install|\d+ tasks)`)
	for _, by := range []string{"machine", "scan", "person", "kind"} {
		c.page("/activity?group="+by, "event")
		c.want("/api/v1/activity/groups?group=" + by)
	}
	view := c.page("/activity/save-view?group=person&days=30", "Save this view")
	view.submit("/activity/save-view", url.Values{"name": {""}}, 400, "").has("The view was not saved")
	view.submit("/activity/save-view", url.Values{"name": {"Who did what"}}, 303, "/activity").follow("It is pinned to your navigation")
	kept := c.page("/activity/save-view", "Who did what")
	kept.submit("/activity/save-view", url.Values{"delete": {kept.find(`name="delete" value="([a-z2-7]{26})"`)}}, 303, "/activity").follow("The view is deleted")

	// The end without a proof.
	c.page(task+"?change=cancel").submit(task, url.Values{"do": {"cancel"}, "reason": {"This machine is replaced."}}, 303, task).follow("The task is cancelled.", "This machine is replaced")
	c.page("/tasks", "Not on the board: 1 was cancelled")
}
