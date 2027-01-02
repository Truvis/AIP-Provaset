package console

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// workAndLook uses the API for tasks, comments, questions, teams, activity,
// groups, the start pages, the appearance, own reports and wall screens, with
// the real services on a console that has scanned three machines.
func workAndLook(t *testing.T, c *client, machine string) {
	me := text(c.want("/api/v1/assignees"), "people.0.id")
	soon := time.Now().UTC().AddDate(0, 0, 10).Format(time.DateOnly)

	// Teams.
	c.call("POST", "/api/v1/teams", map[string]any{"name": ""}, 400)
	team := text(c.call("POST", "/api/v1/teams", map[string]any{"name": "Platform", "members": []string{me}}, 201), "id")
	if x := c.call("PATCH", "/api/v1/teams/"+team, map[string]any{"name": "Platform", "members": []string{me}, "owners": []string{"Platform", "Build"}}, 200); at(x, "machines") == 0.0 {
		t.Errorf("a team without its machines: %v", x)
	}
	c.want("/api/v1/teams/" + team)
	c.want("/api/v1/teams?mine=true")
	other := text(c.call("POST", "/api/v1/teams", map[string]any{"name": "Night"}, 201), "id")
	if a := c.send("DELETE", "/api/v1/teams/"+other, "", nil); a.status != 204 {
		t.Errorf("deleting a team: %d %s", a.status, a.body)
	}

	// Tasks for one machine. A scan proves nothing here: nobody has updated it.
	ask := map[string]any{"filter": "state=open&product=openssl&machine=" + machine, "team_id": team, "due_at": soon}
	if p := c.call("POST", "/api/v1/tasks/plan", ask, 200); at(p, "tasks.0") == nil {
		t.Fatalf("the plan: %v", p)
	}
	made := c.call("POST", "/api/v1/tasks", ask, 201)
	task := text(made, "tasks.0.id")
	c.call("POST", "/api/v1/tasks", ask, 409) // an open task has them
	if n := at(c.want("/api/v1/tasks?team="+team+"&sort=due"), "items"); len(n.([]any)) != len(at(made, "tasks").([]any)) {
		t.Errorf("tasks of the team: %v", n)
	}
	c.want("/api/v1/tasks/board?who=team")
	x := c.call("PATCH", "/api/v1/tasks/"+task, map[string]any{"take": true, "state": "in_progress"}, 200)
	if text(x, "task.assignee.user.id") != me || text(x, "task.state") != "in_progress" {
		t.Errorf("a task that somebody took: %v", at(x, "task"))
	}
	c.call("PATCH", "/api/v1/tasks/"+task, map[string]any{"state": "done"}, 400) // only a scan
	c.call("PATCH", "/api/v1/tasks/"+task, map[string]any{"state": "waiting"}, 200)
	c.call("POST", "/api/v1/tasks/"+task+"/machines", map[string]any{"machine_ids": []string{machine}}, 400) // it is in the task
	scan := text(c.call("POST", "/api/v1/tasks/"+task+"/check", nil, 201), "id")
	eventually(t, "the check of a task", func() bool { return text(c.want("/api/v1/scans/"+scan), "finished_at") != "" })
	if x = c.want("/api/v1/tasks/" + task); text(x, "task.state") != "todo" || at(x, "task.not_fixed_at") == nil || at(x, "task.left") != 1.0 {
		t.Errorf("a task that the scan has sent back: %v", at(x, "task"))
	}
	if e := c.want("/api/v1/tasks/" + task + "/history"); !strings.Contains(string(c.send("GET", "/api/v1/tasks/"+task+"/history", "", nil).body), scan) {
		t.Errorf("the history does not name the scan: %v", e)
	}
	for _, path := range []string{"/api/v1/tasks/calendar", "/api/v1/tasks/calendar?from=2027-01-02T20:00:00Z&minutes=120"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "BEGIN:VCALENDAR\r\n") || !strings.HasPrefix(a.header.Get("Content-Type"), "text/calendar") {
			t.Errorf("%s: %d %.200s", path, a.status, a.body)
		}
	}

	// Comments and what somebody watches.
	on := url.Values{"on": {"task"}, "id": {task}}.Encode()
	comment := text(c.call("POST", "/api/v1/comments", map[string]any{"on": "task", "id": task, "text": "Sunday, @anna and @nobody-here <b>"}, 201), "comment.id")
	c.call("PATCH", "/api/v1/comments/"+comment, map[string]any{"text": "Monday"}, 200)
	if l := c.want("/api/v1/comments?" + on); text(l, "items.0.text") != "Monday" {
		t.Errorf("the comments: %v", l)
	}
	if a := c.send("DELETE", "/api/v1/comments/"+comment, "", nil); a.status != 204 {
		t.Errorf("removing a comment: %d", a.status)
	}
	for _, yes := range []bool{true, false, true} {
		if a := c.call("POST", "/api/v1/watches", map[string]any{"on": "cve", "id": "CVE-2024-6387", "watch": yes}, 204); a != nil {
			t.Errorf("watching: %v", a)
		}
	}
	if l := c.want("/api/v1/watches"); !strings.Contains(text(l, "items.0.on.id")+text(l, "items.1.on.id"), "CVE-2024-6387") {
		t.Errorf("what is watched: %v", l)
	}

	// Questions, and who has the machines.
	q := text(c.call("POST", "/api/v1/requests", map[string]any{"kind": "date", "team_id": team, "task_id": task, "text": "When?"}, 201), "id")
	if l := c.want("/api/v1/requests"); text(l, "items.0.id") != q {
		t.Errorf("the questions: %v", l)
	}
	c.want("/api/v1/for-me")
	if n := c.want("/api/v1/for-me/count"); at(n, "tasks") != 2.0 {
		t.Errorf("the count: %v", n)
	}
	c.call("PATCH", "/api/v1/requests/"+q, map[string]any{"date": soon, "text": "Then"}, 200)
	c.call("POST", "/api/v1/for-me/read", map[string]any{"ids": []string{}}, 200)
	c.call("POST", "/api/v1/owners", map[string]any{"filter": "tag=web", "owner": "Data"}, 400) // all have one
	c.call("PATCH", "/api/v1/machines/"+machine, map[string]any{"owner": ""}, 200)
	if x := c.call("POST", "/api/v1/owners", map[string]any{"filter": "tag=web&owner=", "owner": "Platform"}, 200); !strings.Contains(text(c.want("/api/v1/machines/"+machine), "owner"), "Platform") {
		t.Errorf("a machine that got an owner: %v", x)
	}

	// Groups, the board, the start pages and what happened.
	g := c.want("/api/v1/findings/groups?group=owner&then=fix&first=2&state=open")
	if at(g, "all.findings") != 14.0 || at(g, "items.0.groups.0.first.0.id") == nil {
		t.Errorf("the groups: %v", g)
	}
	for _, by := range core.GroupBys() {
		c.want("/api/v1/findings/groups?group=" + string(by) + "&open=")
	}
	c.want("/api/v1/findings/groups?group=owner&open=-&open=Platform")
	if a := c.send("GET", "/api/v1/findings/groups?group=size", "", nil); a.status != 400 {
		t.Errorf("groups by a thing that is no group: %d", a.status)
	}
	if b := c.want("/api/v1/board?group=system"); at(b, "groups.0.name") == nil {
		t.Errorf("the board: %v", b)
	}
	for _, v := range core.StartViews() {
		if p := c.want("/api/v1/start?view=" + string(v)); at(p, "blocks.0.id") == nil {
			t.Errorf("the start page %s: %v", v, p)
		}
	}
	c.want("/api/v1/start?team=" + team + "&block=answer&block=board&block=figures")
	if a := c.want("/api/v1/activity?kind=scan&days=2"); at(a, "items.0.kind") != "scan" {
		t.Errorf("the time line: %v", a)
	}
	c.want("/api/v1/activity/groups?group=person")
	for path, begins := range map[string]string{"/api/v1/activity/export": "at,", "/api/v1/activity/export?format=json": "{"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), begins) || a.header.Get("Provaset-Rows") == "" {
			t.Errorf("%s: %d %.200s", path, a.status, a.body)
		}
	}

	// Views and pins.
	c.want("/api/v1/views")
	view := text(c.call("POST", "/api/v1/views", map[string]any{"name": "Mine", "page": "findings", "query": "kev=true&group=owner"}, 201), "id")
	if p := c.call("POST", "/api/v1/views/pins", map[string]any{"pins": []any{map[string]any{"filter_id": view}, map[string]any{"standard": core.StandardViews()[0].Key}}}, 200); at(p, "items.1.key") == nil && at(p, "items.1.name") == nil {
		t.Errorf("the pins: %v", p)
	}
	if a := c.send("DELETE", "/api/v1/views/"+view, "", nil); a.status != 204 {
		t.Errorf("deleting a view: %d", a.status)
	}

	// The look. The stylesheet needs no session.
	c.want("/api/v1/appearance")
	c.want("/api/v1/appearance/organisation")
	if x := c.want("/api/v1/appearance/colour?colour=A3161C"); text(x, "near") != "exposed" {
		t.Errorf("a colour near to that of a finding: %v", x)
	}
	c.call("POST", "/api/v1/appearance/organisation", map[string]any{"name": "Oriel", "colour": "#0a6b5b", "palette": "org"}, 200)
	look := c.call("PATCH", "/api/v1/appearance", map[string]any{"mode": "dark"}, 200)
	sheet := text(look, "stylesheet")
	// The form works without a script, and comes back. The next page has the look too.
	mine := c.page("/account/appearance").submit("/account/appearance", url.Values{"palette": {"spruce"}, "density": {"compact"}}, 303, "/account").follow("Saved")
	mine = c.page("/vulnerabilities")
	if !strings.Contains(string(mine.body), `data-theme="dark"`) || !strings.Contains(string(mine.body), `data-accent="forest"`) || !strings.Contains(string(mine.body), `data-density="compact"`) {
		t.Errorf("the page does not have the look: %.300s", mine.body)
	}
	nobody := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	if a := nobody.send("GET", sheet, "", nil); a.status != 200 || !strings.HasPrefix(a.header.Get("Content-Type"), "text/css") || !strings.Contains(a.header.Get("Cache-Control"), "immutable") || !strings.Contains(string(a.body), `[data-palette="org"]`) {
		t.Errorf("the stylesheet %q: %d %.200s", sheet, a.status, a.body)
	}
	if a := nobody.send("GET", "/appearance/organisation-0000000000000000.css", "", nil); a.status != 404 {
		t.Errorf("another stylesheet: %d", a.status)
	}

	// Reports of the organisation.
	links := c.call("POST", "/api/v1/intel-links", map[string]any{"links": []any{map[string]any{"target_kind": "cve", "target": "cve-2024-6387", "title": "Our report", "url": "https://intel.example/1", "external_id": "r1", "handling": "TLP:AMBER", "day": "2026-12-01"}}}, 201)
	c.call("POST", "/api/v1/intel-links", map[string]any{"links": []any{map[string]any{"target_kind": "cve", "target": "CVE-2024-6387", "title": "Secret", "url": "https://intel.example/2", "handling": "TLP:RED"}}}, 400)
	if l := c.want("/api/v1/intel-links/for?cve=CVE-2024-6387&product=openssh"); at(l, "open.0") == nil {
		t.Errorf("the links of a flaw: %v", l)
	}
	csv := "target,title,url\nproduct:openssh,A playbook,https://wiki.example/ssh\nproduct:openssh,Bad,http://wiki.example/ssh\n"
	if p := c.call("POST", "/api/v1/intel-links/import", map[string]any{"csv": csv}, 200); at(p, "stored") != 0.0 || at(p, "preview.good") != 1.0 {
		t.Errorf("a look at a file: %v", p)
	}
	if p := c.call("POST", "/api/v1/intel-links/import", map[string]any{"csv": csv, "store": true, "good_only": true}, 200); at(p, "stored") != 1.0 {
		t.Errorf("a file with one good line: %v", p)
	}
	c.want("/api/v1/intel-links?target_kind=product")
	c.want("/api/v1/intel-links/settings")
	c.call("POST", "/api/v1/intel-links/settings", map[string]any{"from": "Intelligence", "handling": "TLP:GREEN"}, 200)
	c.call("POST", "/api/v1/intel-links/delete", map[string]any{"ids": []string{text(links, "links.0.id")}}, 200)

	// A wall screen. It opens nothing but itself.
	admin := core.Principal{Kind: core.KindUser, ID: me, UserID: me, Name: "anna", Roles: core.Roles{core.RoleAdmin}, ProofAt: time.Now()}
	wall, key, err := c.r.parts.services.Walls.Create(t.Context(), admin, core.WallInput{Name: "Office", Settings: core.WallSettings{Group: core.ByOwner}, Days: 30})
	if err != nil {
		t.Fatal(err)
	}
	if a := nobody.send("GET", "/wall", "", nil); a.status != 401 {
		t.Errorf("a screen without a key: %d", a.status)
	}
	if a := nobody.send("GET", "/wall/open?key="+url.QueryEscape(key), "", nil); a.status != 303 || a.header.Get("Location") != "/wall" || !strings.Contains(a.header.Get("Set-Cookie"), "HttpOnly; Secure; SameSite=Strict") {
		t.Errorf("opening a screen: %d %v", a.status, a.header)
	}
	if a := nobody.send("GET", "/wall", "", nil); a.status != 200 || !strings.Contains(string(a.body), "Office") || strings.Contains(string(a.body), "build-01") || strings.Contains(string(a.body), "Platform") {
		t.Errorf("the screen: %d %.600s", a.status, a.body)
	}
	// Nothing else answers to its key: what a page without names leaves out is nowhere.
	if a := nobody.send("GET", "/wall/data", "", nil); a.status != 404 {
		t.Errorf("the numbers behind the screen: %d %.300s", a.status, a.body)
	}
	if a := nobody.send("GET", "/api/v1/board", "", nil); a.status != 401 {
		t.Errorf("the key of a screen opens the API: %d", a.status)
	}
	if strings.Contains(c.r.log.String(), key) {
		t.Error("the log has the key of a screen")
	}
	if err := c.r.parts.services.Walls.Revoke(t.Context(), admin, wall.ID); err != nil {
		t.Error(err)
	}
	if a := nobody.send("GET", "/wall", "", nil); a.status != 401 {
		t.Errorf("a screen that was revoked: %d", a.status)
	}
}
