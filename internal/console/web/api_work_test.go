package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// TestWorkListsOverTheAPI reads every list for work, activity, groups, the start pages and
// the appearance in small and large estates, two of them with hostile text in
// every name, and mistypes a parameter of each.
func TestWorkListsOverTheAPI(t *testing.T) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v", opts.Size, opts.Hostile), func(t *testing.T) {
			v := visit(t, opts, "m.okafor")
			read := 0
			for _, r := range v.s.workRoutes() {
				if r.Method != get || strings.Contains(r.Pattern, "{") {
					continue
				}
				read++
				path := r.Pattern
				switch path {
				case "/api/v1/findings/groups":
					path += "?group=owner&then=fix&first=3"
				case "/api/v1/comments":
					if opts.Size != demo.Usual || opts.Hostile {
						continue // no comment is known by name there
					}
					path += "?on=task&id=" + demo.ID("task", "Install glibc on "+demo.LongName)
				case "/api/v1/appearance/colour":
					path += "?colour=A3161C"
				}
				a := v.json("GET", path, "", nil)
				if a.Status != 200 {
					t.Errorf("GET %s: %d %.300s", path, a.Status, a.Body)
					continue
				}
				if r.Doc.File == "" && !json.Valid([]byte(a.Body)) {
					t.Errorf("GET %s is no JSON: %.300s", path, a.Body)
				}
				// Go writes "<" as \u003c, so no browser can take the answer for a page.
				if strings.HasPrefix(a.Header.Get("Content-Type"), "application/json") && (strings.Contains(a.Body, "<script") || a.Header.Get("X-Content-Type-Options") != "nosniff") {
					t.Errorf("GET %s could be read as a page: %v", path, a.Header)
				}
				if len(r.Doc.Query) == 0 {
					continue
				}
				separator := "?"
				if strings.Contains(path, "?") {
					separator = "&"
				}
				if a := v.json("GET", path+separator+"onwer=x", "", nil); a.Status != 400 {
					t.Errorf("GET %s with a mistyped parameter: %d", path, a.Status)
				}
			}
			if read < 15 {
				t.Errorf("only %d lists were read", read)
			}
		})
	}
}

// TestWorkOverTheAPI walks through what a team does: a manager asks, somebody
// of the team takes the task, and nobody but a scan can end it.
func TestWorkOverTheAPI(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	task := "/api/v1/tasks/" + demo.ID("task", "Install glibc on "+demo.LongName)
	var before, after core.TaskDetail
	v.json("GET", task, "", &before)
	if before.MayChange || before.Task.ID == "" {
		t.Errorf("a viewer sees the task: %+v", before)
	}
	for body, status := range map[string]int{`{"take":true}`: 403, `{"state":"done"}`: 403} {
		if a := v.json("PATCH", task, body, nil); a.Status != status {
			t.Errorf("a viewer sends %s: %d", body, a.Status)
		}
	}
	v.as("t.nakamura")
	if a := v.json("PATCH", task, `{"state":"done"}`, nil); a.Status != 400 {
		t.Errorf("a person ends a task: %d %s", a.Status, a.Body)
	}
	v.json("PATCH", task, `{"take":true,"state":"waiting"}`, &after)
	if after.Task.State != core.TaskWaiting || after.Task.Assignee.User == nil || after.Task.Assignee.User.Name != "t.nakamura" {
		t.Errorf("the task after it: %+v", after.Task)
	}
	var made core.CommentResult
	v.json("POST", "/api/v1/comments", `{"on":"task","id":"`+before.Task.ID+`","text":"Done <img src=x onerror=alert(1)> @j.hale"}`, &made)
	if a := v.json("GET", "/api/v1/comments?on=task&id="+before.Task.ID, "", nil); rawHostile(a.Body) != "" || !strings.Contains(a.Body, `Done \u003cimg`) || len(made.Told) != 1 {
		t.Errorf("the comment: %s", a.Body)
	}
	for path, body := range map[string]string{"/api/v1/tasks": `{"filter":"state=open"}`, "/api/v1/scans": `{"all":true}`, "/api/v1/owners": `{"filter":"owner=","owner":"Payments"}`, "/api/v1/intel-links": `{"links":[]}`, "/api/v1/teams": `{"name":"x"}`} {
		if a := v.json("POST", path, body, nil); a.Status != 403 {
			t.Errorf("a contributor calls %s: %d", path, a.Status)
		}
	}
	v.as("audit-2026")
	for _, path := range []string{"/api/v1/comments", "/api/v1/tasks", "/api/v1/tasks/plan"} {
		if a := v.json("POST", path, `{}`, nil); a.Status != 403 {
			t.Errorf("an auditor calls %s: %d", path, a.Status)
		}
	}
	if a := v.json("GET", "/api/v1/activity?kind=sign_in&days=30", "", nil); a.Status != 200 || !strings.Contains(a.Body, `"kind":"sign_in"`) {
		t.Errorf("an auditor reads the sign-ins: %d %.300s", a.Status, a.Body)
	}
	v.as("l.costa")
	if a := v.json("GET", "/api/v1/activity?kind=sign_in&days=30", "", nil); strings.Contains(a.Body, `"kind":"sign_in"`) {
		t.Errorf("a viewer reads the sign-ins: %.300s", a.Body)
	}
}
