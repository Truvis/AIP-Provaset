package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// taskID is the id of a task of the sample, "" when the estate has none with
// this beginning of the title and this state.
func (v *visitor) taskID(title, state string) string {
	v.t.Helper()
	var list core.List[core.Task]
	v.json("GET", "/api/v1/tasks?limit=200", "", &list)
	for _, t := range list.Items {
		if strings.HasPrefix(t.Title, title) && (state == "" || string(t.State) == state) {
			return t.ID
		}
	}
	return ""
}

// workPages are the pages about work, with every state that an address can lead
// to.
func workPages() []string {
	openssh := fixKey(model.EcosystemDeb, "debian", "12", "openssh")
	return []string{
		"/tasks", "/tasks?as=board", "/tasks?as=list", "/tasks?who=mine", "/tasks?who=team&as=list", "/tasks?who=nobody", "/tasks?overdue=true", "/tasks?due_within=7&kev=true", "/tasks?not_fixed=true", "/tasks?kev=false&as=list", "/tasks?attacks=exploit_public", "/tasks?attacks=none_stated&attacks=not_looked&as=list",
		"/tasks?state=cancelled&as=list", "/tasks?state=done", "/tasks?q=nothing-has-this-name", "/tasks?fix=" + openssh, "/tasks?ended_within=60&as=list", "/tasks?due_within=20",
		"/for-me",
	}
}

func TestWorkPages(t *testing.T) { openForAll(t, workPages(), nil) }

// Every task of the sample has a page, also those with hostile text and those
// that ended, for everybody who can sign in.
func TestEveryTask(t *testing.T) {
	for _, opts := range []demo.Options{{}, {Size: demo.Large}, {Hostile: true}} {
		v := visit(t, opts, "j.hale")
		var list core.List[core.Task]
		v.json("GET", "/api/v1/tasks?limit=200", "", &list)
		states := map[core.TaskState]bool{}
		for _, x := range list.Items {
			states[x.State] = true
			names := []string{"j.hale", "l.costa", "t.nakamura", "m.okafor", "audit-2026"}
			if opts != (demo.Options{}) {
				names = names[:1] // once is enough
			}
			for i, name := range names {
				v.as(name)
				for _, path := range []string{"/tasks/" + x.ID, "/tasks/" + x.ID + "?change=cancel&who=team"}[:2-min(i, 1)] {
					a := v.get(path)
					a.has(t, 200, core.TaskStateLabel(x.State))
					v.checkPage(a)
					if raw := rawHostile(a.Body); raw != "" {
						t.Errorf("%s has the raw text %q", path, raw)
					}
				}
			}
			v.as("j.hale")
		}
		for _, s := range append(core.TaskColumns(), core.TaskCancelled) {
			if !states[s] && opts == (demo.Options{}) {
				t.Errorf("the sample has no task that is %s", s)
			}
		}
	}
}

func TestBoard(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/tasks").has(t, 200, "One task is one update for a chosen set of machines. 8 are open, 3 are late.", "To do 5", "In progress 2", "Waiting for a check 1", "Done in 14 days 4", "1 more", "Nobody yet", "A scan still found it",
		"47 days late", "Used in attacks", "0 of 3 proven", "Not on the board: 1 was cancelled.", "Make tasks from updates")
	// Nobody can set "Done", not even by a value that the page does not offer.
	if strings.Contains(a.Body, `value="done"`) {
		t.Error("the board offers Done")
	}
	v.get("/tasks?as=list").has(t, 200, "Open 8 tasks", "Done in 14 days 4 tasks", "Cancelled", "Both machines are replaced in January.", "22 December 2026, 05:12 UTC")
	v.get("/tasks?who=mine").has(t, 200, "Install openssh on 3 machines").hasNot(t, "Install sudo")
	v.get("/tasks?q=nothing-has-this-name").has(t, 200, "No task matches these filters", "Text: nothing-has-this-name")
	v.get("/tasks?as=wall").has(t, 400)
	v.get("/tasks?state=open").has(t, 400)
	if a := v.get("/tasks?filter=form&who=&team=&kev=true&is.due=late&as=list"); a.Status != 303 || a.Header.Get("Location") != "/tasks?as=list&kev=true&overdue=true" {
		t.Errorf("the filter leads to %d %s", a.Status, a.Header.Get("Location"))
	}

	code := v.get("/tasks?as=list&attacks=exploit_public").has(t, 200, "Install openssh on 3 machines", "Code public")
	code.hasNot(t, "Install glibc", "No use known", "Nothing open")
	v.get("/tasks").has(t, 200, "Used in attacks", "Exploit code public")
	v.get("/tasks?attacks=maybe").has(t, 400)

	// Who may not change a task is offered nothing.
	v.as("l.costa")
	v.get("/tasks").has(t, 200, "To do 5").hasNot(t, "Move to", "Make tasks from updates")
	// A contributor moves the tasks of the own team and no others.
	v.as("t.nakamura")
	v.get("/tasks?q=glibc").has(t, 200, "Move to")
	v.get("/tasks?q=nginx").has(t, 200, "Waiting for a check 1").hasNot(t, "Move to")

	// Nothing there yet.
	v = visit(t, demo.Options{Size: demo.Small}, "j.hale")
	v.get("/tasks").has(t, 200, "Nobody has made a task", "Start with what attackers use")
	v.as("l.costa")
	v.get("/tasks").has(t, 200, "Nobody has made a task").hasNot(t, "Start with what attackers use")
}

func TestOneTask(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	glibc := v.taskID("Install glibc on payments", "")
	back := v.taskID("Install openssh on 2 machines", "todo")
	v.get("/tasks/"+glibc).has(t, 200, "Install glibc on payments-ledger", "Used in attacks", "sudo apt-get update && sudo apt-get install --only-upgrade libc", "0 of 1 machine proven", "It closes 1 finding of 1 flaw", "CVE-2023-4911", "T. Nakamura",
		"To do is now In progress", "The window for the payments machines is Sunday", "Read this first", "Loader review, payments cluster", "TLP:AMBER", "Calendar file", "In no report")
	v.get("/tasks/"+back).has(t, 200, "A scan still found it", "back in To do", "Still found on 2 machines")
	v.get("/tasks/"+v.taskID("Install nginx", "waiting")).has(t, 200, "0 of 3 proven, the rest waits for a scan", "S. Iyer reported it today, 06:05 UTC", "The last scan did not reach 1 of them", "Check again", "23 Dec, not checked since", "4 of 8")
	v.get("/tasks/"+v.taskID("Install openssh on 2 machines", "done")).has(t, 200, "Done, proven by a scan", "read the fixed version on every one of the 2 machines", "Open the scan").hasNot(t, "I installed it", "Move to")
	v.get("/tasks/"+v.taskID("", "cancelled")).has(t, 200, "M. Okafor cancelled it on 17 December 2026", "Both machines are replaced in January", "The findings stay open")
	v.get("/tasks/"+v.taskID("Change the setting", "")).has(t, 200, "Change the setting on each machine", "Open the findings")
	v.get("/tasks/"+demo.ID("task", "nothing")).has(t, 404)
	v.get("/tasks/nonsense").has(t, 404)

	// Take, report, check, move.
	to := "/tasks/" + back
	v.post(to, url.Values{"do": {"take"}}).has(t, 200, "The task is yours.", "In progress", "Gave it to J. Hale")
	v.post(to, url.Values{"do": {"installed"}, "next": {"/tasks"}}).has(t, 200, "The task waits for a check.", "Waiting for a check 2")
	v.post(to+"/check", nil).has(t, 200, "has begun. The task shows what it has read when it is done. This page does not follow it.", "Open the scan")
	v.post(to, url.Values{"state": {"todo"}, "next": {"https://elsewhere.example/"}}).has(t, 200, "The task is in To do now.")
	v.post(to, url.Values{"state": {"done"}}).has(t, 400, "The task was not changed.", "Only a scan can set a task to done")

	// Who, date and ticket in one form, right and wrong.
	form := url.Values{"do": {"change"}, "who": {"team " + demo.ID("team", "Web")}, "tdue": {"2027-01-05"}, "tticket": {"http://plain.example/OPS-1"}}
	v.post(to, form).has(t, 400, "The task was not changed.", "1 field needs a look: the ticket", "A ticket link starts with https://")
	form.Set("tticket", "https://tickets.example/browse/OPS-1")
	v.post(to, form).has(t, 200, "The task is changed.", "OPS-1", "5 Jan 2027", "The date is 5 January 2027", "Gave it to Web", "Added the ticket")
	// The same form again changes nothing, so it leaves no trace.
	if n := strings.Count(v.post(to, form).text(), "The date is 5 January 2027"); n != 1 {
		t.Errorf("the date is written %d times into the history", n)
	}
	v.post(to, url.Values{"do": {"change"}, "who": {"user <script>"}, "tdue": {"tomorrow"}}).has(t, 400, "2 fields need a look: who works on it and the date")
	v.post(to, url.Values{"do": {"cancel"}, "reason": {""}}).has(t, 400, "Say why the task ends without a proof.")
	v.post(to, url.Values{"do": {"cancel"}, "reason": {"Replaced in spring"}}).has(t, 200, "The task is cancelled.", "J. Hale cancelled it on", "Replaced in spring")
	v.post(to, url.Values{"do": {"take"}}).has(t, 409, "This task has ended")

	// A contributor has the own team, and no later date than the policy.
	v.as("t.nakamura")
	v.get("/tasks/"+glibc).has(t, 200, "I installed it", "Not later than the date of the rule").hasNot(t, "The team Data")
	v.post("/tasks/"+glibc, url.Values{"do": {"change"}, "who": {"user " + v.who.UserID}, "tdue": {"2027-05-05"}}).has(t, 400, "The policy wants this done by 2 January 2027")
	v.post("/tasks/"+v.taskID("Install nginx", "waiting"), url.Values{"do": {"take"}}).has(t, 403, "does not belong to one of your teams")
	// A viewer reads, and can ask a team for a date.
	v.as("l.costa")
	v.get("/tasks/"+glibc).has(t, 200, "T. Nakamura").hasNot(t, "I installed it", "Move to", "Write a comment")
}

func TestMoreMachinesForATask(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	id := v.taskID("Install openssh on 3 machines", "in_progress")
	a := v.get("/tasks/"+id).has(t, 200, "1 more machine needs this update", "They do not join by themselves", "Add 1")
	more := regexp.MustCompile(`name="machine" value="([^"]+)"`).FindStringSubmatch(a.Body)
	if more == nil {
		t.Fatal("no machine is offered")
	}
	v.post("/tasks/"+id+"/machines", nil).has(t, 200, "No machine was added.")
	v.post("/tasks/"+id+"/machines", url.Values{"machine": {demo.ID("machine", "nothing")}}).has(t, 200, "No machine was added.", "does not need this update")
	v.post("/tasks/"+id+"/machines", url.Values{"machine": {more[1]}}).has(t, 200, "1 machine is in the task now. It has 4 machines.", "Added 1 machine").hasNot(t, "needs this update")
}

func TestMakeTasks(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.get("/tasks/new").has(t, 200, "Choose the updates that somebody should install", "16 updates", "2 open")
	key := fixKey(model.EcosystemRPM, "rhel", "9.4", "openssh")
	there := fixKey(model.EcosystemRPM, "rhel", "9.4", "glibc")
	a := v.get("/tasks/new?fix="+key+"&fix="+there).has(t, 200, "One task will be made", "From 2 updates that you chose.", "Install openssh on 2 machines", "The team Data", "One task is there already", "Install glibc on db-replica-01")
	v.checkPage(a)
	row := regexp.MustCompile(`name="task" value="([^"]+)"`).FindStringSubmatch(a.Body)
	if row == nil {
		t.Fatal("no task is offered")
	}
	form := url.Values{"fix": {key}, "split": {"owner"}, "made": {"1"}, "do": {"make"}}
	v.post("/tasks", form).has(t, 400, "No task was made.", "Tick at least one of them.")
	form.Set("task", row[1])
	form.Set("who "+row[1], "user nonsense")
	v.post("/tasks", form).has(t, 400, "was not made.", "Choose a person or a team from the list.")
	form.Set("who "+row[1], "user "+v.who.UserID)
	v.post("/tasks", form).has(t, 200, "The task is made.", "Install openssh on 2 machines", "J. Hale", "To do")
	v.get("/tasks/new?fix="+key).has(t, 200, "No task will be made", "There is nothing to make")

	// From findings: a filter, single ones, without a split, and the setting of one
	// flaw.
	v.get("/tasks/new?"+url.Values{"query": {"kev=true"}}.Encode()).has(t, 200, "From the findings of your filter.")
	var some core.List[core.Finding]
	v.json("GET", "/api/v1/findings?q=nginx&owner=Web&state=open", "", &some)
	if len(some.Items) == 0 {
		t.Fatal("the sample has no finding of nginx")
	}
	list := v.get("/tasks/new?split=none&" + url.Values{"query": {"q=nginx"}}.Encode())
	list.has(t, 200, "will be made")
	v.checkPage(list)
	v.post("/tasks", url.Values{"do": {"plan"}, "finding": {some.Items[0].ID}}).has(t, 200, "One task will be made", "From 1 finding that you chose.", "Install nginx on")
	v.post("/tasks", url.Values{"do": {"plan"}, "finding": {"nonsense"}}).has(t, 400)
	v.get("/tasks/new?setting=1&"+url.Values{"query": {"detection=CVE-2024-6387&verdict=exposed"}}.Encode()).has(t, 200, "One task for each team", "Change the setting for CVE-2024-6387")
	v.post("/tasks", url.Values{"do": {"plan"}}).has(t, 200, "Nothing is selected.")
	v.get("/tasks/new?fix=nonsense").has(t, 400)
	v.get("/tasks/new?query=nonsense%3D1").has(t, 400)
	v.as("t.nakamura")
	v.get("/tasks/new").has(t, 403)
	visit(t, demo.Options{Size: demo.Empty}, "j.hale").get("/tasks/new").has(t, 200, "There is no update to install")
}

func TestComments(t *testing.T) {
	v := visit(t, demo.Options{}, "t.nakamura")
	glibc := v.taskID("Install glibc on payments", "")
	on := url.Values{"on": {"task"}, "id": {glibc}, "next": {"/tasks/" + glibc + "#talk"}}
	say := func(path, text string) answer {
		form := url.Values{"text": {text}}
		for k, x := range on {
			form[k] = x
		}
		return v.post(path, form)
	}
	a := say("/comments", "First line\nSecond line for @j.hale and @nobody.here <script>alert(1)</script>").has(t, 200, "The comment is written.", "J. Hale hears of it under For me.", "Nobody has the name @nobody.here", "First line")
	if !strings.Contains(a.Body, "<br>") || !strings.Contains(a.Body, "<b>@j.hale</b>") || strings.Contains(a.Body, "<b>@nobody.here</b>") || strings.Contains(a.Body, "<script>alert") {
		t.Errorf("the text of the comment is not written as it should be: %.300s", a.Body[strings.Index(a.Body, "First line"):])
	}
	id := regexp.MustCompile(`action="/comments/([a-z0-9]+)"`).FindStringSubmatch(a.Body)
	if id == nil {
		t.Fatal("an own comment cannot be corrected")
	}
	say("/comments/"+id[1], "Only one line").has(t, 200, "The comment is corrected.", "Only one line", "corrected").hasNot(t, "First line")
	// Nothing that was typed is lost when it is refused.
	long := strings.Repeat("word ", 900)
	say("/comments", long).has(t, 400, "The comment was not written.", "1 field needs a look: the text", "Everything you typed is still here.")
	if a := say("/comments", long); !strings.Contains(a.Body, strings.TrimSpace(long)) || !strings.Contains(a.Body, `aria-current="page"`) {
		t.Error("the text that was refused is gone")
	}
	say("/comments/"+id[1], "").has(t, 400, "The comment was not written.")

	// An admin takes the text out, nobody else.
	v.post("/comments/"+id[1]+"/remove", on).has(t, 403)
	v.as("m.okafor")
	v.get("/tasks/"+glibc).has(t, 200, "Remove it")
	v.post("/comments/"+id[1]+"/remove", on).has(t, 200, "The text of the comment is gone for good.", "The text was removed by M. Okafor.").hasNot(t, "Only one line")

	// Nobody writes about what belongs to another team, and a viewer not at all.
	v.as("t.nakamura")
	v.post("/comments", url.Values{"on": {"task"}, "id": {v.taskID("Install nginx", "waiting")}, "text": {"Hello"}}).has(t, 403, "does not belong to one of your teams")
	v.post("/comments", url.Values{"on": {"report"}, "id": {glibc}, "text": {"Hello"}}).has(t, 400)
	v.as("l.costa")
	v.post("/comments", on).has(t, 403)
}

func TestForMe(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/for-me").has(t, 200, "One task, one question and four things that are new.", "One task is yours", "Install openssh on 3 machines", "Your team is Platform.", "Who owns the 3 machines without an owner? Who has the old ERP machines?", "Four are new",
		"T. Nakamura calls you or your team in a comment on", "What you watch", "Flaw", "because you worked on it")
	v.checkPage(a)
	v.post("/for-me/read", nil).has(t, 200, "Nothing was marked.")
	v.post("/for-me/read", url.Values{"item": {regexp.MustCompile(`name="item" value="([^"]+)"`).FindStringSubmatch(a.Body)[1]}}).has(t, 200, "1 entry is marked as read.", "Three are new")
	v.post("/for-me/read", url.Values{"all": {"1"}}).has(t, 200, "3 entries are marked as read.", "Nothing is new")

	// Watching, from its page and from here.
	id := v.taskID("Install nginx", "waiting")
	on := url.Values{"on": {"task"}, "id": {id}, "next": {"/for-me"}, "watch": {"yes"}}
	v.post("/watches", on).has(t, 200, "You watch it.", "Install nginx on 3 machines")
	on.Set("watch", "no")
	v.post("/watches", on).has(t, 200, "You do not watch it any more.")
	v.post("/watches", url.Values{"on": {"report"}, "id": {id}}).has(t, 400)

	// The question about the owner: an answer in words, or an owner for all.
	q := regexp.MustCompile(`action="/requests/([a-z0-9]+)"`).FindStringSubmatch(a.Body)[1]
	v.post("/requests/"+q, nil).has(t, 400, "Name a day, or write why there is none.")
	v.post("/owners", url.Values{"owner": {""}}).has(t, 200, "No owner was named.")
	v.post("/owners", url.Values{"owner": {"Platform"}}).has(t, 200, "3 machines belong to Platform now.").hasNot(t, "Who owns")

	// A viewer has no tasks, and sees what became of the own questions.
	v.as("l.costa")
	v.get("/for-me").has(t, 200, "What you have asked", "A date for Install nginx on 3 machines", "25 December 2026. On the 25th, in the morning.", "No answer yet").hasNot(t, "All tasks Your team")
	id = v.taskID("Install openssh on 2 machines", "")
	v.post("/requests", url.Values{"kind": {"date"}, "task_id": {id}, "text": {"For the meeting"}}).has(t, 200, "The question is asked.")
	v.post("/requests", url.Values{"kind": {"date"}, "task_id": {id}}).has(t, 200, "The question was not asked.")
	v.post("/requests", url.Values{"kind": {"date"}, "task_id": {demo.ID("task", "nothing")}}).has(t, 404)
	// The team answers with a day, and the day becomes that of the task.
	v.as("r.lindqvist")
	v.get("/for-me").has(t, 200, "When is what is late at Data repaired? When does the update for glibc come?")
	// Nobody has anything for somebody new.
	visit(t, demo.Options{Size: demo.Small}, "l.costa").get("/for-me").has(t, 200, "Nothing waits for you")
}

func TestAnswerToAQuestion(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	id := v.taskID("Install glibc on payments", "")
	v.post("/requests", url.Values{"kind": {"date"}, "task_id": {id}}).has(t, 200, "The team Payments will see it under For me")
	v.as("t.nakamura")
	a := v.get("/for-me").has(t, 200, "One question waits for an answer", "When is Install glibc on payments")
	q := regexp.MustCompile(`action="/requests/([a-z0-9]+)"`).FindStringSubmatch(a.Body)[1]
	v.post("/requests/"+q, url.Values{"date": {"2020-01-01"}}).has(t, 400, "The day lies ahead")
	v.post("/requests/"+q, url.Values{"date": {"2026-12-30"}}).has(t, 200, "The question is answered.").hasNot(t, "question waits")
	v.get("/tasks/"+id).has(t, 200, "30 Dec")
	v.as("l.costa")
	v.get("/for-me").has(t, 200, "T. Nakamura answered your question", "30 December 2026")
	v.post("/requests/"+q, url.Values{"text": {"x"}}).has(t, 403)
}

func activityPages() []string {
	return []string{"/activity", "/activity?days=30", "/activity?days=92", "/activity?days=7", "/activity?days=1", "/activity?days=20", "/activity?group=machine", "/activity?group=scan", "/activity?group=person&days=30", "/activity?group=kind", "/activity?group=day",
		"/activity?problems=true", "/activity?mine=true", "/activity?kind=scan&kind=finding&group=machine", "/activity?scan_kind=ssh", "/activity?owner=Platform", "/activity?tag=nothing", "/activity?q=glibc", "/activity?to=2026-12-20", "/activity/save-view", "/activity/save-view?kind=scan&group=scan"}
}

func TestActivityPages(t *testing.T) { openForAll(t, activityPages(), nil) }

func TestActivityPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/activity").has(t, 200, "87 events in 14 days. A scan that changes a hundred findings is one of them.", "Problems with scans grew in the last three days", "12 to 25 December, one square is one day", "TodayFriday, 25 December", "YesterdayThursday, 24 December", "Nightly scan: 35 checked, 6 not", "6 not checked",
		"It does not say that it is complete: the audit log does.", "Earlier events", "Access and host keys4", "The numbers")
	if n := strings.Count(a.Body, `<i class="h`) + strings.Count(a.Body, `<i class="" data-tip`) + strings.Count(a.Body, `<i class=" bad`); n != 7*14 {
		t.Errorf("%d squares, want 14 for each of 7 kinds", n)
	}
	next := strings.ReplaceAll(a.href(t, "/activity?cursor="), "&#43;", "+")
	v.get(next).has(t, 200, "Latest events").hasNot(t, "TodayFriday")
	v.get("/activity?days=92").has(t, 200, "one square is one week")
	v.get("/activity?group=machine").has(t, 200, "are about no machine, or about more than three at once", "Debian 12, Payments", "The machine")
	v.get("/activity?group=person").has(t, 200, "J. Hale", "Platform", "All 18 events", "nothing that a person did by hand")
	v.get("/activity?problems=true").has(t, 200, "events that somebody should look at", "Only problems").hasNot(t, "one square is one day")
	v.get("/activity?kind=discovery&days=7&who="+v.who.UserID).has(t, 200, "10.20.1.0/24", "Kind: Discovery", "Person: J. Hale")
	v.get("/activity?q=nothing-has-this-name").has(t, 200, "No event matches these filters", "the time line goes back 92 days")
	for _, bad := range []string{"group=size", "days=93", "days=x", "kind=weather", "cursor=nonsense", "nonsense=1"} {
		if x := v.get("/activity?" + bad); x.Status != 400 {
			t.Errorf("%s: status %d", bad, x.Status)
		}
	}
	if x := v.get("/activity?filter=form&q=&days=&owner=Platform&tag="); x.Status != 303 || x.Header.Get("Location") != "/activity?owner=Platform" {
		t.Errorf("the filter leads to %d %s", x.Status, x.Header.Get("Location"))
	}

	// Sign-ins are for admins and auditors, searches for operators.
	v.as("l.costa")
	v.get("/activity").has(t, 200, "Reports").hasNot(t, "Sign-ins", "Discovery")
	v.as("audit-2026")
	v.checkPage(v.get("/activity").has(t, 200, "audit log"))

	// A saved view, pinned to the navigation.
	v.as("j.hale")
	form := url.Values{"query": {"kind=scan&group=scan"}, "name": {""}, "pin": {"yes"}, "who": {"me"}}
	v.post("/activity/save-view", form).has(t, 400, "The view was not saved.", "1 field needs a look: the name", "Group byScan")
	form.Set("name", "Our scans")
	saved := v.post("/activity/save-view", form).has(t, 200, "The view Our scans is saved. It is pinned to your navigation.", "Pinned views")
	if !strings.Contains(saved.Body, `href="/activity?group=scan&amp;kind=scan"`) {
		t.Error("the pinned view is not in the navigation")
	}
	list := v.get("/activity/save-view").has(t, 200, "Saved views of the activity", "Our scans")
	id := regexp.MustCompile(`name="delete" value="([^"]+)"`).FindStringSubmatch(list.Body)
	v.post("/activity/save-view", url.Values{"delete": {id[1]}}).has(t, 200, "The view is deleted.").hasNot(t, "Our scans")
	v.post("/activity/save-view", url.Values{"query": {"nonsense=1"}, "name": {"x"}}).has(t, 400)
	v.as("l.costa")
	form.Set("who", "all")
	v.post("/activity/save-view", form).has(t, 403)
}
