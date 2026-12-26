package web

import (
	"cmp"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

func TestRebase(t *testing.T) {
	fields := []Shared{{Key: "owner", Words: "the owner"}, {Key: "note", Words: "the note"}, {Key: "role", ID: "roles", Words: "the roles", Box: true}, {Key: "mkey", Words: "the key"}}
	first := url.Values{"owner": {"Ann"}, "note": {"a\nb"}, "role": {"viewer", "operator"}, "mkey": {"k1"}}
	seen := NewForm(nil).Stored(first, fields).Seen()
	send := func(change url.Values) *Form {
		v := url.Values{"owner": {"Ann"}, "note": {"a\r\nb "}, "role": {"operator", "viewer"}, "seen": {seen}} // the page has no field for the key
		maps.Copy(v, change)
		return NewForm(v)
	}
	for _, c := range []struct {
		name         string
		sent, stored url.Values
		want         string // the form afterwards
		problem      string
	}{
		{"nobody else", url.Values{"note": {"new"}}, first, "note=new&owner=Ann&role=operator&role=viewer", ""},
		{"another field was changed", url.Values{"note": {"new"}}, url.Values{"owner": {"Bob"}, "note": {"a\nb"}, "role": {"viewer"}, "mkey": {"k2"}}, "note=new&owner=Bob&role=viewer", ""},
		{"a box that somebody else has ticked", url.Values{"note": {"new"}, "role": {"viewer", "operator"}}, url.Values{"owner": {"Ann"}, "note": {"a\nb"}, "role": {"viewer", "operator", "admin"}}, "note=new&owner=Ann&role=viewer&role=operator&role=admin", ""},
		{"every box was taken out", url.Values{"role": nil}, first, "note=a%0D%0Ab+&owner=Ann", ""},
		{"both the same", url.Values{"owner": {"Bob"}}, url.Values{"owner": {"Bob"}, "note": {"a\nb"}, "role": {"viewer", "operator"}}, "note=a%0D%0Ab+&owner=Bob&role=operator&role=viewer", ""},
		{"both the same field", url.Values{"owner": {"Eve"}}, url.Values{"owner": {"Bob"}, "note": {"a\nb"}, "role": {"viewer", "operator"}}, "note=a%0D%0Ab+&owner=Eve&role=operator&role=viewer", `the owner since this page was opened, to "Bob"`},
	} {
		f := send(c.sent)
		good := f.Rebase(c.stored, fields)
		if got := f.Values.Encode(); got != c.want || good != (c.problem == "") || f.Refused == good {
			t.Errorf("%s: %t %q, want %q", c.name, good, got, c.want)
		}
		if c.problem != "" && !strings.Contains(f.Error("owner"), c.problem) {
			t.Errorf("%s: %q", c.name, f.Error("owner"))
		}
		// Sending the page that says so is meant.
		f.Values.Set("seen", f.Seen())
		again := NewForm(f.Values)
		if !again.Rebase(c.stored, fields) || c.problem != "" && again.Get("owner") != "Eve" {
			t.Errorf("%s: a second time: %q", c.name, again.Values.Encode())
		}
	}
	old := NewForm(url.Values{"owner": {"Eve"}})
	if !old.Rebase(first, fields) || old.Get("owner") != "Eve" {
		t.Error("a form that does not say what it showed")
	}
}

// Two people have the same page open. The second one takes nothing back that the first
// one has changed, and is asked when both have changed the same.
func TestTwoPeopleOnOnePage(t *testing.T) {
	machine := func(*visitor) string { return "/machines/" + demo.ID("machine", "web-01") }
	for _, c := range []struct {
		name, who, page, form string // form is where it is sent to
		of                    func(*visitor) string
		shown                 url.Values
		first, second, both   url.Values
		kept, asked           string
	}{
		{name: "machine", who: "j.hale", of: machine, page: "/edit", first: url.Values{"enabled": nil}, second: url.Values{"mnote": {"a new note"}}, kept: "a new note"},
		{name: "finding", who: "j.hale", of: func(*visitor) string { return "/findings/" + findingID("CVE-2024-6387", demo.LongName) }, first: url.Values{"note": {"by the first"}, "owner": {"Data"}}, second: url.Values{"ticket": {"https://tickets.example.com/OPS-9"}}, kept: "by the first", both: url.Values{"note": {"by the second"}}, asked: "Somebody else has changed the note since this page was opened"},
		{name: "schedule", who: "j.hale", of: func(*visitor) string { return "/schedules/" + demo.ID("schedule", "Nightly scan") }, first: url.Values{"on": nil}, second: url.Values{"name": {"Another name"}}, kept: "Another name"},
		{name: "user", who: "m.okafor", of: func(*visitor) string { return "/settings/users/" + demo.ID("user", "l.costa") }, first: url.Values{"role": {"viewer", "operator"}}, second: url.Values{"dn": {"Lucia Costa"}}, kept: "Operator", both: url.Values{"role": {"reviewer"}}, asked: "Somebody else has changed the roles since this page was opened"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := visit(t, demo.Options{Pace: time.Millisecond}, c.who)
			path := c.of(v)
			opened := v.get(path+c.page).has(t, 200)
			send := func(change url.Values) answer {
				form := fieldsOn(opened, path)
				if form.Get("seen") == "" {
					t.Fatalf("%s: the form does not say what it showed", path)
				}
				for k, x := range change {
					if form[k] = x; x == nil {
						delete(form, k)
					}
				}
				return v.post(path, form)
			}
			send(c.first).has(t, 200)
			send(c.second).has(t, 200, c.kept)
			for box, x := range c.first {
				if now := fieldsOn(v.get(path+c.page), path); x == nil && now.Get(box) != "" {
					t.Errorf("%s is on again: %v", box, now)
				}
			}
			if c.asked == "" {
				return
			}
			a := send(c.both).has(t, 409, c.asked)
			opened = a
			send(nil).has(t, 200)
		})
	}

	v := visit(t, demo.Options{}, "m.okafor")
	seen := v.get("/settings/due-dates").value(t, "seen")
	form := url.Values{"critical-all": {"15"}, "do": {"save"}, "seen": {seen}}
	v.post("/settings/due-dates", form).has(t, 200, "Version 2 is in force.")
	form.Set("critical-all", "20")
	v.post("/settings/due-dates", form).has(t, 409, "Nothing was saved.", "Somebody else has changed the days since this page was opened")
}

// fieldsOn reads the form that a page sends to an address, as a browser would send it.
// Of several it is the one with the most fields: the others are single buttons.
func fieldsOn(a answer, action string) url.Values {
	out := url.Values{}
	for rest := a.Body; ; {
		i := strings.Index(rest, `action="`+action+`"`)
		if i < 0 {
			return out
		}
		if form := formOn(answer{Body: rest[i:]}, action); len(form) > len(out) {
			out = form
		}
		rest = rest[i+1:]
	}
}

// The forms that version 1 does not have. Whoever saves an older page keeps what others
// have changed, and is asked when both have changed the same.
func TestTwoPeopleOnTheNewPages(t *testing.T) {
	const ops = "https://tickets.example.com/OPS-"
	at := func(prefix, kind, name string) func(*visitor) string {
		return func(*visitor) string { return prefix + demo.ID(kind, name) }
	}
	is := func(path string) func(*visitor) string { return func(*visitor) string { return path } }
	for _, c := range []struct {
		name, who, page string
		to              func(*visitor) string // where the form goes to, and with page where it stands
		from            func(*visitor) string // where it stands, when that is somewhere else
		button          url.Values
		first, second   url.Values // two people change different things, and both are stored
		kept            []string   // what the page says after that
		both            url.Values // and now the same
		asked           string
		whole           bool // the form asks as a whole, so that the second one is asked at once
	}{
		{name: "task", who: "j.hale", to: func(v *visitor) string { return "/tasks/" + v.taskID("Install nginx", "waiting") }, button: url.Values{"do": {"change"}},
			first: url.Values{"tticket": {ops + "1"}}, second: url.Values{"tdue": {"2026-12-30"}}, both: url.Values{"tticket": {ops + "2"}}, asked: `Somebody else has changed the ticket since this page was opened, to "` + ops + `1".`},
		{name: "team", who: "m.okafor", to: func(v *visitor) string {
			return "/settings/teams/" + regexp.MustCompile(`href="/settings/teams/([a-z2-7]{26})"`).FindStringSubmatch(v.get("/settings/teams").Body)[1]
		},
			first: url.Values{"ttags": {"first-tag"}}, second: url.Values{"towner": {"Second Owner"}}, both: url.Values{"ttags": {"second-tag"}}, asked: `Somebody else has changed the tags since this page was opened, to "first-tag".`},
		{name: "webhook", who: "m.okafor", to: at("/settings/notifications/", "destination", "Operations chat"),
			first: url.Values{"event-scan-failed": {""}}, second: url.Values{"name": {"Chat of the night"}}, kept: []string{"Chat of the night"}, both: url.Values{"name": {"Another chat"}}, asked: `Somebody else has changed the name since this page was opened, to "Chat of the night".`},
		{name: "daily summary", who: "m.okafor", to: is("/settings/notifications"), button: url.Values{"do": {"daily"}},
			first: url.Values{"at": {"08:15"}}, second: url.Values{"zone": {"Europe/Oslo"}}, kept: []string{"08:15, Europe/Oslo"}, both: url.Values{"at": {"09:45"}}, asked: `Somebody else has changed the time since this page was opened, to "08:15".`},
		{name: "own report", who: "j.hale", to: at("/own-reports/", "link", "Loader review, payments cluster"), from: at("/own-reports/", "link", "Loader review, payments cluster"),
			first: url.Values{"summary": {"What the first one wrote."}}, second: url.Values{"title": {"Another title"}}, both: url.Values{"summary": {"What the second one wrote."}}, asked: `Somebody else has changed the summary since this page was opened`},
		{name: "look of the organisation", who: "m.okafor", to: is("/settings/appearance"), button: url.Values{"do": {"save"}},
			first: url.Values{"oname": {"First name"}}, second: url.Values{"mode": {"dark"}}, both: url.Values{"oname": {"Second name"}}, asked: `Somebody else has changed the name since this page was opened, to "First name".`},
		{name: "reports and mail", who: "m.okafor", to: is("/settings/reports"),
			first: url.Values{"dom": {"first.example"}}, second: url.Values{"from": {"The second desk"}}, both: url.Values{"dom": {"second.example"}}, asked: `Somebody else has changed the domains since this page was opened, to "first.example".`},
		{name: "brand", who: "j.hale", to: at("/reports/brands/", "brand", "Fennmark"), button: url.Values{"do": {"save"}},
			first: url.Values{"foot": {"The first foot"}}, second: url.Values{"contact": {"The second contact"}}, both: url.Values{"foot": {"The second foot"}}, asked: `Somebody else has changed the line at the foot since this page was opened, to "The first foot".`},
		{name: "template", who: "j.hale", to: at("/reports/templates/", "template", "Fixes for an owner"), whole: true,
			first: url.Values{"name": {"The first name"}}, second: url.Values{"name": {"The second name"}}, asked: "Somebody else has changed this template since this page was opened."},
		{name: "planned report", who: "j.hale", to: at("/reports/plans/", "plan", "Fixes by owner"), from: at("/reports/new?plan=", "plan", "Fixes by owner"), whole: true,
			first: url.Values{"pname": {"The first plan"}}, second: url.Values{"pname": {"The second plan"}}, asked: "Somebody else has changed this planned report since this page was opened."},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := visit(t, demo.Options{}, c.who)
			to := c.to(v)
			page := to + c.page
			if c.from != nil {
				page = c.from(v)
			}
			opened := v.get(page).has(t, 200)
			send := func(change url.Values) answer {
				t.Helper()
				form := fieldsOn(opened, to)
				if form.Get("seen") == "" {
					t.Fatalf("%s: the form does not say what it showed", page)
				}
				maps.Copy(form, c.button)
				for k, x := range change {
					if _, there := form[k]; !there && x != nil && k != "do" {
						t.Errorf("the page has no field %q: %v", k, form)
					}
					form[k] = x
				}
				return v.post(to, form)
			}
			send(c.first).has(t, 200)
			if !c.whole {
				send(c.second).has(t, 200, c.kept...)
				now := html.UnescapeString(v.get(page).Body)
				for _, x := range []url.Values{c.first, c.second} {
					for k := range x {
						if text := x.Get(k); text != "" && !strings.Contains(now, text) {
							t.Errorf("%s: %q is not stored", k, text)
						}
					}
				}
				c.second = c.both
			}
			opened = send(c.second).has(t, 409, c.asked)
			v.checkPage(opened)
			send(nil).has(t, 200) // sending the page that says so is meant
		})
	}
}

// A button says what it was pressed on too: a card of the board, a list, the start page.
func TestTwoPeopleOnOneTask(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var list core.List[core.Task]
	v.json("GET", "/api/v1/tasks?limit=200", "", &list)
	i := slices.IndexFunc(list.Items, func(x core.Task) bool { return x.State == core.TaskToDo && x.Assignee.User == nil })
	to := "/tasks/" + list.Items[i].ID
	board := v.get("/tasks")
	card := fieldsOn(board, to)
	if card.Get("seen") == "" {
		t.Fatalf("the card does not say what it showed: %v", card)
	}
	press := func(change url.Values) answer {
		form := maps.Clone(card)
		maps.Copy(form, change)
		return v.post(to, form)
	}
	v.as("s.iyer")
	v.post(to, url.Values{"do": {"take"}}).has(t, 200, "The task is yours.")
	v.as("j.hale")
	a := press(url.Values{"do": {"take"}}).has(t, 409, "The task was not changed.", "Somebody else has changed who works on it since this page was opened, to", "Look at it, and do it again when you mean it.")
	v.checkPage(a)
	press(url.Values{"state": {"waiting"}}).has(t, 409, "Somebody else has changed where the task stands since this page was opened, to")
	card = fieldsOn(a, to)
	press(url.Values{"do": {"take"}}).has(t, 200, "The task is yours.")

	// A form without a word of what should happen changes nothing, and above all does not
	// take the person, the date and the ticket out.
	v.post(to, url.Values{"take": {"true"}}).has(t, 400, "The task was not changed.")
	var task core.TaskDetail
	v.json("GET", "/api/v1"+to, "", &task)
	if task.Task.Assignee.User == nil {
		t.Errorf("nobody works on it any more: %+v", task.Task)
	}
	v.get("/?view=work").hasNot(t, `name="take"`)
}

// The question shows what is stored in words. Nobody knows what "in_progress" or an id of
// 26 letters is.
func TestAQuestionSaysItInWords(t *testing.T) {
	for _, c := range []struct {
		who, page, to string
		one, two      url.Values
		asked         string
	}{
		{"j.hale", "/findings/" + findingID("CVE-2024-6387", demo.LongName), "", url.Values{"work": {"in_progress"}}, url.Values{"work": {"reported_fixed"}}, `the work since this page was opened, to "In progress"`},
		{"j.hale", machineHref(machineOf("web-03")) + "/edit", machineHref(machineOf("web-03")), url.Values{"internet": {"yes"}, "enabled": nil}, url.Values{"internet": {"no"}, "importance": {"low"}}, `whether the internet reaches it since this page was opened, to "Reachable"`},
		{"m.okafor", "/settings/users/" + demo.ID("user", "l.costa"), "", url.Values{"role": {"viewer", "operator"}}, url.Values{"role": {"viewer", "reviewer"}}, `the roles since this page was opened, to "Operator, viewer"`},
	} {
		v := visit(t, demo.Options{}, c.who)
		opened := v.get(c.page).has(t, 200)
		to := cmp.Or(c.to, c.page)
		send := func(change url.Values) answer {
			form := fieldsOn(opened, to)
			for k, x := range change {
				form[k] = x
			}
			return v.post(to, form)
		}
		send(c.one).has(t, 200)
		v.checkPage(send(c.two).has(t, 409, "Somebody else has changed "+c.asked))
	}
}
