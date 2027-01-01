package web

import (
	"maps"
	"net/url"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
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
		{name: "vulnerability", who: "j.hale", of: func(*visitor) string { return opensshPage() }, first: url.Values{"status": {"in_progress"}, "person": {"user:" + demo.ID("user", "s.iyer")}}, second: url.Values{"due": {"2027-01-04"}}, kept: "In progress", both: url.Values{"person": {"user:" + demo.ID("user", "t.brandt")}}, asked: "Somebody else has changed who has it since this page was opened"},
		{name: "plan", who: "j.hale", of: func(*visitor) string { return "/scans/plans/" + demo.ID("schedule", "Nightly scan") }, first: url.Values{"often": {"mon"}}, second: url.Values{"name": {"Another name"}}, kept: "Another name", both: url.Values{"often": {"fri"}}, asked: "Somebody else has changed how often it runs"},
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

// The question shows what is stored in words. Nobody knows what "in_progress" or an id of
// 26 letters is.
func TestAQuestionSaysItInWords(t *testing.T) {
	for _, c := range []struct {
		who, page string
		one, two  url.Values
		asked     string
	}{
		{"j.hale", opensshPage(), url.Values{"person": {"user:" + demo.ID("user", "s.iyer")}}, url.Values{"person": {"user:" + demo.ID("user", "t.brandt")}}, `who has it since this page was opened, to "S. Iyer"`},
		{"j.hale", machineHref(machineOf("web-03")) + "/edit", url.Values{"internet": {"no"}}, url.Values{"internet": {"unknown"}}, `whether the internet reaches it since this page was opened, to "Not reachable"`},
		{"m.okafor", "/settings/users/" + demo.ID("user", "l.costa"), url.Values{"role": {"viewer", "operator"}}, url.Values{"role": {"viewer", "reviewer"}}, `the roles since this page was opened, to "Operator, viewer"`},
	} {
		v := visit(t, demo.Options{}, c.who)
		opened := v.get(c.page).has(t, 200)
		send := func(change url.Values) answer {
			to := strings.TrimSuffix(c.page, "/edit")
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

// opensshPage is the page of an update that somebody cares for, on several machines.
func opensshPage() string {
	return vulnHref(core.Fix{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh"}.Thing().Key())
}
