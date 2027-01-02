package web

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// What holds for every form of the settings, the account and the sign-in.

var (
	formParts   = regexp.MustCompile(`(?s)<form\b([^>]*)>|</form>|<input\b([^>]*)>|<button\b([^>]*)>(.*?)</button>`)
	anAttribute = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
)

// sentForm is a form with the button that the Enter key presses: the first one that belongs to
// it in the order of the page, also when it stands in a part that is folded.
type sentForm struct {
	Action, Method, Enter, Name, Words string
	Typed                              bool // it has a field in which somebody can press Enter
}

func formsOn(body string) []*sentForm {
	var list []*sentForm
	byID := map[string]*sentForm{}
	attributes := func(s string) map[string]string {
		out := map[string]string{}
		for _, m := range anAttribute.FindAllStringSubmatch(s, -1) {
			out[m[1]] = m[2]
		}
		return out
	}
	// The forms first: a button can name one that comes later.
	for _, m := range formTag.FindAllString(body, -1) {
		a := attributes(m)
		f := &sentForm{Action: a["action"], Method: a["method"]}
		if list = append(list, f); a["id"] != "" {
			byID[a["id"]] = f
		}
	}
	var in *sentForm
	next := 0
	for _, m := range formParts.FindAllStringSubmatch(body, -1) {
		owner := in
		switch {
		case strings.HasPrefix(m[0], "<form"):
			in = list[next]
			next++
		case m[0] == "</form>":
			in = nil
		case strings.HasPrefix(m[0], "<input"):
			a := attributes(m[2])
			if a["form"] != "" {
				owner = byID[a["form"]]
			}
			if owner != nil && !slices.Contains([]string{"hidden", "checkbox", "radio", "file", "submit"}, a["type"]) {
				owner.Typed = true
			}
		default:
			a := attributes(m[3])
			if a["form"] != "" {
				owner = byID[a["form"]]
			}
			if owner != nil && owner.Enter == "" && a["type"] != "button" {
				owner.Enter, owner.Name, owner.Words = a["formaction"], a["name"]+"="+a["value"], strings.TrimSpace(tagsOf.ReplaceAllString(m[4], ""))
				if owner.Enter == "" {
					owner.Enter = owner.Action
				}
			}
		}
	}
	return list
}

// TestEnterSaves: the Enter key in a field saves what was typed there. It never takes anything
// away: a browser presses the first button of the form, wherever that stands.
func TestEnterSaves(t *testing.T) {
	// The first button of a form that has several, where that is not the plain one.
	first := map[string]string{"/settings/logins/host-keys/{id}/decide": "do=compare", "/settings/notifications": "do=daily", "/settings/due-dates": "do=save", "/settings/discovery/{id}/add": "do=store",
		"/settings/appearance": "do=show", "/settings/content/review/{id}": "do=count"}
	anyID := regexp.MustCompile(aID + `|CVE-\d+-\d+`)
	tried := map[string]bool{}
	look := func(a answer) {
		for _, f := range formsOn(a.Body) {
			if f.Method != "post" || !f.Typed {
				continue
			}
			to := anyID.ReplaceAllString(f.Action, "{id}")
			tried[to] = true
			if f.Enter == "" {
				t.Errorf("%s: the form %s has no button", a.Path, to)
				continue
			}
			if f.Enter != f.Action || f.Name != "=" && first[to] != f.Name {
				t.Errorf("%s: Enter in the form %s presses %q (%s) and sends %s", a.Path, to, f.Words, f.Name, f.Enter)
			}
		}
	}
	for _, opts := range []demo.Options{{}, {Size: demo.Large}, {Size: demo.Empty}} {
		for _, name := range []string{"m.okafor", "r.lindqvist", "s.iyer"} {
			v := visit(t, opts, name)
			list, seen, kinds := append(slices.Clone(settingsPages), "/settings/content/checks?st=wait"), map[string]bool{}, map[string]int{}
			for len(list) > 0 {
				path, _, _ := strings.Cut(list[0], "#")
				kind, _, _ := strings.Cut(anyID.ReplaceAllString(path, "{id}"), "?")
				if list = list[1:]; seen[path] || kinds[kind] == 5 {
					continue
				}
				seen[path] = true
				kinds[kind]++
				a := v.get(path)
				look(a)
				for _, m := range regexp.MustCompile(`href="(/(?:settings|account)[^"]*)"`).FindAllStringSubmatch(a.Body, -1) {
					if !strings.Contains(m[1], "export") {
						list = append(list, strings.ReplaceAll(m[1], "&amp;", "&"))
					}
				}
			}
		}
	}
	out := visit(t, demo.Options{}, "")
	look(out.get("/login"))
	look(visit(t, demo.Options{Size: demo.Unclaimed}, "").get("/setup"))
	for _, want := range []string{"/settings/users/{id}", "/settings/teams/{id}", "/settings/notifications/{id}", "/settings/logins/new", "/settings/api/tokens/new", "/settings/appearance", "/account/password", "/login", "/setup"} {
		if !tried[want] {
			t.Errorf("no page with the form %s was looked at", want)
		}
	}
}

// TestPersonSteps: what takes a right away asks once more, and nobody is offered to shut
// themselves out.
func TestPersonSteps(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	hale, own := "/settings/users/"+demo.ID("user", "j.hale"), "/settings/users/"+demo.ID("user", "m.okafor")
	a := v.get(hale).has(t, 200, "Reset", "The password alone is enough then.", "Switch the code off", "Disable", "Delete the account")
	if !regexp.MustCompile(`<button class="btn bad" type="submit" form="code" formaction="` + hale + `/reset-totp"`).MatchString(a.Body) {
		t.Error("the code is switched off without a question")
	}
	v.checkPage(a)
	a = v.get(own).has(t, 200, "New password", "Sign out everywhere")
	a.hasNot(t, "Disable", "Delete the account", "Switch the code off")
	v.checkPage(a)
	if got := v.post(hale+"/reset-totp", nil).has(t, 200, "The one-time code of J. Hale is off"); strings.Contains(got.Body, `form="code"`) {
		t.Error("a code that is off can be switched off")
	}
	// Who has not chosen a password yet does not keep the console open to an admin.
	v.post("/settings/users/new", url.Values{"name": {"later"}, "dn": {"L. Later"}, "role": {"admin"}}).has(t, 200)
	v.post("/settings/users/"+demo.ID("user", "t.brandt"), url.Values{"do": {"disable"}}).has(t, 200)
	v.post(own, url.Values{"do": {"disable"}}).has(t, 409, "M. Okafor is the last admin who can sign in.")
}

// TestRefusalHasAReason: what the service says is on the page, also about a field that the page
// does not show.
func TestRefusalHasAReason(t *testing.T) {
	f := NewForm(nil)
	f.Name("a", "first", "the first")
	f.Name("b", "second", "the second")
	_ = f.Field(Field{ID: "a"})
	f.Refuse(&core.Error{Code: core.CodeInvalid, Fields: []core.FieldError{{Field: "first", Message: "At its field."}, {Field: "second", Message: "Nowhere else."}, {Field: "third", Message: "Not of this page."}}})
	_ = f.Field(Field{ID: "a"})
	if got := f.Unsaid(); !slices.Equal(got, []string{"Not of this page.", "Nowhere else."}) {
		t.Errorf("%q", got)
	}

	// Two admins change the people of a team. The second one reads what has happened.
	v := visit(t, demo.Options{}, "m.okafor")
	team := regexp.MustCompile(`href="(/settings/teams/` + aID + `)"`).FindStringSubmatch(v.get("/settings/users").Body)[1]
	mine := formOn(v.get(team), team)
	theirs := url.Values{}
	for k, x := range mine {
		theirs[k] = slices.Clone(x)
	}
	theirs.Add("member", demo.ID("user", "j.hale"))
	mine["member"] = []string{demo.ID("user", "l.costa")}
	v.post(team, theirs).has(t, 200, "Saved")
	a := v.post(team, mine).has(t, 409, "The team was not changed.", "Somebody else has changed the members since this page was opened", "J. Hale", "Save again to put yours in its place.")
	v.checkPage(a)
	if n := strings.Count(a.text(), "Somebody else has changed the members"); n != 1 {
		t.Errorf("the reason stands there %d times", n)
	}
	// Somebody who is gone in the meantime.
	gone := formOn(v.get(team), team)
	gone.Add("member", strings.Repeat("a", 26))
	if a = v.post(team, gone); a.Status != 400 && a.Status != 404 || !strings.Contains(a.Body, `class="err"`) {
		t.Errorf("a person who is gone: %d %.300s", a.Status, a.text())
	}
}

// TestRefusedAgainAndAgain: the same request that is refused many times is one entry, and one more
// with the number of the others. Nobody can bury what happened.
func TestRefusedAgainAndAgain(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	v.s.refusals.every = 3 * time.Second
	got := make(chan core.AuditEntry, 100)
	v.s.opts.Services.Audit = heard{v.s.opts.Services.Audit, got}
	for range 6 {
		v.get("/settings/users").has(t, 403)
	}
	v.get("/settings/audit").has(t, 403) // another one is an entry of its own
	first, second := <-got, <-got
	if first.Object.ID != "GET /settings/users" || first.Details["more"] != "" || second.Object.ID != "GET /settings/audit" {
		t.Errorf("the first entries: %+v, %+v", first, second)
	}
	select {
	case e := <-got:
		if e.Object.ID != "GET /settings/users" || e.Details["more"] != "5" || e.By.Name != "l.costa" || e.Outcome != core.OutcomeDenied {
			t.Errorf("the entry for the others: %+v", e)
		}
		if text := auditDetails(e); text != "5 more times within 5 minutes" {
			t.Errorf("the page says %q", text)
		}
	case <-time.After(20 * time.Second):
		t.Error("nothing says how often it was refused")
	}
	v.get("/settings/users").has(t, 403)
	if e := <-got; e.Details["more"] != "" {
		t.Errorf("a new one after that: %+v", e)
	}
}

// heard hears what is written into the audit log.
type heard struct {
	core.Audit
	to chan core.AuditEntry
}

func (h heard) Record(_ context.Context, e core.AuditEntry) error { h.to <- e; return nil }

// TestNamesInTheAuditLog: the log of a real console keeps the name for the login alone. The page
// says who that is, as the filter above it and every other page do, with the login beside it.
func TestNamesInTheAuditLog(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	people, err := v.s.allUsers(&Request{Request: httptestRequest().WithContext(demo.With(t.Context(), v.w)), Principal: v.who})
	if err != nil {
		t.Fatal(err)
	}
	r := &Request{Request: httptestRequest(), Principal: v.who, Now: demo.Now}
	row := v.s.auditRow(r, core.AuditEntry{At: demo.Now, By: core.Actor{Kind: core.KindUser, ID: demo.ID("user", "j.hale"), Name: "j.hale"}, Action: core.ActionLogin}, people)
	if row.Who != "J. Hale" || row.Login != "j.hale" {
		t.Errorf("the page shows %q and %q", row.Who, row.Login)
	}
	// Somebody who is gone, or whom an auditor may not list.
	row = v.s.auditRow(r, core.AuditEntry{At: demo.Now, By: core.Actor{Kind: core.KindUser, ID: "gone", Name: "old.one"}, Action: core.ActionLogin}, people)
	if row.Who != "old.one" || row.Login != "" {
		t.Errorf("somebody who is gone: %q and %q", row.Who, row.Login)
	}
	v.get("/settings/audit").has(t, 200, "j.hale, 10.", "When, UTC")
	// Two people with one name can be told apart, and nobody takes the login of another one as a name.
	v.post("/settings/users/new", url.Values{"name": {"second"}, "dn": {"J. Hale"}, "role": {"viewer"}}).has(t, 200)
	v.get("/settings/users").has(t, 200, "J. Halej.hale", "J. Hale Password to choosesecond")
	v.post("/settings/users/new", url.Values{"name": {"third"}, "dn": {"j.hale"}, "role": {"viewer"}}).has(t, 400, "Somebody signs in with this name. Take another one.")
}
