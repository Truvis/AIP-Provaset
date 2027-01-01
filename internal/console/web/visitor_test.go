package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// visitor opens the pages of the sample as one person. It keeps cookies like a
// browser. Every page and every form of the console can be tested with it,
// without a browser and without the real services.
type visitor struct {
	t       testing.TB
	s       *Server
	w       *demo.World
	cookies map[string]string
	who     core.Principal // zero while nobody is signed in
}

// visit starts a console with an estate of the sample and signs somebody in.
// "" stays signed out.
func visit(t testing.TB, opts demo.Options, name string) *visitor {
	t.Helper()
	w := demo.New(opts)
	s, err := New(Options{Services: demo.Services(w), PublicURL: &url.URL{Scheme: "https", Host: "console.example.com"}, Now: func() time.Time { return demo.Now }, Sample: demo.Notice})
	if err != nil {
		t.Fatal(err)
	}
	v := &visitor{t: t, s: s, w: w, cookies: map[string]string{}}
	v.as(name)
	return v
}

// as signs in as another person of the same estate.
func (v *visitor) as(name string) {
	v.t.Helper()
	delete(v.cookies, SessionCookie)
	v.who = core.Principal{}
	if name == "" {
		return
	}
	value, err := v.w.SignIn(name)
	if err != nil {
		v.t.Fatal(err)
	}
	v.cookies[SessionCookie] = value
	if v.who, err = demo.Services(v.w).Auth.Session(context.Background(), value, core.Client{}, false); err != nil {
		v.t.Fatal(err)
	}
}

// answer is what came back.
type answer struct {
	Status int
	Header http.Header
	Body   string
	Path   string // the address that was asked
}

func (v *visitor) send(method, path string, body io.Reader, header map[string]string) answer {
	v.t.Helper()
	r := httptest.NewRequest(method, path, body)
	r.Host = "console.example.com"
	for k, x := range header {
		r.Header.Set(k, x)
	}
	for k, x := range v.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: x})
	}
	w := httptest.NewRecorder()
	v.s.Handler().ServeHTTP(w, r)
	res := w.Result()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(v.cookies, c.Name)
		} else {
			v.cookies[c.Name] = c.Value
		}
	}
	return answer{res.StatusCode, res.Header, w.Body.String(), path}
}

// get asks for a page. An address of before design A leads to its new place, as in a browser.
func (v *visitor) get(path string) answer {
	v.t.Helper()
	a := v.send("GET", path, nil, nil)
	if a.Status == http.StatusMovedPermanently || a.Status == http.StatusFound {
		to, _, _ := strings.Cut(a.Header.Get("Location"), "#")
		return v.send("GET", to, nil, nil)
	}
	return a
}

// post sends a form and follows the redirect that a form ends with.
func (v *visitor) post(path string, form url.Values) answer {
	v.t.Helper()
	a := v.send("POST", path, strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if a.Status == http.StatusSeeOther {
		to, _, _ := strings.Cut(a.Header.Get("Location"), "#") // a browser keeps the fragment for itself
		return v.get(to)
	}
	return a
}

// json calls the API with a token of the sample.
func (v *visitor) json(method, path, body string, out any) answer {
	v.t.Helper()
	a := v.send(method, path, strings.NewReader(body), map[string]string{"Content-Type": "application/json", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if out != nil {
		if err := json.Unmarshal([]byte(a.Body), out); err != nil {
			v.t.Fatalf("%s %s: %v\n%.300s", method, path, err, a.Body)
		}
	}
	return a
}

// has fails when a text is not in the answer. The text is written as a person
// reads it: tags are taken out and entities are written as characters.
func (a answer) has(t testing.TB, status int, texts ...string) answer {
	t.Helper()
	if a.Status != status {
		t.Fatalf("%s: status %d, want %d\n%.400s", a.Path, a.Status, status, a.text())
	}
	page := a.text()
	for _, x := range texts {
		if !strings.Contains(page, x) {
			t.Errorf("%s: %q is not on the page", a.Path, x)
		}
	}
	return a
}

func (a answer) hasNot(t testing.TB, texts ...string) {
	t.Helper()
	page := a.text()
	for _, x := range texts {
		if strings.Contains(page, x) {
			t.Errorf("%s: %q is on the page", a.Path, x)
		}
	}
}

var (
	tagsOf  = regexp.MustCompile(`(?s)<svg.*?</svg>|<[^>]*>`)
	spaces  = regexp.MustCompile(`\s+`)
	hrefs   = regexp.MustCompile(`(?:href|action|src)="([^"]*)"`)
	ids     = regexp.MustCompile(`\sid="([^"]*)"`)
	formTag = regexp.MustCompile(`<form\b[^>]*>`)
	quoted  = regexp.MustCompile(`="[^"]*"`)
	// otherAction is the address of a button that has its own.
	otherAction = regexp.MustCompile(`<button\b[^>]*formaction="([^"]*)"`)
	inFields    = regexp.MustCompile(`(?s)\svalue="[^"]*"|<textarea.*?</textarea>`)
	inline      = regexp.MustCompile(`(?i)<[^>]*\s(style|on[a-z]+)=|<script>|<style`)
	banned      = regexp.MustCompile(`(?i)(?:href|src|action)="\s*javascript:|ZgotmplZ|&lt;no value&gt;|%!|\x{2014}`)
)

func (a answer) text() string {
	s := tagsOf.ReplaceAllString(a.Body, "")
	for _, e := range [][2]string{{"&#39;", "'"}, {"&#34;", `"`}, {"&#43;", "+"}, {"&lt;", "<"}, {"&gt;", ">"}, {"&amp;", "&"}} {
		s = strings.ReplaceAll(s, e[0], e[1])
	}
	return spaces.ReplaceAllString(s, " ")
}

// href finds the address of the first link or form with this start.
func (a answer) href(t *testing.T, start string) string {
	t.Helper()
	for _, m := range hrefs.FindAllStringSubmatch(a.Body, -1) {
		if to := strings.ReplaceAll(m[1], "&amp;", "&"); strings.HasPrefix(to, start) {
			return to
		}
	}
	t.Fatalf("%s: no address begins with %s\n%.600s", a.Path, start, a.text())
	return ""
}

func (a answer) value(t *testing.T, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindStringSubmatch(a.Body)
	if m == nil {
		t.Fatalf("%s: there is no field %s", a.Path, name)
	}
	return strings.ReplaceAll(strings.ReplaceAll(m[1], "&#43;", "+"), "&amp;", "&")
}

// checkPage holds a page to the rules that every page has: no inline script or
// style, no other host, no link that leads nowhere, no id twice, no change with
// GET.
func (v *visitor) checkPage(a answer) {
	v.t.Helper()
	if m := banned.FindString(a.Body) + inline.FindString(quoted.ReplaceAllString(a.Body, `=""`)); m != "" {
		v.t.Errorf("%s has %q", a.Path, m)
	}
	if !strings.Contains(a.Body, demo.Notice) {
		v.t.Errorf("%s does not say that its data is invented", a.Path)
	}
	// What a field holds is what somebody typed. Everything else is visible.
	if i := strings.IndexFunc(inFields.ReplaceAllString(a.Body, ""), func(r rune) bool { return r != '\n' && core.Visible(string(r), 0) != string(r) }); i >= 0 {
		text := inFields.ReplaceAllString(a.Body, "")
		v.t.Errorf("%s has a character that nobody can see: %q", a.Path, text[max(0, i-80):min(len(text), i+20)])
	}
	seen := map[string]bool{}
	for _, m := range ids.FindAllStringSubmatch(a.Body, -1) {
		if seen[m[1]] {
			v.t.Errorf("%s has the id %q twice", a.Path, m[1])
		}
		seen[m[1]] = true
	}
	method := map[string]string{}
	for _, m := range otherAction.FindAllStringSubmatch(a.Body, -1) {
		method[m[1]] = "POST" // a button that sends its form somewhere else
	}
	for _, tag := range formTag.FindAllString(a.Body, -1) {
		if m := hrefs.FindStringSubmatch(tag); m != nil && strings.Contains(tag, `method="post"`) {
			method[m[1]] = "POST"
		}
	}
	for _, m := range hrefs.FindAllStringSubmatch(a.Body, -1) {
		to := strings.ReplaceAll(m[1], "&amp;", "&")
		if strings.HasPrefix(to, "https://") || strings.HasPrefix(to, "http://") || to == "" {
			continue
		}
		if id, ok := strings.CutPrefix(to, "#"); ok {
			if !seen[id] {
				v.t.Errorf("%s has a link to #%s, which is not there", a.Path, id)
			}
			continue
		}
		if !strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "?") {
			v.t.Errorf("%s has the address %q", a.Path, to)
			continue
		}
		if strings.HasPrefix(to, "?") {
			continue
		}
		how := "GET"
		if method[m[1]] != "" {
			how = method[m[1]]
		}
		to, _, _ = strings.Cut(to, "#")
		r := httptest.NewRequest(how, to, nil)
		_, pattern := v.s.mux.Handler(r)
		if pattern == "" {
			v.t.Errorf("%s leads to %s %s, and there is no such route", a.Path, how, to)
		}
		// Nobody is sent to a page that says no.
		if i := slices.IndexFunc(v.s.routes, func(x Route) bool { return x.name() == pattern }); i >= 0 && v.who.Kind != "" && v.s.routes[i].Access.kind == accessRoles && !slices.ContainsFunc(v.s.routes[i].Access.roles, v.who.Roles.Has) {
			v.t.Errorf("%s offers %s %s to %s, whose role may not use it", a.Path, how, to, v.who.Name)
		}
	}
}

// typed is what a field holds. It stays as somebody typed it, or a form that is
// saved without a change would change it.
var typed = regexp.MustCompile(`(?s)\svalue="[^"]*"|<textarea.*?</textarea>`)

// rawHostile returns a part of the hostile text that stands in a page as it is.
func rawHostile(body string) string {
	body = typed.ReplaceAllString(body, "")
	for _, raw := range []string{"<script>alert", "<img src=x", "\u202e", "\x1b", `href="javascript`} {
		if strings.Contains(body, raw) {
			return raw
		}
	}
	return ""
}

// openEverywhere opens pages in seven estates, two of them with hostile text, as
// a viewer, an operator and an admin, and holds each to the rules of all pages.
// pages has the addresses by the person whose role they need.
func openEverywhere(t *testing.T, pages map[string][]string) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Usual, Stale: true}, {Size: demo.Large}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v stale=%v", opts.Size, opts.Hostile, opts.Stale), func(t *testing.T) {
			v := visit(t, opts, "l.costa")
			names := []string{"l.costa", "j.hale", "m.okafor"} // each may do what those before may
			for i, needs := range names {
				for _, path := range pages[needs] {
					for k, name := range names {
						if k > i && opts.Size != demo.Usual {
							continue // once is enough
						}
						v.as(name)
						a := v.get(path)
						sparse := opts.Size != demo.Usual && opts.Size != demo.Large
						switch {
						case k < i && a.Status == 403, k >= i && a.Status == 200, k >= i && sparse && a.Status == 404:
						default:
							t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
						}
						v.checkPage(a)
						if raw := rawHostile(a.Body); raw != "" {
							t.Errorf("%s has the raw text %q", path, raw)
						}
					}
				}
			}
		})
	}
}

// openForAll opens pages that everybody may read in seven estates, and those of
// the review as a reviewer. Hostile text has to come out as text.
func openForAll(t *testing.T, pages, review []string) {
	for _, opts := range []demo.Options{{Size: demo.Empty}, {Size: demo.Small}, {Size: demo.Usual}, {Size: demo.Usual, Stale: true, AllRead: true}, {Size: demo.Large}, {Size: demo.Usual, Hostile: true}, {Size: demo.Large, Hostile: true}} {
		t.Run(fmt.Sprintf("%s hostile=%v stale=%v", opts.Size, opts.Hostile, opts.Stale), func(t *testing.T) {
			v := visit(t, opts, "j.hale")
			names := map[string][]string{"j.hale": pages, "r.lindqvist": review}
			if opts == (demo.Options{Size: demo.Usual}) {
				names["l.costa"], names["m.okafor"] = pages, pages
			}
			for name, list := range names {
				v.as(name)
				for _, path := range list {
					a := v.get(path)
					full := opts.Size == demo.Usual || opts.Size == demo.Large
					switch {
					case a.Status == 200:
					case a.Status == 404 && !full && regexp.MustCompile(`^/(exceptions|review)/`).MatchString(path): // the small estates have neither
					case a.Status == 303 && strings.HasPrefix(a.Header.Get("Location"), "/detections?q=CVE-2026-115506"): // only the large one has version data
						continue
					default:
						t.Errorf("%s as %s: status %d\n%.300s", path, name, a.Status, a.text())
					}
					v.checkPage(a)
					if opts.Hostile {
						for _, raw := range []string{"<script>alert", "<img src=x", `href="javascript`} {
							if strings.Contains(a.Body, raw) {
								t.Errorf("%s has the raw text %q", path, raw)
							}
						}
						// The value of a choice comes back as it was sent, so only
						// what a person sees has the characters made visible.
						if seen := quoted.ReplaceAllString(a.Body, ""); strings.ContainsAny(seen, "\u202e\x1b") {
							t.Errorf("%s shows a control character", path)
						}
					}
				}
			}
		})
	}
}

var (
	inputTag  = regexp.MustCompile(`<input\b[^>]*>`)
	selectTag = regexp.MustCompile(`(?s)<select\b[^>]*\bname="([^"]+)"[^>]*>(.*?)</select>`)
	optionTag = regexp.MustCompile(`<option value="([^"]*)"( selected)?>`)
	areaTag   = regexp.MustCompile(`(?s)<textarea\b[^>]*\bname="([^"]+)"[^>]*>(.*?)</textarea>`)
	attribute = regexp.MustCompile(`\b(name|value|type)="([^"]*)"`)
)

// formOn reads a form from a page as a browser would send it.
func formOn(a answer, action string) url.Values {
	i := strings.Index(a.Body, `action="`+action+`"`)
	if i < 0 {
		return nil
	}
	html, _, _ := strings.Cut(a.Body[i:], "</form>")
	plain := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'", "&#43;", "+", "&amp;", "&")
	out := url.Values{}
	for _, tag := range inputTag.FindAllString(html, -1) {
		at := map[string]string{}
		for _, m := range attribute.FindAllStringSubmatch(tag, -1) {
			at[m[1]] = plain.Replace(m[2])
		}
		if at["name"] != "" && (at["type"] != "checkbox" && at["type"] != "radio" || strings.HasSuffix(tag, " checked>")) {
			out.Add(at["name"], at["value"])
		}
	}
	for _, m := range selectTag.FindAllStringSubmatch(html, -1) {
		options := optionTag.FindAllStringSubmatch(m[2], -1)
		chosen := false
		for _, o := range options {
			if o[2] != "" {
				out.Add(m[1], plain.Replace(o[1]))
				chosen = true
			}
		}
		if !chosen && len(options) > 0 {
			out.Add(m[1], plain.Replace(options[0][1]))
		}
	}
	for _, m := range areaTag.FindAllStringSubmatch(html, -1) {
		out.Add(m[1], plain.Replace(m[2]))
	}
	return out
}

// The smaller promises of the pages, each of which was broken once.

func inOrder(t *testing.T, text string, words ...string) {
	t.Helper()
	at := 0
	for _, w := range words {
		i := strings.Index(text[at:], w)
		if i < 0 {
			t.Errorf("%q does not follow in\n%.600s", w, text)
			return
		}
		at += i + len(w)
	}
}

func httptestRequest() *http.Request { return httptest.NewRequest("GET", "/", nil) }

// extendTo gives an exception a later end, with a reason.
func (v *visitor) extendTo(id, reason string) error {
	return v.s.opts.Services.Exceptions.Extend(demo.With(context.Background(), v.w), v.who, []string{id}, reason, demo.Now.AddDate(0, 2, 0))
}

// walk goes from some pages along every link that stays in their area, in every estate and as
// people with other rights: each link leads somewhere, and each page keeps the rules. This is
// the first test of an area.
func walk(t *testing.T, pages []string, area string) {
	t.Helper()
	inside := regexp.MustCompile(area)
	link := regexp.MustCompile(`<a\b[^>]*href="([^"]+)`)
	for _, tc := range []struct {
		opts  demo.Options
		names []string
		most  int
	}{
		{demo.Options{Size: demo.Empty}, []string{"m.okafor"}, 30},
		{demo.Options{Size: demo.Small}, []string{"m.okafor", "l.costa"}, 50},
		{demo.Options{Size: demo.Usual}, []string{"m.okafor", "j.hale", "l.costa"}, 120},
		{demo.Options{Size: demo.Usual, AllRead: true, Stale: true}, []string{"j.hale"}, 30},
		{demo.Options{Size: demo.Large}, []string{"j.hale"}, 50},
		{demo.Options{Size: demo.Usual, Hostile: true}, []string{"m.okafor"}, 120},
	} {
		t.Run(fmt.Sprintf("%s hostile=%v allread=%v", tc.opts.Size, tc.opts.Hostile, tc.opts.AllRead), func(t *testing.T) {
			v := visit(t, tc.opts, tc.names[0])
			for _, name := range tc.names {
				v.as(name)
				todo, seen, from := slices.Clone(pages), map[string]bool{}, map[string]string{}
				for len(todo) > 0 && len(seen) < tc.most {
					path := todo[0]
					if todo = todo[1:]; seen[path] {
						continue
					}
					seen[path] = true
					a := v.get(path)
					switch {
					case a.Status == 200:
					case a.Status == 303:
						todo = append(todo, a.Header.Get("Location"))
						continue
					case a.Status == 403 && name != "m.okafor" && from[path] == "": // a link to a page that the person may not open is a mistake
						continue
					case a.Status == 404 && tc.opts.Size != demo.Usual && strings.Contains(path, machineOf(demo.LongName)), a.Status == 404 && strings.Contains(path, machineOf("kiosk-lobby-01")):
						continue // not in this estate
					default:
						t.Errorf("%s as %s, from %q: status %d\n%.300s", path, name, from[path], a.Status, a.text())
						continue
					}
					if !strings.HasPrefix(a.Header.Get("Content-Type"), "text/html") {
						continue
					}
					v.checkPage(a)
					if tc.opts.Hostile && strings.Contains(a.Body, "<script>alert(1)") {
						t.Errorf("%s has a hostile text that is no text", path)
					}
					for _, m := range link.FindAllStringSubmatch(a.Body, -1) {
						if to, _, _ := strings.Cut(html.UnescapeString(m[1]), "#"); inside.MatchString(to) && !seen[to] {
							todo = append(todo, to)
							from[to] = path
						}
					}
				}
				if len(seen) < min(len(pages), 5) {
					t.Errorf("only %d pages were opened as %s", len(seen), name)
				}
			}
		})
	}
}

// ownForm are the headers of a form that the console itself has sent, for a test that wants to see
// the answer and not where it leads.
var ownForm = map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"}

// formHaving reads the one of several forms with the same address that has a field.
func formHaving(t *testing.T, a answer, action, field string) url.Values {
	t.Helper()
	for body := a.Body; ; {
		i := strings.Index(body, `action="`+action+`"`)
		if i < 0 {
			t.Fatalf("%s: no form for %s has the field %s", a.Path, action, field)
		}
		if out := formOn(answer{Body: body[i:]}, action); out.Has(field) {
			return out
		}
		body = body[i+10:]
	}
}

// keptForm reads the form that waits behind the question for the password, and answers it.
func keptForm(ask answer, password string) url.Values {
	out := formOn(ask, "/reauth")
	out.Set("pw", password)
	return out
}

// audit is every entry of the audit log, the newest first.
func (v *visitor) audit(t *testing.T) []core.AuditEntry {
	t.Helper()
	p := core.Principal{Kind: core.KindUser, UserID: "test", Roles: core.Roles{core.RoleAdmin}}
	var out []core.AuditEntry
	page := core.Page{Limit: core.MaxPageSize}
	for {
		list, err := v.s.opts.Services.Audit.List(demo.With(t.Context(), v.w), p, core.AuditFilter{}, page)
		if err != nil {
			t.Fatal(err)
		}
		if out = append(out, list.Items...); list.Next == "" {
			return out
		}
		page.Cursor = list.Next
	}
}
