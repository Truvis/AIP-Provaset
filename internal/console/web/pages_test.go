package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// TestPageExamples holds testdata/pages against the types of pages.go: every
// page has an example, an example has no field that the type does not know, and
// nothing is lost on the way through the type. A page that has a template
// already must show every example.
//
// TestEveryRoute in internal/console writes the files from real answers.
func TestPageExamples(t *testing.T) {
	files, err := filepath.Glob("testdata/pages/*.json")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, nil)
	seen := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var page struct {
			Page, Title, Notice string
			Data                json.RawMessage
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		name, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(file), ".json"), ".")
		if name != page.Page || pageTypes[name] == nil {
			t.Errorf("%s has an example of the page %q", file, page.Page)
			continue
		}
		data := reflect.New(pageTypes[name])
		dec := json.NewDecoder(bytes.NewReader(page.Data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(data.Interface()); err != nil {
			t.Errorf("%s does not fit %s: %v", file, pageTypes[name], err)
			continue
		}
		again, err := json.Marshal(data.Interface())
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if json.Unmarshal(page.Data, &a) != nil || json.Unmarshal(again, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s says something else after a way through %s. Write the examples again", file, pageTypes[name])
		}
		seen[name] = true
		if s.templates[name] == nil {
			continue
		}
		r := &Request{Request: httptest.NewRequest("GET", "/", nil), ID: core.NewID(), Now: now, Principal: core.Principal{Kind: core.KindUser, UserID: "x", Name: "anna", Roles: core.Roles{core.RoleAdmin}}}
		if err := s.Render(httptest.NewRecorder(), r, 200, name, page.Title, data.Elem().Interface()); err != nil {
			t.Errorf("the template of %s cannot show %s: %v", name, file, core.AsError(err).Err)
		}
	}
	for name := range pageTypes {
		if !seen[name] && name != "error" {
			t.Errorf("the page %s has no example", name)
		}
	}
	if len(files) < 60 {
		t.Errorf("only %d examples", len(files))
	}
}

// TestPagesOfTheContract: every address that CONSOLE.md section 9 and decision
// U15 of CONSOLE_UI.md name has a page.
func TestPagesOfTheContract(t *testing.T) {
	routes := map[string]Route{}
	for _, r := range newServer(t, nil).Routes() {
		routes[r.name()] = r
	}
	n := 0
	for file, begin := range map[string]string{"CONSOLE.md": "## 9. Pages\n", "CONSOLE_UI.md": "| U15 |"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", file))
		if err != nil {
			t.Fatal(err)
		}
		_, text, ok := strings.Cut(string(data), begin)
		if !ok {
			t.Fatalf("%s has no %q", file, begin)
		}
		text, _, _ = strings.Cut(strings.TrimLeft(text, "\n"), "\n")
		for _, m := range regexp.MustCompile("`(/[^`]*)`").FindAllStringSubmatch(text, -1) {
			path := m[1]
			if path == "/" {
				path = "/{$}"
			}
			n++
			if r, ok := routes["GET "+path]; !ok || r.Page == "" || r.Handler == nil {
				t.Errorf("%s names %s, and there is no such page", file, m[1])
			}
		}
	}
	if n < 45 {
		t.Errorf("only %d addresses were found", n)
	}
}

// TestFormsAndPages: every form and every page of the table can be read and
// shown again, and a field of a form that holds a secret never comes back.
func TestFormsAndPages(t *testing.T) {
	secretNames := []string{"password", "repeat", "current", "new", "token", "code", "private_key", "passphrase", "secret"}
	for _, r := range newServer(t, nil).Routes() {
		if r.API() || r.Method != post {
			continue
		}
		if r.Form == nil {
			t.Errorf("%s has no form struct", r.name())
			continue
		}
		into := reflect.New(reflect.TypeOf(r.Form))
		body := url.Values{}
		for f := range fields(into.Elem().Type()) {
			name := f.Tag.Get("form")
			secret := f.Type == reflect.TypeFor[Secret]()
			if secret != slices.Contains(secretNames, name) {
				t.Errorf("%s: the field %s is a %s", r.name(), name, f.Type)
			}
			if secret {
				body.Set(name, "do not repeat this")
			}
		}
		hr := httptest.NewRequest("POST", "/", strings.NewReader(body.Encode()))
		hr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := readForm(&Request{Request: hr}, into.Interface()); err != nil {
			t.Errorf("%s: %v", r.name(), err)
		}
		if text, err := json.Marshal(into.Interface()); err != nil || bytes.Contains(text, []byte("repeat this")) {
			t.Errorf("%s sends a secret back: %s, %v", r.name(), text, err)
		}
	}
}

// TestSecret: the type itself never gives its text away, wherever it lands.
func TestSecret(t *testing.T) {
	v := struct{ Password Secret }{"do not repeat this"}
	data, err := json.Marshal(v)
	if err != nil || string(data) != `{"Password":""}` {
		t.Errorf("%s, %v", data, err)
	}
	var page strings.Builder
	if err := template.Must(template.New("").Parse(`<input value="{{.Password}}">{{.}}`)).Execute(&page, v); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{page.String(), fmt.Sprint(v), fmt.Sprintf("%+v %#v %q %s", v, v, v.Password, v.Password)} {
		if strings.Contains(text, "repeat") {
			t.Errorf("the secret is in %q", text)
		}
	}
	if string(v.Password) != "do not repeat this" {
		t.Error("the service does not get the text")
	}
}

// fields walks the fields of a form struct, embedded ones too.
func fields(t reflect.Type) func(func(reflect.StructField) bool) {
	return func(yield func(reflect.StructField) bool) {
		for i := range t.NumField() {
			f := t.Field(i)
			if f.Anonymous {
				for g := range fields(f.Type) {
					if !yield(g) {
						return
					}
				}
			} else if f.Tag.Get("form") != "" && !yield(f) {
				return
			}
		}
	}
}

type everyKind struct {
	Selection
	Text   string   `form:"text"`
	Hidden Secret   `form:"hidden"`
	Day    Date     `form:"day"`
	On     bool     `form:"on"`
	Number int      `form:"number"`
	Many   []string `form:"many"`
	Ports  []int    `form:"ports"`
	Maybe  *string  `form:"maybe"`
	File   *Upload  `form:"file"`
}

func TestReadForm(t *testing.T) {
	read := func(contentType, body string) (everyKind, error) {
		hr := httptest.NewRequest("POST", "/?text=from+the+address", strings.NewReader(body))
		hr.Header.Set("Content-Type", contentType)
		var f everyKind
		err := readForm(&Request{Request: hr}, &f)
		return f, err
	}
	const encoded = "application/x-www-form-urlencoded"
	f, err := read(encoded, "ids=a&ids=b&text=+x&hidden=s3&day=2026-12-25&on=1&number=+7&many=&many=y&ports=22&ports=443&maybe=")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.IDs, []string{"a", "b"}) || f.Text != " x" || string(f.Hidden) != "s3" || !f.Day.End().Equal(time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)) || !f.On || f.Number != 7 ||
		!slices.Equal(f.Many, []string{"", "y"}) || !slices.Equal(f.Ports, []int{22, 443}) || f.Maybe == nil || *f.Maybe != "" || f.File != nil {
		t.Errorf("%+v", f)
	}
	if f, err := read(encoded, ""); err != nil || f.Text != "" || f.Maybe != nil || !f.Day.End().IsZero() {
		t.Errorf("an empty form: %+v, %v. The address must not fill a form", f, err)
	}
	// Every problem at once, and what could be read is kept.
	f, err = read(encoded, "text=a&text=b&day=2026-02-31&on=perhaps&number=many&ports=22&ports=x&unknown=1&many=kept")
	e := core.AsError(err)
	var in []string
	for _, x := range e.FieldErrors() {
		in = append(in, x.Field)
	}
	if e.Code != core.CodeInvalid || !slices.Equal(in, []string{"text", "day", "on", "number", "ports", ""}) || !slices.Equal(f.Many, []string{"kept"}) || f.Day != "2026-02-31" {
		t.Errorf("%v %+v", in, f)
	}
	for _, day := range []string{"25.12.2026", "2026-1-2", "2026-12-25T00:00:00Z", "26-12-25"} {
		if _, err := read(encoded, url.Values{"day": {day}}.Encode()); err == nil {
			t.Errorf("the day %q is accepted", day)
		}
	}
	if _, err := read(encoded, "a=%zz"); core.AsError(err) == nil || core.AsError(err).Code != core.CodeInvalid {
		t.Errorf("a broken form: %v", err)
	}
	if _, err := read("multipart/form-data; boundary=x", "nonsense"); core.AsError(err) == nil || core.AsError(err).Code != core.CodeInvalid {
		t.Errorf("a broken form with files: %v", err)
	}
	// A file.
	var b bytes.Buffer
	parts := multipart.NewWriter(&b)
	w, _ := parts.CreateFormFile("file", "../../etc/\u202epasswd")
	io.WriteString(w, "content")
	parts.WriteField("text", "next to it")
	parts.Close()
	if f, err = read(parts.FormDataContentType(), b.String()); err != nil || f.File == nil || string(f.File.Data) != "content" || strings.Contains(f.File.Name, "\u202e") || strings.Contains(f.File.Name, "/") || f.Text != "next to it" {
		t.Errorf("%+v, %v", f.File, err)
	}
	b.Reset()
	parts = multipart.NewWriter(&b)
	parts.CreateFormFile("other", "x")
	parts.Close()
	if _, err = read(parts.FormDataContentType(), b.String()); err == nil {
		t.Error("a file that the form does not know is accepted")
	}
}

// TestSelections: nothing selected never means everything.
func TestSelections(t *testing.T) {
	if _, err := (Selection{}).findings(); err == nil {
		t.Error("an empty selection of findings is accepted")
	}
	if _, err := (Selection{Filter: "tag=web"}).machines(); err == nil {
		t.Error("a filter of machines without the choice \"all\" is accepted")
	}
	if _, err := (Selection{Filter: "state=open"}).findings(); err == nil {
		t.Error("a filter of findings without the choice \"all\" is accepted")
	}
	if sel, err := (Selection{All: true}).findings(); err != nil || sel.Filter == nil {
		t.Errorf("%+v, %v", sel, err)
	}
	if sel, err := (Selection{All: true, IDs: []string{"x"}, Filter: "?state=open&sort=due&cursor=abc"}).findings(); err != nil || len(sel.IDs) != 0 || !slices.Equal(sel.Filter.States, []core.FindingState{core.FindingOpen}) {
		t.Errorf("%+v, %v", sel, err)
	}
	for _, bad := range []string{"%zz", "stat=open", "state=opened"} {
		if _, err := (Selection{All: true, Filter: bad}).findings(); err == nil {
			t.Errorf("the filter %q is accepted", bad)
		}
	}
	empty := ""
	if _, err := (SelectionBody{}).findings(); err == nil {
		t.Error("an API call that names nothing is accepted")
	}
	if _, err := (SelectionBody{IDs: []string{"a"}, Filter: &empty}).machines(); err == nil {
		t.Error("ids and a filter together are accepted")
	}
	if sel, err := (SelectionBody{Filter: &empty}).machines(); err != nil || sel.Filter == nil {
		t.Errorf("%+v, %v", sel, err)
	}
	var tooMany []string
	for range core.MaxSelection + 1 {
		tooMany = append(tooMany, "x")
	}
	if _, err := (Selection{IDs: tooMany}).findings(); err == nil {
		t.Error("too many ids are accepted")
	}
}

// TestNotice: a sentence is shown once, and nobody can write one.
func TestNotice(t *testing.T) {
	for _, x := range []struct {
		code string
		n    int
		want string
	}{
		{"findings_changed", 1, "1 finding is changed."}, {"findings_changed", 25, "25 findings are changed."}, {"findings_changed", 0, "0 findings are changed."},
		{"machine_saved", 3, "The machine is saved."}, {"<b>", 1, ""}, {"machine_saved", -1, ""},
	} {
		w := httptest.NewRecorder()
		setNotice(w, x.code, x.n)
		r := httptest.NewRequest("GET", "/", nil)
		for _, c := range w.Result().Cookies() {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
				t.Errorf("the cookie %+v", c)
			}
			r.AddCookie(c)
		}
		w = httptest.NewRecorder()
		if got := takeNotice(w, &Request{Request: r}); got != x.want {
			t.Errorf("%s %d: %q, want %q", x.code, x.n, got, x.want)
		}
		if c := w.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
			t.Errorf("the notice is not removed: %v", c)
		}
	}
	for code, text := range notices {
		if text[0] == "" || strings.Contains(text[0], "%") || text[1] != "" && !strings.Contains(text[1], "%d") {
			t.Errorf("%s: %q", code, text)
		}
	}
}

// TestReturnToThePage: the next page is one of this console.
func TestReturnToThePage(t *testing.T) {
	for next, want := range map[string]string{"": "/else", "/findings?state=open": "/findings?state=open", "//evil.example.com": "/else", "https://evil.example.com/": "/else", "/login": "/else", "javascript:alert(1)": "/else"} {
		if got := back(next, "/else"); got != want {
			t.Errorf("back(%q) = %q", next, got)
		}
	}
}

// TestDueDatesTable: what the table can show survives the way there and back,
// and a rule without a cell is not dropped in silence.
func TestDueDatesTable(t *testing.T) {
	f, fits := dueDatesForm(core.SuggestedTargets())
	if !fits || f.KevAll != "14" || f.LowAll != "180" || f.HighInternet != "" {
		t.Errorf("%+v %v", f, fits)
	}
	f.HighInternet, f.MediumHigh = "7", "45"
	rules, err := f.rules()
	if err != nil || len(rules) != 7 {
		t.Fatalf("%+v, %v", rules, err)
	}
	policy := core.TargetPolicy{Rules: rules}
	if err := policy.Check(); err != nil {
		t.Error(err)
	}
	if again, fits := dueDatesForm(rules); !fits || again != f {
		t.Errorf("%+v", again)
	}
	if _, fits := dueDatesForm([]core.TargetRule{{Name: "x", Days: 3, Verdicts: []model.Verdict{model.VerdictExposed}}}); fits {
		t.Error("a rule that the table has no cell for is not noticed")
	}
	if _, err := (&DueDatesForm{KevAll: "0", LowAll: "soon"}).rules(); len(core.AsError(err).FieldErrors()) != 2 {
		t.Errorf("%v", err)
	}
}

// TestRender: a page gets data of its own type only, a page without a
// template says so, and PageDataType gets the data with the checks of the
// route in front of it.
func TestRender(t *testing.T) {
	f := newServer(t, nil)
	r := &Request{Request: httptest.NewRequest("GET", "/", nil), Now: now}
	if err := f.Render(httptest.NewRecorder(), r, 200, "machines", "t", ScansPage{}); err == nil || core.AsError(err).Code != core.CodeInternal {
		t.Errorf("data of another page: %v", err)
	}
	if err := f.Render(httptest.NewRecorder(), r, 200, "nothing", "t", ScansPage{}); err == nil {
		t.Error("a page that nobody knows")
	}
	f.templates = nil
	if err := f.Render(httptest.NewRecorder(), r, 200, "scans", "t", ScansPage{}); err == nil || core.AsError(err).Code != core.CodeNotImplemented {
		t.Errorf("a page without a template: %v", err)
	}
	r.Header.Set("Accept", PageDataType)
	w := httptest.NewRecorder()
	if err := f.Render(w, r, 200, "scans", "t", ScansPage{Scans: []core.Scan{}}); err != nil || w.Body.String() != `{"page":"scans","title":"t","data":{"filter":null,"scans":[]}}`+"\n" {
		t.Errorf("%s, %v", w.Body, err)
	}
	// A browser says what it likes, and still gets a page.
	for _, accept := range []string{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "*/*", "application/json", ""} {
		r.Header.Set("Accept", accept)
		if err := f.Render(httptest.NewRecorder(), r, 200, "scans", "t", ScansPage{}); err == nil { // without a template it is an error
			t.Errorf("Accept: %s gets the data of the page", accept)
		}
	}
	f = newServer(t, nil)
	resp := f.do(req{path: "/machines", header: map[string]string{"Accept": PageDataType}})
	if resp.StatusCode != 401 || resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("without a session: %d %v", resp.StatusCode, resp.Header)
	}
	if resp = f.do(req{path: "/settings/users", session: "viewer", header: map[string]string{"Accept": PageDataType}}); resp.StatusCode != 403 {
		t.Errorf("without the role: %d", resp.StatusCode)
	}
}

// TestFailedDownload: a download that did not begin is an error page and not a
// file with an error page in it.
func TestFailedDownload(t *testing.T) {
	var f *fixture
	f = failing(t, func(w http.ResponseWriter, r *Request) error {
		f.download(w, "audit.csv", "text/csv")
		return core.Internal(errors.New("no disk"))
	})
	resp := f.do(req{path: "/", session: "viewer"})
	if resp.StatusCode != 500 || resp.Header.Get("Content-Disposition") != "" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("%d %v", resp.StatusCode, resp.Header)
	}
}

// TestReportForm: a definition survives the way through the form, and the last
// day that somebody picks is part of the period.
func TestReportForm(t *testing.T) {
	f := ReportDefinitionForm{Type: "changes", Title: " Month ", Covers: "tags", Tags: []string{"web"}, Machines: []string{"left over"}, Period: "dates", From: "2026-12-01", To: "2026-12-24", Days: 9, Formats: []string{"pdf"}, Zone: "UTC"}
	d, err := f.definition()
	if err != nil {
		t.Fatal(err)
	}
	if d.Title != "Month" || d.Scope.Machines != nil || !slices.Equal(d.Scope.Tags, []string{"web"}) || d.Period.Days != 0 || d.Period.From.Format(time.RFC3339) != "2026-12-01T00:00:00Z" || d.Period.To.Format(time.RFC3339) != "2026-12-25T00:00:00Z" {
		t.Errorf("%+v", d)
	}
	back := definitionForm(d)
	if back.From != "2026-12-01" || back.To != "2026-12-24" || back.Covers != "tags" {
		t.Errorf("%+v", back)
	}
	if again, err := back.definition(); err != nil || !reflect.DeepEqual(again, d) {
		t.Errorf("%+v, %v", again, err)
	}
	for _, covers := range []string{"machines", "owners", "everything"} {
		f.Covers = covers
		if f.Machines = nil; covers == "everything" {
			f.Machines = []string{"x"}
		}
		if _, err := f.definition(); core.AsError(err) == nil || core.AsError(err).Field != "covers" {
			t.Errorf("a report that covers %q and names nothing: %v", covers, err)
		}
	}
}

// TestMoment reads the times of the API.
func TestMoment(t *testing.T) {
	for in, want := range map[string]string{"2026-12-25": "2026-12-25T23:59:59Z", "2026-12-25T17:00:00+02:00": "2026-12-25T15:00:00Z", "": "0001-01-01T00:00:00Z"} {
		if got, err := moment("due_at", in); err != nil || got.Format(time.RFC3339) != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"tomorrow", "2026-13-01", "25.12.2026"} {
		if _, err := moment("due_at", bad); core.AsError(err) == nil || core.AsError(err).Field != "due_at" {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
