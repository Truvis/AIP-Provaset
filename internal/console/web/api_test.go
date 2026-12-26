package web

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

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
			if r, ok := routes["GET "+path]; !ok || r.Handler == nil {
				t.Errorf("%s names %s, and there is no such page", file, m[1])
			}
		}
	}
	if n < 45 {
		t.Errorf("only %d addresses were found", n)
	}
}

// TestSelections: nothing selected never means everything. The forms of the
// pages have their own test: TestNothingSelected.
func TestSelections(t *testing.T) {
	empty := ""
	if _, err := (SelectionBody{}).findings(); err == nil {
		t.Error("an API call that names nothing is accepted")
	}
	if _, err := (SelectionBody{}).machines(); err == nil {
		t.Error("an API call that names no machine is accepted")
	}
	if _, err := (SelectionBody{IDs: []string{"a"}, Filter: &empty}).machines(); err == nil {
		t.Error("ids and a filter together are accepted")
	}
	if sel, err := (SelectionBody{Filter: &empty}).machines(); err != nil || sel.Filter == nil {
		t.Errorf("%+v, %v", sel, err)
	}
	good := "?state=open&sort=due&cursor=abc"
	if sel, err := (SelectionBody{Filter: &good}).findings(); err != nil || len(sel.Filter.States) != 1 || sel.Filter.States[0] != core.FindingOpen {
		t.Errorf("%+v, %v", sel, err)
	}
	for _, bad := range []string{"%zz", "stat=open", "state=opened"} {
		if _, err := (SelectionBody{Filter: &bad}).findings(); err == nil {
			t.Errorf("the filter %q is accepted", bad)
		}
	}
	tooMany := make([]string, core.MaxSelection+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	if _, err := (SelectionBody{IDs: tooMany}).findings(); err == nil {
		t.Error("too many ids are accepted")
	}
}

// TestTimeOf reads the times of the API. A day means its end.
func TestTimeOf(t *testing.T) {
	for in, want := range map[string]string{"2026-12-25": "2026-12-25T23:59:59Z", "2026-12-25T17:00:00+02:00": "2026-12-25T15:00:00Z", "": "0001-01-01T00:00:00Z"} {
		if got, err := timeOf("due_at", in); err != nil || got.Format(time.RFC3339) != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"tomorrow", "2026-13-01", "25.12.2026"} {
		if _, err := timeOf("due_at", bad); core.AsError(err) == nil || core.AsError(err).Field != "due_at" {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// TestFailedDownload: a download that did not begin is an error page and not a
// file with an error page in it.
func TestFailedDownload(t *testing.T) {
	f := failing(t, func(w http.ResponseWriter, r *Request) error {
		w.Header().Set("Content-Disposition", `attachment; filename="audit.csv"`)
		w.Header().Set("Content-Type", "text/csv")
		return core.Internal(errors.New("no disk"))
	})
	resp := f.do(req{path: "/", session: "viewer"})
	if resp.StatusCode != 500 || resp.Header.Get("Content-Disposition") != "" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("%d %v", resp.StatusCode, resp.Header)
	}
}
