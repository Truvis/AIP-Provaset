package web

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// partOf renders one partial.
func partOf(t *testing.T, s *Server, name string, data any) string {
	t.Helper()
	page, err := s.templates["error"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := page.ExecuteTemplate(&b, name, data); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b.String()
}

var (
	addresses = regexp.MustCompile(`(href|action|src)="[^"]*"`)
	entities  = strings.NewReplacer("&#43;", "+", "&#x27;", "'", "&#39;", "'")
)

// level takes out what differs between a page of the design and one of the
// console: addresses, the method of a form and the way an entity is written.
func level(s string) string {
	return entities.Replace(strings.ReplaceAll(addresses.ReplaceAllString(s, `$1=""`), ` method="get"`, ` method="post"`))
}

// TestPartsAreTheDesign renders every component that my pages do not use and
// looks for the same markup in the pages of the design.
func TestPartsAreTheDesign(t *testing.T) {
	s := newServer(t, nil).Server
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	at := func(d, h int) time.Time { return time.Date(2026, 12, d, h, 0, 0, 0, time.UTC) }
	account := newCommand("sudo useradd --create-home --shell /bin/sh provaset\nsudo usermod --password '*' provaset")
	days := weekdays(NewForm(map[string][]string{"day": {"mon", "tue", "wed", "thu", "fri"}}))
	for _, x := range []struct {
		name   string
		data   any
		design string
	}{
		{"tabs", Tabs{"Parts of this machine", []Tab{{Text: "Findings", N: 3}, {Text: "Access", Current: true}, {Text: "Scans"}, {Text: "Settings"}}}, "machine-access.html"},
		{"steps", []Step{{Text: "Address", Sub: "10.30.0.13, port 22", Href: "/", Done: true}, {Text: "Key", Sub: "database", Href: "/", Done: true}, {Text: "Identity", Sub: "Compare the host key", Current: true}, {Text: "Access check", Sub: "See what can be read"}, {Text: "First scan", Sub: "Get the first answer"}}, "machine-new-identity.html"},
		{"todo", []Task{{Text: "Create the account. The star means that no password fits, so only the key can log in.", Command: &account}}, "machine-new-key.html"},
		{"points", points("check", "The list of installed packages", "Which services run and which ports are open", "Settings that decide whether a flaw can be used"), "overview-none.html"},
		{"work", Work{ID: "state", Lead: "5 of 8 are done.", Text: "2 can be read again. Started 07:41 UTC.", Running: true, Reload: "/", Done: 5, Total: 8, Label: "Machines checked"}, "access-checking.html"},
		{"week", newWeek(at(25, 0).In(time.UTC), []time.Time{at(26, 5), at(27, 5), at(28, 5), at(29, 5), at(30, 5), at(31, 5)}), "schedules.html"},
		{"next-runs", nextRuns(berlin, []time.Time{at(25, 11), at(28, 11), at(29, 11), at(30, 11), at(31, 11)}), "schedule-new.html"},
		{"weekdays", days, "schedule-new.html"},
		{"question", Question{ID: "rows", Text: "Each row matches its feed today: package, release, fixed version, status.", Hint: "Open the sources of the rows you doubt. Each link leads to the entry.", Answer: "yes"}, "review-item.html"},
		{"toc", []Chapter{{Text: "About this report", Fixed: true}, {Text: "The answer", Size: "1 sentence"}, {Text: "Do this first", Size: "5 updates"}}, "report-new.html"},
		{"order", []Section{{Text: "About this report", Sub: "Time, scope, machines, findings left out, content. Always the first section", Fixed: true}, {Value: "answer", Text: "The answer", Sub: "One sentence and four numbers", On: true, First: true}}, "report-new.html"},
		{"swatch", swatch("#0A6B80"), "report-templates.html"},
		{"codes", []string{"7hqk-m2vd", "x9tb-4wzn", "c3rf-p8ju", "n6gy-e5la", "k4sd-t7mx", "w2pv-9bqe", "f8ja-r3hc", "u5nz-6ykt", "b7le-d4gw", "s9mc-x2rp"}, "account-recovery.html"},
		{"prints", []Print{{Name: "Trusted key", Sub: "approved on 3 September by j.hale, last seen on 16 December", Key: fingerprintBlocks("SHA256:yjENBxoCkDiT94gw5dKL/3XB1iX1CnRNFWlUPl6F5Ug")}}, "host-key-changed.html"},
		{"mark", scanMark(core.ScanCompletedWithErrors, 6), "scans.html"}, {"mark", scanMark(core.ScanInterrupted, 0), "scans.html"}, {"mark", scanMark(core.ScanCancelled, 0), "scans.html"}, {"mark", scanMark(core.ScanRunning, 0), "scans.html"},
	} {
		design, err := os.ReadFile(filepath.Join("..", "..", "..", "design", "first", x.design))
		if err != nil {
			t.Fatal(err)
		}
		got := level(partOf(t, s, x.name, x.data))
		// A list of the design can go on after what the test gave.
		for _, end := range []string{"</ol>", "</dl>", "</ul>", "</div>", `</div></div><progress value="5" max="8" aria-label="Machines checked">5 of 8</progress>`} {
			got = strings.TrimSuffix(got, end)
		}
		if !strings.Contains(level(string(design)), got) {
			t.Errorf("%s is not in %s:\n%s", x.name, x.design, got)
		}
	}
	if w := newWeek(time.Date(2026, 10, 24, 0, 0, 0, 0, berlin), []time.Time{time.Date(2026, 10, 26, 12, 0, 0, 0, berlin), time.Date(2026, 11, 24, 12, 0, 0, 0, berlin)}); len(w.Runs) != 1 || w.Runs[0] != "60" {
		t.Errorf("a day after the change of the clock stands at %v, want 60", w.Runs)
	}
	if swatch(`red" onload="x`) != "#000000" {
		t.Error("a colour that is none came through")
	}
	partOf(t, s, "strip", Strip{Label: "The last 30 nightly scans: 30 read as before", Class: "nights", Ticks: []Tick{{Title: "26 Nov: read as before"}}})
	partOf(t, s, "ticks-key", []TickKey{{Class: "x", Text: "Exposed", N: 3, Counted: true}})
}
