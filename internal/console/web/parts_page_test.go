package web

import (
	"bytes"
	"io/fs"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// partsSample has the data of every part in every state.
func partsSample() map[string]any {
	now := demo.Now
	counts := core.SeverityCounts{Critical: 2, High: 11, Medium: 14, Low: 5, Info: 3}
	form := NewForm(url.Values{"name": {"web-01"}, "pw": {"secret"}, "note": {"<b>kept</b>"}, "owner": {"web"}}).Stored(url.Values{"name": {"web-01"}}, []Shared{{Key: "name"}})
	form.Name("name", "name", "the name")
	form.Name("pw", "password", "the password")
	form.Refuse(&core.Error{Code: core.CodeInvalid, Message: "Two fields need a look.", Fields: []core.FieldError{{Field: "name", Message: "This name is taken."}, {Field: "password", Message: "The password is too short."}}})
	condition := func(state core.ConditionState, proven bool, word core.Answer, needs, read string) core.AppliesCondition {
		return core.AppliesCondition{State: state, Proven: proven, Word: word, Needs: needs, Read: read, Code: read != "" && !strings.Contains(read, "could")}
	}
	version := condition(core.ConditionThere, false, "", "The fix is missing", "1:9.2p1-2+deb12u2")
	protects := condition(core.ConditionNotThere, true, core.AnswerProtected, "A login has a time limit", "LoginGraceTime 0")
	protects.Keep = "LoginGraceTime 0"
	unread := condition(core.ConditionNotRead, false, "", "Logins with GSSAPI are on", "/etc/ssh/sshd_config could not be opened")
	unread.Command = "sudo setfacl -m u:provaset:r /etc/ssh/sshd_config"
	var weeks []core.VulnWeek
	for i := range 12 {
		weeks = append(weeks, core.VulnWeek{Day: core.DayOf(now.AddDate(0, 0, 7*(i-11))), Severities: core.SeverityCounts{Critical: 12 - i, High: 20 - i, Medium: 27 - i, Low: 9, Info: 5, NotRated: i % 3}})
	}
	here := listQuery{path: "/vulnerabilities", q: url.Values{"sev": {"high"}, "ans": {"yes", "only_if"}}}
	filters := Filters{Action: "#", Lead: "Machines with", Find: &Find{"in", "ssh"}, Chips: here.sevChips(core.SeverityCounts{High: 11, NotRated: 4}, rated...), Clear: "#",
		Groups: []FilterGroup{here.group("Applies", "ans", [2]string{"yes", "Yes"}, [2]string{"not_checked", "Not checked"}, [2]string{"only_if", "Only if"})}, Keep: []Hidden{{"sev", "high"}}}
	filters.Tokens = here.tokens(filters.Groups)
	filters.N = len(filters.Tokens)
	waiting := newScale(counts, "/vulnerabilities?sev=")
	waiting.Outline = true
	mid := newScale(counts, "")
	mid.Waiting, mid.WaitingWord = 50, "Waiting"
	return map[string]any{
		"Levels": append(model.Levels(), model.LevelUnknown), "Answers": core.Answers(), "Who": []Who{{Name: "T. Nakamura"}, {Name: "Back office", Part: "2 of 48 machines"}, {}},
		"Scales": []Scale{newScale(counts, ""), newScale(core.SeverityCounts{}, "")}, "Mid": mid, "Fives": []Scale{newScale(counts, "/vulnerabilities?sev="), waiting},
		"Results": []Result{{Icon: "scans", Lead: "Scanning log-01", Text: "Reads software", Bar: true, Percent: 38}, {Icon: "alert", Lead: "Still 6.12.90: the update is not installed yet", Text: "Scanned today, 14:06"},
			{Icon: "check", Tone: "ok", Lead: "Fixed today, 14:06", Text: "log-01 runs 6.12.122"}, {Icon: "alert", Lead: "log-01 was not scanned: the login was refused", Href: "#", Link: "Repair the login"}},
		"Facts":    []Pair{{Name: "System", Text: "Debian 13"}, {Name: "Kernel", Text: "6.12.122", Mono: true}, {Name: "Software", Text: "363 packages", Href: "#"}, {Name: "Owner", Text: "Nobody", None: true}, {Name: "Containers", Text: "4", Sub: "not scanned"}},
		"Commands": []Command{newCommand("sudo apt-get update\nsudo apt-get install --only-upgrade openssh-client openssh-server openssh-sftp-server linux-image-amd64"), newCommand("sudo reboot")}, "Reboot": newCommand("sudo reboot"),
		"Form": form, "Fields": []Field{form.Field(Field{ID: "name", Label: "Name", Required: true, MaxLength: 100}), form.Field(Field{ID: "pw", Label: "Password", Type: "password"}), form.Field(Field{ID: "note", Label: "Note", Type: "area", Rows: 2, Hint: "Everybody reads it."}),
			form.Field(Field{ID: "owner", Label: "Owner", Type: "select", Options: []Option{{Value: "", Text: "Nobody"}, {Value: "web", Text: "Web"}}}), form.Field(Field{ID: "due", Label: "Due", Type: "date"}), form.Field(Field{ID: "team", Label: "Team", Suggest: []string{"Web", "Data"}})},
		"Conditions": []Conditions{newConditions("app-02", core.AnswerOfLines([]core.AppliesCondition{version, condition(core.ConditionThere, false, "", "sshd waits for logins", "Port 22"), protects})),
			newConditions("db-01", core.AnswerOfLines([]core.AppliesCondition{version, unread})), newConditions("pc-17", core.AnswerOfLines([]core.AppliesCondition{version, condition(core.ConditionNotThere, true, core.AnswerNotInUse, "A program uses it", "Not running"), condition(core.ConditionPerson, false, "", "Somebody unpacks a strange archive", ""), condition(core.ConditionNotThere, false, core.AnswerProtected, "No setting stands in the way", "UsePAM no")}))},
		"Tried": triedRows(now, []model.Tried{{Title: "Does sshd take compressed packets?", Result: model.TryOpen, Text: "sshd offers compression", At: now, Flaws: []string{"CVE-2026-106585"}, Repeat: "ssh -vv -o Compression=yes web-01 true"},
			{Title: "Does the web server offer HTTP/2?", Result: model.TryShut, Text: "The server did not agree to HTTP/2", At: now, Reviewed: true, Flaws: []string{"CVE-2023-44487", "CVE-2023-44488"}}, {Title: "Does the kernel let an ordinary account use io_uring?", Result: model.TryNotChecked, Reason: "the machine has neither perl nor python"}}, ""),
		"Split": newSplit(core.AnswerCounts{Yes: 1756, NotChecked: 534, OnlyIf: 210, Protected: 138, NotInUse: 5549}, func(core.Answer) string { return "#" }, []core.Answer{core.AnswerYes}), "Filters": filters, "Foot": PageOf{From: 26, To: 50, Total: 1178, Back: "#", Next: "#"},
		"Start": Empty{Icon: "machines", Head: "Add your first machine", Text: "Linux, Windows, a network device or a VMware host.", Actions: []Button{{Href: "#", Text: "Add a machine", Icon: "plus", Main: true}, {Href: "#", Text: "Look in the network", Icon: "net"}}},
		"Fail":  Empty{Head: "The list could not be read", Text: "Nothing was changed.", Actions: []Button{{Href: "#", Text: "Try again", Icon: "again", Small: true}}}, "First": FirstScan{Lead: "The first scan runs", Text: "log-01, started today, 14:22", Percent: 54, Stages: stagesOf(3)}, "Plot": newPlot(now, weeks),
	}
}

// TestPartsPage makes the page of the parts, holds it to the rules of every page, and sees to it
// that no part is missing on it. With PROVASET_PARTS=dir it writes the page and its files there.
func TestPartsPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	page, err := os.ReadFile("testdata/parts/page.html")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"templates/areas/parts/parts.html": &fstest.MapFile{Data: page}}
	if err := fs.WalkDir(templateFiles, "templates", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(templateFiles, name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if v.s.templates, err = v.s.loadTemplates(files); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := &Request{Request: httptest.NewRequest("GET", "/vulnerabilities", nil), Principal: v.who, Now: demo.Now}
	r.Request = r.WithContext(demo.With(t.Context(), v.w))
	if err := v.s.Render(w, r, 200, "parts", "Parts", partsSample()); err != nil {
		t.Fatal(err)
	}
	a := answer{Status: 200, Body: w.Body.String(), Path: "/parts"}
	a.Body = strings.ReplaceAll(strings.ReplaceAll(a.Body, `action="#"`, `action=""`), `href="#"`, `href=""`)
	v.checkPage(a)
	a.has(t, 200, "Only if", "Not rated", "This name is taken.", "2 of 48 machines", "<b>kept</b>", "Machines with")
	if !strings.Contains(a.Body, `list="team-list"`) || !strings.Contains(a.Body, `<option value="Data">`) {
		t.Error("a field that suggests names has no list")
	}
	if strings.Contains(a.Body, "secret") {
		t.Error("a password came back")
	}
	parts, err := os.ReadFile("templates/parts/parts.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`\{\{define "([\w-]+)"`).FindAllSubmatch(parts, -1) {
		if name := string(m[1]); !bytes.Contains(page, []byte(`{{template "`+name+`"`)) && !bytes.Contains(parts, []byte(`{{template "`+name+`"`)) {
			t.Errorf("the page does not show the part %s", name)
		}
	}
	dir := os.Getenv("PROVASET_PARTS")
	if dir == "" {
		return
	}
	for name := range v.s.static {
		to := filepath.Join(dir, "static", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, v.s.static[name].data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), w.Body.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
