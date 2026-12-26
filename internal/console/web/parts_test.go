package web

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
	openTag      = regexp.MustCompile(`<([a-z][a-z0-9]*)((?:\s+[a-zA-Z-]+(?:="[^"]*")?)*)\s*(/?)>`)
	oneAttribute = regexp.MustCompile(`([a-zA-Z-]+)(?:="([^"]*)")?`)
	entities     = strings.NewReplacer("&#43;", "+", "&#x27;", "'", "&#39;", "'", "&#34;", "&quot;")
)

// level takes out what may differ between the design and the console: addresses,
// the names of fields, the order of attributes, a time that a program reads, and
// the way an entity is written. Icons stay.
func level(s string) string {
	return entities.Replace(openTag.ReplaceAllStringFunc(s, func(tag string) string {
		m := openTag.FindStringSubmatch(tag)
		var out []string
		for _, a := range oneAttribute.FindAllStringSubmatch(m[2], -1) {
			name, value := a[1], strings.TrimSpace(a[2])
			switch name {
			case "href":
				if !strings.HasPrefix(value, "#i-") {
					value = ""
				}
			case "action", "method", "name", "id", "datetime", "data-poll", "data-live", "autofocus":
				continue
			case "value":
				if value == "" || m[1] == "button" {
					continue
				}
			}
			out = append(out, name+`="`+value+`"`)
		}
		slices.Sort(out)
		return "<" + strings.TrimSpace(m[1]+" "+strings.Join(out, " ")) + m[3] + ">"
	}))
}

// TestPartsAreTheDesign renders every component and looks for the same markup in
// design/parts.html, or in the page of the design that is named.
func TestPartsAreTheDesign(t *testing.T) {
	s := newServer(t, nil).Server
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "design", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	design := read("parts.html")
	at := func(clock string) time.Time {
		x, err := time.Parse("2006-01-02 15:04", "2026-12-25 "+clock)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	now := at("07:40")
	// The numbers of the two plots stand in the marks that a pointer finds.
	var values []int
	for _, m := range regexp.MustCompile(`data-tip="\d+\|(\d+)"`).FindAllStringSubmatch(design[strings.Index(design, `id="line-and-columns"`):strings.Index(design, `id="bridge"`)], -1) {
		n, _ := strconv.Atoi(m[1])
		values = append(values, n)
	}
	if len(values) != 60 {
		t.Fatalf("the plots of the design have %d values", len(values))
	}
	tips := func(v []int) (out []string) {
		for i, n := range v {
			out = append(out, itoa(i)+"|"+itoa(n))
		}
		return out
	}
	axis := []string{"26 Nov", "", "25 Dec"}
	fix, apt := newCommand("sudo setfacl -m u:provaset:r /etc/cups/cups-browsed.conf"), newCommand("sudo apt-get update && sudo apt-get install --only-upgrade libc6")
	for i := range apt.Parts { // the design does not hold words with a hyphen together
		apt.Parts[i].Keep = false
	}
	for i := range fix.Parts {
		fix.Parts[i].Keep = false
	}
	bar := newStack("", "Findings", 0, Slice{Kind: "x", N: 6}, Slice{Kind: "v", N: 260}, Slice{Kind: "u", N: 15}, Slice{Kind: "s", N: 3})
	nights := Strip{Label: "22 scans: read as before, 4 scans: read less well, 4 scans: not checked"}
	for i := range 30 {
		x := Tick{Class: "ok", Title: "1 Dec|Read as before"}
		if i >= 22 {
			x = Tick{Class: "less", Title: "23 Dec|Read less well"}
		}
		if i >= 26 {
			x = Tick{Class: "no", Title: "24 Dec|Not checked"}
		}
		nights.Ticks = append(nights.Ticks, x)
	}
	form := NewForm(nil)
	form.Refuse(core.Invalidf("reason", "Write a reason, one word is enough."))
	for _, x := range []struct {
		name string
		data any
		page string
	}{
		{"verdict", "exposed", ""}, {"verdict", "exposed_by_version", ""}, {"verdict", "affected_exposure_unknown", ""}, {"verdict", "affected_not_exposed", ""}, {"verdict", "version_unknown", ""}, {"verdict", "potential", ""}, {"verdict", "resolved", ""}, {"verdict", "accepted", ""},
		{"attacks", "used", ""}, {"attacks", "code", ""}, {"attacks", "none", ""}, {"attacks", "unknown", ""}, {"attack-word", "exploited", ""},
		{"prio", "critical", ""}, {"prio", "high", ""}, {"prio", "medium", ""}, {"prio", "low", ""},
		{"chip", Chip{Text: "Used in attacks", Icon: "flag-on", Kind: "used"}, ""}, {"chip", Chip{Text: "47 days late", Icon: "clock", Kind: "late"}, ""}, {"chip", Chip{Text: "T1068", Kind: "id"}, ""},
		{"ver", newVersions("2.36-9+deb12u1", "2.36-9+deb12u3").Installed, ""}, {"due", dueAt(now, time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC), false), ""}, {"due", dueAt(now, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), false), ""},
		{"who", newPerson("T. Nakamura", false), ""}, {"who", newPerson("Payments", true), ""}, {"who", Person{}, ""},
		{"key", []TickKey{{Class: "xa", Text: "Exposed, used in attacks"}, {Class: "x", Text: "Exposed"}, {Class: "va", Text: "Old version, attackers use the flaw"}, {Class: "v", Text: "Exposed by version"}, {Class: "u", Text: "Not decided"}, {Class: "s", Text: "Not exposed"}, {Class: "o", Text: "Nothing open"}, {Class: "nx", Text: "Not checked, exposed before"}, {Class: "n", Text: "Not checked"}}, ""},
		{"bar", bar, ""}, {"bar", newStack("xs", "", 0, Slice{Kind: "d", N: 3}, Slice{Kind: "t", N: 5}), ""},
		{"seg", Segments{Label: "Group by", Items: []Segment{{Text: "Owner", Icon: "team", Current: true}, {Text: "Unit", Icon: "unit"}, {Text: "Machine", Icon: "machines"}}}, ""},
		{"field", form.Field(Field{ID: "reason", Label: "Why", MaxLength: 200, Autocomplete: "off", Hint: "One word is enough. Everybody sees it, and it stands in the audit log."}), "500/stop-error.html"},
		{"cmd", apt, ""}, {"flash", &Flash{Lead: "", Stop: true}, "-"}, {"note", Note{Icon: "no-read", Text: "This machine was not checked since 19 December 2026. The finding stays open."}, ""},
		{"rows", []Line{{Icon: "v-exposed", Tone: "x", Text: "openssh came back on web-01", Sub: "The older package was installed again", End: "05:12"}, {Icon: "no-read", Tone: "u", Text: "build-runner-07 does not answer any more", Sub: "Read last on 24 December", End: "05:12"}, {Icon: "check", Tone: "d", Text: "1 exposed finding closed", Sub: "openssh on web-03", End: "05:12"}}, ""},
		{"chart", newLine("h-m", "Example", values[:30], 80, axis, tips(values[:30]), nil), ""}, {"chart", newColumns("h-s", "Example", "u", values[30:], 40, axis, tips(values[30:]), "38"), ""},
		{"chart", newBridge("h-m", "Example", []BridgeStep{{"18 Dec", 48, true}, {"New", 11, false}, {"Came back", 6, false}, {"Repaired", -10, false}, {"Accepted", -1, false}, {"Today", 54, true}}, 80), ""},
		{"group", Group{Name: "Payments", Sub: "34 machines, 284 findings", Bar: &bar, Numbers: groupNumbers(6, 6, 15, 0)}, ""}, {"update", Update{Name: "glibc", Sub: "Debian 12, 1 machine, closes 1 finding", Version: Version{Same: "2.36-9+deb12u3"}, Numbers: groupNumbers(1, 1, 0, 0)}, ""},
		{"what", Point{Icon: "late work", Text: "Ordered by findings that are past their date."}, ""}, {"nothing", Empty{Head: "No open finding matches “log4j”", Text: "That says nothing yet about your machines. 38 of 500 were not checked."}, ""},
		{"tabs", Tabs{"Example", []Tab{{Text: "Overview", Icon: "start", Current: true}, {Text: "Findings", Icon: "findings", N: 12}, {Text: "Log", Icon: "log", Attend: "1 problem"}}}, ""},
		{"steps", []Step{{Text: "Address", Sub: "10.30.0.13", Href: "/", Done: true}, {Text: "Key", Sub: "Let Provaset in", Current: true}, {Text: "Identity", Sub: "Compare the host key"}}, ""},
		{"way", Choice{Name: "d-s", Value: "one", Head: "This finding only", Text: "Covers 1 finding", On: true}, ""}, {"pills", Pills{Legend: "Importance", Items: []Choice{{Value: "low", Head: "Low"}, {Value: "normal", Head: "Normal", On: true}, {Value: "high", Head: "High"}}}, ""},
		{"checks", []Choice{{Value: "", Head: "Debian 12", On: true, Many: true}, {Head: "RHEL 9.4", Many: true}}, ""},
		{"work", Work{ID: "state", Lead: "5 of 8 are done", Text: "Started 07:41 UTC", Running: true, Reload: "/", Done: 5, Total: 8}, ""},
		{"prints", []Print{{Name: "Trusted key", Sub: "last seen on 16 December", Key: fingerprintBlocks("SHA256:yjENBxoCkDiT94gw5dKL/3XB1iX1CnRNFWlUPl6F5Ug")}, {Name: "Key shown now", Sub: "since 17 December", Key: fingerprintBlocks("SHA256:gqIoi5DCVGlp+U+LkEikRnj90unE4WqfD3NoHikFY68"), Tone: "u"}}, ""},
		{"tline", []Event{{At: at("07:36"), Icon: "scans", Tone: "a", Text: "J. Hale started a scan of all machines", Sub: "It runs now", End: &Chip{Text: "Running", Icon: "wait"}}, {At: at("05:12"), Icon: "no-read", Tone: "u", Text: "print-gw-01 is read less well", Sub: "Permission denied since this night"}}, ""},
		{"nights", nights, ""},
		{"log-line", LogLine{At: "0.171", Icon: "check", Result: "read", Text: "Installed packages: 418", Commands: 1, Steps: []LogLine{{At: "0.171", Icon: "check", Result: "read", Code: "head -c 67108865 -- /var/lib/dpkg/status", Took: "864,053 bytes"}}}, ""},
		{"log-line", LogLine{At: "0.520", Icon: "no-read", Result: "not read", Tone: "u", Lead: "Settings of cups-browsed.", Text: "Permission denied", Code: "/etc/cups/cups-browsed.conf", Took: "35 ms", Cure: &fix}, ""},
		{"why", Why{Tone: "open", Icon: "question", Answer: "No statement for this release", Text: "Debian says nothing about this CVE for Debian 12. Other releases have it.", Reason: "Version data of content 42"}, ""},
		{"tokens", FilterForm{Tokens: []Token{{Text: "Owner: Data"}}}, ""}, {"pager", Pager{From: 1, To: 20, Of: "214 scans", Next: "/"}, ""},
		{"crumb", Bar{Back: "/", BackText: "Scans", Here: "All machines", Position: "2 of 214", Previous: "/", Next: "/"}, ""},
		{"week", newWeek(at("05:00"), []time.Time{at("05:00").AddDate(0, 0, 1)}), "-"}, {"codes", []string{"7hqk-m2vd"}, "-"},
		{"leaf", Leaf{Head: "Fennmark", Title: "x", Chapters: []Chapter{{Text: "About this report", Size: "always"}}}, "-"}, {"stages", []Stage{{Icon: "check", Text: "Connect", Sub: "0.1 s"}}, "-"},
	} {
		got := partOf(t, s, x.name, x.data)
		if x.page == "-" { // there is no sample of it, only the classes are held to the design
			continue
		}
		page := design
		if x.page != "" {
			page = read(x.page)
		}
		if !strings.Contains(level(page), level(got)) {
			// Up to where it is the same says what to look at.
			whole, part := level(page), level(got)
			n := len(part)
			for n > 0 && !strings.Contains(whole, part[:n]) {
				n--
			}
			t.Errorf("%s is not in the design. It is the same up to %q, then:\n%.200s", x.name, part[max(0, n-60):n], part[n:])
		}
	}
}

func TestSmallParts(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	// A day with a change of the clock is a day like any other.
	w := newWeek(time.Date(2026, 10, 24, 0, 0, 0, 0, berlin), []time.Time{time.Date(2026, 10, 26, 0, 30, 0, 0, berlin), time.Date(2026, 11, 24, 12, 0, 0, 0, berlin)})
	if !slices.Equal(w.Days, []string{"", "", "on", "", "", "", ""}) || w.Label != "Runs on Monday" {
		t.Errorf("the week after the change of the clock is %q %q", w.Days, w.Label)
	}
	if swatch(`red" onload="x`) != "#000000" {
		t.Error("a colour that is none came through")
	}
	for name, want := range map[string]string{"T. Nakamura": "TN", "j.hale": "JH", "admin": "AD", "": "", "Zoë van der Berg": "ZB"} {
		if got := newPerson(name, false).Short; got != want {
			t.Errorf("%q is %q, want %q", name, got, want)
		}
	}
	// What is there is in view, however small it is, and unknown has a part of its own.
	b := newStack("", "Machines", 0, Slice{Kind: "o", N: 100000}, Slice{Kind: "n", N: 1})
	if last := b.Rects[len(b.Rects)-1]; last.Class != "g-n" || last.Width != "1.19%" || b.Label != "Machines: Nothing open 100,000, Not checked 1" {
		t.Errorf("a small part is drawn as %+v, %s", last, b.Label)
	}
	if b := newStack("", "", 0); b.Label != "Nothing" {
		t.Errorf("an empty bar says %q", b.Label)
	}
}
