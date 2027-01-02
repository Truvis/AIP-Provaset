package web

import (
	"cmp"
	"fmt"
	"html/template"
	"regexp"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// functions are the helpers of all templates. Escaping is the job of
// html/template. None of these returns a type that switches it off.
//
// Dates are UTC. The forms are those of design/README.md section 6, and each
// that depends on today takes the time of the page first: {{day $.Now .At}}.
func (s *Server) functions() template.FuncMap {
	return template.FuncMap{
		// asset is the address of a static file with its digest.
		"asset": s.asset,
		// unreadmark stands at what a detection says that no person has read.
		"unreadmark": func() string { return core.AutomaticDetection },
		// visible shows text from a target or from content: {{visible .Banner 200}}.
		"title":   title,
		"beside":  beside,
		"visible": func(text any, max int) string { return core.Visible(fmt.Sprint(text), max) },
		// link is the URL when it may become a link, else "":
		// {{with link .URL}}<a href="{{.}}" rel="noreferrer">{{end}}.
		"link": func(url string) string { link, _ := core.SafeLink(url); return link },
		// hostof is the host of a link, for its text.
		"hostof": hostOf,
		// siteof is the name of a known publisher, or the host.
		"siteof": siteOf,

		"num":   num,   // 3,258
		"count": count, // {{count 3 "finding" "findings"}} is "3 findings"
		"add":   func(a, b int) int { return a + b },
		"sub":   func(a, b int) int { return a - b },
		"list":  func(v ...any) []any { return v },
		"lower": strings.ToLower,
		"lowerfirst": func(s string) string { // in the middle of a sentence
			if s == "" {
				return s
			}
			return strings.ToLower(s[:1]) + s[1:]
		},
		"firstname": func(name string) string { // of a machine: the part before the first dot
			short, _, _ := strings.Cut(name, ".")
			return core.Visible(short, 60)
		},

		"day":     day,                                                         // 8 Nov, or 2 Jan 2027
		"longday": longDay,                                                     // 2 December 2026
		"clock":   func(t time.Time) string { return t.UTC().Format("15:04") }, // 05:12
		"moment":  momentIn,                                                    // today, 05:12 or 24 Dec, 16:20
		// zone stands at the head of a column of times: ", UTC" while nobody knows the zone of
		// the reader, and then nothing. zoneword is the same behind one time.
		"zone":        func(now time.Time) string { return strings.Replace(zoneWord(now), " ", ", ", 1) },
		"zoneword":    zoneWord,
		"ago":         ago,                                                             // 9 days ago
		"age":         age,                                                             // 18 hours
		"isodate":     isoDate,                                                         // 2026-12-25, for a date field
		"machinetime": func(t time.Time) string { return formatTime(t, time.RFC3339) }, // for <time datetime>

		"verdict":       func(v any) string { return core.VerdictLabel(model.Verdict(fmt.Sprint(v))) },
		"sentence":      sentence,
		"word":          word,
		"withoutdomain": withoutDomain,
		"resolution":    core.ResolutionLabel,
		"cause":         core.CauseLabel,
		"work":          core.WorkLabel,
		"system":        core.FixSystem,
		"exception":     core.ExceptionKindLabel,
		"fault":         core.FaultLabel,
		"importance":    importanceLabel,
		"internet":      internetLabel,
		"access":        core.AccessLabel,

		// What the partials take. See components.go.
		"shown":       shown,
		"host":        newHost,
		"due":         newDue,
		"versions":    newVersions,
		"version":     func(v string) Version { return Version{Same: core.Visible(v, 120)} },
		"iconname":    s.icons.name,
		"person":      func(name string) Person { p := newPerson(name, false); p.Large = true; return p },
		"team":        func(name string) Person { return newPerson(name, true) },
		"worker":      func(name string) Person { return newPerson(name, false) },
		"mark":        func(text, icon, kind string) Mark { return Mark{Text: text, Icon: icon, Kind: kind} },
		"chip":        func(text, icon, kind string) Chip { return Chip{Text: text, Icon: icon, Kind: kind} },
		"point":       func(icon, text string) Point { return Point{icon, text} }, // for "what", with the title as icon
		"taskstate":   core.TaskStateLabel,
		"fingerprint": fingerprintBlocks,
		"attackword":  attackWord, // {{template "attacks" (attackword .Attacks.Answer)}}
		"trusted": func(key, by, kind string) Print {
			return Print{Name: "Trusted host key", Sub: by, Key: fingerprintBlocks(key), Type: core.Visible(kind, 40), Tone: "d"}
		},
		"swatch":     func(c string) Swatch { return swatch(c) },
		"filesize":   fileSize,
		"marked":     marked,
		"whyunfixed": core.WhyUnfixedLabel,
		"noversion": func(f any) string {
			switch f := f.(type) {
			case core.Finding:
				return core.WhyNoVersion(f)
			case *core.Finding:
				return core.WhyNoVersion(*f)
			}
			panic(fmt.Sprintf("noversion of a %T", f))
		},
		"gone":    core.GoneLabel,
		"command": newCommand,
	}
}

func formatTime(t time.Time, layout string) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(layout)
}

// num writes a number with a comma for thousands. Nothing is rounded.
func num(n any) string {
	s := fmt.Sprint(n)
	sign := ""
	if strings.HasPrefix(s, "-") {
		sign, s = "\u2212", s[1:] // a true minus
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return sign + s
}

// signed writes a change: +3, −1, 0.
func signed(n int) string {
	if n > 0 {
		return "+" + num(n)
	}
	return num(n)
}

// count is a number with its noun.
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return num(n) + " " + many
}

// day is a date in a table. The year is there only when it is not this year.
func day(now, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	if t = t.UTC(); t.Year() != now.UTC().Year() {
		return t.Format("2 Jan 2006")
	}
	return t.Format("2 Jan")
}

// title is a title from content without its last full stop. Dots that say that
// a source has cut the text stay.
func title(text string, max int) string {
	if !strings.HasSuffix(text, "..") {
		text = strings.TrimSuffix(text, ".")
	}
	return core.Visible(text, max)
}

// longDay is a date in a sentence.
func longDay(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2 January 2006")
}

func isoDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}

// days is the number of calendar days from now until t. It is negative for
// the past.
func days(now, t time.Time) int {
	return int(core.DayOf(t).Time().Sub(core.DayOf(now).Time()) / (24 * time.Hour))
}

// moment is a time in a table, in the zone of now: see readerNow. A list says once at the head
// of its column when that is UTC, with {{zone $.Now}}. Everywhere else stands momentIn.
func moment(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return dayOn(now, t) + ", " + t.In(now.Location()).Format("15:04")
}

// momentIn is a time that stands alone, so it says that it is UTC while nobody knows the zone.
func momentIn(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return moment(now, t) + zoneWord(now)
}

// dayOn is the day of a time in a few letters: "today", "24 Dec", "2 Jan 2027".
func dayOn(now, t time.Time) string {
	if daysFrom(now, t) == 0 {
		return "today"
	}
	return dayAndMonth(now, t)
}

// dayAndMonth is the same without the word for today.
func dayAndMonth(now, t time.Time) string {
	if t = t.In(now.Location()); t.Year() != now.Year() {
		return t.Format("2 Jan 2006")
	}
	return t.Format("2 Jan")
}

// ago says how many days have passed.
func ago(now, t time.Time) string {
	switch n := -days(now, t); {
	case t.IsZero():
		return "never"
	case core.InFuture(t, now):
		return "still to come"
	case n <= 0:
		return "today"
	default:
		return count(n, "day", "days") + " ago"
	}
}

// age is a length of time in its largest unit.
func age(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Hour:
		return count(max(int(d/time.Minute), 0), "minute", "minutes")
	case d < 48*time.Hour:
		return count(int(d/time.Hour), "hour", "hours")
	}
	return count(int(d/(24*time.Hour)), "day", "days")
}

// sentence makes the first letter a capital one.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// publishers are the names of the places that detections and version data link to.
// Another place has the name of its host.
var publishers = map[string]string{
	"openssh.com": "OpenSSH", "cve.org": "CVE record", "nvd.nist.gov": "NVD", "cisa.gov": "CISA",
	"security-tracker.debian.org": "Debian tracker", "debian.org": "Debian", "ubuntu.com": "Ubuntu",
	"access.redhat.com": "Red Hat", "redhat.com": "Red Hat", "security.alpinelinux.org": "Alpine", "alpinelinux.org": "Alpine",
	"suse.com": "SUSE", "nginx.org": "nginx", "sudo.ws": "sudo", "openssl.org": "OpenSSL", "kernel.org": "Linux kernel",
	"qualys.com": "Qualys", "blog.qualys.com": "Qualys", "github.com": "GitHub", "openwall.com": "Openwall",
}

// siteOf is the text of a link to a source: the name of who wrote it, or the host.
func siteOf(url string) string {
	host := strings.TrimPrefix(hostOf(url), "www.")
	return cmp.Or(publishers[host], host)
}

func hostOf(url string) string {
	s, ok := strings.CutPrefix(url, "https://")
	if !ok {
		return core.Visible(url, 80)
	}
	s, _, _ = strings.Cut(s, "/")
	return core.Visible(s, 80)
}

// platformName is a platform for people: "Debian 12" for "debian 12".
func platformName(p string) string {
	distro, release, _ := strings.Cut(p, " ")
	return core.FixSystem(core.Fix{Distro: distro, Release: release})
}

// systemName is a system as people write it. The store has the short name of a
// release, "alpine 3.19.1", or the name that the machine gave itself.
func systemName(s string) string {
	if distro, _, ok := strings.Cut(s, " "); ok && distro == strings.ToLower(distro) {
		return platformName(s)
	}
	return s
}

// Piece is a part of a text. Hit is set when it is what somebody looked for.
type Piece struct {
	Text string
	Hit  bool
}

// marked cuts a text where a searched one stands in it, for the partial
// "marked". The text is made visible first.
func marked(text, find string, max int) []Piece {
	text = title(text, max)
	if find = strings.TrimSpace(find); find == "" {
		return []Piece{{Text: text}}
	}
	// The length of a letter can change with its case, so only texts whose
	// small letters are as long as they are can be cut.
	low, word := strings.ToLower(text), strings.ToLower(find)
	if len(low) != len(text) {
		return []Piece{{Text: text}}
	}
	var out []Piece
	for at := 0; at < len(text); {
		i := strings.Index(low[at:], word)
		if i < 0 {
			out = append(out, Piece{Text: text[at:]})
			break
		}
		if i > 0 {
			out = append(out, Piece{Text: text[at : at+i]})
		}
		out = append(out, Piece{Text: text[at+i : at+i+len(word)], Hit: true})
		at += i + len(word)
	}
	return out
}

// oneDecimal writes a score: 8.1.
func oneDecimal(x float64) string { return strconv.FormatFloat(x, 'f', 1, 64) }

// itoa is for numbers in addresses.
func itoa(n int) string { return strconv.Itoa(n) }

// ---------- what the partials take ----------

// shown is the name of the mark of a finding: its shown verdict while it is
// open, else its state. The partial "verdict" takes it.
func shown(f core.Finding) string {
	switch f.Status {
	case core.FindingAccepted, core.FindingFalseAlarm, core.FindingResolved, core.FindingRetired:
		return string(f.Status)
	}
	return string(f.Shown())
}

// Mark is a state: an icon and a word. Kind is "attend" (amber, somebody should
// look), "good" (green, for what is proven), "off" (quiet) or nothing. The
// partials "mark" and "icon" take it.
type Mark struct {
	Text, Icon, Kind string
	// Class is for the icon alone.
	Class string
}

// Host is the name of a machine, cut into the pieces between which it may
// break. The part before the first dot is what people look for.
type Host struct {
	Href, Name string
	Head, Tail []string
	// Open is set in a list whose rows can open beside it.
	Open bool
}

func newHost(name, href string) Host {
	name = core.Visible(name, 0)
	head, tail, dotted := strings.Cut(name, ".")
	h := Host{Href: href, Name: name, Head: []string{head}}
	if dotted {
		h.Tail = []string{"." + tail}
	}
	if len(name) > 40 {
		h.Head = pieces(head)
		if dotted {
			h.Tail = pieces("." + tail)
		}
	}
	return h
}

// pieces cuts a name behind dots and hyphens.
func pieces(s string) []string {
	var out []string
	for s != "" {
		i := strings.IndexAny(s[1:], ".-")
		if i < 0 {
			return append(out, s)
		}
		out, s = append(out, s[:i+2]), s[i+2:]
	}
	return out
}

// Due is a target date in a cell. Text is a word that stands in its place,
// for example "Until 31 Jan 2027".
type Due struct {
	Text string
	Date string
	// Late is how long ago it was, In how far away it is.
	Late, In string
	Empty    string
}

// newDue is the target date of a finding. bare leaves out how far it is.
func newDue(now time.Time, f core.Finding) Due {
	switch {
	case f.Status == core.FindingAccepted || f.Status == core.FindingFalseAlarm:
		return Due{Text: "Until " + day(now, f.AcceptedUntil)}
	case f.Work.State == core.WorkReportedFixed:
		return Due{Text: "Reported fixed"}
	}
	return dueAt(now, f.DueAt, false)
}

func dueAt(now, at time.Time, bare bool) Due {
	if at.IsZero() {
		return Due{}
	}
	d := Due{Date: day(now, at)}
	switch n := days(now, at); {
	case n < 0:
		d.Late = count(-n, "day", "days") + " late"
	case bare:
	case n == 0:
		d.In = "today"
	default:
		d.In = "in " + count(n, "day", "days")
	}
	return d
}

// Version is a version, split where it starts to differ from another one.
type Version struct{ Same, Rest string }

// Versions is an installed version and the one that fixes it.
type Versions struct{ Installed, Fixed Version }

// newVersions splits two versions where they start to differ, never inside a
// number.
func newVersions(a, b string) Versions {
	a, b = core.Visible(a, 120), core.Visible(b, 120)
	if a == "" || b == "" {
		return Versions{Version{Same: a}, Version{Same: b}}
	}
	digit := func(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	i := 0
	for i < min(len(a), len(b)) && a[i] == b[i] {
		i++
	}
	for i > 0 && digit(a, i-1) && (digit(a, i) || digit(b, i)) {
		i--
	}
	for i > 0 && i < len(a) && a[i]&0xC0 == 0x80 { // not inside a character
		i--
	}
	return Versions{Version{a[:i], a[i:]}, Version{b[:i], b[i:]}}
}

// Fingerprint is a fingerprint in blocks of four. The gaps are space and not
// text, so what is copied is what ssh-keygen prints.
type Fingerprint struct {
	Prefix string
	Blocks []string
}

func fingerprintBlocks(s string) Fingerprint {
	prefix, rest, ok := strings.Cut(core.Visible(s, 200), ":")
	if !ok {
		return Fingerprint{Blocks: []string{prefix}}
	}
	f := Fingerprint{Prefix: prefix + ":"}
	for len(rest) > 4 {
		f.Blocks, rest = append(f.Blocks, rest[:4]), rest[4:]
	}
	return Fingerprint{f.Prefix, append(f.Blocks, rest)}
}

// Command is a command to copy. Tall is set for one of several lines.
type Command struct {
	Parts []CommandPart
	Label string
	Tall  bool
}

// CommandPart is a piece of a command. Keep is set for a short word with a
// hyphen, which stays on one line.
type CommandPart struct {
	Text string
	Keep bool
}

var hyphened = regexp.MustCompile(`[^\s]*-[^\s]*`)

// Whatever a name brings into a command is visible in it, also after somebody
// has copied it.
func newCommand(text string) Command {
	lines := strings.Split(text, "\n")
	c := Command{Label: "Copy", Tall: len(lines) > 1}
	for i, l := range lines {
		lines[i] = core.Visible(l, 0)
	}
	text = strings.Join(lines, "\n")
	at := 0
	for _, m := range hyphened.FindAllStringIndex(text, -1) {
		if m[1]-m[0] >= 32 {
			continue
		}
		if m[0] > at {
			c.Parts = append(c.Parts, CommandPart{Text: text[at:m[0]]})
		}
		c.Parts = append(c.Parts, CommandPart{text[m[0]:m[1]], true})
		at = m[1]
	}
	if at < len(text) {
		c.Parts = append(c.Parts, CommandPart{Text: text[at:]})
	}
	return c
}
