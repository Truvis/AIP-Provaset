package page

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
	"provaset/internal/model"
)

// num writes a number with a comma for thousands.
func num(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "\u2212" + s // the minus sign, not a hyphen
	}
	return s
}

// signed writes a change with its sign.
func signed(n int) string {
	if n > 0 {
		return "+" + num(n)
	}
	return num(n)
}

// count writes "1 finding" or "2 findings".
func count(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return num(n) + " " + plural(one)
}

// plural takes the last word: "open finding" becomes "open findings".
func plural(one string) string {
	if strings.HasSuffix(one, "y") && !strings.HasSuffix(one, "ay") {
		return strings.TrimSuffix(one, "y") + "ies"
	}
	return one + "s"
}

// is chooses the verb for a number.
func is(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// fewWords writes small numbers at the start of a sentence as words.
func fewWords(n int) string {
	words := []string{"No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"}
	if n >= 0 && n < len(words) {
		return words[n]
	}
	return num(n)
}

// decimal writes a number of days without a needless fraction.
func decimal(v float64) string {
	return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64)
}

func vis(s string, most int) string { return core.Visible(strings.TrimSpace(s), most) }

// Spans.
func plain(s string) Span  { return Span{Text: s} }
func strong(s string) Span { return Span{Text: s, Style: Strong} }
func quiet(s string) Span  { return Span{Text: s, Style: Quiet} }
func attend(s string) Span { return Span{Text: s, Style: Attend} }
func mono(s string) Span   { return Span{Text: s, Style: Mono | Loose} }

func text(spans ...Span) []Span { return spans }

func cell(spans ...Span) Cell {
	if len(spans) == 0 {
		return Cell{}
	}
	return Cell{Lines: []Line{{Spans: spans}}}
}

func words(s string) Cell { return cell(plain(s)) }

// number is a cell with a number. Zero is quiet, so that the others stand out.
func number(n int) Cell {
	if n == 0 {
		return cell(quiet("0"))
	}
	return cell(plain(num(n)))
}

// and adds a small line to a cell.
func (c Cell) and(spans ...Span) Cell {
	c.Lines = append(c.Lines, Line{Spans: spans, Small: true})
	return c
}

func (b *builder) local(t time.Time) time.Time { return t.In(b.loc) }

// day writes a date for a table: the year only when it is another one.
func (b *builder) day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	l := b.local(t)
	if l.Year() == b.local(b.doc.AsOf).Year() {
		return l.Format("2 Jan")
	}
	return l.Format("2 Jan 2006")
}

// longDay writes a date for a sentence.
func (b *builder) longDay(t time.Time) string { return b.local(t).Format("2 January 2006") }

// clock writes a time with its zone.
func (b *builder) clock(t time.Time) string {
	l := b.local(t)
	if b.loc == time.UTC || b.doc.Zone == "UTC" {
		return l.Format("2 January 2006, 15:04") + " UTC"
	}
	utc := t.UTC()
	s := l.Format("2 January 2006, 15:04") + " in " + zoneName(b.doc.Zone) + ", " + utc.Format("15:04") + " UTC"
	if l.Day() != utc.Day() {
		s += " of " + utc.Format("2 January")
	}
	return s
}

// zoneName is the city of a zone: "Europe/Berlin" is Berlin.
func zoneName(zone string) string {
	return strings.ReplaceAll(zone[strings.LastIndexByte(zone, '/')+1:], "_", " ")
}

// until is the last day of the period, which does not hold its end.
func (b *builder) lastDay() time.Time { return b.doc.Period.To.Add(-time.Millisecond) }

func (b *builder) span() string {
	p := b.doc.Period
	from, to := b.local(p.From), b.local(b.lastDay())
	if from.Format(time.DateOnly) == to.Format(time.DateOnly) {
		return b.longDay(p.From)
	}
	if from.Year() == to.Year() && from.Month() == to.Month() {
		return from.Format("2") + " to " + b.longDay(to)
	}
	if from.Year() == to.Year() {
		return from.Format("2 January") + " to " + b.longDay(to)
	}
	return b.longDay(p.From) + " to " + b.longDay(to)
}

func (b *builder) periodDays() int {
	from, to := b.local(b.doc.Period.From), b.local(b.lastDay())
	a := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC)
	z := time.Date(to.Year(), to.Month(), to.Day(), 0, 0, 0, 0, time.UTC)
	return int(z.Sub(a)/(24*time.Hour)) + 1
}

// daysLeft counts the days of the calendar until a date that a page shows.
func (b *builder) daysLeft(t time.Time) int { return frozen.DaysLeft(b.doc.AsOf, t, b.loc) }

// due writes a target date, and that it has passed.
func (b *builder) due(t time.Time, long bool) []Span {
	switch {
	case t.IsZero():
		return nil
	case t.After(b.doc.AsOf):
		return text(Span{Text: b.day(t), Style: Whole})
	}
	n := frozen.Days(t, b.doc.AsOf)
	switch {
	case !long:
		return text(Span{Text: b.day(t) + ", late", Style: Attend | Whole})
	case n == 0:
		return text(Span{Text: b.day(t) + ", today", Style: Attend | Whole})
	}
	return text(Span{Text: b.day(t) + ", " + count(n, "day") + " late", Style: Attend | Whole})
}

// host writes a machine name: the part before the first dot is strong.
func host(name string) []Span {
	name = vis(name, 200)
	fold := Loose
	if utf8.RuneCountInString(name) <= 26 {
		fold = Whole
	}
	head, rest, found := strings.Cut(name, ".")
	if !found || digits(head) {
		return text(Span{Text: name, Style: Strong | fold})
	}
	return text(Span{Text: head, Style: Strong | fold}, Span{Text: "." + rest, Style: Quiet | fold})
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

func (b *builder) machine(i int) []Span { return host(b.doc.MachineList[i].Name) }

// machineOS is a machine with its system behind it.
func (b *builder) machineOS(i int) []Span {
	out := b.machine(i)
	if os := b.doc.MachineList[i].OS; os != "" {
		out = append(out, quiet(" "+shortOS(os)))
	}
	return out
}

// shortOS drops what does not tell two systems apart.
func shortOS(os string) string {
	os = vis(os, 60)
	for _, r := range [][2]string{{"Debian GNU/Linux ", "Debian "}, {"Red Hat Enterprise Linux ", "RHEL "}, {"Alpine Linux v", "Alpine "}, {"Alpine Linux ", "Alpine "}, {" LTS", ""}} {
		os = strings.ReplaceAll(os, r[0], r[1])
	}
	if i := strings.IndexByte(os, '('); i > 0 {
		os = strings.TrimSpace(os[:i])
	}
	return os
}

// platform names the release of a fix: "Debian 12".
func platform(f core.Fix) string {
	name := map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "rhel": "RHEL", "redhat": "RHEL", "alpine": "Alpine", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "almalinux-kitten": "AlmaLinux Kitten", "amzn": "Amazon Linux",
		"centos": "CentOS", "fedora": "Fedora", "sles": "SLES", "sles_sap": "SLES for SAP", "sled": "SLED", "sl-micro": "SL Micro", "sle-micro": "SLE Micro", "opensuse-leap": "openSUSE Leap",
		"opensuse-tumbleweed": "openSUSE Tumbleweed", "azurelinux": "Azure Linux", "mariner": "Azure Linux", "ol": "Oracle Linux"}[f.Distro]
	if name == "" {
		name = vis(f.Distro, 40)
	}
	if name == "" {
		return ""
	}
	if f.Release == model.ReleaseAll {
		return name // a distribution without releases
	}
	return strings.TrimSpace(name + " " + vis(f.Release, 40))
}

// versions writes two versions so that the part that differs is strong. A
// number is never split.
func versions(a, b string) (x, y []Span) {
	a, b = vis(a, 120), vis(b, 120)
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	if a == b {
		i = len(a)
	}
	inNumber := func(s string) bool {
		return i > 0 && i < len(s) && unicode.IsDigit(rune(s[i-1])) && unicode.IsDigit(rune(s[i]))
	}
	for i > 0 && (inNumber(a) || inNumber(b) || i < len(a) && a[i]&0xC0 == 0x80 || i < len(b) && b[i]&0xC0 == 0x80) {
		i--
	}
	parts := func(s string) []Span {
		var out []Span
		if s[:i] != "" {
			out = append(out, Span{Text: s[:i], Style: Mono | Quiet | Whole})
		}
		if s[i:] != "" {
			out = append(out, Span{Text: s[i:], Style: Mono | Strong | Whole})
		}
		return out
	}
	return parts(a), parts(b)
}

func version(v string) Span { return Span{Text: vis(v, 120), Style: Mono | Quiet | Whole} }

func verdictMark(v model.Verdict) Mark {
	switch v {
	case model.VerdictExposed:
		return MarkExposed
	case core.ExposedByVersion:
		return MarkByVersion
	case model.VerdictPotential:
		return MarkBanner
	case model.VerdictAffectedExposureUnknown:
		return MarkUnknown
	case model.VerdictAffectedNotExposed:
		return MarkStopped
	}
	return MarkNoVersion
}

func verdict(v model.Verdict) Span {
	s := Span{Text: core.VerdictLabel(v), Mark: verdictMark(v)}
	if len(s.Text) < 20 {
		s.Style = Whole
	}
	if v == model.VerdictExposed {
		s.Style |= Strong
	}
	return s
}

func level(l model.Level) string {
	switch l {
	case model.LevelCritical:
		return "Critical"
	case model.LevelHigh:
		return "High"
	case model.LevelMedium:
		return "Medium"
	case model.LevelLow:
		return "Low"
	}
	s := string(l)
	if s == "" || s == "unknown" {
		return "Unknown"
	}
	return upperFirst(vis(s, 20))
}

// urgency names a row of a table by urgency.
func urgency(name string) string {
	switch name {
	case "kev":
		return "Known exploited"
	case "all":
		return "All"
	}
	return level(model.Level(name))
}

func owner(name string) Span {
	if name == "" {
		return quiet("No owner")
	}
	return plain(vis(name, 100))
}

func owners(names []string) Span {
	if len(names) == 0 {
		return quiet("No owner")
	}
	s := owner(names[0])
	if len(names) > 1 {
		s.Text = vis(names[0], 60)
		if names[0] == "" {
			s.Text = "No owner"
		}
		s.Text += fmt.Sprintf(", %d more", len(names)-1)
		s.Style = 0
	}
	return s
}

// flaw names a finding shortly: the package and the id.
func flaw(pkg, detection string) []Span {
	id := Span{Text: vis(detection, 60), Style: Mono | Quiet | Whole}
	if pkg == "" {
		return text(id)
	}
	return text(Span{Text: vis(pkg, 80) + " ", Style: Loose}, id)
}

func titled(title, detection string) []Span {
	return text(plain(vis(title, 200)+" "), Span{Text: vis(detection, 60), Style: Mono | Quiet | Whole})
}

// sentence is the first sentence of a longer text. A detection explains its
// conditions at length, and a report needs what they are about.
func sentence(s string, most int) string {
	s = vis(s, 0)
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '.' && s[i+1] == ' ' && i > 20 && s[i+2] >= 'A' && s[i+2] <= 'Z' {
			s = s[:i+1]
			break
		}
	}
	return vis(s, most)
}

// list joins names like a sentence does.
func list(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
