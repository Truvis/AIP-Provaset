package web

import (
	"cmp"
	"regexp"
	"strings"
	"time"
	"unicode"

	"provaset/internal/console/core"
)

// The types of templates/partials/parts.html: the components that a few pages
// have. Those of every list are in components.go.

// Tab is one part of a thing that has several, each with its own address.
type Tab struct {
	Text, Href, Icon string
	Current          bool
	// N is a number of things that are open there. 0 shows nothing, except
	// with Zero.
	N    int
	Zero bool
	// Attend are words in ochre about something that is wrong there.
	Attend string
}

// Tabs is the row of them. Label is for a reader: "Parts of this machine".
type Tabs struct {
	Label string
	Items []Tab
}

// Step is one step of a way with several, for example "Add a machine". A step
// that is done shows what was entered and leads back.
type Step struct {
	Text, Sub, Href string
	Done, Current   bool
}

// Chip is a word at the head of a page or on a card. Kind is used, late, done, id
// or nothing.
type Chip struct{ Text, Icon, Kind, Href string }

// Note is a fact beside the content. Fact is for what is good to know, without
// it the note is amber.
type Note struct {
	Icon, Lead, Text, Href, Link string
	Fact                         bool
}

// Line is an entry of a list with tiles. Tone is the colour of its meaning: x
// for what is proven open, u for what nobody knows, d for done, a for what can
// be pressed.
type Line struct{ Icon, Tone, Text, Sub, Href, End string }

// Event is an entry of a time line.
type Event struct {
	At                          time.Time
	Icon, Tone, Text, Sub, Href string
	End                         *Chip
}

// Group is the head of a group of a list, Update that of the second level.
// Numbers are the four of design/README.md section 5, from groupNumbers.
type Group struct {
	Name, Sub string
	Bar       *Stack
	Numbers   []Numbered
}

type Update struct {
	Name, Sub string
	Version   Version
	Numbers   []Numbered
}

// Numbered is a number with its word.
type Numbered struct {
	N    int
	Text string
}

// groupNumbers are the numbers of a group in the order that is the same
// everywhere. The first three count findings, the last one machines.
func groupNumbers(exposed, used, late, notChecked int) []Numbered {
	return []Numbered{{exposed, "exposed"}, {used, "used"}, {late, "late"}, {notChecked, "not checked"}}
}

// LogLine is a line of the log of a machine. Tone is u for a problem, x, v1 and
// s1 for the verdict of a detection, off for what was left out.
type LogLine struct {
	At, Icon, Result, Tone string
	Lead, Text, Code, Took string
	Steps                  []LogLine
	// ID is the place of the line in the page. Flaw is the detection that the line
	// is about. Commands counts those of Steps, 0 when they are something else.
	ID       string
	Flaw     Segment
	Commands int
	// More leads to the commands behind the line when they are not on the page.
	More, MoreText string
	// Harm says which detection suffers, How what to do about it, Cure is the
	// command that helps, and Next a page that does.
	Harm []Segment
	How  string
	Cure *Command
	Next *Segment
}

// Stage is one of the five stages of a run. Tone is u, off, now or nothing.
type Stage struct{ Icon, Text, Sub, Tone string }

// Why is an answer to the question why a machine does not have a flaw. Reason
// names what it rests on.
type Why struct{ Tone, Icon, Answer, Text, Reason string }

// Person is somebody who works on something: a person, a team, or nobody
// without a name.
type Person struct {
	Name, Short string
	Team        bool
	// Large is for the head of the page.
	Large bool
}

// newPerson takes the display name. The short form has the first letters of the
// first and of the last word, that of a team its first two letters.
func newPerson(name string, team bool) Person {
	name = core.Visible(name, core.MaxDisplayName)
	p := Person{Name: name, Team: team}
	words := strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	first := func(s string, n int) string { r := []rune(s); return strings.ToUpper(string(r[:min(n, len(r))])) }
	switch {
	case len(words) == 0:
	case team || len(words) == 1:
		p.Short = first(words[0], 2)
	default:
		p.Short = first(words[0], 1) + first(words[len(words)-1], 1)
	}
	return p
}

// Task is one piece of numbered work on a machine: a sentence, then the
// command for it, if there is one.
type Task struct {
	Text    string
	Command *Command
}

// Point is a line with an icon. Icon is a name from partials/icons.html.
type Point struct{ Icon, Text string }

// Points is a list of them that all have the same icon.
func points(icon string, texts ...string) []Point {
	out := make([]Point, len(texts))
	for i, t := range texts {
		out[i] = Point{icon, t}
	}
	return out
}

// Print is a fingerprint with its origin, to be compared with another one.
type Print struct {
	Name, Sub string
	// Key is the fingerprint as core writes it, Type the type of the key. Tone
	// is "d" for one that a person has approved, "u" for one that differs.
	Key        Fingerprint
	Type, Tone string
}

// Work is a box about longer work: a check of the access, a discovery, a
// report that is being made. The page asks for it again while Running.
type Work struct {
	ID         string
	Lead, Text string
	Running    bool
	// Done and Total feed the bar. Without Total there is none. Label says
	// what is counted.
	Done, Total int
	Label       string
	// Reload is the address of the page itself, for a browser without a
	// script. Stop is the address of the form that ends the work.
	Reload, Stop, StopText string
}

// Bar is the picture of it.
func (w Work) Bar() Stack {
	return newStack("", cmp.Or(w.Label, "Progress"), 0, Slice{"d", w.Done, "Done"}, Slice{"t", w.Total - w.Done, "To do"})
}

// TickKey is the key below a strip of machines, with a number where the
// numbers stand nowhere else.
type TickKey struct {
	Class, Text string
	N           int
	Counted     bool
	// Href makes a link of it, to the list of what it counts.
	Href string
	// Live is the name of a number that the script brings up to date.
	Live string
	// Scan is set for a mark of a scan (ok, less, no, skip) and not of a machine.
	Scan bool
}

// Strip is a strip that has to be read out, because no table stands beside
// it: Label says what is in it. The partial "nights" draws the last scans of a
// machine with it, and their classes are ok, less, no and skip.
type Strip struct {
	Label string
	Ticks []Tick
}

// Numbers are those of a picture as a table: the partial "numbers".
type Numbers struct {
	Head []string
	Rows [][]string
}

// Week is the next seven days of a schedule: a day is "on" when a run starts
// on it, "now" is today, "" is a day without one.
type Week struct {
	Label string
	Days  []string
}

// newWeek marks the days with a run, from the day of from on. Both are in the
// time zone of the schedule.
func newWeek(from time.Time, runs []time.Time) Week {
	y, m, d := from.Date()
	begin := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	w := Week{Days: make([]string, 7)}
	var names []string
	for _, r := range runs {
		ry, rm, rd := r.In(from.Location()).Date()
		// The calendar and not the hours that have passed: a day with a change of
		// the clock counts like any other.
		n := days(begin, time.Date(ry, rm, rd, 0, 0, 0, 0, time.UTC))
		if n >= 0 && n < 7 && w.Days[n] == "" {
			w.Days[n] = "on"
			names = append(names, begin.AddDate(0, 0, n).Weekday().String())
		}
	}
	if w.Label = "No run in the next seven days"; len(names) > 0 {
		w.Label = "Runs on " + strings.Join(names, ", ")
	}
	return w
}

// weekDays are the short names of the seven days that begin with a day, for the
// head of the column with the weeks.
func weekDays(from time.Time) []string {
	out := make([]string, 7)
	for i := range out {
		out[i] = from.AddDate(0, 0, i).Weekday().String()[:2]
	}
	return out
}

// NextRun is a run of a schedule in its own time zone and in UTC.
type NextRun struct{ Local, UTC string }

func nextRuns(zone *time.Location, runs []time.Time) []NextRun {
	out := make([]NextRun, len(runs))
	for i, r := range runs {
		out[i] = NextRun{r.In(zone).Format("Monday, 2 January, 15:04"), r.UTC().Format("15:04")}
	}
	return out
}

// Pills are a short choice in one line. An item with a Text shows that and says
// its Head to a reader: "Mon" for Monday.
type Pills struct {
	Legend string
	Hide   bool // the legend is for a reader alone
	Items  []Choice
}

// weekdays are the boxes for the days of a week. Their name on the page is
// "day".
func weekdays(f *Form) Pills {
	out := Pills{Legend: "Days"}
	for i := range 7 {
		long := time.Weekday((i + 1) % 7).String()
		v := strings.ToLower(long[:3])
		out.Items = append(out.Items, Choice{Name: "day", Value: v, Head: long, Text: long[:3], Many: true, On: f.Is("day", v)})
	}
	return out
}

// Question is one question of a review, beside the evidence it is about.
type Question struct {
	ID, Text, Hint string
	Answer         string // "yes", "no" or ""
	Note, Error    string
}

// Chapter is one section in a table of contents.
type Chapter struct{ Text, Size string }

// Leaf is a small first page of a report: the brand, the title and what is in
// it.
type Leaf struct {
	Head, Title string
	Chapters    []Chapter
}

// Section is one section of a report in the form that orders them.
type Section struct {
	Value, Text, Sub string
	On, Fixed        bool
	First, Last      bool // it cannot go up, or down
	// Columns are those of the list that the section has, ColumnsOn how many
	// of them are chosen.
	Columns   []Option
	ColumnsOn int
}

// Swatch is a colour of a brand. It goes into the attribute of a drawing,
// because the policy of the page forbids a style.
type Swatch string

var hexColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// swatch takes a colour as core stores it. Anything else is black.
func swatch(s string) Swatch {
	if !hexColour.MatchString(s) {
		return "#000000"
	}
	return Swatch(strings.ToLower(s))
}

// scanMark is the state of a scan in a list (design/README.md section 3).
func scanMark(state core.ScanState, notChecked int) Mark {
	switch state {
	case core.ScanQueued, core.ScanRunning:
		return Mark{Text: core.ScanStateLabel(state), Icon: "clock"}
	case core.ScanCompletedWithErrors:
		return Mark{Text: num(notChecked) + " not checked", Icon: "no-read", Kind: "attend"}
	case core.ScanFailed, core.ScanInterrupted:
		return Mark{Text: core.ScanStateLabel(state), Icon: "alert", Kind: "attend"}
	case core.ScanCancelled:
		return Mark{Text: core.ScanStateLabel(state), Icon: "close", Kind: "off"}
	}
	return Mark{Text: core.ScanStateLabel(state), Icon: "check", Kind: "good"}
}
