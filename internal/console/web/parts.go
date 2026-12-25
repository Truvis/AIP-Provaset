package web

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The types of templates/partials/parts.html: the components that a few pages
// have. Those of every list are in components.go.

// Tab is one part of a thing that has several, each with its own address.
type Tab struct {
	Text, Href string
	Current    bool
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
	// Key is the fingerprint as core writes it, Type the type of the key.
	Key  Fingerprint
	Type string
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

// TickKey is the key below a strip of machines, with a number where the
// numbers stand nowhere else.
type TickKey struct {
	Class, Text string
	N           int
	Counted     bool
}

// Strip is a strip that has to be read out, because no table stands beside
// it: Label says what is in it.
type Strip struct {
	Label, Class string
	Ticks        []Tick
}

// Week is the next seven days of a schedule as a small drawing. The words
// stand beside it.
type Week struct{ Runs []string }

const dayWidth, runWidth = 24.0, 2.4

// newWeek draws the runs of the seven days that begin with the day of from.
// Both are in the time zone of the schedule.
func newWeek(from time.Time, runs []time.Time) Week {
	y, m, d := from.Date()
	begin := time.Date(y, m, d, 0, 0, 0, 0, from.Location())
	var w Week
	for _, r := range runs {
		r = r.In(from.Location())
		ry, rm, rd := r.Date()
		// The clock and not the hours that have passed: a day with a change of
		// the clock is as wide as any other.
		n := days(begin, time.Date(ry, rm, rd, 0, 0, 0, 0, from.Location()))
		if n < 0 || n > 6 {
			continue
		}
		x := (float64(n) + (float64(r.Hour())+float64(r.Minute())/60)/24) * dayWidth
		w.Runs = append(w.Runs, strings.TrimSuffix(fmt.Sprintf("%.1f", x), ".0"))
	}
	return w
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

// Weekday is a box for one day of the week.
type Weekday struct {
	Value, Short, Long string
	On                 bool
}

// weekdays are the boxes of a form. Their name on the page is "day".
func weekdays(f *Form) []Weekday {
	var out []Weekday
	for i := range 7 {
		long := time.Weekday((i + 1) % 7).String()
		v := strings.ToLower(long[:3])
		out = append(out, Weekday{v, long[:3], long, f.Is("day", v)})
	}
	return out
}

// Question is one question of a review, beside the evidence it is about.
type Question struct {
	ID, Text, Hint string
	Answer         string // "yes", "no" or ""
	Note, Error    string
}

// Chapter is one section in a table of contents. What is always there is
// Fixed.
type Chapter struct {
	Text, Size string
	Fixed      bool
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
		return Mark{Text: core.ScanStateLabel(state), Icon: "close"}
	}
	return Mark{Text: core.ScanStateLabel(state), Icon: "check"}
}
