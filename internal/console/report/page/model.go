// Package page turns the document of a report into sections, sentences,
// tables and drawings. It knows the words and nothing about HTML or PDF: both
// writers draw the same Page, so they cannot show different numbers.
//
// The look is that of design/500/paper-*.html and design/paper.css. Red means
// exposed, a violet grey an old version, and ochre means not checked or late.
// The colour of a brand is for the head of the first page and for the names of
// the sections, never for data (decision U11).
package page

import "strings"

// Page is a report that is ready to be drawn.
type Page struct {
	Title, Subtitle string
	// Cover are the paragraphs of a note below the title, by the person who made
	// the report.
	Cover []string
	Brand Brand
	// State is the short line about the time of the data, for the head of the
	// following pages.
	State    string
	Handling string
	Footer   string
	// Number is the short name of the report, for example "R-7K2M9QAB".
	Number   string
	Sections []Section
	// Rows is how many rows of the lists are shown, TotalRows how many there
	// are.
	Rows, TotalRows int
	// Outline are the sections as they were asked for. Sections has those that
	// found nothing in one.
	Outline []Outlined
	// Says and More are the answer in the head of a type whose sections have
	// none. Front says what stands there. Own is set for a report whose parts
	// somebody chose: its title is in the head, and every part stays whole.
	Says string
	More []Span
	Own  bool
	// Dots are the machines in the head of the management report, one dot for
	// each, nil for other types and for many machines.
	Dots *Dots
	// Short are four facts about the data below the head.
	Short []Short
	// Plain is the look of design A, for the types of core.ReportKinds: a line with Title and
	// Date above every page, Says and More below it on the first one, and no cover. Source
	// stands at the end and says what the report rests on.
	Plain  bool
	Date   string
	Source []Span
}

// Lead is the name of a section in front of its only sentence.
func (s Section) Lead() string {
	if strings.HasSuffix(s.Name, "?") || strings.HasSuffix(s.Name, "!") {
		return s.Name + " "
	}
	return s.Name + ". "
}

// ShortState is State for the head of a page. A name that is too long for one
// line is cut, and the date never is.
func (p *Page) ShortState(fits func(string) bool) string {
	if fits(p.State) {
		return p.State
	}
	date := p.State[max(strings.LastIndex(p.State, "State of "), 0):]
	name := []rune(p.Brand.Name)
	for n := len(name) - 1; n > 0; n-- {
		if s := strings.TrimSpace(string(name[:n])) + " [...] " + date; fits(s) {
			return s
		}
	}
	return date
}

// Outlined is a section with the number of its rows.
type Outlined struct {
	Key, Name   string
	Rows, Total int
}

// Brand is the head of the first page.
type Brand struct {
	Name     string
	Logo     []byte
	LogoType string // "image/png", "image/jpeg" or ""
	By       []string
	Accent   string // "" for ink
}

// Section is one part of a report. Its name stands in the margin, or above a
// wide one.
type Section struct {
	Key, Name, Note string
	Wide            bool
	Blocks          []Block
	// Empty marks a section that has one sentence, which says that there is
	// nothing to list.
	Empty bool
	// Doubt is why such a sentence can be wrong: machines were not checked. The
	// sentence has it behind it, and the remark when several stand together.
	Doubt string
	// Brief is a table of the first rows for a section whose blocks need pages. A
	// slide shows it in their place.
	Brief *Table
	// File says which file has the whole list, "" when no file has it.
	File string
	// Rows is how many rows of its list the section shows, Total how many there
	// are. Both are 0 for a section without a list.
	Rows, Total int
}

// Block is a piece of a section. The types below are all there are.
type Block interface{ block() }

// Style of a piece of text. Several can be combined.
type Style uint8

const (
	Strong Style = 1 << iota
	Mono         // a value that was read from a machine or a feed
	Quiet        // second ink
	Attend       // ochre: late, not checked, not read
	Act          // red: exposed
	Whole        // never broken over two lines
	Loose        // may be broken behind . - / _ : and ,
)

// Has reports whether a style is set.
func (s Style) Has(x Style) bool { return s&x != 0 }

// Mark is a small sign in front of a word. Colour never stands alone.
type Mark string

// The marks.
const (
	MarkExposed   Mark = "exposed"
	MarkByVersion Mark = "byversion"
	MarkUnknown   Mark = "unknown"
	MarkStopped   Mark = "stopped"
	MarkNoVersion Mark = "noversion"
	MarkBanner    Mark = "banner"
	MarkFlag      Mark = "flag"
	// The five answers to "does it apply here", with the icons of the pages.
	MarkYes        Mark = "yes"
	MarkNotChecked Mark = "not_checked"
	MarkOnlyIf     Mark = "only_if"
	MarkProtected  Mark = "protected"
	MarkNotInUse   Mark = "not_in_use"
	// MarkAttacked says that attackers use it.
	MarkAttacked Mark = "attacked"
)

// Span is text of one style. Text is plain: the writer escapes it. All text
// from outside went through core.Visible.
type Span struct {
	Text  string
	Style Style
	Link  string // an https address that went through core.SafeLink
	Mark  Mark   // drawn in front of the text
}

// Line is one line of a cell or of a note. It wraps when it is too long. Code is a command
// to copy: it stands in a box of its own.
type Line struct {
	Spans []Span
	Small bool
	Code  bool
}

// Fact is a name and what it is.
type Fact struct {
	Name string
	Text []Span
}

// Facts is a list of facts in two columns, or in one.
type Facts struct {
	Items []Fact
	One   bool
}

// Answer is the sentence that the report opens with.
type Answer struct{ Text string }

// Para is a paragraph.
type Para struct {
	Spans []Span
	Look  Look
}

// Look is the size of a paragraph.
type Look uint8

const (
	Normal Look = iota
	Lead        // below the answer
	Small       // a remark
	Limit       // the last section
)

// Figure is a number with what it counts.
type Figure struct{ Number, Label string }

// Levels are the severities side by side, each with its number, its colour and its name.
type Levels []Level

// Level is one of them.
type Level struct {
	N    int
	Name string
	Fill Fill
}

// Figures are up to four of them side by side.
type Figures []Figure

// Asks are requests for a decision, numbered, in a box of their own. Foot says
// where they come from.
type Asks struct {
	Items []AskItem
	Foot  string
}

// AskItem is one request: what to do, and why.
type AskItem struct{ Do, Why string }

// Heading is a small heading inside of a section.
type Heading struct{ Text string }

// Columns are two halves side by side.
type Columns struct{ Left, Right []Block }

// Note is a fact that a reader must not miss.
type Note struct{ Items []Line }

// Fill is the look of an area in a drawing.
type Fill string

// The fills.
const (
	FillExposed Fill = "exposed" // red
	FillVersion Fill = "version" // violet grey, half filled
	FillOther   Fill = "other"   // grey
	FillAttend  Fill = "attend"  // ochre
	FillDone    Fill = "done"    // green: in time
	FillInk     Fill = "ink"
	FillHollow  Fill = "hollow" // a frame
	FillNothing Fill = "nothing"
	// FillLine is a thin line in the middle: there was nothing to check.
	FillLine Fill = "line"
	// The five severities and what nobody has rated.
	FillCritical Fill = "critical"
	FillHigh     Fill = "high"
	FillMedium   Fill = "medium"
	FillLow      Fill = "low"
	FillInfo     Fill = "info"
	FillNotRated Fill = "not_rated"
)

// Key explains the fills of the drawing below it.
type Key struct {
	Items []KeyItem
	Extra string
}

// KeyItem is one fill with its name.
type KeyItem struct {
	Fill Fill
	Text string
}

// Part is a piece of a bar, from 0 to 1 of its width.
type Part struct {
	From, To float64
	Fill     Fill
}

// Bar is a horizontal bar. Its numbers stand beside it.
type Bar struct {
	Parts []Part
	// Grid are thin lines through the row, Now is a stronger one, below 0 for
	// none.
	Grid []float64
	Now  float64
}

// Badge is a word on a field of a colour: the severity of a row.
type Badge struct {
	Text string
	Fill Fill
}

// Cell is a cell of a table: text, a badge, a bar or a square.
type Cell struct {
	Badge  Badge
	Lines  []Line
	Bar    *Bar
	Square Fill
	// Says is the word for a square, for people who cannot see it.
	Says string
}

// Col is a column of a table.
type Col struct {
	Head string
	// Right puts numbers at the right edge. Fit makes the column as narrow as
	// its longest line. Share is the part of the rest that another column
	// gets, 1 by default.
	Right, Fit bool
	Share      float64
	// Axis are the labels above a column of bars.
	Axis []Tick
	// Silent hides the head from the eye and not from a screen reader.
	Silent bool
}

// Tick is a label at a place from 0 to 1.
type Tick struct {
	At   float64
	Text string
}

// RowKind tells apart what a row is.
type RowKind uint8

const (
	Plain RowKind = iota
	Group         // a heading over the rows that follow
	Sum           // a total
)

// Row is a row of a table. The first cell is its name.
type Row struct {
	Kind  RowKind
	Cells []Cell
}

// Table is a list. The head is repeated on every page.
type Table struct {
	Cols []Col
	Rows []Row
	// Narrow keeps it from using the whole width. Tight is for a calendar.
	Narrow, Tight bool
	// Name is what the table lists, for a reader that is told and sees no heading.
	Name string
	// Data are the numbers behind the bars, nil when there are none.
	Data *Data
}

// Data are the numbers behind a drawing. PowerPoint draws them by itself, so
// that people can change them.
type Data struct {
	// Unit is what the numbers count: "Machines". A chart without it can be read
	// as anything.
	Unit   string
	Names  []string // of the places on the axis
	Series []Series
	// Stacked says that the series are parts of one number.
	Stacked bool
}

// Series is one kind of number, one for each name.
type Series struct {
	Name   string
	Fill   Fill
	Values []int
}

// Chart is a drawing with one axis of time below several plots. Label says in
// words what it shows.
type Chart struct {
	Label string
	Plots []Plot
	X     []Tick
}

// Plot is one scale. Heights are from 0, the ground, to 1.
type Plot struct {
	Caption, Sub string
	Low          bool // a third of the height
	Y            []Tick
	Lines        []Curve
	Columns      []Column
	Dots         []Dot
	// Limit is a dashed line across the plot, below 0 for none.
	Limit float64
	// Events are thin upright lines with a name.
	Events []Event
	// Ends are the labels at the right of the plot.
	Ends []End
	// Data are the numbers of the line or of the columns, nil when a plot has
	// none that a chart of an office program could take.
	Data *Data
}

// Event is a thin upright line with a name.
type Event struct {
	At   float64
	Text string
	Low  bool // the name stands at the foot of the plot, where no curve is
}

// Curve is a line through points.
type Curve struct {
	Points [][2]float64
	Fill   Fill
}

// Column is an upright bar, From to To in height.
type Column struct {
	Left, Right, From, To float64
	Fill                  Fill
}

// Dot is a marked point of a line, with its value. Without a fill it is the value alone.
type Dot struct {
	X, Y  float64
	Fill  Fill
	Text  string
	Below bool
}

// End names the last value of a line.
type End struct {
	Y            float64
	Strong, Text string
}

// MachineHead opens the findings of one machine.
type MachineHead struct {
	Name []Span
	Text []Span
}

// Finding is one finding with its chain of checks.
type Finding struct {
	Title string
	Meta  [][]Span
	Links []Link
}

// Wire is how a chain looks at a link and below it.
type Wire uint8

const (
	WireInk       Wire = iota
	WireLive           // every link holds: red
	WireGap            // this value was not read
	WireAfterGap       // below such a link
	WireStop           // this link prevents exposure
	WireAfterStop      // below such a link
)

// Node is the sign of a link.
type Node uint8

const (
	NodeHolds Node = iota
	NodeOpen       // a mitigation that is not in place
	NodeBlank      // nothing to check
	NodeGap
	NodeStop
	NodeVerdict
)

// Link is one check: what it is, what was read, what it rests on.
type Link struct {
	Wire  Wire
	Node  Node
	Name  string
	Check []Span
	Reads []Line
	Rests []Line
	// Verdict is set for the last link.
	Verdict     string
	VerdictMark Mark
	Then        []Line
}

func (Facts) block()       {}
func (Answer) block()      {}
func (Para) block()        {}
func (Figures) block()     {}
func (Levels) block()      {}
func (Asks) block()        {}
func (Heading) block()     {}
func (Columns) block()     {}
func (Note) block()        {}
func (Key) block()         {}
func (Bar) block()         {}
func (*Table) block()      {}
func (*Chart) block()      {}
func (MachineHead) block() {}
func (Finding) block()     {}
