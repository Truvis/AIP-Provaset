package page

import "fmt"

// Shape is a simple drawing in a square box: a circle, the right half of a
// disc, or a line through points. HTML and PDF draw the same shapes.
type Shape struct {
	X, Y, R float64
	Half    bool         // only the right half, filled
	Low     bool         // only the lower half, filled
	Line    [][2]float64 // instead of a circle
	Filled  bool
	Width   float64 // of the stroke
	Dash    [2]float64
}

// MarkBox and NodeBox are the sizes of the boxes that the shapes are drawn in.
const (
	MarkBox = 16
	NodeBox = 24
)

// MarkShapes draws the sign of a verdict or of a flaw that is known to be
// exploited.
func MarkShapes(m Mark) []Shape {
	ring := Shape{X: 8, Y: 8, R: 6, Width: 1.5}
	switch m {
	case MarkExposed:
		return []Shape{{X: 8, Y: 8, R: 6.75, Filled: true}}
	case MarkByVersion:
		return []Shape{ring, {X: 8, Y: 8, R: 6, Low: true, Filled: true}}
	case MarkUnknown:
		return []Shape{ring, {X: 8, Y: 8, R: 6, Half: true, Filled: true}}
	case MarkStopped:
		return []Shape{ring, {Line: [][2]float64{{4.5, 8}, {11.5, 8}}, Width: 1.5}}
	case MarkBanner:
		return []Shape{ring, {X: 8, Y: 8, R: 2.25, Filled: true}}
	case MarkFlag:
		return []Shape{{Line: [][2]float64{{3.5, 14}, {3.5, 2.5}, {12, 2.5}, {10, 5.5}, {12, 8.5}, {3.5, 8.5}}, Width: 1.5}}
	case MarkNoVersion:
		ring.Dash = [2]float64{2.1, 2.6}
	case MarkYes:
		return []Shape{{X: 8, Y: 8, R: 4.8, Filled: true}}
	case MarkOnlyIf:
		return []Shape{{X: 8, Y: 8, R: 4.6, Width: 1.5}, {X: 8, Y: 8, R: 4.6, Half: true, Filled: true}}
	case MarkNotChecked: // a question mark
		return []Shape{{Line: [][2]float64{{5.4, 6.2}, {5.7, 5}, {6.6, 4.1}, {8, 3.7}, {9.5, 4.1}, {10.4, 5.1}, {10.4, 6.4}, {9.7, 7.5}, {8.5, 8.5}, {8, 9.6}}, Width: 1.6}, {X: 8, Y: 12.4, R: 1, Filled: true}}
	case MarkProtected: // a shield with a tick
		return []Shape{{Line: [][2]float64{{8, 1.9}, {13, 3.7}, {13, 7.7}, {12.3, 10.6}, {10.6, 12.7}, {8, 14}, {5.4, 12.7}, {3.7, 10.6}, {3, 7.7}, {3, 3.7}, {8, 1.9}}, Width: 1.4}, {Line: [][2]float64{{5.7, 7.9}, {7.4, 9.6}, {10.4, 6.3}}, Width: 1.4}}
	case MarkNotInUse:
		return []Shape{{X: 8, Y: 8, R: 4.6, Width: 1.5}, {Line: [][2]float64{{6, 8}, {10, 8}}, Width: 1.5}}
	case MarkAttacked: // a target
		return []Shape{{X: 8, Y: 8, R: 5, Width: 1.5}, {X: 8, Y: 8, R: 1.5, Filled: true}}
	}
	return []Shape{ring}
}

// AlertShapes is the sign of a note.
func AlertShapes() []Shape {
	return []Shape{{Line: [][2]float64{{8, 2.5}, {14, 13.5}, {2, 13.5}, {8, 2.5}}, Width: 1.5}, {Line: [][2]float64{{8, 6.5}, {8, 9.7}}, Width: 1.5}, {X: 8, Y: 11.6, R: .9, Filled: true}}
}

// NodeShapes draws the sign of a link in a chain. The last one shows the
// verdict.
func NodeShapes(n Node, verdict Mark) []Shape {
	ring := func(r float64) Shape { return Shape{X: 12, Y: 12, R: r, Width: 2} }
	switch n {
	case NodeHolds:
		return []Shape{{X: 12, Y: 12, R: 6, Filled: true}}
	case NodeOpen:
		return []Shape{ring(5)}
	case NodeBlank:
		x := ring(5)
		x.Dash = [2]float64{2.4, 2.8}
		return []Shape{x}
	case NodeGap:
		return []Shape{ring(8), {X: 12, Y: 12, R: 8, Half: true, Filled: true}}
	case NodeStop:
		return []Shape{ring(8), {Line: [][2]float64{{7.5, 12}, {16.5, 12}}, Width: 2}}
	}
	switch verdict {
	case MarkExposed:
		return []Shape{{X: 12, Y: 12, R: 10, Filled: true}}
	case MarkByVersion:
		return []Shape{ring(9), {X: 12, Y: 12, R: 9, Low: true, Filled: true}}
	case MarkUnknown:
		return []Shape{ring(9), {X: 12, Y: 12, R: 9, Half: true, Filled: true}}
	case MarkStopped:
		return []Shape{ring(9), {Line: [][2]float64{{7, 12}, {17, 12}}, Width: 2}}
	case MarkBanner:
		return []Shape{ring(9), {X: 12, Y: 12, R: 3, Filled: true}}
	}
	x := ring(9)
	x.Dash = [2]float64{3, 3.6}
	return []Shape{x}
}

// Sign is the character for a mark, for a format that writes text and does not
// draw. The word beside it says the same.
func (m Mark) Sign() string {
	return map[Mark]string{MarkExposed: "\u25CF", MarkByVersion: "\u25D2", MarkUnknown: "\u25D0", MarkStopped: "\u2296", MarkNoVersion: "\u25CC", MarkBanner: "\u2299", MarkFlag: "\u2691",
		MarkYes: "\u25CF", MarkNotChecked: "?", MarkOnlyIf: "\u25D0", MarkProtected: "\u2713", MarkNotInUse: "\u2296", MarkAttacked: "\u25CE"}[m]
}

// Colour is the colour of a mark.
func (m Mark) Colour() string {
	switch m {
	case MarkExposed, MarkFlag:
		return ColourAct
	case MarkByVersion:
		return ColourVersion
	case MarkYes, MarkAttacked:
		return ColourInk
	case MarkProtected:
		return ColourLink
	}
	return ColourInk2
}

// Sign is the character for a fill, in a key and in a calendar.
func (f Fill) Sign() string {
	switch f {
	case FillHollow:
		return "\u25A1"
	case FillNothing:
		return "\u2581"
	case FillLine:
		return "\u2013"
	case FillVersion:
		return "\u2B13"
	}
	return "\u25A0"
}

// Colours of a report. Red is for exposed, a violet grey for an old version
// that nobody has proven to be exposed, ochre for not checked or late, green for
// in time, and each of them for nothing else. They are the light colours of the
// console (design/themes.css).
const (
	ColourInk     = "#101b21"
	ColourInk2    = "#3f494f"
	ColourInk3    = "#596469"
	ColourRule    = "#cfd7dc"
	ColourControl = "#778289"
	ColourQuiet   = "#7f8b91"
	ColourBand    = "#e2eaee"
	ColourAct     = "#ba1616"
	ColourVersion = "#786880"
	// ColourVersionLight is the upper half of an area for an old version.
	ColourVersionLight = "#dcd6df"
	ColourAttend       = "#7e5b00"
	ColourOchre        = "#ac7b06"
	ColourDone         = "#066a48"
	ColourPaper        = "#ffffff"

	// The colours of design A, for the reports that look like it. Each severity has its own,
	// and ink that can be read on it.
	ColourPlainInk  = "#121b2a"
	ColourPlainInk2 = "#526077"
	ColourPlainRule = "#dde4ec"
	ColourPlainWell = "#f3f6fa"
	ColourLink      = "#0f479f"
)

var severityColours = map[Fill][2]string{FillCritical: {"#b3142b", "#ffffff"}, FillHigh: {"#ec7424", "#1c1206"}, FillMedium: {"#f2be3a", "#1c1606"}, FillLow: {"#27a0b5", "#04161a"}, FillInfo: {"#aeb9c6", "#121b2a"}, FillNotRated: {"#d5dce5", "#121b2a"}}

// InkOn is the colour of a word on the field of a severity.
func InkOn(f Fill) string {
	if c, ok := severityColours[f]; ok {
		return c[1]
	}
	return ColourPaper
}

// Mix is a colour with a share of white.
func Mix(hex string, white float64) string {
	var c [3]int
	if _, err := fmt.Sscanf(hex, "#%02x%02x%02x", &c[0], &c[1], &c[2]); err != nil {
		return hex
	}
	for i := range c {
		c[i] += int(white * float64(255-c[i]))
	}
	return fmt.Sprintf("#%02x%02x%02x", c[0], c[1], c[2])
}

// DotQuiet is how much white the dot of a machine without such a flaw has.
const DotQuiet = .28

// FillColour is the colour of a fill.
func FillColour(f Fill) string {
	if c, ok := severityColours[f]; ok {
		return c[0]
	}
	switch f {
	case FillExposed:
		return ColourAct
	case FillVersion:
		return ColourVersion
	case FillAttend:
		return ColourOchre
	case FillDone:
		return ColourDone
	case FillInk:
		return ColourInk
	}
	return ColourQuiet
}
