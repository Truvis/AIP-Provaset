package page

// Shape is a simple drawing in a square box: a circle, the right half of a
// disc, or a line through points. HTML and PDF draw the same shapes.
type Shape struct {
	X, Y, R float64
	Half    bool         // only the right half, filled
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
		return []Shape{{X: 8, Y: 8, R: 5.5, Width: 2.5}}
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
		x := ring(8.5)
		x.Width = 4
		return []Shape{x}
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
	return map[Mark]string{MarkExposed: "\u25CF", MarkByVersion: "\u25CE", MarkUnknown: "\u25D0", MarkStopped: "\u2296", MarkNoVersion: "\u25CC", MarkBanner: "\u2299", MarkFlag: "\u2691"}[m]
}

// Colour is the colour of a mark.
func (m Mark) Colour() string {
	switch m {
	case MarkExposed, MarkByVersion, MarkFlag:
		return ColourAct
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
	}
	return "\u25A0"
}

// Colours of a report. Red is for exposed and ochre for not checked or late,
// and for nothing else.
const (
	ColourInk     = "#12191b"
	ColourInk2    = "#434e4c"
	ColourInk3    = "#616c6a"
	ColourRule    = "#d3dad8"
	ColourControl = "#7b8785"
	ColourQuiet   = "#7f8b88"
	ColourAct     = "#b82418"
	ColourAttend  = "#7a6100"
	ColourOchre   = "#a67c00"
	ColourPaper   = "#ffffff"
)

// FillColour is the colour of a fill.
func FillColour(f Fill) string {
	switch f {
	case FillExposed:
		return ColourAct
	case FillAttend:
		return ColourOchre
	case FillInk:
		return ColourInk
	}
	return ColourQuiet
}
