package web

import (
	"fmt"
	"strconv"
	"strings"
)

// Pictures: the bar with its parts, a line, columns and a bridge. They are the
// functions bar, line, columns and bridge of design/src/parts.py, and
// TestPartsAreTheDesign compares what comes out of both. Text is HTML or stands
// at a fixed size, only the plot is stretched, so nothing needs a script. Every
// number of a picture also stands in a table or a list on its page.

// Slice is one part of a bar. Kind says how sure we are, in the letters of the
// design: x exposed, v by version, u not decided, s not exposed, o nothing open,
// n not checked, d done, r repaired, t not yet.
type Slice struct {
	Kind string
	N    int
	Text string // "" is the word of the kind
}

var sliceWords = map[string]string{"x": "Exposed", "v": "By version", "u": "Not decided", "s": "Not exposed", "o": "Nothing open", "n": "Not checked", "d": "Done", "r": "Repaired", "t": "Not yet"}

// Stack is one whole and its parts, from newStack. The partial "bar" draws it.
type Stack struct {
	Class, Label string
	Track        bool // the whole is larger than the parts
	Rects        []rect
}

type rect struct {
	Class, X, Width, Y, Height, Tip string
	Gap                             bool
}

func percent(x float64) string { return strconv.FormatFloat(x, 'f', 2, 64) + "%" }

// newStack makes a bar. of is the whole when it is more than the sum. what
// begins the sentence for a reader: "Findings". A small part keeps 1.2 percent,
// so that it does not vanish.
func newStack(class, what string, of int, slices ...Slice) Stack {
	b := Stack{Class: class, Track: of > 0}
	var parts []Slice
	sum := 0
	for _, p := range slices {
		if p.N > 0 {
			if p.Text == "" {
				p.Text = sliceWords[p.Kind]
			}
			parts, sum = append(parts, p), sum+p.N
		}
	}
	if len(parts) == 0 {
		b.Label, b.Track = "Nothing", true
		return b
	}
	total := max(of, sum)
	widths, all := make([]float64, len(parts)), 0.0
	var says []string
	for i, p := range parts {
		widths[i] = max(100*float64(p.N)/float64(total), 1.2)
		all += widths[i]
		says = append(says, p.Text+" "+num(p.N))
	}
	k, x := 100*float64(sum)/float64(total)/all, 0.0
	for i, p := range parts {
		w := widths[i] * k
		r := rect{Class: "g-" + p.Kind, X: percent(x), Width: percent(w), Height: "100%", Tip: p.Text + "|" + num(p.N)}
		switch p.Kind {
		case "v", "o":
			half := rect{Class: "g-" + p.Kind + "2", X: r.X, Width: r.Width, Y: "50%", Height: "50%"}
			if p.Kind == "o" {
				half.Y, half.Height = "38%", "24%"
			}
			r.Class += "1"
			b.Rects = append(b.Rects, r, half)
		default:
			b.Rects = append(b.Rects, r)
		}
		if x += w; i < len(parts)-1 || of > 0 && x < 99.5 {
			b.Rects = append(b.Rects, rect{X: percent(x), Gap: true})
		}
	}
	b.Label = strings.Join(says, ", ")
	if what != "" {
		b.Label = what + ": " + b.Label
	}
	return b
}

// Chart is a picture with an axis: newLine, newColumns or newBridge. The partial
// "chart" draws it.
type Chart struct {
	Name   string // for a reader: what it shows and how it ends
	Class  string // h-s, h-m or h-l: how high it is
	Values []string
	Grid   []gridLine
	Labels []string
	Cols   int // the labels stand below their columns
	Marks  []chartMark
}

type gridLine struct {
	Class, Y string
}

// chartMark is one thing in the plot. Exactly one of the shapes is set by Kind:
// area, rect, dot, text.
type chartMark struct {
	Kind, Class, Wash, Line     string
	X, Y, Width, Height, Radius string
	Round                       bool
	DX, DY, Anchor, Text, Tip   string
}

func newChart(class, name string, top int, labels []string, steps int) *Chart {
	c := &Chart{Name: name, Class: class, Labels: labels}
	for i := range steps + 1 {
		part := float64(i) / float64(steps)
		g := gridLine{"ax", strconv.FormatFloat(100*part, 'g', -1, 64)}
		if i == steps {
			g.Class = "base"
		}
		c.Values, c.Grid = append(c.Values, num(int(float64(top)*(1-part)+.5))), append(c.Grid, g)
	}
	return c
}

// chartEvent is a line in a plot with a word: "Content 41".
type chartEvent struct {
	At   int
	Text string
}

// newLine draws one row of numbers over time, the last one with its value. tips
// has the words for each day: "24 Dec|54".
func newLine(class, name string, values []int, top int, labels, tips []string, event *chartEvent) *Chart {
	c := newChart(class, name, top, labels, 2)
	n := len(values)
	x := func(i int) float64 { return 100 * float64(i) / float64(max(n-1, 1)) }
	y := func(v int) float64 { return 100 * (1 - float64(v)/float64(top)) }
	points := make([]string, n)
	for i, v := range values {
		points[i] = fmt.Sprintf("%.2f %.2f", x(i), y(v))
	}
	path := strings.Join(points, "L")
	c.Marks = append(c.Marks, chartMark{Kind: "area", Wash: "M0 100L" + path + "L100 100Z", Line: "M" + path})
	if event != nil {
		c.Marks = append(c.Marks, chartMark{Kind: "rect", Class: "mk", X: percent(x(event.At)), Width: "1", Height: "100%"},
			chartMark{Kind: "text", X: percent(x(event.At)), DX: "-6", Y: "11", Anchor: "end", Text: event.Text})
	}
	last := percent(y(values[n-1]))
	c.Marks = append(c.Marks, chartMark{Kind: "dot", Y: last}, chartMark{Kind: "text", Class: "val", X: "100%", Y: last, DY: "-11", Anchor: "end", Text: num(values[n-1])})
	step := 100 / float64(max(n-1, 1))
	for i := range values {
		c.Marks = append(c.Marks, chartMark{Kind: "rect", Class: "hit", X: percent(x(i) - step/2), Width: percent(step), Height: "100%", Tip: tips[i]})
	}
	return c
}

// newColumns draws a number for each day in one tone. last is the text above the
// last column.
func newColumns(class, name, tone string, values []int, top int, labels, tips []string, last string) *Chart {
	c := newChart(class, name, top, labels, 1)
	s := 100 / float64(len(values))
	for i, v := range values {
		h := 100 * float64(v) / float64(top)
		if v > 0 {
			c.Marks = append(c.Marks, chartMark{Kind: "rect", Class: "g-" + tone, X: percent(float64(i)*s + s*.16), Y: percent(100 - h), Width: percent(s * .68), Height: percent(h), Round: true})
		}
		c.Marks = append(c.Marks, chartMark{Kind: "rect", Class: "hit", X: percent(float64(i) * s), Width: percent(s), Height: "100%", Tip: tips[i]})
	}
	if last != "" {
		c.Marks = append(c.Marks, chartMark{Kind: "text", Class: "val", X: "100%", Y: percent(100 - 100*float64(values[len(values)-1])/float64(top)), DY: "-6", Anchor: "end", Text: last})
	}
	return c
}

// BridgeStep is a cause between two numbers. The first and the last are totals.
type BridgeStep struct {
	Text  string
	N     int
	Total bool
}

// newBridge leads from one number to another, each step with its cause.
func newBridge(class, name string, steps []BridgeStep, top int) *Chart {
	labels := make([]string, len(steps))
	for i, x := range steps {
		labels[i] = x.Text
	}
	c := newChart(class, name, top, labels, 2)
	c.Cols = len(steps)
	s, now := 100/float64(len(steps)), 0
	y := func(v int) float64 { return 100 * (1 - float64(v)/float64(top)) }
	for i, x := range steps {
		high, low, tone, text := max(now, now+x.N), min(now, now+x.N), "down", signed(x.N)
		if now += x.N; x.N > 0 {
			tone = "up"
		}
		if x.Total {
			high, low, tone, text, now = x.N, 0, "tot", num(x.N), x.N
		}
		at := float64(i) * s
		c.Marks = append(c.Marks, chartMark{Kind: "rect", Class: tone, X: percent(at + s*.2), Y: percent(y(high)), Width: percent(s * .6), Height: percent(max(y(low)-y(high), 1)), Round: true, Tip: x.Text + "|" + text},
			chartMark{Kind: "text", Class: "val", X: percent(at + s/2), Y: percent(y(high)), DY: "-6", Anchor: "middle", Text: text})
		if i < len(steps)-1 {
			c.Marks = append(c.Marks, chartMark{Kind: "rect", Class: "join", X: percent(at + s*.8), Y: percent(y(now)), Width: percent(s * .4), Height: "1"})
		}
	}
	return c
}
