// Package draw makes the pictures for the formats that cannot draw by
// themselves: a chart of a Word document, and the bars in its tables. One
// drawing is written twice, as SVG, which stays sharp at any size, and as PNG
// for programs that do not know SVG. Letters are drawn as shapes, so a picture
// looks the same on a system without the fonts of the report.
package draw

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	imagedraw "image/draw"
	_ "image/jpeg" // a logo
	"image/png"
	"math"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"

	"provaset/internal/console/report/fonts"
	"provaset/internal/console/report/page"
)

// Picture is a drawing. Its size is in points, with 0,0 at the upper left.
type Picture struct {
	W, H  float64
	areas []area
}

// area is a filled shape.
type area struct {
	colour string // "#rrggbb"
	path   []step
}

// step is one piece of an outline: 'M', 'L', 'Q', 'C' or 'Z'.
type step struct {
	op byte
	p  [3][2]float64
}

func (p *Picture) fill(colour string, path []step) {
	if n := len(p.areas); n > 0 && p.areas[n-1].colour == colour {
		p.areas[n-1].path = append(p.areas[n-1].path, path...)
		return
	}
	p.areas = append(p.areas, area{colour, path})
}

// poly is a closed shape with straight edges. Every shape runs the same way
// round, so that two that overlap stay filled.
func poly(points ...[2]float64) []step {
	turn := 0.0
	for i, a := range points {
		b := points[(i+1)%len(points)]
		turn += a[0]*b[1] - b[0]*a[1]
	}
	out := make([]step, 0, len(points)+1)
	for i := range points {
		q := points[i]
		if turn < 0 {
			q = points[len(points)-1-i]
		}
		out = append(out, step{op: 'L', p: [3][2]float64{q}})
	}
	out[0].op = 'M'
	return append(out, step{op: 'Z'})
}

func (p *Picture) rect(x, y, w, h float64, colour string) {
	p.fill(colour, poly([2]float64{x, y}, [2]float64{x + w, y}, [2]float64{x + w, y + h}, [2]float64{x, y + h}))
}

func (p *Picture) frame(x, y, w, h, thick float64, colour string) {
	p.rect(x, y, w, thick, colour)
	p.rect(x, y+h-thick, w, thick, colour)
	p.rect(x, y+thick, thick, h-2*thick, colour)
	p.rect(x+w-thick, y+thick, thick, h-2*thick, colour)
}

func (p *Picture) disc(x, y, r float64, colour string) {
	const k = .5522847498
	c := func(a, b, d [2]float64) step { return step{op: 'C', p: [3][2]float64{a, b, d}} }
	p.fill(colour, []step{
		{op: 'M', p: [3][2]float64{{x + r, y}}},
		c([2]float64{x + r, y + k*r}, [2]float64{x + k*r, y + r}, [2]float64{x, y + r}),
		c([2]float64{x - k*r, y + r}, [2]float64{x - r, y + k*r}, [2]float64{x - r, y}),
		c([2]float64{x - r, y - k*r}, [2]float64{x - k*r, y - r}, [2]float64{x, y - r}),
		c([2]float64{x + k*r, y - r}, [2]float64{x + r, y - k*r}, [2]float64{x + r, y}),
		{op: 'Z'},
	})
}

// curve is a line through points with round corners.
func (p *Picture) curve(points [][2]float64, thick float64, colour string) {
	for i, q := range points {
		if i > 0 {
			o := points[i-1]
			dx, dy := q[0]-o[0], q[1]-o[1]
			n := math.Hypot(dx, dy)
			if n < 1e-6 {
				continue
			}
			ax, ay := -dy/n*thick/2, dx/n*thick/2
			p.fill(colour, poly([2]float64{o[0] + ax, o[1] + ay}, [2]float64{q[0] + ax, q[1] + ay}, [2]float64{q[0] - ax, q[1] - ay}, [2]float64{o[0] - ax, o[1] - ay}))
		}
		p.disc(q[0], q[1], thick/2, colour)
	}
}

func (p *Picture) dashes(x1, y, x2, thick, on, off float64, colour string) {
	for x := x1; x < x2; x += on + off {
		p.rect(x, y-thick/2, min(on, x2-x), thick, colour)
	}
}

// Face is one of the fonts of a report.
type Face uint8

const (
	Regular Face = iota
	Bold
	Mono
	MonoBold
	fallback
	fallbackBold
	faceCount
)

var faceFiles = [faceCount]string{"InstrumentSans-Regular", "InstrumentSans-SemiBold", "SplineSansMono-Regular", "SplineSansMono-SemiBold", "NotoSans-Regular", "NotoSans-SemiBold"}

const units = 1000 // the size at which glyphs are read

type outline struct {
	path    []step // in thousandths of the size, above the base line negative
	advance float64
}

// letters reads glyphs and keeps them. A report has few different ones.
type letters struct {
	mu    sync.Mutex
	fonts [faceCount]*sfnt.Font
	known [faceCount]map[rune]*outline
	buf   sfnt.Buffer
}

var shared letters

func (l *letters) get(f Face, r rune) *outline {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.read(f, r)
}

func (l *letters) read(f Face, r rune) *outline {
	if g, ok := l.known[f][r]; ok {
		return g
	}
	if l.fonts[f] == nil {
		x, err := sfnt.Parse(fonts.PDF(faceFiles[f]))
		if err != nil {
			panic("the font " + faceFiles[f] + " cannot be read: " + err.Error()) // it is part of the program
		}
		l.fonts[f], l.known[f] = x, map[rune]*outline{}
	}
	var g *outline
	at, err := l.fonts[f].GlyphIndex(&l.buf, r)
	switch {
	case err == nil && at != 0:
		g = l.load(f, at)
	case f < fallback:
		g = l.read(fallback+f%2, r)
	}
	if g == nil {
		g = &outline{advance: .6 * units} // no font has it: room for one letter
	}
	l.known[f][r] = g
	return g
}

func (l *letters) load(f Face, at sfnt.GlyphIndex) *outline {
	advance, err := l.fonts[f].GlyphAdvance(&l.buf, at, fixed.I(units), font.HintingNone)
	if err != nil {
		return nil
	}
	g := &outline{advance: float64(advance) / 64}
	list, err := l.fonts[f].LoadGlyph(&l.buf, at, fixed.I(units), nil)
	if err != nil {
		return g
	}
	point := func(p fixed.Point26_6) [2]float64 { return [2]float64{float64(p.X) / 64, float64(p.Y) / 64} }
	for _, s := range list {
		x := step{op: "MLQC"[s.Op], p: [3][2]float64{point(s.Args[0]), point(s.Args[1]), point(s.Args[2])}}
		if x.op == 'M' && len(g.path) > 0 {
			g.path = append(g.path, step{op: 'Z'})
		}
		g.path = append(g.path, x)
	}
	if len(g.path) > 0 {
		g.path = append(g.path, step{op: 'Z'})
	}
	return g
}

// Width is how wide a text is at a size.
func Width(f Face, text string, size float64) float64 {
	shared.mu.Lock()
	defer shared.mu.Unlock()
	w := 0.0
	for _, r := range text {
		w += shared.read(f, r).advance
	}
	return w * size / units
}

// text writes on a base line and returns the place behind it.
func (p *Picture) text(f Face, s string, x, base, size float64, colour string) float64 {
	k := size / units
	for _, r := range s {
		g := shared.get(f, r)
		path := make([]step, len(g.path))
		for i, q := range g.path {
			for j := range q.p {
				q.p[j] = [2]float64{x + k*q.p[j][0], base + k*q.p[j][1]}
			}
			path[i] = q
		}
		if len(path) > 0 {
			p.fill(colour, path)
		}
		x += k * g.advance
	}
	return x
}

func points(op byte) int { return map[byte]int{'M': 1, 'L': 1, 'Q': 2, 'C': 3}[op] }

// SVG writes the drawing. It has shapes only: no text, no style, no link.
func (p *Picture) SVG() []byte {
	var b bytes.Buffer
	num := func(v float64) {
		b.WriteString(strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(v, 'f', 2, 64), "0"), "."))
	}
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%.2fpt" height="%.2fpt" viewBox="0 0 %.2f %.2f">`, p.W, p.H, p.W, p.H)
	for _, a := range p.areas {
		fmt.Fprintf(&b, `<path fill="%s" d="`, a.colour)
		for _, s := range a.path {
			b.WriteByte(s.op)
			for i := range points(s.op) {
				if i > 0 {
					b.WriteByte(' ')
				}
				num(s.p[i][0])
				b.WriteByte(' ')
				num(s.p[i][1])
			}
		}
		b.WriteString(`"/>`)
	}
	b.WriteString("</svg>")
	return b.Bytes()
}

// PNG writes the drawing with so many points of the picture for each point of
// its size, on white paper.
func (p *Picture) PNG(scale float64) ([]byte, error) {
	w, h := int(math.Ceil(p.W*scale)), int(math.Ceil(p.H*scale))
	if w < 1 || h < 1 || w > 8000 || h > 8000 {
		return nil, fmt.Errorf("a picture of %d by %d points", w, h)
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	imagedraw.Draw(img, img.Bounds(), image.White, image.Point{}, imagedraw.Src)
	r := vector.NewRasterizer(w, h)
	for _, a := range p.areas {
		r.Reset(w, h)
		at := func(q [2]float64) (float32, float32) { return float32(q[0] * scale), float32(q[1] * scale) }
		for _, s := range a.path {
			ax, ay := at(s.p[0])
			bx, by := at(s.p[1])
			cx, cy := at(s.p[2])
			switch s.op {
			case 'M':
				r.MoveTo(ax, ay)
			case 'L':
				r.LineTo(ax, ay)
			case 'Q':
				r.QuadTo(ax, ay, bx, by)
			case 'C':
				r.CubeTo(ax, ay, bx, by, cx, cy)
			case 'Z':
				r.ClosePath()
			}
		}
		n, _ := strconv.ParseUint(strings.TrimPrefix(a.colour, "#"), 16, 32)
		r.Draw(img, img.Bounds(), image.NewUniform(color.RGBA{uint8(n >> 16), uint8(n >> 8), uint8(n), 255}), image.Point{})
	}
	var b bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&b, img); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const hair = .6 // a thin line

// square is one fill of a drawing.
func (p *Picture) square(f page.Fill, x, y, w, h float64) {
	switch f {
	case page.FillNothing:
		p.rect(x, y+h-1.2, w, 1.2, page.ColourQuiet)
	case page.FillLine:
		p.rect(x, y+h/2-hair/2, w, hair, page.ColourControl)
	case page.FillHollow:
		p.frame(x, y, w, h, min(.8, w/2), page.ColourQuiet)
	case page.FillVersion:
		p.rect(x, y, w, h, page.ColourVersionLight)
		p.rect(x, y+h/2, w, h/2, page.ColourVersion)
	default:
		p.rect(x, y, w, h, page.FillColour(f))
	}
}

// Bar draws a horizontal bar with the lines of its grid.
func Bar(b page.Bar, width, height float64) *Picture {
	p := &Picture{W: width, H: height}
	high := min(6, height)
	if len(b.Grid) > 0 {
		high = min(6, height-4)
	}
	y := (height - high) / 2
	for _, g := range b.Grid {
		p.rect(min(g*width, width-hair), 0, hair, height, page.ColourRule)
	}
	if len(b.Grid) > 0 && b.Now >= 0 {
		p.rect(min(b.Now*width, width-hair), 0, hair, height, page.ColourControl)
	}
	const paper = 1.2 // between two parts that touch
	for i, x := range b.Parts {
		at, w := x.From*width, max((x.To-x.From)*width, .8)
		if i > 0 && x.From > 0 && math.Abs(x.From-b.Parts[i-1].To) < 1e-9 {
			at, w = at+paper, max(w-paper, .5)
		}
		p.square(x.Fill, at, y, w, high)
	}
	return p
}

// Dots draws one dot for each machine on the colour of the head of a report.
func Dots(d *page.Dots, width float64, ground string) *Picture {
	const row = page.DotRow
	step := width / row
	n := 0
	for _, x := range d.Parts {
		n += x.N
	}
	p := &Picture{W: width, H: float64((n+row-1)/row) * step}
	p.rect(0, 0, p.W, p.H, ground)
	k := 0
	for _, x := range d.Parts {
		p.dots(x.Fill, k, x.N, func(k int) (float64, float64) {
			return (float64(k%row) + .5) * step, (float64(k/row) + .5) * step
		}, step*.36, ground)
		k += x.N
	}
	return p
}

// DotKey draws the dot of one entry of the key below them.
func DotKey(f page.Fill, ground string) *Picture {
	p := &Picture{W: 8, H: 8}
	p.rect(0, 0, p.W, p.H, ground)
	p.dots(f, 0, 1, func(int) (float64, float64) { return 4, 4 }, 3.4, ground)
	return p
}

// Colours of the dots on the head, which can have any dark colour.
const (
	DotExposed = "#fe7065"
	DotVersion = "#cbbfd2"
	DotLost    = "#f5c83e"
)

// dots draws machines of one kind. Their form says the same as their colour:
// full, half, quiet, and a ring for machines that nobody checked.
func (p *Picture) dots(f page.Fill, from, n int, place func(int) (float64, float64), r float64, ground string) {
	all := func(r float64, colour string) {
		for k := range n {
			x, y := place(from + k)
			p.disc(x, y, r, colour)
		}
	}
	switch f {
	case page.FillExposed:
		all(r, DotExposed)
	case page.FillVersion:
		all(r, DotVersion)
		all(r*.78, ground)
		for k := range n {
			x, y := place(from + k)
			var low [][2]float64
			for i := 0; i <= 12; i++ {
				a := math.Pi * float64(i) / 12
				low = append(low, [2]float64{x + r*.9*math.Cos(a), y + r*.9*math.Sin(a)})
			}
			p.fill(DotVersion, poly(low...))
		}
	case page.FillAttend:
		all(r, DotLost)
		all(r*.5, ground)
	default:
		all(r, page.Mix(ground, page.DotQuiet))
	}
}

// Plate puts a picture on white paper with a small edge. A logo can have any
// colour, and the head of a report too.
func Plate(data []byte) (out []byte, wide, high int, err error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, err
	}
	b := img.Bounds()
	edge := max(b.Dy()/8, 4)
	on := image.NewNRGBA(image.Rect(0, 0, b.Dx()+2*edge, b.Dy()+2*edge))
	imagedraw.Draw(on, on.Bounds(), image.White, image.Point{}, imagedraw.Src)
	imagedraw.Draw(on, image.Rect(edge, edge, edge+b.Dx(), edge+b.Dy()), img, b.Min, imagedraw.Over)
	var file bytes.Buffer
	if err := png.Encode(&file, on); err != nil {
		return nil, 0, 0, err
	}
	return file.Bytes(), on.Bounds().Dx(), on.Bounds().Dy(), nil
}

// Key draws the fill of one entry of a key.
func Key(f page.Fill) *Picture {
	p := &Picture{W: 8, H: 5.4}
	p.square(f, 0, 0, p.W, p.H)
	return p
}

// Chart draws the plots under each other, with the labels of the scale at the
// left and the names of the lines at the right.
func Chart(c *page.Chart, width float64) *Picture {
	const size, left, gap = 8.0, 22.0, 5.0
	right := 40.0
	for _, plot := range c.Plots {
		for _, e := range plot.Ends {
			right = max(right, Width(Bold, e.Strong+" ", size)+Width(Regular, e.Text, size)+4)
		}
	}
	plotWidth := width - left - right - 2*gap
	px := left + gap
	p := &Picture{W: width}
	const up = size * .36 // from the middle of a figure to its base line
	y := 0.0
	for i, plot := range c.Plots {
		if i > 0 {
			y += 11
		}
		if plot.Caption == "" {
			y -= 14
		}
		end := p.text(Bold, plot.Caption, 0, y+9, 8.6, page.ColourInk)
		if plot.Sub != "" {
			if end+Width(Regular, "  "+plot.Sub, 8.6) > width { // below, when there is no room beside it
				y += 11.5
				end = -Width(Regular, "  ", 8.6)
			}
			p.text(Regular, "  "+plot.Sub, end, y+9, 8.6, page.ColourInk2)
		}
		y += 18
		height := 82.0
		if plot.Low {
			height = 32
		}
		top := y
		for _, t := range plot.Y {
			at := top + height*(1-t.At)
			p.text(Regular, t.Text, left-Width(Regular, t.Text, size), at+up, size, page.ColourInk2)
			ink := page.ColourRule
			if t.At == 0 {
				ink = page.ColourControl
			}
			p.rect(px, at-hair/2, plotWidth, hair, ink)
		}
		for _, e := range plot.Events {
			x := px + e.At*plotWidth
			p.rect(x-hair/2, top, hair, height, page.ColourControl)
			at := x + 4
			if e.At > .75 {
				at = x - 4 - Width(Regular, e.Text, size)
			}
			base := top + 8
			if e.Low {
				base = top + height - 4
			}
			p.text(Regular, e.Text, at, base, size, page.ColourInk2)
		}
		for _, col := range plot.Columns {
			from, high := top+height*(1-col.From), height*(col.To-col.From)
			if col.From > 0 {
				from, high = from-1.2, high-1.2
			}
			high = max(high, .5)
			p.rect(px+col.Left*plotWidth, from-high, (col.Right-col.Left)*plotWidth, high, page.FillColour(col.Fill))
		}
		if plot.Limit >= 0 {
			p.dashes(px, top+height*(1-plot.Limit), px+plotWidth, .9, 3.6, 2.6, page.ColourInk2)
		}
		for _, l := range plot.Lines {
			list := make([][2]float64, len(l.Points))
			for k, q := range l.Points {
				list[k] = [2]float64{px + q[0]*plotWidth, top + height*(1-q[1])}
			}
			p.curve(list, 1.3, page.FillColour(l.Fill))
		}
		for _, d := range plot.Dots {
			x, at := px+d.X*plotWidth, top+height*(1-d.Y)
			if d.Fill != "" {
				p.disc(x, at, 3.5, page.ColourPaper)
				p.disc(x, at, 2.4, page.FillColour(d.Fill))
			}
			if d.Text == "" {
				continue
			}
			base, from := at-7, x-Width(Bold, d.Text, size)/2
			if d.Below {
				base, from = at+12, x
			}
			p.text(Bold, d.Text, from, base, size, page.ColourInk)
		}
		for _, e := range plot.Ends {
			at := min(max(top+height*(1-e.Y), top), top+height)
			x := p.text(Bold, e.Strong+" ", px+plotWidth+gap+2, at+up, size, page.ColourInk)
			p.text(Regular, e.Text, x, at+up, size, page.ColourInk2)
		}
		y += height
	}
	y += 11
	lines := 1
	for _, t := range c.X {
		parts := strings.Split(t.Text, "\n")
		lines = max(lines, len(parts))
		for k, part := range parts {
			w := Width(Regular, part, size)
			x := px + t.At*plotWidth - w/2
			if len(parts) == 1 && t.At <= .04 {
				x += w / 2
			} else if len(parts) == 1 && t.At >= .96 {
				x -= w / 2
			}
			p.text(Regular, part, x, y+float64(k)*9.4, size, page.ColourInk2)
		}
	}
	p.H = y + float64(lines-1)*9.4 + 3
	return p
}
