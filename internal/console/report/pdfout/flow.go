package pdfout

import (
	"context"

	"github.com/carlos7ags/folio/layout"

	"provaset/internal/console/report/page"
)

// piece is something that is never cut: a line of a table, a paragraph, a
// chart. The composer puts pieces under each other and starts a new page where
// the next one does not fit.
type piece struct {
	height float64
	// gap is the space above it. It falls away at the top of a page.
	gap float64
	// keep holds it on the page of the piece that follows.
	keep bool
	draw func(ctx layout.DrawContext, x, y float64)
	// table is set for the rows of a table. Its head is drawn again when the
	// table goes on on another page, and so is the heading of the group.
	table *tableHead
	group *piece // the heading over the row, nil without one
	last  bool   // the last row of its table
	// again is drawn at the top of the next page before the piece: the name of
	// the machine whose findings go on.
	again *piece
}

type tableHead struct {
	head piece
	rows int // how many of its rows are on this page
}

// section is a part of the report as pieces.
type section struct {
	name string
	wide bool
	// head is the name with its remark, short the name on a later page.
	head, short piece
	pieces      []piece
}

// sheet is one page.
type sheet struct {
	draws []placed
	// names are the sections that begin here, for the outline of the file.
	names []outline
	used  bool
}

type placed struct {
	x, y float64 // y is the distance from the upper edge
	draw func(ctx layout.DrawContext, x, y float64)
}

type outline struct {
	name string
	y    float64
}

// composer fills sheets.
type composer struct {
	ctx    context.Context
	paper  paper
	accent string
	sheets []*sheet
	cur    *sheet
	y      float64 // where the next piece goes
	bottom float64
}

// paper is the size of a page and of its margins.
type paper struct {
	width, height            float64
	left, right, top, bottom float64
}

func (p paper) content() float64 { return p.width - p.left - p.right }

const (
	marginColumn = 10 * rem
	marginGap    = 1.6 * rem
	runningHead  = 2.8 * rem
	sectionTop   = .7 * rem
	sectionEnd   = 1.5 * rem
	blockGap     = .85 * rem
)

func (c *composer) add(x, y float64, p piece) {
	if p.draw != nil {
		c.cur.draws = append(c.cur.draws, placed{x, y, p.draw})
	}
}

func (c *composer) newSheet() {
	c.cur = &sheet{}
	c.sheets = append(c.sheets, c.cur)
	c.y = c.paper.top
	if len(c.sheets) > 1 {
		c.y += runningHead
	}
	c.bottom = c.paper.height - c.paper.bottom
}

// first is the height of a page after the running head.
func (c *composer) whole() float64 {
	return c.paper.height - c.paper.bottom - c.paper.top - runningHead
}

// chainHeight is the height of the pieces from i on that must stay together.
func chainHeight(ps []piece, i int) (h float64, end int) {
	for k := i; k < len(ps); k++ {
		if k > i {
			h += ps[k].gap
		}
		h += ps[k].height
		if !ps[k].keep {
			return h, k
		}
	}
	return h, len(ps) - 1
}

// place puts a section on the pages.
func (c *composer) place(s section) error {
	x := c.paper.left
	if !s.wide {
		x += marginColumn + marginGap
	}
	// The name of a section stays with its first pieces.
	need, _ := chainHeight(s.pieces, 0)
	if len(s.pieces) > 0 && s.pieces[0].table != nil {
		need += s.pieces[0].table.head.height
	}
	if s.wide {
		need += s.head.height + .5*rem
	} else {
		need = max(need, s.head.height)
	}
	need += sectionTop
	if c.cur.used && c.y+min(need, c.whole()) > c.bottom {
		c.newSheet()
	}
	begin := func(continued bool) (marginEnd float64) {
		top := !c.cur.used && len(c.sheets) > 1
		if !top {
			c.add(c.paper.left, c.y, piece{draw: rule(c.paper.content(), page.ColourInk, .6)})
			c.y += sectionTop
		}
		h := s.head
		if continued {
			h = s.short
		} else {
			c.cur.names = append(c.cur.names, outline{s.name, c.y})
		}
		c.add(c.paper.left, c.y, h)
		c.cur.used = true
		if s.wide {
			c.y += h.height + .5*rem
			return 0
		}
		return c.y + h.height
	}
	marginEnd := begin(false)
	atTop := true // nothing of this section is on the page yet
	turn := func(p piece) {
		c.newSheet()
		marginEnd = begin(true)
		atTop = true
		if p.again != nil {
			c.add(x, c.y, *p.again)
			c.y += p.again.height + .35*rem
		}
	}
	var open *tableHead // the table whose head is on this page
	for i := 0; i < len(s.pieces); i++ {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		p := s.pieces[i]
		h, end := chainHeight(s.pieces, i)
		gap := p.gap
		if atTop {
			gap = 0
		}
		extra := 0.0
		if p.table != nil && open != p.table {
			extra = p.table.head.height
		}
		// A table does not leave its last row alone on the next page.
		if p.table != nil && open == p.table && end+1 < len(s.pieces) && s.pieces[end+1].last && s.pieces[end+1].table == p.table && p.table.rows > 3 && !s.pieces[end+1].keep {
			if next := s.pieces[end+1].height; c.y+gap+h+next > c.bottom && c.y+gap+h <= c.bottom && h+next < c.whole()/2 {
				h += next
			}
		}
		fits := c.y+gap+extra+h <= c.bottom
		if !fits && !atTop && h+extra <= c.whole() {
			turn(p)
			open, gap, extra = nil, 0, 0
			if p.table != nil {
				extra = p.table.head.height
			}
		} else if !fits && !atTop && c.y+gap+extra+p.height > c.bottom {
			// More than a page has to stay together: that cannot be.
			turn(p)
			open, gap, extra = nil, 0, 0
			if p.table != nil {
				extra = p.table.head.height
			}
		}
		c.y += gap
		if p.table != nil && open != p.table {
			c.add(x, c.y, p.table.head)
			c.y += p.table.head.height
			p.table.rows = 0
			if p.group != nil {
				c.add(x, c.y, *p.group)
				c.y += p.group.height
			}
			open = p.table
		}
		if p.table == nil {
			open = nil
		} else {
			p.table.rows++
		}
		c.add(x, c.y, p)
		c.y += p.height
		atTop = false
	}
	c.y = max(c.y, marginEnd) + sectionEnd
	return nil
}

// rule draws a line across a width.
func rule(width float64, hex string, thick float64) func(layout.DrawContext, float64, float64) {
	return func(ctx layout.DrawContext, x, y float64) { line(ctx, x, y, x+width, y, hex, thick) }
}

func line(ctx layout.DrawContext, x1, y1, x2, y2 float64, hex string, thick float64) {
	c, col := ctx.Stream, colour(hex)
	c.SaveState()
	c.SetStrokeColorRGB(col.R, col.G, col.B)
	c.SetLineWidth(thick)
	c.MoveTo(x1, y1)
	c.LineTo(x2, y2)
	c.Stroke()
	c.RestoreState()
}

func rect(ctx layout.DrawContext, x, y, w, h float64, hex string) {
	if w <= 0 || h <= 0 {
		return
	}
	c, col := ctx.Stream, colour(hex)
	c.SaveState()
	c.SetFillColorRGB(col.R, col.G, col.B)
	c.Rectangle(x, y-h, w, h)
	c.Fill()
	c.RestoreState()
}

func frame(ctx layout.DrawContext, x, y, w, h float64, hex string, thick float64) {
	if w <= thick || h <= thick {
		return
	}
	c, col := ctx.Stream, colour(hex)
	c.SaveState()
	c.SetStrokeColorRGB(col.R, col.G, col.B)
	c.SetLineWidth(thick)
	c.Rectangle(x+thick/2, y-h+thick/2, w-thick, h-thick)
	c.Stroke()
	c.RestoreState()
}
