package pptxout

import (
	"provaset/internal/console/report/page"
)

// mostPages is the most slides that one text goes on over. Whoever needs more
// has written a document.
const mostPages = 8

// flow writes paragraphs on as many slides as they need, because a text that
// somebody wrote must not end at the edge of a slide.
func (d *deck) flow(name, note string, list []paragraph, size float64) {
	const top, floor = 126.0, 486.0
	for n := 0; len(list) > 0; n++ {
		if n == mostPages {
			d.partly = append(d.partly, name)
			return
		}
		title := name
		if n > 0 {
			title += ", continued"
		}
		var here []paragraph
		y := top
		for len(list) > 0 {
			p := list[0]
			line := lineHigh(p.spans, size)
			lines := int((floor - y - p.before) / line)
			if need := linesOfSpans(p.spans, size, content, false); need <= lines {
				here, list = append(here, p), list[1:]
				y += p.before + float64(need)*line + p.after
				continue
			}
			// The rest of the slide, unless it is a line or two.
			if lines >= 3 || y == top {
				head, tail := split(p.spans, size, content, max(lines, 1))
				here = append(here, paragraph{spans: head, before: p.before, after: p.after})
				list[0].spans, list[0].before = tail, 0
			}
			break
		}
		c := d.slide("contentLayout")
		c.placeholder("title", style{size: titleSize(title)}, text(title))
		c.placeholder("body", style{}, text(note))
		c.box("Text", edge, top, content, floor-top, style{size: size}, nil, here...)
		c.end()
	}
}

// split cuts spans so that the first part takes so many lines. It cuts between
// words when there is a space near enough.
func split(list []page.Span, size, width float64, lines int) (head, tail []page.Span) {
	var all []rune
	for _, s := range list {
		all = append(all, []rune(s.Text)...)
	}
	low, high := 1, len(all) // the first part can have low letters, and not high
	for low+1 < high {
		mid := (low + high) / 2
		if a, _ := cutAt(list, mid); linesOfSpans(a, size, width, false) <= lines {
			low = mid
		} else {
			high = mid
		}
	}
	for back := low; back > low-60 && back > 1; back-- {
		if all[back] == ' ' {
			low = back + 1
			break
		}
	}
	return cutAt(list, low)
}

// cutAt cuts spans behind so many letters.
func cutAt(list []page.Span, n int) (head, tail []page.Span) {
	for _, s := range list {
		r := []rune(s.Text)
		switch {
		case n >= len(r):
			head = append(head, s)
		case n <= 0:
			tail = append(tail, s)
		default:
			a, z := s, s
			a.Text, z.Text, z.Mark = string(r[:n]), string(r[n:]), ""
			head, tail = append(head, a), append(tail, z)
		}
		n -= len(r)
	}
	return head, tail
}

// highOfAll is the height of paragraphs under each other.
func highOfAll(list []paragraph, size, width float64) float64 {
	h := 0.0
	for _, p := range list {
		h += p.before + highOf(p.spans, size, width, false) + p.after
	}
	return h
}

// fitting is the largest size, from most down to least, at which paragraphs
// have room. ok is false when they have none.
func fitting(list []paragraph, width, room, most, least float64) (size float64, ok bool) {
	for size = most; size >= least; size-- {
		if highOfAll(list, size, width) <= room {
			return size, true
		}
	}
	return least, false
}
