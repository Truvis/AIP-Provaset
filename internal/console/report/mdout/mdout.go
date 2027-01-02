// Package mdout writes a report as Markdown: plain text that reads well in a
// mail and becomes headings, lists and tables in a ticket. It draws the same
// page.Page as the other formats.
//
// A ticket system turns text into more than letters: links, pictures, names of
// people who then get a message, HTML. Text of a machine must not be able to do
// that, so every character with a meaning is escaped, and a text with an
// address or a name like @somebody is written as code, where nothing has a
// meaning.
package mdout

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"

	"provaset/internal/console/core"
	"provaset/internal/console/report/page"
)

type writer struct{ *bufio.Writer }

func (w writer) line(parts ...string) {
	for _, s := range parts {
		w.WriteString(s)
	}
	w.WriteByte('\n')
}

// Write writes the report.
func Write(out io.Writer, p *page.Page) error {
	w := writer{bufio.NewWriter(out)}
	w.line("# ", Escape(p.Title), "\n")
	if p.Plain {
		w.line(Escape(p.State), "\n")
	} else {
		w.line(Escape(strings.TrimSuffix(p.Subtitle, ".")), ".\n")
	}
	if p.Brand.Name != "" {
		from := []string{Escape(p.Brand.Name)}
		for _, s := range p.Brand.By {
			from = append(from, Escape(s))
		}
		w.line("From ", strings.Join(from, ". "), ".\n")
	}
	for _, s := range p.Cover {
		w.line(first(Escape(s)), "\n")
	}
	if p.Says != "" {
		w.line("**", Escape(p.Says), "** ", spans(p.More), "\n")
	}
	for _, s := range p.Sections {
		w.line("## ", Escape(s.Name), "\n")
		if s.Note != "" {
			w.line(first(Escape(s.Note)), "\n")
		}
		if err := w.blocks(s.Blocks); err != nil {
			return err
		}
	}
	w.line("---\n")
	if p.Plain {
		w.line(first(Escape(p.Foot())))
		return w.Flush()
	}
	end := Escape(p.Handling)
	if p.Footer != "" {
		end += ". " + Escape(p.Footer)
	}
	w.line(first(end), ". ", Escape(p.State), ". Report ", Escape(p.Number), ".")
	return w.Flush()
}

func (w writer) blocks(list []page.Block) error {
	for i, b := range list {
		if err := w.block(b, list[i+1:]); err != nil {
			return err
		}
	}
	return nil
}

func (w writer) block(b page.Block, next []page.Block) error {
	switch x := b.(type) {
	case page.Facts:
		for _, f := range x.Items {
			w.line("- **", Escape(f.Name), ":** ", spans(f.Text))
		}
		w.line()
	case page.Answer:
		w.line("**", Escape(x.Text), "**\n")
	case page.Para:
		w.line(first(spans(x.Spans)), "\n")
	case page.Figures:
		for _, f := range x {
			w.line("- **", Escape(f.Number), "** ", Escape(f.Label))
		}
		w.line()
	case page.Asks:
		for i, a := range x.Items {
			do := ""
			if a.Do != "" {
				do = "**" + Escape(a.Do) + "** "
			}
			w.line(fmt.Sprintf("%d. ", i+1), do, Escape(a.Why))
		}
		w.line()
		w.line(first(Escape(x.Foot)), "\n")
	case page.Heading:
		w.line("### ", Escape(x.Text), "\n")
	case page.Columns:
		if err := w.blocks(x.Left); err != nil {
			return err
		}
		return w.blocks(x.Right)
	case page.Note:
		for _, l := range x.Items {
			w.line("> ", spans(l.Spans), "\n")
		}
	case page.Key:
		// Colours need no key where there are none. Signs do.
		if len(next) > 0 {
			if t, ok := next[0].(*page.Table); ok && signs(t) {
				var parts []string
				for _, i := range x.Items {
					parts = append(parts, "`"+letter(i.Fill)+"` "+Escape(i.Text))
				}
				w.line(strings.Join(parts, ", "), ".\n")
			}
		}
	case page.Bar: // its numbers stand beside it
	case *page.Table:
		w.table(x)
	case *page.Chart:
		w.line("Chart: ", Escape(x.Label), "\n")
	case page.MachineHead:
		w.line("### ", Escape(page.PlainText(x.Name)), "\n")
		w.line(first(spans(x.Text)), "\n")
	case page.Finding:
		w.finding(x)
	default:
		return fmt.Errorf("a Markdown file has no form for %T", b)
	}
	return nil
}

func (w writer) finding(f page.Finding) {
	w.line("#### ", Escape(f.Title), "\n")
	var meta []string
	for _, m := range f.Meta {
		meta = append(meta, spans(m))
	}
	w.line(first(strings.Join(meta, ". ")), ".\n")
	for _, l := range f.Links {
		if l.Verdict != "" {
			w.line("- **", Escape(l.Name), ": ", Escape(l.Verdict), ".** ", lines(l.Then, " "))
			continue
		}
		w.line("- **", Escape(l.Name), ":** ", spans(l.Check))
		if len(l.Reads) > 0 {
			w.line("  - Read: ", lines(l.Reads, "; "))
		}
		if len(l.Rests) > 0 {
			w.line("  - Rests on: ", lines(l.Rests, " "))
		}
	}
	w.line()
}

func lines(list []page.Line, between string) string {
	out := make([]string, 0, len(list))
	for _, l := range list {
		if s := spans(l.Spans); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, between)
}

// signs reports whether a table has a column of squares that needs a key.
func signs(t *page.Table) bool {
	for i := range t.Cols {
		if squares(t, i) && !t.Cols[i].Silent {
			return true
		}
	}
	return false
}

func squares(t *page.Table, i int) bool {
	return len(t.Rows) > 0 && i < len(t.Rows[0].Cells) && t.Rows[0].Cells[i].Square != ""
}

func bars(t *page.Table, i int) bool {
	for _, r := range t.Rows {
		if i < len(r.Cells) && r.Cells[i].Bar != nil {
			return true
		}
	}
	return false
}

// letter is the sign for a fill.
func letter(f page.Fill) string {
	switch f {
	case page.FillInk:
		return "x"
	case page.FillAttend:
		return "!"
	case page.FillHollow:
		return "o"
	case page.FillLine, page.FillNothing:
		return "-"
	case page.FillExposed:
		return "X"
	}
	return "+"
}

// table writes a table with pipes. A column of bars is left out: its numbers
// stand in the columns beside it. So is one of squares without a head.
func (w writer) table(t *page.Table) {
	if len(t.Rows) == 0 {
		return
	}
	var show []int
	for i, c := range t.Cols {
		if !bars(t, i) && !(c.Silent && squares(t, i)) {
			show = append(show, i)
		}
	}
	w.WriteString("|")
	for _, i := range show {
		w.WriteString(" " + Escape(strings.ReplaceAll(t.Cols[i].Head, "\n", " ")) + " |")
	}
	w.WriteString("\n|")
	for _, i := range show {
		w.WriteString(map[bool]string{true: " ---: |", false: " --- |"}[t.Cols[i].Right])
	}
	w.line()
	for _, r := range t.Rows {
		w.WriteString("|")
		for k, i := range show {
			var c page.Cell
			if i < len(r.Cells) && (r.Kind != page.Group || k == 0) {
				c = r.Cells[i]
			}
			s := lines(c.Lines, "; ")
			if c.Square != "" {
				s = letter(c.Square)
			}
			if r.Kind != page.Plain && s != "" && !strings.Contains(s, "**") {
				s = "**" + s + "**"
			}
			w.WriteString(" " + s + " |")
		}
		w.line()
	}
	w.line()
}

// kind is what a piece of a line becomes.
type kind uint8

const (
	asText kind = iota
	asStrong
	asCode
	asLink
)

type piece struct {
	kind       kind
	text, link string
}

// joined puts neighbours of one kind together. Two pieces of code that touch
// would otherwise open and close each other, and an address that is cut in two
// would look harmless twice.
func joined(list []piece) []piece {
	var out []piece
	for _, p := range list {
		if n := len(out); n > 0 && out[n-1].kind == p.kind && p.kind != asLink {
			out[n-1].text += p.text
			continue
		}
		out = append(out, p)
	}
	return out
}

// spans writes text with its looks. Values that were read are code. The other
// looks have no form in plain text: the words say the same.
func spans(list []page.Span) string {
	var pieces []piece
	for _, s := range list {
		p := piece{text: s.Text}
		link, ok := core.SafeLink(s.Link)
		switch {
		case s.Text == "":
			continue
		case ok:
			p.kind, p.link = asLink, link
		case s.Style.Has(page.Mono):
			p.kind = asCode
		case s.Style.Has(page.Strong):
			p.kind = asStrong
		}
		pieces = append(pieces, p)
	}
	pieces = joined(pieces)
	for i, p := range pieces {
		if p.kind == asText && active.MatchString(p.text) {
			pieces[i].kind = asCode
		}
	}
	var b strings.Builder
	for _, p := range joined(pieces) {
		t := strings.TrimSpace(p.text)
		if t == "" {
			b.WriteString(p.text)
			continue
		}
		before, after, _ := strings.Cut(p.text, t)
		switch p.kind {
		case asLink:
			t = "[" + escape(p.text) + "](" + address(p.link) + ")"
			before, after = "", ""
		case asCode:
			t = code(t)
		case asStrong:
			t = "**" + Escape(t) + "**"
		default:
			t = escape(t)
		}
		b.WriteString(before + t + after)
	}
	return b.String()
}

// code writes a text in which nothing has a meaning. A bar must be escaped all
// the same, because a table looks for it first.
func code(s string) string {
	most, run := 0, 0
	for _, r := range s {
		if r != '`' {
			run = 0
			continue
		}
		run++
		most = max(most, run)
	}
	fence := strings.Repeat("`", most+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + strings.ReplaceAll(s, "|", `\|`) + fence
}

// active finds what a program makes a link, a message to a person or a note in
// another ticket of.
var active = regexp.MustCompile(`(?i)://|\bwww\.|\bmailto:|\bjavascript:|(?:^|[^\w])@[\w-]|(?:^|[^\w])#\d|\b[a-z][\w-]*/[\w.-]+#\d`)

var entity = regexp.MustCompile(`&(#?\w{1,32};)`)

// Escape writes a text so that it stays text.
func Escape(s string) string {
	if active.MatchString(s) {
		return code(s)
	}
	return escape(s)
}

func escape(s string) string {
	if !strings.ContainsAny(s, "\\`*_[]<>|~${&\n\r") {
		return s
	}
	var b strings.Builder
	runes := []rune(s)
	word := func(i int) bool {
		return i >= 0 && i < len(runes) && (unicode.IsLetter(runes[i]) || unicode.IsDigit(runes[i]))
	}
	for i, r := range runes {
		switch {
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
			continue
		case r == '_' && word(i-1) && word(i+1):
		case strings.ContainsRune("\\`*_[]<>|~${", r):
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return entity.ReplaceAllString(b.String(), "&amp;$1")
}

var opens = regexp.MustCompile(`^(\s*)([#+=-]|\d{1,9}[.)])`)

// first escapes what would make a heading, a list or a line of the first
// characters of a paragraph.
func first(s string) string {
	m := opens.FindStringSubmatchIndex(s)
	if m == nil {
		return s
	}
	at := m[5] - 1 // the sign, or the dot behind a number
	return s[:at] + `\` + s[at:]
}

// address writes the target of a link. It is an https address.
func address(s string) string {
	return strings.NewReplacer("(", "%28", ")", "%29", " ", "%20", "<", "%3C", ">", "%3E", "|", "%7C", "\\", "%5C", "`", "%60").Replace(s)
}
