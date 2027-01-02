package web

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The types that the parts of design A take (templates/parts). The comment above each
// template names its type. A page puts these together and writes nothing of them again.

// ---------- severity ----------

// sevClass is the class of a rating: s0 for critical to s4 for info, and nr for one that
// nobody has given.
func sevClass(l model.Level) string {
	if r := l.Rank(); r > 0 {
		return "s" + strconv.Itoa(5-r)
	}
	return "nr"
}

// sevWord is a rating for people.
func sevWord(l model.Level) string {
	if l.Rank() <= 0 {
		return "Not rated"
	}
	return sentence(string(l))
}

// rated are the five places, always in this order.
var rated = []model.Level{model.LevelCritical, model.LevelHigh, model.LevelMedium, model.LevelLow, model.LevelInfo}

// Place is one of the places of a scale.
type Place struct {
	Class, Word, Href string
	N                 int
}

// Scale are how many things of each severity there are. What nobody has rated has a sixth place
// when there is some. Outline draws them as something that waits. Waiting is a place of its own
// in the head of a machine, and a word for a reader everywhere.
type Scale struct {
	Places      []Place
	Outline     bool
	Waiting     int
	WaitingWord string
}

// newScale makes a scale. href is the address that a place leads to, with the severity at its
// end, "" for none.
func newScale(c core.SeverityCounts, href string) Scale {
	var s Scale
	levels := rated
	if c.NotRated > 0 {
		levels = slices.Concat(rated, []model.Level{model.LevelUnknown})
	}
	for _, l := range levels {
		p := Place{Class: sevClass(l), Word: sevWord(l), N: c.Get(l)}
		if href != "" {
			p.Href = href + string(l)
		}
		s.Places = append(s.Places, p)
	}
	return s
}

// Words are the numbers for a reader: "2 critical, 1 high, 3 waiting".
func (s Scale) Words() string {
	var out []string
	for _, p := range s.Places {
		if p.N > 0 {
			out = append(out, num(p.N)+" "+strings.ToLower(p.Word))
		}
	}
	if s.Waiting > 0 {
		out = append(out, num(s.Waiting)+" waiting")
	}
	return cmp.Or(strings.Join(out, ", "), "Nothing to fix")
}

// ---------- does it apply ----------

var answerLooks = map[core.Answer][3]string{ // class, icon, class of its part of the bar
	core.AnswerYes: {"yes", "a-yes", "a0"}, core.AnswerNotChecked: {"unk", "a-unk", "a3"}, core.AnswerOnlyIf: {"if", "a-if", "a4"}, core.AnswerProtected: {"prot", "a-prot", "a1"}, core.AnswerNotInUse: {"off", "a-off", "a2"},
}

func answerClass(a core.Answer) string { return answerLooks[core.AnswerAt(a.Place())][0] }
func answerIcon(a core.Answer) string  { return answerLooks[core.AnswerAt(a.Place())][1] }

// ConditionRow is one condition of a flaw on one machine.
type ConditionRow struct {
	Class, Icon, Said, Needs, Read string
	Code                           bool
}

// Conditions are all of them, for one machine.
type Conditions struct {
	On   string
	Rows []ConditionRow
	// Keep is a setting that stands in the way now, ShutBy one that would, and Command lets the
	// scanner read what it could not.
	Keep    string
	ShutBy  *ShutStep
	Command *Command
}

// ShutStep is a step that shuts flaws out: what to set, and where.
type ShutStep struct {
	Code, Rest string
	N          int
}

func newShutStep(do string, n int) *ShutStep {
	do = core.Visible(do, 200)
	if parts := strings.Split(do, "`"); len(parts) == 3 && parts[0] == "" {
		return &ShutStep{Code: parts[1], Rest: parts[2], N: n}
	} else if len(parts) > 1 {
		return &ShutStep{Rest: model.PlainRead(do), N: n}
	}
	return &ShutStep{Code: do, N: n}
}

func newConditions(machine string, a core.AppliesHere) Conditions {
	c := Conditions{On: machine}
	for _, x := range a.Conditions {
		row := ConditionRow{Class: "y", Icon: "c-y", Said: "There", Needs: core.Visible(x.Needs, 200), Read: core.Visible(x.Read, 200), Code: x.Code && x.Read != ""}
		switch {
		case x.State == core.ConditionNotRead:
			row.Class, row.Icon, row.Said = "q", "c-q", "Not read"
		case x.State == core.ConditionPerson:
			row.Class, row.Icon, row.Said, row.Read = "f", "c-if", "Open", cmp.Or(row.Read, "The machine cannot show it")
		case x.State == core.ConditionNotThere && !x.Proven: // read, and nobody has shown that it protects
			row.Class, row.Icon, row.Said = "f", "c-if", "Not there"
		case x.State == core.ConditionNotThere && x.Word == core.AnswerProtected:
			row.Class, row.Icon, row.Said = "p", "c-p", "In the way"
		case x.State == core.ConditionNotThere:
			row.Class, row.Icon, row.Said = "u", "c-u", "Not there"
		}
		row.Read = cmp.Or(row.Read, map[core.ConditionState]string{core.ConditionThere: "Yes", core.ConditionNotThere: "No", core.ConditionNotRead: "Could not be read"}[x.State])
		if x.State == core.ConditionNotThere {
			c.Keep = cmp.Or(c.Keep, core.Visible(x.Keep, 200))
		}
		if x.ShutBy != "" && c.ShutBy == nil && a.Answer.Counts() {
			c.ShutBy = newShutStep(x.ShutBy, 1)
		}
		if x.Command != "" && c.Command == nil {
			cmd := newCommand(x.Command)
			c.Command = &cmd
		}
		c.Rows = append(c.Rows, row)
	}
	return c
}

// SplitPart is one answer in a bar.
type SplitPart struct {
	Class, X, W, Href string
	Answer            core.Answer
	N                 int
	Current           bool
}

// Split says how many CVEs have each answer.
type Split struct {
	Words string
	Parts []SplitPart
}

func newSplit(c core.AnswerCounts, href func(core.Answer) string, shown []core.Answer) Split {
	var s Split
	var words []string
	var n []int
	for _, a := range core.Answers() {
		if c.Get(a) > 0 {
			n = append(n, c.Get(a))
			words = append(words, a.Word()+" "+num(c.Get(a)))
			s.Parts = append(s.Parts, SplitPart{Class: answerLooks[a][2], Answer: a, N: c.Get(a), Href: href(a), Current: slices.Contains(shown, a)})
		}
	}
	s.Words = strings.Join(words, ", ")
	for i, p := range barParts(n, .6, 2.4) {
		s.Parts[i].X, s.Parts[i].W = percent(p[0]), percent(p[1])
	}
	return s
}

// barParts are the places and the widths of the parts of a bar in percent, with a gap between
// them. A small one stays wide enough to be seen.
func barParts(n []int, gap, least float64) [][2]float64 {
	sum := 0
	for _, x := range n {
		sum += x
	}
	if sum == 0 {
		return nil
	}
	room := 100 - gap*float64(len(n)-1)
	wide := make([]float64, len(n))
	total := 0.0
	for i, x := range n {
		wide[i] = max(least, room*float64(x)/float64(sum))
		total += wide[i]
	}
	out, at := make([][2]float64, len(n)), 0.0
	for i := range n {
		w := wide[i] * room / total
		out[i] = [2]float64{at, w}
		at += w + gap
	}
	return out
}

// ---------- people, results, lists ----------

// Who is a person or a team that has something. Part says that it is not all of it: "2 of 48
// machines".
type Who struct{ Name, Part string }

// initials are the letters in the round mark of a person.
func initials(name string) string {
	var out []rune
	for _, word := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(out) < 2 {
			out = append(out, unicode.ToUpper([]rune(word)[0]))
		}
	}
	return string(out)
}

// Result is what was just found out. Bar shows how far something is, and Follow asks the
// page for it again while it runs.
type Result struct {
	Tone, Icon, Lead, Text, Href, Link string
	Bar, Follow                        bool
	Percent                            int
}

// Chip is one severity above a list.
type SevChip struct {
	Class, Word, Href string
	N                 int
	Current           bool
}

// FilterGroup is one group of boxes in the filter of a list. With One only one of them can be
// chosen.
type FilterGroup struct {
	Legend, Name string
	Choices      []Choice
	One          bool
}

// Find is the field that looks inside of one long list.
type Find struct{ Name, Value string }

// Filters stand above a list. Every part of it works as an address, so a link keeps what is
// chosen.
type Filters struct {
	Action string
	// Lead stands in front of the chips: "Machines with".
	Lead   string
	Keep   []Hidden
	Find   *Find
	Chips  []SevChip
	Groups []FilterGroup
	// Tokens are what is chosen, N how many of them stand in the menu. Clear takes all of
	// it away.
	Tokens []Token
	N      int
	Clear  string
}

// listQuery is the filter of a list as it stands in its address.
type listQuery struct {
	path, anchor string
	q            url.Values
}

// with is the address with another value of one name, on the first page.
func (l listQuery) with(name string, values ...string) string {
	q := url.Values{}
	for k, v := range l.q {
		if k != name && k != "page" {
			q[k] = v
		}
	}
	if len(values) > 0 {
		q[name] = values
	}
	return address(l.path, q) + l.anchor
}

// toggle adds a value or takes it away.
func (l listQuery) toggle(name, value string) string {
	have := slices.Clone(l.q[name])
	if i := slices.Index(have, value); i >= 0 {
		return l.with(name, slices.Delete(have, i, i+1)...)
	}
	return l.with(name, append(have, value)...)
}

// page is the address of another page.
func (l listQuery) page(n int) string {
	q := url.Values{}
	for k, v := range l.q {
		if k != "page" {
			q[k] = v
		}
	}
	if n > 1 {
		q.Set("page", strconv.Itoa(n))
	}
	return address(l.path, q) + l.anchor
}

// sevChips are the chips of a list. Not rated has one only when there is something.
func (l listQuery) sevChips(c core.SeverityCounts, levels ...model.Level) []SevChip {
	var out []SevChip
	chosen := l.q["sev"]
	add := func(level model.Level) {
		value := string(level)
		x := SevChip{Class: sevClass(level), Word: sevWord(level), N: c.Get(level), Current: slices.Contains(chosen, value), Href: l.with("sev", value)}
		if x.Current {
			x.Href = l.toggle("sev", value)
		}
		out = append(out, x)
	}
	for _, level := range levels {
		add(level)
	}
	if c.NotRated > 0 || slices.Contains(chosen, string(model.LevelUnknown)) {
		add(model.LevelUnknown)
	}
	return out
}

// group is a group of boxes, with what is chosen ticked. Each choice is {value, word}.
func (l listQuery) group(legend, name string, choices ...[2]string) FilterGroup {
	g := FilterGroup{Legend: legend, Name: name}
	for _, c := range choices {
		g.Choices = append(g.Choices, Choice{Name: name, Value: c[0], Head: c[1], On: slices.Contains(l.q[name], c[0])})
	}
	return g
}

// tokens are the small buttons for what is ticked in some groups.
func (l listQuery) tokens(groups []FilterGroup) (out []Token) {
	for _, g := range groups {
		for _, c := range g.Choices {
			if c.On {
				text := c.Head
				if g.Name == "ans" {
					text = "Applies: " + text
				}
				out = append(out, Token{Text: text, Href: l.toggle(g.Name, c.Value)})
			}
		}
	}
	return out
}

// PageOf says which part of a list a page shows.
type PageOf struct {
	From, To, Total int
	Back, Next      string
}

func (l listQuery) pageOf(page, size, rows, total int) PageOf {
	p := PageOf{From: (page-1)*size + 1, To: (page-1)*size + rows, Total: total}
	if page > 1 {
		p.Back = l.page(page - 1)
	}
	if p.To < total {
		p.Next = l.page(page + 1)
	}
	return p
}

// pageNumber reads the number of a page. Anything else is the first one.
func pageNumber(q url.Values) int { return number(q.Get("page"), 1, 1_000_000) }

// ---------- the first scan ----------

// FirstScan is what stands in the place of every number before the first scan has ended.
type FirstScan struct {
	Lead, Text string
	Percent    int
	Stages     []ScanStage
}

// ScanStage is one step of a scan.
type ScanStage struct{ Class, Icon, Text string }

// stagesOf are the four steps of a scan of one machine. now is the one that it is at, from 1.
func stagesOf(now int) []ScanStage {
	var out []ScanStage
	for i, text := range stepWords {
		s := ScanStage{"", "clock", text}
		switch {
		case i+1 < now:
			s.Class, s.Icon = "d", "check"
		case i+1 == now:
			s.Class, s.Icon = "n", "scans"
		}
		out = append(out, s)
	}
	return out
}

// ---------- weeks ----------

// Plot are weeks as columns.
type Plot struct {
	H, Base int
	Columns []PlotColumn
	Texts   []PlotText
	Beside  []PlotBeside
	Words   string
	Names   []string
	Table   []PlotRow
}

// PlotColumn is one week, PlotPart one severity of it.
type (
	PlotColumn struct {
		X, W, Title string
		Parts       []PlotPart
	}
	PlotPart   struct{ Class, X, Y, W, H string }
	PlotText   struct{ Class, X, Y, Anchor, Text string }
	PlotBeside struct {
		Y, Text string
		N       int
	}
	PlotRow struct {
		Day string
		N   []int
	}
)

func newPlot(now time.Time, weeks []core.VulnWeek) *Plot {
	const top, bottom = 20, 22
	levels := slices.Concat(rated, []model.Level{model.LevelUnknown})
	p := &Plot{H: 252}
	p.Base = p.H - bottom
	n, most, unrated := len(weeks), 10, false
	for _, w := range weeks {
		most, unrated = max(most, w.Severities.Total()), unrated || w.Severities.NotRated > 0
	}
	most = (most + 9) / 10 * 10
	if !unrated {
		levels = levels[:5]
	}
	for _, l := range levels {
		p.Names = append(p.Names, sevWord(l))
	}
	tall := func(v int) float64 { return float64(p.H-top-bottom) * float64(v) / float64(most) }
	px := func(x float64) string { return strconv.FormatFloat(x, 'f', 1, 64) }
	step := 100 / float64(n)
	wide := min(5.6, step*.68)
	p.Words = "Things to fix by severity, each week from " + day(now, weeks[0].Day.Time()) + " to " + day(now, weeks[n-1].Day.Time())
	for i, w := range weeks {
		x, base := float64(i)*step+(step-wide)/2, float64(p.Base)
		date := day(now, w.Day.Time())
		c := PlotColumn{X: percent(float64(i) * step), W: percent(step)}
		lines, row := []string{date + ", " + num(w.Severities.Total()) + " open"}, PlotRow{Day: date}
		for _, l := range levels {
			v := w.Severities.Get(l)
			row.N = append(row.N, v)
			if v == 0 {
				continue
			}
			h := tall(v)
			c.Parts = append(c.Parts, PlotPart{"f" + strings.TrimPrefix(sevClass(l), "s"), percent(x), px(base - h), percent(wide), px(max(1.5, h-1.5))})
			lines = append(lines, num(v)+" "+sevWord(l))
			base -= h
		}
		c.Title = strings.Join(lines, "\n")
		p.Columns, p.Table = append(p.Columns, c), append(p.Table, row)
		if i == 0 || i == n-1 {
			p.Texts = append(p.Texts, PlotText{"e", percent(x + wide/2), px(base - 7), "middle", num(w.Severities.Total())})
		}
		if i == 0 || i == n-1 || i%4 == 0 && i < n-2 {
			t := PlotText{"", percent(x + wide/2), fmt.Sprint(p.H - 5), "middle", date}
			switch i {
			case 0:
				t.X, t.Anchor = percent(x), "start"
			case n - 1:
				t.X, t.Anchor = percent(x+wide), "end"
			}
			p.Texts = append(p.Texts, t)
		}
	}
	// The last column has its numbers beside it, where they fit.
	from := 0.0
	for _, l := range levels {
		h := tall(weeks[n-1].Severities.Get(l))
		if h >= 13 {
			p.Beside = append(p.Beside, PlotBeside{Y: px(float64(p.Base) - from - h/2 + 4), Text: sevWord(l), N: weeks[n-1].Severities.Get(l)})
		}
		from += h
	}
	return p
}
