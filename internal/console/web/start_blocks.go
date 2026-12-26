package web

import (
	"cmp"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The blocks of the start pages: one type and one function for each partial of
// partials/start.html. The sentences are made by the rules of design/src/start.py,
// and a part of a sentence whose number is zero is left out.

// startLead is the answer with its picture, the first thing that a manager sees.
type startLead struct {
	// Before, Strong and After are the heading. Red is set when Strong is about
	// something that is proven or used in attacks.
	Before, Strong, After string
	Red                   bool
	Text                  string
	Few                   bool
	Marks                 []Tick
	Bar                   *Stack // in place of the marks, for many machines
	Key                   []TickKey
}

// pausedText says that some machines are not scanned at all.
func pausedText(n int, more bool) string {
	if more {
		return plural(n, "1 more machine is paused and was not checked.", "%s more machines are paused and were not checked.")
	}
	return plural(n, "1 machine is paused and was not checked.", "%s machines are paused and were not checked.")
}

func (b *startBuilder) lead() *startLead {
	a := b.blocks[core.BlockAnswer].Answer
	all := a.Machines + a.Paused // the findings of a paused machine are in the numbers
	x := &startLead{Few: all < 100}
	of := " of " + count(all, "machine", "machines") + "."
	var say []string
	red, half, open, both := 0, 0, 0, a.ExposedNotChecked // machines of the picture
	switch a.Case {
	case core.AnswerAttacked:
		known := a.UsedProven + a.UsedVersion
		red, half, open, both = a.UsedProven, a.UsedVersion, a.UsedUndecided, a.UsedNotChecked
		if known > 0 {
			x.Before, x.Strong, x.After, x.Red = "Attackers use", word(a.UsedFlaws)+" of our open flaws.", "We have "+plural(a.UsedFlaws, "it", "them")+" on "+num(known)+of, a.UsedProven > 0
		} else {
			x.Before, x.After = "Attackers use "+word(a.UsedFlaws)+plural(a.UsedFlaws, " flaw that we may have.", " flaws that we may have."), "Nobody can tell yet on "+num(a.UsedUndecided)+of
		}
		switch {
		case a.UsedProven > 0 && known == 1:
			say = append(say, "It is proven open to attack.")
		case a.UsedProven > 0 && a.UsedProven == known:
			say = append(say, "All of them are proven open to attack.")
		case a.UsedProven > 0:
			say = append(say, sentence(word(a.UsedProven))+" of these machines "+isAre(a.UsedProven)+" proven open to attack, "+word(a.UsedVersion)+plural(a.UsedVersion, " runs", " run")+" an old version.")
		case a.UsedVersion > 0:
			say = append(say, "They run old versions. "+plural(a.UsedFlaws, "It is not proven open to attack.", "None of them is proven open to attack."))
		}
		if o := a.ProvenOthers; o.Findings > 0 {
			say = append(say, count(o.Flaws, "other flaw is", "other flaws are")+" proven open to attack, on "+count(o.Machines, "machine", "machines")+".")
		}
		if a.UsedUndecided > 0 && known > 0 {
			say = append(say, "On "+num(a.UsedUndecided)+" more nobody can tell yet.")
		}
	case core.AnswerExposed:
		red = a.Proven.Machines
		x.Strong, x.After, x.Red = sentence(word(a.Proven.Flaws))+plural(a.Proven.Flaws, " open flaw", " open flaws"), plural(a.Proven.Flaws, "is", "are")+" proven open to attack, on "+num(a.Proven.Machines)+of, true
		if gap := core.AttacksMissingText(a.Missing); gap != "" {
			say = append(say, "Whether attackers use "+plural(a.Proven.Flaws, "it", "one of them")+" is not known: "+gap+".")
		} else {
			say = append(say, "No source that was read says that attackers use "+plural(a.Proven.Flaws, "it", "one of them")+". The sources do not know everything.")
		}
		if a.UsedUndecided > 0 {
			say = append(say, "On "+count(a.UsedUndecided, "machine", "machines")+" nobody can tell yet about "+plural(a.UsedFlaws, "a flaw", word(a.UsedFlaws)+" flaws")+" that attackers use.")
		}
	case core.AnswerByVersion:
		both = 0
		x.Before = "Nothing is proven open to attack, and old versions are installed."
		say = append(say, count(a.Versions.Flaws, "flaw comes", "flaws come")+" from the version alone, on "+count(a.Versions.Machines, "machine", "machines")+". Nobody has looked whether "+plural(a.Versions.Flaws, "it", "they")+" can be reached.")
	case core.AnswerEnded:
		both = 0
		x.Before = "Nothing is proven open to attack."
	case core.AnswerNotCurrent:
		both = 0
		x.Before = plural(a.Machines, "The machine was not checked", "No machine was checked") + " for more than " + count(core.FreshDays, "day", "days") + ", or the last scan did not get in."
		say = append(say, "Nobody knows what is open there now.")
	case core.AnswerUndecided:
		both = 0
		x.Before = "Nothing is proven open to attack, and for some flaws nobody can tell."
		say = append(say, "Unknown counts as open until a scan can tell.")
	case core.AnswerNotScanned:
		both = 0
		x.Before = "No machine has been checked yet."
		say = append(say, "So nothing is known about "+plural(a.Machines, "it", "them")+". That is no good news.")
	case core.AnswerNoMachine:
		x.Before = "No machine is switched on for checks."
		if a.Paused > 0 {
			x.Text = pausedText(a.Paused, false)
		}
		return x
	default:
		both = 0
		x.Before = "Nothing is open where we looked."
		if a.Case == core.AnswerClean {
			x.Before = "Nothing is open on " + count(a.Machines, "machine", "machines") + "."
			say = append(say, "All of them were checked, with current data.")
		}
	}
	if e := a.Ended; e.Findings > 0 {
		say = append(say, count(e.Machines, "machine has", "machines have")+" something that gets no security fixes any more.")
	}
	if a.NotChecked > 0 && a.Case != core.AnswerNotScanned && a.Case != core.AnswerNotCurrent {
		say = append(say, sentence(word(a.NotChecked))+" of "+count(a.Machines, "machine", "machines")+plural(a.NotChecked, " was", " were")+" not checked, so the numbers may be higher.")
	}
	if a.Paused > 0 {
		say = append(say, pausedText(a.Paused, a.Case == core.AnswerClean))
	}
	if a.Case == core.AnswerGaps || a.Case == core.AnswerByVersion {
		for _, x := range []struct {
			n    int
			text string
		}{{a.Uncovered, "not everything could be checked."}, {a.OldCode, "a program runs since before its update, with the old code."}, {a.ReadLess, "less could be read than before."}} {
			if x.n > 0 {
				say = append(say, "On "+count(x.n, "machine", "machines")+" "+x.text)
			}
		}
	}
	if a.ContentStale {
		say = append(say, "The detection content is old, so newer flaws are missing here.")
	} else if a.ContentFiles > 0 {
		say = append(say, plural(a.ContentFiles, "1 file of the detection content is not in use as it was signed", "%s files of the detection content are not in use as they were signed")+", so flaws can be missing here.")
	}
	if gap := core.AttacksMissingText(a.Missing); gap != "" && a.Case == core.AnswerAttacked {
		say = append(say, "Attackers can use more of them: "+gap+".")
	} else if gap != "" && (a.Case == core.AnswerByVersion || a.Case == core.AnswerUndecided) {
		say = append(say, "Whether attackers use one of them is not known: "+gap+".")
	}
	if a.Case == core.AnswerAttacked {
		say = append(say, "This says what attackers use elsewhere. It does not say that you were attacked.")
	}
	x.Text = strings.Join(say, " ")
	no := a.NotChecked + a.Paused - both // each machine is in the picture once
	rest := max(0, all-red-half-open-no)
	if a.Case != core.AnswerAttacked {
		x.Key = tickKeys(TickKey{Class: "x", Text: "Open to attack", N: red}, TickKey{Class: "t", Text: "Others", N: rest}, TickKey{Class: "n", Text: notCheckedOf(red > 0), N: no})
	} else {
		x.Key = tickKeys(TickKey{Class: "xa", Text: "Open to attack", N: red}, TickKey{Class: "va", Text: "Old version", N: half}, TickKey{Class: "u", Text: "Nobody can tell yet", N: open}, TickKey{Class: "t", Text: "Others", N: rest}, TickKey{Class: "n", Text: notCheckedOf(true), N: no})
	}
	if all > core.MaxMarks {
		bar := newStack("", "Machines", 0, Slice{"x", red, "Open to attack"}, Slice{"v", half, "Old version"}, Slice{"u", open, "Nobody can tell yet"}, Slice{"t", rest, "Others"}, Slice{"n", no, "Not checked"})
		x.Bar = &bar
		return x
	}
	for _, k := range x.Key {
		for range k.N {
			x.Marks = append(x.Marks, Tick{Class: k.Class})
		}
	}
	return x
}

// listsMissing says why the lists about attacks give no answer today, "" when they do.
func (b *startBuilder) listsMissing() string {
	x := b.blocks[core.BlockAttacks].Attacks
	if x == nil {
		return ""
	}
	return core.AttacksMissingText(x.Missing)
}

func notCheckedOf(others bool) string {
	if others {
		return "Others not checked"
	}
	return "Not checked"
}

// tickKeys leaves out what is not in a picture.
func tickKeys(list ...TickKey) []TickKey {
	var out []TickKey
	for _, k := range list {
		if k.N > 0 {
			k.Counted = true
			out = append(out, k)
		}
	}
	return out
}

// startFigure is one of the four figures. It leads to its list.
type startFigure struct{ Icon, Text, N, Of, Sub, Href string }

// figures are always the same four. first stands at the left.
func (b *startBuilder) figures(first string) []startFigure {
	f := b.blocks[core.BlockFigures].Figures
	plain := b.data.View == core.StartManagement
	since := func(x core.Figure) string {
		if !x.Known {
			return ""
		}
		day := x.BeforeDay.Time().Format("2 January")
		if x.Now == x.Before {
			return "as on " + day
		}
		return signed(x.Now-x.Before) + " since " + day
	}
	// both puts what a number is made of before how it changed.
	both := func(sub, change string) string {
		if sub == "" || change == "" {
			return sub + change
		}
		return sub + ". " + sentence(change)
	}
	list := func(pairs ...string) string {
		return b.list("/findings", append([]string{"state", "open"}, pairs...)...)
	}
	used := startFigure{Icon: "flag", Text: "Attackers use the flaw", N: num(f.UsedMachines), Of: plural(f.UsedMachines, "machine", "machines"),
		Href: list("kev", "true", "verdict", string(model.VerdictExposed), "verdict", string(core.ExposedByVersion))}
	switch {
	case f.UsedMachines == 0 && f.Used.Now > 0: // nobody can tell, which is no zero
		used.Sub = plural(f.Used.Now, "1 finding is not decided", "%s findings are not decided")
		used.Href = list("kev", "true")
	case f.UsedMachines == 0 && f.Missing != "": // and neither is this one
		used.N, used.Of, used.Sub = "?", "not known", sentence(core.AttacksMissingText(f.Missing))
	case f.UsedMachines == 0:
	case f.UsedProven == f.UsedMachines:
		used.Sub = "All proven"
	case f.UsedProven == 0:
		used.Sub = "All by version"
	default:
		used.Sub = num(f.UsedProven) + " proven, " + num(f.UsedMachines-f.UsedProven) + " by version"
	}
	if f.UsedMachines > 0 && f.UsedUndecided > 0 {
		used.Sub += ", " + num(f.UsedUndecided) + " more not decided"
	}
	used.Sub = both(used.Sub, since(f.UsedThen))
	late := startFigure{Icon: "clock", Text: "Exposed and late", N: num(f.LateExposed), Of: "of " + num(f.Exposed.Now) + " exposed", Href: list("overdue", "true", "verdict", string(model.VerdictExposed))}
	if n := f.Late - f.LateExposed; n > 0 {
		late.Sub = num(n) + " more late by version alone"
	}
	if late.Sub = both(late.Sub, since(f.LateThen)); f.NoDates {
		late.N, late.Of, late.Sub = "?", "not known", "No due dates are set"
	}
	exposed := startFigure{Icon: "v-exposed", Text: "Exposed, proven", N: num(f.Exposed.Now), Of: plural(f.Exposed.Now, "finding", "findings") + " on " + count(f.ExposedMachines, "machine", "machines"), Sub: since(f.Exposed), Href: list("verdict", string(model.VerdictExposed))}
	if plain {
		exposed.Text, late.Text = "Open to attack, proven", "Later than we promised"
	}
	no := startFigure{Icon: "no-read", Text: "Not checked", N: num(f.NotChecked.Now), Of: "of " + count(f.Machines, "machine", "machines"), Sub: since(f.NotChecked), Href: b.list("/machines", "checked", "false")}
	if f.Paused > 0 {
		no.Sub = both(num(f.Paused)+" more paused", no.Sub)
	}
	if first == "late" {
		return []startFigure{late, exposed, used, no}
	}
	return []startFigure{exposed, used, late, no}
}

// list is the address of a list with the filter of the page.
func (b *startBuilder) list(path string, pairs ...string) string {
	q, _ := url.ParseQuery(b.data.Query)
	for i := 0; i+1 < len(pairs); i += 2 {
		q.Add(pairs[i], pairs[i+1])
	}
	return address(path, q)
}

// flawHref is the page of a flaw: who has it, and for whom nobody knows. An entry
// of a feed without a number of the CVE list has the page of the data alone.
func flawHref(id string) string {
	if !core.IsCVE(id) {
		return "/detections/" + url.PathEscape(id)
	}
	return "/cve/" + url.PathEscape(id)
}

// startAttacks are the flaws that attackers use and that are open here.
type startAttacks struct {
	Head string
	Rows []startFlaw
	More string // the address of all findings
	N    int    // of findings
	Rest int    // flaws that are not on the page
	// Days is set when a source names a day for one of them.
	Days bool
	// Below is what the list cannot say.
	Below string
}

type startFlaw struct {
	ID, Title, Href, Package string
	Machines                 int
	Proof                    string
	Since                    string
	Owners                   string
	Task                     *core.TaskRef
	Who                      string // who has the task
	Due                      Due
	Report                   *core.Linked
	Add                      string // the page that adds a report
	Ransomware               bool
	How                      []attackWay
	Look                     string // the first hint, with its source beside it
	LookBy                   string
	LookHref                 string
}

const startFlawRows = 5

func (b *startBuilder) attacks() *startAttacks {
	a := b.blocks[core.BlockAttacks]
	x := &startAttacks{Head: "No flaw that attackers are known to use is open here", More: b.list("/findings", "state", "open", "kev", "true"), N: a.Attacks.Findings, Rest: max(0, a.Attacks.Total-startFlawRows)}
	if n := a.Attacks.Total; n > 0 {
		x.Head = sentence(word(n)) + plural(n, " flaw that attackers use is", " flaws that attackers use are") + " open here"
	}
	for _, f := range a.Attacks.Flaws[:min(len(a.Attacks.Flaws), startFlawRows)] {
		row := startFlaw{ID: core.Visible(f.DetectionID, 60), Title: title(f.Title, 200), Href: flawHref(f.DetectionID), Package: core.Visible(f.Package, 60), Machines: f.Machines, Task: f.Task, Due: dueAt(b.now, f.DueAt, true), Ransomware: f.Ransomware}
		var proof []string
		switch {
		case f.Exposed == 0 && f.ByVersion == 0:
			proof = []string{"nobody can tell yet"}
		case f.ByVersion == 0 && f.Undecided == 0:
			proof = []string{"all proven"}
		case f.Exposed == 0 && f.Undecided == 0:
			proof = []string{"by version"}
		default:
			for _, p := range []struct {
				n    int
				text string
			}{{f.Exposed, "proven"}, {f.ByVersion, "by version"}, {f.Undecided, "not decided"}} {
				if p.n > 0 {
					proof = append(proof, num(p.n)+" "+p.text)
				}
			}
		}
		row.Proof = strings.Join(proof, ", ")
		if f.Since != "" {
			row.Since, x.Days = core.DayInWords(f.Since[:min(len(f.Since), 7)]), true
		}
		owners := ownersOf(f.Owners)
		if f.NoOwner > 0 {
			owners = append(owners, "no owner")
		}
		row.Owners = sentence(someOf(owners, 2))
		if f.Task != nil {
			if t, ok := b.tasks[f.Task.ID]; ok {
				row.Who = core.Visible(t.Assignee.Label(), 80)
			}
		}
		if len(f.Reports) > 0 {
			row.Report = &f.Reports[0]
		} else if b.s.mayOpen(b.r.Principal, "/own-reports/new") {
			row.Add = address("/own-reports/new", url.Values{"cve": {f.DetectionID}})
		}
		if record, ok := b.records[f.DetectionID]; ok {
			known := newFlawAttacks(record)
			row.How = known.How[:min(len(known.How), 1)]
			if len(known.Look) > 0 {
				row.Look, row.LookBy, row.LookHref = known.Look[0].Text, known.Look[0].By, known.Look[0].Href
			}
		}
		x.Rows = append(x.Rows, row)
	}
	if n := b.blocks[core.BlockAnswer].Answer; n != nil && n.UsedUndecided > 0 {
		x.Below = "On " + num(n.UsedUndecided) + plural(n.UsedUndecided, " machine", " machines") + " nobody can say whether they have one of them."
	}
	if gap := b.listsMissing(); gap != "" {
		x.Below = strings.TrimSpace(x.Below + " There can be more: " + gap + ".")
	}
	return x
}

// startGroup is one owner, unit, system or tag with its machines and findings.
type startGroup struct {
	Name, Href string
	Machines   int
	// Say is what needs help there, in a few sentences.
	Say                                   string
	Bar                                   *Stack
	Late, Exposed, Used, NotChecked, Open int
	// Nobody is set for the group without an owner, Ask is the owner who can be
	// asked for a date.
	Nobody bool
	Owned  string // the list of its machines
	Ask    string
	// Asks is set when the question can be sent from here.
	Asks bool
}

func (b *startBuilder) groups(most int) (out []startGroup, rest int) {
	g, board := b.blocks[core.BlockGroups].Groups, b.blocks[core.BlockBoard].Board
	places := map[string]core.BoardGroup{}
	for _, x := range board.Groups {
		places[core.FoldKey(board.By, x.Key)] = x
	}
	for _, x := range g.Groups {
		if len(out) == most {
			break
		}
		if x.Findings == 0 && x.NotChecked+x.Paused == 0 {
			continue
		}
		p := places[core.FoldKey(g.By, x.Key)]
		o := startGroup{Name: groupName(g.By, x.Key), Href: b.list("/findings", "group", string(g.By), "open", x.Key) + "#" + groupID(g.By, x.Key), Machines: x.Machines, Late: x.Late, Exposed: x.Exposed, Used: x.Used, NotChecked: x.NotChecked, Open: x.Findings,
			Nobody: g.By == core.ByOwner && x.Key == "", Owned: address("/machines", queryOf(p.Query))}
		bar := stateBar("", p.Counts)
		o.Bar = &bar
		if g.By == core.ByOwner {
			o.Ask, o.Asks = x.Key, x.Key != "" && b.s.sends(b.r.Principal, "/requests")
		}
		o.Say = groupSays(x.GroupNumbers, p, o.Nobody)
		out = append(out, o)
	}
	return out, max(0, g.Total-len(out))
}

// groupSays writes what needs help in one group. A person can give single findings
// to somebody who has none of the machines, so what is proven is counted twice: by
// machine, and by finding when the board has none.
func groupSays(x core.GroupNumbers, p core.BoardGroup, nobody bool) string {
	var say []string
	if p.Used > 0 {
		say = append(say, count(p.Used, "machine has", "machines have")+" a flaw that attackers use.")
	}
	if p.Exposed > 0 {
		say = append(say, count(p.Exposed, "machine is", "machines are")+" open to attack.")
	} else if n := x.Exposed - p.Ended; n > 0 && p.Paused > 0 && p.Machines == 0 {
		say = append(say, count(n, "finding is", "findings are")+" proven open to attack.")
	} else if n > 0 {
		say = append(say, count(n, "finding is", "findings are")+" proven open to attack, on "+plural(n, "a machine", "machines")+" of others.")
	}
	if x.Late > 0 {
		say = append(say, count(x.Late, "finding is", "findings are")+" later than we promised.")
	}
	if len(say) == 0 && x.Findings > 0 {
		say = append(say, count(x.Findings, "finding is", "findings are")+" open, and nothing is proven.")
	}
	if p.Paused > 0 {
		say = append(say, pausedText(p.Paused, false))
	}
	if x.NotChecked > 0 && len(say) < 3 {
		say = append(say, count(x.NotChecked, "machine was", "machines were")+" not checked.")
	}
	if nobody {
		say = append(say, "Nobody is responsible for "+plural(x.Machines, "it", "them")+".")
	}
	return strings.Join(say, " ")
}

func queryOf(s string) url.Values { q, _ := url.ParseQuery(s); return q }

// startKept says how many findings were closed before their date.
type startKept struct {
	Off         bool
	Met, All    int
	Late, Open  int // open findings that have a date
	Rows        []keptRow
	Importances []string
	Since       string
	// Waiting are the open findings with a date by priority, for a time in which
	// nothing was closed.
	Waiting []openRow
}

type openRow struct {
	Name                  string
	Open, Late, MonthLate int
}

type keptRow struct {
	Name, Sub string
	Met, All  int
	Bar       Stack
	Cells     []keptCell // for each importance
}

type keptCell struct {
	Name     string
	Met, All int
	Bar      Stack
}

// ratingName is a priority in a table. Flaws that nobody has rated are a row of
// their own: with real version data they are most of them, and without it the
// rows would not add up to the sum.
func ratingName(l model.Level) string {
	if l == model.LevelUnknown {
		return "Not rated"
	}
	return sentence(string(l))
}

func (b *startBuilder) kept() error {
	o := b.blocks[core.BlockOnTime].OnTime
	x := &startKept{Off: o.Off, Met: o.Sum.Met, All: o.Sum.Dates(), Late: o.Sum.Late, Open: o.Sum.Open, Importances: []string{"Important machines", "Normal", "Less important"}, Since: o.Since.Time().Format("2 January")}
	rules := map[model.Level]string{}
	if !o.Off {
		policy, err := b.s.opts.Services.Targets.Current(b.ctx, b.r.Principal)
		if err != nil && core.AsError(err).Code != core.CodeNotFound {
			return err
		}
		for _, r := range policy.Rules { // the usual one of a priority, whatever special cases there are
			if len(r.Priorities) > 0 && !r.KnownExploited {
				for _, p := range r.Priorities {
					if rules[p] == "" {
						rules[p] = "within " + count(r.Days, "day", "days")
					}
				}
			}
		}
	}
	bar := func(met, missed int) Stack {
		return newStack("", "Closed", 0, Slice{"d", met, "In time"}, Slice{"u", missed, "Too late"})
	}
	for _, p := range model.Levels() {
		row := keptRow{Name: ratingName(p), Sub: rules[p]}
		missed, open := 0, openRow{Name: row.Name}
		for i, imp := range []core.Importance{core.ImportanceHigh, core.ImportanceNormal, core.ImportanceLow} {
			cell := keptCell{Name: x.Importances[i]}
			for _, c := range o.Cells {
				if c.Priority == p && c.Importance == imp {
					cell.Met, cell.All = cell.Met+c.Met, cell.All+c.Dates()
					open.Open, open.Late, open.MonthLate = open.Open+c.Open, open.Late+c.Late, open.MonthLate+c.MonthLate
				}
			}
			cell.Bar = bar(cell.Met, cell.All-cell.Met)
			row.Cells = append(row.Cells, cell)
			row.Met, missed = row.Met+cell.Met, missed+cell.All-cell.Met
		}
		if row.All = row.Met + missed; row.All > 0 {
			row.Bar = bar(row.Met, missed)
			x.Rows = append(x.Rows, row)
		}
		if open.Open > 0 {
			x.Waiting = append(x.Waiting, open)
		}
	}
	b.page.Kept = x
	return nil
}

// startTrend is the line of the exposed findings, week by week, with the
// machines that were not checked below it.
type startTrend struct {
	Head      string
	Line, Low *Chart
	Numbers   Numbers
	Apart     int
}

func (b *startBuilder) trend() *startTrend {
	t := b.blocks[core.BlockTrend].Trend
	days := t.Days
	for len(days) > 0 && days[0].Checked == 0 { // before the first good scan
		days = days[1:]
	}
	var points []core.TrendPoint
	for i := len(days) - 1; i >= 0; i -= 7 {
		points = append(points, days[i])
	}
	slices.Reverse(points)
	if len(points) < 2 {
		return nil
	}
	return newStartTrend(points, t.Apart)
}

func newStartTrend(points []core.TrendPoint, apart int) *startTrend {
	n, highest, missed := len(points), 0, 0
	for _, p := range points {
		highest, missed = max(highest, p.Total()), max(missed, p.Machines-p.Checked)
	}
	top, low := scaleFor(highest+highest*3/20), scaleFor(missed)
	exposed, unchecked, tips, lowTips := make([]int, n), make([]int, n), make([]string, n), make([]string, n)
	x := &startTrend{Apart: apart}
	x.Numbers.Head = []string{"Day", "Open to attack", "Not checked", "Machines"}
	for i, p := range points {
		exposed[i], unchecked[i] = p.Total(), p.Machines-p.Checked
		day := p.Day.Time().Format("2 Jan")
		tips[i], lowTips[i] = day+"|"+num(p.Total())+" open to attack", day+"|"+num(unchecked[i])+" of "+num(p.Machines)+" not checked"
	}
	for i := n - 1; i >= 0; i-- { // the last one first
		x.Numbers.Rows = append(x.Numbers.Rows, []string{points[i].Day.Time().Format("2 Jan 2006"), num(exposed[i]), num(unchecked[i]), num(points[i].Machines)})
	}
	first, last := points[0], points[n-1]
	axis := []string{first.Day.Time().Format("2 January"), "today"}
	if n > 4 {
		axis = []string{axis[0], points[int(math.Round(float64(n-1)/2))].Day.Time().Format("2 January"), "today"}
	}
	more := "As much open as on "
	if last.Total() > first.Total() {
		more = "More open than on "
	} else if last.Total() < first.Total() {
		more = "Less open than on "
	}
	x.Head = more + first.Day.Time().Format("2 January") + ": " + num(first.Total()) + " then, " + num(last.Total()) + " now"
	x.Line = newLine("h-m", "Findings open to attack, from "+num(first.Total())+" to "+num(last.Total())+" in "+count(n-1, "week", "weeks"), exposed, top, axis, tips, nil)
	x.Low = newColumns("h-s", "Machines not checked, from "+num(unchecked[0])+" to "+num(unchecked[n-1]), "u", unchecked, low, axis, lowTips, num(unchecked[n-1]))
	return x
}

// startDecisions is what waits for a person.
type startDecisions struct {
	Head string
	Rows []startDecision
	None string // when nothing waits
}

// startDecision has a button that leads to the page of the decision.
type startDecision struct {
	Icon, Tone, Text, Sub, Href string
	To                          *Button
}

func (b *startBuilder) decisions(all bool) *startDecisions {
	d, operator := b.blocks[core.BlockDecisions].Decisions, b.r.Principal.Roles.Has(core.RoleOperator)
	x := &startDecisions{Head: "Waits for a decision"}
	if !all {
		x.Head = "No risk is carried on purpose"
		if d.InForce > 0 {
			x.Head = sentence(word(d.InForce)) + plural(d.InForce, " risk is", " risks are") + " carried on purpose"
			if x.None = plural(d.InForce, "It does not end", "None of them ends") + " in the next 30 days."; d.EndingRisks > 0 {
				x.None = plural(d.EndingRisks, "One of them ends", sentence(word(d.EndingRisks))+" of them end") + " in the next 30 days."
			}
		}
	}
	button := func(text, href string) *Button {
		if !operator {
			return nil
		}
		return &Button{Text: text, Href: href, Small: true}
	}
	for _, e := range d.Ending {
		if !all && (e.Kind != core.ExceptionAcceptedRisk || len(x.Rows) == 3) {
			continue
		}
		what := map[core.ExceptionKind]string{core.ExceptionAcceptedRisk: "The risk of ", core.ExceptionFalseAlarm: "The false alarm of "}[e.Kind]
		row := startDecision{Icon: "v-accepted", Href: "/exceptions/" + e.ID, To: button("Extend or end", "/exceptions/"+e.ID)}
		if e.Kind == core.ExceptionFalseAlarm {
			row.Icon = "v-alarm"
		}
		row.Text = what + core.Visible(e.DetectionID, 60) + " " + exceptionPlace(e) + " ends on " + longDay(e.ExpiresAt)
		if !all { // no number of a flaw for the management
			row.Text = what[:len(what)-3] + exceptionPlace(e) + " ends on " + longDay(e.ExpiresAt)
		}
		row.Sub = core.Visible(e.CreatedBy.Public(), 80) + " accepted it on " + longDay(e.CreatedAt) + ". " + core.Visible(e.Reason, 240)
		if e.Kind == core.ExceptionFalseAlarm {
			row.Sub = core.Visible(e.CreatedBy.Public(), 80) + " marked it on " + longDay(e.CreatedAt) + ". " + core.Visible(e.Reason, 240)
		}
		if !all {
			row.Sub = title(e.Title, 160) + ". " + row.Sub
		}
		x.Rows = append(x.Rows, row)
	}
	if !all {
		return x
	}
	if d.HostKeys > 0 {
		x.Rows = append(x.Rows, startDecision{Icon: "key", Tone: "u", Text: count(d.HostKeys, "host key waits", "host keys wait") + " for a person", Sub: "New ones to approve, and changed ones to compare", Href: "/host-keys", To: button("Look at them", "/host-keys")})
	}
	if d.NotSetUp > 0 {
		x.Rows = append(x.Rows, startDecision{Icon: "machines", Text: count(d.NotSetUp, "machine is", "machines are") + " not set up", Sub: "Somebody began to add " + plural(d.NotSetUp, "it", "them") + " and did not finish", Href: "/access#" + string(core.TroubleNotSetUp), To: button("Finish", "/access#"+string(core.TroubleNotSetUp))})
	}
	if d.NoOwner > 0 {
		x.Rows = append(x.Rows, startDecision{Icon: "user", Text: count(d.NoOwner, "machine", "machines") + " without an owner", Sub: count(d.NoOwnerFindings, "finding waits", "findings wait") + " for somebody", Href: "/findings?owner=", To: button("Name owners", "/machines?owner=")})
	}
	for _, q := range d.Asked {
		row := startDecision{Icon: "question", Text: core.Visible(q.By.Public(), 80) + " asks " + requestAim(q), Sub: core.Visible(q.Text, 240)}
		if b.s.mayOpen(b.r.Principal, "/for-me") {
			row.Href = "/for-me"
		}
		x.Rows = append(x.Rows, row)
	}
	x.None = "Nothing waits for a decision."
	return x
}

// requestAim says who is asked and for what.
func requestAim(q core.Request) string {
	who := "the operators"
	switch {
	case q.Team != nil:
		who = core.Visible(q.Team.Name, 60)
	case q.Owner != "":
		who = core.Visible(q.Owner, 60)
	}
	what := "a question"
	switch q.Kind {
	case core.RequestDate:
		what = "for a date"
	case core.RequestOwner:
		what = "for an owner"
	}
	if q.About != "" {
		what += ", about " + core.Visible(q.About, 100)
	}
	return who + " " + what
}

// exceptionPlace says where an exception holds.
func exceptionPlace(e core.Exception) string {
	switch {
	case e.Machine != nil:
		return "on " + calledIn(e.Machine.Name)
	case e.Tag != "":
		return "on machines with the tag " + core.Visible(e.Tag, 60)
	}
	return "on all machines"
}

func (b *startBuilder) reports() []Line {
	r := b.blocks[core.BlockReports].Reports
	var out []Line
	for _, x := range r.Ready[:min(len(r.Ready), 3)] {
		var formats []string
		for _, f := range x.Files {
			formats = append(formats, strings.ToUpper(string(f.Format)))
		}
		out = append(out, Line{Icon: "file", Tone: "a", Text: core.Visible(cmp.Or(x.Definition.Title, core.ReportTypeLabel(x.Definition.Type)), 160), Sub: "Made " + moment(b.now, x.CreatedAt) + " UTC", Href: "/reports/" + x.ID, End: strings.Join(formats, ", ")})
	}
	if !r.NextAt.IsZero() {
		out = append(out, Line{Icon: "calendar", Text: "The next one comes on " + sinceDay(b.now, r.NextAt), Sub: core.Visible(r.NextName, 120), Href: "/reports/plans"})
	}
	return out
}

// ---------- programme ----------

func (b *startBuilder) programmeHead() {
	f, o := b.blocks[core.BlockFigures].Figures, b.blocks[core.BlockOnTime].OnTime
	page := b.page
	switch {
	case o.Off:
		page.Head = "No due dates are set, so nothing can be late."
	case f.LateExposed == 0:
		page.Head = "No exposed finding is late."
	default:
		page.Head = count(f.LateExposed, "exposed finding is", "exposed findings are") + " late."
		if n := o.Exposed.MonthLate; n > 0 {
			page.Head += " " + sentence(word(n)) + " of them for more than 30 days."
		}
	}
	if n := f.Late - f.LateExposed; n > 0 {
		page.Sub = num(n) + " more " + isAre(n) + " late by version alone."
	}
	if f.NotChecked.Now > 0 {
		page.Sub = strings.TrimSpace(page.Sub + " " + count(f.NotChecked.Now, "machine was", "machines were") + " not checked, so the numbers may be higher.")
	}
}

// startTasks are the open tasks by team.
type startTasks struct {
	Head string
	Rows []core.TeamTasks
	Done string
	// NoTask says how many exposed findings nobody has planned, and NoTaskHref is
	// their list.
	NoTask, NoTaskHref string
}

func (b *startBuilder) teamTasks() *startTasks {
	t := b.blocks[core.BlockTasks].Tasks
	x := &startTasks{Rows: t.Teams, Head: "No task is open"}
	if t.Counts.Open > 0 {
		x.Head = count(t.Counts.Open, "task is", "tasks are") + " open, " + map[bool]string{true: "none", false: num(t.Counts.Late)}[t.Counts.Late == 0] + " " + plural(max(t.Counts.Late, 1), "is", "are") + " late"
	}
	if x.NoTask = "Every exposed finding is in a task."; t.NoTask > 0 {
		x.NoTask = count(t.NoTask, "exposed finding has", "exposed findings have") + " no task yet"
		x.NoTask += "."
		x.NoTaskHref = b.list("/findings", "state", "open", "verdict", string(model.VerdictExposed), "in_task", "false")
	}
	if t.Done > 0 {
		x.Done = count(t.Done, "task was", "tasks were") + " done in the last " + count(core.TaskEndedDays, "day", "days") + ", proven by a scan."
	}
	return x
}

// startUrgent are the updates that end a flaw that attackers use, and who has
// them.
type startUrgent struct {
	Head string
	Rows []startUpdate
}

type startUpdate struct {
	Href, Package, Sub string
	Machines           int
	Due                Due
	Task               *core.TaskRef
	Who                string
}

func (b *startBuilder) urgent() *startUrgent {
	in := b.blocks[core.BlockInstall].Install
	x := &startUrgent{Head: "No update closes a flaw that attackers use"}
	if gap := core.AttacksMissingText(in.Missing); gap != "" {
		x.Head = "Whether attackers use a flaw here is not known: " + gap
	}
	for _, u := range in.Rows {
		if !u.KEV {
			continue
		}
		row := startUpdate{Href: "/fixes/" + u.Key, Package: core.Visible(u.Package, 80), Machines: u.Machines, Due: dueAt(b.now, u.DueAt, false), Task: u.Task}
		row.Sub = core.FixSystem(u.Fix) + ", " + someOf(ownersOf(u.Owners), 2) + ". "
		if u.Exposed > 0 {
			row.Sub += num(u.Exposed) + " exposed"
		} else {
			row.Sub += "Nothing is proven"
		}
		if u.Task != nil {
			if row.Who = core.Visible(b.tasks[u.Task.ID].Assignee.Label(), 80); row.Who != "" && u.InTask < u.Machines {
				row.Who += ", for " + num(u.InTask) + " of " + num(u.Machines)
			}
		}
		x.Rows = append(x.Rows, row)
	}
	slices.SortStableFunc(x.Rows, func(a, c startUpdate) int {
		return cmp.Compare(min(len(a.Who), 1), min(len(c.Who), 1)) // nobody first
	})
	if n, alone := in.UsedTotal, in.UsedAlone; n > 0 { // of all, and not of the rows
		x.Head = "Every urgent update has a task for all of its machines"
		if alone > 0 {
			x.Head = sentence(word(alone)) + " of " + count(n, "urgent update has", "urgent updates "+plural(alone, "has", "have")) + " a machine that no task has"
		}
	}
	return x
}

// startMoves says why the number of exposed findings moved.
type startMoves struct {
	Head  string
	Chart *Chart
	Say   string
	Rows  []moveRow
}

type moveRow struct{ Text, Sub, N string }

// moveNames are the words below the columns of the picture.
var moveNames = map[core.MovementKind]string{core.MoveNew: "New", core.MoveContent: "Detection", core.MoveProven: "Proven", core.MoveBack: "Came back", core.MoveFixed: "Repaired", core.MoveAccepted: "Accepted", core.MoveUncovered: "Not accepted", core.MoveOther: "Other"}

func (b *startBuilder) moves() *startMoves {
	m := b.blocks[core.BlockMovement].Movement
	from, to := m.From.Time().Format("2 January"), m.To.Time().Format("2 January")
	x := &startMoves{Head: "In 7 days " + num(m.Start) + " stayed " + num(m.End)}
	if m.Start != m.End {
		x.Head = "In 7 days " + num(m.Start) + " became " + num(m.End)
	}
	steps := []BridgeStep{{Text: m.From.Time().Format("2 Jan"), N: m.Start, Total: true}}
	say := []string{"On " + from + " " + count(m.Start, "finding was", "findings were") + " exposed, today " + num(m.End) + "."}
	x.Rows = append(x.Rows, moveRow{Text: from, N: num(m.Start)})
	high, now := max(m.Start, m.End), m.Start
	for _, l := range m.Lines {
		if l.N == 0 {
			continue
		}
		about := moveAbout(l)
		x.Rows = append(x.Rows, moveRow{Text: core.MovementLabel(l.Kind), Sub: about, N: signed(l.N)})
		now += l.N
		high = max(high, now)
		steps = append(steps, BridgeStep{Text: moveNames[l.Kind], N: l.N})
		what := map[core.MovementKind]string{core.MoveNew: "new on a machine", core.MoveContent: "found by a new detection", core.MoveProven: "known before and proven now", core.MoveBack: "came back", core.MoveFixed: "repaired and checked", core.MoveAccepted: "accepted as a risk", core.MoveUncovered: "no longer accepted", core.MoveOther: "for another reason"}[l.Kind]
		n := l.N
		if n < 0 {
			n = -n
		}
		line := num(n) + " " + what
		if about != "" {
			line += " (" + about + ")"
		}
		say = append(say, line+".")
	}
	x.Rows = append(x.Rows, moveRow{Text: to, N: num(m.End)})
	x.Say = strings.Join(say, " ")
	x.Chart = newBridge("h-l", "Exposed findings from "+num(m.Start)+" to "+num(m.End), append(steps, BridgeStep{Text: "Today", N: m.End, Total: true}), scaleFor(high+high/10))
	return x
}

// moveAbout names the packages and machines behind a step.
func moveAbout(l core.MovementLine) string {
	var about []string
	if len(l.Packages) > 0 {
		var names []string
		for _, p := range l.Packages {
			names = append(names, core.Visible(p, 40))
		}
		about = append(about, someOf(names, 3))
	}
	switch {
	case len(l.Machines) > 0 && l.MachineCount <= 2:
		about = append([]string{enumerate(shortNames(l.Machines))}, about...)
	case l.MachineCount > 1 || l.MachineCount == 1 && len(about) > 0: // "1 new on a machine" says the rest
		about = append(about, count(l.MachineCount, "machine", "machines"))
	}
	if !l.Until.IsZero() {
		about = append(about, "until "+sinceDay(l.Until, l.Until))
	}
	if l.ContentVersion > 0 {
		about = append(about, "content "+num(l.ContentVersion))
	}
	return strings.Join(about, ", ")
}

// startBlind are the machines without an answer, by cause and with the next
// step.
type startBlind struct {
	Head     string
	Total    int
	Machines int
	Rows     []blindRow
	Less     string // machines that are read less well than before
	Restart  int
	Gap      string // what the version data does not cover
	// Undecided is the same for web addresses that show no version.
	Undecided string
	// Containers are machines on which containers run that no scan has looked into, and
	// Unseen those of which nobody knows whether any run.
	Containers, Unseen int
}

type blindRow struct {
	Cause, Names, Read string
	N                  int
	Bar                Stack
	Next               Segment
}

// causeNames say what happened, in the words of a list of causes.
var causeNames = map[core.Trouble]string{core.TroubleKeyChanged: "Host key changed", core.TroubleKeyWaits: "Host key not approved", core.TroubleNotSetUp: "Not set up yet", core.TroubleNeverScanned: "No scan yet", core.TroubleLogin: "The key is not accepted", core.TroubleNoAnswer: "No answer", core.TroubleRefused: "Connection refused"}

func (b *startBuilder) blind() error {
	x := b.blocks[core.BlockBlind].Blind
	out := &startBlind{Total: x.Total, Machines: b.data.State.Machines}
	if f := b.blocks[core.BlockFigures].Figures; f != nil {
		out.Machines = f.Machines
	}
	out.Head = "Every machine was checked"
	paused := 0
	if f := b.blocks[core.BlockFigures].Figures; f != nil {
		paused = f.Paused
	}
	switch {
	case x.Total > 0:
		out.Head = core.SomeMachines(x.Total, out.Machines) + " not checked"
	case out.Machines == 0 && paused == 0:
		out.Head = "There is no machine"
	case out.Machines == 0:
		out.Head = pausedText(paused, false)
	}
	if paused > 0 && out.Machines > 0 {
		out.Head += ". " + strings.TrimSuffix(pausedText(paused, true), ".")
	}
	top := 0
	groups := slices.Clone(x.Groups)
	slices.SortStableFunc(groups, func(a, b core.IssueGroup) int { return b.N - a.N })
	for _, g := range groups {
		top = max(top, g.N)
	}
	for _, g := range groups {
		row := blindRow{Cause: cmp.Or(causeNames[g.Trouble], core.TroubleLabel(g.Trouble)), N: g.N, Read: "Never read", Bar: newStack("xs", "", top, Slice{"u", g.N, "Not checked"}), Next: Segment{Text: core.NextStepLabel(g.Trouble), Href: "/access#" + string(g.Trouble)}}
		if row.Names = strings.Join(shortNames(g.Machines[:min(len(g.Machines), 2)]), ", "); g.N > 2 {
			row.Names += " and " + num(g.N-2) + " more"
		} else {
			row.Names = enumerate(shortNames(g.Machines))
		}
		if !g.LastGoodFrom.IsZero() {
			row.Read = "Read last on " + day(b.now, g.LastGoodFrom)
			if days(g.LastGoodFrom, g.LastGoodTo) > 0 {
				row.Read = "Read last between " + day(b.now, g.LastGoodFrom) + " and " + day(b.now, g.LastGoodTo)
			}
		}
		if !b.r.Principal.Roles.Has(core.RoleOperator) {
			row.Next.Text = "See the machines"
		}
		out.Rows = append(out.Rows, row)
	}
	if less := b.blocks[core.BlockReadLess].ReadLess; less != nil && less.Total > 0 {
		names := shortNames(less.Machines[:min(len(less.Machines), 3)])
		out.Less = count(less.Total, "machine is", "machines are") + " read less well than before: " + enumerate(names) + "."
		if less.Total > len(names) {
			out.Less = count(less.Total, "machine is", "machines are") + " read less well than before: " + strings.Join(names, ", ") + " and " + num(less.Total-len(names)) + " more."
		}
	}
	if b.data.Query == "" && b.data.Team == nil { // these are counted for all machines
		health, err := b.s.opts.Services.Machines.Health(b.ctx, b.r.Principal)
		if err != nil {
			return err
		}
		out.Restart, out.Gap, out.Undecided = health.WaitForRestart, core.VersionDataText(health), core.UndecidedText(health.UndecidedWeb)
		out.Containers, out.Unseen = health.WithContainers, health.ContainersNotKnown
	}
	b.page.Blind = out
	return nil
}

// ---------- security ----------

// startBoard is the picture of all machines: one mark is one machine.
type startBoard struct {
	N        int // exposed findings
	Say      string
	Figures  []startFigure
	By       Segments
	Few      bool
	Bars     bool
	Groups   []boardGroup
	Key      []TickKey
	Uncovers int
}

type boardGroup struct {
	Name, Href string
	Machines   int
	Marks      []Tick
	Bar        *Stack
	Why        []Numbered
}

var boardMarks = map[core.BoardState][2]string{core.BoardExposedUsed: {"xa", "Exposed, used in attacks"}, core.BoardExposed: {"x", "Exposed"}, core.BoardVersionUsed: {"va", "Old version, attackers use the flaw"}, core.BoardVersion: {"v", "By version"}, core.BoardEnded: {"v", "Gets no fixes any more"}, core.BoardPaused: {"n", "Paused"}, core.BoardUndecided: {"u", "Not decided"}, core.BoardNotExposed: {"s", "Not exposed"}, core.BoardUncovered: {"u", "Nothing open, checked in part"}, core.BoardNothing: {"o", "Nothing open"}, core.BoardNotChecked: {"n", "Not checked"}}

func (b *startBuilder) board() *startBoard {
	d, f := b.blocks[core.BlockBoard].Board, b.blocks[core.BlockFigures].Figures
	x := &startBoard{N: f.Exposed.Now, Few: d.Machines < 100, Bars: d.Bars}
	x.Say = plural(f.Exposed.Now, "finding", "findings") + " on " + num(f.ExposedMachines) + " of " + count(f.Machines+f.Paused, "machine", "machines")
	if e := f.Exposed; e.Known {
		switch n := e.Now - e.Before; {
		case n > 0:
			x.Say += ", " + num(n) + " more than on " + e.BeforeDay.Time().Format("2 January")
		case n < 0:
			x.Say += ", " + num(-n) + " fewer than on " + e.BeforeDay.Time().Format("2 January")
		default:
			x.Say += ", as on " + e.BeforeDay.Time().Format("2 January")
		}
	}
	list := b.figures("exposed")
	used, late, no := list[1], list[2], list[3]
	used.Text = plural(f.UsedMachines, "machine", "machines") + " with a flaw that attackers use"
	if f.UsedMachines > 0 {
		used.Text += ", " + map[bool]string{true: "all", false: num(f.UsedProven)}[f.UsedProven == f.UsedMachines] + " proven"
		if f.UsedUndecided > 0 {
			used.Text += ", and " + num(f.UsedUndecided) + " more not decided"
		}
	} else if f.Used.Now > 0 {
		used.Text += ", and " + used.Sub
	}
	late.N, late.Href = num(f.Late), b.list("/findings", "state", "open", "overdue", "true")
	late.Text = plural(f.Late, "finding", "findings") + " past " + plural(f.Late, "its", "their") + " date"
	if f.Late > 0 {
		late.Text += ", " + map[bool]string{true: "all", false: num(f.LateExposed) + " of them"}[f.LateExposed == f.Late] + " exposed"
	}
	no.Text, no.Href = plural(f.NotChecked.Now, "machine", "machines")+" not checked", "#not-checked"
	x.Figures = []startFigure{used, late, no}
	x.By = Segments{Label: "Group the machines by", Small: true}
	for _, g := range []core.GroupBy{core.ByOwner, core.ByUnit, core.BySystem, core.ByTag} {
		x.By.Items = append(x.By.Items, Segment{Text: groupNames[g], Href: address("/", with(b.here, "board", string(g))), Current: g == d.By})
	}
	before := 0
	for _, g := range d.Groups {
		o := boardGroup{Name: groupName(d.By, g.Key), Href: address("/machines", queryOf(b.narrow(g.Query))), Machines: g.Machines}
		if g.Exposed+g.Used > 0 {
			o.Href = address("/findings", queryOf(b.narrow(g.FindingQuery)))
		}
		if d.Bars {
			bar := stateBar("", g.Counts)
			o.Bar = &bar
		}
		for _, m := range g.Marks {
			k := boardMarks[m.State]
			t := Tick{Class: k[0], Title: calledIn(m.Name) + "|" + k[1]}
			if m.Before {
				t.Class, t.Title = "nx", calledIn(m.Name)+"|Not checked, exposed before"
			}
			o.Marks = append(o.Marks, t)
		}
		for _, n := range []Numbered{{g.Exposed, "exposed"}, {g.Used, "used in attacks"}, {g.Undecided, "not decided"}, {g.Uncovered, "checked in part"}, {g.NotChecked, "not checked"}, {g.Paused, "paused"}} {
			if n.N > 0 {
				o.Why = append(o.Why, n)
			}
		}
		x.Groups = append(x.Groups, o)
	}
	seen := map[string]bool{}
	for _, g := range d.Groups { // a machine with two tags is in two groups
		for _, m := range g.Marks {
			if m.Before && !seen[m.ID] {
				seen[m.ID] = true
				before++
			}
		}
	}
	for _, s := range core.BoardStates() {
		k := boardMarks[s]
		key := TickKey{Class: k[0], Text: k[1], N: d.Counts[s], Href: b.stateHref(s)}
		if s == core.BoardNotChecked && before > 0 {
			key.Text += ", " + num(before) + " exposed before"
		}
		x.Key = append(x.Key, tickKeys(key)...)
	}
	return x
}

// narrow adds the filter of the page to that of a group.
func (b *startBuilder) narrow(query string) string { return strings.Trim(b.data.Query+"&"+query, "&") }

// stateHref leads from a mark of the key to its list.
func (b *startBuilder) stateHref(s core.BoardState) string {
	verdicts := map[core.BoardState]model.Verdict{core.BoardExposedUsed: model.VerdictExposed, core.BoardExposed: model.VerdictExposed, core.BoardVersionUsed: core.ExposedByVersion, core.BoardVersion: core.ExposedByVersion, core.BoardUndecided: model.VerdictAffectedExposureUnknown, core.BoardNotExposed: model.VerdictAffectedNotExposed}
	switch v, ok := verdicts[s]; {
	case ok && (s == core.BoardExposedUsed || s == core.BoardVersionUsed):
		return b.list("/findings", "state", "open", "kev", "true", "verdict", string(v))
	case ok:
		return b.list("/findings", "state", "open", "verdict", string(v))
	case s == core.BoardNotChecked:
		return b.list("/machines", "checked", "false")
	}
	return ""
}

// startNews is what changed since the last visit.
type startNews struct {
	Head  string
	Rows  []Line
	Since string
	Rest  int
}

func (b *startBuilder) news() *startNews {
	n := b.blocks[core.BlockNews].News
	x := &startNews{Head: "New since your last visit", Since: "Since " + moment(b.now, n.Since) + " UTC"}
	if n.First {
		x.Head = "New in the last day"
	}
	if n.Opened+n.Closed > 0 {
		x.Rows = append(x.Rows, Line{Icon: "scans", Text: "Scans opened " + count(n.Opened, "finding", "findings") + " and closed " + num(n.Closed), Sub: "In the machines that they could read", Href: b.list("/findings", "state", "open", "opened_within", "7")})
	}
	for _, i := range n.Items {
		line := Line{Icon: "comment", Tone: "a", Text: inboxText(i), Sub: core.Visible(i.Text, 200), End: moment(b.now, i.At)}
		if b.s.mayOpen(b.r.Principal, "/for-me") {
			line.Href = "/for-me"
		}
		x.Rows = append(x.Rows, line)
	}
	for _, e := range n.Entries {
		if len(x.Rows) < 6 {
			x.Rows = append(x.Rows, b.event(e))
		}
	}
	x.Rest = max(0, n.Total-len(n.Entries))
	return x
}

// inboxText says what somebody or a scan did that is about the reader.
func inboxText(i core.InboxItem) string {
	name, by := core.Visible(i.Name, 160), cmp.Or(core.Visible(i.By.Public(), 80), "Somebody")
	switch i.Kind {
	case core.InboxAssigned:
		return by + " gave you: " + name
	case core.InboxMentioned:
		return by + " names you at " + name
	case core.InboxComment:
		return by + " wrote about " + name
	case core.InboxNotFixed:
		return "Still there: " + name
	case core.InboxDone:
		return "Proven by a scan: " + name
	case core.InboxEnded:
		return "Ended without a proof: " + name
	case core.InboxAsked:
		return by + " asks about " + name
	case core.InboxAnswered:
		return by + " answered about " + name
	case core.InboxCancelled:
		return "Cancelled: " + name
	}
	return "A scan changed " + name
}

// event is an entry of the time line in a list.
func (b *startBuilder) event(e core.ActivityEntry) Line {
	icons := map[core.ActivityKind]string{core.ActivityScan: "scans", core.ActivityFinding: "findings", core.ActivityAccess: "key", core.ActivityPerson: "user", core.ActivityAttackers: "flag", core.ActivityContent: "detections", core.ActivityReport: "reports", core.ActivityDiscovery: "search", core.ActivitySignIn: "lock"}
	x := Line{Icon: icons[e.Kind], Text: withoutDomain(core.Visible(e.Title, 240)), Sub: core.Visible(e.Detail, 240), End: strings.TrimPrefix(moment(b.now, e.At), "today, ")}
	if e.Problem {
		x.Tone = "u"
	}
	if path, _, _ := strings.Cut(e.Path, "?"); e.Path != "" && b.s.leads(b.r.Principal, path) {
		x.Href = e.Path
	}
	return x
}

// startInstall are the most urgent updates.
type startInstall struct {
	Head  string
	Rows  []installRow
	Total int
}

type installRow struct {
	Href, Package     string
	Version           Version
	Sub               string
	Exposed, Machines int
	KEV               bool
	Due               Due
}

func (b *startBuilder) install() *startInstall {
	in := b.blocks[core.BlockInstall].Install
	x := &startInstall{Head: "No update closes what attackers use", Total: in.Total}
	if in.UsedTotal > 0 {
		x.Head = sentence(word(in.UsedTotal)) + plural(in.UsedTotal, " update closes", " updates close") + " what attackers use"
	}
	if in.UsedTotal == 0 && in.Total > 0 {
		x.Head = sentence(word(in.Total)) + plural(in.Total, " update closes", " updates close") + " open findings"
	}
	for _, u := range in.Rows[:min(len(in.Rows), 5)] {
		x.Rows = append(x.Rows, installRow{Href: "/fixes/" + u.Key, Package: core.Visible(u.Package, 80), Version: Version{Same: core.Visible(u.FixedVersion, 120)}, Sub: core.FixSystem(u.Fix) + ", " + someOf(ownersOf(u.Owners), 2), Exposed: u.Exposed, Machines: u.Machines, KEV: u.KEV, Due: dueAt(b.now, u.DueAt, true)})
	}
	return x
}

func (b *startBuilder) quality() []Pair {
	c := b.blocks[core.BlockContent].Content
	out := contentFacts(b.now, c.Status)
	if !c.Status.Active {
		return out
	}
	version := out[0]
	if out = out[1:]; version.Late { // it stands in the heading, and this does not
		out = append([]Pair{{Name: "Files", Text: version.Sub, Href: version.SubHref, Late: true}}, out...)
	}
	failed := Pair{Name: "Failed on", Text: "No machine in the last scan"}
	if c.FailedMachines > 0 {
		failed = Pair{Name: "Failed on", Text: count(c.FailedMachines, "machine", "machines") + ", " + count(c.FailedDetections, "detection", "detections"), Href: "/scans/" + c.ScanID, Late: false}
	}
	alarms, about := 0, []string{}
	for _, a := range c.FalseAlarms {
		alarms += a.N
		about = append(about, core.Visible(a.DetectionID, 60))
	}
	alarm := Pair{Name: "False alarms", Text: "None reported in 30 days"}
	if alarms > 0 {
		alarm = Pair{Name: "False alarms", Text: num(alarms) + " in 30 days", Sub: "About " + someOf(about, 2), Href: "/exceptions?kind=" + string(core.ExceptionFalseAlarm)}
	}
	return append(out, failed, alarm)
}

// leads reports whether an address that a service gave leads to a page that is
// built and that the role may open. The pattern of a route has its ids in
// braces.
func (s *Server) leads(p core.Principal, path string) bool {
	parts := strings.Split(path, "/")
	return slices.ContainsFunc(s.routes, func(r Route) bool {
		if r.Method != get || r.Handler == nil || !(r.Access.kind == accessSignedIn || p.Roles.HasAny(r.Access.roles...)) {
			return false
		}
		names := strings.Split(r.Pattern, "/")
		if len(names) != len(parts) {
			return false
		}
		for i, n := range names {
			if n != parts[i] && !(strings.HasPrefix(n, "{") && n != "{$}" && parts[i] != "") {
				return false
			}
		}
		return true
	})
}

// sends reports whether the form of an address is built and the role may send
// it. A page of another area can come later than the button that leads there.
func (s *Server) sends(p core.Principal, pattern string) bool {
	return slices.ContainsFunc(s.routes, func(r Route) bool {
		return r.Method == post && r.Pattern == pattern && r.Handler != nil && p.Roles.HasAny(r.Access.roles...)
	})
}

// ---------- groups ----------

// groupNames are the ways to group in the words of the page.
var groupNames = map[core.GroupBy]string{core.ByOwner: "Owner", core.ByUnit: "Unit", core.ByTag: "Tag", core.ByMachine: "Machine", core.BySystem: "System", core.ByProduct: "Product", core.ByAttacks: "Attacks", core.ByDue: "Due", core.ByScan: "Scan", core.ByFix: "Update", core.ByDetection: "Flaw"}

// groupName is the heading of a group, also for that of what has none.
func groupName(by core.GroupBy, key string) string {
	if key == "" {
		return map[core.GroupBy]string{core.ByOwner: "No owner", core.ByUnit: "No unit", core.ByTag: "No tag", core.BySystem: "System not known", core.ByProduct: "No package"}[by]
	}
	return core.Visible(key, 100)
}

// groupID is the id of a group on the page of the findings, for a link to it.
func groupID(by core.GroupBy, key string) string {
	var out strings.Builder
	for _, c := range strings.ToLower(key) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			out.WriteRune(c)
		} else if s := out.String(); s != "" && !strings.HasSuffix(s, "-") {
			out.WriteByte('-')
		}
	}
	return "g-" + string(by) + "-" + cmp.Or(strings.Trim(out.String(), "-"), "none")
}

// ---------- my work ----------

// startWork is the page of a team: one update after the other, with its command.
type startWork struct {
	Teams  []Option // to choose from
	Team   string
	Parts  []jobPart
	Later  string
	All    string // the list of all updates of the team
	None   string
	Window *startWindow
	Wait   []waitingTask
	Next   string // when the next scan is
	Look   []string
	LookAt string
	Closed *core.ClosedBlock
	Gone   string
	// Whole is set when the page is not about one team: it has no commands then.
	Whole bool
}

type jobPart struct {
	Head string
	Jobs []startJob
}

// startJob is one update.
type startJob struct {
	Day, Month, Left string
	Over, Small      bool
	Href, Package    string
	Version          Version
	KEV              bool
	Text             string
	Command          *Command
	Note             string // what a person has to know about the command
	Names            []string
	More             int
	Task             *core.TaskRef
	Who              string
	Mine             bool
	State            string
	Restart          bool
	Runs             string // the program that has to start again, when a scan saw it
	// Sends is set when the task can be changed from here, Seen is what the page shows
	// of it.
	Sends bool
	Seen  string
}

type startWindow struct {
	Say, Machines, Rest string
	Href                string
}

type waitingTask struct {
	Task       core.Task
	Bar        Stack
	Text, Href string
}

func (b *startBuilder) work() error {
	page, services, p := b.page, b.s.opts.Services, b.r.Principal
	in, tasks := b.blocks[core.BlockInstall].Install, b.blocks[core.BlockTasks].Tasks
	x := &startWork{Whole: b.data.Query == "" && b.data.Team == nil, Closed: b.blocks[core.BlockClosed].Closed}
	x.All, x.Gone = b.list("/fixes"), b.list("/findings/closed")
	teams, err := services.Teams.List(b.ctx, p)
	if err != nil {
		return err
	}
	own := map[string]bool{}
	for _, t := range b.data.Teams {
		own[t.ID] = true
	}
	slices.SortStableFunc(teams, func(a, c core.Team) int { // the own ones first
		return map[bool]int{true: 0, false: 1}[own[a.ID]] - map[bool]int{true: 0, false: 1}[own[c.ID]]
	})
	for _, t := range teams {
		x.Teams = append(x.Teams, Option{Value: t.ID, Text: core.Visible(t.Name, 80), Selected: b.data.Team != nil && t.ID == b.data.Team.ID})
	}
	name := "All machines"
	switch {
	case b.data.Team != nil:
		name = core.Visible(b.data.Team.Name, 80)
	case b.data.Owner != "":
		name = core.Visible(b.data.Owner, 80)
	case b.data.Tag != "":
		name = "Tag " + core.Visible(b.data.Tag, 60)
	}
	x.Team = name

	known := map[string]core.Task{}
	for _, t := range append(slices.Clone(tasks.Mine), tasks.Waiting...) {
		known[t.ID] = t
	}
	waits := map[string]bool{}
	for _, t := range tasks.Waiting {
		waits[t.ID] = true
		w := waitingTask{Task: t, Bar: newStack("", "Machines", 0, Slice{"d", t.Proven, "Proven by a scan"}, Slice{"t", t.Machines - t.Proven, "Not proven yet"}), Text: taskTitle(t) + "."}
		if !t.ReportedAt.IsZero() {
			w.Text += " " + cmp.Or(core.Visible(t.ReportedBy.Public(), 80), "Somebody") + " reported it " + moment(b.now, t.ReportedAt) + " UTC."
		}
		if b.s.mayOpen(p, "/tasks") {
			w.Href = "/tasks/" + t.ID
		}
		x.Wait = append(x.Wait, w)
	}
	if !tasks.NextScanAt.IsZero() {
		x.Next = "The next scan starts " + moment(b.now, tasks.NextScanAt) + " UTC."
	}
	var first, late, week []startJob
	var later []string
	machines, systems, kernel, until, overdue := 0, []string{}, false, time.Time{}, 0
	for _, u := range in.Rows {
		if u.Task != nil && waits[u.Task.ID] && u.Waiting >= u.Machines {
			continue // it stands under "waiting for a check"
		}
		due := u.DueAt
		if t, ok := known[taskID(u.Task)]; ok && !t.DueAt.IsZero() {
			due = t.DueAt
		}
		n := days(b.now, due)
		if !u.KEV && (due.IsZero() || n > 7) {
			later = append(later, core.Visible(u.Package, 60)+" for "+core.FixSystem(u.Fix))
			continue
		}
		job := b.job(u, due, known)
		if !due.IsZero() && n < 0 {
			overdue++
		}
		if due.After(until) {
			until = due
		}
		machines, kernel = max(machines, u.Machines), kernel || u.Kernel
		if s := core.FixSystem(u.Fix); !slices.Contains(systems, s) {
			systems = append(systems, s)
		}
		switch {
		case u.KEV:
			first = append(first, job)
		case n < 0:
			job.Small = len(late) > 0
			late = append(late, job)
		default:
			job.Small = len(late) > 0
			week = append(week, job)
		}
	}
	for _, part := range []jobPart{{"First, attackers use these", first}, {"Late", late}, {"This week", week}} {
		if len(part.Jobs) > 0 {
			x.Parts = append(x.Parts, part)
		}
	}
	if rest := in.Total - len(in.Rows); len(later) > 0 {
		x.Later = someOf(later, 5)
		if rest > 0 {
			x.Later = strings.Join(later[:min(len(later), 5)], ", ") + " and " + num(rest+max(0, len(later)-5)) + " more"
		}
	}
	now := len(first) + len(late) + len(week)
	switch {
	case now == 0 && in.Total == 0:
		page.Head = name + ": no update is waiting"
		x.None = "No update closes an open finding on these machines."
	case now == 0:
		page.Head = name + ": nothing is due this week"
		x.None = "The updates below can wait for your next window."
	default:
		page.Head = name + ": " + word(now) + plural(now, " update", " updates")
		if !until.IsZero() && until.After(b.now) {
			page.Head += " until " + until.UTC().Format("2 January")
		}
		switch {
		case overdue > 0 && now == 1:
			page.Head += ", and it is late"
		case overdue > 0:
			page.Head += ", " + word(overdue) + " " + isAre(overdue) + " late"
		case now == 1:
			page.Head += ", not late"
		default:
			page.Head += ", none is late"
		}
	}
	page.Sub = "Start at the top. Each update is one command."
	if x.Whole {
		page.Sub = "You are in no team yet. Choose one, and each update comes with its command."
	}
	if now > 1 && len(systems) > 0 {
		need := "None of them is the kernel. Programs that run keep the old code until they start again."
		if kernel {
			need = "Installed together they need one restart, because one of them is the kernel."
		}
		x.Window = &startWindow{Say: sentence(word(now)) + " updates for " + enumerate(systems) + ". " + need, Href: "/tasks/calendar"}
	}
	blind := b.blocks[core.BlockBlind].Blind
	if blind.Total == 0 {
		x.Look = append(x.Look, "All your machines were checked in the last scan.")
	} else {
		x.LookAt = b.list("/machines", "checked", "false")
		x.Look = append(x.Look, count(blind.Total, "machine was", "machines were")+" not checked.")
		for _, g := range blind.Groups {
			x.Look = append(x.Look, someOf(shortNames(g.Machines), 3)+": "+strings.ToLower(cmp.Or(causeNames[g.Trouble], core.TroubleLabel(g.Trouble)))+".")
		}
	}
	page.Work = x
	return nil
}

func taskID(t *core.TaskRef) string {
	if t == nil {
		return ""
	}
	return t.ID
}

func (b *startBuilder) job(u core.InstallRow, due time.Time, known map[string]core.Task) startJob {
	j := startJob{Href: "/fixes/" + u.Key, Package: core.Visible(u.Package, 80), Version: Version{Same: core.Visible(u.FixedVersion, 120)}, KEV: u.KEV, Task: u.Task, Restart: u.Kernel}
	if r := u.FixGroup.Restart; r != nil && r.Kind == core.RestartService {
		names := r.Names()
		j.Runs = core.Visible(someOf(names, 2), 80) + plural(len(names), " has the old code until it starts again", " have the old code until they start again")
	}
	if due.IsZero() {
		j.Left = "No date"
	} else {
		n := days(b.now, due)
		j.Day, j.Month, j.Over = due.UTC().Format("2"), due.UTC().Format("January"), n < 0
		switch {
		case n < 0:
			j.Left = count(-n, "day", "days") + " late"
		case n == 0:
			j.Left = "today"
		default:
			j.Left = "in " + count(n, "day", "days")
		}
	}
	j.Text = core.FixSystem(u.Fix) + ", " + count(u.Machines, "machine", "machines") + ", " + count(u.Findings, "finding", "findings") + ". "
	if u.Exposed > 0 {
		j.Text += count(u.Exposed, "finding is", "findings are") + " exposed."
	} else {
		j.Text += "By version, nothing is proven."
	}
	if u.Command != "" {
		c := newCommand(u.Command)
		j.Command = &c
	}
	j.Note = u.CommandNote
	j.Names = shortNames(u.Names[:min(len(u.Names), 6)])
	j.More = u.Machines - len(j.Names)
	if u.Task != nil {
		j.State = strings.ToLower(core.TaskStateLabel(u.Task.State))
		if u.InTask < u.Machines {
			j.State += ", " + num(u.InTask) + " of " + count(u.Machines, "machine", "machines") + " in the task"
		}
		// The button reports the whole task. It is only there when the task is about these
		// machines and all of them.
		j.Sends = u.Whole && b.s.sends(b.r.Principal, "/tasks/{id}")
		if t, ok := known[u.Task.ID]; ok {
			j.Who = core.Visible(t.Assignee.Label(), 80)
			j.Seen = taskForm(t).Seen()
			j.Mine = t.Assignee.User != nil && t.Assignee.User.ID == b.r.Principal.UserID
		}
	}
	return j
}

// ---------- audit ----------

// startAudit is the page of somebody who counts everything again.
type startAudit struct {
	Population core.Population
	// Periods are what can be chosen, Total is the name of the sum of the months.
	Periods []Option
	Total   string
	// Known are the months from the first scan on, Before those of them that stand
	// folded, and NotBefore says that nobody knows an older number.
	Known, Before []auditMonth
	NotBefore     string
	// KeptWhen and ClosedWhen are the periods of the two panels, ChangesWhen that of
	// the last one.
	KeptWhen, ClosedWhen, ClosedHref, ChangesWhen string
	// Months are the last three, Earlier those before them. The sums are of all.
	Months     []auditMonth
	Earlier    []auditMonth
	Scans      int
	Checked    int
	NotChecked int
	LeftOver   int
	Gaps       int
	Blind      int
	Kept       []auditRule
	Sum        auditRule
	Policy     string
	Off        bool
	Risks      []core.Exception
	RiskMore   int
	Closed     *core.ClosedBlock
	Changes    []core.ActivityEntry
	ChangesN   int
}

type auditMonth struct {
	Name string
	core.CoverageMonth
	Gap string
	// Other is the rest of the findings of a month, with its sign.
	Other string
}

type auditRule struct {
	Name, Days      string
	Met, Late, Open int
}

func (b *startBuilder) audit() error {
	page, services, p := b.page, b.s.opts.Services, b.r.Principal
	cover, o := b.blocks[core.BlockCoverage].Coverage, b.blocks[core.BlockOnTime].OnTime
	x := &startAudit{Population: cover.Population, Off: o.Off, Closed: b.blocks[core.BlockClosed].Closed, Blind: b.data.State.NotChecked, ChangesN: b.blocks[core.BlockActivity].Activity.Total}
	changes := b.blocks[core.BlockActivity].Activity.Entries
	x.Changes = changes[:min(len(changes), 6)] // the panel beside it has the last closed findings
	x.Total = "12 months"
	x.Periods = []Option{{Text: "The last 12 months", Selected: cover.Period == ""}}
	for _, q := range cover.Periods {
		x.Periods = append(x.Periods, Option{Value: q, Text: quarterText(b.now, q), Selected: q == cover.Period})
	}
	x.KeptWhen, x.ClosedWhen, x.ClosedHref, x.ChangesWhen = "last 90 days", "in "+count(x.Closed.Days, "day", "days"), "/findings/closed", "in 30 days"
	if cover.Period != "" {
		x.Total = "Quarter"
		if !slices.Contains(cover.Periods, cover.Period) {
			x.Periods = append(x.Periods, Option{Value: cover.Period, Text: quarterText(b.now, cover.Period), Selected: true})
		}
		when := longSpan(x.Closed.From.Time(), x.Closed.To.Time())
		x.KeptWhen, x.ClosedWhen, x.ChangesWhen = when, "in this period", "in this period"
		x.ClosedHref = address("/findings/closed", url.Values{"closed_since": {string(x.Closed.From)}, "closed_before": {string(core.DayOf(x.Closed.To.Time().AddDate(0, 0, 1)))}})
	}
	for _, m := range cover.Months {
		if m.Scans == 0 && m.Gaps == 0 && m.Checked == 0 && m.Population.End == 0 && m.Population.Removed == 0 {
			continue // before the first machine
		}
		row := auditMonth{Name: m.Month, CoverageMonth: m}
		if m.Exposed != nil {
			row.Other = signed(m.Exposed.Other)
		}
		if t, err := time.Parse("2006-01", m.Month); err == nil {
			row.Name = t.Format("January 2006")
		}
		if m.Gaps > 0 {
			row.Gap = "On " + count(m.Gaps, "day", "days") + " a machine had no good scan of the last " + count(core.FreshDays, "day", "days") + ". Worst on " + day(b.now, m.WorstDay.Time()) + ": " + count(m.WorstMachines, "machine", "machines")
		}
		if m.Exposed == nil {
			x.NotBefore = "There is no older number."
		} else if len(x.Known) < 3 {
			x.Known = append(x.Known, row)
		} else {
			x.Before = append(x.Before, row)
		}
		if len(x.Months) < 3 {
			x.Months = append(x.Months, row)
		} else {
			x.Earlier = append(x.Earlier, row)
		}
		x.Scans, x.Checked, x.NotChecked, x.LeftOver, x.Gaps = x.Scans+m.Scans, x.Checked+m.Checked, x.NotChecked+m.NotChecked, x.LeftOver+m.LeftOver, x.Gaps+m.Gaps
	}
	days := map[model.Level]string{}
	if !o.Off {
		policy, err := services.Targets.Current(b.ctx, p)
		if err != nil && core.AsError(err).Code != core.CodeNotFound {
			return err
		}
		if err == nil {
			x.Policy = "The policy is version " + num(policy.Version) + " of " + longDay(policy.ValidFrom) + ", set by " + core.Visible(policy.SetBy.Public(), 80) + "."
		}
		for _, r := range policy.Rules {
			for _, l := range r.Priorities {
				if days[l] == "" && !r.KnownExploited {
					days[l] = num(r.Days)
				}
			}
		}
	}
	x.Sum.Name = "All"
	for _, l := range model.Levels() {
		row := auditRule{Name: ratingName(l), Days: cmp.Or(days[l], "No rule")} // a person has set the date
		n := 0
		for _, c := range o.Cells {
			if c.Priority == l {
				row.Met, row.Late, row.Open = row.Met+c.Met, row.Late+c.Missed, row.Open+c.Late
				n++
			}
		}
		if n > 0 {
			x.Kept = append(x.Kept, row)
			x.Sum.Met, x.Sum.Late, x.Sum.Open = x.Sum.Met+row.Met, x.Sum.Late+row.Late, x.Sum.Open+row.Open
		}
	}
	yes := true
	risks, err := services.Exceptions.List(b.ctx, p, core.ExceptionFilter{InForce: &yes, Kind: core.ExceptionAcceptedRisk}, core.Page{Limit: 6})
	if err != nil {
		return err
	}
	if x.Risks = risks.Items; risks.Next != "" {
		x.RiskMore = max(0, b.blocks[core.BlockDecisions].Decisions.InForce-len(risks.Items))
	}
	page.Head = longSpan(cover.Population.From.Time(), cover.Population.To.Time()) + ": " + count(x.Scans, "scan", "scans") + " of " + count(cover.Population.End, "machine", "machines")
	page.Sub = "Every number here can be counted again from the lists behind it."
	page.Audit = x
	return nil
}

// quarterText is a quarter in the words of its days.
func quarterText(now time.Time, name string) string {
	from, end, ok := core.QuarterDays(name)
	if !ok {
		return core.Visible(name, 20)
	}
	last := end.AddDate(0, 0, -1)
	if last.After(now) {
		return from.Format("2 January") + " to today"
	}
	return longSpan(from, last)
}

// startPlanned are the scans that schedules start in the next days.
type startPlanned struct {
	Rows []plannedRow
	More int
	// Text stands in place of the rows, or below them when nothing will start.
	Text string
}

type plannedRow struct {
	When, Name, Href, What string
	Machines               int
}

const (
	plannedDays = 3
	plannedRows = 6
)

// planned works the next runs out of the schedules. Somebody who may not read them
// has no such block.
func (b *startBuilder) planned() (*startPlanned, error) {
	if !b.s.mayOpen(b.r.Principal, "/schedules") {
		return nil, nil
	}
	_, list, err := b.s.scheduleNames(b.ctx, b.r)
	if err != nil {
		return nil, err
	}
	x := &startPlanned{Text: "No scan is planned, so no machine is checked by itself."}
	type run struct {
		at time.Time
		of core.Schedule
	}
	var runs []run
	end := b.now.AddDate(0, 0, plannedDays)
	for _, s := range list {
		if !s.Enabled {
			continue
		}
		x.Text = "No scan starts in the next " + count(plannedDays, "day", "days") + "."
		// The first run is that of the store: a person can have moved it.
		if at := s.NextRunAt; !at.IsZero() && at.Before(end) {
			runs = append(runs, run{at, s})
			for _, at := range runsOf(s.Cadence, at, 100, end) {
				runs = append(runs, run{at, s})
			}
		}
	}
	slices.SortStableFunc(runs, func(a, c run) int { return a.at.Compare(c.at) })
	x.More = max(0, len(runs)-plannedRows)
	what := map[string]plannedRow{}
	for _, y := range runs[:min(len(runs), plannedRows)] {
		x.Text = ""
		row, ok := what[y.of.ID]
		if !ok {
			row = plannedRow{Name: core.Visible(y.of.Name, 80), Href: "/schedules/" + y.of.ID}
			if row.What, row.Machines, err = b.s.scheduleWhat(b.ctx, b.r, y.of); err != nil {
				return nil, err
			}
			what[y.of.ID] = row
		}
		row.When = dayName(b.now, y.at) + ", " + y.at.UTC().Format("15:04")
		x.Rows = append(x.Rows, row)
	}
	stop, err := b.s.opts.Services.Scans.Stopped(b.ctx, b.r.Principal)
	if stop != nil {
		x.Text = "Everything is stopped, so none of them starts until somebody lets the scans go on."
	}
	return x, err
}

// dayName is a day of the next days: "Today", "Tomorrow" or "Monday".
func dayName(now, t time.Time) string {
	switch days(now, t) {
	case 0:
		return "Today"
	case 1:
		return "Tomorrow"
	}
	return t.UTC().Format("Monday")
}

// longSpan is a period in a heading. The year is said once when both ends have
// the same.
func longSpan(from, to time.Time) string {
	if from.Year() == to.Year() {
		return from.Format("2 January") + " to " + longDay(to)
	}
	return longDay(from) + " to " + longDay(to)
}
