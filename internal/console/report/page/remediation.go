package page

import (
	"slices"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/console/report/frozen"
)

func (b *builder) byKind(kinds ...core.FixKind) (out []frozen.Update, findings int) {
	for _, u := range b.doc.Updates {
		if slices.Contains(kinds, u.Fix.Kind) {
			out = append(out, u)
			findings += u.All
		}
	}
	return out, findings
}

func (b *builder) planSummary() Section {
	d := b.doc
	s := Section{Note: "Known exploited first, then by the number of exposed findings."}
	list, closes := b.byKind(core.FixUpdate)
	if d.Findings.Open == 0 {
		s.Note = ""
		s.Blocks = answer("There is nothing to install.", b.nothingOpen())
		if b.nobodyLooked() {
			s.Blocks = answer("No machine was checked, so there is no plan.", "Nobody knows what has to be installed on "+count(d.Machines.Enabled(), "machine")+".")
		}
		return s
	}
	_, settings := b.byKind(core.FixSetting)
	_, none := b.byKind(core.FixNone)
	subscribers, paid := b.byKind(core.FixSubscription)
	_, builds := b.byKind(core.FixBuild)
	_, unknown := b.byKind(core.FixUnknown)
	releases, ended := b.byKind(core.FixRelease)
	var rest []string
	if ended > 0 {
		on := map[int]bool{}
		for _, u := range releases {
			for _, m := range u.Machines {
				on[m.Machine] = true
			}
		}
		rest = append(rest, count(len(on), "machine")+" "+is(len(on), "runs", "run")+" a release that gets no fixes for everybody any more: a newer release helps there, or a contract for its extended support.")
	}
	if none > 0 {
		rest = append(rest, "For "+num(none)+" the vendor has no fixed version yet.")
	}
	if settings > 0 {
		rest = append(rest, "For "+num(settings)+" there is no update, and a setting ends the exposure.")
	}
	if paid > 0 {
		say := " the fix needs a subscription."
		if of := service(subscribers); of != "" {
			say = " the fix is only in " + of + "."
		}
		rest = append(rest, "For "+num(paid)+say)
	}
	if builds > 0 {
		rest = append(rest, "For "+num(builds)+" the installed build cannot be compared with the vendor data: somebody else built it, or it is from another release.")
	}
	if _, n := b.byKind(core.FixRestart); n > 0 {
		rest = append(rest, "For "+num(n)+" the update is installed and the old program still runs: it has to be restarted.")
	}
	if _, n := b.byKind(core.FixStop); n > 0 {
		rest = append(rest, "For "+num(n)+" the package was removed and the old program still runs: it has to be stopped.")
	}
	if _, n := b.byKind(core.FixUnread); n > 0 {
		rest = append(rest, "For "+num(n)+" it is not known what is installed, because that could not be read.")
	}
	if _, n := b.byKind(core.FixDisputed); n > 0 {
		rest = append(rest, "For "+num(n)+" the detection and the feed name different fixed versions.")
	}
	if _, n := b.byKind(core.FixNewer); n > 0 {
		rest = append(rest, "For "+num(n)+" the installed version is newer than what the vendor names a fix for.")
	}
	if _, n := b.byKind(core.FixLivePatch); n > 0 {
		rest = append(rest, "For "+num(n)+" a live patch is installed, and it is not known whether it is loaded.")
	}
	if unknown > 0 {
		rest = append(rest, "For "+num(unknown)+" it is not known, because the vendor data does not cover the release or only a banner was seen.")
	}
	s.Blocks = answer(count(len(list), "update")+" "+is(len(list), "closes", "close")+" "+num(closes)+" of "+count(d.Findings.Open, "open finding")+".", append(rest, b.staleTail(), b.versionTail())...)
	if len(list) == 0 {
		s.Blocks = answer("No update closes any of the "+count(d.Findings.Open, "open finding")+".", rest...)
		return s
	}
	most := 1
	for _, u := range list[:min(len(list), 10)] {
		most = max(most, u.All)
	}
	version := false
	t := &Table{Cols: []Col{{Head: "Update", Share: .5}, {Head: "Findings it closes", Share: 1}, {Head: "All", Right: true, Fit: true}, {Head: "Exposed", Right: true, Fit: true}, {Head: "Added up", Right: true, Fit: true}}}
	sum := 0
	t.Data = &Data{Unit: "Findings that the update closes", Series: []Series{{Name: "Exposed", Fill: FillExposed}, {Name: "Other open findings", Fill: FillOther}}}
	for _, u := range list[:min(len(list), 10)] {
		sum += u.All
		t.Data.add(vis(u.Fix.Package, 40)+" on "+platform(u.Fix), u.Exposed, u.All-u.Exposed)
		version = version || u.ByVersion > 0
		name := cell(Span{Text: vis(u.Fix.Package, 80), Style: Loose}, quiet(" on "+platform(u.Fix)))
		if u.Unread { // beside the update of a maker it has the same name
			name = name.and(attend("Not reviewed"))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{name, {Bar: exposedBar(u.Pair, most)}, number(u.All), number(u.Exposed), words(num(sum) + " of " + num(d.Findings.Open))}})
	}
	s.Blocks = append(s.Blocks, Key{Items: []KeyItem{{FillExposed, "Exposed"}, {FillOther, "Other open findings"}}}, t)
	if n := len(list) - 10; n > 0 {
		where := " All of them follow below."
		if b.doc.Type == core.ReportCustom {
			where = ""
		}
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("The first ten of " + num(len(list)) + " updates." + where))})
	}
	return s
}

func (b *builder) staleTail() string {
	n := b.doc.Machines.NotChecked()
	if n == 0 {
		return ""
	}
	return count(n, "machine") + " " + is(n, "was", "were") + " not checked and may need more."
}

func exposedBar(p frozen.Pair, whole int) *Bar {
	bar := &Bar{Now: -1}
	x := float64(p.Exposed) / float64(max(whole, 1))
	if p.Exposed > 0 {
		bar.Parts = append(bar.Parts, Part{0, x, FillExposed})
	}
	if p.All > p.Exposed {
		bar.Parts = append(bar.Parts, Part{x, float64(p.All) / float64(max(whole, 1)), FillOther})
	}
	return bar
}

// perGroup shares the rows that are left between the groups: each shows at
// most so many, so that a long group does not push the others out.
func perGroup(sizes []int, left int) int {
	most := slices.Max(append(sizes, 0))
	total := func(k int) (n int) {
		for _, s := range sizes {
			n += min(s, k)
		}
		return n
	}
	lo, hi := 0, most
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if total(mid) <= left {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return max(lo, 1)
}

func (b *builder) updateList() Section {
	list, _ := b.byKind(core.FixUpdate)
	s := Section{Wide: true, Note: "One block is one update. The version closes every listed finding of the package on that release. A machine that takes the package from another repository may need another version."}
	if len(list) == 0 {
		return Section{Blocks: []Block{say("There is no update to install.")}}
	}
	sizes := make([]int, len(list))
	all := 0
	for i, u := range list {
		sizes[i] = len(u.Machines)
		all += sizes[i]
	}
	k := perGroup(sizes, b.left)
	t := &Table{Cols: []Col{{Head: "Update and machines", Share: 1}, {Head: "Installed now", Share: .5}, {Head: "Closes", Right: true, Fit: true}, {Head: "Exposed", Right: true, Fit: true}, {Head: "Owner", Share: .3}, {Head: "Due", Fit: true}}}
	shown, seen := 0, 0
	for i, u := range list {
		if b.left < min(k, sizes[i]) {
			break
		}
		name := append(text(plain(num(i+1)+". ")), install(u)...)
		if u.Version != "" {
			name = append(name, plain(" or later"))
		}
		if p := platform(u.Fix); p != "" {
			name = append(name, plain(" on "+p))
		}
		if u.KEV {
			name = append(name, plain("  "), Span{Text: "Known exploited", Mark: MarkFlag})
		}
		if u.Unread {
			name = append(name, plain("  "), attend(unreadUpdate))
		}
		t.Rows = append(t.Rows, Row{Kind: Group, Cells: []Cell{cell(name...)}})
		n := min(k, sizes[i])
		b.count(n, 0)
		shown, seen = shown+n, i+1
		for _, m := range u.Machines[:n] {
			who := cell(b.machine(m.Machine)...)
			if x := b.doc.MachineList[m.Machine]; x.State != frozen.Checked && !x.LastGood.IsZero() {
				who.Lines[0].Spans = append(who.Lines[0].Spans, attend(" not checked since "+b.day(x.LastGood)))
			}
			installed, _ := versions(m.Installed, u.Version)
			exposed := Cell{}
			if m.Exposed > 0 {
				exposed = number(m.Exposed)
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{who, cell(installed...), number(m.All), exposed, cell(owner(m.Owner)), cell(b.due(m.DueAt, true)...)}})
		}
		if more := sizes[i] - n; more > 0 {
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(quiet("and " + count(more, "more machine") + ", in " + b.file())), {}, {}, {}, {}, {}}})
		}
	}
	b.count(0, all)
	if seen < len(list) {
		s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(attend("Showing "+num(seen)+" of "+count(len(list), "update")+". "), plain("The full list is in "+b.file()+"."))})
	} else if shown < all {
		s.Blocks = append(s.Blocks, b.cut(shown, all)...)
	}
	s.Blocks = append(s.Blocks, t)
	return s
}

// unreadUpdate stands beside an update that version data does not name.
const unreadUpdate = "Named by a check that no person has reviewed"

func (b *builder) settings() Section {
	s := Section{Note: "They end the exposure. They do not remove the flaw, so the finding stays open as not exposed."}
	if len(b.doc.Settings) == 0 {
		return Section{Blocks: []Block{say("No single check behind these findings names a setting. The pages of the vulnerabilities have the steps that shut flaws out until an update is there.")}}
	}
	t := &Table{Cols: []Col{{Head: "Setting", Share: 1.6}, {Head: "Against", Share: 1}, {Head: "Machines", Right: true, Fit: true}}}
	for i, x := range b.doc.Settings {
		if i == 30 {
			s.Blocks = append(s.Blocks, Para{Look: Small, Spans: text(quiet("And " + count(len(b.doc.Settings)-i, "more setting") + "."))})
			break
		}
		what := words(vis(x.Text, 400))
		if x.Automatic {
			what = cell(attend(vis(x.Text, 400)))
		}
		if x.Update {
			what = what.and(quiet("There is an update as well. It is the better way."))
		}
		t.Rows = append(t.Rows, Row{Cells: []Cell{what, cell(titled(x.Title, x.Detection)...), number(x.Machines)}})
	}
	s.Blocks = append([]Block{t}, s.Blocks...)
	return s
}

func (b *builder) noFix() Section {
	list, _ := b.byKind(core.FixRelease, core.FixNone, core.FixSubscription, core.FixRestart, core.FixStop, core.FixBuild, core.FixUnread, core.FixDisputed, core.FixNewer, core.FixLivePatch, core.FixUnknown, core.FixSetting)
	if len(list) == 0 {
		if b.doc.Findings.Open == 0 {
			return Section{Blocks: []Block{say("None. No finding is open.")}}
		}
		return Section{Blocks: []Block{say("None. There is an update for every open finding.")}}
	}
	s := Section{Note: "Ask the vendor, change a setting, or accept the risk with a reason and an end."}
	all := 0
	for _, u := range list {
		all += len(u.Machines)
	}
	n := b.take(all)
	t := &Table{Cols: []Col{{Head: "Machine", Share: 1}, {Head: "Package and flaw", Share: 1}, {Head: "Why", Share: 1}, {Head: "Exposed", Right: true, Fit: true}}}
	for _, u := range list {
		for _, m := range u.Machines {
			if len(t.Rows) == n {
				break
			}
			var what []Span
			if p := vis(u.Fix.Package, 80); p != "" {
				what = append(what, Span{Text: p + " ", Style: Loose})
			}
			for i, id := range m.Detections[:min(len(m.Detections), 3)] {
				if i > 0 {
					what = append(what, plain(", "))
				}
				what = append(what, Span{Text: vis(id, 60), Style: Mono | Quiet | Whole})
			}
			switch more := max(len(m.Detections), m.All) - min(len(m.Detections), 3); {
			case more > 0 && len(m.Detections) == 0:
				what = append(what, quiet(count(more, "flaw")))
			case more > 0:
				what = append(what, quiet(" and "+num(more)+" more"))
			}
			why := map[core.FixKind]string{core.FixNone: "The vendor has no fixed version", core.FixSubscription: "The fix needs a subscription", core.FixSetting: "A setting ends the exposure",
				core.FixRelease: "This release gets no fixes for everybody any more", core.FixBuild: "Another build than the vendor data is for",
				core.FixRestart: "The update is installed, and the old program still runs", core.FixStop: "The package was removed, and the old program still runs", core.FixUnread: "What is installed could not be read", core.FixDisputed: "The detection and the feed name different fixed versions",
				core.FixNewer: "The vendor names a fix of an older version only", core.FixLivePatch: "A live patch is installed, and perhaps not loaded"}[u.Fix.Kind]
			if of := u.Fix.Service(); u.Fix.Kind == core.FixSubscription && of != "" {
				why = "The fix is only in " + of
			}
			switch {
			case why == "" && !u.Fix.Loose():
				why = "The vendor has not decided yet"
			case why == "":
				why = "Package or version not known"
			}
			t.Rows = append(t.Rows, Row{Cells: []Cell{cell(b.machineOS(m.Machine)...), cell(what...), words(why), number(m.Exposed)}})
		}
	}
	s.Blocks = append([]Block{t}, b.cut(n, all)...)
	s.Wide = true
	return s
}

// service is the paid service that has the fixes of all of them, "" when they are of
// several.
func service(list []frozen.Update) string {
	of := ""
	for i, u := range list {
		if i > 0 && u.Fix.Service() != of {
			return ""
		}
		of = u.Fix.Service()
	}
	return of
}

func (b *builder) checkAgain() Section {
	return Section{Blocks: []Block{
		Para{Spans: text(plain("Install the update and restart the service that uses the package. Then choose "), strong("Check again"), plain(" on the machine in "+brand.Name+". The finding closes by itself when a scan has read the fixed version. Nobody can close it by hand."))},
		Para{Look: Small, Spans: text(quiet("The versions come from the data of the vendor. This report does not know which updates need a restart of the whole machine."))},
	}}
}
