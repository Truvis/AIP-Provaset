package web

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

const (
	// namedMachines is up to how many machines the overview names each one,
	// estateMachines up to how many it draws the packages of each one. Above
	// that a machine is one mark in a row.
	namedMachines = 8
	// tensOfMachines is from where one mark stands for ten machines.
	tensOfMachines = 2000
	trendDays      = 30
	ledgerDays     = 7
)

// overviewPage is the data of pages/overview.html.
type overviewPage struct {
	// Gap says which machines the version data does not cover in full, "" when
	// it covers all of them.
	Gap     string
	Restart int // machines on which something runs since before its update
	core.Overview
	State core.DataState
	// None is a console without a machine, First one whose first scan was the
	// only one so far.
	None, First bool
	Checked     int
	Exposed     int
	ByVersion   int
	Other       int
	Known       int
	Saved       []SavedLink
	Fixes       []overviewFix
	HasVersions bool
	Named       []namedMachine
	Issues      []issueRow
	Groups      []issueGroup
	LessNames   []Segment
	Fleet       *fleet
	Trend       *trendChart
	Content     []Pair
	Operator    bool
}

// overviewFix is one update in the list of what comes first.
type overviewFix struct {
	core.FixGroup
	System string
	Due    Due
	Owners ownersText
}

type namedMachine struct {
	Host   Host
	System string
	Shown  string // the verdict, "" without an open finding
	Found  string
	// Unchecked is true for a machine without a current answer, Uncovered for
	// one with nothing open that the version data does not cover in full.
	Unchecked, Uncovered bool
	Step                 string // "Step 3 of 5"
	Next                 Segment
}

type issueRow struct {
	Host       Host
	Cause, Say string
	LastGood   string
	Next       Segment
}

type issueGroup struct {
	N        int
	Cause    string
	Machines []Segment
	More     int
	MoreHref string
	Owners   []string
	LastGood string
	Next     Segment
}

// estateGroup is one part of the picture of all machines.
type fleet struct {
	By   Segments
	Head string
	Tens bool
	Rows []fleetRow
	// Key counts the machines by their worst open finding.
	Key []TickKey
}

type fleetRow struct {
	Name, Href                             string
	Ticks                                  []Tick
	Machines, Exposed, ByVersion, Rest, No int
}

func (s *Server) overview(w http.ResponseWriter, r *Request) error {
	ctx, p, services, now := r.Context(), r.Principal, s.opts.Services, r.Now
	o, err := services.Dashboard.Overview(ctx, p)
	if err != nil {
		return err
	}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	marks, err := services.Dashboard.Estate(ctx, p)
	if err != nil {
		return err
	}
	page := overviewPage{Overview: o, State: state, None: len(marks) == 0, Operator: p.Roles.Has(core.RoleOperator)}
	page.First = state.First || state.LastScanAt.IsZero()
	page.Checked = state.Machines - state.NotChecked
	for _, c := range o.Counts {
		if c.Status != core.FindingOpen {
			continue
		}
		switch c.Verdict {
		case model.VerdictExposed:
			page.Exposed += c.N
		case core.ExposedByVersion:
			page.ByVersion += c.N
		default:
			page.Other += c.N
		}
		if c.KEV && (c.Verdict == model.VerdictExposed || c.Verdict == core.ExposedByVersion) {
			page.Known += c.N
		}
	}
	page.HasVersions = page.ByVersion > 0
	page.Saved = savedLinks(o.Filters)
	for _, f := range o.Fixes {
		page.Fixes = append(page.Fixes, overviewFix{FixGroup: f, System: core.FixSystem(f.Fix), Due: dueAt(now, f.DueAt, true), Owners: newOwners(f.Owners)})
	}
	page.Content = contentFacts(now, o.Content)
	if page.None {
		return s.Render(w, r, http.StatusOK, "overview-none", "Overview", page)
	}
	page.issues(r.Principal, now, o)
	page.Restart = o.Machines.WaitForRestart
	page.Gap = core.VersionDataText(o.Machines.NoVersionData, o.Machines.PartVersionData, o.Machines.Unsupported)
	by := r.URL.Query().Get("by")
	switch {
	case len(marks) <= namedMachines:
		page.Named = named(r.Principal, now, o, marks)
	default:
		page.Fleet = newFleet(marks, by)
	}
	if err := s.trend(ctx, r, &page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "overview", "Overview", page)
}

// nextStepHref is the page on which the next step for a machine is done.
func nextStepHref(x core.MachineIssue) string {
	switch x.Trouble {
	case core.TroubleKeyChanged:
		return "/machines/" + x.Machine.ID + "/host-key"
	case core.TroubleKeyWaits:
		return "/host-keys"
	case core.TroubleNotSetUp:
		return "/machines/new?machine=" + url.QueryEscape(x.Machine.ID)
	case core.TroubleNeverScanned:
		return "/machines/" + x.Machine.ID
	}
	return "/machines/" + x.Machine.ID + "/access"
}

// whatHappened is the trouble with a machine in a sentence. The error text of
// the machine is not in it.
func whatHappened(now time.Time, x core.MachineIssue) string {
	since := func(what string) string {
		if x.Since.IsZero() {
			return what + "."
		}
		return what + " since " + sinceDay(now, x.Since) + "."
	}
	port := ""
	if x.Port > 0 {
		port = " on port " + itoa(x.Port)
	}
	switch x.Trouble {
	case core.TroubleKeyChanged:
		return "The host key changed. The login was refused."
	case core.TroubleKeyWaits:
		if x.Step != "" && x.Step != core.StepHostKey {
			return "A person has decided about its host key. The next scan tries the login again."
		}
		return since("Its host key waits for approval")
	case core.TroubleNotSetUp:
		if x.Since.IsZero() {
			return "The key is not installed yet."
		}
		return "Added on " + sinceDay(now, x.Since) + ", the key is not installed yet."
	case core.TroubleNeverScanned:
		return "It is set up, and no scan has looked at it yet."
	case core.TroubleLogin:
		return "The machine did not accept the key."
	case core.TroubleNoAnswer:
		return "No answer" + port + "."
	case core.TroubleRefused:
		return "The connection was refused" + port + "."
	case core.TroubleTimeout:
		return "The connection worked, and the check did not finish in time."
	case core.TroublePlatform:
		return "This system cannot be read by Provaset."
	case core.TroubleNoFacts:
		return "The login worked, and nothing could be read."
	}
	return "The last scan of it failed."
}

// sinceDay is "22 December", with the year when it is another one.
func sinceDay(now, t time.Time) string {
	if t.UTC().Year() == now.UTC().Year() {
		return t.UTC().Format("2 January")
	}
	return longDay(t)
}

func (p *overviewPage) issues(who core.Principal, now time.Time, o core.Overview) {
	for _, x := range o.Issues {
		row := issueRow{Host: newHost(x.Machine.Name, "/machines/"+x.Machine.ID), Cause: core.TroubleLabel(x.Trouble), Say: whatHappened(now, x), LastGood: "Never", Next: nextFor(who, x)}
		if !x.LastGoodScanAt.IsZero() {
			row.LastGood = day(now, x.LastGoodScanAt) + ", " + ago(now, x.LastGoodScanAt)
		}
		p.Issues = append(p.Issues, row)
	}
	if len(o.Issues) == 0 {
		for _, g := range o.IssueGroups {
			x := issueGroup{N: g.N, Cause: strings.ToLower(core.TroubleLabel(g.Trouble)), More: g.N - len(g.Machines), MoreHref: "/access#" + string(g.Trouble), LastGood: "Never", Next: Segment{Text: core.NextStepLabel(g.Trouble), Href: "/access#" + string(g.Trouble)}}
			for _, m := range g.Machines {
				x.Machines = append(x.Machines, Segment{Text: core.Visible(m.Name, 100), Href: "/machines/" + m.ID})
			}
			for i, c := range g.Owners {
				if i < 3 {
					x.Owners = append(x.Owners, c.Owner)
				}
			}
			if !g.LastGoodTo.IsZero() {
				if x.LastGood = day(now, g.LastGoodFrom); days(g.LastGoodFrom, g.LastGoodTo) > 0 {
					x.LastGood += " to " + day(now, g.LastGoodTo)
				}
			}
			p.Groups = append(p.Groups, x)
		}
	}
	for i, m := range o.ReadLess {
		if i < 3 {
			p.LessNames = append(p.LessNames, Segment{Text: core.Visible(m.Name, 100), Href: "/machines/" + m.ID + "/access"})
		}
	}
}

// contentFacts are the facts about the detection content.
func contentFacts(now time.Time, c core.ContentStatus) []Pair {
	if !c.Active {
		return []Pair{{Name: "Version in use", Text: "None yet", Late: true, Sub: "without it nothing can be checked"}}
	}
	valid := Pair{Name: "Valid until", Text: longDay(c.Info.ExpiresAt)}
	if c.Info.Stale {
		valid.Text, valid.Late = sinceDay(now, c.Info.ExpiresAt)+", "+ago(now, c.Info.ExpiresAt), true
	}
	n := c.Info.DetectionsLoaded
	loaded := num(n) + ", none skipped"
	if k := len(c.Info.DetectionsSkipped); k > 0 {
		loaded = num(n) + ", " + num(k) + " skipped"
	}
	reviewed := Pair{Name: "Reviewed by a person", Text: num(c.Reviewed) + " of " + num(n)}
	if c.Rows != nil {
		loaded = num(n) + ", and version data for " + count(c.Rows.Platforms, "platform", "platforms")
		reviewed.Text += " detections"
		if c.Rows.ApprovedBy != "" {
			reviewed.Text += ". Version data: batch review by " + core.Visible(c.Rows.ApprovedBy, 100)
		}
	}
	if k := n - c.Reviewed; k > 0 {
		reviewed.Sub, reviewed.SubHref = plural(k, "Findings of the other one", "Findings of the other %s"), "/findings?reviewed=false"
	}
	return []Pair{{Name: "Version in use", Text: num(c.Info.ContentVersion)}, {Name: "Signed", Text: sinceDay(now, c.Info.GeneratedAt) + ", " + c.Info.GeneratedAt.UTC().Format("15:04") + " UTC"}, valid, {Name: "Detections", Text: loaded}, reviewed}
}

// ---------- all machines ----------

// saysOf writes what is open on a machine: "glibc exposed, openssh exposed".
func saysOf(m core.MachineMark) string {
	var words []string
	for _, p := range m.Packages {
		words = append(words, core.Visible(p.Package, 60)+" "+strings.ToLower(core.VerdictLabel(p.Verdict)))
	}
	if m.ByVersion > 0 {
		words = append(words, count(m.ByVersion, "finding", "findings")+" by version")
	}
	say := strings.Join(words, ", ")
	if say == "" {
		if say = "nothing open"; m.Uncovered {
			say = "nothing open in what could be compared"
		}
	}
	switch {
	case m.Checked:
		return say
	case m.LastGoodScanAt.IsZero():
		return "not checked, never scanned"
	}
	return "not checked, from " + longDay(m.LastGoodScanAt) + ": " + say
}

// foundIn names the packages with an open finding. The verdict that stands
// beside it is that of the first ones.
func foundIn(m core.MachineMark) string {
	names := map[model.Verdict][]string{}
	var order []model.Verdict
	for _, p := range m.Packages {
		if names[p.Verdict] == nil {
			order = append(order, p.Verdict)
		}
		names[p.Verdict] = append(names[p.Verdict], core.Visible(p.Package, 60))
	}
	var say []string
	versions := m.Kind() == core.MachineByVersion
	if versions {
		say = append(say, sentence(count(m.ByVersion, "finding", "findings"))+" by version.")
	}
	for i, v := range order {
		if i == 0 && !versions {
			say = append(say, "Found in "+enumerate(names[v])+".")
		} else { // the verdict beside it is not theirs
			say = append(say, core.VerdictLabel(v)+": "+enumerate(names[v])+".")
		}
	}
	if m.ByVersion > 0 && !versions {
		say = append(say, sentence(count(m.ByVersion, "finding", "findings"))+" by version.")
	}
	if len(say) > 0 {
		return strings.Join(say, " ")
	}
	if m.Uncovered {
		return "Nothing is open in what could be compared. The version data does not cover all of it."
	}
	return "Every check ran, and nothing is open."
}

func named(who core.Principal, now time.Time, o core.Overview, marks []core.MachineMark) []namedMachine {
	issues := map[string]core.MachineIssue{}
	for _, x := range o.Issues {
		issues[x.Machine.ID] = x
	}
	var out []namedMachine
	for _, m := range marks {
		x := namedMachine{Host: newHost(m.Machine.Name, "/machines/"+m.Machine.ID), Unchecked: !m.Checked, Uncovered: m.Uncovered}
		findings := "/findings?machine=" + m.Machine.ID
		if issue, ok := issues[m.Machine.ID]; ok {
			x.System, x.Found = core.Visible(issue.OS, 60), whatHappened(now, issue)
			if len(m.Packages)+m.ByVersion > 0 {
				x.Found += " " + sentence(strings.TrimPrefix(saysOf(m), "not checked, ")) + "."
			}
			x.Next = nextFor(who, issue)
			if n := map[core.SetupStep]int{core.StepCredential: 2, core.StepHostKey: 3, core.StepCheck: 4, core.StepScan: 5}[issue.Step]; n > 0 {
				x.Step = fmt.Sprintf("Step %d of 5", n)
			}
			out = append(out, x)
			continue
		}
		x.Found, x.Next = foundIn(m), Segment{Text: "See the findings", Href: findings}
		switch m.Kind() {
		case core.MachineExposed:
			x.Shown = string(model.VerdictExposed)
		case core.MachineByVersion:
			x.Shown = string(core.ExposedByVersion)
		case core.MachineOther:
			x.Shown = string(m.Packages[0].Verdict)
		default:
			x.Shown, x.Next = "", Segment{Text: "Open the machine", Href: "/machines/" + m.Machine.ID}
		}
		out = append(out, x)
	}
	// Findings first, then what waits for a person.
	slices.SortStableFunc(out, func(a, b namedMachine) int { return strings.Compare(a.Step, b.Step) })
	return out
}

// newFleet draws one row per owner or tag and one mark per machine.
func newFleet(marks []core.MachineMark, by string) *fleet {
	if by != "tag" {
		by = "owner"
	}
	f := &fleet{Head: sentence(by), Tens: len(marks) > tensOfMachines, By: Segments{Text: "Group by", Label: "Group the machines by", Items: []Segment{{Text: "Owner", Href: "/?by=owner#machines", Current: by == "owner"}, {Text: "Tag", Href: "/?by=tag#machines", Current: by == "tag"}}}}
	groups := map[string][]core.MachineMark{}
	for _, m := range marks {
		keys := []string{m.Owner}
		if by == "tag" {
			if keys = m.Tags; len(keys) == 0 {
				keys = []string{""}
			}
		}
		for _, k := range keys {
			groups[k] = append(groups[k], m)
		}
	}
	names := sortedKeys(groups)
	slices.SortStableFunc(names, func(a, b string) int {
		if (a == "") != (b == "") {
			return strings.Compare(b, a) // without one comes last
		}
		return len(groups[b]) - len(groups[a])
	})
	order := core.MarkKinds()
	class := map[core.MarkKind]string{core.MachineExposed: "x", core.MachineByVersion: "v", core.MachineOther: "u", core.MachineUncovered: "u", core.MachineNothing: "o", core.MachineNotChecked: "n"}
	for _, name := range names {
		list := groups[name]
		slices.SortStableFunc(list, func(a, b core.MachineMark) int {
			return cmp.Or(slices.Index(order, a.Kind())-slices.Index(order, b.Kind()), cmp.Compare(a.Machine.Name, b.Machine.Name))
		})
		row := fleetRow{Name: core.Visible(name, 60), Href: address("/machines", url.Values{by: {name}}), Machines: len(list)}
		if name == "" {
			row.Name, row.Href = "No "+by, "/machines"
		}
		n := map[core.MarkKind]int{}
		for _, m := range list {
			k := m.Kind()
			n[k]++
			if f.Tens {
				if n[k]%10 == 1 {
					row.Ticks = append(row.Ticks, Tick{Class: class[k]})
				}
				continue
			}
			row.Ticks = append(row.Ticks, Tick{Class: class[k], Title: core.Visible(m.Machine.Name, 100) + "|" + sentence(saysOf(m))})
		}
		row.Exposed, row.ByVersion, row.Rest, row.No = n[core.MachineExposed], n[core.MachineByVersion], n[core.MachineOther]+n[core.MachineUncovered]+n[core.MachineNothing], n[core.MachineNotChecked]
		f.Rows = append(f.Rows, row)
	}
	n, before := map[core.MarkKind]int{}, 0
	for _, m := range marks {
		if n[m.Kind()]++; m.Kind() == core.MachineNotChecked && m.HasExposed() {
			before++
		}
	}
	notChecked := "Not checked"
	if before > 0 {
		notChecked += ", " + num(before) + " exposed before"
	}
	for _, k := range []struct {
		kind       core.MarkKind
		text, href string
	}{
		{core.MachineExposed, "Exposed", "/findings?group=machine&verdict=exposed"}, {core.MachineByVersion, "By version", "/findings?group=machine&verdict=exposed_by_version"},
		{core.MachineOther, "Other open findings", "/findings?group=machine"}, {core.MachineUncovered, "Not covered by the version data in full", "/machines?findings=none"},
		{core.MachineNothing, "Nothing open", ""}, {core.MachineNotChecked, notChecked, "/access"},
	} {
		if n[k.kind] > 0 {
			f.Key = append(f.Key, TickKey{Class: class[k.kind], Text: k.text, Href: k.href, N: n[k.kind], Counted: true})
		}
	}
	return f
}

// ---------- the trend ----------

// trendChart is two plots with one time axis: exposed findings as a line, and
// the machines that were not checked as columns below it.
type trendChart struct {
	ByVersion  bool // findings by version are left out
	Line, Low  *Chart
	Numbers    Numbers
	Ledger     []ledgerLine
	LedgerDays int
}

type ledgerLine struct {
	Text, Sub, N string
	Sum          bool
}

// scaleFor is a round number above the highest value of a plot.
func scaleFor(highest int) int {
	for step := 1; ; step *= 10 {
		for _, n := range []int{4, 10, 20, 40, 60, 80} {
			if n*step > highest {
				return n * step
			}
		}
	}
}

func (s *Server) trend(ctx context.Context, r *Request, page *overviewPage) error {
	d := s.opts.Services.Dashboard
	today := core.DayOf(r.Now)
	from := core.DayOf(today.Time().AddDate(0, 0, 1-trendDays))
	points, err := d.Trend(ctx, r.Principal, core.SpanFilter{Verdicts: []model.Verdict{model.VerdictExposed}}, from, today)
	if err != nil {
		return err
	}
	for len(points) > 0 && points[0].Machines == 0 { // before the first machine
		points = points[1:]
	}
	if page.First || len(points) < 2 {
		return nil
	}
	c := &trendChart{ByVersion: page.HasVersions, LedgerDays: min(ledgerDays, len(points)-1)}
	highest, missed := 0, 0
	for _, p := range points {
		highest, missed = max(highest, p.Total()), max(missed, p.Machines-p.Checked)
	}
	// The words of an event stand above the line, so it does not go to the top.
	top, low := scaleFor(highest+highest*3/20), scaleFor(missed)
	n := len(points)
	exposed, unchecked, tips, lowTips := make([]int, n), make([]int, n), make([]string, n), make([]string, n)
	c.Numbers.Head = []string{"Day", "Exposed", "Checked", "Machines"}
	at := -1
	for i, p := range points {
		exposed[i], unchecked[i] = p.Total(), p.Machines-p.Checked
		day := p.Day.Time().Format("2 Jan")
		tips[i], lowTips[i] = day+"|"+num(p.Total())+" exposed", day+"|"+num(unchecked[i])+" of "+num(p.Machines)+" not checked"
		c.Numbers.Rows = append(c.Numbers.Rows, []string{p.Day.Time().Format("2 Jan 2006"), num(p.Total()), num(p.Checked), num(p.Machines)})
		if k := p.Opened[core.CauseContent]; k > 0 && i > 0 && (at < 0 || k > points[at].Opened[core.CauseContent]) {
			at = i
		}
	}
	first, last := points[0], points[n-1]
	var event *chartEvent
	if at >= 0 {
		k, version := points[at].Opened[core.CauseContent], points[at].ContentVersion
		event = &chartEvent{At: at, Text: "A new detection found " + num(k)}
		if version > 0 {
			event.Text = "Content " + num(version) + ": a new detection found " + num(k)
		}
	}
	axis := []string{first.Day.Time().Format("2 Jan"), last.Day.Time().Format("2 Jan")}
	if n >= 5 {
		axis = nil
		for _, q := range []float64{0, .25, .5, .75, 1} {
			axis = append(axis, points[int(math.Round(q*float64(n-1)))].Day.Time().Format("2 Jan"))
		}
	}
	begin, end := first.Day.Time().Format("2 January"), last.Day.Time().Format("2 January")
	c.Line = newLine("h-m", fmt.Sprintf("Exposed findings per day, %s to %s: from %s to %s, highest %s", begin, end, num(first.Total()), num(last.Total()), num(highest)), exposed, top, axis, tips, event)
	c.Low = newColumns("h-s", fmt.Sprintf("Machines not checked per day: %s of %s on %s, %s of %s on %s", num(first.Machines-first.Checked), num(first.Machines), begin, num(last.Machines-last.Checked), num(last.Machines), end),
		"u", unchecked, low, axis, lowTips, num(last.Machines-last.Checked)+" of "+num(last.Machines))
	m, err := d.Movement(ctx, r.Principal, points[n-1-c.LedgerDays].Day, today)
	if err != nil {
		return err
	}
	c.Ledger = ledger(r.Now, m)
	page.Trend = c
	return nil
}

// ledger says why the number moved, from the first day to the last.
func ledger(now time.Time, m core.Movement) []ledgerLine {
	out := []ledgerLine{{Text: m.From.Time().Format("2 January"), N: num(m.Start), Sum: true}}
	for _, l := range m.Lines {
		var about []string
		if len(l.Packages) > 0 {
			var names []string
			for _, p := range l.Packages {
				names = append(names, core.Visible(p, 40))
			}
			if k := len(names); k > 3 {
				names = append(names[:3], num(k-3)+" more")
			}
			about = append(about, enumerate(names))
		}
		switch {
		case len(l.Machines) > 0 && l.MachineCount <= 2:
			var names []string
			for _, x := range l.Machines {
				names = append(names, core.Visible(x.Name, 60))
			}
			about = append([]string{enumerate(names)}, about...)
		case l.MachineCount > 0:
			about = append(about, count(l.MachineCount, "machine", "machines"))
		}
		if !l.Until.IsZero() {
			about = append(about, "until "+sinceDay(l.Until, l.Until))
		}
		if l.ContentVersion > 0 {
			about = append(about, "content "+num(l.ContentVersion))
		}
		out = append(out, ledgerLine{Text: core.MovementLabel(l.Kind), Sub: strings.Join(about, ", "), N: signed(l.N)})
	}
	return append(out, ledgerLine{Text: m.To.Time().Format("2 January"), N: num(m.End), Sum: true})
}

// enumerate writes "a, b and c".
func enumerate(names []string) string {
	switch n := len(names); n {
	case 0:
		return ""
	case 1:
		return names[0]
	default:
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
}
