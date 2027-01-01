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
	namedMachines  = 8
	estateMachines = 60
	// tensOfMachines is from where one mark stands for ten machines.
	tensOfMachines = 2000
	trendDays      = 30
	ledgerDays     = 7
)

// overviewPage is the data of pages/overview.html.
type overviewPage struct {
	// Gap says which machines the version data does not cover in full, "" when
	// it covers all of them. Undecided is the same for web addresses that show
	// no version.
	Gap, Undecided string
	Restart        int // machines on which something runs since before its update
	core.Overview
	State core.DataState
	// None is a console without a machine, First one whose first scan was the
	// only one so far.
	None, First bool
	// All are the machines that the numbers are about, Paused those of them that
	// nobody scans.
	All, Paused int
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
	Estate      []estateGroup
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
	// one with nothing open of which not everything could be compared: Gap says
	// how much.
	Unchecked, Uncovered bool
	Gap                  string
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
type estateGroup struct {
	N        int
	Text     string
	Href     string
	Machines []estateMachine
	Thin     bool // nothing open: one line each
}

type estateMachine struct {
	Name, Href, Say string
	Unchecked       bool
	Blocks          []string // classes: x, u, "", xo, o
}

type fleet struct {
	By   Segments
	Head string
	Tens bool
	Rows []fleetRow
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
	page := overviewPage{Overview: o, State: state, None: len(marks) == 0 && o.Machines.Disabled == 0, Operator: p.Roles.Has(core.RoleOperator)}
	page.First = state.First || state.LastScanAt.IsZero()
	if slices.ContainsFunc(o.IssueGroups, func(g core.IssueGroup) bool { return g.Trouble == core.TroubleOutdated }) {
		page.First = false // the one scan is no news any more
	}
	page.Checked = state.Machines - state.NotChecked
	// The findings of a paused machine are in the numbers, so the machine is too.
	page.Paused = o.Machines.Disabled
	page.All = state.Machines + page.Paused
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
	page.Gap = core.VersionDataText(o.Machines)
	page.Undecided = core.UndecidedText(o.Machines.UndecidedWeb)
	by := r.URL.Query().Get("by")
	switch {
	case len(marks) <= namedMachines:
		page.Named = named(r.Principal, now, o, marks)
	case len(marks) > estateMachines || page.HasVersions:
		page.Fleet = newFleet(marks, by)
	default:
		page.Estate = estate(marks)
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
	case core.TroubleNeverScanned, core.TroubleOutdated, core.TroubleRepaired:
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
	case core.TroubleOutdated:
		if core.InFuture(x.LastGoodScanAt, now) {
			return "The time of the last scan is still to come. The clock of this server was wrong, and nobody knows how old the scan is."
		}
		return "The last scan was good and is more than " + itoa(core.FreshDays) + " days ago. No scan has looked at it since."
	case core.TroubleRepaired:
		return "The last scan failed. The login works again since then, and no scan has looked at it yet."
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
	version := Pair{Name: "Version in use", Text: num(c.Info.ContentVersion)}
	old, missing := 0, 0
	for _, f := range c.Feeds {
		old, missing = old+f.Old, missing+f.Missing
	}
	if old+missing > 0 {
		version.Late, version.SubHref = true, "/settings/content#files"
		version.Sub = plural(old+missing, "1 file of version data is not in use as it was signed", "%s files of version data are not in use as they were signed")
	}
	return []Pair{version, {Name: "Signed", Text: sinceDay(now, c.Info.GeneratedAt) + ", " + c.Info.GeneratedAt.UTC().Format("15:04") + " UTC"}, valid, {Name: "Detections", Text: loaded}, reviewed}
}

// automaticFact is the line about the part of the content that may only add. ok is false
// when the console trusts no key for it.
func automaticFact(now time.Time, a *model.AddedInfo) (p Pair, ok bool) {
	if a == nil {
		return p, false
	}
	p = Pair{Name: "Automatic detections", Text: num(a.DetectionsLoaded) + ", made " + sinceDay(now, a.GeneratedAt), Href: "/detections"}
	if a.Status == model.BundleMissing {
		p = Pair{Name: "Automatic detections", Text: "None"}
	}
	if a.Stale || !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt) {
		p.Late, p.Sub = true, "Good until "+longDay(a.ExpiresAt)+", and nothing newer came. "
	}
	if a.Status != model.BundleCurrent {
		p.Late, p.Sub = true, p.Sub+core.Visible(sentence(a.Reason), 300)
	}
	p.Sub = strings.TrimSpace(p.Sub)
	return p, true
}

// ---------- all machines ----------

// saysOf writes what is open on a machine: "glibc exposed, openssh exposed".
func saysOf(m core.MachineMark) string {
	var words []string
	for _, p := range m.Packages {
		words = append(words, packageName(p)+" "+strings.ToLower(core.VerdictLabel(p.Verdict)))
	}
	if m.ByVersion > 0 {
		words = append(words, count(m.ByVersion, "finding", "findings")+" by version")
	}
	say := strings.Join(words, ", ")
	if say == "" {
		if say = "nothing open"; m.Uncovered {
			say = nothingFor(m.Versions)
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

// packageName is the package of a mark. A finding on a machine whose packages could
// not be read names none.
func packageName(p core.PackageMark) string {
	return cmp.Or(core.Visible(p.Package, 60), "something that could not be read")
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
		names[p.Verdict] = append(names[p.Verdict], packageName(p))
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
	switch {
	case m.Versions == core.VersionUndecided:
		return core.VersionCheck{State: m.Versions}.Text()
	case m.Versions == core.VersionUnread:
		return "The packages or the release could not be read, so nothing was compared."
	case m.Uncovered:
		return "Nothing is open in what could be compared. Not all of it could be checked."
	}
	return "Every check ran, and nothing is open."
}

// nothingFor says in a few words that nothing is open on a machine that was not
// compared in full.
func nothingFor(s core.VersionState) string {
	switch s {
	case core.VersionUndecided:
		return "nothing decided, the server shows no version"
	case core.VersionUnread:
		return "nothing compared, the packages could not be read"
	}
	return "nothing open in what could be compared"
}

// gapWord is the same in a mark.
func gapWord(s core.VersionState) string {
	switch s {
	case core.VersionUndecided:
		return "Not decided"
	case core.VersionUnread:
		return "Not compared"
	}
	return "Checked in part"
}

func named(who core.Principal, now time.Time, o core.Overview, marks []core.MachineMark) []namedMachine {
	issues := map[string]core.MachineIssue{}
	for _, x := range o.Issues {
		issues[x.Machine.ID] = x
	}
	var out []namedMachine
	for _, m := range marks {
		x := namedMachine{Host: newHost(m.Machine.Name, "/machines/"+m.Machine.ID), Unchecked: !m.Checked, Uncovered: m.Uncovered, Gap: gapWord(m.Versions)}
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

// blockOf is the class of a package in the picture.
func blockOf(v model.Verdict, old bool) string {
	switch {
	case old && v == model.VerdictExposed:
		return "xo"
	case old:
		return "o"
	case v == model.VerdictExposed:
		return "x"
	case v == model.VerdictAffectedNotExposed:
		return ""
	}
	return "u"
}

// estate draws one column per machine and one block per package.
func estate(marks []core.MachineMark) []estateGroup {
	groups := map[core.MarkKind][]core.MachineMark{}
	for _, m := range marks {
		groups[m.Kind()] = append(groups[m.Kind()], m)
	}
	before := 0
	for _, m := range groups[core.MachineNotChecked] {
		if m.HasExposed() {
			before++
		}
	}
	notChecked := "not checked"
	if before > 0 {
		notChecked += ", " + plural(before, "1 was exposed before", "%s were exposed before")
	}
	var out []estateGroup
	for _, g := range []struct {
		kind       core.MarkKind
		text, href string
	}{
		{core.MachineExposed, "with an exposed finding", "/findings?group=machine&verdict=exposed"}, {core.MachineOther, "with other open findings", "/findings?group=machine"},
		{core.MachineUncovered, "nothing open, and not checked in full", "/machines?findings=none"}, {core.MachineNothing, "checked, nothing open", "/machines"}, {core.MachineNotChecked, notChecked, "/access"},
	} {
		list := groups[g.kind]
		if len(list) == 0 {
			continue
		}
		exposed := func(m core.MachineMark) int {
			n := 0
			for _, p := range m.Packages {
				if p.Verdict == model.VerdictExposed {
					n++
				}
			}
			return n
		}
		slices.SortStableFunc(list, func(a, b core.MachineMark) int {
			return cmp.Or(exposed(b)-exposed(a), len(b.Packages)-len(a.Packages), cmp.Compare(a.Machine.Name, b.Machine.Name))
		})
		x := estateGroup{N: len(list), Text: g.text, Href: g.href, Thin: g.kind == core.MachineNothing}
		for _, m := range list {
			e := estateMachine{Name: core.Visible(m.Machine.Name, 200), Href: "/machines/" + m.Machine.ID, Say: saysOf(m), Unchecked: !m.Checked}
			for _, p := range m.Packages {
				e.Blocks = append(e.Blocks, blockOf(p.Verdict, !m.Checked))
			}
			if g.kind == core.MachineUncovered {
				e.Blocks = []string{"u"} // an empty column would look like a clean machine
			}
			x.Machines = append(x.Machines, e)
		}
		out = append(out, x)
	}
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
	class := map[core.MarkKind]string{core.MachineExposed: "x", core.MachineByVersion: "xv", core.MachineOther: "u", core.MachineUncovered: "u", core.MachineNothing: "ok", core.MachineNotChecked: "n"}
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
			row.Ticks = append(row.Ticks, Tick{Class: class[k], Title: core.Visible(m.Machine.Name, 100) + ": " + saysOf(m)})
		}
		row.Exposed, row.ByVersion, row.Rest, row.No = n[core.MachineExposed], n[core.MachineByVersion], n[core.MachineOther]+n[core.MachineUncovered]+n[core.MachineNothing], n[core.MachineNotChecked]
		f.Rows = append(f.Rows, row)
	}
	return f
}

// ---------- the trend ----------

// trendChart is two plots with one time axis: exposed findings as a line, and
// the machines that were not checked as columns below it.
type trendChart struct {
	ByVersion       bool // findings by version are left out
	Label, LowLabel string
	Max, Mid        string
	LowMax          string
	Points          string
	LastX, LastY    string
	LastN           string
	Event           *chartEvent
	Columns         []chartColumn
	LowText         string
	LowY            string
	Axis            []string
	Days            []chartDay
	Ledger          []ledgerLine
	LedgerDays      int
}

type chartEvent struct{ X, Text string }

type chartColumn struct{ X, W, Y, H string }

type chartDay struct {
	Day                        string
	Exposed, Checked, Machines int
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

// percent writes a place in a plot.
func percent(f float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.3f", math.Round(f*1000)/1000), "0"), ".") + "%"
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
	x := func(i int) float64 { return float64(i) / float64(n-1) * 100 }
	y := func(v, scale int) float64 { return 100 - float64(v)/float64(scale)*100 }
	c.Max, c.Mid, c.LowMax = num(top), num(top/2), num(low)
	width := 100 / float64(n-1)
	event := -1
	var line []string
	for i, p := range points {
		line = append(line, strings.TrimSuffix(percent(x(i)), "%")+","+strings.TrimSuffix(percent(y(p.Total(), top)), "%"))
		if k := p.Machines - p.Checked; k > 0 {
			c.Columns = append(c.Columns, chartColumn{X: percent(x(i) - width*.3), W: percent(width * .6), Y: percent(y(k, low)), H: percent(100 - y(k, low))})
		}
		c.Days = append(c.Days, chartDay{p.Day.Time().Format("2 Jan 2006"), p.Total(), p.Checked, p.Machines})
		if k := p.Opened[core.CauseContent]; k > 0 && i > 0 && (event < 0 || k > points[event].Opened[core.CauseContent]) {
			event = i
		}
	}
	c.Points = strings.Join(line, " ")
	first, last := points[0], points[n-1]
	c.LastX, c.LastY, c.LastN = "100%", percent(y(last.Total(), top)), num(last.Total())
	// The text is as wide as the last few columns and stands above all of them.
	near := 0
	for _, p := range points[max(0, n-1-n/10):] {
		near = max(near, p.Machines-p.Checked)
	}
	c.LowText, c.LowY = num(last.Machines-last.Checked)+" of "+num(last.Machines), percent(y(near, low))
	begin, end := first.Day.Time().Format("2 January"), last.Day.Time().Format("2 January")
	c.Label = fmt.Sprintf("Exposed findings per day, %s to %s: from %s to %s, highest %s", begin, end, num(first.Total()), num(last.Total()), num(highest))
	c.LowLabel = fmt.Sprintf("Machines not checked per day: %s of %s on %s, %s of %s on %s", num(first.Machines-first.Checked), num(first.Machines), begin, num(last.Machines-last.Checked), num(last.Machines), end)
	if event >= 0 {
		k, version := points[event].Opened[core.CauseContent], points[event].ContentVersion
		c.Event = &chartEvent{X: percent(x(event)), Text: "A new detection found " + num(k)}
		if version > 0 {
			c.Event.Text = "Content " + num(version) + ": a new detection found " + num(k)
		}
	}
	for _, q := range []float64{0, .25, .5, .75, 1} {
		c.Axis = append(c.Axis, points[int(math.Round(q*float64(n-1)))].Day.Time().Format("2 Jan"))
	}
	if n < 5 {
		c.Axis = []string{first.Day.Time().Format("2 Jan"), last.Day.Time().Format("2 Jan")}
	}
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
