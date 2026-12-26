package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// What is open on a machine, by the update that ends it, and what happened on
// it.

// machineGroups is how many updates the list of a machine shows. The rest is a
// click away: a machine can have hundreds of findings. A test makes it smaller.
var machineGroups = 10

const (
	machineOpen    = 3 // of them are open
	machineCommand = 3 // updates with a command of their own
	machineClosed  = 4
	machineEvents  = 50
)

// machineFindings is the data of pages/machine-findings.html. The list is that
// of the page of the findings, so its rows and boxes are the same.
type machineFindings struct {
	findingsPage
	Title    string
	Subs     []listSub
	More     int // updates that are not shown
	MoreHref string
	Commands []machineCommandRow
	Rest     string // the updates without a command here
	Ask      string // the address of "why does it not have ...?", "" while there is none
	Nobody   []Pair
	Closed   []Line
}

type machineCommandRow struct {
	Name    string
	Command Command
	Note    string // what a person has to know about it
}

func (s *Server) machineFindingsShow(w http.ResponseWriter, r *Request) error {
	page, err := s.machineHead(r, partFindings)
	if err != nil {
		return err
	}
	if page.Findings, err = s.machineFindings(r, page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-findings", core.Visible(page.Name, 100)+", findings", page)
}

func (s *Server) machineFindings(r *Request, page *machinePage) (*machineFindings, error) {
	ctx, p, services, m := r.Context(), r.Principal, s.opts.Services, page.Machine
	states := url.Values{"machine": {m.ID}, "state": {string(core.FindingOpen), string(core.FindingAccepted)}}
	q, err := readFindingQuery(with(states, "group", byMachine, "then", string(core.ByFix)))
	if err != nil {
		return nil, err
	}
	out := &machineFindings{findingsPage: findingsPage{Operator: page.Operator, Usual: true, Query: q.url.Encode()}, MoreHref: address("/findings", with(states, "group", string(core.ByFix), "then", byNothing))}
	updates, err := s.updatesOf(ctx, r, page, rowsOfGroup)
	if err != nil {
		return nil, err
	}
	n := page.Numbers.Findings + page.Numbers.Accepted
	v := &findingView{s: s, r: r, q: q, page: &out.findingsPage, now: r.Now, total: core.FindingTotal{N: n}}
	if page.Operator {
		out.Head = append(out.Head, Column{Pick: true})
	}
	out.Head = append(out.Head, Column{Text: "Flaw"})
	for _, name := range usualColumns {
		c := findingColumns[name]
		cell := findingCell{Name: name, Label: c.Text, Low: name == "installed"}
		if cell.Low {
			c.Cell = "lo"
		}
		out.Head = append(out.Head, c)
		v.cells = append(v.cells, cell)
	}
	v.tools(usualColumns)
	if out.Bulk != nil {
		out.Bulk.AllText = "Select all " + num(n) + " of this machine"
	}
	shown := updates[:min(len(updates), machineGroups)]
	var rows []core.Finding
	for _, g := range shown {
		rows = append(rows, g.First...)
	}
	if v.tasks, v.who, err = s.people(ctx, p, rows); err != nil {
		return nil, err
	}
	for i, g := range shown {
		out.Subs = append(out.Subs, v.sub(g, i < machineOpen))
	}
	out.More = len(updates) - len(shown)
	packages := map[string]bool{}
	for _, g := range updates {
		if g.Fix != nil && g.Fix.Package != "" {
			packages[g.Fix.Package] = true
		}
	}
	out.Title = count(page.Numbers.Findings, "open finding", "open findings")
	if k := page.Numbers.Accepted; k > 0 {
		out.Title += plural(k, " and 1 under an exception", " and %s under exceptions")
	}
	if len(packages) > 0 {
		out.Title += " in " + count(len(packages), "package", "packages")
	}
	if n == 0 {
		out.Empty = s.nothingOpen(ctx, r, page)
	}
	if err := s.machineCommands(ctx, r, updates, out); err != nil {
		return nil, err
	}
	if s.mayOpen(p, whyPattern) {
		out.Ask = machineHref(m.ID) + "/why"
	}
	if out.Nobody, err = s.nobodyKnows(ctx, r, m); err != nil {
		return nil, err
	}
	closed, err := services.Findings.List(ctx, p, core.FindingFilter{States: []core.FindingState{core.FindingResolved}, Machines: []string{m.ID}}, core.SortFindingClosed, core.Descending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	out.Closed = closedHere(r.Now, closed.Items)
	return out, nil
}

// nothingOpen says why the list is empty, and what that means.
func (s *Server) nothingOpen(ctx context.Context, r *Request, page *machinePage) *Empty {
	m := page.Machine
	if m.LastGoodScanAt.IsZero() {
		out := &Empty{Head: "There is nothing to show yet", Text: "Provaset has never looked inside this machine. An empty list says nothing about it."}
		if page.Working != nil && page.Working.Running && page.Working.Href != "" {
			out.Actions = []Button{{Href: page.Working.Href, Text: page.Working.Link}}
		} else if page.Trouble != core.TroubleNeverScanned && page.Operator {
			out.Actions = []Button{{Href: machineHref(m.ID) + "/access", Text: "See what is missing"}}
		}
		return out
	}
	out := &Empty{Head: "Nothing is open on this machine", Text: "Everything that could be read was compared. A flaw that has no detection is not found.", Actions: []Button{{Href: "/findings/closed?machine=" + m.ID, Text: "Show closed findings"}, {Href: "/detections", Text: "What the content covers"}}}
	last, err := s.opts.Services.Scans.OfMachine(ctx, r.Principal, m.ID, core.Page{Limit: 1})
	if err == nil && len(last.Items) > 0 && last.Items[0].Target.State == core.TargetCompleted {
		t := last.Items[0]
		looked := "The last scan checked " + count(t.Target.Evaluated, "detection", "detections") + " here, "
		if t.Target.Evaluated == 0 {
			looked = "No detection got an answer from the last scan, "
		}
		out.Text = looked + moment(r.Now, t.Target.FinishedAt) + " UTC, with detection content " + num(t.Scan.ContentVersion) + ". A flaw that has no detection is not found."
	}
	if page.Trouble != core.TroubleNone || m.VersionState.Open() || m.EndOfSupport != "" || m.Containers.Open() {
		out.Head = "Nothing is open where we looked"
		if m.VersionState == core.VersionUndecided || m.VersionState == core.VersionUnread {
			out.Head = "An empty list says nothing here"
		}
	}
	return out
}

// machineCommands are the commands of the most urgent updates.
func (s *Server) machineCommands(ctx context.Context, r *Request, updates []core.Group, out *machineFindings) error {
	all := 0
	for _, g := range updates {
		if !closes(g) || g.Findings == 0 {
			continue
		}
		if all++; len(out.Commands) == machineCommand {
			continue
		}
		names, err := s.installedFor(ctx, r, g)
		if err != nil {
			return err
		}
		if c, note := core.UpdateOf(g.Fix.Fix, names); c != "" {
			out.Commands = append(out.Commands, machineCommandRow{core.Visible(g.Fix.Package, 80), newCommand(c), note})
		}
	}
	switch rest := all - len(out.Commands); {
	case all == 0:
		out.Rest = "No update closes them today."
	case rest > 0 && len(out.Commands) == 0:
		out.Rest = "The names of the installed packages are not known, so no command can be shown."
	case rest > 0:
		out.Rest = plural(rest, "The page of 1 more update has its own.", "The pages of %s more updates have theirs.")
	}
	return nil
}

// nobodyKnows is what the list says nothing about.
func (s *Server) nobodyKnows(ctx context.Context, r *Request, m core.Machine) ([]Pair, error) {
	var out []Pair
	if x := m.Versions; x != nil {
		if x.WithoutRow > 0 {
			out = append(out, Pair{Name: "No statement of the vendor", Text: count(x.WithoutRow, "flaw", "flaws"), Sub: "The feed of another release names them"})
		}
		if x.NotCheckedN > 0 {
			var names []string
			for _, p := range x.NotChecked {
				names = append(names, core.Visible(p.Package, 60))
			}
			out = append(out, Pair{Name: "Not compared", Text: count(x.NotCheckedN, "package", "packages"), Sub: firstOf(names, x.NotCheckedN, 4), Late: true})
		}
	}
	if m.Kind == core.AccessWeb {
		return append(out, Pair{Name: "Not read", Text: "Which package is installed. Only the header of the web server was read", Late: true}), nil
	}
	if m.LastGoodScanAt.IsZero() {
		return append(out, Pair{Name: "Not read", Text: "Everything", Late: true}), nil
	}
	if c := m.Containers; c.Open() {
		out = append(out, Pair{Name: "Containers", Text: sentence(c.Short()), Sub: "No scan of this machine looks into them", Late: true})
		out = append(out, Pair{Name: "Never compared", Text: "Programs built by hand"})
	} else {
		out = append(out, Pair{Name: "Never compared", Text: "Programs built by hand, containers"})
	}
	var unread []string
	for _, fact := range m.Access.Unknown {
		if file, ok := settingsFile(fact); ok {
			fact = core.Visible(file, 100)
		} else {
			fact = sourceName(fact)
		}
		if !slices.Contains(unread, fact) {
			unread = append(unread, fact)
		}
	}
	if len(unread) == 0 {
		return append(out, Pair{Name: "Not read", Text: "Nothing that was asked for"}), nil
	}
	return append(out, Pair{Name: "Not read", Text: someNames(unread, 3), Late: true}), nil
}

// firstOf writes the first names of a list of n, of which not all are known.
func firstOf(names []string, n, most int) string {
	names = names[:min(len(names), most)]
	if more := n - len(names); more > 0 && len(names) > 0 {
		return strings.Join(names, ", ") + " and " + num(more) + " more"
	}
	return joinWords(names)
}

// closedHere puts closed findings of one package and one day together.
func closedHere(now time.Time, list []core.Finding) []Line {
	type part struct {
		pkg, day, why string
		n             int
		first         core.Finding
	}
	var parts []*part
	for _, f := range list {
		why := "Fixed version " + core.Visible(f.ClosedVersion, 60) + " read"
		if f.ClosedVersion == "" || f.Resolution != core.ResolvedFixedVersion {
			why = sentence(core.ResolutionLabel(f.Resolution))
		}
		at := day(now, f.ClosedAt)
		i := slices.IndexFunc(parts, func(p *part) bool { return p.pkg == f.Fix.Package && p.day == at && p.why == why })
		if i < 0 {
			i = len(parts)
			parts = append(parts, &part{pkg: f.Fix.Package, day: at, why: why, first: f})
		}
		parts[i].n++
	}
	var out []Line
	for _, p := range parts[:min(len(parts), machineClosed)] {
		x := Line{Icon: "v-resolved", Tone: "d", Text: count(p.n, "finding", "findings"), Sub: p.why, End: p.day}
		if p.pkg != "" {
			x.Text += " in " + core.Visible(p.pkg, 80)
		}
		if p.n == 1 {
			x.Text, x.Href = core.Visible(p.first.DetectionID, 60), "/findings/"+p.first.ID
			if p.pkg != "" {
				x.Text += " in " + core.Visible(p.pkg, 80)
			}
		}
		out = append(out, x)
	}
	return out
}

// ---------- activity ----------

// machineActivity is the data of pages/machine-activity.html.
type machineActivity struct {
	Kinds []Segment
	Lines []activityLine
	Empty string
	Pager Pager
	All   string // the same in the time line of all machines
	Talk  *Talk
	Told  []Person // who watches the machine
	About []Pair
}

func (s *Server) machineActivityShow(w http.ResponseWriter, r *Request) error {
	page, err := s.machineHead(r, partActivity)
	if err != nil {
		return err
	}
	if page.Activity, err = s.machineActivity(r, page); err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "machine-activity", core.Visible(page.Name, 100)+", activity", page)
}

func (s *Server) machineActivity(r *Request, page *machinePage) (*machineActivity, error) {
	ctx, p, m := r.Context(), r.Principal, page.Machine
	f := core.ActivityFilter{MachineID: m.ID, Days: core.MaxActivityDays}
	kind := core.ActivityKind(r.URL.Query().Get("kind"))
	out := &machineActivity{}
	for _, k := range []struct {
		kind core.ActivityKind
		text string
	}{{"", "Everything"}, {core.ActivityFinding, "Findings"}, {core.ActivityAccess, "Access"}, {core.ActivityScan, "Scans"}, {core.ActivityPerson, "People"}} {
		out.Kinds = append(out.Kinds, Segment{Text: k.text, Href: address(machineHref(m.ID)+"/activity", with(queryOf(page.Query), "kind", string(k.kind))), Current: k.kind == kind})
	}
	if kind != "" {
		if !slices.Contains(core.ActivityKinds(), kind) {
			return nil, core.Invalidf("kind", "There is no such kind of event.")
		}
		f.Kinds = []core.ActivityKind{kind}
	}
	list, err := s.opts.Services.Activity.List(ctx, p, f, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: machineEvents})
	if err != nil {
		return nil, err
	}
	scans, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.MachineScan], error) {
		return s.opts.Services.Scans.OfMachine(ctx, p, m.ID, page)
	}, core.MaxPageSize)
	if err != nil {
		return nil, err
	}
	out.Lines = s.eventsHere(r, m, list.Items, scans)
	out.Pager = newPager(r, len(list.Items), list.Next, count(list.Total, "event", "events"))
	if len(out.Lines) == 0 {
		out.Empty = "Nothing happened here in the last " + num(core.MaxActivityDays) + " days."
		if kind != "" {
			out.Empty = "Nothing of this kind happened here in the last " + num(core.MaxActivityDays) + " days."
		}
	}
	if s.mayOpen(p, "/activity") {
		out.All = "/activity?" + core.EncodeActivityFilter(f).Encode()
	}
	if out.Talk, err = s.newTalk(ctx, r, core.On{Kind: core.OnMachine, ID: m.ID}, page.Here+"#talk", p.Roles.Has(core.RoleContributor), nil); err != nil {
		return nil, err
	}
	told, err := s.opts.Services.Inbox.WatchedBy(ctx, p, core.On{Kind: core.OnMachine, ID: m.ID})
	if err != nil {
		return nil, err
	}
	for _, u := range told {
		out.Told = append(out.Told, newPerson(cmp.Or(u.DisplayName, u.Name), false))
	}
	plan, err := s.scheduleOf(ctx, r, page)
	if err != nil {
		return nil, err
	}
	out.About = []Pair{{Name: "Added", Text: longDay(m.CreatedAt), Sub: "By " + core.Visible(m.CreatedBy.Public(), 60)}, plan}
	return out, nil
}
