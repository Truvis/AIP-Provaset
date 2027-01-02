package web

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The dashboard: how much there is to fix, what to fix first, where it stands compared with
// the weeks before, what the last scan brought, and the machines most at risk. All numbers
// are those of the list: they come from the same service at the same moment.

// homePage is the data of areas/dashboard/dashboard.html.
type homePage struct {
	core.Home
	Today string
	Start *Empty
	First *FirstScan

	Five     Scale
	Attacked string // the number, "" when it is not known
	Lead     homeLead
	Trend    *Plot
	TrendSay string
	Since    string
	Scan     *homeScan
	Sky      []homeSky
	SkyMore  int
	Risk     []homeRisk
	RiskAll  string
	// Calm is true when nothing can be fixed and packages wait. One is the machine when there
	// is only one.
	Calm  bool
	Waits string
	One   *homeOne
}

// homeLead is the block that leads: what to fix first.
type homeLead struct {
	Head, Text, All, AllHref string
	Rows                     []homeRow
}

type homeRow struct {
	vulnRow
	What string // "Update to 6.12.122 on log-01"
	When string
}

type homeScan struct {
	Href, When, Read string
	// Counted is set when somebody has looked: without it the numbers are none.
	Counted    bool
	New, Fixed int
	Missing    []homeMissing
	// MissingMore were not scanned, and NotComparedMore could not be compared, beside Missing.
	MissingMore, NotComparedMore int
	Paused                       int // machines that nobody scans: their numbers are of their last scan
}

type homeMissing struct {
	Word, Name, Href, Why string
	// Fix is what somebody can do about it, and Do how it is called. "" for who may not.
	Fix, Do string
}

// homeSky is one machine in the picture of the last scan.
type homeSky struct {
	Name, Href, Words string
	Places            []Place
	Missing           bool
}

type homeRisk struct {
	Name, Href, Icon, System, Owner string
	Scale                           Scale
	Attacked                        int
	Missing                         string
}

// homeOne are the facts about the only machine.
type homeOne struct {
	Name, Href string
	Facts      []Pair
	Runs       []homeRuns
	RunsAll    int
}

// homeRuns is a program that runs, with everything that listens for it.
type homeRuns struct {
	Name, Package, Ports, Reach, ReachIcon string
	Hidden                                 bool // the account may not see whether it has a port
}

// homeRunsOf are the programs that run, those with a port first. A program that runs under two
// accounts has one row: who starts it stands on the page of the services.
func homeRunsOf(m core.Machine, inv *model.Inventory) (out []homeRuns) {
	type key struct{ name, pack string }
	var order []key
	rows, ports := map[key]*homeRuns{}, map[key][]core.PortRow{}
	for _, p := range core.PortRows(m, inv) { // those that the most people reach come first
		if p.Program != nil {
			k := key{p.Program.Name, p.Program.Package}
			ports[k] = append(ports[k], p)
		}
	}
	for _, prog := range inv.Programs {
		k := key{prog.Name, prog.Package}
		if prog.Processes == 0 {
			continue
		}
		if x := rows[k]; x != nil {
			x.Hidden = x.Hidden || prog.PortsHidden
			continue
		}
		order = append(order, k)
		rows[k] = &homeRuns{Name: core.Visible(prog.Name, 60), Package: core.Visible(prog.Package, 60), Hidden: prog.PortsHidden}
	}
	for _, k := range order {
		x := rows[k]
		var list []string
		for _, p := range ports[k] {
			if n := itoa(p.Port); !contains(list, n) {
				list = append(list, n)
			}
		}
		if x.Ports = strings.Join(list, ", "); x.Ports != "" {
			x.Reach = ports[k][0].Words()
			x.ReachIcon, _ = reachLooks(ports[k][0].Reach)
		}
		out = append(out, *x)
	}
	slices.SortStableFunc(out, func(a, b homeRuns) int { return btoi(a.Ports == "") - btoi(b.Ports == "") })
	return out
}

func (s *Server) home(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := &homePage{Today: r.Now.Format("Monday, 2 January 2006")}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	if page.Home, err = services.Vulnerabilities.Home(ctx, p); err != nil {
		return err
	}
	n := page.Numbers
	if n.ToFix+n.Waiting+n.Accepted == 0 {
		if page.Start, page.First, err = s.firstDays(ctx, r, state, "machines"); err != nil {
			return err
		}
		if page.Start != nil && state.Machines+state.Paused == 0 {
			page.Start = &Empty{Icon: "machines", Head: "No machine yet"}
			if p.Roles.Has(core.RoleOperator) {
				mounts, err := services.Machines.Mounts(ctx, p)
				if err != nil {
					return err
				}
				page.Start = &Empty{Icon: "machines", Head: "Add your first machine", Text: sentence(kindsSaid(mounts)) + ". It takes about five minutes.",
					Actions: []Button{{Href: "/machines/new", Text: "Add a machine", Icon: "plus", Main: true}, {Href: "/settings/discovery", Text: "Look in the network", Icon: "net"}}}
			}
		}
		return s.Render(w, r, http.StatusOK, "dashboard", "Dashboard", page)
	}
	page.Calm = n.ToFix == 0
	if page.Five = newScale(n.Severities, "/vulnerabilities?sev="); page.Calm {
		page.Five = newScale(n.WaitingBy, "/vulnerabilities?sev=")
		page.Five.Outline = true
		page.Waits = num(n.Waiting) + " " + waitWords(n.Waiting, page.WaitsFor)
	}
	if knowsAttacks(page.AttacksMissing, n.Attacked) {
		page.Attacked = num(n.Attacked)
	}
	if len(page.Home.Trend) > 1 && !page.Calm {
		page.Trend = newPlot(r.Now, page.Home.Trend)
		page.TrendSay, page.Since = trendWords(r.Now, page.Home.Trend)
	}
	page.scan(s, r)
	page.Scan.Paused = state.Paused
	page.machines(s, r)
	page.lead(r.Now)
	if page.MachinesTotal == 1 && state.Paused == 0 {
		if page.One, err = s.homeOne(ctx, r, page.Machines[0]); err != nil {
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "dashboard", "Dashboard", page)
}

// knowsAttacks reports whether a number of things that attackers use says something: every list was
// read, or some of them were and name n. Then there can be more.
func knowsAttacks(missing string, n int) bool {
	return missing == "" || n > 0 && missing != model.AttackNoData && missing != model.AttackNoContent
}

// trendWords compares today with the first week of the picture.
func trendWords(now time.Time, weeks []core.VulnWeek) (say, since string) {
	a, b := weeks[0].Severities.Total(), weeks[len(weeks)-1].Severities.Total()
	switch {
	case b < a:
		say = num(a-b) + " fewer than"
	case b > a:
		say = num(b-a) + " more than"
	default:
		say = "as many as"
	}
	return say + " on " + weeks[0].Day.Time().Format("2 January"), count(len(weeks), "week", "weeks")
}

// rows is how many things to fix stand beside the trend and the last scan: five, and more
// when that column has more lines.
func (p *homePage) rows() int {
	const row = 86
	beside := 0
	if p.Trend != nil {
		beside += 330
	}
	beside += 90 + 48*((len(p.Sky)+11)/12) + 38*len(p.Scan.Missing)
	for _, more := range []int{p.SkyMore, p.Scan.MissingMore, p.Scan.NotComparedMore} {
		if more > 0 {
			beside += 30
		}
	}
	return min(max((beside-60)/row, 5), core.HomeFirst)
}

func (p *homePage) lead(now time.Time) {
	p.Home.First = p.Home.First[:min(len(p.Home.First), p.rows())]
	p.FirstApplied, p.FirstUnread, p.FirstLeft, p.FirstNotChecked = 0, 0, 0, 0
	for _, v := range p.Home.First {
		p.FirstApplied, p.FirstLeft, p.FirstNotChecked = p.FirstApplied+v.Closes(), p.FirstLeft+v.Left.Yes, p.FirstNotChecked+v.CVEs.NotChecked
		p.FirstUnread += v.ClosesUnread
	}
	l := homeLead{Head: "Fix these first", All: "All " + num(p.Numbers.ToFix), AllHref: "/vulnerabilities"}
	if p.Calm {
		total := p.Waiting.Total()
		l.All = "All " + num(p.Numbers.Waiting)
		switch open := p.Waiting.NotChecked; {
		case p.Waiting.Yes == 0 && open > 0: // nobody reads "0 apply here" when nobody has looked
			l.Head, l.Text = count(total, "CVE waits for an update", "CVEs wait for an update"), num(open)+" not checked"
			if open == total {
				l.Text = "Not checked whether they apply here"
			}
		default:
			l.Head, l.Text = count(p.Waiting.Yes, "CVE applies here", "CVEs apply here"), "of "+num(total)+" that wait"
			if open > 0 {
				l.Text += ", " + num(open) + " not checked"
			}
		}
	} else {
		l.Text = leadWords(len(p.Home.First), p.FirstApplied, p.FirstUnread, p.FirstLeft, p.FirstNotChecked)
	}
	for _, v := range p.Home.First {
		x := homeRow{vulnRow: newVulnRow(now, v)}
		if x.What = v.Do + " on " + x.On; p.Calm {
			x.What = num(v.CVEs.Total()) + " CVEs"
			if x.N != "" && x.Of != "" {
				x.What = x.N + " of " + x.Of + " CVEs apply"
			}
			if p.MachinesTotal > 1 {
				x.What += " on " + x.On
			}
		}
		if x.When = x.Due; x.Due != "" && !x.Late {
			x.When = "Due " + lowerToday(x.Due)
		}
		l.Rows = append(l.Rows, x)
	}
	p.Lead = l
}

// leadWords says what the first steps end. What stays open after them, and what nobody has
// checked, stands behind it: after the updates nobody may believe that everything is closed.
func leadWords(steps, closed, unread, left, unknown int) string {
	var out []string
	if closed > 0 {
		out = append(out, plural(steps, "One step closes ", sentence(word(steps))+" steps close ")+plural(closed, "1 CVE that applies here", "%s CVEs that apply here"))
	}
	switch {
	case unread > 0 && closed == 1:
		out = append(out, "not reviewed")
	case unread > 0:
		out = append(out, num(unread)+" of them not reviewed")
	}
	if left > 0 {
		if closed > 0 {
			out = append(out, plural(left, "1 more waits for an update", "%s more wait for an update"))
		} else {
			out = append(out, plural(left, "1 CVE that applies here waits for an update", "%s CVEs that apply here wait for an update"))
		}
	}
	if unknown > 0 && len(out) > 0 {
		out = append(out, num(unknown)+" not checked")
	}
	return strings.Join(out, ", ")
}

func lowerToday(s string) string {
	if s == "Today" {
		return "today"
	}
	return s
}

// scan is the block about the last scan, with the machines that it did not read.
func (p *homePage) scan(s *Server, r *Request) {
	if x := p.LastScan; x != nil {
		y := &homeScan{Href: "/scans/" + x.ID, When: sentence(atTime(r.Now, x.At)), New: x.New, Fixed: x.Fixed, Counted: x.Compared > 0, Read: num(x.Read) + " of " + count(x.Machines, "machine", "machines")}
		if x.On != "" {
			y.Read = core.Visible(x.On, 60)
			if x.Read == 0 {
				y.Read += " was not read"
			}
		} else if x.Read == x.Machines {
			y.Read = "all " + count(x.Machines, "machine", "machines")
		}
		if x.Read > 0 && x.Compared == 0 { // but for what a detection of its own has seen
			var seen []string
			if n := aboveZero(x.New); n != "" {
				seen = append(seen, n+" new")
			}
			if n := aboveZero(x.Fixed); n != "" {
				seen = append(seen, n+" fixed")
			}
			y.Read += ". " + cmp.Or(strings.Join(seen, ", "), "Nothing could be compared")
		}
		p.Scan = y
	}
	if p.Scan == nil {
		p.Scan = &homeScan{}
	}
	for _, m := range p.Missing {
		x := homeMissing{Word: blindWord(m.MachineState), Name: core.Visible(m.Machine.Name, 60), Href: "/machines/" + m.Machine.ID, Why: core.VersionStateLabel(m.Versions)}
		if m.Failed() {
			x.Why = troubleWords(m.Trouble)
			if x.Fix, x.Do = wayOut(m); !s.mayOpen(r.Principal, x.Fix) {
				x.Fix = ""
			}
		}
		p.Scan.Missing = append(p.Scan.Missing, x)
	}
	p.Scan.MissingMore, p.Scan.NotComparedMore = p.MissingFailed, p.MissingTotal-p.MissingFailed
	for _, m := range p.Missing {
		if m.Failed() {
			p.Scan.MissingMore--
		} else {
			p.Scan.NotComparedMore--
		}
	}
}

// blindWord is the mark of a machine of which nobody knows what is open.
func blindWord(m core.MachineState) string {
	if m.Failed() {
		return "Not scanned"
	}
	return "Not compared"
}

// wayOut is what it takes to get an answer from a machine again. Only a login, a network or a
// host key has something to repair. For the others the next scan is enough.
func wayOut(m core.HomeMachine) (to, do string) {
	switch m.Trouble {
	case core.TroubleKeyChanged, core.TroubleKeyWaits:
		return "/settings/logins/host-keys/" + m.Machine.ID, "Compare"
	case core.TroubleNotSetUp:
		return "/machines/new?machine=" + m.Machine.ID, "Finish"
	case core.TroubleNeverScanned, core.TroubleOutdated, core.TroubleTimeout, core.TroubleRepaired:
		return "/scans/new", "Scan"
	}
	return "/settings/logins/refused/" + m.Machine.ID, "Fix"
}

// troubleWords is why a machine was not scanned, in a few words.
func troubleWords(t core.Trouble) string {
	return map[core.Trouble]string{core.TroubleKeyChanged: "Its host key has changed", core.TroubleKeyWaits: "Its host key waits for a yes", core.TroubleNotSetUp: "Not set up yet", core.TroubleNeverScanned: "Waits for its first scan",
		core.TroubleOutdated: "No scan for days", core.TroubleLogin: "Login refused", core.TroubleNoAnswer: "No answer", core.TroubleRefused: "The port is closed", core.TroubleTimeout: "Not finished in time",
		core.TroublePlatform: "This system cannot be read", core.TroubleNoFacts: "Logged in and learned nothing", core.TroubleRepaired: "The login works again", core.TroubleOther: "Another problem"}[t]
}

func (p *homePage) machines(s *Server, r *Request) {
	if p.Calm || p.MachinesTotal < 5 {
		return // with few machines the list above says it all (BUILD 6 of design A)
	}
	for _, m := range p.Home.Machines {
		scale := newScale(m.Severities, "")
		x := homeSky{Name: core.Visible(m.Machine.Name, 60), Href: "/machines/" + m.Machine.ID, Places: scale.Places, Missing: m.Blind()}
		if scale.Waiting = m.Waiting; m.Waiting > 0 && m.Severities.Total() == 0 { // five empty places would say that nothing is there
			x.Places = append(x.Places, Place{Class: "w8", N: m.Waiting})
		}
		x.Words = x.Name + ": " + strings.ToLower(scale.Words())
		if missing := strings.ToLower(blindWord(m.MachineState)); x.Missing && m.Severities.Total()+m.Waiting == 0 {
			x.Words = x.Name + ": " + missing // nobody has looked, so nobody knows that nothing is there
		} else if x.Missing {
			x.Words += ", " + missing
		}
		p.Sky = append(p.Sky, x)
		if len(p.Risk) < 5 && m.Severities.Total() > 0 {
			p.Risk = append(p.Risk, homeRisk{Name: x.Name, Href: x.Href, Icon: machineIcon(m.Kind, m.OS), System: core.Visible(m.OS, 60), Owner: core.Visible(m.Owner, 60), Scale: scale, Attacked: m.Attacked, Missing: map[bool]string{true: blindWord(m.MachineState)}[x.Missing]})
		}
	}
	p.SkyMore = p.MachinesTotal - len(p.Sky)
	p.RiskAll = "All " + num(p.MachinesTotal)
}

// containersHere says whether containers run on a machine. No scan looks into them.
func containersHere(m core.Machine) string {
	switch c := m.Containers; {
	case c == nil:
		return ""
	case c.Count > 0:
		return num(c.Count) + ", not scanned"
	case c.Unknown != "":
		return "Not known"
	}
	return ""
}

// homeOne says what the only machine is and what runs on it: the same programs and ports as
// on its own page.
func (s *Server) homeOne(ctx context.Context, r *Request, m core.HomeMachine) (*homeOne, error) {
	services, p := s.opts.Services, r.Principal
	out := &homeOne{Name: core.Visible(m.Machine.Name, 60), Href: "/machines/" + m.Machine.ID}
	x, err := services.Machines.Get(ctx, p, m.Machine.ID)
	if err != nil {
		return nil, err
	}
	have, err := services.InUse.Contents(ctx, p, m.Machine.ID)
	if err != nil {
		return nil, err
	}
	inv := have.Inventory
	if !have.Measured || inv == nil {
		inv = &model.Inventory{NotKnown: []string{model.PortsNotRead}}
	}
	out.Facts = append(out.Facts, Pair{Name: "System", Text: systemWord(x)})
	if inv.PortsRead() {
		out.Facts = append(out.Facts, Pair{Name: "Ports", Text: num(len(servicesOf(x, inv).Ports)) + " open", Href: out.Href + tabServices})
	}
	if c := containersHere(x); c != "" {
		out.Facts = append(out.Facts, Pair{Name: "Containers", Text: c})
	}
	out.Facts = append(out.Facts, Pair{Name: "Read", Text: atTime(r.Now, x.LastGoodScanAt)})
	out.Runs = homeRunsOf(x, inv)
	out.RunsAll = len(out.Runs)
	out.Runs = out.Runs[:min(out.RunsAll, 6)]
	return out, nil
}
