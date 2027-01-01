package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// accessPage is the data of pages/access.html: machines that cannot be read or
// are read less well than before, by cause.
type accessPage struct {
	Lead     string
	Operator bool
	Check    int  // how many machines the button checks again
	All      bool // it checks every machine
	Causes   []accessCause
	Less     *accessLess
	Never    []neverRead
	Fine     bool // nothing is to repair, and the button checks every machine
	None     bool // no machine is in the list
	Empty    Empty
	// Side is set when something stands beside the causes.
	Side bool

	Total, Read, AsBefore, ReadLess, Bad int
	Bar                                  Stack
}

// accessCause is one cause with its machines.
type accessCause struct {
	ID, Head, Text string
	Icon           Mark
	Sources        []string
	N              int
	Rows           []accessRow
	SinceHead      string
	Href           string // the list of all of them, where each action has its place
	More           int
	All            string // the filter that stands for the whole group
	Do             Segment
	Setup          []keyAgain
	Look           *Command
}

// keyAgain are the commands that install a key again.
type keyAgain struct {
	Name    string
	Command Command
	Label   string
	N, Of   int
}

type accessRow struct {
	ID, Name string
	Host     Host
	System   string
	Say      string // what happened, in a group with more than one cause
	Since    string
	LastGood LastGood
	Kept     string
	Owner    string
	Next     Segment
	// For machines that are read less well.
	Lost       []lostPart
	Detections []string
	Until      string
}

// lostPart is something that a machine no longer shows.
type lostPart struct {
	Name, Text string
	Mono       bool
}

type accessLess struct {
	N, More  int
	Rows     []accessRow
	MoreHref string
	Remedies []LostFact
}

type neverRead struct {
	Name       string
	Detections []string
	Machines   int
	Href       string
	Systems    []Pair
	Commands   []Command
	Text       string
}

// rowsOfCause is how many machines a cause shows when it has more than
// fewOfCause.
const (
	rowsOfCause = 5
	fewOfCause  = 8
)

// causes are the groups of the page in their order. Two kinds of trouble that
// have the same remedy are one group.
var causes = []struct {
	id, head, text string
	icon           string
	troubles       []core.Trouble
}{
	{"host_key_changed", "Host key changed", "Another identity than the approved one. Provaset stopped before the login. After a new installation this is normal, without one it is not.", "key", []core.Trouble{core.TroubleKeyChanged}},
	{"login", "Login failed", "The machine answered, but it did not accept the key.", "key", []core.Trouble{core.TroubleLogin}},
	{"no_answer", "No connection", "The machine is off or moved, a firewall is in between, or sshd does not run.", "no-read", []core.Trouble{core.TroubleNoAnswer, core.TroubleRefused}},
	{"timeout", "Not finished in time", "The login worked, and the machine was too slow to be read to the end.", "clock", []core.Trouble{core.TroubleTimeout}},
	{"platform", "System cannot be read", "Provaset knows how to read Linux systems with dpkg, rpm or apk. This is something else.", "machines", []core.Trouble{core.TroublePlatform}},
	{"no_facts", "Nothing could be read", "The login worked, and no command gave an answer. The account needs a shell.", "question", []core.Trouble{core.TroubleNoFacts}},
	{"other", "Another problem", "The scan ended with an error that has no name here.", "alert", []core.Trouble{core.TroubleOther}},
	{"repaired", "Works again", "The last scan failed, and an access check has got in since then. A scan is what comes next.", "check", []core.Trouble{core.TroubleRepaired}},
	{"outdated", "Not scanned lately", "Their last scan was good and is more than " + itoa(core.FreshDays) + " days ago, or has a time that is still to come. Nobody knows what is on them now. A schedule keeps them fresh.", "clock", []core.Trouble{core.TroubleOutdated}},
	{"host_key_waits", "Host key waits", "New machines. A person has to compare their keys first.", "key", []core.Trouble{core.TroubleKeyWaits}},
	{"not_set_up", "Not set up", "Added, but the public key is not on the machine yet.", "fixes", []core.Trouble{core.TroubleNotSetUp}},
	{"never_scanned", "Never scanned", "Set up, and no scan has looked at them yet.", "wait", []core.Trouble{core.TroubleNeverScanned}},
}

func (s *Server) accessShow(w http.ResponseWriter, r *Request) error {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	enabled := true
	counts, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &enabled}, core.GroupTrouble)
	if err != nil {
		return err
	}
	overview, err := services.Machines.Access(ctx, p)
	if err != nil {
		return err
	}
	n, total, bad := map[core.Trouble]int{}, 0, 0
	for _, c := range counts {
		n[core.Trouble(c.Key)] = c.Machines
		if total += c.Machines; c.Key != "" {
			bad += c.Machines
		}
	}
	page := accessPage{Operator: p.Roles.Has(core.RoleOperator), Check: bad - n[core.TroubleOutdated] - n[core.TroubleRepaired] + overview.ReadLess, Total: total, Read: total - bad, ReadLess: overview.ReadLess, AsBefore: max(0, total-bad-overview.ReadLess), Bad: bad}
	page.Bar = newStack("", "Machines", 0, Slice{"d", page.AsBefore, "Read as before"}, Slice{"u", page.ReadLess, "Read less well"}, Slice{"n", page.Bad, "Not checked"})
	if page.Check == 0 { // nothing to repair, or only machines that wait for a scan
		page.All, page.Check = true, total
	}
	limits, err := services.Machines.Limits(ctx, p)
	if err != nil {
		return err
	}
	for _, c := range causes {
		sum := 0
		for _, t := range c.troubles {
			sum += n[t]
		}
		if sum == 0 {
			continue
		}
		x := accessCause{ID: c.id, Head: c.head, Text: c.text, Icon: Mark{Icon: c.icon}, N: sum, SinceHead: "Failed since"}
		if c.id == "no_answer" {
			x.Sources = limits.Sources
			look := newCommand("sudo ss -lntp | grep sshd")
			x.Look = &look
		}
		if err := s.accessRows(ctx, r, &x, c.troubles); err != nil {
			return err
		}
		if c.id == "login" && page.Operator {
			if err := s.keysAgain(ctx, r, &x); err != nil {
				return err
			}
		}
		switch again := plural(sum, "Check it again", "Check these again"); c.id {
		case "host_key_changed":
			x.Do = Segment{Text: plural(sum, "Compare the two keys", "Compare the keys"), Href: "/host-keys"}
			if sum == 1 && len(x.Rows) == 1 {
				x.Do.Href = machineHref(x.Rows[0].ID) + "/host-key"
			}
		case "host_key_waits":
			x.SinceHead, x.Do = "Seen since", Segment{Text: plural(sum, "Approve the host key", "Approve the host keys"), Href: "/host-keys"}
		case "outdated", "repaired": // nothing is known to be wrong with the access
			if x.SinceHead = "Last good scan"; c.id == "repaired" {
				x.SinceHead = "Failed since"
			}
			if page.Operator {
				x.Do = Segment{Text: plural(sum, "Scan it again", "Scan these again"), Href: "/machines/selection?" + x.All, Icon: "again"}
			}
		case "not_set_up", "never_scanned":
			if x.SinceHead = "Added"; c.id == "never_scanned" && page.Operator {
				x.Do.Text = again
			}
		default:
			if page.Operator {
				x.Do.Text = again
			}
		}
		page.Causes = append(page.Causes, x)
	}
	if overview.ReadLess > 0 {
		if page.Less, err = s.readLess(ctx, r, overview); err != nil {
			return err
		}
	}
	for _, g := range overview.Unreadable {
		x := neverRead{Name: sourceName(g.Fact), Detections: g.Detections, Machines: g.Machines, Href: "/machines?access=reduced"}
		for i, c := range g.Systems {
			if i < 6 {
				x.Systems = append(x.Systems, Pair{Name: core.Visible(c.OS, 40), Text: num(c.Machines)})
			}
		}
		if page.Operator {
			x.Commands, x.Text = openAgain(core.DefaultSSHUser, g.Fact)
		}
		page.Never = append(page.Never, x)
	}
	switch {
	case total == 0:
		page.None = true
		page.Empty = Empty{Icon: "key", Head: "There is nothing to log in to", Text: "This page lists the machines that cannot be read, sorted by what a person has to do about it."}
		if page.Operator {
			page.Empty.Actions = []Button{{Text: "Add a machine", Href: "/machines/new", Icon: "plus", Main: true}}
		}
		off := false
		paused, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &off}, core.GroupNothing)
		if err != nil {
			return err
		}
		if n := oneCount(paused).Machines; n > 0 {
			page.Empty = Empty{Icon: "wait", Head: "Every machine is paused", Text: plural(n, "The only machine is paused, so nothing logs in to it.", "All %s machines are paused, so nothing logs in to them.") + " This page lists the machines that cannot be read, and a paused one is not tried.",
				Actions: []Button{{Text: "See the paused machines", Href: "/machines?enabled=false"}}}
		}
	case bad == 0 && overview.ReadLess == 0:
		page.Fine = true
		page.Lead = plural(total, "The machine could be read.", "All %s machines could be read.") + " Nothing was lost since the scan before."
		page.Empty = Empty{Icon: "check", Head: "Nothing to repair", Text: "Every scan compares this. A machine that is read less well appears here, with its cause and the way to repair it.", Actions: []Button{{Text: "Host keys", Href: "/host-keys"}}}
	case bad == 0:
		page.Lead = "All " + num(total) + " machines were checked, and " + plural(overview.ReadLess, "1 was", "%s were") + " read less well than before."
	case overview.ReadLess == 0:
		page.Lead = plural(bad, "1 machine was", "%s machines were") + " not checked."
	default:
		page.Lead = plural(bad, "1 machine was", "%s machines were") + " not checked, and " + plural(overview.ReadLess, "1 was", "%s were") + " read less well than before."
	}
	page.Side = !page.None && (!page.Fine || len(page.Never) > 0)
	return s.Render(w, r, http.StatusOK, "access", "Access", page)
}

// accessRows reads the machines of a cause: all of them when they are few,
// else the first.
func (s *Server) accessRows(ctx context.Context, r *Request, x *accessCause, troubles []core.Trouble) error {
	limit := fewOfCause
	if x.N > fewOfCause {
		limit = rowsOfCause
	}
	enabled := true
	var list []core.Machine
	for _, t := range troubles {
		part, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Trouble: t, Enabled: &enabled}, core.SortMachineName, core.Ascending, core.Page{Limit: limit})
		if err != nil {
			return err
		}
		list = append(list, part.Items...)
	}
	slices.SortStableFunc(list, func(a, b core.Machine) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	list = list[:min(limit, len(list))]
	open, err := s.openOn(ctx, r, list)
	if err != nil {
		return err
	}
	seen := map[string]time.Time{} // when a key was seen first, by machine
	if len(list) > 0 && slices.Contains(troubles, core.TroubleKeyWaits) {
		keys, err := s.opts.Services.HostKeys.Waiting(ctx, r.Principal, core.Page{Limit: core.MaxPageSize})
		if err != nil {
			return err
		}
		for _, k := range keys.Items {
			seen[k.Machine.ID] = k.FirstSeenAt
		}
	}
	for _, m := range list {
		issue, _ := m.Issue(seen[m.ID])
		g := open[m.ID]
		row := accessRow{ID: m.ID, Name: core.Visible(m.Name, 0), Host: newHost(m.Name, machineHref(m.ID)), System: systemOf(m), LastGood: newLastGood(r.Now, m), Owner: m.Owner}
		since := issue.Since
		if issue.Trouble == core.TroubleNotSetUp || issue.Trouble == core.TroubleNeverScanned {
			since = m.CreatedAt
		}
		if !since.IsZero() {
			row.Since = day(r.Now, since)
		}
		if x.ID == "no_answer" || x.ID == "other" {
			row.Say = shortTrouble(r, m, issue)
		}
		if !m.LastGoodScanAt.IsZero() {
			row.Kept = "None"
		}
		if n := openIn(g); n > 0 {
			row.Kept = num(n)
			if e := newMachineRow(r.Now, m, g).Exposed; e > 0 {
				row.Kept += ", " + num(e) + " exposed"
			}
		}
		row.Next = nextFor(r.Principal, issue)
		x.Rows = append(x.Rows, row)
	}
	// Two kinds of trouble have one filter only when the cause has a name of its
	// own.
	if x.All = "enabled=true&trouble=" + string(troubles[0]); x.ID == "no_answer" {
		x.All = "enabled=true&error=unreachable"
	}
	x.Href, x.More = "/machines?"+x.All, x.N-len(list)
	return nil
}

// shortTrouble is what happened, for a cell.
func shortTrouble(r *Request, m core.Machine, x core.MachineIssue) string {
	since := func(what string) string {
		if x.Since.IsZero() {
			return what
		}
		return what + " since " + day(r.Now, x.Since)
	}
	port := ""
	if x.Port > 0 {
		port = " on port " + itoa(x.Port)
	}
	switch x.Trouble {
	case core.TroubleKeyChanged:
		return since("Another key")
	case core.TroubleLogin:
		return since("Key refused")
	case core.TroubleRefused:
		return "Refused" + port
	case core.TroubleNoAnswer:
		return "No answer" + port
	case core.TroubleKeyWaits:
		return since("Waits")
	case core.TroubleOutdated:
		if core.InFuture(m.LastGoodScanAt, r.Now) {
			return "Its last scan has a time that is still to come"
		}
		return "No scan since " + day(r.Now, m.LastGoodScanAt)
	case core.TroubleRepaired:
		return "The login works again"
	case core.TroubleNotSetUp, core.TroubleNeverScanned:
		return "Added on " + sinceDay(r.Now, m.CreatedAt)
	}
	return since(core.TroubleLabel(x.Trouble))
}

// keysAgain adds the commands that put the public keys back, one block for
// each key that these machines use.
func (s *Server) keysAgain(ctx context.Context, r *Request, x *accessCause) error {
	enabled := true
	list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{Trouble: core.TroubleLogin, Enabled: &enabled}, core.SortMachineName, core.Ascending, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return err
	}
	n, like := map[string]int{}, map[string]core.Machine{} // by the key, and by whether it is Windows
	var order []string
	for _, m := range list.Items {
		if m.CredentialID == "" {
			continue
		}
		id := m.CredentialID
		if m.Windows() {
			id += " windows"
		}
		if n[id]++; n[id] == 1 {
			order, like[id] = append(order, id), m
		}
	}
	slices.SortStableFunc(order, func(a, b string) int { return n[b] - n[a] })
	for i, id := range order {
		if i == 3 {
			break
		}
		c, err := s.opts.Services.Credentials.Get(ctx, r.Principal, like[id].CredentialID)
		if errors.Is(err, core.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		limits, err := s.opts.Services.Machines.Limits(ctx, r.Principal)
		if err != nil {
			return err
		}
		setup, err := keySetupOf(like[id], c, limits.Sources)
		if err != nil {
			continue
		}
		x.Setup = append(x.Setup, keyAgain{Name: core.Visible(c.Name, 60), Command: setup.Again, Label: setup.Label, N: n[id], Of: len(list.Items)})
	}
	return nil
}

// readLess lists the machines that lost something.
func (s *Server) readLess(ctx context.Context, r *Request, overview core.AccessOverview) (*accessLess, error) {
	x := &accessLess{N: overview.ReadLess}
	limit := fewOfCause
	if x.N > fewOfCause {
		limit = rowsOfCause
		x.MoreHref, x.More = "/machines?read_less=true", x.N-limit
	}
	enabled := true
	list, err := s.opts.Services.Machines.List(ctx, r.Principal, core.MachineFilter{ReadLess: true, Enabled: &enabled}, core.SortMachineName, core.Ascending, core.Page{Limit: limit})
	if err != nil {
		return nil, err
	}
	needed := map[string][]string{}
	for _, g := range overview.Groups {
		if g.Fact == "" {
			continue
		}
		needed[g.Fact] = g.Detections
		// A command for an account helps nobody whose machine is a mounted disk.
		if x.N <= len(list.Items) && !slices.ContainsFunc(list.Items, func(m core.Machine) bool { return m.Kind == core.AccessSSH && slices.Contains(m.Access.Lost, g.Fact) }) {
			continue
		}
		remedy := LostFact{Fact: g.Fact, Name: sourceName(g.Fact)}
		if remedy.Commands, remedy.Text = openAgain(core.DefaultSSHUser, g.Fact); len(remedy.Commands) > 0 && len(x.Remedies) < 5 && r.Principal.Roles.Has(core.RoleOperator) {
			x.Remedies = append(x.Remedies, remedy)
		}
	}
	for _, m := range list.Items {
		row := accessRow{ID: m.ID, Name: core.Visible(m.Name, 0), Host: newHost(m.Name, machineHref(m.ID)), System: systemOf(m), Owner: m.Owner, Next: Segment{Text: "See what it costs", Href: machineHref(m.ID) + "/access"}, Until: day(r.Now, m.Access.ReadUntil)}
		for i, fact := range m.Access.Lost {
			if i < 3 {
				part := lostPart{Name: sourceName(fact)}
				if from, mono := sourceFrom(fact, ""); mono {
					part.Text, part.Mono = from, true
				}
				row.Lost = append(row.Lost, part)
			}
			for _, d := range needed[fact] {
				if !contains(row.Detections, d) && len(row.Detections) < 3 {
					row.Detections = append(row.Detections, d)
				}
			}
		}
		x.Rows = append(x.Rows, row)
	}
	return x, nil
}

// accessCheck repeats the check of the access for chosen machines, for a whole
// filter, or for all that need it.
func (s *Server) accessCheck(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, machines := r.Context(), s.opts.Services.Machines
	enabled := true
	var sel core.MachineSelection
	switch form.Get("which") {
	case "all":
		sel.Filter = &core.MachineFilter{Enabled: &enabled}
	case "trouble":
		// Those that are not read and those that are read less well. No filter
		// says both, so they are named.
		checked := false
		for _, f := range []core.MachineFilter{{Checked: &checked}, {ReadLess: true, Enabled: &enabled}} {
			list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Machine], error) {
				return machines.List(ctx, r.Principal, f, core.SortMachineName, core.Ascending, page)
			}, core.MaxSelection)
			if err != nil {
				return err
			}
			for _, m := range list {
				if t := core.TroubleOf(m); t == core.TroubleOutdated || t == core.TroubleRepaired {
					continue // it needs a scan, and nothing is known to be wrong with its access
				}
				if !slices.Contains(sel.IDs, m.ID) && len(sel.IDs) < core.MaxSelection {
					sel.IDs = append(sel.IDs, m.ID)
				}
			}
		}
	default:
		if sel, err = s.chosenMachines(ctx, r, form); err != nil {
			return err
		}
	}
	if sel.Filter == nil && len(sel.IDs) == 0 {
		return s.Done(w, r, "/access", Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the machines that you mean, then choose what to do."})
	}
	scan, err := machines.CheckAccessMany(ctx, r.Principal, sel)
	if err != nil {
		return err
	}
	SeeOther(w, r, "/scans/"+scan.ID)
	return nil
}

// accessAcknowledge says that what a machine no longer shows is meant to be
// closed.
func (s *Server) accessAcknowledge(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	sel, err := s.chosenMachines(r.Context(), r, form)
	if err != nil {
		return err
	}
	n, err := s.opts.Services.Machines.AcknowledgeAccess(r.Context(), r.Principal, sel)
	if err != nil {
		return err
	}
	to := "/access"
	if len(sel.IDs) == 1 {
		to = machineHref(sel.IDs[0]) + "/access"
	}
	if n == 0 {
		return s.Done(w, r, to, Flash{Lead: "Nothing was different.", Text: "No fact counted as lost."})
	}
	return s.Done(w, r, to, Flash{Lead: "Noted. " + plural(n, "This machine no longer counts", "%s machines no longer count") + " as read less well.", Text: "What cannot be read stays unknown, and unknown is never shown as good."})
}

// accessAsk sends each owner the list of the machines that cannot be read in full.
func (s *Server) accessAsk(w http.ResponseWriter, r *Request) error {
	x, err := s.opts.Services.Requests.AskAboutAccess(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	f := Flash{Lead: plural(x.Owners, "One owner has the list now", "%s owners have the list now") + ", about " + count(x.Machines, "machine", "machines") + ".", Text: "It stands under For me, with the question until when it is repaired."}
	if x.Owners == 0 {
		f = Flash{Lead: "Nobody was asked.", Text: "There is no owner who could be."}
		if x.Before > 0 {
			f.Text = "Everybody was asked in the last 24 hours already."
		}
	} else if x.Before > 0 {
		f.Text += " " + plural(x.Before, "One other was", "%s others were") + " asked in the last 24 hours already."
	}
	if x.WithoutOwner > 0 {
		f.Text += " " + plural(x.WithoutOwner, "One machine has", "%s machines have") + " no owner."
		f.Href, f.Link = "/machines?owner=", "Name an owner"
	}
	return s.Done(w, r, "/access", f)
}
