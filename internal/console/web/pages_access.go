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
	Title, Lead string
	Operator    bool
	Waiting     bool // the button "Host keys" leads to a list with something in it
	Check       int  // how many machines the button checks again
	All         bool // it checks every machine
	Causes      []accessCause
	Less        *accessLess
	Never       []neverRead
	Fine        bool
	None        bool
	Paused      string // said when every machine is paused
}

// accessCause is one cause with its machines.
type accessCause struct {
	ID, Head, Text string
	Sources        []string
	N              int
	Rows           []accessRow
	MoreHref       string
	// Select is set when enough machines are in the group for a bar.
	Select  bool
	All     string // the filter that stands for the whole group
	Setup   []keyAgain
	Approve bool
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
	Say      string
	LastGood LastGood
	Kept     string
	Owner    string
	Next     Segment
	// For machines that are read less well.
	Lost       []string
	Detections []string
	Until      string
}

type accessLess struct {
	N        int
	Rows     []accessRow
	MoreHref string
	Remedies []LostFact
}

type neverRead struct {
	Name       string
	Detections []string
	Machines   int
	Href       string
	Systems    string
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
	troubles       []core.Trouble
}{
	{"host_key_changed", "Host key changed", "Another identity than the approved one. Provaset stopped before the login. After a new installation this is normal, without one it is not.", []core.Trouble{core.TroubleKeyChanged}},
	{"login", "Login failed", "The machine answered, but it did not accept the key.", []core.Trouble{core.TroubleLogin}},
	{"no_answer", "No connection", "The machine is off or moved, a firewall is in between, or sshd does not run.", []core.Trouble{core.TroubleNoAnswer, core.TroubleRefused}},
	{"timeout", "Not finished in time", "The login worked, and the machine was too slow to be read to the end.", []core.Trouble{core.TroubleTimeout}},
	{"platform", "System cannot be read", "Provaset knows how to read Linux systems with dpkg, rpm or apk. This is something else.", []core.Trouble{core.TroublePlatform}},
	{"no_facts", "Nothing could be read", "The login worked, and no command gave an answer. The account needs a shell.", []core.Trouble{core.TroubleNoFacts}},
	{"other", "Another problem", "The scan ended with an error that has no name here.", []core.Trouble{core.TroubleOther}},
	{"repaired", "Works again", "The last scan failed, and an access check has got in since then. A scan is what comes next.", []core.Trouble{core.TroubleRepaired}},
	{"outdated", "Not scanned lately", "Their last scan was good and is more than " + itoa(core.FreshDays) + " days ago, or has a time that is still to come. Nobody knows what is on them now. A schedule keeps them fresh.", []core.Trouble{core.TroubleOutdated}},
	{"host_key_waits", "Host key waits", "New machines. A person has to compare their keys first.", []core.Trouble{core.TroubleKeyWaits}},
	{"not_set_up", "Not set up", "Added, but the public key is not on the machine yet.", []core.Trouble{core.TroubleNotSetUp}},
	{"never_scanned", "Never scanned", "Set up, and no scan has looked at them yet.", []core.Trouble{core.TroubleNeverScanned}},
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
	page := accessPage{Title: "Access", Operator: p.Roles.Has(core.RoleOperator), Check: bad - n[core.TroubleOutdated] - n[core.TroubleRepaired] + overview.ReadLess, Waiting: n[core.TroubleKeyChanged]+n[core.TroubleKeyWaits] > 0}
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
		x := accessCause{ID: c.id, Head: c.head, Text: c.text, N: sum, Approve: c.id == "host_key_waits", Select: page.Operator && sum > 1 && c.id != "not_set_up"}
		if c.id == "no_answer" {
			x.Sources = limits.Sources
		}
		if err := s.accessRows(ctx, r, &x, c.troubles); err != nil {
			return err
		}
		if c.id == "login" && page.Operator {
			if err := s.keysAgain(ctx, r, &x); err != nil {
				return err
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
		var systems []string
		for i, c := range g.Systems {
			if i < 6 {
				systems = append(systems, core.Visible(c.OS, 40)+" "+num(c.Machines))
			}
		}
		x.Systems = strings.Join(systems, ", ")
		x.Commands, x.Text = openAgain(core.DefaultSSHUser, g.Fact)
		page.Never = append(page.Never, x)
	}
	switch {
	case total == 0:
		page.None, page.Title = true, "No machine is in the list yet."
		off := false
		paused, err := services.Machines.Count(ctx, p, core.MachineFilter{Enabled: &off}, core.GroupNothing)
		if err != nil {
			return err
		}
		if len(paused) > 0 && paused[0].Machines > 0 {
			page.Paused = plural(paused[0].Machines, "The only machine is paused, so nothing logs in to it.", "All %s machines are paused, so nothing logs in to them.")
			page.Title = "Every machine is paused."
		}
	case bad == 0 && overview.ReadLess == 0:
		page.Fine, page.All, page.Check = true, true, total
		page.Title = plural(total, "The machine could be read.", "All %s machines could be read.")
		page.Lead = "Nothing was lost since the scan before. Every scan compares this."
	default:
		today := " in their last scan."
		if state, err := services.Dashboard.State(ctx, p); err != nil {
			return err
		} else if !state.LastScanAt.IsZero() && days(r.Now, state.LastScanAt) == 0 {
			today = " today."
		}
		page.Lead = num(total-bad) + " of " + count(total, "machine was", "machines were") + " checked" + today
		if bad > 0 && overview.ReadLess > 0 {
			page.Lead += " " + num(bad) + " " + map[bool]string{true: "was", false: "were"}[bad == 1] + " not, and " + plural(overview.ReadLess, "1 was", "%s were") + " read less well than before."
		} else if bad > 0 {
			page.Lead += " " + plural(bad, "1 was", "%s were") + " not."
		} else {
			page.Lead += " " + plural(overview.ReadLess, "1 was", "%s were") + " read less well than before."
		}
		page.Lead += " Their findings stay open until a good scan."
		if page.Check == 0 { // only machines that wait for a scan
			page.All, page.Check = true, total
		}
	}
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
		row := accessRow{ID: m.ID, Name: core.Visible(m.Name, 0), Host: newHost(m.Name, machineHref(m.ID)), System: systemOf(m), LastGood: newLastGood(r.Now, m), Owner: m.Owner, Say: shortTrouble(r, m, issue)}
		if n := openIn(g); n > 0 {
			row.Kept = num(n)
			if e := newMachineRow(r.Now, m, g).Exposed; e > 0 {
				row.Kept += ", " + num(e) + " exposed"
			}
		}
		row.Next = nextFor(r.Principal, issue)
		x.Rows = append(x.Rows, row)
	}
	if x.N > len(list) {
		// Two kinds of trouble have one filter only when the cause has a name
		// of its own.
		switch {
		case x.ID == "no_answer":
			x.MoreHref = "/machines?enabled=true&error=unreachable"
		default:
			x.MoreHref = "/machines?enabled=true&trouble=" + string(troubles[0])
		}
		x.All = strings.TrimPrefix(x.MoreHref, "/machines?")
	}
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
		x.MoreHref = "/machines?read_less=true"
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
				row.Lost = append(row.Lost, sourceName(fact))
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
