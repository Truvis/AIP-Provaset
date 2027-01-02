package web

import (
	"cmp"
	"net/http"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The third tab of a machine: what listens and runs, in which version, under which account,
// from where it can be reached, and what still runs from before an update. All of it is what
// the last good scan saw.

// machineServicesPage is the data of areas/machines/machine-services.html.
type machineServicesPage struct {
	*machineTop
	Filters Filters
	Ports   []serviceRow
	Others  []serviceRow
	Head    string // of the others
	Nothing string
	Start   *Empty
	// Restart is what has to start again, and Command does it. Left is what the command does
	// not restart. Gone are programs that no restart helps.
	Restart *Result
	Command *Command
	Left    string
	Gone    *Result
	// Holes says what nobody could see, and SeeAll leads to what would change that.
	Holes  string
	SeeAll string
	// Open is what flaws need and is there, and Shut the rest of what was asked.
	Open, Shut []openRow
	// Tried are the real tests of the last good scan.
	Tried []TriedRow
}

func (machineServicesPage) Place() string { return "/machines" }

// serviceRow is a program at a port, or one without.
type serviceRow struct {
	Port, Proto        string
	Name, Sub, Version string
	Likely             bool   // the program at the port follows from the port alone
	Older              bool   // Version is installed, and what runs is older
	Place              string // the file, when no package brought the program
	NoPackage          bool
	Reach, If          string // who gets there, and on which condition
	Icon, Class        string
	reach              string // the value of the filter
	User               string
	Restart, Gone      bool
	Waits              string // what starts it, when it does not run now
	turn               int
}

// reachLooks are the sign and the colour of who gets to a port. The words are in core, where the
// report about a machine takes them too.
func reachLooks(x core.PortReach) (icon, class string) {
	switch x {
	case core.PortInternet:
		return "globe", "r-inet"
	case core.PortNetwork, core.PortSome:
		return "net", "r-net"
	case core.PortSelf:
		return "lock", "r-self"
	}
	return "info", "r-self"
}

var reachFilter = [][2]string{{"inet", "Everybody in the internet"}, {"net", "The whole network"}, {"some", "Some addresses of this machine"}, {"self", "Only this machine"}, {"unknown", "Not known"}}

// rowOfProgram is what a program says about itself.
func rowOfProgram(p model.RunningProgram) serviceRow {
	x := serviceRow{Name: core.Visible(p.Name, 80), Version: core.Visible(p.Version, 80), User: core.Visible(p.Account, 40), Restart: p.Old && !p.Gone, Older: p.OldFile && !p.Gone, Gone: p.Gone, Place: core.Visible(p.Place, 200), NoPackage: p.NoPackage}
	var sub []string
	if p.Package != "" && (p.Package != p.Name || p.ByName) {
		name := core.Visible(p.Package, 80)
		if p.ByName {
			name = "likely from " + name
		}
		sub = append(sub, name)
	}
	if unit := strings.TrimSuffix(p.Unit, ".service"); unit != "" && unit != p.Name && unit != p.Package {
		sub = append(sub, core.Visible(p.Unit, 80))
	}
	if p.With != "" {
		sub = append(sub, "with "+core.Visible(p.With, 40))
	}
	if p.Package == "" && !p.NoPackage {
		sub = append(sub, "package not known")
	}
	x.Sub = strings.Join(sub, ", ")
	if p.Processes == 0 {
		x.Waits = map[model.UseHow]string{model.HowOnDemand: "Starts for each connection", model.HowScheduled: "Started by a timer", model.HowStarts: "Starts with the machine"}[p.Starts]
		x.Waits = cmp.Or(x.Waits, "Does not run now")
	}
	return x
}

// services are the ports of a machine with their programs, those that the most people reach
// first, and the programs that listen nowhere or of which nobody knows a port.
type services struct {
	Ports, Others []serviceRow
	// Hidden is true when this account may not see which programs have a port.
	Hidden bool
}

// servicesOf makes both lists.
func servicesOf(m core.Machine, inv *model.Inventory) services {
	out := services{Hidden: core.PortsHidden(inv)}
	shown := map[*model.RunningProgram]bool{} // programs that stand at a port
	for _, p := range core.PortRows(m, inv) {
		x := serviceRow{Name: "Not known"}
		switch {
		case p.Program != nil:
			x, shown[p.Program] = rowOfProgram(*p.Program), true
			x.Likely = p.Likely
		case p.NoProgram:
			x = serviceRow{Name: "No program of this machine", User: "None"}
		case m.Account() != "root":
			x.Sub = "only root sees it"
		}
		x.Port, x.Proto, x.Reach, x.If, x.reach = itoa(p.Port), core.Visible(p.Proto, 8), p.Words(), p.Unless(), string(p.Reach)
		x.Icon, x.Class = reachLooks(p.Reach)
		out.Ports = append(out.Ports, x)
	}

	if k := inv.Kernel; k != nil && k.Release != "" {
		x := serviceRow{Name: "Linux kernel", Version: core.Visible(k.Release, 80), User: "root"}
		if n := len(k.Loaded); n > 0 {
			x.Sub = count(n, "part", "parts") + " loaded"
		}
		if k.OfHost { // a container has none of its own
			x.Sub = "of the machine that this container is on"
		}
		out.Others = append(out.Others, x)
	}
	for i, p := range inv.Programs {
		if shown[&inv.Programs[i]] {
			continue
		}
		x := rowOfProgram(p)
		if x.turn = 1 + btoi(p.Processes == 0); p.PortsHidden {
			x.Sub = strings.TrimPrefix(x.Sub+", port not known", ", ")
		}
		out.Others = append(out.Others, x)
	}
	slices.SortStableFunc(out.Others, func(a, b serviceRow) int { return a.turn - b.turn }) // those that run now come first
	return out
}

func (s *Server) machineServices(w http.ResponseWriter, r *Request) error {
	top, err := s.machineTopOf(r, tabServices)
	if err != nil {
		return err
	}
	page := &machineServicesPage{machineTop: top}
	page.Open, page.Shut = openHere(top.have.Conditions)
	grounds := core.Grounds{At: top.have.At, Tried: top.have.Tried}
	page.Tried = triedRows(r.Now, grounds.All(), "")
	title := top.Name + ", services"
	inv := top.have.Inventory
	if !top.have.Measured || inv == nil {
		page.Start = top.notSeen()
		return s.Render(w, r, http.StatusOK, "machine-services", title, page)
	}
	q, err := readTabQuery(r, "q", "reach")
	if err != nil {
		return err
	}
	for _, v := range q["reach"] {
		if !slices.ContainsFunc(reachFilter, func(c [2]string) bool { return c[0] == v }) {
			return core.Invalidf("reach", "There is no %q to filter by.", core.Visible(v, 40))
		}
	}
	things, err := s.opts.Services.Vulnerabilities.OnMachine(r.Context(), r.Principal, top.ID)
	if err != nil {
		return err
	}
	find := strings.ToLower(q.Get("q"))
	fits := func(x serviceRow) bool {
		return (find == "" || strings.Contains(strings.ToLower(x.Port+" "+x.Name+" "+x.Sub+" "+x.Version+" "+x.User), find)) && (len(q["reach"]) == 0 || slices.Contains(q["reach"], x.reach))
	}
	all := servicesOf(top.machine, inv)
	page.Head = "Without a port"
	if all.Hidden {
		page.Head = "Programs"
	}
	var there [][2]string
	for _, c := range reachFilter {
		if slices.ContainsFunc(all.Ports, func(x serviceRow) bool { return x.reach == c[0] }) || slices.Contains(q["reach"], c[0]) {
			there = append(there, c)
		}
	}
	for _, x := range all.Ports {
		if fits(x) {
			page.Ports = append(page.Ports, x)
		}
	}
	if len(q["reach"]) == 0 { // what listens nowhere is reached by nobody
		for _, x := range all.Others {
			if x.Name == "Linux kernel" {
				x.Restart = things.Kernel == core.FixRestart
			}
			if fits(x) {
				page.Others = append(page.Others, x)
			}
		}
	}
	here := listQuery{path: top.Href + tabServices, q: q}
	page.Filters = Filters{Action: here.path, Clear: here.path, Find: &Find{Name: "q", Value: q.Get("q")}}
	if len(there) > 1 || len(q["reach"]) > 0 {
		page.Filters.Groups = []FilterGroup{here.group("Who can reach it", "reach", there...)}
		page.Filters.Tokens = here.tokens(page.Filters.Groups)
		page.Filters.N = len(page.Filters.Tokens)
	}
	switch {
	case len(page.Ports)+len(page.Others) > 0:
	case len(q) > 0:
		page.Nothing = here.path
	case top.machine.Kind == core.AccessRootfs:
		page.Start = &Empty{Icon: "info", Head: "Nothing runs on a mounted disk"}
	default:
		page.Start = &Empty{Icon: "info", Head: "No program was seen"}
	}
	page.restart(inv, things.Kernel == core.FixRestart)
	if !inv.Complete || len(inv.NotKnown) > 0 {
		for _, x := range inv.NotKnown {
			page.Holes += sentence(core.Visible(strings.TrimSuffix(x, "."), 300)) + ". "
		}
		page.Holes = cmp.Or(strings.TrimSpace(page.Holes), "Not everything that runs could be seen.")
		if all.Hidden && top.machine.Kind == core.AccessSSH && top.machine.Account() != "root" {
			if page.Holes += " Only the user root sees all of them."; r.Principal.Roles.Has(core.RoleOperator) {
				page.SeeAll = top.Href + "/edit#muser"
			}
		}
	}
	return s.Render(w, r, http.StatusOK, "machine-services", title, page)
}

// restart says what still runs from before an update, with the command.
func (page *machineServicesPage) restart(inv *model.Inventory, kernel bool) {
	if kernel {
		c := newCommand("sudo reboot")
		page.Restart = &Result{Icon: "restart", Lead: "Restart the machine", Text: "A newer kernel is installed, and the old one still runs."}
		page.Command = &c
		return
	}
	var names, gone []string
	var old []core.RestartProgram
	for _, p := range inv.Programs {
		name := core.Visible(p.Name, 60)
		switch {
		case p.Gone && !slices.Contains(gone, name):
			gone = append(gone, name)
		case p.Old && !p.Gone:
			if old = append(old, core.RestartProgram{Name: name, Unit: p.Unit}); !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(gone) > 0 {
		page.Gone = &Result{Icon: "alert", Lead: "The file of " + someNames(gone, 3) + " is gone", Text: plural(len(gone), "It still runs, and a restart would stop it.", "They still run, and a restart would stop them.")}
	}
	if len(names) == 0 {
		return
	}
	plan := core.PlanRestart(old)
	page.Restart = &Result{Icon: "restart", Lead: "Restart " + someNames(names, 3), Text: plural(len(names), "It still runs", "They still run") + " from before an update."}
	switch {
	case plan.Command() != "":
		c := newCommand(plan.Command())
		page.Command, page.Left = &c, leftToRestart(plan)
	case len(plan.Machine) > 0: // there is nothing smaller
		c := newCommand("sudo reboot")
		page.Command = &c
		if page.Restart.Lead = "Restart the machine"; len(plan.Loose) == 0 {
			page.Restart.Text = "Still from before an update: " + someNames(names, 3) + "."
		} else {
			page.Left = leftToRestart(core.RestartPlan{Loose: plan.Loose})
		}
	}
}

// leftToRestart says what the command above it does not restart, and what does.
func leftToRestart(plan core.RestartPlan) string {
	var out []string
	if n := plan.Machine; len(n) > 0 {
		out = append(out, "Restart the machine for "+someNames(visible(n), 3)+".")
	}
	if n := plan.Loose; len(n) > 0 {
		out = append(out, "No service starts "+someNames(visible(n), 3)+", so restart "+plural(len(n), "it", "them")+" by hand.")
	}
	return strings.Join(out, " ")
}

func visible(names []string) []string {
	out := make([]string, len(names))
	for i, x := range names {
		out[i] = core.Visible(x, 60)
	}
	return out
}
