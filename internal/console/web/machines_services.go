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
	Nothing string
	Start   *Empty
	// Restart is what has to start again, and Command does it.
	Restart *Result
	Command *Command
	Holes   string
	// Open is what flaws need and is there, and Shut the rest of what was asked.
	Open, Shut []openRow
	// Tried are the real tests of the last good scan.
	Tried []TriedRow
}

func (machineServicesPage) Place() string { return "/machines" }

// serviceRow is a program at a port, or one without.
type serviceRow struct {
	Port, Proto         string
	Name, Sub, Version  string
	Place               string // the file, when no package brought the program
	Reach, Icon, Class  string
	reach               string // the value of the filter
	User                string
	Restart             bool
	Waits               string // what starts it, when it does not run now
	width, number, turn int
}

// reachWords say who gets to a port. Nobody has looked at a firewall.
func reachWords(reach model.Reach, internet bool, ports []model.OpenPort) (text, icon, class, value string, width int) {
	switch {
	case reach == model.ReachAll && internet:
		return "Everybody in the internet", "globe", "r-inet", "inet", 4
	case reach == model.ReachAll:
		return "The whole network", "net", "r-net", "net", 3
	case reach == model.ReachSome:
		var on []string
		for _, p := range ports {
			if !model.Loopback(p.Address) && !slices.Contains(on, p.Address) {
				on = append(on, p.Address)
			}
		}
		text := "Who reaches " + core.Visible(on[0], 50)
		if len(on) > 1 {
			text = "Who reaches one of " + count(len(on), "address", "addresses")
		}
		return text, "net", "r-net", "some", 2
	case reach == model.ReachLocal:
		return "Only this machine", "lock", "r-self", "self", 0
	}
	return "Not known", "info", "r-self", "unknown", 1
}

var reachFilter = [][2]string{{"inet", "Everybody in the internet"}, {"net", "The whole network"}, {"some", "Some addresses of this machine"}, {"self", "Only this machine"}, {"unknown", "Not known"}}

// rowOfProgram is what a program says about itself.
func rowOfProgram(p model.RunningProgram) serviceRow {
	x := serviceRow{Name: core.Visible(p.Name, 80), Version: core.Visible(p.Version, 80), User: core.Visible(p.Account, 40), Restart: p.Old, Place: core.Visible(p.Place, 200)}
	var sub []string
	if p.Package != "" && p.Package != p.Name {
		sub = append(sub, core.Visible(p.Package, 80))
	}
	if unit := strings.TrimSuffix(p.Unit, ".service"); unit != "" && unit != p.Name && unit != p.Package {
		sub = append(sub, core.Visible(p.Unit, 80))
	}
	if p.With != "" {
		sub = append(sub, "with "+core.Visible(p.With, 40))
	}
	if p.Package == "" && p.Place == "" {
		sub = append(sub, "package not known")
	}
	x.Sub = strings.Join(sub, ", ")
	if p.Processes == 0 {
		x.Waits = map[model.UseHow]string{model.HowOnDemand: "Starts for each connection", model.HowScheduled: "Started by a timer", model.HowStarts: "Starts with the machine"}[p.Starts]
		x.Waits = cmp.Or(x.Waits, "Does not run now")
	}
	return x
}

// portsOf are the open ports with their programs, those that the most people reach first. A
// program that listens on two addresses of one port has one row.
func portsOf(inv *model.Inventory) []serviceRow { return portRows(inv, false) }

func portRows(inv *model.Inventory, internet bool) []serviceRow {
	var out []serviceRow
	add := func(p model.RunningProgram, known bool) {
		type port struct {
			proto  string
			number int
		}
		var order []port
		at := map[port][]model.OpenPort{}
		for _, o := range p.Ports {
			k := port{o.Proto, o.Port}
			if at[k] == nil {
				order = append(order, k)
			}
			at[k] = append(at[k], o)
		}
		for _, k := range order {
			x := serviceRow{Name: "Not known", Sub: "this account may not see it"}
			if known {
				x = rowOfProgram(p)
			}
			x.Port, x.Proto, x.number = itoa(k.number), core.Visible(k.proto, 8), k.number
			x.Reach, x.Icon, x.Class, x.reach, x.width = reachWords(model.ReachOf(at[k]), internet, at[k])
			out = append(out, x)
		}
	}
	for _, p := range inv.Programs {
		add(p, true)
	}
	add(model.RunningProgram{Ports: inv.Ports}, false)
	slices.SortStableFunc(out, func(a, b serviceRow) int {
		return cmp.Or(b.width-a.width, a.number-b.number, strings.Compare(a.Proto, b.Proto), strings.Compare(a.Name, b.Name))
	})
	return out
}

// withoutPort are the programs that listen nowhere. Those that run now come first.
func withoutPort(inv *model.Inventory) []serviceRow {
	var out []serviceRow
	if k := inv.Kernel; k != nil && k.Release != "" {
		x := serviceRow{Name: "Linux kernel", Version: core.Visible(k.Release, 80), User: "root"}
		if n := len(k.Loaded); n > 0 {
			x.Sub = count(n, "part", "parts") + " loaded"
		}
		if k.OfHost { // a container has none of its own
			x.Sub = "of the machine that this container is on"
		}
		out = append(out, x)
	}
	for _, p := range inv.Programs {
		if len(p.Ports) == 0 {
			x := rowOfProgram(p)
			x.turn = 1 + btoi(p.Processes == 0)
			out = append(out, x)
		}
	}
	slices.SortStableFunc(out, func(a, b serviceRow) int { return a.turn - b.turn })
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
	all := portRows(inv, top.machine.Internet == core.ReachYes)
	var there [][2]string
	for _, c := range reachFilter {
		if slices.ContainsFunc(all, func(x serviceRow) bool { return x.reach == c[0] }) || slices.Contains(q["reach"], c[0]) {
			there = append(there, c)
		}
	}
	for _, x := range all {
		if fits(x) {
			page.Ports = append(page.Ports, x)
		}
	}
	if len(q["reach"]) == 0 { // what listens nowhere is reached by nobody
		for _, x := range withoutPort(inv) {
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
	if !inv.Complete {
		page.Holes = "This list has holes."
		for _, x := range inv.NotKnown {
			page.Holes += " " + sentence(core.Visible(strings.TrimSuffix(x, "."), 300)) + "."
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
	var names, units []string
	for _, p := range inv.Programs {
		if !p.Old || slices.Contains(names, p.Name) {
			continue
		}
		names = append(names, p.Name)
		if p.Unit != "" && core.UnitOK(p.Unit) && !slices.Contains(units, p.Unit) {
			units = append(units, p.Unit)
		}
	}
	if len(names) == 0 {
		return
	}
	for i := range names {
		names[i] = core.Visible(names[i], 60)
	}
	page.Restart = &Result{Icon: "restart", Lead: "Restart " + someNames(names, 3), Text: plural(len(names), "It still runs", "They still run") + " from before an update."}
	if len(units) > 0 {
		c := newCommand("sudo systemctl restart " + strings.Join(units, " "))
		page.Command = &c
	}
}
