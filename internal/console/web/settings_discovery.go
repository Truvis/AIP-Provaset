package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Settings, Discovery: what answers in the networks that the configuration names, and is no
// machine of the console yet. Nothing here logs in anywhere.

// discoveryPage is the data of settings-discovery.html.
type discoveryPage struct {
	Form *Form
	// Off is set without a network in the configuration, with the lines that name one.
	Off *Command
	// New are addresses that nobody has added, over all networks, NewTotal how many there are.
	New      []foundRow
	NewTotal int
	Foot     PageOf
	Networks []networkRow
	// All is set when one button can search every network as a whole.
	All     bool
	Running bool
	Ports   Field
	// Left are addresses that no search tries, Earlier the searches of before.
	Left    []leftRow
	Earlier []pastSearch
}

type leftRow struct{ Address, Name, Since, By string }

// networkRow is a network of the configuration with what its last search has found.
type networkRow struct {
	Name, Network, Last, Href string
	// Lists is set for a network that nothing is ever sent to. It has no button.
	Lists bool
	named string // the name as the configuration and the searches have it, "" without one
	// Found has a small box for each address that answered: what is known first.
	Known, New int
	Boxes      []bool
	More       int
	Searched   bool
	Running    *Result
	// Value is what the form sends. Part is the field for a part of a network that is too
	// large for one search.
	ID, Value string
	Part      *Field
	Hours     string
}

type pastSearch struct{ Href, Where, When, By, Result string }

// foundRow is an address that answered.
type foundRow struct {
	Search, Address, Name, Ports, Looks, Seen string
	Machine, Href                             string // set when it is in the list
	// SSH is set when it can be added here. Add leads to "Add a machine" for all others, and is
	// "" for what nobody should knock at.
	SSH bool
	Add string
}

const (
	foundRows = 10  // new addresses on a page
	foundMost = 40  // boxes in the line of a network
	earlier   = 100 // searches that the page looks through for the last one of each network
)

func portList(ports []int) string {
	var out []string
	for _, p := range ports {
		out = append(out, itoa(p))
	}
	return strings.Join(out, ", ")
}

// roughly is a duration as somebody would say it.
func roughly(d time.Duration) string {
	switch {
	case d < 20*time.Second:
		return "about 10 seconds"
	case d < 45*time.Second:
		return "about half a minute"
	case d < 90*time.Second:
		return "about a minute"
	}
	return "about " + num(int(d.Round(time.Minute)/time.Minute)) + " minutes"
}

// deviceKinds are the kinds of a device as people call them.
var deviceKinds = map[string]string{"server": "Server", "computer": "Computer", "virtualisation": "Virtual machine host", "management": "Management board", "printer": "Printer", "camera": "Camera", "phone": "Phone", "network": "Network device",
	"firewall": "Firewall", "storage": "Storage", "power": "Power supply", "industrial": "Machine control"}

// looksLike says what an address seems to be: what it says about itself, or nothing.
func looksLike(h core.DiscoveredHost) string {
	kind, product := cmp.Or(deviceKinds[h.Kind.Text], sentence(core.Visible(h.Kind.Text, 40))), core.Visible(h.Product.Text, 60)
	switch {
	case product != "" && kind != "":
		return product + ", " + strings.ToLower(kind)
	case product+kind != "":
		return product + kind
	case slices.Contains(h.OpenPorts, 22) && !slices.Contains(h.OpenPorts, 3389):
		return "Answers on SSH"
	}
	return ""
}

func newFoundRow(r *Request, h core.DiscoveredHost) foundRow {
	row := foundRow{Search: h.DiscoveryID, Address: core.Visible(h.Address, 60), Name: core.Visible(h.Name, 253), Ports: portList(h.OpenPorts), Looks: looksLike(h), Seen: sentence(moment(r.Now, h.SeenAt))}
	if _, row.SSH = sshPort(h); !row.SSH {
		row.Add = addHref(h)
	}
	if h.Machine != nil {
		row.Machine, row.Href = core.Visible(h.Machine.Name, core.MaxMachineName), machineHref(h.Machine.ID)
	}
	return row
}

func (s *Server) discoveryShow(w http.ResponseWriter, r *Request) error {
	return s.discoveryForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) discoveryForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, discoveries := r.Context(), r.Principal, s.opts.Services.Discoveries
	networks, err := discoveries.NamedNetworks(ctx, p)
	if err != nil {
		return err
	}
	networks = slices.DeleteFunc(networks, func(n core.SearchNetwork) bool { return n.Network == "" })
	page := discoveryPage{Form: form}
	config := newCommand("network:\n  discovery_networks:\n    - 10.20.0.0/16\n    - 192.168.8.0/24")
	if s.opts.Deployed {
		config = newCommand("PROVASET_FIND_IN=10.20.0.0/16 192.168.8.0/24")
	}
	if page.Off = &config; len(networks) == 0 {
		return s.Render(w, r, status, "settings-discovery", "Discovery", page)
	}
	page.Off = nil
	list, err := discoveries.List(ctx, p, core.Page{Limit: earlier})
	if err != nil {
		return err
	}
	// The last search that has looked at an address knows best what is there. What an older
	// one has found and a newer one of the same ports did not meet again is gone.
	fresh, seen := []foundRow{}, map[string]bool{}
	type search struct {
		core.Discovery
		in *networkRow
	}
	var done []search
	looked := func(in *networkRow, where string, ports []int) bool {
		p, err := netip.ParsePrefix(where)
		return slices.ContainsFunc(done, func(d search) bool {
			q, bad := netip.ParsePrefix(d.Network)
			return err == nil && bad == nil && d.in == in && q.Contains(p.Addr()) && q.Bits() <= p.Bits() && !slices.ContainsFunc(ports, func(x int) bool { return !slices.Contains(d.Ports, x) })
		})
	}
	for i, n := range networks {
		x := networkRow{Name: core.Visible(n.Name, 60), Network: core.Visible(n.Network, 60), ID: "part" + itoa(i), Value: n.Network, Hours: core.Visible(n.Hours, 80), Lists: n.Profile == core.CareListsOnly, named: realName(n.Name, n.Network)}
		if x.named == "" {
			x.Name = ""
		}
		if n.TooLarge && !x.Lists {
			id := x.ID
			if prefix, err := netip.ParsePrefix(n.Network); err == nil {
				form.Set(id, suggestedPart(prefix, list.Items))
			}
			f := form.Field(Field{ID: id, Label: "Part of " + x.Network, InputClass: "mono", Plain: true, MaxLength: 60, Hint: "At most a /20 at a time"})
			if form.Get("net") == n.Network {
				form.Name(id, "network", "the network")
				f.Error = form.Error(id)
			}
			x.Part = &f
		}
		page.All = page.All || !n.TooLarge && !x.Lists
		page.Networks = append(page.Networks, x)
	}
	for _, d := range list.Items {
		page.Running = page.Running || !d.State.Ended()
		page.Earlier = append(page.Earlier, newPastSearch(r.Now, d))
		row := rowOfSearch(page.Networks, d)
		if row == nil {
			continue
		}
		if !d.State.Ended() {
			if row.Running == nil {
				row.Running = searchRuns(d)
			}
			row.Href = "/settings/discovery/" + d.ID
			continue
		}
		if d.StartedAt.IsZero() {
			continue
		}
		if !row.Searched {
			row.Searched, row.Last = true, sentence(momentIn(r.Now, cmp.Or(d.FinishedAt, d.CreatedAt)))
			if row.Href == "" {
				row.Href = "/settings/discovery/" + d.ID
			}
		}
		if looked(row, d.Network, d.Ports) || d.Found == 0 {
			if d.State == core.DiscoveryCompleted {
				done = append(done, search{d, row})
			}
			continue
		}
		hosts, err := s.searchHosts(ctx, r, d.ID)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			if looked(row, h.Address+map[bool]string{true: "/128", false: "/32"}[strings.Contains(h.Address, ":")], d.Ports) {
				continue
			}
			at := row.Value + " " + row.named + " " + h.Address // the same address in two networks is two
			if seen[at] {
				continue
			}
			seen[at] = true
			switch {
			case h.LeftOut:
			case h.Machine != nil:
				row.Known++
			default:
				row.New++
				fresh = append(fresh, newFoundRow(r, h))
			}
		}
		if d.State == core.DiscoveryCompleted {
			done = append(done, search{d, row})
		}
	}
	for i := range page.Networks {
		x := &page.Networks[i]
		for k := range min(x.Known+x.New, foundMost) {
			x.Boxes = append(x.Boxes, k < x.Known)
		}
		x.More = max(0, x.Known+x.New-foundMost)
	}
	at := pageNumber(r.URL.Query())
	page.NewTotal = len(fresh)
	from := min((at-1)*foundRows, len(fresh))
	page.New = fresh[from:min(from+foundRows, len(fresh))]
	page.Foot = listQuery{path: "/settings/discovery", q: r.URL.Query()}.pageOf(at, foundRows, len(page.New), len(fresh))
	form.Name("ports", "ports", "the ports")
	page.Ports = form.Field(Field{ID: "ports", Label: "Ports", InputClass: "mono", Plain: true, MaxLength: 100, Placeholder: "The usual ones", Hint: "At most " + itoa(core.MaxDiscoveryPorts) + ", with a comma between them"})
	left, err := discoveries.LeftOut(ctx, p)
	if err != nil {
		return err
	}
	for _, x := range left {
		page.Left = append(page.Left, leftRow{Address: core.Visible(x.Address, 60), Name: core.Visible(x.Name, 253), Since: dayAndMonth(r.Now, x.At), By: core.Visible(x.By.Public(), 60)})
	}
	page.Earlier = page.Earlier[:min(len(page.Earlier), 20)]
	return s.Render(w, r, status, "settings-discovery", titleOf(form, "Discovery"), page)
}

// realName is the name that somebody gave to a network, "" when it has only its addresses.
func realName(name, network string) string {
	if name == network {
		return ""
	}
	return name
}

// rowOfSearch finds the network that a search belongs to: the smallest one around it. The name
// counts only when the search had one: a network can get its name later, and keeps what was
// found before.
func rowOfSearch(rows []networkRow, d core.Discovery) *networkRow {
	where, err := netip.ParsePrefix(d.Network)
	if err != nil {
		return nil
	}
	best, bits := -1, -1
	for i, x := range rows {
		if name := realName(d.Name, d.Network); name != "" && x.named != "" && name != x.named {
			continue
		}
		if p, err := netip.ParsePrefix(x.Value); err == nil && p.Contains(where.Addr()) && p.Bits() <= where.Bits() && p.Bits() > bits {
			best, bits = i, p.Bits()
		}
	}
	if best < 0 {
		return nil
	}
	return &rows[best]
}

// searchRuns says how far a search is.
func searchRuns(d core.Discovery) *Result {
	x := &Result{Icon: "scans", Lead: "Searching " + core.Visible(d.Network, 60), Bar: true, Follow: true, Percent: 100 * d.Done / max(d.Total, 1), Text: num(d.Done) + " of " + count(d.Total, "address", "addresses") + ", " + num(d.Found) + " answered"}
	if d.State == core.DiscoveryQueued {
		x.Text = "It waits for its turn"
	} else if left := core.DiscoveryTime(d.Total-d.Done, max(len(d.Ports), 1)); left > 0 {
		x.Text += ", " + roughly(left) + " left"
	}
	return x
}

// searchEnded are the words for the end of a search.
func searchEnded(d core.Discovery) string {
	tried := num(d.Done) + " of " + num(d.Total) + " tried"
	switch d.State {
	case core.DiscoveryQueued:
		return "Waits"
	case core.DiscoveryRunning:
		return "Runs, " + tried
	case core.DiscoveryCancelled:
		return "Stopped, " + tried
	case core.DiscoveryInterrupted:
		return "Interrupted, " + tried
	case core.DiscoveryFailed:
		return "Failed"
	}
	return num(d.Found) + " of " + num(d.Total) + " answered"
}

func newPastSearch(now time.Time, d core.Discovery) pastSearch {
	return pastSearch{Href: "/settings/discovery/" + d.ID, Where: core.Visible(d.Network, 60), When: sentence(moment(now, d.CreatedAt)), By: core.Visible(d.RequestedBy.Public(), 60), Result: searchEnded(d)}
}

// suggestedPart is the part that was searched last, or the first /24.
func suggestedPart(network netip.Prefix, earlier []core.Discovery) string {
	for _, d := range earlier {
		if x, err := netip.ParsePrefix(d.Network); err == nil && network.Contains(x.Addr()) && x.Bits() >= network.Bits() {
			return x.String()
		}
	}
	bits := 24
	if network.Addr().Is6() {
		bits = 116
	}
	return netip.PrefixFrom(network.Addr(), max(bits, network.Bits())).String()
}

// discoveryStart searches one network, or each that can be searched as a whole.
func (s *Server) discoveryStart(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, discoveries := r.Context(), r.Principal, s.opts.Services.Discoveries
	networks, err := discoveries.NamedNetworks(ctx, p)
	if err != nil {
		return err
	}
	var problems core.Problems
	var ports []int
	for x := range strings.FieldsFuncSeq(form.Get("ports"), func(c rune) bool { return c == ',' || c == ';' || c == ' ' }) {
		n, err := strconv.Atoi(x)
		if err != nil || n < 1 || n > 65535 {
			problems.Addf("ports", "%s is no port. A port is a number from 1 to 65535.", core.Visible(x, 20))
		} else if !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
	}
	if len(ports) > core.MaxDiscoveryPorts {
		problems.Addf("ports", "One search tries at most %d ports.", core.MaxDiscoveryPorts)
	}
	var in []core.NewDiscovery
	all := form.Is("net", "all")
	for i, n := range networks {
		switch {
		case n.Network == "":
		case form.Is("net", n.Network):
			x := core.NewDiscovery{Network: n.Network, Name: n.Name, Ports: ports}
			if part, there := form.Values["part"+itoa(i)]; there && n.TooLarge {
				if x.Network = strings.TrimSpace(strings.Join(part, "")); x.Network == "" {
					problems.Addf("network", "Name a part of this network, for example its first /24.")
				}
			}
			in = append(in, x)
		case all && !n.TooLarge && n.Profile != core.CareListsOnly:
			in = append(in, core.NewDiscovery{Network: n.Network, Name: n.Name, Ports: ports})
		}
	}
	if len(in) == 0 && all {
		return s.Done(w, r, "/settings/discovery", Flash{Stop: true, Lead: "No network can be searched as a whole", Text: "Name a part of one."})
	}
	if len(in) == 0 {
		in = append(in, core.NewDiscovery{Network: form.Get("net"), Ports: ports}) // the service says what is wrong with it
	}
	form.Lead = "The search was not started."
	err = problems.Err()
	var last core.Discovery
	var not []string // what was not started, each with its reason
	started := 0
	for _, x := range in {
		if err != nil {
			break
		}
		d, problem := discoveries.Start(ctx, p, x)
		switch e := core.AsError(problem); {
		case problem == nil:
			last, started = d, started+1
		case len(in) > 1 && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict): // the others can still be searched
			not = append(not, core.Visible(cmp.Or(realName(x.Name, x.Network), x.Network), 60)+": "+e.Message)
		default:
			err = problem
		}
	}
	if len(not) > 0 && err == nil {
		f := Flash{Stop: started == 0, Lead: plural(started, "1 network is searched", "%s networks are searched"), Text: "Not started: " + strings.Join(not, " ")}
		if started == 0 {
			f.Lead = "The search was not started"
		}
		return s.Done(w, r, "/settings/discovery", f)
	}
	if form.Refuse(err) {
		return s.discoveryForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	if started == 1 {
		SeeOther(w, r, "/settings/discovery/"+last.ID)
		return nil
	}
	SeeOther(w, r, "/settings/discovery")
	return nil
}

// ---------- one search ----------

// networkSearch is the data of settings-search.html: a search that runs, or its result.
type networkSearch struct {
	ID, Title, Sub string
	Running, Stop  *Result
	Fresh          []foundRow
	Known, Out     []foundRow
	NotTried       string
}

func (networkSearch) Place() string { return "/settings/discovery" }
func (networkSearch) Alone() bool   { return true }

func (s *Server) searchHosts(ctx context.Context, r *Request, id string) ([]core.DiscoveredHost, error) {
	return everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.DiscoveredHost], error) {
		return s.opts.Services.Discoveries.Hosts(ctx, r.Principal, id, page)
	}, core.MaxDiscoveryAddresses)
}

func (s *Server) discoveryRun(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx := r.Context()
	d, err := s.opts.Services.Discoveries.Get(ctx, r.Principal, id)
	if err != nil {
		return err
	}
	hosts, err := s.searchHosts(ctx, r, id)
	if err != nil {
		return err
	}
	page := networkSearch{ID: id, Title: core.Visible(d.Network, 60), Sub: sentence(momentIn(r.Now, d.CreatedAt)) + ", " + core.Visible(d.RequestedBy.Public(), 60)}
	for _, h := range hosts {
		switch row := newFoundRow(r, h); {
		case h.LeftOut:
			page.Out = append(page.Out, row)
		case h.Machine != nil:
			page.Known = append(page.Known, row)
		default:
			page.Fresh = append(page.Fresh, row)
		}
	}
	if len(d.Ports) > 0 {
		page.Sub += ", " + plural(len(d.Ports), "port ", "ports ") + portList(d.Ports)
	}
	if d.LeftOutByPerson > 0 {
		page.NotTried = plural(d.LeftOutByPerson, "1 address was left out", "%s addresses were left out")
	}
	tried := num(d.Done) + " of " + count(d.Total, "address", "addresses") + " tried"
	switch {
	case !d.State.Ended():
		page.Running = searchRuns(d)
	case d.State == core.DiscoveryCancelled:
		page.Stop = &Result{Icon: "stop", Lead: "The search was stopped", Text: tried}
	case d.State == core.DiscoveryInterrupted:
		page.Stop = &Result{Icon: "alert", Lead: "The search was interrupted", Text: tried}
	case d.State == core.DiscoveryFailed:
		page.Stop = &Result{Icon: "alert", Lead: "The search has failed", Text: core.Visible(sentence(d.Error), 300)}
	default:
		page.Sub += ". " + searchEnded(d)
	}
	return s.Render(w, r, http.StatusOK, "settings-search", "Discovery, "+page.Title, page)
}

// discoveryLeave leaves the picked addresses out of every later search.
func (s *Server) discoveryLeave(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	back := "/settings/discovery/" + id
	if len(form.Values["addr"]) == 0 {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "Choose an address first"})
	}
	n, err := s.opts.Services.Discoveries.LeaveOut(r.Context(), r.Principal, id, form.Values["addr"])
	if err != nil {
		return err
	}
	return s.Done(w, r, back, Flash{Lead: plural(n, "1 address is left out from now on", "%s addresses are left out from now on"), Text: "No search tries it any more."})
}

// discoveryTakeBack ends that for one address.
func (s *Server) discoveryTakeBack(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	address := form.Get("addr")
	err = s.opts.Services.Discoveries.TakeBack(r.Context(), r.Principal, address)
	if errors.Is(err, core.ErrNotFound) {
		return s.Done(w, r, "/settings/discovery", Flash{Stop: true, Lead: "This address is not left out"})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/discovery", Flash{Lead: core.Visible(address, 60) + " is searched again"})
}

func (s *Server) discoveryCancel(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Discoveries.Cancel(r.Context(), r.Principal, id); err != nil && !errors.Is(err, core.ErrConflict) {
		return err
	}
	SeeOther(w, r, "/settings/discovery/"+id)
	return nil
}

// ---------- what was found becomes a machine ----------

// foundPage is the data of settings-found.html.
type foundPage struct {
	ID, Title, Button string
	Form              *Form
	Rows              []foundAdd
	// Other are picked addresses that do not answer on SSH. Each has its own way.
	Other   []foundRow
	Fields  map[string]Field
	NoLogin bool
}

func (foundPage) Place() string { return "/settings/discovery" }
func (foundPage) Alone() bool   { return true }

// foundAdd is an address that becomes a machine. Over says how the console gets in there.
type foundAdd struct {
	Address, Over string
	Name          Field
}

// sshPort is the port on which a device speaks SSH: one that has greeted with it, or one of the
// two that are used for it. Any other open port is that of another program, and nothing is ever
// sent to one of those: behind port 502 stands the control of a machine.
func sshPort(h core.DiscoveredHost) (port int, answers bool) {
	var ports []int
	for _, a := range h.Answers {
		if a.Service == "ssh" {
			ports = append(ports, a.Port)
		}
	}
	for _, x := range h.Programs {
		if x.Service == "ssh" {
			ports = append(ports, x.Port)
		}
	}
	if !industrial(h) {
		for _, usual := range []int{22, 2222} {
			if slices.Contains(h.OpenPorts, usual) {
				ports = append(ports, usual)
			}
		}
	}
	switch {
	case len(ports) == 0:
		return 0, false
	case slices.Contains(ports, 22):
		return 22, true
	}
	return ports[0], true
}

// industrial reports whether a device is the control of a machine. Nobody knocks there again.
func industrial(h core.DiscoveredHost) bool {
	return h.Kind.Text == "industrial" || h.Ending == "industrial"
}

// addHref leads to "Add a machine" with what is known about a device that does not speak SSH. It
// is "" for the control of a machine.
func addHref(h core.DiscoveredHost) string {
	if industrial(h) {
		return ""
	}
	q := url.Values{"addr": {h.Address}}
	if name := core.Visible(cutZone(h.Name), core.MaxMachineName); name != "" {
		q.Set("mname", name)
	}
	host := h.Address
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	for _, x := range []struct {
		port int
		url  string
	}{{443, "https://" + host + "/"}, {8443, "https://" + host + ":8443/"}, {80, "http://" + host + "/"}, {8080, "http://" + host + ":8080/"}} {
		if slices.Contains(h.OpenPorts, x.port) {
			q.Set("kind", "web")
			q.Set("url", x.url)
			break
		}
	}
	return address("/machines/new", q)
}

// discoveryAdd asks for what the picked machines have in common, and stores them when that
// was answered.
func (s *Server) discoveryAdd(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	hosts, err := s.searchHosts(r.Context(), r, id)
	if err != nil {
		return err
	}
	var in []core.NewMachine
	page := foundPage{ID: id, Form: form}
	picked := form.Values["addr"]
	if form.Is("do", "all") {
		for _, h := range hosts {
			if h.Machine == nil && !h.LeftOut {
				picked = append(picked, h.Address)
			}
		}
	}
	names := form.Values["name"]
	for i, address := range picked {
		at := slices.IndexFunc(hosts, func(h core.DiscoveredHost) bool { return h.Address == address })
		if at < 0 {
			return core.Invalidf("addr", "The search has not found %s.", core.Visible(address, 100))
		}
		if hosts[at].Machine != nil || slices.ContainsFunc(in, func(m core.NewMachine) bool { return m.Address == address }) {
			continue
		}
		port, answers := sshPort(hosts[at])
		if !answers {
			page.Other = append(page.Other, newFoundRow(r, hosts[at]))
			continue
		}
		name := core.Visible(cutZone(hosts[at].Name), core.MaxMachineName)
		if len(names) == len(picked) { // the form sends one for each address that it has
			name = strings.TrimSpace(names[i])
		}
		in = append(in, core.NewMachine{Kind: core.AccessSSH, Address: address, Port: port, Name: name, User: form.Get("user"), Owner: form.Get("owner"), Tags: splitTags(form.Get("tags")), CredentialID: form.Get("login")})
		shown := core.Visible(address, 60)
		page.Rows = append(page.Rows, foundAdd{Address: shown, Over: "Linux over SSH, port " + itoa(port), Name: Field{ID: "n" + itoa(i), Name: "name", Type: "text", Label: "Name of " + shown, Value: name, Placeholder: shown, MaxLength: core.MaxMachineName}})
	}
	switch {
	case len(in) > 0:
	case len(page.Other) == 1 && page.Other[0].Add != "":
		SeeOther(w, r, page.Other[0].Add)
		return nil
	case len(page.Other) > 0:
		return s.Done(w, r, "/settings/discovery/"+id, Flash{Stop: true, Lead: plural(len(page.Other), "It does not answer on SSH", "None of them answers on SSH"), Text: "Add it on its own line."})
	default:
		return s.Done(w, r, "/settings/discovery/"+id, Flash{Stop: true, Lead: "Choose an address first"})
	}
	status := http.StatusOK
	if form.Is("do", "store") {
		form.Lead = "Nothing was added."
		n, err := s.opts.Services.Machines.CreateMany(r.Context(), r.Principal, in)
		if !form.Refuse(err) {
			if err != nil {
				return err
			}
			return s.Done(w, r, "/settings/logins/host-keys", Flash{Lead: plural(n, "1 machine was added", "%s machines were added"), Text: plural(n, "Confirm its host key, then it can be scanned.", "Confirm their host keys, then they can be scanned.")})
		}
		status = http.StatusBadRequest
	}
	if err := s.foundFields(r, form, &page); err != nil {
		return err
	}
	return s.Render(w, r, status, "settings-found", titleOf(form, page.Title), page)
}

// cutZone takes the first part of a name of a name server, "web-canary-01".
func cutZone(name string) string {
	first, _, _ := strings.Cut(name, ".")
	return first
}

func (s *Server) foundFields(r *Request, form *Form, page *foundPage) error {
	ctx := r.Context()
	page.Title = "Add " + count(len(page.Rows), "machine", "machines")
	if page.Button = "Add"; len(page.Rows) == 1 {
		page.Title = "Add " + page.Rows[0].Address
	}
	form.Set("user", core.DefaultSSHUser)
	form.Name("user", "user", "the account")
	form.Name("login", "credential_id", "the login")
	form.Name("owner", "owner", "the owner")
	form.Name("tags", "tags", "the tags")
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return err
	}
	options := append(keyOptions(keys), Option{Text: "None, choose it later"})
	if page.NoLogin = len(keys) == 0; !page.NoLogin {
		most := slices.MaxFunc(keys, func(a, b core.Credential) int { return cmp.Compare(a.Machines, b.Machines) })
		form.Set("login", most.ID)
	}
	owners, err := s.ownerNames(ctx, r)
	if err != nil {
		return err
	}
	page.Fields = fieldsOf(form, Field{ID: "login", Label: "Login", Type: "select", Options: options}, Field{ID: "user", Label: "Account on the machines", InputClass: "mono", Plain: true, MaxLength: 32},
		Field{ID: "owner", Label: "Owner", MaxLength: core.MaxOwner, Suggest: owners, Autocomplete: "off"}, Field{ID: "tags", Label: "Tags", Placeholder: "web, shop", Autocomplete: "off"})
	return nil
}
