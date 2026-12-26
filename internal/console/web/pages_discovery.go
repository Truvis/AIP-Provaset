package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// discoveryPage is the data of pages/discovery.html.
type discoveryPage struct {
	Form     *Form
	Networks []networkChoice
	Ports    []portBox
	Other    Field
	Takes    string
	Earlier  []earlierSearch
	Pager    Pager
	// LeftOut are the addresses that no search tries.
	LeftOut []leftOutRow
}

type leftOutRow struct{ Address, Name, Since, By string }

// networkChoice is a network of the configuration. Part is the field for a
// part of it, for one that is too large for a search.
type networkChoice struct {
	Network, Size string
	ID            string
	On            bool
	Error         string
	Part          *Field
}

type portBox struct {
	core.DiscoveryPort
	On bool
}

type earlierSearch struct {
	core.Discovery
	Started string
	Where   string
	Tried   string
	How     string // when it did not end well
}

func portList(ports []int, and bool) string {
	var out []string
	for _, p := range ports {
		out = append(out, itoa(p))
	}
	if and {
		return joinWords(out)
	}
	return strings.Join(out, ", ")
}

// addressesOf is how many addresses a network has that a machine can have.
func addressesOf(p netip.Prefix) (n int, words string) {
	bits := p.Addr().BitLen() - p.Bits()
	switch {
	case bits > 30:
		return 1 << 30, "more than a billion addresses"
	case bits > 1 && p.Addr().Is4():
		n = 1<<bits - 2
	default:
		n = 1 << bits
	}
	return n, count(n, "address", "addresses")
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

func (s *Server) discoveryShow(w http.ResponseWriter, r *Request) error {
	return s.discoveryForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) discoveryForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	ctx, p, discoveries := r.Context(), r.Principal, s.opts.Services.Discoveries
	networks, err := discoveries.Networks(ctx, p)
	if err != nil {
		return err
	}
	if len(networks) == 0 {
		return s.Render(w, r, http.StatusOK, "discovery-off", "Discovery", newCommand("network:\n  discovery_networks:\n    - 10.20.0.0/16\n    - 192.168.8.0/24"))
	}
	earlier, err := discoveries.List(ctx, p, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 20})
	if err != nil {
		return err
	}
	page := discoveryPage{Form: form, Takes: "A /24 with one port takes " + roughly(core.DiscoveryTime(254, 1)) + ", a /20 " + roughly(core.DiscoveryTime(4094, 1)) + ". Each port more adds a third of that. The rate is limited."}
	chosen := form.Get("net")
	if !contains(networks, chosen) {
		chosen = networks[0]
	}
	for i, network := range networks {
		x := networkChoice{Network: core.Visible(network, 60), ID: "net" + itoa(i), On: network == chosen}
		prefix, err := netip.ParsePrefix(network)
		n := 0
		if err == nil {
			n, x.Size = addressesOf(prefix)
		}
		id := x.ID
		if n > core.MaxDiscoveryAddresses {
			id = "part" + itoa(i)
			form.Set(id, suggestedPart(prefix, earlier.Items))
		}
		if x.On { // the problem of a network belongs to the chosen one
			form.Name(id, "network", "the network")
			x.Error = form.Error(id)
		}
		if id != x.ID {
			f := form.Field(Field{ID: id, Label: "Part to search", InputClass: "mono mid2", Plain: true, MaxLength: 60, Hint: "This network is larger than a /20, the most that one search covers. Name a part of it"})
			x.Part, x.Error = &f, ""
		}
		page.Networks = append(page.Networks, x)
	}
	for _, x := range core.DiscoveryPorts() {
		_, sent := form.Values["net"]
		page.Ports = append(page.Ports, portBox{x, form.Is("port", itoa(x.Port)) || !sent && x.Default})
	}
	form.Name("other", "ports", "the ports")
	page.Other = form.Field(Field{ID: "other", Label: "Other ports", InputClass: "mono mid2", Plain: true, InputMode: "numeric", MaxLength: 100, Hint: "Numbers, separated by commas. At most " + itoa(core.MaxDiscoveryPorts) + " ports in all"})
	for _, d := range earlier.Items {
		row := earlierSearch{Discovery: d, Started: day(r.Now, d.CreatedAt) + ", " + d.CreatedAt.UTC().Format("15:04"), Where: core.Visible(d.Network, 60), Tried: portList(d.Ports, false)}
		switch d.State {
		case core.DiscoveryQueued:
			row.How = "Waiting"
		case core.DiscoveryRunning:
			row.How = "Running, " + num(d.Done) + " of " + num(d.Total)
		case core.DiscoveryCancelled:
			row.How = "Stopped after " + count(d.Done, "address", "addresses")
		case core.DiscoveryInterrupted:
			row.How = "Interrupted after " + count(d.Done, "address", "addresses")
		case core.DiscoveryFailed:
			row.How = "Failed"
		}
		page.Earlier = append(page.Earlier, row)
	}
	page.Pager = newPager(r, len(page.Earlier), earlier.Next, "")
	left, err := discoveries.LeftOut(ctx, p)
	if err != nil {
		return err
	}
	for _, x := range left {
		page.LeftOut = append(page.LeftOut, leftOutRow{Address: core.Visible(x.Address, 60), Name: core.Visible(x.Name, 253), Since: day(r.Now, x.At), By: core.Visible(x.By.Public(), 60)})
	}
	return s.Render(w, r, status, "discovery", titleOf(form, "Discovery"), page)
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

func (s *Server) discoveryStart(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, discoveries := r.Context(), r.Principal, s.opts.Services.Discoveries
	networks, err := discoveries.Networks(ctx, p)
	if err != nil {
		return err
	}
	in := core.NewDiscovery{Network: form.Get("net")}
	if i := slices.Index(networks, in.Network); i >= 0 {
		if part, there := form.Values["part"+itoa(i)]; there {
			in.Network = strings.TrimSpace(strings.Join(part, ""))
		}
	}
	var problems core.Problems
	for _, x := range append(slices.Clone(form.Values["port"]), strings.FieldsFunc(form.Get("other"), func(c rune) bool { return c == ',' || c == ';' || c == ' ' })...) {
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil || n < 1 || n > 65535 {
			problems.Addf("ports", "%s is no port. A port is a number from 1 to 65535.", core.Visible(x, 20))
			continue
		}
		if !slices.Contains(in.Ports, n) {
			in.Ports = append(in.Ports, n)
		}
	}
	switch {
	case len(in.Ports) == 0:
		problems.Addf("ports", "Choose at least one port.")
	case len(in.Ports) > core.MaxDiscoveryPorts:
		problems.Addf("ports", "One search tries at most %d ports.", core.MaxDiscoveryPorts)
	}
	if in.Network == "" {
		problems.Addf("network", "Name a part of this network, for example its first /24.")
	}
	form.Lead = "The search was not started."
	err = problems.Err()
	var d core.Discovery
	if err == nil {
		d, err = discoveries.Start(ctx, p, in)
	}
	if form.Refuse(err) {
		return s.discoveryForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	SeeOther(w, r, "/discovery/"+d.ID)
	return nil
}

// networkSearchPage is the data of pages/discovery-run.html: a search that runs, or
// its result.
type networkSearchPage struct {
	core.Discovery
	Title, Lead string
	Running     bool
	Live        bool // the last answer to a page that waits
	Work        *Work
	Stopped     *Flash
	Fresh       []foundRow
	Known       []foundRow
	Few         []foundRow // the known ones, when nothing is new
	Out         []foundRow // left out since then
	// NotTried says how many addresses the search did not try, because somebody had
	// left them out.
	NotTried string
	Answered string
}

func (networkSearchPage) Place() string { return "/discovery" }

type foundRow struct {
	Address, Name string
	Open          string
	Seen          string
	Host          Host
}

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
	page := networkSearchPage{Discovery: d, Running: !d.State.Ended()}
	network := core.Visible(d.Network, 60)
	for _, h := range hosts {
		row := foundRow{Address: core.Visible(h.Address, 60), Name: core.Visible(h.Name, 253), Open: portList(h.OpenPorts, false), Seen: sentence(moment(r.Now, h.SeenAt))}
		if h.LeftOut {
			page.Out = append(page.Out, row)
			continue
		}
		if h.Machine == nil {
			page.Fresh = append(page.Fresh, row)
			continue
		}
		row.Host = newHost(h.Machine.Name, machineHref(h.Machine.ID))
		page.Known = append(page.Known, row)
	}
	if d.LeftOutByPerson > 0 {
		page.NotTried = plural(d.LeftOutByPerson, "1 address was not tried, because somebody has left it out.", "%s addresses were not tried, because somebody has left them out.")
	}
	fresh, known, out := len(page.Fresh), len(page.Known), len(page.Out)
	ports := plural(len(d.Ports), "port ", "ports ") + portList(d.Ports, true)
	if page.Running {
		page.Title = "Looking for machines on " + network
		page.Lead = sentence(ports) + ", started " + clock(r.Now, d.CreatedAt) + " by " + core.Visible(d.RequestedBy.Public(), 60) + "."
		page.Work = &Work{ID: "state", Running: true, Lead: num(d.Done) + " of " + count(d.Total, "address is done", "addresses are done"), Done: d.Done, Total: d.Total, Label: "Addresses done", Reload: "/discovery/" + id, Stop: "/discovery/" + id + "/cancel", StopText: "Stop"}
		page.Work.Text = num(fresh+known+out) + " answered, " + plural(fresh, "1 of them is new to you.", "%s of them are new to you.")
		if d.State == core.DiscoveryQueued {
			page.Work.Text = "It waits for its turn."
		} else if left := core.DiscoveryTime(d.Total-d.Done, len(d.Ports)); left > 0 {
			page.Work.Text += " " + sentence(roughly(left)) + " are left."
			if strings.HasSuffix(roughly(left), " minute") {
				page.Work.Text = strings.TrimSuffix(page.Work.Text, " are left.") + " is left."
			}
		}
		return s.Render(w, r, http.StatusOK, "discovery-run", "Discovery is running", page)
	}
	if live(r) { // the page that waited gets its last answer
		page.Live, page.Title = true, "Looking for machines on "+network
		page.Work = &Work{ID: "state", Lead: "The search is done.", Text: num(d.Done) + " of " + count(d.Total, "address was", "addresses were") + " tried.", Done: d.Done, Total: d.Total, Label: "Addresses done"}
		return s.Render(w, r, http.StatusOK, "discovery-run", "Discovery is done", page)
	}
	finished := "Finished " + strings.Replace(clock(r.Now, d.FinishedAt), " at ", ", ", 1)
	if d.FinishedAt.IsZero() {
		finished = "Finished"
	}
	switch d.State {
	case core.DiscoveryCancelled:
		page.Stopped = &Flash{Stop: true, Lead: "The search was stopped.", Text: num(d.Done) + " of " + count(d.Total, "address was", "addresses were") + " tried. What it found until then stands here."}
		finished = "Stopped" + strings.TrimPrefix(finished, "Finished")
	case core.DiscoveryInterrupted:
		page.Stopped = &Flash{Stop: true, Lead: "The search was interrupted.", Text: "The console was stopped while it ran. " + num(d.Done) + " of " + count(d.Total, "address was", "addresses were") + " tried. Search again to finish it."}
		finished = "Interrupted" + strings.TrimPrefix(finished, "Finished")
	case core.DiscoveryFailed:
		page.Stopped = &Flash{Stop: true, Lead: "The search has failed.", Text: core.Visible(sentence(d.Error), 300)}
		finished = "Failed" + strings.TrimPrefix(finished, "Finished")
	default:
		if t := d.FinishedAt.Sub(d.StartedAt); !d.StartedAt.IsZero() && t > 0 {
			finished += ", after " + longDuration(t)
		}
	}
	title := "Discovery"
	if fresh > 0 {
		page.Title = plural(fresh, "1 new machine on ", "%s new machines on ") + network
		page.Lead = num(fresh+known+out) + " of " + count(d.Total, "address", "addresses") + " answered. " + plural(known, "1 is in your list. ", "%s are in your list. ") + finished + "."
		title += ", " + count(fresh, "new machine", "new machines")
	} else {
		page.Title, title = "Nothing new on "+network, title+", nothing new"
		page.Lead = count(d.Total, "address", "addresses") + ", " + ports + ", " + strings.ToLower(finished[:1]) + finished[1:] + "."
		switch {
		case out > 0:
			page.Answered = count(known+out, "address", "addresses") + " answered, and " + plural(out, "1 of them is left out", "%s of them are left out")
		case known == 0:
			page.Answered = "No address answered"
		case known == 1:
			page.Answered = "1 address answered, and it is in your list"
		case known == 2:
			page.Answered = "2 addresses answered, and both are in your list"
		default:
			page.Answered = num(known) + " addresses answered, and all are in your list"
		}
		if known <= 3 {
			page.Few, page.Known = page.Known, nil
		}
	}
	return s.Render(w, r, http.StatusOK, "discovery-run", title, page)
}

// clock is a time in a sentence: "today at 07:55 UTC".
func clock(now, t time.Time) string {
	if days(now, t) == 0 {
		return "today at " + t.UTC().Format("15:04") + " UTC"
	}
	return longDay(t) + " at " + t.UTC().Format("15:04") + " UTC"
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
	back := "/discovery/" + id
	if len(form.Values["addr"]) == 0 {
		return s.Done(w, r, back, Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the addresses that you mean."})
	}
	n, err := s.opts.Services.Discoveries.LeaveOut(r.Context(), r.Principal, id, form.Values["addr"])
	if err != nil {
		return err
	}
	return s.Done(w, r, back, Flash{Lead: plural(n, "1 address is left out from now on.", "%s addresses are left out from now on."), Text: "No search tries to connect there any more. The page Discovery lists them and takes each one back."})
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
		return s.Done(w, r, "/discovery", Flash{Stop: true, Lead: "This address is not left out.", Text: "Somebody may have taken it back already."})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/discovery", Flash{Lead: core.Visible(address, 60) + " is searched again.", Text: "The next search of its network tries to connect there."})
}

func (s *Server) discoveryCancel(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.Discoveries.Cancel(r.Context(), r.Principal, id); err != nil && !errors.Is(err, core.ErrConflict) {
		return err
	}
	SeeOther(w, r, "/discovery/"+id)
	return nil
}

// foundPage is the data of pages/discovery-add.html.
type foundPage struct {
	ID     string
	Form   *Form
	N      int
	All    string // "all three"
	Rows   []foundAdd
	User   Field
	Key    *Field
	Owner  Field
	Tags   Field
	Button string
}

func (foundPage) Place() string { return "/discovery" }

type foundAdd struct {
	Address, ID, Name string
	Port              int
	// Silent is set when no port for SSH answered there.
	Silent bool
}

// sshPort is the port that a machine is reached at: the one that answered. Web
// ports are none.
func sshPort(open []int) (port int, answered bool) {
	switch {
	case slices.Contains(open, 22):
		return 22, true
	case slices.Contains(open, 2222):
		return 2222, true
	}
	for _, p := range open {
		if !slices.Contains([]int{80, 443, 8080, 8443}, p) {
			return p, true
		}
	}
	return 22, false
}

// discoveryAdd asks for what the picked machines have in common, and stores
// them when that was answered.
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
	for i, address := range form.Values["addr"] {
		at := slices.IndexFunc(hosts, func(h core.DiscoveredHost) bool { return h.Address == address })
		if at < 0 {
			return core.Invalidf("addr", "The search has not found %s.", core.Visible(address, 100))
		}
		if hosts[at].Machine != nil || slices.ContainsFunc(in, func(m core.NewMachine) bool { return m.Address == address }) {
			continue
		}
		port, answered := sshPort(hosts[at].OpenPorts)
		name := core.Visible(cutZone(hosts[at].Name), core.MaxMachineName)
		if names := form.Values["name"]; len(names) == len(form.Values["addr"]) {
			name = strings.TrimSpace(names[i])
		}
		in = append(in, core.NewMachine{Kind: core.AccessSSH, Address: address, Port: port, Name: name, User: form.Get("user"), Owner: form.Get("owner"), Tags: splitTags(form.Get("tags")), CredentialID: form.Get("cred")})
		page.Rows = append(page.Rows, foundAdd{Address: core.Visible(address, 60), ID: "n" + itoa(i), Name: name, Port: port, Silent: !answered})
	}
	if len(in) == 0 {
		return s.Done(w, r, "/discovery/"+id, Flash{Stop: true, Lead: "Nothing is selected.", Text: "Tick the addresses that you mean. An address that is in your list already is left out."})
	}
	status := http.StatusOK
	if form.Get("do") == "store" {
		form.Lead = "Nothing was stored."
		n, err := s.opts.Services.Machines.CreateMany(r.Context(), r.Principal, in)
		if !form.Refuse(err) {
			if err != nil {
				return err
			}
			return s.Done(w, r, "/host-keys", Flash{Lead: plural(n, "1 machine was added.", "%s machines were added."), Text: "Nothing is scanned before you approve the keys. Provaset asks the machines for them now, and again every hour when one does not answer."})
		}
		status = http.StatusBadRequest
	}
	if err := s.foundFields(r, form, &page); err != nil {
		return err
	}
	return s.Render(w, r, status, "discovery-add", titleOf(form, page.Button), page)
}

// cutZone takes the first part of a name of a name server, "web-canary-01".
func cutZone(name string) string {
	first, _, _ := strings.Cut(name, ".")
	return first
}

func (s *Server) foundFields(r *Request, form *Form, page *foundPage) error {
	ctx := r.Context()
	page.N, page.All, page.Button = len(page.Rows), "all "+inWords(len(page.Rows)), "Add "+count(len(page.Rows), "machine", "machines")
	form.Set("user", core.DefaultSSHUser)
	form.Name("user", "user", "the account")
	form.Name("cred", "credential_id", "the key")
	form.Name("owner", "owner", "the owner")
	form.Name("tags", "tags", "the tags")
	keys, err := s.credentialList(ctx, r)
	if err != nil {
		return err
	}
	if len(keys) > 0 {
		most := slices.MaxFunc(keys, func(a, b core.Credential) int { return cmp.Compare(a.Machines, b.Machines) })
		form.Set("cred", most.ID)
		f := form.Field(Field{ID: "cred", Label: "SSH key", Type: "select", Options: append(keyOptions(keys), Option{Text: "None, choose it later"})})
		page.Key = &f
	}
	page.User = form.Field(Field{ID: "user", Label: "Account on the machines", InputClass: "mono", Plain: true, MaxLength: 32})
	page.Tags = form.Field(Field{ID: "tags", Label: "Tags", Hint: "Separated by commas"})
	page.Owner, err = s.ownerInput(ctx, r, form, "owner", "")
	return err
}
