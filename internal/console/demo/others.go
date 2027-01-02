package demo

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// ---------- discovery ----------

type discoveries struct {
	core.UnimplementedDiscoveries
	services
}

func (w *World) addDiscoveries() {
	hale, okafor := w.person("j.hale"), w.person("m.okafor")
	run := func(network string, ports []int, by core.Actor, started time.Time, total, reached, found, fresh int, state core.DiscoveryState) string {
		d := core.Discovery{ID: ID("discovery", network+started.Format(time.DateOnly)), Network: network, Ports: ports, State: state, RequestedBy: by, Total: total, Done: reached, Found: found, New: fresh, CreatedAt: started, StartedAt: started, FinishedAt: started.Add(core.DiscoveryTime(reached, len(ports)))}
		w.discoveries = append(w.discoveries, d)
		return d.ID
	}
	id := run("10.20.1.0/24", []int{22}, hale, at(2026, 12, 25, 7, 31), 254, 254, 7, 3, core.DiscoveryCompleted)
	seen := at(2026, 12, 25, 7, 31)
	for _, name := range []string{"web-01", "web-02", "web-03", "web-04"} {
		m := w.byName(name)
		r := m.Ref()
		w.hosts[id] = append(w.hosts[id], core.DiscoveredHost{DiscoveryID: id, Address: m.address, Name: name + ".example.internal", OpenPorts: []int{22}, Machine: &r, SeenAt: seen})
	}
	w.hosts[id] = append(w.hosts[id], core.DiscoveredHost{DiscoveryID: id, Address: "10.20.1.40", Name: "web-canary-01.example.internal", OpenPorts: []int{22}, SeenAt: seen},
		core.DiscoveredHost{DiscoveryID: id, Address: "10.20.1.77", OpenPorts: []int{22}, SeenAt: seen}, core.DiscoveredHost{DiscoveryID: id, Address: "10.20.1.130", Name: "jenkins-old.example.internal", OpenPorts: []int{22}, SeenAt: seen})
	old := run("10.20.2.0/24", []int{22}, hale, at(2026, 12, 11, 9, 14), 254, 254, 2, 0, core.DiscoveryCompleted)
	for _, name := range []string{"media-01", "media-02"} {
		m := w.byName(name)
		r := m.Ref()
		w.hosts[old] = append(w.hosts[old], core.DiscoveredHost{DiscoveryID: old, Address: m.address, Name: name + ".example.internal", OpenPorts: []int{22}, Machine: &r, SeenAt: at(2026, 12, 11, 9, 14)})
	}
	run("192.168.8.0/24", []int{22}, okafor, at(2026, 12, 2, 15, 40), 254, 254, 9, 0, core.DiscoveryCompleted)
	run("10.20.0.0/20", []int{22, 80, 443}, okafor, at(2026, 12, 2, 15, 31), 4094, 1204, 31, 0, core.DiscoveryCancelled)
	w.leftOut = []core.LeftOutAddress{{Address: "192.168.8.9", Name: "printer-2nd-floor.example.internal", By: okafor, At: at(2026, 12, 2, 15, 52)}, {Address: "192.168.8.31", By: okafor, At: at(2026, 12, 2, 15, 52)}}
	for i := len(w.discoveries) - 2; i < len(w.discoveries); i++ {
		w.fillDiscovery(&w.discoveries[i])
	}
	w.addDevices()
}

// fillDiscovery gives a search as many answers as it has counted: first the
// machines of the estate on its network, then addresses that nobody knows.
func (w *World) fillDiscovery(d *core.Discovery) {
	network := netip.MustParsePrefix(d.Network)
	known := map[netip.Addr]bool{}
	for _, m := range w.machines {
		a, err := netip.ParseAddr(m.address)
		if err != nil || !network.Contains(a) || len(known) == d.Found {
			continue
		}
		known[a] = true
		r := m.Ref()
		w.hosts[d.ID] = append(w.hosts[d.ID], core.DiscoveredHost{DiscoveryID: d.ID, Address: m.address, Name: m.Name + ".example.internal", OpenPorts: d.Ports[:1], Machine: &r, SeenAt: d.StartedAt})
	}
	for a := network.Addr().Next(); len(w.hosts[d.ID]) < d.Found; a = a.Next() {
		if last := a.As4()[3]; last%7 != 3 || known[a] {
			continue
		}
		w.hosts[d.ID] = append(w.hosts[d.ID], core.DiscoveredHost{DiscoveryID: d.ID, Address: a.String(), OpenPorts: d.Ports[len(d.Ports)-1:], SeenAt: d.StartedAt})
		d.New++
	}
}

func (s discoveries) Networks(ctx context.Context, p core.Principal) ([]string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	if w.opts.Size == Small || w.opts.Size == Empty { // the configuration names none
		return []string{}, nil
	}
	return []string{"10.20.0.0/16", "10.50.3.0/24", "192.168.8.0/24"}, nil
}

func (s discoveries) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Discovery], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Discovery]{}, err
	}
	w.goOnSearching()
	return page("discoveries", w.discoveries, pg)
}

// goOnSearching moves a running search on, a quarter for each look at it.
func (w *World) goOnSearching() {
	for i := range w.discoveries {
		d := &w.discoveries[i]
		if d.State != core.DiscoveryRunning {
			continue
		}
		d.Done = min(d.Total, d.Done+max(1, d.Total/4))
		// Three addresses answer, and one of them is known.
		prefix := d.Network[:strings.LastIndex(d.Network, ".")+1]
		var found []core.DiscoveredHost
		for i, last := range []string{"40", "77", "11"} {
			if d.Done >= d.Total*(i+1)/4 {
				h := core.DiscoveredHost{DiscoveryID: d.ID, Address: prefix + last, OpenPorts: firstPort(d.Ports), SeenAt: w.now()}
				if i == 0 {
					h.Name = "web-canary-01.example.internal"
				}
				for _, m := range w.machines {
					if m.address == h.Address {
						r := m.Ref()
						h.Machine = &r
					}
				}
				found = append(found, h)
			}
		}
		w.hosts[d.ID], d.Found, d.New = found, len(found), 0
		for _, h := range found {
			d.New += btoi(h.Machine == nil)
		}
		if d.Done == d.Total {
			d.State, d.Step, d.FinishedAt = core.DiscoveryCompleted, "", d.StartedAt.Add(core.DiscoveryTime(d.Total, len(d.Ports)))
		}
	}
}

func firstPort(ports []int) []int {
	if len(ports) == 0 {
		return []int{22}
	}
	return ports[:1]
}

func (s discoveries) Get(ctx context.Context, p core.Principal, id string) (core.Discovery, error) {
	w, done := s.open(ctx)
	defer done()
	w.goOnSearching()
	i, err := find(w.discoveries, "search", func(d core.Discovery) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Discovery{}, err
	}
	return w.discoveries[i], nil
}

func (s discoveries) Hosts(ctx context.Context, p core.Principal, id string, pg core.Page) (core.List[core.DiscoveredHost], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.DiscoveredHost]{}, err
	}
	hosts := slices.Clone(w.hosts[id])
	for i := range hosts {
		hosts[i] = whole(hosts[i])
		hosts[i].LeftOut = slices.ContainsFunc(w.leftOut, func(x core.LeftOutAddress) bool { return x.Address == hosts[i].Address })
	}
	return page("hosts", hosts, pg)
}

func (s discoveries) LeftOut(ctx context.Context, p core.Principal) ([]core.LeftOutAddress, error) {
	w, done := s.open(ctx)
	defer done()
	return slices.Clone(w.leftOut), p.Require(core.RoleOperator)
}

func (s discoveries) LeaveOut(ctx context.Context, p core.Principal, id string, addresses []string) (int, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return 0, err
	}
	n := 0
	for _, a := range addresses {
		i := slices.IndexFunc(w.hosts[id], func(h core.DiscoveredHost) bool { return h.Address == a })
		if i < 0 {
			return 0, core.Invalidf("addresses", "This search has not found %s.", core.Visible(a, 60))
		}
		if !slices.ContainsFunc(w.leftOut, func(x core.LeftOutAddress) bool { return x.Address == a }) {
			w.leftOut = append(w.leftOut, core.LeftOutAddress{Address: a, Name: w.hosts[id][i].Name, By: p.Actor(), At: w.now()})
			n++
		}
	}
	slices.SortFunc(w.leftOut, func(a, b core.LeftOutAddress) int {
		return netip.MustParseAddr(a.Address).Compare(netip.MustParseAddr(b.Address))
	})
	return n, nil
}

func (s discoveries) TakeBack(ctx context.Context, p core.Principal, address string) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	before := len(w.leftOut)
	if w.leftOut = slices.DeleteFunc(w.leftOut, func(x core.LeftOutAddress) bool { return x.Address == address }); len(w.leftOut) == before {
		return gone("address that is left out")
	}
	return nil
}

func (s discoveries) Start(ctx context.Context, p core.Principal, in core.NewDiscovery) (core.Discovery, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Discovery{}, err
	}
	if err := w.halted(); err != nil {
		return core.Discovery{}, err
	}
	if in.Network == "" && strings.EqualFold(in.Name, "Office floor") {
		in.Network = "10.50.3.0/24"
	}
	network, err := netip.ParsePrefix(strings.TrimSpace(in.Network))
	allowed := err == nil && slices.ContainsFunc([]string{"10.20.0.0/16", "10.50.3.0/24", "192.168.8.0/24"}, func(n string) bool {
		x := netip.MustParsePrefix(n)
		return x.Contains(network.Addr()) && network.Bits() >= x.Bits()
	})
	switch {
	case !allowed:
		return core.Discovery{}, core.Invalidf("network", "Name a network, or a part of one, that the configuration allows, for example 10.20.1.0/24.")
	case 1<<(32-network.Bits()) > core.MaxDiscoveryAddresses:
		return core.Discovery{}, core.Invalidf("network", "One search covers at most a /20. Name a part of this network.")
	}
	d := core.Discovery{ID: core.NewID(), Network: network.Masked().String(), Ports: in.Ports, State: core.DiscoveryRunning, RequestedBy: p.Actor(), Total: max(1, 1<<(32-network.Bits())-2), CreatedAt: w.now(), StartedAt: w.now()}
	d.DiscoveryDetails = core.DiscoveryDetails{Name: d.Network, Profile: core.CareCareful, Step: core.DiscoveryFinding, Ping: true, Rules: 14, Seconds: int(core.DiscoveryTime(d.Total, len(d.Ports)).Seconds())}
	for _, x := range w.leftOut {
		if network.Contains(netip.MustParseAddr(x.Address)) {
			d.LeftOutByPerson, d.LeftOut, d.Total = d.LeftOutByPerson+1, d.LeftOut+1, max(1, d.Total-1)
		}
	}
	if len(d.Ports) == 0 {
		d.Ports = []int{}
	}
	w.discoveries = append([]core.Discovery{d}, w.discoveries...)
	w.record(p, "discovery.start", "discovery", d.ID, d.Network, nil)
	return d, nil
}

func (s discoveries) Cancel(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.discoveries, "search", func(d core.Discovery) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	if w.discoveries[i].State.Ended() {
		return core.Conflictf("This search has ended already.")
	}
	w.discoveries[i].State, w.discoveries[i].FinishedAt = core.DiscoveryCancelled, w.now()
	return nil
}

// ---------- destinations ----------

type destinations struct {
	core.UnimplementedDestinations
	services
}

func (s destinations) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Destination], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.Destination]{}, err
	}
	return page("destinations", w.destinations, pg)
}

func (s destinations) Get(ctx context.Context, p core.Principal, id string) (core.Destination, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return core.Destination{}, err
	}
	return w.destinations[i], nil
}

func (s destinations) Save(ctx context.Context, p core.Principal, in core.DestinationInput) (core.Destination, error) {
	w, done := s.open(ctx)
	defer done()
	defer clear(in.Secret)
	d := in.Destination
	if err := p.Require(core.RoleAdmin); err != nil {
		return d, err
	}
	i := slices.IndexFunc(w.destinations, func(x core.Destination) bool { return x.ID == d.ID })
	var old core.Destination
	if d.ID != "" && i >= 0 {
		old = w.destinations[i]
		d.Kind = old.Kind
	}
	if err := checkDestination(&d, old, in.Secret); err != nil {
		return d, err
	}
	d.HasSecret = old.HasSecret || len(in.Secret) > 0
	if d.CreatedBy, d.CreatedAt = p.Actor(), w.now(); old.ID != "" {
		d.CreatedBy, d.CreatedAt = old.CreatedBy, old.CreatedAt
	}
	w.record(p, "destination.save", "destination", d.ID, d.Name, nil)
	return put(w, &w.destinations, "destination", d, func(x *core.Destination) *string { return &x.ID }, func(x core.Destination) string { return x.Name })
}

func (s destinations) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return err
	}
	w.record(p, "destination.delete", "destination", id, w.destinations[i].Name, nil)
	return drop(&w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
}

func (s destinations) Test(ctx context.Context, p core.Principal, id string) (core.Delivery, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return core.Delivery{}, err
	}
	w.record(p, "destination.test", "destination", id, w.destinations[i].Name, nil)
	return w.test(i), nil
}

func (s destinations) Health(ctx context.Context, p core.Principal, id string) (h core.DestinationHealth, err error) {
	w, done := s.open(ctx)
	defer done()
	if _, err = find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id }); cmp.Or(p.Require(core.RoleAdmin), err) != nil {
		return h, cmp.Or(p.Require(core.RoleAdmin), err)
	}
	over := false                    // one that arrived ends the trouble of those before it
	for _, d := range w.deliveries { // the newest first
		if d.DestinationID != id {
			continue
		}
		h.Any = true
		switch {
		case d.State == core.DeliveryDelivered:
			if !over {
				h.LastDelivered = d.DeliveredAt
			}
			over = true
			continue
		case d.State == core.DeliveryPending && d.Attempts == 0:
			continue
		case !over:
			h.FailingSince, h.Error = d.CreatedAt, cmp.Or(h.Error, d.LastError)
		}
		if d.State == core.DeliveryPending {
			if h.Waiting++; h.NextTry.IsZero() || d.NextAttemptAt.Before(h.NextTry) {
				h.NextTry = d.NextAttemptAt
			}
		}
	}
	return h, nil
}

func (s destinations) Deliveries(ctx context.Context, p core.Principal, destinationID string, pg core.Page) (core.List[core.Delivery], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.Delivery]{}, err
	}
	var out []core.Delivery
	for _, d := range w.deliveries {
		if destinationID == "" || d.DestinationID == destinationID {
			out = append(out, d)
		}
	}
	return page("deliveries", out, pg)
}
