// Package discover finds machines that are not in the list yet
// (docs/CONSOLE.md section 13).
//
// It opens TCP connections to a few ports of each address and closes them
// again. It sends nothing, logs in nowhere and guesses no operating system.
// It searches only networks that the configuration names, at most a /20 in one
// run, and not faster than core.DiscoveryRate connections in a second, so that
// it does not look like an attack and does not fill the tables of a small
// firewall. One run is at work at a time.
package discover

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
)

// Actions in the audit log.
const (
	actionStart  core.Action = "discovery.start"
	actionCancel core.Action = "discovery.cancel"
	actionEnd    core.Action = "discovery.end"
	actionLeave  core.Action = "discovery.leave_out"
	actionBack   core.Action = "discovery.take_back"
)

// maxWaiting is how many runs may wait for their turn.
const maxWaiting = 10

// Options are the parts that the service needs.
type Options struct {
	Store core.Store
	// Dialer is the one for machines, with network.allowed_networks and
	// network.denied_networks.
	Dialer core.Dialer
	// Gate is that of the dialer. Without one nothing is ever stopped.
	Gate *core.Gate
	// Networks is network.discovery_networks. Without one the function is off.
	Networks []netip.Prefix
	Now      func() time.Time
	Log      *slog.Logger
}

// Service is core.Discoveries and, with Worker, the part that searches.
type Service struct {
	core.UnimplementedDiscoveries
	store    core.Store
	dialer   core.Dialer
	gate     *core.Gate
	networks []netip.Prefix
	now      func() time.Time
	log      *slog.Logger

	// Tests replace these.
	rate    int
	timeout time.Duration
	reverse func(ctx context.Context, addr netip.Addr) string
	forward func(ctx context.Context, host string) []netip.Addr

	mu      sync.Mutex
	waiting []string
	running string
	cancel  context.CancelFunc
	wake    chan struct{}
}

var _ core.Discoveries = (*Service)(nil)

// New makes the service. The worker has to run as well.
func New(o Options) *Service {
	s := &Service{store: o.Store, dialer: o.Dialer, gate: o.Gate, networks: o.Networks, now: o.Now, log: o.Log, rate: core.DiscoveryRate, timeout: 2 * time.Second, reverse: reverseName, forward: addressesOf, wake: make(chan struct{}, 1)}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	return s
}

func (s *Service) time() time.Time { return s.now().UTC().Truncate(time.Millisecond) }

func get[T any](ctx context.Context, s *Service, f func(r core.Reader) (T, error)) (out T, err error) {
	err = s.store.View(ctx, func(r core.Reader) (err error) { out, err = f(r); return err })
	return out, err
}

func object(d core.Discovery) core.Object {
	return core.Object{Kind: "discovery", ID: d.ID, Name: d.Network}
}

// reverseName asks the name server for the name of an address.
func reverseName(ctx context.Context, addr netip.Addr) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, addr.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	slices.Sort(names) // the server mixes them at every question
	return names[0]
}

func addressesOf(ctx context.Context, host string) []netip.Addr {
	found, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	return found
}

func (s *Service) Networks(_ context.Context, p core.Principal) ([]string, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	out := []string{}
	for _, n := range s.networks {
		out = append(out, n.String())
	}
	return out, nil
}

func (s *Service) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Discovery], error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Discovery]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.Discovery], error) { return r.Discoveries(ctx, pg) })
}

func (s *Service) Get(ctx context.Context, p core.Principal, id string) (core.Discovery, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Discovery{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.Discovery, error) { return r.Discovery(ctx, id) })
}

func (s *Service) Hosts(ctx context.Context, p core.Principal, id string, pg core.Page) (core.List[core.DiscoveredHost], error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.DiscoveredHost]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.DiscoveredHost], error) {
		if _, err := r.Discovery(ctx, id); err != nil {
			return core.List[core.DiscoveredHost]{}, err
		}
		return r.DiscoveredHosts(ctx, id, pg)
	})
}

// Start puts a run into the queue.
func (s *Service) Start(ctx context.Context, p core.Principal, in core.NewDiscovery) (core.Discovery, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Discovery{}, err
	}
	if len(s.networks) == 0 {
		return core.Discovery{}, &core.Error{Code: core.CodeNotImplemented, Message: "Discovery is switched off. The configuration names no network under network.discovery_networks."}
	}
	var problems core.Problems
	network, err := s.parse(in.Network)
	problems.Add(err)
	ports, err := checkPorts(in.Ports)
	problems.Add(err)
	total, out := 0, 0
	if err == nil && !problems.Has("network") {
		left, err := s.leftOut(ctx)
		if err != nil {
			return core.Discovery{}, err
		}
		if total, out = s.count(network, left); total == 0 && out > 0 {
			problems.Addf("network", "Every address of this network is left out of the searches. Take one back first.")
		} else if total == 0 {
			problems.Addf("network", "The configuration forbids every address of this network. See network.allowed_networks and network.denied_networks.")
		}
	}
	if err := problems.Err(); err != nil {
		return core.Discovery{}, err
	}
	d := core.Discovery{ID: core.NewID(), Network: network.String(), Ports: ports, State: core.DiscoveryQueued, RequestedBy: p.Actor(), Total: total, LeftOut: out, CreatedAt: s.time()}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.gate.Err(); err != nil { // End waits for the lock, so it sees every run that came before
		return core.Discovery{}, err
	}
	if len(s.waiting) >= maxWaiting {
		return core.Discovery{}, core.Conflictf("%d searches are waiting already. Wait until one of them is done.", maxWaiting)
	}
	if err := s.store.Update(ctx, func(tx core.Tx) error {
		if err := tx.InsertDiscovery(ctx, d); err != nil {
			return err
		}
		e := p.Entry(d.CreatedAt, actionStart, object(d))
		e.Details = map[string]string{"network": d.Network, "ports": portList(ports), "addresses": strconv.Itoa(total)}
		return tx.AddAudit(ctx, e)
	}); err != nil {
		return core.Discovery{}, err
	}
	s.waiting = append(s.waiting, d.ID)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return d, nil
}

// leftOut are the addresses that no search tries.
func (s *Service) leftOut(ctx context.Context) (map[netip.Addr]bool, error) {
	list, err := get(ctx, s, func(r core.Reader) ([]core.LeftOutAddress, error) { return r.LeftOutAddresses(ctx) })
	out := make(map[netip.Addr]bool, len(list))
	for _, x := range list {
		if addr, err := netip.ParseAddr(x.Address); err == nil {
			out[addr.Unmap()] = true
		}
	}
	return out, err
}

// count says how many addresses of a network a search tries, and how many it would
// try if nobody had left them out.
func (s *Service) count(network netip.Prefix, left map[netip.Addr]bool) (try, out int) {
	for addr := range s.addresses(network) {
		if left[addr.Unmap()] {
			out++
		} else {
			try++
		}
	}
	return try, out
}

func (s *Service) LeftOut(ctx context.Context, p core.Principal) ([]core.LeftOutAddress, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	return get(ctx, s, func(r core.Reader) ([]core.LeftOutAddress, error) { return r.LeftOutAddresses(ctx) })
}

func (s *Service) LeaveOut(ctx context.Context, p core.Principal, id string, addresses []string) (n int, err error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return 0, err
	}
	if len(addresses) == 0 {
		return 0, core.Invalidf("addresses", "Name at least one address.")
	}
	if len(addresses) > core.MaxDiscoveryAddresses {
		return 0, core.Invalidf("addresses", "At most %d addresses at once.", core.MaxDiscoveryAddresses)
	}
	want := map[string]bool{}
	for _, a := range addresses {
		want[a] = true
	}
	err = s.store.Update(ctx, func(tx core.Tx) error {
		d, err := tx.Discovery(ctx, id)
		if err != nil {
			return err
		}
		now := s.time()
		var list []core.LeftOutAddress
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			hosts, err := tx.DiscoveredHosts(ctx, id, page)
			if err != nil {
				return err
			}
			for _, h := range hosts.Items {
				if want[h.Address] {
					delete(want, h.Address)
					list = append(list, core.LeftOutAddress{Address: h.Address, Name: core.Visible(h.Name, 253), By: p.Actor(), At: now})
				}
			}
			if page.Cursor = hosts.Next; page.Cursor == "" {
				break
			}
		}
		for a := range want { // only what a search has found, so that a list of any length cannot come in here
			return core.Invalidf("addresses", "This search has not found %s.", core.Visible(a, 60))
		}
		there, err := tx.LeftOutAddresses(ctx)
		if err != nil {
			return err
		}
		if len(there)+len(list) > core.MaxLeftOut {
			return core.Conflictf("At most %d addresses can be left out. A smaller part of the network does the same.", core.MaxLeftOut)
		}
		if n, err = tx.LeaveOutAddresses(ctx, list); err != nil || n == 0 {
			return err
		}
		e := p.Entry(now, actionLeave, object(d))
		names := make([]string, 0, 20)
		for _, x := range list[:min(len(list), 20)] {
			names = append(names, x.Address)
		}
		e.Details = map[string]string{"addresses": strings.Join(names, ", "), "number": strconv.Itoa(n)}
		return tx.AddAudit(ctx, e)
	})
	return n, err
}

func (s *Service) TakeBack(ctx context.Context, p core.Principal, address string) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		if err := tx.TakeBackAddress(ctx, address); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionBack, core.Object{Kind: "discovery", Name: core.Visible(address, 60)}))
	})
}

func portList(ports []int) string {
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(ports), " ", ", "), "[]")
}

// parse reads the network of a request. A single address is a network of one.
func (s *Service) parse(text string) (netip.Prefix, error) {
	bad := func(format string, args ...any) (netip.Prefix, error) {
		return netip.Prefix{}, core.Invalidf("network", format, args...)
	}
	text = strings.TrimSpace(text)
	network, err := netip.ParsePrefix(text)
	if err != nil {
		addr, err := netip.ParseAddr(text)
		if err != nil || addr.Zone() != "" {
			return bad("Write a network, for example 10.20.1.0/24, or one address.")
		}
		network = netip.PrefixFrom(addr, addr.BitLen())
	}
	if network.Addr().Is4In6() {
		return bad("Write this network as IPv4.")
	}
	network = network.Masked()
	if !slices.ContainsFunc(s.networks, func(n netip.Prefix) bool {
		return n.Bits() <= network.Bits() && n.Contains(network.Addr())
	}) {
		names := make([]string, len(s.networks))
		for i, n := range s.networks {
			names[i] = n.String()
		}
		return bad("%s is not inside of a network that may be searched: %s.", network, strings.Join(names, ", "))
	}
	if free := network.Addr().BitLen() - network.Bits(); free > 12 {
		return bad("%s is too large. One search covers at most a /%d, which is %d addresses. Name a part of it.", network, network.Addr().BitLen()-12, core.MaxDiscoveryAddresses)
	}
	return network, nil
}

func checkPorts(in []int) ([]int, error) {
	if len(in) == 0 {
		for _, p := range core.DiscoveryPorts() {
			if p.Default {
				in = append(in, p.Port)
			}
		}
	}
	ports := slices.Clone(in)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > core.MaxDiscoveryPorts {
		return nil, core.Invalidf("ports", "One search tries at most %d ports.", core.MaxDiscoveryPorts)
	}
	if ports[0] < 1 || ports[len(ports)-1] > 65535 {
		return nil, core.Invalidf("ports", "A port is a number from 1 to 65535.")
	}
	return ports, nil
}

// addresses goes through the addresses of a network that a machine can have
// and that the configuration does not forbid. The first and the last one of an
// IPv4 network are its own address and the one of all.
func (s *Service) addresses(network netip.Prefix) func(yield func(netip.Addr) bool) {
	return func(yield func(netip.Addr) bool) {
		edges := network.Addr().Is4() && network.Bits() < 31
		for addr := network.Addr(); addr.IsValid() && network.Contains(addr); addr = addr.Next() {
			if edges && (addr == network.Addr() || !network.Contains(addr.Next())) || s.dialer.Allowed(addr) != nil {
				continue
			}
			if !yield(addr) {
				return
			}
		}
	}
}

// Cancel stops a run or takes it out of the queue. What it found so far stays.
func (s *Service) Cancel(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.Update(ctx, func(tx core.Tx) error {
		d, err := tx.Discovery(ctx, id)
		if err != nil {
			return err
		}
		if d.State.Ended() {
			return core.Conflictf("This search has ended already.")
		}
		if d.State = core.DiscoveryCancelled; s.running == id {
			s.cancel() // the worker writes the state with the last numbers
		} else {
			s.waiting = slices.DeleteFunc(s.waiting, func(w string) bool { return w == id })
			d.FinishedAt = s.time()
			if err := tx.UpdateDiscovery(ctx, d); err != nil {
				return err
			}
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionCancel, object(d)))
	})
}

// End is what a stop of everything does to the searches: the one that runs ends
// now, and those that wait do not start. What was found so far stays.
func (s *Service) End(ctx context.Context, p core.Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ended := s.waiting
	s.waiting = nil
	if s.running != "" {
		s.cancel() // the worker writes the state with the last numbers
	}
	if len(ended) == 0 && s.running == "" {
		return nil
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		for _, id := range append(slices.Clone(ended), s.running) {
			if id == "" {
				continue
			}
			d, err := tx.Discovery(ctx, id)
			if err != nil {
				return err
			}
			if d.State.Ended() {
				continue
			}
			d.State = core.DiscoveryCancelled
			if id != s.running {
				d.FinishedAt = s.time()
				if err := tx.UpdateDiscovery(ctx, d); err != nil {
					return err
				}
			}
			if err := tx.AddAudit(ctx, p.Entry(s.time(), actionCancel, object(d))); err != nil {
				return err
			}
		}
		return nil
	})
}
