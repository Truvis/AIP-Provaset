// Package discover finds devices that are not in the list yet and says what
// they are, as far as they tell it (docs/CONSOLE.md section 13,
// docs/PLATFORMS.md section 3.7).
//
// It is the service with the queue, the rights and the store. What is sent to a
// network is decided by package sweep, what is asked by package greet, and what
// an answer means by the signed rules of package recognise. Only networks that
// the configuration names are searched, each with its own profile of care and
// its own hours, and one search is at work at a time. A network marked "lists
// only" never gets a packet.
package discover

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/outside/recognise"
	"provaset/internal/outside/sweep"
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
	Networks []Network
	// Rules returns the rules for recognising devices, nil for none.
	Rules func() *recognise.Rules
	// Keep is how long the record of everything that was sent stays. 0 means
	// for good.
	Keep time.Duration
	Now  func() time.Time
	Log  *slog.Logger
}

// Service is core.Discoveries and, with Worker, the part that searches.
type Service struct {
	core.UnimplementedDiscoveries
	store    core.Store
	dialer   core.Dialer
	gate     *core.Gate
	networks []Network
	rules    func() *recognise.Rules
	keep     time.Duration
	now      func() time.Time
	log      *slog.Logger

	// Tests replace these.
	run      func(ctx context.Context, plan sweep.Plan, o sweep.Options) (sweep.Result, error)
	ping     func() (sweep.Pinger, error)
	segments func() []netip.Prefix
	reverse  func(ctx context.Context, addr netip.Addr) string
	forward  func(ctx context.Context, host string) []netip.Addr

	mu      sync.Mutex
	waiting []waiting
	running string
	cancel  context.CancelFunc
	wake    chan struct{}
}

// waiting is a run in the queue. from is when the hours of its network begin.
type waiting struct {
	id   string
	from time.Time
}

var _ core.Discoveries = (*Service)(nil)

// New makes the service. The worker has to run as well.
func New(o Options) *Service {
	s := &Service{store: o.Store, dialer: o.Dialer, gate: o.Gate, networks: o.Networks, rules: o.Rules, keep: o.Keep, now: o.Now, log: o.Log,
		run: sweep.Run, ping: sweep.OpenPing, segments: ownSegments, reverse: reverseName, forward: addressesOf, wake: make(chan struct{}, 1)}
	if s.rules == nil {
		s.rules = func() *recognise.Rules { return nil }
	}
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

// searchable are the networks that may get packets.
func (s *Service) searchable() []Network {
	return slices.DeleteFunc(slices.Clone(s.networks), func(n Network) bool { return n.Profile == sweep.ListsOnly })
}

func (s *Service) Networks(_ context.Context, p core.Principal) ([]string, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	out := []string{}
	for _, n := range s.searchable() {
		out = append(out, n.Prefix.String())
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
	of, network, err := s.parse(in)
	problems.Add(err)
	ports, err := checkPorts(in.Ports)
	problems.Add(err)
	left, err := s.leftOut(ctx)
	if err != nil {
		return core.Discovery{}, err
	}
	d := core.Discovery{ID: core.NewID(), State: core.DiscoveryQueued, RequestedBy: p.Actor(), CreatedAt: s.time(), Ports: ports}
	if of != nil {
		d.Network, d.Name, d.Profile = network.String(), of.Name, core.CareProfile(of.Profile)
		if s.countOf(&d, of, network, left); d.Total == 0 && d.LeftOutByPerson > 0 {
			problems.Addf("network", "Every address of this network is left out of the searches. Take one back first.")
		} else if d.Total == 0 {
			problems.Addf("network", "The configuration forbids every address of this network. See network.allowed_networks and network.denied_networks.")
		}
		plan := sweep.Plan{Profile: of.Profile, Ports: ports, NoFirewall: of.NoFirewall}
		d.OwnSegment = s.inSegment(network)
		d.Seconds = int(sweep.Estimate(plan, d.Total, d.OwnSegment).Seconds())
		if open, change := of.open(d.CreatedAt); !open {
			d.StartsAt = change.UTC()
		}
	}
	if err := problems.Err(); err != nil {
		return core.Discovery{}, err
	}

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
		e.Details = map[string]string{"network": d.Network, "name": d.Name, "profile": string(d.Profile), "ports": portList(ports), "addresses": strconv.Itoa(d.Total)}
		if len(ports) == 0 {
			e.Details["ports"] = "those of the profile"
		}
		return tx.AddAudit(ctx, e)
	}); err != nil {
		return core.Discovery{}, err
	}
	s.waiting = append(s.waiting, waiting{d.ID, d.StartsAt})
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

// countOf writes into a run how many addresses it tries, and how many it does not.
func (s *Service) countOf(d *core.Discovery, of *Network, network netip.Prefix, left map[netip.Addr]bool) {
	d.Total, d.LeftOut, d.LeftOutByPerson = 0, 0, 0
	for addr, ok := range s.addresses(of, network) {
		switch {
		case ok && left[addr.Unmap()]:
			d.LeftOut++
			d.LeftOutByPerson++
		case ok:
			d.Total++
		default:
			d.LeftOut++
		}
	}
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

// inSegment reports whether this machine stands in the network.
func (s *Service) inSegment(network netip.Prefix) bool {
	return slices.ContainsFunc(s.segments(), func(o netip.Prefix) bool { return o.Bits() <= network.Bits() && o.Contains(network.Addr()) })
}

// parse finds the network of a request and the named one that it is a part of.
// A single address is a network of one.
func (s *Service) parse(in core.NewDiscovery) (*Network, netip.Prefix, error) {
	bad := func(format string, args ...any) (*Network, netip.Prefix, error) {
		return nil, netip.Prefix{}, core.Invalidf("network", format, args...)
	}
	text := strings.TrimSpace(in.Network)
	if in.Name != "" {
		i := slices.IndexFunc(s.networks, func(n Network) bool { return strings.EqualFold(n.Name, in.Name) })
		if i < 0 {
			return nil, netip.Prefix{}, core.Invalidf("name", "The configuration has no network with this name.")
		}
		if text == "" {
			text = s.networks[i].Prefix.String()
		}
	}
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
	of := s.owner(network.Addr())
	if of != nil && of.Prefix.Bits() > network.Bits() { // a larger one is meant
		of = nil
		for i := range s.networks {
			if n := &s.networks[i]; n.Prefix.Bits() <= network.Bits() && n.Prefix.Contains(network.Addr()) && (of == nil || n.Prefix.Bits() > of.Prefix.Bits()) {
				of = n
			}
		}
	}
	switch {
	case of == nil:
		var names []string
		for _, n := range s.searchable() {
			names = append(names, n.Prefix.String())
		}
		return bad("%s is not inside of a network that may be searched: %s.", network, strings.Join(names, ", "))
	case of.Profile == sweep.ListsOnly:
		return bad("%s belongs to %s, which is marked \"lists only\". Nothing is ever sent there, and what stands in it is known from lists.", network, of.Name)
	case in.Name != "" && !strings.EqualFold(of.Name, in.Name):
		return bad("%s belongs to %s and not to %s.", network, of.Name, core.Visible(in.Name, 60))
	case network.Addr().Is6() && !network.IsSingleIP():
		return bad("Networks of IPv6 are not searched, whatever their size: there are too many addresses, and trying them can stop the router. Name one address.")
	case tooLarge(network):
		return bad("%s is too large. One search covers at most a /%d, which is %d addresses. Name a part of it.", network, network.Addr().BitLen()-hostBits, core.MaxDiscoveryAddresses)
	}
	return of, network, nil
}

// checkPorts sorts the ports that a person has chosen. None is fine: then the
// profile decides.
func checkPorts(in []int) ([]int, error) {
	ports := append([]int{}, in...) // a list in the API too, when nothing was chosen
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > core.MaxDiscoveryPorts {
		return nil, core.Invalidf("ports", "One search tries at most %d ports.", core.MaxDiscoveryPorts)
	}
	if len(ports) > 0 && (ports[0] < 1 || ports[len(ports)-1] > 65535) {
		return nil, core.Invalidf("ports", "A port is a number from 1 to 65535.")
	}
	return ports, nil
}

// addresses goes through the addresses of a network that a machine can have and
// says whether the search may try them. One that the configuration forbids is
// left out, and so is one that belongs to a smaller network with a name and
// rules of its own. The first and the last address of an IPv4 network are its
// own address and the one of all, and count nowhere. A person who names the lower
// half of a /24 may not mean two networks, and 10.0.0.127 can be a device then. In
// the own segment it is known and gets its place. Elsewhere such an address counts
// as left out, because a ping to all of a network is worse than a gap that is told.
func (s *Service) addresses(of *Network, network netip.Prefix) func(yield func(netip.Addr, bool) bool) {
	return func(yield func(netip.Addr, bool) bool) {
		whole, certain := s.segmentOf(network)
		part := !certain && network.Bits() > 24 && network.Bits() > of.Prefix.Bits()
		for addr := network.Addr(); addr.IsValid() && network.Contains(addr); addr = addr.Next() {
			if edge(whole, addr) {
				if part && !yield(addr, false) {
					return
				}
				continue
			}
			owner := s.owner(addr)
			if !yield(addr, owner != nil && owner.Prefix == of.Prefix && s.dialer.Allowed(addr) == nil) {
				return
			}
		}
	}
}

// edge reports whether an address is the first or the last one of a network.
func edge(whole netip.Prefix, addr netip.Addr) bool {
	return whole.Addr().Is4() && whole.Bits() < 31 && (addr == whole.Addr() || !whole.Contains(addr.Next()))
}

// segmentOf returns the own segment that a network is a part of, or the network
// itself. Only of a segment it is certain which addresses are no devices.
func (s *Service) segmentOf(network netip.Prefix) (whole netip.Prefix, certain bool) {
	for _, o := range s.segments() {
		if o.Bits() <= network.Bits() && o.Contains(network.Addr()) {
			return o, true
		}
	}
	return network, false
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
		if d.State, d.Stop = core.DiscoveryCancelled, core.StopPerson; s.running == id {
			s.cancel() // the worker writes the state with the last numbers
		} else {
			s.waiting = slices.DeleteFunc(s.waiting, func(w waiting) bool { return w.id == id })
			d.FinishedAt = s.time()
			if err := tx.UpdateDiscovery(ctx, d); err != nil {
				return err
			}
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionCancel, object(d)))
	})
}

// Record writes the record of a run, part by part.
func (s *Service) Record(ctx context.Context, p core.Principal, id string, w io.Writer) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	if _, err := s.Get(ctx, p, id); err != nil {
		return err
	}
	for part := 0; ; part++ {
		r, err := get(ctx, s, func(r core.Reader) (core.DiscoveryRecord, error) { return r.DiscoveryRecord(ctx, id, part) })
		if errors.Is(err, core.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		z, err := gzip.NewReader(bytes.NewReader(r.Packed))
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, z); err != nil {
			return err
		}
	}
}

// End is what a stop of everything does to the searches: the one that runs ends
// now, and those that wait do not start. What was found so far stays.
func (s *Service) End(ctx context.Context, p core.Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ended []string
	for _, w := range s.waiting {
		ended = append(ended, w.id)
	}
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
			d.State, d.Stop = core.DiscoveryCancelled, core.StopPerson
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
