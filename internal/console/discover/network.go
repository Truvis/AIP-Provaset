package discover

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/outside/sweep"
)

// Network is a named network of the configuration. An address belongs to the
// smallest network that holds it, and to no other.
type Network struct {
	Name    string
	Prefix  netip.Prefix
	Profile sweep.Profile
	// Hours is when it may be searched. nil means always.
	Hours *Hours
	// NoFirewall: a person has said that no firewall lies between the console
	// and this network, so its table of connections can not run over.
	NoFirewall bool
}

// Careful makes networks without a name of their own, with the usual profile.
func Careful(prefixes ...netip.Prefix) []Network {
	out := make([]Network, len(prefixes))
	for i, p := range prefixes {
		out[i] = Network{Name: p.String(), Prefix: p, Profile: sweep.Careful}
	}
	return out
}

// ListsOnly returns the networks of which only lists are read. The dialers of
// the console refuse every address in them, whatever wants to connect.
func ListsOnly(networks []Network) (out []netip.Prefix) {
	for _, n := range networks {
		if n.Profile == sweep.ListsOnly {
			out = append(out, n.Prefix)
		}
	}
	return out
}

// Hours is a part of the day in a time zone, on some days of the week. When it
// goes over midnight, the day is the one on which it begins.
type Hours struct {
	From, To time.Duration // since midnight. The same time twice is the whole day
	Days     []time.Weekday
	Zone     *time.Location
}

func (h *Hours) String() string {
	clock := func(d time.Duration) string { return fmt.Sprintf("%02d:%02d", int(d.Hours()), int(d.Minutes())%60) }
	out := clock(h.From) + " to " + clock(h.To) + " " + h.Zone.String()
	if len(h.Days) > 0 && len(h.Days) < 7 {
		var names []string
		for _, d := range h.Days {
			names = append(names, d.String()[:3])
		}
		out += ", on " + strings.Join(names, ", ")
	}
	return out
}

// spans gives the begin and the end of each part from the day before t on.
func (h *Hours) spans(t time.Time) func(yield func(from, to time.Time) bool) {
	return func(yield func(from, to time.Time) bool) {
		t = t.In(h.Zone)
		for i := -1; i <= 8; i++ {
			at := func(day int, d time.Duration) time.Time {
				return time.Date(t.Year(), t.Month(), t.Day()+day, int(d.Hours()), int(d.Minutes())%60, 0, 0, h.Zone)
			}
			end := i
			if h.To <= h.From {
				end++
			}
			from, to := at(i, h.From), at(end, h.To)
			if len(h.Days) > 0 && !slices.Contains(h.Days, from.Weekday()) {
				continue
			}
			if !yield(from, to) {
				return
			}
		}
	}
}

// Open says whether t is inside, and when it ends then, or else when the next
// part begins.
func (h *Hours) Open(t time.Time) (open bool, change time.Time) {
	for from, to := range h.spans(t) {
		if t.Before(to) {
			if t.Before(from) {
				return false, from
			}
			return true, to
		}
	}
	return false, t.Add(7 * 24 * time.Hour) // cannot happen: every week has a part
}

// open is Hours.Open for a network without hours too.
func (n Network) open(t time.Time) (open bool, change time.Time) {
	if n.Hours == nil {
		return true, time.Time{}
	}
	return n.Hours.Open(t)
}

// owner returns the network that an address belongs to.
func (s *Service) owner(addr netip.Addr) *Network {
	var best *Network
	for i := range s.networks {
		if n := &s.networks[i]; n.Prefix.Contains(addr) && (best == nil || n.Prefix.Bits() > best.Prefix.Bits()) {
			best = n
		}
	}
	return best
}

// ownSegments are the networks of the interfaces of this machine.
func ownSegments() []netip.Prefix {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(n.IP); ok && !addr.IsLoopback() && addr.Unmap().Is4() {
				bits, _ := n.Mask.Size()
				out = append(out, netip.PrefixFrom(addr.Unmap(), bits).Masked())
			}
		}
	}
	return out
}

// NamedNetworks says what the configuration holds.
func (s *Service) NamedNetworks(_ context.Context, p core.Principal) ([]core.SearchNetwork, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	out := []core.SearchNetwork{}
	segments := s.segments()
	for _, n := range s.networks {
		x := core.SearchNetwork{Name: n.Name, Network: n.Prefix.String(), Profile: core.CareProfile(n.Profile)}
		x.OwnSegment = slices.ContainsFunc(segments, func(o netip.Prefix) bool { return o.Bits() <= n.Prefix.Bits() && o.Contains(n.Prefix.Addr()) })
		if n.Profile != sweep.ListsOnly {
			if n.Hours != nil {
				x.Hours = n.Hours.String()
			}
			var change time.Time
			if x.Open, change = n.open(s.now()); !x.Open {
				x.OpensAt = change.UTC()
			}
			part := n.Prefix
			if tooLarge(part) {
				x.TooLarge = true
				part = netip.PrefixFrom(part.Addr(), part.Addr().BitLen()-hostBits)
			}
			if n.Prefix.Addr().Is4() || n.Prefix.IsSingleIP() {
				x.Addresses, _ = s.count(&n, part)
				x.Seconds = int(sweep.Estimate(sweep.Plan{Profile: n.Profile, NoFirewall: n.NoFirewall}, x.Addresses, x.OwnSegment).Seconds())
			} else {
				x.TooLarge = true // only single addresses of IPv6
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// hostBits is the size of the largest search: a /20.
const hostBits = 12

func tooLarge(p netip.Prefix) bool { return p.Addr().BitLen()-p.Bits() > hostBits }

// count counts the addresses of a part of a network that a search would try,
// and those that it leaves out.
func (s *Service) count(n *Network, part netip.Prefix) (total, leftOut int) {
	for _, ok := range s.addresses(n, part) {
		if ok {
			total++
		} else {
			leftOut++
		}
	}
	return total, leftOut
}
