package core

import (
	"cmp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// The open ports of a machine, as its page and the report about it show them. Both have the
// same rows in the same order with the same words, because both take them from here.

// PortReach says who gets to a port. Nobody has looked at a firewall.
type PortReach string

const (
	PortInternet PortReach = "inet"
	PortNetwork  PortReach = "net"
	PortSome     PortReach = "some" // who reaches one of its addresses
	PortSelf     PortReach = "self"
	PortUnknown  PortReach = "unknown"
)

// PortRow is a port with the program that listens there.
type PortRow struct {
	Port  int
	Proto string
	// Program is nil when the account of the scanner may not see it.
	Program *model.RunningProgram
	On      []model.OpenPort
	Reach   PortReach
}

// PortReachOf says who gets to some ports of a machine. internet is true for one that somebody
// has marked as reachable from the internet.
func PortReachOf(ports []model.OpenPort, internet bool) PortReach {
	switch model.ReachOf(ports) {
	case model.ReachAll:
		if internet {
			return PortInternet
		}
		return PortNetwork
	case model.ReachSome:
		return PortSome
	case model.ReachLocal:
		return PortSelf
	}
	return PortUnknown
}

// Words names who can reach the port.
func (x PortRow) Words() string {
	switch x.Reach {
	case PortInternet:
		return "Everybody in the internet"
	case PortNetwork:
		return "The whole network"
	case PortSelf:
		return "Only this machine"
	case PortSome:
		var on []string
		for _, p := range x.On {
			if !model.Loopback(p.Address) && !slices.Contains(on, p.Address) {
				on = append(on, p.Address)
			}
		}
		if len(on) == 1 {
			return "Who reaches " + Visible(on[0], 50)
		}
		return "Who reaches one of " + Plural(len(on), "address", "addresses")
	}
	return "Not known"
}

// PortRows are the open ports of a machine, those that the most people reach first. A program
// that listens on two addresses of one port has one row.
func PortRows(inv *model.Inventory, internet bool) []PortRow {
	type port struct {
		proto  string
		number int
	}
	var out []PortRow
	add := func(p *model.RunningProgram, ports []model.OpenPort) {
		var order []port
		at := map[port][]model.OpenPort{}
		for _, o := range ports {
			k := port{o.Proto, o.Port}
			if at[k] == nil {
				order = append(order, k)
			}
			at[k] = append(at[k], o)
		}
		for _, k := range order {
			out = append(out, PortRow{Port: k.number, Proto: k.proto, Program: p, On: at[k], Reach: PortReachOf(at[k], internet)})
		}
	}
	for i := range inv.Programs {
		add(&inv.Programs[i], inv.Programs[i].Ports)
	}
	add(nil, inv.Ports)
	wide := []PortReach{PortInternet, PortNetwork, PortSome, PortUnknown, PortSelf}
	name := func(x PortRow) string {
		if x.Program == nil {
			return "Not known"
		}
		return x.Program.Name
	}
	slices.SortStableFunc(out, func(a, b PortRow) int {
		return cmp.Or(slices.Index(wide, a.Reach)-slices.Index(wide, b.Reach), a.Port-b.Port, strings.Compare(a.Proto, b.Proto), strings.Compare(name(a), name(b)))
	})
	return out
}
