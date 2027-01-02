package core

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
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
	// Program is nil when nobody knows it. Likely says that it follows from the port alone, and
	// NoProgram that every program could be seen and that none of this machine has the port.
	Program   *model.RunningProgram
	Likely    bool
	NoProgram bool
	On        []model.OpenPort
	Reach     PortReach
}

// shared are addresses that a provider gives to many, which the internet does not reach.
var shared = netip.MustParsePrefix("100.64.0.0/10")

func publicAddress(address string) bool {
	a, err := netip.ParseAddr(strings.Trim(address, "[]"))
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

// PortReachOf says who gets to some ports of a machine, by the addresses that they listen on. A
// person knows whether the internet reaches the machine. Until somebody has said so, a public
// address counts as reached.
func PortReachOf(m Machine, ports []model.OpenPort) PortReach {
	reach := model.ReachOf(ports)
	switch reach {
	case model.ReachAll, model.ReachSome:
		public := m.Internet == ReachYes
		if !public && m.Internet != ReachNo {
			public = reach == model.ReachAll && publicAddress(targetHost(m.Target)) || slices.ContainsFunc(ports, func(p model.OpenPort) bool { return publicAddress(p.Address) })
		}
		switch {
		case public:
			return PortInternet
		case reach == model.ReachAll:
			return PortNetwork
		}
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
			if a := Visible(p.Address, 50); !model.Loopback(p.Address) && !slices.Contains(on, a) {
				on = append(on, a)
			}
		}
		switch n := len(on); {
		case n > 2:
			return "Who reaches " + on[0] + ", " + on[1] + " or " + strconv.Itoa(n-2) + " more"
		case n > 0:
			return "Who reaches " + strings.Join(on, " or ")
		}
	}
	return "Not known"
}

// Unless is the condition of Words, "" without one. It stands beside them.
func (x PortRow) Unless() string {
	if x.Reach == PortSelf || x.Reach == PortUnknown {
		return ""
	}
	return "If no firewall stops it"
}

// usualAt are the programs that every system starts at a port. A port without a program that
// the account of the scanner may see most likely has the one of them that runs.
var usualAt = map[string][]string{
	"tcp 22": {"sshd"}, "tcp 25": {"master", "exim4", "exim"}, "tcp 53": {"named", "unbound", "dnsmasq", "pdns_server"}, "udp 53": {"named", "unbound", "dnsmasq", "pdns_server"}, "tcp 80": {"nginx", "apache2", "httpd", "lighttpd", "haproxy"},
	"tcp 443": {"nginx", "apache2", "httpd", "lighttpd", "haproxy"}, "tcp 111": {"rpcbind"}, "udp 111": {"rpcbind"}, "udp 123": {"chronyd", "ntpd"}, "udp 161": {"snmpd"}, "tcp 389": {"slapd"}, "tcp 445": {"smbd"}, "tcp 139": {"smbd"}, "tcp 631": {"cupsd"},
	"tcp 2049": {"nfsd"}, "tcp 3306": {"mariadbd", "mysqld"}, "udp 5353": {"avahi-daemon"}, "tcp 5432": {"postgres"}, "tcp 6379": {"redis-server", "valkey-server"}, "tcp 11211": {"memcached"}, "tcp 27017": {"mongod"},
}

// likelyAt is the place of the one program that a port most likely has, -1 without one.
func likelyAt(inv *model.Inventory, proto string, port int) int {
	usual, at := usualAt[proto+" "+strconv.Itoa(port)], -1
	for i, p := range inv.Programs {
		if !p.PortsHidden || p.Processes == 0 || !slices.Contains(usual, p.Name) {
			continue
		}
		if at >= 0 && inv.Programs[at].Name != p.Name {
			return -1 // two of them run
		}
		if at < 0 || p.Account == "root" { // the one that has opened it
			at = i
		}
	}
	return at
}

// PortsHidden says that the account of the scanner may not see which programs have a port.
func PortsHidden(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Programs, func(p model.RunningProgram) bool { return p.PortsHidden })
}

// PortRows are the open ports of a machine, those that the most people reach first. A program
// that listens on two addresses of one port has one row.
func PortRows(m Machine, inv *model.Inventory) []PortRow {
	type port struct {
		proto  string
		number int
	}
	var out []PortRow
	all := inv.Complete && !PortsHidden(inv)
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
			x := PortRow{Port: k.number, Proto: k.proto, Program: p, On: at[k], Reach: PortReachOf(m, at[k])}
			if p == nil {
				if i := likelyAt(inv, k.proto, k.number); i >= 0 {
					x.Program, x.Likely = &inv.Programs[i], true
				} else {
					x.NoProgram = all
				}
			}
			out = append(out, x)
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
