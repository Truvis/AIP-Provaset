package sweep

import (
	"slices"
	"time"
)

// Profile says how careful a network is treated (docs/PLATFORMS.md 3.7).
type Profile string

const (
	// ListsOnly never sends anything. It is for factories, buildings and
	// hospitals.
	ListsOnly Profile = "lists-only"
	// Careful is the usual one, and the one for every device that is small or
	// unknown.
	Careful Profile = "careful"
	// Normal is for networks of servers and computers. It begins like Careful
	// and goes on only with a machine that has shown what it is.
	Normal Profile = "normal"
)

// Profiles are all there are.
func Profiles() []Profile { return []Profile{ListsOnly, Careful, Normal} }

// Limits of a run. All numbers are those of docs/PLATFORMS.md section 3.7.
const (
	CarefulRate  = 20  // new contacts in a second, for the whole run
	FirewallRate = 50  // the same for Normal, when a firewall can be on the way
	NormalRate   = 200 // the same for Normal in an own segment
	// SegmentRate is the most for new addresses of an own segment. Each takes a
	// place in the table of neighbours, which all containers of a host share.
	SegmentRate = 100
	// HostPause is the time between two contacts with one device.
	HostPause = time.Second
	// ServerPause is that for a machine that was recognised as a server, with
	// at most ServerAtOnce connections open.
	ServerPause  = time.Second / 5
	ServerAtOnce = 2
	// MaxErrors is after how many errors in a row a device is left alone.
	MaxErrors = 3
	// SilentShare: a run stops when more than this share, in percent, of the
	// devices that answered before are silent.
	SilentShare = 10
	// hostsAtOnce bounds how many devices are looked at side by side. The
	// rate of the run holds as well.
	hostsAtOnce = 64
)

// IndustrialPorts belong to controllers: S7 (102), Modbus (502), IEC 60870-5-104
// (2404), OPC UA (4840), HART (5094), DNP3 (20000), PROFINET (34964) and
// EtherNet/IP (44818). One of them open ends the contact at once
// (docs/research/platforms/outside.md section 4.3).
func IndustrialPorts() []int { return []int{102, 502, 2404, 4840, 5094, 20000, 34964, 44818} }

// PrinterPorts are IPP, the port where every byte is printed, and LPD. The
// first is tried first, so that the other two are mostly left alone.
func PrinterPorts() []int { return []int{631, 9100, 515} }

// lifePorts are tried on an address that a ping does not reach.
var lifePorts = []int{22, 443, 445}

// carefulPorts is what is tried on each device that answers, kind first.
// Port 135 is tried only where 445 is open.
var carefulPorts = []int{502, 102, 44818, 4840, 631, 9100, 554, 5060, 22, 443, 80, 23, 445, 135, 3389, 8443}

// serverPorts are tried in the profile Normal on what was recognised as a
// server or a computer. No port of a controller and no printer is among them.
var serverPorts = []int{
	21, 25, 53, 81, 88, 110, 111, 139, 143, 389, 465, 587, 636, 873, 993, 995, 1433, 1521, 1883, 2049, 2181, 2375, 2376, 3000, 3128, 3268, 3306,
	5000, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 8000, 8006, 8080, 8081, 8086, 8888, 9000, 9090, 9092, 9200, 9443, 10000, 10250, 11211, 15672, 27017,
}

// quietPorts wait for the client. Nothing is gained by listening there.
var quietPorts = append([]int{53, 88, 111, 135, 139, 389, 445, 554, 636, 1433, 1521, 1883, 2049, 2181, 2375, 2376, 3268, 3389, 5060, 5432, 5672, 6379, 6443, 9092, 10250, 11211, 27017},
	slices.Concat(webPorts, tlsPorts, IndustrialPorts(), PrinterPorts())...)

// webPorts get the question of the web, tlsPorts the one through TLS.
var (
	webPorts = []int{80, 81, 3000, 5000, 5601, 5985, 8000, 8080, 8081, 8086, 8888, 9000, 9090, 9200, 15672}
	tlsPorts = []int{443, 465, 636, 993, 995, 5986, 8006, 8443, 9443, 10000}
)

// webBehind says which of the TLS ports hold pages. The others are mail and
// directory servers: the certificate is all they give, and a web request there
// would be a mistake in their logs.
var webBehind = []int{443, 5986, 8006, 8443, 9443, 10000}

// PortsOf returns the ports that a profile tries on a device that answers, in
// this order, without the ones that only a server gets.
func PortsOf(p Profile) []int {
	if p == ListsOnly {
		return nil
	}
	return slices.Clone(carefulPorts)
}

// ServerPorts returns what Normal tries in addition on a server or computer.
func ServerPorts() []int { return slices.Clone(serverPorts) }

// kindFirst sorts ports that a person has chosen: controllers, then printers,
// then the order of the careful list, then by number.
func kindFirst(ports []int) []int {
	rank := func(p int) int {
		if slices.Contains(IndustrialPorts(), p) {
			return 0
		}
		if i := slices.Index(PrinterPorts(), p); i >= 0 {
			return 1 + i
		}
		if i := slices.Index(carefulPorts, p); i >= 0 {
			return 10 + i
		}
		return 1000 + p
	}
	out := slices.Clone(ports)
	slices.SortStableFunc(out, func(a, b int) int { return rank(a) - rank(b) })
	return slices.Compact(out)
}

// rate is how many contacts in a second a plan may make.
func (p Plan) rate(local bool) int {
	switch {
	case p.Profile != Normal:
		return CarefulRate
	case local:
		return SegmentRate
	case p.NoFirewall:
		return NormalRate
	}
	return FirewallRate
}

// Estimate is about how long a run takes when a twentieth of the addresses
// answers. local says that the network is a segment of this machine.
func Estimate(p Plan, addresses int, local bool) time.Duration {
	if p.Profile == ListsOnly || addresses <= 0 {
		return 0
	}
	ports, asked := len(p.Ports), 1
	if ports == 0 {
		ports, asked = len(carefulPorts), 3
	}
	alive := addresses/20 + 1
	contacts := func(n int) time.Duration { return time.Duration(n) * time.Second / time.Duration(p.rate(local)) }
	// In an own segment one ping shows that nobody has an address.
	finding := 7*time.Second + contacts(addresses)
	if !local {
		finding = 4*time.Second + contacts(alive+(2+len(lifePorts))*(addresses-alive))
		if len(p.Ports) > 0 {
			finding = 4*time.Second + contacts(alive+(2+len(p.Ports))*(addresses-alive))
		}
	}
	looking, oneHost := ports+asked, time.Duration(ports+asked)*(HostPause+400*time.Millisecond)
	if p.Profile == Normal && len(p.Ports) == 0 {
		looking += len(serverPorts)
		oneHost += time.Duration(len(serverPorts)) * ServerPause
	}
	return finding + max(contacts(alive*looking), oneHost)
}
