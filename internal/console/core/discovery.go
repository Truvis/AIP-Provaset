package core

import (
	"context"
	"time"
)

// DiscoveryState is the state of a discovery run.
type DiscoveryState string

const (
	DiscoveryQueued      DiscoveryState = "queued"
	DiscoveryRunning     DiscoveryState = "running"
	DiscoveryCompleted   DiscoveryState = "completed"
	DiscoveryFailed      DiscoveryState = "failed"
	DiscoveryCancelled   DiscoveryState = "cancelled"
	DiscoveryInterrupted DiscoveryState = "interrupted"
)

// Ended reports whether the state is final.
func (s DiscoveryState) Ended() bool { return s != DiscoveryQueued && s != DiscoveryRunning }

// MaxDiscoveryAddresses is the largest network of one run: a /20 in IPv4, which
// is 4096 addresses. An IPv6 network must not have more addresses either.
const MaxDiscoveryAddresses = 4096

// MaxDiscoveryPorts is how many ports one run tries on each address.
const MaxDiscoveryPorts = 10

// DiscoveryRate is how many connections a run tries in one second. Texts about
// its duration are computed from it with DiscoveryTime.
const DiscoveryRate = 20

// DiscoveryTime is how long a run over so many addresses and ports takes,
// without the last answers.
func DiscoveryTime(addresses, ports int) time.Duration {
	return time.Duration(addresses) * time.Duration(ports) * time.Second / DiscoveryRate
}

// DiscoveryPort is a port that the page offers.
type DiscoveryPort struct {
	Port    int    `json:"port"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
}

// DiscoveryPorts returns the ports that the page offers. Those with Default
// are tried when a request names none. Port 2222 is never one of them: machine
// controls of a factory speak EtherNet/IP there, and some fail when somebody
// knocks (web-09, docs/SCAN_CONTROL.md section 10.6).
func DiscoveryPorts() []DiscoveryPort {
	return []DiscoveryPort{{22, "SSH", true}, {2222, "EtherNet/IP or SSH", false}, {80, "HTTP", false}, {443, "HTTPS", false}, {8080, "HTTP, often used", false}, {8443, "HTTPS, often used", false}}
}

// Discovery is one run over one network.
type Discovery struct {
	ID          string         `json:"id"`
	Network     string         `json:"network"` // CIDR, inside discovery_networks
	Ports       []int          `json:"ports"`
	State       DiscoveryState `json:"state"`
	Error       string         `json:"error,omitempty"`
	RequestedBy Actor          `json:"requested_by"`
	// Total and Done count addresses. Found counts the ones that accepted a
	// connection. An address that denied_networks excludes is not in Total, and
	// neither is one that somebody left out: LeftOut counts these.
	Total int `json:"total"`
	Done  int `json:"done"`
	Found int `json:"found"`
	// New is how many of them were not in the inventory at that time.
	New        int       `json:"new"`
	LeftOut    int       `json:"left_out"`
	CreatedAt  time.Time `json:"created_at"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

// DiscoveredHost is an address that accepted a connection.
type DiscoveredHost struct {
	DiscoveryID string `json:"discovery_id"`
	Address     string `json:"address"`
	// Name is the reverse name of the address, when there is one. It is
	// hostile text.
	Name      string `json:"name,omitempty"`
	OpenPorts []int  `json:"open_ports"`
	// Machine is set when the inventory has a machine at the address.
	Machine *MachineRef `json:"machine,omitempty"`
	SeenAt  time.Time   `json:"seen_at"`
	// LeftOut is true when somebody has left the address out since then.
	LeftOut bool `json:"left_out,omitempty"`
}

// LeftOutAddress is an address that no search tries any more, because a person said
// so: a printer, a switch, or something that must not be knocked at.
type LeftOutAddress struct {
	Address string `json:"address"`
	// Name is the reverse name that the search saw. It is hostile text.
	Name string    `json:"name,omitempty"`
	By   Actor     `json:"by"`
	At   time.Time `json:"at"`
}

// MaxLeftOut is how many addresses can be left out.
const MaxLeftOut = 10_000

// NewDiscovery is a request for a run. No ports means the default list.
type NewDiscovery struct {
	Network string
	Ports   []int
}

// Discoveries finds machines on allowed networks (CONSOLE.md section 13). All
// methods need operator. internal/console/discover implements it. Without
// discovery_networks in the configuration Start returns an error of code
// not_implemented that says so.
//
//console:service
type Discoveries interface {
	// Networks returns the networks that the configuration allows.
	Networks(ctx context.Context, p Principal) ([]string, error)
	List(ctx context.Context, p Principal, page Page) (List[Discovery], error)
	Get(ctx context.Context, p Principal, id string) (Discovery, error)
	Hosts(ctx context.Context, p Principal, id string, page Page) (List[DiscoveredHost], error)
	Start(ctx context.Context, p Principal, in NewDiscovery) (Discovery, error)
	Cancel(ctx context.Context, p Principal, id string) error
	// LeaveOut leaves addresses that a run has found out of every later run: no
	// connection to them is tried. TakeBack ends that for one address. Both are
	// recorded.
	LeaveOut(ctx context.Context, p Principal, id string, addresses []string) (int, error)
	TakeBack(ctx context.Context, p Principal, address string) error
	// LeftOut lists them in the order of the addresses.
	LeftOut(ctx context.Context, p Principal) ([]LeftOutAddress, error)
}

// DiscoveryReader reads discovery runs.
type DiscoveryReader interface {
	Discovery(ctx context.Context, id string) (Discovery, error)
	// Discoveries lists the newest first.
	Discoveries(ctx context.Context, page Page) (List[Discovery], error)
	DiscoveredHosts(ctx context.Context, discoveryID string, page Page) (List[DiscoveredHost], error)
	LeftOutAddresses(ctx context.Context) ([]LeftOutAddress, error)
}

// DiscoveryWriter changes discovery runs.
type DiscoveryWriter interface {
	InsertDiscovery(ctx context.Context, d Discovery) error
	// LeaveOutAddresses adds addresses, and one that is there stays as it is.
	LeaveOutAddresses(ctx context.Context, list []LeftOutAddress) (int, error)
	TakeBackAddress(ctx context.Context, address string) error
	// UpdateDiscovery stores State, Error, the counters, StartedAt and
	// FinishedAt.
	UpdateDiscovery(ctx context.Context, d Discovery) error
	// AddDiscoveredHosts adds hosts or replaces them by address.
	AddDiscoveredHosts(ctx context.Context, hosts []DiscoveredHost) error
	// InterruptDiscoveries marks runs that did not end as interrupted.
	InterruptDiscoveries(ctx context.Context, at time.Time) (int, error)
}
