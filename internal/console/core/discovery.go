package core

import (
	"context"
	"io"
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

// DiscoveryRate is how many contacts a run makes in one second in the profile
// careful. The profile normal may make more (docs/PLATFORMS.md section 3.7).
const DiscoveryRate = 20

// DiscoveryTime is about how long a run over so many addresses and ports takes
// in the profile careful: two pings for each address, and the ports where a
// ping gets no answer. Discovery.Seconds and SearchNetwork.Seconds know more.
func DiscoveryTime(addresses, ports int) time.Duration {
	return time.Duration(addresses) * time.Duration(ports+2) * time.Second / DiscoveryRate
}

// DiscoveryPort is a port that the page offers.
type DiscoveryPort struct {
	Port    int    `json:"port"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
}

// DiscoveryPorts returns the ports that the page offers, with a mark on those it
// suggests. A request without ports gets the list of the profile instead, which
// is the better choice. Port 2222 is never one of them: machine controls of a
// factory speak EtherNet/IP there, and some fail when somebody knocks (web-09,
// docs/SCAN_CONTROL.md section 10.6). It is tried only when a person names it.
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
	// Total and Done count addresses. Found counts the ones at which something
	// answered. LeftOut counts those that are not in Total.
	Total int `json:"total"`
	Done  int `json:"done"`
	Found int `json:"found"`
	// New is how many of them were not in the inventory at that time.
	New int `json:"new"`
	// LeftOutByPerson is how many of LeftOut somebody has left out of the searches.
	LeftOutByPerson int       `json:"left_out_by_person"`
	CreatedAt       time.Time `json:"created_at"`
	StartedAt       time.Time `json:"started_at,omitzero"`
	FinishedAt      time.Time `json:"finished_at,omitzero"`
	DiscoveryDetails
}

// DiscoveredHost is an address at which something answered.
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
	DeviceDetails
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

// NewDiscovery is a request for a run.
type NewDiscovery struct {
	// Network is a network or an address. Empty with a Name means all of the
	// named network.
	Network string `json:"network"`
	Name    string `json:"name,omitempty"`
	// Ports are those to try. None means the list of the profile, which looks
	// for the kind of a device first and is the better choice.
	Ports []int `json:"ports,omitempty"`
}

// Discoveries finds machines on allowed networks (CONSOLE.md section 13). All
// methods need operator. internal/console/discover implements it. Without
// discovery_networks in the configuration Start returns an error of code
// not_implemented that says so.
//
//console:service
type Discoveries interface {
	// Networks returns the networks that may be searched.
	Networks(ctx context.Context, p Principal) ([]string, error)
	// NamedNetworks returns all networks of the configuration with their names
	// and rules, also those of which only lists are read.
	NamedNetworks(ctx context.Context, p Principal) ([]SearchNetwork, error)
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
	// Record writes everything that a run has sent as lines of JSON.
	Record(ctx context.Context, p Principal, id string, w io.Writer) error
}

// DiscoveryReader reads discovery runs.
type DiscoveryReader interface {
	Discovery(ctx context.Context, id string) (Discovery, error)
	// Discoveries lists the newest first.
	Discoveries(ctx context.Context, page Page) (List[Discovery], error)
	DiscoveredHosts(ctx context.Context, discoveryID string, page Page) (List[DiscoveredHost], error)
	LeftOutAddresses(ctx context.Context) ([]LeftOutAddress, error)
	// DiscoveryRecord returns a part of the record, counted from 0. The error
	// matches ErrNotFound behind the last one.
	DiscoveryRecord(ctx context.Context, discoveryID string, part int) (DiscoveryRecord, error)
}

// DiscoveryWriter changes discovery runs.
type DiscoveryWriter interface {
	InsertDiscovery(ctx context.Context, d Discovery) error
	// LeaveOutAddresses adds addresses, and one that is there stays as it is.
	LeaveOutAddresses(ctx context.Context, list []LeftOutAddress) (int, error)
	TakeBackAddress(ctx context.Context, address string) error
	// UpdateDiscovery stores State, Error, the counters, StartedAt, FinishedAt
	// and the details.
	UpdateDiscovery(ctx context.Context, d Discovery) error
	// AddDiscoveredHosts adds hosts or replaces them by address.
	AddDiscoveredHosts(ctx context.Context, hosts []DiscoveredHost) error
	// InterruptDiscoveries marks runs that did not end as interrupted.
	InterruptDiscoveries(ctx context.Context, at time.Time) (int, error)
	AddDiscoveryRecord(ctx context.Context, r DiscoveryRecord) error
	// DeleteDiscoveryRecords deletes the records of runs that ended before.
	DeleteDiscoveryRecords(ctx context.Context, before time.Time) (int, error)
}
