package core

import "time"

// CareProfile says how careful the devices of a network are treated
// (docs/PLATFORMS.md section 3.7).
type CareProfile string

const (
	// CareListsOnly: nothing is ever sent there, by nobody. It is for factories,
	// buildings and hospitals.
	CareListsOnly CareProfile = "lists-only"
	CareCareful   CareProfile = "careful"
	CareNormal    CareProfile = "normal"
)

// SearchNetwork is a named network of the configuration
// (network.discovery_networks).
type SearchNetwork struct {
	Name    string      `json:"name"`
	Network string      `json:"network"` // CIDR
	Profile CareProfile `json:"profile"`
	// Hours is when it may be searched, in words: "19:00 to 06:00
	// Europe/Berlin, on Sat, Sun". Empty means always.
	Hours string `json:"hours,omitempty"`
	// Open says whether it may be searched right now, OpensAt when it may be the
	// next time. A search that is started before waits until then.
	Open    bool      `json:"open"`
	OpensAt time.Time `json:"opens_at,omitzero"`
	// Addresses is how many a search of all of it would try, without those that
	// the configuration forbids. TooLarge: name a part of it, at most a /20.
	Addresses int  `json:"addresses"`
	TooLarge  bool `json:"too_large"`
	// OwnSegment: the console stands in this network, so it sees the network
	// cards too.
	OwnSegment bool `json:"own_segment"`
	// Seconds is about how long a search of all of it takes, or of a /20 of it.
	Seconds int `json:"seconds"`
}

// DiscoveryStep says what a run does at the moment.
type DiscoveryStep string

const (
	DiscoveryFinding DiscoveryStep = "finding" // who is there
	DiscoveryLooking DiscoveryStep = "looking" // what it is
)

// DiscoveryStop says why a run ended before its time.
type DiscoveryStop string

const (
	StopPerson DiscoveryStop = "person" // somebody stopped it
	// StopSilent: more than a tenth of the devices that answered before were
	// silent. A person has to look at them.
	StopSilent DiscoveryStop = "devices_silent"
	StopHours  DiscoveryStop = "hours"   // the hours of the network were over
	StopFault  DiscoveryStop = "fault"   // this machine could not go on
	StopEnded  DiscoveryStop = "console" // the console ended
)

// DiscoveryDetails is what a run knows beyond its numbers.
type DiscoveryDetails struct {
	// Name is that of the network in the configuration. It is a part of every
	// address: 10.0.0.5 in two networks is two addresses.
	Name    string      `json:"name"`
	Profile CareProfile `json:"profile,omitempty"`
	// StartsAt is when the hours of the network begin. The run waits for it.
	StartsAt time.Time     `json:"starts_at,omitzero"`
	Step     DiscoveryStep `json:"step,omitempty"`
	Stop     DiscoveryStop `json:"stop,omitempty"`
	// Contacts is how many pings, connections and questions were sent. Each has
	// a line in the record.
	Contacts int `json:"contacts"`
	// Silent is how many devices answered at first and not any more.
	Silent int `json:"silent"`
	// Untried is how many addresses this machine could not send to. Nothing is
	// known about them.
	Untried int `json:"untried"`
	// LeftOut is how many addresses of the network are not in Total, because the
	// configuration forbids them or gives them to another network, or because
	// they are the edges of a small part of one.
	LeftOut int `json:"left_out"`
	// Recognised is how many devices have a kind or a product. The others are
	// "found, not known".
	Recognised int `json:"recognised"`
	// Ping is false when this machine may not send pings. A device that refuses
	// no connection and opens none is then missed outside of the own segment.
	Ping bool `json:"ping"`
	// OwnSegment: the console stands in this network.
	OwnSegment bool `json:"own_segment"`
	// Rules is how many products the recognition rules know. 0: the content has
	// none, and devices are found without a name.
	Rules int `json:"rules"`
	// Seconds is about how long the whole run takes.
	Seconds int `json:"seconds"`
}

// DeviceValue is a statement about a device with its proof. An empty Text means
// that it is not known.
type DeviceValue struct {
	Text string `json:"text"`
	// Grade is said (by the device itself), derived (from what it says) or port
	// (from which ports are open).
	Grade string `json:"grade"`
	// Source is a half sentence: "the SSH greeting on port 22".
	Source string `json:"source"`
	Rule   string `json:"rule,omitempty"`
}

// DeviceProgram is a program that answered on a port. Its version is what it
// says, and no proof that a flaw is there or not.
type DeviceProgram struct {
	Port           int    `json:"port"`
	Service        string `json:"service"`
	Product        string `json:"product"`
	Maker          string `json:"maker,omitempty"`
	Version        string `json:"version,omitempty"`
	Package        string `json:"package,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	Rule           string `json:"rule"`
}

// DeviceAnswer is what a port said, cut into named fields. It is hostile text,
// on one line and without control characters.
type DeviceAnswer struct {
	Port    int               `json:"port"`
	Service string            `json:"service"`
	Fields  map[string]string `json:"fields"`
}

// DeviceDetails is what a run found out about a device.
type DeviceDetails struct {
	// Known is false for "found, not known". Answers then says what it told us.
	Known bool `json:"known"`
	// Kind is server, computer, virtualisation, management, printer, camera,
	// phone, network, firewall, storage, power or industrial.
	Kind    DeviceValue `json:"kind"`
	Maker   DeviceValue `json:"maker"`
	Product DeviceValue `json:"product"`
	Version DeviceValue `json:"version"`
	// Disagree is set when two answers speak of different systems. Behind one
	// address there can be several machines.
	Disagree string          `json:"disagree,omitempty"`
	Programs []DeviceProgram `json:"programs"`
	Answers  []DeviceAnswer  `json:"answers"`
	// Signs says how it was noticed: ping, port, refused, neighbour. When refused
	// is the only one, a firewall can have said it in the name of nobody.
	Signs []string `json:"signs"`
	// Card is the address of the network card, known only in the own segment.
	// CardNote is random for one that phones and virtual machines make up, and
	// shared for one that belongs to a pair of routers.
	Card     string `json:"card,omitempty"`
	CardNote string `json:"card_note,omitempty"`
	// Ending says why the contact ended early: industrial (a port of a
	// controller is open), errors (three in a row), silent (it answered before
	// and does not any more), stopped (the run was).
	Ending string `json:"ending,omitempty"`
}

// DiscoveryRecord is a part of the record of everything that a run has sent:
// lines of JSON, packed with gzip.
type DiscoveryRecord struct {
	DiscoveryID string
	Part        int
	Lines       int
	Packed      []byte
}
