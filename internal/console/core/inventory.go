package core

import (
	"slices"
	"strings"
	"time"
)

// What the pages about machines, access and scans show next to the records
// themselves.

// MachineGrouping is a way to divide a list of machines.
type MachineGrouping string

const (
	GroupNothing MachineGrouping = ""
	GroupOwner   MachineGrouping = "owner"
	GroupTag     MachineGrouping = "tag"
	GroupOS      MachineGrouping = "os"
	// GroupTrouble divides by TroubleOf.
	GroupTrouble MachineGrouping = "trouble"
)

// MachineCount is one group of machines in numbers. Key is the owner, the tag,
// the system or the trouble, and "" for machines without one.
type MachineCount struct {
	Key      string `json:"key"`
	Machines int    `json:"machines"`
	// NotChecked have no good last scan, or are switched off. Exposed have an
	// exposed finding that no exception covers.
	NotChecked int `json:"not_checked"`
	Exposed    int `json:"exposed"`
}

// SystemCount is a system with the number of machines that run it.
type SystemCount struct {
	OS       string `json:"os"`
	Machines int    `json:"machines"`
}

// PlannedScan is a schedule that takes a machine.
type PlannedScan struct {
	ScheduleID string `json:"schedule_id"`
	Name       string `json:"name"`
	// Tag is the tag that puts the machine into the schedule. All is true for a
	// schedule of all machines. Without either the machine is named in it.
	Tag string `json:"tag,omitempty"`
	All bool   `json:"all"`
	// NextRunAt is zero while the schedule is switched off.
	NextRunAt time.Time `json:"next_run_at,omitzero"`
}

// MachineLimits is what the configuration says about the way to machines.
type MachineLimits struct {
	// Networks are those that the console may connect to.
	Networks []string `json:"networks"`
	// Sources are the addresses from which it connects, as far as it knows
	// them, for the person who opens a firewall.
	Sources []string `json:"sources"`
	// AtOnce is how many machines are scanned at the same time.
	AtOnce int `json:"at_once"`
}

// AccessSource is one thing that detections ask a machine for, and how that
// went.
type AccessSource struct {
	// Fact is a group of facts, "os", "pkg", "unit", "proc", "listeners",
	// "sshd", "nginx" or "http", or one file, "kv./etc/ssh/ssh_config".
	Fact string `json:"fact"`
	Read bool   `json:"read"`
	// N is how many values were read. Value is a short result in its place, for
	// example the name of the system. It is text from the machine.
	N     int    `json:"n"`
	Value string `json:"value,omitempty"`
	// Hidden is how many of N this account is told only in part: open ports of which it may not
	// see the program.
	Hidden int `json:"hidden,omitempty"`
	// Reason says why it could not be read.
	Reason string `json:"reason,omitempty"`
	// Detections are the ids of those that ask for it. All is true when every
	// one does.
	Detections []string `json:"detections,omitempty"`
	All        bool     `json:"all,omitempty"`
}

// AccessBefore is how a machine could be read before an access check. The
// service that queues the check fills it in.
type AccessBefore struct {
	Trouble Trouble `json:"trouble,omitempty"`
	// Lost are the facts that it had lost by then.
	Lost []string `json:"lost,omitempty"`
}

// Before is the state of the machine for a check that is asked for now.
func (m Machine) Before() *AccessBefore {
	m.Outdated = false // it says nothing about the access
	return &AccessBefore{Trouble: TroubleOf(m), Lost: slices.Clone(m.Access.Lost)}
}

// ScanScope is what somebody asked to scan. A scan keeps it, so that it is
// called the same after a tag has gone to other machines.
type ScanScope struct {
	All  bool     `json:"all"`
	Tags []string `json:"tags,omitempty"`
	// Machine is the name of the first machine that was named.
	Machine string `json:"machine,omitempty"`
}

// ScopeOf is the scope of a request. machines are those that it means.
func ScopeOf(in NewScan, machines []Machine) ScanScope {
	s := ScanScope{All: in.All, Tags: slices.Clone(in.Tags)}
	if !in.All && len(in.Tags) == 0 && len(machines) > 0 {
		s.Machine = machines[0].Name
	}
	return s
}

// MachineScan is one machine in one scan.
type MachineScan struct {
	Scan Scan `json:"scan"`
	// Schedule is the name of the schedule that started it.
	Schedule string     `json:"schedule,omitempty"`
	Target   ScanTarget `json:"target"`
	// Changes are the first MaxMachineChanges findings that the scan opened,
	// closed or changed on the machine, Changed is how many there are.
	Changes []FindingChangeRow `json:"changes,omitempty"`
	Changed int                `json:"changed"`
}

// MaxMachineChanges bounds MachineScan.Changes.
const MaxMachineChanges = 3

// ScanSteps are the steps of one machine in a scan, in words.
func ScanSteps() []string {
	return []string{ScanPhaseLabel(PhaseConnect), ScanPhaseLabel(PhaseRead), ScanPhaseLabel(PhaseCheck), ScanPhaseLabel(PhaseStore)}
}

// Address is where a machine is reached, without the account and without a
// port that is the usual one: "10.20.1.15", "https://shop.example.com" or the
// path of a mounted file system.
func (m Machine) Address() string {
	rest, ok := strings.CutPrefix(m.Target, "ssh://")
	if !ok {
		return strings.TrimPrefix(m.Target, "rootfs:")
	}
	return strings.TrimSuffix(rest[strings.LastIndexByte(rest, '@')+1:], ":22")
}

// WithoutLogin takes the name of the account out of a target: ssh://10.0.0.1:22.
func WithoutLogin(target string) string {
	rest, ok := strings.CutPrefix(target, "ssh://")
	if !ok {
		return target
	}
	return "ssh://" + rest[strings.LastIndexByte(rest, '@')+1:]
}
