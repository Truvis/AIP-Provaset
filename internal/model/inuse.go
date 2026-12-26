package model

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// UseState says what a machine does with the thing that a flaw is in: a part of its
// kernel, or a program or library of a package. It never says that the machine does not
// have the flaw. A part that lies on the disk can be loaded later, also by an ordinary
// account or by a device that somebody plugs in, so the verdict, the priority and the
// number of what an update has to end stay as they are (SPEC section 5.4).
type UseState string

const (
	// UseNow: loaded, built in, running, or it starts without a person.
	UseNow UseState = "in_use"
	// UseNotKnown: nobody could look, or what was read does not fit together. It counts
	// like UseNow everywhere.
	UseNotKnown UseState = "not_known"
	// UseOnDisk: it is there, and it is not loaded or does not run at the moment.
	UseOnDisk UseState = "on_disk"
	// UseBlocked: it is on the disk, and the settings of the machine keep it from being loaded.
	UseBlocked UseState = "blocked"
	// UseNotInstalled: this kernel was built with the part, and the package that brings it
	// is not installed.
	UseNotInstalled UseState = "not_installed"
	// UseNotBuilt: this build of the kernel does not have it. The settings of exactly this
	// build say so.
	UseNotBuilt UseState = "not_built"
)

// UseStates returns every state, the most urgent first.
func UseStates() []UseState {
	return []UseState{UseNow, UseNotKnown, UseOnDisk, UseBlocked, UseNotInstalled, UseNotBuilt}
}

// Counts reports whether a flaw in this state is counted like one in use.
func (s UseState) Counts() bool { return s == UseNow || s == UseNotKnown || s == "" }

// Rank is higher for the more urgent state.
func (s UseState) Rank() int {
	if s == "" {
		s = UseNotKnown
	}
	all := UseStates()
	return len(all) - slices.Index(all, s)
}

// UseHow says how somebody knows.
type UseHow string

const (
	HowLoaded     UseHow = "loaded"      // a part of the kernel that is loaded
	HowBuiltIn    UseHow = "built_in"    // it is in the kernel itself
	HowRuns       UseHow = "runs"        // a process runs it, or has it mapped
	HowStarts     UseHow = "starts"      // a service that starts on its own, and does not run at the moment
	HowOnDemand   UseHow = "on_demand"   // systemd listens in its place and starts it
	HowAnyAccount UseHow = "any_account" // every account can start it with the rights of another one
	HowNotLoaded  UseHow = "not_loaded"
	HowNotRunning UseHow = "not_running"
	HowBlocked    UseHow = "blocked"     // by the configuration of modprobe
	HowLoadingOff UseHow = "loading_off" // the kernel loads nothing any more until it is started again
	HowNoPackage  UseHow = "no_package"
	HowNoSetting  UseHow = "no_setting"     // the kernel was built without it
	HowNoKernel   UseHow = "no_kernel_file" // the files never become a part of a kernel
	HowNotTold    UseHow = "not_told"       // the account may not look into other processes
	HowNoData     UseHow = "no_data"        // the content does not say which part it is
	HowNoList     UseHow = "no_list"        // the machine did not tell which parts it has
	HowOtherBuild UseHow = "other_build"    // the kernel that runs is another build than the one on the disk
	HowRead       UseHow = "read"           // other programs read its files, and nobody sees that
	HowAtStart    UseHow = "at_start"       // it is used while the machine starts
	HowOffline    UseHow = "offline"        // a file system on which nothing runs
)

// UseHows returns every value.
func UseHows() []UseHow {
	return []UseHow{HowLoaded, HowBuiltIn, HowRuns, HowStarts, HowOnDemand, HowAnyAccount, HowNotLoaded, HowNotRunning, HowBlocked, HowLoadingOff, HowNoPackage,
		HowNoSetting, HowNoKernel, HowNotTold, HowNoData, HowNoList, HowOtherBuild, HowRead, HowAtStart, HowOffline}
}

// Use is what is known about one flaw on one machine.
type Use struct {
	State UseState `json:"state"`
	How   UseHow   `json:"how"`
	// Part is the part of the kernel, or the program that uses the package.
	Part string `json:"part,omitempty"`
}

// Reach says from where a program can be reached. No firewall is looked at.
type Reach string

const (
	ReachAll     Reach = "all_addresses"  // it listens on every address of the machine
	ReachSome    Reach = "some_addresses" // on one address or a few
	ReachLocal   Reach = "this_machine"   // only programs on the machine itself get to it
	ReachNone    Reach = "no_port"        // it listens nowhere
	ReachUnknown Reach = "not_known"
)

// Reaches returns every value, the widest first.
func Reaches() []Reach { return []Reach{ReachAll, ReachSome, ReachUnknown, ReachLocal, ReachNone} }

// RunningFact is what runs on a target at the moment of the scan (SPEC section 4). It has
// no command line and no argument, and a directory of a person is written as "~". No
// detection can ask for it, and no verdict rests on it.
type RunningFact struct {
	// Complete is true when the account could look into every program that runs. A package
	// that is in no list below is then not used at the moment. Without it nobody knows.
	Complete bool `json:"complete"`
	// Programs are the programs that run, and those that a service manager starts.
	Programs []RunningProgram `json:"programs"`
	// Ports are open ports of which nobody knows the program.
	Ports []OpenPort `json:"ports,omitempty"`
	// Packages are the installed packages that something uses, by the name of the package.
	Packages []PackageUse `json:"packages"`
	// Interpreters are the languages whose programs run. They read files of packages, and
	// nothing shows which ones.
	Interpreters []string `json:"interpreters,omitempty"`
	// NotKnown says in sentences what could not be looked at.
	NotKnown []string `json:"not_known,omitempty"`
}

// RunningProgram is one program with all of its processes.
type RunningProgram struct {
	Name string `json:"name"`
	// With is the interpreter, for a program that one runs: "python3.13".
	With    string `json:"with,omitempty"`
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"` // of the package
	// Place is the file, for a program that no package brought.
	Place   string `json:"place,omitempty"`
	Account string `json:"account,omitempty"`
	// Processes is how many run. 0 is a program that waits to be started.
	Processes int       `json:"processes"`
	Since     time.Time `json:"since,omitzero"` // the start of the oldest one
	Unit      string    `json:"unit,omitempty"` // the service that starts it
	// Starts says how it starts when nothing runs: HowStarts or HowOnDemand.
	Starts UseHow     `json:"starts,omitempty"`
	Ports  []OpenPort `json:"ports,omitempty"`
	// Old is true when it runs from a file, or with a library, that is not the one on the
	// disk any more: an update came after its start.
	Old bool `json:"old,omitempty"`
}

// Reach is from where the program can be reached.
func (p RunningProgram) Reach() Reach { return ReachOf(p.Ports) }

// OpenPort is a port that somebody listens on.
type OpenPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// String is "tcp 10.0.0.1:443", as other programs write it.
func (p OpenPort) String() string {
	return p.Proto + " " + net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
}

// ReachOf is the widest reach of some ports.
func ReachOf(ports []OpenPort) Reach {
	out := ReachNone
	for _, p := range ports {
		switch {
		case p.Address == "0.0.0.0" || p.Address == "::":
			return ReachAll
		case Loopback(p.Address):
			if out == ReachNone {
				out = ReachLocal
			}
		default:
			out = ReachSome
		}
	}
	return out
}

// Loopback reports whether an address belongs to the machine alone.
func Loopback(address string) bool {
	return address == "::1" || len(address) > 4 && address[:4] == "127." || len(address) > 11 && address[:11] == "::ffff:127."
}

// Wider returns the wider one of two.
func Wider(a, b Reach) Reach {
	all := Reaches()
	if a == "" || b != "" && slices.Index(all, b) < slices.Index(all, a) {
		return b
	}
	return a
}

// PackageUse says how an installed package is used.
type PackageUse struct {
	Package string `json:"package"`
	How     UseHow `json:"how"`
	// Programs are the names of those that use it, at most MaxUsers.
	Programs []string `json:"programs,omitempty"`
	Reach    Reach    `json:"reach,omitempty"` // the widest of these programs
	// Old is true when a program still has a file of the package from before an update.
	Old bool `json:"old,omitempty"`
}

// MaxUsers is the most programs that are named for one package.
const MaxUsers = 12

// KernelPartsFact is what a machine says about the parts of the kernel that runs. The full
// lists stay in the scan: a kernel has thousands of parts.
type KernelPartsFact struct {
	// Release is the kernel that runs. OfHost is true in a container: it is the kernel of
	// the machine that the container is on, and its flaws are not those of the container.
	Release string `json:"release"`
	OfHost  bool   `json:"of_host,omitempty"`
	// Loaded are the parts that are loaded now, in the order of their names.
	Loaded []string `json:"loaded,omitempty"`
	// BuiltIn, OnDisk and Blocked are numbers: parts in the kernel itself, parts on the disk
	// (the loaded ones among them), and those of them that modprobe is told not to load.
	BuiltIn int `json:"built_in,omitempty"`
	OnDisk  int `json:"on_disk,omitempty"`
	Blocked int `json:"blocked,omitempty"`
	// LoadingOff is true when the kernel loads nothing more until it is started again.
	LoadingOff bool `json:"loading_off,omitempty"`
	// Tree names the build rules that the parts were looked up in, "" when there are none for
	// this kernel. Proven is true when these rules passed the check against a real build of
	// this distribution, and the settings of this build could be read.
	Tree   string `json:"tree,omitempty"`
	Proven bool   `json:"proven,omitempty"`
	// NotKnown says in sentences what could not be read.
	NotKnown []string `json:"not_known,omitempty"`
}

// Inventory is what a machine has and runs, for its page in the console, for an export, and
// for the comparison of two scans.
type Inventory struct {
	// Complete is that of RunningFact.
	Complete bool             `json:"complete"`
	Programs []RunningProgram `json:"programs"`
	Ports    []OpenPort       `json:"ports,omitempty"`
	Kernel   *KernelPartsFact `json:"kernel,omitempty"`
	// Packages are all installed packages by name.
	Packages []InventoryPackage `json:"packages"`
	NotKnown []string           `json:"not_known,omitempty"`
}

// PortsNotRead is the start of the sentence in NotKnown that says that nobody knows which
// ports are open.
const PortsNotRead = "the open ports cannot be read"

// PortsRead reports whether the list of the ports is complete.
func (i *Inventory) PortsRead() bool {
	return !slices.ContainsFunc(i.NotKnown, func(s string) bool { return strings.HasPrefix(s, PortsNotRead) })
}

// InventoryPackage is one installed package.
type InventoryPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source,omitempty"` // when it has another name
	Arch    string `json:"arch,omitempty"`
	// Maker is who built it, as the package itself says. Packages of Debian, Ubuntu and
	// Alpine do not say it, and it is empty then.
	Maker string `json:"maker,omitempty"`
	// InUse says how the package is used now, "" when nothing was seen to use it.
	InUse UseHow `json:"in_use,omitempty"`
}
