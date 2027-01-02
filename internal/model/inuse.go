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
// have the flaw: a program on the disk can be started a minute later, and a device that
// somebody plugs in loads a part of the kernel. So the verdict, the priority and the number
// of what an update has to end stay as they are (SPEC section 5.4). It is one of the
// conditions behind the answer whether a flaw applies (applies.go, SPEC section 5.6).
//
// UseNotKnown is what remains when nothing is proven. UseOnDisk and those after it are
// answers that need a proof.
type UseState string

const (
	// UseNow: loaded, built in, running, or the machine starts it without a person: a service,
	// a job, a connection from outside, a login.
	UseNow UseState = "in_use"
	// UseNotKnown: nobody could look at everything that would show a use.
	UseNotKnown UseState = "not_known"
	// UseCanStart: nothing uses it now, and every ordinary account of the machine can start it
	// with more rights than it has itself, or have the kernel load it.
	UseCanStart UseState = "can_start"
	// UseOnDisk: it did not run and was not loaded when the scan looked. Nothing that was found
	// starts it, and the scan knows for this kind of thing what a use looks like.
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
	return []UseState{UseNow, UseNotKnown, UseCanStart, UseOnDisk, UseBlocked, UseNotInstalled, UseNotBuilt}
}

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
	// In use.
	HowLoaded    UseHow = "loaded"    // a part of the kernel that is loaded
	HowBuiltIn   UseHow = "built_in"  // it is in the kernel itself
	HowRuns      UseHow = "runs"      // a process runs it, or has it mapped
	HowOnDemand  UseHow = "on_demand" // it starts for a connection: systemd or inetd listens in its place
	HowStarts    UseHow = "starts"    // a service that starts on its own, and does not run at the moment
	HowScheduled UseHow = "scheduled" // cron or a timer starts it
	HowAtLogin   UseHow = "at_login"  // it starts when somebody logs in

	// Every ordinary account can.
	HowAnyAccount UseHow = "any_account" // start it with the rights of another account
	HowLoadable   UseHow = "loadable"    // have the kernel load it

	// It did not run, and it is not loaded.
	HowNotLoaded  UseHow = "not_loaded"
	HowNotRunning UseHow = "not_running"
	HowBlocked    UseHow = "blocked"     // by the configuration of modprobe
	HowLoadingOff UseHow = "loading_off" // the kernel loads nothing any more until it is started again
	HowNoPackage  UseHow = "no_package"
	HowNoSetting  UseHow = "no_setting"     // the kernel was built without it
	HowNoKernel   UseHow = "no_kernel_file" // the files never become a part of a kernel

	// Nobody knows.
	HowNotTold    UseHow = "not_told"    // the account may not look into other processes, or not at every job
	HowNotLooked  UseHow = "not_looked"  // the scan does not look at what runs on a target of this kind
	HowNoData     UseHow = "no_data"     // the content does not say which part it is
	HowNoList     UseHow = "no_list"     // the machine did not tell which parts or which files it has
	HowOtherBuild UseHow = "other_build" // the kernel that runs is another build than the one on the disk
	HowNewBuild   UseHow = "new_build"   // nobody has compared the build rules of this build of the kernel with those at hand
	HowRead       UseHow = "read"        // other programs read its files, and nothing shows that
	HowRecent     UseHow = "recent"      // it does not run, and somebody used or read it in the last weeks
	HowNamed      UseHow = "named"       // something that starts on its own names it
	HowNeeded     UseHow = "needed"      // a package that is in use needs it
	HowUnknownRun UseHow = "others_run"  // programs run of which nobody knows what they start
	HowAtStart    UseHow = "at_start"    // it is used while the machine starts
	HowOffline    UseHow = "offline"     // a file system on which nothing runs
)

// UseHows returns every value.
func UseHows() []UseHow {
	return []UseHow{HowLoaded, HowBuiltIn, HowRuns, HowOnDemand, HowStarts, HowScheduled, HowAtLogin, HowAnyAccount, HowLoadable, HowNotLoaded, HowNotRunning, HowBlocked, HowLoadingOff, HowNoPackage,
		HowNoSetting, HowNoKernel, HowNotTold, HowNotLooked, HowNoData, HowNoList, HowOtherBuild, HowNewBuild, HowRead, HowRecent, HowNamed, HowNeeded, HowUnknownRun, HowAtStart, HowOffline}
}

// Use is what is known about one flaw on one machine.
type Use struct {
	State UseState `json:"state"`
	How   UseHow   `json:"how"`
	// Part is the part of the kernel, or the program that uses the package.
	Part string `json:"part,omitempty"`
}

// Words says it to a person, in a few plain words without a full stop: "Cron or a timer starts
// it: curl". Nil is nobody knows.
func (u *Use) Words() string {
	if u == nil {
		return "Not known"
	}
	s := useWords[u.How]
	if s == "" {
		s = map[UseState]string{UseNow: "In use", UseCanStart: "Every account can start it", UseOnDisk: "Not running when we looked", UseBlocked: "Blocked", UseNotInstalled: "Not installed", UseNotBuilt: "Not in this build"}[u.StateOf()]
	}
	if s == "" {
		s = "Not known"
	}
	if u.Part != "" {
		s += ": " + u.Part
	}
	return s
}

var useWords = map[UseHow]string{
	HowLoaded: "Loaded now", HowBuiltIn: "In the kernel itself", HowRuns: "Runs now", HowOnDemand: "Starts for each connection", HowStarts: "Starts on its own", HowScheduled: "Cron or a timer starts it", HowAtLogin: "Starts when somebody logs in",
	HowAnyAccount: "Every account can start it with more rights", HowLoadable: "Every account can have it loaded",
	HowNotLoaded: "Not loaded when we looked", HowNotRunning: "Not running when we looked", HowBlocked: "Modprobe is told not to load it", HowLoadingOff: "Not loaded, and this kernel loads nothing more until its next start",
	HowNoPackage: "The package that brings it is not installed", HowNoSetting: "Not in this build of the kernel", HowNoKernel: "No part of a kernel",
	HowNotTold: "Not known, this account may not look at everything", HowNotLooked: "Not known, the scan does not read what runs there", HowNoData: "Not known, nobody says which part it is", HowNoList: "Not known, the machine did not tell what it has", HowOtherBuild: "Not known, another build of the kernel lies on the disk", HowNewBuild: "Not known, nobody has compared the build rules of this kernel",
	HowRead: "Not known, programs read its files unseen", HowRecent: "Not known, it does not run and was used or read in the last weeks", HowNamed: "Not known, something that starts on its own names it", HowNeeded: "Not known, something in use needs it",
	HowUnknownRun: "Not known, nobody knows what this one starts", HowAtStart: "Not known, it is used while the machine starts", HowOffline: "Not known, nothing runs on a file system",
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
	// no process shows which ones.
	Interpreters []string `json:"interpreters,omitempty"`
	// Looks is what was found about the installed packages in which flaws were found, by their
	// names. JobsHidden is true when not everything could be read that starts programs. Web is a
	// web server that runs, and OthersRun a program of which nobody knows what it starts: no
	// package brought it, or an interpreter runs it. Named are programs by their names that
	// something names which starts on its own, NamedPackages the packages of these programs, and
	// Started the files that it names. They stay in the scan, and what follows from them stands
	// in the findings.
	Looks         map[string]PackageLook `json:"-"`
	Named         map[string]string      `json:"-"`
	NamedPackages map[string]string      `json:"-"`
	Started       []string               `json:"-"`
	JobsHidden    bool                   `json:"-"`
	Web           string                 `json:"-"`
	OthersRun     string                 `json:"-"`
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
	// Place is the file, for a program of which no package is known. NoPackage says that the
	// package manager was asked and that none has brought it.
	Place     string `json:"place,omitempty"`
	NoPackage bool   `json:"no_package,omitempty"`
	Account   string `json:"account,omitempty"`
	// Processes is how many run. 0 is a program that waits to be started.
	Processes int       `json:"processes"`
	Since     time.Time `json:"since,omitzero"` // the start of the oldest one
	Unit      string    `json:"unit,omitempty"` // the service that starts it
	// Starts says how it starts when nothing runs: HowStarts or HowOnDemand.
	Starts UseHow     `json:"starts,omitempty"`
	Ports  []OpenPort `json:"ports,omitempty"`
	// Old is true when it runs from a file, or with a library, that is not the one on the
	// disk any more: an update came after its start. OldFile says that it is its own file, so
	// Version is installed and not what runs. Gone says that nothing is in the place of this
	// file: there was no update, and it cannot start again.
	Old     bool `json:"old,omitempty"`
	OldFile bool `json:"old_file,omitempty"`
	Gone    bool `json:"gone,omitempty"`
	// PortsHidden is true when this account may not see which ports it has. Without one in Ports
	// it is then not known whether it listens.
	PortsHidden bool `json:"ports_hidden,omitempty"`
	// ByName is true when this account may not see its file. Package is then the one package
	// that has a program with the name of the process.
	ByName bool `json:"by_name,omitempty"`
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

// PackageLook is what a scan knows about an installed package, whether something uses it or not.
type PackageLook struct {
	// Read is false when the list of its files could not be read. The others say what it has:
	// programs, libraries that the loader finds, libraries that a program loads by their names,
	// code of a script language or a virtual machine, data, and pages of a web server.
	Read                                          bool
	Programs, Libraries, Modules, Code, Data, Web bool
	// Served is true when the configuration of the machine leads to its pages.
	Served bool
	// RightsHidden is true when nobody knows whether one of its programs has capabilities.
	RightsHidden bool
	// NamedBy is something that starts on its own and names a program of it.
	NamedBy string
	// Told is true when the machine keeps the times at which its files were last read. LastUsed
	// is then the day, and LastFile the file. Both are empty when nobody has touched one for
	// weeks, or not since it was installed.
	Told     bool
	LastUsed time.Time
	LastFile string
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
	// TreeVersion is the source whose build rules they are. NotCompared is true when nobody has
	// held them against those of exactly this build, although the content knows its builds one by
	// one.
	TreeVersion string `json:"tree_version,omitempty"`
	NotCompared bool   `json:"not_compared,omitempty"`
	// Settings is one number for all settings that this build was made with, "" when they could
	// not be read or belong to another build. Two kinds of one kernel have another number each.
	Settings string `json:"settings,omitempty"`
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
	// InUse says how the package is used now, "" when nothing was seen to use it. Old is true
	// when something still runs with a file of it from before an update.
	InUse UseHow `json:"in_use,omitempty"`
	Old   bool   `json:"old,omitempty"`
}
