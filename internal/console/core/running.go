package core

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/kernels"
	"provaset/internal/model"
)

// What a scan saw listen and run on a machine, and what has to start again before an
// update counts (design/PAGES.md section 10). All of it comes from the facts of the
// last good scan. Nothing is read for it alone: a scan looks at ports and programs
// only when a detection asks for them, and what nobody asked for is not known.
//
// A program belongs to a package when its file stands where the packages of the system
// put theirs, and exactly one installed package is known to bring it. In every other
// case nobody knows, and ProgramWhy says why. A name that looks alike proves nothing.

// PortsState says whether somebody knows which ports are open.
type PortsState string

const (
	// PortsRead: the list of all ports was read.
	PortsRead PortsState = "read"
	// PortsNotAsked: no detection asked for it on this machine. Ports of a program
	// that was looked at can be there.
	PortsNotAsked PortsState = "not_asked"
	// PortsUnread: it could not be read.
	PortsUnread PortsState = "not_read"
)

// ProgramWhy says why no package is known for a program.
type ProgramWhy string

const (
	// WhyNoTable: Provaset does not know which package brings a program of this name.
	WhyNoTable ProgramWhy = "not_known"
	// WhyNoFile: the account is not told which file the program runs from.
	WhyNoFile ProgramWhy = "file_not_read"
	// WhyOwnBuild: its file stands where no package of the system puts one.
	WhyOwnBuild ProgramWhy = "own_build"
	// WhyNoPackage: no installed package is known to bring it.
	WhyNoPackage ProgramWhy = "not_installed"
	// WhySeveral: more than one installed package can have brought it.
	WhySeveral ProgramWhy = "several"
	// WhyWhichOne: several places run a program of this name, or some that nobody
	// sees, and it is not known which of them this is.
	WhyWhichOne ProgramWhy = "which_one"
	// WhyNoName: the account is not told which program listens.
	WhyNoName ProgramWhy = "program_not_read"
)

// ProgramWhys returns every reason.
func ProgramWhys() []ProgramWhy {
	return []ProgramWhy{WhyNoTable, WhyNoFile, WhyOwnBuild, WhyNoPackage, WhySeveral, WhyWhichOne, WhyNoName}
}

// ListeningPort is a port that a machine listens on.
type ListeningPort struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	// Addresses are those that it listens on. "0.0.0.0" and "::" mean every one.
	Addresses []string `json:"addresses"`
	// Program is the name of the process, "" when the account is not told.
	Program string     `json:"program,omitempty"`
	Package string     `json:"package,omitempty"`
	Why     ProgramWhy `json:"why,omitempty"`
	// Findings are the open ones of the package. Nil when no package is known.
	Findings *PackageFindings `json:"findings,omitempty"`
}

// Local reports whether only the machine itself gets to the port.
func (p ListeningPort) Local() bool {
	return len(p.Addresses) > 0 && !slices.ContainsFunc(p.Addresses, func(a string) bool { return !strings.HasPrefix(a, "127.") && a != "::1" })
}

// MachineProgram is a program that a detection asked for.
type MachineProgram struct {
	Name string `json:"name"`
	// Unit is the service that starts it, "" when something else does.
	Unit string `json:"unit,omitempty"`
	// Running and Starts say whether it runs now, and whether it starts on its own.
	// Nil means that nobody knows.
	Running *bool `json:"running,omitempty"`
	Starts  *bool `json:"starts,omitempty"`
	// Old is true when it runs since before its update.
	Old bool `json:"old,omitempty"`
	// Package is the source package that brings it. Names are the names under which an
	// update can name this package: the source and what is installed of it.
	Package  string           `json:"package,omitempty"`
	Names    []string         `json:"names,omitempty"`
	Why      ProgramWhy       `json:"why,omitempty"`
	Findings *PackageFindings `json:"findings,omitempty"`
}

// PackageFindings count the open findings of a package on one machine, without what an
// exception covers.
type PackageFindings struct {
	N       int `json:"n"`
	Exposed int `json:"exposed"`
	Used    int `json:"used_in_attacks"`
	// Worst is the most urgent shown verdict, "" when nothing is open.
	Worst model.Verdict `json:"worst,omitempty"`
}

// MachineServices is what the last good scan saw listen and run.
type MachineServices struct {
	// Measured is false for a machine that no scan has looked at since the console
	// keeps this. The lists are then empty and say nothing.
	Measured bool             `json:"measured"`
	State    PortsState       `json:"ports_state,omitempty"`
	Ports    []ListeningPort  `json:"ports"`
	Programs []MachineProgram `json:"programs"`
	// Gaps is true when there may be more places that start one of the programs.
	Gaps bool `json:"gaps,omitempty"`
}

// Limits of MachineServices. A machine decides how many ports it has.
const (
	MaxPorts    = 200
	MaxPrograms = 100
)

// WithFindings puts the findings of a machine beside what listens and runs. cells are
// the numbers of its open findings by update.
func (s MachineServices) WithFindings(cells []GroupCell) MachineServices {
	byPackage := map[string]*PackageFindings{}
	for _, c := range cells {
		fix, err := ParseFixKey(c.Key)
		if err != nil || fix.Package == "" || c.Exception != "" {
			continue
		}
		f := byPackage[fix.Package]
		if f == nil {
			f = &PackageFindings{}
			byPackage[fix.Package] = f
		}
		f.add(c.Verdict, c.KEV, c.N)
	}
	sum := func(names []string) *PackageFindings {
		out := &PackageFindings{}
		for _, name := range names {
			if f := byPackage[name]; f != nil {
				out.N, out.Exposed, out.Used = out.N+f.N, out.Exposed+f.Exposed, out.Used+f.Used
				out.worse(f.Worst)
			}
		}
		return out
	}
	out := s
	out.Ports, out.Programs = slices.Clone(s.Ports), slices.Clone(s.Programs)
	names := map[string][]string{}
	for i, p := range out.Programs {
		if p.Package != "" {
			names[p.Package] = p.Names
			out.Programs[i].Findings = sum(p.Names)
		}
	}
	for i, p := range out.Ports {
		if p.Package != "" {
			out.Ports[i].Findings = sum(names[p.Package])
		}
	}
	return out
}

func (f *PackageFindings) add(v model.Verdict, used bool, n int) {
	if f.N += n; v == model.VerdictExposed || v == ExposedByVersion {
		f.Exposed += n
	}
	if used {
		f.Used += n
	}
	f.worse(v)
}

// worse keeps the more urgent one of two verdicts.
func (f *PackageFindings) worse(v model.Verdict) {
	all := ShownVerdicts()
	if i := slices.Index(all, v); i >= 0 && (f.Worst == "" || i < slices.Index(all, f.Worst)) {
		f.Worst = v
	}
}

// RestartKind says what has to start again after an update.
type RestartKind string

const (
	// RestartMachine: it is a kernel.
	RestartMachine RestartKind = "machine"
	// RestartService: a scan saw which programs of the package run.
	RestartService RestartKind = "service"
	// RestartUnknown: whatever uses the package, and nobody has looked what that is.
	RestartUnknown RestartKind = "not_known"
)

// RestartKinds returns every kind.
func RestartKinds() []RestartKind {
	return []RestartKind{RestartMachine, RestartService, RestartUnknown}
}

// Restart is what has to start again before an update counts.
type Restart struct {
	Kind RestartKind `json:"kind"`
	// Programs are those that a scan saw run on machines that need the update, the
	// one on the most machines first. A machine where nobody looked is not in the
	// numbers, so there can be more.
	Programs []RestartProgram `json:"programs,omitempty"`
}

// RestartProgram is a program that runs on some machines.
type RestartProgram struct {
	Name     string `json:"name"`
	Unit     string `json:"unit,omitempty"`
	Machines int    `json:"machines"`
}

// RestartOf says what an update asks for. programs are those that run from it.
func RestartOf(f Fix, programs []RestartProgram) Restart {
	switch {
	case f.Kernel():
		return Restart{Kind: RestartMachine}
	case len(programs) > 0:
		slices.SortStableFunc(programs, func(a, b RestartProgram) int {
			return cmp.Or(b.Machines-a.Machines, strings.Compare(a.Name, b.Name), strings.Compare(a.Unit, b.Unit))
		})
		return Restart{Kind: RestartService, Programs: programs}
	}
	return Restart{Kind: RestartUnknown}
}

// Names are the programs, each once.
func (r Restart) Names() []string {
	var out []string
	for _, p := range r.Programs {
		if !slices.Contains(out, p.Name) {
			out = append(out, p.Name)
		}
	}
	return out
}

// RunningReader reads what a scan saw run.
type RunningReader interface {
	// ServicesOf is what the last good scan saw on a machine, without findings.
	ServicesOf(ctx context.Context, machineID string) (MachineServices, error)
	// ProgramsOf returns the programs that run from the packages of some updates, by
	// the keys of these. With machines it looks at these alone, and otherwise at all
	// that need the update.
	ProgramsOf(ctx context.Context, fixKeys, machineIDs []string) (map[string][]RestartProgram, error)
}

// ServicesOfFacts reads what listens and runs from the facts of a machine.
func ServicesOfFacts(f *model.Facts) MachineServices {
	out := MachineServices{Measured: true, State: PortsNotAsked, Ports: []ListeningPort{}, Programs: []MachineProgram{}}
	if f == nil {
		return out
	}
	for _, u := range f.Unknown {
		switch ref, _ := model.ParseUnknownPath(u.Path); {
		case u.Path == model.UnknownListeners:
			out.State = PortsUnread
		case ref.Fact == model.FactInstances:
			out.Gaps = true
		}
	}
	if f.Listeners != nil {
		out.State = PortsRead
	}
	installed := sourcesInstalled(f)
	for _, program := range sortedNames(f.Instances) {
		for i := range f.Instances[program] {
			x := &f.Instances[program][i]
			p := MachineProgram{Name: Visible(program, 100), Unit: unitName(x.Name, program), Running: x.Running, Starts: x.Enabled, Old: x.Replaced != nil && *x.Replaced}
			if p.Running != nil && !*p.Running && (p.Starts == nil || !*p.Starts) {
				continue // it is there and nobody uses it
			}
			p.Package, p.Names, p.Why = packageOf(program, x.Exe, installed)
			out.addProgram(p)
			for _, l := range x.Listen {
				out.addPort(l, p.Name, p.Package, p.Why)
			}
		}
	}
	for _, unit := range sortedNames(f.Unit) {
		if active := f.Unit[unit].Active; active != nil && *active {
			name := strings.TrimSuffix(unit, ".service")
			out.addOther(MachineProgram{Name: Visible(name, 100), Unit: unitName(unit, ""), Running: active, Starts: f.Unit[unit].Enabled, Why: WhyNoTable})
		}
	}
	for _, name := range sortedNames(f.Proc) {
		if f.Proc[name].Running {
			out.addOther(MachineProgram{Name: Visible(name, 100), Running: model.Bool(true), Why: WhyNoTable})
		}
	}
	for _, l := range f.Listeners {
		name := Visible(l.Process, 64)
		pkg, why := out.programOfName(name)
		out.addPort(l, name, pkg, why)
	}
	slices.SortStableFunc(out.Ports, func(a, b ListeningPort) int {
		return cmp.Or(a.Port-b.Port, strings.Compare(a.Proto, b.Proto), strings.Compare(a.Program, b.Program))
	})
	return out
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// unitName is the name of what starts a program, "" when it says no more than the
// name of the program. The place of a file is not for everybody who may read the page.
func unitName(name, program string) string {
	if name == program || strings.Contains(name, "/") {
		return ""
	}
	return Visible(name, 100)
}

// UnitOK reports whether a name is one of a unit of systemd that may stand in a command.
// It comes from a machine.
func UnitOK(name string) bool {
	return packageName(name) && strings.HasSuffix(name, ".service")
}

// RestartPlan says how programs start again after an update.
type RestartPlan struct {
	// Units are what one "systemctl restart" takes: names, and quoted patterns for a service
	// with several instances.
	Units []string
	// Machine are programs that are left to a restart of the machine, because a restart while
	// it runs does harm: the bus that everything talks over, the network, the logins, the
	// containers. Loose are those of which no service is known that starts them.
	Machine, Loose []string
}

// notWhileItRuns are services that are left to a restart of the machine. Every administrator of
// Debian knows the list: needrestart leaves the same ones alone.
var notWhileItRuns = regexp.MustCompile(`^(?:dbus|dbus-broker|elogind|systemd-logind|systemd-networkd|network|networking|NetworkManager|ModemManager|wpa_supplicant|openvpn.*|wg-quick|strongswan.*|ipsec|bird|frr|quagga|` +
	`gdm[0-9]*|kdm|sddm|lightdm|xdm|lxdm|display-manager|getty|serial-getty|console-getty|container-getty|user|emergency|rescue|docker|libvirt.*|virt[a-z]+d|xendomains|lxcfs)$`)

// PlanRestart sorts programs into what a command can restart and what waits for the machine.
func PlanRestart(programs []RestartProgram) RestartPlan {
	var out RestartPlan
	add := func(to *[]string, name string) {
		if !slices.Contains(*to, name) {
			*to = append(*to, name)
		}
	}
	for _, p := range programs {
		name, _ := strings.CutSuffix(p.Unit, ".service")
		base, _, instances := strings.Cut(name, "@")
		switch {
		case notWhileItRuns.MatchString(base), p.Unit == "" && (p.Name == "systemd" || p.Name == "init"):
			add(&out.Machine, p.Name)
		case name == p.Unit || !packageName(base):
			add(&out.Loose, p.Name)
		case instances: // which ones there are stays on the machine
			add(&out.Units, "'"+base+"@*.service'")
		default:
			add(&out.Units, p.Unit)
		}
	}
	return out
}

// Command restarts the units, "" when there are none.
func (p RestartPlan) Command() string {
	if len(p.Units) == 0 {
		return ""
	}
	return "sudo systemctl restart " + strings.Join(p.Units, " ")
}

// addProgram takes in a place that runs a program.
func (s *MachineServices) addProgram(p MachineProgram) {
	if len(s.Programs) < MaxPrograms && !slices.ContainsFunc(s.Programs, func(x MachineProgram) bool {
		return x.Name == p.Name && x.Unit == p.Unit && x.Package == p.Package && x.Why == p.Why && x.Old == p.Old
	}) {
		s.Programs = append(s.Programs, p)
	}
}

// addOther takes in what a detection asked for by the name of a unit or a process
// alone, unless one of the places that run a program says the same and more.
func (s *MachineServices) addOther(p MachineProgram) {
	if !slices.ContainsFunc(s.Programs, func(x MachineProgram) bool { return x.Name == p.Name || p.Unit != "" && x.Unit == p.Unit }) {
		s.addProgram(p)
	}
}

// addPort takes in a socket. The same port on several addresses is one line.
func (s *MachineServices) addPort(l model.Listener, program, pkg string, why ProgramWhy) {
	for i := range s.Ports {
		p := &s.Ports[i]
		if p.Port != l.Port || p.Proto != l.Proto || p.Program != program && program != "" && p.Program != "" {
			continue
		}
		if !slices.Contains(p.Addresses, l.Address) {
			p.Addresses = append(p.Addresses, l.Address)
		}
		return
	}
	if len(s.Ports) < MaxPorts {
		s.Ports = append(s.Ports, ListeningPort{Proto: l.Proto, Port: l.Port, Addresses: []string{l.Address}, Program: program, Package: pkg, Why: why})
	}
}

// programOfName finds the package of a process by its name. The scan lists every
// place that runs a program that it was asked for, so the name is enough when all of
// them are the same.
func (s *MachineServices) programOfName(name string) (pkg string, why ProgramWhy) {
	if name == "" {
		return "", WhyNoName
	}
	why = WhyNoTable
	some := false
	for _, p := range s.Programs {
		if p.Name != name {
			continue
		}
		if some && (p.Package != pkg || p.Why != why) {
			return "", WhyWhichOne
		}
		some, pkg, why = true, p.Package, p.Why
	}
	if pkg != "" && s.Gaps {
		return "", WhyWhichOne // another one may run that nobody has seen
	}
	return pkg, why
}

// broughtBy are the source packages that bring a program, by the names that Debian,
// Ubuntu, Alpine and the Red Hat family have for them. PHP has the number of its
// version in the name and is in packagesOfProgram.
var broughtBy = map[string][]string{
	"sshd": {"openssh"}, "nginx": {"nginx"}, "httpd": {"apache2", "httpd"}, "smbd": {"samba"}, "nmbd": {"samba"}, "winbindd": {"samba"}, "samba": {"samba"},
	"squid": {"squid"}, "redis-server": {"redis", "valkey"}, "postfix": {"postfix"}, "named": {"bind9", "bind"}, "tomcat": {"tomcat", "tomcat8", "tomcat9", "tomcat10", "tomcat11"},
	"telnetd": {"inetutils"}, "miniserv": {"webmin", "usermin"},
}

// sourcesInstalled are the installed packages by the source that they were built from.
func sourcesInstalled(f *model.Facts) map[string][]string {
	out := map[string][]string{}
	for _, name := range sortedNames(f.Pkg) {
		source, _ := kernels.Alias(f.Pkg[name].EffectiveSource(name), "")
		out[source] = append(out[source], name)
	}
	return out
}

// packageOf finds the source package of a program from its file. names are those
// under which an update can name the package.
func packageOf(program, exe string, installed map[string][]string) (source string, names []string, why ProgramWhy) {
	brings := broughtBy[program]
	if program == "php-fpm" {
		for name := range installed {
			if rest, ok := strings.CutPrefix(name, "php"); ok && strings.Trim(rest, "0123456789.") == "" {
				brings = append(brings, name)
			}
		}
	}
	switch {
	case len(brings) == 0 && program != "php-fpm":
		return "", nil, WhyNoTable
	case exe == "":
		return "", nil, WhyNoFile
	case !model.PackagedFile(exe):
		return "", nil, WhyOwnBuild
	}
	for _, name := range brings {
		if len(installed[name]) == 0 {
			continue
		}
		if source != "" {
			return "", nil, WhySeveral
		}
		source = name
	}
	if source == "" {
		return "", nil, WhyNoPackage
	}
	names = append([]string{source}, installed[source]...)
	slices.Sort(names)
	return source, slices.Compact(names), ""
}
