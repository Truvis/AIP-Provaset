package model

import "strings"

// Facts of devices and of programs outside of packages (SPEC section 4,
// docs/PLATFORMS.md section 2.3). A detection cannot ask for them: the rows of their
// makers are what they are for.

// DeviceFact says what a network system, a hypervisor, a storage system or another
// appliance is. The document of a device has OS as well, because rows are looked up by it
// in every document. Facts.SetDevice fills both.
type DeviceFact struct {
	// Kind is one of DeviceKinds. Empty when the device does not tell.
	Kind   string `json:"kind,omitempty"`
	Vendor string `json:"vendor,omitempty"` // "Fortinet"
	// System is the name under which rows speak about it: "fortios", "esxi".
	System string `json:"system"`
	// Version and Build are what the maker calls them, "8.0.3" and "24674464".
	Version string `json:"version,omitempty"`
	Build   string `json:"build,omitempty"`
	Model   string `json:"model,omitempty"` // as the device writes it
	// Hotfixes are repairs that leave the version as it was, by the names that the maker
	// gives them. Nil means that nobody knows them, and empty that there are none.
	Hotfixes []string `json:"hotfixes,omitzero"`
	// Read is how the version was asked for, one of DeviceReads.
	Read string `json:"read"`
	// Approved is true when a person has approved the identity of what answered: a host
	// key, a certificate or the engine id of SNMP. Without it nobody can say who
	// answered, and a finding is "potential".
	Approved bool `json:"approved"`
}

// Ways of asking a device.
const (
	ReadSNMP     = "snmp"     // SNMPv3
	ReadAPI      = "api"      // an interface of the maker over HTTPS
	ReadSSH      = "ssh"      // the command line
	ReadAnnounce = "announce" // what the device tells everybody without being asked, as over UPnP
	ReadDocument = "document" // a recorded document
)

// DeviceReads returns every value of DeviceFact.Read.
func DeviceReads() []string {
	return []string{ReadSNMP, ReadAPI, ReadSSH, ReadAnnounce, ReadDocument}
}

// DeviceKinds returns every value of DeviceFact.Kind. The search for devices
// (internal/outside/sweep) uses the same words.
func DeviceKinds() []string {
	return []string{"server", "computer", "virtualisation", "management", "printer", "camera", "phone", "network", "firewall", "storage", "power", "industrial"}
}

// FamilyDevice is OSFact.Family of a device.
const FamilyDevice = "device"

// EcosystemDevice, EcosystemProgram and EcosystemLib are the ecosystems of rows about
// systems, programs and libraries whose makers name versions. As with EcosystemWindows no
// detection can name them, and Ecosystem.Valid says false.
const (
	EcosystemDevice  Ecosystem = "device"
	EcosystemProgram Ecosystem = "program"
	EcosystemLib     Ecosystem = "lib"
)

// SetDevice puts a device into the document. version is the version in the form that the
// rows of its system have, for example "8.0.3-24674464" for ESXi. Empty means that it is
// not known, and the caller says why with AddUnknown("device.version", ...).
func (f *Facts) SetDevice(d DeviceFact, version string) {
	name := strings.TrimSpace(d.Vendor + " " + d.System)
	if d.Version != "" {
		name += " " + d.Version
	}
	f.Device = &d
	f.OS = &OSFact{ID: d.System, VersionID: version, Family: FamilyDevice, PrettyName: name}
	f.NotApplicable = deviceHasNot()
}

// deviceHasNot are the groups that no device has.
func deviceHasNot() []string {
	return []string{FactPkg, FactUnit, FactSSHD, FactSysctl, FactProc, FactKernel, FactKmod, FactParts}
}

// Trusted reports whether a version can clear a flaw: a person approved who answers, or
// the facts come from a recorded file. What a device calls out to everybody is never
// enough, because anybody can call that out.
func (d *DeviceFact) Trusted() bool {
	return d.Read == ReadDocument || d.Approved && d.Read != ReadAnnounce
}

// IsDevice reports whether the facts describe a device.
func (f *Facts) IsDevice() bool { return f != nil && f.Device != nil }

// Part is one program or library that no package manager of the system installed, or that
// lies inside of an application. Everything that can be there several times is here: two
// installations of Confluence, the instances of SQL Server, the jars of a web application.
type Part struct {
	Kind PartKind `json:"kind"`
	// Name is the name under which rows speak about it. For a program it comes from a
	// closed table of the reader ("confluence-data-center"), for a library it is the one
	// of its ecosystem ("org.apache.struts:struts2-core", "@scope/name").
	Name string `json:"name"`
	// Version is empty when it could not be read. Why then says why, and the program
	// counts as "not checked" and never as gone.
	Version string `json:"version,omitempty"`
	Why     string `json:"why,omitempty"`
	// Place is where it lies, for the person who has to update it. In a jar inside of a
	// war it goes on behind an exclamation mark. It never holds the name of a person: a
	// reader writes %USERPROFILE% or ~ in its place.
	Place string `json:"place,omitempty"`
	// Instance is its own name where the program gives one, as SQL Server does.
	Instance string `json:"instance,omitempty"`
	// Found is how the version was found, one of PartFounds.
	Found string `json:"found"`
	// Open is true when a running process has it open, and nil when nobody knows. A
	// library that no process has open is "potential".
	Open *bool `json:"open,omitempty"`
	// Package is the package of the distribution that the file belongs to. The rows of
	// the distribution decide about it then, and those of the maker do not.
	Package string `json:"package,omitempty"`
	// Patches are repairs that leave the version as it was, by the names that rows use
	// for them (Unless). Nil means that nobody looked.
	Patches []string `json:"patches,omitzero"`
}

// ScanTheContainer ends the reason of what lies inside of a container on the target. It is a
// target of its own, so it says nothing against what was found on the machine itself.
const ScanTheContainer = "scan it as a target of its own"

// OnlyContainers reports whether a reason, or every part of it, is about containers.
func OnlyContainers(reason string) bool {
	for part := range strings.SplitSeq(reason, "; ") {
		if !strings.HasSuffix(part, ScanTheContainer) {
			return false
		}
	}
	return true
}

// PartKind says what a part is.
type PartKind string

// Kinds of parts.
const (
	PartProgram        PartKind = "program"
	PartWindowsProgram PartKind = "windows-program"
	PartMaven          PartKind = "maven"
	PartPyPI           PartKind = "pypi"
	PartNPM            PartKind = "npm"
	PartComposer       PartKind = "composer"
)

// PartKinds returns every kind.
func PartKinds() []PartKind {
	return []PartKind{PartProgram, PartWindowsProgram, PartMaven, PartPyPI, PartNPM, PartComposer}
}

// Library reports whether a part of this kind is used by programs and does nothing alone.
func (k PartKind) Library() bool { return k != PartProgram && k != PartWindowsProgram }

// PartFounds returns every value of Part.Found: a file that holds the version, the name
// of a file, the head of a jar or of another archive, the list of files that a package
// brought along, a lock file, the list of installed programs of Windows, the version that
// stands in a program file of Windows, a line of a log, and a configuration file.
func PartFounds() []string {
	return []string{"version-file", "file-name", "manifest", "metadata", "lock-file", "registry", "file-version", "log", "configuration"}
}

// Names of the two groups in a facts document.
const (
	FactDevice = "device"
	FactParts  = "parts"
)

// MoreFactNames returns the groups that no detection can ask for and that no Linux host
// had before engine 0.5.0.
func MoreFactNames() []string { return []string{FactDevice, FactParts} }

// UnknownParts returns the path for programs or libraries that could not be looked for:
// all of them, those of one kind, or one by its name. A program in a directory that the
// account may not enter is unknown and never "not there".
func UnknownParts(kind PartKind, name string) string {
	switch {
	case kind == "":
		return FactParts
	case name == "":
		return FactParts + "." + string(kind)
	}
	return FactParts + "." + string(kind) + "." + name
}

// Unless is a repair that leaves the version as it was. The finding stands, and its text
// says "unless": nobody can see the repair in the version.
type Unless struct {
	// Patch is the name that the maker gives it.
	Patch string `json:"patch"`
	// Where says in words where a person can see it.
	Where string `json:"where,omitempty"`
}

// deviceUnknown is the part of the pattern of unknown paths that is about devices and
// parts, as in $defs/unknown_path of the facts schema.
const deviceUnknown = `device(\.(kind|version|build|model|hotfixes))?|parts(\.(program|windows-program|maven|pypi|npm|composer)(\.[A-Za-z0-9@][A-Za-z0-9._@:/+-]{0,199})?)?`
