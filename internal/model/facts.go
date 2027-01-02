package model

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Facts is what collectors produce for one target and what detection tests
// supply (SPEC section 4). It is validated by schema/facts.schema.json.
//
// A nil map, slice or pointer means the group was not collected. An empty
// non-nil value means it was collected and nothing was there (for example no
// listeners). A fact that was requested and could not be collected is listed
// in Unknown under its canonical path, and is never left empty instead.
//
// Evaluation rule that follows from "unknown is never reported as not
// exposed": a group that an expression reads, that is nil here and that is not
// listed in Unknown, is treated as unknown ("not collected").
type Facts struct {
	Target *TargetInfo `json:"target,omitempty"`
	// OS comes from /etc/os-release. Always collected.
	OS *OSFact `json:"os,omitempty"`
	// Pkg holds installed packages keyed by binary package name. Always
	// collected. When several instances share a name (multi-arch, several
	// kernels) the collector keeps the lowest version.
	Pkg map[string]PkgFact `json:"pkg,omitzero"`
	// Depends are the names of the packages that each package needs, with every choice. A name
	// that several packages stand for has these packages. It is no part of a facts document, and
	// nil when nobody has read it.
	Depends map[string][]string `json:"-"`
	// Snaps are the names of the installed snaps that are programs, without what
	// other snaps need. Their versions are not read, so nothing is compared.
	Snaps []string `json:"snaps,omitempty"`
	// Unit is keyed by unit name, for example "cups-browsed.service".
	Unit map[string]UnitFact `json:"unit,omitzero"`
	// Listeners holds listening TCP and UDP sockets.
	Listeners []Listener `json:"listeners,omitzero"`
	// SSHD is the effective sshd configuration with lower-case keywords. A
	// keyword that appears more than once keeps all its values, joined by a
	// single space in order of appearance.
	SSHD  map[string]string `json:"sshd,omitzero"`
	Nginx *NginxFact        `json:"nginx,omitempty"`
	// KV is keyed by file path, then by lower-cased key. The value is the
	// token list of the last assignment. In a file with sections every key is
	// there a second time as "section.key", and a plain key that is set in
	// more than one section has the single token KVAmbiguous. A file that
	// does not exist is a known, empty map. A file that exists and cannot be
	// read is unknown.
	KV map[string]map[string][]string `json:"kv,omitzero"`
	// File holds metadata only, keyed by path.
	File map[string]FileFact `json:"file,omitzero"`
	// Sysctl is keyed by dotted key. Values are the trimmed file content.
	Sysctl map[string]string `json:"sysctl,omitzero"`
	// Proc is keyed by process name (comm).
	Proc map[string]ProcFact `json:"proc,omitzero"`
	// Product is keyed by product name from KnownProducts. A product that is
	// not installed has no entry. A version command that fails is unknown,
	// and so is the version of a binary found on an offline target.
	Product map[string]ProductFact `json:"product,omitzero"`
	// Kernel describes the running kernel. Unknown on an offline target.
	Kernel *KernelFact `json:"kernel,omitempty"`
	// Kmod is keyed by module name, with "_" for "-".
	Kmod map[string]KmodFact `json:"kmod,omitzero"`
	// Ini, Directives, XMLConf, JSONConf and YAMLConf are keyed by file path,
	// then by the key as the request wrote it. See Settings.
	Ini        map[string]Settings `json:"ini,omitzero"`
	Directives map[string]Settings `json:"directives,omitzero"`
	HTTPD      *HTTPDFact          `json:"httpd,omitempty"`
	XMLConf    map[string]Settings `json:"xmlconf,omitzero"`
	PHP        *PHPFact            `json:"php,omitempty"`
	JSONConf   map[string]Settings `json:"jsonconf,omitzero"`
	YAMLConf   map[string]Settings `json:"yamlconf,omitzero"`
	// Instances is keyed by the name of a program from Programs. The list
	// holds every place that runs the program or can start it. When there may
	// be more places than it has, UnknownInstancesComplete is in Unknown.
	Instances map[string][]Instance `json:"instances,omitzero"`
	// Facts of Windows. See windows.go.
	WinUpdate  *WinUpdateFact         `json:"winupdate,omitempty"`
	WinReg     map[string]WinRegFact  `json:"winreg,omitzero"`
	WinSvc     map[string]WinSvcFact  `json:"winsvc,omitzero"`
	WinRole    map[string]WinRoleFact `json:"winrole,omitzero"`
	SecureBoot *SecureBootFact        `json:"secureboot,omitempty"`
	// Running is what runs at the moment, and KernelParts what the kernel that runs is made
	// of. No detection can ask for them. See inuse.go.
	Running     *RunningFact     `json:"running,omitempty"`
	KernelParts *KernelPartsFact `json:"kernel_parts,omitempty"`
	// Readings are the answers to what the conditions of flaws ask, by the name of the
	// question. No detection can ask for them. See readings.go.
	Readings map[string]Reading `json:"readings,omitempty"`
	// Advisories is what the package manager of the target says. See advisories.go.
	Advisories *AdvisoriesFact `json:"advisories,omitempty"`
	// Device is what a network system or another appliance says about itself, and Parts
	// are the programs and libraries outside of packages. See device.go.
	Device *DeviceFact `json:"device,omitempty"`
	Parts  []Part      `json:"parts,omitzero"`
	// NotApplicable lists groups that this kind of target cannot have, as a
	// Windows machine has no pkg. Only the engine puts a name on it.
	NotApplicable []string `json:"not_applicable,omitzero"`
	// Unknown lists every fact that could not be collected.
	Unknown []UnknownFact `json:"unknown,omitzero"`
}

// KVAmbiguous is the only token of a kv key that is set in more than one
// section of a file. The key is there, so "key" in kv[path] is true. Which of
// the values it has depends on the section, so reading it is unknown.
const KVAmbiguous = "<set in more than one section>"

// TargetInfo identifies where a facts document came from.
type TargetInfo struct {
	ID          string    `json:"id"`
	Transport   string    `json:"transport"` // one of the Transport constants, without TransportHTTP
	CollectedAt time.Time `json:"collected_at,omitzero"`
}

// OSFact is the identity of the target's distribution.
type OSFact struct {
	ID         string `json:"id"`                    // os-release ID, lower case: "debian", "ubuntu", "rhel", "alpine"
	VersionID  string `json:"version_id,omitempty"`  // os-release VERSION_ID: "12", "22.04", "9.4", "3.19.1"
	Family     string `json:"family,omitempty"`      // "debian", "rhel", "alpine", "suse", "windows", "device" or ""
	PrettyName string `json:"pretty_name,omitempty"` // os-release PRETTY_NAME
	// The rest is for Windows only. For a device ID is its system and VersionID its
	// version in the form that its rows have (Facts.SetDevice).
	Build        string `json:"build,omitempty"`        // "10.0.20348.6016"
	Installation string `json:"installation,omitempty"` // "Server", "Server Core" or "Client"
	Edition      string `json:"edition,omitempty"`      // "ServerStandard"
	Arch         string `json:"arch,omitempty"`         // "x64", "arm64" or "x86"
}

// PkgFact is one installed package.
type PkgFact struct {
	// Version is the installed version in the native format, epoch included.
	Version string `json:"version"`
	// Source is the source package name. Collectors always fill it. It equals
	// the binary name when the package manager records no source.
	Source string `json:"source,omitempty"`
	// SourceVersion is the source package version when it differs from
	// Version (dpkg "Source: name (version)"). Rows with package_kind "source"
	// compare against SourceVersion when it is set, otherwise against Version.
	SourceVersion string `json:"source_version,omitempty"`
	Manager       string `json:"manager,omitempty"` // ManagerDpkg, ManagerRPM or ManagerAPK
	Arch          string `json:"arch,omitempty"`
	// Module is the module stream an rpm was built for, as "name:stream":
	// the first two parts of its MODULARITYLABEL. Empty for every other
	// package. Rows of a module stream hold only for packages of the stream.
	Module string `json:"module,omitempty"`
	// Vendor says who built the package, as far as its database tells: the
	// VENDOR of an rpm, the Origin of a deb. NoVendor is an rpm without one,
	// and an apk that names no commit of a package tree, which every package
	// that Alpine built does. Empty means that nobody asked or that a deb has
	// no such field, as those of Debian and Ubuntu.
	Vendor string `json:"vendor,omitempty"`
}

// NoVendor is the Vendor of a package that names nobody.
const NoVendor = "(none)"

// EffectiveSource returns the source package name, falling back to the given
// binary name when Source is empty.
func (p PkgFact) EffectiveSource(binaryName string) string {
	if p.Source != "" {
		return p.Source
	}
	return binaryName
}

// EffectiveSourceVersion returns SourceVersion, or Version when it is empty.
func (p PkgFact) EffectiveSourceVersion() string {
	if p.SourceVersion != "" {
		return p.SourceVersion
	}
	return p.Version
}

// UnitFact is the state of one systemd unit. A nil field could not be
// collected and has a matching entry in Facts.Unknown. A unit that does not
// exist is known: enabled false, active false.
type UnitFact struct {
	Enabled *bool `json:"enabled,omitempty"`
	Active  *bool `json:"active,omitempty"`
}

// Listener is one listening socket.
type Listener struct {
	Proto   string `json:"proto"`             // "tcp" or "udp"
	Address string `json:"address"`           // "0.0.0.0", "::", "127.0.0.1", ...
	Port    int    `json:"port"`              // 0 to 65535
	Process string `json:"process,omitempty"` // process name when the source reports it
}

// NginxFact is the nginx view of a target. Version and Modules need the nginx
// binary. On an offline rootfs they are unknown (UnknownNginxVersion,
// UnknownNginxModules) while Directives are still parsed from files.
type NginxFact struct {
	Version    string           `json:"version,omitempty"`
	Modules    []string         `json:"modules,omitzero"`
	Directives []NginxDirective `json:"directives,omitzero"`
}

// NginxDirective is one directive from the parsed configuration, includes
// followed.
type NginxDirective struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
	// Context is the chain of enclosing blocks joined by "/", for example
	// "http/server" or "http/server/location". Top-level directives have
	// context "main".
	Context string `json:"context"`
	// Block numbers the block the directive stands in, 0 for the top level.
	// For a directive that opens a block it is the number of that block. Two
	// directives with the same number stand in the same block. Blocks holds
	// the numbers of all blocks around it, the outermost first and Block
	// last. Numbers follow the order of the configuration. They mean nothing
	// outside one facts document.
	Block  int   `json:"block,omitempty"`
	Blocks []int `json:"blocks,omitempty"`
	// At is the file and the line: "/etc/nginx/conf.d/site.conf line 9". It is for people, and
	// no expression can read it.
	At string `json:"at,omitempty"`
}

// FileFact is metadata of one path. No content.
type FileFact struct {
	Exists bool `json:"exists"`
	// Mode is four octal digits such as "0644". Empty when the file does not
	// exist.
	Mode string `json:"mode,omitempty"`
	Size int64  `json:"size"`
}

// ProcFact says whether a process with the requested name is running.
type ProcFact struct {
	Running bool `json:"running"`
}

// ProductFact is the version a known product reports about itself.
type ProductFact struct {
	// Version is what the first program in the search order reports.
	Version string `json:"version"`
	// Others holds the versions of further programs of the product in the
	// places the engine knows, as far as they differ from Version.
	Others []string `json:"others,omitempty"`
}

// UnknownFact records one fact that could not be collected.
type UnknownFact struct {
	Path   string `json:"path"`   // canonical path, see the Unknown* helpers
	Reason string `json:"reason"` // short and specific, for example "offline rootfs: no runtime state"
}

// Bool returns a pointer to b. It is a convenience for UnitFact fields.
func Bool(b bool) *bool { return &b }

// Canonical unknown paths that take no parameter.
const (
	UnknownOS           = "os"
	UnknownPkg          = "pkg"
	UnknownListeners    = "listeners"
	UnknownSSHD         = "sshd"
	UnknownNginx        = "nginx"         // the whole nginx fact
	UnknownNginxVersion = "nginx.version" // only the version, directives are known
	UnknownNginxModules = "nginx.modules" // only the module list
)

// UnknownUnitEnabled returns "unit.<name>.enabled".
func UnknownUnitEnabled(name string) string { return "unit." + name + ".enabled" }

// UnknownUnitActive returns "unit.<name>.active".
func UnknownUnitActive(name string) string { return "unit." + name + ".active" }

// UnknownKV returns "kv.<path>".
func UnknownKV(path string) string { return "kv." + path }

// UnknownFile returns "file.<path>".
func UnknownFile(path string) string { return "file." + path }

// UnknownSysctl returns "sysctl.<key>".
func UnknownSysctl(key string) string { return "sysctl." + key }

// UnknownProc returns "proc.<name>".
func UnknownProc(name string) string { return "proc." + name }

// UnknownProduct returns "product.<name>".
func UnknownProduct(name string) string { return "product." + name }

// UnknownProductOthers returns "product.<name>.others": more than one program
// of the product is on the target, and the version of a further one is
// unknown.
func UnknownProductOthers(name string) string { return UnknownProduct(name) + ".others" }

// unknownPathRE is the same pattern as $defs/unknown_path in the facts schema.
var unknownPathRE = regexp.MustCompile(`^(os|pkg|listeners|sshd|nginx|nginx\.version|nginx\.modules|unit\.[A-Za-z0-9_][A-Za-z0-9_.@:+-]*\.(enabled|active)|(kv|file)\./[A-Za-z0-9_.@:+/-]+|(sysctl|proc|product)\.[A-Za-z0-9_][A-Za-z0-9_.@:+-]*|` +
	`kernel(\.(release|package|package_version|newer_installed|args))?|kmod\.[A-Za-z0-9_]{1,64}\.(loaded|builtin|available|blocked|blacklisted)|` +
	`(ini|directives|xmlconf|jsonconf|yamlconf)\./[A-Za-z0-9_.@:+/-]+(#[A-Za-z0-9_*][A-Za-z0-9_.@:+/* -]{0,99})?|` +
	`httpd(\.(version|modules|directives\.[a-z0-9_]{1,64}))?|php|advisories|instances\.[a-z-]{1,32}(\.complete)?|` + windowsUnknown + `|` + deviceUnknown + `)$`)

// MaxUnknownPathLen bounds a canonical unknown path: a fact name, a path of at
// most MaxParamLen and a key of at most MaxKeyLen.
const MaxUnknownPathLen = 320

// ValidUnknownPath reports whether p is a canonical unknown path.
func ValidUnknownPath(p string) bool {
	return len(p) <= MaxUnknownPathLen && unknownPathRE.MatchString(p)
}

// UnknownRef is a canonical unknown path split into its parts.
type UnknownRef struct {
	Fact  string // fact name: "os", "pkg", "unit", "kv", ...
	Param string // unit name, path, key or name. Empty for facts without one.
	Field string // "enabled" or "active" for unit, "version" or "modules" for nginx, a field of kernel, kmod or httpd, "complete" for instances, else ""
	Key   string // the setting, for a fact that has keys, when only that one is unknown
}

// ParseUnknownPath splits a canonical unknown path. ok is false when p is not
// canonical.
func ParseUnknownPath(p string) (ref UnknownRef, ok bool) {
	if !ValidUnknownPath(p) {
		return UnknownRef{}, false
	}
	fact, rest, hasRest := strings.Cut(p, ".")
	if !hasRest {
		return UnknownRef{Fact: fact}, true
	}
	switch fact {
	case FactNginx:
		return UnknownRef{Fact: fact, Field: rest}, true
	case FactKernel, FactOS, FactWinUpdate, FactSecureBoot, FactDevice:
		return UnknownRef{Fact: fact, Field: rest}, true
	case FactHTTPD:
		field, name, _ := strings.Cut(rest, ".")
		return UnknownRef{Fact: fact, Field: field, Key: name}, true
	case FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf:
		file, key, _ := strings.Cut(rest, "#")
		return UnknownRef{Fact: fact, Param: file, Key: key}, true
	case FactInstances:
		return parseInstancesPath(rest), true
	case FactParts:
		kind, name, _ := strings.Cut(rest, ".")
		return UnknownRef{Fact: fact, Param: kind, Key: name}, true
	case FactWinSvc:
		name, field, _ := strings.Cut(rest, ".")
		return UnknownRef{Fact: fact, Param: name, Field: field}, true
	case FactUnit, FactKmod:
		i := strings.LastIndex(rest, ".")
		return UnknownRef{Fact: fact, Param: rest[:i], Field: rest[i+1:]}, true
	}
	return UnknownRef{Fact: fact, Param: rest}, true
}

// AddUnknown records that the fact at path could not be collected. A path that
// is already listed keeps its first reason.
func (f *Facts) AddUnknown(path, reason string) {
	for _, u := range f.Unknown {
		if u.Path == path {
			return
		}
	}
	f.Unknown = append(f.Unknown, UnknownFact{Path: path, Reason: reason})
}

// IsUnknown reports whether path is listed in Unknown. It matches the exact
// path only: IsUnknown("nginx.version") is false when only "nginx" is listed.
// Use UnknownCovers for the containment rule.
func (f *Facts) IsUnknown(path string) bool {
	for _, u := range f.Unknown {
		if u.Path == path {
			return true
		}
	}
	return false
}

// UnknownPaths returns the listed unknown paths, sorted and without
// duplicates.
func (f *Facts) UnknownPaths() []string {
	seen := make(map[string]bool, len(f.Unknown))
	out := make([]string, 0, len(f.Unknown))
	for _, u := range f.Unknown {
		if !seen[u.Path] {
			seen[u.Path] = true
			out = append(out, u.Path)
		}
	}
	sort.Strings(out)
	return out
}

// UnknownCovers reports whether the unknown path listed covers the path want:
// they are equal, or listed is a whole fact ("nginx", "ini./etc/x.ini") and
// want is one of its parts ("nginx.version", "ini./etc/x.ini#a/b").
func UnknownCovers(listed, want string) bool {
	if listed == want {
		return true
	}
	if l, ok := ParseUnknownPath(listed); ok && l.Field == "" && l.Key == "" && keyedByFile(l.Fact) {
		return strings.HasPrefix(want, listed+"#")
	}
	if slices.Contains([]string{FactKernel, FactHTTPD, FactOS, FactWinUpdate, FactSecureBoot, FactDevice, FactParts}, listed) || strings.HasPrefix(listed, FactWinSvc+".") ||
		strings.HasPrefix(listed, FactParts+".") {
		return strings.HasPrefix(want, listed+".")
	}
	if l, ok := ParseUnknownPath(listed); ok && l.Fact == FactInstances && l.Field == "" {
		return want == UnknownInstancesComplete(l.Param)
	}
	return listed == UnknownNginx && (want == UnknownNginxVersion || want == UnknownNginxModules)
}

// Groups returns the names of the fact groups present (non-nil) in f, in
// document order.
func (f *Facts) Groups() []string {
	var out []string
	add := func(present bool, name string) {
		if present {
			out = append(out, name)
		}
	}
	add(f.OS != nil, FactOS)
	add(f.Pkg != nil, FactPkg)
	add(f.Unit != nil, FactUnit)
	add(f.Listeners != nil, FactListeners)
	add(f.SSHD != nil, FactSSHD)
	add(f.Nginx != nil, FactNginx)
	add(f.KV != nil, FactKV)
	add(f.File != nil, FactFile)
	add(f.Sysctl != nil, FactSysctl)
	add(f.Proc != nil, FactProc)
	add(f.Product != nil, FactProduct)
	add(f.Kernel != nil, FactKernel)
	add(f.Kmod != nil, FactKmod)
	add(f.Ini != nil, FactIni)
	add(f.Directives != nil, FactDirectives)
	add(f.HTTPD != nil, FactHTTPD)
	add(f.XMLConf != nil, FactXMLConf)
	add(f.PHP != nil, FactPHP)
	add(f.JSONConf != nil, FactJSONConf)
	add(f.YAMLConf != nil, FactYAMLConf)
	add(f.Instances != nil, FactInstances)
	add(f.Advisories != nil, FactAdvisories)
	f.windowsGroups(add)
	add(f.Device != nil, FactDevice)
	add(f.Parts != nil, FactParts)
	return out
}

// Normalize makes the document safe to encode: nil token lists inside KV and
// nil directive argument lists become empty lists, because the schema does
// not accept null there. It does not touch the top-level groups, where nil
// means "not collected".
func (f *Facts) Normalize() {
	for _, keys := range f.KV {
		for k, tokens := range keys {
			if tokens == nil {
				keys[k] = []string{}
			}
		}
	}
	if f.Nginx != nil {
		for i := range f.Nginx.Directives {
			if f.Nginx.Directives[i].Args == nil {
				f.Nginx.Directives[i].Args = []string{}
			}
		}
	}
	for _, group := range f.settingGroups() {
		for key, list := range group {
			if list == nil {
				group[key] = []Setting{}
			}
		}
	}
}

// ReleaseAll is the release of rows about a distribution that has none, as openSUSE
// Tumbleweed, whose VERSION_ID is the day of its last snapshot.
const ReleaseAll = "all"

// ReleaseMatches reports whether an applicability row's release covers a
// target's os-release VERSION_ID. A row release is a major version ("12", "9")
// or an exact release ("22.04", "3.19"). It matches when the two are equal or
// when versionID continues release after a dot: "9" matches "9.4", "3.19"
// matches "3.19.1", "22.04" matches "22.04", and "1" does not match "12".
// ReleaseAll matches every one.
func ReleaseMatches(rowRelease, versionID string) bool {
	if rowRelease == "" || versionID == "" {
		return false
	}
	return rowRelease == ReleaseAll || versionID == rowRelease || strings.HasPrefix(versionID, rowRelease+".")
}
