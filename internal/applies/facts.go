package applies

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// Ask is what a condition asks a machine: one request from the closed list below. Content
// can never name a command or a file.
type Ask struct {
	Fact string `json:"fact"`
	// Name is a word from the list of the fact, a setting of the kernel build, or a part of
	// the kernel.
	Name string `json:"name,omitempty"`
	// Names are several of them. One is enough.
	Names []string `json:"names,omitempty"`
	// Key is a setting of the kernel (sysctl), or one of a server.
	Key string `json:"key,omitempty"`
	// Except are packages that use a library and were looked into: they do not have the call
	// that the flaw needs.
	Except []string `json:"except,omitempty"`
}

// The facts, as a file names them.
const (
	FactSysctl        = "sysctl"         // key: one value of /proc/sys
	FactKernelConfig  = "kernel_config"  // name: y, m or not set, of the build that runs
	FactKernelPart    = "kernel_part"    // the part that the flaw is in: model.ModuleLoaded and the others
	FactKmod          = "kmod"           // name: model.ModuleLoaded and the others
	FactKernelService = "kernel_service" // name: a server that is a part of the kernel. runs, none
	FactDevices       = "devices"        // name: a class of devices. some, none
	FactMounts        = "mounts"         // names: types of file systems. mounted, by a user, on demand, none
	FactPackages      = "pkg_any"        // names: patterns of package names. some, none
	FactBuild         = "build"          // the version is one of those that were read: read, another
	FactAccounts      = "accounts"       // some, none
	FactRights        = "rights"         // names: capabilities that a container or a program without root has. some, none
	FactInstances     = "instances"      // name: sshd, key: a setting of any of them, with every Match block
	FactBoot          = "boot"           // name: how the machine starts
	FactVirt          = "virt"           // kvm, xen, microsoft, vmware, other, none
	FactDiskOptions   = "disk_options"   // names: features and options of ext4. on, off
	FactNetSetup      = "net_setup"      // name: tunnels, load balancer, cards that decrypt. some, none
	FactSettings      = "settings"       // name: single lines of files below /etc. some, none
	FactApplets       = "applets"        // names: parts of busybox that run. some, none
	FactLibraryUsers  = "library_users"  // name: a library package, except those in except. some, none
	FactLSM           = "lsm"            // name: on, off
	FactFileMode      = "file_mode"      // name: who may open something. root only, accounts, none
	FactBPFPrograms   = "bpf_programs"   // programs of BPF in the kernel beside those of systemd. some, none
)

// words are the names that a fact with a closed list takes.
var words = map[string][]string{
	FactKernelService: {"ksmbd", "nfsd", "target", "nvmet", "rds", "rtrs"},
	FactDevices: {"wifi", "bluetooth", "usb-gadget", "wpan", "sound", "gpio", "gpu", "cxl", "power-supply", "tpm", "thermal", "watchdog", "rdma", "nvme", "nvme-tcp",
		"persistent-memory", "kvm", "raid", "usb-host", "video"},
	FactBoot:     {"network", "encrypted-disk", "password", "hfsplus", "secure-boot"},
	FactNetSetup: {"ipsec", "card-that-decrypts", "vrf", "load-balancer"},
	FactSettings: {"resolver-no-aaaa", "locale-yi", "pam-userdb", "pam-namespace", "pam-access", "krb5-name-rules", "openvt-key", "user-mounts-idmap", "user-binds", "vim-haredoc",
		"guest-agent-adds-keys", "huge-pages", "foreign-architecture", "busybox-setuid", "cd-for-users"},
	FactFileMode: {"tracing"},
	FactLSM:      {"selinux", "apparmor"},
}

// more are the settings of sshd that the engine makes from others.
var moreOfSSHD = []string{SSHDInternalSFTP, SSHDMatchNone}

const (
	// SSHDInternalSFTP is "used" when the file transfer runs inside of sshd.
	SSHDInternalSFTP = "internal-sftp"
	// SSHDMatchNone is "used" when a Match block sets a file to none.
	SSHDMatchNone = "match-sets-none"
)

// Words of the readings that are made here and in package collect.
const (
	BuildRead    = "read"
	BuildAnother = "another"
	Runs         = "runs"
	Mounted      = "mounted"
	ByUser       = "by a user"
	OnDemand     = "on demand"
	On           = "on"
	Off          = "off"
	RootOnly     = "root only"
	Accounts     = "accounts"
	Used         = "used"
	NotUsed      = "not used"
	// AnotherNetwork stands beside a value below net when a container or a service has a network
	// of its own, which has its own value. It is in no list, so nothing is shut out by the rest.
	AnotherNetwork = "another network"
	// NoExtent and OuterJournal are two more options of ext4 that the engine makes itself: a disk
	// without extents, and one whose journal is on another disk.
	NoExtent     = "no_extent"
	OuterJournal = "journal_dev"
	// NoServer is the value of a setting of a server that does not run and does not start.
	NoServer = "no server"
)

var (
	sysctlRE  = regexp.MustCompile(`^(kernel|net|user|vm|dev|fs)(\.[a-z0-9_]{1,40}){1,8}$`)
	configRE  = regexp.MustCompile(`^[A-Z0-9][A-Za-z0-9_]{1,80}$`)
	moduleRE  = regexp.MustCompile(`^[a-zA-Z0-9_]{1,60}$`)
	fsTypeRE  = regexp.MustCompile(`^[a-z0-9_]{1,30}$`)
	packageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.*_-]{1,80}$`)
	capRE     = regexp.MustCompile(`^CAP_[A-Z_]{2,30}$`)
	optionRE  = regexp.MustCompile(`^[a-z0-9_=]{1,40}$`)
	sshdKeyRE = regexp.MustCompile(`^[a-z0-9]{2,60}$`)
	appletRE  = regexp.MustCompile(`^[a-z0-9_]{1,30}$`)
)

// Check says whether a request is one of the list, with nothing in it that the fact does not
// take.
func (a Ask) Check() error {
	list := func(re *regexp.Regexp) error {
		if len(a.Names) == 0 || len(a.Names) > 60 {
			return fmt.Errorf("fact %s needs names, at most 60", a.Fact)
		}
		for _, n := range a.Names {
			if !re.MatchString(n) {
				return fmt.Errorf("fact %s does not take the name %q", a.Fact, clip(n))
			}
		}
		return nil
	}
	has := func(name, names, key, except bool) error {
		if (a.Name != "") != name || (len(a.Names) > 0) != names || (a.Key != "") != key || len(a.Except) > 0 && !except {
			return fmt.Errorf("fact %s has too few or too many parameters", clip(a.Fact))
		}
		return nil
	}
	one := func(re *regexp.Regexp, s string) error {
		if !re.MatchString(s) {
			return fmt.Errorf("fact %s does not take %q", a.Fact, clip(s))
		}
		return nil
	}
	switch a.Fact {
	case FactSysctl:
		return cmpErr(has(false, false, true, false), one(sysctlRE, a.Key))
	case FactKernelConfig:
		return cmpErr(has(true, false, false, false), one(configRE, a.Name))
	case FactKmod:
		return cmpErr(has(true, false, false, false), one(moduleRE, a.Name))
	case FactMounts:
		return cmpErr(has(false, true, false, false), list(fsTypeRE))
	case FactPackages:
		return cmpErr(has(false, true, false, false), list(packageRE))
	case FactRights:
		return cmpErr(has(false, true, false, false), list(capRE))
	case FactDiskOptions:
		return cmpErr(has(false, true, false, false), list(optionRE))
	case FactApplets:
		return cmpErr(has(false, true, false, false), list(appletRE))
	case FactBuild, FactAccounts, FactVirt, FactKernelPart, FactBPFPrograms:
		return has(false, false, false, false)
	case FactInstances:
		if err := has(true, false, true, false); err != nil {
			return err
		}
		if a.Name != "sshd" {
			return fmt.Errorf("fact %s is there for sshd only", a.Fact)
		}
		if slices.Contains(moreOfSSHD, a.Key) {
			return nil
		}
		return one(sshdKeyRE, a.Key)
	case FactLibraryUsers:
		if err := cmpErr(has(true, false, false, true), one(packageRE, a.Name)); err != nil {
			return err
		}
		for _, n := range a.Except {
			if !packageRE.MatchString(n) {
				return fmt.Errorf("fact %s does not take the package %q", a.Fact, clip(n))
			}
		}
		return nil
	}
	if closed, ok := words[a.Fact]; ok {
		if err := has(true, false, false, false); err != nil {
			return err
		}
		if !slices.Contains(closed, a.Name) {
			return fmt.Errorf("fact %s does not know %q", a.Fact, clip(a.Name))
		}
		return nil
	}
	return fmt.Errorf("fact %q is not one of the list", clip(a.Fact))
}

func cmpErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// Reading is the name that the answer has among the readings of a machine.
func (a Ask) Reading() string {
	switch {
	case a.Fact == FactInstances:
		return a.Fact + ":" + a.Name + "#" + a.Key
	case a.Key != "":
		return a.Fact + ":" + a.Key
	case a.Name != "":
		s := a.Fact + ":" + a.Name
		if len(a.Except) > 0 {
			s += "-" + strings.Join(a.Except, ",")
		}
		return s
	case len(a.Names) > 0:
		return a.Fact + ":" + strings.Join(a.Names, ",")
	}
	return a.Fact
}

// OfKernel reports whether the answer comes from the parts and the build of the kernel.
func (a Ask) OfKernel() bool {
	return a.Fact == FactKernelConfig || a.Fact == FactKmod || a.Fact == FactKernelService || a.Fact == FactDevices || a.Fact == FactNetSetup
}

// Settings are the settings of the server that the answer is made of.
func (a Ask) Settings() []string {
	switch {
	case a.Fact != FactInstances:
		return nil
	case a.Key == SSHDInternalSFTP:
		return []string{"subsystem", "forcecommand"}
	case a.Key == SSHDMatchNone:
		return []string{"authorizedprincipalsfile", "trustedusercakeys", "banner"}
	}
	return []string{a.Key}
}

// OfPrograms reports whether the answer needs the list of the programs that run.
func (a Ask) OfPrograms() bool { return a.Fact == FactApplets || a.Fact == FactLibraryUsers }

// Facts returns the names of all facts, in the order of the guide.
func Facts() []string {
	return []string{FactSysctl, FactKernelConfig, FactKernelPart, FactKmod, FactKernelService, FactDevices, FactMounts, FactPackages, FactBuild, FactAccounts, FactRights, FactInstances, FactBoot,
		FactVirt, FactDiskOptions, FactNetSetup, FactSettings, FactApplets, FactLibraryUsers, FactLSM, FactFileMode, FactBPFPrograms}
}

// Words returns the names that a fact takes, nil when it has no closed list.
func Words(fact string) []string { return slices.Clone(words[fact]) }

// matches reports whether a value that was read is one of a list. An entry is the value
// itself, or ">3" or "<3" for a number.
func matches(list []string, value string) bool {
	return slices.ContainsFunc(list, func(want string) bool {
		if len(want) > 1 && (want[0] == '>' || want[0] == '<') {
			bound, err1 := strconv.ParseInt(want[1:], 10, 64)
			n, err2 := strconv.ParseInt(value, 10, 64)
			return err1 == nil && err2 == nil && (want[0] == '>' && n > bound || want[0] == '<' && n < bound)
		}
		return want == value
	})
}

// installed answers pkg_any from the list of packages. Only packages whose files are there
// are in that list.
func installed(facts *model.Facts, names []string) model.Reading {
	if facts.Pkg == nil {
		return model.Reading{Unread: "The list of packages could not be read."}
	}
	var found []string
	for name := range facts.Pkg {
		if slices.ContainsFunc(names, func(p string) bool { ok, _ := path.Match(p, name); return ok }) {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	if len(found) == 0 {
		return model.Reading{Values: []string{model.ReadNone}, Shown: "not installed"}
	}
	shown := strings.Join(found[:min(len(found), 3)], ", ")
	if n := len(found) - 3; n > 0 {
		shown += fmt.Sprintf(" and %d more", n)
	}
	return model.Reading{Values: []string{model.ReadSome}, Shown: shown}
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}
