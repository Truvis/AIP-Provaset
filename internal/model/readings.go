package model

import "strings"

// Reading is one thing that a condition asks a machine (docs/SPEC.md section 4,
// "readings"). Its key says what: "sysctl:net.mptcp.enabled", "device:wifi".
type Reading struct {
	// Values are what was read: mostly one, and one for each place that sets it where a
	// program has several. There is none when Unread says why nothing could be read.
	Values []string `json:"values,omitempty"`
	// Shown is the same for a person, where the value alone says too little: "3 accounts, 1
	// container". It never has the name of a person or a line of a file.
	Shown  string `json:"shown,omitempty"`
	Unread string `json:"unread,omitempty"`
}

// Values that several readings share.
const (
	ReadSome = "some"
	ReadNone = "none"
	// ReadNotSet is a setting that is not there: of a kernel without it, or in a file.
	ReadNotSet = "not set"
	// ReadNotNamed is a setting of a kernel whose name its list of settings does not have. It can
	// be one that this processor cannot have, or a name with a mistake in it.
	ReadNotNamed = "not named"
)

// Values of a part of the kernel (reading "module").
const (
	ModuleLoaded  = "loaded"
	ModuleBuiltIn = "built in"
	// ModuleAccounts: it is not loaded, and an ordinary account can make the kernel load it.
	ModuleAccounts = "loads by itself"
	// ModuleDevice: it is not loaded. Only a device or root can have it loaded.
	ModuleDevice = "waits for a device"
	// ModulePlug: it is not loaded, and a device that somebody can plug in from outside has it
	// loaded, such as one for USB.
	ModulePlug = "waits for a plug"
	// ModuleBlocked: modprobe runs a command that does nothing in its place, or the kernel
	// loads nothing more.
	ModuleBlocked = "blocked"
	// ModuleBlacklisted: no way is left for an account, because of "blacklist" lines alone.
	ModuleBlacklisted = "blacklisted"
	ModuleMissing     = "not on this machine"
	// ModuleNotBuilt: this build of the kernel does not have it.
	ModuleNotBuilt = "not in this build"
)

// Text is the reading as a person reads it.
func (r Reading) Text() string {
	if r.Shown != "" {
		return r.Shown
	}
	return strings.Join(r.Values, ", ")
}

// ReadValue makes a reading of one value.
func ReadValue(value, shown string) Reading { return Reading{Values: []string{value}, Shown: shown} }

// NotRead makes a reading that says why nothing was read.
func NotRead(why string) Reading { return Reading{Unread: why} }
