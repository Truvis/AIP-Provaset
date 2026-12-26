package model

import (
	"slices"
	"time"
)

// Facts of Windows (docs/PLATFORMS.md section 2.3). They come from a recorded
// document (internal/document), never from commands that this program runs.

// WindowsFactNames returns the groups that only a Windows machine has. A
// detection cannot ask for them yet (RequestableFacts).
func WindowsFactNames() []string {
	return []string{FactWinUpdate, FactWinReg, FactWinSvc, FactWinRole, FactSecureBoot}
}

// Values of OSFact for Windows.
const (
	WindowsServer = "windows-server" // os.id
	WindowsClient = "windows-client" // os.id
	FamilyWindows = "windows"        // os.family
)

// EcosystemWindows is the ecosystem of rows about Windows itself. No detection
// can name it yet: it is not among the ecosystems of the detection schema, and
// Ecosystem.Valid says false.
const EcosystemWindows Ecosystem = "windows"

// Groups of Windows facts in a facts document.
const (
	FactWinUpdate  = "winupdate"
	FactWinReg     = "winreg"
	FactWinSvc     = "winsvc"
	FactWinRole    = "winrole"
	FactSecureBoot = "secureboot"
)

// WinUpdateFact is the state of the updates. A nil field could not be read and
// has an entry in Facts.Unknown.
type WinUpdateFact struct {
	// KB lists the installed updates that the component store knows.
	KB []WinKB `json:"kb,omitzero"`
	// RestartDue is true when an update waits for a restart.
	RestartDue *bool `json:"restart_due,omitempty"`
	// LastBoot is the last start of the machine.
	LastBoot time.Time `json:"last_boot,omitzero"`
	// The next four are builds beside the one in OSFact.Build, as four numbers.
	// They can carry the build line of an older release: Windows 11 26H2 calls
	// itself 26300, and its files say 26100. internal/windows weighs them.

	// StartedBuild is the build of the kernel that was started last, from the
	// System log.
	StartedBuild string `json:"started_build,omitempty"`
	// KernelFile is the version of ntoskrnl.exe on the disk.
	KernelFile string `json:"kernel_file,omitempty"`
	// LCUVersion is the last cumulative update as the registry names it.
	LCUVersion string `json:"lcu_version,omitempty"`
	// NewestRollup is the newest cumulative update of this release in the store
	// of Windows, whatever its state is.
	NewestRollup string `json:"newest_rollup,omitempty"`
}

// WinKB is one installed update.
type WinKB struct {
	ID        string `json:"id"`                  // "KB5075942"
	Installed string `json:"installed,omitempty"` // day, "2026-12-09"
}

// WinRegFact is one named setting of the registry. The name stands for a fixed
// key and value (WinRegNames), never for a path.
type WinRegFact struct {
	Exists bool   `json:"exists"`
	Value  string `json:"value,omitempty"` // a number is written in decimal
}

// WinSvcFact is one service, read from its key in the registry.
type WinSvcFact struct {
	Exists  bool   `json:"exists"`
	Start   string `json:"start,omitempty"`   // boot, system, auto, manual or disabled
	Running *bool  `json:"running,omitempty"` // nil: unknown
}

// WinRoleFact is one role of a server.
type WinRoleFact struct {
	Installed bool `json:"installed"`
}

// SecureBootFact is the state of Secure Boot. A nil field is unknown.
type SecureBootFact struct {
	Enabled *bool `json:"enabled,omitempty"`
	// CA2011Revoked is true when the revocation list of the firmware holds the
	// certificate "Microsoft Windows Production PCA 2011".
	CA2011Revoked *bool `json:"ca2011_revoked,omitempty"`
}

// WinRegNames, WinSvcNames and WinRoleNames are the closed lists of what can be
// asked. The same names stand in schema/facts.schema.json and in the scripts
// below scripts/windows. Tests keep them in step.
func WinRegNames() []string {
	return []string{
		"dns_tcp_receive_size", "http_trailer_support", "ipv6_disabled_components", "ldap_channel_binding", "ldap_signing",
		"point_and_print_admin_only", "rdp_enabled", "rdp_nla", "smb1_server", "smb_server_compression_off",
		"wintrust_padding_check", "wintrust_padding_check_32",
	}
}

func WinSvcNames() []string {
	return []string{"dns", "http", "lanmanserver", "spooler", "sshd", "termservice", "winrm"}
}

func WinRoleNames() []string {
	return []string{"ad-cs", "ad-ds", "dns", "hyper-v", "rds", "web", "wsus"}
}

// WinStarts returns the values of WinSvcFact.Start in the order of the numbers
// that the registry holds.
func WinStarts() []string { return []string{"boot", "system", "auto", "manual", "disabled"} }

// IsWindows reports whether the facts describe a Windows machine.
func (f *Facts) IsWindows() bool { return f != nil && f.OS != nil && f.OS.Family == FamilyWindows }

// Applies reports whether a group of facts can exist on the target at all. A
// group in NotApplicable is neither unknown nor empty.
func (f *Facts) Applies(group string) bool { return !slices.Contains(f.NotApplicable, group) }

func (f *Facts) windowsGroups(add func(present bool, name string)) {
	add(f.WinUpdate != nil, FactWinUpdate)
	add(f.WinReg != nil, FactWinReg)
	add(f.WinSvc != nil, FactWinSvc)
	add(f.WinRole != nil, FactWinRole)
	add(f.SecureBoot != nil, FactSecureBoot)
}

// windowsUnknown is the part of the pattern of unknown paths that is about
// Windows, as in $defs/unknown_path of the facts schema.
const windowsUnknown = `winupdate(\.(kb|restart_due|last_boot|started_build|kernel_file|lcu_version|newest_rollup))?|(winreg|winrole)\.[a-z0-9_-]{1,64}|winsvc\.[a-z0-9_-]{1,64}(\.(start|running))?|secureboot(\.(enabled|ca2011_revoked))?|os\.(build|installation|edition|arch)`
