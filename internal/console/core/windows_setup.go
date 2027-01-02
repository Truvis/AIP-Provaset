package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"

	"provaset/scripts/windows"
)

// Windows machines are reached over SSH like the others: Machine.Kind is AccessSSH, they
// have a key and a host key that a person approves, and they stand in the same lists. What
// differs is the target, "ssh+windows://", and what a person does on the machine. One
// script does all of it: scripts/windows/Prepare-ProvasetTarget.ps1.

// MachineSystem says for a new SSH machine what answers there.
type MachineSystem string

const (
	SystemLinux   MachineSystem = "linux" // the usual one, also for ""
	SystemWindows MachineSystem = "windows"
)

// MachineSystems returns every system.
func MachineSystems() []MachineSystem { return []MachineSystem{SystemLinux, SystemWindows} }

const (
	schemeSSH     = "ssh://"
	schemeWindows = "ssh+windows://"
)

// WindowsAccount is the one account name on Windows: the script makes no other.
const WindowsAccount = DefaultSSHUser

// CutSSH takes the beginning off a target that is reached over SSH, whatever the system.
func CutSSH(target string) (rest string, ok bool) {
	for _, scheme := range []string{schemeSSH, schemeWindows} {
		if rest, ok = strings.CutPrefix(target, scheme); ok {
			return rest, true
		}
	}
	return target, false
}

// Windows reports whether the machine is a Windows machine that is read over SSH.
func (m Machine) Windows() bool { return strings.HasPrefix(m.Target, schemeWindows) }

// WindowsSetup is what a person does on a Windows machine so that the console can read it.
type WindowsSetup struct {
	// File is the name of the script, SHA256 its hash in capital letters, as Get-FileHash
	// of Windows prints it, and Size its length in bytes.
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	// From is the address of the console in the command, "" when a person has to fill it in.
	// The command then has FromPlaceholder, which the script refuses.
	From string `json:"from,omitempty"`
	// Commands are the lines for an administrator's Windows PowerShell, in their order.
	Commands []Command `json:"commands"`
	// Check says whether the set-up is right, and Undo takes it back. Both compare the hash
	// of the file first and start no other one.
	Check Command `json:"check"`
	Undo  Command `json:"undo"`
	// HostKey prints the host key on the machine.
	HostKey Command `json:"host_key"`
}

// FromPlaceholder stands in the command where the console does not know its own address.
const FromPlaceholder = "ADDRESS-OF-THE-SCANNER"

// WindowsFolder is where the lines put the script and look for it. An administrator starts it
// there again and again, so only administrators may be able to change it. In a folder below
// C:\ every account of a Windows 11 can. The script refuses to run in such a place.
const WindowsFolder = `C:\Program Files\ProvasetSetup`

// WindowsScript returns the set-up script and its hash.
func WindowsScript() (script []byte, sha string) {
	sum := sha256.Sum256(windows.Prepare)
	return windows.Prepare, strings.ToUpper(hex.EncodeToString(sum[:]))
}

// WindowsSetupFor makes the lines for a key. from is the address that a machine sees when the
// console connects, "" when nobody knows it. Everything that is filled in is checked again
// here, whatever the database says.
func WindowsSetupFor(c Credential, from string) (WindowsSetup, error) {
	if !keyLineForm.MatchString(c.PublicKey) {
		return WindowsSetup{}, Conflictf("The public half of the key %s cannot be shown as a command.", c.Name)
	}
	script, sha := WindowsScript()
	place := FromPlaceholder
	if from != "" {
		if _, err := netip.ParseAddr(from); err != nil {
			return WindowsSetup{}, Conflictf("The address of the console cannot be shown as a command.")
		}
		place = from
	}
	folder := "'" + WindowsFolder + "'"
	file := "'" + WindowsFolder + `\` + windows.PrepareName + "'"
	same := "(Get-FileHash " + file + ").Hash -eq '" + sha + "'"
	run := func(more string) string {
		return "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File " + file + " " + more
	}
	compared := func(more string) string {
		return "if (" + same + ") { " + run(more) + " } else { 'This is another file. Download it again.' }"
	}
	return WindowsSetup{File: windows.PrepareName, SHA256: sha, Size: len(script), From: from,
		Commands: []Command{
			{About: "Copy the file from your downloads to a place where only administrators can change it.", Text: "mkdir " + folder + ` -Force | Out-Null; Copy-Item "$HOME\Downloads\` + windows.PrepareName + `" ` + folder},
			{About: "Compare the hash of the file with the one above. It is the same when nobody has changed the file.", Text: same},
			{About: "It says True. Then tell Windows that you trust this one file.", Text: "Unblock-File " + file},
			{About: "Let it show what it will do. Type yes when the list is right. It ends with Done and shows the host key.", Text: run("-Key '" + c.PublicKey + "' -From " + place)},
		},
		Check:   Command{About: "Says what is right and what is not. It changes nothing.", Text: compared("-Check")},
		Undo:    Command{About: "Takes everything back and says what stays.", Text: compared("-Undo")},
		HostKey: Command{About: "Prints the host key.", Text: WindowsHostKeyCommand("")},
	}, nil
}

// WindowsFrom picks the address that a Windows machine sees when the console connects, out of the
// addresses of the console. It returns "" unless there is exactly one that can be it: inside of a
// container the console has an address that no other machine sees.
func WindowsFrom(sources []string) string {
	inside := netip.MustParsePrefix("172.16.0.0/12") // where Docker takes its networks from
	found := ""
	for _, s := range sources {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is4() || addr.IsLoopback() || inside.Contains(addr) {
			continue
		}
		if found != "" {
			return ""
		}
		found = addr.String()
	}
	return found
}

// WindowsHostKeyCommand prints the fingerprint of a host key on a Windows machine.
func WindowsHostKeyCommand(keyType string) string {
	kind := "ed25519"
	switch {
	case strings.Contains(keyType, "ecdsa"):
		kind = "ecdsa"
	case strings.Contains(keyType, "rsa"):
		kind = "rsa"
	}
	return `C:\Windows\System32\OpenSSH\ssh-keygen.exe -l -f C:\ProgramData\ssh\ssh_host_` + kind + `_key.pub`
}
