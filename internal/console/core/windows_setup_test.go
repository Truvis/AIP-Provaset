package core_test

import (
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/scripts/windows"
)

const windowsKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIhC6lxbZ3PgW4lQBQhu9hJ5rVPnRr4y3qB1D5m0Zk7X fleet"

func TestTheLinesForAWindowsMachine(t *testing.T) {
	s, err := core.WindowsSetupFor(core.Credential{Name: "fleet", PublicKey: windowsKey}, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	last := s.Commands[len(s.Commands)-1].Text
	if want := `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File 'C:\Program Files\ProvasetSetup\Prepare-ProvasetTarget.ps1' -Key '` + windowsKey + `' -From 192.0.2.10`; last != want {
		t.Errorf("%s", last)
	}
	if len(s.SHA256) != 64 || s.SHA256 != strings.ToUpper(s.SHA256) || !strings.Contains(s.Commands[1].Text, s.SHA256) || s.Size != len(windows.Prepare) || s.Size < 50_000 {
		t.Errorf("%s, %d bytes", s.SHA256, s.Size)
	}
	// An administrator starts the file again later. So it lies where only administrators can change it, and
	// the lines for later compare it once more. They start no other file.
	for _, c := range append(slices.Clone(s.Commands), s.Check, s.Undo) {
		if strings.Contains(c.Text, `C:\Provaset`) || !strings.Contains(c.Text, `C:\Program Files\ProvasetSetup`) {
			t.Errorf("another place: %s", c.Text)
		}
	}
	for more, c := range map[string]core.Command{"-Check": s.Check, "-Undo": s.Undo} {
		begin := "if ((Get-FileHash 'C:\\Program Files\\ProvasetSetup\\Prepare-ProvasetTarget.ps1').Hash -eq '" + s.SHA256 + "') { powershell.exe "
		if !strings.HasPrefix(c.Text, begin) || !strings.Contains(c.Text, "Prepare-ProvasetTarget.ps1' "+more+" } else {") {
			t.Errorf("%s: %s", more, c.Text)
		}
	}
	// Nobody knows the address: the line has a word that the script refuses, and not a guess.
	if s, err = core.WindowsSetupFor(core.Credential{PublicKey: windowsKey}, ""); err != nil || !strings.HasSuffix(s.Commands[3].Text, "-From ADDRESS-OF-THE-SCANNER") {
		t.Errorf("%v %+v", err, s.Commands)
	}
	// Nothing in the database can end a quotation or begin a command.
	for _, bad := range []string{windowsKey + "'; whoami", "ssh-ed25519 AAAA' x", windowsKey + "\nx", ""} {
		if _, err := core.WindowsSetupFor(core.Credential{PublicKey: bad}, "192.0.2.10"); err == nil {
			t.Errorf("%q is taken", bad)
		}
	}
	for _, bad := range []string{"192.0.2.10; whoami", "scanner", "192.0.2.10/8"} {
		if _, err := core.WindowsSetupFor(core.Credential{PublicKey: windowsKey}, bad); err == nil {
			t.Errorf("%q is taken", bad)
		}
	}
}

func TestTheAddressThatAWindowsMachineSees(t *testing.T) {
	for _, c := range []struct {
		have []string
		want string
	}{
		{[]string{"192.168.56.10"}, "192.168.56.10"},
		{[]string{"192.168.56.10", "172.17.0.1", "2001:db8::1"}, "192.168.56.10"}, // on the network of the host
		{[]string{"172.18.0.2"}, ""},                                              // inside of a container
		{[]string{"192.168.56.10", "10.0.0.5"}, ""},                               // nobody knows which
		{[]string{"127.0.0.1", "x", "2001:db8::1"}, ""},
		{nil, ""},
	} {
		if got := core.WindowsFrom(c.have); got != c.want {
			t.Errorf("%v: %q", c.have, got)
		}
	}
}

func TestATargetOfAWindowsMachine(t *testing.T) {
	m := core.Machine{Kind: core.AccessSSH, Target: "ssh+windows://provaset@192.0.2.7:22"}
	if !m.Windows() || m.Account() != "provaset" || m.Address() != "192.0.2.7" {
		t.Errorf("%v %q %q", m.Windows(), m.Account(), m.Address())
	}
	if _, err := core.NewAccountSetup(m, core.Credential{PublicKey: windowsKey}); err == nil {
		t.Error("there are Linux commands for a Windows machine")
	}
	if m.Target = "ssh://provaset@192.0.2.7:22"; m.Windows() {
		t.Error("a Linux machine is Windows")
	}
}
