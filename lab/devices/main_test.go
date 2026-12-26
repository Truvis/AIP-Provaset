package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"provaset/internal/device"
	"provaset/internal/scheme"
)

// What the lab says for a version, the scanner reads as this version. Each line is one
// form that versions of a system have in the rows.
func TestEveryDeviceIsUnderstood(t *testing.T) {
	for _, m := range []machine{
		{"vcenter", "8.0.2-22385739"}, {"esxi", "6.7.0-17499825"},
		{"fortios", "7.4.12"}, {"fortimanager", "7.6.0"}, {"fortianalyzer", "7.4.3"}, {"fortimail", "7.6.2"}, {"fortiweb", "7.6.4"}, {"fortiadc", "5.0.0"},
		{"fortiauthenticator", "6.6.1"}, {"fortivoice", "7.0.6"}, {"fortisandbox", "4.4.8"},
		{"netscaler", "13.1-48.47"}, {"netscaler", "13.1-37.38 FIPS"}, {"panos", "10.2.4-h16"}, {"panos", "11.1.0"}, {"bigip", "17.1.0.3"}, {"bigip", "17.1.0"},
		{"asa", "9.16(4)85"}, {"asa", "9.16.4.85"}, {"ftd", "7.4.1.1"}, {"nxos", "9.3(9)"}, {"iosxr", "7.11.2"}, {"ios", "15.2(7)E3"}, {"iosxe", "17.9.4a"}, {"iosxe", "3.16.10S"}, {"iosxe", "3.7.3E"},
		{"cisco-secure-email", "14.2.0-620"}, {"junos", "23.4R2-S8.13"}, {"junos", "15.1X49-D100"}, {"junos-evo", "22.2R3-S1.3-EVO"}, {"eos", "4.29.2F"},
		{"sonicos", "7.0.1-5035"}, {"sonicos", "6.5.4.14-109n"}, {"sma100", "10.2.1.13-72sv"}, {"sma1000", "12.4.3-03245"},
		{"ivanti-connect-secure", "22.7R2.4"}, {"ivanti-connect-secure", "9.1R17"}, {"ivanti-policy-secure", "22.7R1.3"},
		{"sfos", "18.5.3"}, {"sfos", "22.0.2-546"}, {"dsm", "7.2.1-69057"}, {"qts", "5.1.2.2533"}, {"quts-hero", "5.1.2.2534"}, {"routeros", "7.23.3"}, {"routeros", "7.25beta2"},
		{"ivanti-epmm", "12.5.0.1"}, {"fmc", "7.4.1.1"}, {"ise", "3.3 Patch 6"}, {"ise", "3.4.0"}, {"ise", "2.7.0 p4"}, {"sdwan-manager", "20.9.4.1"}, {"sdwan-controller", "17.2.10"},
		{"gaia", "R81.20 Take 98"}, {"gaia", "R80.40"},
	} {
		t.Run(m.System+" "+m.Version, func(t *testing.T) {
			t.Parallel()
			p, err := play(m)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			text := "version: 1\ndevices:\n  - target: " + p.target + "\n"
			for _, line := range p.access {
				text += "    " + line + "\n"
			}
			for name, secret := range p.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(secret+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "devices.yaml"), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			access, err := device.ReadAccess(filepath.Join(dir, "devices.yaml"), t.Output())
			if err != nil {
				t.Fatal(err)
			}
			f, err := device.Read(context.Background(), p.target, device.Options{Warn: t.Output(), Access: access})
			if err != nil {
				t.Fatal(err)
			}
			if f.OS.ID != m.System || !same(t, m.System, f.OS.VersionID, m.Version) || !f.Device.Approved {
				t.Errorf("read %s %q, unknown %v", f.OS.ID, f.OS.VersionID, f.Unknown)
			}
		})
	}
}

// same compares as the rows do: 9.16(4)85 is 9.16.4.85. A build that the device adds, as
// Sophos does, makes no difference to a version without one.
func same(t *testing.T, system, a, b string) bool {
	t.Helper()
	names := map[string]string{"vcenter": "vsphere", "esxi": "vsphere", "junos-evo": "junos-evo", "ivanti-connect-secure": "ivanti", "ivanti-policy-secure": "ivanti", "ivanti-epmm": "ivanti", "sdwan-manager": "cisco", "sdwan-controller": "cisco", "quts-hero": "qts", "cisco-secure-email": "cisco"}
	name := names[system]
	if name == "" {
		name = system
	}
	if len(system) > 5 && system[:5] == "forti" {
		name = "fortios"
	}
	s, ok := scheme.Get(name)
	if !ok {
		t.Fatalf("no scheme %s", name)
	}
	x, readA := s.Parse(a)
	y, readB := s.Parse(b)
	order, comparable := scheme.Compare(x, y)
	return readA && readB && comparable && (order == 0 || system == "sfos" && order == 1)
}
