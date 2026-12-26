package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/device"
)

// A device that refused its login is not asked again until a person has looked and started
// the service again. The others go on.
func TestARefusedDeviceIsLeftAlone(t *testing.T) {
	const one, two = "snmp://provaset@a.example", "snmp://provaset@b.example"
	c := newClockwork(t, nil)
	asked := map[string]int{}
	c.s.devices = func(target string) (device.Access, error) {
		asked[target]++
		return device.Access{}, nil
	}
	for range 2 {
		for _, target := range []string{one, two} {
			if _, err := c.s.allowed(target); err != nil {
				t.Fatal(err)
			}
		}
	}
	c.s.deviceRefused(one)
	for range 3 {
		_, err := c.s.allowed(one)
		if err == nil || !strings.Contains(err.Error(), "refused the login at 2026-12-24T01:00:00Z") || errors.Is(err, device.ErrRefused) {
			t.Fatal(err)
		}
		if _, err := c.s.allowed(two); err != nil {
			t.Fatal(err)
		}
	}
	if asked[one] != 2 || asked[two] != 5 {
		t.Errorf("%v", asked)
	}
}

func TestTheFileOfTheDevices(t *testing.T) {
	cfg, err := parseConfig([]byte(minimalConfig + "\ndevices_file: /secrets/devices.yaml\n"))
	if err != nil || cfg.DevicesFile != "/secrets/devices.yaml" {
		t.Fatalf("%+v, %v", cfg, err)
	}
	a := &app{stderr: t.Output()}
	if access, err := a.devices(""); err != nil || access != nil {
		t.Errorf("%v", err)
	}
	if _, err := a.devices(filepath.Join(t.TempDir(), "nothing.yaml")); err == nil {
		t.Error("a file that is not there was read")
	}
	for _, form := range []string{"api+vsphere://", "snmp://", "api+epmm://", "api+fmc://", "ssh+<kind>://", "upnp://"} {
		if !strings.Contains(targetUsage, form) {
			t.Errorf("the help does not name %s", form)
		}
	}
}

// What plays devices, and what tests them, is no part of the product.
func TestTheProductPlaysNoDevice(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	c := exec.Command("go", "list", "-deps", ".")
	c.Stderr = os.Stderr
	out, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range strings.Fields(string(out)) {
		if strings.HasPrefix(name, "provaset/") && (strings.HasSuffix(name, "test") || strings.HasPrefix(name, "provaset/lab")) {
			t.Errorf("the product contains %s", name)
		}
	}
}
