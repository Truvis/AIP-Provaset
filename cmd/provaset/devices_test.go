package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/device"
	"provaset/internal/model"
)

// A device that refused its login is not asked again until a person has looked or the login is
// another one, also when the service was started again in between. The others go on.
func TestARefusedDeviceIsLeftAlone(t *testing.T) {
	const one, two, free = "snmp://provaset@a.example", "snmp://provaset@b.example", "upnp://c.example"
	secret := map[string]string{one: "the first secret of one", two: "the secret of two"}
	state := t.TempDir()
	start := func() *clockwork {
		c := newClockwork(t, func(c *config) { c.Content.StateDir = state })
		c.s.devices = func(target string) (device.Access, error) {
			a := device.Access{}
			if text := secret[target]; text != "" {
				a.AuthSecret = device.NewSecret([]byte(text))
			}
			return a, nil
		}
		return c
	}
	ask := func(c *clockwork, target, says string) {
		t.Helper()
		a, err := c.s.allowed(target)
		if says == "" && (err != nil || a.AuthSecret.Empty() != (target == free)) || says != "" && (err == nil || !strings.Contains(err.Error(), says) || !a.AuthSecret.Empty() || errors.Is(err, device.ErrRefused)) {
			t.Fatalf("%s: %v", target, err)
		}
	}
	c := start()
	for _, target := range []string{one, two, free} {
		ask(c, target, "")
	}
	c.s.deviceRefused(one)
	const says = "refused the login at 2026-12-24T01:00:00Z"
	ask(c, one, says)
	for range 3 { // the container is started again and again
		c = start()
		ask(c, one, says)
		ask(c, two, "")
		ask(c, free, "")
	}
	raw, err := os.ReadFile(filepath.Join(state, loginsFile))
	if err != nil || strings.Contains(string(raw), "secret") {
		t.Fatalf("%v\n%s", err, raw)
	}
	if fi, _ := os.Stat(filepath.Join(state, loginsFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}
	// Another secret is another login.
	secret[one] = "the second secret of one"
	ask(c, one, "")
	secret[one] = "the first secret of one"
	ask(c, one, "")

	// A person clears one.
	file := filepath.Join(t.TempDir(), "run.yaml")
	if err := os.WriteFile(file, []byte(strings.Replace(minimalConfig, "/state", state, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	c.s.deviceRefused(one)
	c.s.deviceRefused(two)
	provaset(t, "logins", "--config", file).want(t, 0, "2026-12-24T01:00:00Z  "+one, "")
	provaset(t, "logins", "--config", file, "--forget", "snmp://provaset@nobody").want(t, model.ExitError, "", "no such target")
	provaset(t, "logins", "--config", file, "--forget", one).want(t, 0, "1 taken off the list", "")
	ask(c, one, "")
	ask(c, two, says)
	provaset(t, "logins", "--config", file, "--forget-all").want(t, 0, "1 taken off the list", "")
	ask(c, two, "")
	provaset(t, "logins", "--config", file).want(t, 0, "no device has refused its login", "")

	// A list that nobody can read is no reason to try.
	if err := os.WriteFile(filepath.Join(state, loginsFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	ask(c, one, "nobody knows whether it has refused the login before")
	ask(c, free, "")
	c.s.deviceRefused(one)
	if !strings.Contains(c.log.String(), "could not be written") {
		t.Error(c.log.String())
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
		if name == "provaset/internal/realtest" { // the real tests of the content, and no test of ours
			continue
		}
		if strings.HasPrefix(name, "provaset/") && (strings.HasSuffix(name, "test") || strings.HasPrefix(name, "provaset/lab")) {
			t.Errorf("the product contains %s", name)
		}
	}
}
