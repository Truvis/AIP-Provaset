package device

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/device/sshtest"
	"provaset/internal/model"
)

// readShellOf starts a device and asks it. change can take something from the access.
func readShellOf(t *testing.T, way string, d *sshtest.Device, change ...func(*Access)) (*model.Facts, string, error) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	d.User, d.Key = "provaset", key
	at, err := d.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	access := Access{HostKeys: []string{d.Fingerprint()}, Key: private}
	for _, c := range change {
		c(&access)
	}
	return readPage(t.Context(), t, "ssh+"+way+"://provaset@"+at.String(), access)
}

// The answers are typed from the pages that shelltable.go names, with a marked text in
// every field that could hold a secret or a name.
const (
	fortigateStatus = `Version: FortiGate-200E v7.4.4,build2662,240514 (GA.F)
First GA patch build date: 230509
Security Level: 2
Firmware Signature: certified
Virus-DB: 1.00000(2018-04-09 18:07)
Serial-Number: ` + mark + `
Hostname: ` + mark + `
Operation Mode: NAT
Version: not this one ` + mark + `
`
	panosInfo = `
hostname: ` + mark + `
ip-address: 10.10.10.23
default-gateway: 10.10.10.1
mac-address: d4:f4:be:be:ba:00
model: PA-850
serial: ` + mark + `
sw-version: 11.1.4-h7
global-protect-client-package-version: 0.0.0
app-version: 8114-5254
`
	junosVersion = `Hostname: ` + mark + `
Model: mx480
Family: junos
Junos: 24.4R1.9
JUNOS OS Kernel 64-bit  [20241104.1ed86e6_builder_bsd15_244]
`
	asaVersion = `
Cisco Adaptive Security Appliance Software Version 9.17(1)

SSP Operating System Version 2.11(1.154)
Device Manager Version 7.17(1)

Compiled on Tue 30-Nov-21 19:37 GMT by builders
Config file at boot was "startup-config"
Serial Number: ` + mark + `
`
	xeVersion = `Cisco IOS XE Software, Version 17.09.04a
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)
Technical Support: http://www.cisco.com/techsupport
Copyright (c) 1986-2023 by Cisco Systems, Inc.

` + mark + ` uptime is 3 weeks
Processor board ID ` + mark + `
`
	iseText = `Cisco Application Deployment Engine OS Release: 3.3
ADE-OS Build Version: 3.3.P.097
ADE-OS System Architecture: x86_64

Copyright (c) 2005-2023 by Cisco Systems, Inc.
All rights reserved.
Hostname: ` + mark + `


Version information of installed applications
---------------------------------------------

Cisco Identity Services Engine
---------------------------------------------
Version      : 3.3.0.430
Build Date   : Tue Jul 4 00:31:18 2023
Install Date : Sat Nov 9 22:42:47 2024

`
	isePatch1 = `Cisco Identity Services Engine Patch
---------------------------------------------
Version      : 1
Install Date : Tue Dec 17 09:57:23 2024

`
	isePatch4  = "Cisco Identity Services Engine Patch\n---------------------------------------------\nVersion      : 4\nInstall Date : Tue Dec 17 11:49:53 2024\n\n"
	sdwanTable = `VERSION    ACTIVE   DEFAULT PREVIOUS CONFIRMED TIMESTAMP
------------------------------------------------------------------------------
20.12.6     true    true    false    auto     2023-05-02T16:48:45-00:00
20.9.1      false   false   true     user     2023-05-02T19:16:09-00:00

`
	gaiaVersionText = "Product version Check Point Gaia R81.20\nOS build 627\nOS kernel version 3.10.0-1160.15.2cpx86_64\nOS edition 64-bit\n"
	gaiaUpdates     = "\nUpdates Installed\nInstalled Jumbo take: 89\n"
	vyosText        = "Version:          VyOS 1.3.0-epa3\nRelease Train:    equuleus\n\nBuilt by:         Sentrium S.L.\nHardware model:   Standard PC\nHardware S/N:     " + mark + "\n"
)

func TestCommandLines(t *testing.T) {
	const ns = "\tNetScaler NS13.1: Build 37.106.nc, Date: Jan 23 2023, 01:34:26   (64-bit) (NS13.1-FIPS)\n Done\n"
	for _, c := range []struct {
		name, way, prompt     string
		answers               map[string]string
		system, version, says string
		model                 string
	}{
		{"FortiGate", "fortinet", "FG200E-6 # ", map[string]string{"get system status": fortigateStatus}, "fortios", "7.4.4", "", "FortiGate-200E"},
		{"FortiGate, an account that can only read, in a VDOM", "fortinet", "FG800D-3 (Interim) $ ", map[string]string{"get system status": "Version: FortiGate-800D v7.6.0,build3352,240417 (Beta 1.F)\n"}, "fortios", "", "no release", "FortiGate-800D"},
		{"FortiMail", "fortinet", "mail # ", map[string]string{"get system status": "Version:                                 FortiMail-VM v7.6.2, build753, 2024.11.27 (GA)\nArchitecture:  64-bit\n"}, "fortimail", "7.6.2", "", "FortiMail-VM"},
		{"PAN-OS", "panos", "admin@PA-850(active)> ", map[string]string{"show system info": panosInfo}, "panos", "11.1.4-h7", "", "PA-850"},
		{"Junos", "junos", "user@mx480-a> ", map[string]string{"show version": junosVersion}, "junos", "24.4R1.9", "", "mx480"},
		{"ASA", "cisco", "ciscoasa/pri/act# ", map[string]string{"show version": asaVersion}, "asa", "9.17(1)", "", ""},
		{"IOS XE", "cisco", "switch1#", map[string]string{"show version": xeVersion}, "iosxe", "17.9.4a", "", ""},
		{"IOS, an account without rights", "cisco", "switch1>", map[string]string{"show version": "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E0a, RELEASE SOFTWARE (fc1)\n"}, "ios", "15.2(7)E0a", "", ""},
		{"ISE without a patch", "ise", "ise1/admin# ", map[string]string{"show version": iseText}, "ise", "3.3.0", "", ""},
		{"ISE with two patches", "ise", "ise1/admin# ", map[string]string{"show version": iseText + isePatch1 + isePatch4}, "ise", "3.3 Patch 4", "", ""},
		{"ISE with a patch in another form", "ise", "ise1/admin# ", map[string]string{"show version": iseText + isePatch1 + "Cisco Identity Services Engine Patch\nVersion four\n"}, "ise", "", "lists a patch", ""},
		{"SD-WAN Manager", "sdwan-manager", "vmanage# ", map[string]string{"show software": sdwanTable}, "sdwan-manager", "20.12.6", "", ""},
		{"SD-WAN Controller with two active ones", "sdwan-controller", "vsmart# ", map[string]string{"show software": sdwanTable + strings.Split(sdwanTable, "\n")[2]}, "sdwan-controller", "", "or several", ""},
		{"Gaia", "gaia", "MyGW> ", map[string]string{"show version all": gaiaVersionText, "cpstat os -f updates": gaiaUpdates}, "gaia", "R81.20 Take 89", "", ""},
		{"Gaia that does not tell the Take", "gaia", "MyGW:0> ", map[string]string{"show version all": gaiaVersionText, "cpstat os -f updates": "CLINFR0329  Invalid command\n"}, "gaia", "", "Take", ""},
		{"NetScaler", "netscaler", "> ", map[string]string{"show ns version": ns}, "netscaler", "13.1-37.106 FIPS", "", ""},
		{"VyOS", "vyos", "vyos@vyos:~$ ", map[string]string{"/opt/vyatta/bin/vyatta-op-cmd-wrapper show version": vyosText}, "vyos", "1.3.0-epa3", "", "Standard PC"},
	} {
		for _, form := range []string{"plain", "echo", "pager", "colours"} {
			t.Run(c.name+", "+form, func(t *testing.T) {
				t.Parallel()
				d := &sshtest.Device{Prompt: c.prompt, Answers: c.answers, Banner: "Welcome " + mark + "\r\nLast login: today\r\n"}
				switch form {
				case "echo":
					d.Echo = true
				case "pager":
					d.Page, d.Pager = 3, "--More-- "
				case "colours":
					d.Banner += "\x1b[?2004h\x1b]0;" + mark + "\x07\x1b[1;32m"
					d.Prompt = c.prompt[:1] + "\x1b[0m" + c.prompt[1:]
				}
				f, warnings, err := readShellOf(t, c.way, d)
				if err != nil {
					t.Fatal(err)
				}
				if f.Device.System != c.system || f.OS.VersionID != c.version || f.Device.Model != c.model || !f.Device.Approved || f.Device.Read != model.ReadSSH || !strings.Contains(reason(f, "device.version"), c.says) {
					t.Errorf("%+v, version %q, unknown %v", f.Device, f.OS.VersionID, f.Unknown)
				}
				if text := dump(t, f) + warnings; strings.Contains(text, mark) {
					t.Errorf("a marked text came through: %s", text)
				}
				typed, logins := d.Typed()
				if want := strings.Join(shellSystems[c.way].commands, "\n") + "\n"; strings.ReplaceAll(typed, " ", "") != strings.ReplaceAll(want, " ", "") || logins != 1 {
					t.Errorf("typed %q after %d logins", typed, logins)
				}
			})
		}
	}
}

func TestNoLoginWithoutAnApprovedHostKey(t *testing.T) {
	good := func() *sshtest.Device {
		return &sshtest.Device{Prompt: "MyGW> ", Answers: map[string]string{"show version all": gaiaVersionText}}
	}
	t.Run("nobody has approved it", func(t *testing.T) {
		d := good()
		_, _, err := readShellOf(t, "gaia", d, func(a *Access) { a.HostKeys = nil })
		var who *IdentityError
		if _, logins := d.Typed(); !errors.Is(err, ErrNotApproved) || !errors.As(err, &who) || who.Shown != d.Fingerprint() || logins != 0 {
			t.Errorf("%v, %d logins", err, logins)
		}
	})
	t.Run("another host key", func(t *testing.T) {
		d := good()
		_, _, err := readShellOf(t, "gaia", d, func(a *Access) { a.HostKeys = []string{someHost} })
		if _, logins := d.Typed(); !errors.Is(err, ErrChanged) || logins != 0 {
			t.Errorf("%v, %d logins", err, logins)
		}
	})
	t.Run("a key that the device does not know", func(t *testing.T) {
		d := good()
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		_, _, err := readShellOf(t, "gaia", d, func(a *Access) { a.Key = other })
		if _, logins := d.Typed(); !errors.Is(err, ErrRefused) || logins != 1 {
			t.Errorf("%v, %d logins", err, logins)
		}
	})
	// "Partial success, go on with a key": without a limit it gets 63 signatures in one scan.
	t.Run("a device that wants the login again and again", func(t *testing.T) {
		for _, way := range []string{"gaia", "vyos"} {
			d := good()
			d.Half = true
			if _, _, err := readShellOf(t, way, d); !errors.Is(err, ErrRefused) || d.Signed() != 1 {
				t.Errorf("%s: %v, %d signatures", way, err, d.Signed())
			}
		}
	})
	t.Run("no key", func(t *testing.T) {
		d := good()
		_, _, err := readShellOf(t, "gaia", d, func(a *Access) { a.Key = nil })
		if _, logins := d.Typed(); err == nil || logins != 0 {
			t.Errorf("%v, %d logins", err, logins)
		}
	})
}

// A hostile command line. Nothing is typed but the constant commands and blanks for a
// pager, the scan ends in time, and no text of the device stands in the error.
func TestCommandLinesThatLie(t *testing.T) {
	answers := map[string]string{"show version all": gaiaVersionText, "cpstat os -f updates": gaiaUpdates}
	for _, c := range []struct {
		name   string
		device *sshtest.Device
		says   string
		typed  string
	}{
		{"output without an end", &sshtest.Device{Prompt: "MyGW> ", Endless: strings.Repeat(mark+" ", 200) + "\r\n"}, "longer than", "show version all\n"},
		{"one line without an end", &sshtest.Device{Prompt: "MyGW> ", Endless: strings.Repeat("A", 3000)}, "longer than", "show version all\n"},
		{"a pager without an end", &sshtest.Device{Prompt: "MyGW> ", Answers: answers, ForeverPager: true, Pager: "--More--"}, "pages", "show version all\n"},
		{"a configuration mode after the first command", &sshtest.Device{Prompt: "MyGW> ", Answers: answers, Later: "MyGW(config)# "}, "Nothing was typed", "show version all\n"},
		{"another prompt after the first command", &sshtest.Device{Prompt: "MyGW> ", Answers: answers, Later: "[Expert@MyGW:0]# "}, "another prompt", "show version all\n"},
		{"the prompt of the expert mode at once", &sshtest.Device{Prompt: "[Expert@MyGW:0]# "}, "before the first command", ""},
		{"a question for a password", &sshtest.Device{Greeting: "Your password has expired. New password: "}, "Nothing was typed", ""},
		{"no terminal at all", &sshtest.Device{Greeting: "\x1b[2J\x1b[31m" + mark}, "no prompt", ""},
		{"it never answers", &sshtest.Device{Prompt: "MyGW> ", Silent: true}, "no prompt came back", "show version all\n"},
		{"a machine that is something else", &sshtest.Device{Prompt: "MyGW> ", Answers: map[string]string{}}, "another form", "show version all\ncpstat os -f updates\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if testing.Short() && slices.Contains([]string{"no prompt", "no prompt came back"}, c.says) {
				t.Skip("it waits for the end of the time")
			}
			t.Parallel()
			start := time.Now()
			f, _, err := readShellOf(t, "gaia", c.device)
			if err == nil || f != nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("%v, %v", f, err)
			}
			if strings.Contains(err.Error(), mark) || strings.Contains(err.Error(), "\x1b") || time.Since(start) > 45*time.Second {
				t.Errorf("%q after %s", err, time.Since(start))
			}
			typed, _ := c.device.Typed()
			if strings.ReplaceAll(typed, " ", "") != strings.ReplaceAll(c.typed, " ", "") {
				t.Errorf("typed %q", typed)
			}
		})
	}
	const wrapper = "/opt/vyatta/bin/vyatta-op-cmd-wrapper show version"
	for name, d := range map[string]*sshtest.Device{
		"without an end": {Endless: strings.Repeat(mark, 100)},
		"longer than":    {Endless: "\x1b[2J\n"},
		"status 1":       {},
	} {
		t.Run("a single command, "+name, func(t *testing.T) {
			t.Parallel()
			f, _, err := readShellOf(t, "vyos", d)
			if err == nil || f != nil || strings.Contains(err.Error(), mark) || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), wrapper) {
				t.Errorf("%v, %v", f, err)
			}
		})
	}
	t.Run("slow, and then right", func(t *testing.T) {
		t.Parallel()
		f, _, err := readShellOf(t, "gaia", &sshtest.Device{Prompt: "MyGW> ", Answers: answers, Wait: 300 * time.Millisecond})
		if err != nil || f.OS.VersionID != "R81.20 Take 89" {
			t.Errorf("%v, %v", f, err)
		}
	})
	t.Run("a connection that says nothing", func(t *testing.T) {
		if testing.Short() {
			t.Skip("it waits for the end of the time")
		}
		t.Parallel()
		start := time.Now()
		if _, _, err := readShellOf(t, "gaia", &sshtest.Device{Slow: true}); err == nil || time.Since(start) > 40*time.Second {
			t.Errorf("%v after %s", err, time.Since(start))
		}
	})
}

// Every command of the table is one that shows something, and none of the words of
// docs/PLATFORMS.md section 3.3 that change or start something is in it.
func TestTheTableOfCommands(t *testing.T) {
	if len(shellNames) != len(shellSystems) {
		t.Fatalf("%d names and %d systems", len(shellNames), len(shellSystems))
	}
	for name, s := range shellSystems {
		if !slices.Contains(shellNames, name) || len(s.commands) == 0 || s.prompt == nil != s.direct {
			t.Errorf("%s is not complete", name)
			continue
		}
		for _, c := range s.commands {
			c = strings.TrimPrefix(c, "/opt/vyatta/bin/vyatta-op-cmd-wrapper ")
			first := strings.Fields(c)[0]
			if !slices.Contains([]string{"show", "get", "cpstat"}, first) || strings.ContainsAny(c, "\n\r;|&`$<>\\") || strings.Contains(c, "tech") {
				t.Errorf("%s types %q", name, c)
			}
		}
		for _, bad := range []string{"fw1(config)# ", "[edit]", "user@host# ", "Password: ", "", "root@linux:/# "} {
			if !s.direct && s.prompt.MatchString(bad) && !configuring.MatchString(bad) {
				t.Errorf("%s would type at %q", name, bad)
			}
		}
	}
}
