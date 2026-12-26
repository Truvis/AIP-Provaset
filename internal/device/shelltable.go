package device

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The table of commands. All of them show a version, and none of them can change anything.
// Beside each entry stands where the words of the answer were read. Only VyOS was tried on
// the real program (docs/DEVICES.md).
var shellSystems = map[string]shellSystem{
	// FortiGate and its sisters: the first line names the product. "Version: FortiGate-200E
	// v7.4.4,build2662,240514 (GA.F)",
	// https://community.fortinet.com/t5/FortiGate/Technical-Tip-Explaining-get-system-status-command-output/ta-p/292875,
	// and "Version: FortiMail-VM v7.6.2, build753, 2024.11.27 (Debug)",
	// https://docs.fortinet.com/document/fortimail/7.6.2/cli-reference/455477. The prompts of both
	// pages: "FG200E-6 # " and "FG800D-3 (Interim)# ". An account that can only read has "$".
	"fortinet": {
		prompt:   regexp.MustCompile(`^[\w.-]+ ?(?:\([\w .-]+\) ?)?[#$] ?$`),
		commands: []string{"get system status"},
		read:     fortinetStatus,
	},
	// "sw-version: 9.0.0-c300", "model: PA-850", "admin@PA-850> ":
	// https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics
	"panos": {
		prompt:   regexp.MustCompile(`^[\w.@-]+@[\w.-]+(?:\([\w-]+\))?> ?$`),
		commands: []string{"show system info"},
		read: func(a []string) (reading, error) {
			r := reading{system: "panos", version: after(a[0], "sw-version:"), model: after(a[0], "model:")}
			if r.version == "" || panosBeta.MatchString(r.version) {
				r.version, r.why = "", unreadable(r.version)
			}
			return r, nil
		},
	},
	// "Junos: 24.4R1.9", "Model: mx480", "user@mx480-a> ":
	// https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-version.html
	"junos": {
		prompt:   regexp.MustCompile(`^[\w.-]+@[\w.-]+> ?$`),
		commands: []string{"show version"},
		read: func(a []string) (reading, error) {
			r := reading{system: "junos", version: after(a[0], "Junos:"), model: after(a[0], "Model:")}
			if strings.HasSuffix(r.version, "-EVO") {
				r.system = "junos-evo"
			}
			if r.version == "" {
				r.why = unreadable("")
			}
			return r, nil
		},
	},
	// IOS and IOS XE print the words that also stand in sysDescr (snmptable.go). ASA: "Cisco
	// Adaptive Security Appliance Software Version 9.17(1)", "ciscoasa# ",
	// https://cisco.com/c/en/us/support/docs/security/firepower-ngfw/217884-verify-firepower-software-versions.pdf
	"cisco": {
		prompt:   regexp.MustCompile(`^[\w./-]+[>#] ?$`),
		commands: []string{"show version"},
		read:     ciscoVersion,
	},
	// Identity Services Engine: the release, and one block for each patch. A patch holds all
	// before it. "ise1/admin# ",
	// https://cisco.com/c/pt_br/support/docs/security/identity-services-engine/215406-patch-installation-on-ise-and-faq-durin.pdf
	"ise": {
		prompt:   regexp.MustCompile(`^[\w.-]+/[\w.-]+# ?$`),
		commands: []string{"show version"},
		read:     iseVersion,
	},
	// Catalyst SD-WAN: one table for the Manager, the Controller and the Validator, "20.12.6 true
	// true false auto 2023-05-02T16:48:45-00:00". It does not say which of the three it is, so
	// the target says it. "vedge-1# ", "controller# ",
	// https://cisco.com/c/pt_br/support/docs/wan/dpt/220424-upgrade-sd-wan-controllers-with-the-use.pdf
	"sdwan-manager":    {prompt: regexp.MustCompile(`^[\w.-]+# ?$`), commands: []string{"show software"}, read: sdwan("sdwan-manager")},
	"sdwan-controller": {prompt: regexp.MustCompile(`^[\w.-]+# ?$`), commands: []string{"show software"}, read: sdwan("sdwan-controller")},
	// Gaia Clish. "Product version Check Point Gaia R81.20",
	// https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_Gaia_AdminGuide/Content/Topics-GAG/Expert-Mode.htm,
	// and "Installed Jumbo take: 89", https://support.checkpoint.com/results/sk/sk184851. cpstat runs
	// in Clish too: https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_CLI_ReferenceGuide/Content/Topics-CLIG/FWG/cpstat.htm.
	// The expert mode, "[Expert@MyGW:0]# ", is a shell with all rights: the session ends there.
	"gaia": {
		prompt:   regexp.MustCompile(`^[\w.-]+(?::[\w-]+)?> ?$`),
		commands: []string{"show version all", "cpstat os -f updates"},
		read:     gaiaVersion,
	},
	// "NetScaler NS13.1: Build 37.106.nc, Date: Jan 23 2023, 01:34:26 (64-bit) (NS13.1-FIPS)",
	// https://docs.netscaler.com/en-us/citrix-adc/downloads/release-notes-13-1-37-262-fips
	"netscaler": {
		prompt:   regexp.MustCompile(`^(?:[\w.@-]+)?> ?$`),
		commands: []string{"show ns version"},
		read: func(a []string) (reading, error) {
			s := said{objects: map[string]string{}}
			for line := range strings.Lines(a[0]) {
				if line = strings.TrimSpace(line); strings.HasPrefix(line, "NetScaler NS") {
					s.objects["version"] = line
				}
			}
			r, _ := netscaler(&s)
			return r, nil
		},
	},
	// Seen on the real program, VyOS 1.3.0-epa3 (lab/devices/real.py): "Version:          VyOS
	// 1.3.0-epa3". The program that runs one command of the operational mode is the one that VyOS
	// uses itself. Typed into its shell, the same command stays in ~/.bash_history. There are no
	// rows about VyOS.
	"vyos": {
		direct:   true,
		commands: []string{"/opt/vyatta/bin/vyatta-op-cmd-wrapper show version"},
		read: func(a []string) (reading, error) {
			r := reading{system: "vyos", version: strings.TrimPrefix(after(a[0], "Version:"), "VyOS "), model: after(a[0], "Hardware model:")}
			if !vyosRelease.MatchString(r.version) {
				r.version, r.why = "", unreadable(r.version)
			}
			return r, nil
		},
	},
}

// shellNames is the order of the table of ways.
var shellNames = []string{"fortinet", "panos", "junos", "cisco", "ise", "sdwan-manager", "sdwan-controller", "gaia", "netscaler", "vyos"}

// after returns what stands behind a word at the beginning of a line, "" when no line has it.
func after(text, word string) string {
	for line := range strings.Lines(text) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), word); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

var (
	vyosRelease    = regexp.MustCompile(`^[0-9][0-9A-Za-z.-]{0,40}$`)
	fortinetFirst  = regexp.MustCompile(`^(Forti[A-Za-z]+)-?([A-Za-z0-9-]*) (v[0-9].*)$`)
	ciscoASACLI    = regexp.MustCompile(`(?m)^Cisco Adaptive Security Appliance Software Version ([0-9]{1,2}\.[0-9]{1,2}\([0-9]{1,3}\)[0-9]{0,3})\s*$`)
	iseBlock       = regexp.MustCompile(`(?m)^Cisco Identity Services Engine( Patch)?\s*\n[-\s]*\nVersion\s*:\s*([0-9.]{1,20})\s*$`)
	iseRelease     = regexp.MustCompile(`^([1-9]\.[0-9])\.0\.[0-9]{1,5}$`)
	sdwanLine      = regexp.MustCompile(`(?m)^\s*([0-9][0-9A-Za-z._-]{0,30})\s+true\s`)
	gaiaProduct    = regexp.MustCompile(`(?m)^\s*Product version Check Point Gaia (R[0-9]{2}(?:\.[0-9]{2})?)\s*$`)
	gaiaTake       = regexp.MustCompile(`(?m)^\s*Installed Jumbo take:\s*([0-9]{1,4})\s*$`)
	fortinetSystem = map[string]string{
		"FortiGate": "fortios", "FortiWiFi": "fortios", "FortiManager": "fortimanager", "FortiAnalyzer": "fortianalyzer", "FortiMail": "fortimail", "FortiWeb": "fortiweb",
		"FortiADC": "fortiadc", "FortiVoice": "fortivoice", "FortiSandbox": "fortisandbox", "FortiAuthenticator": "fortiauthenticator",
	}
)

func fortinetStatus(a []string) (reading, error) {
	m := match(fortinetFirst, after(a[0], "Version:"))
	if m == nil {
		return reading{}, errOtherAnswer
	}
	id := fortinetSystem[m[1]]
	if id == "" {
		return reading{}, fmt.Errorf("the device is a %s, and Provaset does not know this product", clean(m[1], 40))
	}
	r, _ := fortinet(id)(&said{objects: map[string]string{"version": m[3], "model": strings.TrimSuffix(m[1]+"-"+m[2], "-")}})
	return r, nil
}

func ciscoVersion(a []string) (reading, error) {
	if m := match(ciscoASACLI, a[0]); m != nil {
		return reading{system: "asa", version: m[1]}, nil
	}
	// The answer begins with an echo of the command on some devices.
	at := strings.Index(a[0], "Cisco IOS")
	if old := strings.Index(a[0], "Cisco Internetwork Operating System"); at < 0 || old >= 0 && old < at {
		at = old
	}
	if at < 0 {
		return reading{}, errOtherAnswer
	}
	// The first two lines say it. IOS XE names its own version in the first one: "Cisco IOS XE
	// Software, Version 16.12.04", and the text of the image follows.
	text := a[0][at:]
	if first, rest, _ := strings.Cut(text, "\n"); strings.HasPrefix(first, "Cisco IOS XE Software") {
		text = rest
	}
	if r, ok := cisco(&said{descr: text}); ok {
		return r, nil
	}
	return reading{}, errOtherAnswer
}

func iseVersion(a []string) (reading, error) {
	r, patch := reading{system: "ise"}, 0
	release := ""
	for _, m := range iseBlock.FindAllStringSubmatch(a[0], -1) {
		if m[1] == "" {
			release = m[2]
			continue
		}
		n, err := strconv.Atoi(m[2])
		if err != nil || n > 99 {
			r.why = "the device names a patch in a form that Provaset does not know"
			return r, nil
		}
		patch = max(patch, n)
	}
	m := match(iseRelease, release)
	switch {
	case m == nil:
		r.why = unreadable(release)
	case strings.Count(a[0], "Cisco Identity Services Engine Patch") != len(iseBlock.FindAllString(a[0], -1))-1:
		// A block that was not read could be the newest patch.
		r.why = "the device lists a patch in a form that Provaset does not know"
	case patch > 0:
		r.version, r.build = fmt.Sprintf("%s Patch %d", m[1], patch), release
	default:
		r.version, r.build = m[1]+".0", release
	}
	return r, nil
}

func sdwan(id string) func([]string) (reading, error) {
	return func(a []string) (reading, error) {
		active := sdwanLine.FindAllStringSubmatch(a[0], -1)
		if len(active) != 1 {
			return reading{system: id, why: "the table of the installed versions names no active one, or several"}, nil
		}
		return reading{system: id, version: active[0][1]}, nil
	}
}

func gaiaVersion(a []string) (reading, error) {
	m := match(gaiaProduct, a[0])
	if m == nil {
		return reading{}, errOtherAnswer
	}
	r := reading{system: "gaia", said: m[1]}
	if take := match(gaiaTake, a[1]); take != nil {
		r.version = fmt.Sprintf("%s Take %s", m[1], cmp.Or(strings.TrimLeft(take[1], "0"), "0"))
		return r, nil
	}
	r.why = "the device is " + m[1] + " and does not tell the Take of its Jumbo Hotfix, which holds the repairs"
	return r, nil
}
