package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"provaset/internal/snmp/snmptest"
)

const maker = "1.3.6.1.4.1."

// says gives for each system its number below 1.3.6.1.4.1 and its words for a version. The
// forms are those of internal/device/snmptable.go, which names where each was seen.
var says = map[string]func(version string) (id, descr string, objects map[string]any){
	"fortios":            fortinet("101.1.9001", "101.4.1.1.0", "v%s,build0001,260101 (GA.M)"),
	"fortimanager":       fortinet("103.1.64", "103.2.1.7.0", "v%s-build0001 260101 (GA.M)"),
	"fortianalyzer":      fortinet("103.3.64", "103.2.1.7.0", "v%s-build0001 260101 (GA.M)"),
	"fortimail":          fortinet("105", "105.1.3.0", "v%s(GA), build001, 2026.01.01"),
	"fortiweb":           fortinet("107.1.50007", "107.2.1.2.0", "FortiWeb-VM %s,build0001,260101"),
	"fortiadc":           fortinet("112.100.30", "112.1.3.0", "v%s,build0001,260101 (GA)"),
	"fortiauthenticator": fortinet("113.100.101", "113.1.3.0", "v%s-build0001"),
	"fortivoice":         fortinet("115", "115.1.3.0", "v%s(GA), build001, 2026.01.01"),
	"fortisandbox":       fortinet("118.1.20000", "118.3.1.1.0", "v%s-build0001 (GA)"),
	"netscaler": func(v string) (string, string, map[string]any) {
		number, fips := strings.CutSuffix(v, " FIPS")
		line, build, _ := strings.Cut(number, "-")
		text := fmt.Sprintf("NetScaler NS%s: Build %s.nc, Date: Jan 01 2026, 00:00:00   (64-bit)", line, build)
		if fips {
			text += " (NS" + line + "-FIPS)"
		}
		return "5951.1", text, map[string]any{"5951.4.1.1.1.0": text}
	},
	"panos": func(v string) (string, string, map[string]any) {
		return "25461.2.3.24", "Palo Alto Networks PA-5200 series firewall", map[string]any{"25461.2.1.2.1.1.0": v}
	},
	"bigip": func(v string) (string, string, map[string]any) {
		return "3375.2.1.3.4.43", "Linux bigip1 3.10.0", map[string]any{"3375.2.1.4.1.0": "BIG-IP", "3375.2.1.4.2.0": v, "3375.2.1.4.4.0": "Point Release 1"}
	},
	"asa": func(v string) (string, string, map[string]any) {
		if p := strings.Split(v, "."); !strings.Contains(v, "(") && len(p) > 2 { // 9.16.4.104 is 9.16(4)104
			v = p[0] + "." + p[1] + "(" + p[2] + ")" + strings.Join(p[3:], "")
		}
		return "9.1.2404", "Cisco Adaptive Security Appliance Version " + v, nil
	},
	"ftd": func(v string) (string, string, map[string]any) {
		return "9.1.3055", "Cisco Firepower Threat Defense, Version " + v + " (Build 1), ASA Version 9.20(2)201", nil
	},
	"nxos": func(v string) (string, string, map[string]any) {
		return "9.12.3.1.3.2193", "Cisco NX-OS(tm) Nexus9000 C93180YC-FX3, Software (NXOS 64-bit), Version " + v + ", RELEASE SOFTWARE Copyright (c) 2002-2026", nil
	},
	"iosxr": func(v string) (string, string, map[string]any) {
		return "9.1.2984", "Cisco IOS XR Software (NCS540L), Version " + v + " Copyright (c) 2013-2026 by Cisco Systems, Inc.", nil
	},
	"ios": func(v string) (string, string, map[string]any) {
		return "9.1.1208", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version " + v + ", RELEASE SOFTWARE (fc1)\r\nTechnical Support: http://www.cisco.com/techsupport", nil
	},
	"iosxe": func(v string) (string, string, map[string]any) {
		if m := regexp.MustCompile(`^3\.([0-9]+)\.([0-9]+)([a-z]?)([A-Z]+)$`).FindStringSubmatch(v); m != nil {
			return "9.1.2067", fmt.Sprintf("Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch Software (cat4500es8-UNIVERSALK9-M), Version 03.%02s.%02s%s.%s RELEASE SOFTWARE (fc1)", m[1], m[2], m[3], m[4]), nil
		}
		return "9.1.2694", "Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_LITE_IOSXE), Version " + v + ", RELEASE SOFTWARE (fc5)\r\nTechnical Support", nil
	},
	"cisco-secure-email": func(v string) (string, string, map[string]any) {
		return "15497.1.1", "Cisco Model C690, AsyncOS Version: " + v + ", Build Date: 2026-01-01, Serial #: 000000000000-0000000", nil
	},
	"junos": juniper, "junos-evo": juniper,
	"eos": func(v string) (string, string, map[string]any) {
		return "30065.1.3011.7010", "Arista Networks EOS version " + v + " running on an Arista Networks DCS-7010TX-48-DC", nil
	},
	"sonicos": func(v string) (string, string, map[string]any) {
		text := "SonicOS Enhanced " + v
		if v[0] >= '7' {
			text = "SonicOS " + v + "-R1"
		}
		return "8741.1", "SonicWALL TZ 300 (" + text + ")", map[string]any{"8741.2.1.1.3.0": text}
	},
	"sma100": func(v string) (string, string, map[string]any) {
		return "8741.6", "SonicWall SMA 400 (" + v + ")", map[string]any{"8741.2.1.1.3.0": v, "8741.2.1.1.1.0": "SMA 400"}
	},
	"sma1000": func(v string) (string, string, map[string]any) {
		return "8072.3.2.10", "Linux sma", map[string]any{"8741.8.1.1.1.0": v, "8741.8.1.1.2.0": "SMA 7210"}
	},
	"ivanti-connect-secure": ivanti("Connect Secure"), "ivanti-policy-secure": ivanti("Policy Secure"),
	"sfos": func(v string) (string, string, map[string]any) {
		number, build, _ := strings.Cut(v, "-")
		if build == "" {
			build = "1"
		}
		return "2604.5", "Linux localhost 6.6.116", map[string]any{"2604.5.1.1.3.0": number + " MR-1-Build" + build, "2604.5.1.1.2.0": "XGS2100_RL01_SFOS"}
	},
	"dsm": func(v string) (string, string, map[string]any) {
		p := strings.Split(v, "-") // the small update stands nowhere, and the third number is left out
		return "8072.3.2.10", "Linux nas", map[string]any{"6574.1.5.3.0": "DSM " + strings.Join(strings.Split(p[0], ".")[:2], ".") + "-" + p[1], "6574.1.5.1.0": "DS920+"}
	},
	"qts": func(v string) (string, string, map[string]any) {
		return "24681", "Linux nas", map[string]any{"55062.1.12.6.0": v}
	},
	"quts-hero": func(v string) (string, string, map[string]any) {
		return "24681", "Linux nas", map[string]any{"55062.1.12.6.0": "h" + v}
	},
	"routeros": func(v string) (string, string, map[string]any) {
		return "14988.1", "RouterOS CHR", map[string]any{"14988.1.1.4.4.0": v}
	},
}

func fortinet(id, object, form string) func(string) (string, string, map[string]any) {
	return func(v string) (string, string, map[string]any) {
		return "12356." + id, "", map[string]any{"12356." + object: fmt.Sprintf(form, v)}
	}
}

func juniper(v string) (string, string, map[string]any) {
	return "2636.1.1.1.2.136", "Juniper Networks, Inc. srx345 internet router, kernel JUNOS " + v + ", Build date: 2026-01-01 00:00:00 UTC Copyright (c) 1996-2026 Juniper Networks, Inc.", nil
}

func ivanti(product string) func(string) (string, string, map[string]any) {
	return func(v string) (string, string, map[string]any) {
		return "12532.255.1.1", "", map[string]any{"12532.6.0": "Ivanti " + product, "12532.7.0": v + " (build 1)"}
	}
}

func playSNMP(m machine) (*played, error) {
	say := says[m.System]
	if say == nil {
		return nil, nil
	}
	id, descr, own := say(m.Version)
	objects := map[string]any{"1.3.6.1.2.1.1.1.0": descr, "1.3.6.1.2.1.1.2.0": snmptest.OID(maker + id)}
	for name, value := range own {
		objects[maker+name] = value
	}
	engine := append([]byte{0x80, 0, 0x30, 0x44, 5}, random(8)...)
	a := &snmptest.Agent{Engine: engine, User: "provaset", AuthSecret: hex.EncodeToString(random(16)), PrivacySecret: hex.EncodeToString(random(16)), Objects: objects}
	at, err := a.Start("127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &played{
		target: "snmp://provaset@" + at.String(),
		access: []string{"engine_id: " + hex.EncodeToString(engine), "auth_secret_file: auth-{n}", "privacy_secret_file: privacy-{n}"},
		files:  map[string]string{"auth-{n}": a.AuthSecret, "privacy-{n}": a.PrivacySecret},
	}, nil
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
