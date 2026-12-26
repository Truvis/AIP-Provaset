package device

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/snmp/snmptest"
)

const (
	mark    = "PVS-MARKER-7431"
	authKey = mark + "-first-secret-of-the-user"
	privKey = mark + "-second-secret-of-the-user"
)

var engineID = []byte{0x80, 0, 0x30, 0x44, 4, 'b', 'o', 'x'}

// box is a device that plays the answers of a real one. Each value was typed from the
// recording that the table names ("Seen"), or from the documentation of the maker.
func box(objects map[string]any) *snmptest.Agent {
	return &snmptest.Agent{Engine: engineID, User: "provaset", AuthSecret: authKey, PrivacySecret: privKey, Objects: objects}
}

func snmpAccess() Access {
	return Access{Engine: engineID, AuthSecret: NewSecret([]byte(authKey)), PrivacySecret: NewSecret([]byte(privKey))}
}

// readBox asks a device that runs as a.
func readBox(t *testing.T, a *snmptest.Agent, access Access) (*model.Facts, string, error) {
	t.Helper()
	at, err := a.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	var warnings bytes.Buffer
	f, err := Read(t.Context(), "snmp://provaset@"+at.String(), Options{Warn: &warnings, Access: func(string) (Access, error) { return access, nil }})
	return f, warnings.String(), err
}

func system2(id, descr string, more ...any) map[string]any {
	out := map[string]any{"1.3.6.1.2.1.1.1.0": descr, "1.3.6.1.2.1.1.2.0": snmptest.OID("1.3.6.1.4.1." + id)}
	for i := 0; i < len(more); i += 2 {
		name := more[i].(string)
		if !strings.HasPrefix(name, "1.3.6.1.2.") {
			name = enterprises + name
		}
		out[name] = more[i+1]
	}
	return out
}

func TestSystemsOverSNMP(t *testing.T) {
	const entity = "1.3.6.1.2.1.47.1.1.1.1."
	for _, c := range []struct {
		name                          string
		objects                       map[string]any
		system, version, build, model string
		why                           string // a word of the reason when there is no version
		hotfixes                      string // "none" or a word of the reason
	}{
		{"FortiGate", system2("12356.101.1.9001", "head office", "12356.101.4.1.1.0", "v7.4.13,build2933,260929 (GA.M)", entity+"5.1", 3, entity+"13.1", "FGT_900G"),
			"fortios", "7.4.13", "2933", "FGT_900G", "", ""},
		{"FortiGate of an old release", system2("12356.15", "", "12356.101.4.1.1.0", "v5.6.4,build1575,180425 (GA)"), "fortios", "5.6.4", "1575", "", "", ""},
		{"FortiGate, an interim build", system2("12356.101.1.9001", "", "12356.101.4.1.1.0", "v7.4.13,build2901,260901 (Interim)"), "fortios", "", "2901", "", "no release", ""},
		{"FortiGate that shows nothing", system2("12356.101.1.9001", ""), "fortios", "", "", "", "does not show", ""},
		{"FortiManager", system2("12356.103.1.64", "ALG-FMG", "12356.103.2.1.7.0", "v7.4.8-build2744 250926 (GA.M)"), "fortimanager", "7.4.8", "2744", "", "", ""},
		{"FortiAnalyzer", system2("12356.103.3.64", "ALG-FAZ", "12356.103.2.1.7.0", "v7.4.8-build2744 250926 (GA.M)"), "fortianalyzer", "7.4.8", "2744", "", "", ""},
		{"FortiMail", system2("12356.105", "", "12356.105.1.3.0", "v7.6.2(GA), build753, 2025.01.28", "12356.105.1.1.0", "FortiMail-VM"), "fortimail", "7.6.2", "753", "FortiMail-VM", "", ""},
		{"FortiWeb with two numbers", system2("12356.107.1.50007", "", "12356.107.2.1.2.0", "FortiWeb-Azure 5.91,build1618,180425"), "fortiweb", "", "", "", "does not know this form", ""},
		{"FortiWeb", system2("12356.107.1.50007", "", "12356.107.2.1.2.0", "FortiWeb-VM 7.6.4,build1055,250715"), "fortiweb", "7.6.4", "1055", "", "", ""},
		{"FortiADC, an interim build", system2("12356.112.100.30", "", "12356.112.1.3.0", "v7.0.1,build0022,220323 (Interim)"), "fortiadc", "", "22", "", "no release", ""},
		{"FortiAuthenticator", system2("12356.113.100.101", "", "12356.113.1.3.0", "v6.0.3-build0058"), "fortiauthenticator", "6.0.3", "58", "", "", ""},
		{"FortiVoice", system2("12356.115", "", "12356.115.1.3.0", "v6.0.11(GA), build285, 2022.03.28"), "fortivoice", "6.0.11", "285", "", "", ""},
		{"FortiSandbox", system2("12356.118.1.20000", "", "12356.118.3.1.1.0", "v3.12-build0124 (GA)"), "fortisandbox", "", "", "", "does not know this form", ""},
		{"NetScaler", system2("5951.1", "NetScaler NS11.1: Build 51.26.nc, Date: Jan 31 2017, 00:12:01", "5951.4.1.1.1.0", "NetScaler NS12.0: Build 57.19.nc, Date: Feb 26 2018, 07:24:38",
			"5951.4.1.1.11.0", "NSMPX-8000-10G 4*CPU+6*E1K+2*IX+1*E1K+4*CVM 1620"), "netscaler", "12.0-57.19", "", "NSMPX-8000-10G", "", ""},
		{"NetScaler with FIPS", system2("5951.1", "", "5951.4.1.1.1.0", "NetScaler NS13.1: Build 37.106.nc, Date: Jan 23 2023, 01:34:26   (64-bit) (NS13.1-FIPS)"), "netscaler", "13.1-37.106 FIPS", "", "", "", ""},
		{"NetScaler, a build for one customer", system2("5951.1", "", "5951.4.1.1.1.0", "NetScaler NS12.0: Build 56.1504.e, Date: Feb 26 2018"), "netscaler", "", "", "", "does not know this form", ""},
		{"PA-5220", system2("25461.2.3.24", "Palo Alto Networks PA-5200 series firewall", "25461.2.1.2.1.1.0", "10.2.9-h1", entity+"5.1", 3, entity+"13.1", "PA-5220"), "panos", "10.2.9-h1", "", "PA-5220", "", ""},
		{"PAN-OS, a beta", system2("25461.2.3.24", "", "25461.2.1.2.1.1.0", "11.2.0-b21"), "panos", "", "", "", "does not know this form", ""},
		{"BIG-IP", system2("3375.2.1.3.4.43", "Linux bigip1.lab 2.6.32", "3375.2.1.4.1.0", "BIG-IP", "3375.2.1.4.2.0", "17.1.0.3", "3375.2.1.4.3.0", "0.0.4", "3375.2.1.4.4.0", "Point Release 3",
			"3375.2.1.3.5.2.0", "BIG-IP Virtual Edition"), "bigip", "17.1.0.3", "0.0.4", "BIG-IP Virtual Edition", "", "none"},
		{"BIG-IP with an engineering hotfix", system2("3375.2.1.3.4.43", "", "3375.2.1.4.2.0", "17.5.1.9", "3375.2.1.4.3.0", "0.160.12", "3375.2.1.4.4.0", "Engineering Hotfix"), "bigip", "17.5.1.9", "0.160.12", "", "", "engineering hotfix"},
		{"ASA", system2("9.1.2404", "Cisco Adaptive Security Appliance Version 9.12(2)", entity+"5.1", 3, entity+"13.1", "ASA5555"), "asa", "9.12(2)", "", "ASA5555", "", ""},
		{"ASA with a fourth number", system2("9.1.2404", "Cisco Adaptive Security Appliance Version 9.16(4)85"), "asa", "9.16(4)85", "", "", "", ""},
		{"FTD", system2("9.1.3055", "Cisco Firepower Threat Defense, Version 7.4.1.1 (Build 12), ASA Version 9.20(2)201"), "ftd", "7.4.1.1", "12", "", "", ""},
		{"FTD of an old release", system2("9.1.2409", "Cisco FirePOWER Threat Defense, Version 6.2.0.4 (Build 85), ASA Version 9.7(1)19"), "ftd", "6.2.0.4", "85", "", "", ""},
		{"NX-OS", system2("9.12.3.1.3.2193", "Cisco NX-OS(tm) Nexus9000 C93180YC-FX3, Software (NXOS 32-bit), Version 9.3(9), RELEASE SOFTWARE Copyright (c) 2002-2022 by Cisco Systems, Inc. Compiled 2/4/2022 7:00:00",
			entity+"5.10", 10, entity+"5.149", 3, entity+"13.149", "N9K-C93180YC-FX3"), "nxos", "9.3(9)", "", "N9K-C93180YC-FX3", "", ""},
		{"NX-OS of the Nexus 7000", system2("9.12.3.1.3.1163", "Cisco NX-OS(tm) nxos.7.0.3.I7.8.bin, Software (nxos), Version 7.0(3)I7(8), RELEASE SOFTWARE Copyright (c) 2002-2020"), "nxos", "7.0(3)I7(8)", "", "", "", ""},
		{"IOS XR", system2("9.1.2984", "Cisco IOS XR Software (NCS540L), Version 7.11.2 Copyright (c) 2013-2024 by Cisco Systems, Inc."), "iosxr", "7.11.2", "", "", "", ""},
		{"IOS XR with a word behind it", system2("9.1.1639", "Cisco IOS XR Software (Cisco ASR9K Series),  Version 6.6.3[Default]\nCopyright (c) 2019 by Cisco Systems, Inc."), "iosxr", "6.6.3", "", "", "", ""},
		{"IOS", system2("9.1.1208", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E0a, RELEASE SOFTWARE (fc1)\nTechnical Support: http://www.cisco.com/techsupport\r\nCopyright (c)"), "ios", "15.2(7)E0a", "", "", "", ""},
		{"IOS of the years before", system2("9.1.359", "Cisco Internetwork Operating System Software \r\nIOS (tm) C2950 Software (C2950-I6K2L2Q4-M), Version 12.1(22)EA14, RELEASE SOFTWARE (fc1)"), "ios", "12.1(22)EA14", "", "", "", ""},
		{"IOS, a build for one customer", system2("9.1.1208", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E0a, CUST-SPECIAL ENGINEERING SPECIAL"), "ios", "", "", "", "names no release", ""},
		{"IOS XE", system2("9.1.2694", "Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_LITE_IOSXE), Version 16.12.4, RELEASE SOFTWARE (fc5)\nTechnical Support"), "iosxe", "16.12.4", "", "", "", ""},
		{"IOS XE with a letter", system2("9.1.2093", "Cisco IOS Software [Cupertino], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.9.4a, RELEASE SOFTWARE (fc3)"), "iosxe", "17.9.4a", "", "", "", ""},
		{"IOS XE 3", system2("9.1.2067", "Cisco IOS Software, IOS-XE Software, 5700 Series Wireless LAN Controller Software (CT5760-IPSERVICESK9-M), Version 03.07.03E RELEASE SOFTWARE (fc3)"), "iosxe", "3.7.3E", "", "", "", ""},
		{"IOS XE 3 with a dot", system2("9.1.1287", "Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch  Software (cat4500es8-UNIVERSALK9-M), Version 03.06.06.E RELEASE SOFTWARE (fc1)"), "iosxe", "3.6.6E", "", "", "", ""},
		{"IOS XE that tells the IOS inside", system2("9.1.2093", "Cisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.4(3)S2, RELEASE SOFTWARE (fc3)"), "iosxe", "", "", "", "the IOS inside", ""},
		{"Secure Email Gateway", system2("15497.1.1", "Cisco Model C690, AsyncOS Version: 14.2.0-620, Build Date: 2022-08-31, Serial #: "+mark), "cisco-secure-email", "14.2.0-620", "", "C690", "", ""},
		{"SRX", system2("2636.1.1.1.2.136", "Juniper Networks, Inc. srx345-dual-ac internet router, kernel JUNOS 23.4R2-S8.13, Build date: 2026-09-11 03:36:45 UTC Copyright (c) 1996-2026 Juniper Networks, Inc."), "junos", "23.4R2-S8.13", "", "srx345-dual-ac", "", ""},
		{"SRX of the special branch", system2("2636.1.1.1.2.135", "Juniper Networks, Inc. srx340 internet router, kernel JUNOS 15.1X49-D120.3, Build date: 2017-11-04"), "junos", "15.1X49-D120.3", "", "srx340", "", ""},
		{"Junos Evolved", system2("2636.1.1.1.4.82.28", "Juniper Networks, Inc. qfx5130-32cd , kernel JUNOS 22.2R3-S1.3-EVO, Copyright (c) 1996-2023 Juniper Networks, Inc."), "junos-evo", "22.2R3-S1.3-EVO", "", "qfx5130-32cd", "", ""},
		{"Junos with a description of its owner", system2("2636.1.1.1.2.39", "Juniper SRX240B gsm-fw "+mark), "junos", "", "", "", "replaced the description", ""},
		{"EOS", system2("30065.1.3011.7010", "Arista Networks EOS version 4.29.2F running on an Arista Networks DCS-7010TX-48-DC"), "eos", "4.29.2F", "", "DCS-7010TX-48-DC", "", ""},
		{"EOS, a build for a test", system2("30065.1.3011.7170", "Arista Networks EOS version 4.31.0F-33223351.euphratesFX7170rel (engineering build) running on an Arista Networks DCS-7170-32C-M"), "eos", "", "", "", "build for a test", ""},
		{"SonicOS 7 with the build", system2("8741.1", "SonicWALL NSa 2700 (SonicOS 7.1.1-7040-R5387)", "8741.2.1.1.3.0", "SonicOS 7.1.1-7040-R5387", "8741.2.1.1.1.0", "NSa 2700"), "sonicos", "7.1.1-7040", "", "NSa 2700", "", ""},
		{"SonicOS 7 without the build", system2("8741.1", "SonicWALL TZ 570 (SonicOS 7.0.1-R1456)", "8741.2.1.1.3.0", "SonicOS 7.0.1-R1456", "8741.2.1.1.1.0", "TZ 570"), "sonicos", "", "", "TZ 570", "not the build", ""},
		{"SonicOS 5, only in the description", system2("8741.1", "SonicWALL TZ 205 wireless-N (SonicOS Enhanced 5.9.1.5-16o)"), "sonicos", "5.9.1.5-16o", "", "", "", ""},
		{"SMA 400", system2("8741.6", "SonicWall SMA 400 (8.6.0.3-11sv)", "8741.2.1.1.3.0", "8.6.0.3-11sv", "8741.2.1.1.1.0", "SMA 400"), "sma100", "8.6.0.3-11sv", "", "SMA 400", "", ""},
		{"SMA 1000", system2("8072.3.2.10", "Linux sma", "8741.8.1.1.1.0", "12.4.3-03245", "8741.8.1.1.2.0", "SMA 7210"), "sma1000", "12.4.3-03245", "", "SMA 7210", "", ""},
		{"SMA 1000 without the last number", system2("8072.3.2.10", "Linux sma", "8741.8.1.1.1.0", "12.4.3", "8741.8.1.1.2.0", "SMA 7210"), "sma1000", "", "", "SMA 7210", "does not know this form", ""},
		{"Connect Secure", system2("12532.255.1.1", "Pulse Secure, LLC,Pulse Connect Secure,VMware-VA-SPE,8.2R5 (build 49363)"), "ivanti-connect-secure", "8.2R5", "49363", "", "", ""},
		{"Connect Secure by its objects", system2("12532.255.1.1", "", "12532.6.0", "Ivanti Connect Secure", "12532.7.0", "22.7R2.4 (build 3597)"), "ivanti-connect-secure", "22.7R2.4", "3597", "", "", ""},
		{"Policy Secure", system2("12532.255.1.1", "", "12532.6.0", "Ivanti Policy Secure", "12532.7.0", "22.7R1.3 (build 1021)"), "ivanti-policy-secure", "22.7R1.3", "1021", "", "", ""},
		{"an old gateway that says neither", system2("12532.254.1.1", "Pulse Secure,LLC,MAG-2600,8.0R14 (build 41869)"), "ivanti-connect-secure", "", "", "", "Connect Secure or Policy Secure", ""},
		{"Sophos", system2("2604.5", "Linux localhost 6.6.116", "2604.5.1.1.2.0", "XGS2100_RL01_SFOS", "2604.5.1.1.3.0", "22.0.2 MR-2-Build546"), "sfos", "22.0.2-546", "546", "XGS2100_RL01_SFOS", "", "leave the version"},
		{"Synology", system2("8072.3.2.10", "Linux nas0 3.2.101 #42962", "6574.1.5.1.0", "DS214se", "6574.1.5.3.0", "DSM 7.1-42962"), "dsm", "7.1-42962", "", "DS214se", "", "small update"},
		{"QNAP", system2("24681", "Linux TS-X31 4.2.2", "55062.1.12.3.0", "TS-431", "55062.1.12.6.0", "5.1.2.2533"), "qts", "5.1.2.2533", "", "TS-431", "", ""},
		{"QNAP of an old release", system2("24681", "Linux TS-X31 4.2.2"), "qts", "", "", "", "does not show", ""},
		{"RouterOS", system2("14988.1", "RouterOS CCR2004-1G-12S+2XS 7.24.2 (stable)", "14988.1.1.4.4.0", "7.24.2"), "routeros", "7.24.2", "", "CCR2004-1G-12S+2XS", "", ""},
		{"Check Point", system2("2620.1.6.123.1.70", "Linux hostname 3.10.0", "2620.1.6.4.1.0", "R80.40", "2620.1.6.16.7.0", "Check Point 5900"), "gaia", "", "", "Check Point 5900", "Take", ""},
		{"VyOS", system2("44641", "VyOS 2026.05.04-0041-rolling"), "vyos", "2026.05.04-0041-rolling", "", "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := box(c.objects)
			f, warnings, err := readBox(t, a, snmpAccess())
			if err != nil {
				t.Fatal(err)
			}
			d := f.Device
			if d.System != c.system || f.OS.VersionID != c.version || d.Build != c.build || d.Model != c.model || !d.Approved || d.Read != model.ReadSNMP {
				t.Errorf("%+v, version %q", d, f.OS.VersionID)
			}
			if why := reason(f, "device.version"); (c.version == "") != (why != "") || !strings.Contains(why, c.why) {
				t.Errorf("the reason is %q, want %q", why, c.why)
			}
			why := reason(f, "device.hotfixes")
			switch {
			case c.hotfixes == "none" && (d.Hotfixes == nil || len(d.Hotfixes) != 0), c.hotfixes != "none" && (d.Hotfixes != nil || !strings.Contains(why, c.hotfixes)), c.hotfixes == "" && why != "":
				t.Errorf("hotfixes %#v, %q", d.Hotfixes, why)
			}
			if text := dump(t, f) + warnings; strings.Contains(text, mark) {
				t.Errorf("a marked text came through: %s", text)
			}
			asked, refused := a.Asked()
			if len(asked) > 12 || refused > 0 {
				t.Errorf("%d questions, %d refused", len(asked), refused)
			}
		})
	}
}

func TestNoSNMPWithoutAnApproval(t *testing.T) {
	version := system2("12356.101.1.9001", "", "12356.101.4.1.1.0", "v7.4.13,build2933,260929 (GA.M)")
	logins := func(a *snmptest.Agent) (n int) {
		asked, refused := a.Asked()
		for _, q := range asked {
			if q.Login {
				n++
			}
		}
		return n + refused
	}
	t.Run("nobody looked at it", func(t *testing.T) {
		a, access := box(version), snmpAccess()
		access.Engine = nil
		_, _, err := readBox(t, a, access)
		var who *IdentityError
		if !errors.Is(err, ErrNotApproved) || !errors.As(err, &who) || who.Shown != "8000304404626f78" || logins(a) != 0 {
			t.Errorf("%v, %d logins", err, logins(a))
		}
	})
	t.Run("another engine than the approved one", func(t *testing.T) {
		a := box(version)
		a.Engine = []byte{0x80, 0, 0x30, 0x44, 4, 'b', 'a', 'd'}
		if _, _, err := readBox(t, a, snmpAccess()); !errors.Is(err, ErrChanged) || logins(a) != 0 {
			t.Errorf("%v, %d logins", err, logins(a))
		}
	})
	t.Run("the engine changes between two scans", func(t *testing.T) {
		if _, _, err := readBox(t, box(version), snmpAccess()); err != nil {
			t.Fatal(err)
		}
		a := box(version)
		a.Engine = append(slices.Clone(engineID), 1)
		if _, _, err := readBox(t, a, snmpAccess()); !errors.Is(err, ErrChanged) || logins(a) != 0 {
			t.Errorf("%v, %d logins", err, logins(a))
		}
	})
	t.Run("a wrong secret is used once", func(t *testing.T) {
		a, access := box(version), snmpAccess()
		access.AuthSecret = NewSecret([]byte(mark + "-another-secret"))
		_, warnings, err := readBox(t, a, access)
		if !errors.Is(err, ErrRefused) || logins(a) != 1 || strings.Contains(err.Error()+warnings, mark) {
			t.Errorf("%v, %d logins", err, logins(a))
		}
	})
	t.Run("no secret is stored", func(t *testing.T) {
		a := box(version)
		if _, _, err := readBox(t, a, Access{Engine: engineID}); err == nil || logins(a) != 0 {
			t.Errorf("%v, %d logins", err, logins(a))
		}
	})
}

// A device that lies gives an error or says less. It never gives a version, holds the
// scan up, or brings a control character into the document.
func TestSNMPDevicesThatLie(t *testing.T) {
	const classes = "1.3.6.1.2.1.47.1.1.1.1.5"
	good := func() map[string]any {
		return system2("12356.101.1.9001", "x", "12356.101.4.1.1.0", "v7.4.13,build2933,260929 (GA.M)")
	}
	t.Run("a table without an end", func(t *testing.T) {
		a := box(good())
		a.Endless = classes
		f, _, err := readBox(t, a, snmpAccess())
		if err != nil || f.OS.VersionID != "7.4.13" || f.Device.Model != "" {
			t.Errorf("%v, %v", f, err)
		}
		if asked, _ := a.Asked(); len(asked) > 30 {
			t.Errorf("%d questions", len(asked))
		}
	})
	t.Run("control characters", func(t *testing.T) {
		o := good()
		o[enterprises+"12356.101.4.1.1.0"] = "v7.4.13,build2933\x1b[2J\x00\r\n\x07(GA) \xff\xfe"
		o[classes+".1"], o["1.3.6.1.2.1.47.1.1.1.1.13.1"] = 3, "FGT\x1b]0;x\x07\n<script>"+strings.Repeat("A", 5000)
		f, _, err := readBox(t, box(o), snmpAccess())
		if err != nil {
			t.Fatal(err)
		}
		text := dump(t, f)
		if strings.ContainsAny(text, "\x1b\x07\x00") || len(text) > 3000 {
			t.Errorf("%q", text)
		}
	})
	t.Run("a version that is no text", func(t *testing.T) {
		o := good()
		o[enterprises+"12356.101.4.1.1.0"] = 7413
		if f, _, err := readBox(t, box(o), snmpAccess()); err != nil || f.OS.VersionID != "" || reason(f, "device.version") == "" {
			t.Errorf("%v, %v", f, err)
		}
	})
	t.Run("a kind that nobody knows", func(t *testing.T) {
		_, _, err := readBox(t, box(system2("99999.1", "Printer in the cellar "+mark)), snmpAccess())
		if err == nil || strings.Contains(err.Error(), mark) || !strings.Contains(err.Error(), "99999") {
			t.Error(err)
		}
	})
	t.Run("slow", func(t *testing.T) {
		if testing.Short() {
			t.Skip()
		}
		a := box(good())
		a.Silent = true
		start := time.Now()
		if _, _, err := readBox(t, a, snmpAccess()); err == nil || time.Since(start) > 30*time.Second {
			t.Errorf("%v after %s", err, time.Since(start))
		}
	})
}
