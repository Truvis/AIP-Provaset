package device

import (
	"regexp"
	"strings"
)

// The table of SNMP objects. Every name and number is from the MIB file of the maker. Two
// addresses stand beside each entry: "MIB" is the maker's file, in the public copy that
// LibreNMS keeps of it (https://github.com/librenms/librenms/tree/master/mibs), or on the
// maker's own site where that needs no login. "Seen" is a recording of a real device in
// the test data of the same project (tests/snmpsim), which shows the form of the text. An
// entry without "Seen" was read in the documentation only. docs/DEVICES.md has the list
// of what was tried on what.
var snmpFamilies = []family{
	{
		// MIB fortinet/FORTINET-FORTIGATE-MIB: fgSysVersion, "Firmware version of the device".
		// Seen fortigate_900g-vdom.snmprec: "v7.4.13,build2933,260929 (GA.M)". Models stand
		// below 101.1, and those of the releases before 4.0 below 15 (fortigate.snmprec).
		under:   []string{"12356.101.1", "12356.15"},
		objects: []object{{"version", "12356.101.4.1.1.0"}}, entity: true,
		read: fortinet("fortios"),
	}, {
		// MIB fortinet/FORTINET-FORTIMANAGER-FORTIANALYZER-MIB: fmSysVersion, one object for
		// both products. fmModel is 103.1 and faModel 103.3. Seen fortios_fmg-7.6.4.snmprec
		// and fortios_faz-7.6.4.snmprec: "v7.4.8-build2744 250926 (GA.M)".
		under:   []string{"12356.103.1"},
		objects: []object{{"version", "12356.103.2.1.7.0"}}, entity: true,
		read: fortinet("fortimanager"),
	}, {
		under:   []string{"12356.103.3"},
		objects: []object{{"version", "12356.103.2.1.7.0"}}, entity: true,
		read: fortinet("fortianalyzer"),
	}, {
		// MIB fortinet/FORTINET-FORTIMAIL-MIB: fmlSysModel, fmlSysVersion.
		under:   []string{"12356.105"},
		objects: []object{{"version", "12356.105.1.3.0"}, {"model", "12356.105.1.1.0"}},
		read:    fortinet("fortimail"),
	}, {
		// MIB fortinet/FORTINET-FORTIWEB-MIB: fwSysVersion. Seen fortiweb.snmprec:
		// "FortiWeb-Azure 5.91,build1618,180425". Two numbers are no version of today.
		under:   []string{"12356.107"},
		objects: []object{{"version", "12356.107.2.1.2.0"}}, entity: true,
		read: fortinet("fortiweb"),
	}, {
		// MIB fortinet/FORTINET-FORTIADC-MIB: fadcSysModel, fadcSysVersion. Seen
		// fortiadc_vm.snmprec: "v7.0.1,build0022,220323 (Interim)", which is no release.
		under:   []string{"12356.112"},
		objects: []object{{"version", "12356.112.1.3.0"}, {"model", "12356.112.1.1.0"}},
		read:    fortinet("fortiadc"),
	}, {
		// MIB fortinet/FORTINET-FORTIAUTHENTICATOR-MIB: facSysVersion. Seen
		// fortiauthenticator.snmprec: "v6.0.3-build0058".
		under:   []string{"12356.113"},
		objects: []object{{"version", "12356.113.1.3.0"}}, entity: true,
		read: fortinet("fortiauthenticator"),
	}, {
		// MIB fortinet/FORTINET-FORTIVOICE-MIB: fvSysVersion. Seen fortivoice.snmprec:
		// "v6.0.11(GA), build285, 2022.03.28".
		under:   []string{"12356.115"},
		objects: []object{{"version", "12356.115.1.3.0"}}, entity: true,
		read: fortinet("fortivoice"),
	}, {
		// MIB fortinet/FORTINET-FORTISANDBOX-MIB: fsaSysVersion. Seen fortisandbox.snmprec:
		// "v3.12-build0124 (GA)", an old form with two numbers.
		under:   []string{"12356.118"},
		objects: []object{{"version", "12356.118.3.1.1.0"}}, entity: true,
		read: fortinet("fortisandbox"),
	}, {
		// MIB citrix/NS-ROOT-MIB: sysBuildVersion, "the version of the kernel build running",
		// and sysHardwareVersionDesc. Seen netscaler.snmprec: "NetScaler NS12.0: Build
		// 57.19.nc, Date: Feb 26 2018, 07:24:38". An SDX has the number 5951.6 and is another
		// system.
		under:   []string{"5951.1"},
		objects: []object{{"version", "5951.4.1.1.1.0"}, {"model", "5951.4.1.1.11.0"}},
		read:    netscaler,
	}, {
		// MIB paloaltonetworks/PAN-COMMON-MIB: panSysSwVersion, "Full software version".
		// Seen panos_5220.snmprec: "10.2.9-h1".
		under:   []string{"25461"},
		objects: []object{{"version", "25461.2.1.2.1.1.0"}}, entity: true,
		read: func(s *said) (reading, bool) {
			r := reading{system: "panos", version: s.objects["version"]}
			if m := match(panosBeta, r.version); r.version == "" || m != nil {
				r.version, r.why = "", unreadable(r.version)
			}
			return r, true
		},
	}, {
		// MIB f5/F5-BIGIP-SYSTEM-MIB: sysProductName, sysProductVersion, sysProductBuild,
		// sysProductEdition ("contains the hotfix number, if applicable", says the entry of
		// sysProductHotfix), sysPlatformInfoMarketingName. Models stand below 3375.2.1.3.4.
		// Seen f5_ve.snmprec: "11.5.1", "BIG-IP Virtual Edition". F5OS has 12276 and is
		// another system.
		under: []string{"3375.2.1.3.4"},
		objects: []object{{"product", "3375.2.1.4.1.0"}, {"version", "3375.2.1.4.2.0"}, {"build", "3375.2.1.4.3.0"}, {"edition", "3375.2.1.4.4.0"},
			{"model", "3375.2.1.3.5.2.0"}},
		read: bigip,
	}, {
		// Cisco writes the version into sysDescr:
		// https://cisco.com/c/en/us/support/docs/security/firepower-ngfw/217884-verify-firepower-software-versions.pdf
		// for ASA and FTD. MIB cisco/CISCO-PRODUCTS-MIB has the numbers of the models.
		under: []string{"9"}, entity: true,
		read: cisco,
	}, {
		// AsyncOS. MIB cisco/IRONPORT-SMI has the number, cisco/ASYNCOS-MAIL-MIB no object for the
		// version. Seen asyncos.snmprec, a web gateway: "Cisco Model S390, AsyncOS Version:
		// 10.1.1-230, Build Date: ..., Serial #: ...".
		under: []string{"15497"},
		read: func(s *said) (reading, bool) {
			m := match(asyncOS, s.descr)
			if m == nil {
				return reading{system: "cisco-secure-email", why: "the description of the device has another form"}, true
			}
			// C is the Secure Email Gateway and M the Email and Web Manager. S is the web
			// gateway, about which there are no rows.
			return reading{system: "cisco-secure-email", model: m[1], version: m[2]}, strings.IndexByte("CMX", m[1][0]) >= 0
		},
	}, {
		// Junos OS writes the version into sysDescr. Seen junos_srx345-lte-connected.snmprec:
		// "Juniper Networks, Inc. srx345-dual-ac internet router, kernel JUNOS 23.4R2-S8.13,
		// Build date: ...", and junos_qfx5130-32cd-evo.snmprec: "... 22.2R3-S1.3-EVO, ...".
		// MIB juniper/JUNIPER-MIB has the numbers of the models.
		under: []string{"2636.1"},
		read: func(s *said) (reading, bool) {
			m := match(junos, s.descr)
			if m == nil {
				return reading{system: "junos", why: "somebody has replaced the description of the device, and Junos OS tells its version only there"}, true
			}
			r := reading{system: "junos", model: m[1], version: m[2]}
			if strings.HasSuffix(r.version, "-EVO") {
				r.system = "junos-evo"
			}
			return r, true
		},
	}, {
		// EOS writes the version into sysDescr. Seen arista_eos_dcs-7010tx-48-dc.snmprec:
		// "Arista Networks EOS version 4.29.2F running on an Arista Networks DCS-7010TX-48-DC".
		// MIB arista/ARISTA-SMI-MIB has the number.
		under: []string{"30065.1"},
		read: func(s *said) (reading, bool) {
			m := match(eos, s.descr)
			if m == nil {
				return reading{system: "eos", why: "the description of the device has another form, as that of a build for a test"}, true
			}
			return reading{system: "eos", version: m[1], model: m[2]}, true
		},
	}, {
		// MIB sonicwall/SNWL-COMMON-MIB: snwlSysModel, snwlSysFirmwareVersion. Seen
		// sonicwall_sma-400.snmprec: "8.6.0.3-11sv", sonicwall_sonicos7.snmprec: "SonicOS
		// 7.0.1-R1456". The last one has no number of the build.
		// SMA 1000: smaVersion and the model, from "MIB data: System Information module" of the
		// administration guide 12.5 of the maker, which refuses programs. Read there only in the
		// text of a search.
		under:   []string{"8741"},
		begins:  "SonicWALL ", // the recording of SonicOS 7 has a sysObjectID that is none
		generic: true,
		objects: []object{{"version", "8741.2.1.1.3.0"}, {"model", "8741.2.1.1.1.0"}, {"sma", "8741.8.1.1.1.0"}, {"sma-model", "8741.8.1.1.2.0"}},
		read:    sonicwall,
	}, {
		// MIB pulse/PULSESECURE-PSG-MIB: productName, productVersion, "IVE System Software
		// Version". Named in the guide of the maker too:
		// https://help.ivanti.com/ps/help/en_US/IPS/9.1RX/ag-9.1R17/monitoring_using_snmp.htm.
		// Seen pulse_vaspe.snmprec, in sysDescr: "Pulse Secure, LLC,Pulse Connect
		// Secure,VMware-VA-SPE,8.2R5 (build 49363)". A gateway offers this way, so no password
		// is stored for one.
		under:   []string{"12532"},
		objects: []object{{"product", "12532.6.0"}, {"version", "12532.7.0"}},
		read:    ivanti,
	}, {
		// MIB sophos/SFOS-FIREWALL-MIB: sfosDeviceType, sfosDeviceFWVersion. Seen
		// sophos-xg_xgs2100.snmprec: "22.0.2 MR-2-Build546".
		under:   []string{"2604.5"},
		objects: []object{{"version", "2604.5.1.1.3.0"}, {"model", "2604.5.1.1.2.0"}},
		read: func(s *said) (reading, bool) {
			r := reading{system: "sfos", model: s.objects["model"], noHotfixes: "hotfixes of Sophos come by themselves and leave the version as it was. SNMP does not tell them"}
			if m := match(sfos, s.objects["version"]); m != nil {
				r.version, r.said, r.build = m[1]+"-"+m[2], m[1], m[2]
			} else {
				r.why = unreadable(s.objects["version"])
			}
			return r, true
		},
	}, {
		// MIB synology/SYNOLOGY-SYSTEM-MIB: modelName, version, and the guide of the maker:
		// https://global.download.synology.com/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/Synology_DiskStation_MIB_Guide.pdf
		// Seen dsm_ds214se-dsm7.snmprec: "DSM 7.1-42962", with the sysObjectID of Net-SNMP.
		// The number of a small update stands nowhere in it.
		under:   []string{"6574"},
		generic: true,
		objects: []object{{"version", "6574.1.5.3.0"}, {"model", "6574.1.5.1.0"}},
		read: func(s *said) (reading, bool) {
			text := s.objects["version"]
			if text == "" && !s.under("6574") {
				return reading{}, false
			}
			r := reading{system: "dsm", model: s.objects["model"], noHotfixes: "SNMP does not tell which small update is installed"}
			if m := match(dsm, text); m != nil {
				r.version = m[1]
			} else {
				r.why = unreadable(text)
			}
			return r, true
		},
	}, {
		// QTS-MIB: systemModel, firmwareVersion. QNAP gives the file out only on the device
		// (https://docs.qnap.com/operating-system/qts/5.1.x/en-us/downloading-the-snmp-mib-AAB5A006.html).
		// The numbers were read at https://mibs.observium.org/mib/QTS-MIB/tree and not in the
		// file of the maker, and nobody has seen an answer. The older NAS-MIB (24681) has no
		// object for the version.
		under:   []string{"24681", "55062"},
		generic: true,
		objects: []object{{"version", "55062.1.12.6.0"}, {"model", "55062.1.12.3.0"}},
		read:    qnap,
	}, {
		// MIB mikrotik/MIKROTIK-MIB: mtxrLicVersion, "software version", and mtxrBoardName, also
		// at https://download.mikrotik.com/routeros/7.16/mikrotik.mib. mtxrFirmwareVersion is the
		// version of the loader and not of RouterOS. Seen routeros_ccr2004-7.24.snmprec: "7.24.2".
		under:   []string{"14988.1"},
		objects: []object{{"version", "14988.1.1.4.4.0"}, {"model", "14988.1.1.7.9.0"}},
		read: func(s *said) (reading, bool) {
			r := reading{system: "routeros", version: s.objects["version"], model: s.objects["model"]}
			if m := match(routerBoard, s.descr); r.model == "" && m != nil {
				r.model = m[1]
			}
			if r.version == "" {
				r.why = unreadable("")
			}
			return r, true
		},
	}, {
		// MIB checkpoint/CHECKPOINT-MIB: svnVersion, svnApplianceProductName. Seen
		// gaia_5900.snmprec: "R80.40". The repairs are in the Take of the Jumbo Hotfix.
		under:   []string{"2620"},
		generic: true,
		objects: []object{{"version", "2620.1.6.4.1.0"}, {"model", "2620.1.6.16.7.0"}},
		read: func(s *said) (reading, bool) {
			text := s.objects["version"]
			if text == "" && !s.under("2620") {
				return reading{}, false
			}
			r := reading{system: "gaia", model: s.objects["model"], why: unreadable(text)}
			if gaiaRelease.MatchString(text) {
				r.why = "the device is " + text + ", and SNMP does not tell the Take of its Jumbo Hotfix, which holds the repairs. The way ssh+gaia:// reads it"
			}
			return r, true
		},
	}, {
		// Seen vyos_bgp.snmprec: "VyOS 2026.05.04-0041-rolling". There are no rows about VyOS.
		under: []string{"44641"},
		read: func(s *said) (reading, bool) {
			r := reading{system: "vyos"}
			if m := match(vyosDescr, s.descr); m != nil {
				r.version = m[1]
			} else {
				r.why = "the description of the device has another form"
			}
			return r, true
		},
	},
}

var (
	// "v7.4.13,build2933,260929 (GA.M)", "v7.4.8-build2744 250926 (GA.M)", "v6.0.11(GA),
	// build285, 2022.03.28", "FortiWeb-VM 7.0.3,build0111(GA.F),220926"
	fortinetVersion = regexp.MustCompile(`^(?:Forti[A-Za-z]+(?:-[A-Za-z0-9]+)* )?v?([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3})([^A-Za-z0-9.].*)$`)
	fortinetBuild   = regexp.MustCompile(`\bbuild([0-9]{1,6})\b`)
	fortinetMark    = regexp.MustCompile(`\(([^()]*)\)`)
	fortinetGA      = regexp.MustCompile(`^GA(?:\.[A-Z])?$`)

	netscalerVersion = regexp.MustCompile(`^NetScaler NS([0-9]{1,2}\.[0-9]): ?Build ([0-9]{1,3}\.[0-9]{1,4})\.nc\b`)
	netscalerFIPS    = regexp.MustCompile(`(?i)\bNS[0-9.]+-(?:FIPS|NDcPP)\b|\bFIPS\b|\bNDcPP\b`)
	panosBeta        = regexp.MustCompile(`-[bc][0-9]+`)
	asyncOS          = regexp.MustCompile(`^Cisco Model ([A-Z][A-Za-z0-9-]{1,20}), AsyncOS Version: ([0-9][0-9.]*-[0-9]+),`)
	junos            = regexp.MustCompile(`^Juniper Networks, Inc\. (\S+) .*?\bkernel JUNOS ([0-9][^,\s]*)`)
	eos              = regexp.MustCompile(`^Arista Networks EOS version ([0-9.]+[FM]?) running on an? Arista Networks (\S+)$`)
	sfos             = regexp.MustCompile(`^([0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}) (?:GA|MR-[0-9]{1,2}|MR)-Build([0-9]{1,5})$`)
	dsm              = regexp.MustCompile(`^DSM ([0-9]\.[0-9](?:\.[0-9]{1,2})?-[0-9]{4,6})$`)
	routerBoard      = regexp.MustCompile(`^RouterOS (\S+)`)
	gaiaRelease      = regexp.MustCompile(`^R[0-9]{2}(?:\.[0-9]{2})?$`)
	vyosDescr        = regexp.MustCompile(`^(?:Vyatta )?VyOS ([0-9][0-9A-Za-z.-]{0,40})$`)
)

// fortinet reads the version of one of the products of Fortinet. The mark in brackets says
// what the build is: GA is a release, and any other word ("Interim", "Beta") is none.
func fortinet(id string) func(*said) (reading, bool) {
	return func(s *said) (reading, bool) {
		text := s.objects["version"]
		r := reading{system: id, model: s.objects["model"]}
		m := match(fortinetVersion, text)
		if m == nil {
			r.why = unreadable(text)
			return r, true
		}
		if b := match(fortinetBuild, m[2]); b != nil {
			r.build = strings.TrimLeft(b[1], "0")
		}
		if mark := match(fortinetMark, m[2]); mark != nil && !fortinetGA.MatchString(mark[1]) {
			r.why = unreadable(text) + ". It is no release"
			return r, true
		}
		r.version = m[1]
		return r, true
	}
}

// netscaler: "NetScaler NS13.1: Build 37.106.nc, Date: Jan 23 2023, 01:34:26 (64-bit)
// (NS13.1-FIPS)", https://docs.netscaler.com/en-us/citrix-adc/downloads/release-notes-13-1-37-262-fips.
// The builds of FIPS and NDcPP are a line of their own.
func netscaler(s *said) (reading, bool) {
	text := s.objects["version"]
	r := reading{system: "netscaler"}
	if words := strings.Fields(s.objects["model"]); len(words) > 0 {
		r.model = words[0]
	}
	m := match(netscalerVersion, text)
	if m == nil {
		r.why = unreadable(text)
		return r, true
	}
	r.version = m[1] + "-" + m[2]
	if netscalerFIPS.MatchString(text[len(m[0]):]) {
		r.version += " FIPS"
	}
	return r, true
}

func bigip(s *said) (reading, bool) {
	if name := s.objects["product"]; name != "" && name != "BIG-IP" {
		return reading{}, false // BIG-IQ has the same numbers
	}
	r := reading{system: "bigip", version: s.objects["version"], build: s.objects["build"], model: s.objects["model"]}
	if r.version == "" {
		r.why = unreadable("")
	}
	switch edition := s.objects["edition"]; {
	case edition == "Final" || strings.HasPrefix(edition, "Point Release"):
		r.hotfixes = []string{}
	default:
		r.noHotfixes = "the device does not tell over SNMP which engineering hotfix is installed"
	}
	return r, true
}

var (
	ciscoASA = regexp.MustCompile(`^Cisco Adaptive Security Appliance Version ([0-9]{1,2}\.[0-9]{1,2}\([0-9]{1,3}\)[0-9]{0,3})\s*$`)
	ciscoFTD = regexp.MustCompile(`^Cisco (?:Fire(?:POWER|power)|Secure Firewall) Threat Defense, Version ([0-9]{1,2}(?:\.[0-9]{1,3}){1,3}) \(Build ([0-9]{1,5})\)`)
	ciscoNX  = regexp.MustCompile(`^Cisco NX-OS\b.*?, Version ([^,\s]{1,40}), RELEASE SOFTWARE`)
	ciscoXR  = regexp.MustCompile(`^Cisco IOS XR Software \([^)]*\),\s+Version ([0-9][0-9A-Z.]{0,20})(?:\[Default\])?(?:\s|$)`)
	// "Version 15.2(7)E0a, RELEASE SOFTWARE (fc1)" and "Version 03.07.03E RELEASE SOFTWARE".
	// Any other word in the place of RELEASE is a build that was made for somebody.
	ciscoIOS     = regexp.MustCompile(`\bVersion ([0-9][^,\s]{0,40}),? RELEASE SOFTWARE`)
	ciscoIOSName = regexp.MustCompile(`^"?Cisco (?:IOS Software|Internetwork Operating System Software)\b`)
	// What an image of IOS XE is called when the text has no "IOS-XE". Seen
	// iosxe_asr1000.snmprec: "(X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.4(3)S2".
	ciscoXEName = regexp.MustCompile(`IOS-XE|IOSXE|LINUX_IOSD|CAT3K_CAA|CAT9K|\bCT5760\b`)
	ciscoXE3    = regexp.MustCompile(`^0?(3)\.0?([0-9]{1,2})\.0?([0-9]{1,2})([a-z]?)\.?(E|S|SE|SG|SQ|XO)$`)
	ciscoXE16   = regexp.MustCompile(`^(?:1[6-9]|2[0-9])\.`)
)

// cisco tells the systems of Cisco apart by sysDescr. Seen in the test data named above:
// asa, ftd_3130, nxos_n9000-9.3.9, iosxr_ncs540, ios_c2960x-15.2.7, iosxe_c9200l,
// iosxe_ct5760, iosxe_asr1000.
func cisco(s *said) (reading, bool) {
	if m := match(ciscoASA, s.descr); m != nil {
		return reading{system: "asa", version: m[1]}, true
	}
	if m := match(ciscoFTD, s.descr); m != nil {
		return reading{system: "ftd", version: m[1], build: m[2]}, true
	}
	if m := match(ciscoNX, s.descr); m != nil {
		return reading{system: "nxos", version: m[1]}, true
	}
	if m := match(ciscoXR, s.descr); m != nil {
		return reading{system: "iosxr", version: m[1]}, true
	}
	if !ciscoIOSName.MatchString(s.descr) {
		return reading{}, false
	}
	m := match(ciscoIOS, s.descr)
	xe := ciscoXEName.MatchString(s.descr) || m != nil && ciscoXE16.MatchString(m[1])
	switch {
	case m == nil && xe:
		return reading{system: "iosxe", why: "the description of the device names no release"}, true
	case m == nil:
		return reading{system: "ios", why: "the description of the device names no release"}, true
	case !xe:
		return reading{system: "ios", version: m[1]}, true
	case ciscoXE16.MatchString(m[1]):
		return reading{system: "iosxe", version: m[1]}, true
	}
	if old := match(ciscoXE3, m[1]); old != nil {
		return reading{system: "iosxe", version: old[1] + "." + old[2] + "." + old[3] + old[4] + old[5]}, true
	}
	return reading{system: "iosxe", why: "the device tells the version of the IOS inside of it, " + clean(m[1], 40) + ", and not the one of IOS XE"}, true
}

var (
	sonicOS7     = regexp.MustCompile(`^SonicOS(?:X)? ([78]\.[0-9]\.[0-9]{1,2}-[0-9]{4,5})(?:-R[0-9]+)?$`)
	sonicOSOld   = regexp.MustCompile(`^SonicOS(?: Enhanced)? ([56]\.[0-9]\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{1,3}(?:[no]|v-[0-9]{1,2}-[0-9]{1,4}))$`)
	sonicDescr   = regexp.MustCompile(`\((SonicOS[^()]*)\)?$`)
	sma100Text   = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]\.[0-9]\.[0-9]{1,2}-[0-9]{1,3}sv$`)
	sma1000Text  = regexp.MustCompile(`^[0-9]{2}\.[0-9]\.[0-9]-[0-9]{4,5}$`)
	sonicVersion = regexp.MustCompile(`^(?:SonicOS )?[0-9][0-9.]+-R[0-9]+$`)
)

func sonicwall(s *said) (reading, bool) {
	if text := s.objects["sma"]; text != "" {
		r := reading{system: "sma1000", model: s.objects["sma-model"], version: text}
		if !sma1000Text.MatchString(text) {
			r.version, r.why = "", unreadable(text)
		}
		return r, true
	}
	text, name := s.objects["version"], s.objects["model"]
	if text == "" {
		if !s.under("8741") {
			return reading{}, false
		}
		// Older releases have the version only in the description. Seen sonicwall_1.snmprec:
		// "SonicWALL TZ 205 wireless-N (SonicOS Enhanced 5.9.1.5-16o)".
		if m := match(sonicDescr, s.descr); m != nil {
			text = m[1]
		}
	}
	switch {
	case sma100Text.MatchString(text):
		return reading{system: "sma100", model: name, version: text}, true
	case strings.HasSuffix(text, "sv"):
		return reading{system: "sma100", model: name, why: unreadable(text)}, true
	}
	r := reading{system: "sonicos", model: name, why: unreadable(text)}
	if m := match(sonicOS7, text); m != nil {
		r.version, r.why = m[1], ""
	} else if m := match(sonicOSOld, text); m != nil {
		r.version, r.why = m[1], ""
	} else if sonicVersion.MatchString(text) {
		r.why = "the device tells a revision (" + clean(text, 40) + ") and not the build, and the build decides"
	}
	return r, true
}

var (
	ivantiText  = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}(?:R[0-9]{1,2}(?:\.[0-9]{1,3})?|(?:\.[0-9]{1,3}){1,2}))(?: \([Bb]uild ([0-9]{1,7})\))?$`)
	ivantiDescr = regexp.MustCompile(`,([0-9]{1,2}\.[0-9]{1,2}[0-9R.]* \([Bb]uild [0-9]{1,7}\))$`)
)

func ivanti(s *said) (reading, bool) {
	text := s.objects["version"]
	if text == "" {
		if m := match(ivantiDescr, s.descr); m != nil {
			text = m[1]
		}
	}
	r := reading{system: "ivanti-connect-secure"}
	named := s.objects["product"] + " " + s.descr
	switch {
	case strings.Contains(named, "Policy Secure"):
		r.system = "ivanti-policy-secure"
	case !strings.Contains(named, "Connect Secure"):
		r.why = "the device does not say whether it is Connect Secure or Policy Secure"
		return r, true
	}
	m := match(ivantiText, text)
	if m == nil {
		r.why = unreadable(text)
		return r, true
	}
	r.version, r.build = m[1], m[2]
	return r, true
}

// qnap: the records of QNAP and its download pages write "QTS 5.1.2.2533 build 20230926",
// https://www.qnap.com/en/release-notes/qts/5.1.2.2533/20230926. Nobody has seen how the
// object writes it, so only the whole number is taken.
var qnapVersion = regexp.MustCompile(`^(?:QTS |QuTS hero )?(h?)([0-9]\.[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{4})(?:[ -](?:[Bb]uild ?)?([0-9]{8}))?$`)

func qnap(s *said) (reading, bool) {
	text := s.objects["version"]
	if text == "" && !s.under("24681") && !s.under("55062") {
		return reading{}, false
	}
	r := reading{system: "qts", model: s.objects["model"]}
	m := match(qnapVersion, text)
	if m == nil {
		r.why = unreadable(text)
		return r, true
	}
	if m[1] == "h" {
		r.system = "quts-hero"
	}
	r.version, r.build = m[2], m[3]
	return r, true
}
