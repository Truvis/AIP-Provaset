# Attacked flaws in devices, gateways, storage, telephone systems and VMware

Date: 2026-12-25 (UTC). Research only. No device was asked anything and no code was changed. One line per flaw: `device.json` in this directory.

**Marks.** [V] page opened by me today, address given. [S] only seen as text of a search result, page not opened or it refused us. [M] measured today on the records. [N x] from `docs/research/platforms/network.md`, section x. [A] assumed, a real device has to prove it.

> **Corrected later the same evening** (`docs/ATTACKED_FIRST.md` section 2). The numbers below are those of the first count.
> - 12 of these flaws are programs on Linux or Windows and now stand only in `server.json`: FreePBX, ScadaBR, InduSoft, VTScada, MiVoice Connect, Yealink, BioTime. `device.json` has 495 lines.
> - **Dangerous, and new:** seven records here, written by HackerOne, have a range that ends where it begins, with "unaffected" for every other version: CVE-2023-46805, 2024-21887 and 2024-21893 (Connect Secure, "9.1R18 up to 9.1R18"), 2023-35081 and 2023-35082 (EPMM), 2023-38035 (Sentry), 2024-39717 (Versa). Read as written they call every older version good. NVD names 44 affected versions of Connect Secure for the first one. Rule: such a range is one listed version, and everything below it is unknown.
> - SNMPv3 gives the version of FortiOS too: `fgSysVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/Fortinet.pm]. And the version in `sysDescr` of IOS, IOS XE, IOS XR and ASA is no longer only assumed: [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/CiscoStats.pm] reads it there.
> - The key `step` in `device.json` names the step of `docs/ATTACKED_FIRST.md` that opens the flaw.

## 1. Result in short

1. **507 flaws of the list belong here**, 105 of them with ransomware, 123 added to CISA's list in 2026. They belong to 142 products. 53 products with three or more flaws hold 393.
2. **The version data is there, the way in is missing.** For 223 flaws the CVE List alone has a machine-readable version statement, for 155 more the end of the range stands in words inside the same record. Together that is enough for 378 of 507. But no part of Provaset can read a version from a device today: not one flaw here can be answered "now, with what exists".
3. **The prepared rows for nine systems answer 59 of 131 attacked flaws of these systems** [M]. The other 72 fail for five reasons, section 3. The largest one is a table that is missing: **vCenter has 0 readable rows of 67 records**, because the records write `8.0 U3b` and the machine says `8.0.3` with a build.
4. **One gap is dangerous and quick to close.** Cisco renamed its firewall software. 53 records use the new name "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software", our table does not know it, and the reader does not report it. The five newest attacked ASA flaws are not even in the list of unknown ones: the prepared ASA file does not name them at all [M], so an ASA would get no line about them. Adding names raises the readable ASA records from 61 to 114 [M, tried on a copy].
5. **The best first step is VMware without a login:** 20 flaws, 7 with ransomware, one harmless question, and a container to test it.
6. **The cheapest wide step is SNMPv3.** One table reads the version of devices of 13 makers, 138 flaws, and it can be built and tested here with a recorded table. It cannot see hotfixes and settings, so it comes before the login and does not replace it.
7. **107 flaws sit in things where only a look from outside is realistic**, mostly home routers, cameras and small storage boxes. There the truthful finding is not a CVE but one line: "This is a DIR-820L. Its maker has ended support and it is on the list of attacked devices."
8. **For 28 older flaws of Cisco IOS and IOS XE no free source says which version is affected.** Only Cisco's own files do. That is one more reason for the letter to Cisco (PLATFORMS 4.3).

| When | Flaws | With ransomware | The largest |
| --- | --- | --- | --- |
| now, with what exists | 0 | 0 | |
| after a small new fact | 30 | 7 | VMware vCenter Server 14, VMware ESXi 6, Sangoma FreePBX 3, Palo Alto Expedition 3, Control room software: InduSoft, DOPSoft, VTScada, ScadaBR 2, Unraid 2 |
| needs a device | 385 | 77 | Cisco IOS and IOS XE 42, Fortinet FortiOS 21, D-Link routers and access points 19, NetScaler ADC and Gateway 18, Ivanti Connect Secure, Policy Secure 17, Mitel MiCollab 16, Cisco ASA and Firepower Threat Defense 16 |
| needs Windows | 25 | 12 | Fortinet FortiClient EMS 3, Mitel MiVoice Connect 3, Control room software: InduSoft, DOPSoft, VTScada, ScadaBR 3, SonicWall Email Security 3, Citrix Session Recording 2, DrayTek VigorConnect 2, Citrix ShareFile storage zones controller 2 |
| later | 52 | 5 | Ivanti Cloud Services Appliance 5, Danfoss AK-SM 800A 3, Citrix SD-WAN 3, Ivanti Sentry 2, Array Networks AG 2, Dasan fibre routers 2, Cisco HyperFlex 2 |
| never | 15 | 4 | Accellion FTA 4, Realtek SDK inside of other makers' routers 2, KNX installations 1, Rockwell Logix controllers 1, Sunhillo SureLine 1, Unitronics Vision controllers 1, Schneider U.motion Builder 1 |

## 2. How it was measured

- Input: `uncovered-2026-12-25.json`, 1,585 flaws. A flaw belongs here by maker and product. For the makers of the nine systems (Cisco, Fortinet, Palo Alto, Citrix, VMware) every flaw is here, software included, but Spring Cloud Gateway and Fusion are not.
- 507 records of the CVE List were read one by one, 386 fetched today from its GitHub repository at about two per second, 123 from a copy of yesterday. Only the part of the numbering authority counts as "own record". What CISA adds inside a record was counted apart: it has a range for 15 flaws whose own record has none.
- The nine systems: the reader of this branch (`pipeline/provaforge/cvelist/devices.py`) was run unchanged on every record, and once with more names in memory.
- 201 records without a version in their fields were looked up in the NVD, one request in seven seconds. Its terms are green (`sources`, no. 157).
- End of support: the words in CISA's own list (CC0) name 51 of the 507 flaws as "end-of-life" or "end-of-service". That is a green source, and it needs no maker page.

**Words in `device.json`**

| Field | Word | Meaning | Flaws |
| --- | --- | --- | --- |
| `data` | `cve-list` | A range with an end in the fields of the own record | 163 |
| | `cve-list-listed` | Affected versions one by one (Cisco). Listed is affected, not listed is unknown | 45 |
| | `cve-list-fixed-only` | Everything is affected but the named good versions (Ivanti) | 15 |
| | `cve-list-text` | The range stands as a sentence in the version field | 82 |
| | `cve-list-description` | The range stands only in the description of the same record. For 65 of them the NVD already has it in fields, so a person compares and does not type | 73 |
| | `nvd` | The own record says nothing, the NVD has a range | 40 |
| | `cisa-in-record` | The own record contradicts itself, CISA's addition in the same record has the range | 1 |
| | `nvd-listed` | The NVD names one or a few tested versions: these are affected, the rest is unknown | 19 |
| | `nvd-coarse` | The NVD names whole release lines ("12.4 to 15.6"). A hint, never a row | 29 |
| | `end-of-support` | No version is good any more. The product is the finding | 27 |
| | `none` | Nothing usable in a free source | 13 |
| `way` | `device-ssh` | Login over SSH, one command of a closed table | 200 |
| | `outside-model` | A look from outside names the model. The version needs a person | 107 |
| | `manual` | A person types the version, or it comes from a list of the operator | 48 |
| | `device-api` | HTTPS interface with a login that can only read | 43 |
| | `linux-ssh` | The product is a Linux server: files or packages over today's SSH | 32 |
| | `device-snmp` | SNMPv3 is the best known way | 25 |
| | `windows` | Installed program on Windows | 25 |
| | `vsphere-no-login` | Version and build from the first call of the vSphere interface | 20 |
| | `outside-version` | The device tells its version to everybody | 1 |
| | `not-visible` | A part inside other devices, or a rule of a plant | 6 |
| `when` | needs a device | One recording of a real device or image has to pass before a customer sees it | 385 |
| | after a small new fact | Can be built and proven here | 30 |
| | needs Windows | | 25 |
| | later | Few flaws or a retired product | 52 |
| | never | A scan can say nothing true, or the product is gone and a check is not worth building | 15 |

## 3. Why the prepared rows leave out attacked flaws

| System | Attacked | Readable today | Not readable |
| --- | --- | --- | --- |
| Cisco IOS, IOS XE | 42 | 11 | 31 |
| Cisco ASA, FTD | 16 | 9, but ASA only in 4 | 7, and ASA in 5 more |
| FortiOS | 21 | 12 | 9 |
| NetScaler | 18 | 12 | 6 |
| PAN-OS | 14 | 11 | 3 |
| vCenter | 14 | **0** | 14 |
| ESXi | 6 | 4 | 2 |
| **Sum** | **131** | **59** | **72** |

| Cause | Flaws | Which | What repairs it | Agent hours |
| --- | --- | --- | --- | --- |
| **A. The maker's record names no version** | 36 | 30 of IOS and IOS XE (records of 2017 and 2018 say only "Cisco IOS"), ASA: CVE-2014-2120, 2018-0296, 2020-3259, 2020-3580, NetScaler: CVE-2019-19781, 2022-27518 | NVD for six of them, checked by eye: CVE-2018-0296, 2020-3259, 2020-3580, 2022-27518 with exact ranges, CVE-2017-6663 with 186 single versions, CVE-2018-0158 with 40. **The rest of IOS is a trap:** the NVD writes "12.4 to 15.6" or one tested version. Taken as a row it would accuse every IOS of ten years. Needs Cisco's answer. A hint in the meantime: `show version` prints the day on which the image was built. An image older than the day of the notice is worth a line "older than the repair, version unknown" [A] | 0.3 |
| **B. VMware names updates and not builds** | 15 | 14 of vCenter, ESXi CVE-2020-3992 | A table: name, version, build. For 7.0 and 8.0 thirteen names are enough, section 4. Seven of the 14 also write whole sentences and are typed by a person | 0.5 |
| **C. The range is a sentence** | 17 | FortiOS 9 (2018 to 2022), IOS XE CVE-2017-12319, PAN-OS CVE-2017-15944 and 2019-1579, ASA CVE-2016-6366 and 6367, NetScaler CVE-2020-8193, 8195, 8196 | Rows typed by a person, each with the sentence as proof. 17 sentences are less work than a parser and its tests | 0.4 |
| **D. A form of the field that the reader does not know** | 3 | PAN-OS CVE-2026-0257: four good versions in one field with commas. NetScaler CVE-2026-19490: last affected build in place of the first good one. ASA CVE-2020-3452: real ranges, while the scheme allows only lists | Three small rules in the reader | 0.5 |
| **E. The product name is not in the table** | 1, and ASA in 5 more | ESXi is called "ESX" since 9.0 (CVE-2026-41709). ASA has a new name (CVE-2025-20333, 2025-20362, 2026-20349, 2026-76418, 2026-131524). Also seen: `VMware vCenter`, `vCenter`, `FortiGate`, `Cisco Firepower Threat Defense (FTD) Software` | Names in the table. **And a test:** every product name of a maker that shares a word with a known system and is not in the table must be listed by the reader. Today it compares whole strings and stays silent | 0.3 |

**Measured with the names added in memory:** ASA 61 to 114 readable records, ESXi 17 to 28, FortiOS 191 to 192, vCenter stays at 0 without the table. 75 ASA records are in no file today, 49 of them from 2026.

**What stays out on purpose:** flaws of other products of these makers (FortiWeb, SD-WAN Manager, Identity Services Engine and so on) were never part of the nine systems. They have lines of their own in section 5.

## 4. The table that opens vCenter

| Name in the records | Version | Build of the file | Seen |
| --- | --- | --- | --- |
| 8.0 U3m | 8.0.3.01200 | 25934264 | [V] |
| 8.0 U3k | 8.0.3.01000 | 25600417 | [V] |
| 8.0 U3b | 8.0.3.00200 | 24262322 | [V] |
| 8.0 U2d | 8.0.2.00400 | 23929136 | [V] |
| 8.0 U1e | 8.0.1.00500 | 24005165 | [V] |
| 7.0 U3s | 7.0.3.02100 | 24201990 | [V] |
| 7.0 U3r | 7.0.3.02000 | 24026615 | [V] |
| 7.0 U3o | 7.0.3.01700 | 22357613 | [V] |
| 7.0 U3d | 7.0.3.00500 | 19480866 | [S] |
| 7.0 U2c | 7.0.2.00400 | 18356314 | [S] |
| 7.0 U2b | 7.0.2.00200 | 17958471 | [S] |
| 7.0 U1c | 7.0.1.00200 | 17327517 | [S] |

- Source of [V]: the release notes, for example https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/release-notes/vcenter-server-update-and-patch-release-notes/vsphere-vcenter-server-80u3b-release-notes.html. The [S] lines come from the text of KB 326316, which needs a browser.
- Still missing: 8.0 U2. Versions 9.0 and 9.1 stand in the records with four numbers and need no table, but the scheme `vsphere` knows only three.
- 6.5 and 6.7 are out of support. Their line is "end of support", and the names in the records (6.7 U3l and others) add nothing a customer can act on.
- **Trap: two build numbers.** For 7.0 U1c the file is 17327517 and the running server says 17327586 [S]. So a row from the file's number is wrong by a hair for the call without a login. Use the version with four numbers where a login gives it, and take the second column of the maker's table for the call without one. One real vCenter has to confirm it.
- **Trap: builds do not grow with the update.** 8.0 U1e has a higher build than 8.0 U2d. The comparison must look at the update first, as the scheme already does.
- The table holds facts typed by a person, with the address behind each line. The colour of the page itself is "facts only": the table of the maker is not copied as a whole.

## 5. Products with three or more attacked flaws

"Own record: field" and "words" together are the answer to "is the CVE List alone enough". Hours are for one agent with test runs and a second look, on top of the base in section 9, without waiting for devices, images or people. They are estimates.

| Product (key) | Attacked | Ransomware | Added in 2026 | Own record: field | Own record: words | NVD or CISA exact | NVD coarse | End of support is the answer | Nothing | Way | When | Hours |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Cisco IOS and IOS XE (`cisco-ios-xe`) | 42 | 0 | 1 | 11 | 1 | 0 | 28 | 0 | 2 | device-ssh | needs a device | 1.2 |
| Fortinet FortiOS (FortiGate) (`fortios`) | 21 | 13 | 4 | 12 | 9 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 1.0 |
| D-Link routers and access points (`dlink-router`) | 19 | 1 | 1 | 0 | 3 | 6 | 0 | 10 | 0 | outside-model | needs a device | 0.8 |
| NetScaler ADC and Gateway (`netscaler`) | 18 | 4 | 6 | 13 | 3 | 1 | 1 | 0 | 0 | device-ssh | needs a device | 1.0 |
| Ivanti Connect Secure, Policy Secure (formerly Pulse) (`ivanti-connect-secure`) | 17 | 8 | 3 | 7 | 8 | 1 | 1 | 0 | 0 | device-api | needs a device | 1.0 |
| Cisco ASA and Firepower Threat Defense (`cisco-asa-ftd`) | 16 | 3 | 3 | 10 | 2 | 3 | 0 | 0 | 1 | device-ssh | needs a device | 0.8 |
| Mitel MiCollab (`mitel-micollab`) | 16 | 2 | 13 | 13 | 3 | 0 | 0 | 0 | 0 | linux-ssh | needs a device | 0.8 |
| Palo Alto PAN-OS (`panos`) | 14 | 6 | 4 | 12 | 2 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 1.0 |
| VMware vCenter Server (`vmware-vcenter`) | 14 | 4 | 4 | 7 | 7 | 0 | 0 | 0 | 0 | vsphere-no-login | after a small new fact | 0.8 |
| QNAP QTS, QuTS hero and their apps (`qnap-nas`) | 11 | 9 | 0 | 7 | 4 | 0 | 0 | 0 | 0 | device-snmp | needs a device | 0.8 |
| F5 BIG-IP (`bigip`) | 10 | 4 | 4 | 7 | 3 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 1.0 |
| Cisco Small Business RV routers (`cisco-rv`) | 10 | 0 | 0 | 1 | 1 | 7 | 0 | 1 | 0 | outside-model | needs a device | 0.5 |
| Cisco Catalyst SD-WAN Manager and Controller (`cisco-sdwan`) | 9 | 0 | 9 | 9 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.8 |
| Ivanti Endpoint Manager Mobile (MobileIron Core) (`ivanti-epmm`) | 9 | 2 | 3 | 7 | 1 | 1 | 0 | 0 | 0 | device-api | needs a device | 0.7 |
| NETGEAR routers, access points, small switches (`netgear`) | 8 | 0 | 0 | 0 | 6 | 0 | 0 | 1 | 1 | outside-model | needs a device | 0.6 |
| Juniper Junos OS (`junos`) | 7 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 1.0 |
| SonicWall SMA 100 and SRA (`sonicwall-sma100`) | 7 | 4 | 0 | 0 | 6 | 1 | 0 | 0 | 0 | outside-model | needs a device | 0.4 |
| Zyxel firewalls (ZLD: ATP, USG FLEX, VPN, ZyWALL) (`zyxel-firewall`) | 7 | 1 | 1 | 0 | 6 | 0 | 1 | 0 | 0 | device-ssh | needs a device | 0.8 |
| Check Point Gaia: gateways, management, SmartConsole (`checkpoint`) | 6 | 2 | 5 | 0 | 5 | 0 | 1 | 0 | 0 | device-ssh | needs a device | 1.0 |
| Cisco IOS XR (`cisco-iosxr`) | 6 | 0 | 0 | 1 | 2 | 1 | 1 | 0 | 1 | device-ssh | needs a device | 0.6 |
| SonicWall SMA 1000 (`sonicwall-sma1000`) | 6 | 3 | 4 | 2 | 4 | 0 | 0 | 0 | 0 | device-snmp | needs a device | 0.7 |
| TP-Link routers and extenders (`tplink`) | 6 | 0 | 0 | 2 | 2 | 1 | 0 | 1 | 0 | outside-model | needs a device | 0.6 |
| VMware ESXi (`vmware-esxi`) | 6 | 3 | 1 | 5 | 1 | 0 | 0 | 0 | 0 | vsphere-no-login | after a small new fact | 0.4 |
| Ivanti Cloud Services Appliance (`ivanti-csa`) | 5 | 1 | 0 | 4 | 0 | 1 | 0 | 0 | 0 | manual | later | 0.3 |
| MikroTik RouterOS (`mikrotik-routeros`) | 5 | 0 | 3 | 3 | 2 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.6 |
| Control room software: InduSoft, DOPSoft, VTScada, ScadaBR (`scada-software`) | 5 | 0 | 0 | 1 | 4 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.6 |
| Sophos Firewall (SFOS, XG, Cyberoam) (`sophos-firewall`) | 5 | 2 | 0 | 2 | 1 | 0 | 2 | 0 | 0 | device-ssh | needs a device | 0.8 |
| Accellion FTA (`accellion-fta`) | 4 | 4 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | outside-model | never | 0.2 |
| Barracuda Email Security Gateway and sisters (`barracuda-esg`) | 4 | 0 | 3 | 4 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.6 |
| BeyondTrust Remote Support and Privileged Remote Access (`beyondtrust-rs-pra`) | 4 | 1 | 2 | 4 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.5 |
| Cisco Secure Email Gateway and Email and Web Manager (`cisco-secure-email`) | 4 | 0 | 3 | 4 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.6 |
| D-Link cameras and recorder (`dlink-camera-recorder`) | 4 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.3 |
| D-Link network storage (`dlink-nas`) | 4 | 1 | 0 | 0 | 1 | 0 | 0 | 3 | 0 | outside-model | needs a device | 0.3 |
| Fortinet FortiWeb (`fortiweb`) | 4 | 0 | 1 | 4 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.3 |
| SonicWall SonicOS (`sonicos`) | 4 | 3 | 1 | 0 | 4 | 0 | 0 | 0 | 0 | device-snmp | needs a device | 0.7 |
| WatchGuard Fireware (`watchguard-fireware`) | 4 | 1 | 0 | 2 | 2 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.8 |
| Zyxel DSL and fibre routers (`zyxel-cpe`) | 4 | 1 | 0 | 0 | 2 | 0 | 1 | 1 | 0 | outside-model | needs a device | 0.3 |
| Cisco Secure Firewall Management Center (`cisco-fmc`) | 3 | 2 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | device-api | needs a device | 0.5 |
| Cisco Identity Services Engine (`cisco-ise`) | 3 | 0 | 1 | 3 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.6 |
| Citrix SD-WAN (`citrix-sdwan`) | 3 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | manual | later | 0.2 |
| Danfoss AK-SM 800A (refrigeration control) (`danfoss-aksm800a`) | 3 | 0 | 3 | 1 | 2 | 0 | 0 | 0 | 0 | manual | later | 0.2 |
| DrayTek Vigor 2960, 3900, 300B (`draytek-vigor`) | 3 | 0 | 0 | 0 | 2 | 0 | 1 | 0 | 0 | device-ssh | needs a device | 0.5 |
| Fortinet FortiClient EMS (`forticlient-ems`) | 3 | 1 | 2 | 2 | 0 | 0 | 1 | 0 | 0 | windows | needs Windows | 0.4 |
| Sangoma FreePBX (`freepbx`) | 3 | 0 | 2 | 0 | 3 | 0 | 0 | 0 | 0 | linux-ssh | after a small new fact | 0.6 |
| Mitel MiVoice Connect (`mitel-mivoice-connect`) | 3 | 3 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.4 |
| Palo Alto Expedition (`paloalto-expedition`) | 3 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | linux-ssh | after a small new fact | 0.3 |
| Realtek SDK inside of other makers' routers (`realtek-sdk`) | 3 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 2 | not-visible | never | 0.0 |
| SonicWall Email Security (`sonicwall-email-security`) | 3 | 3 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.4 |
| Tenda routers (`tenda`) | 3 | 0 | 0 | 0 | 2 | 0 | 1 | 0 | 0 | outside-model | needs a device | 0.3 |
| Ubiquiti UniFi OS (`ubiquiti-unifi-os`) | 3 | 0 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | device-api | needs a device | 0.6 |
| Arista VeloCloud Orchestrator (`velocloud-orchestrator`) | 3 | 0 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.5 |
| VMware Aria Operations and Operations for Networks (`vmware-aria`) | 3 | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 0 | device-api | needs a device | 0.5 |
| VMware Workspace ONE Access and Identity Manager (`vmware-workspace-one-access`) | 3 | 1 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | linux-ssh | needs a device | 0.4 |

### Where the version stands, what the outside may say, what decides

| Product | Read from inside: place and page | What the outside look may say | Setting that decides, shape | Lab | Traps |
| --- | --- | --- | --- | --- | --- |
| **Cisco IOS and IOS XE** | `show version` (N 4, [A] for the wording). By SNMPv3 the same line stands in `sysDescr` [A] | Nothing. The SSH greeting says `Cisco-1.25` and no version [A] | Mostly a feature: web interface (`ip http server`), Smart Install (`vstack`), SNMP, IKE. Shape `device-version-and-setting`, keys `iosxe.web_ui`, `iosxe.smart_install`, `snmp.enabled` | CML-Free with a Cisco account, images only inside CML | 31 of 42 records name no version, only "Cisco IOS". A listed version is affected, one that is not listed is unknown. Special builds |
| **Fortinet FortiOS (FortiGate)** | `get system status` (N 4). FortiOS 6K7K and special builds have the same version and another build | Nothing true but the maker (certificate) | SSL VPN on (6 records name it), administration interface reachable, FortiCloud login (CVE-2025-59718, CVE-2026-24858 name it), Security Fabric (CVE-2025-24472). Keys `vpn.ssl.enabled`, `mgmt.https.interfaces`, `fortios.forticloud_login` | FortiGate-VM trial without end date, FortiCloud account | CVE-2019-6693, CVE-2020-12812 and CVE-2019-5591 are closed by a setting and not only by an update [A]: shape `fix-by-setting` |
| **D-Link routers and access points** | No login worth storing. A person reads model, hardware revision and firmware from the start page or the label | Model from the UPnP description, where `modelName` is required and `modelNumber` recommended [V, section 7]. "This is a DIR-820L, its maker has ended support" | None | none, one real device per family | Each hardware revision has firmware numbers of its own. 14 of 19 are named as end of life in the KEV list. Retired: no version makes it good |
| **NetScaler ADC and Gateway** | `show ns version` (N 4). SNMPv3 `sysBuildVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer7/Netscaler.pm] | Nothing by a plain question | Gateway or AAA virtual server exists (named in CVE-2023-4966 and CVE-2025-7775). Key `netscaler.gateway` | VPX Express, free, no end date | FIPS and NDcPP builds are a second line. CVE-2026-19490 gives the last affected build and not the first good one. Three records of 2020 name the good builds in the field for affected ones |
| **Ivanti Connect Secure, Policy Secure (formerly Pulse)** | `GET /api/v1/system/system-information`, field `os-version`, answer `9.1R7` [V https://help.ivanti.com/ps/help/en_US/IPS/vNow/pcs-pps-rest-api/icsips-configs-using-restapis.htm]. The administrator account has a read-only mode [V, page ics-spec-configs-using-restapis.htm] | Nothing. The login page is the same for many versions [A] | Rarely: version only. Shape `package-only` in spirit | none free, recording of a customer | 6 records of HackerOne write the good version into the field for affected ones ("Fixed in 9.1R8", "9.1R9"). 4 branches live side by side (9.1R, 22.7R2, 22.8R2, 25.1): compare inside a branch. Needs a stored password |
| **Cisco ASA and Firepower Threat Defense** | `show version` (N 4) | Nothing true | Web services: remote access VPN (WebVPN, AnyConnect) or HTTPS administration on an interface (named in 3452, 3259, 20269). Keys `vpn.ssl.enabled`, `mgmt.https.interfaces` | CML-Free has ASAv; FTDv is paid | **The prepared rows know FTD and not ASA for the five newest flaws**, section 3. FTD: hotfixes have names of their own |
| **Mitel MiCollab** | The server is Mitel Standard Linux. Release in the server manager, page of the blades [S]. Which package carries `10.3.0.105` is open [A] | Login page only | CVE-2026-155111 speaks of an insecure default, else version only | none free, recording of a customer | `10.3` and `10.3 HF1` differ only in the long number in brackets: read `10.3.0.105`, never the short name. robots.txt of mitel.com closes the PDF guides to us |
| **Palo Alto PAN-OS** | `show system info` (N 4). SNMPv3 `panSysSwVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/PaloAlto.pm] | Nothing by a plain question | Written in the records: 12 of 14 have a condition text. 7 name a real part (GlobalProtect 2, SAML 2, sign-in portal, URL filter, DNS Security), 4 say "the risk is greatest if" the administration can be reached, 1 needs nothing | VM-Series trial, 30 days | Fixes per maintenance release. CVE-2026-0257 lists four good versions in one field and is not read today. Palo Alto's own site forbids commercial use |
| **VMware vCenter Server** | `RetrieveServiceContent`, field `about`: `version`, `build`, `patchLevel` [V https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.AboutInfo.html]. No login | The same: this is the one product here where the outside look has the exact build. `potential` until a person has approved the certificate (PLATFORMS 2.7) | None in the records. CVE-2020-3952 holds only for machines upgraded from 6.0 or 6.5: that cannot be read, so unknown | vcsim container (tested by the platform research) | **Two build numbers per release**: the file 7.0 U1c is 17327517, the server says 17327586 [S, table of KB 326316]. Records write `8.0 U3b`, machines say `8.0.3` and a build: a table is needed |
| **QNAP QTS, QuTS hero and their apps** | Control panel, System Settings, Firmware Update [V https://www.qnap.com/en-us/how-to/faq/con_show.php?cid=913]. MIB can be downloaded from the device [V https://docs.qnap.com/operating-system/qts/5.1.x/en-us/downloading-the-snmp-mib-AAB5A006.html], whether it holds the firmware is open | Model and login page | None | none, one real NAS | 6 of 11 are flaws of apps (Photo Station, HBS 3, Helpdesk) and need the app's version, which is not the firmware version. The good version of the app depends on the QTS branch. `build 20210202` belongs to the version |
| **F5 BIG-IP** | `tmsh -q show sys version` with hotfix list (N 4). SNMPv3 `sysProductVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/F5.pm] gives no hotfix | Nothing by a plain question | APM policy on a virtual server (CVE-2025-53521, 94127, 145717 say so), administration reachable. Key `bigip.apm.provisioned` | Virtual Edition trial, 30 days | Fixes are often engineering hotfixes: `17.5.1.11.0.177.12-EHF`, `Hotfix-BIGIP-17.1.0.3.0.75.4-ENG.iso`. A version without the hotfix list is not enough |
| **Cisco Small Business RV routers** | Web page after a login; no command line worth it | Model from the web page or the certificate [A] | None | none, support has ended | RV340, RV345: no security repair after 2022-10-28 [V https://www.cisco.com/c/en/us/products/collateral/routers/small-business-rv-series-routers/small-business-rv340-rv345-series-eol.html]. 8 of 10 records name no version |
| **Cisco Catalyst SD-WAN Manager and Controller** | `show version` on the device or the REST interface of the Manager [A]. The page of the interface refused us (404 under its own link) | Nothing true | None in the records | DevNet sandbox, not checked | Every record lists up to 415 versions one by one. Manager, Controller and Validator have separate lists: ask which one it is |
| **Ivanti Endpoint Manager Mobile (MobileIron Core)** | `GET /api/v2/ping`, field `vspVersion` "Version and build number of the Ivanti EPMM", any administrator role [V https://help.ivanti.com/mi/help/en_us/CORE/11.x/api2/APIv2/APIv2Ping.htm] | Login page only | None | none free, recording of a customer | CVE-2026-1281 and 1340 are closed by an RPM file that does not change the version (`12.x.1.x RPM`): **version is not proof**. CVE-2023-35078 contradicts itself, section 5 |
| **NETGEAR routers, access points, small switches** | Web page after a login | Some models tell model and firmware to everybody [S, a third party says so]. Needs own recordings | None | none, one real device per family | Firmware numbers per model and hardware version. JGS516PE is a switch |
| **Juniper Junos OS** | `show version \| display json` (N 4). SNMPv3: `sysDescr` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/Juniper.pm] | Nothing true | **One key opens six of seven**: `system services web-management http` or `https` stands as condition in the records. Key `mgmt.https.enabled` | vJunos, free, needs a physical Linux machine | `21.1*` as an end, lists with commas. EX and SRX have different flaws: the model decides |
| **SonicWall SMA 100 and SRA** | Web console | Model from outside. End of support on 2025-10-31 [S, FAQ of the maker], so the product alone is a finding | None | none | "9.0.0.10-28sv and earlier" in words. Versions with `sv` need a scheme |
| **Zyxel firewalls (ZLD: ATP, USG FLEX, VPN, ZyWALL)** | `show version` [V https://community.zyxel.com/en/discussion/31391/how-to-check-the-device-running-and-standby-partition-firmware-versions, answer of the maker's staff as it seems] | Model on the login page [A] | CVE-2020-29583 is an account inside one firmware: version only | none, one real firewall | All six maker records write ranges in words ("4.60 through 5.36 Patch 1") per series, so the model is needed as well. USG FLEX H has another system |
| **Check Point Gaia: gateways, management, SmartConsole** | `clish -c "show version all"`, `cpinfo -y all` (N 4). SNMPv3 `svnVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/CheckPoint.pm] gives no Take | Nothing true | VPN blades (CVE-2024-24919: remote access VPN or Mobile Access), Trusted Clients (CVE-2026-16232) | evaluation, 15 days, then 30 day licences | The Jumbo Take is the fix and does not change `R81.20`. 5 of 6 records have the form "R82 with Jumbo Hotfix Take 130 or below": one rule reads them |
| **Cisco IOS XR** | `show version` (N, later) | Nothing true | Multicast routing on (CVE-2020-3566, 3569), CDP (3118), health check package (CVE-2022-20821) | CML Personal (paid) | 3 of 6 records without a version |
| **SonicWall SMA 1000** | Management console; the maker describes a MIB with system information [S, page needs a browser] | Nothing true | None | none free, recording of a customer | The fix is a "platform hotfix" and stands only in the last number: `12.4.3-03245`. The short version says nothing |
| **TP-Link routers and extenders** | Web page after a login | Model from the UPnP description [A] | None | none, one real device per family | Same model name, other hardware version, other region (`EU`), other firmware numbers. 4 of 6 are named as end of life in the KEV list |
| **VMware ESXi** | As vCenter, on every host. SNMPv3 `vmwProdVersion`, `vmwProdBuild` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/VMware.pm] | As vCenter | CVE-2024-37085 only when the host has joined a domain; needs a login | vcsim container; ESXi 8.0 U3e free with an account | CVE-2020-3992 names patches (`ESXi670-202010401-SG`), CVE-2026-41709 the new name "ESX": both need the table or the name |
| **Ivanti Cloud Services Appliance** | Web console | Nothing true | None | none, 4.6 is out of support | Version 4.6 is out of support: patches 512, 518, 519. The answer is "replace by 5.0.2 or later" |
| **MikroTik RouterOS** | `/system/resource/print` (N 4). SNMPv3 `mtxrLicVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/Mikrotik.pm] | WinBox and the web page of old versions show the version [A] | Service switched on: WinBox, SMB, SSH. Key per `/ip/service` | Cloud Hosted Router, free | `6.49.21` and `7.23.4` and `7.24.2` are three lines. Our reader has no scheme for it yet |
| **Control room software: InduSoft, DOPSoft, VTScada, ScadaBR** | Windows: uninstall entry. ScadaBR: a web application on Tomcat | Nothing. These computers stand in plants: lists only | None | trials of the makers, not checked | A Windows team should take the three Windows programs along |
| **Sophos Firewall (SFOS, XG, Cyberoam)** | `system diagnostics show version-info` [V https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/CommandLineHelp/DeviceConsole/SystemCommands/Diagnostics/index.html]. SNMPv3 `1.3.6.1.4.1.2604.5.1.1.3.0` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/Sophos.pm] | Nothing true | Administration or user portal reachable from outside (named in CVE-2020-12271) | free home edition and trial VM, not checked | **Hotfixes arrive by themselves and do not change the version.** The hotfix tag (`HF092122.1`) stands in the same output [S]. Two records give a date in place of a version |
| **Accellion FTA** | Console | The product is the finding. It was retired in 2021 [A] | None | none | Four attacked flaws, all with ransomware. A host with FTA today is a case for a person |
| **Barracuda Email Security Gateway and sisters** | Web console, Advanced, Firmware Update [S] | Greeting of the mail server names the maker [A] | None | none free, recording of a customer | The maker pushes repairs on its own. For CVE-2023-2868 the maker asked to replace attacked devices whatever the version [A]: a good version is no all-clear. CVE-2026-111560 holds for four products |
| **BeyondTrust Remote Support and Privileged Remote Access** | The console page Status, Information; the call `get_api_info` gives the version of the interface, which belongs to a release [S, the maker's page refused us with 403] | Login page only | None | none free, recording of a customer | Patches for older versions do not change the version [A]. Cloud customers were patched by the maker |
| **Cisco Secure Email Gateway and Email and Web Manager** | Command `version` [V https://www.cisco.com/c/en/us/support/docs/security/email-security-appliance/118165-configure-async-00.html] | **The login page shows the version** above the field for the name [V, same page]: `potential` | Spam Quarantine on (CVE-2025-20393), file reputation on (CVE-2026-76519): named in the records | none free, recording of a customer | Lists of builds (`14.0.0-698`): listed is affected, else unknown |
| **D-Link cameras and recorder** | Web page after a login | Model from outside | None | none | All four are named as end of life in the KEV list |
| **D-Link network storage** | Web page | Model from outside is enough: "All Models and All Revison :: End of Service Life" [V https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10383] | None | none | Never wait for a fixed version, there is none |
| **Fortinet FortiWeb** | `get system status` [V page of the command, https://docs.fortinet.com/document/fortiweb/8.0.8/cli-reference/680825/system-status; the list of fields only S] | Nothing true | Administration reachable | FortiWeb-VM trial, not checked | Same driver as FortiOS, other product line in the first line of the answer |
| **SonicWall SonicOS** | SNMPv3 `snwlSysFirmwareVersion` [V https://raw.githubusercontent.com/netdisco/snmp-info/HEAD/lib/SNMP/Info/Layer3/SonicWALL.pm] | Nothing true | SSL VPN on (CVE-2024-53704, 2026-19868) | NSv trial, not checked | "7.0.1-5035 and older versions". Generations 5, 6, 7 and 8 live side by side. After CVE-2024-40766 passwords had to be changed too [A] |
| **WatchGuard Fireware** | `show sysinfo`. Role Device Monitor is read-only [V https://www.watchguard.com/help/docs/fireware/12/en-US/CLI/CLI_Reference_v12_11.pdf] | Nothing true | IKEv2 VPN with a dynamic peer | FireboxV trial, not checked | The record of CVE-2025-14733 says that a VPN that was deleted can still leave the device open: "not exposed" from the settings is impossible. `12.7.2_U2`, `12.3.1+728352` need the build |
| **Zyxel DSL and fibre routers** | Web page after a login | Model from outside | None | none | Firmware made for one provider (TrueOnline). 3 of 4 named as end of life |
| **Cisco Secure Firewall Management Center** | `GET /api/fmc_platform/v1/info/serverversion` [V https://www.cisco.com/c/en/us/td/docs/security/firepower/10-0/API/REST/firepower_management_center_rest_api_quick_start_guide_10_0/Objects_In_The_REST_API.html] | Nothing true | None | FMCv is paid | Hotfixes have names of their own [A]. Listed versions only |
| **Cisco Identity Services Engine** | `show version` with the patch [S cisco.com] | Nothing true | None | evaluation 90 days, not checked | The patch number is the fix: "3.3 Patch 6". Two ways of writing it: `3.1.0 p8`, `3.3 Patch 2` |
| **Citrix SD-WAN** | Console | Nothing true | None | none | Two of three name good versions, product retired [A] |
| **Danfoss AK-SM 800A (refrigeration control)** | Version from the operator | Never asked. Building control stays on `lists only` | None | none | Two records say `< 3.3`, one `< 4.2` |
| **DrayTek Vigor 2960, 3900, 300B** | Command line or SNMP [A] | Model from outside [A] | None | none, one real router | Record of CVE-2024-12987 names one version and no end |
| **Fortinet FortiClient EMS** | Uninstall entry [A] | Nothing true | None | trial with three seats, not checked | Belongs to the Windows work |
| **Sangoma FreePBX** | `<version>` in `module.xml` of `endpoint`, `filestore`, `framework` [V https://raw.githubusercontent.com/FreePBX/filestore/release/17.0/module.xml]. Place on the host `/var/www/html/admin/modules/<name>/` [A] | Login page only | None. Administration page reachable from outside makes it worse | free, Debian 12 in a container or VM | A module can be there and switched off (`fwconsole ma list` shows it) [S]. The file of the module says itself that 17.0.3 cleans the input, which fits the record |
| **Mitel MiVoice Connect** | Uninstall entry on the Windows server; the appliances by a person | Nothing true | None | none free | `19.3 (22.22.6100.0)`: compare the long number. All three with ransomware |
| **Palo Alto Expedition** | Package on Ubuntu or a container [A] | Login page only | None | free, but no longer offered | The maker announced the end [V https://pan.dev/expedition/docs/]. The answer is "remove it and change the passwords it held" |
| **Realtek SDK inside of other makers' routers** | No place | Never by us. A router made with this kit is found by its own model | None | none | Only the makers of the routers can say it. For CVE-2014-8361 the NVD names 31 firmware lines of real routers, so the model can carry that one. The other two stay without a finding |
| **SonicWall Email Security** | Registry on Windows; the appliance by a person | Login page only | None | trial, not checked | All three have the same end: "10.0.9 and earlier" |
| **Tenda routers** | Web page after a login | Model from outside | None | none, one real device | Firmware numbers per model. The maker publishes no notices that we found |
| **Ubiquiti UniFi OS** | Local interface [A]. UniFi OS Server is a program on Linux | Nothing true | None | UniFi OS Server, free, in a Linux VM | One product name and one good version per family of devices (Express 4.0.14, UDM 5.1.12, Server 5.0.8). UniFi OS and UniFi Network have different versions |
| **Arista VeloCloud Orchestrator** | Console. Call to be proven | Nothing true | None | none free, recording of a customer | Three lines side by side: 5.2.3, 6.1.3, 6.4.2 |
| **VMware Aria Operations and Operations for Networks** | `GET /suite-api/api/versions/current` [A, the page moved] | Nothing true | None | trial, not checked | Three products under one name |
| **VMware Workspace ONE Access and Identity Manager** | Package on the appliance [A] | Login page only | None | none any more | Sold on to Omnissa. Fixes were hotfixes for the listed versions, so the version does not show them [A] |

The SSH commands, rights and traps of IOS, ASA, FortiOS, PAN-OS, BIG-IP, NetScaler, Gaia, Junos and RouterOS are in `network.md` sections 3 to 6 and are not repeated.

## 6. The rest: 114 flaws in 89 products

| Product (key) | Attacked | Ransomware | Added in 2026 | Own record: field | Own record: words | NVD or CISA exact | NVD coarse | End of support is the answer | Nothing | Way | When | Hours |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Array Networks AG (`array-ag`) | 2 | 1 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | device-ssh | later | 0.4 |
| ASUS routers (`asus-router`) | 2 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | outside-model | needs a device | 0.3 |
| Aviatrix Controller (`aviatrix-controller`) | 2 | 0 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | device-api | needs a device | 0.4 |
| Cisco AnyConnect, Secure Client (`cisco-anyconnect`) | 2 | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | windows | needs Windows | 0.2 |
| Cisco HyperFlex (`cisco-hyperflex`) | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | manual | later | 0.2 |
| Cisco Unified Communications Manager (`cisco-ucm`) | 2 | 0 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.5 |
| Citrix Session Recording (`citrix-session-recording`) | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.2 |
| Citrix ShareFile storage zones controller (`citrix-sharefile`) | 2 | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.2 |
| Dahua cameras and recorders (`dahua`) | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.4 |
| Dasan fibre routers (`dasan-gpon`) | 2 | 1 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | outside-model | later | 0.1 |
| DrayTek VigorConnect (`draytek-vigorconnect`) | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | windows | needs Windows | 0.3 |
| Fortinet FortiMail (`fortimail`) | 2 | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.2 |
| Fortinet FortiManager and FortiAnalyzer (`fortimanager-analyzer`) | 2 | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.3 |
| Fortinet FortiSandbox (`fortisandbox`) | 2 | 0 | 2 | 2 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.2 |
| GeoVision cameras and recorders (`geovision`) | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | outside-model | needs a device | 0.2 |
| Hikvision cameras (`hikvision`) | 2 | 0 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | outside-model | needs a device | 0.4 |
| Ivanti Sentry (`ivanti-sentry`) | 2 | 1 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | manual | later | 0.3 |
| Progress Kemp LoadMaster (`loadmaster`) | 2 | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | device-api | needs a device | 0.5 |
| NUUO recorders (`nuuo`) | 2 | 0 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | outside-model | needs a device | 0.2 |
| PTZOptics cameras (`ptzoptics`) | 2 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.2 |
| Quest KACE Systems Management Appliance (`quest-kace-sma`) | 2 | 1 | 1 | 0 | 1 | 0 | 1 | 0 | 0 | manual | needs a device | 0.3 |
| Reolink cameras (`reolink`) | 2 | 0 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | outside-model | needs a device | 0.2 |
| Unraid (`unraid`) | 2 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | linux-ssh | after a small new fact | 0.3 |
| Versa Director and Concerto (`versa-sdwan`) | 2 | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.3 |
| Zyxel network storage (`zyxel-nas`) | 2 | 0 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.2 |
| Acronis Cyber Infrastructure (`acronis-aci`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | linux-ssh | needs a device | 0.3 |
| Alcatel OmniPCX Enterprise (`alcatel-omnipcx`) | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | manual | never | 0.1 |
| Amcrest cameras and recorders (`amcrest`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.1 |
| AMI MegaRAC management boards (`ami-megarac`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | device-api | later | 0.6 |
| Buffalo and other routers with Arcadyan firmware (`arcadyan`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-model | later | 0.1 |
| Arista EOS (`arista-eos`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.6 |
| Broadcom Brocade Fabric OS (`brocade-fabric-os`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.5 |
| Cisco Secure ACS (`cisco-acs`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | device-ssh | later | 0.1 |
| Cisco BroadWorks (`cisco-broadworks`) | 1 | 0 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | manual | later | 0.2 |
| Cisco Smart Licensing Utility (`cisco-cslu`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.1 |
| Cisco Prime Data Center Network Manager (`cisco-dcnm`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | manual | later | 0.1 |
| Cisco Expressway (`cisco-expressway`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | device-api | later | 0.4 |
| Cisco IP phones (`cisco-ip-phones`) | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | outside-model | needs a device | 0.3 |
| Cisco NX-OS (`cisco-nxos`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | device-ssh | needs a device | 0.6 |
| Citrix StoreFront (`citrix-storefront`) | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.2 |
| Citrix Workspace app (`citrix-workspace-app`) | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.1 |
| Crestron AirMedia and sisters (`crestron-airmedia`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-model | later | 0.2 |
| DD-WRT (`dd-wrt`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | outside-model | later | 0.3 |
| Dell RecoverPoint for Virtual Machines (`dell-rp4vm`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.2 |
| Digiever recorder (`digiever`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | outside-model | later | 0.1 |
| Edimax IC-7100 camera (`edimax-camera`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | outside-model | later | 0.1 |
| F5 AI Guardrails (`f5-ai`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | manual | later | 0.2 |
| FatPipe WARP, IPVPN, MPVPN (`fatpipe`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | manual | later | 0.1 |
| FXC AE1021 wall access point (`fxc-ae1021`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-model | later | 0.1 |
| GoAhead web server inside of other devices (`goahead`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | not-visible | later | 0.0 |
| Grandstream UCM6200 (`grandstream-ucm`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.3 |
| HPE OneView (`hpe-oneview`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | device-api | needs a device | 0.4 |
| IGEL OS (`igel-os`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | manual | later | 0.2 |
| Intel AMT (`intel-amt`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-version | needs a device | 0.3 |
| Ivanti Virtual Traffic Manager (`ivanti-vtm`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | device-api | needs a device | 0.4 |
| Juniper ScreenOS (`juniper-screenos`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | device-ssh | later | 0.3 |
| Juniper Session Smart Router and Conductor (`juniper-ssr`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | linux-ssh | later | 0.3 |
| KNX installations (`knx`) | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | not-visible | never | 0.0 |
| Lantronix EDS, G520, X300 (`lantronix-eds`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | manual | later | 0.2 |
| LG N1A1 storage (`lg-nas`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | outside-model | later | 0.1 |
| Libraesva Email Security Gateway (`libraesva-esg`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.2 |
| Meteobridge weather gateway (`meteobridge`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | outside-model | later | 0.1 |
| Mitel SIP phones 6800, 6900 (`mitel-sip-phones`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | outside-model | needs a device | 0.3 |
| Netis WF2419 router (`netis`) | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | outside-model | later | 0.1 |
| Nice Linear eMerge E3 (door control) (`nice-emerge-e3`) | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | outside-model | later | 0.1 |
| QNAP VioStor recorder (`qnap-nvr`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | outside-model | later | 0.2 |
| Rockwell Logix controllers (`rockwell-logix`) | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | manual | never | 0.0 |
| Ruckus controllers and access points (`ruckus`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | device-snmp | later | 0.5 |
| Sangoma Switchvox (`sangoma-switchvox`) | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | manual | needs a device | 0.2 |
| Schneider U.motion Builder (`schneider-umotion`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | manual | never | 0.0 |
| Siemens SIMATIC CP 1543-1 (`siemens-cp1543`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | manual | never | 0.0 |
| Sierra Wireless AirLink (`sierra-aleos`) | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | manual | later | 0.2 |
| SolarView Compact (`solarview`) | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | outside-model | later | 0.1 |
| Soliton FileZen (`soliton-filezen`) | 1 | 0 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | manual | needs a device | 0.2 |
| Sophos SG UTM (`sophos-utm`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | manual | later | 0.3 |
| Sophos Web Appliance (`sophos-web-appliance`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | outside-model | later | 0.1 |
| Sumavision EMR (`sumavision-emr`) | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | outside-model | later | 0.1 |
| Sunhillo SureLine (radar data) (`sunhillo-sureline`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | manual | never | 0.0 |
| Symantec Messaging Gateway (`symantec-messaging-gateway`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | device-ssh | never | 0.3 |
| Synology DSM (`synology-dsm`) | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | device-snmp | needs a device | 0.5 |
| TerraMaster TOS (`terramaster-tos`) | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | outside-model | later | 0.2 |
| Treck TCP/IP inside of other devices (`treck`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | not-visible | never | 0.0 |
| TVT NVMS-1000 (`tvt-nvms`) | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | windows | needs Windows | 0.1 |
| Ubiquiti airOS (`ubiquiti-airos`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | device-snmp | later | 0.3 |
| Unitronics Vision controllers (`unitronics-vision`) | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | not-visible | never | 0.0 |
| VMware SD-WAN Edge (VeloCloud) (`velocloud-edge`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | manual | later | 0.1 |
| Yealink Device Management (`yealink-dm`) | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | linux-ssh | later | 0.2 |
| ZKTeco BioTime (door control) (`zkteco-biotime`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | windows | needs Windows | 0.2 |
| Zyxel GS1900 switches (`zyxel-switch`) | 1 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | device-snmp | needs a device | 0.3 |

| Group | What counts |
| --- | --- |
| **More gateways and network managers** (FortiManager, FortiMail, LoadMaster, Sentry, vTM, Array, Versa, Aviatrix, Session Smart Router, FatPipe, NX-OS, EOS, Expressway) | FortiManager, FortiSandbox and FortiMail use the same command as FortiOS: one driver, and a check that the first line names another product. `get system status` of FortiMail answers "Version: FortiMail-VM v7.6.2, build753" [V https://docs.fortinet.com/document/fortimail/8.0.0/cli-reference/455477/system-status]. CVE-2025-32756 stands on the list as "Multiple Products": it is FortiMail, FortiVoice, FortiNDR, FortiRecorder and FortiCamera and not FortiOS. EOS needs a tunnel end point on the device (CVE-2026-7473 says so in the record): shape `device-version-and-setting` |
| **Telephone systems** (Unified Communications Manager, IP phones, Mitel phones, Switchvox, UCM6200, OmniPCX, Yealink) | Unified Communications Manager has accounts of level 0 that can only read [V https://www.cisco.com/c/en/us/support/docs/unified-communications/unified-communications-manager-callmanager/212074-Configure-Read-only-Command-Line-Interfa.html]. `show version active` is [A]. The phone itself is best read from the inventory of the call manager: no connection to a phone |
| **Storage** (Synology, Unraid, TerraMaster, Zyxel, LG, HyperFlex, RecoverPoint, Acronis) | Synology: the record names a good version per line (`7.2.2-72806-1`) and SNMPv3 gives version and model (`others.md` D). Unraid is a Linux with a file that names the version [A] |
| **Cameras and recorders** (Hikvision, Dahua, Amcrest, Reolink, GeoVision, PTZOptics, Edimax, NUUO, Digiever, VioStor) | Section 7. With an ONVIF account of the lowest level model and firmware can be read (`others.md` H). CVE-2021-36260: the NVD lists about 300 firmware names, so the exact model is needed |
| **Management boards** (MegaRAC, Intel AMT, OneView) | MegaRAC is inside boards of many makers: Redfish gives the version of the server maker and not "12.7". Only the server maker's own record helps. **Intel AMT** answers a ping of its own protocol with major and minor version [V https://software.intel.com/sites/manageability/AMT_Implementation_and_Reference_Guide/WordDocuments/detaileddescription181.htm]. That is not enough: the good versions differ in the last number (`11.6.27.3264`). The rule for its web server needs a recording of our own |
| **Building and plant** (KNX, Unitronics, Rockwell, Siemens CP, U.motion, eMerge, BioTime, SureLine, Danfoss) | Never asked over the network (PLATFORMS 3.7). The operator's list names model and version. For KNX, Unitronics and Rockwell no version is good: a key, a password or a network rule decides, and nobody tries passwords. The page may say "this kind of device is attacked, check these three settings" |
| **Windows software of the five makers** (Session Recording, StoreFront, ShareFile, Workspace app, AnyConnect, Smart Licensing Utility) | One fact, the list of installed programs, serves all. It belongs to the Windows work |
| **Parts inside other devices** (Realtek SDK, Treck, GoAhead) | A scan never sees them. For CVE-2014-8361 the NVD names 31 firmware lines of real routers, so the model can carry that one |

## 7. Consumer devices that only an outside look can reach

84 attacked flaws in 25 product groups, 4 with ransomware: D-Link 27, Cisco RV 10, NETGEAR 8, TP-Link 6, Zyxel routers and storage 6, Tenda 3, ASUS 2, Dasan 2, one each of Netis, Buffalo, DD-WRT, LG; cameras and recorders 16 without those of D-Link.

**Why only from outside:** no command line or only an unsafe one, one shared administrator password, no reading account, no list of the operator. 40 of the 84 are named as end of life by CISA itself [M].

| What the outside can say truthfully | From what | Verdict |
| --- | --- | --- |
| "This is a D-Link DIR-820L" | The UPnP description: `modelName` is "Required", `modelNumber` "Recommended" [V https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf]. Or title, realm, certificate of the start page | Name, no finding |
| "Its maker has ended support" | The list of CISA (green) or the maker's notice, typed with address and date | Weakness of its own kind, seen, no CVE number in the title |
| "Three flaws of this model are attacked. Which firmware runs is not known" | Model plus the rows | One line for the device, `version_unknown`. **Never one finding per CVE** |
| "It runs firmware 1.05B03 and is affected" | A person types the version, or the device says it by itself | `potential` |
| "This router is fine" | | **Never** |

What is needed: one more question in `internal/outside/greet` (one GET on the address that the device itself announces, on the same host only), and rules per model made from own recordings. The question exists in the plan (`outside.md` 3.2) and not in the code. It works only in the same segment, so an engine must stand there.

- **Hardware revision counts.** D-Link, TP-Link and NETGEAR number the firmware per revision. `DIR-600 rev. Bx before 2.17b02` says nothing about revision A.
- The maker's notices of D-Link are one page per case and cover "All H/W Revs. & All F/W Vers." [V https://supportannouncement.us.dlink.com/]. Colour: facts only, typed one by one.
- A device that is on the list and has ended support may already be in foreign hands. The advice is "replace", not "update".

## 8. Who says what is fixed

| Source | Colour | For whom |
| --- | --- | --- |
| CVE List | green | 378 of 507 flaws in field or words |
| NVD | green, name the source | 40 flaws with a range, 19 with single versions |
| CISA's list itself | green (CC0) | End of life for 51 flaws |
| Cisco CSAF and openVuln | ask first | First good version for all Cisco flaws, and the only precise source for 28 old IOS flaws |
| SonicWall interface, Synology notices | ask first | Not needed for the attacked ones |
| Fortinet, Ivanti, F5, Juniper, Check Point, VMware pages | unclear | The CVE List is enough |
| D-Link, Zyxel, MikroTik, Sophos, Mitel pages | facts only | One fact, typed, with address |
| Palo Alto's own site | no | The same record in the CVE List is green |

**A setting decides** in the words of the record itself [M]: PAN-OS 12 of 14 have a condition text (7 name a part that is switched on), Junos 6 of 7 (always the web interface), EOS 1 of 1, FortiOS 6 of 21 name SSL VPN, 2 the FortiCloud login and 1 the Security Fabric, BIG-IP 3 of 10 name APM. For these the planned shape `device-version-and-setting` fits. It needs one more slot: "the setting only raises the risk", for the four PAN-OS texts that say "the risk is greatest if". That is no condition and must never turn into "not exposed". For all others the shape is version only.

### Traps, most important first

1. **The field for affected versions holds the good version.** HackerOne records of Pulse Secure ("Fixed in 9.1R8", and once only "9.1R9"), Citrix 2020 and ShareFile do this, 10 flaws here. Intel does it too. A reader that takes single versions as affected turns the answer round. Rule: a record that the maker did not write never makes a row without a person.
2. **CVE-2023-35078 (Ivanti EPMM) contradicts itself:** everything is affected, and 11.10 and below is "unaffected". Read as written it calls every open server good. CISA's addition in the same record has the right ranges.
3. **The repair does not change the version:** Check Point (Take), Sophos (hotfix tag), Ivanti EPMM (RPM file), SMA 1000 (platform hotfix), BIG-IP (engineering hotfix), Workspace ONE Access, BeyondTrust. The rows need a second value, or the answer is "version unknown".
4. **A good version is no all-clear after an attack.** Several makers asked their customers to replace the device or all passwords. The finding page of an attacked gateway should say: "was it open before the update? Look for signs of a break-in."
5. **Settings that were deleted can still leave a device open** (WatchGuard, CVE-2025-14733 says so).
6. **One flaw, several products.** The seven "Multiple Products" lines of Fortinet cover up to six product lines. `device.json` has one line per flaw, but the rows must name FortiProxy, FortiWeb, FortiManager and FortiSwitch Manager too.
7. **Short names lie:** MiCollab 10.3 and 10.3 HF1, MiVoice 19.3, ISE "p8" and "Patch 8". Compare the long number.

## 9. Order of work

| Step | What | Opens | Agent hours | Needs from outside |
| --- | --- | --- | --- | --- |
| 1 | Reader: names, silent-name test, three field forms, a table for VMware names | 5 ASA flaws that are silent today, 19 more readable | 1.3 | nothing |
| 2 | vSphere version without a login, against the container `vcsim` | 20 flaws, 7 with ransomware | 1.2 | later one real vCenter |
| 3 | FreePBX modules, Expedition, Unraid, ScadaBR over today's SSH | 10 | 1.5 | free images |
| 4 | Rows typed by a person from 155 sentences, each with its sentence. Forms that repeat (Check Point Take, "and older versions" of SonicWall, Zyxel "through") get a rule, and 65 are only compared with the NVD | 155 flaws get rows | 1.5 | a person looks at them |
| 5 | SNMPv3: one closed table of version objects for 13 makers, tested with recorded tables | the version for 138 flaws | 2.0 | an account per customer |
| 6 | Device login over SSH with a hostile fake device in the test, then FortiOS, NetScaler, PAN-OS, IOS, ASA, Junos, Gaia, BIG-IP | 200 flaws, with hotfixes and settings | 3.0 and the products of section 5 | images and accounts of the owner |
| 7 | HTTPS interfaces: Ivanti twice, Management Center | 43 | 1.5 and the products | recordings of customers |
| 8 | Question for the UPnP description, finding "retired device" | 107 | 1.5 | one real device per family |

Steps 1 to 5 need no device to be built. All products of section 5 together are 31.6 hours, those of section 6 20.1. The estimates of `network.md` 10 are larger (0.4 to 0.9 agent days for one platform). They count more settings than the attacked flaws need.

**SNMPv3, where the object is known** [V, modules of SNMP::Info, BSD licence, read as documentation]: PAN-OS, NetScaler, BIG-IP, Junos, Check Point, SonicOS, Sophos, RouterOS, FortiManager, ESXi, ScreenOS, airOS. Synology from its MIB guide (`others.md` D). Cisco through `sysDescr` [A]. This needs two stored secrets per device, never a community.

**Decisions for a person**

1. Send the letter to Cisco now: 28 old IOS flaws have no other precise source.
2. Allow a finding "retired device, attacked model" without a CVE number.
3. Which of the free images may be used (as in `network.md` 12, question 4).

## 10. Boundary to the other parts

Also claimed here because the maker is one of the five or the product is sold as an appliance: `cisco-anyconnect`, `cisco-cslu`, `cisco-dcnm`, `citrix-session-recording`, `citrix-sharefile`, `citrix-storefront`, `citrix-workspace-app`, `forticlient-ems`, `paloalto-expedition`, `vmware-aria`, `vmware-workspace-one-access`, `ivanti-epmm`, `freepbx`, `accellion-fta`, `beyondtrust-rs-pra`, `quest-kace-sma`, `hpe-oneview`, `igel-os`, `acronis-aci`, `soliton-filezen`, `scada-software`, `draytek-vigorconnect`, `tvt-nvms`, `yealink-dm`, `zkteco-biotime`, `f5-ai`. Where another file has a line too, the one with the Windows or server way should win.

**Lines that another file has too**, seen on 2026-12-25. Together the files cover all 1,585 flaws of the input (0 are in none):

- `client.json`: 2 flaws of `vmware-esxi` (2). A different word under `when`: CVE-2025-22224, CVE-2025-22226.
- `server.json`: 63 flaws of `mitel-micollab` (16), `accellion-fta` (4), `beyondtrust-rs-pra` (4), `scada-software` (4), `freepbx` (3), `vmware-workspace-one-access` (3), `vmware-aria` (3), `mitel-mivoice-connect` (3), `quest-kace-sma` (2), `aviatrix-controller` (2), `versa-sdwan` (2), `unraid` (2), `loadmaster` (2), `acronis-aci`, `soliton-filezen`, `goahead`, `symantec-messaging-gateway`, `libraesva-esg`, `alcatel-omnipcx`, `yealink-dm`, `zkteco-biotime`, `hpe-oneview`, `sangoma-switchvox`, `dell-rp4vm`, `schneider-umotion`, `mitel-sip-phones`. The word under `when` is the same.

Not here, although a reader might look for them: Ivanti Endpoint Manager, Control Web Panel, Pi-hole, Xen Orchestra, rConfig, TrueConf, HP ProCurve Manager, Micro Focus Access Manager, N-able, Acronis Backup, Dante Discovery, SiteGuard, Oracle Solaris and ZFS, chipsets (Qualcomm, Mali, MediaTek).

## 11. Not verified

- No device, image or interface answered anything today. Every place marked [A] needs one recording.
- The two build numbers of vCenter: seen in a search result only.
- Which package or file carries the long version of MiCollab.
- Whether the QNAP MIB holds the firmware version.
- The four builds marked [S] in section 4.
- NVD ranges were looked at by eye only where the own record has none. The 65 others were counted and not compared with the sentence in the record.
- End of support for FTA, SD-WAN, ScreenOS, SG UTM, Web Appliance and ACS from memory, for SMA 100 from a search result.
- Hours are estimates. Nothing was built.

## 12. Sources that refused or gave nothing

`www.mitel.com` (robots.txt forbids the PDF guides), `www.beyondtrust.com` and `live.paloaltonetworks.com` (403), `sangomakb.atlassian.net` (405), `www.sonicwall.com`, `support.sophos.com` and `knowledge.broadcom.com` (empty without a browser), `developer.cisco.com` for the SD-WAN interface (404). No way round was tried. `www.cisco.com` answered a plain, neutral name today: the 403 in `network.md` 14 came from a made-up browser name.

One search answer about Intel AMT quoted a pattern from the check of another scanner. The page was not opened, the pattern is not used, and it is not repeated here. The rule for AMT has to come from Intel's guide and a recording of our own.
