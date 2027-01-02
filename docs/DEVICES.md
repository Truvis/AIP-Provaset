# Devices: how Provaset asks for a version, and what was tried

Written on 2026-12-26. This page is about firewalls, gateways, switches, storage systems, hypervisors and other appliances. It says for each system on which way its version is read, in which words the device tells it, where the maker says so, and whether anybody has tried it.

**Read this first: no real appliance was asked.** One simulator and three real programs ran on one Linux machine (section 4). Everything else was tried on answers that were written after the documentation of the maker, or copied from recordings of real devices. The word "written" below means that.

## 0. Ask one device

From the machine that `scripts/install.sh` has set up. The web console has no page for devices yet. The example is a FortiGate at `192.0.2.1`, over SNMPv3. These steps were run against a program that answers as one.

1. **On the device** make one SNMPv3 user named `provaset` that may only read, with SHA-256 and AES-128. Section 2 has the pages of the makers. For its two secrets:

   ```sh
   mkdir -p ~/provaset-data/devices && cd ~/provaset-data/devices
   openssl rand -hex 16 >fw1-auth; openssl rand -hex 16 >fw1-privacy; chmod 600 fw1-*
   ```

2. **Write `devices.yaml`** into the same directory. `examples/devices.yaml` explains each line and shows the other ways.

   ```yaml
   version: 1
   devices:
     - target: snmp://provaset@192.0.2.1
       auth_secret_file: fw1-auth
       privacy_secret_file: fw1-privacy
   ```

3. **Ask it.**

   ```sh
   sudo docker run --rm --network host --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
     -v "$HOME/provaset-data/devices:/devices:ro" -v "$HOME/provaset-data/content:/content:ro" \
     provaset:dev scan --devices /devices/devices.yaml --content /content --target snmp://provaset@192.0.2.1 --format table
   ```

   The first time it sends no secret. It stops and names the engine id of the device. Compare that on the device, write it below the target as `engine_id: 80001f...`, and start the command again.

4. **No flaw and the line "there is no version data"** means that nothing was compared. `scripts/get-version-data.sh` gets the data, or `--for network` that alone, in about an hour.

To take the access away, delete the user on the device and the directory `~/provaset-data/devices`. VMware needs no user: `--target api+vsphere://192.0.2.5` asks for what every visitor may see.

## 1. The ways

| Target | For | Login | Before the login a person approves |
| --- | --- | --- | --- |
| `api+vsphere://host` | vCenter Server, ESXi | none | the certificate. Without it the answer counts as "possible" only |
| `snmp://user@host` | 34 systems, section 2 | SNMPv3 with a checksum and with encryption | the engine id |
| `api+epmm://user@host`, `api+fmc://user@host` | Ivanti EPMM, Cisco Firewall Management Center | a password of its own for each device | the certificate |
| `ssh+<kind>://user@host` | ten kinds of command line, section 3 | a key | the host key |
| `upnp://host`, `upnp://host:port/<page>` | the model of a home router, a camera, a storage box | none | nothing can be approved. The line is always "possible" |

What holds for all of them:

- **It only reads.** The questions are constants in the code. There is no code for SET of SNMP and none for SNMP v1 or v2c. A command line gets the commands of section 3 and blanks for a pager, and nothing else.
- **No approval, no secret.** Without an approved identity the scanner looks at the device, says which identity it shows, and stops. A changed identity stops every way.
- **One login attempt per scan.** With a key that is one signature, also when the server says "half done". After a refusal `provaset run` leaves the device alone, also after a restart, until its secret changes or somebody says `provaset logins --forget TARGET`.
- **Limits.** One connection at a time. SNMP 90 seconds, a page over HTTPS 30 seconds and 1 MB, a command 30 seconds and 256 KB, a whole session 90 seconds, a pager 60 pages, UPnP 20 seconds and 64 KB.
- **A version that does not fit is unknown**, with the words of the device as the reason. The nearest version that would fit is somebody else's.
- **What nobody can see is said.** A repair that leaves the version as it was stands in the finding with the word "unless".

`examples/devices.yaml` is the list of the approved devices with an explanation of each line. `provaset scan --devices <file>` and `devices_file` of `provaset run` read it.

## 2. SNMPv3

The numbers stand below `1.3.6.1.4.1`. The file for each one is the MIB of the maker, in the copy that LibreNMS keeps (`https://github.com/librenms/librenms/tree/master/mibs`). "Recording" means that the form of the text was seen in a recording of a real device in the test data of the same project (`tests/snmpsim`). Those recordings came from other people, and Provaset tests with written answers of the same form.

| System | Object | MIB file | Form seen in a recording | Not told on this way |
| --- | --- | --- | --- | --- |
| FortiOS | `12356.101.4.1.1.0` | FORTINET-FORTIGATE-MIB | `v7.4.13,build2933,260929 (GA.M)` | |
| FortiManager, FortiAnalyzer | `12356.103.2.1.7.0` | FORTINET-FORTIMANAGER-FORTIANALYZER-MIB | `v7.4.8-build2744 250926 (GA.M)` | |
| FortiMail | `12356.105.1.3.0` | FORTINET-FORTIMAIL-MIB | no | |
| FortiWeb, FortiADC, FortiAuthenticator, FortiVoice, FortiSandbox | `12356.107.2.1.2.0`, `112.1.3.0`, `113.1.3.0`, `115.1.3.0`, `118.3.1.1.0` | one file for each | yes, of old releases | |
| NetScaler | `5951.4.1.1.1.0` | NS-ROOT-MIB | `NetScaler NS12.0: Build 57.19.nc, Date: ...` | the mark of a FIPS build was read in the release notes only |
| PAN-OS | `25461.2.1.2.1.1.0` | PAN-COMMON-MIB | `10.2.9-h1` | Panorama has the same object and is judged as PAN-OS |
| BIG-IP | `3375.2.1.4.2.0`, edition `.4.0` | F5-BIGIP-SYSTEM-MIB | `11.5.1` | which engineering hotfix is installed |
| ASA, FTD, IOS, IOS XE, IOS XR, NX-OS | `sysDescr` | CISCO-PRODUCTS-MIB for the models | all six | IOS XE before 16 on some models tells the IOS inside of it. Then the version is unknown |
| Cisco Secure Email | `sysDescr` | IRONPORT-SMI | of a web gateway only | |
| Junos OS, Junos OS Evolved | `sysDescr` | JUNIPER-MIB | `kernel JUNOS 23.4R2-S8.13` | nothing, when somebody has replaced the description |
| Arista EOS | `sysDescr` | ARISTA-SMI-MIB | `EOS version 4.29.2F` | |
| SonicOS | `8741.2.1.1.3.0` | SNWL-COMMON-MIB | `SonicOS 7.0.1-R1456` | **the build of SonicOS 7**, and the build decides. The version is unknown then. SonicOS 5 and 6 tell it |
| SMA 100 | the same | the same | `8.6.0.3-11sv` | |
| SMA 1000 | `8741.8.1.1.1.0` | not opened: the site of the maker refuses programs. Read in the text of a search | no. **Not checked** | |
| Ivanti Connect Secure, Policy Secure | `12532.6.0`, `12532.7.0` | PULSESECURE-PSG-MIB, and the guide of the maker (https://help.ivanti.com/ps/help/en_US/IPS/9.1RX/ag-9.1R17/monitoring_using_snmp.htm) | in `sysDescr`, of 8.2R5 | |
| Sophos Firewall | `2604.5.1.1.3.0` | SFOS-FIREWALL-MIB | `22.0.2 MR-2-Build546` | hotfixes, which install themselves |
| Synology DSM | `6574.1.5.3.0` | SYNOLOGY-SYSTEM-MIB | `DSM 7.1-42962` | the small update, "Update 6". The finding says "unless" |
| QNAP QTS, QuTS hero | `55062.1.12.6.0` | QTS-MIB. The maker gives it out on the device only. The number was read at https://mibs.observium.org/mib/QTS-MIB/tree | no. **Not checked** | repairs of apps from the App Center |
| MikroTik RouterOS | `14988.1.1.4.4.0` | MIKROTIK-MIB, also https://download.mikrotik.com/routeros/7.16/mikrotik.mib | `7.24.2` | |
| Check Point Gaia | `2620.1.6.4.1.0` | CHECKPOINT-MIB | `R80.40` | the Take of the Jumbo Hotfix, which decides. Use `ssh+gaia://` |
| VyOS | `sysDescr` | | `VyOS 2026.05.04-0041-rolling` | there are no rows about VyOS |

The model comes from an object of the maker, or from `entPhysicalModelName` of the housing (ENTITY-MIB, RFC 6933).

**The account.** One user that may only read, with a checksum (SHA-256 or better, SHA-1 where a device offers nothing newer) and AES-128, and two different secrets of 32 random characters. Where the device can limit the view, allow the numbers of the table, `1.3.6.1.2.1.1` and `1.3.6.1.2.1.47`. The pages of the makers: [FortiOS](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/62595/snmp), [NetScaler](https://docs.netscaler.com/en-us/citrix-adc/current-release/system/snmp/configuring-citrix-adc-for-snmp-v3-queries.html), [Junos OS](https://juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/configure-snmpv3.html), [Sophos](https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/SNMP/index.html), [QNAP](https://docs.qnap.com/operating-system/qts/5.1.x/en-us/configuring-snmp-settings-A5B0F9C5.html), [Ivanti](https://help.ivanti.com/ps/help/en_US/IPS/9.1RX/ag-9.1R17/monitoring_using_snmp.htm). Nobody has followed them on a device yet. A recipe for each system with its test is step `ssh-2`.

## 3. HTTPS and the command line

| System | Question | The maker says so | Tried on |
| --- | --- | --- | --- |
| vCenter Server, ESXi | `RetrieveServiceContent`, the one call of the vSphere API that needs no login | https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html | the simulator `vcsim` of VMware, and written answers with the builds of real releases |
| Ivanti EPMM | `GET /api/v2/ping` | https://help.ivanti.com/mi/help/en_us/CORE/11.x/api2/APIv2/APIv2Ping.htm | written answers |
| Firewall Management Center | one token, then `GET .../info/serverversion` | DevNet and https://cisco.com/c/en/us/support/docs/security/firepower-ngfw/217884-verify-firepower-software-versions.pdf | written answers |
| Fortinet, `ssh+fortinet` | `get system status` | https://docs.fortinet.com/document/fortimail/7.6.2/cli-reference/455477 | written answers |
| PAN-OS, `ssh+panos` | `show system info` | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics | written answers |
| Junos OS, `ssh+junos` | `show version` | the CLI reference of Junos OS | written answers |
| IOS, IOS XE, ASA, `ssh+cisco` | `show version` | the ASA form in the same PDF as above. The forms of IOS were taken from recordings of `sysDescr` | written answers |
| Identity Services Engine, `ssh+ise` | `show version` | https://cisco.com/c/pt_br/support/docs/security/identity-services-engine/215406-patch-installation-on-ise-and-faq-durin.pdf | written answers |
| Catalyst SD-WAN Manager and Controller, `ssh+sdwan-manager`, `ssh+sdwan-controller` | `show software` | https://cisco.com/c/pt_br/support/docs/wan/dpt/220424-upgrade-sd-wan-controllers-with-the-use.pdf. The answer does not say which of the two it is. The target says it | written answers |
| Gaia, `ssh+gaia` | `show version all`, `cpstat os -f updates` | the Gaia administration guide, https://support.checkpoint.com/results/sk/sk184851, and the CLI reference, which allows `cpstat` in Gaia Clish | written answers |
| NetScaler, `ssh+netscaler` | `show ns version` | release notes 13.1-37.262 | written answers |
| VyOS, `ssh+vyos` | `/opt/vyatta/bin/vyatta-op-cmd-wrapper show version`, without a terminal | seen in the program | **the real program, VyOS 1.3.0-epa3** |

The scanner learns the prompt first. It types only when the prompt has the form of a mode without rights to change something: `[Expert@MyGW:0]#` of Check Point, `(config)#`, `[edit]` and a question for a password end the session before a key is pressed. A second prompt that differs from the first one ends it too.

VyOS is a Linux system with bash. A command that is typed there stays in `~/.bash_history`. So the scanner starts the program behind the command instead, and leaves no file. An account of the level "operator" cannot read the version of 1.3: the system asks for a password then, and the version is unknown.

**Why most gateways need no password.** Ivanti Connect Secure, QNAP and SMA 1000 offer SNMPv3. So no password is stored for them. Only EPMM and the Firewall Management Center are left.

## 4. What was tried on real programs

`python3 lab/devices/real.py --provaset <binary>` starts these containers on the own machine and takes them away again:

| Program | What it shows |
| --- | --- |
| `vcsim` of VMware (govmomi), as vCenter and as ESXi | The call, the certificate that nobody has approved, the approved one, and another one |
| `snmpd` of Net-SNMP 5.9 with five kinds of checksum and AES-128, with the objects of a FortiGate, a Synology and an IOS switch | The SNMPv3 client works with somebody else's agent. It shows nothing about a FortiGate |
| MiniDLNA under the name of a router | The page of UPnP. It does not answer to a search that is sent to it alone, as many devices, so the target named the page |
| VyOS 1.3.0-epa3, the image of its makers | The command, the login with a key, no changed file, and the refusal of an operator |

Fake devices that lie are part of the tests of `internal/snmp` and `internal/device`: a table without an end, a wrong and a changed engine id, slow bytes, control characters, output without an end, a pager without an end, another prompt, a question for a password, a page on another machine, and a marked text in every field that could hold a secret. No marked text came out.

## 5. Models and releases without repairs

`content/retired.json` lists 55 models whose maker or CISA says that they get no security fixes any more. A device that names such a model gets one line, `MODEL-EOL`. The line has no flaw number and never says "affected". It says how many flaws on CISA's list name the model, and that nobody has checked them.

- The model comes from the UPnP description or from SNMP. It has to be the same text as in the list, without regard to capital letters. "DIR-820L rev B" is another device.
- **What a real router writes as its model was not seen.** The names are those of the notices. A device that writes its name in another way gets no line, and the report says that its flaws were not checked.
- Left out on purpose: TP-Link and the D-Link models of CVE-2019-16920 and CVE-2018-6530, because the notice names single hardware revisions. NUUO, because its name on the network is not known. Edimax and GeoVision, whose pages refuse programs. "C1 Pro" and "C2 Pro" of Reolink, because other makers use such names too. Cisco RV, ASUS, Tenda, Hikvision and Dahua: nobody has read their notices yet.

`content/platforms.json` has the releases of nine systems. A device after the last day gets `PLATFORM-EOL`, "has had no security fixes since", and flaws that no row decides stay unknown.

| System | Where the days were read |
| --- | --- |
| PAN-OS | On the page of the maker. The extended support counts, because it begins by itself |
| Gaia | On the page of the maker, which names months. The last day of the month is used |
| NetScaler | 13.1 on a page of the maker, the others at a distributor. Nothing is said about FIPS builds, which get repairs for longer |
| ESXi and vCenter 6.5, 6.7, 7.0 | In articles of Broadcom, whose text was only seen through a search engine |
| SMA 100 | In an article of SonicWall, seen through a search engine. The site refuses programs |
| Other ESXi and vCenter releases, FortiOS, BIG-IP, IOS XE | Only at endoflife.date, which volunteers keep. **Not compared with the maker** |

Missing: Junos OS, ASA, IOS, Ivanti, Synology, QNAP, Sophos. The report then says that the content does not know how long the release gets updates.
