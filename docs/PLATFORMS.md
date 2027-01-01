# Platforms: everything on the network (build plan v0.1)

Written 2026-12-25. Section 1 is for the owner and needs no technical knowledge. Everything after it is for the people and agents who build. This file extends `docs/SPEC.md`, `docs/COVERAGE.md` and `docs/CONSOLE.md`. When a stage is built, the matching section there changes in the same commit.

## 1. For the owner

### 1.1 What "everything on the network" means

Provaset knows a device in one of four rings. Each ring knows more than the one before, and may say more.

| Ring | What Provaset does | What it can say truthfully | What it can not say |
| --- | --- | --- | --- |
| **1. Seen** | Asks lists that exist already (address server, switches, cloud), sends a ping or opens a connection | "Something answers at this address since Monday. The network card is made by HP" | What it is. A device that is silent, switched off or behind a firewall can be missing |
| **2. Identified** | Reads the greeting that a device gives to everybody | "This is a printer, model X" or "this is a Debian 12 server" | Whether it has flaws |
| **3. Checked from outside** | Asks one or two harmless questions without a login | "This server accepts old encryption. We saw it." "By its own words it runs version 9.2, which is probably affected" | "This device is fine." From outside we never say that |
| **4. Read from inside** | Logs in with a key, or gets a report from a small program on the machine | "This flaw affects this machine. Build 34029 repairs it. The setting that opens it is on" | Anything about parts it could not read. It then says "unknown" |

**Rings 1 to 3 find the machines. Ring 4 finds the flaws.** Only about 55 of the 1,867 flaws that CISA lists as attacked belong to products that tell their version to a stranger. So the goal is: see all devices, name them, and log in to as many as possible.

### 1.2 What works for which device

"Next" is what this plan builds first (stages 0 to 14). "Later" comes after that.

| Device | Today | Next | Later | Needs you |
| --- | --- | --- | --- | --- |
| Linux: Debian, Ubuntu, Red Hat, Alpine | Ring 4 with settings. 66 server programs that were installed by hand, and 63 libraries inside of applications, all from the list of attacked flaws | More programs | More libraries | |
| Linux: AlmaLinux, Rocky, SUSE, openSUSE, Azure Linux | Ring 4 | | Settings | One virtual machine each for two of them |
| Linux: Amazon Linux 2023 | Rows of our own | | Flaws without an update | |
| Linux: Amazon Linux 2, Oracle, Fedora | The answer of the machine's own package manager | | Own data | Several lines of versions under one name (LIMITS 3) |
| Windows servers and PCs | Ring 4 for Windows itself and about 70 programs (Exchange, SQL Server, SharePoint, Office, Veeam, browsers), from a file that the machine records about itself, or over SSH after one script has set the machine up (`docs/WINDOWS_SSH.md`). **Never tried on a server, and over SSH on no Windows at all** | The same, tried on real machines | Settings, the small program (agent), WinRM | Your permission for Windows data, a test machine, six tests |
| Firewalls and routers: Fortinet, NetScaler, Palo Alto, Cisco, Juniper, Arista, F5, Check Point, MikroTik, Ivanti, SonicWall, Sophos, VyOS | Ring 4 for the version, from the command line of the scanner only. **Never tried on a real device but VyOS** | Pages in the console, first settings | OPNsense, Aruba, WatchGuard, Zyxel | Test images, most with an account at the maker |
| Virtualisation: VMware, Proxmox | Version of VMware without a login, tried on VMware's simulator | Proxmox with a login | Hyper-V, Nutanix, Xen | One Proxmox machine |
| Switches, printers, power supplies, small devices | Open port only | Ring 2, and maker, model and firmware where the device tells it (SNMPv3) | More makers | One real device of each kind for an hour |
| Cameras, phones | Open port. A home router, camera or storage box that announces its model gets a line when its maker has given it up | Ring 1 and 2 | Firmware | The same |
| Storage (Synology, QNAP, TrueNAS), management boards of servers (iDRAC, iLO) | Version of Synology and QNAP over SNMPv3, from written answers only | Ring 2 | Ring 4 for the others | One device, or somebody who records its answers |
| Databases | Known when installed as a package | | Own login with a small right | |
| Container images, Kubernetes, cloud accounts | Unpacked images only | | Registries, clusters, AWS, Azure, Google | Test accounts |
| Mac, FreeBSD | Nothing | | Ring 4 | A Mac |
| Machines in factories and hospitals | Nothing | **Never touched.** Known only from lists | Listening without sending | You mark these networks |
| Anything else that answers | Open port | Listed as "found, not known", with what it said | | A person decides |

### 1.3 How it goes on

1. **Stages 0 to 6: Linux and the outside view.** They need nothing from Microsoft or any other maker. Then comes the first large test: one network with five or six virtual machines.
2. **Stages 7 to 9: Windows.** The data exists and is free to use: the public CVE List names the repaired Windows builds for 7,608 flaws. The reader and the way over SSH have run on throwaway Windows machines (`docs/REVIEW.md`), and the next step is your test machine.
3. **Stages 10 to 14: network systems.** Then the second large test.
4. **Stages 15 to 34:** the agent, WinRM, databases, cloud and the rest.

The sizes in section 5 are "agent days". They compare stages with each other and are not dates. Agents write the code of a stage in well under an hour. Test runs, attempts to break the result and repairs take longer, and the calendar depends mostly on machines, answers and approvals.

### 1.4 What only you can decide

| # | Question | Recommendation |
| --- | --- | --- |
| 1 | `docs/LIMITS.md` says "no Windows content until the terms are settled". May Windows data from the CVE List be used, whose terms allow commercial use? | Yes for the CVE List. Microsoft's own files stay forbidden until Microsoft answers. Let counsel confirm it before a sale **Decided by the product owner on 2026-12-25: yes, for the CVE List.** |
| 2 | Which networks may be searched? Is a factory, a building control or a hospital among them? | Write the list, and mark those as "lists only" |
| 3 | May the Windows set-up create a task that runs with full rights on the machine and leaves a file for Provaset to read? | Yes. The alternative is a stored administrator, which is worse |
| 4 | Which virtual machines come first? | Table 5.3, from the top |
| 5 | May a finding "we saw it from outside" stand beside the CVE findings, for example "old encryption accepted"? | Yes |
| 6 | May Provaset read the greeting of a device whose certificate nobody has confirmed? No secret is sent | Yes, only to recognise it |
| 7 | Send the letters of section 4.3 | Yes, Microsoft and Cisco first. Makers can take weeks |
| 8 | A certificate to sign the programs for Windows | Before stage 18 |

**Decided by the product owner on 2026-12-26 (UTC), for all sources: "public = public. dont handicap yourself with logistics. ill handle those as they come up."** Public data is read and used without waiting for an answer. The letters are the owner's matter. Every file still names its source, and the register still says what is known about the terms, so that the owner can look it up. What the decision does not touch: what is not public (a login, a paid list, a block that would have to be tricked), and checks, texts and data that another scanner maker wrote.

### 1.5 What Provaset will never promise

That it finds every device. That a device without a finding is safe. That a scan can not disturb any device: we ask gently, and some devices fall over when somebody only connects. Section 6 has the whole list.

## Marks used below

[V] the page or file at the address was opened on 2026-12-25. [M] measured on that day. [N] from the earlier research notes. [S] seen only as text of a search result, the page refused us. [A] assumed, a test named here has to prove it before code relies on it. [D] decided in this plan. Full tables with every address: `docs/research/platforms/windows.md`, `network.md`, `others.md` and `outside.md`, cited here as W, N, O and X with their section. A line without a mark follows from the contracts of this repository.

## 2. Model

### 2.1 Asset, access, sighting

| Object | What it is | Fields that matter |
| --- | --- | --- |
| **Asset** | The thing: a server, a printer | network name, kind, family, identifiers, state (`seen`, `missing`, `gone`), importance, owner, tags |
| **Access** | Today's `core.Machine`: one way to it | target, credential, approved identity (host key or certificate), last check. An asset has none, one or several |
| **Sighting** | One observation, never overwritten | time, source, engine, address, MAC, open ports, answers, identifiers |

- Findings belong to the asset and name the access or the sighting that proves them.
- **Joining.** One strong identifier equal and no other strong one against it, or two medium ones equal and none against it. Never on address or name alone. A contradiction asks a person. Every join can be undone. A value seen on two hosts at once loses its strength. Strength per identifier: X 8.2. `/etc/machine-id` and `MachineGuid` are stored as a keyed hash only.
- **Migration.** Each machine becomes an access with an asset of its own. Nothing is joined on that day, only suggested.
- A network has a **name**. `10.0.0.5` in two networks is two addresses.
- Not seen in three searches: `missing`. Its findings are "not checked" and never "resolved".

### 2.2 Families and sources

The platform is part of the target. The engine never sends a command to find out what it talks to: a Unix command line is not harmless on a switch. It reads the greeting first (SSH identification line, TLS certificate). When the greeting contradicts the target, it stops before the login.

| Source in code | For | Shape | Target form |
| --- | --- | --- | --- |
| `Transport` (exists) | Linux, FreeBSD, macOS, AIX, Solaris | files and argv, unchanged | `ssh://user@host`, `rootfs:`, `local:`, `docker:` |
| `Document` (new) | Windows, agent, recorded facts | One JSON document, strict schema, at most 16 MB. Nothing is asked but a list of facts | `ssh+windows://user@host`, `agent:<id>`, `facts:<name>`, later `winrm://host` |
| `Device` (new) | Network systems over SSH | `Ask(ctx, CommandID)`. Command, pager answer and prompt are constants, one table per platform | `ssh+fortios://user@host`, same for `panos`, `ios`, `iosxe`, `asa`, `netscaler`, ... |
| `API` (new) | HTTPS interfaces: vSphere, FortiOS, Redfish, Kubernetes, cloud | `Get(ctx, EndpointID)`. GET, or a POST that the maker defines as a read. Fixed paths | `api+vsphere://host`, ... |
| `Table` (new) | SNMPv3 | `Walk(ctx, TableID)`. There is no code that can write | `snmp://host` |
| `Query` (new) | Databases | `Ask(ctx, StatementID)` in a read-only session | `db+postgres://host:port` |

**Rule for all, as today: content names a fact, the engine decides how it is read.** An id that is not in the compiled table does not exist. No new kind takes a command, path, registry key, object number, address or SQL text from content or from the console.

Everything ends in one `model.Facts` document, so that evaluation, reports and console have one way and not six.

### 2.3 Facts: new closed catalogues

`os` stays the one fact that every platform must have. Rows are looked up by it. [D]

| Family | `os.id` | `os.version_id` | `os.family` |
| --- | --- | --- | --- |
| Windows Server | `windows-server` | `2022`, `2025`, `2022-23h2` | `windows` |
| Windows client | `windows-client` | `10-22h2`, `11-24h2` | `windows` |
| Network system | `fortios`, `panos`, `iosxe`, `asa`, `netscaler`, `junos`, `eos`, `esxi`, `vcenter`, ... | version as the maker writes it, without spaces: `17.9.4a`, `11.1.10-h25`, `8.0.3-24674464` | `device` |
| Proxmox | `debian` as its own `os-release` says; `pve-manager` is a package | `13` | `debian` |

New in every document: a list `not_applicable`. A FortiGate has no package list, so `pkg` stands there and not under `unknown`. Only the engine's table of families can put a name on it.

**New facts that are always collected** (each for its family):

| Fact | Holds | Notes |
| --- | --- | --- |
| `os` for Windows, more fields | `build` (`10.0.20348.6016`), `installation` (`Server`, `Server Core`, `Client`), `edition` | From `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`. Never `ProductId`, `DigitalProductId`, `RegisteredOwner` |
| `winupdate` | `kb` (list), `restart_due`, `last_boot`, and four builds beside the one of the registry: `started_build`, `kernel_file`, `lcu_version`, `newest_rollup` | `InstalledBy` is dropped. Restart: W 4.4. What the builds decide: 2.5 |
| `device` | `kind`, `vendor`, `system`, `version`, `build`, `model`, `hotfixes`, `read`, `approved` | In the schemas since 2026-12-26 (SPEC 4). The serial number is an identifier of the asset, not a fact in a report |
| `parts` | List: `kind`, `name`, `version` or `why`, `place`, `instance`, `found`, `open`, `package`, `patches` | In the schemas since 2026-12-26. Everything that can be there several times: SQL Server instances, .NET runtimes, browsers, npm and Maven libraries. `pkg` stays for package managers [D] |

**New facts on request:**

| Request | CEL variable | Read from | Offline |
| --- | --- | --- | --- |
| `{"fact":"winreg","name":N}` | `winreg[N].exists`, `.value` | One of the **names** below, never a path | hive file |
| `{"fact":"winsvc","name":N}` | `winsvc[N].exists`, `.start`, `.running` | `HKLM\SYSTEM\CurrentControlSet\Services\<name>`. Not `Get-Service`: over the network a standard account has only `SC_MANAGER_CONNECT` (W 3) | hive, `running` unknown |
| `{"fact":"winrole","name":N}` | `winrole[N].installed` | Closed list: `dns`, `wsus`, `web`, `ad-ds`, `ad-cs`, `hyper-v`, `rds`, by service key | hive |
| `{"fact":"listeners"}` | as on Linux | `Get-NetTCPConnection -State Listen`, `Get-NetUDPEndpoint` | unknown |
| `{"fact":"iis","keys":[K]}` | `iis[K]`, a list of settings | `applicationHost.config`, closed list of keys, without `password`, `userName`, `connectionStrings` | same |
| `{"fact":"secureboot"}` | `.enabled`, `.ca2011_revoked` | W 6, no. 10 | unknown |
| `{"fact":"devconf","keys":[K]}` | `devconf[K]`, a list of settings | Closed list per platform. Values are booleans, numbers, words of a list, addresses or versions. Free text says "set" or "not set" | recorded only |

First names of `winreg` (paths: W 6): `wintrust_padding_check` (both the 64 bit and the 32 bit key), `http_trailer_support`, `ipv6_disabled_components`, `point_and_print_admin_only`, `dns_tcp_receive_size`, `smb_server_compression_off`, `smb1_server`, `ldap_channel_binding`, `ldap_signing`, `rdp_enabled`, `rdp_nla` (the last two paths [A], confirm in W2).

First keys of `devconf`, with one meaning on every platform: `mgmt.https.enabled`, `mgmt.https.interfaces`, `mgmt.ssh.enabled`, `mgmt.source_limited`, `vpn.ssl.enabled`, `vpn.ike.enabled`, `saml.enabled`, `snmp.v1v2c.enabled`, `api.grpc.enabled`. What only one maker has carries its name: `panos.globalprotect.portal`, `iosxe.web_ui`, `netscaler.gateway`.

**A configuration that was cut off looks like a clean one.** So `devconf` needs two proofs per platform: the end mark, and a line that every configuration has and that a too small right would hide. Without both every key is unknown.

"Missing" and "refused" are different answers in every collector. The first is a fact, the second is unknown.

### 2.4 Rows and version schemes

One reader for the CVE List makes the rows of Windows and of devices, one for OSV those of the new Linux families, of libraries and of programs outside of packages. The files keep the format of SPEC 7.1, version 1.3, with these additions [D]. Since 2026-12-26 the signed index takes them and the scanner loads them (SPEC 7.1 has the forms, `schema/testdata/makers` one file of each):

| Addition | Why |
| --- | --- |
| `ecosystem` `windows`, `device`, `lib`; `scheme` in the header for the last two | The comparator is named and never guessed |
| `release` may be `all` | One file per device system and per library ecosystem, for example `rows/fortios-all.jsonl.gz`. Windows gets one per release: `rows/windows-server-2025.jsonl.gz`, `rows/windows-client-11-24h2.jsonl.gz` |
| `ranges` as today | PAN-OS needs one range per maintenance release: `10.2.4-h16` is fixed and `10.2.5` is not |
| `listed`: version to ids | Cisco names affected versions one by one |
| `else_unknown`: ids | A version that no entry names is unknown for these ids, not "not affected" |
| `repaired`: from, below, ids | The maker says that a version is good, from here to the end of its line or up to `below`. Only so a version gets "not affected" when the id stands in `else_unknown` |
| `unknown`: from, ids | From here to the end of the line nobody says anything. Fortinet writes the newest version of the day into its records also when it repairs nothing: "6.2 all versions" became "6.2.0 up to 6.2.12", and 6.2.13 is affected too |
| `more` in the header | Every further source of the file with feed name, address, licence and time |
| `months`: build to month, header of Windows files | Rule 2.5 for hotpatched machines |
| `day`: day to ids in a line, `days` in the header, Windows files | Only the CVE List names the release, and Microsoft's own list names the repair for other ones. A machine whose last cumulative update came out before the flaw has it. Three flaws: CVE-2017-0101, CVE-2019-1469, CVE-2020-0874. A later update proves nothing: the flaw stays unknown |
| `unless`: patch, where, from, below, ids | A repair that leaves the version as it was. The finding says "affected, unless this patch is in place" |
| `name` in the header, `line` or `from` in a line | One program with branches that do not speak for each other: Exchange, SQL Server |
| Versions may hold `(` and `)` | `15.2(7)E3` |

`defaultStatus` is turned into positive statements when the file is made. `affected` with a fixed range becomes "affected below". Absent means `unknown`: the schema of the CVE records says "If not specified, defaultStatus defaults to 'unknown'" [V https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json]. `changes` has to be sorted by the reader, the schema warns that it may not be.

| Scheme | Form | Comparison | Trap |
| --- | --- | --- | --- |
| `winbuild` | `10.0.26100.34029` | Four numbers. **Not comparable** when the first three differ | Windows 11 24H2 and Server 2025 are both 26100 |
| `mssql`, `exchange`, `sharepoint` | `15.0.4510.2`, `15.02.1748.053` | Row with the highest start that is not above the host | Leading zeros. One row per branch or cumulative update |
| `dotnetfx` | several numbers in one text | Each file against its own number | `AND` between the numbers |
| `ios`, `iosxr`, `nxos` | `15.2(7)E3` | Equality with a listed version. Order only for display | No repaired version is named anywhere in public |
| `iosxe` | `17.9.4a`, `3.16.10S` | Train, number, letter `a` to `v` | `w` to `z` and double letters are builds for one platform: only equal to themselves |
| `asa`, `ftd`, `fmc` | `9.16.4.104` = `9.16(4)104` | Train of two numbers, then two numbers | ASA builds from 120 on are hot fixes of an older build. 9.20.4.235 is affected where 9.20.4.54 is repaired |
| `ise` | `3.3 Patch 6` = `3.3.0 p6` | Release, patch | |
| `cisco` | `20.9.9.1`, `14SU1` | Equality: SD-WAN, Secure Email, Unified Communications Manager | |
| `panos` | `11.1.10-h25` | Per maintenance release | Several fixed versions in one branch |
| `fortios` | `7.6.7` | Branch, then one number. The same for twelve more products of Fortinet | Special builds: same version, other build |
| `junos`, `junos-evo` | `23.4R2-S8.13`, `15.1X49-D100` | Branch, `R`, `S`, build | With several ends in one entry a service release repairs its own `R` only |
| `netscaler` | `14.1-73.64` | Branch first | FIPS and NDcPP builds have a second line |
| `bigip` | `17.5.1.11` plus hotfix list | Branch of two numbers | 296 open ends: only an engineering hotfix fixes it, and the version does not show it |
| `vsphere` | `8.0.3-24674464` | Build inside a release | The records say `8.0 U3b`. Up to 6.7 the machine tells no update: 6.7 U3 is `6.7.0`. A `6.7.3` put together from the name is no version, because it would sort above every repair |
| `eos` | `4.32.2F`, `4.30.9M` | Four numbers over all trains | |
| `gaia` | `R81.20 Take 99` | Release, take | The take is the repair, the release stays |
| `sonicos` | `7.0.1-5035`, `6.5.4.14-109n`, `6.5.4.4-44v-21-1452` | Per generation and per kind of machine | Hardware and virtual machines have numbers of their own |
| `sma100`, `sma1000` | `10.2.1.13-72sv`, `12.4.3-03245` | Three numbers are the line | The short version says nothing |
| `ivanti` | `22.7R2.14`, `25.1.3.0`, `12.5.0.1` | Branch of two numbers | A repair of EPMM can be a file that leaves the version |
| `routeros`, `aoscx`, `synology`, `qnap` | N 6.2, O H | own rule each, not built | `build 20260507` |
| `freebsd` | `15.1-RELEASE-p8`, `1.2_3,1` | epoch, version, revision | Installed and running kernel differ |
| `dotted`, `dotted1`, `early2` | programs, `8.5.16`, `3.0.0-rc1` | Numbers between dots. The number in the name says how many places name a branch. In `early2` an early release stands before the finished one | What has another word behind it (`canary`, `dev`, `1.0rc1`) is no version |
| `zimbra`, `drupal`, `nagiosxi` | `9.0.0-P41`, `7.98` and `10.2.5`, `5.7.5` and `2026R2.1.1` | As the maker counts | Drupal 7 has two numbers and no branches. Nagios XI counted years up to 2014R2.7, then came 5R1.0 to 5.11.3, and since 2024 it counts years again |
| `jenkins` | `2.440`, `2.440.1` | The weekly and the long term releases are two lines that are never compared | 2.46.2 is repaired, and the later 2.50 is not |
| `semver`, `pep440`, `maven`, `gem` | libraries | the specification of the ecosystem | Not built. The rows about libraries use `early2`, and what it cannot read is unknown |

**The order of the statements about one version** [D], the first one that fits counts:

1. A range or a listed version that holds it: **affected**, whatever else is said.
2. `repaired` that holds it: **good**.
3. `unknown`, `else_unknown` or `undetermined`: **unknown**.
4. The flaw says nothing about the branch of the version. **Good** when the branch is newer than every affected one, else **unknown**. For the lists of Cisco, which have no order, always unknown.
5. The version stands between the last affected and the first repaired one of its branch, or in front of the first repaired one with nothing else said, or behind the end of what is called good: **unknown**. Every other version: **good**.

Rule 4 is the one that matters most. A maker stops to look at a branch when its support ends, and a record then says nothing about it. "The unnamed versions are good" does not mean this branch. Broadcom writes that products past their end "are not evaluated", and ESXi 6.7 has CVE-2025-22226. Palo Alto writes of PAN-OS 11.0 and older for CVE-2025-0108 that they are "presumed to be affected". Until 2026-12-26 the rows called NetScaler 13.0 good for CVE-2025-5777, vCenter 6.7 for CVE-2024-38812 and Junos 21.3 for CVE-2025-21590. About 234,000 pairs of flaw and version went from "not affected" to "unknown".

What a branch is stands in the scheme (`Scheme.train`, `branch()` in `provaforge/cvelist/schemes.py`). `judge()` in `provaforge/cvelist/devices.py` is the reference for the engine, and `tests/test_cvelist.py` holds it at every bound. The engine has the same rule in `internal/makers` and the same schemes in `internal/scheme`. `python -m provaforge.cvelist vectors` asks the reference about every bound of every file, one below, one above, a branch from before the first and one from behind the last, and texts that are no version. The engine gave the same answer to all 94,147 questions about the 78 files of 2026-12-26 (`internal/makers/testdata/judge.json` has some of them and of those about programs and libraries, 11,986 about 89 files, for every run of the tests).

A comparator answers below, equal, above or **not comparable**. The last one gives `version_unknown`. Each scheme is tested for order (never both a<b and b<a, no circles) and against every record of the CVE List. The share that it can read is written down, and a new release may not lower it.

### 2.5 Where a build comes from

The rule of SPEC 5.2 stays: "affected" needs less, "not affected" needs evidence.

| Family | Build of the release | Not of the release |
| --- | --- | --- |
| New rpm families | Vendor text and mark, measured in O A: `AlmaLinux` with `el9_9`, `SUSE LLC` and `openSUSE`, `Oracle America`, `Amazon Linux` with `amzn2023` | As today: foreign or open |
| Proxmox | Packages of Debian with Debian's version | Packages of Proxmox (`+pve`, own vendor): `version_unknown` until a row speaks about them. The kernel `proxmox-kernel-*` is named as a kernel of another vendor. Today such a host looks like a container (LIMITS 7.5), stage 0 repairs that |
| OPNsense, pfSense, TrueNAS | Rows of the maker's own version | Rows of FreeBSD and Debian are **not** used for the base: these makers patch on their own [D] |
| Windows | The build is one of the monthly builds in `months` | A build between two of them: preview, out-of-band or hotpatch. The started kernel decides. See below |
| Devices | Version and build that the maker published | Special builds and FIPS lines: `version_unknown` |

**Windows between two monthly builds** [D, replaces rule 4.3 in W]. Two kinds of machines have such a build. One with a **hotpatch** lacks some repairs of its month: 63 of 690 for Server 2025 in November came only with the full update [M, W 4.3]. One with an **update outside of the cycle** or a preview has everything: "OOB updates are always cumulative", and previews are "optional, cumulative" [V https://learn.microsoft.com/en-us/windows/deployment/update/release-cycle]. The number in the registry does not tell them apart. **The kernel that was started does.**

| Fact | Source |
| --- | --- |
| A hotpatch never replaces the kernel file, also not at a restart: "we always load the base binary and apply the "current" hotpatch to it" | An author of Microsoft's post, [V https://techcommunity.microsoft.com/blog/windowsosplatform/hotpatching-on-windows/2959541, comment of 2021-11-28]. It corrects a comment there that says otherwise |
| The packages agree: in the file lists of five hotpatches there is no `ntoskrnl.exe`. Three bring a kernel, as `ntkrnlmp_hotpatch.exe` | [M] |
| The registry keeps the number of the hotpatch "even after a restart" | [V https://techcommunity.microsoft.com/blog/windows-itpro-blog/hotpatch-for-client-frequently-asked-questions/4413582] |
| The kernel of a full update never has a higher number than the update: 0 of 205 file lists of seven build lines (November 2024 to December 2026: 115 monthly updates, 62 outside of the cycle, 28 previews). It often has a lower one, by 1 to 26: in 31 of the 115 monthly ones and 45 of the 90 others | [M] |
| Every monthly update brings a kernel that is newer than the monthly update before it: 112 of the 112 whose month before is in our rows | [M] |
| 24H2, 25H2 and 26H2 "share a common core operating system with an identical set of system files". So the registry says 26300, and the kernel, the store, `LCUVer` and the log say 26100. The number of the update is the same. Likewise 19041 for Windows 10 21H2 and 22H2, and 22621 for 23H2 [M, file lists]. Server 2025 has the line 26100 too, and numbers of its own | [V https://support.microsoft.com/help/5121794], and the first real machine |
| A checkpoint is "just another monthly cumulative update that informs how subsequent updates are built". Nothing changes for this rule | [V https://learn.microsoft.com/en-us/windows/deployment/update/catalog-checkpoint-cumulative-updates] |

**So a started kernel with the number n proves that a full update with the number n or a higher one was started. Everything up to the last monthly build at or below n is there in full.** That is a lower end, never an upper one. It needs the kernel file too: the newest entry of the log can be from an older start, when the log takes no new ones, and the update can be gone since. A file with the number n or a higher one shows that it is not. Let `m` be the first monthly build that is not below the registry:

| Release | Build that repairs the CVE | Answer |
| --- | --- | --- |
| Cannot have a hotpatch (Server 2016, 2019, 2022 outside of Azure, Windows 10, 11 before 24H2), or the registry has a monthly build, or the registry has the same number as the started kernel | any | the number of the registry decides |
| All others (Server 2022 Azure Edition, Server 2025, Windows 11 24H2 and later) | after `m` | `exposed`: a whole month is missing |
| same | `m`, or anything else above the registry | `version_unknown`: the hotpatch of that month has a lower number |
| same | at or below the last monthly build that was started in full | repaired, with the restart rule |
| same | at or below the last quarter build (January, April, July, October) | repaired, with the restart rule, unless the started kernel is too old for that build (below). A machine must be "on the latest baseline release version" to get hotpatches. One that is not "will receive both the latest baseline update (restart required) and the latest hotpatch update", so the number can be there before the baseline was started [V https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates] |
| same | between these and the registry | `version_unknown` |

On a hotpatched machine the started kernel stays at the last baseline, so everything after it stays open as before. Unplanned baselines, as in June and September 2026, now count, because the kernel shows them. The months come from the CVE List alone: the month of a build is the one in which most of its CVEs were published. In all 16 hotpatch months of 2026 the hotpatch build lies between the monthly build before it and that of its own month [M, V https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info].

**What counts when the witnesses disagree or were refused** (`internal/windows/weigh.go`) [D]. No witness can turn "affected" into something better.

| Seen | What follows |
| --- | --- |
| Started kernel below the registry, kernel file the same as the started one | Normal, and **no sign of a restart**: the last update brought no new kernel, or it is a hotpatch |
| Kernel file and started kernel differ | A restart is missing, or the log has no entry about the last start. Nothing is "not affected", whatever the signs say |
| Started kernel not newer than the monthly build **before** the last one that the machine must have | That update was probably never started. The same, and what lies between the started kernel and the registry is `version_unknown` |
| Started kernel above the registry | One of the two is wrong. The started kernel does not count |
| `LCUVer` or the newest rollup of the store below the registry | What lies between them is `version_unknown`: an update that failed late can leave a number that is too high (W 4.4). Microsoft describes neither value, so they only make the answer more careful. The lower number can be a hotpatch too, on an older baseline than the one before the registry. So every one of the numbers has to speak for a repair |
| Either of them above the registry | Nothing. The lower number counts |
| Started kernel has no monthly number (its update has a slightly higher one, or it is a preview) | Counts only when the kernel file has the same number. Nobody has seen the log of a hotpatched machine (W7), and the file is what a hotpatch leaves alone |
| Started kernel refused, missing or of another build line | Only the last quarter build counts in full, as before |
| Kernel file refused, of another release, or older than the started kernel | The started kernel does not count |
| Store refused | It takes no part |
| `LCUVer` refused or missing | It takes no part in "repaired". Nothing is "not affected": an update that failed late can leave a number that is too high, and then nobody contradicts it. The store cannot confirm the number, because it also names updates that failed |
| Signs of a restart refused | Nothing is "not affected" |

**What stays open on a machine with every update** (x64, rows of 2026-12-25, the last update came outside of the cycle) [M, `TestOpenAnswersOfAnUpdatedMachine`]:

| Release | Before | Now | What is left |
| --- | --- | --- | --- |
| Windows 11 26H2, 25H2, 26H1 | 1,330, 1,331, 1,330 | 5, 6, 3 | Records without a usable build |
| Windows 11 24H2 | 1,336 | 11 | The same, and 1 that needs a setting |
| Server 2025 | 1,393 | 9 | same |
| Server 2022 Azure Edition | 1,299 | 9 | same |
| Server 2022, 23H2, Windows 11 23H2 | 9, 4, 6 | unchanged | same |
| Windows 11 22H2, 21H2, Windows 10 22H2, 21H2 | 9, 38, 10, 218 | unchanged | same |
| Server 2016, 2019 | 1,222, 1,287 | unchanged | Old records, see below |
| Windows 10 1607, 1809 | 1,411, 1,396 | unchanged | same |

With the monthly update alone the numbers of "now" were right before, too. Three cases stay large. **A real hotpatch**: everything since the last baseline is open, until W7 or an answer of Microsoft. **A monthly update whose kernel has a lower number, and another update on top of it**: that one month is open, 690 to 748 answers for December, unless it is a quarter month. **An ordinary account that may not read the log**: as before.

**Old records as one line** [proposal, not built]. Of the open answers of Server 2016 and 2019, 1,216 and 1,282 are CVEs up to 2021. Their records say `publication` or nothing in the place of the build, and the first usable build is from March 2021. Proposal:

1. The report shows one line for them: "1,183 CVEs up to 2021 name Windows Server 2016 and no build that repairs them. They were not decided." The list opens on demand, and the JSON report has the ids in one field.
2. No year stands in the code. In the line goes a CVE without a build whose year is not after that of the first month in the file, and that is not on the list of attacked flaws.
3. Those on the list of attacked flaws stay findings of their own: 33 for Server 2016 and 36 for 2019. So do the few newer ones (5 and 4).
4. The line never counts as clean, never closes an older finding, and stands in `cves_undetermined` with its full number.
5. No sentence says that a later monthly update has these repairs, although it is likely: the record does not say it, and some of them need a setting.

**"Not affected" on Windows also needs:** no restart due, and a component that the build speaks for. .NET, Office, SQL Server, Exchange, Edge, Defender, the recovery image and Secure Boot each have a state of their own (W 4.2). Test W5 has to show whether the build number changes before or after the restart. The first real machine proves nothing about that: it was only seen after its restart. **Until W5 is answered for a release, no result about that release says "not affected".** The answer of one release does not count for another. Up to the started kernel the question of W5 does not matter, because its number shows the restart. That could become a second way to "not affected", but only when W5 has shown that the log still names the old kernel before the restart, and only when the entry of the log is from the last start: `update.started_at` has to fit `update.last_boot`, and the facts do not hold the first one yet.

**How it was tried** (`internal/windows/history_test.go`). Invented machines of every release install, restart, get hotpatches, take updates back, have updates that fail late, and lose their log or the end of it. After each step the answers are compared with what the machine really has, for every open question of W5 and W7: when the number and the file change, whether the signs are right, whether the log names the hotpatch. With `PROVASET_WINDOWS_ROWS` the same runs with the months of the real rows. No repair that is missing was called "not affected". One case stays where the numbers speak for a repair that is missing: an update that failed late, and `LCUVer` was refused. It is held back.

### 2.6 End of support

The table `platforms` of SPEC 7.2 gets the new systems. It has no SUSE, openSUSE, Azure Linux, Amazon, Oracle, Fedora, Windows or device today. Dates come from endoflife.date (MIT, `https://endoflife.date/api/v1/products/`) and each line carries the address of the maker. It has no Synology, QNAP, iDRAC or iLO: those lines are typed by a person. When only a banner gave the version, the finding is `potential`.

### 2.7 Verdicts

The seven verdicts stay. New are values of `confidence`, and one kind of finding, `weakness`, for things that are seen and have no CVE (`NET-TLS10`, `NET-REDIS-OPEN`).

| What is known | Verdict | `confidence` | Can it clear a finding? |
| --- | --- | --- | --- |
| Address only | none. Asset "found, not known" | | no |
| Kind and model, no version | none. The page says "version not known, log in to know" | | no |
| Banner names a version and a distribution, not the package | one line `version_unknown` for the program, not 40 findings | `remote_banner` | no |
| Banner names a version, no distribution | `potential` | `remote_banner` | no |
| Banner names the exact package: `OpenSSH_9.2p1 Debian-2+deb12u3` | `potential`, from the rows of that release | `remote_package` | no |
| Behaviour was seen: TLS 1.0 accepted, Redis answered without a password | `exposed`, kind `weakness` | `remote_observed` | only the same check, with a proper answer |
| Exact build from the maker's own interface, certificate not approved | `potential` | `remote_build` | no |
| The same, a person has approved the certificate | as ring 4: `exposed` or not affected | `vendor_api` | yes, for that product |
| Login over SSH, WinRM, API | as today | `local` | yes |
| Agent or recorded document | as today, with its age. Older than 7 days: "not checked" | `local` | yes, when newer than the finding |
| Package list of a cloud provider | `potential` | `inventory` | no |
| Library in a folder, no process uses it | `potential` | `library_on_disk` | no |
| Imported list of the customer | none by itself | `imported` | no |

- For one product the answer of ring 4 replaces that of ring 3. Weaknesses stay beside it, because only the outside shows what can be reached. They name the engine and network that saw it.
- **A device that only a banner describes is never clean.** Its page says which ring it reached.
- A Cisco version that no record names is `version_unknown`, with the sentence "Cisco lists affected versions only".
- "Not exposed" on Windows and on devices follows LIMITS 5: only after the lab gate, never from a workaround text alone.

## 3. Access and trust

### 3.1 Credentials, and what a hostile device learns from them

Assume that any address can be a trap: a device that somebody has taken over, or a machine that waits for the scanner to log in.

| Kind | For | What the other side sees | Can it use that elsewhere? | Rules |
| --- | --- | --- | --- | --- |
| **SSH key** (exists). Add RSA 3072 and ECDSA P-256 | Unix, Windows, network systems | User name, public key, one signature | **No.** The signature covers the session identifier [V https://www.rfc-editor.org/rfc/rfc4252.txt section 7] | Never agent forwarding. The key opens only the scan account |
| **SSH certificate** (later) | Many Unix machines | The same, and the names in the certificate | No | Valid for minutes, `source-address` and `force-command` in it [V https://man.openbsd.org/ssh-keygen.1], `TrustedUserCAKeys` on the machine [V https://man.openbsd.org/sshd_config.5]. The signing key opens every machine: own key store first |
| **Client certificate** | Databases, Kubernetes, WinRM, vCenter | Certificate and one signature | No, it covers this handshake [V https://www.rfc-editor.org/rfc/rfc8446.txt section 4.4.3] | One per purpose, with an end date |
| **Kerberos keytab** | WinRM, Active Directory, SQL Server | A ticket for this one service | Only the holder of that service's own key can read it | AES only, no delegation, name from the approved asset and never from an answer of the device. **The keytab itself is worth a password**: an account that can only read |
| **Token** (API key) | FortiOS, Proxmox, OPNsense, TrueNAS, Elasticsearch | **The token** | **Yes** | Sent only after a person approved the certificate. One token per device, never one for many. Bound to the scanner's address where the maker can do it, end date, read-only role |
| **SNMPv3 user** | Printers, switches, small devices | A checksum made with a key for this one device | Not the key of others. A short password can be found by trying: RFC 3414 warns of "brute force attacks" [V https://www.rfc-editor.org/rfc/rfc3414.txt section 11.2] | `authPriv`, SHA-2, AES. The console makes both secrets, 32 random characters. The `snmpEngineID` is approved like a host key |
| **Password** | Only this list: Redfish without a directory, Ivanti, QNAP, ONVIF, vCenter and databases without certificates. The product owner agreed on 2026-12-25 to a stored password for gateways and boxes that offer nothing safer (`docs/ATTACKED_FIRST.md` 1.4). A new name on this list needs proof that no key, certificate or token works there | **The password** | **Yes** | See below |
| **Cloud role** | AWS, Azure, Google | A token that ends soon | Only until it ends | No secret is stored. External ID on AWS |
| **Agent key** | Agent, remote engine | Public key and one signature | No | Made on the machine, never leaves it |

Never: a password for SSH (decision C5), an enable password, NTLM, a domain administrator, SNMP v1 or v2c, IPMI, `LocalAccountTokenFilterPolicy`, a key in `administrators_authorized_keys` on Windows.

**A stored password** needs all of these: an admin has switched the kind on. The device is on the list above. The certificate is approved. The console made the password, at least 24 characters, another one for each device. One attempt per scan, and after one refusal nobody uses it again until a person looks. The dashboard says how many passwords are stored and why.

**All kinds** use the envelope encryption of CONSOLE 5 and carry `allowed_networks`, `allowed_platforms`, `expires_at` and `last_used`. The engine refuses to use a credential for an identity that nobody approved, for another platform, or outside of its networks.

**Identity of a device.** What SSH host keys have today, every way gets: the console fetches the certificate (hash of the public key), shows it next to the way to read it on the device, a person approves, and a change raises an alert. Because certificates are renewed, a second form is allowed: "issued by this authority, for this name". A network approves many at once, with every fingerprint visible.

**Order of preference** when a platform offers several: ask what the machine already has (package manager, provider's list), then a key or certificate, then a short-lived token, then Kerberos, then an API key, then the agent, then a password.

### 3.2 Threats per way in

| Way | If the console is stolen | If the device is hostile | What keeps it small |
| --- | --- | --- | --- |
| SSH, standard account | Reads what every user of the machine can read | Sends wrong facts, attacks our parsers | `restrict`, no sudo, size limits, unknown instead of empty |
| Windows, forced program | Gets one JSON document of the machine, nothing else, if W3 holds | The same | `ForceCommand` **and** `PermitTTY no`: the first is "Enforced only on non-PTY sessions" [V https://github.com/PowerShell/Win32-OpenSSH/wiki/sshd_config] |
| Network system, SSH | Reads configuration without secrets, if the role is right | Prompt or pager tricks us into typing | Closed table, end when the prompt changes, no line is ever built from an answer |
| Token, password | Same rights as the scanner until somebody revokes it | Gets the secret | Approved certificate, one per device, source address |
| SNMPv3 | Reads model, addresses, neighbour tables | Tries to find the password offline | 32 random characters, view limited to named trees |
| Agent | **Nothing on the machines**: the console holds no key to them. It can ask for more facts of the catalogue | A taken machine can lie about itself, not about others | Questions are checked by the agent against its own catalogue |
| WinRM with JEA | Calls one function with a fixed list of facts | A ticket for itself | Role has one function. On controllers `RunAsVirtualAccountGroups`, else the virtual account is in Domain Admins (W 2.3) |
| Database | Reads settings by name | Gets a password if one was used | Own role per product (O C), read-only session, five seconds per statement |
| Cloud | Lists machines and packages until the role is removed | | Own small policy, not `SecurityAudit` (O F) |
| Remote engine | The credentials of its zone while a scan runs | As above | Section 3.6 |

### 3.3 Smallest right and first questions, stages 1 to 14

| Platform | Account | Asks | To be proven first |
| --- | --- | --- | --- |
| New Linux families | The SSH account of today | The same `rpm` query. SUSE also `/etc/products.d/*.prod` [A]. Amazon, Oracle, Fedora: `dnf -C updateinfo --list --security --with-cve` [V https://dnf.readthedocs.io/en/latest/command_ref.html] | Whether an ordinary account may read the cache. "No cache" is unknown, never clean |
| Windows Server 2019 and later, Windows 10 1809 and later | Local account without any group, key in its own file below `%programdata%\ssh`, `Match User` block (built: `Prepare-ProvasetTarget.ps1`, reasons in `docs/research/platforms/windows-ssh.md`) | One word, `facts-` and 32 digits that are new each time. The program answers with the document of the SYSTEM task and with nothing else | W2 to W4 |
| VMware ESXi, vCenter | none for the version: `RetrieveServiceContent` needs `System.Anonymous` [V https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html, M with `vcsim`]. Later role Read Only | `about`: name, version, build | Real ESXi. Never ask to switch on SSH there |
| Proxmox VE | The SSH account of today. Later a token with role `PVEAuditor` [V https://pve.proxmox.com/pve-docs/pveum.1.html] | `dpkg`, files as on Debian | One machine |
| OPNsense | Own user with an API key and only the privilege for the firmware page [V https://docs.opnsense.org/development/how-tos/api.html] | `GET /api/core/firmware/info` | Name of the privilege |
| VyOS | SSH key. Not the HTTP API: its key can also reboot (N 3) | `show version`, `show configuration commands \| strip-private` [V https://docs.vyos.io/en/rolling/cli.html] | Whether a role without `configure` exists |
| FortiOS | SSH key or a REST token bound to the scanner's address, own profile with read rights, `cli-diagnose` off [V https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/813125/public-key-ssh-access] | `get system status`, `/api/v2/monitor/system/status` [A] | Whether `exec` works, answer to `--More--` |
| NetScaler | SSH key, own command policy. The built-in `read-only` can not show the running configuration (N 3) | `show ns version`, `show ns feature`, `show vpn vserver` | The policy text |
| PAN-OS | SSH key, role `superreader`. The account still needs a fallback: a long random password that nobody stores (N 3) | `show system info`, `set cli pager off`, single XPaths | Rights on XPaths |
| Cisco IOS, IOS XE | SSH key per user. Level 1 for the version, own level with `show running-config view full` for settings [N, S] | `show version`, `show ip http server status`, `show control-plane host open-ports` [A] | Everything, on CML-Free |
| Cisco ASA | SSH key, level 5 with `privilege show` (N 3) | `show version`, `show running-config webvpn` [A] | same |
| SNMPv3 | One user, `authPriv`, view on `system`, ENTITY-MIB, and on switches the neighbour and bridge tables (X 3.2) | GET, GETNEXT, GETBULK only | Rate that small devices bear |

A read-only right is not always enough and not always harmless. The built-in group `read` of MikroTik holds `reboot` and `sensitive` [V https://manual.mikrotik.com/docs/authentication-authorization-accounting/user/], `network-operator` of NX-OS can not read the configuration. So Provaset ships its own recipe per platform: commands to set up, to check, and to remove the account. The access check says in plain words what is missing.

**Safety of the device source**, each with a test: one session per device, one login attempt. Never `configure`, `debug`, `copy`, `write`, `request`, `execute`, `show tech-support`. A pager is answered with a space, never switched off for all users. The session ends when a configuration prompt appears. Old encryption is a switch per device, off by default, and becomes a finding.

### 3.4 Proof that we only read

A platform is called "supported" when all three proofs exist. Until then the pages say "not proven on a device".

| Family | 1. Everything that is sent is on a list | 2. The account can not do more | 3. Nothing has changed |
| --- | --- | --- | --- |
| Unix | Argv list, compared with a recording | No sudo, `restrict`, no shell trick | Files newer than the start of the scan: only logs |
| Windows | The word `facts-...`, compared by a test with what a fake machine received | W3, done behind OpenSSH on Linux, open on Windows: other command, `ssh -tt`, sftp, port forward in both directions, variables, password, a key signed by an authority are refused. W4: script, task and file can not be changed | Files, services and tasks before and after. Expected are the traces of Windows itself: event log and module cache of PowerShell, `CBS.log` |
| Network system | Command table, compared with what a fake device received | `configure`, a reboot and a user change are refused on a snapshot | Text of the configuration before and after, and the device's own change log |
| API | Method and path of each call | A writing call with our token is refused | Audit log of the system |
| SNMP | No code for SET in the program | SET with the account is refused | |
| Database | List of statements | Creating a table and changing a setting are refused | |
| Agent | List of messages in both directions | The sending half can not read a protected file. The reading half has no network | As Unix and Windows |
| Outside | Record of every packet in the lab, compared with the allowed list. Port 9100 gets no byte | | The "glass device" of X 10 survives |

### 3.5 The agent

For laptops, domain controllers, old Windows, and networks that let nobody in. It collects with the code of the scanner and the same fact catalogue. **It never judges and holds no detections**: it sends facts, the console decides.

| Half | Runs as | May | May not |
| --- | --- | --- | --- |
| **Reader** | Windows: scheduled task as SYSTEM. Linux: a timer as root with only `CAP_DAC_READ_SEARCH` ("Bypass file read permission checks" [V https://man7.org/linux/man-pages/man7/capabilities.7.html]), `PrivateNetwork=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes` [V https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html] | Read the closed catalogue, write one file | Use the network, take anything but a list of fact names |
| **Sender** | Windows: virtual account `NT SERVICE\<name>`, "No password management is required" [V https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts]. Linux: an account of its own | Read that file, open one TLS connection to the console | Read anything else of the machine |

This is the split that the Windows set-up over SSH uses already (task and file), so stage 9 builds half of the agent. To see which program another account runs, Linux may also need `CAP_SYS_PTRACE` [A]. That is a strong right: off by default, and `instances` says what is missing.

**Connection.** Outgoing TLS 1.3 on 443 or a port of choice, the agent proves itself with its key, the console with a key pinned at installation. A listener of its own, which has no pages and no login. The agent asks, the console answers with: facts wanted, collect now or at a time, next contact, newest version. **There is no message that carries a command, a path or a script**, and the agent checks each fact name against its own catalogue.

**Joining.** The console makes a token for one machine, or for a number of machines from named networks, valid for at most 24 hours. The key is made on the machine. A person approves, one by one or in bulk. The same key from a machine with another id means a copied disk: both wait for a person.

**Freshness.** Rising number and time in every document. An older one is refused. After 7 days without contact: "not checked".

**Updates.** Signed with a key that is not the content key and never lies on the console. Rules from The Update Framework: threshold of keys, an offline root, protection against rollback and freeze [V https://raw.githubusercontent.com/theupdateframework/specification/master/tuf-spec.md]. Rings chosen by the customer, off until he switches them on, back to the version before when the new one does not report. On Windows also a signature that Windows checks.

**Load.** Low priority, a random minute, limits on time, memory (200 MB) and document (16 MB).

| Risk | Answer |
| --- | --- |
| Our code runs with high rights on every machine | Reader without network and without input. Small. Fuzzed. A person can read the first Windows version, it is a script |
| The update channel is attacked | Own keys, threshold, rings, off by default, a drill before the first customer |
| A stolen console asks for facts of all machines | Only what the catalogue has. Secrets are never in it |
| A flaw in the listener | It is reachable from many machines: own process, own limits, only two message kinds |
| Protection software stops it | Signed files, documented paths, no hiding |
| It stays behind | One command removes both halves, and the console shows the machine as "agent gone" |

**First a script, then a program** [D]. Stage 8 writes the Windows reader for PowerShell 5.1, because a customer can read it. Stage 18 replaces it by the Go program. Both have to give the same document on the same machine, and that is the test.

### 3.6 Scan engines for other networks

The job queue is the seam (CONSOLE C4). An engine is the same container with the role `engine`: it joins like an agent, calls home, gets jobs for its named network, scans, sends facts and sightings back.

- It gets the credentials of a job when the job starts, encrypted for its key, keeps them in memory and forgets them after it.
- Its own configuration lists the networks it may reach. The console can not widen that list.
- Host and engine role never run in one process.
- Side effect that matters: hostile answers are then parsed away from the key store. For this reason the engine on the console's own machine can become a process of its own too (SECURITY 6).

### 3.7 Rules for the outside view

- Three profiles: `lists only` (sends nothing), `careful` (default for a new network and every unknown or small device: 20 new connections a second for the run, one at a time per host), `normal` (200 a second, 50 through a firewall, at most two at a time per host). Numbers X 3.4 [A, confirm in the first large test].
- Kind first, questions later. An open port of the industrial list (X 4.3) ends the contact at once.
- No IPv6 sweep of any size. IPv6 addresses come from router tables, DNS, DHCP, cloud lists and logins.
- Stop for a host after three errors. Stop for a network when more than 10% of the hosts that answered are silent. One switch ends everything in 5 seconds.
- Never: default passwords, a second try, the community `public`, a fragment, a false sender, exploit code, a byte to 9100 or 515, reading what lies behind an open door.
- **As built in stage 3** (`internal/outside/sweep`): `careful` tries at most 15 ports in this order: 502, 102, 44818, 4840 (controllers), 631, 9100 (printers), 554, 5060, then 22, 443, 80, 23, 445 with 135, 3389, 8443. Once the kind is known, the rest of the list is left out: a printer gets no web question, and 9100 is not even opened when 631 is. `normal` begins the same way and tries 52 more ports only on what was recognised as a server or computer. Finding out that something is a controller therefore costs a ping and one connection, or up to four when it does not answer pings. Whoever does not want even that writes `lists-only`.
- "Three errors" means three in a row. A firewall that swallows what is closed looks the same, so the search asks once whether the device still answers and goes on when it does. At the end of each contact it asks once more, and that is how a device that fell silent is noticed.
- No UDP packet is sent for the table of neighbours: the ping and the connection make the kernel ask already.
- A greeting gets five seconds in all, also from a device that says one letter now and then. Each address gets other data in its ping, so that a device can not answer for its neighbours.
- The first and the last address of a network are no devices. In the own segment it is known which ones these are. Beyond a router they are those of the part that a person named, and when that part is smaller than a /24 they are counted as left out.
- `lists-only` holds for every connection of the console, also for scans that a person starts. It wins over a network inside of it.
- In a Docker bridge network the scanner sees only the bridge. It needs `network_mode: host` on Linux or an engine in the segment. The search then runs in a container of its own: no extra right is needed for ping, TCP and MAC addresses [M, X 3.1]. Where the host does not allow ping sockets, the page says so and TCP is used.

## 4. Data and rights

**Since 2026-12-26 the colours are information and decide nothing** (the owner's decision in 1.4). They are a reading of the published words by people and agents who are not lawyers. **Green**: the text allows use in a product for sale. **Yellow**: no text, or one that does not fit. **Red**: the text forbids it.

### 4.1 Who says what is fixed

| Vendor or system | Colour | Starts now with | Can be connected next |
| --- | --- | --- | --- |
| **CVE List, all vendors** | Green: "perpetual, worldwide, non-exclusive, no-charge, royalty-free ... sublicense, and distribute" [V https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/views/Legal/TermsOfUse.vue]. Keep MITRE's notice | Windows, network systems, storage, controllers, cameras, browsers | |
| CISA KEV | Green, CC0 [N] | as today | |
| AlmaLinux, Rocky | Green, MIT and BSD (O A) | OSV files | Rocky: the sentence is about the distribution, ask for one about the data |
| SUSE, openSUSE | Green, CC-BY-4.0 with attribution (O A) | The OVAL files, once a day, with open flaws. The records of updates at OSV fill what they lack | |
| Azure Linux | Green, MIT (O A) | OSV files | |
| Software outside of packages | Green, Apache 2.0 (Bitnami data, O I) | 251 programs, 8,742 CVEs | |
| Libraries | Green, CC-BY 4.0 (GitHub, PyPI, Go databases, O I) | npm, PyPI, Maven, Go, NuGet | |
| FreeBSD | Green, notice kept (O B) | VuXML | |
| .NET | Green, MIT (W 1.3) | `releases.json` of `dotnet/core` | |
| **Microsoft** | Own terms, see the note above | Monthly documents, release health, hotpatch notes and build tables, with the CVE List as the second source. Rows about Windows, Exchange, SQL Server, SharePoint, Office, .NET (`docs/research/platforms/microsoft.md`) | A fact with the versions of these products (stage 15) |
| **Cisco** | CVE List: green, without fixed versions. CSAF: yellow. openVuln: yellow, only for software that may "work, communicate, or interact with Cisco products or services" (N 6.1) | CVE List and CSAF (4.1a). "Listed is affected, not listed is unknown" | openVuln, with a key |
| Palo Alto | CVE List: green. Own site: **red**, "any commercial purpose" (N 6.1) | CVE List and the records on its own site (4.1a) | |
| Fortinet, Juniper, Arista, F5, NetScaler, VMware, Ivanti, Check Point, Aruba, MikroTik | CVE List: green. Own files: yellow (N 6.1) | CVE List, and Fortinet's notices (4.1a). Check Point and SonicWall write sentences: a rule for each form | Aruba |
| Synology, QNAP, Dell iDRAC, Axis | CVE List: green. The newest 12 records of each have a clear end (O H) | CVE List | |
| Amazon Linux | Yellow, tends to red: no "commercial use" of the site and no "derivative use" (O A) | Rows of our own for 2023. For Amazon Linux 2 the answer of the machine's own `yum` | Flaws without an update |
| Oracle Linux, Fedora, Photon | Yellow, no grant found (O A) | Oracle, Fedora: the same way. Photon: nothing | Own rows |
| IBM AIX | Yellow (O B) | nothing | One letter |
| Xen | Yellow, no versions (N 6.1) | nothing | |
| Debian | Yellow, no licence stated (LIMITS 3) | in use | |
| Ubuntu, Alpine | Green with a duty: share alike, own files (LIMITS 3) | as today | |
| NVD | Green, notice (X 6.3) | Second source of ranges, only where the maker's record has none, marked as such | |
| endoflife.date, IANA, Wikidata | Green, MIT and CC0 (X 5.1) | End of support, port and maker names | |
| IEEE list of card makers | Yellow (X 5.1) | Own small table from our lab | The list |
| Collections of other scanners | **No**, also where their licence would allow it. Clean room | Own recordings | |

### 4.1a What the makers say themselves (2026-12-26)

Each address was asked by a program without a login. "Beyond" means: what the CVE List does not say. Numbers are measured on every document that was read. Code: `provaforge/advisories`, commands in `pipeline/README.md`.

| Maker | Form for a program | Beyond the CVE List | How far it can be believed | Connected |
| --- | --- | --- | --- | --- |
| **Cisco** | CSAF, 2,902 documents, `changes.csv`. CVRF for older ones. openVuln answers 403 without a key | The affected releases of the flaws of 2016 to 2018, whose records say only "Cisco IOS". For ASA, FTD, FMC and ISE a table with the first fixed release | Neither list is complete: of 109,590 pairs of flaw and release, 15,351 stand only at Cisco and 9,711 only in the CVE List. So both count, and a release that nobody names is unknown. 850 repairs from tables are believed, 46 are not, because a list calls the same release affected. A train with "Migrate to a fixed release", and what stands in front of the first fixed release of a train, is affected. Two tables without the name of their flaw are not used | yes |
| **Fortinet** | CVRF per notice, CSAF since about 2022. No list of them: the numbers come from the CVE records. A page for people with a table, read for the notices about attacked flaws | First good version per branch. "All versions" and "Not affected" of a branch. Ranges of the notices from before 2021 | More than the CVE List: in 477 of 24,282 pairs of flaw and version the record says good and Fortinet says affected. In 16 it is the other way round | yes |
| **Palo Alto** | The CVE record of each notice on its own site. CSAF too | Repairs for more maintenance releases, versions of old notices | Its own records are newer: in 78 of 2,695 pairs of flaw and version they call a hotfix good that the CVE List still calls affected, and in 16 it is the other way round. They write ranges in forms of their own ("10.2.0" without an end is the whole branch), and one entry can contradict itself: then the version is affected. Branches without repairs ("PAN-OS 11.0 (EoL)") stand in the solution only. A notice about several flaws has a number of its own in `changes.csv`, and the records of its flaws have to be named with `--first`: CVE-2024-0012 was missed for that reason. **Its CSAF is broken** in 463 of 570 documents and is not used | records yes, CSAF no |
| **SonicWall** | One answer with all 229 notices, no key | A pattern of the affected versions per platform, in 70 notices | The most exact of all. The rows were held against the patterns on 11,546 pairs without one contradiction. A notice about several flaws has one pattern for all: not used | yes |
| **F5** | The release notes of the newest release of each branch, eight pages of 1 to 9 MB. The notices need a browser | The release with the repair: 1,142 flaws. The records of flaws that were repaired in a hurry name a hotfix or nothing (CVE-2023-46747) | It ends 68 ranges that had no end. A flaw with several pieces is repaired when the branch has all of them. The newest release of each branch is a list kept by hand: until somebody adds the next one, its repairs are not known and the finding stays | yes, `f5.py` |
| **Citrix** | A page for each bulletin at `support.citrix.com/external/article/` | "12.1 and 13.0 are now End Of Life and are vulnerable" | Prose | typed |
| **VMware, Broadcom** | None (403, and a table that needs a browser). virten.net keeps two lists of releases. About 90 advisories from before 2024 and the release notes open | Name of an update to build: `8.0 U3b` is 24262322 | All 11 lines that were typed from the maker's release notes and that the list has are the same there. U3m was missing and is typed. A record can name a first repair that was not the whole one, and the advisory was corrected later: CVE-2020-3992, CVE-2024-38812 | the lists, and corrections are typed |
| Juniper, Ivanti, Check Point | None without a login or a browser | The sentence and the solution of Juniper's records differ from the fields in 28 of some 6,000 branches | For Citrix, Ivanti and F5 the NVD names versions of 20 attacked flaws. It is believed for "affected" and never for "good" | CVE List, NVD |
| HPE Aruba | CSAF, 119 documents, first good versions in the tree | Workarounds | Not measured against the CVE List | no, no attacked flaw |
| NVIDIA | CSAF, CVE records and text in one archive at GitHub | Drivers and boards | Not measured | no, no attacked flaw |
| Synology | RSS, and a page per notice with a table: "DSM 7.2.2, 7.2.2-72806-1 or above" | First good build per line | One page read | no |
| Zyxel, D-Link, MikroTik, QNAP, Sophos | Pages for people. Sophos has an RSS feed with CVE numbers | Models and firmware. D-Link says per model that no repair will come | Text and tables of many forms | no |
| Printers: HP, Canon, Xerox, Konica Minolta, Lexmark, Ricoh, Brother | None found. HP's page needs a browser, Brother refuses a program (403), the addresses tried at Lexmark and Ricoh do not exist | | | CVE List |
| Cameras: Axis, Dahua, Hikvision | None found. Hikvision asks a puzzle first, so it is left alone | | | CVE List |
| **CISA, industrial and medical** | CSAF, 4,066 documents in one archive | Makers without documents of their own | Of 44,361 statements that a maker makes too, 41,650 name the same versions. In 624 CISA still says "every version" where the maker has a repair, and a few of its ranges have lost the last affected version. The maker stands | yes |
| **Siemens, Schneider, ABB, SICK, 31 makers at CERT@VDE** | CSAF, 898, 300, 105, 78 and 523 documents | Order numbers, "no repair planned", ranges | 95 to 99% of the versions are read, 83% at ABB. The rest are conditions such as a serial number and give "unknown" | yes |

**A correction beside the record.** `pipeline/provaforge/data/device_typed.yaml` holds what a page says and no record. `record: is wrong` takes the place of the record, `record: stands` adds branches to one that is right about the rest, `record: fills` adds affected versions that the record, the notice and the NVD all leave out and calls none good, and an empty `affected` says that the system has the flaw and no version is known: the answer is "unknown" and not silence.

**What it changed.** Of the 131 attacked flaws of the first nine systems the prepared rows answered 59, now 123. Of all 495 attacked flaws of devices it was 59 and is 216, because 31 more systems have rows. The scanner loads these rows since 2026-12-26. No way in asks a device yet: section 5.5.

The eight that stay open: CVE-2004-1464, CVE-2008-4128 and CVE-2014-2120 (nobody names a version), CVE-2017-6739, CVE-2018-0179 and CVE-2018-0180 (Cisco's document names none), CVE-2019-19781 (the NVD names whole branches, the repaired builds included), CVE-2020-3952 (holds only for machines that were upgraded from 6.5 or older).

**When two sources disagree** (from random samples of 25 statements for each source, 2026-12-26):

| Between | Who counts | Why |
| --- | --- | --- |
| Affected and good, whoever says it | Affected | A wrong "not affected" is the worst error |
| The CVE record of a maker and the NVD | The maker | In every contradiction about Junos, NetScaler and ESXi the NVD had read "before X" as "up to X", or had put the number of a bulletin into the order of the releases |
| A repair that the maker names, and an older sentence | The repair | |
| Palo Alto's own site and its record in the CVE List | Its site | It is newer |
| The fields of a Fortinet record and the sentence in it | Affected, from both | For CVE-2024-32123 only the sentence names FortiAnalyzer 6.0 and older |
| Fortinet's "X.Y all versions: not affected" and silence | The words | A branch that is named is good, one that is not named is unknown |
| The page of Apache httpd and its CVE record (CVE-2026-57941: from 2.4.17, from 2.4.0) | Both, so the versions between are unknown | |
| Release health and Microsoft's documents | Release health, for the number of a build | See 4.2, rule 5 |
| CISA and a maker of industrial devices | The maker | CISA still says "every version" where a repair exists |
| Atlassian's interface and its CVE record | The record, where the interface is silent | For CVE-2026-21589 the interface names only the last flawed version of each line, and the record says "all other versions" |

**Products with similar names** are other products: NetScaler Console, the browser extension of FortiPAM, FortiAnalyzer-BigData, the client programs of BIG-IP. A record about one of them says nothing about the other, not even "good".

### 4.2 Rules for rows from the CVE List

1. Only the part written by the maker itself (`cna` container, its own short name). Records that others wrote about a product are named in the change report.
2. A version that the scheme can not read, holds a character outside printable ASCII, or belongs to another build line becomes `undetermined`. It is not dropped: a dropped row would look like "no statement". [D, against W 1.1]
3. **A rare bound is not believed.** A monthly build of Windows closes dozens to hundreds of CVEs. A bound that only one to three CVEs name is a correction outside of the cycle, a stand-alone update, a hotpatch build or a mistake. Measured on the Microsoft records, 11 Windows products from Server 2016 and Windows 10 21H2 on: 487 bounds, 48 of them rare, 64 of 55,353 pairs of CVE and product [M]. These become `undetermined` until a person has looked at the 48.

   Why it matters: CVE-2026-50507 (BitLocker) gives Server 2025 the bound `10.0.26100.8655`. That is the June build of Windows 11. The June build of the server is 32995. Its first three numbers fit, so the check in W 1.1 lets it pass, and a server with the build of January 2026 would count as repaired.
   A bound from a later month than a higher one that more CVEs name is not believed either, however many CVEs name it.
4. Other traps in the same 55,353 pairs [M]: 1,084 times the word `publication` in the place of a build (Server 2016, 2019), 222 bounds of another build line (mostly Windows 10 21H2 with 19043 or 19041), 2 with invisible characters. Lines that share their updates (19041 to 19045) get a small table that a person confirms.
5. One feed decides per file. A second source only writes differences into the change report. **Except for Microsoft, since 2026-12-26:** its monthly documents and the CVE List share a database and its mistakes, and release health is written apart from them. So release health says which number is a build, and of two builds the later one counts. That settles the 45 rare bounds of rule 3 without a person: 37 get a build, 7 are packages that no build shows, and 1 is a mistake of Microsoft and stays open. 12,592 old statements get a build.
6. Release gate as in COVERAGE 1, with limits of its own for each vendor. The share of unreadable versions may not rise.
7. The whole list is one download of `codeload.github.com/CVEProject/cvelistV5` and is read as a stream, 453,996 files on 2026-12-25 [M]. Since 2026-12-26 it is read like that once a month, and each night only the records that `cves/deltaLog.json` names (`provaforge/gather/cvelist.py`). Of 454,213 records 41,389 can say something to a reader. They are kept with a title for each other flaw, 42 MB in all, and the rows made from them are the same bytes as those from the whole list. LIMITS 7.5 says that the list could not be read because the build environment refuses its host. This address works. Titles and severities that are missing today for one CVE in five can come from the same run.

### 4.3 Letters

The owner decides whether to send them. No stage waits for an answer. Plain words, no name of a person in the drafts. Put your name and company in the place of `[...]`. Do not send customer data with them.

**To Microsoft** (Microsoft Security Response Center, the contact named in its CSAF files)

> Subject: May a commercial product use your update data?
>
> Hello, we build Provaset, a product for sale that shows companies which updates are missing on their own Windows machines. Today we use only the public CVE List. It does not tell which KB repairs a flaw, whether a hotpatch contains the repair, or which update replaces another. Your monthly documents do.
>
> 1. May we store these fields and give them to paying customers inside our data files: CVE number, product, KB number, fixed build, kind of update (cumulative or hotpatch), restart needed, replaced KB?
> 2. Is the answer the same for the CVRF service (api.msrc.microsoft.com/cvrf/v3.0) and the CSAF files (msrc.microsoft.com/csaf)? We found no terms at either address. Do the "Microsoft APIs Terms of Use" apply to them?
> 3. May we do the same with the tables of builds and dates on the Windows release health pages, and with the page on security updates for Microsoft 365 Apps?
> 4. Which words do you want to see as the source?
> 5. May we test a product for sale on the evaluation versions of Windows Server and Windows 11 Enterprise?
>
> We do not copy your descriptions, and we link to your page for every flaw. Thank you, [name, company]

**To Cisco** (Cisco PSIRT, openVuln API)

> Subject: May a vulnerability scanner use openVuln and your CSAF files?
>
> Hello, we build Provaset, a product for sale. It logs in to the Cisco devices of a customer with an account that can only read, takes the software version, and tells the customer whether it needs an update. Your records in the CVE List name affected versions and no fixed ones.
>
> 1. Your API licence allows software that works with Cisco products. Does a scanner like ours count?
> 2. May we ask the API once a day and give the result, version to advisory to first fixed version, to our customers inside our data files?
> 3. If not: may a customer enter an own key, and the product asks for that customer only?
> 4. May we take CVE number, product, affected and fixed versions from your CSAF files for the same purpose?
> 5. May we use CML-Free to test that our product reads the version correctly, and keep the output of these test devices as test data?
>
> Thank you, [name, company]

**To Amazon, Oracle, IBM, Broadcom (Photon) and Debian** (one letter each, fill in the data)

> Subject: May a commercial product use [updateinfo.xml of Amazon Linux 2 and 2023 / the OVAL files of Oracle Linux / the FLRT list / the Photon OVAL files / the data of the security tracker]?
>
> Hello, we build a product for sale that tells customers which security updates are missing on their own machines. From the data named above we would take only: package name, fixed version, CVE number and advisory number. No descriptions. We would pass it on inside our data files, name you as the source, and link to your page.
>
> May we? If so, under which terms, and which words do you want to see? If not, is there another way, for example a paid licence?
>
> Thank you, [name, company]

**To the makers of test images** (Fortinet, NetScaler, Palo Alto, F5, Broadcom, Arista)

> Subject: Testing our product on your [trial image]
>
> Hello, we build a security scanner for sale. We want to check that it reads the version of [product] correctly and changes nothing. May we use [trial image] for this, and keep the output of version commands from this test device, with invented passwords, as test data of our product? Do you have a partner programme for this?
>
> Thank you, [name, company]

**To the IEEE Registration Authority**

> Subject: Shipping the public listing of MAC address blocks
>
> Hello, may a commercial product contain a copy of the public listings (MA-L, MA-M, MA-S), number and organisation name only, updated monthly? If not, may the product download the list at the customer's site from standards-oui.ieee.org?
>
> Thank you, [name, company]

## 5. Order of work

An agent day is a size: one building agent for 8 hours, test runs included, and a second agent that tries to break the result. The four research files counted several parts twice (reader for the CVE List four times, agent and engine twice, cloud lists twice, SNMP three times) and used different scales. The sizes below are one common estimate, plus or minus half. After stages 1 and 3 they are corrected with what was measured.

Each stage ends with its tests, the changed contract, the page in the manual and the lines of `docs/VM_TESTING.md` that a person can try. It is useful without the next one.

### 5.1 First block: stages 0 to 14

| # | Stage | Size | What is built | Proven by | Needs |
| --- | --- | --- | --- | --- | --- |
| 0 | **Repairs and shared words** | 0.5 | Port 2222 out of the default list, named "EtherNet/IP or SSH" (IANA assigns it to EtherNet/IP I/O [V https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv]). Greeting is read before the first command. A host whose only kernel is of another kind says so. Words of 2.7 and `not_applicable` in the schemas | Tests for each. A fake switch gets no Unix command | |
| 1 | **More Linux families** | 1.5 | AlmaLinux, Rocky, SUSE, openSUSE, Azure Linux: readers, vendor marks, SUSE products and modules, end of support. `kernel-default` as a kernel image: `internal/kernels` does not know it, so a SUSE host would have no kernel answer. Try of `dnf -C updateinfo` for Amazon, Oracle, Fedora | Official image of each release, old and updated: our list against the answer of the machine's own package manager. No wrong "not affected" | VMs 2 |
| 2 | **Servers outside of packages** (built 2026-12-26 for 66 programs: `internal/collect/programs.go`. Open: BIOS and processor flaws) | 1 | Ranges of the CVE List and typed lines for programs of a closed table. Model, BIOS version and processor flaws from `/sys` | Ten programs, old and new. Nothing reported for a package of the distribution | |
| 3 | **Finding devices** (built, without pages) | 3 | Ping, neighbour table, TCP, three profiles, stop rules, times, named networks, random order | A lab with an open host, a silent one, a free address, the glass device, a listener on 9100, an industrial port. Record of all packets equals the allowed list. A /24 in 2 minutes. Stop in 5 seconds | |
| 4 | **One device, several views** | 3 | Asset, access, sighting, joining, migration, list import, page "found, not known" | 10,000 invented histories with known truth: no wrong join. A copy of an existing console keeps every machine and finding | |
| 5 | **Recognising** (part one built: rules, recorder, table of kinds, 12 products) | 3 | Signed recognition rules, recorder, table of kinds, first 20 products | Each rule on versions its author did not see and on all other recordings: no wrong name | |
| 6 | **True statements from outside** | 3 | Exact packages from SSH, BIND and MariaDB banners. TLS and SSH parameters, certificates, CVE-2023-48795. `weakness` | One container per setting, the weak and the good one. The banner answer against the login answer of the same machine | |
| | **First large test** (5.3) | | | | VMs 1 to 3 |
| 7 | **One reader for the CVE List** (built: `pipeline/provaforge/cvelist`, 40 systems and the makers' own notices, with the loader and the comparators in the engine: `internal/makers`, `internal/scheme`. Open: rows about storage systems, and the ways in of section 5.5) | 3 | Rows, schemes, `listed`, rules 4.2, release gate for Windows and nine device systems | Every record of the list. The fixed cases: Server 2025 against client rows, CVE-2026-50507, `publication`, invisible characters, `changes` out of order | The reader and its tests: nothing. Question 1 of 1.4 before any Windows file goes into `content/` or an index, also a test index |
| 8 | **Windows: facts and verdicts** (built without a Windows machine: `internal/document`, `internal/windows`, `scripts/windows`. Since 2026-12-26 with rows from the index. Open: W1 and W5) | 3 | Document source, `facts:` targets, recorder and reader for PowerShell 5.1, rules for hotpatch, restart, end of support | Replay of recorded and altered answers on Linux. Static check against the profiles of Server 2012 R2, 2016, 2019 and Windows 10. Planted passwords never come out | Question 1, VM 4, W1 |
| 9 | **Windows over OpenSSH** (built 2026-12-26 without a Windows machine: `internal/collect/windows.go`, `internal/document/machine.go`, `scripts/windows/Prepare-ProvasetTarget.ps1`. Open: W2 to W4) | 2.5 | Forced program, SYSTEM task, script to set up, check and remove, console page | W2 to W6 on the owner's machine | VM 4 |
| 10 | **Base for network systems** (built 2026-12-26, the scanner side: `internal/device`, `internal/snmp`, `docs/DEVICES.md`. Open: the console pages of 5.6, `devconf`, a real device) | 3 | Device source, API source, new credential kinds with approval of certificates, `device`, `devconf`, proof of completeness | A hostile fake device: endless output, pager, changed prompt, secrets with markers in every field, slow bytes, control characters | |
| 11 | **First systems in the lab** (vSphere and VyOS done with `vcsim` and the image of VyOS 1.3. Open: Proxmox, OPNsense) | 1.5 | vSphere version without a login, Proxmox, OPNsense, VyOS | `vcsim` container, VyOS container from its free image [A], two VMs | VMs 5, 6 |
| 12 | **FortiOS and NetScaler** | 1.5 | Both with version, first settings, account recipe | Section 3.4 on both | VMs 7, 8 |
| 13 | **PAN-OS, Cisco IOS, IOS XE, ASA** | 2 | Same | Same | VMs 9, 10 |
| 14 | **SNMPv3** (the version of 34 systems is built, `internal/snmp`. Open: tables for finding devices) | 2.5 | Own user per device group, system and inventory, neighbour, switch and LLDP tables as a source for stage 3 | `snmpd` container with own tables, a responder that lies | |
| | **Second large test** | | | | VMs 1 to 10 |
| | Sum | 34 | | | |

Stages 1 and 2, 3 to 6, 7 to 9, and 10 to 14 are four lines that can run side by side after stage 0. Two agents never change `schema/` or `internal/model` at the same time. When only one line runs, the order is the one of the table. Stages 0, 2, 3, 4, 5 and 10, the reader of stage 7 and the first part of 11 need no machine from the owner.

What stages 7 to 13 open up: 7,608 CVEs of Windows (W 1.1), 2,120 of the first network systems with 129 entries of the KEV list (N 7).

**Built on 2026-12-25: stage 1, and from stage 0 the greeting and the kernel remark.** What came out different from the plan:

- Rocky Linux is read from the advisories in its repositories and not from OSV. The OSV records lack advisories: on three official images `dnf` offered updates for 43 flaws that no record had.
- AlmaLinux is read from `errata.full.json`. Its OSV records are made from that file and leave out the source and the module of a package.
- `dnf -C updateinfo` works for an ordinary account on Amazon Linux 2023 and Oracle Linux 9, and it makes a directory below `/var/tmp`. Provaset writes nothing to a machine, so it reads the files that `dnf` reads (`internal/advice`). The answer is the same.
- Since 2026-12-26 Amazon Linux 2023 has rows of our own. They name the same 366 flaws on that image, and none after the update.
- Amazon Linux 2023 holds its repositories at the installed release. `dnf` on the image of August 2024 names no flaw, and 366 after `echo latest > /etc/dnf/vars/releasever`. The report says at which release a machine is held.
- No page of Microsoft was found that names the last day of Azure Linux 3. The table of releases has no entry for it.
- The greeting: a server that calls itself a Cisco device, a Windows machine or one of some twenty others ends the scan before the login (`internal/collect/greeting.go`). FortiOS says random letters and is not recognised by them.

- The rows of 29 releases take 104 MB unpacked. Loading them needs about 440 MB of memory, on top of the 190 MB for the 12 releases before (LIMITS 7.5). The console should load only the platforms that it has met before these rows go to customers.

**Our list against the package manager of the machine, 2026-12-25** (`lab/families/compare.py`, official images, each before and after all updates). After the updates the package manager offered nothing. What the scanner still had is open flaws, old kernels that stay on the disk, and on SLES 15 SP6 updates that the free repository of the image does not have, most of them for subscribers only.

| Image | Offered | Also ours | Not ours | Why not |
| --- | --- | --- | --- | --- |
| AlmaLinux 8.6, 9.2, 9 of November, 10.0 | 363, 455, 89, 335 | all | 0 | |
| AlmaLinux 9.2 with old modules, servers and a kernel, scanned as a disk | 800 | all | 0 | |
| Rocky Linux 8.6, 9.2, 10 | 445, 439, 76 | all | 0 | |
| Azure Linux 3 of July 2024 (change logs) | 257 | 253 | 4 | One is "version unknown". CVE-2024-20696 in libarchive is missing in Microsoft's data. One is about later versions, one has no CVE record |
| Azure Linux 2 of March 2024 (change logs) | 61 | 55 | 6 | Five are missing in Microsoft's data, one is a writing mistake |
| Amazon Linux 2023 of August 2024, 2 | 366, 1 | all | 0 | |
| Oracle Linux 8.6, 9, 10 | 450, 7, 4 | all | 0 | |
| Fedora 44, 45 | 57, 53 | all | 0 | |

"Change logs": the images of SLES, Tumbleweed and Azure Linux have no advisories in their repositories. There a CVE counts that the change log of a package names after the update and did not name before. **What is missing in Microsoft's data gives no answer at all here, and no "not affected".** Not compared: any running kernel, which needs a machine.

**SUSE and openSUSE, 2026-12-26, with the OVAL files and the records of updates at OSV.** The images of SLES 15 SP7, 16.0 and 16.1 and of Leap are old ones of the same releases. "Silent" means that the change log of a package names a CVE, and SUSE says nothing about it for this system. The report is silent then too and does not call it "not affected". In brackets: with the records alone, as on the day before.

| Image | Named by SUSE | Also ours | Not ours | Why not | Open after all updates |
| --- | --- | --- | --- | --- | --- |
| openSUSE Leap 16.0, 16.1 | 281, 106 | all | 0 | | 90, 99 (0, 0) |
| openSUSE Leap 15.6, newest image | 131 | all | 0 | | not tried again |
| Tumbleweed of 20 December (change logs) | 20 | all | 0 | | 0: SUSE names no open flaw there |
| SLES 16.0, 16.1 (change logs) | 265, 88 | all | 0 | | 88, 88 (0, 0) |
| SLES 16.1, a test version of January 2026 (change logs) | 243 | all (126) | 0 | | 88 (0) |
| SLES 15 SP7 (change logs) | 365 | 358 | 7 | OpenSSL goes from 3.2.3 to 3.5.0, whose log names flaws that began after 3.2.3, by OpenSSL's CVE records too. SUSE says "not affected" | 62 (0) |
| SLES 15 SP6 (change logs) | 77 | all | 0 | | 360 (253). About 250 have an update, nearly all of them for subscribers |
| SLES 12 SP5 of December 2019 against the newest image (change logs) | 261 | 239 | 22 | All in curl, which goes from 7.60 to 8. 19 are "not affected" by SUSE, and by curl's own list they began after 7.60 or are not in it. 3 are silent: one began in 7.62, two are not in that list | not tried |
| SL Micro 6.0, 6.1, 6.2 against the newest images, with a kernel, by their package lists (change logs) | 8,690, 6,855, 6,440 | 8,645, 6,782, 6,431 (8,597, 6,721, 6,406) | 45, 73, 9 | Silent, most in the kernel, grub, SQLite and Kerberos. One in Kerberos is "not affected" by SUSE and by Debian | 3,353, 3,323, 3,486, all but about 150 in the kernel |
| SL Micro 6.1, a test version of 2024 (change logs) | 7,511 | 7,007 (6,962) | 504 | 234 silent. **270 are wrongly "not affected"**: the builds of that test version have higher numbers than those of the release | |

Not tried again with the new rows: Leap 16.0 with old servers and a kernel, scanned as a disk (with the records alone all of 7,980 but three writing mistakes of SUSE), because the build machine had no disk left. Not compared: SLED and SLES for SAP, whose rows come from the same files, and SLE Micro 5.5. Its public image calls itself `sle-micro-rancher`, and the scanner says that it has no data for that.

### 5.2 Second block

| # | Stage | Size | Notes, proof |
| --- | --- | --- | --- |
| 15 | Windows products: SQL Server, Exchange, SharePoint, .NET, Office LTSC, browsers and other programs (built 2026-12-26 on written answers: `internal/document/programs.go`. Open: test W6) | 3 | W 5. The table of names is checked by a person |
| 16 | Windows settings, first eight: CVE-2013-3900, CVE-2023-24932, CVE-2017-8563 (built in `internal/windows/settings.go`, not tried on a real machine), then WSUS, DNS, HTTP.sys, Spooler, SMBv1 | 2.5 | W 6. The first three stay open after the update until a setting is made, so a version check alone is wrong. Dossier and lab gate as in COVERAGE 4 |
| 17 | Agent: joining, connection, Linux | 3 | 3.5. Copied disk, replayed document, wrong console, offline for a week |
| 18 | Agent: Windows, laptops, controllers | 3 | Same document as the script of stage 8 |
| 19 | Agent: signed updates | 2 | Rollback, freeze, one lost key, broken version |
| 20 | Scan engines for other networks | 3 | 3.6. A stolen engine reaches one zone |
| 21 | WinRM, part 1: the client | 3 | Go has no finished client for JEA (W 2.3). Own code for the few messages, fuzzed |
| 22 | WinRM, part 2: JEA endpoint, gMSA, Active Directory facts and machine list | 3 | W9 and a domain. Escape attempts against the one function |
| 23 | Databases: PostgreSQL, MariaDB, MySQL, Redis, MongoDB, SQL Server, Elasticsearch | 2.5 | O C. Fields by name: `CONFIG GET *` of Redis returns passwords in clear text [M] |
| 24 | Open services from outside: twelve checks | 2.5 | X 6.2. Each product once open and once safe |
| 25 | SMB, RDP and SQL Server greetings, multicast questions | 3 | X 4.1. Shows the Windows build, never the monthly update |
| 26 | Container images and registries | 1 | An unpacked image is read today |
| 27 | Libraries: npm, PyPI, Maven, Composer (built 2026-12-26 for 63 of them: `internal/collect/libraries.go`), Go, NuGet | 3 | O I. `parts` and `library_on_disk`. Files of a distribution package are judged by the distribution only |
| 28 | Kubernetes and AWS | 2 | O E, F. A finding belongs to the image digest and lists its places |
| 29 | Azure, Google, vCenter and NetBox lists | 2 | |
| 30 | DHCP and DNS lists | 1.5 | X 3.2 |
| 31 | NAS, management boards, printers, cameras, power supplies | 3 | O D, G, H. Recorded answers of real devices |
| 32 | Junos, EOS, BIG-IP, NX-OS, FTD | 2 | N. Arista has a container |
| 33 | MikroTik, Aruba, Ivanti, Check Point, Hyper-V, pfSense | 2 | N |
| 34 | FreeBSD, macOS | 2 | O B |
| | Sum | 49 | |

**On request, without a place in the order:** capture files and mirror ports (8.5), 40 more recognised products (6), offline Windows images (3), industrial questions one device at a time (3), IOS XR, SonicWall, WatchGuard, UniFi, Nutanix, Xen (1.9), SSH certificates (1), Solaris, AIX (1.5), Oracle Database (0.6), Docker hosts through the agent (0.6), OpenBSD, Arch, OpenWrt (1.3), own rows for Amazon, Oracle, Fedora, Photon after an answer (0.6). **Not planned:** WMI and SMB with a stored administrator, SNMP v1 and v2c, IPMI.

### 5.3 What you provide

Rules of `docs/VM_TESTING.md` section 1 hold: two network adapters (NAT and host-only), never "bridged", a snapshot before each step, nothing real on these machines.

| No. | Machine | Where from | Account at the maker | For stage |
| --- | --- | --- | --- | --- |
| 1 | Debian 12.5 and Rocky Linux 9 (targets A and B, you have the guide already) | VM_TESTING 1.2 | no | 1, 6 |
| 2 | openSUSE Leap 16.0 and AlmaLinux 8 | free download | no | 1 |
| 3 | Ubuntu 24.04 with a web server and Redis without a password, and one free address | free | no | 3 to 6 |
| 4 | **Your own Windows PC**, then **Windows Server 2022** rented by the hour, then Server 2025 the same way. No evaluation copy, see below | `docs/WINDOWS_OWN_PC.md`, `docs/WINDOWS_RENTED.md` | Amazon, for the rented one | 8, 9 |
| 5 | Proxmox VE | free ISO | no [A] | 11 |
| 6 | OPNsense, 2 GB memory [A] | free image | no [A] | 11 |
| 7 | FortiGate-VM, permanent trial: 1 processor, 2 GB, one per account (N 8) | Fortinet | yes | 12 |
| 8 | NetScaler VPX Express: no licence file, no end (N 8) | NetScaler | yes [A] | 12 |
| 9 | PAN-OS VM-Series, 30 days. **Ask for it when stage 13 begins**, the clock runs | Palo Alto | yes | 13 |
| 10 | CML-Free with IOL and ASAv. Needs a computer that allows virtual machines inside a virtual machine | Cisco | yes | 13 |
| 11 | VMware ESXi 8.0 Update 3e, free edition, same need | Broadcom | yes | 11, when you can |
| 12 | FreeBSD 15.1, TrueNAS, one machine with k3s, one with three databases | free | no | 23, 28, 31, 34 |
| 13 | One printer, one camera, one switch, one storage box, one server with iDRAC or iLO, for an hour each | lent | | 5, 14, 31 |
| 14 | Test accounts at AWS, Azure, Google with one small machine each. A Mac or rented Mac time | | yes | 28, 29, 34 |

**May the free and trial images be used to develop a product for sale?** For Windows Server 2022 the published terms tend to say no: versions for a limited use not "for commercial, non-profit, or revenue-generating activities" (section 3.l, source and ways with clearer rights: `docs/WINDOWS_TESTING.md` part 5). It is a reading and no legal advice. So the Windows round uses a rented server, whose terms do not exclude a business use (`docs/WINDOWS_RENTED.md` part 3), and your own PC. Nobody has read the terms of the other makers. The letters of 4.3 ask. Until the answers you can look at these images, and recordings from them stay out of the product.

**First large test**, results written down before the run: VMs 1 to 3 in one network with one free address. Expected: all machines found with the right kind, nothing on the free address, the exact OpenSSH package of Debian named from outside, the same findings with a login and more, Redis reported as "seen", and no change on any machine.

### 5.4 Bringing facts back without secrets

**Rule 1.** From a **test device** with invented passwords we may keep raw text. From a **real device** only finished facts leave it.
**Rule 2.** Never copy a configuration, a "tech support" file or a backup into a chat, a ticket or a mail.

| System | What you run | Exists |
| --- | --- | --- |
| Linux | On the scanner machine: `scripts/scan-ssh.sh --facts ADDRESS`, then `scripts/collect-results.sh --note "what you did"`. It packs one file, leaves keys out, searches the rest for secrets and asks before it writes | yes |
| Windows | On the Windows machine: `scripts/windows/Record-Provaset.ps1`, as `docs/WINDOWS_TESTING.md` says. On a private PC only with `-Test W1-own-pc`, which leaves out what tells about the person (`docs/WINDOWS_OWN_PC.md`). It writes one readable file, `provaset-facts-<test>-<account>.json` | yes, never run on Windows. The commands below ask the most important things by hand |
| Network system | On the scanner machine: `scripts/record-device.sh PLATFORM ADDRESS`. It uses the same closed table as the scanner | stage 10 |

How the two new recorders work, and what the tests check:

1. Before the run, on a test device: put the invented word `PVS-MARKER-7431` into every password, key and community field.
2. The recorder asks only what the scanner asks. It parses in memory and keeps listed fields.
3. It searches its own result for the marker and for the patterns of secrets (N 5: key blocks, `ENC`, `$9$`, `$6$`, `password 7`, addresses with a password). **One hit: it writes nothing** and names the question, never its answer.
4. It replaces serial numbers, machine names and domain names by `serial-1`, `host-1`, `domain-1`.
5. It shows the file and asks. You read it before you send it.
6. In the file: platform, version of the recorder, right of the account, time, id of each question, answer. Then nobody has to ask what was run.

**Windows today**, in PowerShell as administrator. These lines only read. We have not run them on Windows yet. They return the build, KB numbers with dates, and whether a restart is due, and no names:

```powershell
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$k | Select-Object CurrentBuildNumber, UBR, DisplayVersion, InstallationType, EditionID
Get-CimInstance Win32_QuickFixEngineering | Select-Object HotFixID, InstalledOn
(Get-Item C:\Windows\System32\ntoskrnl.exe).VersionInfo | Select-Object ProductVersion, FileMajorPart, FileBuildPart, FilePrivatePart
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
```

**The five Windows tests that decide** (all ten: W 9):

| Test | You do | It decides |
| --- | --- | --- |
| W1 | Run the recorder as administrator and as an ordinary user, also while a restart is waiting: before that nobody sees who may read the restart signs | Real answers for the replay |
| W2 | The same through SSH with the account `provaset`, once with the password and once with the key. Windows treats the two logins differently | What an ordinary account can read |
| W3 | Try to get past the forced program: another command, `ssh -tt`, sftp, a port forward, a password | **If one works, Windows over SSH stops**, and the agent comes first |
| W4 | As `provaset`, try to change the script, the task and the file | Whether the SYSTEM task is safe |
| W5 | Install a monthly update, record, restart, record. One round with W1 | Whether "not affected" may ever be said, and when, for the release of that machine |

### 5.5 How to add a way in

The rows are there and the engine can judge them. What a new way in adds is the part that reads a version from a machine or a device. Three lines built the first ones side by side and were joined on 2026-12-26: **linux** (programs and libraries outside of packages), **devices** (SNMP, HTTPS, SSH, vSphere, models without support) and **windows** (releases without support, programs, settings). A new way goes into one of them.

`schema/`, `internal/model` and the forms of SPEC 7.1 are shared. A word that is missing there is a change of its own, and never two at once.

**For all three**

1. Write the reader against the maker's own documentation or the real program. Put the address beside every path, object, field and value. Mark what nobody could check.
2. Give what you read the name that the rows have. `provaforge` writes them: the `distro` of a system, the `package` of a program.
3. Bring the version into the form of its scheme (`internal/scheme`, section 2.4). ESXi is `8.0.3-24674464`, NetScaler `13.1-59.19`. What does not fit is unknown with a reason. Never the nearest version that fits.
4. Say what you could not see with `Facts.AddUnknown`: a refused directory, a question without an answer. An empty list means that somebody looked and there is nothing.
5. `nil` and empty are two answers in `hotfixes` and `patches`: nobody looked, and none is there. Only the second one lets the engine drop the word "unless".
6. Add one line to `WAYS` in `pipeline/provaforge/attacked.py` with the Go test that shows the way, and a machine for `--prove` in `proof.py`. Then the flaws count as found, and not before.
7. Say in `docs/LIMITS.md` what was tried on the real thing and what only on written answers.

**What two lines can do to each other.** The join found these. None of them was a conflict for git:

- **One name in two files.** Chrome and Plex stand in the rows about Linux (`programs`) and in those about Windows (`windows-programs`), and each file leaves out the flaws of the other system. The engine asks a file only about its own system (`onlyOn` in `internal/rows/makers.go`), and the count does the same (`ONLY_ON` in `attacked.py`). A flaw that both systems have is written into both.
- **Two files about one program.** Confluence, Tomcat and Zimbra have a list of their maker and lines from the CVE List. The worse answer counts, so an entry that has no end by mistake accuses every new version. `python -m provaforge.cvelist vectors` does not see that. Ask both files about the newest version after a change.
- **One place for a reason.** A reader names what it could not look into, and a report joins equal reasons. A reason without the name of the program becomes one line, and one with it a line for each program.
- **A sentence for a whole file is wrong for a program in it.** Whether rows name flaws without a repair is asked for each program.
- **A flaw that is found already** can still be missing where most people have it: section 4.6 of `docs/ATTACKED_FIRST.md` names 28.

**A new scheme** goes into `pipeline/provaforge/cvelist/schemes.py` and into `internal/scheme/schemes.go`. Then make the questions again (`python -m provaforge.cvelist vectors ... --flaws 4`), and the test of `internal/makers` holds the two together.

| Line | Where it goes | What to know |
| --- | --- | --- |
| linux | An entry in `partReaders` (`internal/collect/parts.go`) with the `kind` and a function | It gets the facts with `os` and `pkg`, and `want(name)`: look only for names that rows speak about. A file of a package gets `package`, and the rows of the distribution decide. `open` is true only when a running process has the file open. `/home/demo/x` is a place and not a person: cut a home directory to `~`. Rows about programs come from `provaforge lists rows` and from `python -m provaforge.programs rows`, which also makes those about libraries (`maven`, `npm`, `pypi`, `composer`). A new program is one entry in `internal/collect/programtable.go` with the address or the image where its file was seen, one in `pipeline/provaforge/programs/table.yaml` and one in `machine.py` beside it. A test holds the three together |
| devices | An entry in `ways` (`internal/device/device.go`): how the target begins, `Check`, `Read` | `Facts.SetDevice` fills `os` and `device`. `approved` is true only when a person approved the certificate, the host key or the SNMP engine. Without it nothing is cleared, and the engine sees to that. `Read` fails when it has no version and gives no reason. Models without support go into `content/retired.json`, ended releases into `content/platforms.json`, both with `attacked` |
| windows | `content/platforms.json` for ended releases, `$PvsPrograms` in the recorder with a line in `internal/document/programs.go` for a program (built on 2026-12-26, `docs/research/platforms/windows-programs.md`) | `parts` of a recorded file work like those of a Linux host: kind `windows-program`, `instance` for the branch of .NET Framework. A part can name its KB numbers through `winupdate.kb`. "Not affected" stays held back for each release until W5 has run (`windows.Proven`). A release that is listed there needs the date of its test |

What a reader found is judged by one path, `internal/scan/judged.go`, and no way in has to write a verdict.

### 5.6 What the console pages need for devices

The scanner side is built (2026-12-26, `docs/DEVICES.md`). Nothing of it can be reached from the console yet. This is the list for whoever builds the pages.

**What the engine offers.** `scan.Options.Devices` is a function: a target goes in, a `device.Access` comes out. It holds the approved identity and the secrets of this one device. The program reads it from `devices.yaml`. The console answers it from its own database. `scan.Options.DeviceRefused` is called with the target when a device refused a login. `device.Options.Dial` lets the console open the connection itself, so that its rules about networks hold here too. `device.CheckTarget` says in words what is wrong with a target.

**1. Add a device.** Name or address, and the kind from a closed list. The page writes the target: `api+vsphere`, `snmp`, `api+epmm`, `api+fmc`, `ssh+<kind>`, `upnp`. It says what each one needs, and offers SNMPv3 before the command line, and a password only for the two kinds that take one.

**2. Approve the identity.** A first scan without an approval ends with `device.IdentityError`. Its field `Shown` has the identity: `sha256/...` for a certificate, the engine id as `80:00:30:44:...`, `SHA256:...` for a host key. The page shows it beside the way to read the same value on the device itself, and a person approves. Nothing is approved by itself, not even the first time.

- vSphere is the exception that needs a sentence: it is read without an approval, and every finding is "possible" until somebody approves the certificate.
- For a certificate a second form is offered: "issued by this authority for this name". It survives a renewal.
- `ErrChanged` is another identity than the approved one. That is an alert and no question to click away. Nothing is asked on this device until a person has decided. The old value and the new one stand side by side.

**3. Keep the secrets.** Four kinds: an SNMPv3 user with two secrets, a key for the command line, a password. The console makes the two secrets of SNMP (32 random characters each) and the password (at least 24), and shows them once for typing them into the device. They are never shown again. A password belongs to one device: the page refuses a second one, as `device.ReadAccess` does. The dashboard counts the stored passwords and names the devices.

**4. A refused login.** `ErrRefused` stops the use of this login until a person looks. The machine page says so with the time, and has one button: "I have looked, try once more". A schedule never does that.

**5. The machine page.** System, version, model, and on which way they were read (`device.read`). "Identity approved" or "not approved, so everything here is possible only". What the device did not tell stands in `unknown` with a reason, as the Take of a Check Point over SNMP: show the reason, it says which way tells more. A finding with "unless" names the repair that leaves the version as it was, and where a person can see it.

**6. No repairs any more.** `PLATFORM-EOL` for a release and `MODEL-EOL` for a model are lines of their own, without a CVE number, and they never count as found flaws. The page keeps the sentence that nobody has checked the flaws that name the model.

**7. Words.** "Not proven on a device" stands beside each kind until the three proofs of section 3.4 exist for it. Today they exist for none.

**Not built, and needed before a customer uses it:** the recipe for the account of each system, with a check that `configure`, a reboot and a new user are refused (step `ssh-2`), old encryption as a switch per device, and `allowed_networks` for a login.

### 5.7 What the console pages need for Windows

The service is built, and the pages of this branch have the smallest change that works (`internal/console/web/windows_setup.go`, the part `windows-setup` in `machine-new.html`). This is for whoever builds the pages anew.

**What the service offers.** A Windows machine is an SSH machine: `core.NewMachine` with `Kind` "ssh" and `System` "windows". Key, host key, access check, scan, schedules, lists, filters and reports need nothing of their own. `Machine.Windows()` tells the two apart. `core.WindowsSetupFor(credential, from)` gives the lines, the hash and the size of the script. `core.WindowsScript()` is the file. `core.WindowsFrom(sources)` is the address of the console when there is only one that a machine can see. `core.WindowsHostKeyCommand(type)` prints the host key on Windows. `NewAccountSetup` refuses a Windows machine, so that no page shows `sudo` there.

**1. The first step: three words and no more.** "Linux, over SSH" and "Windows, over SSH" stand side by side as the first choice, before the address. Windows has no field for the account: it is always `provaset`. Under it one quiet line: Windows 10 and 11, Windows Server 2019 and later, no domain controller.

**2. The step with the script.** Three blocks from top to bottom, each with one thing to do:
   - *Get the file.* One button with the name of the file. Under it the hash in one line, in the type for code, that can be copied. No other download on the page.
   - *Run it.* A numbered list of four lines, each with its own copy button. The first one copies the file into `C:\Program Files\ProvasetSetup`, where only administrators can change it. The last one is long: it wraps and is never cut. When the console does not know its own address, the words `ADDRESS-OF-THE-SCANNER` in that line are marked, and a field above it takes the address and puts it in. Until something stands there, the copy button of this line is off. This field is not built.
   - *What this account can do*, in two short columns, as for Linux.
   - Under the list, closed: "Check it, or take it back", with the two lines. Both compare the hash first.

**3. Waiting.** Windows may need 20 minutes. The page says so before the person starts, and it can be left. Nothing on it counts down.

**4. The host key.** The script prints `ED25519  SHA256:...` at its end. The field for the comparison takes that line as it is.

**5. The access check.** For Windows there is one source and not a list of files: "The facts that the machine has written", with their time. The states that need words of their own: nothing written yet (wait, no alarm), too old (the task does not run: nine hours for a server, 26 for a client), of another machine (a copied disk), open account (**red, and above everything else**: whoever has the key can use a command line), open rights (red: somebody who is no administrator may change what Windows starts with full rights). Today they come as one sentence of the scanner. `core.ErrorKind` has one kind for all of them, "no facts", so the page has to take the sentence.

**6. The machine page.** "Facts from 14:20, two hours old" beside the time of the scan, because they are two times. A line "Windows writes new facts every four hours and after a restart", and in its place "This machine could not read itself the last time" when the report says so. The report has the time in `incomplete`, and a field of its own for it is not built.

**7. Removing a machine.** The line with `-Undo` stands where Linux has `userdel`.

**8. Words.** "Not proven on Windows" stays beside this way until W2 to W4 are done on a real machine.

## 6. What stays impossible, or would be untrue

| Do not say | Because |
| --- | --- |
| "We find every device" | Silent devices in other segments, switched-off machines and guests with changing card addresses stay invisible without lists from switches and address servers |
| "No finding, so it is safe" | True for no ring. In rings 1 to 3 it does not even say that we looked |
| "Windows is patched", from outside | The greeting shows the build of the release and not the monthly update |
| "Not affected", for a Cisco version that no record names | Cisco lists affected versions. The list can be incomplete |
| Exact answers for hotpatched Windows and for Microsoft 365 Apps | The builds are only in Microsoft's own files. Until there is a letter: "unknown" |
| "Not affected" for Windows at all before test W5 | Perhaps the build number changes before the restart |
| Versions of all printers, cameras, phones | Many do not tell their firmware, and nobody knows how many |
| Flaws of every small maker | Without a record in the CVE List there is nothing to compare. No record is not a clean record |
| "A scan can not harm" | At least 32 CVE records describe devices that fail after a port scan, and a ping has moved a robot arm (X 7). We lower the risk, we do not remove it |
| "Works in factories and hospitals" | We only listen and read lists there. Nothing we have can show how a real controller reacts |
| "Read-only right, so nothing can leak" | Some built-in read-only roles show passwords or may restart the device |
| "The agent can not be misused" | It runs with high rights. We keep it small and without orders, that is all |
| "What the machine says is true" | A machine that somebody has taken over can lie, over SSH and through the agent |
| "Supported", without a proof on a device | Commands taken from manuals are often wrong in details. Section 3.4 decides |
| "The same as product X" | No figure exists that compares them, and nobody covers everything |
| Settings of cloud accounts | Another product. Here cloud means: find machines and read package lists |

Not testable by us at all today: AIX (needs POWER hardware), Ivanti, SonicWall and WatchGuard (no free image found), Juniper without a physical Linux machine, Windows hotpatch without an Azure account, IPv6 on the build machine.

## 7. Where the four research files disagree, and what counts

| # | Question | Files | Decision | Why |
| --- | --- | --- | --- | --- |
| 1 | Is data about Microsoft products usable? | W: green through the CVE List. O, X and LIMITS: unclear | Builds from the CVE List are green, also for SQL Server and Exchange. KB, hotpatch and Microsoft 365 stay yellow | Two different sources with two different texts. LIMITS already lists the CVE List as clear. The owner lifts the sentence, not an agent |
| 2 | Cisco, Fortinet, Palo Alto: NVD or CVE List? | X: NVD ranges. N: CVE List | CVE List first, NVD fills gaps and is marked | The maker's own record is closer. NVD has ranges for 38% of the CVEs of 2026 (X 6.3) |
| 3 | A fact `device` in the place of `os`? | N: yes. W: own ecosystem. O: product rows | `os` for every platform, `device` only adds. One file format | Otherwise evaluation, reports and console get three ways |
| 4 | `libs`, `program` or `product`? | O, W, today | One list `parts` | Several versions of one thing on one machine is the same problem everywhere |
| 5 | Hotpatch: which CVEs are unknown? | W: those above the build | Rule 2.5 by months and by the started kernel | The rule in W calls a fix of an earlier month "done" by its number, although it can be missing. It also hides a month that is missing for certain |
| 6 | Bad rows of Windows | W: drop when the build line is wrong | `undetermined`, and rare bounds as well | CVE-2026-50507 passes the check in W |
| 7 | SNMP v1 and v2c, and the names `public` and `anonymous` | N: never. X: a switch per network, recommended | Never. A device that speaks them shows it through SNMPv3, SSH or its list of settings | The product promises "no guessing". A switch weakens the sentence for little gain. If the owner wants it, it is one question with its own line in the audit log |
| 8 | Certificates that can not be verified | X: read them for recognition. SPEC 6: verified always. N: approve them | Recognition may read, sends no secret and marks the result. Login only after approval. Detections with probes stay as in SPEC 6 | Otherwise no printer and no management board can be recognised |
| 9 | Version of vCenter without a login: how sure? | N: a version answer. X: `potential` | `potential` until a person approves the certificate, then a full answer | What is missing is not the login but the proof who answered |
| 10 | Stored passwords | W: none. N, O: some | A closed list with conditions (3.1) | Some devices offer nothing else. Without the list it would spread |
| 11 | Agent as SYSTEM or with little right? | W: SYSTEM. O: root for Docker | Two halves (3.5) | Reading needs the right, sending does not |
| 12 | Script or program on Windows? | W: script is the core of the agent | Script first, Go program later, same document | The script can be read by the customer. The program can be fuzzed and signed as one file |
| 13 | Libraries now or later? | O: now | Stage 27. Servers outside of packages stay in stage 2 | Libraries bring many `potential` findings and need new parts. Servers need none and hold 47 entries of the KEV list (O 2) |
| 14 | Red Hat's open flaws for AlmaLinux and Rocky | O: as `potential` | Not shown as findings. The page gives their number and says why | The rebuilds do not promise the same state. The owner can decide otherwise |
| 15 | FreeBSD data for OPNsense, pfSense, TrueNAS CORE | O: "also the base of" | Not used for the base | These makers patch on their own |
| 16 | Ports to search | N adds 830, 8006, 8291. X wants about 60 | Lists per profile, not one list. 2222 only by choice | Small devices get few ports |
| 17 | One attempt or more after a refused login? | all: one | One per scan, then the credential rests for this device | Lockouts |
| 18 | Sizes | different scales, double counts | 34 for the first block, 49 for the second | Section 5 |

## 8. What changes in the other contracts

| File | Change | With stage |
| --- | --- | --- |
| `docs/SPEC.md` 3, 4 | Ecosystems, `not_applicable`, new facts, target forms | 0, 7, 8, 10 |
| `docs/SPEC.md` 5, 6 | `confidence`, `weakness`, Windows rule, certificates for recognition | 0, 6, 8 |
| `docs/SPEC.md` 7.1 | Bundles 1.2: `all`, `listed`, `else_unknown`, `months` (done) | 7 |
| `docs/CONSOLE.md` 4, 6, 13 | Asset, access, sighting. Steps per platform. Discovery with ping, profiles and recognition, which today says "no operating system fingerprinting": Provaset reads what a device says and still guesses nothing from packet details | 3 to 6, 9 |
| `docs/CONSOLE.md` 5 | Credential kinds, approval of certificates, listener for agents, networks marked "lists only" | 10, 17 |
| `docs/SECURITY.md` 2.7, 2.8, 6 | Tables 3.1 and 3.2, agent, engines | 9, 10, 17, 20 |
| `docs/LIMITS.md` 2, 3 | "Linux only" ends step by step. The line about Microsoft splits in two, after the owner's word. 7.5: the CVE List can be read | 1, 7, 9 |
| `docs/COVERAGE.md` 1 | Rules 4.2 | 7 |
| `docs/THIRD_PARTY.md` | No gosnmp: since 2026-12-26 an own SNMPv3 client that can only read (`internal/snmp`). `golang.org/x/sys` for the Windows program. No library for the network systems and for vSphere: a small own part is enough and keeps the closed table (N 9) | 14, 18 |
| `docs/VM_TESTING.md` | Tables 5.3 and 5.4 | each |
| `docs/research/platforms/` | The four research files go there, so that W, N, O and X can be opened | 0 |

**Size of the data.** The limits of SPEC 7.1 (64 MB for a file, 512 MB together) hold. Before stage 27 the console loads only files of platforms that it has met, because 12 releases need about 190 MB today (LIMITS 7.5).

## 9. Not verified

- Nothing here has run on Windows, on a network system, on a real switch or printer. Every [A] is open.
- The rule of 2.5 was checked against builds, dates and file lists, and against one real machine without hotpatches. Nobody has looked at a hotpatched one: that it reports the hotpatch build in `UBR`, and what its log, `LCUVer` and store say, is assumed (W7).
- Rare bounds were counted, and five of them looked at. A person has to look at all 48. The script kept at most three version entries per product and record, so the counts of 4.2 can be slightly low.
- That the log of Windows 10 and of 23H2 names the older build line, as that of 26H2 does. Both lines are accepted.
- Whether `CAP_DAC_READ_SEARCH` alone is enough for the Linux reader.
- Whether the forced program, the key file and the SYSTEM task work on Windows as they do behind OpenSSH on Linux: W3, W4. `docs/research/platforms/windows-ssh.md` marks what was read and what is assumed.
- Rates and sizes are estimates.
- The colours are no legal advice.
- `www.cisco.com/c/...`, `dev.mysql.com`, pages of Dell, HPE, Ubiquiti, Broadcom terms and parts of Oracle's site refused or gave nothing. No way around was tried.
