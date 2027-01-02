# Attacked flaws first: the build list

Written 2026-12-25 (UTC). Section 1 is for the owner and needs no technical knowledge. Everything after it is for the people and agents who build. This file orders the work of `docs/PLATFORMS.md` by the flaws that are really attacked. The reasoning per product stands in `docs/research/attacked/server.md`, `client.md` and `device.md`, the line per flaw in the three `.json` files beside them.

## 1. For the owner

### 1.1 The number

CISA, the cyber security agency of the United States, keeps a public list of flaws that criminals really use. On 2026-12-23 it had **1,867** entries, 366 of them used by ransomware groups (programs that lock all files and ask for money). These flaws matter more than the hundreds of thousands of others.

**On 2026-12-25 Provaset could find 252 of them.** We said "about 280" before. That was too high: section 2.1 says why.

**Since 2026-12-26 it can find <!-- attacked -->1058 of 1,867 attacked flaws (246 of 366 that ransomware groups use), with the content of 2026-12-26 and CISA's list of 2026-12-23<!-- /attacked -->.** The scanner was given a machine with each of these flaws and named every one.

| Where the flaws are | Found | With ransomware |
| --- | --- | --- |
| Packages of Linux distributions | 308 | 27 |
| Windows itself | 213 | 73 |
| Firewalls, gateways, switches, storage systems and VMware | 232 | 64 |
| Programs and libraries on Linux servers that no distribution packages | 212 | 43 |
| Programs on Windows, and one setting | 93 | 39 |
| **Together** | **1,058** | **246** |

**The machines and devices in this count are made by the test.** No real Windows Server, no real program on Windows and no real device was asked yet. So on Windows nothing is called "not affected". Of the programs and libraries on Linux 22 were tried as they come from their makers (`docs/LIMITS.md` 7.4b), of the devices only VyOS and simulators (`docs/DEVICES.md`).

**140 more are seen and not judged.** An old Windows, an old Office, Flash, or a router whose maker has given it up gets one line that says so, and the line names no flaw. For 82 more, 22 of them used by ransomware groups, the version data is in the scanner and nothing reads the version yet, or nobody knows whether it is read right: 49 are about programs on Windows (test W6), 27 about macOS, four about devices, and two about a server that runs on Windows only.

| After | What is built | Provaset can find | of these with ransomware | Seen, but not judged | Size so far |
| --- | --- | --- | --- | --- | --- |
| **2026-12-25** | Version data for Debian, Ubuntu, Red Hat and Alpine Linux | **253** (252, see 2.1) | 17 | 0 | |
| Steps 0 to 1 | The prepared Windows data goes into the scanner | **379** | 47 | 0 | 1.5 days |
| Step 2 | One more rule for Windows: compare the day of the last update with the day of the flaw | **468** | 90 | 0 | 2.4 days |
| Steps 3 to 7 | Business programs on Linux servers, first the ones that ransomware groups use. VMware | **599** | 136 | 61 | 6.1 days |
| Steps 8 to 13 | Firewalls, remote access gateways and other network devices, with a login that can only read | **815** | 199 | 61 | 11 days |
| Steps 14 to 18 | Exchange, backup and remote control programs on Windows | **917** | 259 | 134 | 16 days |
| Steps 19 to 23 | Building blocks inside of other programs. Mac | **1,062** | 275 | 135 | 20 days |
| Steps 24 to 33 | The rest of the programs on Linux and Windows | **1,302** | 309 | 140 | 29 days |
| Steps 34 to 42 | The rest of the devices, cameras and home routers | **1,379** | 314 | 226 | 37 days |

- **"Can find"** means: a machine with this flaw gets a line that names the flaw. It needs a login or a recorded file from the machine, and for VMware one harmless question without a login. Nothing is guessed.
- **"Seen, but not judged"** means one line for the device or program: "this gets no repairs any more, and it is on the list of attacked things". True and useful, but no statement about the single flaw. So it is counted apart.
- **"Days"** are a measure for comparing steps, 8 hours of an agent with tests and a second look. They are estimates and no dates. The calendar depends on machines, answers and approvals.
- The prepared data was expected to bring 299 more. It brings 126 that will work, all for Windows. For 59 the data is ready, but nothing can read the version of the device yet (steps 5 and 8 to 11). For 114 the data only says "nobody knows".

### 1.2 What the number does not say

- **It counts flaws and not customers.** A Flash flaw of 2012 counts as much as this month's flaw in the Windows web server. The builders' table therefore has a column with the flaws that CISA added in 2026: 383. We find 243 of them, and it was 49 on 2025-12-25.
- **The list grows,** by 45 a month since September. Who stands still falls back. The command in section 6 names each new flaw that nobody has looked at.
- **"Can find" holds for the places that the check knows.** One place is enough for the count. A flaw of Grafana is found in the package of a distribution, and not in a Grafana that somebody has unpacked on his own. Section 4.6 names more.
- The table below 1.1 is the plan of 2025-12-25, with the numbers of that day. What came of it stands in 4.6. A signed release for customers does not exist yet.
- No finding never means "safe".

### 1.3 Which ones we never will find, and why

| Flaws | What | Why |
| --- | --- | --- |
| 71 | Phones, tablets, watches and their chips | No login for a scanner, and a phone does not tell its state to a stranger. If a customer needs it: import the list of the phone management |
| 16 | Products that are dead, some for fifteen years | Whoever still has one needs a person and not a check. 6 of them were used for ransomware, four of these in one product that ended in 2021 |
| 9 | Services that run at their maker | The maker repairs them. The customer can install nothing |
| 9 | Parts inside of other devices, and controls of factories and buildings | Not visible, or never touched on purpose |
| **105** | | |

Beside them **106** wait without a date (14 with ransomware): SAP and Oracle business systems, whose makers tell only paying customers what is repaired, Windows 2008 and older, and rare devices. And for **51** the check will be built and still has to say "unknown", because no free source names the repaired version. 30 of these are old flaws of Cisco. A letter to Cisco can change that.

### 1.4 What only you can do

| # | What | Why now |
| --- | --- | --- |
| 1 | **Run the Windows tests W1 and W5, and W6 on the same server** (`docs/WINDOWS_TESTING.md`, a guide for clicking along) | 446 flaws wait behind them, 154 with ransomware. No other single thing comes near. W6 takes an hour and shows whether programs are found at all. 47 more flaws count only when somebody has seen the names of their programs, 19 of them used by ransomware groups |
| 2 | Look at three Windows numbers and confirm them, 15 minutes with an agent beside you | One of them, CVE-2026-105519 in the web server of Windows, is attacked this month. Our own safety rule holds it back until a person has looked |
| 3 | Decide: may Provaset keep a password for a few gateways that offer nothing else (Ivanti, QNAP and similar)? Rules in `docs/PLATFORMS.md` 3.1 | 46 flaws, 24 with ransomware. Recommendation: yes, only for these, one password per device **Decided by the product owner on 2026-12-25: yes,** only for gateways that offer no key, certificate or token, with a password of its own for each device |
| 4 | Decide: may Provaset report "this device is retired and its model is attacked" without a flaw number? | 86 flaws, mostly of home routers and cameras. Recommendation: yes. It is the only true sentence there **Decided by the product owner on 2026-12-25: yes.** It is counted apart and never as a found flaw |
| 5 | A first test firewall (FortiGate-VM, free, needs an account at the maker) and the letter to Cisco (`docs/PLATFORMS.md` 4.3) | 275 flaws need a device or its test version |
| 6 | Later: a Mac for some hours | 47 flaws |

358 flaws need nothing from you.

## 2. What was checked, and what was wrong

Marks as in `docs/PLATFORMS.md`: [V] opened on that day, [M] measured on that day, [A] assumed. All numbers of sections 1 to 4 were made by a script from the content data of 2026-12-25, CISA's list of 2026-12-23 (asked again in the evening: still the newest) and the three `.json` files.

### 2.1 Today: 282, honestly 253

282 flaws of the list stand in the version data of the four Linux families [M]. 29 of them do not count, because a machine with the flaw that CISA means gets no line:

| Flaws | Why not | Which |
| --- | --- | --- |
| 20 | The rows only say "never affected" | For example CVE-2024-4577 (PHP on Windows, ransomware), CVE-2025-55182 (React, ransomware), CVE-2019-5544 (ESXi, ransomware), CVE-2025-29927 (Next.js) |
| 7 | The row is about another program with the same number | CVE-2025-8088 WinRAR (row: `clamav`), CVE-2020-1472 Netlogon (`samba`), CVE-2020-0601 and CVE-2026-32202 Windows (`containerd`, .NET), CVE-2026-97229 GitLab (`ruby`), CVE-2015-4852 WebLogic (`openjdk-8`), CVE-2021-28550 Acrobat (`tor`: a mistake in the data of Alpine, the row accuses the wrong program) |
| 2 | Only in the line that Debian develops on, which no host has | CVE-2015-2590, CVE-2016-3427 (Java) |

**These 29 fell through the net:** they counted as done, so the list of the 1,585 open ones did not hold them. Section 7 gives each a step, 5 of them are used by ransomware groups.

The same trap waits in the prepared data for SUSE and its relatives. It names 58 of the open flaws, but 5 only through another program (tools that carry a list of flaws, for example) and 5 as "never affected". 48 are true, all but one from before 2019: Flash Player, Java 7, Chromium, Firefox [M]. They are not in the table of section 1.

**Counted by the command (section 6) on 2026-12-26:** 252 and not 253. CVE-2025-2783 is a flaw of Chrome on Windows only, says its record, and the row of Red Hat is about `qt5-qtwebengine`. It has a step now, so section 7 has 30 flaws. The command finds the other 252 of the hand count, and `--prove` has all of them reported by the scanner.

### 2.2 The three files

- 1,585 flaws, 1,650 lines: 65 flaws stood in two files. **Now each stands in exactly one** [M]: `server.json` 467, `client.json` 623, `device.json` 495. Rule: appliances in `device.json`, programs on Linux and Windows in `server.json`.
- Each line has a new key `step`: the step of section 3 that opens the flaw, or `later`, or `never`. `grep '"step": "files-1"'` gives the list of a step. The flaws of section 7 come on top.
- **40 flaws at random** (seed 20261225): the record of each was opened and compared with its line. Product, way and time were right in all 40. The source of the bound was wrong in two (CVE-2023-2533, CVE-2021-30657).
- **The 21 products with the most flaws** (14 and more), 750 flaws: every record was read again, by the script and for nine products also by eye. For 18 of them the page or file that carries the claim was opened once more. For phones there is no such page, and for the routers of D-Link CISA's own words were counted (14 of 19 at their end of life). Those claims held.
- Because of the two mistakes **all 1,585 records** were then graded by one rule. The three parts had counted differently: `server.md` counted only the fields, the others also the sentences.

| The CVE List alone names the version | Flaws [M] |
| --- | --- |
| in a field | 635 |
| in words inside a version field | 164 |
| only in the sentence that describes the flaw | 282 |
| as a list of affected versions or releases without an end | 236 |
| not at all | 268 |

So for 1,081 of 1,585 the CVE List names a bound, but only for 635 a program can take it without a rule or a person. The sorting was done by patterns, and single flaws can be in the wrong row.

### 2.3 What was wrong, most dangerous first

1. **Nine records call every older version good.** They were written by HackerOne: the range ends where it begins ("9.1R18 up to 9.1R18"), and every other version is "unaffected". Six are used by ransomware groups. CVE-2023-46805, CVE-2024-21887, CVE-2024-21893 (Ivanti Connect Secure), CVE-2023-35081, CVE-2023-35082 (EPMM), CVE-2023-38035 (Sentry), CVE-2024-40711 (Veeam), CVE-2024-29824 (Ivanti EPM), CVE-2024-39717 (Versa). `device.md` knew another habit of the same writer ("Fixed in 9.1R8" in the field for affected versions), but not this one. A reader that believes the record would call an open Connect Secure 9.1R17 "not affected". The NVD names 44 affected versions for the first one [V].
2. **Six more macOS records hold a foreign number in the field for macOS:** a version of iOS or a year. With the 14 of `client.md` the field is unusable in 20 of 44.
3. CVE-2023-2533 (PaperCut): `server.json` took a range from the CVE List that `server.md` itself calls broken.
4. FortiOS tells its version over SNMPv3 as well, and so do IOS, IOS XE, IOS XR and ASA [V, addresses in `device.md`]. That moved the whole block of devices: the login over SSH can come much later.

**Rules for the reader that follow** (step `load`): a range that ends where it begins is one listed version, and everything below it is unknown. When field and sentence name different versions, neither makes a row without a person. A record that the maker did not write never makes a row alone.

## 3. The order

**Rule.** Points per hour: a flaw counts one, a flaw used by ransomware groups two. Work that only prepares (a new source, a new fact) is counted together with the steps that need it. When two blocks differ by less than a quarter, the one with more ransomware comes first. Three small steps that need nothing from anybody (5, 6, 7) stand before the block of devices.

**A step whose gate is closed is skipped, and the next open one starts.** Gates: *free* needs nothing. *Windows test* can be built now, and is released only after W1. "Not affected" waits for W5. *Device* needs a free image, a trial or a recording. *Mac*.

"Finds" and "of 2026": flaws that the step opens, those used for ransomware behind the stroke, and those that CISA added in 2026. "Line": seen but not judged. Hours are estimates of the three parts, the shared parts measured against the sizes of `docs/PLATFORMS.md` 5. None was measured.

| No. | Step | What | Gate | Hours | Finds | Of 2026 | Line | Sum with today |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | `count` | Count by program | free | 4 | - | - | - | 253 |
| 1 | `load` | Load the prepared rows, repair the reader | Windows test | 8 | 126 / 30 | 16 | - | 379 |
| 2 | `day` | Rule of the day, three builds confirmed | Windows test | 7 | 89 / 43 | 1 | - | 468 |
| 3 | `files-1` | Version file of a program: base, Java, Confluence, TeamCity, PaperCut, SimpleHelp | free | 7.3 | 36 / 22 | 9 | - | 504 |
| 4 | `pkg-1` | Packages of the maker 1: Zimbra, GitLab, Plex, Elastic, Jenkins, Faspex, Webmin, Tomcat, abrt | free | 6.8 | 41 / 9 | 15 | - | 545 |
| 5 | `vmware` | VMware without a login | free | 5.4 | 21 / 8 | 5 | - | 566 |
| 6 | `ended-1` | Releases of Windows and Internet Explorer that ended | Windows test | 3 | - | - | 61 | 566 |
| 7 | `files-2` | ManageEngine, Drupal, control panels, Nagios XI, OFBiz | free | 7.3 | 33 / 7 | 8 | - | 599 |
| 8 | `snmp-1` | SNMPv3, scanner side | free | 8 | - | - | - | 599 |
| 9 | `snmp-2` | SNMPv3, console side | free | 8 | - | - | - | 599 |
| 10 | `snmp-3` | FortiOS, NetScaler, PAN-OS, BIG-IP, ASA, SonicOS, Sophos, Synology | device | 6.8 | 85 / 33 | 23 | - | 684 |
| 11 | `snmp-4` | IOS, IOS XE, IOS XR, NX-OS, Junos, RouterOS, FortiManager | device | 4.3 | 34 / 0 | 4 | - | 718 |
| 12 | `https-1` | Ivanti Connect Secure and EPMM, QNAP, SMA 1000, Firewall Management Center | device | 6.7 | 46 / 24 | 13 | - | 764 |
| 13 | `https-2` | MiCollab, BeyondTrust, N-central, Barracuda, Aria, UniFi and others, product by product | device | 7.7 | 51 / 6 | 32 | - | 815 |
| 14 | `win-1` | Windows: list of programs, file versions, named values | Windows test | 8 | - | - | - | 815 |
| 15 | `win-2` | Exchange, Veeam, Backup Exec agent | Windows test | 7.7 | 26 / 21 | 3 | 1 | 841 |
| 16 | `win-3` | Kaseya, MiVoice Connect, SonicWall Email Security, AnyConnect, StoreFront, Workspace app, ScreenConnect, SmarterMail, old drivers | Windows test | 7.1 | 26 / 23 | 5 | - | 867 |
| 17 | `win-4` | Qlik, WinRAR, 7-Zip, WPS, MOVEit, WS_FTP, WhatsUp, Telerik, FortiClient EMS, ShareFile, App Installer | Windows test | 7.8 | 26 / 14 | 2 | - | 893 |
| 18 | `ended-2` | Flash, Silverlight, old Office, Acrobat and Reader | Windows test | 7 | 24 / 2 | 3 | 72 | 917 |
| 19 | `libs-1` | Libraries: base, Struts, Spring, Langflow, LiteLLM, other Python | free | 7.7 | 29 / 3 | 16 | - | 946 |
| 20 | `libs-2` | npm, Composer, GeoServer, JBoss, Liferay | free | 7.2 | 39 / 7 | 18 | - | 985 |
| 21 | `libs-3` | Java applications and Apache projects | free | 7.3 | 30 / 6 | 5 | - | 1,015 |
| 22 | `mac-1` | macOS: reader | Mac | 5 | - | - | - | 1,015 |
| 23 | `mac-2` | macOS: rows from the sentences of Apple | Mac | 5 | 47 / 0 | 6 | 1 | 1,062 |
| 24 | `files-3` | PHP applications, Roundcube, Joomla, WordPress plugins, GoAnywhere, Web Help Desk | free | 7.6 | 31 / 3 | 13 | - | 1,093 |
| 25 | `win-5` | Small Windows programs, 24 of them | Windows test | 7.7 | 32 / 2 | 6 | - | 1,125 |
| 26 | `files-4` | Backup and transfer programs, FreePBX modules, Unraid, Expedition, MinIO, ScadaBR and others | free | 7.7 | 30 / 2 | 10 | - | 1,155 |
| 27 | `win-6` | Serv-U, Sitecore, DNN, SysAid, .NET web programs, PHP on Windows | Windows test | 7.5 | 24 / 6 | 3 | - | 1,179 |
| 28 | `pkg-2` | Packages of the maker 2: OMI, Chrome, Artifactory, MongoDB, Splunk, Wazuh, Zammad, CouchDB, APISIX, Acronis, Zabbix | free | 7.8 | 28 / 1 | 13 | - | 1,207 |
| 29 | `win-7` | SharePoint, SQL Server | Windows test | 7 | 17 / 9 | 9 | - | 1,224 |
| 30 | `win-8` | Management and backup programs on Windows, Ivanti EPM, Gladinet | Windows test | 8 | 26 / 1 | 7 | - | 1,250 |
| 31 | `files-5` | ColdFusion, Jira, Bitbucket, Crowd, CrushFTP | free | 7.3 | 19 / 5 | 2 | 5 | 1,269 |
| 32 | `win-9` | Office since 2021, Defender | Windows test | 7 | 18 / 2 | 6 | - | 1,287 |
| 33 | `oracle` | Oracle: WebLogic, Fusion, Windchill, WebSphere | free | 6.5 | 15 / 3 | 2 | - | 1,302 |
| 34 | `model-1` | Retired device on the list of attacked models | device | 6.7 | - | - | 71 | 1,302 |
| 35 | `model-2` | More cameras, recorders, routers and phones, ten single appliances | device | 5 | 10 / 0 | 3 | 15 | 1,312 |
| 36 | `ssh-1` | Login on devices over SSH, scanner side | free | 8 | - | - | - | 1,312 |
| 37 | `ssh-2` | Login on devices over SSH, console side | device | 8 | - | - | - | 1,312 |
| 38 | `ssh-3` | SD-WAN, ISE, Secure Email, Call Manager, Check Point, Zyxel, WatchGuard, FortiWeb, FortiMail, FortiSandbox | device | 5.8 | 43 / 4 | 25 | - | 1,355 |
| 39 | `ssh-4` | Hotfixes and settings as a second value, five more devices | device | 5.9 | 6 / 0 | 2 | - | 1,361 |
| 40 | `win-10` | .NET Framework, Trend Micro | Windows test | 7.7 | 6 / 1 | 2 | - | 1,367 |
| 41 | `win-11` | One setting (CVE-2013-3900), DELMIA, Configuration Manager, Skype server | Windows test | 7.2 | 6 / 0 | 1 | - | 1,373 |
| 42 | `commerce` | Adobe Commerce and Magento | free | 8 | 6 / 0 | 3 | - | 1,379 |

**The first five steps** take 33 hours and more than double today's number: 253 to 545, with ransomware 17 to 121.

**Side by side.** Four lines can run at the same time after steps 0 and 1: Linux programs (88 hours), Windows (108), devices with VMware (86), Mac (10). Steps 1, 3, 5, 8, 12, 14, 19, 22, 33 and 36 change `schema/` or `internal/model`: never two of them at once.

**Not in the order:** 106 flaws `later`. 55 of them could be judged and are too rare to come first: Ivanti CSA, ServiceNow, Citrix SD-WAN, Array, Experience Manager and others. When a customer has one, it is an hour or two.

**Done: steps 0, 1 and 2** (2026-12-26). They opened 213 flaws of Windows, 73 with ransomware, where the table says 215 and 73. The two that are missing: for CVE-2017-0022 no file has a row about a release that still gets updates, and for CVE-2020-1040 Microsoft names no repair, so it stays unknown on purpose. The rule of the day turned out to be small: Microsoft's own list names the update for 86 of the 89 flaws of step 2, and the day decides for one of them, CVE-2017-0101, and for two that CISA does not list.

**Done: twenty more steps** (2026-12-26): Linux programs and libraries, devices with VMware on the side of the scanner, and programs on Windows. Section 4.6 holds each step against this table and explains every difference by name.

## 4. The steps

Every step ends as in `docs/PLATFORMS.md` 5: its tests, a second agent that tries to break it, the changed contract, the page in the manual, and one run of the command of section 6. **The number that the command prints must rise by the number in the table, or the difference is explained by name.** For each new row: the version just below the bound is called open and the bound is not. That is not repeated below.

### 4.1 First: count, Windows itself, the first programs, VMware

| Step | Fact | Rows | Lab | Test that decides | Shape, stage of PLATFORMS |
| --- | --- | --- | --- | --- | --- |
| 0 `count` | none | none | none: invented ids in a small content directory | Section 6.4 | New, belongs to stage 7 |
| 1 `load` | `os` of a recorded Windows document (exists) | 16 Windows files and nine device files of `provaforge.cvelist`. Index 1.2 that lists them, loader, one comparator per scheme in the engine. Reader: new names (ASA, ESX, vCenter, "Microsoft Windows"), a test that prints every product name that shares a word with a known system, three field forms (device.md 3 D), rule "a range that ends where it begins is one listed version" | Recorded documents, then W1 and W5 | Each of the 126 flaws is `exposed` one build below its bound and not at the bound. The old and the new reader on the whole CVE List differ only where a line of the change report says so. A device file gives no answer about another device | `package-only`. Rest of stage 7, stage 8 |
| 2 `day` | `winupdate.kb` and `os.build` (the recorder has them) | KB number and day of each cumulative update of Server 2016 and 2019, from `MicrosoftDocs/azure-docs` (CC BY 4.0) [V]. A list "flaw, day of publication". `--reviewed` for CVE-2026-105519, 2025-59287, 2021-34527 | The W1 machine with an old and a new update | CVE-2018-8653 and CVE-2019-1367 came after the update of their month: same month must give unknown. CVE-2017-0037 came before its repair. CVE-2020-1040 stays unknown. The builds in CVE-2021-26411 and 2021-27085 are not used. A person looks at the 12 flaws that were not published within three days of the monthly day | `package-only` with the rule of PLATFORMS 2.5. Stage 8 |
| 3 `files-1` | New: `parts`, kind `program`. A closed table: how a process, a unit or a usual path leads to the directory, which one file is read, which pattern is the version. Only that file joins the allowed paths. Java `release`, `<buildNumber>` in `confluence.cfg.xml` or its `pom.properties`, the name of the file `BUILD_<number>`, start lines of `server/logs/server.log`, `Server Version` in the log of SimpleHelp | CVE List for Confluence and TeamCity, NVD for Java, SimpleHelp and three of PaperCut. Table build to version for TeamCity | Images `atlassian/confluence`, `jetbrains/teamcity-server`. Trials for the other two [A]. Java by written facts | Just below and at each bound. Two installations side by side. A directory that the account may not enter is unknown and never "not there". TeamCity with the patch plugin and SimpleHelp with the line `Patch 070125` are not called open | `package-only`. SimpleHelp later `server-setting` (OIDC). Stage 2, larger than planned |
| 4 `pkg-1` | `pkg`, `product` tomcat (exist) | Closed table: name in the record, package, way of writing, source. A mark on the row "only its maker builds this package". Zimbra: version of `zimbra-patch` per patch, typed from the release pages. Jenkins from OSV and not from NVD. Webmin: take the finished check from branch `det-1a` | Images `gitlab/gitlab-ee`, `plexinc/pms-docker`, `elasticsearch`, `kibana`, `jenkins/jenkins`, `tomcat`. Zimbra and Faspex by written facts | The trial of server.md section 4 again: 31 of 31 right, 27 were. A package of a distribution with the same name is never judged by these rows. A deb without a revision that is up to date gets no "unknown" line | `package-only`. Tomcat `server-setting` (`readonly`), Webmin `file-setting`. Stage 2, SPEC 5.2 |
| 5 `vmware` | New: `os` = `vcenter`, `esxi` from `RetrieveServiceContent` (name, version, build) [V]. The first piece of the source `API`: one POST that the maker defines as a read | Table update name, version, build (device.md 4: eight lines opened, four seen, 8.0 U2 missing). Scheme `vsphere` with four numbers. vCenter has 0 readable rows today | Container `vcsim`. Later one real vCenter, ESXi 8.0 U3e | 8.0 U1e has a higher build than 8.0 U2d: update first, then build. Both build numbers of one release. A certificate that nobody approved gives `potential`. 6.5 and 6.7 are "out of support" | `package-only`. First part of stage 11, a piece of 10 |
| 6 `ended-1` | `os` (exists) | Table `platforms` (SPEC 7.2) from endoflife.date (MIT) | Recorded documents | One finding for the machine with the list of attacked flaws that name its release, each "not judged". No word "affected". An LTSC release that still gets repairs has no such finding | Finding `PLATFORM-EOL`, no shape. Stage 8 |
| 7 `files-2` | `parts`, new entries: `conf/product.conf`, `conf/buildInfo.xml`, `core/lib/Drupal.php`, `/usr/local/cpanel/version`, `/usr/local/nagiosxi/var/xiversion`, `VERSION`. Most of these paths are outside of the directories that a fact may read today (SPEC 4) | CVE List for Drupal, NVD for ManageEngine | Image `drupal`. Trials of ManageEngine [A]. Panels by written facts | Web root from the settings of the web server and not guessed. cPanel `11.110.0.97` and `110.0.97` are the same. CVE-2022-47966 never says "not exposed", because SAML counts also when it was on once | `package-only`, ManageEngine later `setting-combination`. Stage 2 |

### 4.2 Devices with a login that can only read

| Step | Fact | Rows | Lab | Test that decides | Shape, stage of PLATFORMS |
| --- | --- | --- | --- | --- | --- |
| 8 `snmp-1` | New: source `Table`. An own client that can only read (planned was gosnmp, which can also write), `authPriv` only, one closed table of objects | none | `snmpd` in a container with own tables | There is no code for SET. A table without an end, a wrong engine id, a slow answer and control characters are survived. Neither secret stands in a log or a report | Stage 14, the version part |
| 9 `snmp-2` | Kind of credential, approval of the `snmpEngineID`, secrets made by the console, recipe per maker | none | A responder that lies | A changed engine id stops before the login. One attempt per scan | Stage 14 |
| 10 `snmp-3` | Objects `fgSysVersion`, `sysBuildVersion`, `panSysSwVersion`, `sysProductVersion`, `snwlSysFirmwareVersion`, `sysDescr` for ASA (named in SNMP::Info, BSD [V]). Whether FTD answers the same way is open [A] | Rows of step `load`. New schemes for BIG-IP, SonicOS, Sophos, Synology. 17 sentences typed by a person, each kept as proof | FortiGate-VM trial, VPX Express, BIG-IP and VM-Series 30 days, ASAv in CML-Free (terms: letter 4) | SNMP and `show version` of the same device say the same. BIG-IP and Sophos: the repair can be a hotfix that SNMP does not show, so at or above the bound "not affected" is allowed, below it the finding says "unless a hotfix is in place" | `device-version-and-setting` without a setting. Stages 12, 13, 32, 33, by another way in |
| 11 `snmp-4` | `sysDescr`, `mtxrLicVersion`, `fmSysVersion` | CVE List (Cisco: listed is affected, else unknown). For 29 flaws of Cisco no free source names a version | CML-Free, vJunos (needs a physical machine), Cloud Hosted Router (free) | A version that no record names is unknown. The row of the NVD "12.4 to 15.6" is refused | As above. Stages 13, 32, 33 |
| 12 `https-1` | New: rest of the source `API`, token or password after the certificate is approved. `/api/v1/system/system-information`, `/api/v2/ping`, `/api/fmc_platform/v1/info/serverversion` [V]. QNAP and SMA 1000 open | CVE List with the nine corrected records of section 2.3, NVD for them | None free: recording of a customer, evaluation of Management Center | **Connect Secure 9.1R17 and CVE-2023-46805 must never give "not affected"**, although the record says so. EPMM is repaired by a file that leaves the version: "affected unless". The password stands in no log | `device-version-and-setting`. Stage 10, 33. Needs decision 3 of section 1.4 |
| 13 `https-2` | One endpoint per product. MiCollab: place of `10.3.0.105` still open | CVE List | N-central trial, LoadMaster free edition, UniFi OS Server [A]. MiCollab, BeyondTrust, Barracuda: none | MiCollab "10.3" alone is unknown, only the long number decides. BeyondTrust patches leave the version | As above. On request, 33 |

### 4.3 Windows programs, first those of ransomware groups

| Step | Fact | Rows | Lab | Test that decides | Shape, stage of PLATFORMS |
| --- | --- | --- | --- | --- | --- |
| 14 `win-1` | New: `parts` for Windows from the uninstall keys (64 bit, 32 bit, per user), version of a named file, named registry values. Closed table of names. Recorder and Go reader | none | The W1 machine with ten free programs | The same program twice. A key that the account may not read is unknown. A planted password in a neighbouring value never comes out | Base of stage 15 |
| 15 `win-2` | `ExSetup.exe`, `Veeam.Backup.Core.dll` [A], `beremote.exe`. For Exchange Extended Protection and `DisableLoopbackCheck` | CVE List for 15 of 20, builds and days from `CSS-Exchange` (MIT) for CVE-2020-0688 and 2026-145693. NVD for Veeam and Backup Exec | Exchange trial with a domain, 6 to 8 GB of memory [A]. Veeam community edition | Veeam 12.1.1 and CVE-2024-40711 must not give "not affected". CVE-2024-21410: update 13 with the setting is protected, update 14 without it is not. A rule of the Emergency Mitigation service is no repair | `windows-build-and-setting`. Stage 15, two flaws 16 |
| 16 `win-3` | `parts`. Drivers: file and service entry | NVD for Kaseya, MiVoice and AnyConnect, else CVE List. ScreenConnect CVE-2025-3935: 25.2.4 and not 25.2.3 | ScreenConnect trial, image `smartertools/smartermail`. Rest by written facts | Build 9511 and 100.0.9511 are the same. Driver: the text says "an old driver lies here" and not "you were attacked" | `package-only`. Stage 15 |
| 17 `win-4` | `parts`. Telerik: `Telerik.Web.UI.dll` of each web application | NVD for Qlik (names of patches), MOVEit, Telerik. CVE List for the rest. Of 7-Zip and one of WinRAR the record names only the tested version | WinRAR, 7-Zip free. Trials for the rest [A] | MOVEit 2023.0 and 15.0 are the same. A patched Telerik file keeps its number and says "Patch" in its description. WinRAR without an installer is not found, and the page says so | `package-only`, WS_FTP `program-module`. Stage 15 |
| 18 `ended-2` | `parts`, presence of `EQNEDT32.EXE` | End of support from endoflife.date and Adobe. Acrobat: sentence of the record, 23 of 23 | Reader is free. Rest by written facts | One line per program. Microsoft's KB 4577586 removes only the Flash that came with Windows. Lines 2020, 2024 and continuous are never mixed | Presence, then `package-only`. Stage 15 |

### 4.4 Libraries, Mac, the rest of the programs

| Step | Fact | Rows | Lab | Test that decides | Shape, stage of PLATFORMS |
| --- | --- | --- | --- | --- | --- |
| 19 `libs-1` | `parts`, kinds `maven` and `pypi`: manifest or `pom.properties` read without unpacking, `*.dist-info/METADATA` | OSV (GitHub advisories, CC BY 4.0) first, then CVE List | `tomcat` and the jars of Maven Central, PyPI, `langflowai/langflow` | A renamed jar, a jar in a jar, a WAR in an EAR. Files of a distribution package are never judged here. `potential` until a process has the file open. Struts CVE-2020-17530 is repaired in 2.5.26 and not only in 2.5.30 | `package-only`, second library as `program-module`. **Stage 27, pulled forward** |
| 20 `libs-2` | `parts`, kinds `npm` and `composer`. JBoss: deployed consoles | CVE List and OSV. JBoss: Red Hat's advisories (CC BY 4.0). TanStack, Nx, eslint-config-prettier: only the named versions | `node`, `php` images, `kartoza/geoserver`, `liferay/portal` | CVE-2025-55182 (React) is found below `node_modules` of an application. `next` carries a copy of its own [A], so its version has to count too. GeoServer 2.27.7 and GeoTools 33.7 are not mixed up. A poisoned version says "change all secrets" | `package-only`, Craft `server-setting` (`register_argc_argv`, exists). Stage 27 |
| 21 `libs-3` | `parts`, main jar or a release file. Solr as program | CVE List, OSV, NVD | Images of Metabase, Nexus, XWiki, dotCMS, WSO2, Kestra, Mirth, Airflow, Superset | CVE-2020-13927: an updated Airflow with an old `airflow.cfg` stays open. Metabase 0.58.24 and 1.58.24 | `package-only`, Airflow `server-setting` (exists). Stage 27, 2 |
| 22 `mac-1` | `os` from `sw_vers`: version, extra letter, build | none | A runner of GitHub or a lent Mac | A Mac that says less than expected is unknown | Stage 34 |
| 23 `mac-2` | the same | The sentence of the record. In 20 of 44 the field must not be used (section 2.3) | the same | For each of the 47: the version in the sentence is the bound, and the field is used only when it says the same. 13.5.1 and CVE-2023-41064 is open | `package-only`. Stage 34 |
| 24 `files-3` | `parts`, new entries: own version file, manifest of Joomla, head of a plugin | CVE List for half, NVD for the rest | Images `joomla`, `wordpress`. Trials for the last two [A] | A plugin that is switched off can still be open. Web Help Desk: 12.8.3 with hotfix 1 and 2 are different | `package-only`. Stage 2 |
| 25 `win-5` | `parts` | CVE List, NVD | Free downloads where they exist | Three programs were poisoned by their own installer: an update is not enough, and the text says so. Workstation shares two flaws with ESXi | `package-only`. Stage 15 |
| 26 `files-4` | `parts`, `module.xml` of FreePBX | CVE List, NVD | FreePBX free on Debian 12, MinIO, Gogs free | FreePBX: the number of the module counts. Expedition gets "remove it". Ahsay: "up to 9.15.2.69" from the sentence and not 117 single versions | `package-only`, FreePBX `program-module`. Stage 2 |
| 27 `win-6` | `parts`, main DLL of a web application | CVE List, NVD, OSV for DNN | Serv-U trial, DNN free | Serv-U "15.5.4" is open and "15.5.4 Hotfix 1" is not: when the file does not show it, unknown. CVE-2024-4577 only with PHP as CGI | `package-only`, two `windows-build-and-setting`. Stage 15 |
| 28 `pkg-2` | `pkg`, `yamlconf` (exist) | CVE List | Images for most. OMI free (MIT) | CouchDB: bound written `3.2.2~`. OMI: `1.6.8.1` or `1.6.8-1`. Chrome is not Chromium of the distribution | `package-only`, MongoDB `server-setting` (compressors), OMI `file-setting`. Stage 2 |
| 29 `win-7` | `parts` per instance | CVE List for 14 of 15, `SupportArticles-docs` (CC BY 4.0) for SQL Server | SQL Server Developer in a container. SharePoint trial with a domain [A] | A SharePoint with new files and a wizard that did not run is unknown. GDR and CU lines are never compared | `package-only`. Stage 15 |
| 30 `win-8` | `parts` | CVE List, NVD. Ivanti EPM: numbers of single files from its readmes, typed | Trials [A] | Gladinet 16.7.10368.56560 is repaired for one flaw and the last open one for another. EPM "2022 SU5" must not clear older ones | `package-only`. Stage 15 |
| 31 `files-5` | New: names of the files in `lib/updates` per instance. `parts` for the rest | Sentence of the record for ColdFusion, CVE List for the rest | ColdFusion developer edition [A], images of Atlassian | A field "0 to 2021.12" must not clear ColdFusion 2023. CrushFTP: read the program and never the version that it displays | `package-only`, ColdFusion later `setting-combination`. Stage 2 |
| 32 `win-9` | `OfficePackageVersion` below `ClickToRun\Inventory`, `Get-MpComputerStatus` | CVE List, first true builds for LTSC since September 2026 | Microsoft 365 Apps trial [A] | Never `VersionToReport` [V]. Word new and Excel old on one machine. Below the September build: unknown | `package-only`. Stage 15 |
| 33 `oracle` | New: inventory of patches below `/etc/oraInst.loc`, product line and date of the patch set | Rule "patch set at most 45 days older than the record". Measured for WebLogic on 35 pairs of one page | Developer container after login [A] | For the 13 of WebLogic: a set since July 2024 says repaired, no set says affected. For the other parts first measure the rule, until then unknown | `package-only`, console and `wls-wsat` later `server-setting`. New, not in PLATFORMS |

### 4.5 The rest of the devices, and what is dear

| Step | Fact | Rows | Lab | Test that decides | Shape, stage of PLATFORMS |
| --- | --- | --- | --- | --- | --- |
| 34 `model-1` | A way of its own, `upnp://` in `internal/device`, and no question of the outside view: the UPnP description that the device itself announces | CISA's own words "end of life" (CC0), notices of D-Link typed one by one | One real device per family | One line per device, no CVE number in the title, never "affected". Another hardware revision is another device | `outside-answer` and a `weakness`. Stages 5, 31. Needs decision 4 of section 1.4 |
| 35 `model-2` | as above, and single interfaces | as above | One real device per family | as above | as above |
| 36 `ssh-1` | New: source `Device`, closed table of commands | none | A fake device that is hostile | Endless output, a pager, a changed prompt, secrets with markers in every field | Stage 10 |
| 37 `ssh-2` | Recipe per platform to set up, check and remove the account | none | VyOS, FortiGate-VM | `configure`, a reboot and a new user are refused for our account | Stage 10 |
| 38 `ssh-3` | `show version` and its sisters (network.md 4) | CVE List. Check Point: one form, "Take 130 or below" | Check Point 15 days. Cisco ISE 90 days. Rest: recordings | Jumbo Take, ISE "p8" and "Patch 8". Manager, Controller and Validator of SD-WAN have lists of their own | `device-version-and-setting`. Stages 13, 32, 33 |
| 39 `ssh-4` | `device.hotfixes`, `devconf` with two proofs that nothing is missing | Conditions of PAN-OS (12), Junos (6), BIG-IP (3), FortiOS (9) | as before | "The risk is greatest if" is never a condition. A deleted VPN of WatchGuard can leave it open | `device-version-and-setting`, one more slot (section 5). Stages 12, 13, 32 |
| 40 `win-10` | File versions below `Microsoft.NET`, value `Server_Build` | CVE List for .NET. Trend Micro: two bounds are right, CVE-2025-54948 is wrong | Evaluation of Windows, Trend trial [A] | Several numbers in one text. Apex One 14039 is open although the record calls it repaired | `package-only`. Stage 15 |
| 41 `win-11` | `winreg` `wintrust_padding_check` (planned), `parts` | Typed by a person | Evaluation of Windows | Nearly every Windows has this finding: one line for the fleet. Configuration Manager "below 5.00.9106" would clear three open releases | `fix-by-setting`. Stages 15, 16 |
| 42 `commerce` | `composer.lock` and the changed line in a few named files | CVE List for old versions, patch files typed | Magento Open Source, a large set of containers | Since July 2026 a repaired shop has the same version as an open one: "affected unless the patch is in place" | New shape or `custom`. Stage 27 |

### 4.6 What is done, and every difference to the table of section 3

Counted on 2026-12-26 with the joined content. "1 / 2" is flaws and those that ransomware groups use. Each found flaw was reported by the scanner on a machine or a device that the test made. What was tried on the real thing stands in `docs/LIMITS.md` 7.4b to 7.4d and in `docs/DEVICES.md`.

| Step | The table says | Found | Of 2026 | Not found, by name, and why |
| --- | --- | --- | --- | --- |
| 1 `load` | 126 / 30 | 126 / 30 | 16 | |
| 2 `day` | 89 / 43 | 87 / 43 | 1 | CVE-2017-0022: no file has a row about a release that still gets updates. CVE-2020-1040: Microsoft names no repair. A release that ended gets a line for both |
| 3 `files-1` | 36 / 22 | 35 / 22 | 9 | CVE-2022-26138: the app Questions lies in the database of Confluence |
| 4 `pkg-1` | 41 / 9 | 40 / 9 | 14 | CVE-2015-5287: `abrt` is a package of Red Hat Enterprise Linux 7, which has no rows |
| 5 `vmware` | 21 / 8 | 20 / 8 | 5 | CVE-2020-3952 is unknown: it depends on how the vCenter came to 6.7, and the version does not show that |
| 6 `ended-1` | line 61 | line 54 | - | CVE-2010-0806, CVE-2010-3962, CVE-2012-1889, CVE-2012-4792, CVE-2012-4969, CVE-2013-1347, CVE-2015-2425: Internet Explorer 6 to 9 and XML Core Services, on releases that PowerShell 4 does not run on |
| 7 `files-2` | 33 / 7 | 30 / 7 | 7 | CVE-2026-106931: SiteGuard names no file with its version. CVE-2020-10189 and CVE-2021-44515: the server of Desktop Central runs on Windows only, and the recorder does not look for it |
| 10 `snmp-3` | 85 / 33 | 85 / 34 | 22 | The plan has 89 flaws there and took 85 for possible. Not found: CVE-2024-53704 and CVE-2026-19868 (SonicOS 7 tells no build), CVE-2014-2120 (no source has a version), CVE-2020-29574 (CyberoamOS is another system). One more than planned: CVE-2019-19781, from a page of CISA |
| 11 `snmp-4` | 34 / 0 | 52 / 0 | 4 | More than planned, because Cisco's own notices name more versions than the records. Open: CVE-2004-1464, CVE-2008-4128, CVE-2009-2055, CVE-2010-3035, CVE-2017-6739. Unknown: CVE-2018-0179, CVE-2018-0180, CVE-2020-3118, CVE-2020-3566, CVE-2020-3569, CVE-2022-20821. All are of IOS and IOS XR |
| 12 `https-1` | 46 / 24 | 39 / 18 | 13 | CVE-2019-7192 to CVE-2019-7195, CVE-2020-2506, CVE-2021-28799, CVE-2022-27593: apps of the App Center of QNAP, which the version of the system does not show |
| 14 `win-1` | - | 1 / 0 | 0 | CVE-2025-2783, Chrome on Windows, came from section 7 |
| 15 `win-2` | 26 / 21 | 21 / 17 | 2 | CVE-2021-27876, CVE-2021-27877, CVE-2021-27878: the name of the service of Backup Exec is a guess (W6). CVE-2018-8581 is unknown: a setting that nobody reads. CVE-2026-145693 is unknown: Microsoft names no update. CVE-2020-17144: Exchange 2010 |
| 16 `win-3` | 26 / 23 | 2 / 2 | 0 | 17 wait for W6: ScreenConnect (5), SmarterMail (3), SonicWall Email Security (3), AnyConnect (2), Kaseya (2), MiVoice Connect (CVE-2022-41223), the drivers of Intel and Dell. By the words of Kaseya the list of programs shows a wrong version, so its two stay unknown after W6 too. Not built: CVE-2018-19320 to CVE-2018-19323 (drivers of GIGABYTE, whose records name the programs around them), CVE-2017-18362 (ManagedITSync), CVE-2022-29499 and CVE-2022-40765 (parts of MiVoice Connect on other machines) |
| 17 `win-4` | 26 / 14 | 14 / 8 | 0 | Nine wait for W6: FortiClient EMS (3), storage zones controller (2), Session Recording (2), MOVEit, Telerik Report Server. CVE-2023-41265, CVE-2023-41266, CVE-2023-48365 are unknown: which number a patch of Qlik Sense has stands on no page that a program may read |
| 18 `ended-2` | 24 / 2, line 72 | 38 / 3, line 56 | 2 | More found and fewer lines: old Office and Acrobat are judged by rows too. CVE-2016-3235 and CVE-2017-11774 are unknown |
| 19 `libs-1` | 29 / 3 | 29 / 3 | 16 | |
| 20 `libs-2` | 39 / 7 | 29 / 3 | 14 | CVE-2020-7961, CVE-2024-25608, CVE-2025-4388, CVE-2025-4576: the files of Liferay name no version. CVE-2010-0738, CVE-2010-1428, CVE-2010-1871, CVE-2017-12149: JBoss lies behind a login. CVE-2026-48027: Nx Console is an extension of an editor. CVE-2018-20062: no document about NoneCms |
| 21 `libs-3` | 30 / 6 | 21 / 4 | 2 | CVE-2018-5430, CVE-2018-18809 (JasperReports), CVE-2022-43769, CVE-2022-43939 (Pentaho), CVE-2026-133146 (PingAM), CVE-2021-35464 (ForgeRock): behind a login. CVE-2021-41277, CVE-2026-72898: the version of Metabase is deep inside of a jar of 270 MB. CVE-2026-49869: no file names that of Kestra |
| 24 `files-3` | 31 / 3 | 23 / 1 | 12 | CVE-2023-0669, CVE-2025-10035 (GoAnywhere), CVE-2019-16759, CVE-2020-17496 (vBulletin), CVE-2020-10221 (rConfig), CVE-2024-11680 (ProjectSend), CVE-2026-90817 (REDCap): no free copy and no document that names the file. CVE-2020-8644: the version of playSMS is in its database |
| 25 `win-5` | 32 / 2 | 7 / 0 | 2 | Not built as a step. Seven came along: three of Firefox, and TeamViewer, Plex, Notepad++ and TrueConf. CVE-2024-11182, CVE-2024-7399 and CVE-2025-4632 wait for W6 |
| 28 `pkg-2` | 28 / 1 | 28 / 1 | 13 | |
| 29 `win-7` | 17 / 9 | 17 / 9 | 9 | |
| 32 `win-9` | 18 / 2 | 17 / 2 | 6 | CVE-2021-27059 names only Office 2010 and 2013: a line |
| 34 `model-1` | line 71 | line 25, found 6 / 3 | - | The SMA 100 has versions, so its flaws are found. For 39 nobody has read a notice of the maker yet, or the notice names single hardware revisions, and one is unknown. `docs/DEVICES.md` section 5 says which makers are left out. Two more lines belong to step 35 |
| 38 `ssh-3` | 43 / 4 | 29 / 1 | 22 | Not built: Zyxel (CVE-2020-29583, CVE-2022-0342, CVE-2022-30525, CVE-2023-28771, CVE-2023-33009, CVE-2023-33010, CVE-2024-11667), WatchGuard (CVE-2022-23176, CVE-2022-26318, CVE-2025-9242, CVE-2025-14733), Call Manager (CVE-2026-20045, CVE-2026-20230). CVE-2024-24919 of Check Point is unknown |
| 39 `ssh-4` | 6 / 0 | 1 / 0 | 1 | CVE-2026-7473 of Arista came with the table of SNMPv3. Not built: hotfixes and settings, DrayTek (CVE-2020-8515, CVE-2020-15415, CVE-2024-12987), Brocade (CVE-2025-1976), Zyxel switches (CVE-2026-7273) |
| 40 `win-10` | 6 / 1 | 7 / 1 | 2 | The plan has 16 flaws there and took 6 for possible. Unknown: CVE-2020-8467, CVE-2020-8468, CVE-2020-8599, CVE-2020-24557, CVE-2021-36741, CVE-2021-36742, CVE-2022-40139 of Apex One: the pages of Trend Micro that name the builds need a browser. Not built: CVE-2019-18187 (OfficeScan), CVE-2022-26871 (Apex Central) |
| 41 `win-11` | 6 / 0 | 1 / 0 | 0 | CVE-2013-3900 is decided by its setting. Not built: Configuration Manager, Skype for Business Server, DELMIA Apriso |

Beside the plan CVE-2017-8563 and CVE-2023-24932 are decided by their settings.

**Not begun:** steps 13 `https-2`, 23 `mac-2`, 26 `files-4`, 27 `win-6`, 30 `win-8`, 31 `files-5`, 33 `oracle`, 35 `model-2` and 42 `commerce`. The rows for 27 flaws of macOS, 13 of `win-8` and four of `win-6` are there. The console side of the devices, steps 9 and 37, is described in `docs/PLATFORMS.md` 5.6.

**The three lines add up.** 521 flaws were found before. The line for Linux opened 212, the one for devices 232 and the one for Windows 93, and no flaw was opened by two of them. Nothing was lost in the join. Two flaws are left out on purpose although a list names them: CVE-2017-12615 is about Tomcat on Windows, and CVE-2020-16010 about Chrome on Android.

**What the number hid.** A flaw counts as found when one distribution has a row about its own package. Until the join that held for Log4Shell, Spring4Shell, CVE-2024-23897 of Jenkins and ten flaws of Roundcube, and a `log4j-core` in an application or a Roundcube from an archive got no line. 28 such flaws have rows of their own since then: Jenkins, Roundcube, Solr, WordPress, Log4j, Spring, Shiro, XStream, ActiveMQ, Starlette, PHPUnit, PHPMailer and ADOdb. The number did not rise. Still only as packages: PHP, Apache, Grafana, Openfire, Gitea, Cacti, Salt, Ruby on Rails, Exim and others that somebody has built or unpacked on his own.

## 5. What changes in the other contracts

**`docs/PLATFORMS.md`**

| Subject | There | Here, and why |
| --- | --- | --- |
| Stage 27, libraries | "Libraries bring many `potential` findings and need new parts", so later (section 7, no. 13) | Pulled forward to steps 19 to 21: 98 attacked flaws, 16 with ransomware, 22 hours. The worry stays true, so a library that no process has open is `potential` and is grouped |
| Stage 14 after 12 and 13 | SNMPv3 is a source for finding devices | The version part comes first. It reads 119 attacked flaws in fifteen systems with one table. Stage 10 is split: its interface part in steps 5 and 12, its SSH part in 36 and 37 |
| Stage 15 | 3 agent days | 11.2 days for the 231 attacked flaws. It becomes twelve steps |
| Stage 2 | 1 agent day, Bitnami data | Steps 3, 4, 7, 24, 26, 28, 31. The CVE List and the NVD name the attacked flaws, Bitnami stays useful for the others |
| Names of facts | One list `parts` (section 7, no. 4) | Stays. `server.md` calls them `apps` and `libs`: use `parts` with a kind |
| Rare bound, rule 3 of 4.2 | Waits for a person | Goes to a person **the same day** when CISA lists the flaw |
| `VersionToReport` (windows.md 3, 5) | Version of Office | `OfficePackageVersion`. Microsoft: "Don't use the following registry value as a source of truth" [V] |
| New | | Inventory of Oracle, step 33 |

**`docs/DETECTION_ENGINE.md`** (branch `forge`)

1. Most of these checks are `package-only`. That is enough: these flaws are attacked, and an old version is reason enough to act. Conditions come where the fact exists already: Tomcat, Craft, Airflow, MongoDB, Webmin.
2. **The most common trap:** a repair that leaves the version as it was (BeyondTrust, SimpleHelp, TeamCity, Veeam, Telerik, SolarWinds, EPMM, Check Point, Sophos, BIG-IP, Adobe Commerce). Since 2026-12-26 a row has the field `unless` for it, with the name of the patch and the place where it can be seen. The finding says "affected, unless this patch is in place", and `hotfixes` of a device or `patches` of a program settle it. No row names a patch yet: that is work of the steps that need it.
3. One more slot for `device-version-and-setting`: a setting that only raises the risk. Four texts of Palo Alto say "the risk is greatest if". It must never turn into "not exposed".
4. The lint that refuses a condition which can never be false (section 9 there) stands in the way of `file-setting` and `program-module`, so of OMI, Webmin, FreePBX and WS_FTP.
5. A version that one source calls repaired and another calls open makes no row. `server.md` section 6 has 12 such flaws, section 2.3 here nine more.

## 6. The command that counts

The number on every page comes from this command and is typed by nobody. Built on 2026-12-26: `pipeline/provaforge/attacked.py`, the proof in `pipeline/provaforge/proof.py`, tests in `pipeline/tests/test_attacked.py`. No model, no network but one download.

### 6.1 Call

```
python -m provaforge.attacked --content DIR [--kev FILE] [--rows DIR]... [--plan docs/research/attacked]
                              [--names content/attacked.yaml] [--before old.json] [--max-age 3d]
                              [--format text|json|md] [--list STATE] [--prove PATH-OF-PROVASET] [--play PATH-OF-LAB-DEVICES] [--fill DOCUMENT]...
```

| Option | Meaning |
| --- | --- |
| `--content` | A content directory with its index: exactly what a scanner loads. Withdrawn ids and files that the index does not list do not count, and a file with another digest than the index says ends the count. An index without a signature is counted and marked |
| `--kev` | CISA's catalogue. Without it the command downloads `known_exploited_vulnerabilities.json` like `provaforge bundle` does |
| `--rows` | More files that are not in the index: rows, and the lists of makers. They get a column of their own, "with prepared files, not released", and never enter the first number |
| `--plan` | The `.json` files with a step for each flaw |
| `--names` | The hand list of 6.3 |
| `--before` | The result of the last run, to name what was lost |
| `--prove` | The real scanner judges a machine with each found flaw: the package in the last version before the repair that a feed names, or one that sorts just below it. For Windows it is a recorded file with a build from before the repair, up to 12 updates behind. Only what it calls affected counts. It needs a signed index, a development key is enough |
| `--play` | With `--prove`: the program of `lab/devices`, which plays each device with a version from before the repair on the own machine. The scanner asks it over the real protocol with an approved identity |
| `--fill` | Writes the number between the marks of a document |

### 6.2 One state for each flaw, the first one that fits

| State | When |
| --- | --- |
| `found` | A single detection, or a row with `fixed`, `fixed_subscription`, `unfixed`, `ranges` or `listed`, for the product that CISA means, in a file whose release a host can have. And the engine has a way to read the version there |
| `no way in` | The same, but the engine cannot read this platform |
| `line` | Only `attacked` in one of the tables `platforms` and `retired` names it, and the engine reads the release or the model. |
| `unknown` | Only `undetermined`, `else_unknown` or `since` |
| `look at this pair` | Rows only about a package whose name shares no word with CISA's product, and nobody has looked at the pair |
| `other program` | Rows only about a pair that the hand list names |
| `never affected` | Only `not_affected`, or only a development line (`sid`, `edge`) |
| `never` | In the hand list, with a reason |
| `open` | Nothing |

The ways in are a table in the code, one line per ecosystem and platform, with the Go test that proves it. A test looks whether each of these tests exists. Today: `deb`, `rpm`, `apk`, `windows` from a recorded file, and since 2026-12-26 `program` and `lib` for what no distribution packages (on Windows only the programs whose place their maker or a public installer manifest describes: the recorder looks for more, and those do not count before test W6 has seen them), `device` for 40 systems, and `model`. A way can say that it reads only some versions: SonicOS counts for 5 and 6. One flaw counts by a setting: CVE-2013-3900, which no update repairs. The key `day` of a row about Windows counts too: a machine without an update since that day has the flaw. A row for macOS does not become `found` by being loaded. A list of programs counts only for the flaws whose product it names.

### 6.3 The hand list, `content/attacked.yaml`

```yaml
same_program:             # another name, the same program
  - {product: "VMware Tools", packages: [open-vm-tools], why: "The free edition of VMware Tools, made by VMware"}
other_program:            # the row speaks about another program with the same number
  - {id: "2025-8088", package: "*", why: "CISA means WinRAR. ClamAV carries code of UnRAR"}
  - {id: "2024-4577", package: "**", why: "CISA means PHP on Windows, the only system that has the flaw"}
  - {package: govulncheck-vulndb, why: "A list of flaws in Go programs, and no program"}
never:
  - {product: "Apple iOS", why: "no login on a phone"}
```

`*` is every package of the flaw that shares no word with CISA's product, `**` is every package. The name of a house with many programs (Apache, Google, Microsoft, Oracle, Adobe, VMware) is no shared word: `apache2` is not Tomcat. An agent looked at the pairs on 2026-12-26, no person has confirmed them yet.

### 6.4 Output, exit codes, tests

Printed on 2026-12-26. First with the content of the day before, then with every row file about Linux (103 files, 10.4 million rows), then with the 94 files about Windows, systems and programs beside them, and last with the ways into devices:

```
CISA list of 2026-12-23: 1867 flaws, 366 with ransomware
content of 2026-12-25, signed

                flaws  ransomware  added in 2026
found             252          17             49
other program      10           4              2
never affected     15           1              2
open             1590         344            330

reported by the scanner itself: 252 of 252 found flaws
```

```
content of 2026-12-26, signed

                flaws  ransomware  added in 2026  with prepared files, not released  ransomware
found             308          27             49                                308          27
no way in           0           0              0                                558         167
unknown             1           0              0                                 24           6
other program      17           5              5                                 11           2
never affected     22           3              2                                 18           1
open             1519         331            327                                948         163

reported by the scanner itself: 308 of 308 found flaws

new on CISA's list without a line in the plan: 0
lost since the last run: 0
```

```
content of 2026-12-26, signed

                flaws  ransomware  added in 2026
found             521         100             66
no way in         320          92             91
unknown            23           5              3
other program      11           2              4
never affected     19           1              2
open              973         166            217

reported by the scanner itself: 521 of 521 found flaws
```

With the ways of Linux, devices and Windows of the same day, joined:

```
content of 2026-12-26, signed

                flaws  ransomware  added in 2026
found            1058         246            243
no way in          82          22             23
line              140          22              6
unknown            25           6              2
other program       4           1              1
never affected     10           1              0
open              548          68            108

reported by the scanner itself: 1058 of 1058 found flaws

new on CISA's list without a line in the plan: 0
lost since the last run: 0
```

In the count before, of the 320 that waited for a way in, 242 were about firewalls, gateways and other devices, 57 about products of Microsoft beside Windows, and 21 about programs in the lists of makers. The column of prepared files in the second table had 558: 308 and the 213 of Windows were found then, and most of the others were in lists that the index does not take: Oracle's patches and industrial devices.

| Exit | When |
| --- | --- |
| 0 | Nothing lost, nothing to look at |
| 1 | A flaw that was `found` is not any more, a pair or a new flaw waits for a person, or the scanner did not report a found flaw. All are named |
| 2 | An input is missing, broken, older than `--max-age`, lost half of its flaws since the last run, or the states do not add up to CISA's count |

**Where the number goes:** `provaforge release --kev FILE` counts before and after and puts both into its result, with every flaw that was lost. Documents hold it between `<!-- attacked -->` and `<!-- /attacked -->`, and a test fails when one says "M of N attacked flaws" elsewhere. Open: the console can show the same count per customer, attacked flaws found and devices that nobody could judge.

**Every week** somebody runs it against the fresh list. A new flaw gets one line in one of the files of the plan, or the exit code stays 1.

## 7. The 30 flaws that fell through

| Flaw | CISA's product | Ransomware | Step |
| --- | --- | --- | --- |
| CVE-2020-0601 | Microsoft Windows |  | `day` |
| CVE-2020-1472 | Microsoft Netlogon | yes | `day` |
| CVE-2021-28550 | Adobe Acrobat and Reader |  | `ended-2` |
| CVE-2015-2590 | Oracle Java SE |  | `files-1` |
| CVE-2015-4902 | Oracle Java SE |  | `files-1` |
| CVE-2016-3427 | Oracle Java SE and JRockit |  | `files-1` |
| CVE-2020-12641 | Roundcube Roundcube Webmail |  | `files-3` |
| CVE-2026-33634 | Aquasecurity Trivy |  | `libs-1` |
| CVE-2018-15133 | Laravel Laravel Framework |  | `libs-2` |
| CVE-2021-21315 | Npm package System Information Library for Node.JS |  | `libs-2` |
| CVE-2025-29927 | Vercel Next.js |  | `libs-2` |
| CVE-2025-54313 | Prettier eslint-config-prettier |  | `libs-2` |
| CVE-2025-55182 | Meta React Server Components | yes | `libs-2` |
| CVE-2019-17558 | Apache Solr |  | `libs-3` |
| CVE-2026-32202 | Microsoft Windows |  | `load` |
| CVE-2020-16010 | Google Chrome for Android UI |  | `never` |
| CVE-2023-4211 | Arm Mali GPU Kernel Driver |  | `never` |
| CVE-2024-4610 | Arm Mali GPU Kernel Driver |  | `never` |
| CVE-2015-4852 | Oracle WebLogic Server |  | `oracle` |
| CVE-2016-8735 | Apache Tomcat |  | `pkg-1` |
| CVE-2026-97229 | GitLab Community Edition and Enterprise Edition |  | `pkg-1` |
| CVE-2022-23131 | Zabbix Frontend |  | `pkg-2` |
| CVE-2019-5544 | VMware VMware ESXi and Horizon DaaS | yes | `vmware` |
| CVE-2024-29059 | Microsoft .NET Framework |  | `win-10` |
| CVE-2025-0411 | 7-Zip 7-Zip |  | `win-4` |
| CVE-2025-6218 | RARLAB WinRAR |  | `win-4` |
| CVE-2025-8088 | RARLAB WinRAR | yes | `win-4` |
| CVE-2019-15752 | Docker Desktop Community Edition |  | `win-5` |
| CVE-2024-4577 | PHP Group PHP | yes | `win-6` |
| CVE-2025-2783 | Google Chromium Mojo |  | `win-1` |

CVE-2026-33634 is an attack on the tools of developers: the scanner Trivy 0.69.4 and versions of LiteLLM and `telnyx` were poisoned. The step finds the poisoned versions of the packages. The build actions that were changed are lines in a repository and stay unseen.

## 8. Not verified

- **Sections 1.3 to 4.5 are the plan of 2025-12-25** and were not written again. What was built since then, and tried on what, stands in section 4.6, `docs/LIMITS.md` 7.4b to 7.4d and `docs/DEVICES.md`. A step that 4.6 does not name was not begun, and its places marked [A] or [S] must be seen once before a check relies on them.
- Hours are estimates. The order can change when one is off by half. After steps 0 to 4 they are corrected with what was measured.
- "Finds" counts what the data and the way in allow. The machines of the proof are made by the test, so a found flaw shows that the scanner understands the documented form, and not that a real machine has that form.
- The sorting of the 1,585 records into field, words and sentence was done by patterns. For 615 records the copy had no sentence. There the entries of the three parts were taken.
- The 253 were checked by package name. Whether each row is right was not checked again.
- Whether the version objects of SNMP exist on every model and release. They come from a library's source and not from a device.
- The order counts flaws. How common a product is at real customers is not in any source that we may use.
- What a login with a stored password means for the promise to customers is a decision of the owner.
- Sources that refused stand in the three parts. Nothing was done to get around them.
