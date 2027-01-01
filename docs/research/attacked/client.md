# Attacked flaws: Microsoft, Adobe, Apple, browsers, phones, desktop programs

Written 2026-12-25. Input: the 1,585 flaws of `uncovered-2026-12-25.json`. This part holds **625** of them, 135 with ransomware. Each has one line in `client.json`.

Marks: [V] page or file opened today at the address given. [M] measured today on the CVE records, on the prepared rows or on a page. [R] read in the earlier papers of this repository, W = `platforms/windows.md`, O = `platforms/others.md`, T = `sources:docs/research/sources/things.md`, F = `sources:.../flaws.md`. [S] seen only as text of a search result. [A] assumed, a test has to show it. "sug" is `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/<CVE>`, read for research and not copied into data. **Nothing here has run on Windows or on a Mac.**

> **Corrected later the same evening** (`docs/ATTACKED_FIRST.md` section 2). The numbers below are those of the first count.
> - CVE-2025-22224 and CVE-2025-22226 now stand only in `device.json`, for ESXi. `client.json` has 623 lines. Workstation is still affected and belongs to the step `win-5`.
> - Six more macOS records have a field that must not be used: CVE-2021-1782, 2021-30657, 2021-30860, 2021-30869, 2021-31010, 2022-32917. Beside the right version it holds one of iOS ("below 14.4", "below 15.7") or a year ("below 2021"). With the 14 of section 6 these are 20 of 44.
> - The key `step` in `client.json` names the step of `docs/ATTACKED_FIRST.md` that opens the flaw.

## 0. Result

| When | Flaws | With ransomware | What it is |
| --- | --- | --- | --- |
| Now, with what exists | 10 | 1 | OMI (Microsoft's management agent on Linux), Chrome on Linux |
| After a small new fact | 22 | 3 | ColdFusion, Adobe Commerce and Magento |
| Needs Windows | 454 | 129 | Windows, Exchange, SharePoint, SQL Server, Office, Internet Explorer, Acrobat, Flash, WinRAR, drivers and others |
| Needs a device | 48 | 0 | macOS, VMware Fusion |
| Later | 17 | 2 | Windows 2000 to 2008, Experience Manager, BlazeDS and other single ones |
| **Never** | **74** | 0 | Phones, chips in phones, Microsoft's own cloud, TeleMessage |

Five things matter most:

1. **The first Windows machine decides about 454 flaws.** No other step in this part comes near. Tests W1 and W5 of W section 9 stay the gate.
2. **The prepared Windows data covers less than its count says.** It names 182 of the attacked Microsoft flaws, but only 126 with a repaired build. For 56 it can only answer "unknown" [M]. Among these are the flaws behind WannaCry (CVE-2017-0144 and its sisters).
3. **84 flaws, 41 of them with ransomware, can be opened with one rule** and a table that Microsoft publishes under a free licence: the month of the installed update against the day the flaw was published (section 2.3). About 6 hours. This is the best return in this part.
4. **An attacked flaw of this month is held back by our own safety rule.** CVE-2026-105519 (web server of Windows, repaired on 2026-12-10 outside of the monthly cycle) counts as "undetermined", because only one flaw names its build. A person has to confirm it (section 2.2).
5. **The number in a CVE record is not always the truth.** For 14 of 44 attacked macOS flaws the field names a version that is still open, and the sentence in the same record names the right one [M]. A reader that takes the field would call open Macs repaired (section 6).

**Leave alone:** phones, tablets, watches and their chips. Section 5 says why, and what to offer instead.

## 1. How it was measured

- All 625 records, and 51 of neighbours, were fetched one by one from the CVE List on GitHub (676 requests, a pause after each). Only the part of the maker was read.
- "Prepared" means the rows of 2026-12-25 that `pipeline/provaforge/cvelist` made from the whole list. They were read, not made again.
- "CVE List enough" means: with this record alone, without another page, a machine can be called affected or repaired. "Field" is the structured version, "sentence" the description. Fields were counted by code and the results of Adobe, Apple, Exchange, Office and SQL Server read by eye.
- Hours are agent hours, test and attack included, one common guess and not measured. They fit the sizes of PLATFORMS section 5. **A shared base of 8 hours comes on top**: reader for the list of installed programs, for the version of a named file and for named registry values on Windows (fact `parts`, stage 15).

**Words in `client.json`**

| `way` | Read from inside |
| --- | --- |
| `windows-build` | Build of Windows against the repaired build |
| `windows-build-confirmed` | The same, after a person has confirmed a rare build |
| `windows-month` | Month of the installed cumulative update, rule 2.3 |
| `windows-setting` | A registry value or a setting of the web server decides, a version is not enough |
| `release-ended` | The release of Windows, macOS or Internet Explorer gets no repairs any more. One finding for the machine, with the attacked flaws that name it. Each flaw itself stays unknown |
| `presence` | The program is there and gets no repairs any more. One finding for the program |
| `file-version`, `registry-version`, `program-list` | Version of a named file, a named registry value, or the entry in the list of installed programs |
| `package` | Package manager of Linux |
| `update-file` | File of the installed ColdFusion update |
| `patched-files` | The repair changes files and not the version |
| `os-version`, `mac-app` | Version of macOS, or `Info.plist` of an app |
| `library-file` | A library inside of another program |
| `none` | Nothing to read |

| `data` | Who says what is fixed | Colour |
| --- | --- | --- |
| `cve-list` | The fields of the record, sometimes with several versions in one text | green |
| `cve-list-text` | Only the sentence of the record is right or complete | green |
| `cve-list-later-bound` | The record names no build. A later record of the same product does, and updates are cumulative: at or above it the flaw is repaired, below it unknown | green |
| `microsoft-docs` | Repositories of Microsoft with a free licence: `MicrosoftDocs/azure-docs` and `SupportArticles-docs` (CC BY 4.0), `microsoft/CSS-Exchange` (MIT) | green |
| `end-of-support` | endoflife.date (MIT) with the page of the maker beside it | green |
| `android-bulletin` | Android bulletins in OSV (CC BY 4.0) | green |
| `vendor-page-fact` | One number or value, typed by a person with the address | facts only |
| `none` | Nobody says it in a form that helps | |

## 2. Windows and Internet Explorer: 284 flaws, 83 with ransomware

| Group | Flaws | Ransom. | Way | CVE List enough | Hours |
| --- | --- | --- | --- | --- | --- |
| 2.1 Prepared with a build | 125 | 30 | `windows-build` | 125 | 1 |
| 2.2 Prepared, build held back | 3 | 1 | `windows-build-confirmed` | 3, after a person | 1 |
| 2.3 Named without a build, 2016 to 2021 | 62 and 22 of Internet Explorer and the old Edge | 35 and 6 | `windows-month` | 0 | 6 |
| 2.4 A setting decides | 1 (CVE-2013-3900) | 0 | `windows-setting` | 0 | 3 |
| 2.5 Only releases that ended | 50 and 21 of Internet Explorer | 9 and 2 | `release-ended` | 0 | 3 |

ChakraCore as a library of its own (CVE-2018-8298) is in section 4.6, so Internet Explorer has 44 lines in `client.json`.

**Place (all groups).** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, `CurrentBuildNumber`, `UBR`, `InstallationType`. Installed updates from `Win32_QuickFixEngineering` (W 3). Internet Explorer 11 on Windows 10 has no patch level of its own: "Internet Explorer 11 changes its version with each update in the second part with the according OS-Build information", `11.3986.14393.0` for build 14393.3986 [V https://learn.microsoft.com/en-us/previous-versions/troubleshoot/browsers/general/information-about-ie-version].

**From outside.** The greeting of SMB or Remote Desktop shows the release and never the monthly update (PLATFORMS 6). That is enough for "this release ended". That SMBv1 is still offered can be seen and is a `weakness`, not one of these flaws.

### 2.1 Prepared with a build

Nothing to research. Before release: W1 (real answers), W5 (does the number change before the restart), hotpatch rule of PLATFORMS 2.5.

A build alone does not tell the whole truth for these. They belong into stage 16, shape `windows-build-and-setting`:

| Flaw | What else decides | Source |
| --- | --- | --- |
| CVE-2021-36934 | Shadow copies from before the update keep the open rights: "Fully mitigating this vulnerability involves deleting shadow copies" | [V https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2021-36934] |
| CVE-2021-34527, CVE-2021-1675 | Value `RestrictDriverInstallationToAdministrators` = 0 weakens a repaired machine | W 6, no. 4 |
| CVE-2026-33824 | A machine "with Internet Key Exchange (IKE) version 2 enabled". Microsoft advises to block UDP 500 and 4500 and says that this does "not replace installing the security update" | [V sug] |
| CVE-2026-56155, CVE-2025-59287, CVE-2020-1350 | Role: AD FS, WSUS, DNS | names of the records, W 6 |
| CVE-2021-42278, CVE-2021-42287, CVE-2022-26923 | Only domain controllers judge. The repair works in the domain, not on the single machine | [A], look at Microsoft's texts |
| CVE-2021-36942, CVE-2022-26925 | Relay to certificate services needs Extended Protection as well | W 2.4 |

### 2.2 Three builds that our rule does not believe

Rule 3 of PLATFORMS 4.2 holds back a build that at most three CVEs name. That is right for mistakes, and wrong for repairs outside of the monthly cycle. All three attacked flaws are such repairs [M]:

| Flaw | Builds, for example | What confirms it |
| --- | --- | --- |
| **CVE-2026-105519**, IIS, published 2026-12-10 | Server 2016 `14393.9784`, 2019 `17763.9625`, 2022 `20348.6019`, 2025 `26100.34034`, Windows 11 24H2 `26100.10251` | One flaw names a build for 12 releases, each 2 to 5 above the build of December (Server 2019: `17763.9623`) [M]. Microsoft's own list has "Latest Cumulative Update (LCU), out-of-band" of 10-Dec-26 for Server 2016, 2019 and 2022, KB 5143581, 5143582, 5143584 [V https://raw.githubusercontent.com/MicrosoftDocs/azure-docs/HEAD/articles/cloud-services-extended-support/cloud-services-guestos-microsoft-security-response-center-releases.md] |
| CVE-2025-59287, WSUS | Server 2019 `17763.7922`, 2025 `26100.6905` | One flaw, a build for every server release, each 3 to 6 above that of October 2025 and below that of November [M] |
| CVE-2021-34527, Print Spooler | Server 2016 `14393.4470`, 2019 `17763.2029` | Published 2021-07-02, between two monthly days. The builds lie between those of June and July 2021 [M]. Newer releases have a normal build |

A person needs about 15 minutes for `--reviewed`. **Proposal for the rule:** a rare build that one CVE names for many releases at once, always above the monthly build before it, goes to a person **the same day** when CISA lists the flaw.

CVE-2026-105519 also names five versions of Visual Studio, and Microsoft says "You are not protected until the restart is complete" [V sug]. So a due restart keeps it open.

### 2.3 Named without a build: why, and the rule that opens them

**Why the prepared rows do not hold them** [M]:

| Reason | Flaws |
| --- | --- |
| Microsoft wrote builds into its records from March 2021 on. Older records name the release only | 53, in the rows as "undetermined" |
| The product is written as `n/a` and the releases stand in the sentence | 6: CVE-2016-3309, 2016-3393, 2016-7255, 2016-7256, 2018-0824, 2019-0543 |
| The product is "Microsoft Windows". The reader wants a name that begins with "Windows" | 2: CVE-2017-0263, 2017-8543 |
| The product is a part: "XML Core Services" | 1: CVE-2017-0022 |
| The product is "Internet Explorer", "Internet Browser" or the old Edge. On Windows 10 and Server 2016 and later the repair comes with the update of Windows | 22 |

**The rule.** Updates of Windows are cumulative (W 4.1). Microsoft's list for its cloud images names the KB number of the cumulative update of each month for Server 2016 (2016-10 on) and Server 2019 (2019-01 on). Windows 10 1607 and 1809 use the same ones [A, confirm on one machine]. Licence CC BY 4.0. Found by code: 51 of 55 months for Server 2016 and 27 of 30 for Server 2019 up to April 2021. May 2019 is there under another name (KB 4505052, 4505056) [M].

| The machine | Answer for a flaw published on day D |
| --- | --- |
| Build at or above the first build in the table `months` that is not older than day D. For flaws from before March 2021 that is the lowest build the CVE List knows for the release | repaired. No new data needed. This answers nearly every living machine |
| Its cumulative update is from day D or later | repaired |
| Its cumulative update is from a month before that of D | `exposed`: whole months are missing |
| Same month, but before D | unknown |

"Repaired" here means what PLATFORMS 2.5 allows: no "not affected" before test W5 is answered, and none while a restart is due.

**Compare days, not months.** 72 of the 84 were published within three days of the monthly day. The other 12 need a person's look [M]. CVE-2018-8653 (2018-12-20) and CVE-2019-1367 (2019-09-23) were published after the update of their month, so "same month" would call an open machine repaired. CVE-2017-0037 was published before its repair existed.

Not decided by an update: CVE-2020-1040 (RemoteFX). Microsoft's text tells to stop using it and names no build [V sug]. Keep it unknown while the feature is on, fact [A].

CVE-2019-0541 also affects Office. CVE-2021-26411 and CVE-2021-27085 have a build in the record, but that of release 1803 (`10.0.17134.2087`) for all: do not use it [M].

### 2.4 WinVerifyTrust, CVE-2013-3900

No update repairs it. `EnableCertPaddingCheck` below `HKLM\Software\Microsoft\Cryptography\Wintrust\Config`, on 64 bit also below `Wow6432Node`, as number or as text "1" (W 6, no. 9). Shape `fix-by-setting`. Every Windows without the value is a finding, so expect it on nearly all machines, and show it as one line for the fleet.

### 2.5 Releases that ended

These flaws name Windows 7, 8, 8.1, Server 2008, 2008 R2, 2012, 2012 R2 or older, Windows 10 before 1607, or versions between 1703 and 21H1. No separate check for each: one finding "this release gets no public repairs since ...", with the attacked flaws that name it, each "unknown". Dates: endoflife.date has all of them (`windows`, `windows-server`, `internet-explorer`) [V https://endoflife.date/api/v1/products/].

- Ten name nothing newer than Server 2008 (CVE-2002-0367, 2004-0210, 2008-0015, 2008-4250, 2009-1123, 2009-1537, 2011-2005, 2013-5065, 2015-1701, 2017-7269). The set-up over SSH does not exist for these systems. Only the greeting from outside can name the release: `later`, stage 25.
- Server 2012 R2 and older have no update number in the build. For 2020 to 2025 the list of 2.3 also has their monthly KB numbers. It could answer single flaws for a customer who pays for updates. Not planned.
- Internet Explorer 11 is not gone: servers and LTSC releases still get repairs for it (`11-server`, `11-ltsc` until 2031 at endoflife.date) [V]. There it is judged by 2.3.

## 3. Microsoft products beside Windows

### 3.1 Table

| Product | Flaws | Ransom. | CVE List enough [M] | Colour | Hours |
| --- | --- | --- | --- | --- | --- |
| Exchange Server | 20 | 14 | 16 name a build, 1 of them misleads (CVE-2024-21410) | green | 6 |
| SharePoint Server | 15 | 8 | 14 | green | 4 |
| SQL Server | 2 | 1 | 0. Builds with dates in Microsoft's repository | green | 3 |
| .NET Framework | 3 | 1 | 1 | green | 5 |
| Defender engine and platform | 5 | 1 | 3 | green | 2 |
| Office, flaws since 2021 | 13 | 1 | 12 name a build for some edition, 2 for a Windows edition with Click-to-Run | green | 5 |
| Office, older flaws | 34 | 4 | 0 | green | 2 |
| OMI on Linux | 4 | 1 | 4 | green | 3 |
| Silverlight | 3 | 2 | 3, sentence | green | with Flash |
| Configuration Manager, Skype for Business Server, App Installer | 1 each | App Installer | 0, 1, 0 | facts only | 4 together |
| Forefront TMG | 1 | 0 | 0 | green | later |
| Azure API Management, Partner Center, Power Pages | 3 | 0 | nothing to install | none | never |

### 3.2 Exchange Server (20, 14 with ransomware)

- **Place.** Version of `<install>\bin\ExSetup.exe` [V https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates], [R W 3].
- **Data.** CVE List, one row per cumulative update. Microsoft's table in `CSS-Exchange` (MIT) has the build of every security update up to December 2026 and an own list of flaws by update [V https://raw.githubusercontent.com/microsoft/CSS-Exchange/main/Shared/Get-ExchangeBuildVersionInformation.ps1, .../Diagnostics/HealthChecker/Analyzer/Security/Invoke-AnalyzerSecurityCveCheck.ps1]. It closes CVE-2020-0688 (update of February 2020). **A word on clean room:** the second file belongs to a checking program of Microsoft itself. The sources team counted it as green. We take dates and builds, no logic.
- **CVE-2026-145693** (December 2026): the CVE record names no build, only "-". Microsoft's page speaks of "the December 2026 security update" [V sug], and the table has `15.2.2562.58` and, for CU1, `15.2.2956.6`. Without the table the newest attacked flaw stays unknown.
- **A setting decides:** CVE-2024-21410 (Extended Protection). The record gives CU13 the build of CU14 (`15.2.1544.004`). A CU13 with the setting on is protected, and a CU14 where it was switched off is not. CVE-2018-8581: "unexploitable if the DisableLoopbackCheck registry value is removed", `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` [V sug].
- **Traps.** The Emergency Mitigation service puts a rule into the web server and does not change the version. Microsoft: "a temporary, interim fix" [V https://learn.microsoft.com/en-us/exchange/exchange-emergency-mitigation-service]. It covers CVE-2022-41040, 2026-42897 and 2026-145693. Say `affected` and name the rule if it is there. Leading zeros in builds. 2016 and 2019 ended on 2025-10-14 and still have builds up to October 2026, for customers who pay [V endoflife.date, CSS-Exchange].
- **Outside.** The web login gives a build away [A]. `potential`.
- **Lab.** Trial of 180 days [A], needs a domain. The heaviest lab of this part: 6 to 8 GB of memory [A].

### 3.3 SharePoint Server (15, 8 with ransomware)

- **Place.** Version of a core library, or the entry in the list of installed programs. `Get-SPProduct` lists the updates per server, but needs rights in the farm [V https://learn.microsoft.com/en-us/powershell/module/microsoft.sharepoint.powershell/get-spproduct]. Which file carries the number of the update is [A].
- **Data.** CVE List: 14 of 15, all three editions, consistent. CVE-2019-0604 has no build. "SharePoint updates are cumulative, so each update contains all of the fixes that have been released up to that point" [V https://learn.microsoft.com/en-us/officeupdates/sharepoint-updates], so any build from March 2021 on clears it.
- **Traps.** The configuration wizard must have run after the update: a repaired file without it is "unknown" (W 3). Subscription Edition: before March 2023 two updates per month, both needed [V same page]. 2016 and 2019 ended on 2026-07-14 [V endoflife.date]. CVE-2025-53770: the update does not undo an earlier attack (W 6, no. 13).
- **Shape** `package-only` first, AMSI setting later. **Lab:** trial with SQL Server and a domain [A].

### 3.4 SQL Server (2, 1 with ransomware)

- **Place.** Version of `sqlservr.exe` per instance, or `SERVERPROPERTY('ProductVersion')` [V https://learn.microsoft.com/en-us/sql/t-sql/functions/serverproperty-transact-sql].
- **Data.** Both records say "unspecified". The build tables of Microsoft (CC BY 4.0) carry updates of exactly the days of publication: 2019-07-09 (`13.0.5101.9`, `13.0.5366.0` and others) and 2020-02-11 (`13.0.5102.14`, `13.0.5622.0`) [V https://raw.githubusercontent.com/MicrosoftDocs/SupportArticles-docs/0dcd6fbde7e31eb29dd1fee9b2a9d35aecf8c7c3/support/sql/releases/sqlserver-2016/build-versions.md]. New flaws are in the CVE List with builds for each branch.
- **Traps.** Two lines per version (GDR and CU): the higher number of one line says nothing about the other. CVE-2020-0618 is in Reporting Services, which can stand on another machine than the database.
- **Outside.** The first answer of the protocol holds "version of the sender" with build number, before any login [V https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868]. Truthful as `potential`.
- **Lab.** Free Developer edition, also as a Linux container (O C).

### 3.5 .NET Framework (3, 1 with ransomware)

- CVE-2026-142748 (December 2026) has builds, several numbers in one text: `2.0.50727.9192`, `4.8.9366.0`. Scheme `dotnetfx` of PLATFORMS 2.4, not built.
- The other two have none. The CVE List names builds since December 2021, and updates are cumulative [A], so a later one clears them.
- **Place.** File versions below `C:\Windows\Microsoft.NET`. Which file each number belongs to is in no source that was opened [A]. The list of installed updates below `SOFTWARE\...\Microsoft\Updates` needs "an account with administrative privileges" [V https://learn.microsoft.com/en-us/dotnet/framework/install/how-to-determine-which-net-framework-updates-are-installed].
- **Trap.** On Windows 10 and later this is an update of its own: a current Windows can have an old .NET. Microsoft wrote on 2026-12-23 that the December updates "were not being offered to Hyper-V systems" [V sug]. So this one will be missing on many servers.
- Old machines can be judged by KB number: the list of 2.3 has the cumulative .NET updates too.

### 3.6 Defender (5, 1 with ransomware)

- **Place.** `AMEngineVersion` and `AMProductVersion` of `Get-MpComputerStatus` [V https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus]. Platform also as a folder name: `%ProgramData%\Microsoft\Windows Defender\Platform\<version>` [V https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates].
- **Data.** Three flaws of 2026 have a number: engine `1.1.26040.8`, platform `4.18.26030.3011` and `4.18.26040.7`. An engine at or above the first also clears CVE-2017-8540 (`1.1.13704.0`) and CVE-2021-1647 (`1.1.17700.4`), numbers [V sug].
- **Traps.** Two numbers, engine and platform, each with its own flaws. It updates by itself every month, and the update can be rolled back. When Defender is off its files stay: Microsoft says such systems "are not in an exploitable state" [V sug, CVE-2021-1647]. Say `affected`, name the state.

### 3.7 Office (47, 5 with ransomware)

- **Place, and a correction.** W 3 and W 5 read `VersionToReport`. Microsoft now says: "Don't use the following registry value as a source of truth", it is "an internal Office telemetry value". Right is `OfficePackageVersion` and `OfficeProductReleaseIds` below `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0` [V https://learn.microsoft.com/en-us/microsoft-365-apps/updates/microsoft-guidance-on-office-build-install]. Office from an installer file (2016 and older): version of each program.
- **Data.** For the attacked flaws the records name builds for the 2013 and 2016 installer editions, and mostly an address (`aka.ms/OfficeSecurityReleases`) for the others.
- **New, and it helps:** Microsoft writes real builds for LTSC 2021 and 2024 **since September 2026**: 642 and 650 entries in four months. For Microsoft 365 Apps only in September 2026, 101 entries [M]. "Security updates are cumulative" in every channel [V https://learn.microsoft.com/en-us/deployoffice/overview-update-channels]. So an LTSC 2024 at or above `16.0.17932.20976` and an LTSC 2021 at or above `16.0.14334.20906` have the repairs of all attacked Office flaws published before. Below that: unknown. For Microsoft 365 Apps the same with the September build of its own line, else unknown.
- **Older flaws (34).** They name Office 2000 to 2016 and Office for Mac. All these ended, 2016 on 2025-10-14 [V endoflife.date]. One finding for the program. Three of them (CVE-2017-11882, 2018-0798, 2018-0802) are the old equation editor: the file `EQNEDT32.EXE` or a compatibility flag tells more than the version [S https://support.microsoft.com/en-US/servicing/Office/how-to-disable-equation-editor-3-0].
- **Traps.** One record writes `5215.1000` for `16.0.5215.1000`. Office 2016 has one update per program, so Word can be new and Excel old. LTSC 2021 ended on 2026-10-13 and still got builds in November and December [M].
- **Lab.** Trial of Microsoft 365 Apps [A]. **Outside:** nothing.

### 3.8 OMI, Microsoft's management agent on Linux (4, 1 with ransomware)

- **The one Microsoft product that today's scanner can reach.** RPM and DEB packages with the name `omi` [V https://raw.githubusercontent.com/microsoft/omi/master/README.md].
- **Data.** Repaired from `1.6.8-1` in all four records, written as "OMI Version 1.6.8-1" [M]. The form of the version inside of the package is [A]: `1.6.8.1` or `1.6.8-1`.
- **Setting.** Only with a port for HTTP or HTTPS can it be reached over the network. Microsoft says that "most Azure services that use OMI deploy it without exposing the HTTP/S port" [V sug]. File `/etc/opt/omi/conf/omiserver.conf`, inside the paths that the scanner may read. Shape `file-setting`: a check may say exposed, never "not exposed". Three of the four flaws need a local account and no port at all.
- **Traps.** It arrives inside of other products (Log Analytics, Operations Manager, Azure extensions) and nobody installed it on purpose. The rows need the rule for builds of another vendor (SPEC 5.2).
- **Lab.** Free, MIT licence, container.

### 3.9 Small ones

| Product | Place | Fixed | Trap |
| --- | --- | --- | --- |
| Configuration Manager, CVE-2024-43468 | `Version` of the site (class `SMS_Site`) [V https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/servers/configure/sms_site-server-wmi-class], and the installed updates of the console | Hotfix KB 29166583 for 2303, 2309 and 2403 [V https://learn.microsoft.com/en-us/intune/configmgr/hotfix/2403/29166583 and the pages of 2303 and 2309] | **The record says "below 5.00.9106", which is release 2303.** Unpatched 2303, 2309 and 2403 would count as repaired. The first hotfix was taken back on 2024-09-05. Secondary sites need a step of their own |
| Skype for Business Server, CVE-2023-41763 | List of installed programs [A] | `6.0.9319.869` (2015). For 2019 the record writes `7.0.246.530`, all builds of that product are `7.0.2046.x` [V https://learn.microsoft.com/en-us/skypeforbusiness/sfb-server-updates]: a typing error | Several parts, each with an own number |
| App Installer, CVE-2021-43890 | Store app `Microsoft.DesktopAppInstaller` [A] | 1.16 repaired it, `1.21.3421.0` switches the protocol off [V sug]. The record says "publication" | Per user. Policy `EnableMSAppInstallerProtocol` |
| Silverlight | Presence | Ended 2021-10-12 [A]. Last attacked bound `5.1.41212.0` | One finding with Flash |
| Forefront TMG 2010 | Presence | Ended [A] | Nobody installs it now |

## 4. Adobe, browsers, archive and office programs, VMware, Samsung server

### 4.1 Adobe ColdFusion (16, 3 with ransomware)

- **Place.** The installed update leaves its file in `{cf_install_home}/{instance_name}/lib/updates` and a folder `hf-updates/hf-2023-00019-330899`. "After applying this update, the ColdFusion build number should be 2023,0,19,330899" [V https://helpx.adobe.com/coldfusion/kb/coldfusion-2023-update-19.html]. **New fact: names of the files in this one folder, per instance.** Works on Linux and Windows.
- **Data** [M]. The field is right in 3 of 16. In 5 it holds one line only: `0 to 2021.12`, while the sentence says "2023.6, 2021.12 and earlier". A plain reader would call an open ColdFusion 2023 repaired. The sentence is right in 12. The four of 2013 name versions 9 and 10 and no repair.
- 2018, 2016, 11 and 10 ended, 2021 on 2025-12-09 [V endoflife.date]. Version 9 is missing there. Five of the flaws are answered by that alone.
- **Colour.** CVE List green. Adobe's bulletins: ask first. **`www.adobe.com` says in its robots.txt that "The use of robots or other automated means ... without the express permission of Adobe is strictly prohibited"** [V], so nothing is fetched from there by program. `helpx.adobe.com` has no such sentence. New bulletins stand on the Adobe Trust Center since October 2026.
- **Setting.** On an application server of its own ColdFusion needs `-Djdk.serialFilter=...` in the start file, and "Applying the ColdFusion update without a corresponding JDK update will NOT secure the server" [V https://helpx.adobe.com/security/products/coldfusion/apsb23-40.html]. Shape `setting-combination`, second step.
- **Outside.** That it is ColdFusion, not which update.
- **Lab.** Trial and developer edition, container images of the maker [A], terms not read. **5 hours.**

### 4.2 Adobe Commerce and Magento (6, 0)

- **Place.** `composer.lock` in the folder of the shop has the version. New small fact, on Linux.
- **The big trap.** Since July 2026 the monthly repairs are "Isolated patch files only, and Composer packages aren't published alongside them" [V https://experienceleague.adobe.com/en/docs/experience-cloud-kcs/kbarticles/ka-37421]. **The version stays the same when a shop is repaired.** `2.4.9-2026-jul` is a name in the bulletin and stands in no file. CVE-2026-75650 is repaired by a hotfix file only, and so was CVE-2025-54236 for weeks. The patches are "non-cumulative and must be applied in sequence".
- **What can be said.** Old version: `affected` stands, with "unless a patch was applied". Newest version: unknown until the patch is seen.
- **How a patch is seen.** Adobe ships a tool with each patch, `vendor/bin/patch-status`. It gives JSON "for scanners", but "can write cache files, temporary dry-run files, and audit-log entries" [V https://experienceleague.adobe.com/en/docs/commerce-operations/tools/commerce-version-tool/intro]. That breaks our promise to change nothing, so Provaset does not start it. The way is a fact that reads a few named files and looks for the changed line. Whether a shop has the tool at all already tells that a monthly patch was applied.
- **Data** [M]. All six have a number. Three put all lines into one text (`2.4.9, 2.4.8-p5, ...`), two name only the last line in the field and all of them in the sentence. One record writes "Hotfix for CVE-2026-7565" for CVE-2026-75650.
- **Outside.** `/magento_version` answers edition and the first two numbers, no more [V https://raw.githubusercontent.com/magento/magento2/2.4-develop/app/code/Magento/Version/Controller/Index/Index.php]. Good for "it is there".
- **Lab.** Magento Open Source is free, patches from 2.4.6 on too. PHP, database, search engine: a large container set. **8 hours.** Colour: affected versions green, patch files facts only.

### 4.3 Acrobat and Reader (23, 2 with ransomware)

- **Place.** `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Acrobat.exe` or `AcroRd32.exe` leads to the program, its version resource has the number [V https://helpx.adobe.com/jp/acrobat/kb/511265.html, of 2021]. Users report that the program file can lag behind its library [S], so compare with the list of installed programs.
- **Data** [M]. Sentence right in 23 of 23, field in 3. **One field misleads:** CVE-2023-26369 names only the line of 2020.
- 17 of 23 are from before 2018 and need Reader 11 or older. Still worth a line: such old copies live on terminal servers.
- **Traps.** Lines (continuous, 2024, 2020) must not be mixed. Windows and macOS have other last numbers: `24.001.30362 (Win), 24.001.30360 (Mac)`. Year with two or four digits (`2020.009` and `20.009`).
- Shape `package-only`. Lab: Reader is free. **3 hours.**

### 4.4 Flash Player (35, 5) and Silverlight (3, 2)

Ended on 2020-12-31: "Adobe will not issue Flash Player updates or security patches" [V https://helpx.adobe.com/flash-player.html]. **Presence is the finding.** Microsoft's KB 4577586 removes only the copy that came with Windows: "If you installed Adobe Flash Player manually from another source, it will not be removed" [V support.microsoft.com, KB4577586]. All 35 records have a version in the sentence, if anybody asks for the single flaw [M]. Look for the list entry, and for the files below `System32\Macromed\Flash` [A]. Adobe AIR is another program. **2 hours for both.**

### 4.5 Browsers

| | Chrome (6, 0) | Firefox (3, 0) |
| --- | --- | --- |
| Place | Linux: package `google-chrome-stable` [A], read today. Windows: list of installed programs, or version of the program | Windows: list of installed programs. Linux: package |
| Data [M] | 2 in the field, 4 in the sentence, for example 65.0.3325.146. All before 2019 | 3 in the sentence, Firefox 22 and older |
| Colour | CVE List green | CVE List and Mozilla's repository (MPL 2.0) green |
| Trap | Up to the restart of the browser the old one runs. Copies in the profile of a user. Programs with a browser inside have an old V8 and are not Chrome | ESR is a line of its own |
| Hours | 2 | 1 |

The nine flaws are old and hardly anybody has them. **The gain is another one:** the CVE List has 7,085 flaws of Chrome with a build (W 5), and Chrome from Google's own package on Linux gets no answer today. The old Edge and Internet Explorer are in section 2.

### 4.6 Rare server parts, later

| Product | Why later |
| --- | --- |
| Experience Manager (2) | Version at `/system/console/productinfo` [V release notes on experienceleague.adobe.com], but both repairs are hotfixes that leave it: `6.5.0-0108` for Forms on JEE, `GRANITE-61551` for 6.5.23 [V https://helpx.adobe.com/security/products/aem-forms/apsb25-82.html, .../experience-manager/apsb25-90.html]. No free edition. Setting: Forms on JEE only |
| BlazeDS (1, ransomware) | A Java library of 2010 inside other products. Belongs to the fact `jar` |
| ChakraCore as a library (1) | The same, for .NET programs |

### 4.7 WinRAR (2, both with ransomware) and WPS Office (1)

- **Place.** List of installed programs [A]. WPS Office also per user, below `HKEY_USERS`.
- **Data.** WinRAR: sentence, "before 6.23" and "prior to and including 5.61". WPS: field, `12.2.0.13110` to below `12.2.0.16412`. For WPS the default is "unknown", so older versions stay unknown.
- **Trap.** WinRAR has no update of its own, so old copies are common. Copies without an installer are missed. `UNACEV2.dll` also came with other programs (CVE-2018-20250), and they are not found this way.
- 7-Zip has no attacked flaw in the input, but the same reader opens it. Lab free. **2 hours.**

### 4.8 VMware Workstation and Fusion (3, 0)

CVE-2025-22224 and 22226: Workstation below 17.6.3, Fusion below 13.6.3, both in the field. The same flaws in ESXi are in the prepared rows already. CVE-2020-3950 is Fusion, Remote Console and Horizon Client on macOS, sentence only. Place: list of installed programs [A]. Broadcom's own pages: ask first (F). Lab: free download with an account [A]. **1 hour.** Trap: the vendor field is `n/a` in two of three records, and `17.x` stands for a beginning.

### 4.9 Samsung MagicINFO 9 Server (2, 0)

A Windows server for advertising screens, no phone. Field: below `21.1050` and below `21.1052`. The second number counts, both flaws are of the same kind. Place: list of installed programs [A]. Trial [A]. **1 hour.**

### 4.10 macOS (47, 0)

- **Place.** `sw_vers`, version, extra letter and build (O B). Apple shows version and build in the same place [V https://support.apple.com/en-us/109033].
- **Data** [M]. 44 records have a macOS number in the field, 14 of them a wrong one, see section 6. With the sentence 46 of 47 are answered. CVE-2014-4404 speaks of iOS only.
- **Colour.** CVE List green. Apple's pages: ask first. AppleDB (MIT) for the newest build per model (T).
- **Traps.** A "Security Update 2021-005 Catalina" or a "Supplemental Update" keeps the version and changes only the build. Background improvements can be taken back: the Mac then "reverts to the baseline software update" [V https://support.apple.com/en-us/102657]. Apple repairs three releases at a time, and older ones not at all: they get the finding "ended" (14 on 2026-09-14 [V endoflife.date]).
- **Lab.** GitHub's macOS runners or a lent Mac (O B). The agent fits laptops better than SSH. **10 hours**, as in O B. No setting decides.

### 4.11 Drivers and desktop programs that no other part has (14, 5 with ransomware)

Not named in the task. They were in no other list on 2026-12-25, and they need the same base as the rest.

| Group | Flaws | Read | Data [M] |
| --- | --- | --- | --- |
| Drivers of GIGABYTE (4), Intel (`IQVW64.sys` below 1.3.1.0), Dell (`dbutil_2_3.sys`) | 6, 5 with ransomware | Is the file there, which version, is it a service. The four of GIGABYTE name versions of the programs that bring the driver | Sentence. Dell: field, version 2.3 |
| Notepad++ (below 8.8.9), McAfee Total Protection (below 16.0.30), TeamViewer (up to 14.7.1965), TrueConf Client (8.1.0 to 8.5.2), Dante Discovery (up to 1.2.0) | 5 | List of installed programs [A] | 2 field, 3 sentence |
| DAEMON Tools Lite, JAVS Viewer, ASUS Live Update | 3 | The same | 2 field, 1 sentence |

- **Trap of the drivers.** Attackers bring such a driver along. A machine without it is not safe from it, and one that has it is not under attack because of that. The finding is "an old driver with a known flaw lies here, remove it". It often stays when the program is gone.
- **Trap of the last three.** The maker's own installer was poisoned. A newer version does not undo what the old one did. The finding must say: look at this machine, an update is not enough.
- CVE-2025-15556 is a flaw of the updater of Notepad++, so the way of the next update decides, not the program.
- Lab: free downloads, old versions are hard to get [A]. **3 hours.**

## 5. Leave alone: 74 flaws

| What | Flaws | Why |
| --- | --- | --- |
| iPhone, iPad, Watch, Apple TV | 17 | No login, no read-only account, no package list. They are seldom in the network of the servers |
| Android itself, Google Pixel, Samsung phones | 27 | The same. The version says nothing, only the monthly patch level does, and a phone does not tell it to a stranger |
| Qualcomm, Arm Mali, MediaTek, Code Aurora, SIM card browser, firmware for small Arm chips | 22 | The records name chips and not versions of a driver that somebody could read: 12 of 12 for Qualcomm [M]. The maker of the phone ships the repair |
| WhatsApp on phones | 2 | An app on a phone |
| TeleMessage | 3 | A service, and "through 2025-05-05" is its state on a day |
| Azure API Management, Partner Center, Power Pages | 3 | Microsoft repairs its own service. A customer can not install anything |

**Why not a little bit.** From outside a phone shows a network name at most. "Seen, not judged" is true, everything beyond would be a guess. Provaset lists phones as devices and says "not checked, phones are outside of what we read".

**What to offer when a customer asks:** import the list of the device management (Intune, Jamf and others) as an inventory. It names model, system version and Android patch level. Data would be there: the CVE List for iOS, the bulletins in OSV for Android (green, CC BY 4.0). Samsung's own page is "no", its terms allow personal use only (F). Finding `potential`, confidence `inventory`. Only then do these flaws count. No hours planned.

Two WhatsApp flaws concern the desktop program (CVE-2019-18426 Windows, CVE-2025-55177 Mac): `later`, together with the store apps.

Arm and Qualcomm chips also sit in laptops and small Linux boards. A driver version there would need one case at a time. Not planned.

## 6. What the reader for the CVE List has to learn

Found while counting. Nobody changed code for this paper.

| # | Finding | Flaws here | Consequence |
| --- | --- | --- | --- |
| 1 | **Apple cuts the last number** in records of 2020 to 2023: field "below 13.5", sentence "fixed in macOS Ventura 13.5.2" | 14 of 44 macOS records, 29 of 54 that name iOS | A Mac with 13.5.1 would be "not affected". **Take the sentence, and when it names another version than the field, never the field** |
| 2 | Apple writes numbers of tvOS and watchOS below the product "macOS" ("below 8.1", "below 15.1") | at least 8 | Take only the sentence |
| 3 | Adobe puts several lines into one field, or only the last of them | 5 of 6 Commerce, 5 of 11 ColdFusion since 2017, 1 Acrobat | One rule for the form "versions A, B and earlier", tested on all Adobe records, else undetermined |
| 4 | Rare builds that are repairs outside of the cycle | 3 | 2.2 |
| 5 | Product names that do not begin with "Windows": "Microsoft Windows", "Internet Explorer 11", `n/a`, a component | 31 | 2.3. First step: read "Microsoft Windows" |
| 6 | A number that is true for another release or edition: CVE-2021-26411, 2021-27085, 2024-21410, 2024-43468 | 4 | Hand list with reason |
| 7 | Typing errors: `7.0.246.530`, `5215.1000`, "Hotfix for CVE-2026-7565" | 3 | Undetermined, a person corrects with the address |
| 8 | Words before the number: "OMI Version 1.6.8-1", "macOS Mojave 10.14.4", "cf2023U1" | several | Named forms per product, never a general "take the digits" |
| 9 | **A later build clears earlier flaws** where the maker says that updates are cumulative: Windows, SharePoint, Office, Defender | 6, and all old flaws of living machines | One rule: the lowest known build of a line ends the doubt about everything published before it. Needs the maker's sentence for each product |

## 7. Order

| Step | What | Hours | Opens | Needs |
| --- | --- | --- | --- | --- |
| 1 | Confirm the three rare builds, rule for the same day (2.2) | 1 | 3, one of them new and attacked now | a person, 15 minutes |
| 2 | OMI and Chrome on Linux | 5 | 10 | nothing |
| 3 | Rule of the day for Windows and Internet Explorer (2.3), reader points 5 and 9 | 6 | 84, 41 with ransomware | table under CC BY 4.0 |
| 4 | Lists of ended releases and programs: Windows, Internet Explorer, Office, Flash, Silverlight | 7 | 133 (61, 34, 38), as one line per machine or program | Windows |
| 5 | Base: installed programs, file versions, named registry values | 8 | needed by 6 to 9 | Windows |
| 6 | Exchange, SharePoint, SQL Server, Defender | 15 | 42, 24 with ransomware | trials, a domain |
| 7 | ColdFusion, then Commerce | 13 | 22 | nothing from the owner. Can run beside 3 |
| 8 | Office, .NET Framework | 10 | 16 | trial |
| 9 | Acrobat, WinRAR, WPS, Firefox, VMware desktop, MagicINFO, small Microsoft ones, drivers and programs of 4.11 | 15 | 51 | free downloads, a Mac for one |
| 10 | CVE-2013-3900 | 3 | 1, on nearly every Windows | Windows |
| 11 | macOS | 10 | 47 | a Mac |

Steps 1, 2, 3 and 7 can be **built** without a Windows machine. Steps 1 and 3 can be **trusted** only after W1 and W5.

## 8. Not verified

- No Windows, no Mac, none of the products was started. Every place marked [A] is open.
- That Windows 10 1607 and 1809 use the KB numbers of Server 2016 and 2019 was not checked against a machine or a page.
- The list for the cloud images says what Microsoft put into its images. Its gaps were counted (after May 2019 was found: three months for Server 2016, two for Server 2019), and it was not compared with Microsoft's history pages.
- The count "sentence is right" for Flash (35), Acrobat (23) and Apple rests on patterns and on reading the sentences, not on a comparison with the bulletins. Three bulletins of Adobe were opened (APSB23-40, APSB25-82, APSB25-90) and one of Acrobat (APSB26-43). Three agree. APSB25-90 also names "6.5 LTS SP1 and earlier versions" of Experience Manager, which the CVE record leaves out.
- Whether an Office build above the September line of another channel has all repairs.
- Licence terms of the trials. Hours.
- One page of `www.adobe.com` (release notes of Acrobat) was opened by program before its robots.txt was read. No further request was made there, and nothing from it is used here.

## 9. Neighbours

- **ESXi, vCenter, Aria, Workspace ONE, Fabric OS** (VMware and Broadcom, 27 flaws) are servers and not in `client.json`. Seen on the way [M]: the prepared rows hold 12 of the attacked vCenter flaws, all as "undetermined", because the records write `8.0 U3b` and not a build. A table from update to build would open them.
- **Three parts were written at the same time.** Compared on 2026-12-25 with `server.json` and `device.json` as they lay in the folder: together the three hold every flaw of the input. 31 flaws are in this list and in another one:

| Flaws | Other list | What to take |
| --- | --- | --- |
| ColdFusion (16) | `server.json` | Both say: a file, a small new fact. From here: the folder `lib/updates`, and that the field holds only one line in 5 records |
| Commerce (6) | `server.json`, way `libs` | From here: **the version in `composer.lock` does not change with the monthly patches since July 2026.** A comparison of versions alone reports repaired shops as open until the next full release |
| Experience Manager (2), BlazeDS, ChakraCore, TeleMessage (3) | `server.json` | No contradiction that matters. ChakraCore: here `later`, there `never` |
| CVE-2025-22224, 2025-22226 | `device.json` for ESXi | Two products, one flaw. ESXi there, Workstation and Fusion here |
