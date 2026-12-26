# Programs on Windows: where each version is read, and who says so

Written 2026-12-26. For the people who build. The reader is `scripts/windows/Read-ProvasetFacts.ps1` (`$PvsPrograms` and what follows), the names of the rows are in `internal/document/programs.go`, the versions that are repaired in `pipeline/provaforge/data/windows_programs.yaml`.

**No place on this page was seen on a real machine.** The reader ran against written answers. Test W6 of [WINDOWS_TESTING.md](../../WINDOWS_TESTING.md) is the first look. Until then no program is called "not affected" (`windows.Proven.Programs`).

Marks: **M** a page or a file of the maker says so. **W** the public manifest in `github.com/microsoft/winget-pkgs` or its index says so. **-** not checked: the name is a guess from the name of the product.

## 1. Rules of the reader

1. The list of installed programs tells a lot about a person. Only names of the table leave the machine. Every other entry is passed over and not counted.
2. Of an entry two values are read, `DisplayName` and `DisplayVersion`. The line to remove a program stands beside them and can hold a password: it is never read. `scripts/windows/tests/machines/server-2022-programs.json` has a planted word in every such value.
3. A version that is no row of numbers does not leave the machine. The entry then says why there is none.
4. A list or an entry that the account may not read is unknown. Nothing on that machine is "not there" then.
5. People who are not signed in have lists that Windows has not loaded. They are counted, and the six programs that a person can install alone are unknown for them.
6. A folder comes from a value that the program wrote. One on another computer is not opened. No folder leaves the machine.
7. At most 10,000 entries for each list, and ten minutes for everything about programs.

## 2. From the list of installed programs

`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, the same below `Wow6432Node`, and below `HKEY_USERS` for each person (M, learn.microsoft.com/windows/win32/msi/uninstall-registry-key).

| Program | Name | Source |
| --- | --- | --- |
| 7-Zip | `7-Zip 24.08`, `7-Zip 24.08 (x64 edition)`, key `7-Zip` | W |
| Acrobat, Reader | `Adobe Acrobat (64-bit)`, `Adobe Acrobat Reader MUI`. Older ones with their year or number | W, older ones - |
| Chrome, Edge, Firefox, Firefox ESR | `Google Chrome`, `Microsoft Edge`, `Mozilla Firefox`, `Mozilla Firefox ESR`, keys of the same name | W |
| Citrix StoreFront | `Citrix StoreFront` | M docs.citrix.com/en-us/storefront/current-release/manage-deployment/uninstall.html |
| Citrix Workspace app | key `CitrixOnlinePluginPackWeb`. 1904 calls itself 19.4 | W |
| Notepad++, Plex Media Server, TeamViewer, TrueConf | Their names | W |
| Veeam Backup & Replication | `Veeam Backup & Replication` | M helpcenter.veeam.com/docs/backup/vsphere/uninstall_vbr.html |
| WhatsUp Gold | `WhatsUp Gold` | M docs.progress.com/bundle/whatsupgold-install-23.0 |
| WinRAR | key `WinRAR archiver` | W |
| WPS Office | key `Kingsoft Office`, for one person | W |
| WS_FTP Server | `Ipswitch WS_FTP Server` | M docs.ipswitch.com/WS_FTP_Server77, installation guide |
| Microsoft Office 2003 to 2021, XP | `Microsoft Office Professional Plus 2016` and the other editions | - |
| Flash Player, Silverlight | `Adobe Flash Player 32 NPAPI`, `Microsoft Silverlight` | - |
| AnyConnect, Backup Exec, CentreStack, FortiClient EMS, MagicINFO, MDaemon, MiVoice Connect, MOVEit Transfer, Output Messenger, PRTG, Qlik Sense, ScreenConnect, Serv-U, Session Recording, SmarterMail, SonicWall Email Security, storage zones controller, Telerik Report Server, Triofox, TrueConf Server, Veeam Service Provider Console, VMware Workstation, Wing FTP Server | The name of the product | - |

**Where the list is wrong by the words of the maker:**

| Program | What the maker says | What we do |
| --- | --- | --- |
| Kaseya VSA | After an update to R8 or R9 the list still shows 7.0.0.0 (helpdesk.kaseya.com, article 229026948) | The version is unknown, always |
| Veeam | A patch keeps the build: `12.0.0.1420 P20230223` (veeam.com/kb2680, kb4424). Users report that later patches do not change the list either | "Affected, unless this patch is in place", with its number |
| MOVEit | Users report that the repair of May 2023 could be put in as single files and leaves the number | The same |
| Backup Exec | 21.1 is 21.0.1200.1204 and 21.2 is 21.0.1200.1899 (veritas.com, UPD775377). The list may show only 21.0.1200 [not checked] | Unknown without the last number |

## 3. From files and single values

| What | Where | Source |
| --- | --- | --- |
| Exchange | `Bin\ExSetup.exe` below `MsiInstallPath` in `SOFTWARE\Microsoft\ExchangeServer\v15\Setup` | M github.com/microsoft/CSS-Exchange, `Get-ExSetupFileVersionInfo.ps1`, and learn.microsoft.com, build numbers of Exchange |
| SQL Server | `Instance Names\SQL` names the id of each instance, `SQLBinRoot` in its `Setup` the folder of `sqlservr.exe`. The file calls itself 2019.150.4420.2 for 15.0.4420.2 | M learn.microsoft.com, file locations for instances, and a sample of Microsoft for `SQLBinRoot`. The form of the version of the file: - |
| SharePoint | `Web Server Extensions\16\ISAPI\Microsoft.SharePoint.dll`. `SetupType` is `B2B_UPGRADE`, or `LanguagePackInstalled` is 1, while the wizard has to run | M github.com/dsccommunity/SharePointDsc, `SharePointDsc.Util.psm1`, `MSFT_SPConfigWizard.psm1`. Whether every update changes this file: - |
| Office that updates itself | `OfficePackageVersion` and `OfficeProductReleaseIds` in `ClickToRun\Inventory\Office\16.0`. Microsoft: "Don't use" `VersionToReport` "as a source of truth" | M learn.microsoft.com/microsoft-365-apps/updates/microsoft-guidance-on-office-build-install |
| Programs of Office 2016 with an installer | `InstallRoot` of each program, then its file. The value is missing on some machines, by the words of users: then the programs are unknown | - |
| Defender | `Get-MpComputerStatus`: `AMEngineVersion`, `AMProductVersion` | M learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus |
| .NET | Names of the folders below `dotnet\shared` | M learn.microsoft.com/dotnet/core/install/how-to-detect-installed-versions |
| .NET Framework | `Release` names the version, the list of updates (`Win32_QuickFixEngineering`) the state | M learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed. Whether the list holds the updates of .NET: - |
| Visual Studio | `MSFT_VSInstance` in `root/cimv2/vs` | M learn.microsoft.com/visualstudio/install/tools-for-managing-visual-studio-instances. The form of its version: -. A number like 17.14.36203.30 gives "unknown" |
| Telerik UI for ASP.NET AJAX | `bin\Telerik.Web.UI.dll` of every folder that the web server names. A patched file says `Telerik.Web.UI.Patch` in its description | M telerik.com, knowledge base "Unrestricted File Upload in RadAsyncUpload" |
| Apex One, server | `Server_Build` in `TrendMicro\OfficeScan\service\Information` | M files.trendmicro.com, readme of build 12902 |
| App Installer | `Get-AppxPackage -Name Microsoft.DesktopAppInstaller`, of the account that runs the script | M learn.microsoft.com/powershell/module/appx/get-appxpackage |
| Backup Exec agent | `beremote.exe`, where the service `BackupExecAgentAccelerator` says | - |
| Drivers `iqvw64e.sys` (Intel) and `dbutil_2_3.sys` (Dell) | `System32\drivers`, and `Windows\Temp` for the second one. Dell also names the folder of each person: not looked at | Names M (CVE-2015-2291, Dell DSA-2021-088), folders - |
| Old equation editor of Office, files of Flash, Internet Explorer 10 | `EQUATION\EQNEDT32.EXE`, `Macromed\Flash`, `svcVersion` | - |

## 4. Which version is repaired

`python -m provaforge.cvelist programs` makes one file for 50 programs from the records of the CVE List. The head of `cvelist/programs.py` says how each form of a record is read. 76 statements are typed by hand, each with its address, because the record has no version, the wrong one, or calls too much good. **No person has confirmed them.** The traps are tests in `pipeline/tests/test_windows_programs.py`.

- Bounds that somebody else than the maker wrote ("WinRAR before 6.23") count as repaired versions. That is weaker than the rule for devices (PLATFORMS 4.2, rule 1). It changes nothing today, because nothing about a program is called "not affected". Before a name goes into `Proven.Programs`, look at the records of that program.
- Eight of eleven attacked flaws of Apex One, and the three of Qlik Sense, have no version that a program can read. They are "unknown".
- 6,227 of the 11,034 statements are about Chrome and 3,803 about the five lines of Acrobat. Chrome updates itself, and this says when it did not. 1,218 flaws that the sentence of Google gives to Android, iOS, Mac or Linux alone are left out.
- Versions of two lines of Acrobat are never compared. The last number tells them apart: from 30000 on it is a line with a year.
- The full comparison of the scanner with the reference: 1,512 questions about the file, 1.1 million answers, all equal. `internal/makers/testdata/judge-windows-programs.json` has a part of them for every run of the tests.

## 5. A mistake that was found on the way

The rows about Word 2016 and Excel 2016 with an installer hold three flaws with a build of the other Office (`16.0.18526.20080`, `16.0.14931.20612`). No Word with an installer ever gets there, so a machine with every update was called affected. `microsoft/products.py` does not believe such a build any more. The rows have to be made again for it to count.
