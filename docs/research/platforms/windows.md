# Windows for Provaset: ways in, facts, patch state, data, tests

Written 2026-12-25. Tags: [V] opened and read today at the address given. [N] from research notes 04, 06, 14 or gap-06-23, address repeated here. [M] measured today with own scripts in `win-tools/` and `win-lab/`. [I] own conclusion. [A] assumption, a test in section 9 settles it. **Nothing in this file has run on a Windows machine.** Since 2026-12-26 there are recorded facts of one Windows 11, and section 4.3 and 4.4 name what they changed.

## 0. Result

| Question | Answer |
| --- | --- |
| May we say which build is fixed? | Yes, without Microsoft's API. The CVE list carries Microsoft's fixed builds under a licence that allows commercial use. 11,292 CVEs, 7,608 of them Windows (section 1) |
| First way in | OpenSSH with a key, for a standard account that can run one program only. It reuses the SSH part of Provaset (section 2) |
| Facts that need administrator rights | A task on the machine collects them as SYSTEM and writes one file. The scan account only reads that file (section 2.2) |
| For many machines, laptops and domain controllers | An agent that calls home. No credential in the console, no open port |
| WinRM with JEA | Third. Best fit for customers with a domain, but Go has no finished client for it |
| WMI and SMB with a stored administrator | Do not build now. Needs the strongest right, a password in most setups, and invites relay |
| Largest risk for wrong answers | Hotpatch: the CVE list names only the build of the cumulative update. Hotpatched machines would get hundreds of false findings (section 4.3) |

## 1. Data: what says which build is fixed

### 1.1 The CVE list has it

Microsoft is its own CNA. Its records hold `product`, `platforms`, `versions[].version` and `lessThan`. Example: CVE-2024-38063, Windows Server 2019, from `10.0.17763.0` to below `10.0.17763.6293`. [V https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/38xxx/CVE-2024-38063.json]

Licence: "MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, ... sublicense, and distribute", with the duty to carry MITRE's copyright note and the licence. [V https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/views/Legal/TermsOfUse.vue, rest of the sentence N note 14] **Green.** Provaset already uses the CVE list.

Measured on the full list, 453,996 files, 18,414 records of Microsoft [M]:

| Family | 2026: CVEs / with numeric fixed build | All years | How good the number is |
| --- | --- | --- | --- |
| Windows | 4,530 / 4,525 | 9,536 / 7,608 | Good. Older records often have none |
| Office for Windows without 365 (LTSC, 2016, 2019) | 898 / 844 | | Good |
| Microsoft 365 Apps | 913 / 101 | | Poor: `lessThan` is mostly the address `https://aka.ms/OfficeSecurityReleases` |
| SQL Server | 262 / 262 | 434 / 420 | Good, one row per branch (GDR and CU) |
| SharePoint | 255 / 252 | 656 / 411 | Good |
| Visual Studio | 238 / 238 | 508 / 419 | Good |
| .NET, ASP.NET Core | 129 / 127 | 252 / 206 | Trap: some rows named "runtime" hold the number of the SDK (`10.0.402` for .NET 10.0, CVE-2026-96957, while the newest runtime is 10.0.16). Use 1.3 |
| Edge | 127 / 123 | 779 / 313 | Good |
| Exchange | 70 / 59 | 207 / 146 | Good, one row per cumulative update |
| .NET Framework | 48 / 46 | 120 / 81 | Several numbers in one text: `2.0.50727.9073 AND 3.0.30729.9070 AND 4.8.4811.0`. Needs its own reader |
| Any | | 11,292 with a build | |

CVEs with a fixed build per release (any year): Server 2022 6,474. 2019 6,374. 2016 5,499. 2025 5,110. 2012 R2 3,623. 2012 3,427. Windows 11 24H2 4,982. 25H2 4,248. 26H1 3,979. 26H2 2,400. Windows 10 22H2 5,311. 21H2 5,808. 1809 5,943. 1607 5,051. [M]

Speed: 1,324 Microsoft records are dated 2026-12-08, the patch day itself. [M]

Known exploited: CISA lists 396 Microsoft entries, 183 have a numeric build in the CVE list. Of the 46 added in 2026, 35 have one. The rest are mostly old CVEs from before 2021. [M]

**Checked against Microsoft's own monthly documents** (CVRF 2026-Nov and 2026-Dec, each pair of CVE and Windows product with a `FixedBuild`): same build in 33,644 pairs, another in 42, of which 36 are Server 2012 R2 rows whose update type my script did not compare. 1,366 pairs did not match by product name. [M `win-tools/hp.py`]

**What the CVE list lacks:** KB number, supersedence, restart, hotpatch build, conditions in structured form. In both months it names only the cumulative update, also in the 10,663 pairs that a hotpatch fixes too. [M]

**Bad rows exist.** One row for Windows Server 2025 (26100) has the bound `10.0.26200.4349`. Rule: a bound whose first three parts are not those of the product is dropped and reported. [M]

### 1.2 Microsoft's own sources

| Source | Format and address | Content per CVE | Terms, in their words | Verdict |
| --- | --- | --- | --- | --- |
| MSRC CVRF API v3 | JSON, one per month, no key. `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec` (26 MB) | KB, `Supercedence`, `FixedBuild`, `SubType` (hotpatch or not), `RestartRequired`, product, FAQ text | No terms on the endpoint. General API terms forbid to "Scrape, build databases or otherwise create copies of any data accessed or obtained using the Microsoft APIs, except as necessary to enable an intended usage scenario for your Application" and to "Redistribute or resell" data [V https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use]. Whether they cover this keyless API is open | Unclear |
| MSRC CSAF 2.0 | One file per CVE, `https://msrc.microsoft.com/csaf/advisories/2026/msrc_cve-2026-122879.json` | Fixed build and KB in one text field, no supersedence [N note 04] | `distribution`: "Public", TLP WHITE. Disclaimer "as is". No licence to reuse [V same file] | Unclear, better than CVRF |
| Security Update Guide API | `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/<CVE>` | FAQ, mitigation, workaround as text | As CVRF | Unclear. Fine to read and to link, as research for a detection |
| Windows release health | Web tables of build, KB, date, end of support, hotpatch calendar. `https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info` | None per CVE | "Unless otherwise specified, the Services are for your personal and non-commercial use." [V https://learn.microsoft.com/en-us/legal/termsofuse] | Unclear, tends to no |
| Update catalogue, `wsusscn2.cab` | Web search, 705 MB signed file [N note 06] | None per CVE; what applies to a machine | Site terms as above | No for redistribution. A customer's own machine may ask its own update service |
| Windows Updates API in Graph | Needs a tenant. Only `/beta`: "Use of these APIs in production applications is not supported" | None per CVE | API terms | No [V https://learn.microsoft.com/en-us/graph/api/resources/windowsupdates-product?view=graph-rest-beta] |
| Documentation in public repositories | `windowsserverdocs`, `win32`, `sql-docs`, `SupportArticles-docs` | Settings, defaults | `LICENSE` is Creative Commons Attribution 4.0 [V https://raw.githubusercontent.com/MicrosoftDocs/windowsserverdocs/main/LICENSE and the other three]. The site terms say that explicit licence terms win. For Office, Exchange, Edge and release health no such file was found | Green for these four |

### 1.3 Green sources beside the CVE list

| Product | Source | Licence |
| --- | --- | --- |
| .NET 8, 9, 10 | `release-notes/<v>/releases.json` with `cve-list` per release, runtime and SDK numbers apart. `https://github.com/dotnet/core` | MIT [V https://raw.githubusercontent.com/dotnet/core/main/LICENSE.TXT] |
| Exploited | CISA KEV, used already | as today |
| Firefox, Thunderbird | CVE list (1,162 and 671 CVEs with a number), Mozilla's advisory repository | Repository is MPL 2.0 [V https://raw.githubusercontent.com/mozilla/foundation-security-advisories/master/LICENSE] |

### 1.4 If Microsoft's terms stay unclear

Usable at once, no Microsoft terms involved [I]:

1. CVE, product, first and fixed build: from the CVE list.
2. The list of released cumulative builds per product: the distinct bounds of all rows (Server 2025: `...33438, 33650, 33822, 34029, 34034`).
3. KB numbers: from the machine itself. It reports installed KB and build, so the pair is our own observation.
4. A link to Microsoft's page of the CVE. Remedy text in our words: "Install the cumulative update of December 2026 or a later one. The build must be 10.0.26100.34029 or higher."
5. End of support: single dates typed by a person with the source beside them, as in the present `platform_eol` table.

Not usable without a written answer: copies of the monthly documents, the supersedence graph, hotpatch builds in bulk, Microsoft's texts beyond a short quote.

## 2. Ways in

| Way | Credential that the console holds | Smallest right | Open port | Works for | Main risk |
| --- | --- | --- | --- | --- | --- |
| **A. OpenSSH, key** | Private key, encrypted as today | Standard local account, forced program | 22 | Server 2019 and later, Windows 10 1809 and later. Server 2025: "Installed but not enabled", others: optional feature [V https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-overview] | Port 22 newly open. Firewall rule for the scanner's address only |
| **B. Agent calls home** | None. Agent has its own key, enrolled once | Service on the machine | none (outgoing 443) | All, also laptops | Our code runs as SYSTEM: signing, update, small surface |
| **C. WinRM over HTTPS with JEA** | Client certificate or Kerberos keytab | Member of a group that may enter one endpoint | 5986 | PowerShell 5.1: Server 2012 and later | Endpoint with a bad role gives administrator rights |
| D. WMI over DCOM | Password or keytab | Administrator by default | 135 and high ports | All | see 2.4 |
| E. SMB and remote registry | Password or keytab | Administrator in practice | 445 | All | see 2.4 |
| F. Offline image | None | Read access to the disk | none | VHDX, VMDK, backups | No running state |

### 2.1 A: OpenSSH

| Point | Fact | Source |
| --- | --- | --- |
| Key file, standard account | `C:\Users\<name>\.ssh\authorized_keys` | [V https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement] |
| Key file, administrators | `%programdata%\ssh\administrators_authorized_keys`, one file for all of them. Only SYSTEM and Administrators may have rights on it. A key in it opens **every** administrator account, so Provaset never asks for it [I] | [V https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration] |
| Methods | "the only available authentication methods are `password` and `publickey`". Kerberos through `GSSAPIAuthentication`, off by default, from Server 2022 and Windows 11. No Microsoft Entra accounts | [V same page] |
| Forced program | `ForceCommand` is "Enforced only on non-PTY sessions. To block PTY access, use PermitTTY="no" directive." **Both are needed.** | [V https://github.com/PowerShell/Win32-OpenSSH/wiki/sshd_config] |
| `StrictModes`, `AuthorizedKeysCommand`, `PermitTunnel` | not available | [V server configuration page] |
| `restrict` in `authorized_keys` | Not mentioned by Microsoft. Use the `Match User` block, treat `restrict` as an extra | [A] W3 |
| Order of rules | `DenyUsers`, `AllowUsers`, `DenyGroups`, `AllowGroups`, names in lower case. sshd reads the file only at service start | [V server configuration page] |
| Default shell | `cmd.exe`. Can be changed in `HKLM\SOFTWARE\OpenSSH`, `DefaultShell`. The collector must work with both | [V server configuration page] |
| Accounts that never signed in | They have no profile, so a relative key path can point elsewhere. Set `AuthorizedKeysFile` in the `Match` block to a file below `%programdata%\ssh\` that only administrators write | [A] W3, seen only in a third-party note |
| PowerShell remoting over SSH | Has no JEA: "SSH-based remoting doesn't currently support remote endpoint configuration and Just Enough Administration (JEA)". Use a plain command, not remoting | [V https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ssh-remoting-in-powershell] |

Proposed block for `sshd_config` (untested, W3):

```
Match User provaset
    AuthorizedKeysFile __PROGRAMDATA__/ssh/provaset_authorized_keys
    AuthenticationMethods publickey
    PermitTTY no
    AllowTcpForwarding no
    ForceCommand powershell.exe -NoLogo -NoProfile -NonInteractive -File "C:\Program Files\Provaset\read-facts.ps1"
```

Rules for the program: a signed script or exe below `C:\Program Files`, where standard users cannot write. No `-EncodedCommand` and no script text over the wire, since protection software reports both and the customer cannot read them [I]. Output is one JSON line between two markers, so profile output or a banner cannot be mistaken for a fact.

### 2.2 Administrator facts without an administrator login

The setup script registers one scheduled task. It runs `collect.ps1` as SYSTEM once a day, and writes `C:\ProgramData\Provaset\facts.json`. Only SYSTEM and Administrators may write, only account `provaset` may read. The SSH account runs `read-facts.ps1`, which adds the facts that a standard user can read live and gives both back with their age. [I, W4]

Why this and not an administrator key: a stolen console key then opens a file, not the machine. Cost: facts can be a day old, so every fact carries `collected_at`, and "check again" after a repair needs either a new run or the live part. The same `collect.ps1` is the core of agent B, so nothing is thrown away.

### 2.3 C: WinRM and JEA

| Point | Fact | Source |
| --- | --- | --- |
| Ports | 5985 HTTP, 5986 HTTPS. Default: only Administrators get in | [V https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security] |
| Kerberos | "guarantees both the user identity and server identity without sending any sort of reusable credential". Needs the name, not the address | [V same page] |
| NTLM | "doesn't, however, guarantee server identity" | [V same page] |
| Certificate | Mapped through the CertMapping table to a **local account**; the mapping can be limited to one resource URI | [V https://learn.microsoft.com/en-us/windows/win32/winrm/authentication-for-remote-connections] |
| JEA session | `SessionType = 'RestrictedRemoteServer'`: NoLanguage mode, eight default commands, no providers, no programs | [V https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/session-configurations] |
| Named commands only | `VisibleFunctions`, and `VisibleCmdlets` with `Parameters` and `ValidateSet`. Wildcards are advised against | [V https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities] |
| Runs as | Virtual account: member of Administrators, **on a domain controller of Domain Admins**, unless `RunAsVirtualAccountGroups` names other groups | [V https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations] |
| Never allow | FileSystem and Certificate provider, `Invoke-*`, `Start-Process`, `*-Job`, `Trace-Command`, own versions of `Select-Object` and others | [V same page] |
| Our role | One function `Get-ProvasetFact -Fact <ValidateSet>`. No path or key as free text, because the function runs as administrator | [I], tried in 8.1 |
| Client | JEA needs PSRP. The Go library `masterzen/winrm` has "No PSRP layer" and no release tags | [N gap-06-23] |

### 2.4 D and E: why WMI and SMB with a stored account come last

| Risk | Fact | Source |
| --- | --- | --- |
| Needs the strongest right | WMI "Remote Enable": "By default, this permission is enabled only for administrators." DCOM remote start needs a second grant | [V https://learn.microsoft.com/en-us/windows/win32/wmisdk/securing-a-remote-wmi-connection] |
| Local administrators are cut down | A local account in Administrators "won't connect as a full administrator" over the network. The way out is `LocalAccountTokenFilterPolicy = 1`, which weakens the machine. Provaset must never ask for it | [V https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction] |
| Relay | NTLM does not prove the server. A scanner that signs in with a privileged account to every address it meets hands its answer to any machine that listens there. Microsoft describes the attack on AD CS and advises Extended Protection and turning NTLM off | [V https://support.microsoft.com/help/5005413], consequence [I] |
| Remote registry | Which paths are open at all is a policy. The default list has Print, Eventlog, Terminal Server and a few more, not the uninstall keys | [V https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-remotely-accessible-registry-paths-and-subpaths] |
| Shrinking ground | DCOM hardening cannot be switched off since 2023-03-14 [V https://support.microsoft.com/help/5004442]. NTLM will be off by default in the next major release, SMB signing is required by Windows 11 24H2 | [N gap-06-23] |

If a customer insists later: Kerberos only, name instead of address, signing and sealing on, a group managed service account, no NTLM fallback, one attempt per machine.

### 2.5 F: offline images

Read the hives `Windows\System32\config\SOFTWARE` and `SYSTEM`, plus file versions, from a mounted disk on Linux. Gives build, UBR, roles, services, settings, uninstall keys. Per-user software needs each `NTUSER.DAT`. Never opened: `SAM`, `SECURITY`, `NTDS.dit`. Unknown: what runs, what listens, whether a restart is due in memory. A control set is chosen through `SYSTEM\Select\Current`, not `CurrentControlSet`. [I, A] W10

## 3. Facts, commands and rights

"Std" = should work for a standard account. Where no source says so it is [A] and W2 decides. Over the network a standard account has **less** than at the screen: for the service manager "Remote authenticated users" get only `SC_MANAGER_CONNECT` and no right to read a service. [V https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights] So read services from the registry, not with `Get-Service`.

| Fact | Read with | Right | Redact, limits |
| --- | --- | --- | --- |
| Release, build, UBR | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`: `CurrentBuildNumber`, `UBR`, `DisplayVersion`, `InstallationType`, `EditionID` | Std [A] | Do not read `ProductId`, `DigitalProductId`, `RegisteredOwner` |
| Installed updates | `Get-CimInstance Win32_QuickFixEngineering`: `HotFixID`, `InstalledOn` | Std locally [A] | Drop `InstalledBy` (account name). Holds "only the updates supplied by Component Based Servicing", not MSI [V https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-quickfixengineering] |
| Component store packages | `Get-WindowsPackage -Online` (state, `Install Pending`) | Admin [A] | writes a DISM log |
| Restart due | keys in 4.4 | Std [A] | `PendingFileRenameOperations`: only whether set, paths can hold names |
| Last start | `Win32_OperatingSystem.LastBootUpTime` | Std [A] | |
| Services | `HKLM\SYSTEM\CurrentControlSet\Services\<name>`: `Start`, `ImagePath` | Std [A] | Arguments of `ImagePath` through the existing redaction |
| Server roles | `Get-WindowsFeature` (server only). Cheaper: the service key of the role (`DNS`, `WsusService`, `W3SVC`, `NTDS`, `CertSvc`) | Admin [A]; key Std [A] | |
| SMB server | `Get-SmbServerConfiguration`: `EnableSMB1Protocol`, `RequireSecuritySignature`, `DisableCompression` | "without elevation" for SMBv1 [V https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3] | |
| Listeners | `Get-NetTCPConnection -State Listen`, `Get-NetUDPEndpoint` | Std [A], process name of others Admin [A] | |
| Installed programs | Uninstall keys: 64 bit, `WOW6432Node`, and per user below `HKEY_USERS` [N note 06] | Std for the first two, other users Admin [A] | Read name, version, publisher, location. Not `InstallSource`, `UninstallString`. **Never `Win32_Product`**: it starts a repair check of every product [N note 06, learn.microsoft.com/troubleshoot] |
| .NET Framework | `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, `Release`. Patch level: file versions below `C:\Windows\Microsoft.NET` | Std [A]. The key list of updates needs "an account with administrative privileges" | [V https://learn.microsoft.com/en-us/dotnet/framework/install/how-to-determine-which-versions-are-installed and ...-net-framework-updates-are-installed] |
| .NET | folders `C:\Program Files\dotnet\shared\<type>\<version>` and `sdk\<version>` | Std [A] | Self-contained programs are missed [V https://learn.microsoft.com/en-us/dotnet/core/install/how-to-detect-installed-versions] |
| IIS | `%windir%\System32\inetsrv\config\applicationHost.config`, parsed as XML by a list of keys: bindings, `extendedProtection`, handlers, modules | Admin [A] | Passwords of pools and virtual directories stand there, encrypted. Never return `password`, `userName`, `connectionStrings` |
| Exchange | file version of `<install>\bin\ExSetup.exe`; `extendedProtection` per virtual directory in IIS | File Std [A], IIS Admin | [V https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates] |
| SQL Server | file version of `sqlservr.exe` per instance, or first lines of `ERRORLOG`. With a login: `SERVERPROPERTY('ProductVersion')`, "All users can query the server properties" | File: Admin [A] | Return the version line only, `ERRORLOG` holds names and addresses [V https://learn.microsoft.com/en-us/troubleshoot/sql/releases/find-my-sql-version, https://learn.microsoft.com/en-us/sql/t-sql/functions/serverproperty-transact-sql] |
| SharePoint | file version of a core DLL. The configuration wizard must have run after the update | Admin [A] | A fixed file without the wizard is "unknown" |
| Office | `HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0`: `OfficePackageVersion`, `OfficeProductReleaseIds`. Never `VersionToReport`: Microsoft calls it no source of truth (`windows-programs.md`). MSI Office: file versions | Std [A] | `CDNBaseUrl` [V https://learn.microsoft.com/en-us/microsoft-365-apps/updates/change-update-channels], `VersionToReport` [A] |
| Edge, Chrome, Firefox | uninstall key, else version of the exe | Std [A] | An update that waits for a restart of the browser leaves the old one running |
| Recovery image (WinRE) | `reagentc /info`, registry `WinREVersion` [N note 06] | Admin [A] | Patched on its own, not shown by the UBR |

**Active Directory.** Read once per domain, not per machine, over LDAP with Kerberos and signing, as an ordinary domain account:

| Fact | Attribute or key | Where | Why |
| --- | --- | --- | --- |
| Machines a user may add | `ms-DS-MachineAccountQuota`, 10 by default | LDAP | [V https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain] |
| Age of the krbtgt password | `pwdLastSet` | LDAP | Date only |
| Domain level, controllers, operating systems | `msDS-Behavior-Version`, `operatingSystemVersion` | LDAP | Finds machines the scan does not know |
| LDAP signing, channel binding | `LDAPServerIntegrity`, `LdapEnforceChannelBinding` below `Services\NTDS\Parameters` | Each controller | [V https://support.microsoft.com/help/4034879, https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server] |
| Certificate web enrolment | `CertSvc` and `extendedProtection` in IIS | AD CS server | [V https://support.microsoft.com/help/5005413] |

Never request `ms-LAPS-*`, `ms-Mcs-AdmPwd`, `unicodePwd`, `msDS-ManagedPassword`, and no replication right. For controllers use agent B, not a login.

## 4. Patch state, told truthfully

### 4.1 Rule

1. Product = build + `InstallationType` + `DisplayVersion`. Build 26100 is both Windows 11 24H2 and Server 2025, with different numbers: 9974 and 33822 for November 2026. **A server compared with the client row would look fixed.** [N note 06, M]
2. Host is `affected` when the first three parts match and the UBR is below the bound. Cumulative updates contain all earlier ones: "These releases are cumulative, containing all previous updates" [V https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information]. So no supersedence graph is needed for Windows 10, 11 and Server 2016 and later [I].
3. `not_affected` only when the UBR is at or above the bound, **and** no restart is due, **and** the component is one that the UBR speaks for (4.2).
4. No UBR, no row for the release, or another build line: `version_unknown`. Never clean.
5. Release out of support: `PLATFORM-EOL`. Microsoft's feed drops such products without a word [N note 06]. Windows 10 22H2 still has rows, for customers with paid extended updates. Note it, do not call it supported.

### 4.2 What the UBR does not tell

| Part | Own state from | Row from |
| --- | --- | --- |
| .NET Framework | file versions, three numbers at once | CVE list, text with `AND` |
| .NET | folders | `dotnet/core` |
| Office, Edge, SQL, Exchange, SharePoint | section 3 | CVE list. 365 Apps: gap, see 5 |
| Defender platform and engine | `Get-MpComputerStatus` [A] | CVE list |
| WinRE image | `WinREVersion` | per CVE by hand |
| Secure Boot revocation | section 6, no. 10 | by hand |
| Stand-alone updates | Trap found today: KB5135385 (PowerShell, November 2026) has the bound `10.0.26100.9968` in CVRF and CVE list, while Microsoft's hotpatch notes give it OS build `26100.9911`. A hotpatched machine that has it still looks unfixed. Only the KB list tells [M, V https://support.microsoft.com/help/5075942] | CVE list plus KB |
| Server 2012, 2012 R2 | No UBR [N note 06]. Use the file version of `ntoskrnl.exe` [A] | CVE list, `6.3.9600.x` |

### 4.3 Hotpatch

- Windows 11 24H2 and later through Intune, Server 2025 through Azure Arc, Server 2022 and 2025 Azure Edition. Needs VBS running. Baseline each quarter with a restart, hotpatches in between. [V https://learn.microsoft.com/en-us/windows-server/get-started/hotpatch, https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates]
- Example Server 2025, February 2026: hotpatch build 32313, cumulative update 32370. Nearly the same fixes, lower number. [V release health page]
- `Get-HotFix` lists installed hotpatches according to Microsoft. [V hotpatch page for servers]
- **Replaced by `docs/PLATFORMS.md` section 2.5.** Since 2026-12-26 that rule also looks at the kernel that was started, because without it 1,325 CVEs were open on a real machine with every update. The first rule was: the host is on the track when its UBR is none of the cumulative builds known from the CVE list, or a hotpatch KB is installed. Then a CVE whose bound lies above the UBR and was published after the last baseline is `version_unknown` with the reason "hotpatch track, build X", and not `affected`. CVEs up to the baseline are decided as usual. Preview and out-of-band updates also have builds that the list does not know, so the installed KB is the better sign and the first one alone gives some needless "unknown". [I]
- To decide them: about eight to ten hotpatch builds per year and release (KB, build, date), typed by a person with the address, or taken from CVRF after a written answer from Microsoft. Which of the two is allowed is for the owner. The build alone is not enough: some CVEs of a month have only the cumulative update, 63 of 661 for 24H2 and 63 of 690 for Server 2025 in November, 23 of 750 and 24 of 774 in December. Only the field `SubType` in CVRF tells which. Without it those stay `version_unknown`. [M]

### 4.4 Restart due

| Sign | Source | Trust |
| --- | --- | --- |
| Key `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending` exists | [V https://learn.microsoft.com/en-us/windows-server/manage/windows-admin-center/virtualization-mode-known-issues] "This key will only exist if the system is pending a reboot" [V https://devblogs.microsoft.com/scripting/determine-pending-reboot-statuspowershell-style-part-1/] | High |
| Key `...\WindowsUpdate\Auto Update\RebootRequired` | [V same blog] | High |
| `ISystemInformation.RebootRequired`, object `Microsoft.Update.SystemInfo` | [V https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-isysteminformation-get_rebootrequired] | High, needs COM. A yes counts. Whether an ordinary account gets an answer: W1 |
| Keys `...\Component Based Servicing\PackagesPending` and `RebootInProgress` | Named as signs in one installation guide [V https://learn.microsoft.com/en-us/industry/healthcare/powerscribe-one-core-2019/client-installation-guide/dvd-image-install-upgrade]. Meaning not described | Note only |
| Value `PendingFileRenameOperations` | [V https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexa] | Low: any program can set it. Note only |

Open: does the UBR in the registry change when the update is installed or only after the restart? If at once, a build comparison calls an unprotected machine fixed. W5 must answer this before any "not affected" ships.

**Not a sign: a started build that is lower than the registry.** The first real machine had every update, no restart waiting and a kernel that was three numbers older than the registry. The last update had brought no new kernel. In the file lists of Microsoft 76 of 205 full updates have a kernel with a lower number than their own [M]. These are signs: the kernel file on the disk and the started kernel differ, or the started kernel is not newer than the monthly update before the last one.

One clean update is thin proof. A person reports machines with Windows 11 25H2 where `UBR` was higher than the kernel after updates that failed late, while `LCUVer` and the version of `ntoskrnl.exe` stayed right [V https://learn.microsoft.com/en-us/answers/a/12734895, a forum]. So the recorder asks for more witnesses. What each of them decides is in `docs/PLATFORMS.md` section 2.5:

| Witness | What it says | Source |
| --- | --- | --- |
| Event 12 of `Microsoft-Windows-Kernel-General` in the System log: `BuildVersion`, `QfeVersion`, `StartTime` | The build of the kernel that was started. No file on the disk can change it. It is the number of the kernel file and not that of the registry (first real machine). In the example of a Server 2022 it is 20348 and 587, the build of the installation medium | [V https://detection-wiki-dev.pages.dev/microsoft-windows-kernel-general/, not from Microsoft] |
| Value `LCUVer` beside `UBR` | The last cumulative update as four numbers | The forum above. No page of Microsoft describes it |
| Keys `...\Component Based Servicing\Packages\Package_for_RollupFix~...`: `CurrentState`, `InstallTimeHigh`, `InstallTimeLow` | State and time of each monthly update. The numbers of the state are not described: DISM names its states with others [V https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/dism/dismpackagefeaturestate-enumeration] | [A], W5 |

`Win32_QuickFixEngineering` asks the servicing stack, which can then write to `CBS.log` [V https://learn.microsoft.com/en-us/archive/blogs/supportingwindows/two-minute-drill-win32_quickfixengineering-no-instances-available, seen on an older Windows]. So this question comes last. Its day is a text: "Most systems use a standard date format, such as "23-10-2013"" [V https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-quickfixengineering], and PowerShell reads it with the month first. The recorder keeps the text beside the day.

## 5. Products beside Windows

Formats and counts from the CVE list [M], places from section 3.

| Product | Version format and branch rule | CVEs with a build (CVE list) | Gap |
| --- | --- | --- | --- |
| SQL Server | `15.0.4510.2`. Row has `version` as start of the branch: GDR from `15.0.0`, CU32 from `15.0.4003.23`. Pick the row with the highest start not above the host | 420 | none |
| Exchange | `15.02.1748.053`, leading zeros. Row per cumulative update. An older one without a row is `affected`, out of support. Only Subscription Edition is supported: others "should be considered permanently vulnerable" | 146 | none |
| SharePoint | `16.0.10417.20175`; 2016, 2019 and Subscription differ in the third part | 411 | wizard state |
| Office LTSC, 2016 | `16.0.17932.21056`; MSI `16.0.5569.1003` | 1,299 with Mac | |
| Microsoft 365 Apps | Build per channel | 101 of 913 in 2026 | Fixed builds stand on https://learn.microsoft.com/en-us/officeupdates/microsoft365-apps-security-updates, terms unclear. Until then: `version_unknown`, or "older than N days" as advice |
| Chrome, Edge | `154.0.4258.62` | 7,085 and 313 | none |
| Firefox, Thunderbird | ESR is a branch of its own | 1,162 and 671 | |
| Acrobat, Reader | `24.001.30383`, tracks | 521 | |
| Java SE (Oracle) | | 0 of 437 | Oracle's advisories, another study |
| Others, with a number of all | TeamViewer 66 of 69. Wireshark 183 of 227. Veeam 130 of 135. Python 86 of 89. Zoom 100 of 240. Node.js 87 of 183. Docker Desktop 33 of 38. WinRAR 15 of 21. 7-Zip 11 of 20. VLC 10 of 16. Notepad++ 2 of 29. FileZilla, WinSCP 0 | | Name mapping needs a table of publisher and display name, checked by a person |

## 6. Settings that decide exposure

The column "Not exposed when" holds what the vendor text supports. Microsoft states for every workaround that the update should be installed anyway. So all results stay `affected`, and `affected_not_exposed` needs the lab gate as on Linux.

| # | CVE | Fact to read | Not exposed when | Vendor text |
| --- | --- | --- | --- | --- |
| 1 | CVE-2025-59287 WSUS | Role: service key `WsusService` (name [A]) | Role absent: "Windows servers that do not have the WSUS server role enabled are not vulnerable" | [V sug API, CVE-2025-59287] |
| 2 | CVE-2022-21907 HTTP.sys | `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, `EnableTrailerSupport` | Value absent, **only** Server 2019 and Windows 10 1809. Elsewhere no condition | [V same, CVE-2022-21907] |
| 3 | CVE-2024-38063 TCP/IP | `...\Services\Tcpip6\Parameters`, `DisabledComponents`, and binding per adapter | "Systems are not affected if IPv6 is disabled on the target machine." Value `0xFF`. The check box does not follow the value | [V same, CVE-2024-38063; https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-ipv6-in-windows] |
| 4 | CVE-2021-34527 Print Spooler | `Services\Spooler`, `Start`; policy "Allow Print Spooler to accept client connections"; `HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint`, `RestrictDriverInstallationToAdministrators` | Service disabled. The policy blocks only the remote way. The value 0 weakens a **patched** machine: absent means 1 since the updates of 2021-08-10 | [V same, CVE-2021-34527; https://support.microsoft.com/help/5005652] |
| 5 | CVE-2020-1350 DNS server | Role `DNS`; `Services\DNS\Parameters`, `TcpReceivePacketSize` = `0xFF00`, service restarted since | Role absent, or value in effect | [V same, CVE-2020-1350] |
| 6 | CVE-2020-0796 SMBv3 | `Services\LanmanServer\Parameters`, `DisableCompression` = 1 | Server side only: "does not prevent exploitation of SMB clients" | [V same, CVE-2020-0796] |
| 7 | CVE-2017-0144 SMBv1 | `EnableSMB1Protocol`; `LanmanServer\Parameters`, `SMB1` | SMBv1 server off or feature removed | [V https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010] |
| 8 | CVE-2019-0708 Remote Desktop | Remote Desktop on, `UserAuthentication` | Remote Desktop off. With NLA: still affected, an attacker needs an account | [V sug API, CVE-2019-0708] |
| 9 | CVE-2013-3900 WinVerifyTrust | `HKLM\Software\Microsoft\Cryptography\Wintrust\Config`, `EnableCertPaddingCheck` = 1, on 64 bit also below `Wow6432Node`, DWORD or text "1" | Setting present. **No update fixes it**: a patched machine stays exposed | [V same, CVE-2013-3900; N note 06 for the text form] |
| 10 | CVE-2023-24932 Secure Boot | `(Get-SecureBootUEFI dbx).bytes` contains `Microsoft Windows Production PCA 2011` (Admin). `UEFICA2023Status` below `Control\SecureBoot\Servicing` shows only that the new certificates are in place | Old certificate revoked. The updates bring the protection, "not enabled by default" | [V https://support.microsoft.com/help/5025885] |
| 11 | CVE-2024-21410 Exchange | `extendedProtection` per virtual directory | On. Default only from Exchange 2019 CU14 | [V same, CVE-2024-21410; https://learn.microsoft.com/en-us/exchange/plan-and-deploy/post-installation-tasks/security-best-practices/exchange-extended-protection] |
| 12 | CVE-2017-8563 LDAP | `LdapEnforceChannelBinding` on controllers | Set. The update alone is not enough: "administrators need to create a LdapEnforceChannelBinding registry setting" | [V same, CVE-2017-8563; https://support.microsoft.com/help/4034879] |
| 13 | CVE-2025-53770 SharePoint | AMSI on per web application, Defender active | Vendor calls such farms "protected". An attack that came before the update is not undone by it: advise the vendor's guidance | [V same, CVE-2025-53770; https://learn.microsoft.com/en-us/sharepoint/security-for-sharepoint-server/configure-amsi-integration] |

"sug API" = `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/<CVE>`. Numbers 9, 10 and 12 are the best first detections: a version check alone gives the wrong answer there.

## 7. What must change in Provaset

| Place | Today | Needed |
| --- | --- | --- |
| `internal/collect` `Transport` | `Run(argv)`, POSIX paths, shell script for bulk reads | A Windows kind that starts one program and reads one JSON. The generic `ReadFile` and `ReadDir` are not offered for Windows |
| Ecosystem in `schema/*.json` | `deb`, `rpm`, `apk`, `product` | `windows` with product and build line, comparator `winbuild` (four numbers) |
| `internal/origin` | Decides whose build it is | Not needed for Windows builds. Needed instead: channel (cumulative, hotpatch, unknown) |
| Facts | unix catalogue | `winreg` (closed list of keys and values, no free path), `winsvc`, `winfeature`, `winupdate`, `program`, `iis` |
| `docs/LIMITS.md` section 3 | "No Windows content exists. Do not add any until the terms are settled" | Owner decides whether the CVE list route lifts this line |
| `docs/CONSOLE.md` section 6 | SSH steps with shell commands | A PowerShell page with setup, check and removal script. Host key and approval stay as they are |

## 8. Tests without Windows

### 8.1 Done today [M]

Container `mcr.microsoft.com/powershell:7.4-alpine-3.20` without network, removed after the test. Files in `win-lab/`.

| Test | Result |
| --- | --- |
| PSScriptAnalyzer 1.25.0 (MIT) with its built-in profiles for Server 2012 R2, 2016, 2019 and Windows 10, on a sample collector | 0 findings. On a script with planted mistakes it found `-AsHashtable`, `Get-Uptime`, `Get-WindowsFeature` on a client and the operator `??` (10 findings) |
| Replay: `Get-ItemProperty` and `Get-CimInstance` replaced by functions that answer from a JSON file | Works. It found a real error in the sample: a list with one update came back as plain text instead of a list |
| Restricted session (`CreateRestricted(RemoteServer)`, NoLanguage, as in JEA) with one function and a `ValidateSet` | Allowed fact answered. Fact outside the list, `Get-Process` and script text refused |

Memory: the analyzer fails with 700 MB and works with 2.2 GB.

### 8.2 Plan

1. Static check against the four profiles on every build. No profile for Server 2022, 2025 and Windows 11 is included: make them on the owner's machine with Microsoft's `PSCompatibilityCollector`.
2. Replay with recorded answers of real machines (W1), one folder per release, plus altered copies: value missing, access refused, text cut off, planted passwords. "Missing" and "refused" must stay different: the first is a fact, the second is `unknown`.
3. Rows: boundary tests from each bound, as for Linux. Fixed cases: Server 2025 against client rows, hotpatch 32313 against 32370, `10.0.26200.4349` in a 26100 row, SDK number in a runtime row, `AND` text, leading zeros of Exchange.
4. Not possible here: no `/dev/kvm`, 3 GB of disk. **Windows container images are no way out**: the licence allows them only "with a validly licensed copy of" Windows as host. [V https://learn.microsoft.com/en-us/virtualization/windowscontainers/images-eula]

## 9. What the owner has to run

Machines: Server 2022 and Server 2025 (evaluation, 180 days, must be activated in the first 10 days [V https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025]), Windows 11 Enterprise (90 days [V https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise]). Start with Server 2022. Take a snapshot before each step. The published terms for Server 2022, section 3.l, do not allow versions for a limited use "for commercial, non-profit, or revenue-generating activities" [V https://www.microsoft.com/content/dam/microsoft/usetm/documents/windows-server/2022-datacenter-and-standard/retail-packaged/UseTerms_Retail_WindowsServer2022_DatacenterAndStandard_English.pdf, page 8]. That tends to a no for testing a product for sale. The text in the installer counts and has not been read.

| No. | Do | Answers |
| --- | --- | --- |
| W1 | Run the read-only recorder as administrator and as standard user. Look through the file, then hand it over | Real data for 8.2 |
| W2 | Same recorder through SSH as standard user `provaset`, compare the three files | Every "Std [A]" in section 3 |
| W3 | Install OpenSSH, add the `Match` block. Then try: another command, `ssh -tt`, sftp, port forwarding, a password | Whether the forced program holds. **If one of them gets through, way A stops here** |
| W4 | Register the task, read `facts.json` as `provaset`, try to change script, task and file as `provaset` | Section 2.2 |
| W5 | Install one cumulative update, do **not** restart. Record. Restart. Record | When UBR and restart keys change (4.4) |
| W6 | Add the roles DNS, WSUS and IIS, set the values of rows 2, 3, 5, 6, 9 in section 6, record before and after | Facts for the first detections |
| W7 | Server 2025 with Azure Arc hotpatch: one month with a hotpatch. Record, restart, record | `docs/PLATFORMS.md` 2.5: whether the log and the kernel file keep the number of the baseline, and what `UBR`, `LCUVer` and the store say. Can come later, needs an Azure account |
| W8 | Free SQL Server Express or Developer, .NET 8 runtime, Edge, Firefox, 7-Zip in an old version | Section 5 |
| W9 | Second machine as domain controller with a member server: LDAP read as ordinary user | Table for Active Directory |
| W10 | Shut down, copy the disk file, scan offline, compare with W1 | Section 2.5 |

First commands on the Server 2022 machine, in PowerShell as administrator. They only read. Untested on Windows by us:

```powershell
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$k | Select-Object CurrentBuildNumber, UBR, DisplayVersion, InstallationType, EditionID
Get-CimInstance Win32_QuickFixEngineering | Select-Object HotFixID, InstalledOn
(Get-Item C:\Windows\System32\ntoskrnl.exe).VersionInfo | Select-Object ProductVersion, FileMajorPart, FileBuildPart, FilePrivatePart
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
Get-WindowsCapability -Online -Name OpenSSH.Server*
```

## 10. Work

Agent days, rough estimates without a measured basis.

| Order | Piece | Days | Opens up |
| --- | --- | --- | --- |
| now 1 | Rows from the CVE list for Windows, comparator, product table, bad-row checks | 2 | 7,608 CVEs |
| now 2 | Recorder and collector script, fact schema, replay tests | 3 | needed by all ways in |
| now 3 | SSH for Windows: forced program, setup and removal script, console page | 3 | Servers |
| now 4 | Hotpatch, restart and support rules | 1 | Truth of the answers |
| next 5 | SQL, Exchange, SharePoint, .NET, Framework, Office LTSC | 3 | about 2,600 CVEs with a build, Office for Mac included |
| next 6 | Edge, Chrome, Firefox and 15 other programs, name table | 2.5 | about 10,000 |
| next 7 | Thirteen detections of section 6 with dossiers | 4 | wrong answers of a pure version check |
| next 8 | Agent that calls home (enrolment, signing, update) | 6 | Laptops, controllers |
| later 9 | Active Directory facts | 2 | |
| later 10 | Offline images | 3 | |
| later 11 | WinRM with JEA, PSRP client in Go | 6 | |
| not planned | WMI, SMB | 6 | nothing that A, B or C does not give |

## 11. Open, and who decides

| Question | Who |
| --- | --- |
| Does the CVE list route lift the ban on Windows content in `docs/LIMITS.md` section 3? | Owner, best with counsel |
| Written question to Microsoft: may a commercial product use KB, hotpatch build and update type from CVRF or CSAF? | Owner. The contact in the CSAF metadata is the Microsoft Security Response Center |
| Certificate to sign scripts and agent | Owner. Without it the script runs only where the policy allows it |
| Do the evaluation licences cover testing a product for sale? The published terms tend to say no (section 9) | Not used. The round runs on a rented server (`docs/WINDOWS_RENTED.md`), and W1 for a client on a private PC (`docs/WINDOWS_OWN_PC.md`) |
| May the setup create a task that runs as SYSTEM, or is a standard account with fewer facts preferred? | Owner |
