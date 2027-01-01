# Windows over OpenSSH: what was decided, and what each word rests on

Written 2026-12-26, for stage 9 of `docs/PLATFORMS.md`. Marks: [V] the page or the source at the address was opened on that day. [L] tried on Linux with OpenSSH 9.7 and PowerShell 7. [A] assumed, nobody has seen it. Sections 1 to 4 were written before anything had run on Windows. Section 5 says what real machines have shown.

The source is that of Win32-OpenSSH, <https://github.com/PowerShell/openssh-portable>, branch `latestw_all`, called W below. The version that Windows brings can be older. Where that matters, OpenSSH 7.7 was looked at too, which is the oldest one that Windows ever brought: <https://raw.githubusercontent.com/openssh/openssh-portable/V_7_7_P1/servconf.c>, called O7.

## 1. The task stays

Two ways were open. **Plain:** the forced program of the SSH account reads the machine itself. **Task:** a task of Windows reads it as SYSTEM and writes a file, and the forced program prints the file.

| Question | Plain | Task |
| --- | --- | --- |
| Which build was started last (event 12 of the System log)? It decides about every build between two monthly ones | Not readable. sshd signs the account in as `Network` [V W `win32_usertoken_utils.c`, `LsaLogonUser(..., Network, ...)`], and a log of the kind System gives its rights to SYSTEM, administrators, and the logins "interactive", "services" and "batch", and not to one over the network [V <https://learn.microsoft.com/en-us/windows/win32/wes/eventmanifestschema-channeltype-complextype>. That the log System itself has the same list is assumed, A] | Readable |
| The questions to the management interface (updates, last start, open ports) | Nobody knows what a network login of an ordinary account gets (test W2) | Readable |
| The revoked certificate of Secure Boot | Needs an administrator | Readable |
| How many assumptions about a network login does it need? | All of the above | One: a program may read one file |
| What runs for each scan | 1,260 lines that ask 200 questions | 60 lines that read one file |
| What runs with full rights | Nothing | A script without input and without network, every four hours |
| How fresh | Now | Up to four hours, and two minutes after a start |
| Can the scan account change what SYSTEM runs? | | Only when the rights of `C:\Program Files\Provaset` are wrong. The set-up sets them, the reader asks for them each time, and the scanner takes no document from a machine where they are open |

**Decision: the task.** The witness for the started kernel is the reason that alone would be enough: without it a machine with hotpatches, or with an update outside of the cycle, gets no answer. The scan account cannot start the task. That would be a second thing that a stolen key can do, and it would make a call to the Task Scheduler from a network login necessary, which nobody has seen working.

**Why not one large script for all roles.** The set-up script holds the three small programs as text and writes them. So a protection program looks at the lines that make accounts once, and not every four hours, and what runs as SYSTEM can do nothing but read.

## 2. What ties a document to a machine and to a question

In `internal/document/machine.go`. The scanner sends `facts-` and 128 random bits. The program puts them around the document. The document names the public host keys of the machine that wrote it, and one of them has to be the key that the machine proved to have in this session.

It cannot prove that the facts are true: who has taken over the machine writes what he likes. It cannot tell two machines apart that share their host keys, for example after a disk was copied without making new ones. And after a machine was set back to a snapshot, its document is the one of the snapshot until the task has run, at most four hours, or two minutes after a start.

## 3. Words of sshd_config

| Word | Why, and where it stands |
| --- | --- |
| `Match User provaset` | Lower case: "User and group names should be in lowercase" [V <https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration>]. The block stands in front of every other `Match`, because "only the first instance of the keyword is applied" [V <https://man.openbsd.org/sshd_config.5>] |
| `ForceCommand` | `do_exec` replaces every command, and a subsystem such as sftp too [V W `session.c`]. "Enforced only on non-PTY sessions. To block PTY access, use PermitTTY="no"" [V <https://github.com/PowerShell/Win32-OpenSSH/wiki/sshd_config>] |
| How it is started | `"cmd.exe" /c "COMMAND"`, or `powershell.exe -c` when `DefaultShell` says so [V W `w32-doexec.c`]. So the program has its full path without a space, and there is no `%` in the line |
| `SSH_ORIGINAL_COMMAND` | Set for the forced program: `do_setup_env` in `session.c`, called by `setup_session_env` [V W]. This is the only thing from outside that reaches our program |
| `PermitTTY no` | `session_pty_req` refuses [V W `session.c`, L] |
| `DisableForwarding yes`, `AllowTcpForwarding no` | The first one switches everything off. It is in O7 [V]. The second one is for the reader, which asks for it |
| `AuthenticationMethods publickey` | "the only available authentication methods are password and publickey" [V, page of Microsoft above] |
| `AuthorizedKeysFile __PROGRAMDATA__/ssh/...` | The form that the default file uses for administrators [V W `contrib/win32/openssh/sshd_config`]. The file must belong to SYSTEM or the administrators, and nobody else may write [V W `check_secure_file_permission`] |
| `restrict`, `from=` in the list of keys | In O7 and W [V `auth-options.c`, L] |
| `AllowUsers` in the block | In a `Match` block the list replaces the one of the whole file, for this account alone [V W `servconf.c`, L] |
| `AcceptEnv PROVASET_NONE` | A variable from outside, such as `COR_PROFILER_PATH`, could make PowerShell load a foreign program. Microsoft says that the word is "not available" in Windows, and the source knows it. In the block it takes the place of the list for everybody (`SSHCFG_COPY_MATCH` in `servconf.h` [V W], L). A second block that fits the same login adds its names: "appends to list; doesn't respect first-match-wins" [V W `servconf.c`]. So the server is asked what counts, and any other name is refused |
| `TrustedUserCAKeys none`, `AuthorizedKeysCommand none` | Both words can let another key in. `none` clears what stands for everybody [V W `servconf.c`, `copy_set_server_options` and `parse_command`. L for the first one] |
| `MaxSessions 1`, `ClientAliveInterval 30`, `ClientAliveCountMax 4` | One question for each login. A connection whose other side is gone ends after two minutes [V <https://man.openbsd.org/sshd_config.5>, L for the first one] |
| Which address counts | `-C` takes `user`, `host`, `addr`, `laddr` and `lport`, and `Match Address`, `LocalAddress` and `LocalPort` go by them. So the script asks for each address behind `-From` and each address and port of the machine. Asked with 127.0.0.1, a block for the network of the scanner is overlooked [L] |
| All of them allowed inside `Match` | `SSHCFG_ALL` in `servconf.h` [V W] and `servconf.c` [V O7]. The six words that came last were also looked up in the versions v7.7.2.0, v8.1.0.0, v8.6.0.0, v9.5.0.0 and v9.8.3.0 of Win32-OpenSSH [V, `servconf.c` of each tag] |
| `sshd -T -f FILE -C user=...` | Prints what counts for somebody [V W `sshd.c`]. It needs the host keys, so the server has to have run once. Newer versions print the words with capital letters, so they are compared without them [V W `dump_config`] |
| First start | Makes `%programdata%\ssh`, the settings and the host keys [V W `wmain_sshd.c`]. The settings are a copy of `sshd_config_default` beside the program. **A folder that is there already is taken as it is:** wrong rights give a line in the log and nothing else [V W `create_directory_withsddl` in `misc.c`, `check_secure_folder_permission` in `w32-sshfileperm.c`]. So the set-up makes the folder first, with the rights that stand in `wmain_sshd.c` |
| When the service counts as running | The folder, the host keys and the settings are made first, then the server tells Windows that it runs, and only then it reads its settings [V W `scm_start_service` and `prereq_setup` in `wmain_sshd.c`, read on 2027-01-01, the same in v9.5.0.0 and v9.8.3.0]. So after a start the files are there, and a server that does not like its settings ends a moment after it was called running. The script looks for five seconds |

## 4. Windows itself

| Used | Where it stands |
| --- | --- |
| `OpenSSH.Server~~~~0.0.1.0`, the rule `OpenSSH-Server-In-TCP`, Windows 10 1809 and Server 2019 as the oldest | [V <https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse>] |
| "When all fail, the cmdlet fails silently" | [V <https://learn.microsoft.com/en-us/powershell/module/dism/add-windowscapability>]. So the script looks for the service afterwards |
| `New-LocalUser` with its parameters, a description of at most 48 signs, not in the 32 bit PowerShell | [V <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/new-localuser?view=powershell-5.1>] |
| `SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`; they win over the rights that allow | [V <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/deny-log-on-locally> and `.../deny-log-on-through-remote-desktop-services`]. A policy of the domain writes over them |
| `secedit /export` and `/configure` with one area and a file that names two rights only | [V <https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/administration/windows-commands/secedit-configure.md>]. That other rights stay is how the module SecurityPolicyDsc works [V <https://github.com/dsccommunity/SecurityPolicyDsc>, `Out-UserRightsInf`]. That Windows 11 Home has the program is assumed [A] |
| `icacls`: `/inheritance:r`, `/grant:r`, `/setowner`, `(OI)(CI)`, `F`, `RX`, a number with `*` | [V <https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/administration/windows-commands/icacls.md>] |
| Fields of the task: `BootTrigger/Delay`, `StartBoundary`, `Repetition/Interval` and `Duration`, `RandomDelay`, `ScheduleByDay`, `UserId`, `RunLevel`, `MultipleInstancesPolicy`, `ExecutionTimeLimit`, `Priority` | [V <https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema> and its pages]. That `S-1-5-18` as `UserId` without a type of login means SYSTEM is how Windows writes such tasks itself [A] |
| `Win32_OperatingSystem.ProductType`: 2 is a domain controller | [V <https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem>] |
| `Win32_UserProfile.SID`, deleted as an object | The class [V <https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ee886409(v=vs.85)>]. That deleting it deletes the folder [A] |
| The policy of the group wins over `-ExecutionPolicy` | [V <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1>] |
| The group `OpenSSH Users` on Server 2025 and newer Windows 11 | The name [V, page about the first use]. Its number S-1-5-32-585, its name in other languages, and that the default settings name it in `AllowGroups` [A]. Whether a new Windows 11 brings it with the feature or at the first start of the server is not known, so the script looks for it after both |
| Every account of a Windows 11 may change what lies below `C:\`, and not what lies in `C:\Program Files` | "Authenticated Users - Modify - Subfolders and files only" for `C:\`, "Users - Read & execute" for `\Program Files` [V <https://www.stigviewer.com/stigs/microsoft_windows_11/2024-09-10/finding/V-253274>] |
| `icacls /inheritance:r /grant:r` leaves a right that somebody gave to a file by name | "removes only inherited ACEs", "Permissions replace previously granted explicit permissions" [V, page about icacls above]. So a file that could be from somebody else is deleted and made new, and the rights are looked at afterwards |
| `File.Replace` with a name for the old file | "If lpBackupFileName was specified, the replaced and replacement files retain their original file names. Otherwise, the replaced file no longer exists". It keeps "DACLs" and does not speak of the owner [V <https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew>] |
| `FileStream.Flush(true)`, `FileStream.GetAccessControl()` | "clears all intermediate file buffers" [V <https://learn.microsoft.com/en-us/dotnet/api/system.io.filestream.flush?view=netframework-4.8.1>]. The rights of the open file [V <https://learn.microsoft.com/en-us/dotnet/api/system.io.filestream.getaccesscontrol?view=netframework-4.8.1>]. That the scan account may read them through its right to read is assumed [A] |
| `Directory.CreateDirectory` with rights | "unless they already exist": then the folder keeps its rights and nothing is said [V <https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.createdirectory?view=netframework-4.8.1>]. So the script looks at it afterwards |
| `FileAttributes.ReparsePoint` for a link | [V <https://learn.microsoft.com/en-us/dotnet/api/system.io.fileattributes?view=netframework-4.8.1>]. That a junction has it is assumed [A] |
| `PSModulePath` | The folder of the person stands in front of the one of Windows, and a value of the whole machine is "used as defined" [V <https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath?view=powershell-5.1>]. The modules of Windows are in `$PSHOME\Modules`. That all commands of the scripts come from there is assumed [A] |
| `Get-NetFirewallProfile -PolicyStore ActiveStore`: `Enabled`, `AllowInboundRules`, `AllowLocalFirewallRules` | The store [V <https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile?view=windowsserver2025-ps>], the names [V `Set-NetFirewallProfile` beside it]. That the object has them under the same names is assumed [A] |
| `Get-NetFirewallPortFilter -PolicyStore ActiveStore -Protocol TCP`, and `Get-NetFirewallRule -AssociatedNetFirewallPortFilter` for the rule that it belongs to | [V <https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallportfilter?view=windowsserver2025-ps>, `get-netfirewallrule` beside it, both on 2027-01-01]. That `LocalPort` is a list of words such as `22`, `20-25` or `Any` is assumed [A] |
| `Get-NetIPAddress -AddressState Preferred` | [V <https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipaddress?view=windowsserver2025-ps>] |
| `Win32_UserAccount` with `LocalAccount`, `SID`, `Description` | [V <https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-useraccount>] |
| `TaskService.GetFolder` | "Do not use a backslash following the last folder name" [V <https://learn.microsoft.com/en-us/windows/win32/taskschd/taskservice-getfolder>]. That it fails for a folder that is not there is assumed [A] |
| What an administrator makes in a window with full rights belongs to the group of the administrators | Assumed [A]. Where it belongs to the person, the script gives it to the group with `icacls /setowner` |
| `267009` (0x41301) and `267011` (0x41303) as the result of a task: it runs, it has not run yet | [V <https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-error-and-success-constants>] |

## 5. Seen on real machines

On 2027-01-01 the set-up ran on throwaway machines of GitHub Actions: Windows Server 2022 (20348.6019), Windows Server 2025 (26100.34034) and Windows 11 Enterprise 25H2 for ARM64 (26200.10251). The SSH server calls itself "OpenSSH_9.5p2 for Windows" on all three, and is not the same program everywhere. Each line here was seen there. It takes the place of a mark [A] above, where there was one.

| Question | Answer |
| --- | --- |
| May an administrator ask `sshd -T` what counts for another account? | **No, when the file has a `Match Group`,** and the one of Windows has: "ga_init, unable to resolve user". Only SYSTEM, and everybody about himself and about a name that nobody has (`get_user_token` [V W v9.5.0.0 `win32_usertoken_utils.c`]). So a task asks |
| Does the installation make `C:\ProgramData\ssh`? | No. The first start of the server does. The one that our script makes before is taken as it is |
| Does the group `OpenSSH Users` come with the server? | It is a part of Windows Server 2025 and of Windows 11 25H2, also without the server. Windows Server 2022 does not have it. Its number is S-1-5-32-585. The settings that Server 2025 brings have `AllowGroups administrators "openssh users"`, so the scan account has to be in it. Those of Windows 11 and Server 2022 have no such line |
| Which rights may the list of keys have? | SYSTEM, administrators and the account itself. An administrator by name, or as the owner, is refused on all three. Everybody with the right to read is refused on Server 2022 and accepted on the other two |
| Does `icacls /inheritance:r` leave nothing of what was taken over? | In a folder that was made by `Directory.CreateDirectory` with rights it left everything, as rights of the file itself. So the script sets the whole list |
| Whose are the files that an administrator makes in a window with full rights? | `BUILTIN\Administrators`. Those of a task of SYSTEM belong to SYSTEM or to the administrators |
| May a local account without a group sign in over the network? | Yes, with the default rights. Without `SeNetworkLogonRight` for everybody, or with `SeDenyNetworkLogonRight` for local accounts (S-1-5-113), no, and the script finds it out |
| Does deleting a `Win32_UserProfile` delete the folder? | Yes, when Windows does not hold it. After a login over SSH it does until the next restart: "The process cannot access the file", and `reg unload` is refused. Stopping the server does not help |
| Do open sessions survive the restart of the service? | Yes, on all three |
| Does Windows go on with an installation when the script is killed? | Yes. The server came up to 90 seconds after `-Undo` on Server 2022 and on Windows 11, not started, with its rule of the firewall on |
| Which accounts does `secedit /export` write by name? | Local ones: `SeDenyInteractiveLogonRight = provaset`, and groups by their number |
| What does `New-LocalUser` note about the password? | "Password required: No". `Win32_UserAccount.PasswordRequired` can be set |
| What does the SSH server write into the log when it refuses the list of keys? | "Authentication refused.", and no reason |
| Does the SSH server of Windows take variables (`AcceptEnv`)? | Yes, although Microsoft calls the word "not available": with `AcceptEnv COR_*` for everybody `COR_PROFILER` arrived. In the block of the scan account its own list counts, and nothing arrives |

Still open: a restart of the machine, 26H2, an Intel or AMD processor with Windows 11, Windows 10, Server 2019, a Windows that was installed in another language, and a protection program of another maker.
