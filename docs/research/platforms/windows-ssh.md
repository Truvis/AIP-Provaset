# Windows over OpenSSH: what was decided, and what each word rests on

Written 2026-12-26, for stage 9 of `docs/PLATFORMS.md`. Marks: [V] the page or the source at the address was opened on that day. [L] tried on Linux with OpenSSH 9.7 and PowerShell 7. [A] assumed, nobody has seen it. **Nothing here has run on a Windows machine.**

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
| `AcceptEnv` | Must not be set. A variable from outside could make PowerShell load a foreign program. Microsoft says that it is "not available" in Windows, and the source knows it, so it is asked for |
| All of them allowed inside `Match` | `SSHCFG_ALL` in `servconf.h` [V W] and `servconf.c` [V O7] |
| `sshd -T -f FILE -C user=...` | Prints what counts for somebody [V W `sshd.c`]. It needs the host keys, so the server has to have run once. Newer versions print the words with capital letters, so they are compared without them [V W `dump_config`] |
| First start | Makes `%programdata%\ssh`, the settings and the host keys [V W `wmain_sshd.c`] |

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
| The group `OpenSSH Users` on Server 2025 and newer Windows 11 | The name [V, page about the first use]. Its number S-1-5-32-585, its name in other languages, and that the default settings name it in `AllowGroups` [A] |
| `267009` (0x41301) and `267011` (0x41303) as the result of a task: it runs, it has not run yet | [V <https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-error-and-success-constants>] |

## 5. Before the first real run

- That a local account without any group may sign in over the network. The right "Access this computer from the network" belongs to Everyone by default [V <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/access-this-computer-from-the-network>]. Hardened machines take it from local accounts, and then the login is refused.
- That PowerShell starts in a session of an account without a folder of its own in less than two minutes. Windows makes the folder at the first login.
- That open sessions of others survive a restart of the service. The script says that they can end.
- That a protection program lets all of it pass: a new account, a new rule, a new task and an SSH server within one minute look like an attack. The page for the owner says to leave it on.
