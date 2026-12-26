# The first real Windows machine (test W1 for a client)

2026-12-26 (UTC). One Windows 11, version 26H2, Enterprise, x64, English, fully updated, on a computer of the product owner. The recorder (version 1.1, step `W1-own-pc`) ran twice: in an ordinary window of an administrator, and with "Run as administrator". The recorded files stay on that computer and are in no repository. This page holds only what is true in general. One machine proves little: it shows that something is possible, not that it is always so.

## Result

- The recorder ran in Windows PowerShell 5.1 at the first try, in both windows. 80 questions, none failed. Five are left out on purpose on a private PC.
- **An ordinary account got the same answers as the administrator to every question that decides about the updates of Windows**: build and UBR, `LCUVer`, the rollups of the store, the list of KBs with their days, all signs of a restart, the build that was started last (event 12), the version of the kernel file, services, roles, the settings of the registry.

| Question | Ordinary | Administrator |
| --- | --- | --- |
| `secureboot.ca2011_in_dbx` | refused | missing (this machine starts without Secure Boot) |
| `task.present`, `task.as_system` | not listed | missing |
| Everything else | the same | the same |

**What follows [D]:** the check of Windows updates needs no administrator and no SYSTEM task on this kind of machine. The task of stage 9 (`docs/PLATFORMS.md`) is only for what an ordinary account can not read, such as the revoked certificate of Secure Boot, the configuration of IIS and the settings of a domain controller. To be shown again on a server and with a real ordinary user over SSH (W2) before the design relies on it: the ordinary window here belonged to an administrator without his rights in use.

## What did not fit our rules

| Seen | Consequence |
| --- | --- |
| Registry: line 26300. Store, kernel file, event 12 and `LCUVer`: line 26100. An enabled release carries two lines | Numbers of different sources may only be compared by their last part, and only for releases that share their servicing |
| UBR 10251, started build and kernel 10248, no restart waiting | "Started is lower than the registry" is no sign of a restart that is due |
| 10251 is not a monthly build. The rule for "between two months" made 1,325 open answers of it on a machine that has everything | The rule changes on branch `win-started-build` |
| Five records of the CVE List name this release without a build that can be used | They stay open, as intended |
