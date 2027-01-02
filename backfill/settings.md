# Backlog, layer L2: who answers "Does it apply here?" for the flaws of the years before

2 January 2027. Only read and counted. No scan was started, no tree was changed.
Scripts and raw counts: `settings/` (each number below names its file in `counts/`).

**Words.** "Shut" is Protected or Not in use. "Read" means that a person or an agent wrote down what the flaw takes. "Base" is a server with SSH, kernel, git, Python and the standard set. "Wide" adds web servers, databases, containers, mail (package lists of 25 December, `docs/research/coverage.md` A3). "All updates" means that only flaws without an update are left.

## 1. The answer in short

1. **On every usual server but Debian 13, 57 to 67 of 100 findings say "Not checked" today.** On Debian 13 it is 22 as root once `carry` is in. On `main` it is 80 with the same kernel, on a smaller machine (both measured).
2. **Carrying from Debian 13 by code helps less than hoped.** It answers 190 of 971 on Debian 12, 155 of 1,228 on Ubuntu 24.04, 116 of 1,980 on Ubuntu 22.04, 84 of 5,631 on RHEL 9. The larger reason is not that code differs (192 of the 781 that stay on Debian 12, 238 of 1,073 on Ubuntu 24.04). Most flaws that are open there are not open in Debian 13, so nobody has read them.
3. **The tool of today carries almost nothing between distributions:** 10 of 304 and 13 of 597 kernel answers (section 4). Inside one series it carried 231 of 338.
4. **One proven fact for a group is the strongest lever without much reading.** A handful of facts touch 2,344 of the findings that say "Not checked" on the five servers, and a new rule by code can turn 2,247 more from "Only if" into "Not in use".
5. **What is left is reading, and it is a matter of days, not of months:** 25 to 37 hours of reading for Debian 12, 13, Ubuntu 22.04 and 24.04 together, 68 to 92 hours with RHEL 9. With four readers at a time that is 6 to 9 hours on the clock, or 17 to 23 with RHEL 9. Settling, lab and repair come on top: about 44 and 119 hours of work in all, at the rate of L2 so far (**estimated**). The daily run may read 12 flaws a day: with that the first four alone take 212 days. So the backlog needs a job of its own.

## 2. How much says "Not checked" today

**Measured in recorded scans** (`counts/allrep.txt`, found with `allrep.py`)

| Machine | Findings | Not checked | Source |
| --- | --- | --- | --- |
| Debian 13, 360 packages, kernel 6.12.124-1, root, branch `carry` | 1,023 | 221 (22%) | `carry-finish/r-6.12.124-1-root.json` |
| The same, ordinary account | 1,023 | 255 (25%) | `carry-finish/r-6.12.124-1-scan.json` |
| The same with the cloud kernel of Debian | 1,023 | 381 (37%) | `carry-repair/real/r-cloud.json` |
| Debian 13, 135 packages, the content of `main`, kernel 6.12.124 | 748 | 602 (80%) | `back/vm/r-applies-root.json`, docs/REVIEW.md |
| Debian 12, container, no kernel | 357 | 354 (99%) | `join/bt-work/reports/lgt0.json` |
| Ubuntu 24.04, 554 packages, Apache, MariaDB, kernel 6.8 | 2,294 | 1,483 (65%) | `in-use/repair/rep/u24o.after.json`, states turned into answers with SPEC 5.6 |
| Windows 11 26H2 (recorded facts) | 8,826 | 8,826 (100%) | `join/bt-work/reports/w-windows-11-26h2-standard.json` |

**Counted with our own version data, all updates installed** (`count.py`, `today.py`; rows of Debian 2 January, Ubuntu 25 December, Red Hat 20 December). The kernel part is the judge of our own program, run on the real settings and part lists of each kernel. Held against two real scans it gave the same state for 495 of 520 and 1,655 of 1,714 kernel flaws. The state of the other packages is **estimated** from the two real scans.

| Base server | Findings | Kernel | Other | Not checked | Only if | Shut |
| --- | --- | --- | --- | --- | --- | --- |
| Debian 12 | 1,452 | 941 | 511 | 971 (67%) | 19% | 14% |
| Debian 13, if nothing had been read | 938 | 521 | 417 | 680 (72%) | 16% | 12% |
| Debian 13, with what was read | 938 | 521 | 417 | 232 (25%) | | |
| Ubuntu 22.04 | 3,449 | 3,108 | 341 | 1,980 (57%) | 33% | 9% |
| Ubuntu 24.04 | 2,005 | 1,714 | 291 | 1,228 (61%) | 30% | 9% |
| RHEL 9 (Rocky, AlmaLinux use the same rows) | 8,691 | 7,936 | 755 | 5,631 (65%) | 29% | 6% |
| RHEL 8, package list borrowed from RHEL 9 | 6,757 | 5,883 | 874 | not counted, no settings of its kernel here | | |

Wide servers: 74% (Debian 12), 63% (22.04), 68% (24.04), 67% (RHEL 9). **The kernel is 56 to 91% of a base server's findings.**

**By package, other than the kernel** (open on a wide server / read for Debian 13; `counts/pk.txt`)

| Distribution | The largest |
| --- | --- |
| Debian 12 | golang-1.19 118/0, openssh 70/19, sqlite3 58/47, node-undici 55/0, vim 49/6, nodejs 44/0, rsyslog 37/0, curl 36/27, ruby 31/0, perl 27/11, krb5 27/10, glibc 24/4 |
| Debian 13 | golang-1.24 86/0, openssh 71/20, node-undici 60/0, sqlite3 56/48, curl 43/43, nodejs 41/0, rsyslog 37/0, perl 27/11, python3.13 24/24, cups 23/0 |
| Ubuntu 22.04 | nodejs 180/0, golang-1.18 96/0, mariadb 54/0, bind9-libs 45/0, linux-firmware 42/0, busybox 40/32, docker.io 33/0, python3.10 31/19, dovecot 24/0 |
| Ubuntu 24.04 | nodejs 91/0, node-undici 75/0, golang-1.22 73/0, mariadb 57/0, busybox 42/34, linux-firmware 41/0, amd64-microcode 39/0, docker.io 32/0 |
| RHEL 9 | vim 122/3, podman 99/0, nodejs 76/0, binutils 58/0, curl 40/23, conmon 38/0, sssd 37/0, python3.9 32/11, runc 31/0 |

Ten packages make 43 to 66% of what is no kernel.

## 3. For each distribution: who can answer

Base server, each finding in one row (`steps.py`, `restkinds.py`, `after.py`). "By code" has two honest limits: RHEL 9 and Ubuntu 22.04 were compared with stand-ins (section 7), and for packages that are no kernel it is an upper number.

| | Debian 12 | Debian 13 | Ubuntu 22.04 | Ubuntu 24.04 | RHEL 9 |
| --- | --- | --- | --- | --- | --- |
| **Kernel, findings** | 941 | 521 | 3,108 | 1,714 | 7,936 |
| Shut by code today: not in this kernel | 201 | 111 | 321 | 171 | 537 |
| Read for Debian 13 (all) | 304 | 337 | 431 | 597 | 166 |
| of these: code can carry it | 78 | done | 153 | 274 | 36 |
| of these: one reader looks at a small difference | 31 | | 40 | 129 | 17 |
| of these: other code, two readers, the old answer as a start | 137 | | 195 | 126 | 108 |
| Not read: part not loaded and waits for a device inside (new rule by code) | 108 | 30 | 483 | 162 | 1,464 |
| Not read: part not loaded, a plug or root | 69 | 7 | 479 | 187 | 1,019 |
| **Not read, needs a fact for its group or readers** | **317** | **98** | **1,437** | **665** | **4,755** |
| **Other packages, findings** | 511 | 417 | 341 | 291 | 755 |
| Read for Debian 13 | 232 | 283 | 110 | 102 | 89 |
| of these: list of packages or "only a person can", code carries at most | 189 | done | 95 | 87 | 73 |
| Not read | 279 | 134 | 231 | 189 | 666 |
| of these: processor code and firmware, one fact about the hardware | 0 | 0 | 68 | 94 | 26 |

(The rows "of these" leave out flaws that the first row has already.)

**What happens to "Not checked", step by step** (`counts/after.txt`)

| After | Debian 12 | Debian 13 | Ubuntu 22.04 | Ubuntu 24.04 | RHEL 9 |
| --- | --- | --- | --- | --- | --- |
| Today | 67% | 25% | 57% | 61% | 65% |
| Code carries from Debian 13 | 54% | 25% | 54% | 54% | 64% |
| Hardware facts | 54% | 25% | 52% | 49% | 64% |
| One fact for a group of the kernel, and a short check of each flaw | 47% | 24% | 36% | 39% | 46% |
| One reader for small differences | 42% | 24% | 35% | 33% | 46% |
| Two readers for the rest of the kernel | 19% | 14% | 4% | 4% | 7% |
| Readers for the packages | near 3% in all (**estimated**: 3% of what was read for Debian 13 stayed open) | | | | |

**What the owner would see then** (**estimated** with the shares of Debian 13, `predict.py`): 72 to 76% of the kernel findings are shut, 14 to 16% say Yes, 8 to 9% Only if, 3% Not checked. So about 6 in 7 are no open door on a usual server, and some 270 on Ubuntu 24.04 and 130 on Debian 12 are. An "Only if" is the usual end for libraries: of the 394 read findings outside the kernel 280 are Only if, 111 shut, 1 Yes.

## 4. Can carry.py work between distributions?

**How it proves that code is the same** (`provaset-carry/pipeline/provaforge/applies/same.py`, `ccode.py`, `gates.json`, `places.jsonl`). It takes both sources apart into functions. Then three things have to be equal: the functions that the repair touches with all that leads to them in their file and all they use; every changed piece elsewhere that names one of them; the gate, that is the functions that ask for the setting or the right. For a flaw that rests on a part of the kernel it asks for equal build rules beside and above the file. A digest over both sources, both lists of settings and the tool itself has to hold at every run. For a package that is no kernel all files have to be equal, or somebody names the files.

**I ran this very tool on whole sources** (`kcmp.py`, 5 to 6 minutes and 2.3 GB of memory for a pair):

| From Debian 13 (6.12) to | Files that differ | Settings that differ | Answers open there | Carried by the tool as it is |
| --- | --- | --- | --- | --- |
| Debian 12, 6.1.197-1 | 48,831 | 1,430 | 304 | **10 (3%)** |
| Ubuntu 24.04, 6.8.0-163 | 36,598 | 3,728 | 597 | **13 (2%)** |

What stands first in the way: a changed `Makefile` or `Kbuild` (126 of 304, 272 of 597), then a changed gate.

**How much is really the same, asked more mildly** (function and its way inside of its file, `neigh.py`, `kres.py`):

| From to | Flaws open in both | Same with its way | Same function, something near it changed | Other or gone |
| --- | --- | --- | --- | --- |
| 6.12 to 6.8 | 593 | 22% | 39% | 35% |
| 6.12 to 6.1 | 300 | 5% | 18% | 73% |
| 6.8 to 6.1 | 277 | 6% | 21% | 70% |
| 6.8 to 5.15 (stand-in) | 419 | 7% | 21% | 69% |
| 6.12 to CentOS Stream 9 (stand-in) | 165 | 5% | 13% | 78% |

**What can be carried all the same:**

- **Answers that rest on the part alone** ("the driver is not loaded"). The same code is not needed: what is not loaded does not run, whatever stands in it. Needed is only that the repaired function is in this part of *that* kernel. The lists of symbols of the real packages show it: 164 of 223 on Ubuntu 24.04, 106 of 157 on 22.04, 54 of 84 on Debian 12, 21 of 47 on RHEL 9 (`symcheck.py`). The same look caught the wrong ones: two Wi-Fi flaws name a part `ath12k_wifi7` that 6.8 does not have.
- **"Only if" that waits for a person.** It can never become "Protected", so a weaker proof is enough: same flaw, and the function is there. 159 findings on Debian 12, 82 on 22.04, 68 on 24.04, 65 on RHEL 9.
- **"This program is not installed"** (`qemu-system` beside the guest agent, the Kerberos server). The list of files of each package says it for every distribution.
- **The many kernels of Ubuntu.** 14 other kernels of 24.04 and 9 of 22.04 have the base 6.8.0 and nearly the same list (`linux-aws` 1,711 of 1,714 flaws in common, 22.04 with `hwe-6.8` 1,710 of 1,710; `flav.py`). One reading of 6.8 serves up to 24 kernels, when code shows that the source is the same. That was not tried.

**Packages that are no kernel** (real sources with all patches, `pkgcmp.py`). Share of functions whose text is the same (at most 600 drawn by lot for each package):

| Package | Debian 12 | Ubuntu 22.04 | Ubuntu 24.04 |
| --- | --- | --- | --- |
| libxml2 | 100% | 98% | 99% |
| libtirpc | 94% | 93% | 95% |
| busybox | 92% | 67% | 95% |
| sqlite3 | 76% | | 95% |
| openssh | 72% | 61% | 79% |
| lmdb | 86% | | 100% |
| curl | 13% | 6% | 19% |

Of the read flaws whose text names a function: 55 of 80 are the same on Debian 12, 47 of 53 on 24.04, 13 of 37 on 22.04.

**What stands against it**

- **Patches.** Ubuntu has `unprivileged_userns_clone` too, and behind it a second question of AppArmor (`apparmor_restrict_unprivileged_userns`, 1 on a real 24.04). RHEL has neither. Red Hat takes much of later kernels into 5.14.
- **Gates.** Of our 57 gates 23 ask nothing and 34 stand in code. In 6.8 18 of the 34 are word for word the same and 16 are not. In 6.1 one is the same (`gates.py`; one of the 16 may differ only because my 6.12 lacks Debian's patch).
- **Settings.** An answer holds for one list of settings. Another distribution is another list, so today the scanner would say "Read for another kind of the kernel" to all of it, and that is right.
- **Defaults.** perf is open for accounts on RHEL 9 (2) and shut on Debian 13 (3) and Ubuntu 24.04 (4). `io_uring` is shut on RHEL 9. So the facts are asked on the machine and never carried.

**What has to be built**

1. One file for each release (`applies/ubuntu-24.04.jsonl` and so on), and a line that says in which distribution and build it was read. `Chain` in `carry.py` then goes from one distribution to another.
2. Readers for the sources and settings of Ubuntu and Red Hat. `debian.py` knows Debian alone. (The source package of 6.8 is 357 MB, the difference to the first 6.8 is 14 MB.)
3. Three rules beside the strict one: *rests on the part* (proof: symbols of the real build), *waits for a person* (never more than "Only if"), *program not installed* (list of files).
4. Gates and places for each series, and the lab for each kernel. `lab/conditions` has a guest for Debian 13 alone. One run asks 568 questions in about five minutes (docs/AUTHORING.md, docs/REVIEW.md).
5. A reading job that shows one flaw with its code in **all** kernels side by side. That is the cheapest way, because between two older kernels only about one function in four is the same.

## 5. One proven fact for a whole group

| Fact on the machine | Findings on the five base servers | State today | How sure |
| --- | --- | --- | --- |
| The part is not in this kernel | 1,341 | Not in use, done | proven by the settings |
| **The part is not loaded, waits for a device inside, and no account can load it** | 2,247 unread | "Only if" | Of 114 such flaws read by two for Debian 13, 112 are Not in use, 2 Only if, none Yes (`bus.py`) |
| The same, but only root or a mount brings it in | 716 unread | "Only if" | 44 of 46 Not in use |
| The same with a plug (USB) | 800 unread | "Only if" | 25 of 38: stays "Only if" |
| **No such disk or network disk is mounted, and no account may mount one** | 692 | Not checked | One list in the source says which kinds an account may mount (`FS_USERNS_MOUNT`: 11 places in 6.8). In Debian 13 64 of 64 flaws of such disks and file servers are shut |
| No server of the kernel runs (ksmbd, nfsd, iSCSI, NVMe) | 133 | Not checked | part of the same 64 |
| No Bluetooth device | 344 | Not checked | 18 of 20 shut |
| Accounts may not load BPF, and root has loaded none | 335 | Not checked | 23 of 24 shut. First readers were wrong 31 times here |
| perf and tracing shut | 191 | Not checked | 13 of 15 shut on Debian. On RHEL 9 perf is open |
| Radio, graphics, sound, cluster | 562 | Not checked | 136 of 150 shut, 1 Yes |
| Accounts may make no user namespaces | 1,455 change | a switch for the owner | changes "every account can load it" into "not loaded" (`ns.py`) |
| The machine is a guest, or has a processor of the other maker | 97 | Not checked | microcode: could decide all of them, needs one proof |
| The device of a firmware file is not there | 91 | Not checked | needs the list which driver loads which file |

(The groups overlap a little. `setcheck.py`, `parts.py`, `flav.py`.)

**The danger.** Of 274 read flaws in ten such groups 254 are shut, 9 Only if, 10 not known and **1 is open to every account** (CVE-2026-156709: it needs no radio at all). In the study of 26 December one answer for a whole group was the first mistake in its list. So: **a group fact alone gives at most "Only if"**. "Not in use" comes when code shows that the repaired function is reached only through the door of the group, or when a second reader has looked at this flaw (12 seconds, measured on 26 December). For the first row code can show it now.

Inside the kernel the groups end where the real work is: 1,155 findings of Debian and Ubuntu and 2,038 of RHEL sit in code that is built in (network core, memory, BPF, IPv4).

## 6. What to read first

**Cost of a flaw.** 48 seconds for a kernel flaw: two readers, 103 flaws each between 07:56 and 08:38 on 2 January, so at most 24 seconds each (times of the files in `carry/`). 28 seconds for other packages: 16 to read and 12 to check (study of 26 December). These are paces of agents. The report beside this one counted the working time of the same two readers as 15 seconds each (`cost.md`, L2), so 48 is on the careful side. **Settling differences, the lab and repairs are not in it.** With all of that L2 has taken 62 seconds and 24 cents a flaw so far (1,221 minutes, 284 dollars, 1,178 flaws, same place). At that rate the first four distributions are about 44 hours and 610 dollars, all five about 119 hours and 1,660 dollars (**estimated**).

**By distribution** (`counts/once.txt`). Each step counts only what the steps before have not read.

| Order | New flaws | Findings answered | Hours | Findings for each hour |
| --- | --- | --- | --- | --- |
| 1. Debian 13, the rest | 232 | 232 | 2.3 | 101 |
| 2. Ubuntu 24.04 | 938 | 979 | 9.4 | 104, and up to 24 kernels with the same base |
| 3. Debian 12 | 389 | 781 | 3.7 | 211 |
| 4. Ubuntu 22.04 | 988 | 1,796 | 9.3 | 193 |
| 5. RHEL 9 | 4,361 | 5,521 | 43.1 | 128 |

This is the good case: a flaw is read once, with its code of all kernels beside each other. When each kernel needs a reading of its own it is 37 hours for the first four instead of 25, and 92 instead of 68 with RHEL 9. Of the 636 kernel flaws to read for Ubuntu 24.04, 393 are open in 22.04 too and 399 in RHEL 9 (`un2.py`), which is why it stands so early.

**By package** (`counts/rank.txt`, all five, wide server)

| Package | Flaws | Findings | For each hour |
| --- | --- | --- | --- |
| cryptsetup | 8 | 29 | 466 |
| avahi | 13 | 41 | 405 |
| rsyslog | 39 | 115 | 379 |
| dnsmasq | 16 | 47 | 378 |
| containerd | 11 | 32 | 374 |
| golang | 147 | 401 | 351 |
| node-undici | 76 | 190 | 321 |
| mariadb | 61 | 142 | 299 |
| docker.io | 33 | 75 | 292 |
| nodejs | 223 | 432 | 249 |
| openssh | 56 | 107 | 246 |
| vim | 156 | 178 | 147 |
| kernel, net/core | 187 | 307 | 123 |
| kernel, kernel/bpf | 223 | 335 | 113 |
| kernel, net/ipv4 | 170 | 244 | 108 |
| kernel, fs/smb | 153 | 219 | 107 |

Packages win by the hour, the kernel wins by worth: about 90 of 100 read kernel flaws end as shut or Yes, and only 28 of 100 elsewhere. So openssh, rsyslog, mariadb and dnsmasq first (they listen), then the kernel, then languages and tools.

## 7. Order of the work, and what each step needs

1. **Bring `carry` in.** Debian 13 goes from about 80% to 22%.
2. **The new rule by code for parts that wait for a device inside**, with the check of the symbols. 2,247 findings leave "Only if". No reader. It needs a decision of the owner: a flaw that nobody has read would say "Not in use".
3. **The three rules of carrying and the hardware facts.** 545 answers from Debian 13 and 188 about hardware. No reader.
4. **The lab for four more kernels, and their gates.** 34 gates to look at for each. Without it nothing there can be more than "Only if".
5. **Group facts with the short check.** 2,344 findings, 6 hours for 1,833 flaws.
6. **Reading jobs in the order of section 6**, four readers at a time, outside of the daily run, with the owner looking at each pull request as for a new kernel.
7. **Keep up.** In the week from 24 to 31 December 307 new kernel flaws came (22,208 against 21,901), 144 of them open on Debian 13. At 48 seconds these 144 are about two hours a week.

## 8. What I could not find out

- No answer was tried on a machine with Ubuntu, Debian 12 or RHEL. All counts for them come from lists and sources.
- RHEL 9: settings and parts are those of 5.14.0-284 (9.2), the rules those of 9.9. On a machine of today fewer are "not known". Red Hat's list names 7,932 kernel flaws without a repair; whether its sources really have all of them nobody has looked up.
- RHEL 8, Ubuntu 26.04 and ARM: not judged.
- Whether Rocky and AlmaLinux build with the same settings as Red Hat. If not, each needs its own digest.
- Stand-ins: 6.12.122 and .123 without Debian's patches for Debian 13; v5.15.200 for Ubuntu 22.04; the newest CentOS Stream 9 for RHEL 9. The one gate that Debian's patch adds was never the only thing in the way (0 cases).
- Whether the limit of AppArmor on user namespaces holds on Ubuntu. Until somebody has tried to get around it, it may not count as shut.
- Python and Perl code was not compared, the tool reads C alone. curl, sqlite3 and others have flaws whose text names no function (67 of 237 in the ten packages).
- Windows, programs without a package and devices have no L2 at all.

## 9. To repeat it

`count.py`, then the judge (`in-use/repair/zzjudge` with `data/kernel/kernel.jsonl.gz` of `carry` and the lists in `in-use/attack/work/k/`, as in `in-use/repair/judgeall.sh`), then `today.py`, `kern.py`, `bus.py`, `groups.py`, `parts.py`. For the sources: Debian `linux-source-6.1_6.1.197-1`, kernel.org `linux-6.8.tar.xz` with Ubuntu's `linux_6.8.0-163.163.diff.gz`, then `kcmp.py d12` and `kcmp.py u24`; `getsrc.py` and `pkgcmp.py` for the packages. 486 MB were loaded from deb.debian.org, archive.ubuntu.com, cdn.kernel.org, kernel.googlesource.com, raw.githubusercontent.com and gitlab.com, and deleted again.
