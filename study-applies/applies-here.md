# Does it apply here?

What follows from working through 1,178 open flaws: 400 one by one, the 778 of the kernel mostly by groups. 26 December 2026.

The worry was right. **107 of the 1,178 are open with the settings of Debian 13. 749 are not, once named facts are read on the machine.**

The server in this paper is a made-up twin (Debian 13, KVM guest, all updates, Docker, ssh). No real server was read. The numbers hold where the named facts are read and have the defaults of Debian 13. All data stands in `applies-here.json` beside this file: every flaw with its answer, fact, sentence and source.

## 1. The honest numbers

| | All | Kernel | Other packages |
| --- | --- | --- | --- |
| **Open here** | **107** | 106 | 1 |
| **Not here** | **749** | 579 | 170 |
| **Only if** something more happens | **283** | 55 | 228 |
| **Not known** | **39** | 38 | 1 |
| Sum | 1,178 | 778 | 400 |

- **Open here** means: an attacker with an ordinary account, or with packets alone, gets at it. "Not here" needs a fact and two who read it. "Only if" waits for something that no reading of the machine can rule out, or for one fact that is missing.
- Of the 87 rated high or critical, 6 are open here, 37 are not here, 43 only if, 1 not known. 541 have no rating yet.
- None of the 1,178 is on CISA's list of flaws used in attacks.
- Debian itself has not decided about 4 of them ("undetermined"). The scan counted them as open.

**What is open (107)**

| Way in | Flaws | What shuts it |
| --- | --- | --- |
| An account makes a network of its own and is administrator in it | 45 | `kernel.unprivileged_userns_clone=0`. It does not stop a container that may send raw packets, which Docker allows by default |
| An account or any program that runs here | 45 | io_uring (2), MPTCP (6) and `Compression no` in sshd (1) can be shut. 36 have no simple switch |
| An account makes the kernel load SCTP, CAN or L2TP | 14 | one line in `modprobe.d` for each |
| Packets from the network, no account | 3 | the next kernel for two of them |

- **The next kernel, 6.12.123, ends 67 of the 107.** Debian does not have it yet. With the settings above as well, 16 are left.
- At least 5 more of the open ones carry the rating "from the network" in their record, and 4 of MPTCP can be reached from the network when a program listens with it. Nobody has looked into these ways yet.

**Why 749 are not here**

| Reason | Flaws |
| --- | --- |
| Debian built this version without the part | 224 |
| No such device (Wi-Fi, Bluetooth, graphics, other network cards) | 223 |
| A setting is off (BPF, perf, options of ext4 and sshd) | 101 |
| The program with the flaw is not installed, only its neighbour from the same source | 78 |
| Not set up: file server, network disk, other kinds of disks | 77 |
| No program uses the library in that way | 22 |
| The service does not run | 14 |
| Other | 10 |

**Why 283 are "only if"**: a program uses a library in one certain way (100), somebody or a job opens something hostile (85), a device is there (20), an option that is off by default is used (12), other (66).

### What was wrong in the first reading

803 were called "not here". 54 of them did not stand, 1 in 15: 36 are now "not known", 16 "only if", 2 "open here".

| Mistake | Example |
| --- | --- |
| One answer for a whole group | "Only root can start this" stood for 31 flaws. An ordinary account started one of them (`nbd`). That one is repaired already, but the reason was wrong. Now 28 have a reason of their own, read by one only, so they count as "not known" |
| "No such device", but no device is needed | A machine without a sound card: an account in group `audio` still opened the sound part. Debian's installer puts the first account into that group |
| Root of the machine mixed up with root of a private network | The load balancer of the kernel (IPVS): open to every account |
| The same rule for one flaw and not for its neighbour | Five of GRUB depend on Secure Boot. It was written down for one |
| The setting was read from the file, but the program was started with another one | `sshd -T` does not show `SSHD_OPTS` |
| "Needs an account" was open for one reader and "only if" for another | One rule now: there are accounts here, so it is open. 3 flaws moved |

For this paper two open questions were settled: the repair of CVE-2026-60001 (openssh) was opened and speaks of the two kinds of login that are off, and the maker of busybox writes about CVE-2026-88830 that "the incorrect code is unreachable". CVE-2025-8941 (pam) had been forgotten by all readers. It has one reading now and stays "not known".

**In the new design:** the QEMU page says "Yes, 3 of 54". It has to say "Only if, 1 of 54". Two of the three flaws shown there, CVE-2019-12247 and CVE-2019-12929, are "not affected" in Debian's own list.

## 2. The facts to read

Ordered by how many flaws each one decides. The last number is about all open flaws of Debian 13: 8,466 rows. The groups of other packages overlap.

| # | Fact and where | Default | Here | All Debian 13 | Read today? |
| --- | --- | --- | --- | --- | --- |
| 1 | **What is built into this kernel**: `/boot/config-*`, `uname` | Debian leaves out sched_ext, core scheduling, AMT. Ubuntu and RHEL differ | 192 | 192 | yes, for the order only |
| 2 | **Parts loaded, blocked, or loading by themselves**: `/proc/modules`, `modprobe.d`, `modules.alias` | sctp and l2tp: free on Debian and Ubuntu, blocked on RHEL 9 | 171 | 171 | yes, but not who can load them |
| 3 | **Settings of the kernel**: `/proc/sys` | see below | 122 | 120 | yes, in single checks only |
| 4 | **Devices**: `/sys/class`, `/sys/bus`, `/dev` | depends on the machine | 101 | 101 | no |
| 5 | **Who uses a library**: dependencies, open files, calls in the program | libcurl: curl and git. libX11: xauth | 96 | 2,821 | partly |
| 6 | **Which program package is installed**: `dpkg-query`, state `ii` | qemu-guest-agent without the emulator | 89 | 4,090 | yes, and not used |
| 7 | **Jobs that call a program**: cron, units, `/usr/local`, `/opt` | none | 79 | 587 | for 16 servers only |
| 8 | **Accounts, groups, rights of containers**: `/etc/passwd`, `/etc/group`, `/proc/*/status` | first account in audio, cdrom, video | 74 | 73 | no |
| 9 | **Disks**: `/proc/mounts`, `/etc/fstab` | ext4. A CD line lets users mount | 59 | 57 | no |
| 10 | **Modules of Python and Perl in own programs** | none | 41 | 3,075 | no |
| 11 | **What is built into a program**: made by us once for each version | | 31 | not known | the version only |
| 12 | **Options of ext4**: `dumpe2fs -h` | no fast_commit, inline_data | 22 | 22 | no |
| 13 | **Tunnels, routers, load balancer** | none | 20 | 20 | no |
| 14 | **Start**: Secure Boot, `grub.cfg` | own disk | 19 | 19 | no |
| 15 | **Guest or host, processor** | depends on the machine | 19 | 19 | no |
| 16 | **sshd**: `sshd -T`, Match blocks, `SSHD_OPTS` | GSSAPI no, tunnels no, compression yes | 14 | 13 | yes |
| 17 | **Settings of people**: `.curlrc`, `.wgetrc`, `.ssh/config` | none | 10 | not counted | no |
| 18 | **Servers hidden in busybox** | none run | 9 | 9 | almost |
| 19 | **Single lines below `/etc`**: PAM, resolver, guest agent | none | 7 | 1,253 | no |

Three flaws hang on no fact that a machine could show.

**Defaults of the kernel**, read in the three kernels in a virtual machine:

| Setting | Debian 13 | Ubuntu 24.04 | RHEL 9 | Flaws here |
| --- | --- | --- | --- | --- |
| `kernel.unprivileged_userns_clone` | 1 | 1, AppArmor limits it | not there | 45 open |
| `kernel.unprivileged_bpf_disabled` | 2 | 2 | 2 | 44 shut |
| `kernel.perf_event_paranoid` | 3 | 4 | 2 | 11 shut, open on RHEL 9 |
| `net.mptcp.enabled` | 1 | 1 | 0 | 6 open |
| `kernel.io_uring_disabled` | 0 | 0 | 2 | 2 open |

RHEL 9 was read from the AlmaLinux 9 kernel, a rebuild.

**Cost.** Small. Measured in a container with 351 packages: package list 7 ms, `sshd -T` 9 ms, kernel settings 2 ms, search of all program files for one library 0.5 s. Over ssh the way to the machine costs more than the reading.

**Risk.** Nothing is changed on the machine. Four rules:
- Job lines, mount options and files of people can hold passwords. Give back the name of the program, of the setting and of the option, never the line. `.netrc`: only whether it is there.
- Accounts: the number, not the names.
- Not readable is "not checked", never "not here". `sshd -T` and `dumpe2fs` need root.
- `dpkg-query -W krb5-kdc` says "fine" with an empty version for a package that is not there. Only `ii` counts.

## 3. How this is done for all flaws

**What data gives by itself**, measured on the 1,178:

| Source | Gives | Does not give |
| --- | --- | --- |
| Our own kernel file, in the content already | 124 of 778 "not built into this kernel", without any reader. All 124 agree with the readers | the other 69 of that kind: an option inside a file, another processor, a later version. They need a reader |
| Package lists of Debian | which program package holds which file | which file has the flaw. That is in the patch |
| Red Hat | a statement for 264 of 400 (173 with words like "only if", "requires"), a way to shut it for 137. Kernel: 235 and 11 of 778 | **the answer for Debian.** For 117 flaws Red Hat calls all its products not affected. For 23 of them the answer here is another one, 2 are open |
| CVSS vector | "account needed" and "person needed" for 631 of 1,178 | whether it applies: of 103 rated "anybody in the network, no help needed" only 7 are open here, 57 only if, 38 not here |
| Kernel team | who can reach it, in words, for 101 of 778. In 2026 for one in three, and growing | was wrong once about BPF |
| Debian's notes | nearly nothing. 94 have a note in words, none names a condition of the machine | |

So data finds the part, brings the text for the reader and sorts the queue. **It never says "not here" alone, but for two kinds: not built into this kernel, and the file with the flaw is in no installed package.**

**What needs a reader**: who can reach the code, and by what. Two readers and a check, as in the detection engine (F2, F3). One more rule from this work: *each flaw of a group is read by itself. A new flaw never takes the answer of its folder.*

**What needs a proof in the lab**: each setting, device and part that shuts something. Once with it open, once shut, no attack code. A proof belongs to the condition and not to the flaw, so few are needed: 81 conditions stand behind the 749, and **the 20 largest cover 604**. 66 flaws have such a proof from a virtual machine already (BPF, perf, tracing, TIPC and RDS). For this paper one more was made: sshd with `PermitTunnel` not set, `no` and `yes`. Refused, refused, opened. It took under 3 minutes.

**What one new flaw costs**

| Step | Cost |
| --- | --- |
| Data | nothing |
| Reading | 16 seconds per flaw, measured, when a package is read as a whole (399 flaws, five readers, 106 minutes in sum) |
| Check | 12 seconds per flaw, measured on 107 answers |
| Money | about 0.30 dollars for two readings and a question, half in a batch. **An estimate** from the contract of the engine, nothing is measured |
| Lab | only when the condition is new |

This server gets about 3 a day that stay open (2 in the kernel), all of Debian 13 about 21, counted from the numbers of 2026 that are still open. The rest of Debian 13, some 7,500 rows, would take one reader and one checker about 58 hours at this pace.

**The smallest useful first version**

1. **No new reading on the machine.** Facts 1, 2, 3, 6, 11, 16 and 18 are read today. They decide 524 of the 749.
2. Match by the program package that holds the flaw, not by the source.
3. The sentence of each of the 1,178, from this work, on the page.
4. Prove the 20 largest conditions. Until then such a flaw says "Only if" and still counts.

Then: devices, disks, guest or host, Secure Boot and accounts (one look at about 20 files, 170 more). Then libraries and jobs, which mostly make "only if" sharper and seldom end it.

**Order of the work**
1. Used in attacks. In Debian 13 that is 9 open flaws in 6 packages (wpewebkit, grpc, twisted, activemq, axis, edk2).
2. Packages on machines that were scanned, the most common first.
3. Whole packages, not single flaws: they share conditions.
4. New flaws of these packages, every day.

## 4. The data

One more signed file for each release, `applies/debian-13.jsonl.gz`, by the rules of the other bundles. Two kinds of lines after the head: a condition, written once, and the flaws that use it.

```jsonl
{"condition":"bpf-for-accounts","shape":"kernel-setting",
 "fact":{"fact":"sysctl","key":"kernel.unprivileged_bpf_disabled"},"open":["0"],"shut":["1","2"],
 "asks":"Accounts may load BPF programs","shown":"`kernel.unprivileged_bpf_disabled {value}`",
 "true":"Every account can load BPF programs.","false":"Only root can load BPF programs.",
 "unread":"`kernel.unprivileged_bpf_disabled` could not be read.",
 "word":"protected","keep":"Keep `kernel.unprivileged_bpf_disabled {value}`.",
 "sources":[{"url":"https://...","says":"unprivileged calls to bpf() are disabled by default","seen":"2026-12-26"}],
 "read_by":["reader"],"checked_by":["checker"],
 "proven":{"how":"lab","where":"virtual machine with linux 6.12.122-1","on":"2026-12-26","states":["2: refused for an ordinary account"]},
 "approved_by":null}
{"package":"linux","versions":["6.12.122-1"],"ids":["2026-139296"],"all":["bpf-for-accounts"],"read_by":["reader"],"checked_by":["checker"]}
```

- **It fits the engine.** `shape` is one of its shapes, code writes the expression, a quote without an address does not exist. New shapes: `kernel-part`, `package-part`, `build-part`, `library-used`, `mount`, `device`, `accounts`, `boot`, `person`. The last one has no fact and can only say "Only if". New facts in the catalogue: `kernel_config`, `devices`, `mounts`, `accounts`, `boot`.
- A value in neither list counts as "could not be read".
- `versions`: a new build of the package is looked at again by code.
- The schema and all lines of section 5 are in the JSON. They were run through the schema and through the rules below.

**From the conditions to the answer.** The first line that fits counts:

| | Answer |
| --- | --- |
| A condition is not there, and that is **proven** | Protected, or Not in use |
| A condition is not there, and **nobody has proven it** | Only if |
| A condition could not be read | Not checked |
| A person has to do something | Only if |
| Every condition is there | Yes |

**What the answer changes in the list**

| | Yes, Only if, Not checked | Protected, Not in use |
| --- | --- | --- |
| Stands in the list | yes | yes, below the others |
| Counts for the severity of the entry | yes | no |
| Severity of the flaw itself | as rated | as rated |
| Status | open | **open** |

- **No answer closes or hides a flaw. Only the repaired version does.** The report keeps its verdict `exposed`. The answer is a field beside `in_use`. Only a check of tier T1 that a person approved lowers a priority, as today.
- Order inside one severity: used in attacks, Yes, Not checked, Only if.
- The design lowers the severity by one step when nothing applies. Leave that out: such an entry goes to the end of the list and keeps its rating.
- When a setting changes, the next scan gives another answer, and the history says which setting it was.

For this server that makes 50 lines: 2 "Yes" (kernel, OpenSSH), 1 "Not checked", 35 "Only if", 12 "Not in use".

## 5. The words

Five words: **Yes, Only if, Not checked, Protected, Not in use.** "Only if" is new in the design. Behind the word stands one short reason. No notes, no "please be aware". The values read are made up.

**The lines in the list**

| CVE | What | Severity | Applies |
| --- | --- | --- | --- |
| CVE-2026-146023 | IPv6: many forged packets can stall the network code | High | **Yes** · IPv6 is on |
| CVE-2026-63858 | nf_tables: an account can crash the kernel | Medium | **Yes** · unprivileged_userns_clone 1 |
| CVE-2026-106585 | sshd: packets that grow too big can end a connection | Medium | **Yes** · Compression yes |
| CVE-2026-113747 | GRUB: broken packets at a start from the network | Medium | **Not checked** · grub.cfg could not be read |
| CVE-2026-12080 | QEMU guest agent: an account can become root when the host adds an SSH key | High | **Only if** · the host adds a key for a hostile account |
| CVE-2026-5704 | tar: an archive can hide files from a first look | Medium | **Only if** · somebody unpacks a strange archive |
| CVE-2026-139296 | BPF: memory is used after its owner is gone | Medium | **Protected** · unprivileged_bpf_disabled 2 |
| CVE-2026-106586 | sshd: a key marked "restrict" can still open a tunnel | Low | **Protected** · PermitTunnel no |
| CVE-2026-143085 | sched_ext: a wrong task is picked after a change | Medium | **Not in use** · Not built into this kernel |
| CVE-2026-125683 | QEMU: a client can crash the disk server | Medium | **Not in use** · qemu-system is not installed |

**The block "Does it apply here?"** Marks: ✓ there, ✗ not there, ? open.

| | What it takes | Read on srv-01 |
| --- | --- | --- |
| **CVE-2026-146023** | | **Yes** |
| ✓ | IPv6 is on | `disable_ipv6 0` |
| **CVE-2026-63858** | | **Yes** |
| ✓ | Somebody has an account, or a container runs | 3 accounts, 1 container |
| ✓ | Accounts may make a network of their own | `kernel.unprivileged_userns_clone 1` |
| ✓ | The firewall part nf_tables can be loaded | nf_tables is loaded |
| | *Shut it: `kernel.unprivileged_userns_clone=0`* | |
| **CVE-2026-106585** | | **Yes** |
| ✓ | sshd takes compression | `Compression yes` |
| ✓ | Somebody has an account, or a container runs | 3 accounts, 1 container |
| | *Shut it: `Compression no`* | |
| **CVE-2026-113747** | | **Not checked** |
| ? | GRUB starts from the network, or may be told to | `/boot/grub/grub.cfg` could not be read |
| **CVE-2026-12080** | | **Only if** |
| ✓ | The guest agent runs and may add SSH keys | `block-rpcs` is empty, `qemu-ga` runs as root |
| ? | The host adds a key for a hostile account | The machine cannot show it |
| | *Shut it: `block-rpcs=guest-ssh-add-authorized-keys`* | |
| **CVE-2026-5704** | | **Only if** |
| ? | Somebody unpacks a strange archive with tar | The machine cannot show it |
| **CVE-2026-139296** | | **Protected** |
| ✗ | Accounts may load BPF programs | `kernel.unprivileged_bpf_disabled 2` |
| | *Keep `kernel.unprivileged_bpf_disabled 2`* | |
| **CVE-2026-106586** | | **Protected** |
| ✗ | sshd allows tunnels | `PermitTunnel no` |
| | *Keep `PermitTunnel no`* | |
| **CVE-2026-143085** | | **Not in use** |
| ✗ | This kernel has the part | `CONFIG_SCHED_CLASS_EXT` is not set |
| **CVE-2026-125683** | | **Not in use** |
| ✗ | The emulator is installed | Only `qemu-guest-agent` |

On the page of the whole kernel one line says it all: **Yes, 106 of 778.** Below it: *`kernel.unprivileged_userns_clone=0` shuts 45. The next kernel ends 67.*

## What is still weak

- No real server was read. The network card, Secure Boot and the list of packages of the twin are assumed or open.
- The kernel was sorted by groups: 459 of 778 by the folder of the file. The checkers looked at "not here" only, and at big groups partly by title.
- Nobody has checked the 107 "open here" and the 283 "only if" a second time. A mistake there costs work, not safety.
- What runs inside containers was not looked at. An image brings its own copies.
- At least four rows of Debian look wrong or too wide (nano CVE-2026-6390, util-linux CVE-2026-78409, openssl CVE-2026-121481, sqlite3 CVE-2026-159453). A person should ask Debian before the product drops them.
