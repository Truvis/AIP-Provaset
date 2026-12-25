# Care: scanning without peaks, and an answer for every situation

Research for `docs/SCAN_CONTROL.md` (S4 to S7, S10), task "care", 2026-12-25. Nothing here is built unless a line says so. Who may change a setting, and how a person sees which rule decided, is in `control.md`. How checks and rows grow is in `scale.md`.

Marks: **[M]** measured for this file on 2026-12-25. **[R]** read in the code of this branch. **[C]** cited, the address is in section 6. **[E]** measured or read earlier, in another file of this repository. **[X]** calculated from numbers next to it. **[A]** assumed, needs a test. **[D]** decided here. Processor time counts. Elapsed time does not, the build machine had a load of 38 on 4 cores.

## 0. The answer

1. **A scan today is small on a normal server.** One connection, one login, 55 commands, 0.27 s of processor time, 0.2 MB, no write [M]. It does not grow with the number of checks. It grows with **three other things**, and nothing limits them: the number of processes (one command for each), the size of the package list, and the time that each command needs.
2. **Eight faults were found, six by measuring and two by reading.** Most are small to repair, and they hit large or slow places first (section 5). The worst two: a connection that breaks in the middle counts as "checked", and when the window is too short, the machines at the end of the alphabet are never scanned.
3. **Care is four numbers, not a mood**: the share of time in which we work, the most processor time that we may use, how many related devices at once, and when we stop. Three levels set them. The scanner can read its own cost on the device without a new right [M], so the promise can be checked and shown.
4. **221 situations** have an answer in section 3. 86 are handled today, 49 in part, 67 not at all. 18 belong to platforms that are not built, and one can not be noticed by anybody: a machine that lies.
5. **A fallback never changes the login, the approved identity or the meaning of "not known".** Section 4 has one ladder for each platform.

## 1. What a scan does to a device today

### 1.1 Cost

Setup [M]: Debian 12 container with OpenSSH 9.2, scanner of this branch, 14 detections of `det-1a` with conditions, no version rows, transport `ssh://`, account without rights. Processor time of the target from its control group.

| Machine | Commands | Processor time on it | Received, sent | Scanner |
| --- | --- | --- | --- | --- |
| 117 packages, 4 processes | 55 | 0.27 s (0.24 and 0.36 in two more runs, the higher one with a shell that wrote a log) | 0.05 MB, 0.2 MB | 0.45 s, 62 MB |
| 3,510 packages (list of 3.2 MB) | 55 | 0.25 s | 0.06 MB, 3.3 MB | 0.6 s |
| 117 packages, 304 processes | **370** | **1.9 s** (with the shell that wrote a log) | 0.3 MB, 2.5 MB | 0.75 s |
| 3,510 packages, 1,005 processes | about 1,070 [X] | **5.1 s** | 0.9 MB, 10.9 MB | 1.5 s |
| Version rows only, all 2.5 million | 9 [E] | 0.36 s [E] | | 1.4 s [E] |
| Access check, 17 detections, every fact | 101 [E] | not measured | | |

So one command costs about 5 ms of processor time, login and encryption included. 1,000 processes on a server are normal, 6,000 is the limit in the code [R `maxTableProcs`]. At 6,000 the scan would need about 30 s of processor time and 60 MB [X], and over a line with 50 ms delay 10 to 15 minutes [X], where the time limit is 15: **the machine then fails, every time.**

### 1.2 Every kind of step

| Step | How often | What the device does | What stays behind | Place |
| --- | --- | --- | --- | --- |
| TCP connection | 1 for a scan, 1 for an access check, 1 for a host key | One entry in the tables of each firewall | nothing | `collect/ssh.go` |
| Host key fetch | When a machine is added, then **every hour** until one is shown | Key exchange, ended before the login | One line "Connection closed ... [preauth]" | `HostKeyWorker`, 32 at a time |
| Login | 1 for each connection | One signature check, PAM session. With systemd a session, and the user manager of the account when no other session runs [A] | At the usual level of `sshd` 1 line in its log [M], and about 4 lines of PAM and `systemd-logind` [A] | |
| Command | 8 for system and packages, 55 to 1,070 with conditions | A new channel. `sshd` starts the shell of the account, the shell starts `env`, `env` the tool: three program starts | Nothing at log level `INFO`. At `VERBOSE` **2 lines for each command: 119 lines for a scan** [M]. With an audit rule for program starts about 165 records of starts [X], each several lines | `collect/argv.go`, `shellCommand` |
| Tools used | `stat`, `readlink` or `realpath`, `head`, `find -maxdepth 1` (2 for `/proc`), `ps`, `ss`, `systemctl show`, `rc-service`, `rpm -qa`, and `sshd -T`, `sshd -V`, `nginx -v` and `-V`, `httpd -v` and `-l` | They read. The last group starts the real program file, which prints its version and ends | nothing | `collector.commands`, a closed list |
| File read | `stat`, `readlink -f`, `head`: three commands. Up to 50 files in one batch | Page cache or disk | Last access time, where the file system keeps one | `remotefs.go`, `bulk.go` |
| Directories | `/etc`, `/etc/init.d`, the unit directories of systemd, seven directories of programs, cron and modprobe directories | One `stat` for each entry. **No tree is searched** | nothing | `places.go`, `systemd.go` |
| Program files | A server file with an unknown name is read whole to find its mark: at most 24 files of 16 MB, **384 MB** in the worst case | Disk, network | nothing | `follow.go` `maxMarkFiles` |
| Package list | dpkg and apk: the file. rpm: `rpm -qa`, 22 ms for 137 packages [M], and a second time for the kernel | | nothing | `pkg.go`, `pkg_rpm.go`, `kernel.go` |
| Web address | **One request, one connection and one TLS handshake for each detection with a probe**, one after the other | One log line each | nothing | `probe.Ask`, nothing is remembered [R] |
| Discovery | 20 connections a second, no data. All ports of one address together | A closed port answers at once, a silent one keeps an entry of 120 s in each firewall [C 1]: 2,400 entries [E] | "Connection reset ... [preauth]" where SSH listens | `discover/worker.go` |

### 1.3 What can cause a peak or trouble

| # | Cause | What was found | Answer [D] |
| --- | --- | --- | --- |
| 1 | **Many processes** | `instances` reads `cgroup`, `status` and `mountinfo` with one command for each process: 304 of 370 commands [M]. `mountinfo` holds every mount and is needed for the one process of the server only [R `instconf.go`] | Read the first two for 25 processes at once (50 files are the limit of a batch), the third only when it is asked for. 1,070 commands become about 110 [X] |
| 2 | **Slow line** | Package list of 3.2 MB over 1 Mbit/s: the limit of 15 s for a command ends it, the list is unknown, 14 of 14 answers are `version_unknown`, **and the scan ends well with code 0** [M] | Limit by progress: no byte for 15 s, not 15 s in total. `dpkg-query -W -f` sends 0.27 MB in the place of 3.2 MB for 31 ms of processor time in the place of 4 ms [M]. Use it below 4 Mbit/s |
| 3 | **Hung mount** | Default of NFS is to ask "indefinitely" [C 2]. `/usr/local/bin` and `/usr/local/sbin` are on our list and often on NFS in computing centres [A]. Each command waits 15 s, the next one tries again. The process on the device can not be ended | After one time limit the path is not touched again in this scan. After two the scan ends (2.4) |
| 4 | Large directories | Only listed ones, output up to 8 MB [R] | Enough. Budget of 2.1 on top |
| 5 | Many containers | Processes inside are read and then left out, so they cost like others. On such hosts `mountinfo` is long | No. 1 |
| 6 | Slow disk, memory card, array in repair | All reads came from memory in the lab, so nothing was measured | Rest time follows the time that a command took (2.1), so a slow device gets more rest by itself |
| 7 | **Login programs** | One login for each scan. Behind it can stand a directory server, a second factor, an automatic mount of the home directory. Bash reads `~/.bashrc` when `sshd` starts it [C 3], `sh` does not | The recipe uses `/bin/sh` and a home directory of root. At most 10 logins a minute for all devices of one directory (2.5) |
| 8 | **Audit log** | `disk_full_action` can be `halt`: "shutdown the computer system" [C 4]. A rule for program starts and many commands bring that day nearer | Setting `care.audited` for a tag: packages only, 8 commands |
| 9 | **SSH server that keeps score** | OpenSSH 9.9: after 21 fetched host keys from one address within a short time the server refused us for at least 16 s, **also with the right key** [M]. The rule is on by default, 1 s of penalty for each connection without a login, from 15 s on it counts [C 5]. Connections that a search opens and closes count as well [M]. 60 good logins in a row were no problem [M] | At most 5 connections without a login to one address in 10 minutes, whatever the port and whoever asks. Three resets right after the connection: rest of 10 minutes |
| 10 | **Fail2ban** | Default: 5 failures in 10 minutes, ban of 10 minutes [C 6]. A refused key of an existing account does not count by default, **a refused key of an account that does not exist does** [C 7] | One attempt for a scan, as today. The same key refused by 3 machines in one scan: stop with this key (L20) |
| 11 | **Account lockout** | Not with a key on Linux [A]. With passwords, tokens and Kerberos on Windows: 10 failures are the recommendation [C 8] | One attempt, then the credential rests for this device until a person acts (PLATFORMS 3.1) |
| 12 | Connection limits of firewalls | `ufw limit`: 6 new connections in 30 s [C 9]. Adding a machine makes 3: fetch, check, scan | 10 s between two connections to one address |
| 13 | **Several virtual machines on one host** | Four machines at a time, in the order of their names: `web-01` to `web-04` start together [R `ORDER BY m.name`, `t.position`] | Section 2.5 |
| 14 | Protection software on the device | Sees 55 to 1,070 program starts of a service account. It can slow them down, end them or raise an alarm [A] | Tell the team the account and the address before the first scan. Never hide. Three ended commands: stop |
| 15 | Two scanners at once | Nothing notices a second console or `provaset scan` on the same machine | The process list shows another session of our account: wait |
| 16 | A web server with many detections | One request for each, so 1,000 detections make 1,000 TLS handshakes | One request for each different address, remembered for the scan |

### 1.4 What stays when we stop

All with OpenSSH 9.2 [M].

| Case | On the scanner | On the device |
| --- | --- | --- |
| A command hangs, the limit of 15 s is over | Goes on with the next way | The process is ended at once. `sshd` takes the signal since version 7.9, **not when the key has a forced command** [C 10], which is the plan for Windows |
| Stop by a person during a command | Ends after 22 ms | The process is ended at once |
| **The scanner dies** (power, memory, `kill -9`) | | The login ends. **The command goes on until it ends by itself.** One for each machine that was being read |
| The connection ends in the middle | Ends after 2 s. All facts that are left are unknown, **no error, the machine counts as checked** | nothing |
| The device goes silent in the middle | Each command waits its 15 s, one after the other. **The place is held for 12.5 minutes (751 s), then code 0, no error, the machine counts as checked** | nothing |

`timeout 20` in front of each command would end what a dead scanner leaves behind, for 1.3 ms of processor time for each command. `nice -n 19` costs 0.8 ms [M]. Both together make a scan of 55 commands 0.1 s longer. `timeout` is part of coreutils and BusyBox and can be missing elsewhere, `nice` is in POSIX [A].

## 2. Limits, levels, waiting and stopping

### 2.1 Three levels

`control.md` calls the setting `care.level`. Its value `careful` is the level "gentle" here: **use one word in the console, `careful`** [D]. Below it stands `lists only`, which sends nothing. "Thorough" is new.

| | Gentle (`careful`) | Normal | Thorough |
| --- | --- | --- | --- |
| For | New networks in the first 14 days, unknown and small devices, network systems, jump hosts, domain controllers, anything tagged fragile | Servers and PCs that were read well at least once | A copy, a test system, a machine in its maintenance window. Set by a person for at most 24 hours |
| **Share of time in which we work** | 10% | 30% | 100% |
| Rest after a command that took *t* | 9 *t*, at least 50 ms, at most 10 s | 2.3 *t* | none |
| Most processor time on the device, one scan | 2 s | 10 s | 60 s |
| Commands | 150 | 600 | 3,000 |
| Read from the device | 10 MB | 50 MB | 400 MB |
| Time in all, rests included | 15 min | 15 min | 60 min |
| Connections at once, one device | 1 | 1 | 1 |
| Priority of commands | lowest (`nice -n 19`) | lowest | usual |
| Start only when the device is not busy (2.4) | yes | yes, higher marks | no |
| Search for unknown builds of a server (files of up to 16 MB) | no: the answer is "not known" | yes, 4 files | yes, 24 files |
| Web address | 1 request in 2 s | 5 in 1 s | 5 in 1 s |
| Discovery | 20 new connections a second, one at a time per address, 1 s between two [E, PLATFORMS 3.7] | 200 a second, 50 through a firewall, two at a time | as normal |
| A machine as measured in 1.1, 55 commands | about 4 s [X] | about 1.5 s [X] | under 1 s |

- **Rest follows work.** The rest is a multiple of the time the last command took, measured by us. A slow or busy device takes longer to answer and gets more rest, without a rule for it. This is the one mechanism that is always on.
- The numbers are first values [D], from the measurement of 1.1 with room to spare. The first large test confirms or corrects them.
- What a budget cuts off is **not known**, with the reason "limit of care reached", and never empty. Order inside a scan: system, packages, kernel, running programs, listening ports, settings. So a budget first costs settings and last the package list.
- The gentler value wins when two rules meet (K6 in `control.md`).

### 2.2 How the scanner measures its own effect

No new right, no new tool. Everything is a file that every account can read, taken in one command at the start and one at the end.

| What | From | Checked | Used for |
| --- | --- | --- | --- |
| **Own processor time** | `/proc/<n>/stat` of the `sshd` process that serves us: fields `utime`, `stime`, `cutime`, `cstime`. The number `n` comes from `PPid`, upwards from `/proc/self/status` | [M] 0.42 s read there, 0.43 s in the control group of the container, account without rights | Budget of 2.1, checked after every 25 commands. Shown in the console: "This scan cost the machine 0.3 s" |
| **Answer time** | Time of each `stat` and `readlink`, which are the same small work each time. Median of the last 9 against the first 9, and against the last scans of this device | [R] can be taken at `Transport.Run`. The log of CONSOLE_NEXT N8 needs the same place | Rest, slow down, stop |
| **Load** | `/proc/loadavg`, number of `cpu` lines in `/proc/stat`, `/proc/pressure/cpu`, `io`, `memory` (`some avg10`) | [M] readable. The pressure files need Linux 4.20 and are off on some systems [A] | Start or wait |
| Memory | `MemAvailable` in `/proc/meminfo` | [A] | Start or wait |
| Time since start, own clock | `/proc/uptime`, `btime`, the time of a new entry in `/proc` | [M] readable | Machine is starting, clock wrong |
| Work on packages | A process named `dpkg`, `apt-get`, `unattended-upgr`, `rpm`, `dnf`, `yum`, `zypper`, `apk` in the process list | [A] | Wait |
| Line | Bytes in a second while the package list comes | [M] 1.2 | Smaller question |

**In a container the load is that of its host** [M: 38 was shown inside a container that did nothing]. There the values count for the host, and only once for all containers on it.

**Busy is relative.** A database that always runs at 90% is not "busy", it is as usual. The mark is the median of the last 5 looks at this device plus a distance, with the fixed values of 2.4 for the first looks.

**Other platforms**

| Platform | Own cost | Load |
| --- | --- | --- |
| Windows, SYSTEM task or agent | Processor time of the own process, written into the document | Processor time in percent from the same document [A] |
| Network system | Answer time only | `show processes cpu` or the field in `get system performance status`, one question more [A]. Above 70%: come back later |
| SNMP | Answer time only. Two lost answers in a row: half the rate | `hrProcessorLoad` where the view holds it [A] |
| API | Answer time, and what the other side says: status 429 or 503 and `Retry-After` count as an order | |

### 2.3 Limits for each kind of device

"At once" is the number of devices of this kind that one engine reads at the same time, next to the limit of the group in 2.5.

| Kind | Default | Highest without a person | Processor time | At once | Special |
| --- | --- | --- | --- | --- | --- |
| Server, physical or virtual, 2 cores or more | normal | normal | 10 s | 4, up to 64 | |
| Small machine: 1 core or under 1 GB | gentle | normal | 2 s | 4 | |
| Container host, Kubernetes node | normal | normal | 10 s | 1 for each cluster | Of processes in containers only the group is read, 25 in one command |
| Database, mail, file server | normal | normal | 10 s | 2, never both halves of a pair | Not during the backup window |
| Domain controller, directory, DNS, DHCP | gentle | gentle | 2 s | 1 for each site | Others depend on it |
| Hypervisor (ESXi, Proxmox, Hyper-V) | gentle | normal | 5 s | 1 | Not while guests on it are read |
| Laptop, PC | gentle | normal | 5 s | 10 | Later: not on battery, not on a paid line. Agent only |
| Firewall, router, switch | gentle | gentle | none measured. 10 questions | 1 for each site, never both halves of a pair | One session, version first, settings after a trial |
| Storage, NAS | gentle | normal | 2 s | 1 | Not during a rebuild of the array |
| Management board (iDRAC, iLO) | gentle | gentle | 5 requests | 1 for each rack | Few sessions: "a low limit of simultaneous connections" [E, `others.md`]. Always sign out |
| Printer, camera, phone, power supply | gentle | gentle | 5 requests, 20 table rows a second | 2 for each site | No login. No byte to 9100 and 515 |
| Factory, building, medical | **lists only** | **lists only** | nothing is sent | 0 | 2.7 |
| Web address | normal | normal | one request for each different address of the detections | 1 for each host | Exists: `probe.acquire` |
| Not known | gentle | gentle | greeting only | 1 | Until a person or a login says what it is |

### 2.4 Slow down, wait, stop, come back

| State | Entered when (gentle / normal) | What happens | Left when |
| --- | --- | --- | --- |
| **Wait before the start** | Load for each core above 0.7 / 1.5, or `io` pressure above 10 / 25, or memory available under 5%, or started less than 10 minutes ago, or work on packages | The login ends after one command. Back in the queue with a time: 10 min, 30 min, 1 h, 2 h, then the next plan | The look says "as usual" |
| **Work** | | Rest as in 2.1 | |
| **Slower** | Answer time 3 times the start, at least 200 ms | Rest doubled, at most 10 s | 9 answers under 2 times the start |
| **Stop, come back** | Answer time 10 times the start or 5 s. Or two time limits. Or three commands ended from outside. Or a budget is used up | Connection closed. What was read counts if it is whole (package list), the rest is "not known". Next tries after 30 min, 1 h and 2 h, then the next plan | |
| **Stop, do not come back** | Key refused at 3 plans in a row, one attempt each. Password or token refused once. Host key changed. Industrial port seen. Device silent within a minute after our contact | A person has to act. The plan leaves it out until then and says so every day | A person |

- **No starving.** A device that was busy at 3 plans in a row gets the smallest scan (8 commands: system and packages) at the next chance, whatever the load is, and the console names it: "Always busy at 02:00. Another hour would help". Not for devices that nobody may touch.
- **Coming back is a queue entry with a time**, `scan_targets.not_before`, and not a sleeping worker. A sleeping worker would keep one of the few places.
- Facts from before and after a restart of the device (`btime` differs) are never put together.
- One device never holds a place longer than its time. Devices that timed out last time get at most half of the places, so that four hanging machines can not hold up the rest.

### 2.5 Spread, order, priority

**Groups**: devices that share something, so that their loads add up.

| Group | Known from | At once (gentle / normal) |
| --- | --- | --- |
| Physical host of virtual machines | List of vCenter, Proxmox, Hyper-V, or a tag `host:` | 1 / 2 |
| Same address, other port | The target. Jump host, port forward, web and SSH of one machine | 1, and 10 s between two connections |
| Cluster, pair | Tag `cluster:`, Kubernetes, same floating address | 1. **The next one only after the one before was read well** |
| Storage, file server | Tag `storage:` | 4 |
| Site behind a small firewall or a slow line | Network, with its own number | 2, and a limit for the line |
| Directory server (LDAP, Kerberos) behind the logins | Tag or network | 10 logins a minute |
| All virtual machines whose host is not known | `/sys/class/dmi/id/sys_vendor`, same /24 [A] | 4 in one /24 |

**Order in the queue** [D]. Today: people first, then the plan, then the name [R `ClaimScanTarget`].

| # | Rule |
| --- | --- |
| 1 | A person who waits: access check, "check again". Not over a stop, a black-out day or a busy device without a question |
| 2 | Second tries whose time has come |
| 3 | Devices that no plan has reached since longest. **Without this rule a window that is too short skips the same machines every night** |
| 4 | Known exploited flaw open, reachable from the internet, importance high |
| 5 | The rest in a random order that is drawn once for each scan and stored, so that a scan can be explained |

**Spread.** Window divided by the number of devices gives the pace. 500 machines from 22:00 to 05:00 with 4 places: one start every 50 s in the place of all as fast as possible. A plan that starts at 02:00 draws a minute between 02:00 and 02:20, because backups and updates like full hours too. When the pace can not hold the window, the console says it **before** the night: "500 machines need about 9 hours at this level. The window has 7".

### 2.6 Hours

| Setting | Meaning | When both apply |
| --- | --- | --- |
| Window, `time.window` | Plans may start | |
| Never, `time.never` | Nothing starts: backup, end of month, opening hours | Wins over the window |
| Black-out days | Whole days, once or every year, for the organisation, a network or a tag. With a name, "Year-end closing" | Win over the window. A person may go past them for one device with a reason |
| Maintenance window of the device | Its owner works on it. Default: we stay away. Choice: "scan only then" for devices that may be disturbed only there | |
| End of a window | No new start. What runs may end within its own time, at most 15 minutes. "Hard end" stops it | |
| Time zone | Of the site, not of the console | Exists for plans [R `Cadence.Zone`] |

A window without any device, a black-out that covers every window for more than 30 days, or a plan that never fits: said when it is saved, and every day after.

### 2.7 Fragile and industrial devices

| Rule | How |
| --- | --- |
| Industrial, medical, safety: **nothing is sent.** NIST tells of a robot arm that swung and of destroyed wafers after a ping sweep [E, `outside.md` 7] | The dialer refuses the network, whatever function asks. Known only from lists. One device for one hour with the name of the person who answers for it (`ask.industrial`) |
| An industrial port answers in a normal network (102, 502, 2222, 44818, 47808 and the others of `outside.md` 4.3) | Contact ends, the device becomes `lists only`, a person is asked. All further contact with its /28 waits for the answer |
| Fragile is what is small, unknown, or fell silent before | Gentle, no login, greeting only |
| **A device falls silent within 60 s after our contact** | Mark "stopped answering after our contact", never again without a person. Three of one maker and model in a week: the whole kind gets the mark in every network, and the console says so |
| A first contact with a new kind of device | One device first. The others of the same kind 24 hours later, when it is still there |
| Asked, not guessed | Each network has a question at its birth: "Is there a machine here that moves, heals or protects somebody?" No answer counts as yes |

### 2.8 The stop button

Built today: one scan can be cancelled, one search too. A search, access checks, host key fetches and "check again" of a person go on [R `Engine.CancelScan`, `people`, `fetches`].

| Level | Ends | Goes on |
| --- | --- | --- |
| One device | Its connection, its places in all queues | everything else |
| Network, tag | The same for all in it, and searches in it | |
| **All** | Every connection to a device, whatever opened it. Queue, plans, searches, host keys, web requests, later engines and SNMP | Pages, sign-in, reports, alerts, content updates |
| Pause | Nothing new starts | What runs |

| Step | Limit [D] | Basis |
| --- | --- | --- |
| No new connection | 0.1 s | One flag, read by the dialer (`control.md` 5) and by `engine.next` |
| All connections of this engine closed | 1 s | 22 ms for one [M] |
| Commands on the devices ended | 1 s, by a signal. Without it (forced command, old server, network system) when the command ends, at most 15 s | [M], [C 10] |
| Other engines told | 5 s. An engine without contact to the console for 60 s stops by itself | PLATFORMS 3.7 |
| Shown | On every page, with name, time, reason. A device that did not confirm is named | |

- Stop is **stored** and holds over a restart, an update and a restore. Only a person lifts it. Lifting starts nothing at once: the queue goes on with the pace of 2.5.
- A way without the browser: `provaset console stop --reason "..."`, which writes the same flag. When nothing helps, `docker stop` ends every connection within 5 s [R `stopGrace`, 3 s].
- **The owner of a device can stop us without the console**: remove the account, or put a file `/etc/provaset/skip` with a date and a sentence there. It is one more path in the first command. The machine then is "not checked: its administrator asks us to stay away until 3 January", in the list of open questions, and never clean. [D] It can hide a machine that somebody has taken over, so after 7 days it needs a person in the console.

### 2.9 Where it goes in the code

| Part | Place | Size |
| --- | --- | --- |
| Rest, answer time, budget, own cost | A `Transport` around the others, like the tracer of CONSOLE_NEXT N8. No collector changes | small |
| First look, wait | `scan.host` before `collect`, a new outcome `later` with a time | small |
| Groups, order, pace, second tries | `ClaimScanTarget`: a column for the order, one for the time, one for the group | medium |
| Stop | One row in the database, a check in `CheckedDialer.DialContext` and `Engine.next`, and a register of open connections in the dialer | small |
| Black-out days, `never` | `Schedules.start` and `Engine.next` | small |

## 3. Situations

One list for all functions. Rules that hold everywhere, so that the rows can be short:

- **Nothing is closed.** In every row but the last kind of S (repaired), findings stay as they are, and the console shows the time of the last good answer.
- **Later** = second tries after 10 min, 30 min, 1 h and 2 h, inside the window, then the next plan. **Once** = one more try after 10 min. **Person** = no contact until somebody acts.
- One situation that hits many devices is **one** message with a number and never one for each device.
- Empty cells: nobody has to do or say anything.
- Column "test": **U** fake transport or clock, **C** container, **V** virtual machine, **D** real device. A name in brackets is a test that exists.
- Column "today": **yes**, **part**, **no**, with the place in the code. "Planned" is a platform that is not built.

### 3.1 Network

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| N1 | No answer at all | Connection limit of 15 s | Later | "No connection since 14:02. It is off, has moved, or a firewall is between" | Look at power, address, rule | C, drop rule | part: cause `unreachable`, no second try. `engine.errorKind` |
| N2 | "Refused" at once | Error of the connection | Once | "The machine is there. Nothing listens on port 22" | Start SSH, correct the port | C | part: same words as N1 |
| N3 | No way to the network | "No route", ICMP | Once for the network, others wait | "There is no way to 10.4.0.0/16" | Route, or an engine in that network | C | part: as N1, for each machine |
| N4 | Firewall counts new connections | Refused, and three of ours in 30 s before | Rest 60 s, then 10 s between two | "A firewall slows us down. We wait" | Allow the console | C, `limit` rule | no |
| N5 | SSH server keeps us out for a time | Reset right after the connection, was well before | Rest 10 min. No host key fetch | "The SSH server keeps us out for some minutes" | `PerSourcePenaltyExemptList` | C, OpenSSH 9.9, 30 fetches | no. `HostKeyWorker` does not know addresses |
| N6 | Address blocked (fail2ban, IPS) | Worked today, now silent, other machines there answer | Next plan, no more today | "This machine perhaps blocks the address of the console" | Lift the ban, put the console on its list | C, fail2ban | part: one login for a scan keeps us below the limit |
| N7 | Connection breaks in the middle | End of the connection while a command runs | One new connection after 1 min, reads what is missing. Then failed | "The connection ended in the middle. The package list was read, settings were not" | Look at the line | C, end the `sshd` process | **no**: counts as checked [M] |
| N8 | Device goes silent in the middle | No answer to a small command in 15 s, twice | Ends, gives the place free, later | "It stopped answering during the check" | Look at the machine | C, `docker pause` | **no**: 12.5 minutes, then "checked" [M] |
| N9 | Slow line | Bytes in a second | Limit by progress, smaller question (section 4.2) | "Slow line, 0.9 Mbit/s. The check took 4 minutes" | Engine at the site | C, throttle | **no**: package list lost [M] |
| N10 | Long delay | Time of the first answers | Bigger batches, longer limit | nothing, only in the log | Engine at the site | C, delay | part: batches of 50 |
| N11 | Large packets are lost (VPN) | Greeting comes, key exchange hangs | Once | "Hangs at the start of the encryption. Often the packet size of a VPN" | MTU | V | part: time limit, no hint |
| N12 | A whole network is silent | More than 10% of those that answered last time, at least 5 | Stop for this network | "Network Lyon does not answer. 214 machines were not checked" | One look at the line | U | no: 214 messages in a list |
| N13 | Site is reachable only at times | N12 comes and goes | Tries again when one device answers | "Reached on 3 of the last 10 days" | Window for this network | U | no |
| N14 | Something else answers at the port | First line is no SSH | Person | "Something answers at this address, and it is no SSH server" | Address, port | C, web server on port 22 | yes: `FetchHostKey`. In a scan only "No connection" |
| N15 | SSH server is full | Closed before the greeting, "Exceeded MaxStartups" | Later | "The SSH server has too many visitors" | nothing | C, `MaxStartups 1` | no: as N1 |
| N16 | Firewall table fills up during a search | Share of silence grows while we search | Half the rate, end at 10% | "We slowed down: devices fell silent" | Smaller part, engine | C | no: fixed 20 a second, `discover` |
| N17 | IPv6 does not work, IPv4 does | First address fails | The next address, each with its share of the time | nothing, only in the log | nothing | (TestDialerSharesTheTime) | yes: `CheckedDialer.dialOne` |
| N18 | Two machines have one address | Two known host keys in turn | Person | "web-01 and web-09 answer at this address in turn" | Repair the address | U | part: alert for a changed key |
| N19 | The console itself has no network | All networks silent, own gateway too | Everything waits. No device gets an error | "The console has no network since 02:10" | Look at the console | U | no: every machine fails |
| N20 | A proxy or load balancer in between | Certificate or header of another product | Counts for what answers | "A load balancer answers here" | Add the machines behind it | C | no |

### 3.2 Name and address

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | Name does not exist | Answer of the name server | Next plan | "The name db-07 has no address any more" | Correct or remove the machine | (TestDialer) | yes: `Addresses`, under "No connection" |
| A2 | Name server does not answer | Time limit, three names in a row | All names wait, 5 min | "The name server does not answer. 40 machines wait" | Look at the name server | U | no: as A1, 40 times |
| A3 | Name leads to another machine now | Host key | Person, no login | "It shows another host key" | Compare, approve or correct the name | (TestChangedHostKey) | yes |
| A4 | Name with several machines behind it | Several addresses, several keys | Person | "This name leads to 3 machines. Add each one" | Add them by address | U | part: one is taken, the others look like A3 |
| A5 | Address outside the allowed networks | List of the configuration | Not contacted | "This address is not in a network that Provaset may reach" | Admin changes the list | (TestDialerChecksTheSocket) | yes: `NetworkPolicy` |
| A6 | Address changed (DHCP) | Known host key at a new address in a search | Offers the new address, logs in only after yes | "web-04 now answers at 10.1.2.9. Take it over?" | One click | U | part: old address fails or A3 |
| A7 | Same address in two sites | Network has a name | Two devices | "10.0.0.5 in Lyon" | Name the networks | U | no: planned, PLATFORMS 2.1 |
| A8 | One machine is in the list twice | Same host key | Only one at a time, offers to join | "web-04 and 10.1.2.9 are one machine" | Join | U | part: same address refused (`machineAt`), name and address not. Both can run at once |
| A9 | Floating address of a pair | Two approved keys at one address | Reads the nodes, not the address | "This address moves between db-01 and db-02" | Add both nodes | U | no: alert at each change |
| A10 | Many machines behind one address (jump host, port forward) | Same address, other ports | One group, 1 at a time | nothing | Tag for the group | C | no: 4 at once |
| A11 | Address of this computer, metadata service, multicast | Fixed list | Refused | "This address is never scanned" | Name it in the configuration, if meant | (TestNetworkPolicy) | yes |

### 3.3 Login

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | Key is refused | Answer of the server | Person after 3 plans. One attempt each | "The login was refused" with the command that repairs it | Install the key again | (TestSSHClientAuthentication) | part: the plan tries for ever |
| L2 | Account is gone | Same answer as L1. Counts for fail2ban [C 7] | As L1 | "The login was refused. Perhaps the account is gone" | Run the set-up again | C | part: as L1 |
| L3 | Account has ended, password change is due | Login works, each command answers with a sentence about it | Stops after the first command. Person | "The account has expired on 1 January" | `chage` | C | no: "Logged in and learned nothing" |
| L4 | Machine is starting or stopping | Refused with a greeting text about it (`pam_nologin`) | Later. No alarm | "It was just starting. We come back" | nothing | V | no: counts as L1 and alarms. No `BannerCallback` |
| L5 | A second factor is asked | More is wanted after the key | Never answers. Person | "The machine asks for a second factor. The scan account can not have one" | Rule for this account | C | no: as L1 |
| L6 | Account has no shell | Sentence of `nologin`, code 1 | Person | "The account may not start commands" | `/bin/sh` | C | part: "Logged in and learned nothing" |
| L7 | Key is allowed from other addresses only | L1, and the console has a new address | As L1 | "Refused. The console now comes from 10.9.0.4" | Change `from=` | C | no: no hint |
| L8 | Key starts another program | First answer is not the one we asked for | Stops after the first command. Person | "The key starts something else than what we ask" | Take `command=` out | C | no: facts are unknown one by one |
| L9 | Only old encryption offered | No common method | Person. Switch for one device | "It speaks only old encryption: diffie-hellman-group1" | Update, or allow it for this device | C | part: text, cause "No connection" |
| L10 | Host key changed | Compared before the login | Person, no login | "Shows another host key. Nobody logs in until an admin has decided" | Compare on the machine | (TestChangedHostKey) | yes: `HostKeys.Verify` |
| L11 | Server has several keys | Asked for the approved kind first | Goes on | nothing | | (TestOpenAsksForTheKeyTypeOnRecord) | yes: `hostKeyTypes` |
| L12 | A new key at every try | Number of waiting keys | Person | "It has shown 10 different keys" | Look at what answers there | (TestEndlessHostKeys) | yes: `maxWaitingKeys` |
| L13 | Nobody has approved the key yet | State | Not contacted | "Waits for approval" | Approve, many at once | (TestFirstHostKey) | yes: `/host-keys` |
| L14 | Only one channel allowed at a time | Second channel refused | Waits until the first is closed | nothing | | C, `MaxSessions 1` | part: one after the other, never tried |
| L15 | Login takes very long | Time from greeting to login | Limit 15 s, second try 45 s | "The login takes 14 s. Often a directory or name server" | `UseDNS no`, look at the directory | C | part: fixed 15 s |
| L16 | No key was chosen | Before the connection | Not contacted | "No SSH key was chosen" | Choose | (TestNoWayIn) | yes: `errNoKey` |
| L17 | Stored key can not be opened | Before the login | All machines with this key wait | "The stored key could not be used" | Master key, new key | (TestStoredKeys) | yes: `signErr`. But each machine is tried |
| L18 | Token or certificate has ended | Date, or status 401 after a good time | Not sent again. Warns 14 days before | "The token ends on 3 January" | Renew | U | planned |
| L19 | Password is refused | Answer | Never a second try. Person | "Refused once. We do not try again" | Look, then release | U | planned, PLATFORMS 3.1 |
| L20 | **Many machines refuse one key** | 3 refusals, no success with it in this scan | Stops with this key for the scan | "3 machines refused the key 'servers'. 211 others were not tried" | Look at one, then "scan the rest" | U | **no**: 214 refusals, 214 log lines |
| L21 | All places on the device are taken | "Too many sessions", status 503 | Later. Always signs out itself | "All management sessions are in use" | Close old ones | D | planned |

### 3.4 Rights

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | File only for root | "Permission denied" | Not known, with the name | "We may not read /etc/ssh/sshd_config. 2 checks need it" | Group or file right, command is shown | (TestUnreadableSourcesAreUnknown) | yes |
| R2 | Processes of others are hidden | Process 1 is not visible | Not known | "The machine hides its processes from us" | `hidepid` with a group | (TestProcessListThatHidesOtherUsers) | yes: `procTable.why` |
| R3 | SELinux or AppArmor refuses | "Permission denied" although the rights fit | Not known. The same path only once a week, each try is a line in the audit log | "Refused by the protection of the system" | Rule for the account | C | part: as R1, asked at every scan |
| R4 | Program may not be started | Code 126 | Not known | "nginx may not be started by us" | nothing, or the right | U | yes: `exitToError` |
| R5 | `sshd -T` needs root | Code 1 | Reads the file | nothing | | (TestLiveCommandFailuresAreUnknown), new: U | yes: `collectSSHD` |
| R6 | Right was larger last time | Comparison with the last good scan | Message | "Read less well than before: sshd is missing since yesterday" | Restore, or "this is intended" | (TestAccessIsCompared) | yes: `NextAccess` |
| R7 | Cron tables of others | "Permission denied" | "Not exposed" is not said | "We can not see everything that starts this program" | nothing, or the agent | (TestInstancesWithoutRoot) | yes |
| R8 | Account can do more than needed | uid 0, group `docker` or `sudo` | Goes on, hint | "This account could change the machine. It needs less" | Set-up script | C | no |
| R9 | Files of units with mode 0600 | "Permission denied" | Not known | as R1 | as R1 | (TestSystemdOracle) | yes |
| R10 | Read-only role shows nothing and says nothing | Two proofs of completeness are missing | Not known | "The role hides a part of the configuration" | Role of the recipe | D | planned, PLATFORMS 2.3 |

### 3.5 Shell and tools

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | A tool is missing (`ss`, `ps`, `systemctl`) | Code 127 | The next way of section 4.2 | nothing, only in the log | | (TestProcessListFromProc) | yes |
| T2 | `stat`, `find` or `head` are missing | Code 127 at the first command | Ends. Ring 3 only | "Too few tools on this machine to read it" | Agent, or read its image | C, image without a shell | yes: `ErrorPlatform` |
| T3 | BusyBox in the place of coreutils | Other form of the answers | Knows both | nothing | | (TestCollectAlpineLive) | yes |
| T4 | Unusual shell (fish, csh, restricted bash) | First answer is not the known one | One known question first. If it fails: person | "The shell of the account is fish. Set /bin/sh" | `usermod -s /bin/sh` | C, each shell | part: words are quoted for POSIX, others never tried |
| T5 | Start file of the shell prints text | Text before the first answer | As T4 | "A start file of the account prints text into our answers" | Take it out, `/bin/sh` | C | part: facts unknown, no cause |
| T6 | Start file is slow | First command over 5 s, later ones too | Goes on, budget counts | "Each command waits 6 s for a start file" | as T5 | C | no |
| T7 | Answers in another language | | Sets the language | nothing | | (TestShellCommand) | yes: `commandEnv` |
| T8 | New version of a tool prints another form | Parser refuses | Not known, next way | "ss answers in a form that we do not know. We count this as our fault" | Support bundle | (TestListenerSourcesThatCannotBeTrusted) | yes |
| T9 | The word `env` is missing | Code 127 for everything | As T2 | as T2 | | U | part: as T2 for each command |
| T10 | Protection software ends our commands | Ended by a signal, three times | Stops. No other name, no other form | "Something on the machine ends our commands" | Allow the account there | C, a killer | part: goes on with the next one |
| T11 | Limit of processes for the account | "Resource temporarily unavailable" | Later | "The account may not start more processes" | `limits.conf` | C, `ulimit -u` | part: facts unknown |
| T12 | A program prints a version and does more (starts, writes) | Test of each version command before it is allowed | Never in the list | nothing | | Files before and after | yes: closed list, 5 programs. Proof for each new one is a duty |
| T13 | Our tool names are links to other programs | Path of the answer | Uses it, the fixed command path decides | nothing | | C | part: `commandPath` |

### 3.6 State of the system

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S1 | Disk is full | Not asked | Goes on. We write nothing | nothing | | C, small `tmpfs` | yes by design, no test |
| S2 | Disk is read only | Not asked | Goes on | nothing | | C, `--read-only` | yes by design, no test |
| S3 | Memory is short | First look, or "Cannot allocate memory" | Later | "It has 40 MB left. We come back" | | C, limit | no: facts unknown |
| S4 | Busy | First look | Later, 2.4 | "Busy. Next try at 02:40" | Other hour | C, load | no |
| S5 | Always busy | Three plans in a row | Smallest scan | "Always busy at 02:00" | Other hour | U | no |
| S6 | Started a few minutes ago | `/proc/uptime` | Waits until 10 min | "Started 3 min ago" | | V | no |
| S7 | Restarts during the scan | `btime` differs after the new login | Starts again from zero | "It restarted during the check" | | V | no: N7 |
| S8 | **Packages are being changed now** | Name of the process, state in dpkg | Waits 10 min, three times. Then takes the list and closes no finding with it | "An update is running" | | C, slow `dpkg` | no: a finding can be closed by a list from the middle |
| S9 | An update stopped half-way | States `half-installed`, `unpacked` and no such process | Counts as installed, says it | "3 packages are half installed" | `dpkg --configure -a` | C, `dpkg` stopped half-way | part: counted (`dpkgAbsent`), not said |
| S10 | Updated and not restarted | Program file and start time | Finding ends, notice stays | "nginx runs since before its update" | Restart | (TestOldPrograms) | yes: `Replaced`, `NewerInstalled` |
| S11 | Kernel is repaired while it runs (live patch) | `/sys/kernel/livepatch` | "Not known" in the place of "affected by the running kernel" | "This kernel is patched while running. The number does not show it" | | V | no: shown as old kernel |
| S12 | Clock of the machine is wrong | Time of a new entry in `/proc` against ours | Compares times of this machine only with each other | "Its clock is 3 h behind" | Time server | C, `faketime` | part: compared rightly, never said |
| S13 | A mount hangs | Time limit at a path | This path no more. Second one: ends, later | "The file system at /usr/local does not answer" | Look at the server of the mount | V, NFS stopped | part: 15 s for each command |
| S14 | Disk is slow, array in repair | Answer time | Rest grows by itself | "Slow today: 9 times its usual time" | | C, throttle | no |
| S15 | Audit log writes a line for each start | Tag, or a person says it | 8 commands only | "Reduced, because this machine logs each command" | Exclude the account in the rule | C with `auditd` | no |
| S16 | Backup runs | `io` pressure, window | Later | as S4 | Hours in "never" | U | no |
| S17 | Machine was set back to an older state | Lower versions, other `btime` | New facts count | "Its packages are older than yesterday. Restored?" | | (TestLifeCycle) | part: findings open again, cause not said |
| S18 | Runs from a rescue or installer system | Other host key, other system | Person | as L10 | | (TestChangedHostKey) | yes: by the key |
| S19 | Virtual machine moves to another host, short silence | Silence under 30 s | Waits 30 s before N8 | nothing | | V | part: 15 s for a command, then goes on |
| S20 | Release without updates | Table with dates | Finding of its own | "Debian 11 gets no fixes since 31 August" | Upgrade | (TestReleaseWithoutSupport) | yes: `PLATFORM-EOL` |
| S21 | New system lies ready, old one runs (ostree, snapshots) | Two package databases | Judges what runs | "An update waits for a restart" | Restart | V | no: one database is read, `rpmDBFiles` |
| S22 | Laptop on battery or a paid line | Agent | Later | "Waits for power" | | V | planned |

### 3.7 Size

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Z1 | Package list over 64 MB or 100,000 packages | Limits | Not known | "The package list is larger than we read" | Tell us | (TestPackageCountIsBounded) | yes |
| Z2 | More than 6,000 processes | Limit | Running programs not known | "Too many processes to look at" | | U | yes: `maxTableProcs`. Tried with 1,005 only |
| Z3 | **Hundreds of processes** | Number | 25 in a batch | nothing | | C, 1,000 `sleep` | **no**: one command each [M] |
| Z4 | Directory with 100,000 entries | 8 MB of answer, 15 s | Not known | "/usr/local/bin is too large to list" | | (TestSSHRun) | yes: output limit |
| Z5 | Configuration that includes itself or 250 files | Counters | Not known | "The configuration is larger than we read" | | (TestHostileConfigurationsStaySmall) | yes: `spending` |
| Z6 | File without an end, pipe, device | Kind and size first | Not read | "Not an ordinary file" | | (TestRootfsReadsOnlyRegularFiles) | yes |
| Z7 | Many large program files | Size | By level, 2.1 | "4 programs were not looked into" | Level thorough once | U | part: 24 files of 16 MB, counted in no budget |
| Z8 | 20,000 listening ports | Limit | Not known | "Too many open ports to list" | | U | yes |
| Z9 | 16,000 findings on one machine | | Stores all, groups them | "38 updates end 15,000 findings" | | (TestApplyScanManyFindings) | yes |
| Z10 | Scan is not finished in its time | Limit of 15 min | **Keeps the package list when it was whole.** Rest not known | "Packages checked, settings not: 15 minutes were over" | Longer time for this device | U | part: fails, all that was read is thrown away. `scan.target` |
| Z11 | **Window is too short** | Places left over | Longest unchecked first | "38 machines were not reached in 3 nights" | Longer window, more places | U | **no**: same machines each night, message says "The next run takes them again" |
| Z12 | 5,000 machines added at once | Number | Host keys at 5 a second, first scans over several nights | "First scans until Thursday" | Choose the important ones first | (TestImportTenThousand) | part: 32 host keys at once, all scans at once |
| Z13 | Few slow machines hold all places | Time limits last time | At most half of the places for them | "4 slow machines were moved to the end" | | U | no |
| Z14 | One machine makes a report of 35 MB | Size | Packed, stored | nothing | | (TestStoredRealReports) | yes |

### 3.8 Containers, clusters, clouds

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C1 | The target is a container | No package for the running kernel | Kernel belongs to the host | "A container. Its kernel is that of the host" | Add the host | (TestKernelPackageOnDpkg) | yes: `noKernelPackage` |
| C2 | Containers run on the target | Group of the process | Left out | "12 containers run here. They are not checked" | Images, agent | (TestProcessesInsideOfATarget) | part: left out, the page says so in general, without a number |
| C3 | A container starts or ends meanwhile | File is gone | Left out | nothing | | (TestHeadMany) | yes |
| C4 | A container host with 2,000 processes | Number of processes | Leaves out containers before reading more | nothing | | C | no: Z3 |
| C5 | Same image on 200 nodes | Digest | One look, 200 places | "One image, 200 places" | New image once | U | planned, stage 28 |
| C6 | Node of a cluster is short of memory | `memory` pressure | Later. Never two nodes of one cluster | as S3 | | V | no |
| C7 | Interface asks for a pause | Status 429, `Retry-After` | Waits as told, then half the rate | "The cluster asked us to slow down" | | U | planned |
| C8 | List changes while it is read page by page | Page mark has run out (410) | Starts again once, then "incomplete" | "The list changed while we read it" | | U | planned |
| C9 | **Both halves of a pair at once** | Tag, floating address | One after the other, second only when the first is well | nothing | Tag `cluster:` | U | no |
| C10 | Machine of an automatic group is gone | List of the provider | `gone`, no alarm | "Ended by the group at 03:12" | | U | planned. Today N1 |
| C11 | Machine is switched off, its disk is there | State from the host | Offline reading, if mounted | "Read from its disk. What runs is not known" | | (TestCollectDebianOffline) | part: `rootfs:` by hand |
| C12 | A service lives in a directory of its own (chroot) | Start file | Reads the file inside | nothing | | (TestInstancesOfOpenRC) | part: OpenRC, BIND, Postfix |

### 3.9 Copies and changed identity

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| I1 | Two machines have the same host key (copied disk) | Same key at two entries | Reads both, one after the other. Weakness | "web-01 and web-02 have the same host key. Either one can pretend to be the other" | New keys on one of them | (TestKeyOfAnotherMachine) | part: said only when a person compares |
| I2 | Same machine number, other card and address | Keyed hash of the number | Two devices, asks | "Copied from web-01?" | New number | U | planned, PLATFORMS 2.1 |
| I3 | Machine was installed again | Host key | Person chooses: keep history or new | "Same machine or another one?" | Choose | (TestRebuiltMachine) | yes |
| I4 | Another system behind the approved key | `os.id` differs from last time | Findings of the old system end as "system was replaced", not as "repaired" | "Was Debian 12, is Rocky Linux 9" | Confirm | U | no: "package is gone" counts as solved |
| I5 | Someone makes new host keys on purpose | Host key | Person | as L10 | Approve many at once | (TestApproveManyOrNone) | yes |
| I6 | Machines that live for one day | Many new keys in one network | Rule for a host certificate authority | "38 machines of today, trusted by your authority" | Enter the authority | C | no: only the command line, `known_hosts` |
| I7 | Web address and login of one machine | Same address | Two entries, one group | "Is also reached as https://..." | | U | part: not joined, can run at the same time |
| I8 | Machine comes back after months | Host key fits | Reads it, findings go on | "Back after 94 days" | | (TestAccessIsCompared) | yes: `LoginBack` |
| I9 | Same hardware number for two (bad maker) | Value on two living devices | Loses its strength | nothing | | U | planned |

### 3.10 Hostile or broken answers

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| H1 | Answer without an end | Output limit | Ends the command, not known | "More than 8 MB of answer" | | (TestCapBuffer) | yes |
| H2 | One byte in a second | Time limit | Ends | "Timed out" | | (TestRunSlowBody) | yes. **A limit by progress (N9) needs a hard end as well**: 10 minutes for the package list |
| H3 | Control signs, text from right to left, HTML | Always | Made visible, escaped | the text with marks | | (TestVisible) | yes |
| H4 | The machine lies | Can not be noticed | | Manual: "A machine that was taken over can lie" | Compare with ring 3 | | never possible |
| H5 | Files that grow when they are read (references, bombs) | Counters | Not known | "Larger than we read" | | (TestXMLIsReadWithLimits) | yes |
| H6 | Damaged package database | Parser, own process | Not known, never "nothing installed" | "The package database is damaged" | Repair it | (TestHostileRPMDatabases) | yes: `rpmreader` |
| H7 | Names with line breaks or quotes | Form of the answer | The list is refused as a whole | "A file name can not be read safely" | Rename | (TestSSHReadDirRefusesAmbiguousNames) | yes |
| H8 | Links that lead to secrets | Path after the link | Not read | "Leads outside of what we may read" | | (TestSymlinkTargetsAreCheckedAgain) | yes |
| H9 | An ordinary account starts a false server | Two servers, or one that is not packaged | Not known | "A program calls itself apache2 and is not the installed one" | Look at it | (TestProcessesOfOrdinaryAccounts) | yes |
| H10 | Server asks for a password | Method | Never sent | as L1 | | (TestSSHClientAuthentication) | yes |
| H11 | Redirect to another machine | Host of the new address | Not followed | "The server sends us to another machine" | | (TestRunRedirectToAnotherHostRefused) | yes |
| H12 | Every address and port answers (trap, load balancer) | Over 90% of a network answer | Search ends for this network | "Everything answers in 10.3.0.0/24. That is no list of machines" | Smaller part | C | no: 256 found |
| H13 | Greeting that never ends | Limit of 15 s | Ends | "It talks without end and is no SSH server" | | C | yes by time, no test |
| H14 | Answer makes a parser fail | Caught | Only this machine fails | "Our fault. Make a support bundle" | | (TestPanicAndHang) | yes: `guarded` |
| H15 | **Answer ends the whole process** | Restart, and the name of the last machine in the log | After the second time this machine is set aside | "Set aside: the console stopped twice while it read this machine" | Support bundle, release | U | no: comes again at each plan |
| H16 | Certificate is wrong | TLS | Web check fails | "The certificate has ended" | Renew | (TestRunTLS) | yes |

### 3.11 Web addresses and small devices

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| W1 | Server struggles | Two checks without an answer | The rest is left out | "It stopped answering. 12 of 40 checks were made" | | (TestWebFailures) | yes: `maxSilent` |
| W2 | Server asks for a pause | Status 429 or 503, `Retry-After` | Waits once, then later | "The server asked for a pause" | | U | no: counts as an answer |
| W3 | Login page or firewall answers in its place | Same page for each address, header of another product | "Not known" | "A login page answers, not the application" | | C | part: header is taken as it is, finding only `potential` |
| W4 | **Many web detections** | Number of different addresses | Asks each address once, all detections read the same answer | nothing | | U, count of requests | **no**: one request each, `probe.Ask` |
| W5 | Page is there under one name only | | Asks by the name of the target | nothing | Add by name | C, two sites | yes |
| W6 | Printer | Port 9100, 515, 631 | No byte to 9100 and 515 | "A printer" | | C, listener that counts | part: nothing is sent in a search. A web check can be pointed at any port |
| W7 | **Device falls silent after our contact** | Its next answer is missing within 60 s | 2.7 | "Stopped answering 20 s after our contact. We leave it alone" | Look at the device, release | C, "glass device" [E] | no |
| W8 | Industrial port answers | Port list | Contact ends, `lists only` | "Perhaps a machine control. We do not touch it" | Say what it is | C | no: listed as open port |
| W9 | Greeting does not fit the platform | First line of SSH | No command | "This is a switch and not a Linux server" | Correct the kind | C, false switch | **no**: Linux commands are sent. PLATFORMS stage 0 |
| W10 | Device asks page by page | `--More--` | Answers with a space, up to the limit | nothing | | U | planned |
| W11 | Prompt turns into a configuration prompt | Prompt | Ends the session at once | "Ended: the device changed its mode" | Right of the account | U | planned |
| W12 | Configuration was cut off | End mark is missing | Every setting not known | "Only a part of the configuration came" | Right of the account | U | planned |
| W13 | Table without an end (SNMP) | Same or smaller number again | Ends, table not known | "The device repeats itself" | | U | planned |
| W14 | Device logs each question to its memory card | Kind | Few questions, version first | nothing | | D | planned |

### 3.12 Data and content

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| D1 | Content is past its date | Date in the index | Goes on in strict mode, or refuses above `max_content_age` | "The checks are 12 days old" on each page | Pull | (TestStaleContent) | yes |
| D2 | Source does not answer | Error | Last good content | "Last tried at 05:00" | | (TestBundlesAndOutage) | yes |
| D3 | Signature wrong, or older content than before | Check | Refused, old content stays | "Refused: the signature does not fit" | Ask us | (TestNegativeRollbackToLowerContentVersion) | yes |
| D4 | One detection is damaged | Check | Left out, its findings stay | "1 check could not be loaded" | | (TestSkippedDetection) | yes |
| D5 | Version data of one release is damaged | Hash | Last good copy, with its age | "The data for Debian 12 is from 20 December" | | (TestDamagedStoredBundle) | yes |
| D6 | No version data for this system | Release | Single checks only, never "clean" | "No version data for Rocky Linux 9" | | (TestIncompleteIsSaid) | yes |
| D7 | A check is taken back | Index | Finding is `retired` | "The check was withdrawn" | | (TestWithdrawnIDs) | yes |
| D8 | A check fails on one machine | Error, panic | Its finding stays, others go on | "Not checked in the last scan" | | (TestRunDetectionFailure) | yes |
| D9 | **A new check hits half of all machines** | More than 20% of the machines, first day of this content | Findings are stored, alerts wait for a person | "New check, 412 hits. Look at one before 40 teams get mail" | Confirm, or stop this check | U | no: alert with a number |
| D10 | A check is expensive | Time for each check, CEL limit | Ends this check | "Stopped: took longer than allowed" | `check.stopped` | (TestBounds) | part: worst case is limited before use, time is not measured |
| D11 | Content needs a newer program | Field in the index | Refused, old content stays | "Update Provaset first" | Update | (TestNegativeMinEngineTooNew) | yes |
| D12 | Content changes during a scan | | The scan keeps its content to the end | the version stands on the scan | | (TestContentChangesInTheMiddle) | yes |
| D13 | New content needs more questions on devices | Difference of the facts | Asked in the next window, preview | "From tonight 6 more commands on 80 machines" | Switch the fact off | U | no |
| D14 | Versions can not be compared | Comparator | "Version not known" | "The version 'git-20c1' can not be compared" | | (TestLowerVersionPerManager) | yes |
| D15 | Package of another source | Origin | "Version not known" | "nginx is not from Debian" | | (TestOrigin) | yes |
| D16 | Date of the data lies in the future | Compared with the index | Refused | "The data has a date that has not come" | | (TestFeedTimeInTheFuture) | yes |
| D17 | Facts are old | Age | After 7 days "not checked" | "Last good look 9 days ago" | | U | part: age is shown, state does not change |
| D18 | No content at all | Start | Nobody is contacted | "There is no content yet" | Pull | (TestNoContent) | yes |

### 3.13 Scanner and console

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | Console ends during a scan | At the next start | `interrupted`, nothing changes. Offers the rest | "Interrupted. 41 of 200 were checked" | "Scan the rest" | (TestPrepare) | yes: `InterruptScans`, `NotCheckedBy` |
| E2 | A command is left on a device by it | Nobody | `timeout 20` in front of each command | nothing | | C, `kill -9` | no [M] |
| E3 | Disk of the console is full | Error of the database | Nothing new is stored, reading goes on. **No machine is contacted** | "The disk of the console is full" | Delete old backups | (TestResultThatCannotBeStored) | part: scans go on 8 tries for each machine and are lost |
| E4 | Database is busy (backup) | Error | Waits, tries again | nothing | | (TestBusyDatabase) | yes |
| E5 | Result can not be stored | 8 tries | Machine fails, scan goes on | "The result could not be stored" | Support bundle | (TestResultThatCannotBeStored) | yes: `maxStoreTries` |
| E6 | Console was off at the time of a plan | At the start | Once, if the window is still open | "Left out: the window was over" | "Scan now" | (TestMissedRuns) | yes |
| E7 | Clock of the console jumps | Against the content source and three devices | No plan starts, no exception ends by it | "The clock of the console is wrong by 5 h" | Time server | U | no |
| E8 | Change to summer time | Zone | Once, never twice | "Runs at 01:30 UTC from Sunday" | | (TestCadenceNext) | yes |
| E9 | Two consoles use one database | Lock | The second does not start | "Another console uses this directory" | | (TestServe) | yes: `tryLock` |
| E10 | Two scanners read one device | Second session of our account in the process list | Later | "Somebody else is scanning it" | Switch one off | C | no |
| E11 | Master key is missing | Start | Does not start | "The master key is missing" | Your copy | (TestMasterKeyFile) | yes |
| E12 | Update of the console during a scan | Script | Waits for running machines, at most 15 min | "3 machines are still being read" | | (TestStopWaits) | part: 3 s, then E1 |
| E13 | An old backup was restored | Last scan in the database against today | First scan of all, spread | "Restored to 12 December. What came after is not known" | | (TestBackup) | part: the manual says it |
| E14 | Memory of the console is short | Limit of the container, own use | Fewer machines at once | "Slower: only 2 at a time, memory is short" | More memory | U | no: 1 to 64 as set |
| E15 | One machine never comes back | Time plus 15 s | Left behind, place is free | "The scan did not come back" | | (TestPanicAndHang) | yes: `guarded` |
| E16 | Scan is cancelled | Person | Ends at once, changes nothing | "Cancelled by J. Hale" | | (TestCancel) | yes, 22 ms [M] |
| E17 | **Everything has to stop** | Person | 2.8 | a bar on every page | Lift it | U, C | no |
| E18 | Mail or webhook does not work | Error | Tries for 24 h, never holds up a scan | "Mail fails since 02:00" | | (TestDueDeliveriesOfEachDestination) | yes |
| E19 | Engine of another network is lost | No sign for 60 s | Its devices wait | "Engine Lyon is silent since 03:00" | | U | planned |
| E20 | Two versions of Provaset in one estate | Version in the job | Older one gets only what it knows | "Engine Lyon needs an update" | | U | planned |

### 3.14 People

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | Key was taken off a machine | L1 | As L1 | as L1 | | | part: as L1 |
| P2 | Key is deleted that machines use | Before it is deleted | Refused, names them | "12 machines use this key" | Change them first | (TestDeleteKey) | yes |
| P3 | Exception has ended | Every 10 min | Finding is back in the list | "The accepted risk ended yesterday" | Decide again | (TestExceptions) | yes: `Sweep` |
| P4 | User leaves | Account switched off | Sessions and tokens end. Plans go on under their name | "3 plans belong to an account that is off" | Take them over | (TestSessionsAndTokens) | part: tokens end, plans go on without a word |
| P5 | Owner of devices leaves | Text or team without a member | Alerts go to the admin | "18 machines have an owner that does not exist" | New owner | U | no: owner is free text |
| P6 | Wrong host key was approved | L1 at a machine that is not ours. It learns a name and a public key | Nothing more is sent | "Approved by J. Hale on 3 December" | Reject the key | (TestRejectedHostKey) | yes |
| P7 | Scan by hand outside of the hours | Rules of 2.6 | Asks first, with a reason | "These 40 machines are closed until 22:00" | "Scan at 22:00" or "Now, because" | U | no: starts without a word |
| P8 | Two people scan the same machine | Queue | Second one waits and gets the first answer if it is under 10 min old | "Checked 4 min ago by A. Lind" | "Again all the same" | (TestQueueOrder), new: U | part: waits, then reads again |
| P9 | Machine was switched off for work and forgotten | `disabled_at` | Not contacted | "Switched off for 40 days by A. Lind" | Switch on, or remove | U | part: date is stored, nobody is told |
| P10 | Administrator of the device says no | File `/etc/provaset/skip`, account gone | Stays away | "Its administrator asks us to stay away until 3 January" | Talk to them | C | no |
| P11 | Wrong network typed into a search | List, at most a /20 | Refused | "Not inside of a network that may be searched" | | (TestOnlyNamedNetworks) | yes |
| P12 | Level set to "thorough" for all by day | Preview | Asks for a reason, ends after 24 h | "412 machines, 14:00, no rest" | | U | no: `machines_at_once` up to 64, any hour |
| P13 | Administrator finds our lines in a log | Name of the account, `SSH-2.0-provaset` | Always says who it is | Page "What you see in your logs" | Send the link | U | part: name and version are sent, no page |
| P14 | Nobody looks at failures | Machine not checked for 14 days | Message to the owner, then to the admin | "Not checked since 11 December" | | U | part: list `/access`, one message |

### 3.15 Load that many devices share

| # | Situation | Noticed by | The scanner | The console says | You can | Test | Today |
| --- | --- | --- | --- | --- | --- | --- | --- |
| O1 | Virtual machines of one host at once | Group | 1 or 2 (2.5) | "esx-04: 2 at a time" | Tag | U | no: order of names |
| O2 | One storage behind all | Group, answer time of several grows together | 4, fewer when it slows | "Storage nas-1 slows down" | Tag | U | no |
| O3 | All logins ask one directory server | Tag, L15 at several | 10 in a minute | "The logins of 30 machines got slow" | | C | no |
| O4 | Central log gets our lines from 500 machines at once | Spread | One start every 50 s in the example of 2.5 | nothing | Filter for our account | U | no |
| O5 | Backups and updates start at full hours too | | Random minute in the first 20 | nothing | | U | no |
| O6 | Patch night | S8 on many at once | Whole plan waits an hour | "Updates run on 60 machines. We start later" | | U | no |
| O7 | Many host keys through one address | A10, N5 | At most 5 without a login in 10 min | nothing | | C | no: 32 at once |

## 4. Ladders of fallback

### 4.1 Rules

| # | Rule |
| --- | --- |
| 1 | A step down is allowed when the way **does not exist** there: port closed for good, command missing, version too old, right refused for one question. It is not allowed because the device is busy, slow or silent: then we come back later |
| 2 | **Never a step down after**: login refused, host key or certificate changed, second factor asked, account blocked. A person decides |
| 3 | A step that needs another account, another key or another port is taken only when a person has set it up for this device. Provaset proposes it, and does not try it |
| 4 | Each step says what it loses. Facts that were lost are "not known". Findings stay open and stand as "not checked by this way" |
| 5 | The console shows the step on the device: "Way 2 of 4: files only, since 3 January. Missing: running programs". A step down is a message once, a step up closes it |
| 6 | The scanner tries the highest step again at each plan, with one question, and not all steps from the top |
| 7 | **Never a fallback, on any platform:** a password in the place of a key, an older encryption, an unknown host key or certificate, a login without a check of the identity, another account, a guessed or default password, `sudo` or `enable`, SNMP v1 or v2c, NTLM, IPMI, HTTP in the place of HTTPS, a write to make reading possible, a banner to close a finding, a version that is estimated |

### 4.2 Inside Linux: one fact, several ways

| Fact | 1 | 2 | 3 | Lost with the last one | Today |
| --- | --- | --- | --- | --- | --- |
| System | `/etc/os-release` | `/usr/lib/os-release` | | Everything. The machine fails | yes |
| Packages, dpkg | Status file | **`dpkg-query -W -f` on a slow line** [M 1.3] | `status.d` | nothing. Both name version, source and origin | 1 and 3. Way 2 needs an entry in the closed list |
| Packages, rpm | `rpm -qa` with module and vendor | without module (old rpm) | Copy of the database, read by us | Stream of a module (2). 3: up to 64 MB over the line | yes |
| Packages, apk | `/lib/apk/db/installed` | `/usr/lib/apk/db/installed` | | | yes |
| Running programs | `find` and `stat` on `/proc`, batches | one process after the other | `ps` | 2: slow. 3: names only, no file, so "not known" for other builds | yes, 2 is not limited |
| Listening ports | `ss -H -lntup` | `ss` without `-H` | `/proc/net/tcp`, `udp` | Name of the program | yes |
| Services | `systemctl show` | Unit files and links | OpenRC, SysV, cron files | What runs now. Drop-ins made at run time | yes |
| sshd | `sshd -T` | Configuration files | | Values that the program computes | yes |
| Real path | `readlink -f` for many | `realpath` | one by one | nothing, only slower | yes |
| nginx, httpd | Version from the program | Version of the package | | Builds without a package | yes |
| Kernel | `/proc/sys/kernel/osrelease` with the package | Number only | | Which build of the distribution runs | yes |

### 4.3 Between ways in, for each platform of PLATFORMS.md

"Outside" is ring 3: what a stranger may see. It opens findings as `potential` and closes none.

| Platform | Step 1 | Step 2, and what it loses | Step 3, and what it loses | Last | Never here |
| --- | --- | --- | --- | --- | --- |
| **Debian, Ubuntu, Red Hat, Alpine** (built) | SSH, plain account, files and tools | Agent [planned]: nothing lost, more read | Its disk, mounted for reading (`rootfs:`): what runs, ports, kernel | Outside: exact package of OpenSSH on Debian and Ubuntu only | `sudo`, root login, password |
| **AlmaLinux, Rocky, SUSE, openSUSE, Azure Linux** | As above | As above | As above | Outside | Rows of Red Hat as a verdict for a rebuild |
| **Amazon, Oracle, Fedora** | SSH and the answer of the machine's own `dnf -C updateinfo` | Package list only: every flaw "not known", list of packages stays | Disk | Outside | `dnf` with the network: it would load data and write a cache |
| **Windows Server, Windows 10 and 11** | SSH with a forced program, document of the SYSTEM task | The same program without the task: only what a plain account reads. KB, some keys and services are lost | Agent: nothing lost, other installation. Later WinRM with JEA and Kerberos | Outside: release build, never the monthly update | Administrator account, NTLM, WMI, SMB with a stored password, `LocalAccountTokenFilterPolicy` |
| **ESXi, vCenter** | `about` without a login, certificate approved | Certificate not approved: same version, `potential` only | Role "Read Only" for more. Not a step down but up | List of the vCenter for an ESXi that does not answer: state of the last sync | Switching SSH on, root |
| **Proxmox VE** | SSH as Debian | Token with `PVEAuditor`: version and guests, no packages of the base | | Outside: port 8006 says the product | Token with a right to change |
| **OPNsense** | API key with the page of the firmware | SSH is no step down: its account would have more rights | | Outside | Rows of FreeBSD for the base |
| **VyOS** | SSH, `show version` and configuration without secrets | Version only | | Outside | HTTP API, its key can restart the device |
| **FortiOS** | REST token bound to our address, or SSH key: a person chooses one | The other one, if set up: settings that only one shows | Version from the central manager of the customer [A]: age of the answer | Outside: product, seldom the version | `cli-diagnose`, administrator profile |
| **NetScaler** | SSH, own command policy | Built-in `read-only`: version yes, running settings no | | Outside | `nsroot` |
| **PAN-OS** | SSH key, `superreader` | Version only, when an XPath is refused | List of Panorama [A] | Outside | The random password of the account |
| **Cisco IOS, IOS XE** | SSH key, own level for settings | Level 1: version only | SNMPv3: version text, no settings | Outside | `enable`, Telnet, `show tech-support` |
| **Cisco ASA** | SSH key, level 5 | Version only | SNMPv3 | Outside: that it is an ASA | `enable` |
| **NX-OS, Junos, EOS, BIG-IP, FTD** (later) | SSH key, own role | Version only | SNMPv3, or list of the controller | Outside | Built-in role that shows or changes more than needed |
| **MikroTik, Aruba, Ivanti, Check Point** (later) | Key or token, own group | Version only | SNMPv3 | Outside | Group `read` of MikroTik: holds `reboot` [E, PLATFORMS 3.3] |
| **Switches, power supplies, small devices** | SNMPv3, own user, limited view | `system` group only: name and text, no list of parts | What neighbours and switches tell (LLDP, address tables) | Outside: greeting, maker of the card | v1, v2c, the word `public` |
| **Printers** | SNMPv3 | IPP question: model, seldom the firmware | Print server's list: name and driver only | Outside | Port 9100, 515, web form with a password |
| **Cameras, phones** | List of the recorder or the telephone system | ONVIF or maker's address with an own user: model, firmware | | Outside: greeting only | Default password, live picture |
| **NAS (Synology, QNAP, TrueNAS)** | Token, read only | SSH where the maker allows a plain account: version file | SNMPv3: version text | Outside | Administrator account, package lists of the base as a verdict |
| **Management boards (iDRAC, iLO)** | Redfish without a login: product, sometimes version | Redfish with an own user: firmware of all parts | List of the maker's central tool | Outside: certificate | IPMI, `root` with the delivery password |
| **Databases** | Package or program on the machine by SSH | Own role, session for reading, statement limit 5 s: version and settings by name | | Outside: greeting. MariaDB on Debian with the package | Administrator role, reading a table of the customer |
| **Images, registries** | Registry with a token for reading | Unpacked image (`rootfs:`): no link to the places where it runs | List of the node | nothing | Starting the image to look into it |
| **Kubernetes** | Service account for reading: nodes, images | Nodes one by one over SSH: which program belongs to which team | Provider's list | Outside: version of the interface, if it is shown | `cluster-admin`, reading of `secrets`, `exec` |
| **AWS, Azure, Google** | Role that ends soon: machines, package lists of the provider (`potential`) | Machines one by one over SSH: machines that nobody listed | File from the customer: age of the file | Outside | Long-lived key, `SecurityAudit` |
| **macOS** (later) | SSH as on Linux, own ways | Agent | Management tool of the customer (list): version of the system only | Outside | Administrator, full disk access |
| **FreeBSD** (later) | SSH, `pkg` and `freebsd-version` | Files only: installed and running kernel can not be told apart | Disk | Outside | Rows of FreeBSD for products built on it |
| **AIX, Solaris** (on request) | SSH | File of a person with the package list | | Outside | |
| **Factory, building, medical** | Lists: maker's tool, switch, address server | File of a person | Listening only, own function [planned] | **nothing** | Any packet, also a ping |
| **Not known** | Outside: greeting | Lists: name, maker of the card | | "Found, not known" | Trying commands of several platforms to see which one fits |

### 4.4 Finding devices

| Step | Way | Loses |
| --- | --- | --- |
| 1 | Lists that exist: switches, address server, cloud, hypervisor. No contact | Devices that no list knows |
| 2 | Neighbour table and ping in the own segment | Other segments |
| 3 | TCP to a few ports. When ping is not allowed on the host, this alone | Devices without an open port |
| 4 | List of a person (CSV) | What nobody knows |
| Never | IPv6 sweep, fragments, false sender, more speed because nothing answers | |

## 5. What this means for version 1

| # | Repair | Why now | Place | Size |
| --- | --- | --- | --- | --- |
| 1 | **A lost connection is an error.** The end of a connection, or two time limits in a row at small commands, ends the reading. The machine is "not checked, the connection ended" | Today it counts as checked, exposed findings move to "exposure unknown", and nobody is told that the line broke [M]. The same rule repairs N8 | `ssh.go` `run` marks the transport as dead, `collector.serve` stops, new `ErrorKind` | small |
| 2 | **Order of the queue**: longest unchecked first, then random, in the place of the name | A window that is too short skips the same machines every night, and related machines start together | `SelectMachines`, `QueueScan` | small |
| 3 | **Batches for `cgroup` and `status`**, `mountinfo` only for the servers that were found | One command for each process. A server with many processes fails for ever over a slow line | `instances.procFile`, `elsewhere` | small |
| 4 | **Limit by progress** for the package list: 15 s without a byte, 10 minutes in all | On 1 Mbit/s every version answer is lost and the scan looks well | `ssh.go` `run`, `ReadFile` | small |
| 5 | **Stop for everything**, stored, read by the dialer and the queue | Promise of S10. Today there is no way but to end the container | `CheckedDialer`, `Engine.next` | small to medium |
| 6 | Three refusals of one key and no success: this key rests for the scan | Hundreds of refused logins look like an attack and can block the console | `Engine`, one counter for each scan | small |
| 7 | Rest between commands, 30% as the only level, and `nice -n 19` | Removes peaks on small machines for about one second more | `ssh.go` `run`, `shellCommand` | small |
| 8 | At most 5 connections without a login to one address in 10 minutes | A newer SSH server keeps the console out after 21 [M] | `HostKeyWorker`, `Fetch` | small |
| 9 | Greeting before the first command: a switch gets no Linux command | PLATFORMS stage 0, W9 | `connectSSH`, `client.ServerVersion()` | small |
| 10 | Port 2222 out of the default search | Same stage. Industrial port | `core.DiscoveryPorts` | one line |
| 11 | Three texts: "The next run takes them again" (Z11), "Logged in and learned nothing" for an expired account (L3), "The login was refused" while a machine starts (L4) | They send people in the wrong direction | `skipLate`, `errorKind`, `BannerCallback` | small |

After version 1, in this order: first look with waiting and second tries (2.2, 2.4), budgets with own cost shown, levels, groups and pace, black-out days, set aside after a crash (H15), one request for each web address (W4), alerts that wait when a new check hits many (D9).

### Corrections to `docs/SCAN_CONTROL.md`

| # | Says | Found |
| --- | --- | --- |
| S3 | "The number of commands on a machine does not grow with the number of checks" | True for a scan over SSH. Not for the access check (101 against 10, [E]) and not for web addresses, one request for each detection [R]. And it grows with the number of **processes**, which costs more than all checks together [M] |
| S4 | "Then stops with 'not finished'" | Today that throws away everything, also a whole package list. What was read completely has to count |
| S5 | "Machines on the same host are not scanned at the same time where that is known" | Today the opposite: names decide, and neighbours in the name are often neighbours on the host |
| S6 | "Never turns 'could not look' into 'fine'" | Holds for each fact. It did not hold for the **machine**: broken line and slow line both end as "checked" [M] |
| S10 | "One button stops everything" | A stop on our side is not enough: after a crash of the console a command goes on, and a forced command does not take the signal. The limit has to travel with the command (`timeout`) |

## 6. Sources

| # | Address | Used for |
| --- | --- | --- |
| C 1 | https://docs.kernel.org/networking/nf_conntrack-sysctl.html | `syn_sent` 120 s, `time_wait` 120 s, `established` 5 days |
| C 2 | https://manpages.debian.org/bookworm/nfs-common/nfs.5.en.html | "NFS requests are retried indefinitely" when neither `soft` nor `hard` is given |
| C 3 | https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html | Bash started by `sshd` reads "commands from ~/.bashrc", not when it is called `sh` |
| C 4 | https://manpages.debian.org/bookworm/auditd/auditd.conf.5.en.html | `disk_full_action`: `suspend`, `single`, `halt` |
| C 5 | https://man.openbsd.org/sshd_config.5 | `PerSourcePenalties`: on by default, `noauth` 1 s, `authfail` 5 s, `min` 15 s, `max` 10 min. It warns that `noauth` "may penalise legitimate scanning tools". `MaxStartups` 10:30:100, `MaxSessions` 10, `LoginGraceTime` 120 s |
| C 6 | https://raw.githubusercontent.com/fail2ban/fail2ban/master/config/jail.conf | 5 in 10 minutes, ban 10 minutes |
| C 7 | https://raw.githubusercontent.com/fail2ban/fail2ban/master/config/filter.d/sshd.conf | `publickey = nofail`: failures of existing accounts do not count, those of invalid users do. Mode `ddos` also counts connections without a greeting |
| C 8 | https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/account-lockout-threshold | Baselines recommend 10, local default 0 |
| C 9 | https://manpages.debian.org/bookworm/ufw/ufw.8.en.html | `limit`: 6 or more connections within 30 seconds |
| C 10 | https://www.openssh.org/txt/release-7.9 | Signals: "not subject to a forced command via authorized_keys or sshd_config" |
| E | `docs/research/platforms/outside.md`, `others.md` and `docs/PLATFORMS.md` on `platforms`, `docs/research/audiences.md` on `console-next`, `docs/SCAN_CONTROL.md` | NIST SP 800-82r3 C.3.4, rates, sessions of management boards, commands of the access check |

## 7. Not verified, and open

| Subject | State |
| --- | --- |
| Real machines | All measurements ran in containers of Debian 12 and Alpine 3.21 on one overloaded computer, one or two runs for most rows. No disk was read, everything came from memory. A real disk, a real server with 1,000 different processes and a machine with systemd are missing |
| Numbers of 2.1, 2.3, 2.4, 2.5 | First values. The first large test has to run each level with `/proc/pressure` recorded on the device |
| Session of systemd and its user manager for each login | Cost not measured. `loginctl enable-linger` is not a way, it changes the machine |
| Bans by OpenSSH for refused logins | The manual says 5 s each. In our run 20 refused logins in a row were not blocked. Reason not looked for |
| `nice` and `timeout` on every Linux of the list | Assumed, both have a fallback: without them |
| Own cost where `/proc` hides processes | The entry of our own `sshd` belongs to our account and should stay visible [A] |
| Two scanners at one device (E10) | Seen by a session of the same account. Another account name hides it |
| Device side file `/etc/provaset/skip` | Needs a yes of the product owner: it lets the administrator of a machine hide it for 7 days |
| Word for the first level | `careful` or `gentle`. PLATFORMS and `control.md` say `careful` |
| Default of 14 days "gentle" for a new network | Same as "First weeks" in `control.md`. A small customer with 10 machines may find it slow |
