# Care: scanning without peaks, and an answer for every situation

Research for `docs/SCAN_CONTROL.md` (S4 to S7, S10), task "care", 2026-12-25. Nothing here is built unless a line says so. Who may change a setting, and how a person sees which rule decided, is in `control.md`. How checks and rows grow is in `scale.md`.

Marks: **[M]** measured for this file on 2026-12-25. **[R]** read in the code of this branch. **[C]** cited, the address is in section 6. **[E]** measured or read earlier, in another file of this repository. **[X]** calculated from numbers next to it. **[A]** assumed, needs a test. **[D]** decided here. Processor time counts. Elapsed time does not, the build machine had a load of 38 on 4 cores.

## 0. The answer

1. **A scan today is small on a normal server.** One connection, one login, 55 commands, 0.27 s of processor time, 0.2 MB, no write [M]. It does not grow with the number of checks. It grows with **three other things**, and nothing limits them: the number of processes (one command for each), the size of the package list, and the time that each command needs.
2. **Seven faults were found while measuring.** Each is small to repair, and each hits large or slow places first (section 5). The worst two: a connection that breaks in the middle counts as "checked", and when the window is too short, the machines at the end of the alphabet are never scanned.
3. **Care is four numbers, not a mood**: the share of time in which we work, the most processor time that we may use, how many related devices at once, and when we stop. Three levels set them. The scanner can read its own cost on the device without a new right [M], so the promise can be checked and shown.
4. **213 situations** have an answer in section 3. 97 are handled today, 68 in part, 48 not at all.
5. **A fallback never changes the login, the approved identity or the meaning of "not known".** Section 4 has one ladder for each platform.

## 1. What a scan does to a device today

### 1.1 Cost

Setup [M]: Debian 12 container with OpenSSH 9.2, scanner of this branch, 14 detections of `det-1a` with conditions, no version rows, transport `ssh://`, account without rights. Processor time of the target from its control group.

| Machine | Commands | Processor time on it | Received, sent | Scanner |
| --- | --- | --- | --- | --- |
| 117 packages, 4 processes | 55 | 0.27 s (0.24 and 0.36 in two more runs) | 0.05 MB, 0.2 MB | 0.45 s, 62 MB |
| 3,510 packages (list of 3.2 MB) | 55 | 0.25 s | 0.06 MB, 3.3 MB | 0.6 s |
| 117 packages, 304 processes | **370** | **1.9 s** | 0.3 MB, 2.5 MB | 0.75 s |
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
| 4 | Large directories | Only listed ones, output up to 8 MB [R] | Enough. Budget of 2.2 on top |
| 5 | Many containers | Processes inside are read and then left out, so they cost like others. On such hosts `mountinfo` is long | No. 1 |
| 6 | Slow disk, memory card, array in repair | All reads came from memory in the lab, so nothing was measured | Rest time follows the time that a command took (2.2), so a slow device gets more rest by itself |
| 7 | **Login programs** | One login for each scan. Behind it can stand a directory server, a second factor, an automatic mount of the home directory. Bash reads `~/.bashrc` when `sshd` starts it [C 3], `sh` does not | The recipe uses `/bin/sh` and a home directory of root. At most 10 logins a minute for all devices of one directory (2.5) |
| 8 | **Audit log** | `disk_full_action` can be `halt`: "shutdown the computer system" [C 4]. A rule for program starts and many commands bring that day nearer | Setting `care.audited` for a tag: packages only, 8 commands |
| 9 | **SSH server that keeps score** | OpenSSH 9.9: after 21 fetched host keys from one address within a short time the server refused us for at least 16 s, **also with the right key** [M]. The rule is on by default, 1 s of penalty for each connection without a login, from 15 s on it counts [C 5]. 60 good logins in a row were no problem [M] | At most 5 connections without a login to one address in 10 minutes, whatever the port and whoever asks. Three resets right after the connection: rest of 10 minutes |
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
| The device goes silent in the middle | @@PAUSE@@ | nothing |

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
| Container host, Kubernetes node | normal | normal | 10 s | 1 for each cluster | Processes in containers are left out before anything about them is read |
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
| **Stop, come back** | Answer time 10 times the start or 5 s. Or two time limits. Or three commands ended from outside. Or a budget is used up | Connection closed. What was read counts if it is whole (package list), the rest is "not known". Next try after 1 h, then the next plan | |
| **Stop, do not come back** | Login refused. Host key changed. Industrial port seen. Device silent within a minute after our contact | A person has to act. The plan leaves it out until then and says so every day | A person |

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
