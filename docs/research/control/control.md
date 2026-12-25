# Control: which function is used on which device, how devices are found, and how they are tagged

Design for `docs/SCAN_CONTROL.md` (S8 to S10, and the switches of S1 to S7), 2026-12-25. Nothing here is built. The numbers behind the levels of care, the ladder of fallbacks and the size of the content belong to the other files in this directory. This file says who decides, where, and how a person sees it.

Marks: **[M]** measured for this file, **[R]** read in the code of this branch (another branch is named), **[E]** measured or found earlier in this repository, **[C]** cited with an address, **[A]** assumed. No mark: a decision of this file. "Device" is the thing on the network (asset of `docs/PLATFORMS.md` 2.1 on branch `platforms`, cited as PL), "way" is one access to it. X, W and N are the research files of PL.

## 0. Result in short

| # | Decision |
| --- | --- |
| K1 | **One catalogue in the program** holds every function that touches or judges a device: 127 of them (section 1), each with values, a safe side, a default, a risk and the places where it may be set. A switch that is not in the catalogue does not exist, and a function in it without an effect fails a test |
| K2 | **Three rings.** Limits built in (nobody), the configuration file (who has the server), policies (people in the console). An inner ring can only take away from the outer one |
| K3 | **Five places:** organisation, network, kind of device, tag, device. The narrower place counts |
| K4 | **Two answers from the same place: the safer one counts.** No priority numbers, no order of tags by name. Where no answer is safer (which key, which report), none counts until a person decides, and the wider place holds |
| K5 | **A lock** at a wider place lets the narrower ones be safer and never looser. "Fixed" allows neither |
| K6 | **What a device says about itself can make us gentler, and nothing else.** It opens no login, chooses no key, switches no check off, accepts no risk, gives nobody a right |
| K7 | **A tag is protected by what hangs on it**, not by a box that somebody has to remember. As soon as a login, a risk, a right or a recipient depends on it, only people with that right and trusted sources can set it |
| K8 | **Off is never quiet.** What is switched off is "not known, switched off by <policy>" on the device, in reports and in the numbers. Nothing closes because of it |
| K9 | **Every scan carries its work order:** the frozen result of all policies for this device, stored once per different content. So "what applied on 3 December, and why" has an exact answer |
| K10 | **Preview before saving, always,** computed by the same code that decides in a scan |
| K11 | **Loose for a time, safe for good.** A person may make something safer at once. What opens something needs the role for its risk. Changes with an end come back by themselves, also when the console was down |
| K12 | **Networks are objects with an owner**, a level of care and allowed methods. "Lists only" is enforced where connections are opened, so no function can forget it |
| K13 | **A new device waits in the inbox.** A rule can take it in, and no rule can log in to it: its identity still needs an approval |
| K14 | **A group is a tag with a rule.** There is no second kind of group. Saved views are for looking, tags are for doing |
| K15 | **Six choices first**, all functions one click behind (section 5) |
| K16 | **One Stop** in the head of every page: this device, this network, everything. It beats every rule and holds until a person lifts it |

### 0.1 Measured

Prototype of the rules of section 2 in Go, in the scratch directory and not in this repository, one core, `nice -n 10`, processor time. [M]

| What | Result |
| --- | --- |
| Compute all answers for 10,000 devices, 313 policies, 127 functions | 0.7 to 1.1 s without reasons, 1.0 to 1.3 s with them (three runs). **About 0.1 ms for a device**, 20 MB memory. So a preview of the whole estate (before and after) takes 2 to 3 s and needs no stored results |
| Different work orders for 10,000 devices with 200 usual roles and 2% of them with a policy of their own | 359, each 3.2 KB, 1.2 KB packed. Together 0.4 MB, stored once |
| The same with random tags on every device (worst case) | 7,792, about 9 MB packed [calculated] |
| 500 tag rules with 3 conditions each on 10,000 devices | 0.1 s |
| Properties on 8,000 random devices in 400 random sets of policies, 366,231 comparisons: the order of the policies changes nothing, a lock holds, a device never opens or chooses anything by what it says, and never changes more than care | 0 wrong. With the rule about the word of the device, about locks or about the safer answer taken out of the code, the test finds it each time |

The devices are invented. A real estate has other shares, so the numbers show the size and not the exact value.

### 0.2 What is wrong or missing in SCAN_CONTROL, or in the code

| # | Found | Consequence |
| --- | --- | --- |
| 1 | **S3 is not true for the access check.** It asks for every fact that any detection names [R `engine.access`, `scan.Facts`]: 101 commands against 10 for a scan of the same machine, with 17 detections [E `audiences.md` 3.2 on `console-next`]. It grows with the content | The check asks only for what this device needs, "ask for everything" is a choice for one device |
| 2 | **S8 names the places as "network, tag, kind of device".** A kind is wider than a tag, and for most devices nobody but discovery sets it | Order of K3 |
| 3 | **S9 lets discovery set tags without a limit.** A banner, a DHCP name or `sysName` is text that the other side chooses: option 12 "specifies the name of the client" [C https://www.rfc-editor.org/rfc/rfc2132.txt 3.14], `sysName` is `read-write` [C https://www.rfc-editor.org/rfc/rfc3418.txt] | K6, K7 |
| 4 | **A tag decides about risk and rights already.** An exception for a tag covers every device "that gets the tag later" [R `core/exception.go`], a schedule logs in by tag [R], on `console-next` a tag gives a team the right to work on a device, and among several tags "the first one by name decides" [R `0002_work.sql`] | Harmless while only operators set tags by hand. **It must be closed before the first rule sets a tag** |
| 5 | **Nobody can see the old value of a change.** The audit entry of a device holds the new value only [R `edit.apply`] | Undo needs both. One line of code |
| 6 | **S10 does not exist.** One scan can be cancelled, and a schedule switched off. There is no stop for everything [R] | K16, small, and worth having in version 1 |
| 7 | **S5 is turned round today.** The queue follows the name of the machine [R `SelectMachines`: `ORDER BY m.name`], so `web-01` to `web-04` start together, which are often on one host | Mix the order when a scan is queued |
| 8 | **All limits of a scan hold for the whole console** and stand in the file, which is read at the start only: `strict`, `machines_at_once`, `machine_timeout` [R `console/config.go`] | They stay in the file as the outer ring. Policies go below them |
| 9 | **Port 2222 is still searched by default** on `console-final`, `console-next` and `platforms` [R `core/discovery.go` line 50]. It belongs to EtherNet/IP (X 1.7) | Out of the default list, version 1 |
| 10 | **An operator can switch a machine off for good without a reason** [R `MachineChange.Enabled`] | For good and unchecked needs `admin` and a reason (1.1) |
| 11 | **An operator can give any stored key to any device**, also to many at once, without a new proof of identity [R `ChangeMany`] | Two locks remain, the approved host key and the networks. It becomes risk A3 in the catalogue |

## 1. Catalogue

### 1.1 How to read it

| Column | Meaning |
| --- | --- |
| Values | From the **safe side** to the other. The default is **bold**. "Adds up" is a list that every place can make longer and none shorter |
| Where | `O` organisation, `N` network, `K` kind, `T` tag, `D` device. A setting at another place is refused when it is saved |
| Risk | What the step away from the safe side can cost. Letter: **D** disturbs a device, **A** opens access or gives a secret away, **P** shows or keeps private data, **S** something is no longer seen. Number: 1 little, 2 noticeable, 3 serious |
| Today | `yes` can be set, `fixed` works and can not be switched, `file` only in the configuration file, `part`, `branch` built and not merged, `no` |

**Who may change it** follows from the risk, so nobody has to learn a list:

| Change | Who | Also needed |
| --- | --- | --- |
| To the safe side, for a time (at most `change.max_days`) | `operator` | A reason when something is no longer checked |
| To the safe side, for good | `operator`, and `admin` when something is no longer checked | Reason |
| Away from it, risk 1 | `operator` | |
| Away from it, risk 2 | `admin` | Reason |
| Away from it, risk 3 | `admin` | Reason, password again (as for keys today), second person when `change.second_person` is on |
| Lock, "fixed", or a lock taken away | `admin` | Reason, password again |
| Pause for the own devices, at most 24 hours | a member of the owner team (`contributor` on `console-next`) | Reason |
| Read what applies and why | `viewer` | Names of keys only for `operator` |

### 1.2 Built in: no policy, no role and no file changes it

| Limit | Where today |
| --- | --- |
| Reading only. No writing call, no change, no restart, no exploit code | Closed tables of commands and questions [R] |
| No guessing: one attempt for a login in one scan, no list of names or passwords, no community `public` | [R], PL 3.7 |
| No login and no secret goes to an identity that is not approved | [R `HostKeys.Verify`] |
| Not a byte to ports 9100 and 515. An open port of a controller ends the contact at once. The one exception is `ask.industrial`, for one device and one hour | [R `outside/sweep/profile.go` on `platforms`] |
| No sudo, no password for SSH, no forwarding, no NTLM, no SNMP v1 or v2c | CONSOLE C5, PL 3.1 |
| Content names a fact or a question and never a command, a path outside of the list or a byte | [R `model/catalog.go`] |
| No hiding: the scanner names itself, no false sender, no fragments, no slow scan to stay unseen | [R `probe`], PL 3.7 |
| Unknown is never shown as safe, a failed scan closes nothing, a banner clears nothing | CONSOLE 8, SPEC 5 |
| No secret in log, report, alert, export, preview or policy file | `audiences.md` 3.7 |
| Signatures of the content, certificates and address rules can not be switched off | [R `config.go`] |
| The lowest level of the log, the audit log and the alert about new gaps are always on | |

### 1.3 Functions

**A. Ways in.** Decided for each way (access), not for each device. Every login needs an approved identity of the other side.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `way.outside` | Look from outside, without a login | off, **on** | ONKTD | D1 | part. Web addresses today, `platforms` branch has greetings |
| `way.ssh` | Log in to Unix over SSH with a key | off, **on** | ONKTD | A1 | yes. Nothing happens without a key and an approved host key, so on is safe |
| `way.ssh_windows` | The same for Windows, answer is one document | **off**, on | ONKTD | A2 | no. PLATFORMS stage 9 |
| `way.ssh_device` | The same for network systems, closed table of commands | **off**, on | ONKTD | A2 | no. Stage 10 |
| `way.api` | Interface of the maker over HTTPS | **off**, on | ONKTD | A3 | no. A token is a secret that the device gets |
| `way.snmp3` | SNMPv3, reading only | **off**, on | ONKTD | A2 | no. Stage 14 |
| `way.database` | Own login to a database, read-only session | **off**, on | ONKTD | A3 | no. Stage 23 |
| `way.winrm` | WinRM with one allowed function | **off**, on | ONKTD | A2 | no. Stage 21 |
| `way.agent` | Small program on the machine, it calls the console | **off**, on | ONKTD | A2 | no. Stage 17 |
| `way.cloud` | Read role in a cloud account | **off**, on | O | A2 | no. Stage 28 |
| `way.offline` | Files of a mounted system | off, **on** | OTD | P1 | yes. Only mounts that the configuration file names |
| `way.password` | A stored password may be used at all | **off**, on | ONKTD | A3 | no. Only for the closed list of PLATFORMS 3.1 |
| `login.credential` | Which stored key, token or account | **none**, name of it | NTD | A3 | per device. One field per machine. `operator` may choose a key at `D` inside the networks and platforms that the admin gave to the key (PL 3.1), everything wider is for `admin` |
| `login.identity` | How the other side proves who it is | **person approves**, approved authority and name, list from a trusted source | ONT | A3 | person only. Host keys are approved by a person today |
| `login.old_crypto` | Accept old encryption of a device | **off**, on | KTD | A2 | no. Becomes a finding of its own when on |
| `login.fallback` | What is tried when a way fails | stop, **same way, fewer facts**, next way on the list | ONKTD | A2 | part. `sshd -T`, then the file, exists. No second way in |
| `way.engine` | From where it is scanned | **console**, name of an engine | ND | A2 | no. Stage 20 |

**B. Facts that are read inside.** Off means: the fact is `unknown`, reason `denied_by_rule`, with the name of the policy. The system and its package list (`os`, `pkg`) are always read once there is a login.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `fact.kernel` | Running kernel, modules, kernel settings | off, **on** | ONKTD | P1 | fixed. `kernel`, `kmod`, `sysctl` |
| `fact.services` | Services and what starts them | off, **on** | ONKTD | P1 | fixed. `unit` |
| `fact.listeners` | Open ports and their programs | off, **on** | ONKTD | P1 | fixed. `listeners` |
| `fact.processes` | Running programs and their places | off, **on** | ONKTD | P2 | fixed. `proc`, `instances`. Only harmless arguments are kept |
| `fact.environment` | Variables of processes whose settings depend on them | off, **on** | ONKTD | P2 | fixed. Reads `/proc/<pid>/environ`, keeps no value |
| `fact.versions` | Ask a program for its version (`nginx -v`, `sshd -V`, `httpd -v`) | off, **on** | ONKTD | D1 | fixed. `product`. Starts a program for a moment |
| `fact.effective` | Ask a program for its settings (`sshd -T`, `nginx -V`) | off, **on** | ONKTD | D1 | fixed. Without it the file is read |
| `fact.settings` | Settings from files, only keys that a check names | off, **on** | ONKTD | P1 | fixed. Nine facts from `sshd` to `yamlconf` |
| `fact.settings.<program>` | The same for one program | off, **on** | ONKTD | P1 | no. One switch for each program of the closed list |
| `fact.files` | Mode and size of single files | off, **on** | ONKTD | P1 | fixed. `file` |
| `fact.libraries` | Libraries in folders of applications | **off**, on | ONKTD | D2 | no. Walks folders. Stage 27 |
| `fact.hardware` | Model, serial number, firmware | off, **on** | ONKTD | P1 | no. Stage 2 |
| `fact.device_settings` | Settings of network systems | **off**, on | ONKTD | P2 | no. Stage 10. Version alone needs less right |
| `fact.never_paths` | Paths that nobody may read here | **empty**, adds up | ONKTD | S1 | no. Adds to the list built in: shadow files, host keys, `.key`, `.pem` |
| `fact.values` | What a finding shows of a setting | name only, **value, secrets removed** | ONKTD | P2 | fixed. Also holds for reports and exports |

**C. Questions from outside.** Closed table of the engine (`internal/outside/greet`). Content and policies choose a question by name and can not add a byte.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `ask.greeting` | Listen to what a server says by itself | off, **on** | ONKTD | D1 | branch. SSH, mail, FTP, MySQL |
| `ask.certificate` | Open TLS and read the certificate | off, **on** | ONKTD | D1 | branch |
| `ask.web` | One `GET /` | off, **on** | ONKTD | D1 | branch |
| `ask.web_checks` | Requests that a detection names (GET, HEAD, OPTIONS) | off, **on** | ONKTD | D1 | yes. At most 3 per detection |
| `ask.printer` | Seven attributes of a printer on port 631 | off, **on** | ONKTD | D1 | branch. Never 9100 or 515 |
| `ask.name_server` | Version of a DNS server | **off**, on | ONKTD | D1 | no |
| `ask.windows` | SMB, RDP and SQL Server greetings | **off**, on | ONKTD | D1 | no. Stage 25 |
| `ask.encryption` | Which old encryption a server accepts | **off**, on | ONKTD | D2 | no. Several connections. Stage 6 |
| `ask.open_services` | Does a service answer without a login | **off**, on | ONKTD | A2 | no. Twelve questions, content is never read. Stage 24 |
| `ask.ports` | Which ports are tried | none, **short list, kind first**, list for servers, 1000 most used | ONKTD | D2 | part. Today 22 and 2222. 2222 has to go (X 1.7) |
| `ask.never_ports` | Ports that nobody may touch here | **empty**, adds up | ONKTD | S1 | no. Adds to the list built in |
| `ask.industrial` | One named question to one controller | **off**, on | D | D3 | no. Only for a limited time, at most 1 hour |

**D. Finding devices.** Details in section 3.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `find.lists` | Read a list that exists (address server, DNS, directory, hypervisor, cloud, inventory, router tables) | **off**, on | O | A2 | CSV import. One switch per source |
| `find.ping` | Ping | off, **on** | ON | D1 | branch |
| `find.neighbours` | Table of neighbours in the own segment | off, **on** | ON | D1 | branch |
| `find.connect` | Open and close a connection | off, **on** | ON | D1 | yes. Only method today |
| `find.multicast` | Ask the own segment (mDNS, SSDP, WS-Discovery) | **off**, on | ON | D1 | no |
| `find.windows_names` | NetBIOS name question | **off**, on | ON | D1 | no |
| `find.snmp_engine` | SNMPv3 question without a user | **off**, on | ON | D1 | no |
| `find.names` | Ask the name server for the name of an address | off, **on** | ON | P1 | fixed |
| `find.passive` | Listen to a mirror port or read a capture file | **off**, on | N | P2 | no. Sends nothing |
| `find.no_firewall` | Somebody says that no firewall is on the way | **off**, on | N | D2 | branch. Raises 50 to 200 contacts a second |
| `find.every` | Search again by itself | **never**, 30, 14, 7, 1 day | ON | D1 | no. By hand only today |
| `find.size` | Largest range in one run | /24, **/20**, /16 | ON | D2 | fixed. /20 today |
| `find.new_device` | What happens to a new device | ignore, **inbox**, rule adds it | ON | A2 | part. A list to pick from today |
| `find.join` | Join two views to one device | never, only suggest, **strong proof only**, also two medium ones | O | S2 | no. PLATFORMS 2.1 |
| `find.missing_after` | Searches without an answer until `missing` | 1, **3**, 10 | ON | S1 | no |
| `find.gone_after` | Days until `gone` | 7, **30**, 365 | ON | S1 | no |

**E. Checks.** Safe side is on: what is off is not found.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `check.versions` | Version data of the distributions and makers | **on**, off | ONKTD | S3 | fixed |
| `check.deep` | Checks with a condition | **on**, off | ONKTD | S3 | fixed |
| `check.outside` | Findings from what a banner says (`potential`) | **on**, off | ONKTD | S2 | fixed |
| `check.weakness` | Things that are seen and have no CVE (old encryption) | **on**, off | ONKTD | S2 | no. Stage 6 |
| `check.end_of_support` | Release gets no fixes any more | **on**, off | ONKTD | S3 | fixed |
| `check.old_programs` | Program runs since before its update | **on**, off | ONKTD | S3 | fixed |
| `check.rules` | A setting differs from a rule, no CVE | **on**, off | ONKTD | S2 | fixed. Type `policy` of the taxonomy |
| `check.group.<group>` | One of the 15 product groups of `taxonomy.yaml` | **on**, off | ONKTD | S3 | no |
| `check.strict` | Lower no finding, whatever the condition says | on, **off** | ONKTD | S2 | file. File, and per schedule |
| `check.unreviewed` | Use checks that no person has read | **on, marked**, off | O | S2 | fixed |
| `check.stopped` | Detections stopped after a fault | **empty**, adds up | O | S2 | no. Result is "not known", never "fixed" |
| `check.pilot` | New content goes to the devices with the tag `pilot` first | **0**, 1, 3, 7 days | O | S2 | no. 0 because checks only read |

**F. Care.** The numbers behind each level belong to the document about load. Here: who decides what.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `care.level` | How gently a device is treated | lists only, **careful**, normal | ONKTD | D3 | branch. `lists only` sends nothing at all |
| `care.budget.<what>` | Limit for processor time, memory, reads, commands, connections, elapsed time | number. **By level** | ONKTD | D2 | part. 15 minutes per machine and 16 MB text per request exist |
| `care.at_once` | Devices scanned at the same time | 1, **4**, 64 | ON | D2 | file. Whole console only today |
| `care.together` | Devices of one host, storage or service at the same time | **1**, 2, no limit | ONT | D2 | no. Today the order is the name, so web-01 to web-04 start together |
| `care.spread` | Spread the starts over the window | **on**, off | O | D2 | no |
| `care.wait_when_busy` | Look at the load first, wait when it is high | **on**, off | ONKTD | D2 | no |
| `care.low_priority` | Commands run with the lowest priority | **on**, off | ONKTD | D1 | no |
| `care.stop_errors` | Errors in a row until a device is left alone | 1, **3**, 5 | ONKTD | D2 | branch |
| `care.stop_silent` | Share of devices that fell silent until a network is left alone | 5, **10**, 25 percent | ON | D3 | branch |

**G. Times.**

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `time.plan` | Plans (schedules) that take the device | **empty**, adds up | ONTD | D1 | yes. They stay objects of their own. A device in no plan is named in *Coverage* |
| `time.never` | Hours and days in which nothing starts | **empty**, adds up | ONKTD | S1 | no. Holds for scans by hand too |
| `time.window` | Hours in which plans may start | **always**, hours | ONTD | D1 | part. Per schedule today |
| `time.manual` | A person starts a scan outside of the window | refused, **asks first**, allowed | ONKTD | D2 | fixed. Allowed without a word today |
| `time.max_age` | Oldest answer that still counts as checked | 1, **7**, 30, 90 days | ONKTD | S2 | no. The promise. Older: "not checked". A plan that can not keep it is shown |
| `time.missed` | A plan that was missed | leave out, **once, inside the window** | O | D1 | fixed |

**H. When something happens.**

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `after.content` | New version of the content | **judge stored facts again**, nothing | ONKTD | S2 | no. Needs the facts documents of CONSOLE_NEXT N8. No contact with the device |
| `after.content_scan` | Then also scan where a new fact is needed | **off**, on | ONKTD | D1 | no. In the next window |
| `after.exploited` | A flaw on this device is now used by attackers | **judge stored facts**, judge and scan soon, nothing | ONKTD | S2 | no |
| `after.fixed` | Somebody says "installed" | **scan inside the window**, wait for the plan | ONKTD | S1 | by hand. "Check again" is a button today |
| `after.new_way` | A host key was approved | **check of the access**, nothing | ON | S1 | by hand |
| `after.access_lost` | Login fails that worked before | 0, **1**, 3 tries later | ONKTD | A1 | no. One attempt each time |
| `after.new_device` | A device came into the inventory | nothing, **look from outside**, scan as planned | ON | D1 | no |
| `after.product_update` | New version of Provaset | **on**, off | O | S2 | no. First a check of the access on the devices with the tag `pilot` |

**I. Log and stored facts.**

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `log.level` | How much of a scan is written down | steps, **normal**, everything | ONKTD | P2 | no. `everything` only for a limited time, at most 24 hours |
| `log.decisions` | Why something was done or not done | **changes and gaps**, every decision | ONKTD | P1 | no. Section 6 |
| `log.keep_steps` | Keep the steps | **400** days | O | S2 | no. Like the scan reports |
| `log.keep_detail` | Keep commands and decisions | 7, **30**, 90 days | O | P2 | no |
| `log.keep_facts` | Keep facts documents | 0, **90**, 400 days | O | P2 | no. 0 switches `after.content` off |
| `log.contacts` | Record of each contact from outside | **on**, off | O | S2 | branch. Journal of the search |

**J. Keeping.** For the whole organisation. A shorter time starts to delete after 7 days, so a mistake can be undone.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `keep.scan_reports` | Reports of scans, deleted machines | **400** days, 1 to 3650 | O | S3 | file. Safe side is longer |
| `keep.reports` | Finished reports | **400** days | O | S2 | file |
| `keep.audit` | Audit log, versions of policies | **400** days, at least 90 | O | S3 | file |
| `keep.sightings` | What was seen of a device | 30, **90**, 400 days | O | P1 | no |

**K. Reports.**

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `report.include` | The device appears in reports | **on**, off | OKTD | S3 | fixed. Off is itself a line in every report |
| `report.default_plan` | Which planned report covers it | **none**, name | ONTD | S1 | part. Scope of a plan: tag, owner |
| `report.values` | Show values that were read | off, **on** | ONKTD | P2 | fixed |
| `report.names` | Show machine names and addresses | numbers only, **names** | OTD | P2 | no. For a report that leaves the house |
| `report.attach` | Files by mail | **off**, on, for listed domains | O | P3 | yes. `admin` today |
| `report.brand` | Look | **Provaset**, name | OT | S1 | yes |

**L. Alerts.** Messages never hold evidence, and that is fixed.

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `alert.event.<event>` | One of the events (17 on `console-next`) | at once, daily, off. By event (6.4) | ONKTD | S2 | part. Per destination today, not per device. Defaults: 6.4 |
| `alert.to` | Where it goes | **default**, team, destination | ONTD | P2 | part. Team by owner or tag on `console-next` |
| `alert.quiet` | Quiet hours for all but known exploited | **none**, hours | OT | S1 | no |
| `alert.device_new` | New device in a network | at once, **daily**, off | ON | S1 | no |
| `alert.gap` | Something is no longer checked because a rule was changed | **at once**, daily | O | S2 | no. Can not be switched off |

**M. Attack data.**

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `attack.cisa` | CISA list raises a finding in the order | **on**, off | O | S2 | fixed |
| `attack.reports` | Links to threat reports (TRUV.IS) | **on**, off | OT | S1 | branch. `intel`: `--no-threat-reports` on the command line, no switch in the console |
| `attack.exploit_public` | Show "exploit code is public" | **on**, off | O | S1 | no. N11 |
| `attack.actor` | Show the name of an attacker | never, **after a person read the source** | O | P1 | no. N11 |
| `attack.own` | Links of the organisation itself | **on**, off | O | S1 | branch. N12, with handling label |
| `attack.due` | Shorter dates for used flaws | **on**, off | O | S2 | yes. `target_policies`, off until an admin sets dates |

**N. Work and exceptions.**

| Function | What it does | Values | Where | Risk | Today |
| --- | --- | --- | --- | --- | --- |
| `accept.by_tag` | Accept a risk for all devices with a tag | off, **on** | O | S3 | yes. Only with a protected tag, section 4.4 |
| `accept.max_days` | Longest time of an exception | 90, **365** days | ONKT | S2 | fixed |
| `work.owner_pause` | The owner team may pause scans of its devices | 0, **24** hours | ONKT | S2 | no. At most 24 hours in 7 days, visible at once |
| `change.second_person` | Changes of risk 3 need a second person | on, **off** | O | A2 | no. Off, because many customers have one admin |
| `change.max_days` | Longest temporary change | 1, **30** days | O | S1 | no |

Numbers in the tables are examples of a range. `log.level` never goes below `steps`. Names in `< >` stand for one switch for each member of a closed list.

### 1.4 Where a switch works, and the proof that it does

| Place in the code | Holds | How |
| --- | --- | --- |
| `core.Dialer` (exists, every connection to a machine goes through it) | Networks, excluded addresses, `lists only`, Stop | The dialer gets the purpose with the address and refuses there. One gate, so a new function can not go around it |
| `engine.next` before a machine is taken from the queue, **and** the three reads that go past the queue: `CheckAccess`, `FetchHostKey`, `CollectFacts` [R] | Pause, area G, `care.at_once`, `care.together` | The query leaves these out, the scan says why |
| `engine.connect` | Area A | The work order names the one way, the key and the identity rule |
| `scan.Options`: new `Allow func(model.FactRequest) (rule string)` | Area B | Asked in `scan.collect` and `scan.Facts` before the collector. A refused request becomes `unknown` with `denied_by_rule`, before a command is sent |
| `scan.newScanner`: the list of detections | Area E | Left out before anything is loaded, which is S1. Each gets the reason "switched off by <policy>", so the finding stays open as "not checked in the last scan" [R CONSOLE 8, the row about detections that were not evaluated] |
| `outside/sweep.Plan`, `greet.Ask` | Areas C, D | The plan is made from the work order |
| `engine.Keeper`, `notify`, `report` | Areas I to L | They ask the resolver for the device |

| Proof | Test |
| --- | --- |
| Every function has an effect | For each entry of the catalogue one scan of a test device with it on and one with it off. The record of what was sent or stored must differ. A new function without such a test does not build |
| Off sends nothing | The record of commands and contacts has none that belongs to it |
| Off is visible | The device page, the report and the numbers name it |
| Switches that need each other | The catalogue names what a function needs (`after.content` needs facts documents, `way.password` needs a way that takes one). The page says "has no effect: facts are not kept", never just "on" |
| A function that is not built | Is not shown on a page, and an import that names it is refused with "not in this version" |
| New functions of a release | Arrive as "off" or as the behaviour of before, and stand in the inbox as "3 new functions, all off". An update never touches a device in a new way by itself |

Not offered, on purpose: a switch for a single detection on a single device. That is an exception with reason and end (CONSOLE 8). `check.stopped` stops one detection everywhere when it does harm.

## 2. Policies

### 2.1 Parts

| Part | What it is |
| --- | --- |
| Policy | A name, a note, the places where it holds, some settings, locks, and an end when it is for a time. It holds only what it wants to change |
| Place | `organisation`, `network: office`, `kind: printer`, `tag: env:prod`, `device: web-03`. One policy can stand at several places, one place can have several policies |
| Work order | The result for one device at one time: a value for every function, and which policy gave it. Frozen when the machine starts to be scanned, stored by its SHA-256 like `detection_sets` today |
| Kind | `server`, `workstation`, `laptop`, `domain controller`, `network device`, `firewall`, `hypervisor`, `storage`, `management board`, `printer`, `camera`, `phone`, `power`, `controller`, `medical`, `cloud`, `web address`, `offline`, `unknown`. One for each device. A person can set it, and then nothing changes it |

A device with two ways in two networks: **what touches it** (areas A to D, F, G) is decided for each way with the network of that way. **What judges it** (E, H to N) is decided once for the device, and its networks count as two answers from one place, so the safer one holds.

### 2.2 How the value is found

| # | A person can say it like this | Precisely |
| --- | --- | --- |
| 1 | "The narrower place counts" | Built in, organisation, network, kind, tag, device. Each place that says something replaces what came before |
| 2 | "Two answers from one place: the safer one" | Two tags, two policies at one network. Safe side as in the catalogue |
| 3 | "Lists get longer" | Forbidden hours, paths and ports of all places together. Nobody below can shorten them |
| 4 | "Locked above" | `lock`: a narrower value on the safe side of the locked one counts, a looser one becomes the locked one. `fixed`: narrower values do not count |
| 5 | "For a time" | A change with an end takes the place of what the **same** place says. Locks and other places stay |
| 6 | "The device only says so" | See the next table |
| 7 | "This scan only" | A person who starts a scan can choose safer values, never looser ones. "Write everything down" is a change for a time |
| 8 | "The outer rings" | The file and the limits built in are applied last |
| 9 | "Stop" | Before all of it |

**Whose word counts.** A kind or a tag is worth as much as the weakest thing it was made from. "In network office **and** calls itself printer" is worth what the printer says.

| Word | Examples | May bring |
| --- | --- | --- |
| **Trusted** | Set by a person, network of the address, list that an admin marked as trusted (hypervisor, cloud, inventory), approved identity | Everything |
| **Read inside**, after a person approved the identity | System, packages, programs, serial number | Everything except: ways in, keys, serious risk of the kinds A, D and P, exceptions, rights, and who gets alerts or reports. A machine that lies about its packages can already hide a flaw on itself, so nothing is lost by believing it about its own checks |
| **Said from outside** | Greeting, name from DNS or DHCP, certificate, open port, SNMP text | More care (areas C, D, F), never less, and no lock |

The first draft of this table let a device make *anything* safer. That was wrong: a server that calls itself a printer would have switched off its own login, which looks like care and is hiding. [M, found with the prototype]

**When two tags disagree**

| Kind of value | Result | What the person sees |
| --- | --- | --- |
| Has a safe side (switch, step, number) | The safer one | "`env:prod` says normal, `role:jump-host` says careful. Careful counts." No question |
| Adds up | Both | Both sources |
| Neither is safer: key, account, engine, report, brand, recipient | None of the two. The wider place holds, for a key mostly "none", so no login | Item in the inbox: "Two keys for web-07. Choose." The preview says it before saving, with the number of devices |

### 2.3 Policies that come with the product

Files in the format of 2.9, read only. A customer copies one, and the copy remembers its origin. A new release brings a new version, shows the difference, and changes nothing by itself.

| Name | For | Holds |
| --- | --- | --- |
| Recommended | Organisation | The defaults of section 1, written out. Lock: `way.password` off |
| First weeks | Organisation, 14 days | Careful everywhere, starts only from 22:00 to 05:00, 2 machines at a time, no repeated search |
| Servers | Kind | Normal, checked daily, all facts on |
| Workstations and laptops | Kind | Checked every 7 days, `gone` after 60 days, group "desktop" on |
| Domain controllers and key servers | Kind or tag | Careful, checked daily, never on work days from 07:00 to 19:00 |
| Reachable from the internet | Tag | Checked daily, old encryption and open services are asked for, known exploited at once |
| Network systems | Kind | Careful, version only, settings after a trial, one connection |
| Printers, phones, cameras, power | Kind | Careful, greeting only, no login, no port list for servers |
| Factory, building, hospital | Network | `lists only`, locked. Ways off, locked |
| Test systems | Tag | Normal, alerts daily. Good candidates for the tag `pilot` |
| Private data | Tag | `fact.environment` off, names of settings only, no names in reports, details kept 7 days |
| Look closer | One device, 24 hours | Everything is written down |
| Change freeze | Any, with an end | Nothing starts |
| Quiet for an audit | Organisation, with an end | No change of policies without a second person |

### 2.4 Changes for a time

| Rule | Value |
| --- | --- |
| Longest | `change.max_days`, 30. `log.level: everything` 24 hours. `ask.industrial` 1 hour, one device |
| End | Compared with the clock each time the value is computed. No job has to run, so a console that was down does not miss it. A scan that has started goes on with its work order, except after Stop |
| Seen | Label with the end on the device, the network and in the list "For a time". Notice to the person one day before the end, and at the end, with what came back |
| Again | A new change with a new reason. After the third in a row the page offers to make it permanent, through the normal way |

### 2.5 Stop and pause

| | Stop | Pause |
| --- | --- | --- |
| For | An emergency | A plan: maintenance, a migration |
| Scope | Everything, a network, a tag, a device | The same |
| Effect | Running work ends, connections are closed. No new connection is opened by the dialer, whatever asks. Goal: 5 seconds (PL 3.7) | Nothing new starts, what runs is finished |
| Who | `operator`, for a device its owner team too | The same |
| End | Only a person | A time, at most 30 days |
| Seen | A bar on every page: "Everything is stopped since 14:02 by J. Hale: storage alarm" | On the device and the network |
| Findings | Stay. "Not checked, stopped by a person" | The same |
| Pages, sign-in, reports, alerts, content | Go on | Go on |

### 2.6 History and undo

| Subject | Rule |
| --- | --- |
| Versions | Every save makes a new version of all policies, networks and tag rules together, one number. Versions are only added, by trigger, as `target_policies` does today [R] |
| Kept in it | Who, when, reason, old and new value of each function, number of devices with another result, the hash of the preview that the person saw |
| Kept for | At least as long as the audit log and as every work order that names it |
| Compare | Any two versions, by policy or by device |
| Undo | Makes a new version with the content of an old one, for one policy or for all, through the same preview. A role that may not make the change may not undo into it either |
| What undo can not bring back | Scans that ran, data that was deleted, alerts that were sent. So a shorter time to keep starts to delete after 7 days, and the page says on which day |
| Two people at once | The version that the page was opened with is sent along. When another one came first: refused, with both changes side by side |

### 2.7 What applies here, and why

Page `/machines/{id}/rules`, tab "Settings" of a machine. The lines come from the resolver and not from a second piece of code. Output of the prototype for the example of 2.9, with the words of the console:

```
web-03   server   office   env:prod   role:jump-host                    Work order 7c1e..., version 41 of the rules

7 of 127 functions differ from the built-in value                                [All 127]  [What would change if ...]

How gently          careful       from tag role:jump-host, "Jump hosts", locked there
                                  built in careful | House rules: careful | Office: normal | Jump hosts: careful   <- counts
Key                 provaset-jump from tag role:jump-host, "Jump hosts"
Checked at least    every day     from kind server, "Servers"
                                  built in 7 days | House rules: 7 days | Servers: 1 day   <- counts
Never starts        Mo-Fr 08-18   from tag env:prod, "Production"                                         adds up
Log                 everything    only for web-03, until 26 December 08:00, "Wrong answer about CVE-2024-6387"
                                  then normal again

Not looked at because of a rule: desktop programs (Servers), variables of processes (Jump hosts)
```

The same for a device that lies. `plc-7` stands in `plant-2` and calls itself a server and a jump host:

```
How gently          lists only    from network plant-2, "Factory, lists only", locked there
                                  tag role:jump-host says careful: does not count, the device says so itself
Key                 none          tag role:jump-host says provaset-jump: does not count, the device says so itself
```

| Question | Where |
| --- | --- |
| Why is this value here | One line per place, with the policy, who changed it last, when and why |
| What applied in the scan of 3 December | The work order of that scan, with "different today" at each line that changed |
| Where is this function in use | `/rules/functions/{id}`: on for 412, off for 88, grouped by the policy that decides, with the last use |
| What does this policy do | Its page: devices it reaches, devices where it decides, settings of it that decide nowhere |
| What if this device had the tag `env:prod` | "What would change if": the resolver runs with the changed attributes, nothing is stored |

### 2.8 Preview

Every save, import, undo, change of a tag, of a tag rule or of a network goes through it. 2 to 3 s for 10,000 devices [M 0.1].

| Shown | Example |
| --- | --- |
| How many devices get another value, by function | "214 devices: normal becomes careful" |
| Where the change does nothing, and why | "14 stay as they are: they have a value of their own. 3 are locked by the network" |
| **What opens** | "9 devices get a login with the key provaset-jump. 2 of them have no approved host key" |
| **What is no longer seen** | "31 devices: old programs are no longer looked for. 6 open findings will say 'not checked'" |
| Risks and rights | "The exception for CVE-2025-26465 will cover 12 more devices, 2 of them exposed" |
| Load | "Next night 40 more machines are scanned, about 25 minutes longer. At most 2 at a time per host" [needs measured times of earlier scans] |
| Questions left | "2 devices get two different keys" |
| Examples | The first 20 devices, the rest as a list to download |

**Show only.** Any scan can be computed and not started: the work order, the way, the facts and questions that would be asked (from the facts of the last good scan), the budget and the first possible time. `provaset scan --show-only --rules file.yaml` does it without a console. Nothing is contacted, so it is the first test of every new rule. The second is one device, or the tag `pilot`, for a time.

The hash of the preview goes with the save. When the estate has changed in between so that another number comes out, nothing is saved and the new preview is shown, as `ImportOptions.Expect` does today [R]. A tag that a rule or an import sets later has no person in front of a preview: for tags with something protected behind them the change waits in the inbox (4.4).

### 2.9 File format and API

One YAML or JSON file for all of it. This example was read by the prototype and gave the output of 2.7. [M]

```yaml
format: provaset-control/1

networks:
  - name: office
    ranges: [10.10.0.0/16]
    owner: IT operations
  - name: plant-2
    ranges: [10.60.0.0/20]
    exclude: [{addresses: 10.60.3.0/24, reason: Safety controllers}]
    owner: Production

tag_keys:
  - {key: env, values: [prod, test, lab], one: true}
  - {key: role, values: [jump-host, domain-controller, build], one: true}

tag_rules:
  - name: Printers
    set: "seen:printer"
    when: {all: [{port_open: 631}, {maker: [HP, Brother, Lexmark]}]}
  - name: Test systems by address
    set: "env:test"
    when: {address_in: 10.10.200.0/24}

policies:
  - name: House rules
    based_on: Recommended, version 1
    applies_to: [{organisation: all}]
    settings: {care.level: careful, way.ssh: on, way.password: off, time.max_age: 7, log.level: normal}
    lock: [way.password]
  - name: Office
    applies_to: [{network: office}]
    settings: {care.level: normal, care.at_once: 8, find.new_device: inbox}
  - name: Factory, lists only
    based_on: Factory, building, hospital, version 1
    applies_to: [{network: plant-2}]
    settings: {care.level: lists only, way.ssh: off}
    lock: [care.level, way.ssh]
  - name: Servers
    applies_to: [{kind: server}]
    settings: {check.group.desktop: off, time.max_age: 1}
  - name: Jump hosts
    applies_to: [{tag: "role:jump-host"}]
    settings: {login.credential: provaset-jump, fact.environment: off, care.level: careful}
    lock: [care.level]
  - name: Production
    applies_to: [{tag: "env:prod"}]
    settings: {time.never: "Mo-Fr 08:00-18:00", care.together: 1}
  - name: Look closer at web-03
    applies_to: [{device: web-03}]
    settings: {log.level: everything}
    until: 2026-12-26T08:00:00Z
    reason: Wrong answer about CVE-2024-6387
```

| Rule of the file | Why |
| --- | --- |
| Unknown names, unknown functions, a value outside of the catalogue, a function at a place where it may not stand: an error with the line. All errors at once | As the configuration file today [R] |
| Names in the place of ids. Keys, teams and destinations only by name, and a name that is missing here is an error | The file can go from a test console to the real one |
| No secret, ever. A test plants marks and searches the export | |
| A file says all of a section that it names. Policies that are missing in it are shown as "would be deleted" and need a tick | Else nobody knows what an import means |
| Import = check, preview, save as one version, or nothing | |
| The export of a version, imported again, changes nothing | Property test |
| `on`, `off`, `true`, `false` mean the same. A length of time has a unit or the one of the catalogue | YAML tools rewrite them |

| API (`/api/v1`) | Does | Who |
| --- | --- | --- |
| `GET /rules/functions` | The catalogue with values, risk, places | viewer |
| `GET /machines/{id}/rules?at=<time>` | Values with reasons, now or at that time | viewer |
| `GET /rules`, `GET /rules/versions/{n}` | The file | operator |
| `POST /rules/preview` | A file or a part of it in, the preview of 2.8 out | operator |
| `PUT /rules` | With the version and the hash of the preview. **A token can not prove who sits there**, so changes of risk 3, locks and protected tags become a draft that a person approves in the console | as 1.1 |
| `GET /networks`, `GET /tags`, `PUT /machines/{id}/tags` | | operator |
| `GET /inbox`, `POST /inbox/decide` | Take in, ignore, join, up to 1,000 ids | operator |
| `POST /stop`, `POST /pause` | Always possible with a token of an operator. Lifting a Stop needs a person | operator |

Keeping the rules in git works with this: a job sends the file to `preview`, a person reads it, the job sends `PUT`.

## 3. Finding devices

### 3.1 Sources

The questions, rights and addresses of each source stand in X 3.2, X 8 and X 9. Here: what each is worth, and its switch.

| Source | Touches devices | Word (2.2) | Gives | Function, state |
| --- | --- | --- | --- | --- |
| A person, CSV import | no | trusted | Whatever is typed | yes |
| Hypervisor, cloud account | no | trusted for id, address, on or off. **Tags of a cloud only when the admin says so for this key**: whoever may tag there could open something here | Complete list, also machines that are off | `find.lists`, later |
| Inventory system, Ansible, `known_hosts` | no | trusted when the admin marks it | Owner, place, serial number, host keys as a suggestion | later |
| Directory (Active Directory) | no | trusted for the name, the system is what the machine wrote there | Windows machines, last sign of life | later |
| DNS zone | no | address and name. Dynamic entries are said by the device | Names, IPv6 | later |
| Address server (DHCP) | no | address and card. The name is said by the device [C RFC 2132 3.14] | Who had which address when | later |
| Tables of routers and switches | asks these only | trusted for address, card and port | Silent devices too | stage 14 |
| Ping, connect, neighbours | yes | address answers, card | Something is there | `platforms` branch, `connect` today |
| Greetings | yes | said | Kind, maker, model | `platforms` branch |
| Multicast questions | the own segment | said | Printers, cameras, phones | later |
| Mirror port, capture file, Zeek | no | said | Industrial networks | on request |
| Our own scans | yes | read inside | Other addresses of the machine, neighbours it talks to are **not** taken over | small |
| Agent | no | approved identity | Laptops | stage 17 |

### 3.2 Networks

| Field | Meaning | Who |
| --- | --- | --- |
| Name | Part of every address. `10.0.0.5` in two networks is two addresses (PL 2.1) | admin |
| Ranges | Must lie inside `allowed_networks` of the file. Two networks with the same address need two engines or two names | admin |
| Owner, note, telephone number for the night | Who is asked when something falls over | operator |
| Excluded addresses | Range, reason, who, end or "for good" | operator adds, admin takes away |
| How gently, methods, new devices, repeat | The form writes them into the policy with the name of the network, so there is one place where they stand | 1.1 |
| Firewall on the way | Yes, unless somebody says no | admin |
| Seen from | Console or an engine | admin |
| Numbers | Devices, new, not checked, missing, excluded, last search, "devices seen here that no network claims" | |

| State of a network | What happens |
| --- | --- |
| **Not listed** | Nothing is ever sent there. When a list or a device names an address in it: "seen, not listed" with the source, for a person |
| **Lists only** | Lists and passive data. The dialer refuses everything else, web checks, host keys and scans by hand too, with the sentence "plant-2 is lists only". Changing it is risk D3 |
| **Careful** | Default for a new network and for one that was never searched |
| **Normal** | A person has said that servers and computers stand here |

**Excluded addresses**

| List | Who | Holds for |
| --- | --- | --- |
| `denied_networks` in the file | Who has the server | Everything, for all time. Nobody in the console can lift it |
| Excluded in a network | admin, operator can add | Everything |
| "Leave this device alone" | operator, owner team for 24 hours | The device with all its ways, also after its address changed |

An excluded address is checked at the moment of the connection, so a name that leads there is refused too [R, as `denied_networks` today]. Every excluded address is counted: "14 addresses are excluded and not checked" on the network, in *Coverage* and on the start page. An exclusion without an end is shown again after a year with the question "still needed?".

### 3.3 A new device

| Step | What happens |
| --- | --- |
| 1. Seen | A sighting with source and time. The joining rules of PL 2.1 look for a device that it belongs to |
| 2. Unknown | It comes into the **inbox** with network, address, name, maker, kind, who saw it, and what it resembles. It counts as "new, nobody has decided", never as clean |
| 3. Meanwhile | Only what its network allows from outside. No login, no schedule, no alert but `alert.device_new` |
| 4. Decision | **Take in** (owner, tags, kind), **It is this one** (join), **Ignore** (reason, at most a year), **Leave alone** (excluded), **Not ours** (alert to a person, the address stays visible) |
| 5. First check | `after.new_device`: look from outside, a login when a key and an approved identity exist |

| `find.new_device` | Use | Care |
| --- | --- | --- |
| `inbox` | Default | Groups of equal ones ("38 printers, Brother, office") are one line, so that a first search of a /16 is a page and not a week |
| `rule adds it` | Clouds, virtual machines, clients | Conditions of 4.3. Only trusted words may take a device in: a list, or the address together with a list. The rule sets owner and tags. **It never approves an identity.** The host key comes from a person, or from a list that an admin marked for this (cloud console output, `known_hosts`, authority of SSH certificates) |
| `ignore` | Guest network | Seen and counted, "212 devices ignored by rule", never silent |

| Automatic rules are held back when | Then |
| --- | --- |
| More than 50 new devices, or more than 20% of the network, in one search [A] | All of them wait in the inbox, one notice |
| The rule would take in a device that somebody ignored, removed or excluded | The person's word holds |
| The device contradicts a known one (same name, other key) | Question to a person |

### 3.4 Several views, one device

Identifiers, strengths and rules: PL 2.1 and X 8. What joining means for control:

| Subject | Rule |
| --- | --- |
| Tags | Stay with the view that brought them, and count for the device. A tag from a view goes when the join is undone |
| **Protected tags and keys** | Never come over by a join. The page asks: "nas-02 was joined to web-03. It would get the login of web-03. Yes / no". Otherwise a device that copies a host name and a certificate would be handed a login |
| Kind | A person, then a trusted list, then read inside, then said. Two that disagree: the more careful, and a question |
| Owner, importance | The one a person set. Two people: question |
| Policies | Networks of all views (2.1) |
| Findings, exceptions | Stay with the way that proved them. An exception does not grow by a join |
| Undo | Always, because sightings are kept |

### 3.5 Devices that vanish

| State | When | Scans | Findings | Numbers |
| --- | --- | --- | --- | --- |
| Here | Seen or read within its time | Plans | As usual | Counted |
| Missing | `find.missing_after` searches that covered its network, or a login that found nobody | One attempt per plan, no repeated tries | "Not checked since 12 December" | Counted, under "not checked" |
| Gone | `find.gone_after` days, or a trusted list says that it was deleted | Taken out of plans | Spans end with the reason "device gone", never "fixed" | Out of today's numbers, in the past ones |
| Removed | A person | Never, and automatic rules do not bring it back | As `removed_at` today [R] | As today |
| Back | Same identity | Plans again | Old findings open again when a scan finds them, with their history | "Came back after 40 days" in the timeline |
| Same address, other identity | At once | New device, inbox | Nothing is taken over, tags of the network rule only | Both visible |

A search that was stopped, or one of a network that fell silent, never makes a device "missing". Laptops get 60 days by the ready-made policy.

## 4. Tags

### 4.1 Form

| Point | Rule |
| --- | --- |
| Shape | `key:value`, for example `env:prod`, `unit:payments`. A word alone is allowed ("old-building"). The first colon divides |
| Length | Key 40, value 100, 50 for each device. Today the whole tag has 40 characters and a device 20 of them [R]. A cloud has more: 50 tags with keys up to 128 and values up to 256 characters at AWS [C https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html], 63 for a value at Kubernetes [C https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/] |
| Case | `Env:Prod` and `env:prod` are the same here, as today [R `COLLATE NOCASE`]. At AWS they are two, so an import says when two fall together |
| Key | Has a note, a list of values or free text, and "one value only" or several. A key with "one value only" replaces the old value by hand and asks when two sources disagree |
| Reserved | `seen:` belongs to discovery. No person and no import can set it, and nothing that opens can hang on it |
| Not in a tag | Secrets, names of private persons. Tags stand in reports and exports. The clouds warn about the same [C https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/tag-resources: "Do not add sensitive values to tags"] |

### 4.2 Where a tag came from

One line for each pair of tag and source. The tag is there as long as one line is left.

| Source | Stored with it | Goes away when |
| --- | --- | --- |
| By hand | Who, when, note, end if one was set | A person takes it off, or its end |
| By rule | Rule, its version, what it saw: "port 631 open, maker Brother, search of 24 December" | The rule no longer fits. Not while the device is missing |
| By discovery (`seen:` only) | Search, answer | The next search says something else |
| By a list | List, its own name there (`Environment=Production`), time | The list says something else. Not when the list can not be read |
| By CSV, by API | File or token, person behind it | As by hand |
| Before this version | "by hand, before 0.x" | As by hand |

**"Not here."** A person can take off a tag that a rule or a list sets. That is a line of its own with a reason, it beats all sources, and it is shown: "`env:prod` would be set by *vCenter*, taken off by J. Hale: decommissioned".

### 4.3 Rules

| Condition | Reads | Word |
| --- | --- | --- |
| `network`, `address_in` | Networks | trusted |
| `list: {name, field, is}` | A list that an admin marked | trusted for the marked fields, else said |
| `owner`, `importance`, `internet` | Set by a person | trusted |
| `tag` | Tags by hand or import. **Not tags that a rule sets**, so no rule waits for another and there are no circles | that of the tag |
| `kind` | Kind | that of the kind |
| `system`, `package`, `program`, `serial` | Last good scan | read inside |
| `name`, `maker`, `model`, `port_open`, `certificate` | Searches | said |
| `last_seen`, `last_checked`, `added` in days | The console | trusted |
| `all`, `any`, `none` | Combination | the weakest one in it |

Texts are compared whole, by list, or with `*` at the end or the beginning. No regular expression, no script, no formula. At most 500 rules with 20 conditions each.

| Step | What a person sees |
| --- | --- |
| Write | A form with one line for each condition. The page says at once what the rule is worth: "The device itself decides about this tag. Nothing that opens can hang on it" |
| **Try** | "Fits 38 of 512 devices. 36 have the tag already, 2 are new, 5 would lose it". Each with the reason it fits or the condition that fails. "Not known" is an answer of its own: a device whose packages were never read does not count as "has no nginx" |
| Effect | The preview of 2.8 for everything that hangs on the tag |
| Save | For a tag with something protected: `admin` |
| Later | Runs after each search, scan, import and change of a device. History of the rule: "24 December: 2 added, 1 left" |

### 4.4 Protected tags

Nobody marks them. The console knows what hangs on a tag and derives it.

| Hangs on the tag | Who may set or take it | From which source |
| --- | --- | --- |
| Nothing, or a view, a group in a report | operator | all |
| Policy that only makes something safer, areas C, D, F | operator | all |
| Policy of risk 1 or 2 | the role of 1.1 | trusted, read inside |
| **Way in, key, risk 3** | admin | trusted |
| **Exception** (`accept.by_tag`) | whoever may make exceptions, and the preview names the findings | trusted. A new device under the tag shows "7 findings came under the exception ..." in the inbox |
| **Right of a team** (`team_tags`), recipient of alerts or reports | admin | trusted |
| Schedule that logs in | operator | trusted, read inside |

| Case | What happens |
| --- | --- |
| Somebody hangs a key on a tag that a rule sets from open ports | Refused, with the reason and the condition that is too weak |
| A rule for a protected tag is changed so that it reads what the device says | Refused |
| A list or the API wants to set a protected tag | Waits in the inbox for a person of that role, unless the admin trusts this list for this key |
| A person takes off a tag on which a key hangs | Preview: "web-07 will no longer be logged in to" |
| The last thing that opened is gone | The tag is free again |

Clouds have the same trap: AWS lets a policy decide by the tag of a resource [C https://docs.aws.amazon.com/IAM/latest/UserGuide/access_iam-tags.html], so whoever may set the tag decides. The guard has to stand at the setting of the tag, as here.

### 4.5 Groups and views

| | Tag with a rule (group) | Saved view |
| --- | --- | --- |
| For | Doing: policies, schedules, exceptions, reports, teams | Looking |
| Changes when | A rule run, a person | Each time it is opened |
| Has a history | Yes, who was in it on which day | No |
| Can carry a right | Under 4.4 | Never |

### 4.6 Keeping it tidy

| Tool | What it does |
| --- | --- |
| Page of tags | Each key and value with devices, sources, what hangs on it, last change |
| Unused | On no device, or nothing hangs on it for 180 days |
| Nearly the same | `env:prod`, `env:production`, `enviroment:prod`: suggestion to merge |
| Merge, rename | One change through the preview, in **all** places: devices, rules, policies, schedules, exceptions, teams, plans, saved views. Today a tag stands as text in at least four of them [R `machine_tags`, `schedules.tags_json`, `exceptions.tag`, `team_tags`], so a table `tags` with ids comes first |
| Delete | Refused while something hangs on it, with the list |
| Limits | 2,000 different values with something hanging on them, 500 rules, 50 per device. A list that brings 10,000 values (instance ids) is stopped and asks which keys are wanted |
| End | A tag by hand can have one: "migration until 1 March" |
| Case of two in one key | List "Two values for a key that has one" |

## 5. In the console

### 5.1 Few choices first

| Rule | How |
| --- | --- |
| Six choices, then the rest | How gently. How often checked. When never. Which login. What happens to a new device. Who is told. Each is a sentence with one field. "All 127 functions" is one link below them |
| A choice in words, not a value | "Gently: one question at a time, safe for old devices", not `care.level=careful`. The id stands small beside it on the page of all functions, in the log and in the file |
| Started right | The defaults are a complete policy. Who chooses nothing has a careful scanner that finds its machines and logs in only where a person has given a key |
| One place for one thing | Everything about a network is changed on the page of the network, everything about a device on the device. The page says which policy it writes into |
| No dead ends | "Locked by House rules" names the person who set it, and offers "Ask for a change", like the question about a date or an owner on `console-next` |
| Differences, not lists | Every page of rules opens with what differs from the built-in values |
| No JavaScript needed | Forms, `details`, addresses with the state in them, as in the contract |

### 5.2 Where it stands in the frame of CONSOLE_NEXT N1

No new entry in the navigation.

| Entry | New there |
| --- | --- |
| Head of each page | **Stop**, for operators. Opens a small page: this device, this network, everything, with a reason. A bar when something is stopped |
| Machines | Tabs: All, **Inbox** (with its number), **Networks**, **Tags**, Access |
| One machine | Tab Settings becomes "Rules here" (2.7). Buttons: **Gentler**, **Pause**, **Leave alone**, **Write everything down for 24 h**. Each asks reason and time and nothing else |
| Scans | Tabs: All, Plans, Log. At a machine that was left out: "Why" (section 6) |
| Settings | **Rules**: policies, functions, versions, import and export |
| Activity | A line for each change of the rules, with the number of devices, and one when a change for a time ends |
| Start views | Security: "3 new devices", "2 questions", "31 devices are checked less since yesterday". My work: only the own devices. Audit: changes of rules in the period, exclusions with their age |

### 5.3 Pages

**Networks**, the page where a new customer begins:

```
Networks                                                                      [Add a network]   [Import a list]

office     10.10.0.0/16      IT operations   Normal       412 devices   6 new   3 not checked   searched today 02:14
plant-2    10.60.0.0/20      Production      Lists only    57 devices   0 new   nothing is ever sent there
dmz        192.0.2.0/26      Nobody yet      Gently        11 devices   2 new                   never searched     > finish

Seen, and in no network of this list: 10.99.4.0/24, 4 addresses, named by the router fw-01                 > look
```

**Add a network**, one page, four questions:

```
Which addresses?      [10.20.0.0/22          ]   1,022 addresses. About 9 minutes for a search.   [estimate from the real rate]
What stands there?    (o) I do not know, or a mixture            gently
                      ( ) Servers and computers                  normal
                      ( ) Machines of a factory, a building, a hospital    only lists, nothing is sent
Who is responsible?   [Team              v]
New devices           (o) Ask me   ( ) Take them in by a rule   ( ) Only count them

[Save, and search tonight]   [Save]         More: excluded addresses, methods, hours, firewall, engine
```

**Inbox**

```
Inbox  9                                    [Devices 6]  [Questions 2]  [New functions 1]

38 printers, Brother and HP, office                     found today 02:14          [Take in all]  [Look]  [Ignore]
10.10.4.77   says "nas-old", SSH, Debian 11             looks like nas-old, removed on 3 November
             [Take in]   [It is nas-old, back again]   [Ignore]   [Leave alone]
web-07       two keys: provaset-jump (Jump hosts), provaset-prod (Production). None is used until you choose.
             [provaset-jump]   [provaset-prod]
```

**A policy**, before it is saved:

```
Jump hosts                                                                    for tag role:jump-host, 9 devices
How gently [Gently v]  [x] Locked for everything narrower
Login      [provaset-jump v]
+ Add a function  [search: "environment"                 ]   fact.environment   Variables of processes   on, off

What changes when you save
  Opens     9 devices get a login. 2 have no approved host key yet and wait for you.
  Less seen 9 devices: variables of processes. 1 open finding will say "not checked".
  Nothing   1 device has a value of its own.
Reason [                                              ]                       [Save]  [Save for a time]  [Cancel]
```

### 5.4 Words

| Say | Not | Say | Not |
| --- | --- | --- | --- |
| Rules, "rules here" | Policy engine, effective policy | Gently, normal, only lists | Care level, profile |
| Checked at least every 7 days | max_age | Leave alone | Exclusion object |
| "Counts", "does not count, because" | Precedence, override, merge | For a time, until | TTL, expiry |
| "The device says so itself" | Untrusted attribute | Opens, less seen | Risk score of a change |
| New device, take in | Onboarding, provisioning | "Two answers, you decide" | Conflict resolution |

## 6. What is written down, and where to read why

### 6.1 The kinds

| Kind | Holds | Level, kept | Read by |
| --- | --- | --- | --- |
| **Audit log** | Who changed which rule, network, tag, exclusion or Stop, old and new value, reason, number of devices | Always, 400 days | admin, auditor |
| **Versions of the rules** | The complete rules of each moment | Always, as long as the audit log | operator |
| **Work order** | All values for one device and scan, with the policy that gave each | Always, by SHA-256, as long as the report of the scan. About 1.2 KB for each different one [M] | viewer the reasons, operator all |
| **Decision lines** | Why something was done or not done (6.2) | `log.decisions`. Changes and gaps by default | operator |
| **Contacts** | Every packet with a purpose: time, address, port, question, result | `log.contacts`, on, with the search. The journal exists on `platforms` [R `sweep.Contact`] | operator |
| **Log of a scan** | Connection, commands, facts, decisions about flaws | `log.level`, `audiences.md` 3.5 | as there |
| **Log of the console** | Its own faults | Last 2,000 lines | admin |

### 6.2 The decision line

It goes into the log of CONSOLE_NEXT N8 as stage `plan`, with the same fields (`audiences.md` 3.4) and three new ones: `fn`, `rule`, `policy`.

```json
{"n":2,"t":1,"st":"plan","ev":"order","res":"ok","sha":"7c1e09b2","rules":41}
{"n":3,"t":1,"st":"plan","ev":"rule","fn":"fact.environment","res":"not_done","why":"denied_by_rule","policy":"Jump hosts","from":"tag role:jump-host","asked":["CVE-2024-6387"]}
{"n":4,"t":1,"st":"plan","ev":"rule","fn":"login.credential","res":"not_done","why":"only_said","from":"tag role:jump-host"}
{"n":9,"t":2210,"st":"read","ev":"rule","fn":"care.wait_when_busy","res":"later","why":"busy","ms":60000}
```

| Level | Writes | Size |
| --- | --- | --- |
| `changes and gaps` | The hash of the work order, what was asked for and not done, what was done less or later, what a rule changed since the last scan | 1 to 10 lines for each device and scan [A] |
| `every decision` | One line for each of the 127 functions that this scan could have used | About 127 lines, 2 KB packed [A]. For a search of a fault |

**One closed list of reasons.** Each has one sentence for people and a link to the place where it can be changed.

| `why` | Sentence | Change it at |
| --- | --- | --- |
| `denied_by_rule` | "Switched off by *Jump hosts* for tag role:jump-host" | Policy |
| `locked` | "*Office* wants normal. *House rules* has locked it at gently" | Policy above |
| `only_said` | "Only the device says that it is a jump host. That opens nothing" | Set the tag by hand |
| `undecided` | "Two keys, nobody has decided" | Inbox |
| `lists_only` | "plant-2 is lists only. Nothing is sent there" | Network |
| `not_listed`, `excluded` | "The address is in no network", "excluded since 3 May by J. Hale: safety controller" | Network |
| `outside_file` | "The configuration file does not allow this network" | The person with the server |
| `built_in` | "Provaset never does this" with the line of 1.2 | nowhere |
| `stopped`, `paused` | "Everything is stopped since 14:02" | Stop |
| `not_now` | "Not on work days from 08:00 to 18:00. Next possible time: today 18:00" | Hours |
| `busy`, `neighbour_busy` | "Load 7.9 on 4 processors, tried again in one minute", "web-01 on the same host is being scanned" | Care |
| `budget` | "60 s of processor time are used up. Not finished: 3 parts" | Care |
| `no_identity`, `identity_changed` | "The host key was never approved" | Host keys |
| `no_key`, `key_not_here` | "No key was chosen", "the key provaset-prod may be used in office only" | Keys |
| `not_built` | "Provaset can not do this in this version" | |
| `not_needed` | "Nothing on this device asks for it". Grey, no problem | |

**Not needed, not allowed, not possible and not known are four different answers.** A page never mixes them, and only the first is good news.

### 6.3 Where a person reads it

| Question | Page |
| --- | --- |
| Why was web-07 not scanned last night? | `/machines/{id}/why-not?scan=`, from the list of scans, the machine and "Not checked". It names the first gate that said no, and what else would have said no after it |
| Why was this fact not read? | The finding, at the step that says unknown, with the policy |
| Why did the scanner do that? | The log line has the function, the function leads to "Rules here" |
| Who switched this on, when? | The function at "Rules here", then the version |
| What did the scanner send to this address? | Contacts, by address and day. The answer for the colleague who calls because of his firewall log |
| Where do we look less since last month? | Rules, compare two versions, "less seen" |
| What is never looked at, and by whose decision? | *Coverage* report: switched off by rules, excluded, lists only, ignored, each with person, reason and age |

### 6.4 Alerts by default

| Event | Default | Event | Default |
| --- | --- | --- | --- |
| New known exploited finding | at once | Login failed, read less well | daily |
| New exposed finding | daily | Machine not reachable | daily |
| Host key changed | at once | Exception ends soon | daily |
| Scan failed as a whole, content stale | at once | Schedule cut short | daily |
| **Less is checked because a rule was changed** | at once | **New devices** | daily |
| **Stop was pressed, and lifted** | at once | **A question waits for 3 days** | daily |
| **A network fell silent and was left alone** | at once | **A change for a time ends** | to its person |
| Report ready, report failed | to its person, at once | Tasks and mentions (`console-next`) | as there |

Bold: new. Today a destination chooses events for everything [R `Destination.Events`]. A policy chooses the event for its devices, and the destination stays an object of its own that only an admin makes.

## 7. How it is built

| Part | What |
| --- | --- |
| `internal/policy`, new | Catalogue as Go data, file format, resolver, reasons, difference of two versions. Pure functions, imports only `internal/model`. The resolver of the prototype has 330 lines [M] |
| `console/core` | `Rules`, `Networks`, `Tags`, `Inbox` as services with roles, and `WorkOrder(machine, way, time)` |
| `console/store` | Tables below, `machine_tags` moves into `tags` and `tag_sources` |
| `internal/scan` | `Options.Allow`, `Options.Order` (hash and values that the report names). The command line reads the same file with `--rules file.yaml`, so one scanner without a console obeys the same rules |
| Gates | 1.4 |

```sql
CREATE TABLE rule_versions (   -- all policies, networks and tag rules of a moment. Only added, by trigger
    version INTEGER PRIMARY KEY AUTOINCREMENT, contents BLOB NOT NULL, sha256 TEXT NOT NULL,
    by_actor TEXT NOT NULL, at INTEGER NOT NULL, reason TEXT NOT NULL, preview_sha256 TEXT NOT NULL, summary_json TEXT NOT NULL ) STRICT;
CREATE TABLE rule_drafts (     -- waits for a second person, or came through the API
    id TEXT PRIMARY KEY, base INTEGER NOT NULL, contents BLOB NOT NULL, by_actor TEXT NOT NULL, at INTEGER NOT NULL, ends_at INTEGER NOT NULL ) STRICT;
CREATE TABLE work_orders ( sha256 TEXT PRIMARY KEY, contents BLOB NOT NULL ) STRICT;   -- scan_targets.work_order points here
CREATE TABLE stops (           -- empty most of the time, read before every start and by the dialer
    id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('stop','pause')), place TEXT NOT NULL, reason TEXT NOT NULL,
    by_actor TEXT NOT NULL, at INTEGER NOT NULL, ends_at INTEGER NOT NULL DEFAULT 0, lifted_at INTEGER NOT NULL DEFAULT 0, lifted_by TEXT NOT NULL DEFAULT '' ) STRICT;
CREATE TABLE tags ( seq INTEGER PRIMARY KEY, key TEXT NOT NULL COLLATE NOCASE, value TEXT NOT NULL COLLATE NOCASE, UNIQUE (key, value) ) STRICT;
CREATE TABLE tag_sources (     -- a device has the tag while a line without veto is left and none with it
    device INTEGER NOT NULL, tag INTEGER NOT NULL REFERENCES tags(seq), source TEXT NOT NULL,   -- hand, rule:<id>, seen, list:<id>, import, api
    word TEXT NOT NULL CHECK (word IN ('trusted','read','said')), veto INTEGER NOT NULL DEFAULT 0, because TEXT NOT NULL,
    by_actor TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL, ends_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (device, tag, source) ) STRICT, WITHOUT ROWID;
CREATE TABLE inbox (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('device','question','function','draft')), object TEXT NOT NULL,
    group_key TEXT NOT NULL, at INTEGER NOT NULL, decided_at INTEGER NOT NULL DEFAULT 0, decided_by TEXT NOT NULL DEFAULT '', decision TEXT NOT NULL DEFAULT '' ) STRICT;
```

A version holds everything in one document, because undo, comparison and "what applied then" need exactly that. 60 policies are some 10 KB packed [A], so 1,000 versions are 10 MB.

## 8. Situations

Form of S7. "Test" is what a build of this part has to show.

| # | Situation | Noticed by | What happens | The console says | Test |
| --- | --- | --- | --- | --- | --- |
| 1 | Two tags, two care levels | Resolver | The safer counts | Both, and which counts | Property test (0.1) |
| 2 | Two tags, two keys | Resolver | No key, no login | Question in the inbox | One login attempt: none |
| 3 | Device calls itself something to get in | Word of the source | Nothing opens | "Says so itself" | Fake device with the name of a jump host |
| 4 | Device calls itself a printer to be left alone | The same | Asked more gently from outside. Login, checks and plans stay | "Kind changed from server (read) to printer (said)" as a question | Server with a printer's greeting |
| 5 | Rule takes in half a network by mistake | Limit of 3.3 | All wait | One line in the inbox | 300 fake devices |
| 6 | Policy switches off what found a flaw | Preview, then the scan | Finding stays open, "not checked" | "Switched off by ..." and an alert | Finding open before and after |
| 7 | Tag taken off, an exception hung on it | Preview | Findings come back to the open list [R `EndOutOfScope`] | Number and names before saving | Count before and after |
| 8 | Console was down when a change for a time ended | Clock at the next look | The old value holds | "Ended at 08:00, as planned" | Clock moved |
| 9 | Rules change while a scan runs | Work order | The scan ends with its order. The next takes the new one. Stop is the exception | Version of the rules at the scan | Change in the middle |
| 10 | The file allows less than a policy | Dialer | Refused | "The configuration file does not allow it" | Network in a policy and not in the file |
| 11 | All forbidden hours together leave no time | Preview, and daily | Nothing is scanned | "web-03 can never be scanned: no hour is left", counted as not checked | Two tags with day and night |
| 12 | Address gets another device | Identity | New device, nothing is taken over | Both, with dates | PL 2.1 generator |
| 13 | A join would hand over a key | Join | Waits | Question | Two views, one with a protected tag |
| 14 | A list can not be read, or is suddenly half as long | Source | Tags and devices stay. Nothing becomes "gone" | "vCenter not read since Tuesday" | Empty answer, cut answer |
| 15 | Somebody locks everything by mistake, or an admin locks himself out of a change | Preview | Undo needs the same role as the change. The command line has `provaset console rules undo`, as it has a reset of the password today | | Undo of a lock |
| 16 | Import from a newer or older version | Format, names of functions | Refused with the list | "3 functions are not in this version" | Both ways |
| 17 | Work order without a policy file, damaged file, empty database | Resolver | Built-in values, which are careful. No start with a file that can not be read | At the start of the console | Cut file |
| 18 | 10,000 new devices at once | Inbox | Grouped, page loads in under 300 ms | "9,400 devices in 12 groups" | Size test |

## 9. Order of work

Sizes are agent days in the sense of PL 5, plus or minus half [A].

| # | Part | Size | Useful without the next one because | Needs |
| --- | --- | --- | --- | --- |
| 1 | Version 1 (below) | 0.5 | | |
| 2 | `internal/policy` with catalogue, resolver, file, reasons, `--rules` for the command line | 1.5 | A scanner without a console obeys a file | |
| 3 | Gates 1.4 for what exists: facts, checks, ways, hours, order of the queue. Work orders in the store | 2 | Everything can be switched by file | 2 |
| 4 | Page "Rules here", policies, versions, preview, undo | 2 | | 3, pages of `console-next` |
| 5 | Tags with sources, protected tags, rules with a trial, merge and rename | 2 | | 2. Before any rule sets a tag |
| 6 | Networks as objects, lists only in the dialer, inbox, exclusions | 2 | | Search of `platforms` (stage 3), assets (stage 4) |
| 7 | Decision lines, "why not scanned", contacts | 1 | | Tracer of CONSOLE_NEXT N8 |
| 8 | API, drafts, second person | 1 | | 4 |
| 9 | Trusted lists as a source of tags | with stages 28 to 30 of PL | | 5 |

### 9.1 What version 1 should take

| # | Change | Why now | Size |
| --- | --- | --- | --- |
| 1 | **Stop everything** and go on: one row in `settings`, read by `engine.next`, the schedules, the search, the host key worker and the three direct reads. Running scans are cancelled as today | The first question of the person whose network it is | Small |
| 2 | Port 2222 out of the default list, name "EtherNet/IP or SSH" | Can touch a controller | Two lines and texts |
| 3 | Mix the order of machines when a scan is queued | Neighbours by name are often neighbours on one host | One line and a test. The report keeps its order |
| 4 | Audit entries of a machine with old and new value | Undo and "who changed it" later | One line and its texts |
| 5 | Refuse new tags that begin with `seen:`, and tags that begin or end with a colon | Else old tags stand in the way of 4.1 | One line |
| 6 | At a bulk change of tags, say how many findings come under or leave an exception | The one place where a tag decides about risk today | Small. The counts exist |
| 7 | No new switches per machine in version 1 | A second system beside this one would have to be moved later | Nothing |

## 10. Open

| # | Question | Recommendation | Who |
| --- | --- | --- | --- |
| 1 | May a person of the owner team pause a scan of the own devices? | Yes, 24 hours. Without it people block the scanner at the firewall, and nobody sees it | Product owner |
| 2 | Second person for serious changes on by default? | Off, and offered when the second admin is made | Product owner |
| 3 | Check again by itself after "installed" (`after.fixed`)? | Yes, in the allowed hours. It is one ordinary scan | Product owner |
| 4 | Order "kind, then tag" | As here. A reviewer who builds with it should object before part 2 is done | Team |
| 5 | Is 50 new devices the right number for holding back a rule? | After the first large test of PL 5.1 | Test |
| 6 | Rights of people by tag ("sees only unit payments") | Not here. It needs a check in every query. The guard of 4.4 is made so that it can come | Product owner |

**Not verified.** No scan ran for this file. The resolver ran with invented devices and policies only. How long a preview takes with a real database around it is not known: the 2 to 3 s are for the rules alone, counting findings and exceptions comes on top. The four questions of the network form were not tried with a person. The numbers in the pictures of section 5 are invented.
