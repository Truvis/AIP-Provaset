# Scale, care and control

The binding design for how Provaset scans: how many checks it carries, what a scan may cost a device, what happens in every situation, who decides which function is used where, and how all of it is tested. Written on 2026-12-25.

Section 0 is for the owner and needs no technical knowledge. Everything after it is for the people and agents who build. The reasons, more measurements and all sources stand in `docs/research/control/scale.md`, `care.md` and `control.md`, cited as SC, CA and CO with their section. **Where this file and one of those three disagree, this file counts.** The list of situations is `docs/situations.yaml`.

## 0. For the owner

**What you asked for**

| You asked | The answer |
| --- | --- |
| Hundreds of thousands of checks | We have them in sight. 74,342 flaws are checked today by comparing versions, and that already runs fast. Checks that also look at a setting do not scale yet: 100,000 of them would need about a minute of work for each device. The way out is designed and was tried in a sketch: 500,000 such checks then take 0.2 seconds for a large server. It is built in stages 5 and 12 to 14 below |
| No load peaks, no trouble | A normal scan is small: one login, about 55 short questions, 0.3 seconds of work for the machine. We found eight faults around it and repair the harmful ones before you install. After that the scanner rests after each question, looks first whether a machine is busy, and never touches two halves of a pair at once |
| An answer for every situation | 267 situations are written down, each with what the scanner does, what the page says and what you can do. 93 work today, 60 in part, 95 are not built, and 19 belong to devices that we can not read yet or can not be noticed by anybody. A test reads the list, so nothing can be forgotten in silence |
| Control over everything | 127 functions, each with a safe value, can be set for the whole organisation, a network, a kind of device, a tag or one device. Every page can answer "what applies here, and why". You see the effect of a change before you save it |
| Control over how devices are found and tagged | Each network has an owner, a level of care and its own allowed ways to search. New devices wait for you on one page. Each tag says who or what set it, and a rule for tags can be tried before it counts |
| As much detail as possible | Each scan can tell which commands it sent, what they cost the machine, what a rule switched off, and why something was not done. "Not needed", "not allowed", "not possible" and "not known" are four different answers |

**What you get before you install version 1** (one day of work, section 10):

1. A **Stop** button for everything, which holds until a person lifts it.
2. A machine whose connection breaks in the middle counts as "not checked". Before, it counted as checked.
3. When the night is too short, the machines that waited longest come first. Before, the same ones were left out every night.
4. The scanner rests between two questions, and asks a server with many programs a fraction of the questions.
5. The search no longer knocks on a port that machine controls use, and a switch never gets a Linux command.
6. A slow line no longer loses the list of installed programs.

**Advice for the first days.** Begin with five machines of which none is a firewall, a domain controller or a device in a factory. Then one plan at night for up to 50. The parts that look first whether a machine is busy and come back later are in stage 2 and 3, not in version 1.

**What only you can decide**

| # | Question | Our advice | Until you answer |
| --- | --- | --- | --- |
| 1 | Our checks prove themselves with small tests. May that happen once, when we publish them, and not again on every scanner? It is needed above about 10,000 checks with a condition | Yes, with a signature on the result, and a button "prove it again here" | Tests run on every scanner, as today |
| 2 | Nobody can read 100,000 checks. Is it enough to read 299 at random from each group of similar ones, when these checks may never say "safe"? | Yes. Everything that is attacked today, critical, or can say "not exposed" is still read one by one | Every check with a condition is read |
| 3 | May the administrator of a machine keep us away with a small file on it, for up to 7 days? It shows as "not checked" | Yes. Otherwise people block us at the firewall and nobody sees it | Not built |
| 4 | May a team pause scans of its own machines for up to 24 hours? | Yes | Only an operator can |
| 5 | Must a second person agree to serious changes? | Not by default. Offer it when there are two admins | Off |
| 6 | When somebody says "installed", may we check again by ourselves, inside the allowed hours? | Yes | A button |
| 7 | An operator could no longer switch a machine off for good, or give any key to any machine, without an admin | Yes | As today |

**What we can not promise.** That no device ever fails when somebody connects to it: some do. That a machine which was taken over tells the truth. That every number in section 5 is right: they are first values, and the first large test on real machines corrects them.

## 1. What is true today

Marks: **[M]** measured for this file, **[E]** measured earlier in this repository (mostly SC and CA), **[R]** read in the code of `console-final`, **[X]** calculated, **[A]** assumed, **[D]** or no mark: decided here. Times are processor time of one core on the build machine (4 cores, load 14 to 56). They compare things and promise nothing for another machine.

### 1.1 Numbers to build on

| What | Result | Mark |
| --- | --- | --- |
| Version rows | 2.6 million rows, 74,342 flaws. Load 1.2 s and 118 MB. One device 2 to 540 ms | E |
| One check with a condition | 10.5 ms and 0.31 MB at a start with `--content`, 0.6 ms and 0.13 MB with `--state` | E |
| The same for each device that does **not** have the software | 0.37 ms, in the console 0.53 ms. At 100,000 checks that is 53 s for each device | E, X |
| Signed index | Refused above 26,000 to 31,700 entries. Three more limits are reached in silence (SC 2) | E |
| Checks as rows, sketch | 500,000: 20 MB on disk, 56 MB memory, 0.2 s for a server with 512 packages | E |
| Database, 5,000 devices | About 23 GB as stored today. 47 MB in a sketch that stores findings by installed build, without history | X, E |
| One scan over SSH, Debian 12, 14 checks with a condition | 1 login, 55 commands, 0.27 s on the device, 0.05 MB received, 0.2 MB sent | E |
| One scan over SSH today, Debian 12 with six servers, 368 flaws (2027-01-02) | 1 login, 156 commands, 1.0 s on the device, 0.64 MB received. With 800 processes more 378 commands, 3.4 s and 8.6 MB, which is above `careful` in 5.1 (LIMITS 7.4d) | M |
| The same with 304 and 1,005 processes | 370 commands and 1.9 s. About 1,070 and 5.1 s. **Repaired (10.7):** 14 commands in the place of 300 | E, X, M |
| Connection cut, or device silent, in the middle | Exit code 0, no error, "checked". A silent device holds its place for 12.5 minutes. **Repaired (10.1):** an error, and 35 s | E, M |
| Newer OpenSSH (9.9) after 21 host key fetches in a row | Refuses us for at least 16 s, also with the right key | E |
| Answer "what applies here and why" for 10,000 devices and 313 rules | 1 to 1.3 s. A preview is two of them | E |

### 1.2 The simulated fleet, tried

A sketch of section 8.2: the real scanner of this branch against SSH devices that live in the same process, with invented time (`testing/synctest` of the Go library). No container, no socket. [M]

| Run | Result |
| --- | --- |
| 500 devices, 133 commands each | 13 to 17 s of processor time, 26 to 34 ms for each scan, 77 MB of memory. Every device got the same number of commands and bytes, to the byte |
| 100 devices that cut the connection after 20 KB | **0 failed, 700 answers "version unknown": all count as checked.** Found in 0.3 s |
| 100 devices that go silent | The same. 13 minutes of invented time in 0.3 s |
| 4 devices with 3,510 packages over 1 Mbit/s | **0 failed, 28 of 28 answers "version unknown"** |
| `stat` says "cannot access" in the place of "cannot statx" | 192 commands in the place of 133, the same answers, and nothing notices |
| 1,000 processes on a device without `ps` | 3,178 commands |
| Database of the console in the same invented time | 1,000 transactions in 8 hours 20 of invented time, 0.23 s |
| **Trial of repairs 1, 2, 3 and 7 of section 10** (134 changed lines, not committed) | Cut and silent: 100 of 100 failed with the reason. Slow line: every answer there. 300 processes: 288 commands fewer. Rest: a scan of 0.7 s takes 2.2 s, with the same number of commands |

**A trap for the builder.** The library for SSH holds a lock while it writes. A simulated line that sleeps inside `Write` stops the invented time for ever. Delay and speed belong into a goroutine of the simulated line.

## 2. Decisions

S1 to S10 keep their numbers from the first version of this file. Corrected ones say so.

| # | Subject | Decision |
| --- | --- | --- |
| S1 | A check costs only where it applies | An index by software name decides first. Keys are the names on the device, programs found on it, the kernel, the bucket `always`, **and all earlier findings** (corrected). The release is no part of it, because a build can come from another one. 50 checks that were not chosen are evaluated in full in each scan, at random |
| S2 | Data before code | A check is a row: shape, parameters, keys (7.2). A shape is one expression that is compiled once, and **a parameter is never a part of an expression**. Logic, texts, proof and version rows are separate files. Where the tests run: question 1 of section 0 |
| S3 | Ask once | A fact is read once in a scan. The number of commands follows the closed list of programs and settings, **not the number of checks and not the number of processes** (corrected: today it grows with the processes, and the access check asks for everything) |
| S4 | Budget for each device | Processor time, commands, bytes, elapsed time, connections (5.1). When one is used up the scan ends. **What was read as a whole counts, first of all the package list. The rest is "not known"**. Built for the elapsed time: nothing new is read in its last fifth, and what was read counts. The other budgets are not built |
| S5 | Spread | Devices that share a host, a cluster, storage, a site or a directory server have a limit as a group. Starts are spread over the window. No order by name (corrected: that is the order today) |
| S6 | Fallbacks are a written ladder | Section 6. A step down only when a way **does not exist**. Never because a device is busy or silent, never after a refused login or a changed identity |
| S7 | One list of situations | `docs/situations.yaml`. Its id stands in the log, on the page and in the test |
| S8 | Rules | One catalogue of functions, five places from wide to narrow: organisation, network, kind, tag, device (corrected order). Section 4 |
| S9 | Tags | Each tag has its sources. What the device says about itself can make us gentler and nothing else (corrected: without this limit a tag from a search could open a login). A tag is protected by what hangs on it |
| S10 | Stop | One flag, stored, read where connections are opened. **Stop empties the queue, Pause keeps it** (5.6) |
| S11 | Rest follows work | After each command the scanner rests for a multiple of the time the command took. This is the one mechanism that is always on |
| S12 | One place for care | Rest, budget, answer time, stop and the log of commands hang on the function that sends one command (`run`), **not** on a wrapper around `Transport` (3.1, no. 5) |
| S13 | Longest wait first | The queue takes the device whose last **try** is longest ago, then by chance |
| S14 | Facts are kept | New content is answered from them without touching a device. It never says "fixed" and never makes an answer worse only because facts grew old |
| S15 | Findings by build | Version findings are stored for an installed build, with since and until. Rows of their own only for checks with a condition and for what a person has touched |
| S16 | Off is never quiet | What a rule switches off is "not known, switched off by ...", no finding closes, and an alert says that less is checked |
| S17 | Frozen work order | Each scan carries the result of all rules for its device, stored once for each different content. The preview is made by the same code |
| S18 | Trial before all | What touches devices in a new way goes to one device of each kind, then to 5%, then to all (8.6). What only judges stored facts has a brake in its place |
| S19 | The build fails when a scan gets heavier | A ledger names the commands and bytes of recorded devices. A change that needs more has to change the ledger and say why (8.4) |
| S20 | Count flaws | Never files, never rows. The console names the flaws that can be answered, and beside it those with a condition |
| S21 | SQLite stays | Up to 5,000 devices. PostgreSQL for two writers or for failover, never because of the number of checks |
| S22 | Nothing waits in memory | A device that has to come back is a line in the queue with a time, never a sleeping worker |

## 3. Contradictions, settled

### 3.1 Between the files

| # | Subject | Who says what | Counts | Reason |
| --- | --- | --- | --- | --- |
| 1 | Two rules want different care | CA 2.1: the gentler one always. CO 2.2: the narrower place, and the gentler one only at the same place | **The narrower place**, as for every function. The console **locks** the gentle value of a new network until a person says what stands there, and `lists-only` is always locked | One rule for 127 functions. Without the lock the ready-made rule "Servers: normal" would undo the care for a new network |
| 2 | Word for the first level | `gentle`, `careful`, "Gently" | `careful` in files, code and log. "Gently" on pages. `lists-only` with a hyphen, as in `sweep.Profile` | It is in the code of `platforms` already |
| 3 | Number of levels | CO: 3. CA: 4 | Four. `thorough` only for a named device or a trial network, by an admin, at most 24 hours | A test system needs it, and nobody may forget it |
| 4 | How long is a new network treated gently? | CA and CO: 14 days | **Until it is proven.** After one complete search and one good scan without a device that fell silent, the console offers "normal" with one click | A customer with 10 machines should not wait two weeks, and one with a fragile network should not be let go by a date |
| 5 | Where does the meter go? | CA 2.9: a `Transport` around the others | On `run`, below `remoteFS`, in `internal/collect/ssh.go` and `docker.go` | The collectors ask the transport for more abilities (`bulkReader`, `processBulk`, `cappedRunner`) [R]. A wrapper hides them, and every batch falls apart into single commands. It would also see one "read" where three commands run |
| 6 | Order of the queue | CA 5: longest **unchecked** first. CO 9.1: mix | Longest since the last **try**, then by chance | A machine that is switched off is unchecked for ever. By the last good scan 200 dead machines would come first each night and hold all places for 12 minutes [X] |
| 7 | How long may a stop take? | PLATFORMS 3.7: 5 s. CA 2.8: 1 s, others 5 s | 0.1 s until no new connection, 1 s for this engine, 5 s for all engines | 22 ms were measured for one [E] |
| 8 | After a stop is lifted | CA: the queue goes on. CO: scans are cancelled | The queue is empty. Plans run at their next time. The page offers "Scan the rest" | After an emergency nobody wants 400 machines to start with one click |
| 9 | Commands a gentle scan may send | CA: 150 | 300 | One other word in an answer of `stat` made 192 out of 133 [M]. A limit that ends normal scans would be switched off soon |
| 10 | Port 2222 | CA 2.7: ends the contact like a port of a controller. PLATFORMS 7, no. 16: only by choice | Out of every default list, named "EtherNet/IP or SSH". It does **not** end a contact | Many SSH servers use it. The list that ends a contact is `IndustrialPorts` of `platforms` |
| 11 | "Inbox" | CO: page and table for new devices. CONSOLE_NEXT N9: table `inbox` is "For me" | New devices and open questions stand on the page **To decide**, table `to_decide` | The table exists with another meaning |
| 12 | Facts older than 24 hours | SC 3.5: what runs is then "not known" | True for new answers only. Age alone never changes a finding. After `time.max_age` (7 days) the device is "not checked" | Else a weekly plan would change every finding on the second day |
| 13 | New content first to pilot devices? | CO `check.pilot` 0 days. CA D9: alerts wait | Judging goes everywhere at once with a brake at 20% of the devices. **New questions** go through the trial run | Judging stored facts touches nobody |
| 14 | Second tries | CA: 10 min, 30 min, 1 h, 2 h, and in another place 30 min, 1 h, 2 h | The first list. After a scan that was ended in the middle it begins with 30 min | One list with one exception |
| 15 | A budget is used up | S4 of the first version: "not finished". CA: whole parts count | Whole parts count | A package list that was read is true, whatever failed after it |
| 16 | Rest on a line with a long delay | CA: a multiple of the time of the command | The time of one round trip, measured when the connection was opened, is taken off first (stage 2). Version 1 rests at most 1 s instead | Rest protects the device and not the line |
| 17 | How many devices at once | SC: 8. CA: up to 64. Today: 4 | Default 4. Above 8 only while the process stays under its ceiling of 512 MB | Memory decides, not a number that somebody typed |
| 18 | "All tests on each scanner" | SPEC 7 rule 5. SC 3.4: at the release | SPEC counts until the owner has answered question 1 | It changes a rule of trust |
| 19 | Parameters of a check | Forge writes them into the text of the expression (`{{program}}`). SC G3: never | The **form** of forge (its slots) is the source. For the present file format forge goes on to fill the text. For check rows the expression reads `p.program`. Both must give the same answer on every state of every check | So nothing has to be made again. The wish V4 of SC is met: forge keeps the forms |
| 20 | One page read by a person for each check | DETECTION_ENGINE F15. SC 6.3: by lots | F15 counts until the owner has answered question 2 | |
| 21 | "Check again" goes before everything | CONSOLE 7. CA 2.5: not over a stop, a forbidden hour or a busy device | It asks first at a forbidden hour or a busy device, and never passes a stop | The hours belong to the owner of the device |
| 22 | Two tags that mean two teams | CONSOLE_NEXT: the first one by name. CO: none, and a question | A question, from stage 9 on | A name must not decide about a right |

### 3.2 What has to change elsewhere

The one who builds the stage changes the file in the same commit.

| File | Change | Stage |
| --- | --- | --- |
| `docs/SPEC.md` 4 | Commands `dpkg-query`, `nice`, `timeout`, and one command for the first look | 2 |
| `docs/SPEC.md` 7 | Check rows, blocks, small root, patches. Rule 5 after question 1 | 12 to 15, 17 |
| `docs/CONSOLE.md` 4 | Tables of section 11 | each |
| `docs/CONSOLE.md` 5 | Roles by risk (4.6). Networks and tags as objects | 6, 9, 10 |
| `docs/CONSOLE.md` 7 | Order of the queue, `later`, stop and pause, "check again" (no. 21), a scan that used up its budget | V1, 2, 3 |
| `docs/CONSOLE.md` 13 | Ports of a search | V1 |
| `docs/CONSOLE_API.md` | List of ports, stop, `turn` | V1 |
| `docs/PLATFORMS.md` 3.7 | Points to sections 5.1, 5.2 and 5.6 here for numbers and stop. "Careful" for a new network is a lock | 3 |
| `docs/PLATFORMS.md` 5.1 | Stage 3 (finding devices) uses the dialer and the stop of V1. Stage 4 (assets) gives tags and keys the rule of rule-13. Stages 9 to 14 write their recorded devices into the load ledger | with them |
| `docs/DETECTION_ENGINE.md` F4, F14 | No. 19. A new shape brings its expression in both forms | 14 |
| `docs/DETECTION_ENGINE.md` F13 | A work order names how many commands the new fact costs on the recorded devices | 1 |
| `docs/CONSOLE_NEXT.md` N7 | New events: stop, change of rules, less is checked, a trial stopped, new device | 6, 10, 11 |
| `docs/CONSOLE_NEXT.md` N8 | The tracer hangs on the meter of S12. Each problem line carries `sit`, the id of the situation. Reasons of CO 6.2 join its closed list | 2, 18 |
| `docs/CONSOLE_NEXT.md` N9 | "For me" stays personal. A request of the kind `rule` ("ask for a change"). Teams by tag: no. 22 | 8, 9 |
| `docs/SECURITY.md` 2 | Stop, protected tags, word of the device, proof at the release | 3, 9, 15 |
| `docs/LIMITS.md` 7.5, `docs/COVERAGE.md` 1 no. 9 | One device can take 0.4 to 0.5 s with version rows, not 60 ms | V1 |
| `docs/CONSOLE_GUIDE.md` | Disk for a number of machines, advice for the first days, Stop | V1 |
| `docs/VM_TESTING.md` | Section 8.5 here becomes its part 5.5 | V1, 2, 3 |

## 4. Rules: who decides which function is used where

The catalogue of all 127 functions with values, defaults, risks and places is **CO 1.3**, binding, with the corrections of 3.1. It becomes Go data in `internal/policy`. A switch that is not in the catalogue does not exist. A function without an effect fails a test: for each entry a simulated device is scanned with it on and with it off, and the record of what was sent or stored must differ.

### 4.1 Places

| Place | Example | Note |
| --- | --- | --- |
| Organisation | everything | One. Holds the defaults, written out |
| Network | `office` | An object with ranges and an owner |
| Kind | `server`, `printer` | One for each device. 19 kinds (CO 2.1) |
| Tag | `env:prod` | Several |
| Device | `web-03` | |

Around them stand two rings that no rule can widen: the limits built in (CO 1.2) and the configuration file.

### 4.2 How a value is found

This order is the specification of the resolver. A test plays it on random rules (CO 0.1 did 366,231 comparisons).

```
for one function, one device, one way, one moment:
 1  value = built-in default
 2  for place in organisation, network, kind, tag, device:
 3      answers = what active rules at this place say
 4      drop answers that the word of the source does not allow (4.3)
 5      a rule with an end replaces the others of the SAME place
 6      several answers: the safer one
 7                       a function without a safer side: none, and a question on "To decide"
 8      a wider place has a lock:  safer than the locked value counts, looser becomes the locked value
 9      a wider place says fixed:  this place does not count
10      value = answer
11  functions that add up (forbidden hours, paths, ports): all places together, from the file inwards
12  a person who starts a scan may choose safer values for it, never looser ones
13  what the scanner knows may make it gentler: never read well, busy, fell silent
14  configuration file, then limits built in: they can only take away
15  Stop, Pause
```

Each step writes down who said what, and that list is the page "Rules here".

### 4.3 Whose word counts

| Word | Examples | May bring |
| --- | --- | --- |
| **Trusted** | Set by a person, network of the address, list that an admin marked, approved identity | Everything |
| **Read inside** after an approved login | System, packages, serial number | Everything but ways in, keys, serious risks, exceptions, rights and recipients |
| **Said from outside** | Greeting, DNS and DHCP name, certificate, open port | More care. Never less, and no lock |

A kind or a tag is worth as much as the weakest thing it was made from.

### 4.4 The level of care

| Rule | Value |
| --- | --- |
| Values, from the safe side | `lists-only`, `careful`, `normal`, `thorough` |
| Built in | `careful` |
| `lists-only` | Always a lock, wherever it is set. The dialer refuses every packet. One exception: `ask.industrial`, one device, one hour, a named person |
| New network | `careful`, locked by the console. The form asks what stands there: "servers and computers" makes it `normal` without a lock, "machines of a factory, a building, a hospital" makes it `lists-only`, "I do not know" leaves the lock |
| Kinds that others depend on, and small ones (5.2) | Come as ready-made rules with a lock at `careful`. An admin can take the lock away |
| A device that was never read well | At most `careful`, whatever a rule says |
| `thorough` | Needs an end, at most 24 hours |

### 4.5 Hours

| Function | Meaning | When several apply |
| --- | --- | --- |
| `time.window` | Hours in which plans may start. "Only in its maintenance window" is a window at the device | The narrower place |
| `time.never` | Hours, weekdays and dates with a name ("Year-end closing") in which nothing starts | Adds up, and wins over the window |
| End of a window | Nothing new starts. What runs may end, at most 15 minutes | "Hard end" stops it |
| Time zone | Of the network, not of the console | |
| No hour is left | Said when it is saved and on every day after (rule-11) | |

### 4.6 Who may change what

It follows from the risk in the catalogue, so there is no second list to learn.

| Change | Role | Also |
| --- | --- | --- |
| Safer, for a time | `operator` | Reason when less is checked |
| Safer, for good | `operator`. When less is checked: `admin` | Reason |
| Looser, risk 1, 2, 3 | `operator`, `admin`, `admin` | Reason from 2 on. At 3 the password again, and a second person when that is switched on |
| Locks | `admin` | Reason, password again |
| Pause of the own devices | team of the owner, 24 hours, after question 4 | Reason |
| By an API token | Safer things, Stop, Pause. Everything else becomes a draft for a person | |

Until stage 6 the rights of `docs/CONSOLE.md` section 5 hold.

### 4.7 One file

Format `provaset-control/1`, with networks, keys of tags, rules for tags, and policies. Example and rules: CO 2.9. The same file is import, export, API, and `--rules` of the command line. Names in the place of ids, never a secret, unknown words are errors with their line. The export of a version, imported again, changes nothing.

### 4.8 The catalogue at a glance

| Area | Functions | Examples | Exists today |
| --- | --- | --- | --- |
| A. Ways in | 16 | SSH, agent, SNMPv3, which key, what is tried when a way fails | SSH, web, mounted disk |
| B. What is read inside | 15 | Programs, ports, settings by program, variables of processes, paths nobody may read | All read, none can be switched |
| C. Questions from outside | 12 | Greeting, certificate, web page, old encryption, ports, ports nobody may touch | Web checks. More on `platforms` |
| D. Finding devices | 16 | Lists, ping, connect, how often, how large, what happens to a new device, when it counts as gone | Connect, CSV |
| E. Checks | 14 | By version, with a condition, product groups, checks nobody has read, checks that were stopped, real tests that ask (`tests.ask`), real tests that touch (`tests.touch`) | All on. The two for real tests can be switched (4.8.1) |
| F. Care | 9 | Level, budget, how many at once, groups, look first | Number at once, in the file |
| G. Times | 6 | Plans, windows, forbidden hours, oldest answer that counts | Plans with a window |
| H. When something happens | 8 | New content, flaw now attacked, "installed", new device | By hand |
| I. Log and stored facts | 6 | How much is written, how long it is kept | Nothing. N8 builds it |
| J, K, L. Keeping, reports, alerts | 15 | Retention, names in reports, which event goes where | In part |
| M, N. Attack data, work, exceptions | 12 | Sources, exceptions by tag, longest exception | In part |

Every one can be read by everybody ("Rules here", 4.2) and changed by the role of 4.6. A switch for a single check on a single device is not offered: that is an exception with a reason and an end.

#### 4.8.1 Real tests, the first two functions with a switch

`docs/REAL_TESTS.md` section 4 and 5 is the contract, `internal/policy` the code.

| Function | Without a rule | Risk | Where a rule may stand |
| --- | --- | --- | --- |
| `tests.ask`, an ordinary request as any program makes it | on | 1 | Everywhere. At a kind as soon as something knows the kind of a machine. Until then such a rule is refused |
| `tests.touch`, unusual and harmless input | off | 3 | To switch it on: a network, a tag or a device. Never the organisation and never a kind |

The places and the order are those of 4.1 and 4.2, without the places that do not exist yet. Of two values at one place "off" counts. A tag on which `tests.touch` hangs is a protected one (4.9): an admin sets it and takes it away, with the password. A rule that checks less or risks more needs a reason, and one with an end goes back by itself. On the command line the rules are one file (`examples/rules.yaml`), in the console `GET` and `POST /api/v1/test-rules`, and every change stands in the audit log. **Settings, Detection content, Real tests** lists them all, and an admin switches `tests.touch` on and off there for a tag or a network. The other changes have no page yet. Machine controls, printers and addresses of `lists-only` get neither, whatever a rule says.

Limits beside those of section 5: 24 tests, 60 seconds and 30 commands for a machine, 5 connections to one port and 10 to one address in 10 minutes over all scans, one connection for a step, 64 KB for an answer, 10 seconds for a step, 2 seconds of rest between two connections. The connections count in the same book as `connections_without_login`.

### 4.9 Finding devices, and tags

| Subject | Rule | More |
| --- | --- | --- |
| Network | Name, ranges inside of `allowed_networks`, owner, telephone number for the night, excluded addresses with reason, ways to search, hours, how often, "a firewall is on the way" (yes until somebody says no) | CO 3.2 |
| Address in no network of the list | Nothing is ever sent. "Seen, not listed" with the source | |
| New device | Waits on "To decide": take in, it is this one, ignore, leave alone, not ours. Equal ones are one line. No login and no plan before | CO 3.3 |
| Rule that takes devices in | Only from trusted words, and never approves an identity. Held back above 50 devices or 20% of the network in one search | rule-05 |
| Vanished | `missing` after 3 searches that covered its network, `gone` after 30 days or by a trusted list. Findings are "not checked" and never "fixed" | CO 3.5 |
| Tag | `key:value`. Case does not count. Key 40, value 100 characters, 50 for a device. A key can allow one value only | CO 4.1 |
| Sources of a tag | One line for each: by hand, by rule (and what it saw), by search (`seen:` only), by list, by import. "Not here", said by a person, beats all | CO 4.2 |
| Rule for a tag | Conditions on network, list, kind, system, package, port, age. No script and no regular expression. "Try" shows who gets it, who loses it, and for whom it is not known | CO 4.3 |
| Protected tag | As soon as a login, an exception, a right or a recipient hangs on a tag, only that role and trusted sources may set it. Derived by the console, not marked by hand | CO 4.4 |
| Group | A tag with a rule. Saved views are for looking, tags are for doing | CO 4.5 |

### 4.10 What is written down

| Question | Answer stands in | Kept |
| --- | --- | --- |
| What applied in this scan? | Its work order, with "different today" at each line that changed | As long as the report |
| What did it do on the device? | Log of the scan (N8): three levels, commands, times, facts. New: own cost, rests, step of the ladder | 400 days for steps, 30 for commands |
| Why was something not done? | A decision line with function, rule, place and one word of a closed list (CO 6.2). Changes and gaps always, every decision on request | 30 days |
| Why was this device not scanned? | A page that names the first gate that said no, and what would have said no after it | As above |
| What did we send to this address? | Contacts: time, port, question, answer | As the search |
| Who changed it? | Audit log with old and new value, reason, number of devices | 400 days |
| Where do we look less than last month? | Two versions of the rules, compared | As the versions |

**Not needed, not allowed, not possible and not known are four answers.** No page mixes them, and only the first is good news. A higher level of the log shows more steps and never more secrets.

## 5. Limits

### 5.1 Four levels

This block is the source. A test of stage 2 compares it with the constants in the code.

```yaml
care_levels:
  lists-only: {contact: false}
  careful:
    share_percent: 10          # of the time in which we work. Rest = 9 times the command
    rest_ms: {least: 50, most: 10000}
    device_cpu_s: 2
    commands: 300
    read_mb: 10
    minutes: 15
    unknown_programs: 0        # files of up to 16 MB that are searched for their version
    web_requests: {number: 1, in_s: 2}
    start_when: {load_per_core: 0.7, io_pressure: 10, memory_free_percent: 5, up_minutes: 10}
  normal:
    share_percent: 30          # rest = 2.3 times the command
    rest_ms: {least: 0, most: 5000}
    device_cpu_s: 10
    commands: 1000
    read_mb: 50
    minutes: 15
    unknown_programs: 4
    web_requests: {number: 5, in_s: 1}
    start_when: {load_per_core: 1.5, io_pressure: 25, memory_free_percent: 5, up_minutes: 10}
  thorough:                    # needs an end, at most 24 hours
    share_percent: 100
    rest_ms: {least: 0, most: 0}
    device_cpu_s: 60
    commands: 5000
    read_mb: 400
    minutes: 60
    unknown_programs: 24
    web_requests: {number: 5, in_s: 1}
every_level:
  connections_to_one_device: 1
  logins_in_one_scan: 1
  pause_between_connections_s: 10      # not for a person who waits in front of a page
  connections_without_login: {number: 5, in_minutes: 10}    # one port of an address, whoever asks
  connections_without_login_address: {number: 10, in_minutes: 10}    # all of its ports together: a second scan after a repair can ask the same again
  one_question_s: 15
  package_list: {without_a_byte_s: 15, in_all_minutes: 10}
  time_limits_until_the_scan_ends: 2
  silent_after_contact_s: 60
  second_tries_minutes: [10, 30, 60, 120]
  key_rests_after_refusals: 3
  network_stops_at_silent: {percent: 10, at_least: 5}
```

**Built so far:** a person chooses `careful`, `normal` or `thorough` for a scan and for a plan, on the page as Gentle, Normal and Fast. What changes is the rest after each command over SSH. `careful` rests at most 5 minutes in all and then as `normal`. `thorough` is for a scan that runs once, which is its end. The other limits of this block, and the same for web addresses, Windows and network devices, are not built.

Order inside a scan: system, packages, kernel, running programs, listening ports, settings. So a budget costs settings first and the package list last.

### 5.2 Kinds

| Kind, or what was read inside | Level by default | Lock | At the same time |
| --- | --- | --- | --- |
| Server with 2 cores or more | normal, after its first good scan | no | 4, up to 64 |
| Container host, cluster node | normal | no | 1 for each cluster |
| Database, mail, file server | normal | no | 2, never both halves of a pair |
| Small machine: 1 core or under 1 GB | careful | no | 4 |
| Laptop, PC | careful | no | 10 |
| Hypervisor, storage | careful | no | 1, and not while guests on it are read |
| Domain controller, directory, DNS, DHCP | careful | yes | 1 for each site |
| Firewall, router, switch | careful | yes | 1 for each site, never both halves |
| Management board | careful, 5 questions | yes | 1 for each rack. Always sign out |
| Printer, camera, phone, power supply | careful, 5 questions, no login | yes | 2 for each site. No byte to 9100 and 515 |
| Controller, medical | lists-only | yes | nothing is sent |
| Not known | careful, greeting only | yes | 1 |

### 5.3 Rest, answer time, own cost

| What | How |
| --- | --- |
| Rest | Before the next command, `(100 - share) / share` times the time of the last one. From stage 2 on without one round trip of the line |
| Answer time | Median of the last 9 `stat` and `readlink` against the first 9 and against the last scans of this device |
| Own cost on the device | `utime`, `stime`, `cutime`, `cstime` of the `sshd` process that serves us, in `/proc`. Needs no right. 0.42 s there against 0.43 s in the control group [E]. Read at the start, after every 25 commands and at the end, and shown: "This check cost the machine 0.3 s" |
| Three times its usual cost | A line on the device (sys-23) |
| Priority | `nice -n 19` and `timeout 20` in front of each command where they exist, 2 ms together [E]. The second ends what a dead console leaves behind |

### 5.4 Look, slow down, stop, come back

| State | Entered when | What happens |
| --- | --- | --- |
| Look | First command of every scan: load, pressure, memory, time since start, work on packages | |
| Wait before the start | A mark of `start_when` is passed, or a package manager runs. Once five looks are stored, the usual value of this device counts and not the fixed one | The login ends after one command. Back in the queue with a time |
| Slower | Answer time 3 times the start and at least 200 ms | Rest doubled |
| Stop, come back | Answer time 10 times the start or 5 s. Two time limits in a row. Three commands ended from outside. A budget is used up | Connection closed. Whole parts count |
| Stop, wait for a person | Key refused at three plans. Password or token refused once. Host key changed. Port of a controller. Silent within 60 s after our contact | Left out of plans, and named every day |
| Always busy | Three busy plans in a row | The smallest scan, 8 commands: system and packages |

### 5.5 Groups, order, pace

| Group | Known from | At the same time, careful / normal |
| --- | --- | --- |
| Physical host | List of the hypervisor, or tag `host:` | 1 / 2 |
| Same address, other port | Target | 1, and 10 s between two connections |
| Cluster, pair | Tag `cluster:` | 1, and the next one only after the one before was read well |
| Storage | Tag `storage:` | 4 |
| Site | Network | 2 / 4 |
| Directory server behind the logins | Tag `directory:` or network | 10 logins a minute |
| Virtual machines whose host is not known | Same /24 [A] | 4 |

| Order | Rule |
| --- | --- |
| 1 | A person who waits |
| 2 | Second tries whose time has come |
| 3 | Longest since the last try, by day |
| 4 | Inside one day: open known exploited flaw, reachable from the internet, high importance. **From stage 3 on** |
| 5 | By chance, drawn from the id of the scan, so that it can be explained |

**Pace.** Time left in the window divided by the devices left. When it does not fit, the page says it before the night: "500 machines need about 9 hours at this level. The window has 7". A plan at a full hour begins at a random minute of the first 20. Devices that ran into a time limit last time get at most half of the places.

### 5.6 Stop and Pause

| | Stop | Pause |
| --- | --- | --- |
| For | An emergency | Work that is planned |
| Where | Everything (V1), a network, a tag, a device (stage 3) | The same (stage 3) |
| New connections | None after 0.1 s, whatever asks: scan, access check, host key, search, web check | None |
| Running ones | Closed after 1 s here, 5 s on other engines. An engine without contact to the console stops by itself after 60 s | Go on to their end |
| Queue | Emptied, state "stopped by J. Hale" | Kept |
| End | A person lifts it. Nothing starts at that moment | At its time, at most 30 days |
| Restart, update, restore | Holds | Holds |
| Findings | Stay | Stay |
| Pages, sign-in, reports, alerts, content | Go on | Go on |

The dialer is the one gate. No function opens a connection to a device without it. Mail and webhooks have a dialer of their own and go on. Since the real tests it lets UDP through as well, to the same addresses, under the same stop and with the same list of open connections. Only the question to a name server uses it.

## 6. Situations and ladders

### 6.1 The table

`docs/situations.yaml` has 267 situations: 93 built, 61 in part, 94 open, 18 for platforms that are not built, 1 that nobody can notice. `docs/situations_test.go` fails when a row has no answer, no text for a person (or the reason why there is none), no test and no open mark, names a test that does not exist, or a stage that this file does not have.

| Area | Ids | Examples |
| --- | --- | --- |
| Network, names | `net-`, `name-` | No answer, broken line, slow line, a firewall that counts, a name with three machines |
| Login, rights, shell | `login-`, `right-`, `tool-` | Second factor, expired account, odd shell, a tool that words an answer differently |
| State and size | `sys-`, `size-` | Busy, starting, updating, a hung mount, 6,000 processes, a window that is too short |
| Containers, copies | `guest-`, `same-` | Both halves of a pair, a copied disk, another system behind an approved key |
| Hostile answers | `odd-` | Answers without an end, damaged databases, one that ends our process |
| Web, small devices | `web-` | Dies after our contact, a port of a controller, a switch in the place of Linux |
| Content, console, people | `data-`, `self-`, `people-` | A check that hits half the estate, a full disk, a user who left |
| Shared load, rules, trials | `share-`, `rule-`, `trial-` | Patch night, two keys by two tags, a trial that goes badly |

| Rule for all rows | |
| --- | --- |
| Nothing that was not read closes a finding | |
| One cause that hits many devices is one message with a number | |
| **A situation that is not in the table** is `self-24`: nothing is closed, second tries, the text is kept and counted. Seen on three devices it becomes a new row | |
| A row is added in the same commit as the code that meets it. An id is never used again | |

### 6.2 Inside Linux

| Fact | Ways, in this order | Lost with the last one |
| --- | --- | --- |
| System | `/etc/os-release`, `/usr/lib/os-release` | Everything. The device fails |
| Packages, dpkg | Status file. On a slow line `dpkg-query -W -f` (0.27 MB in the place of 3.2 MB). `status.d` | nothing |
| Packages, rpm | `rpm -qa` with module and vendor, without module, copy of the database | Stream of a module |
| Packages, apk | `/lib/apk/db/installed`, `/usr/lib/apk/db/installed` | nothing |
| Processes | `find` and `stat` in batches, single files in batches, `ps` | Files behind the names |
| Ports | `ss -H`, `ss`, `/proc/net` | Name of the program |
| Services | `systemctl show`, unit files, OpenRC, SysV, cron | What runs now |
| sshd | `sshd -T`, its files | Values that it computes |

A fallback may not cost more than twice the first way. The ledger has a device for each one.

### 6.3 Between ways in

Rules, binding for every platform:

| # | Rule |
| --- | --- |
| 1 | A step down only when the way does not exist there: port closed for good, command missing, version too old, one question refused |
| 2 | Never after a refused login, a changed identity, a second factor, a blocked account |
| 3 | A step that needs another account, key or port is taken only when a person has set it up. Provaset offers it and does not try it |
| 4 | Each step says what it loses. That is "not known", and findings stay open |
| 5 | The page names the step: "Way 2 of 4: files only, since 3 January. Missing: running programs" |
| 6 | The highest step is tried again at each plan, with one question |
| 7 | **Never on any platform:** a password in the place of a key, older encryption, an unknown host key or certificate, a guessed password, `sudo` or `enable`, SNMP v1 or v2c, NTLM, IPMI, HTTP in the place of HTTPS, a write, a banner that closes a finding, an estimated version |

The ladder of each platform is **CA 4.3**, binding, 29 rows from Debian to factories. The first ones:

| Platform | 1 | 2 | 3 | Last |
| --- | --- | --- | --- | --- |
| Debian, Ubuntu, Red Hat, Alpine | SSH, plain account | Agent (planned) | Mounted disk | Outside, opens findings only |
| Windows | SSH with one forced program, document of the SYSTEM task | The same without the task | Agent | Outside: release, never the monthly update |
| Network systems | SSH with an own role | Version only | SNMPv3 | Outside |
| Small devices | SNMPv3 | `system` group only | What switches tell | Greeting |
| Factory, building, medical | Lists | File of a person | Listening | nothing |
| Not known | Greeting | Lists | | "Found, not known". Never commands of several platforms to see which one fits |

### 6.4 Finding devices

Lists that exist, then neighbours and ping in the own segment, then a few ports, then a list that a person writes. Never an IPv6 sweep, never more speed because nothing answers. Rates: PLATFORMS 3.7. Methods and switches: CO 1.3 D and CO 3.

## 7. Scale

### 7.1 Targets

A stage of the estate begins when the one before is half full. Numbers for processor time on the build machine (SC 4 has more lines).

| | Now | 10,000 | 100,000 | 500,000 |
| --- | --- | --- | --- | --- |
| Checks with a condition | 1,000 | 10,000 | 100,000 | 500,000 |
| Version rows | 2.6 million | 5 million | 10 million | 10 million |
| Devices, one scan a day | 500 | 1,000 | 5,000 | 5,000 |
| Needs stages of section 9 | none | 5, 7, 12 | 13 to 17 | the same |
| Memory of the scanner | 400 MB | 400 MB | 300 MB | 400 MB |
| Until the first device is asked | 3 s | 2 s | 1 s | 1 s |
| Device without the software | 0.5 s | 50 ms | 50 ms | 50 ms |
| Server with 512 packages, all checks | 0.6 s | 0.1 s | 0.3 s | 0.8 s |
| Daily transfer | 10 MB | 8 MB | 1 MB | 1 MB |
| New content answered for all devices | next scan | 5 min | 10 min | 10 min |
| Database without history | 2.5 GB | 5 GB | 1 GB | 1 GB |

All known flaws hold perhaps 88,000 with a condition [X, SC 6.1]. So 500,000 is a size to test with, not a goal. The limit is people who read: about 1,000 hours for 100,000 checks when question 2 is answered with yes.

### 7.2 Formats

A check as one line of a file. `s` and `p` come from the form that forge keeps, `k` is computed.

```json
{"id":"CVE-2025-62168","k":["src:deb/squid","src:rpm/squid","prog:squid"],"s":"server-setting@1","p":{"program":"squid","check":{"key":"email_err_data","op":"is_on","default":"on"}},"v":"feed","t":"T1","lot":"2026-0412","proof":"5f0c..."}
```

| Part | Rule |
| --- | --- |
| Files | 1,024 with logic by the hash of the id, 256 with texts, version rows by distribution. Proof is fetched for one check when a person looks |
| Root | Signed, names about 1,500 files by digest, under 1 MB. It can withdraw one check, one lot or one shape with one line |
| On disk | Files under their digest. A set is a list of names. The scanner writes a pack once, sorted by name, in blocks of 64 KB with a digest each, and reads it with ordinary reads |
| A shape that a scanner does not know | The flaw falls back to its version rows, counted and said (data-23) |
| Patches | `<old digest>.<new digest>`. No patch or another result: the whole file |
| Judging a build | Once for a content version, shared by all devices. Not for kernels |
| Memory | Every cache belongs to a content version and ends with it |

### 7.3 Guards

SC 4 has 20 tests (T1 to T14, L1 to L6), binding. Most count work and not time, so they give the same answer on a busy machine: blocks opened, rows decoded, statements, files written, commands.

## 8. How we test in general

### 8.1 Levels

| Level | Tests | With | Finds |
| --- | --- | --- | --- |
| A. Table | `situations.yaml`, catalogue, limits of 5.1, stages | Go test | A gap in the design |
| B. Rule | One check on its own states, the attacks of forge, 404 recorded devices | Gate of DETECTION_ENGINE F8 | A wrong answer |
| C. Part | Parsers with hostile input, resolver on random rules, life cycle row by row | Go tests, fuzzing | A fault in one package |
| D. One device | Each fault of the table on one simulated device | 8.2 | A situation that is answered in another way than written |
| E. Fleet | Nights of hundreds of devices with faults mixed in | 8.2 | What only happens with many: starving, groups, floods of messages |
| F. Load | Ledger | 8.4 | A scan that got heavier |
| G. Lab | Real programs in containers: OpenSSH 9.2 and 9.9, fail2ban, five shells, BusyBox, `dpkg` stopped half-way, `auditd` | Docker | Where our simulation is wrong |
| H. Virtual machines | systemd, SELinux, restart, real disk, NFS, clock | Owner, 8.5 | Where containers are wrong |
| I. Trial run | A small part of the real estate | 8.6 | Everything else |

**Each level is checked by the one below it.** What G shows and D does not is a fault of the simulation, and D is repaired first.

### 8.2 The simulated fleet

Package `internal/simfleet`, for tests only. Tried as a sketch (1.2).

| Part | How |
| --- | --- |
| Device | An SSH server in the process. It answers the closed list of commands from a **recorded** tree of files and answers, made by a recorder of stage 1 in the lab and on the owner's machines, without secrets (PLATFORMS 5.4). No device is written by hand, except for faults |
| Line | Own `net.Conn` with delay, speed, cut, silence. Goes in through `OpenOptions.Dial`, or behind `core.Dialer` for the whole console |
| Time | Invented (`testing/synctest`). A night takes seconds. All waiting in our code has to use `time` and channels |
| Estate | A generator with a seed: kinds, releases, networks, hosts, pairs, tags. The seed stands in the message of a failed test |
| Faults | By name, `fault` in `situations.yaml`, 149 names in 172 rows. For a device: `cut`, `stall`, `busy`, `second-factor`. For a network: `network-silent`. For the console: `store-full`, `clock-jumps`. With a moment ("after 20 KB", "in the third night") and a share ("5% of the servers") |
| Record | Every connection, command, byte and moment, and every line that the console wrote |
| Other platforms | The same with the tables of PLATFORMS (network system, SNMP, API), from recorded devices |

| Test | Rule |
| --- | --- |
| One device for each row | Every row with a `fault`. The answer must be `does`, the page must hold `says`. A row with `open` is run too: **when it passes, the test fails and says "take the open mark away"** |
| Two faults at once | 200 random pairs each night. Only the rules of 8.3 are checked |
| Mirror | The same scan of a container directly and of its recording: same facts, same number of commands |

### 8.3 What must hold for every fleet

| # | Always true | Guards against |
| --- | --- | --- |
| 1 | No device is "checked" whose package list was not read as a whole | the fault of today |
| 2 | No finding is closed by something that was not read | |
| 3 | Every device was read, or has a situation as the reason, after three nights | starving |
| 4 | One connection to a device, one login in a scan, group limits hold | peaks |
| 5 | Share of time and budgets of 5.1 hold for each device | load |
| 6 | After Stop no connection is opened, and all are closed after 1 s | |
| 7 | An address that is excluded, not listed or `lists-only` gets no packet | |
| 8 | A key that was refused three times without success is not tried again in this scan | lockouts |
| 9 | Only commands of the closed list are sent | |
| 10 | One cause makes one message | floods |
| 11 | The same estate with the names mixed gives the same answers | order by name |
| 12 | Two runs with one seed are equal | tests that lie |

### 8.4 The load ledger

**Built so far:** `internal/scan/cost_test.go` scans two recorded machines, an OpenSSH server with an ordinary account and an nginx server as root, and holds the number of commands, the bytes and the questions that are sent twice. The number stands in the test. The ledger with every platform is the plan:

`lab/load/ledger.yaml`. One entry for each recorded device: Debian, Ubuntu, Red Hat, Alpine without `ps`, 1,000 processes, 3,510 packages, a container host, later each platform.

```yaml
debian-12-117-packages:
  checks: lab/content            # the set that is used
  commands: 55
  connections: 1
  to_device_bytes: 200000        # within 2 percent, the library sends its own small messages
  from_device_bytes: 50000
  device_cpu_ms: 270             # only in the lab, within a factor of 1.5, median of 5
  because: "First entry"
```

| Rule | |
| --- | --- |
| Number of commands and connections | Must be equal. Fewer is an error too: the ledger has to be changed |
| A change that raises a number | Changes the ledger in the same commit, with a sentence in `because`. The review sees it |
| No entry may pass half of the budget `careful` | Fixed |
| New content | A release that asks a recorded device for more than 5 further commands needs a person, and goes through the trial run |
| Checks | 100 and 100,000 for the same programs: same number of commands (T5 of SC) |

### 8.5 On the owner's virtual machines

They become part 5.5 of `docs/VM_TESTING.md`, in its words. A is Debian 12.5, B is Rocky Linux 9. Rules of its section 1 hold. Each line says what version it needs.

| # | You do | You see | From |
| --- | --- | --- | --- |
| 1 | `sudo cat /sys/fs/cgroup/system.slice/ssh.service/cpu.stat` and the same for `user.slice` on A, before and after a scan | The numbers grow by well under a second. Write them down | V1 |
| 2 | During a scan of A: `sudo ip link set DEVICE down` in its own window | "The connection was lost". Not checked, all findings are still open | V1 |
| 3 | During a scan, let your program for virtual machines pause A for two minutes | The same after about half a minute, and the next machine starts | V1 |
| 4 | Press **Stop** while A and B are scanned. `ss -tn` on the scanner machine, in the network of the container (`nsenter`) | No connection to port 22 after a second. After `sudo reboot` the console still says that everything is stopped | V1 |
| 5 | A plan for A, B and three test targets with a window of one minute and one machine at a time, A and B on a slow line, two evenings | What was left over on the first evening comes first on the second | V1 |
| 6 | On A: `sudo tc qdisc add dev DEVICE root tbf rate 1mbit burst 32kbit latency 400ms`. Afterwards `del` in the place of `add` | The scan takes longer and has the same findings | V1 |
| 7 | On A: `yes > /dev/null &` twice, scan. Then `kill %1 %2` | "Busy. Next try at ...", and a scan at that time | 2 |
| 8 | `sudo apt upgrade` on A, scan while it runs | "An update is running". No finding is closed in between | 2 |
| 9 | Restart A and scan at once | "Started 1 min ago", no alarm | 2 |
| 10 | A and B on one computer, tag both `host:mine` | One after the other | 3 |
| 11 | `/usr/local` from an NFS server on B, stop that server, scan | "The file system at /usr/local does not answer" | 2 |
| 12 | Trial run with A in the first ring and a budget that is too small | "The trial was stopped", B was not touched | 11 |

### 8.6 The trial run

What touches devices in a new way: a new version of Provaset, content that asks for facts that were not asked before, a level of care that goes up, a new way in, a rule of risk 2 or 3 for more than 10 devices.

| Ring | Who | Goes on after |
| --- | --- | --- |
| 0 | Nobody. `--show-only` computes the work order, commands and time for all | at once |
| 1 | One device for each kind and release, at most 10. Tag `pilot`, else chosen by the console: read well before, low importance, no pair | their next window |
| 2 | 5%, at least 10, at most 200, by chance over kinds and networks | 24 hours |
| 3 | The rest, in the usual windows | |

Under 20 devices ring 1 is one device, and ring 2 falls away.

| Measured against the last good scans | Ring 1 stops at | Ring 2 stops at |
| --- | --- | --- |
| Device silent within 60 s after our contact | 1 | 1 |
| Failed, worked before | 1 | more than 2%, and at least 2 |
| Own cost on the device | 2 times and over 1 s | median of the ring 1.5 times |
| Time of the scan | 3 times | 2 times |
| Facts that were read before and are not known now | 1 device | 1% |
| Findings closed | 30% of one device | 10% of the ring |

A broken limit: the next ring does not start, one message, and it never goes on by itself. A person goes on with a reason or goes back. Going back: content asks the old questions again, a rule is undone by its version, Provaset starts the image before with the backup that `scripts/update-console.sh` made. An admin may skip ring 2 for a question about a flaw that is used in attacks.

**The brake for judging.** New content that opens a finding on more than 20% of the devices, or closes more than 10% of all open ones, is stored. Its alerts and its closings wait for a person (data-09).

### 8.7 What runs when, and what it costs here

Processor time on the build machine. "New" is what this file adds.

| When | What runs | Cost |
| --- | --- | --- |
| **Each change** | As today: build, `go vet`, all Go and Python tests, content, packaging (`.github/workflows/ci.yml`) | Not measured here, no suite was run |
| | New A: tables | 0.4 s [M] |
| | New D: every row with a fault, one device each, 172 x 30 to 70 ms | 5 to 12 s [X] |
| | New E: one night, 500 devices, fixed seed | 13 to 17 s, 77 MB [M]. With console and database perhaps twice that [A] |
| | New F: ledger, 10 recorded devices | under 5 s [X] |
| | Counting guards of SC 4 with 1,000 and 100,000 invented checks | under 1 min [A] |
| **Each night** | E: 5,000 devices, three nights, a new seed. 200 pairs of faults | 7 to 15 min [X] |
| | Fuzzing of all parsers, 10 min | 10 min |
| | G: about 60 situations in containers, three at a time, about 20 s each | 7 min elapsed [X], about 1 GB of images |
| | F in the lab, processor time of the device, 5 runs | 5 min [A] |
| | Database with 5,000 devices (T12), from stage 16 on | 10 min [A]. Today's size test fills 1.4 GB in 7 min [E] |
| **Before each release** | All of the above on a quiet machine. The complete lab, 404 machines | 87 min [E] |
| | All checks again: form, tests, recorded devices, attacks | 9 ms and up to 70 ms for each check [E, X]. 2 h at 100,000 |
| | `lab/console_e2e`, the real console with real SSH servers | 2 min elapsed [E] |
| | H: section 8.5 by a person | about 2 hours of a person [A] |
| | I: trial run on the first estate of our own | 2 nights |

New work for each change stays **under two minutes of processor time and 1 GB of memory**. When it passes that, a test moves to the night. Nightly runs need 5 GB of free disk and delete what they made. On 2026-12-25 this machine had 4 to 7 GB free, so the lab and the size test can not run at the same time here.

## 9. Order of work

Sizes are agent days as in PLATFORMS 5: one building agent for 8 hours, tests included, and a second one that tries to break the result. Plus or minus half. The last column counts the rows of `situations.yaml` that a stage has to turn to `yes`.

| # | Stage | Days | What is built | Proof | Needs | Rows |
| --- | --- | --- | --- | --- | --- | --- |
| V1 | **Work order for version 1** | 1 | Section 10 | There | | 9 |
| 1 | **Simulated fleet and load ledger** | 2 | 8.2, 8.3, 8.4, recorder, nightly script | Each repair of V1 taken out of the code: a test fails within 1 min. 500 devices under 60 s. Container and its recording give the same facts and commands | V1 | |
| 2 | **Care inside one scan** | 3 | Meter on `run`, budgets, own cost, first look, `later`, smaller questions, `nice`, `timeout`, one request for each web address, whole parts count | Rules 1, 2, 5 and 9 of 8.3 for all levels. VM lines 7, 8, 9, 11. The numbers of 5.1 are corrected with what the VMs show | 1 | 28 |
| 3 | **Care between scans** | 3 | `not_before`, groups, pace, order, stop and pause for a network, tag and device, a key that rests, devices set aside after a crash or silence, host key fetches with a limit | Rules 3, 4, 6, 8, 10, 11 of 8.3 over three nights with 5% faults. VM line 10 | 2 | 45 |
| 4 | **Causes in plain words** | 1.5 | Expired account, second factor, no shell, start file, forced command, unknown situation, each with its text and `sit` in the log | One container for each cause, and the page shows `says` | 1 | 14 |
| 5 | **Index in memory, shared answers** | 1.5 | S1 in front of the five places that ask every check today, a build judged once, caches with an owner | T1, T9, T10, L1 to L5 of SC. A device without the software costs the same with 100 and with 10,000 checks | | 2 |
| 6 | **Rules: catalogue, resolver, file, gates** | 3 | `internal/policy`, `--rules` for the command line, gates of CO 1.4 for facts, checks, ways and hours, work orders | On and off differ for every function that exists. Random rules. An export imported again changes nothing | 3 | 11 |
| 7 | **Facts kept and judged again** | 2 | Facts under their digest (N8), new content answered from them, reasons of age | L6 of SC: computed answer equals a real scan right after. Never "fixed". 5,000 devices under 10 min | 5, `console-next` | 7 |
| 8 | **Pages of the rules** | 2 | "Rules here", rules, versions, preview, undo | The preview names the same devices that change afterwards, on 100 random changes | 6, `console-next` | 3 |
| 9 | **Tags with sources** | 2 | Tables, rules with a trial, protected tags, merge and rename, teams | A device that calls itself a jump host gets no login. Every page that knows a tag knows its new name | 6 | 3 |
| 10 | **Networks and To decide** | 2 | Networks as objects, lock for new ones, `lists-only` in the dialer, new devices, exclusions | No packet to an excluded address from any function. 10,000 new devices, page under 300 ms | 6, PLATFORMS 3 and 4 | 8 |
| 11 | **Trial run and brake** | 1.5 | 8.6 | Each limit broken once in the simulated fleet: ring 3 gets no contact. VM line 12 | 3, 7 | 6 |
| 12 | **Content files under their digest** | 2 | State directory by digest, activation of the difference, index of stage 5 on disk, a check read when it is chosen | T6, T8, Z1 of SC. One changed check writes at most 3 files | 5 | 1 |
| 13 | **Checks as rows, part 1: blocks** | 3 | Format 7.2, pack, reader, root, loader for both formats | T2 to T5. 500,000 invented checks in 512 MB | 12 | 1 |
| 14 | **Checks as rows, part 2: shapes** | 3 | Expressions with `p`, unknown facts for each row, release makes rows from the forms of forge | Every check in both formats gives the same answer on all its states and on all recorded devices | 13, forge | 2 |
| 15 | **Proof at the release** | 1 | Result list signed for each program version, "prove it again here", lots and samples | A check that fails its tests can not get into a root. A sample with one planted fault stops the lot | 14, questions 1 and 2 | 1 |
| 16 | **Findings by build** | 3 | Tables of 11, life cycle on both ways to store, reports as recipes | T11 to T13. The same estate gives the same pages in both | 7 | 1 |
| 17 | **Patches and search file** | 2 | Patches, search file built after activation | T7. Lists of 800,000 entries under 300 ms | 12 | 2 |
| 18 | **Why not, contacts, alerts** | 1.5 | "Why was it not scanned", contacts by address, texts for forgotten things, messages of rules | Every row of the table that ends without a scan has a page that names it | 3, 6 | 10 |
| 19 | **API, drafts, second person** | 1 | CO 2.9 | A token can not open anything | 8 | |

Sum 41 with V1. The other rows belong to stages of PLATFORMS. After stage 1 two lines can run side by side:

| Line | Stages | First use for the owner |
| --- | --- | --- |
| Care and control | 2, 3, 4, 6, 8, 9, 10, 11, 18, 19 | After 3: a plan for all servers of the first estate |
| Scale | 5, 7, 12, 13, 14, 15, 16, 17 | After 7: a new flaw is answered in minutes without a scan |

- **Stage 1 comes first**, because it makes the proof of every other stage cheap.
- Stage 13 waits until forge has made 1,000 checks or the index has 10,000 entries, whichever is first.
- Two agents never change `internal/collect/ssh.go` or the store at the same time.
- After stage 3 and the first large test of PLATFORMS 5.3 the numbers of section 5 are corrected. That is a half day of its own and not optional.

## 10. Work order for version 1

**Against `console-final`, 2213c73 or later. At most one agent day. Only what prevents harm or a wrong picture.** Repairs 1, 2, 3 and 7 were tried together (1.2). No new table, no new migration number: version 1 is not released, so `0001_initial.sql` is changed in place, and `0002` belongs to `console-next`.

| # | Repair | Prevents | Hours |
| --- | --- | --- | --- |
| 1 | A lost or silent connection is an error | Wrong picture | 1.25 |
| 2 | A package list may take as long as it moves | Wrong picture | 0.5 |
| 3 | Rest after each command | Harm | 0.25 |
| 4 | Stop everything | Harm | 2.5 |
| 5 | Longest wait first in the queue | Wrong picture, peaks on one host | 0.75 |
| 6 | Port 2222 out of the search. No Linux command to a switch | Harm | 0.5 |
| 7 | Files of processes in batches | Peaks | 0.5 |
| 8 | Texts and numbers in the manuals | Wrong picture | 0.5 |
| | One agent that tries to break it, and a run with `lab/console_e2e` | | 1.25 |

When the day is too short, this order counts: 1, 6, 4, 5, 3, 7, 2, 8.

### 10.1 Lost connection (net-07, net-08)

| | |
| --- | --- |
| Where | `internal/collect/ssh.go`, `internal/collect/collector.go`, `internal/console/engine/connect.go` |
| Change | `sshTransport` gets `Lost() error` and an exported `ErrConnectionLost`. A goroutine waits for `client.Wait()` and closes a channel. A command that ends without a status or with `io.EOF` waits at most 1 s for that channel: closed means lost, open means that only this command went wrong. Two time limits in a row also mean lost, and the transport closes itself. Every good answer sets the counter back. A lost transport refuses the next command at once |
| | Found by the attack on it: a packet that is damaged, or a line that takes nothing more, ends a command with other errors than `io.EOF`. All questions that were left could fail within microseconds, before the side that reads had noticed anything, and the machine counted as checked. So each error of the library waits for that channel, but for a plain no to one command, and a write that fails counts like a read that fails |
| | `Collect` asks for `Lost` after `collectPkg`, `serve` after each request. Both return the error in the place of facts. `scan.host` then sets `tr.Error`, and nothing is evaluated |
| | `connection.errorKind`: ended by the other side is `ErrorUnreachable`, silence is `ErrorTimeout`. The text must not hold the word "refused", because `TroubleOf` looks for it |
| Text | "The connection was lost while the machine was being read. Nothing of this scan counts, and all findings stay as they were." |
| Not now | A new try after one minute, and keeping the package list. That is stage 2 |
| Proof | `internal/collect`: a server that cuts after n bytes, for n in ten places. A server that goes silent. One that refuses only one command: the scan goes on. `internal/console/engine` with `serveSSH`: state `failed`, `last_good_scan_at` does not move, a finding that was exposed is still exposed |

### 10.2 Package list on a slow line (net-09)

| | |
| --- | --- |
| Where | `sshTransport.run` |
| Change | When `maxOut` is above `DefaultMaxOutputBytes` (8 MB), the limit of 15 s counts from the last byte and not from the start. Hard end after 10 minutes. That is so for package lists, program files and large batches [R]. All other commands keep 15 s in all, and the 15 minutes of the machine hold for everything |
| Proof | A server that sends 3 MB in 25 s: complete. One that sends a byte each 14 s: ends after 10 minutes of a clock that the test sets. One that stops after 1 MB: ends after 15 s |

### 10.3 Rest (S11)

| | |
| --- | --- |
| Where | `sshTransport.run`, `OpenOptions.Rest` |
| Change | Before a command it waits until `end of the last one + 7/3 of its time`, at most 1 s, and stops waiting when the context ends. `Rest` zero means this default, below zero means none, for tests |
| Cost | A scan with 55 commands of 5 ms takes 0.6 s longer, over a line with 50 ms delay 7 s [X]. An access check asks 101 commands: 1 s and 13 s, inside its limit of 90 s |
| Proof | With a clock of the test: share of work at most 31% over 50 commands. Cancel during a rest returns at once |

### 10.4 Stop everything (self-17, self-22, self-23)

| | |
| --- | --- |
| Data | Setting `scan.stop` with JSON `{since, by, reason}`. No key: nothing is stopped |
| Gate | `core.CheckedDialer`: an atomic pointer to the stop, asked first in `DialContext`, error with code `conflict` and the sentence of the bar. It keeps a list of its open connections (wrap `net.Conn`, take it off the list in `Close`) and closes all of them on a stop. Only the dialer for devices. The one for mail and webhooks is another object already [R `wire.go`] |
| Service | `ScanService.StopAll(ctx, p, reason)`, `GoOn(ctx, p)`, `Stopped()`. `wire` gives it the dialer and a function that ends the search. Role `operator`, reason needed, at most 200 characters. Order: (1) gate closed, (2) in one transaction the setting, `CancelQueuedTargets` and state `cancelled` for all scans that have not ended, the audit entry, (3) `engine.CancelScan` for each, (4) the search cancelled, (5) after 1 s what is still open is closed. When (2) fails, the gate stays closed and the page says "stopped, but it could not be stored: a restart would lift it" |
| Queue | `core.QueueScan` returns `Conflictf` while the stop is on. That covers scans by hand, "check again", access checks of many and the API. A plan is left out with this reason, because `Schedules.start` already turns that error into a skip [R] |
| Past the queue | `CheckAccess`, `FetchHostKey` and `CollectFacts` ask the gate first and return its error before anything is stored. `HostKeyWorker.round` returns at once while stopped, **and stores no "unreachable"** for a fetch that the stop ended. Lifting starts nothing, so for an hour it does not ask the machines from before the end of the stop. `Discoveries.Start` refuses |
| Start of the console | `wire` reads the setting and closes the gate before any worker runs |
| Pages | `GET /stop` (what will end, a field for the reason), `POST /stop`, `POST /stop/lift`, all `operator`. "Stop" in the head of `base.html` for operators. A bar on every page for everybody. After lifting: "41 machines of the last scan were not checked", with the button "Scan the rest" that exists (`NotCheckedBy`). Works without JavaScript |
| Before the handler | The two routes `/stop` are `Urgent`: the middleware does not note that the session is alive. That write waits for a locked database and refuses the request, so the button did nothing in the one moment it is there for. Found by the attack |
| Audit | `scan.stop_all`, `scan.go_on`, with labels |
| Not now | Stop for one network or device, Pause, API, message each day |
| Proof | Eight machines are being read, one search, one host key fetch, one access check: after `StopAll` the test server sees no open connection within 1 s and no new one within 5 s. A new `Console` on the same directory is still stopped. No finding, no "last good scan", no access state has changed. A webhook is still delivered. The table of routes and roles has the three routes |

### 10.5 Order of the queue (size-11)

| | |
| --- | --- |
| Where | `internal/console/core/svc_scans.go` `QueueScan`, `store/scans.go` `InsertScan` and `ClaimScanTarget`, `store/migrations/0001_initial.sql`, `engine/engine.go` `skipLate` |
| Change | `scan_targets.turn INTEGER NOT NULL DEFAULT 0`. `QueueScan` sorts by the day (UTC) of `Machine.LastScanAt`, never tried first, then by SHA-256 of scan id and machine id, and stores the place as `turn`. `position` stays the order of the page and of the report. `ClaimScanTarget` ends with `s.id, t.turn, t.position`, and the index `scan_targets_queue` becomes `(scan_id, turn, position) WHERE state = 'queued'` |
| Why the last try | `LastScanAt` moves with every try, also a failed one (`MarkScanned`). `LastGoodScanAt` would put dead machines first for ever (3.1, no. 6). A try that is cut off is stored nowhere else, so `ClaimScanTarget` writes `machines.last_try_at`, and the later one of the two counts. Without it a machine that ends the whole console each time (odd-15) came first each night, and nothing else was scanned any more. Found by the attack |
| Text | "The next run takes them again." becomes "The next run begins with them." It is in one test |
| Proof | 10 machines, a window for 4, three nights: all 10 were tried, none twice before all once. Machines `web-01` to `web-20` in 50 scans: the first four are neighbours by name in under 5% of the cases |

### 10.6 Port 2222, and switches (web-09)

| | |
| --- | --- |
| Port | `core.DiscoveryPorts`: `{2222, "EtherNet/IP or SSH", false}`. Without a choice only 22 is tried. A note at the field: "Port 2222 is also used by machine controls. Choose it only for networks without them." The sample data in `internal/console/demo/others.go` and the sentence in `docs/CONSOLE_API.md` follow |
| Greeting | Take `internal/collect/greeting.go` and its test from `platforms` (commit 1443dc8), and the one line in `connectSSH`. New in `connection.errorKind`: `ErrNotUnix` is `ErrorPlatform` and not "No connection" |
| Proof | The tests that come with it. In `engine`: a server with `SSH-2.0-Cisco-1.25` gets no user name, no key and no command, and the page says that a Cisco device answers. A search without ports opens nothing on 2222 |

### 10.7 Files of processes (size-03)

| | |
| --- | --- |
| Where | `internal/collect/instances.go` `procFile` |
| Change | `mountinfo` is read alone and only when it is asked for. The first question about `cgroup` or `status` of a process reads both for **all** processes of the table that were not read yet, through `readProcs`, which makes batches of 50 files and falls back to single files when a batch is spoiled. At most 64 KB of each, so that a batch stays below the 8 MB of 10.2 |
| Proof | A device with 300 processes: at most 15 commands for these files (300 before). The answers of `TestInstances...` stay as they are. A process that ends in between is left out |

### 10.8 Manuals

| File | Change |
| --- | --- |
| `docs/LIMITS.md` 7.5 "Speed", `docs/COVERAGE.md` 1 no. 9 | 0.4 to 0.5 s for a server with 25,000 findings, not 60 ms |
| `docs/CONSOLE_GUIDE.md` 1 | 25 GB are enough for about 100 machines. 500 machines with one scan a day need 7 to 10 GB after 400 days for the data and as much for each backup [X, SC 9]: 60 GB |
| `docs/CONSOLE_GUIDE.md`, new part "The first days" | Five machines first. Not a firewall, a domain controller or anything in a factory. Then one plan at night. How Stop works, and `docker stop` when the browser does not |
| `docs/CONSOLE_GUIDE.md` 17 "What is not there yet" | It does not look whether a machine is busy. It does not come back by itself. Two machines on one host can be read at the same time |
| `docs/VM_TESTING.md` 5.5 | Lines 1 to 6 of section 8.5 |

### 10.9 Left out on purpose

| What | Why it can wait |
| --- | --- |
| Tests run twice at the first pull (SC V1) | Costs seconds, harms nobody. Stage 5 |
| A key that many machines refuse, limit for host key fetches | A refused key locks no account on Linux. With under 50 machines rare. Stage 3 |
| Lowest priority for commands | The rest does more. It would change every command line. Stage 2 |
| Old value in the audit entry, `seen:` refused as a tag, number of findings at a change of tags | Useful, no harm. Stages 6 and 9 |
| Switches for a single machine | They would be a second system beside section 4 |

**Accepted when:** all proofs above, the whole suite, `lab/console_e2e` with real machines, and lines 1 to 6 of 8.5 on two virtual machines by the owner.

## 11. Data model

Additions to `docs/CONSOLE.md` 4. "Machine" becomes "access" with stage 4 of PLATFORMS, and rules, tags and findings then belong to the asset.

```sql
-- V1
ALTER TABLE scan_targets ADD turn INTEGER NOT NULL DEFAULT 0;          -- written into 0001, not as a migration
-- settings: 'scan.stop' = {"since":..,"by":..,"reason":..}. Moves into "stops" at stage 3

-- 2 and 3: care
ALTER TABLE scan_targets ADD not_before  INTEGER NOT NULL DEFAULT 0;   -- second try
ALTER TABLE scan_targets ADD tries       INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scan_targets ADD sit         TEXT    NOT NULL DEFAULT '';  -- id in situations.yaml
ALTER TABLE scan_targets ADD cost_json   TEXT    NOT NULL DEFAULT '';  -- commands, bytes, device cpu, answer time, rest
CREATE TABLE machine_health (          -- what is usual for this device
    machine INTEGER PRIMARY KEY REFERENCES machines(seq) ON DELETE CASCADE,
    looks_json TEXT NOT NULL,          -- last 5 looks: load, pressure, answer time
    costs_json TEXT NOT NULL,          -- last 5 scans
    way INTEGER NOT NULL DEFAULT 1,    -- step of the ladder
    aside_sit TEXT NOT NULL DEFAULT '', aside_at INTEGER NOT NULL DEFAULT 0, crashes INTEGER NOT NULL DEFAULT 0 ) STRICT;
CREATE TABLE load_groups ( kind TEXT NOT NULL CHECK (kind IN ('host','address','cluster','storage','site','directory','segment')),
    name TEXT NOT NULL, machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE, source TEXT NOT NULL,
    PRIMARY KEY (kind, name, machine) ) STRICT, WITHOUT ROWID;
CREATE TABLE stops ( id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('stop','pause')), place TEXT NOT NULL, reason TEXT NOT NULL,
    by_actor TEXT NOT NULL, at INTEGER NOT NULL, ends_at INTEGER NOT NULL DEFAULT 0, lifted_at INTEGER NOT NULL DEFAULT 0, lifted_by TEXT NOT NULL DEFAULT '' ) STRICT;

-- 6: rules. Versions are only added, by trigger. One document for each, because undo and "what applied then" need all of it
CREATE TABLE rule_versions ( version INTEGER PRIMARY KEY AUTOINCREMENT, contents BLOB NOT NULL, sha256 TEXT NOT NULL, by_actor TEXT NOT NULL,
    at INTEGER NOT NULL, reason TEXT NOT NULL, preview_sha256 TEXT NOT NULL, summary_json TEXT NOT NULL ) STRICT;
CREATE TABLE rule_drafts ( id TEXT PRIMARY KEY, base INTEGER NOT NULL, contents BLOB NOT NULL, by_actor TEXT NOT NULL, at INTEGER NOT NULL, ends_at INTEGER NOT NULL ) STRICT;
CREATE TABLE work_orders ( sha256 TEXT PRIMARY KEY, contents BLOB NOT NULL ) STRICT;     -- scan_targets.work_order names one

-- 9: a tag is there while one source is left and nobody has said "not here"
CREATE TABLE tags ( seq INTEGER PRIMARY KEY, key TEXT NOT NULL COLLATE NOCASE, value TEXT NOT NULL COLLATE NOCASE, UNIQUE (key, value) ) STRICT;
CREATE TABLE tag_sources ( machine INTEGER NOT NULL REFERENCES machines(seq) ON DELETE CASCADE, tag INTEGER NOT NULL REFERENCES tags(seq),
    source TEXT NOT NULL,                                                   -- hand, rule:<id>, seen, list:<id>, import, api
    word TEXT NOT NULL CHECK (word IN ('trusted','read','said')), veto INTEGER NOT NULL DEFAULT 0, because TEXT NOT NULL,
    by_actor TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL, ends_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (machine, tag, source) ) STRICT, WITHOUT ROWID;

-- 10: new devices, questions, new functions, drafts. Not "inbox": that is "For me" of console-next
CREATE TABLE to_decide ( id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('device','question','function','draft','trial')), object TEXT NOT NULL,
    group_key TEXT NOT NULL, at INTEGER NOT NULL, decided_at INTEGER NOT NULL DEFAULT 0, decided_by TEXT NOT NULL DEFAULT '', decision TEXT NOT NULL DEFAULT '' ) STRICT;

-- 11
CREATE TABLE trials ( id TEXT PRIMARY KEY, what_json TEXT NOT NULL, ring INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('running','held','passed','taken_back')),
    began_at INTEGER NOT NULL, broken_json TEXT NOT NULL DEFAULT '', decided_by TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '' ) STRICT;
CREATE TABLE trial_machines ( trial TEXT NOT NULL REFERENCES trials(id), machine INTEGER NOT NULL, ring INTEGER NOT NULL, PRIMARY KEY (trial, machine) ) STRICT, WITHOUT ROWID;

-- 7 and 16: facts under their digest are those of CONSOLE_NEXT N8. Findings by build
CREATE TABLE builds ( seq INTEGER PRIMARY KEY, key_sha256 TEXT NOT NULL UNIQUE, key_json TEXT NOT NULL ) STRICT;   -- everything the comparison reads (SC G10)
CREATE TABLE machine_builds ( machine INTEGER NOT NULL, build INTEGER NOT NULL REFERENCES builds(seq), since_scan INTEGER NOT NULL, until_scan INTEGER,
    PRIMARY KEY (machine, build, since_scan) ) STRICT, WITHOUT ROWID;
CREATE TABLE build_flaws ( build INTEGER NOT NULL REFERENCES builds(seq), flaw INTEGER NOT NULL, verdict TEXT NOT NULL, fixed TEXT NOT NULL,
    since_content INTEGER NOT NULL, until_content INTEGER, PRIMARY KEY (build, flaw, since_content) ) STRICT, WITHOUT ROWID;
```

| What | Kept |
| --- | --- |
| Rule versions, audit log | 400 days, and as long as a work order names them |
| Work orders | As long as the report of their scan |
| Stops, trials, decisions | 400 days |
| `machine_health` | As long as the machine |

## 12. Open, not verified, and how to repeat

| # | Open | Who |
| --- | --- | --- |
| 1 | Questions 1 to 7 of section 0 | Owner |
| 2 | Every number of 5.1, 5.2, 5.4, 5.5 and 8.6 is a first value | Stage 2, VMs, first large test |
| 3 | How many different builds a real estate has, and how long a person reads one page | First pilot customer, first 50 checks of forge |
| 4 | Cost of a login with systemd, directory server and automatic home directory | VM line 1 |
| 5 | Load groups for virtual machines whose host nobody knows: 4 in a /24 is a guess | Stage 3 |
| 6 | Whether people understand the words of the pages (CO 5) | First five users |

**Not verified.** No scan of a real device, no virtual machine, no container was used for this file. The simulated devices of 1.2 hold invented files, have no `systemctl`, `sshd` and `ps`, and their numbers of commands are not those of a real Debian (55). The whole engine with its database was not run in invented time, only the scanner, and the database by itself. The trial of the repairs passed the runs of 1.2 and the tests of `internal/collect` about SSH and running programs. The whole suite was not run with it. The hours of section 10 and the days of section 9 are estimates. That a trial run of 5% finds what matters is an assumption. The 266 rows were taken over from three files whose authors read the code. For this file every named test was looked up in the code, six that test something else were replaced and one was taken out. The rows themselves were not proven again.

**To repeat 1.2.** A test file in `package scan_test`, added with `go test -c -overlay` so that the repository stays as it is: an `ssh.ServerConfig` behind a `net.Conn` made of two buffers with a condition variable, a small interpreter for `stat`, `readlink`, `head` and `find` over files in memory, `scan.Run` with `OpenOptions.Dial`, all inside `synctest.Test`. `GOMAXPROCS=2`, `nice -n 10`, `getrusage`. Checks: the 19 detections of branch `det-1a`, and the 7 of this branch.
