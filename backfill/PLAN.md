# Plan: detections for the flaws of earlier years

2 January 2027. **Sources:** V, A, S = `versions.md`, `attacked.md`, `settings.md` with section. C, PA and W are work files that are not here. *est.* = estimated. Servers are counted with all updates, standard kernel, amd64, unless said otherwise.

## 1. For the owner

Provaset knows 26% of all published flaws by version, and 1,062 of the 1,883 that criminals use. For most findings it cannot say yet whether your settings leave the door open. This plan narrows both gaps. It closes neither.

|Stage |What is there then, *est.* |
|---|---|
|0, 1 |On five model servers 266 of 377 open entries have an answer, mostly "Only if". That is 9% of their findings without an answer, because the kernel stays. And we know the price of the rest |
|2 |Debian 12, Ubuntu 22.04 and 24.04: "Not checked" falls from 57 to 67% today to 10 to 20%. On a server 30 days behind: from about 60% to 20 to 35% |
|3 |Old Ubuntu, CentOS 7, Server 2012 R2, old Windows 10 and Macs show their flaws. Today the scanner names none |
|4, 5 |Attacked flaws with a proven setting: 141 possible, 20 to 47 likely |
|6 |131 more attacked flaws found |
|7, 8 |Red Hat 9, then 41% of all flaws by version |

**So decide only about 0 and 1 now.** They replace guesses by measured numbers.

**Expect this:**

- The first test of the check engine will probably end with "repair first". On the trial day 0 of 6 tries held (until 15:27 UTC).
- Stage 2 gives about 2,200 answers "Protected" or "Not in use". After all gates up to 1 in 100 may still be wrong, about 22.

**Only you decide:**

1. **Step 0. Without it nothing of this reaches a scanner:** the keys, a GitHub account of its own for the agent, the rule for `main`, the switch for daily checks (RUNBOOK 7.3), and each release of rows and answers (3.9).
2. **How much usage goes into this?**
3. **Who reads?** About 22 hours for stages 0 to 6 (*est.*, W): ten answers of each batch, the pages of 33 tests, merges, the gates of four kernels. Without a person no new answer says "Protected". I recommend you.
4. **One old Windows server for some days?** I recommend it. Without it 27 Windows flaws never say more than "Only if".

## 2. Order

L1 version data, L2 "Does it apply here?", L3 deep checks, L4 harmless tests. Three lanes, each needing something else: *rows* (L1) lists, *readings* (L2) readers, *lab* (L3, L4) machines. A batch is a program and a condition, never a CVE number. One score orders all:

|For each flaw of a batch |Points|
|---|---|
|Attacked, and it gets a row, an answer or a check |20, with ransomware 40. Listed since 2026: +10|
|Dangerous setting off as it comes, and a row accuses the machine (148, PA) |+10|
|Finding on the model servers that gets an answer |1, entry finished 10|
|Only the version decides |0 in L2 to L4|

Times 1.5 when common (on a model server, 1 in 100 of Debian's public count, 100 million image pulls), times the chance that it holds, divided by hours. The weights are mine.

## 3. Stages

Dollars: tokens at list price, no bill, *est.* (W `cost.py`). An end: built, tested, put off with the reason, or out.

|Stage |Work |Dollars |Done when|
|---|---|---|---|
|**0 Ground** |Lanes, claims, packets. Repair what the trial day showed |390 to 1,120 |Lane and daily run worked on one day without a clash|
|**1 Measure** |*Readings:* 600 package flaws, first openssh, rsyslog, dnsmasq, avahi, mariadb. 200 flaws of Ubuntu 24.04's kernel. *Form:* an answer with a range of builds. *Rows:* Ubuntu 20.04 |890 to 2,280 |Price, upkeep, mistakes, accepted checks are measured. You decide|
|**2 Usual servers** |904 more package flaws. Kernels of four systems: 2,265 more flaws. Answers carried backwards and to cloud kernels |2,520 to 6,450 |The numbers of section 1 are seen on a real machine of each system|
|**3 Old systems** |Old Windows, old Linux, macOS, NVD and CVE List for programs we find. About 160 attacked flaws (W) |550 to 1,220 |One machine of each kind compared|
|**4 Windows, older Linux** |37 and 13 checks, 16 tests. Five Windows conditions answer 24 flaws |770 to 2,570 |Each has an end|
|**5 Programs** |Zimbra, JBoss, Jenkins, Log4j, Exim. Then Tomcat, GeoServer, Drupal, Struts: 75 checks, 39 tests |1,720 to 5,710 |Each has an end|
|**6 More rows** |100 programs chosen by attack (64), the ten device makers with the most attacked flaws (67, W) |520 to 1,110 |The attack found no wrong "not affected"|
|**7 RHEL 9** |5,785 flaws |3,810 to 10,420 |You decide after stage 2: a new kernel came every 3 days (AlmaLinux, W)|
|**8 Breadth** |Libraries, WordPress |190 to 400 |Goes on|

**The checks are mostly the daily agent's own.** 54 of the 141 stand in its list already, 13 of the 16 that need nothing new (W `lanes.txt`). So the lab lane builds what it lacks: machines, recipes, openings of the engine, and the three others (Webmin, MongoDB, OpenSSH). Four of the 16 were put off on the trial day. Should one in five hold, fewer than 4 of the other 12 come through in 79 of 100 cases, at one in three in 39. **Fewer than 4 of 16 after the repair: no stage 4 or 5.**

**Kernel answers wear out.**

- An answer holds for one build, word for word (SPEC 7.6). Ubuntu brought a kernel every 17 days since June, Debian 13 every 10 (W).
- **So a kernel flaw is read when it is 15 days old, an attacked one at once.** Of flaws that old 92% were still open a week later, of younger ones 21% (Debian 13, W `age2.txt`). The young ones are most of what stays "Not checked".
- **Upkeep: 200 to 490 dollars a week** for the four kernels (*est.*): a quarter of 4,149 answers is read again every 17 days, as on Debian 13, and new ones come. Packages come on top, not measured.
- Stage 1 measures it: 200 flaws read for 6.8.0-155 and carried to 6.8.0-163. Then the other kernels.
- Cloud kernels stay as they are (Debian's: 37% "Not checked") until code carries between two lists of settings.

**Attacked flaws are repaired in today's packages.** A line has to name each older build: 47 for CVE-2024-1086 on Ubuntu 22.04, 15 for CVE-2024-38475. Stage 1 tries a range on these two. If it holds, each proven condition also becomes an answer line, which may say "Protected" once a person has merged it. Until then I promise none.

**Old Windows.** GitHub has Server 2022 and 2025. On older ones that proof gives at most "Only if", until the rented server has shown the door open and shut. Our recorder needs PowerShell 4: enough for 42 of the 94 attacked flaws. Server 2008, 2012 and Windows 7 need another reader (priced).

**An old system goes out only with its kernel in our record.** 3.10, 3.13, 4.4 and 4.15 are missing.

## 4. Code and agents

**Code alone:** rows, score, packets, "not built", "not installed", carrying, comparing, known attacks, counts, and the reason for 1,377 attacked flaws with neither setting nor door (PA). **Agents:** the rest.

**One job serves many flaws:** 50 to 100 of one package or kernel folder, with all kernels' code side by side. Two readings cost 25 cents a flaw then, settling 31, a third reading 12 (W). No flaw takes the answer of its group: that made 31 of 56 mistakes [C1]. Code says "Not in use" only for what is not built. Its rule for parts that wait for a device agreed with readers in 110 of 110 cases, but was shaped on them.

**First the questions, then the packet.** An answer can ask only a closed list of settings, for servers sshd's alone (`internal/applies/facts.go`). So for four of the first five packages a reader is built first, or the answer stays "Only if". 40 of the 141 checks rest on one reader's memory: first a maker's page.

## 5. Side by side

|Lane |Writes |Branch |Who merges|
|---|---|---|---|
|Daily |`content/added`, `content/tests`, ledger |`daily/DAY` |itself, when green|
|Lab |the same |`backlog/DAY` |itself, same gate|
|Readings |`data/applies`, one file a packet |`readings/PACKAGE` |a person|
|Rows, engine |readers of lists, `config.py`, code |`rows/LIST` |a person|

- **Lanes get a list of their own.** With `backlog/` in `BRANCHES` the daily run takes the branch of a lane at work, and the lane's next push is refused. With a list that `tree.left` reads and `preflight.earlier` does not hand out, both worked (W `two_runs2.txt`).
- **Every run claims its flaws first**, "put off for 7 days", and pushes. Today none does. `alive` and `last_run` look at daily runs alone.
- **Rows and engine are merged once a day, before the lab starts.** One line in `config.py` changes the digest that a score names, and voids the lab's work of that day (W `digest.txt`). Files with readings do not.
- `readings/` is red by design, and nobody approves their own request. Hence the account.

**The daily agent comes first** when usage is short. Its own list ends after about a week [A6], then it takes the backlog. All runs together place at most 12 checks a day.

## 6. Quality

|Gate |Number|
|---|---|
|Readers |Two, blind, compared by code|
|Third reader |**Every** "Protected" and "Not in use", about 270 dollars for stages 1 and 2. Where readers differ, the answer that lets more in counts|
|Machine |Each of them is asked again there. On Debian 13 325 of 325 held|
|Person |Ten of each batch of 300|
|**Release** |**300 of them by lot for each system, a fresh reader, no mistake.** Until then the lines go out without `checked_by` and say at most "Only if"|
|**Stop** |**One wrong in the lot:** find the cause, read everything behind it again, draw a new lot. **Two wrong after a release: all lanes stop**, until code tests for the cause|
|Known answers |Five a packet, kept outside the public repository. An open flaw called shut: the packet is thrown away. Old answers are shown after the reading. Where none exist, the first ten are proven on the package|
|New list |A second agent attacks 300 pairs. One wrong "not affected": it stays out|
|Checks |Two readers, lab, another agent as attacker|
|The gate itself |Weekly the 13 planted mistakes of 26 December and the 16 of the later attack|

300 clean answers mean under 1.0% wrong (PA `stop.txt`). At a true 1% only 5 of 100 lots are clean, so this gate will often say no. Of 331 answers with two readers 15 changed a week later: hence the third.

NVD and OSV never say "not affected". A check that only repeats the version is not published. No agent approves.

**What stays open**, named: 121 attacked flaws need a device, 46 a sold program, 24 an unsearched Windows program, 14 a setting in a database [A4]. "Unknown" stay 16,042 flaws on Debian 11, 30,821 on 10, 35,801 on 9: no list exists [V2].

## 7. Counting, size, scanner, sources

**Progress:** a weekly page of what scanners got, not merges.

|What |Today|
|---|---|
|Attacked with a setting that decides: answered |0 of 389|
|Attacked: own check / harmless test |6 / 7 of 130|
|"Not checked" on Debian 13 |25% (S2), then about 16%|
|Price, upkeep, tried, accepted, mistakes of each reader |starts at 0|

**Size.** 100,000s come from rows and answers, never from checks: 100,000 answers take 3.5 MB, rows for 300,000 flaws 56 MB, and only about 700 unread checks fit (*est.*, PA).

**Scanner work:**

- CentOS 7 takes RHEL rows, for packages with `.el7` alone. CentOS Stream has the same name (from knowledge) and other builds: its container has to stay without rows.
- Windows rows by KB number. Answers for programs and Windows. Checks about programs without a package and with Windows facts. A Mac reader.
- 33 of the 58 tests ask for a page outside the engine's list. Even read by a person they cannot go out today (REAL_TESTS 9). Until then count 25.

**When a source goes,** the last good copy stays, dated. NVD names products for 13% of December's flaws [V4]: save its yearly files now, outside git. CISA: also the EU lists. Images: digest and lab copy.

## 8. The first week

Starts after step 0.

|Day |Work|
|---|---|
|1 |`onlyadds.py`, `tree.py`, `preflight.py`, `ledger.py`, `ledger.schema.json`: lanes and claims, tested with two clones. `daily/backlog.jsonl` from `attacked.json`|
|2 |Engine: more than 60 claims, a pattern for RewriteRule, Apache on Debian 11, put-off flaws that come back. `applies/packets.py`, `applies/join.py`. Devices out of `doors.yaml` (REAL_TESTS T5)|
|3 |Settings of rsyslog, dnsmasq, avahi, mariadb. `applies/ubuntu.py`. Rows: Ubuntu 20.04. The daily agent tries the four again|
|4 |Packets 1, 2. The range on two attacked flaws|
|5 |Packets 3, 4, third reader, ten answers by the owner. Lab: the three others|
|6 |200 kernel flaws of Ubuntu 24.04, carried over one build|
|7 |First progress page|

## 9. Cost and doubt

Stages 0 to 6: **7,400 to 20,500 dollars** at list price. High: every batch and every lab try twice.

- At the high end the daily agent and the upkeep take a large part of what is there. Then: fewer kernels.
- Hours for engine, scanner and lab are guesses.
- Of 14 checks tried on 1 and 2 January two held: the low end of stages 4 and 5.
- No answer was tried on Debian 12, Ubuntu or RHEL. Whether old Windows can be rented is open.
- All readers are one kind of model and can share mistakes.
