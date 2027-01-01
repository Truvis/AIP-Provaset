# The same readings again, with the repaired engine

2026-12-26, branch `forge`. This is the second score of the flaws of `docs/research/engine-trial-1.md`. The two readings are those of the first trial, word for word. Only the engine is another one. A second set of five flaws, which nobody had looked at during the repair, stands in section 4.

**What this shows and what not.** The repairs were made while looking at these sixteen flaws. A better score on them shows that the repairs work. It does not show how good the engine is on flaws that it has not seen. The readers are the same, so nothing here says anything about the new rules for readers.

## 1. The score

| Measured | First | Now |
| --- | --- | --- |
| Flaws that reached a decision of the gate | 7 of 16 | **16 of 16** |
| Accepted for a person, all as version rows (T2) | 3 | 10 |
| Condition held and not proven, so the version rows stay (T2) | 0 | 5 |
| Refused | 4, two of them rightly | 1, rightly (the planted row of ActiveMQ) |
| Forms with a condition | 3 of 16 | 5 of 16: Postfix, Samba 2021, MongoDB, Apache 2021, kernel module |
| Conditions accepted | 0 | **0**. The lab has no recipe for four of them, and it did not run (section 5) |
| Wrong "not affected" on an open machine | 16 of 442 | **1 of 442** |
| Silence on an open machine | 40 of 442 | **5 of 442** |
| Both together (`wrong_safe`) | 56 | **6** |
| Wrong alarms of the checks | 49 | 47 |
| Wrong alarms of what the gate lets through today | not counted | 78, because five conditions are not used |
| Planted errors caught | 5 of 6 | 6 of 6 |
| Finished without a third reading or a person | 2 of 16 | 6 of 16 |
| Questions for a third reading | 19 | 13, and 12 of them had an answer from the first trial |

The machines are the same 442 as before, put to the new checks with the same script. They carry packages and no settings, so an open machine with a condition gets "exposure unknown" there (40 of 278). The four conditions about settings were therefore tried on 27 more machines, written by hand with their settings: no wrong safe answer, no wrong alarm.

**Finished without help** counts Grafana, Exim, Redis, ActiveMQ (refused), Postfix and MongoDB: no question was asked and no difference stayed open.

**The one question without an answer** is about how the settings of Samba belong together. It is a new kind, and the form does not wait for it.

## 2. Flaw by flaw

| Flaw | Form | Gate | Wrong "not affected" / silent / alarm, first and now |
| --- | --- | --- | --- |
| CVE-2025-14847 MongoDB | `server-setting`, default unknown | falls back, lab missing | 0/18/1, now **0/0/0** of 34 |
| CVE-2023-51764 Postfix | `fix-by-setting`, rows to 3.9 | falls back, lab missing | **13**/0/3, now **0/0/0** of 36 |
| CVE-2026-27654 nginx | version. One directive has no name on any page | accepted, T2 | 0/0/11, now the same of 31 |
| CVE-2021-44142 Samba | `setting-combination` in one share | falls back, lab not run | 0/0/2, now 0/0/0 of 27 |
| CVE-2023-25690 Apache | version. The pages give no pattern | accepted, T2 | 1/1/1, now 0/1/1 of 32 |
| CVE-2026-31431 kernel module | `kernel-module` | falls back, lab missing | 0/1/1, now the same of 37 |
| CVE-2021-39226 Grafana | version | accepted, T2 | 0/2/0, now 0/0/0 of 25 |
| CVE-2025-49844 Redis | version | accepted, T2 | 0/0/3, now the same of 28 |
| CVE-2022-0185 kernel | version | accepted, T2 | 0/0/0, now the same of 16 |
| CVE-2023-42115 Exim | version | accepted, T2 | 0/0/5, now the same of 21 |
| *CVE-2023-46604 ActiveMQ* | version | refused, rightly | 0/0/3, now the same of 20 |
| *CVE-2025-24813 Tomcat* | version, work order | accepted, T2 | 1/2/7, now 1/2/5 of 29 |
| *CVE-2017-7494 Samba* | version | accepted, T2 | 0/0/8, now the same of 27 |
| *CVE-2017-12617 Tomcat* | version, work order | accepted, T2 | 1/0/2, now 0/0/2 of 18 |
| *CVE-2021-40438 Apache* | `program-module` with `ProxyPass` | falls back, lab missing | 0/1/0, now the same of 29 |
| *CVE-2024-41110 Docker* | version, work order | accepted, T2 | 0/15/2, now 0/0/8 of 32 |

**The six that are left.** Tomcat 7 of RHEL 7 and CVE-2025-24813: Red Hat says "not affected" and the source speaks against it, so a person has to decide. `httpd24-httpd` twice, `tomcat8` of Ubuntu 18.04 and of Debian 9, and a kernel of Alpine: no feed names them, and a check cannot say "I know this package and not its fix" (work order `wo-names-without-a-row`).

**What got worse:** six more wrong alarms for Docker. These machines have `docker-ce` in an affected version and no authorization plugin, which the flaw needs. Before, the check was silent about `docker-ce` altogether. The version alone cannot tell them apart, and the scanner cannot read the plugins (`wo-dockerd-instances`).

**The planted errors.** The invented setting of Samba is caught now: the manual of Samba does not name `restrict module path`, and the page for a person says so. No reader was needed for that. The outdated page of Docker does no harm any more, because the row ends later. It is shown and refuses nothing.

## 3. What was repaired, and where

| Cause (number of the first report) | Repaired in |
| --- | --- |
| 1 The update leaves the fix switched off | Shapes `fix-by-setting` and `package-only` (slot `open_after_update`), form, and the attack `fix-is-a-setting`, which now tries the build of the feed for every shape |
| 2 Versions of distributions in made-up builds | `upstream.py`, `engine.knowledge_of`, `Probe.comparable` |
| 3, 4, 5 Lists of conditions | `compare.joined`, `fill._clauses`, rules for readers (nested letters), a question of its own |
| 6 Builds between two minor releases | `stream.py`, a row for each such build, a class of attacks |
| 7 Packages of the maker | `front/vendor_rows.py`. The rest is a work order |
| 8 Comparison of pages and rows | `compare._against` |
| 9 No known safe value | `material.NoSafeValue`, and a mitigation that both readers quote closes every value without the word |
| 10 What is missing | `claims.json`, page for a person |
| 11 Quote without the name | A concluded claim in place of none |
| 12 A directive without a name | `--manuals` fetches the page of the module. Not tried with readers |
| 13 A default from a conclusion | `fill._band`, `pages.names_a_default`, rules for readers |
| 14 Lab | **Not repaired.** No new recipe |
| 15 Two source packages on one release | `upstream.of_source`, and the ranges for other builds are made for each source alone |
| 16 Work orders | Tomcat, Docker, Exim and sudo get one |
| 17 A made-up build that has the fix | `rows._last_without` |

Two more came up on the way. A module that is loaded and not used was called open (`program-module`, slot `used_with`). Packages of JBoss Web Server pass for packages of the distribution: the scanner now knows their mark (`internal/origin`), and an attack tries it. Every cause has a test, most of them in `front/tests/test_trial.py`, `back/tests/test_trial.py` and `tests/test_stream.py`.

**The new class against the checks that exist.** Builds between two minor releases were tried on all nineteen released checks, on versions and without a lab. **Six called such builds "not affected":** CVE-2023-4911 (45 builds), CVE-2024-6387 (3), CVE-2026-9256 (2), CVE-2023-48795, CVE-2025-62168 and CVE-2026-42945 (1 each). They have rows for these builds now, and the attack finds nothing more. For CVE-2025-4598 the change log does not name the flaw, so 38 builds of systemd are a question for a person.

**A mistake of the repair itself.** The first version put one range over all builds of a gap. That would have called every repaired glibc of RHEL 9.3 open, because `2.34-83.el9_3.7` sorts below `2.34-83.5.el9`. Each build has a row of its own now, and the case is a test. I found it by looking at a kernel of the second set, not by a test.

## 4. Five other flaws

Drawn by chance from the 32 flaws of batch 2 that were neither in the trial nor in the known set. The pages were fetched the same way.

**No fresh reader was there.** I read the pages myself, after the repair, and each reading stands for both readers. So this shows whether rows, forms and gate work on other flaws. It shows nothing about agreement between readers, about the new rules, or about how often a reader is wrong. I opened the dossiers of `det-2` after the readings were written.

| Flaw | Shape, mine and reference | Form | Gate |
| --- | --- | --- | --- |
| CVE-2019-14287 sudo | a rule in sudoers, the same | version, `wo-sudoers` | accepted, T2 |
| CVE-2023-22809 sudo | a rule in sudoers, the same | version, `wo-sudoers` | accepted, T2 |
| CVE-2026-109619 PHP | version, the same | version | accepted, T2 |
| CVE-2023-0386 kernel | module `overlay`, the same | `kernel-module` | falls back, lab missing |
| CVE-2020-1938 Tomcat | connector for AJP and its address, the same | the address alone. The page for a person names the missing part | falls back, lab missing |

On 131 machines of the reference for four of them, 78 open: no wrong "not affected", 2 times silence (packages of other builders of PHP), 1 wrong alarm. For the kernel I wrote nine machines by hand, all right.

**The second set found three faults that the first had not:** a condition told in words got no work order, an attribute of `server.xml` was thrown away because the page writes `address` and the scanner `Connector@address`, and a condition without a setting was left out without a word. All three are repaired, so this set is used up as well.

## 5. What is still open

- **No condition has been proven on a machine.** The lab knows nginx and Samba among these programs. The images for Samba were not there, and other teams kept the machine above the load of 12 at which the lab may start for nearly all of the time. MongoDB, Apache, Postfix and kernel modules need recipes. Until then the engine gives version rows for them, and those are louder than the conditions (78 wrong alarms in place of 47).
- **The known set** was run again without a lab (`bench/scores/2026-12-26-without-a-lab-after-the-trial.json`): 0 wrong safe answers in 19 flaws, 27 wrong alarms, 10 of 11 planted errors caught, as before. The held-back part was not run, because its file was not at hand, and neither was the benchmark with a lab. By decision F10 this version may not count as "not worse" before both have run.
- **A second blind trial is needed**, with new readers, the new rules and flaws that nobody has used. Both sets of this page are known to the engine now.
- One family of models read, answered and repaired. Nobody but agents has looked at any of this.
- The rows of the bundles still call builds between two minor releases clean, for every flaw. That concerns far more machines than these checks.
- The change logs of CentOS Stream do not name every flaw, and cover neither module streams nor packages that Stream does not have, such as `nginx` in Stream 10.
