# The back half of the detection engine: what the first runs showed

2026-12-26, branch `forge`. The contract is `docs/DETECTION_ENGINE.md`. This page says what was run, what it found and what it did not find.

> **A fault of the lab, and what became of the numbers.** For nine hours of this day the lab did not check whether the program really ran on its machines. The status of that question was overwritten by an `echo`, so the answer was always yes. The settings were proven all the same, by the program's own test. An impossible result showed it: sshd was "started by inetd" on a machine without inetd. Everything about machines on this page was measured again after the repair (`84a1dfca`), and a test runs the script with steps that fail. Two results changed: one counterexample of Samba had been found on a machine where nothing ran, and has a recipe of its own now, and one state of the domain controller had been called proven.

## 1. Can code do what thirteen agents did by hand?

Agents attacked the twelve checks of batch 1 for a day and wrote down 91 counterexamples. Two older samples add one each, so 93. CVE-2026-9256 was attacked together with CVE-2026-42945 and has the same 17, so 76 are different.

`bench replay` ran the library against the checks as they were **before** their repair (commit `0dd90a2`), with the scanner built from that commit. `bench/replay.yaml` says for each counterexample which step of the library counts as finding it. That file was committed before the library ran for the first time (`08a9965`) and has not changed since.

| Flaw | Counterexamples | Found on the first complete try | Found now | Of these with versions only |
| --- | --- | --- | --- | --- |
| CVE-2026-123158 (OpenSSH, Alpine) | 10 | 7 | 10 | 1 |
| CVE-2023-48795 (OpenSSH) | 13 | 11 | 13 | 4 |
| CVE-2019-15107 (Webmin) | 2 | 2 | 2 | 0 |
| CVE-2020-1472 (Samba) | 13 | 13 | 13 | 1 |
| CVE-2025-10230 (Samba AD) | 9 | 7 | 9 | 1 |
| CVE-2026-42945 (nginx) | 17 | 14 | 16 | 2 |
| CVE-2026-9256 (nginx) | 17 | 14 | 16 | 2 |
| CVE-2019-11043 (PHP-FPM) | 1 | 1 | 1 | 1 |
| CVE-2024-48990 (needrestart) | 2 | 2 | 2 | 2 |
| CVE-2025-4598 (systemd-coredump) | 2 | 2 | 2 | 2 |
| CVE-2025-62168 (Squid) | 4 | 4 | 4 | 4 |
| CVE-2026-24061 (telnetd) | 1 | 1 | 1 | 1 |
| CVE-2024-6387, CVE-2021-23017 (samples) | 2 | 2 | 2 | 0 |
| **Sum** | **93** | **80** | **91** | **21** |

- **80 of 93 on the first try, 91 of 93 now.** Among the 76 different ones that is 66 and 75.
- The 11 in between were mistakes of the recipes, not missing ideas: a service that did not stop, a scan with the wrong account, a quote that a shell swallowed, the test command of the wrong program. They were repaired after their result was seen, so the second number is what the library can do and the first is what to expect of a recipe that nobody has run yet. The first tries of CVE-2026-123158 and CVE-2023-48795 ran with the check described above, the others without it.
- **Not found: B17**, for both nginx flaws. It is a wrong *alarm*: a module build of RHEL 9 that has the fix, which only its change log says. The library reads no change logs.
- **What the numbers do not say.** The library was made from these counterexamples, so finding them again is the least it must do. The better sign: 70 of the 93 belong to a class that another flaw has shown too, and all 70 are found. How it does on flaws that nobody has attacked is for the blind trial.
- The steps that `replay.yaml` names took about 20 minutes, with two containers at a time. The agents took a day.

One counterexample was a lesson about truth. In W7 `testparm` says that WINS is off, and the `samba` daemon keeps it on: the two programs of one package read the file in two ways. The recipe asks the reader of the daemon now.

## 2. What it found that nobody had found

All of these were wrong "not affected" or "not exposed" answers of the present engine. Each is repaired and has a test that fails without the repair. They are on `forge`, and on the branch `forge-repairs-2` on top of `console-final`.

| Found by | Fault | Commit |
| --- | --- | --- |
| versions | An rpm with a raised epoch counted as a later version when a row ends at the version of the software: squid 8:5.5 against 7:7.2 | `ac78d1f` |
| versions, against the released checks | The same on CentOS for a package of any named builder: webmin 1:1.920-1 against 1.930 | `8124a6b` |
| a state in the lab | After an update of Webmin the old `miniserv.pl` runs on, and the scan said "not affected". The program file of the process is perl, which the update leaves alone | `5c6ba67` |
| the table of states of CVE-2026-9256 | Two branches of a project are two rows. nginx 1.22.1 on Debian 12, in a package that nobody can place, is in the range of one. That one was dropped as doubtful, and the row of the other branch answered "not affected" | `2a61751` |
| an attack on the new check of CVE-2025-62168 | A comment in `squid.conf` that ends in a backslash was joined with the next line, so `email_err_data on` behind it was not seen. Squid skips comments and empty lines first | `612d9fc` |
| the full run of the benchmark, with the check of CVE-2026-123158 | sshd that is started with an empty environment and a long name of its file shows a cut title, with a byte of the old text behind it. The scanner took that byte for the arguments, read the default file and said "not exposed" | `f7a991a4` |
| the attack on Squid again | A copy of a program under another name was compared by reading both files whole, with room for 4 MB. Squid has 7.5, so a scan of the machine itself or of an image missed it. A scan over SSH was not affected | `612d9fc` |

And in the engine that makes checks:

- The gate looked at the first view only. A "not exposed" as root hid a "not affected" of another account, and the check fell back in place of being refused.
- The library asked about builds of others only with the name of a builder. The fourth fault above was therefore found by the table of states and not by the library. It asks both ways now, and then finds it with the old scanner 12 times.
- No code asked about module streams, although the contract had the class. It does now.
- For a new flaw the lab took every image with the right program. One with a fixed build would have looked like a wrong safe answer. The lab reads the packages of an image first.
- The form of CVE-2024-47176 said that cups-browsed listens when nothing is set. The lab showed that 1.28.17-3 of Debian 12 does not. The released check says "unknown" there, so no wrong answer went out.
- A row of Debian that ends too early was seen by nobody. The day on which the build was published shows it now (`dates`). All 19 checks pass: none of their dated fixes is older than the day of disclosure.
- Facts for a row that names a source package had a package with the name of the source. That gave five false alarms about CVE-2025-26465 before it was repaired.

## 3. The states of the table, on machines

Each check here was written by code from the known form of its flaw. Then every state of its table that a recipe can build was built, shown with the program's own test, and asked as root, as an account without root, and from outside like an unpacked image. One container at a time.

| Flaw | Shape | States that a container can hold | Built and proven | Cannot exist | Not built |
| --- | --- | --- | --- | --- | --- |
| CVE-2024-6387 (OpenSSH) | `server-setting` | 25 | 24 | 1 | |
| CVE-2026-123158 (OpenSSH, Alpine) | `server-setting` | 26 | 25 | 1 | |
| CVE-2021-23017 (nginx) | `server-setting` | 25 | 20 | 2 | 3: no image of this nginx with systemd |
| CVE-2019-15107 (Webmin) | `server-setting` | 25 | 19 | 1 | 5: 4 need an init system that the image lacks, and nobody knows what an empty value means |
| CVE-2023-48795 (OpenSSH, RHEL 9) | `setting-combination` | 26 | 25 | 1 | |
| CVE-2026-42945 (nginx) | `related-directives` | 30 | 28 | 2 | |
| CVE-2026-9256 (nginx) | `rule-text` | 29 | 27 | 2 | |
| CVE-2020-1472 (Samba) | `server-role` | 29 | 28 | 1 | |
| CVE-2025-10230 (Samba AD) | `server-role` | 29 | 26 | 2 | 1: two domain controllers on one machine |
| CVE-2024-47176 (cups-browsed) | `file-setting` | 18 | 17 | 1 | |
| CVE-2025-26465 (OpenSSH client) | `file-setting` | 18 | 13 | 4 | 1: a client that is still the old one |

**252 states, no wrong "not exposed" or "not affected", one wrong alarm.** Four are the known limit that an account without root, or for cups-browsed anybody, does not see an old process. "Cannot exist" means that the program refuses the text, or has no such thing.

The wrong alarm is about the OpenSSH client: `ssh` takes the first of two values, and the shape `file-setting` looks at all of them.

## 4. One check the whole way

CVE-2025-62168 (Squid) went from the pages of the vendor to a tier: claims, form, 30 states, a check with 64 tests, machines, attacks, gate. No model took part. The pages are real, and the two readings behind the claims were written by hand by the agent of the front half.

| Try | Decision | Why |
| --- | --- | --- |
| 1 | Falls back to its versions, T2 | Two attacks fooled the check, and 9 classes had not run (that lab had the fault, too) |
| 2 | Ended by a scan that took more than two minutes on the busy machine | The lab now loses one case and keeps the rest |
| 3 | Accepted, with the lab that did not check whether Squid ran | Void |
| 4 | **Accepted for review, T1** | 23 states proven and 2 impossible, 87 cases of 22 classes without a wrong answer, 7 classes do not apply, all 3 changes of the form noticed |

- Both attacks of the first try were faults of the scanner and not of the check (section 2, the last two rows). They are repaired, and Squid itself says so in the recorded answers.
- 37 texts were refused by Squid and count as "it never runs like that". Six more machines did not come into the state that was wanted and prove nothing.
- Four things wait for a person: a Squid without a package gives no finding, a package `squid3` that no row names gives none either, an account without root does not see an old process, and a file that is changed within two seconds after the start counts as read.
- **T1 here means one build of one release** (5.7-2+deb12u3 on Debian 12), in a container with systemd. The rows for Red Hat and Alpine were tried with versions only.
- It took 51 minutes at a load of 20 to 50, one container at a time. A run with the finished machines takes half a minute.

## 5. The benchmark

`bench run` takes the 19 flaws of the known set and the 6 of the held-back part from their form to a score, plants 13 errors, and writes one file. Both runs are in `pipeline/provaforge/forge/bench/scores/`: `2026-12-26-without-a-lab.json` and `2026-12-26-with-a-lab.json`.

| | Without a lab | With a lab |
| --- | --- | --- |
| Wrong safe answers outside of the known limits | 0 | 0 |
| Wrong safe answers that the contract names as known limits | not counted | 61 cases: 29 an old process, 16 a program without a package, 8 a file that was changed right after the start, 7 a package name that no row has, 1 a second build of a program that is not a listed server |
| Wrong alarms | 27, all of one kind: a build with the fix of an older branch, installed on a release whose row knows one branch only (PHP-FPM 6, systemd 21) | 28: the same, and the OpenSSH client that takes the first of two values |
| "Unknown" on machines whose truth is known | 336 | 580, on more machines |
| Planted errors caught | 10 of 11 | 12 of 13 |
| Accepted for review | the 6 version-only checks of the open set, as T2 | the same 6 |
| Conditions accepted | none, because without a lab nothing about a condition was proven | none, because the forms of the known set have no claims behind them |

**What the back half alone would give, next to the released check of today:**

| Flaw | Back half alone | Today | What is missing for more |
| --- | --- | --- | --- |
| CVE-2024-6387 | T1 | T1 | |
| CVE-2025-62168 | T1 | T2 | |
| CVE-2026-123158 | T1 | T2 | |
| CVE-2020-1472 | T1 | T3 | |
| CVE-2023-48795 | T3 | T2 | The words of the vendor |
| CVE-2026-42945, CVE-2026-9256 | T3 | T3 | The shape allows no more |
| CVE-2021-23017 | T2 | T1 | An image of this nginx with systemd |
| CVE-2024-47176 | T2 | T1 | Three attack classes that no recipe of cups-browsed builds |
| CVE-2025-10230 | T2 | T3 | Two domain controllers on one machine, and five classes |
| CVE-2025-26465 | T2 | T3 | Seven classes. Most of them are about a server, and this is a client |
| CVE-2022-41741 | T2 | T3 | A recipe: no image has this module |
| CVE-2019-15107 | T2 | T2 | An image of Webmin with an init system, and eight classes |

- **A T1 in the first column is not a released T1.** It says that states, attacks and mutations passed. The forms were written by hand, no reader worked on them and no person has read the result.
- T1 is a proven condition, T3 a condition that cannot be proven all the way, T2 versions only. For five flaws the released check says more than the engine would let it say now (CVE-2021-23017, CVE-2024-47176, CVE-2025-10230, CVE-2025-26465, CVE-2022-41741). The engine is stricter there: it wants every state and every class on a machine. The attack on the released checks in section 6 found nothing wrong with the first four. It built no machine for the fifth.
- **Nobody catches the thirteenth planted error:** a row that ends right below the real fix, while no page names the right version and no day speaks against it. The check would call the last affected build clean. Only a second feed could show it.
- The held-back part was drawn by chance from the version-only flaws of batch 2. Its file lies outside of the repository (sha256 `965aa9eaed9ffcb4111bec69e060cae79cffe42c9b2bbd516a36c0fc8b578978`), and no result, log or commit names a flaw of it. It holds no flaw with a condition: that needs a form from a person.
- The run with a lab took 2 hours 13 minutes, two containers at a time, and started none while the load of the machine was above 12.
- The score names the engine 2bf6001cdee1. These are the first digits of the hash of the program file, which was built from the commit f7a991a4, with all repairs to the scanner.

## 6. The released checks

`attack --lab` ran the whole library against all 19 released checks of the present content: 32,802 cases, 1,079 of them machines that were built and proven, for the 12 checks whose program has a recipe.

**Outside of the known limits: no wrong "not exposed", no wrong "not affected", no secret in an answer, and silence on the machines of other flaws.** 50 wrong alarms.

**The 38 known limits are wrong safe answers as well.** The contract names them, a person has to accept them, and they stay until the scanner can see more: 19 times a process from before the update (plus 5 times as a state), 7 times the same program under a package name that no row has, 6 times a file that was changed within two seconds after the start, once a second build of a program that is not a listed server.

| Check | Tier | Machines | Wrong alarms, by kind |
| --- | --- | --- | --- |
| CVE-2024-6387 | T1 | 148 | A safe value that is given on the command line |
| CVE-2021-23017 | T1 | 72 | |
| CVE-2024-47176 | T1 | 54 | |
| CVE-2020-1472 | T3 | 151 | A service that is off |
| CVE-2025-10230 | T3 | 91 | A service that is off |
| CVE-2026-42945 | T3 | 127 | A service that is off |
| CVE-2026-9256 | T3 | 128 | A service that is off |
| CVE-2025-26465 | T3 | 41 | The second of two values |
| CVE-2023-48795, CVE-2025-62168, CVE-2026-123158, CVE-2019-15107 | T2 | 267 | Every safe setting, because these checks know versions only |
| The other seven | T2, T3 | 0 | 27 from versions: a fix of an older branch on a release that knows one branch |

- One limit is new in the contract: next to a fixed package a cups-browsed that somebody built himself is called "not affected", because the scanner does not list the instances of that program. The first run counted it as a wrong safe answer, and by the letter it is one. It stands in `docs/LIMITS.md` and as a work order.
- Ten more "wrong" answers of that first run were mistakes of the library. In four cases the program was never started, so the machine was not open. Six asked about builds of Alpine that have the fix. Both are repaired, and the cases ran again.
- 4 of 431 changes to the released checks are noticed by no test, all in CVE-2024-47176: three in a mitigation that changes no verdict, one in a second name of the setting.
- `not run` is said per class in the result. For Webmin, for example, no machine has an init system, so nothing is known about units there.
