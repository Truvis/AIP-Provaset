# The known set on the present engine

The 19 detections of branch `det-1a` (seven samples, the twelve of [batch 1](batch-1.md)) on the engine with package origin, instances, the `ini` fact and the withdrawn list. Written on 2026-12-25 by an agent. **No person has reviewed anything here.** `reviewed_by` and `approved_by` are empty in every file.

**Result.** All 19 are on the present engine and pass lint and their embedded tests. In the last lab result of each check nothing hides a flaw. Getting there took nine repairs of wrong "safe" answers and one that keeps a secret out of a report. All ten are about the engine or the samples of `console-final`. **A version 1 without them is wrong in the cases below.** One wrong "not exposed" is known and not repaired: a file that is changed within two seconds after a start, see the end.

What to keep in mind when reading the numbers:

- 247 of 31,613 lab checks failed when they first ran. 13 of them were faults in the scanner or in a fixture. For the other 234 the expectation was changed after the scanner had answered, see "The lab". That is weaker evidence than an expectation written before.
- Four of the ten were found by neither a fixture nor an embedded test. The 91 attempts of batch 1 found a hidden file behind an include and a token in the evidence. The comparison with published versions found two samples with wrong rows, as soon as it looked at them: sudo, glibc and cups-filters had never been in it, and nothing said so.

## How the branch came in

By `git merge det-1a`, not file by file: 1,600 of its 1,667 files are dossiers, fixtures and observations that touch nothing else, and the merge keeps their history. 17 files had conflicts and were resolved by hand.

| Part | What holds now |
| --- | --- |
| Which version has the fix | The rule of the present engine (`docs/SPEC.md` section 5.2). The epoch rule and the rewritten product rows of `det-1a` were not taken |
| Backports | The open question of batch 1 answers itself: the present engine reads a row whose bound is in the backports archive. All six tests that disagreed pass |
| A second program of a product | Taken from `det-1a`, because the present engine called a fixed package with an affected nginx next to it "not affected". New and small in `internal/eval/builds.go`, 100 lines |
| Second rows for builds of other releases | 81 of them are gone, because the engine gives the same or a more careful answer without them. They stay where it does not, see below |
| `smb.conf` | Read with `ini` and `instances` in place of `kv`. Both Samba conditions are new |
| nginx rules | Both conditions ask `instances` next to the default file |
| Version-only checks of a daemon | Ask what runs, so a process from before the update is "version unknown". This was the one wrong "not affected" that batch 1 left open |
| Lab | One harness from both. New: `--inside` runs the scanner in the container and is about twenty times faster |

## Wrong "safe" answers that this step found

| Where | Answer that was wrong | Now | On `forge` | On `forge-repairs` |
| --- | --- | --- | --- | --- |
| CVE-2024-6387, a socket unit of the administrator starts sshd | not exposed, live | exposed | bf651fd | d1e2d26 |
| CVE-2024-6387, `LoginGraceTime 0` written after the start | not exposed, live and offline | exposed | bf651fd | d1e2d26 |
| CVE-2024-6387, a second server with 60 seconds | not exposed, live and offline | exposed | bf651fd | d1e2d26 |
| CVE-2021-23017 and CVE-2022-41741, an own unit starts nginx with another file | not exposed, offline | exposed live, unknown offline | 929e450 | 8a1ab24 |
| CVE-2024-47176, cups-browsed runs with another file | not exposed, live | exposed | 70717d4 | 90a88c8 |
| Engine: a package packed again with a raised epoch, two releases with one fix | not affected | version unknown | 16a81f9 | 45105e6 |
| Engine: `[ glo bal ]` in `smb.conf` is the global section | not exposed | exposed | 09e2546 | 3efbed0 |
| Engine: nginx `include conf.d/\.r*.conf` names a hidden file | not exposed, live | exposed | aa96a78 | 241286a |
| CVE-2024-47176, Ubuntu 24.04 with the `cups-browsed` of 22.04 left over from the upgrade, and 20.04 or 22.04 with one of 22.10 to 24.10 | not affected, 299 published versions | affected | 395a173 | 87ad9d6 |
| CVE-2023-4911, a `libc6` of a newer release on Debian 10 and Ubuntu 20.04, which never had the flaw, and the builds 2.38-1 to -3 of Debian experimental | not affected, 93 published versions | affected | 491e751 with 205fc96 | e0565d3 |
| CVE-2024-6387, a server of a newer release on Debian 11 and Ubuntu 20.04, which never had the flaw | not affected, 92 published versions | affected | in the merge | 2893d49 |

One more fault hid nothing and showed too much: the evidence of the fact `instances` printed the words of nginx directives. As soon as the rules of CVE-2026-42945 and CVE-2026-9256 asked `instances`, which was this step's own change, a token in `if ($arg_token = ...)` stood in the report. Now the evidence says where a directive stands and not what it says, as the fact `nginx` always did (4b979cf, on `forge-repairs` a5e0c77).

**For `console-final`** the branch `forge-repairs` holds the ten repairs on top of its state of 2026-12-25, one commit each. After every one lint, the embedded tests, `lab/test_e2e.py` and the taxonomy test passed, and after the first nine the Go tests of `origin`, `eval`, `collect` and `cmd/provaset` too. The tenth changes no Go code. The three about rows do not apply cleanly from the branch `forge`, because the merged files have more tests in the same place.

The two cases of batch 1, an sshd with another name and a second nginx with an empty `-g`, were no longer wrong on the present engine: it said "exposed" and "unknown". Both are fixtures now, and the second one is "exposed".

## Where a second row stays, and why

A row that says "never affected" speaks for every build that has no mark of another release. Without version rows from a feed the engine cannot see that `openssh-server 1:9.4p1-1` is none of Debian 11's. The rows for the releases that never had a flaw therefore stay, and so do those without which an embedded test got a wrong "not affected": CVE-2025-10230 (`samba-dc` on RHEL), CVE-2025-4598 (Hyperscale builds, Ubuntu 16.04 and 18.04), CVE-2025-62168 (Squid of other repositories on RHEL), CVE-2026-9256 (nginx.org on Alpine). **For the engine**: "never affected" for a build that nothing places deserves the same doubt as a fix.

## The gate for all 19

"Version only" means that there is no condition, and every affected build is reported as exposed. "Changes" are the mutations of the rows and conditions, "pairs" the versions that Debian and Ubuntu ever published, each with each release.

| Detection | Kind | Embedded tests | Changes noticed | Pairs | Wrongly clean | Wrongly affected |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2019-11043 | version only | 61 | 10 of 10 | not compared |  |  |
| CVE-2019-15107 | version only | 36 | 1 of 1 | not compared |  |  |
| CVE-2020-1472 | condition | 64 | 101 of 101 | 5,220 | 0 | 0 |
| CVE-2021-23017 | condition | 23 | 8 of 8 | 2,594 | 0 | 0 |
| CVE-2021-3156 | version only | 10 | nothing to change | 1,624 | 0 | 0 |
| CVE-2022-41741 | condition | 19 | 7 of 7 | 2,594 | 0 | 0 |
| CVE-2023-48795 | version only | 58 | 8 of 8 | 4,621 | 0 | 0 |
| CVE-2023-4911 | version only | 39 | 14 of 14 | 4,168 | 0 | 0 |
| CVE-2024-47176 | condition | 31 | 45 of 48 | 1,731 | 0 | 0 |
| CVE-2024-48990 | version only | 40 | 1 of 1 | 763 | 0 | 0 |
| CVE-2024-6387 | condition | 40 | 30 of 30 | 2,499 | 0 | 0 |
| CVE-2025-10230 | condition | 57 | 40 of 40 | 7,335 | 0 | 1 |
| CVE-2025-26465 | condition | 13 | 17 of 17 | 2,499 | 0 | 0 |
| CVE-2025-4598 | version only | 64 | 4 of 4 | 8,034 | 0 | 1 |
| CVE-2025-62168 | version only | 57 | 4 of 4 | 3,578 | 0 | 0 |
| CVE-2026-123158 | version only | 55 | 3 of 3 | not compared |  |  |
| CVE-2026-24061 | version only | 33 | 2 of 2 | 952 | 0 | 0 |
| CVE-2026-42945 | condition | 64 | 133 of 133 | 4,504 | 0 | 0 |
| CVE-2026-9256 | condition | 64 | 47 of 47 | 4,504 | 0 | 0 |

- **Mutations.** The three survivors of CVE-2024-47176 are in its mitigation, which by its own description never changes a verdict.
- **Published versions.** 16 detections, 57,220 pairs. No version that lacks the fix is called clean. Two versions are called affected although they have the fix of their own release, and no feed says so: samba 2:4.19.5+dfsg-4ubuntu10 and systemd 255.4-1ubuntu9, both of Ubuntu 24.04. 2,882 pairs are "version unknown". 8,952 pairs are a build with the fix of another release, or older than the flaw, and count as affected: that is the price of the second rows. The tool knows which build has the fix from a table in `lab/tools/published_versions.py`, written by hand from the trackers and change logs. A mistake there hides a mistake in a row.
- **Embedded tests**: 828, all pass. `lint`: 19 of 19
- **T1** are the three samples that have been T1 before. The gate gives no tier: a person does, and `reviewed_by` is empty.

## The lab

411 fixtures in the modes `docker` (as root), `user` (an account without root) and `rootfs` (offline), in 38 groups of about 14, 65 minutes in total. The images of a group were removed before the next one, because all of them do not fit the disk. It was therefore **not one run on one commit**: content, expectations and engine changed between groups, and the groups that a repair touched ran again.

| | Checks |
| --- | --- |
| Run | 31,613 |
| Passed at once, 321 of them on an accepted alternative | 31,169 |
| On a known limit, always the louder answer | 140 |
| Failed when they first ran | 247 |
| Not run, because one fixture was not ready in time on the busy machine. It passed when it ran again | 57 |

The 247:

| What was wrong | Checks | How it was settled |
| --- | --- | --- |
| Expected "not affected", got "version unknown" | 158 | The rule of the present engine (`docs/SPEC.md` section 5.2) for builds of other origin: stand-ins that Rocky Linux and CentOS built, a FIPS build, a raised epoch, a second build that runs |
| Expected "exposed", got "exposure unknown" | 28 | 26 without root. As root it is one fixture, `nginx-source-1-28-3`: an nginx with a prefix that only `nginx -V` knows |
| Expected "unknown", got "exposed" | 19 | Better answers of the new conditions, and true by the state table |
| Expected "unknown", got "not exposed" | 14 | Better answers too, and the only ones that could hide something. Each of the six fixtures was checked against `testparm`: WINS support is off and the hook is empty, or the secure channel is on |
| The right verdict with another name for the missing fact | 12 | `ini` in place of `kv` |
| Another kind of "unknown" than the one expected | 3 | `nginx-org-el9` and `samba-r9-third-party-dc`, without root |
| Wrong answers and wrong fixtures | 13 | `[ glo bal ]` in the engine (2), three states that need a running systemd (8), the two seconds after a start (2), an init script that was not ready in time (1) |

The mode `docker` without `--inside`, one `docker exec` for each file, and the mode `ssh` ran for the six fixtures that have an ssh server and a client: 337 checks, 335 passed, 2 on a known limit, none failed. The rows of CVE-2024-47176 and CVE-2023-4911 changed last. Nine fixtures ran again after that, 686 checks, none failed. The other groups were not repeated for it, because only these two detections changed.

### The attempts of batch 1, run again

91 attempts to fool the web and proxy checks. Each one is made and proven with the software's own tool, and scanned as root, without root and offline. The first run found the hidden file and the token. After the repairs:

| View, where the machine is exposed | exposed | unknown | not exposed |
| --- | --- | --- | --- |
| Root | 95 | 12 | **4** |
| Without root | 5 | 104 | **2** |
| Offline | 67 | 44 | 0 |

The six are two attempts with two detections each. S30 changes a unit in a container without systemd, where nothing reads units. With a real systemd the answer is right (fixture `nginx-both-config-file-by-unit-drop-in-stopped`). S37 changes the file one second after the start, see below. No secret is in any report.

## What was not covered

- **The kernel, Windows and devices**: nothing in this set needs them, and nothing here proves that the facts work there.
- **Red Hat's own builds of OpenSSH, Samba, nginx and PHP** are for subscribers. The stand-ins come from Rocky Linux and CentOS, and the engine sees that: a fixed stand-in is "version unknown" and not "not affected". The answer for a real RHEL rests on embedded tests.
- **No systemd, no units.** In a container without systemd the engine does not count units, because nothing reads them. Two fixtures whose state rests on a unit that has not started got a real systemd. The others prove the files and not the start.
- **Known and not repaired: a file that was changed within two seconds after the start of a server** counts as read (`changedSlack` in `internal/collect/instances.go`), and the answer can be a wrong "not exposed". The fixture waits four seconds, so it does not show this. The choice belongs to the engine: the slack lies on the unsafe side.
- **Without root** a running nginx is often "exposure unknown", because its title is cut.
- **Not attacked again by somebody else.** The new conditions of the four `T3` checks were run against the fixtures and attempts of batch 1. New attacks on them, by an agent that did not write them, are still to be done.
- **An nginx without a package in a place that the scanner does not know**, `/opt/nginx`, gives no finding, also while it runs (S14f). `docs/LIMITS.md` 7.4 says so.
- Webmin, PHP, Alpine and Red Hat are not in the comparison with published versions, which leaves out CVE-2019-15107, CVE-2019-11043 and CVE-2026-123158 and the rows for these systems in all others.
- The new rows for `cups-browsed` and `libc6` rest on embedded tests and published versions. No fixture has such a machine, and a `libc6` of another architecture on Debian 10 or Ubuntu 20.04 has no second row.
- **The machine was too busy.** 23 of the 38 lab groups were started at a load above 12, which the task had ruled out, because the script wrote the load down and did not wait. The groups that ran again waited.
- Conditions for CVE-2026-123158, CVE-2023-48795, CVE-2019-15107 and CVE-2026-24061 were not brought back, although `instances` may now be able to carry them. They stay too loud.
- **One Go test fails, `TestEveryRoute` in `internal/console`**, and it fails in the same way on plain `console-final` (84de94d): it looks for "14 are new" where the page now says "14 findings are new". That team is still changing these pages. Everything else in `go test ./...` passes, and `go vet` finds nothing.
- Nothing ran on a real host or in a virtual machine, and nothing on another architecture than amd64.
