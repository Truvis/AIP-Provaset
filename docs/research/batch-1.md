# Batch 1: acceptance gate

Twelve CVEs from part B of `coverage.md`, each with a dossier in `content/dossiers/`. This is the gate of section D4, run on 2026-12-25 by an agent that wrote neither the detections nor the attacks. **No person has reviewed anything here.** `reviewed_by` and `approved_by` are empty in every file, and `may_lower` is false.

## Result

- **The attack step found something in all twelve: a wrong "not exposed" or "not affected" in eleven, and an affected package without any finding in CVE-2019-11043.** All twelve are repaired, and none reaches tier `T1`. Four are `T3` with a condition, eight are `T2`, version only. Three of the eight had a condition and lost it.
- After the repair no wrong "not exposed" and no wrong "not affected" is left among the counterexamples, with one exception that no scan of packages can see: **a daemon that still runs the old program after the update**. It needs a person's acceptance by name, or a new fact.
- **So two lines of the gate are open for the batch**: that acceptance, and one embedded test per state, which 55 states have only as a lab fixture. The twelve are ready to be read by a person, not ready to be released.
- The price is noise. Eight detections report every affected version as exposed. The other four say "exposure unknown" where they said "not exposed" before.
- **Two of the seven older samples do not pass this gate**, CVE-2024-6387 and CVE-2021-23017. See "The samples".

## The table

"Answers" counts the fixtures by the answer they got. A fixture that got one answer live and another offline counts in both. Fixtures where the CVE does not apply or the package is fixed are not in the count.

| CVE | What it checks | Tier | States proven in the lab | Attacks tried | Attacks that succeeded, and what was done | What stays unknown | Look at this most closely |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2026-123158 | OpenSSH server of Alpine before 10.6_p2-r0 | T2 | vulnerable by default and by setting, fixed, client only, passwords off (wrongly exposed), old branch with a newer build. Answers: 30 exposed, 1 version unknown | 42 | 10 attempts, 9 states: six ways around the mitigation, a newer build, an old daemon, one wrong "exposed". Condition dropped, second rows. **The old daemon stays** | Whether passwords are accepted at all. A daemon older than its package | The sentence "accept by name" for the old daemon. The lower ends of the Alpine rows, which follow a rule. The rows that call Debian "not affected" although the tracker says "unfixed": its note gives the reason |
| CVE-2023-48795 | OpenSSH server and client below 9.6p1 or the backported fix | T2 | default on Debian, RHEL and Ubuntu, strict lists (wrongly exposed), fixed, client only, half updated. Answers: 28 exposed, 1 version unknown | 28 | 13 attempts: eight around "not exposed", four through the rows, one wrong "exposed". Condition dropped, second rows for server and client | Whether the affected algorithms are switched off. Dropbear, libssh and other SSH software | The second rows of RHEL 8.6, 8.8 and 9.2: a host there with the main stream build is affected until 8.0p1-19.el8_9.2 or 8.7p1-34.el9_3.3. Fixed FIPS builds are reported |
| CVE-2026-24061 | telnetd of GNU inetutils | T2 | each way to start telnetd, switched off, fixed, held back, only the sibling packages. Answers: 12 exposed | 11 | 1: a build of Debian 12 on Debian 11. Second rows. One sentence of the summary was wrong and is gone | Whether anything starts telnetd. telnetd without a package | Switched off is the packaged default and is reported as exposed. Is that wanted? |
| CVE-2019-15107 | Webmin 1.882 to 1.921 from the project | T2 | 1.881 to 1.930, every spelling of `passwd_mode`, a second instance, no package entry (no finding). Answers: 22 exposed, 1 version unknown | 27 | 2: a second instance and another file. Condition dropped | Whether expired passwords can be changed, for 1.891 to 1.921 | The default install of 1.891 to 1.921 is reported as exposed although the vendor calls it safe. Platforms were chosen by the author |
| CVE-2026-42945 | nginx `rewrite` with a question mark in the replacement, followed by an unnamed capture | T3 | rules in every place nginx reads them, fixed, both branches of nginx.org, source build, module build, Debian, Ubuntu, RHEL. Answers: 24 exposed, 35 exposure unknown, 1 not exposed, 40 version unknown | 83 | 17 kinds: 12 "not exposed", 4 "not affected", 1 wrong "exposed". Condition says unknown in place of "not exposed", three engine changes, lower ends of two rows | Every affected nginx in whose file the rules were not found. An nginx in a place nobody looks at. An old process | The guard `("nginx" in pkg \|\| ...)`: it is the only way to "not exposed". R10 and R11 of `break.md`: which uses of a capture count |
| CVE-2026-9256 | nginx `rewrite` with overlapping captures | T3 | as above. Answers: 30 exposed, 51 exposure unknown, 1 not exposed, 40 version unknown | 77 | 17 kinds, the same causes and repairs | As above | Overlap is not checked, so harmless rules with two captures side by side are reported. The fixed branch 1.30.2 from a PPA is called affected |
| CVE-2019-11043 | PHP-FPM below 7.1.33, 7.2.24, 7.3.11 and the backports | T2 | behind nginx and lighttpd, on TCP, stopped, fixed, RHEL, Ubuntu, sury.org, remi, Software Collections. Answers: 23 exposed, 2 version unknown | 8 machine states, and the published versions | 1: packages whose name no row had gave no finding. 17 rows with the names of sury.org, remi, webtatic and IUS | The setting of the web server, which can be on another machine. PHP outside the package manager | The names of IUS were not confirmed: the repository is gone. PHP 5.x and 7.0 of these builders are always affected, also with the fix |
| CVE-2025-62168 | Squid below 7.2 and the backports | T2 | every way to set `email_err_data`, fixed, `squid-openssl`, RHEL, Debian 11 with an old Squid. Answers: 25 exposed, 3 version unknown | 7 machine states, and the published versions | 3: Squid 3 kept through an upgrade, builds of interim releases of Ubuntu, a package named `squid3`. Rows added, lower ends corrected | Whether `email_err_data` is off | A Squid with `email_err_data off` is reported as exposed. The rows for `squid3` end at 7.2, which means always |
| CVE-2020-1472 | Samba as a domain controller, `server schannel` | T3 | both defaults (4.7 and 4.8), every spelling and place of the unsafe line, client only, fixed, Ubuntu and RHEL. Answers: 19 exposed, 44 exposure unknown, 1 not exposed, 4 version unknown | 26, and 71 configurations by script | 13: 12 "not exposed", 1 "not affected" in a half-finished update. Condition says unknown in place of "not exposed", `samba-libs` named | Every affected Samba whose file does not show both parts, also a plain file server | A plain file server is reported at "critical" with "exposure unknown". `samba-libs` puts Ubuntu desktops on the list, as not exposed. RHEL keeps the gap of the half-finished update |
| CVE-2025-10230 | Samba AD domain controller with WINS server and `wins hook` | T3 | each part missing, hooks that look empty, backports, Debian 13, Ubuntu 24.04, RHEL 9 with Samba from elsewhere, a file server on Debian 13. Answers: 14 exposed, 92 exposure unknown, 1 not exposed, 2 version unknown | 17, and the same script | 8 "not exposed", and 1 "not affected" by evaluation only. Condition says unknown in place of "not exposed", a row for `samba-ad-dc` | Every affected Samba whose file does not show all three parts | "Not exposed" on Debian 13 and Ubuntu 25.10 rests on the version string and on the missing package `samba-ad-dc`. Is that pattern tight enough? |
| CVE-2024-48990 | needrestart below 3.7-3.1 and the backports | T2 | default, workaround in every form (wrongly exposed), fixed, Debian and Ubuntu. Answers: 11 exposed, 1 version unknown | 9 | 1: the build of testing on Debian 12. Second rows | Whether the workaround is in effect | The reason why the workaround is not read: the configuration is Perl |
| CVE-2025-4598 | systemd-coredump, in the package that holds the helper | T2 | Debian 11 and 12, backports, RHEL 8 to 10, files that set the mitigation or take it back. Answers: 46 exposed, 3 version unknown | 12 | 1: builds of the Hyperscale SIG on RHEL 10. And 197 pairs of version and release by evaluation. Rows added | The live kernel settings, which containers share with the host | RHEL 7, 8 and Ubuntu 20.04 are off by default and reported as exposed. "Not affected" for Ubuntu 16.04 and 18.04 rests on Ubuntu's word |

"Attacks tried" is the number the break report gives. The reports count in different ways: attempts, machine states, or groups of states. Do not compare them. `gate.md` in each dossier goes through every counterexample.

## The gate, line by line

| Line of D4 | Result |
| --- | --- |
| Rows come from a feed and match it on the day | Checked with `provaforge research` and `rows` on 2026-12-25. Every row the feeds gave is in the detections, except these. Left out with a reason in the dossier: Alpine 3.21 to 3.23 for the two nginx CVEs, RHEL 9.0 for CVE-2026-42945, RHEL 5 for PHP, and the row of the project itself for CVE-2026-123158. Written as "not affected" against the feed: Debian for CVE-2026-123158, because the note of the tracker says that its packages are not affected. Outside the scope of the research, so `version_unknown`: Alpine before 3.19 for CVE-2020-1472. **The second rows are not in any feed.** For Debian and Ubuntu they come from published versions. For RHEL and Alpine the lower end follows a rule |
| The flawed binary package is named | Yes, in all rows that name a source package. Exceptions: needrestart, which builds one package, and `squid34` on RHEL 6 |
| Quotes are found again at their address | Yes for the four detections with a condition, and for the samples. The version-only ones hold no quote. The quotes of their dossiers were checked by the breakers, not again here |
| Lint and embedded tests | `provaset lint` passes for 19 of 19. 755 embedded tests, none fails |
| One test per state | Not for all. 482 states in twelve tables. 423 have an embedded test with their name. 55 have a lab fixture and no such test, most of them because the two nginx files are at the limit of 64 tests. Three entries say that a state does not exist. One, `u20-replaced-unit-not-enabled` of CVE-2020-1472, has neither: it needs systemd, and the condition no longer reads units |
| Lab, live and offline, with and without root | All 404 fixtures, live as root, live without root and offline, each with all 19 detections. Six fixtures over SSH as well and four over HTTP. 30,984 checks: 30,468 as expected, 288 on an answer the state table accepts next to the first one, 228 on a known limit, none failed |
| No wrong "not exposed" or "not affected" | None in the lab. Every version that Debian and Ubuntu published was put on every release with a row: 39,511 pairs for nine detections of the batch, none wrong (`lab/tools/published_versions.py`). Not in that check: Webmin and Alpine, which have no such lists, and PHP, which only the breaker compared. The old daemon after an update is the known exception |
| Mutation check | No change survives in the twelve detections. In the samples three survive, all in the mitigation of CVE-2024-47176, which never changes a verdict |
| No new finding on other fixtures | Every detection was scanned on all fixtures. No finding that was not expected |
| No secret in the evidence | The harness searches the report for planted markers. None found |
| The break report exists and is answered | Yes, `break.md` and `gate.md` in each dossier |
| Nothing left the lab, no exploit code | Yes. Containers ran on networks without a route. States are proven by version and configuration |

## The runs

| Run | Result |
| --- | --- |
| The 65 fixtures with counterexamples, with the detections **before** the repair | 265 of 4,984 checks failed. Every counterexample was reproduced, and nothing else failed |
| `lab/e2e.py`, all 404 fixtures, all modes, after the repair | 30,984 checks, none failed. In 29 groups and one more for SSH, because the disk does not hold all images. **Not as one `make e2e`** |
| `provaset lint` and `test` | 19 of 19, 755 tests |
| `lab/tools/mutate.py` | 362 changes, 3 survive (see above) |
| `lab/tools/published_versions.py` | 13 detections, 49,697 pairs, no version wrongly clean, none wrongly affected on its own release |
| `go test ./...` and `go vet ./...` | Pass |
| `pytest` | Passes. One test compared a fixed time with the clock and failed on this day. It is repaired |
| `lab/test_e2e.py`, `lab/selftest.py`, `schema/check.py` | Pass |
| The steps of `lab/demo.sh` | Pass, 29 checks. The script expected 7 detections and counts them now. Run from a copy with other container names, and with one container off the default bridge, which is broken on this machine |

After the lab run only summaries and embedded tests of six detections changed. Rows, conditions and engine are the ones that ran.

## What the attack found beyond the single CVE

1. **A second build of the same software.** The scanner took the first nginx in `PATH` for the only one. It now judges every program in the known places on its own.
2. **A build of another release sorts above the fix.** One row per release cannot see that. The rows have a second range now, made by `lab/tools/other_builds.py`. Detections that the pipeline drafts do not have it.
3. **A higher epoch beat every bound.** It gives `version_unknown` now.
4. **"Not exposed" needs proof that there is no other.** The facts name one file, one unit, one process. That is enough for "exposed" and not for "not exposed".

The changes to the engine are in `internal/eval`, `internal/collect` and `internal/model` and hold for all detections. They are described in `docs/SPEC.md` sections 4, 5 and 8.

## The samples

The seven older detections were not part of the batch. They were run through the same checks.

| CVE | Tier | Gate | Why |
| --- | --- | --- | --- |
| CVE-2024-6387 | T1 | **Not passed** | sshd that runs under another name and listens on a port: `affected_not_exposed`. Measured in a container |
| CVE-2021-23017 | T1 | **Not passed** | nginx started with an empty `-g` and `-c` with a file that has a `resolver`: `affected_not_exposed`. Measured in a container |
| CVE-2022-41741 | T3 | Not passed | The same fact and the same kind of condition. Not measured. No fixture where it is exposed |
| CVE-2024-47176 | T1 | Open | Not attacked. An option on the command line of cups-browsed is a known gap (`content/README.md`). No second rows |
| CVE-2025-26465 | T3 | Holds | The condition is never false while a client is installed. No fixture where it is exposed |
| CVE-2021-3156, CVE-2023-4911 | T2 | Open | No second rows, so a build of another release can get a wrong "not affected" |

The two measured cases are **not** fixtures. With the right verdict they would fail, and nothing in the harness may excuse a wrong "not exposed". To repeat them: start `ssh-vuln-off`, make `/run/sshd` with mode 755, link `/usr/sbin/sshd-mgmt` to `/usr/sbin/sshd`, start that with `-p 2222` and scan. Start the image of `nginx-vuln-off`, write a file with a `resolver` line, start `nginx -g "" -c <file>` and scan.

## Decisions for a person

1. **What becomes of the samples.** To pass the gate, CVE-2024-6387 and CVE-2021-23017 would have to say "unknown" like the batch, and lose tier `T1` and the feature-off state that the demo shows. Or their "not exposed" is accepted by name with its gaps. Until then it should not be shown as proof that a machine is safe.
2. **The old daemon after an update.** Accept it by name, or build a fact that compares the start of a process with the time its program was replaced.
3. **A condition that is never false.** The lint asks every condition for a test that expects "not exposed". If it accepted conditions that can only say "exposed" or "unknown", CVE-2026-123158, CVE-2023-48795 and CVE-2019-15107 could have theirs back, and safe machines there would be "unknown" and not "exposed". The conditions are in commit 63f5c55.
4. **The derived lower ends** of the RHEL and Alpine rows.
5. **Noise.** A plain Samba file server is reported as "exposure unknown" at "critical".

## Not done, not verified

**Done since, on 2026-12-25:** the merge with the present engine, both Samba conditions with `ini`, the rule on backports, and the gate again. [known-set.md](known-set.md) has the result. The first point below is history.

- **This branch does not fit the present `main` yet.** `main` got the coverage work (commit aed6f1b) while the gate ran. A trial, without changing anything, showed conflicts in nine files: `internal/eval/applicability.go`, `schema/facts.schema.json`, `docs/SPEC.md`, `docs/AUTHORING.md`, `docs/LIMITS.md`, `lab/README.md`, `lab/e2e.py`, `lab/selftest.py` and `lab/test_e2e.py`. The scanner of `main` refuses 6 of the 19 detections as they are, and a refused detection is skipped in a scan:
  - CVE-2020-1472 and CVE-2025-10230: `kv` is not allowed for `smb.conf` any more. Both conditions have to be written again with the `ini` fact.
  - CVE-2025-10230, CVE-2024-48990 and CVE-2025-4598: `main` answers `version_unknown` for a package from backports. This branch has rows for these backports, and six tests expect "exposed" or "not affected" from them. Somebody has to decide which rule holds.
  - CVE-2026-42945 and CVE-2026-9256: their tests use `others` of the product fact, which this branch adds.

  After the merge the whole gate has to run again, because both sides change how a version is judged.
- Some counterexamples have no fixture of their own, because their facts are those of another state: Z9, Z11, Z12 and Z13 of CVE-2020-1472, W7 to W9 of CVE-2025-10230, T18 of CVE-2023-48795. Embedded tests hold them.
- Red Hat's affected OpenSSH, Samba and nginx builds are for subscribers. The lab uses rebuilds with the same version string.
- Nothing ran on a real host or in a virtual machine, and nothing on another architecture than amd64.
