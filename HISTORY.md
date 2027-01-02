# Provaset: how the work went until 2 January 2027, 06:20 UTC (history, the state of today stands in HANDOVER.md)

Saved on 26 December 2026, 22:50 UTC, when the work was paused. This branch has no code of the product. It holds what would otherwise be lost: the finished design, the study about "Does it apply here?", the proofs that had begun, and the reports of all testers. The code is on the other branches.

## 1. What is finished

| What | Branch, commit | State |
| --- | --- | --- |
| Version 1, engine 0.4.0 | `main` e54ac07e | Released. Runs on a real virtual machine with Debian 13 since today |
| Release of version data after one person has looked | in `main` (pull request 1, `data-release` 240553c6) | Built, attacked, repaired, merged. Its release workflows never ran on GitHub |
| Windows, devices, VMware, programs: the engine | `platforms` 78654573 | Built, attacked, repaired, joined with version 1. 1,058 of CISA's 1,867 attacked flaws. The last job on it was cut off (section 2) |
| First run on a real Windows 11 | `win-first-real-run` bd3ba965 | Reader 1.3. Is part of `win-ssh` |
| Detection engine, first round and blind trial | `forge` 6b4ed93a | 16 of 16 flaws decided, no condition proven in the lab yet |
| Second console: services, tasks, logs, attacks, reports | `console-services` 2aa5b180 (contains `console-pages`) | Its pages are replaced by design A, its services stay |
| **Design A of the console** | here, `design-a/` | **Chosen by the owner.** Complete: 279 sample pages, `PLAN.md` (where every old address goes), `BUILD.md` and `site/parts.html` for the builders. Open `site/index.html` |
| **Study: does it apply here?** | here, `study-applies/applies-here.md` | 1,178 real flaws: 107 open, 749 not here, 283 only if, 39 not known. Data beside it |

## 2. What was cut off, and what is missing

Each job is a chain of agents. What had finished is in `results/`, one file for each agent.

| Job | Branch | Done | Missing |
| --- | --- | --- | --- |
| A. One command for all data | `platforms` | Join with version 1 (`results/one-data--one-join-version-1.json`) | The command itself was nearly done: read the last ten commits. Then: try it as an owner on a machine with 3 GB, repair |
| B. Scan Windows over the network | `win-ssh` (last commit is a WIP) | Built and attacked: 14 findings, 4 high (`results/win-ssh--winssh-attack.json`) | The repair was nearly done: read the commits since the attack and docs/REVIEW.md, check each of the 14, run the Windows tests, write the plan for the first real run (first-run.md) |
| C. In use, what runs, one entry per fix | `in-use` 29ed882a | Built, attacked, repaired (`results/in-use--in-use-*.json`). For the pages: `in-use/for-the-console.md` | Merge with `applies` and into `simple` |
| D. "Does it apply here?" in the product | `applies` (last commit 51b86979 is a WIP; since 1 January 2027 an agent goes on with it on top of the repaired `in-use`) | Facts, data form, judge and the five answers are begun | Finish the build, the lab proofs of the 20 largest conditions (scripts in `proofs/`, nothing written yet), attack, repair |
| E. Design A in the console | `simple` (from `console-services` with `platforms` merged, last commit is a WIP) | The merge, and part of the 24 false numbers and sentences. The design is complete | Finish the 24 (`results/console-hardening--attack-truth.json`), then the frame, then the pages |

## 3. The order to go on

1. **E, first half:** finish the tree `simple`: whole test suites green, every one of the 24 findings of attack-truth and the one of attack-doors repaired where it lies in services and store.
2. **E, frame:** put `design-a/` into the console as the frame on which four builders work side by side. (a) dashboard, vulnerabilities, one vulnerability, search. (b) machines, one machine with its four tabs, adding a machine (Linux, Windows, device), access. (c) scans, scan log, schedules, reports, report files. (d) settings, sign-in, set-up, users, content, discovery, logs. `BUILD.md` has the parts.
3. **C and D** beside it: attack and repair `in-use`, finish `applies`. Both give the fields that the pages need (`BUILD.md` section 3).
   Before the frame and the pages: `design-a/DECISIONS.md`. It settles what the samples leave open (five answers, no lowered severity, where "Stop" stands).
4. **B and A:** finish the repair of `win-ssh` and the one command.
5. Merge into `simple`: `in-use`, `applies`, `win-ssh`, `platforms`, `main` (it has the release of version data now). Then the four builders fill their pages.
6. One agent plays the owner on real machines, repairs, the browser run, an update from version 1 with real data.
7. **Update the test machine** (the owner has said yes to every stage): backup first, then `scripts/update-console.sh`.
   **New on 1 January 2027, wanted by the owner:** checks with real tests (branch `real-tests`, begun), and the agent that builds checks every day as a scheduled task (`builder/DECISIONS.md`, on top of `forge` and `real-tests`).
   State on 1 January, 22:20 UTC: `daily-builder` 79658b97 is built with one dry run (`builder/REPORT.md`), `real-tests` c41f7da6 too. Both are attacked and repaired now. After that one independent dry run, then into `simple`. The scheduled task is not switched on: the owner says yes first and makes the two signing keys.
   **State on 2 January, 06:20 UTC.** The owner wants finished work on `main` piece by piece, not one merge at the end.
   - `main` 8d1339a5 has the whole new console (pull requests 5 and 6), and GitHub published the image from it. Its migrations are frozen.
   - `back`: all data, Windows, "does it apply here?", harmless tests. Three agents doubted the join (18 findings and more), the repair runs in `back` itself.
   - `all`: `back` + `ci-more` + `daily-builder` f18cf631 (all repairs done, green on GitHub), being joined now.
   - `carry`: the answers for Debian's kernel 6.12.124-1, and the way that carries them over by itself for each new build. Without it most kernel answers say "Not checked" on an updated machine.
   - `lab-e2e`, `lab-browser`: the long scripts against real machines, being made to run.
   - Then: `all`, `carry`, `lab-e2e` to `main`; one real trial day of the daily agent in the cloud (no rule for `main` yet, so it merges nothing); "Restart needed" for programs; README with pictures; update of the test machine.
   - The private page with all screens and flows is made from `showcase/` (build.py, pictures by shots.js). The owner has its link; it gets new pictures at the end.
   - Left for the owner: old templates in `internal/console/web/templates/pages/machines/` that nothing uses (a safety check refused to delete them).
   The owner has approved the look of the first pages. `a-machines` and `a-settings` are being built from `simple`, then `a-scans` and `a-reports`. The owner wants everything built and then merged to `main`.
8. Afterwards: detection engine round two (lab recipes for MongoDB, Apache, Postfix and kernel modules; a second blind trial with new readers and flaws), reading the next packages for "Does it apply here?" (first the attacked ones), the README with real pictures, the page with all designs and flows.

`TODO.md` has the small things that real use has shown.

## 4. Rules of the design that were learned from real use

- Five areas and Settings. One row is one thing to fix, never one CVE. One search, one Filter button. No rows of "group by". No text that explains what a number does not mean. Discovery is in the settings.
- The machine page shows what runs, with versions and ports.
- Five answers: **Yes, Only if, Not checked, Protected, Not in use.** The drawings have four of them: "Only if" was added by the study and has to be drawn. Its line in the block is an open mark, "?".
- "Protected" and "Not in use" only when the value was read on that machine and the condition is proven. Nothing is closed, hidden or lowered because of it. The design lowers the severity by one step when nothing applies: leave that out.
- "Check again" never installs anything. When the update is still missing, the answer says "Still 6.12.90: the update is not installed yet".
- "Stop all scans" was on every page. The design has it on Scans and in the search. docs/SCAN_CONTROL.md asks for every page: decide before the pages are built.

## 5. How to start again

```sh
git clone https://github.com/Truvis/AIP-Provaset.git
cd AIP-Provaset
git worktree add ../provaset-simple simple      # the same for in-use, applies, win-ssh, platforms
```

- Go 1.27, Python 3.11 to 3.13, Docker, Node with Playwright for the browser checks. The commands stand in the Makefile and in docs/.
- The rows with version data are not in the repository: `scripts/get-version-data.sh` makes them (4 to 8 minutes for Linux). The kernel records: `git clone --depth 1 https://git.kernel.org/pub/scm/linux/security/vulns.git` (700 MB).
- `design-a/src` is the generator of the sample pages, with its public data (`facts/sub.jsonl` from the CVE List, `trixie.json` from Debian). Two package lists that it fetched are left out. The finished pages in `site/` need none of it.
- `tools/kernel-parts-in-use.py` is the first calculation of which kernel flaws lie in loaded parts. The product's own version is on `in-use`.
- GitHub's own checks run now, because the repository is public. They have shellcheck 0.9.0 (`pip install shellcheck-py==0.9.0.6` gives the same) and an ssh server on port 22 of the machine that runs the tests. Merge only what is green there.
- With few processors: long test runs in parts and one after the other. `tools/guard.sh` keeps room on a small disk.

## 6. Rules that stay

- A wrong "not affected" or "Protected" is the worst error. Unknown is said as unknown.
- No agent approves anything or fills in the name of a person. No detection and no version data has been reviewed by a person yet.
- Public data is used freely. Nothing from the products or pages of other scanner makers. Exploit code of others is read as text and never run or stored.
- `0001_initial.sql` never changes: version 1 is installed. The numbers after it: 0002 to 0006 console, 0010 and more `platforms` and what follows from it.
- No secrets, names, addresses or machine names of the owner in the repository. It is public now.
