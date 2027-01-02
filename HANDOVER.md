# Provaset: where the work stands and how to go on

Saved on 2 January 2027, 11:45 UTC. This branch has no code of the product. It holds the design, the decisions, the studies and the reports of the testers. The code is on `main` and on the branches below. How the work went before stands in `HISTORY.md`.

## 1. What is on main

| Pull request | What it brought |
| --- | --- |
| 1 to 4 | Release of version data after one person has looked, the image built by GitHub, repairs of version 1 |
| 5, 6 | The whole new console, design A |
| 7 | Repairs from the console run on real machines |
| 8 | All version data with one command, Windows over SSH, "Does it apply here?" (five answers), 12 harmless tests for 33 flaws |
| 9 | The console driven in a real browser: 588 checks on 165 pages, and the repairs from it |
| 10 | The README with eight steps and real pictures, and the repairs from following it |
| 11 (merges when its long tests are green) | The daily agent, the part of the content that may only add, the guard that GitHub starts again |

Each merge to `main` publishes the image `ghcr.io/truvis/provaset:latest`, and a job on an empty machine follows the README with it.

## 2. What is still being made

| Branch | What | What is left |
| --- | --- | --- |
| `fresh-eyes` | Three people who built none of it look at pull request 11: does it ever call a machine safe, did the joins lose anything, does the whole way work for the owner | The looks run now, then one repair, the long tests, a pull request |
| `carry` | The kernel answers for Debian 6.12.124-1, and the way that carries them to each new build by itself | 235 of 338 carried by code, 103 read by two readers who did not see each other, settled and doubted. The repair runs now. Then `main` in (one clash in `bundles/report.py`), the README in three places, the long tests, a pull request |

The order: whatever is green first goes first. Each branch takes `main` in before its long tests.

## 3. After that

1. `daily-agent.patch` in `patches/` goes on top of `main` once `carry` is in.
2. Renew the list of kernel parts (it is of 24 December). That should answer many of the 153 "Not checked" on a Debian 13.
3. One trial day of the daily agent in the cloud, with the daily text of docs/RUN-PROMPTS.md section 4. It makes a pull request and merges nothing, because no rule for `main` exists.
4. New pictures for the private page with all screens and flows (`showcase/`), and an update of that page.
5. Update of the owner's test machine: backup, `git pull`, `scripts/update-console.sh`, then once `scripts/get-version-data.sh`. The owner has said yes to every stage.
6. Later: reading more packages for "Does it apply here?" (attacked flaws first), a try of the gentle speed on a real machine, a Windows machine and the harmless tests in the browser run, a second round for the detection engine.

## 4. What only the owner can do

- Say yes to the daily schedule. It costs usage of the plan each day.
- Make the two signing keys with `scripts/make-signing-keys.sh`. Only the key that may add goes to GitHub.
- Put the rule on `main`: `python -m provaforge.daily rule --make` in `pipeline/`, two calls (`builder/DECISIONS.md` section 6).
- Decide: may the unused old templates in `internal/console/web/templates/pages/machines/` go (all but machine-access.html)? Does the public branch `research-archive` stay? Is CISA's Vulnrichment list worth 450 MB?
- Turn on the Windows test computer, and read the six points for the first run.

## 5. How the work is done

- Full suites run on GitHub, not here: `scripts-of-the-work/ci.sh BRANCH`. The long tests (24 jobs, about 25 minutes) start by hand: workflow `ci`, input `e2e` = true.
- A pull request merges only when everything is green at exactly its last commit.
- Migrations on `main` are frozen (0001 to 0008, 0010 to 0013). A change gets a new number. Pull request 11 brings 0014.
- `lab-proof.yml` proves harmless tests on machines of GitHub: push to `lab-proof/NAME`.
- The rows with version data are not in the repository: `scripts/get-version-data.sh` makes them.

## 6. Rules that stay

- A wrong "not affected", "Protected" or "Not in use" is the worst error. Unknown is said as unknown. An answer never lowers a severity and closes nothing.
- No agent approves anything or fills in the name of a person. No detection and no version data has been reviewed by a person yet, and the pages say so.
- Five areas and Settings. One row is one thing to fix. No text that explains what a number does not mean.
- Public data is used freely. Nothing from the products or pages of other scanner makers. Exploit code of others is read as text and never run or stored.
- No secrets, names, addresses or machine names of the owner in the repository. It is public.
