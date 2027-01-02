# Provaset: where the work stands and how to go on

Saved on 2 January 2027, 15:55 UTC. This branch has no code of the product. It holds the design, the decisions, the studies and the reports of the testers. The code is on `main` and on the branches below. How the work went before stands in `HISTORY.md`.

## 1. What is on main

Everything that was built. `main` is at pull request 15, engine 0.7.0, reports 1.7, database migrations up to 0015.

| Pull request | What it brought |
| --- | --- |
| 1 to 4 | Release of version data after one person has looked, the image built by GitHub, repairs of version 1 |
| 5, 6 | The whole new console, design A |
| 7 | Repairs from the console run on real machines |
| 8 | All version data with one command, Windows over SSH, "Does it apply here?" (five answers), 12 harmless tests for 33 flaws |
| 9 | The console driven in a real browser, and the repairs from it |
| 10 | The README with eight steps and real pictures, and the repairs from following it |
| 11 | The daily agent, the part of the content that may only add, the guard that GitHub starts again |
| 12 | 31 repairs from three people who built none of it. The management summary no longer says "none is critical" when severities are not known |
| 13 | The sentence that stopped the first run in the cloud |
| 14 | Kernel answers for Debian 6.12.124-1, and the way that carries them to each new build |
| 15 | The number 1.7 for reports |

Each merge to `main` publishes the image `ghcr.io/truvis/provaset:latest`, and a job on an empty machine follows the README with it.

## 2. What is still being made

| What | Where it stands |
| --- | --- |
| The trial day of the daily agent | Ran twice on 2 January. The first stopped after step 1 (repaired). The second worked through six flaws in 40 minutes and built nothing. Pull request 16 has its 61 lines for the ledger and is open. Its readings are on the branch `trial-notes/2027-01-02` |
| Repair of what it showed | The engine takes 60 claims and tells no reader. Pages that say "install the update" were taken for orders, and their claims dropped. No Debian 11 in the lab. It offers a program that the scanner does not know. No pattern for RewriteRule. No sure sign that JSON:API of Drupal is off |
| Then | A third trial day. The schedule is switched on only after one that built and proved something: the owner has said yes to that |
| The update of the owner's machine | Tried here first, from 0.4.0 to `main` and back |

## 3. After that

1. The plan for the flaws of earlier years: `backfill/PLAN.md`, with the counts beside it. The owner decides about stages 0 and 1 first.
2. New pictures for the private page with all screens and flows (`showcase/`), and an update of that page.
3. Later: a try of the gentle speed on a real machine, a Windows machine and the harmless tests in the browser run.

## 4. What only the owner can do

- Say yes to the daily schedule. It costs usage of the plan each day.
- Make the two signing keys with `scripts/make-signing-keys.sh`. Only the key that may add goes to GitHub.
- Put the rule on `main`: `python -m provaforge.daily rule --make` in `pipeline/`, two calls (`builder/DECISIONS.md` section 6).
- Decide: may the unused old templates in `internal/console/web/templates/pages/machines/` go (all but machine-access.html)? Does the public branch `research-archive` stay? Is CISA's Vulnrichment list worth 450 MB?
- Turn on the Windows test computer, and read the six points for the first run.

## 5. How the work is done

- Full suites run on GitHub, not here: `scripts-of-the-work/ci.sh BRANCH`. The long tests (24 jobs, about 25 minutes) start by hand: workflow `ci`, input `e2e` = true.
- A pull request merges only when everything is green at exactly its last commit.
- Migrations on `main` are frozen (0001 to 0008, 0010 to 0015). A change gets a new number.
- `lab-proof.yml` proves harmless tests on machines of GitHub: push to `lab-proof/NAME`.
- The rows with version data are not in the repository: `scripts/get-version-data.sh` makes them.

## 6. Rules that stay

- A wrong "not affected", "Protected" or "Not in use" is the worst error. Unknown is said as unknown. An answer never lowers a severity and closes nothing.
- No agent approves anything or fills in the name of a person. No detection and no version data has been reviewed by a person yet, and the pages say so.
- Five areas and Settings. One row is one thing to fix. No text that explains what a number does not mean.
- Public data is used freely. Nothing from the products or pages of other scanner makers. Exploit code of others is read as text and never run or stored.
- No secrets, names, addresses or machine names of the owner in the repository. It is public.
