# The flaws of earlier years

The daily agent looks at what is new. This is about the rest: attacked flaws of earlier years, answers to "Does it apply here?" for systems that nobody has read for, and version data for older systems. Runs without a person do it too, beside the daily agent, and each kind of work has a lane of its own. A lane reads this file. What holds in every run stands in `docs/RUN-PROMPTS.md` section 1, and it holds here as well.

## 1. The lanes

| Lane | What it writes | Its branch | Who merges |
| --- | --- | --- | --- |
| Daily agent | Checks, real tests, the ledger | `daily/DAY`, `weekly/DAY` | The run itself, when every check is green |
| Backlog | The same, for older attacked flaws | `backlog/DAY` | The run itself, through the same gate |
| Readings | `pipeline/provaforge/data/applies/`: what a flaw takes | `readings/PACKAGE`, `readings/BUILD` | You |
| Rows | Version data, lists, recipes, engine | `rows/LIST` | You |

- **No lane has more rights than the daily run.** The same program judges all of them on GitHub (`pipeline/provaforge/onlyadds.py`, taken from `main`). The backlog changes and takes out nothing that is there. That is for the weekly run.
- **`readings/` and `rows/` are red on purpose**, whoever has opened the pull request. An answer there can say "Protected", and a line can say "not affected". Section 4 says how you take them in.
- **A branch belongs to its lane.** The lines of its ledger count for everybody at once, also before they are in `main`. Only a run of the same lane goes on with it. The daily agent names it and leaves it: a push of somebody else would stop the lane at its next one.
- **Every line of the ledger names its run.** One with `"run": "backlog"` comes from a branch `backlog/` and from nowhere else. So "has the daily run written anything for three days?" (`.github/workflows/run-alive.yml`) is not answered by a lane.
- **Twelve new checks a day, all runs together,** and six of them at most from the backlog. A scanner that gets many more refuses all of them (`docs/SPEC.md` section 7.7).
- **The daily agent comes first.** What stands on its own list is its work. When that list is short, it takes the next ones from the backlog by itself.

## 2. What comes first

The unit is a program and a condition, not a flaw: one machine and one proof serve all flaws behind it. Each flaw is still read by itself. None takes the answer of its group.

| For each flaw of a program with its condition | Points |
| --- | --- |
| Attacked | 20, with ransomware 40 |
| On the list of attacked flaws since 2026 | +10 |
| The dangerous setting is off as it comes, and the version alone accuses the machine | +10 |

The sum times 1.5 when the program is common (on one in 100 machines in the count of Debian, 100 million pulls of its image, on every Linux machine, or Windows), times the chance that a check holds (one in three with a recipe, one in five without), divided by the hours (1.55 for a condition, 0.2 for a test, 0.6 for a recipe). Chance and hours are guesses from the first days. `pipeline/provaforge/daily/backlog.py` has the numbers.

## 3. Who works on what

Two runs that start in the same minute must not work on the same flaw. So each says first what it takes, and then begins. `worklist --write` does it, for the daily agent too:

- There is one list for all, the file `claims.jsonl` on the branch `claims` of GitHub. A run reads it, writes its flaws behind it and pushes. When somebody was faster, git refuses the push. Then the run reads again and makes its list without what the other one has taken.
- For everybody else the flaw is put off for seven days. It is free again when the ledger has a new line about it, and after seven days in any case. So a run that died holds nothing up for ever. The next run of the same kind waits twenty hours and not a week.
- Answers and lists are other work than checks, and hold up no check. A reader takes the name of a package, as `--run readings`.

```sh
python -m provaforge.daily claims                                # who has what
python -m provaforge.daily claims --take CVE-A --run by-name     # a flaw that is on no list. Exit status 1: somebody has it
python -m provaforge.daily claims --end                          # what the runs of this branch had is free
```

`--end` is for a session that is surely over. When nobody can write the list, a lane takes nothing. The daily agent goes on and says so.

## 4. How you take in `readings/` and `rows/`

Look at the files. When the check says "LOOK AT THIS FIRST", the branch has changed something that its lane is not for, such as the rule itself, a key or a workflow. Then:

- **The runs have an account of their own:** approve the pull request on its page, and start the check again.
- **They work with yours:** GitHub lets nobody approve their own. Bring the same commits in from a branch with another name: `git push origin origin/rows/ubuntu-20.04:refs/heads/ubuntu-20.04`, and open a pull request from that one.

Take `rows/` in once a day, before the backlog starts. One changed line of the engine makes what the lab has proven on that day void. Answers of readers do not.

A new list of flaws goes in only after a second agent has attacked it. One wrong "not affected" keeps it out.

## 5. A run of the lane backlog

It is the daily run of `docs/RUN-PROMPTS.md` section 2, with `backlog` in place of `daily`, and with these differences:

```sh
python -m provaforge.daily preflight --start --run backlog
git switch -c backlog/YYYY-MM-DD origin/main
python -m provaforge.daily worklist --run backlog --write
```

- **Step 1.** Finish only branches `backlog/`, when preflight names one. Is there a branch of today whose session may still be at work? Then take a name of your own, with a letter behind the date.
- **Step 2.** The list says what can be built with what is there. At its end stands what waits, and for what. Build none of that here: a recipe and a part of the engine belong into `rows/`. Is nothing left? Then write the digest and stop.
- **Step 3.** There is no `sift`. A line "No page with that sentence is known yet" means that one reader knew the condition and no page was found. Find a page of the maker first. Without one put the flaw off with `--needs a-page-that-names-the-condition`.
- **Step 7.** `--run backlog --from attacked`, or `--from test` for a test alone.
- **Steps 8a and the weekly run** are not for this lane.

Start it some hours after the daily run. Both need the lab of their own session, and each merge makes the other one wait for its checks again.

```text
Work on the flaws of earlier years. Read docs/BACKLOG.md, then docs/RUN-PROMPTS.md, section 1 and section 2. Nobody is there to answer, so do not ask. Work through docs/BACKLOG.md section 5. Push to the branch backlog/ with the date of today behind it. Step 8 opens the pull request and merges it when every check is green. That is what I want. End with the digest. If docs/BACKLOG.md cannot be read, stop and say so.
```

## 6. The list of the backlog

`pipeline/provaforge/daily/backlog.jsonl` has the attacked flaws about which more than the version can be said: a setting, an optional part or a switch of the kernel decides, or the door can be tried without harm. The others stand at its end with the reason why nothing is to be added. What CISA's list says is taken from it by code. What decides, and what is missing, one reader has written down on 2 January 2027, mostly from the record of the flaw. It says where to look. No check rests on it.

```sh
python -m provaforge.daily backlog      # the same with CISA's list of today. What was read stays
```

New flaws of that list are not added here. They are the work of the daily agent, and the first line of the file counts them. Whoever builds something that a flaw waits for, such as machines of older releases, writes its name into `OPEN` in `pipeline/provaforge/daily/backlog.py`. Recipes and phrases are found by themselves.

## 7. How far it is

```sh
python -m provaforge.daily progress                                       # the page
python -m provaforge.daily progress --out progress.md --scan report.json  # as a file, with the answers on a real machine
```

Code makes the page. It counts what scanners can get, from the branch that they pull, and not what was merged: without a signature, or past its date, an index counts as nothing. Beside it stands what waits in `main`. Below follow what each run tried, which branches are not in `main`, who works on what, and what the readings cost (`pipeline/provaforge/data/applies/packets/cost.jsonl`, one line for a packet: `packet`, `day`, `system`, `flaws`, `dollars`, `agreed`, `accepted`, `known`, `known_wrong`, `found_wrong`, `again`).

**Stop** when an answer that was released is wrong twice. All lanes wait then until code tests for the cause.
