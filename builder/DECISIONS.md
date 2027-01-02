# The agent that builds checks every day

Written on 1 January 2027. What the owner wants: an agent that runs as a scheduled task, builds checks with real tests, and pushes them to GitHub, where the scanner pulls them.

## 1. How it runs

- **A fresh Claude session every day**, started by a scheduled task with this repository. No state but the repository: a run starts from a clone and ends with a push.
- **One file is the procedure:** `docs/RUN-PROMPTS.md`. The scheduled task, the skill (`.claude/skills/build-checks/SKILL.md`) and a person who types "build a check for CVE-..." all lead to it and repeat nothing of it. A test fails when one of them names a file, a step or a tool that does not exist.
- **`CLAUDE.md` is the contract:** short, loaded in every run. What a run may do, what it never does, and where the details stand.
- **Agents with a brief of their own** in `.claude/agents/`: a reader (two of them read the same flaw without knowing of each other), a builder of labs, an attacker. A brief holds the rules that bind it, because it does not see the contract.
- **Two runs:** the daily one builds new checks. A weekly one opens old checks again when a page of the maker changed, and repairs what users and labs found wrong.

## 2. What it works on

In this order, and every choice is written into a ledger (`content/ledger.jsonl`) with its reason, so that no flaw is done twice and none is forgotten:

1. New entries in the list of attacked flaws of CISA since the last run.
2. Flaws that the owner's threat reports call exploited, and answers from users that a check was wrong.
3. Attacked flaws for which a harmless test is possible (`doors.yaml`): 2 places a day, and 1 more for programs that nobody here has.
4. What was put off and is due again: 2 places a day. Every flaw that is put off has a day, 90 days later unless something else is said.
5. Attacked flaws in a program that the lab can start. Of the kernel at most 2 a day.
6. One condition of the kernel that decides about many flaws, and one other condition.

Six places in a run, and each group has its share, so none can take them all. At most four agents at a time. In the first simulation the conditions of the kernel took 178 of 180 places in 30 days, and attacked flaws got 2. With these shares attacked flaws get 143 (`repair-procedure` 52fa0592).

The work is saved with a push to the branch of the run after each flaw, because a session that reaches the usage limit stops where it stands.

## 3. What one check goes through

1. Sources of the maker, read in full and kept as quotes with address and day. Public test scripts are read as text, to learn which door they try. Nothing of them is taken, run or stored.
2. Two readings, compared by code. What they do not agree on goes to a third reader, who gets only the question.
3. The form, filled by code from the claims.
4. The lab: open, repaired, shut by a setting, and one where the door is open for another reason.
5. The test, when a harmless one is possible (`docs/REAL_TESTS.md`), 200 times in a row without a mark that looks like a fault.
6. The attack by an agent that did not build it.
7. The gate, in code. What does not pass is not published thinner. It is put off, with the reason in the ledger.

## 4. How it is published

- The run opens a pull request, waits until every check on GitHub is green, and merges it **itself**. Nobody has to be awake.
- GitHub signs the new content and puts it on `content-live`. The scanner pulls it at its next round.
- The run ends with a digest: what was built, what was put off and why, what was found wrong in older checks.

## 5. What a check that no person has read may say

This is the one place where a scanner needs more care than a report. A wrong report is corrected. A wrong "not affected" leaves a hole open and nobody looks again.

| | Made by the run, read by nobody | Read and approved by a person |
| --- | --- | --- |
| Yes, Only if, Not checked | yes | yes |
| Protected, Not in use, not affected | **no.** It says "Only if", with the reason | yes, when the lab has proven it |
| Takes back or changes what another check says | no | yes |
| Tests of the class "asks" (an ordinary request) | yes | yes |
| Tests of the class "touches" (unusual input) | **no** | yes, and off until the owner switches them on |
| How it is shown | "Made automatically, not reviewed" on the page of the check | the name of the person and the day |

**The scanner enforces this, not the run.** What the run publishes is signed with a key of its own, and the scanner knows that this key may only add and never take away. Whoever steals that key, or talks the agent into something with a prepared web page, cannot hide a flaw and cannot run an unusual test.

So every day brings more that is found, and nothing that hides. A person can read checks whenever there is time, and each one that is read may then say "Protected" too.

## 6. What the owner does once

1. `scripts/make-signing-keys.sh` makes two signing keys. **Only the key that may add goes to GitHub.** The key for releases stays with the owner, until `content-release` has a person as reviewer and the run has an account of its own (RUNBOOK 7.3).
2. The rule for `main`, in two calls of `python -m provaforge.daily rule --make` in a terminal. The first one lets GitHub start the guard (its trigger is blocked in public repositories since 2 December 2026). Then close and open again a pull request of your own, and start the workflow `image` by hand once. The second one makes the rule: a pull request, the eight named checks, up to date, nobody passes it by. Without the rule the run builds and pushes, and merges nothing.
3. Say yes to the scheduled task.

The scanner has the public halves, and everything after that runs alone.
