# How much the public lists change in a day and in a week

Counted on 26 December 2026, to set the limits that stop a batch of version data (`docs/SPEC.md` section 9) and to say on its first page what is usual. An attack on the release had shown that nobody knew it: 7,876 false fixes in one system were called "the ordinary change" (`docs/REVIEW.md`).

**Counted** means computed from the lists named here. **Own conclusion** is marked as such.

## What was compared

| List | From where | Compared |
| --- | --- | --- |
| Debian 12, 13 and sid | The security tracker as `vuln-list-debian` of Aqua Security keeps it, four editions a day in git | The state at 13:00 UTC of 19 to 26 December, one day after the other, and of 28 November, 5, 12, 19 and 26 December |
| Ubuntu 22.04, 24.04, 26.04 and 26.10 | `ubuntu-security-notices` of Canonical, the records from which its archive is made, in git | The state at 12:00 UTC of the same days |
| Red Hat | One archive of 20 December. Its publisher keeps no older ones | Not compared. What its rows for minor releases say was counted |
| Alpine | No history was at hand | Not compared |

So there are seven pairs of days and four pairs of weeks. They lie before and over Christmas. A quiet or a busy season can look different.

Ubuntu's records were read with the reader of the pipeline. Debian's lists were read by a small program that follows the rules of the tracker, because the tracker's own file has no history. For a package, "the version that it had" was put together from the older records and from the version data of 26 December. Rows that an earlier version of a record alone would show are missing in that. *Own conclusion:* that makes the counts of fixes in a known version a little too low and never too high.

## The kinds of change that can hide a flaw

All seven systems together, without the kernel. "Usual" is the highest number after the top one is left out, and that is what the page shows.

| Kind | The seven days | Usual | The four weeks | Usual |
| --- | --- | --- | --- | --- |
| Rows that are gone | 0, 0, 328, 15, 10, 22, 0 | 22 | 2100, 446, 706, 351 | 706 |
| Rows that now say "not affected" | 15, 42, 2, 7, 3, 30, 18 | 30 | 114, 27, 67, 98 | 98 |
| "Nobody knows" that became "not affected" | none | 0 | none. Six in the week before | 0 |
| Lower fixed versions | one on one day | 0 | 0, 0, 0, 1 | 0 |
| New fixes in a version that the package already had | 4, 21, 1, 4, 0, 0, 1 | 4 | 154, 191, 156, 10 | 156 |
| Affected that became "nobody knows" | 6, 0, 0, 24, 0, 0, 0 | 6 | 16, 0, 1, 30 | 16 |
| Ordinary new fixes, kernels included | 66, 115, 143, 25, 49, 21, 33 | 115 | 1750, 7096, 1008, 71204 | 7096 |

In packages of the kernel:

| Kind | The seven days | Usual | The four weeks |
| --- | --- | --- | --- |
| Rows that are gone | 0, 3392, 0, 52, 4, 9459, 0 | 3392 | 86, 185, 1638, 88 |
| New fixes in a version that the package already had | 2, 3, 0, 3393, 59973, 8886, 0 | 8886 | 1107, 13104, 1244, 11 |
| Rows that now say "not affected" | 3 on one day | 0 | 0, 2, 0, 3 |

A week can have fewer than its days: a row that goes on Monday and comes back on Thursday is no change of the week. The page never calls less usual for a week than for a day.

## One system at a time

The most in a day and in a week, without the kernel. A limit holds for one system.

| | Debian 12 | Debian 13 | Debian sid | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Ubuntu 26.10 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Rows that are gone | 3, 6 | 4, 7 | 4, 7 | 153, 380 | 162, 391 | 10, 410 | 3, 904 |
| Now "not affected" | 14, 61 | 17, 35 | 11, 25 | 0, 0 | 0, 0 | 0, 0 | 0, 0 |
| Fixes in a known version | 18, 149 | 2, 3 | 3, 94 | 0, 18 | 0, 18 | 0, 17 | 0, 12 |
| Now "nobody knows" | 8, 10 | 8, 10 | 8, 10 | 0, 0 | 0, 0 | 0, 0 | 0, 0 |

Four habits of the publishers stand behind the large numbers:

1. **Ubuntu has no words for "not affected".** It takes the row away. Whole programs go at once: 151 rows of `gpac` in one day, 86 of MariaDB in one week.
2. **Ubuntu publishes a kernel and names its flaws days later.** That is 60,000 rows in one day. These rows cannot be told from false ones.
3. **Debian does the same with Chromium.** Of the 149 rows of Debian 12 in one week 146 are Chromium. All other programs in all four weeks together gave 9 such rows in Debian 12 and 6 in Debian 13.
4. **An upload to sid closes flaws under a version that is known,** up to 94 in a week and 338 in the kernel.

**Red Hat's rows for minor releases,** 52,000 of them in the archive of 20 December, all say "fixed in". Not one says "not affected", "no fix" or "nobody knows".

## What follows for the limits

*Own conclusions.*

- 20 rows for each kind and system are more than any day and any week had, but for the habits above. Debian gets 100 for "not affected", Ubuntu 500 for rows that are gone, sid 200 for fixes in a known version, and kernels but for Debian's 1% of the system.
- Rows of a program that got all its fixes in a build that was already published count as one. A reader that takes the version in the archive for the fixed one would do that for hundreds of programs, and a limit of 20 notices it.
- A row of a minor release that takes back what its major release says has the limit 0.
- With these limits one of the seven days would have stopped, 20 to 21 December, when 3,392 kernel rows of Ubuntu 26.04 went, and one of the four weeks, 28 November to 5 December, when 904 rows of Ubuntu 26.10 went.
- **The older rule of 10% stops more often.** Ubuntu 26.10 had 24,000 rows on 28 November and 53,000 on 26 December. It is over the 10% in three of the four weeks and on two of the seven days, and other systems of Ubuntu in two of the weeks, because thousands of rows for kernels came. Whoever approves every day sees it seldom.

What nobody knows: the same for Red Hat and Alpine, a month with a point release of Debian or a new release of Ubuntu, and what a year looks like. Count again after some months of real batches. The change reports in `content/approvals/` hold every number for that.
