# Microsoft: its own update data beside the CVE List

Written 2026-12-26. Everything here was measured that day with `pipeline/provaforge/microsoft` on the live sources, unless it says otherwise. **Nothing in this file has run on a Windows machine.**

## 1. Result

| | CVE List alone | Now |
| --- | --- | --- |
| Flaws on CISA's list that these files find (1,867 listed, 396 of Microsoft) | 127 | **276** |
| Of these used by ransomware groups | 31 | 97 |
| Flaws of Microsoft that CISA added in 2026 (46) | 16 | 35 |
| Open for lack of a build, Server 2016 | 1,221 | 35 |
| Open for lack of a build, Server 2019 | 1,285 | 13 |
| Open on a Server 2025 with the hotpatch of 14 December | 1,392 | 30, and 7 are named as missing |
| Rare builds that waited for a person | 45 | 0: 27 are real builds, 10 are a hotpatch or a package and the monthly build is used, 7 are packages that no build shows (the flaw stays open and names the KB number), 1 is a mistake of Microsoft |
| Products beyond Windows | 0 files | 30 files, 8,905 pairs of flaw and product |

"Finds" means: a machine without the repair would get a line. The scanner cannot load these files yet, and it has no fact with the version of Exchange, Office or .NET.

## 2. Sources

| Source | What it says | Trap |
| --- | --- | --- |
| Monthly documents, `api.msrc.microsoft.com/cvrf/v3.0`, 132 since January 2016 | KB number, build, kind, what an update replaces, restart, products, attacked or not, questions and answers, mitigations | Builds only since the end of 2020. 108 documents changed in December 2026 |
| Release health, three pages of `learn.microsoft.com` | 2,066 builds of Windows with day, KB number and kind, and the hotpatch calendar | The server page lacks 23H2 |
| Release notes for hotpatches, menu of `support.microsoft.com` | All 111 hotpatches, 57 restart months, 14 packages beside the hotpatches | 50 of the hotpatches are not in the calendar |
| Build tables of Exchange, SQL Server, SharePoint, Office | Every build with its day | Section 5 |
| `releases.json` of `dotnet/core` | Flaws per release of .NET | Some repairs came again in a later release |

The CSAF and VEX files of Microsoft were looked at and not connected. For CVE-2026-134145, CVE-2026-50507 and CVE-2021-34527 they hold the same builds and KB numbers as the monthly documents, the mistake of the second one included. They have no predecessor, no restart and no product that is "not affected", they need one request for each flaw, and there is none for a flaw of 2018. The update history was not connected either, because release health says the same. It served as a test.

**Which sources are independent.** The documents and the CVE List come from one database and share their mistakes. Release health is written apart from them. So it decides which number is a build. Test against a fourth publication, the update history: of 1,624 pairs of build and KB number that both have, 1,623 are equal. The other one is a typing mistake there ("KB55134134").

## 3. Windows against the CVE List

168,335 statements (flaw, release, kind of installation, architecture):

| Statements | Meaning |
| --- | --- |
| 149,309 | Both name the same build |
| 12,592 | The CVE List has no usable build ("publication", nothing, another line). The KB number leads to one |
| 5,433 | Only the documents name the flaw. Many are flaws of Internet Explorer 11 and the old Edge "on Windows Server 2016", which the update of Windows repairs. Others were reported by other makers |
| 357 | Only the CVE List names this installation. 238 are flaws of Server 2022 Core, which the documents of 2026 forget. Core of 2016, 2019 and 2025 is named, so the statement stays |
| 175 | The CVE List names a number that is no cumulative update |
| 170 | The build of another kind of installation is taken: there is one update for all |
| 142 | A package of its own repairs it. Open, with the KB number |
| 150 | No source has a build. Open |
| 7 | Two builds. The later one counts |

What was wrong in the rows of the CVE List, most dangerous first:

1. **Four flaws of Secure Boot looked repaired and are not.** KB5012170 changes a list in the firmware and calls itself `14393.5285`. The monthly update of that day has 5291. A comparison of numbers calls every machine with it repaired. The same holds for updates of the recovery image (KB5042322, KB5046399) and for the servicing stack of Server 2016, 14 flaws since September 2026.
2. **Numbers that no machine has.** `14393.4401` stands for 4402, `20348.770` for 768, `22621.993` for 963. A machine with exactly the right update was called affected.
3. **83 flaws need more than the update.** Microsoft writes "the protections are not enabled by default" (24 flaws of Secure Boot) or answers "Are there additional steps?" with yes. The engine knew three of them. The rows mark all, and a build never makes them "repaired". Three more need the servicing stack on Server 2016.

**Hotpatches lack less than we wrote.** `docs/PLATFORMS.md` 2.5 and `windows.md` 4.3 say that 63 of 690 repairs of November came only with the full update of Server 2025. The count is right, and the conclusion is not: 59 of the 63 were flaws that the restart months September and October had repaired, and a machine with hotpatches installs those in full. Three were really missing, and one needs a package for PowerShell. In December it was 24 of 774, and 8 really missing, 4 of them with such a package. In most months since 2024 it was none.

**CVE-2026-50507** stays open for Server 2025. Both sources name the June update of Windows 11 with its KB number. The June update of the server is 32995, and nobody says that it holds the repair.

## 4. A machine between two monthly builds

A file has three new members in its header and four in a line:

| Member | Holds |
| --- | --- |
| `completed_from` | The feeds beside `msrc-cvrf` |
| `updates` | The number of every cumulative update: monthly, preview, outside of the cycle |
| `hotpatches` | Hotpatch to its baseline, the last update before it that such a machine has in full |
| `hotpatch` | Hotpatch to the flaws that it repairs first |
| `hotpatch_kb` | KB number to flaws: a machine with hotpatches needs this package as well |
| `package_kb` | KB number to open flaws: every machine needs this package, and no build shows it |
| `step` | Flaws that the update alone does not end |

The rule (`internal/windows/updates.go`, and for measurements `pipeline/provaforge/microsoft/place.py`):

- The number stands in `updates`: it decides.
- It stands in `hotpatches`, and the machine can get hotpatches: everything up to the baseline is there. Beyond it a flaw is repaired when its hotpatch is not above the number. A flaw without a hotpatch is **affected**, also when the number is higher than that of its repair. A flaw with a package is unknown until the machine lists the KB number.
- Neither: not placed. The number can be newer than the file.

Both programs were compared for each known build of each release: 7,248 machines, 40,113,576 answers, no difference.

### How this fits together with the branch `win-started-build`

That branch asks witnesses on the machine: the kernel that was started, `LCUVer`, the store. It answers "did this update really start?". The list here answers "what is this number, and what does it hold?". Neither replaces the other.

| | Started kernel | Microsoft's list |
| --- | --- | --- |
| Hotpatch or full update? | Only when the kernel is as new | Always, when the number is listed |
| What does a hotpatch lack? | Cannot say. Everything since the baseline stays open | Says it flaw by flaw |
| Update not started, or failed late | Sees it | Cannot see it |
| Number newer than the data | Works | Not placed |

So the witnesses speak first. Only where they leave a flaw open, and none of them contradicts the registry, the list decides. `tools/started-build-and-microsofts-list.patch` does that in `decide.go`, some 30 lines. This branch changes no file that the other one changes, and both merge without a conflict. The patch was tried on a merge of both:

- All tests of the package pass, also with the real rows. One test had to learn the real number of the newest update.
- The simulated machines of that branch (`history_test.go`) live through installations, late failures, removals and lost logs with the list switched on. No answer was wrong, and open answers fell by 24 to 66 percent on releases with hotpatches.
- The simulation found one mistake in the first version of the rule: a preview that failed late can leave its number on a machine that runs a newer hotpatch. Such a flaw is now unknown.
- On an updated Server 2025 it no longer matters whether the started build is known: 23 open answers in each case. Before: 1,393 without it, and 753 when the kernel is a little older.

**The patch is needed before a release is added to `Proven`.** Without it `Decide` does not know the 83 flaws of `step`. `TestAFlawThatNeedsAStepIsNeverNotAffected` fails when somebody forgets it.

## 5. Products beyond Windows

`python -m provaforge.microsoft rows` writes one file for each product, `ecosystem` `program`, `release` `all`. A line is a branch. `line` is the beginning of all its versions ("16.0.20625"), and a version that fits no line gets no answer. SQL Server, SharePoint and Office with a volume licence have `from` instead: the branch goes from there to the next one. New statements: `unfixed` (this branch gets no updates any more, and the record says that all older versions are affected), `since` (repaired from this version on, unknown below), `only` (operating systems of a flaw of .NET). `step` is the one of section 4.

| Product | Branch | Flaws |
| --- | --- | --- |
| Exchange 2013, 2016, 2019 with Subscription Edition | each cumulative update | 91, 186, 173 |
| SQL Server 2014 to 2025 | service pack, and in it security updates only or cumulative updates | 14 to 342 |
| SharePoint 2016, 2019, Subscription Edition | one | 485, 429, 347 |
| Microsoft 365 Apps | each build line, 102 | 1,461 |
| Office 2019, LTSC 2021, LTSC 2024 with a volume licence | one | 786, 1,172, 1,064 |
| Programs of Office 2016 with an installer | one for each program | 619 |
| .NET | each version, runtime | 267 |
| .NET Framework | framework on a Windows, by KB number | 119 |
| Defender: engine and platform. Visual Studio | one. Each minor version | 43, 342 |

**Against the CVE List:** 5,385 versions equal, 2,905 records without a version have one now, 29 differ (the later one counts), 52 name a version that is no build of the branch. For CVE-2021-26855 (ProxyLogon) both sources give Exchange 2019 update 1 the build of Exchange 2016. The KB number has the right one.

**Tests of the assumptions:**

| Assumption | Test | Answer |
| --- | --- | --- |
| A cumulative update that is younger than a repair has it | Does Microsoft ever name such an update as open? | **Yes.** Exchange Subscription Edition update 1 is from 10 December and lacks 22 repairs of 10 November. So "younger" has to be 90 days, and below that the answer is unknown |
| The first build of an Office line on or after the day of the repair has it | 2,712 of 2,728 builds in the documents are the ones that this gives, 16 are lower | Holds. The later one counts |
| The page of Office fixes and the history of versions agree | 481 pairs of day and line | **No.** In August 2026 the first one repeats a build of July. The history lacks many builds of the slow channels. Both are read, and a build older than its day is not believed |
| The number of .NET in a document is a runtime | 938 numbers against the release files | **Not always.** 148 are numbers of the SDK or of an older release than the one in the release files, which decide |

## 6. CISA's list

`python -m provaforge.microsoft attacked DIRECTORY --downloads DIR` prints the count. Of the 1,585 open flaws on the branch `attacked-first` these rows answer 266. The CVE List alone: 126.

| Step there | Flaws of the step | Now with rows |
| --- | --- | --- |
| `load` | 125 | 125 |
| `day`, a rule that compares days | 87 | 84, by build. The rule is not needed for them |
| `win-7` SharePoint, SQL Server | 17 | 17 |
| `win-9` Office, Defender | 18 | 17 |
| `win-2` Exchange, Veeam, Backup Exec | 27 | 17, all of Exchange but three |
| `win-10` .NET Framework, Trend Micro | 15 | 3 |

The rows are ready. For all but `load` and `day` the scanner still needs the fact with the version (step `win-1`).

**Microsoft's own mark "exploited" is not enough:** 196 flaws have it. Of the 316 flaws of Microsoft on CISA's list that stand in the documents, it is missing for 128.

What is not found, 125 flaws of Microsoft on that list: most are older than 2016 or about Windows 7, 8 and Server 2008 to 2012. CVE-2020-0796 (SMBv3) concerns only Windows 10 1903 and 1909, which have no file. CVE-2026-145693 (Exchange, attacked in December 2026) has a line "unknown": Microsoft names a mitigation and no update.

## 7. Not done

- No real machine was asked. Whether `Get-HotFix` lists the packages beside a hotpatch is assumed.
- .NET Framework needs the KB numbers of its own updates. The recorder collects KB numbers, nobody has seen whether these are among them.
- "Microsoft Office 2016" as a whole has no rows: it is several packages beside each other. Neither have Windows Server 2012 and older, Skype for Business, Edge, and Office for Mac.
- For a branch of Exchange that got no updates any more, "unfixed" rests on the start of the range in the CVE List. A flaw that came into the code later is then named for a version that never had it.
- Old flaws of Exchange whose KB number is in no table are open: 48 of 2013, 64 of 2016, 29 of 2019.
- The words that `steps.py` looks for are English and were found by reading 58 questions. Another wording is missed. CVE-2024-21302 is one: its document does not say that a policy is needed.
- The address of the hotpatch notes names Windows 11 26H2 and 2026. A new version can move it. Then the run stops with a message, and the old list stays.
