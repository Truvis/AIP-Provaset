# Exploitation data and links to threat reports

Contract for what Provaset says about the exploitation of a CVE, and for the links to the reports of **TRUV.IS Threat Tracking Intel (TTI)**, https://tti.truv.is. The product owner publishes TTI and decided on 2026-12-25: Provaset links to a TTI report when that report has proof of an active exploit for the CVE.

## 1. When a report is linked

Read are the `CVEs`, `Activity` and `Status` lines at the head of the Markdown source of a report. A report can name a CVE to say that it was not used, or that it does not exist. So a mention is never enough.

| Case | What happens |
| --- | --- |
| `Activity` begins with "exploited in the wild" and carries at least one `[VERIFIED: address]`, and the `CVEs` line names the CVE and does not begin with "none" | **Proven.** Linked by itself |
| The `CVEs` line says that the CVE was used, for example for a later step, and `Activity` says "observed in the wild" | **Waits for a person.** Listed in the change report with the sentence. Linked after a named person confirmed it in `content/intel/tti-review.yaml` |
| The `CVEs` line begins with "none", or the sentence about the CVE denies its use | Never linked |
| `Activity` says that no use in the wild was reported | Never linked |
| Only the text below the head names the CVE | Not linked. Counted in the change report |

A rule that cannot read a line decides for "waits for a person", never for "proven". When a report changes or disappears, the next run shows it, and a link whose proof is gone is taken out.

The code is `pipeline/provaforge/intel/rule.py`. What it does with cases that the table leaves open:

- **Proven needs a plain line.** The CVE has to stand in the list at the beginning of the `CVEs` line, and every other word in that line and behind the dates of the `Activity` line has to be known (`pipeline/provaforge/intel/words.py`). A word that nobody approved makes the link wait. So a new way to say "not", such as "ruled out" or "whose exploit is for sale", makes a link wait and does not make one appear. "1.43.3 and later are not affected" is known, because it names a version.
- **A remark about one of several CVEs makes all of them wait.** "CVE-1 (way in), CVE-2 (patched in the same release)" tells them apart, and code cannot read how.
- **The rest of the head can only take trust away.** The rule does not read the report as a whole when its title says that it was taken back, when the `Confidence` or the `Description` line denies the use, or when the head has a line that is not of the form `- **Name**: text`. That is where a site puts a notice. On 2026-12-25 none of the 351 reports had such a line.
- **Conclusions are no proof.** A line with `[INFERENCE: ...]`, `[ASSUMPTION: ...]` or `[SPECULATION]` waits. So does one with a broken tag, a CVE id in another spelling, a character that is not shown, a day that does not exist or lies ahead, or a `Status` other than Active and Monitoring.
- **A denial counts for a CVE only when its sentence names no other one.** Otherwise all of them wait.
- **Where the proof has to be.** It is an `http` or `https` address with a public host name, and not a page of TTI itself, which would be its own witness.
- **An address of a vendor that Provaset does not name** (`docs/SPEC.md` section 1, clean room) is not stored and is no proof. The change report says that there was one.
- **A person confirms a statement, not a report.** `content/intel/tti-review.yaml` holds the digest of the `CVEs` line, the words of the activity with what follows its dates, and the status that the person read. New dates change nothing. New words end the confirmation, and the link waits again. A person can also refuse a link, also one that the rule would make. The proof of a confirmed link is the source of the sentence about the CVE. An address that only shows the campaign is not stored in its place. When the one source of the use cannot be named, there is no link.
- **"None" at the beginning is final.** The rule follows the table to the letter, also where such a line goes on to say that a CVE was used in a later step. On 2026-12-25 that concerned the reports 16, 18, 55 and 160. Section 5 says how the site could make this exact.

## 2. What is stored and shown

Per link: report number, title, address, the word and date of the activity, "as of" date, the addresses that the report gives as proof, how the link was made (rule or person), and the time it was read. No summary, no detection query and no other text of a report: the terms of TTI ask to cite and link and not to reproduce, and a link leads to the version that gets corrected.

On a page and in a report: "Exploited in the wild, latest activity in the report 2 November 2026, as of 24 December 2026. TRUV.IS TT-20261021-129" with the link. The date and the proofs belong to the report. A report that names several CVEs has one date for all of them: the report dates the use of CVE-2026-46300 to 23 and 24 October, and the wave of 2 November used other CVEs of the same report. So the sentence never says that a CVE was "last reported" on that day. The source is always named. The CISA list and TTI are shown side by side, and neither is turned into the other: "known exploited" says who says so. Both raise a finding in the order of work.

## 3. How it gets to a console

`provaforge intel` reads the index, the feed and the changed reports, politely and with a cache, and writes `content/intel/tti.json` with a change report. It is reviewed, signed and shipped like all content. A console never contacts tti.truv.is by itself. A person who follows a link does.

An organisation can switch TTI links off, and can add links to reports of its own per CVE (title, https address, date, handling label).

**What is built.** `provaforge intel` with its cache, the rule, the review file and the change report. The file goes into the signed index as a bundle of kind `intel` (`docs/SPEC.md` section 7.3), which makes it an index of version 1.3 for engine 0.4.0, with any key, because a person reads all of it in the pull request. The scanner loads it by the rules for bundles, writes the links as `threat_reports` into a finding and puts such a finding before others of the same priority and verdict. `provaset scan --no-threat-reports` and `scan.threat_reports: false` switch the links off. The catalogue lists the exploited CVEs and says for which of them there is a check. The workflow `content-intel` proposes changes once a day when `PROVAFORGE_INTEL_ENABLED` is `true`. `docs/RUNBOOK.md` section 3.6 has the steps for a person.

**What is not built.** The links on the pages of the console and its switch. The console keeps the links of a finding with its result (`core.ResultText`), and links to reports of an organisation's own have their service and API (`docs/CONSOLE_NEXT.md` N12). What is left is short: use `Finding.KnownExploited()` where it asks for `KEV` to order findings, show `ThreatReport.Statement()` with the link beside the CISA entry, and never write "KEV" for a threat report.

**State on 2026-12-25.** 351 reports, 30 of them with a CVE in their `CVEs` line, 46 CVEs. Linked by the rule: 12 CVEs through 6 reports. Waiting: 8 mentions of 8 CVEs in 7 reports, one of these CVEs is linked through another report already. Never linked: 28 mentions in 17 reports.

**Review on 2026-12-25.** A second reader read the head and every passage with the CVE in the 6 reports behind a link and in the 7 that wait, opened each of the 10 proof addresses once, and compared all of them with CISA's list of 2026-12-23.

- All 12 links are right. Every proof address can be read. Each CVE is named, with its exploitation, in at least one of the proofs of its link. 11 of the 12 are on CISA's list. CVE-2025-45737 is not: AhnLab names it and describes how the actor exploited the driver.
- What a proof covers differs. The page of Check Point says nothing about CVE-2026-46300, CISA's list does. For CVE-2026-111497 the proof shows exploit traffic from a real attacker, and ELLIO says that the last step of that exploit was defective. CISA lists the CVE.
- Copies of the real reports with changed heads fooled the first rule 44 times in 58. It looked for words of doubt. The rule above replaced it. None of the 58 gets a wrong link any more, nor do 66 others, and the 12 real links stay. Most of them are tests now.
- What the text says about the 8 mentions that wait, for the person who decides. Nothing was entered for them:

| CVE | Report | What the text of the report says |
| --- | --- | --- |
| CVE-2024-51324 | TT-20261011-81 | Used: one intrusion seen by Talos, the loader ended the EDR through the driver |
| CVE-2023-36036 | TT-20260927-38 | Used in one case. Its only source is a vendor that Provaset does not name, so no link can be made. CISA lists the CVE |
| CVE-2026-84869 | TT-20261113-199 | An attempt that nobody saw succeed. Linked already through TT-20260913-12 |
| CVE-2026-54121 | TT-20261121-239 | "Attempted", and the `Confidence` line says that the source does not claim success. The `CVEs` line says "used" |
| CVE-2020-1337 | TT-20261121-239 | An exploit was among the scripts that ran. Nothing about its result |
| CVE-2026-36425 | TT-20261126-264 | The dropper carries the driver. How it is loaded is not known |
| CVE-2023-20598 | TT-20261219-382 | Carried. The source does not say that this build has the flaw |
| CVE-2025-60349 | TT-20261220-388 | From samples built in the panel of the group. No source saw the encryptor at a victim |

## 4. Not done

Detection queries of TTI are not imported: the site marks them as drafts, and they are for other systems. No model reads the reports in this step. The rule is code, with the real head lines of today as tests.

In the console an admin can switch the links off (`POST /api/v1/attacks/settings`). They then count for no answer, no notice and no order, and the next scan leaves them out of its report. Nothing at a customer asks the site: the links come with the signed content.

## 5. What the site could add to make this exact

The head of a report is written for people. Two things in it cannot be decided by code: one `Activity` line speaks for several CVEs at once, with one date and one list of proofs for all of them, and a CVE that was used in a later step stands in a line that begins with "none in the way in". A third thing is worth a correction: the `CVEs` line of TT-20261121-239 says that two CVEs were "used", and its text says "attempted to exploit" about CVE-2026-54121. One more line in the head of each report would settle the first two, one entry per CVE:

```
- **CVE use**: CVE-2026-109618 exploited, way in, 2026-11-02 [VERIFIED: https://example.org/a]; CVE-2026-46300 exploited, later step, 2026-10-24 [VERIFIED: https://example.org/b]; CVE-2020-25213 attempted; CVE-2026-148392 not real
```

- First word: `exploited`, `attempted`, `carried` (the tool holds it, nobody saw it used), `mentioned`, `not used`, `not real`. Only `exploited` makes a link.
- Then the step (`way in` or `later step`), the day of the latest use and the proof for this CVE.
- The rule has to learn to read this line first. Until then it treats a head line about CVEs that it does not know as a problem, and every link through such a report waits. So the order is: rule, release, then the site.

Better still is the same as one file for the whole site, for example `https://tti.truv.is/cves.json`, made when the site is built:

```
{"built": "2026-12-25T04:56:22Z", "cves": [{"cve": "CVE-2026-109618", "report": "TT-20261021-129", "use": "exploited", "step": "way in", "last_seen": "2026-11-02", "as_of": "2026-12-24", "proofs": ["https://example.org/a"]}]}
```

Then a run is one request instead of up to 355, nothing has to be read out of sentences, and what waits for a person today is decided by the author of the report, who knows it best. `lastmod` with a time and not only a day in `sitemap.xml` would save requests until then: today a report that changed yesterday is asked for once more.

## 6. Our own claims about attacks

A public list says that a flaw is used, and seldom how, since when, or where to look for traces. A claim adds one such fact from one source. It is made by a person or by a program that reads, and it is never more than what the source says.

| Step | Who | What |
| --- | --- | --- |
| 1. Write | A person or an agent | One file for each CVE, `content/claims/<year>/<id>.yaml`. Kinds: `statements` (somebody saw it used), `looked` (somebody looked and saw nothing), `techniques`, `hints` (what to look for in which log) and `named` (an attacker). Each has the publisher, the https address, the day and the exact words |
| 2. Prove | Code | `provaforge attacks prove` opens each page, looks for the exact words, and stores the digest of the page and the day. Words that are not there are an error. Only hosts of `content/claims/publishers.yaml` are asked, and never a host of the clean-room list |
| 3. Read | A person | Opens the source, compares it with the claim and adds `reviewed_by` and `reviewed_on`. For a name of an attacker the person also checks the verb: "researched" is not "exploited" |
| 4. Compile | Code | `provaforge attacks notes` writes `content/intel/provaset.json`. A statement and a name without step 3 stay behind and are listed. Techniques and hints go along without it, and every page says "No person has read it yet" |
| 5. Check | CI | `make lint-intel` runs `attacks check`: the compiled file and the claims are the same, without a network. The release does it again |

**A claim says less than it could.** "Attempts" and "success" are different signals (`signal`), and so are the first hand and a repetition (`hand`). Two publishers that name the same source are one: the second stands under `repeated`. A page that was changed later is no proof of the old words, so `prove` runs again before a release.

**State of 26 December 2026.** Three CVEs have a claim: CVE-2023-4911, CVE-2023-46604 and CVE-2024-6387, all from `docs/research/intel.md`, all proved by code. Shipped are three hints and two techniques. **Three statements wait for a person**: Aqua Security about CVE-2023-4911, Arctic Wolf Labs about CVE-2023-46604, and Trend Micro, who looked and saw nothing, about CVE-2024-6387. Until then the console names CISA alone for these.

There is no agent that looks for new claims by itself. The format, the proof and the gate are there for one.
