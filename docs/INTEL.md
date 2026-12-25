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

- **Proven needs a plain line.** The CVE has to stand in the list at the beginning of the `CVEs` line. Any word of doubt in that line or behind the dates of the `Activity` line makes it wait: "not", "only", "attempt", "may", "claims" and many more. "Are not affected", said about fixed versions, is no doubt. So a new way to say "not" makes a link wait and does not make one appear.
- **Conclusions are no proof.** A line with `[INFERENCE: ...]`, `[ASSUMPTION: ...]` or `[SPECULATION]` waits. So does one with a broken tag, a CVE id in another spelling, a character that is not shown, a day that does not exist or lies ahead, or a `Status` other than Active and Monitoring.
- **A denial counts for a CVE only when its sentence names no other one.** Otherwise all of them wait.
- **An address of a vendor that Provaset does not name** (`docs/SPEC.md` section 1, clean room) is not stored and is no proof. The change report says that there was one.
- **A person confirms a statement, not a report.** `content/intel/tti-review.yaml` holds the digest of the `CVEs` line, the words of the activity and the status that the person read. New dates change nothing. New words end the confirmation, and the link waits again. A person can also refuse a link, also one that the rule would make.
- **"None" at the beginning is final.** The rule follows the table to the letter, also where such a line goes on to say that a CVE was used in a later step. On 2026-12-25 that concerned the reports 16, 18, 55 and 160. Section 5 says how the site could make this exact.

## 2. What is stored and shown

Per link: report number, title, address, the word and date of the activity, "as of" date, the addresses that the report gives as proof, how the link was made (rule or person), and the time it was read. No summary, no detection query and no other text of a report: the terms of TTI ask to cite and link and not to reproduce, and a link leads to the version that gets corrected.

On a page and in a report: "Exploited in the wild, last reported 2 November 2026, as of 24 December 2026. TRUV.IS TT-20261021-129" with the link. The source is always named. The CISA list and TTI are shown side by side, and neither is turned into the other: "known exploited" says who says so. Both raise a finding in the order of work.

## 3. How it gets to a console

`provaforge intel` reads the index, the feed and the changed reports, politely and with a cache, and writes `content/intel/tti.json` with a change report. It is reviewed, signed and shipped like all content. A console never contacts tti.truv.is by itself. A person who follows a link does.

An organisation can switch TTI links off, and can add links to reports of its own per CVE (title, https address, date, handling label).

**What is built.** `provaforge intel` with its cache, the rule, the review file and the change report. The file goes into the signed index as a bundle of kind `intel` (`docs/SPEC.md` section 7.3), with any key, because a person reads all of it in the pull request. The scanner loads it by the rules for bundles, writes the links as `threat_reports` into a finding and puts such a finding before others of the same priority and verdict. `provaset scan --no-threat-reports` and `scan.threat_reports: false` switch the links off. The catalogue lists the exploited CVEs and says for which of them there is a check. The workflow `content-intel` proposes changes once a day when `PROVAFORGE_INTEL_ENABLED` is `true`. `docs/RUNBOOK.md` section 3.6 has the steps for a person.

**What is not built.** The links on the pages of the console, its switch, and links to reports of an organisation's own. What the console has to do is short: keep `threat_reports` of a finding, use `Finding.KnownExploited()` where it asks for `KEV` to order findings, show `ThreatReport.Statement()` with the link beside the CISA entry, and never write "KEV" for a threat report.

**State on 2026-12-25.** 351 reports, 30 of them with a CVE in their `CVEs` line, 46 CVEs. Linked by the rule: 12 CVEs through 6 reports. Waiting: 8 mentions of 8 CVEs in 7 reports, one of these CVEs is linked through another report already. Never linked: 28 mentions in 17 reports.

## 4. Not done

Detection queries of TTI are not imported: the site marks them as drafts, and they are for other systems. No model reads the reports in this step. The rule is code, with the real head lines of today as tests.

## 5. What the site could add to make this exact

The head of a report is written for people. Two things in it cannot be decided by code: one `Activity` line speaks for several CVEs at once, and a CVE that was used in a later step stands in a line that begins with "none in the way in". One more line in the head of each report would settle both, one entry per CVE:

```
- **CVE use**: CVE-2026-109618 exploited, way in, 2026-11-02 [VERIFIED: https://example.org/a]; CVE-2026-46300 exploited, later step, 2026-10-24 [VERIFIED: https://example.org/b]; CVE-2020-25213 attempted; CVE-2026-148392 not real
```

- First word: `exploited`, `attempted`, `carried` (the tool holds it, nobody saw it used), `mentioned`, `not used`, `not real`. Only `exploited` makes a link.
- Then the step (`way in` or `later step`), the day of the latest use and the proof for this CVE.

Better still is the same as one file for the whole site, for example `https://tti.truv.is/cves.json`, made when the site is built:

```
{"built": "2026-12-25T04:56:22Z", "cves": [{"cve": "CVE-2026-109618", "report": "TT-20261021-129", "use": "exploited", "step": "way in", "last_seen": "2026-11-02", "as_of": "2026-12-24", "proofs": ["https://example.org/a"]}]}
```

Then a run is one request instead of up to 355, nothing has to be read out of sentences, and what waits for a person today is decided by the author of the report, who knows it best. `lastmod` with a time and not only a day in `sitemap.xml` would save requests until then: today a report that changed yesterday is asked for once more.
