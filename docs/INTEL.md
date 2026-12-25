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

## 2. What is stored and shown

Per link: report number, title, address, the word and date of the activity, "as of" date, the addresses that the report gives as proof, how the link was made (rule or person), and the time it was read. No summary, no detection query and no other text of a report: the terms of TTI ask to cite and link and not to reproduce, and a link leads to the version that gets corrected.

On a page and in a report: "Exploited in the wild, last reported 2 November 2026, as of 24 December 2026. TRUV.IS TT-20261021-129" with the link. The source is always named. The CISA list and TTI are shown side by side, and neither is turned into the other: "known exploited" says who says so. Both raise a finding in the order of work.

## 3. How it gets to a console

`provaforge intel` reads the index, the feed and the changed reports, politely and with a cache, and writes `content/intel/tti.json` with a change report. It is reviewed, signed and shipped like all content. A console never contacts tti.truv.is by itself. A person who follows a link does.

An organisation can switch TTI links off, and can add links to reports of its own per CVE (title, https address, date, handling label).

## 4. Not done

Detection queries of TTI are not imported: the site marks them as drafts, and they are for other systems. No model reads the reports in this step. The rule is code, with the real head lines of today as tests.
