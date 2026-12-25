# What "full reporting ability" has to mean for Provaset

Date of research: 25 December 2026. Compared with `docs/CONSOLE.md` v0.1 (sections 4, 5, 8 and 13) and with the shared types in `internal/console/core` as they stood on that day. Numbers in square brackets point to the source list in section 12. The PDF and HTML trial is in `pdf-trial/` next to this file.

Marks used: **[read]** I opened the page or file. **[snippet]** only a search result showed it. **[measured]** I ran it here. **[proposal]** my judgement, not a finding.

## 1. Result in short

1. **The base of section 13 is right.** A frozen report that names scope, content age, unchecked machines and unreviewed detections fits what auditors ask for.
2. **The data model is not ready for it.** Four gaps make honest trend and time-to-fix numbers impossible: `daily_stats` has no machine, tag or denominator; deleting a machine deletes its history; nothing stores when a finding was in which state as a queryable period; there is no target (due date) at all. These need table changes **before** the first release, because history that was not written cannot be recovered.
3. **Nine report types, built from one catalogue of sections.** Drop *Machine report* (it is *Technical detail* with a scope of one). Add *Closed findings*, *Targets* and *Evidence pack*. A template is a type plus a chosen list of sections, filters and a brand.
4. **Two sections can never be switched off:** "About this report" and "What this report cannot tell". They carry the scope, the machines not checked and the limits.
5. **Never average the closed findings only.** In my simulation with a true half time of 42 days, "median of closed findings" says 11 days after 45 days of use [measured]. The product should show the share closed after 30, 60 and 90 days with open findings counted in, and "half closed after N days".
6. **Library: `github.com/carlos7ags/folio` v0.11.1 (Apache-2.0), used through its layout API, not through its HTML converter.** It is the only one of the three tried that breaks tables, repeats headers, falls back between fonts, sets Arabic and Hebrew correctly and writes valid PDF/A. It is young (first version March 2026), so it goes behind a small interface.
7. **Do not claim accessible PDF yet.** folio has two bugs that break tagging after the first page. I found both and tested the two-line fix. Until upstream has it, write untagged PDF/A-2b and call the HTML report the accessible form.
8. **Formats:** HTML, PDF, CSV, JSON now. OCSF events and XLSX next. CycloneDX VEX later. No SARIF, no CSAF, no OpenVEX for host findings.
9. **Two licence points for the owner.** The CERT/CC SSVC repository is CC BY-NC 4.0, so its decision trees and texts must not go into a commercial product. EPSS has no written licence for redistribution. Ask FIRST in writing before scores ship inside signed content.
10. **Schedules lack "monthly".** `Cadence` has hourly, every N hours, daily and weekly. Managers, auditors and customers of a service provider work by month and quarter.

## 2. Who reads a report and what each one needs

| Reader | Question | Needs | Must not get |
| --- | --- | --- | --- |
| **Executive, owner of a small company** | Are we exposed, is it getting better, what do you want from me? | One or two pages. One sentence as answer, three to five actions with what they achieve, trend, targets met or missed, how much was not checked | Raw totals of medium and low findings without meaning. A consultant's guide says such counts "alarm without informing" [1, read] |
| **IT operations** | What do I install where, and in which order? | One row per update, the machines under it, installed and fixed version, restart hint, owner, due date. A file to sort and filter | One row per CVE. "Scanners count CVEs. You ship fixes." [2, read] |
| **Security analyst** | Is this true and does it matter here? | The chain of checks, values read, vendor sentence, what was unknown, tier and review | A severity without a reason |
| **Head of security** | Where is the work stuck? | By owner or tag: open, overdue, age, reopened, accepted and running out, machines that lost access | One company-wide average |
| **Auditor** | Did the control work during the whole period, for the whole population? | Dates of all scans, population with source, filter, run record and a count that reconciles [3, read], login success per machine, first seen and closed dates, proof by a later scan, exceptions with reason and expiry | A nice picture. "Auditors always prefer populations that are generated from a computer system" [4, read] |
| **Customer of a managed service provider** | What did you do for me this month? | Provider's brand, own machines only, what was closed, what is open, what the customer must decide, coverage | Names of other customers, console account names, internal notes |
| **Machine reader** (SIEM, ticket tool, data warehouse) | What changed since the last run? | Stable ids, stable columns, times in UTC, no silent limit | Localised text, changed column order |

NIST says the same in general: chief executive, business unit and Linux administrator each need "a somewhat different set of metrics", and simple counts "are not actionable" [5, read]. Its own example is a matrix of asset importance by vulnerability importance with three numbers per cell: share fixed by the deadline, mean time, median time. That is a good model for the *Targets* report, and it needs a field the contract does not have: the importance of a machine.

### What a printed report is for

People complain about long reports and also about missing detail. Both are right. The way out is a rule: **the PDF carries the decision, the CSV carries the population.** A PDF section that would exceed its row limit shows the most urgent rows, states "showing 500 of 8,214, the full list is in findings.csv", and the CSV has no limit.

## 3. What established scanners offer, at the level of function

I read public documentation for functions only. No page of tenable.com was requested. No check content was opened.

| Function | Rapid7 InsightVM [6, read] | Qualys [7, read, names only] | Greenbone [8, read] | Provaset contract |
| --- | --- | --- | --- | --- |
| Executive overview with trend | Yes | Yes | Yes, as JSON and summary | Yes |
| Technical detail per machine | Yes | Yes | Yes | Yes |
| Remediation by update | Yes, also "top" list with details | Yes, patch report | No separate one seen | Yes |
| Comparison with a baseline | Yes | Through templates | Yes: gone, new, same, changed | Yes |
| Exceptions | Activity in a period | Report on ignored findings | Overrides | Yes |
| Login success | No section with that name | A report of its own | A column per host | Planned as *Coverage* |
| Ranking of worst machines or most common flaws | Yes | Yes | Yes | Not a type, see 4.3 |
| Tickets by group and user | Projects | Yes | Tickets | Not in scope |
| PCI reports | Yes | Yes | No | **Never**, see section 6 |
| Own templates and logo | Yes | Yes | Report configurations for some formats | Missing |
| Schedule and mail | Yes | Not verified | Alerts with a filter | Yes |

Two details worth copying as a function because they prevent wrong conclusions:

- Rapid7 states when a comparison is valid: same site, same scan template, same credentials [6].
- Greenbone defines "gone" as "exists in the second (older) report but not in the first (newer) report" [8]. That definition does not separate *fixed* from *not looked at*. Section 8 of our contract already separates them. The *Changes* report must show it.

### What people complain about

| Complaint | Evidence | What it means here |
| --- | --- | --- |
| No trend, no history, cannot show progress | Review sites for Nessus [9, snippet, the page itself refuses automated access]. InsightVM forum threads 2023 to 2026, collected in `ux.md` items 24 and 25 by another agent, not checked again by me | *Closed findings*, *Targets*, monthly cadence |
| No graphics or summary for a reader who is not technical | [9, snippet] | *Executive summary* |
| Not customisable, old templates | [9, snippet], InsightVM users "suggest improvements in reporting and template options" [10, read] | Sections on and off, brand |
| The comparison is full of unchanged rows | Greenbone user: "lots of identical results", he scrolls to find the change [11, read] | Unchanged findings are a number, never rows |
| The export has a hidden limit | Greenbone's own manual: the HTML and PDF report hold the first 500 results per host [8]. Wazuh 10,000 rows (`ux.md`) | State the limit in the file and give a file without one |
| Counts reward volume, false alarms from backported fixes, no way to say why a finding does not apply | Long practitioner thread [12, read]: the measure "is often 'how many', not 'how important'"; auditors want "an assessment of whether found issues were applicable" | This is where Provaset is strong: chain of checks in the report |
| A ticket is closed, the flaw is not | [2]: "Close a ticket only when a new scan no longer shows the finding"; [13, read]: auditors look for "a subsequent scan showing the finding is gone" | Closing scan and its date in every closed row |
| Machines vanish between two scans and look fixed | [13]: a host missing from a later scan cannot count as remediated | "Not checked" is its own block in *Changes* |

Strength: moderate. The forum and thread voices are first hand but few. Reviews are short and often unnamed.

## 4. Report types and sections

### 4.1 How it is built [proposal]

One catalogue of **sections**. Each section is a function from the frozen data to a list of blocks (heading, paragraph, key figures, bar chart, line chart, table, callout, chain of checks). Two renderers draw the same blocks: HTML through `html/template`, PDF through the library. A **type** is a default list of sections. A **template** is a type with a chosen list, filters, a brand and an optional introduction in plain text. No HTML and no template language for users: a console that holds SSH keys should not run user markup.

The data is collected **once**, stored as one JSON document, and every format is made from it. So the PDF and the CSV of one report always agree, and a second format can be made later without asking the database again.

### 4.2 Fixed sections

**`about` (first, cannot be removed).** Fields in this order:

1. Title, type, report id, "Prepared for" and "Prepared by" from the brand.
2. State of the data: date and time in the zone of the report, and in UTC.
3. Period, for types that have one.
4. Scope in words: machines or tags, verdicts, priorities, known exploited only.
5. Machines: selected, checked within the freshness limit, checked earlier, never checked, last scan failed.
6. Findings: in the report, left out by filters. Both numbers, so the count reconciles.
7. Content: version, date, age, stale or not, number of detections loaded and skipped.
8. How many findings rest on detections that no person reviewed.
9. Strict mode, when any scan used it.
10. Trigger of the report: by hand, by schedule (name) or by API.

**`limits` (last, cannot be removed, also in branded reports).** Proposed text, with example numbers:

> **What this report cannot tell**
> It covers the machines listed above, at the times listed above, with the detections of content version 42. That content holds 1,204 detections. A flaw without a detection is not found, and this report does not say so for each flaw.
> A machine that was not checked is not a machine without findings.
> "First seen" is when Provaset first saw a finding, not when the flaw appeared. "Closed" is when a later scan no longer found it, not when the update was installed.
> This report is not a certificate, not an attestation and not a statement of compliance with any standard.

**`definitions`** (only where a term is used): verdicts, priority, open, accepted, resolved, retired, age, target.

### 4.3 The nine types

Order of sections as shown. `about` opens and `limits` closes each one. Limits are for PDF and HTML. CSV and JSON have none.

**1. Executive summary (`executive`)**, at most two A4 pages for 500 machines, tested.

| Section | Content |
| --- | --- |
| `answer` | One sentence made from fixed rules, never free text. Order of rules: nothing was checked; content is stale; known exploited and exposed; exposed; only unknown; nothing open **and** every machine checked. Then four figures: exposed findings on N machines, of which known exploited, overdue against target, machines not checked |
| `first_actions` | At most five updates, by urgency and then by the number of findings each one closes: what, on how many machines, what it closes, owner |
| `trend` | Line of open exposed findings by priority for the last 90 days or the period, with a second small chart below it (not a second axis) for the share of machines checked |
| `period_flow` | Opened, closed, reopened, accepted in the period. Opened is split in "new on the machine" and "found by a new detection" |
| `targets_short` | Share closed within target, number overdue now |
| `by_group` | Table by tag or owner: machines, exposed, overdue, not checked. Alphabetical by default. No ranking by raw count, because a group with more machines always loses |
| `not_checked_short` | Machines without a good scan inside the limit, by reason, at most ten names |

**2. Technical detail (`technical`)**. Also the machine report when the scope is one machine.

| Section | Content |
| --- | --- |
| `summary_table` | Findings by verdict and priority |
| `machines` | One block per machine: name, address without account name, operating system, last good scan, last error, what could not be read and why |
| `findings` | Under each machine, ordered by urgency: detection id, title, verdict, severity, priority and why it differs, package, installed and fixed version, chain of checks with value and source, vendor sentence with link, missing facts, first seen, last seen, target date, acceptance, tier, reviewed |
| `not_evaluated` | Detections that failed or were skipped here, with the reason |

**3. Remediation plan (`remediation`)**

| Section | Content |
| --- | --- |
| `plan_summary` | N updates close M of K findings. A bar per update for the first ten, with the cumulative share as a number in the table |
| `updates` | One row per task. Key: package manager, distribution and release, source package (`matched_row.package`), highest fixed version among its findings (compared with `internal/vercmp`). Columns: update, machines, findings closed, known exploited, highest priority, earliest target date, owners. Under each row: the machines with installed version |
| `config_changes` | Findings whose exposure ends by a setting: the mitigation of the detection, marked as "reduces exposure, does not remove the flaw" |
| `no_fix` | Affected, vendor has no fixed version |
| `check_again` | How to prove it: scan the machine again, the finding closes by itself |

The text never contains a command that Provaset would run. A detection has no field for "needs a restart" today, so the report has one general sentence about it and does not guess per update. The version comes from the vendor feed. A machine that uses another repository for the same package may need another version (`docs/LIMITS.md` section 7.1), and the report says so once.

**4. Changes (`changes`)**, between two dates or two scans.

| Section | Content |
| --- | --- |
| `comparability` | What differs between the two sides: content version, strict mode, machines only on one side, machines that failed on one side, machines whose access got worse. If anything differs, this block is a callout |
| `new_on_machine` | The detection was evaluated before and did not apply. Now it does |
| `new_by_content` | The detection was not in the older content |
| `reopened` | With the date it was closed before |
| `resolved` | By reason: fixed version installed, package gone, vendor says not affected, banner changed, other |
| `worse_better` | Verdict or priority changed, old and new |
| `accepted_changes` | Accepted, ended, expired |
| `retired` | The detection left the content. Not a fix |
| `not_comparable` | Findings on machines that one side did not check. Never in "resolved" |
| `unchanged` | One number |

**5. Closed findings (`closed`)**, for a period. This is the proof most often missing elsewhere.

`closed_summary` (number by priority, median and 90th percentile of days open, share closed after 30, 60 and 90 days with open ones counted in), `closed_list` (machine, detection, old version, new version, first seen, closed at, closing scan, days open, target date, met or missed, reason), `closed_not_fixed` (package removed, detection retired, machine removed: listed apart), `reopened_later`.

**6. Targets (`targets`)**: age of findings against a target per priority.

`policy` (the rule in force, who set it, since when), `matrix` (priority by machine importance: share within target, median days, number open and overdue), `overdue` (by days over, with owner), `due_soon` (next 14 days), `aging` (open by age band 0 to 7, 8 to 30, 31 to 90, 91 to 180, over 180 days), `paused` (accepted risks, outside the numbers).

**7. Accepted risks (`accepted`)**

`in_force` (finding, machine, verdict, priority, known exploited, reason, accepted by, on, until, days left), `ending_soon`, `ended` in the period with the reason (expired, revoked, got worse, reopened), `renewed` (same finding accepted more than once, with the total time). The last one shows a permanent exception that is renewed every year.

**8. Coverage (`coverage`)**

`machines_summary` (selected, checked, by reason not checked), `access` (table by machine: way of access, login result, access level full, partial or none, facts not read, detections evaluated, failed, not run), `access_worse` (machines read less well than in the scan before), `platforms` (machines whose release has no version rows: number of "version unknown" per release), `content` (version, age, detections loaded, skipped, reviewed, by tier), `scan_calendar` (one row per machine, one mark per week in the period: good, failed, none), `not_in_inventory` (addresses seen by discovery that are no known machine, with the date of that discovery).

**9. Evidence pack (`evidence`)**, a ZIP for a period.

`README.txt` (what each file is, limits), `report.pdf` (*Coverage* and *Closed findings* for the period), `scans.csv`, `scan_targets.csv`, `findings.csv` (every finding that was open at any time in the period), `finding_events.csv`, `exceptions.csv`, `machines.csv` (with created and removed dates), `definition.json` (scope, filters, time, program and content version), `manifest.json` (name, rows, size and SHA-256 of each file). Row counts are also printed in the PDF.

What the hash proves must be said in the README: it shows that a file is the one the console made and stored. It does not prove that the database was not changed by its administrator. A signature with a key of the console would not change that.

**Not a type:** "top ten worst machines". It is a sort order of *Technical detail* and it punishes machines that are read well. **Not now:** a list of installed software. The scan report has only the number of packages, not their names.

### 4.4 Which format for which type

| Type | HTML | PDF | CSV | JSON | XLSX (next) |
| --- | --- | --- | --- | --- | --- |
| executive | Yes | Yes | No | Yes | No |
| technical | Yes | Yes, row limit | findings.csv | Yes | Yes |
| remediation | Yes | Yes, row limit | updates.csv | Yes | Yes |
| changes | Yes | Yes, row limit | changes.csv | Yes | Yes |
| closed | Yes | Yes, row limit | closed.csv | Yes | Yes |
| targets | Yes | Yes | targets.csv | Yes | Yes |
| accepted | Yes | Yes | accepted.csv | Yes | Yes |
| coverage | Yes | Yes | coverage.csv | Yes | Yes |
| evidence | No | Inside the ZIP | Inside the ZIP | Inside the ZIP | No |

**CSV rules.** RFC 4180, UTF-8, header row, times as RFC 3339 in UTC, ids included, columns only added at the end. `findings.csv`: `report_id, as_of, machine_id, machine, address, access_kind, tags, owner, importance, detection_id, title, package, installed_version, fixed_version, verdict, basis, severity, priority, kev, kev_added, epss, epss_percentile, epss_date, state, first_seen_at, opened_at, last_seen_at, days_open, due_at, overdue_days, not_checked, not_checked_reason, resolved_at, resolution, reopened, accepted_until, tier, reviewed, content_version, last_scan_id`. Columns without data in v0.1 are left out, not shipped empty.

Cells that begin like a formula: OWASP says there is no way that is safe for every program, and that the marker character stays in the data [14, snippet]. So the CSV has the marker as section 9 of the contract demands, the JSON has the untouched value, and the file description says so.

## 5. Metrics: how each is computed and how it misleads

The tables of section 4 of the contract cannot answer "how many were open on 3 October for tag `web`". `finding_events` can in principle, by replaying every event. I propose one derived table, `finding_spans`: one row per period in which state, verdict, priority and acceptance of a finding did not change. It is written in the same transaction as the event and can be rebuilt from the events.

Measured on 50,000 findings over 400 days in memory, with the SQLite driver of `go.mod`: the open count per day and priority takes 20 ms, the survival curve 4 ms (`pdf-trial/metrics`) [measured].

```sql
-- open per day and priority, any scope: +1 when a span starts, -1 when it ends, then a running sum
SELECT day, priority, SUM(SUM(n)) OVER (PARTITION BY priority ORDER BY day) AS open
FROM (SELECT start_day AS day, priority, COUNT(*) AS n FROM finding_spans WHERE state='open' GROUP BY 1,2
      UNION ALL
      SELECT end_day, priority, -COUNT(*) FROM finding_spans WHERE state='open' AND end_day IS NOT NULL GROUP BY 1,2)
GROUP BY day, priority ORDER BY day;
```

An **episode** is an unbroken run of open spans of one finding. A finding that comes back starts a new episode.

| Metric | How it is computed | What makes it misleading | Rule for the report |
| --- | --- | --- | --- |
| **Open now** | `findings` with state `open`, by verdict and priority, accepted counted apart | Grows when machines or detections are added. A scan that fails keeps old findings, a machine never scanned adds none | Always next to machines checked and detections loaded |
| **Open by age** | Now minus the start of the current episode, in bands | First seen is not first present. On day one all ages are zero | Say "since Provaset first saw it". Show the date of the first scan |
| **Mean time to remediate** | Sum of days of closed episodes divided by their number. Only `end_reason` "resolved" by a fixed version | Counts winners only. Cyentia's example: closed only gives mean 70 and median 20 days, with open ones at their last age the mean is 108 [15, read]. Elastic: open cases dropped, the mean is sensitive to outliers [16, read]. A clean-up of old findings makes the number worse although security got better | Show it only next to the next line. Never alone, never in the executive summary |
| **Share closed after 30, 60, 90 days, and "half closed after"** | Product-limit estimate over all episodes: sort by days; at each day `S = S * (1 - closed / at_risk)`; open and accepted episodes leave the count without closing. Test vector from [15]: 1,000 at risk, 10 closed on day 0, 27 on day 1 gives 0.990 and 0.963. My code gives the same | Assumes that episodes that are still open behave like the others. With few cases it jumps | Under 20 episodes show counts, no estimate. "Half not reached yet" is a valid answer |
| **Within target** | Episodes whose target date lies in the period: closed at or before the date, divided by all of them. Accepted and removed ones are listed apart | Closing by removing a detection or a machine must not count. Changing the policy changes the past | Store the target date with the rule that set it. A policy change applies from its date on |
| **Overdue** | Open, target date in the past, not accepted | An unreachable machine stays overdue although it may be fixed | Split: confirmed by the last scan, not confirmed since N days |
| **Exposure over time** | Sum over spans of the overlap with the period, in finding-days, divided by machines checked. Or the plain line of open exposed findings | A line without its denominator falls when scans fail | Second chart with the share of machines checked. Mark days with a content change |
| **New against closed** | Episodes started and ended in the period | New detections look like a worse network | Split by "detection was evaluated on this machine before" |
| **Reopened** | Episodes with number above 1 that start in the period, divided by episodes closed in the period before | Packages that are rolled back and images built from an old template look the same | List them, they are few |
| **Coverage** | Enabled machines with a good scan inside the freshness limit, divided by enabled machines in scope. History from `scan_targets` | The inventory is not the network. Disabled and deleted machines leave the denominator | Show both counts, not only the percentage. Name machines that left the scope in the period |
| **Access success** | Per machine: login worked, share of requested facts that were read, detections evaluated, failed, not run | "Login worked" says little: an account without rights reads less, and the answer is then "unknown" | Three levels: full, partial, none, with the reasons |
| **Known exploited** | `kev` flag, open, exposed first. Needs `kev_added` and `kev_due` from content | See 5.1 | Own block. The CISA date is information, the target of the customer decides |
| **EPSS** | Newest score per CVE from content, with percentile and date | See 5.2 | As "15.3% (92nd)", the form FIRST asks for [17, read]. No sum, no average, no labels |
| **SSVC** | Three values from CISA per CVE: exploitation, automatable, technical impact | See 5.3 | Show the values. No decision from the product |
| **Scan delay** | Median days between two good scans per machine | A fix is only seen by the next scan, so every "days open" is too long by up to this value | Print it under each time metric |
| **Share not reviewed** | Findings whose detection names no reviewer | Quality of review is not measured | In `about` |

**How strong the closed-only error is** [measured, simulation]. True half time 41.6 days. After 400 days of data: median of closed findings 35, with open ones counted in 41. After 45 days of use: median of closed findings **11**, with open ones counted in "half not reached yet". A new customer would see 11 days in the first quarterly report. That is the number most products would print.

**No own risk score** [proposal]. A single number for a machine or a company is what managers ask for, and it cannot be checked. If it is wanted later, it needs a published formula. A count of overdue exposed findings does the same job and can be explained.

### 5.1 Known exploited and its due date

- The CISA list is CC0. The licence text forbids use of the CISA logo and the DHS seal and any hint of endorsement [18, read].
- The due date binds US federal civilian agencies only, and the rule behind it changed. Binding Operational Directive 26-04 of 10 June 2026 replaced 22-01 and 19-02 [19, read]. Deadlines now come from four inputs: publicly exposed, in KEV, automatable, technical impact. I checked the table image of the directive: 3 days, 14 days, 60 days or "fix on system upgrade". Example: exposed, **not** in KEV, automatable, total impact is 3 days.
- The clock starts when CISA adds the entry or when the agency finds it on the asset, whichever is first [19]. So a KEV due date from 2023 on a machine found today is not a useful target.
- Consequence: show `kev_added` and `kev_due` labelled "CISA date for US federal civilian agencies". A policy preset "BOD 26-04" is possible later. It needs "publicly reachable" per machine and the three SSVC values per CVE.

### 5.2 EPSS

- Meaning: "a probability of observing exploitation activity in the next 30 days" [17]. FIRST: "EPSS is not a complete risk score" and it does not know "your specific environment" [20, read].
- Series break when the model changes. Version 5 started on 15 June 2026. "A time series that crosses one of these boundaries reflects a change in methodology" [21, read]. Store the model version with the score and mark the break.
- Terms. The EPSS pages say scores are published "free of charge, with no registration required" and "Attribution is requested when EPSS data is used in publications or products" [20][21]. That names products and does not forbid commercial use. There is no licence text. The general FIRST Services Terms (version 1.0.0, September 2023) are narrower: a "nontransferable, revocable, limited license" for content "only for vulnerability disclosure, cybersecurity incident response, or preventative cybersecurity uses" [22, read]. They do not name EPSS. **Unresolved:** whether a vendor may pass the scores on to paying customers inside signed content. This is not legal advice. Action: a written yes from FIRST before a commercial release, and the attribution line "EPSS scores by FIRST, first.org/epss" with the date in each report that shows a score.
- Do not call the API per CVE from the console. It "should not be used for bulk downloads" [21], and the contract allows no request from the console except to the content source. The content pipeline reads the daily file and ships the values.

### 5.3 SSVC

- The three CISA values come from the Vulnrichment data, CC0 1.0 according to the earlier licence research of this project (`notes/14-licensing-and-legal.md`, not checked again here).
- The method's own repository says: "This work is licensed under a Creative Commons Attribution-NonCommercial 4.0 International License", with different terms for some directories [23, read]. So: no text, tree or table from there in the product. Showing three public values with their source is not affected as far as I can judge.
- SSVC is meant to be decided by the organisation, with its own mission values. A product that prints "Act" pretends to know them.

## 6. What an auditor may and may not conclude

| May conclude | May not conclude |
| --- | --- |
| On the dates listed, Provaset connected to the machines listed and evaluated N detections of content version V | That the list of machines is complete |
| A login worked or failed, and which facts could not be read | That a machine with findings "unknown" is safe or unsafe |
| A finding was open from one scan to another, and a later scan no longer found it, for the reason given | The day the update was installed, or that the flaw was not used in the meantime |
| A risk was accepted by a person, with a reason and an end date | That the reason was good or that the person was entitled to accept it |
| The targets that were set and how many findings met them | That the targets satisfy a standard |
| The file is the one the console stored (hash) | That nobody with access to the database changed it |
| The content was N days old and M findings rest on unreviewed detections | That there are no other flaws. The set of detections is small and declared |

**PCI DSS.** The PCI Security Standards Council's guide says requirement 11.3.2 needs "passing external vulnerability scans, performed by an ASV, at least once every three months", and that even a scan by an approved vendor counts only when done "with an ASV's PCI approved scan solution" [24, read]. So Provaset, run by anyone who is not an approved scanning vendor with an approved solution, can never satisfy 11.3.2. Four scans are also not enough by themselves: an entity has not met the requirement when scans were incomplete or findings were not addressed [25, read as summary]. Internal scans (11.3.1) can be done by qualified own staff or an external party according to a PCI SSC presentation [40, snippet], and have their own conditions. With the content of v0.1 (a handful of detections) Provaset should not be offered for that either.

**Rules that follow for the product:**

1. No type, section, file name, preset or button uses "PCI", "compliant", "compliance", "passed", "failed audit", "certified", "attestation" or "approved", except the sentence in `limits`. A test searches templates and constants for these words.
2. No green tick for "nothing found". The sentence is "No open findings in what was checked", with the counts.
3. No mapping of findings to controls of a standard in v0.1. If it comes later, it says "can support evidence for", never "meets".
4. A user can type any title. The `limits` section stays under it.
5. `docs/CONSOLE_GUIDE.md` gets one paragraph on PCI and approved scanning vendors.

FedRAMP is worth a note as a sign of direction. The older playbook wants machine-readable output with the login status of each host [26, read, marked as legacy there]. New rules started in 2026. I could not open their current text.

## 7. Other formats: what their specifications say

| Format | Made for | Fit for "CVE X on host Y" | Decision |
| --- | --- | --- | --- |
| **SARIF 2.1.0** | "output of static analysis tools", a tool that "examines artifacts to detect problems, without executing the program"; a result is "a condition present in an artifact" [27, read in part] | Poor. A host is no artifact. GitHub wants a path inside the repository and shows 5,000 results [28, read] | **No.** Nobody who reads SARIF expects servers in it |
| **CycloneDX with VEX** (1.6) | Vulnerabilities of components in a bill of materials. States: resolved, resolved_with_pedigree, exploitable, in_triage, false_positive, not_affected. Justification `requires_configuration`: "Exploitability requires a configurable option to be set/unset" [29, read from the schema] | Best of the VEX family. The host is the main component (type `operating-system`), the packages are components, `affected_not_exposed` maps to `not_affected` with `requires_configuration`, unknown to `in_triage` | **Later.** Needs the package list, which the scan report does not hold. One file per machine. Never per detection over many machines |
| **OpenVEX** 0.2.0 | Statement about a product: not_affected, affected, fixed, under_investigation [30, read] | A host can be a product only as an invented id. If the id is a package URL, the statement reads as "this package is not affected", and a scanner that consumes it hides the CVE **on every machine** | **No.** Danger of hiding real findings elsewhere |
| **CSAF 2.0 VEX** | Advisories. Publisher categories include vendor, coordinator, discoverer, translator, user, other [31, schema read]. Needs a product tree and an impact statement for each "not affected" | It is what vendors send **to** us | **No** as export. Yes as an input of the content pipeline |
| **OSCAL assessment results** | A report by an assessor under an assessment plan: observations, risks, findings [32, read]. NIST: "must always be associated with" a plan [33, snippet] | Our data can be an observation inside somebody else's document, not a complete one | **No** for now. Only with a named US federal customer |
| **OCSF Vulnerability Finding** (class 2002) | An event about a weakness on a resource or device, with activity create, update, close and status new, in progress, suppressed, resolved [34, read]. Schema under Apache-2.0 [35, read] | Very good. Made for hosts, and security lakes and SIEM systems read it | **Next.** One JSON object per line, as an export and as the body of the webhook |

CISA's minimum requirements for VEX do allow a third party as author and arbitrary product ids [36, read]. So the problem with OpenVEX is not permission. It is what readers do with the file.

**XLSX:** wanted by users (`ux.md`), and most operators open the CSV in a spreadsheet anyway. It avoids the formula problem, because each cell has a type. Next, not now, because it brings another library.

## 8. Templates, brand, schedule, delivery

**Template** [proposal]: name, type, sections with order, filters, formats, page size (A4 or Letter), time zone, brand, introduction (plain text, 2,000 characters). `about` and `limits` are shown in the form as fixed.

**Brand**: name, "Prepared by" line, contact line, footer line, logo, accent colour, optional tag it belongs to.

- Logo: PNG or JPEG, at most 1 MiB and 2,000 by 2,000 pixels, decoded and encoded again by Go's image packages. No SVG, because SVG can carry script and links.
- Accent colour: only for headings and bars. Refused when its contrast to white is below 4.5 to 1. Severity and verdict signs do not change.
- The product name can be left out of the header for a service provider. The `limits` section cannot.
- For a service provider in v0.1, a customer is a tag. A viewer sees all machines, so **a customer must not get a console account**. The report is what the customer gets. Say so in the guide.

**Schedule:** add `monthly` (day 1 to 28 or last day) and `quarterly` to the cadence. Period choices: last 7 days, last 30 days, previous calendar month, previous quarter, since the last run of this plan. "Since the last run" is the right default for *Changes*, so no day is lost or counted twice. Option "only send when something changed". Run after a scan schedule has ended, not only at a time, with a latest time, so that a report does not show yesterday's state because the scan is still running.

**Delivery:** today `Notice.ReportID` "attaches the finished file to a mail". A list of open flaws in a mailbox is outside every control of the console. So: the mail carries a **link** by default. Attachment is a choice per plan that an admin allows in the settings, with a size limit of 10 MiB and a warning in the form. Recipients of mail with attachments must be in domains that an admin listed. No password-protected PDF: the password ends up in the next mail. A link needs an account, so customers of a service provider need the attachment or a manual hand-over.

Each delivery is in `deliveries` and in the audit log with plan, file hash and recipient. A report that fails sends a notice. A missing monthly report must not go unnoticed.

**Labels:** a free line "Handling" on each page, default "Confidential: contains open weaknesses of the listed machines".

## 9. PDF inside the Go process

### 9.1 Libraries compared

Licence and size read from the module version itself, dates from the Go module proxy on 25 December 2026. "Tags" means a structure tree that a screen reader needs.

| Module | Licence | Version, date | First version | Other modules | Tables over pages | Fonts | Tags | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| github.com/carlos7ags/folio | Apache-2.0 with NOTICE | 0.11.1, 18 Dec 2026 | March 2026 | x/image, x/net, x/text | Built in, header repeats | Subset, fallback chain, Arabic, Indic, bidirectional | Yes, with bugs (9.3) | **Chosen**, tried |
| codeberg.org/go-pdf/fpdf | MIT | 0.12.0, 18 May 2026 | May 2020, continues gofpdf | none compiled in | By hand | Subset, no fallback, one font per cell | No | **Fallback**, tried |
| github.com/signintech/gopdf | MIT | 0.40.0, 19 Dec 2026 | before 2018 | gofpdi, pkg/errors | Table of one page, breaks by hand | Subset, no fallback | No | Tried, no gain over fpdf |
| github.com/johnfercher/maroto/v2 | MIT | 2.4.4, 22 Oct 2026 | not checked | 18 lines in go.mod, builds on phpdave11/gofpdf 1.4.3 (May 2025) | Rows and columns | From gofpdf | None found | Not tried: grid over an older engine |
| github.com/gpdf-dev/gpdf | MIT | 1.0.21, 24 Dec 2026 | March 2026 | none | Yes, per README | Subset, CJK. Arabic not mentioned | None found in the source | Not tried |
| github.com/boxesandglue/boxesandglue | BSD-3-Clause, per README | 0.2.117, 24 Dec 2026 | October 2024 | 7 direct | Yes, per README | HarfBuzz shaping | By hand | Not tried. Typesetting toolkit, much own code needed |
| github.com/recursive-ai-oss/onepdf-go | MIT or Apache-2.0 | 1.0.3, 24 Dec 2026 | **December 2026** | none | Claimed | Claimed | Yes, cells too, per source | Not tried. Three weeks old, 0 stars. Look again in six months |
| github.com/tomasweigenast/pdgen, github.com/chinmay-sawant/gowkhtmltopdf | MIT | December 2026 | October and August 2026 | 16 and 28 lines in go.mod | HTML to PDF | | Partly | Not tried. Too young |
| github.com/aspose-pdf-foss | MIT | 0.20.3, 22 Dec 2026 | May 2026 | none | Yes | Yes | Table rows, no header cells found | Not tried. 134,000 lines |
| github.com/go-pdf/fpdf (GitHub) | MIT | 0.9.0, September 2023 | | | | | No | Moved to Codeberg |
| github.com/unidoc/unipdf | Commercial | not examined | | | | | | Outside the licence policy |

I could not read the number of contributors for any of them (the GitHub interface is closed to this session and the pages did not show it). For folio that is an open risk: the copyright line names one person.

### 9.2 The trial

Same invented data for each: A4, running header and footer, bar chart, 60 rows in a table that breaks, names in Latin, Cyrillic, Greek, Vietnamese, Chinese, Japanese, Korean, Arabic and Hebrew, one name with a right-to-left override and a bell character, one that looks like a formula. All three build with `CGO_ENABLED=0`. Looked at as images and checked with poppler and veraPDF.

| Result | folio | fpdf | gopdf |
| --- | --- | --- | --- |
| Pages, size | 2, 58 KB | 2, 49 KB | 2, 85 KB |
| Time | 67 ms | 94 ms | 51 ms |
| Header row on page 2 | By the library | 15 own lines | 15 own lines |
| Mixed scripts in one line | By the library | Own code, one font per cell | Own code, one font per cell |
| Arabic and Hebrew | Right order, joined letters | **Wrong order**, letters not joined | **Wrong order**, letters not joined |
| Total number of pages in the footer | Yes | Yes | Not tried |
| PDF/A-2b, checked with veraPDF | **Pass** (untagged) | Not checked | Not checked |
| Binary, stripped, over an empty program | +5.3 MB (net/http is in provaset already) | +2.4 MB | +1.7 MB |

More about folio [measured]:

- 1,000 rows: 0.3 s, 58 MiB. 5,000 rows: 1.3 s, 218 pages, 201 MiB. 20,000 rows: 5.8 s, 870 pages, **749 MiB**. Memory was taken from the operating system by the whole test program. So a row limit is needed, and one PDF at a time.
- 400 documents with hostile text (4,000 letters without a space, PDF operators as text, combining marks, random code points): no panic.
- Eight renders at the same time and two in a row gave the same bytes with `Deterministic: true`. Without it a PDF/A file gets a random id. Set it, so that the stored hash can be repeated.
- `WriteToWithContext` stops on cancel.
- A cell's own alignment had no effect on an element inside it. The paragraph needs the alignment.

Security view: the renderer only **writes**. It gets text, never a PDF or HTML from outside. The library can also read files and fetch addresses in its HTML converter. That is off by default, and we do not call that package's functions. `document` imports it, so it is in the binary. The PDF code runs in the process that holds the key store (decision C4). It must run under `recover`, with a time limit and the row limit.

### 9.3 Tagging: what is broken and how small the fix is

folio's README promises `SetTagged(true)` for "PDF/UA". In v0.11.1 that holds for the **first page only**:

1. The content streams number their marks through the whole document, the structure tree counts from zero on every page. In a test with 90 paragraphs on two pages, poppler finds 48 of them in the tree. With a table on four pages, 28 of 90 rows. (`document/document.go` line 1081, `layout/render_plans.go` line 531.)
2. `SetMarginBoxes` writes `/Artifact BDC`. BDC needs a second argument. poppler reports a syntax error.

Depending on how the header was made, veraPDF counted 20, 418 or 424 failed checks in the PDF/UA-1 profile. I did not find out why the first variant fares better, since it has the first bug too.

I changed one line for each in a scratch copy (`pdf-trial/folio-tagging.patch`). Then all 90 of 90 appear in both tests, and veraPDF's PDF/UA-1 profile has one failure left: the missing PDF/UA identification entry. One existing test of the library fails with the patch, because it expects the wrong text `/Artifact BDC`.

Even patched, a table has rows but **no cells** in the tree (`TR` without `TH` and `TD`), so a screen reader cannot tell a column. veraPDF does not find that. It is why a green validator is not the same as accessible.

**Decision for v0.1:** `SetTagged(false)`, PDF/A-2b, header and footer through `SetHeader` and `SetFooter`. The console says next to the download: "For screen readers use the HTML report." Report both bugs to the project (a public act, so the owner decides), then switch tags on and test in CI. No private fork: 100,000 lines are more than this project should maintain.

### 9.4 Fonts

A PDF must carry its fonts. Trial set, all with a licence that allows embedding:

| File | Size | Licence | Covers |
| --- | --- | --- | --- |
| Noto Sans Regular, Bold | 0.51 MB each | SIL OFL 1.1 | Latin, Greek, Cyrillic, Vietnamese |
| Noto Sans Arabic | 0.24 MB | SIL OFL 1.1 | Arabic |
| Noto Sans Hebrew | 0.03 MB | SIL OFL 1.1 | Hebrew |
| Droid Sans Fallback | 3.45 MB | Apache-2.0 | Chinese, Japanese, Korean |

4.7 MB in the binary, plus one monospace font for evidence (Noto Sans Mono, not tried). Only used glyphs reach the PDF. Limits: Han characters have one shape for all languages, bold falls back to regular outside Latin, no emoji, no Thai or Indic. Rule: before layout, a character that no font has is written as `[U+1F600]`. It never disappears and never becomes an empty box. `Face.GlyphIndex` answers the question. I have not built that rule.

### 9.5 HTML that prints well

Trial: `pdf-trial/html`, 15 KB, one file, no script, no request.

- Policy inside the file: `default-src 'none'; style-src 'sha256-...'; img-src data:; form-action 'none'; base-uri 'none'`. It works from disk in Chrome 159.
- `thead { display: table-header-group }`, `tr { break-inside: avoid }`, `h2 { break-after: avoid }`, `print-color-adjust: exact` for bars, no scroll area in print.
- Page numbers with `@page` margin boxes: Chrome 131 and later [37, read]. The Firefox request is still open [38, read]. Safari: not supported according to caniuse [39, snippet]. So the first page must carry everything that matters, and the running header is an extra.
- Data in `<bdi>`, so that a right-to-left name does not turn its neighbours around. `<th scope>` for rows and columns. Bars are drawings hidden from screen readers with the number in the next cell.
- No `<details>` for content: a closed one does not print.
- Wide tables need a minimum width and a scroll area on a phone. My first version broke words in the header at 390 px.
- **Conflict with section 5 of the contract:** the console's policy allows no inline style. A report shown inside the console would lose its look. Serve the file as a download (`Content-Disposition: attachment`), or on its own route with its own header: `Content-Security-Policy: sandbox; default-src 'none'; style-src 'sha256-...'; img-src data:`.

## 10. Exact changes

### 10.1 Contract, section 4 (tables)

| Table | Change | Why |
| --- | --- | --- |
| `finding_spans` **new** | finding, episode number, start, end, state, verdict, priority, accepted, start scan, end scan, end reason. Written with the event, rebuildable | Trends, age, time to fix, targets for any scope |
| `daily_stats` | Remove. The dashboard uses the same query over `finding_spans`. If kept, only as a cache | No scope, no denominator. A second source makes two numbers for one question |
| `machines` | Add `importance` (`low`, `normal`, `high`), `owner` (text), `publicly_reachable` (`yes`, `no`, `unknown`), `removed_at` | NIST matrix, plan by owner, later BOD 26-04 |
| `machines`, delete | "Delete" sets `removed_at`, ends its spans with reason `machine_removed`, and hides it. A purge follows after the retention time | Today `Machines.Delete` "removes the machine with its findings and their history". That rewrites every trend and destroys audit evidence |
| `scan_targets` | Add `error_kind` (`unreachable`, `host_key`, `login`, `timeout`, `platform`, `no_facts`, `other`), `access_level` (`full`, `partial`, `none`), detections failed and without a probe as two numbers, names of unknown facts, and the list of detection ids evaluated (compressed) | *Coverage*, and *Changes* that can tell "new check" from "new flaw". `NotEvaluated` is one number today |
| `findings` | Add `episode_started_at`, `due_at`, `due_rule`. Add `ecosystem`, `distro`, `release` and the package name of the matched row. Later `kev_added`, `kev_due` | Targets. The remediation plan cannot group by update without the row |
| `target_policies` **new** | name, valid from, days per priority, days for known exploited, factor or days per importance, tags, set by | *Targets*. A new version per change, old ones stay |
| `reports` | Becomes the frozen data: definition, period, template name, state, data (compressed JSON) with SHA-256, content version, counts, created, expires, `keep` | One truth for all formats |
| `report_files` **new** | report, format, name, rows, size, SHA-256, renderer version, bytes | Several files per report |
| `report_templates`, `brands` **new** | Section 8 | |
| `report_schedules` | Rename to plans as in the code. Add template, formats, period, trigger (time or after a schedule), send only on change, attach yes or no | |
| `exceptions` | Add the count of earlier acceptances of the same finding (can be computed) | Shows permanent exceptions |

Default for new targets [proposal]: **off** until an admin sets them. The form is filled with: known exploited 14 days, critical 15, high 30, medium 90, low 180, with the note "Starting values. They are not taken from a standard." The clock starts at the first scan that sees the finding, and again when a closed finding comes back. An accepted finding has no target while the acceptance is in force.

Keep scan reports for **400** days instead of 365 by default [proposal]. An audit over twelve months starts after they have ended.

### 10.2 Contract, section 13 (replacement text)

> **Reports.** A report is a frozen answer. Its data is collected once, stored as one document with its SHA-256, and every format is made from that document. It states scope, filters, period, time, content version and age, the machines selected, checked and not checked with the reason, the findings shown and left out, and how many findings come from detections no person reviewed. It never claims compliance with a standard or complete coverage, and it uses none of the words of section 6 of the reporting rules.
>
> - Types: *Executive summary*, *Technical detail* (with one machine as scope it is the machine report), *Remediation plan*, *Changes* (between two dates, two scans, or since the last run), *Closed findings*, *Targets*, *Accepted risks*, *Coverage*, *Evidence pack* (ZIP with all lists of a period).
> - A type is a list of sections. A template chooses sections, order, filters, formats and a brand. The first section (about this report) and the last (what this report cannot tell) are always there.
> - Times to fix count open findings in. A mean is never shown alone. Under 20 cases no estimate is shown.
> - *Changes* separates a flaw that is new on the machine from one that a new detection found, and "resolved" from "not checked", "detection retired" and "machine removed".
> - Formats: HTML (one self-contained file, no script, no request, own Content-Security-Policy, prints well), PDF (PDF/A-2b, made in the process), CSV (no row limit), JSON (the frozen document). PDF and HTML show at most 5,000 table rows in all and say how many there are and in which file.
> - Untrusted text is escaped for the format it goes into, control and bidirectional characters are visible, a character without a glyph is shown as its code. A report contains no credentials, no SSH account names, no login names of the console and no raw configuration files. *Accepted risks* and *Evidence pack* name the person by display name.
> - Plans run hourly to quarterly, at a time or after a scan schedule. Mail carries a link. An attachment is a choice per plan that an admin has to allow, to listed domains, at most 10 MiB.
> - A brand has a name, lines of text, a PNG or JPEG logo and one accent colour. It cannot remove the first and the last section.

The sentence on names changes a rule: today "a report never contains account names of the console". An auditor needs to know who accepted a risk. So users need a **display name** next to the login name.

### 10.3 Code that exists on this branch

| File in `internal/console/core` | Change |
| --- | --- |
| `report.go` | `ReportMachine` out; `ReportClosed`, `ReportTargets`, `ReportEvidence` in. `ReportDefinition.Format` becomes `Formats []ReportFormat`. Add `Sections []string`, `TemplateID`, `BrandID`, `Period` (kind and bounds), `Zone`, `Owners`, `PageSize`. `Report` gets `Files []ReportFile` and `DataSHA256`. `FinishReport` takes data and files. `Download` takes the format. Add `Pin` (keep) for admins |
| `schedule.go` | `CadenceMonthly` with `Day` 1 to 28 or -1 for the last day, `CadenceQuarterly`. Scans can use them too |
| `dashboard.go` | `DailyStat` gets a denominator (machines checked, machines enabled) and is computed from spans with a `Scope` |
| `machine.go` | `Importance`, `Owner`, `PubliclyReachable`, `RemovedAt`. `Delete` as in 10.1 |
| `scan.go` | `ScanTarget`: `ErrorKind`, `AccessLevel`, `Failed`, `WithoutProbe`, `UnknownPaths`, evaluated ids |
| `finding.go` | `EpisodeStartedAt`, `DueAt`, `DueRule`, and ecosystem, distribution, release and package of the matched row. A reader for spans. The existing `Resolution` values are exactly what `resolved` needs |
| `notify.go` | `ReportID` means a link. A second field for the attachment |
| `user.go` | Display name |

New package layout: `internal/console/report/data` (collect), `sections` (blocks), `htmlout`, `pdfout` (the only importer of folio), `csvout`, `fonts` (embedded), `metrics` (survival, targets, tested with the published numbers).

### 10.4 Outside the console: signed content

KEV dates, EPSS and SSVC change daily, detections do not. Putting them into detection files would change every hash each day. Proposal: one more signed file in the content index, `signals.json`, with one entry per CVE that has a detection: KEV added, due, ransomware flag, catalogue version; EPSS score, percentile, date, model version; SSVC values with date; and per source the licence note. The scanner accepts it by the same rules as the index. This touches SPEC section 7, so it is a decision for the main session.

### 10.5 Tests that matter

1. Search for the forbidden words in all templates and constants.
2. *Executive summary* for 500 machines has at most two pages.
3. A failed scan between two dates: nothing appears under "resolved".
4. A new content version with one more detection: its findings are in `new_by_content`.
5. The survival function against the published vector (0.990, 0.963).
6. Rows in the CSV equal the count in `about` of the PDF.
7. veraPDF on each PDF type in CI (container, build only), and a render to images compared by eye once per release.
8. Hostile strings of the trial in each format, and a brand logo that is no image.
9. 50,000 findings: a report is refused or cut, the process stays under a fixed memory limit.

## 11. Order of work

| Now | Next | Later | No |
| --- | --- | --- | --- |
| Table changes of 10.1 (spans, soft delete, scan target detail, frozen data, files) | Targets with policy | CycloneDX VEX per machine | SARIF, CSAF and OpenVEX export |
| Sections, `about`, `limits` | Templates and brands | OSCAL observation, on request | Any PCI or compliance report |
| Executive, technical, remediation, changes, coverage, accepted, closed | Evidence pack | BOD 26-04 preset | Own risk score |
| HTML, CSV, JSON, then PDF with folio | Monthly after-scan plans, link by mail | Tagged PDF, once folio is fixed | User-written HTML templates |
| `monthly` in the cadence | OCSF export, XLSX | Reports in other languages | Password-protected PDF |
| | `signals.json` (KEV dates first, EPSS after a written answer) | | |

## 12. Not verified, and limits of this work

- Capterra, Software Advice and G2 refuse automated access. Quotes about Nessus come from search snippets only.
- Pages were read through a tool that summarises. Quotes come from its output, except the files I read directly: NIST SP 800-40r4, the PCI and CISA PDF guides, the licence files, the CycloneDX and CSAF schemas, the module sources.
- No request went to tenable.com. Web searches listed some of its pages with short snippets. I used none of them.
- The PCI DSS standard itself, the SOC 2 criteria and ISO 27001 were not read. Statements on auditors come from two audit-related texts and two blog posts.
- SARIF and CSAF were read in part (scope, definitions, VEX profile), not from start to end.
- The current OSCAL and OCSF release numbers were not confirmed. The main branch of the OCSF schema says 1.11.0-dev.
- No screen reader was used. No PDF was opened in Adobe Acrobat, no HTML in Firefox or Safari. Printing was tested with Chrome only.
- folio's bugs were found in v0.11.1. I did not check whether they are known to the project. Nothing was reported.
- Number of maintainers of the libraries: not known.
- The trial used invented data. Memory numbers are for one simple table, a technical report with evidence will differ.
- Default days for targets, limits (5,000 rows, 20 cases, 10 MiB, 400 days) are judgement.
- Nothing here is legal advice.

## 13. Sources

1. dev.to, varaxontech, turning a scan export into a client report: https://dev.to/varaxontech/how-to-turn-a-vulnerability-scan-export-into-a-client-ready-report-416d
2. dev.to, triage for small teams: https://dev.to/nova_ascenddynamics_7873/how-to-triage-vulnerability-scan-results-a-practical-workflow-for-small-teams-2cgc
3. TCSA, SOC 2 evidence: https://www.tcsa.in/learn/soc-2-evidence-collection
4. Keiter CPA, population completeness: https://keitercpa.com/blog/soc-2-challenges-population-completeness-va-cpa-firm/
5. NIST SP 800-40r4, section 3.6 and table 1: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf
6. Rapid7, report templates and sections: https://docs.rapid7.com/insightvm/report-templates-and-sections/
7. Qualys, report names: https://docs.qualys.com/en/vm/latest/reports/vulnerability_report_types_lp.htm
8. Greenbone manual, reports: https://docs.greenbone.net/GSM-Manual/gos-24.10/en/reports.html
9. Capterra, reviews of Nessus (search snippets, page refused): https://www.capterra.com/p/130577/Nessus/reviews/
10. PeerSpot, InsightVM: https://www.peerspot.com/products/rapid7-insightvm-reviews
11. Greenbone forum, identical items in delta reports: https://forum.greenbone.net/t/can-delta-reports-leave-out-identical-items/6146
12. Hacker News, "The security scanner that cried wolf": https://news.ycombinator.com/item?id=26412633
13. dev.to, what SOC 2 auditors ask for: https://dev.to/patchvex/soc-2-cc71-what-auditors-actually-ask-for-in-vulnerability-management-15lg
14. OWASP, CSV injection: https://owasp.org/www-community/attacks/CSV_Injection
15. Cyentia, "Why your MTTR is Probably Bogus", 5 June 2023: https://www.cyentia.com/?p=17998
16. Elastic Security Labs, time to patch metrics: https://www.elastic.co/security-labs/blog/time-to-patch-metrics
17. FIRST, EPSS probability, percentile and bins: https://www.first.org/epss/articles/prob_percentile_bins
18. CISA, licence of the KEV catalogue: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
19. CISA, BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk and its table 1 image: https://www.cisa.gov/sites/default/files/2026-06/BOD_26-04_Table_1_Remediation_Timelines_0.png
20. FIRST, EPSS FAQ: https://www.first.org/epss/faq
21. FIRST, EPSS data: https://www.first.org/epss/data
22. FIRST Services Terms of Use: https://www.first.org/about/policies/terms
23. CERT/CC SSVC licence: https://raw.githubusercontent.com/CERTCC/SSVC/main/LICENSE
24. PCI SSC, ASV resource guide: https://www.pcisecuritystandards.org/wp-content/uploads/2024/07/PCI_SSC_ASV_Resource_Guide_v12.pdf
25. PCI SSC, FAQ 1152: https://www.pcisecuritystandards.org/faqs/1152/
26. FedRAMP, vulnerability scanning (legacy): https://fedramp.gov/legacy/playbook/csp/continuous-monitoring/vulnerability-scanning/
27. OASIS, SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html
28. GitHub, SARIF support: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
29. CycloneDX 1.6 schema: https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json
30. OpenVEX specification: https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md
31. OASIS, CSAF 2.0: https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html and schema: https://raw.githubusercontent.com/oasis-tcs/csaf/master/csaf_2.0/json_schema/csaf_json_schema.json
32. NIST, OSCAL assessment results: https://pages.nist.gov/OSCAL/learn/concepts/layer/assessment/assessment-results/
33. NIST, OSCAL reference (snippet): https://pages.nist.gov/OSCAL-Reference/models/v1.2.0/assessment-results/json-reference/
34. OCSF, Vulnerability Finding: https://schema.ocsf.io/classes/vulnerability_finding
35. OCSF schema licence: https://raw.githubusercontent.com/ocsf/ocsf-schema/main/LICENSE
36. CISA, minimum requirements for VEX: https://cisa.gov/sites/default/files/2023-04/minimum-requirements-for-vex-508c.pdf
37. Chrome, page margin boxes: https://developer.chrome.com/blog/print-margins
38. Mozilla bug 856371: https://bugzilla.mozilla.org/show_bug.cgi?id=856371
39. caniuse, margin boxes (snippet): https://caniuse.com/mdn-css_at-rules_page_bottom-right
40. PCI SSC, presentation on requirement 11.3 (snippet): https://www.pcisecuritystandards.org/nacm_thursday_7_a-risk-based-approach-to-vulnerability-management-in-pci-dss_lholloway_jbloomfield_final/

Libraries: https://github.com/carlos7ags/folio , https://codeberg.org/go-pdf/fpdf , https://github.com/signintech/gopdf , https://github.com/johnfercher/maroto , https://github.com/gpdf-dev/gpdf , https://github.com/boxesandglue/boxesandglue , https://github.com/recursive-ai-oss/onepdf-go . Versions and dates: https://proxy.golang.org

### The trial directory

`pdf-trial/sample` (data), `folio`, `fpdf`, `gopdf` (the three renderers), `html` (print test), `stress` (rows, hostile text, repeatable bytes), `tagtest` and `tags.py` (tagging bug), `metrics` (queries and survival curve), `folio-tagging.patch`, `fonts`, `out` (PDF and HTML files, veraPDF results), `img` (rendered pages). Run from `pdf-trial`: `go run ./folio`, with `PDFA=1 ARTIFACT=1 UNTAGGED=1` for the form recommended here (`out/folio-pdfa2b-untagged.pdf`). `out/folio-patched-pdfa2a.pdf` was made with the patch.
