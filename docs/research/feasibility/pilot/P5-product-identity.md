# P5: Product identity: precision of exact links and share of software left unlinked on a real estate

Sources: G05 = `notes/gap-05-22-applicability-ground-truth-and-product-identity.md` (Verification log applied); N06, N14, G04 = notes 06, 14, gap-04; RDA, RSA = the detection-accuracy and security-architecture reviews. Intervals are Wilson 95%, computed for this protocol [INFERENCE].

## Question

On real Windows and Linux inventories: how precise are unattended exact name links from installed software to CVE-record products, what share of installed software gets no link, what share of unlinked software has CVE records (missed coverage), and how many reviewer minutes does one curated alias cost?

## Why it gates the plan (with the evidence from the notes)

- 28.2% of 2026 CVEs are name-only, about 34% counting CNA-invented CPEs [VERIFIED: G05].
- The plan links exact matches unattended at an assumed 3% false links: 2 of 60 model-labelled items (0.9% to 11.4%). Exact matching linked 19% to 27% of desktop catalogue products [VERIFIED: G05 log row 13; labels unverifiable]. Only 90 of 500 entries carried an installer display name, so the share on raw display names is unknown [INFERENCE: G05 section D].
- Against the Debian tracker, 19 of 161 exact-linked packages had only false links [VERIFIED: G05 log row 12].
- Negative aliases remove findings and need two-person approval [VERIFIED: RSA must-fix 4]. RDA must-fix 8 requests this measurement [VERIFIED: RDA].

## Sample and selection

Estates [ASSUMPTION: sizes]: Windows, one to three pooled, 200+ hosts and 2,500+ distinct titles; Linux, 100+ hosts on a launch-scope distribution; from design partners (P6) or sponsor machines (labelled as such, repeated at month 6). P6 recruits through week 7 and expects its first three signatures in week 4, so a partner table can meet the week 5 hard stop only from a partner that signs the inventory annex by week 4; the sponsor route is prepared from week 1 [VERIFIED: P6; integrated plan, conflict C3].

Unit: a title is a distinct (platform, source, name, publisher or origin), version field dropped, with host count. A link pairs a title with a CVE-side key (vendor, product or `packageName`) from records published in the 24 months before the frozen CVE List snapshot. The sampled unit is the linked title, because links of one title are not independent: it is wrong if any of its links (five at random if more) is wrong or partial.

Arms, frozen before exports are opened, each decided separately. E: case-insensitive equality of the title name with a CVE product, vendor plus product, or `packageName` (G05's exact tier). E+: titles E misses, matched after removing the entry's own version string and pre-registered architecture tokens. Linux packages from a launch-scope distribution repository count as identifier-linked and are excluded; no tracker data is used.

Strata, seeded:

- Windows L (arm E) and L+ (arm E+): 600 random linked titles each; all if fewer, the other arm raised to keep 1,200.
- Windows H: top 300 titles by host count, census. Windows U: 300 random unlinked titles outside H.
- Linux C: every non-distribution title (random 400 if more); head is its top 300, tail the rest.
- Controls, excluded from estimates: 80 decoy wrong links built from G05's collision types; 40 unlinked titles known to have a CVE record under another name.

Sizing [INFERENCE: computed]: at G05's rates 2,500 titles give 475 to 675 E-linked titles; 100 to 400 Linux titles give 20 to 110. Half-widths: 600 at 2% wrong, 1.2 points; 300 at 15% missing, 4.0; 100 at 15%, 7.0, where a true 30% still reads as go with probability under 0.001. Below 125 linked titles no count passes, so one Linux estate cannot settle Linux precision. About 2,300 items, each labelled twice.

## Method, step by step

1. Weeks 1 to 2: sign the data agreement; freeze and hash the pre-registration (thresholds, go table, seed, guard split, matcher and CVE List commits, guide, analysis script).
2. Estate administrators run read-only export scripts: Windows, the three Uninstall registry locations plus AppX, never `Win32_Product` [VERIFIED: N06]; Linux, package queries with origin repository, plus snap and flatpak. Output: one aggregated table (name, publisher or origin, version, source, host count), no host or user identifiers. In-house titles are flagged; the owner may mask their names.
3. Run both arms, draw strata, insert controls. The data engineer, who writes the matcher, does not label or adjudicate.
4. Calibrate on 60 items from team machines; revise the guide once, then freeze. If label time exceeds the assumption by 25%, L+ then L drop to 400.
5. Two human raters label independently, head strata first, blind to arm, controls and each other; no model assistance; time logged.
6. Gates. Each rater catches 72 of 80 decoys (90%; 81% to 95%) and finds 32 of 40 hidden positives. Between raters: Cohen's kappa 0.70 on unlinked labels; positive agreement 0.60 on wrong-or-partial titles. Gwet's AC1 is reported, not gated: it reads 0.96 when two raters each flag 8 of 400 with no overlap [INFERENCE: computed]. On failure relabel that stratum once; a second failure means "not measured".
7. The pilot lead adjudicates every disagreement and 5% of agreed-correct titles, blind to rater, arm and counts. "Cannot decide" counts as wrong.
8. Timed curation by two curators who did not label: the author writes the alias and a positive fixture; the other writes the negative fixture and approves. Queue: head titles labelled missing, a negative alias per wrong link, then tail titles labelled missing, until 140 are done (the first 10 per curator are practice). A capped alias (90 minutes) is unresolved.
9. Re-run with approved aliases. Raters label every link an alias adds or removes beyond its target; a wrong side effect makes the alias unresolved. Memo in week 11.

Labelling guide outline. Links: correct (same product lineage and version scale); partial (umbrella, edition, port; counted wrong); wrong (collision, fork, other ecosystem); cannot decide (10-minute cap). Unlinked: missing (cite one CVE ID from the window); none (CVE List index, NVD CPE dictionary and vendor security page searched; 12-minute cap); not a product (updates, language packs, drivers, in-house). Twenty worked examples from G05, none reused as a control.

## Measures

- Wrong share of linked titles per arm and platform; link-level and host-weighted shares as description.
- Unlinked share (no identifier, E or E+ link), by title and by host count. No threshold: it is the baseline for the per-scan unmatched-software rate.
- Head: titles with CVE records and no correct link before curation (sets aliases per 100 head titles); after curation, the share unresolved (cap, refusal, wrong side effect, or a typed key the export lacks).
- Tail: share of tail product titles labelled missing.
- Minutes per alias: find (rater time on missing titles), author, approver. At 120 aliases the mean is within about 18% at a coefficient of variation of 1 (36% at 2); the median lies between ranks 49 and 72, the 90th percentile between 102 and 115 [INFERENCE: computed].
- Error taxonomy, agreement statistics, control scores.

## Thresholds fixed in advance (go, re-plan and what changes, stop)

All values are design choices [ASSUMPTION: the sponsor confirms them before the freeze].

| Measure | Go | Re-plan and change | Stop or drop |
| --- | --- | --- | --- |
| Wrong share of linked titles, per arm and platform, 300 or more titles | Upper bound under 3.0%, the plan's assumed rate: at most 9 wrong of 600, 5 of 400, 3 of 300 | Above the go count, up to 5.0% observed: the arm ships only behind guards (publisher or ecosystem agreement) written on a pre-assigned half. The other half must meet the go table at its size and keep 60% of its correct links; otherwise every link of that arm needs human approval | Over 5.0% observed (31 or more of 600): no unattended links from that arm at launch; guards wait for a fresh sample |
| Head titles with CVE records unresolved after curation, per platform | At most 5% | Over 5% to 15%: add typed keys (ProductCode, file version) to the collector backlog | Over 15%: drop the top-installed-products claim for that platform |
| Tail product titles labelled missing, per platform, 100 or more | At most 15% | Over 15% to 30%: fund a tail queue ranked by install count | Over 30%: no third-party application claim beyond the curated list |
| Mean minutes per alias, author plus approver | At most 15 | Over 15 to 45: add curation staff or cut the launch head | Over 45: curated names limited to 500 products |

- Chance of go at a true wrong share of 1%: 0.92 at 600 titles, 0.65 at 300; at 2%: 0.24 or less. Go and stop intervals do not overlap (3 of 300: 0.3% to 2.9%; 16 of 300: 3.3% to 8.5%). G05's 3.3% and 11.8% make re-plan the likely result [INFERENCE].
- Under 300 linked titles in an arm (expected on Linux) or under 100 tail product titles: no decision. Those links need human approval at launch, no tail claim is made for that platform, and the measure repeats at the month 6 release.
- A measure "not measured" takes its re-plan column.
- A go read only on sponsor machines is provisional [INFERENCE: adviser review, F10]. A software company's own estate is unlikely to carry the line-of-business and server titles of a customer estate, so unattended links reach no customer before the month 6 repeat on a partner estate meets the same table, and P9 carries the line as "go, provisional estate".
- No estate table by the end of week 5: the pilot stops; every name link needs approval at launch, no head or tail claim is made, and the pilot reruns at month 6.

Budget: alias hours = aliases x mean minutes / 60. At 3,000 aliases [ASSUMPTION: G05's "a few thousand"], 15 minutes is 750 hours (0.47 engineer-year at G04's assumed 1,600 hours; 78,000 to 101,000 USD); 45 minutes is 2,250 hours (1.4 engineer-years; 233,000 to 302,000 USD) [INFERENCE: arithmetic]. The pilot replaces 3,000 with observed aliases per 100 head titles times the launch head, and prices link approval as linked titles x label minutes x 2.

## Roles and effort (person-days by role)

Pilot lead, analyst and adjudicator 20; data engineer (scripts, matcher, controls, labelling sheet with timers) 16; rater A (Windows administration) 27; rater B (Linux packaging) 27; two curators 18; partner and legal liaison 5. Total 113 person-days, 72,000 to 94,000 USD [ASSUMPTION: 3 minutes per linked title, 6 per unlinked title, 15% adjudicated, 6.15 productive hours per day].

## Non-people cost

Counsel on the data agreement 2,000 to 6,000 USD; tooling and storage under 500 USD [ASSUMPTION: no quotes obtained]. Partner incentives are excluded.

## Weeks and dependencies

Weeks 1 to 2 set-up; week 3 calibration and first export; weeks 4 to 9 labelling (each rater about 25 of 30 days; head strata adjudicated by week 6); weeks 7 to 10 curation and side-effect labels; week 11 memo; week 12 reserve. A later table uses the reserve; the end of week 5 is the hard stop.

Needs by week 2: a P6 partner agreement with an inventory-export annex, or the sponsor's permission and its privacy lead's written sign-off for staff devices; P7's quarantine and counsel-reviewed pilot agreement; raters and curators named. No Amber source is used, so no counsel position on tracker data is needed.

## Legal and clean-room constraints

- Estate administrators run the exports; the team holds no credentials and runs no scan or probe.
- Accept only raw operating-system, osquery or endpoint-management inventory. No Tenable, Qualys, Rapid7 or Greenbone export, output, feed or site is an input, oracle or comparison, and no vulnerability-management product's normalised inventory or CPE mapping is accepted; any received is deleted unopened and logged. Notes 08 and 15 stay out of the rater and curator environment.
- Inventories of person-assigned devices can be personal data [INFERENCE: N14]: no per-device rows, deletion 30 days after the memo, no estate data to a model provider [VERIFIED: RSA must-fix 6].
- Inputs are the CVE List and the NVD CPE dictionary, both Green [VERIFIED: N14]. Vendor pages are read by hand. Pilot aliases are not released.

## Threats to validity

- A few estates do not represent the market, and intervals treat titles as independent draws. The head result describes one estate (6 of 110 titles: 2.5% to 11.4%).
- "Missing" depends on search recall and both raters use one index, so missed coverage is a floor; the hidden positives measure that recall.
- Linux precision is expected to stay undecided. A guard passes its held-out half only near 0.5% wrong.
- Portable applications miss the export [VERIFIED: N06], as do per-user installs of logged-off users [INFERENCE: N06], so the unlinked share understates unmatched software.
- Curators start from the rater's cited CVE record, so author and approver minutes exclude search. The monthly flow of new aliases is not measured.
- The pilot lead adjudicates and writes the memo; blinding and the frozen analysis script are the only controls.

## Deliverables

Pre-registration file with go table; export scripts, data dictionary and agreement template; labelling guide; control sets; adjudicated label set with agreement report; results tables with intervals; guard rules with held-out result, if written; provisional alias set with fixtures; alias and approval budget model; decision memo.

## Inputs needed from the sponsor

Estates (partner names, or permission and privacy sign-off for sponsor machines, with host and title counts); sign-off on the data agreement and retention; two raters with the stated backgrounds for about 25 of 30 days in weeks 4 to 9, or contractor budget; acceptance of the 3.0% and 5.0% precision lines, the other thresholds, the 3,000-alias head, the top-300 head and the 24-month window.
