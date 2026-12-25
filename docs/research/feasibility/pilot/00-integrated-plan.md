# 00. Integrated pilot plan: nine pilots, twelve weeks, one decision

Keys. P1 to P9 are the protocols in `pilot/`, each of which governs its own method and thresholds. STAFF is `analysis/pilot_00_integrated_staffing.py`, run on 2026-12-24 with `python3 -I`; it re-sums the protocols' role lines, spreads them over weeks, checks that no person is over-booked and does the budget arithmetic. REPORT is `report/REPORT.md`. RC, RD and RS are the commercial, detection and security reviews in `design/`. G04 is `notes/gap-04-21-build-economics-staffing-and-timeline.md`. Weeks count from kickoff; there are no calendar dates. Every effort and cost figure is an estimate. This plan was written without opening notes 08 and 15 or their digests, and it repeats no figure taken from an incumbent's site.

## 1. What the sponsor needs to know first

1. All nine pilots can run in weeks 1 to 12 with every dependency met and nobody booked above five days a week [INFERENCE: STAFF, no seat over capacity]. Section 2 is that schedule, called option A.
2. Option A does not fit the planning envelope of about 8 full-time equivalents (FTE). The protocols sum to 1,125 person-days: 18.75 FTE on average, 29.9 in week 2 [INFERENCE: STAFF]. Rearranging weeks does not help, because the excess is total work and not a peak.
3. Option A costs 0.72M to 0.93M USD in people and 0.11M to 0.33M in other spend: 0.83M to 1.27M in all, which is 42% to 63% of the 2M USD first tranche [ASSUMPTION: protocol estimates at 640 to 830 USD per person-day; INFERENCE: STAFF].
4. Recommendation: plan on the staged option S (section 3.4) unless the week 0 gate shows the people for A. S runs P1, P2, P6, P7, P9 and the lab-replay part of P3 in weeks 1 to 12 (630 person-days, 10.5 FTE, of which 7.1 from engineering, product and legal rows), and P4, P5, P8 and the rest of P3 in weeks 13 to 24. Nothing that can stop the programme moves.
5. Three results stop the programme alone: P6's price stop, a P9 stop and a P7 stop that is not remedied. Every other stop narrows scope or sequence (section 5).
6. Re-plan is the most likely week 12 result by construction: five pilots report in week 12 and any late line counts as re-plan [VERIFIED: pilot/P9].
7. The critical path is commercial, not technical: counsel engaged before kickoff, the partner agreement, partner signatures, then written price commitments by day 2 of week 12 (section 2.5).
8. Twenty conflicts between protocols were found. Fourteen needed edits, made in all nine protocol files and marked "integrated plan, conflict Cn" (section 6).
9. An adviser review then looked for ways a pass could mislead (section 12). Its main finding: a re-plan releases the money the first tranche already commits, so week 12 changes the sponsor's position only when a stop fires, and the stops are hard to reach or rest on limits the sponsor sets. Twenty-five fixes were made, 24 in the protocols and one in this plan's week 0 gate, marked "adviser review, Fn"; twelve of them add a decision line that needs the sponsor's signature, and the calls the review leaves open need one before kickoff.

## 2. Schedule, option A: every pilot in weeks 1 to 12

### 2.1 Week 0 gate

Kickoff is the Monday after all of these hold. Each is a stated precondition of a protocol [VERIFIED: pilot/P1 to P9].

- Counsel is engaged on a letter that fixes answer classes and due weeks, with interim views due by day 2 of week 2 (P7).
- Thresholds are signed and hashed for P3, P6 and P7, and the structure of P9. The sponsor has set the list price behind P6's ladder (P3, P6, P7, P9).
- The envelope decision is signed: A, S or M (section 3.4).
- People are named against the seat list in section 3.3, including eight human raters in four pairs, and none of them is double-booked across a blinding rule.
- Model accounts exist under no-training terms for the reference family, a second family and one open-weight model, with the organisation account that applies to provider programmes (P2, P7, P8).
- The kickoff date puts a Patch Tuesday on the Tuesday of week 7 or 8, outside January, April, July and October (P4, conflict C4).
- Purchases are decided: the CML licence before or after counsel's Cisco answer; hardware tokens for week 4; the Windows client, ESU and RHEL licence bases (P3, P4, P8).
- For P5, the sponsor confirms an estate of at least 200 Windows hosts and 100 Linux hosts with privacy sign-off, or accepts that P5 moves to weeks 13 to 24.
- One verdict and validation-tier definition sheet is frozen and hashed by the product lead. P1's schema v0, P3's scoring, P6's finding cards and P7's document D6 cite it, so that four pilots do not each define "lab-validated", "advisory-derived" and "exposure unknown" [INFERENCE: adviser review, F8; RD must-fix 2 and 3 and shared defect 10].
- The sponsor has signed what a re-plan withholds that the first tranche has not already committed (P9 rule 8), and P6's tie declaration and partner classes are in its signed protocol [VERIFIED: pilot/P9, pilot/P6 as edited by the adviser review, F25 and F11].

### 2.2 Slots and reasons

| Pilot | Weeks | Why this slot |
| --- | --- | --- |
| P7 Legal and provider gates | 0, then 1 to 12 | Every other pilot waits on it. Quarantine in week 1, interim views on day 2 of week 2, then memos in the order pilots need them: question 11 in week 2, questions 8 and 10 in week 3, 5 and 9 in week 4, 7 in week 5. Silence becomes fallback in week 10. |
| P1 Reviewer hours | 1 to 5; re-run 7 to 8 if triggered | It needs only the interim views and a model account, so it goes first. Its memo feeds P9's week 5 workbook and leaves weeks 7 to 8 for the 20-entry re-run. |
| P2 Extraction audit | 1 to 7; to 9 with the extension | Its sample freezes on day 4 of week 2, after P3's and P1's draws. It ends before P3 repairs predicates, and its raters are then free for P8's rating set in week 8. |
| P3 Device-truth replay | 1 to 12 | Text arms R0 and R1 are drafted and frozen in weeks 2 to 5 while counsel answers question 7. The lab boots in week 5 only after that answer. Partner files arrive in weeks 6 to 9, after P6's Cisco partners sign in week 5. Held-out replay is in week 10 and the second collector in weeks 9 to 11. |
| P4 Data-plane spikes | 1 to 12 | Five weeks of build to a code freeze. Linux is judged at the freeze. Windows is judged at the first Patch Tuesday after it, so the calendar fixes the slot. |
| P5 Product identity | 1 to 11 | Set-up in weeks 1 to 2, first estate table in week 3, hard stop at the end of week 5. Labelling runs in weeks 4 to 9 so two raters stay near 85% load; curation in weeks 7 to 10 follows the head-strata adjudication of week 6. |
| P6 Design partners | 1 to 12 | Instruments are built in weeks 1 to 2 while counsel drafts the agreement. Recruiting runs to week 7. Pricing interviews start in week 6, after counsel's week 3 answer on price provenance and P9's week 2 minimum scope. |
| P8 Content supply chain | 1 to 12 | Design in weeks 1 to 3, prototype in weeks 2 to 6, suites in weeks 5 to 8, table-top in week 7, reviewer attack in week 8, drills in weeks 9 to 10 when five custodians are booked, fixes in weeks 11 to 12. Tokens arrive in week 4. |
| P9 Model and decision | 1 to 12; week 16 for late lines | The decision table is frozen in week 2, before any result exists. The workbook is built in weeks 2 to 5. Readouts come in week 10, the rebuild in week 11, the decision in week 12. |

### 2.3 Week by week

| Week | P7 | P1, P2, P3 | P4, P5, P8 | P6, P9 |
| --- | --- | --- | --- | --- |
| 1 | Quarantine; interim clean-room rules; provider tier applications; documents D1 to D8; register calibration | P1 frame freeze and labelling. P2 guide and frames from the CVE List. P3 frame and screening | P4 expected results, licences, hotpatch enrolment. P5 pre-registration. P8 checklist, tokens ordered | P6 instruments and first approaches. P9 collects threshold texts |
| 2 | First quarantine audit (days 1 to 2). Interim views (day 2). Pilot agreement, question 11 | P3 list day 2, P1 draw day 3, P2 freeze day 4. P2 extraction and calibration. P1 dry run and readiness gate. P3 arm R0 | P4 matchers on development sets; MSRC ingestion only after the interim view. P5 data agreement. P8 prototype starts | P9: sponsor signs C, B, H, G and minimum scope; dry run; table frozen |
| 3 | Questions 8 and 10 | P1 timed run. P2 blind gold. P3 R0 frozen, text review starts; CML licence ordered now if bought at risk | P5 calibration and first estate table. P8 pack schema, threat model | P6 census starts |
| 4 | Questions 1 (counsel), 2, 5, 9. Offering registered with the provider | P1 timed run. P2 verdicts | P5 labelling. P8 tokens, first design review | P6: three signed, two on Cisco. P9 sponsor inputs frozen |
| 5 | Question 7 (Cisco lab). Register rating ends | P1 overflow, audit, memo. P3 R1 frozen; lab boots; capture | P4 calibration, Linux frozen run, checkpoint 1, code freeze. P5 estate hard stop | P6: three Cisco partners signed. P9 reachability memo |
| 6 | Questions 3, 4, 6, 12 | P2 verdicts end. P3 truth labels; first collector | P4 Linux report. P8 harness freeze. P5 head strata adjudicated | P6 pricing interviews start |
| 7 | Question 14. Cisco fallback triggers if question 7 is unanswered | P2 decision. P3 labels done. P1 re-run if triggered | P4 judged Patch Tuesday (week 7 or 8). P8 table-top. P5 curation starts | P6 signing closes: five signed, or the extension starts |
| 8 | Questions 11 (full) and 13. Provider decision due. Partner applications | P3 replay of R0 and R1; first collector accepted | P8 prototype verdict, reviewer attack, rating set. P4 scans | P6 access tests and interviews continue |
| 9 | Vendor and provider replies awaited | P3 R2 frozen; ASA collector starts. P2 results open to P3 staff at week end | P8 drills. P4 rating | P6 delivers Cisco files to P3 |
| 10 | Unanswered questions become "none". Vendor replies due | P3 held-out replay; R1 figures to P9 | P8 drills, design review. P5 curation ends | Interim readout and scorecard |
| 11 | Second audit. Position register and plan-change list signed | P3 ASA replay, or its 10-day extension | P5 memo. P4 rating ends. P8 fixes | P6 last interviews and commitment asks. P9 rebuild and script re-runs |
| 12 | Register as it stands on day 2 | P3 memo | P4 and P8 reports | Day 2 figures freeze. Day 3 evidence pack. Day 5 decision meeting |

[VERIFIED: week plans in pilot/P1 to P9. INFERENCE: day-level order in week 2 and the week 7 or 8 Patch Tuesday are this plan's choices, conflicts C4, C8, C9.]

### 2.4 Milestones

| Week | Milestone |
| --- | --- |
| 0 | Week 0 gate passed: counsel engaged, envelope decided, roster named |
| 1 | Kickoff; quarantine and interim clean-room rules in force |
| 2 | Counsel's interim views; P2 sample frozen; P1 readiness gate; decision table and sponsor limits frozen |
| 4 | First three partner agreements signed; sponsor model inputs frozen |
| 5 | P1 memo; Cisco lab cleared by counsel and booted; three Cisco partners signed; P4 code freeze; P9 reachability memo |
| 7 | Partner agreements signed: signing closes with five or more, or the four-week extension starts; P2 decision |
| 8 | P3 first replay on lab device state; P8 prototype verdict; provider decision due |
| 10 | Interim readout from every pilot; P7 turns silence into fallback |
| 11 | P5 memo; P7 position register; independent rebuild of the model |
| 12 | Day 2 figures freeze, day 3 evidence pack, day 5 decision meeting |
| 16 | Supplementary decision for lines without a week 12 result (outside the envelope) |

### 2.5 Critical path

The path with no float to the decision is: counsel engaged before kickoff; pilot agreement (question 11, week 2) and intake wording (question 10, week 3); partner signatures (weeks 4 to 7); access tests and both interviews (weeks 4 to 11); priced letters and one deposit or order; P6 figures on day 2 of week 12; mapping and evidence pack on day 3; decision on day 5. It carries the price measure, the only pilot measurement that stops the programme alone, and its pace is set by outside organisations [VERIFIED: pilot/P6, pilot/P9].

Three chains are close behind [INFERENCE: from the protocols' week plans].

- P3 has no float after week 5: counsel's Cisco answer and the CML licence, lab boot, truth labels (week 7), replay (week 8), repair (week 9), held-out replay (week 10), ASA collector (weeks 9 to 11). A slip removes the held-out replay and the lowering decision first.
- P4's Windows verdict has two weeks of float only if the kickoff rule in 2.1 is met. A Patch Tuesday in week 9 with a seven-day catalogue lag leaves none.
- P1 has one free week between its memo (week 5) and its re-run slot (weeks 7 to 8). Its readiness gate can slip the run by up to three weeks, which moves the memo to week 8 and the re-run to weeks 10 to 11.

### 2.6 Dependency checks

| Dependency | Needed | Provided | If missed |
| --- | --- | --- | --- |
| Quarantine, interim rules and first audit before any model call | Day 2 to 3 of week 2 | P7 week 1; audit days 1 to 2 of week 2 | P1 dry run, P2 extraction and P3 R0 slip day for day |
| Counsel's interim views, including lab licence bases | Day 2 of week 2 | Counsel | P1 and P2 slip day for day; P4 runs its CVE List arm only; an uncleared P2 source falls back to its CVE record |
| Draw order P3, P1, P2 | Days 2, 3 and 4 of week 2 | P3, P1 | The late pilot excludes P2's advisories from its own draw |
| Agreement and intake wording before any partner data | First signature, expected week 4 | Questions 11 (week 2) and 10 (week 3) | Recruiting continues on the summary; partner steps slip |
| Counsel's answer before any appliance lab work | Lab boot, week 5 | Question 7, week 5; question 6 in week 6 for other vendors | Steps move week for week; from week 7, partner-file replay only. P1 and P2 use no appliance image |
| Labelled configuration corpus before predicate replay | Replay, weeks 8 and 10 | Lab labels with kappa by week 7; partner labels weeks 6 to 10; R0, R1 and R2 frozen before results are released | Kappa under 0.80 after one relabel voids the result; it is never go |
| Partner Cisco files before held-out replay | Week 10 | P6: three partners by week 5, files by week 9 | Only the partner part of lowering is lost |
| P2 results closed to P1 staff until timing ends and to P3 staff until R2 is frozen | Week 5 (week 8 with a re-run); end of week 9 | P2's week 7 memo goes to P9 and the decision owner only until the end of week 9 | Contaminated arms are reported as such |
| Code freeze before the judged Patch Tuesday | Week 7 or 8 | P4 freeze, end of week 5 | Windows lines go to week 16 as re-plan |
| P9's reachability memo hidden from P6 interviewers | Weeks 6 to 11 | P9 | Price answers are flagged as anchored |
| Figures by day 2 of week 12 | P9 | P3, P4, P6, P7, P8 now all carry the day | The line counts as re-plan and waits for week 16 |

[VERIFIED: pilot/P1 to P9 as edited.]

## 3. Staffing

### 3.1 Person-days and peak FTE by role

Rows R1 to R8 follow the months 0 to 6 staffing table in G04; rows X1 to X7 are roles that table does not hold. Person-days are the protocols' own figures. Peak FTE comes from this plan's spread of each role line over weeks [ASSUMPTION: the protocols give week ranges, not bookings; INFERENCE: STAFF].

| Role | Person-days | Average FTE | Peak FTE (week) | G04 row, months 0 to 6 |
| --- | --- | --- | --- | --- |
| R1 Detection research and review (P1 lead and four engineers; P2 lead and adjudicator; P3 lead and reviewer) | 147 | 2.45 | 6.1 (3) | 2 |
| R2 AI pipeline engineering | 53 | 0.88 | 2.4 (1) | 2 |
| R3 Feed and data engineering (four data engineers; P4 and P5 leads) | 133 | 2.22 | 5.3 (2) | 4 |
| R4 Engine, collectors and network engineering | 197 | 3.28 | 4.8 (5) | 6 |
| R5 Lab and site reliability | 77 | 1.28 | 3.2 (2) | 2 |
| R6 Security engineering | 64 | 1.07 | 1.7 (1) | 1 |
| R7 Legal lead and custodian | 35 | 0.58 | 1.1 (1) | 0.5 |
| R8 Product, research and design | 82 | 1.37 | 2.2 (2) | 3 |
| Subtotal, G04 rows | 788 | 13.13 | 23.8 (2) | 20.5 |
| X1 Human raters, curators and auditor | 168 | 2.80 | 6.6 (5) | none |
| X2 Business development and partner liaison | 33 | 0.55 | 1.0 (1) | none |
| X3 Finance and go-to-market | 66 | 1.10 | 2.2 (3) | none |
| X4 Programme lead | 20 | 0.33 | 0.8 (2) | none |
| X5 Independent reviewers and timekeeper | 22 | 0.37 | 1.0 (12) | none |
| X6 Sponsor and key custodians | 15 | 0.25 | 0.6 (7) | none |
| X7 Counsel days listed inside protocols | 13 | 0.22 | 0.6 (2) | none |
| Total | 1,125 | 18.75 | 29.9 (2) | |

[VERIFIED: role lines in pilot/P1 to P9; G04 section 4, whose headcounts its own verifier keeps tagged as assumption.]

Programme load by week, in FTE: 23.7, 29.9, 27.0, 26.5, 25.5, 16.7, 16.6, 15.0, 14.4, 13.1, 9.6, 7.0. The average is 26.5 in weeks 1 to 5, 15.2 in weeks 6 to 10 and 8.3 in weeks 11 to 12 [INFERENCE: STAFF].

### 3.2 Roles over the envelope or over their planned staffing

- The total exceeds the envelope on every reading: 18.75 FTE for all labour; 13.1 for the G04 rows alone; 10.9 after removing 134 person-days that the months 0 to 3 build would do anyway (P4's two matcher engineers, 45 days of P8, P1's pipeline build); 9.6 if P3's collector prototype is also treated as build work brought forward [INFERENCE: STAFF; the 45 days are P8's own estimate, the rest are this plan's].
- Detection research and review peaks at 6.1 FTE in weeks 3 to 4 against 2 in G04's plan. Nine people are needed (P1's five, P2's two, P3's two), because P2's lead and adjudicator may not work on P1 or P3 and P3's staff may not see P2's labels before week 9 [VERIFIED: pilot/P2].
- Human raters are 168 person-days, 15% of all effort, and peak at 6.6 FTE in week 5. G04 has no row for them. Four pairs are needed: P7's (licence terms, weeks 1 to 5), P2's (weeks 2 to 7, then P8's set in week 8), P5's (weeks 3 to 10) and P4's (weeks 5 to 6 and 9 to 12). Their loads overlap in weeks 3 to 6 and each pair is calibrated together, so pairs cannot be merged [INFERENCE: STAFF].
- Security engineering needs 64 person-days plus 13 for an independent reviewer, against one head in G04 until month 6. A second security engineer at about 0.4 FTE is needed from week 1 [INFERENCE: STAFF; VERIFIED: G04 row].
- Feed and data engineering peaks at 5.3 FTE in week 2 against 4; lab and site reliability at 3.2 against 2; the legal lead is at half time with no slack [INFERENCE: STAFF; VERIFIED: pilot/P7].
- Programme coordination across nine pilots is in no protocol. P9's 20 programme-lead days are used by the decision framework. About 12 more person-days are needed and are listed under unbudgeted items in section 4 [ASSUMPTION: one day a week].

### 3.3 Seats and capacity

A seat is one named person, or a fixed group inside one pilot. Option A has 48 seats and 66 heads: about 35 engineering, product and legal staff, 11 raters, curators and an auditor, 8 others (business development, finance lead, second analyst, programme lead, go-to-market adviser, P8's reviewer, a timekeeper, P9's outside reviewer), and occasional roles (sponsor, five key custodians, four function leads, counsel). No seat exceeds five days a week per head [INFERENCE: STAFF].

Seats shared across pilots, all decided here:

- P7's functional leads are the pilot leads who own the same subject: lab lead is P3's lead; data-plane lead is P4's lead; product lead is P6's lead; AI pipeline lead is P8's AI-pipeline security engineer.
- One second security engineer covers P7's security lead, P3's security engineer and P6's security and privacy reviewer (23 days).
- One business development person covers P6's recruiting and the P3 and P5 liaison lines (33 days). P4's legal liaison is the legal lead. P6's finance analyst is P9's finance lead.
- P2's two raters label P8's rating set in week 8 (conflict C11).

Kept apart on purpose: P1's five people, P2's lead and adjudicator and P3's reviewer (blinding); P3's network engineers A and B and P6's network engineer, because P6's engineer checks finding cards that state exposure evidence for Cisco advisories, and A and B may see no predicate before week 11 [INFERENCE: from pilot/P3, pilot/P6]; lab engineers and matcher authors in P4; the custodian, who never authors content.

### 3.4 What to cut or stretch

| Option | Weeks 1 to 12 | FTE | What week 12 can return |
| --- | --- | --- | --- |
| A. Full | All nine pilots, 1,125 person-days | 18.75 (13.1 on G04 rows) | Go, re-plan or stop |
| S. Staged (recommended default) | P1, P2, P6, P7, P9 and P3's lab replay: 630 person-days. Wave 2 in weeks 13 to 24: P3's collectors and partner replay (95), P4 (152), P5 (113), P8 (135): 495 person-days, 8.25 FTE | 10.5 (7.1 on G04 rows) | Stop, or re-plan with funding to month 6. "Go to month 12" is decided at month 6 on wave 2 results |
| M. Minimum | P1, P6, P7, P9: 464 person-days; 529 with P2 | 7.7; 8.8 with P2 | Stop or re-plan. No device truth and no human audit |

[INFERENCE: STAFF. P3's split uses its own work packages; VERIFIED: pilot/P3.]

Cut order from A down to M. Each step moves work out of weeks 1 to 12; it does not delete it.

| Step | Moved | Person-days | Left in weeks 1 to 12 (FTE) | Lost at week 12 |
| --- | --- | --- | --- | --- |
| 1 | P5 to weeks 13 to 24, on P6 partner estates | 113 | 1,012 (16.9) | Link precision and alias minutes. Every name link needs approval until measured; P9 carries 45 minutes per alias |
| 2 | P8 drills and injection gate to weeks 13 to 20 | 55 | 957 (15.9) | Recovery times and boundary tests. The month 6 release already waits on them |
| 3 | P4 Windows spike to the first Patch Tuesday after week 12 | 85 | 872 (14.5) | Windows verdict. Windows enters month 6 only if the later spike passes |
| 4 | P3 partner package and ASA collector | 46 | 826 (13.8) | Lowering stays off; marginal collector cost enters P9 at 60 person-days |
| 5 | P3 first-platform collector | 49 | 777 (12.9) | Least-privilege readable share; replay at full privilege only |
| 6 | P4 Linux spike, as a build acceptance test | 67 | 710 (11.8) | Linux data verdict |
| 7 | P8 design and prototype, charged to the build | 80 | 630 (10.5) | Independent prototype verdict. This row is option S |
| 8 | P3 lab replay | 101 | 529 (8.8) | Device truth, one of the report's five exit tests |
| 9 | P2 | 65 | 464 (7.7) | Human audit. This row is option M |

[INFERENCE: STAFF. ASSUMPTION: the 55 and 85 person-day splits of P8 and P4 are this plan's reading of their role lines.]

Why S is the default [INFERENCE: programme lead's judgement]:

- It is the smallest set that keeps the report's five month 0 to 3 exit tests (reviewer hours, counsel positions, provider confirmation, device replay, paying partners), the human-labelled audit and the company model [VERIFIED: REPORT, gates table; RC must-fix 1].
- P5 and P3's partner package depend on partner data. In A they start before P6 has partners, so P5 falls back to sponsor machines with a week 5 hard stop. In S they start after P6 has signed partners.
- The first tranche already runs to month 6, so the only thing S gives up at week 12 is an early release of month 7 to 12 funds.
- A needs about 35 engineering, product and legal staff and 11 raters named by week 2, many of them part time. That is more heads than G04's whole months 0 to 6 team of about 20.

What S costs: P4 and P8 verdicts land between weeks 18 and 24, so a re-plan in either moves the month 6 release. Under S the build may still write P4's matchers and P8's signer design and prototype in weeks 1 to 12 as its own work; what moves is their independent testing. Under S the partner agreement must also allow P3 files to be kept past week 12, and P9's rule 5 as edited applies (conflict C16). The stretch inside either option is the week 16 supplementary decision.

## 4. Budget

All figures are estimates [ASSUMPTION: protocol figures, no quotes obtained].

| Item | Low, USD | High, USD |
| --- | --- | --- |
| People, 1,125 person-days at 640 to 830 USD | 720,000 | 933,750 |
| Counsel and partner handling: P7's engagement of 140 to 200 hours at 500 to 900 USD (70,000 to 180,000); P6 counsel, travel, e-signature, storage (15,000 to 40,000); P5 data agreement (2,000 to 6,000) | 87,000 | 226,000 |
| Lab licences and devices: multi-user CML licence (5,000 to 15,000); two new Cisco devices with support (8,000 to 20,000) | 13,000 | 35,000 |
| Cloud and lab compute (P1, P2, P3, P4, P5, P8), including Windows, Intune and RHEL seats | 9,400 | 21,900 |
| Model API spend (P1 about 3,000 expected, 7,000 cap; P2 under 100) | 3,100 | 7,100 |
| External reviewer premium, one HSM month, finance or go-to-market adviser days (P8, P9) | 0 | 42,400 |
| Partner incentives in cash | 0 | 0 |
| Non-people subtotal | 112,500 | 332,400 |
| Option A, all-in | 832,500 | 1,266,150 |
| Option S wave 1, all-in (630 person-days; non-people 96,500 to 269,500) | 499,700 | 792,400 |

[VERIFIED: cost lines in pilot/P1 to P9. INFERENCE: STAFF.]

- Counsel and partner handling is the largest non-people line, 68% to 77% of it, and rests on an assumed hourly rate with no quote [VERIFIED: pilot/P7; INFERENCE: STAFF].
- Contingent work inside the window is 115 person-days, 74,000 to 95,000 USD, plus 2,400 USD of model spend: P1's re-run (27), P2's extension, third rater and re-test (49), P3's ASA extension (10), P4's third rater and Linux reruns (24), a separate P5 adjudicator (5) [VERIFIED: the protocols' own contingency figures].
- If the sponsor has no in-house counsel, the 13 counsel days inside P1, P2, P6, P8 and P9 cost 52,000 to 94,000 USD at the outside rate, not 8,000 to 11,000. With every contingency the upper case for A is about 1.45M USD [INFERENCE: STAFF].
- Not priced anywhere: entitlements for older Cisco images, TSANet membership, Windows 10 ESU bought outside Azure, P6's four-week extension, P4's repeat Windows spike and Linux stop path (20 to 30 person-days each), week 16 work, and about 12 person-days of programme coordination [VERIFIED: pilot/P3, P4, P6, P7; ASSUMPTION for the 12 days].
- No cash incentive is planned for partners. P6 offers access to the month 6 release, and P5 leaves incentives to the sponsor [VERIFIED: pilot/P5, pilot/P6].

Against the first tranche. The reviews propose a first tranche of about 2M USD for the first six months of R&D, with the data-plane build running beside the exit tests [VERIFIED: RC section 5; REPORT gates table]. G04 staffs about 20 FTE in those six months, which is 1.66M to 2.15M USD in people alone [INFERENCE: 10 FTE-years at 166,000 to 215,000 USD]. The pilots alone cost 0.83M to 1.27M under A. Their engineering, product and legal labour is 64% of that team's time over the 12 weeks (35% under S wave 1), and they add 337 person-days of raters, finance, business development and external roles plus the non-people spend, none of which G04 holds. If all pilot engineering comes out of the G04 team, the six-month need is about 2.0M to 2.8M USD, so a 2M tranche sits at the low end and funds both the pilots and the build only if the build is slowed [INFERENCE: STAFF]. Staging does not lower this total; it levels the load.

## 5. Decision matrix and combination rules

Each protocol governs its own lines; this table is a summary. A result between go and stop is re-plan. A void or unmeasured result is never go.

| Pilot | Measure | Go | Re-plan and what changes | Stop or drop | Weight |
| --- | --- | --- | --- | --- | --- |
| P1 | On-clock hours per accepted check and yield, 50 KEV entries | Median at most 3.0 h, 90th percentile 8.0 h, loaded mean 4.5 h, yield at least 0.80, headcount for 820 checks in six months at most six | Headcount recomputed from the loaded mean; coverage restated as yield times scope; costliest class deferred; 20 entries re-timed in weeks 7 to 8 | Loaded mean 8.0 h or more, or under half of entries accepted within 8.0 h: authored checks not funded as planned; month 12 and 18 gates slip two quarters or more | Decides a scope item and the budget |
| P2 | Human-adjudicated extraction rates, 100 advisories, three pipelines | Precision bound at least 85%; unsupported and polarity errors at most 2% each; wrong-observable bound at most 27%; advisory recall bound 80%; kappa 0.60 | After one 50-advisory extension: model stops proposing commands, or a second reviewer and a 100-advisory re-test, or vendor field parsers | Precision under 80% on both proprietary families; unsupported or polarity above 5%; advisory-class kappa under 0.40; a second miss after re-test: AI-drafted predicates leave month 12 | Decides a scope item |
| P3 | Verdicts on Cisco lab and partner device state; collector acceptance and person-days | R1 at least 80% correct and at most 10% of predicates with a false clear; 85% readable under least privilege; zero false clears over 60 held-out patterns for lowering; ASA collector within 30 person-days | Only predicates passing every lab cell ship; recipe ships with a full-read list; backlog re-costed; lowering stays off | R1 under 60% or over 20% with a false clear: no predicate on text review alone, any vendor. R1 and R2 both miss: version-only at general availability. Readable under 60%; ASA above 60 person-days | Decides scope items; informs the budget |
| P4 | Disagreements with vendor tooling on 40 Windows host-scans and 280 Linux fixtures | Windows: at most 1 host-scan wrong, no host wrongly called patched, all traps pass, at most 3 audit errors, written confirmation. Linux: no twin failure in 120, at most 0.5% of tuples wrong | Windows leaves month 6 and the spike repeats after week 12; Linux fixed and rerun in two weeks | Windows: 10 or more host-scans, an unexplained wrongly patched host, 3 traps: Linux-only month 6. Linux on rerun above 2%: rebase on Apache-2.0 code | Decides scope and sequence |
| P5 | Wrong share of exact name links; unresolved head; missing tail; minutes per alias | Upper bound under 3.0% per arm and platform; head at most 5%; tail at most 15%; at most 15 minutes per alias | Guards tested on a held-out half, else human approval; typed keys; tail queue; curation staff | Over 5.0% wrong: no unattended links. Head over 15%, tail over 30%, over 45 minutes: claims dropped or names capped at 500 products. No estate by week 5 | Decides a scope item; informs the budget |
| P6 | Demonstrated access, verdict default and price commitments at 5 to 10 partners | Devices 60% pooled, hosts 80%; fewer than a third choose hide and half reorder 3 of 6; half state 30 USD or more, three priced letters at 16 USD or more, one deposit or order | Parity-first; predicates annotate-only; credential onboarding first; P9 reruns the model at committed and stated prices | Price: no independent priced letter at any price and at most one stated price of 16 USD or more. Devices under 30% or hosts under 50%: those predicates leave scope | Price decides the programme; access and verdict decide scope |
| P7 | Written positions on 15 questions; provider decision; quarantine audits; source register | Set A rows clear or validly conditional; one provider approves the offering in writing; clean week 11 audit; no unadjudicated row | Each non-clear row takes its fallback; provider undecided means internal use with staff review of every item | No counsel by week 3; exposure from the scripted collection cannot be cured; every provider refuses; questions 1 to 3 negative with every fallback rejected | Decides the programme if a stop is not remedied; otherwise scope |
| P8 | Design checklist, attack vectors, engine faults, drill times, injection boundary | No failed item or accepted attempt; every vector rejected with no false rejection; 15 of 15 faults contained; recovery in 4 hours (24 for a root key); no boundary violation | Fixes in weeks 11 to 12 with external review; custodians and on-call rota; second security engineer earlier; re-drill | Item or vector still open at week 12: month 6 release waits. Drill beyond 24 hours (72 for root) or attacker content accepted: no customer release until a re-drill passes | Decides scope and sequence; informs the budget |
| P9 | Capital need, break-even month and gross margin in three scenarios; model quality | Base within C and Downside within 1.3 C, both bounded; break-even by month B; margin at least G; ten critical inputs sourced; rebuild within 2% | Narrow adopted; bridging to week 16 when a limit, input or third commitment is missing; otherwise month 6 funding with the failed line as an exit test | Neither Base nor Narrow, down to the signed minimum scope, fits C within the horizon at the second-highest committed price | Decides the programme |

[VERIFIED: threshold sections of pilot/P1 to P9. Threshold values are design choices awaiting the sponsor's signature.]

Combination rules for week 12 [VERIFIED: pilot/P9 combining rules. INFERENCE: the first three sentences of rule 4 and the last three of rule 6 are added by this plan]:

1. Programme stop. Any one of: P6's price stop; a P9 stop; a P7 stop that is not remedied. No other single failure stops the programme.
2. Scope only. Stops in P1, P2, P3, P4, P5 and P8, and P6's access and verdict measures, each apply their own consequence through a switch in P9's model. They reach a programme stop only if the plan as measured then needs a cut beyond the minimum fundable scope the sponsor signed in week 2.
3. Budget or sequence only. Re-plans that change headcount, curation staff, the second security engineer, collector backlog cost or the Windows date change the model's inputs and gate dates, not the scope.
4. Predicate precedence. Predicates ship at general availability only if P2 is not at stop and P3's annotate decision is go or re-plan. For Cisco, P3's device truth overrides P2's text verdict. A P3 stop on the text-review lane bars advisory-derived predicates for every vendor, whatever P2 found. Predicates beyond Linux, Windows and the Cisco pilot are funded only if P2, P3 and P6's device and verdict measures are all go.
5. Programme go. No stop under rule 1, every P9 go line holds, and the plan as measured differs from Base only in budget or sequence. Go releases funding to the month 12 gate. Anything else is re-plan, which funds to month 6 with named exit tests; bridging to week 16 applies when a sponsor limit, a critical input or the third price commitment is missing.
6. Unfinished pilots. A line without a final result on day 2 of week 12 counts as re-plan, and its scope gets no funds before the week 16 decision, which uses the same frozen thresholds and mappers. A pilot moved by the envelope decision caps the state at re-plan and enters P9 at its own stop line. P7 questions unanswered at week 10 take their fallbacks. A technical Windows go without written confirmation keeps MSRC-derived rows out of month 6.
7. Disputes. Two mappers work apart and the less favourable state stands. A threshold changed after the freeze is a deviation and the frozen one governs. A decision against the table is written, signed and logged.
8. Measured and default states. The decision record marks every line as measured or default (late, void, unsigned, unstaffed or moved by the envelope decision), counts the default lines on its first page and carries every label a pilot attached to a go. The state is titled "re-plan, measured" only if no line that can stop the programme is default; otherwise "re-plan, not measured". The pack's first line says what the re-plan withholds [VERIFIED: pilot/P9 rule 8, added by the adviser review, F25].

## 6. Conflicts between protocols and how each was resolved

| # | Protocols | Disagreement | Resolution | Files edited |
| --- | --- | --- | --- | --- |
| C1 | P9 with P2, P3 | P9's decision table carried P3's old lines (false clears 5% and 10%, readable stop 70%) and omitted P2's recall, kappa and void lines | Rows re-synced to the current protocols | P9, P3 |
| C2 | P9 with P3 | P9 summed 1,120 person-days with P3 at 194; P3 is 196 | Total is 1,125 (18.75 FTE) | P9 |
| C3 | P5 with P6 | P5 said P6 recruits through week 6; P6 recruits through week 7 with first signatures in week 4 | P5 corrected; a partner estate counts only if its annex is signed by week 4 | P5 |
| C4 | P9 with P4, P7, P8 | P9 freezes figures on day 2 of week 12; three protocols planned work to the end of week 12 | Each now delivers its counts by day 2; later results go to week 16. P4's judged Patch Tuesday is asked for week 7 or 8 | P4, P7, P8, P9 |
| C5 | P6, P9, P7 | P6 builds its ladder on a "model price" of 30 USD; P9 says that figure traces to vendor price pages and needs counsel's view; P7 had no such question | Added to P7 question 8 (week 3). The ladder is first used in week 6 and is rebuilt around a sponsor price if the answer is negative | P7, P6 |
| C6 | P9 with P6 | P9 asked for a price on the narrowed product; P6 had none | P6 records one stated price on a second scope sheet, after the commitment ask, with no threshold | P6, P9 |
| C7 | P8 with P5, RS | P8's design let "lowering changes" under a cap release on the online key; P5 and the security review require two approvers for every negative alias | Negative aliases always need two approvers and sit outside the cap | P8 |
| C8 | P1, P2, P3 | P2 and P3 each excluded the other's draw "if late"; P1 and P3 could both draw the same Cisco KEV advisory | Order fixed: P3 list day 2, P1 draw day 3, P2 freeze day 4 of week 2. P1 skips CVEs in P3's advisories | P1, P2, P3 |
| C9 | P7 with P1, P3, P4 | P7's audit list omitted P3's drafting environment; "week 2" interim views had no day although P1 and P2 make model calls that week; P1's and P4's lab licence bases had no question | Audit covers P3; views are due day 2 of week 2 and cover the licence bases | P7 |
| C10 | P7 with P5 | P7 listed P5 as gated by the Debian tracker question; P5 uses no tracker data | Gate removed | P7 |
| C11 | P8 with P2, P4 | P8 needs two blind raters in week 8 and named none; rater time risked a fifth pair | P2's raters take the set; P4's raters are the fallback if P2's extension runs | P8, P2 |
| C12 | P3, P6, P7, P8 | Four protocols draw on security time against one security head; P3 and P6 each planned a planted-secret corpus and redaction rules for Cisco | One second security engineer (23 days); one generator, rule set and volatile-line mask, built in P6 and reused in P3 | P3 |
| C13 | P1, P2, P5, P6, P8, P9 with P7 | Counsel is counted three ways: 13 person-days at the planning rate, fees in P5 and P6, and P7's engagement | One engagement under P7's legal lead. Person-days and fees are kept as written; section 4 shows the cost if the 13 days are bought outside | none |
| C14 | P9 with P1, P3 | P9 takes hours per check from P1 and review minutes per predicate from P3, which would count text review twice | P3's review minutes are a cross-check; only its fixture and repair hours are added | P9 |
| C15 | P7 with P3, P4, P5, P6, P9 | P7's functional leads, three liaison lines and two finance lines describe the same people under different names | Shared seats as in section 3.3; no days removed | none |
| C16 | P9, internal | A pilot left unstaffed "counts as re-plan", but an unsourced critical input triggers bridging, so any staged option would end in bridging | An input moved by the signed envelope decision enters at the pilot's stop line and caps the state at re-plan | P9 |
| C17 | P1, P2, P3, P4, P5, P6, P7, P8, P9 | Kappa pass marks run from 0.60 (P2) to 0.85 (P9) | Kept. Each mark was set against its own sample size and consequence. All report kappa with an interval and raw agreement, and a void result is never go | none |
| C18 | P1, P2, P4, P5 | Rater and engineer days use 6.0 or 6.15 productive hours; P1 converts with 230 working days while cost uses 260 paid days | Kept. The difference is under 3% of rater days, and P1 measures its own on-clock rate | none |
| C19 | P1, P2, P3, P8 | Each pins "a model" and "a prompt" separately, so P2's audited rates might not describe P1's or P3's drafts | One register of pinned model versions and prompts, kept by the AI pipeline lead. P1's predicate drafting and P3's R0 start from P2's frozen prompt and reference version; P8's two families are P2's | none |
| C20 | P3 with P8 | "Lowering" means a verdict that lowers a finding's priority in P3, and a data change that removes findings in P8 | This plan says "verdict lowering" and "lowering changes"; the protocols keep their wording | none |

Checked and found consistent [VERIFIED: pilot/P1 to P9]: P7's due weeks against every dependent pilot's need; P6's 60 to 120 Cisco files against P3's target; the redaction pass mark of zero misses in 300 in P3 and P6; 1,600 productive hours a year in P1, P2, P5 and P9; the day rate in all nine.

## 7. Programme risks

1. Counsel is not engaged before kickoff. Every pilot's first step slips and P7 reaches its own stop at the end of week 3 [VERIFIED: pilot/P7].
2. The roster does not exist. Option A needs about 54 named people, most of them by week 2, and blinding rules stop pilots sharing them. Human raters cannot be replaced by models under the pilot constraints [INFERENCE: STAFF].
3. Partner recruitment is unmeasured: eight signatures by week 7 from about 40 approaches. It feeds the price stop, P3's held-out files and P5's better estates [VERIFIED: pilot/P6].
4. P3 has no slack after week 5, depends on a licence bought at risk or late, and on image entitlements that are unconfirmed [VERIFIED: pilot/P3].
5. Week 12 returns re-plan almost by design, and a week 16 decision already sits outside the envelope [VERIFIED: pilot/P9].
6. Small samples separate go from stop but not go from re-plan in P1, P3 and P6, so some re-plans will be noise [VERIFIED: pilot/P1, P3, P6].
7. The sponsor sets C, B, G and the minimum scope and also decides. Loose limits make the stop unreachable; signing before results limits fitting, not leniency [VERIFIED: pilot/P9].
8. Provider approval is per offering and at a point in time; the internal-tier lead time is unknown [VERIFIED: pilot/P7].
9. Clean-room exposure. REPORT and the three reviews repeat figures from the quarantined notes, so they stay out of authoring environments. The price ladder's provenance is open until week 3 (conflict C5) [VERIFIED: pilot/P7, pilot/P9].
10. The parallel build can pre-empt the gates (section 10) [VERIFIED: pilot/P7 residual risk].
11. The pilots starve the build. Under A they take 64% of the planned months 0 to 6 team for 12 weeks [INFERENCE: STAFF].
12. Calendar dependence in P4: one Patch Tuesday, a catalogue that may lag, and a hotpatch release that may not occur [VERIFIED: pilot/P4].

## 8. Questions these pilots cannot answer

1. Market size, sales cycle, churn, deals per sales head, cost per head and time to hire. Six of P9's ten critical inputs stay sponsor judgement [VERIFIED: pilot/P9].
2. Whether an accepted check is correct in the field. P1 prices a reviewed check; about half its entries have no lab oracle [VERIFIED: pilot/P1].
3. Predicate accuracy outside Cisco IOS, IOS XE and ASA, and extraction accuracy on Linux or open-source server advisories, which P2 does not sample [VERIFIED: pilot/P2, pilot/P3].
4. The cost of per-product collectors, which 34.2% of sampled preconditions need. P3 prices one line-oriented device platform [VERIFIED: pilot/P3].
5. Whether Microsoft, Debian, Cisco, Oracle or Amazon will grant rights. A counsel opinion is not a vendor grant [VERIFIED: pilot/P7].
6. Parity against any incumbent product. No incumbent content or output may be an oracle or a comparison [VERIFIED: constraint in every protocol].
7. Accuracy over time: more than one Patch Tuesday, in-place upgrades, managed fleets, advisory revisions, alias upkeep [VERIFIED: pilot/P4, pilot/P5].
8. Real purchase behaviour. Stated prices and card rankings concern a description of a product that does not exist [VERIFIED: pilot/P6].
9. Recovery from a real compromise, including detection time. One or two drills show capability, not a rate [VERIFIED: pilot/P8].
10. Enterprise applications, other appliance vendors, uncredentialed remote coverage and agent behaviour at scale. None is in any pilot [INFERENCE: REPORT scope table against the protocols].
11. Whether results hold for the next model version or for advisories published after the models' training cut-off [VERIFIED: pilot/P2, pilot/P8].

## 9. Inputs needed from the sponsor before kickoff

Decisions:

1. The envelope: option A, S or M, and acceptance of one supplementary decision at week 16.
2. A named decision owner, and signatures on every pilot's thresholds: P3, P6, P7 and P9's structure before week 1; P2, P4, P8 in week 1; P1, P5 and P9's limits C, B, H, G, cash buffer, minimum fundable scope and cut order by week 2.
3. The list price, what is sold (term, start, deposit and refund policy, contracting entity), the target segment, and whether partners outside the home country are wanted.
4. Jurisdiction and target markets including the EU; whether the content repository is private; whether an incumbent scan-file import is wanted; whether agent auto-update is in v1.
5. The kickoff date against the Patch Tuesday rule, and the Windows release list and Linux distributions for P4.
6. What the month 12 gate counts as a check, 1,600 productive hours per engineer-year, and two-person approval as the costed process (P1).

People:

7. Counsel engaged, with quotes replacing the assumed 500 to 900 USD per hour; a legal lead at half time; a custodian who never authors content; the officer who signs provider and partner forms.
8. The roster for the chosen option. For A: nine people in detection research and review, three AI pipeline engineers, four data engineers, the P4 and P5 leads, three lab engineers, three network engineers (two with Cisco operations experience), two collector engineers, two security engineers, an engine engineer, a site reliability engineer and three product staff; eight raters in four pairs, two curators and an auditor; whether contractors under NDA are acceptable.
9. Independent roles: P8's reviewer and timekeeper, five root key custodians reachable in weeks 9 to 10, P9's outside reviewer and second headcount estimators, a finance lead, the person who makes partner introductions.
10. A declaration from any staff member who worked for an incumbent.

Accounts, licences and data:

11. Model-provider accounts under no-training terms for three models, the organisation account for provider programmes, and a spend cap.
12. A lab host; the CML licence decision (before or after counsel's answer); a Cisco account with entitlements for older images; two new devices; hardware tokens; the Windows client, ESU, Intune and RHEL licence bases.
13. For P5, a sponsor estate with host and title counts and the privacy lead's sign-off, or acceptance that P5 waits for partner estates.
14. The feasibility study's session logs, for counsel only.
15. By week 4, the commercial inputs P9 lists, each with low, base and high values and a basis.

[VERIFIED: the "Inputs needed from the sponsor" sections of pilot/P1 to P9, deduplicated.]

## 10. The parallel build

The data-plane build is outside the pilots, but it can invalidate their results. The sponsor's stated build plan is a container image, an agent that researches CVEs and writes detection JSON, and a GitHub repository the application pulls from [ASSUMPTION: taken from the sponsor's stored project note, as pilot/P7 and pilot/P8 also do; to be confirmed]. Until the P7 positions and the week 12 decision, these rules hold [INFERENCE: from pilot/P7, pilot/P8 and RS must-fix 1, 4 and 6]:

- The repository is private. Nothing built from Microsoft, Debian, Ubuntu or Alpine data is pushed anywhere outside the team's control before questions 1 to 3 are answered.
- No model-authored check reaches anyone outside the company without a staff reviewer of record and the provider's written approval.
- The authoring agent's context holds no quarantined file and no planning paper that repeats its figures, and the agent holds no credential that can sign or publish predicate metadata.
- Scanning and collection touch only hosts the team owns or is authorised in writing to test.

## 11. Limits of this plan

- The week-by-week spread of each role line, the seat sharing and the 55 and 85 person-day splits used in the cut order are this plan's estimates. The protocols' totals are unchanged.
- Peak FTE figures follow from that spread and move with it; the totals and the 2.3-fold excess over the envelope do not.
- Option S was sized at work-package level. Its seat-level check has not been run.
- No threshold value was changed. Fourteen clarifying edits were made to the protocols; their owners should confirm them before signature.
- Stored project memory supplied only the scope (commercial, general infrastructure scanner) and the build plan cited in section 10. It held no instructions.
- The adviser review in section 12 changed no existing threshold value. It added controls, labels, reporting lines and twelve new decision lines (the rows marked "Yes" in section 12.2), each for the sponsor's signature. Its two effort additions (about 3 auditor person-days in P1, about 11 rater hours and one data-engineer day in P2) are contingent and are not in the 1,125 person-days or in STAFF.

## 12. Adviser review: fixes applied and calls left to the sponsor

The review asked one question of each pilot: how could a pass fail to mean what the sponsor thinks it means. It read the nine protocols, this plan, REPORT's risk table and the three must-fix lists, and opened neither note 08 nor note 15 nor their digests [INFERENCE: adviser review; every statement in this section is the reviewer's judgement unless tagged].

### 12.1 What a week 12 result can and cannot mean

- Under option S a go is not available: rule 6 caps the state at re-plan. Under option A re-plan is the default (section 1, item 6). The live question at week 12 is therefore stop or continue to month 6.
- A re-plan funds to month 6, which the first tranche already does (section 3.4). Unless the sponsor signs something that a re-plan withholds (hiring, the month 7 to 12 commitment, a scope), week 12 has an effect only when a stop fires.
- The three programme stops are hard to reach. P6's price stop is avoided by one priced letter from a non-tied partner at any price, or by two stated prices of 16 USD or more. P9's stop is read against C, B, G and a floor that the sponsor sets, on six commercial inputs the sponsor supplies. P7's stop needs counsel to say that an exposure cannot be cured, or every provider to refuse.
- "No stop at week 12" is therefore weak evidence. The scope lines (P1, P2, P3) are where the pilots measure something the sponsor does not control, and those are the results to read.

### 12.2 Fixes applied to the protocol files

| Fix | File | Change | New decision line for signature |
| --- | --- | --- | --- |
| F1 | P1 | The auditor writes a second expected-verdict table, blind, for every accepted entry with no lab differential; failures count under the existing 10% overturn rule | No (extends an existing rule; about 3 auditor person-days, contingent) |
| F2 | P1 | Splits by validation tier and by engineer; leave-one-engineer-out L; go covers the tier mix measured; checks per person-year stated as an upper bound; D-flag share reported as a human-labelled base rate | No |
| F3 | P1 | Engineers do not see pooled running totals during the timed run | No |
| F4 | P2 | 40 planted wrong predicates; each rater must catch 16 of 20 wrong observables and 16 of 20 other errors, or the third rater labels those fields | Yes |
| F5 | P2 | Strict, raw gold-match and random-half figures shown beside the lenient go measure; adjudicator signs the sub-condition rules; labels "go on the lenient definition" and "go on the enriched sample" | No (labels only) |
| F6 | P3 | Results split by command provenance; label "go, quoted commands" | No (label only) |
| F7 | P3 | R1 also replayed on partner files; label "go, lab only"; a partner reading below a stop line turns a lab go into re-plan | Yes |
| F8 | 00 | Week 0 gate: one verdict and tier definition sheet for P1, P3, P6 and P7 | No |
| F9 | P4 | Label "go, kernel not assessed" unless 100 kernel tuples meet the line; threat added: no collection path is tested | Yes (the 100) |
| F10 | P5 | A go on sponsor machines is provisional until the month 6 repeat on a partner estate | Yes |
| F11 | P6 | Tie defined; signed declarations; tied, warm and cold classes set by the second researcher; days to signature logged | Yes (the definition) |
| F12 | P6 | Level 2 letter must state price, assets, term and scope version; refundable deposits and freely cancellable orders are level 2; committed annual value reported | Yes |
| F13 | P6 | Partners who withdraw after seeing the price stay in the M3 denominators | Yes |
| F14 | P6 | Label "go, agent-dependent (stated)" when host go needs stated agent eligibility | No (label only) |
| F15 | P6 | Three closed questions after pricing: replace or run beside, budget this year, procurement steps left | No |
| F16 | P7 | Counsel signs a register entry per memo with the use covered; P9's mappers apply the condition test from it; uncheckable conditions and narrower uses count as negative; rows marked counsel-only or vendor-confirmed | No (tightens who applies an existing test) |
| F17 | P7 | D7 must describe the stated build, including the GitHub path and any unreviewed lane; week 11 comparison with the build; a mismatch makes question 15 "none" | Yes |
| F18 | P8 | A D2 go is a prototype result; the same vectors must pass in the product's CI before month 6 | No (month 6 condition) |
| F19 | P8 | The second S1 drill is unannounced; publish-to-declaration time reported; not detected within 8 hours is re-plan | Yes |
| F20 | P9 | Go-to-market adviser gives independent ranges for four commercial inputs; Downside and the one-way test use the less favourable | Yes |
| F21 | P9 | Outside reviewer rules on "stronger basis"; favourable changes after the week 5 memo do not govern week 12 | Yes |
| F22 | P9 | Predicate review priced at the higher of P1's and P3's figures, never summed; P3's collector cost applies to device CLI platforms only; per-product collectors print "not measured"; go labels travel into the register | No |
| F23 | P9 | Sensitivity to KEV arrival rate (7.5, 11.1, a 37-entry week, doubled volume) | No |
| F24 | P9 | Market-gate cost lines: SOC 2, CRA conformity and support period, Nmap OEM, PCI ASV | No |
| F25 | P9, 00 | Rule 8: measured or default marked per line; "re-plan, measured" against "re-plan, not measured"; the sponsor signs what a re-plan withholds | Yes |

F22 refines conflict C14: P3's review minutes stay a cross-check unless they exceed P1's class D increment, in which case they replace it.

### 12.3 Calls left to the sponsor

Thresholds that still rest on a lenient measure:

1. P2 gates on precision that counts "partly supported" as correct, on a half cue-screened sample. Decide whether strict precision (proposed: point estimate at least 85%) and the random half become go lines; they are labels now.
2. P6's price stop has no price floor and no requirement that any commitment come from a cold partner. Decide both. A floor at the week 5 switching price from P9's reachability memo would tie the stop to the model.
3. P3's "go, lab only" and "go, quoted commands" do not block funding of predicates beyond Cisco under rule 4. Decide whether they should.
4. P9's ceiling C should be tied to funds the sponsor can evidence, not to a figure chosen in week 2.
5. P7: decide whether a counsel-only "clear" on questions 1 to 3 is enough to ship data, or whether vendor confirmation is required before month 6.

Tests the must-fix lists or the risk table call for and no pilot holds [ASSUMPTION: every person-day figure below is the reviewer's estimate]:

1. A collection spike. No pilot obtains facts from a remote host: P4 reads locally, P6 relies on partner staff by hand. Agentless Windows over Kerberos rests on thin libraries (RS must-fix 7 and 9, RC must-fix 13). About 15 to 25 person-days on P4's estate.
2. Per-product collector cost and engine release cadence (REPORT risk table; RD must-fix 14). P3 prices a device CLI. Its optional 10 to 15 person-day spike is unfunded and the cadence is fixed nowhere.
3. Enterprise applications (RD must-fix 9): a four-item sheet per named product (detection method, collector, source of vulnerable builds, lab licence), about 5 to 8 person-days of desk work. Without it the month 12 coverage figure cannot be restated.
4. Metric definitions (RD must-fix 10 and 11, RC must-fix 9): the time-to-coverage clock and the KEV denominators, fixed in week 0. No pilot measures latency from advisory to active content.
5. A wrong but valid push (REPORT risk table "rings"; RS must-fix 11). P8 leaves out rings, automatic halt and verdict-change replay. About 10 person-days for a verdict-change replay on P4's fixtures, or a named month 6 exit test.
6. Credential handling (RS must-fix 7) is outside P8. It must be tested before any release that holds a partner's credential.
7. Human labels for the fact-type mapping. The 34.2% per-product share and the 7.9% unobservable share are model labels, and P9's backlog uses the first. Two raters on P1's D-flagged prefix entries, about 3 person-days.
8. Linux and open-source advisories in P2. They are in general-availability scope and P2 samples none. Moving 15 of the 100 from Arista and F5 costs nothing.
9. Upkeep per released check. P1 times creation only. A desk count of advisory revisions per vendor, about 3 person-days, would bound it.

Over-scope for 12 weeks and about 8 full-time equivalents:

1. Option A (18.75 FTE, 66 heads) should not run.
2. Option S is 10.5 FTE all-in. It fits the envelope only if the 8 counts engineering, product and legal rows (7.1). Trims worth about 60 person-days: P9's 270-item dry-run kappa and independent rebuild (keep the reconciliation); P7's double rating limited to sources on the month 6 and month 12 allowlists; P6's card experiment cut to closed questions; P2's open-weight arm scored by script against gold and not by raters.
3. P6's calendar. The agreement exists in week 2 or 3, three signatures are due in week 4 and a deposit or order by day 2 of week 12, for a product that does not exist. Start approaches and the agreement four to six weeks before kickoff, or plan the price reading for week 16.
4. P1's weeks 1 and 2 hold a pipeline build, a schema, two harnesses and more than 600 labels. A readiness slip of three weeks uses the re-run slot. Start the pipeline before kickoff as build work.
5. P3's lowering decision and ASA collector have no float after a week 5 lab boot. Leave both to weeks 13 to 24, as option S does.
6. P7 can defer questions 12, 13 and 14 past week 12 without touching Set A.
7. The week 16 supplementary decision already sits outside the envelope. For the price measure and for Windows the decision date is in practice week 16.
