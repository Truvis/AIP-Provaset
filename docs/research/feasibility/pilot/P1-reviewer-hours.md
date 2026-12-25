# P1. Reviewer hours per accepted check

## Question

With AI drafting, how many on-clock person-hours (author, reviewer and per-entry lab work) does one accepted KEV-class check cost, by class, what share of attempted entries ends in an accepted check, and how many checks per person-year is that?

## Why it gates the plan (with the evidence from the notes)

- The cost model assumes 1 to 3 engineer hours per KEV-class check (review, lab confirmation, negative test, release), 20 to 40 minutes per predicate and 1,600 productive hours per engineer-year. No public source gives review time per check [VERIFIED: notes/gap-04].
- gap-04 puts about 820 authored checks before the month 9 to 12 gate. Six engineers clear about 1,600 in six months at 3 hours each but about 600 at 8, a slip of two quarters or more [INFERENCE: notes/gap-04 arithmetic; its Verification log rates the timeline an unverifiable forecast, and the 820 predates the report's narrower scope]. All three design reviews require this pilot [VERIFIED: design/review-*.md].

## Sample and selection

**Frame.** Freeze the KEV feed in week 1 with its SHA-256. Of 1,867 entries today, keyword rules removing Tier 0 patch-level items (637) and mobile or chipset items (55) leave 1,175 from 305 vendors, 588 with an entry in the nuclei-templates CVE index [VERIFIED: KEV feed and nuclei-templates `cves.json` fetched 2026-12-24, `analysis/pilot_p1_frame_count.py`]. The 637 matches gap-04. The mobile rule is this protocol's own: gap-04's Verification log gives 47 to 66 by rule, so its authored class is 1,164 to 1,183 [VERIFIED: notes/gap-04].

**Human labels only.** Two of the four detection engineers, in rotating pairs, label each entry independently in seeded random order from KEV, the CVE record and the vendor advisory. The other two later author and review it, so nobody is timed on an entry they have read.

- Scope: general-availability row, staged row, or excluded (the report's "later" and "out of scope" rows).
- Class flags: A, vendor gives fixed versions; B, MIT template file at the pinned commit (script lookup); C, no template, public fix diff, network-reachable, lab-eligible; D, explicit target-side precondition.
- Lab-eligible: vulnerable and fixed builds run from open-source or freely redistributable images. C and lab-eligible flags need a recorded fix-commit URL or image source.

All four calibrate on 30 common entries, which are barred from the timed draw. The next 300 entries (the prefix) get full labels; after that only short cells are screened until each holds twice its quota. The pilot lead adjudicates disagreements. Entries scoped excluded or with no flag leave the frame and are counted. Cohen's kappa on the prefix, pooled over pairs before adjudication, must reach 0.70 for scope and for D [INFERENCE: 90% range about 0.08 either side at 300 entries, `analysis/pilot_p1_power.py`]. Below that, the codebook is revised and 120 fresh entries labelled; if still below, three readers settle that flag on every drawn entry and the memo says so. Kappa for A, C and lab-eligible is reported, not gated: at 5% prevalence it is unstable, so those flags rest on the recorded evidence. The pairs also label 60 random rule-excluded entries to estimate the keyword rules' wrong-exclusion rate.

**Draw.** Seeded script committed first. Each entry takes one class: its first set flag in the order C, D, B, A.

- A. Advisory-driven version or patch check: 12; lab not required (fixture facts).
- B. Remote probe from an MIT template: 14; 7 lab-eligible, 7 not.
- C. Remote probe from a patch: 10; all lab-eligible (open-source targets).
- D. Configuration predicate: 14; 7 lab-eligible, 7 not (appliance).

In class A and the non-lab cells, half come from the ten vendors with most frame entries and half from the rest. Lab-eligible cells carry no vendor split, because most of those ten vendors are closed-source [INFERENCE: frame script lists Cisco, Oracle, Apache, Ivanti, Microsoft, Fortinet, Citrix, D-Link, VMware, Adobe]. Every cell allows at most 2 per vendor. At least 20 entries joined KEV in the last 12 months; at most 12 are staged-row. If a constraint cannot be met the script relaxes, in order, the vendor split, the recency floor and the vendor cap, and logs it. A cell still short passes its places to class A.

**Weights.** Pooled figures weight the six cells (A, B lab, B other, C, D lab, D other) by their shares of in-scope prefix entries.

## Method, step by step

1. **Setup, weeks 1 to 2 (off the clock).** Freeze codebook, check schema v0 (version row, CEL predicate over the draft fact catalogue, declarative probe), safe-probe definition, test harness, lab harness (base images and no-egress network, not per-entry builds), drafting pipeline with pinned model and prompts, checklist, thresholds.
2. **Readiness gate, end of week 2.** Six untimed dry-run entries, one per cell, picked by the pilot lead in week 1 and barred from the timed draw, must pass end to end, from evidence pack to signed release record, with no open pipeline or harness defect. Otherwise the run slips a week at a time, at most three, and P9 is told. During the run the pipeline changes only for logged defect fixes.
3. **Assignment.** The two engineers who did not label an entry are its author and reviewer, roles drawn at random and balanced so each authors 12 or 13. Each works a fixed seeded order interleaving classes, without skipping.
4. **Workflow per entry, weeks 3 to 4.** The pipeline hashes an evidence pack from allowlisted sources, read as hostile text by tool-less agents; the AI drafts check, tests and provenance; lints run. Before opening the draft, the reviewer writes the expected-verdict table from the cited source rows. That table is the acceptance oracle; AI-drafted tests may only add cases. For lab-eligible entries the lab engineer builds the vulnerable and fixed pair from the advisory's versions, not from the draft. The author edits and validates: hermetic tests always, lab differential where lab-eligible. The reviewer accepts, returns (two rounds at most) or rejects, and signs the release record.
5. **A check counts only with all of:**
   - Identity: CVE, product keys, ranges copied from a cited source row, never from the model.
   - Logic passing schema v0 lints: probes non-destructive, non-evasive, non-extractive, payload-free; predicates on catalogued facts and allowlisted read-only commands.
   - Tests, all passing against the reviewer's table: a positive and a negative; a backport-patched negative for distribution packages; feature-off and missing-fact cases for predicates (missing fact gives "exposure unknown"); a vulnerable and fixed differential where lab-eligible.
   - Evidence fields: fact values or request and response excerpt, their origin, each precondition result.
   - Provenance: source URLs, hashes, licence class, model and prompt version, author, reviewer of record, validation tier (lab differential, authoritative data, advisory-derived reviewed); class B adds upstream path, commit and MIT notice.
6. **On the clock (attended human time, any role):** reading evidence, steering the AI, editing, expected-verdict tables, tests, per-entry fixtures and lab builds, validation, review, rework, release record. **Off the clock, logged:** unattended machine time, shared setup, training, meetings, blocked time, audit.
7. **Timing instrument.** Append-only start and stop timer (person, entry, activity code, UTC), one open interval per person; no end-of-day estimates. The pilot lead reconciles daily with hours worked and reports on-clock hours per worked day. The timer shows a person their open interval and that entry's cumulative hours only. Pooled M, L, Y and S8 are computed by the pilot lead and are not shown to the four engineers before the last entry is terminal, because people who see a running total against a known limit can accept or abandon to it [INFERENCE: adviser review, F3].
8. **Rework, rejected and refused drafts.** Human time on discarded drafts and rework stays on the entry. Outcomes: accepted; rejected with a reason code (no safe probe, cannot validate, source conflict, missing fact type, third review failure); abandoned at 12 on-clock hours; unfinished at the end of the run. If the model refuses or is blocked, the author writes the check by hand; the entry stays in every total and is flagged.
9. **Audit.** An independent auditor, blind to the decision and the reviewer's notes, re-scores every terminal entry against the checklist. Above 10% overturned acceptances (5 or more of about 44), every gate uses auditor-confirmed checks. For every accepted entry that has no lab differential, the auditor also writes a second expected-verdict table from the cited source rows before opening the reviewer's table, and the accepted check is run against it. A row the check fails, where both tables rest on the same source row, is an overturned acceptance under the same 10% rule. Without this step the only acceptance oracle for those entries is a table written by a colleague who is timed against the same limits and whose own drafts the author reviews in turn [INFERENCE: adviser review, F1. ASSUMPTION: about 3 more auditor person-days, contingent and not in the 133].

## Measures

- Per entry: on-clock hours by role and activity code, outcome, tier, rework rounds, elapsed time, model spend and refusals; for class B, conversion versus logic review; for class D, the predicate increment (predicate-tagged activity codes, all roles).
- Pooled (cell-weighted) and per class, with bootstrap 90% intervals that resample entries within cells and the prefix:
  - M and P90: median and 90th percentile of on-clock hours per accepted check.
  - Y: yield, accepted over attempted.
  - L: loaded mean, all on-clock hours (rejected, abandoned and unfinished included) over accepted checks, split by role.
  - S8: share of attempted entries accepted within 8.0 on-clock hours.
- Reported, not gated: week 3 versus week 4; recent versus older entries, with L reweighted to the frame's recency share; lab versus non-lab; flagged entries; copyleft versus permissive class C sources; rejected entries whose A flag offers a version-check fallback; rater kappa and auditor-versus-reviewer kappa; the general-availability share of the prefix, to restate the 820; the D-flag share of the prefix with its interval, as a human-labelled check on the feasibility study's model-labelled precondition base rate [INFERENCE: adviser review, F2].
- Tier and engineer splits, reported in the memo's first table [INFERENCE: adviser review, F2]: M, L, Y and S8 for entries accepted with a lab differential and for entries accepted on review and hermetic tests alone; the share of pooled cell weight that sits on the second group; L per author and per reviewer; pooled L with each engineer left out in turn. The plan's 1 to 3 hours includes lab confirmation [VERIFIED: notes/gap-04, as cited under "Why it gates the plan"]. Lab-eligible flags are expected near 5% of the frame (the prevalence this protocol uses for kappa), so the cell weights will put most of the pooled figure on entries that cannot have a lab differential; the memo therefore states which tier the pooled L prices. If the go or stop reading changes when any one engineer is left out, the memo marks the result engineer-dependent.
- **Conversion:** checks per person-year = H / L. H is 1,600 (533 at 3 h, 356 at 4.5 h, 200 at 8 h). If on-clock hours per worked day fall under 7.0, H is that rate times 230 [ASSUMPTION: 230 working days; 1,600 hours needs 6.96 a day, and this pilot plans on 6]. The conversion assumes every productive hour goes to new checks. Upkeep of released checks is not timed, so checks per person-year is an upper bound [INFERENCE: adviser review, F2].

## Thresholds fixed in advance (go, re-plan and what changes, stop)

Signed before week 3; decided on point estimates. With 50 entries pooled L is known within about 0.8 to 1.3 times and Y within about 0.1. A true L of 5.9 h, where six engineers no longer clear 820 checks in six months, passes go in under 5% of simulated runs. A process exactly at the go limits passes about one run in four; a true L of 3.4 h fails about one in five, at the cost of the 20-entry re-run. A true L of 8.0 h is called stop in half of runs and 10 h in about nine in ten [INFERENCE: lognormal simulation with assumed cell weights, `analysis/pilot_p1_power.py`].

- **Go**, all four: pooled M at or under 3.0 h; P90 at or under 8.0 h; L at or under 4.5 h [INFERENCE: the lognormal mean at those limits is 4.0, plus 12% for rejected work]; Y at or above 0.80 [INFERENCE: the month 12 gate needs about 80% of in-scope KEV, REPORT.md]. Staffing and gates stand if the headcount below is at most six; otherwise re-plan. A go covers the validation-tier mix measured: P9 does not count a review-only check as lab-confirmed, and a go that is engineer-dependent is recorded with that label [INFERENCE: adviser review, F2].
- **Re-plan:** any result between go and stop. Recompute detection headcount as checks needed x L / (H x years). For 820 checks in six months at 1,600 hours that is 4.6 engineers at 4.5 h and 6 at 5.9 h. Up to six, staffing stands with less slack; beyond six, add engineers or restate the month 12 gate. With Y under 0.80, restate month 12 coverage as Y times in-scope entries plus version-check fallbacks, and pass the leading reject reason to its owner (missing fact types to the data-plane team). Defer the class with the highest L, pending the re-run. Re-time 20 fresh entries in weeks 7 to 8, drawn in the original class proportions unless a class is provisionally dropped.
- **Stop:** L at or above 8.0 h (200 checks per person-year or fewer, no better than gap-04's single-author baseline), or S8 under 0.50. The authored-check programme is not funded as planned; the month 12 and 18 gates slip two quarters or more [INFERENCE: notes/gap-04]. Options: data plane plus advisory-derived version checks only (if class A alone meets the go limits), licensed detection content, or stop.
- **Why stop is not set on M.** With abandonment at 12 hours the median of accepted checks stays under 8.0 until the uncapped median passes about 17 hours. A stop rule on M fires in under 3% of simulated runs at a true L of 10 h [INFERENCE: same script].
- **Per class** (10 to 14 entries; a class median is known only within about 0.5 to 2 times, so no class is re-planned on its median). A class with fewer than half its entries accepted within 8.0 h leaves the month 12 scope provisionally and takes the 20 re-run entries, shared evenly if more than one class fails. The drop is final if its combined entries still show under half [INFERENCE: a class with a true rate of 0.6 fails about one time in six at 10 to 14 entries and one in ten at 30]. A class D predicate increment above 40 minutes re-prices predicate review at the observed median and interval.
- **Unfinished run.** Entries never started are left out; entries in progress count as not accepted, hours included. Fewer than 40 terminal entries with at least 280 on-clock engineer hours logged is a result: the thresholds apply. With fewer hours the run was interrupted and is extended before any decision.

## Roles and effort (person-days by role)

Pilot lead 16; four detection engineers 60 (2 setup, 10 timed, 3 overflow and debrief each); frame labelling by all four 10; AI pipeline engineers 25; lab engineer 15 (8 harness, 6 per-entry builds on the clock, 1 debrief); independent auditor 5; counsel 2. Total 133 person-days [ASSUMPTION], about 85,000 to 110,000 USD at 640 to 830 USD per day, peaking near 5.6 FTE in weeks 3 to 4. The weeks 7 to 8 re-run adds about 27 person-days [ASSUMPTION].

## Non-people cost

Model API capped at 7,000 USD (56 entries at gap-04's upper 120 USD), plus 2,400 USD for a re-run; lab compute under 1,000 USD [ASSUMPTION].

## Weeks and dependencies

- Weeks count from kickoff [ASSUMPTION: 12-week envelope]. Week 1: frame freeze, calibration, labelling. Week 2: kappa, draw by midweek, dry run, readiness gate, freeze. Weeks 3 to 4: timed run. Week 5: overflow (three days), audit, memo. Weeks 7 to 8: re-run on re-plan or a provisional class drop.
- Before week 3: P7's week 1 quarantine and interim clean-room policy, and its search of the authoring environments P1 lists; counsel's interim view on internal pilot use and lab images (if late, the run slips day for day); model API access on the provider's internal-use tier, which P7 applies for in weeks 1 to 2 [VERIFIED: pilot/P7; notes/13: the programme covers detection engineering, and allowed security work can still be refused]; a lab host the team controls; schema v0 agreed with the data-plane team; named staff, none of them P2 raters.
- Without the internal-use tier by week 3 the run uses the standard account. If more than 10 entries are then flagged for refusals and go fails, the re-run waits for the tier.
- P7 question 8 is due in week 3; a negative answer pauses authoring, and the run is extended under the unfinished-run rule. Questions 5 and 9 are due in week 4, so the interim rules below govern the whole run [VERIFIED: pilot/P7].
- The drawn list goes to P2 by day 3 of week 2, before P2's freeze on day 4; if late, P1 excludes P2's advisories.
- P3's drawn Cisco advisory list arrives by day 2 of week 2. The seeded draw skips any entry whose CVE is in one of those advisories, so no advisory is drafted in both pilots; skips are logged with the other relaxations [VERIFIED: P3; integrated plan, conflict C8].
- P9 expects the memo in week 5 and must carry the stop rule as set here; a readiness slip moves the memo week for week.

## Legal and clean-room constraints

- Notes 08 and 15, their digests and the planning papers P7 lists as repeating their figures stay out of the authoring environment and agent context. No Tenable, Qualys, Rapid7 or Greenbone plugin, feed, scan output or site content is an input, oracle or comparison; no request goes to tenable.com.
- Inputs: KEV, CVE List, NVD, vendor CVE records and CSAF, public fix commits, nuclei-templates (MIT notice kept); no GPL or ODbL detection content [VERIFIED: notes/14]. Other vendor pages are human-read, on the clock, until P7 question 5 clears them.
- Fix diffs from GPL or AGPL projects stay out of model context under the interim policy's copyleft rule [VERIFIED: notes/14, clean-room rule 4]. The author reads the diff and gives the model only their own notes, on the clock, until P7 question 9 rules. The evidence pack records each source's licence.
- Lab targets are team-built containers or VMs without egress on hosts the team controls; nothing else is scanned; no exploit execution, destructive or evasive probes. A probe may draw a different response from vulnerable and fixed builds. It may not read data, change state, run a command, call back or bypass authentication [INFERENCE: safe-check lint, notes/14].
- No appliance or Windows evaluation images: competitive-use EULAs and P7 questions 6 and 7 are open [VERIFIED: notes/gap-02; pilot/P7].
- Programme enrolment brings mandatory provider data retention [VERIFIED: notes/13], so nothing beyond the inputs above goes to the model. Pilot checks do not ship; a human reviewer of record signs each accepted check; per-vendor timing stays internal.

## Threats to validity

- Class figures are indicative. Week 3 versus week 4 detects only a ratio of about 1.6 or more [INFERENCE: `analysis/pilot_p1_power.py`].
- Acceptance is not correctness. About half the entries are accepted on review and hermetic tests alone, and appliance predicates never run on a device; P3 measures that. The audit rule fires in 7% of runs at a true 5% overturn rate and 96% at 20%.
- A new pipeline and learning overstate hours; being timed, self-timing and a prototype engine may understate them. Engine rework, signing, output similarity screening and advisory revisions are untimed.
- One class is timed per entry. A production entry may need a version row, a probe and a predicate together, so L per entry is a lower bound for full treatment.
- Lab validation covers open-source targets only; appliance, enterprise and closed-source patch work is unmeasured. Staff may differ from later hires.
- Human-only reading of vendor pages and copyleft diffs overstates hours if counsel later clears model use.
- Capacity: 312 engineer on-clock hours finish 50 entries up to a true L near 5.9 h; slower runs end unfinished and fall under the unfinished-run rule.

## Deliverables

1. Frozen protocol pack (week 2): codebook, frame hash, sampling script and seed, checklist, safe-probe definition, schema v0, signed thresholds.
2. Dataset (interval log, outcomes, labels with kappa, audit) and attempted checks with tests and provenance (not shippable content).
3. Decision memo (week 5) with the threshold result, recomputed staffing and restated checks needed.
4. Scripts: `analysis/pilot_p1_frame_count.py`, `analysis/pilot_p1_power.py`.

## Inputs needed from the sponsor

1. Confirm the envelope and four detection engineers (about half time in weeks 1 to 2, full time in weeks 3 to 5); sign the thresholds and name the decision owner.
2. Confirm frame scope (general-availability plus staged rows), 1,600 productive hours per engineer-year, two-person approval with reviewer-written expected verdicts, and that one accepted check per entry is what the month 12 gate counts.
3. Confirm stop on the loaded mean (8.0 h) and the 0.80 yield line.
4. Provide the model-provider account and programme enrolment, spend cap, lab host and counsel time.
