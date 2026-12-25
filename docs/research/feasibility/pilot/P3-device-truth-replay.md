# P3. Device-truth replay and collector cost (Cisco)

Keys: STAT is `analysis/pilot_p3_sample_size.py`, run 2026-12-24 (planning arithmetic on assumed rates). FAQ is https://developer.cisco.com/docs/modeling-labs/faq.md, fetched 2026-12-24. A train is one platform at one release.

## Question

What share of drafted configuration predicates give the right verdict on real Cisco device state, before and after human text review? Do predicates repaired on lab replay stay correct on lab cells and production configurations they never saw? What does a device collector cost: shared parts plus the first platform, then a second platform?

## Why it gates the plan (with the evidence from the notes)

- No predicate has run on a device. In model-labelled text review, 16.8% (Cisco) and 16.0% (six vendors) of predicates named the wrong observable, and 21.0% of feature-matched Cisco tests had a narrower pattern [VERIFIED: gap-01-18 sections 2.2 and 2.6, verification rows 7 and 10].
- Collector cost is a guess: 2 to 6 engineer-weeks per device platform [INFERENCE: gap-06-23 effort class M, not re-checked by its verifier], or 4 to 8 person-weeks per configuration reader in the staffing plan [INFERENCE: gap-04-21, marked speculation there].
- Cisco predicates sit on generic network fact types (97.6%), so this pilot prices a device-CLI platform. It does not price the 34.2% of KEV-class preconditions that need per-product collectors, which are application, appliance-API, cloud and directory fact types [VERIFIED: gap-01-18 section 3; `analysis/gap18/data/catalogue.json`].
- At a custom privilege level IOS returns a near-empty running configuration, without an error, unless `show running-config view full` is granted [VERIFIED: gap-06-23, Cisco source]. The note's ASA statement rests on an incumbent's page and is not used here; ASA behaviour is measured in the lab.
- The reviews require this replay and a per-collector cost before build [VERIFIED: review-detection-accuracy, must-fix 1 and 14]. Only lab-validated predicates may lower priority, on first-party snapshots, and customer-returned data is never the sole oracle [VERIFIED: REPORT.md; review-security-architecture, must-fix 4 and 12].

## Sample and selection

Family: Cisco IOS, IOS XE and ASA, the clearest lab rights [INFERENCE: gap-02-19; see Legal].

**Predicates.** 60 enabling predicates (floor 40 scored, from 15 or more features). Quota: 40 for IOS and IOS XE, 20 for ASA; an unfilled quota moves to the other platform. At most 4 per feature; 20 to 25 features.

- Frame: Cisco CSAF advisories first published from 2023-01-01 that name IOS, IOS XE or ASA software. A registered text cue screen (a script, no model) lists candidates. The lead reads them, KEV-listed first and then in seeded order, and accepts those that state an enabling condition. Engineer B screens 30 independently; raw agreement is reported. No model selects.
- Excluded and logged: hardware-only conditions, features the lab images lack, FTD-only advisories, advisories P2 has drawn. The drawn list goes to P2 before its week 2 freeze; if it is late, P3 excludes P2's draw instead [VERIFIED: P2].
- Each advisory is tagged KEV or random, and before or after the drafting model's training cut-off as P2 dates it. These advisories postdate the public OVAL tests of 2018 to 2020 [VERIFIED: gap-01-18], but most predate the cut-off, so the model may know them [INFERENCE]. Results are reported per tag.

**Lab corpus.** 12 composite configurations per train. Each feature takes 6 states, twice per train: on; on, variant syntax; off explicit; off by default; restriction workaround applied; lookalike [INFERENCE: gap-02-19 fixture matrix]. Replicate 1 (6 composites) is the development split. Replicate 2 is the held-out split and uses a different variant syntax and lookalike wherever the command reference offers one.

- Trains in the CML reference set: IOS XE 17.03.08a (CSR 1000v) and 26.02.01 (Catalyst 8000V), IOS 15.9(3)M14 (IOSv), ASA 9.24.10.1 (ASAv) [VERIFIED: FAQ]. That is 48 snapshots, but only IOS XE has two trains.
- Two more trains are sought by week 6: an older ASAv and an IOS XE 17.9 or 17.12 image, from an older reference ISO or an entitled download. Older reference images run in newer CML; images from physical devices do not run in CML [VERIFIED: FAQ]. Availability is unconfirmed [ASSUMPTION]. Without a second train, ASA and IOS-only predicates are scored on one train and cannot qualify for lowering.
- The two bought devices each add a hardware train for collector acceptance and a subset of composites. They are off the critical path.
- A cell is one predicate on one snapshot of a train where its feature exists.

**Partner corpus, held out.** Target 120 redacted running configurations with platform and release recorded, minimum 60; 3 or more organisations, none above half; devices drawn by seed from inventory rows [VERIFIED: P6 commits 60 to 120]. Only predicates that read configuration can be replayed on it. P6 recruits on IOS and IOS XE, so ASA files arrive only if a partner offers them; without them no ASA predicate can qualify for lowering.

**What the sample supports** [INFERENCE: STAT].

- Correct share. 48 of 60 has a Wilson 95% interval of 68% to 88%; 32 of 40 has 65% to 90%. At 60 predicates a true 60% reads as go in at most 1.2% of runs and a true 80% reads as stop in at most 0.4%, even with predicates clustered by feature (design effect up to 1.9); at the floor of 40 the figures are 3.5% and 1.3%. The sample separates go from stop. It does not separate go from re-plan: a true 75% reads as go in 23% of runs.
- False clears. The first draft's line, 5% of about 960 exposed cells, looked precise to 1.4 points, but the cells of one predicate fail together: a true 5% then reads anywhere from 1.7% to 9.2%. The threshold unit is changed to the predicate; the sample is unchanged. Go is 6 of 60 or fewer, stop is 13 or more. A true 20% reads as go in 3.1% of runs; a true 10% reads as stop in 0.6%. If a failing predicate misses half its exposed cells, 10% of predicates equals the old 5% of cells.
- Readable share. About 40 IOS and IOS XE predicates share about 12 commands [ASSUMPTION]. With 12 independent units, lines at 85% and 70% are confused in 9% of runs each way. The stop line is therefore moved from 70% to 60% (2% each way); the sample is unchanged.
- Held-out zero-failure bounds, one-sided 95%: 0 of 60 distinct patterns gives 4.9%; 0 of 30, 9.5%; 0 of 5, 45%; 1 of 60, 7.7%. The first draft's 2.0% needs 150 independent trials, and 150 cells from templated estates are not that.
- Kappa at a 0.80 pass mark. With 264 lab units a true 0.90 always passes and a true 0.70 passes 1% of the time. With 66 partner units the figures are 95% and 13%. For about 20 failure causes the observed range at a true 0.80 is 0.47 to 1.00, so that kappa carries no threshold.
- Medians. 60 review times bracket the median to about minus 24% and plus 35%; 22 fixture times or 15 repair times to about minus 40% and plus 80%. No threshold uses a median.
- Collector cost is one build per platform: a point reading with no interval.

## Method, step by step

0. Before week 1. The sponsor signs and hashes this protocol, the thresholds, the scoring script and the seed.
1. Weeks 1 to 2. Frame, screen and draw as above; B's second screen follows in week 2.
2. Weeks 2 to 3. After counsel's interim view on sending Cisco advisory text to a model (P7 question 5, week 2), an analyst without corpus access runs the study's extraction pipeline and freezes arm R0. If that use is barred, R0 is drafted from Cisco's CVE record text and labelled so.
3. Weeks 3 to 5. A reviewer edits each predicate from the advisory and Cisco documentation only, 2-hour cap, minutes logged: arm R1, frozen by the end of week 5. The reviewer never sees specifications, fixtures or partner files.
4. Weeks 2 to 4. Network engineer A writes a feature-state specification per feature from Cisco configuration guides: the configuration for each state and two truth fields per state (enabling condition present; restriction present). A then writes the composites. Network engineer B, without seeing A's work, lists the operational evidence that decides each feature (status commands; for listeners, one ordinary TCP connection from the lab host). The lead merges the two lists. Collector engineers build the line-tree parser, allowlist grammar, capture script and replay harness on self-written text.
5. Week 5, after counsel's written answer (P7 question 7). Boot the lab. A loads each composite. A collector engineer runs the capture script at privilege 15: running and startup configuration, every command a frozen predicate names, and the merged evidence. Captures are re-run for commands that R1 or R2 add.
6. Weeks 5 to 7. B labels both truth fields for each snapshot and feature from the evidence, blind to A's intended state. Cohen's kappa is computed against A's intent on the enabling field, with a bootstrap interval that resamples features. The lead adjudicates every disagreement. Below 0.80: relabel once, then void. A and B see no predicate before week 11.
7. Weeks 5 to 8. Build the IOS and IOS XE collector: SSH transport, read-only allowlist, a least-privilege recipe starting from Cisco's documented `show running-config view full` grant [VERIFIED: gap-06-23], completeness signal, secret redaction. Time is logged daily by component. Acceptance, on every train:
   - recipe output equals the privilege-15 reference after volatile lines are normalised;
   - six under-privileged variants each trip the signal (default level 1; custom level without the grant; partial parser view; command authorisation that denies the command; paged output cut short; session dropped mid-output), and no full capture trips it;
   - 300 planted secrets per platform (12 or more secret-bearing command forms from the command reference, 25 generated values each) leave nothing in stored facts. Zero of 300 bounds the miss rate at 1.0% for the listed forms only [INFERENCE: STAT];
   - every command outside the allowlist is rejected.
8. Weeks 7 to 8. Replay R0 and R1 on every lab cell at privilege 15, then under the recipe for IOS and IOS XE. These figures are the week 10 readout to P9.
9. Weeks 8 to 9. The lead releases development-split results only. The reviewer repairs failing R1 predicates, 4-hour cap each: arm R2, frozen by the end of week 9.
10. Weeks 6 to 10. Partners (P6) export, redact and release files. The security engineer scans each file for secrets and identifiers before anyone opens it. P6's redaction script is also run on the lab snapshots: a predicate whose verdict changes on any redacted lab cell is marked redaction-sensitive and is not scored on partner files. A and B independently label both truth fields per file and feature and mark the deciding lines (kappa). The partner's engineer settles disputes.
11. Week 10. Replay R2 on the held-out lab split and on partner files. R1 is replayed on the partner files in the same run and scored against A's and B's labels, as a cross-check on the annotate decision: the labels and the harness already exist, so the cost is machine time [INFERENCE: adviser review, F7].
12. Weeks 9 to 10. Build the ASA collector against the same acceptance suite, time-boxed at 20 logged person-days. If the suite has not passed, a pre-authorised 10 person-days follow in week 11. If it has not passed at 30, the builders and the lead each write an estimate to complete from the list of failing tests, without conferring; the higher is used.
13. Week 11. Replay ASA predicates under the ASA recipe if it passed. A and B independently assign each failure a cause (kappa, descriptive).
14. Week 12. Final figures to P9 by day 2; decision memo.

**Scoring at privilege 15.** An exposed cell is one where the enabling condition is present, with or without a restriction (states: on; variant syntax; restriction workaround). Per predicate: correct (right in every cell); too narrow (one or more false clears, an exposed cell called not present); too broad (false alarms only); wrong observable (both errors, or the raters agree the command cannot decide the condition); no verdict (unknown on any cell, or a command the allowlist grammar rejects), which counts as not correct and not as a false clear. Restriction predicates drafted for the same advisories are scored on the workaround cells and reported without a threshold.

**Under the recipe.** Readable: the same verdict as at privilege 15 in every cell. Unreadable: unknown in any cell. Silent truncation: a definite verdict that differs from privilege 15.

**Distinct pattern.** One source (an organisation, or the lab), one feature and one normalised text of the deciding lines. Forty templated routers with the same stanza count once.

## Measures

- Label shares per arm, platform and advisory tag, with Wilson 95% intervals and a bootstrap that resamples features. Share of predicates with a false clear (primary). Cell-level false-clear and false-alarm rates per corpus (secondary).
- R0 against R1, paired, exact McNemar test. Descriptive only: 60 pairs show a difference only when six or more discordant pairs all point one way [INFERENCE: STAT].
- R0 and R1 label shares split by command provenance: quoted from the advisory, or supplied by the model or the reviewer [INFERENCE: adviser review, F6]. In the feasibility study the model supplied its own command for 49% of Cisco predicates and 82% of the six-vendor predicates [VERIFIED: gap-01-18, error taxonomy and verification row 10], so the supplied-command subset is the part of this sample that resembles other vendors.
- R1 on partner files: correct share and predicates with a false clear, against A's and B's text labels [INFERENCE: adviser review, F7].
- R2 on the held-out lab split and on partner files: correct share, predicates with a false clear, false clears per distinct exposed pattern.
- Kappa for lab truth, partner truth and failure cause; raw agreement for the frame screen.
- IOS and IOS XE share readable; silent truncations; signal misses and false trips; planted secrets stored. ASA readability if measured.
- Person-days by component: shared, IOS and IOS XE, ASA marginal, with the share of ASA acceptance tests passing at 20 and 30 days. Review minutes, repair hours and fixture hours per predicate, as medians with order-statistic intervals.

## Thresholds fixed in advance (go, re-plan and what changes, stop)

[ASSUMPTION: values need sponsor sign-off.] Each decision has its own consequence. A result that is neither go nor stop is re-plan. A void or unmeasured result is never go. Readings are point estimates against the lines; intervals are reported beside them.

**Annotate decision** (arm R1, all lab cells, privilege 15).

- Go: 80% or more correct and 10% or fewer of predicates with a false clear. Cisco predicates ship as reviewed annotations, and text review stands as the release path for annotations.
- Re-plan: R1 misses go, and R2 on the held-out lab split meets the same two lines. Only predicates that pass every lab cell ship. Advisory-derived predicates for vendors without lab rights are withheld. Fixture and repair hours per predicate go to P9.
- Stop, text-review lane: R1 below 60% correct, or above 20% with a false clear. No predicate ships on text review alone, for any vendor, and predicate funding beyond Cisco waits for each vendor's lab rights. Cisco predicates ship on the re-plan terms only if R2 meets the lines.
- Stop, all predicates: R1 misses go and R2 misses the lines on the held-out split. Drop configuration predicates from general availability; ship version-only, "exposure not evaluated".
- Not measured: fewer than 40 scored predicates or 15 features, or lab kappa below 0.80 after one relabel. Predicates stay out of the general-availability scope until a re-run. The same holds while R1 is below go and R2 has not been replayed on the held-out split.
- Labels on a go [INFERENCE: adviser review, F6 and F7; the 20 and the 60 are floors for sponsor signature]. The lab composites are written by a colleague from the same Cisco guides the advisories draw on, so a go read on lab cells alone is recorded as "go, lab only". That applies under the staged option, where partner replay moves to weeks 13 to 24, and whenever fewer than 60 partner files arrive. If R1 on partner files falls below either stop line while the lab reads go, the annotate decision is re-plan until the lead explains the difference in writing; partner data lowers the reading here and never raises it. If the supplied-command subset holds fewer than 20 predicates or misses either go line at the point estimate, the go is recorded as "go, quoted commands" and the memo says it does not speak for vendors whose advisories print no check command.

**Collection decision** (IOS and IOS XE; needs 25 or more scored predicates).

- Go: 85% or more readable; every under-privileged variant trips the signal; no silent truncation; no planted secret stored.
- Re-plan: 60% to 84% readable. The recipe ships with a list of predicates that need the vendor's full-read privilege and return "exposure unknown" under it.
- Stop, least-privilege claim: below 60% readable. The claim is dropped for the platform, predicates require privilege 15, and P6's device measure is read on that path.
- Stop, collector-fed predicates: a silent truncation, signal miss or stored secret unresolved at week 10. No collector-fed predicate ships for that platform. With Cisco the only predicate platform, that means version-only at general availability.

**Lowering.** Off unless every item holds.

- Process test. Among R2 predicates that pass every development cell and read running or startup configuration: zero false clears on held-out exposed patterns (held-out lab split plus partner files), over 60 or more distinct patterns, 20 or more of them from partner files of 3 organisations, spanning 10 or more features. That bounds the false-clear rate per pattern at 4.9% [INFERENCE: STAT].
- Per predicate: passes every lab cell on 2 or more trains of its platform, at privilege 15 and under the recipe, and has 2 or more distinct held-out exposed patterns, one from a partner. This is a sanity check, not a bound.
- No stop above is in force; partner kappa is 0.80 or more; a named approver signs.
- One held-out false clear, or too few patterns: lowering stays off and the missed state joins the lab matrix. Annotation is unaffected.

**Collector cost** (ASA marginal, logged person-days).

- Go: the acceptance suite passes within 30. The 2 to 6 week estimate stands for line-oriented platforms.
- Re-plan: not passed at 30, and logged plus estimate is 60 or less. Re-cost the device-platform backlog at that figure and cut month-24 appliance families to fit.
- Stop: above 60, or fewer than half the acceptance tests pass at 30. Further appliance families leave the dated gates.
- Not started (first platform not accepted by week 9, or counsel negative): the cost stays unmeasured, and no appliance family beyond Cisco enters a dated gate.

**Counsel, P7 question 7.**

- Clear: as written.
- CML barred, owned hardware allowed: lab matrix and collector on the two devices only, one train each; no lowering.
- Negative, or no answer by week 7: R0 and R1 are replayed on partner files only, against A's and B's text labels, and the result is reported as text-truth only. If R1 meets both go lines there, Cisco predicates ship as advisory-derived annotations; otherwise none ship. No collector cost, no lowering.
- Each week of delay before week 7 moves steps 5 to 11 by a week; step 11 and the lowering decision drop first.

## Roles and effort (person-days by role)

Lead and adjudicator (not a predicate author) 22; network engineer A (specifications, fixtures, first rater) 40; network engineer B (evidence lists, blind second rater, second screener) 18; two collector engineers 80; analyst and reviewer 22; security engineer 8; partner liaison 6. Total 196, about 3.3 full-time equivalents, 125,000 to 163,000 USD at 640 to 830 USD per day [ASSUMPTION: estimates]. Contingent: 10 collector person-days for the ASA extension (206 in all; 132,000 to 171,000 USD).

At both time caps the reviewer needs about 29 days (60 reviews at 2 hours, up to 24 repairs at 4 hours); 22 assumes medians near half the caps [ASSUMPTION].

By work package, for rescaling [ASSUMPTION]: lab replay 101; partner held-out replay and lowering 23; first-platform collector 49; ASA marginal 23.

- Cutting the partner package leaves lowering off.
- Cutting ASA removes the per-collector cost that P9 marks as a critical input [VERIFIED: P9].
- Cutting to 40 predicates and 15 features saves about 20 person-days and widens the interval half-width from 10 to 12 points.

## Non-people cost

[ASSUMPTION: estimates, unquoted.] Multi-user CML licence 5,000 to 15,000 USD; two new devices with support contracts 8,000 to 20,000; lab compute and model calls 1,500 to 3,500. Total 14,500 to 38,500 USD. Entitlements for older virtual images (Catalyst 8000V, ASAv) are not priced. Counsel is in P7.

## Weeks and dependencies

Weeks 1 to 12. Critical path: counsel's answer (week 5), lab boot, truth labels (week 7), replay (week 8), repair (week 9), held-out replay (week 10).

- P7 question 5, interim view in week 2, before any Cisco advisory text goes to a model; P7's internal-use tier with the model provider.
- P7 question 7, week 5, before any Cisco image boots.
- P7 questions 11 (week 2) and 10 (week 3) and the P6 agreement before partner files. Three Cisco partners sign by week 5 and release files by week 9 [VERIFIED: P6]. Late files block only the partner part of lowering.
- CML licence, the sponsor's choice: order by week 3 so it is in hand at week 5, with the spend at risk if counsel's answer is negative, or order on the answer and move steps 5 to 11 by the delivery time [ASSUMPTION: delivery time unknown]. The two devices are ordered on counsel's answer; cells they would add are logged missing if they arrive after week 8.
- P2 gets the drawn list before its week 2 freeze. P2's reference labels stay closed to P3 staff until R2 is frozen [VERIFIED: P2]. The list is due by day 2 of week 2 and goes to P1 as well, whose draw on day 3 skips CVEs in these advisories [VERIFIED: P1; integrated plan, conflict C8].
- Shared artefacts with P6: the planted-secret generator, the secret-pattern rule set and the volatile-line mask are built once in weeks 1 to 2 by P6's security reviewer and engineer and reused here, so that the two pilots test redaction against the same rules. The collector's redaction code remains this pilot's own [VERIFIED: P6; integrated plan, conflict C12].
- P9 gets R1 figures in week 10 and final figures by day 2 of week 12 [VERIFIED: P9]. P9's row for this pilot now carries the lines above: predicates with a false clear at 10% for go and above 20% for stop, the readable stop at 60%, the two-level stop, and 196 person-days [VERIFIED: P9 as edited for the integrated plan, conflicts C1 and C2].
- Extraction pipeline, prompts and scripts from the feasibility study (`analysis/gap18`). Two network engineers with Cisco operations experience from week 2.

## Legal and clean-room constraints

- Cisco General Terms Ver 6.0: no benchmarking or competitive-use clause; 2.2(d) bars reverse engineering; 2.2(b) bars use on second-hand or refurbished devices unless authorised; trial offers default to 60 days [VERIFIED: https://www.cisco.com/c/dam/en_us/about/doing_business/legal/Cisco_General_Terms.pdf, fetched 2026-12-24]. The pilot reads CLI output only, buys devices new and uses no trial.
- The same terms grant use "for Your direct benefit" (2.1), bar any act to "monetize, or provide the functionality of any Software" to a third party (2.2(a)) and limit use of "Cisco Content", defined in a document not read here (2.2(e)) [VERIFIED: same file]. These go to counsel.
- CML images are "only licensed for use within Cisco Modeling Labs"; CML-Free is a "single-user offering" for "individual learners" [VERIFIED: https://developer.cisco.com/docs/modeling-labs/cml-free.md, fetched 2026-12-24]. Use a paid multi-user licence; never export images.
- DevNet terms bar use to "Substantially replicate and compete with any underlying Cisco product or service" and cover web pages and downloads on developer.cisco.com, where the CML documentation sits [VERIFIED: https://developer.cisco.com/site/license/terms-and-conditions/, fetched 2026-12-24] (not recorded in gap-02-19). No DevNet sandbox is used.
- For counsel (P7 question 7): may a commercial scanner vendor record configuration and command output from licensed Cisco software, keep it as regression fixtures and say so to customers? Do clauses 2.1, 2.2(a) and 2.2(e), the unread Offer Descriptions and Supplemental Terms (section 1.1), or the DevNet clause change that? How are older virtual images licensed for lab use?
- Cisco CSAF files carry no licence or distribution field, and the licensing note rates Cisco advisory text Amber: facts, not verbatim text [VERIFIED: 14-licensing-and-legal]. The text goes to a model only after counsel's interim view (P7 question 5). Cisco documentation is read by people and is not pasted into prompts. Keep derived facts and links, not advisory text.
- No Tenable, Qualys, Rapid7 or Greenbone content as input, oracle or comparison; notes 08 and 15 stay out. Recipes, allowlists and the ASA privilege finding come from Cisco documentation and lab test, not from the Qualys pages gap-06-23 cites.
- Partner configurations: written consent, redacted at the partner, scanned at intake, never sent to a model provider, never the sole oracle for lowering [VERIFIED: review-security-architecture, must-fix 12], deleted at week 12 unless retention is agreed. No connection to partner devices.
- No exploit, no destructive or evasive probe. Read-only allowlisted commands on owned or licensed lab devices; planted secrets are synthetic. Results stay internal.

## Threats to validity

- Team-written lab configurations are cleaner than production. Partner truth comes from two people reading the same text the predicate reads, with no behavioural confirmation.
- Engineer A reads the same advisory as the predicate author, so an error in the advisory's own check reaches both. Operational evidence guards against it; a connection test exists only for listeners.
- The held-out lab split has the same author and style as the development split. Three organisations may not yield 20 distinct exposed patterns; lowering then stays undecided, by design.
- Most sampled advisories predate the model's training cut-off, and KEV-listed ones are the most discussed in public. R0 and R1 accuracy is an upper bound for new advisories [INFERENCE].
- Cisco is the easiest family (97.6% on generic fact types [VERIFIED: gap-01-18]) and ASA is another line-oriented CLI: accuracy and cost are best cases. One build per platform gives no spread. Prototype code understates hardening, and the cost says nothing about per-product collectors.
- Virtual platforms lack hardware features. The reference images are mostly current builds, so release-dependent defaults are under-tested.
- Redaction of addresses and names can change a verdict; the invariance check covers only states the lab holds.
- Reviewers and raters know they are measured; the time caps may not match production practice.

## Deliverables

Signed protocol, frame and draw log, scoring script; labelled lab and partner corpora with provenance and feature-state specifications; predicate scorecard per predicate, arm, split and corpus, with intervals and kappa; least-privilege recipes and completeness-signal specification; collector prototype, acceptance suite, time log and cost model by component; week 10 readout and final figures for P9; decision memo.

## Inputs needed from the sponsor

- Signed thresholds, including the new units: predicates with a false clear (10% and 20%), the 60% readable stop, 60 distinct held-out patterns, and 30 and 60 ASA person-days.
- Whether a 4.9% bound on false clears per pattern is enough to allow lowering. A 1.0% bound needs about 300 distinct patterns, beyond this pilot [INFERENCE: STAT].
- A decision owner and a lowering approver.
- 196 person-days plus 10 contingent, and the non-people budget; whether to order the CML licence before counsel answers.
- A Cisco account with entitlements for older Catalyst 8000V and ASAv images.
- Two network engineers with Cisco operations experience by week 2.
- Three or more P6 partners, each releasing 20 to 40 Cisco configurations.
- Optional, not in the 196: a 10 to 15 person-day spike on one per-product collector for an open-source application, to give P9 a second cost class [ASSUMPTION].
