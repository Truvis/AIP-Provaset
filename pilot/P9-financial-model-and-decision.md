# P9. Company financial model and the week 12 decision framework

Keys: RC, commercial review in design/; G04 and G03, notes/gap-04 and notes/gap-03 with their Verification logs; REPORT, report/REPORT.md; P1 to P8, sibling protocols in pilot/ as read at 23:16 UTC on 2026-12-24; STAT, analysis/pilot_p9_sample_size.py (run 2026-12-24; planning estimates).

## Question

What are the whole company's total capital need, cash break-even month and gross margin under three scenarios, once pilot measurements replace assumptions? By which rules, frozen before any pilot reports a result, does the sponsor decide go, re-plan or stop at week 12, and what does each state release?

## Why it gates the plan (with the evidence from the notes)

- The 12M to 16M USD estimate is 65 R&D FTE-years with no sales, marketing, customer success, finance or general management row. It also omits compliance content, two-person approval, template conversion and the collector backlog [VERIFIED: G04 section 4; RC 1.1; REPORT].
- No design states a price, customer ramp or raise. The notes and report hold no buyer evidence and no sales-cycle, churn or gross-margin figure [VERIFIED: RC 1.1, 1.2; text search repeated 2026-12-24, quarantined notes excluded].
- RC asks for a company model and a first tranche of about 2M USD against exit tests [VERIFIED: RC 5, 6].
- The horizon moves the figure more than any pilot can. At G04's staffing, R&D alone is 65 FTE-years to month 24 and 143 to month 48: 23.7M to 30.7M USD loaded, or 19.0M to 24.3M in cash, because 17% to 21% of the filed cost per head is stock-based pay [INFERENCE: STAT, from G04 section 4 and Verification log row 3].
- G04's sustaining figure, 13M to 17M USD of recurring revenue, is 650 to 850 customers at 20,000 USD [VERIFIED: G04 section 7]. Reached 36 months after a month 12 launch, that is 18 to 24 net new customers every month [INFERENCE: STAT]. No note says whether that pace is attainable, so the break-even month has to be a signed sponsor limit and not a default.

## Sample and selection

No sampling of its own. The unit is a model input, registered with low, base and high values, a hash and one source class:

- P: pilot measurement, with the pilot's interval.
- Q: written quote.
- S: sponsor value, signed, with a stated basis (own operating data, a named comparable, or judgement).
- N: note estimate, original tag kept.

Unsourced inputs stay empty and their outputs print "not computable". The team never estimates market data.

Ten critical inputs, starred throughout. Four come from pilots: L, loaded hours per accepted check (P1); marginal person-days per collector (P3); minutes per alias (P5); committed price per asset-year (P6). Six come from the sponsor: assets per customer, sales cycle, deals per sales head per quarter, churn, cash and equity cost per head, time to hire.

What the pilot samples can support [INFERENCE: STAT unless tagged]:

- L rests on about 50 timed entries and is known within about 0.8 to 1.3 times [VERIFIED: P1]. For 820 checks in six months at L = 4.5 that is 3.7 to 6.0 engineers, about one engineer either way.
- P3 times one marginal collector, so there is no interval. Base uses the measured value and Downside twice it [ASSUMPTION: P3's re-plan band ends at twice its go line].
- P6 has 5 to 10 partners. Eight answers bracket a median only between the 2nd and 7th value (93% coverage), and 3 of 8 has a Wilson 95% interval of 14% to 69%. P9 therefore uses no partner median or share. Price enters as counts of commitments at each ladder price.
- Assets per customer was a pilot input in the first draft. It is now a sponsor input: P6 recruits to size quotas, so partner sizes show the quotas and not the market [VERIFIED: P6].

Three scenarios, each run to the horizon H [ASSUMPTION: design choice]:

- **Base:** REPORT scope and gates, pilot point estimates, sponsor base values, price p3. p3 is the third-highest price committed by an independent partner at commitment level 2 or above, which matches P6's go line of three commitments [VERIFIED: P6].
- **Downside:** every pilot input at the unfavourable end of its interval, the sponsor's long sales cycle and high churn, hiring one quarter late, price p3.
- **Narrow:** Base with scope switches on. First come the switches the pilots trigger. If C is still exceeded, further switches follow in a cut order the sponsor signs in week 2, down to a floor. The floor is the sponsor's minimum fundable scope: the narrowest product the sponsor would still fund. Narrow at the floor is computed in week 5, before most pilots report.

## Method, step by step

1. Before kickoff: the sponsor signs this protocol's lines, multipliers and combining rules, and the list price P6 builds its ladder around.
2. Weeks 1 to 2, before any pilot reports (the first memo is P1's in week 5):
   - Collect the pilots' signed thresholds. A pilot unsigned at the end of week 2 is frozen as "unsigned" and can count at most as re-plan.
   - The sponsor signs C (capital ceiling), B (latest break-even month), H (horizon; 60 months if unsigned [ASSUMPTION]), G (minimum gross margin), the cash buffer, the minimum fundable scope and the cut order.
   - Dry run, in week 2, on the threshold text each pilot submitted by the end of week 1. The programme lead writes three synthetic results per threshold line: inside go, in between, and at or beyond stop, with boundary values included. That is about 270 items for about 90 lines [INFERENCE: my count of the nine drafts, 80 to 100]. Two mappers who neither wrote the table nor lead a pilot (the second analyst and the outside reviewer) map them blind. Every disagreed line goes back to its pilot lead for rewording.
   - Freeze and hash the decision table, combining rules, scenarios, switches and sensitivity grid.
3. Weeks 2 to 5: build the workbook.
   - Headcount: monthly hiring curve by function, with hiring lag, for G04's eight R&D rows, the items G04 omits, sales, marketing, customer success, finance and management. Two people estimate each row independently, one from outside the function. Both values are kept: Base uses their mean, Downside the higher. A ratio above 1.25 gets a written reason from each estimator, not a negotiated number.
   - Cost per head: cash and equity kept apart; capital need counts cash only [VERIFIED: G04 Verification log row 3].
   - Capacity: detection engineers = checks x L / (H1 x years), where H1 is P1's productive hours per engineer-year, 1,600 unless P1 re-bases it [VERIFIED: P1]; alias hours = aliases x minutes / 60; collector backlog = collectors x marginal person-days.
   - Revenue: customers by quarter = P6 commitments plus ramped sales capacity, lagged by the sales cycle; recurring revenue = customers x assets per customer x price per asset-year, less churn.
   - Cost of revenue, gross margin and cash. Cost of revenue includes hosting, third-party licences, support, customer success and the staff who keep released content current [ASSUMPTION: the stricter definition; the sponsor may sign another in week 2]. Break-even is the first of three consecutive months with net cash flow at or above zero. Total capital need = peak cumulative cash deficit plus the buffer. It is defined only if break-even falls before H; otherwise it prints "not bounded within H".
   - Market-gate lines, each class Q or N and none starred [INFERENCE: adviser review, F24; RC must-fix 10 and 13]: SOC 2 Type 2; Cyber Resilience Act conformity and the five-year support period if an EU launch is in scope; the Nmap OEM licence, from 59,980 USD; PCI ASV at 16,500 USD a year if external attestation is in scope [VERIFIED: REPORT.md, cost and licensing sections, for the two prices and the support period]. A line with no quote and no note figure prints "not priced" in the pack.
   - Switches: one per re-plan or stop consequence in the decision table, each changing headcount rows, gate dates and scope.
   - Reconciliation: with company functions and revenue set to zero and G04's phase averages loaded, the workbook must return 65 FTE-years and 10.8M to 14.0M USD [VERIFIED: G04 Verification log row 32].
4. Week 4: sponsor inputs are frozen and hashed. A later change is a deviation: both runs are shown, and the week 4 value governs unless the new one has a stronger basis (judgement replaced by own data or a quote). The outside reviewer, not the finance lead, rules whether a basis is stronger. A change in the favourable direction made after the week 5 reachability memo is shown as a second run and does not govern the week 12 state, since the memo tells the sponsor which value each input must reach [INFERENCE: adviser review, F21].
   - Second opinion on the commercial inputs [INFERENCE: adviser review, F20]. Before the sponsor's values are opened, the go-to-market adviser writes low, base and high values, each with a basis, for assets per customer, sales cycle, deals per sales head per quarter and churn, within the adviser days already budgeted. These are class S values with their basis stated, not market data. Both sets are kept. Base uses the sponsor's base value; Downside and the one-way test in go line 5 use the less favourable of the two unfavourable values. A ratio above 1.25 between the two base values gets a written reason from each side, as for headcount rows. The sponsor otherwise sets both the value and the range that tests it.
5. Week 5, reachability memo: Narrow at the floor against C, and the switching value of each commercial input, meaning the price, sales cycle, deals per sales head and churn at which Base just meets C and B, one at a time. If Base cannot meet C at the top ladder price, the sponsor learns it in week 5. P6's interviewers do not see the memo until their price data is frozen [INFERENCE: it would anchor the commitment ask].
6. Pilot inputs. P1: L* by class, yield, interval, H1. P3: person-days per collector*, review minutes and repair hours per predicate, lab cost. P5: minutes per alias*, aliases per 100 head titles. P6: counts of commitments by ladder price* and level, asset-count bands and credential shares, as aggregates only. P2, P4, P7, P8: switches and secondary cost lines. When P2 or P8 calls for reviewer hours to be re-based, class D hours take the re-derivation time that pilot logged; with none logged, class D runs at 8.0 hours [ASSUMPTION]. P3's review minutes per predicate are a cross-check on P1's class D figure and are not added to it; only P3's fixture and repair hours are added, for predicates that need lab validation [INFERENCE: integrated plan, conflict C14; P1's class D hours already include text review]. If P3's median review minutes per predicate exceed P1's class D predicate increment, predicate review is priced at P3's figure, because P3's accuracy was obtained at that effort; the two are never summed. P3's marginal person-days price line-oriented device platforms only. Per-product collectors (application, appliance-API, cloud and directory fact types, 34.2% of KEV-class preconditions [VERIFIED: notes/gap-01-18, finding 3 and verification row 12]) are priced from P3's optional spike if it runs. Otherwise that line stays empty, the pack prints "per-product collector cost not measured", and no scope that needs such a collector enters a dated gate [INFERENCE: adviser review, F22; REPORT keeps enterprise applications out of dated gates on the same ground]. Labels that a pilot attaches to a go (lenient definition, enriched sample, lab only, quoted commands, kernel not assessed, provisional estate, agent-dependent, prototype) travel with the input into the register.
7. Sensitivity. L at 1.5, 3.0, 4.5, 6.0 and 8.0 hours and at P1's interval bounds, at each committed price, under two responses: add engineers, or slip gates. The 820 checks due in months 6 to 12 need 3.1 engineers at 3.0 hours and 8.2 at 8.0, a difference of 0.4M to 0.6M USD over the six months. The two-quarter slip G04 expects at 8 hours costs 2.7M to 3.4M USD at 32 R&D staff and 3.2M to 4.2M at 39 [INFERENCE: STAT on G04 figures]. Each sponsor input is also run alone at its low and high value, and the swings are ranked. Arrival rate [INFERENCE: adviser review, F23]: steady-state detection engineers = weekly KEV additions needing an authored check x L / weekly productive hours, run at 7.5 and 11.1 additions per week, at a single week of 37, and with volume doubled [VERIFIED: REPORT.md, cost section, for the 2026 mean, the last 12 full weeks and the range of 3 to 37]. Hours per check say nothing about a burst, so the grid shows the backlog a 37-entry week leaves at the Base headcount.
8. Week 10: one-page readout per pilot and an interim scorecard. Week 11: the second analyst rebuilds Base capital need from the register alone, re-runs each pilot's analysis script on its frozen dataset and checks every gating figure in the memos against the output. Week 12: figures freeze on day 2; both mappers map the final figures on days 2 and 3; evidence pack day 3; decision day 5.
9. Week 16, supplementary decision [ASSUMPTION]: only lines without a final result at week 12 (P6's extension, P4's repeat Windows spike, a pending provider decision in P7), on the same frozen thresholds with the same mappers.

## Measures

- Per scenario: total capital need, or "not bounded within H"; break-even month; recurring revenue, customers and gross margin at months 24, 36, 48 and H; headcount by function and quarter; cash and equity cost shown apart.
- Base recurring revenue at break-even, set beside G04's 13M to 17M USD sustaining figure [VERIFIED: G04 section 7; the 50% R&D share behind it is G04's assumption]. A break-even below 13M needs a written reason.
- Capital need and month 12 gate date per value of L and response; switching value and margin for each commercial sponsor input; ranked one-way swings.
- Model quality: starred inputs sourced, of 10, with each sponsor input's basis; rebuild difference on Base capital need; reconciliation difference; headcount estimator ratios (median, and share of rows above 1.25).
- Mapping: raw agreement and Cohen's kappa with a 95% interval, for the dry run and for week 12; lines reworded after the dry run; lines settled at the less favourable state.

## Thresholds fixed in advance (go, re-plan and what changes, stop)

The structure below is signed before kickoff. The values C, B, H and G are signed by the end of week 2, before any pilot reports; an unsigned H defaults to 60 months. Multipliers and tolerances are judgement [ASSUMPTION: sponsor confirms].

**What each state releases** [ASSUMPTION: tranche structure after RC 5; sponsor confirms].

- Go: funding to the month 12 gate for the Base company plan, with exit tests at month 6.
- Re-plan: funding to the month 6 gate only, on the plan as measured, with named exit tests.
- Bridging, the re-plan used when a limit or input is missing: current staff only, no hires, until the week 16 decision. A gap still open then is a stop unless the sponsor signs an override.
- Stop: no further tranche.

**P9, on the plan as measured.** In these lines Base means Base as measured: pilot values loaded and every budget or sequence consequence applied.

Go, all of:

1. Base capital need is bounded and at most C.
2. Downside capital need is bounded and at most 1.3 C.
3. Base breaks even by month B.
4. Base gross margin over the 12 months ending at month B is at least G.
5. All 10 starred inputs are sourced: the four pilot inputs final, the six sponsor inputs signed with a range and a basis. For each sponsor input whose basis is judgement, Base still meets lines 1 and 3 with that input alone at its unfavourable value.
6. The rebuild is within 2% of Base capital need and the reconciliation within 1%.
7. Dry-run kappa is at least 0.85, and every disagreed line was reworded and then mapped alike by both mappers. Week 12 differences are settled at the less favourable state and listed in the pack.

Why line 7 changed [INFERENCE: STAT]. The first draft asked for kappa of 0.80 on about 90 real lines in week 11. There an observed kappa moves by plus or minus 0.12 (0.16 if most lines are go), and a true 0.80 passes half the time. On 270 dry-run items a 0.85 line passes a true 0.90 in 97% of runs and a true 0.80 in 6%. At week 12 a disagreement costs the less favourable state, so no second kappa line is needed.

Re-plan, and what changes:

- Base is above C or not bounded, and Narrow fits C at p3: adopt Narrow (scope). If no partner committed to a price for the narrowed scope, re-pricing with the committed partners is the first exit test.
- Neither fits C at p3 but one does at p2, the second-highest independent commitment: bridging; a third commitment at p2 or above is the exit test.
- Downside is above 1.3 C or not bounded: month 6 funding only; the top-ranked driver becomes a measured exit test (budget, sequence).
- Break-even falls after B but before H, or gross margin is below G: month 6 funding only; the sponsor revises price, channel or support plan and the model is rerun before the next tranche (budget).
- The one-way test in line 5 fails: month 6 funding only; that input becomes a measured exit test, for example the sales cycle observed on the first paid orders.
- Fewer than three independent commitments (no p3), P6 without a verdict, a starred input unsourced, or C, B, G or the minimum fundable scope unsigned by week 2: bridging. The pack shows the model at each committed and each stated price, as P6's re-plan asks, and Downside at the sponsor's low price, all labelled unsourced [VERIFIED: P6].
- Rebuild difference above 2%: find and log the cause; the higher capital need governs. Reconciliation above 1%: no go is issued from the workbook until it is fixed.
- Dry-run kappa under 0.85: reword, draw new synthetic values and repeat once. A line still mapped two ways is frozen as "unsigned".
- Any other miss of a go line: month 6 funding only, with that line as an exit test.

Stop, either of:

- Neither Base nor Narrow, down to the floor, has a bounded capital need at most C. This test uses p2 for every scope [ASSUMPTION: a narrower product does not earn a higher price, so the test favours continuing]. With fewer than two commitments it cannot run, and P6's own stop or bridging applies.
- The plan as measured needs a switch beyond the minimum fundable scope.

**Decision table.** As read at 23:16 UTC on 2026-12-24, while sibling protocols were still being revised; the P2 and P3 rows were re-synced by the integrated plan (`pilot/00-integrated-plan.md`, conflict C1). It is re-synced to the signed versions at the freeze. Each signed protocol governs; results between go and stop trigger re-plan [VERIFIED: P1 to P8].

|Pilot|Measure and go line|Re-plan changes|Stop|
|---|---|---|---|
|P1|Median 3.0 h; 90th percentile 8.0 h; loaded mean L 4.5 h; yield 0.80|Budget: detection headcount from L; month 12 gate or coverage restated; costliest class deferred|L at or above 8.0 h, or under half of entries accepted within 8.0 h: authored checks not funded as planned|
|P2|Precision bound 85%; wrong-observable bound 27%; unsupported and polarity errors 2%; advisory recall bound 80%; kappa 0.60|Budget: model stops proposing commands; second reviewer; L re-based|Precision under 80% on both families, those errors above 5%, or advisory-class kappa under 0.40 (audit void): AI predicates leave month 12|
|P3|R1 correct 80% and at most 10% of predicates with a false clear; readable 85%; ASA collector accepted within 30 person-days|Scope: only predicates passing every lab cell ship; recipe ships with a full-read list; backlog re-costed|Two levels. R1 under 60% correct or over 20% of predicates with a false clear: no predicate ships on text review alone. R1 misses go and R2 misses on the held-out split: no predicates at general availability. Readable under 60%: least-privilege claim dropped|
|P4|Windows mismatches 1 of 40; Linux 0.5% of tuples|Sequence: Windows leaves month 6; Linux fix and rerun|Windows 10 of 40: Linux-only month 6|
|P5|Wrong-link upper bound under 3.0%; 15 minutes per alias|Budget: curation staff, guards|Over 5.0% wrong: no unattended links|
|P6|Device access 60%; host access 80%; half at a stated 30 USD; three commitments at 16 USD or more, one at level 3|Emphasis: parity-first; model rerun at each committed and stated price|No independent commitment at any price and at most one stated price of 16 USD or more|
|P7|Set A positions clear or conditional; one provider approves in writing|Scope: each row's fallback|Exposure uncured; every provider refuses|
|P8|Vectors rejected 100%; recovery in 4 and 24 hours; no injection boundary violation|Budget: security engineer earlier; L re-based if steering exceeds 20%|Vector or attempt still accepted at week 12: no signed month 6 release|

**Combining rules.**

1. Apply each pilot's consequence through its switch, rebuild the plan as measured and test it against P9's lines. Re-plans count by their summed effect on those lines and on the minimum fundable scope, not by their number.
2. Stops the programme alone: P6's price stop; a P9 stop; an unremedied P7 stop (exposure uncured, or no data scope or authoring route the sponsor accepts).
3. Narrows scope or sequence only: P1, P2, P3, P4, P5, P8 and P6's access and verdict measures. The minimum fundable scope signed in week 2 decides how far narrowing may go. It replaces the first draft's week 12 question of whether the sponsor accepts a data-plane product.
4. Emphasis: parity-first by default; predicates beyond Linux, Windows and the Cisco annotate-only pilot are funded only if P2, P3 and P6's device and verdict measures are all go.
5. A line without a final result on day 2 of week 12 counts as re-plan, and that scope gets no funds before the week 16 decision. A pilot left unstaffed by the envelope decision is treated the same way. A starred input that the signed envelope decision moves past week 12 (for example P3's collector cost or P5's alias minutes under the staged option) enters the model at that pilot's own stop line (60 person-days per marginal collector, 45 minutes per alias) and caps the programme state at re-plan; it does not by itself trigger bridging [INFERENCE: integrated plan, conflict C16; without this the staged option would end in bridging by construction, and no note gives an estimate of minutes per alias].
6. Programme state. Stop: rule 2 fires. Go: no stop, every P9 go line holds, and the plan as measured differs from Base only in budget or sequence. Anything else is re-plan.
7. A threshold changed after the freeze is a deviation: both mappings are shown and the frozen one governs.
8. Measured and default states [INFERENCE: adviser review, F25]. The decision record marks every line as measured or default (late, void, unsigned, unstaffed, or moved by the envelope decision) and gives on its first page the count of default lines and every label a pilot attached to a go. The state is titled "re-plan, measured" only if no line that can stop the programme (P6's price measure, P7's Set A, P9's go lines 1 to 4) is default; otherwise it is titled "re-plan, not measured". In week 2 the sponsor signs what a re-plan withholds that the first tranche has not already committed. If it withholds nothing, the pack says so in its first line, because the week 12 decision then has an effect only when a stop fires.

**Who decides.** The sponsor's decision owner signs. Counsel may block on a legal stop. The two mappers work apart; where they differ, the less favourable state stands. The outside reviewer certifies that frozen thresholds were applied. Pilot leads present without voting. A decision against the table is written, signed and logged beside the state the table gave [ASSUMPTION: governance design].

## Roles and effort (person-days by role)

Finance lead 32; programme lead 20; second analyst (rebuild, script re-runs, mapper) 12; function leads 8; go-to-market adviser 10; outside reviewer (mapper, certification) 7; sponsor 5; counsel 1. Total 95, about 61,000 to 79,000 USD [ASSUMPTION: estimates at 640 to 830 USD per day]. That is 15 days above the first draft, for the dry run, the script re-runs, the switches and the week 5 memo.

The nine pilots sum to 1,125 person-days (P1 133, P2 65, P3 196, P4 152, P5 113, P6 146, P7 90, P8 135, P9 95): 18.75 full-time equivalents over 60 working days against an envelope of 8, and 0.72M to 0.93M USD [INFERENCE: `analysis/pilot_00_integrated_staffing.py`, which replaces STAT's 1,120 now that P3 is 196, not 194; integrated plan, conflict C2]. G04's whole R&D staffing for months 0 to 3 is 5 FTE-years, 0.83M to 1.07M USD, so the pilots as drafted absorb the phase 0 team and leave little for the parallel data-plane build. The sponsor decides before kickoff whether to widen, stagger or cut. If pilots are cut, P6, P7 and P9 are protected first because only they can stop the programme, then P1, which replaces the widest cost assumption [INFERENCE: combining rule 2; G04 open question 1].

## Non-people cost

0 to 20,000 USD for outside finance or go-to-market adviser days [ASSUMPTION: no quote]. No market data is bought.

## Weeks and dependencies

Weeks 1 to 12, plus the week 16 supplementary decision [ASSUMPTION: envelope]. Critical path:

- Before kickoff: the structure signed; the sponsor's list price, which P6 needs for its ladder [VERIFIED: P6]; the envelope decision.
- End of week 1: threshold text from every pilot, for the dry run. Week 2: signed thresholds; C, B, H, G, buffer, minimum fundable scope and cut order. Week 4: sponsor inputs.
- Results: P1's memo in week 5 (re-run in weeks 7 to 8); P4's Linux report in week 6; P2 in week 7, or 9 with its extension; week 10 readouts from all; P5's memo and P7's register in week 11.
- Day 2 of week 12: final figures from P3, P4, P6, P7 and P8. Their plans run to the end of week 12, so this takes three working days from each. All five now carry the day in their own week plans; a line that misses it waits for week 16 [VERIFIED: P3, P4, P6, P7, P8 week plans as edited for the integrated plan, conflict C4].
- Asked of P6: aggregates only, and a price for the narrowed product. P6 now records a stated Gabor-Granger price on a second scope sheet after the commitment ask; it asks for no second commitment, so a committed price for the narrowed scope is still the first exit test under Narrow [VERIFIED: P6, integrated plan, conflict C6]. Asked of P7: counsel's view on the price provenance below, now part of P7 question 8 [VERIFIED: P7].

## Legal and clean-room constraints

- No incumbent plugin, feed, scan output or site content is an input, oracle or comparison; no request goes to tenable.com; notes 08 and 15 and their digests stay unopened.
- Price provenance. REPORT's market band and G04's example of 30 USD per asset trace to vendor and marketplace price pages, some of them incumbent sites [VERIFIED: G03 pricing table; G04 section 7]. P9 stores and refreshes neither. Price enters only as the sponsor's signed list price and P6's commitment counts. P6 calls 30 USD "the model price" [VERIFIED: P6]; in P9 it is a sponsor value or it is absent. Whether a sponsor price equal to that example is independent of those pages is a question for P7's counsel before the ladder is used.
- The 13M to 17M USD sustaining figure comes from G04's staffing estimate and an assumed R&D share of revenue, checked against SEC filings and not against vendor sites [VERIFIED: G04 section 7; Verification log rows 1, 2 and 32]. No figure from the scripted tenable.com collection appears in the table or the pack [VERIFIED: P7].
- Partner data reaches P9 as aggregates only. No partner-level row enters the workbook, and no register or workbook is opened in a tool connected to a model provider [VERIFIED: P6 bars partner data from model providers; the aggregates rule is P9's own].
- A benchmark the sponsor supplies carries its source and licence; the team buys and scrapes none.
- Headcount rows and state mapping are done by humans, two per item; no model-produced labels.
- Counsel reviews the model before any fundraising use [INFERENCE: forward-looking figures].

## Threats to validity

- Revenue lines are scenarios, not forecasts. Five to ten self-selected partners give no market size [VERIFIED: P6], and no sales cycle or churn is observable in 12 weeks.
- Six of the ten critical inputs are sponsor values. A signature is not evidence; the one-way test shows how much rests on each input and does not validate it.
- Pilot unit costs come from prototypes, small samples and one appliance family [VERIFIED: P1, P3].
- C, B, H, G, the 1.3 multiplier, the 2% and 0.85 lines, the week 16 limit on bridging and every sibling threshold are judgement.
- Five pilots finish in week 12. Rule 5 turns each late line into re-plan, so re-plan is the likeliest programme outcome by construction [INFERENCE].
- The rebuild shares the register with the first model. It tests arithmetic, not inputs or structure.

## Deliverables

1. Frozen decision pack (week 2): decision table, combining rules, scenarios, switches, cut order, sensitivity grid, signed limits, dry-run report.
2. Workbook: input register, scenarios, switches, sensitivity tables, reconciliation to G04's R&D figures, rebuild report.
3. Reachability memo (week 5).
4. Interim scorecard (week 10).
5. Evidence pack (week 12): scorecard (measure, interval, threshold, both mappers' states, settled state); pilot memos with protocol hashes; script re-run log; deviation log; P7 register; plan as measured; tranche proposal with next exit tests; unsourced inputs; clean-room attestation.
6. Signed decision record and override log; the week 16 record if needed.

## Inputs needed from the sponsor

No note supplies these; none may be invented.

- Before kickoff: signature on this structure; the list price; the envelope decision (widen, stagger or cut).
- By week 2: C, B, H, G and its definition; funding sources; cash buffer; the minimum fundable scope and cut order; the 1.3 multiplier; the tranche structure; what a re-plan withholds that the first tranche has not already committed (rule 8).
- By week 4, each with low, base and high values and a basis: target segment and reachable accounts; assets per customer*; discounts; direct or channel sales; sales cycle*; deals per sales head per quarter*; churn*; marketing and support plans; hosted or on-premises mix; whether compliance content and an EU launch are in scope.
- Hiring locations; cash and equity cost per head*; time to hire*; the decision owner, finance lead, outside reviewer and a second headcount estimator for each function.
