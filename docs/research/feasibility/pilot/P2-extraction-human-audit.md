# Pilot P2. Predicate extraction accuracy: human-labelled audit and second model family

## Question

Do two independent human raters confirm the feasibility study's advisory-to-predicate extraction rates, and do those rates hold on a second proprietary model family and on one open-weight model?

## Why it gates the plan

- The feasibility rates are single-family: predicate precision 94.8% [89.6, 97.4], advisory recall 98.0%, wrong observable 16.0% to 16.8%, own command supplied for 49% (Cisco) and 82% (six vendors) of predicates. Gold, judges and audits were all Claude models, and advisory precision drops from 94.3% to 78.1% if 11 optional-only advisories count as false positives [VERIFIED: notes/gap-01-18 and its verification log].
- The result turns on the definition of correct: raw gold matching gave 61.9% precision until 44 of 51 unmatched predicates were accepted as valid sub-conditions, and the judge rated 31 of 206 predicates only partly supported [VERIFIED: notes/gap-01-18; analysis/gap18/llm_out/B_judge2_opus.jsonl].
- All three design reviews require a 100-item human-labelled audit (the detection review adds the second rater); the commercial review wants a second family and an open-weight model measured before either is called a fallback [VERIFIED: must-fix lists in design/review-*.md].

## Sample and selection

Unit: one vendor advisory or CVE record at a frozen revision. 100 scored, 10 calibration items never scored, 50 in reserve in the same seeded order [INFERENCE: mix from notes 04 and gap-01-18; source preference from note 14].

| Vendor | n | Text source |
|---|---|---|
| Cisco | 15 | CSAF |
| Palo Alto | 15 | CVE record |
| Fortinet | 15 | CSAF |
| Juniper | 10 | CVE record |
| Citrix (NetScaler first) | 10 | Bulletin HTML |
| Arista | 10 | CVE record |
| F5 | 5 | CVE record |
| Microsoft | 20 | MSRC CVRF |

Arista's CVE records fill `configurations` in 124 of 139 cases for 2026; its CSAF has no index [VERIFIED: note 04].

1. Frame: advisories first published in the prior 24 months, by initial release date, not change time: Cisco's `changes.csv` stamps November 2026 on 209 of its 232 files for 2026 [VERIFIED: https://www.cisco.com/.well-known/csaf/changes.csv].
2. Post-cut-off: first published from the month after the latest training cut-off of any pipeline model, 1 November 2026 for Claude Sonnet 5.6 and Opus 5.6 [VERIFIED: https://platform.claude.com/docs/en/about-claude/models/overview]. Target 60 of 100, floor 40; supply is counted in week 1 [ASSUMPTION: not counted here].
3. Per vendor, half are drawn at random and half at random from advisories passing a registered cue screen (precondition field filled without a "no special configuration" sentinel; for MSRC a Mitigation remediation or FAQ cue words). No model selects.
4. Excluded: the 290 feasibility advisories; P1's drawn entries and P3's Cisco draw; repeats of a precondition sentence already drawn; sources with an AI-mining reservation.
5. Count rules, applied before any correctness score exists: a vendor shortfall or uncleared source moves its quota to cleared sources in table order; under 120 reference enabling predicates or 40 gold-positive advisories, screened reserve items are added in seeded order.

## Method, step by step

1. Week 1: the sponsor signs and hashes this protocol, thresholds, seed, frames, scoring scripts and the frozen prompt (`analysis/gap18/prompts/extract_sys.txt`, adapted only for output format); text hashes follow at the week 2 freeze.
2. Labelling guide, written by the pilot lead before any scored output exists: the report's definition of a precondition; one predicate per independently checkable condition; rules for valid sub-conditions and for implicit and optional conditions; the feasibility rubric's three support levels; ten worked examples hand-written from calibration items. After calibration it is revised once, then frozen. The adjudicator, who did not write the prompt, reads and signs the rules for valid sub-conditions and for "partly supported" before the freeze, because those two rules decide the headline: raw gold matching gave 61.9% in the feasibility study before sub-conditions were accepted [VERIFIED: notes/gap-01-18, extraction results; INFERENCE: adviser review, F5].
3. Extraction, reserve included, in one batch on pinned model versions: Claude Sonnet 5.6 (reference), a mid-tier model of a second proprietary family, one open-weight model; three runs each, tools disabled, advisory text passed as untrusted data. Pipeline output is runs 1 and 2, differences adjudicated by a larger same-family model as in the feasibility pilot (the same model where none exists); run 3 serves agreement only.
4. Phase A, blind gold (week 3): each rater alone, without model output, records the advisory class and each condition (feature, polarity, required or optional, quoted span). The adjudicator settles differences, also without model output; gold v1 is hashed before phase B opens.
5. Phase B, verdicts (weeks 4 to 6): predicates from the three pipelines are pooled, merged only when identical in every field, shuffled and stripped of model identity. Each rater alone marks: support (supported, partly supported, unsupported); target-side precondition; polarity; match to gold v1 (matched, valid sub-condition, or new and supported, logged as gold v2); observable (correct, alternate, wrong, cannot judge); pattern (equivalent, broader, narrower, wrong); per advisory, whether the logic expression is right. A script checks quoted commands verbatim. Planted controls [INFERENCE: adviser review, F4; P5 and P8 use the same device]: before the shuffle the data engineer adds 40 planted predicates on scored advisories, excluded from every estimate: 20 whose observable is taken from another platform's command reference, 10 with inverted polarity and 10 stating a condition the advisory does not contain. Raters cannot tell them from pipeline output.
6. Rater rules: only the advisory and allow-listed vendor documentation; no web search on a CVE identifier; no AI assistant; no discussion of scored items; no results until labelling ends.
7. Agreement before adjudication: Cohen's kappa and Gwet's AC1 (kappa is unstable when 95% of items share one label) on advisory class, predicate correctness and wrong versus not-wrong observable. Rater sensitivity, computed on the planted controls before any estimate is opened: each rater's catch count out of the 20 wrong observables and out of the other 20.
8. Adjudication: an adjudicator who labelled nothing, did not write the prompt and cannot see model identity decides every disagreement. Registered scripts run once on locked labels, and again under each rater's own labels and under "error if either rater says error".

## Measures

Reported per model and stratum (vendor, random or screened, before or after cut-off). Bounds are Wilson 95% intervals on effective n (n over the observed design effect, floor 1.0); a bootstrap over advisories is reported beside them.

- Advisory level: precision and recall for "has an explicit required enabling condition"; strict precision, counting enabling predicates on optional-only or implicit advisories as false positives.
- Enabling predicates: precision (supported or partly supported, real precondition, right polarity); strict precision (partly supported counted as error); recall against gold v1 and v2; unsupported rate.
- All predicates: polarity-error rate; wrong-observable rate over judged predicates carrying a command or pattern, split by quoted and model-supplied command; cannot-judge share; share with a model-supplied command; logic accuracy.
- Run to run: class agreement; lenient predicate F1 with the feasibility matcher; strict agreement on condition, polarity, command and pattern.
- Provider dependence: paired differences between models. Rater minutes per item.
- Shown side by side in the first table of the results report [INFERENCE: adviser review, F5]: predicate precision on the go definition (supported or partly supported); strict precision; raw gold-match precision, with valid sub-conditions counted as unmatched; strict advisory precision; and every go-line measure on the randomly drawn half alone, since the cue-screened half selects advisories whose condition the vendor states in a field.

Expected reference yield: about 50 positive advisories, 150 enabling and 200 total predicates [INFERENCE: corpus B had 157 and 206]. 95% half-widths at design effect 1.5 [INFERENCE: Wilson at feasibility rates, computed]; the feasibility corpus B data show design effects of 1.16 for wrong observable, 1.06 for not-a-precondition and 2.4 for own command [VERIFIED: computed from analysis/gap18].

| Measure | Expected | Effective n | Half-width, points |
|---|---|---|---|
| Predicate precision | 94.8% | 100 | 4.6 |
| Wrong observable | 16% | 133 | 6.2 |
| Own command supplied (design effect 2.4) | 82% | 83 | 8.2 |
| Advisory recall | 98% | 50 | 5.1 |
| Predicate recall | 91% to 98% | 60 | 4.2 to 7.3 |
| Post-cut-off precision | 94.8% | 60 | 6.1 |

## Thresholds fixed in advance

Applied to the reference pipeline, pooled, on adjudicated labels [ASSUMPTION: values are design choices for sponsor signature].

**Go**, all of:

- predicate precision lower bound at least 85%, and point estimate at least 85% under each rater's own labels and on post-cut-off items;
- unsupported and polarity-error rates each at most 2% (3 of 150);
- wrong-observable upper bound at most 27%, point estimate at most 27% on post-cut-off items, cannot-judge at most 20%;
- advisory recall lower bound at least 80%; predicate recall lower bound at least 75% against gold v1;
- kappa at least 0.60 on binary advisory class and on wrong versus not-wrong observable.

Pass chances [INFERENCE: binomial at effective n, kappa lines excluded]: at the feasibility rates, 92% for precision, 84% for wrong observable and about 70% for all lines together; under 3% at a true precision of 85% or wrong-observable rate of 30%; 6% at a true unsupported rate of 5%.

Rater sensitivity [INFERENCE: adviser review, F4. ASSUMPTION: the counts are a design choice for sponsor signature]. The wrong-observable, unsupported and polarity lines count only if each rater flags at least 16 of the 20 planted wrong observables and at least 16 of the other 20 planted errors. A rater who truly catches 90% reaches 16 of 20 in 96% of runs; one who catches 60% does so in 5% [INFERENCE: binomial tail, computed for this review]. Below the count, the on-call third rater labels those fields under the same two-week contingency as for low kappa and must meet the same counts; majority labels then decide. If the third rater also misses, those lines are not measured, which reads as a missed go line. Without this control, a rater who marks "not wrong" by default under an 8-minute budget lowers the measured error rate and passes the go line.

Labels on a go [INFERENCE: adviser review, F5]. The go is recorded as "go on the lenient definition" if the point estimate of strict predicate precision is under 85% or of strict advisory precision is under 80% (the feasibility value was 78.1%), and as "go on the enriched sample" if the randomly drawn half alone misses a go line at the point estimate. P9 and the evidence pack carry the label. Whether either label should be a re-plan is a sponsor decision at signature.

**Extension, once.** If only bound lines (precision, wrong observable, recall) are missed and the point estimate is at least 88% (precision), at most 23% (wrong observable), at least 85% (advisory recall) or 80% (predicate recall), the remaining reserve is labelled the same way for both proprietary pipelines in weeks 8 to 9 and all lines are re-applied to the enlarged sample. Pass chances become 98%, 96% and about 89%, and stay under 4% at a true 85% precision or 27% wrong-observable rate.

**Re-plan** (a go line still missed, no stop line hit):

- Wrong observable, cannot-judge above 20%, or observable kappa under 0.40: the model stops proposing commands and patterns; observables come from quoted commands or the human-built per-feature knowledge base, and P1's review-time assumption is re-based.
- Precision, unsupported, polarity, or a pass that fails under one rater's labels: a second reviewer per predicate; the prompt is revised and re-tested.
- Recall: deterministic per-vendor field parsers run ahead of the model; re-test.
- Re-test: 100 fresh advisories, original and revised output pooled and blinded, same raters, guide and lines, about 25 person-days over four weeks [ASSUMPTION: estimate]; 50 advisories would pass the 85% line only at 48 of 50 effective predicates. A second miss on precision, unsupported or polarity is a stop.
- Post-cut-off line missed: planning uses the post-cut-off rates and the audit is repeated on later advisories at month 6. Under 40 post-cut-off items, the line is waived, the go is marked "contamination not assessed" and the month 6 audit still runs.
- Second family: a fallback only if it meets the precision, unsupported, polarity and recall lines; otherwise single-provider risk stays open. If it passes and the reference does not, it becomes the reference for the re-test. Model gaps under about 9 points are not resolvable.
- Open-weight model misses those lines: the self-hosted fallback claim leaves the plan.
- Kappa 0.40 to 0.60: a third rater labels that field (two weeks); majority labels decide.
- Whatever the result, implicit-basis predicates are tagged and kept out of enabling logic (strict advisory precision was 78.1%).

**Stop** (AI-drafted configuration predicates leave the month 12 scope; appliance findings stay version-only, labelled "exposure not evaluated"): predicate precision point estimate under 80% on the reference pipeline and on the second family (on the reference alone if the second was not run); or unsupported or polarity-error rate above 5% (8 of 150, lower bound 2.7%); or advisory-class kappa under 0.40, which voids the audit.

## Roles and effort

| Role | Person-days |
|---|---|
| Pilot lead (detection engineer) | 12 |
| Data engineer | 13 |
| Two raters | 34 |
| Adjudicator (senior detection engineer) | 5 |
| Counsel | 1 |

Total 65 person-days, about 42,000 to 54,000 USD at 640 to 830 USD per day [ASSUMPTION: estimates at the planning day rate]. Contingent: extension 14 person-days, third rater 10, re-test 25.

Rater hours [ASSUMPTION: to be checked in calibration]: calibration 16; phase A 40 (12 minutes per advisory per rater); phase B 112 to 144 (420 to 540 unique predicates, 8 minutes each per rater); strict run-to-run subsample 8; reconciliation 16. Total 192 to 224, cap 230: 31 to 37 person-days at gap-04's 1,600 productive hours per year, not 24. The 40 planted controls add about 11 rater hours (40 items, 8 minutes, two raters) and one data-engineer day; at the upper estimate the total is 235 hours, 5 above the cap, and the cut order in the next sentence applies to the excess [ASSUMPTION: adviser review, F4]. Above 8 minutes per predicate, observable and pattern verdicts are cut to a seeded half of advisories for the open-weight model, then the second family; never the reference pipeline.

Separation from P1 and P3: raters and adjudicator do no P1 or P3 work (P8's 300-item rating set in week 8 is allowed and is planned for these two raters unless the extension runs [VERIFIED: P8; integrated plan, conflict C11]); samples do not overlap; the tool logs P2 time per item, never reported as review time per check; P2 gold and verdicts stay closed to P1 staff until P1 timing ends and to P3 staff until P3 freezes its repaired arm.

## Non-people cost

Proprietary model calls under 100 USD (0.020 to 0.025 USD per advisory per run [VERIFIED: notes/gap-01-18]); open-weight inference 500 to 2,000 USD; open-source labelling tool. Total 1,000 to 3,000 USD [ASSUMPTION: list prices, a few GPU-days].

## Weeks and dependencies

Weeks 1 to 7; to week 9 with the extension or a third rater. Week 1: signature, guide, source-terms check, and frames and supply counts built from the CVE List only. Week 2: vendor-hosted text and cue screens, sample freeze, extraction, calibration. Week 3: phase A and gold v1. Weeks 4 to 6: phase B. Week 7: agreement, adjudication, scoring, decision.

Critical path: P7's week 1 quarantine; counsel's week 2 interim view (P7 question 5) before any collection or extraction, each week of delay moving every later step; the sponsor's model choice and accounts in week 1; raters from week 2. P1's and P3's drawn lists are needed before the freeze; if late, those pilots exclude P2's advisories instead. The order within week 2 is: counsel's interim view by day 2, P3's list by day 2, P1's list by day 3, the freeze on day 4, then extraction and calibration [INFERENCE: integrated plan, conflict C8].

## Legal and clean-room constraints

- Text only: no scanning, device, vendor image or exploit code, so the appliance EULA limits in gap-02 are not engaged [INFERENCE: no product is used].
- No Tenable, Qualys, Rapid7 or Greenbone content as input, reference or comparison [VERIFIED: note 14 clean-room rule 2]. CVE searches are barred because results can surface incumbent plugin pages [INFERENCE]. Raters who worked for an incumbent declare it and bring no incumbent material [VERIFIED: note 14 rule 8]. Notes 08 and 15 and their digests stay out of the workspace [VERIFIED: commercial review must-fix 6].
- CVE-record text (Palo Alto, Juniper, Arista, F5) is used under the CVE terms. Vendor-hosted text carries no reuse grant: Cisco and Fortinet CSAF, Citrix HTML, MSRC CVRF. Microsoft's API terms are unresolved; Citrix and Fortinet terms are not established [VERIFIED: note 14]. Counsel's interim view must cover collecting each and sending it to three model APIs. An uncleared source falls back to the vendor's CVE record (Citrix, Fortinet) or loses its quota (Cisco, Microsoft).
- In week 1 a person reads each source's robots.txt and terms page (dated, hashed); a source with an AI-mining reservation is excluded [VERIFIED: note 14 section 5].
- Providers: no-training terms confirmed per account before the first call; public advisory text only [VERIFIED: note 14 rule 9]. The open-weight model's licence must permit commercial evaluation [ASSUMPTION: model not chosen].
- Snapshots stay internal; no per-vendor results are published.

## Threats to validity

- Raters judge observables from documentation, not devices, so the wrong-observable rate is a floor; P3 measures device truth, on Cisco only.
- The sample is stratified and cue-enriched: pooled rates are not population rates, and vendor cells (half-widths of 11 to 14 points) are descriptive only. The month 12 appliance scope is Cisco, a cell of 15.
- No Linux or open-source server advisory is sampled, although that class is in general-availability scope; a go does not cover it.
- Phase B raters see model output; gold v1 limits anchoring. A condition missed by both raters and every model is invisible, so recall is an upper bound.
- Two raters can share a blind spot, and neither will know all eight platforms.
- The prompt was developed on the reference family. One open-weight model is one data point.
- Vendor boilerplate recurs, so post-cut-off sampling reduces contamination without removing it; that comparison is confounded with vendor.
- Logic accuracy has no feasibility baseline and no go line.

## Deliverables

Signed pre-registration; labelling guide; corpus manifest; raw model outputs; gold v1 and v2; both raters' labels, agreement statistics and the adjudication log; results report with the decision; the adjudicated gold set as a regression set; measured error rates for the cost model.

## Inputs needed from the sponsor

- Two raters with network-device and Windows administration experience, not on P1 or P3, about 17 days each in weeks 2 to 7; a third on call for weeks 8 to 9; whether contractors under NDA are acceptable.
- The second model family and the open-weight model, with accounts under no-training terms, in week 1.
- Counsel's interim view on Cisco, Fortinet, Citrix and Microsoft text by week 2.
- Signature on the thresholds and the extension rule in week 1; a named decision owner; confirmation of the 12-week envelope and of 65 person-days plus contingency.
