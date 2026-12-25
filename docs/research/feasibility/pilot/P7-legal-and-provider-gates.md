# P7: Legal and model-provider gates: written positions

Planning document, not legal advice. Only counsel's signed memos and written vendor or provider decisions are positions.

## Question

By week 12, can the plan hold written positions on the 15 legal and provider questions below, and what changes where an answer is negative or absent?

## Why it gates the plan (with the evidence from the notes)

- Three of five launch platforms lack cleared data: Windows, Ubuntu and Debian [VERIFIED: REPORT.md].
- Microsoft's API terms bar building databases from API data; their reach over the keyless MSRC endpoints is unclear [VERIFIED: note 14].
- Palo Alto, Fortinet, F5 and Ivanti licences carry competitive-use clauses; F5's and SonicWall's also restrict vulnerability scanning; Cisco's general terms carry no competitive-use or benchmarking clause, but CML images are licensed only inside CML [VERIFIED: gap-02-19; Appendix D.4].
- The study sent scripted queries to tenable.com, whose site terms bar automated gathering [VERIFIED: REPORT.md].
- Anthropic's Cyber Verification Program is internal use by default. Each customer-facing product needs its own approval, sought after internal approval on a form that cannot be edited or withdrawn; the review target is about one week [VERIFIED: note 13; https://support.claude.com/en/articles/14604842-cyber-verification-program, fetched 2026-12-24].

## Sample and selection

**Questions.** 15 items from notes 13, 14, gap-02-19 and the three reviews' must-fix lists: a census of what the month 3 and month 6 gates depend on, so counts carry no sampling error. Deferred to the plan-change list with owners: CIS Product Vendor terms, "Nessus compatible" wording, model re-implementation of GPL checks, DISA STIG vendor copyright, hosted-console processor terms, scanning-law reform [VERIFIED: note 14]. Gates, weeks and fallbacks are design choices [INFERENCE: from those notes].

**Answer classes, set in counsel's engagement letter.** Each memo ends with counsel's own choice: clear (the described use may proceed), conditional (only on numbered conditions) or negative. No choice, or no signed memo by week 10, is "none"; the legal lead never infers a class. A conditional answer counts toward go only if each condition has an owner, a plan item dated before the gate, a checkable artefact and the sponsor's signature, and none needs third-party consent not yet held; otherwise it counts as negative. A written vendor refusal makes the row negative unless counsel reaffirms in writing.

Reading a memo [INFERENCE: adviser review, F16]. Each memo ends with a register entry that counsel signs: the class, one sentence on the use covered, who may rely on it, and the numbered conditions. P9's two mappers, not the legal lead, apply the condition test from that entry and check that the stated use covers the plan as measured, which is commercial distribution to customers and not internal evaluation. The memo itself stays with counsel and the legal lead [ASSUMPTION: privilege handling is for counsel to confirm]. A condition that a non-lawyer cannot check against an artefact ("consistent with the terms", "subject to vendor consent", "reasonable use"), or an entry whose stated use is narrower than the plan, counts as negative. The register marks each row counsel-only or vendor-confirmed, and the evidence pack shows the count of each.

**Document pack.** D1 per-source sheet (endpoint, fields taken, what ships, terms with date and hash). D2 pack design. D3 appliance EULAs, programme guides, lab plan. D4 scripted-query log; inventory of files with incumbent-derived material (custodian and legal lead only). D5 clean-room policy, two-team procedure. D6 intake form, customer terms, verdict definitions. D7 authoring-service description as the provider's form asks (who operates the model, what customers receive, any release without staff review). D8 product description (cryptography, probes, update service, markets). All are written from signed protocols; none waits for pilot output.

|#|Question|Gates|Docs|Ask|Owner|Due week (counsel; other)|Fallback|
|---|---|---|---|---|---|---|---|
|1|Do Microsoft's API terms reach the keyless MSRC endpoints and the offline update catalogue? May fixed-build facts ship commercially?|P4 ingestion; month 6 Windows rows|D1|Counsel, then Microsoft|Data|4; 10|CVE-record build ranges only; Windows leaves month 6|
|2|Do separate, unencrypted Ubuntu and Alpine files keep the proprietary database outside CC BY-SA 4.0 share-alike? Does section 4(b) reach a US maker?|Pack schema; month 6 Linux rows|D1, D2|Counsel|Data|4|Publish that dataset openly; else both leave month 6|
|3|May Debian tracker data, which has no licence file, be redistributed?|P4; month 6 Debian rows (P5 uses no tracker data)|D1|Counsel, then Debian|Data|6; 10|Facts and links from Debian website pages|
|4|May fixed-version facts from Cisco, Oracle and Amazon advisories, and EPSS, EUVD and VulnCheck data, ship commercially? Does the Cisco API License bar openVuln use?|Source allowlist|D1|Counsel, then vendors|Data|6; 10|CVE records and open CSAF only; unanswered sources leave scope|
|5|Which sources bar scripted collection or reserve text mining? May their text go to a third-party model?|P2 corpus; P1 allowlist|D1|Counsel|Legal|4|CVE records and CSAF only; humans read reserved sources|
|6|Is a scanner a "competitive security product" under the Palo Alto, Fortinet, F5 and Ivanti clauses, or caught by Check Point 2.3(viii)? Which clauses bar publishing results or scanning the product, including by our customers?|Appliance lab; P6 samples beyond Cisco|D3|Counsel|Lab|6|Those vendors stay advisory-derived|
|7|Cisco first: may CML images, trials and owned devices validate checks, may recorded output be kept as fixtures, and how are old builds licensed? Then partner applications to Palo Alto, Fortinet, F5, Ivanti: what rights do they grant?|P3 lab and collector cost|D3|Counsel, then vendors|Lab|5; applications 8|Replay only on configurations partners release in writing|
|8|What exposure do the scripted tenable.com queries create, and must derived figures and files be deleted or held? Is a sponsor list price equal to the economics note's 30 USD example independent of the vendor and marketplace price pages that example was read from?|Every pilot's start; parity claims; P6 price ladder (first used in week 6)|D4|Counsel|Legal|3|Strip derived figures, archive under counsel, never repeat; the sponsor sets a list price without reference to the report's band and P6 rebuilds its ladder around it before week 6|
|9|Is note 14's nine-rule clean-room policy sufficient, with a two-team split for importing incumbent scan files?|P1 authoring environment; import feature|D5|Counsel|Security|4|No import feature|
|10|In what form may false-positive and miss reports come from customers who also run an incumbent?|P6 intake; P3 partner files|D6|Counsel|Product|3|Estate facts and CVE identifiers only|
|11|Customer terms: target-authorisation warranty, accuracy disclaimer, liability cap for priority-lowering verdicts.|P5, P6 agreements|D6|Counsel|Product|2 pilot; 8 full|Annotate only; nothing lowers priority|
|12|What human contribution and record make an AI-assisted check protectable?|P1 provenance fields|D7|Counsel|AI|6|Human reviewer of record on every item|
|13|Which ECCN applies? Is a formal classification worthwhile?|Delivery abroad (P6)|D8|Counsel|Security|8|Home-country partners; no exploit-validation module|
|14|Default class or Class I under the Cyber Resilience Act? Do design-partner releases place the product on the market?|EU partners; P8 notification step|D8|Counsel|Security|7|Plan for Class I; no EU release before Article 14 reporting works|
|15|To each provider (Anthropic, OpenAI, any third), through its programme's application route: is a central authoring service whose output ships in a commercial product approved, and as a managed service or a constrained product? What retention and no-training terms apply? Is any unreviewed release lane permitted?|Authoring architecture; go decision|D7|Provider, after counsel reads the form|AI|internal tier 2; offering 4; decision 8|Internal use only; staff review of every item; no exploit reproduction|

**Source register.** One row per terms document. Note 14's licence matrix has 42 non-incumbent rows [VERIFIED: note 14 section 2, counted]; splitting rows that group several publishers gives about 54 [INFERENCE: my count]. Appendix D.4 adds ten appliance agreements [VERIFIED: Appendix D]. Model agents built both tables [VERIFIED: REPORT.md]. Every row is read; none is sampled.

## Method, step by step

0. Before week 1. The sponsor signs the thresholds, names a legal lead and a custodian who will never author content, and engages counsel (licensing, EU, export) on a letter carrying the answer classes and due weeks. Each week of delay moves counsel's due weeks by one; weeks 10 and 12 stay.
1. Week 1. The custodian moves notes 08 and 15, their digests, scratch copies and the scripted-query logs to a store only the legal lead and counsel can open, hashes them and deletes nothing (tier 1), then lists the planning papers that repeat their figures (tier 2), which stay out of authoring environments and agent context until counsel rules. Note 14's nine rules become interim policy. Until a question is answered, its fallback is the working rule.
2. Weeks 1 to 2. Owners write D1 to D8. The account owner applies for each provider's internal-use tier. Counsel gives interim written views on internal pilot use by day 2 of week 2, so that P1's dry run and P2's extraction keep three working days of that week. The views also cover the lab licence bases that P1 and P4 list and that have no question number here: open-source and freely redistributable images, licence-included cloud Windows Server and RHEL instances, Windows client seats and ESU [INFERENCE: integrated plan, conflict C9].
3. Weeks 1 to 5. The legal lead strips the register to source name and URL. Two human raters, who own no question and have not read the study's licence tables, open each terms page by hand, save and hash it, and code it alone with a codebook frozen after calibration on six outside documents: licence class (note 14's Green, Amber or Red, or terms not found), redistribution, scripted-collection bar, AI-mining reservation; for appliance agreements, competitive-use clause, results bar, scanning bar. No model reads or pre-fills. Rows that P1, P2 and P4 use come first. The legal lead adjudicates every disagreement and "not found"; counsel rules where the legal lead cannot.
4. Weeks 3 to 8. Counsel answers each question in a signed memo.
5. Week 4. After the legal lead and counsel read D7 and the provider's partner addendum, the account owner registers the offering. The provider's decision email is the position. D7 describes the build as the sponsor has stated it: an agent that researches CVEs and writes detection JSON, a GitHub repository that receives it, and an application that pulls from that repository [ASSUMPTION: build plan as recorded in the integrated plan, section 10; to be confirmed]. It says in terms whether any item can reach a customer without a staff reviewer of record. In week 11 the security lead compares D7 with the parallel build's pipeline as it then runs; a material difference makes question 15 "none" until the provider approves a corrected description [INFERENCE: adviser review, F17; an approval covers the offering as described].
6. Vendor requests go out only where counsel's memo says to ask; a recorded refusal may weaken the position [INFERENCE: negotiating judgement].
7. Before the first authoring run (P1's dry run and P2's extraction, both in week 2) and in week 11, the security lead, not the custodian, searches every environment P1, P2, P3 and P8 list (file stores, repositories, retrieval indexes, agent mounts) for tier 1 and 2 items by hash, file name and a custodian-set phrase list, reporting paths and counts only. P3 is on the list because its analyst drafts arm R0 with a model in weeks 2 to 3 [VERIFIED: P3; integrated plan, conflict C9].
8. Week 10: unanswered questions become "none" and their fallbacks enter the plan. Week 11: the legal lead issues the position register and plan-change list; the sponsor signs. The register as it stands on day 2 of week 12 is the one P9 maps; an answer that arrives later re-classes its row for the week 16 decision [VERIFIED: P9; integrated plan, conflict C4].

## Measures

- Positions received out of 15, by week; class per question.
- Rows adjudicated; raw agreement and Cohen's kappa with a bootstrap 95% interval on licence class (source rows); raw agreement and Gwet's AC1 only for the yes or no codes and the ten agreements.
- Permissive errors: rows the study classed Green that adjudication makes Amber or Red.
- Quarantined items found per audit; fallbacks adopted and the gate each moves.

What 54 rows support [INFERENCE: 20,000-draw simulation and Wilson intervals, run for this review]: at a true kappa of 0.80 the observed value ranges from 0.64 to 0.94 and reaches 0.80 half the time, so a 0.80 pass mark is a coin toss; a half-width under 0.07 needs about 250 rows. A 0.70 mark passes 90% of the time at a true 0.80 and 13% at 0.60. For ten agreements, or a code present in 7% of rows, kappa spans 0.2 (or 0.0) to 1.0, so no threshold is set there. Zero permissive errors in about 20 Green rows still leaves a 16% upper bound.

## Thresholds fixed in advance (go, re-plan and what changes, stop)

Signed by the sponsor before week 1; later changes are logged as deviations. Set A, needed for the month 3 decision: questions 1, 2, 3, 8, 9, 10, 11, 15.

**Go**, all true at week 12:
- Every Set A row other than 15 is clear, or conditional with every condition counted as defined above.
- Question 15: at least one provider's written programme decision approves the offering as D7 describes it, and the week 11 comparison found D7 to match the build.
- The week 11 audit finds 0 quarantined items, and any earlier finding was closed by a clean re-audit.
- The register has 0 unadjudicated rows, and every permissive error is off the source allowlist.

**Re-plan.** Any result that is neither go nor stop is re-plan. Each non-clear row needs an adopted fallback signed by the sponsor; without one, the gate it feeds stays shut.
- Any question negative or none: adopt its row's fallback and gate change; outside Set A this does not block go. A "none" row is re-classed when its answer arrives.
- Question 15 undecided at week 12: authoring stays internal with staff review of every item, and nothing model-authored reaches a customer before written approval. Only one provider approves: drop the two-provider claim. Unreviewed lane refused: remove any auto-release lane.
- Question 9 negative on the policy itself: counsel's amended rules replace it before authoring continues.
- Kappa below 0.70: the legal lead re-reads every row both raters coded Green before go, and each new source needs two readers. At 0.70 or above, one trained reader plus legal-lead sign-off is enough for new sources.
- Two or more permissive errors: every licence statement in Appendix A that the plan relies on is re-read by two humans before use.
- An audit finds an item: that environment pauses until the item is removed, counsel is told and a re-audit is clean.

**Stop**:
- No counsel engaged by the end of week 3: P7 cannot deliver. Every row is "none", all fallbacks apply, and the month 3 decision cannot be go.
- Question 8: counsel advises that quarantine, deletion or re-derivation cannot cure the exposure. All authoring pauses and go is withheld until counsel signs that remediation is complete.
- Question 15: every provider applied to refuses in writing. Drop AI-authored content; re-cost human authoring or stop.
- Questions 1 to 3 negative and the sponsor rejects every fallback: launch data shrinks to the RHEL family and SUSE; re-scope or stop.

## Roles and effort (person-days by role)

Legal lead 30; first rater 14; second rater 12; custodian 3; data-plane lead 6; AI lead 5; lab lead 5; product lead 6; security lead 7; sponsor 2. Total 90 (1.5 full-time equivalents), 58,000 to 75,000 USD at 640 to 830 USD per day [ASSUMPTION: my estimate]. Rating basis: 54 rows at one hour and ten agreements at three hours, 84 hours per rater, plus calibration; the first rater also drafts the codebook [ASSUMPTION: no benchmark].

## Non-people cost

Outside counsel: 140 to 200 hours at 500 to 900 USD, 70,000 to 180,000 USD [ASSUMPTION: no rate in the notes]. Counsel time listed in P1, P2, P5, P6 and P8 is separate and should sit in the same engagement [INFERENCE: sibling protocols]. Palo Alto's programme gives evaluation licences at no charge but requires TSANet membership; other programme fees are unknown [VERIFIED: gap-02-19].

## Weeks and dependencies

Weeks 1 to 12, after the pre-kickoff step, which sits on every pilot's critical path. The Gates column shows what each answer blocks. Order of the early items [INFERENCE: from sibling protocols]:

- Week 1: quarantine and interim rules precede every pilot. D1 and D3 use the protocols and lists P4 and P3 sign in weeks 1 to 2; D7 uses P1 and P8.
- Week 2: counsel's interim views (questions 1, 3, 4, 5; providers' published terms) precede P1 drafting, P2 extraction, P4's MSRC ingestion and P5 exports. If late, those steps slip day for day or use only rows both raters coded Green.
- Question 11's pilot agreement (week 2) and question 10 (week 3) precede P5 and P6 partner data; question 7 (week 5) precedes P3's Cisco lab.
- Question 15's approval is needed for go and before any customer receives model-authored content, not to start P1; nothing P1 produces ships.

Palo Alto's programme needs two requesting customers [VERIFIED: gap-02-19], which P6 supplies; its reply is not a week 12 condition.

## Legal and clean-room constraints

- P7 staff do not open notes 08 or 15 or their digests and send no request to any incumbent site; counsel obtains incumbent terms itself. Only the custodian and legal lead handle tier 1; nothing is deleted or edited before counsel advises [INFERENCE: preservation practice].
- No incumbent plugin, feed or scan output goes to vendors or providers or serves as a comparison; counsel receives D4 only to assess exposure.
- No scanning or probing; no customer data in any request. Terms pages are opened by hand, never by script (Palo Alto and Apple bar bots [VERIFIED: note 14]); no terms text goes to a model.
- No vendor request, provider registration or partner signature before counsel's review.
- Until counsel rules on tier 2, no threshold or customer-facing text cites a figure derived from the tenable.com collection.

## Threats to validity

- An opinion is not a grant; a vendor may still object, so both are recorded.
- Week 10 turns silence into fallback, biasing scope downward.
- Hedged memos may cluster in "conditional"; the condition test is the only guard.
- Register figures describe today's sources only; 54 rows cannot separate a kappa of 0.80 from 0.70.
- The legal lead has seen the study's matrix and may anchor when adjudicating.
- A provider approval covers the offering as described; a changed design may need a new one [INFERENCE: per-offering approval].
- Counsel turnaround and effort figures have no benchmark.

## Deliverables

Position register; counsel memos and interim views; stripped register, codebook, both raters' codes and the adjudicated register with agreement figures; quarantine inventory (tiers 1 and 2) and audit records; clean-room policy and two-team procedure; intake form; design-partner agreement; draft customer terms; provider decisions and vendor correspondence; plan-change list, including the deferred items.

## Inputs needed from the sponsor

Before week 1: counsel engaged on the classes and due weeks; a legal lead; a custodian; signed thresholds. Also: jurisdiction and target markets, including the EU; counsel budget; the company officer who signs provider and partner forms, and the organisation account that applies; provider accounts held; whether the repository that carries detection content is private, since a public one is distribution under questions 1 to 4 and 15 [INFERENCE: sponsor's stated build plan]; whether incumbent scan-file import is wanted; staff who worked for an incumbent; the study's session logs; acceptance of the week 10 rule and the 12-week envelope [ASSUMPTION: task envelope].
