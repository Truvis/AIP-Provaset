# Red-team review: commercial, legal and economics lens

Reviewer stance: sceptical investor and general counsel in one seat. Date: 2026-12-24 UTC. This is an engineering and commercial review, not legal advice; every legal point below needs counsel before the company relies on it.

Proposals reviewed in full: `design/proposal-A-parity-first.md`, `design/proposal-B-differentiation-first.md`, `design/proposal-C-trust-first.md`.

**Citation key.** N01 to N17 are `notes/NN-*.md`; G01 to G06 are `notes/gap-01-18-*.md` to `notes/gap-06-23-*.md`. Where a note body and its Verification log differ, the Verification log is used. U-numbers are URLs recorded in the cited note and listed at the end. Anything that is my own arithmetic, reading or forecast is tagged [INFERENCE: basis], [ASSUMPTION: basis] or [SPECULATION].

## 0. Verdict

| Proposal | Score (1 to 10) | One-line verdict |
|---|---|---|
| A, parity first | 6 | The only plan that lands a saleable general scanner at month 12, but it gives a buyer no reason to switch except price, and it never says what the price is. |
| C, trust first | 5.5 | The right supply chain and the lowest legal exposure, wrapped around an unpriced cost premium, a schedule faster than the economics note supports, and a target segment whose entry gates it does not schedule. |
| B, differentiation first | 4.5 | The only real product thesis, placed where the evidence is thinnest: about one exploited CVE in five, needing credentials most scans lack, on vendors whose licence terms block validation. |

None of the three is fundable as written. The common reason is in section 1: all three present an R&D budget as if it were the company's capital need, and none contains a single piece of buyer evidence.

Comparison on the yardstick all three accept (KEV by ID at month 12):

| | KEV entries covered at month 12 | Share of all 1,867 KEV entries | Basis |
|---|---|---|---|
| Tenable, Nessus sensor | 135 of 150 sampled | 90% | N15, measured sample [U24] |
| A | 80% of "applicable KEV"; denominator not defined | 64% to 78% | [INFERENCE: 80% of A's 1,483 full-scope entries, or of G04's 1,820 applicable entries] |
| C | 80% of the four GA classes (1,278 entries) | 55% | [INFERENCE: 0.8 x 1,278 / 1,867, C's own scope table] |
| B | "roughly 30% of KEV by ID" | 30% | B section 2, its own inference |

## 1. Findings that apply to all three proposals

### 1.1 The budget is an R&D budget, not a company budget

All three adopt G04's envelope: about 20, 32 and 39 FTE across three phases, 65 FTE-years, USD 12M to 16M over 24 months. G04's staffing table has eight rows: feeds, engine, detection research, AI pipeline, lab and SRE, security, legal, and product platform with product and support. It has no sales, marketing, customer success, finance or general management row (G04 section 4). The verifier adds that the FTE numbers are judgement with no external benchmark for five of the eight rows, and that the timeline is "a forecast with no checkable source" (G04 Verification log).

- The filed incumbent ratios in the same note are 1,262 R&D staff out of 2,625 at Qualys and 888 out of 2,613 at Rapid7 (G04, 10-K quotations) [U2] [U3]. That is 1.1 to 1.9 non-R&D heads per R&D head. A 39-person R&D organisation at those ratios is a company of roughly 80 to 115 people [INFERENCE: ratio applied to G04's 39 FTE; an early-stage company runs leaner, but not at zero].
- G04's own headcount verdict says fifty or more R&D staff are needed if CIS-certified content, an agent on every endpoint and an enterprise platform are built at the same time. All three proposals take on two of those three, an agent and an enterprise console, by month 12.
- G04 puts sustaining revenue at USD 13M to 17M at a 50% R&D ratio, which is 650 to 850 customers at USD 20k, or 430,000 to 560,000 assets at USD 30. For scale it notes Intruder reports over 3,000 customers after eleven years and runs on licensed and open-source engines, not its own content [U7]; Greenbone, a 138-person vendor with its own feed, reports over 1,000 customers (G04).
- No proposal states a price, a customer count by month, a revenue ramp, a total raise or a runway. The word "sales" does not occur in any of the three documents (my text search). With GA at month 12, recurring revenue at month 24 will be a fraction of the USD 13M needed [SPECULATION: no sales-cycle data in the notes], so the real capital need is well above USD 12M to 16M.
- All three assume about 20 FTE from month 0. G04 gives phase averages, not a hiring curve. A standing start cannot average 20 specialised hires over its first six months [INFERENCE: G04 table read as averages]. The slip lands on the front of the schedule, where the pilots are.

### 1.2 There is no demand-side evidence anywhere in the research

The notes are supply-side. Analyst criteria and practitioner reviews were paywalled or blocked (G03 open question 5). No public telemetry exists for credentialed scanning of network devices (G03) [U22]. What default buyers accept for "vulnerable build, feature disabled" is an open question (N09). A's premise that buyers count KEV coverage and speed first, B's premise that buyers will supply device configuration, and C's premise that regulated buyers will pay for auditability are all unsupported by any buyer data. Each proposal bets the company on a different untested sentence.

### 1.3 The same legal preconditions are open in every plan

| Item | Status in the notes | Exposure |
|---|---|---|
| Microsoft MSRC data | Microsoft API terms prohibit building databases from, and redistributing, API data; whether they reach the keyless MSRC endpoints is unresolved (N14) [U8] | Microsoft is the largest KEV vendor at 396 entries (N17) and 360 of the 637 generator-covered entries (G04). All three make MSRC CVRF the Windows primary. |
| Vendor site terms | Palo Alto site content is for "personal and non-commercial internal use" with no bots or scripts in its community terms; Apple bars robots and commercial use (N14) [U9] | All three list the Palo Alto advisory JSON as a primary source. N14's instruction is to prefer the vendor's CVE record, which falls under the CVE terms. A Green path exists and none of the three takes it. |
| Share-alike data | Ubuntu and Alpine are CC BY-SA 4.0; whether a separate-file design avoids share-alike on the whole database is "needs counsel" (N14) | All three depend on the separate-file workaround before counsel has seen it. |
| Text and data mining | Siemens reserves AI text mining in prose; EU Directive 2019/790 Article 4 lets rightholders reserve (N14) [U38] [U39] | Only C excludes Siemens text. No proposal plans a per-source register of AI-mining reservations for the other vendors whose advisories go to a third-party model. |
| Appliance lab use | Palo Alto bars use of products or outputs to "validate ... any competitive security product"; Fortinet, F5 and Ivanti have competitive-use clauses; Cisco's terms have neither (G02) [U14] [U16] | 272 of 1,867 KEV entries (14.6%) and 72 of the 383 added in 2026 (18.8%) sit with the eleven appliance vendors (G02). |
| Cisco lab images | CML images are "only licensed for use within Cisco Modeling Labs"; the free ISO contains ASAv but not Catalyst 8000V or FTDv; CML ships versions Cisco chooses; old builds need a service contract (G02) [U17] | Every proposal calls Cisco the low-risk start. None budgets entitlements or shows that vulnerable IOS XE builds can be obtained. G04's USD 50k to 200k per year for appliance licences is tagged SPECULATION there. |
| EU Cyber Resilience Act | Reporting duty since 2026-09-11; full application 2027-12-11 with secure update distribution, a support period of at least five years, SBOM and conformity assessment; N14 reads the signed content channel and the vendor-run content service as inside that scope (an inference there) [U21] | A month-12 GA on a January 2027 start lands just after full application [INFERENCE: C's stated start date]. A does not mention the CRA. B lists it as a risk only. C plans for it but does not cost the five-year support period. |
| Our own content | The US Copyright Office requires human authorship; N14 says to keep a human in the authoring record "to support copyright in the feed" | No proposal discusses how the feed, its main asset, is protected. Auto-released content has no human author of record. Share-alike files cannot be encrypted. |
| Suppressing verdicts | Tenable's agreement disclaims error-free results (N08) [U10] | A product that says "Not exposed" takes on a risk the incumbents avoid by reporting every version match. The notes contain nothing on liability caps or insurance, so this is [INFERENCE: my reading], but no proposal raises it. |

### 1.4 The parity baseline cannot be re-measured lawfully, and the research trail needs quarantine

- Tenable's site terms bar "data mining, robots, or similar data gathering and extraction tools", and N08's verifier records that the Nessus counts rest on about 1,200 scripted queries and "must not be repeated or productised without legal sign-off" (N08) [U11]. The numbers every proposal uses as the bar (93.1% local, 74.4% generated, 135 of 150 KEV, median 2 days) come from scripted use of the same tenable.com endpoints [INFERENCE: N15's lookups cite the same plugin search endpoint, and N15 lists its lawful use at scale as an open question]. The bar is a single frozen sample.
- N08 also read mirrored Nessus plugin source on a third-party site to establish that Cisco plugins call a shared workaround library [U26]. B cites that page directly as evidence. N14's clean-room rule 2 is "no ... plugin dumps or plugin-page scrapes on authoring systems or in agent tools". The research notes themselves now contain incumbent-derived material and must be kept out of the authoring pipeline's context [INFERENCE: N14 rule 2 applied to our own notes].
- B and C promise a "similarity screen against excluded corpora". N14 rule 6 limits screening to "held Amber and copyleft corpora". Incumbent content cannot be held at all under rule 2, so model memorisation of incumbent plugin text cannot be screened for. N14 itself says "we never prompted with it" is not sufficient proof. This residual risk is unmanaged in all three.
- A and B add `.nessus` import. N14 rule 3 requires a two-team split for interoperability work and warns that "Nessus compatible" as a headline risks implying endorsement. Neither proposal mentions the split.

### 1.5 Model-provider gates are a dependency none has cleared

- Anthropic's Cyber Verification Program is internal-use by default; each customer-facing service or product "needs its own approval"; data retention is required for everyone enrolled; serving customers without approval is grounds for removal (N13) [U12]. Whether a central pipeline feeding a commercial feed is internal use, a managed service or a constrained product "is not stated and must be asked" (N13).
- The managed-service category is defined as one where the "customer receives only finished deliverables reviewed by your staff". Any lane that ships model-authored content without staff review may fall outside it [INFERENCE: reading of the programme text quoted in N13]. B auto-releases additive predicates from launch. A and C defer auto-release.
- OpenAI's default model refuses to build a proof of concept for a published CVE without Trusted Access (N13) [U13]. "Two providers qualified" is a plan in all three; G01's pilot used Claude models only, so cross-family quality is unmeasured.
- A and C say enrichment "stays runnable on a self-hosted open-weight model". In N13 that is an added recommendation tagged INFERENCE. No open-weight model was tested on predicate extraction, and G01 shows the small proprietary model falling to F1 0.73 to 0.79 with 7% misquoted evidence.
- Tenable uses the same provider (N08) [U23]. "We use AI" is not a differentiator, and a single provider's policy decision can stall both pipelines or only ours.

### 1.6 None of the three wins the uncredentialed scan

Tenable says customers run unauthenticated scans 20 times more often than authenticated ones (G03) [U22].

- Remote reach: MIT-licensed Nuclei templates cover 624 of 1,867 KEV entries, 33.4% (N15). Tenable has a remotely usable check for about 75 of 150 sampled entries [INFERENCE: 138 covered less 63 with no remotely usable check, N15 Verification log]. A and B seed their remote lane from Nuclei; C converts the templates and defers binary-protocol checks.
- Fingerprints: Recog has 994 distinct service products against 7,752 product strings in Nmap's data (G06) [U34]. All three buy Nmap OEM, which is cheap (USD 59,980 plus USD 17,980 a year at the small tier, G04) [U6] and non-exclusive, so it is not an asset.
- Configuration predicates need credentialed facts. Without credentials B's output is "Unknown" or a remote-positive, and only 13.9% of KEV-class preconditions are vantage-point observations (G01). That is under 3% of KEV-class CVEs [INFERENCE: 19.1% x 13.9%, treating the precondition-level share as a CVE-level share].
- The counterweight no proposal uses: credentialed scanning is being mandated in the regulated segments. PCI DSS 11.3.1.2 has required authenticated internal scans since 2025-03-31; FedRAMP keeps RA-05 (05) Privileged Access; DISA's 2026 requirement sheet lists authenticated network-device scans as a Critical item (G03) [U27]. SANS 2020 found 91.7% of organisations do some authenticated server scanning (G03), so C's "most buyers scan without credentials" misstates the evidence: most scans, not most buyers.

### 1.7 The moat is thin in all three

N15 names the incumbents' durable assets as "fingerprint libraries, advisory generators and customer telemetry, not check count". All three buy fingerprints, build generators that three or four core engineers maintain as open source elsewhere (G04), and decline customer telemetry by default. The one asset that is costly to copy is the per-feature knowledge base and a labelled configuration corpus (G01), and Tenable already has a Cisco predicate library, an AI pipeline with an unreviewed lane, and customer scan metadata feeding its research (N08, N13) [U23]. Qualys already ships an opt-in filter for QIDs "not exploitable due to configuration" (N09) [U25]. Fast follow is a matter of incumbent priority, not capability [INFERENCE].

## 2. Proposal A, parity first: 6 out of 10

### Strongest elements

1. It aims at the one bar the research shows is finite and measurable: KEV by ID and time to coverage, with breadth produced by generators as the incumbent does (N08, N15).
2. AI is kept away from version ranges, and every model-authored lane requires human approval until at least month 18. That is the cheapest posture to defend to a model provider and to a customer (N13).
3. Predicates are sequenced by legal risk: Linux and Windows first, Cisco at month 15, the EULA-restricted vendors last and annotate-only without agreements (G02).
4. It is the only proposal with a cumulative cost per gate and it reproduces from G04 (10, 26, 45.5 and 65 FTE-years at USD 166k to 215k).
5. It names Microsoft as the largest single legal exposure and offers a fallback through CVE-terms records.
6. It states that parity with Nessus cannot be measured by us and that the 1 to 3 hour review figure is an assumption, and it puts a 50-entry pilot before the plan is fixed.

### Fatal or serious flaws

1. **No reason to buy at GA.** At month 12 it is a version matcher with 64% to 78% of KEV by ID against 90% measured for Nessus, thinner remote checks, and a three-state schema whose content arrives later. The market's price band is about USD 16 to 56 per asset per year [U5] and Microsoft sells MDVM at USD 2 per user per month (G03). A competes on price by default and never states one.
2. **Widest scope on the same headcount.** G04 defines its month 9 to 12 gate on Linux and Windows hosts plus top-10 KEV vendor devices. A adds enterprise applications, macOS, hypervisors, JAR inventory, firmware fingerprints, an agent, and a console with RBAC, vaults and `.nessus` import, all inside G04's 32 FTE.
3. **Capital need understated** (section 1.1). The roadmap's "USD 10.8M to 14.0M" at month 24 is people cost for R&D only.
4. **Microsoft dependence is Amber and the fallback is weaker than presented.** CNA records lack the supersedence chain that N06 calls the primary method alongside build comparison [INFERENCE: N06 locates Supercedence in the CVRF data, not in the CVE record], and G05's verifier says the 92.7% figure shows consistency between two renderings by the same vendor, not verified correctness.
5. **No EU CRA plan at all**, although GA lands at or just after full application.
6. **Month 15 Cisco wave assumes lab access that is not established** (section 1.3).
7. **The denominator of the headline metric is undefined.** "95% of applicable KEV in declared scope" can mean 75% or 93% of all KEV depending on the denominator [INFERENCE: 0.95 x 1,483 or 0.95 x 1,820 over 1,867]. A buyer and a regulator will both read the larger number.
8. **A public 100% promise per vendor stream** is an invitation to a misrepresentation claim when source data is this fragile: Cisco's CVE-record enumerations differ from its own CSAF in 72% of comparable CVEs (G05), and Red Hat's two VEX feeds disagree (N05) [INFERENCE on the legal consequence].
9. **Evidence returned with a false-positive report** (opt-in) may itself be barred for vendors whose terms restrict use of product outputs to enhance a competitive product (G02) [INFERENCE].
10. **Deferral cedes the differentiator.** Tenable already ships AI-drafted configuration coverage (N08).

### Claims the notes do not support

1. "A buyer comparing us with Nessus counts exploited-vulnerability coverage and speed first." No buyer evidence exists in the notes (G03 open question 5). N15 proposes KEV as a defensible metric; it does not observe buyers using it.
2. Licence status "Green" for the prioritisation row that includes VulnCheck KEV and EU KEV. N14 rates EUVD Amber (no EUVD-specific licence), and N03 leaves VulnCheck's terms for redistribution to on-premises scanners as an open question.
3. "Enrichment stays runnable on a self-hosted open-weight model (N13)." Untested recommendation (section 1.5).
4. "Tier 0 at advisory parity" at month 12 including Windows. G04's verifier says the Windows part of the 4 to 8 engineer-year estimate is extrapolation, because neither reference pipeline has an MSRC source.
5. The MSRC fallback as an adequate substitute (flaw 4).
6. "Local checks need no exploit development" is tagged, but lane A also authors KEV-class remote probes, and the proposal is silent on provider gating for those. G02's hands-on evidence is ten Linux fixtures.
7. Month-12 breadth within 32 FTE (flaw 2): not supported by G04, which the proposal cites for the headcount.
8. "What we can promise at 100%: every advisory for a declared product" (flaw 8).

## 3. Proposal B, differentiation first: 4.5 out of 10

### Strongest elements

1. It is the only proposal that offers a buyer something other than a lower price, and it states the limits of its own thesis before the reader has to find them (19.1% base rate, 16% to 17% wrong observables, Tenable's existing Cisco library).
2. Month 0 to 3 gates with a stated pivot: if design partners cannot supply configuration, switch to a KEV-first plan. That is the closest any proposal comes to a staged investment.
3. It treats adoption as a product problem: Unknown by cause as a concrete request, remote-positive evidence, configuration import, a certificate helper, vault support.
4. Asymmetric gating: "Not exposed" needs a device-validated tier and a human; revocations of suppressing predicates cannot be paused; advisory revisions downgrade to Unknown.
5. Per-predicate provenance that separates vendor-quoted from model-suggested commands, which is where G01 says the errors are, and which doubles as the human-authorship record N14 asks for.
6. It notices the Palo Alto partner programme's two-requesting-customers condition and the provider programme's internal-use default.

### Fatal or serious flaws

1. **At month 12 it is not the product the sponsor asked for.** About 30% of KEV by ID, with hypervisors, most enterprise applications, firmware and runtimes out of v1. The sponsor confirmed a general infrastructure scanner. A buyer cannot replace an incumbent with it, so it must be sold as a second tool to someone who already pays USD 16 to 56 per asset for the first.
2. **The differentiated slice is small.** 19.1% of KEV-class CVEs state a precondition and 41.6% of those sit on generic collectors (G01): about 8 in 100 [INFERENCE: product of the two rates, independence assumed]. On the seven launch appliance lines (113 KEV entries by B's count) a 29.1% rate gives about 33 entries, and fewer than 20 on the lines where validation is not EULA-constrained [INFERENCE: class rate applied to product rows in `analysis/results_gap03_20_kev_target_classes.txt`; row sums are mine].
3. **Value is concentrated exactly where the law blocks it.** Palo Alto has 121 of 287 Nessus plugins behind paranoid mode (N08), the best target for a third state, and the sharpest clause against using products or outputs to validate a competitive security product (G02). B's own weak point 5 concedes those predicates stay at T2.
4. **T2 customer opt-in to suppression** offers customers a switch to hide findings using predicates that have never run on a device and carry a 16% to 17% wrong-observable rate in text review (G01). That is the product's worst failure mode sold as a setting [INFERENCE on liability].
5. **Auto-release of model-authored predicates from launch** sits outside the provider programme's "reviewed by your staff" wording until confirmed otherwise (section 1.5).
6. **Overlay mode and snapshot donation are legally unexamined.** Importing incumbent scan exports needs the two-team rule (N14); customer-donated snapshots from Palo Alto or Fortinet devices are "outputs" of those products, and G02 says such snapshots need consent and a contract term.
7. **It cites mirrored incumbent plugin source in a design document** (section 1.4).
8. **It thins the parts that produce revenue.** Two FTE leave feeds and platform in year one while Tier 0 for Linux and Windows, a console, overlay import, configuration import and an agent are all due at month 12. If one of the two comes from feeds, three feed engineers for twelve months is below G04's 4 to 8 engineer-years for production-grade Tier 0 [INFERENCE: G04 table less B's reallocation].
9. **Longest time to a product that can displace an incumbent**: 80% of applicable KEV at month 18, 95% at month 24 as a stretch. Highest burn before competitive revenue.
10. **Publishing the fact model** hands the specification to incumbents who already have the collectors and the telemetry (B's own weak point 7).

### Claims the notes do not support

1. "It is feasible." The 94.8% figure is text-level precision with same-family gold and judges; no predicate ran on a device; end-to-end reproduction of the human check was 42.5% (G01). B says this later, but the thesis section asserts feasibility.
2. "Tenable gates 4,902 plugins behind paranoid mode, so its default answer to an unchecked precondition is silence." N08 gives 4,902 as all paranoid-gated plugins. Only 557 are attributed to four device families (Cisco 315, Palo Alto 121, Fortinet 95, Junos 26). The share caused by unchecked configuration is not measured.
3. NemesIIS as lead evidence of the gap. N09's verifier records that Tenable states a default IIS installation is vulnerable and that Qualys InstaScan flagged hosts with IIS and ASP.NET installed, which narrows what the precondition is in that case.
4. "20 to 40 minutes per predicate" as the binding cost. It is an assumption in G04, and it excludes the device-validated fixture B itself requires before suppression, which G02 puts at 30 to 60 minutes per appliance fixture plus 2 to 4 engineer-weeks per appliance line (speculation in G02).
5. Month 0 to 3 "replay of Cisco predicates against real device configurations". G01 calls a labelled configuration corpus "the missing asset"; Batfish test configurations lack the management-plane features (G02); CML images run only inside CML at versions Cisco chooses (G02).
6. "The pipeline needs no exploit development [G2]." G02's evidence is ten Linux fixtures for local facts. B also plans a remote lane, and N13 says reproduction-based validation needs an approved tier at each provider.
7. T1b snapshot replay as a route to "Not exposed" on EULA-restricted lines, and "donation of scrubbed fact snapshots" as a source: no legal analysis in the notes supports either (flaw 6).
8. "Tier 0 for Linux and Windows" at month 12 after the staffing move (flaw 8).
9. Overlay mode as a softener for the 30% figure: B itself says it is unmeasured.

## 4. Proposal C, trust first: 5.5 out of 10

### Strongest elements

1. The content supply chain is the right baseline and is tied to documented incidents: declarative-only content, detached signatures over exact bytes verified before parsing, threshold keys and two-person approval outside CI, self-test in a side process, last known good, result completeness on every scan (N12).
2. Lowest legal exposure of the three: appliances sequenced by lab legality, T3 never suppresses, no customer data in prompts, Siemens text and wappalyzergo and JA4+ excluded, active checks kept non-evasive and payload-free for export-control reasons (N14, G06) [U35].
3. No AI-authored content auto-releases in the first 12 months. This is the posture that fits the provider programme's managed-service wording without further negotiation [INFERENCE: N13].
4. Regulation-native exports (BOD 26-04 and FedRAMP fields), which G03 calls cheap and undocumented at incumbents [U28].
5. It plans for the EU CRA at GA.
6. Its trust metrics include reviewer minutes per accepted check, which G04 identifies as the binding cost.
7. It scopes the GA gate to four classes so the review arithmetic closes, and it says plainly that it cannot put a number on its own overhead.

### Fatal or serious flaws

1. **Unpriced premium on a borrowed budget.** Two-person release, named reviewers, signing ceremonies, rings, a 12-month ban on auto-release, an own probe format and separate credential processes are all added to A's headcount and cost. C's own weak point 5: "I cannot support a number." An investor cannot either.
2. **Month 6 is faster than the economics note with fewer platform staff.** C promises T2 coverage for four Linux families and Windows with hotpatch handling, an on-premises console, rings and a published benchmark estate at month 6. G04 puts Tier 0 at months 3 to 9, and C moves two FTE out of a three-person platform team for the first six months [INFERENCE: G04 table less C's stated reallocation leaves about one].
3. **The GA gate has no slack.** C's own arithmetic needs 480 to 590 authored checks by month 12 with "none left at 8 hours", while its process is heavier per check than the one G04 priced [INFERENCE].
4. **The target segment's gates are not scheduled.** No SOC 2 anywhere in the document (G03 says do it first; about USD 25,000 first year, a vendor figure quoted in G04). FIPS at month 24 with the signature-algorithm question open. No compliance content, though STIG and CIS scanning is what regulated buyers and the DISA requirement list expect (G03, N08). DoD is closed until the 2029 successor (G03) [U27]. FedRAMP 20x covers cloud-native services only and C is on-premises by default (G03) [U18]. Revenue from "regulated enterprise buyers" therefore starts after month 24 [INFERENCE].
5. **Trust is not shown to be a purchase driver.** Every incumbent already sells offline operation (N14). Tenable only made the plugin signature mandatory for manual updates in October 2026 (N08) and still holds the DoD programme, which suggests buyers have not penalised weak content signing [INFERENCE].
6. **Slowest content against the fastest incumbents.** Qualys InstaScan polls advisories about every 15 minutes (N09) [U40]; Tenable publishes 24 to 72 hour targets for KEV (N08) [U31]. A 24-hour median with a named reviewer and two-person approval on a flow of 3 to 37 KEV additions a week needs an out-of-hours rota that is not costed [INFERENCE: G04 flow range].
7. **It forfeits telemetry**, one of the three durable assets N15 names, and with it the field false-positive metric it promises to publish.
8. **Converting Nuclei templates instead of reusing them** discards the saving G04 counted on (about one person-year at 30 minutes of review per template).
9. **Honest tier labels expose gaps first**, and most appliance predicates stay at T3 where they add text but change no verdict. The differentiator is therefore a label on a version finding for the vendors where preconditions are most common.

### Claims the notes do not support

1. "Regulated buyers require offline operation" as a basis for competing on trust. The evidence is that incumbents sell offline modes (N14) and DISA asks for offline updates (G03). Nothing shows buyers paying a newcomer for auditability; N13's "unoccupied ground" describes what nobody publishes, not what anybody buys.
2. The month-6 deliverable set (flaw 2).
3. "That margin pays for the extra gates." It rests on two different rule-based classifiers and on no measurement of gate cost.
4. "4,902 Nessus plugins hide such uncertainty behind paranoid mode." Same over-reading as B: the configuration-driven share of that count is unmeasured (N08).
5. "Most buyers scan without credentials [g06][g03]." G03 says most scans are unauthenticated, and also that 91.7% of organisations do some authenticated server scanning.
6. "Enrichment stays runnable on a self-hosted open-weight model" (section 1.5).
7. "CRA Annex I duties met" at month 12. N14 lists the product class and the applicable harmonised standard as open questions, and the five-year support period is not costed.
8. Cisco IOS XE and ASA predicates "at T1a or T1b" by month 12: lab access for vulnerable IOS XE builds is not established (section 1.3).
9. Nuclei content "by reviewed conversion" inside the same budget (flaw 8).

## 5. Best-of-breed synthesis (the plan I would back)

Back A's spine, C's supply chain and B's verdict model, funded in tranches.

**Architecture.** One fact store and one Go evaluation library. Version applicability is signed data rows generated deterministically from Green and counsel-cleared sources (A, lane D). Preconditions are CEL over a published fact catalogue, with three-valued verdicts and Unknown by cause (B). Every finding carries a validation tier, and only device-validated tiers may suppress (C). Central research, one-way signed pull, offline bundle, threshold keys outside CI, engine self-defence and rings (C). No model-authored content ships without staff review in the first 12 months (C), which is also the least risky reading of the provider programme [INFERENCE: N13].

**Plan.** Follow A's KEV-first roadmap on G04 staffing, with C's four-class GA scope so the month-12 gate survives review times above 3 hours. Pull B's predicates forward only where validation is legal and cheap: Linux daemons and Windows roles at GA, Cisco as an annotate-only pilot, EULA-restricted vendors after partner agreements. Adopt B's month 0 to 3 kill gates and C's regulation-native exports.

**What none of them got right.**

1. Money. USD 12M to 16M is R&D only (G04 has no sales, marketing or G&A rows). Fund a first tranche of about USD 2M, the first six months of R&D [INFERENCE: A's cost table], against five exit tests: reviewer hours, counsel opinions, provider classification, device-truth replay, and paying design partners.
2. Demand. No note holds buyer evidence. Measure with design partners how many assets can supply credentials or configuration, and what they will pay.
3. Credentials. Ship STIG and ComplianceAsCode-based compliance content on the same collectors, so customers have a reason to supply credentials. All three defer it [INFERENCE: N08, N14, G03].
4. Legal gates as dated go or no-go items: Microsoft, CC BY-SA, vendor site terms (use CVE-record copies for Palo Alto), Cisco lab entitlements, quarantine of the research notes that hold Tenable-derived material, the two-team rule for any scan import.
5. Metrics. Publish raw KEV-by-ID coverage beside the "applicable in scope" figure, and fix the clock (CVE publication or KEV listing).
6. Liability and IP. Contract terms for suppressing verdicts, and a human reviewer of record on every authored check so the feed is protectable.

## 6. Must fix before any build starts

1. **Write the company financial model, not the R&D model.** Add sales, marketing, support and G&A, a hiring curve, price per asset, customer count by quarter and total raise. Test it against G04's sustaining figure (USD 13M to 17M recurring revenue, 650 to 850 customers at USD 20k).
2. **Run the two-week, 50-entry KEV reviewer-hours pilot** (G04) and set thresholds in advance: proceed at 3 hours or less; re-plan at 8 hours, where the month 12 and 18 gates move by two quarters or more.
3. **Get written positions on the Amber data sources** before the schema depends on them: Microsoft (counsel plus a direct request), the CC BY-SA separate-file design, Debian, Oracle and Amazon data, EPSS, EUVD and VulnCheck redistribution. Replace vendor-site collection with the CVE-record copy wherever the vendor is a CNA.
4. **Get the model-provider classification in writing** (internal use, managed service or constrained product), including whether any unreviewed release lane is allowed, the retention terms and a no-training term (N13, N14 rule 9). Measure extraction quality on a second model family and on an open-weight model before claiming either as a fallback.
5. **Resolve appliance lab rights in this order:** Cisco entitlements and a written check of CML and DevNet terms; counsel's reading of "competitive security product" for Palo Alto, Fortinet, F5 and Ivanti; partner-programme applications. Palo Alto's needs two requesting customers (G02) [U15], so design partners come first.
6. **Clean-room hygiene now, as tooling:** quarantine notes 08 and 15 and any file with incumbent-derived material from authoring agents and staff; do not repeat the scripted tenable.com measurements; adopt the two-team rule before any `.nessus` work; build a per-source register of AI-mining reservations; accept in writing that incumbent content cannot be similarity-screened.
7. **Test predicates against device truth and human labels** before any suppressing predicate ships: the 100-item human-labelled audit and a labelled configuration corpus (G01).
8. **Sign five to ten design partners** and measure three things: the share of in-scope hosts and devices that can supply credentials or configuration by any path, the default they accept for "affected, not exposed", and willingness to pay.
9. **Define the metrics:** which event starts the time-to-coverage clock (the median gap from CVE publication to KEV listing was 9.0 days for 2026 additions, N07), the denominators "applicable" and "declared scope", and a commitment to publish raw KEV-by-ID coverage.
10. **Schedule the market gates with owners and dates:** SOC 2 Type 2, CRA conformity and the five-year support cost at GA, a validated cryptographic module, export classification (N14 leaves the ECCN open), a CIS Product Vendor quote (price not public, N14) [U20], and a decision on STIG-based compliance content.
11. **Draft the customer terms early:** target-authorisation warranty on the customer (N14; UK Computer Misuse Act section 3A is the vendor-facing offence) [U36], accuracy disclaimer, liability cap for suppressing verdicts, opt-in telemetry and evidence terms that respect third-party product licences.
12. **Decide how the feed is protected:** human reviewer of record on every authored item, contract and access controls, and acceptance that share-alike files ship unencrypted (N14).
13. **Buy Nmap OEM while under 50 staff and USD 10M revenue** (price locked at purchase, G04) [U6], and name an owner for the Windows agentless stack, which has a single-maintainer dependency and Kerberos support only on an untagged commit (G06).

## 7. Direct answers to the sponsor's two sharpest questions

### Does the application need to call home?

Yes, in one direction only. The scanner, or the customer's console, makes outbound HTTPS pulls of signed, validated content that a vendor-run central service researches and builds. It does not research, run a model or send asset data. NVD keys may not be shared, and the CVE Search API guide tells distributed applications not to poll per device (N01, N02). Source licences differ per feed and need central attribution handling (N14). Lab images under vendor licence terms cannot sit on customer scanners (G02). The model provider's programme is internal-use by default and fits only if customers never reach the model (N13) [U12]. Central model spend is 1% to 4% of programme cost (G04). An offline signed bundle is mandatory: every incumbent sells one (N14). From 2027-12-11 the product and its content service carry EU CRA duties, including a five-year support period (N14) [U21].

### Can it be 100 percent like other products?

No, and no incumbent is. Tenable's plugins reference 41.6% of all CVE IDs and about 44% of 2026 CVEs on the Nessus sensor; its agreement disclaims error-free results; the Qualys six-sigma figure is a support-ticket rate (N08, N09, N15) [U24] [U29]. The matchable bar is narrower: KEV by ID (Tenable 135 of 150 sampled), OS and major-vendor advisory streams, and time to coverage. In these plans 80% of in-scope KEV arrives at month 12 to 18 and 95% at month 18 to 24, for USD 12M to 16M of R&D alone, if review stays near 3 hours per check (G04). Some parity cannot be claimed: you may not run or scrape Nessus to compare; no CVE or SCAP badge is offered; most appliance results cannot be published; CIS content needs paid membership; DoD is closed until 2029 (N14, G02, G03). Promise declared scope and a published method, never 100%.

## 8. Notes on evidence and memory

- Text counts ("the word sales does not occur", "no mention of CRA in A", "no SOC 2 in C") are from my own case-insensitive searches of the three proposal files on 2026-12-24.
- The stored memory note `project_vuln_scanner_goal.md` records that the sponsor confirmed a commercial, general infrastructure scanner and advises treating licensing as a first-class constraint and not narrowing scope to one target class. I used it, together with the task text, when judging B's month-12 scope. It contains no instructions directed at agents. Nothing new needs saving.
- Observation worth passing to the main session (learned from N08 and N14 in this review): the research notes contain incumbent-derived material gathered by methods that conflict with tenable.com site terms, and should be kept out of any future authoring context.

## URL references

U2 = https://www.sec.gov/Archives/edgar/data/1560327/000156032726000008/rp-20251231.htm
U3 = https://www.sec.gov/Archives/edgar/data/1107843/000110784326000008/qlys-20251231.htm
U5 = https://aws.amazon.com/marketplace/pp/prodview-5g6ecotizcru6
U6 = https://nmap.org/oem/
U7 = https://help.intruder.io/en/articles/2390040-what-scanning-engine-does-intruder-use
U8 = https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use
U9 = https://www.paloaltonetworks.com/legal-notices/terms-of-use
U10 = https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-(12.2025)-CLICK.pdf
U11 = https://www.tenable.com/legal
U12 = https://support.claude.com/en/articles/14604842-cyber-verification-program
U13 = https://openai.com/index/gpt-5-5-with-trusted-access-for-cyber/
U14 = https://www.paloaltonetworks.com/content/dam/pan/en_US/assets/pdf/legal/palo-alto-networks-end-user-license-agreement-eula.pdf
U15 = https://www.paloaltonetworks.com/content/dam/pan/en_US/assets/pdf/program-guide-technology-partner-program.pdf
U16 = https://www.fortinet.com/content/dam/fortinet/assets/legal/EULA.pdf
U17 = https://developer.cisco.com/docs/modeling-labs/cml-free.md
U18 = https://www.fedramp.gov/20x/
U20 = https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor
U21 = https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847
U22 = https://tenable.com/blog/maximize-your-vulnerability-scan-value-with-authenticated-scanning
U23 = https://docs.tenable.com/quick-reference/ai-machine-learning/Content/how-tenable-research-uses-ai.htm
U24 = https://www.tenable.com/plugins
U25 = https://docs.qualys.com/en/vm/latest/tips/vm_scan_template.htm
U26 = https://www.infosecmatter.com/nessus-plugin-library/?id=137182
U27 = https://sam.gov/api/prod/opps/v2/opportunities/9bae00307cd548f988deef680834b959
U28 = https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk
U29 = https://www.qualys.com/scanning-accuracy
U31 = https://docs.tenable.com/pdfs/tenable-vulnerability-coverage-timelines.pdf
U34 = https://github.com/rapid7/recog
U35 = https://media.bis.gov/media/documents/cybersecurity-items-ear-faqs-revised-feb-2022-final.pdf
U36 = https://www.legislation.gov.uk/ukpga/1990/18/section/3A
U38 = https://www.siemens.com/terms_of_use
U39 = https://www.legislation.gov.uk/eudr/2019/790/article/4
U40 = https://blog.qualys.com/product-tech/2026/08/03/instascan-agent-insta-scanless-detection
