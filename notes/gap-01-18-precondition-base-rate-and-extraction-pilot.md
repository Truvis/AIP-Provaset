# Gap 01/18. Measured pilot: base rate of configuration-conditional CVEs, LLM predicate extraction accuracy, and fit to a finite fact schema

Date of measurement: 2026-12-24 (UTC). All counts below were computed in this session. Scripts, prompts, labels and raw model outputs are in `/home/user/cve-scanner-research/analysis/gap18/`.

## Scope

This note replaces the SPECULATION figures in note 13 section 9 with measurements. It covers four experiments and one literature check:

1. Base rate of target-side preconditions in 400 CISA KEV entries added 2023 to 2026 plus 150 non-KEV CVEs with EPSS above 0.1.
2. Extraction accuracy of an LLM reading advisory text alone, against (A) the JovalCM Cisco OVAL definitions in CIS OVALRepo and (B) 100 advisories from Juniper, Palo Alto, Arista, Fortinet, Citrix and MSRC.
3. Expressibility of every labelled precondition in a draft catalogue of 48 fact types, cross-checked against the 110 live OVAL 5.12.3 tests. [CORRECTED: 110, not 111; see finding 3]
4. Volatility of preconditions after publication (cvelistV5 git history, CSAF and MSRC revision history).
5. Search for any published measurement of advisory-to-predicate extraction.

Not covered: validation of predicates against real device configurations (no config corpus exists here), and any scanning.

### Method limits that every reader must keep in mind

- **No human rater took part.** Base rate labels are two independent runs of Claude Sonnet 5.6 with disagreements adjudicated by Claude Opus 5.6. The analyst model that wrote this note (Claude Fable 5.2) audited 60 labels by hand and hand-labelled the 100 advisories of ground truth B. Judges were Opus 5.6. All are one model family, so correlated errors are possible. The only human-authored reference is the JovalCM OVAL content.
- Model calls were made with the `claude` CLI already present in the container, in print mode, with all tools disabled, a custom system prompt, prompt caching off, and fetched text passed as untrusted data. 2,465 calls, 11.9 M input tokens, 2.0 M output tokens, 43.44 USD at list price as reported by the CLI. [VERIFIED: computed from `analysis/gap18/llm_out/*.jsonl`] [CORRECTED provenance: the 17 files copied to `analysis/gap18/llm_out/` hold 2,457 result rows, 11.86 M input, 1.98 M output and 43.29 USD; the stated totals are reached only with two pilot files (8 calls, 0.15 USD) that were not copied. The per-file costs equal exactly 2 and 10 USD per million tokens for `claude-sonnet-5-6`, 4 and 20 for `claude-opus-5-6`, 0.10 and 0.50 for `claude-haiku-5-5`, which is the first-party list price. Three calls in each labelling run were partly served by a `claude-sonnet-5` fallback.]
- [ADDED, INFERENCE] Training-data contamination cannot be ruled out for corpus A. The JovalCM definitions have been public on GitHub since 2018 to 2020 and the Cisco advisories since 2006 to 2020, so the extractor may have seen both the advisory and its reference test during training even though the prompt was blind to OVAL. Corpus A is also positively selected: it contains only advisories for which a human had already managed to encode a configuration test. Read the corpus A figures as an upper bound for unseen advisories; corpus B (2023 to 2026 advisories, no public reference predicates) is the better guide.
- A primary vendor advisory could be fetched and read for only 310 of the 550 CVEs (56%). For the rest the label rests on the CVE record alone, so those rates are lower bounds.
- Ground truth B gold labels were written from trimmed views of each advisory before any extraction output was read. They are coarser than the extractor output (see finding 2.4).
- The pooled 550 figure is not a population estimate: 400 of 1,001 KEV entries and 150 of 2,473 eligible EPSS records were sampled. Read the strata separately.

## Key findings

### 1. Base rate (n = 550)

**Sample.** KEV catalog version 2026.12.23 has 1,867 entries, 1,001 added from 2023-01-01. 400 were drawn with `random.Random(20261224)` (the seed used in note 17): 72 added in 2023, 80 in 2024, 97 in 2025, 151 in 2026. The EPSS file (model v2026.06.15, score date 2026-12-24) has 17,961 CVEs above 0.1; 2,473 are not in KEV and carry a 2023 to 2026 identifier; 150 were drawn with the same seed. [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json and https://epss.empiricalsecurity.com/epss_scores-current.csv.gz, computed]

**The record itself is nearly empty.** Of the 550 records fetched from the CVE Services API, 11 (2.0%) fill `configurations`, 26 (4.7%) fill `workarounds`, 46 (8.4%) fill `solutions`. [VERIFIED: https://cveawg.mitre.org/api/cve/CVE-2024-3400 and 549 others, computed]

**Advisory reach by plain HTTP.** Vendor structured source (MSRC API, Cisco CSAF, Palo Alto JSON) 88; vendor or project page 222; page that never names the CVE 49; only an aggregator or the CISA KEV page 120; nothing 71. Vendor text was read for 254 of 400 KEV entries (63.5%) and 56 of 150 EPSS entries (37.3%). Ivanti, Juniper and Progress portals (Salesforce, script-rendered) returned 69 to 75 characters. [VERIFIED: computed, `data/adv_meta.json`]

**Labeller agreement.** Two Sonnet runs agreed on the four-way class for 522 of 550 CVEs (94.9%, Cohen kappa 0.90) and on conditional versus not for 95.6%. 28 were adjudicated. [VERIFIED: computed]

**Rates, Wilson 95% intervals.** [VERIFIED: computed, `scripts/08_base_rate.py`]

| Class | All (550) | KEV (400) | EPSS (150) | Vendor text read (310) |
|---|---|---|---|---|
| Explicit precondition | 19.1% [16.0, 22.6] | 20.2% [16.6, 24.5] | 16.0% [11.0, 22.7] | 24.8% [20.4, 29.9] |
| Explicit, feature, setting, role or optional component (excludes reachability-only and hardware-only) | 15.1% [12.3, 18.3] | 15.8% [12.5, 19.6] | 13.3% [8.8, 19.7] | 19.0% [15.1, 23.8] |
| Implicit (optional component, nothing stated) | 9.5% [7.3, 12.2] | 8.0% [5.7, 11.1] | 13.3% [8.8, 19.7] | 8.7% [6.1, 12.4] |
| Explicit or implicit | 28.5% [24.9, 32.5] | 28.2% [24.1, 32.9] | 29.3% [22.6, 37.1] | 33.5% [28.5, 39.0] |
| Explicitly unconditional | 4.4% [2.9, 6.4] | 4.2% [2.7, 6.7] | 4.7% [2.3, 9.3] | 7.1% [4.7, 10.5] |
| Silent | 67.1% [63.1, 70.9] | 67.5% [62.8, 71.9] | 66.0% [58.1, 73.1] | 59.4% [53.8, 64.7] |
| Any mitigation setting listed | 20.4% [17.2, 23.9] | 23.2% [19.4, 27.6] | 12.7% [8.3, 18.9] | 29.4% [24.6, 34.7] |
| Patched but still exposed | 3.3% [2.1, 5.1] | 3.8% [2.3, 6.1] | 2.0% [0.7, 5.7] | 4.5% [2.7, 7.4] |

Without vendor text (240 CVEs) the explicit rate drops to 11.7% [8.2, 16.3]: half of the signal lives outside the record.

**Hand audit of 60 labels.** Explicit: 20 of 24 are genuine configuration or feature conditions (83.3% [64.1, 93.3]); the other 4 were reachability-only (2), product edition (1) and chipset (1), which the stricter row above removes. Implicit: 10 of 16 clearly right, 12 of 16 leniently; the errors called a core feature optional. Silent: 0 of 20 hid a stated precondition (upper bound 16.1%). [VERIFIED: analyst audit, `data/audit_ids.json`] [ADDED caveat: the silent audit can only find conditions in text the labeller was given. For 13 of the 20 audited silent CVEs no vendor advisory text had been read (aggregator page, page without the CVE ID, or nothing), so for those the audit says nothing about conditions stated in the unread advisory. A verifier cue-word scan of the stored text for all 20, with the three flagged vendor advisories read in full, found no hidden condition. The labels are also unstable at the reachability boundary: CVE-2024-9474 is labelled silent and CVE-2024-0012 explicit although both records carry the same `configurations` sentence about management-interface exposure. The strict row is the safer figure.] Reading: the defensible figure for "a stated, checkable configuration precondition" among KEV-class CVEs is about 15 to 20%, and 22 to 28% when optional components are included. [INFERENCE from the table and the audit]

**By vendor class** (class assigned by the labeller). [VERIFIED: computed]

| Vendor class | n | Explicit | Explicit or implicit | Mitigation listed |
|---|---|---|---|---|
| Network or security appliance | 86 | 29.1% [20.5, 39.4] | 38.4% [28.8, 48.9] | 43.0% [33.1, 53.6] |
| Open-source server or library | 86 | 33.7% [24.6, 44.2] | 48.8% [38.6, 59.2] | 24.4% [16.6, 34.5] |
| Web CMS or plugin | 37 | 21.6% [11.4, 37.2] | 29.7% [17.5, 45.8] | 18.9% [9.5, 34.2] |
| Enterprise server application | 140 | 16.4% [11.2, 23.4] | 25.0% [18.6, 32.8] | 21.4% [15.4, 28.9] |
| OS vendor | 83 | 15.7% [9.4, 25.0] | 27.7% [19.2, 38.2] | 6.0% [2.6, 13.3] |
| Browser or client application | 37 | 8.1% [2.8, 21.3] | 13.5% [5.9, 28.0] | 8.1% [2.8, 21.3] |
| IoT or SOHO device | 61 | 3.3% [0.9, 11.2] | 8.2% [3.6, 17.8] | 9.8% [4.6, 19.8] |

By assigning CNA: appliance vendor CNAs (n = 77) 29.9% explicit [20.8, 40.8]; Microsoft (n = 70) 12.9% [6.9, 22.7]; third-party CNAs such as MITRE, VulDB, VulnCheck and GitHub (n = 236) 18.2% [13.8, 23.6]. [VERIFIED: computed]

**Where the condition is stated** (105 explicit CVEs, multi-valued): vendor HTML advisory 69.5%, CVE description 61.9%, MSRC FAQ or mitigation article 9.5%, CVE `workarounds` or `solutions` 8.6%, CVE `configurations` 6.7% [3.3, 13.1], CSAF note 3.8%. For 36.2% [27.6, 45.7] it is stated only outside the CVE record. [VERIFIED: computed]

**Observable type** of the 200 enabling preconditions on the 157 conditional CVEs: runtime fact 27.0%, role or service 20.0%, API or UI setting 16.0%, running-config line 15.0%, file directive 12.5%, not observable 7.5%, registry value 2.0%. Kind: feature enabled 33.5%, optional component installed 18.5%, setting value 16.0%, exposure 14.5%, role or mode 13.0%, hardware model 4.5%. [VERIFIED: computed]

**Check commands and defaults are rarely given.** A literal check (command, config stanza, registry path or UI path) accompanies 11.5% [7.8, 16.7] of enabling preconditions and 14.3% [8.9, 22.2] of explicit CVEs. The default state of the feature is stated for 15.5% of preconditions (on 7.5%, off 8.0%). Whether a read-only credential suffices is stated or evident for 15.5% (yes 13.5%, no 2.0%); 84.5% unknown. [VERIFIED: computed] The product must therefore own the knowledge of how to observe a feature; advisories do not supply it. [INFERENCE]

### 2. Extraction accuracy

**2.1 Corpus A.** JovalCM contributed 2,802 vulnerability definitions to OVALRepo (2,190 Windows file and registry, 612 Cisco). 507 Cisco definitions carry a non-version test (419 submitted in 2018, 58 in 2019, 30 in 2020), covering 324 advisories. Cisco CSAF exists for 266 of them (446 definitions): the `.well-known/csaf/index.txt` lists 2,902 documents from 2017 to 2026 only, but older advisories resolve at `sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/<id>/csaf/<id>.json`; 90 of 410 identifiers (pseudo-advisories named `cisco-sa-<date>-cve-<id>`) return 404. [VERIFIED: git clone https://github.com/CISecurity/OVALRepo commit 5546ec1; https://www.cisco.com/.well-known/csaf/index.txt; computed] Sample: 160 advisories (285 definition and advisory pairs, 568 patterned leaf tests, 318 unique tests) plus 30 advisories whose JovalCM definitions are version-only. Input to the model: CSAF notes without the fixed-software and legal notes, blind to OVAL.

**2.2 Results on A** (two Sonnet runs, Opus adjudication of the 38 advisories where runs differed). [VERIFIED: computed, `scripts/16_A_score.py`, `18_judge1_score.py`, `19_judge2_score.py`]

| Measure | Result |
|---|---|
| Advisory has a precondition, detected | 159/160 = 99.4% [96.5, 99.9] |
| Reference test matched at feature level (judge) | same 238/318 = 74.8% [69.8, 79.3]; partial 19.8%; none 5.3% |
| Hardware or `show version` tests | same 15/30 = 50% |
| Command, among feature-same | same 78.2%, equivalent 14.7%, different 6.7% |
| Pattern, among feature-same | equivalent 57.6%, broader 14.3%, narrower 21.0%, different 7.1% |
| Polarity agrees with OVAL negation | 95.0% (automated negate comparison: 97.5%) |
| Observable source | same 83.2%, alternate but valid 16.8%, wrong 0 |
| Reference test reproduced end to end (feature, equivalent pattern, polarity) | 135/318 = 42.5% [37.1, 47.9]; 52.8% if a broader pattern is accepted |
| Functional regex cross-test, no judge | either direction 71.1% of 568 leaves; both directions 32.7% |
| All reference tests of the advisory matched | 113/160 = 70.6% [63.2, 77.1] |
| Enabling predicates that match some reference test | 234/344 = 68.0% [62.9, 72.7] |
| Enabling predicates supported by the advisory text (judge, 50-advisory subsample) | yes 85.1%, partial 14.9%, unsupported 0/94 [0, 3.9] |

Many "partial" verdicts are a scoring artefact: the extractor emits separate HTTP and HTTPS predicates where the reference has one combined regular expression. [VERIFIED: analyst audit of 22 judge rows, all 22 judged reasonable]

The version-only definitions are not a negative set. The extractor found an enabling predicate in 22 of the 30 such advisories, and the judge rated all 42 of those predicates supported (66.7%) or partly supported (33.3%). JovalCM simply did not encode them. Precision cannot be measured against OVALRepo alone. [VERIFIED: computed]

**2.3 Corpus B.** 20 Juniper (CVE record text, because the JSA portal is script-rendered), 20 Palo Alto (advisory JSON), 15 Arista (HTML), 15 Fortinet (FortiGuard HTML), 10 Citrix (HTML), 20 MSRC (CVRF API: 10 with a Mitigation or Workaround remediation, 10 random). In the five CVRF months pulled, 29 of 1,373 Microsoft-issued CVEs (2.1%) carry a Mitigation or Workaround remediation and 1,287 carry an FAQ. [ADDED caveat: the pooled 2.1% is fragile. All 29 sit in two months (2023-Oct 22 of 105, 2024-Jul 7 of 144); 2025-Mar, 2026-Feb and 2026-Sep have none, and 2026-Sep alone supplies 998 of the 1,373 CVEs. All 29 are Type 1 (Mitigation); no Type 0 (Workaround) occurs. A sixth month fetched during verification, 2026-Apr, has 2 of 181 (1.1%). Treat the rate as bursty, between 0 and about 20% per month, not as a stable 2%.] Gold: 51 explicit, 35 silent, 10 explicitly unconditional, 4 implicit; 68 required enabling predicates, 20 optional, 36 mitigations. [VERIFIED: https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2024-Jul and four others; `data/gtb_gold.py`]

**2.4 Results on B** (adjudicated output). [VERIFIED: computed, `scripts/32_B_score.py`]

| Measure | Result |
|---|---|
| Class exact; exact or accepted alternate | 88%; 98% [93.0, 99.4] |
| Advisory has an enabling precondition | precision 50/53 = 94.3% [84.6, 98.1]; recall 50/51 = 98.0% [89.7, 99.7] |
| Predicate recall against gold | 67/68 = 98.5% [92.1, 99.7] |
| Predicate recall implied by the judge's "missed" list [CORRECTED: not a strict lower bound. It is extracted enabling predicates divided by extracted plus judge-missed (157 and 15), so it counts every extracted predicate as correct] | 157/172 = 91.3% [86.1, 94.6] |
| Predicate precision after hand review of all 51 unmatched predicates | 127/134 = 94.8% [89.6, 97.4] (131/134 if product-scope items count as correct) |
| Predicate judged unsupported by the text | 1/157 = 0.6% [0.1, 3.5] |
| Mitigation recall | 34/36 = 94.4% |

[ADDED caveats from re-running `32_B_score.py`: (1) Advisory-level precision of 94.3% leaves out 11 advisories where gold lists only optional conditions and the extractor still emitted an enabling predicate; counting those as false positives gives 50/64 = 78.1% [66.6, 86.5]. (2) Gold matching is a keyword regular expression over the predicate text (for example `BGP`, `ssh`, `management`), so the 98.5% recall against gold is lenient; the judge-implied 91.3% is the more conservative figure.] Raw gold matching gave only 61.9% precision because 44 of the 51 unmatched predicates were valid sub-conditions the coarse gold had merged (for example five services that can use a SAML profile, or "TCP 1801 listening" next to "Message Queuing enabled"). True errors: a usage pattern taken as configuration, the affected product taken as an optional component, and one implicit over-call. Caveat: 7 of the 10 MSRC mitigation cases are the same October 2023 MSMQ text. A random draw of 15 Fortinet advisories contained one explicit enabling condition; the "Additional info" pattern is uncommon there. [VERIFIED: analyst review]

**2.5 Run-to-run agreement** (same model, same prompt, separate sessions). A: class 96.8%, predicate F1 0.94, 80.0% of advisories identical on class and enabling set. B: 96.0%, 0.96, 86%. Haiku 5.5 against Sonnet: class 85%, F1 0.73 to 0.79. [VERIFIED: computed] [ADDED caveat: "identical" and F1 use a lenient predicate match in `scorelib.pred_match`: two predicates count as the same if either regular expression matches the other's example line or if their feature names share half of their tokens. Agreement on the exact command and pattern is lower and was not measured.]

**2.6 Error taxonomy** (judge with advisory text; A 125 predicates, B 206). [VERIFIED: computed]

| Error | A | B | Note |
|---|---|---|---|
| Wrong observable (command or regex would not decide the stated condition) | 16.8% | 16.0% | Dominant. Typical: regex matches any ACL, not the one protecting the service; pattern misses default output format |
| Missed default | 4.8% | 1.0% | Version-dependent default recorded as not stated |
| Not a precondition | 3.2% | 4.4% | Affected product or user action |
| Duplicate | 1.6% | 1.5% | |
| Polarity error | 0 flagged; at most 5.0% versus OVAL | 0 | The inspected OVAL disagreements were inverse encodings ("no X" present versus "X" absent) |
| Open-ended list treated as closed | 0 flagged | 0 flagged | Cue-word check: 2 of 34 and 3 of 23 advisories with "such as" wording have every predicate marked exhaustive |
| Invented command | 0 of 239 | 0 of 23 | Every command claimed as quoted is in the text. But the model had to supply its own command for 49% of A predicates and 82% of B predicates |
| Evidence quote not verbatim | 0.2% | 1.0% | Haiku: 7.0% on A |

**2.7 Tokens and cost per advisory.** Sonnet 5.6: A mean 5,272 input and 1,441 output tokens (about 620 of them reasoning), 0.025 USD; B 3,737 and 1,283, 0.020 USD. Base rate labelling: 5,032 and 518, 0.015 USD. Each call carries about 1,277 tokens of harness overhead. Haiku 5.5: 0.0012 USD per Cisco advisory. Two runs plus Opus adjudication of the 14 to 20% that differ: about 0.06 USD per advisory. [VERIFIED: computed from CLI usage fields]

### 3. Expressibility in a finite fact schema

A 48-type catalogue was drafted (`data/catalogue.json`): 35 generic collectors, 2 facts derived from them, 9 per-product collectors, 2 remote or vantage-point observations. All 1,090 labelled preconditions were mapped by Sonnet; 30 mappings were hand-checked and all were acceptable. [VERIFIED: computed, `scripts/50_map_score.py`]

| Set | Generic or derived | Per-product collector | Remote probe or vantage | No type fits | Not observable |
|---|---|---|---|---|---|
| KEV and EPSS sample, enabling (202) | 41.6% [35.0, 48.5] | 34.2% [28.0, 40.9] | 13.9% [9.8, 19.3] | 2.5% | 7.9% [4.9, 12.5] |
| KEV and EPSS sample, mitigations and post-patch (177) | 37.3% | 29.9% | 19.2% | 1.1% | 12.4% |
| Cisco, corpus A (505) | 97.6% [95.9, 98.6] | 0.6% | 0.2% | 0 | 1.6% |
| Six vendors, corpus B (206) | 81.6% [75.7, 86.3] | 9.2% | 0.5% | 4.9% | 3.9% |

- The share expressible is 89.6% [84.6, 93.1] for the KEV-class mix, but only 41.6% lands on a collector the engine would have anyway. 36.7% needs a new collector (34.2% per-product types plus 2.5% that fit nothing), 7.9% cannot be observed. At CVE level, every enabling condition sits on a generic type for 40.8% [31.8, 50.4] of explicit CVEs, on generic or per-product types for 67.0% [57.4, 75.3]; 12.6% have at least one unobservable condition.
- 16 fact types cover 80% of the sample's enabling preconditions; 42 of 48 were used. Top types in the KEV-class mix: application config file at a discovered path, reachability from a vantage point, application admin API setting, module or plugin state, device running-config line, appliance API setting. For Cisco, five CLI types cover 88%.
- OVAL cross-check: 258 tests in 5.12.3, 148 deprecated, 110 live. [CORRECTED: first draft said 147 and 111, following note 11. A recount of every `*_test` element in the 23 definition schemas at commit 2f140ee gives 148 carrying `deprecated_info`. The one the earlier count missed is `junos:xml_config_test`, deprecated in 5.12 "due to lack of documented usage" and due for removal in 6.0; junos has one live test, `show_test`.] The catalogue references 62 of the 110 live tests plus the deprecated `junos:xml_config` (in FT01, FT02 and FT12, each of which also lists a live test). Every generic or derived type has a live OVAL test of the same mechanism, so 41.6% (KEV class), 81.6% (six vendors) and 97.6% (Cisco) of preconditions are expressible with live OVAL mechanisms. [CORRECTED scope: "same mechanism" means an analogous test exists for some platform, not for the platform in question. OVAL 5.12.3 has device schemas only for ios, iosxe, asa, junos, panos, pixos, catos and netconf; it has none for Arista EOS, FortiOS or NetScaler. Of the 168 corpus B predicates on generic or derived types, 73 are `net.*` facts on Arista, Fortinet or Citrix devices, so at most 95/206 = 46.1% [39.4, 52.9] of six-vendor predicates could be written in literal OVAL today. The 97.6% Cisco figure is unaffected, with one reservation: `ios:acl_test` and `ios:snmpview_test`, both used by the JovalCM content, are themselves deprecated in 5.12.] Three types have no OVAL equivalent: application admin API setting, remotely observable HTTP behaviour, reachability from a vantage point. The 48 unreferenced live tests are compliance-oriented (AIX, account and password, file rights, macOS state) or SNMP specialisations of a config line. [VERIFIED: git clone https://github.com/OVAL-Community/OVAL commit 2f140ee, computed]
- Requested additions from the mapper: Windows listening sockets (4), host OS platform (3), host firewall rules (2).

### 4. Volatility

| Source | n | Revised after first release | Revision touches precondition content |
|---|---|---|---|
| cvelistV5 git, sampled CVEs published from 2022-02-12 | 485 | CNA description, configurations or workarounds text changed: 18.8% [15.5, 22.5] | 16 candidates by cue words, 3 genuine after reading every diff (0.6%); among explicit CVEs 3/90 = 3.3% [1.1, 9.3] |
| Cisco CSAF `revision_history`, random 2023 to 2026 | 150 | 28.0% [21.4, 35.7] | 8.0% [4.6, 13.5] mention vulnerable or affected products, configuration, workaround or mitigation. [CORRECTED: half of the 12 hits are affected-product list updates only. Without the product-list phrases the rate is 6/150 = 4.0% [1.8, 8.5]; reading the 12 summaries gives 4 clear and 2 borderline configuration or mitigation changes] |
| Cisco CSAF behind the OVAL set, 2006 to 2020 | 320 | 29.4% | 12.2% [9.0, 16.2]; 5.9% [3.8, 9.1] without the product-list phrases [ADDED] |
| MSRC revisions, sampled KEV-class CVEs | 67 | 44.8% [33.5, 56.6] | [CORRECTED] 17.9% [10.6, 28.7] (12 of 67) mention an FAQ, mitigation or workaround change; 4.5% (3 of 67) mention a mitigation. The first draft's 25.4% (17 of 67) came from a wider pattern that also matched "affected", "additional" and similar words, for example CVSS score corrections "for the affected products" |
| Palo Alto timeline, sampled KEV-class CVEs | 11 | 100% | 63.6% [35.4, 84.8] by the wide pattern; 5 of 11 on reading (two of the seven only clarify which products are not affected) [ADDED] |

[VERIFIED: blobless clone of https://github.com/CVEProject/cvelistV5 at commit 1eef2d8 (87,692 commits, 6,346 revisions of the 550 files, median 9); Cisco CSAF; MSRC API; Palo Alto JSON; computed]

The CVE record lags the advisory: record-level precondition revisions are rare, advisory-level ones are common for exploited appliance bugs, and they land within days (CVE-2024-3400: 3 days; CVE-2025-5777: 7 days). [ADDED: both diffs were re-fetched from raw.githubusercontent.com at the stored commit IDs. CVE-2024-3400 changed twice: on 2024-04-15 "GlobalProtect gateway and device telemetry" became "gateway or portal (or both) and device telemetry", and on 2024-04-19, seven days after publication, the record said device telemetry does not need to be enabled at all. A check derived on day 0 would have missed exposed devices for a week. For CVE-2025-5777 the Citrix bulletin CTX693420 carries the same "Pre-conditions" wording that reached the CVE description on 2025-06-24.] A fourth genuine case, CVE-2021-32030, gained a mitigation in 2025. [VERIFIED: diffs read]

### 5. Published measurements

No paper or vendor post reporting precision or recall of advisory-to-predicate extraction was found in eight web searches (arXiv and vendor blogs, 2025 to 2026). Closest work: arXiv 2509.24037 (LLM pipeline that derives preconditions to build exploit environments, no extraction metric), arXiv 2505.13895 VulCPE (graph model of NVD configuration dependencies, retrieval precision 0.766, coverage 0.926, not advisory prose), arXiv 2604.01977 RuleForge (AWS, Nuclei templates to WAF-style rules, judge AUROC 0.75, 67% fewer false positives), arXiv 2612.31458 Holdfast (design in which deterministic services, not the model, decide whether a version is vulnerable or a setting weak). [VERIFIED: abstracts fetched at https://arxiv.org/abs/2509.24037, /2505.13895, /2604.01977, /2612.31458] The absence of a result is a search outcome, not proof. [INFERENCE]

[ADDED] Five further searches during verification also found no precision or recall figure for advisory-to-predicate extraction. Two vendor accounts of AI-written checks are adjacent and agree with the error taxonomy in 2.6, although neither gives numbers. Intruder (sponsored article, 2025-09-29) reports that an agent "didn't include strong enough matchers, which risked false positives" and concludes "Until it can reliably choose the strongest matchers and validate them, human oversight stays essential." ProjectDiscovery (2024-12-10) lists "weak matchers that caused inconsistencies in vulnerability detection" among the faults of generated Nuclei templates and states "We manually review the generated template to ensure its accuracy". Weak matcher is the remote-check counterpart of the wrong-observable error measured here. [VERIFIED: https://www.bleepingcomputer.com/news/security/can-we-trust-ai-to-write-vulnerability-checks-heres-what-we-found/ and https://projectdiscovery.io/blog/future-of-automating-nuclei-templates-with-ai]

### 6. What replaces note 13 section 9

| Note 13 figure (SPECULATION) | Measured here |
|---|---|
| Configuration predicates plus remote checks "plausibly 5 to 10% of all CVEs" | KEV class: 19.1% explicit (15.1% strict), 28.5% with implicit. [CORRECTED: the first draft said the rate roughly doubles against note 17. That comparison is not like for like. Note 17's figure is 5 of 60 CVE descriptions (8.3%, interval 3.6 to 18.1) with no vendor advisory read. On the same basis this sample gives 65/550 = 11.8% [9.4, 14.8] explicit conditions stated in the CVE description, and 11.7% where no vendor text was read. The intervals overlap, so a higher rate in the exploited set is suggested but not established; most of the gap to 19.1% comes from reading vendor advisories] |
| Network appliances: predicate "50 to 70% draftable with human approval" | Cisco: 99.4% of advisories detected, 74.8% of reference tests matched (94.7% with partial), 42.5 to 52.8% reproduced end to end |
| "5 to 15% releasable without a human" | Not supported as stated. 0 to 0.6% of predicates are unsupported by the text, but 16 to 17% carry a wrong observable and 21% a narrower pattern. Release needs replay against real configurations, not only a text check |
| Windows: "30 to 50% of advisories that state a precondition" | MSRC cases in corpus B: 8 of 8 gold predicates recalled. Base rate: Microsoft CNA 12.9% explicit; 2.1% of Microsoft CVEs carry a Mitigation or Workaround remediation (pooled over five months and bursty: 0% in three of them, see 2.3). The 8 of 8 rests on thin ground: 7 of the 10 MSRC mitigation cases share one MSMQ text |
| Configuration-dependent issues in general: "30 to 50% draftable, 10 to 20% automatically validated" | Drafting recall 91 to 98%, precision about 95% on six vendors (both by lenient matching and same-family raters, see 2.4). The binding limit is collectors: 41.6% on generic collectors, 36.7% need new ones, 7.9% unobservable |

## Source catalog

| Name | URL | Format | Access, auth, limits | Licence | Cadence | Covers | Gaps and gotchas |
|---|---|---|---|---|---|---|---|
| CISA KEV | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | JSON | Open | US Government work | Near daily | 1,867 entries; `notes` holds advisory URLs | New field `forensicTriage` seen; `notes` URLs often script-rendered portals |
| EPSS | https://epss.empiricalsecurity.com/epss_scores-current.csv.gz | CSV | Open | See note 07 | Daily | 434 k scores | Model version in the header line |
| CVE Services | https://cveawg.mitre.org/api/cve/<id> | CVE JSON 5 | Open, 550 calls, no throttle seen | CVE terms of use | Live | Record, ADP containers | No history |
| cvelistV5 | https://github.com/CVEProject/cvelistV5 | git | `--filter=blob:none` clone 549 MB; path log over 550 files took 11 minutes; blobs fetched by id in 3 seconds | CVE terms of use | Minutes | Full record history from 2022-02-11 | `git log` has no `--pathspec-from-file` |
| Cisco CSAF | https://www.cisco.com/.well-known/csaf/ and the `contentjson` path above | CSAF 2.0 | Open | Not stated in the document | Per advisory | `notes` (Vulnerable Products, Workarounds), `tracking.revision_history` | Index stops at 2017; documents up to 1.1 MB |
| MSRC | https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/<cve> and /cvrf/v3.0/cvrf/<yyyy-Mon> | JSON | Open | Microsoft API terms | Patch Tuesday plus out of band | `articles[].articleType` FAQ, mitigation; `Remediations[].Type` 0 workaround, 1 mitigation; `revisions` | 404 for some CVEs before 2016; one month was 23.9 MB |
| Palo Alto | https://security.paloaltonetworks.com/json/<cve> | CVE JSON 5 | Open | Not stated | Per advisory | `configurations`, `workarounds`, `timeline` | Field values are HTML |
| Arista, Fortinet, Citrix | arista.com security-advisory pages; https://fortiguard.fortinet.com/psirt/<FG-IR>; https://support.citrix.com/external/article/<CTX> | HTML | Open | Site terms | Per advisory | "Required Configuration for Exploitation"; workaround; "Pre-conditions" | Citrix non-`external` URLs are script shells. [ADDED] The Citrix column label varies by product: NetScaler bulletins say "Pre-conditions" (CTX693420), the Session Recording bulletin says "Pre-requisites" (CTX691941) and there it holds an attacker-position condition, not a configuration |
| SonicWall PSIRT | https://psirtapi.global.sonicwall.com/api/v1/vulndetail/?advisory_id=<SNWLID> | JSON | Open | Not stated | Per advisory | `summary`, `workaround`, `is_workaround_available`, `revision_history`, `patterns` [CORRECTED: the field is `patterns`, a list of `{name, id, pattern}` holding one version-matching regular expression per affected product; there is no `regex_patterns` field] | Parameter must be `advisory_id`; a wrong parameter name returns HTTP 200 with an empty record; `revision_history` is an HTML fragment |
| CIS OVALRepo | https://github.com/CISecurity/OVALRepo | OVAL XML | git, 1.4 GB | BSD-style (`TERMS_OF_USE.md`) | Dormant since 2023-04-21 | 507 Cisco configuration-aware definitions | Version-only definitions are not negatives |

## Real samples

Record history, CVE-2025-5777 (`cves/2025/5xxx/CVE-2025-5777.json`, 20 revisions):

```
2025-06-17 eba1d28074 | Insufficient input validation leading to memory overread on the NetScaler Management Interface NetScaler ADC and NetScaler Gateway
2025-06-24 0b2cd5aa79 | Insufficient input validation leading to memory overread when the NetScaler is configured as a Gateway (VPN virtual server, ICA Proxy, CVPN, RDP Proxy) OR AAA virtual server
```

Cisco CSAF `tracking.revision_history`, cisco-sa-wlc-file-uplpd-rHZG9UfC, version 2.0.0 on 2025-06-06: "Added two more affected features. Updated the vulnerable configuration conditions. Added a workaround and mitigations."

Reference and extraction, cisco-sa-20190327-nbar (six OVAL definitions; the test exists twice with identical content, `tst:10513` for ios and `tst:10683` for iosxe [CORRECTED: first draft said one test]):

```
OVAL  ios:line_test  comment "NBAR is in use"  show_subcommand "show ip nbar control-plane | include NBAR state"  config_line pattern match "\bACTIVATED\b"
MODEL {"feature":"NBAR (Network-Based Application Recognition)","kind":"feature_enabled","polarity":"enabling",
       "check_command":"show ip nbar control-plane | include NBAR state","match_pattern":"NBAR state(?: is|:)\\s+ACTIVATED\\b",
       "condition_true_when":"pattern_present","example_line":"NBAR state is ACTIVATED","default_state":"not_stated"}
```

A wrong-observable verdict (cisco-sa-20161005-catalyst): "Condition matches the text, but the regex hits ACEs in any ACL, not only ones applied as a PACL."

MSRC mitigation article used as an enabling condition (CVE-2023-36573): "The Windows message queuing service, which is a Windows component, needs to be enabled for a system to be exploitable by this vulnerability... You can check to see if there is a service running named Message Queuing and TCP port 1801 is listening on the machine."

## Implications for building the product

**Version detection.** Hardware or platform scoping is 12% of Cisco predicates and half of the hardware reference tests were only partly reproduced. Treat model and line-card scope as inventory data from the advisory product tree, not as an extracted predicate. [INFERENCE from 2.2]

**Configuration-condition detection.**
- It is not a niche: one KEV-class CVE in five states a precondition (29% for appliances, where 43% also list a mitigation setting). It is also not the majority: two thirds are silent. Position it as triage precision on the exploited set, with three result states (note 13). [INFERENCE from finding 1]
- The collector backlog, not the model, bounds coverage: 41.6% of KEV-class preconditions are reachable with generic collectors, 34.2% need per-product collectors (application config discovery, admin APIs, plugin state, appliance APIs). Start with network CLI types, where five collectors cover 88% of Cisco predicates and 82% of six-vendor predicates sit on generic types. [INFERENCE from finding 3] [ADDED: "generic" here means one collector design (run a read-only command, match a pattern), not one implementation. Each vendor CLI still needs its own transport, command allow-list and output normalisation, and OVAL offers no ready schema for Arista, Fortinet or NetScaler.]
- Advisories give a literal check for 14% of explicit CVEs and state the default for 16%. The product needs its own per-feature knowledge base (command, pattern, default by release). That asset is reusable: "HTTP server enabled" recurs across dozens of Cisco advisories. [INFERENCE]
- Reachability and exposure conditions are 14.5% of enabling preconditions. They need the scanner's vantage point, which a credentialed config reader does not have. Keep them as a separate fact type. [INFERENCE]

**Content update pipeline.**
- Re-extract on every advisory revision. Budget for 28% of Cisco advisories being revised and 4 to 8% changing configuration, mitigation or affected-product content [CORRECTED: 8% includes product-list updates; 4% for configuration and mitigation wording alone]; for exploited appliance bugs assume the conditions will change within the first week. Subscribe to CSAF `revision_history`, MSRC `revisions` and vendor timelines, not to CVE `dateUpdated` alone: the record lags or never changes. [INFERENCE from finding 4]
- Ship a predicate with the advisory revision it was derived from, and downgrade to "condition unknown" when the source revises until re-extraction completes. [INFERENCE]
- No vendor advisory text could be read with a plain HTTP client for 44% of the sampled CVEs (36.5% of the KEV stratum). The ingestion tier needs per-vendor adapters (structured APIs where they exist, a rendering fetcher for Salesforce portals). [INFERENCE from finding 1]

**AI authoring.**
- A mid-tier model suffices for extraction: about 0.06 USD per advisory for two runs and adjudication. Volume cost is negligible beside review and collector work. [INFERENCE from 2.7]
- Automated gates that worked here and cost nothing: verbatim evidence check, verbatim command check, two-run agreement (flags 14 to 20% for adjudication). Keep `check_command` (quoted) and `suggested_command` (model's own) as separate fields; all observable errors sit in the second. [INFERENCE from 2.6]
- The review queue should target the measured failure: wrong observable 16 to 17%, narrower pattern 21%. That requires replay against a corpus of real configurations with known feature state, which is the missing asset. Text-only review cannot catch a regex that misses the default output format. [INFERENCE]
- OVALRepo is usable as a regression set for recall and pattern shape on Cisco, under its BSD-style terms, but not for precision. [INFERENCE from 2.2]

## Open questions

1. What is predicate accuracy against real device state? Needs a labelled configuration corpus (lab images or donated configs) for at least Cisco, Fortinet, Palo Alto and NetScaler.
2. Does a human rater agree with these labels? A 100-item human-labelled subset would turn the single-family caveat into a number.
3. How do the rates change when the unreadable 44% of advisories (Ivanti, Juniper, Broadcom and similar) are fetched with a rendering client?
4. How many distinct features sit behind the predicates? The reuse rate decides the size of the per-feature knowledge base. The 505 Cisco predicates have not been clustered.
5. What does a per-product collector cost to build and maintain, and which 20 products cover most of the 34.2%?

## References

- CISA KEV JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- EPSS daily scores: https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
- CVE Services API: https://cveawg.mitre.org/api/cve/CVE-2025-5777
- CVE List V5: https://github.com/CVEProject/cvelistV5 (commit 1eef2d83da2d75d174977520bc61e46bb89b133c)
- CIS OVALRepo: https://github.com/CISecurity/OVALRepo (commit 5546ec1be39fc08d243310fb016467ae98fca591)
- OVAL language: https://github.com/OVAL-Community/OVAL (commit 2f140ee5c5dd1ed9606fcd5afc301f6baeb48706)
- Cisco CSAF: https://www.cisco.com/.well-known/csaf/index.txt , https://www.cisco.com/.well-known/csaf/provider-metadata.json , https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/cisco-sa-20160928-dns/csaf/cisco-sa-20160928-dns.json
- MSRC: https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2024-21412 , https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2024-Jul
- Palo Alto Networks: https://security.paloaltonetworks.com/json/CVE-2024-3400
- Fortinet: https://fortiguard.fortinet.com/psirt/FG-IR-24-015
- Arista: https://www.arista.com/en/support/advisories-notices/security-advisory/19844-security-advisory-0098
- Citrix: https://support.citrix.com/external/article/691941/citrix-session-recording-security-bullet.html
- SonicWall PSIRT API: https://psirtapi.global.sonicwall.com/api/v1/vulndetail/?advisory_id=SNWLID-2025-0002
- OSV API (GitHub advisories): https://api.osv.dev/v1/vulns/
- arXiv: https://arxiv.org/abs/2509.24037 , https://arxiv.org/abs/2505.13895 , https://arxiv.org/abs/2604.01977 , https://arxiv.org/abs/2612.31458
- Local artefacts: `/home/user/cve-scanner-research/analysis/gap18/` (`scripts/`, `prompts/`, `data/`, `llm_out/`)
- [ADDED] Citrix NetScaler bulletin for CVE-2025-5777: https://support.citrix.com/external/article/CTX693420
- [ADDED] Intruder, "Can We Trust AI To Write Vulnerability Checks?" (sponsored, 2025-09-29): https://www.bleepingcomputer.com/news/security/can-we-trust-ai-to-write-vulnerability-checks-heres-what-we-found/
- [ADDED] ProjectDiscovery, "From CVE to Template" (2024-12-10): https://projectdiscovery.io/blog/future-of-automating-nuclei-templates-with-ai
- [ADDED] MSRC CVRF month used as an extra check: https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Apr

## Verification log

Adversarial check run on 2026-12-24 (UTC). Every computed statistic below was recomputed with independent scripts from the stored labels and model outputs in `analysis/gap18/`, and every external count was re-fetched from the primary source. Verification scripts and downloads: `/tmp/claude-0/s/972188543131/scratchpad/verify-gap-01-18-precondition-base-rate-and-extraction-pilot/`. "Confirmed" for a rate means the arithmetic and the sample reproduce; it does not make the underlying model-written labels ground truth.

| # | Claim checked | Verdict | Evidence |
|---|---|---|---|
| 1 | KEV 2026.12.23 has 1,867 entries, 1,001 added from 2023; sample of 400 splits 72, 80, 97, 151; EPSS v2026.06.15 has 17,961 above 0.1 and a pool of 2,473 | Confirmed. Feed re-downloaded; both samples regenerate identically from seed 20261224; `forensicTriage` is a key in the feed | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json , https://epss.empiricalsecurity.com/epss_scores-current.csv.gz |
| 2 | Base rate table: 19.1% explicit, 15.1% strict, 28.5% with implicit, 67.1% silent, strata and vendor-text columns, vendor class rows | Confirmed as arithmetic over `labels_final2.json` (105, 83, 157 and 369 of 550; every cell reproduced). Caveats added on the silent audit and on label instability at the reachability boundary | `analysis/gap18/data/labels_final2.json` |
| 3 | 11 of 550 CVE records fill `configurations`, 26 `workarounds`, 46 `solutions` | Confirmed. All 550 records re-fetched from CVE Services (550 HTTP 200); counts identical; the 11 are Palo Alto 8, Juniper 2, Arista 1 | https://cveawg.mitre.org/api/cve/CVE-2024-3400 |
| 4 | Condition stated only outside the record for 36.2% of explicit CVEs; `configurations` carries it for 6.7%; literal check for 14.3%; default stated 15.5%; credential unknown 84.5% | Confirmed (38, 7 and 15 of 105; 31 and 169 of 200) | `analysis/gap18/data/labels_final2.json` |
| 5 | Labeller agreement 522 of 550, kappa 0.90, 95.6% binary | Confirmed | `analysis/gap18/llm_out/label_sonnet_r1.jsonl`, `label_sonnet_r2.jsonl` |
| 6 | JovalCM: 2,802 definitions (2,190 Windows, 612 Cisco), 507 with a non-version test (419, 58, 30 by year), 324 advisories; repository dormant since 2023-04-21; BSD-style terms | Confirmed by an independent parse of OVALRepo at commit 5546ec1, which is still the remote HEAD | https://github.com/CISecurity/OVALRepo |
| 7 | Corpus A results: 159/160 detected, 238/318 feature matched, command 78.2% plus 14.7%, pattern 57.6% equivalent and 21.0% narrower, polarity 95.0%, end to end 135/318 and 168/318, regex cross-test 71.1% and 32.7%, 22 of 30 version-only advisories with 42 enabling predicates | Confirmed from the stored judge output and by re-running the functional cross-test. Contamination and selection caveat added | `analysis/gap18/llm_out/A_judge1_opus.jsonl`, `A_judge2_opus.jsonl` |
| 8 | Corpus B: precision 50/53, recall 50/51, predicate recall 67/68, judge 157/172, unsupported 1/157, mitigation recall 34/36 | Confirmed as computed; wording corrected. 94.3% excludes 11 optional-only advisories (78.1% if counted as false positives); 157/172 is implied recall, not a lower bound; gold matching is by keyword regex | `analysis/gap18/scripts/32_B_score.py`, `data/gtb_gold.py` |
| 9 | MSRC: 29 of 1,373 Microsoft-issued CVEs in five CVRF months carry a Mitigation or Workaround remediation; 1,287 carry an FAQ; one month is 23.9 MB | Confirmed (months 2023-Oct, 2024-Jul, 2025-Mar, 2026-Feb, 2026-Sep re-downloaded). Caveat added: all 29 fall in two months; 2026-Sep supplies 998 of the 1,373 | https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2023-Oct , https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Sep |
| 10 | Error taxonomy: wrong observable 16.8% and 16.0%; missed default 4.8% and 1.0%; invented command 0 of 239 and 0 of 23; model supplied its own command for 49% and 82% | Confirmed (21/125, 33/206; verbatim check re-run against the task texts; 246/505 and 169/206) | `analysis/gap18/llm_out/A_judge2_opus.jsonl`, `B_judge2_opus.jsonl` |
| 11 | Run-to-run agreement 96 to 97% class, F1 0.94 to 0.96, 80 to 86% identical; cost 5,272 input and 1,441 output tokens and 0.025 USD per Cisco advisory; Haiku 0.0012 USD and 7.0% non-verbatim evidence | Confirmed. Model IDs are `claude-sonnet-5-6`, `claude-opus-5-6`, `claude-haiku-5-5`; implied rates equal list price. Totals of 2,465 calls and 43.44 USD need two pilot files outside `analysis/gap18/llm_out/` (stored files: 2,457 and 43.29). Lenient-match caveat added | `analysis/gap18/llm_out/*.jsonl` |
| 12 | 48-type catalogue: 89.6% expressible, 41.6% generic, 34.2% per-product, 13.9% remote, 7.9% not observable; Cisco 97.6%; six vendors 81.6%; 16 types cover 80% | Confirmed as arithmetic over `map_result.json` (84, 69, 28 and 16 of 202; 493/505; 168/206). Corrected the OVAL reading: 81.6% is by mechanism only, at most 46.1% in literal OVAL | `analysis/gap18/data/map_result.json`, `catalogue.json` |
| 13 | OVAL 5.12.3 has 258 tests, 147 deprecated, 111 live; catalogue references 63 of the 111 | Corrected: 148 deprecated, 110 live; 62 live references plus the deprecated `junos:xml_config`. Note 11 carries the same off-by-one | https://github.com/OVAL-Community/OVAL (`oval-schemas/junos-definitions-schema.xsd`, commit 2f140ee) |
| 14 | Cisco CSAF: index lists 2,902 documents from 2017 to 2026; older advisories resolve under `contentjson`; 28.0% of 150 revised; 8.0% changed precondition content | Counts confirmed (index re-fetched, identical; 150 documents re-fetched; 42 and 12 of 150). Interpretation corrected: 6 of the 12 are product-list updates; 4.0% for configuration or mitigation wording | https://www.cisco.com/.well-known/csaf/index.txt |
| 15 | MSRC revisions: 25.4% of 67 mention FAQ, mitigation or workaround changes; Palo Alto 7 of 11 | Corrected: 12 of 67 (17.9%) match FAQ, mitigation or workaround; 3 of 67 a mitigation. Palo Alto 7 of 11 by the wide pattern, 5 of 11 on reading | `analysis/gap18/data/adv_meta.json`, https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2024-21412 |
| 16 | cvelistV5: CVE-2025-5777 description gained its precondition 7 days after publication; CVE-2024-3400 was revised after 3 days; 3 of 485 genuine precondition revisions | Both diffs confirmed at the stored commit IDs through raw.githubusercontent.com; 485, 18.8% and 16 candidates reproduce. "3 genuine" is the analyst's reading and was not re-judged. Added the second CVE-2024-3400 change on day 7 | https://raw.githubusercontent.com/CVEProject/cvelistV5/0b2cd5aa7915608b696f0ff7f8e77c553959917f/cves/2025/5xxx/CVE-2025-5777.json , https://raw.githubusercontent.com/CVEProject/cvelistV5/adbe691316f126e690e9c74e6758b068a9f0d5a8/cves/2024/3xxx/CVE-2024-3400.json |
| 17 | arXiv 2505.13895 VulCPE precision 0.766 and coverage 0.926; 2604.01977 RuleForge AUROC 0.75 and 67% fewer false positives; 2509.24037 has no extraction metric; 2612.31458 Holdfast is a design paper | Confirmed against the four abstracts. Holdfast states "it reports no empirical results" | https://arxiv.org/abs/2505.13895 , https://arxiv.org/abs/2604.01977 , https://arxiv.org/abs/2509.24037 , https://arxiv.org/abs/2612.31458 |
| 18 | No published precision or recall for advisory-to-predicate extraction | Not refuted in five more searches; remains INFERENCE. Two adjacent vendor accounts added | https://projectdiscovery.io/blog/future-of-automating-nuclei-templates-with-ai |
| 19 | Rate "roughly doubles" in the exploited set against note 17 | Corrected: not like for like. Description-only rates are 11.8% [9.4, 14.8] here and 8.3% [3.6, 18.1] in note 17; the intervals overlap | `notes/17-empirical-data-quality.md` finding 4 |
| 20 | SonicWall PSIRT API returns `regex_patterns` | Corrected: the field is `patterns` | https://psirtapi.global.sonicwall.com/api/v1/vulndetail/?advisory_id=SNWLID-2025-0002 |
| 21 | Sample quotes: NBAR OVAL test, MSRC CVE-2023-36573 mitigation text, Arista "Required Configuration for Exploitation", Citrix "Pre-conditions", Palo Alto `configurations`, `workarounds`, `timeline` | Confirmed, with two small corrections (the NBAR test exists once per platform; Citrix also uses "Pre-requisites") | https://support.citrix.com/external/article/CTX693420 , https://security.paloaltonetworks.com/json/CVE-2024-3400 |

Not checked: the hand audits themselves (20 of 24 explicit, 22 of 22 judge rows, 30 of 30 mappings, the 51 unmatched corpus B predicates) beyond a cue-word scan of the 20 silent items and a full read of three of their advisories; the appliance-CNA grouping (n = 77); the Juniper, Ivanti and Progress portal character counts; cvelistV5 clone statistics (87,692 commits, 549 MB).

Omissions found and added: training-data contamination and selection in corpus A; the literal OVAL platform gap for Arista, Fortinet and NetScaler; the bursty MSRC mitigation rate; product-list updates inflating the volatility figures; two vendor accounts of AI-written checks that name weak matchers as the main fault.
