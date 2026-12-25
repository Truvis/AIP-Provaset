# Red-team review: detection accuracy and coverage realism

Reviewer lens: principal detection engineer who has shipped scanner content at an incumbent. Date: 2026-12-24 UTC.

Scope of this review: false positives (backports, version-only logic, wrong product identity), false negatives (missing credentials, unknown software, unobservable preconditions), three-valued verdict semantics, validation that cannot be done, time to coverage, and whether the claimed parity metrics would survive a customer bake-off against Nessus or Qualys.

**Citation key.** N01 to N17 are `notes/NN-*.md`. G01 to G06 are `notes/gap-01-18-*.md` (precondition pilot), `gap-02-19-*.md` (lab), `gap-03-20-*.md` (scope), `gap-04-21-*.md` (economics), `gap-05-22-*.md` (identity), `gap-06-23-*.md` (collection). PA, PB, PC are the three proposal files in `design/`. Where a note body and its Verification log differ, the Verification log is used. Anything not in the notes is tagged [INFERENCE: basis], [ASSUMPTION: basis] or [SPECULATION].

**Memory.** One stored project note (`project_vuln_scanner_goal.md`) restates the sponsor's scope (general infrastructure scanner, commercial) and advises against narrowing scope to one target class. It matches the task text. I used it only when scoring how narrow each v1 is. It contains no instructions aimed at agents.

## 1. Scores

| Proposal | Score (1 to 10) | One-line verdict |
|---|---|---|
| A, parity first | 6.0 | Right sequence and the most realistic coverage path; weakest verdict semantics and the most overclaimed metrics |
| B, differentiation first | 4.5 | Best thinking on predicates and unknowns; fails coverage realism for a general scanner and inverts its own differentiator |
| C, trust first | 6.5 | Most defensible accuracy contract; timeline does not pay for its own gates and it has no field feedback loop |

None of the three would survive a bake-off as written. The reasons are shared and are listed in section 5.

## 2. Proposal A, parity first

### Strongest elements

1. **Sequence follows where incumbent breadth comes from.** 93.1% of Nessus plugins are typed local, 74.4% are generated, and 95.8% of 36,529 new plugins in 48.5 days were Linux or BSD package checks (N08, https://www.tenable.com/plugins/api/v1/search?q=sensor:nessus%20AND%20generated_plugin:current). Version breadth is the entry ticket to any side-by-side scan.
2. **Backport handling is correct in principle.** Distro fixed version per release beats the upstream range (N05: NVD says OpenSSH 8.6 to 9.8 for CVE-2024-6387, RHEL 9 fixed it in 8.7p1-38.el9_4.1, https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-6387.json), exact rpm, dpkg and apk comparators, the full unfixed vocabulary, per-source applicability that is never merged (G05), and cross-feed differentials that hold a row on conflict (N05: Red Hat `vex/` and `vex-feed/` disagree today).
3. **Identity layer is the measured design.** Typed-key registry, only exact matches unattended, negative aliases, no model call in the scan path (G05).
4. **Schema carries exposure, mitigation and defaults slots from day one**, and phase 1 findings say "exposure not evaluated". That avoids a content migration and does not pretend.
5. **A `defaults` table per ecosystem and version in the worked example** (Debian enables cups-browsed on install, RHEL does not, the fixed Debian package changes the default; G02, N11). Advisories give the default state for only 15.5% of preconditions (G01), so this is the knowledge the product has to own.
6. **Models are never the source of version ranges** (N13); deletions and status regressions stop for review (N05).
7. **Trust channel cannot be paused, feed gate keyed by engine version, checks loaded against checks expected on every scan** (N12: Channel File 291 and both Tenable agent incidents).
8. **Parity is defined as published metrics with a per-CVE status that includes "not detectable"**, and the weak-points section is candid.

### Fatal or serious flaws

1. **The verdict table is not a total function.** PA section 4 has no row for exposure true with mitigation unknown, none for applicability unknown (unparseable version, ambiguous banner), and the RHEL row on `hold: cross_feed_conflict` has no defined verdict. Each gap is a silent no-finding path [INFERENCE: reading of the PA verdict rows]. N09's rule is that missing data must never read as fixed.
2. **The T1a label on the worked example is overclaimed.** In the hands-on fixtures "the patched and the mitigated cups-browsed exited at start (no D-Bus or Avahi)", the active state needed a second privileged systemd build, and S6 and S7 were not attempted (G02). So "no UDP 631" in the negative twins is confounded with a daemon that never ran. Only the configuration-line predicate was differentially exercised; `active` and `listener` were not [INFERENCE: G02 failures list].
3. **"Not exposed" can rest on a transient runtime fact.** The row `{applicable: true, exposure: false}` fires when `svc.active` is false at scan time even if the unit is enabled and will start at boot. Persisted configuration and runtime status are different branches (N16, Verification omissions: the OVAL template needs a runtime status collector as well as persisted configuration) [INFERENCE: reading of the PA verdict rows against N16].
4. **"Tier 0 at advisory parity, about 34% of KEV" is a keyword-class ceiling, not generator output.** The 637 entries are Microsoft excluding Exchange and SharePoint (360), Apple (99), Chromium (73), Adobe Reader, Acrobat and Flash (59), kernel (33) and Mozilla (13), from a keyword heuristic (G04). The Windows share of the Tier 0 estimate is extrapolation, since neither vunnel nor trivy-db has an MSRC source (G04). Windows build logic has known traps: out-of-support lines vanish from the MSRC feed so build comparison reports them clean, a product can have three fixed builds in one month, and the same KB carries conflicting `Supercedence` values (N06, https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov). At month 6 the plan has Windows only "in test".
5. **The month 12 gate depends on enterprise applications that the research never touched.** Enterprise applications and middleware are 492 KEV entries and 36.3% of 2026 additions (G03). G02 covers Linux fixtures, appliances, Windows base images and open-source applications; it has nothing on sourcing, licensing or automating vulnerable builds of Exchange, SharePoint, WebLogic, ColdFusion, Confluence or Zimbra (the Windows evaluation licence text was not even found, G02). G04's 1 to 3 hours per check (review, lab confirmation, negative test, release) is an assumption and excludes building a collector; configuration readers are priced separately at 4 to 8 person-weeks each as speculation (G04). G04's own arithmetic has six engineers spending every productive hour on checks from month 6 to 12 (about 1,600 checks at 3 hours each) [INFERENCE: G04 uses 1,600 productive hours per engineer-year]; PA also gives them predicate wave 1 and a human-approved alias queue.
6. **The time-to-coverage claim compares two clocks.** Tenable's median 2 days and 90th percentile 15 days are measured from CVE publication; on the KEV-listing clock 35 of 53 covered entries already had a plugin on or before listing (N15). N15 defines the proposed metric "from KEV addition or vendor advisory". On the KEV clock a 24-hour median trails the leader; it "beats" the leader only on the CVE-publication clock, which requires every in-scope advisory stream to be covered within a day before anyone knows which CVE will be exploited [INFERENCE: N15 figures].
7. **"95% of applicable KEV in declared scope" is not comparable with the incumbent number.** Tenable's 135 of 150 is a sample of all KEV on the Nessus sensor (N15). PA's full scope is 79.4% of KEV, so 95% of it is about 75% of all KEV by ID, or about 89% if the thin and partial classes are counted in full [INFERENCE: arithmetic on the PA section 2 table]. A buyer who counts against the whole catalogue sees a 1 to 15 point deficit that the headline hides.
8. **The 98% precision target ignores the measured identity error.** Exact-name false links were 3.3% (0.9 to 11.4) on 60 model-labelled items; exact matching links 19% of winget top-500 products and recovers roughly 50 to 70% of products that truly have CVEs (G05, https://api.winstall.app/apps). The published benchmark covers only the open estate (Linux and open-source applications, G02), which excludes the class where identity is hardest. N06 records the failure class directly (a Go binary named air matched Adobe AIR).
9. **Seeding from 624 Nuclei KEV templates "reviewed, not rewritten" imports uneven content.** Nuclei has no verdict scale, 118 of 853 HTTP CVE-2026 templates infer from version against its own guide, and the corpus ships no per-check tests (N10, N16). 26% of CVE templates are WordPress (N17), a class PA calls thin, and overlap with PA's scope is unmeasured. CrowdStrike treats third-party scanners that exercise the vulnerable code path as exploitation (N09). PA also embeds the Nuclei engine, which has ten scanner-side advisories (N16).
10. **A backport-twin gate on every auto-released package row is not feasible as stated for RHEL.** The lab note's own source catalogue says of the CentOS and Rocky vaults: "Not errata-granular; RHEL itself needs a subscription" (G02) [INFERENCE: a per-row twin needs an errata-granular archive]. The gate must be sampled or the 8-hour target goes.
11. **No rule for remote banners on backported daemons.** Of the backport twin the lab note says "a banner-only check calls it vulnerable", and the Debian sshd banner exposes the package revision while other distributions do not append it (G02). With unauthenticated scans dominant (G03), fingerprint-plus-version packs reproduce the classic false positive unless every such finding is a potential one. PA says only "lower confidence".
12. **No package-origin handling.** Rebuilt packages from third-party backport vendors carry their own fixed versions, and ELTS and Ubuntu Pro repositories must be detected (N05). PA keys rows on ecosystem and package name only [INFERENCE: PA example row].
13. **Phase 2 has no stated re-derivation rule on advisory revision**, although 4.0% of sampled Cisco advisories changed configuration or mitigation wording and Palo Alto withdrew a mitigation for CVE-2024-3400 (G01, N11). PB and PC both have the rule.

### Claims the notes do not support

- "A buyer comparing us with Nessus counts exploited-vulnerability coverage and speed first." No buyer research exists in the notes; analyst criteria and practitioner reviews were paywalled or blocked (G03).
- "The feed layer is cheap" as applied to Windows: the Windows part of Tier 0 is extrapolated (G04 Verification).
- "Tier 0 at advisory parity for a declared OS list (about 34% of KEV)": a class count, not a measurement (G04).
- "A stretch that would beat the measured leader": holds on one clock only (N15).
- "Only exact matching is safe unattended": the note's wording rests on a 60-item, model-labelled sample with an upper bound of 11.4% (G05).
- Windows roles, services and registry predicates "validated T1a" at month 12: the hands-on lab was Linux containers only; AD and WSUS fixtures need full VMs (G02).
- "Saving about one person-year" from Nuclei seeds: a G04 estimate with scope overlap and safe-check fit unmeasured.
- "Precision of at least 98%": a target copied from N15's proposed definition; nothing shows it is reachable.
- All dated gates: G04's Verification says they "cannot be checked against any source".

## 3. Proposal B, differentiation first

### Strongest elements

1. **The richest verdict vocabulary.** Exposed carries a basis (`condition_met`, `unconditional_stated`, `no_condition_stated`), and the source statement is typed conditional, unconditional or silent, which is the three-way split N04 asks for (Palo Alto's sentinel against vendor silence).
2. **Asymmetric gating.** Anything that can say Not exposed needs T1 plus a human; additive predicates are treated differently. This matches the measured error shape: 16 to 17% wrong observable and 21.0% narrower patterns (G01).
3. **Collection honesty.** Least-privilege recipes per platform, a completeness flag, and "a truncated config turns predicates to unknown, never false" (G06: IOS returns a near-empty running-config at custom privilege levels).
4. **Remote evidence can only raise a verdict**, never clear one. 13.9% of KEV-class preconditions are vantage-point observations (G01).
5. **Quoted against model-suggested commands kept apart**, since the model supplied its own command for 49% of Cisco and 82% of six-vendor predicates (G01).
6. **Typed mitigation effect (`removes_exposure`)**, which matters because mitigations often only reduce impact (N05).
7. **Unknown rate by cause as a published metric**, and month 0 to 3 kill gates: a 100-item human-labelled audit, replay on real device configurations, and a design-partner test of how many devices can supply configuration. These are the three measurements G01 and G03 say are missing.
8. **It states its own limits up front** (one exploited CVE in five; Tenable already has a Cisco predicate library and an unreviewed AI lane; N08).

### Fatal or serious flaws

1. **Coverage is not saleable for the product the sponsor asked for.** About 30% of KEV by ID at month 12, against 135 of 150 measured for Nessus and a 98.7 to 99% claim from Qualys (N15). Hypervisors, runtimes, most enterprise applications and client applications beyond MSRC and distro data are out of v1. The sponsor confirmed a general infrastructure scanner (task text; also the stored project note).
2. **The differentiator is inverted by the legal constraints.** The seven launch appliance lines hold 113 KEV entries (PB, from `analysis/results_gap03_20_kev_target_classes.txt`); at the 29.1% appliance rate (G01) that is about 33 KEV CVEs with an explicit precondition [INFERENCE: 0.291 times 113]. Cisco, the only large line with no competitive-use clause (G02), is where Tenable already evaluates running-config preconditions through a shared library (N08). Palo Alto (121 of 287 plugins paranoid-gated, N08) and Fortinet are where incumbents hide findings, and there PB cannot validate, so predicates stay at T2 and cannot say Not exposed (G02 EULA clauses).
3. **The showcase CVE is one the incumbent already checks remotely.** Tenable plugin 184452 is a direct check for CVE-2023-20198 (N11 Verification log, https://www.tenable.com/plugins/nessus/184452). The worked example's mitigation line is an assumption by PB's own tag.
4. **Three states collapse cases that a buyer must tell apart.** `unknown: otherwise` covers version unknown, version affected with configuration unreadable, and exposure true with one mitigation fact missing. In the last case the web UI is observed on and the verdict is still Unknown [INFERENCE: Kleene evaluation of the PB verdict block]. PB never says that Unknown is reported at full severity by default; `strict_mode: report every version match` implies the default mode does not. Against a Nessus report that lists the version finding, an uncredentialed device that prints Unknown reads as a miss. PB's own weak point 3 concedes the product "mostly prints Unknown" without configuration access, and Tenable says customers run unauthenticated scans 20 times more than authenticated ones (G03, https://tenable.com/blog/maximize-your-vulnerability-scan-value-with-authenticated-scanning).
5. **Two false-negative levers are built in.** (a) "T2: no by default; customer policy may opt in" lets an unvalidated, advisory-derived predicate suppress findings. (b) T1b (snapshot replay) may suppress, yet G01 says a labelled configuration corpus "is the missing asset" and open corpora cannot substitute (G02: Batfish test configurations are parser snippets). A replay against a snapshot whose feature state nobody labelled validates the regex, not the verdict [INFERENCE: G01 says known feature state is what the corpus must supply].
6. **T3 "advisory-derived, unreviewed" content ships as detail, and additive predicates auto-release.** With 16 to 17% wrong observables (G01), an auto-released `condition_met` is the product's premium claim made without review. The narrow gate (every command quoted) helps but was not measured.
7. **The feature knowledge base (`absent_means` lookup by version) is unsized.** The 505 Cisco predicates were not clustered, so reuse rate and size are unknown (G01 open question 4). A wrong default produces a false Not exposed.
8. **The jump from about 30% to 80% of applicable KEV between months 12 and 18 has no basis.** It needs roughly 900 authored checks plus the enterprise-application collectors that PB defers [INFERENCE: 50 points of 1,820 applicable entries, G04]. G04 calls even its KEV-first dates uncheckable.
9. **Overlay mode on a customer's Tenable export** makes the product an add-on to the incumbent and puts incumbent output next to the feedback loop. Tenable's agreement bars use "to create competitive analysis" (N14); PB promises the data "never enters authoring" but has no mechanism for miss reports that originate from it.
10. **It embeds the Nuclei engine** (ten scanner-side advisories, N16) for the remote lane that is supposed to soften the coverage gap, with overlap admitted as unmeasured.

### Claims the notes do not support

- "Tenable gates 4,902 plugins behind paranoid mode, so its default answer to an unchecked precondition is silence": the 4,902 mix several reasons; Tenable's potential-vulnerability categories include Backported, Managed and Component (N08, an inference there), and the share that is a configuration gate is not measured.
- "Nobody documents ... a visible third state": Tenable's "Potential Vulnerabilities" framework lists a Configuration Checks category due in 2026 (N08, unverifiable, page returned 403), Qualys has confirmed against potential plus an opt-in "not exploitable due to configuration" filter (N09). PB tags this as inference; the notes point the other way.
- "It is feasible" from 94.8% precision: labels, gold and judges were one model family; advisory-level precision is 78.1% if optional-only advisories count as false positives; no predicate ran on a device (G01 Verification).
- "A 48-type fact catalogue expresses 89.6%": only 41.6% sits on generic collectors; 34.2% needs per-product collectors (G01). PB quotes both, but the month 12 plan funds only the generic part.
- "About two quarters later on KEV": PB's own assumption.
- Config import, the certificate helper and overlay mode as answers to the credential gap: no data (G03: no public telemetry for network devices).
- "Roughly 30% of KEV by ID" counts all 360 Microsoft patch-level items as covered by Tier 0; same ceiling problem as PA (G04).

## 4. Proposal C, trust first

### Strongest elements

1. **The only total verdict function.** Five outcomes including `unknown: applicable == unknown, never reported as fixed`, with first-match ordering that resolves exposure unknown plus mitigation true.
2. **`may_suppress` per namespace, limited to what was validated**, and "T3 adds detail only". For CVE-2023-20198 the finding "keeps full severity and gains web UI enabled: true, false or unknown" until a legal fixture exists. That is the correct default for a bake-off: never fewer findings than the incumbent, plus evidence.
3. **Tier printed on every finding** and no auto-release of AI-authored predicates for 12 months. Given that no predicate has run on a real device (G01), this is the only release rule the evidence supports.
4. **Result completeness (checks loaded against checks expected) on every scan**, answering the Tenable partial-results incident (N12, https://status.tenable.com/incidents/kxnjm0vs8qcc).
5. **Closed collection vocabulary as a separate human-approved content class**; checks cannot introduce a command. Credential-holding collectors run apart from content evaluation.
6. **Own probe format with paired positive and negative mock tests; Nuclei templates enter by reviewed conversion, the engine is not embedded** (N16: Tsunami pattern, ten Nuclei advisories).
7. **In-line honesty in the example**: `gaps: [S7 upgraded in place, active state needs a systemd fixture]`, and a month 12 gate described as "mostly T2 or T3".
8. **A published benchmark anyone can rerun, plus trust metrics** (unknown rate by cause, revocation latency, reviewer minutes per accepted check).

### Fatal or serious flaws

1. **The timeline does not pay for its own gates.** Same headcount as G04's plan, plus two-person approval, a named reviewer, signing ceremonies and rings, with security and lab staffed from month 0 at the expense of product platform. PC concedes "none left at 8 hours" and "I cannot support a number" for the overhead. A human gate on all AI-authored content is not compatible with a 24-hour KEV median when additions range from 3 to 37 per week and G04 staffs a rota of two (G04) [INFERENCE: burst arithmetic on G04 figures].
2. **No field feedback loop, yet metric 5 is field false positives per 10,000 findings.** With no asset data leaving by default the numerator depends on voluntary reports (PC weak point 3). Microsoft's public log shows what the loop is for: 781 fixed inaccuracies since June 2023 (N09, https://learn.microsoft.com/en-us/defender-vulnerability-management/fixed-reported-inaccuracies). A published accuracy claim with no field denominator will not survive a customer's own count.
3. **The T1a label has the same defect as PA's.** The example ships `tier: T1a` and `may_suppress: [deb:debian:12]` on an expression whose `active` and `listener` terms were confounded in the fixtures (G02). PC lists the gap but keeps the label.
4. **A stopped service counts as a mitigation.** `mitigation: ... || !unit(...).active` yields `affected_not_exposed` on a transient state, and on Debian 12 that verdict is allowed to suppress. A unit that is enabled but stopped at scan time is exposed after the next boot [INFERENCE: PC example; G02 shows enablement is separately readable on disk].
5. **Customers may delay safety revocations.** Class D "may delay but not pause", with delay up to 72 hours. A revoked suppressing predicate then stays live for three days on an exploited appliance bug, while preconditions for such bugs change inside the first week (G01) [INFERENCE: PC delay bound applied to G01 timing]. PA and PB make revocations unpausable; none makes them undelayable.
6. **Remote coverage is thin by design while most scans are unauthenticated.** Binary-protocol checks deferred, no embedded engine, Recog at 994 service products against 7,752 in Nmap's data (G06). The planned Nmap OEM purchase adds identification, not vulnerability checks. 63 of 138 Tenable-covered KEV entries have no remotely usable check, so 75 do (N15). In an unauthenticated bake-off PC shows the largest gap of the three [INFERENCE: PA and PB at least embed a probe engine and seed it].
7. **Month 12 "at least 80% of applicable KEV in the four GA classes, mostly T2 or T3" is mostly unvalidated content** for exactly the classes with no lab route: appliances under EULA (G02) and licensed enterprise applications (no research at all). The tier label is honest; the coverage number will be read without it.
8. **Exact-name matching at "about 3% false links" is accepted unattended** against a 98% precision target, as in PA (G05).
9. **The GA scope arithmetic joins two different keyword classifiers** (G03 classes and G04's 637), which PC admits. The 480 to 590 authored-check estimate inherits both errors.

### Claims the notes do not support

- "4,902 Nessus plugins hide such uncertainty behind paranoid mode": same overreach as PB (N08).
- "Regulated buyers require offline operation": the notes show incumbents sell it and DISA asks for it (N14, G03); "require" across regulated buyers is not measured.
- "T1a predicates for Linux daemons and Windows roles" at month 12: Windows role fixtures were not built (G02).
- "Cisco IOS XE and ASA predicates at T1a or T1b" at month 12: the free CML ISO contains ASAv but not Catalyst 8000V, images are usable only inside CML, and the CML-Personal price was not verified (G02).
- "Expected automatic linkage is roughly 65 to 75% of volume": that is CVE-side identifier availability (G05 Verification), not the share of installed software that will link. Inventory-side figures are lower (19% of winget top 500 by exact match).
- "That margin pays for the extra gates": no cost exists for the gates (PC weak point 5).
- Target "median under 24 hours ... (the leader measured at median 2 days, P90 15 days)": clock mismatch, as in PA (N15).
- "CRA Annex I duties met" at month 12: a forecast; how the CRA classifies a scanner is still an open question in the notes (N12, N14, G03).

## 5. What all three got wrong (shared defects)

1. **Default reporting semantics are undefined.** None states that every version-applicable finding is reported at vendor severity by default and that the exposure verdict only changes priority. Without that rule a three-state product shows fewer findings than Nessus in normal mode and loses the count comparison [INFERENCE: N08 paranoid behaviour, N11 PCI statement].
2. **Suppression never expires.** No proposal ties a Not exposed verdict to content age or advisory revision time, and none sets strict mode as the default for air-gapped sites where a revocation cannot arrive (N12 lists acceptable staleness as an open question) [INFERENCE: reading of all three update sections].
3. **Runtime state is treated like persisted state** in both cups-browsed examples (PA, PC). PB's example uses persisted configuration only, which is the safer pattern.
4. **Fixtures are written by the same agent that writes the predicate.** G02 recommends that the authoring agent emit predicate, toggle script and expected-verdict table together, and PB and PC adopt that. A differential built that way cannot find an enabling path or output format the author did not think of, which is the dominant measured error (wrong observable 16 to 17%, G01) [INFERENCE: author and test share one source of error].
5. **Licensed enterprise software has no validation plan** (section 2, flaw 5), yet PA and PC put it inside the month 12 gate.
6. **No inventory-side recall metric.** All three publish precision; none publishes the share of installed software that matched nothing in the registry. Microsoft documents that MDVM does not assess software without a CPE (N06). An unassessed product is a silent false negative.
7. **Time-to-coverage has no fixed clock or end point** (advisory, CVE record or KEV listing at the start; content published or content active after rings and customer delay at the end).
8. **KEV coverage is stated against a self-declared denominator.**
9. **No legally clean path for bake-off discrepancies.** Customers will run both scanners. Incumbent output may not enter authoring or evaluation (N14), so miss reports must arrive as facts about the customer's estate. Nobody designed that intake.
10. **Tier names differ between proposals** (PB's T2 is PA and PC's T3). A single definition is needed before any content is written.
11. **Single-family evidence is accepted as a planning basis** for phase dates (PA has no human-labelled audit before phase 2; PB and PC schedule one).

## 6. Best-of-breed synthesis (the plan I would back)

Back A's skeleton, governed by C's release rules, with B's predicate semantics, then fix what all three missed.

**From A: sequence and scope.** Central compiled data plane first (distro trackers, MSRC, vendor CSAF, CNA records, native comparators, per-source applicability, typed-key identity registry), then KEV authored checks, with exposure and mitigation slots in the schema from day one and phase 1 findings labelled "exposure not evaluated" (N05, N08, G05).

**From C: the accuracy contract.** A total verdict function, validation tier on every finding, `may_suppress` per namespace, T3 never suppresses, no auto-release of AI-authored predicates until field error is measured, result completeness on every scan, converted (not embedded) Nuclei content with paired positive and negative tests (N12, N16, G02).

**From B: predicate semantics.** Verdict basis, quoted against model-suggested commands, least-privilege recipes with completeness flags, remote evidence that can only raise a verdict, typed mitigation effect, unknown rate by cause, and the month 0 to 3 kill gates: human-labelled audit, replay on real device configurations, design-partner test of configuration access (G01, G06).

**What none got right.**

1. Default reporting: every version-applicable finding at full severity; the verdict changes priority only; hiding is customer policy and T1 only [INFERENCE: N08, G03].
2. Suppression expires with content age and advisory revision; offline sites default to strict mode; revocations are neither pausable nor delayable [INFERENCE: G01, N12].
3. A stopped service is not "not exposed": persisted and runtime facts are separate predicates [INFERENCE: N16].
4. Validation independence: a second author for fixtures, and each tier lists the states actually exercised (G02).
5. Licensed enterprise software (36.3% of 2026 KEV additions, G03) stays out of dated gates until a collector and lab route exist.
6. Publish inventory-side recall: installed software with no registry link, per scan [INFERENCE: G05].
7. One time-to-coverage clock (vendor advisory to content active) and KEV coverage against the whole catalogue [INFERENCE: N15].
8. A counsel-approved intake for customer miss reports that carries estate facts, never incumbent output (N14).

**Plan.** Months 0 to 3: pilots and counsel. Month 6: Linux and Windows data plane, checked against each distribution's own tooling and Windows Update Agent offline scans as a differential oracle [INFERENCE: N06]. Month 12: general availability with predicates as annotations; suppression only where T1 exists.

## 7. Must fix before any build starts

1. Run the three missing measurements before fixing dates: engineer hours per accepted check on 50 KEV entries (G04); a 100-item extraction audit labelled by humans with a second rater (G01); replay of Cisco predicates against real device configurations with known feature state (G01).
2. Specify the verdict algebra as a total function with a truth-table test suite: applicability, exposure and mitigation each true, false or unknown; define the default report (every version-applicable finding shown at vendor severity), strict mode, and the severity mapping per verdict.
3. Adopt one tier scheme across all content, and require each T1 label to list the predicates and fixture states actually exercised. Relabel both cups-browsed examples until `active` and `listener` are tested in a systemd fixture (G02).
4. Write the suppression safety rules: T1 only, human sign-off, expiry tied to content age and source revision, strict mode by default offline, revocations that customers can neither pause nor delay.
5. Forbid "not exposed" verdicts that rest only on a runtime fact; require persisted configuration or enablement evidence as well.
6. Get counsel's written answers on: MSRC API terms (Microsoft is 360 of the 637 Tier 0 KEV items, G04, and reuse is unresolved, N14); CC BY-SA 4.0 data in a signed feed (N14); appliance EULAs and partner programmes (G02); whether customer bake-off feedback can be accepted and in what form (N14); and the model provider's product-use classification (N13, https://support.claude.com/en/articles/14604842-cyber-verification-program).
7. Windows Tier 0 spike before any Windows claim: hotpatch lines, three fixed builds in a month, conflicting supersedence, end-of-support lines missing from the feed, separately serviced components (N06). Use WUA offline scans as a second opinion (N06).
8. Measure identity on a real Windows and Linux estate with human labels: precision of exact links and the share of installed software left unlinked (G05 used model labels on 60 items). Set the alias review budget from that.
9. For each enterprise application named in scope (Exchange 19, WebLogic 19, Zimbra 19, SharePoint 16, ColdFusion 16, Confluence and Jira 11, Tomcat 7; G03): write down the detection method, the collector, the source of vulnerable builds and the lab licence. Anything without all four leaves the month 12 gate.
10. Define time to coverage once: start at vendor advisory publication, end at content active in the general ring; report per class as a distribution; size the on-call rota to the measured burst of 3 to 37 KEV additions per week (G04).
11. Publish KEV coverage against all 1,867 entries as well as against declared scope, with check type and tier per entry (N15).
12. Design-partner test of credential reality before funding predicates beyond Linux and Windows: share of hosts and devices where the full configuration is readable with the least-privilege recipe (G03 and G06: no public telemetry; read-only roles often cannot read the whole configuration).
13. Decide the remote lane: converted templates with paired tests and a safe-check lint (non-evasive, non-extractive, payload-free, N14), or accept thin remote coverage and say so. Add the rule that remote version matches on backport-prone daemons are potential findings (G02).
14. Budget the collector backlog explicitly: 34.2% of KEV-class preconditions need per-product collectors and a missing fact type needs an engine release (G01, N16); fix the engine release cadence and a per-collector cost from a pilot.
15. Add package origin to Linux matching (repository or vendor of the installed package, ELTS, Ubuntu Pro, third-party rebuilds; N05) before the first package row ships.
16. Replace "backport twin for every package row" with an automated, sampled gate per distribution and state which distributions have no errata-granular archive (G02).

## 8. Direct answers to the sponsor's two sharpest questions

### Does the application need to call home?

Yes, in one direction only. Research, AI authoring, lab validation and signing run in our central service; the customer console or scanner pulls signed content over outbound HTTPS every 1 to 2 hours, or imports the identical signed bundle offline (N12, N08). The application should not research or run a model: no surveyed product does (N12, an inference there; N13), the inputs are hostile (1.9% of PoC repositories showed malicious indicators, N13), lab images and vendor entitlements cannot live at a customer site (G02), and upstream sources bar per-device polling and shared keys (N01, N02). No asset data leaves by default. For accuracy, the pull must also carry revocations that customers cannot pause, and every report must show content age. Offer an opt-in return path for false-positive and miss reports, or field accuracy can never be measured [INFERENCE: N09].

### Can it be 100 percent like other products?

No. Other products are not at 100 percent. Tenable's plugins reference 41.6% of all CVE IDs and about 44% of 2026 CVEs on the Nessus sensor; it covered 135 of 150 sampled KEV entries; its agreement disclaims error-free results (N15, N08). The only controlled study found 34 to 55% authenticated detection per tool (N15, https://www.diva-portal.org/smash/get/diva2:545791/FULLTEXT01.pdf). Limits bind everyone: 7.9% of KEV-class preconditions are not observable (G01), Tenable reports 20 times more unauthenticated than authenticated scans (G03), and about a third of 2026 CVEs can be tied to a product only by name (G05). Reachable: measured parity on a declared scope, meaning every advisory for listed products, about 95% of in-scope KEV by month 15 to 24 if review time holds (G04, an assumption), and a status for every CVE. Configuration-aware verdicts apply to about one exploited CVE in five and are untested on real devices (G01).
