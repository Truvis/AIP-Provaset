# Proposal A: Parity first

**Lens:** fastest route to credible, measurable coverage of exploited vulnerabilities. **Date:** 2026-12-24 UTC.

**Citations.** N01 to N17 are `notes/NN-*.md`; G01 to G06 are `notes/gap-0N-*.md`. URLs are those recorded in the cited note. Statements about what the product will do are design decisions; numbers not in the notes carry an [INFERENCE], [ASSUMPTION] or [SPECULATION] tag.

## 1. Thesis and evidence

Build the compiled advisory data plane first, prove KEV coverage and time to coverage second, and add configuration-aware content third, on a check schema that carries the configuration slots from day one. A buyer comparing us with Nessus counts exploited-vulnerability coverage and speed first.

1. **Incumbent breadth is feed compilation.** 93.1% of Nessus plugins are typed local and 74.4% carry `generated_plugin=current`. In a 48.5 day window, 95.8% of 36,529 new plugins were Linux or BSD package checks; about 32 per day were Windows, application or network-device content (N08, https://www.tenable.com/plugins/api/v1/search?q=sensor:nessus%20AND%20generated_plugin:current). Tenable says it builds coverage "directly from vendor advisories rather than depending on NVD or MITRE" (N15, https://www.tenable.com/blog/nvd-cuts-cve-enrichment-how-tenable-helps).
2. **The buyer's yardstick is small.** CISA KEV holds 1,867 entries; 383 were added in 2026, 7.5 per week on average, about 12 per week since October (N15, https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json). 637 entries (34.1%) are OS or client patch-level items a feed generator covers and 1,183 (63.4%) need an authored check (G04).
3. **The incumbent bar on KEV is finite.** Tenable covered 135 of 150 sampled KEV entries on the Nessus sensor. For 2026 KEV entries its first plugin arrived a median 2 days and a 90th percentile 15 days after CVE publication (N15). Its published targets are 12 to 24 hours for automated plugins and 24 to 72 hours for KEV (N08, https://docs.tenable.com/pdfs/tenable-vulnerability-coverage-timelines.pdf).
4. **NVD CPE cannot be the base.** Only 38.3% of CVE-2026 records have an NVD configuration, about 13% of those published in December (N02, https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz). CNA records carry machine-usable version data in 91% to 95% of 2026 records; presence was measured, correctness was not (N17).
5. **The feed layer is cheap.** vunnel, grype-db and grype are sustained by 4 core authors, and Tier 0 is estimated at 4 to 8 engineer-years (G04, https://github.com/anchore/vunnel).
6. **Configuration awareness is real but second.** 19.1% of 550 KEV-class CVEs state an explicit target-side precondition, and no feed carries it (G01, N11). An AI draft reproduced the human-written Cisco check end to end in 42.5% of cases (G01), and appliance lab validation is constrained by EULA clauses (G02). None of that blocks version-level parity.

## 2. v1 scope

KEV share by class, from G03's rule-based classifier (approximate; the enterprise class is a ceiling). "In" means addressed, not fully covered.

| Class | KEV all time | 2026 additions | v1 call |
|---|---|---|---|
| General-purpose OS | 280 (15.0%) | 32 (8.4%) | In, generated |
| Client applications and browsers | 257 (13.8%) | 23 (6.0%) | In, generated |
| Apple multi-OS entries | 73 (3.9%) | 10 (2.6%) | In via macOS host scan (69 of 73 entries) |
| Enterprise applications and middleware | 492 (26.4%) | 139 (36.3%) | In, ordered by KEV count: Exchange, WebLogic, Zimbra, SharePoint, ColdFusion, Confluence and Jira, Tomcat, file transfer and remote management |
| Network and security appliances | 249 (13.3%) | 66 (17.2%) | In at version level; predicates in phase 2 |
| Runtimes and libraries | 96 (5.1%) | 17 (4.4%) | In as host component inventory |
| Hypervisors | 36 (1.9%) | 8 (2.1%) | In: ESXi and vCenter |
| **Subtotal, full scope** | **1,483 (79.4%)** | **295 (77.0%)** | |
| Web applications and CMS, containers and CI/CD, AI serving stacks, databases | 126 (6.7%) | 59 (15.4%) | Thin: fingerprint plus version, wrapped and pinned image scanner, host patch level |
| Firmware, SOHO, NAS | 134 (7.2%) | 11 (2.9%) | Partial: unauthenticated fingerprint for KEV-heavy vendors, plus end-of-life flag |
| Mobile, OT and ICS, AD and identity, SaaS | 124 (6.6%) | 18 (4.7%) | Out, published as exclusions |

Subtotals are my sums of G03 rows [INFERENCE: arithmetic]. SAP (unless a data partner is signed), DAST, cloud posture and CIS-mapped compliance content are out (G03, N14). Parity is claimed against applicable KEV in declared scope, never against all CVEs.

## 3. Data ingestion and product identity

All ingestion is central; deployed scanners never query upstream sources (N01, N02, N05, N12).

| Target | Primary | Secondary and cross-check | Excluded | Licence status |
|---|---|---|---|---|
| Backbone | cvelistV5 mirror, all containers | NVD mirror on one API key; CIRCL and EUVD as alias indexes | Per-scanner API polling | CVE terms, NVD public domain: Green (N14) |
| Linux | Red Hat CSAF VEX (only vendor path for RHEL 10), SUSE CSAF, Debian tracker JSON, AlmaLinux, Rocky, Azure Linux, Amazon, Oracle, Ubuntu, Alpine | Feed against feed per vendor; Trivy and Grype output as a differential | OSV as the internal Linux model (collapses unfixed states); Chainguard and Wolfi records; Greenbone Notus | Red Hat, SUSE CC BY 4.0: Green. Debian unstated, Oracle and Amazon unclear: Amber. Ubuntu, Alpine CC BY-SA 4.0: separate, unencrypted, separately signed files (N05, N14) |
| Windows, Microsoft applications | MSRC CVRF v3 (FixedBuild, Supercedence) and SUG v2 | Microsoft CNA records; WUA offline scan | MSRC CSAF alone (no supersedence) | Amber: Microsoft API terms bar building databases and redistribution; whether they reach the keyless MSRC endpoints is unresolved (N14, https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use). Fallback: CNA records, 92.7% exact match to FixedBuild (G05) |
| macOS, browsers, client applications | Apple CSAF 2.1, SOFA v2 (Apache-2.0), CNA records for Chrome, Mozilla, Adobe | NVD (Chrome 96.0% configured, N02) | | Apple site terms: facts only, prefer CVE records (N14) |
| Appliances | Vendor CSAF or advisory JSON (Cisco, Fortinet, Palo Alto, HPE Aruba, Arista), CVE record fields, Citrix bulletins | NVD (all KEV entries have configurations, N17) | Cisco openVuln API (licence limits use); redistributed advisory text | Amber: derived facts, links, short quoted spans (N04, N14) |
| Enterprise applications, libraries | MSRC, Oracle CSAF, vendor pages; OSV ecosystems and reviewed GHSA | CNA ranges kept as separate statements | Unreviewed GHSA; GitLab full database | GHSA CC BY 4.0: Green. OSV per record (N03, N14) |
| Prioritisation | CISA KEV, Vulnrichment SSVC (CC0), EPSS | VulnCheck KEV, EU KEV | Vulners, VulDB, Snyk, Flashpoint | Green; EPSS Amber (N03, N14) |

Never admitted to authoring, prompts or evaluation: Tenable, Qualys and Rapid7 content or scraped plugin pages, Greenbone feeds, Wazuh CTI (N14, G04).

**Matching rules.** Distro fixed version per release beats upstream ranges: NVD says OpenSSH 8.6 to 9.8 for CVE-2024-6387 while RHEL 9 fixed it in `8.7p1-38.el9_4.1` (N05, https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-6387.json). Mandatory: exact rpm, dpkg and apk comparators, the CVE schema status algorithm, the full unfixed vocabulary, hotpatch-aware Windows build comparison and an end-of-support content type (N01, N05, N06, G05). Applicability is stored per source, never merged, with precedence distro tracker, vendor CSAF or MSRC, GHSA, CNA range (G05).

**Identity layer.** A product registry with typed keys (distro source and binary package, purl, MSRC and CSAF product IDs, Apple product and build, Windows uninstall-key patterns, bundle IDs, CVE vendor and product strings), with CPE as one alias (G05, N06). A new CVE resolves in order: identifier join, CNA CPE or purl, exact name match, then a human-approved adjudication queue. The practical name-resolution set is about 34% of 2026 volume (G05). Only exact matching is safe unattended: false links were 3.3% for exact, 40% for normalised and 89% for fuzzy matching, on model-assigned labels (G05, https://api.winstall.app/apps). Accepted links become aliases with fixtures; rejections become negative aliases. No model call sits in the scan path. Seeds: purl2cpe and Fleet's 105 rules (MIT), Syft's 89 binary classifiers (Apache-2.0) (G05).

## 4. Check content model

One record per vulnerability with separable roles (N09, N11). Phase 1 ships only `applicability`. The example is CVE-2024-47176 (cups-browsed): Red Hat states the precondition in RHSB-2024-002 (N11, https://access.redhat.com/security/vulnerabilities/RHSB-2024-002) and the fixtures were built hands-on (G02).

```yaml
id: VX-2024-47176                 # aliases: [CVE-2024-47176]
applicability:                    # data channel, phase 1
  - eco: debian:12
    binary_pkg: cups-browsed      # source package resolved by the registry
    comparator: dpkg
    fixed: "1.28.17-3+deb12u1"
    source: {name: debian-security-tracker, licence: unstated}
    tier: T2
  - eco: rhel
    source: {name: redhat-csaf-vex, licence: CC-BY-4.0}
    hold: cross_feed_conflict     # /vex/ fixed 338; /vex-feed/ fixed 53, affected 3
exposure:                         # logic channel, phase 2
  all:
    - {id: active,   cel: 'svc["cups-browsed"].active'}
    - {id: protocol, cel: '"cups" in conf.cups_browsed.browse_remote_protocols'}
    - {id: listener, cel: 'listeners.exists(l, l.proto == "udp" && l.port == 631)'}
  stated_in: {doc: RHSB-2024-002, section: Detection, hash: sha256-of-revision}
  observable_origin: quoted_or_model_suggested    # per predicate
mitigation:
  any:
    - {id: unit_off,  cel: '!svc["cups-browsed"].enabled && !svc["cups-browsed"].active'}
    - {id: proto_off, cel: '!("cups" in conf.cups_browsed.browse_remote_protocols)'}
defaults:                         # per-feature knowledge base
  - {eco: debian:12, unit_enabled_on_install: true, protocols: [dnssd, cups]}
  - {eco: debian:12, from: "1.28.17-3+deb12u1", protocols: [dnssd]}
  - {eco: rhel, unit_enabled_on_install: false}
verdict:                          # three-valued: true, false, unknown
  - {applicable: true,  exposure: true,    mitigation: false, result: VULNERABLE_EXPOSED}
  - {applicable: true,  mitigation: true,  result: AFFECTED_MITIGATED}
  - {applicable: true,  exposure: false,   result: AFFECTED_NOT_EXPOSED}
  - {applicable: true,  exposure: unknown, result: AFFECTED_EXPOSURE_UNKNOWN}
  - {applicable: false, result: NOT_AFFECTED}
evidence: [package_record, conf_path_and_line, socket_row, unit_state]
validation: {tier: T1a, fixtures: {S1: cups-vuln, S2_S3: cups-vuln-off, S5: cups-fixed}, not_built: [S6, S7]}
provenance: {inputs: [url, hash], model: id, prompt: version, runs_agree: bool, judge: id, reviewer: id}
```

The Debian fixed version, observed facts (`BrowseRemoteProtocols dnssd cups`, running process, UDP 0.0.0.0:631), changed default and fixture names are from G02; the RHEL default and the conflicting Red Hat VEX counts are from N11. Fact names are illustrative [ASSUMPTION: fact schema not yet designed].

Rules:

- A predicate is unknown when a required fact is missing or the collector reports incomplete data; unknown names the missing fact and never becomes "fixed" (N09, G06).
- Validation tiers: T1a live differential on a target we may legally run; T1b replay against recorded fact snapshots; T2 authoritative structured data; T3 advisory-derived and human reviewed; T4 draft, never shipped (N13, G02). A T3 predicate may add detail but may not suppress a finding (G02).
- A strict version-only mode remains for PCI-style rules (N11).
- Confidence is computed from the evidence used (package database, file version, banner), extending Greenbone's QoD (N10, N16).

**Language choice.** Signed data rows with per-ecosystem comparators for versions; CEL expressions over a published typed fact schema for preconditions; declarative request and matcher templates for remote checks. Greenbone already moved package checks to data (Notus, N16). CEL is not Turing-complete and is mutation free, so machine-authored content can be type-checked, linted and diffed; the gate adds a cost budget and macro nesting cap because nested macros can be exponential (N16, https://raw.githubusercontent.com/google/cel-spec/master/doc/langdef.md). Imperative check languages are a proven scanner-side attack surface (ten Nuclei advisories, N16). OVAL 5.12.3 is an export target, not the internal format: 148 of its 258 test types are deprecated, it has no schema for EOS, FortiOS or NetScaler, and at most 46.1% of the six-vendor predicates fit literal OVAL (G01). DISA's requirement sheet names OVAL 5.12.x, so export matters (G03).

## 5. Engine, collectors and deployment modes

**Engine.** A fact store plus dependency graph: a few hundred collectors feed many cheap evaluators (N08). One Go evaluation library runs on the scanner and in the console, so content is evaluated at the edge or re-run on stored facts without a rescan (N16). Collectors are written once behind a transport interface (local, SSH, RPC over SMB, DCOM and WMI, WS-Man, vendor API); the same code ships as the agent (G06).

| Mode | v1 behaviour | Limits |
|---|---|---|
| Unauthenticated network | Discovery, fingerprint plus version packs, safe declarative probes; packet budgets, well-formed traffic only (G06) | Product and version at best; lower confidence; exposure unknown (N06) |
| Credentialed agentless | Linux and devices over SSH; Windows Kerberos-first with FQDN targets, signing and sealing, read-only RPC and WMI, no remote command execution (G06) | Administrator account on Windows, as incumbents require (G06); authentication success reported per asset (G03) |
| Agent | Same collectors, local transport; for workstations and estates that block NTLM or Remote Registry (G06) | Pulls content deltas from the customer console |
| Offline and hosted evaluation | Console re-evaluates stored facts when content changes; air-gapped consoles import signed bundles; hosted console optional | Disk-snapshot scanning is out: it cannot see runtime configuration (N09) |

**Reuse (permissive).** go-msrpc (MIT), go-smb2 (BSD-2), masterzen/winrm (Apache-2.0) and go-krb5, with a named owner: go-msrpc has one maintainer and go-smb2 Kerberos exists only on untagged master (G06). Also cel-go, Syft, OSV-SCALIBR, Recog, Nerva, ZGrab2 and naabu without `-sV` or `-uP` (N16, G06). The Nuclei engine (MIT) runs HTTP templates in an unprivileged side process, pinned at v3.11.0 or later with javascript, code, workflow, DAST and env-vars paths disabled (N16).

**Buy.** Nmap OEM while the company has 50 or fewer staff: USD 59,980 perpetual plus USD 17,980 per year (G04, https://nmap.org/oem/); Recog has 994 distinct service products against 7,752 in nmap-service-probes (G06). Also hosting, KMS or HSM signing and model inference (G04).

**Avoid.** openvas-scanner, gvmd, Notus, Wazuh, Vuls, masscan and cnspec (licence terms, N16); Batfish as a feature-state parser (its grammar discards `ip http` and GlobalProtect lines); wappalyzergo data and JA4+ until counsel clears them (G06).

**Collector order.** Phase 1: package databases, kernel and module-stream state, Windows build and update inventory, server application builds, JAR-style components, vCenter and ESXi API, device version facts. Phase 2: effective daemon configuration, service and listener state, Windows roles and registry, device configuration with a completeness signal. A missing fact type needs an engine release, so checks blocked on a missing collector are a tracked metric (N16).

## 6. AI authoring pipeline

AI is not the mechanism for version parity: ranges come deterministically from structured feeds, never from a model (N13).

| Lane | Content | Model role | Release rule |
|---|---|---|---|
| D: deterministic data | Rows from distro trackers, MSRC, vendor CSAF, OSV, reviewed GHSA | None | Auto-release after schema checks, comparator tests, cross-feed differential, backport-twin fixture gate and rings. Deletions and status regressions stop for review (N05, G02) |
| R: reconciliation | Free-text vendor versions, alias proposals, feed conflicts | Proposes, with a stored evidence excerpt | Human approval; only exact-match aliases auto-link (G05) |
| A: authored checks | KEV-class remote probes and application checks | Drafts candidates with paired positive and negative tests | Human approval, policy reviewed at month 18 [ASSUMPTION] |
| P: predicates (phase 2) | Exposure and mitigation expressions | Maps advisory prose onto the typed fact catalogue | Human approval. Any later no-review lane needs T1a plus Tenable's documented conditions: allowlisted read-only observables and agreeing judge models (N08) |

Stages for lanes A and P: evidence collection, structured extraction (two runs, adjudicate differences), schema, type and cost lint, fixture build, differential run on the state matrix, judge from a different model family, benign replay, human approval, signing (N13, G01). Every remote check needs a patched-side run (N13). Fact differentials were enough in the hands-on lab, so exploit execution stays out of the default loop (G02).

**Hostile input.** 1.9% of 47,285 PoC repositories showed malicious indicators, and a security agent was hijacked through crafted server responses (N13, https://arxiv.org/abs/2508.21669). Reader agents have no tools; execution happens in disposable sandboxes with no egress and no secrets; target data is bound as values, never evaluated as expressions; signing keys are unreachable by agents; quoted evidence spans and commands are checked verbatim (N13, G01).

**Provider dependencies.** Detection engineering and vulnerability validation sit in Anthropic's Defense Access tier; the program is internal use by default and needs approval per customer-facing product, so customers never reach the model and the classification is confirmed in writing (N13, https://support.claude.com/en/articles/14604842-cyber-verification-program). Two providers are qualified, and enrichment stays runnable on a self-hosted open-weight model (N13). Local checks need no exploit development [INFERENCE: G02's fact-differential result].

**Cost per CVE.** Lane D: no model cost. Triage about USD 0.02 and enrichment about USD 0.30 per CVE on a mid-tier model [INFERENCE: G04 stage totals divided by 277,400 CVEs]. Predicate extraction about USD 0.06 per advisory, measured (G01). KEV-class authored check: USD 10 to 120 in model cost plus 1 to 3 engineer hours [ASSUMPTION in G04]. Total model spend is USD 60k to 250k per year at 760 CVEs per day, 1% to 4% of the programme (G04).

## 7. Updates, distribution and the call-home answer

**Answer.** Yes, the product calls home, in one direction and for one purpose: the customer console (or a standalone scanner) makes outbound HTTPS requests to fetch signed content that our central service researches, builds and validates. The scanner does no research and runs no model, and no customer asset data leaves by default. No surveyed tool researches on the deployed scanner; Tenable states its models are not shipped in the feed (N12, N08).

**What is fetched.**

1. A tiny cacheable pointer, polled every 1 to 2 hours with jitter (N12).
2. TUF-style metadata: root, targets, snapshot, timestamp (N12, https://theupdateframework.github.io/specification/latest/).
3. Immutable, digest-addressed packs on separate channels. **Data** (advisory rows, identity registry, end-of-support, KEV, EPSS, SSVC) is built hourly [ASSUMPTION: design target; Fleet rebuilds every 30 minutes, N06]. **Logic** (probe templates, predicates, collector recipes) is staged. **Trust** (revocations, engine-safety denylist) cannot be paused, like CrowdStrike's system_critical category (N12).
4. Share-alike open data (Ubuntu, Alpine) as separate unencrypted files with detached signatures (N14).
5. Engine software on its own slower channel.

**Signing.** Detached signatures over the exact pack bytes, verified before parsing at one choke point (N12, N16). Offline threshold root keys, short-lived timestamp metadata and monotonic versions give rollback and freeze protection. Release approval needs a key CI cannot reach: in the Trivy compromise the legitimate pipeline published the malicious build (N12, https://api.osv.dev/v1/vulns/GHSA-69fq-xp46-6x23).

**Rings, pinning, rollback.** Internal, vendor canary scanners against the lab estate, early access, general availability, delayed. Customers set ring, delay (0 to 72 hours, the bound in CrowdStrike's policy), pin and pause per channel (N12). The engine schema-validates and bounds-checks all content, self-tests a new pack in a side process, keeps last known good, auto-reverts on crash loops and keeps the update channel alive in a safe mode. The feed gate is keyed by engine version, and every scan reports checks loaded against checks expected (N12: CrowdStrike Channel File 291, Tenable agent incidents).

**Offline.** The same packs plus the full metadata chain as a signed bundle, an on-premises mirror, and a customer-set staleness policy (N12, N14).

**What leaves the customer.** By default: what an HTTPS pull reveals (IP, licence ID) plus engine version, content version, activation result and crash counters, documented, with opt-out (N12). Opt-in only: a hosted console, which makes us a processor (N14); a "request a check" path sending product identifiers; evidence attached to a false-positive report.

## 8. What runs where

| Tier | Runs | Never runs |
|---|---|---|
| Central service (vendor) | Feed mirrors and normalisers, identity registry, compilers, AI lanes, fixture lab, signing, distribution origins, coverage-status feed. Public inputs only | Customer inventory or findings, unless the customer chose the hosted console |
| Customer console (on-premises, air-gapped or hosted) | Content sync and verification, mirror for scanners and agents, scheduling, credential vaults, fact store, evaluation and re-evaluation, results, RBAC, API, ring and pin policy | Model-based authoring; unsigned content |
| Scanner and agent | Discovery, collectors, probe execution, local evaluation, signature verification. Raw device configurations are parsed on the scanner and only catalogued facts are kept [INFERENCE: N11 warns raw configurations contain secrets] | Research, models, upstream feed queries |

## 9. Roadmap, headcount and cost

Staffing follows G04 [ASSUMPTION in G04: headcounts are judgement]: about 20 FTE in months 0 to 6, 32 in months 6 to 12, 39 in months 12 to 24; 65 FTE-years; USD 12M to 16M over 24 months including non-people cost of USD 0.35M to 1.4M per year. A five-person team can ship only a Tier 0 data matcher (G04).

| Gate | Cumulative people cost [INFERENCE: G04 FTE times USD 166k to 215k] | What is credible |
|---|---|---|
| Month 6 | USD 1.7M to 2.2M | Linux package matching for major distributions and OSV ecosystems in design-partner beta; Windows build comparison in test; signed pull and offline bundle working; reviewer hours measured on a 50-entry KEV pilot. No KEV or Nessus claim |
| Month 12 | USD 4.3M to 5.6M | v1 general availability. Tier 0 at advisory parity for a declared OS list (about 34% of KEV). At least 80% of applicable KEV with check type published, 90th percentile 72 hours for new entries, if review stays at or under 3 hours per check (G04). Console with RBAC, API, CyberArk and HashiCorp vaults, `.nessus` import (G03). Predicate wave 1 |
| Month 18 | USD 7.6M to 9.8M | 95% of applicable KEV, 24-hour median; top 25 KEV vendor streams; SOC 2 Type 2; predicate waves 2 and 3; first open-estate benchmark published |
| Month 24 | USD 10.8M to 14.0M | Top 50 KEV vendor streams (76.0% of KEV history, N15); precision, recall, false positives per 10,000 findings and predicate share published |

If the pilot measures 8 hours per check, the month 12 and 18 gates slip by two quarters or more (G04). The 624 KEV entries with MIT-licensed Nuclei templates are reviewed, not rewritten, saving about one person-year (G04).

**Phase 2: when and how configuration-aware checks arrive** [INFERENCE: sequencing from G01, G02, G04]. Phase 1 is the parity work above, to month 12.

- Months 0 to 3: schema, three-valued evaluator and evidence model are built into the engine; findings say "exposure not evaluated".
- Month 9: unit-cost pilot on Linux daemons and one vendor family (Cisco), annotate only.
- Month 12, wave 1: Linux daemons and Windows roles, services and registry gates for KEV-class CVEs, validated T1a (G02).
- Month 15, wave 2: Cisco IOS, IOS XE and ASA. Five fact types cover 88% of Cisco predicates; Cisco's terms carry no competitive-use or benchmarking clause (G01, G02).
- Month 18, wave 3: Juniper, Arista and NetScaler, which have free lab forms (G02).
- Month 24, wave 4: Palo Alto, Fortinet, F5 and Ivanti, at T1 only with partner agreements or counsel clearance, otherwise T3 annotate only (G02).

Sustainability: roughly USD 13M to 17M of recurring revenue at a 50% R&D ratio, which needs mid-market and enterprise contracts (G04).

## 10. Parity definition and published metrics

"100% like other products" is not what other products deliver. Tenable's plugins reference 41.6% of all CVE IDs across all sensors and about 44% of 2026 CVEs on the Nessus sensor; its Master Agreement says it "does not guarantee that the results of the Products will be error-free"; the Qualys six-sigma figure is a support-ticket rate and Tenable's has no published method (N08, N09, N15). In the only controlled vendor-neutral study found (2011), seven scanners combined reached 80% authenticated detection (N15, https://www.diva-portal.org/smash/get/diva2:545791/FULLTEXT01.pdf).

Parity is defined by seven published metrics (N15):

1. At least 95% of applicable CISA KEV in declared scope, with check type per entry, measured weekly.
2. Time to coverage as a distribution: under 8 hours for generated OS advisories; KEV median under 24 hours and 90th percentile under 72 hours, a stretch that would beat the measured leader.
3. A public supported-product list with 100% of each listed vendor's advisories covered inside the target time.
4. Precision of at least 98%, and recall, on an eight-state benchmark estate, published for the open estate.
5. Confirmed false positives per 10,000 findings.
6. Share of conditional CVEs whose condition is evaluated.
7. A machine-readable status for every CVE: covered, inventory-only, not detectable, not applicable.

CVE count is reported but is not a parity metric. What we can promise at 100%: every advisory for a declared product, evidence and check type on every finding, and a status for every CVE.

## 11. Risks, mitigations and non-goals

| Risk | Mitigation |
|---|---|
| Technical: about 34% of CVE volume needs product name resolution (G05) | Exact match only unattended; reviewed aliases for the head (top 1,000 product pairs hold 56% of CVEs, N15); tail as inventory-only |
| Technical: upstream feeds disagree or move (Red Hat VEX feeds conflict; Photon path 404, N05) | Cross-feed differential as a release gate; per-source provenance; hold rows on conflict |
| Technical: content or engine failure at fleet scale (N12); Windows agentless stack health and NTLM retirement (G06) | Rings, self-test before activation, last known good; Kerberos-first, agent as the alternative |
| Delivery: reviewer hours per check are unmeasured (G04) | Two-week pilot on 50 KEV entries before the plan is fixed |
| Legal: MSRC reuse terms unresolved, and Microsoft is the largest KEV vendor at 396 entries (N14, N17); share-alike data; appliance EULAs (G02) | Counsel and a direct request to Microsoft, CNA-record fallback; separate open files; Cisco and free lab forms first, partner programmes |
| Legal: we cannot run or scrape Nessus to measure parity (N08, N14) | Publish our own per-entry coverage and method; customers run their own comparisons |
| Supply chain: signing or release compromise (N12) | Threshold keys outside CI; immutable digest-addressed releases |
| Market: a vendor study puts Tenable's median lag at 0.1 days (N09); MDVM costs USD 2 per user per month (G03); "we use AI" is not a differentiator (N08) | Compete on published, verifiable KEV metrics and evidence, then on the third result state |

**Not building:** on-scanner AI research or models; exploit development or destructive checks; DAST; cloud posture; mobile, OT, SaaS and AD products; CIS-certified compliance content in v1; a general scripting language for checks; NVD CPE as primary key; a self-hosted inference cluster; hand-authored long-tail and WordPress checks; a DoD bid (G03).

## 12. Weakest points of this proposal

1. **The data plane covers only about a third of KEV.** 63.4% needs an authored check (G04), and enterprise applications, 36.3% of 2026 additions, have mostly prose advisories and need new collectors (G03).
2. **At month 12 we are a late version matcher** against an incumbent whose plugins date to 1999 (N15); the distinguishing feature reaches edge devices last, and only if vendors or counsel allow lab use.
3. **"Comparable with Nessus" cannot be measured by us directly:** Tenable's agreement and site terms bar the obvious methods (N08, N14).
4. **The schedule rests on an assumption:** one to three reviewer hours per check has no public source (G04).
5. **Windows is doubly uncertain:** MSRC reuse terms are unresolved and the Tier 0 Windows effort is extrapolated (N14, G04).
6. **Unauthenticated depth will be thin at launch**, while Tenable says customers run unauthenticated scans 20 times more than authenticated ones (G03).
7. **Cisco version data is fragile:** CVE-record enumerations differ from Cisco's CSAF in 72% of comparable CVEs and neither gives a first-fixed release (G05).
8. **Deferring predicates lets competitors set the bar:** Tenable already ships AI-drafted configuration content (N08).
9. **The extraction evidence is single-family:** labels, gold and judges were all Claude models, and no predicate was tested on a real device (G01).
