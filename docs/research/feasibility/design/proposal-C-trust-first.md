# Proposal C: Trust First

Architecture and build plan for a commercial infrastructure vulnerability scanner. Lens: safest content supply chain and most defensible accuracy for regulated enterprise buyers. Written 2026-12-24.

Citation key: [n01] to [n17] are `notes/01-*.md` to `notes/17-*.md`; [g01] to [g06] are `notes/gap-01-18-*.md` to `notes/gap-06-23-*.md` under `/home/user/cve-scanner-research/`. Verification-log corrections are applied. Anything not in the notes is tagged [INFERENCE], [ASSUMPTION] or [SPECULATION].

## 1. Thesis and evidence

**Thesis.** Detection content is code that runs next to privileged credentials, and the AI that drafts it reads hostile internet text. The design order is therefore: (1) a content supply chain in which nothing reaches a scanner unless it is declarative, validated to a stated tier, human-approved wherever it can suppress a finding, and signed by keys no pipeline or agent can reach; (2) an engine that defends itself against its own content; (3) full on-premises and air-gapped operation with no customer data leaving the site; (4) accuracy claims limited to what a published benchmark shows. Scope and speed follow from what can ship with evidence. We compete on auditability and measured accuracy, not CVE count.

**Evidence.**

- Content is attack surface. Crafted Nessus audit files executed commands as administrator (CVE-2022-32973), and Nessus 10.12.5 (2026-10-01) fixed plugin archives being installed without signature verification [n12][n08]. Nuclei has ten scanner-side advisories, four of them bypasses of its signing or unsigned-code gate [n16].
- Content pushes break fleets. CrowdStrike Channel File 291: validator assumed 21 fields, interpreter had no bounds check, content went to all sensors at once [n12] (https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf). Tenable: a plugin update took agents offline (2024-12-31); six weeks later agents returned partial results and the feed stopped for all sites [n12] (https://status.tenable.com/incidents/kxnjm0vs8qcc).
- Vendor pipelines get compromised. Trivy, March 2026: the project's own release automation published a malicious release; Trivy is now a KEV entry [n12][g03] (https://api.osv.dev/v1/vulns/GHSA-69fq-xp46-6x23).
- AI inputs are hostile. 1.9% of 47,285 GitHub PoC repositories showed malicious indicators; a security agent was hijacked through crafted server responses [n13] (https://arxiv.org/abs/2508.21669).
- AI drafting works; unreviewed release does not. On 100 six-vendor advisories predicate precision was 94.8% and 0 of 262 quoted commands were invented, but 16 to 17% of predicates named a wrong observable, which text review cannot catch. No predicate ran on a real device; labels and judges were same-family models [g01].
- Nobody publishes real accuracy. Qualys' Six Sigma figure is tied to support-ticket rates; Tenable's ".32 defects per 1 million scans" has no method [n09][n08]. The only controlled vendor-neutral measurement found dates from 2011 [n15]. Per note 13, "the unoccupied ground is published accuracy and a visible validation tier per check" [n13].
- Regulated buyers require offline operation. Tenable, Qualys, Rapid7 and Greenbone each sell an on-premises or air-gapped path [n14]; DISA's 2026 ACAS Sources Sought asks for offline updates [g03].
- The configuration differentiator is real but bounded. 19.1% of 550 KEV-class CVEs state a target-side precondition (29.1% for appliances); 4,902 Nessus plugins hide such uncertainty behind paranoid mode [g01][n08].

## 2. v1 scope

KEV shares come from the measured class table in [g03] (1,867 entries, 383 added in 2026; rule-based classifier) and are class ceilings, not coverage.

| Target class | Decision | KEV all time | KEV added 2026 |
|---|---|---|---|
| General-purpose OS (Linux distributions, Windows) | IN at GA, generated from feeds (tier T2) | 15.0% | 8.4% |
| Client applications and browsers | IN at GA, version and build level | 13.8% | 6.0% |
| Network and security appliances | IN, sequenced by lab legality: Cisco, then free lab forms, the rest version-first | 13.3% | 17.2% |
| Server-side enterprise applications and middleware | IN by KEV count: Exchange, WebLogic, Zimbra, SharePoint, ColdFusion, Confluence and Jira, Tomcat, file transfer and remote management. SAP out | 26.4% | 36.3% |
| Runtimes and bundled libraries (JAR inventory); hypervisors (ESXi, vCenter) | Month 12 to 18 | 5.1%; 1.9% | 4.4%; 2.1% |
| Web applications and CMS; AI serving stacks | Month 12 to 24, unauthenticated fingerprint plus version | 2.9%; 1.0% | 6.0%; 4.4% |
| Apple multi-OS (macOS host path) | Month 12 to 18, build comparison | 3.9% | 2.6% |
| Firmware, SOHO, NAS | Later: fingerprint plus end-of-life flag | 7.2% | 2.9% |
| Containers and CI/CD; databases | OUT of v1; databases version-only through host packages | 2.0%; 0.9% | 4.4%; 0.5% |
| Mobile; SaaS; OT; Active Directory product | OUT, published as exclusions | 4.4%; 0.5%; 1.2%; 0.5% | 1.6%; 0.8%; 1.8%; 0.5% |

The four GA classes hold 1,278 of 1,867 KEV entries (68.5%) and 260 of 383 added in 2026 (67.9%); adding the month 12 to 24 rows other than Apple gives 79.4% and 84.9% [INFERENCE: sums of the [g03] table]. Across KEV, 637 entries (34.1%, including 99 Apple items) are patch-level items a feed generator covers; 1,183 (63.4%) need an authored check [g04].

## 3. Data ingestion and product identity

All ingestion is central; scanners never query upstream (NVD keys may not be shared; the CVE Search API guide tells distributed applications to avoid per-device polling) [n01][n02].

| Class | Primary | Cross-check | Excluded or isolated | Licence status |
|---|---|---|---|---|
| Backbone | CVE List (cvelistV5) `affected`, per-CNA normalisers | NVD as one input (CPE on 38.3% of CVE-2026 records) | | CVE terms allow redistribution and derivatives with notice; NVD public domain [n14][n02] |
| Linux | Red Hat CSAF VEX (only route for RHEL 10), SUSE, Debian tracker, AlmaLinux, Rocky | Feed against feed (Red Hat `vex/` and `vex-feed/` disagree today); Trivy and Grype output | Chainguard and Wolfi (CC BY-NC-ND or competitor bar) | Red Hat, SUSE CC BY 4.0. Ubuntu, Alpine CC BY-SA 4.0: separate, unencrypted, separately licensed signed files pending counsel. Debian, Oracle, Amazon terms unstated: facts only [n05][n14][n03] |
| Windows | MSRC CVRF v3 (FixedBuild, Supercedence), SUG v2 (FAQ, mitigation articles) | Microsoft CNA records (92.7% exact match to FixedBuild) | MSRC CSAF alone (omits supersedence and mitigation text) | Amber: Microsoft API terms may reach the keyless MSRC API; derived facts only [n06][n14][g05] |
| Appliances | Vendor CVE records plus advisory-derived facts: Cisco open CSAF directory, Palo Alto advisory JSON, Fortinet CSAF via RSS, Juniper, Arista, Citrix | CSAF `revision_history` and vendor timelines trigger re-derivation | Cisco openVuln API (licence limited to applications for Cisco products); verbatim advisory bodies | Amber: store predicate, link and short quoted span [n04][n14] |
| Enterprise applications, libraries | MSRC, Oracle CSAF, vendor CVE records, reviewed GHSA, OSV by allowlisted source | Fix-commit-in-tag check; CNA against GHSA | Unfiltered OSV aggregate | GHSA CC BY 4.0; OSV per source; Oracle facts only [n03][n04][g05] |

Prioritisation uses CISA KEV and Vulnrichment SSVC (CC0) and EPSS (attribution) [n07][n14]. Never in authoring, prompts, retrieval or evaluation: Tenable, Qualys and Rapid7 content or scraped plugin pages; Greenbone VTs (GPL-2.0) and feed (ODbL); Exploit-DB pending counsel; Vulners, VulDB, Snyk, Flashpoint; Wazuh CTI; Siemens advisory text (its general terms bar AI text mining); wappalyzergo data (GPL-3.0 provenance); JA4+ [n14][n03][n07][g04][g06].

**Product identity layer** [g05]. A registry with typed keys, not a CPE table: distro package names, purl, MSRC and CSAF product IDs, CPE, repository URL, Windows uninstall-key patterns, winget and Homebrew tokens, CVE vendor and product strings. Applicability rows stay per source and namespace, never merged; precedence is distro tracker, vendor CSAF or MSRC, GHSA, then CNA range. A new CVE resolves by identifier join (52.3% of 2026 volume), then CNA CPE or purl (19.6% more), then exact name match (about 3% false links), then an LLM adjudication queue whose accepted links become reviewed aliases with fixtures and whose rejections become negative aliases. Normalised and fuzzy matching (40% and 89% wrong) never run unattended; no LLM call sits in the scan path. Expected automatic linkage is roughly 65 to 75% of volume.

## 4. Check content model

**Language choice.** Version applicability is data rows with exact native comparators (rpm, dpkg, apk, Windows build and UBR including hotpatch lines) [n05][n06]. Preconditions and mitigations are CEL expressions over a published typed fact catalogue. CEL is not Turing-complete and is mutation free; nested macros can be exponential, so authoring gate and engine both enforce a cost budget [n16]. Expressions are never built from target-supplied strings (the CVE-2026-41645 lesson) [n13]. This shape can be type-checked, diffed, replayed against stored fact snapshots and shown to perform no I/O; a script can only be reviewed and sandboxed [n16]. OVAL 5.12 is an export target where a live test exists (97.6% of Cisco predicates, at most 46.1% of a six-vendor mix), not the internal model [g01]. v1 content contains no scripts.

**Worked example: CVE-2024-47176 (cups-browsed).** Values come from [n11] and the hands-on fixtures in [g02]; helper names are illustrative [INFERENCE].

```yaml
id: VX-CVE-2024-47176
schema: 1                      # schema major is part of the pack address
applicability:                 # data rows per source and namespace, never merged
  - ns: deb:debian:12
    binary_pkg: cups-browsed
    comparator: dpkg
    fixed: "1.28.17-3+deb12u1"
    source: debian-security-tracker
    tier: T2
  - ns: rpm:rhel
    source: redhat-csaf-vex
    status: per product_status
    hold: "vex/ and vex-feed/ disagree (fixed 338 against 53): review event"
exposure:                      # CEL over typed facts: true | false | unknown
  expr: >
    unit("cups-browsed.service").active
    && conf("/etc/cups/cups-browsed.conf", "BrowseRemoteProtocols").has("cups")
    && listeners.exists(l, l.proto == "udp" && l.port == 631)
  facts: [linux.systemd.unit, linux.config.keyvalue, host.listener]
  shipped_values:              # conffile as packaged; upgraded hosts may differ (S7)
    - {ns: deb:debian:12, pkg: "1.28.17-3", value: "dnssd cups"}
    - {ns: deb:debian:12, pkg: "1.28.17-3+deb12u1", value: "dnssd"}
  evidence_span: {source: RHSB-2024-002, section: Detection}
mitigation:
  expr: conf(..., "BrowseRemoteProtocols").equals("none") || !unit(...).active
  may_suppress: [deb:debian:12]     # only namespaces validated at T1a
verdicts:                      # first match wins
  vulnerable_exposed:        applicable && exposure == true && mitigation != true
  affected_not_exposed:      applicable && (exposure == false || mitigation == true)
  affected_exposure_unknown: applicable && exposure == unknown   # names the missing fact
  not_affected:              applicable == false
  unknown:                   applicable == unknown               # never reported as fixed
strict_mode: every applicable host reported as vulnerable (PCI-style rule)
evidence: [package record, config line and file hash, socket row, collector, privilege, completeness]
validation:
  tier: T1a
  fixtures:
    - {state: S1,    image: cups-vuln,     expect: vulnerable_exposed}
    - {state: S2/S3, image: cups-vuln-off, expect: affected_not_exposed}
    - {state: S5,    image: cups-fixed,    expect: not_affected}
  gaps: ["S7 upgraded in place with retained conffile", "active state needs a systemd fixture"]
provenance:
  sources: [{url: "https://access.redhat.com/security/vulnerabilities/RHSB-2024-002", rev: "...", use: facts-plus-link}]
  authoring: {model: "...", prompt: "...", runs_agree: true, reviewer: "...", approved: "..."}
  on_source_revision: downgrade exposure to unknown until re-derived
```

For the Cisco IOS XE web UI CVE-2023-20198 the same schema uses fact `ios.running_config` and the vendor-quoted command `show running-config | include ip http server|secure|active` [n11]. Until a legally runnable IOS XE fixture exists it is tier T3 and `may_suppress` is empty: the finding keeps full severity and gains "web UI enabled: true, false or unknown". A truncated configuration (custom privilege level without `view full`) yields unknown, never false [g06].

## 5. Engine, collectors and deployment modes

**Engine.** One evaluation library in Go for scanner, agent and console; collectors are written once behind a transport interface (local, SSH, RPC over SMB, WMI, WS-Man, vendor API) [g06]. Collectors emit typed facts once per scan; evaluation is a pure function, so new content re-evaluates stored facts without a rescan [n16].

**Engine self-defence** [n12][g06]:

1. Verify detached signatures and update metadata over the exact pack bytes before parsing; pin the verifier and test it with negative vectors; fail closed.
2. Schema-validate and bounds-check content in the engine, whatever the pipeline validator said.
3. Load and self-test each pack in a side process; keep last known good; auto-revert on crash loops; a safe mode keeps the update channel alive.
4. Report result completeness (checks loaded against checks expected) with every scan, so a partial load cannot yield a clean-looking report.
5. Closed collection vocabulary: allowlisted read-only commands and API paths are a separate, human-approved content class; checks cannot introduce a command. Windows collection is read-only RPC and WMI, no remote command execution.
6. Credentials: vault fetch just in time, Kerberos-first with FQDN targets, signing and sealing, SSH host-key pinning, one attempt per credential per host, fleet-wide circuit breaker. Credential-holding collectors run in a separate process from content evaluation; raw configurations become secret-redacted facts at the collector [INFERENCE: isolation design, from [n11]].
7. Scan safety: packet budgets per scan and host; active checks are non-evasive, non-extractive and payload-free, which keeps them outside intrusion-software export controls [n14].

**Deployment modes.**

- Unauthenticated network: discovery and fingerprint plus version, lower confidence, never configuration. Reuse naabu (MIT, `-sV` and `-uP` off), ZGrab2 and Nerva (Apache-2.0), Recog (BSD-2); buy Nmap OEM (USD 59,980 perpetual plus USD 17,980 per year at the small-company tier) [g06][g04]. Remote probes use our own closed request-and-matcher format with paired positive and negative mock tests (Tsunami pattern); MIT Nuclei templates enter by reviewed conversion and the Nuclei engine is not embedded [INFERENCE: stricter than [n16]].
- Credentialed agentless: Linux over SSH; Windows through go-msrpc (MIT), go-smb2 (BSD-2, Kerberos only on an untagged commit) and masterzen/winrm (Apache-2.0), a stack with single-maintainer risk that needs an internal owner; network devices through scrapligo (MIT), our own configuration tree parser and vendor APIs [g06]. Each device platform ships a least-privilege recipe and a completeness signal.
- Agent: the same collectors on the local transport [g06].
- Offline and central evaluation: the same library in the customer console re-evaluates stored facts when content changes; a hosted console is opt-in [n14].

**Avoid:** OpenVAS, Wazuh, Vuls, masscan (GPL or AGPL); cnspec (BUSL); Batfish as feature-state parser (its grammar discards `ip http` lines); osquery as the base (no server roles or device configuration); Impacket-style remote execution [n16][g06]. **Reuse:** cel-go, Syft, OSV-SCALIBR (Apache-2.0); as test assets ComplianceAsCode (BSD-3), CIS OVALRepo (BSD-3 style), Vulhub (MIT), Google security-testbeds (Apache-2.0) [n16][g02].

## 6. AI authoring pipeline

The AI runs centrally on public inputs only; no model or agent runtime ships to customers [n12][n13].

**Lanes.** (D) Deterministic version rows from structured feeds; the LLM is never the source of truth for ranges [n13]. (P) Predicates from advisory prose. (I) Identity adjudication. (R) Remote probes, later.

**Lane P stages, each a gate.**

1. Deterministic per-vendor fetchers; licence-class allowlist enforced by tooling.
2. Quarantined reader: a tool-less model with no network or secrets reads the hostile text and may emit only schema-constrained JSON (catalogue fact IDs, quoted evidence span, vendor-quoted and model-suggested commands in separate fields). Two runs; the 14 to 20% that differ go to a human [g01].
3. Deterministic validators: verbatim evidence and command checks, type-check against the fact catalogue, allowlist, cost budget, similarity screen against excluded corpora.
4. Judge from a different model family, advisory only (a production judge elsewhere reached AUROC 0.75) [n13].
5. Fixture build in a no-egress disposable sandbox: predicate, toggle script and expected-verdict table together; no exploit runs [g02].
6. Replay against the recorded fact-snapshot corpus on every build.
7. Named human reviewer, concentrating on model-suggested commands and patterns, where the observable errors sit [g01].
8. Two-person release approval; signing key outside CI and any agent's reach.

**Validation tiers** [n13][g02]. T1a: live differential on a legally runnable target across the state matrix (vulnerable on, feature off, workaround, fixed, backport-patched). T1b: replay against recorded fact snapshots with provenance. T2: authoritative structured data, cross-feed checked. T3: advisory-derived, human reviewed, not validated. T4: draft, never shipped. The tier is printed on every finding. Asymmetric rule: only T1a or T1b predicates may suppress or downgrade; T3 adds detail only [n11][g02]. A backport-patched twin gates every package check.

**What may auto-release.** T2 rows from class A sources when cross-feed checks pass and the change is not a deletion or status regression; and downgrades to "exposure unknown" on an advisory revision. No AI-authored predicate or probe auto-releases in the first 12 months. After that, only additive predicates built solely from vendor-quoted allowlisted commands, with two-run and cross-family agreement and a passing T1b replay [INFERENCE: stricter than Tenable's unreviewed lane, because wrong observables pass text checks [g01]].

**Provider dependencies.** Two providers qualified [n13][g04]. Anthropic's Cyber Verification Program is internal-use by default and needs separate approval for work feeding a product, so classification must be confirmed in writing. Fact-differential validation needs no exploit-development access [INFERENCE from [g02]]. Enrichment stays runnable on a self-hosted open-weight model [n13].

**Cost per CVE.** Enrichment about USD 0.33 to 1.34 at an 80/20 token split [n13]; predicate extraction about USD 0.06 per advisory [g01]; a Linux or application fixture under USD 0.01 of compute; an appliance predicate hundreds to low thousands of dollars in year one [SPECULATION in [g02]]. Model spend totals USD 60k to 250k per year at 760 CVEs per day, 1 to 4% of programme cost [g04]. Reviewer time is the binding cost: 1 to 3 hours per KEV-class check and 20 to 40 minutes per predicate are assumptions in [g04]; a 50-entry KEV pilot measures them first.

## 7. Update and distribution: the call-home question

**Answer.** The application researches nothing and sends nothing home. Research, AI authoring, lab validation and signing run in our central service. The customer console pulls signed content outbound over HTTPS, or receives the identical signed bundle on offline media; scanners and agents take content from the console and verify our signatures end to end. Every surveyed incumbent works this way; authoring at the customer would place a prompt-injectable agent beside privileged credentials [n12][n13].

**What is fetched.** A cacheable pointer polled every 1 to 2 hours with jitter; the metadata chain; immutable content-addressed packs and deltas from two independent origins [n12]. Content classes, each with its own policy: (A) data rows, built every few hours, T2 auto-release; (B) predicates and probes, staged; (C) collection recipes, human-approved; (D) trust and safety (revocations, downgrades, trust metadata), which customers may delay but not pause [INFERENCE: modelled on CrowdStrike's `system_critical` class [n12]]; (E) share-alike data files. Engine binaries use a separate channel.

**Signing.** Detached signatures over exact pack bytes. TUF-style roles: offline threshold root keys; a targets key in an HSM that needs two human approvers and is unreachable from CI (Trivy's own pipeline published the malicious build); short-lived online timestamp and snapshot keys for rollback and freeze protection; SLSA provenance per pack; immutable releases [n12].

**Rings.** Internal dogfood; vendor canary scanners against the lab estate; opt-in early-access customers; general availability with customer-set delay. Automatic halt on health signals and a feed gate keyed by engine version. Customer controls per class and scanner group: ring, delay up to 72 hours, pin to a named version, pause (except class D) [n12][n09].

**Rollback.** Signed metadata is monotonic, so an attacker cannot replay old content. A vendor revert is a new, higher version restoring earlier content. Locally the engine keeps last known good and reverts on self-test failure; an operator may re-activate any retained version still listed as valid in current metadata [INFERENCE: design consistent with TUF [n12]].

**Offline bundles.** The same packs plus the full metadata chain, under a customer-set staleness policy: reports are stamped with content version and age, and stale content warns loudly. Acceptable expiry for air-gapped sites is an open question [n12]. The same facts and pack version always give the same verdicts.

**What leaves the customer.** Online: only what the pull reveals (IP address, licence ID, engine and content version) plus documented, opt-out health telemetry (activation result, crash counters). Air-gapped: nothing. Never: assets, findings, configurations. Opt-in only: a hosted console, and a "request a check" path that sends product identifiers [n12][n14]. No customer data enters AI prompts; Tenable's AI disclosure lists customer scan metadata as a research input [n13].

## 8. What runs where

| Location | Runs | Never runs |
|---|---|---|
| Central service (vendor) | Feed mirrors and normalisers, identity registry, AI lanes, lab and benchmark estate, human review, signing ceremonies, ring control, public coverage-status feed | Customer asset data, unless a hosted console is chosen |
| Customer console (on-premises by default) | Content mirror and policy (ring, delay, pin), fact store, evaluation and re-evaluation, findings, vault integration, reports and exports (BOD 26-04 and FedRAMP fields, CSAF VEX, OCSF) [g03], customer-signed declarative local checks | AI authoring; upstream feed ingestion |
| Scanner and agent | Signature verification, collectors, local evaluation, evidence capture | Research, any model, unsigned content, general scripts |

## 9. Roadmap, headcount and cost

Staffing follows [g04]: about 20 FTE in months 0 to 6, 32 in months 6 to 12, 39 in months 12 to 24 (65 FTE-years); USD 12M to 16M over 24 months including non-people cost. Headcounts are judgement [ASSUMPTION in [g04]]. Within those totals security (2) and lab (3) are staffed from month 0, taken from product platform [INFERENCE]. Dates assume a January 2027 start [ASSUMPTION].

| Gate | Credible | Not yet credible |
|---|---|---|
| Month 3 | Schema, signing chain and root ceremony, engine prototype with self-test loader, lab skeleton, 50-entry KEV pilot, human-labelled extraction set, counsel opinions, provider and partner applications | Any shipped content |
| Month 6 | Design-partner release: T2 coverage of RHEL family (RHEL 10 through CSAF VEX), Debian, Ubuntu, SUSE and Windows builds with hotpatch handling; on-premises console; signed online and offline updates with rings; open Linux benchmark estate published | Appliances, KEV parity, AI-authored content |
| Month 12 | GA. At least 80% of applicable KEV in the four GA classes, mostly T2 or T3; T1a predicates for Linux daemons and Windows roles; Cisco IOS XE and ASA predicates at T1a or T1b; 72-hour P90 for new KEV entries; CRA Annex I duties met (full application 2027-12-11) | 24-hour median; appliance predicates beyond Cisco and free lab forms |
| Month 18 | 95% of applicable KEV in scope; top-10 KEV vendor streams (51.4% of KEV) with predicates; ESXi and vCenter, JAR inventory, macOS; first published precision and recall on the open estate | Published appliance accuracy |
| Month 24 | Top-25 to top-50 vendor streams (top 50 hold 76.0% of KEV); per-CVE coverage-status feed; narrow auto-release lane; FIPS through a validated module | CVE-count parity; SAP; DoD (successor starts 2029) [g03] |

[g04]'s month 9 to 12 gate needs about 820 authored checks, feasible at 3 hours of review each and not at 8 (about 600 possible). Scoping the GA gate to the four GA classes cuts that to roughly 480 to 590 (80% of 1,278 less about 538 feed-covered items, or 80% of the 741 appliance and enterprise entries) [INFERENCE: arithmetic on [g03] and [g04] counts]. That margin pays for the extra gates, with none left at 8 hours. Sustaining this R&D needs roughly USD 13M to 17M of recurring revenue at a 50% R&D ratio [g04].

## 10. Parity definition and published metrics

"100% like other products" describes nothing that exists. Tenable references 41.6% of all CVE IDs and about 44% (plus or minus 7) of 2026 CVEs on the Nessus sensor; a vendor study found 54.0% of recent CVEs with no signature from Tenable, Qualys or Rapid7; three container scanners agreed on 2.7% of findings; an estimated 93 to 96% of Nessus plugins decide on version alone (an inference in [n08]) [n15][n09]. Incumbents are near complete on OS and vendor advisory streams and on KEV by ID (92% of a 150-entry sample). That is the bar [n15].

Published metrics, after [n15]:

1. KEV coverage: at least 95% of applicable entries in declared scope, with check type and validation tier per entry.
2. Time to coverage as a distribution: target median under 24 hours and P90 under 72 hours for KEV-class items (the leader measured at median 2 days, P90 15 days); under 8 hours for OS advisories.
3. Declared product list with stream completeness.
4. Precision and recall per fixture state on an open benchmark estate anyone can rerun (target 98% precision), compared only with open scanners since incumbent licences bar benchmarking [g02][n14].
5. Field false positives per 10,000 findings.
6. Predicate share and tier mix for conditional CVEs.
7. Per-CVE status: covered, inventory-only, not detectable, not applicable.
8. Trust metrics [INFERENCE: this lens]: unknown rate by cause, revocation latency, content incidents and reverts, reviewer minutes per accepted check.

## 11. Risks and what we will not build

| Risk | Mitigation |
|---|---|
| Technical: collector backlog bounds predicates (41.6% of KEV-class preconditions on generic collectors, 34.2% need per-product ones) [g01] | Track as a metric; network CLI types first |
| Technical: Windows agentless stack health and NTLM retirement [g06] | Kerberos-first, owned forks, agent |
| Technical: signing or pipeline compromise; content-induced outage; feed conflicts and advisory revisions [n12][n05][g01] | Threshold keys, approval outside CI, rings, engine self-defence, differential gates, revision-triggered downgrade |
| Legal: appliance EULAs bar competitive validation and benchmark publication (Palo Alto 2(c)(xvii); Fortinet, F5, Ivanti similar) [g02] | Cisco and free lab forms first; partner programmes; T3 never suppresses |
| Legal: CC BY-SA data, MSRC API terms, incumbent content contamination, CRA duties, provider terms [n14][n13] | Separate files; facts only; clean-room rules in tooling; no scraping of incumbent sites; design to Annex I; second provider |
| Market: most scans are unauthenticated (Tenable: 20 times more than authenticated) [g03] | Vault integration, least-privilege recipes, agent, explicit unknown state |
| Market: incumbents already use AI and evaluate some preconditions; Qualys InstaScan polls advisories about every 15 minutes [n09] | Compete on evidence, tiers and published measurement |
| Market: three-state results read as weakness under PCI rules [n11] | Strict version-only mode |

Not built: any model or AI research on the scanner; an LLM in the scan path; NASL-style script content; destructive or exploit checks; default central inventory matching; DAST; cloud posture; CIS-branded content before vendor membership; an embedded third-party image scanner; incumbent benchmarks; a licensed incumbent feed.

## 12. Weakest points of this proposal

1. **Speed.** A human gate on all AI-authored content for 12 months means trailing Tenable (0.1 day median lag in one vendor study) and Qualys InstaScan on latency; the 24-hour KEV median is a stretch [n09][n15].
2. **The differentiator is weakest where it matters most.** Appliances have a high precondition rate (29.1%), yet EULAs keep most appliance predicates at T3, where they cannot suppress; 15 to 19% of KEV sits with those vendors [g01][g02].
3. **No telemetry loop.** Refusing customer data by default forfeits scanless matching and field false-positive feedback; our field metric depends on voluntary reports [INFERENCE].
4. **Thin evidence under the extraction numbers.** Same-family labels and judges; no predicate ran on a device [g01]. Tiers manage that uncertainty, not remove it.
5. **Unquantified overhead.** The notes give no cost for ceremonies, two-person review and rings; the staffing table is judgement [g04]. I cannot support a number.
6. **Closed language.** A missing fact type needs an engine release and binary-protocol checks are deferred, so remote coverage will trail Nessus (13,049 remote plugins) for years [n08][n16].
7. **Open design questions.** Metadata expiry for air-gapped sites, FIPS constraints on signature algorithms, whether CC BY-SA separation satisfies counsel [n12][n14].
8. **Thin unauthenticated fingerprints.** Recog has 994 distinct service products against 7,752 in Nmap's data, and most buyers scan without credentials [g06][g03].
9. **Commercial exposure.** At month 12 a competitor shipping generated checks without tiers will show a larger CVE count; honest tier mixes make our gaps visible first.
