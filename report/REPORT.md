# Vulnerability scanner feasibility study

As of 2026-12-24. Evidence tags: [VERIFIED: source] means the source was fetched during this study; [INFERENCE], [ASSUMPTION] and [SPECULATION] mark everything else.

No scanner covers 100% of vulnerabilities, and the professional products do not either. Tenable, the market leader, has checks that reference 41.6% of all published CVE IDs and covered 135 of 150 sampled entries of CISA's Known Exploited Vulnerabilities (KEV) catalogue on its Nessus sensor. Its contract disclaims complete or error-free results.

Parity on a declared, published scope looks reachable for an estimated 30 to 40 R&D staff and 12M to 16M USD over 24 months, before sales and overhead. That is a forecast: reviewer hours per check, check accuracy on real devices, customer credential access, appliance lab rights and buyer demand are all unmeasured. Scanners should call home to pull signed detection content, while research and AI authoring run centrally and never on the customer's scanner.

Abbreviations: CNA, CVE Numbering Authority (the organisation, usually the vendor, that publishes a CVE record); NVD, the US National Vulnerability Database; CPE, NVD's product-naming scheme; EPSS, a daily exploit-probability score; CSAF and VEX, machine-readable vendor advisory formats; OSV, the open-source vulnerability database and format; MSRC, Microsoft's security response centre.

## Verdict

| Question | Finding | Basis |
| --- | --- | --- |
| Where CVEs are posted | The CVE List first. Vendor and distribution advisories carry the usable detail. NVD enriches only about 39% of 2026 records | Measured |
| Data for version checks | Machine-usable in 91% to 95% of 2026 records, after per-source parsing and with distribution feeds for backports | Measured (presence, not correctness) |
| Data for configuration checks | Prose only. Stated for about 20% of sampled KEV entries. It must be extracted, reviewed and validated | Pilot with model-produced labels |
| Keeping detections current | Central research. Scanners pull signed content outbound or import an offline bundle. No research and no model on the scanner | All surveyed products; no counterexample found |
| "100% like other products" | Not attainable by anyone. Parity on a declared scope is the reachable target | First sentence measured and sampled; the second is an estimate |
| Main limits | The long tail of products, scans without credentials, unpublished or unobservable preconditions, appliance lab rights, unresolved data licences | See "Limits and workarounds" |
| Size of the effort | 30 to 40 R&D staff and 12M to 16M USD over 24 months, before sales and overhead | Estimate that predates the recommended design |
| Biggest unknowns | Reviewer time per check, check accuracy on real devices, access to credentials, appliance lab rights, buyer demand | Not yet measured |

## Where vulnerabilities are published and where detection detail comes from

The CVE List is the first public record, vendor and distribution advisories carry the usable detail, and NVD is no longer a dependable enrichment layer.

**Publication order.** A CNA publishes the CVE record. CNA rules require publication within 72 hours of public disclosure and a public reference before or with the record [VERIFIED: [CNA Rules 4.2.1](https://www.cve.org/Resources/Roles/Cnas/CNA_Rules_v4.2.1.pdf)]. The vendor advisory or patch normally exists first or at the same moment [INFERENCE: the rule requires a public reference, which may be a third-party entry]. Distribution advisories follow with backported fix versions, NVD enrichment follows for a minority, and third-party write-ups and exploit code arrive days to weeks later.

**Volume.** About 125,300 CVE records were published in 2026 up to 24 December (125,267 to 125,289 across same-day snapshots), against 48,149 in 2025 and 39,923 in 2024. December ran at about 760 per day. Ten CNAs produced 65.9% of the 2026 volume and 25 produced 80.7%, so about 25 per-source adapters cover four fifths of the stream [VERIFIED: measured from a [cvelistV5](https://github.com/CVEProject/cvelistV5) snapshot; scripts in `analysis/`].

**What a CVE record contains (records published in 2026).**

| Field | Populated | Use for detection |
| --- | --- | --- |
| Real vendor and product name | 93.9% | Product identity, by name only |
| Structured version range | 68.1% | Version matching |
| Any machine-usable version data after parsing text ranges and enumerations | 91% to 95% | Version matching |
| CNA-supplied CPE applicability | 29.8% | Product identifier |
| Package URL | 9.3% | Product identifier |
| Commit or patch link | 27.4% | Input for authoring a precise check |
| `workarounds` (free text) | 3.4% | Mitigation tests |
| `configurations` (free text precondition) | 0.97% | Configuration tests |

[VERIFIED: measured from cvelistV5 on 2026-12-24; presence was measured, not correctness.]

**NVD.** Since 2026-04-15 NIST enriches only KEV entries, software used in the federal government and EO 14028 critical software [VERIFIED: [NIST](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)]. Only 38.9% of records published in 2026 carry any CPE configuration, falling to 19.9% for November publications [VERIFIED: measured from a full pull of the [NVD API](https://services.nvd.nist.gov/rest/json/cves/2.0) on 2026-12-24]. KEV is the exception: all 278 CVE-2026 KEV records are analysed. The NVD applicability tree is CPE-only AND/OR logic, so it expresses product-on-platform and never feature or setting state. NVD is a free secondary input, not a foundation.

**Sources by class.** Licence status per source is in "Licensing and legal gates".

| Source class | What it gives a detection author | Role |
| --- | --- | --- |
| CVE List (git repository, synced about every 7 minutes) | Identifier, affected products and ranges, references | Primary index |
| Vendor advisories: CSAF from Red Hat, SUSE, Cisco, Siemens, Schneider, Microsoft, Oracle, Fortinet, Palo Alto; JSON or HTML elsewhere | Fixed versions per product line, configuration preconditions in prose, workarounds | Primary for versions; the only source for preconditions |
| Microsoft MSRC (CVRF, SUG API, CSAF) | CVE to product to KB to fixed build, supersedence, FAQ prose | Primary for Windows |
| Linux distribution feeds (Red Hat VEX, Debian tracker, Ubuntu, SUSE, Alpine and others) | Package and fixed version per release, including backports and unfixed states | Primary for Linux |
| OSV and reviewed GitHub advisories | Structured ranges for open-source packages | Primary for language ecosystems |
| NVD | CPE configurations for about 39% of 2026 CVEs, CVSS, reference tags | Secondary |
| CISA KEV, EPSS, CISA SSVC | Exploitation status and priority | Prioritisation |
| Nuclei templates, Metasploit, Vulhub | Remote triggers and validation targets | Seed and validation |
| Researcher write-ups from patch diffing | Remote trigger detail | Input to authoring; read, do not copy |
| Incumbent content (Tenable, Qualys, Rapid7, Greenbone) | Nothing usable | Excluded |

The full catalog with URLs, formats, limits and cadence is in Appendix A.

**Machine-readable share.** Version data mostly is machine-readable. Product identity is not: an independent second structured source exists for 48.2% of 2026 CVEs, and 28% to 34% can only be matched by product name [VERIFIED: measured join over all records published in 2026]. Exact-string matching links 19% to 27% of installed desktop products and recovers about 50% to 70% of those that have CVEs, with about 3% false links. Fuzzy matching was wrong 89% of the time [INFERENCE: 60 model-labelled items]. The product identity layer is an asset the product must build and curate.

**Exploited vulnerabilities.** For the 383 KEV additions of 2026, 63.4% of CVE records have structured ranges, 14.4% a patch-tagged reference and 2.3% a `configurations` text. Public exploit code exists for 51.4% of them [VERIFIED: computed from [KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), Nuclei, Metasploit and Exploit-DB]. In the six CVEs traced end to end, remote trigger detail never came from the vendor; it came from third-party patch diffing or public exploit code.

## How Nessus and other scanners detect and ship content

Every incumbent researches centrally and ships data-driven version checks at scale; configuration-aware checks exist but are rare.

**Nessus.** Nessus is a plugin engine scheduled as a dependency graph over a shared knowledge base: collectors write facts once and many checks read them. The Nessus catalog held 379,487 plugins on 2026-12-24, and Tenable's counter across all its sensors showed about 180,700 CVE IDs [VERIFIED: [tenable.com/plugins](https://www.tenable.com/plugins); see "Evidence base and method caveats" on how this was measured]. 93.1% are local checks, which need credentials or an agent. 73.3% sit in per-distribution package families, and 74.4% carry an undocumented attribute read here as machine-generated [INFERENCE]. The feed shipped about 3.1 signed releases per day over 48 days. Of roughly 750 new plugins per day, 95.8% were Linux or BSD package checks and about 32 per day were Windows, application or network-device content. That is about 11,700 checks a year outside Linux, and this study did not split it into generated and hand-researched content [INFERENCE].

**Configuration in Nessus.** Roughly 93% to 96% of plugins decide on version or patch level alone, and 1% to 3% evaluate a CVE-specific configuration condition [INFERENCE: classification from public counts; not measurable from outside]. The configuration-aware minority includes a shared Cisco "feature enabled" library and a small set of hand-written Windows registry mitigation checks (104 of 3,819 Microsoft Bulletin plugins mention the registry). Where a condition is not checked, Nessus can hide the plugin unless the user enables "paranoid" reporting. 4,902 plugins require that setting, for mixed reasons. Compliance content (1,800 audit files) is a separate set that is not joined to CVE applicability.

**AI at Tenable.** Tenable states that an AI agent "handles the bulk of initial content development" with researcher review. A small share of configuration coverage ships without human review, only when it matches an allowlist of read-only show commands and several judge models agree. Models are not shipped in the feed [VERIFIED: [Tenable](https://docs.tenable.com/quick-reference/ai-machine-learning/Content/how-tenable-research-uses-ai.htm)]. "We use AI" is therefore not a differentiator. Published targets are 12 to 24 hours for fully automated plugins and 24 to 72 hours for Patch Tuesday, Oracle CPU and KEV [VERIFIED: [Tenable coverage timelines](https://docs.tenable.com/pdfs/tenable-vulnerability-coverage-timelines.pdf)].

**Landscape.**

| Product | Detection method | Configuration-dependent CVEs |
| --- | --- | --- |
| Tenable Nessus | Signed plugins over collected facts; about 3 releases per day | Mostly version-only; paranoid-mode gating; some Cisco and Windows condition checks |
| Qualys VMDR | Signatures (QIDs); agent snapshots assessed on the platform | "Confirmed" versus "potential"; opt-in report filter for findings not exploitable due to configuration |
| Rapid7 InsightVM | XML checks with registry and file-version elements | States that its check for NemesIIS (CVE-2026-142748, an IIS and ASP.NET flaw) does not confirm the feature is enabled |
| Microsoft Defender Vulnerability Management | Inventory matched to CVEs | Findings "indicate missing security updates, not exploitable configurations" |
| CrowdStrike | Agent telemetry; evaluation logic returned per finding by API | Version-only in the one case examined; configuration assessment is a separate module |
| Greenbone OpenVAS | Script tests plus package-version tables | Lowers its Quality of Detection score |
| Nuclei | Declarative remote templates, almost all HTTP | None; a match is a finding |
| Trivy, Grype, OSV-Scanner | Package-version matching against a compiled database | None |
| Fleet | osquery inventory matched server-side | Documents that configuration-dependent CVEs are still reported |

Sources and dated coverage numbers per row are in Appendix B. Accuracy claims are unsupported: Qualys ties its "Six Sigma" figure to support-ticket rates from 2020 [VERIFIED: [Qualys](https://www.qualys.com/scanning-accuracy)], and Microsoft's public log of fixed inaccuracies holds 781 rows since June 2023, some of them added-support notices [VERIFIED: [Microsoft](https://learn.microsoft.com/en-us/defender-vulnerability-management/fixed-reported-inaccuracies)].

**Open-source content is drying up.** Greenbone created 65 community tests in 2026 against 5,105 in 2024, and a forum account titled "Greenbone Team" called the slow-down intentional [VERIFIED: [Greenbone forum](https://forum.greenbone.net/t/new-vt-creation-dropped-sharply-in-2026-01-intended-change/22417)]. Nuclei covers about 5,100 CVEs, 33.4% of KEV and under 1% of 2026 CVEs. Open source gives engines and data pipelines, not Nessus-class content.

## Configuration-aware detection

Configuration preconditions are stated for about one in five sampled KEV entries, they are published only as prose, and an LLM can draft the tests for them but cannot yet be trusted to finish them. A precondition is the feature or setting that must be present for a flaw to be exploitable; a predicate is the machine-evaluable test for it.

**No structured source exists.** No schema in CVE, NVD, CSAF, OpenVEX, CycloneDX or OSV carries an evaluable "affected only when feature X is enabled" condition [VERIFIED: [CVE schema](https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json) and the other schemas, read in this study]. The condition lives in vendor prose: Cisco "Vulnerable Products" notes with show commands, Palo Alto "Required Configuration for Exposure", Citrix bulletin tables with configuration regexes, Fortinet "Additional info", Microsoft FAQ text. Vendors revise these after publication, so predicates need re-derivation and fast revocation.

**Base rate of preconditions.** In a sample of 400 KEV entries, 20.2% (interval 16.6 to 24.5) state an explicit target-side precondition. In the wider pilot sample (those 400 plus 150 high-EPSS CVEs), 29.1% of network and security appliance CVEs do. Of the 105 CVEs with an explicit precondition, 36.2% state it only outside the CVE record and 14.3% give a literal check procedure [INFERENCE: labels and the audit were produced by models with no human rater; the interval covers sampling error only; the rate is 15.1% if reachability-only and hardware-only conditions are excluded]. An advisory usually says what the condition is, not how to check it. The command, registry path or pattern has to come from a per-feature knowledge base the product builds and owns.

**Extraction pilot.** On 100 advisories from six vendors, predicate precision was 94.8% after hand review, and recall was about 98% against a model-written reference set with lenient matching. 0.6% of predicates were unsupported by the text and none of 262 quoted commands was invented. The model had to supply its own command for 49% of Cisco and 82% of six-vendor predicates, and the most common error was a test that reads the wrong setting or command output (16% to 17%). Against 318 human-written Cisco OVAL tests, the drafts named the same feature in 74.8% of cases and were equivalent to the human test in 42.5%. Cost was about 0.06 USD per advisory [INFERENCE: reference labels and graders were models from one family; the Cisco set is an upper bound because it has long been public]. Drafting produces plausible predicates. None was run on a device, so how they behave is unmeasured.

**The bottleneck is collectors.** A draft catalogue of 48 fact types (for example "service running" or "configuration line present") can express 89.6% of the preconditions found in the pilot. Only 41.6% can be read by collectors that work across products. 34.2% need a collector written for one product, 13.9% need a view from outside the host and 7.9% cannot be observed. For Cisco, 97.6% need only generic collectors. A missing fact type needs an engine release, not a content release [INFERENCE: 202 preconditions mapped by a model, 30 hand-checked; each vendor CLI still needs its own transport and allowlist].

**Collection reality.**

- Many scans carry no credentials; how many is not known. Tenable said in 2023 that its hosted customers run unauthenticated scans 20 times more often than authenticated ones [VERIFIED: [Tenable](https://www.tenable.com/blog/maximize-your-vulnerability-scan-value-with-authenticated-scanning)]. That counts scan configurations, not assets, and excludes agents. Against it, a 2020 SANS survey found 91.7% of organisations do some authenticated server scanning, and PCI DSS and FedRAMP require it. No data exists for network devices.
- Built-in read-only roles on IOS, ASA, NetScaler and FortiOS often cannot read the full configuration. A truncated configuration must yield "exposure unknown", never "not exposed".
- Agentless Windows is possible with permissively licensed libraries, but the stack is thin: one library has a single maintainer and Kerberos support in another exists only on an untagged commit. Microsoft is also hardening the transport: network NTLM off by default in the next major release and SMB signing required by default on Windows 11 24H2 [VERIFIED: [Microsoft](https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526)]. That pushes Windows endpoints toward an agent [INFERENCE].
- No open-source parser models management-plane feature state. Batfish discards the relevant lines [VERIFIED: [Batfish](https://github.com/batfish/batfish) grammar]. The product needs its own generic configuration tree parser.

**What incumbents leave open.** Incumbents mostly report version-only or "potential" findings. They do evaluate some preconditions, so the gap is breadth and a visible third result state (affected version, vulnerable configuration absent, with evidence), which an incumbent could close by choice [INFERENCE]. No buyer evidence supports that third state yet. A strict version-only mode must remain, because PCI-style rules require flagging regardless of mitigating configuration. Evidence tables, the 16-CVE precondition catalogue and collector details are in Appendix C.

## Keeping detections current: central research, signed pull

By default the scanner calls home to pull signed content and to return minimal update-health telemetry; research stays central. Every incumbent and open-source tool surveyed ships centrally built content, and no product was found that researches CVEs at the customer site [INFERENCE: absence of a counterexample across all sources read].

**What incumbents do.** Standalone Nessus pulls daily from Tenable's feed servers, consoles push to scanners, agents take full and then differential sets, and offline sites use a signed archive [VERIFIED: [Tenable](https://docs.tenable.com/nessus/Content/PluginAndSoftwareUpdates.htm)]. Fleet and Wazuh poll hourly, Rapid7 consoles every two or six hours depending on the documentation page, and Trivy rebuilds its database every 6 hours. Qualys documents an offline scanner appliance for air-gapped networks. Qualys assesses agent snapshots on its platform, and CrowdStrike says it re-evaluates stored network-scan data when content changes.

**Case against research on the scanner.** At about 760 new and 2,300 changed CVE records per day, per-site research is unaffordable and inconsistent. Upstream sources discourage it: NVD limits unauthenticated clients to 5 requests per 30 seconds and the CVE search guide tells distributed applications to avoid per-device polling. An on-scanner agent would read hostile internet text next to privileged credentials, and validation needs a lab the customer does not have. One partial counterexample exists: Nuclei's `-ai` flag generates a template through the vendor's API and runs it at once with no review. It shows the risk, not a precedent to copy.

**Design constraints from three incidents.**

| Incident | What failed | Constraint it sets |
| --- | --- | --- |
| CrowdStrike, 2024-07-19 | Validator and interpreter disagreed on field count; no staging | The engine must defend itself against content; stage content like code [VERIFIED: [RCA](https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf)] |
| Tenable agents, 2024-12-31 | A valid plugin update hit a compiler race; agents went offline and needed out-of-band recovery (incident closed 2025-02-07) | The update channel must survive a content failure [VERIFIED: [Tenable](https://docs.tenable.com/release-notes/Content/nessus-agent/2025.htm)] |
| Trivy, March 2026 | Stolen release credentials published malicious scanner builds | Release identity is a prime target; CI-identity signing alone is not enough [VERIFIED: [advisory](https://api.osv.dev/v1/vulns/GHSA-69fq-xp46-6x23)] |

**Recommended update design.**

1. Outbound HTTPS pull only. Scanners poll a small cacheable pointer every 1 to 2 hours with jitter and fetch immutable packs from at least two independent origins.
2. Two channels: version and range data (fast, low risk) and configuration or logic checks (staged).
3. Detached signatures over the exact pack bytes, verified before parsing, with metadata in the style of The Update Framework (TUF), which stops an attacker replaying old content or withholding new content [VERIFIED: [TUF](https://theupdateframework.github.io/specification/latest/)]. In-band signatures have been bypassed in practice [VERIFIED: [Wiz on CVE-2024-43405](https://www.wiz.io/blog/nuclei-signature-verification-bypass)].
4. Customer controls per channel: ring, delay, pin and pause. Revocations are the exception; customers can neither pause nor delay them.
5. A signed offline bundle with a customer-set staleness policy for air-gapped sites.
6. Engine self-defence: schema and bounds checks, and a self-test of each new pack in a side process. Last known good is used only when that self-test fails, never after a crash during a scan, which a hostile target could induce. A safe mode keeps the update channel alive.
7. Controls for content that loads cleanly but is wrong: replay of verdict changes on reference fact stores before release, and a console-side change budget that holds any pack clearing more than a set share of open findings [INFERENCE: security review].
8. No asset data on the update path. Telemetry is limited to engine version, content version, activation result and crash counters, documented and opt-out. An opt-in return path for false-positive and miss reports is needed, or field accuracy cannot be measured.

Content flows one way: the central service builds and signs it, and the customer console pulls it or imports the same bundle offline. (The published document shows this as a diagram.)

## AI authoring: what it can and cannot carry

Structured feeds, not AI, deliver version coverage for most CVEs; AI is the mechanism for configuration predicates and validated remote checks, and its output is only as good as the validation behind it.

**State of practice.** Intruder, like Tenable, documents an LLM authoring pipeline with human review [VERIFIED: [Intruder](https://www.intruder.io/blog/ai-driven-vulnerability-management)]. Neither publishes error rates. ProjectDiscovery's public AI template corpus holds 2,529 templates, all unverified, and its README names automated verification as the main challenge [VERIFIED: [repository](https://github.com/projectdiscovery/nuclei-templates-ai)]. Generation is easy. Verification is the product.

**Measured capability.** CVE-Genie reproduced 428 of 841 open-source CVEs at 2.77 USD each, validating the vulnerable side only [VERIFIED: [paper](https://arxiv.org/pdf/2509.01835v2)]. Anthropic reports proofs of concept from binary patches for 18 of 21 Windows kernel bugs at about 120 USD each [VERIFIED: [Anthropic](https://www.anthropic.com/research/n-days), vendor lab result]. No published benchmark scores LLM-written scanner checks against vulnerable and patched targets.

**Pipeline rules that follow from the evidence.**

- An LLM is never the source of truth for version ranges. Feeds are ingested deterministically and the model reconciles and flags conflicts.
- Predicates are constrained to a typed fact catalogue and an allowlist of read-only commands. Commands the model wrote itself get targeted review, because checking a draft against the advisory text does not catch a test that reads the wrong setting.
- Every check carries a validation tier: lab differential (vulnerable, fixed and feature-off targets), authoritative data, advisory-derived and reviewed, or draft (never shipped).
- All fetched advisory and exploit text is hostile input: reader agents without tools, sandboxes without egress, a check language that cannot execute target-supplied data, and signing keys out of agent reach.
- Inputs stay clean-room: no incumbent plugin text in prompts, retrieval or evaluation.

**Cost and dependencies.** Model spend at current volume is an estimated 60,000 to 250,000 USD per year, 1% to 4% of programme cost [INFERENCE: token counts times list prices]. Exploit-style validation on frontier models is gated by provider programmes. Whether a central authoring service for a commercial product counts as permitted use must be confirmed in writing with each provider [VERIFIED: [Anthropic Cyber Verification Program](https://support.claude.com/en/articles/14604842-cyber-verification-program)].

## Coverage and accuracy: what parity means

No scanner is complete or fully correct, so parity has to be defined as a set of measurable targets.

**What incumbents achieve.**

| Measure | Value | Basis |
| --- | --- | --- |
| Tenable CVE IDs referenced, all sensors | 180,672 of 434,144 published (41.6%) | Vendor counter, 2026-12-24 |
| Tenable coverage of 2026 CVEs, Nessus sensor | About 44%, plus or minus 7 | Stratified sample of 240 CVEs |
| Same sample by class, Nessus sensor | Kernel 30 of 30, commercial vendors 25 of 30, open-source 10 of 30, WordPress 0 of 30 | Open-source is 15 of 30 on any Tenable sensor |
| Tenable coverage of CISA KEV | 135 of 150 sampled on the Nessus sensor (138 on any sensor) | Sample; 63 of the 138 have no remotely usable check |
| Nuclei coverage of CISA KEV | 624 of 1,867 (33.4%) | Measured |
| CVEs with no signature from Tenable, Qualys or Rapid7 | 54.0% of 69,159 | Vendor study with a commercial interest ([Cogent](https://www.cogent.com/blog/2026-q2-detection-gap-report-findings)) |
| Seven scanners combined, controlled test | 44% unauthenticated, 80% authenticated | [Holm et al. 2011](https://www.diva-portal.org/smash/get/diva2:545791/FULLTEXT01.pdf) |
| Three container scanners agreeing on a finding | 2.7% | [2026 study](https://arxiv.org/abs/2608.02669) |

Tenable's own contract says it "does not guarantee that the results of the Products will be error-free or provide a complete and accurate picture" [VERIFIED: [Tenable Master Agreement v7](https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-%2812.2025%29-CLICK.pdf)]. The structural causes, with evidence and workarounds, are in the next section; most bind incumbents equally.

**A defensible parity definition.** These targets are a proposal [INFERENCE: derived from where incumbents are near complete and what can be measured].

- At least 95% of KEV entries inside a published product scope, always shown beside raw coverage of all 1,867 entries by ID, with check type and validation tier per entry.
- One time-to-coverage clock: vendor advisory publication to content active for all customers, reported per class as a distribution. Tenable had a plugin on or before KEV listing for 35 of 53 sampled 2026 entries.
- Every advisory in a declared vendor stream ingested and given a public status: covered, not detectable, or source conflict.
- Measured precision on a benchmark estate that includes patched, backported, feature-disabled and custom-path variants.

**Features beyond detection content.** A first enterprise sale also needs functions incumbents already ship: persistent asset identity, distributed engines plus an agent, vault integration, role-based access with single sign-on, ticketing integration, reporting and export, an API, and on-premises operation with offline content (Appendix D). None is technically blocked; each is cost, and the staffing estimate has not been checked against that list.

## Limits and workarounds

Each limit below binds incumbents as well unless marked; the workaround is what the product should do instead of claiming completeness.

| Limit | Evidence | Workaround |
| --- | --- | --- |
| Long tail of products | 26,658 vendor and product pairs got CVEs in 2026, 59.5% of them exactly one; Nessus covers about 44% of 2026 CVEs | Inventory plus data matching from CVE and OSV records, labelled as inventory-level findings; publish a status for every CVE, including "not covered" |
| Scans without credentials | Tenable: 20 unauthenticated scans per authenticated one (hosted products, 2023) | Agent, vault integration and a built-in credential store, least-privilege recipes, an explicit "exposure unknown" result, compliance content as a reason to supply credentials |
| Unauthenticated coverage trails Nessus at launch (new entrants) | MIT templates cover 33.4% of KEV; Tenable has a remotely usable check for about half of sampled KEV [INFERENCE] | Convert MIT-licensed templates, derive the rest from patches, keep probes non-destructive, report remote version matches on backport-prone services as potential findings |
| Backported fixes on Linux | Upstream ranges mark patched RHEL, Debian and Ubuntu hosts vulnerable for CVE-2024-6387 | Distribution feeds keyed on package and fixed version, native comparators, package origin |
| Product identity | 28% to 34% of 2026 CVEs can only be matched by name; exact matching links 19% to 27% of installed desktop products [INFERENCE] | Curated identity registry; unattended exact matches only; a human-approved alias queue; a published per-scan rate of unmatched software |
| End-of-life software looks clean | Vendor version data generally stops at supported releases; public lifecycle data matched under 8% of sampled inventories [INFERENCE] | A separate end-of-life content type built from lifecycle data, with an "unsupported, presumed affected" rule |
| Preconditions are not machine-readable | Structured field filled in under 1% of records; 36.2% of stated conditions appear only outside the CVE record | Extraction from advisories with review and lab validation; annotate first, lower a finding's priority only after validation |
| Some preconditions cannot be observed | 7.9% unobservable, 13.9% need an outside vantage point | Report "exposure unknown" with the cause; add an external scan vantage for reachability |
| Least-privilege accounts cannot read full device configuration | Built-in read-only roles on IOS, ASA, NetScaler and FortiOS return partial configuration | A tested least-privilege recipe and a completeness signal per platform; verify secret redaction before a collector ships |
| Targets with no scan path | 4.9% of KEV (mobile and SaaS) | Exclude and say so; mobile through device-management inventory later |
| Appliance lab validation is legally restricted (new entrants) | Competitive-use clauses at Palo Alto, Fortinet, F5, Ivanti; seven vendors restrict publishing test results; old vulnerable builds need paid entitlements | Linux and Windows first; Cisco next with budget for entitlements; partner programmes elsewhere; publish accuracy for the open estate only; label advisory-derived checks |
| Launch data on unresolved licence terms (new entrants) | Microsoft MSRC reuse unresolved; Ubuntu and Alpine CC BY-SA 4.0; Debian tracker licence unstated | Written counsel and vendor positions before the schema depends on them; share-alike data as separate open files |
| Precondition text sits on vendor sites with restrictive terms (new entrants) | 44% of sampled CVEs had no vendor text readable over plain HTTP; several vendors bar bots or commercial reuse | Prefer the vendor's CVE record and CSAF; keep a per-source register of collection terms; store derived facts plus a link |
| Agentless Windows rests on thin libraries (new entrants) | Single-maintainer RPC library; Kerberos only on an unreleased commit of the SMB library | Named owner and maintained forks; agent as the default on workstations; SSH transport on Server 2025 |
| Incumbent head start (new entrants) | About 380,000 Nessus plugins, the oldest dated 1999 | Generators for advisory streams, which appears to be how Tenable produces about three quarters of its Nessus plugins [INFERENCE]; Nmap OEM licence for fingerprints |
| No head-to-head benchmark (new entrants) | Incumbent licences bar competitive use and scraping | Own benchmark estate with a published method |
| Closed markets (new entrants) | DoD scanning stays on the Tenable stack, with a successor planned for 2029; CIS content needs paid membership | Not in v1; SOC 2 Type 2 first |

## Recommended architecture and v1 scope

Three AI-generated designs (parity first, differentiation first, trust first) were each reviewed by three AI red-team reviewers. Every reviewer rejected all three as written, scoring them 4 to 7 of 10, and their syntheses agree on the shape below. That merged design has not been reviewed in turn.

**Engine and content model.**

- One fact store and one evaluation library. Collectors emit typed facts (packages, builds, registry values, service state, configuration trees). The same library evaluates content on the scanner and the agent, and centrally on stored facts as an opt-in mode.
- Version applicability is signed data rows with native version comparators (rpm, dpkg, apk, Windows build and revision), generated deterministically from feeds.
- Preconditions and mitigations are expressions in the Common Expression Language (CEL), a sandboxed rule language, over a published fact catalogue. CEL is not Turing-complete [VERIFIED: [CEL README](https://github.com/google/cel-spec/blob/master/README.md)], but nested macros can be exponential, so the engine enforces a cost budget [VERIFIED: [CEL language definition](https://github.com/google/cel-spec/blob/master/doc/langdef.md)]. No scripts in v1 content.
- Remote checks are declarative probe templates with paired positive and negative tests [VERIFIED: pattern from [Google Tsunami](https://github.com/google/tsunami-security-scanner-plugins)] and a safe-check lint. Convert MIT-licensed Nuclei templates; do not embed the Nuclei engine, which has ten scanner-side advisories.
- Collection recipes are the only content that issues commands on targets. They are human-approved, read-only by grammar, and ship with a least-privilege recipe and a completeness signal.

**Verdict rules.** These are the three reviews' main corrections to all three designs [INFERENCE: design decisions derived from the measured error rates].

- Every version-applicable finding is reported at vendor severity by default. The exposure verdict changes priority and adds evidence. Hiding findings is customer policy, and only on a lab-validated verdict.
- Verdicts are: exposed; affected but not exposed; affected, exposure unknown (naming the missing fact); not affected; and version unknown. An unknown is never reported as fixed.
- Only lab-validated predicates may lower a finding's priority, with a named human approver and fixtures written by someone other than the predicate's author. Advisory-derived predicates add detail only.
- The same gate applies to every other path that removes or lowers a finding: negative aliases in the identity registry, row deletions, status regressions and vendor not-affected statements.
- A stopped service is not "not exposed". A lowering verdict needs persisted configuration evidence as well as runtime state.
- Lowering expires with content age and on advisory revision. Air-gapped sites default to strict version-only mode.
- No AI-authored predicate is released without human review in the first 12 months.

**Scope.** v1 means the general-availability release [INFERENCE: merged from the design reviews; this table overrides the wider v1 scope recorded in Appendix D].

| Stage | Target classes |
| --- | --- |
| At general availability | Linux distributions (RHEL family, Debian, Ubuntu, SUSE); Windows builds and roles; open-source packages at inventory level; authored checks for exploited vulnerabilities in those classes; version checks for the most-exploited appliance vendors from their advisories, labelled advisory-derived; Cisco configuration predicates as an annotate-only pilot |
| Staged, months 12 to 24 | macOS, hypervisors, bundled Java components, configuration predicates for other appliance vendors once lab rights exist, enterprise applications one product at a time |
| Later or through a wrapped tool | Container images, databases and Kubernetes as version checks, firmware and AI serving stacks as remote fingerprint packs |
| Out of scope | Web application crawling, cloud posture, SaaS, mobile, active probing of OT, Active Directory posture, hand-written checks for the WordPress long tail |

Operating systems, client applications and network appliances hold 42.1% of KEV. Server-side enterprise applications hold 26.4% and were 36.3% of 2026 additions [VERIFIED: classification of the KEV feed; class boundaries are approximate]. The scope research proposes collectors for them, but no note examined how to obtain vulnerable builds or lab licences. They stay out of the dated gates until each named product has a detection method, a collector, a source of vulnerable builds and a lab licence [INFERENCE: detection review].

**Content supply chain.**

- TUF delegation per content class: an offline threshold root; data rows signed by a path-restricted online key, with engine-enforced caps on deletions; predicates, probes and recipes under two-person approval with keys outside CI.
- The engine and agent binaries use the same chain. A missing fact type needs an engine release, so this is the highest-privilege path.
- Signed build provenance (SLSA), a fixed-version signature verifier tested against tampered packs, a public append-only release log, and a rehearsed key-compromise recovery before the first customer release.
- Credentials: Kerberos only by default, NTLM off with scoped exceptions, targets addressed by name; no secret offered to an unverified host; SSH keys with pinned host keys; vault integration plus a built-in store; credential-holding collectors in a separate process. Only 6.0% of organisations that do authenticated scanning pull scan credentials from a privileged access tool [VERIFIED: SANS 2020 Vulnerability Management Survey].
- Targets are hostile: fuzz collectors, parsers and protocol clients in CI, keep owned forks of the Windows protocol libraries, and let remote evidence only raise a verdict.

## Cost, staffing and timeline

The economics research estimates 30 to 40 R&D staff and 12M to 16M USD over 24 months [ASSUMPTION: headcounts are judgement with no external benchmark for most functions]. That estimate predates the design above. It does not price compliance content, two-person release approval, conversion of Nuclei templates to an own probe format, or the per-product collector backlog, and it excludes sales, marketing, support and overhead.

**Reference points.**

- Incumbent R&D in fiscal 2025: Tenable 223.7M USD, Qualys 117.3M USD with 1,262 R&D staff, Rapid7 190.7M USD with 888 R&D staff before a 12% workforce reduction in August 2026 [VERIFIED: SEC filings via [EDGAR](https://data.sec.gov/api/xbrl/companyfacts/CIK0001660280.json)].
- The open-source feed pipelines behind Trivy and Grype are each sustained by 3 to 4 core engineers [VERIFIED: git history]. Reproducing that data layer is an estimated 4 to 8 engineer-years [INFERENCE: code size and COCOMO; the Windows part is extrapolated, because neither pipeline has a Microsoft source].
- By a keyword classification of the KEV feed, up to 34.1% of the 1,867 entries could fall to patch-level generators and 63.4% (1,183) would need an authored check [INFERENCE: class ceiling, not generator output]. 624 of the 1,867 already have MIT-licensed Nuclei templates. New entries averaged 7.5 per week in 2026 and 11.1 per week over the last 12 full weeks, ranging from 3 to 37.
- Buy discovery data (Nmap OEM licence from 59,980 USD, a perpetual price open to companies with 50 or fewer staff), hosting and model APIs. Build the data layer and the detection content. Licensing an incumbent engine is a real alternative that some entrants use, but the product then has no detection content of its own.
- Market prices run from about 16 to 56 USD per asset per year. Sustaining the R&D plan needs an estimated 13M to 17M USD of recurring revenue if R&D is 50% of revenue, or 30M to 38M USD at the 22% that Tenable and Rapid7 spend [ASSUMPTION: economics research]. With general availability at month 12, recurring revenue at month 24 will be a fraction of that, so total capital need is above the R&D figure and is not modelled.

**Gates.** All dates and coverage levels are forecasts [ASSUMPTION: 1 to 3 reviewer hours per check; at 8 hours the month 12 and 18 gates slip by two quarters or more].

| Month | Gate |
| --- | --- |
| 0 to 3 | Exit tests: reviewer-hours pilot, counsel positions, model-provider confirmation, replay of predicates on real device configurations, paying design partners. The data-plane build starts in parallel, so a first tranche of about 2M USD is partly spent before the go or re-plan decision |
| 6 | Design-partner release of Linux package data with signed online and offline updates; Windows build data only if a Windows spike passes. No coverage claims |
| 12 | General availability on declared scope: about 80% of KEV entries in the declared classes, roughly 55% to 78% of all KEV by ID [INFERENCE: review arithmetic]; predicates as annotations |
| 18 | About 95% of in-scope KEV, roughly 75% to 93% of all KEV by ID; SOC 2 Type 2; first published precision and recall |
| 24 | Top 25 to 50 KEV vendor streams; appliance predicates where partner agreements exist |

A 5-person team can ship a data-matching scanner in the class of Grype or Trivy, not a Nessus competitor [ASSUMPTION: economics research].

## Licensing and legal gates

Part of the launch data plane is licence-clear (CVE List, NVD, KEV, GitHub advisories, Red Hat, SUSE). Three of the five launch platforms are not: Windows (Microsoft reuse terms unresolved), Ubuntu (CC BY-SA 4.0) and Debian (tracker licence unstated).

| Status | Sources and content | Handling |
| --- | --- | --- |
| Green | CVE List, NVD and CPE, CISA KEV and Vulnrichment, CVSS, reviewed GitHub advisories, Red Hat and SUSE data, Nuclei templates, Metasploit (BSD parts, per-file check), Recog, ComplianceAsCode | Use with attribution carried per record |
| Amber | Microsoft, Cisco, Oracle and Amazon reuse terms; Ubuntu and Alpine data (CC BY-SA 4.0); Debian tracker (no licence stated); the OSV aggregate (per-source licences; exclude Chainguard); vendor advisory text (mostly all rights reserved); EPSS (no formal licence); DISA STIG (terms not established); Trivy and Grype database content | Ship share-alike data as separate open files; store derived facts plus links; get counsel and vendor confirmation |
| Red | Tenable, Qualys and Rapid7 plugins, audit files and site content; Greenbone tests and feeds; Nmap data without an OEM licence; CIS Benchmarks without Product Vendor membership; JA4+ fingerprints | Exclude from product, prompts, retrieval and evaluation |

- Tenable's agreement bars reverse engineering, derivative works and use "to create competitive analysis or a competitive product", and its site terms bar automated data gathering [VERIFIED: [agreement](https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-%2812.2025%29-CLICK.pdf), [site terms](https://www.tenable.com/legal)].
- Appliance licences block lab validation more than technology does. Palo Alto's EULA bars using products "to design, develop, train, validate" any competitive security product; Fortinet, F5 and Ivanti carry similar clauses [VERIFIED: [Palo Alto EULA](https://www.paloaltonetworks.com/content/dam/pan/en_US/assets/pdf/legal/palo-alto-networks-end-user-license-agreement-eula.pdf)]. Whether a scanner is "competitive" is unresolved, and technology-partner programmes are the likely route [INFERENCE].
- A detect-only scanner sits outside US intrusion-software export controls [VERIFIED: [BIS FAQ](https://media.bis.gov/media/documents/cybersecurity-items-ear-faqs-revised-feb-2022-final.pdf)]. Scanning legality rests on customer authorisation, which the customer terms must place on the customer.
- The EU Cyber Resilience Act binds an EU launch. Its duty to report actively exploited vulnerabilities in the vendor's own product has applied since 2026-09-11. Full obligations, including secure updates, a support period of at least five years and conformity assessment, apply from 2027-12-11 [VERIFIED: Regulation (EU) 2024/2847 on EUR-Lex].
- Purely AI-generated checks may lack US copyright protection, so a human reviewer of record on every check also protects the feed as an asset [INFERENCE: licensing research].
- Other market gates do not block a commercial launch. FedRAMP 20x Class A, for a vendor-hosted console only, is under 2 months and under 10,000 USD given SOC 2 Type 2. PCI ASV costs 16,500 USD per year and is only needed for external attestation.

This section is research, not legal advice. Items for counsel are listed in Appendix D.

## Risks and proof points before committing

Seven measurements and a set of written legal positions should come before any dated commitment, because the plan's widest assumptions have not been tested.

| Risk | Evidence | Proof point or mitigation |
| --- | --- | --- |
| Review time per check is unknown | No vendor publishes it; the plan assumes 1 to 3 hours | Two-week pilot on 50 KEV entries, thresholds set in advance |
| Predicates are untested on real devices | 16% to 17% read the wrong setting in text review; none run on a device | Human-labelled audit of 100 advisories with a second rater; replay on a labelled configuration corpus |
| Customers may not supply credentials | No data for network devices | Measure with 5 to 10 design partners, including the default they accept for "affected but not exposed" |
| Windows data plane is extrapolated | Neither reference pipeline has a Microsoft source; hotpatch lines, several fixed builds in a month and conflicting supersedence are known traps | Windows spike before any Windows claim, checked against Windows Update Agent offline scans |
| Product identity rests on model labels | 60 hand-checked items, one rater | Human-labelled measurement on a real Windows and Linux estate |
| Collector backlog is unbudgeted | 34.2% of pilot preconditions need per-product collectors | Per-collector cost from a pilot on one vendor family; fixed engine release cadence |
| Demand is unproven | No buyer evidence in any research note | Design-partner willingness to pay, measured |
| Unresolved data and lab rights | Microsoft, Ubuntu and Debian terms; appliance EULAs | Written positions before the schema or the roadmap depends on them |
| Content channel compromise or bad push | Trivy 2026, CrowdStrike 2024, Tenable 2024 | Signer design per content class, rings, self-test, compromise drill |
| Model provider gating | Provider cyber-use programmes cover internal use by default | Written confirmation; measure extraction on a second model family |
| No differentiation at launch beyond price | Tenable covers 90% to 92% of sampled KEV and uses AI authoring | Validation tier and evidence on every finding, published per-CVE status, remediation deadlines mapped to regulations in the output |
| CVE volume keeps growing | 2.6 times year over year in 2026 | Generators first; doubling adds an estimated 10% to 15% headcount |

## Evidence base and method caveats

The findings rest on 23 research notes produced by parallel AI research agents, each attacked by an independent AI fact-checker that re-fetched primary sources. The researchers, fact-checkers, designers and reviewers were agents of one model family, so their agreement is not independent confirmation, and no human expert has reviewed this study.

- 441 load-bearing claims were re-checked: 291 confirmed, 122 corrected in the notes, 9 refuted and 19 unverifiable. Figures in this report use the corrected values. Three reviewers then checked this report against the notes, and their corrections are applied.
- First-party measurements (CVE List, NVD, KEV, EPSS, OSV, Nuclei) were computed with scripts kept in `analysis/`. They measure presence of data, not correctness.
- Pilot labels (precondition base rate, extraction accuracy, name matching) were produced and audited by models; no human rater took part. Treat them as estimates.
- Tenable catalogue numbers came from scripted queries to public tenable.com endpoints: the original counts (number not recorded), about 1,200 more in verification and about 580 per-CVE lookups. The fact-checker then found that Tenable's site terms bar automated data gathering. The queries were stopped and must not be repeated or productised without legal sign-off.
- Two research notes hold Tenable-derived material: the scripted counts and, in one of them, three quoted plugin source lines from a third-party mirror, since removed. Keep the research notes outside any future authoring environment.
- The extraction pilot made 2,465 nested model calls costing 43.44 USD. The validation-lab research built and removed ten local container fixtures; nothing was scanned or exploited.
- Not verifiable from public sources: how commercial vendors sign their feeds, the share of incumbent checks that are configuration-aware, and 2027 CVE volume.
