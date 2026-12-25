# Proposal B: Differentiation first. Configuration-aware exposure verdicts as the core

Design panel proposal, 2026-12-24 UTC.

Citation keys: N01 to N17 = `notes/NN-*.md`; G1 to G6 = gap notes `notes/gap-01-18` (precondition pilot), `gap-02-19` (lab), `gap-03-20` (scope), `gap-04-21` (economics), `gap-05-22` (identity), `gap-06-23` (collection); U-numbers = URLs at the end. Verification-log figures override note bodies. Untagged figures are measurements in the cited note; my own choices, arithmetic and forecasts carry a tag.

## 1. Thesis and evidence

Thesis: the unit of output is an exposure verdict, not a version match. For every (asset, vulnerability) pair the product joins version applicability, exposure precondition and mitigation into one of three states (Exposed, Not exposed, Unknown), each with evidence and a validation tier. The fact model, the collectors and the predicate content are the product. Version breadth is generated data: the floor, not the centre.

Evidence that the gap is real:

- No feed carries preconditions. The CVE `configurations` field is filled in about 1.0% of 2026 records and 11 of 550 KEV-class records; NVD configuration trees encode platforms only; OSV, CSAF and VEX have no evaluable condition field [N01, N02, N03, N04, N11, G1; U1, U2].
- Vendors do state them. Among 550 KEV-class CVEs, 19.1% [16.0, 22.6] state an explicit target-side precondition (15.1% strict) and 20.4% list a mitigation setting. For network and security appliances: 29.1% explicit, 43.0% with a mitigation. In 36.2% of explicit cases the condition exists only outside the CVE record [G1; U3].
- Incumbents mostly do not evaluate them. Rapid7 says its NemesIIS checks do not confirm that IIS is installed or classic ASP.NET enabled [N09; U5]. Microsoft says MDVM findings "indicate missing security updates, not exploitable configurations" [N09; U6]. Tenable gates 4,902 plugins behind paranoid mode, so its default answer to an unchecked precondition is silence [N08; U7].
- It is feasible. A measured pilot extracted predicates from 100 advisories of six vendors at 94.8% [89.6, 97.4] precision, 0.6% unsupported by the text. A 48-type fact catalogue expresses 89.6% of KEV-class enabling preconditions; for Cisco, 97.6% sit on generic fact types and five CLI types cover 88% [G1; U11].

Evidence that limits the thesis:

- The differentiator applies to roughly one exploited CVE in five; 67.1% are silent [G1].
- It is not white space. Tenable evaluates Cisco running-config preconditions through a shared library (seen in plugin 137182) and releases some AI-authored configuration coverage without review under an allowlist [N08, N13; U8, U34]. Qualys has an opt-in filter for QIDs "not exploitable due to configuration" [N09; U9]. Nobody documents breadth, a visible third state with evidence, or a published measurement [INFERENCE: N11 section 6].
- 16 to 17% of extracted predicates carry a wrong observable, and only 42.5% [37.1, 47.9] of Cisco drafts reproduce the human-written check end to end [G1]. Generation is not the product. Validation is.

## 2. v1 scope

The sponsor confirmed a general infrastructure scanner, so v1 keeps a version floor across hosts and network devices. Narrowness applies to depth: predicates go first where preconditions are frequent, vendors publish the check, and one collector serves many CVEs.

| Target class | KEV all-time | KEV added 2026 | v1 treatment |
|---|---|---|---|
| Network and security appliances | 249 (13.3%) | 66 (17.2%) | IN, depth. Launch lines: Cisco IOS and IOS XE, ASA and FTD, Junos, Arista EOS, NetScaler, FortiOS, PAN-OS |
| General-purpose OS | 280 (15.0%) | 32 (8.4%) | IN. Generated version layer (Linux distributions, Windows via MSRC) plus Windows role, service and registry predicates and Linux daemon predicates |
| Enterprise server applications | 492 (26.4%) | 139 (36.3%) | PARTIAL: Exchange (19), SharePoint (16), Tomcat (7), about 27 to 30 entries that ride distro packages. The rest in months 12 to 24 |
| Client applications and browsers | 257 (13.8%) | 23 (6.0%) | Version only, where MSRC or distro data carries it |
| Runtimes; firmware and IoT; web CMS; containers; hypervisors; AI stacks; databases | 5.1%; 7.2%; 2.9%; 2.0%; 1.9%; 1.0%; 0.9% | 4.4%; 2.9%; 6.0%; 4.4%; 2.1%; 4.4%; 0.5% | OUT of v1; fingerprint packs and vSphere collectors later |
| Mobile; Apple multi-OS; OT; AD; SaaS | 4.4%; 3.9%; 1.2%; 0.5%; 0.5% | 1.6%; 2.6%; 1.8%; 0.5%; 0.8% | OUT, published as exclusions |

Shares: measured class table [G3; U3]; classes are rule based and the enterprise class is a ceiling.

Reach at month 12 [INFERENCE: sums over G3 product rows and G4 sub-counts]: Tier 0 generators cover Microsoft patch-level items (360) and the Linux kernel (33), 393 entries or 21.0% of KEV [G4]. The seven launch appliance lines sum to 113 entries (6.1%) in `analysis/results_gap03_20_kev_target_classes.txt`. With the partial enterprise slice (about 70 entries) v1 addresses roughly 30% of KEV by ID, and predicates matter for about a fifth of those [G1]. That is far below KEV parity, by design; section 9 says when it closes.

## 3. Data ingestion and the identity layer

All ingestion is central. The feed ships derived facts and links, never advisory bodies [N04, N14].

| Class | Primary | Secondary | Excluded | Licence position for a commercial feed |
|---|---|---|---|---|
| Appliances | Vendor CNA records in the CVE List (`affected`, `configurations`, `workarounds`); Cisco open CSAF ("Vulnerable Products" notes); Palo Alto advisory JSON; Fortinet CSAF via PSIRT RSS; Citrix bulletins ("Pre-conditions"); Arista CSAF and HTML | KEV, Vulnrichment SSVC, EPSS; NVD CPE as a candidate only; CIS OVALRepo as a regression set | Cisco openVuln API (licence limited to applications for Cisco products) | CVE terms: Green with notice [U44]. KEV, Vulnrichment: CC0. OVALRepo: BSD-style terms. Vendor sites: disclaimers or non-commercial terms, Amber, so facts plus link plus a short quoted span [N14] |
| Windows | MSRC CVRF v3 (FixedBuild, Supercedence) and SUG v2 (FAQ, mitigation articles) [U27] | MSRC CSAF and VEX (lack supersedence and mitigation text) | NVD CPE as primary | Amber: whether Microsoft API terms reach the keyless MSRC API is unresolved; counsel before GA [N14] |
| Linux | Red Hat CSAF VEX (the only path for RHEL 10 [U28]), SUSE, Debian tracker, AlmaLinux, Rocky, Ubuntu, Alpine | Reviewed GHSA; OSV ecosystems later | Chainguard and Wolfi records (CC BY-NC-ND) | Red Hat, SUSE CC BY 4.0: Green. Ubuntu, Alpine CC BY-SA 4.0: shipped as separate, unencrypted, separately licensed files with detached signatures [U25]. Debian tracker licence unstated: Amber |
| All | | | Tenable, Qualys, Rapid7 content and scraped pages; Greenbone NASL (GPL, ODbL); Exploit-DB (GPL-2.0); VulDB, Vulners, Wazuh CTI | Red: never in prompts, retrieval, evaluation or the feed [N08, N14; U26, U46] |

Identity layer [G5]. A product registry with typed keys replaces a CPE table: distro package names, MSRC product IDs with build and UBR, vendor CSAF product IDs, CVE vendor, product and `packageName` strings, purl, and CPE as one alias. In v1 scope identity is mostly native: devices from `show version` or the vendor API, Windows from product plus build (hotpatch builds handled per month [N06]), Linux from distro release plus source package EVR with exact rpm, dpkg and apk comparators [N05]. New CVEs resolve in order: identifier join (52.3% of 2026 CVEs), CNA CPE or purl (71.8% cumulative; about 34% still needs name resolution), exact name match, then an LLM adjudication queue whose decisions are cached as aliases and negative aliases. No model call sits in the scan path. Only exact matching is safe unattended (false links 3.3% exact, 40% normalised, 89% fuzzy in a small sample). Applicability is stored per source and never merged; precedence is distro tracker, vendor CSAF or MSRC, GHSA, CNA range.

## 4. Check content model

Language choice: version applicability is signed data rows with per-scheme comparators. Preconditions and mitigations are CEL expressions over a published, typed fact schema, evaluated with three values (true, false, unknown). Reasons: CEL is not Turing complete and is mutation free, so machine-authored content cannot run code on the scanner; imperative check languages (NASL, Nuclei code and JavaScript protocols) have a record of scanner-side code execution [N16; U17]. CEL macros can be exponential, so authoring enforces a cost budget [N16]; the tri-state wrapper is ours [INFERENCE]. Export: OVAL 5.12 where a live test exists (Cisco; at most 46.1% of six-vendor predicates, since EOS, FortiOS and NetScaler have no schema [G1; U12]).

Sketch for CVE-2023-20198 (Cisco IOS XE web UI). The precondition and check command are quoted from Cisco's CSAF note [N11; U4]; NVD has no node for the feature [N02].

```yaml
id: VX-CVE-2023-20198            # internal ID
aliases: [CVE-2023-20198, cisco-sa-iosxe-webui-privesc-j22SaA4z]
applicability:                   # one statement per source, never merged
  - source: {kind: vendor_csaf, url: U4, revision: "<csaf tracking.version>"}
    product: cisco.ios_xe        # registry key, not a CPE
    comparator: cisco.iosxe.release
    affected: "<enumerated releases and first-fixed table from the advisory>"
  - source: {kind: cve_record, cna: cisco}
    affected: "<CNA versions[]>"
facts:
  - {type: ios.running_config, via: [ssh, netconf, config_import],
     privilege: "show running-config view full", need: complete}
  - {type: net.http.tech, via: [probe], optional: true}
exposure:                        # unknown if the fact is absent or incomplete
  stated: conditional            # conditional | unconditional_stated | silent
  expr: cfg.lines.exists(l, l.matches('^ip http (secure-)?server$'))
  remote_positive: http.tech.exists(t, t.id == 'cisco.iosxe.webui')  # can only raise to true
  absent_means: {lookup: feature_kb/cisco.iosxe.http_server, by: version}
mitigations:
  - id: m1
    effect: removes_exposure
    expr: >
      (!cfg.has('^ip http server$') || cfg.has('^ip http active-session-modules none$')) &&
      (!cfg.has('^ip http secure-server$') || cfg.has('^ip http secure-active-session-modules none$'))
    note: "[ASSUMPTION] pattern verified for cisco-sa-20190925-httpserv-dos and CIS OVAL
      tests 9144, 9194 (analysis/gap18/data); note 11 elides this advisory's sentence"
verdict:                         # Kleene logic, first match wins
  not_exposed: version && (!exposure || m1)   # reason: configuration_absent | mitigated
  exposed:     version && exposure && !m1     # basis: condition_met
  unknown:     otherwise                      # names the missing fact
  strict_mode: report every version match (PCI style); verdict shown as annotation
evidence: [matched lines with secrets redacted, completeness flag, transport,
           privilege used, fact timestamp, content version]
validation:
  tier: T1b                      # snapshot replay; T1a planned in CML
  fixtures: [S1 feature on, S2 feature off, S3 workaround, S4 fixed build]
  may_suppress: true             # needs T1a or T1b plus human sign-off
provenance:
  spans:
    - quote: "The web UI feature is enabled through the ip http server or ip http secure-server commands."
      where: document.notes[title="Vulnerable Products"]
      command_origin: quoted     # quoted | model_suggested
  authoring: {model_runs: 2, adjudicated: false, judge_family: other, reviewer: "<id>"}
on_advisory_revision: downgrade to unknown until re-derived
```

Verdict semantics. Exposed carries a basis: `condition_met`, `unconditional_stated` (for example the Palo Alto sentinel [N04]) or `no_condition_stated`, which equals an incumbent version-only finding. Not exposed is always displayed. Unknown names the missing fact and the cheapest way to supply it. A finding is never cleared because data is missing, the failure mode Qualys documents when a registry entry becomes unreadable [N09]. Defaults live in a per-feature knowledge base that we own: advisories state the default for only 15.5% of preconditions and a literal check for 14.3% of explicit CVEs [G1].

## 5. Engine, collectors and deployment modes

One evaluation library (comparators plus tri-state CEL) is compiled into scanner, agent and console, so stored facts can be re-evaluated in the customer console when content changes, without a rescan (opt-in; raw configs stay on the scanner by default) [N09, N11, N16]. Collectors are written once in Go behind a transport interface: local, SSH, NETCONF, vendor API, RPC over SMB and WMI, WS-Man, config import [G6].

| Mode | What it yields | Verdicts possible |
|---|---|---|
| Unauthenticated network | Product and version at lower confidence; vantage-point facts (feature endpoint observed) | Exposed (basis remote) or Unknown; never Not exposed [INFERENCE: N16 mode table] |
| Credentialed agentless | Running config, registry, roles, services, packages, effective daemon config | All three |
| Agent (servers) | Same collectors on the local transport, local evaluation | All three |
| Config import and management plane | Device configs supplied as files or read from a manager such as Catalyst Center [U38] | All three for persisted settings; runtime-only conditions stay Unknown [N16] |

Reuse (permissive licences): naabu, ZMap, ZGrab2, Nerva and Recog for discovery; scrapligo, govmomi and x/crypto for device transport; go-msrpc, go-smb2 and go-krb5 for Windows (Kerberos first, signing and sealing, read-only RPC and WMI queries, no remote command execution); cel-go; the Nuclei engine at 3.11 or later for remote probes, in a side process with code, JavaScript, file and workflow protocols disabled [N16, G6; U16]. Build: a generic config tree parser (indented lines, brace or set style, XML, JSON). Batfish is ruled out: its Cisco grammar discards `ip http` lines [G6; U14]. Buy: Nmap OEM (59,980 USD perpetual plus 17,980 USD per year at the small-company tier) [G4; U15]. Avoid: OpenVAS and NASL (GPL), masscan, cnspec (BUSL), ciscoconfparse2 (GPL-3.0), wappalyzergo data, JA4+, Impacket-style exec [N16, G6].

Collector rules: commands and API paths come from a human-approved, signed, read-only allowlist per platform. Each platform ships a tested least-privilege recipe, because a read-only role often cannot read the whole config on IOS, ASA, NetScaler or FortiOS [G6; U13]. Every collector emits a completeness flag; a truncated config turns predicates to unknown, never false. Secrets are redacted in the collector.

The adoption problem. Tenable reports customers run unauthenticated scans 20 times more often than authenticated ones (scan configurations, 2023); no public telemetry exists for network devices [G3; U10]. Predicates need facts those scans do not collect. Responses, in order of leverage:

1. Unknown is the honest output for uncredentialed assets, and each Unknown is a concrete request: "supplying fact X resolves N findings".
2. Remote-positive evidence: 13.9% of KEV-class enabling preconditions are vantage-point observations [G1]. Seeing the web UI or VPN portal upgrades a finding to Exposed without credentials (it proves reachability from the scanner's vantage only).
3. Three credential-light paths: config import from files or a management plane; a certificate-authenticated on-demand helper in the style of Rapid7's Scan Assistant [G6; U39]; the agent. Vault support starts with CyberArk and HashiCorp [G3].
4. Overlay mode: import a customer's existing scan export (reading Tenable scan data is a named DISA transition requirement [G3]) and attach verdicts to those findings. Imported incumbent data never enters authoring [N14].

## 6. AI authoring pipeline

Central, deterministic orchestration; model output is untrusted input to the same gates as human content [N12, N13].

1. Intake: cvelistV5 mirror, vendor feeds, KEV, SSVC, EPSS; content-hash diffs per field, not timestamps [N01].
2. Evidence fetch: per-vendor adapters plus a rendering fetcher (44% of sampled CVEs had no vendor text over plain HTTP [G1]).
3. Extraction: tool-less reader, mid-tier model, two runs, output constrained to the fact catalogue, mandatory quoted span, quoted and model-suggested commands kept apart; adjudicate the 14 to 20% that differ [G1].
4. Deterministic gates: verbatim span check, type check against the fact schema, allowlist check, CEL cost budget, similarity screen against excluded corpora.
5. Fixtures and validation: the agent emits predicate, toggle script and expected-verdict table together; live differential or snapshot replay (tiers below), with a backport-patched twin for every package-based check [G2].
6. Judge from a different model family, plus replay over the stored fact corpus. A judge alone is weak (AUROC 0.75 in AWS RuleForge) [N13].
7. Human approval, signing with keys agents cannot reach, ring release.

| Tier | Meaning | May produce Not exposed |
|---|---|---|
| T0 | Generated from structured vendor or distro data; cross-feed differential passed | n/a (version rows) |
| T1a | Live differential on a legally runnable target, states S1 to S5 | Yes, after human sign-off |
| T1b | Replay against recorded fact snapshots with provenance | Yes, after human sign-off |
| T2 | Advisory-derived, human reviewed, no fixture | No by default; customer policy may opt in |
| T3 | Advisory-derived, unreviewed | No; may only add detail [G2] |

Auto-release: T0 rows, and additive predicates (able only to move Unknown to Exposed) when every command is quoted and allowlisted, both runs agree, the cross-family judge agrees and replay passes. Anything able to say Not exposed needs a human until measured field error justifies change [INFERENCE: Tenable's allowlist rule [U8] plus the wrong-observable rate in G1].

Hostile input: 1.9% of 47,285 GitHub PoC repositories showed malicious indicators [N13]. Hence tool-less readers, no-egress disposable sandboxes, no expression evaluation over target data and a clean-room source allowlist. Fact differentials sufficed in the hands-on lab, so the pipeline needs no exploit development [G2].

Provider dependency: per-token APIs, two providers qualified. Anthropic's Cyber Verification Program puts detection engineering in Defense Access, is internal-use by default, and requires separate approval per customer-facing product plus data retention [N13; U31]. Whether a central pipeline feeding a commercial feed counts as internal use is unconfirmed.

Cost per CVE: extraction about 0.06 USD per advisory (measured [G1]); enrichment 0.33 to 1.34 USD at the NIST token count [N13]; lab machine cost under about 1 USD per fixture run [SPECULATION in G2]. Human review, assumed at 20 to 40 minutes per predicate [ASSUMPTION in G4], is the binding cost. Model spend is estimated at 60,000 to 250,000 USD per year, 1 to 4% of the programme [INFERENCE in G4].

## 7. Update and distribution: the call-home answer

Yes, the scanner calls home, but only to pull signed content over outbound HTTPS. The AI researches, builds, validates and signs centrally. The application does not research, run a model or accept inbound pushes. No surveyed product does research at the customer; that design loses on cost, consistency, validation, prompt-injection exposure and air-gap fit [N12, N13; INFERENCE in N12].

- Fetch: a tiny cacheable pointer every 1 to 2 hours with jitter; immutable, content-addressed packs with deltas from at least two origins [N12].
- Two channels: data (version rows, aliases, KEV, EPSS, revocations; several releases a day) and logic (predicates, probe templates, allowlists, privilege recipes; staged).
- Signing: detached signature over the exact pack bytes, verified before parsing [U20]; TUF-style root, targets, snapshot and timestamp roles with offline threshold root keys for rollback and freeze protection [U19]. CI identity alone is insufficient (the Trivy pipeline itself built a malicious release [U21]), so the logic channel needs a second, human-held approval key [INFERENCE]. The verifier is pinned and tested with negative vectors [N12].
- Rings: lab, early access, general availability. Customer controls per channel: ring, bounded delay, pin, pause [U23]. Revocations of suppressing predicates cannot be paused; they downgrade affected verdicts to Unknown [INFERENCE].
- Engine self-defence: schema and bounds checks, load and self-test in a side process, last known good, automatic revert on crash loops, a safe mode that keeps the update channel alive, per-check minimum engine version; rollback by one command [N12; U18, U22].
- Offline: a signed bundle with the full metadata chain, a customer-hosted mirror, a customer-set staleness policy, a human-readable change log per release [N12, G3].
- Data leaving the customer on the update path: source IP and licence ID (inherent in a pull); engine version, content version, activation result and crash counters (documented, opt-out). No asset data, ever. Opt-in only: hosted console, donation of scrubbed fact snapshots, "request a check" with product identifiers [N12, N14].

## 8. What runs where

- Central service (vendor): feed mirrors, identity registry, AI authoring, lab and snapshot corpus, signing, distribution, coverage status feed.
- Customer console (self-hosted or SaaS tenant): asset identity, verdict and evidence store, optional fact store and re-evaluation, ring and pin policy, vault brokers, RBAC, reports, ticketing, import and export, offline mirror.
- Scanner or agent: discovery, collectors, redaction, fact cache, signature verification, evaluation; sends verdicts with minimal evidence to the console.

## 9. Roadmap, headcount, cost

Envelope from the economics note: about 20 FTE in months 0 to 6, 32 in months 6 to 12, 39 in months 12 to 24 (65 FTE-years); 12M to 16M USD over 24 months, including 0.35M to 1.4M USD per year non-people [ASSUMPTION in G4]. I keep the totals and move about two FTE from feeds and platform into collectors and predicate research in year one [ASSUMPTION]. Five people ship only a data matcher [G4].

Month 0 to 3 gates, before the plan is fixed: reviewer minutes on 50 KEV entries [G4]; a 100-item human-labelled audit of extraction [G1]; replay of Cisco predicates against real device configurations; counsel on CC BY-SA, MSRC terms and appliance EULAs; partner applications (Palo Alto's programme asks for two requesting customers [G2; U36]); a design-partner test of how many in-scope devices can supply configuration by any path. If that number is low, switch to a KEV-first plan [INFERENCE].

| Month | Credible | Not credible |
|---|---|---|
| 6 | Fact schema v1 published; verdict engine; Cisco and Junos collectors with privilege recipes; Linux version layer in the lab with the backport gate; signed pull and offline bundle; first Cisco predicates at T1b; 3 to 5 design partners | GA; Windows agentless at scale; any parity claim |
| 12 | v1 GA for declared scope: Tier 0 for Linux and Windows, seven appliance lines, Windows roles, top Linux daemons, agent, overlay import, open Linux benchmark estate. Roughly 30% of KEV by ID, plus a reviewed remote lane seeded from the 624 KEV entries with MIT Nuclei templates (overlap unmeasured) [G4; U49] | KEV parity; T1a on Palo Alto, Fortinet, F5 or Ivanti without agreements |
| 18 | 80% of applicable KEV with evidence class; enterprise applications by authored checks; top 10 KEV vendor streams (51.4% of KEV); SOC 2 Type 2 | 95% of KEV |
| 24 | 95% of applicable KEV, 24-hour median as a stretch; top 25 vendors; predicate share published per platform | Top 50 vendor streams with predicates |

G4's KEV-first plan reaches 80% at month 9 to 12 and 95% at month 15 to 18. This proposal is about two quarters later on KEV because detection staff build predicates first [ASSUMPTION]. Sustaining the R&D plan needs 13M to 17M USD ARR at a 50% R&D ratio, at list prices of 28 to 37 USD per asset-year [INFERENCE in G4].

## 10. Parity definition and metrics

"100% like other products" is not what other products deliver. Tenable's catalogue references 41.6% of all CVE IDs and about 44% plus or minus 7 of 2026 CVEs on the Nessus sensor; a vendor study found 54.0% of 69,159 CVEs had no signature from Tenable, Qualys or Rapid7; Tenable covered 135 of 150 sampled KEV entries on Nessus; the only controlled study found 34 to 55% authenticated detection per tool; Qualys ties its accuracy figure to support-ticket rates; Tenable's agreement disclaims error-free results [N08, N09, N15; U29, U30, U40, U41].

Parity is therefore declared scope plus published measurement [N15]:

1. KEV coverage of applicable entries, with check type and validation tier per entry (targets in section 9).
2. Time to coverage: under 8 hours for generated OS advisories; median under 24 hours and 90th percentile under 72 hours for in-scope KEV (a stretch: Tenable measured at a 2-day median and 15-day 90th percentile on 2026 KEV [N15]).
3. A public supported-product list with 100% of each vendor's advisories inside the SLA.
4. Precision of at least 98% on a benchmark estate that includes feature-off, workaround and backport states; the open part is published and compared only against open scanners [G2].
5. Field false positives per 10,000 findings.
6. Predicate share: of in-scope CVEs with a vendor-stated condition, the fraction with an evaluated predicate, split by tier. This is the headline metric; no incumbent publishes it [N15].
7. Unknown rate by cause (no credentials, truncated config, missing collector, not observable) [INFERENCE: added for this lens].
8. A machine-readable per-CVE status: covered, inventory only, not detectable, not applicable.

No head-to-head numbers against incumbents: their licences bar it [N14, G2].

## 11. Risks, mitigations and non-goals

Technical
- A wrong predicate that says Not exposed is a false negative. Mitigation: asymmetric gating, T1 plus human sign-off, strict mode, visible Not exposed, revocation in hours.
- Collector backlog bounds coverage: 34.2% of KEV-class preconditions need per-product collectors, and a missing fact type needs an engine release [G1, N16]. Mitigation: track the backlog as a metric; start where generic types dominate.
- Advisory volatility: the CVE-2024-3400 precondition changed twice in a week [G1; U33]. Mitigation: revision watchers on vendor feeds; downgrade to Unknown until re-derived.
- Windows transport: NTLM is being disabled, go-msrpc has one maintainer, go-smb2 Kerberos is untagged [G6]. Mitigation: own a fork; prefer the agent on Windows.

Legal
- Appliance EULAs: Palo Alto bars using products or outputs to "validate" a competitive security product; Fortinet, F5 and Ivanti have competitive-use clauses; several bar publishing test results; Cisco's General Terms have neither [G2; U24]. Mitigation: Cisco and free lab forms first, partner agreements, no suppression from unvalidated appliance predicates.
- Data licences (CC BY-SA, MSRC terms, vendor site terms), the incumbent clean-room wall, EU CRA duties (reporting since 2026-09-11, full application 2027-12-11) [N14], and provider programme approval (section 6).

Market
- Fast follow: Tenable already has the Cisco predicate library and an AI pipeline.
- Buyers compare CVE counts and KEV coverage, where this plan trails for 18 months.
- PCI practice requires flagging even with a mitigating configuration [N11; U50]; hence strict mode.

Not building: DAST; cloud posture; OT active probing; mobile; SaaS; an AD exposure product; CIS-certified compliance content in v1; any model or research on the scanner; exploit or destructive checks; the WordPress and hobby PHP long tail; an own OS fingerprint database; a PCI ASV service; a DoD ACAS bid; fuzzy name matching in the scan path.

## 12. Weakest points of this proposal

1. The measured base rate is about 19% (15% strict). For four findings in five the verdict equals an incumbent's version-only result. The proposal bets a company on precision for the remaining fifth.
2. The extraction numbers were labelled, gold-scored and judged by models of one family; no predicate was tested on a real device; the Cisco corpus has been public since 2018 to 2020 and is an upper bound [G1].
3. No data says customers will supply device configuration. If they do not, the product mostly prints Unknown. The import and helper paths are untested ideas.
4. About 30% of KEV at month 12 is a hard sale against incumbent coverage measured at 92% (Tenable sample) and claimed at 98.7 to 99% (Qualys) [N15]. The remote lane and overlay mode soften it; neither is measured.
5. Value concentrates on the vendors whose EULAs block lab validation. Without agreements, Palo Alto and Fortinet predicates stay at T2 and cannot say Not exposed by default, which removes the third state exactly where it sells best.
6. Headcount, timeline, review minutes and per-collector effort are assumptions or speculation in the source notes. A review time near 8 hours per check moves every date by two quarters or more [G4].
7. The fact model is a moat only if it is published and adopted, and publishing it hands incumbents the specification.

## URL references

U1=https://github.com/CVEProject/cvelistV5
U2=https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json
U3=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
U4=https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z/csaf/cisco-sa-iosxe-webui-privesc-j22SaA4z.json
U5=https://docs.rapid7.com/insightvm/nemesiis/
U6=https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
U7=https://www.tenable.com/plugins/nessus/344378
U8=https://docs.tenable.com/quick-reference/ai-machine-learning/Content/how-tenable-research-uses-ai.htm
U9=https://docs.qualys.com/en/vm/latest/tips/vm_scan_template.htm
U10=https://tenable.com/blog/maximize-your-vulnerability-scan-value-with-authenticated-scanning
U11=https://github.com/CISecurity/OVALRepo
U12=https://github.com/OVAL-Community/OVAL
U13=https://www.cisco.com/c/en/us/support/docs/routers/asr-1000-series-aggregation-services-routers/212149-Configure-IOS-XE-to-display-full-show-ru.html
U14=https://github.com/batfish/batfish
U15=https://nmap.org/oem/
U16=https://github.com/oiweiwei/go-msrpc
U17=https://github.com/google/cel-spec/blob/master/README.md
U18=https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf
U19=https://theupdateframework.github.io/specification/latest/
U20=https://www.wiz.io/blog/nuclei-signature-verification-bypass
U21=https://api.osv.dev/v1/vulns/GHSA-69fq-xp46-6x23
U22=https://docs.tenable.com/release-notes/Content/nessus-agent/2025.htm
U23=https://developer.crowdstrike.com/cac/terraform/provider/content-update-policy/resources/content-update-policy/
U24=https://www.paloaltonetworks.com/content/dam/pan/en_US/assets/pdf/legal/palo-alto-networks-end-user-license-agreement-eula.pdf
U25=https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/LICENSE
U26=https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-(12.2025)-CLICK.pdf
U27=https://api.msrc.microsoft.com/cvrf/v3.0/updates
U28=https://access.redhat.com/security/oval-v2-deprecation-announcement
U29=https://www.tenable.com/plugins
U30=https://www.cogent.com/blog/2026-q2-detection-gap-report-findings
U31=https://support.claude.com/en/articles/14604842-cyber-verification-program
U33=https://cveawg.mitre.org/api/cve/CVE-2024-3400
U34=https://www.infosecmatter.com/nessus-plugin-library/?id=137182
U36=https://www.paloaltonetworks.com/content/dam/pan/en_US/assets/pdf/program-guide-technology-partner-program.pdf
U38=https://developer.cisco.com/docs/dna-center/download-unmasked-raw-device-configuration-as-zip
U39=https://docs.rapid7.com/insightvm/scan-assistant/
U40=https://www.diva-portal.org/smash/get/diva2:545791/FULLTEXT01.pdf
U41=https://www.qualys.com/scanning-accuracy
U44=https://raw.githubusercontent.com/CVEProject/cve-website/main/src/views/Legal/TermsOfUse.vue
U46=https://www.tenable.com/legal
U49=https://github.com/projectdiscovery/nuclei-templates
U50=https://www.tenable.com/plugins/nessus/60020
