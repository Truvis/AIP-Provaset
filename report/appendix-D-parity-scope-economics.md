# Appendix D: Parity, scope, validation lab and economics

As of 2026-12-24 (UTC) unless a row is dated. [VERIFIED: url] was fetched during the study; [INFERENCE], [ASSUMPTION] and [SPECULATION] are carried from notes 08, 14, 15 and gap-02 to gap-05. Three items rest on reconciliation entries in other notes: the 125,289 denominator in D.1 (notes 04 and 11), the cross-vendor reading on AI-authored configuration checks (note 09), and the "not re-queried" caveat on Nessus plugin counts (note 16). Research, not legal advice.

## D.1 What incumbents cover, and what parity can mean

| Measure | Value | Evidence |
| --- | --- | --- |
| Tenable CVE IDs, all sensors | 180,672 of 434,144 published (41.6%); the Nessus feed includes 62,056 one-per-CVE "unpatched" plugins | [VERIFIED: https://www.tenable.com/plugins] for the counter; the share is arithmetic and the counter may include rejected IDs [INFERENCE]; the 62,056 count is from https://www.tenable.com/plugins/api/v1/search |
| Tenable, CVEs published Jan to Nov 2026 (sample of 240) | Any sensor about 50% plus or minus 7; Nessus sensor 43.9% plus or minus 6.7. Nessus hits of 30 per class: kernel 30, commercial vendors 25, open source 10, IoT 6, WordPress 0 | [VERIFIED: https://www.tenable.com/plugins/api/v1/search] |
| Tenable, CISA KEV | 138 of 150 sampled (92%); 63 of those lack a remotely usable check. For 53 covered 2026 entries, first plugin a median 2 days after CVE publication, 90th percentile 15 | [VERIFIED: https://www.tenable.com/plugins/api/v1/search] |
| Nessus plugin mix | 93.1% typed local (353,444 of 379,495); 74.4% carry the attribute `generated_plugin: current`; 4,902 gated behind paranoid mode | [VERIFIED: https://www.tenable.com/plugins/api/v1/search; counts not re-queried in reconciliation]. Reading the attribute as "machine-generated" is [INFERENCE]: Tenable does not document it |
| Qualys (vendor claim, September 2024) | 103,521 CVEs; 1,166 of 1,181 KEV entries (98.7%) | [VERIFIED as vendor claim: https://cdn2.qualys.com/docs/mktg/2024/qsc/americas/qualys-threat-research-unit-the-tru-power-behind-qualys-solutions-sandeep-potdar.pdf] |
| Rapid7 | No published count; 262 to 266 products with recurring coverage | [VERIFIED: https://docs.rapid7.com/insightvm/recurring-vulnerability-coverage/] |
| Nuclei templates | 5,122 CVEs (1.2% of published); 624 of 1,867 KEV entries (33.4%) | [VERIFIED: https://github.com/projectdiscovery/nuclei-templates] |
| No signature from Tenable, Qualys or Rapid7 (vendor claim) | 54.0% of 69,159 CVEs published Jan 2025 to Apr 2026 | [VERIFIED as vendor claim: https://www.cogent.com/blog/2026-q2-detection-gap-report-findings] |

**Why 100% is unattainable.**

- Coverage. Hosted-only services leave nothing to scan, and mobile and consumer firmware, code-path-dependent library flaws and vendored components cannot be assessed reliably [INFERENCE]. 15,861 of 26,658 first-listed vendor and product pairs had exactly one CVE in 2026; pairs are free-text strings, not normalised products [VERIFIED: https://github.com/CVEProject/cvelistV5].
- Inputs. A `configurations` field is on 1,214 of 125,289 records published in 2026 (1.0%) [VERIFIED: https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main]; NVD CPE data on 38.9% of non-rejected records published in 2026 [VERIFIED: https://services.nvd.nist.gov/rest/json/cves/2.0]. Only 48.2% of 2026 records have an applicability source independent of the CNA record [VERIFIED: https://storage.googleapis.com/osv-vulnerabilities/all.zip]; about 65% to 75% of volume links to installed software without a human [INFERENCE].
- Correctness. In one 2026 study of 52,895 Docker Hub repositories, all three container scanners flagged only 2.7% of the (vulnerability, package) groups; the paper describes no alias normalisation, so part of the disagreement is identifier mismatch [VERIFIED: https://arxiv.org/abs/2608.02669]. Tenable's contract "does not guarantee that the results of the Products will be error-free" [VERIFIED: https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-(12.2025)-CLICK.pdf].

**Parity definition.** Targets are a proposal [INFERENCE]; evidence sources the reference point. CVE count is not a target.

| Metric and target | Reference point | Evidence |
| --- | --- | --- |
| KEV coverage: at least 95% of entries on scannable platforms, check type published | Tenable 92% (sample of 150), Qualys 98.7% (vendor claim, September 2024), Nuclei 33.4% | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] for the catalogue; Tenable from https://www.tenable.com/plugins/api/v1/search; Nuclei from https://github.com/projectdiscovery/nuclei-templates; the Qualys figure is a vendor claim (see table above) |
| Time to coverage: median under 24 hours, 90th percentile under 72, from KEV listing or advisory | Tenable states a target of 24 to 72 hours for KEV (a target, not an SLA); the study measured a 2-day median from CVE publication on 53 covered 2026 KEV entries, so this is a stretch | [VERIFIED: https://docs.tenable.com/pdfs/tenable-vulnerability-coverage-timelines.pdf] for the target; measured lag from https://www.tenable.com/plugins/api/v1/search (small sample) |
| Declared scope: public product list, every advisory of a listed vendor inside the SLA | Top 10 KEV vendors hold 51.4% of KEV, top 50 hold 76.0% | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Benchmark accuracy: at least 98% precision, recall no worse than the incumbent, on patched, backported, feature-off and custom-path hosts | No public benchmark of this kind was found; Google's security-testbeds has safe twins for some web applications only | [INFERENCE] |
| Predicate share: conditional-CVE checks that evaluate the condition | No incumbent publishes it. Among the vendors reviewed, Tenable is the only one found documenting AI-written configuration checks; none publishes accuracy | [VERIFIED: https://docs.tenable.com/quick-reference/ai-machine-learning/Content/how-tenable-research-uses-ai.htm] for Tenable's statement; the cross-vendor comparison is from note 09 [INFERENCE] |
| Published field false positives per 10,000 findings, and a per-CVE status (covered, inventory-only, not detectable, not applicable) | Vendor accuracy claims are per scan (Tenable: ".32 defects per 1 million scans", vendor claim, no method published). No incumbent per-CVE non-coverage status is recorded in the notes | [INFERENCE] for the per-scan reading; [ASSUMPTION] for the absence of a status feed: the notes did not search for one, and they do record a public Tenable pipeline page for upcoming plugins and a Qualys detection pipeline page (the Qualys page was not fetched) |

## D.2 Target class map

KEV shares (catalogVersion 2026.12.23: 1,867 entries, 383 added in 2026) come from an approximate rule-based classifier over free-text vendor and product fields; two known misfilings move shares by at most 0.3 points, and the enterprise class is a ceiling because whole vendors default to it. The v1 calls are the study's recommendation [INFERENCE].

| Class | KEV share; share of 2026 additions | v1 call and scan path | Evidence |
| --- | --- | --- | --- |
| Enterprise applications and middleware | 26.4%; 36.3% | IN, by KEV order: Exchange, WebLogic, Zimbra, SharePoint, ColdFusion, Confluence, Jira, Tomcat; credentialed file, registry and JAR versions. SAP out | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| General-purpose OS | 15.0%; 8.4% | IN: generated package and patch checks | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Client applications and browsers | 13.8%; 6.0% | IN | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Network and security appliances | 13.3%; 17.2% | IN: version plus configuration over SSH, SNMP, API | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Firmware, SOHO routers, cameras, NAS | 7.2%; 2.9% | Partial: unauthenticated fingerprint and version for D-Link, Zyxel, QNAP, NETGEAR; end-of-life flag | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Runtimes, libraries, frameworks | 5.1%; 4.4% | IN: filesystem component inventory (JAR, WAR, EAR) | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Mobile | 4.4%; 1.6% | OUT; later through MDM inventory | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Apple multi-OS | 3.9%; 2.6% | 69 of 73 entries reachable by credentialed macOS scan | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Web applications and CMS | 2.9%; 6.0% | IN: fingerprint plus version; DAST out | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Containers, CI/CD, developer tooling | 2.0%; 4.4% | IN, thin: pinned open-source image scanner plus cluster-version check | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Hypervisors | 1.9%; 2.1% | IN: ESXi and vCenter by API, Hyper-V by reuse | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| OT and ICS | 1.2%; 1.8% | OUT; optional CISA ICS CSAF match on imported inventories | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| AI and ML serving stacks | 1.0%; 4.4% | IN: fingerprint plus version | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Databases | 0.9%; 0.5% | IN as patch level through host credentials; login audits out | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| Active Directory and identity | 0.5%; 0.5% | OUT; optional LDAP check pack | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |
| SaaS and cloud control plane | 0.5%; 0.8% | OUT: nothing to scan; cloud APIs for asset discovery only | [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json] |

OS, client applications and appliances together hold 42.1% of KEV and 31.6% of 2026 additions. Only mobile plus SaaS (4.9%) has no scan path [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json].

Recommended v1: "infrastructure scanner plus server-side enterprise applications", with published exclusions. No incumbent covers everything in one product: Tenable uses six sensors and separate OT, identity, cloud and web products [INFERENCE].

Scope risk: a 2023 Tenable blog says hosted customers "run unauthenticated scans 20 times more than authenticated ones", a vendor statement about scan configurations, not assets, with no period or sample size [VERIFIED: https://www.tenable.com/blog/maximize-your-vulnerability-scan-value-with-authenticated-scanning]. Results need a "precondition unknown: no credentialed data" state [INFERENCE].

## D.3 Feature parity beyond detection content, and market gates

Minimum bars are for a first enterprise sale [INFERENCE].

| Function | Minimum bar, then incumbent evidence | Evidence |
| --- | --- | --- |
| Asset identity | Persistent identifier with documented attribute priority. Tenable Security Center matches on Tenable UUID, BIOS UUID, MAC, NetBIOS, FQDN, then IP | [VERIFIED: https://docs.tenable.com/security-center/Content/asset-tracking.htm] |
| Engines and agents | Two distributed engines plus an agent. Security Center scan zones map IP ranges to scanners | [VERIFIED: https://docs.tenable.com/security-center/Content/ScanZones.htm] |
| Vault integration | CyberArk and HashiCorp Vault. Tenable lists 15 vault products (16 if CyberArk Secrets Manager is counted separately) | [VERIFIED: https://docs.tenable.com/Integrations.htm] |
| Scoring | Priority score exposing KEV and EPSS. Tenable offers VPR with CVSS fallback | [VERIFIED: https://docs.tenable.com/vulnerability-management/Content/Explore/Findings/RiskMetrics.htm] |
| Ticketing | ServiceNow and Jira with closure on rescan. Rapid7 has Remediation Projects | [VERIFIED: https://docs.rapid7.com/insightvm/servicenow/] |
| API | REST API. DISA's 2026 requirement sheet asks for "an open API and SDK" | [VERIFIED: https://sam.gov/api/prod/opps/v2/opportunities/9bae00307cd548f988deef680834b959] |
| RBAC and SSO | RBAC with SAML. Security Center has eight system roles and hard organisation boundaries | [VERIFIED: https://docs.tenable.com/security-center/Content/UserRoles.htm] |
| Deployment models | SaaS and on-premises consoles with offline signed content. Security Center runs air-gapped | [VERIFIED: https://docs.tenable.com/pdfs/FedRAMP/FedRAMP_Product_Offering.pdf] |
| Reporting | PDF plus CSV, XML and JSON export. Rapid7 lists nine XML-based formats and PCI templates | [VERIFIED: https://docs.rapid7.com/insightvm/working-with-report-formats/] |
| Compliance content | Regulated segments only. Tenable ships 1,800 audits for 658 benchmarks, CIS certified | [VERIFIED: https://www.tenable.com/audits; certification listing at https://www.cisecurity.org/partner/tenable] |

| Gate | Needed when | Cost and time | Evidence |
| --- | --- | --- | --- |
| FedRAMP 20x | SaaS console for US agencies; self-hosted stays on Rev5 | FedRAMP's estimates: Class A under 10,000 USD and 2 months given SOC 2 Type 2; Class B about 100,000, 3 to 6 months; Class C about 200,000, 6 to 12 months | [VERIFIED: https://www.fedramp.gov/20x/] |
| PCI ASV | Only to sell external scan attestation | 16,500 USD initial test, 16,500 annual requalification, 1,500 training per employee | [VERIFIED: https://www.pcisecuritystandards.org/program_training_and_qualification/fees/] |
| CIS Benchmarks Certification | To ship any CIS content; needs Product Vendor membership | Price not public | [VERIFIED: https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor] |
| DoD ACAS | One enterprise programme on Tenable products, bought through competed reseller orders | Incumbent orders: 34.93M USD obligated 2020 to 2025, 8.75M for 2026. Successor planned for 2029 to 2033; no solicitation or award found | [VERIFIED: https://api.usaspending.gov/api/v2/awards/CONT_AWD_HC108426F0066_9700_NNG15SC71B_8000/] for the 2026 order; https://api.usaspending.gov/api/v2/awards/CONT_AWD_HC108421F0030_9700_NNG15SC34B_8000/ for the 2020 to 2025 order; https://sam.gov/api/prod/opps/v2/opportunities/9bae00307cd548f988deef680834b959 for the successor notice |

No gate blocks a commercial mid-market launch [INFERENCE].

## D.4 Validation lab

**Buildable freely.**

| Target class | Finding | Evidence |
| --- | --- | --- |
| Linux packages and daemons | Ten fixtures (vulnerable, fixed, setting-toggled, backport-patched) built in 81.1 s from Debian snapshots and official images. Kernel CVEs need VMs [INFERENCE] | [VERIFIED: https://snapshot.debian.org/mr/package/openssh/ and the hands-on build log] |
| Open-source applications | Vulhub (MIT): 335 environments, no patched twins; 76% to 79% of its 364 base Dockerfiles carry the version as a literal string (heuristic count), so a patched twin is mostly a version bump | [VERIFIED: https://github.com/vulhub/vulhub] |
| Windows | 447 pinned Server Core patch levels (bare build tags) in Microsoft's registry; AD and DHCP roles are removed from the container base image, so those fixtures need full VMs [INFERENCE] | [VERIFIED: https://mcr.microsoft.com/v2/windows/servercore/tags/list] |
| Automated rebuild | CVE-GENIE reproduced 428 of 841 open-source CVEs (51%) at 2.77 USD each, vulnerable side only; patched and feature-off twins remain our work | [VERIFIED: https://arxiv.org/pdf/2509.01835v2] |

**Legally constrained: appliances.** The ten vendors below hold 14.6% of KEV and 18.8% of 2026 additions [VERIFIED: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json]. That is a vendor-level count that includes non-appliance products; a keyword estimate for the twelve appliance lines analysed gives 8.4% to 9.0% of KEV and 7.3% to 8.9% of 2026 additions. No public EULA read gives a scanner vendor a clean right to use the virtual appliance to build a competing product and publish results.

| Vendor and document | Blocking clauses | Free lab form | Evidence |
| --- | --- | --- | --- |
| Palo Alto, EULA August 2026 | No use "to design, develop, train, validate" a "competitive security product or service"; no publishing comparison tests | 30-day evaluation, clause still applies | [VERIFIED: https://www.paloaltonetworks.com/content/dam/pan/en_US/assets/pdf/legal/palo-alto-networks-end-user-license-agreement-eula.pdf] |
| Fortinet, EULA September 2026 | No access "to build a competitive product or service"; no disclosure of benchmark results | Permanent evaluation VM, one per account | [VERIFIED: https://www.fortinet.com/content/dam/fortinet/assets/legal/EULA.pdf] |
| F5, Platform Terms July 2026 | No "competitive analysis" or competing development; no vulnerability probing or scanning | 30-day trial | [VERIFIED: https://www.f5.com/pdf/customer-support/end-user-license-agreement.pdf] |
| Ivanti, EULA 03.26 | No "competitor of Ivanti" may be allowed to use or view it (narrower than the three above: it does not by its words bar the licensee's own development); no benchmarking for publication without consent | 45-day trial (default trial period) | [VERIFIED: https://www.ivanti.com/company/legal/eula] |
| NetScaler, End User Agreement 2.7 | No "competitive benchmarking or analysis, unless permitted under applicable law" | VPX Express, 20 Mbps | [VERIFIED: https://www.cloud.com/content/dam/cloud/documents/legal/end-user-agreement.pdf] |
| SonicWall, agreement Rev. 2026.10.02 | Vulnerability scanning needs written authorisation; results are confidential | Not verified | [VERIFIED: agreement PDF linked from https://www.sonicwall.com/legal/end-user-product-agreements/general-commercial-agreement] |
| Juniper, EULA "May 2016 Release" | Benchmark results are Confidential Information | vJunos, lab only, bare metal | [VERIFIED: https://www.juniper.net/support/eula/eula-en.html] |
| Arista, EULA July 2025 | No disclosure of benchmarks or comparisons | cEOS-lab, vEOS-lab | [VERIFIED: https://www.arista.com/assets/data/pdf/software-agreement/EndUserLicenseAgreement.pdf] |
| Check Point, EULA November 2026 | No product "containing any concepts or ideas contained in the Products" unless independently developed | 30-day trial | [VERIFIED: https://www.checkpoint.com/legal/eula/] |
| Cisco, General Terms September 2025 | Neither kind found | 60-day trial; CML-Free, ASAv only | [VERIFIED: https://www.cisco.com/c/dam/en_us/about/doing_business/legal/Cisco_General_Terms.pdf] |

Reading [INFERENCE]: collecting version and configuration from a licensed appliance is ordinary product use. The competitive clauses (Palo Alto, Fortinet, F5, Ivanti) are the real risk, and results clauses bar publishing per-appliance accuracy for seven vendors. Start with Cisco; technology-partner agreements are the likely route elsewhere. Until then, edge-device checks ship as advisory-derived and human-reviewed. Tenable, Qualys and Rapid7 agreements bar competitive analysis, so the publishable comparison is against open scanners.

**Cost.** Automation exists for nine of twelve appliance lines [VERIFIED: https://github.com/srl-labs/containerlab]. A nightly run of about 2,000 fixtures costs 10 to 25 USD [SPECULATION]. Each appliance line takes 2 to 4 engineer-weeks plus licence fees to onboard, so a validated appliance predicate costs hundreds to low thousands of USD in year one against tens for Linux [SPECULATION].

## D.5 Economics

**Incumbent scale, fiscal 2025 filings.** Shares and per-head figures are arithmetic.

| Company | Revenue; R&D expense (share) | Employees at 2025-12-31; R&D staff | R&D expense per R&D employee | Evidence |
| --- | --- | --- | --- | --- |
| Tenable | 999.4M USD; 223.7M (22.4%) | 1,995; not disclosed | n/a | [VERIFIED: https://data.sec.gov/api/xbrl/companyfacts/CIK0001660280.json; headcount from the 10-K, https://www.sec.gov/Archives/edgar/data/1660280/000166028026000005/tenb-20251231.htm] |
| Qualys | 669.1M USD; 117.3M (17.5%) | 2,625; 1,262 | About 93,000 USD (77,000 without stock compensation) | [VERIFIED: https://data.sec.gov/api/xbrl/companyfacts/CIK0001107843.json; headcount from the 10-K, https://www.sec.gov/Archives/edgar/data/1107843/000110784326000008/qlys-20251231.htm] |
| Rapid7 | 859.8M USD; 190.7M (22.2%) | 2,613; 888 | About 215,000 USD (170,000 without stock compensation) | [VERIFIED: https://data.sec.gov/api/xbrl/companyfacts/CIK0001560327.json; headcount from the 10-K, https://www.sec.gov/Archives/edgar/data/1560327/000156032726000008/rp-20251231.htm] |

Detection research is a minority: Qualys claims "120+" researchers (vendor claim), about 9.5% of its R&D staff [INFERENCE].

**Build estimate.** Every row is an estimate from note gap-04; no external source can confirm the staffing, cost or revenue rows.

| Item | Estimate | Tag and source |
| --- | --- | --- |
| Tier 0 data layer | 4 to 8 engineer-years, then 2 to 3 engineers; Windows part extrapolated | [INFERENCE] from open-source code size and history (gap-04, finding 2) |
| Staffing | About 20 FTE to month 6, 32 to month 12, 39 to month 24 | [ASSUMPTION] judgement (gap-04, finding 4) |
| Cost to month 24 | 65 FTE-years: 11M to 14M USD people plus 1M to 2M non-people, so 12M to 16M | [ASSUMPTION] arithmetic on the staffing assumption and filed cost-per-head ratios (gap-04, finding 4) |
| LLM spend at 760 CVEs per day | 60,000 to 250,000 USD per year, 1% to 4% of the programme | [INFERENCE] arithmetic on verified list prices; token counts are assumed (gap-04, finding 3) |
| Human review, steady state | 4 to 6 detection engineers, assuming 1 to 3 hours per KEV-class check | [ASSUMPTION] (gap-04, finding 3) |
| Revenue to sustain it | 30M to 38M USD recurring at a 22% R&D ratio; 13M to 17M at 50% | [ASSUMPTION] arithmetic on the staffing assumption and an assumed R&D ratio (gap-04, finding 7) |

Reviewer time, not model spend, is the constraint, and no vendor publishes review minutes per check [INFERENCE]. Five people can ship Tier 0 [INFERENCE from open-source team sizes]; KEV credibility with predicates takes 30 to 40 [ASSUMPTION: follows from the staffing judgement]. Buying is possible: Intruder's Pro, Enterprise and Vanguard plans are "Built upon Tenable Nessus" [VERIFIED: https://help.intruder.io/en/articles/2390040-what-scanning-engine-does-intruder-use].

**Timeline milestones** (forecast).

| Phase (months) | Deliverable and gate | Tag and source |
| --- | --- | --- |
| Tier 0 (3 to 9) | Linux distributions, ecosystems, Windows KBs; covers 34.1% of KEV (637 of 1,867 by a keyword heuristic) | [INFERENCE] (gap-04, finding 5) |
| KEV backlog (6 to 15) | 1,164 to 1,183 authored checks, depending on the mobile exclusion rule, seeded from 624 MIT-licensed Nuclei templates | [INFERENCE] (gap-04, finding 5) |
| KEV weekly flow (from 9) | About 5 authored checks per week at the 2026 average of 7.5 additions, with bursts of up to 37 additions in a week; 24-hour median | [INFERENCE] (gap-04, finding 5) |
| Vendor streams with predicates (9 to 24) | Top 10 KEV vendors by month 15, top 50 by month 24 | [SPECULATION] (gap-04, finding 5) |

First useful coverage lands at month 9 to 12 with about 30 people, KEV credibility at month 15 to 18, top-50 vendor parity at month 24. Dates slip two quarters or more if review takes 8 hours per check [INFERENCE: an unverifiable forecast that follows from the staffing and review-time assumptions].

## D.6 Licence matrix

| Content class | Green (use with notice) | Amber (needs care or review) | Red (exclude) | Evidence |
| --- | --- | --- | --- | --- |
| Identifiers, taxonomy, scoring | CVE List, NVD and CPE, CVSS, CWE, CAPEC, ATT&CK, OVAL language and CIS OVALRepo | EPSS (no licence text) | None | [VERIFIED: https://raw.githubusercontent.com/CVEProject/cve-website/main/src/views/Legal/TermsOfUse.vue for CVE; terms pages for the other sources are listed in note 14, section 2.1] |
| Aggregates | CISA KEV and Vulnrichment (CC0), GitHub advisories (CC BY 4.0) | OSV (per-source; exclude Chainguard and Wolfi), EUVD | GitLab full advisory database | [VERIFIED: https://google.github.io/osv.dev/data/ for OSV; other sources per note 14, section 2.2] |
| Linux distributions | Red Hat, SUSE (CC BY 4.0), AlmaLinux, Rocky, Azure Linux | Ubuntu and Alpine (CC BY-SA 4.0), Debian tracker (licence unstated), Oracle Linux, Amazon Linux | None | [VERIFIED: https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/LICENSE for Ubuntu; other sources per note 14, section 2.3] |
| Vendor advisories and APIs | Vendor CVE records, under CVE terms | Microsoft MSRC, Cisco (openVuln API "open to registered Cisco customers and partners"), Siemens (AI text-mining reserved), Palo Alto, Apple, Fortinet, Broadcom, Oracle: facts and links, no advisory text | None | [VERIFIED: https://raw.githubusercontent.com/CiscoPSIRT/openVulnAPI/master/README.md for the Cisco quote; other vendors per note 14, section 2.4]. Fortinet, Broadcom and Oracle terms could not be established; no reuse grant is assumed [ASSUMPTION] |
| Commercial scanner content | None | None | Tenable plugins, audits and site content; Qualys KnowledgeBase; Rapid7 checks; Greenbone enterprise and community feeds (GPLv2-family tests; community feed database under ODbL 1.0) | [VERIFIED: https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-(12.2025)-CLICK.pdf for Tenable; other vendors per note 14, section 2.5] |
| Open detection and exploit corpora | Nuclei templates (MIT), Metasploit BSD parts, Vulhub (MIT) | Trivy DB and Grype DB data (per upstream) | Exploit-DB (GPLv2), Wazuh rules (GPL), Nmap data without an OEM licence | [VERIFIED: https://nmap.org/npsl/ for Nmap; other sources per note 14, sections 2.6 and 6] |
| Compliance content | ComplianceAsCode (BSD-3-Clause) | DISA STIG (empty terms notice); CIS with paid membership | CIS Benchmarks without membership | [VERIFIED: https://www.cisecurity.org/terms-of-use-for-non-member-cis-products for CIS; other sources per note 14, section 2.8] |

**Items for counsel.**

1. Whether merging CC BY-SA 4.0 data (Ubuntu, Alpine) into a signed proprietary database makes it Adapted Material; whether separate files avoid that.
2. Whether Microsoft's API terms reach the keyless MSRC endpoints.
3. Whether a scanner is a "competitive security product" under the Palo Alto, Fortinet and F5 clauses; what partner agreements grant.
4. Tenable's site terms bar "data mining, robots, or similar data gathering" [VERIFIED: https://www.tenable.com/legal]: may the measurements taken with the study's scripted queries be kept or repeated? One verification pass alone ran roughly 1,200 queries, and the coverage sampling in D.1 added several hundred lookups.
5. AI authoring: Siemens' text-mining reservation; GPL checks re-implemented from human notes; purely AI-generated checks may lack US copyright [VERIFIED: https://www.copyright.gov/ai/Copyright-and-Artificial-Intelligence-Part-2-Copyrightability-Report.pdf].
6. CIS Product Vendor cost; whether its licence allows LLM processing of benchmark text.
7. EU Cyber Resilience Act class (default or Class I); its reporting duty applies since 2026-09-11 [VERIFIED: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847].
8. Export classification if an exploit-validation module ships.
