# 14. Licensing and legal constraints on data sources, detection content and scanning

Research date: 2026-12-24 (UTC). This note is engineering research, not legal advice. Every row marked Amber or Red needs review by counsel before the product depends on it.

## Scope

A licence matrix for every data and content source the product might ingest, redistribute or learn from (commercial redistribution and derivative use), verified against the terms pages where they could be fetched. Then: legal exposure of scanning and exploit-style probes (US, UK, EU), export control, web scraping and EU database right, using an LLM on third-party detection content and what a clean-room policy needs, privacy consequences of a call-home design, and trademark wording. Sources whose terms were ambiguous or unreachable are listed in section 9.

Tag convention: [VERIFIED: url] means fetched in this session and the page says so. Legal conclusions drawn from verified text are tagged [INFERENCE].

## 1. Key findings

1. **The core vulnerability data plane is safe for a commercial product.** CVE (perpetual, royalty-free, sublicensable, derivative works allowed), NVD and CPE (US public domain, notice requested), CWE, CAPEC and ATT&CK (royalty-free for commercial purposes, notice must be reproduced), CISA KEV and Vulnrichment (CC0 1.0), CVSS (free with attribution, must publish score plus vector), GHSA (CC BY 4.0), Red Hat and SUSE (CC BY 4.0). [VERIFIED: per-source URLs in section 2, for example https://raw.githubusercontent.com/CVEProject/cve-website/main/src/views/Legal/TermsOfUse.vue and https://www.cisa.gov/sites/default/files/licenses/kev/license.txt]
2. **Three share-alike or restricted sources can contaminate a compiled proprietary feed.** Ubuntu (USN, OSV, VEX, OVAL) and Alpine secdb are CC BY-SA 4.0. CC BY-SA 4.0 section 4(b) says that if you include "all or a substantial portion of the database contents in a database in which You have Sui Generis Database Rights, then the database ... (but not its individual contents) is Adapted Material", and section 3(b)(3) forbids "Effective Technological Measures" on Adapted Material. [VERIFIED: https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/LICENSE] The Greenbone community feed is ODbL 1.0 with the same copyleft and anti-DRM duties. [VERIFIED: https://www.greenbone.net/en/gcf-odbl-license/] Chainguard data inside OSV is CC BY-NC-ND 4.0 or a commercial-scanner licence that bars use "for the benefit of a Competitor". [VERIFIED: https://www.chainguard.dev/legal/chainguard-license-for-commercial-scanners]
3. **Incumbent detection content is off limits, by contract and by copyright.** Tenable Master Agreement v7 (12.2025) section 4(c) bars reverse engineering, derivative works, use "in order to create competitive analysis or a competitive product or service" and copying "any ideas, features, functions or graphics". [VERIFIED: https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-(12.2025)-CLICK.pdf] Qualys MCSA 3.3 and Rapid7 MSSA (October 2025) carry equivalent clauses; Qualys also classes AI prompts derived from its confidential information as Qualys Confidential Information. [VERIFIED: https://cdn2.qualys.com/docs/mktg/qualys-master-cloud-services-agreement.pdf] [VERIFIED: https://www.rapid7.com/legal/general-terms/]
4. **Greenbone VTs are GPL-2.0 and the feed database is separately protected.** Enterprise feed: "The Feed as a whole must not be provided to third parties, neither modified ... nor unmodified. However, the license for each single Vulnerability Test is the GNU General Public License, Version 2 only". [VERIFIED: https://www.greenbone.net/en/license-information/] An LLM translation of a VT into our check language is very likely a derivative work that must stay GPL. [INFERENCE: translation is modification under copyright law; the FSF FAQ on this could not be fetched]
5. **Vendor advisories are mostly "all rights reserved" with no reuse grant, and TLP is not a licence.** FIRST: "Subject to standard copyright rules, TLP:CLEAR information may be shared without restriction." [VERIFIED: https://www.first.org/tlp/] Siemens is the exception with an explicit commercial grant, but its general terms forbid text and data mining for AI. [VERIFIED: https://www.siemens.com/productcert/terms-of-use] [VERIFIED: https://www.siemens.com/terms_of_use]
6. **CIS Benchmarks cannot be used commercially without paid Product Vendor membership plus certification.** DISA STIG content carries an empty terms-of-use notice. ComplianceAsCode is BSD-3-Clause. [VERIFIED: https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor] [VERIFIED: https://raw.githubusercontent.com/ComplianceAsCode/content/master/LICENSE] (details in 2.8)
7. **A scanner that only detects is outside the Wassenaar-derived "intrusion software" controls.** BIS FAQ 34: "a vulnerability scanner, which just finds vulnerabilities in a system without actually exploiting them and extracting data, would not be captured by the rule." [VERIFIED: https://media.bis.gov/media/documents/cybersecurity-items-ear-faqs-revised-feb-2022-final.pdf] Checks that deliver payloads, evade monitoring or extract data change that analysis.
8. **Authorisation is the whole legal basis of scanning.** No statute in the US, UK or EU gives a tool vendor or its customers a general right to probe third-party systems. Safe-harbour movement is real but partial: DOJ charging policy (US), a proposed but not enacted UK defence, national provisions in Belgium and Portugal. [INFERENCE: from the statutes and policy texts cited in section 4]
9. **The first US appellate ruling on AI training went against a competitor that trained on a rival's editorial content.** Thomson Reuters v. ROSS, Third Circuit, 2026-09-29: not fair use. [VERIFIED as reported by: https://www.ballardspahr.com/insights/alerts-and-articles/2026/10/third-circuit-addresses-fair-use-in-ai-training-but-leaves-generative-ai-questions-unresolved] This is the closest analogue to training or prompting on Tenable plugins.
10. **Purely AI-generated checks may not be protected by copyright in the US.** The Copyright Office's Part 2 report (2025-01-29) concludes: "Copyright does not extend to purely AI-generated material, or material where there is insufficient human control over the expressive elements." [VERIFIED: https://www.copyright.gov/ai/Copyright-and-Artificial-Intelligence-Part-2-Copyrightability-Report.pdf] Our own feed therefore needs contract, signing and trade-secret protection, plus recorded human authorship.
11. **Call-home is a privacy decision, not only an architecture one.** Content pull needs no customer data. Sending inventory and findings upstream makes the vendor a GDPR processor and puts a US federal SaaS inside FedRAMP scope. [INFERENCE: GDPR Article 28 text, see section 7] Tenable, Qualys, Rapid7 and Greenbone each sell an on-premises or air-gapped path. [VERIFIED: https://www.tenable.com/products/enclave-security] [VERIFIED: https://www.qualys.com/private-cloud] [VERIFIED: https://docs.rapid7.com/insightvm/managing-versions-updates-and-licenses/] [VERIFIED: https://docs.greenbone.net/GSM-Manual/gos-24.10/en/managing-gos.html]
12. **"CVE compatible" is no longer a programme.** "The CVE Compatibility Program has been discontinued." [VERIFIED: https://www.cve.org/Resources/Media/Archives/OldWebsite/compatible/requirements.html] NIST's SCAP Validation Program is also concluding. [VERIFIED: https://csrc.nist.gov/projects/scap-validation-program]

## 2. Licence matrix

Columns: R = may we redistribute the data or content inside a paid, proprietary feed; D = may we build derived detection logic from it and ship that. Risk: Green (use with stated notice), Amber (usable with structural care or legal review), Red (do not ingest into authoring or the feed).

General rule applied to the D column: version ranges, fixed builds and configuration preconditions are facts, and US copyright does not extend to "any idea, procedure, process, system, method of operation, concept, principle, or discovery". [VERIFIED: https://www.law.cornell.edu/uscode/text/17/102] Contract terms and the EU database right can still restrict how the facts are obtained. [INFERENCE]

### 2.1 Identifier, taxonomy and scoring standards

| Source | Terms as fetched | R | D | Conditions | Risk |
|---|---|---|---|---|---|
| CVE List (cvelistV5, CVE Services) | "perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute" [VERIFIED: https://raw.githubusercontent.com/CVEProject/cve-website/main/src/views/Legal/TermsOfUse.vue] | Yes | Yes | "reproduce MITRE's copyright designation and this license in any such copy" | Green |
| NVD (API 2.0, feeds) | "All NIST publications are available in the public domain according to Title 17 of the United States Code"; notice "This product uses data from the NVD API but is not endorsed or certified by the NVD."; "If you modify the content accessed through the API, you may not attribute the source as the NVD."; keys "should not be used by, or shared with" others [VERIFIED: nvd.nist.gov single-page app bundle main-EVNIPXUA.js, routes /developers/terms-of-use and /developers/start-here] | Yes | Yes | Display notice; do not label modified data as NVD; one API key per deployment, so do not embed a shared key in scanners | Green |
| CPE Dictionary | "may be used by nongovernmental organizations on a voluntary basis and is not subject to copyright in the United States. Attribution would, however, be appreciated by NIST." [VERIFIED: same bundle, route /products/cpe] | Yes | Yes | Attribution appreciated; "in the United States" leaves non-US status unstated | Green |
| CVSS (FIRST) | FIRST "licenses it to the public freely for use"; membership not required; requires "proper attribution ... that CVSS is owned by FIRST and used by permission" and that anyone publishing CVSS data "provides both the score and the vector string" [VERIFIED: https://www.first.org/cvss/v4.0/specification-document] | Yes | Yes | Attribution line; always ship vector with score | Green |
| EPSS (FIRST, scores by Empirical Security) | "published daily, free of charge, with no registration required"; "Attribution is requested when EPSS data is used in publications or products."; the API "should not be used for bulk downloads" [VERIFIED: https://www.first.org/epss/data] [VERIFIED: https://www.first.org/epss/faq] | Yes (no formal licence text found) | Yes | Attribute; mirror the daily CSV centrally, do not have scanners call the API | Amber (informal terms) |
| CWE | "free to use by any organization or individual for any research, development, and/or commercial purposes"; reproduce copyright designation and licence [VERIFIED: https://cwe.mitre.org/about/termsofuse.html] | Yes | Yes | Notice | Green |
| CAPEC | "non-exclusive, royalty-free license to use ... for research, development, and commercial purposes" [VERIFIED: https://capec.mitre.org/about/termsofuse.html] | Yes | Yes | Notice | Green |
| ATT&CK | Same grant; required line: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." [VERIFIED: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/] | Yes | Yes | Exact notice | Green |
| OVAL language and MITRE-era repository content | "free to use by any organization or individual for any research, development, and/or commercial purposes"; copy must reproduce MITRE's copyright designation and licence [VERIFIED: https://oval.mitre.org/about/termsofuse.html] | Yes | Yes | Notice. CIS-hosted OVALRepo has no LICENSE file at the paths tried | Amber for CIS-era content |

### 2.2 Government and community aggregates

| Source | Terms as fetched | R | D | Conditions | Risk |
|---|---|---|---|---|---|
| CISA KEV | "distributed under the Creative Commons 0 1.0 License"; third-party links keep their own licences; no CISA logo or DHS seal [VERIFIED: https://www.cisa.gov/known-exploited-vulnerabilities-catalog] | Yes | Yes | None | Green |
| CISA Vulnrichment | CC0 1.0 Universal [VERIFIED: https://raw.githubusercontent.com/cisagov/vulnrichment/develop/LICENSE] | Yes | Yes | None | Green |
| GitHub Advisory Database | "licensed under the Creative Commons Attribution 4.0 license. The attribution term may be fulfilled by linking to the GitHub Advisory Database"; contributions CC0; terms version effective 2026-08-27 [VERIFIED: https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features] | Yes | Yes | Link attribution per record or globally | Green |
| OSV.dev aggregate | Per source: CC-BY 4.0 (GHSA, PyPA, Go, OSS-Fuzz, Android, openEuler, Red Hat, SUSE, Julia, PSF, Erlang), CC0 (RustSec, Haskell, OCaml, GSD), MIT (AlmaLinux, Azure Linux, BellSoft, curl, Drupal), Apache-2.0 (Bitnami, R, Malicious Packages, Gradle, Docker Hardened Images, Chromium), BSD (Rocky), CC-BY-SA 4.0 (Ubuntu, Alpine), CC-BY-NC-ND 4.0 or commercial-scanner licence (Chainguard, Wolfi) [VERIFIED: https://google.github.io/osv.dev/data/]. OSV's own conversions: Debian CC-BY 4.0, NVD and CVE CC-BY 4.0, Alpine CC-BY-SA 4.0 [VERIFIED: https://raw.githubusercontent.com/google/osv.dev/master/vulnfeeds/DATA_LICENSE.md] | Per source | Per source | Store licence per record; exclude or isolate SA and NC-ND slices | Amber as a whole |
| EUVD (ENISA) | No EUVD-specific licence found; ENISA site notice: "Reproduction of ENISA material published on this website is authorized, provided the source is acknowledged, unless it is stated otherwise." [VERIFIED: https://www.enisa.europa.eu/about-enisa/legal-notice] | Probably, with acknowledgement | Yes | Acknowledge ENISA; EUVD front end is a script-only app, terms not visible to a fetcher | Amber |
| GitLab Advisory Database | Full database: "GitLab grants you no right to and you expressly agree not to download, copy, or otherwise store in electronic or other form any of the Content." Community edition: "MIT-licensed, time-delayed clone" of advisories "older than 30 days" [VERIFIED: https://gitlab.com/gitlab-org/security-products/gemnasium-db/-/raw/master/LICENSE.md] [VERIFIED: https://gitlab.com/gitlab-org/advisories-community/-/raw/main/README.md] | Community clone only | Community clone only | 30-day delay | Red (full), Green (community) |

### 2.3 Linux distributions

| Source | Terms as fetched | R | D | Risk |
|---|---|---|---|---|
| Red Hat (CSAF, VEX, OVAL, Security Data API) | "licensed under the Creative Commons Attribution 4.0 International License. If you distribute this content or a modified version of it, you must provide attribution to Red Hat and provide a link to the original." [VERIFIED: https://access.redhat.com/security/data] | Yes | Yes | Green |
| SUSE (CSAF, OVAL, OSV) | "The data is available under the Creative Commons license, with attribution, CC-BY-4.0." [VERIFIED: https://www.suse.com/support/security/csaf/] [VERIFIED: https://www.suse.com/support/security/oval/] | Yes | Yes | Green |
| Ubuntu and Canonical (USN JSON, OSV, OpenVEX, OVAL) | CC BY-SA 4.0 for the repository and for the OVAL directory LICENSE file [VERIFIED: https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/README.md] [VERIFIED: https://security-metadata.canonical.com/oval/LICENSE] | Yes, but share-alike | Facts yes; compiled database may be Adapted Material | Amber |
| Alpine secdb | CC BY-SA 4.0 [VERIFIED: https://secdb.alpinelinux.org/license.txt] | Yes, but share-alike | Same as Ubuntu | Amber |
| Debian (security tracker, DSA, OVAL) | Tracker repository has no LICENSE or COPYING file (git tree listing of the shallow clone, 2026-12-24). Debian web pages: new material since 2012-01-25 under "MIT (Expat) License or ... GNU General Public License; either version 2 ... or ... any later version" [VERIFIED: https://www.debian.org/license]. OSV republishes its Debian conversion as CC-BY 4.0 with the caveat that upstream is "subject to the Debian website license" | Likely (MIT option) | Yes | Amber (tracker data licence unstated) |
| Oracle Linux (ELSA, OVAL) | OVAL definitions carry `<rights>Copyright 2007 Oracle, Inc.` and no licence; no terms on the security pages [VERIFIED: https://linux.oracle.com/security/oval/com.oracle.elsa-2007.xml.bz2] [VERIFIED: https://linux.oracle.com/security/] | Unclear | Facts only | Amber |
| Amazon Linux (ALAS) | Footer: "Site terms apply, and downloading this site or portions of it is permitted"; "© 2023, Amazon Web Services, Inc. or its affiliates. All rights reserved." [VERIFIED: https://alas.aws.amazon.com/faqs.html] | Unclear (download allowed, redistribution not stated) | Facts only | Amber |
| AlmaLinux, Rocky, Azure Linux | MIT, BSD, MIT per the OSV source list [VERIFIED: https://google.github.io/osv.dev/data/] | Yes | Yes | Green |

### 2.4 Vendor advisories and APIs

| Source | Terms as fetched | R | D | Risk |
|---|---|---|---|---|
| Microsoft MSRC (CVRF API v3, CSAF) | Swagger `info` has only `title` and `version`, no terms link [VERIFIED: https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json]. CSAF `distribution`: text "Public", TLP WHITE; "as is" disclaimer. Microsoft APIs Terms of Use (last updated October 2025) define "Microsoft APIs" as any machine-accessible API to a Microsoft Offering and prohibit: "Scrape, build databases or otherwise create copies of any data accessed or obtained using the Microsoft APIs, except as necessary to enable an intended usage scenario for your Application" and "Redistribute or resell ... any data obtained using the Microsoft APIs" [VERIFIED: https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use]. Site terms: "Unless otherwise specified, the Services are for your personal and non-commercial use." [VERIFIED: https://www.microsoft.com/en-us/legal/terms-of-use]. Sample code repository is MIT (code only) | Not verbatim | Facts: yes, industry-wide practice | Amber: whether the API terms reach the keyless MSRC API is unclear |
| Cisco (openVuln API, CSAF) | API terms are the Cisco API License v1.2 (last updated 2024-07-04): licence "for the sole purpose of developing, implementing, and distributing software applications that work, communicate, or interact with Cisco products or services"; clients "solely be used for deployments with Cisco products or services"; no use to "substantially replicate and compete with the underlying Cisco product or service"; credentials not shareable [VERIFIED: https://developer.cisco.com/site/license/cisco-api-license]. "The openVuln API is open to registered Cisco customers and partners." [VERIFIED: https://raw.githubusercontent.com/CiscoPSIRT/openVulnAPI/master/README.md]. Advisories: "Copies or summaries of the information contained in this Security Advisory may lack important information or contain factual errors." [VERIFIED: https://www.cisco.com/.well-known/csaf/2026/cisco-sa-iox-xss-lpgkzwtj.json] | Not verbatim | Facts yes; prefer the open CSAF directory over the API | Amber |
| Siemens ProductCERT | "Siemens grants third parties the right to use, redistribute, and modify the Siemens Security Advisories ... This includes permission for commercial use." Conditions: modifications "technically correct" and "in line with Siemens' recommendations"; purpose limited to informing "own organization, its affiliates, or its customers"; mandatory link to the original; revocable [VERIFIED: https://www.siemens.com/productcert/terms-of-use]. General terms prohibit "text or data mining ... for developing, training, or improving any artificial intelligence or machine learning systems" [VERIFIED: https://www.siemens.com/terms_of_use] | Yes with link | Yes | Amber for LLM processing (conflict between the two documents) |
| Palo Alto Networks | Site content "solely for your personal and non-commercial internal use"; may not "use them for any commercial purpose"; no "crawling ... using bots or scripts" in the community terms [VERIFIED: https://www.paloaltonetworks.com/legal-notices/terms-of-use] | No | Facts only; prefer its CVE records (CVE terms) | Amber |
| Apple | No "robot", "spider", "page-scrape"; information only for "personal, non-commercial informational purpose" [VERIFIED: https://www.apple.com/legal/internet-services/terms/site.html] | No | Facts only; prefer CVE records | Amber |
| Fortinet, Broadcom (VMware), Oracle CPU, others | Fortinet legal and PSIRT policy pages contain no reuse grant that a keyword scan could find; Broadcom terms page is script-only; oracle.com/legal/copyright.html returned HTTP 403 | Assume no | Facts only | Amber (terms not established) |
| CSAF documents in general | `document.distribution.tlp.label` controls sharing, not copyright (FIRST quote in finding 5). Real documents disagree with themselves: Red Hat ships `distribution.text` "Copyright © Red Hat, Inc. All rights reserved." next to a CC BY 4.0 `legal_disclaimer`; Cisco ships no `distribution` object [VERIFIED: section 3] | Per publisher | Per publisher | Parse `legal_disclaimer` and CSAF 2.1 `license_expression` (see note 04), never infer rights from TLP |

### 2.5 Commercial scanner content

| Source | What is prohibited | Risk |
|---|---|---|
| Tenable (Nessus plugins, audits, feed) | MA 4(c) as quoted in finding 3. "You must obtain express written consent from Tenable Network Security to redistribute any Tenable Plugins or a copy of Nessus"; Essentials is "non-commercial, educational use" [VERIFIED: https://www.tenable.com/products/nessus/nessus-faq]. Website terms: no "data mining, robots, or similar data gathering and extraction tools"; no copying "for any commercial purpose"; site materials "FOR NON-COMMERCIAL USE ONLY" [VERIFIED: https://www.tenable.com/legal] | Red |
| Qualys (KnowledgeBase, QIDs) | MCSA 3.3: no derivative works, no reverse engineering, no "strip, scrape, deep link, or mine content", no "competitive benchmarking or analysis"; Confidential Information includes "any prompts, inputs, instructions ... submitted to or used with any artificial intelligence or machine learning system" derived from Qualys confidential information [VERIFIED: https://cdn2.qualys.com/docs/mktg/qualys-master-cloud-services-agreement.pdf] | Red |
| Rapid7 (InsightVM checks, Metasploit Pro content) | MSSA (last updated October 2025): may not "access the Software and/or Rapid7 Data ... in order to build a competitive product or service, for competitive analysis, or to copy any ideas, features, functions, or graphics" [VERIFIED: https://www.rapid7.com/legal/general-terms/]. Older EULA defines "Content Updates" as "updated vulnerability signatures ... and exploits" owned by Rapid7 [VERIFIED: https://rapid7.com/legal/eula] | Red |
| Greenbone enterprise feed | Whole-feed redistribution forbidden; single VTs GPL-2.0-only; data objects (scan configs, policies) AGPL-3.0 [VERIFIED: https://www.greenbone.net/en/license-information/] | Red for a proprietary feed |
| Greenbone community feed | Database ODbL 1.0: derivative databases share-alike, no technical protection measures, mandatory note "Contains information from OPENVAS COMMUNITY FEED, which is made available here under the Open Database License (ODbL)" [VERIFIED: https://www.greenbone.net/en/gcf-odbl-license/]. VTs GPL-2.0 (SPDX counts in note 10) | Red for a proprietary feed |

### 2.6 Open detection and exploit corpora

| Source | Licence | R | D | Risk |
|---|---|---|---|---|
| Nuclei templates and engine | MIT, "Copyright (c) 2025 ProjectDiscovery, Inc." [VERIFIED: https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/LICENSE.md] | Yes | Yes | Green: keep the notice in copies or substantial portions |
| Metasploit Framework | BSD-3-Clause, "Copyright (C) 2006-2026, Rapid7, Inc."; the LICENSE file lists 66 third-party stanzas including GPL, LGPL and "Ruby" licences [VERIFIED: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/COPYING] [VERIFIED: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/LICENSE] | Yes for BSD parts | Yes | Green with per-file check |
| Exploit-DB | "released under GNU General Public License v2.0" [VERIFIED: https://gitlab.com/exploit-database/exploitdb/-/raw/main/README.md] | Copyleft | No for proprietary output | Red as authoring input; per-exploit authorship is third party [INFERENCE] |
| Vulhub | MIT [VERIFIED: https://raw.githubusercontent.com/vulhub/vulhub/master/LICENSE] | Yes | Yes | Green; container images inside carry their own licences |
| Trivy DB | Code Apache-2.0 [VERIFIED: https://raw.githubusercontent.com/aquasecurity/trivy-db/main/LICENSE]; docs list language sources with a "Commercial Use" column, GitLab community data with "1 month" delay [VERIFIED: https://trivy.dev/docs/latest/scanner/vulnerability/]; aquasecurity/vuln-list has no LICENSE file (HTTP 404) | Data per upstream | Per upstream | Amber: do not treat the compiled DB as one licence |
| Grype DB, vunnel | Code Apache-2.0 [VERIFIED: https://raw.githubusercontent.com/anchore/grype-db/main/LICENSE] | Data per upstream | Per upstream | Amber |
| Nmap (probes, NSE) | NPSL goal: "Prohibit redistribution and use of Nmap within proprietary hardware and software products" without an OEM licence [VERIFIED: https://nmap.org/npsl/] | No | No | Red without OEM licence |

### 2.7 OVAL repositories

Vendor OVAL inherits the vendor row above (Red Hat CC BY 4.0, SUSE CC-BY-4.0, Ubuntu CC BY-SA 4.0, Oracle copyright only, Debian website licence). CISecurity/OVALRepo: no LICENSE, LICENSE.md or LICENSE.txt at the repository root (HTTP 404 on each); its README says it continues the MITRE repository. [VERIFIED: https://raw.githubusercontent.com/CISecurity/OVALRepo/master/README.md] Treat MITRE-era definitions as under the MITRE OVAL licence and newer contributions as unstated. [INFERENCE]

### 2.8 Compliance content

| Source | Terms as fetched | Risk |
|---|---|---|
| CIS Benchmarks (PDF) | Non-member use under CC BY-NC-SA 4.0 plus restrictions: may not "sell, rent, lease, sublicense or otherwise transfer or exploit any rights", "create any derivative work", or "represent or claim a particular level of compliance or consistency" [VERIFIED: https://www.cisecurity.org/terms-of-use-for-non-member-cis-products] | Red without membership |
| CIS SecureSuite Product Vendor membership | "provides licensing rights to the CIS Benchmarks and/or CIS Critical Security Controls for commercial use"; described as "the only licensing rights to integrate" them; "requirement to obtain CIS Benchmarks Certification". Fee factors: annual organisational revenue, which IP is used, number of tools, number of Benchmarks. Annual attestation includes updating "within 90 days of CIS Benchmarks release" and automating at least 90% of CIS-automated recommendations per level [VERIFIED: https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor] [VERIFIED: https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor/cis-securesuite-product-vendor-membership-faq] | Amber: a cost and process item, not a blocker |
| CIS-CAT | CIS-CAT Lite is a free tool; CIS-CAT Pro comes with SecureSuite membership [VERIFIED: https://www.cisecurity.org/cybersecurity-tools/cis-cat-pro] | Not embeddable |
| DISA STIG (XCCDF, SCAP) | `<notice id="terms-of-use" xml:lang="en"></notice>` is empty; publisher DISA [VERIFIED: https://raw.githubusercontent.com/ComplianceAsCode/content/master/shared/references/disa-stig-almalinux9-v1r8-xccdf-manual.xml]. US Government works have no US copyright: "Copyright protection under this title is not available for any work of the United States Government" [VERIFIED: https://www.law.cornell.edu/uscode/text/17/105] | Amber: cyber.mil terms not fetchable; vendor-authored STIGs may differ [ASSUMPTION] |
| ComplianceAsCode | "SPDX license identifier: BSD-3-Clause", Copyright Red Hat [VERIFIED: https://raw.githubusercontent.com/ComplianceAsCode/content/master/LICENSE] | Green |

## 3. Real samples

MSRC CSAF (`msrc_cve-2026-21509.json`):
```json
"distribution": {"text": "Public", "tlp": {"label": "WHITE", "url": "https://www.first.org/tlp/"}}
```
Red Hat CSAF (`2026/rhsa-2026_122839.json`), internally inconsistent:
```json
"distribution": {"text": "Copyright \u00a9 Red Hat, Inc. All rights reserved.", "tlp": {"label": "WHITE", "url": "https://www.first.org/tlp/"}}
"notes": [{"category": "legal_disclaimer", "title": "Terms of Use", "text": "This content is licensed under the Creative Commons Attribution 4.0 International License ..."}]
```
Siemens CSAF (`ssa-810379.json`):
```json
"distribution": {"text": "Disclosure is not limited. (TLPv2: TLP:CLEAR)", "tlp": {"label": "WHITE"}}
"notes": [{"category": "legal_disclaimer", "text": "The use of Siemens Security Advisories is subject to the terms and conditions listed on: https://www.siemens.com/productcert/terms-of-use."}]
```
Cisco CSAF (`2026/cisco-sa-iox-xss-lpgkzwtj.json`): `document.distribution` is absent (null); the `legal_disclaimer` note holds the "Copies or summaries" sentence.

DISA STIG XCCDF header: `<notice id="terms-of-use" xml:lang="en"></notice>` and `<dc:publisher>DISA</dc:publisher>`.

Oracle OVAL: `<rights>Copyright 2007 Oracle, Inc.` (100 occurrences in the 2007 file, no licence element).

Greenbone enterprise feed LICENSE: "The intellectual property in the database and in the majority of the VTs are owned by Greenbone. For each instance for which the Feed is used, you have to purchase a suitable subscription".

EUVD API (`https://euvdservices.enisa.europa.eu/api/lastvulnerabilities`, first record `EUVD-2026-166593`): keys are `aliases, assigner, baseScore, baseScoreVector, baseScoreVersion, datePublished, dateUpdated, description, enisaIdVendor, enisaUuid, epss, id, references`. There is no licence or rights field.

## 4. Legal exposure in scanning and exploit-style probes

**United States.** 18 U.S.C. 1030 turns on access "without authorization" or exceeding authorised access. [VERIFIED: https://www.law.cornell.edu/uscode/text/18/1030] Van Buren (2021) reads both as a "gates-up-or-down inquiry". [VERIFIED: https://www.supremecourt.gov/opinions/20pdf/19-783_k53l.pdf] DOJ Justice Manual 9-48.000: prosecutors "should decline prosecution if available evidence shows the defendant's conduct consisted of, and the defendant intended, good-faith security research", and DOJ will not charge "exceeds authorized access" solely on a terms-of-service breach. [VERIFIED: https://www.justice.gov/jm/jm-9-48000-computer-fraud] This is charging policy. It does not bind civil plaintiffs or state prosecutors. [INFERENCE]

**United Kingdom.** Computer Misuse Act 1990 section 1 criminalises causing a computer to perform a function with intent to secure unauthorised access. Section 3A is the vendor-facing offence: a person is guilty if he "supplies or offers to supply any article believing that it is likely to be used to commit" a section 1, 3 or 3ZA offence. [VERIFIED: https://www.legislation.gov.uk/ukpga/1990/18/section/1] [VERIFIED: https://www.legislation.gov.uk/ukpga/1990/18/section/3A] Reform status: on 2026-02-24 the minister told the Public Bill Committee the Government had "made significant progress in developing a proposal for a limited defence to the offence provided for in section 1". [VERIFIED: https://www.theyworkforyou.com/pbc/2024-26/Cyber_Security_and_Resilience_(Network_and_Information_Systems)_Bill/07-0_2026-02-24a.259.0] Secondary sources say the Act was still unamended in November 2026 and that the proposed defence is limited to accredited researchers. [INFERENCE: search summaries of disclose.io and trade press, not checked against a bill text]

**European Union.** Directive 2013/40/EU Article 3 covers access "without right ... committed by infringing a security measure". Article 7 covers making available a tool "without right and with the intention that it be used to commit" an offence. Recital 16 protects tools "produced and put on the market for legitimate purposes, such as to test the reliability of information technology products or the security of information systems". Recital 17 says terms-of-service breaches alone "should not incur criminal liability" and exempts "mandated testing". [VERIFIED: https://www.legislation.gov.uk/eudr/2013/40/article/3] [VERIFIED: https://www.legislation.gov.uk/eudr/2013/40/article/7] [VERIFIED: https://www.legislation.gov.uk/eudr/2013/40/introduction] NIS2 recital 60 encourages Member States "to adopt guidelines as regards the non-prosecution of information security researchers and an exemption from civil liability". [VERIFIED via unofficial mirror: https://www.nis-2-directive.com/NIS_2_Directive_Preamble_51_to_60.html] National state of play, secondary sources only: Belgium legalised good-faith research under conditions in 2023 (no intent to harm, prompt report to the CCB and the owner) [VERIFIED as reported by: https://www.dlapiper.com/en/insights/publications/2023/06/ethical-hacking-is-now-allowed-under-belgian-law]; Portugal's Decreto-Lei 125/2025 (published 2025-12-04) adds a good-faith research provision [VERIFIED as reported by: https://www.hackerone.com/blog/security-research-protections-portugal-uk]; Germany's November 2024 draft lapsed and no bill has a timetable [INFERENCE: search summaries; the ministry page could not be fetched].

**What incumbents do.** They push authorisation onto the customer by contract. Tenable: "Customer may only use the Products to manage or gather information from Scan Targets owned or hosted by Customer or its Affiliates, or third parties for which Customer has received express authorization to Scan", plus a right to give the customer's contact details to a scanned third party. Qualys: customer "represents and warrants that it has appropriate authorizations". Rapid7 has the same warranty. [VERIFIED: agreements cited in 2.5] Cloud targets add provider policy: AWS allows testing "without prior approval" for listed services and prohibits DoS. [VERIFIED: https://aws.amazon.com/security/penetration-testing/]

**Export control.** EAR definition: "Intrusion software" is software "specially designed or modified to avoid detection by 'monitoring tools', or to defeat 'protective countermeasures'" and performing data extraction or modification, or modification of the execution path to run external instructions. [VERIFIED: https://www.ecfr.gov/api/versioner/v1/full/2026-12-01/title-15.xml?part=772&section=772.1] The controlled items are tooling to generate, command and control, or deliver it (ECCN 4A005, 4D004, 4E001.c), with License Exception ACE in 15 CFR 740.22. [VERIFIED: https://www.ecfr.gov/api/versioner/v1/full/2026-12-01/title-15.xml?part=740&section=740.22] BIS FAQ: exploits themselves are not controlled (answers 9 and 15); published software is "not subject to the EAR" (answer 8); "port scanners, packet sniffers and protocol analyzers would not be controlled"; "A penetration testing tool not designed to avoid detection by 'monitoring tools' would not be controlled"; and the vulnerability scanner sentence quoted in finding 7. Encryption classification (Category 5 Part 2, License Exception ENC) is separate and still applies to a product that ships TLS and SSH clients. [VERIFIED: BIS FAQ PDF, answers 26 and 34] [INFERENCE for our product] The EU Dual-Use Regulation implements the same Wassenaar entries. [ASSUMPTION: not fetched]

Design consequence: keep every active check non-evasive (no AV, EDR or IDS evasion logic), non-extractive (prove the condition, do not pull data) and without a delivered payload or command channel. A future "exploit validation" module with staged payloads would need its own ECCN review. [INFERENCE]

## 5. Web scraping and EU database right

- **US.** hiQ v. LinkedIn (9th Cir. 2022): a "serious question" whether the CFAA's "without authorization" concept applies at all to public pages where "prior authorization is not generally required". [VERIFIED: https://cdn.ca9.uscourts.gov/datastore/opinions/2022/04/18/17-16783.pdf] X Corp. v. Bright Data (N.D. Cal., 2024-05): contract claims against scraping public data held preempted by the Copyright Act under conflict preemption. [VERIFIED as reported by: https://www.skadden.com/insights/publications/2024/05/district-court-adopts-broad-view] One district court is not settled law, and clickwrap terms accepted to obtain an API key are far more enforceable than browsewrap. [INFERENCE]
- **EU sui generis right.** Directive 96/9/EC Article 7 lets a maker with "substantial investment in either the obtaining, verification or presentation of the contents" prevent "extraction and/or re-utilization of the whole or of a substantial part", and treats "repeated and systematic extraction ... of insubstantial parts" the same way. Article 8 lets a lawful user extract insubstantial parts "for any purposes whatsoever" and Article 15 voids contract terms to the contrary. Article 11 limits the right to makers who are EU nationals, residents or EU-established companies. [VERIFIED: https://www.legislation.gov.uk/eudr/1996/9/article/7] [VERIFIED: https://www.legislation.gov.uk/eudr/1996/9/article/11] [VERIFIED: https://www.legislation.gov.uk/eudr/1996/9/article/15] The UK keeps its own database right with the same test. [VERIFIED: https://www.legislation.gov.uk/uksi/1997/3032/regulation/16] Consequence: mirroring the whole advisory corpus of an EU-established publisher (Siemens, SAP, SUSE, Greenbone, national CERTs) needs a licence or a clear grant; the same mirroring of a US publisher's corpus raises contract and copyright questions but not this right. [INFERENCE]
- **Text and data mining.** Directive (EU) 2019/790 Article 4 allows reproductions "of lawfully accessible works ... for the purposes of text and data mining" unless use "has ... been expressly reserved by their rightholders in an appropriate manner, such as machine-readable means". [VERIFIED: https://www.legislation.gov.uk/eudr/2019/790/article/4] Siemens's general terms are such a reservation in prose. The pipeline needs to honour robots.txt and stated AI reservations per source. [INFERENCE]
- **Practical order of preference.** (1) CVE records and CSAF or OSV files the vendor publishes for machine use; (2) documented open APIs; (3) HTML scraping only where no feed exists, rate-limited, centrally, storing extracted facts and a link rather than page text. [INFERENCE]

## 6. LLMs and third-party detection content

**Risk by corpus.**
- Tenable, Qualys, Rapid7: contract breach on acquisition (competitive-use and derivative-work clauses) and copyright in the plugin text and code. As summarised by Ballard Spahr, the Third Circuit's ROSS decision found the use "highly commercial and only minimally transformative" where a competitor trained a rival tool on the plaintiff's editorial content, and found market harm including a "developing market for licensing headnotes as AI-training data". [VERIFIED as reported by: Ballard Spahr alert cited in finding 9; the opinion itself was not fetched] Tenable's site terms also bar automated extraction of the public plugin pages. No part of these corpora may enter prompts, retrieval indexes, few-shot sets, fine-tuning or evaluation data. [INFERENCE]
- Greenbone VTs, Exploit-DB, Wazuh rules: GPL. Reading for ideas is lawful; machine translation or close paraphrase by a model produces a derivative that cannot ship in a proprietary feed. ODbL adds database-level copyleft. [INFERENCE]
- Nuclei, Metasploit (BSD parts), Vulhub, ComplianceAsCode: permissive. Lawful as model input. If output reproduces a substantial portion, the MIT or BSD notice must travel with it. [INFERENCE from the licence texts]
- Model memorisation means "we never prompted with it" is not sufficient proof. Output screening is needed as well. [ASSUMPTION: general LLM behaviour, see note 13]

**Our own output.** The Copyright Office position is case-by-case and requires human authorship. [VERIFIED: Part 2 report] The Supreme Court denied certiorari in Thaler v. Perlmutter on 2026-03-02. [VERIFIED as reported by: https://www.nortonrosefulbright.com/en/insights/publications/2026/03/ai-in-litigation-series-an-update-on-ai-copyright-cases-in-2026]

**Clean-room policy, minimum content.**
1. Source register with Green, Amber, Red classes (this matrix), enforced as a domain and repository allowlist in the retrieval layer. New sources need legal sign-off.
2. No incumbent access for authoring: no Tenable, Qualys or Rapid7 licences, trial accounts, plugin dumps or plugin-page scrapes on authoring systems or in agent tools. Coverage comparison uses CVE identifiers from public data only.
3. Interoperability work (for example importing a customer's exported report format) uses a two-team split: one team writes a format specification from customer-supplied exports and public documentation, a separate team implements from the specification only.
4. Copyleft quarantine: GPL, AGPL and ODbL corpora are excluded from model context for generated content. They may be held for output similarity screening, which their licences permit.
5. Per-check provenance record: source URLs and content hashes, quoted source spans, licence class of each input, model and version, human reviewer, edits made. Retained for audit and for showing human authorship.
6. Output screening: token-level and structural similarity against held Amber and copyleft corpora, with a block threshold and human review band.
7. Attribution manifest shipped with the feed (MITRE notices, NVD notice, CC BY sources with links, MIT and BSD notices).
8. Staff rule: engineers who previously worked for incumbents bring no plugin code or internal documents; conflicts are logged.
9. LLM provider terms: no training on our prompts, and a check that provider usage policies allow the detection and proof-of-concept work involved (note 13).

## 7. Privacy and data protection consequences of call-home

- Scan output is personal data in many deployments: GDPR Article 4(1) lists "an online identifier" among identifiers, and inventories carry IP addresses, hostnames, user names and installed software per person-assigned device. [VERIFIED: https://gdpr-info.eu/art-4-gdpr/] [INFERENCE]
- The customer's own scanning has a recognised basis: Recital 49 treats processing "strictly necessary and proportionate for the purposes of ensuring network and information security" as a legitimate interest, including by "providers of security technologies and services". [VERIFIED: https://gdpr-info.eu/recitals/no-49/]
- If findings or inventory reach our service, we are a processor under Article 28 (contract, sub-processor control, "sufficient guarantees"). [VERIFIED: https://gdpr-info.eu/art-28-gdpr/] Transfers out of the EEA need a Chapter V mechanism. The EU-US Data Privacy Framework is in force; the Latombe appeal (C-703/25 P) is pending. [INFERENCE: search summaries of secondary sources, not checked against the CJEU register] An LLM provider that sees customer data is a sub-processor that must be disclosed. [INFERENCE]
- US federal: a cloud service holding agency scan data needs FedRAMP authorisation. [ASSUMPTION: general FedRAMP policy, not re-verified here] FedRAMP 20x currently certifies "cloud-native services", with "Self-hosted and hybrid-hosted options ... being developed during FedRAMP 20x Phase 4". [VERIFIED: https://www.fedramp.gov/20x/] A content-only pull service that receives no customer data stays outside the agency authorisation boundary. [INFERENCE]
- What incumbents offer:
  - Tenable: Tenable One FedRAMP Moderate; FedRAMP High "In Process" (blog dated 2026-12-16, authorisation expected first half of 2027); Tenable One Cloud Exposure FedRAMP High and IL5 (2026-06-29). Tenable Enclave Security "can operate in classified and air-gapped environments" and deploys "on-prem, in air-gapped or virtual private clouds". [VERIFIED: https://www.tenable.com/blog/tenable-one-fedramp-high-in-process] [VERIFIED: https://www.tenable.com/press-releases/tenable-achieves-fedramp-high-and-impact-level-5-authorization] [VERIFIED: https://www.tenable.com/products/enclave-security] Offline plugin transfer for Nessus and Security Center is described in note 08.
  - Qualys: "FedRAMP Moderate Authorized since 2016", "FedRAMP High Authorized in 2025" for the Government Platform; Private Cloud Platform "on your own premises" for "strict data sovereignty rules". [VERIFIED: https://www.qualys.com/support/faq/fedramp-authorized] [VERIFIED: https://www.qualys.com/private-cloud]
  - Rapid7: the on-premises Security Console has an "offline product and content updates" mode "designed exclusively for environments that are not connected to the internet". [VERIFIED: https://docs.rapid7.com/insightvm/managing-versions-updates-and-licenses/]
  - Greenbone: "Airgap" master and sensor appliances exchange feed updates by USB drive or an "(S)FTP data diode server". [VERIFIED: https://docs.greenbone.net/GSM-Manual/gos-24.10/en/managing-gos.html]
- Incumbent contracts reserve aggregate use: Tenable's Confidential Information "does not include Scan Data that has been aggregated or anonymized". [VERIFIED: Tenable Master Agreement] Tenable's AI disclosure limits what reaches its model provider to network-level host metadata (note 08).

Conclusion for the open architecture question: separate three planes. (a) Content plane: scanners or an on-premises console pull signed content, outbound only, mirrorable through an offline bundle; no customer data leaves. (b) Telemetry plane: opt-in, minimised, documented. (c) Optional hosted console: processor role, regional tenancy, DPA, and a FedRAMP path only if the federal market is targeted. The AI research pipeline belongs with the vendor and needs only public inputs, so call-home for authoring is unnecessary. [INFERENCE]

## 8. Trademarks

- CVE: the logo guidelines (version 1.1, 2025-06-02) state that CVE is a trademark and the CVE logo is a registered trademark of the CVE Program, and that the trademark symbol "SHOULD NOT be included in the syntax of a CVE Identifier (CVE ID)". [VERIFIED: https://www.cve.org/Resources/Media/LogoGuidelines/CVE-Logo-Usage-Guidelines.pdf] No "CVE-Compatible" claim is available (programme discontinued). Say "references CVE identifiers".
- NVD: name may identify the source, never "to imply endorsement". CVSS: attribution to FIRST. ATT&CK and OVAL are registered marks of MITRE; CWE and CAPEC are MITRE trademarks. [VERIFIED: terms pages in 2.1]
- Tenable: "Tenable, Tenable Network Security, the Tenable logo, Nessus ... are trademarks of Tenable, Inc." [VERIFIED: https://www.tenable.com/legal] No Tenable trademark guideline page was found. Statements such as "imports .nessus files" are descriptive; "Nessus compatible" as a headline or product name risks implying endorsement. [INFERENCE: nominative use is fact-specific, needs counsel]
- Greenbone: "'Greenbone' and 'OPENVAS' are trademarks of Greenbone AG. The licensing of the software under free and open-source licenses does not imply a trademark license." [VERIFIED: https://www.greenbone.net/en/license-information/]
- CIS: only members and authorised parties may use CIS marks in "advertising, promotional or sales material"; others must add "(Title) is an independent publication and has not been authorized, sponsored or otherwise approved by CIS." Claiming CIS Benchmark coverage requires certification. [VERIFIED: https://www.cisecurity.org/cis-logos-and-trademark-use-policy]
- SCAP: "SCAP 1.2 Validated" is "a certified mark of NIST" tied to a logo agreement, and NVLAP stopped accepting SCAP test reports after 2025-09-02, so a new product cannot obtain it. [VERIFIED: https://csrc.nist.gov/projects/scap-validation-program/faqs] [VERIFIED: https://csrc.nist.gov/projects/scap-validation-program]

## 9. Sources where terms were ambiguous or could not be fetched

| Source | Problem |
|---|---|
| NVD | Site is now a script-rendered app; terms text was extracted from the JavaScript bundle, not a rendered page. Two notice wordings exist ("uses data from the NVD API" and "uses the NVD API") |
| EPSS | No licence document; only "attribution is requested". empiricalsec/epss_scores has no LICENSE file. Old data_stats URL returns 404 |
| EUVD | Front end returns a 251-byte shell; only ENISA's general legal notice confirmed |
| Debian security tracker | No licence file in the repository; salsa.debian.org web pages blocked by a challenge page (git clone worked) |
| Oracle Linux | No licence on ELSA or OVAL; oracle.com legal page HTTP 403 |
| Amazon Linux | Footer sentence only; AWS site terms not analysed |
| Microsoft MSRC | No API-specific terms located; reach of the general Microsoft API terms and site terms is unclear |
| Cisco | API licence written for Cisco-interoperating clients; redistribution of advisory data not addressed |
| Fortinet, Broadcom, Oracle CPU, Juniper, F5, Ivanti, Citrix, SAP, Adobe | Terms not established (pages script-only, blocked, or no relevant clause found) |
| Greenbone | feed.community.greenbone.net unreachable through the proxy; end-customer terms PDF returned 404; relied on Greenbone web pages and note 10 |
| Qualys, Rapid7, Tenable | Qualys site terms URL 404 (MCSA fetched); Rapid7 ToS (August 2022) and EULA (April 2021) are archive versions, MSSA October 2025 is current; Tenable DPA PDF returned 403 and no trademark guideline page found |
| CIS | Product Vendor membership agreement text not fetched (URL redirects to a table of contents); pricing not public |
| DISA | cyber.mil is script-rendered; no terms page fetched |
| CISecurity/OVALRepo, OVAL-Community/OVAL, aquasecurity/vuln-list | No licence file at tested paths |
| EU law | EUR-Lex returned empty HTTP 202 responses; directives read from legislation.gov.uk copies (text as at UK exit) and unofficial mirrors for GDPR and NIS2 |
| Case law and reform status | Third Circuit opinion, CJEU Ryanair (C-30/14), Meta v. Bright Data, UK, German, Belgian and Portuguese primary texts not fetched; secondary sources only. gnu.org GPL FAQ returned HTTP 503 |

## 10. Implications for building the product

**Version detection.**
- Build the matching database from Green sources: CVE, NVD and CPE, GHSA, Red Hat, SUSE, AlmaLinux, Rocky, KEV, Vulnrichment, EPSS, CVSS.
- Ship Ubuntu and Alpine data as separate, unencrypted, separately licensed data files (CC BY-SA 4.0) next to the proprietary database rather than merged into it, with integrity by detached signature. This keeps section 4(b) and the technological-measures clause from reaching the proprietary part. [INFERENCE: needs counsel]
- Exclude Chainguard and Wolfi records unless a commercial-scanner licence fits; filter them when importing OSV.
- Carry `source`, `licence`, `attribution_url` per record through to the UI and reports.

**Configuration-condition detection.**
- The precondition text lives in vendor advisories that mostly lack reuse grants. Store the derived predicate plus a link and a short quoted span for audit; do not redistribute advisory bodies. Prefer the vendor's CVE record (`configurations[]`, `workarounds[]`), which falls under the CVE terms.
- Compliance-style configuration checks: start from ComplianceAsCode and DISA STIG content; budget for CIS Product Vendor membership and certification before any CIS-mapped policy ships.
- Do not use Tenable audit files, Greenbone policies (AGPL) or Wazuh SCA (GPL) as inputs.

**Content update pipeline.**
- Central collection with per-source terms handling: NVD key held centrally, Cisco credentials held centrally, EPSS by daily CSV, CVE Search API not hit from end-user devices (note 01).
- Scanners pull only from our content service; an offline bundle and an on-premises mirror are required for parity with every incumbent.
- An attribution manifest is a build artefact of each feed release.
- Feed protection relies on signing, licence terms and service access, not on encrypting third-party data whose licences forbid technical protection measures.

**AI authoring.**
- The clean-room policy in section 6 is a release gate, implemented as tooling (allowlist, provenance log, similarity screening), not as a document alone.
- Honour TDM reservations: flag Siemens and any source with AI-mining prohibitions for human-only processing or a licence request.
- Keep a human in the authoring record for every shipped check, both for quality and to support copyright in the feed.
- Active checks generated by agents must pass a "safe check" lint: no evasion logic, no data extraction, no payload staging. This is both an export-control and a customer-safety control.

## 11. Open questions

1. Does merging CC BY-SA 4.0 data into a signed proprietary database make the whole database Adapted Material in EU and UK law, and does a separate-file design avoid it?
2. Do the Microsoft API terms apply to the keyless MSRC CVRF and CSAF endpoints, and will Microsoft confirm reuse of fixed-build data in a commercial feed?
3. What does CIS Product Vendor membership cost at start-up revenue, and how long does certification take per benchmark?
4. Is an LLM-assisted re-implementation written from a human's notes on a GPL check a derivative work? No fetched source settles this.
5. Will the UK defence, if enacted, cover commercial scanning vendors or only accredited individuals, and does any EU-level safe harbour follow from the Cybersecurity Act revision?
6. Which authoring inputs sit behind vendor customer portals (SAP notes, F5, Juniper) whose support contracts restrict reuse?
7. Are DISA STIGs written under the vendor STIG process free of vendor copyright?
8. Which ECCN applies to the shipped product once credentialed checks and any exploit-validation module are included, and is a formal classification request worthwhile?

## 12. References

Standards and government data
- https://raw.githubusercontent.com/CVEProject/cve-website/main/src/views/Legal/TermsOfUse.vue
- https://www.cve.org/Resources/Media/LogoGuidelines/CVE-Logo-Usage-Guidelines.pdf ; https://www.cve.org/Resources/Media/Archives/OldWebsite/compatible/requirements.html
- https://nvd.nist.gov/developers/terms-of-use ; https://nvd.nist.gov/general/legal-disclaimer ; https://nvd.nist.gov/products/cpe (content read from the site's JavaScript bundle)
- https://www.first.org/cvss/v4.0/specification-document ; https://www.first.org/epss/data ; https://www.first.org/epss/faq ; https://www.first.org/tlp/
- https://cwe.mitre.org/about/termsofuse.html ; https://capec.mitre.org/about/termsofuse.html ; https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ ; https://oval.mitre.org/about/termsofuse.html
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; https://www.cisa.gov/sites/default/files/licenses/kev/license.txt ; https://raw.githubusercontent.com/cisagov/vulnrichment/develop/LICENSE
- https://google.github.io/osv.dev/data/ ; https://raw.githubusercontent.com/google/osv.dev/master/vulnfeeds/DATA_LICENSE.md ; https://www.chainguard.dev/legal/chainguard-license-for-commercial-scanners
- https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features ; https://www.enisa.europa.eu/about-enisa/legal-notice
- https://csrc.nist.gov/projects/scap-validation-program

Distributions and vendors
- https://access.redhat.com/security/data ; https://www.suse.com/support/security/csaf/ ; https://www.suse.com/support/security/oval/
- https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/LICENSE ; https://security-metadata.canonical.com/oval/LICENSE ; https://secdb.alpinelinux.org/license.txt
- https://www.debian.org/license ; https://security-tracker.debian.org/tracker/ ; https://linux.oracle.com/security/ ; https://alas.aws.amazon.com/faqs.html
- https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use ; https://www.microsoft.com/en-us/legal/terms-of-use ; https://msrc.microsoft.com/csaf/advisories/2026/msrc_cve-2026-21509.json
- https://developer.cisco.com/site/license/cisco-api-license ; https://raw.githubusercontent.com/CiscoPSIRT/openVulnAPI/master/LICENSE.md ; https://sec.cloudapps.cisco.com/security/center/resources/security_vulnerability_policy.html
- https://www.siemens.com/productcert/terms-of-use ; https://www.siemens.com/terms_of_use ; https://www.paloaltonetworks.com/legal-notices/terms-of-use ; https://www.apple.com/legal/internet-services/terms/site.html

Scanner vendors and detection content
- https://static.tenable.com/prod_docs/Tenable-Master-Agreement-Template-v7-(12.2025)-CLICK.pdf ; https://www.tenable.com/legal ; https://www.tenable.com/products/nessus/nessus-faq
- https://cdn2.qualys.com/docs/mktg/qualys-master-cloud-services-agreement.pdf ; https://www.rapid7.com/legal/general-terms/ ; https://rapid7.com/legal/tos ; https://rapid7.com/legal/eula
- https://www.greenbone.net/en/license-information/ ; https://www.greenbone.net/en/gcf-odbl-license/
- https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/LICENSE.md ; https://raw.githubusercontent.com/rapid7/metasploit-framework/master/COPYING ; https://gitlab.com/exploit-database/exploitdb/-/raw/main/README.md ; https://raw.githubusercontent.com/vulhub/vulhub/master/LICENSE
- https://trivy.dev/docs/latest/scanner/vulnerability/ ; https://gitlab.com/gitlab-org/security-products/gemnasium-db/-/raw/master/LICENSE.md ; https://nmap.org/npsl/
- https://www.cisecurity.org/terms-of-use-for-non-member-cis-products ; https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor ; https://www.cisecurity.org/cis-logos-and-trademark-use-policy
- https://raw.githubusercontent.com/ComplianceAsCode/content/master/LICENSE

Law and policy
- https://www.law.cornell.edu/uscode/text/18/1030 ; https://www.supremecourt.gov/opinions/20pdf/19-783_k53l.pdf ; https://www.justice.gov/jm/jm-9-48000-computer-fraud
- https://www.legislation.gov.uk/ukpga/1990/18/section/1 ; https://www.legislation.gov.uk/ukpga/1990/18/section/3A ; https://www.theyworkforyou.com/pbc/2024-26/Cyber_Security_and_Resilience_(Network_and_Information_Systems)_Bill/07-0_2026-02-24a.259.0
- https://www.legislation.gov.uk/eudr/2013/40/article/7 ; https://www.legislation.gov.uk/eudr/1996/9/article/7 ; https://www.legislation.gov.uk/eudr/2019/790/article/4 ; https://www.legislation.gov.uk/uksi/1997/3032/regulation/16
- https://media.bis.gov/media/documents/cybersecurity-items-ear-faqs-revised-feb-2022-final.pdf ; https://www.govinfo.gov/content/pkg/FR-2021-10-21/html/2021-22774.htm ; eCFR 15 CFR 740.22 and 772.1
- https://cdn.ca9.uscourts.gov/datastore/opinions/2022/04/18/17-16783.pdf ; https://www.skadden.com/insights/publications/2024/05/district-court-adopts-broad-view
- https://www.copyright.gov/ai/Copyright-and-Artificial-Intelligence-Part-2-Copyrightability-Report.pdf ; https://www.law.cornell.edu/uscode/text/17/102 ; https://www.law.cornell.edu/uscode/text/17/105
- Ballard Spahr, IPWatchdog and Norton Rose Fulbright pieces cited inline (secondary)
- https://gdpr-info.eu/art-4-gdpr/ ; https://gdpr-info.eu/art-28-gdpr/ ; https://gdpr-info.eu/recitals/no-49/ ; https://www.fedramp.gov/20x/
- Incumbent deployment pages cited in section 7
- Cross references: notes 01, 02, 03, 04, 05, 08, 10, 13
