# 02. NVD: API, CPE applicability data, enrichment status and reliability as a detection input

Research date: 2026-12-24 (UTC). All counts below were pulled live in this session unless tagged otherwise.

## Scope

What the NVD adds on top of the CVE List, how to consume it (API 2.0, 2.0 JSON feeds), what the CPE applicability model can and cannot express, the enrichment lifecycle and its real state in December 2026, data quality evidence, third-party backfills, licence terms, and a verdict on NVD CPE data as a primary applicability source for a new scanner.

Method notes:

- nvd.nist.gov is now a client-rendered single-page app. Page text (status page, process page, developer docs, terms) was extracted from the site bundle `https://nvd.nist.gov/main-EVNIPXUA.js` fetched in this session. Tags cite the page route whose text was read from that bundle.
- Statistics tagged "computed" come from the NVD API, the NVD dashboard JSON endpoint and the 2.0 yearly feeds (CVE-2024, CVE-2025, CVE-2026), downloaded 2026-12-24.
- The Federal Register HTML page and oig.doc.gov blocked automated access. The RFI was read from govinfo.gov, the OIG report from a mirror of the same PDF.
- An adversarial verification pass was run on 2026-12-24 after the first draft: feeds, dashboard, change history, schema, NIST pages, the OIG mirror and both arXiv papers were re-fetched and the statistics recomputed with an independently written script. Corrections are marked "Verification:" inline and listed in the "Verification log" at the end.

## Key findings

1. **NVD stopped being a complete enrichment source on 2026-04-15.** NIST now enriches only CVEs in CISA KEV (goal: one business day), CVEs for "software used within the federal government", and CVEs for EO 14028 critical software. Everything else is "Lowest Priority, not scheduled for immediate enrichment"; all backlog published before 2026-03-01 was moved to "Not Scheduled". Anyone can ask for a lowest-priority CVE to be enriched, for a separate NVD score, or for re-analysis of a modified CVE by emailing nvd@nist.gov; NIST schedules these "as resources allow". [VERIFIED: https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth]
2. **Live state, 2026-12-24:** 453,724 CVEs in NVD. Received 8,527, Awaiting Analysis 18,403, Undergoing Analysis 832, Analyzed 85,506, Modified 246,075, Deferred (shown on the site as "Not Scheduled") 74,801, Rejected 19,580. This year: 128,420 new CVEs received, 51,605 analysed (40%). This month: 18,320 received, 4,142 analysed (23%). [VERIFIED: https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/status and .../vulns/received] Verification: re-pulled about an hour later, the counters had moved by tens (total 453,729, Analyzed 85,529, this year 128,425 received and 51,626 analysed, this month 18,325 and 4,163). The 40% and 23% figures are throughput ratios (analyses completed in the period divided by CVEs received in the period), not the share of that period's CVEs that were analysed; finding 3 gives the cohort view.
3. **Only 38.3% of non-rejected CVE-2026 records carry any NVD CPE configuration** (44,921 of 117,173). Coverage by publication month falls from about 70% (Jan to Apr) to 35% (Aug), 20% (Nov) and 13% (Dec). For CVE-2025 it is 59.6%, for CVE-2024 77.6%. [VERIFIED: computed from https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz, -2025, -2024] [ADDED in reconciliation pass] Other notes quote 27.6% (note 17) and 34% (note 06) for the same question. They are different windows, not different answers. NVD CPE configuration coverage, one figure per window, all as measured on 2026-12-24 (statuses are as of that day, so the younger windows can still rise): (1) every CVE with an NVD publication date from 2026-01-01 to 2026-12-24: 38.9% of non-rejected records, 48,750 of 125,283 (37.9% if the 3,180 rejected records stay in the denominator); (2) CVE-2026 identifiers in the NVD yearly feed: 38.3% of non-rejected records, 44,921 of 117,173; (3) September to November 2026: 27.6%, 13,891 of 50,305 with rejected records included (28.2% without them); (4) November 2026, whole month: 19.9%, 3,524 of 17,750; (5) the three days 2 to 4 November 2026: 33.5%, shown as 34%, 549 of 1,637; (6) 1 to 24 December 2026: 13.7%, 2,518 of 18,394. The figures do not contradict each other. Coverage falls with recency, from 60 to 72% for January to April publications (by publication month, non-rejected) to 20% for November and 14% for December, so the answer depends on the window. Quote 38 to 39% for "2026 so far" and 27.6% for "the most recent full quarter", and never quote a window figure without its window. [VERIFIED: fresh pull of all 128,463 records from https://services.nvd.nist.gov/rest/json/cves/2.0 by `pubStartDate` and `pubEndDate`, 65 requests, 20:33 to 20:42 UTC; yearly feed https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz, timestamp 2026-12-24T03:00 UTC]
4. **Lag for the records that do get analysed is days to weeks.** For 4,164 "Initial Analysis" events dated 2026-12-01 to 12-24, median time from NVD publication to analysis was 10.1 days (p75 21.9, p90 44.0); 4.3% within one day, 30% within seven days. In March 2026 the median was 3.7 days. [VERIFIED: computed from https://services.nvd.nist.gov/rest/json/cvehistory/2.0?eventName=Initial%20Analysis joined to feed publication dates] Verification: recomputed on a fresh pull (4,167 events): median 10.14 days, p75 21.89, p90 43.96, 4.3% within one day, 30.0% within seven. The March figure (median 3.66 days over 3,932 events) leaves out 158 events for CVE IDs older than 2024 whose publication dates are not in the three feeds used, so it is slightly optimistic. Analysis output has grown only modestly while intake multiplied. Initial Analysis events per month in 2026 (change history API `totalResults`): Jan 3,649, Feb 3,737, Mar 4,090, Apr 4,336, May 3,619, Jun 4,284, Jul 4,570, Aug 4,902, Sep 5,047, Oct 4,856, Nov 4,369, Dec 1 to 24 4,180 (174 per day, on pace for about 5,400). The sum, 51,639, matches the dashboard's 51,626 analysed this year. CVEs published per month over the same period went from about 4,700 in January to about 12,500 in August, 17,500 in November and 18,200 in December 1 to 24 (counting CVE-2024 to CVE-2026 IDs by NVD publication date). [VERIFIED: computed in verification from the three feeds and from https://services.nvd.nist.gov/rest/json/cvehistory/2.0?eventName=Initial%20Analysis with monthly date windows]
5. **KEV is the exception:** all 278 CVE-2026 records flagged as KEV are Analyzed and have configurations (also 197 of 197 for CVE-2025 and 170 of 170 for CVE-2024). [VERIFIED: computed from the 2026, 2025 and 2024 feeds] This measures eventual coverage, not speed: the OIG found 34% of 226 KEV CVEs were not enriched within one weekday in February 2024 to December 2025 (section 4).
6. **The applicability model is CPE-only boolean logic.** The API schema (v2.2.4) allows `operator` (AND, OR), `negate` and `cpeMatch` entries, nothing else. It models product and platform combinations. It has no construct for feature, service, module or setting state. `negate: true` occurs zero times in CVE-2024 to CVE-2026 data. [VERIFIED: https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema; computed from feeds]
7. **CPE assignment is the bottleneck and NIST is the only federal producer.** The Commerce OIG found CPE statements take the majority of analyst time, are manual, and that CISA stopped producing CPE in December 2024. [VERIFIED: https://www.heise.de/downloads/18/5/0/9/2/8/1/7/OIG-26-020-I-SECURED.pdf (mirror of OIG-26-020-I, 2026-05-26)]
8. **NIST no longer routinely adds its own CVSS when another score exists, and no longer re-analyses modified records by default.** The 2026-04-15 notice names CNA-supplied scores ("we will no longer routinely provide a separate severity score"); the NVD process page says CVSS v3.1 is assigned "if a CVSS score has not already been assigned", and the OIG describes the June 2025 practice as not scoring when "another party" had scored. NVD-sourced CVSS is present on 11.6% of non-rejected CVE-2026 records; NVD-sourced CWE on 5.1%. [VERIFIED: NIST 2026-04-15 notice; nvd.nist.gov/general/cve-process; OIG-26-020-I; computed from 2026 feed]
9. **AI enrichment at NIST is in internal use but has no public release and has not produced a step change in output.** NIST disclosed an AI-assisted enrichment tool named V-etalon on 2026-08-12 ("please stay tuned for an upcoming release and announcement"). Corrected in verification: NIST's own webinar slides of 2026-09-17 state that an "informative deployment" of V-Etalon launched on 2026-08-25, with 4,461 records enriched in the first week, a 4.4% failure rate and 92.72K average tokens per CVE. The slides describe an LLM harness with specialised agents for reference tagging, CWE mapping, CVSS v3.1 and CPE configuration, deterministic validation, QA and analyst review, plus a separate CPE name generation workflow; "CPE Suggestions" and "Public Release" are listed as next steps. No public repository was found (six guessed usnistgov repository names return 404), no accuracy figures are published, and NVD's monthly Initial Analysis count shows no jump after the deployment (4,902 in August, 5,047 in September, 4,856 in October, 4,369 in November, about 5,400 projected for December; see finding 4). An RFI on "Modernizing the NVD in the Age of AI" closed 2026-10-13 (135 comments on the docket as of 2026-10-15); CPE 3.0 is "in early development" with no specification text. [VERIFIED: https://www.nist.gov/blogs/cybersecurity-insights/shaping-nvd-future-we-need-your-feedback-ai-enabled-vulnerability; https://www.nist.gov/system/files/documents/noindex/2026/09/24/2026-09-nvd-ai-agents.pdf; https://www.nist.gov/news-events/events/2026/09/itl-ai-webinar-development-ai-agent-enrichment-workflow-national; https://www.federalregister.gov/api/v1/documents/2026-16371.json; https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/cpe]
10. **Verdict:** NVD CPE data cannot be the primary applicability source. It is a useful secondary input and a naming namespace. See "Verdict".

## 1. NVD role versus the CVE List

- The CVE List (CVE Program, operated by MITRE, sponsored by DHS/CISA) holds the CNA-authored record. NVD ingests it hourly; RESERVED records are never in NVD. NVD then "augments the CVE List with additional enrichment, conversion of various data points into SCAP datatypes, a fine-grained search engine and granular APIs". [VERIFIED: nvd.nist.gov/general/faq-sections/general-faqs]
- Enrichment is four activities: reference tags, CWE (from the CWE-1003 view), CVSS, and the CPE applicability statement, with a QA check by a second analyst. Analysts use only public material. [VERIFIED: nvd.nist.gov/general/cve-process]
- Since 2024-11 NVD ingests data from all CNAs and ADPs, and since 2026-06-17 it republishes the CVE record's `affected` block and CISA-ADP SSVC inside the NVD record. [VERIFIED: https://www.nist.gov/itl/nvd/nvd-news; https://www.nist.gov/itl/nvd]
- NVD's own `configurations` object must not be confused with the CVE record's CNA `configurations` field, which is free text describing the configuration required for exploitation. NVD does not republish the CNA `configurations`, `workarounds` or `solutions` fields. [VERIFIED: https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json; NVD record for CVE-2024-3400 has none of these keys]

## 2. API 2.0 and feeds

All endpoints are HTTP GET, JSON, offset paginated (`startIndex`, `resultsPerPage`), parameter names case insensitive, datetimes ISO 8601. [VERIFIED: nvd.nist.gov/developers/start-here, /developers/vulnerabilities, /developers/products, /developers/data-sources]

| Endpoint | Base URL | Page max | Notable parameters |
|---|---|---|---|
| CVE | `https://services.nvd.nist.gov/rest/json/cves/2.0` | 2,000 | `cveId` (deprecated), `cveIds` (max 100), `cpeName`, `virtualMatchString` with `versionStart`, `versionStartType`, `versionEnd`, `versionEndType`, `isVulnerable`, `cveTag` (disputed, unsupported-when-assigned, exclusively-hosted-service), `cvssV2/V3/V4Metrics`, `cvssV2/V3/V4Severity`, `cweId`, `hasKev`, `kevStartDate`/`kevEndDate`, `keywordSearch`, `keywordExactMatch`, `lastModStartDate`/`lastModEndDate`, `pubStartDate`/`pubEndDate`, `noRejected`, `sourceIdentifier` |
| CVE change history | `.../cvehistory/2.0` | 5,000 | `cveIds`, `changeStartDate`/`changeEndDate`, `eventName` (Initial Analysis, Reanalysis, CVE Modified, Modified Analysis, CPE Deprecation Remap, CWE Remap, Reference Tag Update, CVE Rejected, CVE Unrejected, CVE CISA KEV Update, Data Remediation, CVE Status Change, and others) |
| CPE dictionary | `.../cpes/2.0` | 10,000 | `cpeNameId`, `cpeMatchString`, `matchCriteriaId`, `keywordSearch`, `lastModStartDate`/`lastModEndDate` |
| Match criteria | `.../cpematch/2.0` | 500 | `cveIds`, `matchCriteriaId`, `matchStringSearch`, `lastModStartDate`/`lastModEndDate` |
| Source | `.../source/2.0` | 1,000 | `sourceIdentifier`, `lastModStartDate`/`lastModEndDate` |

- There is no `vulnStatus` filter; status must be read from the record. [VERIFIED: /developers/vulnerabilities parameter list]
- Any date range parameter is limited to 120 consecutive days. [VERIFIED: same]
- Rate limits: 5 requests per rolling 30 seconds without a key, 50 with a key (header `apiKey`). NIST recommends sleeping 6 seconds between requests, the default page size, polling "no more than once every two hours", and "a single requestor" for enterprise use. A key is tied to one email address and must not be shared. NIST announced in May 2025 that, after a network services migration, throttled requests would return 429 instead of 403. [VERIFIED: /developers/start-here, /developers/terms-of-use; https://www.nist.gov/itl/nvd] No throttling was hit in this session at one unauthenticated request every 7 seconds, including 6 MB pages. [VERIFIED: observed]
- Sync pattern: full pull by paging from `startIndex=0`, then incremental pulls with `lastModStartDate` = time of last record received and `lastModEndDate` = now. [VERIFIED: /developers/api-workflows]
- Gotcha: a CVE's `lastModified` does not change when NVD moves it to Undergoing Analysis or when NVD modifies a CPE record associated with it. Match criteria must be synced separately using `cpeLastModified`. [VERIFIED: /developers/vulnerabilities, /developers/products]
- Gotcha: bulk re-touch events happen. On 2026-06-17 about 95% of all records received a new `lastModified` and change log entry; on 2026-04-28 about 4,500 records (19% of records with a v4.0 score) had incorrect CVSS v4.0 numeric scores corrected; on 2025-03-11 users were told to reset `lastModStartDate`. [VERIFIED: https://www.nist.gov/itl/nvd]
- 2.0 JSON feeds: `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year|recent|modified}.json.gz` with `.meta` (lastModifiedDate, size, gzSize, sha256). Year files update daily, recent and modified every two hours and cover eight days. CPE dictionary and CPE match feeds are chunked tar.gz. Sizes today: CVE-2026 58 MB gz (703 MB raw), CPE dictionary 86 MB gz, CPE match 946 MB gz (4.2 GB raw). [VERIFIED: nvd.nist.gov/vuln/data-feeds; .meta files fetched]
- Year feeds are keyed by CVE ID year, not publication date: the CVE-2026 feed has 118,773 records while the API reports 128,447 CVEs published 2026-01-01 to 2026-12-24. [VERIFIED: computed]
- Legacy retirement: 1.1 vulnerability feeds, the 1.0 CPE match feed and the XML CPE dictionaries (2.2 and 2.3) were removed on 2025-08-20. [VERIFIED: https://www.nist.gov/itl/nvd]
- Dictionary size: 1,902,532 CPE names (API), 687,289 match criteria, 551 sources. [VERIFIED: computed from API `totalResults`] Verification: about an hour later the API returned 1,902,996 CPE names, 687,294 match criteria and 551 sources, so the dictionary changes during the day, not only nightly. The first unauthenticated `/cpes/2.0` request timed out after 90 seconds and succeeded on retry.
- The republished CVE `affected` block has its own schema, "CVE Affected v1.0" (https://csrc.nist.gov/schema/nvd/api/2.0/cve_affected_1.0.json): `vendor`, `product`, `collectionURL`, `packageName`, `cpes`, `modules`, `programFiles`, `programRoutines`, `platforms`, `repo`, `defaultStatus`, `versions`, `packageURL`. It has no `cpeApplicability` member, so a CNA's own CPE applicability statement is not carried into the NVD record. [VERIFIED: schema fetched in verification]

## 3. CPE 2.3 and the applicability model

**Naming.** A CPE 2.3 formatted string has 13 colon-separated fields: `cpe:2.3:` then part (a, o, h), vendor, product, version, update, edition, language, sw_edition, target_sw, target_hw, other. `*` means ANY, `-` means not applicable. [VERIFIED: https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf; nvd.nist.gov/general/faq-sections/cpe-faqs]

**Structure in the API.** `configurations[]` holds objects with optional `operator` (AND, OR), optional `negate`, and `nodes[]`. Each node has `operator`, `negate`, and `cpeMatch[]`. Each `cpeMatch` requires `vulnerable` (boolean), `criteria` (a CPE match string) and `matchCriteriaId` (UUID), and may carry `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`. [VERIFIED: schema v2.2.4]

**Match criteria versus dictionary names.** Criteria are abstract match strings or version ranges that are "correlated" to names in the dictionary. The dictionary is known to hold only a subset of products and versions, so a scanner must evaluate ranges itself, not enumerate dictionary names. Example: the TP-Link firmware range `< 1.1.4` resolves to only three dictionary names. [VERIFIED: cpe-faqs; https://services.nvd.nist.gov/rest/json/cpematch/2.0?matchCriteriaId=E2DBA0CE-1871-4B4E-BCBD-3693E61DF23E]

**"Running on/with".** The website renders an AND configuration with one node of `vulnerable: true` criteria and one node of `vulnerable: false` criteria as "X running on/with Y". Measured on non-rejected CVE-2026 records with configurations (44,921): 10.8% use AND; 3.6% are the firmware (`o`, vulnerable) on hardware (`h`, non-vulnerable) pair; 7.2% use another non-vulnerable platform, almost always an OS; 84.4% use at least one version range field; average 6.7 `cpeMatch` entries per CVE. [VERIFIED: computed from 2026 feed]

What it can express:
- product P in a version range is vulnerable only when co-present with platform Q (OS, hardware model, or another installed product);
- firmware and hardware pairing for devices;
- alternatives via OR.

What it cannot express:
- whether a feature, service, protocol, module or plugin is enabled;
- the value of a setting, a non-default configuration, a build or compile option;
- whether an interface is exposed, or whether a mitigation or workaround is applied;
- version semantics beyond lexical ranges on the version field (backported fixes in distro packages are invisible).

Reasons: a CPE name identifies a product class and has no attribute for configuration state. The CPE Applicability Language (NISTIR 7698, August 2011) does define a `check-fact-ref` element that can point at an OVAL or OCIL check, which could carry a configuration test, but the NVD API schema has no such member and NVD publishes none. [VERIFIED: https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7698.pdf; schema v2.2.4]

Worked evidence: CVE-2024-3400 (PAN-OS). The CNA record's free-text `configurations` field says the issue applies only to firewalls "configured with GlobalProtect gateway or GlobalProtect portal (or both)". The NVD configuration is a single OR node of 52 PAN-OS version CPEs. CVE-2023-20198 (Cisco IOS XE web UI) is likewise expressed as product and version data only: four IOS XE version ranges plus two Rockwell Stratix firmware-on-hardware pairs, with nothing about the HTTP server feature being enabled (corrected in verification; the first draft said IOS XE ranges only). [VERIFIED: https://cveawg.mitre.org/api/cve/CVE-2024-3400; https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3400; ...?cveId=CVE-2023-20198]

One academic analysis reports that 14.56% of NVD entries specify configuration-specific CPEs and lists OS dependencies, enabled modules, cloud or virtualisation and network configurations as patterns. [VERIFIED: https://arxiv.org/html/2505.13895v2] [INFERENCE: "enabled modules" there means a module modelled as a co-present product CPE; presence is expressible, enablement is not.]

## 4. vulnStatus lifecycle and enrichment state

Site labels were renamed in April 2026; API values were not. [VERIFIED: nvd.nist.gov/vuln/vulnerability-status]

| Site label | API `vulnStatus` | Meaning |
|---|---|---|
| Received | Received | Published to the CVE List, now in NVD |
| Awaiting Enrichment | Awaiting Analysis | Marked for NVD enrichment |
| Undergoing Enrichment | Undergoing Analysis | Being enriched |
| Enriched | Analyzed | Enrichment complete |
| Modified After Enrichment | Modified | Changed after enrichment; "not routinely reviewed", review on request |
| Not Scheduled | Deferred | Not scheduled; may be out of declared scope or not prioritised |
| Rejected | Rejected | Rejected in the CVE List |

Observations from live data:
- Deferred records never have `configurations` (0 of 45,350 for CVE-2026, 0 of 17,345 for CVE-2025). [VERIFIED: computed]
- Records now receive Deferred within days of publication. In the first 2,000 CVEs published from 2026-12-14 to 2026-12-16: 826 Deferred, 742 Awaiting Analysis, 221 Analyzed, 196 Undergoing Analysis, 15 Rejected. The Analyzed ones came from Apple (149), Chrome (70) and Microsoft (2); the Deferred ones mostly from VulnCheck, VulDB, Patchstack and Wordfence as CNAs. [VERIFIED: computed from the CVE API, pubStartDate 2026-12-14]
- Coverage depends heavily on the CNA, and "big vendor" is not a safe proxy (added in verification). Non-rejected CVE-2026 records by `sourceIdentifier`, share with NVD configurations, and share Deferred among those published since 2026-04-15: [VERIFIED: computed from the 2026 feed]

| Source (CNA) | Records | With configurations | Deferred since 2026-04-15 |
|---|---|---|---|
| GitHub advisories | 14,068 | 46.4% (29.2% since 2026-04-15) | 54.9% |
| VulnCheck | 13,289 | 19.3% | 67.2% |
| kernel.org (Linux kernel) | 11,686 | 29.4% | 0.0% (queued, not deferred) |
| VulDB | 7,827 | 16.5% | 95.7% |
| Microsoft | 6,895 | 94.9% | 0.0% |
| Patchstack | 6,407 | 0.0% | 100.0% |
| Chrome | 4,928 | 96.0% | 0.0% |
| Oracle | 4,893 | 79.1% | 5.2% |
| Wordfence | 4,476 | 0.0% | 99.9% |
| MITRE (cve@mitre.org) | 2,745 | 28.4% | 65.2% |
| WPScan | 2,616 | 0.2% | 99.8% |
| Apache | 2,003 | 44.3% | 25.5% |
| Red Hat | 1,925 | 21.5% | 1.6% |
| IBM | 1,921 | 76.8% | 0.0% |
| Apple | 1,484 | 82.1% | 0.0% |
| Adobe | 1,416 | 81.8% | 0.1% |
| Mozilla | 1,215 | 50.3% | 44.4% |
| Cisco | 755 | 54.3% | 0.0% |

  The seven sources Microsoft, GitHub advisories, Chrome, Oracle, IBM, Adobe and Apple supply 59.6% of the 39,022 Analyzed CVE-2026 records; VulnCheck (2,294) and kernel.org (1,954) each supply more Analyzed records than IBM, Adobe or Apple. Across all CVE-2026 records published since 2026-04-15 (104,266 non-rejected), 34.1% have configurations and 40.2% are Deferred.
- The API documentation says Awaiting Analysis, Undergoing Analysis and Rejected records "will not include the configurations object", but 236 of 763 Undergoing Analysis CVE-2026 records in the feed do carry configurations. [VERIFIED: computed in verification]
- Volume: 7,638 CVEs were published in the ten days to 2026-12-24. Records with CVE-2026 IDs published per month grew from 1,963 (Jan) to 17,177 (Nov). By API publication date: 22,140 (Jan 1 to Apr 30), 37,096 (May 1 to Aug 28), 69,211 (Aug 29 to Dec 24). The OIG projected in May that the 2026 total would "surpass 60,000"; the live count is over 128,000. [VERIFIED: computed; OIG report] The RFI names "AI-assisted vulnerability discovery" among the trends driving volume. [VERIFIED: RFI text]

### Timeline (official statements)

- 2024-02-13: "temporary delays in analysis" while a consortium is set up. 2024-04-25: growing backlog, "change in interagency support". 2024-05-29: contract awarded, backlog to be cleared "by the end of the fiscal year". 2024-11-13: full team on board, all KEVs addressed, the estimate "was optimistic" because ADP data could not be imported efficiently. [VERIFIED: https://www.nist.gov/itl/nvd/nvd-news]
- Cause per OIG: the enrichment contract lapsed in February 2024 (NIST knew from July 2022 the incumbent was ineligible); CISA had supplied nearly $3.8M in FY2023, about half of NVD funding, and did not renew in FY2024; the new team was not fully trained until November 2024. [VERIFIED: OIG-26-020-I]
- Mid 2024: CVSS v4.0 support; from 2024-07-03 CISA ADP (Vulnrichment) CVSS and CWE shown in NVD. [VERIFIED: nvd-news]
- 2025-03-19: processing back at the pre-2024 rate but submissions rose 32% in 2024, "the backlog is still growing"; "exploring the use of machine learning to automate certain processing tasks". [VERIFIED: https://www.nist.gov/itl/nvd]
- 2025-04-02 (clarified 04-10): Deferred policy. All CVEs published before 2018-01-01 that were awaiting further enrichment are marked Deferred; KEV additions still prioritised. [VERIFIED: same] Counts: VulnCheck reported "over 80,000" marked and expected "over 95,000". [VERIFIED: https://www.vulncheck.com/blog/nist-nvd-deferred] Other press cited 20,000 on day one and up to 100,000. [INFERENCE: search result summaries, not fetched]
- 2025-04 (VulnCon): the consortium plan was dropped as "too heavyweight" (CRADA); pilot tooling for Linux kernel CVE enrichment; a CPE console for CNAs and vendors is planned. [VERIFIED: https://socket.dev/blog/vulncon-2025-nvd-scraps-consortium-plan (secondary)]
- 2025-06: informal "gap-filling", meaning no NVD score if another party scored. [VERIFIED: OIG-26-020-I]
- 2026-04-15: the scope change in finding 1; no separate NVD CVSS when a CNA score exists; modified CVEs re-analysed only for material changes; all 2025 Deferred records moved to "Modified After Enrichment" (hence 246,075 Modified today). NIST said it enriched "nearly 42,000 CVEs in 2025", 45% more than any prior year, and that submissions rose 263% from 2020 to 2025. [VERIFIED: NIST 2026-04-15 notice]
- 2026-05-26: OIG report OIG-26-020-I. Backlog grew from about 13,000 (June 2024) to over 27,000 (end of 2025); NIST never processed more than 5,000 per month while 6,200 were needed; 34% of 226 KEV CVEs were not enriched within one weekday; scoring plus CPE consume about 80% of enrichment time; NIST and CISA duplicated at least 21,000 enrichment activities (about $200,000) and used the same contractor; no strategic plan existed. Six recommendations, all accepted. NIST's response: developing a strategic plan and backlog plan, "exploring automated mechanisms to conduct severity scoring", "evaluating options" for external CPE contribution "and to potentially broaden product applicability statements beyond CPE names". [VERIFIED: OIG-26-020-I]
- 2026-06-22: NIST workshop on hardware CPE and CVSS updates (CPE 3.x directions). [VERIFIED: https://www.nist.gov/news-events/events/2026/06/nist-workshop-hardware-cpe-and-cvss-updates]
- 2026-08-12: RFI (91 FR 52042, docket NIST-2026-0100) plus V-etalon disclosure. 2026-08-26: `affected` list and SSVC shown on detail pages; `/cvehistory` entries now link to the CVE record on GitHub instead of embedding the `affected` JSON. This is the newest item on the NVD news page as of today. [VERIFIED: https://www.govinfo.gov/content/pkg/FR-2026-08-12/pdf/2026-16371.pdf; https://www.nist.gov/itl/nvd]
- 2026-08-25: "informative deployment" of V-Etalon launched inside NVD (4,461 records enriched in the first week, 4.4% failure rate, 92.72K average tokens per CVE). 2026-09-17: NIST ITL AI webinar "The Development of an AI Agent Enrichment Workflow at the National Vulnerability Database" (Harold Booth, Derek Sappington); slides posted 2026-09-24. Lessons reported: web evidence collection is the hard part, every decision must cite evidence, smaller agent calls beat one large call, QA needs the same evidence; listed concerns include model consistency and prompt injection. Next steps listed: better evidence collection, statistical measures, CPE suggestions, public release. No dates given. This item is not on the NVD news page. [VERIFIED: https://www.nist.gov/system/files/documents/noindex/2026/09/24/2026-09-nvd-ai-agents.pdf; https://www.nist.gov/news-events/events/2026/09/itl-ai-webinar-development-ai-agent-enrichment-workflow-national] [INFERENCE: "informative" suggests the output is shown to analysts as suggestions; NIST has not said which published records, if any, contain AI-proposed enrichment.]
- Contractor identity: the OIG report does not name it. Press in 2024 named Analygence, with a task order of about $865,000. [INFERENCE: search result summaries of Axios and Cybersecurity Dive, not fetched]

Conflict to note: one press headline says NVD severity scores are "wrong 88% of the time". The OIG text says something different: three OIG specialists independently scoring 69 sampled CVEs produced the same vector 8 times (12%), which measures inter-rater consistency of CVSS, not NVD error. [VERIFIED: OIG-26-020-I, appendix 1]

## 5. CVSS v4.0, CWE, reference tags

- NVD supports CVSS v2.0 (frozen since 2022-07-13), v3.x and v4.0, base metrics only. The process page lists v4.0 and v3.1 as enrichment outputs. [VERIFIED: nvd.nist.gov/vuln-metrics/cvss; /general/cve-process] In practice v4.0 in NVD is almost entirely CNA or ADP supplied: 37,892 CVE-2026 records have a v4.0 vector, none with source `nvd@nist.gov`. [VERIFIED: computed]
- Metrics keys seen: `cvssMetricV2`, `cvssMetricV30`, `cvssMetricV31`, `cvssMetricV40`, `ssvcV203`. Each entry has `source` and `type` (Primary or Secondary). [VERIFIED: API samples]
- When information is missing or conflicting, NVD policy is to represent the worst case. [VERIFIED: general-faqs]
- CWE: NVD maps to the CWE-1003 view plus placeholders `NVD-CWE-Other` and `NVD-CWE-noinfo`. [VERIFIED: /general/cve-process; /developers/vulnerabilities]
- Reference tags are assigned only during enrichment. 38.3% of CVE-2026 records have any tagged reference. Tag counts on CVE-2026: Vendor Advisory 46,446; Patch 35,407; Release Notes 13,653; Third Party Advisory 12,063; Exploit 10,086; Permissions Required 6,707; Issue Tracking 5,671; Product 4,715; Mitigation 4,378; VDB Entry 4,060. [VERIFIED: computed]

## 6. Known data quality problems (quantified)

| Finding | Number | Source |
|---|---|---|
| NVD (CPE) accuracy for affected versions of 259 Java library CVEs against manual ground truth | recall 75.4%, precision 90.9% (GitHub 77.7/90.5, Snyk 91.5/90.9) | [VERIFIED: https://arxiv.org/html/2603.25997v2] |
| Missing versions accepted by the NVD CPE team from that study | abstract says 796; body says more than 1,400 versions across 19 CVEs (conflict inside the paper) | [VERIFIED: https://arxiv.org/abs/2603.25997 and HTML] |
| Vendor names in CPE data with naming inconsistencies | 16,511 (50.38%) | [VERIFIED: https://arxiv.org/html/2505.13895v2] |
| Product names affected by formatting variants | 10.53% of 158,888 | same |
| Official CPE strings never referenced by any CVE | 81.40% | same |
| Retrieval precision of a CPE query against NVD in one test environment | 0.709 | same |
| Vendor names inconsistent (2018 snapshot) | about 10% of 19K vendors, called a lower bound | [VERIFIED: https://arxiv.org/html/2006.15074v1] |
| CVEs with NVD publication more than a week after estimated disclosure (2018 snapshot) | about 28% | same |
| CWE unusable (Other, noinfo, none) in 2018 snapshot | about 31% | same |
| Chrome version data: errors found when testing each claimed vulnerable version | qualitative, "several errors" | [VERIFIED: https://arxiv.org/abs/1302.4133] |
| CPE dictionary and CVE feeds not synchronised; fully automated CPE assignment "prone to errors" | qualitative | [VERIFIED: https://arxiv.org/abs/1705.05347] |
| Practitioner survey (71 participants): missing or incorrect entries, incomprehensible CVSS | qualitative | [VERIFIED: https://arxiv.org/abs/2408.10695] |
| OIG stakeholder survey: rely less on NVD since the backlog | 75% | [VERIFIED: OIG-26-020-I] |

CNA `affected` data has its own errors. In CVE-2023-1389 the CNA `affected` text says "prior to version 1.14" while the description and the NVD range say 1.1.4. [VERIFIED: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-1389]

New CPE names are added through an email process to `cpe_dictionary@nist.gov`; there is no external submission tool yet. [VERIFIED: cpe-faqs; OIG-26-020-I]

## 7. Third-party backfills

- **CISA Vulnrichment.** Repo `cisagov/vulnrichment` (branch `develop`), CC0 1.0, one CVE Record Format JSON per CVE under `YYYY/NNxxx/`. Adds SSVC decision points (Exploitation, Automatable, Technical Impact; CISA Coordinator tree, version 2.0.3), a KEV block, and CWE or CVSS where the CNA gave none. Same data is in the CVE record's CISA ADP container, so tracking the repo is optional. "As of December 10, 2024, CISA will no longer be adding CPE strings." [VERIFIED: https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md and LICENSE]
- **VulnCheck NVD++.** Launched 2024-03-13, free community tier, NVD 2.0 API mirror with JSON backups plus "VulnCheck Automated CPE Generation"; CVSS enrichment announced April 2026. Vendor claim, no figures given: it "continues to outperform NIST NVD CPE enrichment in both volume of CVEs and speed". In April 2024 it reported 100% coverage of 46 CNAs and CPE generation for 117 of 181 CNAs. [VERIFIED: https://www.vulncheck.com/blog/expanding-vulnerability-enrichment; https://www.vulncheck.com/blog/nvd-cpe-update; https://docs.vulncheck.com/community/nist-nvd/introduction] Index names `nist-nvd2` and `vulncheck-nvd2`, field `vcConfigurations`, and an attribution request for community use were seen only in search summaries; the attribution page returned 404. [INFERENCE: not fetched]
- **Anchore nvd-data-overrides.** CC0, NVD-compatible JSON, generated hourly, "CPE configurations for vulnerabilities not yet analyzed by NVD" and corrections. [VERIFIED: https://raw.githubusercontent.com/anchore/nvd-data-overrides/main/README.md]
- **fkie-cad/nvd-json-data-feeds.** Community reconstruction of the feeds, syncs with NVD every two hours, daily releases, 453,712 CVEs at 2026-12-24T17:00Z. A mirror, not an enrichment. [VERIFIED: https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/README.md]
- **CNA data in the CVE record.** The CVE Record Format has an optional `cpeApplicability` block "mostly copied/forked from the NIST NVD CVE API v2.0 schema" in the CNA container. [VERIFIED: CVE_Record_Format.json] How usable is CNA `affected` as a fallback? For the 72,252 CVE-2026 records without NVD configurations: 93.1% name a vendor and product or a package; 69.8% have structured version ranges (`lessThan`, `lessThanOrEqual` or `changes`); 66.1% have both; only 34.5% carry a machine identifier (CNA `cpes` 12.1%, `packageURL` 12.7%, `packageName` with `collectionURL` 14.8%); 3.4% have no usable version. [VERIFIED: computed from 2026 feed] Verification: all six percentages reproduced with an independent script. Two refinements: counting only ranges whose upper bound is a real version (not `*` or similar) gives 68.2% with a structured range and 64.4% with name plus range; a further 26.8% list exact versions only. CNA fields that hint at configuration or component conditions are present but sparse across all non-rejected CVE-2026 records: `programFiles` 12.3%, `platforms` 7.7%, `modules` 6.7%, `programRoutines` 1.4%. [VERIFIED: computed in verification]

## 8. Licence and terms of use

- "All NIST publications are available in the public domain according to Title 17 of the United States Code." Services that use the NVD "are asked to display the following notice prominently within the application". Two wordings are published:
  - Start-here page and FAQ: "This product uses data from the NVD API but is not endorsed or certified by the NVD."
  - Terms of Use: "This product uses the NVD API but is not endorsed or certified by the NVD."
  [VERIFIED: nvd.nist.gov/developers/start-here; /developers/terms-of-use; general-faqs]
- The NVD name may identify the source but not imply endorsement. "If you modify the content accessed through the API, you may not attribute the source as the NVD." The API is "as is"; access can be blocked for exceeding limits; keys are not to be shared. [VERIFIED: /developers/terms-of-use]
- The CPE dictionary "is not subject to copyright in the United States. Attribution would, however, be appreciated by NIST." [VERIFIED: nvd.nist.gov/products/cpe]
- Legal disclaimer: NIST "does not evaluate, review, or test software or code" and gives no warranty of data accuracy. [VERIFIED: nvd.nist.gov/general/legal-disclaimer]

## 9. Source catalog

| Name | URL | Format | Access, auth, limits | Licence | Cadence | Covers | Gaps and gotchas |
|---|---|---|---|---|---|---|---|
| NVD CVE API 2.0 | services.nvd.nist.gov/rest/json/cves/2.0 | JSON | GET; 5 req/30 s, 50 with `apiKey`; 2,000 per page; 120-day windows | Public domain, notice requested | Near real time; CVEs within about an hour | CVE text, CNA `affected`, CVSS, CWE, SSVC, KEV fields, NVD CPE configurations, tagged references | Configurations on 38% of CVE-2026; no status filter; bulk re-touches |
| NVD CVE history | .../cvehistory/2.0 | JSON | Same; 5,000 per page | Same | Near real time | Per-field change events with source | `affected` changes are GitHub links since 2026-08-26 |
| NVD CPE dictionary | .../cpes/2.0 | JSON | Same; 10,000 per page | Not copyrighted in US | Nightly | 1.90M CPE names, titles, refs, deprecation | Subset of real products; email-based additions |
| NVD match criteria | .../cpematch/2.0 | JSON | Same; 500 per page | Same | Nightly | 687K criteria with resolved names | 4.2 GB as a feed; needs its own sync |
| NVD Source API | .../source/2.0 | JSON | Same | Same | Rare | 551 sources, identifiers, CVMAP acceptance levels | Needed to decode UUID `sourceIdentifier` values |
| NVD 2.0 feeds | nvd.nist.gov/feeds/json/cve/2.0/ | json.gz, .meta | Plain download, no key | Same | Year daily; recent, modified every 2 h | Same content as API | Keyed by CVE ID year |
| NVD dashboard JSON | nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/{status,received,contains} | JSON | Undocumented site endpoint | n/a | Live | Status counts, throughput | Unofficial, may change |
| CISA Vulnrichment | github.com/cisagov/vulnrichment | CVE JSON 5.x | git or raw | CC0 1.0 | Continuous | SSVC, KEV, CWE, CVSS | No CPE since 2024-12-10 |
| VulnCheck NVD++ | docs.vulncheck.com/community/nist-nvd | NVD 2.0 JSON plus vendor fields | Free account token | Vendor terms (not verified) | Vendor claim: faster than NVD | Automated CPE, CVSS | Automated, accuracy unpublished |
| Anchore nvd-data-overrides | github.com/anchore/nvd-data-overrides | NVD-style JSON | git or raw | CC0 | Hourly | CPE for unanalysed CVEs, corrections | Coverage follows Anchore priorities |

## 10. Real samples (pulled 2026-12-24)

Simple, CVE-2026-112448 (Apple, Analyzed, published 2026-12-14, modified 2026-12-23). Note the CVSS and CWE come from the CISA ADP source UUID, not from NVD:

```json
"vulnStatus": "Analyzed",
"configurations": [{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [
  {"vulnerable": true, "criteria": "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*",
   "versionEndExcluding": "27.2", "matchCriteriaId": "CB28A9B2-0A5D-4BAA-882F-5C0B6B1CE633"}]}]}],
"metrics": {"cvssMetricV31": [{"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0", "type": "Secondary", "...": "..."}]},
"references": [{"url": "https://support.apple.com/en-us/149521", "tags": ["Release Notes", "Vendor Advisory"]}]
```

AND with non-vulnerable platform CPEs, CVE-2023-26369 (Adobe Acrobat):

```json
{"operator": "AND", "nodes": [
 {"operator": "OR", "negate": false, "cpeMatch": [
  {"vulnerable": true, "criteria": "cpe:2.3:a:adobe:acrobat_reader_dc:*:*:*:*:continuous:*:*:*",
   "versionStartIncluding": "15.007.20033", "versionEndExcluding": "23.006.20320", "matchCriteriaId": "765D6A5E-..."},
  "... three more Acrobat criteria ..."]},
 {"operator": "OR", "negate": false, "cpeMatch": [
  {"vulnerable": false, "criteria": "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*", "matchCriteriaId": "387021A0-..."},
  {"vulnerable": false, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", "matchCriteriaId": "A2572D17-..."}]}]}
```

Firmware and hardware pair, CVE-2023-1389 (TP-Link Archer AX21):

```json
{"operator": "AND", "nodes": [
 {"operator": "OR", "negate": false, "cpeMatch": [{"vulnerable": true,
   "criteria": "cpe:2.3:o:tp-link:archer_ax21_firmware:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.1.4",
   "matchCriteriaId": "E2DBA0CE-1871-4B4E-BCBD-3693E61DF23E"}]},
 {"operator": "OR", "negate": false, "cpeMatch": [{"vulnerable": false,
   "criteria": "cpe:2.3:h:tp-link:archer_ax21:-:*:*:*:*:*:*:*", "matchCriteriaId": "2DF5A235-..."}]}]}
```

Not analysed, CVE-2026-129847 (CPAN module, `vulnStatus: "Deferred"`, published 2026-12-14). Keys present: id, sourceIdentifier, published, lastModified, vulnStatus, cveTags, descriptions, affected, metrics, weaknesses, references. No `configurations`, references untagged. The CNA `affected` block is the only applicability data:

```json
"affected": [{"source": "9b29abf9-...", "affectedData": [{"defaultStatus": "unaffected",
  "collectionURL": "https://cpan.org/modules", "packageName": "Mail-DKIM2", "packageURL": "pkg:cpan/Mail-DKIM2",
  "programFiles": ["lib/Mail/DKIM2/HeaderParser.pm"],
  "versions": [{"version": "0.22", "lessThan": "0.35", "versionType": "custom", "status": "affected"}]}]}]
```

Configuration condition lost in NVD, CVE-2024-3400. CNA container field `configurations[0].value` (cveawg.mitre.org): "This issue is applicable only to PAN-OS 10.2, PAN-OS 11.0, and PAN-OS 11.1 firewalls configured with GlobalProtect gateway or GlobalProtect portal (or both)..." NVD record: one node, operator OR, 52 `cpe:2.3:o:paloaltonetworks:pan-os:...` criteria, all `vulnerable: true`.

## 11. Verdict: can a new scanner rely on NVD CPE as its primary applicability source?

No.

Evidence for using it at all:
- Free, public domain, stable schema, 1.9M-name namespace that other tools and the CVE Record Format reuse.
- KEV coverage is complete in current data (278 of 278 for CVE-2026) and a handful of vendor CNAs are covered well: Microsoft 95%, Chrome 96%, Apple 82%, Adobe 82%, Oracle 79%, IBM 77% of CVE-2026 records have configurations. Corrected in verification: GitHub advisories are not in that group (46% overall, 29% since 2026-04-15, 55% Deferred), nor are Cisco (54%), the Linux kernel (29%) or Red Hat (22%). See the per-source table in section 4.
- Version range fields are present in 84% of configurations, so the data is range based, not a version enumeration.

Evidence against primary use:
- Coverage: 61.7% of CVE-2026 records have no CPE configuration; 87% of December 2026 publications have none yet; 74,801 records are formally not scheduled.
- Timeliness: median 10 days from publication to analysis in December 2026, and only for in-scope CVEs.
- Scope is defined by NIST's federal-use criteria with no published product list; long-tail products a commercial scanner must cover (WordPress plugins, open source packages, niche appliances) fall outside.
- Staleness: 246,075 Modified records are not re-analysed unless someone asks.
- Semantics: no feature or setting state; `negate` unused; no backport awareness.
- Accuracy: 75% version recall in the one recent controlled study; half of vendor names inconsistent.
- Sustainability: OIG found no sustainable process; the V-Etalon AI workflow has been in internal "informative deployment" since 2026-08-25 but is unreleased, unbenchmarked in public and has not produced a step change in monthly output (about 4,400 to 5,400 analyses per month since August against about 18,000 CVEs received); CPE 3.0 has no specification text; a single contractor; format changes with weeks of notice.

## 12. Implications for building the product

**Version detection**
- Treat NVD configurations as one candidate source with a per-record confidence that depends on `vulnStatus` and on agreement with the CNA `affected` block and the vendor advisory. Never as sole truth.
- Build an in-house product identity layer (installed product to CPE, purl, vendor package name). Two thirds of unenriched records give a usable name and range but only one third give a machine identifier, so name resolution is the product's job.
- Implement range evaluation per `versionType`, and do not depend on dictionary enumeration.

**Configuration-condition detection**
- NVD provides nothing here. Conditions live in CNA free text (`configurations`, `workarounds`, description) and vendor advisories. The check language needs its own predicate model (feature enabled, setting value, service listening) authored per CVE.
- "Running on/with" is useful only as a platform precondition (OS family, hardware model).

**Content update pipeline**
- One central mirror with one API key, incremental `lastModStartDate` sync at most every two hours, plus the `modified` feed and `.meta` hashes as fallback. Deployed scanners must not query NVD: the 5 or 50 requests per 30 seconds limit, the single-requestor guidance and the key-sharing ban all point to a central content service.
- Sync `/cpematch` separately, and expect mass `lastModified` churn (95% of records on 2026-06-17). Diff on content, not timestamps.
- Use `/cvehistory` events (Initial Analysis, Reanalysis, CVE CISA KEV Update, CVE Rejected) as triggers to revisit a check.

**AI authoring**
- The trigger for authoring cannot be "NVD analysed it". Use CVE List publication, then enrich in-house. NVD reference tags (Vendor Advisory, Patch, Exploit, Mitigation) help source discovery but exist only on enriched records.
- An LLM pipeline that derives product identity and ranges from advisories does the same job NVD analysts do by hand and that OIG calls the most time-consuming step. Budget validation effort there, and keep provenance so that modified content is never attributed to the NVD.
- NVD Analyzed records and the KEV subset are a ready-made evaluation set for the pipeline's CPE and range extraction. Caveat added in verification: NVD enrichment dated after 2026-08-25 may include AI-proposed content from V-Etalon, so prefer records analysed before that date as ground truth, and remember the 75% version recall measured for NVD CPE data. [INFERENCE]
- NIST's published V-Etalon design is a useful reference architecture for an in-house authoring pipeline: one shared evidence package per CVE (vendor advisories, release notes, patches, issues), small specialised agent calls, deterministic validation against catalogues and syntax rules, a QA stage that sees the same evidence, analyst review when uncertainty remains, and a separate workflow for product naming. NIST reports a 4.4% failure rate and about 93K tokens per CVE in its first week, which gives a rough cost baseline. [VERIFIED: NIST webinar slides, 2026-09-17]
- Requesting enrichment from NIST by email is possible for individual CVEs but is "as resources allow" with no service level, so it cannot be part of a content pipeline. [VERIFIED: NIST 2026-04-15 notice]

## 13. Open questions

1. Will the NVD strategic plan, backlog plan or V-etalon change coverage in 2027? No dates are published. V-Etalon has run internally since 2026-08-25 with no step change in monthly analysed counts through December (the December daily rate, 174, is the highest of the year but still under a quarter of intake); watch the dashboard `newAnalyzed` figures and the NIST news page for a public release or "CPE Suggestions" feed.
2. What will CPE 3.0 change, and will NVD "broaden product applicability statements beyond CPE names" (for example purl)?
3. Which products count as "software used within the federal government"? Without a list, per-CVE CPE availability cannot be predicted.
4. How accurate are automated third-party CPE sets (VulnCheck, Anchore)? No independent benchmark was found.
5. Does the second-half 2026 volume (17,000 to 18,000 CVEs per month) persist, and how good is CNA `affected` data at that volume?

## 14. References

- NIST, "NIST Updates NVD Operations to Address Record CVE Growth", 2026-04-15: https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
- NIST NVD news and status: https://www.nist.gov/itl/nvd and https://www.nist.gov/itl/nvd/nvd-news
- NVD site bundle (page text source): https://nvd.nist.gov/main-EVNIPXUA.js
- NVD routes read: /vuln/vulnerability-status, /general/cve-process, /developers/start-here, /developers/vulnerabilities, /developers/products, /developers/data-sources, /developers/api-workflows, /developers/terms-of-use, /vuln/data-feeds, /vuln-metrics/cvss, /general/faq-sections/general-faqs, /general/faq-sections/cpe-faqs, /general/legal-disclaimer, /products/cpe
- NVD API schema v2.2.4: https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema
- NVD dashboard JSON: https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/status
- NVD feeds: https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.meta
- Commerce OIG, OIG-26-020-I, 2026-05-26 (mirror): https://www.heise.de/downloads/18/5/0/9/2/8/1/7/OIG-26-020-I-SECURED.pdf ; original (blocked here): https://www.oig.doc.gov/wp-content/OIGPublications/OIG-26-020-I-SECURED.pdf
- RFI, 91 FR 52042: https://www.govinfo.gov/content/pkg/FR-2026-08-12/pdf/2026-16371.pdf ; metadata: https://www.federalregister.gov/api/v1/documents/2026-16371.json
- NIST blog, 2026-08-12: https://www.nist.gov/blogs/cybersecurity-insights/shaping-nvd-future-we-need-your-feedback-ai-enabled-vulnerability
- NIST ITL AI webinar, 2026-09-17, event page: https://www.nist.gov/news-events/events/2026/09/itl-ai-webinar-development-ai-agent-enrichment-workflow-national ; slides: https://www.nist.gov/system/files/documents/noindex/2026/09/24/2026-09-nvd-ai-agents.pdf
- NVD CVE Affected v1.0 schema: https://csrc.nist.gov/schema/nvd/api/2.0/cve_affected_1.0.json
- CPE project page: https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/cpe
- NISTIR 7695 and 7698: https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf ; https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7698.pdf
- CVE Record Format schema: https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema/CVE_Record_Format.json
- CISA Vulnrichment: https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md
- VulnCheck: https://www.vulncheck.com/blog/expanding-vulnerability-enrichment ; https://www.vulncheck.com/blog/nvd-cpe-update ; https://www.vulncheck.com/blog/nist-nvd-deferred
- Anchore: https://raw.githubusercontent.com/anchore/nvd-data-overrides/main/README.md
- FKIE: https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/README.md
- Studies: https://arxiv.org/abs/2603.25997 ; https://arxiv.org/abs/2505.13895 ; https://arxiv.org/abs/2006.15074 ; https://arxiv.org/abs/2408.10695 ; https://arxiv.org/abs/1302.4133 ; https://arxiv.org/abs/1705.05347
- Secondary: https://socket.dev/blog/vulncon-2025-nvd-scraps-consortium-plan ; https://socket.dev/blog/nist-nvd-ai-automation ; https://socket.dev/blog/nist-officially-stops-enriching-most-cves

## Verification log

Adversarial verification pass, 2026-12-24 (UTC). Each claim was checked against a primary source fetched again in this pass. Statistics were recomputed with an independently written script over freshly downloaded feeds (CVE-2026 feed timestamp 2026-12-24T03:00:06, 118,773 records). Scripts and downloads: /tmp/claude-0/s/972188543131/scratchpad/verify-02-nvd/ (scripts/recheck.py, scripts/lag.py, scripts/by_source.py, scripts/affkeys.py).

| # | Claim checked | Verdict | Evidence |
|---|---|---|---|
| 1 | Since 2026-04-15 NIST prioritises only KEV (one business day goal), software used within the federal government, and EO 14028 critical software; others "Lowest Priority - not scheduled for immediate enrichment"; backlog published before 2026-03-01 moved to Not Scheduled; no routine separate score; modified CVEs re-analysed only on material change or request | Confirmed, wording matches. Added: enrichment can be requested by email, "as resources allow" | https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth |
| 2 | Dashboard counts (total 453,724 and status split; year 128,420 received vs 51,605 analysed; month 18,320 vs 4,142) | Confirmed within live drift (re-pull: 453,729; 128,425 vs 51,626; 18,325 vs 4,163). Clarified that the ratios are throughput, not cohort shares | https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/status ; https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/received |
| 3 | 38.3% of non-rejected CVE-2026 records (44,921 of 117,173) have NVD configurations; monthly decline 70% to 13%; CVE-2025 59.6%; CVE-2024 77.6%; Deferred never has configurations | Confirmed exactly (38.34%; Jan 72.1, Feb 73.4, Mar 71.3, Apr 69.0, Aug 35.9, Nov 20.6, Dec 13.0; 2025 59.55%; 2024 77.58%; Deferred with configurations 0 of 45,350, 0 of 17,345, 0 of 8,551) | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz (and -2025, -2024) |
| 4 | Median publication to Initial Analysis 10.1 days for Dec 1 to 24 (p90 44; 4.3% within 1 day; 30% within 7), 3.7 days in March 2026 | Confirmed (4,167 events: median 10.14, p90 43.96, 4.3%, 30.0%; March 3.66). Caveat added: March excludes 158 pre-2024 IDs | https://services.nvd.nist.gov/rest/json/cvehistory/2.0?eventName=Initial%20Analysis&changeStartDate=2026-12-01T00:00:00.000Z&changeEndDate=2026-12-24T23:59:59.000Z |
| 5 | All 278 CVE-2026 KEV records are Analyzed with configurations | Confirmed (278 of 278; also 197 of 197 and 170 of 170 for 2025 and 2024) | 2026 feed, field `cisaExploitAdd` |
| 6 | Analyzed set "dominated by" Microsoft, GitHub advisories, Chrome, Oracle, IBM, Adobe, Apple; NVD dependable for big-vendor CVEs | Corrected. The seven supply 59.6% of Analyzed CVE-2026 records, but GitHub advisories are only 46.4% covered (54.9% Deferred since 2026-04-15), Cisco 54.3%, kernel.org 29.4%, Red Hat 21.5%; VulnCheck and kernel.org each supply more Analyzed records than IBM, Adobe or Apple. Recent Deferred sources (VulnCheck, Patchstack, VulDB, Wordfence) confirmed | 2026 feed, computed by `sourceIdentifier`; https://services.nvd.nist.gov/rest/json/source/2.0?sourceIdentifier=416baaa9-dc9f-4396-8d5f-8c081fb06d67 |
| 7 | Schema v2.2.4 allows only operator, negate, nodes, cpeMatch (vulnerable, criteria, matchCriteriaId, four version bounds); 10.8% AND, 3.6% firmware on hardware, 84.4% ranges, negate true never used in CVE-2024 to 2026 | Confirmed (title "version 2.2.4"; 10.77%, 3.56%, 84.37%; negate true 0 of 82,757, 89,737 and 113,815 nodes) | https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema |
| 8 | CVE-2024-3400: CNA `configurations` text limits the issue to firewalls with GlobalProtect gateway or portal; NVD has one OR node of 52 PAN-OS CPEs and no configurations, workarounds or solutions keys; NISTIR 7698 defines check-fact-ref for OVAL and OCIL | Confirmed. Related correction: CVE-2023-20198 in NVD is four IOS XE ranges plus two Rockwell Stratix firmware and hardware pairs, not IOS XE only | https://cveawg.mitre.org/api/cve/CVE-2024-3400 ; https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3400 ; https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7698.pdf |
| 9 | OIG-26-020-I (2026-05-26): no sustainable processes; backlog about 13,000 (June 2024) to over 27,000 (end 2025); CPE statements manual and the majority of analyst time; CISA stopped CPE in December 2024; 34% of 226 KEVs not enriched within one weekday; six recommendations accepted | Confirmed against the mirrored PDF text. The original at oig.doc.gov still returns 403 here; a search index entry for the oig.doc.gov PDF shows the same number, date and headline findings | https://www.heise.de/downloads/18/5/0/9/2/8/1/7/OIG-26-020-I-SECURED.pdf |
| 10 | NIST automation is "announced, not delivered"; V-etalon disclosed 2026-08-12 with no release | Corrected. No public release is confirmed, but NIST slides state an internal "informative deployment" launched 2026-08-25 (4,461 records in week one, 4.4% failure rate). Monthly Initial Analysis counts show no step change afterwards (Aug 4,902, Sep 5,047, Oct 4,856, Nov 4,369, Dec 1 to 24 4,180) | https://www.nist.gov/system/files/documents/noindex/2026/09/24/2026-09-nvd-ai-agents.pdf |
| 11 | RFI 91 FR 52042 closed 2026-10-13 with 135 comments; CPE 3.0 in early development with no specification text; consortium plan dropped in 2025 (secondary) | Confirmed (Federal Register API: citation, close date, `comments_count` 135 checked 2026-10-15, docket NIST-2026-0100; CSRC page wording; Socket article quotes "too heavyweight") | https://www.federalregister.gov/api/v1/documents/2026-16371.json ; https://csrc.nist.gov/projects/security-content-automation-protocol/specifications/cpe |
| 12 | CNA fallback for 72,252 records without NVD configurations: 93.1% named, 69.8% ranges, 66.1% both, 34.5% machine identifier | Confirmed exactly (93.08, 69.79, 66.06, 34.53). Refinement: 68.2% when wildcard upper bounds are excluded | 2026 feed, `affected` block |
| 13 | NVD CPE recall 75.4% and precision 90.9% on 259 Java library CVEs; 50.38% of CPE vendor names inconsistent; 81.4% of dictionary CPE strings unused | Confirmed (table: NVD recall 75.4%, precision 90.9% with 1,082 misidentified; "16,511 (50.38%)"; "81.40% of the official CPE strings were never referenced in NVD") | https://arxiv.org/html/2603.25997v2 ; https://arxiv.org/html/2505.13895v2 |
| 14 | API terms: 5 requests per rolling 30 s, 50 with key; 120-day date windows; poll no more than every two hours; single requestor; keys not shared; notice text; modified content not attributable to NVD; page maxima 2,000, 5,000, 10,000, 500 | Confirmed from the live site bundle (now served at the lower-case path after a 301 redirect) | https://nvd.nist.gov/main-evnipxua.js (routes /developers/start-here, /developers/terms-of-use, /developers/vulnerabilities, /developers/products) |
| 15 | Legacy 1.1 feeds, 1.0 CPE match feed and XML CPE dictionaries removed 2025-08-20; 2026-06-17 deployment touched about 95% of records; 2026-04-28 correction of about 4,500 CVSS v4.0 scores | Confirmed | https://www.nist.gov/itl/nvd |
| 16 | NVD-sourced CVSS on 11.6% and NVD-sourced CWE on 5.1% of CVE-2026 records; 37,892 v4.0 vectors, none from NVD; reference tags on 38.3% | Confirmed (11.62%, 5.14% of non-rejected; 37,892 and 0; 38.30%) | 2026 feed |
| 17 | Dictionary 1,902,532 CPE names, 687,289 match criteria, 551 sources; 128,447 CVEs published in 2026 by API date | Confirmed within live drift (1,902,996; 687,294; 551; 22,140 + 37,096 + 69,216 = 128,452) | https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=1 (and cpematch, source, cves with pubStartDate) |
| 18 | Vulnrichment stopped adding CPE strings on 2024-12-10, CC0; Anchore overrides CC0, hourly; VulnCheck NVD++ launched 2024-03-13 | Confirmed (VulnCheck's first blog post is dated 2024-03-14; its 2026-04-16 post says the launch was 2024-03-13) | https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md ; https://raw.githubusercontent.com/anchore/nvd-data-overrides/main/README.md ; https://www.vulncheck.com/blog/expanding-vulnerability-enrichment |

Not re-checked in this pass (tags left as written): feed sizes for the CPE dictionary and CPE match archives, the 2018-snapshot study figures (arXiv 2006.15074), the qualitative studies (arXiv 1302.4133, 1705.05347, 2408.10695), the 0.709 retrieval precision figure, and the VulnCon 2025 details beyond the consortium statement.

Omissions found and added:

1. NIST's 2026-09-17 webinar and slides on V-Etalon (internal deployment since 2026-08-25, architecture, lessons, next steps).
2. Per-CNA coverage table: NVD coverage is good for Microsoft and Chrome, moderate for Oracle, IBM, Adobe and Apple, and poor for GitHub advisories, the Linux kernel, Red Hat, VulnCheck, VulDB and the WordPress CNAs.
3. The email request route for enrichment, scoring and re-analysis, with no service level.
4. The NVD "CVE Affected v1.0" schema, which republishes CNA `modules`, `platforms`, `programFiles` and `programRoutines` but not `cpeApplicability`, with usage rates.
5. A month-by-month series of Initial Analysis events for 2026: output rose from about 3,650 in January to about 5,000 in September and a projected 5,400 in December, against about 18,000 CVEs received per month in the fourth quarter.

### Reconciliation pass (2026-12-24 UTC)

A cross-note fact-check resolved contradictions that a completeness critic found between notes. Each row below was settled from a primary source fetched again in that pass, unless the row itself says otherwise; nothing was settled from memory. Changes are marked in the text above with "reconciliation pass". Working files: `/tmp/claude-0/s/972188543131/scratchpad/reconcile/` (scratch area, not durable).

| Item | Contradiction | Resolution | Evidence |
|---|---|---|---|
| k | NVD coverage headline: 27.6% (note 17), 38 to 39% (notes 02 and 15), 34% (note 06) | Not a contradiction but unlabelled windows. One figure per window, all as of 2026-12-24: published in 2026 to date 38.9% of non-rejected records (48,750 of 125,283; 37.9% with rejected in the denominator); CVE-2026 identifiers in the yearly feed 38.3% (44,921 of 117,173); September to November 27.6% (13,891 of 50,305); November whole month 19.9% (3,524 of 17,750); 2 to 4 November 33.5%, shown as 34% (549 of 1,637); 1 to 24 December 13.7%. All earlier figures reproduce exactly. This note's 38.3% stands; a per-window list was added to key finding 3. | https://services.nvd.nist.gov/rest/json/cves/2.0 (full pull of 128,463 records by publication-date window, 65 requests) ; https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz |
