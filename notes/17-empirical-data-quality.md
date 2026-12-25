# 17. Empirical measurement: how much structured detection data the public sources really contain

## Scope

First-party statistics computed on 2026-12-24 (UTC) from live public data: the full CVE List, three NVD API samples, CISA KEV, EPSS, nuclei-templates, OSV, plus Metasploit and Exploit-DB indexes for sizing. Everything here was measured with scripts in `/home/user/cve-scanner-research/analysis/` (results merged in `analysis/results.json`). Policy background on the CVE Program and NVD is in notes 01 and 02 and is not repeated.

Tag convention: "computed" means I fetched the named source in this session and the number comes from my script. Percentages use PUBLISHED records bucketed by `cveMetadata.datePublished` year unless stated.

Inputs and snapshots:

| Input | Snapshot | Size |
|---|---|---|
| CVE List tarball `codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main` | git commit `93a9f6dd45b398b07f59cb5cc3835dc11d16b048`, newest `dateUpdated` 2026-12-24T17:59:43Z, sha256 `67fd0551...d4a9ab` | 233,074,168 bytes, 453,730 records (434,144 PUBLISHED, 19,586 REJECTED), 0 parse errors |
| NVD CVE API 2.0 | five publication windows plus `hasKev` and the source list, fetched 18:13 to 18:21 UTC | 33 requests, 7 s apart, no throttling seen |
| CISA KEV JSON | `catalogVersion` 2026.12.23 | 1,867 entries |
| EPSS daily CSV | `#model_version:v2026.06.15,score_date:2026-12-24T12:00:20Z` | 434,025 CVEs |
| nuclei-templates | commit `0ccb2e1bc535f7d7fe5e1b1ce21f8d85410bdd71` (2026-12-24T12:17:22Z) | 14,717 templates |
| OSV bucket | `all.zip` last modified 2026-12-24 18:19 GMT | 2,770,578 records |

## Key findings

1. **Volume has broken every earlier planning number.** PUBLISHED records by publication year: 2023: 28,847; 2024: 39,923; 2025: 48,149; 2026 to Dec 24: 125,269. Monthly 2026: 4,302; 4,616; 6,235; 5,812; 6,933; 7,948; 9,758; 12,256; 14,923; 17,041; 17,237; 18,208 (Dec 1 to 24). Ten CNAs produced 65.9% of 2026 records, 25 produced 80.7%, out of 446 that published. [VERIFIED: computed from https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main] Added in verification: 93.7% of the records published in 2026 carry CVE-2026 IDs (117,337); 5,478 are CVE-2025 IDs, 2,446 are older backfill (CVE-2003 to CVE-2024) and 9 are CVE-2027 IDs. NVD independently counts 128,452 CVEs with a 2026 publication date (three `pubStartDate` windows, rejected records included) and its dashboard reports 128,425 received this year, so the volume is not an artefact of the CVE List snapshot. [VERIFIED: recomputed at commit `744d85c6`; https://services.nvd.nist.gov/rest/json/cves/2.0 ; https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/received]
2. **CNA version data is better than its reputation, and improving.** In 2026, 93.9% of records have a real vendor and product, 68.1% carry a structured range (`lessThan` or `lessThanOrEqual`), and another 11.4% carry a textual range that a trivial comparator grammar parses (GitHub's `">= 1.9.4, < 1.14.5"` style). With enumerated exact versions (15.6%) about 93% of 2026 records have machine-usable version data; only 3.2% are placeholder-only ("n/a", "unspecified"), down from 15.6% in 2024. [VERIFIED: computed, same source] Sensitivity, added in verification: the three classes sum to 95.0% when every structured range counts, 93.5% when only ranges with a real upper bound count (66.6%), and 90.8% to 93.0% when the "exact" class is also required to look like a version (96.8% of exact-class records have a digit in every string, 82.5% pass a strict version pattern; 349 records carry the string "Android kernel" as their version). Treat "about 93%" as "91% to 95% depending on strictness". [VERIFIED: recomputed with an independent script]
3. **The structured record almost never says which configuration is vulnerable.** The `configurations` field is present in 0.50% (2024), 0.46% (2025) and 0.97% (2026, 1,214 records) of records, from 53 CNAs in 2026, seven of which supply 72%. In a hand-labelled random sample of 40 such texts (2025 and 2026), 25 (62.5%, Wilson 95% interval 47 to 76%) state a machine-checkable precondition, 11 state a privilege or code-usage precondition, 3 are boilerplate ("No special configuration is required") and 1 restates versions. So about 0.6% of 2026 records carry a checkable configuration condition in the field built for it. [VERIFIED: computed and hand-labelled] [INFERENCE: 0.97% times 62.5%]
4. **Conditions live in prose instead.** In an unconditional random sample of 60 records published in 2026, 5 descriptions (8.3%, interval 3.6 to 18.1%) explicitly state a configuration or feature precondition and 6 more depend on an optional feature without saying so (18.3% combined, interval 10.6 to 29.9%). None of the 60 used the `configurations` field. A strict phrase regex matches 2.77% of 2026 descriptions at 80% hand-checked precision (24 of 30) and found 2 of the 5 explicit cases. [VERIFIED: computed and hand-labelled] Replication, added in verification: a fresh reservoir sample of 80 records published in 2026 (different seed, full description text, second rater) gave 5 clear explicit preconditions plus 2 borderline (6.3% to 8.8%), 7 implicit optional-feature cases (8.8%), 15.0% to 17.5% combined, and 1 record of 80 using the `configurations` field. Pooled over 140 records: explicit 7.1% to 8.6% (Wilson 95% roughly 4% to 14%), explicit or implicit 16.4% to 17.9% (roughly 11% to 25%). The estimate holds, with the same judgment-call caveat. [VERIFIED: computed and hand-labelled, sample and labels in `analysis/verify17_samples_desc_random_80.json`]
5. **No structured source encodes "running on or with" at scale.** CNA-supplied `cpeApplicability` (29.8% of 2026 records, 37,363) never uses an AND node with a non-vulnerable match: 0 records in 2024, 2025 and 2026. The 266 records with `vulnerable: false` use it to mark the fixed version inside OR blocks. Only NVD analysts author the platform pattern, on 1.3% to 2.9% of CVEs in the 2026 windows. [VERIFIED: computed] Added in verification: the AND operator does appear in CNA `cpeApplicability` (552 blocks on 552 records in 2026: EEF 546, TYPO3 5, CrowdStrike 1; 10 more in 2025), but every such block wraps a single node of application CPEs; none combines a product with a platform, with or without `vulnerable: false`. No ADP container carries `cpeApplicability` at all in 2024 to 2026. The only CNA-side platform signal is the free-text `affected[].platforms` array (7.47% of 2026 records, mostly Microsoft architecture labels). [VERIFIED: recomputed]
6. **NVD covers roughly a quarter of the most recent quarter's CVEs, and 38 to 39% of the year's.** [CORRECTED in reconciliation pass: the headline was "NVD covers roughly a quarter of new CVEs", with no window. The 27.6% below is a September to November figure. NVD CPE configuration coverage, one figure per window, all as measured on 2026-12-24 (statuses are as of that day, so the younger windows can still rise): (1) every CVE with an NVD publication date from 2026-01-01 to 2026-12-24: 38.9% of non-rejected records, 48,750 of 125,283 (37.9% if the 3,180 rejected records stay in the denominator); (2) CVE-2026 identifiers in the NVD yearly feed: 38.3% of non-rejected records, 44,921 of 117,173; (3) September to November 2026: 27.6%, 13,891 of 50,305 with rejected records included (28.2% without them); (4) November 2026, whole month: 19.9%, 3,524 of 17,750; (5) the three days 2 to 4 November 2026: 33.5%, shown as 34%, 549 of 1,637; (6) 1 to 24 December 2026: 13.7%, 2,518 of 18,394. The figures do not contradict each other. Coverage falls with recency, from 60 to 72% for January to April publications (by publication month, non-rejected) to 20% for November and 14% for December, so the answer depends on the window. Quote 38 to 39% for "2026 so far" and 27.6% for "the most recent full quarter", and never quote a window figure without its window. [VERIFIED: fresh pull of all 128,463 records from https://services.nvd.nist.gov/rest/json/cves/2.0 by `pubStartDate` and `pubEndDate`, 65 requests, 20:33 to 20:42 UTC; yearly feed https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz, timestamp 2026-12-24T03:00 UTC]] For Sept to Nov 2026 (50,305 CVEs by NVD publication date): Deferred 39.8%, Analyzed 25.4%, Awaiting Analysis 20.4%, Received 9.7%, Rejected 2.2%, Modified 2.1%, Undergoing Analysis 0.4%. Records with `configurations`: 32.8% (Sept), 31.0% (Oct), 19.8% (Nov), 27.6% combined. AND plus non-vulnerable match: 2.9%, 1.9%, 1.3% of all records (7.2% of those with configurations). Coverage is decided by source: Microsoft 98%, Chrome 99.9%, Apple 100%, Android 100%, Adobe 88%, IBM 74%, Dell 71%, Oracle 62%; VulnCheck 14%, GitHub 18%, kernel.org 2.5%, VulDB 0.9%, Patchstack 0.0%, Wordfence 0.1%, WPScan 0.0%. [VERIFIED: computed from https://services.nvd.nist.gov/rest/json/cves/2.0] Added in verification: the list above shows only the extremes. Several infrastructure vendors sit in between or low for the same three months: GitLab 50.8%, HPE 36.4%, Cisco 35.2%, Mozilla 27.8%, Apache 24.5%, MITRE 11.7%, Red Hat 6.4%. "Big vendor" is therefore not a safe proxy for NVD coverage (note 02 reaches the same conclusion from the yearly feed). The API value `Deferred` is what the NVD site now labels "Not Scheduled" (note 02). [VERIFIED: recomputed from a fresh pull of the same windows, all counts identical] This matches NIST's stated scope since 2026-04-15: KEV, federal-use software and critical software are enriched, everything else is "Lowest Priority - not scheduled for immediate enrichment". The same notice says NIST "will no longer routinely provide a separate severity score" when the CNA supplied one, which is why NVD-authored CVSS falls to 2.3% in the November window. [VERIFIED: https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth]
7. **CNA data, not NVD, is now the primary applicability source.** Joining the same three months by CVE ID (49,189 non-rejected): CNA structured range 73.5%, NVD configurations 28.2%, both 22.8%, NVD only 5.4%, neither 21.1%. A CNA `cpeApplicability` block raises the chance of NVD configurations only from 24.0% to 36.4%. [VERIFIED: computed] The 73.5% counts only ranges with a real upper bound; with any structured range it is 75.0% and "neither" falls to 19.8%. [VERIFIED: recomputed]
8. **KEV is the one fully enriched subset.** 1,867 entries; additions per year 2021: 311, 2022: 555, 2023: 187, 2024: 186, 2025: 245, 2026: 383. Known ransomware use: 366 (19.6%). All KEV CVEs are Analyzed with configurations in NVD (100%), 72.9% with version bounds, 24.6% with the AND plus non-vulnerable pattern. In the CVE List only 43.2% have a structured CNA range (60.2% for entries added since 2025) and 1.3% (25 records) have a `configurations` text. [VERIFIED: computed from https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json and the sources above]
9. **EPSS concentrates risk in about 1% of CVEs.** 434,025 scored; 17,961 above 0.1 (4.14%); 4,506 above 0.5 (1.04%); 874 above 0.9. Of CVE-2026 IDs, 117,217 are scored, 453 exceed 0.1 and 161 exceed 0.5. 75.7% of KEV exceeds 0.1 and 52.2% exceeds 0.5. [VERIFIED: computed from https://epss.empiricalsecurity.com/epss_scores-current.csv.gz, URL taken from https://www.first.org/epss/data] Added in verification: EPSS is weaker on new exploited CVEs. Of the 276 CVE-2026 IDs added to KEV in 2026, 184 (66.7%) score above 0.1 today, 46.0% above 0.5, and 15 score below 0.01, and these are scores after the KEV listing, not before it. EPSS above 0.1 is a useful tier but would have missed a third of this year's KEV additions; it cannot be the only gate. [VERIFIED: recomputed from the same two files]
10. **Open remote checks cover under 1% of new CVEs.** nuclei-templates: 5,175 templates carry a CVE, 5,121 distinct CVEs (CVE-2024: 654, CVE-2025: 474, CVE-2026: 887), 96% of them HTTP. That is 0.75% of records published in 2026. KEV overlap: 624 (33.4% of KEV; 45.2% of 2026 additions). Nuclei plus Metasploit plus Exploit-DB together reference 32,995 CVEs and 976 KEV entries (52.3%); 891 KEV CVEs appear in none. [VERIFIED: computed from https://github.com/projectdiscovery/nuclei-templates (clone), https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json, https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv]
11. **Triage signals are nearly universal.** CISA-ADP SSVC is on 92.0% of 2026 records: Exploitation none 79.7%, poc 20.0% (23,065), active 0.25% (287); Automatable yes 24.4%. Of 2026 records with a CVSS vector (93.5%), 78.4% are AV:N, 45.5% AV:N with PR:N, 31.0% AV:N, PR:N and UI:N. [VERIFIED: computed]
12. **CISA stopped adding CPEs.** ADP-supplied `affected[].cpes`: 17,318 records in 2024 (all CISA-ADP), 1 in 2025, 0 from CISA in 2026 (1,160 from `redhat-SADP`). [VERIFIED: computed] CISA states the cut-off itself: "as of December 10, 2024, CISA will no longer be adding CPE strings to the enriched dataset." [VERIFIED: https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md]

## Source catalog (as used here)

| Name | URL | Format | Access used | Auth and limits | Licence | Cadence | Covers | Gaps and gotchas |
|---|---|---|---|---|---|---|---|---|
| CVE List | codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main | tar.gz of one JSON 5.x file per CVE | one GET, streamed through `tarfile` | none; github.com HTML and api.github.com returned 403 here, codeload and raw work | not checked here (see note 01) | continuous; newest record update 2026-12-24T17:59:43Z, 12 minutes before download | CNA and ADP containers | 233 MB compressed; commit id is in the tar pax header; six-digit IDs |
| NVD CVE API 2.0 | services.nvd.nist.gov/rest/json/cves/2.0 | JSON | GET with `pubStartDate`, `pubEndDate`, `startIndex` | no key used; 7 s spacing | not checked here (see note 02) | continuous (response `timestamp` is live) | CNA data passthrough, NVD configurations, KEV fields | docs site is a JS app; no status filter; 6 MB pages |
| CISA KEV | cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | JSON, 2.0 MB | one GET | none | not checked here | not measured; `dateReleased` 2026-12-23T17:48Z | 1,867 exploited CVEs | vendor and product are free text; differs from NVD `hasKev` by 2 |
| EPSS | epss.empiricalsecurity.com/epss_scores-current.csv.gz | gzip CSV, 3.0 MB | one GET (redirects to dated file) | none; API is lookup only | not checked here | daily | 434,025 CVEs, score and percentile | model changed 2026-06-15 (v5), time series break |
| nuclei-templates | github.com/projectdiscovery/nuclei-templates | YAML | `git clone --depth 1` (107 MB) | none | MIT (LICENSE.md in the clone) | not measured; last commit 2026-12-24T12:17Z | 14,717 templates, 5,121 CVEs | 96% HTTP; also ships `cves.json` index (5,053 lines) |
| OSV | storage.googleapis.com/osv-vulnerabilities/ | zip of JSON per ecosystem | HTTP range reads of zip directories | none | per source database, not checked here | `all.zip` rewritten minutes before the read | 49 ecosystems, 2.77 M records | counts dominated by container distros and malware records |
| Metasploit metadata | raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json | JSON | one GET | none | not checked here | not measured | 7,304 modules | index only was read |
| Exploit-DB index | gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv | CSV, 10.8 MB | one GET | none | not checked here | not measured | 47,182 entries | only 235 entries dated 2026 |

## How to reproduce

```
S=<scratch dir>; A=/home/user/cve-scanner-research/analysis
curl -sSL -o $S/cvelist/cvelistV5-main.tar.gz https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main
python3 -I $A/01_cvelist_stats.py $S/cvelist/cvelistV5-main.tar.gz $S/out $A/results_cvelist.json
python3 -I $A/01b_cvelist_extras.py $S/cvelist/cvelistV5-main.tar.gz $S/out $A/results_cvelist_extras.json
python3 -I $A/07_cvelist_sizing.py  $S/cvelist/cvelistV5-main.tar.gz $S/out $A/results_cvelist_sizing.json
python3 -I $A/12_cna_cpeapplicability.py $S/cvelist/cvelistV5-main.tar.gz $A/results_cna_cpeapplicability.json
python3 -I $A/02_nvd_sample.py $S/nvd $A/results_nvd.json both
curl -sS -o $S/nvd/nvd_haskev_000000.json "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000&startIndex=0"
python3 -I $A/02b_nvd_join.py $S/nvd $S/out/cve_flags.json.gz $S/nvdsrc/sources.json $A/results_nvd_join.json
python3 -I $A/03_kev_epss.py $S/kev/kev.json $S/epss/epss_scores-current.csv.gz $S/out/cve_flags.json.gz $S/nvd $A/results_kev_epss.json
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates $S/nuclei/repo
python3 -I $A/05_nuclei_templates.py $S/nuclei/repo $S/kev/kev.json $A/results_nuclei.json $S/out/cve_flags.json.gz
python3 -I $A/06_sample_texts.py $S/out $A/samples_config_workaround_texts.json
python3 -I $A/09_text_boilerplate.py $S/out $A/results_text_boilerplate.json
python3 -I $A/08_osv_counts.py $S/osv $A/results_osv.json
python3 -I $A/10_exploit_source_counts.py $S/msf/modules_metadata_base.json $S/edb/files_exploits.csv $S/kev/kev.json $S/nuclei/repo $A/results_exploit_sources.json
python3 -I $A/11_merge_results.py $A        # writes results.json including the hand labels
```

The downloads were deleted after the run; the scripts, `results*.json`, `samples_*.json` and `cve_flags.json.gz` (1.3 MB, one bitmask per published CVE for joins by other analyses, flag names inside) remain. KEV and EPSS statistics share script 03; there is no script 04. The verification pass added independent re-implementations as `analysis/verify17_v_*.py` with outputs `verify17_results_cvelist*.json` and the labelled replication sample `verify17_samples_desc_random_80.json`.

## Measurement 1: CVE List

Script: `python3 -I analysis/01_cvelist_stats.py <tarball> <scratch> analysis/results_cvelist.json` (tarfile mode `r|gz`, nothing unpacked, 82 s). Follow-up passes: `01b_cvelist_extras.py`, `07_cvelist_sizing.py`, `12_cna_cpeapplicability.py`.

| Metric (share of PUBLISHED records) | 2024 | 2025 | 2026 |
|---|---|---|---|
| Total published | 39,923 | 48,149 | 125,269 |
| Distinct CNAs | 307 | 365 | 446 |
| At least one `affected` entry with real vendor and product | 81.14% | 87.60% | 93.93% |
| Structured range (`lessThan` or `lessThanOrEqual`) | 56.42% | 59.61% | 68.12% |
| ...with a real upper bound (not `*`) | 55.61% | 58.71% | 66.63% |
| Only bare `version` strings | 43.51% | 40.35% | 31.20% |
| ...exact enumerated versions | 20.16% | 21.77% | 15.56% |
| ...textual range in the string | 7.75% | 8.10% | 12.48% |
| ...placeholder only | 15.60% | 10.49% | 3.16% |
| No `versions` array | 0.07% | 0.04% | 0.68% |
| `versionType` present | 56.89% | 60.76% | 71.19% |
| `affected[].cpes` (CNA) | 2.81% | 3.99% | 9.68% |
| `cpeApplicability` (CNA) | 13.66% | 18.05% | 29.83% |
| Any CPE anywhere (CNA or ADP) | 59.13% | 22.04% | 39.55% |
| `configurations` non-empty | 0.50% (198) | 0.46% (222) | 0.97% (1,214) |
| `workarounds` non-empty | 1.73% (690) | 1.66% (800) | 3.43% (4,298) |
| `solutions` non-empty | 10.61% | 5.99% | 10.60% |
| `programFiles` | 10.92% | 12.07% | 11.74% |
| `programRoutines` | 0.17% | 0.12% | 1.31% |
| `modules` | 2.95% | 5.88% | 6.46% |
| `repo` | 12.27% | 13.56% | 18.90% |
| `packageName` | 12.83% | 16.49% | 11.24% |
| `packageURL` | 0.07% | 0.19% | 9.31% |
| `platforms` | 5.64% | 5.32% | 7.47% |
| Reference tagged `patch` (CNA) | 2.20% | 5.77% | 17.76% |
| Reference URL that is a commit, PR or patch (regex) | 17.78% | 19.22% | 27.40% |
| CISA-ADP container | 99.69% | 93.94% | 92.03% |
| SSVC | 99.69% | 93.94% | 92.03% |
| CNA CVSS / CNA CWE | 70.0% / 64.2% | 76.0% / 72.2% | 78.6% / 76.4% |

Details:

- `versionType` values, 2026 (records using each): semver 49,202; custom 35,629; git 13,631; original_commit_for_fix 11,863; rpm 2,437; maven 600; python 288; date 232. "custom" is a free string, so 28% of records declare an ordering the consumer has to guess.
- Textual ranges: 15,839 records in 2026 have range text in `version` and no structured range; 14,246 (89.9%) match `^(>=|<=|>|<|=) v (, (>=|<=|>|<) v)*$`. The rest are prose such as "All driver versions prior to N.N", "Versions N.N.N and earlier", "N.N.N to N.N.N", "RN.N with Jumbo Hotfix Take N or below". In 2024 only 65.9% parsed. The 15,839 (12.64%) is slightly larger than the 12.48% table row because it includes about 200 records that mix textual and exact strings, which the table files under "exact"; within the exclusive 12.48% class 90.5% parse (11.29% of all records).
- Per-CNA habits decide everything. Structured-range rate among the 2026 top ten: VulnCheck 88.3%, GitHub_M 0.0% (always textual), Linux 100%, VulDB 0.0% (enumerates versions), Patchstack 99.9%, Microsoft 96.7%, Wordfence 99.7%, Chrome 100%, Oracle 39.1%, MITRE 21.7%.
- `cpeApplicability` is concentrated: Linux 11,938, VulnCheck 9,554, Microsoft 6,896, Oracle 4,884 make up 89% of the 37,363 records in 2026. 88.2% carry version bounds.
- `packageURL` took off in 2026 (11,657 records, 9.31%, against 0.07% in 2024 and 0.19% in 2025). All 2026 records are `dataVersion` 5.2.
- Pointers to richer advisories, added in verification: 19.6% of 2026 records (24,518) reference a GitHub Security Advisory URL and 27.5% (34,421) carry a reference tagged `vendor-advisory`. [VERIFIED: recomputed]
- Records with more than one `affected` entry: 24.3% in 2026; more than ten: 4.0% (4,972); maximum 2,480.
- `platforms` in 2026 is mostly Microsoft architecture labels ("x64-based systems" 5,954; "32-bit systems" 4,616; "arm64-based systems" 4,132), then linux 1,337, windows 1,140, macos 477.

Top 25 CNAs by records published:

- 2024: mitre 5,909; Patchstack 4,564; Linux 4,287; Wordfence 3,524; VulDB 2,930; GitHub_M 2,120; zdi 1,286; microsoft 1,095; WPScan 773; adobe 753; apple 596; ibm 504; oracle 370; cisco 361; intel 348; @huntr_ai 325; INCIBE 325; redhat 306; siemens 296; jpcert 281; Chrome 261; apache 261; talos 259; google_android 258; dell 258.
- 2025: Patchstack 7,006; VulDB 5,901; Linux 5,674; mitre 5,201; Wordfence 3,450; GitHub_M 2,866; microsoft 1,244; VulnCheck 1,072; adobe 829; apple 730; ibm 606; WPScan 595; zdi 487; INCIBE 404; @huntr_ai 356; icscert 333; oracle 314; redhat 300; google_android 286; siemens 276; cisco 274; intel 273; qualcomm 273; jpcert 270; fortinet 237.
- 2026: VulnCheck 15,473; GitHub_M 14,341; Linux 11,938; VulDB 7,946; Patchstack 7,196; microsoft 6,896; Wordfence 4,959; Chrome 4,928; oracle 4,893; mitre 3,920; WPScan 2,698; ibm 2,156; apache 2,061; redhat 1,974; apple 1,547; adobe 1,432; mozilla 1,215; dell 1,035; Joomla 775; cisco 755; icscert 626; CPANSec 622; GitLab 608; EEF 550; JetBrains 542.

WordPress plugin CNAs (Patchstack, Wordfence, WPScan) are 11.9% of 2026 and the Linux kernel 9.5%.

### Configurations and workarounds texts (2025 and 2026)

Scripts: `06_sample_texts.py` (seed 17), `09_text_boilerplate.py`, labels in `11_merge_results.py`; samples saved as `analysis/samples_*.json`.

`configurations`, population 1,436 (2025: 222; 2026: 1,214). Top CNAs: EEF 284, Juniper 194, Palo Alto 168, Arista 163, PostgreSQL 98, WatchGuard 70, Xen 68. CNAs with zero `configurations` texts in both years: Cisco, Fortinet, Microsoft, Red Hat, IBM, Oracle, F5, VMware, SAP, Siemens, Apache, GitLab, GitHub_M, Linux, ICS-CERT (VulnCheck: 1). Regex over the whole population: 7.9% "no special configuration" boilerplate (103 of them Palo Alto), 42.8% contain a config stanza, option name or CLI literal, 49.3% other prose. Most repeated text: "No special configuration is required to be affected by this issue." (84 records).

Hand labels, 40 random texts:

| Class | Count | Share |
|---|---|---|
| Machine-checkable precondition (feature enabled, setting value, deployment mode, exposed interface) | 25 | 62.5% |
| ...of which give the literal key, stanza or show command | 14 | 35.0% |
| Precondition on attacker privilege, application code usage or data shape, or too vague | 11 | 27.5% |
| Boilerplate (no configuration needed) | 3 | 7.5% |
| Version or platform restatement | 1 | 2.5% |

`workarounds`, population 5,098 (2025: 800; 2026: 4,298); Red Hat alone 1,985. Regex: at least 28.4% say no workaround exists, 26.2% contain a literal, 45.4% other prose. 32% of records share their text with five or more others; one Red Hat sentence ("Mitigation for this issue is either not available or...") appears 741 times in three variants. Hand labels, 20 random texts: 6 name a specific setting or command (30%, two borderline), 9 generic advice (45%), 5 no workaround or empty (25%).

`solutions` (16,167 texts) are upgrade instructions: Patchstack 4,446, IBM 2,475; 29% duplicated five or more times.

## Measurement 2: NVD API 2.0

Script: `02_nvd_sample.py` (windows by `pubStartDate` and `pubEndDate`, `resultsPerPage=2000`), `02b_nvd_join.py`. Statuses are as of 2026-12-24, not as of publication.

| Window | CVEs | Analyzed | Modified | Deferred | Awaiting | Received | Undergoing | Rejected | With configurations | AND + non-vulnerable |
|---|---|---|---|---|---|---|---|---|---|---|
| 2024-06 | 3,173 | 19.7% | 58.3% | 18.9% | 0 | 0 | 0 | 3.0% | 78.1% | 7.3% |
| 2025-06 | 3,799 | 58.5% | 6.7% | 31.7% | 0 | 0 | 0 | 3.1% | 65.2% | 10.5% |
| 2026-09 | 15,074 | 31.0% | 1.7% | 38.3% | 14.7% | 13.1% | 0.3% | 1.0% | 32.8% | 2.9% |
| 2026-10 | 17,481 | 26.8% | 4.2% | 41.9% | 18.5% | 6.0% | 0.2% | 2.5% | 31.0% | 1.9% |
| 2026-11 | 17,750 | 19.4% | 0.4% | 39.0% | 27.2% | 10.4% | 0.6% | 3.0% | 19.8% | 1.3% |

- Configurations exist only on Analyzed and Modified records (100% of them) and on no Deferred, Awaiting or Received record. The June 2024 and June 2025 windows both hold exactly 2,477 records with configurations; that is a coincidence (1,851 + 626 and 2,222 + 255).
- Among records with configurations, 62% to 89% have version bounds (lowest in the 2025-06 window); 3% to 6% are wildcard-only.
- NVD-authored CVSS: 59.1% (2024-06), 36.6% (2025-06), 2.3% (2026-11). NVD-authored CWE: 48.2%, 22.3%, 0.1%.
- Observed API fields: `affected[].affectedData` (CNA `affected` passed through, on 97% to 99% of records), `metrics.ssvcV203`, `cveTags`, and for KEV `cisaExploitAdd`, `cisaActionDue`, `cisaRequiredAction`, `cisaVulnerabilityName`.
- The documented limits (5 requests per rolling 30 s without a key, 120-day windows, 2,000 per page) come from the task brief and note 02; the NVD developer pages are a JavaScript application I could not render. [INFERENCE] No throttling at 7 s spacing. [VERIFIED: observed]

## Measurement 3: CISA KEV

Script: `03_kev_epss.py`.

- Top vendors: Microsoft 396 (21.2%), Cisco 106, Apple 99, Adobe 84, Google 78, Oracle 46, Apache 45, Ivanti 38, Fortinet 34, Linux 33, Citrix 27, D-Link 26, VMware 26, Mitel 20, SonicWall 20. 312 distinct `vendorProject` values. Top product: Microsoft Windows 177.
- New fields seen: `forensicTriage` (Yes on 162) and `cwes` (empty on 175). 2026 `requiredAction` text cites BOD 26-04; median `dueDate` minus `dateAdded` is 3 days in 2026 against 21 days in 2022 to 2025.
- 276 of 383 additions in 2026 are CVE-2026 IDs.

| KEV CVEs with... | All 1,867 | Added 2025 or later (628) | All published CVEs |
|---|---|---|---|
| Real vendor and product (CNA) | 66.4% | 87.1% | 60.9% |
| Structured CNA range | 43.2% | 60.2% | 38.8% |
| `configurations` text | 1.3% (25) | 1.9% (12) | 0.5% |
| `workarounds` text | 3.2% | 5.6% | 1.7% |
| CNA `cpeApplicability` | 14.3% | 23.3% | 12.5% |
| Reference tagged `patch` | 8.5% | 15.1% | 6.3% |
| NVD configurations | 100% | 100% | not measured for all years |
| NVD AND + non-vulnerable | 24.6% | n/a | n/a |

Conflict: NVD `hasKev` returns 1,869 CVEs. CVE-2026-80325 and CVE-2026-80326 (Ping Identity PingIDM, `cisaExploitAdd` 2026-12-04) are not in the KEV JSON dated 2026-12-23. I did not determine whether CISA removed them. Added in verification: both are also absent from CISA's CSV feed and from the `cisagov/kev-data` mirror (same catalog version 2026.12.23), and their CISA-ADP containers in the CVE List carry SSVC `Exploitation: none` (timestamp 2026-12-18) and no KEV block. [VERIFIED: https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv ; https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json ; https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/80xxx/CVE-2026-80325.json] So CISA no longer lists them and NVD's `cisa*` fields are stale for these two; the likely cause is a removal after listing, but no CISA removal notice was fetched. [INFERENCE] Build rule: take KEV membership from CISA's file, not from NVD `hasKev`.

## Measurement 4: EPSS

Thresholds: above 0.01: 152,945 (35.2%); 0.05: 31,728 (7.3%); 0.1: 17,961 (4.1%); 0.2: 10,487; 0.5: 4,506 (1.0%); 0.9: 874 (0.2%). Median 0.00592. By CVE ID year (scored, above 0.1, above 0.5): 2024: 38,524, 930, 312; 2025: 43,811, 718, 182; 2026: 117,217, 453, 161. Of the 4,506 CVEs above 0.5, 975 (21.6%) are in KEV; 54 KEV CVEs score below 0.01. FIRST states the API is for lookup and the CSV for bulk use. [VERIFIED: https://www.first.org/epss/data]

## Measurement 5: nuclei-templates

Script: `05_nuclei_templates.py` (YAML parsed with `yaml.safe_load`, never executed). Licence: MIT.

- 4,955 templates have `info.classification.cve-id`; 220 more carry the CVE only in the template `id`. By directory: http 4,991; network 69; javascript 51; code 43; headless 12; dast 8.
- Distinct CVEs by CVE year: 2020: 340; 2021: 564; 2022: 577; 2023: 593; 2024: 654; 2025: 474; 2026: 887.
- Share of published records covered: 2024: 1.52%; 2025: 1.18%; 2026: 0.75%.
- KEV overlap by year added: 2021: 107 of 311; 2022: 123 of 555; 2023: 57 of 187; 2024: 77 of 186; 2025: 87 of 245; 2026: 173 of 383.
- 1,337 CVE templates (25.8%) are WordPress. `metadata.verified: true` on 3,317 (64%). 597 tagged intrusive, 569 authenticated, 150 passive.
- Version comparison is growing: `compare_versions(` appears in 118 of 853 templates in `http/cves/2026` (13.8%), against 35 of 449 for 2025 and 29 of 633 for 2024 (`grep -l compare_versions -r http/cves/<year>`).

## Measurement 6: other sizing counts

- **OSV** (`08_osv_counts.py`, ZIP central directory read by HTTP range request, no archive downloaded): root `all.zip` 2,770,578 records; 49 ecosystems summing to 3,222,929. Largest: Chainguard 1,639,413; Wolfi 402,672; npm 234,855; MinimOS 191,359; GIT 135,983; Ubuntu 82,538; Debian 82,450; TuxCare 38,937; Linux 37,137; WordPress 32,602; PyPI 27,453; Red Hat 27,196; SUSE 26,704; Go 10,292; Packagist 7,659; Maven 7,427; RubyGems 5,624; crates.io 3,366; NuGet 2,089. ID prefixes show what the counts mean: npm is 226,401 `MAL-` (malicious package) records and 8,452 `GHSA-`; PyPI is 12,296 `MAL-`, 8,030 `PYSEC-`, 7,115 `GHSA-`. [VERIFIED: computed from https://storage.googleapis.com/osv-vulnerabilities/]
- **Metasploit** (`10_exploit_source_counts.py`): 7,304 modules (2,740 exploit, 1,392 auxiliary), 3,168 with a CVE reference, 1,797 with a `check` method, 3,283 distinct CVEs, 131 CVE-2026 IDs, KEV overlap 560 (30.0%).
- **Exploit-DB**: 47,182 rows, 28,160 distinct CVEs, 235 rows published in 2026, KEV overlap 485 (26.0%).

## Real samples

CNA record with structured range, config stanza and boilerplate workaround (CVE-2026-101986, Juniper):

```json
"affected":[{"defaultStatus":"unaffected","product":"Junos OS","vendor":"Juniper Networks",
  "versions":[{"lessThan":"23.2R2-S7.7","status":"affected","version":"0","versionType":"custom"}, ...]}],
"configurations":[{"lang":"en","value":"[ system services web-management ... ]"}],
"workarounds":[{"lang":"en","value":"There are no known workarounds for this issue."}]
```

Textual range (CVE-2026-62994, GitHub_M): `{"vendor":"coredns","product":"coredns","versions":[{"version":">= 1.9.4, < 1.14.5","status":"affected"}]}`

Richest shape seen (CVE-2026-48859, EEF): `cpes`, `modules`, `packageName`, `packageURL`, `programFiles`, `programRoutines` (`ssh_auth:check_password/3`), `repo`, `versionType: "otp"`, `cpeApplicability`, and `configurations`: "The SSH daemon must be configured with the user_passwords or password option for password authentication. Systems using the pwdfun option instead are not affected."

NVD platform pattern (CVE-2026-12423): `{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:redhat:satellite:*:...","versionStartIncluding":"6.16","versionEndExcluding":"6.16.4"}]},{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:redhat:enterprise_linux:8.0:..."}]}]}`

CISA-ADP SSVC: `{"type":"ssvc","content":{"options":[{"Exploitation":"none"},{"Automatable":"yes"},{"Technical Impact":"total"}],"role":"CISA Coordinator","version":"2.0.3"}}`

KEV entry keys: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage, notes, cwes`. First entry: `CVE-2026-156442` (six-digit sequence).

EPSS: `CVE-1999-0001,0.04753,0.92364` under header `cve,epss,percentile`.

Nuclei classification block: `cve-id: CVE-2026-30965`, `epss-score: 0.01431`, `cwe-id: CWE-863`, `metadata.verified: true`, `shodan-query: ...`.

## Caveats

- Presence is not correctness. Nothing here validates that a range or CPE is right; `version: "0"` with `lessThan` asserts "everything earlier", which CNAs often cannot know.
- Year buckets use `datePublished`; 2026 includes backfilled old IDs (VulnCheck published CVE-2018 and CVE-2020 IDs in 2026). 2026 is incomplete (to Dec 24).
- "Real vendor and product" is a placeholder blacklist, not a check that the name maps to an installed product. The commit-URL regex is approximate.
- Hand samples are small (40, 20, 30, 60), single rater, with class boundaries that are judgment calls; intervals are wide. The 60-record sample read only the first 1,500 characters of each description.
- The regex classes for boilerplate undercount (variants such as "Red Hat has not identified any known mitigations" are missed).
- NVD numbers are a point-in-time view of a moving queue; older windows had two more years to be enriched. NVD "published" is NVD's date, so monthly totals differ slightly from the CVE List (15,074 against 14,923 for September).
- Nuclei counts are CVE-tagged templates, not validated detections; version-compare templates are counted as coverage.
- OSV counts are records, not vulnerabilities: aliases, per-distro duplicates and malware records inflate them.
- The verification pass re-ran everything about 30 to 45 minutes later on a newer CVE List commit (`744d85c6`, 453,731 records). Counts that moved: 2026 total 125,270, December 18,209, VulDB 7,947, OSV `all.zip` 2,770,642. All percentages were unchanged at the precision shown.

## Implications for building the product

**Version detection.**
- Make the CVE List `affected` block the primary applicability feed and NVD a secondary enrichment. A parser for `lessThan` ranges, the comparator-string grammar and enumerated versions covers about 93% of 2026 records; budget a per-CNA normaliser for the top 25 CNAs (80.7% of volume) and an LLM or rule fallback for the rest.
- Product identity is the real gap: 39.6% of 2026 records have any CPE, 9.3% a purl, and NVD CPEs exist for about 28% of September to November publications (38 to 39% of everything published in 2026, see key finding 6) [CORRECTED in reconciliation pass: window added]. The product needs its own mapping from vendor and product strings to installed-software fingerprints.
- `versionType: custom` (28% of records) and vendor schemes (Junos `23.2R2-S7.7`, hotfix takes, OTP) need product-specific comparators; a generic semver compare will be wrong.

**Configuration-condition detection.**
- There is no feed to consume. Roughly 1% of records use `configurations`, 0.6% usefully. The base rate of CVEs with a stated precondition is far higher (about 8% explicit, perhaps 18% including implicit optional features), so the conditions must be extracted from descriptions, workarounds and vendor advisories. This is a differentiator precisely because the data is not structured anywhere.
- Where vendors publish literal stanzas or option names (Juniper, Arista, EEF, PostgreSQL and Xen in `configurations`; Splunk via the Cisco CNA and Red Hat in `workarounds`), translation into a config check is nearly mechanical; start there. WatchGuard and Palo Alto name the feature in prose. Workarounds that name a setting (about 26% to 30% of texts) are a second source, read as the inverse condition.
- "No special configuration is required" is itself a useful, machine-detectable label (default-vulnerable).

**Content update pipeline.**
- Plan for 17,000 to 18,000 new CVEs per month (575 per day in November, 759 per day in December so far), plus modifications. Per-CVE human authoring is impossible; per-CVE bespoke checks for all of them are unnecessary.
- Modifications outnumber new records, added in verification. The NVD dashboard counts 17,793 new and 31,050 modified CVEs received last month, and 128,425 new against 718,404 modified this year. How many of those modifications touch applicability data rather than ADP additions such as SSVC was not measured. [INFERENCE: probably a minority] In the CVE List, at least 4,793 records published before November 2026 have a CNA container last updated in November; this is a lower bound because only the latest update date is kept. The pipeline needs change detection on the `affected` block, not just an intake of new IDs. [VERIFIED: https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/received ; recomputed from the CVE List]
- Tier by cheap signals present on more than 90% of records: SSVC (20% poc, 0.25% active), KEV (383 per year), EPSS above 0.1 (453 CVE-2026 IDs), AV:N with PR:N (45%). Combine them: EPSS above 0.1 alone catches only two thirds of this year's KEV additions (finding 9). Generic data-driven version rules for everything; authored configuration or remote checks for the few thousand that matter.
- KEV is tractable in full: 30 to 35 additions a month, all with NVD CPE data and usually a vendor advisory.

**AI authoring.**
- Inputs per record are thin: 27.4% link a commit or patch, 17.8% tag a patch reference, 11.7% name `programFiles`, 1.3% `programRoutines`. An agent must fetch the vendor advisory and the diff; the CVE record is a pointer, not a specification.
- Existing open checks are a small validation corpus, not a base: under 1% of 2026 CVEs have a nuclei template and 48% of KEV has no nuclei, Metasploit or Exploit-DB entry.
- The hand-labelled samples here (150 items: 40, 20, 30 and 60; corrected from "130" in verification; 230 with the 80-record replication sample) are a seed for an extraction benchmark; precision of a naive regex (80%) and its poor recall (2 of 5) set the baseline an LLM extractor has to beat.

## Open questions

1. How accurate are CNA ranges for the high-volume CNAs (VulnCheck, GitHub_M, VulDB, Patchstack)? Needs a ground-truth comparison against vendor advisories or fixed-version package data.
2. What is the true base rate of configuration-conditional CVEs among the ones worth a check (KEV, EPSS above 0.1)? The 60-record estimate is too wide (10.6 to 29.9%); a 400-record labelled sample would narrow it to about plus or minus 4 points.
3. How often does the vendor advisory contain a checkable condition when the CVE record does not? Cisco, Fortinet, Microsoft, F5, VMware and Red Hat put nothing in `configurations`, yet their advisories are known for "determine whether the device is vulnerable" sections. [ASSUMPTION: from experience with those advisories, not measured here]
4. Does the second-half 2026 volume persist, and does CISA-ADP SSVC keep up at 92% coverage?
5. Why are two CVEs flagged by NVD `hasKev` absent from the KEV JSON? Partly answered in verification (Measurement 3): CISA's JSON, CSV and GitHub mirror all omit them and CISA-ADP marks them `Exploitation: none`; whether CISA published a removal notice is still open.
6. Not measured here, and needed before the applicability design is fixed: how many 2026 CVEs have a structured range in OSV or GHSA (only the 19.6% GHSA reference rate was measured), how much vendor CSAF or VEX product-status data covers the vendors with empty `configurations` fields, and how often CNA ranges are correct.

## References

- CVE List: https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main ; sample records under https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/
- NVD: https://services.nvd.nist.gov/rest/json/cves/2.0 (with `pubStartDate`, `pubEndDate`, `resultsPerPage`, `startIndex`, `hasKev`) ; https://services.nvd.nist.gov/rest/json/source/2.0 ; https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth
- CISA KEV: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- EPSS: https://www.first.org/epss/data ; https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
- Nuclei: https://github.com/projectdiscovery/nuclei-templates
- OSV: https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt and `<ecosystem>/all.zip`
- Metasploit: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json
- Exploit-DB: https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv
- Scripts and results: `/home/user/cve-scanner-research/analysis/` (`01_` to `12_*.py`, `results.json`, `results_*.json`, `samples_*.json`)
- Added in verification: https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md (CISA-ADP CPE cut-off) ; https://nvd.nist.gov/public/service/rest/json/nvd/dashboard/vulns/received (NVD new and modified counters) ; https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv ; https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json

## Verification log

Adversarial re-check on 2026-12-24, about 30 to 45 minutes after the original run. Method: every source was downloaded again and the statistics were recomputed with independently written scripts (`analysis/verify17_v_*.py`), not by re-running the original ones. CVE List snapshot for the re-check: commit `744d85c6a79f37ea87bfa2ab9595c2c460982c61`, 453,731 records, newest `dateUpdated` 2026-12-24T18:30:16Z. The original scripts were read for logic errors; none was found that changes a reported number. Two wording or arithmetic errors were corrected ("130 items" is 150; `packageURL` did not first appear in 2026) and a dozen verified facts were added (marked "added in verification" in the text).

| # | Claim checked | Verdict | Evidence |
|---|---|---|---|
| 1 | PUBLISHED by year 2024: 39,923; 2025: 48,149; 2026: 125,269; monthly 4,302 to 18,208; top 10 CNAs 65.9%, top 25 80.7%, 446 CNAs | Confirmed (125,270 and 18,209 on the newer commit; shares identical). Cross-check: NVD counts 128,452 CVEs published in 2026 including rejected ones. Added: 6.3% of 2026 publications are pre-2026 IDs | https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main ; https://services.nvd.nist.gov/rest/json/cves/2.0 |
| 2 | 2026 affected data: real vendor and product 93.9%, structured range 68.1%, textual 12.5% (89.9% parse), exact 15.6%, placeholder 3.2%, versionType 71.2%; 2024 values | Confirmed to two decimals. Clarified: 89.9% belongs to the 12.64% definition; "about 93% machine-usable" is 91% to 95% depending on strictness | same tarball, `verify17_v_cvelist.py`, `verify17_v_cvelist2.py` |
| 3 | `configurations` non-empty 0.50%, 0.46%, 0.97% (1,214); 53 CNAs, seven supply 72%; Cisco, Fortinet, Microsoft, Red Hat, IBM, Oracle, F5, VMware supply none | Confirmed (198, 222, 1,214; top seven 72.3%; the eight named CNAs have zero in all three years while publishing 135 to 6,896 records each in 2026) | same tarball |
| 4 | Hand labels on 40 `configurations` texts: 25 checkable, 11 privilege or code usage, 3 boilerplate, 1 version restatement; Wilson 47 to 76% | Confirmed as arithmetic; all 40 texts and labels re-read, two or three are borderline either way, which does not move the estimate outside its interval | `analysis/samples_config_workaround_texts.json` |
| 5 | 60-record random sample: 8.3% explicit, 18.3% with implicit; none used `configurations`; strict regex hits 2.77% | Confirmed and replicated: regex count 3,470 reproduced; a fresh 80-record sample labelled by a second rater gave 6.3% to 8.8% explicit and 15.0% to 17.5% combined | `analysis/verify17_samples_desc_random_80.json` |
| 6 | CNA `cpeApplicability` on 29.8% (37,363), four CNAs supply 89%, never AND plus non-vulnerable; CISA-ADP CPEs 17,318 in 2024, 1 in 2025, 0 in 2026 | Confirmed and strengthened: the 562 AND blocks (552 in 2026, 10 in 2025) all wrap one node of application CPEs, no ADP container has `cpeApplicability`; CISA's README dates the CPE cut-off to 2024-12-10 | same tarball ; https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md |
| 7 | NVD Sept to Nov 2026: 50,305 CVEs; Deferred 39.8%, Analyzed 25.4%, Awaiting 20.4%, Received 9.7%; configurations 32.8%, 31.0%, 19.8% (27.6%); AND plus non-vulnerable 2.9%, 1.9%, 1.3%; 2024-06 78.1%, 2025-06 65.2% | Confirmed exactly on a fresh pull of all five windows (30 requests) | https://services.nvd.nist.gov/rest/json/cves/2.0 |
| 8 | NVD coverage by source (Microsoft 98%, Chrome 99.9%, Apple 100%, Adobe 88%, IBM 74%, Oracle 62%; VulnCheck 14%, GitHub 18%, kernel.org 2.5%, VulDB 0.9%, Patchstack 0.0%, Wordfence 0.1%); join 73.5%, 28.2%, neither 21.1% | Confirmed. Added the middle group the note left out: GitLab 50.8%, HPE 36.4%, Cisco 35.2%, Mozilla 27.8%, Apache 24.5%, Red Hat 6.4% | same API ; https://services.nvd.nist.gov/rest/json/source/2.0 |
| 9 | NIST scope since 2026-04-15 and the "Lowest Priority - not scheduled for immediate enrichment" wording | Confirmed, wording matches the notice. Added: NIST no longer routinely provides its own severity score | https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth |
| 10 | KEV 2026.12.23: 1,867 entries; additions per year; vendors; ransomware 366 (19.6%); join 43.2%, 60.2%, 25 with `configurations`, NVD configurations 100%, AND plus non-vulnerable 24.6% | Confirmed exactly, including 1,869 from `hasKev` and the two PingIDM CVEs. Added evidence that CISA no longer lists those two | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json ; NVD `hasKev` |
| 11 | EPSS v2026.06.15: 434,025 scored; 17,961 above 0.1; 4,506 above 0.5; 874 above 0.9; CVE-2026: 453 and 161; KEV 75.7% above 0.1; 21.6% of above-0.5 in KEV; v5 since 2026-06-15; API is lookup only | Confirmed exactly. Added: only 66.7% of this year's CVE-2026 KEV additions exceed 0.1 | https://epss.empiricalsecurity.com/epss_scores-current.csv.gz ; https://www.first.org/epss/data |
| 12 | nuclei-templates commit 0ccb2e1b: 5,175 CVE templates, 5,121 CVEs, 96% HTTP, 26% WordPress, 0.75% of 2026 records, KEV overlap 624; `compare_versions` counts; MIT | Confirmed with a regex-based recount (5,175; 5,121; http 4,991; KEV 624; 118 of 853) | https://github.com/projectdiscovery/nuclei-templates (clone) |
| 13 | Metasploit 7,304 modules and 3,283 CVEs; Exploit-DB 47,182 rows and 28,160 CVEs; union covers 976 KEV CVEs (52.3%), 891 in none | Confirmed (union 32,994 by my regex against 32,995) | https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json ; https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv |
| 14 | SSVC on 92.0% of 2026 records: none 79.7%, poc 23,065, active 287; AV:N 78.4%, AV:N with PR:N 45.5% of scored; commit or patch link 27.4%; `programFiles` 11.7%; `programRoutines` 1.3% | Confirmed (115,285 with SSVC; 91,876 and 53,262 of 117,123 scored; 34,324; 14,706; 1,644) | same tarball |
| 15 | Quoted samples (CVE-2026-101986, CVE-2026-62994, CVE-2026-48859, NVD CVE-2026-12423) and NVD field names `affected[].affectedData`, `metrics.ssvcV203`, `cveTags`, `cisaExploitAdd` | Confirmed against the live records | https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/101xxx/CVE-2026-101986.json ; NVD API |
| 16 | OSV: 49 ecosystems, crates.io 3,366, NuGet 2,089, `all.zip` 2,770,578 | Confirmed by downloading the two small archives and reading the ZIP64 directory of `all.zip` (2,770,642 half an hour later) | https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt |
| 17 | Extrapolation: about 0.6% of 2026 records carry a checkable condition in `configurations`, 8% to 18% in prose | Stays INFERENCE. Both inputs reproduce and the prose rate replicated in a second sample, but both rest on single-pass hand labels with wide intervals | rows 3 to 5 |
| 18 | "The hand-labelled samples here (130 items)" | Corrected: 40 + 20 + 30 + 60 = 150 | arithmetic |

Not verified in this pass: the regex shares for the whole `configurations` and `workarounds` populations (7.9%, 42.8%, 28.4%, 26.2%), the 20 workaround labels, `metadata.verified` and tag counts for Nuclei, and OSV ecosystems other than the two spot-checked. They keep their original tags on the strength of the scripts, which were read but not re-run.

### Reconciliation pass (2026-12-24 UTC)

A cross-note fact-check resolved contradictions that a completeness critic found between notes. Each row below was settled from a primary source fetched again in that pass, unless the row itself says otherwise; nothing was settled from memory. Changes are marked in the text above with "reconciliation pass". Working files: `/tmp/claude-0/s/972188543131/scratchpad/reconcile/` (scratch area, not durable).

| Item | Contradiction | Resolution | Evidence |
|---|---|---|---|
| k | NVD coverage headline: 27.6% here with the heading "roughly a quarter of new CVEs", 38 to 39% in notes 02 and 15, 34% in note 06 | Not a contradiction but unlabelled windows. One figure per window, all as of 2026-12-24: published in 2026 to date 38.9% of non-rejected records (48,750 of 125,283; 37.9% with rejected in the denominator); CVE-2026 identifiers in the yearly feed 38.3% (44,921 of 117,173); September to November 27.6% (13,891 of 50,305); November whole month 19.9% (3,524 of 17,750); 2 to 4 November 33.5%, shown as 34% (549 of 1,637); 1 to 24 December 13.7%. All earlier figures reproduce exactly. This note's 27.6% is the September to November figure; key finding 6 and the implication line now state the window. | https://services.nvd.nist.gov/rest/json/cves/2.0 (full pull of 128,463 records by publication-date window, 65 requests) ; https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz |
