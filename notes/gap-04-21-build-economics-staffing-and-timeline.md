# Gap 04-21. Build economics: cost model, staffing, phased timeline and build-versus-buy per layer

Research date: 2026-12-24 (UTC). Prices, filings, repository statistics and catalogue counts were pulled live in this session unless tagged otherwise.

## Scope

A cost and time estimate for building the product, with ranges, built from evidence: incumbent scale from SEC filings, open-source effort benchmarks from git history, a bottom-up pipeline cost at the December 2026 run rate (about 760 CVEs per day; 12 to 17 CISA KEV additions per week is used as a planning rate and is above the measured 2026 average of 7.5 per week, see finding 5), a staffing plan by function, a phased timeline tied to the parity metrics in note 15 section 7, build-versus-buy per layer, and a revenue sanity check. It does not repeat what notes 08, 12, 13, 14 and 15 establish; it uses their figures as inputs.

Number tags used throughout, in addition to the evidence tags:

- (M) measured: read from a primary filing, price list, API or repository in this session.
- (VC) vendor claim: a number a vendor states about itself.
- (E) estimate: my arithmetic or judgement; the inputs are stated.

Method notes that matter for trust:

- SEC data came from `data.sec.gov/api/xbrl/companyfacts/CIK##########.json`, `data.sec.gov/submissions/CIK##########.json` and the 10-K HTML under `www.sec.gov/Archives`, all HTTP 200 today with a generic descriptive User-Agent. The first round reported 403 on these filings; the data itself is not blocked.
- Repository statistics are from blobless bare clones (`git clone --bare --filter=blob:none`). "Human authors" means distinct author names not matching a bot pattern (`bot|dependabot|renovate|github-actions`); names are not de-duplicated, so counts are upper bounds. "Core" means a human author with 10 or more commits in the calendar year.
- No public source gives human review minutes per detection check. Every review-time figure below is an assumption with a stated range.
- Several startup facts exist only in aggregator pages or search summaries; they are tagged as not verified.
- A verification pass on 2026-12-24 re-fetched the primary sources and re-ran the statistics on fresh clones and downloads. Its corrections are marked "Verification:" in the text and listed in the Verification log at the end. The measured inputs held up; the corrections concern what the measurements can support.

## Key findings

### 1. Incumbent scale

Public companies, fiscal year 2025 (10-K) and nine months of 2026 (10-Q):

| | Tenable | Qualys | Rapid7 |
|---|---|---|---|
| Revenue FY2025 (M) | $999.4M | $669.1M | $859.8M |
| R&D expense FY2025 (M) | $223.7M | $117.3M | $190.7M |
| R&D as share of revenue (E) | 22.4% | 17.5% | 22.2% |
| R&D expense FY2020 (M) | $101.7M | $72.5M | $108.6M |
| Revenue, R&D for 9 months to 2026-09-30 (M) | $807.0M, $174.9M | $545.9M, $89.9M | $633.0M, $135.1M |
| Employees at 2025-12-31 (M) | 1,995 (949 outside the US) | 2,625 full-time | 2,613 full-time |
| R&D headcount (M) | not disclosed | 1,262 | 888 |
| R&D expense per R&D employee (E) | n/a | about $93k | about $215k |
| Customers (VC) | "over 40,000" | "over 10,000" | "more than 11,500" |
| Revenue per employee (E) | about $501k | about $255k | about $329k |

[VERIFIED: https://data.sec.gov/api/xbrl/companyfacts/CIK0001660280.json , CIK0001107843.json , CIK0001560327.json ; https://www.sec.gov/Archives/edgar/data/1660280/000166028026000005/tenb-20251231.htm ; https://www.sec.gov/Archives/edgar/data/1107843/000110784326000008/qlys-20251231.htm ; https://www.sec.gov/Archives/edgar/data/1560327/000156032726000008/rp-20251231.htm]

- Qualys states that about 78 percent of employees are outside the United States and 70 percent are in India, which explains the $93k figure. Rapid7 has 1,180 US and 1,433 international employees. These two ratios bracket the fully loaded cost of an R&D engineer (salary, benefits, stock compensation, tooling, allocated overhead): about $93k in a low-cost-region-heavy organisation and about $215k in a US and Europe-heavy one. [VERIFIED: same 10-Ks; the per-head division is mine]
- Verification: what is inside those ratios. R&D expense includes stock-based compensation of $56.5M at Tenable (25 percent of R&D), $20.1M at Qualys (17 percent) and $39.4M at Rapid7 (21 percent). Without it, cash R&D expense per R&D employee is about $77k at Qualys and about $170k at Rapid7. Rapid7 also capitalised $16.1M of internal-use software in 2025, which sits outside R&D expense; adding it back gives about $233k per head. The divisor is year-end headcount, not the average for the year. So $215k is a reasonable loaded figure for a US-heavy team that pays partly in equity, and about $170k is the cash equivalent. [VERIFIED: stock-based compensation tables and cash-flow text in the same three 10-Ks; the divisions are an INFERENCE]
- Verification: Rapid7 is smaller now than its 10-K headcount. Its 8-K of 2026-08-10 (Item 2.05) reports a board-approved "2026 Restructuring Plan" that "includes a reduction of the Company's workforce by approximately 12%", with $10M to $11M of charges, substantially complete by the end of the fourth quarter of 2026. The 2,613 and 888 figures are 2025-12-31 values; a 2026 per-head ratio cannot be computed until the next 10-K. [VERIFIED: https://www.sec.gov/Archives/edgar/data/1560327/000156032726000043/rp-20260807.htm ; https://www.sec.gov/Archives/edgar/data/1560327/000156032726000050/rp-20260930.htm] Press reports of a chief executive change and a sale process in 2026 were seen in search summaries only. [not verified]
- Tenable does not split headcount by function. At $215k to $300k per head its R&D organisation would be roughly 750 to 1,040 people (E). It says its R&D teams "maintain a significant presence in Tel Aviv, Israel". [VERIFIED: Tenable 10-K; the range is an INFERENCE]
- Detection research is a minority of R&D. Qualys claims "120+" researchers in its Threat Research Unit (note 15), which is about 9.5 percent of its 1,262 R&D staff (E). The rest build platform, agents, cloud services and adjacent products. [INFERENCE: division of a vendor claim by a filed number]
- Job postings confirm dedicated content teams but give no sizes. Rapid7's "Vulnerability Coverage team is responsible for delivering, expanding and maintaining Rapid7's extensive coverage portfolio", with "daily content packages" and "monthly Patch Tuesday coverage", using Python, Java, Ruby, AWS and Kubernetes; a separate "VM Policy Content" team handles CIS and STIG content. [VERIFIED via fetch summariser: https://www.builtinnyc.com/job/senior-software-engineer-python/8261897 (posting removed 2026-04-02); policy team from a search summary only] Tenable's board lists 53 openings today, one in Research. [VERIFIED: https://job-boards.greenhouse.io/tenableinc] Qualys "Signature Engineer" postings in Pune and a Greenbone posting that says checks are developed "daily in a large team" were seen in search summaries only. [not verified]
- Acquisition prices for adjacent capabilities, as "buy the company" reference points: Tenable paid $148.5M cash for Vulcan Cyber (February 2025) and $47.8M for Apex Security (June 2025); Rapid7 acquired Noetic Cyber on 2024-07-03 for a purchase price with an aggregate fair value of $51.2M, of which $38.6M was cash at closing, $12.1M contingent consideration and $0.5M deferred cash. (M) [VERIFIED: Tenable and Rapid7 10-Ks; the Noetic breakdown was added in verification, the first draft said "paid $51.2M"]

Private companies:

| Company | Funding | People | Other | Tag |
|---|---|---|---|---|
| Cogent | $42M Series A on 2026-02-18, $53M total, $11M seed | 37 at the Series A | launched July 2025; "dozens of Fortune 1000" customers (VC) | funding (M) [VERIFIED: https://www.securityweek.com/cogent-security-raises-42-million-for-ai-driven-vulnerability-management/ ; https://siliconangle.com/2026/02/18/cogent-security-raises-42m-scale-ai-agents-enterprise-vulnerability-remediation/ ; https://fortune.com/2026/02/18/exclusive-bain-and-greylock-bet-42-million-that-ai-agents-can-finally-fix-cybersecuritys-messiest-bottleneck/]; headcount from a search summary, not verified |
| ProjectDiscovery | $25M Series A, August 2023, led by CRV | under 100 | aggregators give $25M to $30M total | Series A (M) [VERIFIED: https://techcrunch.com/2023/08/17/projectdiscovery-raises-25m-to-launch-a-cloud-version-of-its-threat-scanning-platform/]; rest not verified |
| Detectify | $42M total as of September 2022 | 92 to 140 | 2,000 customers in 2022 (VC); Insight Partners majority stake October 2024 | total and customers [VERIFIED: https://techcrunch.com/2022/09/29/detectify-secures-10m-more-to-expand-its-ethical-hacking-platform]; headcount and stake from aggregators, not verified |
| Intruder | conflicting: $1.2M (Latka) versus $63M (StartupHub) | 67 to 84 | founded 2015; "over 3,000" customers (VC); revenue estimate about $16M | customers [VERIFIED: https://www.intruder.io/about , which now reads "Trusted by 3,000+ security and IT teams"]; everything else aggregator data, conflict unresolved. Verification: Intruder does not build its own detection engine. Its help centre says "we opted for four different scanners (OpenVAS, Nuclei, Tenable Nessus, and OWASP ZAP)"; the Pro, Enterprise and Vanguard plans are "Built upon Tenable Nessus", Cloud is OpenVAS plus Nuclei, Free is Nuclei. [VERIFIED: https://help.intruder.io/en/articles/2390040-what-scanning-engine-does-intruder-use ; https://help.intruder.io/en/articles/7019918-what-checks-does-intruder-run] |
| runZero | $15M Series A plus $5M seed | 68 | acquired by Dragos, press release dated 2026-09-21 | aggregator data, not verified; only the Dragos page title was readable (https://www.dragos.com/resources/press-release/dragos-acquires-netrise-and-runzero) |
| Greenbone | not venture funded as far as found | 138 employees today; 50 to 120 during 2023 (VC) | "over 1,000 customers", "more than 100,000 installations" (VC) | headcount (M) [VERIFIED: https://www.greenbone.net/en/career/ ; https://www.greenbone.net/en/blog/15-years-of-greenbone-look-back-at-2023/ ; https://www.greenbone.net/en/about-greenbone/] |

Greenbone filings: annual statements for 2022, 2023 and 2024 are listed in the German register. [VERIFIED: https://www.northdata.com/Greenbone+AG,+Osnabr%C3%BCck/HRB+218768 (figures are behind a paywall)] A search summary of a third-party copy of the 2023 management report gives revenue of EUR 7.884M in 2022 and EUR 9.300M in 2023, with a "considerable" loss forecast for 2024 because of development spending. The copy returned 403 here, so treat these as not verified. If right, a 120 to 138 person scanner vendor with its own feed runs on under EUR 10M of revenue. [not verified: handelsregister.ai and openregister.de both 403]

Reading (E): a venture-scale entrant in this market operates at 35 to 140 people. The public incumbents carry 900 to 1,300 R&D staff each, of which on the order of a tenth write detection content.

Verification: the 35 to 140 range is not evidence that a team of that size can build its own detection content. Of the six companies in the table, Cogent is not a scanner (SecurityWeek describes a system that "connects and normalizes vulnerability data across environments, handling scanner noise"), and Intruder runs on licensed and open-source engines (Tenable Nessus, OpenVAS, Nuclei, ZAP). Only ProjectDiscovery, Detectify and Greenbone in that table author their own check content, and their headcounts are aggregator figures except Greenbone's 138. [VERIFIED for the Cogent and Intruder descriptions: https://www.securityweek.com/cogent-security-raises-42-million-for-ai-driven-vulnerability-management/ and the Intruder help-centre pages above; the reading is an INFERENCE]

### 2. Open-source effort benchmarks

Calendar 2026 to 24 December, measured from git history:

| Repository | First commit | Commits 2026 | Of which bots | Human authors | Core (10+ commits) | Non-test code |
|---|---|---|---|---|---|---|
| anchore/vunnel (feed providers) | 2022-11-30 | 426 | 296 | 14 | 3 | 24,396 lines Python (plus 24,422 test) |
| anchore/grype-db (DB build) | 2020-07-13 | 334 | 263 | 11 | 2 | 3,972 Go plus 2,478 Python |
| aquasecurity/trivy-db | 2019-10-22 | 52 | 4 | 22 | 1 | 13,340 Go (plus 14,671 test) |
| aquasecurity/vuln-list-update | 2019-04-30 | 47 | 3 | 13 | 1 | 7,713 Go |
| fleetdm/fleet, vulnerability paths only | 2021-07-29 | 108 | 0 | 27 | 4 | not counted |
| fleetdm/vulnerabilities, fleetdm/nvd | 2024-04-10, 2021-07-26 | 16, 20 | 0, 13 | 7, 7 | 0, 0 | not counted |
| anchore/grype (matcher) | 2020-05-26 | 470 | 268 | 50 | 4 | not counted |
| aquasecurity/trivy (scanner) | 2019-03-27 | 543 | 107 | 110 | 3 | not counted |
| osquery/osquery | 2014-07-30 | 322 | 4 | 85 | 7 | not counted |
| greenbone/openvas-scanner | 2005-11-06 | 1,054 | 149 | 19 | 7 | not counted |
| greenbone/notus-scanner | 2021-08-11 | 75 | 38 | 6 | 1 | not counted |

(M) [VERIFIED: clones of the named GitHub repositories on 2026-12-24; line counts from `codeload.github.com` tarballs of the default branches]

- The data layer that feeds two of the most used open-source scanners is kept alive by two to four core people per project, and most commit volume is dependency bots. Vunnel has had exactly 3 core human authors in each of 2023, 2024, 2025 and 2026; trivy-db and vuln-list-update have 1 to 2. (M)
- The same few people carry the whole stack. In 2026 the core authors of vunnel, grype-db and grype together are 4 distinct people; the core authors of trivy-db, vuln-list-update and trivy together are 3. (M) So a feed pipeline plus matcher plus scanner CLI, without credentialed collectors, remote checks or a management platform, is sustained by 3 to 4 core engineers at each vendor, with dozens of occasional contributors.
- Initial build is fast when the team already knows the sources. Vunnel's public history shows 10 providers (NVD, Alpine, Amazon, Debian, GitHub, Oracle, RHEL, SLES, Ubuntu, Wolfi) landing between 2022-12-09 and 2022-12-16, which is ported code, then 134 commits by 4 human authors in the first six months. Trivy-db had Alpine, Amazon, Debian, NVD, Red Hat and Ubuntu at its first commit and added Red Hat OVAL, Oracle OVAL, SUSE CVRF and Photon within 66 days. Fleet, which had NVD CPE matching from 2021, added OVAL (first commit 2022-06-07) and MSRC (2022-08-30) within three months of each other with one core author on those paths that year. (M)
- The long tail never stops. Vunnel added 10 providers in 2026 alone (Arch, Photon, Fedora, SecureOS, EOL data, govulndb, cve5 and others); trivy-db added Red Hat CSAF only on 2025-12-30 and SUSE CSAF on 2026-11-10; Fleet added OSV and Windows Office only in April 2026. (M)
- Remote check authoring. nuclei-templates received 13,017 non-merge commits in 2026. Corrected in verification: the first draft said 14 authors with 50 or more commits produced 11,441 of them (88 percent). The largest of those 14 is the CI identity "ghost" with 7,596 commits (58 percent of the total; subjects such as "chore: sign templates" and "chore: generate templates checksum"), and another is `github-actions[bot]` with 182. Excluding automation there are 5,234 human commits, and 12 author names with 50 or more commits made 3,753 of them (72 percent; two of the 12 names look like one person). Under `http/cves`, 1,394 template files were added in 2026 (848 in 2025) by 191 distinct commit emails; the top 12 authors added 941 (67.5 percent) and the single most productive added 213. (M) Staff versus community cannot be separated from git: only 4 addresses use the company domain and they account for 78 commits, so the email domain is not a usable signal. [VERIFIED: clone of https://github.com/projectdiscovery/nuclei-templates; classification limit is an observation] Verification: the file counts reproduce on a fresh clone (1,394 additions over 1,383 distinct paths in 2026, 848 in 2025, 191 emails, top 12 adding 941, top author 213; the directory grew from 3,600 to 4,937 YAML files). These rates cannot be called unassisted. Of the 1,382 commits that added files under `http/cves` in 2026, 38 (2.7 percent) carry explicit AI-tool attribution (17 authored as "Cursor Agent" or "Claude", 21 with a Claude co-author trailer), and a missing trailer proves nothing either way. The templates are also not all KEV-class and git does not show lab validation. Treat 200 per person-year as one prolific contributor's output with unknown tooling. [VERIFIED counts; the reading is an INFERENCE]
- Greenbone's VT team size is not public and its VTs are not developed in a public repository. [ASSUMPTION: nothing found]

Engineer-years to reproduce Tier 0 of note 15 (Linux packages and Windows KBs from feeds), three ways (E):

1. Maintainer ceiling: 3 core people for 4.1 years on vunnel is at most about 12 person-years, and all 3 are also core on grype (2 of them on grype-db), so the real figure is well below that.
2. Code size: the Linux and ecosystem data layer is 21,000 to 31,000 non-test lines with an equal amount of tests (trivy-db plus vuln-list-update at the low end, vunnel plus grype-db at the high end). Basic COCOMO (2.4 x KLOC^1.05) gives 59 to 88 person-months, or 4.9 to 7.3 person-years, which is conservative for this kind of code. (Line counts reproduced in verification from fresh tarballs: vunnel 24,396 non-test and 24,422 test, trivy-db 13,340 and 14,671.)
3. History: both projects were useful within 2 to 6 months with 2 to 4 people.

Estimate: 4 to 8 engineer-years for a production-grade Tier 0 data layer covering the major Linux distributions, the language ecosystems and Windows KB supersedence, with first useful output after about 2 engineer-years (4 engineers for 6 months), then 2 to 3 engineers permanently. This excludes the collectors and matcher on the scanner side, which belong to the engine team. [INFERENCE from the three measurements above]

Verification: the Windows part of that estimate is not measured. Neither vunnel (30 provider directories) nor trivy-db (`pkg/vulnsrc`) contains an MSRC or Windows KB source, so the 21,000 to 31,000 lines and the COCOMO result cover Linux distributions and language ecosystems only. The only Windows evidence here is Fleet's history (MSRC added 2022-08-30), whose code was not counted. Read "4 to 8 engineer-years" as measured for Linux and ecosystems and as an extrapolation for Windows KB supersedence. [VERIFIED: directory listings of both repositories at their default branches on 2026-12-24; the reading is an INFERENCE] "Core author" counts are commit authors with 10 or more commits; they show who writes code, not how many people the vendor employs on the product (reviewers, QA and release staff do not appear).

### 3. Bottom-up pipeline cost at about 760 CVEs per day

760 per day is 277,400 CVEs per year (E); the 2026 actual was 125,269 (note 15).

LLM list prices today, per million input and output tokens (M):

| Tier | Anthropic | OpenAI | Google | Open-weight, hosted |
|---|---|---|---|---|
| Frontier | Fable 5.2 and Mythos 5.2: $8 / $40 | gpt-6.3-astra: $8 / $40 | Gemini Carbon: $4 / $20 | Kimi K3: $3 / $15 |
| Mid | Opus 5.6: $4 / $20; Sonnet 5.6: $2 / $10 | gpt-6.2-sol: $2 / $10; gpt-6.1-terra: $1 / $5 | Gemini Neon: $3 / $15; Hydrogen: $1.50 / $7.50 | GLM-5.3: $1.26 / $3.96 |
| Small | Haiku 5.5: $0.10 / $0.50 (prompts up to 100K tokens) | gpt-6-luna: $0.10 / $0.50 | Gemini 3.5 Flash-Lite: $0.30 / $2.50 | DeepSeek V4.1 Flash: $0.30 / $1.20 |

Batch processing is 50 percent off at all three proprietary providers. Anthropic cache reads cost 0.05x input on Opus 5.6 and Sonnet 5.6 and 0.025x on Fable 5.2. Mythos 5.2 is limited to verified organisations. [VERIFIED: https://platform.claude.com/docs/en/about-claude/pricing ; https://developers.openai.com/api/docs/pricing ; https://aistudio.google.com/docs/pricing ; https://www.together.ai/pricing (the last three read through the fetch summariser)] Note 13's figures ($2/$10 and $8/$40) still hold.

Verification of the price table: the Anthropic, OpenAI and Together figures were re-read from raw page text and match; Google's page renders client-side and was re-read through a second summarising fetch with the same result. Three things the table leaves out matter for the arithmetic below. [VERIFIED: same URLs, raw text]

- Prompt-length bands. OpenAI charges "Long" rates on the whole request above 272,000 input tokens (gpt-6.3-astra $16/$60, gpt-6.2-sol $4/$15). Haiku 5.5 costs $0.50/$2.50 above 100,000 prompt tokens. Stage B at about 79K input tokens stays in the cheap band; agentic authoring runs with long contexts may not.
- Token counts are not portable. Anthropic states that Claude 4.7 and later models use a tokenizer that "produces approximately 30% more tokens for the same text". The 92.72K figure is NIST's count on its own stack, so stage A and B costs on current Claude models could be about 30 percent higher than the table shows. This does not change the conclusion.
- Together lists a newer DeepSeek V4.1 Flash build (1214) at $0.24/$0.96; the $0.30/$1.20 in the table is the 1017 build.

Self-hosted open-weight option (M for prices, E for the rest): Lambda rents H100 at $3.79 to $4.89 per GPU-hour and B200 at $7.69 to $7.99; Together dedicated H100 is $5.49. [VERIFIED: https://lambda.com/pricing ; https://www.together.ai/pricing] An 8 x H100 node at $4.59 is about $26,800 per month ($321,700 per year). Against GLM-5.3 serverless at a blended $1.67 per million tokens (85/15 input/output), the node breaks even at about 16 billion tokens per month. The whole enrichment workload below is 0.75 to 2.1 billion tokens per month. So a dedicated self-hosted cluster costs about 7 to 21 times more than per-token APIs at this volume, and the proprietary small models are cheaper per token than hosted open-weight small models. Self-hosting is justified by data control or offline operation, not by cost. [INFERENCE from verified prices; single-GPU throughput was not measured]

Verification: the prices and the arithmetic reproduce ($4.59 is Lambda's 8-GPU "HGX H100" instance rate; 4.59 x 8 x 730 is $26,806 per month; 16.1 billion tokens at $1.665 blended). The 7 to 21 times multiplier is specific to renting a whole 8-GPU node around the clock. It is not a general result. The model script behind this note also computed a single H100 at $4.89 per hour with an assumed 1,000 to 2,500 tokens per second of batched throughput: $0.54 to $1.36 per million tokens at full utilisation and $1.81 to $4.53 at 30 percent, which overlaps the $1.67 serverless price. Those rows were left out of the first draft. Cheaper capacity is also listed (Lambda H100 PCIe $3.79; Together GPU clusters H100 $3.99 on demand and $2.00 preemptible). So: at this volume a right-sized self-hosted deployment is roughly cost-neutral to several times dearer, depending on model size and utilisation, before the staff to run it. The decision to use APIs rests on operations effort and model quality, not on a 7 to 21 times price gap. [ASSUMPTION for throughput; INFERENCE for the range]

LLM cost per stage (E; token counts are assumptions except where noted):

| Stage | Volume per year | Tokens per item | Small | Mid ($2/$10) | Frontier ($8/$40) |
|---|---|---|---|---|---|
| A. Triage and routing of every CVE | 277,400 | 8K, 90/10 [ASSUMPTION] | $311 | $6,214 | $24,855 |
| B. Enrichment (affected product, ranges, preconditions) | 277,400 (all) or 97,000 (in-scope 35%) | 92.72K, 85/15 (NIST V-Etalon token count from note 13; split assumed) | $4,115 or $1,440 | $82,306 or $28,807 | $329,223 or $115,228 |
| C1. KEV-class authored checks with lab validation | 393 to 557 | 60% at $10, 40% at $120 per check | n/a | n/a | $21,000 to $30,000 |
| C2. Configuration predicates for vendor-stream CVEs | 1,500 to 6,600 | $2 to $5 per predicate [SPECULATION] | n/a | $3,000 to $33,000 | n/a |
| D. Multi-judge review of authored content | 2,000 to 7,000 | 3 judges x 30K tokens, about $1 per item at frontier prices | n/a | n/a | $2,000 to $7,000 |

Basis for C1: Detectify reports 450 validated tests in six months with "LLM costs running at just a few hundred dollars per month", which is roughly $3 to $10 per validated test (VC); CVE-Genie $2.77 and FORGE $1.50 per CVE; Anthropic's binary-only work at about $120 per PoC (note 13). [VERIFIED: https://labs.detectify.com/writeups/ai-agents-building-security-tests/ ; other figures from note 13] The 393 to 557 range is 12 to 17 KEV additions per week times the 63 percent that need an authored check (finding 5). Verification: 12 to 17 per week is a recent-peak planning rate, not the 2026 run rate. The KEV feed shows 383 additions in 2026 to 23 December (7.5 per week, weekly median 6), a mean of 11.1 over the last 12 full ISO weeks and 17.8 over the last 4, the latter driven by 37 in week 51. At the 2026 average the authored volume is about 240 checks per year, so the C1 row and the review estimate below are 1.6 to 2.3 times the measured year. That errs on the safe side for budgeting, but the range should not be read as observed demand. [VERIFIED: computed from the KEV feed, catalogVersion 2026.12.23] Detectify's page now redirects to https://detectify.com/blog/ai-agents-building-security-tests ; its summary says "first six months" and "70% of the tests needing no manual adjustments", the body says "a test period of just a few months" and "very limited manual adjustment", and the pipeline is described as running in "OpenAI-mini mode", which explains the low model bill.

Total LLM spend (E): about $60,000 (mid-tier model, in-scope enrichment only) to $160,000 (mid-tier, every CVE enriched) per year at 760 CVEs per day, about $250,000 with an upper-mid model, and about $425,000 only if every stage runs unbatched on a frontier model. Volume doubling roughly doubles these; batch APIs halve stages A and B. The realistic band of $60,000 to $250,000 is the fully loaded cost of roughly one engineer. Model spend is not the constraint; it is 1 to 4 percent of the programme.

Human review (the real cost):

- Data points. Detectify: every AI-built test is opened as a merge request and reviewed by a researcher; 70 percent needed "very limited manual adjustment" (VC). Intruder: "under an hour from NVD analysis to check completed and ready for QA", then engineers "review, test, and vet every check" (VC, note 13). AWS RuleForge: 336 percent productivity advantage over human authoring, and "the volume of CVEs processed for rule generation has been intentionally limited to prevent overwhelming human reviewers" (the paper withholds absolute counts). [VERIFIED: Detectify Labs page above; https://arxiv.org/pdf/2604.01977] None gives minutes per check. Verification: both quotes match the sources. Context for RuleForge: it produces web attack detection rules reviewed in Amazon's code review system, its production input is existing Nuclei templates ("The production RuleForge system relies on structured Nuclei templates"), and the 336 percent is a relative rate for the last four months of 2025. It is evidence that review capacity is the limit, not a measure of scanner-check authoring.
- Single-author baseline (tooling unknown, see finding 2): the most productive nuclei-templates author added 213 CVE templates in 2026, about 4 per week alongside other work (M).
- Assumptions used here: 1 to 3 hours of engineer time per KEV-class authored check (review, lab confirmation, negative test, release); 20 to 40 minutes per configuration predicate; 10 minutes per data-only KEV entry; 1,600 productive hours per engineer-year. [ASSUMPTION]
- Result (E): KEV weekly flow needs 0.25 to 1.0 FTE of review time, but a 24-hour median target needs a rota, so staff it with 2. Predicates need 0.3 to 2.8 FTE depending on volume and on whether 5 or 10 percent of vendor-stream CVEs are conditional. Generator exceptions and false-positive triage add about 1. Steady-state review is 4 to 6 detection engineers, before backlog work.

Infrastructure (M for unit prices, E for totals):

- Lab compute. Azure on-demand, East US: D2s v5 Linux $0.096 per hour, Windows $0.188; D4s v5 Linux $0.192; spot about one fifth of that. [VERIFIED: https://prices.azure.com/api/retail/prices] A vulnerable and patched pair for 3 hours costs $0.58 (Linux) to $1.13 (Windows) per validated check. A standing regression estate of 20 container hosts plus 100 Windows VMs costs about $198,000 per year always-on or $61,000 per year if the Windows hosts run 4 hours nightly. Licensed virtual appliances (firewalls, VPN gateways, ADCs) are the unknown; assume $50,000 to $200,000 per year. [SPECULATION for appliance licences] No lab-task note existed when this was written, so these are my own figures. Verification: the lab note now exists (gap-02-19) and disagrees on compute. It sizes a nightly run of about 2,000 fixtures at $10 to $25 per night, under $1,000 per month with storage, on one nested-virtualisation host, and concludes that entitlements, legal review and per-vendor harness work dominate. The $61,000 to $198,000 here is therefore an upper bound for an always-on estate, not the expected cost. The same note puts people time per fixture at 10 to 15 minutes (Linux), 30 minutes (Windows) and 30 to 60 minutes (appliance), plus 2 to 4 engineer-weeks to onboard each appliance line; all of those are tagged SPECULATION there. The Azure unit prices reproduce from the API. [VERIFIED for Azure prices; cross-note comparison is an INFERENCE]
- Content hosting. Using note 12's reference sizes (a 251-byte pointer, a 242 MB full database) and assuming a 250 MB full pack, a 10 MB daily delta and 12 polls per day [ASSUMPTION]: 10,000 scanners pulling the full pack daily move 75 TB per month; with deltas, 3 TB. Cloudflare R2 charges no egress, $0.015 per GB-month storage (rising to $0.0185 on 2027-01-01 for new subscriptions and on 2027-03-15 for existing ones) and $0.36 per million read operations, so 3.6 million pointer polls cost $1.30 per month. CloudFront flat-rate plans are $0, $15, $200 and $1,000 per month with 100 GB, 50 TB, 50 TB and 50 TB of transfer and 1M, 10M, 125M and 500M requests. [VERIFIED: https://developers.cloudflare.com/r2/pricing/ ; https://aws.amazon.com/cloudfront/pricing/] Two origins with deltas cost under $10,000 per year at 10,000 scanners. At 100,000 agents pulling full packs (750 TB per month) a metered CDN would run into five figures per month, which is the economic reason for deltas and for agents pulling from the customer's own scanner. [INFERENCE]
- Signing. AWS KMS keys are $1 per month each; AWS's own example prices a two-HSM CloudHSM cluster at $1.60 per HSM-hour, $2,380.80 per month, about $28,600 per year. [VERIFIED: https://aws.amazon.com/kms/pricing/] Offline root keys on hardware tokens cost little in equipment; the cost is a quarter of a security engineer for ceremonies, rotation and verifier tests. [INFERENCE]

Programme fees:

- PCI ASV: initial application $500, initial test for a new solution $16,500, annual requalification test $16,500, optional interim test or retest $8,250, ASV training $1,500 per person. (M) [VERIFIED: https://www.pcisecuritystandards.org/program_training_and_qualification/fees/]
- CIS SecureSuite Product Vendor: "Contact Us for Pricing"; the page refers to membership tiers up to 8. Not public. [VERIFIED: https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor]
- SOC 2: Drata quotes $12,000 to $20,000 for a Type 2 auditor fee, $5,000 to $25,000 for a gap assessment, $5,000 to $15,000 for a penetration test and about $25,000 first-year total for a small startup. (VC) [VERIFIED via fetch summariser: https://drata.com/grc-central/soc-2/how-much-does-a-soc-2-audit-cost]

Non-people run cost in total (E): $0.35M to $1.4M per year, about 5 to 16 percent of the people cost in finding 4. The sum is LLM $60k to $250k, lab $60k to $200k, appliance licences $50k to $200k, hosting and signing $10k to $40k, programme fees about $40k to $60k, Nmap OEM $18k to $60k, general product cloud and tooling $100k to $300k [ASSUMPTION], and at the top end an optional $259k commercial intelligence subscription (finding 6).

### 4. Staffing plan by function

FTE by phase (E). Loaded cost per FTE: $215k (Rapid7 ratio) or $93k (Qualys ratio).

| Function | Months 0 to 6 | Months 6 to 12 | Months 12 to 24 | Benchmark |
|---|---|---|---|---|
| Feed and normaliser engineering | 4 | 4 | 3 | vunnel 3 core, grype-db 2 to 3, trivy-db 1 to 2, Fleet vulnerability paths 0 to 4 |
| Engine and collectors (scanner, SSH, WinRM, SNMP and API collectors, agent, discovery) | 6 | 8 | 9 | core authors per year, 2022 to 2026: openvas-scanner 4 to 9, osquery 1 to 7, trivy 3 to 12, grype 4 to 6 |
| Detection research and review | 2 | 6 | 8 | Qualys "120+" (VC); finding 3 steady state 4 to 6 plus backlog |
| AI pipeline (agents, judges, evaluation harness) | 2 | 3 | 3 | none public |
| Lab and SRE | 2 | 3 | 4 | none public |
| Security (signing, supply chain, product security) | 1 | 2 | 2 | note 12 incidents |
| Legal, licensing, compliance | 0.5 | 0.5 | 1 | note 14; outside counsel on top |
| Product platform (results, API, UI, integrations), product and support. Not in the brief's list but required to ship | 3 | 6 | 9 | none public |
| Total | about 20 | about 32 | about 39 | |

Cost (E): about $4.3M per year at 20 FTE, $6.9M at 32 and $8.4M at 39 on the $215k basis; a 60/40 high-cost and low-cost mix is about $166k per head, or $6.5M per year at 39. Twenty-four months to the parity gates in finding 5 is 65 FTE-years (10 plus 16 plus 39): about $14M in people on the high basis plus $1M to $2M non-people, so $15M to $16M; about $11M plus non-people, so $12M to $13M, on the blended basis. [INFERENCE from filed cost ratios and my staffing judgement]

Verification: the arithmetic reproduces (column sums 20.5, 32.5 and 39; 65 FTE-years; 65 x $215k is $13.98M; 65 x $166k is $10.8M). Two qualifications. First, about a fifth of the $215k is stock-based compensation (finding 1), so the cash need on the high basis is about $170k per head, or about $11M for the 65 FTE-years, with the rest paid in equity. Second, the FTE numbers are judgement with no external benchmark for five of the eight rows, and the plan's small-vendor comparison is weaker than it looks because Intruder and Cogent do not author detection content (finding 1). Keep the tag on the headcount as ASSUMPTION.

Answer to "5 or 50": a 5-person team can ship Tier 0 (a data-matching scanner in the class of Grype, Trivy or Fleet's pipeline) with a thin interface. Credibility on KEV with configuration predicates and a signed content pipeline is a 30 to 40 person effort. Fifty or more is needed only if the scope adds CIS-certified compliance content, an agent on every endpoint and an enterprise platform at the same time.

### 5. Timeline

KEV composition today, 1,867 entries (catalogVersion 2026.12.23) (M): 637 (34.1 percent) are client or OS patch-level items a Tier 0 generator covers (Microsoft excluding Exchange and SharePoint 360, Apple 99, Chromium 73, Adobe Reader, Acrobat and Flash 59, Linux kernel 33, Mozilla 13); 47 (2.5 percent) are mobile platform or chipset items that note 15 lists as exclusions; 1,183 (63.4 percent) need an authored check. Additions over the last 12 full ISO weeks ranged from 3 to 37 per week with a mean of 11.1; week 51 alone had 37. [VERIFIED: computed from https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json ; the class rules are my keyword heuristic]

Verification: an independent script on a fresh download reproduces 1,867 entries, catalogVersion 2026.12.23, the 637 Tier 0 items with the same six sub-counts, the top-10 and top-50 vendor shares (51.4 and 76.0 percent) and the 12-week statistics (3 to 37, mean 11.08). The exclusion class depends on the keyword rule: a broader rule that takes every Android, Qualcomm, Samsung, Arm, MediaTek and Pixel entry gives 66 instead of 47, so the authored class is 1,164 to 1,183 (62 to 63 percent). No classification script was saved with the first draft, so the 47 cannot be reproduced exactly. For the whole of 2026 the feed shows 383 additions, 7.5 per week, against 245 in 2025; the 12-week mean of 11.1 and the planning range of 12 to 17 both describe the recent months, not the year. Counting template file names on a fresh nuclei-templates clone gives 623 KEV entries with a template (565 under `http/`), against 624 in note 15.

| Phase | Months | Deliverable | Gate (note 15 section 7 metric) | Evidence for the duration |
|---|---|---|---|---|
| 0. Foundations | 0 to 3 | Check and pack schema, signing chain, normaliser skeleton, lab skeleton, engine prototype | none | [ASSUMPTION] |
| 1. Tier 0 | 3 to 9 | Top 8 Linux distributions, language ecosystems via OSV, Windows KBs, collectors | Metric 2: under 8 hours for OS advisories; agreement with the distribution's own tooling on the lab estate; this alone covers 34 percent of KEV | vunnel and trivy-db reached multi-distribution output in 2 to 6 months with 2 to 4 people; Fleet added OVAL and MSRC in one quarter |
| 2a. KEV backlog | 6 to 15 | 1,183 authored checks, seeded from the 624 KEV entries with MIT-licensed Nuclei templates (note 15) | Metric 1: at least 95 percent of applicable KEV, evidence class published | 1.1 person-years at 1.5 hours each, 2.2 at 3 hours, 5.9 at 8 hours or at the unassisted rate of 200 per person-year; with 4 to 6 engineers and AI drafting, 6 to 9 months |
| 2b. KEV weekly flow | from month 9 | 7 to 11 authored checks per week at the planning rate (about 5 at the measured 2026 average), peaks above 20 | Metric 2: median under 24 hours, 90th percentile under 72 hours | Intruder "under an hour" to QA-ready (VC); Detectify about 17 validated tests per week (VC) |
| 3. Top-vendor streams with predicates | 9 to 24 | Per-vendor generators plus configuration readers: top 10 KEV vendors (51.4 percent of KEV) by month 15, top 25 by month 18, top 50 (76.0 percent) by month 24 | Metric 3 (declared scope, stream completeness) and metric 6 (predicate share) | 3 to 6 person-weeks per vendor generator and 4 to 8 per configuration reader [SPECULATION]; Rapid7's recurring list of about 266 products took two decades |
| 4. Benchmark and publication | 12 to 24 | Known-state estate, precision and recall, per-CVE coverage status feed | Metrics 4, 5 and 7 | none public |

"Time to first useful coverage", defined: the date on which a credentialed scan of a mixed estate (supported Linux and Windows hosts plus devices from the top 10 KEV vendors) returns Tier 0 findings at advisory parity and at least 80 percent of applicable KEV entries with a stated evidence class, and new KEV entries ship inside 72 hours at the 90th percentile. Estimate: month 9 to 12 with about 30 people. "Credible on KEV" (95 percent of applicable entries, 24-hour median) is month 15 to 18. Parity on declared top-50 vendor scope is month 24. [INFERENCE] Verification: these dates cannot be checked against any source; they follow from the staffing table and the 1 to 3 hour review assumption. The month 9 to 12 gate needs about 820 authored checks beyond Tier 0 (80 percent of 1,820 applicable entries, less 637), which six detection engineers can clear between months 6 and 12 at 3 hours per check (about 1,600) but not at 8 hours (about 600). The dates therefore move by two quarters or more if the pilot measures review time near the top of the range.

Sensitivity to CVE volume doubling again (1,520 per day, about 555,000 per year) (E):

- Tier 0 is data. More advisories mean more rows, not more people. Cost change: near zero.
- LLM triage and enrichment double: plus $60,000 to $250,000 per year.
- Human work scales with KEV-class items and conditional vendor CVEs, not with total volume. If KEV additions also double to 24 to 34 per week, add 2 detection engineers; if conditional vendor CVEs double, add 1 to 3. Lab and SRE add 1.
- Net: plus 4 to 6 FTE (10 to 15 percent) and under $0.5M non-people, provided the generated share holds. Without generators and AI drafting the same doubling would need the review team to double. This is the main economic argument for the AI pipeline: it changes the slope, not the starting cost. [INFERENCE]

### 6. Build versus buy per layer

| Layer | Buy option and public terms | Build cost (E) | Break-even logic |
|---|---|---|---|
| Discovery and service fingerprinting | Nmap OEM: perpetual $59,980 plus optional $17,980 per year maintenance for a company with 50 or fewer employees and no more than $10M revenue; $89,980 plus $22,980 for mid-sized (500 or fewer employees, under $200M revenue and, if publicly traded, market capitalisation under $1 billion); $119,980 plus $29,980 enterprise; or a term licence at $9,980, $13,980 or $17,980 per quarter. No per-seat royalty; price locked at purchase; six-month refund window. (M) [VERIFIED: https://nmap.org/oem/] | 1 to 2 engineers for a year, then 0.5 FTE: about $750k to $970k over five years | Buy. Five-year cost is about $150k at the small tier. Buy while still under the small-company thresholds because the price is locked. |
| Vulnerability data (Tier 0) | Free primary sources (notes 03 to 05). VulnCheck Exploit and Vulnerability Intelligence: $259,200 per 12 months on AWS Marketplace (the listing sells EVI "in units" and says pricing scales with the number of units, so this is the price of one unit); Initial Access Intelligence $302,400; IP Intelligence $216,000 (the last two from a search summary). OEM or embedding terms are not public. (M for EVI) [VERIFIED: https://aws.amazon.com/marketplace/pp/prodview-gj4vyz45go5y4] Vulners: $600 and $1,300 per month plans, EULA forbids distribution, White Label is custom (note 03). Flashpoint VulnDB: no public price. Wazuh CTI: Open Feed free, Professional Feed $990 per year per deployment, but the December 2026 terms forbid using it "to create, train, validate or maintain a competing vulnerability database, threat-intelligence feed, ruleset, commercial dataset, model or service" and forbid redistribution of "all or a substantial portion". (M) [VERIFIED: https://wazuh.com/cti/ ; https://wazuh.com/docs/legal-resources/Wazuh_CTI_Terms_of_Use_December_2026.pdf] | 4 to 8 engineer-years, then 2 to 3 FTE ($430k to $650k per year) | Build. No commercial feed removes the per-distribution matching logic, and the public list prices are for internal use. A commercial feed is worth buying only as a supplement (exploit evidence, CPE fill-in) and only if it saves more than about 1.2 FTE ($259k divided by $215k) and comes with redistribution rights. |
| Detection content | Tenable: the Nessus FAQ invites enquiries about "an OEM agreement with Tenable for the Nessus engine and the Tenable Plugins" and requires "express written consent" to redistribute plugins; no price. [VERIFIED: https://www.tenable.com/products/nessus/nessus-faq] Greenbone Enterprise Feed: a subscription per instance, "The Feed as a whole must not be provided to third parties", VTs under GPLv2. [VERIFIED: https://www.greenbone.net/en/license-information/] No OEM programme page found. Verification: licensing an incumbent engine is a live practice, not only an FAQ line. Intruder's Pro, Enterprise and Vanguard plans are "Built upon Tenable Nessus" and its checks table lists more than 273,200 internal Tenable checks, so at least one scanner vendor sells a product that runs on Tenable's engine and plugins. The form of that arrangement (OEM, service-provider licence or other) and its price are not published. [the arrangement type is an ASSUMPTION] [VERIFIED: https://help.intruder.io/en/articles/2390040-what-scanning-engine-does-intruder-use ; https://help.intruder.io/en/articles/7019918-what-checks-does-intruder-run] Nuclei templates: MIT (note 14), free. ProjectDiscovery commercial plans: $0, $100 per seat per month, Enterprise "Custom". [VERIFIED: https://projectdiscovery.io/pricing] | 6 to 8 detection engineers ($1.3M to $1.7M per year) plus the AI pipeline | Build, seeded with MIT content. Licensing an incumbent's feed removes the product's reason to exist (configuration-aware, AI-authored content) and makes a competitor the supplier. Buying is nevertheless a proven route to market for a small team (Intruder), so the decision is strategic, not forced by a lack of sellers; an OEM quote from Tenable would price the alternative. Reviewing 624 existing KEV templates at 30 minutes each is about 310 hours against about 1,870 hours to author them at 3 hours each, a saving of about one person-year. |
| Compliance benchmarks | CIS Product Vendor membership plus certification (price not public); ComplianceAsCode is BSD-3-Clause (note 14) | 2 to 3 FTE for a policy content team | Defer. Start from ComplianceAsCode; buy CIS only when customers require the CIS mark. |
| LLM inference | Per-token APIs at the prices above | Dedicated 8 x H100: about $322k per year before staff | Buy. Break-even for an 8-GPU node is about 16 billion tokens per month against a 0.75 to 2.1 billion workload; a smaller deployment narrows the gap but adds operations work (finding 3). Qualify two providers (note 13). |
| Hosting and signing | Object storage with free egress, CDN flat-rate plans, KMS or CloudHSM | n/a | Buy. Under $40k per year in total. |
| Certification | PCI ASV $17,000 first year, $16,500 per year after; SOC 2 about $25,000 first year (VC) | n/a | Pay when a customer segment requires it. |

Greenbone list price for context: OPENVAS BASIC "for 2,524 € per year". (M) [VERIFIED: https://www.greenbone.net/en/openvas-basic/]

### 7. Revenue sanity check

Public list prices (M):

- Tenable Vulnerability Management: $3,700 per year for 100 assets ($37 per asset), $6,825 for two years, $9,975 for three ($33.25 per asset-year). Nessus Professional $4,790 per year per scanner; Nessus Expert $6,790; Web App Scanning $6,790. [VERIFIED: https://www.tenable.com/buy] Verification: the main card on that page (now branded "Tenable One Vulnerability Management", 100 assets) shows $3,700; a purchase dialog lower on the same page shows "1 Year $3,500" with the same two-year and three-year prices. Treat the one-year list price as $3,500 to $3,700 ($35 to $37 per asset).
- Qualys VMDR on AWS Marketplace, one-month contract: $596 per month for 128 hosts ($55.88 per host-year), $942 for 256, $1,489 for 512, $2,352 for 1,024 ($27.56 per host-year), $3,719 for 2,048; 12-month contracts "save up to 17%". [VERIFIED: https://aws.amazon.com/marketplace/pp/prodview-5g6ecotizcru6] Third-party blogs still quote the 2019 launch price of $199 per asset; that conflicts with the live listing and is stale.
- Rapid7 publishes no prices on its pricing page; Intruder's prices are rendered client-side and were not captured. [VERIFIED for Rapid7 via fetch summariser: https://www.rapid7.com/products/insightvm/pricing/]
- Average revenue per customer (E, upper bounds because customer counts are "over"): Tenable under $25k, Qualys under $67k, Rapid7 under $75k (multi-product).

What the plan in finding 4 needs (E): at maturity the incumbents spend 17.5 to 22.4 percent of revenue on R&D. A $6.5M to $8.4M R&D organisation at about 22 percent implies $30M to $38M of recurring revenue (more at Qualys's 17.5 percent), which is 1.0 to 1.3 million assets at $30 per asset-year or 1,500 to 1,900 customers at $20k. At an early-stage ratio of 50 percent it implies $13M to $17M, which is 430,000 to 560,000 assets or 650 to 850 customers. For scale: Intruder reports over 3,000 customers after eleven years; Greenbone over 1,000. The list price per asset in this market has roughly halved at volume (Qualys $56 down to $28 per host-year), so the plan only closes with mid-market and enterprise contracts, not with self-serve scanner licences at Nessus Professional prices (about 1,750 licences just to cover $8.4M of R&D). [INFERENCE]

## Source catalog

| Name | URL | Format | Access | Auth and limits | Licence | Cadence | Covers | Gaps and gotchas |
|---|---|---|---|---|---|---|---|---|
| SEC EDGAR company facts | https://data.sec.gov/api/xbrl/companyfacts/CIK{10-digit}.json | JSON (XBRL facts) | HTTPS GET | No key; SEC asks for a declared User-Agent and under 10 requests per second | US government public data | On each filing | Revenue, R&D and other tagged values | Revenue tag differs by company and year (`RevenueFromContractWithCustomerExcludingAssessedTax`); headcount is not in XBRL |
| SEC EDGAR submissions and archives | https://data.sec.gov/submissions/CIK{10-digit}.json | JSON index, HTML filings | HTTPS GET | Same | Same | On each filing | Filing list, 10-K text (headcount by function) | 2 MB HTML per 10-K; Tenable gives no functional split |
| Ticker to CIK map | https://www.sec.gov/files/company_tickers.json | JSON | HTTPS GET | Same | Same | Daily | CIK lookup | none |
| Azure Retail Prices API | https://prices.azure.com/api/retail/prices | JSON | HTTPS GET with OData `$filter` | No key | Public price data | Continuous | VM hourly prices by SKU and region | Returns spot and Windows rows mixed; filter on `skuName` and `productName` |
| Anthropic pricing | https://platform.claude.com/docs/en/about-claude/pricing | HTML | Fetch | None | Vendor page | On change | Token, cache, batch prices | Mythos tier needs verification programme |
| OpenAI, Google, Together, Lambda pricing | see References | HTML | Fetch (two redirect) | None | Vendor pages | On change | Token and GPU prices | Read through a summariser; model line-up changes often |
| CISA KEV | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | JSON | HTTPS GET | None | US government public data | Several times a week | 1,867 entries, `dateAdded`, `vendorProject`, `product` | Bursty: 3 to 37 per week |
| PCI SSC fee schedule | https://www.pcisecuritystandards.org/program_training_and_qualification/fees/ | HTML | Fetch | None | Vendor page | Annual | ASV fees | Excludes the vendor's own preparation cost |
| Nmap OEM | https://nmap.org/oem/ | HTML | Fetch | None | Commercial licence terms | On change | Public OEM prices by company size | Tier is by whole-company size |
| AWS Marketplace listings | https://aws.amazon.com/marketplace/pp/{id} | HTML | Fetch | None | Vendor listing | On change | Qualys VMDR and VulnCheck list prices | Private offers differ; some listings are "Private Offer Only" |
| GitHub repositories (blobless clones) | https://github.com/{owner}/{repo} | git | `git clone --bare --filter=blob:none` | Anonymous | Per repository | Continuous | Commit and author history | Rename detection triggers blob fetches; use `--no-renames` |

## Real samples

SEC company facts record (Rapid7, R&D expense, FY2025):

```
{"start": "2025-01-01", "end": "2025-12-31", "val": 190660000, "accn": "0001560327-26-000008", "fy": 2025, "fp": "FY", "form": "10-K", "filed": "2026-02-19", "frame": "CY2025"}
```

Path: `facts["us-gaap"]["ResearchAndDevelopmentExpense"]["units"]["USD"][]`. Top-level keys: `cik`, `entityName`, `facts`.

10-K headcount sentences:

```
Qualys:  "As of December 31, 2025, we had 2,625 full-time employees, including 1,262 in research and development, 524 in sales and marketing, 592 in operations and customer support, and 247 in general and administrative."
Rapid7:  "As of December 31, 2025, we had 2,613 full-time employees, including 382 in product and service delivery and support, 986 in sales and marketing, 888 in research and development and 357 in general and administrative."
Tenable: "At December 31, 2025, we had 1,995 employees, including 949 employees located outside of the United States."
```

Azure Retail Prices item:

```
{"currencyCode": "USD", "retailPrice": 0.096, "unitPrice": 0.096, "armRegionName": "eastus", "productName": "Virtual Machines Dsv5 Series", "skuName": "Standard_D2s_v5", "meterName": "D2s v5", "armSkuName": "Standard_D2s_v5", "unitOfMeasure": "1 Hour", "type": "Consumption", "effectiveStartDate": "2021-11-01T00:00:00Z"}
```

PCI SSC fee table rows:

```
ASV Program | Initial Application Fee $500 USD | Initial Test for New Solution $16,500 USD | Annual Requalification Test $16,500 USD | Optional Interim Test $8,250 USD | Retests (if necessary) $8,250 USD | New ASV Training $1,500 USD
```

AWS Marketplace rows:

```
Qualys VMDR (1-month contract, Cost/month): VMDR Package 128 $596.00 | 256 $942.00 | 512 $1,489.00 | 1024 $2,352.00 | 2048 $3,719.00
VulnCheck (12-month contract, Cost/12 months): Exploit & Vulnerability Intelligence $259,200.00
```

Git statistics as produced (vunnel, 2026): `commits=426 authors=16 human_authors=14 humans_ge10=3 bot_commits=296`. nuclei-templates `http/cves` files added in 2026 per author, ranked: `213 202 95 73 61 58 54 45 44 41 34 21 19 18 17`, total 1,394 from 191 authors.

## Implications for building the product

Version detection:

- Tier 0 is the cheapest high-value layer: 4 to 8 engineer-years to build, 2 to 3 engineers to keep, near-zero marginal cost per CVE, and it already covers a third of KEV. Fund it first and do not buy a commercial feed in its place.
- Budget for permanent source churn. Vunnel added 10 providers in 2026 (the first draft said 11 here; the dated list is arch, eol, secureos, photon, fedora, hummingbird, govulndb, dhi, cve5, rapidfort) and trivy-db, a seven-year-old project, adopted Red Hat CSAF (2025-12-30) and SUSE CSAF (2026-11-10) only in the last twelve months (the first draft said "two mature projects"; both dates are trivy-db's). The normaliser team never shrinks to zero.

Configuration-condition detection:

- Predicates are where human time goes after KEV: 1,500 to 6,600 per year at current volume, 0.3 to 2.8 FTE of review, plus a per-vendor configuration reader at an assumed 4 to 8 person-weeks each. This is the line item with the widest uncertainty and should be measured in the first quarter on one vendor (for example one firewall family) before the plan is fixed.
- Appliance lab licences are an unpriced dependency for validating predicates on network devices.

Content update pipeline:

- Hosting and signing are rounding errors (under $40k per year). Spend the money on people for the signing chain and verifier tests, not on infrastructure.
- Deltas matter only at agent scale; at scanner scale full packs on free-egress storage are affordable.

AI authoring:

- LLM spend of $60k to $250k per year is 1 to 4 percent of cost. Choosing a cheaper model saves little; choosing a model that lowers review time saves a lot. Optimise for reviewer minutes per accepted check.
- Human review is the throughput limit for everyone who publishes data (AWS says so explicitly). Instrument review time per check from day one; no vendor publishes it, so it is also a possible proof point.
- AI changes the slope of cost against CVE volume (plus 10 to 15 percent headcount for a doubling) more than it changes the starting cost. The pitch to a sponsor is resilience to volume, not a small team.
- Self-hosted open-weight inference on a dedicated 8-GPU node is about 7 to 21 times more expensive than APIs at this volume; a right-sized single-GPU deployment could be near parity (finding 3, verification paragraph). Either way it adds operations work, so keep it as an option for data-control reasons only.
- Budget the KEV stream on the measured 2026 average (7.5 additions per week, about 5 authored checks) with capacity for bursts of 37 in a week, not on a steady 12 to 17.
- People cost on the high basis is about one fifth equity. A plan funded in cash should use about $170k per head; a plan that grants equity like Rapid7 should use $215k.

## Open questions

1. What are real reviewer minutes per accepted check, by class (remote verified, local version, configuration predicate)? Nothing public exists; a two-week internal pilot on 50 KEV entries would replace the widest assumption in this note.
2. What do Tenable, Greenbone and VulnCheck charge for OEM or embedded use, and would any of them license to a direct competitor? Only Nmap publishes OEM prices.
3. What do virtual appliance licences for a regression estate covering the top 25 KEV vendors cost, and which vendors offer lab or partner programmes?
4. What is CIS Product Vendor pricing at start-up revenue (also open in note 14)?
5. Greenbone's filed revenue and loss for 2023 and 2024 (Bundesanzeiger), and verified headcount and funding for Intruder and runZero, would tighten the small-vendor benchmark; the aggregator figures conflict.

## References

- SEC: https://www.sec.gov/files/company_tickers.json ; https://data.sec.gov/api/xbrl/companyfacts/CIK0001660280.json ; https://data.sec.gov/api/xbrl/companyfacts/CIK0001107843.json ; https://data.sec.gov/api/xbrl/companyfacts/CIK0001560327.json ; https://www.sec.gov/Archives/edgar/data/1660280/000166028026000005/tenb-20251231.htm ; https://www.sec.gov/Archives/edgar/data/1107843/000110784326000008/qlys-20251231.htm ; https://www.sec.gov/Archives/edgar/data/1560327/000156032726000008/rp-20251231.htm
- Startups: https://www.securityweek.com/cogent-security-raises-42-million-for-ai-driven-vulnerability-management/ ; https://siliconangle.com/2026/02/18/cogent-security-raises-42m-scale-ai-agents-enterprise-vulnerability-remediation/ ; https://fortune.com/2026/02/18/exclusive-bain-and-greylock-bet-42-million-that-ai-agents-can-finally-fix-cybersecuritys-messiest-bottleneck/ ; https://techcrunch.com/2023/08/17/projectdiscovery-raises-25m-to-launch-a-cloud-version-of-its-threat-scanning-platform/ ; https://techcrunch.com/2022/09/29/detectify-secures-10m-more-to-expand-its-ethical-hacking-platform ; https://www.intruder.io/about ; https://www.greenbone.net/en/career/ ; https://www.greenbone.net/en/about-greenbone/ ; https://www.greenbone.net/en/blog/15-years-of-greenbone-look-back-at-2023/ ; https://www.northdata.com/Greenbone+AG,+Osnabr%C3%BCck/HRB+218768
- Job postings: https://www.builtinnyc.com/job/senior-software-engineer-python/8261897 ; https://job-boards.greenhouse.io/tenableinc
- Repositories: https://github.com/anchore/vunnel ; https://github.com/anchore/grype-db ; https://github.com/anchore/grype ; https://github.com/aquasecurity/trivy-db ; https://github.com/aquasecurity/vuln-list-update ; https://github.com/aquasecurity/trivy ; https://github.com/fleetdm/fleet ; https://github.com/fleetdm/vulnerabilities ; https://github.com/fleetdm/nvd ; https://github.com/osquery/osquery ; https://github.com/projectdiscovery/nuclei-templates ; https://github.com/greenbone/openvas-scanner ; https://github.com/greenbone/notus-scanner
- LLM and compute prices: https://platform.claude.com/docs/en/about-claude/pricing ; https://developers.openai.com/api/docs/pricing ; https://aistudio.google.com/docs/pricing ; https://www.together.ai/pricing ; https://lambda.com/pricing ; https://prices.azure.com/api/retail/prices
- AI authoring data points: https://labs.detectify.com/writeups/ai-agents-building-security-tests/ ; https://arxiv.org/pdf/2604.01977
- Hosting and signing: https://developers.cloudflare.com/r2/pricing/ ; https://aws.amazon.com/cloudfront/pricing/ ; https://aws.amazon.com/kms/pricing/
- Programme fees: https://www.pcisecuritystandards.org/program_training_and_qualification/fees/ ; https://www.cisecurity.org/cis-securesuite/pricing-and-categories/product-vendor ; https://drata.com/grc-central/soc-2/how-much-does-a-soc-2-audit-cost
- Build versus buy: https://nmap.org/oem/ ; https://www.tenable.com/products/nessus/nessus-faq ; https://www.greenbone.net/en/license-information/ ; https://www.greenbone.net/en/openvas-basic/ ; https://aws.amazon.com/marketplace/pp/prodview-gj4vyz45go5y4 ; https://wazuh.com/cti/ ; https://wazuh.com/docs/legal-resources/Wazuh_CTI_Terms_of_Use_December_2026.pdf ; https://projectdiscovery.io/pricing
- List prices: https://www.tenable.com/buy ; https://aws.amazon.com/marketplace/pp/prodview-5g6ecotizcru6 ; https://www.rapid7.com/products/insightvm/pricing/
- KEV: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- Added in verification: https://www.sec.gov/Archives/edgar/data/1560327/000156032726000043/rp-20260807.htm (Rapid7 8-K, restructuring) ; https://www.sec.gov/Archives/edgar/data/1560327/000156032726000050/rp-20260930.htm (Rapid7 10-Q, third quarter 2026) ; https://help.intruder.io/en/articles/2390040-what-scanning-engine-does-intruder-use ; https://help.intruder.io/en/articles/7019918-what-checks-does-intruder-run ; https://detectify.com/blog/ai-agents-building-security-tests (redirect target of the Detectify Labs URL) ; https://boards-api.greenhouse.io/v1/boards/tenableinc/jobs (Tenable job board API)

## Not fetched, and caveats

- HTTP 403: businesswire.com (Intruder 2025 results), axios.com (VulnCheck Series B), handelsregister.ai and openregister.de (Greenbone filings). HTTP 404: vulncheck.com/pricing, a Greenbone job posting, greenbone.net/en/oem/. The Bundesanzeiger itself was not attempted.
- Rendered client-side or empty: Intruder plan prices, the Dragos press release body, the Tenable posting linked from search (closed; it redirects to the board).
- Read through a summarising fetcher instead of raw text: OpenAI, Google, Together, Lambda, Drata, Rapid7 pricing and the Built In posting. The figures are quoted as returned; re-read the raw pages before they go into a contract or a board paper.
- The SEC requests used a generic User-Agent with a placeholder contact. SEC's fair-access policy asks automated clients to declare a real contact; production tooling should do so.
- All staffing, timeline and review-time figures are estimates. The measured inputs are the filings, prices, KEV counts and git statistics; everything built on them is arithmetic that a reader can redo with different assumptions. The script that produced the arithmetic is at /tmp/claude-0/s/972188543131/scratchpad/gap-04-21-build-economics-staffing-and-timeline/scripts/model.py (scratch space, not durable).

## Verification log

Adversarial check run on 2026-12-24 (UTC). Every source below was fetched again in the verification session; statistics were recomputed with separate scripts on fresh clones and downloads under /tmp/claude-0/s/972188543131/scratchpad/verify-gap-04-21-build-economics-staffing-and-timeline/ (scratch space, not durable). Verdicts: Confirmed, Corrected (the note was edited), Unverifiable.

| # | Claim checked | Verdict | Evidence |
|---|---|---|---|
| 1 | FY2025 revenue and R&D: Tenable $999.4M and $223.7M, Qualys $669.1M and $117.3M, Rapid7 $859.8M and $190.7M; FY2020 R&D; nine months of 2026; API reachable with a generic User-Agent | Confirmed | Exact values 999,405 / 223,669; 669,125 / 117,284; 859,794 / 190,660 (thousands). HTTP 200 on all three. https://data.sec.gov/api/xbrl/companyfacts/CIK0001660280.json ; CIK0001107843.json ; CIK0001560327.json |
| 2 | Headcount: Tenable 1,995 (949 outside the US); Qualys 2,625 with 1,262 in R&D, 78 percent outside the US, 70 percent in India; Rapid7 2,613 with 888 in R&D, 1,180 US and 1,433 international | Confirmed | Sentences match word for word. https://www.sec.gov/Archives/edgar/data/1107843/000110784326000008/qlys-20251231.htm ; https://www.sec.gov/Archives/edgar/data/1560327/000156032726000008/rp-20251231.htm ; https://www.sec.gov/Archives/edgar/data/1660280/000166028026000005/tenb-20251231.htm |
| 3 | Loaded R&D cost per R&D employee about $93k (Qualys) and $215k (Rapid7) | Corrected | Division is right ($92.9k, $214.7k). Added: the figures include stock-based compensation (17 and 21 percent of R&D), so cash cost is about $77k and $170k; Rapid7 capitalised a further $16.1M of software. Same 10-Ks |
| 4 | Rapid7 scale is current | Corrected | 8-K of 2026-08-10, Item 2.05: workforce reduction of approximately 12 percent, $10M to $11M charges. Added to finding 1. https://www.sec.gov/Archives/edgar/data/1560327/000156032726000043/rp-20260807.htm |
| 5 | Acquisition prices: Vulcan $148.5M, Apex $47.8M, Noetic $51.2M | Corrected | Vulcan and Apex match. Noetic's $51.2M is aggregate fair value including $12.1M contingent consideration; cash at closing was $38.6M. Same 10-Ks |
| 6 | 2026 git statistics: vunnel 426 commits, 296 bot, 3 core; grype-db 334, 263, 2; trivy-db 52, 4, 1; vuln-list-update 47, 3, 1; grype 470, 268, 4; trivy 543, 107, 3; distinct core authors 4 (Anchore stack) and 3 (Aqua stack) | Confirmed | Fresh blobless clones, same counts. https://github.com/anchore/vunnel ; https://github.com/anchore/grype-db ; https://github.com/anchore/grype ; https://github.com/aquasecurity/trivy-db ; https://github.com/aquasecurity/vuln-list-update ; https://github.com/aquasecurity/trivy |
| 7 | Vunnel added 10 providers in 2026; 10 providers landed 2022-12-09 to 2022-12-16; trivy-db added four sources within 66 days and CSAF sources on 2025-12-30 and 2026-11-10 | Corrected | All dates reproduce. The Implications section said 11 providers and "two mature projects"; fixed to 10 and to trivy-db. Same clones |
| 8 | Vunnel 24,396 non-test Python lines; data layer 21K to 31K lines; COCOMO 4.9 to 7.4 person-years | Corrected | Line counts reproduce exactly from fresh tarballs. COCOMO on the exact counts is 58.8 to 87.9 person-months, 4.9 to 7.3 person-years; body text changed from 7.4. https://codeload.github.com/anchore/vunnel/tar.gz/refs/heads/main ; https://codeload.github.com/aquasecurity/trivy-db/tar.gz/refs/heads/main |
| 9 | Tier 0 including Windows KBs costs 4 to 8 engineer-years on the code-size basis | Corrected | Neither measured codebase has an MSRC or Windows KB source, so the basis covers Linux and ecosystems only. Caveat added; remains INFERENCE. Same tarballs |
| 10 | nuclei-templates: 1,394 files added under http/cves in 2026, 848 in 2025, 191 emails, top 12 adding 941 (67.5 percent), top author 213; 4 company-domain addresses with 78 commits | Confirmed | Fresh clone at the same HEAD time (2026-12-24 12:17:22 UTC). https://github.com/projectdiscovery/nuclei-templates |
| 11 | "14 authors with 50 or more commits produced 11,441 of 13,017 commits (88 percent)" | Corrected | 13,017 reproduces; the 14 names sum to 11,531 here, and 7,778 of those commits are automation ("ghost" 7,596, github-actions[bot] 182). 12 human names made 3,753 of 5,234 human commits (72 percent). Same clone |
| 12 | 213 templates per year is an "unassisted" human baseline | Corrected | 38 of 1,382 adding commits carry explicit AI-tool attribution; assistance cannot be excluded for the rest. Relabelled. Same clone |
| 13 | LLM list prices: Fable 5.2 and Mythos 5.2 $8/$40, Opus 5.6 $4/$20, Sonnet 5.6 $2/$10, Haiku 5.5 $0.10/$0.50, gpt-6.3-astra $8/$40, gpt-6.2-sol $2/$10, gpt-6.1-terra $1/$5, gpt-6-luna $0.10/$0.50, Gemini Carbon $4/$20, GLM-5.3 $1.26/$3.96, Kimi K3 $3/$15; batch 50 percent off; cache reads 0.05x and 0.025x | Confirmed | Raw text for Anthropic, OpenAI and Together; Google through a summarising fetch only. Added the long-context bands and the tokenizer note. https://platform.claude.com/docs/en/about-claude/pricing ; https://developers.openai.com/api/docs/pricing ; https://aistudio.google.com/docs/pricing ; https://www.together.ai/pricing |
| 14 | LLM spend $60k to $250k per year (up to $425k all-frontier); stage arithmetic | Confirmed | Recomputed every stage row and the four totals from the stated assumptions; all match. The token counts and the per-predicate costs remain assumptions |
| 15 | 8 x H100 at $4.59 is $322k per year, break-even 16B tokens per month, self-hosting 7 to 21 times dearer | Corrected | Prices and arithmetic reproduce. The multiplier holds only for a dedicated 8-GPU node; the draft omitted its own single-GPU rows ($0.54 to $4.53 per million tokens). Qualified in finding 3, finding 6 and Implications. https://lambda.com/pricing ; https://www.together.ai/pricing |
| 16 | Detectify: 450 validated tests in six months, 70 percent "very limited manual adjustment", merge request reviewed by researchers, LLM cost "a few hundred dollars per month" | Confirmed | Wording matches; the URL now redirects. https://detectify.com/blog/ai-agents-building-security-tests |
| 17 | AWS RuleForge: 336 percent productivity advantage; volume "intentionally limited to prevent overwhelming human reviewers"; absolute counts withheld | Confirmed | Wording matches. Context added (web detection rules built from Nuclei templates). https://arxiv.org/pdf/2604.01977 |
| 18 | KEV: 1,867 entries, catalogVersion 2026.12.23; 637 Tier 0 (34.1 percent); 47 exclusions; 1,183 authored; last 12 full weeks 3 to 37, mean 11.1; top 10 vendors 51.4 percent, top 50 76.0 percent | Confirmed | All reproduce except the 47, which is 47 to 66 depending on the keyword rule (no script was saved). https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| 19 | The run rate is 12 to 17 KEV additions per week | Corrected | 2026 total is 383 (7.5 per week, median 6); 12-week mean 11.1; 4-week mean 17.8. Relabelled as a planning rate. Same feed |
| 20 | 624 KEV entries have an MIT-licensed Nuclei template | Confirmed | 623 by file name on a fresh clone; LICENSE.md is MIT. https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/LICENSE.md |
| 21 | Nmap OEM: $59,980 plus $17,980 (50 or fewer employees, no more than $10M revenue); $89,980 plus $22,980; $119,980 plus $29,980; term $9,980, $13,980, $17,980 per quarter; price locked; six-month refund | Confirmed | Wording matches; added the market-capitalisation condition on the mid tier. https://nmap.org/oem/ |
| 22 | VulnCheck EVI $259,200 per 12 months, no public OEM terms | Confirmed | "Cost/12 months ... $259,200.00"; sold in units. https://aws.amazon.com/marketplace/pp/prodview-gj4vyz45go5y4 |
| 23 | Wazuh CTI Professional $990 per year; December 2026 terms forbid competing use and redistribution of a substantial portion | Confirmed | Terms dated 2026-12-15, section 4.4 matches the quote. https://wazuh.com/cti/ ; https://wazuh.com/docs/legal-resources/Wazuh_CTI_Terms_of_Use_December_2026.pdf |
| 24 | Tenable invites OEM enquiries and requires "express written consent" to redistribute; Greenbone feed "must not be provided to third parties", VTs GPLv2; OPENVAS BASIC "for 2,524 € per year" | Confirmed | https://www.tenable.com/products/nessus/nessus-faq ; https://www.greenbone.net/en/license-information/ ; https://www.greenbone.net/en/openvas-basic/ |
| 25 | No purchasable detection feed is a realistic buy option | Corrected | Intruder's paid plans are "Built upon Tenable Nessus". Added to findings 1 and 6. https://help.intruder.io/en/articles/2390040-what-scanning-engine-does-intruder-use |
| 26 | Tenable VM $3,700 per year for 100 assets, $6,825 and $9,975 multi-year; Nessus Professional $4,790; Expert $6,790 | Corrected | All present; the same page also shows "1 Year $3,500" in a purchase dialog. Range noted. https://www.tenable.com/buy |
| 27 | Qualys VMDR on AWS: $596 (128 hosts), $942, $1,489, $2,352 (1,024), $3,719 per month; 12-month contracts "save up to 17%" | Confirmed | https://aws.amazon.com/marketplace/pp/prodview-5g6ecotizcru6 |
| 28 | PCI ASV: $500 application, $16,500 initial test, $16,500 annual requalification, $8,250 interim test or retest, $1,500 training | Confirmed | https://www.pcisecuritystandards.org/program_training_and_qualification/fees/ |
| 29 | Infrastructure unit prices: Azure D2s v5 $0.096 and $0.188, D4s v5 $0.192; R2 $0.015 rising to $0.0185, $0.36 per million reads; CloudFront plans $0, $15, $200, $1,000; KMS $1 per key-month, CloudHSM example $2,380.80 | Confirmed | https://prices.azure.com/api/retail/prices ; https://developers.cloudflare.com/r2/pricing/ ; https://aws.amazon.com/cloudfront/pricing/ ; https://aws.amazon.com/kms/pricing/ |
| 30 | Lab estate costs $61k to $198k per year | Corrected | Arithmetic reproduces, but note gap-02-19 sizes nightly lab compute at under $1,000 per month. Marked as an upper bound. notes/gap-02-19-validation-lab-and-benchmark-estate.md |
| 31 | Cogent $42M Series A on 2026-02-18, $53M total; Greenbone 138 employees; Intruder 3,000+ customers, founded 2015; Tenable 53 openings, one in Research; ProjectDiscovery plans $0, $100 per seat per month, Custom | Confirmed | https://www.securityweek.com/cogent-security-raises-42-million-for-ai-driven-vulnerability-management/ ; https://www.greenbone.net/en/career/ ; https://www.intruder.io/about ; https://boards-api.greenhouse.io/v1/boards/tenableinc/jobs ; https://projectdiscovery.io/pricing |
| 32 | Staffing: about 20, 32 and 39 FTE; 65 FTE-years; about $14M or $11M; non-people $0.35M to $1.4M per year; ARR $13M to $17M at 50 percent and $30M to $38M at 22 percent | Unverifiable | The arithmetic reproduces from the stated inputs. The FTE numbers and R&D ratios for a new entrant are judgement; no source can confirm them. Stays ASSUMPTION |
| 33 | Timeline: Tier 0 by month 9, first useful coverage month 9 to 12, 95 percent of KEV at month 15 to 18, top-50 vendor streams at month 24; volume doubling adds 4 to 6 FTE | Unverifiable | Forecast. Internally consistent with the staffing table at 1 to 3 hours per check; not feasible on those dates at 8 hours per check. Sensitivity added in finding 5 |

Not re-checked in this pass: the TechCrunch articles for ProjectDiscovery and Detectify, the Drata and CIS pages, the Built In job posting, the Greenbone blog and register listing, the Dragos page, and the git statistics for fleet, osquery, openvas-scanner and notus-scanner. Their tags are unchanged.

Omissions found and added to the note:

1. Rapid7's 2026 restructuring (about 12 percent of staff), which postdates the headcount used for the $215k ratio.
2. Stock-based compensation and capitalised software inside and beside the R&D expense used for the cost-per-head figures.
3. Intruder's use of Tenable Nessus, OpenVAS and Nuclei, which weakens the small-vendor staffing benchmark and shows that buying detection content is a route competitors take.
4. The measured 2026 KEV rate (383 additions, 7.5 per week) against the 12 to 17 per week used for sizing.
5. The conflict with note gap-02-19 on lab compute cost, and the provider-specific tokenizer and long-context price bands that affect the LLM cost rows.
