# P4. Windows and Linux data-plane spikes with differential oracles

Keys: N05, N06, N14, G02, G04, G05 are research notes; DR the detection-accuracy review; P7 the legal pilot. A "group" is one of nine sets of Windows hosts: the seven declared releases, the hotpatch pair and the controls.

## Question

Can matchers built from first-party feeds reproduce each vendor's own tooling closely enough to ship RHEL 9 and Debian 12 package data, and to claim Windows build data for a declared release list, at the month 6 design-partner release? A second arm asks whether a matcher built only from Microsoft's CVE List records passes the same host-level test, in case counsel bars MSRC reuse.

## Why it gates the plan

- The data-layer estimate rests on two pipelines with no Microsoft source, so its Windows part is extrapolated [VERIFIED: G04]. The month 6 gate admits Windows "only if a Windows spike passes" [VERIFIED: REPORT.md].
- Windows traps: hotpatch builds below the regular build, three fixed builds in one month, conflicting `Supercedence`, retired releases absent from the feed, separately serviced components. The update build revision (UBR) a hotpatched host reports is unverified [VERIFIED: N06].
- Linux: upstream ranges flag patched hosts and Red Hat's two VEX feeds disagree [VERIFIED: N05]. DR requires package origin before any row ships [VERIFIED: DR].
- Microsoft's API terms bar building databases from, and redistributing, API data; their reach over the keyless MSRC endpoints is unresolved [VERIFIED: N14].

## Sample and selection

**Windows: 40 host states on owned VMs, in nine groups** [ASSUMPTION: design choice; each trap appears at least twice].

- Declared releases (35 states, 7 groups): Server 2016, 2019, 2022, 2025; Windows 10 22H2; Windows 11 24H2, 25H2. Five states each, set relative to the judged Patch Tuesday: oldest image, N-3, N-1, N (that month's update, installed inside the scan window), one out-of-band or third-KB build.
- Two of the seven are in paid extended support. Windows 10 support ended on 2025-10-14, and its ESU is included on Azure virtual machines [VERIFIED: https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates]. Server 2016 leaves extended support on 2027-01-12 and has ESU years after it [VERIFIED: https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016]; where its ESU is included is not established [ASSUMPTION]. States later than the last free update need an ESU entitlement. Without an entitlement the top state is the last free update and the expected verdict is "fix missing, entitlement unknown".
- Hotpatch (2): Server 2025 Datacenter Azure Edition; Windows 11 Enterprise 24H2 under Autopatch.
- Controls (3): Windows 11 22H2 (absent from the feed); Server 2012 R2 (no UBR); Windows 10 1809 (shares build 17763 with Server 2019). Controls are judged against written expected verdicts, not against the oracle.

Components: the OS cumulative line plus .NET Framework, the one separately serviced component. In-scope update categories are fixed before checkpoint 2: OS cumulative, monthly rollup, security-only and hotpatch updates, and .NET Framework cumulative updates. Release facts above: [VERIFIED: N06; https://learn.microsoft.com/en-us/windows-server/get-started/hotpatch].

**Linux: 140 fixtures per distribution (RHEL 9, Debian 12), 280 in total.**

- 60 random cases per distribution, each built as a vulnerable twin and a backport-fixed twin (120 fixtures). The first draft had 20 cases. Zero failures in 20 leaves a 95% upper bound of 14% to 16%; zero in 60 leaves 5% to 6%; zero in 120 fixtures leaves 2.5% to 3.1% [INFERENCE: computed, exact binomial and Wilson].
- Frame: (advisory, source package) pairs from the vendor's security advisory index for the last 24 months, kernel packages excluded. The pilot lead draws with the signed seed. A case whose superseded build cannot be installed is skipped in seed order and logged.
- Holdout: matcher authors see only a development set of 10 cases drawn with a second seed. The 60 judged cases stay with the lab engineer until the frozen run.
- 20 edge fixtures: 5 unfixed states, 3 not affected, 4 comparator edges, 2 module or source-to-binary cases, 2 kernel VMs, 4 foreign-origin packages (a third-party repository package that shares a distribution package name, a local rebuild, a rebuild vendor's package, a package from another release). These are pass or fail functional tests, not rate estimates.
- At least 1,000 distinct (CVE, source package, installed version) tuples per distribution after duplicates across fixtures are removed. If the base image yields fewer, packages are added before the run.
- Debian twins come from snapshot.debian.org [VERIFIED: G02]. Debian 12 left full support on 2026-07-11 and is in long-term support until 2028-06-30 [VERIFIED: https://www.debian.org/releases/bookworm/], so its frame mixes DSA and LTS advisories.

## Method, step by step

1. Week 1. The sponsor signs this protocol, both seeds and both lists. The lab engineers, who write no matcher code, write the expected result of every trap test and Linux fixture from the human-readable advisory or KB page, and a class guide with the evidence rules below. All are frozen before matcher code runs. Ingestion of MSRC data, `wsusscn2.cab` and the Debian tracker waits for counsel's interim views on internal use (P7 questions 1 and 3, week 2).
2. Windows matcher from CVRF and CSAF: fixed builds keyed on (CVE, product, KB); `SubType` read per month; supersedence as a union; an end-of-support table. Verdicts: fix missing; fixed; unsupported, presumed affected; unknown [INFERENCE: N06 implications].
3. Estate: pin each state with a named update installed by DISM from the Update Catalog [VERIFIED: G02]; record build and UBR; snapshot.
4. Oracle: on each host run a Windows Update Agent offline scan with `wsusscn2.cab`; export missing updates with KB and `CveIDs` [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/wua_sdk/using-wua-to-scan-for-updates-offline; https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdate2-get_cveids]. The catalogue is "released periodically" [VERIFIED: same page]. The one copy observed was last modified on 2026-12-15 [VERIFIED: N06], seven days after that month's Patch Tuesday [INFERENCE: calendar arithmetic]. The 72-hour scan window therefore opens when the lab engineer confirms the catalogue lists that month's cumulative update for every declared release, with the feed snapshot taken the same day. If it is not ready seven days after Patch Tuesday, an online scan against Microsoft Update is the oracle of record. On hotpatch hosts the online scan through the managing service is the oracle of record, because the offline catalogue's hotpatch content is unknown [ASSUMPTION].
5. Checkpoint 1 is a development run. Its disagreements, plus matcher mutations seeded by the lab engineer and unknown to the raters, form an 80-item calibration set (40 Windows, 40 Linux). Code freezes at the end of week 5. Thresholds are judged once, on frozen code, at checkpoint 2: the first Patch Tuesday after the freeze, 40 host-scans.
6. Compare: reduce both sides to the latest non-superseded missing update per servicing line and host, then compare sets. Two human raters, not matcher authors, independently classify every disagreement; the pilot lead, who writes no matcher code, adjudicates splits. Audit: 300 distinct agreeing (CVE, product, KB) triples, stratified by group and update subtype, each checked against Microsoft's update guide page and the KB page; 100 double-rated, raw agreement reported. No model output is a label or an oracle.
7. Fallback arm: rebuild the matcher from Microsoft's CVE List records alone, which carry build ranges [VERIFIED: N06]. Run it on the same 40 host-scans. Record its host-level verdict (in-scope OS update missing or not) against the oracle and the share of (host-scan, CVE) verdicts that differ from the main arm.
8. Linux matcher: Red Hat CSAF VEX (both feeds, rows held on conflict) and the Debian tracker JSON; rpm and dpkg comparators; binary-to-source mapping; package origin; unfixed states kept [INFERENCE: N05 implications].
9. Linux oracles, same hour, on the holdout fixtures with frozen code in week 5: `dnf updateinfo list --all --with-cve`; `debsecan`; `dpkg --compare-versions` [VERIFIED: https://dnf.readthedocs.io/en/latest/command_ref.html; https://manpages.debian.org/bookworm/debsecan/debsecan.1.en.html; https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html]; OpenSCAP on Red Hat's OVAL and the rpm library comparator [ASSUMPTION: standard tools, not fetched]. Oracle of record by row type: `dnf updateinfo` and OpenSCAP for fixed rows; OpenSCAP on the OVAL stream that includes unpatched states, and `debsecan`, for unfixed and not-affected rows. Both raters classify all target-CVE disagreements. One rater classifies a random 200 others per distribution, 50 of them double-rated; beyond 200 the share is extrapolated and the point estimate is judged. If its Wilson interval spans both 0.5% and 2%, more items are rated until it does not.
10. Comparator test: the lab engineer draws 20,000 version pairs per scheme from same-package version histories plus a hand-written edge list.
11. Hotpatch observation: at every Patch Tuesday from week 2 the lab engineer records UBR and installed KBs on both hotpatch hosts and snapshots them.

**Disagreement classes.** D1 matcher false positive. D2 matcher false negative; D2c is a host called fully patched while the oracle lists an in-scope security update. D3 outside declared scope; never allowed for an update in the in-scope categories. D4 oracle blind or wrong (stale catalogue; fix-only `updateinfo`; debsecan compares unknown versions with unstable [VERIFIED: its man page]). D5 feed defect. D6 matcher unknown. D7 snapshot timing.

**Evidence rules.** D4 needs a cited vendor document or a reproduced demonstration. An offline scan that lists the regular update on a host holding that month's hotpatch KB is D4 only with the hotpatch release note cited; Microsoft says hotpatch "maintains parity with the content of security updates" [VERIFIED: hotpatch page above]. D5 needs the feed record and the contradicting vendor page, and a D5 that calls a host fully patched counts as D2c. An item without evidence counts as D1 or D2.

## Measures

- Host-scans (Windows) or distinct tuples (Linux) with a D1 or D2 after adjudication; counts per class and per group; host-scans with any D4 to D7.
- D2c count among the hosts the matcher calls fully patched (about 9 to 16 hosts).
- Ten trap tests: hotpatch host; three builds in one month; shared builds 26100 and 17763; per-line build strings; conflicting supersedence; empty and `www.` URLs kept; retired release never clean; no-UBR server never clean; ESU-phase releases flagged entitlement unknown; format drift seeded by the lab engineer fails the regression test. The hotpatch trap is evaluated only if a hotpatch release reaches the hosts after the freeze.
- Audit errors in 300 triples; calibration kappa on 80 items; raw rater agreement at checkpoint 2.
- Linux: twin failures of 120; comparator mismatches; foreign-origin and unfixed results; skipped draws.
- Fallback arm results; UBR observed on hotpatched hosts; person-days used.

## Thresholds fixed in advance

What the samples can show [INFERENCE: computed, Wilson 95% intervals and binomial tails]. 1 of 40 host-scans gives 0.4% to 12.9%, which overlapped the first draft's stop line of 5 of 40 (12.5%); the stop line moves to 10 of 40 (14.2% to 40.2%). States in a group share matcher logic, so one release-level defect adds five host-scans at once. 3 of 300 audit errors gives 0.3% to 2.9%; 9 of 300 gives 1.6% to 5.6%. Kappa on 20 items passes a true 0.57 one time in seven; on 80 items one time in fifty.

**Rater gate, before the freeze.** Calibration kappa at least 0.70 on the 80 items. Below that, the guide is revised and 40 fresh items are labelled. If still below, a third rater joins and every checkpoint 2 label is a majority of three [ASSUMPTION: about 8 more person-days].

**Windows, judged once at checkpoint 2.** Counts are kept separately for the OS line and for .NET Framework. If the OS line alone meets go and .NET does not, the OS line is go and .NET is staged.
- Go, all of: at most 1 of 40 host-scans with a D1 or D2; zero D2c; every evaluated trap passes (10 of 10, or 9 of 9 with hotpatch hosts reported as unknown when no hotpatch release followed the freeze); at most 3 audit errors; at most 6 host-scans with any D4 to D7. Windows then enters the month 6 release for the declared list, without coverage claims, once counsel or Microsoft confirms in writing that derived build data may reach design partners.
- Re-plan, any of these and no stop condition: 2 to 9 host-scans; a D2c whose root cause both raters confirm; 1 or 2 traps fail; 4 to 8 audit errors; more than 6 host-scans with a D4 to D7 (oracle inconclusive). Windows leaves month 6. The spike repeats at the next Patch Tuesday, after week 12, with one added engineer and the same thresholds; a second miss is a stop. The Windows estimate is re-based on measured person-days.
- Stop, any of: 10 or more host-scans; a D2c with no confirmed root cause within five working days, or D2c in two or more groups; 3 or more traps fail; 9 or more audit errors. The month 6 release is Linux only. The month 3 review chooses between a collector that runs the offline scan, with MSRC supplying only the KB-to-CVE join, and moving Windows to months 12 to 18. The KEV forecast is restated without Microsoft's 360 patch-level entries [VERIFIED: DR].
- Legal branch: a technical go with no written confirmation by week 12 keeps MSRC-derived rows out of month 6. The fallback arm ships instead only if, on the same 40 host-scans, it calls no host fully patched wrongly, calls at most 1 host missing wrongly and passes the seven traps that need no KB data, with hotpatch hosts reported as unknown. Otherwise Windows waits for the answer. The collector option does not cure a legal bar: it needs the same join and the same catalogue.

**Linux, per distribution, judged on the frozen holdout run.** A go covers the tested release only. It is recorded as "go, kernel not assessed": kernel packages are outside the twin frame and reach the run only through the two edge VMs. Kernel tuples are reported on their own line, and the label is dropped only if at least 100 distinct kernel tuples were scored and their D1 plus D2 share also meets the go line [INFERENCE: adviser review, F9. ASSUMPTION: 100 is a floor for sponsor signature].
- Go, all of: zero comparator mismatches; zero failures in 120 twin fixtures; D1 plus D2 at most 0.5% of at least 1,000 distinct tuples; all 4 foreign-origin fixtures return "unknown, foreign origin"; all 5 unfixed fixtures keep the vendor state; D4 to D7 at most 5% of tuples, each D4 kind named in the class guide beforehand. Debian rows also need P7 question 3 answered clear or conditional.
- Re-plan, any of: D1 plus D2 above 0.5%; 1 or more twin failures; any comparator mismatch; a foreign-origin or unfixed fixture wrong; D4 to D7 above 5%. Fix, then rerun within two weeks on a fresh draw of 60 cases. A rerun short of go but clear of stop ships that distribution as preview, with one feed engineer added.
- Stop, judged on the rerun: D1 plus D2 above 2%; 4 or more twin failures; a comparator mismatch that persists; 2 or more foreign-origin fixtures wrong. Drop the own consumer; base it on Apache-2.0 vunnel or trivy-db code [VERIFIED: N05], code only and not their databases, and repeat the differential.

## Roles and effort (person-days by role)

Pilot lead 14; Windows data engineer 38; Windows lab engineer 30; Linux data engineer 26; Linux lab engineer 16; two raters 26; legal liaison 2. Total 152, about 2.5 full-time equivalents and 97,000 to 126,000 USD at 640 to 830 USD per day [ASSUMPTION: estimate, no measured basis]. Rater days: calibration 4.4; Windows audit 6.7 (6 minutes per triple); Windows disagreements 3.3 (40 items, 15 minutes, two raters); Linux 9.1; fallback arm 1.0; adjudication 2 [ASSUMPTION: 6 productive hours per day; timings checked in calibration]. Not budgeted: a Linux rerun (about 8 person-days per distribution), the Windows repeat spike and the Linux stop path (20 to 30 each) [ASSUMPTION].

## Non-people cost

2,000 to 5,000 USD for cloud VMs, snapshots, RHEL instances, and Windows Enterprise and Intune seats for client and hotpatch hosts [ASSUMPTION: G02's own estate figure is tagged speculation]. Windows 10 ESU bought outside Azure is 61 USD per device for year one, doubles each year and is cumulative [VERIFIED: ESU page above].

## Weeks and dependencies

Week 1: sign-off, licences, hotpatch enrolment, expected results, case draw. Weeks 2 to 4: build on development sets. Week 5: calibration, Linux frozen run, checkpoint 1, freeze. Week 6: Linux report. Weeks 6 to 8: Linux fix and rerun if triggered. Weeks 6 to 11: checkpoint 2 [INFERENCE: Patch Tuesdays are 28 or 35 days apart, so the judged one falls in weeks 6 to 10; the catalogue may lag seven days]. Weeks 11 to 12: rating and report.

P9 freezes figures on day 2 of week 12 [VERIFIED: P9]. Every threshold count for checkpoint 2 reaches P9 by that day; the report follows by the end of the week. If the scan window closes after the end of week 10, rating cannot finish in time and the Windows lines go to P9's week 16 decision as re-plan. The integrated plan therefore asks for a kickoff that puts the judged Patch Tuesday in week 7 or 8, which leaves two weeks of float; weeks 6 and 9 stay permitted [INFERENCE: integrated plan, conflict C4].

Dependencies, and what a miss changes:

- P7 question 1, interim view by end of week 2. Absent at end of week 3, or negative: the CVE List arm is the only Windows arm and the MSRC question stays open.
- P7 question 3, interim view on the Debian tracker. Negative: the Debian leg is dropped and RHEL 9 is judged alone.
- Windows client licences by week 2. Azure requires a per-user subscription licence to run Windows 11 images for production and names a separate dev and test route [VERIFIED: https://learn.microsoft.com/en-us/azure/virtual-machines/windows/windows-desktop-multitenant-hosting-deployment]; no licence-included client image was found [INFERENCE: from that page; not searched further]. Not cleared by week 4: the spike runs on the 22 server states, thresholds unchanged, claim limited to servers.
- ESU entitlement for Windows 10 22H2 and Server 2016, and a RHEL 9 licence basis.
- Hotpatch enrolment in week 1: eligible licence, Intune, virtualization-based security and the latest baseline [VERIFIED: https://learn.microsoft.com/en-us/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates].
- Kickoff timing. Planned baselines fall in January, April, July and October, and a baseline replaces that month's hotpatch release [VERIFIED: both hotpatch pages]. In 2026 only 6 of 12 months carried 100 or more hotpatch entries [VERIFIED: N06 counts]. Kickoff is set so the judged Patch Tuesday falls in weeks 6 to 9 and outside a planned baseline month.
- Two raters who wrote neither matcher.

## Legal and clean-room constraints

- MSRC data and the `wsusscn2.cab` catalogue, whose terms are not established [VERIFIED: appendix A]: internal evaluation on owned hosts only, nothing redistributed, until counsel answers. The same holds for Debian's tracker, whose licence is unstated [VERIFIED: N05]. Use of the Microsoft scan as a validation oracle for a commercial product goes to counsel under P7 question 1.
- The Windows evaluation licence text was not found; Red Hat's developer subscription is "Development or testing use only" [VERIFIED: G02]. Use licence-included cloud servers; client hosts need the licence basis above.
- No Tenable, Qualys, Rapid7 or Greenbone content, output or site as input, oracle or comparison. Staff do not open notes 08 and 15. Matcher authors work from the Microsoft sources N06 cites, not from N06's passages on incumbent scanners.
- Comparators are written in-house or taken from permissively licensed code after a licence check; rpm and dpkg source is not copied [ASSUMPTION: both are GPL-family, not fetched].
- Read-only collection on owned VMs and fixtures; no exploits or probes.

## Threats to validity

- Each oracle shares a publisher with its feed, so agreement shows consistency, not correctness [INFERENCE: G05's verifier on same-vendor feed pairs]. Twin expected verdicts and the audit pages come from that publisher too.
- The offline scan returns updates, not CVEs [INFERENCE: N06]; only the audit tests the KB-to-CVE join.
- Zero of 40 host-scans still allows 7% to 9%, and the 40 states behave as nine groups. Zero D2c among 9 to 16 fully patched hosts allows 17% to 30% [INFERENCE: computed]. The Windows gate screens gross failure on one Patch Tuesday; it is not an accuracy figure.
- Clean installs say nothing about in-place upgrades, pending reboots or managed fleets.
- Facts are read locally on owned VMs. No remote, agentless or agent collection path is exercised, so a go says the matcher is right when it is handed correct facts, not that the product can obtain them. The agentless Windows path rests on thin libraries [VERIFIED: REPORT.md, limits table] and no pilot tests it [INFERENCE: adviser review, F9].
- A hotpatch release may not follow the freeze (September 2026 had none [VERIFIED: N06]); then hotpatch stays unclaimed.
- RHEL repositories may not serve every superseded build [ASSUMPTION: untested]; skipped draws bias the sample toward packages with retained builds.
- Four foreign-origin fixtures passing has a lower bound of 51% [INFERENCE: computed]; it shows the mechanism exists, not its hit rate.

## Deliverables

Two prototype matchers; estate and fixture manifests; the class guide and calibration results; a disagreement ledger with both raters' labels; a results report with one line per threshold and band, the hotpatch observation, the fallback arm result and a re-based Windows estimate.

## Inputs needed from the sponsor

1. Confirm the 12-week envelope, 152 person-days and two raters who are not matcher authors.
2. Counsel's interim views (P7 questions 1 and 3) by week 2 and a date for the final Microsoft answer.
3. Licence basis: Windows client seats, ESU for Windows 10 22H2 and Server 2016, RHEL 9; whether Windows Enterprise with Intune is held.
4. Confirm the release list. Server 2016 is ESU-only from 2027-01-13. The feed also lists Windows 11 26H1 and 26H2 [VERIFIED: N06], which the list omits. Debian 12 is in long-term support; Debian 13 is not tested.
5. Set kickoff against the Patch Tuesday and baseline calendar.
6. Accept that these thresholds gate a no-claims release only.
