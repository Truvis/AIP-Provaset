# How large open collections of security content are organised, shipped and kept consistent

Research for the question "groups and types, or one big growing database?". Read and measured on 2026-12-25.

Marks used below:

- **[m]** measured by me on 2026-12-25: file trees and commit history of the public repository, or the size a server reports for the published file.
- **[d]** read in the project's own document or commit message.
- **[s]** seen only as an extract in a web search result, not opened.
- **Inference** is my own conclusion, not a statement of a source.

## 1. Answer in brief

**It is not either/or. Most of these collections do both.** They keep one small text file per entry as the source, and build something else from it for the client: a package, a compressed bundle or a database file. The "one big database" is an output, not the place where people work. Exceptions: D3FEND edits one large file, Nuclei ships an archive of its source files and lets the engine build an index on the machine, and signature-base and the GitHub Advisory Database are used straight from the repository.

Five findings carry most of the weight:

1. **Folders age badly when they stand for an opinion or a state.** Protocol, tactic, review state, "removed" and threat type all led to mass moves later. Year folders taken from the CVE id lasted: nuclei introduced them in 2021 and kept them through its later move. Platform folders lasted mostly.
2. **Many-to-many grouping moved out of folders and out of the entry files** into tags, profiles and mapping files.
3. **Values that change daily do not belong in the entry files.** Nuclei writes the EPSS score into each template. One daily update changed up to 4,902 files, and all of them were then signed again [m].
4. **Generated files do not belong in the source branch.** Splunk stopped committing its build output in July 2024. In nuclei-templates about a third of all commits (26,864 of 79,685) are automatic, mostly to regenerate lists, checksums and signatures [m].
5. **The id is the identity, never the path.** Entries that are withdrawn stay as a marked record, with a reason and a pointer to the replacement.

## 2. Comparison

| Collection | Source arrangement | Entries [m] | What clients get | Size of the artifact | Update |
| --- | --- | --- | --- | --- | --- |
| SigmaHQ | rule type, then platform, then log source | 3,807 rules in the `rules*` folders | ZIP packages by status, level and type [d] | not measured | whole package, tagged by date |
| Elastic rules | platform or integration, flat; tactic in the file name | 2,671 rule files, 141 of them deprecated | registry package, one JSON per rule and version | 24.5 MB zip, 7,065 rule files, 2,660 ids [m] | whole package per version |
| Splunk content | data domain (endpoint, cloud, network, web, application) | 2,267 detections, 317 more under `removed` | one app package [d] | not measured | whole app |
| Nuclei templates | protocol, then kind, then year for CVEs | 14,924 templates | archive of the whole repository | not measured | whole archive; the client works out added and removed files itself |
| ComplianceAsCode | topic tree, one folder per rule | 2,599 rules | generated SCAP files, playbooks and scripts per product [d] | not measured | whole release |
| CVE List V5 | year, then blocks of 1,000 numbers | 453,881 records | git, daily full ZIP, hourly difference ZIP [d] | `deltaLog.json` alone 26.9 MB [m] | whole and difference |
| GitHub Advisory Database | review state, year, month, id | 38,877 reviewed, 393,234 unreviewed | git, API | none seen in the repository | git |
| OSV | bucket: ecosystem, then id | 49 ecosystem names | ZIP per ecosystem and one for all, plus a list of changed ids [d] | all: 3.46 GB; Ubuntu: 1.00 GB; Debian: 95 MB [m] | whole, or single records from the change list |
| Trivy database | source repository by feed, then year or package | 874,684 files in the main source repository | one key value file (BoltDB) in a container registry | 156 MB compressed; Java index 1.02 GB [m] | whole, built every 6 h, default client interval 24 h [d] |
| Trivy checks | cloud provider and service, docker, kubernetes | not counted | one bundle in a container registry | 0.24 MB [m] | whole |
| Grype database | one provider module per feed | not counted | one SQLite file, zstd compressed | 242 MB [m] | whole, daily; the client has an age limit, 5 days by default [d] |
| Wazuh CTI | service: three content categories | not public as a file tree | index content | not measured | snapshot first, then changes since an offset; full snapshot as fallback [d] |
| YARA: signature-base | one flat folder, type in the file name prefix | 752 files | the repository itself | not measured | git |
| YARA Forge | no rules of its own; collects 45+ repositories [d] | n/a | three packages by quality (core, extended, full) | not measured | whole, weekly |
| ATT&CK | object type (older repository); domain and release (newer one) | 37,901 object files (older) | one JSON per domain and release, plus an index | 55.7 MB for Enterprise [m] | whole |
| D3FEND | one ontology file | 48,469 lines, 3.4 MB | JSON, OWL, TTL built from it | 4.8 MB JSON [m] | whole |

## 3. What they changed later, and why

This is the most useful part. Each row is a commit or document I read.

| Who, when | Change | Size | Reason |
| --- | --- | --- | --- |
| Nuclei, 2021-01-02 | CVE templates moved into year folders | 145 files, done early [m] | none given |
| Nuclei, 2023-04-27 | everything HTTP moved from the root to `http/` | about 5,700 files in one commit [m] | other protocols had "reduced visibility" and the layout was "less organized" [d]. The engine needed a new version; old paths were supported for a short time only |
| Sigma, 2023-05-02 and before | separate trees for emerging threats and hunting | 181 exact moves in that commit [m] | three rule types with different use: alerting, timely threats, hunting [d] |
| Sigma, since 2021 | many rounds of "order rules" and file name normalisation | 4,101 exact renames in the rule folders [m] | a naming convention came after the content |
| Elastic, 2021-07-21 | rules of integrations got their own folders, plus metadata | about 150 files [m] | "Track integrations in folder and metadata" [d] |
| Splunk, 2020-10 | flat folder split by data domain | 239 files [m] | none given |
| Splunk, 2024-07-23 | build output `dist/` deleted from git | 136 files; the folder had 474 commits [m] | none given; the release job had committed it on every release |
| Splunk, 2025-03-18 | folder `deprecated` renamed to `removed` | 229 files [m] | none given; deprecated and removed are now two separate steps |
| ComplianceAsCode, 2018-08-16 | rule text, checks and fixes, which lived in separate trees, put into one folder per rule | 1,629 moves [m] | "a rule was a completely separate entity from the check and fix content it described" [d] |
| ComplianceAsCode, 2021-06-11 | products moved into `products/` | about 1,100 files [m] | "more structured"; the commit offers symlinks so that old patches still apply [d] |
| ComplianceAsCode, 2024-01-26 | list of products removed from every rule; profiles now decide | 1,498 files [m] | profiles alone should decide what is built [d] |
| ComplianceAsCode, 2024 to 2025 | CIS, STIG and CCI numbers removed from rules, kept in control files | 511, 529 and 918 files [m] | one mapping per policy instead of a number in every rule (**inference** from the commits) |
| ComplianceAsCode, 2024-04-18 | audit group moved to another folder | 1,366 files [m] | **the folder order decided the order of the fixes**, and audit had to run last [d] |
| Trivy sources, 2023-06-05 | monthly job that throws away old git history | whole repository [d] | none given; the repository only grows |
| Trivy sources, 2023-06 to 2023-08, 2026-11 | Red Hat, Debian, NVD and later SUSE moved to repositories of their own | [d] | none given |
| Trivy sources, 2026-10 to 2026-11 | one Red Hat document reached 101.5 MiB, over GitHub's 100 MiB limit; fields dropped, then the document split | [d] | hard limit of GitHub |
| Trivy database, 2022-01 | download moved to GitHub's container registry | [d] | none given |
| Trivy database, 2024-09 | also published to Amazon's registry; today four registries, and the client tries two of them in turn | [d] | none given in the commit; users reported "too many requests" errors around that time [s] |
| Trivy checks, 2025-06 to 2025-12 | old id field dropped and the `AVD-` prefix removed from ids | first try reverted after 26 days, then redone in steps with the old ids as aliases [d] | none given |
| Grype, early 2025 | database schema 6 replaced schema 5 | 1.6 GB to 900 MB on disk, 210 MB to 65 MB compressed at that time [d] | size, and "namespaces" as a search key had to go [d] |
| ATT&CK, 2026-04 | tactic "Defense Evasion" split into two | see below | taxonomy decision of the publisher |

### One taxonomy change, three ways to take it

ATT&CK 19 (April 2026) split the tactic Defense Evasion into Stealth and Defense Impairment [d]. What it cost others:

- **Sigma** keeps the tactic as a tag in each rule. One change request edited 1,612 files [m].
- **Elastic** puts the tactic in the file name. 436 file names under `rules/` still begin with `defense_evasion` [m]. The name is now wrong and harmless, because nothing depends on it.
- **Elastic, second lesson:** the mapping is no longer edited in the rules for a new version. A translation table is applied when the package is built, so two ATT&CK versions can be shipped for different product versions [d].

**Inference:** never use somebody else's taxonomy as a folder. Keep it as data with a version number, and translate at build time.

### Mass edits from fields inside the entry files [m]

Commits since 2023 that touched very many files at once, moves not counted as such:

| Repository | Files | Reason |
| --- | --- | --- |
| nuclei-templates | up to 4,902, almost daily | EPSS scores, followed by new signatures for the same files |
| sigma | 2,931 | new version of the rule format |
| security_content | 1,764 | version raised everywhere because output fields were added |
| detection-rules | 1,981 and 1,776 | new tags |
| content | 1,498 | product list removed |

For nuclei between 2026-06-25 and 2026-12-25: 181 EPSS commits, median 3,292 files, together 566,592 file changes. GitHub shows at most 300 files in one diff, so no person can review such a commit there.

## 4. Notes per collection

### SigmaHQ
- Rule type is the top folder: generic, emerging threats (by year), hunting, compliance, placeholder. Under it platform and log source. The widest folder has 1,193 files.
- Grouping for users is done by fields, not folders: `status`, `level` and type decide the package.
- Identity is a random UUID. A big change of logic gets a new id. `related` records `derived`, `obsolete`, `merged`, `renamed` and `similar`.
- Deprecated rules move to `deprecated/`, with a generated list as CSV and JSON.
- A test searches for rules with the same detection logic.

### Elastic detection rules
- The folder README says that the structure is flat on purpose, because nested trees are "hard to navigate".
- `version.lock.json` holds version and hash of every rule in one file: 1.1 MB, 33,588 lines, 141 commits, 116 of them by the release job [m].
- A rule that has shipped may not simply be deleted. It is marked, moved, and needs a date and a reason that the product shows.
- The package carries older versions of each rule, so that an update can be compared with what is installed. The number is capped in the build code: at most 4 versions of one rule in package 9.6.6 [m].

### Splunk security content
- Grouping by `analytic_story`, ATT&CK id, asset type and data source inside the file. Stories are separate files.
- Removed content keeps its file, with `reason`, `removed_in_version` and `replacement_content`.
- The documentation warns what a removal does to customers: scheduled searches can fail with "Alert is invalid", and local settings can be orphaned. The product has a dashboard that lists deprecated detections still in use.

### Nuclei templates
- Selection for users runs on tags, severity and ready-made profiles.
- The default exclusion list names templates by path, so a move can silently bring an excluded template back (**inference**).
- The engine got an index of the metadata in December 2025, because reading every YAML file only to filter was slow. It is a local cache, not a shipped file.

### ComplianceAsCode
- The folder name is the rule id. Everything about one rule is in that folder, tests included.
- Membership (product, policy, software component) lives in separate files. The build fails when a rule of the Linux benchmark belongs to no component.

### CVE List V5
- Blocks of 1,000 numbers keep every folder at 1,000 entries or fewer.
- `deltaLog.json` normally covers 30 days. In February 2026 it was cut to 15 days so that a mass correction would not push it over the size limit.
- Rejected records stay in the list with the state `REJECTED`, a reason and an optional `replacedBy`.
- It takes no pull requests. The repository is an output of a service.

### GitHub Advisory Database
- Year and month are the publication date. A mass import put **145,033 entries into one folder** (`unreviewed/2022/05`), 48 times what GitHub itself recommends.
- The review state is a folder, so a review changes the path: 184 advisories moved in the last 400 commits (2026-12-10 to 2026-12-25) [m].
- The README says that the structure may change in ways that break users.

### OSV
- Standard fields for the lifecycle: `modified`, `withdrawn`, `aliases`, `upstream`, `related`. Withdrawn records stay in the download.
- The change list is sorted newest first. A client stops reading at the first time stamp it knows. The full list is 185 MB, so it is meant to be read only in part.

### Trivy
- The build job needs about 75 GB for its sources and deletes other software from the build machine first.
- For the checks there is a copy inside the program as a fallback.

### Grype
- The current database is mostly a store of JSON pieces with search indexes. More normalisation saved space on disk and sometimes made the compressed file larger.
- The compressed file was 65 MB when schema 6 was introduced and is 242 MB today. **Whole downloads grow.**
- Client files: version 5 had a growing list of all databases; version 6 has one small `latest.json` with path and checksum.

### Wazuh
- The rule repository was made read-only and merged into the main repository. The rule files there carry a number in the name.
- Vulnerability data from many feeds is merged into one record per CVE in a central service.
- New content is loaded beside the old and then switched over.

### YARA collections
- `Yara-Rules/rules` sorts by category and commits generated index files. Last commit: April 2022.
- YARA Forge exists because many collections overlap. It finds duplicates by a hash of the logic and not by name, adds the source as a prefix, and lets quality and age decide the package.

### ATT&CK and D3FEND
- ATT&CK keeps both layouts alive in two repositories, years after the second one was added.
- Revoked and deprecated objects stay in the data so that workflows depending on them keep working.
- D3FEND is the only real "one big file" source here. Its README asks editors not to change many lines without need, so that reviews stay possible.

### Debian security tracker (not on the list, but the best counterexample)
- All CVEs are in one text file in git, 16 MB when the issue was written. The issue says that each change stores a new copy that git cannot easily share, and that clone and push are "needlessly slow".
- A test with one file per CVE in a single folder also had problems. Year folders solved them. I found no decision in the issue.

## 5. Limits of GitHub, from its documentation

| Limit | Value |
| --- | --- |
| Entries in one folder | 3,000 recommended |
| Folder depth | 50 recommended |
| Repository on disk (`.git`) | 10 GB recommended on one page; another page says ideally under 1 GB, and strongly recommends under 5 GB |
| One file | 1 MB recommended; warning above 50 MiB; blocked above 100 MiB |
| One push | 2 GB, enforced |
| Reads such as clone and fetch | 15 per second and repository, recommended |
| Pushes | 6 per minute and repository, recommended |
| Merges of pull requests | 1 per minute, recommended |
| Diff in a pull request | 300 files, 20,000 lines or 1 MB |
| Folder listing by API | 1,000 files; tree API 100,000 entries or 7 MB |
| API without a login | 60 requests per hour and address |
| API from an Actions job | 1,000 requests per hour and repository |
| `raw.githubusercontent.com` without a login | limited since May 2025; **no number is published** |
| Release | 1,000 files, each under 2 GiB; no limit on total size or bandwidth |
| Immutable releases | tag and files cannot be changed afterwards; a signed record is created |
| GitHub Pages | 1 GB site, 100 GB per month (soft); not meant for running a commercial service |
| Container registry | 10 GB per layer |
| Git LFS | 10 GiB storage and 10 GiB traffic included on Free and Pro, 250 GiB each on Team and Enterprise |

GitHub also says that generated files should be stored outside git, and it reserves the right to throttle accounts with excessive use.

## 6. What this means for Provaset

All of this section is **inference**.

Own numbers [m], from the 19 different detections now in the working trees: 1.17 MB in total, median 38.6 kB, 69% of the content is embedded tests. As one compressed file they are 80 kB, about 4 kB each. If that ratio holds, 3,000 detections would be about 180 MB as files and about 13 MB as one bundle. Nineteen files are a thin basis for that.

**Recommendation: one file per detection as the source, sorted by things that never change; groups as metadata; and one signed set of bundles, built by the release job, as the database that scanners load.**

1. **Folders:** `content/detections/<year of the CVE>/<ID>.json`. Checks without a CVE get a folder per kind of id, for example `config/` or `eol/`. No folders for severity, product, tier, review state or tactic. The busiest CVE year in nuclei has 853 files, well under 3,000. The index already stores a path per entry, so the scanner should not care.
2. **When:** soon. There are fewer than 30 files today. Several branches add files to the flat folder, so the move should wait for a point where they are merged.
3. **Groups:** a small fixed list of fields (platform, product, component, kind of check), checked by lint, with the allowed values in one file. A detection may be in several groups. Scan profiles choose by these fields. Foreign taxonomies such as CWE or ATT&CK carry their version and are translated at build time.
4. **Take changing values out.** The detection format has a `kev` field in each file. `docs/COVERAGE.md` already plans `signals.json.gz` for the same data. Only one of them should exist, and it should be the second. The same goes for EPSS. Otherwise a new KEV entry changes a reviewed file and its signature.
5. **Ship bundles, not single files.** Today the scanner fetches each detection with its own request. With thousands of detections that meets the unnumbered limit on raw downloads. Put detections into bundles like the planned row bundles, publish them as files of an immutable release, and let the client load only bundles whose hash changed. That gives most of the benefit of a difference update without a difference format. Keep a mirror address in the configuration.
6. **Keep generated bundles off the main branch.** The specification commits the signed index to the repository. That works at the present size. Whether the index stays there is a decision for the team; the bundles should not go there.
7. **Withdrawing:** keep the file, mark it, and add date, reason and replacement. The index has a `revoked` list of ids without a reason. Reports should be able to tell a customer why a finding is gone. Never reuse an id. Keep old ids as aliases.
8. **Duplicates:** lint for two detections with the same id or alias, and for equal logic under different ids.
9. **No SQLite as the source.** It cannot be reviewed or merged line by line. As a local cache in the scanner it is an option if loading the bundles becomes too slow. `docs/COVERAGE.md` sets a limit of 2 seconds, which gives a clear point to decide.

When to look again: a folder above 2,000 entries, a bundle above 50 MB, the index near its 5 MB cap (about 28,000 entries at 178 bytes each), or a routine change that touches more than 300 files.

## 7. Not verified

- **Issue trackers were hardly read.** The session blocks GitHub's web pages and API for repositories that are not attached. I used commit messages and documents in git, and search extracts. Reasons marked "none given" may be explained in a pull request I did not see. I found no user complaints about broken links after a move and cannot say that there were none.
- I opened one GitHub issue page (elastic/kibana 137420) with the web fetch tool, although I had decided to respect that block. Nothing in this file rests on that page.
- The SigmaHQ article about its new folder structure refused access. The reasons above come from `Releases.md` and the README.
- Sizes of the Sigma, Splunk, Nuclei, ComplianceAsCode, CVE List and YARA Forge downloads.
- How Trivy, Grype and Wazuh behave when an update fails. I read documents and did not run the programs.
- The Debian text was read through a summarising tool and could not be compared with the page. The page gives no dates.
- Entry counts are counts of files. Sigma, Elastic and nuclei files can hold more than one item or none that is active.
- Moves were counted by identical content. Files that were moved and edited in one commit are missing, so the numbers are lower bounds. For the nuclei move of 2023 the number is that of added and deleted files.
- The estimate for 3,000 detections is an extrapolation from 19.

## 8. Sources

Repositories, read by git on 2026-12-25 (commit named where a statement rests on it):

- https://github.com/SigmaHQ/sigma : `README.md`, `Releases.md`, `CONTRIBUTING.md`, `deprecated/`, `tests/test_rules.py`; 637d61088, 34c5d66c2, 598d29f81
- https://github.com/SigmaHQ/sigma-specification : `specification/sigma-rules-specification.md`, `sigmahq/sigmahq-filename-convention.md`
- https://github.com/elastic/detection-rules : `rules/README.md`, `docs-dev/deprecating.md`, `docs-dev/multi-version-threat-mappings.md`, `detection_rules/etc/version.lock.json`; 1882f4456, 0475804db, 48086f0bb
- https://github.com/splunk/security_content : `README.md`, `removed/`; 443d86c86, 5bc036a1f, b1d1ae90d, d9960562b
- https://github.com/projectdiscovery/nuclei-templates : `README.md`, `.nuclei-ignore`, `profiles/`; ba58677a74, e0af666e1c, e4bcfced2e, 9548b36dce
- https://github.com/projectdiscovery/nuclei : 9102f333
- https://github.com/ComplianceAsCode/content : `docs/manual/developer/06_contributing_with_content.md`, `components/`; 78aa4de880, 0de5fc1c34, c6c3dc1348, a64f8e6daa, eae7cdd12b, 25e4d2400b, ac9647966d, e05e905d0d, 4ef6a60c87
- https://github.com/CVEProject/cvelistV5 : `README.md`, `cves/delta.json`, `cves/deltaLog.json`; https://github.com/CVEProject/cve-schema
- https://github.com/github/advisory-database : `README.md`, file tree, last 400 commits
- https://github.com/google/osv.dev : `docs/data.md`; https://github.com/ossf/osv-schema : `docs/schema.md`
- https://github.com/aquasecurity/trivy-db : `README.md`, `.github/workflows/cron.yml`; https://github.com/aquasecurity/vuln-list ; https://github.com/aquasecurity/vuln-list-update : 4c2c29a, ecaf114, f54b1d9, a27e53a, e4faf79, 0230978, e350af2
- https://github.com/aquasecurity/trivy : `docs/guide/configuration/db.md`, e65274e0e, 9988147b8; https://github.com/aquasecurity/trivy-checks : a8ac464, db2e49d, 2b52882, 79d2754
- https://github.com/anchore/grype , https://github.com/anchore/grype-db , https://github.com/anchore/vunnel
- https://github.com/wazuh/wazuh , https://github.com/wazuh/wazuh-ruleset
- https://github.com/Neo23x0/signature-base , https://github.com/Yara-Rules/rules , https://github.com/YARAHQ/yara-forge : `docs/decisions.md`, `yara-forge-config.yml`
- https://github.com/mitre/cti , https://github.com/mitre-attack/attack-stix-data : `README.md`, `USAGE.md`; https://github.com/d3fend/d3fend-ontology : `README.md`

Published files, size as reported by the server:

- https://epr.elastic.co/search?package=security_detection_engine
- https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2 , `trivy-java-db` tag 1, `trivy-checks` tag 2
- https://grype.anchore.io/databases/v6/latest.json
- https://osv-vulnerabilities.storage.googleapis.com/all.zip , `modified_id.csv`, `ecosystems.txt`
- https://d3fend.mitre.org/ontologies/d3fend.json

Pages (the short quotations were compared with the page text, except Debian):

- https://projectdiscovery.io/blog/nuclei-template-v9-5-0-update
- https://anchore.com/blog/grype-db-schema-evolution-from-v5-to-v6-smaller-faster-better/
- https://oss.anchore.com/docs/architecture/grype-db/
- https://documentation.wazuh.com/current/wazuh-cti/how-it-works.html
- https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html
- https://help.splunk.com/en/splunk-enterprise-security-8/security-content-update/how-to-use-splunk-security-content/6.3/use-splunk-security-content/deprecated-analytics-in-escu
- https://www.mail-archive.com/open-scap-list@redhat.com/msg00738.html
- https://attack.mitre.org/resources/updates/updates-april-2026/
- https://salsa.debian.org/security-tracker-team/security-tracker/issues/2

GitHub documentation:

- https://docs.github.com/en/repositories/creating-and-managing-repositories/repository-limits
- https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github
- https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
- https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases
- https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
- https://docs.github.com/en/rest/repos/contents , https://docs.github.com/en/rest/git/trees
- https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits
- https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry
- https://docs.github.com/en/billing/concepts/product-billing/git-lfs
- https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies
- https://github.blog/changelog/2025-05-08-updated-rate-limits-for-unauthenticated-requests/

Search extracts only [s]: rate limit reports for the Trivy database, October 2024 (https://github.com/aquasecurity/trivy/discussions/7538).
