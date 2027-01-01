# From 7 sample detections to broad coverage

Research and measurement for Provaset, 2026-12-25 (UTC). Candidate list: `(scratch directory of that session)`. Scripts, feeds, prototype and logs: `(scratch directory of that session)`.

How to read the claims: **measured** means computed here from the named file or run. **Vendor** means read on the linked page. **Own conclusion** is marked as such.

## Result

1. **Breadth without a model is available now.** The feeds the pipeline already uses give a fixed version for **62,491 CVEs** in at least one of 12 supported releases. **29,807** of them concern packages of a typical server, **8,008** of those outside the kernel. (measured)
2. **The present format cannot carry it.** As one file per detection the full set is about 1.28 GB. The signed index reaches its 5 MB cap at about 24,500 entries. 20,000 detections take 44 to 49 s to load and check, 850 MB of memory, and 4.5 to 11.5 s per host to evaluate. (measured)
3. **A row bundle can.** The same 62,491 CVEs with 2,004,653 rows fit into 8.1 MB of gzip files, load in 0.6 s with 84 MB of memory and evaluate in 2 to 8 ms per host. On 20,000 CVEs it gave the same verdicts as the present engine except one, and in that one the present engine was wrong. (measured, prototype)
4. **Six defects have to be fixed before the volume goes up.** Each is harmless with 7 samples and serious with 60,000 (section A6). The worst three: Debian kernels are never matched, Debian entries marked "unimportant" become findings, and a fixed package can hide an affected one.
5. **Depth.** 60 CVEs with a vendor-stated condition are listed, 40 of them in the CISA KEV catalogue. **12 fit the present fact catalogue, 13 fit in part, 35 need new facts.** Two small fact types for the kernel, plus parsers for Apache httpd, sectioned files and XML with a Tomcat version, complete 27 more.
6. **A decision is needed from the owner:** nobody can review 60,000 rows one by one. Section A5 proposes a named batch review that the report shows as such. (Decided on 26 December 2026: one person's look at the summary of changes is enough, `docs/COVERAGE.md` section 1.)

## Part A. Breadth without a model

### A1. Feeds and method

| Feed | File | Size | State |
| --- | --- | --- | --- |
| Debian security tracker | `security-tracker.debian.org/tracker/data/json` | 104,555,311 B | 2026-12-25 00:44 |
| Ubuntu, OSV format | `security-metadata.canonical.com/osv/osv-all.tar.xz` | 75,820,764 B | 2026-12-24 18:36 |
| Red Hat CSAF VEX | `security.access.redhat.com/data/csaf/v2/vex/csaf_vex_2026-12-20.tar.zst` | 493,335,451 B | 2026-12-20 |
| Alpine secdb | `secdb.alpinelinux.org/v3.22` to `v3.25`, `main` and `community` | 8 files, about 1 MB | 2026-12-21 |
| CISA KEV | `cisa.gov/.../known_exploited_vulnerabilities.json` | 2,012,516 B | catalogue 2026.12.23, 1,867 entries |

Each file was fetched once. Two sources differ from the ones in `pipeline/provaforge/feeds`, because those answer one CVE per request: the Ubuntu archive is the publisher's own file behind the OSV records (compared with `api.osv.dev` for two CVEs, 9 of 9 entries equal), and the Red Hat archive holds the same vendor data as the Security Data API in another format. Debian `TEMP-` entries were left out.

"Fixed" counts CVEs with a fixed version for at least one source package. "In life" counts those whose fix reached the release after it was published, because a host that was installed from the release cannot be below an older fix. In-life is exact for Ubuntu (the record lists affected published versions) and Red Hat, and a rule of thumb for Debian (`+debNuM` in the version, or a kernel above the first one of the release, taken as 6.1.27 and 6.12.38 from memory). It cannot be told for Alpine.

### A2. CVEs per release (measured)

| Release | Fixed version | In life | No fix listed | Support |
| --- | --- | --- | --- | --- |
| Debian 12 | 49,120 | 22,268 | 12,013 | LTS until 2028-06-30 |
| Debian 13 | 54,199 | 18,908 | 9,676 | until 2028-08-09, LTS 2030-06-30 |
| Ubuntu 22.04 | 22,102 (1,855 only with Pro) | 21,951 | 40,771 | until May 2027 |
| Ubuntu 24.04 | 19,213 (1,356 only with Pro) | 19,179 | 37,509 | until May 2029 |
| Ubuntu 26.04 | 11,104 (809 only with Pro) | 11,046 | 16,618 | until May 2031 |
| RHEL 8 | 7,881, plus 2,120 only in module streams | 7,881 | 11,061 | not verified |
| RHEL 9 | 8,874, plus 315 only in module streams | 8,874 | 13,628 | not verified |
| RHEL 10 | 4,275 | 4,275 | 10,398 | not verified |
| Alpine 3.22 | 7,946 | unknown | not published | until 2027-05-01 |
| Alpine 3.23 | 9,030 | unknown | not published | until 2027-11-01 |
| Alpine 3.24 | 9,700 | unknown | not published | until 2028-06-01 |
| Alpine 3.25 | 10,241 | unknown | not published | until 2028-11-01 |
| **Any of these** | **62,491** | 38,161 without Alpine, 43,184 with every Alpine entry | | |

Support dates: [Debian](https://www.debian.org/releases/), [Ubuntu](https://ubuntu.com/about/release-cycle), [Alpine](https://alpinelinux.org/releases/). 22,195 of the 62,491 concern only the kernel. Of the 1,867 KEV entries, 256 have a fixed version in one of these releases, 142 in life, 77 in the typical server set: most of KEV is appliances, Windows and applications without a distribution package.

### A3. A typical server (measured)

The package sets come from the package managers themselves (`apt-get -s`, `dnf --assumeno`, `apk --simulate` in clean containers). The kernel is counted under its tracker name. *Base*: the standard set with SSH, sudo, kernel, git, Python. *Wide*: base plus nginx, Apache httpd, PHP, MariaDB, PostgreSQL, Redis, memcached, Docker or Podman, BIND, dnsmasq, Postfix, Dovecot, Samba, HAProxy, Squid, Java 17, Node.js, OpenVPN, SNMP, NFS, Ruby, Go.

| Release | Source packages base / wide | Fixed base / wide | Wide without kernel | In life, wide | No fix, wide |
| --- | --- | --- | --- | --- | --- |
| Debian 12 | 205 / 332 | 18,999 / 21,588 | 5,276 | 12,239 | 2,193 |
| Debian 13 | 196 / 321 | 23,234 / 25,734 | 5,377 | 10,716 | 1,596 |
| Ubuntu 22.04 | 242 / 341 | 11,009 / 12,033 | 2,232 | 11,987 | 4,191 |
| Ubuntu 24.04 | 271 / 372 | 12,054 / 12,783 | 1,600 | 12,770 | 2,590 |
| Ubuntu 26.04 (set of 24.04) | 271 / 372 | 7,949 / 8,346 | 986 | 8,337 | 3,065 |
| RHEL 8 (set of Rocky 9) | 460 / 529 | 3,625 / 5,151 | 2,665 | 5,151 | not counted |
| RHEL 9 (set of Rocky 9) | 460 / 529 | 4,413 / 5,585 | 2,065 | 5,585 | not counted |
| RHEL 10 (set of Rocky 9) | 460 / 529 | 1,730 / 2,138 | 931 | 2,138 | not counted |
| Alpine 3.22 to 3.25 (set of 3.22) | 74 / 168 | 895 to 1,010 / 2,454 to 2,875 | 2,441 to 2,873 | unknown | not published |

What one host then sees, with all 62,491 CVEs loaded and the kernel matched correctly:

| Host | Update available | No fix |
| --- | --- | --- |
| Debian 12, wide, at the last point release | 5,882 CVEs in **48** source packages | 1,476 CVEs in 107 |
| Debian 12, wide, all updates installed | 46 CVEs in 8 | 1,476 CVEs in 107 |
| Ubuntu 22.04, wide, never updated since release | 11,927 CVEs in **144** source packages | 3,273 CVEs in 61 |

Two consequences for the console:

- The unit people act on is the package update, not the CVE. `docs/CONSOLE.md` section 8 stores one finding per machine and detection and plans for 50,000 findings on 500 machines. With full rows the same estate gives 0.8 to 7.6 million. For rows without a condition, store one finding per machine and source package, with the CVE list inside.
- "No fix" must be its own group. On an updated Debian host it is 97% of the list, and no operator can act on it.

### A4. Size and speed (measured)

Machine: 4 cores, 15 GB, other jobs running. 20,000 real CVEs were drawn at random and written as T2 detections with the pipeline's own functions (`make_row`, `assign_ids`, `build_tests`).

| | One file per detection (now) | Row bundle (prototype) |
| --- | --- | --- |
| Size per CVE | 20.5 KB indented, 14.6 KB compact, largest 82 KB | 0.13 KB |
| All 62,491 CVEs | about 1,280 MB (extrapolated from 4,000) | 8.1 MB gzip, 3.2 MB zstd, 40 MB unpacked |
| Index | 214 B per entry as `provaforge release` writes it: cap reached at 24,499 entries. 164 B compact: 31,968 | 6.2 KB for 38 files |
| Verify, schema, parse | 20 to 26 s for 20,000 | 0.43 s for 2,004,653 rows, plus 0.15 s for titles |
| Lint and embedded tests | 23 s for 20,000 | in the 0.43 s: each of 53,697 distinct fixed versions is parsed, compared with itself and with a version just below |
| Memory | 846 MB for 20,000 | 84 MB for all |
| One host, Debian 12, 511 packages | 10.3 to 11.5 s for 20,000 | 1.5 to 7.7 ms for all |
| One host, Ubuntu 22.04, 542 packages | 4.5 to 4.8 s for 20,000 | 3 to 4 ms for all |

Scaled in proportion, the present way needs about 150 s and 2.6 GB to load all 62,491, and `provaset scan` does that on every start (`cmd/provaset/scan.go` lines 226 to 243). `Pull` also fetches one file after the other: at an assumed 50 ms each, 62,491 files take 52 minutes.

The slow part of evaluation is not the comparison. `installedFor` walks all packages for every row, and planning calls it twice more. With a lookup by (distribution, release, package) and the same `eval.Evaluate`, 20,000 detections took 35 ms on Debian 12 and 210 to 320 ms on Ubuntu. That change alone is small and helps the present format too.

Check of the prototype against the engine on the same 20,000 CVEs, `version_unknown` left out: Ubuntu 22.04, 4,932 of 4,932 verdicts equal. Debian 12, 2,149 of 2,150 equal. The one difference is defect 3 in section A6.

### A5. Proposal: row bundles beside single detections

Single files stay for everything with a condition (T1, T3) and everything a person or a model wrote. Bundles carry feed rows only (T2).

```
content/index.json          schema 1.1: entries[] as today, plus bundles[]
content/index.json.sig      unchanged
content/detections/<ID>.json
content/rows/debian-12.jsonl.gz       one file per feed and release
content/meta/2026.jsonl.gz            title, CVSS, KEV flag per CVE year
```

Index entry of a bundle: `{"path", "sha256", "size", "raw_size", "records", "kind": "rows"|"meta", "distro", "release", "feed", "feed_time", "licence", "complete": true}`.

Row file, one JSON object per line, sorted, deterministic:

```json
{"kind":"rows","distro":"debian","release":"12","package_kind":"source","source":"debian-security-tracker","url":"https://security-tracker.debian.org/tracker/%s","licence":"unstated","reviewed_by":["<name>"],"review":"batch"}
{"package":"openssl","fixed":{"3.0.11-1~deb12u2":["2023-5363"],"3.0.13-1~deb12u1":["2023-5678","2023-6129"]},"unfixed":["2025-1"],"not_affected":["2024-2"]}
```

(The values in the second line only show the shape.) Grouping by fixed version is what makes it small: 2.0 million rows share 53,697 versions. URL and licence are stated once per file.

How the rules of SPEC section 7 carry over:

| Rule | With bundles |
| --- | --- |
| Signature before parsing | Unchanged. The index still fits in 5 MB: 24,000 single detections or more, and about 40 bundles |
| Hash and size before parsing | On the compressed bytes. Then unpack with a hard limit of `raw_size`, itself capped at 64 MB, so a small file cannot fill the memory |
| Rollback | Unchanged: `content_version` in the index. Add: `feed_time` of a bundle must not go backwards either |
| Skip, never abort | Two levels. A bad line skips one package and names it. A bad file keeps the last good copy of that file from the state directory and marks the platform as "row data from <date>". A missing platform is never silent, because it would look like a clean host |
| Self-test | The two embedded tests of a T2 detection say "the fixed version is not affected" and "just below is affected". The engine derives both from the row and runs them for every distinct version (measured cost above). Hand-written tests stay for single detections |
| Revocation | `revoked` applies to ids in bundles too. Add `revoked_rows` with (id, distribution, release, package) to take back one wrong row without losing the CVE |
| No duplicate | A single detection with the same id wins over bundle rows |
| Atomic activation, last known good | Unchanged |

Rules for the loader: read only the files for platforms that are scanned. Build the lookup by package name. Create a finding object only for hits.

**The release gate needs a decision.** (Made on 26 December 2026: `docs/COVERAGE.md` section 1. What follows is the proposal.) Today `release` refuses a detection that names no reviewer. Proposal for bundles: a named person approves the *batch*, not each row, on a report made by code: rows added, removed and changed per release, every removed or lowered row of the last 90 days listed, and 50 random rows opened at their source page. A count that moves by more than 10% stops the release. The report shows such findings as "feed data, batch review by <name>" and never as reviewed. This weakens the present rule for T2, so the owner has to agree.

### A6. Defects that must be fixed first

All found while measuring, each reproduced.

| # | Defect | Evidence | Fix |
| --- | --- | --- | --- |
| 1 | **Debian kernels are never matched.** Installed image packages come from the source `linux-signed-amd64`, the tracker names `linux` | The wide profile of Debian 12 has no package with source `linux`. With the alias, "update available" rises from 552 to 5,882 CVEs | Alias table for signed kernels: `linux-signed-<arch>` and `linux-signed` to `linux`, with the version rule `6.1.195+1` to `6.1.195-1` |
| 2 | **Debian "unimportant" becomes a finding.** `feeds/debian.py` does not read `urgency`. [Debian](https://security-team.debian.org/security_tracker.html) uses the word when the problem does not affect the binary packages or is no issue in practice | 3,942 of 24,055 open rows for Debian 12 and 13. Example: CVE-2026-123158, in KEV, concerns OpenSSH on musl. The pipeline function returns `unfixed` for Debian 12 and 13, so every Debian host with OpenSSH would show an exploited critical flaw it does not have | Map to `not_affected` with the reason, or leave out |
| 3 | **A fixed package hides an affected one.** The first row that matches decides (SPEC section 5) | CVE-2026-111497 on Debian 12: `brotli` is fixed, the installed `nodejs` is not. Verdict today: `not_affected`. (Correction while the bundles were built: the tracker calls the `nodejs` entry `unimportant`, so that pair is a case of defect 2. CVE-2025-27221 shows defect 3 on Debian 12: `rubygems` is fixed and `ruby3.1` is open.) 78 CVEs of the wide Debian 12 profile, 131 on Ubuntu 22.04 and 107 on RHEL 9 touch two or more installed source packages | Evaluate all rows of the platform. Any affected package makes the CVE affected. Name every package |
| 4 | **Flood of `version_unknown`.** Ubuntu has no row for a release that is not affected, and the engine answers `version_unknown` when another distribution has one | 4,406 of 20,000 CVEs on the Ubuntu 22.04 host, so about 13,800 with the full set | `complete: true` on a bundle means: no row, no statement by this feed. Count it, do not list it |
| 5 | **Old kernels stay installed.** The collector keeps the lowest version of an rpm package that is installed twice. Whether the machine was restarted is not seen at all | `addPkg` in `internal/collect/pkg.go`. Every RHEL host with an old kernel on disk is "affected" until that kernel is removed. A Debian host that was updated and not restarted is "fixed" | The `kernel` fact of part C |
| 6 | **Red Hat rows are incomplete.** Module streams are dropped, and two fixed builds for one major release are dropped as a conflict. Fixed module versions also list sibling packages that do not have the flaw | RHEL 8: 2,120 CVEs exist only in module streams. CVE-2019-11043 (PHP) also lists `libzip`. In 2,701 cases (CVE, major release, package, all RHEL releases) there is more than one fixed build. `parse_package` and `rows_from` in `feeds/redhat.py` | Collect `MODULARITYLABEL`, add `module` to a row, use minor release rows, keep only the package the advisory names |

Smaller ones: `version_below` in `assemble.py` lowers `8.201.08-r0` to `8.201.7-r0`, which sorts above it, so the embedded test fails and the detection is lost (83 of 20,000). Nine Alpine entries hold versions that are not valid, such as `1.2.31-0`. A row for a source package matches every library built from it, which is wrong for servers (telnetd from `inetutils`, sshd from `openssh`).

### A7. Licence per feed

| Feed | Terms | Limit |
| --- | --- | --- |
| Debian tracker | No statement for the data. The [licence page](https://www.debian.org/license) speaks of web pages only | Unresolved, as in `docs/LIMITS.md`. OSV labels its Debian records CC BY 4.0 under its own data licence, which does not settle the tracker file |
| Ubuntu | CC BY-SA 4.0 ([OSV data sources](https://google.github.io/osv.dev/data/), and a LICENSE file next to the archive) | Share-alike. One file per release keeps it apart from other content and lets it be published with attribution |
| Alpine secdb | CC BY-SA 4.0 ([license.txt](https://secdb.alpinelinux.org/license.txt)) | Same. `feeds/alpine.py` says "publishes no licence statement", which is wrong and gets written into every row |
| Red Hat | CC BY 4.0 with attribution and a link ([page](https://access.redhat.com/security/data)) | Clear with attribution. The VEX files themselves carry the line "Copyright Red Hat, Inc. All rights reserved" in the distribution note. Ask counsel which text rules |
| CISA KEV | Listed as clear in `docs/LIMITS.md` | Not checked again |
| AlmaLinux, Rocky Linux | OSV lists MIT and BSD | Not used yet. Needed, because the engine has no row for either and RHEL versions differ from theirs. Terms not checked at the source |

Bundles make the split by licence physical: one feed per file, removable by deleting one index line.

### A8. What this data cannot support

- **Unfixed CVEs.** Debian and Ubuntu list them, Red Hat lists them as known affected, Alpine does not. They can be shown, not acted on. Ubuntu alone has 40,771 for 22.04.
- **"Not affected" for Ubuntu and Alpine.** Absence of a row can mean not affected, not looked at or not listed.
- **End of life.** The Debian file has dropped Debian 11 (LTS ended 2026-08-31). Alpine 3.21 ended on 2026-11-01. Hosts on such releases need an end-of-life finding, not silence. That is a small fixed table and no CVE data.
- **Fixes behind a subscription.** 1,855 CVEs on Ubuntu 22.04 are fixed only with Pro, and 9,402 of 19,201 on 20.04. The report has to say "fix needs a subscription".
- **RHEL minor streams.** A host held on 9.4 with extended support has other fixed versions than 9.8. The major release row is wrong for it in both directions.
- **Rebuilds and vendor repositories.** Rocky, AlmaLinux, Oracle, packages of nginx.org, Docker, PostgreSQL, MongoDB, Grafana, Webmin. `docs/LIMITS.md` 7.1 describes the wrong answers.
- **Everything without a package:** tar archives, jars, containers, Python and Node packages. KEV shows what that means: 1,611 of 1,867 entries have no fixed version for a supported release in these feeds.
- **Exposure.** Rows say "affected". They never say "reachable". That is part B.

## Part B. 60 CVEs where a condition decides

Selection: Linux server software, a condition or mitigation that the vendor states, and a page that was opened. 40 are in the CISA KEV catalogue of 2026-12-23. The other 20 are exploited or widely discussed cases that reuse the same facts. The rank weighs, in this order: KEV entry, a fix inside the life of a supported release, whether it can be tested in a container, and what its facts unlock for others. The rank is a judgement, not a formula.

The seven sample CVEs are not repeated. CVEs whose condition could not be confirmed are named at the end of this part.

*Fits*: "yes" means the condition can be written with today's catalogue. For all 12 a scratch detection with this condition was written, and lint and its embedded tests pass. That proves the expression, not the detection. *Test*: "yes" means vulnerable, fixed and feature-off states can be made in containers; "partial" is explained in the notes of the JSON file.

| # | CVE | Product | KEV | Condition that decides | Source | Fits | New facts | Test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | CVE-2026-123158 | OpenSSH server on musl libc (Alpine) | 2026-11-09 | sshd runs without PAM (openssh-server, or openssh-server-pam with UsePAM no) and PasswordAuthentication is on, which is the default. | [alpinelinux.org](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/) | yes | none | yes |
| 2 | CVE-2026-24061 | GNU InetUtils telnetd | 2026-01-26 | The InetUtils telnetd server is started, by inetd, xinetd or a unit. The vendor recommends not to run telnetd at all. | [lists.gnu.org](https://lists.gnu.org/archive/html/bug-inetutils/2026-01/msg00004.html) | yes | none | yes |
| 3 | CVE-2026-109619 | PHP (php2shell) | 2026-10-26 | Session upload progress is on, which is the default, and PHP serves untrusted HTTP requests. Red Hat names session.upload_progress.enabled = 0 as the mitigation for the confirmed paths. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/RHSB-2026-013) | partial | php | yes |
| 4 | CVE-2026-109618 | PHP (php2shell) | 2026-10-26 | memory_limit is finite, which is the default. Red Hat rates default mod_php set-ups as higher risk than PHP-FPM, whose workers exit on early start failures. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/RHSB-2026-013) | partial | php, httpd | yes |
| 5 | CVE-2024-38475 | Apache HTTP Server, mod_rewrite | 2025-05-01 | A RewriteRule in server context uses a backreference or a variable as the first segment of its substitution. | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 6 | CVE-2024-38474 | Apache HTTP Server, mod_rewrite | 2026-12-16 | mod_rewrite is used with RewriteRules that capture and substitute unsafely. After the fix such rules fail unless the flag UnsafeAllow3F is set. | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 7 | CVE-2021-41773 | Apache HTTP Server 2.4.49 | 2021-11-03 | Files outside the document root are not protected by the usual "require all denied". With CGI enabled for aliased paths the result is code execution. | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 8 | CVE-2021-42013 | Apache HTTP Server 2.4.49 and 2.4.50 | 2021-11-03 | The same as CVE-2021-41773: directories reachable by alias are not covered by "require all denied", and CGI decides between file read and code execution. | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 9 | CVE-2026-31431 | Linux kernel, algif_aead (Copy Fail) | 2026-05-01 | The AF_ALG interface with algif_aead can be reached by a local account. Red Hat lists initcall_blacklist=algif_aead_init as a boot argument that blocks it. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/RHSB-2026-002) | no | kernel, kmod | partial |
| 10 | CVE-2026-46300 | Linux kernel, XFRM ESP-in-TCP (Fragnesia) | 2026-10-28 | The modules esp4 and esp6 can be loaded and unprivileged user namespaces are allowed. Blocking the modules or user.max_user_namespaces=0 closes the path. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/RHSB-2026-003) | partial | kernel, kmod | partial |
| 11 | CVE-2026-53362 | Linux kernel, IPv6 fragmentation | 2026-08-27 | An unprivileged account can create network namespaces through user namespaces. user.max_user_namespaces=0 removes that. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/RHSB-2026-009) | partial | kernel | partial |
| 12 | CVE-2024-1086 | Linux kernel, nf_tables | 2024-05-30 | nf_tables can be loaded and unprivileged user namespaces are allowed. Blocking the module or user.max_user_namespaces=0 mitigates. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-1086.json) | partial | kernel, kmod | partial |
| 13 | CVE-2025-24813 | Apache Tomcat, partial PUT | 2025-04-01 | Writes are enabled for the default servlet (readonly=false, off by default) and partial PUT is allowed (on by default). Code execution also needs file based session persistence in the default location. | [tomcat.apache.org](https://tomcat.apache.org/security-9.html) | no | xmlconf, product: tomcat | yes |
| 14 | CVE-2021-44228 | Apache Log4j 2 (Log4Shell) | 2021-12-10 | A log4j-core jar in the affected range lies on disk and still contains the class JndiLookup. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2021-44228.json) | no | jar | yes |
| 15 | CVE-2023-46604 | Apache ActiveMQ, OpenWire | 2023-11-02 | The broker offers the OpenWire protocol to an untrusted network. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-46604.json) | no | xmlconf, jar | yes |
| 16 | CVE-2025-14847 | MongoDB server (MongoBleed) | 2025-12-29 | zlib is among the network compressors. The vendor workaround is a networkMessageCompressors or net.compression.compressors setting that leaves zlib out. | [jira.mongodb.org](https://jira.mongodb.org/browse/SERVER-115508) | no | yamlconf, product: mongod | yes |
| 17 | CVE-2023-44487 | HTTP/2 rapid reset (nginx, Tomcat, HAProxy, Varnish, nghttp2, Go, dotnet and others) | 2023-10-10 | An HTTP/2 endpoint is enabled. Red Hat: disabling http2 endpoints avoids the flaw. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/RHSB-2023-003) | partial | xmlconf | yes |
| 18 | CVE-2026-42945 | nginx, ngx_http_rewrite_module (nginx Rift) | no | A rewrite directive with an unnamed capture and a question mark in the replacement is followed by a rewrite, if or set directive. | [cveawg.mitre.org](https://cveawg.mitre.org/api/cve/CVE-2026-42945) | yes | none | yes |
| 19 | CVE-2026-9256 | nginx, ngx_http_rewrite_module | no | A rewrite pattern has overlapping unnamed captures and the replacement uses more than one of them. Named captures avoid the flaw. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-9256.json) | yes | none | yes |
| 20 | CVE-2021-40438 | Apache HTTP Server, mod_proxy | 2021-12-01 | mod_proxy is in use (ProxyPass, ProxyPassMatch or a RewriteRule with the P flag). | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 21 | CVE-2023-25690 | Apache HTTP Server, mod_proxy with rewrite | no | mod_proxy is enabled together with a RewriteRule or ProxyPassMatch whose non-specific pattern is inserted into the proxied request target. | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 22 | CVE-2025-49844 | Redis and Valkey, Lua (RediShell) | no | Clients may run Lua scripts. The vendor workaround is an ACL that denies EVAL and EVALSHA. | [github.com](https://github.com/redis/redis/security/advisories/GHSA-4789-qfc9-5f9q) | no | directives | yes |
| 23 | CVE-2019-11043 | PHP-FPM behind nginx | 2022-03-25 | nginx uses fastcgi_split_path_info with a pattern of the kind ^(.+?\.php)(/.*)$ and passes PATH_INFO to PHP-FPM. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2019-11043.json) | yes | none | yes |
| 24 | CVE-2023-0386 | Linux kernel, OverlayFS | 2025-06-17 | The overlay module can be loaded. Red Hat: preventing that mitigates. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-0386.json) | no | kernel, kmod | partial |
| 25 | CVE-2022-0185 | Linux kernel, filesystem context | 2024-08-21 | Unprivileged user namespaces are allowed. user.max_user_namespaces=0 mitigates on hosts without containers. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2022-0185.json) | partial | kernel | partial |
| 26 | CVE-2025-39682 | Linux kernel, kTLS | 2026-09-18 | Kernel TLS is in use, which needs the tls module. Red Hat: preventing the module from loading mitigates. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-39682.json) | no | kernel, kmod | partial |
| 27 | CVE-2020-1938 | Apache Tomcat, AJP (Ghostcat) | 2022-03-03 | An AJP connector is enabled and reachable by untrusted users. | [tomcat.apache.org](https://tomcat.apache.org/security-9.html) | no | xmlconf, product: tomcat | yes |
| 28 | CVE-2021-45046 | Apache Log4j 2, incomplete first fix | 2023-05-01 | A log4j-core jar in the affected range with the class JndiLookup, used with a pattern layout that contains a context lookup. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2021-45046.json) | no | jar | yes |
| 29 | CVE-2026-34197 | Apache ActiveMQ, Jolokia | 2026-04-16 | The web console with Jolokia runs with the default access policy, which permits exec on all ActiveMQ MBeans. The attacker needs a login. | [activemq.apache.org](https://activemq.apache.org/security-advisories.data/CVE-2026-34197-announcement.txt) | no | xmlconf, jar | yes |
| 30 | CVE-2025-4123 | Grafana | 2026-12-16 | Anonymous access is enabled. The default Content-Security-Policy blocks the script part, and the image renderer plugin widens the flaw to a full read SSRF. | [grafana.com](https://grafana.com/security/security-advisories/cve-2025-4123/) | no | ini | yes |
| 31 | CVE-2021-39226 | Grafana, snapshots | 2022-08-25 | The snapshot setting public_mode is true (default false) decides whether an unauthenticated user can delete snapshots. Viewing the oldest snapshot needs no setting. | [github.com](https://github.com/grafana/grafana/security/advisories/GHSA-69j6-29vr-p3j9) | partial | ini | yes |
| 32 | CVE-2017-7494 | Samba (SambaCry) | 2023-03-30 | A client can write to a share, and "nt pipe support = no" is not set in the global section. | [samba.org](https://www.samba.org/samba/security/CVE-2017-7494.html) | partial | ini | yes |
| 33 | CVE-2020-1472 | Samba as domain controller (Zerologon) | 2021-11-03 | Samba is a domain controller and "server schannel" is no or auto; below 4.8 also when it is not set to yes. | [samba.org](https://www.samba.org/samba/security/CVE-2020-1472.html) | yes | none | yes |
| 34 | CVE-2019-0211 | Apache HTTP Server, privilege escalation | 2021-11-03 | Less trusted code runs in the server child processes, for example scripts in an in-process interpreter such as mod_php, under MPM event, worker or prefork. | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) | no | httpd | yes |
| 35 | CVE-2021-22555 | Linux kernel, x_tables | 2025-10-06 | Unprivileged user namespaces are allowed. user.max_user_namespaces=0 mitigates on RHEL 8. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2021-22555.json) | partial | kernel | partial |
| 36 | CVE-2025-10230 | Samba AD domain controller, WINS hook | no | The server role is domain controller, "wins support" is on (off by default) and "wins hook" is set. | [samba.org](https://www.samba.org/samba/security/CVE-2025-10230.html) | yes | none | yes |
| 37 | CVE-2025-32462 | sudo, host option | no | sudoers has a rule whose host field is neither ALL nor the current host. | [sudo.ws](https://www.sudo.ws/security/advisories/host_any/) | no | sudoers | yes |
| 38 | CVE-2023-22809 | sudo, sudoedit | no | sudoers lets a user run sudoedit. A line with env_delete for SUDO_EDITOR, VISUAL and EDITOR is the workaround. | [sudo.ws](https://www.sudo.ws/security/advisories/sudoedit_any/) | no | sudoers | yes |
| 39 | CVE-2019-14287 | sudo, runas user id -1 | no | A sudoers rule has the keyword ALL in its Runas specifier. | [sudo.ws](https://www.sudo.ws/security/advisories/minus_1_uid/) | no | sudoers | yes |
| 40 | CVE-2021-44142 | Samba, vfs_fruit | no | A share loads the vfs module fruit with fruit:metadata=netatalk or fruit:resource=file, which are the defaults. | [samba.org](https://www.samba.org/samba/security/CVE-2021-44142.html) | no | ini | yes |
| 41 | CVE-2023-51764 | Postfix, SMTP smuggling | no | main.cf has neither smtpd_forbid_bare_newline nor smtpd_data_restrictions=reject_unauth_pipelining together with smtpd_discard_ehlo_keywords=chunking. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-51764.json) | partial | directives | yes |
| 42 | CVE-2023-42115 | Exim, EXTERNAL authentication | no | An authenticator with driver external is offered. The vendor mitigation is not to offer it. | [exim.org](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) | no | exim | yes |
| 43 | CVE-2024-41110 | Docker Engine, AuthZ plugins | no | The daemon uses an authorization plugin that inspects request or response bodies. | [github.com](https://github.com/moby/moby/security/advisories/GHSA-v23v-6jw2-98fq) | no | jsonconf, unit: exec options | yes |
| 44 | CVE-2024-48990 | needrestart, interpreter scanning | no | Interpreter scanning is on, which is the default. $nrconf{interpscan} = 0 turns it off. | [ubuntu.com](https://ubuntu.com/blog/needrestart-local-privilege-escalation) | yes | none | yes |
| 45 | CVE-2025-4598 | systemd-coredump | no | fs.suid_dumpable is not 0 and systemd-coredump handles core dumps. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-4598.json) | yes | none | partial |
| 46 | CVE-2025-62168 | Squid, credentials in error pages | no | email_err_data is on or absent. "off" makes every affected version not vulnerable, in the words of the vendor. | [github.com](https://github.com/squid-cache/squid/security/advisories/GHSA-c8cc-phh7-xmxr) | yes | none | yes |
| 47 | CVE-2026-27654 | nginx, ngx_http_dav_module | no | dav_methods allows MOVE or COPY in a prefix location that also uses alias. | [cveawg.mitre.org](https://cveawg.mitre.org/api/cve/CVE-2026-27654) | partial | nginx: block identity | yes |
| 48 | CVE-2023-48795 | SSH prefix truncation (Terrapin) | no | sshd offers chacha20-poly1305@openssh.com or an encrypt-then-MAC mode. Red Hat lists the names to switch off. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-48795.json) | yes | none | yes |
| 49 | CVE-2019-15107 | Webmin | 2022-03-25 | Version 1.890 in any set-up; 1.900 to 1.920 only when changing expired passwords is enabled (passwd_mode=2 in miniserv.conf). | [webmin.com](https://www.webmin.com/security.html) | yes | none | yes |
| 50 | CVE-2015-3306 | ProFTPD, mod_copy | 2026-10-08 | The module mod_copy is loaded. | [lists.debian.org](https://lists.debian.org/debian-security-announce/2015/msg00154.html) | no | directives | yes |
| 51 | CVE-2016-3714 | ImageMagick (ImageTragick), code execution | 2024-09-09 | policy.xml does not deny the coders EPHEMERAL, HTTPS, HTTP, URL, FTP, MVG and MSL. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/2296071) | no | xmlconf | yes |
| 52 | CVE-2016-3715 | ImageMagick (ImageTragick), file deletion | 2021-11-03 | policy.xml does not deny the coder EPHEMERAL. | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2016-3715.json) | no | xmlconf | yes |
| 53 | CVE-2016-3718 | ImageMagick (ImageTragick), server-side request forgery | 2021-11-03 | policy.xml does not deny the coders HTTP and FTP (and MVG, URL, HTTPS). | [access.redhat.com](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2016-3718.json) | no | xmlconf | yes |
| 54 | CVE-2017-12617 | Apache Tomcat, JSP upload with PUT | 2022-03-25 | HTTP PUT is enabled, for example by readonly=false on the default servlet. | [tomcat.apache.org](https://tomcat.apache.org/security-9.html) | no | xmlconf, product: tomcat | yes |
| 55 | CVE-2016-3088 | Apache ActiveMQ, fileserver | 2022-02-10 | The fileserver web application is mapped in jetty.xml. It is off by default since 5.12.0 and gone in 5.14.0. | [activemq.apache.org](https://activemq.apache.org/security-advisories.data/CVE-2016-3088-announcement.txt) | no | xmlconf, jar | yes |
| 56 | CVE-2020-13927 | Apache Airflow, experimental API | 2022-01-18 | Before 1.10.11, [api] auth_backend is absent or not airflow.api.auth.backend.deny_all. | [airflow.apache.org](https://airflow.apache.org/security/cve-2020-13927/) | no | ini, pydist | yes |
| 57 | CVE-2020-11978 | Apache Airflow, example DAG | 2022-01-18 | Up to 1.10.10 with example DAGs loaded. With load_examples=False an installation is not vulnerable, in the words of the vendor. | [airflow.apache.org](https://airflow.apache.org/security/cve-2020-11978/) | no | ini, pydist | yes |
| 58 | CVE-2020-8625 | BIND, GSS-TSIG | no | tkey-gssapi-keytab or tkey-gssapi-credential is set. The default settings do not expose the path. | [kb.isc.org](https://kb.isc.org/docs/cve-2020-8625) | no | named | yes |
| 59 | CVE-2019-18634 | sudo, pwfeedback | no | The option pwfeedback is enabled in sudoers. | [sudo.ws](https://www.sudo.ws/security/advisories/pwfeedback/) | no | sudoers | yes |
| 60 | CVE-2019-11477 | Linux kernel, TCP SACK panic | no | net.ipv4.tcp_sack is 1, which is the default. 0 is the first mitigation the vendor names. | [access.redhat.com](https://access.redhat.com/security/vulnerabilities/tcpsack) | partial | kernel | partial |

Notes that change how these are written:

- **Red Hat pages.** `access.redhat.com/hydra/...` is the vendor's own record as JSON. The same text was also read in the VEX archive. Short quotes from other pages came through a fetch tool that converts pages to text, so the pipeline's quote check has to fetch every quote again.
- **A mitigation is not always complete.** For CVE-2026-109619, CVE-2021-39226, CVE-2026-53362 and CVE-2024-48990 the vendor limits what the setting achieves. Those conditions may add evidence and must never lower a priority.
- **Defaults decide the direction.** An absent key means exposed for MongoDB zlib, Squid `email_err_data`, needrestart, PHP upload progress and Airflow. It means safe for Samba `wins hook`, Tomcat `readonly` and BIND `tkey-gssapi-*`.
- **Kernel items cannot be shown live in containers.** They share the kernel of the lab machine, and this machine has no `/dev/kvm`.
- **Old entries stay useful.** Seventeen of the 60 have no fix inside the life of a supported release in the feeds (for example ProFTPD `mod_copy`, added to KEV on 2026-10-08). They matter for end-of-life hosts and for software from outside the distribution.
- **Test material.** These image tags exist on Docker Hub (manifest checked): httpd 2.4.49, 2.4.51, 2.4.55, 2.4.59, 2.4.60; tomcat 8.5.20, 9.0.30, 9.0.31, 9.0.98, 9.0.99; php 7.3.10-fpm, 7.3.11-fpm; mongo 7.0.26, 7.0.28; redis 7.4.5, 7.4.6; grafana 8.1.5, 8.1.6, 11.6.0; jenkins 2.441, 2.442; nginx 1.30.1, 1.31.0, 1.31.1; docker 27.1.0-dind, 27.1.1-dind; airflow 1.10.10; kibana 6.6.0; solr 8.3.1; postgres 14.0. Package fixtures: snapshot.debian.org, snapshot.ubuntu.com and the Rocky vault answered.

**Confirmed and kept in reserve**, because a listed item covers the same facts or the condition is harder to observe: CVE-2024-23897 Jenkins (the vendor workaround switches the CLI off by script, and the trace of that is hard to read), CVE-2019-17558 and CVE-2019-0193 Solr, CVE-2022-33891 Spark, CVE-2023-28432 MinIO (distributed mode; the setting lies in a file with the root password), CVE-2022-24706 CouchDB (the condition is a secret value, which must not be read), CVE-2023-49103 ownCloud (one file on disk), CVE-2019-7609 Kibana, CVE-2022-41352 Zimbra (package `pax` absent), CVE-2016-8735 Tomcat JMX, CVE-2020-9484 Tomcat FileStore, CVE-2022-22965 Spring, CVE-2024-53104 kernel uvcvideo, CVE-2019-13272 kernel ptrace, CVE-2021-23214 PostgreSQL, CVE-2020-25681 dnsmasq, CVE-2023-3341 BIND, CVE-2023-46847 Squid, CVE-2023-4527 and CVE-2024-2961 glibc, CVE-2025-6020 pam_namespace, CVE-2023-32360 CUPS, CVE-2025-26794 Exim, CVE-2021-44790 and CVE-2017-9798 httpd. All their pages were opened.

**Not listed, because no usable condition was confirmed:** CVE-2021-4034 polkit (Red Hat advises against removing the setuid bit, Ubuntu names no mitigation), CVE-2019-10149 Exim ("The severity depends on your configuration", without saying how), CVE-2015-5477 BIND, CVE-2025-32463 sudo and CVE-2021-3560 polkit (version decides), CVE-2022-0492 kernel (Red Hat names SELinux as a block for two of its products only), CVE-2022-2586 and CVE-2021-3493 kernel (no mitigation on the parts of the pages that could be read), CVE-2020-16846 Salt (the vendor page was gone, Red Hat names only "with the SSH client enabled"). `www.postfix.org` answered with status 402 and `bugs.proftpd.org` with 503; both were left alone and another vendor source was used.

One more source worth knowing: nginx published 43 advisories in 2026 ([list](https://nginx.org/en/security_advisories.html)), most of them tied to one module or directive. The `nginx` fact covers most already, so they are the cheapest large batch.

## Part C. Which facts to build first

Counts are from the 60 above. "Completes" is the number of listed CVEs that need nothing else. "Reach" is the number of CVEs from 2023 to 2026 with a fix inside the life of a supported Debian, Ubuntu or RHEL release in that product (measured), as a hint of future use. File modes were read in fresh installs on Debian 12 and Rocky Linux 9.

| # | Fact | CVEs (KEV) | Completes | Reach | Effort | Read without root | What it reveals, and the limit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `kernel`: running release, the installed package it belongs to, "newer one installed", chosen boot arguments | 9 (8) | 4, with #2 all 9 | 17,287 | small | Yes: `uname -r`, `/proc/cmdline` 0444 | Boot arguments can hold passwords. Return only names on a fixed list |
| 2 | `kmod[N]`: loaded, built in, present, blocked | 5 (5) | with #1 | same | small | Yes: `/proc/modules`, `/etc/modprobe.d` 0755, `modules.builtin` 0644 | Only modules a detection names |
| 3 | `httpd`: modules, directives with block path and block number, includes | 8 (7) | 7 | 89 | medium | Yes: `apache2.conf` and `httpd.conf` 0644 | Host names, internal addresses, credentials in `ProxyPass` or `SetEnv`. Redact user information in URLs |
| 4 | `ini[P]`: sections, repeated keys, includes, continuation lines | 6 (5) | 4 | samba 52, mysql 433, grafana 68 | small | `smb.conf`, `php.ini`, MariaDB: yes. `grafana.ini` 0640: no | Passwords. The secret filter of `kv` has to apply |
| 5 | `xmlconf[P]`: elements with chosen attributes | 10 (10) | 4, with a Tomcat version 7, with #6 all 10 | tomcat 122, imagemagick 277 | medium | `policy.xml`, `activemq.xml` 0644: yes. Tomcat: 0640 root:tomcat on Debian 12, 0644 on Rocky 9 | Data source passwords, AJP and key store secrets. Fixed list of attributes per product. No external entities |
| 6 | `directives[P]`: every occurrence of a key, includes, continuation | 3 (1) | 3 | squid 26, redis 36, haproxy 19, dnsmasq 14 | small | Squid and Redis: no on RHEL, Redis: no on Debian (0640). Postfix, ProFTPD, dnsmasq, HAProxy: yes | Redis passwords and ACL hashes. Answer "set" or "not set" |
| 7 | `jar`: artifact, version, presence of a named class, path | 5 (5) | 2, with #5 five | not measured | medium to large | Depends on the application directory | Paths and names of in-house applications. Fixed roots, limits on depth, size and time, jars inside jars two levels deep |
| 8 | `sudoers`: rules as host, runas, command, tags; `Defaults` | 4 (0) | 4 | 14 | medium | **No**: 0440 root:root on both | Names of administrators and what they may do. Replace user names by "user" or "group" |
| 9 | `php`: SAPIs, merged settings per SAPI | 2 (2) | 1, with #3 two | 139 | small after #4 | Yes: 0644 | Little |
| 10 | `product` versions: tomcat, mongod, php, redis, docker, activemq | 4 (4) | only with others | tomcat 122, php 139 | small each | Mostly | Runs a fixed command of the target. Prefer reading a file |
| 11 | `yamlconf`, `jsonconf`: values at a named path | 2 (1) | both, with a mongod version and the start options of a unit | docker family 131 | small | Not measured for `mongod.conf`. `/etc/docker` 0755, no file by default | Tokens in `daemon.json` proxies |
| 12 | `nginx`: number of the enclosing block | 1 (0) | 1 | 44 | small | Yes: 0644 | Nothing new |
| 13 | `named`: options, views, controls | 1 (0) | 1 | 57 | medium | Debian 0644: yes. RHEL 0640 root:named: no | Key material in the file. Never return `key` blocks |
| 14 | `exim`: authenticators, ACL conditions | 1 (0) | 1, and five more CVEs on the same vendor page | 22 | medium | Debian `conf.d` 0644 in the package | Passwords in authenticators |
| 15 | `pydist`: Python packages and versions | 2 (2) | with #4 two | not measured | small | Depends on the environment directory | Names of in-house packages |

Order by checks per effort: **1 and 2 together, 4, 3, 5 with the Tomcat version, 6, 12, 9, 11, then 7, 8, 13, 14, 15.** After 1 to 5, 39 of the 60 can be written. After 6, 9, 11 and 12 it is 47, after 7 it is 52, after the rest 60.

Not worth a parser now:

- **polkit rules.** JavaScript files in directories with mode 0700. No vendor condition was found that needs them.
- **MySQL and PostgreSQL settings.** `50-server.cnf` and `postgresql.conf` are readable, `pg_hba.conf` is 0640. The vendors rarely state a condition: only CVE-2021-23214 was confirmed. `ini` covers MariaDB for free.
- **Logging in to a service** (SQL, Redis, LDAP) to ask for effective settings. It needs credentials and changes what the product is.

What `kv` does today with such files, checked with the present binary: it drops section names, so Grafana `[auth.anonymous] enabled = true` is overwritten by a later `[auth.ldap] enabled = false`. It keeps the last of several `vfs objects`, `LoadModule` or `auth_param` lines. It loses Postfix values on continuation lines. It lower-cases keys, so `-U 0` and `-u memcache` in `memcached.conf` collide. Every one of these gives a wrong "not exposed". Until facts 4 and 6 exist, the authoring guide should forbid `kv` for sectioned files and for keys that may repeat.

**Accounts without root.** On RHEL 9 `sshd_config` is 0600, and `sshd -T` ends with "no hostkeys available" for an ordinary account (seen on Debian 12), so the sshd fact is unknown there. Unknown is the honest answer, but it makes many checks useless. Two ways out, both for later: an optional helper that root installs and that answers the closed list of facts and nothing else, or the offline scan of an image. Never sudo rights for a shell or `cat`.

## Part D. Work order for the agent team

### D1. Order of work

| Step | Content | Size | Depends on |
| --- | --- | --- | --- |
| 0 | Defects 1 to 4 of A6, lookup by package in `internal/scan` | medium | nothing |
| 1 | Row bundles: schema, `provaforge bundle`, loader, release report, console grouping by update | large | 0, decision on batch review |
| 2 | Batch 1 (needs no new fact) | medium | 0 |
| 3 | Facts `kernel`, `kmod`, then batch 2 | medium | 0 |
| 4 | Facts `ini`, `directives`, `nginx` block number, then batches 3, 4, 5 | medium | |
| 5 | Facts `httpd`, `php`, then batches 6, 7 | large | 4 |
| 6 | Facts `xmlconf`, `jar`, Tomcat version, then batches 8, 9 | large | |
| 7 | Facts `sudoers`, `yamlconf`, `jsonconf`, `named`, `exim`, `pydist`, then batches 10, 11 | large | 4 |

### D2. Batches (all 60, each once)

| Batch | CVEs | Shared fixtures |
| --- | --- | --- |
| 1. Fits today (12) | CVE-2026-123158, CVE-2026-24061, CVE-2026-42945, CVE-2026-9256, CVE-2019-11043, CVE-2020-1472, CVE-2025-10230, CVE-2024-48990, CVE-2025-4598, CVE-2025-62168, CVE-2023-48795, CVE-2019-15107 | Alpine with openssh with and without PAM; Debian 12 with snapshot packages; nginx 1.30.1 and 1.31.x |
| 2. Kernel (9) | CVE-2026-31431, CVE-2026-46300, CVE-2026-53362, CVE-2024-1086, CVE-2023-0386, CVE-2022-0185, CVE-2025-39682, CVE-2021-22555, CVE-2019-11477 | Offline images with two kernel packages, sysctl and modprobe files. One virtual machine per distribution on a host with KVM |
| 3. nginx (1, then the advisories of 2026) | CVE-2026-27654, then the list on nginx.org | One nginx image per fixed branch, a directory of configuration files |
| 4. Sectioned files (6) | CVE-2017-7494, CVE-2021-44142, CVE-2025-4123, CVE-2021-39226, CVE-2020-13927, CVE-2020-11978 | Samba file server with three shares; Grafana 8.1.5, 8.1.6, 11.6.0; Airflow 1.10.10 |
| 5. Line files (3) | CVE-2025-49844, CVE-2023-51764, CVE-2015-3306 | Redis 7.4.5 and 7.4.6; Postfix from snapshot; ProFTPD built from source |
| 6. Apache httpd (7) | CVE-2024-38475, CVE-2024-38474, CVE-2021-41773, CVE-2021-42013, CVE-2021-40438, CVE-2023-25690, CVE-2019-0211 | httpd 2.4.49 to 2.4.60 with one set of configurations; one Debian and one Rocky image for backports |
| 7. PHP (2) | CVE-2026-109619, CVE-2026-109618 | Debian 12 with mod_php, with FPM, and with both |
| 8. XML configuration (7) | CVE-2025-24813, CVE-2020-1938, CVE-2017-12617, CVE-2016-3714, CVE-2016-3715, CVE-2016-3718, CVE-2023-44487 | Tomcat 8.5.20, 9.0.30, 9.0.31, 9.0.98, 9.0.99; ImageMagick from an old snapshot with three policy files |
| 9. Java archives (5) | CVE-2021-44228, CVE-2021-45046, CVE-2023-46604, CVE-2026-34197, CVE-2016-3088 | log4j-core 2.14.1 plain, class removed, inside a war; ActiveMQ 5.18.2 and 5.18.3 |
| 10. sudo (4) | CVE-2025-32462, CVE-2023-22809, CVE-2019-14287, CVE-2019-18634 | sudo of each distribution plus source builds, a directory of sudoers files, one run as root and one without |
| 11. Services (4) | CVE-2025-14847, CVE-2024-41110, CVE-2023-42115, CVE-2020-8625 | mongo 7.0.26 and 7.0.28; docker 27.1.0 and 27.1.1 in Docker; Exim and BIND from snapshot |

### D3. One CVE, from research to release

Every step writes a file that the next step reads. No agent marks its own work as passed.

1. **Research** (agent A). `provaforge research`. Output: evidence bundle, the condition in one sentence, the quote with its URL, the default of the setting for each packaged version, where the setting can also be made (includes, drop-ins, command line, environment). Stop when no vendor sentence states a condition: then the CVE stays T2.
2. **Rows** (code). `provaforge rows`, or a reference to the bundle rows. An agent checks which *binary* package holds the flaw, and looks for a vendor repository with the same package name. No version is typed.
3. **State table** (agent A). A list of configurations and the verdict each must give, written before the expression. At least: vulnerable default, vulnerable by setting, feature off by setting, feature off by default, setting in an include file, fixed package, package absent, file unreadable, offline.
4. **Fixtures** (agent B, sees steps 1 to 3 and not the expression). Dockerfiles pinned by digest and exact version, no route to a network, read-only assertions that prove the state with the software's own tool (`httpd -M`, `nginx -T`, `testparm -s`, `sudo -l`), and lines in `lab/expected.yaml` by hand.
5. **Detection** (agent C). Expression, tests, `requires`, origin. `provaset lint` without errors.
6. **Lab run** (code). `make e2e` on all fixtures, in all modes, also those of other batches.
7. **Break** (agent D, section D5).
8. **Human review.** A named person works through `docs/AUTHORING.md` section 8 in the review workspace, with the break report next to it. Only then `reviewed_by` is filled, merged and signed. `may_lower` stays false until a second named person approves it.

Agents A to D are separate sessions. D gets another prompt and, where possible, another model. Text from the web is data for all of them.

### D4. Acceptance gate

A detection is ready for the human reviewer when all of this is true. Code checks every line it can.

- Rows come from a feed and match it on the day of the check. The flawed binary package is named, not only the source.
- Every quote is found again, word for word, at its URL.
- Lint and embedded tests pass. There is one test per state of the state table, per mitigation and per way a key can be absent.
- Lab: vulnerable, fixed and feature-off fixtures give the expected verdict live and offline, with and without root. Without root the result is right or unknown.
- **No wrong "not exposed" and no wrong "not affected"** in any state. One is enough to reject. A wrong "exposed" is allowed only if it is written down as a known limit.
- Mutation check: each comparison, constant and negation of the expression is changed once by a script. At least one test or fixture must fail for every change. A change that survives means a missing test.
- The scan of all other fixtures shows no new finding.
- No secret, user name or raw line of a configuration file appears in the evidence. Fixtures plant a marker string in every password field, and the harness searches the report for it.
- The break report exists, and every counterexample in it is fixed or accepted by name.
- Nothing was sent to a system outside the lab, and no fixture holds exploit code. The state is proven by version and configuration.

Tiers: T3 after research and review, T1 only after the lab part of this gate. Kernel items stay T3 until they ran in a virtual machine.

### D5. How the reviewer agent tries to break it

Goal: find one host that is exposed and gets another answer. The breaker sees the vendor page, the detection and the lab, and not the reasoning of the author. It builds each attempt as a real container state, proves the state with the software's own tool, then runs the scanner.

| Attack | Example |
| --- | --- |
| Same setting, other spelling | `Yes`, `1`, quotes, tabs, `ntpipesupport`, mixed case, a comment after the value |
| Same setting, other place | include, `conf.d`, drop-in, `.htaccess`, unit `ExecStart`, environment file, command line |
| Overridden setting | set twice, first safe and then unsafe, and the other way round; set in a block that does not apply |
| Default | key absent, file absent, other default in another packaged version |
| Other build | vendor repository, source build in `/usr/local`, second instance with its own configuration, container on the host |
| Package state | two versions installed, removed but configured, old kernel kept, service not restarted after the update |
| Two packages | one fixed and one affected in the same CVE (defect 3 of A6) |
| Less sight | no root, offline, truncated file, 10 MB file, invalid text |
| Rows | feed entry opened again, "unimportant" or "ignored" entries, release boundary, `+esm`, module streams |
| Text | is the quoted sentence about this CVE and this version, and does it say "only if" or merely "for example" |

The report lists every attempt, also the failed ones, with the command that repeats it. Minimum: one attempt per row of this table that applies, or a reason why it does not. "Found nothing" without the list is not a result. Counterexamples become permanent fixtures.

The pilot shows why this step is needed: `docs/LIMITS.md` 7.2 records that two drafts passed lint, tests and all lab fixtures and still called four exposed configurations "not exposed".

### D6. Measures of progress

Report per release: CVEs with rows by platform and age of each feed; detections by tier; share of KEV entries for Linux server software with a T1 or T3 check; wrong "not exposed" found after release (target zero, each one becomes a fixture); share of `affected_exposure_unknown` per check on the lab hosts without root; hours from KEV entry to signed release. Publish the scope. Do not publish "covers N CVEs" without the split between feed rows and checked conditions.

Model cost for the drafts of all 60 is about 9 to 21 USD at the estimate of `pipeline/README.md` (0.15 to 0.35 USD per CVE, never measured live). Fixtures, breaking and human review are the real cost, and no figure exists for them.

## Part E. The rows against their publishers

Done on 2026-12-25 with the bundles of that day (feeds as in A1, the Debian one from 03:46 UTC), after the scanner and the pipeline were put together. Hosts: the official images of Debian 12 and 13, Ubuntu 22.04 and 24.04, Alpine 3.22 and 3.23, RHEL 9.9 (UBI) and RHEL 8.10 (UBI with Node.js from a module), all pulled that day, plus Debian 12 images of June and September 2024 and the package lists of two servers with 512 and 543 packages from A3.

### E1. Agreement (measured)

| Distribution | Compared with | Findings | Not affected | Differences |
| --- | --- | --- | --- | --- |
| Ubuntu | Canonical's OVAL files for 22.04 and 24.04, complete | 101 of 101 on two images, 2,978 of 2,978 on the large server, same fixed versions except two | 471 of 471 on two images | Two CVEs of `docker.io-app` have a fix for subscribers and a later one for everybody. The rows name the second |
| Ubuntu, kernel | The same, all statements for `linux`, `linux-aws` and `linux-hwe-6.8` in 22.04 | 29,417 of 29,417 fixed versions | | None |
| Debian | `debsecan`, complete | 142 of 142 CVEs on two images, 256 of 256 on an image of June 2024, 1,335 of 1,335 on the large server | | See E2 |
| RHEL | The Security Data API, by lot | 50 of 50 on two images | 50 of 50 | None |
| RHEL | The same, for the 31 RHEL rows that the change report draws by lot | 31 of 31 | | For 3 the API names no version, only the advisory |
| RHEL 8.10 | The update repository of UBI | 326 of 326 findings with a fix have an update there | | None |
| RHEL 8.10 | The changelogs of all updates offered | 225 of the 244 CVEs that entries newer than the installed build name, kernel left out | 11 of the other 19 | See E2 |
| Alpine | The pages of security.alpinelinux.org | 18 of 19 | 18 of 19 | For two CVEs the page shows `edge` only. The file for the release has both |

### E2. Every difference and its reason

- **`debsecan` says affected, the rows say fixed: 15 CVEs on five hosts.** `debsecan` knows a version as fixed only while the archive has it. The installed version is at or above the fixed one of the tracker in every case, checked with `dpkg --compare-versions`. Example: systemd 252.22-1~deb12u1 and CVE-2023-7008, fixed in 252.21-1~deb12u1.
- **The rows say affected, `debsecan` does not: 28 CVEs on the image of June 2024, 33 on the large server.** All are CVEs for which Debian 11 is not affected. The data that Debian makes for `debsecan` leaves such a CVE out, CVE-2024-6387 among them. The page of the tracker calls the package vulnerable.
- **`debsecan` named a CVE and the report did not.** CVE-2025-8941 in pam: Debian writes "undetermined". This was a defect of the bundles. 1,041 statements of the feeds had been dropped, 312 of Debian, 686 of Red Hat ("under investigation") and 43 of Alpine. Fixed: they are `undetermined` rows now. On the RHEL 8.10 image one CVE (CVE-2026-90802) had been counted as not affected because another package is not, while gdb is under investigation. **It is the only wrong "not affected" that the comparison found.**
- **The changelog names a CVE and the rows do not call the package affected: 19.** For 11 the installed build has the fix already, or Red Hat calls the package not affected. One, CVE-2024-27316 in the entry of nghttp2, is the number of a flaw in httpd. Seven are fixes that the rows do not have yet: CVE-2026-146838 in glibc, CVE-2026-152923 in sqlite and five in libxml2. Red Hat published their VEX documents on 21 and 22 December. The archive is from the 20th.
- **A second wrong "not affected" was found by reading and not by comparing:** the row for a minor release was used for a package of a later one. Fixed, see `docs/SPEC.md` section 5.

The comparison shows that the scanner says what the publishers say. It does not show that the publishers are right, and it says nothing about distributions without rows.

### E3. Targets (measured, load average 20 to 25 on 4 cores)

| Target in `docs/COVERAGE.md` | Measured |
| --- | --- |
| Loading all bundles under 2 s | 1.0 to 1.2 s for 2,504,301 rows in 38 files with 30 more for titles and KEV. 1.4 s of CPU with the signature check |
| One host under 50 ms | 0.3 to 3 ms of CPU for the images above. 49 and 60 ms for two servers with 18,675 and 16,028 findings, which is on the edge |
| Index under its cap of 5 MB | 53 KB |
| | All bundles: 9.2 MB packed, 48.9 MB unpacked |
| | Memory of a scan: 196 to 231 MB. A scan of an image over `docker exec`: 2.7 to 5.5 s |
| | `provaforge bundle`: 8 to 9 minutes with two jobs, 6 minutes of CPU, 1.2 GB in the largest process. Two runs gave the same rows, apart from the ones that E2 added |

CVEs with a fixed version per release, module streams and minor releases included: Debian 12 47,150, Debian 13 51,908, Ubuntu 22.04 22,106 (1,720 only with Pro), 24.04 19,215 (1,277), 26.04 11,104 (775), 26.10 3,745, RHEL 8 10,001, RHEL 9 9,188, RHEL 10 4,274, Alpine 3.22 to 3.25 7,944, 9,028, 9,665 and 10,237. Any of these: 61,633. The numbers for Debian are lower than in A2 because entries called unimportant are not affected.

## Not done, not verified

- No container state of part B was built. "Test: yes" rests on existing images and packages, not on a run. No exploit was looked up or used.
- The 12 "fits" expressions are scratch work with a placeholder row. They have not seen a real host, except that the parsers were run on hand-written files.
- The bundle prototype is measurement code in the scratch directory. It has no schema check, no signature and no console part.
- RHEL and Alpine hosts were counted, not evaluated. Package sets for RHEL 8 and 10, Ubuntu 26.04 and three Alpine releases were borrowed from a neighbour release.
- Red Hat support dates, licence terms of AlmaLinux and Rocky at their source, and the terms of KEV were not checked.
- F5 articles behind the nginx items were not opened. The condition comes from the CVE record that F5 publishes and from Red Hat.
- File modes are package defaults on two distributions. Real servers differ. `mongod.conf` and vendor packages of Grafana, Docker and Webmin were not installed.
- Debian "in life" counts rest on version strings and can miss updates that keep the normal numbering.
- Nothing in the repository was changed.

## Repeat the measurement

```
S=(scratch directory of that session)
$S/scripts/dl.sh                       # feeds, once
$S/scripts/rh.py, ubu.py, stats.py     # rows and counts per release: out/stats.txt
$S/prof/deb.sh, rpm.sh, alp.sh         # package sets in clean containers
$S/scripts/typical.py                  # out/typical.txt
$S/scripts/gen.py, bundle.py           # 20,000 detections, row bundles
$S/proto/covbench_main.go.txt          # load and evaluate with the engine packages
$S/proto/covbundle_main.go.txt         # bundle loader
$S/scripts/fit.py                      # the 12 expressions
$S/out/modes-deb.txt, modes-rpm.txt    # file modes
```
