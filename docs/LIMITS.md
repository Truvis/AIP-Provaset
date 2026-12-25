# Limits

What this prototype does not do, and what must be true before anyone relies on it. The facts about data sources and about AI-authored content come from the feasibility study that preceded this build. That study is research, not legal advice.

## 1. This is not parity with Nessus or any commercial scanner

- No scanner covers every CVE, and the commercial products do not claim to. The feasibility study puts parity on a declared, published scope at an estimated 30 to 40 R&D staff and 12M to 16M USD over 24 months. This repository is a working skeleton of the engine, the content format and the content pipeline. It is not that programme.
- The content set is a handful of sample detections. Coverage is whatever is in `content/detections/`, and in the bundles of version rows when the content has them (section 7.5). Nothing else is detected.
- No accuracy figure exists for a real estate. The version rows were compared with the data of their publishers on ten hosts and agree with it (`docs/research/coverage.md` part E). The lab proves three of the seven sample detections on vulnerable, fixed and feature-off containers (tier `T1`: CVE-2024-6387, CVE-2024-47176, CVE-2021-23017). The other four are checked on fewer states (section 7.3).
- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream, and no live model call was made while it was built.
- The functions a first enterprise sale needs are absent: persistent asset identity, a console, distributed engines, an agent, vault integration, role-based access, single sign-on, ticketing, an API and report export beyond JSON and a text table.

## 2. Linux only

| Area | Supported | Not supported |
| --- | --- | --- |
| Operating systems | Linux distributions that use dpkg, rpm or apk | Windows, macOS, BSD, network devices, hypervisors, mobile |
| Version data | Distribution package rows (`deb`, `rpm`, `apk`) with native version comparison, and `product` rows for three products: `nginx`, `openssh`, `httpd` | Language ecosystems, container image layers as such, firmware. A release without support is found only when the content lists it |
| Local facts | The closed catalogue in `docs/AUTHORING.md`: units, listeners, sshd, nginx, key-value files, file metadata, sysctl, processes, product versions, the running kernel and its modules, and named settings of Samba, Grafana, Airflow, Redis, Postfix, Squid, the Apache HTTP Server, Tomcat, ActiveMQ, ImageMagick, PHP, Docker and MongoDB | Anything else, among them MariaDB, ProFTPD, HAProxy, BIND, Exim, sudo and Java archives. A missing fact type needs an engine release, not a content release |
| Remote checks | One kind: an HTTP response header matched by a regular expression | Other protocols, authenticated web checks, crawling, anything that sends a payload |
| Transports | `local:`, `rootfs:`, `ssh://`, `docker:` (lab), `http(s)://` (probes only) | WinRM, SMB, SNMP, vendor CLIs, cloud APIs |

Limits inside that scope:

- **Offline scans see less.** A `rootfs:` target has no runtime state. Listeners, running processes, active units and sysctl values are unknown, so detections that need them return `affected_exposure_unknown`.
- **Unprivileged accounts see less.** A file that only root can read is reported as unknown. On the RHEL family that includes `/etc/ssh/sshd_config`.
- **A remote banner proves little.** Distributions backport fixes without changing the upstream version in a banner, so a probe match is `potential` and never more.
- **A configuration is not a process.** The settings facts tell what a program starts with. Changes at run time, `.htaccess` and `.user.ini` files and the files of web applications are not seen. What each fact leaves out is in `docs/AUTHORING.md` section 3.1. Each reader was compared with one or two versions of its program, named in `internal/collect/testdata/oracle/README.md`, and another version can differ.
- **Some conditions cannot be observed.** In the feasibility pilot, 7.9% of stated preconditions could not be observed at all and 13.9% needed a view from outside the host. The scanner reports "exposure unknown" for those. It never guesses.
- **Exit code 1 means `exposed` or `potential` findings exist**, also when another target could not be scanned. Exit code 2 without a finding can mean that a target failed. A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. Those findings are always in the report. Automation that gates on the exit code alone will miss them, so gate on the report counts.
- **Unknown is never clean, and that costs noise.** When a fact is missing the finding stays at vendor severity.

## 3. Data sources with unresolved licence terms

Version rows are generated from structured feeds. The licence terms of some of those feeds are not settled for a commercial product that redistributes derived data. Every row carries its feed and a licence note in `source`, so content from one feed can be found and removed.

| Source | Used for | Licence status | What that means here |
| --- | --- | --- | --- |
| Debian security tracker | Debian rows | No licence is stated | Unresolved. Rows carry `"licence": "unstated"`. Get a written position before shipping them commercially |
| Ubuntu data (read through OSV) | Ubuntu rows | CC BY-SA 4.0 | Share-alike. The study's recommendation is to ship share-alike data as separate open files with attribution, apart from proprietary content |
| Alpine secdb | Alpine rows | CC BY-SA 4.0 | Same as Ubuntu |
| OSV as an aggregate | Transport for Ubuntu data | Each record keeps the licence of its source | Check the licence per source, not for the aggregate |
| Microsoft security data | Not used yet | Reuse terms unresolved | No Windows content exists. Do not add any until the terms are settled |
| Red Hat Security Data | RHEL family rows | Listed as clear to use with attribution in the study | Attribution is carried per row |
| CVE List, CISA KEV | Discovery and the `kev` flag | Listed as clear to use in the study | |
| TRUV.IS Threat Tracking Intel | Links from CVEs to reports | Belongs to the owner of this product, who decided about the links on 2026-12-25. Its public terms ask to cite and link and not to reproduce, and reserve text and data mining | Stored are the title, the words about the activity, dates and addresses. No text, no detection query. No model reads the reports |
| Vendor advisory text | Evidence quotes | Mostly all rights reserved | Detections store short verbatim quotes and a link. Keep a quote to the sentence that states the condition. Get counsel's view on quoting before commercial release |

Also excluded on purpose: no content, output or site text from Tenable, Qualys, Rapid7 or Greenbone is used anywhere, and no code is copied from Nmap, OpenVAS, Wazuh or Nuclei. Third-party code licences are listed in `docs/THIRD_PARTY.md`.

Before a commercial release: written positions from counsel, and from the data owner where needed, for every row marked unresolved or share-alike above.

## 4. AI-authored content must be reviewed by a person before release

The pipeline uses a model to draft exposure conditions, mitigations and test scenarios. It never uses a model for a version range. What the feasibility pilot measured about such drafts:

- Precision was 94.8% after hand review, on 100 advisories from six vendors.
- The most common error was an expression that reads the wrong setting or command output: 16% to 17% of drafts.
- The model had to supply its own command, not one stated by the vendor, for 49% of the drafts from one vendor's advisories and 82% across six vendors. Conditions of that kind are marked `"origin": "model"` here and deserve the closest look.
- No draft was run on a real device. The labels and the graders were themselves models. Treat every number above as an estimate.

Rules that follow, and where they are enforced:

| Rule | Enforced by |
| --- | --- |
| The pipeline never writes to the default branch and never signs | `provaforge publish` and `provaforge release` are separate steps. The propose workflow has no signing key |
| A person reviews every pipeline pull request before merge | Branch protection on the content repository. This is a setting, not code: see `docs/RUNBOOK.md` |
| The reviewer is recorded, and nothing is released without one | `provenance.reviewed_by` in the detection. `provaforge release` refuses a detection that names nobody. It checks that a name is there, not who wrote it |
| Unreviewed detections are visible | The development override needs a `dev-` key. Every finding says whether its detection was reviewed |
| Pipeline output is tier `T3` at most, or `T2` when there is no exposure logic | `provaforge assemble` |
| `draft` content is never released | `provaforge release` refuses it, and the index schema has no `draft` tier |
| Every condition carries a verbatim quote and its URL | Schema, lint, and the pipeline's quote check against the evidence bundle |

What review cannot be replaced by: the quote check shows that the sentence exists in the source. It does not show that the expression tests the right thing. Only a reviewer who reads the expression against the advisory, or a lab run, can show that.

## 5. No finding is lowered without lab validation and a named approver

Every version-applicable finding is reported at vendor severity by default. An exposure verdict adds evidence. It lowers the priority of an `affected_not_exposed` finding by one level only when all of these hold:

1. The detection is tier `T1`: validated in the lab on the fixtures listed in `validation.fixtures`, covering vulnerable, fixed and feature-off states.
2. `validation.may_lower` is true and `validation.approved_by` names at least one person. The schema rejects `may_lower` on any other tier or without an approver.
3. The scan is not in `--strict` mode.
4. The content is not past its expiry. Stale content forces strict mode.

When any of these fails, the finding keeps its vendor severity and the report says why lowering was not applied.

Further rules for whoever approves `may_lower`:

- The fixtures should be written by someone other than the author of the condition.
- A stopped service is not "not exposed". A lowering verdict needs persisted configuration evidence as well as runtime state. The lint warns about an exposure expression that reads only runtime facts.
- The same care applies to every other change that removes a finding: deleting a row, changing a status to `not_affected`, revoking a detection. The prototype has no separate gate for those, so reviewers must treat them as lowering changes.
- Sites that cannot pull fresh content should run with `strict: true`.

## 6. Security limits

`docs/SECURITY.md` section 4 lists what the single-key content signing lacks: roles and thresholds in the style of The Update Framework, an offline root, key rotation through the update channel, a transparency log and two-person approval. The binary and the image are unsigned. Until those exist, treat the content channel as a prototype.

## 7. Known gaps of this version

Found while the parts were put together. Each one can lead to a wrong or missing answer, or to work somebody has to do by hand.

### 7.1 Same-named packages from another source

A version row names a package, and the package database does not say which repository a package came from. nginx.org publishes a package called `nginx` for Debian and Ubuntu, and Debian's source package has the same name. The nginx.org build `1.20.0-1~bookworm` sorts above Debian's backported fix `1.18.0-6.1`, although upstream 1.20.0 is affected by CVE-2021-23017.

- The two nginx samples avoid this: their Debian and Ubuntu rows name `nginx-common`, which only the distribution builds, and CVE-2021-23017 also has a product row.
- **A detection drafted by the pipeline does not avoid it.** Its rows use the source package name of the feed. The drafted CVE-2021-23017 answers `not_affected` for the nginx.org build above on Debian 12, which is wrong. `make demo` shows it. A reviewer has to look for a popular third-party repository before merging rows (`content/README.md` has the checklist entry).
- The same can happen with any other software that has its own repository, for example the packages of the sudo project.

### 7.2 What the pipeline's rows miss

- `product` rows only where the CVE record names the product exactly and gives a range with an exclusive end. Many older records use free text (CVE-2021-23017 says "nginx web server, nginx plus"), and then software that was not installed from a distribution package is `version_unknown`. A product name that looks like one in scope is listed for the reviewer.
- Red Hat module streams, when the VEX document of the CVE could not be read. The rows then come from the Security Data API, which names a stream without the version of a package. The stream is listed for the reviewer and `version_unknown` on a host.
- Ubuntu releases that OSV leaves out. OSV lists what is affected or fixed and says nothing about a release that is not affected, so such a release has no row and the answer there is `version_unknown`. The releases in `ubuntu_releases` of the scope that are missing are listed for the reviewer, who can add a `not_affected` row after reading Ubuntu's own page.
- Packages out of scope. A CVE in a shared library or protocol affects many packages. The rows of those outside the scope file are left out and named, because the drafted condition is about the software in scope.
- Only releases the feeds list on the day of the run. The Debian tracker drops a release at its end of life, so a detection drafted today has no row for Debian 11, and the scanner answers `version_unknown` there. Alpine releases come from the scope file.
- No model draft was made by a live call. The recorded drafts were written by a build agent that followed the production prompt. Nothing here shows how good real drafts are.
- Passing every check is not the same as being right. The recorded drafts for CVE-2024-47176 and CVE-2024-6387 pass lint, their embedded tests and all lab fixtures, and still answer `affected_not_exposed` for four configurations that are exposed. `docs/DEMO.md` section 7 lists them.
- `discover --source delta` does not come back to a changed record it could not fetch, or to candidates over `--limit`. It names them in `candidates.json`. Run those with `--source ids`.
- The pull request step was tested with a stand-in for `gh`, and publishing with a local bare repository. The three workflows in `.github/workflows` have never run on GitHub. The shell steps of `content-release` were run in order in local clones, with a stand-in for `gh`.

### 7.3 What the sample detections were not tested on

- CVE-2021-3156 (sudo): no fixture has sudo. It is only checked for not being reported.
- CVE-2022-41741 (nginx mp4): no fixture where it is exposed.
- CVE-2023-4911 (glibc): version only, vulnerable on one Debian 11 fixture and fixed on the Debian 12 ones.
- CVE-2025-26465 (OpenSSH client): no fixture where it is exposed and none with the fixed package. The condition is a per-user setting, so the usual answer is `affected_exposure_unknown`.
- Red Hat Enterprise Linux and Ubuntu rows: tested with embedded tests only. The one rpm fixture is Rocky Linux, which has no rows and gives `version_unknown`.
- All fixtures are amd64 containers with few packages. Nothing was tested on a real host, on another architecture, or over SSH against anything but Debian 12.

### 7.4 What the scanner's answers leave out

- **A row for a source package matches any binary built from it.** A host with only the OpenSSH client is version-affected by the sshd flaw CVE-2024-6387. The condition then says `affected_not_exposed` on a live scan and may say `affected_exposure_unknown` offline. The report names one matching binary, the one with the lowest version and among equals the first by name. For OpenSSH that is `openssh-client`, also when the server is installed. A row can narrow the match with `binaries`.
- **A package left over from an older release makes a patched host affected** when the row has no `binaries`. The scanner cannot tell a leftover from an upgrade that stopped half-way, so it reports the host and names the old package as the cause in a note. Of the seven samples only CVE-2023-4911 lists its binaries.
- **RHEL module builds need a row for their stream.** The scanner reads the stream from the rpm database and compares it with rows that name it. A stream without a row gets `version_unknown`, and so does every module build on a host whose rpm does not know the label. Only a product row that shows an unaffected upstream version settles it otherwise.
- **A fixed package next to one without a row is `version_unknown`.** Rows of another distribution name packages too. A Debian host that has such a package, and no Debian row for it, stays open although every Debian row says fixed.
- **Offline, a program that no package row covers has no version.** The file of an nginx.org or hand-built nginx is seen, its version command cannot run, and the answer is `version_unknown`. A program outside the places in `docs/SPEC.md` section 4 is not seen at all, live or offline.
- **A process of an ordinary account can hide an answer, not change it.** Any account can start a process called `apache2` with a configuration of its own. The facts of the real server are then unknown, and a finding says `affected_exposure_unknown` until the process is gone. Before, such a file could take the place of the real one.
- **A daemon started with another configuration file.** For nginx the scanner looks at the running process and follows `-c` and `-p`. It cannot do that when the account does not see the process (a `/proc` mounted with `hidepid`), when nginx is stopped, or offline: it then reads the default file. For sshd it never does: `sshd -T` and the parser read `/etc/ssh/sshd_config`, also when sshd runs with `-f`.
- **Unset options are unknown.** A detection that looks up a key the configuration file does not set answers `affected_exposure_unknown` unless its author wrote down the default.
- **An http target is checked by few detections.** Only detections with a probe say anything about it, which is one of the seven samples. The report gives the number of the others and not their names.
- **A banner cannot show a backport.** A Debian 11 host with the fixed nginx answers `nginx/1.18.0` and is reported as `potential`.
- **A damaged detection is skipped, and the pull succeeds with exit code 0.** Whoever controls the content server can so withhold a detection from a scanner that does not hold it yet. The pull, the log and every report name the skipped detection. Watch `content.detections_skipped`.
- **All targets of a scan are read by one process.** The readers have limits on text, memory and time, and the attacks that were found stay below them. An attack that nobody has found yet and that ends the process still costs the reports of all targets of that round. The log of `provaset run` names each target before it is read. A process of its own per target would contain this and does not exist.
- **How the kernel reads `module_blacklist` was read in its source and not tried.** No kernel was started with that boot argument.
- **A stopped scan returns at once, a connection attempt may linger.** The connection step of an SSH or docker target ends by its own limit of 15 seconds.
- **`docker:` targets are slow.** Every file and command is one `docker exec`, about 0.1 s each, so one fixture takes 1 to 9 seconds. The same scan takes about 1 second over SSH.

### 7.5 What version rows from feeds cannot tell

- **They say "affected" and never "reachable".** A finding from a row has no condition, so it is `exposed` at the severity of the CVE. That is the reason to write detections.
- **Nobody reviews single rows.** A person approves the batch on a change report, or nobody does. Every such finding says which.
- **"No fix" is most of the list on an updated host.** On Debian and Ubuntu the feeds list CVEs that nobody will fix soon. They count as `exposed`, so `provaset scan` exits with 1 on nearly every host once bundles are loaded. Gate on the counts, on `affected[].fixed_version` or on `kev`, not on the exit code alone.
- **Only the releases in the bundles.** There is no row data for Rocky Linux, AlmaLinux, Oracle Linux, SUSE, Amazon Linux or Fedora, and RHEL rows are not used for the rebuilds. The report of such a host says so in `incomplete`.
- **A complete feed can still leave something out.** Absence of a row can mean "not affected", "not looked at" or "not listed". The report gives the number of CVEs that other releases have rows for (`cves_without_row`) and not their names. The number compares source packages by name, so it misses packages that distributions call differently.
- **Packages of other repositories.** Section 7.1 holds for rows as well: a package of nginx.org or of the PostgreSQL project that has the name of a distribution package is compared with the distribution's version. Packages from the backports archive of Debian are recognised and left open.
- **A source row matches every library built from it.** The feeds do not say which binary package carries the flaw. Kernels are the exception: only image packages count, so a flaw in a tool from the kernel source, such as `perf` or `bpftool`, is not reported.
- **A name in a list of Red Hat that is a binary package.** Red Hat's documents mix source and binary names. Where a list for one release has no source at all, or an advisory lists only binary packages, the row is about the binary packages it names: 345 statements about RHEL 8, 9 and 10 in the archive of 2026-12-20, and the fixes of `java-1.8.0-ibm`. Where a list does name sources, a binary package next to them counts as built from one of them, and no row is written for it. When that is wrong, for example for `npm` next to `nodejs` in another version, the flaw is reported for the source only. Packages inside flatpaks and container images are left out and counted in the change report.
- **One bad version costs a whole package on one release.** A line with a version that no comparator accepts is skipped, and with it every other CVE of that package there. The report names the package on every host that has it. The feeds hold a few such versions: nine in the Alpine data of December 2026 and one in Debian 13. `provaforge bundle` keeps the line, writes such a CVE as `undetermined` and names it in the change report, so a host with the package gets `version_unknown` for it.
- **Signed kernels of other vendors, `grub` and `shim`** are not mapped to their source. Only the kernel aliases of `docs/SPEC.md` section 5 exist.
- **A kernel the feeds do not know is only named.** The kernels of Ubuntu Pro for FIPS, of Liquorix and of anyone who builds one have no rows. The report says so in `not_checked` when their package looks like a kernel of the distribution (`linux-image-...`, `kernel-...`). A host whose only kernel is of another kind (Proxmox, a kernel without a package) looks like a container: no kernel package is installed, and the report says nothing about its kernel.
- **The JSON report gets large.** A finding takes about 2.3 KB. Measured on December 2026 data: a Debian 12 server at its last point release has some 8,000 findings and a report of 19 MB, an Ubuntu 22.04 server that was never updated 15,000 and 35 MB, a Debian 12 server with all updates some 1,500, nearly all of them without a fix.
- **Speed.** One host takes up to 3 ms, and about 50 to 60 ms when it has more than 16,000 findings. The scan itself takes seconds, most of them for reading the target.
- **Memory.** Loading the rows of 12 releases takes about 190 MB at its peak, and scanning with the largest report above about 500 MB.
- **A severity is missing for about one CVE in five.** Titles and severities come from Red Hat, and titles of the others from the CVE descriptions in Debian's tracker. The CVE List itself was not read: its bulk file lies on a host that the build environment refuses. Ubuntu's records would fill part of the gap (`provaforge bundle --meta-from redhat,debian,ubuntu`), and their share-alike licence would then hold for the title files.
- **Red Hat's archive is not made every day.** The newest one on 2026-12-25 was from 2026-12-20. Changes after its date are not in the rows: on that day seven CVEs with a fix in glibc, libxml2 and sqlite of RHEL 8 were missing. A fix can so be up to about ten days old before a scanner knows it. Red Hat lists the changed documents in `changes.csv`, about 300 to 600 a day, and `provaforge bundle` does not read them yet. The header of each file and every report give the date.
- **A RHEL host with packages of two minor releases.** The row of the minor release in `/etc/os-release` decides, except for a package whose release names a later one (`el9_5` on a 9.4 host): the row of the major release decides about that. A package from the start of a later minor release carries only `el9`. Nothing tells it apart, and it is compared with the fix for 9.4, which can be lower than the one it needs.
- **"Undetermined" is an answer.** Debian and Red Hat list CVEs they have not decided about. They are reported as `version_unknown` and do not change the exit code. Ubuntu and Alpine publish no such list, so an open question there is invisible.

### 7.6 What links to threat reports cannot tell

- **A link says that somebody uses the flaw somewhere.** It says nothing about the machine with the finding, and it changes no verdict and no priority.
- **No link is no statement.** The reports follow attacks that begin without a flaw in a product, by the rule of their site. Most exploited CVEs are not in them. The CISA catalogue stays the main source.
- **The rule reads three lines and not the report.** It takes the author at his word. One `Activity` line speaks for every CVE of the `CVEs` line: of the four CVEs of TT-20261021-129, the text of the report describes the use of each, and the rule did not check that. A report that lists a CVE there and was wrong makes a wrong link, until somebody refuses it. The date and the proofs are those of the report too: CVE-2026-46300 carries the date of a wave that used other flaws, so the text says "latest activity in the report".
- **The rule understands plain lines only.** Any word it does not know makes a link wait. A real exploitation that a report describes in other words is therefore not linked until a person has read it.
- **Most of the linked CVEs are about software that Provaset does not check.** Of the 12 of 2026-12-25, four are in packages of the distributions: two in PHP, one in the Linux kernel, one in Brotli. The others are about Plex, ScreenConnect, .NET Framework, a gateway of Check Point and a Windows driver. They are in the content and do no harm. `coverage.md` lists them as work to do.
- **A CVE that was used in a later step can be missing.** A `CVEs` line that begins with "none" is never linked, also when it goes on with a flaw that the attackers used after they were in. Four reports of 2026-12-25 have such a line, two of the CVEs in them concern Linux (CVE-2021-4034 and CVE-2026-31431).
- **A link is as fresh as the content.** The report can have been corrected since. The page behind the link has the current state, and `as_of` and `read_at` say how old ours is.
- **A proof can be gone or can be an http address.** Nobody opens them again. One report of 2026-12-25 has no other proof than an http address.
- **An index with links needs engine 0.3.0.** An older scanner keeps its last content.
- **The console does not show the links yet**, does not order its list by them and has no switch for them. The JSON report, the table and the catalogue do. Links to reports of an organisation's own do not exist.
