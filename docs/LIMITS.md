# Limits

What this prototype does not do, and what must be true before anyone relies on it. The facts about data sources and about AI-authored content come from the feasibility study that preceded this build. That study is research, not legal advice.

## 1. This is not parity with Nessus or any commercial scanner

- No scanner covers every CVE, and the commercial products do not claim to. The feasibility study puts parity on a declared, published scope at an estimated 30 to 40 R&D staff and 12M to 16M USD over 24 months. This repository is a working skeleton of the engine, the content format and the content pipeline. It is not that programme.
- The content set is a handful of sample detections. Coverage is whatever is in `content/detections/`, and in the bundles of version rows when the content has them (section 7.5). Nothing else is detected.
- No accuracy figure exists for a real estate. The version rows were compared with the data of their publishers on ten hosts and agree with it (`docs/research/coverage.md` part E). The lab proves three of the seven sample detections on vulnerable, fixed and feature-off containers (tier `T1`: CVE-2024-6387, CVE-2024-47176, CVE-2021-23017). The other four are checked on fewer states (section 7.3).
- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream, and no live model call was made while it was built.
- Functions that a first enterprise sale needs are absent: distributed engines, an agent, vault integration, single sign-on and connections to ticket systems. The web console has machines, roles, an API and reports. It is new, runs as one container without a stand-in, and nobody outside of the project has used it.

## 2. Linux only

| Area | Supported | Not supported |
| --- | --- | --- |
| Operating systems | Linux distributions that use dpkg, rpm or apk. A recorded file of a Windows machine is read and its release named, but no flaw of Windows is reported: the content has no rows about it, and nothing has run on Windows (`docs/WINDOWS_TESTING.md`) | Windows as a scan target, macOS, BSD, network devices, hypervisors, mobile |
| Version data | Distribution package rows (`deb`, `rpm`, `apk`) with native version comparison, and `product` rows for three products: `nginx`, `openssh`, `httpd` | Language ecosystems, container image layers as such, firmware. A release without support is found only when the content lists it |
| Local facts | The closed catalogue in `docs/AUTHORING.md`: units, listeners, sshd, nginx, key-value files, file metadata, sysctl, processes, product versions, the running kernel and its modules, and named settings of Samba, Grafana, Airflow, Redis, Postfix, Squid, the Apache HTTP Server, Tomcat, ActiveMQ, ImageMagick, PHP, Docker and MongoDB, and every place that runs or can start one of 16 servers | Anything else, among them MariaDB, ProFTPD, HAProxy, BIND, Exim, sudo and Java archives. A missing fact type needs an engine release, not a content release |
| Remote checks | One kind: an HTTP response header matched by a regular expression | Other protocols, authenticated web checks, crawling, anything that sends a payload |
| Transports | `local:`, `rootfs:`, `ssh://`, `docker:` (lab), `http(s)://` (probes only) | WinRM, SMB, SNMP, vendor CLIs, cloud APIs |

Limits inside that scope:

- **Offline scans see less.** A `rootfs:` target has no runtime state. Listeners, running processes, active units and sysctl values are unknown, so detections that need them return `affected_exposure_unknown`.
- **Unprivileged accounts see less.** A file that only root can read is reported as unknown. On the RHEL family that includes `/etc/ssh/sshd_config`.
- **A remote banner proves little.** Distributions backport fixes without changing the upstream version in a banner, so a probe match is `potential` and never more.
- **A configuration is not a process.** The settings facts tell what a program starts with. Changes at run time, `.htaccess` and `.user.ini` files and the files of web applications are not seen. What each fact leaves out is in `docs/AUTHORING.md` section 3.1. Each reader was compared with one or two versions of its program, named in `internal/collect/testdata/oracle/README.md`, and another version can differ.
- **"Not exposed" needs a look at every place that starts the program.** The fact `instances` finds them for the 16 servers of its list, and says when it may have missed one. It does not see: a build of a server under another name, unless it writes a title or is an `sshd`, `nginx` or Apache of at most 16 MB; a program whose name a script works out from something that nobody can read (`$(echo ... | base64 -d)`, the answer of a server), unless the program runs at the time of the scan; what `ExecStop=`, `ExecReload=` and `ExecStopPost=` of a unit start, what the rules for devices of packages start, and files that a login shell or a desktop reads. What supervisors such as runit, s6 and supervisord start, a script in another language than the shell that names the program, and a unit of an account with linger are reported as not understood, which makes the answer unknown. Its answers were compared with systemd 239, 252 and 257, OpenRC of Alpine 3.19 and Upstart 1.12.1 (`internal/collect/testdata/oracle/README.md`). Runit, SysV init as the running init, and systemd between those versions were not run.
- **An account without root seldom gets "not exposed" from `instances`.** It cannot list the crontabs of the accounts on most distributions, and is not told which program some processes run. The list is not complete then, and the answer is unknown.
- **A reload is known only when systemd did it.** After `nginx -s reload`, `apachectl graceful` or a signal nothing on the target shows that the changed files were read. The settings of the program are unknown then until it starts again or `systemctl reload` was used. A new worker proves nothing. A program that changes the rights or the owner of its configuration file while it runs gets the same answer.
- **An update without a restart is seen for detections only.** A detection about a server notes that a process from before the update still runs, and answers `version_unknown`. It looks at the program file and not at the libraries that the process has loaded. Findings from version rows know packages and no processes: an updated package counts as fixed there while the old program may still serve.
- **The facts about one configuration file look at what runs, not at what may start.** A second service that is enabled and stopped does not make them unknown.
- **Some conditions cannot be observed.** In the feasibility pilot, 7.9% of stated preconditions could not be observed at all and 13.9% needed a view from outside the host. The scanner reports "exposure unknown" for those. It never guesses.
- **Exit code 1 means `exposed` or `potential` findings exist**, also when another target could not be scanned. Exit code 2 without a finding can mean that a target failed. A scan whose only findings are `affected_exposure_unknown` or `version_unknown` exits 0. Those findings are always in the report. Automation that gates on the exit code alone will miss them, so gate on the report counts.
- **Unknown is never clean, and that costs noise.** When a fact is missing the finding stays at vendor severity.

## 3. Data sources with unresolved licence terms

Version rows are generated from structured feeds. The licence terms of some of those feeds are not settled for a commercial product that redistributes derived data. Every row carries its feed and a licence note in `source`, so content from one feed can be found and removed.

`sources/register.yaml` holds the terms of all 320 sources that were looked at, with the sentence that decides, and `docs/SOURCES.md` is the same for reading. The pipeline refuses what the register does not allow. The table below names the ones that matter for a release.

| Source | Used for | Licence status | What that means here |
| --- | --- | --- | --- |
| Debian security tracker | Debian rows | No licence is stated on the tracker. The pages of www.debian.org are under MIT or GPL | Unresolved. Rows carry `"licence": "unstated"`. `release` refuses the Debian bundles for every key that is not a development key. A letter is drafted (`docs/research/sources/letters.md`, A7) |
| Ubuntu data (read through OSV) | Ubuntu rows | CC BY-SA 4.0 | Share-alike. The study's recommendation is to ship share-alike data as separate open files with attribution, apart from proprietary content |
| Alpine secdb | Alpine rows | CC BY-SA 4.0 | Same as Ubuntu |
| Alpine package index | In the Alpine rows: which versions a release holds now, to tell its builds from others | No terms stand beside it | For tests only. `release` refuses an Alpine bundle with these versions for every key that is not a development key. Without them the bundle may go to customers. A letter is drafted (A16) |
| OSV as an aggregate | Transport for Ubuntu data | Each record keeps the licence of its source | Check the licence per source, not for the aggregate |
| Windows builds in the CVE List | Windows rows, from 2026-12-25 on | The terms of the CVE List allow commercial use. The product owner decided on 2026-12-25 to use it | The builds that Microsoft itself wrote into its CVE records. Follow the rules of `docs/PLATFORMS.md` section 4.2. Let counsel confirm before a sale |
| Microsoft's own data (CVRF, CSAF, update catalogue, release health pages) | Not used | Reuse terms unresolved, a letter is drafted in `docs/PLATFORMS.md` section 4.3 | No field of it goes into content, also not as a comparison result, until Microsoft has answered. KB numbers and builds of Windows Server 2016 to 2025 come from three other publications of Microsoft under CC BY 4.0 and MIT (list `windows-updates`). Windows 11, hotpatches, replaced updates and Microsoft 365 Apps still wait for an answer and stay "version unknown" |
| AlmaLinux errata | Rows of AlmaLinux | The records that AlmaLinux makes from this file for OSV are under the MIT licence. The file itself names none, and the rows say so | For tests only, until AlmaLinux has answered (letter A9): `release` refuses the AlmaLinux bundles for every key that is not a development key. The file is used because the records leave out the source and the module of a package |
| Rocky Linux, advisories in its repositories | Rows of Rocky Linux | Each advisory says "used under CC BY 4.0" | Attribution to Rocky Enterprise Software Foundation and Red Hat |
| SUSE and openSUSE updates (read through OSV) | Rows of SUSE and openSUSE | CC BY 4.0, by the page of SUSE about its security data | Attribution is carried per row. **Updates only:** no flaw without an update is in it (section 7.5) |
| SUSE OVAL files, with open flaws | Nothing | CC BY 4.0 as well. The `robots.txt` of the server, ftp.suse.com, asks all programs to stay away from all of it (looked at on 2026-12-25) | Decided on 2026-12-25: Provaset respects that. No program of it asks this server, not even when a person names it in the scope file. The reader stays for a file that a person provides. A letter to SUSE is drafted (`docs/research/sources/letters.md`, A8) |
| Azure Linux (read through OSV) | Rows of Azure Linux | MIT, by the list of OSV | Attribution |
| Amazon Linux, Oracle Linux, Fedora | Not part of the content | No text allows it | Read on the machine of the customer, from the copy of its own package manager. Nothing is shipped and nothing leaves the machine but what is about its packages. A letter is drafted in `docs/PLATFORMS.md` section 4.3 |
| Red Hat Security Data | RHEL family rows | Listed as clear to use with attribution in the study | Attribution is carried per row |
| CVE List, CISA KEV | Discovery and the `kev` flag | Listed as clear to use in the study | |
| Vendor advisory text | Evidence quotes | Mostly all rights reserved | Detections store short verbatim quotes and a link. Keep a quote to the sentence that states the condition. Get counsel's view on quoting before commercial release |

Also excluded on purpose: no content, output or site text from Tenable, Qualys, Rapid7 or Greenbone is used anywhere, and no code is copied from Nmap, OpenVAS, Wazuh or Nuclei. Third-party code licences are listed in `docs/THIRD_PARTY.md`.

Limits of the register and the lists:

- The colours are a reading by people and programs, not legal advice. 111 of 143 entries that were called free were read a second time on 2026-12-25, and four of them were not.
- `provaforge sources check` finds a sentence that is gone. It does not find a sentence that was added.
- No scanner reads the lists yet. They are not signed and not in the index. Before that, the index needs a place for them, and three branches change the index at the same time.
- A fixed version in `libraries` or `server-software` is what the publisher says. None was checked against a real installation. Two lists that agree can have the same origin.
- `windows-updates` names a build for 53 of 84 cumulative updates of Server 2019, 42 of 54 of Server 2022, all 12 of 2026 for Server 2025 and none for Server 2016. Compared with the CVE records of Microsoft, 96 of the 107 builds stand there too, and the other 11 have no record to compare with. The page behind most KB numbers may end with its service on 2027-03-31.
- `settings-windows` and `settings-linux` are material for policy checks and no checks. PowerSTIG's last edition is of June 2026, older than the STIGs of October. For PowerShell transcripts Microsoft's baseline and the STIG ask for the opposite, and the list says so.
- `malicious-packages` needs a reader of installed libraries, which the scanner does not have.
- `end-of-support` is kept by volunteers. For nine Ubuntu releases its last day differs from `content/platforms.json` by up to four weeks, never with another answer today.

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

A version row holds for the builds of its release. `docs/SPEC.md` section 5.2 says how the scanner finds out where a build comes from, and that it answers "affected" or `version_unknown` when it is not from the release. The builds that led to a wrong `not_affected` before (packages of nginx.org and PostgreSQL, of a newer release, of Ubuntu's FIPS stream, of the CentOS Hyperscale group) are tests now. What is left:

- **Whole archives as one machine, feeds of 2026-12-25.** All packages of Debian 13 on a host that says it is Debian 12: 7,434 CVEs were wrongly `not_affected`, now 3. In those 3 the feed itself says two things about one version of a package. Ubuntu 24.04 on 22.04: 1,191, now 0. RHEL 9 packages on RHEL 8: 215, now 0. No distribution's own archive got more `version_unknown` answers, except for one CVE of a package on Ubuntu 22.04 that is newer than the feed. Packages of RHEL 10.3 on a host that says it is 10.2 got 8, and of 9.9 on 9.8 one: Red Hat fixed these CVEs for the older minor release and says nothing about the newer one.
- **Packages of other vendors get `version_unknown` for most CVEs.** The rows of a distribution do not speak for them. The official images show it: `nginx` 97 CVEs, `nginx:alpine` 68, `postgres:17` 17, `mariadb:11` 7. The table shows them as one block with the reason, the JSON report as single findings. A detection with a product row, or rows for the vendor's own packages, ends this for its CVE.
- **A package of another vendor that the release does not have at all** is not mentioned, for example `postgresql-17` of the PostgreSQL project on Debian 12. Its CVEs count in `cves_without_row`.
- **Without bundles there is less evidence.** `eval`, `lint` and content without version rows know the marks in a version and nothing about what a release has published. A row that says "never affected" is then believed for every build without a foreign mark, also for one of testing on Debian 12.
- **A build with the version of the distribution and other contents** cannot be told apart. Somebody who builds a package again without changing its version, or changes files after the installation, is not seen. The scanner compares versions and no files.
- **Red Hat's own products** outside the release carry the same vendor. Those with a tag of their own (`el8rhgs`) are recognised. One with a plain `el9` is taken for a package of the release.
- **Two rules rest on how distributions work.** A fix made on the development line is taken to be in every later build, when the versions that the feeds name show that the build came later, and a stable update that brings a new upstream version is taken to have its fix from upstream, when no other row speaks against it. A maintainer can break both, for example by dropping a patch or by adding one without a trace in the feed. The feeds make the first assumption themselves.
- **A build of a series that Debian never had, or not yet, is `version_unknown` for fixes of the series before.** Measured on the newest 20 builds of 148 packages from snapshot.debian.org (2,945 builds) on a host that says it is Debian 13: 403 builds have such an answer, for 4,159 pairs of build and CVE. Most are from experimental (OpenSSL 4.0, BIND 9.21, Django 6.0). Twenty pairs concern backports. On the official images of Debian, Ubuntu, Alpine and RHEL nothing changed.
- **Alpine names only the newest version of a package.** A build of a newer branch that lies between two versions of the host's branch cannot be told from one of its own. Of all versions that the feed names, tried on the hosts of the other branches, that leaves `qt6-qtwebengine` 6.10.2 of 3.24 on 3.23 and three single cases.
- **Enterprise Linux says less about packages without a minor release in their tag.** One that was kept from the first build of RHEL 9.6 (`5.4.0-12.el9`) on 9.8 names no older release. A row that says "never affected" for RHEL 9 is then believed.
- **A fixed version that a distribution publishes after the feed was read** is recognised when it continues the version of the release. Otherwise it is judged by newer releases or stays `version_unknown` until the next bundle.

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
- Red Hat Enterprise Linux and Ubuntu rows: tested with embedded tests only. The one rpm fixture is Rocky Linux, for which the sample detections have no rows and give `version_unknown`.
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

### 7.4a What the search for devices cannot tell

- **It does not find every device.** One that is switched off, or silent behind a router, is missing. Inside of a Docker bridge network the console sees no network card of the real network, so there silent devices are missing too.
- **"Refused" can come from a firewall.** Some answer in the name of addresses that nobody has. Such an address is listed with the sign `refused` alone.
- **It can disturb a device.** It asks gently, and some devices fail when somebody only connects. The kind is looked for first, but finding out that something is a controller takes a ping and one connection to one of its ports. A network with controllers or medical devices belongs on `lists-only`.
- **It knows a controller by four ports**: 502, 102, 44818 and 4840. One that has only 2404, 5094, 20000 or 34964 open, as in power grids and process plants, is "found, not known" and gets one web question when it has a web page.
- **A version from outside is what a program says.** Distributions repair flaws without changing it, and nothing in a search says that a device is affected or fine.
- **The rules know few products**, those of `content/fingerprints`. No rule was written for a switch, a camera, a phone, a storage box or a management board, because nobody has recorded one. A port alone gives them a probable kind or none. The printer rules were proven on a printer program and on no real printer.
- **MySQL and MariaDB count connections that end without a login.** After 100 in a row from one address (`max_connect_errors`) the server refuses that address until somebody resets it. The profile `careful` never tries port 3306, `normal` does it once per search, on servers only.
- **Not tried on real devices, in a real office network, through a real firewall, or with IPv6.** The proof ran in containers on one machine (`lab/outside/run.py`).

### 7.5 What version rows from feeds cannot tell

- **They say "affected" and never "reachable".** A finding from a row has no condition, so it is `exposed` at the severity of the CVE. That is the reason to write detections.
- **Nobody reviews single rows.** A person approves the batch on a change report, or nobody does. Every such finding says which.
- **"No fix" is most of the list on an updated host.** On Debian and Ubuntu the feeds list CVEs that nobody will fix soon. They count as `exposed`, so `provaset scan` exits with 1 on nearly every host once bundles are loaded. Gate on the counts, on `affected[].fixed_version` or on `kev`, not on the exit code alone.
- **Only the releases in the bundles.** Any other release says so in `incomplete`. RHEL rows are not used for the rebuilds.
- **AlmaLinux and Rocky Linux do not say what is open.** Their advisories name what an update repairs. A host without a finding has no fix waiting for it, and can still have flaws that Red Hat lists as open. An advisory does not say either which of its packages a CVE is in, so every package of it gets every CVE of it, as in `dnf`.
- **Rocky Linux names the newest build for old advisories.** A host that has not been updated for a while then gets findings that an earlier update has repaired: 71 on the image of 8.6 from 2022, by the rows of Red Hat. `dnf` offers the same, and the next update ends them.
- **SUSE and openSUSE: a flaw without an update is not in the data.** The records at OSV name a flaw from the day on that its update is out. SUSE's list of open flaws lies on a server that programs may not read (section 3). So no file of these systems is complete, every report about such a machine says that flaws without an update are not listed, and such a flaw is never called "not affected". **An empty list means that no known update is missing. It does not mean that the machine has no flaw.** Measured on 2026-12-26:
  - **Against the package manager little is lost.** On images of 12 releases every flaw was found that `zypper` names, apart from three writing mistakes of SUSE, and nearly every one that a change log names: 51 more were found on SLES 16.0 only after the rows of Leap 16 were added. Silent are 7 of 365 on SLES 15 SP7, 22 of 261 on SLES 12 SP5 of 2019, and 93 of 8,690, 134 of 6,855 and 34 of 6,440 on SL Micro 6.0, 6.1 and 6.2, because no record names them for that system. The table is in `docs/PLATFORMS.md` section 5.1.
  - **Against SUSE's own words the open flaws are lost.** The image of Leap 16.0 with all updates had 90 findings on 2026-12-25, when the rows came from SUSE's list of open flaws. All 90 were flaws without an update, and today none of them is listed. 89 get no answer. One, CVE-2026-88822, counts as not affected: the library is repaired, and the list had named only the package `openssl` as open, which points to it. (Some of the 90 were wrong, because that list also calls flaws open that a newer version has repaired.)
  - **The same on SLES 15 SP7, by a sample.** Of 62 common programs (without the kernel) and their flaws since 2023, 1,488 pairs have a row for SLES 15 SP7 and 1,114 have none. 64 of the 1,114 were drawn at random and looked up on SUSE's page about the flaw. 48 pages answered: 17 call the program affected, 22 not affected or repaired long ago, and 9 do not name it for SP7. So between about 230 and 510 of the 1,114 are open flaws that a report does not list.
  - **The kernel is not measured.** 13,143 flaws of the kernel since 2023 have no row for SP7, and nobody has counted how many of them are open there. 11 of the 64 pages came back empty (status 202) and 5 do not exist, so no more pages were asked for.
  - **How long a flaw stays unseen.** Of the flaws that SUSE repaired in SLES 15 SP7 in 2026, half had been public for 27 days before the first record named them, and one in ten for 114 days or more. For the kernel it is 55 and 88 days. Flaws that never got an update are not in these numbers.
  - **A record can come later than its update, or never.** 23 flaws in Kerberos and SQLite were repaired in the newest image of SL Micro 6.2, and no record of that system named them.
- **SLES 16 and SL Micro 6.2 borrow from Leap 16.** Their own records come late: in December 2026 those of SLES 16.1 had no update of the kernel. The packages are the same builds, so what only the records of Leap 16 name counts for them too. Where the two differ in the counter of a rebuild, the fixed version can be one that SLES does not have. On the images of SLES 16.0, 16.1 and SL Micro 6.2 with all updates, no such finding was left.
- **A package that an older service pack of SUSE left on the machine** is judged by the rows of that service pack too, as long as there are some: 12.5, 15.5 and later. What only SLES 15 SP4 and older got is in no file. Packages of SLES 12 and the first ones of SLES 15 name no service pack. For them an older row can say "affected" and never "not affected".
- **Test versions of SUSE from before a release.** The builds of SL Micro 6.1 from 2024 have higher numbers than those of the release and count as repaired: 254 flaws of an old public image are wrongly "not affected". On a test version of SLES 16.1, 117 of 243 flaws are not named, because no update names what was repaired before the release.
- **AlmaLinux Kitten has no rows.** It calls itself AlmaLinux 10 and is built from CentOS Stream, so the numbers of its packages say nothing about the fixes of AlmaLinux 10. The scanner gives it the name `almalinux-kitten` and says that there is no data.
- **SUSE's live patches are not known.** A kernel that a live patch has repaired in memory counts as affected. A program from the source of a kernel does not count (`perf`, `bpftool`), as everywhere.
- **SUSE's updates for subscribers.** A fix that only the variant with long-term support has says so. The scanner does not look whether the machine has that contract. The products of SUSE beside SLES, SLES for SAP, SLED, SL Micro, SLE Micro 5.5 and openSUSE have no rows, and packages from Package Hub are built by openSUSE and count as those of another vendor.
- **Azure Linux: gaps.** Microsoft's data lacks flaws that its own change logs name as repaired: CVE-2024-20696 in libarchive for both releases, and four more for the older one. The scanner says nothing about them.
- **Azure Linux: "open in an older version".** Microsoft writes the last affected version of an open flaw, and does not always write it anew when the package moves on. When the package has a newer version by another record, the answer is `version_unknown` (1,658 pairs of CVE and package in December 2026).
- **Amazon Linux, Oracle Linux and Fedora answer for themselves.** Their advisories are not part of the content (section 3). The scanner reads the copy that `dnf` or `yum` keeps on the machine. The answer is as old as that copy and as wide as the repositories that are switched on, knows no open flaw, and is missing on a machine that never loads it. The report says each of these things. A security update that names no CVE is not listed. On Amazon Linux 2023 the repositories are held at the installed release until somebody names another one: a machine that was never told to move on hears of no flaw at all, and the report says at which release it stands.
- **The rows of these three stand under the source `advisories-of-the-machine`.** Nobody of Provaset has seen them, and a wrong list on the machine gives a wrong answer. Whoever can write there is root already.
- **A complete feed can still leave something out.** Absence of a row can mean "not affected", "not looked at" or "not listed". The report gives the number of CVEs that other releases have rows for (`cves_without_row`) and not their names. The number compares source packages by name, so it misses packages that distributions call differently.
- **Packages of other repositories.** Section 7.1 holds for rows as well. Packages from the backports archive of Debian are compared with the rows of the release that they were made from. On a real archive 66 CVEs stay open for Debian 12 and 6 for Debian 13.
- **A source row matches every library built from it.** The feeds do not say which binary package carries the flaw. Kernels are the exception: only image packages count, so a flaw in a tool from the kernel source, such as `perf` or `bpftool`, is not reported.
- **A name in a list of Red Hat that is a binary package.** Red Hat's documents mix source and binary names. Where a list for one release has no source at all, or an advisory lists only binary packages, the row is about the binary packages it names: 345 statements about RHEL 8, 9 and 10 in the archive of 2026-12-20, and the fixes of `java-1.8.0-ibm`. Where a list does name sources, a binary package next to them counts as built from one of them, and no row is written for it. When that is wrong, for example for `npm` next to `nodejs` in another version, the flaw is reported for the source only. Packages inside flatpaks and container images are left out and counted in the change report.
- **One bad version costs a whole package on one release.** A line with a version that no comparator accepts is skipped, and with it every other CVE of that package there. The report names the package on every host that has it. The feeds hold a few such versions: nine in the Alpine data of December 2026 and one in Debian 13. `provaforge bundle` keeps the line, writes such a CVE as `undetermined` and names it in the change report, so a host with the package gets `version_unknown` for it.
- **Signed kernels of other vendors, `grub` and `shim`** are not mapped to their source. Only the kernel aliases of `docs/SPEC.md` section 5 exist.
- **A kernel the feeds do not know is only named.** The kernels of Ubuntu Pro for FIPS, of Liquorix and of anyone who builds one have no rows. The report says so in `not_checked` when their package looks like a kernel of the distribution (`linux-image-...`, `kernel-...`, `proxmox-kernel-...-pve`). A host without any kernel package is asked for the modules of the kernel that runs. When they are there, the report says that its kernel was not checked. Without them it counts as a container. That look needs `ssh://` or `local:`: a mounted disk does not tell which kernel runs.
- **Kernels of the realtime stream of Ubuntu Pro** count as affected by every CVE of the feed, because the pipeline leaves the stream out that has their fixes.
- **The JSON report gets large.** A finding takes about 2.3 KB. Measured on December 2026 data: a Debian 12 server at its last point release has some 8,000 findings and a report of 19 MB, an Ubuntu 22.04 server that was never updated 15,000 and 35 MB, a Debian 12 server with all updates some 1,500, nearly all of them without a fix.
- **Speed.** One host takes up to 3 ms, and about 50 to 60 ms when it has more than 16,000 findings. The scan itself takes seconds, most of them for reading the target.
- **Memory.** Loading the rows of 12 releases takes about 190 MB at its peak, and those of the 29 releases of AlmaLinux, Rocky Linux, Azure Linux and SUSE about 440 MB more. That was with the open flaws of SUSE. Its 21 files of today take about 180 MB alone. Scanning with the largest report above takes about 500 MB.
- **A severity is missing for about one CVE in five.** Titles and severities come from Red Hat, titles of the others from the CVE descriptions in Debian's tracker, and what both lack from SUSE. The CVE List itself was not read: its bulk file lies on a host that the build environment refuses. Ubuntu's records would fill part of the gap (`provaforge bundle --meta-from redhat,debian,ubuntu`), and their share-alike licence would then hold for the title files.
- **Red Hat's archive is not made every day.** The newest one on 2026-12-25 was from 2026-12-20. Changes after its date are not in the rows: on that day seven CVEs with a fix in glibc, libxml2 and sqlite of RHEL 8 were missing. A fix can so be up to about ten days old before a scanner knows it. Red Hat lists the changed documents in `changes.csv`, about 300 to 600 a day, and `provaforge bundle` does not read them yet. The header of each file and every report give the date.
- **A RHEL host with packages of two minor releases.** The rows of the release that a package names decide (`el9_5` on a 9.4 host). A package that carries only `el9` and is not an update of the fix for 9.4 (`34.el9` against `30.el9_2.3`) is judged by the row of the major release. When the numbers happen to fit, nothing tells it apart.
- **"Undetermined" is an answer.** Debian and Red Hat list CVEs they have not decided about. They are reported as `version_unknown` and do not change the exit code. Ubuntu and Alpine publish no such list, so an open question there is invisible.
