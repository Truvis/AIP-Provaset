# Limits

What this prototype does not do, and what must be true before anyone relies on it. The facts about data sources and about AI-authored content come from the feasibility study that preceded this build. That study is research, not legal advice.

## 1. This is not parity with Nessus or any commercial scanner

- No scanner covers every CVE, and the commercial products do not claim to. The feasibility study puts parity on a declared, published scope at an estimated 30 to 40 R&D staff and 12M to 16M USD over 24 months. This repository is a working skeleton of the engine, the content format and the content pipeline. It is not that programme.
- The content set is a handful of sample detections. Coverage is whatever is in `content/detections/`, and in the bundles of version rows when the content has them (section 7.5). Nothing else is detected.
- No accuracy figure exists for a real estate. The version rows were compared with the data of their publishers on ten hosts and agree with it (`docs/research/coverage.md` part E). The lab proves three of the seven sample detections on vulnerable, fixed and feature-off containers (tier `T1`: CVE-2024-6387, CVE-2024-47176, CVE-2021-23017). The other four are checked on fewer states (section 7.3).
- No time-to-coverage figure exists. The pipeline has not been run against the live CVE stream, and no live model call was made while it was built.
- Functions that a first enterprise sale needs are absent: distributed engines, an agent, vault integration, single sign-on and connections to ticket systems. The web console has machines, roles, an API and reports. It is new, runs as one container without a stand-in, and nobody outside of the project has used it.

## 2. Linux first

| Area | Supported | Not supported |
| --- | --- | --- |
| Operating systems | Linux distributions that use dpkg, rpm or apk. 40 systems of network devices, storage and VMware by their version, tried on written answers and on three real programs (section 7.4c). A recorded file of a Windows machine is read, and with a content that has rows about Windows its flaws are reported, with those of about 70 programs that are often attacked. Only the recorder has run on Windows, on one machine and on no server, and its part about programs on none (`docs/WINDOWS_TESTING.md`) | Windows as a scan target, macOS, BSD, mobile |
| Version data | Distribution package rows (`deb`, `rpm`, `apk`) with native version comparison, `product` rows for three products (`nginx`, `openssh`, `httpd`), rows about 66 programs on Linux that no distribution packages, about 70 on Windows, and rows about 63 libraries of Java, Python, Node.js and PHP (section 7.4b) | Every other program and library, container image layers as such, firmware. A release without support is found only when the content lists it |
| Local facts | The closed catalogue in `docs/AUTHORING.md`: units, listeners, sshd, nginx, key-value files, file metadata, sysctl, processes, product versions, the running kernel and its modules, and named settings of Samba, Grafana, Airflow, Redis, Postfix, Squid, the Apache HTTP Server, Tomcat, ActiveMQ, ImageMagick, PHP, Docker and MongoDB, and every place that runs or can start one of 16 servers | Anything else, among them MariaDB, ProFTPD, HAProxy, BIND, Exim, sudo and Java archives. A missing fact type needs an engine release, not a content release |
| Remote checks | One kind: an HTTP response header matched by a regular expression | Other protocols, authenticated web checks, crawling, anything that sends a payload |
| Transports | `local:`, `rootfs:`, `ssh://`, `docker:` (lab), `http(s)://` (probes only). For the version of a device: SNMPv3, the vSphere API, two APIs with a password, ten command lines (section 7.4c) | WinRM, SMB, SNMP v1 and v2c, cloud APIs |

Limits of the rule for Windows, which only a recorded file can reach today (`docs/PLATFORMS.md` section 2.5):

- **Nothing is called "not affected".** Test W5 has not been done for any release. The report says how many repairs the build speaks for, and that they were held back.
- **Programs were tried with written answers only.** No real machine with Exchange, Office, Veeam or any other of them was read. The names of 26 programs in the list of installed programs are guesses from the name of the product, and one that is called otherwise is not found (`docs/research/platforms/windows-programs.md` marks them). So nothing about a program is called "not affected" (test W6).
- **What the recorder does not find:** programs without an installer, libraries inside of programs, a .NET that a program brings along, and programs of people who are not signed in. The last ones are named as unknown, the others are not.
- **A repair can be there without a trace.** Veeam, MOVEit, Serv-U and Apex One have patches that leave the number in the list of programs. The finding then says "affected, unless this patch is in place". A patched Telerik file is recognised as patched, and not with which of its two patches.
- **.NET Framework rests on the list of updates of Windows.** When a machine lists none of the updates that the rows know, it is unknown.
- **One real machine was looked at**, a Windows 11 without hotpatches and after its restart. That the kernel which was started tells a hotpatch from an update outside of the cycle rests on Microsoft's words and on file lists, not on a hotpatched machine (test W7).
- **A machine with hotpatches can keep many open answers.** Microsoft's own list names the hotpatch that repairs a flaw, so a recorded Server 2025 with the hotpatch of January 2026 has 21. A Windows 11 26H2 whose number is on no list of hotpatches has 1,070: then everything since the last full update that was started stays open.
- **An update on top of a monthly one can leave one month open**, when the kernel of that month has a slightly lower number than its update. About one in four monthly updates is like that. An account that may not read the System log or the version of the kernel file leaves up to two months open.
- **Every machine keeps some open answers**: 62 for Server 2019, 68 for Server 2022, measured with the rows of December 2026. They are flaws for which no source names a build, and packages that no build shows.
- **A flaw is known from the day of its update on**, with few exceptions. Microsoft names nothing before. The report says that the data does not tell which flaws have no repair yet.
- **An update that failed late is seen only by what contradicts it.** When the registry has a number that is too high and `LCUVer` was refused, the store can name the failed update too, and the started kernel shows it only when it is not newer than the monthly update before. So without `LCUVer` nothing will be "not affected", also after test W5.
- **A System log that takes no new entries looks like a missing restart.** The report then says that one of the two is so, and leaves the months since that entry open.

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

## 3. Where the data comes from

Public data is read and used, also where its publisher names no licence, where the terms are open, or where `robots.txt` speaks against crawlers and the publisher offers the file for download. The product owner decided that on 2026-12-26 and looks after questions of permission. `sources/register.yaml` holds the publisher, the address, the licence with its deciding sentence and what it asks for, for all 320 sources that were looked at. `docs/SOURCES.md` is the same for reading. Every row, file and list names its source, and `release` prints the sources of a release with their terms.

Two things stay out: what is not public (a login, a payment, a block), and what another scanner maker wrote. No content, output or site text from Tenable, Qualys, Rapid7 or Greenbone is used anywhere, and no code is copied from Nmap, OpenVAS, Wazuh or Nuclei. Third-party code licences are listed in `docs/THIRD_PARTY.md`.

| Rows | Source | Licence |
| --- | --- | --- |
| Debian | Security tracker | None is stated there |
| Debian 9, 10 and 11 | The tracker of Extended LTS by Freexian. Debian's own drops a release at its end | None is stated there |
| Ubuntu | Canonical's OSV archive | CC BY-SA 4.0: the rows are files of their own under the same licence |
| Red Hat | VEX documents, Security Data API | CC BY 4.0 |
| Alpine | secdb, and the package index for the versions that a release has now | CC BY-SA 4.0 for secdb, as for Ubuntu. None is stated at the index |
| AlmaLinux | Errata files. The records at OSV (MIT) leave out the source and the module of a package | None is stated at the file |
| Rocky Linux | Advisories in its repositories | CC BY 4.0, Rocky Enterprise Software Foundation and Red Hat |
| SUSE, openSUSE | SUSE's OVAL files, which name open flaws. SUSE's records of updates at OSV fill what they lack | CC BY 4.0 |
| Azure Linux | Records at OSV | MIT |
| Amazon Linux 2023 | The advisories of its repository. They name a flaw from the day of its update on | Terms of the AWS site |
| Windows, Exchange, SQL Server, SharePoint, Office, .NET | Microsoft's monthly documents, its pages with every build, and the CVE List as the second source (`docs/research/platforms/microsoft.md`). The way in is a recorded file of a Windows machine. The part about these products was tried with written answers only | Own terms of Microsoft, MIT for .NET, CVE Terms of Use |
| Evidence of single detections | Pages of the makers: a short quote, letter by letter, with a link | Rights stay with the makers |

Not connected yet, so the answer is "unknown" there: Cisco's fixed versions for IOS, IOS XE, IOS XR and NX-OS (its interface needs a key), and rows of our own for Amazon Linux 2, Oracle Linux and Fedora, whose machines answer from the copy of their package manager.

Limits of the rows about network systems (`docs/PLATFORMS.md` 4.1a). Section 7.4c has what the ways into these devices cannot tell.

- Nothing was compared with a real device. The bounds come from what the makers write, and the tests hold the reading of it.
- A repair that leaves the version as it was does not show: an engineering hotfix of F5, a hot fix of Cisco FTD, a file for Ivanti EPMM. Such a device is called affected, or unknown. Rows can name the patch ("affected, unless this patch is in place"), and only those of Sophos, Ivanti and Synology do so.
- For IOS, IOS XE, IOS XR, NX-OS and SD-WAN no public source names repaired releases. A device that is up to date gets "unknown" for most flaws.
- Records before 2023 seldom say what an unnamed version means. For a new release of PAN-OS or Junos about half of the old flaws are "unknown", though most are long repaired.
- The names of VMware's releases come from a private site. A release that it lacks has to be typed from the maker's page. 25 of 26 builds that VMware's own CVE records name are the same there, the 26th (8.0 U3m) is typed.
- **Silence about an old branch is "unknown".** A maker stops to look at a branch when its support ends, and its record says nothing more about it. Before 2026-12-26 the rows called such a branch good. The price: for a device on a branch without support most flaws are "unknown" now. That is the truth, and the end of support is the line that matters there.
- A branch that a record forgot and that has its support is "unknown" too, when a newer one is affected.
- For CVE-2019-11539 the NVD names the whole branch 8.2 of Pulse Connect Secure. So 8.2R12.1, which has the repair by the maker's words, is called affected.
- SonicWall and Broadcom show their notices only in a browser. So the samples of these two were held against the maker's data, its CVE records and the NVD, and not against a page.

Limits of the register and the lists:

- The licences are a reading by people and programs, not legal advice. `provaforge sources check` finds a sentence that is gone, not one that was added.
- No scanner reads the lists yet. They are not signed and not in the index. Before that, the index needs a place for them, and three branches change the index at the same time.
- A fixed version in `libraries` or `server-software` is what the publisher says. None was checked against a real installation. Two lists that agree can have the same origin.
- `windows-updates` has no 23H2 of the server from its pages, and for that release no KB number with a build. For a package beside the system (Secure Boot, recovery image, servicing stack, PowerShell for machines with hotpatches) it says that it is one, and no build.
- `microsoft-flaws` repeats Microsoft's words. "Not exploited" there is no statement of ours: it is missing for 128 of the 316 flaws on CISA's list that Microsoft describes. A further step that Microsoft words in another way is not found.
- `settings-windows` and `settings-linux` are material for policy checks and no checks. PowerSTIG's last edition is of June 2026, older than the STIGs of October. For PowerShell transcripts Microsoft's baseline and the STIG ask for the opposite, and the list says so.
- `industrial` holds what six publishers wrote about controllers, building and medical devices. A product that is not in it is unknown and not safe. The same device can stand there under two names ("Modicon Controller M241", "Modicon Controllers M241"), so look through every line that comes back. About 4% of the statements have a condition in place of a version, for example a serial number, and answer "unknown". So do a bound that is coarser than the version ("up to 3.1" for 3.1.5) and a range that runs backwards in the notice. Where CISA and the maker differ, only the maker is shown.
- `known-keys` finds a key only when badkeys or House of Keys has it. A key that is not in it is unknown and not good. The 2.5 million weak keys of the Debian of 2008 are left out for their number, and 61 keys that the maker of another scanner collected by our own rule. A product name says where a key was found first. Other makers can sell the same software.
- `oracle-patches` names the update and not the versions. Oracle names some flaws again later for the same product (CVE-2023-21839 in January 2023 and in August 2026), so only the latest update counts. An alert has no month. 17 attacked flaws from 2008 to 2015 are too old for the page.
- `maker-atlassian` can name fewer versions than are affected. For CVE-2026-21589 Atlassian's interface lists the last flawed version of each line, and its CVE record says "all other versions". A version that the list does not name is unknown.
- `malicious-packages` needs a reader of every installed library. The scanner looks only for the libraries that its rows name.
- `end-of-support` is kept by volunteers. For nine Ubuntu releases its last day differs from `content/platforms.json` by up to four weeks, never with another answer today.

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
- **A finding names at most 100 places, and a target at most 50,000 over all.** It says how many it leaves out. Of a program with more than 100 different versions on one machine only the lowest 100 are judged, and nothing about it is called "not affected" then. No real machine comes near.
- **A command that takes too long ends on the target itself**, where the target has the command `timeout` (every distribution with coreutils, and BusyBox). Elsewhere the scanner ends the connection, and a process that root started goes on. After three such commands nothing more is asked, and the report says so.
- **A refused login is remembered, also over a restart.** The scanner does not try the same secret again until its file is newer or somebody forgets it with `provaset logins --forget`. A password that was right and that the device refused for another reason, for example because it was busy, waits for a person too.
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

### 7.4b Programs and libraries that no distribution packages

The scanner looks for the programs of a closed table (`internal/collect/programtable.go`) and for the libraries that rows speak about (`internal/collect/libraries.go`). Everything else on a disk stays unseen, and the report does not name what it did not look for.

**The rows have to be in the content.** `scripts/get-version-data.sh`, which the owner's console uses, makes only those about the packages of distributions. The rows about programs, libraries, Windows and devices are made by the commands in `pipeline/README.md`. Without them nobody looks for a program, and no report says that something is missing.

**What it does not find**

- **More than the search takes.** It looks at 1,500 places over all, 200 for one program and 60 in one directory, at 1,000 files of web servers, 1,000 web roots and 1,000 directories in them, 2,000 files of units, and 1,000 jars below one program. Behind each limit the report names what was left out, and nothing that belongs to it is called "not affected". An ordinary account can fill such a list on purpose. The places of packages and of the system come first, so it can make an answer unknown and not hide one of them.
- **Files that were replaced under a running program.** When the files are newer than the process, the version on the disk says nothing about what runs. The answer is unknown until the program is started again, and the note says so. An account that may not read the process of another one cannot see that, and says that it does not know. Files that were put in place with their old time (`cp -p`, an archive that keeps times, a restored backup) and moved in one piece are not noticed when the old directory is gone. When the old directory was only renamed, the running program is found there.
- **A program in a directory that nothing names.** It follows processes, units, init scripts, the usual directories and the web server. A program that is switched off and lies in `/data/tools/x` is not found, and nothing says so. In a file system without processes only the usual directories, the units and the web server are left.
- **A process of a container.** Its files are inside of the container. The report says so and asks for a scan of the container.
- **What an ordinary account is not told.** Without root the working directory of the processes of others is a secret. "java -jar start.jar" or "next-server" then leads nowhere, and the report gives the number of such processes. Home directories, `/`, `/opt` and `/usr` are never searched as a whole: a jar that runs from there is looked into, and its neighbours are not.
- **A renamed jar, and a jar in a jar in a jar.** A library of Java is known by the name of its file. The names inside of a war or of `java -jar app.jar` are read from the end of the archive. A war in an ear is named and not opened. Of a shaded jar (libraries copied into one file) nothing is known.
- **Applications whose version stands only in the database or inside of a big archive**: playSMS, Metabase (the list of files in its jar is up to 35 MB), Kestra, Liferay. JBoss, GoAnywhere, PingAM, Pentaho, JasperReports, vBulletin, REDCap, SiteGuard, rConfig and ProjectSend are not in the table either: no free copy or document that names the file with the version was found.
- **An app that lives in the database of another program**, as Questions for Confluence (CVE-2022-26138).
- **Programs that only distributions are asked about.** Grafana, PHP, Apache, Openfire, Gitea, Cacti, Salt and others have rows for the packages of a distribution. The same program from the maker's archive gets no line, or "version unknown" when it is a package of somebody else.

**What it finds and cannot decide**

- **A library that no running process has open is `potential`.** Tomcat closes the archives of an application after a while, so an application that runs can look unused. For Python and Node.js a process counts when its command line names the package. Composer never says what runs.
- **A repair that leaves the version as it was** gives "affected, unless this patch is in place": Web Help Desk, TeamCity with the patch plugin, SimpleHelp, WSO2 (the update level). Only for SimpleHelp the scanner reads whether the patch is there.
- **OFBiz** writes "18.12" into its file `VERSION`. The full number stands only in the name that the archive gives its directory. Renamed, its version is unknown. The same holds for WSO2.
- **Struts 2.3.0 to 2.3.4 and CVE-2017-5638.** The page S2-045 of Apache begins with 2.3.5, and the record of the same maker says "2.3.x before 2.3.32". The wider statement counts, so these old versions are called affected.
- **CVE-2022-47966 of ManageEngine** needs SAML to be on, or to have been on once. The scanner does not look, and calls the old version affected.
- **CVE-2020-13927 of Airflow** can stay open after the update, because an old `airflow.cfg` keeps its setting. So a newer version is unknown and never good.
- **Versions that somebody poisoned** (LiteLLM, telnyx, eslint-config-prettier, TanStack) are named as affected. The report does not say that an update is not enough and that every secret of the machine has to be changed.
- **Log4j without its `JndiLookup.class`**, a repair that many have made by hand, is called affected, "unless". Nobody looks into the jar.
- **CVE-2022-22965 of Spring** needs Java 9 or later and Tomcat for the known attack. The scanner does not look, and calls the old version affected.
- **Pre-releases of libraries** (`15.6.0-canary.58`, `1.10.11rc1`) have a form that the scheme does not read. They are unknown.
- **Flaws of Chrome on another system.** Google writes them into the same product. 1,523 records whose sentence names Android, iOS, macOS, ChromeOS or Windows and not Linux are left out. For nine other programs the records about Windows alone are left out by a typed list.
- **For most of them only the attacked flaws are known.** Of 23 programs and Tomcat the rows hold everything that the maker wrote into the CVE List. Of the other 42 programs and all 63 libraries they hold only flaws that CISA calls attacked: of WordPress four, of Jenkins four, of Log4j two. The report names each of them and says that the machine can have others.

**What was tried on the real thing.** Each was started in a container and scanned with rows from the CVE List and the typed lines: Confluence 8.5.3, TeamCity 2023.11.3, Tomcat 9.0.80, Jenkins 2.138.3 and 2.440.1, the plugins script-security 1.53 and workflow-cps 2.63 in Jenkins 2.440.1, Drupal 7.57 and 10.2.5, Joomla 4.2.7, Roundcube 1.4.3, CouchDB 3.2.1, Nexus 3.21.1, Mirth Connect 4.4.0, Solr 8.3.0, two applications in Tomcat 9.0.80 with Struts 2.5.25 and 2.5.33 (only the old one is named, as `potential`), mongo-express 0.49.0, LiteLLM 1.83.6 (running), one container with Tomcat 9.0.80, Jenkins 2.440.1, Java 17.0.9 and Struts 2.5.25 at once, as root and as an account without rights, Langflow 1.2.0 (installed, not running), Next.js 15.2.2 (running, with Vite 5.4.10 beside it), Craft CMS 4.4.14 with Yii 2.0.47 (installed by Composer below a web root that a configuration of nginx names. The web server did not run). A Confluence that this account may not read, and one in another container, were tried too.

**Only the files were looked at**, in an image or an installer of the maker, and the program did not run: PaperCut 22.0.5, Nagios XI, CentOS Web Panel, ServiceDesk Plus, PAM360, Password Manager Pro, the LiteSpeed plugin, OFBiz, Webmin, Plex, Kibana, Elasticsearch, Java 6 and 7 of Azul, GLPI, ownCloud (`version.php`), FUEL CMS, Movable Type, CyberPanel and Pi-hole (the last four in their source), WordPress (its file `version.php` of 4.9.8, 6.4.2 and 7.1.4) and three of its plugins, SugarCRM (in SuiteCRM), dotCMS 22.01, Roller 6.1.4, WSO2 API Manager 4.0.0, Flink, Spark, RocketMQ, GeoServer 2.25.1, XWiki 15.10.10, n8n 1.120.0. For Chrome, MongoDB, Wazuh, ONLYOFFICE, OMI, Artifactory, Zammad and Zabbix the form of the version was read in the package list of the maker.

**Only from documents or from knowledge of the format, never seen**: SimpleHelp, cPanel, ADSelfService Plus, Aspera Faspex, Zimbra's packages, the packages of Java by Oracle, the packages of Web Help Desk, Splunk, APISIX and Acronis, the rpm of Zabbix, the five extensions of Joomla, the Graph API app of ownCloud, WSO2 Identity Server, and the jars of Struts 1, Spring, Log4j, Shiro, XStream, ActiveMQ, Kylin, HugeGraph, ZK, PrimeFaces and RichFaces (the names follow Maven Central).

**What it costs.** Measured with written files and 208 processes on a machine with 20 such programs and libraries: 40 more commands and 360 KB more output than the 8 commands of the basic facts. 260 KB of that are the list of Composer. No file is longer than 4 MB, no search goes deeper than eight directories, and nobody searches the whole disk. Without any such program it is ten commands and 7 KB. On the real Confluence container the programs took 10 commands and 13 KB.

### 7.4c What the ways into devices cannot tell

Firewalls, gateways, switches, storage systems, VMware and other appliances. `docs/DEVICES.md` has the table for each system.

- **A library or a server inside of a system.** Log4j in ISE, httpd in a Firepower Management Center, Struts in a call manager: the records name the library, and only a notice of the maker names the system. Five flaws of this kind are typed for Cisco, two for vCenter and one for SMA 100. For Cisco the answer is "unknown", because a hot fix leaves the version as it was. `python -m provaforge.advisories silent` lists attacked flaws that a notice names and no file about a system of the same maker: 59 on 2026-12-26, nearly all about products that Provaset cannot ask. A flaw that no notice on the shelf names is silent, and nothing says so.
- **The pages of some makers do not open for a program.** The notices of Juniper, Ivanti, Check Point and Broadcom since 2024 do not, and about 100 older advisories of VMware are gone from their address. A correction that stands only there is not known. For VMware two were found (CVE-2020-3992 and CVE-2024-38812), where the first repair was not the whole one and the record still names it. There can be more.
- **Where Juniper contradicts itself**, in 28 of some 6,000 branches, the higher service release counts, and what lies between two maintenance releases is unknown.
- **The versions that a finding names as the repair are not always releases.** SonicWall gives a pattern of the affected versions, and the version behind the last one is named, for example 7.0.1-5036. The next release of the maker can have a higher number.
- **A FIPS build of NetScaler is a product of its own.** A finding about an ordinary build never names one as the update.
- **No real appliance was asked.** VMware's own simulator, `snmpd` of Net-SNMP, MiniDLNA and VyOS 1.3 ran in containers. Every other system was tried on answers that were written after the documentation of its maker or after recordings of other people. "Found" for a FortiGate means: the scanner understands the text that a FortiGate is documented to say.
- **Two places of a version were not checked**: SMA 1000 and QNAP. The object of SMA 1000 was read in the text of a search engine, that of QNAP at a third party.
- **Only the version decides.** Whether a VPN portal is switched on, or a page of the administration is open to the Internet, is not read yet. A finding says "affected" where the maker names no condition that the version does not show.
- **Repairs that leave the version as it was** cannot be seen: hotfixes of Sophos, engineering hotfixes of F5, small updates of Synology, the RPM of Ivanti EPMM. The finding stands and says "unless".
- **SonicOS 7 and 8 stay unknown.** In the only recording SNMP tells a revision and no build, and the build decides.
- **Check Point over SNMP has no Take**, and so no answer. Use the command line.
- **IOS XE before 16** tells on some models only the IOS inside of it. The version is unknown then.
- **Panorama is judged as PAN-OS.** It tells the same object, and the records name both.
- **A search of UPnP reaches only a device that listens to a question sent to it alone.** Many do not. The target can name the page.
- **The name of a retired model has to be the same text as in the list.** What real routers write was not seen. No line is no statement about the model.
- **The last day of a release** was read on the page of the maker for PAN-OS, Gaia and NetScaler 13.1 only. The others are named in `docs/DEVICES.md` section 5.
- **Flaws typed by hand.** 54 flaws of RouterOS, Sophos, Ivanti, NetScaler, VMware, SonicWall, Fortinet and Cisco have no usable record, or one that the maker has corrected in his notice only. An agent typed 65 lines about them from the pages of the makers (`pipeline/provaforge/data/device_typed.yaml`, with the words and the address). No person has compared them.
- **The console cannot ask a device yet** (`docs/PLATFORMS.md` 5.6).

### 7.4d Several of these on one machine

- **One flaw is one finding**, also when three programs on the machine have it. The finding names each place with its version and the repaired one, and takes the worst of the answers. Its first line has the version of one of them.
- **Two sources about one program can disagree.** Confluence, Tomcat and Zimbra have a list of their maker and lines from the CVE List. The worse answer counts. On a Confluence 10.2.2 four flaws are "unknown" for that reason, although the maker's own list calls the version good.
- **An old program of a maker who repairs only its newest branch** has many findings and one update. The report names the first repaired version of the newer branch and says that the installed one gets none.
- **An old version on a branch that nobody speaks about has many unknown answers**: 230 for a Confluence 8.5.3, 69 for a Zimbra 9.0.0. The report has them as one group for each program, and the JSON file each one.
- **What it costs, before and after the join** (2026-12-26, the middle of three scans on a busy computer, with the content of that day). A small Debian container with 88 packages: 10 commands and 78 KB before, 23 and 79 KB after, 6.2 and 6.9 seconds of processor time, 240 MB of memory both times, most of it for loading the content. A big one with 2,575 packages, 210 processes, Jenkins, Tomcat and Java: 266 commands and 2.1 MB before, 301 and 3.3 MB after, 15.9 and 17.0 seconds, 520 and 500 MB. 1 MB of that is the list of names at the end of `jenkins.war`. A recorded Windows Server 2022: 6 seconds and 240 MB both times, and with ten programs in the file the same.
- **The console says less than the report.** The page of a machine has one sentence, "The version data covers this system only in part" or the number of what could not be compared. Which directory was closed and of which programs only some flaws are known stands in the report of `provaset scan` and in the API (`version_check.reasons` of a machine).
- **The name of a program is a word for the scanner** (`mssql-2019`, `confluence-data-center`), and only some places of a report write the name that its maker uses.

### 7.5 What version rows from feeds cannot tell

- **They say "affected" and never "reachable".** A finding from a row has no condition, so it is `exposed` at the severity of the CVE. That is the reason to write detections.
- **Nobody reviews single rows.** A person approves the batch on a change report, or nobody does. Every such finding says which.
- **"No fix" is most of the list on an updated host.** On Debian and Ubuntu the feeds list CVEs that nobody will fix soon. They count as `exposed`, so `provaset scan` exits with 1 on nearly every host once bundles are loaded. Gate on the counts, on `affected[].fixed_version` or on `kev`, not on the exit code alone.
- **A CVE number that was taken back can still be reported.** 19,590 of 454,097 CVE records are rejected. The distributions keep some of them: the files of Ubuntu 20.04 call 388 such numbers affected, 22.04 364 and 24.04 273, those of SLES 15 SP7 224. They are not removed by a program. A number is also taken back when the same flaw has another one, so a person decides, in `content/withdrawn.yaml`. None of the 1,867 attacked flaws is rejected, and none of the rows about Windows and devices names a rejected number.
- **Some rows accuse the wrong program.** Alpine has a row for CVE-2021-28550 (Adobe Acrobat) at `tor`, SUSE has rows for CVE-2024-4577 at PHP on Linux, which only PHP on Windows has. The row stands as the publisher wrote it. The count of attacked flaws leaves such pairs out (`content/attacked.yaml`).
- **The memory of the scanner grows with what it reports, not with the rows.** With every row file that is built (10.4 million rows) a small Debian 12 needs about 250 MB and an Ubuntu server with 500 packages about 320. The 94 files about Windows, systems and programs add nothing that can be measured, because they stay packed (three runs each on 2026-12-26: 253 to 261 MB without them, 233 to 249 with them, 5.4 to 5.7 and 5.6 to 5.9 seconds of processor time). A machine with 14,000 findings needs 480, and several of them in one report add up. A recorded Windows file with 400 versions of one program, which any user of that machine can make, needs 604 MB and gives a report of 32 MB. A Linux machine with 1,490 made-up copies of one program needs 273 MB. Opening the blocks costs time: 4.8 instead of 3.1 seconds of processor time for the small one.
- **Only the releases in the bundles.** Any other release says so in `incomplete`. RHEL rows are not used for the rebuilds.
- **AlmaLinux, Rocky Linux and Alpine do not say what is open.** Their advisories and Alpine's database name what an update repairs. Of 161,120 repaired flaws in their files not one is open. A host without a finding has no fix waiting for it, and can still have flaws that Red Hat lists as open. The report says so on every such host, as it does for Amazon Linux and Tumbleweed. An advisory does not say either which of its packages a CVE is in, so every package of it gets every CVE of it, as in `dnf`.
- **Rocky Linux names the newest build for old advisories.** A host that has not been updated for a while then gets findings that an earlier update has repaired: 71 on the image of 8.6 from 2022, by the rows of Red Hat. `dnf` offers the same, and the next update ends them.
- **SUSE and openSUSE: SUSE does not speak about every flaw.** Its files name open flaws, repaired ones and those that a package never had, and the records of its updates fill gaps (`docs/SPEC.md` section 7.1). Where both are silent, nothing is called "not affected". Measured on 2026-12-26 with the files of the day before:
  - **Open flaws are listed.** After all updates 90 are left on the image of Leap 16.0, 99 on Leap 16.1, 88 on SLES 16.0 and on 16.1, 62 on SLES 15 SP7. All say that there is no update yet. Compared with the change logs on Leap 16.0, SLES 16.0 and SP7, two of these flaws are doubtful: the log of libtasn1 on Leap names CVE-2024-12133 as repaired, and CVE-2026-88822 is open only for the package `openssl`, which points to a repaired library.
  - **A new kernel has thousands of open flaws.** SUSE calls 3,200 to 3,330 flaws open in the newest kernels of SL Micro 6.0, 6.1 and 6.2. A machine with all updates gets all of them.
  - **Nothing was missed** on 13 images whose package manager or change logs could be asked. A test version of SL Micro 6.1 is the exception (below). Silent are 3 of 261 flaws on SLES 12 SP5 of 2019, and 45 of 8,690, 73 of 6,855 and 8 of 6,440 on SL Micro 6.0, 6.1 and 6.2, most of them in the kernel, grub and SQLite. The table is in `docs/PLATFORMS.md` section 5.1.
  - **"Not affected" was right wherever it was tested.** 27 flaws are called that although a later change log names their repair: 19 in curl on SLES 12, 7 in OpenSSL on SP7 and one in Kerberos. For 26 of them the installed version is older than the flaw, by curl's own list, by the CVE records of OpenSSL and by Debian. One, CVE-2019-15601, is not in curl's list.
  - **Still silent.** Of 2,602 pairs of a flaw since 2023 and one of 62 common programs 248 have no row for SLES 15 SP7, and of 19,404 flaws of the kernel 1,616. Of 17 pairs that SUSE's pages call affected, 14 are listed as open, one is repaired, and two stand in no file. Their pages say "in progress" and "won't fix".
  - **Tumbleweed has no open flaws in the data.** SUSE's file about it says "fixed in" and nothing else. The report says so on every such machine. The same holds for every release when the OVAL files could not be read at the first run.
  - **The last days are missing.** The files are made once a day. On the newest images of SL Micro 6.2 and 6.0, 24 and 29 flaws count as open that their change logs call repaired, most of them in SQLite, Kerberos and grub.
  - **Leap 15.6 has ended.** Its file is of June 2026 and will not change.
- **SLES 16 and SL Micro 6.2 borrow from Leap 16.** The packages are the same builds, so what only the records of Leap 16 name counts for them too, where SUSE says nothing about the release itself. A machine with SL Micro 6.2 calls itself SLES 16.0 and is judged by those rows.
- **A package that an older service pack of SUSE left on the machine** is judged by the rows of that service pack too, as long as there are some: 12.5, 15.5 and later. What only SLES 15 SP4 and older got is in no file. Packages of SLES 12 and the first ones of SLES 15 name no service pack. For them an older row can say "affected" and never "not affected".
- **Test versions of SUSE from before a release.** The builds of SL Micro 6.1 from 2024 have higher numbers than those of the release and count as repaired: 270 of 7,511 flaws of an old public image are wrongly "not affected".
- **AlmaLinux Kitten has no rows.** It calls itself AlmaLinux 10 and is built from CentOS Stream, so the numbers of its packages say nothing about the fixes of AlmaLinux 10. The scanner gives it the name `almalinux-kitten` and says that there is no data.
- **SUSE's live patches are not known.** A kernel that a live patch has repaired in memory counts as affected. A program from the source of a kernel does not count (`perf`, `bpftool`), as everywhere.
- **SUSE's updates for subscribers.** A fix that only the variant with long-term support has says so. The scanner does not look whether the machine has that contract. The products of SUSE beside SLES, SLES for SAP, SLED, SL Micro, SLE Micro 5.5 and openSUSE have no rows, and packages from Package Hub are built by openSUSE and count as those of another vendor.
- **Azure Linux: gaps.** Microsoft's data lacks flaws that its own change logs name as repaired: CVE-2024-20696 in libarchive for both releases, and four more for the older one. The scanner says nothing about them.
- **Azure Linux: "open in an older version".** Microsoft writes the last affected version of an open flaw, and does not always write it anew when the package moves on. When the package has a newer version by another record, the answer is `version_unknown` (1,658 pairs of CVE and package in December 2026).
- **Debian 9, 10 and 11 are answered by Extended LTS.** Its tracker agrees with the one of Debian where both speak: of 81,305 entries for Debian 12, 80,577 are the same, and the rest is newer or has no answer (2026-12-26). About packages without support it has no answer: on Debian 10 that are 32,229 entries, most of them flaws of the kernel. It does not say which of its repairs are only for customers of Freexian. On the Debian 11 image of October 2021 the scanner names 293 flaws, 158 of them with a repair.
- **Amazon Linux 2023 hears only of flaws with an update.** What Amazon has not repaired stands on a page for each CVE and in no list, and every report says that it is missing. The rows are those of the newest edition of the repository, also for a machine that is held at an older one: on the image of August 2024 `dnf` names no flaw, and Provaset names 366, the same as `dnf` after `releasever` was set to `latest` (2026-12-26). A kernel with a live patch is still called affected, because the package on disk has not changed.
- **Amazon Linux 2, Oracle Linux and Fedora answer for themselves.** Their advisories are not part of the content (section 3). In Amazon Linux 2 and in the kernels of Oracle, packages of one name have several lines of versions, and a fix in one line would clear the others. The scanner reads the copy that `dnf` or `yum` keeps on the machine. The answer is as old as that copy and as wide as the repositories that are switched on, knows no open flaw, and is missing on a machine that never loads it. The report says each of these things. A security update that names no CVE is not listed. A machine whose repositories are held at a release hears of nothing that came later, and the report says at which release it stands.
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
- **Memory.** Loading the rows of 12 releases takes about 190 MB at its peak, and those of the 29 releases of AlmaLinux, Rocky Linux, Azure Linux and SUSE about 440 MB more. The 21 files of SUSE take most of that: about 480 MB alone, measured with the engine on 2026-12-26. Scanning with the largest report above takes about 500 MB.
- **A severity is missing for some CVEs.** Titles and severities come from Red Hat, titles of the others from the CVE descriptions in Debian's tracker, and what both lack from SUSE. For the flaws of devices, programs and Windows the CVE List gives both (`python -m provaforge.cvelist texts`). Of the 5,630 flaws in the rows about devices 1,019 have none, nearly all of them from before 2022, because their records hold no score. An attacked flaw without a severity stands before every one that is not attacked.
- **Red Hat's archive is not made every day.** The newest one on 2026-12-25 was from 2026-12-20. Changes after its date are not in the rows: on that day seven CVEs with a fix in glibc, libxml2 and sqlite of RHEL 8 were missing. A fix can so be up to about ten days old before a scanner knows it. Red Hat lists the changed documents in `changes.csv`, about 300 to 600 a day, and `provaforge bundle` does not read them yet. The header of each file and every report give the date.
- **A RHEL host with packages of two minor releases.** The rows of the release that a package names decide (`el9_5` on a 9.4 host). A package that carries only `el9` and is not an update of the fix for 9.4 (`34.el9` against `30.el9_2.3`) is judged by the row of the major release. When the numbers happen to fit, nothing tells it apart.
- **"Undetermined" is an answer.** Debian and Red Hat list CVEs they have not decided about. They are reported as `version_unknown` and do not change the exit code. Ubuntu and Alpine publish no such list, so an open question there is invisible.
