# Platforms: everything else with a login or an interface

Date: 2026-12-25 (UTC). Research only: no code in any tree was changed, no system of anybody was scanned. The package lists of the images lie in `tmp/*.rpm` next to this file and can become test fixtures.

**Marks.** [M] measured here today. [D] or an address: read in the vendor's documentation or data today. [N] from the earlier notes in `(research archive) notes/`. [A] product knowledge or assumption, not checked. "CVEs" is the number of different CVE ids in a feed for a release, not the number of findings on a host.

**Agent day** means 8 hours of one building agent, with test runs and one round of review by a second agent. It does not hold waiting for people, licences, accounts or hardware. The basis is the size of the parts compared with the readers in `pipeline/provaforge/feeds` and `internal/collect`; nobody has measured it for new parts, so take it as plus or minus half.

## 1. Result in short

1. **The Linux rebuilds are nearly free.** The package lists of seven more come out right today, tried on eight official images: SLES and Photon with Provaset itself, the other six with the same `rpm` query by hand. Only the version data is missing. AlmaLinux, Rocky, SUSE, openSUSE and Azure Linux have data that a commercial product may use, about 1 agent day in all.
2. **Amazon, Oracle Linux, Fedora and Photon data have no licence that allows it.** Amazon's site terms exclude commercial and derivative use. Way out: ask the package manager on the host, which holds the customer's own copy of the advisories.
3. **The CVE List is the source for devices.** The newest 12 records of Synology, QNAP, iDRAC, Axis and MongoDB all have a machine-readable end of the range, under one green licence. One reader opens all of them.
4. **Container images are a small step.** The offline reader takes an unpacked image as it is. Missing is a registry client.
5. **The biggest gain in risk is software outside of packages**, not more operating systems (table below).
6. **Reading everything is where secrets leak.** Redis gives its password in clear text to `CONFIG GET *`, MariaDB its password hashes to whoever may list accounts. Every collector asks for named fields only.
7. **AIX, Solaris, OpenBSD**: possible, few known attacks, hard or impossible to test here. Only for a customer who has them.

## 2. What is attacked: CISA's list, 1,867 entries on 2026-12-23 [M, by words in vendor and product names, so rough]

| Class | Entries | Added in 2026 |
| --- | --- | --- |
| Apple (macOS, iOS, WebKit together) | 81 | 11 |
| Server software mostly installed outside of packages (Confluence, Jenkins, GitLab, Tomcat, ActiveMQ, Solr, ...) | 47 | 11 |
| Libraries and frameworks (Log4j, Struts, Spring, Laravel, ...) | 29 | 4 |
| Phone systems (Mitel, FreePBX, Grandstream) | 26 | 16 |
| NAS (QNAP 12, Synology 1, others 4) | 17 | 1 |
| Database services | 9 | 1 |
| Cameras and recorders | 8 | 1 |
| Print management and printers (PaperCut) | 5 | 3 |
| UPS, building, industrial | 5 | 2 |
| Solaris 2, management controllers 1 (AMI MegaRAC), containers 1, AIX 0, FreeBSD 0 | 4 | 0 |

## 3. Order and work

| Step | Contents | Agent days | Opens |
| --- | --- | --- | --- |
| **Now, quick because rpm, dpkg, apk and SSH exist** | AlmaLinux and Rocky 0.2, SUSE and openSUSE 0.6, Azure Linux 0.1, `dnf` answers on Amazon, Oracle and Fedora 0.3, BIOS and processor facts 0.3 | 1.5 | about 4,000 to 36,000 CVE ids per release |
| **Now, because it is attacked** | server software outside of packages through Bitnami's ranges 0.4, library base 1.5, Python, npm, Java, Go and .NET readers 1.3, image files and registries 0.8 | 4.0 | 8,742 ids for 251 programs, about 27,000 for libraries |
| **Next** | databases 2.4 (base 0.6, PostgreSQL, MariaDB with MySQL, Redis, MongoDB 0.3 each, SQL Server 0.4, Elasticsearch 0.2) | 2.4 | settings and managed services |
| | device base 0.8 (shared with `network.md`), reader for CVE records 0.6, Synology, QNAP 0.3 each, TrueNAS 0.4, phone systems 0.4, printers, cameras, UPS 0.6 | 3.4 | devices of all makers with good records |
| | Redfish 0.6 with Dell and HPE 0.6 | 1.2 | firmware |
| | Kubernetes 1.0, AWS 0.8 | 1.8 | machines nobody listed, package lists without a login |
| | macOS 1.2, FreeBSD 0.8 | 2.0 | 3,629 and 21,262 ids |
| **Later** | Azure and Google Cloud 1.2, Docker hosts 0.6, Oracle Database 0.6, Solaris 0.8, AIX 0.7, BusyBox and OpenWrt 0.5, OpenBSD 0.4, Arch 0.4, own rows for Oracle, Amazon, Fedora and Photon 0.6 after the licence question | 5.8 | |

Sum about 22 agent days. Steps in one row can run side by side, up to the shared parts (fact `libs`, credential kinds, device base), which come first.

**What the owner can test first on virtual machines:** Rocky Linux 9 (already target B in `docs/VM_TESTING.md`), openSUSE Leap 16.0, AlmaLinux 8, FreeBSD 15.1 (15.2 is the newest, so 15.1 without updates gives findings), TrueNAS, one machine with k3s, one with PostgreSQL, MariaDB and Redis from official images. All are free downloads.

## A. Linux with a package manager the engine already reads

What the engine does today (read in `internal/collect`, `internal/origin`, `internal/rows`):

- `osrelease.go` already knows `rocky almalinux ol amzn fedora centos sles sled opensuse*` as families. `photon`, `arch` and `azurelinux` give an empty family and still get their packages.
- `pkg_rpm.go` runs one fixed `rpm -qa --qf ...`, falls back when rpm does not know `MODULARITYLABEL`, and reads sqlite, ndb and Berkeley DB files.
- `origin.go` has vendor strings only for `rhel`, `rocky`, `almalinux`. The rule for `el9` tags holds only when the distribution is `rhel`.
- Rows exist for debian, ubuntu, rhel, alpine. Nothing else is missing: **the gap is readers in `pipeline/provaforge/bundles`, not collection.**

Measured on official images (`provaset facts` on two, the same rpm query by hand on the others) [M]:

| Image | os-release `ID` / `VERSION_ID` | rpm database | VENDOR of own packages | Release mark | Today |
| --- | --- | --- | --- | --- | --- |
| almalinux:9 | `almalinux` / `9.9` | sqlite | `AlmaLinux` | `el9_9` | list read, no rows |
| oraclelinux:9 | `ol` / `9.9` | sqlite | `Oracle America` | `0.1.el9_9`, UEK kernels | list read, no rows |
| amazonlinux:2023 | `amzn` / `2023` | sqlite | `Amazon Linux` | `amzn2023` | list read, no rows |
| fedora:45 | `fedora` / `45` | sqlite | `Fedora Project` | `fc45` | list read, no rows |
| opensuse/leap:16.0 | `opensuse-leap` / `16.0` | ndb | `SUSE LLC` and `openSUSE`, mixed | `160000.x` | list read, no rows |
| opensuse/tumbleweed | `opensuse-tumbleweed` / date | ndb | `openSUSE` | none | list read, no rows |
| SLES 15 SP7 (bci-base) | `sles` / `15.7` | ndb | `SUSE LLC` | `150400.x` | 138 packages by `provaset facts`, tag fallback works |
| photon:5.0 | `photon` / `5.0` | sqlite, **no rpm command** | `VMware, Inc.` | `ph5` | 38 packages by `provaset facts` from the database file |

Login, right and commands are those of the existing SSH path: Ed25519 key, `restrict`, account without a password, no root. Nothing new is read, nothing new must be redacted.

| System | Data that says what is fixed | Format, size | Licence sentence | Verdict | CVEs [M] | Unfixed CVEs in the feed | Agent days |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AlmaLinux 8, 9, 10 | `https://errata.almalinux.org/<n>/errata.full.json`, or `https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip` | JSON with source rpm; OSV zip 8 MB | "MIT License Copyright (c) 2023 AlmaLinux OS" (`AlmaLinux/osv-database` LICENSE) | green | 8,291 / 7,065 / 4,158 | no | 0.2 |
| Rocky 8, 9, 10 | `https://apollo.build.resf.org/api/v3/osv/`, or OSV `Rocky%20Linux/all.zip` | OSV zip 7 MB, module stream in the purl (`rpmmod`) | "BSD" (OSV source list); the distribution itself is under a 3-clause BSD text (`https://rockylinux.org/legal/licensing`) | green | 7,989 / 5,585 / 3,889 | no | in the 0.2 of Alma |
| SUSE SLES 12, 15 SPx, 16.x, SL Micro; openSUSE Leap, Tumbleweed | OSV `SUSE`, `openSUSE`. Not used: `https://ftp.suse.com/pub/projects/security/oval/<product>-affected.xml.bz2` (daily, fixed and unfixed) and `csaf-vex.tar.bz2` (597 MB), because `robots.txt` of that server says `Disallow: /` for every program (found after this page was written) | OVAL, SLES 15 is 30 MB bz2 | "The SUSE OVAL data is provided by SUSE under the Creative Commons license, with Attribution use: CC-BY-4.0" (`oval/LICENSE`) | green | OSV, fixes only: SLES 16.0 10,368, SLES 15 SP7 Basesystem module 9,274, Leap 16.0 18,501, Leap 15.6 7,669, Tumbleweed 36,053 | yes, in `-affected` and VEX | 0.6 |
| Oracle Linux 7 to 10 | `https://linux.oracle.com/security/oval/com.oracle.elsa-ol<n>.xml.bz2` | OVAL, 4 MB for ol9, all definitions are `class="patch"` | only "Copyright 2026 Oracle, Inc." in each definition, no grant found | unclear | 7,128 / 12,566 / 15,261 / 10,741 | no | 0.2 |
| Amazon Linux 2, 2023 | `repodata/updateinfo.xml.gz` of the repositories on `cdn.amazonlinux.com` (path from `mirror.list`) | XML, exact epoch, version, release | FAQ page: "downloading this site or portions of it is permitted". AWS site terms: the licence "does not include any resale or commercial use of the AWS Site or its contents; any derivative use" (`https://aws.amazon.com/terms/`) | unclear, tends to no | AL2 7,920, AL2023 12,384 | only per CVE at `explore.alas.aws.amazon.com/<CVE>.json`, no version in it | 0.1 reader, 0.3 for the local way below |
| Fedora 44, 45 | `updateinfo.xml.zst` on mirrors (`https://mirrors.kernel.org/fedora/updates/45/Everything/x86_64/`) | XML | `<rights>Copyright (C) 2026 Red Hat, Inc. and others.</rights>`; the contributor agreement page is behind a bot wall and was not read | unclear | F44 1,490, F45 1,134 in 626 and 401 security updates | no | 0.1 |
| Photon 1 to 5 | `https://packages.broadcom.com/photon/photon_oval_definitions/` | OVAL, 0.7 MB gz for 5 | none found | unclear | not counted | no | 0.2 |
| Azure Linux 2, 3 | OSV `Azure%20Linux/all.zip` | OSV, 22 MB | "MIT" (OSV source list) | green | 5,485 / 13,780 | yes, in Microsoft's VEX | 0.1 |
| Arch | `https://security.archlinux.org/issues/all.json` | JSON, one file | tracker code is MIT, no sentence about the data | unclear | 5,979, of these 84 groups open | yes | 0.4 (new package database `/var/lib/pacman/local/*/desc`, `vercmp` rules) |

Origin rules needed with the rows (part of the days above): vendor strings of the table, `ol` with `Oracle America`, `amzn` with `Amazon Linux`, SUSE with two names. SUSE needs its product, not only the version: SLES 15 SP7 is a set of modules, and LTSS fixes need a subscription. `/etc/products.d/*.prod` names them [A], the same file that zypper reads.

**A way around unclear licences for Amazon, Oracle and Fedora: read the customer's own copy.** The host has the advisory data of its own repositories. `dnf -C updateinfo --list --security --with-cve` answers from the cache of the system without a download: "This switch allows a regular user read-only access to the system cache" (`https://dnf.readthedocs.io/en/latest/command_ref.html`, option `--cacheonly`). With `--installed` it lists what is fixed already. The answer is the package manager's own and we ship no data. It is empty on a host that never refreshed its cache, so "no cache" must be reported and never be read as clean. Not tried: the test container was stopped by a safety check of the build machine. Whether an ordinary account can read the cache on AL2023, Oracle Linux 9 and Fedora (dnf5) is the first thing to check.

RHEL rows for the rebuilds: Alma and Rocky publish only fixes. "Affected, no fix yet" can come from the RHEL rows of the same major release (CC BY 4.0) with the status `potential` and a sentence that says so. A decision for the owner, because the rebuilds do not promise the same state.

## B. Other Unix systems over SSH

All use the existing SSH transport (key with `restrict`, own account, no password). Two engine facts matter: the transport quotes for a POSIX shell and starts every command through `env LC_ALL=C ... PATH=/usr/local/sbin:...` (`argv.go`). That form exists on all systems of this table; AIX and Solaris keep tools in further places (`/usr/es/bin`, `/usr/gnu/bin`) [A]. The fact `os` comes from `/etc/os-release` only. FreeBSD has that file, macOS, OpenBSD, AIX and Solaris 11.3 do not [A], so a first step `uname -s -r -v -m` is needed.

| System | Read-only commands | Right | Shows, redact | How patches are recognised | Vendor data, format | Licence | CVEs | Test without hardware | Agent days |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| FreeBSD | `freebsd-version -k -r -u` (installed kernel, running kernel, userland; the three differ after an update without a reboot) `https://man.freebsd.org/cgi/man.cgi?query=freebsd-version&sektion=1`; `pkg query -a '%n\t%v\t%o\t%R'` (name, version, origin, repository) `https://man.freebsd.org/cgi/man.cgi?query=pkg-query&sektion=8`; `jls`, `sysctl` by name; `/etc/rc.conf` through the kv reader | ordinary account [A, the manuals do not say] | jail names, `rc.conf` can hold a Wi-Fi key or tunnel secret: named keys only | patch level in the version, `15.1-RELEASE-p8`; packages by version with FreeBSD's own ordering (epoch `,1`, revision `_2`) | VuXML `https://vuxml.freebsd.org/freebsd/vuln.xml.xz`, one XML file for the base system and all ports, 1.4 MB packed | "Redistribution and use in source (VuXML) and 'compiled' forms ... with or without modification, are permitted provided that ..." (head of the file) | green, keep the notice | 21,262 in 6,992 entries; 280 of them name the base system and 208 the kernel [M] | yes: official VM image in QEMU or on the owner's hypervisor | 0.8: version ordering, reader, facts, tests |
| macOS | `sw_vers` (`--productVersion`, `--productVersionExtra`, `--buildVersion`); `system_profiler -xml SPApplicationsDataType`, `SPInstallHistoryDataType`; `plutil -convert json -o - <Info.plist>`; `/opt/homebrew/Cellar` listing | ordinary account for the version. "Remote Login" must be on, with "Allow access for: Only these users" `https://support.apple.com/guide/mac-help/allow-a-remote-computer-to-access-your-mac-mchlp1066/mac`. Do not switch on "Allow full disk access for remote users". | serial number and hardware id (leave `SPHardwareDataType` out), user names in paths of applications in home folders | version plus build plus the letter of a background improvement: Apple can take one back, and it is there only when started from the built-in disk (`https://support.apple.com/en-us/102657`) | Apple's pages from `https://support.apple.com/en-us/100100`; CSAF per advisory since September 2026 [N]; SOFA `https://sofa.macadmins.io/v2/macos_data_feed.json`, JSON with version, build, CVE ids | SOFA is Apache-2.0, the facts are Apple's; Apple's site terms allow personal use only [N] | unclear: take the ids and fixed versions from the CVE records, compare with SOFA | 3,629 over six releases; macOS 26 alone 1,367 [M] | not on Linux. GitHub runners `macos-15`, `macos-26`; EC2 Mac, at least 24 hours per host (`https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-mac-instances.html`); a Mac of the owner | 1.2, applications included. An agent that calls home fits laptops better than SSH |
| OpenBSD | `uname -r`, `sysctl -n kern.version`, `syspatch -l` ("List installed patches"), `/var/syspatch/*` (`https://man.openbsd.org/syspatch.8`), `pkg_info -q` | ordinary account for the listing [A] | nothing special | numbered errata per release: 7.9 has 001 to 077 today | `https://www.openbsd.org/errata79.html`, HTML, only a part has CVE ids; ports have no feed | none on the page | unclear (facts only) | small, not counted | yes: official image in QEMU | 0.4 for the base system. Ports: end-of-release check only |
| Solaris 11.4 | `pkg info entire`, `pkg list -H`, and the metadata package: `pkg contents -rHo value -a name=info.cve solaris-11-cpu@latest`, `pkg search -l CVE-...` (local disk) | ordinary account [A] | repository URIs can hold a login: drop them | the SRU number in the version of `entire`; Oracle ships fixed CVE ids per package in `pkg:/support/critical-patch-update/solaris-11-cpu`, which is not installed by default (`https://docs.oracle.com/en/operating-systems/solaris/oracle-solaris/11.4/compliance-guide/managing-cve-updates-command-line.html`) | the same package on the host, plus the third party bulletins `https://www.oracle.com/security-alerts/` (HTML) | none seen that allows it | ask the host, ship no Oracle data: green for that way | not counted | Common Build Environment 11.4.90 is a free download (`https://www.oracle.com/solaris/solaris11/downloads/solaris-downloads.html`), x86, in QEMU; licence for use in product tests not read | 0.8 |
| AIX 7.2, 7.3, VIOS | `oslevel -s`, `lslpp -Lcq`, `emgr -lv3` | `lslpp` ordinary account; IBM's page writes `sudo emgr -lv3` (`https://esupport.ibm.com/customercare/flrt/vc`), so interim fixes need one sudo rule | host name in `emgr` | fileset versions against a range, minus the CVEs of installed interim fixes | `https://esupport.ibm.com/customercare/flrt/doc?page=aparCSV`: one CSV with product, versions, `filesets` as `name:from-to`, APARs, CVE, CVSS, reboot. 1,234 security lines today | only "Terms of use" of the site | unclear, one letter to IBM settles it | 1,633 AIX, 425 VIOS [M] | no: needs POWER. IBM Cloud Power Virtual Server or a customer | 0.7, plus rented hardware |
| Embedded Linux, BusyBox | `/etc/os-release`, `/etc/openwrt_release`, `/proc/version`, `/lib/apk/db/installed`, `/usr/lib/opkg/status`, `busybox` (first line of its help text has the version) | whatever the maker allows, often only root | `/etc/config/*` holds Wi-Fi and VPN keys: never read it as a whole | OpenWrt has a package list; most devices have only a firmware version | OpenWrt advisories (not opened today); else CVE records of the maker | - | unclear | small | yes: OpenWrt x86 image | 0.5. The transport must learn that `env`, `stat -c`, `readlink -f` can be missing |

Order: FreeBSD first (green data, testable today, also the base of OPNsense, pfSense and TrueNAS CORE), then macOS. AIX and Solaris only with a customer who has them.

## C. Databases as services with a read-only login

Two ways reach a database. **Through the host** (SSH, package list, configuration files) the version is known today for packages, and PostgreSQL, MariaDB and Redis from the distributions have rows. **Through the service** it is also reached when nobody may log in to the host, when it is a managed cloud service or when it was not installed as a package. The second way needs one small client per wire protocol.

Minimal rights below were tried on PostgreSQL 17.12, MariaDB 12.3.4 and Redis 8.12.2 in containers [M]. The others are from documentation.

| Service | Login without a stored password | Smallest right | Queries | Must never be read or stored |
| --- | --- | --- | --- | --- |
| PostgreSQL | client certificate: "No password prompt will be sent to the client" (`https://www.postgresql.org/docs/current/auth-cert.html`); Kerberos; `peer` over the existing SSH login | plain `LOGIN` role: version, 359 settings, extensions, role names. `GRANT pg_read_all_settings`: 21 more settings, among them `hba_file`. Rules of `pg_hba.conf`: `GRANT SELECT ON pg_hba_file_rules` and `GRANT EXECUTE ON FUNCTION pg_hba_file_rules()`, for superusers only by default. Not `pg_monitor`: it also reads other sessions' queries | `SHOW server_version_num`; `SELECT name,setting,source FROM pg_settings WHERE name = ANY(...)`; `pg_extension`; `rolname,rolsuper,rolcanlogin FROM pg_roles`; `pg_hba_file_rules` | `primary_conninfo`, `ssl_passphrase_command`, `archive_command`, `restore_command` can hold secrets and are visible with the role. Ask by name, never `SELECT *`. Never `pg_authid`, `pg_stat_activity` |
| MariaDB | `REQUIRE X509`, `unix_socket` over SSH, GSSAPI plugin | user without any grant: version, all 696 global variables, plugin list. Accounts need `SELECT` on `mysql.global_priv` | `SELECT @@version, @@version_comment, @@version_compile_os`; `information_schema.global_variables WHERE variable_name IN (...)`; `information_schema.plugins` | `mysql.global_priv` holds `authentication_string`: only `user, host, JSON_VALUE(priv,'$.plugin')` |
| MySQL | client certificate, Kerberos or LDAP plugin in the Enterprise edition [A] | as MariaDB [A, dev.mysql.com refuses automated readers, not tried] | the same, plus `mysql.component` | `mysql.user.authentication_string` |
| SQL Server | Kerberos with a domain account or gMSA; an Entra token | none for the version: "All users can query the server properties" (`https://learn.microsoft.com/en-us/sql/t-sql/functions/serverproperty-transact-sql`). `sys.configurations` needs `public`. For server state the fixed role `##MS_ServerSecurityStateReader##` (2022 and later), smaller than `##MS_ServerStateReader##` | `SERVERPROPERTY('ProductVersion')`, `'ProductUpdateLevel'`, `'ProductUpdateReference'` (the KB number), `'Edition'`; `SELECT name,value_in_use FROM sys.configurations` | `sys.sql_logins.password_hash`, linked server logins |
| Oracle Database | external password store, Kerberos, certificate (`.../dbseg/configuring-authentication.html`) | `CREATE SESSION` and `SELECT` on `SYS.DBA_REGISTRY_SQLPATCH`, `SYS.PRODUCT_COMPONENT_VERSION`, single `V_$PARAMETER` view. Not `SELECT_CATALOG_ROLE` | `SELECT patch_id, action, status, description FROM dba_registry_sqlpatch`: "information about the SQL patches that have been installed in the database" (`.../19/refrn/DBA_REGISTRY_SQLPATCH.html`). Binary patches need `opatch lspatches` on the host | `DBA_USERS.PASSWORD`, `V$SQL` |
| MongoDB | X.509: "clients can use X.509 certificates instead of usernames and passwords" (`https://www.mongodb.com/docs/manual/core/security-x.509.md`) | `clusterMonitor` ("read-only access to monitoring tools"), it contains `getCmdLineOpts`, `getParameter`, `hostInfo`. Better a role of our own with only these | `buildInfo` (version, modules, OpenSSL), `getCmdLineOpts`, `getParameter` by name | `getCmdLineOpts` shows the command line: redact `keyFile`, LDAP bind data |
| Redis, Valkey | ACL user, TLS client certificate | `ACL SETUSER scan on resetchannels resetkeys -@all +ping +info +config\|get +module\|list +acl\|list`. Tried: `GET` and `CONFIG SET` answer `NOPERM` | `INFO server`, `CONFIG GET protected-mode bind tls-port ...`, `MODULE LIST` | **`CONFIG GET *` returns `requirepass`, `masterauth`, `tls-key-file-pass` in clear text** (tried with two canary values). Only named parameters. `ACL LIST` shows password hashes: keep user and rules, drop `#...` |
| Elasticsearch, OpenSearch | API key with an end date, client certificate | cluster privilege `monitor` | `GET /`, `GET _nodes/plugins`, `GET _cluster/settings?filter_path=...`, `GET _license` | settings of watcher and mail accounts |

What says "fixed":

| Service | Data | Format | Licence | CVEs |
| --- | --- | --- | --- | --- |
| PostgreSQL, MariaDB, MongoDB, Redis, Valkey, Elasticsearch, and 245 more components | OSV `Bitnami/all.zip` (source `https://github.com/bitnami/vulndb`) | OSV with upstream version ranges, newest record today | "Apache License Version 2.0" (`LICENSE.md`), green | 8,742 in 251 components: postgresql 138, mariadb 137, mongodb 173, redis 50, valkey 50, elasticsearch 100, tomcat 147, jenkins 143, gitlab 1,275, keycloak 70, grafana 149 [M] |
| MySQL, Oracle Database | Oracle's Critical Patch Update as CSAF [N], and the CVE records | CSAF | none that allows it, 403 on Oracle's terms page [N] | CVE records are green (CVE terms of use). Not in Bitnami's data (0) |
| SQL Server | Microsoft CSAF or update guide | CSAF | unclear, same question as Windows | - |

This table also serves the `product` rows of the engine for software outside of packages (section I): the same file, the same reader.

Test: all but Oracle and SQL Server run as official containers with nothing else. SQL Server Developer and Oracle Database Free exist as containers, each above 1 GB [A]. Work: a common base (credential kinds, target form `postgres://host:port`, TLS policy, allowlist of statements in code) 0.6, then PostgreSQL, MariaDB with MySQL, Redis and MongoDB 0.3 each with redaction tests, SQL Server 0.4, Elasticsearch 0.2 (plain HTTPS), Oracle 0.6. Go drivers, licence files opened today: `jackc/pgx` MIT, `go-sql-driver/mysql` MPL-2.0, `microsoft/go-mssqldb` BSD style, `sijms/go-ora` MIT, `mongo-go-driver` Apache-2.0.

One rule for all: the session is opened read-only (`default_transaction_read_only=on`), one connection, statement limit of 5 seconds, no query touches a customer's table.

## D. NAS systems

| System | Login without a stored password | Smallest right | Interface, fields | Redact | Data that says what is fixed | Test | Agent days |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Synology DSM | SNMPv3 read-only user (a passphrase, but one that opens nothing else). SSH: only members of `administrators` may sign in [A, the help page is a script and was not readable], so SSH is not a small right | SNMP view of the OID tree 6574 | SNMP `1.3.6.1.4.1.6574.1.5.3` "OS version", `.5.1` model, `.5.4` update available ("Synology DiskStation MIB Guide", `https://global.download.synology.com/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/Synology_DiskStation_MIB_Guide.pdf`). With SSH: `/etc.defaults/VERSION` [A] | `.5.2` is the serial number: not asked | CVE records of the CNA `synology`: `"lessThan": "7.3.2-86009-4"` per branch (CVE-2026-13639). Site terms: material is "the proprietary property of Synology" | not without a device. Recorded SNMP answers | 0.3 |
| QNAP QTS, QuTS hero | SNMPv3; SSH only for administrators [A] | SNMP view | SNMP: version. SSH: `/etc/config/uLinux.conf` [A] | serial, share names | CVE records of the CNA `qnap`: `"lessThan": "5.2.7.3297 build 20251024"`, `versionType: custom` (CVE-2025-62847). Needs a rule for "build" | no | 0.3 |
| TrueNAS SCALE, CORE | API key bound to a user, revocable and with an end date. TrueNAS revokes a key that is sent over plain HTTP (`https://www.truenas.com/docs/scale/25.10/scaletutorials/toptoolbar/managingapikeys/`) | role `READONLY_ADMIN` (`https://api.truenas.com/v25.10/`) | JSON-RPC over WebSocket: `system.version` (a string with the full name), `system.info`, `app.query` | the read-only role also reads user lists: call only the named methods | `https://security.truenas.com/`, HTML, a CVE or version search, no file found. SCALE is Debian and CORE is FreeBSD: packages say more, with rows only when the build is Debian's own | yes: free installer in a VM | 0.4 |

NVD entries today: DSM 133, QTS 320, `truenas` 0 under that name [M].

## E. Containers, registries, Kubernetes

| Target | Login | Smallest right | Read-only calls | Never read | Test | Agent days |
| --- | --- | --- | --- | --- | --- | --- |
| Image in a registry | short-lived token of the registry; ECR through the role of section F (`AmazonEC2ContainerRegistryPullOnly`), GAR and ACR alike | pull | `GET /v2/<name>/manifests/<reference>`, `GET /v2/<name>/blobs/<digest>`, `GET /v2/_catalog`, `GET /v2/<name>/tags/list` (`https://distribution.github.io/distribution/spec/api/`). Unpack layers with the whiteout rules of the OCI image specification, then the existing `rootfs:` reader | `Env` of the image configuration can hold secrets: names only | yes, all | 0.8 |
| Image as a file (`docker save`, OCI layout) | none | - | the same reader | - | yes | in the 0.8 above |
| Containers of a Docker or Podman host | "The docker group grants root-level privileges to the user" (`https://docs.docker.com/engine/install/linux-postinstall/`). So no socket for the account | none that is small. Rootless Podman of one user, or an agent that runs as root and has only `list`, `inspect`, `export` in its code | `GET /containers/json`, `GET /images/json`, `GET /version` | `Env`, labels, mounts with secrets | yes | 0.6 with an agent, else only the engine version |
| Kubernetes cluster | bound service account token (the kubelet and `TokenRequest` give time-bound tokens), OIDC, client certificate, or a pod in the cluster that calls home | an own ClusterRole, only `get` and `list` on `nodes`, `pods`, `namespaces` and the workload kinds, and `/version`. Not the built-in `view`: it "allows read-only access to see most objects in a namespace", ConfigMaps among them [A], and none of the cluster-wide nodes [A] (`https://kubernetes.io/docs/reference/access-authn-authz/rbac/`) | `GET /version`; `GET /api/v1/nodes` with `status.nodeInfo`: `kubeletVersion`, `kernelVersion`, `osImage`, `containerRuntimeVersion`; `GET /api/v1/pods`: images with digest | pod `env` values, annotations with whole manifests | yes: kind, k3s or minikube on the owner's VM. No room for it here today | 1.0: cluster version and nodes 0.4, images of all pods through the registry reader 0.6 |

Measured: an unpacked Alpine image scanned with today's binary as `rootfs:` gave the release and 15 packages in 0.08 s [M]. **The whole image scanner is a registry client and an unpacker in front of code that exists.** Library: `google/go-containerregistry`, Apache-2.0.

Data: distribution rows for the packages in images (exists), section I for language libraries. Kubernetes itself: `https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json`, 102 entries [M], versions only in prose, so use the CVE records of the CNA `kubernetes`. Chainguard and Wolfi images need a paid licence ("CC-BY-NC-ND 4.0 / Chainguard License for Commercial Scanners", OSV source list): recognise them and say "no data".

One image runs on many hosts. Findings belong to the digest and list the places where it runs, or the console fills with copies.

## F. Cloud accounts

Purpose for now: find every machine and image, and read the package list without a login on the machine. Judging cloud settings is a product of its own and not in this plan.

| | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Login without a secret | role with an external ID (`https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html`); from a data centre "IAM Roles Anywhere" with X.509 certificates | federated identity, "access Microsoft Entra protected resources without managing secrets" (`https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation`) | workload identity federation in place of service account keys |
| Smallest right | own policy: `ec2:DescribeInstances`, `DescribeImages`, `DescribeRegions`, `ssm:DescribeInstanceInformation`, `ssm:ListInventoryEntries`, `ecr:DescribeRepositories` and pull. Not `SecurityAudit`: it is made for whole-account audits and is at version 96 | `Reader` ("View all resources, but does not allow you to make any changes") on chosen subscriptions | `roles/cloudasset.viewer`, `roles/osconfig.inventoryViewer`, `roles/compute.viewer` |
| Finds machines | `DescribeInstances`: address, image id, platform, tags | Resource Graph: `resources`, `patchassessmentresources` | Cloud Asset Inventory |
| **Package list without a login** | Systems Manager Inventory, type `AWS:Application`: name, version, `Release`, epoch, package id (`https://docs.aws.amazon.com/systems-manager/latest/userguide/inventory-schema.html`). "Inventory only collects metadata" | Azure Update Manager: missing patches per machine (`.../patchAssessmentResults/latest/softwarePatches`), not the full list | VM Manager: "audit attributes such as kernel version, installed packages" (`https://docs.cloud.google.com/compute/vm-manager/docs/os-inventory/os-inventory-management`) |
| Redact | user data, tags with personal names, account ids in shared reports | the same | metadata keys such as `startup-script` and `ssh-keys`: do not request |
| Data for CVEs | the rows of the operating systems. Bulletins of the provider are prose | same | same |
| Test | free account of the owner, one small instance | same | same |
| Agent days | 0.8: inventory into machines 0.4, SSM packages into the fact `pkg` 0.4 | 0.6 | 0.6 |

What the package list lacks: the source rpm, the vendor and the running kernel. The answer is then weaker and must say "from the inventory of the provider, age ...". The metadata services stay blocked for the console as today (`docs/CONSOLE.md` section 5): a role of the instance would need an exception that the owner sets.

## G. Management controllers and firmware of servers

| Way | Login, right | Calls | Shows, redact | Data | Test | Agent days |
| --- | --- | --- | --- | --- | --- | --- |
| **From the running Linux, over today's SSH** | the existing account, no new right: the kernel sets mode 0444 on `/sys/class/dmi/id/{sys_vendor,product_name,bios_vendor,bios_version,bios_date}` and 0400 on the serial numbers (`drivers/firmware/dmi-id.c`, `https://raw.githubusercontent.com/torvalds/linux/master/drivers/firmware/dmi-id.c`) | read five files; also `/sys/devices/system/cpu/vulnerabilities/*` ("Not affected", "Vulnerable", "Mitigation: ...") and `microcode` in `/proc/cpuinfo` | no serial number is readable, nothing to redact | BIOS: CVE records of the CNA `dell` name the server model: `"product": "PowerEdge R770" ... "lessThan": "1.2.6"` (CVE-2025-26482). NVD finds 88 entries for "PowerEdge BIOS" [M] | the CPU files in any VM, model and BIOS only on real servers | **0.3**, plus vendor mapping below |
| Redfish (iDRAC, iLO, XCC, Supermicro, OpenBMC) | a controller account with the standard role `ReadOnly`. All reads below ask only for the privilege `Login`, the service root for `NoAuth` (`https://redfish.dmtf.org/registries/Redfish_1.5.0_PrivilegeRegistry.json`). Session token `X-Auth-Token` in place of sending the password with every call. A stored password remains unless the controller is joined to a directory [A] | `GET /redfish/v1/`, `/Managers/<id>` `FirmwareVersion`, `/Systems/<id>` `BiosVersion`, `/UpdateService/FirmwareInventory/<id>` `Version`, `LowestSupportedVersion`, `ReleaseDate` (`https://redfish.dmtf.org/schemas/v1/SoftwareInventory.v1_10_2.yaml`) | serial numbers, MAC addresses; never `AccountService`, `SessionService` lists, log entries | iDRAC: `"lessThan": "7.00.00.181"` per server generation (CVE-2025-22397), 12 of 12 newest iDRAC records have a structured end [M]. NVD: iDRAC9 21, iLO 5 9, iLO 6 3 [M] | DMTF Redfish-Mockup-Server (BSD-3-Clause) with a mockup folder, `sushy-tools` 2.2.0. No real controller | 0.6, plus 0.3 per vendor for names and version rules |
| IPMI 2.0 | **do not log in with it.** The protocol "allows remote attackers to obtain password hashes" (CVE record CVE-2013-4786), and a read needs the same password as Redfish | - | - | report an open UDP 623 as a finding of its own (discovery) | - | 0 |

A session is opened with a POST and must be deleted at the end: "Management Controllers have a low limit of simultaneous connections" (`https://servermanagementportal.ext.hpe.com/docs/concepts/redfishauthentication`). Dell's and HPE's advisory pages refused our client (403, broken connection), so the CVE records are the source, not their sites.

## H. Printers, cameras, phones, UPS, building technology

Most have no login that is worth storing. What a read-only access gives is maker, model and firmware version. The answer then comes from the CVE records.

| Class | Interface and fields | Login, smallest right | Redact | Test |
| --- | --- | --- | --- | --- |
| Printers | IPP `Get-Printer-Attributes` (RFC 8011, 4.2.5) with `printer-firmware-name`, `printer-firmware-string-version`, `printer-firmware-patches` (`https://www.iana.org/assignments/ipp-registrations/ipp-registrations.xhtml`); SNMP Printer MIB (RFC 3805) and Entity MIB `entPhysicalFirmwareRev`, `entPhysicalSoftwareRev` (RFC 6933) | IPP mostly none; SNMPv3 with `authPriv` and a view on these branches | `prtGeneralSerialNumber`, contact and location (often a person's name), job lists: never ask | CUPS and `ippeveprinter` in a container [A] |
| Cameras | ONVIF `GetDeviceInformation`: `Manufacturer`, `Model`, `FirmwareVersion`, `SerialNumber` (`https://www.onvif.org/ver10/device/wsdl/devicemgmt.wsdl`). Axis: `POST /axis-cgi/basicdeviceinfo.cgi`, method `getProperties` with `Brand`, `ProdNbr`, `Version` (`https://developer.axis.com/vapix/network-video/basic-device-information/`) | an ONVIF account of the level "User"; ask for the three fields by name | serial number. Never a stream or a snapshot: it shows people | a mock with recorded answers |
| UPS | UPS MIB (RFC 1628): `upsIdentManufacturer`, `upsIdentModel`, `upsIdentUPSSoftwareVersion`, `upsIdentAgentSoftwareVersion`; `upsc` of Network UPS Tools, "Lightweight read-only NUT client" (`https://networkupstools.org/docs/man/upsc.html`) | SNMPv3 read-only | location, contact | `snmpd` with a recorded table; NUT `dummy-ups` [A] |
| Phones and phone systems | the system is a server: FreePBX is Linux with SSH and gets a product row, Mitel and Grandstream through their web interface [A]. The single phone: one web page or the inventory of the call manager | existing SSH account | extension, user name, call lists | FreePBX in a VM [A] |
| Building technology, control systems | the controller's own server (Windows, Linux) with a login. Controllers themselves: no login and no active question before the owner of the plant agrees | - | - | no |

Data. The newest 12 NVD entries per product, read as CVE records [M]:

| Product | Entries | With a machine-readable end of the range | Example |
| --- | --- | --- | --- |
| Synology DSM | 133 | 12 of 12 | `7.3.2-86009-4` |
| QNAP QTS | 320 | 12 of 12 | `5.2.9.3492 build 20260507` |
| Dell iDRAC9 | 21 | 12 of 12 | `7.00.00.181` |
| Axis OS | 36 | 12 of 12 | `12.10.36` |
| MongoDB | 199 | 12 of 12 | `9.0.7` |
| IBM AIX | 992 | 1 of 12 | the FLRT list is needed |
| Redis | 46 | 0 of 12 | Bitnami's ranges are needed |

**So one reader, "CVE record to product row", serves NAS, controllers, cameras, printers and network devices.** Licence: MITRE grants "a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of ... sublicense, and distribute" the records (CVE terms of use): green. End of support: `https://endoflife.date/api/v1/products/`, 490 products, MIT licence, green. It has FreeBSD, AIX, Solaris, macOS, Photon, OpenWrt, OPNsense, TrueNAS, ESXi. It does not have Synology, QNAP, iDRAC or iLO.

Work: common part (SNMPv3 client, IPP, ONVIF, fact `device`) 0.8, the CVE record reader 0.6, each maker after that 0.2. The base for devices is also in `network.md` of this folder: count it once.

## I. Software outside of packages and language libraries

Two different things:

1. **Servers that were unpacked, compiled or installed from the maker** (Tomcat, Jenkins, Elasticsearch, Grafana, a hand-built nginx). The engine knows three product names today (`nginx`, `openssh`, `httpd`), and `instances` already finds 16 servers wherever they run. Ranges for 251 of them: OSV `Bitnami` (green). They are upstream ranges and must never be used on a distribution package.
2. **Libraries inside applications.** Data: OSV per ecosystem.

| Ecosystem | What to read on the target | Name and version from | CVEs in OSV [M] | Licence of the records |
| --- | --- | --- | --- | --- |
| npm | `node_modules/.package-lock.json`, the "hidden lockfile" (`https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json`), else each `package.json` | JSON | 6,942 | GitHub Advisory Database, CC-BY 4.0 |
| PyPI | `*.dist-info/METADATA`, `*.egg-info` (`https://packaging.python.org/en/latest/specifications/recording-installed-packages/`) | headers | 7,029 | CC-BY 4.0 |
| Maven | `META-INF/maven/<group>/<artifact>/pom.properties` in JAR, WAR, EAR and nested JARs (`https://maven.apache.org/shared/maven-archiver/index.html`) | the archive has to be read | 7,198 | CC-BY 4.0 |
| Go | build information in the binary (`https://pkg.go.dev/debug/buildinfo`, in the standard library) | a part of the binary has to be read | 5,052 | Go database, CC-BY 4.0 |
| NuGet | `<app>.deps.json` (`https://learn.microsoft.com/en-us/dotnet/core/dependency-loading/default-probing`) | JSON | 1,166 | CC-BY 4.0 |
| Packagist, RubyGems, crates.io | `vendor/composer/installed.json`, `*.gemspec` names, Rust only with embedded data | JSON, names | 5,997, 1,129, 1,283 | CC-BY 4.0, CC0 for RustSec |

Licence sentence: "GitHub Advisory Database CC-BY 4.0", "PyPI Advisory Database CC-BY 4.0", "Go Vulnerability Database CC-BY 4.0", "Bitnami Vulnerability Database Apache 2.0" (`https://google.github.io/osv.dev/data/`): green with attribution. Bulk files at `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`, fetched by us and never by the scanner.

An extra without more work: OSV also lists known malicious packages, 226,079 names for npm and 12,282 for PyPI, Apache 2.0. "This installed package is malware" is a stronger finding than any CVE.

Measured: one `find -xdev` for all these names over 1.05 million files took 2.5 s with a warm cache, and found 832 Python packages, 450 JARs and 4 npm trees [M]. So the walk is cheap and the number of files to read is the cost: over SSH each file is one command today.

What the engine needs:

| Part | Today | Needed |
| --- | --- | --- |
| Fact | `pkg` is a map with one version per name | a list `libs`: ecosystem, name, version, path. The same library occurs in ten versions |
| Rows | distribution, release, package | a bundle per ecosystem without a release, ranges with several start and end points |
| Comparison | deb, rpm, apk, generic | SemVer (npm, Go, NuGet, crates), PEP 440, Maven's "Version Order Specification" (`https://maven.apache.org/pom.html`), RubyGems |
| Reading | 1 MB per file, one command per file | one fixed batch command for many small files; a ranged read for JAR directories and Go binaries, with a cap |
| Double findings | - | a library that belongs to a distribution package (`/usr/lib/python3/dist-packages`) is judged by the distribution only. Without this rule every Debian host shows false findings for backported fixes |
| Verdict | `exposed` for a row | a library in a folder is not a running one: status `potential` until a process has it open |

Embedding SCALIBR, Syft, Grype or Trivy is out under the rule "no code of other scanners", so the readers are our own.

Work: base (fact, comparators, bundle, rule for double findings) 1.5, readers Python 0.2, npm 0.2, Java 0.4, Go 0.3, .NET 0.2, servers through Bitnami's ranges 0.4.

## J. How to log in without storing a password: one ladder for all

1. Nothing at all: ask the system through what it already has (package manager cache, provider inventory, `dmi`).
2. A certificate or key that the console makes, with its own scope: SSH key with `restrict`, client certificate for PostgreSQL, MariaDB, MongoDB, Redis, Elasticsearch, Kubernetes.
3. A federated, short-lived token: cloud roles, Kubernetes service account token, registry token.
4. Kerberos of the customer's domain: SQL Server, Oracle, PostgreSQL, MariaDB.
5. An API key that can be revoked, ends on a date and has a read-only role: TrueNAS, Elasticsearch.
6. An agent that calls home: laptops with macOS, Docker hosts, networks that the console cannot reach.
7. A read-only password that opens nothing else: SNMPv3, controllers, ONVIF. Stored like the keys today, one per device group.

New credential kinds in the console: client certificate with key, API token, SNMPv3 user, cloud role, database user. All five fit the envelope encryption of `docs/CONSOLE.md` section 5. Every kind needs the same "approve the identity first" step as SSH host keys, here for the TLS certificate.

## K. Decisions for the owner

1. May the RHEL rows (CC BY 4.0) answer "affected, no fix yet" for AlmaLinux and Rocky, marked as `potential`?
2. Letters to Amazon (updateinfo of AL2, AL2023), Oracle (OVAL), IBM (FLRT list) and Broadcom (Photon): may a paid product redistribute versions and CVE ids taken from the data? Until then only the answer of the host itself.
3. May the findings on libraries be `potential` until a process uses them? The alternative is many more findings.
4. Docker hosts: an agent with root rights, or no container list there.
5. A Mac, GitHub's macOS runners or an EC2 Mac (at least 24 hours per host) for macOS.
6. Test accounts at AWS, Azure and Google, each with one small machine and the read-only role of section F.
7. One real server with iDRAC or iLO, one NAS, one printer and one camera, or a person who records the answers once.
8. Whether AIX and Solaris are wanted at all.

## L. Not verified

- Whether an ordinary account can read the `dnf` cache on Amazon Linux 2023, Oracle Linux 9 and Fedora 45. The documentation says it can. The test did not run: a safety check of the build machine refused the command.
- The rows of the new distributions were counted and not compared with real hosts. Nothing was built.
- Rights of an ordinary account on FreeBSD, OpenBSD, Solaris and AIX. The manuals are silent, no such system was started.
- MySQL (`dev.mysql.com` refuses automated readers), IBM's command pages, Dell, HPE and part of Oracle's site (403 or a broken connection). No way around was tried.
- MongoDB, SQL Server, Oracle Database, Elasticsearch: documentation only.
- Redfish, SNMP, IPP, ONVIF: standards only, no device and no simulator was asked.
- Kubernetes and the clouds: documentation only. The minimal policies of section F were not tried.
- ONVIF puts `GetDeviceInformation` into an access class that the level "User" may call [A]; makers differ.
- Rocky: OSV says "BSD". The BSD text on Rocky's licensing page is about the distribution, a sentence about the errata data itself was not found.
- The CISA counts rest on words in names and mix versions of a class.
- Memory and speed of the engine with library rows (npm alone has about 8,000 real records).
