# Batch 2: research on 48 CVEs

Written on 2026-12-25 by four research agents, before any detection exists. The dossiers are in `content/dossiers/<ID>/`. **No person has reviewed anything.** T3 means a condition can show "exposed", T2 means version only, "none" means that the feed rows already give the same answer or that a fact is missing.

## Redis, Grafana, Samba, Postfix, Exim, Docker, nginx, ProFTPD, Airflow, BIND and MongoDB

All 14 dossiers (research.md, rows.json, states.yaml) are written and committed on det-2 as 587de5766b757aadba2a0f16a5bb1e531106aabe. Only my 14 directories are in the commit, nothing was pushed. No person has reviewed anything.

Recommendation: seven T3, three T2, four with no check of our own yet.
- T3: CVE-2025-49844, CVE-2017-7494, CVE-2021-44142, CVE-2023-51764, CVE-2024-41110, CVE-2026-27654, CVE-2025-14847.
- T2: CVE-2025-4123, CVE-2021-39226, CVE-2015-3306.
- None until a missing fact exists: CVE-2023-42115 (exim), CVE-2020-8625 (named), CVE-2020-13927 and CVE-2020-11978 (pydist).

What the next steps need to know:
1. **One engine change comes first: several version ranges for one package.** Today the first row for a package decides and a second range is silently ignored. I tested this: MongoDB 8.0.16, which is affected, got not_affected. It blocks MongoDB (six fixed branches) and gives wrong answers for Grafana (seven), Redis from packages.redis.io (five) and moby-engine. rows.json holds "exact_ranges" for that day, and "wide_rows" that work now but call fixed older branches exposed.
2. **Two common packages are in no feed.** An affected mongodb-org-server gives no finding at all today (evaluated). docker-ce is missing from every feed too; for it one range is exact.
3. **Postfix: the feeds call a package fixed that is still exposed.** The update only adds a setting, and it is off by default. Ubuntu 24.04 and RHEL 10 are in no feed for this CVE and have the same unsafe default.
4. **Redis on Ubuntu 20.04 and 22.04:** the updated redis package still uses the Lua library of the system, whose fix is only in Ubuntu Pro. Ubuntu's own note confirms the linking. Debian 11 looks the same, but that is my inference.
5. **Three CVE records are not usable for rows:** Grafana CVE-2025-4123 (ranges upside down), Moby (26.1.14 where Docker says 26.1.4), and the Grafana fix is spelled three ways (11.6.1+security-01, 11.6.1-01 in deb, 11.6.1^security_01-1 in rpm).
6. **"Not exposed" has to wait for the "instances" fact.** Offline, a second unit with its own file was not noticed for MongoDB, Docker and Samba. On Debian the running Redis program is redis-check-rdb, because redis-server is only a link to it.
7. **Two useful sources:** Fedora Bodhi is a structured feed for EPEL, and the Debian tracker's web pages still name fixes for old releases that the JSON feed has dropped.

Checks made:
- 352 rows fit the schema at the time of that check; a few rows and package names were added afterwards.
- Published Debian and Ubuntu builds were run against the rows by a script that repeats the engine's rules. It agreed with the real engine on 215 of 216 random pairs. Left over: one wrong "not affected" for Redis, three for docker.io on Ubuntu 20.04 (builds of interim Ubuntu releases).
- 45 version states were run through the real engine. One expectation was wrong, and I corrected the state table.
- 58 quotes were searched at their addresses: 56 found by script, the other two I had read on their pages.

No container was started.

| CVE | Tier | Condition | Why |
| --- | --- | --- | --- |
| CVE-2025-49844 | T3 | An affected server is installed and the Lua code it runs has no fix: its own copy, or liblua5.1-0 on Ubuntu 20.04 and 22.04. An ACL is not judged. | Every version with Lua is exposed by default. On Ubuntu 20.04 and 22.04 the fixed redis package still uses the unfixed system library, so rows alone say not affected wrongly. The vendor's ACL workaround names only EVAL and EVALSHA and can change at run time. |
| CVE-2025-4123 | T2 | None. Any affected Grafana is exposed; anonymous access only widens the group of attackers. | The vendor's sentence about anonymous access is not an 'only if'. The Content-Security-Policy it calls a protection is off by default in all six versions read. The value is in rows for the packages of Grafana Labs, which no feed has. |
| CVE-2021-39226 | T2 | None. public_mode decides only about deletion without an account. | The vendor writes that authenticated users can delete snapshots 'regardless' of the setting, and viewing needs none. Vendor builds 7.3.7 to 7.5.10 on RHEL 8 stay wrongly 'not affected' and need acceptance by name. |
| CVE-2017-7494 | T3 | A share is writable for clients and [global] does not switch off nt pipe support. | Exposed can be shown from smb.conf, and RHEL 6 and 7 are exposed by their packaged file. SELinux, which Red Hat says blocks the attack, is not seen. Only releases without support are affected. |
| CVE-2021-44142 | T3 | A share loads the module fruit and fruit:metadata or fruit:resource has its default value. | The vendor names module and settings and says when a system is not affected. The expression must also catch 'fruit:x' and a path to fruit.so, which Samba loads too. On Debian and Ubuntu the flaw is in samba-vfs-modules. |
| CVE-2023-51764 | T3 | Postfix before 3.9 takes mail from outside, smtpd_forbid_bare_newline is off, missing or unknown to the build, and the short-term workaround is not set. | The most useful condition of the group: the fixed package leaves the setting off, so a fully updated host is still exposed while the feeds say not affected. The rows must therefore end at 3.9.0 and not at the feed's version. |
| CVE-2023-42115 | none | Exim 4.93 or later offers an authenticator with driver = external. | The vendor says who does not use it is not affected, and none of the packaged configurations that were read uses it. A version check would only repeat the feed's noise. Rows for EPEL, Debian 11 and other builds are ready. T3 once the fact exists; it serves up to five more CVEs. |
| CVE-2024-41110 | T3 | The Docker daemon has at least one authorization plugin. | Docker says users without such plugins are not vulnerable, and the setting can be read. docker-ce is in no feed, and one range is exact for it. An empty plugin list must not count as set. Most hosts become 'exposure unknown' until instances exists. |
| CVE-2026-27654 | T3 | In a location that is no regular expression, alias is in effect and dav_methods allows MOVE or COPY. | F5 names all three parts of the configuration and the fix in the source agrees. Both settings are handed down to inner blocks, method names ignore case, and '~^/x' in one word is a regular expression. Off by default in the packages read. |
| CVE-2015-3306 | T2 | The module mod_copy is loaded, which cannot be read today. | Debian 7, 8 and Ubuntu 14.04 load the module by default, so the version is the answer there. In the KEV catalogue since 2026-10-08, and the feed covers one affected release. Rows added for Debian 7, 8 and EPEL 7, where the module is off by default and reported anyway. |
| CVE-2020-13927 | none | [api] auth_backend is airflow.api.auth.backend.default, or is missing before 1.10.11. | Without the version of a Python package no row can exist. T3 later. The version alone would be wrong: 1.10.11 to 1.10.15 keep the open line of an older airflow.cfg. |
| CVE-2020-11978 | none | Airflow up to 1.10.10 loads its example DAGs (load_examples, on by default). | Same gap as CVE-2020-13927, T3 later. The official image switches the examples off by an environment variable, so without the environment the answer there has to be unknown. |
| CVE-2020-8625 | none | named has tkey-gssapi-keytab or tkey-gssapi-credential set, and was built with BIND's own SPNEGO code. | ISC and Red Hat both say the default is not exposed, so a version check repeats the feed. T3 later. The CentOS 7 and 8 packages and Alpine's build were made with --disable-isc-spnego, which ISC calls not vulnerable, while Red Hat lists its builds as affected. |
| CVE-2025-14847 | T3 | zlib is among the network compressors: by default from 4.2 on, by setting only in 3.6 and 4.0. | In KEV, and an affected mongodb-org-server gives no finding today. Six branches were fixed at once, so one range would call most patched servers affected. The two Ubuntu packages the feed knows have zlib off by default. |

Not confirmed or open:

- The engine reads one range per package. Until that changes, wide_rows for Grafana, Redis from packages.redis.io and moby-engine call builds of fixed older branches exposed (22 of 126 Redis builds on Debian 12, 50 of 598 Grafana builds for CVE-2025-4123). MongoDB has no vendor rows usable today.
- Without a proof for every instance nothing here can say 'not exposed' from a configuration. The 'later' answers in states.yaml assume the 'instances' fact of branch engine-origin, which I saw only as uncommitted work.
- A daemon that still runs the old program after the update stays 'not affected' in every dossier.
- GitHub advisory pages answered 403 (session policy), so the GHSA texts for Redis, Grafana and Moby were not read. The CVE records and vendor pages were used. F5's bulletin K000160382 showed no text without a script and was not read either.
- Debian 11 Redis: that the fixed package still runs the unfixed system Lua is inferred from linkage, dependencies and Debian's lua5.1 patches (read for the bookworm package). Debian has not said so, and nothing was executed.
- RHEL and BIND: the build options were read in two CentOS packages, not in Red Hat's own builds or other minor releases.
- No container was started and no default was measured with the program itself. For example, postconf -d was not run; defaults come from packages, manual pages and source.
- CVE-2021-39226 on RHEL 8: vendor builds 7.3.7 to 7.5.10 get a wrong 'not affected', and no row can separate them from Red Hat's builds.
- Postfix 3.9 or later with the setting switched off by hand is exposed and would get 'not affected' from the proposed rows.
- Not researched: sernet-samba, Exim of cPanel, Plesk's ProFTPD, ISC's own BIND packages, NGINX Plus, postfix3 for RHEL 7, Redis from Software Collections, Bitnami images. Programs without a package (source builds, most containers) give no finding.
- The lower ends of the RHEL later-build rows for nginx follow a rule from batch 1 and are printed on no page.
- The state tables mark a few legal spellings as not tried, for example quoted lists in mongod.conf and capital letters in Postfix values. Nothing needs a virtual machine, but the second-instance states need systemd.
- My scripts and part of the fetched pages are still in /tmp/claude-0/s/972188543131/scratchpad/det2-services (298 MB). Downloaded packages, unpacked sources and page files over 3 MB were deleted, so the check scripts must fetch the lists again.

## Tomcat, Log4j, ActiveMQ, HTTP/2 and ImageMagick

Twelve dossiers (research.md, rows.json, states.yaml) are committed locally on branch det-2 as 821de6f in content/dossiers/. Only my paths are in the commit, and nothing was pushed. No detection is written and no person has reviewed anything.

**Recommendations**
- T3 with a condition: CVE-2025-24813, CVE-2020-1938, CVE-2017-12617, CVE-2023-46604. "Exposed" can be shown from one file; everything else stays "exposure unknown".
- T2: CVE-2021-44228, CVE-2021-45046, CVE-2016-3714 (with CVE-2016-3715 and CVE-2016-3718 as aliases).
- No check of our own: CVE-2016-3715, CVE-2016-3718, CVE-2026-34197, CVE-2016-3088, CVE-2023-44487.

**What was checked**
- All 56 vendor quotes in the tables were found again word for word in the pages fetched today.
- 184 version states of eleven CVEs were run through `provaset eval` with the rows. All gave the answer in the state table, two of them known wrong "not affected" answers that the tables record. For the T3 CVEs this run used the rows only.
- For CVE-2023-44487 the states describe the feed rows. The recorded rows answer differently in two cases, as intended.
- For three of the four T3 CVEs a flat trial condition ran on offline trees. CVE-2017-12617 shares the setting of CVE-2025-24813 and was not tried on its own.
- **Nothing ran live or in a container.** The answers for live targets and without root follow from the collector code and the file modes in the packages.

**Findings that matter beyond single CVEs**
1. Debian 12 and 13 ship libtomcat9-java without the fix for CVE-2025-24813 and call it fixed, because no server is built from that source. By the package dependencies, a Debian 11 server upgraded to 12 keeps tomcat9 and gets the unfixed library. The rows cover that state.
2. For CVE-2016-3715 and CVE-2016-3718 the fix in RHEL 7 is only the file policy.xml. A fixed version with a changed file is open again, and every version check says "not affected". That needs a check of type policy.
3. The fixed Tomcat 7.0.76-11 of RHEL 7 still opens AJP on all addresses without a secret.
4. Log4j needs version and class together. Ubuntu 18.04 has a fixed 2.10.0 without JndiLookup and a fixed 2.12.4 with it.
5. The feeds miss Logstash, Elasticsearch, Graylog and Neo4j, whose own packages carry log4j-core. Rows with the package names and epochs read in their repositories are in the file.
6. The activemq packages of Debian contain no web console and no Jolokia (three versions listed). The feed still reports CVE-2026-34197 as affected there.

**Engine and pipeline points for other teams**
- There is no product fact for ActiveMQ and no jar fact, so archives of ActiveMQ and loose jars give no finding.
- One package can have only one version range per kind of row. That leaves a known wrong "not affected" (Log4j 2.13.x on Ubuntu 18.04) and some wrong "exposed" (Graylog, Neo4j).
- The comparator `generic` refuses versions such as 10.1.0-M1, and the evaluation of the detection then ends with an error.
- Conditions that join settings over XML blocks exceed the cost limit even for one path. Flat ones fit.
- The Elasticsearch rpm names its source "...-src.rpm", which the engine does not read, so source rows never match it.
- xmlconf returns Spring expressions `#{...}` as plain values.
- provaforge leaves out the JBoss Web Server fixes without a word.

The project's goal, as stated in the task, was also in the stored memory notes. No other memory content was used.

| CVE | Tier | Condition | Why |
| --- | --- | --- | --- |
| CVE-2025-24813 | T3 | Exposed when conf/web.xml of an affected Tomcat has the init-param readonly with any value but true and allowPartialPut is not switched off. Everything else is exposure unknown. | Apache lists both settings first in two 'if all of the following were true' lists, and Red Hat says 'only possible if'. The packaged default is off. Applications, other instances and the further parts of the vendor lists cannot be seen, so there is no honest 'not exposed' for a Tomcat server. |
| CVE-2020-1938 | T3 | Exposed when server.xml of an affected Tomcat has an AJP connector and no connector in the file has an address, a secret or a requiredSecret. Everything else is exposure unknown. | Apache: 'only required if an AJP port is accessible to untrusted users'. The default files of RHEL 6, RHEL 7 and of the Apache archives show the exposure. Reachability, loopback and secrets cannot be judged by a scanner. |
| CVE-2017-12617 | T3 | Exposed when conf/web.xml of an affected Tomcat has the init-param readonly with any value but true. Everything else is exposure unknown. | Red Hat: 'only when a specific context is configured with readonly=false'. The feed rows name only releases past standard support, so the check is for those hosts, for JBoss Web Server and for archives. Debian's note that only Windows is affected is contradicted by the source, so no 'not affected' row was made for Debian. |
| CVE-2021-44228 | T2 | None. The versions of the packages decide. | Whether attacker text is logged cannot be seen, and the known switch does not help everywhere. Rows for Logstash, Elasticsearch, Graylog and Neo4j give what the feeds do not have. The text of the check must say that it speaks of packages and not of jars. |
| CVE-2021-45046 | T2 | None. The versions of the packages decide. | The vendor condition is a log pattern with a context lookup, which can stand in any file, inside a jar or in code. It can never be excluded. The fixed versions differ from CVE-2021-44228, so it is a check of its own from the same table. |
| CVE-2023-46604 | T3 | Exposed when the enabled activemq.xml of an affected version has a transport that carries OpenWire (tcp, nio, ssl, http, auto and their combinations) on an address that is not loopback. Everything else is exposure unknown. | Works today for the packages of Debian and Ubuntu, whose default is off and local. Red Hat says that switching OpenWire off 'removes most risk' only, and Java clients are affected too, so there is no 'not exposed'. Archives and containers, which are exposed by default, give no finding until a product fact exists. |
| CVE-2026-34197 | none | Later, with a product fact: exposed when activemq.xml imports jetty.xml and that file has the context /api. Everything else unknown. | The feed rows of Debian and Ubuntu already say affected without a fix. The Debian packages that were listed contain no web console and no Jolokia, so a check of our own could only say 'unknown' there. The brokers that are exposed are archives and containers whose version no fact can tell. |
| CVE-2016-3088 | none | Later, with a product fact: exposed when jetty.xml of a version from 5.0.0 to 5.13.x has the contextPath /fileserver. Everything else unknown. | No opened distribution package holds the web application. Only archives are exposed, by default before 5.12.0, and their version cannot be read today. |
| CVE-2023-44487 | none | None recommended. A small Tomcat check could follow later: exposed when UpgradeProtocol with Http2Protocol is active on an affected version. | One number for some 50 source packages. The 200 feed rows already report every affected version, and a condition would mostly turn 'exposed' into 'unknown'. F5 states a condition for nginx without a number. |
| CVE-2016-3714 | T2 | None. The versions of the packages decide. | Every affected package that was opened is open by default, so 'exposed' is right until somebody edits policy.xml. The workaround lists differ per vendor and can stand in several files. No supported release is affected by version, so only a check of our own reaches old hosts. CVE-2016-3715 and CVE-2016-3718 should be aliases. |
| CVE-2016-3715 | none | None of its own. Alias of CVE-2016-3714. | The same packages, updates and file as CVE-2016-3714. In the RHEL 7 update policy.xml is the only fix, so a fixed version with a changed file is open again and no version row can say so. |
| CVE-2016-3718 | none | None of its own. Alias of CVE-2016-3714. | As CVE-2016-3715. In addition the fixed files of Debian 8 and Ubuntu deny URL and HTTPS and not HTTP or FTP by name, unlike the file of Red Hat. |

Not confirmed or open:

- Nothing ran in a container or on a live target. The answers for live targets and without root follow from the collector code and from file modes read in the packages.
- Known wrong 'not affected': liblog4j2-java 2.13.x from a newer release on Ubuntu 16.04, 18.04 or Debian 9 (tried on 18.04), because one package can have only one range per kind of row.
- Known wrong 'not affected': ImageMagick with a fixed version whose policy.xml was opened again or kept from before (CVE-2016-3715, CVE-2016-3718).
- Known wrong 'not affected' of the feed rows: nginx.org 1.24.0 on RHEL 9 for CVE-2023-44487. A second row is recorded, but no check is recommended, so the bundle answer stays until the origin of packages is known.
- An old Java, nginx or PHP process that still runs after the update is not seen in any of the twelve. For Java the replaced file is a jar and not the program, so a fact that only looks at the program will miss it.
- No finding at all for ActiveMQ archives and containers, for loose log4j-core jars, for ImageMagick built from source, and for tomcat7 packages of Debian and Ubuntu with CVE-2025-24813.
- RHEL 7 and CVE-2025-24813: Red Hat says not affected, but the source of Tomcat 7.0.81 has the code that Apache describes, and the class in tomcat-lib 7.0.76-11 has the same method. The feed row was left out, so the answer is version_unknown. A person has to decide.
- Ubuntu calls tomcat8 8.5.39 not affected by CVE-2025-24813, while Apache names 8.5.0 to 8.5.100 as affected. No Ubuntu row was made, so the answer there is version_unknown.
- Fixed branches of Graylog (4.0, 4.1), Neo4j (4.3) and the Elasticsearch rpm (6.8.21 to 6.8.23) are reported as exposed, because a package cannot have more ranges.
- The lower ends of the second rows for RHEL follow a rule, and no page prints them. Three version strings used for tests were formed after a naming scheme and not read in a repository: Fedora tomcat, Enterprise Web Server 2 tomcat6, and a remi-like ImageMagick.
- Rows for rhel do not match Rocky Linux, AlmaLinux or CentOS.
- Not checked: where JBoss Web Server keeps server.xml and web.xml, whether AJP is on in Enterprise Web Server 2, the behaviour of ImageMagick with several policy files, and whether ActiveMQ accepts a connector address given as a nested property.
- Not read: the UniFi advisory (the page needs a script), the nghttp2 and h2o advisories on GitHub (HTTP 403), and Maven Central (HTTP 429). They were left alone.
- The Log4j rows need the products logstash, elasticsearch, graylog and neo4j in content/taxonomy.yaml. I did not change that file.
- The quote check covers the 56 quotes in the vendor tables. Short quotes inside running text and in states.yaml were taken from the same pages and not checked by script.
- The affected packages of the vendor products (Logstash, Elasticsearch, Graylog, Neo4j) were not opened. Their names and version forms come from the repository indexes and their ranges from the vendors' pages.

## Apache httpd and PHP

All nine dossiers (research.md, rows.json, states.yaml) are written and committed locally as 5a77b24 on branch det-2. Nothing was pushed, and no detection was written.

**Recommendation**
- Six Apache CVEs get T3 with a condition that can only answer "exposed" or "exposure unknown".
- CVE-2019-0211 and the two PHP CVEs get T2, version only.
- None is "no check of our own". The feed rows give wrong or missing answers for the PPA, packages.sury.org, remi, Software Collections and container builds.

**What was checked**
- All 45 vendor quotes were compared with their page by a script and found.
- The rows went through the engine of this tree against every version Debian, Ubuntu and the PPA published: 4,120 to 6,806 pairs per CVE. No affected build was called clean, except Ubuntu 14.04 for CVE-2021-40438, where the vendors disagree.
- The feed rows alone give up to 2,077 wrong clean answers on the same pairs.
- My own ranges supply the expected answers. The sweep therefore shows the rows are consistent, not that the ranges are true.
- The version part of all 279 states agrees with the engine.
- The configuration part was tried on small offline Debian trees with trial expressions: 17 trees for CVE-2024-38475, a few for four other CVEs, none for CVE-2021-42013.

**Corrections to the leads (candidates.json)**
- PHP: neither setting is a condition. The PHP security team says there is no complete configuration workaround. The default of session.upload_progress.enabled became Off one release after the fix.
- Apache 2.4.49 and 2.4.50 did exist as distribution packages: Alpine 3.11 to 3.14 and the Debian 11 security archive of 2021-10-08.

**For the engine and pipeline teams**
1. The httpd fact ignores a second instance (apache2@b.service, or offline another unit with -f) and marks nothing unknown. A plain condition would say "not exposed" there.
2. The httpd fact splits a RewriteRule pattern at a backslash-escaped blank and reads the wrong substitution.
3. There is no product fact for PHP, so the official php images give no finding at all.
4. The regex for the P flag in AUTHORING.md section 3.1 misses "[ L , Proxy ]".
5. The Red Hat row for CVE-2023-25690 on RHEL 9 ends at the 9.1 fix. Builds such as 2.4.53-11.el9 sort above it without the fix. Other CVEs can have the same gap.
6. provaforge drops Software Collections and JBoss packages silently.
7. A row that names its binaries does not stop the feed row from reporting a host with only apache2-utils or php-common.

| CVE | Tier | Condition | Why |
| --- | --- | --- | --- |
| CVE-2026-109619 | T2 | None. An affected PHP is exposed when it handles untrusted HTTP requests, and no setting takes that away except on the PHP 5.4 of RHEL 7. | PHP security team: "there is no complete generic configuration workaround". Red Hat: the setting "blocks only the confirmed session paths" outside RHEL 7. Our own rows are needed for packages.sury.org, the PPA (epoch 1 on 7.4 and 8.0), remi modules and side-by-side packages, and Software Collections. The feed rows alone give 1,631 wrong or missing answers in 6,358 pairs. |
| CVE-2026-109618 | T2 | None. A finite memory_limit is the path an attacker controls, not the condition. | PHP security team: "Updating is the only complete mitigation." Red Hat: the limits "do not eliminate it". It needs a check of its own because Red Hat calls RHEL 7 not affected here, but affected by CVE-2026-109619. |
| CVE-2024-38475 | T3 | mod_rewrite is on and a RewriteRule in server context has a backreference or variable in the first path segment of its substitution. Everything else is exposure unknown. | The vendor names the observable itself, .htaccess files do not matter for this CVE, and a trial expression found the rule with the present fact. A policy check for the flag UnsafePrefixStat on fixed versions is suggested. |
| CVE-2024-38474 | T3 | mod_rewrite is on and a RewriteRule in any context puts a capture back into the path part of its substitution. Everything else is exposure unknown. | The vendor does not define "unsafely". The meaning comes from the manual text on UnsafeAllow3F, so origin is model. It is the weakest of the six conditions, and T2 is the fallback if the reviewer rejects it. Ubuntu fixed it in a later build than CVE-2024-38475, so two checks are needed. |
| CVE-2021-41773 | T3 | Version 2.4.49 with an Alias or ScriptAlias and nothing that protects the root directory. Everything else, the default included, is exposure unknown. | The vendor ties success to a missing "require all denied". Red Hat adds that CGI source can leak, so the default is not proven safe. The feeds give no lower end and miss images, the PPA and the Debian 11 security archive builds. |
| CVE-2021-42013 | T3 | Version 2.4.49 or 2.4.50 with the same condition as CVE-2021-41773. | Condition and fixtures are shared with CVE-2021-41773, but the fixed version differs, so it needs a check of its own. |
| CVE-2021-40438 | T3 | mod_proxy is in use, shown by ProxyPass, ProxyPassMatch, a RewriteRule with flag P or SetHandler "proxy:...". Everything else is exposure unknown. | Red Hat: "can be triggered only if mod_proxy is in use". That makes it the best candidate for a real "not exposed" later. Open for the reviewer: PHP-FPM through SetHandler, which RHEL 8 with Apache and PHP-FPM is expected to have by default (seen in the EL 9 package). |
| CVE-2023-25690 | T3 | mod_proxy is on and a proxying RewriteRule or a ProxyPassMatch puts a capture from a non-specific pattern back into the proxied address. Everything else is exposure unknown. | The vendor describes the observable in one sentence with an example. On the Red Hat family mod_http2 holds mod_proxy_http2, which got the same fix, so it keeps rows of its own. |
| CVE-2019-0211 | T2 | None. The flaw needs untrusted code in a worker process, and its absence cannot be shown. | It is the second half of an attack: another flaw can bring the code in, so no "not exposed" is supportable. The feeds lack the lower end 2.4.17, source builds and images, Software Collections and Debian 9. It is the first of the nine to drop if fewer checks are wanted. |

Not confirmed or open:

- The PHP advisories on GitHub (GHSA-6wmf-4rv5-p3rp, GHSA-w8hw-w9fx-j79w) were not read: the session proxy does not open GitHub pages. The PHP security team's posts on oss-security and Red Hat's bulletin RHSB-2026-013 were read instead. A reviewer should read the advisories.
- No fixture was built and no server was started. States rest on files, package contents, source code and offline trees. Nothing was tried live or without root.
- Defaults were read in later builds of the same release or its rebuild (Rocky, CentOS), not in the affected builds. RHEL itself was not opened. The images httpd:2.4.49 and php were not pulled, only their digests read.
- 19 rows of CVE-2026-109619 and 18 of CVE-2026-109618 are marked "derived": remi for EL 7, remi 5.6 to 7.1 on EL 8, Software Collections. No vendor states them, so a person has to accept them.
- A fixed package with an old process still running is called not affected (state fixed-but-old-process, known_gap true). It needs acceptance by name or a new fact.
- No finding at all: PHP in the official images, Apache with its own prefix such as /opt/apache2, and the PHP 8.6 pre-release builds of packages.sury.org.
- Ubuntu calls 14.04 (2.4.7) not affected by CVE-2021-40438, while the project's range and the manual suggest it is affected. The rows follow Ubuntu. Not settled.
- From which PHP 5 version CVE-2026-109618 exists is unknown: Red Hat says no for 5.4.16, Ubuntu fixed 5.5.9.
- Where the RHEL builds between streams (for example 2.4.53-11.el9) were published was not found out. That they lack the fix comes from the change logs of Rocky's rebuilds.
- Not read: cPanel (its server answered 403 and was left alone), Plesk, IUS, Amazon Linux, FrankenPHP, older CodeIT builds. Whether the later 2.4.38-2 builds of the PPA hold the fix for CVE-2019-0211 was not checked.
- Some versions in states.yaml only follow a repository's naming pattern. They are marked "facts by hand" or carry a note.
- The scripts that made the rows and ran the sweeps are not in the repository, because only the dossier directories may be written. They are in /tmp/claude-0/s/972188543131/scratchpad/det2-web (genrows.py, sweep.py, genstates.py, genresearch.py, quotes.py). Their downloaded inputs were partly deleted to save space.
- Installing provaforge in editable mode left pipeline/provaforge.egg-info in the shared tree. Git ignores it.

## Linux kernel and sudo

All 13 dossiers are written and committed on branch det-2 (6e79430 kernel, 83cdf37 sudo), not pushed. Each has research.md, rows.json and states.yaml, with 357 states in total.

**Recommendations**
- **T3 with a condition, possible with today's facts:** CVE-2026-31431, CVE-2026-46300 and CVE-2025-39682. The module state decides, and a live scan can show both "exposed" and "not exposed".
- **T3 once a `sudoers` fact exists:** CVE-2025-32462. Until then it is version-only with second rows.
- **T2 with second rows:** CVE-2023-22809.
- **No check of our own:** CVE-2026-53362, CVE-2024-1086, CVE-2023-0386, CVE-2022-0185, CVE-2021-22555, CVE-2019-11477, CVE-2019-14287 and CVE-2019-18634. Either no setting can prove "not exposed", or hardly any machine would get another answer than the feed rows give.

**Defects outside the single CVEs, for the engine and pipeline teams** (measured with `provaset eval` of main unless noted)
1. **Affected kernels are called "not affected".** They sort above the fix of the release. This will hit other kernel CVEs too. Seen with:
   - Raspberry Pi OS 64 bit (epoch 1)
   - Ubuntu mainline builds
   - a Debian 13 kernel on Debian 12
   - `kernel` packages of the CentOS Hyperscale and Kmods groups on RHEL

   On Debian and Ubuntu no row can repair this. The proposal is a small table of kernel series per release, with `version_unknown` for any other series.
2. **Proxmox kernels** (`proxmox-kernel-*-pve-signed`) give `not_applicable`, so such a machine gets no finding.
3. **Debian 12 with its 6.12 long-term kernel:** the source `linux-signed-6.12-amd64` is not matched to `linux-6.12`.
4. **Packages from sudo.ws:** the feed rows call affected builds "not affected", for example 1.9.17-1. Over all published sudo versions on Debian and Ubuntu releases, the wrong "not affected" fell from 1,345 to 3 for CVE-2025-32462, and from 765 to 0 for CVE-2023-22809.
5. **Ubuntu Pro realtime kernels are always called affected**, because `provaforge` leaves that stream out. Read in the rows and the OSV record, not run.
6. **Alpine's feed has no kernel entries**, so an Alpine machine gets no kernel finding.

**Most useful single result:** Ubuntu's `kmod` update for 22.04, 24.04 and 25.10 blocks `algif_aead` and is still the newest version there. An updated Ubuntu machine that was not restarted is usually not exposed to CVE-2026-31431, while the rows say it is.

**How it was checked**
- The kmod fact was compared with the real modprobe for 28 configurations. It never said "blocked" where the module loads.
- sudo's reading of about 50 rule and option spellings was listed with `sudo -l` in one container without a network, now removed.
- Every vendor quote was found again in the fetched pages.

**One slip:** the first `provaforge` run tried links to GitHub proof-of-concept repositories, because I had put github.com in the scope. The proxy refused them all, nothing was downloaded, and the host was taken out.

| CVE | Tier | Condition | Why |
| --- | --- | --- | --- |
| CVE-2026-31431 | T3 | algif_aead can be used: it is loaded, built into the kernel, or a module that no file in modprobe.d blocks. An initcall_blacklist boot argument gives unknown. | Ubuntu ships the block in its kmod package, so many machines run an affected kernel and are not exposed. RHEL has the code built in, where a modprobe block does nothing. 'Not exposed' can be shown on a live scan. Leave out the three docker rows of Alpine. |
| CVE-2026-46300 | T3 | One of esp4 and esp6 can be used. Not exposed only when esp4, esp6 and rxrpc are all not loaded, not built in and blocked or not there. User namespaces off gives unknown. | Red Hat and Ubuntu both published the module block, and the rows call such machines exposed. The user namespace setting cannot be proven: the files of sysctl.d and containers with CAP_NET_ADMIN are out of sight. |
| CVE-2026-53362 | none | None that ends the exposure. Red Hat says that user.max_user_namespaces=0 reduces exposure and does not address the bug. | The feed rows give the same answer. On Debian 12 the fix is only in the security archive. |
| CVE-2024-1086 | none | nf_tables can be used and ordinary accounts can make user namespaces. | A condition can be written, but a machine with nf_tables blocked has no modern firewall and is rare. The second mitigation cannot be proven. Cheap to add once the CVE-2026-31431 check has proven itself. |
| CVE-2023-0386 | none | The module overlay can be used. | Blocking overlay stops every container, and none of the hardening guides looked at asks for it. The RHEL 8 rows have no lower end, so 8.4 is called exposed although Red Hat says it is not affected. |
| CVE-2022-0185 | none | Ordinary accounts can get CAP_SYS_ADMIN in a user namespace. | The flaw is in the core of the kernel. Two states with the same facts have different truths, so 'not exposed' can never be given. |
| CVE-2025-39682 | T3 | The module tls is loaded: exposed. Blocked by a file and not loaded: not exposed. There, not loaded and not blocked: unknown. | Red Hat says 'only when kernel TLS is in use'. The rows call every affected kernel exposed. The flaw can be reached over the network, so separating the machines that use the feature is worth it. |
| CVE-2021-22555 | none | Ordinary accounts can get CAP_NET_ADMIN in a user namespace. | Same reason as CVE-2022-0185. The rows say everything that can be said. |
| CVE-2019-11477 | none | net.ipv4.tcp_sack is 1 in some network namespace of the machine. | Since kernel 4.15 every container network starts with 1 again, so a 0 on the host proves nothing. An affected kernel has had no update since June 2019. |
| CVE-2025-32462 | T3 | A sudoers rule from a file, LDAP or SSSD has a host list that is not only ALL or this host. ALL,!thishost and a second list after a colon count too. | The vendor calls the default safe, so a condition removes most of the noise. Until the fact exists it is version-only with second rows, because the feeds call affected sudo.ws packages 'not affected'. Without root the answer is unknown. |
| CVE-2023-22809 | T2 | Version only. The vendor's condition, somebody may run sudoedit, is true on nearly every machine, because the packaged rule ALL includes it. | The second rows are the gain: 1.9.12-2 of the sudo project is affected and the feed rows say 'not affected'. A condition would be unknown almost everywhere. |
| CVE-2019-14287 | none | A rule allows every user but root, such as (ALL, !root). | The sudo project and Red Hat do not agree whether the default rule is affected, and only old releases shipped an affected version. The feed rows decide. |
| CVE-2019-18634 | none | The option pwfeedback is on in sudoers for somebody. | The cleanest condition of the four, word for word 'only if', but hardly any affected machine is left. A good first test for the sudoers fact. |

Not confirmed or open:

- No kernel was started. Every live kernel state (module loaded or unloaded, initcall_blacklist, restart) comes from sources, packages and facts documents. T1 needs a virtual machine.
- A block in /run/modprobe.d, or an initramfs that loads a module at the next boot, looks like a lasting block. These two states need acceptance by name or a kmod fact that says more. They are marked blind in states.yaml.
- initcall_blacklist is Red Hat's first mitigation for CVE-2026-31431. It gives unknown, because the boot loader files are out of sight. A person may decide to accept it for the running boot.
- The modprobe comparison used the module esp4 in place of algif_aead, because the small kernel package used for it does not have algif_aead.
- The sudo spellings were measured with 1.9.5p2, which already has the fix for three of the four sudo CVEs. Older versions may read some of them differently.
- That 64 bit Raspberry Pi OS says ID=debian is concluded from its package archive. No such machine was looked at. The Proxmox version that got the fix was not looked up.
- Ubuntu contradicts itself for CVE-2026-31431 on linux-hwe-6.8: the CVE page and OSV record say 6.8.0-124.124~22.04.1, its blog says 6.8.0-117.117~22.04.1. Not settled, and the rows follow the record.
- Several lower ends for RHEL second rows follow a rule (the next upstream version after Red Hat's base) and are not published versions. A reviewer has to accept them. The kernel-core rows call fixed builds of the CentOS groups affected.
- On RHEL 8 the sudo.ws builds 1.8.32 to 1.9.5p2 stay wrongly 'not affected' for CVE-2023-22809. One range cannot hold them.
- sudo built from source is not seen at all. That is a wrong all-clear that no row can end.
- Not read, because the sites refuse automated requests or need an account: the texts of the Debian advisories for the 2026 kernel CVEs, Red Hat solution 41278, and the git pages of Launchpad for Ubuntu 20.04 and 24.04 (module file lists were used instead). The finder's page for CVE-2025-32462 was not opened.
- Not looked up: the default sudoers of Ubuntu and Alpine, the default of user.max_user_namespaces on RHEL 7, and whether RHEL 7 keeps tcp_sack per network namespace.
- The scripts that made rows.json and states.yaml are not committed, because only the dossier directories were allowed. They are still in /tmp/claude-0/s/972188543131/scratchpad/det2-system/.

## Work order for the engine and the pipeline

Collected from the four groups, most important first. Each item needs a test with the case named above.

1. Several version ranges for one package. Today the first row decides and a second range is ignored without a word, so an affected MongoDB 8.0.16 is called not affected.
2. Kernels of another origin (Raspberry Pi OS, Ubuntu mainline, Debian 13 on 12, Hyperscale and Kmods groups) are called not affected. Proxmox kernels give no finding. The 6.12 kernel of Debian 12 is not matched. A table of kernel series per release, with "version unknown" for any other series.
3. A process that is older than its program or a library it loaded.
4. The httpd fact: a second instance (`apache2@b.service`, another unit with `-f`), a pattern with an escaped blank, the flag `[ L , Proxy ]`.
5. Product facts for PHP and ActiveMQ outside of packages. A `sudoers` fact, unknown without root. Later exim, named and Python packages.
6. Pipeline: Software Collections and JBoss packages are dropped without a note, the realtime stream of Ubuntu Pro is left out, EPEL through Fedora Bodhi, packages that no feed knows (docker-ce, mongodb-org), rows of a minor release that leave later builds without the fix (CVE-2023-25690 on RHEL 9).
7. A row that names its binaries does not stop the feed row for the same CVE from reporting a host that has only other binaries.
8. Checks of type policy: ImageMagick's policy.xml on RHEL 7, AJP open to all addresses in a fixed Tomcat 7, Postfix whose update adds a setting that is off by default.
