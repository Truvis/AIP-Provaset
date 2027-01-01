# Attacked flaws: server and business software

Research of 2026-12-25 (UTC). It prepares 518 flaws of CISA's list that no check of Provaset covers yet. One line for each flaw stands in `server.json` beside this file. No code was changed, nothing was built, no container was started.

> **Corrected later the same evening** (`docs/ATTACKED_FIRST.md` section 2). The numbers below are those of the first count.
> - 51 of these flaws are appliances and now stand only in `device.json`: MiCollab, Accellion FTA, BeyondTrust, Aria, Workspace ONE Access, LoadMaster, Unraid and single ones. `server.json` has 467 lines. FreePBX, ScadaBR, InduSoft, VTScada, MiVoice Connect, Yealink and BioTime stand only here.
> - "CVE List alone" counts the version **fields**. With the sentence of the same record it is more: Zimbra 9 of 19 and not 2, GoAnywhere 2 of 2.
> - PaperCut: the record of CVE-2023-2533 has a range that cannot be true, so the CVE List is enough for 2 of 5 and not for 3.
> - Two records read as written call older versions good: CVE-2024-40711 (Veeam, "12.1.2 up to 12.1.2") and CVE-2024-29824 (Ivanti EPM). NVD has the right bound for both.
> - The key `step` in `server.json` names the step of `docs/ATTACKED_FIRST.md` that opens the flaw.

Marks: [V] the page at the address was opened on that day. [M] measured on that day. [S] seen only as text of a search result, or the page refused us. [N] from the earlier research notes in this repository. [A] assumed: a test has to prove it before code relies on it. [record] stands in the CVE record or, where named, in the GitHub advisory. A star behind a number means that CISA knows of ransomware groups that use the flaw.

## 1. Result in short

- **518 flaws, 117 of them used by ransomware groups, in 55 products with three or more and in smaller groups.**
- **What is repaired is known for free for 457 of 518.** The CVE List alone names the first repaired version for 208, and only the last open one for 80. For 230 it has no usable version. GitHub's advisories (through OSV) and NVD fill most of these. 61 flaws stay where only the maker says which patch repairs them: Oracle, SAP, Trend Micro, old JBoss (there Red Hat gives its data away), some of VMware and IBM.
- **56 flaws (9 with ransomware) can be checked with the engine as it is.** The software comes as a package of its maker on Linux: Zimbra, GitLab, Plex, Artifactory, Elasticsearch, Jenkins, MongoDB, Splunk, Wazuh, Zammad and others. Tried with the existing scanner on written facts (section 4).
- **243 flaws (55 with ransomware) wait for three small facts:** a version file in a known directory (133 flaws), a list of libraries (89), the patch inventory of Oracle and two others (21).
- **110 flaws (34 with ransomware) need Windows**, and there the list of programs or the version of one file.
- 50 need an appliance that somebody has to show us, 39 come later, and 20 are not worth a check: the software is dead, or it runs at the maker and not at the customer.
- **The most dangerous thing found:** the CVE record of CVE-2025-54948 (Trend Micro Apex One) calls build 14039 repaired. The maker says that 14039 and everything below it is open. Taken as it is, our row would say "not affected" about an open server. Section 6 has 12 contradictions like this.

## 2. How it was measured

- All records were read one by one from the CVE List's public repository, and only the part that the organisation behind the id wrote itself (`docs/PLATFORMS.md`, rule 1 of the reader). NVD's records of all flaws on CISA's list came in one request, the OSV records one by one [M].
- A script sorted each statement into "names the first repaired version", "names the last open version" and "neither". 26 of its answers were corrected by hand after reading the record, for example "1.0-2.4.0", which is a range and not a version.
- "Enough" means: a small rule of the reader turns the text into a bound. It does not mean that the bound is right (section 6).

| Best free source for the bound | Flaws |
| --- | --- |
| `cve-list:fixed` | 201 |
| `nvd:fixed` | 114 |
| `vendor:patch` | 61 |
| `nvd:last` | 43 |
| `nvd:listed` | 32 |
| `cve-list:last` | 32 |
| `osv:fixed` | 28 |
| `cve-list:exact` | 7 |

`cve-list` is the CVE List, `osv` GitHub's advisories through OSV, `nvd` the NVD. `fixed`: first repaired version. `last`: last open version, so a higher one is "unknown" unless the record says otherwise. `exact`: these versions and no others. `listed`: each affected version by name. `vendor:patch`: the version line is known, the repair is a patch that only the maker names. All three free sources are green in the register (`sources` branch, `docs/research/sources/flaws.md`, no. 102, 119, 157).

**Order of sources** [D]: CVE List, then OSV, then NVD. Never mix two of them for one flaw. A bound that two sources give differently goes to a person.

## 3. Products with three or more flaws

Hours are those of an agent at work: rows, place of the version, tests, lab where it is free, repair. They leave out waiting for machines, licences and people, and the shared parts of section 5. All of them are estimates [A]. Together: 63.4 hours here and 67 for the groups.

| Product key | Flaws | Ransom | CVE List alone: repaired / last open / no | When | Colour | Hours |
| --- | --- | --- | --- | --- | --- | --- |
| `zimbra` | 19 | 6 | 2 / 0 / 17 | now | green | 1.5 |
| `mitel-micollab` | 16 | 2 | 8 / 5 / 3 | device | green | 2 |
| `oracle-weblogic` | 13 | 2 | 0 / 0 / 13 | new fact | green | 2.5 |
| `sap-netweaver` | 13 | 2 | 0 / 0 / 13 | later | no | 4 |
| `trend-apex-one` | 11 | 0 | 2 / 0 / 9 | Windows | no | 2 |
| `oracle-java` | 10 | 6 | 0 / 0 / 10 | new fact | green | 1 |
| `apache-struts` | 9 | 1 | 2 / 2 / 5 | new fact | green | 1 |
| `atlassian-confluence` | 9 | 7 | 9 / 0 / 0 | new fact | green | 1.5 |
| `zoho-manageengine` | 9 | 2 | 0 / 0 / 9 | new fact | green | 2.5 |
| `drupal` | 8 | 2 | 8 / 0 / 0 | new fact | green | 0.7 |
| `langflow` | 6 | 1 | 3 / 2 / 1 | new fact | green | 0.7 |
| `geoserver` | 5 | 0 | 5 / 0 / 0 | new fact | green | 0.7 |
| `gitlab` | 5 | 1 | 5 / 0 / 0 | now | green | 0.5 |
| `ivanti-epm` | 5 | 0 | 4 / 1 / 0 | Windows | facts only | 1.5 |
| `jenkins` | 5 | 0 | 0 / 2 / 3 | now 3, new fact 2 | green | 1 |
| `n-able-n-central` | 5 | 0 | 4 / 1 / 0 | device | green | 1.5 |
| `papercut` | 5 | 2 | 2 / 0 / 3 | new fact | green | 1 |
| `plex` | 5 | 0 | 5 / 0 / 0 | now 4, Windows 1 | green | 0.5 |
| `redhat-jboss` | 5 | 3 | 0 / 1 / 4 | new fact | green | 1.5 |
| `solarwinds-whd` | 5 | 1 | 0 / 5 / 0 | new fact | green | 1.5 |
| `teamcity` | 5 | 4 | 5 / 0 / 0 | new fact | green | 1 |
| `accellion-fta` | 4 | 4 | 0 / 0 / 4 | never | green | 0.1 |
| `acronis-cpanel` | 4 | 0 | 4 / 0 / 0 | now | green | 0.7 |
| `artifactory` | 4 | 0 | 4 / 0 / 0 | now | green | 0.7 |
| `beyondtrust-rs-pra` | 4 | 1 | 0 / 4 / 0 | device | green | 1.5 |
| `craft-cms` | 4 | 0 | 4 / 0 / 0 | new fact | green | 0.8 |
| `gladinet` | 4 | 0 | 3 / 1 / 0 | Windows | green | 1 |
| `kentico-xperience` | 4 | 0 | 0 / 3 / 1 | Windows | green | 1.5 |
| `liferay` | 4 | 0 | 0 / 3 / 1 | new fact | green | 1 |
| `litellm` | 4 | 0 | 3 / 0 / 1 | new fact | green | 0.5 |
| `nagios-xi` | 4 | 0 | 0 / 0 / 4 | new fact | green | 0.7 |
| `oracle-ebs` | 4 | 3 | 0 / 4 / 0 | later | facts only | 3 |
| `screenconnect` | 4 | 2 | 4 / 0 / 0 | Windows | green | 1 |
| `simplehelp` | 4 | 3 | 1 / 0 / 3 | new fact | green | 0.8 |
| `sitecore` | 4 | 1 | 0 / 1 / 3 | Windows | green | 1.5 |
| `solarwinds-serv-u` | 4 | 1 | 2 / 2 / 0 | Windows | green | 1 |
| `spring` | 4 | 1 | 3 / 0 / 1 | new fact | green | 0.7 |
| `telerik-ui` | 4 | 2 | 0 / 0 / 4 | Windows | green | 1 |
| `veeam-backup` | 4 | 4 | 1 / 1 / 2 | Windows | green | 1 |
| `apache-ofbiz` | 3 | 0 | 2 / 1 / 0 | new fact | green | 0.7 |
| `backup-exec-agent` | 3 | 3 | 0 / 0 / 3 | Windows | green | 0.7 |
| `crushftp` | 3 | 2 | 3 / 0 / 0 | new fact | green | 0.8 |
| `delmia-apriso` | 3 | 0 | 0 / 3 / 0 | Windows | ask first | 1.5 |
| `dnn` | 3 | 1 | 1 / 0 / 2 | Windows | green | 0.6 |
| `elastic` | 3 | 0 | 1 / 0 / 2 | now | green | 0.4 |
| `freepbx` | 3 | 0 | 2 / 0 / 1 | new fact | green | 0.8 |
| `ibm-data-risk-manager` | 3 | 0 | 0 / 0 / 3 | device | green | 1 |
| `kaseya-vsa` | 3 | 3 | 0 / 0 / 3 | Windows | green | 1 |
| `mitel-mivoice-connect` | 3 | 3 | 0 / 0 / 3 | Windows | green | 1.5 |
| `qlik-sense` | 3 | 3 | 0 / 0 / 3 | Windows | green | 1.2 |
| `rejetto-hfs` | 3 | 1 | 1 / 1 / 1 | Windows 2, new fact 1 | green | 0.6 |
| `servicenow` | 3 | 0 | 3 / 0 / 0 | later | green | 1.5 |
| `smartermail` | 3 | 3 | 2 / 1 / 0 | Windows | green | 0.7 |
| `sysaid` | 3 | 1 | 0 / 2 / 1 | Windows | green | 1 |
| `wordpress-plugins` | 3 | 0 | 0 / 0 / 3 | new fact | green | 0.8 |

Smaller products and groups:

| Product key | Flaws | Ransom | CVE List alone: repaired / last open / no | When | Colour | Hours |
| --- | --- | --- | --- | --- | --- | --- |
| `group-management` | 30 | 2 | 13 / 4 / 13 | Windows 10, device 10, later 6, never 3, new fact 1 | green | 8 |
| `group-php-web` | 23 | 1 | 10 / 0 / 13 | new fact 22, never 1 | green | 5 |
| `group-java-web` | 19 | 7 | 7 / 4 / 8 | new fact | green | 5 |
| `group-linux-servers` | 16 | 0 | 10 / 1 / 5 | new fact 7, now 7, later 2 | green | 3 |
| `group-backup-transfer` | 14 | 2 | 8 / 3 / 3 | new fact 8, Windows 5, device 1 | green | 5 |
| `group-panels` | 12 | 4 | 5 / 0 / 7 | new fact 11, now 1 | green | 3 |
| `apache-single` | 11 | 0 | 4 / 7 / 0 | new fact 9, now 2 | green | 3 |
| `group-dotnet-web` | 9 | 1 | 3 / 2 / 4 | Windows | green | 3 |
| `oracle-fusion` | 9 | 1 | 0 / 0 / 9 | new fact 6, never 3 | facts only | 2 |
| `group-npm` | 8 | 2 | 7 / 0 / 1 | new fact | green | 1.5 |
| `group-vmware-apps` | 7 | 2 | 3 / 0 / 4 | device 6, Windows 1 | facts only | 4 |
| `group-joomla` | 6 | 0 | 0 / 6 / 0 | new fact | green | 1 |
| `atlassian-other` | 5 | 1 | 5 / 0 / 0 | new fact | green | 1.5 |
| `group-mail` | 5 | 0 | 4 / 1 / 0 | never 1, Windows 1, new fact 1, device 1, later 1 | green | 2 |
| `group-python` | 5 | 0 | 5 / 0 / 0 | new fact | green | 0.8 |
| `group-scada` | 5 | 0 | 1 / 0 / 4 | Windows 2, new fact 2, never 1 | green | 1.5 |
| `group-services` | 5 | 0 | 4 / 0 / 1 | never 3, later 2 | green | 0.2 |
| `progress-other` | 5 | 3 | 4 / 0 / 1 | Windows | green | 2.5 |
| `ibm-other` | 3 | 1 | 0 / 0 / 3 | never 1, new fact 1, Windows 1 | facts only | 1.5 |
| `oracle-applications` | 3 | 1 | 0 / 0 / 3 | later | facts only | 2.5 |
| `sap-other` | 3 | 1 | 0 / 0 / 3 | later | no | 2 |
| `apache-tomcat` | 2 | 1 | 0 / 2 / 0 | Windows 1, now 1 | green | 0.8 |
| `fortra-cobalt-strike` | 2 | 0 | 0 / 0 / 2 | new fact | green | 0.3 |
| `fortra-goanywhere` | 2 | 2 | 0 / 2 / 0 | new fact | green | 1 |
| `ibm-aspera-faspex` | 2 | 1 | 0 / 2 / 0 | now | green | 0.5 |
| `oracle-solaris` | 2 | 0 | 0 / 0 / 2 | later | facts only | 2 |
| `progress-loadmaster` | 2 | 0 | 2 / 0 / 0 | device | green | 1 |
| `solarwinds-other` | 2 | 0 | 1 / 0 / 1 | never 1, Windows 1 | green | 0.8 |
| `veeam-spc` | 2 | 0 | 2 / 0 / 0 | Windows | green | 0.5 |
| `acronis-aci` | 1 | 0 | 1 / 0 / 0 | device | green | 0.7 |
| `linux-kernel` | 1 | 0 | 0 / 0 / 1 | never | green | 0 |
| `mitel-sip-phones` | 1 | 0 | 0 / 0 / 1 | device | green | 0.5 |
| `oracle-virtualbox` | 1 | 0 | 0 / 0 / 1 | never | green | 0 |
| `redhat-abrt` | 1 | 0 | 0 / 0 / 1 | now | green | 0.2 |
| `trend-apex-central` | 1 | 0 | 0 / 0 / 1 | Windows | no | 0.7 |

Colour: **green** the free sources are enough. **facts only** single numbers of a maker's page have to be typed by a person, with the address. **ask first** a letter is needed. **no** the maker forbids it or refuses programs.

## 4. What today's engine does with a maker's own package

Tried with the scanner that already lies on the build machine (0.3.0, branch `platforms`), on written facts, with rows that hold the bounds of the free sources [M]:

- For 31 flaws in 16 packages the version just below and the version at each bound were judged, as deb and as rpm. **27 of 31 were right in every case.**
- Four were wrong, for two reasons. **Jenkins (3):** NVD writes its two lines as ranges that overlap, so a repaired long term release looked open. With the ranges of OSV the two that were tried again were right. **CouchDB (1):** its Debian packages may end in `~jammy` [A], and that sorts below the plain number. The repaired version was called open. The bound has to be written `3.2.2~`.
- Zimbra: patch levels of 8.8.15 and 9.0.0 and the lines 10.0 and 10.1 were judged right with bounds from the release pages. Not tried: the four of the Acronis plugin, Tomcat, abrt.
- **A gap that makes noise, not danger.** On Debian and Ubuntu a maker's package without a revision (`elasticsearch 8.15.0`, `jenkins 2.541`, `mongodb-org-server 8.2.5`) gets `version_unknown` for every old flaw, because the engine takes the row for one of the distribution ("is no update of 1.2.0, the fixed version of Ubuntu 20.04"). As rpm the same versions are cleared. A row needs a word that says "this package is made by its maker alone", so that a plain bound holds for every build. Without it each up-to-date Elasticsearch on Debian gets three "unknown" lines.

## 5. What to build, in this order

| Step | Work | Opens | Hours [A] |
| --- | --- | --- | --- |
| 1 | **Rows for makers' packages.** A closed table: name in the record, package, way of writing versions, order of sources. The word for maker's packages from section 4. A list of rows that a person has corrected (section 6) | 56 flaws, 9 with ransomware | 2 |
| 2 | **Fact `apps`: version of a program in its directory.** A closed table of programs: how a running process, a unit or a usual path leads to the directory, which one file is read, which pattern gives the version. Never the whole file. Atlassian, ManageEngine, Drupal, TeamCity, PaperCut, SimpleHelp, FreePBX, Nagios, WordPress plugins, Java | 133 flaws, 39 with ransomware | 2, then 0.3 to 1 for each program |
| 3 | **Fact `libs`: libraries of applications** (jar, Python, npm, Composer), as in `docs/research/platforms/others.md` part I. Struts, Spring, GeoServer, Craft, Langflow, LiteLLM, Liferay, Metabase | 89 flaws, 13 with ransomware | 4 |
| 4 | **Oracle's inventory.** Product line, patch set and its date, rule of 45 days (section 8, WebLogic) | 21 flaws, 3 with ransomware | 1 |
| 5 | **Windows: list of programs and file versions** as fact `parts`, one table for product and file. Veeam, Apex One, ScreenConnect, SmarterMail, Kaseya, Qlik, Backup Exec, Sitecore, Telerik | 110 flaws, 34 with ransomware | 1.5, after the Windows source runs |
| 6 | **Interfaces with a login**: N-central, MiCollab, BeyondTrust, LoadMaster | 50 flaws, 6 with ransomware | 1 each, when somebody can show the machine |

Steps 2 and 3 need the same thing first: the directory. The engine finds processes and units today (`instances`), and that list is the way. A search over the whole disk is the fallback, with the limits of the care contract.

Most checks here are `package-only`. A condition is worth it for a few, and mostly as a remark that raises the finding, not as "not exposed": Tomcat `readonly` (can be read today), Craft `register_argc_argv` (can be read today), Webmin `passwd_mode` (today), MongoDB compressors (today), Airflow (today), JBoss consoles, TeamCity patch plugin, SAML of ManageEngine and IBM, OIDC of SimpleHelp.

## 6. Where the sources contradict each other

For 166 flaws both the CVE List and NVD name a first repaired version. 137 agree, 24 differ only in the way the number is written, 5 differ in fact [M]. Together with what the pages of the makers showed:

| Flaw | One says | The other says | What to do |
| --- | --- | --- | --- |
| CVE-2025-54948 Apex One | CVE List: repaired from 14.0.0.14039 | Trend Micro: "14039 and below" affected, repaired with 14081 [V] | **Never use the bound.** Type 14081 with the address, or say unknown |
| CVE-2026-82078, CVE-2026-81578 PaperCut | NVD: 24.1.9, 25.0.12, 26.0.4 | CVE List and PaperCut: 24.1.10, 25.0.13, 26.0.5. The lower ones are the emergency patches [V] | CVE List |
| CVE-2026-33017 Langflow | NVD: 1.8.2 | CVE List and GitHub: 1.9.0 | CVE List |
| CVE-2025-3935 ScreenConnect | CVE List: 25.2.3 | NVD: 25.2.4, and the maker calls its patch 25.2.4 [S] | 25.2.4 |
| CVE-2025-11953 React Native CLI | CVE List: 20.0.0 | NVD and GitHub: 19.1.2 and 20.0.0 | GitHub |
| CVE-2025-23209 Craft | CVE List: 5.5.5 | GitHub and NVD: 5.5.8 | the higher one |
| CVE-2020-17530 Struts | NVD: 2.5.30 | Apache: 2.5.26 [V] | Apache. 2.5.30 belongs to a later flaw |
| CVE-2017-12615 Tomcat | OSV: repaired in 7.0.79 | CVE List: 7.0.79 is open | CVE List |
| CVE-2023-2533 PaperCut | CVE List: "22.0.10 below 2.1.1" | NVD: 22.1.1 | NVD |
| CVE-2019-2725 WebLogic | CVE List names only ACSLS 8.5 | WebLogic is what is attacked | WebLogic by hand |
| CVE-2019-1003030 Jenkins | CISA: Matrix Project plugin | CVE List: Pipeline: Groovy plugin 2.63 | CVE List |
| CVE-2025-34026 Versa Concerto | CVE List: 12.1.2 to 12.2.0 open | NVD: also everything before 12.1.2 | a person |

A rule for the row maker follows [D]: a bound that equals a version which another source calls open is thrown away.

## 7. Traps that come back

| Trap | Where | What to say |
| --- | --- | --- |
| **The repair leaves the version as it was** | BeyondTrust patches BT24-10 and BT26-02, SimpleHelp 5.4.10 and 5.3.9, TeamCity plugin, Apex One FixTool, Veeam `P20230223`, Telerik patched DLL, SolarWinds hotfixes, Confluence `web.xml`, GeoServer jars, Oracle, SAP | "Affected, unless the maker's patch is in place", and name the place where a person sees it. Read that place where it is a file |
| Update only changes the default | Airflow CVE-2020-13927 | Version alone must not clear. The setting has to be read |
| The repair was not complete | N-central CVE-2026-18556 and 18577, DNN, Web Help Desk (three times), OFBiz (three times), Struts | Each flaw keeps its own bound. Never carry over |
| The account or key stays | Questions for Confluence, Gladinet and Sitecore keys in `web.config`, Craft | Say it in the text of the finding |
| Attackers change the displayed version | CrushFTP [V] | Read the program, not the page |
| Several branches in one text field | JetBrains, Adobe, ServiceNow, WSO2, Atlassian | A reader rule per maker, with a test on all its records |
| The same version in two ways of counting | MOVEit 2023.0 and 15.0, cPanel `11.110` and `110`, Liferay, Metabase `x.58.24` for 0.58.24 and 1.58.24 | Table per product |
| One product inside of another | Struts, Spring, Telerik, WebLogic parts | `potential` until a process uses it, and the maker of the outer product decides |
| Only a finder's test version | ZDI records of PaperCut and Langflow | Not a bound |

## 8. Product by product

### Synacor Zimbra (`zimbra`)

19 flaws, 6 with ransomware. When: now. 1.5 h. 2018-6882*, 2019-9621, 2019-9670, 2020-7796, 2022-24682*, 2022-27924*, 2022-27925*, 2022-27926, 2022-37042*, 2022-41352*, 2023-34192, 2023-37580, 2024-27443, 2024-45519, 2025-27915, 2025-48700, 2025-66376, 2025-68645, 2026-73570

- **Inside:** Package `zimbra-patch` in dpkg or rpm. Its version carries the patch: `9.0.0.1724300725.p41-2` is patch 41, `10.1.13.1761924917-2` is 10.1.13 [V https://wiki.zimbra.com/wiki/Zimbra_Releases/9.0.0/P41 and .../10.1.13]. `zmcontrol -v` prints the same [S forum]. An ordinary account can read the package list.
- **Outside:** "A Zimbra answers here". The version is not expected in the login page [A].
- **What is repaired (green):** CVE List names a repaired version for 2 of 19. NVD has it for 11 more and lists every patch level for 6. The package version for each patch stands in the release pages (21 of 22 pages that were opened gave it [M]). They are "All rights reserved" [V]: facts only, typed by a person. Best source per flaw: `nvd:fixed` 11, `nvd:listed` 6, `cve-list:fixed` 2.
- **Setting:** `package-only` today. CVE-2026-73570 needs the package `zimbra-snmp` and SNMP notifications [record, V https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.20]: a condition over a second package would do. CVE-2022-41352: `pax` missing [record].
- **Lab:** No official image (Docker Hub answers 404 for `zimbra/zimbra` [M]). Trial of 10.1 with a licence key [A], open source builds of 10.1.
- **Traps:** Patch level is not in the version of `zimbra-core`. MTA and proxy have patch packages of their own (`zimbra-mta-patch`). Lines before 8.8 were patched without a package: 8.6.0, 8.7.11 give "version unknown". Builds by third parties of the open source edition.

### Mitel MiCollab (`mitel-micollab`)

16 flaws, 2 with ransomware. When: device. 2 h. 2022-26143, 2024-41713*, 2024-55550*, 2026-133275, 2026-133303, 2026-133311, 2026-133323, 2026-133324, 2026-146857, 2026-146859, 2026-146868, 2026-146879, 2026-146888, 2026-155111, 2026-155112, 2026-155117

- **Inside:** Server manager, page "Install Applications", list of blades with versions [S PDF "MiCollab MSL Server Manager" 10.2, mitel.com]. The system is Mitel Standard Linux. SSH exists, root is off by default and Mitel advises to leave it off [S "MiCollab Security Guidelines" 9.8].
- **Outside:** "A MiCollab answers here", nothing about the version [A].
- **What is repaired (green):** CVE List: 8 of 16 name the repaired build `10.3 HF1 (10.3.0.105)`, 5 name the last open one `10.3 (10.3.0.18)`, 3 older ones have no version. NVD fills the 3. Checked with Mitel: "Upgrade to MiCollab 10.3 HF1 (10.3.0.105) or later" [V https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015]. Best source per flaw: `cve-list:fixed` 8, `cve-list:last` 5, `nvd:last` 2, `nvd:fixed` 1.
- **Setting:** Version decides. The flaws sit in the parts NuPoint and AWV, and whether these are installed is worth a line in the report. `device-version-and-setting`.
- **Lab:** None. A partner or a customer has to show one, or record the answer of the page.
- **Traps:** One text field holds name, hotfix and build: the reader has to take the build in brackets. HF1 brings hardening steps that a person has to do by hand [V], the version does not show them. The same flaw is in MiVoice Business SVI with another number (R2.1.0.9-6).

### Oracle WebLogic Server (with Coherence) (`oracle-weblogic`)

13 flaws, 2 with ransomware. When: new fact. 2.5 h. 2017-3506, 2017-10271*, 2018-2628, 2019-2725*, 2020-2551, 2020-2555, 2020-2883, 2020-14644, 2020-14750, 2020-14882, 2020-14883, 2023-21839, 2024-21182

- **Inside:** `/etc/oraInst.loc` points to the central inventory, which lists every Oracle home [S docs.oracle.com, "Installing Software with the Oracle Universal Installer"]. In the home the inventory names the patches, `OPatch/opatch lsinventory` prints them [S oracle.com tutorial]. The repaired state is the entry `WLS PATCH SET UPDATE 14.1.2.0.261025` [V https://docs.oracle.com/en/cloud/paas/weblogic-cloud/user/patches.html]. Reading files beats starting OPatch.
- **Outside:** "A WebLogic answers here", and the release line when the console page shows it. Never a patch level.
- **What is repaired (green):** CVE List: product line only (`12.2.1.4.0`), for 0 of 13 a repaired version. The repair is a patch set update. Its last number is a date, and it belongs to the update day of Oracle: in 34 of the 35 readable pairs of the public page (2024-10 to 2026-11) it lies 13 to 41 days before that day, and the older sets at least 49 days [M]. In the last pair there was no new set in that month (54 days). So "patch set at most 45 days older than the record" says repaired, and more than that says affected, without a table of Oracle. For the 13 flaws here every set since July 2024 will do. Best source per flaw: `vendor:patch` 13.
- **Setting:** For CVE-2017-3506, 2017-10271 and 2019-2725 the application `wls-wsat` or `_async` has to be deployed, for CVE-2020-14882, 14883 and 14750 the console [A]. `server-setting` after a new format for `config.xml`.
- **Lab:** Container of Oracle's registry, free for developers after login [A].
- **Traps:** The version never changes with a patch. CVE-2019-2725 names another product (ACSLS) in its record. Alerts between two update days (CVE-2019-2725, 2020-14750) come as single patches first. 10.3.6 used another patch tool (`bsu`) [V https://docs.oracle.com/en/middleware/fusion-middleware/weblogic-server/14.1.2/wlzdt/patching-existing-weblogic-server-installation.html]. Lines out of support get no public patch: affected for good.

### SAP NetWeaver (Java and ABAP) (`sap-netweaver`)

13 flaws, 2 with ransomware. When: later. 4 h. 2010-5326, 2016-2386, 2016-2388, 2016-3976, 2016-9563, 2017-12637, 2020-6287, 2021-38163, 2022-22536, 2025-31324*, 2025-42884, 2025-42999*, 2026-120017

- **Inside:** Kernel: `sapcontrol`, function `GetVersionInfo` [S community.sap.com]. ABAP: component and support package level, from the system itself. Java: list of components with support package and patch (`VCFRAMEWORK 7.50 SP.. PL..`) [A].
- **Outside:** "An SAP system answers here". No version.
- **What is repaired (no):** CVE List: component and release (`VCFRAMEWORK 7.50`), never the repaired patch, 0 of 13. That stands in SAP notes behind a login. robots.txt of help.sap.com and support.sap.com refuses programs [V], so nothing was opened and nothing may be fetched. Best source per flaw: `vendor:patch` 13.
- **Setting:** For CVE-2025-31324 and 42999 the optional component Visual Composer has to be installed. That alone is worth a finding: "the part is there, look at SAP note ...". It is `version_unknown`, never "affected".
- **Lab:** ABAP trial as a container [A]. No free Java system is known.
- **Traps:** The component stays 7.50, only its patch level moves. A note can be applied by hand without any new version. Kernel and components are updated apart from each other.

### Trend Micro Apex One, OfficeScan, Worry-Free (`trend-apex-one`)

11 flaws, 0 with ransomware. When: Windows. 2 h. 2019-18187, 2020-8467, 2020-8468, 2020-8599, 2020-24557, 2021-36741, 2021-36742, 2022-40139, 2023-41179, 2025-54948, 2026-34926

- **Inside:** Server: `HKLM\SOFTWARE\Wow6432Node\TrendMicro\OfficeScan\service\Information`, values `Server_Version` and `Server_Build` [V https://files.trendmicro.com/documentation/readme/Apex%20One/2020/apex_one_2019_win_p_b12902_EN_patch_service_pack_Readme.html]. Agent: `...\TrendMicro\PC-cillinNTCorp\CurrentVersion\Misc.\BuildNum` [V https://success.trendmicro.com/en-US/solution/KA-0001966].
- **Outside:** Nothing about the version.
- **What is repaired (no):** CVE List: 2 of 11 with a right build, 8 with the words "2019", **1 with a wrong one**: CVE-2025-54948 says "below 14.0.0.14039", the maker says "14039 and below" and repairs it with 14081 [V https://success.trendmicro.com/en-US/solution/KA-0020652]. Taken as it is, that row would call an open server repaired. Trend's terms allow no commercial use of its site (register no. 94). Best source per flaw: `vendor:patch` 9, `cve-list:fixed` 2.
- **Setting:** Management server or agent: which of the two is meant differs from flaw to flaw. `windows-build-and-setting`.
- **Lab:** Trial of 30 days on Windows Server [A].
- **Traps:** A repair tool (FixTool_Aug2025) closes the hole and leaves the build as it was [V]. Patch 17079 was withdrawn for existing servers and replaced by 18012 [V https://success.trendmicro.com/en-US/solution/KA-0023430]. The cloud edition has other numbers.

### Oracle Java 5, 6 and 7 (`oracle-java`)

10 flaws, 6 with ransomware. When: new fact. 1 h. 2010-0840, 2011-3544, 2012-0507*, 2012-1723*, 2012-4681*, 2012-5076, 2013-0422*, 2013-0431*, 2013-2423, 2013-2465*

- **Inside:** File `release` in the Java directory, on Windows also `HKLM\SOFTWARE\JavaSoft`. The process list finds the directories in use [A].
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 0 of 10. NVD lists every update by name (`1.7.0 update 21`), which is enough. One row does it all: Java 7 before update 25, Java 6 before update 51 [A, to be derived from the lists by code]. Best source per flaw: `nvd:listed` 10.
- **Setting:** All ten need a browser or a downloaded program that runs untrusted code. On a server without a browser plug-in the finding stays "old Java, out of support". `file-setting` later.
- **Lab:** Old builds behind a login at Oracle. Written facts are enough.
- **Traps:** OpenJDK of a distribution is judged by the distribution only. Several Java directories side by side, inside of applications too.

### Apache Struts 1 and 2 (`apache-struts`)

9 flaws, 1 with ransomware. When: new fact. 1 h. 2006-1547, 2012-0391, 2013-2251, 2016-3081, 2017-5638*, 2017-9791, 2017-9805, 2018-11776, 2020-17530

- **Inside:** Library `struts2-core-*.jar` in `WEB-INF/lib`, version from `META-INF/maven/org.apache.struts/struts2-core/pom.properties` [V https://maven.apache.org/shared/maven-archiver/index.html].
- **Outside:** Nothing. A test from outside would be an attack.
- **What is repaired (green):** CVE List: 2 of 9 name the repair in words, 2 the last open version, 5 nothing usable. GitHub advisories (OSV) name the repair for 5, NVD fills the rest. Best source per flaw: `nvd:fixed` 3, `osv:fixed` 3, `cve-list:fixed` 2, `nvd:listed` 1.
- **Setting:** CVE-2017-9805 needs `struts2-rest-plugin`, CVE-2017-9791 `struts2-struts1-plugin`: the second library is the condition. CVE-2016-3081 needs Dynamic Method Invocation in `struts.xml` [record]. `program-module` over libraries.
- **Lab:** Tomcat image and the jars of Maven Central, free.
- **Traps:** NVD says 2.5.30 for CVE-2020-17530, Apache says 2.5.26 [V https://cwiki.apache.org/confluence/display/WW/S2-061]. Struts sits inside of other products: a jar in a folder is `potential` until a process has it open. Nested archives (WAR in EAR).

### Atlassian Confluence (`atlassian-confluence`)

9 flaws, 7 with ransomware. When: new fact. 1.5 h. 2019-3396*, 2019-3398, 2021-26084*, 2021-26085*, 2022-26134*, 2022-26138, 2023-22515*, 2023-22518*, 2023-22527*

- **Inside:** `<buildNumber>` in `confluence.cfg.xml` of the home directory [V https://confluence.atlassian.com/confkb/confluence-will-not-start-up-because-the-build-number-in-the-home-directory-doesn-t-match-the-build-number-in-the-database-after-upgrade-376834096.html]. The version itself is in a `pom.properties` under the installation directory [S community]. The home directory is named in `confluence/WEB-INF/classes/confluence-init.properties` [V https://confluence.atlassian.com/doc/confluence-home-and-other-important-directories-590259707.html].
- **Outside:** The page footer names the version: "Powered by Atlassian Confluence 4.2.12" [V https://support.atlassian.com/confluence/kb/how-to-determine-the-confluence-version/]. `potential`.
- **What is repaired (green):** CVE List alone is enough for 9 of 9. Atlassian writes several styles ("unspecified below 7.4.17", ">= 8.5.4 unaffected"): two small reader rules. Best source per flaw: `cve-list:fixed` 8, `cve-list:exact` 1.
- **Setting:** None for eight. CVE-2022-26138 is an app (Questions for Confluence, three versions) and an account that it made: "if the account is manually deleted, the app must also be updated or uninstalled" [V https://confluence.atlassian.com/doc/questions-for-confluence-security-advisory-2022-07-20-1142446709.html].
- **Lab:** Official image `atlassian/confluence` [M], trial licence for 30 days [A].
- **Traps:** Interim repairs in `web.xml` (CVE-2023-22515) [V] leave the version as it is. The build number needs a table, the version file does not. Data Center and Server have the same numbers.

### Zoho ManageEngine (ServiceDesk Plus, ADSelfService Plus, Endpoint Central, PAM) (`zoho-manageengine`)

9 flaws, 2 with ransomware. When: new fact. 2.5 h. 2019-8394, 2020-10189, 2021-37415, 2021-40539*, 2021-44077, 2021-44515, 2022-28810, 2022-35405, 2022-47966*

- **Inside:** `conf/product.conf`, `product.build_number` [V https://www.manageengine.com/products/ad-manager/admanager-kb/how-to-check-admanager-plus-current-build-number-architecture.html]. ServiceDesk Plus: `conf/buildInfo.xml` [V https://www.manageengine.com/products/service-desk/on-premises/faq/upgrade-installation-backup.html]. Others of the family [A].
- **Outside:** Name of the product on the login page. The build only sometimes [A].
- **What is repaired (green):** CVE List: 0 of 9, all written by MITRE without a version. NVD has all 9. Best source per flaw: `nvd:fixed` 8, `nvd:listed` 1.
- **Setting:** CVE-2022-47966 only counts with SAML single sign-on, and for the products with ** "if SAML-based SSO is configured at least once in the past, regardless of the current" state [V https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html]. So "off today" is no safe answer. `setting-combination`, never "not exposed".
- **Lab:** Trials and free editions for Windows and Linux [A].
- **Traps:** 23 lines of products share CVE-2022-47966, each with a build of its own [V]. Build numbers have no dots in some products and three in others.

### Drupal core (`drupal`)

8 flaws, 2 with ransomware. When: new fact. 0.7 h. 2018-7600*, 2018-7602*, 2019-6340, 2020-13671, 2026-9082, 2026-132165, 2026-136716, 2026-154269

- **Inside:** `const VERSION` in `core/lib/Drupal.php` [V https://raw.githubusercontent.com/drupal/drupal/11.x/core/lib/Drupal.php], Drupal 7 in `includes/bootstrap.inc` [A]. With Composer `vendor/composer/installed.json`.
- **Outside:** Major version from the generator line of the page [A]. `potential` at most.
- **What is repaired (green):** CVE List alone is enough for 8 of 8: the Drupal team writes its own ranges. Same data under MIT in its advisory database (register no. 108). Best source per flaw: `cve-list:fixed` 8.
- **Setting:** CVE-2019-6340 needs a web services module [record]: the list of active modules is in the database. Until then `package-only`.
- **Lab:** Image `drupal` of Docker [M], free.
- **Traps:** The web root is not known: it comes from the settings of the web server. Paid support for Drupal 7 repairs without a new version. The Debian package `drupal7` is judged by Debian.

### Langflow (own flaws and one of IBM) (`langflow`)

6 flaws, 1 with ransomware. When: new fact. 0.7 h. 2025-3248*, 2025-34291, 2026-0770, 2026-9198, 2026-33017, 2026-55255

- **Inside:** Python package `langflow`, `*.dist-info/METADATA` in its virtual environment or container.
- **Outside:** Name of the program. The version needs a key since 1.5 for most addresses [V https://docs.langflow.org/api-reference-api-examples, about keys].
- **What is repaired (green):** CVE List is enough for 3 of 6. OSV and NVD fill 2. CVE-2026-0770 names only the version on which the finder tried it. Best source per flaw: `cve-list:fixed` 3, `osv:fixed` 1, `nvd:last` 1, `nvd:fixed` 1.
- **Setting:** CVE-2026-33017 is open to strangers while `AUTO_LOGIN` is true, which is the default [OSV record GHSA-vwmf-pq79-vjvx]. `server-setting` over an environment variable.
- **Lab:** Image `langflowai/langflow` [M].
- **Traps:** Sources disagree for CVE-2026-33017: CVE List and GitHub 1.9.0, NVD 1.8.2. Runs mostly in containers.

### GeoServer (OSGeo) (`geoserver`)

5 flaws, 0 with ransomware. When: new fact. 0.7 h. 2022-24816, 2024-36401, 2025-58360, 2026-120705, 2026-129243

- **Inside:** Libraries in `WEB-INF/lib`: `gs-main-*.jar` for GeoServer, `gt-*.jar` for GeoTools, `jt-jiffle-*.jar` for JAI-EXT.
- **Outside:** Name of the program. The version page needs a login [A].
- **What is repaired (green):** CVE List alone is enough for 5 of 5, GitHub agrees. Best source per flaw: `cve-list:fixed` 5.
- **Setting:** None that clears it: "against a default GeoServer installation" [OSV record GHSA-6jj6-gm7p-fcvv]. Removing `gt-complex-*.jar` is the maker's way without an update [same]: a missing library is a fact that can be read.
- **Lab:** Image `kartoza/geoserver` [M], free.
- **Traps:** Two number systems in one record (33.7 is GeoTools, 2.27.7 GeoServer): the reader has to take the right one. Patched jars can be dropped into old releases [S].

### GitLab (`gitlab`)

5 flaws, 1 with ransomware. When: now. 0.5 h. 2021-22175, 2021-22205*, 2021-39935, 2023-7028, 2026-85706

- **Inside:** Package `gitlab-ee` or `gitlab-ce` [V https://docs.gitlab.com/update/package/]. In a container the file `VERSION` of the program [A].
- **Outside:** Name only. `GET /api/v4/version` needs a token [V https://docs.gitlab.com/api/version/].
- **What is repaired (green):** CVE List alone is enough for 5 of 5. GitLab writes every branch. Best source per flaw: `cve-list:fixed` 5.
- **Setting:** None. `package-only`.
- **Lab:** Image `gitlab/gitlab-ee` [M]. Needs 4 GB of memory [A].
- **Traps:** Self-built installations have no package.

### Ivanti Endpoint Manager, core server (`ivanti-epm`)

5 flaws, 0 with ransomware. When: Windows. 1.5 h. 2024-13159, 2024-13160, 2024-13161, 2024-29824, 2026-1603

- **Inside:** File versions of its DLLs: the readme of each update lists them, for example `11.0.6.1676` for 2024 SU2 [V https://download.ivanti.com/downloads/Readme/Pages/EPM2024-SU2.html].
- **Outside:** Nothing.
- **What is repaired (facts only):** CVE List names the repaired update for 4 of 5, in words ("2024 SU5", "2024 January-2025 Security Update"), not as a number. Which DLL has which number stands in the readmes: facts only. Best source per flaw: `cve-list:fixed` 4, `nvd:fixed` 1.
- **Setting:** Core server, not the agent. `windows-build-and-setting`.
- **Lab:** Trial after a form [A].
- **Traps:** Monthly security updates change single DLLs and not the product version. One file is not enough: several have to be compared.

### Jenkins and plugins (`jenkins`)

5 flaws, 0 with ransomware. When: now 3, new fact 2. 1 h. 2015-5317, 2017-1000353, 2018-1000861, 2019-1003029, 2019-1003030

- **Inside:** Package `jenkins` [V https://www.jenkins.io/doc/book/installing/linux/]. Without a package `Jenkins-Version` in the manifest of `jenkins.war` [A]. Plugins: `JENKINS_HOME/plugins/<name>.jpi` [V https://www.jenkins.io/doc/book/managing/plugins/], version in the manifest.
- **Outside:** Header `X-Jenkins` names the version to a stranger [N outside.md 4.1]. `potential`.
- **What is repaired (green):** CVE List: 0 of 5 with a repair, 2 with the last open version. GitHub (OSV) has 4 of 5, NVD the last. Best source per flaw: `osv:fixed` 4, `nvd:last` 1.
- **Setting:** Version for the core. For the two plugins: installed or not.
- **Lab:** Image `jenkins/jenkins` [M].
- **Traps:** Two lines (long term and weekly) with ranges that overlap when they are read from NVD: 2.46.2 is repaired, 2.50 is not. The trial gave wrong alarms with NVD and right answers with OSV [M]. CVE-2019-1003030 is listed by CISA as "Matrix Project", the record says "Pipeline: Groovy".

### N-able N-central (`n-able-n-central`)

5 flaws, 0 with ransomware. When: device. 1.5 h. 2025-8875, 2025-8876, 2026-18556, 2026-18577, 2026-86218

- **Inside:** Appliance without a shell for customers [A]. Interface: `GET /api/server-info/extra`, "information about the version of different systems in N-central" [V https://developer.n-able.com/n-central/reference/apiextra, marked as preview].
- **Outside:** The same address may answer a stranger [S: the variant with a login is a second one]. The build would be exact, still `potential`.
- **What is repaired (green):** CVE List is enough for 4 of 5 (`2026.3.1.14`), and names the last open one for the fifth. Checked: 2026.3 HF1 is build 2026.3.1.7 [V release notes]. Best source per flaw: `cve-list:fixed` 4, `cve-list:last` 1.
- **Setting:** Version decides.
- **Lab:** Trial of 30 days as a virtual machine [A].
- **Traps:** CVE-2026-18577 is the repair of a repair: whoever stopped at the version for CVE-2026-18556 is open. NVD writes "2026.3 hotfix 3" and loses the build.

### PaperCut NG and MF (`papercut`)

5 flaws, 2 with ransomware. When: new fact. 1 h. 2023-2533, 2023-27350*, 2023-27351*, 2026-81578, 2026-82078

- **Inside:** Admin page, About, Version info [V https://www.papercut.com/kb/Main/how-to-check-version-numbers/]. As a file: the start lines of `server/logs/server.log` [V same page]. A version file for the server itself was not found. On Windows the entry in the list of programs [A].
- **Outside:** Login page names the version in some releases [A]. The health interface needs a key [S].
- **What is repaired (green):** CVE List is enough for 2 of 5, the two of 2026. The two of 2023 with ransomware name only the build on which the finder tried it, and the third has a broken range. NVD has the ranges of all three. Best source per flaw: `nvd:fixed` 3, `cve-list:fixed` 2.
- **Setting:** Version decides.
- **Lab:** Trial of 40 days for Windows, Linux and macOS [A].
- **Traps:** Three emergency patches came before the repaired versions 24.1.10, 25.0.13 and 26.0.5 [V https://www.papercut.com/kb/Main/security-bulletin-27-aug-2026-urgent-security-advisory/]. The record was moved up to these, NVD still says 24.1.9, 25.0.12 and 26.0.4. The range for CVE-2023-2533 is broken ("22.0.10 below 2.1.1").

### Plex Media Server (`plex`)

5 flaws, 0 with ransomware. When: now 4, Windows 1. 0.5 h. 2020-5741, 2026-96652, 2026-96654, 2026-96655, 2026-96656

- **Inside:** Package `plexmediaserver` [V https://support.plex.tv/articles/235974187-enable-repository-updating-for-supported-linux-server-distributions/]. On Windows the list of programs.
- **Outside:** `GET /identity` returns the version [V https://developer.plex.tv/pms/], without a login according to its forum [S]. `potential`.
- **What is repaired (green):** CVE List alone is enough for 5 of 5. Best source per flaw: `cve-list:fixed` 5.
- **Setting:** None.
- **Lab:** Image `plexinc/pms-docker` [M], free.
- **Traps:** CVE-2020-5741 is for Windows only. On NAS systems it is a package of the NAS.

### Red Hat JBoss EAP 4 and 5, RichFaces, Seam (`redhat-jboss`)

5 flaws, 3 with ransomware. When: new fact. 1.5 h. 2010-0738*, 2010-1428*, 2010-1871, 2017-12149*, 2018-14667

- **Inside:** `run.sh -V` for EAP 5 [S docs.redhat.com]. Better the libraries: `jbossweb`, `richfaces-impl-*.jar`, `jboss-seam-*.jar` with their manifest.
- **Outside:** Nothing true about the patch.
- **What is repaired (green):** CVE List: last open version for RichFaces, nothing for four. The repairs are cumulative patches in Red Hat's advisories (CC BY 4.0). Best source per flaw: `vendor:patch` 4, `cve-list:last` 1.
- **Setting:** CVE-2010-0738 and 1428: the consoles `jmx-console` and `web-console` are deployed and not protected. CVE-2017-12149: `http-invoker.sar` is deployed. A missing folder is a safe fact. `file-setting`.
- **Lab:** JBoss AS 4 to 6 as free archives [A].
- **Traps:** Out of support for years: the finding says so first. Folders can be deployed twice (`server/default`, `server/all`).

### SolarWinds Web Help Desk (`solarwinds-whd`)

5 flaws, 1 with ransomware. When: new fact. 1.5 h. 2024-28986, 2024-28987, 2025-26399*, 2025-40536, 2025-40551

- **Inside:** Page Setup, General, System Information [V https://documentation.solarwinds.com/en/success_center/whd/content/helpdeskviewsysteminfo.htm]. A file with the version was not found: the lab has to show it.
- **Outside:** The footer of the admin console names the version, after login [V https://support.solarwinds.com/SuccessCenter/s/article/Check-the-version-of-non-Orion-Platform-products].
- **What is repaired (green):** CVE List names the last open version for 5 of 5, in words ("12.8.8 HF1 and below"). NVD has the repair for 3. Best source per flaw: `nvd:fixed` 3, `cve-list:last` 2.
- **Setting:** Version and hotfix.
- **Lab:** Trial of 14 days [A].
- **Traps:** Hotfixes replace single jars and the version keeps its number: 12.8.3 with HF1, HF2, 12.8.7 with HF1. CVE-2025-26399 is the third repair of the same hole.

### JetBrains TeamCity (`teamcity`)

5 flaws, 4 with ransomware. When: new fact. 1 h. 2023-42793*, 2024-27198*, 2024-27199*, 2026-63077*, 2026-136858

- **Inside:** File `BUILD_<number>` in the TeamCity directory: "TeamCity server application build number" [V https://www.jetbrains.com/help/teamcity/teamcity-home-directory.html]. Only its name has to be read. Build to version needs a small table (194451 is 2025.07 EAP) [V https://www.jetbrains.com/help/teamcity/rest/server.html].
- **Outside:** The login page names version and build in its footer [A]. `potential`.
- **What is repaired (green):** CVE List alone is enough for 5 of 5. Two write three versions into one field ("2026.3, 2026.2.3, 2026.1.7"): the reader splits them into branches. Best source per flaw: `cve-list:fixed` 5.
- **Setting:** None. A plugin with the repair makes an old version safe, see traps.
- **Lab:** Image `jetbrains/teamcity-server` [M], a free edition exists [A].
- **Traps:** JetBrains gives out a security patch plugin for versions that cannot be updated [V https://blog.jetbrains.com/teamcity/2026/12/cve-2026-136858/], and new versions install it by themselves. The build stays. The plugin folder has to be read, or the answer is "affected, unless the patch plugin is there".

### Accellion FTA (`accellion-fta`)

4 flaws, 4 with ransomware. When: never. 0.1 h. 2021-27101*, 2021-27102*, 2021-27103*, 2021-27104*

- **Inside:** Appliance, version in the admin page (`9_12_416`).
- **Outside:** Name only.
- **What is repaired (green):** CVE List: 0 of 4. NVD: last open version for 3. Best source per flaw: `nvd:last` 3, `nvd:fixed` 1.
- **Setting:** None needed.
- **Lab:** None.
- **Traps:** Out of support since April 30, 2021 [V https://www.accellion.com/products/fta/]. One rule is enough: whoever still runs it has to switch it off.

### Acronis Backup plugin for cPanel, Plesk, DirectAdmin (`acronis-cpanel`)

4 flaws, 0 with ransomware. When: now. 0.7 h. 2026-87886, 2026-87887, 2026-152070, 2026-152079

- **Inside:** Package `acronis-backup-cpanel` [S care.acronis.com and dl.acronis.com]. Names for Plesk and DirectAdmin not found.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List alone is enough for 4 of 4 (`1.9.3.1039`). Best source per flaw: `cve-list:fixed` 4.
- **Setting:** Installed or not.
- **Lab:** Needs a cPanel licence. Written facts are enough.
- **Traps:** NVD writes "1.9.3 hotfix 4" and loses the build. Line 1.9.4 is open where 1.9.3 is repaired: two ranges. How the rpm writes the build (dot or dash) has to be seen once.

### JFrog Artifactory (`artifactory`)

4 flaws, 0 with ransomware. When: now. 0.7 h. 2026-42016, 2026-42018, 2026-66384, 2026-82329

- **Inside:** Package `jfrog-artifactory-pro` and its sisters (`-oss`, `-cpp-ce`, `-jcr`) [A, the page did not open]. Without a package the file `artifactory.properties` [A].
- **Outside:** `GET /artifactory/api/system/version` [V https://jfrog.com/help/r/jfrog-rest-apis/version-and-add-ons-information]. It asks for a valid user, anonymous access may be allowed [S]. `potential`.
- **What is repaired (green):** CVE List alone is enough for 4 of 4, every branch. Best source per flaw: `cve-list:fixed` 4.
- **Setting:** Default configuration is open for CVE-2026-82329 [record].
- **Lab:** Trial, and a free edition as an image [A].
- **Traps:** CVE-2026-42016 names one repaired version and no branches: an older branch with a repair would look open.

### BeyondTrust Remote Support and Privileged Remote Access (`beyondtrust-rs-pra`)

4 flaws, 1 with ransomware. When: device. 1.5 h. 2024-12356, 2024-12686, 2026-1731*, 2026-102764

- **Inside:** Appliance. Page `/appliance` shows version and patches [S beyondtrust.com]. The interface needs an account.
- **Outside:** Name of the product.
- **What is repaired (green):** CVE List: last open version for 4 of 4, no repaired one. Best source per flaw: `cve-list:last` 3, `nvd:fixed` 1.
- **Setting:** Version and patch.
- **Lab:** Trial after a talk with sales [A].
- **Traps:** The patches BT24-10, BT24-11 and BT26-02 repair old versions without a new number. Later builds of the same line hold them: 25.1.7 "contains the built-in BT26-02, BT24-10, and BT24-11 security patches" [V https://docs.beyondtrust.com/rs/changelog/remote-support-25-1-7]. So the number alone says "affected" about repaired machines. Cloud systems were repaired by the maker.

### Craft CMS (`craft-cms`)

4 flaws, 0 with ransomware. When: new fact. 0.8 h. 2024-56145, 2025-23209, 2025-32432, 2025-35939

- **Inside:** `vendor/composer/installed.json`, package `craftcms/cms` [V https://raw.githubusercontent.com/craftcms/cms/5.x/composer.json for the name].
- **Outside:** Header `X-Powered-By: Craft CMS` without a version [A].
- **What is repaired (green):** CVE List alone is enough for 4 of 4. Best source per flaw: `cve-list:fixed` 4.
- **Setting:** CVE-2024-56145: only with `register_argc_argv` on in `php.ini` [OSV record GHSA-2p6p-9rc9-62j9]. The fact `php` can read that today. `server-setting`. CVE-2025-23209: only when the security key was stolen before [record]: nobody can see that.
- **Lab:** Free download, PHP image.
- **Traps:** CVE-2025-23209: the record says 5.5.5, GitHub and NVD 5.5.8.

### Gladinet CentreStack and Triofox (`gladinet`)

4 flaws, 0 with ransomware. When: Windows. 1 h. 2025-11371, 2025-12480, 2025-14611, 2025-30406

- **Inside:** File version of its programs or list of programs, four numbers (`16.12.10420.56791`) [A].
- **Outside:** Name only.
- **What is repaired (green):** CVE List is enough for 3 of 4 and names the last open one for the fourth. Best source per flaw: `cve-list:fixed` 3, `nvd:fixed` 1.
- **Setting:** CVE-2025-30406 and 14611 are fixed keys in the program. A key that the admin has changed in `web.config` helps for the first [A].
- **Lab:** Trial after a form [A].
- **Traps:** The same number is "repaired" for one flaw and "last open" for the next (16.7.10368.56560).

### Kentico Xperience 12 and 13 (`kentico-xperience`)

4 flaws, 0 with ransomware. When: Windows. 1.5 h. 2019-10068, 2025-2746, 2025-2747, 2025-2749

- **Inside:** File version of `CMS.*.dll` [A]. Database: `CMS_SettingsKey`, key `CMSHotfixVersion` [S devnet.kentico.com].
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: last open hotfix for 3 of 4 (`13.0.178`), nothing for the one of 2019. NVD has it. Best source per flaw: `cve-list:last` 3, `nvd:fixed` 1.
- **Setting:** All four are in the staging service: it has to be switched on [records, V https://docs.kentico.com/13/deploying-websites/content-staging/configuring-content-staging]. The setting is in the database.
- **Lab:** Trial for Windows [A].
- **Traps:** The hotfix number in the database and the one of the files can differ.

### Liferay Portal and DXP (`liferay`)

4 flaws, 0 with ransomware. When: new fact. 1 h. 2020-7961, 2024-25608, 2025-4388, 2025-4576

- **Inside:** Release bundle and the versions of its modules (`com.liferay.*` jars). `patching-tool info` for old DXP [S learn.liferay.com].
- **Outside:** Header `Liferay-Portal` can name edition and release [A].
- **What is repaired (green):** CVE List: last open version for 3 of 4. GitHub (OSV) has 4 of 4, but per module (`com.liferay.blogs.web` 6.0.139). Best source per flaw: `osv:fixed` 4.
- **Setting:** None.
- **Lab:** Image `liferay/portal` [M].
- **Traps:** Three ways to count: 7.4.3.132, 7.4 update 92, 2025.Q1.4. Hotfixes for paying customers leave the release as it is.

### LiteLLM (BerriAI) (`litellm`)

4 flaws, 0 with ransomware. When: new fact. 0.5 h. 2026-40217, 2026-42208, 2026-42271, 2026-59822

- **Inside:** Python package `litellm`.
- **Outside:** Hidden since 1.84 [S github.com/BerriAI/litellm-docs]. Before, `/health/readiness` told it.
- **What is repaired (green):** CVE List is enough for 3 of 4. CVE-2026-40217 has a commit as its version, GitHub has the range. Best source per flaw: `cve-list:fixed` 3, `osv:fixed` 1.
- **Setting:** CVE-2026-42208: `disable_error_logs: true` is the maker's way without an update [OSV record GHSA-r75f-5x8p-qvmc]. Only the proxy is meant, not the library.
- **Lab:** Free, PyPI.
- **Traps:** The library is in many programs that never start the proxy: `potential` until a process runs it.

### Nagios XI (`nagios-xi`)

4 flaws, 0 with ransomware. When: new fact. 0.7 h. 2019-15949, 2021-25296, 2021-25297, 2021-25298

- **Inside:** `/usr/local/nagiosxi/var/xiversion`, line `full=` [S support.nagios.com]. The path is outside of the engine's list today.
- **Outside:** Login page names the release [A].
- **What is repaired (green):** CVE List: 0 of 4. NVD: 1 repaired, 3 last open. Best source per flaw: `nvd:last` 3, `nvd:fixed` 1.
- **Setting:** None.
- **Lab:** Free for 7 nodes [A].
- **Traps:** New names since 2024 (`2024R1`): two number systems.

### Oracle E-Business Suite (`oracle-ebs`)

4 flaws, 3 with ransomware. When: later. 3 h. 2022-21587*, 2025-61882*, 2025-61884*, 2026-46817

- **Inside:** Release in the database, patches in `AD_BUGS` [A]. Oracle's own checker ETCC looks at the technology part [S blogs.oracle.com].
- **Outside:** Name only.
- **What is repaired (facts only):** CVE List: range of releases for 4 of 4, never the patch. Best source per flaw: `cve-list:last` 4.
- **Setting:** The payments, configurator, BI publisher and desktop integrator parts are always installed [A].
- **Lab:** None that is free.
- **Traps:** The release stays 12.2.x, a patch number decides. It stands in Oracle's support area. So the best answer is "affected release, patch not seen".

### ConnectWise ScreenConnect (`screenconnect`)

4 flaws, 2 with ransomware. When: Windows. 1 h. 2024-1708*, 2024-1709*, 2025-3935, 2026-84869

- **Inside:** List of programs on Windows, four numbers. Overview page of the console [S docs.connectwise.com].
- **Outside:** The header `Server` names the version [A, to be recorded in the lab]. `potential`.
- **What is repaired (green):** CVE List is enough for 4 of 4, one in words ("All versions prior to 26.6.5"). Best source per flaw: `cve-list:fixed` 4.
- **Setting:** Server, not the client that many PCs have.
- **Lab:** Trial for Windows [A].
- **Traps:** Server versions for Linux end in 2021 [S]: whoever has one is open for good. For CVE-2025-3935 the record says 25.2.3, NVD 25.2.4.

### SimpleHelp (`simplehelp`)

4 flaws, 3 with ransomware. When: new fact. 0.8 h. 2024-57726*, 2024-57727*, 2024-57728*, 2026-48558

- **Inside:** `Server Version v5.4.10` in the server log [V https://guides.simple-help.com/kb---security-vulnerabilities-01-2025]. The program directory [A].
- **Outside:** `/allversions` tells the version to a stranger [V https://guides.simple-help.com/kb---checking-the-version-and-build-of-your-simplehelp-server]. `potential`.
- **What is repaired (green):** CVE List: 1 of 4 (written in 2026), NVD the rest. Best source per flaw: `nvd:fixed` 3, `cve-list:fixed` 1.
- **Setting:** CVE-2026-48558 only with OIDC login [record]: `server-setting`.
- **Lab:** Trial for Linux and Windows [A].
- **Traps:** The makers patched 5.4.10 and 5.3.9 without a new number. The proof is the line `Patch 070125` in the log [V]. Without it the answer from outside is wrong for these two.

### Sitecore XP and XM (`sitecore`)

4 flaws, 1 with ransomware. When: Windows. 1.5 h. 2019-9874, 2019-9875, 2021-42237*, 2025-53690

- **Inside:** `sitecore/shell/sitecore.version.xml` in the web root [S support.sitecore.com KB0891209].
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 1 of 4 (last open 9.0). NVD fills the rest. Best source per flaw: `nvd:last` 2, `nvd:listed` 1, `cve-list:last` 1.
- **Setting:** CVE-2025-53690 is a sample key from old instructions in `web.config` [A]: version alone says too much. `file-setting` with a hash of the key, never the key.
- **Lab:** None that is free. Partners only [A].
- **Traps:** Repairs are single DLLs and configuration, the version stays.

### SolarWinds Serv-U (`solarwinds-serv-u`)

4 flaws, 1 with ransomware. When: Windows. 1 h. 2021-35211*, 2021-35247, 2024-28995, 2026-28318

- **Inside:** File version of `Serv-U.exe` [A]. Footer of its console [V https://support.solarwinds.com/SuccessCenter/s/article/Check-the-version-of-non-Orion-Platform-products].
- **Outside:** FTP and SSH greeting name the version when it is not hidden [A]. `potential`.
- **What is repaired (green):** CVE List: 2 of 4 repaired, 2 last open. All with hotfix in words. Best source per flaw: `cve-list:fixed` 2, `nvd:fixed` 2.
- **Setting:** None.
- **Lab:** Trial of 14 days, Windows and Linux [A].
- **Traps:** Hotfixes: "15.5.4" is open and "15.5.4 Hotfix 1" is repaired. Whether the file version shows it, only the lab can say.

### Spring (Cloud Function, Gateway, Config, Data) (`spring`)

4 flaws, 1 with ransomware. When: new fact. 0.7 h. 2018-1273*, 2020-5410, 2022-22947, 2022-22963

- **Inside:** Libraries `spring-cloud-function-context`, `spring-cloud-gateway-server`, `spring-cloud-config-server`, `spring-data-commons`, in Spring Boot archives under `BOOT-INF/lib`.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 3 of 4 in words. GitHub (OSV) has 4 of 4 as ranges. Best source per flaw: `cve-list:fixed` 3, `osv:fixed` 1.
- **Setting:** CVE-2022-22947 needs the gateway endpoint of the actuator switched on and reachable [record]: `file-setting` inside the archive.
- **Lab:** Maven Central, free.
- **Traps:** Jar in a jar. Other makers put these into their products.

### Telerik UI for ASP.NET AJAX (Progress) (`telerik-ui`)

4 flaws, 2 with ransomware. When: Windows. 1 h. 2017-9248, 2017-11317, 2017-11357*, 2019-18935*

- **Inside:** File version of `Telerik.Web.UI.dll` in `bin` of each web application.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 0 of 4. NVD has 4 of 4. Best source per flaw: `nvd:fixed` 2, `nvd:last` 2.
- **Setting:** Own keys in `web.config` (`Telerik.AsyncUpload.ConfigurationEncryptionKey`) lower the risk, the maker says only the update prevents it.
- **Lab:** Trial [A].
- **Traps:** Patched DLLs of old versions keep the number. They say `Telerik.Web.UI.Patch` in their description [S telerik.com]. "Only the upgrade to R1 2020 (2020.1.114)" repairs CVE-2019-18935 [V https://www.telerik.com/products/aspnet-ajax/documentation/knowledge-base/common-cryptographic-weakness]. Sits in Sitefinity, DNN, Report Server and own programs.

### Veeam Backup & Replication (`veeam-backup`)

4 flaws, 4 with ransomware. When: Windows. 1 h. 2022-26500*, 2022-26501*, 2023-27532*, 2024-40711*

- **Inside:** File version of `Veeam.Backup.Core.dll` [A], number as in https://www.veeam.com/kb2680 [V].
- **Outside:** Nothing without a login [A].
- **What is repaired (green):** CVE List: 1 of 4 repaired in words, 1 last open. NVD has the build for all 4. Best source per flaw: `nvd:fixed` 3, `cve-list:fixed` 1.
- **Setting:** None.
- **Lab:** Community edition, free [A].
- **Traps:** Patches like `12.0.0.1420 P20230223` keep the build and add a date [V KB2680]. Without the P the answer for exactly this build is unknown. The console sits on other PCs than the server.

### Apache OFBiz (`apache-ofbiz`)

3 flaws, 0 with ransomware. When: new fact. 0.7 h. 2024-32113, 2024-38856, 2024-45195

- **Inside:** File `VERSION` in its directory. The branch says only `18.12` there [M https://raw.githubusercontent.com/apache/ofbiz-framework/release18.12/VERSION], a release has to be looked at.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 2 of 3 repaired, 1 last open. Best source per flaw: `cve-list:fixed` 2, `nvd:fixed` 1.
- **Setting:** None.
- **Lab:** No official image (404 [M]). Free archives.
- **Traps:** Three repairs of the same hole in five months (18.12.13, .15, .16).

### Veritas Backup Exec Agent (`backup-exec-agent`)

3 flaws, 3 with ransomware. When: Windows. 0.7 h. 2021-27876*, 2021-27877*, 2021-27878*

- **Inside:** File version of `beremote.exe` in `...\Backup Exec\RAWS` [S veritas.com 100004704, the page asks for a login].
- **Outside:** The agent answers on its port. Asking its version is not wanted.
- **What is repaired (green):** CVE List: 0 of 3. NVD: below 21.2. Best source per flaw: `nvd:fixed` 3.
- **Setting:** None.
- **Lab:** Trial [A].
- **Traps:** Sits on many servers, not only on the backup server. Linux agents have another place.

### CrushFTP (`crushftp`)

3 flaws, 2 with ransomware. When: new fact. 0.8 h. 2024-4040, 2025-31161*, 2025-54309*

- **Inside:** Version in its own program directory (`CrushFTP.jar`) [A].
- **Outside:** Nothing.
- **What is repaired (green):** CVE List alone is enough for 3 of 3 (`11.3.4_23`). Best source per flaw: `cve-list:fixed` 3.
- **Setting:** CVE-2025-54309 only without a DMZ in front [record]: cannot be seen on the machine for certain.
- **Lab:** Trial [A].
- **Traps:** "Hackers have been making the version display a fake version" [V https://www.crushftp.com/crush11wiki/Wiki.jsp?page=CompromiseJuly2025&skin=raw]. So read the program and never the display. `_23` is a build that the comparator has to know.

### Dassault DELMIA Apriso (`delmia-apriso`)

3 flaws, 0 with ransomware. When: Windows. 1.5 h. 2025-5086, 2025-6204, 2025-6205

- **Inside:** Release and service pack in the registry [A, no page found].
- **Outside:** Nothing.
- **What is repaired (ask first):** CVE List: "Release 2020 Golden to Release 2020 SP4", all supported releases are open, the repair stands behind a login. Best source per flaw: `cve-list:last` 2, `nvd:fixed` 1.
- **Setting:** None.
- **Lab:** None.
- **Traps:** All versions are affected, so the check says "present, ask for the patch".

### DNN (DotNetNuke) (`dnn`)

3 flaws, 1 with ransomware. When: Windows. 0.6 h. 2017-9822*, 2018-15811, 2018-18325

- **Inside:** File version of `bin/DotNetNuke.dll` [S dnnsoftware.com].
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 1 of 3. GitHub (OSV) has 3 of 3. Best source per flaw: `osv:fixed` 2, `cve-list:fixed` 1.
- **Setting:** None.
- **Lab:** Free.
- **Traps:** CVE-2018-18325 repairs an incomplete repair.

### Elasticsearch and Kibana (`elastic`)

3 flaws, 0 with ransomware. When: now. 0.4 h. 2014-3120, 2015-1427, 2019-7609

- **Inside:** Packages `elasticsearch` and `kibana` [V https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-with-debian-package].
- **Outside:** `GET /` on 9200 names the version when no login is asked [N outside.md 4.1]. `potential`.
- **What is repaired (green):** CVE List: 1 of 3 in words, NVD the other 2. Best source per flaw: `nvd:fixed` 2, `cve-list:fixed` 1.
- **Setting:** CVE-2014-3120: `script.disable_dynamic`. Too old for a condition.
- **Lab:** Images `elasticsearch`, `kibana` [M].
- **Traps:** On Debian and Ubuntu the maker's package has no revision: see section 4.

### Sangoma FreePBX (`freepbx`)

3 flaws, 0 with ransomware. When: new fact. 0.8 h. 2019-19006, 2025-57819, 2025-64328

- **Inside:** `module.xml` of each module under `admin/modules/<name>/` [M https://raw.githubusercontent.com/FreePBX/framework/release/17.0/module.xml], `fwconsole ma list` prints the same [S community.freepbx.org].
- **Outside:** Name only.
- **What is repaired (green):** CVE List: 2 of 3 (per module), NVD the third. Best source per flaw: `cve-list:fixed` 2, `nvd:last` 1.
- **Setting:** Module installed or not: `endpoint`, `filestore`. That is the condition. `program-module`.
- **Lab:** Free, Debian 12.
- **Traps:** The number of the module counts, not that of FreePBX. The record calls the product `endpoint` or `filestore`.

### IBM Data Risk Manager (`ibm-data-risk-manager`)

3 flaws, 0 with ransomware. When: device. 1 h. 2020-4427, 2020-4428, 2020-4430

- **Inside:** Virtual appliance.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List lists 2.0.1 to 2.0.6. IBM: repaired in 2.0.6.2, two of the flaws already in 2.0.4.1 [V https://www.ibm.com/support/pages/node/6206875]. Best source per flaw: `nvd:last` 3.
- **Setting:** CVE-2020-4427: "only exists if SAML authentication is enabled ... not enabled by default" [V same].
- **Lab:** None.
- **Traps:** Fix packs build on each other: 2.0.6.2 needs 2.0.6.1. Rare today.

### Kaseya VSA (`kaseya-vsa`)

3 flaws, 3 with ransomware. When: Windows. 1 h. 2017-18362*, 2018-20753*, 2021-30116*

- **Inside:** "Installed Patch Level" on the page Configure [V https://help.vsa9.kaseya.com/help/Content/VSA/248.htm]. Registry [A].
- **Outside:** Nothing to be asked.
- **What is repaired (green):** CVE List: 0 of 3. NVD has 2 repaired. Best source per flaw: `nvd:fixed` 2, `nvd:last` 1.
- **Setting:** CVE-2017-18362 is the add-on ManagedITSync of ConnectWise: only where its files are.
- **Lab:** None that is free.
- **Traps:** The program number stays and the patch level moves.

### Mitel MiVoice Connect (`mitel-mivoice-connect`)

3 flaws, 3 with ransomware. When: Windows. 1.5 h. 2022-29499*, 2022-40765*, 2022-41223*

- **Inside:** Build `22.24.1500.0` of the server on Windows [S release notes]. Service appliances (Linux) have a build of their own.
- **Outside:** Name only.
- **What is repaired (green):** CVE List: 0 of 3. NVD: last open build for 3. Best source per flaw: `nvd:last` 3.
- **Setting:** CVE-2022-29499 is in the service appliance only.
- **Lab:** None.
- **Traps:** For CVE-2022-29499 the maker gave remediation steps before a version [V https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-22-0002].

### Qlik Sense Enterprise on Windows (`qlik-sense`)

3 flaws, 3 with ransomware. When: Windows. 1.2 h. 2023-41265*, 2023-41266*, 2023-48365*

- **Inside:** File version of `Engine.exe` in `C:\Program Files\Qlik\Sense\Engine`, patch in the uninstall key of the patch [S community.qlik.com 1716440, the page refused us].
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: 0 of 3. NVD lists every patch by name ("August 2022 Patch 12"). Best source per flaw: `nvd:listed` 3.
- **Setting:** None.
- **Lab:** Trial after a form [A].
- **Traps:** Name of the release and number (14.231.29) need a table. The numbers stand in Qlik's community only.

### Rejetto HTTP File Server (`rejetto-hfs`)

3 flaws, 1 with ransomware. When: Windows 2, new fact 1. 0.6 h. 2014-6287, 2024-23692*, 2026-61500

- **Inside:** 2.x: one program file, file version. 3.x: npm package `hfs`.
- **Outside:** Header `Server: HFS 2.3m` [A]. `potential`.
- **What is repaired (green):** CVE List: 1 of 3 repaired, 1 last open, NVD the third. Best source per flaw: `nvd:fixed` 1, `cve-list:last` 1, `cve-list:fixed` 1.
- **Setting:** None.
- **Lab:** Free, image `rejetto/hfs` [M].
- **Traps:** 2.x gets no repair any more: affected for good. Runs from any folder without an installation.

### ServiceNow (`servicenow`)

3 flaws, 0 with ransomware. When: later. 1.5 h. 2024-4879, 2024-5217, 2026-138442

- **Inside:** Page `stats.do`, build name and tag [S community]. Hosted systems are repaired by the maker.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List names all patches in words ("Yokohama Patch 13 Hot Fix 5a") for 3 of 3. Best source per flaw: `cve-list:fixed` 3.
- **Setting:** None.
- **Lab:** Developer instance, free [A].
- **Traps:** Only customers with their own installation matter. Order of the names (city names) has to be written down.

### SmarterMail (`smartermail`)

3 flaws, 3 with ransomware. When: Windows. 0.7 h. 2025-52691*, 2026-23760*, 2026-24423*

- **Inside:** Windows: file version or list of programs. Linux: `/opt/smartermail` [V https://help.smartertools.com/smartermail/current/topics/installation/installation-linux].
- **Outside:** Nothing certain.
- **What is repaired (green):** CVE List: 2 of 3 (`100.0.9511`), the third says "Build 9406 and earlier". Best source per flaw: `cve-list:fixed` 2, `nvd:fixed` 1.
- **Setting:** None.
- **Lab:** Image `smartertools/smartermail` [M], free edition [A].
- **Traps:** Build 9511 and version 100.0.9511 are the same.

### SysAid On-Prem (`sysaid`)

3 flaws, 1 with ransomware. When: Windows. 1 h. 2023-47246*, 2025-2775, 2025-2776

- **Inside:** Page About [S documentation.sysaid.com]. Tomcat application on Windows and Linux, file with the build not found.
- **Outside:** Nothing.
- **What is repaired (green):** CVE List: last open version for 2 of 3. The third has 23.3.36 in its text, NVD as a range. SysAid agrees [V https://www.sysaid.com/blog/service-desk/on-premise-software-security-vulnerability-notification]. Best source per flaw: `cve-list:last` 2, `nvd:fixed` 1.
- **Setting:** None.
- **Lab:** Trial [A].
- **Traps:** "23.3.40 b5": builds inside of a version.

### WordPress plugins (File Manager, Duplicator, Social Warfare) (`wordpress-plugins`)

3 flaws, 0 with ransomware. When: new fact. 0.8 h. 2019-9978, 2020-11738, 2020-25213

- **Inside:** `readme.txt` and the head of the main file in `wp-content/plugins/<name>/`.
- **Outside:** `readme.txt` can be read by strangers. Only with the customer's consent, `potential`.
- **What is repaired (green):** CVE List: 0 of 3. NVD has 3 of 3. OSV holds 32,661 WordPress records made from the CVE List (register no. 119). Best source per flaw: `nvd:fixed` 3.
- **Setting:** Active or not is in the database. A plugin that is switched off can still be open: its files can be called.
- **Lab:** Image `wordpress` [M].
- **Traps:** One reader opens the whole world of plugins, far more than three flaws. Free and paid edition have different numbers.

## 9. Groups and small products

| Group | Inside | Outside | Repaired | Setting | Lab | Traps |
| --- | --- | --- | --- | --- | --- | --- |
| **Management, monitoring and telephone systems (24 products)** `group-management` | Windows: list of programs. Appliances: own page or interface | Name only | CVE List is enough for 13 of 30, last open version for 4, NVD the rest | Rarely | Few | Each has one or two flaws. Build them only when a customer has one |
| **PHP applications (20 products)** `group-php-web` | `vendor/composer/installed.json`, or a version file of its own | Generator line sometimes | CVE List is enough for 10 of 23 | Rarely | Mostly free | The web root has to be found first |
| **Java applications (14 products)** `group-java-web` | Version of the main jar or a release file | Nexus, Metabase and others tell it [A] | CVE List is enough for 7 of 19, NVD and OSV the rest | CVE-2021-35464 only with an old Java [A] | Images for Metabase, Nexus, XWiki, dotCMS, WSO2, Kestra, Mirth [M] | WSO2 counts updates apart from the version |
| **Server programs with a package or one file (13 products)** `group-linux-servers` | Packages `mongodb-org-server`, `splunk`, `wazuh-manager`, `zammad`, `onlyoffice-documentserver`; else the program | MongoDB tells it before a login [N] | CVE List is enough for 10 of 16, NVD the rest | CVE-2025-14847: zlib in the list of compressors [record], the fact `yamlconf` can read `net.compression.compressors`. CVE-2023-28432 only as a cluster [record] | Images for most [M] | Containers: the host does not see the version |
| **Backup and file transfer (9 products)** `group-backup-transfer` | Version file or list of programs | Greeting of the FTP server | CVE List is enough for 8 of 14, NVD the rest | Rarely | Trials | Ahsay lists 117 versions one by one |
| **Control panels and server add-ons (8 products)** `group-panels` | cPanel `/usr/local/cpanel/version`, Webmin as package `webmin` [V https://webmin.com/download/] | cPanel no, Webmin `Server: MiniServ/1.920` [A] | CVE List is enough for 5 of 12, NVD the rest | CVE-2019-15107: `passwd_mode=2` in `miniserv.conf`, the fact exists | Webmin free, the rest trials | cPanel writes `11.110.0.97` and `110.0.97` for the same |
| **Other Apache projects (10 products)** `apache-single` | Packages for CouchDB [V https://docs.couchdb.org/en/stable/install/unix.html] and APISIX [V https://apisix.apache.org/docs/apisix/installation-guide/], Python for Airflow and Superset, jars for the rest | CouchDB tells its version at `/` [A] | CVE List is enough for 4 of 11 and names the last open version for 7. OSV has the repair for 10 | Often: Airflow `auth_backend` and `load_examples` (the fact `ini` reads Airflow), Superset `SECRET_KEY`, Spark `spark.acls.enable`, CouchDB cookie [records] | Images [M] | CVE-2020-13927: the repair changes only the default. An updated system with an old `airflow.cfg` stays open [record] |
| **.NET web applications (8 products)** `group-dotnet-web` | File version of the main DLL | Nothing | CVE List is enough for 3 of 9 | None | None | Few installations each |
| **Oracle Fusion Middleware, other parts** `oracle-fusion` | Same inventory as WebLogic. Access Manager, Identity Manager, ADF, BI Publisher, BI, HTTP Server each have an entry of their own | Nothing beyond the name of the product | CVE List: lines only, 0 of 9. Same rule by date for the bundle patches: seen for one (`OAMCLIENT BUNDLE PATCH 14.1.2.0.260817`), not measured | "This part is installed" decides: a home without it is not affected. `package-only` over the inventory | Developer downloads after login [A] | Three flaws of 2012 (10.1.x, 11.1.1.x) belong to lines that nobody repairs any more |
| **npm packages (7 products)** `group-npm` | `package.json` below `node_modules`. Nx Console is an extension of the editor | Nothing | CVE List is enough for 7 of 8 | Vite only when its development server can be reached from the network [A] | Free | TanStack and Nx were **poisoned versions**: only the named versions are bad, and the advice is "change all secrets" |
| **VMware Aria, vRealize, Workspace ONE (7 flaws)** `group-vmware-apps` | Interface with a login | Name | CVE List is enough for 3 of 7 | None | None that is free | May belong to the network team. Repairs are often scripts that leave the version |
| **Joomla and five extensions** `group-joomla` | `administrator/manifests/files/joomla.xml` and the manifest of each extension [A] | Nothing | CVE List has the range as text for 6 of 6 ("1.0.0-6.6.1"), NVD as a bound | Installed or not | Image `joomla` [M] | "1.0-2.4.0" is a range and not a version |
| **Atlassian Jira, Bitbucket, Crowd and the flaw in all** `atlassian-other` | As Confluence, a file per product [A] | Jira: `GET /rest/api/2/serverInfo` "general information about the current Jira server" [V https://docs.atlassian.com/software/jira/docs/api/REST/9.17.0/]. `potential` | CVE List alone is enough for 5 of 5 | None | Images [M] | CVE-2026-21589 has eight products in one record |
| **Mail systems (5 products)** `group-mail` | Own page or file | Greeting | CVE List is enough for 4 of 5 | None | MDaemon trial | Few installations each |
| **Python programs (5 products)** `group-python` | `*.dist-info/METADATA` | Some tell it | CVE List alone is enough for 5 of 5 | GPUStack: `force_auth_localhost` [OSV record GHSA-gj9m-f8ph-pmhr] | Free | Containers |
| **Control room software (4 products)** `group-scada` | List of programs | **Never asked from outside** | CVE List 1 of 5 | None | ScadaBR free | Only read with a login, and only on networks that the owner has released |
| **Services of a maker and build actions** `group-services` | None: the program does not run at the customer | Nothing | Not needed | None | None | The two GitHub actions are lines in a repository. That is another kind of scan |
| **Progress MOVEit, WS_FTP, WhatsUp Gold, Report Server** `progress-other` | File versions or list of programs. MOVEit: Config Utility, tab License [S community.progress.com] | Name | CVE List is enough for 4 of 5, NVD for MOVEit | WS_FTP: only with the Ad Hoc Transfer module [record] | Trials [A] | 2023.0 and 15.0 are the same version. NVD raised the bound for MOVEit to that of later flaws |
| **IBM WebSphere, Planning Analytics, BigInsights** `ibm-other` | WebSphere: `versionInfo` and the list of interim fixes [A] | Name | CVE List 0 of 3 | None | WebSphere for developers [A] | Interim fixes do not change the version |
| **Oracle PeopleSoft and Agile PLM** `oracle-applications` | PeopleTools release in the database, patch in the inventory [A] | Name only | CVE List: release only, 0 of 3 | None | None that is free | Same as E-Business Suite |
| **SAP CRM, Solution Manager, Commerce** `sap-other` | As NetWeaver | Nothing | CVE List: releases only ("below 1905" means the release and not a repair) | None | None | As NetWeaver |
| **Apache Tomcat** `apache-tomcat` | Fact `product` tomcat, exists | Error page names the version | CVE List: last open version for 2 of 2, OSV the repair | `readonly` of the default servlet is `false` in `web.xml` [V https://tomcat.apache.org/security-9.html]. The fact `xmlconf` can read it: `server-setting`, today | Image `tomcat`, free [A] | CVE-2017-12615 is for Windows only [record]. OSV gives 7.0.79 as repaired, the record says 7.0.79 is open |
| **Fortra Cobalt Strike** `fortra-cobalt-strike` | File of the program | Nothing | NVD has 2 of 2 | None | None | A tool for testers. On a customer's server its presence alone is the finding |
| **Fortra GoAnywhere MFT** `fortra-goanywhere` | Help, About [S guides]. A file was not found | Nothing | CVE List: last open version for 2 of 2, NVD the repair | Admin console reachable from the internet [A] | Trial [A] | Two support lines (7.6.3 and 7.8.4) |
| **IBM Aspera Faspex** `ibm-aspera-faspex` | Package `ibm-aspera-faspex` [V https://www.ibm.com/docs/en/aspera-faspex/5.0?topic=time-installing-faspex-default-database] | Nothing | CVE List: last open version for 2 of 2, NVD the repair for 1 | None | None | From 5.0 on it is made of containers. They can be renewed inside of the same package version [S ibm.com] |
| **Oracle Solaris** `oracle-solaris` | Package `entire` | SSH greeting | CVE List: release only, 0 of 2 | None | Free for developers [A] | Needs the platform first |
| **Progress LoadMaster** `progress-loadmaster` | Interface of the appliance | Name | CVE List alone is enough for 2 of 2 | None | Free virtual edition [A] | Long term line 7.2.54 beside the normal one |
| **SolarWinds Orion and Virtualization Manager** `solarwinds-other` | List of programs | Name | CVE List names three exact versions for Orion | None | Trial [A] | Old |
| **Veeam Service Provider Console** `veeam-spc` | File version, `9.3.0.35057` [V https://www.veeam.com/kb4893] | Nothing | CVE List alone is enough for 2 of 2 | None | Trial [A] | Few providers |
| **Acronis Cyber Infrastructure** `acronis-aci` | Interface | Name | CVE List alone is enough: five branches | Default password [A] | None | Versions with a build after a dash |
| **Linux kernel of 2010** `linux-kernel` | - | - | NVD | - | - | Every system that had it is out of support. The finding about the end of support says more |
| **Mitel SIP phones** `mitel-sip-phones` | Firmware | Name | NVD last open | None | A phone | A device, goes to the network team |
| **VirtualBox of 2008** `oracle-virtualbox` | - | - | NVD | - | - | Too old |
| **abrt on Red Hat 7** `redhat-abrt` | Package `abrt` | Nothing | Red Hat's own data, CC BY 4.0. NVD last open | None | CentOS 7 image | Red Hat 7 is out of normal support |
| **Trend Micro Apex Central** `trend-apex-central` | Registry [A] | Nothing | CVE List says only "2019" | None | Trial [A] | As Apex One |

## 10. What belongs to others

- **Not here, although the software runs on servers:** Adobe ColdFusion (16), Commerce (6), Experience Manager (2) and BlazeDS (1), TeleMessage (3) and ChakraCore (1) stand in `client.json` of the neighbouring part. What was seen on the way: ColdFusion keeps its update level in `cfusion/lib/updates` as `chf*.jar` [S community.adobe.com], and the repair for CVE-2026-75650 in Adobe Commerce is a hotfix that leaves the version as it is [record].
- **Here, although they could be counted elsewhere:** Ivanti Endpoint Manager (5, a Windows server program), VMware Aria, vRealize and Workspace ONE (7), Mitel phones (1), appliances that are sold as software (BeyondTrust, KACE, SL1, Aviatrix, Versa, OneView, RecoverPoint, Libraesva, FileZen, Accellion FTA).
- **Twice:** 63 flaws of these stand in `device.json` as well (state of the evening of 2026-12-25): all 20 of Mitel, FreePBX and Switchvox, BeyondTrust, Accellion FTA, LoadMaster, most of VMware, and single appliances and control room programs. Whoever joins the three files counts them once. For Mitel, FreePBX, Progress and BeyondTrust the reasoning of this file may stand beside the other. Together the three files hold all 1,585 flaws of the input [M].
- **Left to the network and device part:** Cisco, Fortinet, Citrix, Palo Alto, the rest of Ivanti and VMware, SonicWall, F5, Sophos, Check Point, Barracuda, and all makers of routers, storage, cameras and controllers.

## 11. Not verified

- No program was installed. Every place that is marked [S] or [A] has to be seen in the lab once before a check relies on it. That holds for all places of versions on Windows but Apex One.
- The trial of section 4 used written facts. The exact form of the version in the real packages of CouchDB, Artifactory, Acronis, Zammad and Faspex was assumed.
- The rule of 45 days for WebLogic rests on 35 pairs of one page of Oracle, from October 2024 to November 2026. For older sets it was not measured, and for the bundle patches of other parts neither.
- Pages that refused us or did not open: help.sap.com and support.sap.com (robots.txt), beyondtrust.com advisory, connectwise.com, community.qlik.com, support.cpanel.net, help.splunk.com, support.nagios.com (403), veritas.com (401), github.com (robots.txt could not be read). Nothing was done to get around that.
- Terms were read for none of the makers beyond what the register says. "Facts only" for them is our reading.
- That trials and free editions exist was checked only where an image is marked [M] (its page at Docker Hub answered). Their terms were not read.
- Hours are estimates.

## 12. The fields of server.json

| Field | Values |
| --- | --- |
| `cve` | the id |
| `product` | key of sections 3, 8 and 9 |
| `way` | how the version is read: `pkg` package of the maker, `product` fact that exists, `file` version file or program in its directory, `libs` library, `inventory` patch inventory of the maker, `registry` Windows list of programs or a named value, `winfile` version of a file on Windows, `db` database of the application, `api` interface with a login, `kernel`, `service` it runs at the maker |
| `data` | best free source, section 2 |
| `when` | `now, with what exists`, `after a small new fact`, `needs Windows`, `needs a device`, `later`, `never` |
