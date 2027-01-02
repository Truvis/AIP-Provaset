# The flaws that attackers use, over all years

Written on 2 January 2027. Code: `/home/user/provaset-builder` at d1021262 (branch fresh-eyes) and `/home/user/provaset-carry` at c6f12e6d. Read only, nothing was built, no machine was started. One line for each flaw: `attacked.json` (1,920 lines). Scripts and raw counts: `attacked-work/`.

## 1. The answer

| Of the 1,883 flaws on CISA's list of 31 December 2026 | Flaws | With ransomware |
| --- | --- | --- |
| L1 the version is known and the scanner can read it | 1,062 | 247 |
| L2 an answer to "Does it apply here?" | **0** | 0 |
| L3 a check of its own | 6 (and a 7th about another program) | 2 |
| L3 a check of its own that looks at a setting | **0** | 0 |
| L4 a harmless test | 7 | 1 |
| Nothing of the four | 821 | 119 |

1. **For about one attacked flaw in five a deep check says more than the version: 389 of 1,883 (21 percent).** For the other 1,494 the version row is already the best check, or nobody knows, or somebody has to open something. A lot of 80 older entries gives 16 of 80, so 20 percent, and with so few the truth lies between 13 and 30 percent.
2. **182 of the 389 can be built with programs that are to be had for nothing** (41 with ransomware). For 16 of them everything is there today. The other 166 wait for something from the list in section 5.
3. **A harmless test is possible for 130 (7 are there).** 350 have a door, but 170 of these are devices and 50 are programs that nobody here has.
4. **The engine is the brake and not the programs.** A check can only be about a package of a distribution, or about nginx, OpenSSH, Apache and Tomcat. So it cannot be about Jenkins, GeoServer, JBoss or Confluence, about anything on Windows, or about a device. That alone holds back 108 of the 166: 68 programs, and 40 flaws of Windows, where the lab has no Windows either.
5. **Thirty things open 109 deep checks and 48 tests.** With what is possible today that makes 125 and 51, for 127 attacked flaws of CISA's list (34 with ransomware). 13 of the thirty are work on the engine or the lab, 17 are recipes for single programs. A recipe alone brings 1 to 5 deep checks.
6. **The daily agent runs dry after about a week.** Of all older attacked flaws it can offer 22 that its lab can start and 20 tests. Section 6.

## 2. How this was counted

**The list.** CISA's catalogue of 31 December 2026: 1,883 entries, 366 with the mark for ransomware (`builder/look/kev.json`). To it come 37 flaws that only the lists of the EU name (CSIRTs network, CIRCL, ENISA, read on 26 December). `docs/ATTACK_LISTS.md` of 26 December says 40: three of them are on CISA's list now. The 37 stand in the file with `"list": "eu"`. L1 was not counted for them, because the command knows CISA only. All numbers below are about CISA's 1,883 unless it says something else.

**L1** comes from the project's own command `provaforge.attacked` with the content of 26 December and the version files of 2 January (`lab-browser/data/bundles/rows`). Without the files of 2 January it is the same number, 1,062. On 26 December it was 1,059 of 1,867.

**L2** is a comparison of the 1,178 flaws in `data/applies/debian-13.jsonl` (both trees) with the list. None is on it. That is no mistake: the readers took the flaws that are still open on an updated Debian 13, and attacked flaws are repaired there.

**L3 and L4** are the files in `content/detections` and `content/tests`. The six checks (CVE-2019-11043, CVE-2019-15107, CVE-2021-3156, CVE-2023-4911, CVE-2026-24061, CVE-2026-123158) have `exposure: null`: they look at the version and bring better rows, and no setting. The seventh, CVE-2020-1472, has a condition. It is about Samba as a domain controller, and CISA lists the flaw for Windows.

**What decides besides the version, and whether there is a door.** Three ways, and the field `read` says which one a flaw got:

| How | Flaws of 1,920 |
| --- | --- |
| Read one by one from the record of the flaw (programs for Linux, libraries, programs to buy) | 525 |
| From the sentences of the record that name a condition (Windows, programs on Windows, devices) | about 210 |
| By a rule (browsers, phones, Office, and the rest of Windows and of the devices) | about 1,180 |

For 200 entries the doors are those of the study `docs/research/real-tests.md`. For 97 flaws the record does not name the condition or the door, and the reader knew it. They are marked "reader, page to be found". 45 of the 182 possible deep checks are among them. **No check may be written on such a line before a page of the maker with that sentence is found.**

**The lot.** 80 of the 1,683 entries that the study did not read, drawn with `random.Random(20270102).sample` from the sorted list after the table was frozen (sha256 in `raw/classified.sha256`). I read the full text again and wrote my answer down before I looked at the table. It is the same reader, so this finds slips and not wrong beliefs.

| 80 of the lot | |
| --- | --- |
| Same answer to "does something besides the version decide?" | 78 |
| Table said no, and it is yes | 2 (CVE-2018-0175 LLDP, CVE-2022-23176 management open to the outside) |
| Table said yes, and it is no | 0 |
| Same answer about the door, yes or no | 77 |
| Every detail the same | 68 |

**What the records hide.** I drew 32 more of the 649 server programs and devices for which the table said "version only", and asked for the maker's page of 27. 16 could be read. **On three of them stands a switch that the record does not name**: FortiOS CVE-2025-68686 ("Products that never had SSL-VPN enabled, are not impacted"), Veeam CVE-2022-26500 (a service that can be switched off) and SharePoint CVE-2026-56164 (a protection that can be set up). That is 3 of 16, so anything between 7 and 43 percent. **The 389 are therefore the lower end.** With the pages of the makers it can be 430 to 670 (estimated from these 16 pages).

What both lots showed was put into the table afterwards, and the kernel flaws that CISA lists under Android. The numbers in this report are those after it.

## 3. By place and by year

"Deep" means: a setting, an optional part or a switch of the kernel decides, and a machine can show it.

| Where | All | Ransomware | L1 today | Deep | L3 possible | A door | L4 possible or there |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Devices and VMware | 504 | 98 | 235 | 121 | 0 | 170 | 0 |
| Free programs, libraries, Linux | 316 | 40 | 279 | 142 | 131 | 106 | 106 |
| Windows itself | 241 | 75 | 190 | 40 | 38 | 15 | 15 |
| Programs to buy, on Linux too | 201 | 53 | 84 | 62 | 13 | 42 | 9 |
| Programs on Windows | 172 | 66 | 60 | 20 | 0 | 17 | 0 |
| Browsers | 136 | 11 | 113 | 0 | 0 | 0 | 0 |
| Programs on a desk | 135 | 21 | 63 | 4 | 0 | 0 | 0 |
| Apple | 81 | 0 | 31 | 0 | 0 | 0 | 0 |
| Phones | 78 | 0 | 4 | 0 | 0 | 0 | 0 |
| Run by their maker, poisoned packages | 19 | 2 | 3 | 0 | 0 | 0 | 0 |
| **Sum** | **1,883** | **366** | **1,062** | **389** | **182** | **350** | **130** |

| Year of the flaw | All | L1 today | Deep | L3 possible | L4 possible or there |
| --- | --- | --- | --- | --- | --- |
| 2002 to 2012 | 84 | 21 | 13 | 6 | 5 |
| 2013 to 2016 | 180 | 72 | 27 | 17 | 7 |
| 2017 to 2019 | 294 | 180 | 89 | 29 | 24 |
| 2020, 2021 | 363 | 203 | 64 | 35 | 18 |
| 2022, 2023 | 304 | 190 | 64 | 33 | 23 |
| 2024, 2025 | 367 | 209 | 79 | 36 | 26 |
| 2026 | 291 | 187 | 53 | 26 | 27 |

Old and new flaws do not differ much. Flaws before 2017 are a seventh of the list and bring little.

**What decides, for all 1,883:** only the version 826, somebody has to open something 517, a setting 254, an optional part or role 110, only whether it runs or can be reached 101, how an application uses a library 37, a switch of the kernel 25, no text says it 13.

**This touches the biggest worry of the owner.** Of the 389, the dangerous setting is **off as it comes for 190**, on for 140, and for 59 no text says it. For these 190 the version row calls machines vulnerable of which most, by their default, are not. 72 of the 190 can be built.

## 4. What stops the next layer

**L3, for the 389:**

| What stops it | Flaws |
| --- | --- |
| Nothing. Recipe, machine and facts are there | 16 |
| Decided by its setting in the engine already (CVE-2013-3900) | 1 |
| A check cannot be about a program without a package | 68 |
| Windows: a check cannot ask for the settings that the scanner reads already, and the lab has no Windows | 40 |
| A package of a distribution, and the lab has no recipe (some need a fact as well) | 38 |
| The lab starts Debian 11 to 13 only, and these came out with the repair | 14 |
| The kernel of the lab has no drivers, or how the kernel was built is not read | 6 |
| *Together possible with work* | *166* |
| No device | 121 |
| The program is sold, or its maker gives the old version only behind a login (WebLogic 14, SAP 7, old ColdFusion 7) | 46 |
| A program for Windows, and nobody has looked where its old version is | 24 |
| The setting lies in the database of the program (GitLab, Confluence, Jira, Drupal, XWiki) | 14 |
| IIS 6 of Windows 2003 | 1 |

Each flaw stands in the first row that fits. The 14 of the database can only be answered by a test from outside: 9 of them have such a door.

**The 16 that can be built now:** Apache CVE-2021-40438, CVE-2021-41773, CVE-2021-42013, CVE-2024-38474, CVE-2024-38475. Kernel CVE-2023-0386, CVE-2024-1086, CVE-2025-39682, CVE-2025-39964, CVE-2026-31431, CVE-2026-46300, CVE-2026-53266. MongoDB CVE-2025-14847. HTTP/2 CVE-2023-44487. And the two checks that exist and look at the version alone: OpenSSH CVE-2026-123158 and Webmin CVE-2019-15107. "Now" is what code and lists say. Nobody has tried them, and the engine has not proven one condition from fresh pages yet (`docs/DETECTION_ENGINE.md`, State).

**L4, for all 1,883:**

| | Newest 200 | The 1,683 before |
| --- | --- | --- |
| There | 1 | 6 |
| A step of today fits (kernel: a question of today) | 33 | 136 |
| A step fits, and a person has to read the page first | 13 | 78 |
| A phrase is missing | 14 | 69 |
| *A door at all* | *61* | *289* |
| *Of these possible or there* | *28* | *102* |
| No: only the attack itself would show it | 43 | 492 |
| No: somebody has to open something | 15 | 514 |
| No: every account has the door | 8 | 187 |
| No: an account of the program is needed | 32 | 136 |
| No: library | 6 | 30 |
| No: no text names the door | 28 | 5 |
| No: built-in password, controls of plants, parts that somebody plugs in, run by its maker | 7 | 30 |

- The first column differs a little from the study, because one of its 34 is a test by now and the kernel stands apart. "No text names the door" is 5 for the older ones because a rule cannot see that. Take it as part of "only the attack".
- **138 of the 350 doors only say "the page answers from here"**, nearly all at devices. Of the 130 possible ones 120 ask for more than the place.
- `docs/REAL_TESTS.md` allows no test at devices (T5), and `daily/doors.yaml` has devices and gives them one place a day when one is free ("test without a program", 26 flaws). One of the two has to change.

## 5. The next thirty

Order: what opens the most, then what carries the most ransomware. "Opens" counts what is possible as soon as this line and all lines above it are there. A line with 0 opens nothing alone, and "waits" says how many flaws need it. "Around it" counts flaws of the same program that no list calls attacked, and for which a public template exists or the forecast of FIRST is 50 percent or more.

Start: 16 deep checks and 3 tests are possible today.

| No. | What | Kind | Waits L3 / L4 | Opens L3 | Opens L4 | Sum L3 | Sum L4 | Ransomware | Around it |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Machines of older releases: Debian 8 to 10, Ubuntu 20.04, CentOS 7 | lab | 15 / 8 | 13 | 5 | 29 | 8 | 1 | |
| 2 | A person reads the pages of the tests, and they go on the list of the engine. 59 different doors | person | 0 / 65 | 0 | 0 | 29 | 8 | | |
| 3 | A check may be about a program without a package (the fact `parts`, which the scanner has) | engine | 69 / 0 | 0 | 0 | 29 | 8 | | |
| 4 | The lab takes the image or archive of the maker, one version before and one after the repair | lab | 74 / 0 | 0 | 0 | 29 | 8 | | |
| 5 | One reader for plain settings files of such programs (xml, yaml, ini, properties, json), places and names as data | fact | 43 / 0 | 0 | 0 | 29 | 8 | | |
| 6 | Jenkins | recipe | 5 / 5 | 5 | 5 | 34 | 13 | 1 | 39 |
| 7 | Tomcat | recipe | 5 / 3 | 5 | 1 | 39 | 14 | | 44 |
| 8 | GeoServer | recipe | 5 / 4 | 5 | 4 | 44 | 18 | | 13 |
| 9 | A check may ask for the facts of Windows that the scanner reads: 12 settings, 7 services, 7 roles | engine | 40 / 0 | 0 | 0 | 44 | 18 | | |
| 10 | Windows Server 2019 in the lab, the free evaluation of November 2022 | lab | 12 / 3 | 9 | 1 | 53 | 19 | 2 | |
| 11 | Phrase: greeting of SMB (version 1, signing, compression) | phrase | 0 / 10 | 0 | 1 | 53 | 20 | | |
| 12 | Older evaluations of Windows Server: 2016 from before March 2017, 2019 from before the repairs of 2020 to 2022 | lab | 28 / 13 | 25 | 10 | 78 | 30 | 16 | |
| 13 | More names of Windows: signing of SMB, the services for IKE and search | fact | 4 / 0 | 4 | 0 | 82 | 30 | 1 | |
| 14 | Drupal | recipe | 3 / 4 | 1 | 4 | 83 | 34 | | 7 |
| 15 | Whether a named file lies below the folder of a program | fact | 13 / 0 | 3 | 0 | 86 | 34 | | |
| 16 | JBoss 4 to 6 | recipe | 5 / 4 | 4 | 4 | 90 | 38 | 3 | 10 |
| 17 | Zimbra | recipe | 5 / 0 | 5 | 0 | 95 | 38 | 2 | 3 |
| 18 | ActiveMQ | recipe | 3 / 2 | 3 | 1 | 98 | 39 | 1 | 8 |
| 19 | Elasticsearch | recipe | 2 / 2 | 2 | 2 | 100 | 41 | | 6 |
| 20 | Solr | recipe | 2 / 2 | 2 | 2 | 102 | 43 | | 14 |
| 21 | Arguments and environment of a running program, by closed names | fact | 10 / 0 | 1 | 0 | 103 | 43 | | |
| 22 | Vite | recipe | 2 / 2 | 2 | 2 | 105 | 45 | | 17 |
| 23 | Langflow | recipe | 2 / 2 | 2 | 1 | 107 | 46 | | 15 |
| 24 | ImageMagick | recipe | 3 / 0 | 3 | 0 | 110 | 46 | | 5 |
| 25 | Settings inside of an application (web.xml, struts.xml, a class in a jar) | fact | 8 / 0 | 0 | 0 | 110 | 46 | | |
| 26 | Struts, with the example application of its maker | recipe | 4 / 0 | 4 | 0 | 114 | 46 | | 24 |
| 27 | One small Java application with Log4j, Shiro and PrimeFaces | recipe | 4 / 0 | 4 | 0 | 118 | 46 | 2 | |
| 28 | Airflow | recipe | 2 / 1 | 2 | 1 | 120 | 47 | | 6 |
| 29 | Grafana | recipe | 2 / 1 | 2 | 1 | 122 | 48 | | 15 |
| 30 | ColdFusion 2021 and 2023 | recipe | 3 / 3 | 3 | 3 | 125 | 51 | | 19 |

**With the thirty: 125 deep checks and 51 tests, for 129 attacked flaws (127 on CISA's list).** What is possible at all: 184 and 124. Counted over 1,920.

**After that** the tail begins, one or two flaws for each line: Liferay (+1 / +3), LiteLLM (+1 / +2), Zabbix (+1 / +2), a kernel with drivers (+4, sound and video over USB), rights of files (+3 / +2), Exim with its reader (+2 / +1). Then more than fifty programs with one flaw each (the field `L3_stops` of the file names them).

**If only five things are built: lines 3, 4, 5, 9 and 1.** They are general, and 136 of the 182 possible deep checks need at least one of them. Every later recipe is then mostly data. That the recipes become small is my judgment and no count.

**Phrases by all attacked flaws, also where nobody has the machine:** SMB greeting 11, IKE 11, T3 of WebLogic 7, greeting of an agent's port 6, rights of a file 4, a web address with a question mark 4, ZeroMQ 3, Telnet greeting 3, SLP 3, and two each: LDAP, list of SSH logins, UPnP, JMX, Smart Install, a TLS port. All others one. Only SMB (10) and single ones of the rest are possible with machines that we can have. So **the three "best next" phrases of the study of 1 January (SIP, FTP, LDAP) are not the best over all years**: SIP 1, FTP 1, LDAP 2, and the two of LDAP are about vCenter, which nobody here has.

### What was seen of the programs today

| | |
| --- | --- |
| Old version is still there, asked at Docker Hub | Apache 2.4.49, Tomcat 8.5.19 and 9.0.98, Jenkins 2.152 and 2.441, Drupal 8.5.0 and 8.6.9, GeoServer 2.25.1, ActiveMQ 5.11.1, Elasticsearch 1.4.2, Kibana 6.5.4, Solr 8.1.1 and 8.3.0, Zabbix 5.4.8, Airflow 1.10.10, CouchDB 3.2.1, APISIX 2.12.0, Langflow 1.2.0, Liferay 7.2.0, Salt 3002, Grafana 8.3.0, Gogs, Gitea, XWiki, HugeGraph, Spark, Superset, Roundcube, GitLab, Nexus, Metabase, ONLYOFFICE, Splunk |
| The same, for programs that are sold | **Confluence 7.18.0, Jira 8.13.5, Bitbucket 7.21.3, Crowd 3.4.3, TeamCity 2023.05.3, ColdFusion 2021 update 5.** No login is needed for the image. Whether each starts without a licence was not tried |
| Seen in the archive of the maker | ActiveMQ, Struts, OFBiz, JBoss 5.1, Zimbra 8.8.15, Nagios XI 5.7.5, two builds of ManageEngine, OMI, Vite, MLflow, GLPI, Exim |
| Windows Server 2019, evaluation | The file of 5.65 GB answers without a login, build 17763.3650 of 8 November 2022. Not loaded |
| Not to be had | MinIO (its archive answers 410), WebLogic (401, login), PaperCut, CrushFTP, SimpleHelp, Artifactory at the addresses that I tried |

## 6. What this means for the way to work

1. **The daily agent cannot do the backlog as it is.** Its own list (`worklist.make`, run with the files on disk for 2 January) offers from all older attacked flaws: 6 with a recipe, 16 of the kernel, 113 that Debian has and the lab cannot build (62 of them because every Debian of the lab came out with the repair), 20 tests with a program and 26 without. It finds recipes by the names of Debian's packages only. For a flaw that is in no package it writes no line, and nobody sees that it was left. At 6 a day the 42 are done in about a week (estimated).
2. **Order for the backlog of attacked flaws:** first the 16 and 3 that need nothing. They are the real trial of the engine, with pages that are well known. Then lines 1, 3, 4, 5 and 9, which are work on the engine and no reading. Then the recipes in the order of the table, and with each recipe all attacked flaws of that program in one go.
3. **Put the 1,494 others to rest with their reason.** Their line in the file says why nothing is to be added. Written into the ledger by code, no agent reads them again. 195 of "every account" and 529 of "somebody has to open something" can have that sentence as their answer to "Does it apply here?" That would be the first L2 for attacked flaws. It is a proposal: such an answer must never lower or close anything, and the two sentences come from a rule and not from two readers.
4. **For 821 attacked flaws the version is the next step and not the setting.** 560 have nothing at all. The largest heaps by the plan of `docs/ATTACKED_FIRST.md`: put off 105, never 98, appliances over HTTPS 51, retired routers and cameras 39, backup and transfer programs 28, files-5 (ColdFusion, Jira, Bitbucket, CrushFTP) 23, more cameras and routers 23, Oracle 21, small Windows programs 21, macOS 20. 24 flaws that could get a deep check have no version row either.
5. **Devices:** 121 deep and 170 doors wait for a device. By maker, deep and door: Cisco 52 and 39, Fortinet 15 and 22, Citrix 9 and 10, Palo Alto 8 and 10, Juniper 6 and 6. Most ask for one thing: is the VPN portal, or the page for management, switched on. So one phrase, "is this service on", for four or five systems would answer most. It needs a device or its trial version, and a check that may be about a device.

## 7. Other public signals

| Signal | On CISA's list | Of these deep | L3 possible |
| --- | --- | --- | --- |
| Entry in Exploit-DB | 485 | 121 | 73 |
| Public template (list of numbers of the Nuclei collection, 24 December) | 601 | 190 | 106 |
| Repositories at GitHub name it | 1,003 | 283 | 154 |
| Forecast of FIRST 50 percent or more | 976 | 262 | 139 |

886 have an entry in Exploit-DB or a template. **The ring around the list:** 7,195 flaws that no list calls attacked have a template or a forecast of 50 percent or more. 1,222 are about WordPress, 147 Joomla, 76 Apache, 70 ManageEngine, 63 XWiki, 47 OpenSSL, 44 Tomcat, 39 Jenkins. The 17 recipes of the thirty stand for 243 of them. When the attacked ones are done, WordPress with its plug-ins is the largest heap, and for none of the seven WordPress entries of CISA's list does a setting decide.

Metasploit was left out, because it belongs to Rapid7. No exploit code was opened.

## 8. What I could not find out, and what is weak

- **One reader, mostly from the records.** The second look came from the same one. The project wants two readers who do not see each other before any of this becomes content.
- Whether the 16 "now" really can be built. For Apache CVE-2021-41773 the lab needs a build that Debian only had in its development line in 2021.
- Whether older evaluations of Windows can still be had. Line 12 (25 checks, 16 with ransomware) hangs on it. With the image of November 2022 only the setting can be proven for these, and not the affected build. Some of them no Windows Server 2016 or 2019 ever had (CVE-2019-0708, CVE-2020-0796, CVE-2021-31166).
- Whether the free builds of Zimbra reach version 10 (CVE-2026-73570), and whether the commercial module of FreePBX can be had.
- Where the old versions of 24 programs for Windows are. Not looked at.
- Maven Central answered 429 (too many requests from this address). I stopped there. Struts was found at Apache.
- 11 of 27 pages of makers could not be read: seven refused or gave an error, four came without their text.
- How common these programs are at customers. No source that we may use says it. The order counts flaws.
- How long one line of the table takes. Not measured here.
- L1 of the 37 flaws of the EU lists.

## 9. Where each number comes from

The scripts read a copy of the code at d1021262 in `attacked-work/tree` (`git archive HEAD pipeline content docs schema`). It was deleted at the end, so make it again before running them.

| Number | Script in `attacked-work/scripts`, output in `raw` |
| --- | --- |
| L1, 1,062 | `python -m provaforge.attacked --content one-data/data/owner/content --rows lab-browser/data/bundles/rows --kev builder/look/kev.json --max-age 10d`, `attacked-state.json` |
| One line for each flaw with all signals | `base.py`, `base.json` |
| What decides, door | `groups.py`, `hand.txt`, `classify.py`, `classified.json` |
| The lot of 80 | `sample.py`, `second.txt`, `compare.py`, `sample80.json` |
| The 32 with pages of makers | `fetch32.sh`, `readpages.py`, `sample32.json` (the pages are deleted) |
| What stops it, the machine readable file | `needs.py`, `needs.txt` |
| The thirty | `final30.py`, `final30.txt`. `rank.py` is the same without my order |
| Tables of sections 3 and 7 | `tables.py`, `tables.txt`, `ring2.py`, `ring2.json` |
| The list of the daily agent | `daily.py`, `daily-groups.json` |
| Old versions at Docker Hub | `hub.sh`, `hub2.sh`, `hub1.txt`, `hub2.txt` |
