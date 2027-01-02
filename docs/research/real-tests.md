# Which attacked flaws can be tried without harm

For [REAL_TESTS.md](../REAL_TESTS.md). Read on 1 January 2027.

Question: CISA lists the flaws that are attacked for real. For how many of the newest 200 entries
can a scanner try the door without an attack, with which step, and why not for the others?

## Answer

| | Entries of 200 |
| --- | --- |
| A door can be tried with a step that exists today | 34 |
| A door can be tried, but the engine refuses the question | 13 |
| A door can be tried, but a phrase or a step is missing | 14 |
| No harmless test | 139 |

The 13 were counted under "today" at first. Eleven need a path that the scanner never asks for:
a program (`/core/install.php`, `mt-wizard.cgi`, `Auth.aspx`, two JSP files, the status of CODE
Server), a value (WFS of GeoServer, twice), a sign that no path may have (`/@vite/client`) or a word
for an action (`/guardrails/test_custom_code`). Two are SSH of RouterOS, and devices get no test. In
the table they carry "refused".

Of the 47, 15 only say "the page with the flaw answers from where the scanner stands". That is
worth something for a page for administrators, and it is a statement about the place and not about
a setting. The other 32 ask for a function that is on or off.

A test may only go out with a proof on machines that we make. For 27 of the 61 (22 and 5) the
program is free to download. The others are boxes and paid programs, and without one there is no
proof, and so no test. About half of the 22 are among the 13 that the engine refuses, so hardly more
than one entry in twelve leads to a test that is allowed to go out.

How far this can be trusted: one reader went through the record of each CVE, and the public
template where there is one. Only the door of CVE-2025-39964 was tried on a real machine. The
others are a plan and no result. Where the record does not name the door, the entry counts as
"not named", also if somebody else may know it.

A second reader took 30 of the 200 by lot, 12 with a test and 18 without, and read their records
again. All 18 have no harmless test. For two of them another reason fits better: CVE-2026-71362 needs no
login by its record, and that of CVE-2026-97229 does name what is wrong (a regular expression in the settings of a
build). Of the 12 with a test, 4 were among the 13 above.

## Why there is no harmless test

| Reason | Entries | What it means |
| --- | --- | --- |
| fault | 43 | Every installation takes the request with the flaw. The only test is the attack itself. |
| login | 32 | The attacker needs an account of the program. The scan has none and tries none. |
| not named | 28 | No public text says which function or page has the flaw, or under which condition. |
| client | 15 | The flaw is in a phone, a browser or a program on a desk. It answers nobody. |
| everyone | 8 | Every local account has the door, for example an ordinary socket. There is nothing to ask, and the answer is known: open. CVE-2026-52910 is one of them. |
| library | 6 | A part inside of other programs. The door belongs to the program that uses it. |
| device | 3 | Controls of cooling systems. They are easily disturbed and get no test. |
| password | 2 | A password that is built in. Only a try with it would show it, and the scan tries no password. |
| maker | 2 | A service that its maker runs. |

For the 8 of "everyone" the content can say "any local account" without a test. That is stronger
than a test, because it holds for every account.

## Which steps

| Step | Entries of the 47 |
| --- | --- |
| http, GET without a value | 42 |
| kernel-ask | 3 |
| ssh-hello | 2 |

Phrases and steps that are missing, each for how many of the 14:

| Missing | Entries |
| --- | --- |
| LDAP: read the root entry of a directory | 2 |
| A fixed POST that changes nothing (XML-RPC version, start of a registration) | 2 |
| Phrases for FTP (SITE HELP), IRC (CAP LS), the greeting of ZeroMQ, the greeting of the speed test of RouterOS | 4 |
| Questions over UDP for SIP (OPTIONS), IKE and CAPWAP | 3 |
| Kernel: the upper protocol "tls" on a socket | 1 |
| SSH: the list of logins that the server offers | 1 |
| The rights of a file or socket of a service | 1 |

SIP, FTP and LDAP are the best next ones: free programs, old and plain protocols, and many other
flaws behind the same door. Each needs a release of the engine (REAL_TESTS.md section 3).

## What public test scripts do

Scripts of others were read as text. None was run, and nothing of their code is here or in the
tests.

**Nuclei templates** (MIT licence,
<https://github.com/projectdiscovery/nuclei-templates>, file `cves.json` and the folder `http/cves`).
It has a template for 601 of the 1883 entries of the whole list, and for 74 of the newest 200.
What these 74 do, sorted by their requests:

| What the template does | Templates |
| --- | --- |
| Sends the attack, mostly with a harmless load: reads a file of the system, runs `id`, calls back to an address of the tester, writes and deletes a file | 62 |
| Reads a version | 9 |
| Sends an ordinary request and looks whether a page is there | 3 |

So the template answers "does the attack work", and ours "is the door open". Theirs is stronger
where it works, and it does what our rules forbid: 16 of the 74 carry the mark "intrusive"
themselves. What can be used is the address of the page with the flaw. It is a fact, and an
ordinary GET for it, without the value that does the harm, is our test.

**Scripts of Nmap** (<https://github.com/nmap/nmap>, file `scripts/script.db`): 619 scripts, 106 of
the kind "vuln". Of these only 34 are called "safe", 58 "intrusive", 40 "exploit" and 8 "dos". The
safe ones ask about doors of older flaws: protocols and ciphers of TLS, the method TRACE, an open
`.git` folder. Our steps `tls-hello` and `http` are enough for most of them.

**Terrapin scanner** (<https://github.com/RUB-NDS/Terrapin-Scanner>), by the people who found
CVE-2023-48795. It reads the hello of SSH and attacks nothing. Our step `ssh-hello` does the same
from the login that the scan makes anyway.

Not looked at: Metasploit, because it belongs to Rapid7, and everything of Tenable, Qualys and
Greenbone. Collections of attack code in single repositories were not searched either.

## What follows for the one who writes tests

1. Look first at which of the nine reasons fits. Most entries end there, and the ledger
   (`content/ledger.jsonl`) takes the reason, so that nobody starts again.
2. The best tests are not about one flaw. AF_ALG, a network of one's own, BPF and perf each stand
   before a dozen flaws of the kernel, and the next flaw finds its test ready.
3. A page that answers is a weak door. Say in the test what it says: "answers from here".
4. Without a free program there is no proof. Boxes of Cisco, Fortinet, Citrix, F5, Ivanti,
   SonicWall, Check Point and Zyxel are out until somebody has one.
5. A test that no person has read gets the pages of a list in the engine and no other path
   (REAL_TESTS.md 3.4). For a page that is not on it a person has to read the test.

## The 200 entries

"Today", "refused" and "new phrase" name the door and the step. The reasons of the others are those above.
"Template" says whether the Nuclei collection has one. Dates: added to the list from 27 August to
31 December 2026.

Sources: <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>,
version of 31 December 2026, and `https://cveawg.mitre.org/api/cve/<CVE>` for each entry.

| CVE | Program | Test | Door | Step | Template |
| --- | --- | --- | --- | --- | --- |
| CVE-2026-160777 | HaloPSA | no: fault |  |  |  |
| CVE-2026-94182 | PaperCut NG/MF | new phrase | the XML-RPC interface answers from here | a POST with a fixed call that reads the version |  |
| CVE-2026-160619 | MF | no: fault |  |  |  |
| CVE-2026-160618 | NG/MF | no: login |  |  |  |
| CVE-2026-160616 | PaperCut NG/MF | no: login |  |  |  |
| CVE-2026-149566 | Broadcom VMware vCenter | no: login |  |  |  |
| CVE-2026-13403 | Trellix HX Console | no: not named |  |  |  |
| CVE-2026-107105 | Trellix HX Console | no: fault |  |  |  |
| CVE-2026-107101 | Trellix HX Console | no: fault |  |  |  |
| CVE-2026-52728 | GenericObject | no: login |  |  |  |
| CVE-2026-161211 | Nu.Validator | today | the checker runs as a web service | http GET of its page |  |
| CVE-2026-149358 | boss Supervisors | no: password |  |  |  |
| CVE-2020-15175 | GLPI | no: fault |  |  |  |
| CVE-2026-155261 | Rocket Terminal Emulator | no: not named |  |  |  |
| CVE-2026-152654 | SonicWall SMA1000 Appliances | today | the management console answers from here | http GET |  |
| CVE-2026-139968 | Movable Type | no: not named |  |  |  |
| CVE-2026-156442 | CatDV | no: login |  |  |  |
| CVE-2026-156441 | CatDV | no: fault |  |  |  |
| CVE-2026-144980 | Movable Type | no: not named |  |  |  |
| CVE-2026-125615 | Movable Type | refused | mt-wizard.cgi is still there | http GET | yes |
| CVE-2026-145459 | Apple iOS and iPadOS | no: client |  |  |  |
| CVE-2026-138442 | ServiceNow AI Platform | no: not named |  |  |  |
| CVE-2026-155117 | MiCollab | no: login |  |  |  |
| CVE-2026-155112 | MiCollab | no: login |  |  |  |
| CVE-2026-155111 | MiCollab | no: not named |  |  |  |
| CVE-2026-152079 | Acronis Backup | no: everyone |  |  |  |
| CVE-2026-152070 | Acronis Backup | no: everyone |  |  |  |
| CVE-2026-146888 | MiCollab | no: fault |  |  |  |
| CVE-2026-146879 | MiCollab | no: password |  |  |  |
| CVE-2026-146868 | MiCollab and MiVoice | no: login |  |  |  |
| CVE-2026-146859 | MiCollab | no: login |  |  |  |
| CVE-2026-146857 | MiCollab | no: login |  |  |  |
| CVE-2026-154269 | Core | today | the JSON:API module is on | http GET /jsonapi | yes |
| CVE-2026-151754 | Email Security Gateway (ESG) | no: fault |  |  |  |
| CVE-2026-133146 | PingAM | new phrase | the registration for everybody is on | a POST that starts a journey, class touches |  |
| CVE-2026-86934 | FileMaker Server | today | the Web Publishing Engine answers | http GET /fmi/xml/fmresultset.dtd | yes |
| CVE-2026-58073 | Service Provider Console | no: not named |  |  |  |
| CVE-2026-58072 | Service Provider Console | no: not named |  |  |  |
| CVE-2026-41225 | F5 BIG-IP | no: login |  |  |  |
| CVE-2026-145705 | Microsoft Windows | no: fault |  |  |  |
| CVE-2026-142383 | Fortinet FortiWeb | today | the management page answers from here | http GET | yes |
| CVE-2026-131524 | Cisco Secure Firewall Adaptive Securi... | today | the VPN web server is on | http GET |  |
| CVE-2026-120017 | SAP NetWeaver AS ABAP and ABAP Plat... | no: not named |  |  |  |
| CVE-2025-54249 | Adobe Experience Manager | today | the token service is not blocked by the dispatcher | http GET | yes |
| CVE-2025-46337 | ADOdb | no: library |  |  |  |
| CVE-2025-4576 | Portal and DXP | refused | the JSP answers directly | http GET without a value | yes |
| CVE-2025-4388 | Portal and DXP | refused | the JSP answers directly | http GET without a value | yes |
| CVE-2025-4123 | Grafana | today | anonymous access is on | http GET /api/org | yes |
| CVE-2025-29927 | Next.js | no: fault |  |  | yes |
| CVE-2024-38474 | Apache HTTP Server | no: fault |  |  |  |
| CVE-2024-37152 | Argo CD | today | the settings are given out without a login | http GET /api/v1/settings | yes |
| CVE-2024-3157 | Google Chromium | no: client |  |  |  |
| CVE-2024-25608 | Portal and DXP | no: fault |  |  | yes |
| CVE-2023-45648 | Apache Tomcat | no: fault |  |  | yes |
| CVE-2022-32793 | Apple Multiple Products | no: client |  |  |  |
| CVE-2022-26771 | Apple Multiple Products | no: client |  |  |  |
| CVE-2022-0342 | Zyxel Multiple Firewalls | today | the management page answers from here | http GET | yes |
| CVE-2026-142119 | Workspace | refused | Auth.aspx answers | http GET | yes |
| CVE-2026-123903 | Broadcom VMware vCenter Server | new phrase | the directory service answers from here | a phrase for LDAP that reads the root entry | yes |
| CVE-2026-140097 | Vite | refused | the development server is open to the network | http GET /@vite/client | yes |
| CVE-2026-147577 | Fortinet FortiAnalyzer and FortiManager | today | the management page answers from here | http GET |  |
| CVE-2026-136858 | TeamCity | no: fault |  |  | yes |
| CVE-2026-105519 | Microsoft Windows | no: fault |  |  | yes |
| CVE-2026-0342 | PAN-OS | today | the portal offers SAML | http GET of the page before the login |  |
| CVE-2026-52910 | Linux Kernel | no: everyone |  |  |  |
| CVE-2026-23871 | WhatsApp | no: client |  |  |  |
| CVE-2026-145717 | F5 BIG-IP APM | no: not named |  |  |  |
| CVE-2026-144435 | F5 AI Guardrails and Red Team | no: login |  |  |  |
| CVE-2026-142748 | Microsoft .NET Framework | no: fault |  |  | yes |
| CVE-2026-131530 | Cisco Secure Email Gateway | no: fault |  |  |  |
| CVE-2026-145693 | Microsoft Exchange Server | no: fault |  |  |  |
| CVE-2026-139934 | Microsoft Azure API Management (APIM) | no: maker |  |  |  |
| CVE-2026-87887 | Acronis Backup | no: everyone |  |  |  |
| CVE-2026-61500 | HTTP File Server (HFS) | no: fault |  |  | yes |
| CVE-2026-125160 | TYPO3 CMS | no: fault |  |  |  |
| CVE-2026-136716 | Core | refused | the installer answers | http GET /core/install.php | yes |
| CVE-2026-129243 | GeoServer | refused | WFS answers without a login | http GET GetCapabilities | yes |
| CVE-2026-120705 | GeoServer | refused | WFS answers without a login | http GET GetCapabilities | yes |
| CVE-2026-133469 | Xen Orchestra | no: fault |  |  | yes |
| CVE-2026-133324 | MiCollab | no: not named |  |  |  |
| CVE-2026-133323 | MiCollab | no: not named |  |  |  |
| CVE-2026-133311 | MiCollab | no: fault |  |  |  |
| CVE-2026-133303 | MiCollab | no: fault |  |  |  |
| CVE-2026-133275 | MiCollab | no: not named |  |  |  |
| CVE-2026-103406 | Juniper Session Smart Conductor... | new phrase | the port of salt answers from here | a phrase for the greeting of ZeroMQ |  |
| CVE-2025-41450 | AK-SM 800A Series | no: device |  |  |  |
| CVE-2023-25915 | AK-SM 800A Series | no: device |  |  |  |
| CVE-2023-25914 | AK-SM 800A Series | no: device |  |  | yes |
| CVE-2026-132224 | Web Experimentation | no: maker |  |  |  |
| CVE-2026-132165 | Core | refused | the installer answers | http GET /core/install.php | yes |
| CVE-2026-131914 | AntiCsrf | no: library |  |  |  |
| CVE-2026-134624 | MailAssure | no: login |  |  |  |
| CVE-2026-133968 | MONAI Label | today | the server answers without a login | http GET /info/ | yes |
| CVE-2026-76466 | Cisco Expressway Series | no: not named |  |  |  |
| CVE-2026-129448 | Apache Roller | today | the XML-RPC endpoint is on | http GET | yes |
| CVE-2026-123890 | Broadcom VMware vCenter | new phrase | the directory service answers from here | a phrase for LDAP that reads the root entry |  |
| CVE-2025-42884 | SAP NetWeaver | no: not named |  |  |  |
| CVE-2026-90817 | Research Electronic Data Captur... | today | public surveys are in use | http GET /surveys/ | yes |
| CVE-2026-90436 | Apache Axis | today | Axis lists its services | http GET /axis/services | yes |
| CVE-2026-40217 | LiteLLM | refused | the path for testing own code is there | http GET, which has to say 405 | yes |
| CVE-2024-10441 | DiskStation Manager (DSM) | no: not named |  |  |  |
| CVE-2026-115731 | Puppet Enterprise | no: login |  |  |  |
| CVE-2026-123039 | Check Point Multiple Products | new phrase | every account may write to the socket of the service | a question for the rights of a file |  |
| CVE-2026-114713 | UnrealIRCd | new phrase | labeled-response is offered | a phrase for IRC, CAP LS | yes |
| CVE-2026-20320 | Cisco BroadWorks | no: not named |  |  |  |
| CVE-2026-125350 | Google Chromium | no: client |  |  |  |
| CVE-2026-124194 | Microsoft Office | no: client |  |  |  |
| CVE-2026-116606 | Barracuda Email Security Gatewa... | today | the management page answers from here | http GET | yes |
| CVE-2026-111793 | Webtop Media Transcoder | no: login |  |  |  |
| CVE-2026-111560 | Multiple Products | no: login |  |  |  |
| CVE-2026-123218 | Aspera Faspex | no: login |  |  |  |
| CVE-2026-123158 | OpenSSH | new phrase | a login with a password is offered | the list of logins in the SSH hello |  |
| CVE-2026-116779 | FreeSwitch | new phrase | SIP answers from here | a phrase for SIP over UDP, OPTIONS | yes |
| CVE-2026-102895 | GPUStack | no: fault |  |  | yes |
| CVE-2026-19868 | SonicWall SonicOS SSLVPN | no: login |  |  |  |
| CVE-2024-27834 | Apple Multiple Products | no: client |  |  |  |
| CVE-2026-119977 | WordPress Core | no: fault |  |  | yes |
| CVE-2026-118527 | Ivanti Connect Secure | no: login |  |  |  |
| CVE-2026-111357 | Ivanti Connect Secure | no: login |  |  |  |
| CVE-2026-97229 | Community Edition and Enterpris... | no: not named |  |  | yes |
| CVE-2026-76418 | Cisco Secure Firewall ASA Software an... | today | the SSL VPN is on | http GET |  |
| CVE-2026-46300 | Linux Kernel | today | an account gets a network of its own, which it needs to set up ESP | kernel-ask user-network |  |
| CVE-2026-41709 | Broadcom VMware ESX | no: login |  |  |  |
| CVE-2026-48356 | Adobe Commerce and Magento | today | the REST interface for guests is on | http GET | yes |
| CVE-2026-111497 | Google Brotli | no: library |  |  |  |
| CVE-2026-109619 | PHP | no: library |  |  | yes |
| CVE-2026-109618 | PHP | no: library |  |  | yes |
| CVE-2026-114625 | VeloCloud Orchestrator | no: not named |  |  |  |
| CVE-2026-110447 | Collabora Online CODE Server | refused | the app with the built-in server is on | http GET of its status | yes |
| CVE-2026-96656 | Media Server | no: login |  |  | yes |
| CVE-2026-96655 | Media Server | no: login |  |  | yes |
| CVE-2026-96654 | Media Server | no: fault |  |  | yes |
| CVE-2026-96652 | Media Server | no: fault |  |  | yes |
| CVE-2026-110936 | Siemens Software Center | no: client |  |  |  |
| CVE-2026-106931 | SiteGuard Server Edition | no: not named |  |  |  |
| CVE-2026-102764 | Remote Support | no: not named |  |  | yes |
| CVE-2025-61624 | Fortinet Multiple Products | no: login |  |  |  |
| CVE-2026-21589 | Multiple Products | no: fault |  |  | yes |
| CVE-2026-76519 | Cisco Secure Email Gateway | no: fault |  |  |  |
| CVE-2026-105134 | AhsayCBS | today | the receiver for replication is on | http GET /rps/ | yes |
| CVE-2026-105133 | AhsayCBS | no: fault |  |  | yes |
| CVE-2026-0322 | PAN-OS | no: login |  |  |  |
| CVE-2026-96951 | Microsoft Windows | no: client |  |  |  |
| CVE-2026-104935 | Ivanti Connect Secure | no: not named |  |  | yes |
| CVE-2023-22894 | Strapi | no: login |  |  |  |
| CVE-2021-3199 | Docs | no: fault |  |  | yes |
| CVE-2016-3081 | Apache Struts | no: fault |  |  | yes |
| CVE-2015-5477 | BIND | no: fault |  |  |  |
| CVE-2015-3306 | ProFTPD | new phrase | SITE CPFR is offered without a login | a phrase for FTP, SITE HELP | yes |
| CVE-2026-88779 | Citrix NetScaler | no: not named |  |  |  |
| CVE-2026-102490 | Zammad | no: login |  |  |  |
| CVE-2026-102489 | Zammad | no: fault |  |  |  |
| CVE-2026-104286 | Fortinet FortiMail | today | the web page answers from here | http GET | yes |
| CVE-2026-76504 | Cisco Catalyst SD-WAN Manager | today | the management page answers from here | http GET |  |
| CVE-2026-86950 | Apple Multiple Products | no: client |  |  |  |
| CVE-2026-88772 | Citrix NetScaler | no: not named |  |  |  |
| CVE-2026-88771 | Citrix NetScaler | no: not named |  |  | yes |
| CVE-2026-87902 | Core | no: fault |  |  | yes |
| CVE-2026-67279 | RouterOS | refused | SSH answers from here | ssh-hello |  |
| CVE-2026-65660 | Microsoft SharePoint | no: login |  |  |  |
| CVE-2026-71362 | Adobe Commerce and Magento | no: login |  |  | yes |
| CVE-2026-5430 | Multiple Products | no: fault |  |  | yes |
| CVE-2026-94127 | F5 BIG-IP APM | today | the OAuth server is on | http GET |  |
| CVE-2026-93952 | VeloCloud Orchestrator | no: not named |  |  |  |
| CVE-2026-93616 | Check Point Multiple Products | today | the management service answers from here | http GET /cpmws/ | yes |
| CVE-2026-85102 | Check Point Multiple Products | new phrase | IKE answers from here | a phrase for IKE over UDP |  |
| CVE-2026-7273 | Zyxel GS1900 Series Switches | today | the management page answers from here | http GET |  |
| CVE-2026-53266 | Linux Kernel | today | an account gets a network of its own, which it needs for ebtables | kernel-ask user-network |  |
| CVE-2025-39964 | Linux Kernel | today | an account gets a socket of AF_ALG | kernel-ask socket alg |  |
| CVE-2025-39682 | Linux Kernel | new phrase | an account gets TLS of the kernel | a question of the kernel for the upper protocol tls |  |
| CVE-2026-87886 | Backup | no: everyone |  |  |  |
| CVE-2026-76460 | Cisco Identity Services Engine | today | the interface for monitoring answers from here | http GET | yes |
| CVE-2026-58704 | Google Pixel | no: client |  |  |  |
| CVE-2026-76461 | Cisco Secure Email Gateway | no: fault |  |  |  |
| CVE-2026-85706 | Community Edition and Enterpris... | no: fault |  |  | yes |
| CVE-2026-84869 | ScreenConnect | no: client |  |  |  |
| CVE-2026-42018 | Artifactory | no: fault |  |  | yes |
| CVE-2026-42016 | Artifactory | no: fault |  |  | yes |
| CVE-2026-86060 | RouterOS | refused | SSH answers from here | ssh-hello |  |
| CVE-2026-67277 | RouterOS | new phrase | the server for speed tests answers | a phrase that reads its greeting |  |
| CVE-2026-87491 | Google Chromium V8 | no: client |  |  |  |
| CVE-2026-20079 | Cisco Secure Firewall Management Cent... | today | the management page answers from here | http GET | yes |
| CVE-2026-19490 | Citrix NetScaler | no: not named |  |  | yes |
| CVE-2025-25249 | Fortinet Multiple Products | new phrase | the service for access points answers from here | a phrase for CAPWAP over UDP |  |
| CVE-2026-86218 | N-central | no: not named |  |  | yes |
| CVE-2026-85880 | Microsoft Windows | no: everyone |  |  |  |
| CVE-2026-81963 | Microsoft Windows | no: everyone |  |  |  |
| CVE-2026-75650 | Adobe Commerce and Magento | no: fault |  |  | yes |
| CVE-2026-85046 | Google Chromium V8 | no: client |  |  |  |
| CVE-2026-9586 | Switchvox | today | /pa answers without a login | http GET /pa | yes |
| CVE-2026-83549 | SonicWall SMA1000 Appliances | no: login |  |  |  |
| CVE-2026-83548 | SonicWall SMA1000 Appliances | today | WorkPlace answers from here | http GET | yes |
| CVE-2026-82329 | Artifactory | no: fault |  |  | yes |
| CVE-2026-59822 | LiteLLM | today | the MCP endpoint is on | http GET /mcp/ | yes |
| CVE-2026-49869 | Kestra OSS | no: fault |  |  | yes |
| CVE-2026-48710 | Starlette | no: library |  |  | yes |
| CVE-2026-82078 | NG/MF | no: login |  |  |  |
| CVE-2026-81578 | NG/MF | today | the management page answers from here | http GET /app | yes |
| CVE-2026-66384 | Artifactory | no: login |  |  |  |
| CVE-2026-53362 | Linux Kernel | no: everyone |  |  |  |
