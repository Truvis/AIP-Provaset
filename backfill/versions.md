# The backlog, layer L1: version data

2 January 2027. Read only: no tree was changed, no machine was scanned, only public lists were asked (345 MB loaded, deleted again). Scripts and raw counts: `backfill/versions/`, the list of files is in `backfill/versions/raw/README.txt`.

**Words.** *Flaw*: one CVE number. *Row*: a line of our version data that says that a version of something has the flaw (repaired in version X, or open, or a listed version). A row that says only "not affected" or "unknown" is not counted. *New*: a flaw that has no such row anywhere today. *Attacked*: on CISA's list. *EPSS 10%*: the forecast of FIRST of 26 December says 10% or more.
**What was counted.** Our version data as it was made on 26 December 2026 (content version 4, `one-data/data/owner/content`, 178 row files). The CVE List of the same day (454,182 records, 434,592 published). The NVD of 2 January 2027. CISA's list of 31 December 2026.
**Marks.** [M] measured here today, with the script. [D] from a document, with its date. [E] estimated, with the basis.

## 1. Short answer

1. **112,205 of 434,592 flaws have a row today: 26%** [M `c_year.py`]. Of these, 108,774 have a row that the scanner can use. The rows of 3,431 flaws lie idle, because nothing reads the version, most of them about macOS [M `idle.py`].
2. **Of the 322,387 flaws without a row, 184,624 (57%) have a version range in a public list that code can read.** 122,958 in the CVE List itself, 61,666 more only in the NVD [M `classify.py`]. No agent has to read a page for them.
3. **So the wall is not the lists. It is the machine side:** the scanner has to find the program and read its version. 97,076 of these flaws are spread over 38,026 products. The 100 largest products hold 18% of them, the 1,000 largest 44% [M `curve.py`].
4. **Eleven steps with lists that are public now bring 66,071 new flaws and lift the share from 26% to 41%, in about 6 to 7 days of agent work** (8 hours each) [count M `plan.py`, days E]. Two of them bring 80% of it: plugins of WordPress (32,672) and libraries of npm, PyPI, Maven and Composer (20,386).
5. **By new flaws the old Linux releases bring little, by machines they bring most.** Ubuntu 14.04 to 20.04 need no new download and no new parser: our reader took the file that is already on the disk in 69 seconds and gave Ubuntu 20.04 rows for 47,934 flaws. Such a machine is compared with no row today.
6. **For attacked flaws the best step is old Windows.** Microsoft's monthly documents and one spreadsheet of 2 MB (bulletins 2008 to 2017) name 94 attacked flaws that we do not find. The spreadsheet alone has 83 of them, and no other list comes near.
7. **The attacked count, made again today: 1,062 of 1,883** (list of 31 December, content of 26 December). With the list of 23 December it is 1,059 of 1,867 [M `python -m provaforge.attacked`]. The documents say 1,058 (26 December). The proof run with a made machine for each flaw was not repeated, because this job starts no scan.
8. **137,763 open flaws have no range in any list.** 5,735 of them, since 2016, are attacked, likely attacked or in the index of Exploit-DB [M `left.py`]. That is the real work for agents in this layer, and not the 137,763.

## 2. Flaws per year and kind

A flaw can stand in several columns. [M `c_year.py`]

| Year of the number | Flaws | With a row today | Share | Linux | Windows | Microsoft products | Programs | Libraries | Devices | VMware | macOS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1999 to 2009 | 40,825 | 3,656 | 9% | 3,470 | 0 | 0 | 437 | 1 | 0 | 0 | 0 |
| 2010 | 5,076 | 971 | 19% | 950 | 0 | 1 | 169 | 0 | 0 | 0 | 0 |
| 2011 | 4,647 | 1,181 | 25% | 1,119 | 0 | 0 | 297 | 0 | 1 | 0 | 0 |
| 2012 | 5,494 | 1,216 | 22% | 1,172 | 0 | 0 | 228 | 1 | 16 | 0 | 0 |
| 2013 | 6,226 | 1,640 | 26% | 1,605 | 2 | 0 | 225 | 1 | 4 | 0 | 0 |
| 2014 | 8,436 | 1,694 | 20% | 1,667 | 0 | 0 | 165 | 0 | 14 | 0 | 1 |
| 2015 | 8,120 | 2,048 | 25% | 2,033 | 0 | 0 | 213 | 0 | 4 | 0 | 0 |
| 2016 | 9,377 | 2,769 | 30% | 2,512 | 145 | 37 | 294 | 4 | 45 | 0 | 1 |
| 2017 | 14,772 | 4,261 | 29% | 3,296 | 458 | 62 | 604 | 5 | 171 | 11 | 0 |
| 2018 | 16,194 | 3,919 | 24% | 2,818 | 383 | 134 | 749 | 4 | 247 | 6 | 1 |
| 2019 | 16,110 | 4,284 | 27% | 2,806 | 613 | 118 | 785 | 4 | 355 | 10 | 1 |
| 2020 | 19,410 | 4,777 | 25% | 2,963 | 844 | 209 | 752 | 6 | 447 | 20 | 7 |
| 2021 | 22,626 | 5,706 | 25% | 4,052 | 496 | 171 | 913 | 6 | 474 | 25 | 139 |
| 2022 | 26,471 | 7,363 | 28% | 5,575 | 624 | 123 | 983 | 6 | 414 | 6 | 341 |
| 2023 | 30,685 | 6,752 | 22% | 4,685 | 593 | 199 | 985 | 4 | 478 | 2 | 436 |
| 2024 | 38,523 | 8,213 | 21% | 5,749 | 679 | 224 | 1,165 | 4 | 577 | 15 | 441 |
| 2025 | 43,811 | 8,694 | 20% | 6,040 | 825 | 237 | 973 | 16 | 545 | 13 | 612 |
| 2026 | 117,780 | 43,061 | 37% | 32,867 | 4,490 | 1,683 | 7,909 | 21 | 1,005 | 21 | 1,280 |
| **all** | 434,592 | 112,205 | 26% | 85,379 | 10,152 | 3,198 | 17,846 | 83 | 4,797 | 129 | 3,260 |

- **The newest year is the best covered one** (37%), the years 2023 to 2025 the worst of the last ten (20 to 22%). In 2026 the kernel (11,681), Microsoft (6,276) and Chrome (4,927) write their own records, and we have rows for them [M, by the writer of the record]. From 2023 on the plugins of WordPress pull the share down.
- **2026 alone has 117,780 flaws, 27% of all that exist.** December had 21,480 (NVD, by day of publication) [M `more.py`]. Any plan for the backlog runs beside a stream of about 700 a day.
- Linux is the main pillar: 72,869 flaws have a row only there. Programs hold 6,135 flaws that no other kind has, most of them of Acrobat (1,352), GitLab (1,173) and TeamCity (389). Chrome and Firefox stand in the Linux column too.
- "Libraries" is nearly empty: 83 flaws for 63 libraries.

### 2.1 Linux, Windows and macOS by release: what is there

Flaws that a machine of this release gets named, repaired or open. [M `linux_years.py`, every single year in `by_year.csv`]

| Release | All | to 2015 | 2016 to 2020 | 2021 | 2022 | 2023 | 2024 | 2025 | 2026 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| debian 9 | 34,504 | 9,075 | 9,289 | 1,289 | 972 | 784 | 1,772 | 1,846 | 9,477 |
| debian 10 | 37,069 | 7,631 | 9,550 | 1,913 | 1,490 | 1,495 | 2,141 | 1,986 | 10,863 |
| debian 11 | 44,698 | 7,436 | 9,691 | 2,776 | 3,341 | 2,586 | 3,016 | 2,824 | 13,028 |
| debian 12 | 55,975 | 7,156 | 9,373 | 2,709 | 4,174 | 3,464 | 3,708 | 3,305 | 22,086 |
| debian 13 | 59,066 | 7,036 | 9,201 | 2,637 | 4,070 | 3,529 | 4,669 | 4,111 | 23,813 |
| ubuntu 22.04 | 46,196 | 220 | 2,604 | 2,262 | 4,431 | 3,850 | 4,876 | 4,722 | 23,231 |
| ubuntu 24.04 | 42,922 | 201 | 2,398 | 1,271 | 3,132 | 2,794 | 4,463 | 4,817 | 23,846 |
| ubuntu 26.04 | 25,923 | 105 | 1,067 | 469 | 662 | 615 | 598 | 1,165 | 21,242 |
| rhel 8 | 19,463 | 18 | 2,522 | 1,263 | 2,023 | 1,749 | 1,809 | 1,702 | 8,377 |
| rhel 9 | 20,267 | 13 | 130 | 331 | 2,161 | 2,044 | 2,320 | 2,292 | 10,976 |
| rhel 10 | 14,420 | 3 | 8 | 1 | 7 | 26 | 368 | 2,285 | 11,722 |
| rocky 8 | 8,711 | 11 | 1,342 | 832 | 882 | 813 | 878 | 674 | 3,279 |
| rocky 9 | 6,071 | 6 | 15 | 51 | 405 | 406 | 636 | 765 | 3,787 |
| alma 8 | 8,252 | 11 | 1,050 | 728 | 779 | 818 | 877 | 696 | 3,293 |
| alma 9 | 7,028 | 7 | 20 | 71 | 645 | 778 | 869 | 826 | 3,812 |
| sles 12.5 | 23,927 | 3,845 | 6,131 | 1,087 | 1,633 | 1,253 | 1,402 | 1,256 | 7,320 |
| sles 15.5 to 15.7 | 34,535 | 1,076 | 5,081 | 1,313 | 2,945 | 2,754 | 3,681 | 3,046 | 14,639 |
| sles 16 | 32,691 | 2,488 | 3,997 | 642 | 846 | 1,200 | 3,141 | 3,690 | 16,687 |
| amazon 2023 | 12,253 | 7 | 22 | 143 | 633 | 1,132 | 1,293 | 1,539 | 7,484 |
| alpine 3.22 to 3.25 | 10,852 | 39 | 2,823 | 1,069 | 1,156 | 712 | 622 | 682 | 3,749 |
| windows server 2016 | 7,688 | 2 | 2,030 | 391 | 515 | 491 | 500 | 606 | 3,153 |
| windows server 2019 | 8,080 | 1 | 1,496 | 474 | 578 | 538 | 594 | 691 | 3,708 |
| windows server 2022 | 6,530 | 1 | 4 | 133 | 595 | 555 | 591 | 719 | 3,932 |
| windows server 2025 | 5,132 | 1 | 2 | 1 | 0 | 3 | 97 | 784 | 4,244 |
| windows 10 22h2 | 5,354 | 1 | 1 | 2 | 70 | 502 | 528 | 640 | 3,610 |
| windows 11 (all) | 6,571 | 1 | 2 | 96 | 526 | 526 | 559 | 724 | 4,137 |
| macos | 3,260 | 1 | 10 | 139 | 341 | 436 | 441 | 612 | 1,280 |

Debian 9, 10 and 11 have rows, and a large part of them cannot answer: **16,042 flaws on Debian 11, 30,821 on Debian 10 and 35,801 on Debian 9 are written as "unknown"**, because Freexian does not look after the package [M `cover.py`]. For these no list exists.

### 2.2 The same for releases that have no rows today

What public lists would give, read with our own readers where we have one. [M `old_linux.py`, `suse_old.py`, `cand.py`, `ms.py`]

| Release | All | to 2015 | 2016 to 2020 | 2021 | 2022 | 2023 | 2024 | 2025 | 2026 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ubuntu 14.04 | 24,697 | 2,912 | 7,114 | 1,214 | 1,733 | 1,310 | 1,511 | 1,383 | 7,520 |
| ubuntu 16.04 | 54,157 | 1,161 | 12,775 | 3,031 | 4,286 | 3,477 | 4,663 | 4,342 | 20,422 |
| ubuntu 18.04 | 51,456 | 408 | 8,294 | 3,196 | 4,659 | 3,592 | 4,694 | 4,475 | 22,138 |
| ubuntu 20.04 | 47,934 | 240 | 4,655 | 3,062 | 4,428 | 3,668 | 4,692 | 4,477 | 22,712 |
| rhel 5 | 7,128 | 4,004 | 3,096 | 26 | 2 | 0 | 0 | 0 | 0 |
| rhel 6 | 19,408 | 3,397 | 4,477 | 869 | 1,186 | 1,046 | 1,348 | 1,211 | 5,874 |
| rhel 7 | 18,823 | 1,564 | 5,430 | 1,218 | 1,560 | 1,221 | 1,889 | 1,127 | 4,814 |
| oracle 7 | 7,523 | 1,147 | 3,025 | 340 | 415 | 345 | 821 | 745 | 685 |
| oracle 8 | 13,723 | 110 | 1,931 | 854 | 868 | 886 | 1,745 | 1,477 | 5,852 |
| oracle 9 | 15,609 | 9 | 43 | 111 | 735 | 956 | 2,509 | 2,461 | 8,785 |
| oracle 10 | 11,163 | 28 | 19 | 9 | 6 | 11 | 653 | 2,220 | 8,217 |
| amzn 2 | 7,860 | 53 | 1,800 | 637 | 1,007 | 826 | 681 | 588 | 2,268 |
| Windows Server 2012 R2 | 5,044 | 1 | 1,279 | 328 | 433 | 436 | 417 | 478 | 1,672 |
| Windows Server 2012 | 4,770 | 1 | 1,206 | 312 | 409 | 427 | 382 | 452 | 1,581 |
| Windows Server 2008 R2 | 2,874 | 1 | 1,194 | 273 | 343 | 348 | 300 | 389 | 26 |
| Windows Server 2008 | 2,584 | 1 | 1,069 | 248 | 290 | 314 | 283 | 355 | 24 |
| Windows 7 | 1,798 | 1 | 1,187 | 250 | 320 | 40 | 0 | 0 | 0 |
| Windows 8.1 | 2,009 | 1 | 1,267 | 302 | 390 | 49 | 0 | 0 | 0 |
| Windows 10 | 3,505 | 1 | 1,484 | 341 | 429 | 416 | 383 | 451 | 0 |

Windows: flaws that the monthly documents since 2016 name. The bulletins of 2008 to 2017 come on top (2,606 flaws, 1,286 of them about Server 2012).

## 3. The large holes

### 3.1 By class

Every flaw without a row was put into one class by a rule (`classify.py`). 20 were looked at by hand, 2 of them would stand better in another class. "Range" means that the CVE List or the NVD names an end of the affected versions.

| Class | Without a row | With a range | Attacked | EPSS 10% |
| --- | --- | --- | --- | --- |
| Plugins and themes of WordPress | 44,399 | 43,607 | 0 | 538 |
| Libraries (the lists of GitHub and others name them) | 24,721 | 21,184 | 22 | 835 |
| Devices with firmware | 23,740 | 9,377 | 131 | 1,382 |
| Phones, tablets, their chips | 21,194 | 6,325 | 77 | 104 |
| Oracle and Sun | 12,544 | 3,705 | 35 | 310 |
| IBM | 9,827 | 4,140 | 6 | 99 |
| Industry | 9,614 | 7,055 | 12 | 332 |
| Microsoft, mostly before 2016 | 6,748 | 1,432 | 112 | 3,605 |
| Adobe | 5,942 | 5,419 | 42 | 339 |
| Cisco, without what was put under devices | 3,445 | 1,300 | 14 | 110 |
| Apple | 3,047 | 2,077 | 5 | 72 |
| Linux kernel, old | 1,292 | 625 | 1 | 27 |
| Other named makers | 19,419 | 12,700 | 57 | 1,070 |
| All the rest: 53,875 products | 136,455 | 65,678 | 207 | 4,006 |

"Attacked" here is only what has no row at all: 721. The others that are not found have a row that nothing reads (82), a line "without support", or an answer "unknown".

### 3.2 Asked one by one

| Hole | State today | What is missing |
| --- | --- | --- |
| Debian 11 and older | 9, 10, 11 have rows, with many "unknown" (2.1) | 8 and 7: the two lists that we load do not name them. Debian's own working list (72 MB of text) was not read |
| Ubuntu 20.04 and older | No row | Nothing but four names in `BUNDLE_RELEASES` and the tests. The file is loaded every night already |
| CentOS 7, RHEL 7 | No row | The same. RHEL 5 to 7 stand in the archive that we load. CentOS needs a rule of its own: `tablesFor` in `internal/rows/data.go` asks by the name of the system, and no table is called centos |
| RHEL 8 | 19,463 flaws, all minor releases | Only EPEL: its packages have no rows (515 flaws in EPEL 8, 1,311 in EPEL 7 to 10) |
| SLES 12 | 12.5 only | GA to SP4, and SLES 15 to SP4: in the files that we load. SLES 11 has a file too, our reader does not know its names yet |
| Windows 10 | 1607, 1809, 21H2, 22H2 | The first one (LTSB 2015) and 1511 to 21H1: 4,306 flaws, 8 attacked ones that we do not find, among them CVE-2020-0796 |
| Server 2012 and 2012 R2 | One line "without support" | 5,065 flaws. With the bulletins more. Server 2016 and 2019 are there (7,688 and 8,080) |
| macOS | 3,260 flaws in rows since 2021, and nothing reads a Mac | A reader. 27 attacked flaws wait for it. Before 2021 no list names them by release. For 2,382 of the 3,136 flaws of macOS without a row the CVE List or the NVD has a range |
| Windows, other products | Office, SQL Server, Exchange, SharePoint, .NET | 2,055 flaws in the same documents: Edge, Visual Studio Code, Dynamics, Azure Site Recovery, Skype for Business, old Office |

### 3.3 Databases

[M `known_programs.py`: names of the NVD and of the CVE List]

| Database | Flaws | Row about the program itself | Row of a Linux package | No row | of these with a range |
| --- | --- | --- | --- | --- | --- |
| MySQL | 1,783 | 21 | 1,241 | 542 | 414 |
| Oracle Database | 663 | 3 | 23 | 640 | 113 |
| Db2 | 514 | 0 | 0 | 514 | 214 |
| SQL Server | 510 | 421 | 1 | 89 | 6 |
| MariaDB | 438 | 1 | 333 | 105 | 99 |
| PostgreSQL | 263 | 228, and nothing reads the program | 203 | 28 | 7 |
| MongoDB | 261 | 235 | 20 | 16 | 13 |
| Elasticsearch | 116 | 100 | 21 | 16 | 14 |
| SAP HANA | 82 | 0 | 0 | 82 | 17 |
| Redis | 60 | 0 | 58 | 2 | 0 |

MySQL, MariaDB, PostgreSQL, Redis and others are judged only as packages of a distribution. The same program from its maker, in an archive or on Windows, gets nothing. Oracle names the version that has the flaw and never the repaired one: its map of flaws to patch updates does, and we have a reader (`lists/oracle.py`) that no scanner uses.

### 3.4 Programs, containers, cloud

- **For 42 of our 66 Linux programs we hold only the attacked flaws** [D README]. Jenkins: 7 of 301 flaws and 2 of 1,663 about its plugins. cPanel: 1 of 450. ManageEngine: 9 of 588. WordPress itself: 4 of 366. The scanner finds these programs already.
- **Rows that nothing reads** [M `idle.py`]: Thunderbird 2,919, Jira 330, Bitbucket 260, Apache httpd 245, curl 257, PostgreSQL 229, Visual Studio 342.
- **Nothing about:** Foxit (1,164 flaws), Adobe without Acrobat (4,519 open), Autodesk (418), Zoom (240), WebSphere (541), WebLogic (482), ColdFusion (296, 17 attacked), SAP NetWeaver (569), GitHub Enterprise Server (148).
- **Containers:** no list is missing. The packages in an image are those of the distributions and the libraries of section 5. The scanner does not look into containers [D README, 2 January].
- **Cloud and Kubernetes:** of 137 flaws of Kubernetes 89 have a row, all through Linux packages. Its own feed, and those of Google and Amazon, tell versions in sentences [D `sources/register.yaml`]. Of 525 open flaws of Azure 156 name no version. I take it that most of them are services that Microsoft repairs itself, where no check is possible or needed [E].

### 3.5 Devices

40 systems have rows for 4,797 flaws, VMware not counted. 23,740 flaws of other devices have none, and only 9,377 have a range. For cheap routers the lists name one tried version and no repair: Tenda 79 ranges for 1,841 flaws, Totolink 37 for 1,109 [M `dev.py`].

| Maker | Open flaws | With a range | Attacked |
| --- | --- | --- | --- |
| Cisco, all products | 3,849 | 1,743 | 28 |
| NETGEAR | 1,307 | 997 | 8 |
| D-Link | 1,789 | 565 | 28 |
| HP and HPE, flaws of both counted twice | 1,129 | 577 | 0 |
| Dell | 413 | 374 | 1 |
| TP-Link | 549 | 251 | 6 |
| Aruba | 234 | 227 | 0 |
| Zyxel | 304 | 171 | 14 |

## 4. Which source is good for which years

| | CVE List | NVD |
| --- | --- | --- |
| Flaws to 2016 | Nearly nothing: "n/a" in most records | Product names for 99% |
| 2017 to 2020 | A range for 4 to 20% | Product names for 98 to 99% |
| 2021 to 2025 | A range for 37% in 2021, 63% in 2025 | Product names for 99% in 2021, 60% in 2025 |
| 2026 | A range for 79% | Product names for 38%, and for the flaws published in December only 13% |

[M `years.py`, `more.py`] **So the NVD is the source for the backlog and the CVE List the one for what comes.** Our NVD reader asks for one flaw at a time and knows five systems of three makers (`advisories/nvd.py`). The yearly files hold all: 2002 to 2026, 2 to 60 MB each, no key needed. The copy of Fraunhofer FKIE has everything in 123 MB.

**A range is not always a repair.** Of the 184,624 flaws with a range, 103,097 name the repaired version. The others say only "up to X", so a newer version stays "unknown" after our own rule [M `ends.py`].

## 5. Public lists that code can turn into rows

Everything here is free, without a login and was asked for today. "Names": flaws in the list. "New": no row today, each list on its own.

| List | Size | How | Names | New | Our nearest parser | Tried today |
| --- | --- | --- | --- | --- | --- | --- |
| WordPress list of OSV | 31 MB | `osv-vulnerabilities.storage.googleapis.com/WordPress/all.zip` | 32,691, for 13,930 plugins and themes | 32,673 | `lists/flaws.py` | Read. 13,317 name the repaired version, the rest "up to" |
| GitHub and PyPA: npm, PyPI, Maven, Composer | 288 MB, 57 MB without the malware | one zip for each kind, same place. Parts of a zip can be asked for (`zipcut.py`) | 27,264 | 21,088 | **`lists/flaws.py` is finished, and no scanner reads what it makes** | 39,360 records of GitHub for all kinds, 2 not readable. Our schemes read 94% of the version numbers of these four. 9,890 packages, 346 KB packed |
| The same: Go, Rust, .NET, Ruby, Erlang, Actions | 28 MB | the same | 9,039 | 3,800 | the same | Read |
| Bitnami, server programs | 11 MB | the same | 8,743, 247 programs | 3,074 | the same, finished | 11,298 records, 15 not readable |
| NVD, yearly files | 123 MB at FKIE | `nvd.nist.gov/feeds/json/cve/2.0/` | all | 61,666 ranges that only it has | `advisories/nvd.py`, `cvelist/programs.py` | Read whole |
| CVE List | loaded already | | all | 122,958 ranges | `cvelist/programs.py` | Read whole |
| Ubuntu 14.04 to 20.04 | loaded already, 76 MB | | 64,386 | 3,598 | `readers.read_ubuntu`, as it is | 69 seconds, no error |
| RHEL 5, 6, 7 | loaded already, 493 MB | | 26,036 | 1,525 | `readers.read_redhat`, as it is | 100 seconds, 75 entries not readable |
| SLES 12 to SP4, 15 to SP4 | loaded already | | 35,269 | 168 | `bundles/suse.py`, as it is | 10 releases read, no error |
| Oracle Linux 7 to 10 | 16 MB | `linux.oracle.com/security/oval/` | 22,742 | 215 | `feeds/suse_oval.py` | Numbers counted, no rows made. Its own kernel has two lines of versions under one name [D register] |
| Amazon Linux 2 | 2 MB | updateinfo of the repository | 7,860 | 44 | `bundles/amazon.py` | Counted |
| EPEL 7 to 10, Fedora 43 and 44 | 13 MB | updateinfo | 1,311 and 1,914 | 71 and 60 | `feeds/updateinfo.py` | Counted. Holds only updates that are still in the repository |
| Microsoft, monthly documents | loaded already | | 6,422 about old Windows, 12,019 about other products | 365 and 2,055 | `microsoft/months.py`, `products.py` | Counted |
| **Microsoft, bulletins 2008 to 2017** | 2 MB, one spreadsheet | `download.microsoft.com/.../BulletinSearch.xlsx` | 2,606 | 2,346 | none, 14 plain columns: product, KB number, which one it replaces, CVE | 19,065 lines read |
| Oracle, map of patches | 5 MB and an archive page that was not loaded | `oracle.com/security-alerts/` | 9,868 | 5,966 | `lists/oracle.py`, finished, no scanner | Counted |
| FreeBSD VuXML | 1.5 MB | `vuxml.freebsd.org` | 21,075 | 2,796 | none | Counted |
| NetBSD pkgsrc | 3.3 MB | one text file | 20,596 | 2,600 | none | Counted |
| IBM AIX | 0.9 MB | CSV | 1,634 | 284 | none | Counted |

**No list, so an agent would have to read pages:**
- Devices of Tenda, Totolink, TP-Link, D-Link, Asus and others: one version, no repair. 11,691 flaws since 2016 without a range, 954 of them attacked, likely attacked or with public exploit code.
- SAP: the numbers of the patches stand behind a login [D `docs/ATTACKED_FIRST.md`, 25 December]. 551 of 2,011 have a range.
- Oracle's large programs: the map names the month, the version has to be read from the list of patches of each product.
- Debian 7 and 8 (unless Debian's working list helps), and packages on Debian 9 to 11 that nobody looks after.
- macOS before 2021 by release.
- Products that one person reported once: 45,623 flaws since 2016 in "all the rest". 3,652 of them are attacked, likely attacked or in Exploit-DB. The others are not worth an agent.
- What Google, Amazon and Kubernetes say in sentences: under 250 flaws in all [D register].

## 6. What to build next

**Days.** One day is 8 hours of agent work with tests, attack by a second agent and repair. [E] The basis is measured (`backfill/cost.md`, 2 January): a new family of Linux took 26 minutes, a list of a device maker 19 minutes, a list of Microsoft 26, and attack and repair about half again. The ways to read 136 programs, 63 libraries and 40 systems took 14 hours with attack and repair. I took two to three times of that where something has to be tried on a real machine.

"New" counts after the steps above it, so the numbers add up. [M `plan.py`, days E]

| # | Step | New flaws | A machine of that kind gets named | Attacked, not found today | Hours | New flaws a day |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Ubuntu 14.04 to 20.04 | 3,598 | 24,697 to 54,157 | 8 | 2 | 14,000 |
| 2 | RHEL 5 to 7 and CentOS 7 | 1,303 | 7,128 to 19,408 | 4 | 3 | 3,500 |
| 3 | SLES 12 to SP4, 15 to SP4 | 168 | up to 35,269 together | 4 | 2 | 700 |
| 4 | Amazon Linux 2 | 15 | 7,860 | 1 | 1 | 100 |
| 5 | Oracle Linux 7 to 10 | 99 | 7,523 to 15,609 | 2 | 4 | 200 |
| 6 | EPEL and Fedora | 92 | up to 1,914 | 0 | 2 | 400 |
| 7 | Old Windows: 2008 to 2012 R2, 7, 8.1, 10 without a file | 2,602 | 1,798 to 5,046, more with the bulletins | **94** | 10 | 2,100 |
| 8 | Plugins and themes of WordPress | 32,672 | | 0 | 7 | **37,000** |
| 9 | Libraries of npm, PyPI, Maven, Composer, with the plugins of Jenkins | 20,386 | | 12 | 8 | **20,000** |
| 10 | CVE List and NVD as second source for what the scanner finds already | 5,136 | | 30 | 8 | 5,100 |
| 11 | A reader for macOS. No new rows: 2,784 flaws that lie idle | (2,784) | 3,260 | 27 | 5 | 4,500 |
| | **Steps 1 to 11** | **66,071** | | | **52, 6 to 7 days** | |
| 12 | 100 further programs | 13,994 | | 21 | 17 | 6,600 |
| 13 | 200 more | 9,427 | | 62 | 33 | 2,300 |
| 14 | Go, Rust, .NET, Ruby in applications | 3,594 | | 11 | 10 | 2,900 |
| 15 | Oracle: map of patches, and reading the patches of WebLogic and the database | 4,129 | | 14 | 16 | 2,100 |
| 16 | Ten more makers of devices | about 5,000 | | up to 85 | 25 | 1,600 |
| 17 | FreeBSD | 1,132 | 21,075 names of ports | 7 | 6 | 1,500 |

**Two orders, and the owner's goal decides.**
- **By flaws for each day:** 8, 9, 1, 12, 10, 11, 2.
- **By machines and attacked flaws:** 1, 2, 7, 11, 9, 10, 8. I would go this way. An old Ubuntu, CentOS 7 or Server 2012 R2 stands in many networks and shows nothing today. A list of 32,672 plugins helps only who has WordPress, and its flaws are rarely attacked: 152 new ones with EPSS 10%, and none on CISA's list that we do not have.

After step 11 about 178,000 flaws have a row (41%). After 1,000 further programs about 215,000 (50%). If every range of a public list were a row: 308,600 (71%). So "100000s" is real in this layer. I take it that the last 20% are products that hardly anybody has [E].

| Year | Flaws | Row today | After steps 1 to 11 | If every range in a public list were a row |
| --- | --- | --- | --- | --- |
| 2012 | 5,494 | 1,216 (22%) | 1,864 (34%) | 3,325 (61%) |
| 2013 | 6,226 | 1,640 (26%) | 2,379 (38%) | 3,783 (61%) |
| 2014 | 8,436 | 1,694 (20%) | 2,529 (30%) | 4,506 (53%) |
| 2015 | 8,120 | 2,048 (25%) | 3,236 (40%) | 5,544 (68%) |
| 2016 | 9,377 | 2,769 (30%) | 4,411 (47%) | 6,427 (69%) |
| 2017 | 14,772 | 4,261 (29%) | 5,713 (39%) | 8,863 (60%) |
| 2018 | 16,194 | 3,919 (24%) | 5,373 (33%) | 9,823 (61%) |
| 2019 | 16,110 | 4,284 (27%) | 6,050 (38%) | 11,257 (70%) |
| 2020 | 19,410 | 4,777 (25%) | 6,724 (35%) | 13,516 (70%) |
| 2021 | 22,626 | 5,706 (25%) | 7,748 (34%) | 17,226 (76%) |
| 2022 | 26,471 | 7,363 (28%) | 10,519 (40%) | 18,969 (72%) |
| 2023 | 30,685 | 6,752 (22%) | 12,530 (41%) | 22,399 (73%) |
| 2024 | 38,523 | 8,213 (21%) | 18,131 (47%) | 29,014 (75%) |
| 2025 | 43,811 | 8,694 (20%) | 21,027 (48%) | 32,545 (74%) |
| 2026 | 117,780 | 43,061 (37%) | 61,655 (52%) | 99,346 (84%) |

### What each step needs

1. **Ubuntu, RHEL, SLES:** the releases in `config.py`, `ROWS_AFTER_THE_END`, a test on a container for each, and for CentOS the rule that it takes the rows of RHEL of the same number with the mark `.el7.centos`. The report has to say that nearly half of the repairs of these four Ubuntus are for subscribers only (16.04: 7,201 beside 7,693 for everybody).
2. **Old Windows:** rows by KB number, because builds stand in the documents only since the end of 2020 (3,665 of 5,067 flaws of Server 2012 have one). Since October 2016 the monthly updates hold the earlier ones (from knowledge, not looked up), so "the newest monthly update is older than the repair" can decide. **This rule is my conclusion and was not tried on a machine.** Needs one Server 2012 R2 for a test, which nobody has started yet.
3. **WordPress:** the scanner reads three plugins by name (`programtable.go`). It has to list the folder of plugins and read the head of each main file. Then code alone adds every further plugin.
4. **Libraries:** the rows are one small writer away. The scanner looks only for names that rows speak about and stops at 1,000 jars, 200 folders of modules and 20 applications. With 9,900 names these limits have to be measured again. Many findings will be `potential`, because no process has the library open.
5. **Second source:** yearly files of the NVD, and a table of names from NVD to ours. Take only "affected" from it, never "good", as `nvd.py` does today.
6. **macOS:** a small script that reads the version and the list of apps. A Mac is needed. GitHub rents Macs to public repositories for tests: from knowledge, not checked.
7. **Further programs:** pick by attack and not by count. The 100 programs with the most flaws hold 21 attacked ones. 100 chosen by attack hold 71, with nearly the same number of flaws (13,591): ColdFusion, MiCollab, Ivanti Endpoint Manager, N-central, NetWeaver Java, Fireware, SysAid, Jira, Kentico, vBulletin, FreePBX (`plan.txt`, last lines). Some cannot be tried without a contract (Siebel, E-Business Suite).

### What holds for all steps

- **Each new list had wrong "not affected" answers at first** [D `backfill/cost.md`]: 147 about PAN-OS, 23 of 1,212 pairs about programs. So no list goes in without an attack, and the NVD and OSV never say "good".
- **More rows mean more findings that cannot be used because of the settings.** L1 brings 66,000 flaws, L2 has answers for 1,178. Libraries and plugins are mostly "only if the application uses it that way". L1 should not run far ahead of a plain answer for them.
- The weight is no problem: libraries 346 KB and plugins 350 KB packed.
- A new kind of row needs a new version of the scanner. Steps 1, 3, 4 and 10 need none, CentOS in step 2 needs one line.

## 7. What I could not find out

- How many machines run each system or program. No public list says it, so "stands in many networks" is a judgement.
- Whether a real old machine is read well. No scan was started. Our Ubuntu 14.04 to 20.04 and RHEL readers gave rows, and nobody has compared them with a host.
- How many of the 184,624 ranges are wrong. Nobody has compared the NVD or the OSV list of WordPress with the makers. They are made from the same records, so they are no second witness.
- Debian's working list and Oracle's archive page were not loaded.
- The classes come from a rule on names. Names of the NVD and of the CVE List differ, so a count for one program can be off by some flaws. Products with two names stand twice in the list of 100.
- Flaws without a CVE number (about 4,500 records in the lists of section 5) have no place in our rows, which are ordered by it.
