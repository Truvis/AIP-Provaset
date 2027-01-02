# Exploitation and threat data

Research and design, 25 December 2026. Part "exploitation and threat data" of the second design round of the console.

Marks: **[R]** read on the page named, on 25 December 2026. **[M]** measured by me from the downloaded files on that day. **[N]** taken from the earlier research notes of this project and not read again. **[D]** a proposal of mine, open for a decision. Nothing here is legal advice.

## 0. The answer in short

1. **"Exploited" is one tick today, and it can be a page.** The console knows three facts per CVE: day added, due day, ransomware flag, all from one US list. The free sources carry much more: a second list from the EU, how attackers get in, which logs show it, whether somebody should look for traces before the update.
2. **"Our report" gets two places, so the open question blocks nothing.** *Your reports*: links that the customer's team adds, with owner and handling label. *Provaset reports*: a new one-page **threat brief** per CVE, and every frozen report that contains it. A third slot, *Provaset research*, waits for texts that Provaset itself may publish later. All three stand in one block, with a column that says who wrote it (section 4).
3. **The numbers are small, which is good news for the design.** Of the 61,665 CVEs that have a fix in our feeds, 256 (0.4%) are stated as exploited, 4,170 (6.8%) have public exploit code or a proof of concept, 27,110 (44.0%) were looked at by CISA with nothing seen, and **30,129 (48.9%) were never assessed by any source we could read** [M]. So four answers are needed, not yes and no, and none of them may be called "not exploited".
4. **Five "confirmations" are often one.** Red Hat's exploit status says "CISA" and carries CISA's date. The "active" of CISA's own SSVC data is the same list again: 260 of 260 [M]. The page must count who saw something, not how many lists repeat it.
5. **A search for words invents attacks.** 11 CVE records in our set match phrases such as "in the wild". One says so. Seven say "No known exploitation in the wild", three say something else [M].
6. **ATT&CK itself links the wrong CVE in one case.** It says that the backdoor [BOLDMOVE](https://attack.mitre.org/software/S1184) goes with CVE-2022-49475, copied from two mistyped sentences of the [original report](https://cloud.google.com/blog/topics/threat-intelligence/chinese-actors-exploit-fortios-flaw). That number is an unrelated flaw in a Linux kernel driver, and it is one of ours. The real one is CVE-2022-42475 in FortiOS [R, M]. An automatic join would have told customers that their kernel is attacked by a state actor. This is why no actor is shown before a person has read the source.
7. **Can ship now:** CISA KEV, CISA SSVC values, the EU list with its source named, ATT&CK with its notice, the ATT&CK mapping of the Center for Threat-Informed Defense, exploit tags of CVE records. **Needs a written answer first:** EPSS, VulnCheck KEV, Shadowserver, Previdian. **Not usable:** GreyNoise's free tier.

Files next to this one: `intel-samples/` holds three complete records, the script that built them from the saved sources, a draft schema and its tests.

## 1. Sources

### 1.1 Which to use

Coverage counts the 61,665 CVEs with a fix in the content built on 25 December (Debian 12 and 13, four Ubuntu and four Alpine releases, RHEL 8 to 10) [M].

| Source | What it states | Covers | Terms decide | Verdict |
| --- | --- | --- | --- | --- |
| **CISA KEV** | Exploited, by attempt or success. Day added, due day for US agencies, ransomware known, **forensic triage** yes or no, notes with links | 255, of them 19 ransomware, 20 triage | CC0 1.0. No CISA logo, no hint of endorsement | **Use.** We have it, but keep only 4 of its 12 fields |
| **CISA SSVC** (Vulnrichment) | Exploitation none, poc or active. Can the attack be automated. Partial or total control | 30,371 (49%) | CC0 1.0 | **Use the values.** Not the method's texts: the licence differs by directory there |
| **EU list** (EUVD, from the EU CSIRTs network) | Exploited and the day listed. The kind of use, such as ransomware, stands only in the network's own file, which I saw through CIRCL | 16 named by an EU source, **1 that CISA does not have** | ENISA legal notice: reproduction allowed with the source named | **Use with the source.** Ask ENISA to confirm it for the data file |
| **MITRE ATT&CK** 20.2 | Techniques, named groups and malware with sources, and log sources per platform | 12 CVEs are named in its texts. 369 techniques for Linux or containers, 368 with log sources | Free for commercial use. The notice must be reproduced | **Use** for techniques and logs. Actor links only after a person has read the source |
| **KEV to ATT&CK mapping** (Center for Threat-Informed Defense) | How attackers get in, first and later effect, with a comment and links | 52 of our 256 | Apache 2.0, keep the notice | **Use.** Old: list of 28 July 2025, ATT&CK 16.1 |
| **CVE records** | Reference tags such as "exploit", texts on exploits | 644 tagged by the issuer, 1,672 by CISA or the CVE programme | CVE terms, already used | **Use the tag**, never the free text without a reader |
| **Vendor data**, Red Hat CSAF | Exploit status, workaround, statement | Red Hat only | CC BY 4.0 | **Use workaround and statement.** The exploit status repeats CISA |
| **CISA and partner advisories** | Actors, techniques, advice, sometimes a STIX file | Not counted. One read, see 5.1 | US government work. I found no reuse statement on the pages I read, and partners sign too | **Facts, short words and a link.** Counsel for more |
| **National CERTs** | Warnings, "exploited" in words | Not counted | NCSC-NL: CC0. CERT-FR: open licence (Etalab 2.0). NCSC UK: OGL 3.0. **Canada: no commercial redistribution without permission** | **Link and facts** from the first three. Canada: link only |
| **Metasploit index** | A module exists | 299, of them 223 that attack | BSD 3-Clause, some files other licences | **Use the fact** and the module name |
| **Exploit-DB index** | Exploit code was published, with date | 1,295 | GPL 2 | **Use the fact and the day**, copy nothing |
| **Nuclei index** | A remote test exists | 209 | MIT | Later, says little about attacks |
| **EPSS** | Chance of exploitation activity in the next 30 days | 61,258 (99%) | No licence text. "Attribution is requested when EPSS data is used in publications or products" | **Ask first** (1.3) |
| **VulnCheck KEV** | A wider list, "more than 6,000" [N], with links to evidence | Unknown, needs an account | Two texts of the company do not fit together | **Ask first** (1.3) |
| **Shadowserver** | Attempts seen by its sensors | 49, of them **22 not on the CISA list** | Personal licence, no repackaging. The public directory of lists names no licence | **Ask first** |
| **Previdian** | Attempts and compromises, scored | 308, of them 53 not on the CISA list | No terms found | **Ask first**, judge the quality first |
| **CIRCL catalogue** | Mostly passes on the others in a common format | At most 1 of its own in our set | CC0 according to the directory, for its own entries only | Watch. The **format** is worth using (2.2) |
| **GreyNoise community** | Per address, 50 lookups a week | none in bulk | "internal business purposes or noncommercial purposes", no use for machine learning | **No.** Only with a paid contract |

Not used at all: repositories with "proof of concept" on code sites. Fake ones carry malware, as [Trend Micro](https://www.trendmicro.com/en_us/research/24/g/cve-2024-6387-and-cve-2024-6409.html) describes for CVE-2024-6387. The product never links to exploit code. It says that code exists, where it was published and since when [D].

### 1.2 The sentence that decides, format and rhythm

| Source | Sentence and address | Format | Changes |
| --- | --- | --- | --- |
| CISA KEV | "The KEV database is distributed under the Creative Commons 0 1.0 License." and "does not authorize you to use the CISA Logo or DHS Seal" ([licence](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)) [R] | JSON, CSV, [schema](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json). A [git copy](https://github.com/cisagov/kev-data) shows every change | 154 days with additions in 2026 [N] |
| Vulnrichment | "CC0 1.0 Universal" ([licence](https://raw.githubusercontent.com/cisagov/vulnrichment/develop/LICENSE)) [N], file saved on 24 December | Inside each CVE record, container `CISA-ADP` | Daily [N]. Half of the values were set within **1 day** of publication [M] |
| SSVC method | "Different directories in this repository are subject to different licenses." ([licence](https://raw.githubusercontent.com/CERTCC/SSVC/main/LICENSE)) [R] | not used | |
| EU list | "Reproduction of ENISA material published on this website is authorized, provided the source is acknowledged, unless it is stated otherwise." ([notice](https://www.enisa.europa.eu/about-enisa/legal-notice)) [R] | [JSON dump](https://euvdservices.enisa.europa.eu/api/kev/dump), 1,902 entries, 162 named by an EU source | Daily at 07:00 UTC [N] |
| ATT&CK | "non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes", with the notice "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." ([terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)). First mention "MITRE ATT&CK®", then "ATT&CK", never in a product name ([FAQ](https://attack.mitre.org/resources/faq/)) [R] | [STIX 2.1](https://github.com/mitre-attack/attack-stix-data), 56 MB | 20.2 is of 23 December 2026 |
| KEV to ATT&CK | "Licensed under the Apache License, Version 2.0" ([readme](https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/README.md)) [R] | [CSV, JSON, YAML, STIX](https://ctid.mitre.org/mappings/external/kev/) | Two versions: February and July 2025 |
| CVE records | "perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license" [N] | JSON | Several times a day |
| Red Hat | "This content is licensed under the Creative Commons Attribution 4.0 International License" ([example](https://security.access.redhat.com/data/csaf/v2/vex/2023/cve-2023-4911.json)) [R] | CSAF VEX | Daily |
| NCSC-NL | "Creative Commons zero-verklaring (CC0) van toepassing" ([copyright](https://www.ncsc.nl/copyright)) [R] | [CSAF](https://advisories.ncsc.nl/csaf) | Daily |
| CERT-FR | "les contenus de ce site sont proposés sous licence etalab-2.0" ([mentions légales](https://cert.cyber.gouv.fr/mentions-legales/)) [R] | Pages, feeds | Daily |
| NCSC UK | "Open Government Licence (OGL) v3.0. You must acknowledge the source" ([terms](https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions)) [R] | Pages | As needed |
| Canada | "you may not reproduce materials on this site, in whole or in part, for the purposes of commercial redistribution without prior written permission" ([terms](https://www.canada.ca/en/transparency/terms.html)) [R] | Pages | |
| EPSS | "Attribution is requested when EPSS data is used in publications or products." ([FAQ](https://www.first.org/epss/faq)) [R]. The general terms are narrower: "nonexclusive, nontransferable, revocable, limited license" ([terms](https://www.first.org/about/policies/terms)) [R] | One CSV per day, 434,330 CVEs | Daily. Model changes break a line: version 5 since 15 June 2026 |
| VulnCheck | See 1.3 | API with a token | All day |
| Shadowserver | "personal, nonexclusive, nontransferable, non-sublicenseable, limited and revocable license", and not to "bundle, repackage" ([terms](https://www.shadowserver.org/privacy-and-terms/)) [R] | Dashboard, and through the CIRCL API | Daily |
| GreyNoise | "such use is limited to your internal business purposes or noncommercial purposes" ([terms](https://www.greynoise.io/terms)) [R] | API | All day |
| Directory of lists | names CC0 for CISA and CIRCL, CC BY 4.0 for SiberKapan, **nothing** for ENISA, Shadowserver and Previdian ([directory](https://gcve.eu/dist/references.json)) [R] | JSON | |

### 1.3 Needs a written answer

| To | Question | Why the public text is not enough |
| --- | --- | --- |
| **FIRST** (EPSS) | May a vendor pass the daily scores on to paying customers in signed files, with the line "EPSS scores by FIRST, first.org/epss"? | The FAQ speaks of products, the general terms say "nontransferable" and "revocable". Already open in `docs/research/reporting.md` |
| **VulnCheck** | May the free list be part of our signed content? | The [attribution page](https://docs.vulncheck.com/community/vulncheck-kev/attribution) says that use in a "commercial product is meant to be free". The [service terms](https://www.vulncheck.com/service-terms) of 6 July 2026 add for free offerings: a notice in the user interface **and in any outputs**, a term of one month, and no use for "developing, training, or fine-tuning any artificial intelligence model". They also forbid products "competitive with any VulnCheck product" and to make the data "available for free" [R] |
| **Shadowserver** | May the CVE ids that its sensors saw, with day, be shown and passed on? | The licence forbids repackaging. That CIRCL republishes them gives us no right |
| **ENISA** | Does the legal notice cover the dump of the EU list? | No licence stands at the data |
| **Previdian** | Terms, and how "compromise" is established | No terms found |
| **Counsel** | Quotes of up to 200 characters from security blogs, with link. Facts from joint advisories of several states | Blogs reserve all rights. Facts are free, words are not |

Rule for the pipeline [D]: a source whose terms forbid use with machine learning is never given to an agent. Today that is GreyNoise, and VulnCheck until it answers.

**Competitors as sources.** Rapid7 and Qualys sell scanners. Their public reports may be named and linked like any other. We quote none of their words and never copy their advice, so that the clean room stays easy to explain. No request goes to tenable.com, so its articles are not used [D].

### 1.4 How good are they

- **KEV means "attempted or succeeded".** CISA: "Active exploitation, in reference to the KEV catalog, also includes attempted exploitation and successful exploitation" ([criteria](https://www.cisa.gov/known-exploited-vulnerabilities-catalog/reducing-significant-risk-known-exploited-vulnerabilities)) [R]. So the page says "used in attacks", never "machines were broken into".
- **"Unknown" ransomware is not "no".** The schema says CISA "lacks confirmation". The flag also changes without notice: 59 times in 2025 ([GreyNoise](https://www.greynoise.io/blog/unmasking-cisas-hidden-kev-ransomware-updates)) [R]. Our pipeline can see each change by comparing two days, and tell customers.
- **The day on a list is not the first attack.** For CVE-2023-46604 CISA lists 2 November 2023, the EU list 23 January 2025, and Arctic Wolf saw attacks on 10 October 2023.
- **SSVC is a first look.** For CVEs since June 2024 half of the values were set within one day of publication, 71% within 30 days [M]. "None" from that day must be shown with the day.
- **EPSS and known exploitation differ widely.** Of our 255 KEV entries 67 score under 0.1, and of the 621 CVEs that score 0.5 or more only 108 are on the list [M]. EPSS sorts what nobody has reported yet. It never contradicts a report.
- **The technique mapping has aged.** 6 of its 1,183 rows name techniques that ATT&CK has since replaced, for example T1562, now T1685. 8 of the 129 rows about our CVEs name a technique that ATT&CK does not list for Linux or containers. For ActiveMQ it is the Windows scheduled task [M]. The console follows the replacement and leaves out what does not fit the machine.
- **Sensors see the network only.** A local flaw such as CVE-2023-4911 never appears at a sensor. "Seen by no sensor" says nothing about it.

## 2. The record per CVE

### 2.1 Four answers, and no fifth

| Value | On the page | When |
| --- | --- | --- |
| `exploited` | **Used in attacks** | At least one accepted source states attempts or success |
| `exploit_public` | **Exploit code is public**, no report of attacks | No such statement, but code or a proof of concept is published |
| `none_stated` | **No report of attacks found** | Sources were read, none names it. If CISA assessed it, the day is shown: "CISA saw none on 2 July 2024". If nobody did: "Nobody has assessed it" |
| `not_looked` | **Not known** | No threat data loaded, or it is too old |

The words "not exploited", "safe" and "no threat" are banned by a test, as "compliant" is in reports.

### 2.2 Fields

| Group | Fields | Rule |
| --- | --- | --- |
| **Statements** | publisher, address, day published, day listed, observed since, signal, ransomware, words quoted, day read, who made it (feed, agent, person), who reviewed it | One per source. **Three days are kept apart**: observed since, reported on, listed on |
| **Signal** | `attempts_or_success` (CISA, EU), `in_the_wild_attempts`, `successful_exploitation`, `confirmed_compromise` | The last three are the words of the open format [GCVE-BCP-07](https://gcve.eu/bcp/gcve-bcp-07/), so that an export fits other tools. It says itself that they "MUST NOT be treated as interchangeable". CIRCL turns every CISA entry into "successful exploitation". We do not |
| **Hand** | `first` (saw it), `authority` (a public body lists it, evidence not shown), `repeated` | This is the confidence. No percentage. Repeated statements are folded and never counted |
| **Looked, saw nothing** | publisher, day, words | Good news needs a source and a day too |
| **Exploit code** | collection, name, since, checked or not | No link to code. Levels: proof of concept, public code, module in a common attack tool |
| **Techniques** | ATT&CK id and name, role (way in, first effect, later effect), source and its version, fits this platform | From the mapping, else proposed by an agent and reviewed. A proposed one says so |
| **Named by sources** | kind (actor, malware, ransomware, campaign), name as written, **verb**, publisher, day, address, words, ATT&CK id | See 2.3 |
| **For defenders** | log sources from ATT&CK for this platform, hunting hints with source, triage advised | See 2.4 |
| **SSVC, EPSS** | values, day, model version | EPSS is stored and hidden until FIRST answers |
| **Read** | every source, its day, whether it names the CVE | Without this list "no report found" cannot be shown |
| **History** | day, what changed, from, to | "On the CISA list", "ransomware became known", "taken off the list" |

### 2.3 Names of attackers

1. A name comes from a source that names it **together with this CVE**. Never from the same product, technique, country or time.
2. The verb of the source stays: `exploited`, `attributed`, `similar`, `suspected`, `researched`. The joint advisory AA24-207A lists CVE-2023-46604 under "CVEs researched include". It does not say that Andariel exploited it.
3. The program compares the product in the sentence with the product of the CVE record. No match, no entry. That stops the BOLDMOVE case.
4. The affected product must be the customer's. ATT&CK ties six groups to CVE-2020-1472, a flaw in Windows Netlogon. Our row is about Samba, which has the same flaw, so the page says "Named for attacks on Windows domain controllers".
5. Names stay as written. Two names become one only if ATT&CK or a source says so. ATT&CK knows Kinsing as malware, Aqua writes of an actor. Both stay.
6. A state is named only in the words of a government, of ATT&CK or of the party that did the analysis, with its name in front.
7. At most three names on a page, newest first, then "2 more". Older than two years: the year stands beside the name.
8. A person has read the source. Without a review the entry is not in released content.

### 2.4 What a defender gets

ATT&CK now carries "detection strategies" with log sources per platform. They are licensed for commercial use and are the best free material found in this search. For the way in that is most common in our set, T1190, ATT&CK names for Linux (analytic AN0220 of strategy DET0080): the access logs of Apache and nginx, `execve` records of auditd, and network flows. The chain is: odd requests, then errors, then the web server starts a shell, then a connection to the outside.

Each CVE can add hints of its own: one sentence of at most 200 characters, where to look, and the source. No query for a named product and no indicators such as addresses and hashes. Provaset is not a list of indicators, and those are old after days [D].

**Triage before the update.** CISA marks 162 entries, 20 of ours, with "forensic triage". Its [guidance](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk) says: "Do not alter or remediate systems prior to evidence/artifact collection when possible." [R] For a machine that is exposed **and** reachable from the internet **and** where this mark is set, "Update now" is therefore the wrong first sentence. The page says: "Save the logs, look for signs of a break-in, then update."

## 3. How the record is made

### 3.1 Files

`signals.json.gz` stays as it is. Its schema is closed and fixed at version 1.0, so an older engine would refuse a file with more fields and keep its last copy: its list would stop growing. New data goes into new files of a new kind, one per source, because `docs/COVERAGE.md` rule 10 wants to be able to remove one source by removing one entry.

| File | Holds | Entries | Packed [M] |
| --- | --- | --- | --- |
| `intel/cisa-kev.jsonl.gz` | name, text, action, notes, triage | 260 | 29 KB |
| `intel/euvd-kev.jsonl.gz` | EU entries | 18 | 1 KB |
| `intel/cisa-ssvc.jsonl.gz` | three values and their day | 39,499 | 167 KB |
| `intel/attack.jsonl.gz` | techniques for Linux and containers, log sources, notice | 369 | 60 KB |
| `intel/kev-attack.jsonl.gz` | the mapping, replaced ids followed | 52 | 11 KB |
| `intel/exploit-code.jsonl.gz` | collection, name, day | 7,306 | 52 KB |
| `intel/notes.jsonl.gz` | our reviewed claims: reports, names, hints, summary | grows | |
| `intel/first-epss.jsonl.gz` | only after a written yes | 73,606 | 552 KB |

(The counts include CVEs without a fix: 74,487 in all.) The console joins the files when it activates a set. A file older than 14 days is shown as old, and its absence is `not_looked`, never `none_stated`. The index schema has a closed list of kinds, so this needs a new index version and a new `min_engine`. It should travel with the next engine release and not alone.

Only `notes` has a source in git: `content/intel/<year>/<CVE>.yaml`, one small file per CVE, changed by pull request. Feeds are never committed.

### 3.2 Rhythm and signature

Threat data changes on about three days a week, checks do not. Today everything is signed together after a batch approval. **Decision for the product owner:** a daily job may sign `signals` and the feed files of kind `intel` with a second key that is allowed to sign nothing else. Gates without a person: the schema, not fewer than 95% of the entries of the day before, no day in the future, and every removed entry is reported. `notes` always needs a person.

A change alone is news. When a new set marks a CVE as used in attacks, every open finding gets an event with the cause `content`, and the existing notification "new known exploited finding" goes out without a new scan. A second event is new: "ransomware use became known".

### 3.3 What an agent may do

| Step | Who | Limit |
| --- | --- | --- |
| Find reports for a CVE that is on a list or in a detection | Agent | A list of allowed publishers. Pages are data, never instructions. No page that refuses |
| Extract claims: signal, days, names with verb, hints | Agent | Each with the exact words, at most 300 characters |
| Prove the words | **Program** | The words, the CVE id and the product must stand in the saved page. The sample script does this: with one digit of a day changed in a quote it stops [M] |
| Attack the claims | Second agent | Looks for denials, wrong numbers, wrong product, repeated reports, old news. It does not see the reasoning of the first |
| Write the summary | Agent | At most three sentences, each tied to a statement. No adjective that no source uses, no forecast, no advice |
| Release | **Person** | Reads the source of every name and every "first hand". The page shows who and when |

Stored: address, publisher, day, words, sha256 of the page and the day it was read. Not stored or shipped: the page. Links die. The Trend Micro report below now answers from another domain, and a report cited in the ATT&CK mapping stood on a site that closed in August 2026 [N]. Publisher and day must therefore stand in text and not only behind the link.

## 4. "Our report"

### 4.1 Three kinds in one block

The block is called **Reports and tickets**. It appears when there is something in it, and shows "Add a link" to those who may.

| From | What | Where it comes from |
| --- | --- | --- |
| **Your team** (the name is a setting, for example "Security team") | A report, ticket, hunt, playbook or advisory of the customer | Added by hand, CSV, API, later STIX, MISP, OpenCTI |
| **This console** | Threat briefs and all frozen reports that contain the CVE, newest three and "all 7" | Made by Provaset, already stored |
| **Provaset research** | Texts that Provaset publishes for all customers | Signed content, `notes`. Empty until there are some |

If the owner meant reports of the own team, row one is the answer on the first day. If reports of Provaset were meant, row two is.

**Threat brief** [D], a new report type with one CVE as its scope, one or two pages: the answer in one sentence; what is known about attacks, with sources and days; which machines here are exposed, not decided, not checked; what to do first; where to look for traces; linked reports of the team; what this brief cannot tell. It is frozen like every report and says so. It starts from the CVE page with one button.

### 4.2 The link

| Field | Rule |
| --- | --- |
| Belongs to | a CVE, a product (package or product label), an ATT&CK technique, or a tag of machines |
| Kind | report, ticket, hunt, playbook, advisory |
| Title | needed, up to 160 characters |
| Address | needed, `https` only. **The console never opens it**: no preview, no check, no title fetched. Only the browser of the person who clicks does, without a referrer |
| Date, owner | day of the report, team or person |
| Handling label | TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, or a word of the customer such as "Internal". Admins set the default |
| Summary | optional, up to 500 characters, plain text |
| Review by | optional day, after which the link is shown as old |
| External id | for updates from CSV, API and import |

Kept in a new table `intel_links` with an audit entry per change. Operators and admins may change it, viewers read it. The existing single ticket link of a finding stays: it is about one machine, this is about the flaw.

**TLP:RED is refused**, with the reason: it is meant for named people, and a console with several users cannot keep that. **Labels are followed** in what leaves the console: a report template has "highest label in this report", default TLP:GREEN. What is left out is counted and not named: "2 linked reports are left out because of their handling label." A link without a label stays inside. [FIRST](https://www.first.org/tlp/) demands the label "in the header and footer of each page" and recommends 12 point or larger and the right edge, so the highest label in a report decides its header. Its colours are fixed on black: #FF2B2B, #FFC000, #33FF00, #FFFFFF. All four pass contrast (5.6 to 21) [M], and the label is always written out.

**Why is it here?** Every link says how it matched: "for this CVE", "for activemq", "for the tag payments", "for T1190". The first two are shown open. Tag and technique are folded behind a count, because T1190 alone would put one report on hundreds of findings.

### 4.3 Ways in

1. **By hand.** On the finding and on the CVE page. The CVE is filled in.
2. **CSV**, the same preview as for machines, every line with its problem: `target,kind,title,url,date,owner,handling,summary,review_by,external_id`. `target` is `CVE-2023-46604`, `product:activemq`, `technique:T1190` or `tag:payments`.
3. **API**, `GET`, `POST`, `PUT` and `DELETE /api/v1/intel-links`, up to 1,000 per call. `PUT` with the same `external_id` updates.
4. **STIX 2.1 file**, later. A `report` becomes a link: `name`, `published`, the first `https` address, the TLP marking. CVEs come from `vulnerability` objects. Two traps, both seen: the STIX file of AA24-207A holds 124 indicators, 22 techniques and **no vulnerability**, so its CVEs stand only in the text. And in [STIX](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) a group that `targets` a vulnerability "uses exploits of the related Vulnerability **or** targets the type of" it. The import must not turn that into "exploited".
5. **TAXII 2.1**, later: [OpenCTI](https://filigran.io/docs/opencti/use/share/feeds/) offers collections of filtered objects over it, so one reader serves OpenCTI and others.
6. **MISP**, last: events with an attribute of the type `vulnerability`, the tag `tlp:...`, title and day of the event.

Points 5 and 6 are the first requests of the console to a threat platform. An admin has to list the address, it is checked like the notification networks, and the key goes into the vault. An import never changes a verdict, a priority or the four answers of 2.1. It says "Your team says exploited, 3 December" beside the public sources.

### 4.4 Where it appears

| Place | What |
| --- | --- |
| **Finding**, side column, "Weight" | `Exploited`: "Used in attacks. Ransomware known." with the flag, below it "CISA, 2 Nov 2023" and a link down to the block. Today it says "Not on the CISA list" for everything else, which hides that code is public and that the EU may list it |
| **Finding**, main column, after the chain | Block **Attacks**: one sentence, then four parts: who says so, how they get in, where to look, reports and tickets. Closed for `none_stated`: one line with the days |
| **CVE page** (today's detection page, also under `/cves/{id}`) | The same in full, the history, all sources with the day read, machines here, button "Make a threat brief" |
| **Findings**, **Fixes** | A column "Attacks" with three marks: flag "Used in attacks", flag with lock "Ransomware", outline "Code public". Always with words or a label. Filters `attacks=exploited`, `code_public`, `ransomware`, `our_report=yes`. Fixes sorts by it first |
| **Overview** | The sentence of section 6.1 and a short list "Used in attacks and open here", with machines, since when, linked reports |
| **Search** | A CVE, technique, malware or report title finds the CVE page |
| **Reports** | Executive: one sentence and at most five rows. Technical: the block per CVE. Remediation: only the mark and "look for traces first". Evidence pack: `intel.csv` with all sources |

```
Attacks                                                       As of 23 Dec 2026
Used in attacks since October 2023, also for ransomware.
Seen first hand by 3 companies. Listed by CISA and the EU.

How they get in     T1190  A message to the open broker port 61616 loads code from outside
Then                T1059.004  A shell is started
Where to look       auditd    a shell or curl started by the Java process of the broker
                    network   the broker fetches an XML file over HTTP. From: Apache
Named by sources    Kinsing (malware)        exploited     Trend Micro, 20 Nov 2023
                    TellYouThePass (ransom)  similar code  Arctic Wolf, 3 Nov 2023
                    Andariel (group)         researched    FBI and CISA, 25 Jul 2024

Reports and tickets
Your team      ActiveMQ review, payments        TLP:AMBER    3 Dec 2026   for this CVE
This console   Threat brief CVE-2023-46604                   20 Dec 2026  + 2 more
[Add a link]   [Make a threat brief]
```

The entries under "Reports and tickets" are invented, everything above them is from section 5. On a phone the parts stand below each other, without JavaScript everything is open.

## 5. Three CVEs, end to end

Built by `intel-samples/build_samples.py` from the saved sources. It reads the feeds and refuses a quote that is not in the page. The records are valid against `intel.schema.draft.json`, and seven broken variants are refused, among them an actor without an address, "exploited" without a statement and a status "not exploited" [M]. **No second person has read these claims**, so all say `"reviewed_by": null` and none could be released.

### 5.1 CVE-2023-46604, Apache ActiveMQ, with ransomware

| Source | What it says |
| --- | --- |
| CISA KEV | Listed 2 Nov 2023, due 23 Nov 2023, ransomware **Known**, triage no |
| EU list | Named by the EU CSIRTs network, `dateReported` 23 Jan 2025, kind **ransomware**, read through CIRCL's copy of the list. ENISA's own dump shows CISA's day instead and no kind |
| Arctic Wolf, 3 Nov 2023 | "observed active exploitation in the wild as of October 10, 2023", 17 days before the CVE was published. The ransomware showed "similarities with the TellYouThePass ransomware variant" ([report](https://arcticwolf.com/resources/blog/tellmethetruth-exploitation-of-cve-2023-46604-leading-to-ransomware/)) |
| Trend Micro, 20 Nov 2023 | Kinsing malware and a miner on **Linux** ([report](https://www.trendmicro.com/en_us/research/23/k/cve-2023-46604-exploited-by-kinsing.html)) |
| Rapid7, 1 Nov 2023 | Attributes two cases to the HelloKitty ransomware family. Windows. Link only ([report](https://www.rapid7.com/blog/post/2023/11/01/etr-suspected-exploitation-of-apache-activemq-cve-2023-46604/)) |
| FBI, CISA and partners, 25 Jul 2024 | Andariel: under "CVEs **researched** include" ([AA24-207A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-207a)) |
| ATT&CK mapping | Way in T1190, first effect T1059.004. T1053.005 is left out, Windows only |
| SSVC, 4 Feb 2025 | active, can be automated, total control |
| Exploit code | Metasploit module |
| EPSS, hidden | 0.99992 |
| Apache | The known exploit loads "a malicious XML application configuration file from somewhere on the network via HTTP" ([advisory](https://activemq.apache.org/news/cve-2023-46604)): the hunting hint |
| Fix | Debian 12 `5.17.2+dfsg-2+deb12u1`, Ubuntu 22.04 `5.16.1-1ubuntu0.1` |

Search results also named the Lazarus group. No primary source was found in this search, so it is not in the record.

```json
{"id": "CVE-2023-46604", "status": "exploited",
 "observed_since": "2023-10-10", "reported_since": "2023-11-01", "listed_since": "2023-11-02", "ransomware": "known",
 "statements": [
  {"source": "cisa-kev", "publisher": "CISA", "hand": "authority", "signal": "attempts_or_success",
   "listed_on": "2023-11-02", "cisa_due": "2023-11-23", "ransomware": "known", "forensic_triage": false, "by": "feed"},
  {"publisher": "Arctic Wolf Labs", "published": "2023-11-03", "hand": "first", "signal": "confirmed_compromise",
   "observed_since": "2023-10-10", "ransomware": true,
   "url": "https://arcticwolf.com/resources/blog/tellmethetruth-exploitation-of-cve-2023-46604-leading-to-ransomware/",
   "quote": "Arctic Wolf Labs has observed active exploitation in the wild as of October 10, 2023 for CVE-2023-46604, a RCE vulnerability in Apache ActiveMQ.",
   "read_on": "2026-12-25", "by": "agent", "reviewed_by": null}],
 "named": [
  {"kind": "actor", "name": "Andariel", "says": "researched", "attack_id": "G0138", "publisher": "FBI, CISA and partners",
   "published": "2024-07-25", "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-207a",
   "quote": "CVEs researched include:", "read_on": "2026-12-25", "by": "agent", "reviewed_by": null}],
 "techniques": [
  {"id": "T1190", "role": "way_in", "for_linux": true, "source": "ctid-kev-attack", "source_version": "07/28/2025"},
  {"id": "T1053.005", "role": "later_effect", "for_linux": false, "source": "ctid-kev-attack", "source_version": "07/28/2025"}]}
```

(Shortened. The whole record is `intel-samples/CVE-2023-46604.json`.)

### 5.2 CVE-2023-4911, glibc, used in attacks, no ransomware known

- **CISA KEV:** listed 21 Nov 2023, ransomware "Unknown". **EU list:** repeats CISA. **Red Hat:** exploit status of the same day with the text "CISA: ...", so it is folded as repeated.
- **First hand, before CISA:** Aqua Security, 3 Nov 2023: "the threat actor's manual efforts to manipulate the Looney Tunables vulnerability", named Kinsing, "the first documented instance of such an exploit, to the best of our knowledge" ([report](https://www.aquasec.com/blog/loony-tunables-vulnerability-exploited-by-kinsing/)). These were tests by hand after another way in. The signal is therefore `in_the_wild_attempts` and not a compromise.
- **Technique:** not in the mapping. Proposed T1068 because CISA writes "allowing a local attacker to execute code with elevated privileges". Marked "proposed by Provaset, not reviewed".
- **Hint:** a setuid program started with `GLIBC_TUNABLES` in its environment, from Red Hat's workaround (CC BY 4.0).
- **Code:** Metasploit module (its index names the day of disclosure, not the day the module was added), Exploit-DB 52479 of 11 Feb 2026, not verified there.
- **EPSS, hidden:** 0.638. **SSVC:** active, cannot be automated, total control.
- **On the page:** "Used in attacks since November 2023. Needs an account on the machine first. CISA knows of no use for ransomware."

### 5.3 CVE-2024-6387, OpenSSH, famous and in no list

- **CISA KEV, EU list, CIRCL:** not named, as of 23 and 25 December 2026. **SSVC:** proof of concept, assessed 2 July 2024, one day after publication, never changed.
- **Looked, saw nothing:** Trend Micro, 17 July 2024: "we did not notice any trend change".
- **Code:** proof of concept by 2 July 2024, Exploit-DB 52269 of 22 April 2025.
- **Hint:** many logins in the log of sshd that were not completed in time. Link only, because the source is a competitor ([Qualys](https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server)).
- **EPSS, hidden:** 0.995, higher than 99.9% of all CVEs. Beside "no report of attacks" this needs a sentence, or readers think that one of the two is wrong: "The forecast is high because interest and code are high. It is no report."
- **Status:** `exploit_public`. **On the page:** "Exploit code is public. We found no report of attacks in 3 lists, last read on 25 December 2026."
- The verdict of the finding stays "Exposed". That nobody reports attacks lowers nothing.

## 6. What to say to whom

### 6.1 Executive

One sentence from fixed rules, in this order. The first rule that holds speaks, the count of machines not checked is always added.

| When | Sentence |
| --- | --- |
| No threat data, or older than 14 days | "We cannot say which flaws are used in attacks: the threat data is 19 days old." |
| Exposed, ransomware known | "**3 flaws on 12 machines are used in real attacks, 1 of them by ransomware groups.** 2 are past their date." |
| Exposed, no ransomware known | "3 flaws on 12 machines are used in real attacks elsewhere." |
| Only undecided | "2 flaws used in attacks may affect 4 machines. Their settings could not be read." |
| None | "None of the flaws found is on the lists of CISA and the EU, as of 23 December." |
| Always | "6 of 41 machines were not checked." and, at the first figure, "This says what attackers use elsewhere. It does not say that you were attacked." |

(The numbers are invented.) Below it at most five rows: flaw in plain words, machines, since when attackers use it, who works on it, date, link to the report of the team. No technique numbers, no CVSS, no names of groups unless the team's own report names one.

### 6.2 Engineer and security operations

In this order: is this machine exposed and how do we know (the chain, already there); the way in, in one line, with the ATT&CK id; what the attacker needs first (an account, an open port); which logs on this platform show it, and whether the machine keeps them; hints to hunt for, each with its source; triage first or update first; sources with days and who saw it first hand. An export as CSV and through the API with technique ids, so that the team can compare them with its own detection rules.

### 6.3 Others

| Team | Question | Answer on the page |
| --- | --- | --- |
| **IT operations** | What first, and can I just update? | Fixes sorted by: used in attacks and exposed, reachable from the internet, ransomware, number of machines. Per update: command, restart needed, "look for traces first" where it applies |
| **Owner of an application** | I cannot update this week. What else? | The workaround of the vendor with its price, for example `LoginGraceTime 0`: "safe from this flaw, but logins can be blocked". Checked by the next scan |
| **Threat intelligence** | Did my report reach anyone? | Links with the number of machines they touch, old links, import by API |
| **Incident response** | Which machines had this open, and since when? | Machines and period from the spans that the console already keeps, as CSV |
| **Risk and audit** | Why was this first, and who accepted what? | Statement with day and source, target date, exception with reason, history |
| **Management of suppliers, customers** | May I pass this on? | Report with label, TLP in header and footer, links left out by rule |

CISA's due day binds US federal agencies only and is shown as "CISA date for US agencies", never as the customer's date (`docs/research/reporting.md` 5.1).

## 7. Order of work

| Step | What | Size |
| --- | --- | --- |
| 1 | Four answers instead of one tick, sources with days, KEV texts and triage, EU list, SSVC with its day. Contract: C7 keeps "no own score", section 13 drops the ban on SSVC values and keeps it for EPSS | medium |
| 2 | `intel_links`: by hand, CSV, API, handling labels, on finding, CVE page and in reports | medium |
| 3 | Techniques and log sources from ATT&CK, notice in "About" and in reports | medium |
| 4 | Threat brief, "in 3 reports", sentence on the overview | medium |
| 5 | Daily signing of threat data, event "ransomware use became known" | medium, needs a decision |
| 6 | `notes`: agents, proof of words, second agent, review page | large |
| 7 | STIX file, then TAXII, then MISP | large |
| 8 | EPSS, VulnCheck, Shadowserver, after written answers | small each |

Decisions for the owner: (a) what "our report" meant, both are built either way; (b) who signs threat data every day; (c) who reads the sources of names; (d) which of the five letters in 1.3 to send.

## 8. Limits

- Coverage was counted on one build of the content. Advisories of CISA and national CERTs were not counted, because there is no list by CVE that I could download.
- VulnCheck was not queried, it needs an account. "More than 6,000" is its own figure.
- Entries of Shadowserver, Previdian and SiberKapan were counted through the public API of CIRCL, for this research only. Nothing from them is in the samples.
- The terms of CERT-Bund, CERT Australia and JPCERT could not be read: a page that needs JavaScript, a broken connection, a dead address.
- I found no written statement that CISA advisories are free to reuse. That works of the US government have no copyright in the USA is general knowledge and does not cover the partners of other states.
- Reports were chosen by hand from search results. There may be earlier ones than 10 October 2023 for ActiveMQ.
- The join of the files in the console was not built or measured.
- The search in 1.4 for replaced techniques compared ATT&CK 16.1 ids with 20.2. Whether the meaning of a technique changed under the same id was not checked.
