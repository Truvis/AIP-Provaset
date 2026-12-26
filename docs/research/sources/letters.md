# Questions to publishers

Drafts for the sources with the colour "ask first" that are worth a letter, best first. **None has been sent.** A person sends them, puts name and company in the place of `[...]`, and writes the answer with its date into `sources/register.yaml`. The four letters under B are already drafted in `docs/PLATFORMS.md` section 4.3.

Why no agent sends them: a letter speaks for the company, and the answer binds it. Do not send customer data along.

| Letter | To | Opens | Gain, as measured in `flaws.md` and `things.md` |
| --- | --- | --- | --- |
| A1 | CISA | `cisaot`, `cisait` | 940 makers of controllers, building and medical devices: 9,319 CVEs that Provaset does not cover |
| A2 | CERT@VDE | `certvde` | 31 industrial makers with one answer, 523 documents |
| A7 | Debian, Freexian | `debian-tracker`, `debian`, `elts` | Settles the rows for Debian that we use in tests today, before a first real release |
| A8 | SUSE | `suse-oval` | Open flaws of SLES and openSUSE. The reader is there, robots.txt forbids the server. Until then a SUSE machine hears only of flaws with an update |
| A9 | AlmaLinux | `almalinux-errata` | Settles the rows for AlmaLinux that we use in tests today |
| A16 | Alpine | `alpine-index` | Settles the list of versions that several branches read |
| A5 | Siemens | `siemens` | 898 documents with canonical ranges |
| A3 | EU CSIRTs network, ENISA | `eukev`, `cnwadv`, `euvd` | 32 attacked CVEs that CISA does not list, with the kind of use |
| A4 | NVIDIA | `nvidia` | 681 CVEs. Since October 2026 the repository is the only place of publication |
| A6 | SonicWall | `sonicwall` | 302 CVEs, 296 of them without a range field in the CVE List |
| A10 | Atlassian | `atlassian` | For each version of 20 products: affected or fixed, per CVE |
| A11 | Jenkins | `jenkins-update-center` | 1,597 warnings about plugins with version patterns |
| A12 | NCSC-NL | `ncscnl` | An own estimate of chance and damage per advisory |
| A15 | FIRST | `epssd` | A daily probability of attack for every CVE |
| A13 | badkeys | `badkeys` | Host keys and certificates whose private key is public |
| A14 | LVFS | `lvfs` | Newest firmware of Dell, Lenovo and HP machines |
| B1 | Microsoft | `msrc`, `m365`, `winhealth`, `exch` | KB numbers for Windows 11, hotpatches and Microsoft 365 Apps |
| B2 | Cisco | `cisco` | Fixed versions |
| B3 | Amazon, Oracle, IBM | `amazon`, `oraclelinux`, `aix` | Own rows for these systems |
| B4 | IEEE | `ieee-oui`, `mac-tracker` | The maker behind a MAC address, 40,790 blocks |

The other sources with this colour have no letter: what they add is small or stands in the CVE List already.

## The part that every letter shares

> Hello, we build Provaset, a product for sale. A company runs it in its own network, and it tells the company which of its own machines have a known flaw and what to do about it.
>
> From your data we would take facts only: CVE number, product, affected and fixed version, date, and the number and address of your notice. We do not copy your texts. We name you as the source and link to your page for every flaw. The facts reach our customers inside our data files, which are updated every day.

> Thank you. [name, company, address for the answer]

Put the questions of the letter between the two parts.

## The letters

### A1 CISA

Contact: the address on the page of the repository `cisagov/CSAF`, or an issue there.

> Subject: Terms of the CSAF files in cisagov/CSAF
>
> 1. Are the CSAF files for industrial and medical products and for IT products in the public domain or under CC0, as your KEV list is?
> 2. Each file says "TLP:CLEAR ... subject to copyright controls". Which parts do you mean, for example the texts of the makers?
> 3. May a product for sale pass on CVE number, product, affected and fixed versions from these files?
> 4. Could a licence file in the repository say so for everybody?

### A2 CERT@VDE

Contact: the address in the provider metadata at `certvde.csaf-tp.certvde.com`.

> Subject: Use of the CSAF files that you host for 31 makers
>
> 1. The legal notice of the VDE website forbids commercial use without consent. Does it cover the CSAF files that you host?
> 2. May a product for sale take the facts named above from all of them and pass them on?
> 3. If each maker decides for itself: could the maker write a licence into its files, as two other makers already do ("licensed under the Creative Commons Attribution 4.0 International License")?

### A3 EU CSIRTs network and ENISA

Contact: an issue at the repository `enisaeu/CNW`.

> Subject: Licence of the EU KEV file
>
> 1. Under which licence is `eukev/eukev.json`? The repository has no licence file. ENISA allows reproduction of the material on its website with the source named. Does that hold here?
> 2. May a product for sale show "listed by the EU CSIRTs network", with date, kind of use and a link?
> 3. The same question for the mapping of EUVD and CVE numbers at `euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping`.

### A4 NVIDIA

Contact: the address named in `SECURITY.md` of the repository `NVIDIA/product-security`.

> Subject: Terms of the repository NVIDIA/product-security
>
> 1. The bulletins now come out in this repository. It has no licence file, and the files say "No license is granted by implication". May a product for sale take CVE number, product, affected and fixed versions from the CSAF files and pass them on?
> 2. Is there a list of changes that a program should read instead of the whole repository?

### A5 Siemens

Contact: Siemens ProductCERT, the address in its CSAF provider metadata.

> Subject: Siemens Security Advisories in a product for sale
>
> 1. Your advisories may be used, changed and passed on, for commercial purposes too, to inform customers. Our customers buy a scanner from us and read your advisories in it as facts with a link. Is that the use you mean?
> 2. Your general terms forbid text mining for AI. A language model helps us to write a check from the words of an advisory, and a person reviews it. The model is not trained on your text. Is that allowed?

### A6 SonicWall

Contact: SonicWall PSIRT.

> Subject: Use of psirtapi.global.sonicwall.com
>
> 1. Your site terms forbid copying. Do they cover the answers of the PSIRT API, which needs no login?
> 2. May we ask the API once a day and pass on advisory number, CVE number, affected and fixed firmware to our customers?
> 3. If not: could the records in the CVE List carry the ranges in the version fields, as other makers do?

### A7 Debian and Freexian

Contact: the public list of the Debian security tracker. For Freexian, the contact page of the ELTS service.

> Subject: Licence of the data of the security tracker
>
> 1. The pages of www.debian.org may be used under the MIT licence or the GPL since 2012. Does the same hold for `security-tracker.debian.org/tracker/data/json`? Neither the site nor the file says so.
> 2. If so, could the page say it, or could the file carry a line?
> 3. To Freexian: may we show "open in a release after its end of support" from your extended tracker, with a link to your service?

### A8 SUSE

Contact: the security team of SUSE, at the address on `suse.com/support/security`.

> Subject: May our program read your OVAL files once a day?
>
> Your page about OVAL offers the files for tools, under CC BY 4.0. They lie on ftp.suse.com, and robots.txt there says "User-agent: *, Disallow: /". Our programs respect that, so none of them reads your server.
>
> 1. May one program of ours read the folder `pub/projects/security/oval` once a day? It would be nine files, the ones that end with `-affected.xml.bz2`, for SLES 12, 15 and 16, SUSE Linux Micro, SLE Micro 5, openSUSE Leap and Tumbleweed. It asks for one file after the other, sends the date of the last one, and names itself `provaforge` in the User-Agent. Our customers' scanners would never ask your server: they get the facts from us.
> 2. If this is fine, could robots.txt allow that folder, so that everybody sees it?
> 3. If not, which address should a program read? We use your records at OSV today. They name updates and no flaw that is still open, so our report has to tell a SUSE customer that open flaws are missing.
> 4. Is "SUSE LLC, CC BY 4.0" with a link to your page about each CVE the attribution that you want?

### A9 AlmaLinux

Contact: an issue at the repository `AlmaLinux/osv-database`.

> Subject: Licence of errata.full.json
>
> 1. Your OSV records are under the MIT licence. Does it cover `errata.almalinux.org/<release>/errata.full.json`, from which they are made?
> 2. Could the file or the page say so?

### A10 Atlassian

Contact: the developer community of Atlassian, or its security team.

> Subject: Use of api.atlassian.com/vuln-transparency
>
> 1. The API needs no account and has no terms of its own. Do your developer terms hold, which allow no passing on?
> 2. May we ask it once a day and pass on product, version, CVE number and state (affected or fixed)?

### A11 Jenkins

Contact: the mailing list of the infrastructure team, or an issue at the project.

> Subject: The block "warnings" of the update center
>
> 1. Under which licence is `updates.jenkins.io/current/update-center.actual.json`? The project is under MIT, the file has no line about it.
> 2. May a product for sale pass on plugin name, version pattern and advisory address from the block `warnings`?

### A12 NCSC-NL

Contact: the address in the CSAF provider metadata of advisories.ncsc.nl.

> Subject: Licence of the CSAF advisories
>
> 1. The website www.ncsc.nl is under CC0 unless stated otherwise. Does that cover the files at `advisories.ncsc.nl/csaf/v2`? They carry a note about liability and none about reuse.
> 2. Could that note name CC0?

### A13 badkeys

Contact: an issue at the repository `badkeys/badkeys`.

> Subject: Use of the blocklist in a product for sale
>
> 1. The program is under MIT. Under which terms is the blocklist?
> 2. We would use only the collections that come from firmware, images and weak generators, and none that comes from leaks. Is there a split file, and may we pass on the short hashes?

### A14 LVFS

Contact: the address on `fwupd.org`.

> Subject: Use of the LVFS metadata
>
> 1. Under which terms is the public metadata? robots.txt closes `/downloads/`. Is there an address that a program may read once a day?
> 2. May a product for sale show "newer firmware exists", with version, date and CVE number, for the machines of its customer?

### A15 FIRST

Contact: the EPSS working group, at the address on `first.org/epss`.

> Subject: EPSS scores inside a product for sale
>
> 1. Your page asks for attribution when a product uses the scores. May the daily file itself, or the part for our CVEs, be inside our data files?
> 2. Which words and which link do you want to see?

### A16 Alpine

Contact: the infrastructure list of Alpine Linux.

> Subject: Facts from the package index
>
> 1. The security database is under CC BY-SA 4.0. The package index (`APKINDEX.tar.gz`) names no terms. May a product for sale pass on package name and version from it, to tell your builds from others?

### B1 Microsoft

Drafted in `docs/PLATFORMS.md` section 4.3. New since then: for Windows Server the KB numbers stand in three repositories of Microsoft under free licences (`azure-guestos-kb`, `aks-windows-vhd`, `azure-local-updates`), so the letter now matters for Windows 11, hotpatches and Microsoft 365 Apps.

### B2 Cisco

Drafted in `docs/PLATFORMS.md` section 4.3.

### B3 Amazon, Oracle, IBM

Drafted in `docs/PLATFORMS.md` section 4.3, one letter for each.

### B4 IEEE Registration Authority

Drafted in `docs/PLATFORMS.md` section 4.3.
