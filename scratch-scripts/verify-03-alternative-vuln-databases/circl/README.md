<div align="center">

# Vulnerability-Lookup

**Find, correlate, and act on vulnerabilities from anywhere — and publish your own as a CNA or GNA.**

[![Latest release](https://img.shields.io/github/release/vulnerability-lookup/vulnerability-lookup.svg?style=flat-square)](https://github.com/vulnerability-lookup/vulnerability-lookup/releases/latest)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg?style=flat-square)](https://www.gnu.org/licenses/agpl-3.0.html)
[![Contributors](https://img.shields.io/github/contributors/vulnerability-lookup/vulnerability-lookup.svg?style=flat-square)](https://github.com/vulnerability-lookup/vulnerability-lookup/graphs/contributors)
[![Stars](https://img.shields.io/github/stars/vulnerability-lookup/vulnerability-lookup.svg?style=flat-square)](https://github.com/vulnerability-lookup/vulnerability-lookup/stargazers)
[![Last commit](https://img.shields.io/github/last-commit/vulnerability-lookup/vulnerability-lookup.svg?style=flat-square)](https://github.com/vulnerability-lookup/vulnerability-lookup/commits/main)

Built with [Flask](https://flask.palletsprojects.com) · [Kvrocks](https://github.com/apache/kvrocks) · [Valkey](https://valkey.io) · [SQLAlchemy](https://www.sqlalchemy.org)

[![AI use](https://www.saywhichai.org/badge/vulnerability-lookup.svg)](https://www.saywhichai.org/projects.html?project=vulnerability-lookup)
[![AI policy](https://www.saywhichai.org/badge/policy/vulnerability-lookup.svg)](https://www.saywhichai.org/projects.html?project=vulnerability-lookup#stated)

[![Vulnerability-Lookup logo](docs/_static/img/VL-hori-coul.jpg)](https://github.com/vulnerability-lookup/vulnerability-lookup)

</div>

---

Vulnerability-Lookup correlates vulnerabilities across multiple sources in real time, independent of their IDs,
and turns scattered advisories into a single, searchable knowledge base. It is also a full **Coordinated
Vulnerability Disclosure (CVD)** platform and a collaborative space where analysts comment on advisories,
build bundles, and record sightings together.

And it's not just for consuming data — you can be a producer too:

- **As a CNA**, reserve CVE IDs and publish your advisories directly through **MITRE CVE Services**.
- **As a GNA**, reserve and publish **GCVE** identifiers within the decentralized [Global CVE Allocation System](https://gcve.eu) — no MITRE dependency.

All straight from Vulnerability-Lookup, no separate tooling required.

Public instances are live:

- [**vulnerability.circl.lu**](https://vulnerability.circl.lu) — operated by [CIRCL](https://www.circl.lu)
- [**db.gcve.eu**](https://db.gcve.eu) — operated by [GCVE](https://www.gcve.eu)


## ✨ Main features

- **Feeders**: modular import from many sources, bundled and mostly enabled by default; the others are opt-in in `config/modules.cfg`.
- **CNA and GNA publishing**: reserve and publish CVE IDs through MITRE CVE Services, or GCVE identifiers as a GNA. See [CNA publication](https://www.vulnerability-lookup.org/documentation/cna.html).
- **Vulnerability editor**: create and edit records in the browser with [Vulniverse](https://github.com/vulnerability-lookup/vulniverse), an optional module (off by default). See [Vulnerability Editor](https://www.vulnerability-lookup.org/documentation/editor.html).
- **CVD process**: manage security advisories and [coordinated vulnerability disclosures](https://www.circl.lu/pub/coordinated-vulnerability-disclosure).
- **Local sources**: add your own, instance-specific sources.
- **KEV catalogs**: manage your own catalog, sync remote ones (CISA, ENISA, etc.), subscribe by email.
- **Sightings, comments and bundles**: record observations, share analyst notes, group related advisories.
- **Synchronization**: sync comments, bundles, sightings and KEV entries between instances.
- **Watchlists and notifications**: email or webhook reports on the products you watch. See [Notifications](https://www.vulnerability-lookup.org/documentation/notification.html).
- **Feeds**: RSS/Atom for sources, comments, sightings, KEV catalogs and watchlists. See [Feeds](https://www.vulnerability-lookup.org/documentation/feeds.html).
- **Enrichment**: EPSS, CISA Vulnrichment and vendor VEX (Red Hat, Microsoft, SUSE).
- **Local exploit hazard**: exploitation risk from EPSS, your controls and KEV status ([model](https://arxiv.org/abs/2607.24618)), in the API and in notifications.
- **Statistics and scorecards**: per-source figures, and scorecards for CNAs/GNAs and KEV catalogs. See [Statistics](https://www.vulnerability-lookup.org/documentation/statistics.html).
- **Vulnerability timeline**: discovery, disclosure, exploitation and patch dates, with the durations between them.
- **Full-text search**, **SSO** (OpenID Connect) and **role-based access control**.
- **API and open-data dumps**: REST API with cross-source correlation, and NDJSON dumps for bootstrapping.

For more information, refer to the [user manual](https://www.vulnerability-lookup.org/user-manual/)
or the [documentation](https://www.vulnerability-lookup.org/documentation/).

Project participation and stewardship are described in the
[contribution guide](CONTRIBUTING.md), [governance](GOVERNANCE.md), and
[maintainer list](MAINTAINERS.md). Planned direction is published in the
[roadmap](ROADMAP.md), and information for users and operators about personal
data is available in the [privacy documentation](PRIVACY.md).


## 📚 Sources and Default Feeders

The default sources are listed below. The full list is on
[vulnerability-lookup.org/sources](https://www.vulnerability-lookup.org/sources).

### 🏛️ National & Regional Vulnerability Databases

- [NVD CVE](https://nvd.nist.gov) importer (API 2.0), with [Fraunhofer FKIE NVD JSON feeds](https://github.com/fkie-cad/nvd-json-data-feeds)
- [China National Vulnerability Database (CNVD)](https://www.cnvd.org.cn)
- [JVN iPedia](https://jvndb.jvn.jp) – Japanese vulnerability countermeasure database
- [FSTEC BDU](https://bdu.fstec.ru) – Russian database of information security threats
- CERT-FR [Alerts](https://cert.cyber.gouv.fr/alerte/) and [Advisories](https://cert.cyber.gouv.fr/avis/)
- [EUVD](https://euvd.enisa.europa.eu), the EU Vulnerability Database: numbers issued by ENISA, received from its instance

### 🌐 Community & Open Source Databases

- [CVE Project – cvelistV5](https://github.com/CVEProject/cvelistV5)
- [Cloud Security Alliance – GSD Database](https://github.com/cloudsecurityalliance/gsd-database/)
- [GitHub Advisory Database](https://github.com/github/advisory-database)
- [PySec Advisory Database](https://github.com/pypa/advisory-database)
- [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages)
- GCVE: records published by other [GCVE](https://gcve.eu) numbering authorities (GNAs)
- [Debian Security Tracker](https://security-tracker.debian.org/tracker/data/json)

### 🏭 CSAF-based Sources

CSAF advisories from more than 50 providers, including CISA, CERT-Bund, NCSC-NL, Cisco,
Microsoft, Red Hat, SUSE, openSUSE, Siemens, Schneider Electric, ABB, Sick, Nozomi Networks,
TuxCare and the CERT@VDE vendors (Beckhoff, CODESYS, Festo, Phoenix Contact, WAGO, etc.).

### 📦 OSV Sources

- [AlmaLinux](https://github.com/AlmaLinux/osv-database/tree/master)
- [Android security advisories](https://source.android.com/docs/security/bulletin) (OSV bucket; opt-in)
- [Azure Linux](https://github.com/microsoft/AzureLinuxVulnerabilityData/tree/main/osv) (opt-in)
- [BellSoft](https://github.com/bell-sw/osv-database)
- [Bitnami Vulnerability Database](https://github.com/bitnami/vulndb)
- [CleanStart OS packages](https://github.com/cleanstart-dev/cleanstart-security-advisories)
- [Debian ELTS](https://github.com/captn3m0/debian-elts-advisories)
- [Docker Hardened Images](https://github.com/docker-hardened-images/advisories/tree/main/dhi/osv) (opt-in)
- [Drupal Advisory Database](https://github.com/DrupalSecurityTeam/drupal-advisory-database)
- [Go vulnerability database](https://go.dev/security/vuln/database) (opt-in)
- [Haskell Security Advisories](https://github.com/haskell/security-advisories)
- [Homebrew](https://github.com/Homebrew/advisory-database)
- [Julia Security Advisories](https://github.com/JuliaLang/SecurityAdvisories.jl) (opt-in)
- [OCaml Security Advisories](https://ocaml.org/security)
- [openEuler](https://repo.openeuler.org/security/data/osv/)
- [OSS-Fuzz](https://github.com/google/oss-fuzz)
- [Python Software Foundation advisories](https://github.com/psf/advisory-database) (CPython; opt-in)
- [R package security advisories](https://github.com/RConsortium/r-advisory-database) (opt-in)
- [Rocky Linux (Apollo)](https://distro-tools.rocky.page/apollo/openapi/#osv)
- [Root security advisories](https://docs.root.io/reference/api) (opt-in)
- [RustSec Advisory Database](https://rustsec.org/advisories/)
- [Ubuntu Security Notices](https://github.com/canonical/ubuntu-security-notices/tree/main/osv)
- [V8 policy advisories](https://github.com/google/chromium-policy-vulnfeed) (opt-in)

### 🔬 Specialized Sources

- [Alpine Linux security database](https://secdb.alpinelinux.org/) – package security fixes by release and repository
- [AVID](https://avidml.org/) – AI/ML vulnerabilities database (bias, robustness, privacy, security, ethics)
- [VARIoT](https://www.variotdbs.pl/vulns/) – IoT vulnerabilities database
- [Tailscale Security Bulletins](https://tailscale.com/security-bulletins)

### 🧬 Enrichment Sources

These feeders do not create vulnerability records: they attach additional
metadata to vulnerabilities already known to the instance.

- [CISA ADP Vulnrichment](https://github.com/cisagov/vulnrichment) – CISA's enrichment of CVE records with SSVC decision points, CWE, CVSS, and CPE when missing from the original record
- [EPSS](https://www.first.org/epss) – Exploit Prediction Scoring System scores and percentiles
- [Red Hat CSAF VEX](https://security.access.redhat.com/data/csaf/v2/vex/) – per-CVE VEX statements (product status, severity), with the full CSAF documents available through the API
- [Microsoft CSAF VEX](https://msrc.microsoft.com/csaf/vex/) – per-CVE VEX statements from MSRC, with the full CSAF documents available through the API
- [SUSE CSAF VEX](https://ftp.suse.com/pub/projects/security/csaf-vex/) – per-CVE VEX statements from SUSE, with the full CSAF documents available through the API

### 🧩 Weakness & Attack Pattern Catalogs

- [CWE](https://cwe.mitre.org) (Common Weakness Enumeration)
- [CAPEC](https://capec.mitre.org) (Common Attack Pattern Enumeration and Classification)
- [EMB3D](https://emb3d.mitre.org) (MITRE threat model for embedded devices)

### 🔥 Known Exploited Vulnerabilities Catalogs

- [CIRCL](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=1a89b78e-f703-45f3-bb86-59eb712668bd)
- [CISA](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=405284c2-e461-4670-8979-7fd2c9755a60)
- [The Shadowserver Foundation](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8)
- [ENISA](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=cce329bf-df49-4c6e-a027-80be2e6483bd)
- [KEVIntel](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/?catalog_uuid=caeb2787-0d58-4236-9039-7c86c3e566f3)

[GCVE-BCP-07 - Known Exploited Vulnerability - KEV Assertion Format](https://gcve.eu/bcp/gcve-bcp-07/)

## 👁️ Sighting Sources

Vulnerability-Lookup facilitates the recording of vulnerability sightings, regardless of whether they have been published by a source.
A suite of sighting clients is already available to support this functionality:

Our tools on the Python Package Index (PyPI):

| Tool                                                                | Description                                                                                                                                                           |
| ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [ShadowSight](https://pypi.org/project/ShadowSight)                 | A client that retrieves vulnerability observations from The Shadowserver Foundation and pushes them to a Vulnerability-Lookup instance.                           |
| [FediVuln](https://pypi.org/project/FediVuln)                       | A client to gather vulnerability-related information from the Fediverse.                                                                                              |
| [BlueSkySight](https://pypi.org/project/BlueSkySight)               | A client to gather vulnerability-related information from Bluesky.                                                                                                    |
| [MISPSight](https://pypi.org/project/MISPSight)                     | A client that retrieves vulnerability observations from a MISP server and pushes them to a Vulnerability-Lookup instance.                                             |
| [NucleiVuln](https://pypi.org/project/NucleiVuln)                   | A client designed to retrieve vulnerability-related observations from the Nuclei Git repository of templates and pushes them to a Vulnerability-Lookup instance.      |
| [ExploitDBSighting](https://pypi.org/project/ExploitDBSighting)     | A client that retrieves vulnerability observations from Exploit-DB and pushes them to a Vulnerability-Lookup instance.                                                |
| [KEVSight](https://pypi.org/project/KEVSight)                       | A client to generate sightings for Vulnerability-Lookup from the Known Exploited Vulnerabilities (KEV) catalog.                                                       |
| [GistSight](https://pypi.org/project/GistSight)                     | A client for gathering vulnerability-related information from GitHub Gists.                                                                                           |
| [MetasploitSight](https://pypi.org/project/MetasploitSight)         | A client designed to retrieve vulnerability-related information from the modules available in Metasploit. |
| [TsunamiSight](https://pypi.org/project/TsunamiSight) | A client that extracts vulnerability observations from Google's Tsunami Security Scanner plugin repository. |
| [TeleGramSight](https://pypi.org/project/TeleGramSight) | A client that retrieves vulnerability sightings collected from a Telegram collector. |


If you want to create your own sighting tool, it's recommended to use [PyVulnerabilityLookup](https://github.com/vulnerability-lookup/PyVulnerabilityLookup),
a Python library to access Vulnerability-Lookup via its REST API.


## ⚙️ Installation

Quick start, once [Valkey](https://valkey.io), [Kvrocks](https://github.com/apache/kvrocks) and
PostgreSQL are available and the `.sample` files in `config/` are copied and adjusted:

```bash
git clone --recursive https://github.com/vulnerability-lookup/vulnerability-lookup.git
cd vulnerability-lookup
poetry install
npm ci --omit=dev
poetry run flask --app website.app db_init
poetry run flask --app website.app db stamp head
poetry run flask --app website.app seed-rbac
poetry run start
```

The web interface is then available on port 10001. See the
[installation instructions](https://www.vulnerability-lookup.org/documentation/installation.html)
for the details (where to build Valkey and Kvrocks, configuration, first admin user, cron jobs).


## 🏗️ Architecture

![Overview of the Vulnerability-Lookup architecture](docs/_static/img/vulnerability-lookup.png)

The diagram shows the data path: feeders, storage (Kvrocks), cache and pub/sub (Valkey), and
the interfaces. PostgreSQL, which holds user accounts, comments, bundles, sightings, KEV
catalogs and the CVD workspace, is not shown.


## 🤝 Contributing

Contributions are welcome. Please read the [contribution guide](CONTRIBUTING.md)
before opening a pull request, and see the [security policy](SECURITY.md) to report a
vulnerability.


## 📄 License

Vulnerability-Lookup is free software released under the "GNU Affero General Public License v3.0".

~~~
Copyright (c) 2023-2026 Computer Incident Response Center Luxembourg (CIRCL)
Copyright (c) 2023-2026 Alexandre Dulaunoy - https://github.com/adulau
Copyright (c) 2023-2026 Raphaël Vinot - https://github.com/Rafiot
Copyright (c) 2024-2026 Cédric Bonhomme - https://github.com/cedricbonhomme
Copyright (c) 2026 Niclas Dauster - https://github.com/NMD03
~~~
