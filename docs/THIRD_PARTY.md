# Third-party code

Policy: permissive licences only (MIT, BSD, Apache-2.0, ISC, MPL-2.0 for unmodified libraries, and OFL-1.1 for fonts). No GPL, AGPL or source-available code. No code copied from Nmap, OpenVAS, Wazuh or Nuclei. No Tenable, Qualys, Rapid7 or Greenbone content of any kind.

Every licence below was read from the LICENSE file of the module version in the Go module cache on 2026-12-24, not taken from memory or from a registry page.

## Go modules used directly

These are imported by provaset code. `internal/deps/deps.go` blank-imports them so they stay in `go.mod` until the packages that use them exist.

| Module | Version | Licence | Used for |
| --- | --- | --- | --- |
| github.com/carlos7ags/folio | v0.11.1 | Apache-2.0 (with a NOTICE file: "Folio, Copyright 2026 Carlos Munoz and the Folio Authors") | Setting text and writing PDF files for reports (`internal/console/report/pdfout`, behind one function) |
| github.com/google/cel-go | v0.31.0 | Apache-2.0 (one file carries a BSD-3-Clause notice from the Go authors) | CEL expressions for exposure and mitigation logic (`internal/eval`) |
| github.com/knqyf263/go-deb-version | v0.0.0-20241115132648-6f4aee6ccd23 | MIT | Debian version comparison (`internal/vercmp`) |
| github.com/knqyf263/go-rpm-version | v0.0.0-20260811110310-1815e1f1b790 | MIT | RPM version comparison (`internal/vercmp`) |
| github.com/knqyf263/go-apk-version | v0.0.0-20200609155635-041fdbb8563f | Apache-2.0 | Alpine version comparison (`internal/vercmp`) |
| github.com/knqyf263/go-rpmdb | v0.1.1 | MIT | Reading the rpm database: bdb, ndb, sqlite (`internal/collect`) |
| github.com/glebarez/go-sqlite | v1.23.0 | BSD-3-Clause | Pure Go `database/sql` driver named `sqlite`: the database of the console (`internal/console/store`), and needed by go-rpmdb for the sqlite rpm database |
| github.com/klauspost/compress | v1.21.0 | BSD-3-Clause, only its package `zstd` is used | Unpacking the advisories that Fedora keeps on a machine (`internal/advice`), with limits of memory and size |
| github.com/santhosh-tekuri/jsonschema/v6 | v6.0.3 | Apache-2.0 | JSON Schema draft 2020-12 validation (`schema`) |
| golang.org/x/crypto | v0.62.0 | BSD-3-Clause | SSH transport (`internal/collect`), the command line of devices (`internal/device`), the format of SSH keys (`internal/console/core`), argon2id for passwords (`internal/console/auth`) |
| golang.org/x/image | v0.47.0 | BSD-3-Clause | Outlines of letters and filled shapes for the charts of Word and PowerPoint reports (`internal/console/report/draw`). Folio needs it too |
| golang.org/x/text | v0.45.0 | BSD-3-Clause | Message printer for schema error text (`schema`), one form for passwords with accents (`internal/console/auth`) |
| gopkg.in/yaml.v3 | v3.0.1 | MIT and Apache-2.0 (dual notice in LICENSE, plus NOTICE) | The configuration files of `provaset run` and `provaset console` |

## Fonts

Embedded into the binary and served by the console. The files are subsets (Latin and Latin Extended) in WOFF2, each licence stands beside them in `internal/console/web/static/fonts`. Under the licence a changed font may not carry a reserved name: neither project reserves one.

| Font | Source | Licence | Used for |
| --- | --- | --- | --- |
| Instrument Sans | https://github.com/Instrument/instrument-sans | OFL-1.1 | Text of the console and of its reports |
| Spline Sans Mono | https://github.com/SorkinType/SplineSansMono | OFL-1.1 | Values that were read from machines and feeds |

## Go modules compiled in indirectly

Pulled in by the modules above. Listed because they end up in the binary.

| Module | Version | Licence | Required by |
| --- | --- | --- | --- |
| cel.dev/expr | v0.25.1 | Apache-2.0 | cel-go |
| github.com/antlr4-go/antlr/v4 | v4.13.1 | BSD-3-Clause | cel-go |
| go.yaml.in/yaml/v3 | v3.0.4 | MIT and Apache-2.0 | cel-go |
| golang.org/x/exp | v0.0.0-20240823005443-9b4947da3948 | BSD-3-Clause | cel-go |
| google.golang.org/genproto/googleapis/api | v0.0.0-20240826202546-f6391c0de4c7 | Apache-2.0 | cel-go |
| google.golang.org/genproto/googleapis/rpc | v0.0.0-20240826202546-f6391c0de4c7 | Apache-2.0 | cel-go |
| google.golang.org/protobuf | v1.36.10 | BSD-3-Clause | cel-go |
| golang.org/x/net | v0.65.0 | BSD-3-Clause | folio |
| golang.org/x/sys | v0.51.0 | BSD-3-Clause | x/crypto, sqlite driver |
| golang.org/x/xerrors | v0.0.0-20200804184101-5ec99f83aff1 | BSD-3-Clause | go-rpmdb |
| github.com/dustin/go-humanize | v1.0.1 | MIT | sqlite driver |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | sqlite driver |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause | sqlite driver |
| modernc.org/sqlite | v1.55.0 | BSD-3-Clause (SQLite itself is public domain) | go-sqlite |
| modernc.org/libc | v1.74.1 | BSD-3-Clause (bundles musl libc code under MIT and Go code under BSD-3-Clause, see its LICENSE-3RD-PARTY.md) | modernc.org/sqlite |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause | modernc.org/sqlite |
| modernc.org/memory | v1.11.0 | BSD-3-Clause (bundles mmap-go under BSD-3-Clause) | modernc.org/sqlite |

Nothing on either list is GPL, AGPL, LGPL, MPL or source-available, so nothing was dropped or replaced.

## Fonts

They are part of the program, because a PDF has to carry its fonts, a Word document would look different without them, and an HTML report asks no server for one. `internal/console/report/fonts/README.md` says how the files were made. The text of each licence lies next to the files and in the program.

| Font | Files | Licence | Used for |
| --- | --- | --- | --- |
| Instrument Sans | `InstrumentSans-*`, `InstrumentSansTabular-*`, `instrument-sans-*` | OFL-1.1, no reserved font name | Text of reports |
| Spline Sans Mono | `SplineSansMono-*`, `spline-sans-mono-*` | OFL-1.1, no reserved font name | Versions, ids and paths in reports |
| Noto Sans, Noto Sans Arabic, Noto Sans Hebrew | `NotoSans*` | OFL-1.1, no reserved font name | Greek, Cyrillic, Arabic, Hebrew and signs in PDF reports |
| Droid Sans Fallback | `DroidSansFallback.ttf` | Apache-2.0 | Chinese, Japanese and Korean in PDF reports |

## Decisions

- **cel-go is pinned to v0.31.0.** From v0.32.0 the module declares its path as `cel.dev/cel-go`, so `github.com/google/cel-go@latest` no longer resolves. v0.31.0 is the newest release that still uses the `github.com/google/cel-go` import path. Moving to `cel.dev/cel-go` later is an import path change and nothing else.
- **folio writes the PDF files.** It is written in Go alone, so no browser and no C library is needed, it can embed fonts and write PDF/A-2b, and it is under a permissive licence. Its paragraphs, fonts and file format are used. The layout of pages, tables and charts is our own (`internal/console/report/pdfout`). The library is young: it runs behind one function with a time limit, one document at a time, and a panic in it becomes a failed report. Replacing it changes that package and nothing else.
- **A sqlite driver was added.** go-rpmdb opens the sqlite rpm database (RHEL 9 and later, Fedora) with `sql.Open("sqlite", ...)` and ships no driver. `github.com/glebarez/go-sqlite` is the driver go-rpmdb's own tests use. It is pure Go, so the scanner still builds with `CGO_ENABLED=0`.
- **SNMPv3 has no library.** gosnmp (BSD-2-Clause) was planned. It can also write, and speaks versions 1 and 2c, which send the password in the clear. `internal/snmp` is about 900 lines that can only read, only with a checksum and with encryption. Its keys are checked with the example of RFC 3414 and against `snmpd` of Net-SNMP.
- **Programs that only the lab uses** are no part of the product and are not given to anybody: `vcsim` (govmomi, Apache-2.0), Net-SNMP (BSD style), MiniDLNA (GPL-2.0) and the image of VyOS 1.3 (GPL and others, `/usr/share/vyos/EULA` in the image). `lab/devices/real.py` starts them in containers.
- **Modules in the dependency graph that are not compiled** (test dependencies of dependencies, for example `github.com/stretchr/testify`) are not listed. They are not part of the binary or the image.

## How to check this list

```sh
# modules that are compiled into the build and the tests
go list -deps -test -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./... | sort -u | grep -v '^provaset '

# where a module's licence file is
ls "$(go list -m -f '{{.Dir}}' github.com/google/cel-go)" | grep -i -E 'licen|notice|copying'
```

A new dependency needs a row here, with the licence read from the module's own LICENSE file, in the same commit that adds it.

## Python

The pipeline records its own dependencies in `pipeline/pyproject.toml`. `zstandard` 0.26.0 (BSD-3-Clause, read from its LICENSE file) unpacks Red Hat's archive of VEX documents. `schema/check.py` is a development tool only. It uses `jsonschema` 4.26.0, `referencing` 0.37.0 and PyYAML, all MIT according to their installed package metadata.

## Data sources

Licences and terms of the vulnerability data feeds are not software licences and are not covered here. They stand in `sources/register.yaml`, readable in `docs/SOURCES.md`. Each applicability row records its feed and a licence note in `source`, and each bundle file in its header. `content/README.md` lists the terms per bundle.

### TRUV.IS Threat Tracking Intel

`content/intel/tti.json` links CVEs to reports on https://tti.truv.is. The site belongs to the product owner. Its terms were read on 2026-12-25 in `llms.txt`, `robots.txt` and `ai-usage-policy.json`:

- Copyright 2026 TRUV.IS. Free to read and to cite, on two conditions: name TRUV.IS and give the address of the page, and link instead of reproducing. No report in full, no mirror, no redistribution of the detection content as a dataset.
- Text and data mining is reserved (`tdm-reservation` 1). `robots.txt` opens everything to crawlers but `/handoffs/`, and says `search=yes, ai-input=yes, ai-train=no`.

How Provaset keeps to them:

- Every place that shows a link names TRUV.IS and the id of the report, and leads to its page.
- Stored are the title, the words about the activity, dates, the address and the addresses given as proof. Not the summary, not a detection query, not an indicator. `schema/intel.schema.json` has no field for text.
- `provaforge intel` reads the reports with code. No model gets them, and nothing is trained on them. Its cache keeps the head lines and no report, on the machine that runs it. The change report quotes the one line that a person has to judge and is not shipped.
- The tests hold the title and three head lines of 30 reports (`pipeline/tests/fixtures/intel/heads.json`), because the contract asks for tests with real lines. They are not shipped either.

The owner of both can change the terms of one for the other at any time. If the site or the product ever changes hands, these links need a written permission or have to go: remove the file and release.

## Data in the signed content

Feeds are in `docs/LIMITS.md` section 3. Two of them ask for a notice wherever their data is shown:

- **MITRE ATT&CK**: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. The whole text is in `ATTACK_NOTICE` of `pipeline/provaforge/bundles/attacks.py`, in the header of `attacks/mitre-attack.jsonl.gz` and in the answer of `GET /api/v1/attacks`.
- **Mappings Explorer of the Center for Threat-Informed Defense**: © 2024 MITRE, Apache-2.0, changed by Provaset (only ids and roles are kept). The text is in `MAPPING_NOTICE` of the same file.

