# The next version of the console

Contract for the version after the first installable one. On 2026-12-25 the product owner looked at the first console and asked for colour themes, results and activity that are easy to find and group, debug logs per machine, scan type and detection, richer work tracking, as much detail as possible, links to threat reports when a flaw is exploited, reports with free choice of content and also as Word, and a layout for executives, security engineers and other teams. Out of two new designs the owner chose **direction B ("command centre") with the finding page of direction A**. Both are on the branch `design-2`.

This file wins over `docs/CONSOLE.md` and `docs/CONSOLE_UI.md` where they disagree. These rules stay as they are: unknown is never shown as clean, a failed scan closes nothing, stored keys never leave the server, the Content Security Policy, escaping, no request to another host, pages work without JavaScript, WCAG 2.2 AA, clean room.

## Decisions

| # | Subject | Decision |
| --- | --- | --- |
| N1 | Look | Frame, board, panels, drawer, log and themes of B. The finding page has the structure of A (verdict with fix first, chain of checks, attacks with a time line and sources, reports and tickets, details; work with comments and history at the side), drawn in the language of B. Navigation as in B, with words under the icons, and wider with pinned views on large screens |
| N2 | Themes | Harbour (default), Cobalt, Spruce, Mulberry, Kiln, Graphite, High contrast, each light and dark, plus the colour of the organisation. A user chooses theme, light or dark or system, density and start view. An admin sets the organisation colour, the default and whether people may choose. The server writes the choice into the page, so nothing flashes. The five signs for verdicts are the same in every theme, each with its own form and word |
| N3 | Start views | Management, Programme, Security, My work, Audit: ordered lists from one catalogue of blocks, so that a number is the same everywhere (`docs/research/audiences.md` sections 1.2 to 1.9, binding). Everybody can switch. The first one follows the role and can be changed |
| N4 | Less text | A page says the answer in one line and shows a picture or a list. Explanations stand behind a small "what is this". Nothing that changes a decision is hidden there |
| N5 | Machines on the board | One mark is one machine, grouped by owner, unit, system or tag. "By version" marks are quieter than proven ones. Above 1,500 machines each group becomes a bar |
| N6 | Grouping | Two levels in the address (owner, unit, machine, product, attacks, due, scan). Saved views can be pinned, at most eight. Section 2 of `audiences.md`, binding |
| N7 | Activity | `/activity`: one time line of events from scans, access, findings, content, reports, people and discovery, with groups and filters. Section 2.5, binding. Sign-ins only for admin and auditor |
| N8 | Log | Section 3, binding: a tracer inside the transports, in eval, rows and probe; stored lines per machine and scan; three levels; facts documents by hash; "why does this machine not have CVE X" with ten fixed answers, five of which say "not known"; support bundle with replaced names; `/logs` by kind of scan, detection and cause; live view by polling |
| N9 | Work | Section 4, binding: tasks (one update for a set of machines), assignee, teams with members, comments that can only be added, mentions, watch, "For me", a board with To do, In progress, Waiting for a check, Done. **Only a scan sets Done.** New roles `contributor` (works on tasks and comments of the own teams, no scans, no settings) and `auditor` (viewer plus the audit log) |
| N10 | Ticket systems | Not connected in this version. The link field, webhooks and the API stay. A two-way link comes later (section 4.6): a closed ticket may start a check and never closes a finding |
| N11 | Attacks | `docs/research/intel.md` sections 2 to 4, binding, and `docs/INTEL.md` (branch `intel`) for the reports of TRUV.IS: linked only with proof of active exploitation of that CVE. Four answers: used in attacks, exploit code public, no report found, not known. Never "not exploited". The name of an attacker only after a person has read the source. Sources that need a written permission stay out |
| N12 | Own reports | An organisation adds links per CVE, product or tag with title, https address, date, owner and handling label (TLP). They appear on the finding, the CVE page, the start views and, where the label allows it, in reports |
| N13 | A page per CVE | `/cve/{id}`: all machines with the answer and reason for each, fixed versions per system, attacks, own reports, watch, threat brief as a report |
| N14 | Reports | The free builder, Word, PowerPoint and Markdown (branch `report-word`), a page with a report basket, the new cover, "What we ask you to decide" from fixed rules that a person can edit |
| N15 | Wall screen | An address without navigation, with a read-only token that can do nothing else |
| N16 | Speed | The limits of CONSOLE.md section 14 hold for every new page |

**The product owner saw seven of the drawn pages on 2026-12-25 (management, security, one finding, board, activity, log, report builder) and said: "Build it like this".** The drawings in `design/` are the reference for every page. A page that has to differ from its drawing says why in `design/PAGES.md`.

## Order

1. The complete design in one system (`design/` is replaced).
2. Behind the pages: work, activity and appearance; log and "why not"; attacks and own reports.
3. The pages, then a run in a real browser with real machines, then a review, as for the first version.

## Where branches met

What two branches had both decided, and what counts now. A branch that comes later follows this table.

| # | Subject | What counts | Why |
| --- | --- | --- | --- |
| M1 | `0001_initial.sql` | The file of version 1, byte for byte. Nothing of version 2 changes it. A merge of version 1 takes its file as it is | Version 1 is installed before version 2. The store refuses a database whose first migration has other bytes, so one changed character would lock every customer out of the upgrade. `TestUpgradeFromVersionOne` makes a database with 0001 alone and opens it |
| M2 | Numbers of migrations | 0002 work, activity and appearance. 0003 custom reports: basket and pictures, which `report-word` had written into 0001. The next free number is 0004 | See M1. The branches of version 2 had each taken a number of their own |
| M3 | Stop of everything (`docs/SCAN_CONTROL.md` 5.6) | As in version 1: operators stop and lift, everybody sees the bar. Contributors and auditors do neither. The time line has both events, the stop as something to look at, with its reason | N7 lists what people did, and a stop explains every scan that is missing |
| M4 | Groups | One type, `core.GroupBy`, for the lists, the start pages and the reports. A part of a report takes some of its values (`CustomPart.Groups`). `report-word` had a type of its own with "exploitation" for what the lists call "attacks": it is "attacks" now, also in `part_group` and in the API. In a report `scan` is the scan that saw a finding last, because its frozen data does not name the one that opened it | N6: a word in an address means the same everywhere. No template with the old word exists outside of a test |
| M5 | Two previews of a report | Both stay. `Reports.Preview` has the sentence and the numbers that a report opens with, for the form of the nine types. `Reports.PreviewSize` has pages and rows, for the builder and `POST /api/v1/reports/preview` | They answer two questions, and the second one costs seconds |
| M6 | Pages of the builder and the basket | To come: `Coming` in `web/routes_reports.go`. The JSON handlers of `report-word` are gone, because version 1 has replaced the code for forms and templates that they used. The rules of the form, the services, the API and `POST /reports/basket` are built. The pages for the nine types send a custom report to the builder and change nothing in it | A form that does not know the parts of a report would drop them |
| M7 | Version of the index | 1.2 is that of version 1: ids that are withdrawn. Links to threat reports are 1.3, with `min_engine` 0.4.0, and the engine of version 2 is 0.4.0. `intel` had called its index 1.2 with engine 0.3.0 | A scanner of version 1 is engine 0.3.0 and does not know the kind `intel`. It would have called a good index damaged. Now it says that it is too old, and keeps its content |
| M8 | Version of the report of a scan | 1.2: `threat_reports` of a finding and bundles of kind `intel`. 1.1 stays as version 1 writes it | A program that checks reports with the schema of version 1 would refuse the new field in a 1.1 |
| M9 | What marks a finding as used in attacks | One function, `rows.Data.Mark(finding, id)`, called for each CVE that a detection answers for: the entry of CISA and the links side by side, each link once. Findings of web addresses get both too, before the console sees them | Version 1 had given the function an id, for aliases. `intel` had given it the links |
| M10 | Taking back and links | `withdrawn` takes the link of a CVE along, `revoked` does not | `revoked` means our own check alone since version 1 |
| M11 | Links in the store | They belong to the text of a flaw (`core.ResultText`) and not to the shape of a result | All flaws of one package on one machine share a shape. A link in there would stand at flaws that no report names |

### What the branch `platforms` changes when it comes

1. **Migration.** `0002_devices.sql` becomes `0004_devices.sql`, or the next number that is free then. Nothing of it goes into 0001.
2. **Index and engine.** 1.3 and 0.4.0 are the numbers of version 2. As long as version 2 is not released, what `platforms` adds to the index joins them. After the release it needs 1.4 and 0.5.0. Files with rows for Windows, devices and libraries (`docs/PLATFORMS.md` 2.4) are version 1.2 of the *rows file*, which has numbers of its own: 1.1 is that of version 1.
3. **`min_engine` in `pipeline/provaforge/release.py`.** `_needs_new_engine` knows two generations: what 0.2.0 reads, and everything else as 0.3.0. A detection that asks for `winupdate`, `winreg`, `winsvc`, `winrole`, `secureboot` or `advisories`, and a rows file of version 1.2, needs `MIN_ENGINE_13`, or a scanner of version 1 takes the index, cannot read the check and leaves it out. The same holds for the value `windows` of an ecosystem.
4. **Report.** The new groups of facts, the transport `facts` and the ecosystem `windows` belong to version 1.2 of the report.
5. **The stop.** The search of `platforms` sends pings through sockets of its own, which the dialer never sees. The whole run has to be inside of `core.Gate.Hold` and ask `Gate.Stopped` before each ping, and so does every other way past the dialer that comes later, UDP above all. `discover.Service.End` has to empty its new queue: a run that waits for the hours of its network is gone after a stop. `internal/console/stop_hard_test.go` then needs a ping that a stop ends.
6. **Ports of a search.** 22 alone without a choice, as in version 1 (`docs/SCAN_CONTROL.md` 3.1, no. 10).
7. **Links and rows.** `rows.Data.Mark` takes the id of the CVE. Findings of devices and of Windows go through it, so that they get their links.
8. **Made files.** `docs/openapi.yaml`, `internal/console/web/testdata/routes/*.txt`, the interfaces in `docs/CONSOLE_API.md` and `internal/console/core/unimplemented.go` are made again by their tests, not merged by hand.
