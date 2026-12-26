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
| M6 | Pages of the builder and the basket | To come, in `comingRoutes`. The JSON handlers of `report-word` are gone, because version 1 has replaced the code for forms and templates that they used. The rules of the form, the services, the API and `POST /reports/basket` are built. The pages for the nine types send a custom report to the builder and change nothing in it | A form that does not know the parts of a report would drop them |
