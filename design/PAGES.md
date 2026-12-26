# From the present pages to the new ones

For the people who build the pages of `docs/CONSOLE_NEXT.md` in `internal/console/web/templates`. `README.md` has the rules, `index.html` leads to every page and every state. The samples stand in `500/`, the ones that depend on the size of the estate also in `41/`.

**What the words mean**

- **Stays**: the same data, fields, buttons and tests. New classes and the order of the drawing.
- **Grows**: the template stays, and gets blocks or fields. They are named.
- **Splits, joins**: what stands on another page now.
- **New**: there is no template yet.

A page that names a route in *italics* needs one that the route table does not have.

## 1. What every page gets

| Part of today | Becomes | What to do |
| --- | --- | --- |
| `base.html`, `nav` | `page()` in `src/parts.py` | Coloured frame, words below the icons, sub entries and pinned views from 1600 px on, a bar at the bottom on a phone |
| Sub entries of an area | `.subn` with `.seg` below 1600 px, `.subs` in the navigation from 1600 px on | One list for both (`SUB`). Hide entries that the role may not open: Review, SSH keys, Discovery |
| `state` (the band with the last scan) | `.data` in the header | Always: last scan, not checked, age of the content |
| `theme` | `looks()` and `/account/appearance` | The server writes the three attributes |
| `flash`, `refused` | `.flash`, `.flash.stop` | Same data. A refused form names how many fields need a look |
| `tabs` | `.tabs` | A tab can carry a number or a word, amber when somebody should look |
| `steps` | `.steps` | A finished step leads back |
| `field`, `choice`, `seg` | `field()`, `choice()`, `opts()`, `pills()` in `src/kit.py` | Label, error, field, hint, joined with `aria-describedby`. A choice with its own fields holds them in `.inner`. They always show, so nothing depends on a script |
| `filters`, `saved` | `fbar()`, `.toks` | Three or four filters in the row, the others behind "More filters". Lists of findings keep their facets at the side |
| `export`, `columns` | `export_menu()`, `columns_menu()` | A `details.menu` each |
| `bulk`, `pick-all` | `bulk()` with `data-noun`, `data-all` | One main button, the rare ones behind "More" |
| `pager`, `crumb`, `empty`, `cmd`, `kv`, `facts` | the same names | New classes |
| `working` | `.work-on` | A sentence, a bar, "Show the current state" for a browser without a script |
| `prints`, `fp` | `.prints` | Blocks of four. They wrap |
| `estate`, `fleet`, `trend` | `cells()`, `estate()`, `line()`, `columns()` | One mark is one machine |
| `chain` | `.chain`, `.mini` | Also for a detection, then without a tone |
| `ticks`, `strip` | `.nights` | 30 marks. Half amber is "read less well", hatched is "not checked" |
| `week`, `next-runs` | `.week7`, a small table | |

## 2. Start, findings, fixes

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `start-*.html` | `/?view=` | `overview.html` | **New**: one template that draws the blocks of `core.StartPage`. One block is one partial |
| `start-none.html` | `/` | `overview-none.html` | Stays |
| `start-stale.html` | `/` | `overview.html`, block `above` | Stays: `.band-top` on every page while the content is old |
| `findings*.html` | `/findings` | `findings.html` | **New**: two levels of groups, facets, drawer |
| `finding-*.html` | `/findings/{id}` | `finding.html` | **New** layout. The form with owner, date and ticket stands behind "Change" in the work panel. The note is the first comment |
| `finding-checking.html` | `/findings/{id}` | `finding.html` | Stays: the bar above the verdict |
| `cve-*.html` | *`/cve/{id}`* | none | **New** |
| `fixes.html`, `fixes-platform.html` | `/fixes` | `fixes.html` | Grows: attacks, restart, task of each update, "Make tasks", the basket |
| `fix-*.html` | `/fixes/{key}` | `fix.html` | Grows: task, who needs it, own reports, calendar file |
| `change.html`, `change-error.html` | `/findings/selection` | `findings-confirm.html`, `findings-confirm-all.html` | **Join**: one template. The number and what is in it stand beside the actions. "Add a note" is a comment |
| `view-save.html` | `/findings/save-filter` | `filter-save.html` | Grows: pin, "tell me when it grows". The view keeps group and columns too |
| `exceptions*.html` | `/exceptions` | `exceptions.html` | Stays |
| `exception.html`, `exception-false-alarm.html` | `/exceptions/{id}` | `exception.html` | Grows: comments |
| `exception-new*.html` | `/exceptions/new` | `exception-new.html` | Stays |
| `closed.html` | `/findings/closed` | `closed.html` | Grows: the sum of 90 days by kind of proof |

## 3. Machines

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `machines.html`, `machines-owner.html`, `machines-nomatch.html` | `/machines` | `machines.html` | Grows: bar of all machines, group by unit, filter "support ended", the basket |
| `machines-none.html` | `/machines` | `machines-none.html` | Stays |
| `change-machines.html` | `/machines/selection` | `machines-all.html`, `machines-confirm.html` | **Join**: one template for one, some and all |
| `machine-*.html` | `/machines/{id}` | `machine.html` | **Splits**. This page is the overview: layers from outside to inside, updates with one command, 30 scans, work, events, how well it is read |
| `machine-*-findings.html` | *`/machines/{id}/findings`* | `machine.html` | The list that `machine.html` has today, plus "is another flaw on it?" |
| `machine-*-access.html` | `/machines/{id}/access` | `machine-access.html` | Grows: list of packages for operators |
| `machine-*-scans.html` | `/machines/{id}/scans` | `machine-scans.html` | Stays |
| `machine-*-log.html`, `log-all.html`, `log-live.html` | *`/scans/{id}/machines/{n}/log`* | none | **New**, see section 5 |
| `machine-*-activity.html` | *`/machines/{id}/activity`* | none | **New**: the partial of the time line with `machine=` |
| `machine-*-settings.html` | `/machines/{id}/edit` | `machine-settings.html` | Grows: level of the log for the next scans |
| `machine-remove.html` | `/machines/{id}/remove` | `machine-remove.html` | Stays |
| `machine-new*.html` | `/machines/new` and its steps | `machine-new.html`, `machine-new-done.html` | Stays: five steps, each state of them is drawn |
| `import*.html` | `/machines/import` | `machines-import.html`, `machines-import-preview.html` | Stays |
| `access*.html` | `/access` | `access.html`, `access-run.html` | Stays. Never readable stands at the side. New button: send each owner the list, a question of the kind "access" for each team |
| `host-keys*.html` | `/host-keys` | `host-keys.html`, `host-keys-compared.html`, `host-keys-confirm.html`, `host-keys-approved.html` | Stays |
| `host-key-changed*.html` | `/machines/{id}/host-key` | `host-key-changed.html` | Stays |
| `discovery*.html` | `/discovery` | `discovery.html`, `discovery-run.html`, `discovery-add.html`, `discovery-off.html` | Stays |
| `keys.html`, `key-*.html` | `/credentials` | `credentials.html`, `credential.html`, `credential-new.html`, `credential-import.html`, `credential-made.html` | Stays. The name in the navigation is "SSH keys" |

## 4. Scans

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `scans.html`, `scans-none.html` | `/scans` | `scans.html` | Grows: a scan that runs stands above the list, filter by kind |
| `scan-running.html`, `scan-done.html`, `scan-one.html`, `scan-failed.html`, `scan-cancelled.html`, `scan-interrupted.html` | `/scans/{id}` | `scan.html` | Grows: one mark for each machine, also while it runs. Links to the log |
| `scan-machines.html` | `/scans/{id}?list=` | `scan-machines.html` | Stays |
| `scan-new.html` | `/scans/new` | `scan-new.html` | Grows: machines of an owner, level of the log |
| `schedules*.html` | `/schedules` | `schedules.html` | Stays |
| `schedule.html`, `schedule-new.html`, `schedule-error.html` | `/schedules/{id}` | `schedule.html` | Stays |

## 5. Logs and "why not"

All **new**. The data are those of `docs/research/audiences.md` section 3.

| Sample | Address | |
| --- | --- | --- |
| `logs.html`, `logs-detection.html`, `logs-cause.html` | *`/logs?group=kind`*, `detection`, `cause`, `machine` | One template. Filters: kind of scan, result, cause, detection, owner, tag, level, slower than |
| `machine-*-log.html` | *`/scans/{id}/machines/{n}/log`* | Left the runs of this machine, in the middle five stages and the lines, at the side the question. Problems and steps first, `?lines=all` for the rest (`log-all.html`) |
| `log-live.html` | the same | While it runs. `data-live` names the address to ask, "Stop following" ends it. The list has `role="log"` and `aria-live="off"` |
| `why.html`, `why-unknown.html`, `why-has.html` | *`/machines/{id}/why?cve=`* | One template with `.verdict` in one of four tones. `why-all.html` has the ten answers with their words |
| `bundle.html` | *`/scans/{id}/machines/{n}/bundle`* | Operator. The whole text is shown before the download |

A viewer gets the stages, the problems in words and "why not", without a command or a path. An operator and an admin get all of it, a reviewer the lines about detections. "Everything next time", the download and the bundle need an operator.

A line is `ln()` in `src/logs.py`: time, result with sign and word, sentence, the command in the narrow face, duration. A line with commands behind it is a `details`. A problem carries `.cure`: which detection suffers and the command that repairs it.

## 6. Work and activity

All **new**. Sections 12.3 to 12.7 of `docs/CONSOLE_API.md` have the data.

| Sample | Address |
| --- | --- |
| `board.html`, `tasks.html`, `tasks-none.html` | `/tasks?as=board`, `/tasks` |
| `task-*.html` | `/tasks/{id}`: to do, in progress, waiting (2 of 8 proven), done |
| `task-new.html` | `/tasks/new`: `Tasks.Plan` before anything is made |
| `for-me.html`, `for-me-none.html` | `/for-me` |
| `activity.html`, `activity-machine.html`, `activity-person.html`, `activity-problems.html`, `activity-none.html` | `/activity`, `?group=` for the others. The squares above the list are the numbers of `ActivityPage` by day and kind, which the service does not give by day yet |

## 7. Reports

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `reports.html`, `reports-none.html` | `/reports` | `reports.html` | Grows: Word, slides and Markdown, the basket |
| `report-new.html`, `report-new-error.html` | `/reports/new` | `report-new.html` | Grows: threat brief, handling label, Word, PowerPoint, Markdown, three starting points for the builder |
| `builder*.html` | `/reports/builder` | none | **New**. `docs/CONSOLE_API.md` section 12.12 has its form and its rules. The buttons `up`, `down`, `remove` and `add` send the form, so it works without a script |
| `basket.html`, `basket-none.html` | `/reports/basket` | none | **New**, same section. `POST /reports/basket` is built and takes the selection of the lists |
| `report.html`, `report-making.html`, `report-failed.html`, `report-evidence.html` | `/reports/{id}` | `report.html` | Grows: what the report says, stands above its files |
| `plans.html`, `plans-none.html`, `plan.html` | `/reports/plans` | `report-plans.html`, `report-plan.html` | Stays |
| `templates.html`, `template.html` | `/reports/templates` | `report-templates.html`, `report-template.html` | Stays. A template of the builder opens the builder |
| `brand.html`, `brand-error.html` | `/reports/brands/{id}` | `report-brand.html` | Stays |
| `paper-*.html` | the files themselves | package `report/htmlout`, `pdfout`, `docxout`, `pptxout` | **New** first page for every type: head in the colour of the brand with the answer as its title, then four facts about the data, then the type. `paper.css` is the style of the HTML report. "By version" is violet grey and half filled there too |

"What we ask you to decide" comes from fixed rules: `asks()` in `src/paper.py`. (1) Machines without an owner that are exposed. (2) The team with the most machines that are proven open through a flaw that attackers use, then the most late ones. (3) The team with the most machines that were not checked. A person can change the text, and the report then says so.

## 8. Detections, review

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `detections.html` | `/detections` | `detections.html` | Stays |
| `detections-list.html`, `detections-none.html` | `/detections?q=` | `detections-list.html` | Stays, filter "attacks" |
| `detection-cve-*.html`, `detection-version.html` | `/detections/{id}` | `detection.html` | **Splits**: the machines stand on the tab "Runs" |
| `detection-cve-*-runs.html` | *`/detections/{id}/runs`* | part of `detection.html` | **New**: each machine with its answer, what was not read, the time |
| `quality.html` | *`/detections/quality`* | none | **New** (`audiences.md` 1.7) |
| `content.html`, `content-stale.html` | `/settings/content` | `content.html` | Grows: age of the lists about attacks |
| `review*.html`, `review-item*.html` | `/review` | `review.html`, `review-item.html` | Stays. The decision and the open questions stay in view at the side |

## 9. Settings, account, the rest

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `settings.html` | *`/settings`* | none | **New**: all pages in five groups. Leave out what the role may not open. The same list stands at the left of each of them (`side_nav`) |
| `users.html`, `user*.html` | `/settings/users` | `users.html`, `user.html`, `user-new.html`, `user-password.html` | Grows: six roles, teams |
| `teams.html`, `team.html` | `/settings/teams` | none | **New** |
| `tokens*.html`, `token-made.html` | `/settings/tokens` | `tokens.html`, `token-made.html` | Stays |
| `due-dates*.html` | `/settings/due-dates` | `due-dates.html` | Stays |
| `notifications*.html`, `destination*.html` | `/settings/notifications` | `notifications.html`, `destination.html` | Grows: five kinds of messages about tasks, comments and questions |
| `report-settings.html` | `/settings/reports` | `report-settings.html` | Grows: usual handling label |
| `attack-data.html` | *`/settings/attacks`* | none | **New**: sources, their age, what they say about the open findings |
| `own-reports.html`, `own-report-new.html`, `own-report-error.html`, `own-reports-import.html` | `/own-reports` | none | **New** |
| `look-org.html` | `/settings/appearance` | none | **New** |
| `appearance.html` | `/account/appearance` | part of `account.html` | **New** |
| `walls.html`, `wall-made.html` | `/settings/walls` | none | **New** |
| `wall.html`, `wall-ended.html` | `/wall` | none | **New**. No link in it, no name of a machine unless an admin allowed it. When the key is over it shows no old numbers |
| `audit.html`, `audit-none.html` | `/settings/audit` | `audit.html` | Stays |
| `about.html` | *`/settings/about`* | none | **New**: versions, health, what is kept and how long, licences |
| `console-log.html` | *`/settings/log`* | none | **New** (`audiences.md` 3.4, the kind "Console") |
| `account.html`, `account-changed.html`, `account-error.html`, `account-code-off.html`, `account-first.html` | `/account` | `account.html` | Grows: teams. The look has its own page |
| `account-code*.html`, `account-recovery.html` | `/account/totp` | `account-code.html`, `account-recovery.html` | Stays |
| `search*.html` | `/search` | `search.html` | Grows: owners, tags, tasks, tickets, own reports, pages of the settings. A flaw without a finding says who has it and who nobody knows about |
| `setup*.html`, `login*.html` | `/setup`, `/login` | `setup.html`, `login.html`, `login-code.html` | Stays |
| `reauth*.html` | `/reauth` | `reauth.html` | Stays |
| `error-*.html` | any | `error.html` | Stays |

## 10. Numbers

Each of the 82 templates of today is named above. None is left without a place. Of the 13 addresses in italics these stand in no list of routes yet, also not among those to come (`comingRoutes` in `web/routes_work.go`): `/machines/{id}/findings`, `/machines/{id}/activity`, `/detections/quality`, `/settings` and `/settings/about`.

What the drawings promise, and where it is now:

1. The number of events by day and kind: `ActivityPage.Days`, each with `Kinds`.
2. The layers of a machine: ports, services, settings and packages with the worst finding of each. **Not there.** The facts of the last scan are stored (`Logs.Facts`), and no service puts them together with the findings.
3. The end of support of a release: `Machine.SupportEnds` on the overview, `unsupported=true` as a filter. A filter for "ends in the next 90 days" is not there.
4. The time that each machine took: `GET /api/v1/scans/{id}/times`.
5. "Send each owner the list": `POST /api/v1/requests/access`.
6. "Tell me when it grows" for a saved view: watch the view. The message comes after a scan, for a number that grew and for one that shrank.
7. The disk and the last backup: `GET /api/v1/about`. It knows the backups of `provaset console backup` only.

What the drawings of a finding and of one CVE show and the content does not have: the list of the EU, "Code in Exploit-DB" with a number, a source of Qualys, and the name of an attacker as long as no person has read its source (`docs/CONSOLE_NEXT.md` M14 and M15).

Leave a block out rather than showing it empty. Section 11 goes through the drawings of logs and attacks one by one.

What version 1 has and the drawings do not show yet:

1. The stop of everything (`/stop`, `docs/SCAN_CONTROL.md` 5.6): the button "Stop" in the head of every page for operators at every width, the bar above every page while everything is stopped, and the page with the reason. `design/icons/stop.svg` is there. The templates of version 1 have the words and the behaviour.

## 11. The drawings of logs and attacks beside the services

Each drawing that shows a log, an answer to "why not" or something about attacks, held against what the services give (26 December 2026). What is not named here is there, under the names of `docs/CONSOLE_API.md` 12.13 and 12.14.

**Where the drawing is wrong and the service is right**

| Drawing | It shows | Show instead |
| --- | --- | --- |
| `cve-2026-109618.html` | "461 do not have it, not installed", and below it that the content has no data about the CVE | All machines are "not known". Without a word about the flaw nobody knows which package it is in |
| `cve-2023-4911.html`, `finding-cve-2023-4911-*.html`, `paper-brief.html` | "Kinsing used it", with "No person has read it yet" | Nothing. The name of an attacker comes only after a person has read the source (N11), and the service does not give it before. The same holds for the line of Aqua Security: it waits for a person |
| The same | The words of Aqua Security as a quotation | `Words` is empty for a publisher that does not allow it (`content/claims/publishers.yaml`). Then the fact and the link stand alone |
| The same, `attack-data.html`, `content.html` | The list of the EU, Exploit-DB, Red Hat as a source | M15. The time line has no "Code in Exploit-DB" and no "Warning of CISA" |
| `why.html` | "not affected" for a package of which the vendor names no version | Only what the version data says for this release. "It came with 5.6.0" needs `Explanation.From` |
| `search-cve.html` | "each version is older than the flaw" | The largest group of `CVEPage.Groups` that does not have it, with its title. It can be another reason |

**What no service gives yet**

| Drawing | Missing | Until then |
| --- | --- | --- |
| `logs*.html` | The list as a file (CSV, JSON) | Leave the menu out. One log is there as a file |
| `logs.html` | What a group of scans was: "Nightly scan, 05:00 UTC". One line for an access check of 8 machines with "2 can be read again" | The number and the slowest run. Each machine has a line of its own. `ScanID` leads to the scan |
| `logs-detection.html` | For a run in this group: the answer of **this** detection, why, and how long it took. How many runs there were in all, and the detections with nothing to look at | `RunLog.What` is about the whole run. The answers for each machine are on `/detections/{id}/runs` |
| `machine-*-log.html` | "by the second way" for the settings of the ssh server. "Debian 12" beside "System and release". "as before" at an answer that did not change | The commands below the line show both ways. The release is `RunLog.System`. Only a change has `was` |
| `why.html` | All installed packages that come from the source ("xz-utils and liblzma5"), and the file that the version was read from | The package that decided |
| `why.html`, `why-all.html` | When a finding that is closed was opened, and who accepted a risk | `FindingID` and `ExceptionID` lead to both |
| `why-unknown.html`, `search-cve.html` | "You are told when content with it arrives". A CVE can be watched that nobody knows, and the message comes when a machine here has it, or when something about attacks changes for a flaw that has a finding | Write "when a machine here has it" |
| `bundle.html` | A bundle without the log. The tick at "The log of this scan" | The log is always in it |
| `console-log.html` | Pages that took long. A search and "Only problems" | Requests that went well are left out on purpose. The page can filter the 2,000 lines itself: level `warn` and `error` are problems |
| `about.html` | How large each kind of data is. Whether the clock is right, how fast the database answers, how many messages wait | `ConsoleAbout` has version, start, disk, database and backup. Engine and content are in `Content.Status`, and how long something is kept in `LogSettings` and the settings of the server |
| `attack-data.html` | The column "What it says" | Words of the page, one for each `Feed` |
| `cve-*.html` | Who works on it, beside a machine. "For this CVE and CVE-2021-3156" at a link that stands for two flaws | `CVEMachine.Task` has the task, `Tasks.Get` its person. A link has one target, and two links with one address are two lines |
| `cve-*.html`, `finding-*.html` | "First seen here" in the time line | `CVEPage.FirstSeenAt` and `FirstSeenOn`. Put the day between those of `Timeline` |
| `quality.html` | The whole page: "failed on" and "not known on" apart for each detection, packages that nothing can be compared with over all machines, false alarms by detection beside them, what the last versions did here | `Logs.Groups` by detection counts both together. `Start.Page` with the block `content` has the false alarms of 30 days. `VersionCheck.NotChecked` has the packages of one machine |
| `detection-*-runs.html` | How long the detection took on a machine and in all. What the last scan changed: new answers, the same, failed | `Logs.WhyAll` has the answer, the reason and what was not read |
| `scan-done.html`, `scan-running.html` | One mark for each machine with its worst finding, for this scan. What was different from the scan before | `Scans.Targets` has the state and the numbers of each machine |
| `fixes*.html`, `start-security.html` | "Code public" and "No report" at an update: `FixGroup.KEV` knows "used" alone. Which service has to restart: `Fix.Kernel` knows the machine alone. Filters by task and by restart | Show the mark for "used" and leave the others out |
| `machine-*.html` | The layers of a machine (section 10, no. 2) | |
| `start-security.html` | "What it gives" and "Where to look for traces" at the attacked flaws. The CVEs that somebody asked about before | `Attacks.Record` for each of the rows, three to five. `Need` says what an attacker needs, and nothing says what he gets |
| `start-management.html` | "Somebody with an account on the machine becomes its administrator" and "a part of every system" | The title of the flaw. Such a sentence needs a person who writes it |
| `search.html` | Owners, tags, tasks, tickets, own reports, pages of the settings | `SearchResult` has machines, flaws and packages |
| `own-reports.html` | The kind "Policy" | The kinds are report, ticket, hunt, playbook and advisory |

**Who sees what.** The drawings are those of an operator. A viewer gets no command, no path, no button for a bundle and no facts, and the reason of an answer says "a file" in the place of its name. All of that is decided in the service: show what comes.
