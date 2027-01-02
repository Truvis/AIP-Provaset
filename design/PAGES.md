# From the present pages to the new ones

For the people who build the pages of `docs/CONSOLE_NEXT.md` in `internal/console/web/templates`. `README.md` has the rules, `index.html` leads to every page and every state. The samples stand in `500/`, the ones that depend on the size of the estate also in `41/`.

**What the words mean**

- **Stays**: the same data, fields, buttons and tests. New classes and the order of the drawing.
- **Grows**: the template stays, and gets blocks or fields. They are named.
- **Splits, joins**: what stands on another page now.
- **New**: there is no template yet.

A page that names a route in *italics* needs one that the route table does not have.

**Where it stands.** Section 1 is done: frame, look, parts and script are those of the design, and every template of today uses them. The templates stand in `templates/pages/<area>/`. "Stays" means for the most part that the page is done but for the order of its blocks. "Grows", "splits", "joins" and "new" are to do. `BUILDING.md` says how.

## 1. What every page gets

| Part of today | Becomes | What to do |
| --- | --- | --- |
| `base.html`, `nav` (now `rail`, `top`, `tabbar` in `frame.html`) | `page()` in `src/parts.py` | Coloured frame, words below the icons, sub entries and pinned views from 1600 px on, a bar at the bottom on a phone |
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
| `start-*.html` | `/?view=` | `start.html` | **New**: one template that draws the blocks of `core.StartPage`. One block is one partial. Five views, and what is not counted yet is left out (section 10) |
| `start-none.html` | `/` | `start-none.html` | Stays |
| `start-stale.html` | `/` | `start.html`, block `above` | Stays: `.band-top` on every page while the content is old |
| `findings*.html` | `/findings` | `findings.html` | **New**: two levels of groups, facets, drawer. The list has the open findings alone until somebody asks for others. A box in front of a row is there on a phone too |
| `finding-*.html` | `/findings/{id}` | `finding.html` | **New** layout. The form with owner, date and ticket stands behind "Change" in the work panel. The note is the first comment. A narrow window has "Accept or false alarm" in the work panel, because the bar has no room for it |
| `finding-checking.html` | `/findings/{id}` | `finding.html` | Stays: the bar above the verdict |
| `cve-*.html` | `/cve/{id}`, `/cve?q=` | `cve.html` | **New**. Each machine in one of three parts: has it, not known, does not have it, and each part by its reason (`Attacks.CVE`). When the content says nothing about the flaw, every machine is "not known". The export asks for the machines of the group that is open |
| `fixes.html`, `fixes-platform.html` | `/fixes` | `fixes.html` | Grows: attacks, restart, task of each update, "Make tasks" |
| `fix-*.html` | `/fixes/{key}` | `fix.html` | Grows: task, who needs it, own reports, calendar file |
| `change.html`, `change-error.html` | `/findings/selection` | `findings-change.html` | **Join**: one template. The number and what is in it stand beside the actions. It adds a note, because no service writes one comment on many findings |
| `view-save.html` | `/findings/save-filter` | `filter-save.html` | Grows: pin. The view keeps group and columns too |
| `exceptions*.html` | `/exceptions` | `exceptions.html` | Stays |
| `exception.html`, `exception-false-alarm.html` | `/exceptions/{id}` | `exception.html` | Grows: comments |
| `exception-new*.html` | `/exceptions/new` | `exception-new.html` | Stays |
| `closed.html` | `/findings/closed` | `closed.html` | Grows: the sum of 90 days by kind of proof |

## 3. Machines

Built. The templates are in `templates/pages/machines/`.

| Sample | Address | Template | What is different from the drawing |
| --- | --- | --- | --- |
| `machines.html`, `machines-owner.html`, `machines-nomatch.html` | `/machines` | `machines.html` | Views are in a menu, and a tag is a fourth way to group. 25 rows, or all of them up to 50 |
| `machines-none.html` | `/machines` | `machines-none.html` | |
| `change-machines.html` | `/machines/selection` | `machines-change.html` | One template for one, some and all. Each row says what the change does to it |
| `machine-*.html` | `/machines/{id}` | `machine.html` | "Listens" and "Runs" have the findings of the packages that brought the programs. The table of the programs is on "Access" |
| `machine-*-findings.html` | `/machines/{id}/findings` | `machine-findings.html` | The first 10 updates, each with its first findings. The rest is in the list of findings with the filter of this machine |
| `machine-*-access.html` | `/machines/{id}/access` | `machine-access.html` | The list of packages is on the page "What was read" of its last scan (section 5) |
| `machine-*-scans.html` | `/machines/{id}/scans` | `machine-scans.html` | |
| `machine-*-log.html`, `log-all.html`, `log-live.html` | `/scans/{id}/machines/{n}/log` | `log.html` | See section 5. The tab leads to the newest log of the machine |
| `machine-*-activity.html` | `/machines/{id}/activity` | `machine-activity.html` | One kind of event at a time. The other filters are in the time line of all machines, one link away. "Who is told" names the people who watch it |
| `machine-*-settings.html` | `/machines/{id}/edit` | `machine-settings.html` | "Write everything down for a day" stands beside the form, because it is a decision of its own |
| `machine-remove.html` | `/machines/{id}/remove` | `machine-remove.html` | |
| `machine-new*.html` | `/machines/new` and its steps | `machine-new.html`, `machine-new-done.html` | The commands are the longer ones that `docs/CONSOLE.md` asks for. "The account exists already" is a third way |
| `import*.html` | `/machines/import` | `machines-import.html`, `machines-import-preview.html` | The columns are `user` and `credential` |
| `access*.html` | `/access` | `access.html`, `access-run.html` | A machine without a key is a cause of its own, "Not set up". "Ask the owners" sends each team its own machines, and says which owners have no team |
| `host-keys*.html` | `/host-keys` | `host-keys.html`, `host-keys-compared.html`, `host-keys-confirm.html`, `host-keys-approved.html` | Machines that have not shown a key yet have a table of their own |
| `host-key-changed*.html` | `/machines/{id}/host-key` | `host-key-changed.html` | An admin without a comparison sees the way to compare and the decision, which then needs a reason |
| `discovery*.html` | `/discovery` | `discovery.html`, `discovery-run.html`, `discovery-add.html`, `discovery-off.html` | "Leave out from now on" means that no search connects there any more. The page lists these addresses |
| `keys.html`, `key-*.html` | `/credentials` | `credentials.html`, `credential.html`, `credential-new.html`, `credential-import.html`, `credential-made.html` | The page of a key has the commands too, for somebody who imports a list |

## 4. Scans

Built. The templates are in `templates/pages/scans/`.

| Sample | Address | Template | What is different from the drawing |
| --- | --- | --- | --- |
| `scans.html`, `scans-none.html` | `/scans` | `scans.html` | The filters "Schedule" and "Kind" are under "More filters" |
| `scan-running.html`, `scan-done.html`, `scan-one.html`, `scan-failed.html`, `scan-cancelled.html`, `scan-interrupted.html` | `/scans/{id}` | `scan.html` | The marks do not know attacks, see section 10. A row of what runs keeps its place until its machine is done |
| `scan-machines.html` | `/scans/{id}?show=` | `scan-machines.html` | `checked`, `failed`, `part`, `missed` or `waiting`. No filters and no export, see section 10 |
| `scan-new.html` | `/scans/new` | `scan-new.html` | Several tags at once. "Write everything down" is a choice of an operator |
| `schedules*.html` | `/schedules` | `schedules.html` | At most three notes above the table |
| `schedule.html`, `schedule-new.html`, `schedule-error.html` | `/schedules/{id}` | `schedule.html` | A fifth way of "How often", on a weekday of the month, and several tags at once |

## 5. Logs and "why not"

Built. The templates are in `templates/pages/scans/`, the parts they share in `templates/partials/logs.html`, the words of the lines in `core/log_text.go`. The data are those of `docs/research/audiences.md` section 3, the services `docs/CONSOLE_API.md` 12.13.

| Sample | Address | Template | What is different from the drawing |
| --- | --- | --- | --- |
| `logs.html`, `logs-detection.html`, `logs-cause.html` | `/logs?group=kind`, `detection`, `cause`, `machine`, `none` | `logs.html` | A fifth way, "Nothing", is the plain list with its pages. A text is looked for in the newest 800 logs, and "Look in the next ones" goes on. No export, see section 12 |
| `machine-*-log.html` | `/scans/{id}/machines/{n}/log` | `log.html` | Left the runs of this machine, in the middle five stages and the lines, at the side the question. Problems and steps first, `?lines=all` for the rest (`log-all.html`). A search and a content update have the same page at `/logs/{id}` |
| `log-live.html` | the same | `log.html` | While it runs the page asks for itself again (`static/script/40_logs.js`). "Stop following" ends it. The list has `role="log"` and `aria-live="off"`. Without JavaScript there is a link to load it again |
| `why.html`, `why-unknown.html`, `why-has.html` | `/machines/{id}/why?cve=` | `why.html` | One template with `.verdict` in one of four tones. `why-all.html` has the ten answers with their words and stands at the same address without a question |
| `bundle.html` | `/scans/{id}/machines/{n}/bundle` | `bundle.html` | Operator. The whole text is shown before the download, with a sign for each invisible character |
| none | `/scans/{id}/machines/{n}/facts` | `facts.html` | Operator. What a scan has read, in parts: packages, services, ports, settings |

A viewer gets the stages, the problems in words and "why not", without a command or a path. An operator and an admin get all of it, a reviewer the lines about detections. "Everything next time", the download and the bundle need an operator.

A line is `ln()` in `src/logs.py`: time, result with sign and word, sentence, the command in the narrow face, duration. A line with commands behind it is a `details`. A problem carries `.cure`: which detection suffers and the command that repairs it.

## 6. Work and activity

All built, new. Sections 12.3 to 12.7 of `docs/CONSOLE_API.md` have the data, `templates/pages/work/` the pages.

| Sample | Address |
| --- | --- |
| `board.html`, `tasks.html`, `tasks-none.html` | `/tasks` is the board, because the entry "Work" shall show who does what. `/tasks?as=list` is the list |
| `task-*.html` | `/tasks/{id}`: to do, in progress, waiting (2 of 8 proven), done |
| `task-new.html` | `/tasks/new`: `Tasks.Plan` before anything is made. Without a choice it offers the 25 most urgent updates. `?fix=`, `?finding=` and `?query=` (a filter of the findings) begin with something, and a list sends its selection with `POST /tasks` and `do=plan` |
| `for-me.html`, `for-me-none.html` | `/for-me` |
| `activity.html`, `activity-machine.html`, `activity-person.html`, `activity-problems.html`, `activity-none.html` | `/activity`, `?group=machine`, `person`, `scan` and `kind` for the others, `?problems=true` for the problems. `/activity/save-view` keeps a filter as a view. The squares above the list come from the numbers by day of `Activity.List`, a day with a problem has its mark |

What the built pages do in another way: a task has no "Machines as a list", its link leads to the findings of the task (`/findings?task=`). A card does not say "exploit code is public", because nobody gives it. In the news of "For me" an answer shows the question that it belongs to. An event that is about one to three machines stands with each of them when the page is grouped by machine, one about more is counted below the groups.

## 7. Reports

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `reports.html`, `reports-none.html` | `/reports` | `reports.html` | Built. It has more than the drawing: a menu for the columns |
| `report-new.html`, `report-new-error.html` | `/reports/new` | `report-new.html` | Built, without the threat brief, which is no type of the report package yet |
| `builder*.html` | `/reports/builder` | `report-builder.html` | Built. `docs/CONSOLE_API.md` section 12.12 has its form and its rules. The buttons `up`, `down`, `remove` and `add` send the form, so it works without a script |
| `basket.html`, `basket-none.html` | `/reports/basket` | `report-basket.html` | Built, same section |
| `report.html`, `report-making.html`, `report-failed.html`, `report-evidence.html` | `/reports/{id}` | `report.html` | Built. What the report says stands above its files |
| `plans.html`, `plans-none.html`, `plan.html` | `/reports/plans` | `report-plans.html`, `report-plan.html` | Built |
| `templates.html`, `template.html` | `/reports/templates` | `report-templates.html`, `report-template.html` | Built. A template of the builder opens the builder |
| `brand.html`, `brand-error.html` | `/reports/brands/{id}` | `report-brand.html` | Built |
| `paper-*.html` | the files themselves | package `report/htmlout`, `pdfout`, `docxout`, `pptxout` | Built, for HTML, PDF, Word and slides: `page.Page.Front` puts the first page together, and each writer draws it. Head in the colour of the brand with the answer as its title, then four facts about the data, then the type. `paper.css` is the style of the HTML report. "By version" is violet grey and half filled there too |

"What we ask you to decide" comes from fixed rules: `asks()` in `src/paper.py`. (1) Machines without an owner that are exposed. (2) The team with the most machines that are proven open through a flaw that attackers use, then the most late ones. (3) The team with the most machines that were not checked. A person can change the text, and the report then says so. It is the section `decide` of the management report (`frozen.Ask`), and in the builder it has a field for the own text.

What the files do in another way than `src/paper.py`:

- The three small columns of the management report ("Is it getting better?", "Do we keep our promises?", "What can we not see?") are four numbers. Their drawings stand below in full size, as they did before.
- Below the four facts stands one small paragraph with what else belongs to an honest report: findings that a filter left out, how many detections nobody reviewed, and how the report was made.
- "Give Containers half a day" is "Give Containers the time to repair the access", because nobody knows how long it takes.
- A logo stands on white, because the head can have any colour. The words of the head are white in one strength: a brand may have the lowest contrast that is allowed.
- Above 640 machines the head has no dots.
- The head of a Word document, and of an HTML report that somebody prints, ends at the margins of the page.

## 8. Detections, review

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `detections.html` | `/detections` | `detections.html` | Stays. The table by product stays below, the drawing has none |
| `detections-list.html`, `detections-none.html` | `/detections?q=` | `detections-list.html` | Stays. Severity, the CISA list and the words of the catalogue are behind "More filters" |
| `detection-cve-*.html`, `detection-version.html` | `/detections/{id}` | `detection.html` | **Splits**: the machines stand on the tab "Runs" |
| `detection-cve-*-runs.html` | *`/detections/{id}/runs`* | `detection-runs.html` | **New**: each machine with an answer (`Logs.WhyAll`), those that nobody knows first, and what was not read. "Does not have it" stands only beside a reason |
| `quality.html` | *`/detections/quality`* | `quality.html` | **New** (`audiences.md` 1.7): open answers, false alarms, who has read it |
| `content.html`, `content-stale.html` | `/settings/content` | `content.html` | Grows: age of the lists about attacks |
| `review*.html`, `review-item*.html` | `/review` | `review.html`, `review-item.html` | Stays. The decision and the open questions stay in view at the side |

## 9. Settings, account, the rest

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| `settings.html` | *`/settings`* | `settings.html` | **New**: all pages in five groups. Leave out what the role may not open. The same list stands at the left of each of them (`side_nav`) |
| `users.html`, `user*.html` | `/settings/users` | `users.html`, `user.html`, `user-new.html`, `user-password.html` | Grows: six roles, teams |
| `teams.html`, `team.html` | `/settings/teams` | `teams.html`, `team.html` | **New** |
| `tokens*.html`, `token-made.html` | `/settings/tokens` | `tokens.html`, `token-made.html` | Stays |
| `due-dates*.html` | `/settings/due-dates` | `due-dates.html` | Stays |
| `notifications*.html`, `destination*.html` | `/settings/notifications` | `notifications.html`, `destination.html` | Grows: five kinds of messages about tasks, comments and questions |
| `report-settings.html` | `/settings/reports` | `report-settings.html` | Grows: usual handling label |
| `attack-data.html` | *`/settings/attacks`* | `attack-data.html` | **New**: sources, their age, what they say about the open findings, what became known last, and the switch for links to threat reports. Everybody may read it, an admin turns the switch. `/attacks/changes` has all changes |
| `own-reports.html`, `own-report-new.html`, `own-report-error.html`, `own-reports-import.html` | `/own-reports` | `own-reports.html`, `own-report.html`, `own-reports-import.html` | **New**. A link has one row for each thing it is for, also a short text and three more labels: AMBER+STRICT, none, a word of your own |
| `look-org.html` | `/settings/appearance` | `look-org.html` | **New**. The name of the organisation names its theme |
| `appearance.html` | `/account/appearance` | `appearance.html` | **New** |
| `walls.html`, `wall-made.html` | `/settings/walls` | `walls.html`, `wall-made.html` | **New**. A screen can be limited to a tag or an owner |
| `wall.html`, `wall-ended.html` | `/wall` | `wall.html` | **New**. No link in it, no name of a machine unless an admin allowed it. When the key is over it shows no old numbers |
| `audit.html`, `audit-none.html` | `/settings/audit` | `audit.html` | Stays |
| `about.html` | *`/settings/about`* | `about.html` | **New**: versions, health, what is kept and how long, licences |
| `console-log.html` | *`/settings/log`* | `console-log.html` | **New** (`audiences.md` 3.4, the kind "Console"). The newest 2,000 lines since the last start, with a filter for problems and for a text |
| `account.html`, `account-changed.html`, `account-error.html`, `account-code-off.html`, `account-first.html` | `/account` | `account.html` | Grows: teams. The look has its own page |
| `account-code*.html`, `account-recovery.html` | `/account/totp` | `account-code.html`, `account-recovery.html` | Stays |
| `search*.html` | `/search` | `search.html` | Grows: owners, tags, tasks, own reports, pages of the settings. The answer about a flaw leads to its page |
| `setup*.html`, `login*.html` | `/setup`, `/login` | `setup.html`, `login.html`, `login-code.html` | Stays. The recovery code has an address of its own, `/login/code?with=recovery`. A wrong password says how long to wait |
| `reauth*.html` | `/reauth` | `reauth.html` | Stays |
| `error-*.html` | any | `error.html` | Stays |

## 10. Numbers

Each of the 82 templates of today is named above. None is left without a place. The addresses in italics are new. Each of them has a page.

What the drawings promise, and where it is now:

1. Done: a card of the board says who has the task, and the most urgent of the four answers about attacks. The list has a filter for them.
2. Done: the layers "Listens" and "Runs" of a machine, and a table of its programs on "Access". A scan keeps the ports and the programs that were asked for, each with the package that brought it, and the page puts the open findings of that package beside it. What cannot be connected says so: a program of an own build, one of several packages, a file that could not be read.
3. Done: the overview of a machine says until when its release is supported.
4. On the page of a scan the marks that attackers use and the machines that were exposed before they could not be read are there. A scan of an older version did not measure them, and its page says so. How many machines were checked at once is known while a scan runs, not of a past one. "What followed" after an interruption is missing.
5. Done: "Leave out from now on" for an address that a discovery has found, and a list of them that takes each one back. ("Send each owner the list" is there.)
6. Done: "Tell me when it grows" for a saved view.
7. Done: the disk and the last backup on the page about the console.
8. Done: the four answers about attacks, in every list, filter and group of findings, for each update and each task. An update says the most urgent of its flaws.
9. Done: the threat brief as a type of report, with its rule for links to own reports. The page of a flaw leads to it.
10. Done: the filters (owner, tag, name, slower than, used in attacks, exposed before) and the export of the machines of a scan.
11. Done: the account and the port of a machine as fields of its settings. The address does not change.
12. Done: the level of the log, for the next scans of a machine and for a new scan.
13. Done: who watches a machine ("Who is told"), on its page "Activity".
14. Done: the columns `importance` and `internet` of an import.
15. Done: the attack data (`/settings/attacks`) and the log of the console (`/settings/log`).
16. About and health: the schema of the database is missing. The clock, the disk, the messages that wait and the size of each kind of data are there. The sizes are measured every six hours, because that reads the whole database.
17. Rows (roomy or compact) for the whole organisation. Each person has the choice.
18. Reports and mail: the days of a report are in the configuration of the server. No brand and no page size as the usual look.
19. Notifications: "nothing on a quiet day" as a choice.
20. The account: since when the one-time code is on, and when a recovery code was used last.
21. Done: on how many machines each detection failed, the installed packages that nothing can be compared with, and both lists as files.
22. Done: how long a detection took on each machine, and what the last scan changed in its answers. Both are known from the first scan of this version on.
23. The day on which a key that signs content was added.
24. On the start the CVEs that somebody asked about before are missing: nothing keeps them. The numbers of machines and of exposed findings by month, the scans of the next three days, and how many exposed findings of a team have no task are there.
25. In a group of findings: the earliest due date. A group says how many are late. To find the date of each group takes one more look at every finding, so it was left out.
26. Done: filters of the fixes for the attacks, for "has a task" and for what has to restart. The selection of updates goes into the report basket from their findings.
27. A calendar file for an update without a task. With a task the page of the task has it.
28. Done: "Evidence as a file" for a finding. It is plain text, because that opens everywhere and in ten years too. "Show as data" is the answer of the API.
29. Done: the page of a flaw has every machine with its reason, the export, the threat brief, the technique and where to look for traces.
30. The search in tickets. A ticket is a link, and no service searches in it.
31. One comment on many findings. "Change" adds a note to each.

What the drawings of a finding and of one CVE show and the content does not have: the list of the EU, "Code in Exploit-DB" with a number, a source of Qualys, and the name of an attacker as long as no person has read its source (`docs/CONSOLE_NEXT.md` M14 and M15).

Leave a block out rather than showing it empty. Section 12 goes through the drawings of logs and attacks one by one.

**Changed in the drawings while the first pages moved** (26 December 2026), because the pages of version 1 can do more on a phone than the first drawings: a row of a list keeps the box that selects it, and a menu of a list opens over its whole width. The boxes of small forms are 24 px high.

## 11. The stop of everything

`docs/SCAN_CONTROL.md` 5.6 and 10.4. Drawn on 26 December 2026 with the parts that were there.

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| every page | any | `base.html` | `.to-stop`: the button "Stop" in the head for operators and admins at every width. In a small window it has the word alone, and the menu for the look gives way to it: "Appearance" is in the menu of the account |
| `stop-bar.html` | any | `base.html` | `.band-top.stopped`: the bar above every page for everybody, with who, when and why. The way to go on is for operators |
| `stop.html`, `stop-error.html` | `/stop` | `stop.html` | The field for the reason comes first and has the focus. What ends and what stays stand beside it |
| `stop-on.html` | `/stop` | `stop.html` | Go on, and what the stop has left over |

## 12. The drawings of logs and attacks beside the services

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
| `logs.html` | One line for an access check of 8 machines with "2 can be read again" | Each machine has a line of its own. A group by kind names the scans of its runs, and "Scan" groups them one by one |
| `logs-detection.html` | For a run in this group: the answer of **this** detection, why, and how long it took. How many runs there were in all, and the detections with nothing to look at | `RunLog.What` is about the whole run. The answers for each machine are on `/detections/{id}/runs` |
| `machine-*-log.html` | "by the second way" for the settings of the ssh server. "Debian 12" beside "System and release". "as before" at an answer that did not change | The commands below the line show both ways. The release is `RunLog.System`. Only a change has `was` |
| `why.html` | All installed packages that come from the source ("xz-utils and liblzma5"), and the file that the version was read from | The package that decided |
| `why.html`, `why-all.html` | When a finding that is closed was opened, and who accepted a risk | `FindingID` and `ExceptionID` lead to both |
| `why-unknown.html`, `search-cve.html` | "You are told when content with it arrives". A CVE can be watched that nobody knows, and the message comes when a machine here has it, or when something about attacks changes for a flaw that has a finding | Write "when a machine here has it" |
| `bundle.html` | A bundle without the log. The tick at "The log of this scan" | The log is always in it |
| `console-log.html` | Pages that took long. A search and "Only problems" | Requests that went well are left out on purpose. The page can filter the 2,000 lines itself: level `warn` and `error` are problems |
| `attack-data.html` | The column "What it says" | Words of the page, one for each `Feed` |
| `cve-*.html` | Who works on it, beside a machine. "For this CVE and CVE-2021-3156" at a link that stands for two flaws | `CVEMachine.Task` has the task, `Tasks.Get` its person. A link has one target, and two links with one address are two lines |
| `cve-*.html`, `finding-*.html` | "First seen here" in the time line | `CVEPage.FirstSeenAt` and `FirstSeenOn`. Put the day between those of `Timeline` |
| `start-security.html` | "What it gives" and "Where to look for traces" at the attacked flaws. The CVEs that somebody asked about before | `Attacks.Record` for each of the rows, three to five. `Need` says what an attacker needs, and nothing says what he gets |
| `start-management.html` | "Somebody with an account on the machine becomes its administrator" and "a part of every system" | The title of the flaw. Such a sentence needs a person who writes it |
| `own-reports.html` | The kind "Policy" | The kinds are report, ticket, hunt, playbook and advisory |

**Who sees what.** The drawings are those of an operator. A viewer gets no command, no path, no button for a bundle and no facts, and the reason of an answer says "a file" in the place of its name. All of that is decided in the service: show what comes.

## 13. Held against the drawings once more

On 26 December 2026 the running pages were looked at beside their drawings, with 3, 41 and 500 machines. What differs on purpose since then:

| Page | What is different | Why |
| --- | --- | --- |
| `findings*.html` | Below the facets stands a field for a text, and "Priority, owner, tag and more" opens the other filters that no drawing has. One of several groups shows four parts, five when there are no more, and "7 more updates with 196 findings" leads to all of them | With 500 machines the next group was a screen away |
| `finding-*.html` | "Read for this answer" has the whole width. The discussion stays in view from a height of 880 px | It names more lists than the drawing. In a lower window the field for a comment was cut |
| `start-programme.html` | A step of zero is not in the table of "Why the number moved" | It is no reason |
| `start-security.html` | "Attackers use CVE-..." in place of "Asked before" | No service keeps what somebody asked. These are the flaws of the panel above it |
| `start-management.html` | The key of the bars says "A setting prevents it" too | The bars can have that colour |
| `scan-done.html` | The words of the network library stand in the log of the machine alone. They are in the row when there is no log | The sentence beside them says the same |
| `wall.html` | A screen that shows no names of machines has two columns, and the line of 30 days stands below the numbers | "Do first" and "Last events" need names, and an empty column took the room of the board |
| `reports.html` | Below 1240 px the plans stand below the list | Its names had one word in each line |
| `detection-*-runs.html` | What the bar means is behind the question mark | It was longer than the answer |
| Links to sources | A known publisher has its name ("Debian tracker"), every other one its host | `siteOf` in `view.go` has the names. The title of a document, "OpenSSH release notes", is not in a detection |

A new name of a publisher goes into `publishers` in `view.go`. The key is the whole host without `www.`, so that a host which only looks like it keeps its own name.

## 14. Held against real machines

On 26 December 2026 the pages were worked through in a browser with the image, 18 real machines and the version data of that day (`lab/console_browser`). What the drawings did not foresee:

| Page | What is different | Why |
| --- | --- | --- |
| `start-management.html` | When a flaw is proven open to attack, the sentence begins with it, also when attackers use another one that nobody can judge yet. A team that has findings and none of the machines reads "3 flaws are proven open to attack, on machines of others" | The page began with what nobody knows, and "nothing is proven" stood beside three exposed findings |
| `start-security.html`, `wall.html` | "1 more not decided" beside the number of machines with a flaw that attackers use | A zero there said more than anybody knows |
| `wall.html` | Fewer than 100 machines are drawn larger from 1700 px on, and everything from 2500 px on. A new key can have the name of a screen whose key is over | The room is read from a chair |
| `start-audit.html` | "No rule" where a person has set the dates and the policy has none. "had no good scan of the last 8 days" | An empty cell looks like an error. The days are those of version 1 |
| `machine-*.html`, `machine-*-activity.html` | A scan says what it closed, opened and changed: "Checked, 59 findings closed, 26 changed" | "85 findings changed" hid the repair |
| `machines.html`, `access.html` | Machines that nobody scans count as paused in every number. The causes "Works again" and "Not scanned lately" stand on the page about access, and "version not read" and "not decided" are filters of the machines | They came with version 1 (`core.Trouble`) |
| `task-new.html`, `task-*.html` | The plan says how many findings the update closes on these machines, not only those that the task is about. A viewer reads that the commands are for contributors and operators | People choose the update by it |
| `cve-*.html` | A machine with two ranges for its release is "repaired" when it has the fix of one, and a machine without a statement for its release says so | The page of the machine said the same, and the two have to agree |
| The page of an evidence pack | Files beside the ZIP stand below its table | A pack can be asked for as Word too |
| `setup*.html` | The command for the token has `sudo` and the name of the script beside it, and a sentence says what a password may not be | They are the words that version 1 was tried with on a fresh server |
| `login-ended.html` | "That happens after 30 minutes without use, after 8 hours in any case, and when you or an admin end it" | Nobody can say here which of them it was |

## 15. The last repairs of version 1

On 26 December 2026 version 1 was joined once more. What it says stands in these pages now, and the drawings do not have it. `docs/CONSOLE_NEXT.md` lists each change of version 1 with its place here. `demo/open?size=41&gaps=1` opens the sample with most of it.

| Page | What is different | Why |
| --- | --- | --- |
| Every page | A band below the head says that the clock of the server is wrong, or was. The wall screen says it in its head, a report on its first page | Each age and each date rests on the clock |
| Every form that others can change too | Status 409 with a question at the field: "Somebody else has changed the owner since this page was opened, to "Data"" | The change of the first person was lost without a word |
| `content.html` | The panel "Files with a problem", and another text when the source has content for a newer version | A file that cannot be used hides flaws. A newer version is no fault of the network |
| `about.html` | The row "Clock", and "2 files have a problem" beside the content | As above |
| `machine-*.html` | A line about containers. The row "Containers" under what nobody knows. "Nobody knows how old the last scan is" after a clock that ran ahead | No scan looks into a container |
| `machines.html` | The filter "Containers". The group of the releases is called "Ended for everybody" | Several distributions go on with fixes for customers |
| `scan-done.html` | The panel "Containers on 2 machines, not checked". The mark and the words "Nothing open, checked in part" | A machine that could not be checked in full is no clean one, as on the board |
| `start-security.html` | Containers, programs with the old code and files of the content stand below "What was not checked" | As above |
| `finding-*.html`, `fixes*.html` | "Ubuntu has the fix in Ubuntu Pro only", a restart, a live patch and a newer version are ways of their own to a fix | An update alone does not help there |
| `activity.html` | A sentence counts the events whose time is still to come | They are in no period that ends today |
| `bundle.html` | The facts have no values of settings | Any of them can hold a password |

## 16. The blocks that came last

On 26 December 2026 the blocks followed that the drawings promise and that no service gave before. They use the parts that were there. Migration `0006_measured.sql` keeps what they need, and a row of before says "not measured" and never zero.

| Page | What is different | Why |
| --- | --- | --- |
| `fixes*.html` | The column "Restart" names the program that a scan saw, or "Machine" for a kernel. "Not known" is quiet | Only what ran at the last good scan is named. A library is used by programs that nobody asked about, and the page of the update says how to find them |
| `machine-*.html` | "3 programs that a detection asks for" in place of "33 services" | A scan reads the programs that the detections ask for, and not every service |
| `scan-done.html` | The key says "Exposed, used in attacks" and "Not checked, exposed before". Its numbers and those of the filter are the same | |
| `scan-machines.html` | Owner and tag are those of today | A scan keeps the name of a machine and not its owner |
| `detection-*-runs.html` | "New", "gone" and "another answer" in place of "failed" beside them | A detection that failed is in the list of the runs |
| `logs*.html` | A fifth way to group, "Scan". A scan has the name of its schedule, or of what somebody asked for | The number of a scan says nothing |
| `finding-*.html` | The file names what is not in it: the commands and paths for somebody who may not read them, a log that is not kept any more, and the content of files | A gap that nobody names looks like nothing |
| `start-management.html`, `start-programme.html` | "+5 since 26 November" at all four figures. For "late" it is the first day that was measured, which can be a later one | A due date can be moved, so the number of a past day cannot be worked out. It is written down on the day |
| `start-programme.html` | The column "Exposed, no task" counts for a team what its own page counts | |
| `start-audit.html` | The choice has the last 12 months and the quarters since the first machine. "How many were open to attack?" is a panel of its own: start, new, repaired, other, end. "Open and late now" is always today | "85 of 86 planned scans" is not there: a run that did not start is known of the last one alone |
| `start-security.html` | "Scans of the next three days" for those who may read the schedules | |
| `quality.html` | "Failed, without an answer, called wrong, or not read" is one table. The support bundle is at the log of a run | |
| `about.html` | The logs are one line. Their steps and their commands are in the same rows of the database | |
