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

Each of the 82 templates of today is named above. None is left without a place. The 13 addresses in italics do not exist in the route table yet: one CVE, five parts of a machine (findings, log, bundle, activity, why not), the logs, the runs of a detection, its quality, and four pages of the settings (the list, attack data, about, log of the console).

What the drawings promise and the services do not give yet:

1. Which team works on a task on a card of the board, and whether attack code for its flaw is public.
2. The layers of a machine: ports, services, settings and packages with the worst finding of each. The facts of the last scan have them, no service puts them together.
3. The end of support of a release, on the overview of a machine and as a filter.
4. The time that each machine took, on the page of a scan ("the slowest five").
5. "Send each owner the list" on the page of the access.
6. "Tell me when it grows" for a saved view.
7. The disk and the last backup on the page about the console.
8. The four answers about attacks. The lists and findings of today know whether the CISA list has a flaw, and nothing else. So they say "Used" or "Not on the CISA list", and not "Attack code is public" or "No sign of use". The four signs are ready (`attacks`), and the service comes with N11 of `docs/CONSOLE_NEXT.md`.

9. The threat brief as a type of report, with its rule for links to own reports: one with a stricter label than the report is left out.

Leave a block out rather than showing it empty.

**Changed in the drawings while the first pages moved** (26 December 2026), because the pages of version 1 can do more on a phone than the first drawings: a row of a list keeps the box that selects it, and a menu of a list opens over its whole width. The boxes of small forms are 24 px high.

## 11. The stop of everything

`docs/SCAN_CONTROL.md` 5.6 and 10.4. Drawn on 26 December 2026 with the parts that were there.

| Sample | Address | Template of today | |
| --- | --- | --- | --- |
| every page | any | `base.html` | `.to-stop`: the button "Stop" in the head for operators and admins at every width. In a small window it has the word alone, and the menu for the look gives way to it: "Appearance" is in the menu of the account |
| `stop-bar.html` | any | `base.html` | `.band-top.stopped`: the bar above every page for everybody, with who, when and why. The way to go on is for operators |
| `stop.html`, `stop-error.html` | `/stop` | `stop.html` | The field for the reason comes first and has the focus. What ends and what stays stand beside it |
| `stop-on.html` | `/stop` | `stop.html` | Go on, and what the stop has left over |
