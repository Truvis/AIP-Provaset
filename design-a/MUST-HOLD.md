# What the pages of design A have to get right

From the two attackers of 26 December (truth 1 to 24, doors 1) and from the work on this tree. The numbers below are right in the services and the API now. What was wrong beside them were sentences and pictures of the old pages, which nobody has repaired. One line each: what the page has to hold, and how to test it.

Names: `answer`, `figures`, `install`, `attacks`, `board`, `decisions`, `on_time`, `movement`, `tasks` are blocks of `GET /api/v1/start` (`core.AnswerBlock`, `core.FiguresBlock` and so on, in internal/console/core/start.go). `state` is `core.DataState`, which every page has.

## Three rules that are behind most of the findings

- **Three numbers, three words.** `findings` counts a flaw on each machine, `flaws` different flaws, `machines` each machine once. Every `Extent` has all three. Test: 2 flaws on 6 machines are never "six flaws".
- **Nobody reads zero or "all" when nobody looked.** "All machines were checked" needs at least one machine, `not_checked` 0 and `paused` 0. `state.paused` is new. Test: pause one machine, then no page says "all" or "every".
- **A list that is cut says so.** Write the total of the service and never `len(rows)`. Test: 14 updates and 8 rows.

## Findings of the attackers

| No. | What the page has to hold | How to test it |
| --- | --- | --- |
| 1 | "Nothing is proven open to attack" only when `proven.findings` is 0. With an attacked flaw by version and another one proven, both are said (`proven_others`), and the proven machines are red in the picture | One machine with CVE-1 (by version, used in attacks) and CVE-2 (exposed). The page has "proven" with the number of CVE-2 and has no "nothing is proven" |
| 2 | The page of a CVE names paused machines: `have_paused`, `paused`, and for each the day of its last scan (`reason`). "No machine has it" needs `have` 0 and `unknown` 0 | Pause every machine that has the flaw. The page still names them |
| 2 | The search says "2 of 493 machines", with the paused ones in both numbers (`machines` of the CVE page), not `state.machines`, which has none of them | Flaw on two paused machines of three: no "2 of 1" |
| 3 | Every list, group and board that has paused machines says so: `paused` in `figures`, `board`, `board.groups`, `install`, the groups of findings and the wall. The time of the last scan is `figures.last_read_at` and never `state.last_scan_at` on a page with a filter | An owner whose machines are all paused, and a scan of somebody else just now |
| 4 | When `attacks_missing` is set, every number about attacks is "not known" and no zero, no dash and no green mark: on the dashboard, in the list, on the wall. The words are `core.AttacksMissingText`. "No update closes a flaw that attackers use" is not said then. `used_machines_then.known` is false | Content without `attacks/`, `signals` and `intel/` |
| 5 | Who takes care of an update: `care` of a row of `GET /fixes` and of `GET /fixes/{key}`, and the same fields in `install.rows`. Write "Back office, 2 of 48 machines" while `machines_in_task` is below `machines`. "Everybody has somebody" needs `install.used_without_task` 0. Never look up a task by the key of the update alone, as the old list of fixes does | A task for two machines of team A, then the page of team B: nobody has it there |
| 6 | The button "I installed it" only with `whole_task`. Otherwise the name of the team that has a task, and a way to make an own one | The task of 5, page of team B: no form that leads to `/tasks/{id}` |
| 7 | An update stays in the list until `machines_waiting` reaches `machines` | Six machines, one reported as installed: the row is there with five |
| 8 | `answer.case` `not_current`: nobody knows what is open now. `install` without a row says "nothing to install" only when `machines` is above `not_checked`, else "nobody has looked" | One machine, last scan 12 days ago |
| 9 | Words of the numbers: see the first rule. `overdue.flaws` for "flaws are late", `overdue.findings` for findings. The chart counts findings | 6 findings that are 2 flaws |
| 10 | Dates kept: `on_time.sum.met` of `met + missed + passed`, and `share`. "None is late" only when `sum.late` is 0, not `exposed.late` | One closed in time, three open and over their date: 25% |
| 11 | "14 updates, 13 are late": `install.total`, `late_total`, `used_total`, `used_without_task`. Below the rows a link "6 more" | 14 updates, 8 rows |
| 12 | News and messages: the kind `ended` of the inbox is "ended without a proof". Only `done` is "proven by a scan" | Delete one of two machines of a task, repair the other one |
| 13 | What gets no fixes any more is `ended`, in words of its own ("no security fixes any more"), not "one open flaw is proven open to attack". The figure "proven" is `proven.findings`. `exposed.now` has `ended` in it, and its comparison with 30 days ago does too, so the two do not stand together. Such a row is no "Web server": its name is the system or the program. There is no "no list about attacks" on it | A Debian 10 machine without a proven flaw |
| 14 | "All checked" below a group needs `undecided`, `uncovered`, `not_checked` and `paused` 0. `uncovered` is "checked in part" | A Rocky 9.3 without version data, a web address without a version |
| 15 | A setting has three answers: in place, not in place, not known (`chain`, `SettingFix.on_disk`). On a mounted disk `LoginGraceTime 0` is "not known", with the file as its source and not `sshd -T`. This is the "Not checked" of "Does it apply here?" | A mounted disk with `LoginGraceTime 0` |
| 16 | Repaired in the reports. On a page: "repair the access" only for a login, a network or a host key that failed (`not_checked_why` of the board), "start a scan" for the others | 89 machines without a scan for 9 days |
| 17 | A group without exposed machines but with paused ones (`paused`) does not say "on machines of others" | Pause every machine of one owner with proven findings |
| 18 | Risks that end: `decisions.ending_risks` and `ending_false_alarms`, never the length of `ending`, which is cut at eight | Nine false alarms that end in 5 days and a risk that ends in 16 |
| 19 | Dates of an attacked flaw come from `due_at` of the row, which is the earliest of all its findings | 48 findings, the first with an older date |
| 20 | "Checked today" is `board.read_today`. The others are "checked in the last 8 days". "Could not be read" only for machines whose scan failed (`not_checked_why`), else "were not checked" | 3 machines scanned today, 300 yesterday |
| 21 | One step of the chart has one cause: `movement` has the kind `proven` ("known before, proven now"). A version of the content has `proven` beside `opened`, so "no new finding" alone is not the whole story | Content that brings a detection for a flaw that was known by version |
| 22 | A day on which nobody had looked has no number: `movement.from` is the first day with a scan, and a chart begins there | The first machine was added today |
| 23 | In a picture of all machines each one stands once: `used_not_checked` and `exposed_not_checked` say which are in two groups. Page and report show the same four numbers | 103 machines with an attacked flaw, 35 of them not checked: 11, 92, 239, 153 |
| 24.1 | A mounted disk or a web address that nobody has scanned is "never scanned" (`TroubleOf`). No word about a key, no "Finish adding it" | Add a mounted disk, do not scan it |
| 24.2 | On a page with a filter the number of tasks is `tasks.counts` of that page, not of all | An owner without a task |
| 24.3 | An accepted finding has no date, nowhere | Accept a late finding, open the page of its CVE |
| 24.4 | Days left are days of the calendar: today to tomorrow is 1 | 26 December, 18:00, to 11 January: 16 |
| 24.7 | The page of closed findings says how many were closed and how many are open again (`fixed` and `reopened` of `GET /trend`) | Close three, let one come back |
| 24.8 | `answer.case` `clean` is green and says "all were checked", also for one owner whose machines are fine while others are old | Two owners, one with an old scan |
| 24.9 | `figures.no_dates`: "No due dates are set" in place of "0 late" | A console without a policy |
| Doors 1 | The page of a log shows what the service gives. It reads no file name from another place, and the search field of a reviewer finds no path | Sign in as a reviewer, search for `/etc/ssh` in the log of a scan |

## What else the new pages have to know

- `answer.case` `no_machine` also comes when all machines are paused (`paused` above 0): "the scans of all machines are paused", not "add the first machine".
- Without JavaScript a form of a task carries `seen` digests (`taskForm(t).Seen()`). Keep that, or two people overwrite each other.
- The list of CVEs on a page of an update, and "Does it apply here?", read the finding of each machine. A flaw of a program outside of packages, of Windows or of a device has no package row: `core.FixSystem` and `Finding.Package` can be empty.
- The old pages link to `/findings?kev=true`. With missing lists this filter is empty and means "not known".

## Old tests and what they hold

None was deleted. Two expectations moved to the new words of the same page: `TestMachineList` (internal/console/web/machines_test.go) and `oneAndManyMachines` (internal/console/routes_machines_test.go) say "checked in the last 8 days, N of them today". These tests hold the words of old pages and can go with them. What they protect has to be held by a test of the new page:

| Test | What it protects |
| --- | --- |
| `TestStartLead`, `TestStartManagement`, `TestStartProgramme`, `TestGroupSays` (web/start_test.go) | The first sentence for each `answer.case`, findings called findings, paused machines named, the table of 1, 3, 8, 9, 10, 17 above |
| `TestMachineList` (web/machines_test.go) | 20 |
| `TestCVEPage` and its neighbours (web/cve_test.go) | 2 |
| `TestEveryRoute` with its parts routes_*_test.go (internal/console) | Every route of the API answers as docs/openapi.yaml says, for every role. The steps that send forms need the new forms. Keep the calls to `/api/` as they are |
| `TestWalk` (internal/console/walk_test.go) | No link of any page leads to an error, for every role. Keep it, it reads the new pages too |
| `TestOpenAPI` (web/openapi_test.go) | `go test ./internal/console/web -run TestOpenAPI -update` writes docs/openapi.yaml after a change of a field |
