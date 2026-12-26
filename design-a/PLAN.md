# From today's pages to the new console

Design A, approved by the owner on 26 December 2026. Every page that the console has today is in this list, with its new place, or with the reason why it goes. `src/plan_check.py` compares the list with the route table and names an address that is missing here.

- **Areas**: Dashboard, Machines, Vulnerabilities, Scans, Reports. Below them Settings, and your account behind your name. There is no sixth.
- **The search on top** finds machines, vulnerabilities, CVE numbers, programs, ports, reports and settings.
- An old address leads to the new one with a 301 for one release. Links in mails that were sent before go on working.
- The API under `/api/v1` keeps every address. It gets fields (`BUILD.md`, section 3) and loses none.
- "Sample" is the page in `site/` that shows it.

## 1. What a person did before, and where it is now

| Before | Now |
| --- | --- |
| Six views of the start | One dashboard: the sum, fix these first, trend, last scan, machines most at risk |
| Findings by update, team, machine, flaw, without a group | One list, one row for each thing to fix |
| Fixes | The same list. The fix stands on the page of the vulnerability |
| Tasks, board, "For me", requests | Status, person and due date on the vulnerability. "Assigned to: Me" in the filter |
| Exceptions | The status "Accept the risk" and "False alarm", with a reason and an end |
| "Why does this machine not have CVE X?" | The number in the search: every machine with its answer and the reason |
| "Check again" | "Scan again to check", the last step below the commands |
| Discovery, host keys, SSH keys, access | Settings: Discovery, Logins and keys |

## 2. Dashboard

| Address today | New place | Sample | What changes |
| --- | --- | --- | --- |
| `/{$}` | `/` | `index.html` | Without a machine `none.html`, while the first scan runs `firstscan.html`, when nothing can be fixed `first.html` |
| `/for-me`, `/for-me/read` | `/vulnerabilities?who=me` | `vulnerabilities.html?who=JH` | The news go by mail, switched on in the account. The number on the bell goes |
| `/activity`, `/activity/export`, `/activity/save-view` | History of the machine, Activity of the vulnerability, Settings, Audit log | `m-log-01-history.html`, `settings-audit.html` | One time line for each thing in the place of one for all. Export is in the audit log |

## 3. Machines

| Address today | New place | Sample | What changes |
| --- | --- | --- | --- |
| `/machines`, `/machines/export` | `/machines`, export: Reports, All data | `machines.html` | One list. The groups go, the filter has system and owner |
| `/machines/save-filter` | dropped | | See section 9 |
| `/machines/new`, `/machines/{id}/key`, `/machines/{id}/check` | `/machines/new` and its steps | `add.html`, `add-linux-access.html`, `add-linux-check.html` | One form, four steps, a choice of kind: Linux, Windows, network device, VMware |
| `/machines/import`, `/machines/import/template` | `/machines/import` | `add-list.html`, `add-list-check.html` | Behind "Add from a list" |
| `/machines/selection`, `/machines/change` | `/machines/change` | `machine-many.html` | Owner, login, tags, pause for the chosen ones |
| `/machines/{id}`, `/machines/{id}/findings` | `/machines/{id}` | `m-log-01.html` | The first tab is the list of what to fix on it |
| `/scans/{id}/machines/{n}/facts/file` | `/machines/{id}/software`, `/machines/{id}/services` | `m-log-01-software.html`, `m-log-01-services.html` | What is installed and what runs, with version, port, user and who can reach it. As a file: Reports, One machine, Excel |
| `/machines/{id}/scans`, `/machines/{id}/activity` | `/machines/{id}/history` | `m-log-01-history.html` | One time line: scans, what they found and closed, what changed on the machine |
| `/machines/{id}/edit`, `/machines/{id}/log-level` | `/machines/{id}/edit` | `m-web-01-edit.html` | The pencil beside "Scan now". How much is written down is one setting for all |
| `/machines/{id}/remove`, `/machines/{id}/delete` | `/machines/{id}/remove` | `m-app-02-remove.html` | |
| `/machines/{id}/access`, `/access`, `/access/check`, `/access/acknowledge`, `/access/ask` | Settings, Logins and keys: "Login refused" | `settings-logins.html`, `add-linux-refused.html` | "Fix" leads to the step of adding that failed. What a scan could not read stands at the vulnerability that needs it, with the command |
| `/machines/{id}/host-key`, `/machines/{id}/host-key/fetch`, `/host-keys`, `/host-keys/approve`, `/host-keys/compare`, `/host-keys/{id}/approve`, `/host-keys/{id}/approve-changed`, `/host-keys/{id}/compare`, `/host-keys/{id}/reject` | Third step of adding. Later Settings, Logins and keys: "Host keys to confirm" | `add-linux-key.html`, `add-linux-key-differs.html`, `settings-host-key.html` | |
| `/credentials`, `/credentials/new`, `/credentials/generate`, `/credentials/import`, `/credentials/{id}`, `/credentials/{id}/delete` | Settings, Logins and keys | `settings-logins.html`, `settings-login.html`, `settings-login-new.html` | One list for every kind of login |
| `/discovery`, `/discovery/{id}`, `/discovery/{id}/add`, `/discovery/{id}/cancel` | Settings, Discovery | `settings-discovery.html`, `settings-network.html` | |
| `/owners` | Field "Owner" of the machine | `m-web-01-edit.html`, `machine-many.html` | |

## 4. Vulnerabilities

| Address today | New place | Sample | What changes |
| --- | --- | --- | --- |
| `/findings`, `/fixes` | `/vulnerabilities` | `vulnerabilities.html` | One row for each thing to fix. What waits for its maker is one line that opens |
| `/findings/{id}`, `/fixes/{key}`, `/findings/{id}/check`, `/findings/check` | `/vulnerabilities/{key}` | `v-openssh-signal-handler.html`, `v-linux-kernel.html` | The fix in steps, then "Does it apply here?" with what was read on each machine, then the CVEs |
| `/findings/export`, `/fixes/export`, `/fixes/{key}/export`, `/exceptions/export`, `/detections/export`, `/scans/export`, `/cve/{id}/export` | Reports, All data | `reports.html` | One place that makes files |
| `/findings/closed` | Status "Fixed" in the filter. Reports, Proof of fixes | `vulnerabilities.html?st=Fixed` | |
| `/findings/selection`, `/findings/change` | dropped in the list | | See section 9 |
| `/findings/save-filter`, `/fixes/save-filter`, `/filters`, `/filters/pins`, `/filters/{id}/delete` | dropped | | See section 9 |
| `/exceptions`, `/exceptions/{id}`, `/exceptions/new`, `/exceptions/extend`, `/exceptions/revoke` | Status on the page. The list: status "Accepted" or "False alarm" in the filter | `v-linux-kernel-accept.html`, `vulnerabilities.html?st=Accepted` | To extend: set a new end. To take back: status "Open" |
| `/requests`, `/requests/{id}` | A box above the status, for those who may decide | `v-linux-kernel-asked.html` | |
| `/tasks`, `/tasks/{id}`, `/tasks/new`, `/tasks/{id}/check`, `/tasks/{id}/machines`, `/tasks/calendar` | Status, person, due date and comments on `/vulnerabilities/{key}` | `v-linux-kernel.html` | A thing to fix is the task. The list of one person as a file: Reports, Work list |
| `/comments`, `/comments/{id}`, `/comments/{id}/remove` | Activity on `/vulnerabilities/{key}` | `v-openssh-signal-handler.html` | A comment can be written and taken away by its writer. No page of its own |
| `/watches` | dropped | | Who has the vulnerability gets the mail |
| `/cve`, `/cve/{id}` | `/cve/{id}`, through the search | `cve-2024-6387.html`, `cve-2021-44228.html`, `cve-no-data.html` | Every machine: has it, not known, does not have it, each with its reason |
| `/cve/{id}/brief` | Reports, One CVE | | A type of report that starts from the page of the CVE |

## 5. Scans

| Address today | New place | Sample | What changes |
| --- | --- | --- | --- |
| `/scans` | `/scans` | `scans.html` | What runs is on top. Planned and done scans are one list |
| `/scans/new`, `/schedules/new` | `/scans/new` | `scan-new.html` | One form: now, later, repeat. With a script it opens beside the list |
| `/scans/{id}`, `/scans/{id}/cancel`, `/scans/{id}/report` | `/scans/{id}` | `scan-running.html`, `scan-last.html` | |
| `/schedules`, `/schedules/{id}`, `/schedules/{id}/delete`, `/schedules/{id}/run` | `/scans/plans/{id}` | `scan-plan.html` | The same form with "Pause" and "Delete". "Run now" is "New scan" |
| `/logs`, `/logs/{id}`, `/scans/{id}/machines/{n}/log/file` | `/scans/{id}/machines/{n}/log`. All of them: Settings, Logs | `log.html`, `log-refused.html`, `settings-logs.html` | Five groups become one list with a filter |
| `/scans/{id}/machines/{n}/bundle/file` | "Save for support" in the log | `log-support.html` | |
| `/stop`, `/stop/lift` | "Stop all scans" on Scans while one runs, and in the search. The band on every page while the stop holds | `stop.html`, `scans-stopped.html` | The button leaves the head of every page. "Scans 62%" in the navigation leads there from everywhere |

## 6. Reports

| Address today | New place | Sample | What changes |
| --- | --- | --- | --- |
| `/reports`, `/reports/new`, `/reports/builder`, `/reports/draft`, `/reports/{id}`, `/reports/{id}/files/{format}` | `/reports` | `reports.html` | Five types, their contents, brand and file type beside the pages as they come out |
| `/reports/plans`, `/reports/plans/{id}`, `/reports/plans/{id}/delete`, `/reports/plans/{id}/run` | `/reports/plans/{id}` | `report-plan.html` | "Send it regularly" |
| `/reports/templates`, `/reports/templates/new`, `/reports/templates/{id}`, `/reports/templates/{id}/delete` | "Keep as template" on `/reports` | `reports.html` | A template stands behind the five types as one more card |
| `/reports/basket`, `/reports/selection` | dropped | | See section 9 |
| `/reports/brands`, `/reports/brands/new`, `/reports/brands/{id}`, `/reports/brands/{id}/delete`, `/reports/brands/logo/{id}` | Settings, Report brands | `settings-reports.html`, `settings-brand.html` | |

## 7. Settings and account

| Address today | New place | Sample | What changes |
| --- | --- | --- | --- |
| `/settings` | `/settings` | `settings.html` | Twelve entries, no groups. On a phone the list is a page of its own |
| `/settings/content`, `/settings/content/pull`, `/settings/attacks`, `/attacks/changes` | Settings, Detection content | `settings-content.html` | The lists about attacks are among the sources |
| `/own-reports`, `/own-reports/new`, `/own-reports/import`, `/own-reports/selection`, `/own-reports/{id}`, `/own-reports/{id}/delete` | Settings, Detection content: "Links to own reports" | `settings-content.html`, `settings-link.html` | They show on the vulnerability under "Threat reports" |
| `/detections`, `/detections/{id}`, `/detections/{id}/runs`, `/detections/quality` | Settings, Detection content, Checks | `settings-checks.html`, `settings-check.html` | False alarms and "not read" are columns of the list |
| `/review`, `/review/{id}`, `/review/{id}/evaluate` | The same list with the filter "Waits for a review" | `settings-checks.html` | The decision stands on the page of the check, for the role that may decide |
| `/settings/users`, `/settings/users/new`, `/settings/users/{id}`, `/settings/users/{id}/delete`, `/settings/users/{id}/reset-password`, `/settings/users/{id}/reset-totp`, `/settings/users/{id}/sessions` | Settings, Users and teams | `settings-users.html`, `settings-person.html`, `settings-person-new.html` | |
| `/settings/teams`, `/settings/teams/new`, `/settings/teams/{id}`, `/settings/teams/{id}/delete` | Settings, Users and teams | `settings-team.html` | |
| `/settings/due-dates` | Settings, Due dates | `settings-due.html` | |
| `/settings/notifications`, `/settings/notifications/new`, `/settings/notifications/{id}`, `/settings/notifications/{id}/delete`, `/settings/notifications/{id}/resend`, `/settings/notifications/{id}/test` | Settings, Notifications | `settings-notify.html`, `settings-target.html` | |
| `/settings/reports` | Settings, Report brands | `settings-reports.html` | |
| `/settings/tokens`, `/settings/tokens/{id}/revoke` | Settings, API and screens | `settings-api.html`, `settings-token.html`, `settings-token-made.html` | |
| `/settings/walls`, `/settings/walls/{id}/revoke`, `/wall`, `/wall/data`, `/wall/open` | Settings, API and screens. The screen keeps `/wall` | `settings-screen.html`, `wall.html` | |
| `/settings/appearance`, `/settings/appearance/colour/{file}`, `/appearance/{file}` | Settings, Appearance: for everybody | `settings-look.html` | |
| `/settings/log` | Settings, Logs, filter "The console" | `settings-logs.html` | |
| `/settings/audit`, `/settings/audit/export` | Settings, Audit log | `settings-audit.html` | |
| `/settings/about` | Settings, About | `settings-about.html` | Clock, disk and backup are lines there |
| `/account`, `/account/appearance`, `/account/password`, `/account/sessions/end` | `/account`, behind your name | `account.html`, `account-password.html`, `account-name.html` | |
| `/account/totp`, `/account/totp/confirm`, `/account/totp/disable`, `/account/totp/codes-file`, `/account/totp/recovery-codes` | `/account/totp` | `setup-code.html`, `setup-recovery.html` | |

## 8. Before the login, errors, the rest

| Address today | New place | Sample |
| --- | --- | --- |
| `/login`, `/login/code`, `/logout` | the same | `login.html`, `login-wrong.html`, `login-wait.html`, `login-ended.html`, `login-code.html`, `login-recovery.html` |
| `/setup` | the same | `setup.html`, `setup-error.html` |
| `/reauth` | the same | `password-again.html` |
| `/search` | `/search`, and `/search/suggest` for the list below the field | `search.html` |
| any address with an error | the same | `error-404.html`, `error-403.html`, `error-500.html`, `error-busy.html`, `error-conflict.html`, `error-down.html` |
| `/static/{path...}`, `/healthz` | the same | |

## 9. Left out on purpose

| What goes | Why |
| --- | --- |
| Groups by update, team, machine, flaw and kind of finding | Too many categories. A filter answers the same questions |
| The page "Fixes" beside "Findings" | It was the same thing twice |
| Views of the start for five roles, blocks that a person chooses | One dashboard that everybody understands. A report has the numbers for the management |
| Tasks as things of their own, the board, cards | A second place for the same work. Nobody knew where the status was set |
| Changing many vulnerabilities at once | One row is one thing to fix already. The nightly scan closes what is gone. If the owner misses it, the boxes of the list of machines can stand here too |
| Saved filters, pins, choice of columns | The address of a page holds its filter, and the browser can keep it |
| The report basket | Machines and contents are chosen on the page of the reports |
| Watching a CVE or a vulnerability | Notifications do it for everybody. "Tell me when there is" stays where a number has no data yet |
| Notes about what a number does not mean | What was not read is said in the place where it matters, with the command that repairs it |
| The words exposed, potential, by version, unknown | Four answers: Yes, Protected, Not in use, Not checked |
| "This data is for tests" on every page | One line in Settings, Detection content: "Approved by: Nobody yet". The last page of a report says it too |

What nobody loses: a service or a field behind a page that goes is not deleted. The API still has it, so a later wish costs one page and not a new engine.
