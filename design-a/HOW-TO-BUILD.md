# How to build a page of design A

For the four who build after the frame: **Machines** (with adding a machine), **Scans** (with plans, logs, the stop), **Reports** (with brands), **Settings** (with account, sign-in, first start). Read RULES.md, then DECISIONS.md, PLAN.md, BUILD.md and MUST-HOLD.md in /home/user/provaset-handover/design-a. This file says where things are in the tree and what to copy. `W` is internal/console/web.

## 1. Begin

Each of you has a tree and a branch of your own: `/home/user/provaset-a-machines` (a-machines), `/home/user/provaset-a-settings` (a-settings), and later a-scans and a-reports. Stay in yours.

Then look at the whole thing once, with your own port and your own binary:

```
go build -o $YOURS/demo ./internal/tools/consoledemo && $YOURS/demo -port 8161 &
http://localhost:8161/demo/open?size=41&as=j.hale&next=/vulnerabilities
```

| `size` | What it is |
| --- | --- |
| `none`, `setup` | No machine yet, and a console that nobody has claimed |
| `1`, `1w` | One Debian 13 server with 1,178 CVEs in its kernel, and the same after the update: nothing can be fixed |
| `3`, `41`, `500` | The sample estate in three sizes |

`as`: m.okafor (admin), j.hale (operator), t.nakamura (contributor), l.costa (viewer), audit-2026 (auditor), r.lindqvist (reviewer). More: `hostile=1` (hostile text in every name: always look at it), `stale=1`, `stopped=1`, `gaps=1`, `pace=1h` or `pace=1ms` (how long a machine is scanned), `theme=dark`.

## 2. What belongs to whom

Your files are yours alone. Everything else is shared: see section 6.

| | Machines | Scans | Reports | Settings |
| --- | --- | --- | --- | --- |
| Routes, old addresses | `W/routes_machines.go` | `W/routes_scans.go` | `W/routes_reports.go` | `W/routes_settings.go`, `_account`, `_look`, `_wall` |
| New Go files | `W/machines_*.go` | `W/scans_*.go` | `W/reports_*.go` | `W/settings_*.go`, `W/gate_*.go` |
| New templates | `W/templates/areas/machines/` | `.../scans/` | `.../reports/` | `.../settings/` |
| New Go tests | `W/machines_*_test.go` | `W/scans_*_test.go` | `W/reports_*_test.go` | `W/settings_*_test.go`, `W/gate_*_test.go` |
| Old pages that go | `pages_machine*.go`, `machine_parts.go`, `pages_import.go` | `pages_scan*.go`, `pages_schedules.go`, `pages_stop.go`, `pages_log.go`, `pages_logs.go`, `pages_bundle.go`, `pages_console_log.go` | `pages_report*.go` but `pages_report_settings.go` | the other `pages_*.go` |
| Old templates | `templates/pages/machines/` | `.../scans/` | `.../reports/` | `.../settings/` |
| Old tests | `machines_test.go` | `scans_test.go`, `logs_test.go`, `pages_stop_test.go` | `reports_test.go` | `settings_test.go`, `access_test.go`, `gate_test.go`, `detections_test.go`, `attacks_test.go` |
| Style of the design | `45_machine.css` | `50_scans.css` | `60_reports.css` | `70_settings.css`, `80_gate.css` |
| Own style and script | `46_machine_added.css`, `script/45_machine.js` | `51_...`, `script/50_scans.js` | `61_...`, `script/60_reports.js` | `71_...`, `script/70_settings.js` |
| In the browser | `lab/console_ui/pages/machines.js`, `behave/machines.js` | `scans.js` | `reports.js` | `settings.js` |
| With real services | `internal/console/routes_machines_test.go` | `routes_scans_test.go`, `routes_logs_test.go` | `routes_reports_test.go` | `routes_settings_test.go`, `routes_access_test.go` |

Two borders: the brands (`/settings/reports/brands`) belong to Reports, because their code is that of the templates. "Add a machine" has keys and host keys in it: Machines builds the steps, and calls the same services as Settings, which builds the lists of keys and host keys.

## 3. A page from the route to the test

Vulnerabilities is the example. Copy from it: `vulns_list.go` and `vulnerabilities.html` for a list, `vulns_page.go` for one thing, `vulns_save.go` for its forms, `home.go` for a page of blocks, `vulns_cve.go` for a table in groups.

1. **Route.** The new addresses are in your `routes_*.go` already, with a handler of the old page. Change the handler. Keep `Access`. A form may post to a better address: then the old POST goes, and nobody outside notices.
2. **Handler.** `func (s *Server) machineList(w http.ResponseWriter, r *Request) error`. Read the services with `r.Context()` and `r.Principal`, fill a struct of your own whose fields are ready words, numbers and addresses, and end with `s.Render(w, r, http.StatusOK, "<template>", "Title", page)`. An error goes up with `return err`: the error page is there.
3. **Template.** `{{define "content"}}` in `templates/areas/<area>/<name>.html`. No name twice, also not with another area. As soon as a page has its template in `areas/` it gets the new style and script, and the old ones are gone from it. Take the markup of the drawing (`design-a/site/<page>.html`) and put the parts in.
4. **Forms.** `FormOf(r)`, `form.Field(Field{...})`, `{{template "refused" .Form}}`, `{{template "seen" .Form}}` and `form.Stored`/`form.Rebase` when two people can change the same. `s.Done(w, r, path, Flash{Lead: "Saved"})` after a success. Every form works without a script. See `vulnSave`.
5. **Old address.** What leads nowhere any more goes into `<area>Moved()` with `To` or `Find`. `TestNoAddressIsLost` and `TestMovedAddresses` hold it. `go test ./internal/console/web -run TestRouteTable -update` writes `testdata/routes/<area>.txt`: read the difference.
6. **Take away** the old handler, its template, and what only they called. `go vet` and `staticcheck`-like care: `old_helpers.go` only gets smaller. Whoever builds the last old page deletes `static/old`, `static/old-script`, `templates/partials`, `old_helpers.go` and the second half of `static.go`.
7. **Settings**: an entry that is one page in the design and several today has `parts` in `frame.go`, shown as tabs above old content. They fall away by themselves when the page is built. Then take the `parts` out.

## 4. The parts

`templates/parts/parts.html` has them, `parts_design.go` and `forms.go` the Go. See all of them in every state:

```
PROVASET_PARTS=/tmp/parts go test ./internal/console/web -run TestPartsPage && python3 -m http.server -d /tmp/parts 8098
```

| For | Template | Go |
| --- | --- | --- |
| Severity, the five numbers | `sev`, `scale` (in a row), `mid` (head of a machine), `five` (dashboard) | `model.Level`, `newScale(core.SeverityCounts, href)` |
| Does it apply, used in attacks | `answer`, `answer-lg`, `attacked`, `attacked-since` | `core.Answer` |
| State, person | `pill`, `pill-on`, `who` | a text, `Who` |
| List | `filters`, `foot`, `nothing` | `listQuery` with `with`, `toggle`, `page`, `sevChips`, `group`, `tokens`, `pageOf`; `Filters`, `PageOf` |
| Facts, command, result | `facts`, `cmd`, `result` | `[]Pair`, `newCommand`, `Result` |
| Form | `fld`, `refused`, `seen` | `Form`, `Field` |
| Conditions, bar of answers | `conditions`, `split` | `newConditions`, `newSplit` |
| Nothing there yet, not read, first scan | `start`, `fail`, `first-scan` | `Empty`, `FirstScan`, `(s *Server).firstDays` |
| Chart | `plot` | `newPlot` |

Steps are `<ol class="todo">`, what is rarely needed is `<details class="more">`, a box at the side on a wide window is `<dialog class="drawer">` with `data-open`, and the same form is a page without a script. Dates: `day`, `dueDay`, `dueWord`, `atTime`, `dayTime`. Text from a machine or from content goes through `core.Visible`, a link through `core.SafeLink`.

What the service for vulnerabilities gives you: `Services.Vulnerabilities.OnMachines(ctx, p, ids)` has the five numbers, what waits and what attackers use for each machine, counted as everywhere else. `List` with `VulnFilter{Machine: id}` is the first tab of a machine. Never count findings for a number that a person compares with the dashboard.

## 5. Test your own things

```
go test ./internal/console/web -run 'TestMachine'                     yours, seconds
go test ./internal/console/web -run 'TestRouteTable|TestNoAddress|TestMoved|TestEveryPlace|TestTemplates|TestSourcesKeep|TestPartsPage'
go test ./internal/console -run 'TestEveryRoute$|TestWalk'            the real program with real services: two minutes
node lab/console_ui/check.js --base http://localhost:8161 --area machines --widths 1440,390
node lab/console_ui/check.js --base http://localhost:8161 --area machines               all seven widths, light and dark, axe
node lab/console_ui/behave.js machines --base=http://localhost:8161
```

`PROVASET_AXE=/tmp/claude-0/s/972188543131/scratchpad/design-a-work/axe/package/axe.min.js NODE_PATH=$(npm root -g)` for the two scripts. Take `old: true` away from your page in `pages/<area>.js` when it is built: from then on cut text counts.

- Begin each area with `walk(t, pages, area)`: every link of it, in seven estates. Then one test for each promise, with `visit`, `get`, `post`, `has`, `hasNot`, `checkPage`.
- **Run `TestEveryRoute` early.** The sample runs the same services on a store in memory. Four queries of the real store were wrong, and every test with the sample was green.
- Measure with `PROVASET_TIMING_DIR`, see `internal/console/many_linux_test.go`: a page has 300 ms with 500 machines. Add your pages to its list.
- Look at your pictures beside those of the drawing. `tools/shot.js` and `tools/side.js` in this folder make both: `node tools/shot.js 8161 41 j.hale out name=/address@1440@dark`.
- `node lab/console_browser/run.js` (real machines, Docker) still walks through the old pages. Repair the steps of your area when it is built: `steps_machine.js`, `steps_logs.js`, `steps_reports.js`, `steps_settings.js`. The steps about findings and tasks follow at the end.
- The full suite of `web` takes four to eight minutes. Run it in the background, once at the end of a step.

## 6. Shared: add, do not change

| File | Rule |
| --- | --- |
| `static/console/00` to `20`, `90_small.css` | The design. What is missing goes into the style of your area. `90_small.css` stays the last one |
| `templates/frame/`, `frame.go`, `render.go`, `static.go`, `routes_moved.go` | The frame. Only the entry of your own page in `settings`, and its `parts` |
| `templates/parts/parts.html`, `parts_design.go`, `words_design.go` | Needed by two areas: add it here, in one commit of its own, with a line in `testdata/parts/page.html`. Needed by one: keep it in your area |
| `core/applies.go` | The one place that says whether something applies. Nobody makes an answer anywhere else |
| `visitor_test.go`, `internal/tools/webform` | Add a helper, change none |
| `internal/console/demo/` | A file of your own for more sample data. The numbers of `41` and `500` are in many tests |
| `internal/console/store/` | A query of yours goes into a file of yours. 0007 is taken, 0011 by the branch in-use: ask before you take a number. No page may read all findings: see the head of `store/vulnerabilities.go` |

Merges go in the order Machines, Scans, Settings, Reports. `git merge simple` into your branch before you hand over.

## 7. What a page has to hold

Your lines of MUST-HOLD.md. Each needs a test.

| | Lines |
| --- | --- |
| Machines | The three rules. 3 (paused machines are named), 14 (a group is "all checked" only without undecided, uncovered, not checked and paused ones), 17, 20 (words of "checked today"), 24.1 (a mounted disk has no key to approve). Also: `VersionState.Blind()` is as bad as a failed scan, and containers on a machine were not scanned |
| Scans | 20, 21 (one cause for each step), 22, Doors 1 (a log shows what the service gives, a reviewer finds no path). Also: a stop that could not be stored says so, and a failed scan closes nothing |
| Reports | 4, 10, 16, 18, 23 (page and report show the same numbers), 24.7 (fixed and open again). A list that is cut names its total |
| Settings | 12 (words of messages), 24.9 (no due dates is not "0 late"). `/settings` used to say that a destination does not accept messages since when: put it on Notifications and a mark at its entry |

Section 9 has what is held already, and what the tests of pages that are gone protected. The old tests themselves are in `oldtests/` of this folder, the old Go of these pages in `oldpages/`.

## 8. Words

BUILD.md section 9. Two more from this work: say "Not checked" for what nobody knows, never a longer excuse, and no sentence about what a number does not mean. A dash as a pause, a name of another product, "PCI", "compliant" and "certified" stop the tests.

## 9. What is held, and where

Lines of MUST-HOLD.md that the built pages hold. `W` tests are in internal/console/web, `C` in internal/console with the real services.

| Line | Test |
| --- | --- |
| Three numbers, three words | `TestVulnerabilityList`, `TestWordsOfVulnerabilities` (W) |
| Nobody reads zero or "all" | `TestFirstDays` (W), `TestPausedMachinesAreCounted`, `TestWebServerThatHidesItsVersion`, `TestPackagesThatCannotBeRead` (C) |
| A list that is cut says so | `TestVulnerabilityList`, `TestDashboard` (W) |
| 1, 15 | `TestAppliesOnThePage` (W), `TestJudge` (core), `TestAnswersAgree` (demo): an answer comes from what was read, and "not read" is no "yes" |
| 2, 24.3 | `TestCVEPage`, `TestVulnerabilityWorkOnThePage` (W) |
| 3 | `TestCVEPage` (W), `TestPausedMachinesAreCounted` (C) |
| 4 | `TestListsAboutAttacksAreMissing` (W) |
| 5 | `TestCareOfAPart` (W) |
| 6, 7 | `TestAfterTheUpdate` (W): there is no "I installed it", only a scan, and a row stays until every machine is done |
| 8, 20 | `TestScansThatAreTooOld` (C) |
| 11, 19, 23 | `TestDashboard` (W), `TestVulnerabilitiesAgainstTheRule` (store) |
| 13 | `TestTitleOfEachKind` (core) |
| 14, 24.8 | `TestFirstDays` (W), `TestWebServerThatHidesItsVersion` (C) |
| 16 | `TestWayOutOfATrouble` (W) |
| 21, 22 | `TestTrend` (W): the picture has one number for a day and no cause. The cause of a step (`movement`) belongs to Reports |
| 24.4 | `TestWordsOfVulnerabilities` (W) |
| 9, 10, 12, 17, 18, 24.1, 24.2, 24.7, 24.9, Doors 1 | No page of mine shows these numbers. See section 7 |

What tests of pages that are gone protected, and nothing holds on a page today:

| Was | Protected | Who |
| --- | --- | --- |
| `TestStaticIsTheDesign`, `TestPartsAreTheDesign` | The style is the design, byte for byte. The style sheets of design A are in `static/console`, without `15_added.css`, and nothing compares them | The one who brings design A into the repository |
| `TestStartManagement`, `TestStartAudit` | Quarters, on time, risks that end, closed and open again | Reports |
| `TestSettingsStart` (old) | A destination that does not accept messages | Settings |
| `TestBoard`, `TestOneTask`, `TestMakeTasks`, `TestForMe`, `TestActivityPages` | Tasks, questions, what happened. The services and the API have their own tests. The page of a vulnerability shows a task as status, person and date, and asks and answers about a risk | Nobody: PLAN 9 leaves them out |
| `TestSavedFilters`, `TestPinnedViews`, `TestSelection` | Views and choices of many findings. In the API only | Nobody: PLAN 9 |
| `TestMachineWithManyFindings`, `TestWhyNot` | A machine with thousands of findings, and why a CVE is not there | Machines: the first tab is `List` with the machine, and `/cve/{id}` says why |
