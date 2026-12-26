# Building design A into the product

For the people who write the Go templates. `site/` has every page as finished HTML, `site/parts.html` has every part in every state, `PLAN.md` says which old page becomes which new one. When a page and this text differ, the page is right about how it looks and this text about what it may say.

## 1. What to take

| Take | Into | Note |
| --- | --- | --- |
| `site/css/00_base.css` to `90_small.css` | `static/console/` | Eleven files, joined in the order of their names. `90_small.css` has to be the last. `95_parts-page.css` stays here |
| `site/app.js` | `static/script/` | The whole script of the product: look, copy, menus, suggestions, side form, the numbers beside a column. 7 KB |
| `site/icons/all.svg` | `static/icons/all.svg` | Same form as today, so `{{template "i-again"}}` works. 27 new ones, each also as a file of its own |
| `site/fonts/` | is there already | |

Not for the product: `sample.js`, `search.js`, `report.js`, `data/`. They do what the server does: filter, page, keep what was changed, let a scan run, answer the search.

**The policy**: `style-src 'self'` and `script-src 'self'`. No `style=`, no `<script>` in a page. A width that depends on a number is an attribute of an SVG (`bars()` and `trend()` in `src/kit.py`) or a `<progress>`. A width of a column is a class (`.c-sev`, `.c-ans`).

**Without a script** everything has to work. `app.js` sets the class `on` at `<html>`. `.js` hides a thing without a script, `.nojs` hides it with one.

| With a script | Without one |
| --- | --- |
| Status, person and date save when they change | The button "Save" below them |
| "New scan" opens beside the list | It is a link to `/scans/new`, the same partial in a page |
| Suggestions below the search | Enter leads to `/search?q=` |
| "Accept the risk" asks in place | The server answers with the same page and the open form (`v-linux-kernel-accept.html`) |
| Fields of a choice show at once | They do too: `:has()` in the style |

## 2. The frame

`page()` in `src/kit.py`. Order in the page: way to the content, band (only when there is one), navigation, search, content. One `<form class="find">` for every width: on a phone it moves into the bar at the top.

- Head of a page: `.head` with the title, one short line of numbers, at most two buttons at the right. One of them may be `.main`.
- A page about one thing begins with `.back`, the way to its list.
- `.card` is for lists and for the one block that matters most. Everything else is `.plain`: a title with a line, no box.
- At the side of a vulnerability: `.aside` with status, threat reports, activity.

## 3. Does it apply here?

The block stands on the page of a vulnerability, directly below the fix, for every kind: update, setting, and what waits for its maker. Its word stands in the list, in the table of the CVEs, on the page of a CVE, in the search and in the reports.

**A condition** has a state, what it takes, and what was read. The answer follows from the states and from nothing else (`answer()` in `src/applies.py`):

| First that fits | Answer | Icon |
| --- | --- | --- |
| A condition says that nothing uses it | **Not in use** | `a-off` |
| A setting of the machine stands in the way | **Protected** | `a-prot` |
| A condition could not be read, or only the version is known | **Not checked** | `a-unk` |
| All are met | **Yes** | `a-yes` |

**Where it comes from.** The detections have it already (`internal/model/detection.go`):

| Engine | Condition |
| --- | --- |
| Affected package and installed version | "The fix is missing", the installed version. Always the first line |
| `Precondition` true | met: `Description` in a few words, and the value that was read |
| `Precondition` false, `Mitigation` true | not met. A setting gives **Protected**, a program or a part that is not there gives **Not in use** |
| `Mitigation.Setting` | "Keep `LoginGraceTime 0` until the update is in." Only when it stands in the way now |
| A fact that is missing | not read: what was tried, and one command from `core/fix.go` that lets the scanner read it |
| `Use.State` `in_use` | met. `Use.How` and `Use.Part` give the words: "sshd, port 22", "143 of 4,212 parts" |
| `on_disk`, `not_installed`, `not_built` | nothing uses it |
| `blocked`, and `HowLoadingOff` | a setting stands in the way: `kernel.modules_disabled 1` |
| `not_known`, empty | not read. For a CVE without any condition only the version line stays |

| Verdict of today | Word |
| --- | --- |
| `exposed` | Yes |
| `potential`, `affected_exposure_unknown`, `version_unknown` | Not checked |
| `affected_not_exposed` | Protected or Not in use, by the condition that is not met |
| `not_affected`, `not_applicable` | Not in the list. On the page of a CVE under "Does not have it", with the reason |

**Rules**

- Two to five conditions. When only the version is known, there is one line and no sentence about it.
- "Protected" and "Not in use" need a value that was read **on this machine in the last scan**. No default of the maker, no other machine, no older scan. When this scan could not read it, the answer is "Not checked".
- A tool that a person starts by hand (`vim`, `curl`, `tar`) is "Not in use" only when the scan read when its file was opened last. "It does not run at the moment" is not enough, because it is true for every tool.
- A thing with many CVEs gets the most urgent word: Yes, Not checked, Protected, Not in use. The conditions are those of its worst CVE. The numbers of all four stand at the right (`.split`) and filter the table below.
- For several machines there is one line for each with its own answer (`.hosts`). The first is open, and each one whose answer differs. From ten machines on: ten lines, then a link to the list. `#on-NAME` opens one.
- **Nothing is closed, hidden or taken out of a number because of the answer.** It counts in one place: the severity of a thing to fix is the worst CVE that applies or was not checked. When every CVE is protected or not in use, it is one step below its worst. The small `i` beside the severity says so.
- `CVE of N`: the first number is "Yes" alone. A CVE that was not checked is never added to it silently.

**What the server has to give** (new fields, none goes): for each vulnerability and machine `applies` (`yes`, `protected`, `not_in_use`, `not_checked`), `conditions` (`state`, `needs`, `read`, `keep`, `command`), `read_at`, and for each vulnerability `applies_counts`. For each CVE of a row `applies` and `why` in at most five words.

## 4. The list

One row is one thing to fix: an update with all its CVEs, or a setting. Columns: severity, what to fix with the fix below it, machine, CVEs, applies, assigned to, due.

- **Order**: late, severity, used in attacks, reachable from the internet, due. The same order in the dashboard and in the reports.
- **What waits for its maker** is one line at the end (`<details class="fold">`). When there is nothing else, its rows are the list (`first-vulnerabilities.html`).
- **Filter**: chips for the severity, one button for the rest. Both are one GET form. `?sev=`, `?ans=`, `?kind=`, `?who=`, `?st=`, `?more=`, `?page=`. A chosen filter stands below as a small button that takes it away.
- **Words**: the field on top looks everywhere. A long list inside of a page (software, CVEs, checks, log) has "Find in this list". Vulnerabilities, Machines and Scans have no second field.
- 25 rows, for CVEs 10. More is on the next page.

## 5. After an update

The button "Scan again to check" is the last numbered step, below the commands. It must never look as if it installs something.

| The scan says | Above the steps | Sample |
| --- | --- | --- |
| runs | "Scanning log-01" with a bar, the button is grey | `v-linux-kernel-checking.html` |
| the old version | "Still 6.12.90: the update is not installed yet" | `v-linux-kernel-still.html` |
| installed, the old one runs | "6.12.122 is installed, 6.12.90 still runs", step 1 has its mark, step 2 has `sudo reboot` or the restart of the service | `v-linux-kernel-restart.html` |
| gone | "Fixed today, 14:06" and what was read. Only a scan says this | `v-linux-kernel-gone.html` |
| some machines of several | "app-01 is fixed. Still 1:9.2p1-2 on app-02" | the first form |
| not reached | "log-01 was not scanned: the login was refused", with the way to its login | `add-linux-refused.html` has the words |

## 6. The first days

| State | Page |
| --- | --- |
| No machine | `none.html`, and one block in each area. No number, no zero |
| Machines, no good scan yet | `firstscan.html`. "Not scanned" and never zeros |
| Nothing to fix, packages wait | `first.html`: 0 to fix, the severities of what waits as outlines, how many CVEs apply, what runs |
| Fewer than two weeks | The trend is left out |
| Fewer than five machines | "Machines most at risk" is left out. With one machine: its facts and what runs |
| Containers run | "4 containers, not scanned" in the head of the machine. Such a machine is never shown as clean |

## 7. Which part for what

| Need | Part |
| --- | --- |
| How bad | `.sev` for one, `.scale` for a machine in a list, `.mid` in a head, `.five` on the dashboard. Always five places in the same order |
| Does it apply | `.ans`, `.ans.lg`, `.why` below it |
| Attackers use it | `.att`, `.att.full` with the day |
| A state | `.pill`, `.pill.on` for good news. No colour of the severities |
| What was just found out | `.result` in the page, `.toast` for "Saved" |
| A list | `table()`: `.st` in a `.card`. The row is the link (`a.row`). On a phone it becomes a block by itself: `.wide` takes the line, `.first` stands on top, `.hp` is left out |
| Facts | `dl.kv` |
| A setting | `.srow` with its field at the right |
| A form | `.drawer.page-form` as a page, `dialog.drawer` beside a list. Main button first |
| Steps | `.todo` inside of a card, `.wiz` for a way over several pages |
| A command | `.cmd`. It breaks its lines, so nothing is cut |
| Rarely needed | `details.more` |
| Nothing there yet | `.start`. Nothing fits: `.empty`. Not read: `.fail`. On its way: `tr.load` |

A mistake in a form stands between label and field, in bold, with `aria-invalid` and `aria-describedby`. What was typed stays, passwords do not.

## 8. Measures

- 4 px steps. Between blocks 32 to 36, inside of a card 22 to 30, between a field and the next 18 to 20.
- Titles 28 to 32, a block 16 to 23, text 14, beside it 13. Nothing below 11, and that only in the bar of a phone.
- Corners: card 14 to 16, button and field 9, pill 6.
- `--accent` is for the one main button, the chosen entry and links. The five colours of the severities mean severity and nothing else.
- Widths that were looked at: 360, 390, 800, 1100, 1280, 1440, 1920.

## 9. Words

| Say | Not |
| --- | --- |
| to fix, wait for the maker | finding, open item, remediation |
| Applies: Yes, Protected, Not in use, Not checked | exposed, potential, reachable, exploitable |
| Scan again to check | Check again, refresh, verify |
| Not scanned | OK, clean, unknown error |
| could not be opened, and the command | permission error, insufficient privileges |
| Used in attacks | KEV, in the wild |
| login, key, host key | credential, fingerprint trust |

Short sentences about one thing. No sentence that explains what a number does not mean. A number stands once on a page. No dash as a pause.

## 10. Never

- A sixth area, a row of ways to group, a hint that has to be read first.
- "Protected" or "Not in use" from a default, from another machine or from an older scan.
- A machine that was not scanned with zeros or a tick.
- A fix that the console calls done. Only a scan does.
- A colour alone. Each answer, mark and severity has a word or a sign.
- A value of a setting that can hold a secret. The conditions show numbers, words and addresses of settings that the detection names, never a whole line of a file.

## 11. What the drawings show and the engine does not give yet

1. Conditions for flaws that only the version data knows. Until a detection has them, the answer is "Not checked", or "Not in use" by `Use.State`.
2. The day on which a file was opened last ("last opened on 2 December").
3. "3 accounts, 4 containers" as a condition of the kernel: how many accounts have a shell.
4. The reason in a few words for each CVE of the kernel ("amdgpu is not loaded"): `Use.Part` has the part.
5. For FortiOS, ESXi and Windows the settings behind a condition. Today a device gives its version, and the answer is "Not checked".
6. A login for VMware. Today ESXi and vCenter tell their version without one, so step 2 can be left out until the settings are read.
7. "You get a message when it is there": the notification for an update that arrives.
8. A report about one CVE, "Keep as template" as one more card, the contents "Does it apply here".

## 12. To check a page

`src/all.sh` writes the pages and checks them. For the running product the same three scripts are worth keeping:

- `src/check.js`: every page at nine widths and looks, under the policy of the product. Links, inline styles, two things with one name, missing icons, what sticks out or is cut, WCAG 2.2 AA with axe.
- `src/behave.js`: the jobs of the owner, also without a script and on a phone.
- `src/shots.js`: the pictures in `final/`. `approved/` has the state that the owner saw.
