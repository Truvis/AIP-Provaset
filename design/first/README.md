# Provaset console: the visual system

The static pages in this directory are the reference for the `html/template` files of the console. `docs/CONSOLE.md` says what a page must do. This file says how it looks, which markup it uses and which words it uses. When the two disagree, CONSOLE.md wins, except where section 10 below names an open point.

Direction: quiet precision. Ink on paper, one accent, two signal colours, evidence in a monospace face. Rules divide the page, boxes do not. A page opens with a sentence that says what is the case.

| File | What |
| --- | --- |
| `index.html` | The contact sheet: every page and state with a picture and a link |
| `app.css` | The only stylesheet of the console. Tokens for light and dark side by side |
| `app.js` | The only script. Every page works without it |
| `fonts/`, `icons/` | Instrument Sans and Spline Sans Mono, both OFL 1.1, with their licences. In a page an icon stands inline, so that it takes the ink of its text |
| `parts.html` | Every component on one page. `reference.css` serves this page, the contact sheet and `report-docs.html`, nothing else |
| `report-docs/`, `css/report-doc.css` | The reports as files. They are read outside of the console and carry their style inside |
| `findings/`, `fixes/`, `machines/` | Every other finding, update and machine of the sample, so that each link leads somewhere |
| `data/` | What the progress address of a scan answers |

No request goes to another host. There is no inline script and no `style` attribute, so the Content Security Policy of section 5 holds unchanged.

## 1. Tokens

Colours are written once with `light-dark(light, dark)`. The theme follows the system. `data-theme="light"` or `"dark"` on `<html>` overrides it.

| Token | Light | Dark | For |
| --- | --- | --- | --- |
| `--paper` | #f7f9f8 | #121718 | The page |
| `--band` | #ebefee | #1b2324 | Filters, commands, hover |
| `--field` | #ffffff | #0c1011 | Inputs, menus, the action bar |
| `--rule` | #d9dfdd | #2b3435 | Between rows |
| `--rule-strong` | #12191b | #aeb8b6 | Above a section |
| `--control` | #7b8785 | #6f7b79 | Edge of a control |
| `--ink`, `--ink-2`, `--ink-3` | #12191b, #434e4c, #616c6a | #e6ebea, #b0bab8, #8f9a98 | Text, second text, third text |
| `--mark-quiet` | #7f8b88 | #6f7b79 | Marks that need no action |
| `--accent` | #0a48b3 | #8ab1f8 | What can be pressed, focus, selection |
| `--act` | #b82418 | #f26046 | Exposed and known exploited |
| `--attend`, `--attend-mark` | #7a6100, #a67c00 | #d6aa4e, #c2963a | Not read, not checked, late |

**Colour rule.** Cobalt is for what can be pressed. Red is for exposed and known exploited, and for nothing else. Ochre is for not read, not checked and late. A refused action, a failed message and an error in a form use ochre too, never red. Everything else is ink. Colour never stands alone: a mark has its own form and a word next to it.

**Type.** Instrument Sans for everything a person wrote, Spline Sans Mono (`.mono`, `code`, `.ver`, `.fp`) for every value that was read from a machine or a feed: versions, facts, commands, CVE ids, fingerprints.

| Token | Size | For |
| --- | --- | --- |
| `--t-2xl` | 34 px | `h1.opening`, the first sentence of the overview. Once in the console |
| `--t-xl` | 24 px | `h1` of every other page, the verdict at the end of a chain |
| `--t-l` | 17 px | `h2`, the answer line, the count of a list |
| `--t-m` | 14.5 px | Text, controls |
| `--t-s` | 13.5 px | Tables, the chain, the side column |
| `--t-xs` | 12.5 px | Column heads, labels, sources |

**Space.** `--edge` is the free space beside a page: 36, 28 or 18 px. A row of a list is about 40 px high. Radius is 4 px on controls, 0 on marks.

## 2. Frame

`ui.shell` is `base.html`: skip link, `.side` with the navigation, `.top` with the state of the data (`.reading`), search and account, then `main#main.page`. `ui.gate` is the frame before the sign-in. It names the address of the console and no version, no machine and no user.

| Window | Navigation | Sections | Lists |
| --- | --- | --- | --- |
| 1400 px and wider | Left | Name in the margin | All columns |
| 1280 to 1399 | Left | Name above | Columns with the class `lo` are left out |
| 861 to 1279 | On top, sub entries as a second row | Name above | `lo` left out, below 1024 also `md` |
| up to 860 | Menu button | Name above | Each row becomes an entry with labels from `data-l` |

**Navigation.** Eight entries, in this order: Overview, Fixes, Findings, Machines, Scans, Reports, Detections, Settings. Words, no icons. Sub entries show only for the open area:

- Findings: All findings, Exceptions, Closed
- Machines: All machines, Access, Discovery
- Scans: All scans, Schedules
- Reports: All reports, Planned, Templates
- Detections: All detections, Review. Only when `review.dir` is set and the person is a reviewer
- Settings: Users, API tokens, SSH keys, Detection content, Due dates, Notifications, Audit log

`aria-current="page"` stands on the entry of the page. When a sub entry has it, the `li` of its area gets `class="open"`. A number beside an entry is only for something that waits for a person: `Access` in ochre, `Review` in ink.

**State of the data** is on every page: last scan, machines not checked, age of the content. Not checked is ochre and links to the reasons. Stale content is ochre too. When every machine was checked, the line is ink and says "All 41 machines checked".

**Order of the overview**, at every size of the estate: what needs work first, what was not checked, all machines, the last 30 days, the content. The first two answer Monday morning and fit into 900 px of height with 500 machines.

## 3. Components

One component for one job. No CSS for a single page: if a page seems to need it, a component is missing here.

### Page

| Class | What | Rule |
| --- | --- | --- |
| `.head` | Title, one sentence, saved filters (`.saved`), actions at the right | `tight` everywhere but on the overview. One `.btn-main` per page, last in its row |
| `.head-bar`, `.f-title` | Head of a detail page: position in the list, previous, next, actions, then the title and `.on-host` | `rel="prev"` and `rel="next"` feed the keys `[` and `]` |
| `.sec` | A section: name and a note in the margin, strong rule above | The note explains how to read the section and never repeats the name |
| `.form-end` | The buttons at the end of a form that has several sections | They stand under the fields and not at the edge of the page |
| `.page-note` | A band across the page for a fact that changes how all of it is read | At most one per page |

### Buttons and fields

`.btn` (34 px), `.btn-main`, `.btn-text`, `.btn-icon` (needs `aria-label`), `.btn-s` (30 px, above and below a list), `.act` (a button in a cell that looks like a link and points to a form with `form="id"`). A link that changes nothing may look like a button. A change is always a `<button>` in a form with `method="post"`. The static pages use `get`, because no server answers them.

`.f` is label, error, field, hint, in this order. `.check` wraps a box or a radio with its text, `.pick` gives a bare box a target of 24 px. `.pair` puts two fields side by side, `.f-row` puts fields of their own width in a line, `.trio` holds start, last start and time zone. `.inline` is a row of choices. `.opts` with `.opt` is a list of choices: the fields of a choice sit in `.in-opt` and show when it is chosen. `.kinds` puts more than six of them into two columns. Times are text fields with `inputmode="numeric"`, because `type="time"` shows "07:00 AM" in some browsers.

```html
<div class="f"><label for="why">Reason</label>
  <span class="err" id="why-err"><svg class="i">...</svg>Write a reason. It is the only thing an auditor will see.</span>
  <textarea id="why" name="why" aria-invalid="true" aria-describedby="why-err why-hint"></textarea>
  <span class="hint" id="why-hint">One or two sentences that make sense without you.</span></div>
```

### Marks

| Component | Markup | Rule |
| --- | --- | --- |
| Verdict | `<span class="v v-exposed"><svg class="i">...</svg><span>Exposed</span></span>` | Only for verdicts. Always mark and word. Only `v-exposed` and `v-byversion` are red |
| State | `<span class="st st-attend"><svg class="i">...</svg><span>6 not checked</span></span>` | For a scan, a machine, a fact, a delivery, a kind of exception. `st-attend` is ochre, `st-off` second ink, `st-strong` strong |
| Known exploited | `<span class="kev"><svg class="i">...</svg>Known exploited</span>` | Red flag, words in ink. In a column headed "Exploited" the word is "Known" |
| Priority | `<span class="pr"><svg viewBox="0 0 14 10">four lines</svg>High</span>` | One to four strong lines, in ink |
| Version | `<span class="ver">1:9.2p1-2+deb12u<b>2</b></span>` | The part that differs from the other version is strong. A number is never split |
| Machine | `<a class="main host"><b>payments-worker-03</b><wbr>.eu-central-1.example</a>` | The part before the first dot is strong. A name wraps and is never cut |
| Late | `<span class="late">8 Nov, 47 days late</span>` | Ochre |
| Fingerprint | `<code class="fp"><span>SHA256:</span><wbr><span>yjEN</span>...</code>` | Blocks of four. The gap is a margin, so a copied fingerprint is the one that `ssh-keygen` prints. Never shortened. `dl.fps` puts two or more under each other |

| Dial | Verdict | Icon |
| --- | --- | --- |
| Full, red | Exposed | `v-exposed` |
| Thick ring, red | Exposed by version: the finding comes from version data, settings were not looked at | `v-byversion` |
| Half full | Affected, exposure unknown | `v-unknown` |
| Ring with a bar | Affected, not exposed | `v-stopped` |
| Dashed ring | Version unknown | `v-noversion` |
| Ring with a dot | Potential (banner only) | `v-banner` |
| Ring with two bars | Risk accepted | `v-accepted` |
| Ring with a cross | False alarm | `v-alarm` |
| Ring with a tick, quiet ink | Resolved | `v-resolved` |

Words for the state of a scan: `queued` Waiting, `running` Running, `completed` Completed, `completed_with_errors` the number, "6 not checked", `failed` Failed with the reason, `cancelled` Cancelled, `interrupted` Interrupted. They belong into `core/labels.go` next to the verdicts.

### Tables and lists

`.tbl` is a table. `.stack` lets it become entries in a narrow window: every cell but the first carries its label in `data-l`, the first has the class `name`. `.list` is a table with fixed columns, a sticky head and rows of 40 px.

**Widths.** A kind of value has one width in every list: `c-pick`, `c-verdict`, `c-prio`, `c-ver`, `c-owner`, `c-due`, `c-kev`, `c-num`, `c-os`, `c-cveid`, `c-machine`. Any other column takes a step of the scale `w-56`, `w-72`, `w-88`, `w-104`, `w-128`, `w-136`, `w-152`, `w-168`, `w-184`, `w-208`, `w-232`, a share `p-20`, `p-26`, `p-36`, or `w-fp` for a fingerprint. One `<col>` without a class takes the rest.

A group is a `<tbody>` whose first row is `<tr class="grp">` with a `th scope="rowgroup"` and one `.g-line`: name, version or CVE id, known exploited, then the counts. `.shut` marks a closed group. A closed group is a link (`?open=...`), an open one folds with `button.fold`. `.g-cols` puts the parts of closed groups into columns.

- A cell that has nothing to say is empty and holds `<span class="none"></span>`. A zero is a third-ink `0`.
- Numbers stand right (`.r`), everything else left.
- A title may be cut with `.clip` and then carries its full text in `title`. A machine name, a version and a verdict are never cut.
- `.row-t` puts a CVE id before a title that may be cut. `.names` is a running row of names. `.links` are links or small actions in a cell, `.links.end` at the right, `.links.down` under each other.
- `.matrix` is a table of choices or ticks: `days` per priority, `sends` per destination, `may` per role.

### Above a list

`.filters` holds labelled fields and an Apply button. A filter that filters nothing says "Any", "Anyone" for people, "Any time" for dates. The less used ones are in `details.wider`. In a narrow window `details.filterbox` folds the whole form. Set filters appear as `.tok` links that remove them, followed by "Clear all" and "Save this filter". `.result` says the count first, then: group by (`.seg`), columns, panel, export.

### Selection

```html
<form data-select data-one="finding" data-many="findings" method="post">
  ... <input type="checkbox" name="finding" value="ID" data-item data-machines="web-01"> ...
  <div class="bulk" role="region" aria-label="Actions for the selection"><p data-count aria-live="polite">With the selected findings</p>
    <a href="/findings/all?...">Select all 51 that match the filter</a><div class="acts"><button class="btn btn-s btn-main" name="do" value="again">Check again</button>...</div></div></form>
```

A closed group is one box with `data-n` for the number of its findings. Without a script the bar is always there, with it only while something is selected. "Select all" is a link to a page that states the number and what is in it, then asks for one action. Every such page names the number in its title and on its button.

### Finding and detection

`.f-grid` holds `.f-main` (`.top-box`, then the chain) and `.aside` (Work, Weight, Detection). `.top-box` gives the verdict in one sentence, then the fix with its command. `data-part` marks the three pieces the panel shows too.

```html
<div class="chain-cols" aria-hidden="true"><span>Check</span><span>Read on this machine</span><span>What it rests on</span></div>
<ol class="chain"><li class="link live">
  <div class="c1"><h3>Condition</h3><p><b>Met.</b> <span class="state">The ssh server is running.</span></p></div>
  <div class="wire"><svg viewBox="0 0 24 24" aria-hidden="true">node</svg></div>
  <div class="c2"><span class="in">Read on this machine</span><dl class="reads"><div><dt>proc.sshd.running</dt> <dd><span class="val">true</span><span class="from">process list</span></dd></div></dl></div>
  <div class="c3"><span class="in">What it rests on</span><blockquote class="said"><p>quote</p><footer>source</footer></blockquote></div>
</li></ol>
```

| Class on `.link` | Wire | When |
| --- | --- | --- |
| `live` | Red, unbroken | Every link of an exposed finding |
| none | Ink | A link that holds in a finding that is not exposed |
| `gap-here`, then `after-gap` | Broken | A value was not read. The node is half full and ochre. `gap-ink` keeps the node in ink, on a detection |
| `stop-here`, then `after-stop` | Thin | This link stops the attack, or the version has the fix |
| `end` | Ends | The verdict. Always the last item |

A link that could not be read has a fourth cell `.c4` with `.remedy`: what was missing and the command that makes it readable. The chain is one component for page, panel, phone and detection. It switches by the width of its container and not of the window. On a screen 1440 by 900 the name of the verdict at the end of the chain is visible without scrolling in all states. Keep that when a link gets more text.

On a detection the second column is headed "What is read" and lists facts (`.reads-d`), an expression opens on request (`.expr`), and the last link has the possible verdicts with their case (`.outs`).

The panel (`?panel=1&open=ID`) shows the finding beside the list. It is off by default. Without a script each row loads the page again with another `open`. Below 1280 px the finding stands above the list.

### Strips of machines

- Up to about 10 machines: a table with one row per machine and its next step.
- Up to about 60: `.estate`, one column per machine, one block per package with open findings.
- More: `.fleet`, one row per owner or tag, one tick per machine, its worst open finding decides the mark. The numbers stand beside it, so the ticks are `aria-hidden`.
- Above 2,000 machines one tick stands for 10 machines, and the head of the column says so.

`.ticks` has the same marks in the fleet, on the page of a scan and in the last 30 scans of a machine. The height says how much a mark matters, so that a few exposed machines stand out of hundreds that are found by version alone:

| Mark | Class | Form |
| --- | --- | --- |
| Exposed | `x` | Full height, red |
| Exposed by version | `xv` | Half height, red |
| Other open findings, or read as before | `u` or none | Half height, grey |
| Nothing open | `ok` | A line |
| Not checked | `n` | An ochre stroke |
| Read less well | `less` | An ochre frame |
| Being checked, waiting | `run`, `wait` | Full height in ink, a point |

`--w` and `--h` set the size: `ticks-l` for one scan, `.fleet` for hundreds. The key below is a `.legend` with the same ticks, and with the counts where they are not in the table.

### Trend

Two plots with one time axis: exposed findings as a line, machines not checked as columns below it. Never one without the other, never two scales in one plot. The table under "Show the numbers" feeds the read-out. Beside it the `.ledger`: why the number moved, from the first day to the last, every line with its cause. The lines add up.

### Messages and progress

| Component | When |
| --- | --- |
| `.flash` with `role="status"` | An action worked. Says what changed, offers undo where that is possible |
| `.flash.stop` with `role="alert"` | Nothing was changed. Says why and links to the fields |
| `.note` | A fact beside the content that a reader must not miss. `fact` for ink in place of ochre |
| `.empty` | Nothing to show. Says why and names the next step |
| `.cmd` | A command to copy. Long lines wrap |
| `.working` | Something is going on: a sentence, a link that shows the current state, a native `<progress>` |

### Steps, machine, schedule, review, report, account

| Component | What |
| --- | --- |
| `.wiz`, `.steps` | The five steps of "Add a machine" on the wire of the chain. A finished step shows what was entered and is a link back. `.wiz-end` holds the next step, Back, and "Finish later" at the right |
| `.todo` | Numbered work on the machine: one sentence, then its command |
| `.tabs` | The parts of one machine. Links and not a widget: every part has its own address |
| `.marks`, `.two` | A list with an icon per line, for what an account can and cannot do |
| `.stp` | The four steps of one machine in a scan |
| `.wk`, `.weekdays`, `.nextruns` | The next seven days of a schedule, the days of the week, the next runs in local time and in UTC |
| `.ask`, `.proof` | A question of the review beside the evidence it asks about |
| `.compose`, `.preview`, `.toc` | The form of a report and beside it what comes out of it. The server computes it |
| `.order` | The sections of a report: on or off, up and down. Submit buttons, so it works without a script |
| `.paper-head`, `.sw-b`, `.logo-s` | A brand in small. The colour comes from the database and is the `fill` of a drawing, because the policy forbids a `style` attribute |
| `.otp`, `.qr`, `.codes` | One-time code and recovery codes |

## 4. The script

`app.js` reads these attributes and nothing else: `data-theme-next`, `data-theme-pick`, `data-keys`, `data-copy`, `data-select`, `data-one`, `data-many`, `data-item`, `data-group`, `data-all`, `data-n`, `data-machines`, `data-count`, `data-clear`, `data-panel`, `data-panel-body`, `data-panel-full`, `data-open`, `data-part`, `data-table`, and:

| Attribute | On | Meaning |
| --- | --- | --- |
| `data-progress`, `data-machines` | The box around a running scan | Address that answers with JSON (`data/scan-running.json`), start of the address of a machine |
| `data-live="done"` | A number | Replaced by the value |
| `data-rows="run"`, `template[data-row="run"]`, `data-target`, `data-f` | The machines that are being checked | Rows are added, changed and taken out. The markup of a row exists once, in the template |
| `data-refresh` with an `id` | A section of that page | Taken from the page itself at most every 6 seconds, never while the focus is in it |
| `data-while`, `template[data-notice]`, `data-say` | | True only while it runs. Shown at the end, when the console does not answer three times, when the session ended. Says the state at each quarter |
| `data-poll` with an `id` | Every part of a page that changes while short work goes on: access check, discovery, a report, one finding | The page is asked for these parts every 3 seconds, until the server sends them without the attribute. A live region keeps its place and gets new content |
| `data-answers`, `data-next` | The bar of a review | Counts the answers and leads to the next open question |

`js-only` hides what needs the script, `no-script` what only stands in for it. Neither kind of request may count as activity of the session. Single keys: `/` search, `[` and `]` previous and next. They can be switched off in the account menu.

## 5. Words

- Say what happened, then what to do next. "The machine did not accept the key. Install the key again."
- Verdicts and states have fixed names. They come from `internal/console/core/labels.go`.
- "Not checked" for a machine without a scan. "Not read" for a value. "Unknown" for a verdict. Never use one for the other.
- "Known exploited" is about the flaw and not about the machine. "Exposed" is about this machine.
- The next step of a machine has one name on the overview, on the page of a scan and under Access: "Compare the two keys", "Install the key again", "Check the network path", "Check that sshd runs", "Approve the host key", "Finish adding it".
- "Closes 9 findings", never "remediates". "Install", "check again", "accept the risk". Verbs on buttons, with the number where there is one: "Accept the risk of 4 findings".
- "Cancel" leaves a form. "Continue" goes to the next step. "Save the changes" stands under a form that exists already. "Finish later" keeps the work.
- A scan has a schedule. A report that repeats is "planned". "Plan" as a noun is only for the remediation plan.
- Never "safe", "clean", "secure", "passed" or "compliant". Say "nothing open". An empty list of a machine that was never scanned says so.
- "Detection not reviewed" and "Batch review by R. Lindqvist" are facts and stay visible. Batch review is never called reviewed. Detections with their own file are "studied one by one", rows of the feeds are "by version alone".
- Tier codes such as T1 stay in the review workspace. Customers read "Lab test: yes, on vulnerable, fixed and switched-off machines".
- Sentence case everywhere. No exclamation marks, no emoji, no em dash. A comma, a full stop or two sentences do the work.

## 6. Dates, times, numbers

| What | Form | Example |
| --- | --- | --- |
| Time | UTC, 24 hours, and says so once per table or sentence | 25 Dec, 05:12 UTC |
| Date in a table | Day and short month. The year only when it is not this year | 8 Nov, 2 Jan 2027 |
| Date in text | Day, month, year | 2 December 2026 |
| Due | Date and distance. Late is ochre | 2 Jan 2027 in 8 days, 8 Nov, 47 days late |
| Today | "today" with the time | Checked today, 05:12 UTC |
| Number | Comma for thousands, no rounding, no K | 3,258 |
| Part of a whole | "6 of 41" | never a percentage alone |
| Singular | "1 finding", "2 findings" | never "finding(s)" |
| Change | Sign, true minus | +3, −1 |

## 7. Rules that hold across pages

- **Unknown is never shown as good.** A machine that was never scanned has no number. A machine that was not checked keeps its findings and shows their age in ochre. A CVE without a detection says "That says nothing about your machines." A platform without version data is named with its number of machines.
- **A failure says what happened to the findings**: "Nothing changed on them."
- **A host key is never approved by a click on a list alone.** Either Provaset compares a pasted fingerprint, or the person says that they compared it, or a page says that nobody did and asks why. A changed key has no approval in bulk: operators compare it, admins decide.
- **What was lost stands next to what it costs**: the source, the detection that needs it, the command that opens it again.
- **Secrets** (a token, a one-time password, recovery codes) are shown once, on a page of their own with one way on.
- Host names, error text, CSV cells, quotes and titles are hostile text. They are escaped and limited. An error text of a machine stands small and in mono below the explanation, never in place of it.

**States every page needs:** normal at 3, 41 and 500 machines, nothing yet, no match, working, refused input (summary first, a message at each field, everything typed is kept), stale, and the four errors.

## 8. Reports as files

One HTML file without a script and without a request, its style inside. It has no dark form, because it is paper. Masthead of the brand, title, then sections with their names in the margin: "About this report" first, the answer in one sentence, the content, "What this report cannot tell" last. Everything is in `rem`: 15 px on a screen, 8.8 pt on paper. The brand colours the line at the top and the names of the sections and nothing else, or a red brand would turn every bar into "exposed". A heading stays with what follows, a row is never cut, the head of a table is repeated, a section that goes on says "continued". The executive summary has two pages with 41 and with 500 machines, on A4 and on Letter. The rules at the top of `source/sheets.js` are the rules for the PDF writer.

## 9. For the templates

- One function in `source/ui.py` is one partial: `icon`, `verdict`, `mark`, `prio`, `kev`, `ver`, `host`, `due`, `head`, `sec`, `cmd`, `sel`, `pager`, `btn`, `message`, `noted`, `pairs`. `diff` splits two versions and `fp` a fingerprint. Both belong into Go with a test.
- Text goes through the usual escaping of `html/template`. `<wbr>` in a machine name is added by the template, never by the data.
- `ui.write` refuses a page with an em dash, an inline style or script, an id that stands twice, or a banned word. The same test is worth having in Go.
- The verdicts of the 41 machines were computed by `provaset eval` from the detections in the repository on invented facts. The version data of the 500 machines and the counts by platform are real rows of the feeds. Machines, people, dates and durations are invented. `detections.html`, its lists and `detection-version-only.html` belong to the 500 machines, because the 41 have no version data. The sample content has reviewers for five detections. The real ones have none.

## 10. Open points

**In the contract**

1. "Exposed by version". SPEC section 5 gives a finding from version data the verdict `exposed`, basis `unconditional`. The design keeps the verdict, marks it as weaker and counts it on its own. The contract has to confirm the wording and the count, and the store needs a field for it.
2. CONSOLE.md section 9 still says "System fonts". The decision for embedded fonts needs a change there, and both licences belong into `THIRD_PARTY.md`.
3. Addresses that section 9 does not name: `/findings?state=resolved` as "Closed", `/host-keys`, `/credentials/{id}`, `/reports/plans`, `/reports/templates`, `/reports/brands/{id}`, `/settings/due-dates`, `/search`, `/reauth`, and a page that saves a filter.
4. Column `owner` in the CSV of an import. Import with lines left out: the preview offers it, `Machines.Import` stores all lines or none.
5. The operator's comparison of a changed key and the choice "keep the history or start new" have no method yet. A reason for an approval without a comparison has no field.
6. `core.Error` names one field. The forms show several errors at once.
7. `ScanProgress` needs one letter per machine in scan order, the step as a number, seconds and counts by result, see `data/scan-running-500.json`.
8. `core.Cadence` needs several weekdays, a month and a last start. "The first Sunday" is a usual maintenance window and is not in the contract.
9. False alarms are taken off the open list and counted apart. The contract only says how accepted risks are counted.
10. The brand colours names and one line, not bars. Section 13 allows bars.
11. Kept text: `login-ended.html` promises that a half-written form is there after the sign-in. The server has to keep the fields of a POST without a valid session for that user for a few minutes, never a password, a token or a private key.

**Values that are assumptions of this design**: a one-time password works for 48 hours, a message is given up after 24 hours, the audit log is kept for 400 days, reports for 90, the headers of a webhook are called `Provaset-Timestamp` and `Provaset-Signature`, a list is stopped after 10 seconds, the rate of a search.

## 11. Checked

All with Chromium, under the policy of section 5 of the contract, on 25 December 2026:

- axe-core 4 (WCAG 2.0 to 2.2 A and AA, best practice): the 215 pages of the top directory at 1440 px light, 1024 px light and 390 px dark, and all pages including `findings/`, `fixes/` and `machines/` at 1440 px dark. No violation. Five of the report documents at 1440 and 390 px, no violation.
- Width, cut text, target size and text contrast: all pages at 360, 768, 1280, 1440 and 1920 px light and at 390, 1024 and 1440 px dark. No page scrolls sideways. Lowest contrast 4.62, a grey zero on a selected row. 40 pages also with names of 180 characters, from 320 px on.
- No request to another host, no error in the console, no link without a page.
- Without JavaScript: action bars, choices, menus, the panel and the sign-in work, and nothing is shown that needs the script.
- Keyboard: a visible ring on every stop of 12 pages, the skip link first, the order from top to bottom.
- Progress of a scan, its end, and short work were tested with changing answers.

Not tested: a screen reader, a real phone, Firefox and Safari. The commands for a machine were not run.
