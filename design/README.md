# The design of the console

The pages in this directory are the reference for the `html/template` files of the next console. `docs/CONSOLE_NEXT.md` says what is decided, `docs/research/audiences.md` and `docs/research/intel.md` what a page has to answer. This file says how it looks, which markup it uses and which words it uses. Machines, people, dates, tasks, comments and reports of the team are invented. Verdicts are results of the engine, version data are rows of the feeds, statements about attacks are real and carry their source.

Start with `index.html`. Direction B ("command centre"), with the finding page of direction A.

| File | What |
| --- | --- |
| `themes.css` | Every colour. Written by `src/themes.py`, never by hand |
| `app.css` | The style sheet of the console. It holds no colour |
| `paper.css` | The style sheet of the reports, always light |
| `PAGES.md` | For the people who build the pages: each sample with its address, the template of today, what stays, what grows, what is new |
| `BUILDING.md` | For the same people: which part of the code is there for what, how a page is added, tested and looked at |
| `app.js` | The only script. Every page works without it |
| `fonts/`, `icons/` | Instrument Sans with its width axis and Spline Sans Mono, both OFL 1.1. One file for each icon, and `icons/all.svg` with all of them as symbols |
| `index.html`, `parts.html`, `themes.html` | All pages, all components with their markup, all themes |
| `500/`, `41/` | The same pages with 500 and with 41 machines |
| `login*.html` | Before the sign-in |
| `data/`, `src/` | The samples, and the generator that makes every page from them |

```
python3 design/src/build.py           # writes all pages in three seconds. Python 3.12 or later, no package
python3 design/src/check/links.py     # no link leads nowhere
node design/src/check/check.mjs harbour:light:1440 cobalt:dark:390     # contrast, width, cut text, targets, requests
AXE=axe.min.js node design/src/check/check.mjs --axe harbour:light:1440
node design/src/check/behave.mjs      # keyboard, drawer, selection, look, no script
node design/src/check/shots.mjs OUT 2 500/findings:cobalt:dark:1440x900:full
```

Pictures are not kept in git. Change a page by changing `src/`, then build. `build.py` stops when a page that is not a finding, a CVE, a fix, a task, a machine or a detection is missing on `index.html`.

A page whose content does not depend on the size of the estate, such as a form, is drawn once, in `500/`. The pages in `41/` lead there.

## 1. Rules above all others

1. **The answer first.** A page or panel opens with a sentence that answers a question, then one picture or list, then one link to all of it. An explanation stands behind the small question mark (`.what`). Nothing that changes a decision stands only there.
2. **Unknown is never shown as good.** Not checked and not known have their own form, colour, count and place in every sum. "Nothing found" says how many machines were not checked.
3. **Red is for what is proven.** Red means exposed, or used in attacks. "By version" has no red: nobody has looked whether the flaw can be reached. Late, not checked, not known and a refused action are amber.
4. **The form says it without the colour**, and a word stands beside it.
5. **A number is the same everywhere** and leads to its reason: number, list with that filter, page with the proof.
6. **Only a scan sets Done.** No button, no menu entry and no ticket offers it.

## 2. Themes and tokens

The server writes `data-palette`, `data-theme` and `data-density` on `<html>`, so nothing flashes. Without `data-theme` the system decides. Every value is `light-dark(light, dark)`. `[data-density="compact"]` makes rows and gaps smaller and changes nothing else.

| Palette | Frame | What can be pressed |
| --- | --- | --- |
| `harbour` (default) | Deep sea blue | Blue |
| `cobalt` | Bright blue | Blue |
| `spruce` | Dark green | Green |
| `mulberry` | Berry | Magenta |
| `kiln` | Fired clay on sand | Sea green |
| `graphite` | Grey | Steel |
| `contrast` | Black | Dark blue on white, light blue on black |
| `org` | The colour of the organisation, darker when white text needs it | That colour, or the blue of Harbour when it is near red or amber |

`src/themes.py --org '#A3161C'` prints the values for a colour. The Go code has to make the same values: port `oklch`, `solve` and `organisation`, and test them against this output.

| Token | For |
| --- | --- |
| `--paper`, `--panel`, `--band` | The page, a panel, a quiet surface in it |
| `--rule`, `--rule2`, `--control` | Between rows, above a section, the edge of a field or button |
| `--ink`, `--ink2`, `--ink3` | Text, second text, a zero and quiet marks |
| `--accent`, `--accink`, `--wash` | What can be pressed, the text on it, the chosen row |
| `--rail`, `--rail2`, `--railink`, `--railink2` | The frame, its hover, its text |
| `--field`, `--field2` | The board of machines and the head of a CVE. Always dark. Inside of `.field` the other tokens change by themselves |

**Meaning, the same in every theme**

| Token | Light | Dark | On the board | Means |
| --- | --- | --- | --- | --- |
| `--exposed` | #ba1616 | #fe7065 | #fe7065 | Proven open to attack. Used in attacks |
| `--byver` | #786880 | #8a7992 | #93829b | Old version, nothing looked at |
| `--unk` | #ac7b06 | #f5c83e | #f5c83e | Not known, not checked, late |
| `--stop` | #1f82d6 | #4fa6e9 | #5bb2f1 | Affected, and a setting keeps it from being reached |
| `--done` | #066a48 | #5ed7b5 | #7be5c6 | Repaired, proven, done |
| `--none` | #737c80 | #798286 | #919a9e | Nothing open |

Each has `-t` for words and, but for the last, `-w` for a quiet surface. The exact values stand in `themes.css`.

`themes.py` measures and stops the build when a limit is missed: text 4.5, the first ink 7, the second 7 on paper and panel, marks and edges of controls 3, and **any two marks 8 apart (OKLab times 100) for red-blind, green-blind and blue-blind sight, and 15 for full sight**. The nearest pairs today: light 8.6, dark 9.7, board 8.9, high contrast 8.0. What can be pressed is at least 8 apart from red in every theme. `--ink3` never stands on `--wash`.

**The form language**, for a mark, an icon, a bar and a chain:

| Form | Machine mark | Bar | Icon |
| --- | --- | --- | --- |
| Full | `k-x` exposed | `x` | `v-exposed` |
| Half | `k-v` by version | `v` | `v-byver` |
| Ring | `k-u` not decided | `u`, full amber | `v-unknown` with a question mark, `v-noversion` dashed |
| Ring with a line | `k-s` not exposed | `s` | `v-stopped` |
| Point, thin line | `k-o` nothing open | `o` | |
| Hatched | `k-n` not checked | `n` | `no-read` |
| A point in it | `k-xa`, `k-va` attackers use the flaw | | `flag-on` |
| Red edge around hatching | `k-nx` not checked, exposed before | | |

Hatching is on by default here, although it is usually only a fallback. It means "nobody saw it" and nothing else.

**Type.** Instrument Sans for everything a person wrote. Spline Sans Mono (`.mono`, `code`, `.ver`, `.cve`) for what was read from a machine or a feed. Large numbers use the narrow width (`.big`, `.mid`). Sizes are `rem`: `--t-xs` 12.5, `--t-s` 13.5, text 14.2, `--t-l` 17, `--t-xl` 21, `--t-2xl` 28, `--t-3xl` 43 px. The smallest text is 11.2 px, in an avatar.

## 3. Frame and windows

`.frame` holds `.rail`, `.desk` with `.top`, and `main.sheet`. The coloured frame is one L, and the page is a sheet in it.

| Window | Navigation | Page |
| --- | --- | --- |
| 1600 px and wider | 224 px, words beside the icons, sub entries of the open area, up to eight pinned views with their number | All columns |
| 1024 to 1599 | 84 px, words under the icons. Sub entries as a choice above the page | From 1240 down the filters fold into one line, wide panels take the full width |
| 768 to 1023 | The same | One column, small panels in pairs |
| below 768 | Bar at the bottom: Start, Findings, Work, Machines, More | A row of a table becomes an entry with its labels (`data-l`) and keeps its box, a menu of a list opens over its whole width, a chain and a time line run downwards |

Order: Start, Findings, Fixes, Machines, Scans, Work, Activity, Reports, Detections, and Settings at the end. A number stands only at Work: tasks that this person has. The header always says when the last scan was, how many machines were not checked, and how old the content is. A menu is a `details.menu` and opens without a script.

## 4. Components

`parts.html` shows each with its markup. One function in `src/parts.py` is one partial.

| Class | What | Rule |
| --- | --- | --- |
| `.p` with `.p-h`, `.p-f` | Panel | The heading is an answer where there is one: "Two of 4 urgent updates have nobody". One link at the end |
| `.grid` with `.c3` to `.c12` | Twelve columns | The order in the source is the reading order. `w-c12` widens below 1240 px, `t-c6` pairs below 1024 px |
| `.stats`, `.stat` | Four figures | Label, number with its unit or whole, change since 30 days. Each is a link to its list. No colour |
| `.v`, `.att`, `.lv`, `.chip` | Verdict, attacks, priority, chip | Priority is in ink. The chip "Used in attacks" stands at the head of a page and on a card, in lists the flag with a word |
| `.host`, `.ver`, `.cve`, `.late`, `.who`, `.av` | Machine, version, CVE, late, person | Round is a person, square a team, dashed nobody |
| `.l` with `.ic` | List with tiles | Events and things to do |
| `.kv`, `.reads` | Facts, values that were read | A value names where it was read |
| `table.stack` | Table | Numbers right, a zero is quiet, the first cell is a `th scope="row"` |
| `.cells`, `.key`, `.estate` | Machines and their key | Below about 100 machines `few` makes the marks larger. Above 1,500 each group becomes a `.bar` |
| `.bar` | One whole and its parts | 2 px between the parts. A small part keeps 1.2 percent, so that it does not vanish |
| `.chart` | Line, columns, bridge | One axis each. Text is HTML or has a fixed size, only the plot is stretched. Every value of a chart stands also in a table or list on the page |
| `.grp`, `.upd` | Group and second level | Both are `details` |
| `.verdict`, `.mini`, `.chain`, `.tl`, `.quad`, `.reps` | Finding page | The same tones on the item: `live`, `half`, `gap1`, `stop1`, `ok1`, `off` |
| `.stay`, `.aside.follow` | The bar and the work side that stay in view | From 1024 px wide and 640 px high |
| `.steps4`, `.stream`, `.write` | State, discussion, comment | |
| `.kan`, `.lane`, `.card` | Board | Only tasks, never findings |
| `.job` | One update in My work | Date, update, what it is about, command, machines, restart |
| `.drawer`, `.bulk` | Beside the list, actions for a selection | |
| `.flash`, `.note`, `.empty` | Message, fact, nothing to show | |
| `.gate` | Before the sign-in | |
| `.tabs` | Parts of one thing: a machine, a detection | Each has an address. A word in amber when somebody should look |
| `.steps` | Pages of one form in their order | A finished step leads back |
| `.form`, `.fsec`, `.f`, `.f2` | Form, section with its title at the side, field, fields in a row | Error above the field, hint below it. What the form does stands beside it, not below |
| `.ways`, `.way` | One of several ways, with a line that says what it does | Its own fields stand in `.inner` and always show |
| `.fbar`, `.toks`, `.gbar`, `.pager` | Filters, what is set, count with its tools, pages of a list | |
| `table.sel`, `.pick`, `[data-all]` | A table whose rows can be selected | The bar for the selection has one main button |
| `.work-on` | Work that takes a while | A sentence with the number, a bar, "Show the current state" |
| `.prints` | Fingerprints under each other | Blocks of four |
| `.tline`, `.day-h`, `.heat` | Time line, day, 14 days as squares | An amber line below a square: somebody should look |
| `.nights` | The last 30 scans of a machine | Full is read, half is read less well, hatched is not checked |
| `.stages`, `.log`, `.ln-r`, `.cure`, `.runs` | Log of a machine | Never the output of a command or the content of a file |
| `.say3` | One of the ten answers to "why not" | Four tones: has it, does not have it, not known, see there |
| `.layers` | A machine from outside to inside | A part has the colour of its worst finding |
| `.week7`, `.filet`, `.leaf`, `.rpart` | Days of a schedule, kind of a file, small page, section of a report | |
| `.qa` | A question of the review | Amber until it is answered |
| `.oops`, `.band-top` | Page of an error, band above every page | |
| `.to-stop`, `.band-top.stopped` | Stop of everything: the button in the head, the bar above every page | The bar is amber and hatched like everything that nobody checked. The button is not red: red is for what is proven |
| `.check`, `.checks` | A box with one word, several in a line | When it has to say what it does, it is a `.way` |
| `.wall` | Screen in a room | No link |
| `.a4`, `.cover`, `.about`, `.decide` | A page of a report, in `paper.css` | |

**Icons.** A page carries the symbols that it uses and points to them: `<svg class="i" aria-hidden="true"><use href="#i-flag"/></svg>`. An icon stands beside a word. Alone it needs a label.

## 5. The pages

**Start views.** Five lists of blocks in the order of `audiences.md` 1.3 to 1.8. A block is one function in `src/start.py`, for example `used_table`, `causes`, `figures`, `waiting`, so the views cannot disagree.

| View | Blocks in this order |
| --- | --- |
| Management | Answer with a picture, four figures, used by attackers in plain words, who needs help, promises, 12 weeks, risks carried on purpose, reports |
| Programme | Four figures with late first, tasks by team, urgent updates and who has them, why the number moved, groups by late work, closed in time by rule and importance, decisions, not checked by cause |
| Security | Board, new since the last visit, used in attacks, one CVE, install first, not checked, 24 hours, content |
| My work | Updates of the team with their task, installed and waiting for a check, what could not be read, closed |
| Audit | Population with its sum, coverage by month with gaps, own policy, accepted risks, closed findings with their proof, changes by people |

- Management has no CVE number, no score and no command. Audit has no colour as judgement and no chart.
- In My work a task and its update are one entry. The date on the left is the date of the task. Findings without a fix do not stand there.
- The board above the Security view is block 17. It is the one picture that the owner chose, and the list of the contract follows below it.

**Findings.** Two levels in the address, `group=owner&then=fix`. The four numbers of a group are always exposed, used in attacks, late, not checked. The first three count findings, the last one machines. Groups are open when there are ten or fewer. Order is urgency: proven and used in attacks, used, exposed and late, exposed, late, all. A link opens the finding, or the drawer when "Open beside the list" is on. The drawer takes every element with `data-part` from the page of the finding. The server may answer a request with the header `X-Part: drawer` with those parts alone. Without a script the switch is not there, and the page of the finding opens.

**One finding.** Head with the facts, then the bar that stays: verdict, parts of the page, state and date, "Check again". Main column: verdict with the short chain and the fix, how the verdict was reached, attacks, reports and tickets, details. At the side: work, then comments and changes in one stream that can be narrowed. On a phone "Work" is in the bar. States with a page of their own are in `index.html`: used in attacks, code public, unknown with the way to a clear answer, not exposed, version unknown, banner only, by version, risk accepted, not checked since, repaired.

**One CVE.** Three numbers: have it, not known, do not have it. Then every machine under one of the answers of `audiences.md` 3.6, each with its reason, then attacks and reports. Not known has its own number, amber, and is never added to "do not have it". A CVE that nobody has gets the same page.

**Work.** The board and the list show the same tasks. "Move to" is a menu of buttons and offers To do, In progress and Waiting for a check.

**What a page of the sample is in the console**

| Here | Address |
| --- | --- |
| `start-management.html` and the others | `/?view=management` |
| `start-security-unit.html` | `/?view=security&board=unit` |
| `findings-machine.html` | `/findings?group=machine` |
| `findings-used.html` | `/findings?attacks=exploited`, the others in `FILTERS` of `src/findings.py` |
| `finding-….html` | `/findings/{id}` |
| `cve-2023-4911.html` | `/cve/CVE-2023-4911` |
| `board.html`, `tasks.html` | `/tasks?as=board`, `/tasks` |
| `actions.html#…` | A form with `method="post"`. That page says for each button what happens, who may, and the message |
| All others | `PAGES.md` |

## 6. Words

- Say what happened, then what to do next. Short main sentences. No exclamation mark, no emoji, no em dash.
- Fixed words: Exposed, Exposed by version, Exposure unknown, Version unknown, Not exposed, Potential, Risk accepted, Resolved. In Management: open to attack, old version, not known.
- Four answers about attacks: **Used in attacks, Exploit code public, No report found, Not known.** Never "not exploited", "safe" or "no threat". Beside it always: "This says what attackers use elsewhere. It does not say that you were attacked."
- "Not checked" is a machine, "not read" is a value, "not known" is an answer, "unknown" is a verdict. Never one for the other.
- "Late" for a date that has passed. "Closes 9 findings". "Install", "check again", "accept the risk". A button says what happens, with the number where there is one.
- To do, In progress, Waiting for a check, Done. "3 of 8 proven".
- A sentence that says no names its source: "No report of attacks was found in 4 sources, last read today."
- Never "clean", "secure", "passed" or "compliant". Say "nothing open".
- What no person has read says so: "Proposed by Provaset. No person has read it yet". A TRUV.IS report is linked only with proof of active use of that CVE, and is named as source beside the CISA list.

**Sentences are made by rules**, so that they fit every estate. The rules are the code: `management`, `programme` and `my_work` in `src/start.py`, `verdict_box` and `chain` in `src/finding.py`. A part of a sentence is left out when its number is zero. Up to twelve a number at the beginning of a sentence is a word.

## 7. Numbers, dates

| What | Form | Example |
| --- | --- | --- |
| Number | Comma for thousands, no rounding, no K | 3,434 |
| Part of a whole | "of", never a percentage alone | 38 of 500 |
| Change | Sign with a true minus, and since when | +9 since 26 November, −10 |
| Time | UTC, 24 hours, said once per table or sentence | 25 Dec, 05:12 UTC |
| Date in a table | Day and short month, the year only when it is another one | 8 Nov, 2 Jan 2027 |
| Date in text | Day, month, year | 2 December 2026 |
| Due | Date and distance | 2 Jan 2027 in 8 days, 8 Nov, 47 days late |
| Zero | Quiet, in third ink. An empty value says why | 0, No date |
| Version | The part that differs is strong. A number is never split | 2.36-9+deb12u**1** |

## 8. States

Every page needs: normal with 41 and 500 machines, nothing yet, no match, working, refused input, an action that worked, an action that was refused, data that is old, and no right to do it. All of them are drawn, `index.html` lists them behind their page. A button that a role may not use is left out, and the page says who may when that matters.

## 9. The script

`app.js` reads these attributes and nothing else: `data-set` (the look), `data-tip`, `data-m`, `data-copy`, `data-select`, `data-item`, `data-count`, `data-noun` (the words for one and for many of a selection), `data-all` (the box that selects a table), `data-beside`, `data-open`, `data-part`, `data-full`, `data-pos`, `data-up`, `data-down`, `data-close`, `data-find`. The class `js` on `<html>` shows `.js-only` and hides `.no-script`. Keys: `/` search, `[` and `]` previous and next, Escape closes. `data-live` on `.work-on` holds the address that the console asks every two seconds. The samples do not ask. In the samples the look is taken from the address (`?palette=kiln&theme=dark&density=compact`) or from this browser. In the console the server writes it, and `store()` goes away.

Used without a fallback: `light-dark()`, `:has()`, container queries, `color-mix()`. `::details-content` keeps the filters open on wide screens, and a browser that does not know it gets them opened by the script.

## 10. For the templates

- No `style` attribute, no inline script, no request to another host. `src/parts.py` refuses a page that breaks this, that has an id twice, an em dash or a banned word. The same test belongs into Go.
- Text of machines, feeds and people is hostile. It goes through the escaping of `html/template`. `<wbr>` in a machine name and the strong part of a version are added by the template.
- The browser asks for `themes.css`, then for `/theme.css` with the block of the organisation when there is one, then for `app.css`.
- A link to another site has `rel="noreferrer"`. The console never opens it.
- In a table that repeats a head below each group, the head is part of each table, so a screen reader names the columns.

## 11. Open points

1. **By version and red.** `docs/CONSOLE_UI.md` U1 and the printed reports show it with a red ring. Here it is a violet grey and half. The reports should follow.
2. **Units** need tags with a name in front (`unit:finance`). Machines without one stand under "No unit".
3. **Importance** of a machine is used in the table of closed findings and in the due dates. The samples set it by tag.
4. **"Used" in the four numbers** counts exposed and by version. Findings that are used in attacks and undecided are named in a sentence: "On 7 more nobody can tell yet".
5. Values of the sample that are assumptions: 14 days for flaws that attackers use, 15, 30, 90 and 180 by priority, a session of 30 minutes, five attempts to sign in.
6. The block for Management shows 12 weeks as weekly points. The contract asks for 90 days with machines checked. The columns show the machines that were **not** checked, because that is what a reader has to know.

## 12. Checked

With Chromium, under the Content Security Policy of the console, on 25 December 2026. "No problem" means what the tools below look for. The runs found faults, which were repaired, and the pages concerned were run again.

- **Contrast** of the tokens on every surface of every theme, light and dark: `src/themes.py`, and it stops the build. Contrast of every text on the page against what lies behind it: lowest 4.90.
- **axe-core 4** (WCAG 2.0 to 2.2 A and AA, best practice): all 891 pages in harbour light at 1440 px and in cobalt dark at 390 px. 40 main pages of the second part and 22 of the first one in every theme, light and dark, at 1440 px with every fold open.
- **Width, cut text, overlap, targets of 24 px, smallest text 11 px**: 245 pages of the second part at 360, 768, 1024, 1280 and 1600 px, 110 of the first part at these widths and at 1920 px, with every fold open. Links inside of a sentence are smaller than 24 px, which WCAG allows.
- **Reports**: each of the 22 sheets fits on A4.
- **Links**: about 121,000, none leads to a page or a part that is not there. No request to another host, no error in the browser.
- **Without a script**: 245 pages of the second part and 110 of the first at 1440 and 390 px. Groups, menus, filters, the sections of the report builder and the lines of a log work, and nothing is shown that needs the script.
- **Keyboard**: 27 pages, every stop has a ring and is in view, the skip link is the first. The drawer takes the focus, closes with Escape and gives it back.

**Not tested:** a screen reader, a real phone, Firefox and Safari, forced colours, printing, text at 200 percent, machine names of 180 characters, more than 500 machines (the bar in place of marks above 1,500 is a rule here and has not been drawn). The commands for a machine were not run. Nothing here asks a server: the live log, the progress of a scan and the preview of the builder are drawn states. No user has seen the pages.
