# Building a page of the console

For the people who turn the drawings of this directory into pages of `internal/console/web`. `README.md` says how things look and which words are used, `PAGES.md` which drawing belongs to which address, and `docs/CONSOLE_API.md` section 6 how a handler, a form and a filter work. This file says which part of the code is there for what, how a page is added, and how it is tested and looked at.

The frame, the styles, the themes, the fonts, the icons, the script and the shared parts are those of this directory already. All pages of version 1 stand on them in a first, plain way: the parts are right, the layout of many pages is still the old one. What is left is one page after the other: give it the layout of its drawing, add the blocks that are missing, and build the pages that do not exist.

## 1. Who writes where

Every area has files of its own. Stay in those of your area, and nobody meets anybody.

| Area | Templates `templates/pages/` | Handlers `pages_*.go` | Routes `routes_*.go` and `testdata/routes/*.txt` | Tests | Partials | Browser tests `lab/console_ui` |
| --- | --- | --- | --- | --- | --- | --- |
| Start | `start/` | `start`, `start_blocks.go` | `dashboard` | `start_test.go` | `start.html` | `pages.js` |
| Findings, fixes, exceptions, one CVE | `findings/` | `findings`, `finding`, `selection`, `fixes`, `closed`, `exceptions`, `exception`, `filters`, `cve`, `flaw_parts.go` | `findings` | `findings_test.go`, `fixes_test.go`, `cve_test.go` | `findings.html`, `flaw.html`, `chain.html` | `pages.js`, `pages_work.js` |
| Machines, access, keys, discovery | `machines/` | `machines`, `machine*`, `access`, `hostkeys`, `credentials`, `import`, `discovery` | `machines`, `credentials`, `discovery` | `machines_test.go` | `access.html` | `pages_access.js` |
| Scans, schedules, logs, stop | `scans/` | `scans`, `scan`, `schedules`, `stop` | `scans`, `schedules`, `log_pages` | `scans_test.go`, `pages_stop_test.go` | `access.html` | `pages_access.js` |
| Work, activity | `work/` | `tasks`, `tasks_new`, `comments`, `forme`, `activity` | `tasks`, `activity`, `work` | `work_test.go`, `routes_work_test.go` | `work.html` | `pages_desk.js` |
| Reports | `reports/` | `reports`, `report_form`, `report_builder`, `report_library`, `report_custom` | `reports` | `reports_test.go` | `reports.html` | `pages_office.js`, `pages_desk.js` |
| Detections, review, content | `detections/` | `detections`, `detection_runs`, `quality`, `review`, content in `settings` | `detections`, `review` | `detections_test.go` | `detections.html` | `pages_work.js`, `pages_settings.js` |
| Settings, account, own reports, walls | `settings/` | `settings_start`, `settings`, `users`, `teams`, `notifications`, `report_settings`, `look`, `walls`, `own_reports`, `audit`, `about`, `account` | `settings`, `account`, `look`, `wall`, `own_reports` | `settings_test.go` | `settings.html`, `people.html` | `pages_office.js`, `pages_settings.js` |
| Before the sign-in, search, errors | `gate/` | `gate`, `search` | `account`, `system` | `gate_test.go` | `people.html` | `pages_office.js` |

Also by area:

- **Styles** that only the running console needs: `static/console/<number>_<area>.css`. The files are joined to `console.css` in the order of their names. No colour stands there, only the tokens of `themes.css`.
- **Script**: `static/script/<number>_<area>.js`, joined to `app.js` in the same way. It uses `P` from `00_base.js` and begins with `P.ready(() => { ... })`.
- **The walk with real services**: `internal/console/routes_<area>_test.go`. Each has steps of `TestEveryRoute`.

Everybody shares these. Add to them, and change nothing that is there without telling the others:

| File | What |
| --- | --- |
| `design/app.css`, `design/themes.css`, `design/icons/`, `design/fonts/` | The design. See section 6 |
| `templates/base.html`, `partials/frame.html`, `frame.go` | The frame |
| `partials/marks.html`, `lists.html`, `forms.html`, `messages.html`, `parts.html`, `charts.html` with `view.go`, `components.go`, `forms.go`, `parts.go`, `charts.go` | The parts |
| `visitor_test.go` | What every Go test of a page uses |
| `render.go`, `routes.go`, `static.go`, `icons.go` | The machinery |

A part that two areas need goes into a file of an area with a clear name first. It moves to the shared files when the second one uses it.

## 2. Which part for what

A partial names the Go type that it takes in the comment above it. The markup is that of `parts.html`: `TestPartsAreTheDesign` holds both together. No handler and no page writes markup of a part by hand when there is a partial for it.

**Around the page.** Nothing to do: `Render` builds it.

| What | Where it comes from |
| --- | --- |
| Navigation, pages of an area, bar of the phone | `navigation` and `settings` in `frame.go`. An entry is there when its page has a handler and the role may open it. So a new page appears by itself, and a page that is not built leads nowhere |
| Search, last scan, not checked, age of the content, stop, look, account | `Frame` and `Look` of the `View` |
| Pinned views, number of things for the person | `Frame.Pins`, `Frame.ForMe` |
| The bar of a stop | `Frame.Stop`, partial `stopped` |
| The list of the settings at the left | `side`, for each page whose entry is in `settings` |
| A band above the page, such as "The detection content is 9 days old" | The page defines `above` with `<div class="band-top" role="note">` |
| Palette, light or dark, density | The attributes of `<html>`, written by the server from the account, or from the cookie `__Host-look` before the sign-in. Nothing flashes, and nothing in a page has to care |

**Words and marks in a cell** (`marks.html`)

| Partial | Takes | From |
| --- | --- | --- |
| `verdict`, `verdict-icon` | The name of a verdict | `shown .Finding`: an exposed finding from version data is "Exposed by version" |
| `attacks` | `used`, `code`, `none`, `unknown` | Four answers and no fifth |
| `kev`, `not-listed` | A word, nothing | While the data of a list only know the list of CISA |
| `prio` | `model.Level` | |
| `ver` | `Version` | `versions a b`: the part that differs is strong |
| `host`, `host-text`, `host-plain` | `Host` | `host name href` |
| `due` | `Due` | `due $.Now .Finding` |
| `who`, `avatar` | `Person` | `person name`, `team name` |
| `owner`, `owners` | A name, several | |
| `mark` | `Mark` | `mark "Login failed" "no-read" "attend"`: text, icon, kind |
| `chip` | `Chip` | At the head of a page and on cards, not in lists |
| `zero`, `strong`, `none` | A number, a number, nothing | |
| `fp`, `marked`, `exception-kind`, `stp` | `Fingerprint`, `[]Piece`, a kind, a step of a scan | |

**Lists** (`lists.html`): `filters` (`FilterForm`), `saved` (`[]SavedLink`), `export`, `columns`, `columns-head` (`[]Column`), `pager` (`newPager`), `bulk` (`Bulk`), `pick`, `pick-all`, `crumb` (`Bar`, with previous and next), `group` (`Group`) and `update` (`Update`) for the two levels, `numbers-of` for the four numbers of a group (`groupNumbers`).

**Forms** (`forms.html`): `field` (`Field` from `Form.Field`), `input` for a field without its label, `choice` and `way` (`Choice`), `pills` (`Pills`), `checks` (`[]Choice`), `hidden`, `seg` (`Segments`, a choice of views). `refused` in `messages.html` is the summary of a refused form.

**Messages** (`messages.html`): `flash`, `note` (`Note`), `empty` and `nothing` (`Empty`, on a page and inside of a panel), `cmd` (`command`), `kv`, `facts` (`[]Pair`), `rows` (`[]Line`), `working` (short work in one line), `work` (`Work`, longer work with a bar), `what` (the small question mark), `button`.

**Things of a page** (`parts.html`): `tabs`, `steps`, `todo`, `points`, `dots`, `prints`, `week` with `week-days`, `next-runs`, `question`, `leaf`, `toc`, `order`, `swatch`, `codes`, `tline` (`[]Event`), `log-line` (`LogLine`), `stages` (`[]Stage`), `why` (`Why`). `log-line`, `log-row`, `stages`, `why`, `tline`, `chip`, `attacks`, `pills` and `leaf` are ready and few pages use them yet.

**Pictures** (`charts.html`): `bar` (`newStack`), `chart` (`newLine`, `newColumns`, `newBridge`), `cells` and `marks` (`[]Tick`), `key` (`[]TickKey`), `nights` (`Strip`), `numbers` (`Numbers`). Every number of a picture stands in a table or a list on the page too: `numbers` makes that table.

**A verdict** (`chain.html`): `chain` and `mini` (`newChain`), `reads`, `said`, `tone`. **A detection**: `decides`.

**Icons**: `{{template "i-pin"}}`, or `{{template "icon" (mark "" .Icon "")}}` for a name in a value. There is one for each symbol of `icons/all.svg`. `Render` writes the drawings that a page uses into it once. An icon that does not exist stops the start of the console and the tests.

**Plain markup without a partial**: panel `.p` with `.p-h`, table `table.stack` with `data-l` in each cell, head of a page `.ph`, grid `.grid`, section of a form `.fsec`. Copy it from `parts.html`.

## 3. Adding a page

1. **Route.** The line is in `routes_<area>.go` already when it says `Coming: true`. Replace that with `Handler: s.taskList`. For the thirteen addresses in italics in `PAGES.md` add a line. Then `go test ./internal/console/web -run TestRouteTable -update` writes the file of your area in `testdata/routes`, and `TestRolesOfSection5` wants to know who may open it.
2. **Handler** in `pages_<area>.go` with a type for the data of the page. It calls services and puts what they say into the types of the parts. No number comes from anywhere else. Where no service gives a number, leave the block out and write that into `PAGES.md` section 10.
3. **Template** `templates/pages/<area>/<name>.html`. The name is unique over all areas. It defines `content` and begins with `{{template "flash" .Flash}}`.
4. **End** with `s.Render(w, r, http.StatusOK, "<name>", "Title", data)`, or after a change with `s.Done(w, r, "/tasks/"+id, Flash{Lead: "The task is stored."})`.
5. **Navigation**: an entry of `navigation` or `settings` with your address appears by itself. A page below it is found by its address. When it belongs to another entry, its data has a method `Place() string`.
6. **Tests**, section 4.
7. **Look at it**, section 5.

```html
{{define "content"}}{{template "flash" .Flash}}{{with .Data}}
<header class="ph"><div><h1>{{.Head}}</h1><p class="sub">{{.Sub}}</p></div>{{if $.Can "operator"}}<div class="acts"><a class="btn main" href="/tasks/new">{{template "i-plus"}}Make tasks</a></div>{{end}}</header>
{{template "filters" .Filters}}
{{if .Empty}}{{template "empty" .Empty}}{{else}}<section class="p"><table class="stack"><thead><tr><th scope="col">Task</th><th scope="col">Due</th></tr></thead><tbody>
{{- range .Rows}}<tr><th scope="row" class="n"><a href="{{.Href}}">{{visible .Title 200}}</a></th><td data-l="Due">{{template "due" .Due}}</td></tr>{{end}}</tbody></table>{{template "pager" .Pager}}</section>{{end}}
{{end}}{{end}}
```

**What the server says to the template**: `.Data`, `.Can "admin"`, `.Opens "/tasks"` (is this page built, and may the role open it), `.Role`, `.Principal`, `.Now`, `.Flash`, `.Look`, `.Here`. Ask `.Opens` before a link to a page that somebody else builds: the link is there from the day on which the page is.

**A drawer** beside a list. The page of the thing marks its parts with `data-part="name"`. The list writes `{{template "drawer"}}` once, and its links have `data-open` with the address of the page in `data-full`. The script asks for that page with the header `X-Part: drawer`. The server then renders the content alone, with the drawings of its icons, and the script takes the marked parts. Without a script, or without the box "Open beside the list" (`data-beside`), the link opens the page.

**A selection.** The form around the list has `data-select`, each row `{{template "pick" ...}}`, and the partial `bulk` follows the table. Each group of the list can have a box for all of it (`data-all`). Without a script the bar is there at once and says "With the selected findings".

**Something that goes on.** `data-poll` on a part with an id asks for the page again and replaces that part. A scan has more: `data-progress` names an address with numbers, and `data-refresh` marks the parts that are taken from the page itself (`docs/CONSOLE_API.md` 6.7). The requests say `Provaset-Live: 1`, so they do not make a session live longer. The partials `working` and `work` do all of it, and offer "Show the current state" without a script.

**What a page never does.** The build and the tests refuse most of it.

- No `style=`, no `<style>`, no inline script, no `on...=`, no address of another host. The Content Security Policy blocks them. A size of a picture is an attribute of a drawing: see `charts.html`.
- No `template.HTML`. Text from a machine, from content or from a person goes through `visible` or `title`, an address through `link`.
- No class that no style sheet has: `TestTemplatesUseTheDesign`. No colour outside of `themes.css`.
- No em dash. The browser tests have a list of words that a page never says (`checks.js`). The words of the drawing are the words of the page.
- Unknown is not zero and not good. A list that is empty says how many machines were not checked.
- No control that needs a script. What only a script can do has the class `js-only`.
- No link that changes something. That is a form with POST.

## 4. Testing it

| Test | What to do |
| --- | --- |
| Every page in seven estates, two of them with hostile text | Add the addresses with every state to the list of your area: `samplePages`, `fixPages`, `accessPages`, `reportPages`, `settingPages`, `detectionPages`, `searchPages`. For a new area write such a list and `openEverywhere(t, pages)` or `openForAll(t, pages, nil)` |
| What a person reads, and what a form does | `v := visit(t, demo.Options{}, "j.hale")`, then `v.get("/tasks").has(t, 200, "3 tasks")`, `v.post(path, form)` and `v.as("l.costa")`. A test for each form: right, wrong, and by somebody who may not |
| With real services | A step in `internal/console/routes_<area>_test.go`. `TestEveryRoute` fails for a route that nobody calls. `TestWalk` opens every page that a link leads to and fails for an empty field |
| The API | A part of the page that the API has too is the same type of `core`. `docs/openapi.yaml` is made with `-run TestOpenAPI -update` |
| In a browser | Name each state in `lab/console_ui/pages_<area>.js`: `{ name, open, path, design }`. What it does goes into `behave_<area>.js` |

```
nice -n 15 go test ./internal/console/web                       about two minutes on a computer with nothing else to do
nice -n 15 go test ./internal/console -run 'TestEveryRoute|TestWalk'
nice -n 15 node lab/console_ui/run.js --pages 'tasks*' --widths 1440,390 --themes light,dark
nice -n 15 node lab/console_ui/behave.js
```

`run.js` checks each page at 1440, 1024 and 390 px, light and dark: too wide, text that is cut, contrast, size of targets, requests to other hosts, errors in the console of the browser, and axe-core (`PROVASET_AXE` names a copy of `axe.min.js`). `--js off` opens it without JavaScript.

A page that is built as it is drawn gets a number in `least`: how many percent of the outline of its drawing have to be there. From then on the comparison counts, and `--diff` prints what is missing. The pages of the first, plain move have none.

## 5. Looking at it

```
go run ./internal/tools/consoledemo                              then http://localhost:8041/demo
/demo/open?size=500&as=j.hale&next=/findings                     sizes setup, none, 3, 41, 500. The options are in docs/CONSOLE_API.md 6.6
node lab/console_ui/run.js --pages 'finding-*' --beside DIR      a picture for each: the page at the left, its drawing at the right
```

Look at 3, 41 and 500 machines, light and dark, 390 and 1440 px, at the rows compact and at one more palette. The drawing has the last word on order, sizes and words. The data may differ, because the sample of the console has other numbers than the one of the drawings.

## 6. Changing the design

The files of the console are copies, and `TestStaticIsTheDesign` fails when they differ:

```
cp design/app.css design/themes.css internal/console/web/static/
cp design/icons/all.svg design/icons/logo.svg internal/console/web/static/icons/
cp design/fonts/* internal/console/web/static/fonts/
```

1. A part that no drawing has is drawn first: in `src/`, with the parts that are there, and as an entry of `parts.html` (`src/sheets.py`). Then `python3 design/src/build.py`, `python3 design/src/check/links.py` and `node design/src/check/check.mjs`.
2. A new class goes into `app.css`, below the section where it belongs. `static/console/` is for what no drawing can have, such as the mark of the sample data.
3. A colour is made by `src/themes.py`. Nobody writes one by hand.
4. `design/app.js` is the script of the drawings and not that of the console. Its attributes mean the same.
5. Write into `PAGES.md` what differs from the drawing, and why.

## 7. What is different from the drawings today

| What | Why |
| --- | --- |
| Entries for Logs, "Attack data" and "Log of the console" are not there | They appear with their pages. The addresses of the logs and of "why not" are in `routes_log_pages.go` with `Coming`: give one a handler, and the tab, the links and the buttons that lead to it are there |
| Lists say "Used" and "Not on the CISA list" about attacks | The four answers of `attacks` need the services of `docs/CONSOLE_NEXT.md` N11 |
| The page of a flaw calls no machine clear | Why a machine has no finding is known when the services of N13 are there. Then `cveAnswers` in `pages_cve.go` takes them |
