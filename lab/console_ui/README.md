# Browser tests of the console pages

They open the pages of a running console that shows sample data (`internal/tools/consoledemo`), so no machine, key or database is needed. Both scripts build and start it themselves, on a free port of 127.0.0.1. Tests with the real binary and the lab containers are another set.

```
node lab/console_ui/run.js                              every page, 1440, 1024 and 390 px, light and dark
    --pages findings,overview-*                         only these
    --widths 1440 --themes light                        only this window
    --palettes harbour,cobalt                           in these colours, not in those of each person
    --colours                                           axe-core looks at colours alone, which is quick
    --shots DIR                                         keep a picture of each view
    --beside DIR                                        a picture of each page beside its drawing
    --diff                                              print where a page differs from its page of the design
    --form                                              compare tags and classes, not the words
    --js off                                            without JavaScript, and then without axe-core
    --no-axe                                            without axe-core
    --jobs 2                                            tabs at the same time, 3 without it
node lab/console_ui/behave.js [name ...]                what the pages do: forms, drawer, look, keys, sessions, no JavaScript
```

Both end with status 1 when something is wrong and 2 when they could not run.

| File | What |
| --- | --- |
| `pages.js` | Every page and state that is opened, with its page of the design. **Add yours here** |
| `pages_work.js`, `behave_work.js` | The same for the pages about the work on findings: fixes, exceptions, closed findings, saved filters, search, detections, review |
| `pages_office.js`, `behave_office.js` | The same for reports, planned reports, templates and brands, the settings, the account, first start, sign-in and the error pages |
| `pages_desk.js`, `behave_desk.js` | The same for the board, tasks, "For me", the activity, and the report builder with its basket |
| `pages_settings.js`, `behave_settings.js` | The same for what came with version 2 to the settings and detections: the list of the settings, teams, the look, wall screens, own reports, about, the quality and the runs of the detections |
| `pages_access.js`, `behave_access.js` | The same for machines, "Add a machine", import, access, host keys, SSH keys, discovery, scans and schedules |
| `pages_gaps.js` | What keeps a console from saying that all is well, on every page that has to say it: containers, a release without support, files of the content that cannot be used, a clock that ran ahead. And two people on one page |
| `behave_keys.js` | The console with the keyboard alone: from the sign-in to an accepted risk, menus, and whether every stop has a name, a mark and is in view. And hostile text in every field that a person fills |
| `checks.js` | What is checked on each: width, cut text, menus that open outside of the window, contrast, size of targets, ids, banned words, links that change something, the mark for sample data, errors in the console (a violation of the Content Security Policy is one), requests to other hosts, axe-core |
| `compare.js` | Turns the `main` of two pages into outlines and compares them. It counts how much of the design is there, in any order. `--diff` prints the lines in their order |
| `behave.js` | One function per behaviour |
| `browser.js` | Starts the console, serves `design/`, opens a page of the sample |

`design` names the drawing of a page or a state, a file below `design/`. A page that is built as it is drawn gets a number in `least`: how many percent of the outline of the drawing have to be there. Without `least` the drawing is there for `--beside` and `--diff` alone. The pages of the first, plain move onto the new design have none (`design/BUILDING.md`).

What has to be there: Node 22, Playwright with its Chromium (`require("playwright")` or `NODE_PATH`), and axe-core 4. axe-core is not part of the repository (MPL-2.0): `PROVASET_AXE` names a copy of `axe.min.js`. `PROVASET_DESIGN` names another directory with the pages of the design, for example the one with all sample machines.
