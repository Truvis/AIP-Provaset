# Browser tests of the console pages

They open the pages of a running console that shows sample data (`internal/tools/consoledemo`), so no machine, key or database is needed. Both scripts build and start it themselves, on a free port of 127.0.0.1. `--base=http://localhost:8041` takes one that runs already.

```
node lab/console_ui/check.js                            every page at 360, 390, 800, 1100, 1280, 1440 and 1920 px, light and dark
    --area vulnerabilities                              only the pages of one file in pages/
    --part /cve/                                        only addresses with this text
    --widths 1440,390                                   only these windows
    --shots DIR                                         keep a picture of each view
    --no-script                                         without JavaScript, and then without axe-core
    --jobs 2                                            tabs at the same time, 3 without it
node lab/console_ui/behave.js [area ...]                the jobs of a person: with a script, without one, with the keyboard, on a phone
node lab/console_ui/pictures.js [name ...]              takes the pictures of README.md again, into docs/images
```

The first two end with status 1 when something is wrong and 2 when they could not run.

| File | What |
| --- | --- |
| `pages/<area>.js` | The addresses of an area: `path`, and where they differ `size` (`1`, `1w`, `3`, `41`, `500`, `none`, `setup`), `as`, `open` (more of `/demo/open`), `status`, `steps`, and `refused`, the status after the steps. `old: true` stands at a page that still has its content of before design A: cut text is not looked at there |
| `behave/<area>.js` | What the pages of an area do, one line for each promise |
| `check.js` | What is checked on each page: what sticks out of the window or is cut, inline styles and scripts, two things with one id, icons and places that are not there, a dash as a pause, errors of the script and of the Content Security Policy, requests to other hosts, WCAG 2.2 AA with axe-core (1440 and 390 px) |
| `pictures.js` | What is in each picture of README.md, light and dark. The console runs with `--pictures`: no person has read a check or approved version data, as it is today, and the one server is a real scan of a Debian 13 with the kernel whose flaws were read |
| `answers.py` | Makes that server from the report of such a scan: `internal/console/demo/sample/pictures.json`. Its comment says what to scan. Do it again when other builds of the kernel were read, and then the pictures |
| `browser.js` | Starts the console, finds Playwright and axe-core |
| `checks.js` | What `lab/console_browser` checks on a page with real machines. Not used here |

What has to be there: Node 22, Playwright with its Chromium (`require("playwright")` or `NODE_PATH`), and axe-core 4. axe-core is not part of the repository (MPL-2.0): `PROVASET_AXE` names a copy of `axe.min.js`.
