# The web console in a real browser

`node lab/console_browser/run.js` (or `make console-browser`) does what a person does with a new console: it starts the real image from `examples/console/docker-compose.yml` with its self-signed certificate, opens it in Chromium, and works through everything with real machines and version data of the real public lists. No page is asked for its data. What a page says is read from the page, and the commands that it shows are copied with their button and typed on the machines.

| Step | What a person does and sees |
| --- | --- |
| `start` | The browser warns. The fingerprint in the log is that of the certificate. The token from the command that the page shows, the first admin, every page while there is nothing yet |
| `code`, `people`, `messages` | The one-time code, read from the picture of the QR code. A user of each of the six roles with a password for one use, a team, and what the server refuses to each of them. A webhook with its signature, a mail server |
| `machine` | The first machine in five steps: a wrong address, the commands twice, a wrong host key, the right one, with everything that the machine prints pasted by the keyboard, the access check, the first scan on a page that moves on its own |
| `exposed`, `task`, `fix` | The exposed finding with its chain. A task from its update for a person of the team, comments with a mention, "for me", messages without the text of a comment. The update from the page, installed with `apt-get` from the servers of Debian. The scan sets the task to done, with before and after |
| `off`, `hostkey` | A machine that is off keeps its findings. Another host key: compared by an operator, trusted by an admin, once with its history and once as a new machine |
| `import`, `host-keys`, `scan-all` | A list of 20 lines with 5 bad ones, 12 keys compared at once, a scan of 18 machines: some repaired, some protected by a setting, one without version data, one web server, three that never answer |
| `discovery`, `schedule` | A search of the network. A schedule that starts a scan by itself |
| `logs`, `why not`, `bundle`, `activity` | The log of a machine with its filters and what a viewer sees of it. What was read. The page of a flaw and the page "why" of each machine, which have to give the same answer. A support bundle without names, keys or outputs. The time line by day, machine and person |
| `exception`, `bulk`, `filter`, `search`, `due-dates`, `exports`, `drawer` | An accepted risk and its end, an owner for several findings, a saved view that others see and that is pinned, the search, dates, every export with as many rows as the page counts, a finding beside its list |
| `reports`, `builder`, `planned report` | All nine types from the form with its preview, every file of each. The HTML is opened from the disk without a network, the PDF is read and turned into pictures, Word and slides are read part by part. An own report from the builder with a text and the basket, as PDF, Word and slides, and a threat brief. A planned report that arrives by mail |
| `content`, `review`, `tokens`, `audit`, `password change` | A newer release with one more detection, a detection tried on a machine and approved, a token that works and is revoked, the log without a secret, sessions that end |
| `looks`, `wall`, `stop`, `roles` | Ten pages in seven looks, light and dark, and the colour of the organisation. The screen on a wall in four sizes, whose key opens nothing else. The stop in the middle of a scan: no connection one second later, and still in force after a restart. Every link that each role is offered has to open |
| `theme`, `phone`, `keyboard`, `no script` | All main pages dark and 390 px wide, an exception with the keyboard alone, the console without JavaScript |
| `agree` | The views of the start, the lists, the page of every machine, the updates, a report and the API count the same |

**The steps about findings, updates, exceptions and tasks (`steps_work.js`, `steps_desk.js`, parts of the others) are those of the pages before design A.** They have to follow the new addresses before this runs again. `steps_begin.js`, `steps_settings.js` and the steps `hostkey`, `host-keys`, `looks` and `wall` know the new settings, account and sign-in, and have not run since then: the steps between them wait for the other areas.

On every page the rules of `lab/console_ui/checks.js` are checked: width, cut text, contrast, size of targets, words, no error in the console of the browser, no request to another host. And places without a value, numbers with the wrong word, and signs of a template.

## What is needed

- Docker with Compose, and rights to run a privileged container: one kind of machine has systemd inside. About 2 GB of memory for 16 small machines.
- Node 22, Playwright with its Chromium, and the modules `jsqr` and `pngjs`, which read the QR code (Apache-2.0 and MIT, not part of the repository). `PROVASET_JSQR` and `PROVASET_PNGJS` can name them.
- `openssl`, `unzip`, `pdftotext` and `pdftoppm` (poppler-utils), and Python with the packages of `pipeline/`. `PYTHON` names another one.
- The image of the console from `make docker`, the machines of `lab/run.sh`, and the one with systemd:

  ```
  docker build -f lab/console_browser/machine/Dockerfile -t provaset-cbr/machine:lab lab/fixtures
  ```

- Version data: `make content-bundle` in a checkout without a release, so that nothing stands in `dist/content` that it would be compared with. Without `--bundles` the console has the studied detections only, and the steps that count on more findings fail.
  A release that is signed already can stand in the place of both: `--content DIR`, with its one public key in `DIR/keys`. The steps that need a second release cannot run with it.

```
make console-browser CONSOLE_BROWSER_ARGS="--bundles dist/bundles --shots /tmp/pictures"
node lab/console_browser/run.js --help
```

Behind a proxy that inspects TLS set `HTTPS_PROXY` and `PROVASET_BUILD_CA`, as for the images of the lab. The machines get to the package servers through it.

## To work on a page

`--keep` leaves everything there. The next run goes on with it, and names of steps run only these: `run.js --keep search drawer`. `--binary FILE` puts a program that was built here in the place of the one in the image. Every step leaves pictures of its pages in `views/` of the directory of the lab, also of the pages where it stopped. Look at them: a check finds an empty place, and not an odd sentence. `--remove` takes the lab away.

Everything has the name `provaset-cbr` in Docker, on the network 10.20.1.0/24, and port 9643 of this machine. `PROVASET_LAB_NAME`, `PROVASET_LAB_NET` (`10.20.7`) and `PROVASET_LAB_PORT` choose others, so that two labs stand side by side. The mail server, the chat and the way to the proxy listen on the first address of the network while a run is at work. A run takes about 16 minutes, the step `upgrade` another 7.

`PROVASET_LAB_TRY=FILE` adds steps from a file, to try something on a lab that was kept.

## An upgrade

The step `upgrade` puts this version in the place of an older one, on a data directory that people have worked with. It needs a lab that was made by the older version, with the older image, in a checkout of it:

```
node lab/console_browser/run.js --image provaset:old --bundles DIR --work /tmp/up --keep     # in the checkout of the older version
node lab/console_browser/run.js --image provaset:dev --bundles DIR --work /tmp/up --keep upgrade     # here
```

It reads everything that the older console says through its API, stops it, changes the image and nothing else, and asks again: machines, findings, exceptions, scans, schedules, keys, plans, and each file of each report with its SHA-256. Then every link that each role is offered, a scan with the keys of before, and newer content. A copy of the data directory of before stays in `data-before`. `PROVASET_LAB_PARTS="after everybody"` runs some of its parts again.

Exit code 0: everything as expected. 1: something is wrong. 2: it could not run.
