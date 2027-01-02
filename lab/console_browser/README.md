# The web console in a real browser

`node lab/console_browser/run.js` (or `make console-browser`) does what a person does with a new console: it starts the real image from `examples/console/docker-compose.yml` with its self-signed certificate, opens it in Chromium, and works through everything with real machines and version data of the real public lists. No page is asked for its data. What a page says is read from the page, and the commands that it shows are copied with their button and typed on the machines.

| Step | What a person does and sees |
| --- | --- |
| `start` | The browser warns. The fingerprint in the log is that of the certificate. The token from the command that the page shows, the first admin, every page while there is nothing yet |
| `code`, `people`, `messages` | The one-time code, read from the picture of the QR code. A user of each of the six roles with a password for one use, a team, and what the server refuses to each of them. A webhook with its signature, a mail server |
| `machine` | The first machine: a wrong address, the commands twice, a wrong host key, the right one, with everything that the machine prints pasted by the keyboard, the access check, the first scan on a page that moves on its own |
| `exposed`, `task`, `fix` | The vulnerability with what makes it apply. Who does it and until when, comments with a mention, messages without the text of a comment that lead to its page. The update from the page, installed with `apt-get` from the servers of Debian. A scan says what the update has closed and what waits for the next one from the maker, and the history keeps it |
| `off`, `hostkey` | A machine that is off keeps what was found. Another host key: compared by an operator, trusted by an admin, once with its history and once as a new machine |
| `import`, `host-keys`, `scan-all` | A list of 20 lines with 5 bad ones, 12 keys compared at once, a scan of 18 machines: some repaired, some protected by a setting, one without version data, one web server, three that never answer |
| `discovery`, `schedule` | A search of the network. A plan that starts a scan by itself |
| `logs`, `one cve`, `bundle`, `history` | The log of a machine with its filters and what a viewer sees of it. One CVE on every machine: its page, the vulnerability and the findings of the API have to give the same answer. A support bundle without names, keys or outputs. Who did what and when, at the machine and in the audit log |
| `exception`, `search`, `due-dates`, `exports` | An accepted risk and its end, and somebody who may only ask for it. The search with its suggestions. Dates by severity. The four files of "All data" with as many rows as the pages count |
| `reports`, `template`, `planned report` | The five reports from the page with its preview, every file of each. The HTML is opened from the disk without a network, the PDF is read and turned into pictures, Word and Excel are read part by part. What somebody chose, kept under a name, and a report about one CVE. A planned report that arrives by mail |
| `content`, `review`, `tokens`, `audit`, `password change` | A newer release with one more check, a check tried on a machine and approved by an invented person of the lab, a token that works and is taken away, the log without a secret, sessions that end |
| `looks`, `wall`, `stop`, `roles` | Ten pages in every colour, light and dark, and the colour of the organisation. The screen on a wall in four sizes, whose key opens nothing else. The stop in the middle of a scan: no connection one second later, and still in force after a restart. Every link that each role is offered has to open |
| `theme`, `phone`, `keyboard`, `no script` | All main pages dark and 390 px wide, a risk accepted with the keyboard alone, the console without JavaScript |
| `agree` | The dashboard, the lists, the page of every machine, a report and the API count the same |

Design A has no saved filters, no change of many vulnerabilities at once, no list beside a detail, no basket for reports and no page of its own for tasks or activity. The steps `filter`, `bulk`, `drawer` and `builder` went with them. What `why not` and `activity` proved stands in `one cve` and `history` now.

On every page the rules of `lab/console_ui/checks.js` are checked: width, cut text, contrast, size of targets, words, no error in the console of the browser, no request to another host. And places without a value, numbers with the wrong word, and signs of a template.

## What is needed

- Root on this machine: files belong to the account of the console, and the mail server listens on port 465. Docker with Compose, and rights to run a privileged container: one kind of machine has systemd inside. About 2 GB of memory for 16 small machines.
- Node 22, Playwright with its Chromium, and the modules `jsqr` and `pngjs`, which read the QR code (Apache-2.0 and MIT, not part of the repository). `PROVASET_JSQR` and `PROVASET_PNGJS` can name them.
- `openssl`, `unzip`, `pdftotext` and `pdftoppm` (poppler-utils), and Python with the packages of `pipeline/`. `PYTHON` names another one.
- The image of the console from `make docker`, the machines of `lab/run.sh`, and the one with systemd:

  ```
  docker build -f lab/console_browser/machine/Dockerfile -t provaset-cbr/machine:lab lab/fixtures
  ```

- Version data: `make content-bundle` in a checkout without a release, so that nothing stands in `dist/content` that it would be compared with. Without `--bundles` the console has the studied detections only, and the steps that count on more findings fail.
  Bundles that were compared with a release follow that release only. `--after DIR` names it, and the console begins with the version after it.
  A release that is signed already can stand in the place of both: `--content DIR`, with its one public key in `DIR/keys`. The steps that need a second release cannot run with it.

```
make console-browser CONSOLE_BROWSER_ARGS="--bundles dist/bundles --shots /tmp/pictures"
node lab/console_browser/run.js --help
```

On GitHub "Run workflow" of `ci` with the box `e2e` does all of it, in about 25 minutes: the job "Console in a browser" in `.github/workflows/ci.yml` has every command that it takes on a fresh Ubuntu.

Behind a proxy that inspects TLS set `HTTPS_PROXY` and `PROVASET_BUILD_CA`, as for the images of the lab. The machines get to the package servers through it.

## To work on a page

`--keep` leaves everything there. The next run goes on with it, and names of steps run only these: `run.js --keep search exports`. `--binary FILE` puts a program that was built here in the place of the one in the image. Every step leaves pictures of its pages in `views/` of the directory of the lab, also of the pages where it stopped. Look at them: a check finds an empty place, and not an odd sentence. `--remove` takes the lab away.

Everything has the name `provaset-cbr` in Docker, on the network 10.20.1.0/24, and port 9643 of this machine. `PROVASET_LAB_NAME`, `PROVASET_LAB_NET` (`10.20.7`) and `PROVASET_LAB_PORT` choose others, so that two labs stand side by side. The mail server, the chat and the way to the proxy listen on the first address of the network while a run is at work. A run takes about 20 minutes, 7 of them for `roles`, which opens every link for everybody. `upgrade` takes another 7, and the lab of the older version as long as a run.

`PROVASET_LAB_TRY=FILE` adds steps from a file, to try something on a lab that was kept.

## An upgrade

The step `upgrade` puts this version in the place of an older one, on a data directory that people have worked with. It needs a lab that was made by the older version, with the older image, in a checkout of it:

```
node lab/console_browser/run.js --image provaset:old --bundles DIR --work /tmp/up --keep     # in the checkout of the older version
node lab/console_browser/run.js --image provaset:dev --bundles DIR --work /tmp/up --keep upgrade     # here
```

It reads everything that the older console says through its API, stops it, changes the image and nothing else, and asks again: machines, findings, exceptions, scans, schedules, keys, plans, and each file of each report with its SHA-256. Then every link that each role is offered, a scan with the keys of before, and newer content. A copy of the data directory of before stays in `data-before`. `PROVASET_LAB_PARTS="after everybody"` runs some of its parts again.

Exit code 0: everything as expected. 1: something is wrong. 2: it could not run.
