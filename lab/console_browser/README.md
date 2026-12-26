# The web console in a real browser

`node lab/console_browser/run.js` (or `make console-browser`) does what a person does with a new console: it starts the real image from `examples/console/docker-compose.yml` with its self-signed certificate, opens it in Chromium, and works through everything with real machines and version data of the real public lists. No page is asked for its data. What a page says is read from the page, and the commands that it shows are copied with their button and typed on the machines.

| Step | What a person does and sees |
| --- | --- |
| `start` | The browser warns. The fingerprint in the log is that of the certificate. The token from the command that the page shows, the first admin, every page while there is nothing yet |
| `code`, `people`, `messages` | The one-time code, read from the picture of the QR code. A user of each role with a password for one use. A webhook with its signature, a mail server |
| `machine` | The first machine in five steps: a wrong address, the commands twice, a wrong host key, the right one, the access check, the first scan on a page that moves on its own |
| `exposed`, `fix` | The exposed finding with its chain. The update from the page, installed with `apt-get` from the servers of Debian. Checked again and closed, with before and after |
| `off`, `hostkey` | A machine that is off keeps its findings. Another host key: compared by an operator, trusted by an admin, once with its history and once as a new machine |
| `import`, `host-keys`, `scan-all` | A list of 20 lines with 5 bad ones, 12 keys compared at once, a scan of 18 machines: some repaired, some protected by a setting, one without version data, one web server, three that never answer |
| `discovery`, `schedule` | A search of the network. A schedule that starts a scan by itself |
| `exception`, `bulk`, `filter`, `search`, `due-dates`, `exports`, `panel` | An accepted risk and its end, an owner for several findings, a saved filter that others see, the search, dates, every export with as many rows as the page counts |
| `reports`, `planned report` | All nine types from the form with its preview, every file of each. The HTML is opened from the disk without a network, the PDF is read and turned into pictures. A planned report that arrives by mail |
| `content`, `review`, `tokens`, `audit`, `password change` | A newer release with one more detection, a detection tried on a machine and approved, a token that works and is revoked, the log without a secret, sessions that end |
| `theme`, `phone`, `keyboard`, `no script` | All main pages dark and 390 px wide, an exception with the keyboard alone, the console without JavaScript |
| `agree` | The overview, the lists, the page of every machine, the updates and a report count the same |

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

```
make console-browser CONSOLE_BROWSER_ARGS="--bundles dist/bundles --shots /tmp/pictures"
node lab/console_browser/run.js --help
```

Behind a proxy that inspects TLS set `HTTPS_PROXY` and `PROVASET_BUILD_CA`, as for the images of the lab. The machines get to the package servers through it.

## To work on a page

`--keep` leaves everything there. The next run goes on with it, and names of steps run only these: `run.js --keep search panel`. `--binary FILE` puts a program that was built here in the place of the one in the image. Every step leaves pictures of its pages in `views/` of the directory of the lab, also of the pages where it stopped. Look at them: a check finds an empty place, and not an odd sentence. `--remove` takes the lab away.

Everything has the name `provaset-cbr` in Docker, on the network 10.20.1.0/24, and port 9643 of this machine. The mail server, the chat and the way to the proxy listen on 10.20.1.1 while a run is at work. A run takes about 12 minutes.

Exit code 0: everything as expected. 1: something is wrong. 2: it could not run.
