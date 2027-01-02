# The web console from the outside

`go run ./lab/console_e2e` (or `make console-e2e`) starts the real binary with a fresh configuration and works with it over HTTPS, the way a person and a program do. Behind it are two Debian 12 machines in containers with an OpenSSH server that has CVE-2024-6387.

| Step | What it proves |
| --- | --- |
| Setup | A wrong setup token is refused, the printed fingerprint is that of the certificate, `/setup` closes for good |
| Keys | The console makes an SSH key, an API token and a webhook with a signed test message |
| Machines | Added through the API. The commands of the page run on the machine as they are. One address is one machine, and the address of cloud metadata is refused |
| Host keys | No login before the approval, no approval without a comparison, the comparison with what `ssh-keygen -l` prints on the machine |
| Access check | Packages and system are read, no finding is made |
| Scan | Exposed with the right versions, the chain of checks with values and sources, the fix, the overview, an export that states its number of rows |
| Version data | With `-release` only. The page of the content names feeds, licences and who approved the lists, or that nobody has. A Debian of June 2024 has hundreds of findings by version, counted apart from the exposed one. The update of OpenSSL names its installed packages |
| Repair | The true Debian update is installed with `dpkg`. The old sshd still runs, so the finding stays open, in the same row with the same person, and the pages ask for a restart. After it a scan resolves the finding, on this machine only. With `-release`, OpenSSL 3.0.13 ends exactly the findings that name it |
| Stop | The finding stays open with its old date, the machine and the access page say why |
| Another host key | No login, a message, both fingerprints. An operator's way does not work, an admin has to give a reason |
| Exception | Needs a reason, takes the finding off the open list, survives a scan, and gives it back. Once through the API and once on the page |
| Other systems | With `-release` only. A Rocky Linux without version data is checked and never looks clean. The files of a Red Hat Enterprise Linux 8.6 have the fixes of its extended support. No message names a flaw that is only exposed by version, unless it is known to be exploited |
| Reports | All nine types in every format they have, with the digests of the files |
| Schedule | A daily schedule starts by itself, and the next run is a day later |
| Roles | What a viewer, a token and nobody can do, and the denied requests in the audit log |
| Kill and stop | SIGKILL and SIGTERM in the middle of a scan: the scan is `interrupted`, the finding is unchanged, the next scan works |
| Stop everything | The button in the middle of a scan: no connection is open on the machine itself, the finding is unchanged, the console is still stopped after a restart, and one button scans the rest |
| Backup | A copy from the running console, everything else lost, restored: findings are there, the stored key works |
| Master key | Rotated. The old one is refused, the stored key and the secret of the webhook work |
| By hand | The whole way in the forms of the pages, without the API and without JavaScript: a new machine, its commands, a wrong and the right host key, the first scan, somebody who takes the work on, a scan that finds the same again, the update that the page names, and the scan that calls it fixed. Who did it stays in the activity |
| Secrets | No private key, password, token, webhook secret or master key in about 600 answers, in the log and in the database |

**Version data.** Without a release with row bundles the run signs the detections of the repository itself and says which steps it leaves out. The full run:

```
mkdir -p dist/content && cp content/platforms.json dist/content/
make content-bundle PYTHON=.venv/bin/python BUNDLE_ARGS="--only debian --only redhat --only kev --only vulnrichment"
make content-release-dev PYTHON=.venv/bin/python BATCH=dist/bundles
make console-e2e CONSOLE_E2E_ARGS="-release dist/content -trust .dev-keys/dev-1.public.json"
```

The lists of Rocky Linux are left out on purpose: one machine of the run is there to show what a system without version data looks like. After `make approve-batch` the run looks for the name on the pages, and without it for "Nobody yet". It then also needs the images `provaset-lab/rpm:lab` and `provaset-lab/rhel-minor:lab` of the lab, and takes the newest OpenSSH from the servers of Debian. The numbers of findings change with the feeds, so the steps check them against each other and not against fixed values.

It needs the docker CLI and the image `provaset-lab/ssh-vuln:lab`, which `lab/run.sh` builds. The update comes from snapshot.debian.org once, is pinned by digest and kept in a directory between runs (`-cache`). A run takes about four minutes, up to one of them for the schedule, and with all lists and the race detector about 25. On GitHub "Run workflow" of `ci` with the box `e2e` does both, and `lab/console_kit` and `lab/console_browser` too.

**A page that says something else does not end the run.** Its line begins with WRONG, shows what the page says, and the run fails at its end. So one run shows all of them. What changes the state of a machine or of the console ends it at once. `-until STEP -keep` ends after a step and leaves everything there, and `-only STEP` runs the steps that need none of the others, such as `-only "go the whole"`.

`-race` builds the binary with the race detector and fails when it reports something. It makes the console about ten times slower, so every limit is ten times as long, and with version data the previews of the reports are not looked at: a run without it does that. `-keep` leaves files and containers for a look. Without it everything that the run made is removed, also after a failure or Ctrl-C. Containers and network have the prefix `provaset-ce2e-`.

The program reads the data of pages with the media type of docs/CONSOLE_API.md section 12.1, so it does not depend on the look of a page. Tests with a browser come with the pages.
