# Lab

Docker containers in known states, and a harness that scans them and compares every verdict with a file written beforehand.

| Path | What it is |
| --- | --- |
| `fixtures/fixtures.yaml` | What to build, how to run it, and read-only assertions on the state each container must be in |
| `fixtures/<name>/Dockerfile` | One fixture. Base images are pinned by digest, packages by exact version |
| `expected.yaml` | The verdict of every detection on every fixture, live and offline, with one line of reasoning each |
| `coverage.yaml`, `fixtures/coverage.yaml` | The second part: version rows from bundles and the facts that return settings, on 11 fixtures |
| `content/`, `make_content.py` | The content of the second part, readable, and the script that packs and signs it: a few real rows per release and one invented detection per fact |
| `observations/` | Raw command output and configuration files from each fixture, recorded without the scanner. Parsers and expectations are written against these |
| `e2e.py`, `run.sh` | The harness. `make e2e` calls `run.sh`, which calls `e2e.py` |
| `selftest.py`, `selftest/fake-provaset` | A test of the harness with a stand-in that prints canned reports |
| `test_e2e.py` | Unit tests of the harness logic and consistency checks of the files above. No Docker needed |
| `devices/` | Devices that this machine plays, for `provaforge.attacked --prove --play` (`go build ./lab/devices`), and `real.py`: the ways into devices against real programs in containers. `docs/DEVICES.md` section 4 |
| `console_ui/` | Browser tests of the console pages with sample data. No Docker needed. It has a README of its own |
| `tools/release_versions.py` | Makes the table of versions that a release of Debian or Ubuntu has published and no feed names. `docs/RUNBOOK.md` section 3.4 says when. No Docker needed |
| `tools/gone_packages.py` | Makes `internal/rows/gone.txt`, the programs that a later release does not have. `docs/RUNBOOK.md` section 3.5 says when. No Docker needed |
| `demo.sh`, `demo_tools.py` | `make demo`: the signed content loop and the pipeline loop from start to end, with every refusal. `docs/DEMO.md` shows a run |

The harness scans containers it starts itself, on a Docker network with no route in or out. It never scans anything else.

## What each fixture proves

| Fixture | State | What it proves |
| --- | --- | --- |
| `ssh-vuln` | Debian 12, openssh 1:9.2p1-2+deb12u2, default configuration, sshd running | CVE-2024-6387 is found live, over SSH and offline |
| `ssh-fixed` | The same with 1:9.2p1-2+deb12u3 | A backported fix is recognised although the upstream version is still 9.2p1. The same package is still affected by CVE-2025-26465 |
| `ssh-vuln-lgt0` | `ssh-vuln` plus `LoginGraceTime 0` in a drop-in file | A mitigation is seen, and `Include` is followed. Offline the answer is `exposed`: the file says 0, and nobody knows which servers run |
| `ssh-vuln-off` | `ssh-vuln` with `ssh.service` disabled and no sshd process | Affected and not exposed live. Offline nobody can say that no sshd runs, so the answer is `affected_exposure_unknown` |
| `ssh-vuln-other-name` | `ssh-vuln-off` plus sshd that runs through a link called `sshd-mgmt` | Counterexample: a server is found under any name |
| `ssh-vuln-own-socket` | `ssh-vuln-off` under systemd (privileged) plus a socket unit of the administrator that starts `sshd -i` | Counterexample: no packaged unit is on and no sshd process is there, and port 2222 answers |
| `ssh-vuln-lgt0-late` | `ssh-vuln` where `LoginGraceTime 0` is written after sshd has started | Counterexample: the file is safe and the process is not |
| `ssh-vuln-lgt0-own-socket` | `ssh-vuln-lgt0` under systemd (privileged) plus a second server with `-o LoginGraceTime=60` | Counterexample: one server is safe and the other is not |
| `cups-vuln` | Debian 12, cups-browsed 1.28.17-3, default configuration, UDP 631 bound, no systemd | CVE-2024-47176 is found where unit state comes from symlinks only |
| `cups-fixed` | The same with 1.28.17-3+deb12u1 | A backported fix with an unchanged upstream version |
| `cups-vuln-off` | `cups-vuln` with `BrowseRemoteProtocols none` | Affected and not exposed live. The unit is still enabled. Offline the answer is unknown |
| `cups-vuln-other-conf` | `cups-vuln-off` where cups-browsed was started with `-c` and a file that still has the protocol | Counterexample: the packaged file is harmless and UDP 631 is open |
| `cups-vuln-systemd` | `cups-vuln` with systemd as PID 1 (privileged) | `systemctl is-enabled` and `is-active` give the unit facts |
| `nginx-vuln-on` | Official nginx 1.20.0 image with a `resolver` directive | CVE-2021-23017 is found through the product version and the parsed configuration, and as `potential` from the banner |
| `nginx-vuln-off` | The same without the directive, and one that is commented out right after another directive | A comment is not a directive. The banner still gives `potential`, because a remote probe cannot see the configuration |
| `nginx-vuln-second-conf` | `nginx-vuln-off` plus a second nginx, started with `-g '' -c /etc/nginx/edge.conf`, whose file has a `resolver` directive | Counterexample: the default file is harmless and the machine is not |
| `nginx-own-unit` | Debian 11, nginx-extras 1.18.0-6, default configuration, and an enabled unit that starts a second nginx with a `resolver` and an `mp4` directive | Counterexample. The fixture where CVE-2022-41741 is `exposed`. Offline the answer is unknown |
| `nginx-fixed-on` | Official nginx 1.20.1 image with the directive | A fixed version is not reported, live or from the banner. Offline the version is unknown and is not reported as fixed |
| `nginx-backport` | Debian 11, nginx 1.18.0-6.1 with the directive | The package row decides before the upstream version. The banner says 1.18.0, so the probe reports `potential`: this is the known false positive of banners. It is also the fixture where CVE-2023-4911 is `exposed` and CVE-2022-41741 is affected with the feature unused. Offline the second answer is unknown |
| `alpine` | Alpine 3.19.1 with nginx 1.24.0-r16, no service running | The apk database, and a system without glibc |
| `rpm` | Rocky Linux 9.3 with openssh-server 8.7p1-34.el9_3.3, sshd not running | The sqlite rpm database, and `version_unknown` for a distribution the content has no rows for |

Three detections have fixtures for the vulnerable, the fixed and the feature-off state and are tier `T1`: CVE-2024-6387, CVE-2024-47176 and CVE-2021-23017. `test_e2e.py` checks that the fixtures a `T1` detection names are those three states.

No fixture has sudo installed. CVE-2021-3156 is therefore only checked for not being reported.

### The second part: rows and settings

`make e2e-coverage` runs it alone. Six fixtures are the ones above, with other content. Five are new:

| Fixture | State | What it proves |
| --- | --- | --- |
| `ssh-vuln`, `ssh-fixed` | as above | Rows find what an update would end. A detection for the same CVE and package wins over the row, a CVE that Debian has not decided about is `version_unknown`, and an entry that Debian calls unimportant is no finding |
| `nginx-backport` | as above, Debian 11 | One CVE in two packages is one finding that names both. A known exploited CVE is marked. The release has no support any more and says so |
| `nginx-vuln-on`, `rpm` | as above, Debian 10 and Rocky Linux 9.3 | A release without row data is called that, also when RHEL has rows for the same packages |
| `alpine` | as above | Rows for apk packages |
| `rhel-module` | Red Hat's image of RHEL 8.10 with Node.js 18 | A row for a module stream holds for that stream. Those for `nodejs:20` and for packages outside of modules do not |
| `rhel-minor` | Red Hat's image of RHEL 8.6 | The fixed version of the minor release goes before the one of the major release |
| `kernel` | Debian 12 with a kernel package that does not run | `linux-signed-amd64` is matched to the rows of `linux`. `install tipc /bin/false` blocks a module, `blacklist dccp` does not |
| `settings-on` | Debian 12 with Apache, nginx, PHP-FPM, Redis, Postfix, Samba's configuration, Tomcat in `/opt`, and the files of Docker and MongoDB | Nine detections, one per fact, find a risky setting |
| `settings-off` | The same installation, other settings | The same detections say `affected_not_exposed`. The risky lines are still there as comments, in a branch that does not hold, or replaced in another file |

Every field of `settings-on` and `settings-off` that holds a secret has the marker `PROVASET-LAB-MARKER` in it. The harness looks for it in the report, the table, the facts and the messages of every scan. This has found one real leak so far (a password inside a Postfix table).

The rows are real ones, picked by hand from the feeds of December 2026. The detections are invented, describe no flaw and are never released.

## Modes

| Mode | How the scanner runs | Target |
| --- | --- | --- |
| `docker` | `bin/provaset` on the host | `docker:<container>`, live facts |
| `rootfs` | The scanner image, no network, read-only | `rootfs:/target`, the exported file system mounted read-only |
| `ssh` | The scanner image on the lab network | `ssh://root@<fixture>:22` with a key pair and a `known_hosts` file made for the run |
| `http` | The scanner image on the lab network | `http://<fixture>:<port>`, probes only |

`docker` and `rootfs` cover all 21 fixtures, `ssh` the three that run sshd, `http` the four that run nginx. The second part uses the first three modes.

For each scan the harness checks:

- the verdict of every detection, or for `http` whether there is a `potential` finding. An `affected_exposure_unknown` finding has to name the facts it lacks;
- the counts by verdict, which is how `not_affected` and `not_applicable` are told apart, because a report does not list them;
- the exit code against the findings in the report;
- `provaset facts`: operating system and package versions (not for `http`);
- for `http`, the web server's own access log: the scan sent at least one request, at most three for each detection with a probe, and only `GET`, `HEAD` or `OPTIONS`. Without this, a scan that never asked would pass for the fixed nginx.

## Run it

Behind a proxy that inspects TLS, `make docker` needs `DOCKER_BUILD_ARGS`: the root `README.md` has the command under "Run the lab".

Needs Docker with BuildKit and a Python 3.11 or later with the pipeline installed (`pip install -e "./pipeline[dev]"`). `e2e.py` alone needs PyYAML only.

```
make docker                 # the scanner image, provaset:dev
make e2e                    # builds bin/provaset, signs dist/e2e-content and dist/lab-content, runs both parts
make e2e-detections         # the first part, make e2e-coverage the second
make demo                   # the two loops

lab/e2e.py --dry-run        # everything that needs no scanner
lab/e2e.py --fixtures ssh-vuln,ssh-fixed --modes docker
python3 lab/test_e2e.py     # unit tests, no Docker
python3 lab/selftest.py     # the harness against the stand-in; --all for every fixture
```

Exit code 0 means every check passed, 1 that at least one did not, 2 that the harness could not run or was stopped. `lab/.out/` (git-ignored) gets `results.json`, the build logs and the scanner's output for every scan.

`e2e.py` reads the signed content from the directory that `--content` names. `make e2e` signs one for each part before it starts, so bundles that you signed into `dist/content` do not change the results. On its own the script uses `dist/content`.

The exported file systems need about 150 MB per fixture under `lab/.out` until the run ends. On a full disk use `--fixtures` to run a few at a time.

Useful options:

- `--jobs N`: fixtures handled at the same time. The default is the number of CPUs, at most 4. Each phase (build, start, export, scan and so on) runs over the fixtures in parallel. The checks of one fixture run one after the other. The table, `results.json` and the log are always in the order of `fixtures.yaml`; only the measured times differ between runs.
- `--keep`: leave containers, network and exports in place for a look around. `--purge` removes the containers and networks of every lab run on the machine later, also those of a run that was killed or of somebody else.
- `--scan-arg ARG`: an extra argument for `provaset scan`.
- `--observe`: record `observations/` again after a fixture changed. Process ids and the ports of Docker's DNS change every time.

`Ctrl-C` and `SIGTERM` stop the run within seconds and still clean up. Do not start two runs of `selftest.py`, or one next to `e2e.py`: it checks that no lab container is left on the machine.

### Run time

Measured on 25 December 2026 on 4 CPUs, base images present and builds cached.

| Run | Time |
| --- | --- |
| `make e2e-detections`, 14 fixtures, all modes, 460 checks (470 since the finding about the release is judged) | 49 to 52 s |
| The same on a machine with other work, load average 20 to 30, 3 jobs | 135 to 283 s |
| `make e2e-coverage`, 11 fixtures, 655 checks, load average 20 to 30, 3 jobs | 135 s, and 727 s at a load of 40 |
| All 21 fixtures of the first part (677 checks) and 11 of the second (677) in seven parts, load average 30 to 85, 2 jobs | 28 and 20 minutes |
| `make demo` | 51 s |
| `e2e.py --dry-run`, 14 fixtures, 134 checks | 24 s |
| `selftest.py`, 7 fixtures, three harness runs | 43 s |
| `selftest.py --all` | 71 s |
| `test_e2e.py` | 1 s |

The `docker:` scans take most of the time of a full run: each file and command is one `docker exec`.

## Expected verdicts

`expected.yaml` was derived by hand from the detections, `observations/` and the verdict table in section 5 of `docs/SPEC.md`. When a scan disagrees with it, find out which of the two is wrong first. Do not copy a scanner's answer into it.

`test_e2e.py` checks it against `observations/` and `content/detections`: package versions, which detections apply to a fixture at all, which have no row for its distribution, and which banner is in a probe's range. A changed row or a new detection shows up there before any scan.

To add a detection: add its id and a verdict for every fixture. To add a fixture: write the Dockerfile, describe it in `fixtures.yaml` with assertions for the state it claims, run `--dry-run --observe`, then add its verdicts.

## Limits

- **Containers share the host's kernel.** A kernel vulnerability, a loaded module or a sysctl default cannot be reproduced here. That needs virtual machines. The `kernel` fixture shows what is on disk, and the live answers of the kernel facts are those of the machine that runs the lab: `coverage.yaml` expects one without `initcall_blacklist` in its boot arguments.
- **Appliances and Windows are not covered by the fixtures.** `devices/` plays the answers of appliances, which shows that the scanner understands them and nothing about a real one. Network devices, hypervisors and vendor appliances do not run as containers, and neither does anything on Windows in this lab.
- **A fixture is a minimal install.** Most have no init system, few packages and one service. The lab shows that a detection is right on these states. It says nothing about accuracy on real hosts, and it is not a measurement of false positives.
- **`exposed` means the precondition holds.** Nothing is exploited, so the lab does not show that a fixture can be attacked.
- **`docker:` is a lab transport.** The `ssh` mode is the one that resembles use on real hosts, and only three fixtures have it. RPM and Alpine systems are not scanned over SSH.
- **Same-named packages.** The nginx.org package is called `nginx`, like Debian's source package. The content tells them apart through `nginx-common`. See `docs/LIMITS.md`.
- **One architecture.** The fixtures were built and checked on amd64 only.
- **Old packages must stay available.** Builds fetch from snapshot.debian.org, dl.rockylinux.org and the Alpine v3.19 repository. The first two keep old versions for good. Alpine keeps only the last build of a package, which no longer changes for this release.

The fixtures are vulnerable on purpose. Do not publish their ports or push the images. `cups-vuln-systemd` runs privileged, so prefer a disposable machine for the lab.

## In this sandbox

The cloud sandbox this was built in starts without a Docker daemon, and its outbound HTTPS goes through a proxy on loopback that re-terminates TLS.

Start the daemon once per machine, detached from the shell that starts it:

```
setsid nohup dockerd > /tmp/dockerd.log 2>&1 &
docker version              # repeat until it shows a server version
```

Images and the build cache are kept in `/var/lib/docker` and survive a restart of the daemon.

The harness takes the build settings from the environment, so `lab/e2e.py` needs no options here. They can also be given explicitly:

```
lab/e2e.py --build-proxy "$HTTPS_PROXY" --build-ca /root/.ccr/ca-bundle.crt --build-network host
```

| Option | Default | Why |
| --- | --- | --- |
| `--build-proxy URL` | `$HTTPS_PROXY` | Passed as a build argument. Docker does not store it in the image |
| `--build-ca FILE` | `$LAB_CA_BUNDLE`, or `$SSL_CERT_FILE` when there is a proxy | Mounted as a BuildKit secret, so the proxy's CA is trusted during the build and is not in the image |
| `--build-network NAME` | `host` when the proxy is on loopback | A build container has its own loopback and cannot reach the proxy otherwise |

To build one fixture by hand, from the repository root:

```
docker build --network host --build-arg HTTPS_PROXY="$HTTPS_PROXY" \
  --secret id=lab_ca,src=/root/.ccr/ca-bundle.crt \
  -f lab/fixtures/ssh-vuln/Dockerfile lab/fixtures
```

Base images are pulled by the daemon and not by the build, so the daemon needs the proxy too: start `dockerd` from a shell where `HTTPS_PROXY` and `SSL_CERT_FILE` are set. Containers on the lab network have no way out and need none of this.

## The web console

`console_e2e/` runs the web console from the outside against two of these machines: `make console-e2e`. [Its README](console_e2e/README.md) lists what each step proves.

`console_browser/` works with the real image, real machines and real version data in Chromium, the way a person does: `make console-browser`. [Its README](console_browser/README.md) has the steps.

`console_kit/` runs the scripts that install, start, back up, restore and update the console on a fresh Ubuntu 24.04 and a fresh Debian 12, each a container with systemd and Docker Engine inside: `make console-kit`. It builds the images from the checkout, as `scripts/install.sh` does for a person. `lab/console_kit/run.sh --help` has the options.
