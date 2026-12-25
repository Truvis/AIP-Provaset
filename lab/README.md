# Lab

Docker containers in known states, and a harness that scans them and compares every verdict with a file written beforehand.

| Path | What it is |
| --- | --- |
| `fixtures/fixtures.yaml` | What to build, how to run it, and read-only assertions on the state each container must be in |
| `fixtures/<name>/Dockerfile` | One fixture, or one software with many states: then a script in `fixtures/common/` makes each state. Base images are pinned by digest, packages by exact version, single files by checksum |
| `fixtures/nginx-rules/`, `fixtures/squid-rules/` | The configurations of the web and proxy group, word for word those of the state tables in `content/dossiers` |
| `expected.yaml` | The verdict of every detection on every fixture, as root, without root and offline, with one line of reasoning each |
| `tools/` | `attempts.py` and `attempts.yaml`: the attempts of the break step on the web and proxy detections. `published_versions.py`: every published version against the rows. `mutate.py`: the mutation check |
| `observations/` | Raw command output and configuration files from each fixture, recorded without the scanner. Parsers and expectations are written against these |
| `e2e.py`, `run.sh` | The harness. `make e2e` calls `run.sh`, which calls `e2e.py` |
| `selftest.py`, `selftest/fake-provaset` | A test of the harness with a stand-in that prints canned reports |
| `test_e2e.py` | Unit tests of the harness logic and consistency checks of the files above. No Docker needed |
| `demo.sh`, `demo_tools.py` | `make demo`: the signed content loop and the pipeline loop from start to end, with every refusal. `docs/DEMO.md` shows a run |

The harness scans containers it starts itself, on a Docker network with no route in or out. It never scans anything else.

## What each fixture proves

| Fixture | State | What it proves |
| --- | --- | --- |
| `ssh-vuln` | Debian 12, openssh 1:9.2p1-2+deb12u2, default configuration, sshd running | CVE-2024-6387 is found live, over SSH and offline |
| `ssh-fixed` | The same with 1:9.2p1-2+deb12u3 | A backported fix is recognised although the upstream version is still 9.2p1. The same package is still affected by CVE-2025-26465 |
| `ssh-vuln-lgt0` | `ssh-vuln` plus `LoginGraceTime 0` in a drop-in file | A mitigation is seen, and `Include` is followed offline |
| `ssh-vuln-off` | `ssh-vuln` with `ssh.service` disabled and no sshd process | Affected and not exposed live. Offline nobody can say that no sshd runs, so the answer is `affected_exposure_unknown` |
| `cups-vuln` | Debian 12, cups-browsed 1.28.17-3, default configuration, UDP 631 bound, no systemd | CVE-2024-47176 is found where unit state comes from symlinks only |
| `cups-fixed` | The same with 1.28.17-3+deb12u1 | A backported fix with an unchanged upstream version |
| `cups-vuln-off` | `cups-vuln` with `BrowseRemoteProtocols none` | Affected and not exposed. The unit is still enabled |
| `cups-vuln-systemd` | `cups-vuln` with systemd as PID 1 (privileged) | `systemctl is-enabled` and `is-active` give the unit facts |
| `nginx-vuln-on` | Official nginx 1.20.0 image with a `resolver` directive | CVE-2021-23017 is found through the product version and the parsed configuration, and as `potential` from the banner |
| `nginx-vuln-off` | The same without the directive, and one that is commented out right after another directive | A comment is not a directive. The banner still gives `potential`, because a remote probe cannot see the configuration |
| `nginx-fixed-on` | Official nginx 1.20.1 image with the directive | A fixed version is not reported, live or from the banner. Offline the version is unknown and is not reported as fixed |
| `nginx-backport` | Debian 11, nginx 1.18.0-6.1 with the directive | The package row decides before the upstream version. The banner says 1.18.0, so the probe reports `potential`: this is the known false positive of banners. It is also the fixture where CVE-2023-4911 is `exposed` and CVE-2022-41741 is affected with the feature unused |
| `alpine` | Alpine 3.19.1 with nginx 1.24.0-r16, no service running | The apk database, and a system without glibc |
| `rpm` | Rocky Linux 9.3 with openssh-server 8.7p1-34.el9_3.3, sshd not running | The sqlite rpm database, and `version_unknown` for a distribution the content has no rows for |

### Web and proxy

117 fixtures for CVE-2026-42945, CVE-2026-9256, CVE-2019-11043 and CVE-2025-62168, made from 18 Dockerfiles. Each fixture is one row of `content/dossiers/<ID>/states.yaml`, and `why` in `expected.yaml` names the row. `proves` in `fixtures.yaml` says in one line what each one is for.

| Fixtures | Software | States |
| --- | --- | --- |
| `nginx-42945-*`, `nginx-9256-*` | Debian 12, nginx 1.22.1-9+deb12u6, u7 and u8 | One spelling of the rules each, and the fixed packages |
| `nginx-both-*` | The same | The rules of both CVEs in another place: include, comment, `sites-available`, `-c`, a drop-in of the unit, `-g`, a second instance, a file changed after the start, files of mode 0600, a process older than its package |
| `nginx-org-1-*` | Debian 12 with the packages of nginx.org | 1.28.3, 1.30.1, 1.30.9, 1.31.0 and 1.31.1: before, between and after the two fixes, on both branches |
| `nginx-source-1-28-3` | nginx built into `/usr/local/nginx` | No package knows it |
| `nginx-el9`, `nginx-org-el9`, `nginx-el8-module`, `nginx-rocky9` | RHEL 9.6, RHEL 8.10, Rocky Linux 9.6 | The distribution's build, the one of nginx.org next to `nginx-filesystem`, a module build, a release without a row |
| `php-*` | Debian 10, PHP-FPM 7.3 | Behind nginx with one form of the rules each, behind lighttpd, on TCP without a web server, stopped, fixed, absent |
| `php-el8-packaged-default`, `php-el7*` | RHEL 8.10 and 7.6 | The vulnerable packaged default, the distribution's `php-fpm`, a Software Collection, the remi package |
| `php-bionic-sury`, `php-usr-local` | Ubuntu 18.04, Debian 10 | PHP of another repository, PHP outside the package manager |
| `squid-*` | Debian 12, Squid 5.7 | Each way to set, override or miswrite `email_err_data`, another file, `squid-openssl`, `squidclient` alone, fixed, outside the package manager |
| `squid-el9*`, `squid-el8-module`, `squid-alpine` | RHEL 9.6 and 8.10, Alpine 3.22 | A `squid.conf` that only root can read, the file named in `/etc/sysconfig/squid`, a module build, a release without a row |

The rules are configurations that a vendor names as the condition. No fixture holds exploit code, and none gets a request that reaches the rules. The state is proven by the software's own tool: `nginx -t` and `-T`, `php-fpm -tt`, `lighttpd -tt`, `squid -k parse`. Squid also prints the lines of an `if` block that it does not use. There the check puts an unknown word in place of the setting, which Squid refuses only where it uses the line.

Some states are not the real thing in one part. `stand_in` in `fixtures.yaml` says which:

- **RHEL.** Red Hat's own base images with packages of Rocky Linux and CentOS, which have the same name, version and source. Red Hat gives the affected builds to subscribers only. The suffix of a module build differs.
- **The packages of remi and packages.sury.org** are database entries without a program. Both repositories keep only their last builds.
- **The packaged site of nginx** is short of its IPv6 listener, because nginx does not start where the container has no IPv6.
- **The Squid outside the package manager** is Debian's program moved to `/usr/local/squid`, not a build from source.

"Known gap" in `why` marks two kinds of states:

- **The wanted answer cannot be given today, says the state table.** `nginx-both-include-by-g-option` needs a collector that notices `-g "include ...;"`. `php-el7-software-collection` and `php-bionic-sury` need rows that the pipeline does not make. These checks fail until somebody closes the gap or accepts it by name.
- **The expected answer is not the truth, and no fact shows it.** A file changed after the start (`nginx-both-changed-after-start`, `squid-changed-after-start`), a process older than its package (`nginx-both-fixed-package-old-process`), a program that no package and no product fact knows (`php-usr-local`, `squid-usr-local`). These checks pass and record the limit.

### Counterexamples

24 fixtures from 11 new Dockerfiles and that of `nginx-deb12`, which the break step added on 25 December 2026. Each one got a wrong answer that day. `expected.yaml` has the right one, so **`make e2e` fails on them** until the scanner or the content is repaired, or a person accepts the gap by name. `content/dossiers/<ID>/break.md` has the cause of each.

| Fixtures | State | Wrong answer |
| --- | --- | --- |
| `nginx-both-empty-g-option`, `-blank-in-config-path`, `-letter-outside-ascii-in-config-path`, `-config-file-removed-after-start`, `-process-title-cut` | nginx runs with `-c` and a file that has the rules, and the process list does not lead to that file | not exposed |
| `nginx-both-nginx-in-chroot`, `nginx-systemd-*` | nginx sees another file system than the scan | not exposed |
| `nginx-both-include-with-backslash`, `-dollar-brace-in-pattern` | Legal text that the parser reads in another way than nginx | not exposed |
| `nginx-both-renamed-copy-without-master`, `-proc-hidden-from-account` | The process that has the rules cannot be recognised | not exposed |
| `nginx-two-builds-*`, `nginx-org-two-builds` | Two builds of nginx on one machine | not exposed, not affected |
| `nginx-trusty-second-http-block` | nginx 1.4.6 with a second `http` block from `-g` | not exposed |
| `nginx-bionic-interim-build`, `nginx-epoch-rebuild` | Versions that sort above a fix they do not have | not affected |
| `nginx-el9-module-fixed` | A fixed module build | exposed |
| `squid-deb11-kept-from-deb9`, `squid-xenial-interim-build` | An old Squid that the second row of a release calls clean | not affected |
| `squid-deb8-package-named-squid3`, `php-deb10-sury-5-6` | A package name that no row has | no finding |

### Tier T1

Three detections have fixtures for the vulnerable, the fixed and the feature-off state and are tier `T1`: CVE-2024-6387, CVE-2024-47176 and CVE-2021-23017. `test_e2e.py` checks that the fixtures a `T1` detection names are those three states.

No fixture has sudo installed. CVE-2021-3156 is therefore only checked for not being reported.

## Modes

| Mode | How the scanner runs | Target |
| --- | --- | --- |
| `docker` | `bin/provaset` on the host | `docker:<container>`, live facts as root |
| `user` | The same, with a `docker` wrapper in front that adds `--user 65534:65534` to `docker exec` | Live facts that an account without root can read |
| `rootfs` | The scanner image, no network, read-only | `rootfs:/target`, the exported file system mounted read-only |
| `ssh` | The scanner image on the lab network | `ssh://root@<fixture>:22` with a key pair and a `known_hosts` file made for the run |
| `http` | The scanner image on the lab network | `http://<fixture>:<port>`, probes only |

`docker`, `user` and `rootfs` cover all 155 fixtures, `ssh` the three that run sshd, `http` four that run nginx.

For each scan the harness checks:

- the verdict of every detection, or for `http` whether there is a `potential` finding. An `affected_exposure_unknown` finding has to name the facts it lacks;
- the counts by verdict, which is how `not_affected` and `not_applicable` are told apart, because a report does not list them;
- the exit code against the findings in the report;
- `provaset facts`: operating system and package versions (not for `http`, and once for the fixtures that share their packages);
- on fixtures with a planted marker (`marker: true`: a password in a configuration file): it does not appear in the output of the scan;
- for `http`, the web server's own access log: the scan sent at least one request, at most three for each detection with a probe, and only `GET`, `HEAD` or `OPTIONS`. Without this, a scan that never asked would pass for the fixed nginx.

## Run it

Behind a proxy that inspects TLS, `make docker` needs `DOCKER_BUILD_ARGS`: the root `README.md` has the command under "Run the lab".

Needs Docker with BuildKit and a Python 3.11 or later with the pipeline installed (`pip install -e "./pipeline[dev]"`). `e2e.py` alone needs PyYAML only.

```
make docker                 # the scanner image, provaset:dev
make e2e                    # builds bin/provaset, signs dist/content, runs the harness
make demo                   # the two loops

lab/e2e.py --dry-run        # everything that needs no scanner
lab/e2e.py --fixtures ssh-vuln,ssh-fixed --modes docker
python3 lab/test_e2e.py     # unit tests, no Docker
python3 lab/selftest.py     # the harness against the stand-in; --all for every fixture
```

Exit code 0 means every check passed, 1 that at least one did not, 2 that the harness could not run or was stopped. `lab/.out/` (git-ignored) gets `results.json`, the build logs and the scanner's output for every scan.

`e2e.py` reads the signed content from `dist/content`, a git-ignored copy that `make content-release-dev` makes and `make e2e` renews. `--content` names another signed directory.

Useful options:

- `--fixtures`: names or patterns, for example `--fixtures 'squid-*,nginx-both-*'`.
- `--jobs N`: fixtures handled at the same time. The default is the number of CPUs, at most 4. Each phase (build, start, export, scan and so on) runs over the fixtures in parallel. The checks of one fixture run one after the other. The table, `results.json` and the log are always in the order of `fixtures.yaml`; only the measured times differ between runs.
- `--keep`: leave containers, network and exports in place for a look around. `--purge` removes the containers and networks of every lab run on the machine later, also those of a run that was killed or of somebody else.
- `--scan-arg ARG`: an extra argument for `provaset scan`.
- `--name-prefix`, `--image-prefix`: names of containers, networks and images, for a machine that several people share.
- `--observe`: record `observations/` again after a fixture changed. Fixtures with `like` are left out, because they have the packages of another one. Process ids and the ports of Docker's DNS change every time.

`Ctrl-C` and `SIGTERM` stop the run within seconds and still clean up. Do not start two runs of `selftest.py`, or one next to `e2e.py`: it checks that no lab container is left on the machine.

### Run time

Measured on 25 December 2026 on 4 CPUs, base images present and builds cached, with the first 14 fixtures and before the `user` mode existed.

| Run | Time |
| --- | --- |
| `make e2e`, 14 fixtures, all modes, 460 checks | 49 to 52 s |
| `make demo` | 51 s |
| `e2e.py --dry-run`, 14 fixtures, 134 checks | 24 s |
| `selftest.py`, 7 fixtures, three harness runs | 43 s |
| `selftest.py --all` | 71 s |
| `test_e2e.py` | 1 s |

The `docker:` scans take most of the time of a full run: each file and command is one `docker exec`.

## Expected verdicts

`expected.yaml` was derived by hand from the detections, `observations/` and the verdict table in section 5 of `docs/SPEC.md`. When a scan disagrees with it, find out which of the two is wrong first. Do not copy a scanner's answer into it.

`test_e2e.py` checks it against `observations/` and `content/detections`: package versions, which detections apply to a fixture at all, which have no row for its distribution, and which banner is in a probe's range. A changed row or a new detection shows up there before any scan.

A verdict has three views: `live` as root, `user` without root (left out when it is the same) and `rootfs`. Where a dossier exists, the verdicts are those of its `states.yaml`, and `test_e2e.py` compares the two: the wanted answer comes first, and the answers that the table tolerates as a known limit follow and count as `alt`.

To add a detection: add its id, a verdict in the blocks under `shared` for the fixtures it does not concern, and verdicts for the others. To add a fixture: write the Dockerfile, or a state in the script of an existing one, describe it in `fixtures.yaml` with assertions for the state it claims, run `--dry-run --observe`, then add its verdicts. In a Dockerfile with build arguments, declare those of the state after the packages are installed. A build argument that is declared earlier is part of the cache key of every step after it.

## Limits

- **Containers share the host's kernel.** A kernel vulnerability, a kernel module or a sysctl default cannot be reproduced here. That needs virtual machines.
- **Appliances and Windows are not covered.** Network devices, hypervisors and vendor appliances do not run as containers, and neither does anything on Windows in this lab.
- **A fixture is a minimal install.** Most have no init system, few packages and one service. The lab shows that a detection is right on these states. It says nothing about accuracy on real hosts, and it is not a measurement of false positives.
- **`exposed` means the precondition holds.** Nothing is exploited, so the lab does not show that a fixture can be attacked.
- **`docker:` is a lab transport.** The `ssh` mode is the one that resembles use on real hosts, and only three fixtures have it. RPM and Alpine systems are not scanned over SSH.
- **Same-named packages.** The nginx.org package is called `nginx`, like Debian's source package. The content tells them apart through `nginx-common`. See `docs/LIMITS.md`.
- **One architecture.** The fixtures were built and checked on amd64 only.
- **Old packages must stay available.** Builds fetch from snapshot.debian.org, launchpad.net, dl.rockylinux.org, vault.centos.org, nginx.org, registry.access.redhat.com and the Alpine v3.19 and v3.22 repositories. All but the last keep old versions. Alpine keeps only the last build of a package. That no longer changes for v3.19, and it can for v3.22: then `squid-alpine` stops building.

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
