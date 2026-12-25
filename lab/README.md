# Lab

Docker containers in known states, and a harness that scans them and compares every verdict with a file written beforehand.

| Path | What it is |
| --- | --- |
| `fixtures/fixtures.yaml` | What to build, how to run it, and read-only assertions on the state each container must be in |
| `fixtures/<name>/Dockerfile` | One fixture, or one software with many states: then `states.sh` next to it makes each state. Base images are pinned by digest, packages by exact version, single files by checksum |
| `expected.yaml` | The verdict of every detection on every fixture, as root, without root and offline, with one line of reasoning each |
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

### Remote access and administration

80 fixtures for four CVEs, made from 9 Dockerfiles. Each fixture is one row of `content/dossiers/<ID>/states.yaml`, and `why` in `expected.yaml` names the row. `proves` in `fixtures.yaml` says in one line what each one is for.

| Fixtures | Software | States |
| --- | --- | --- |
| `musl-ssh-*` (18) | Alpine 3.23, openssh 10.2_p1-r0, the last affected build, and r1, the first fixed one, both from the installation media of the publisher. sshd starts through the packaged OpenRC script | CVE-2026-123158: default, off, off in an unusual spelling, set twice, on again in a `Match` block, in an included file, on the command line, in another configuration file, in a file only root can read, server off, fixed, client only |
| `musl-pam-*`, `musl-krb5` (6) | Alpine 3.21, the builds with PAM and Kerberos. **Stand-in**, see below | CVE-2026-123158: which build the service starts, and what `UsePAM` means for it |
| `bookworm-ssh-*` (6) | Debian 12, openssh 1:9.2p1-2+deb12u1. The fixed state is `ssh-vuln` | CVE-2023-48795: default, never started, closed server with an open client, stopped, client only |
| `el9-ssh-*` (9), `el8-ssh-*` (4) | RHEL 9.3 and 8.8 (Red Hat's UBI images) with openssh of Rocky Linux. **Stand-in**, see below | CVE-2023-48795: lists from the crypto policy, a drop-in, the command line, a unit drop-in (with systemd), relative lists, a half updated machine |
| `telnetd-*` (13) | Debian 12, inetutils 2:2.4-2+deb12u1 and the fix deb12u2 | CVE-2026-24061: who starts telnetd (inetd, `inetd.d`, xinetd, a systemd socket, nobody), fixed, held back, only the sibling packages |
| `webmin-*` (24) | RHEL 7.6 (UBI) with the project's rpm packages 1.881 to 1.930, and Debian 12 with the deb of 1.883 | CVE-2019-15107: every spelling of `passwd_mode`, the versions around both ends of the range, no package entry, a platform without a row |

Some states are not the real thing in one part. `stand_in` in `fixtures.yaml` says which:

- **The PAM and Kerberos builds of Alpine.** No affected build is published any more. The programs are the fixed build r1, and the version in the package database is set back to r0. The settings and the choice of the program are real, the flaw is not in there.
- **OpenSSH on RHEL.** Red Hat gives the affected builds to subscribers only. The packages are Rocky Linux rebuilds with the same version and release string.
- **Webmin without a package entry** is the rpm with its entry taken out of the database, not an installation from the tar archive.
- **Webmin on Rocky Linux** is the package without its installation script, which refuses that system.

#### Found by the breaker

20 more fixtures for the same four CVEs. Each one is a machine for which a detection gave a wrong answer when it was attacked (`break.md` in its dossier). **With the detections of commit 63f5c55 all 20 fail, on purpose**, and they stay for the repaired ones.

| Fixtures | State |
| --- | --- |
| `musl-ssh-rc-conf-line`, `-boot-options`, `-second-service`, `-init-script` | The main file refuses passwords, and the next start of an enabled service accepts them. The entry point starts each service once, writes what it offers to `/run/lab-last-start` and stops it |
| `musl-ssh-other-name`, `musl-ssh-on-demand` | A second sshd is open now, without a process called sshd |
| `musl-ssh-command-line-off`, `el9-ssh-options-strict` | The workaround stands on the command line. The server is safe, and "exposed" is wrong |
| `el9-ssh-default-environment`, `-unit-elsewhere`, `-socket-template`, `-other-socket`, `-other-name` | The files of RHEL 9 are strict, and systemd starts an sshd that is not (with systemd) |
| `musl-ssh-of-324`, `el92-ssh-of-93`, `bookworm-ssh-of-trixie`, `telnetd-of-bookworm` | An affected build of a newer release on an older one. It sorts above the fix of the older one |
| `focal-ssh-fips` | The version of the FIPS build of Ubuntu 20.04. **Stand-in**: the program is the build of the normal stream |
| `webmin-1920-second-instance`, `webmin-1920-other-file` | Another configuration file than the usual one asks for new passwords |

States of the dossiers that have no fixture: the daemon that was not restarted after an update and the machine without any password hash (CVE-2026-123158, both known limits that no scan can see), the server of `netkit-telnet` on Ubuntu 22.04 and Ubuntu 26.04 (CVE-2026-24061), the second line with the same key, the loopback address and the custom login program (CVE-2026-24061, no difference for a version-only answer), and quotes around `2` in `passwd_mode` (CVE-2019-15107, every affected answer is accepted).

Webmin is never started, neither in the build nor in a container: the packages 1.882 to 1.921 hold a script that somebody altered. Nothing opens a telnet or a password session. The states are proven with `sshd -T`, the command line of the running daemon (`lab-running-sshd`), the listening ports, the hash of the script and Webmin's own reader of `miniserv.conf` (`lab-passwd-mode`).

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

`docker`, `user` and `rootfs` cover all 114 fixtures, `ssh` six that run sshd (three Debian 12 with the first detections, one each on Alpine, Debian 12 and RHEL 9), `http` the four that run nginx.

For each scan the harness checks:

- the verdict of every detection, or for `http` whether there is a `potential` finding. An `affected_exposure_unknown` finding has to name the facts it lacks;
- the counts by verdict, which is how `not_affected` and `not_applicable` are told apart, because a report does not list them;
- the exit code against the findings in the report;
- `provaset facts`: operating system and package versions (not for `http`, and once for the fixtures that share their packages);
- on fixtures with a planted marker (`marker: true`: a password in a configuration file, the name of an account): it does not appear in the output of the scan;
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
lab/e2e.py --fixtures 'webmin-*,telnetd-*'
python3 lab/test_e2e.py     # unit tests, no Docker
python3 lab/selftest.py     # the harness against the stand-in; --all for every fixture
```

Exit code 0 means every check passed, 1 that at least one did not, 2 that the harness could not run or was stopped. `lab/.out/` (git-ignored) gets `results.json`, the build logs and the scanner's output for every scan.

`e2e.py` reads the signed content from `dist/content`, a git-ignored copy that `make content-release-dev` makes and `make e2e` renews. `--content` names another signed directory.

Useful options:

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
| `selftest.py`, 7 fixtures (now 8), three harness runs | 43 s |
| `selftest.py --all` | 71 s |
| `test_e2e.py` | 1 s |

The `docker:` scans take most of the time of a full run: each file and command is one `docker exec`.

A run of all 114 fixtures in one go has not been measured. The dry run of the 80 new ones, with all builds, took 20 minutes in five parts with `--jobs 2` on a machine that was busy with other work. Expect a full run to take several times as long as before, and use `--fixtures` while you work on one part. The new fixtures need an estimated 2 to 3 GB for images and build cache, judged by the free disk space during the builds and not measured on its own. Of the exported file systems only the ones in use lie on disk, one per job.

## Expected verdicts

`expected.yaml` was derived by hand from the detections, `observations/` and the verdict table in section 5 of `docs/SPEC.md`. When a scan disagrees with it, find out which of the two is wrong first. Do not copy a scanner's answer into it.

`test_e2e.py` checks it against `observations/` and `content/detections`: package versions, which detections apply to a fixture at all, which have no row for its distribution, and which banner is in a probe's range. A changed row or a new detection shows up there before any scan.

A verdict has three views: `live` as root, `user` without root (left out when it is the same) and `rootfs`. Where a dossier exists, the verdicts follow its `states.yaml`, and `test_e2e.py` checks that: the state named in `why` exists, the first verdict of a view is one the table gives, and nothing is accepted that the table lists under `never`. A list of verdicts means that the table accepts several answers.

To add a detection: add its id, a verdict in the blocks under `shared` for the fixtures it does not concern, and verdicts for the others. To add a fixture: write the Dockerfile, or a state in the `states.sh` of an existing one, describe it in `fixtures.yaml` with assertions for the state it claims, run `--dry-run --observe`, then add its verdicts. In a Dockerfile with build arguments, declare `LAB_STATE` after the packages are installed. A build argument that is declared earlier is part of the cache key of every step after it, and each state would get package layers of its own.

## Limits

- **Containers share the host's kernel.** A kernel vulnerability, a kernel module or a sysctl default cannot be reproduced here. That needs virtual machines.
- **Appliances and Windows are not covered.** Network devices, hypervisors and vendor appliances do not run as containers, and neither does anything on Windows in this lab.
- **A fixture is a minimal install.** Most have no init system, few packages and one service. The lab shows that a detection is right on these states. It says nothing about accuracy on real hosts, and it is not a measurement of false positives.
- **`exposed` means the precondition holds.** Nothing is exploited, so the lab does not show that a fixture can be attacked.
- **`docker:` is a lab transport.** The `ssh` mode is the one that resembles use on real hosts, and only six fixtures have it. The `user` mode is `docker exec` with another user id, not a login.
- **Same-named packages.** The nginx.org package is called `nginx`, like Debian's source package. The content tells them apart through `nginx-common`. See `docs/LIMITS.md`.
- **One architecture.** The fixtures were built and checked on amd64 only.
- **Old packages must stay available.** Builds fetch from snapshot.debian.org, snapshot.ubuntu.com, dl.rockylinux.org, vault.centos.org, registry.access.redhat.com, download.webmin.com, the Alpine installation media and the Alpine v3.19 and v3.21 repositories. All but the last keep old versions. Alpine keeps only the last build of a package, which no longer changes for these two releases.

The fixtures are vulnerable on purpose. Do not publish their ports or push the images. `cups-vuln-systemd`, `el9-ssh-unit-dropin`, `telnetd-socket` and the five `el9-ssh-*` fixtures of the breaker with systemd run it in a privileged container, so prefer a disposable machine for the lab. All but the first have the units masked that would change kernel settings of the host.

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
