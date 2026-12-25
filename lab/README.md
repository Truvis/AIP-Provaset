# Lab

Docker containers in known states, and a harness that scans them and compares every verdict with a file written beforehand.

| Path | What it is |
| --- | --- |
| `fixtures/fixtures.yaml` | What to build, how to run it, and read-only assertions on the state each container must be in |
| `fixtures/<name>/Dockerfile` | One fixture, or one software with many states: then a script makes each state (`common/samba-state.sh`, `common/coredump-state.sh`, `needrestart/states.sh`). Base images are pinned by digest, packages by exact version, single files by checksum |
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

### Samba, needrestart and systemd-coredump

147 fixtures for four CVEs, made from 19 Dockerfiles. 126 came first, and what this section says about them does not hold for the 21 of the next one. Each fixture is one row of `content/dossiers/<ID>/states.yaml`, and `why` in `expected.yaml` names the row. `proves` in `fixtures.yaml` says in one line what each one is for. The verdicts were written from the state tables, by somebody who had not seen the detections, and no scanner was run to find them.

| Fixtures | Software | States |
| --- | --- | --- |
| `samba-u18-*` (13) | Ubuntu 18.04, samba 2:4.7.6+dfsg~ubuntu-0ubuntu2 | CVE-2020-1472 where the built-in default is `auto`: AD and classic domain controllers, the role in other spellings and in an include, the safe line in places where it does not count |
| `samba-u20-*` (36) | Ubuntu 20.04, samba 2:4.11.6+dfsg-0ubuntu1 and the fix 0ubuntu1.5 | CVE-2020-1472 where the default is `yes`: every spelling and every other place of the unsafe line, a file only root can read, a file that is not UTF-8, no file, client only, fixed |
| `samba-r75-*`, `samba-r79-*` (5) | RHEL 7.9 (Red Hat's UBI image) with samba 4.7.1-6.el7, 4.10.16-5.el7 and the fix -9.el7_9. **Stand-in**, see below | CVE-2020-1472: one row covers both defaults. The same file is exposed on one build and not on the other |
| `samba-d12-*` (36) | Debian 12, samba 2:4.17.12+dfsg-0+deb12u2, the fix deb12u3, and two of Debian's own backports | CVE-2025-10230: each of the three parts missing, hooks that only look empty, includes, options, drop-ins, spellings. The backport 4.22.4 sorts above the fix and does not have it |
| `samba-d13-*` (3), `samba-u24-*` (1), `samba-alpine-*` (2), `samba-r9-*` (2) | Debian 13, Ubuntu 24.04, Alpine 3.21 and 3.22, RHEL 9 with its own Samba and with that of Tranquil IT | CVE-2025-10230 on other platforms: fixed, no row, no domain controller in the distribution, a domain controller from elsewhere |
| `needrestart-*` (14) | Debian 12, needrestart 3.6-4+deb12u1, the fix deb12u2 and a backport. Ubuntu 22.04 on both sides of its fix | CVE-2024-48990. The detection is version only, so the states with a setting all expect `exposed`. They are here for the day a condition is written: `needrestart-override-in-conf-d` has to stay `exposed` |
| `coredump-*` (13) | Debian 12, systemd 252.36, the fix 252.38 and two backports. RHEL 8, 9.1, 9.6 and the fix on 9.7 | CVE-2025-4598, version only: which package holds the helper on which release, and files that set the mitigation or take it back |
| `services-debian-11` | Debian 11 with affected builds of all three | No row for any of the four. The answer is `version_unknown` |

Every state is proven with the software's own tools: `testparm` and `samba-tool testparm` (`lab-samba-effective` prints role, `server schannel`, `wins support` and `wins hook`), Perl reading the files of needrestart the way needrestart does (`lab-interpscan`), and `systemd-sysctl --cat-config` (`lab-next-boot`). `testparm` does not follow `config file` and `SMB_CONF_PATH`. For the two fixtures with those, `smbd` was started once during the build, without a network, and the lines in which it names the settings it read are kept in the image. Four of the counterexamples below do the same.

No Samba daemon runs in any fixture, and no domain is provisioned. The hook that some files name is a script that does nothing. needrestart is never run.

What is not the real thing (`stand_in` in `fixtures.yaml`):

- **Samba and systemd on RHEL.** The images are Red Hat's, so `/etc/os-release` says `rhel`. Red Hat's public repositories list the newest build only, so the packages are CentOS 7 and Rocky Linux rebuilds with the same version and release. `coredump-r8` is Red Hat's own build.
- **The kernel settings of CVE-2025-4598.** `fs.suid_dumpable` and `kernel.core_pattern` belong to the machine that runs the lab. The fixtures neither set nor check them. What a fixture shows is the package and what its files would set at the next boot.

States of the dossiers that have no fixture:

| State | Why |
| --- | --- |
| `u20-started-by-hand` (CVE-2020-1472), `started-by-hand` (CVE-2025-10230) | A second Samba with a file of its own. The facts are those of a safe server, so no detection can be right on both. A person has to accept it by name |
| `r7-gluster-build` (CVE-2020-1472), `ppa-ubuntu` (CVE-2025-10230) | Packages from elsewhere that sort above the fix and do not have it. The answer today is `not_affected`, which is **wrong**, and no row with a source is known that repairs it |
| `u20-replaced-unit-not-enabled` (CVE-2020-1472) | It needs a running systemd. `break.md` has the run |
| `u18-first-update`, `u18-value-with-comment`, `u20-no-in-a-share` (CVE-2020-1472), `classic-pdc-wins-hook`, `dc-invalid-boolean` (CVE-2025-10230) | Every answer about an affected build is accepted, so a fixture would show nothing |
| States of CVE-2025-4598 that differ in live kernel values | They need a virtual machine. A version-only detection gives the same answer for all of them |
| `set-to-1`, `off-in-conf-d-wrong-name`, `quoted-key`, `other-config-file`, `hooks-removed`, `ubuntu-2604` (CVE-2024-48990), `ubuntu-1804`, `fixed-old-pattern`, `spelled-*`, `persisted-in-other-file` (CVE-2025-4598) | The version-only answer is that of a fixture that is there |

### Counterexamples

21 fixtures came out of the attempt to break the four detections. Each one is a state in which a detection gave a wrong "not exposed" or "not affected" on 25 December 2026. `content/dossiers/<ID>/break.md` has the proof and every attempt that found nothing. **They fail until the detections are repaired, and `make e2e` fails with them.** Their verdicts say what the state is and not what the scanner says.

| Fixtures | State | CVE |
| --- | --- | --- |
| `samba-*-no-break-space*` (5) | A no-break space (U+00A0) in front of a safe line, as pasted from a web page. Samba does not know the parameter, the scanner believes the line | CVE-2020-1472, CVE-2025-10230 |
| `samba-*-section-in-quotes` (2) | The safe line stands in a share called `"global"`, with the quote characters | both |
| `samba-*-dropin-for-a-prefix`, `-dropin-below-usr`, `-manager-environment` (6) | systemd gives the daemon another file, from a place the condition does not look at | both |
| `samba-*-config-on-another-file-system` (2) | The image does not hold the file that Samba reads | both |
| `samba-u18-comment-while-running` | A comment behind the safe value. The running smbd ignores the line | CVE-2020-1472 |
| `samba-u14-*` (3) | Ubuntu 14.04: smbd 4.1.6 starts with a value it does not know, and upstart starts it with another file | CVE-2020-1472 |
| `needrestart-from-testing` | The affected 3.7-3 of Debian testing on Debian 12 | CVE-2024-48990 |
| `coredump-r10-hyperscale` | The affected systemd 257.5 of the CentOS Hyperscale SIG on RHEL 10.1 | CVE-2025-4598 |

`lab/tools/samba_attacks.py` writes 71 configurations into a Samba fixture, one after the other, and compares Samba's own reading with the scan.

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

`docker`, `user` and `rootfs` cover all 161 fixtures, `ssh` the three that run sshd, `http` the four that run nginx.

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
lab/e2e.py --fixtures 'samba-d12-*,needrestart-*'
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

Measured on 25 December 2026 on 4 CPUs, base images present and builds cached.

| Run | Time |
| --- | --- |
| `make e2e`, 14 fixtures, all modes, 460 checks | 49 to 52 s |
| `make demo` | 51 s |
| `e2e.py --dry-run`, 14 fixtures, 134 checks | 24 s |
| `selftest.py`, 7 fixtures, three harness runs | 43 s |
| `selftest.py --all` | 71 s |
| `test_e2e.py` | 5 to 10 s |

These times are from the first 14 fixtures. The 126 fixtures for Samba, needrestart and systemd-coredump were built and checked with `--dry-run` in groups, each in 1 to 5 minutes on a machine that was busy with other work. No scan of them has been timed.

The `docker:` scans take most of the time of a full run: each file and command is one `docker exec`.

## Expected verdicts

`expected.yaml` was derived by hand from the detections, `observations/` and the verdict table in section 5 of `docs/SPEC.md`. When a scan disagrees with it, find out which of the two is wrong first. Do not copy a scanner's answer into it.

`test_e2e.py` checks it against `observations/` and `content/detections`: package versions, which detections apply to a fixture at all, which have no row for its distribution, and which banner is in a probe's range. A changed row or a new detection shows up there before any scan.

A verdict has three views: `live` as root, `user` without root (left out when it is the same) and `rootfs`. Where a dossier exists, the verdicts follow its `states.yaml`, and `test_e2e.py` checks that: the state named in `why` exists, nothing is accepted that the table lists under `never`, and every accepted verdict is one the table gives, or `exposed` where that is the truth, or `affected_exposure_unknown` on an affected build. A list of verdicts means that several answers are right.

To add a detection: add its id, a verdict in the blocks under `shared` for the fixtures it does not concern, and verdicts for the others. To add a fixture: write the Dockerfile, or a state in the script of an existing one, describe it in `fixtures.yaml` with assertions for the state it claims, run `--dry-run --observe`, then add its verdicts. In a Dockerfile with build arguments, declare `LAB_STATE` after the packages are installed. A build argument that is declared earlier is part of the cache key of every step after it, and each state would get package layers of its own.

## Limits

- **Containers share the host's kernel.** A kernel vulnerability, a kernel module or a sysctl default cannot be reproduced here. That needs virtual machines.
- **Appliances and Windows are not covered.** Network devices, hypervisors and vendor appliances do not run as containers, and neither does anything on Windows in this lab.
- **A fixture is a minimal install.** Most have no init system, few packages and one service. The lab shows that a detection is right on these states. It says nothing about accuracy on real hosts, and it is not a measurement of false positives.
- **`exposed` means the precondition holds.** Nothing is exploited, so the lab does not show that a fixture can be attacked.
- **`docker:` is a lab transport.** The `ssh` mode is the one that resembles use on real hosts, and only three fixtures have it. RPM and Alpine systems are not scanned over SSH.
- **Same-named packages.** The nginx.org package is called `nginx`, like Debian's source package. The content tells them apart through `nginx-common`. See `docs/LIMITS.md`.
- **One architecture.** The fixtures were built and checked on amd64 only.
- **Old packages must stay available.** Builds fetch from snapshot.debian.org, snapshot.ubuntu.com, the release pockets of archive.ubuntu.com, launchpad.net, vault.centos.org, dl.rockylinux.org, samba.tranquil.it, mirror.stream.centos.org, registry.access.redhat.com and the Alpine repositories. All but the last keep old versions. Alpine keeps only the last build of a package. That no longer changes for v3.19. For v3.21 and v3.22 it can: then `samba-alpine-321` and `samba-alpine-322` do not build until their version is raised.
- **Disk.** Fixtures that share an image cost a few KB each. A set of packages of its own costs 150 to 450 MB. The fixtures for Samba, needrestart and systemd-coredump have 36 such sets, about 9 GB with the build cache (added up from single images, not measured in one run). On a small disk run them in groups with `--fixtures` and remove the images in between.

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
