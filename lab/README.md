# Lab

Docker containers in known states, and a harness that scans them and compares every verdict with a file written beforehand.

| Path | What it is |
| --- | --- |
| `fixtures/fixtures.yaml` | What to build, how to run it, and read-only assertions on the state each container must be in |
| `fixtures/<name>/Dockerfile` | One fixture, or one software with many states: then `states.sh` next to it makes each state. Base images are pinned by digest, packages by exact version, single files by checksum |
| `expected.yaml` | The verdict of every detection on every fixture, as root, without root and offline, with one line of reasoning each. `limits` in it names what a detection cannot do, see "Known limits" |
| `coverage.yaml`, `fixtures/coverage.yaml` | The second part: version rows from bundles and the facts that return settings, on 11 fixtures |
| `content/`, `make_content.py` | The content of the second part, readable, and the script that packs and signs it: a few real rows per release and one invented detection per fact |
| `observations/` | Raw command output and configuration files from each fixture, recorded without the scanner. Parsers and expectations are written against these |
| `e2e.py`, `run.sh` | The harness. `make e2e` calls `run.sh`, which calls `e2e.py` |
| `selftest.py`, `selftest/fake-provaset` | A test of the harness with a stand-in that prints canned reports |
| `test_e2e.py` | Unit tests of the harness logic and consistency checks of the files above. No Docker needed |
| `devices/` | Devices that this machine plays, for `provaforge.attacked --prove --play` (`go build ./lab/devices`), and `real.py`: the ways into devices against real programs in containers. `docs/DEVICES.md` section 4 |
| `realtests/` | The machines on which the real tests are proven, and the program that writes the proofs. It has a README of its own |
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

#### Counterexamples

20 more fixtures for the same four CVEs. Each one is a machine for which a detection gave a wrong answer when it was attacked (`break.md` in its dossier). All 20 failed with the detections of commit 63f5c55. They pass since the repair, and `gate.md` in the dossier says how each one was closed.

| Fixtures | State |
| --- | --- |
| `musl-ssh-rc-conf-line`, `-boot-options`, `-second-service`, `-init-script` | The main file refuses passwords, and the next start of an enabled service accepts them. The entry point starts each service once, writes what it offers to `/run/lab-last-start` and stops it |
| `musl-ssh-other-name`, `musl-ssh-on-demand` | A second sshd is open now, without a process called sshd |
| `musl-ssh-command-line-off`, `el9-ssh-options-strict` | The workaround stands on the command line. The server is safe, and the version-only detections say "exposed" (known limit) |
| `el9-ssh-default-environment`, `-unit-elsewhere`, `-socket-template`, `-other-socket`, `-other-name` | The files of RHEL 9 are strict, and systemd starts an sshd that is not (with systemd) |
| `musl-ssh-of-324`, `el92-ssh-of-93`, `bookworm-ssh-of-trixie`, `telnetd-of-bookworm` | An affected build of a newer release on an older one. It sorts above the fix of the older one |
| `focal-ssh-fips` | The version of the FIPS build of Ubuntu 20.04. **Stand-in**: the program is the build of the normal stream |
| `webmin-1920-second-instance`, `webmin-1920-other-file` | Another configuration file than the usual one asks for new passwords |

States of the dossiers that have no fixture: the daemon that was not restarted after an update and the machine without any password hash (CVE-2026-123158, both known limits that no scan can see), the server of `netkit-telnet` on Ubuntu 22.04 and Ubuntu 26.04 (CVE-2026-24061), the second line with the same key, the loopback address and the custom login program (CVE-2026-24061, no difference for a version-only answer), and quotes around `2` in `passwd_mode` (CVE-2019-15107, every affected answer is accepted).

Webmin is never started, neither in the build nor in a container: the packages 1.882 to 1.921 hold a script that somebody altered. Nothing opens a telnet or a password session. The states are proven with `sshd -T`, the command line of the running daemon (`lab-running-sshd`), the listening ports, the hash of the script and Webmin's own reader of `miniserv.conf` (`lab-passwd-mode`).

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

"Known gap" in `why` marks one kind of state. These checks pass and record the limit:

- **The expected answer is not the truth, and no fact shows it.** A process older than its package (`nginx-both-fixed-package-old-process`), a program that no package and no product fact knows (`php-usr-local`, `squid-usr-local`), and a file changed after the start (`squid-changed-after-start`), where the version-only answer happens to be right.

The gaps that the gate step closed are marked `closed_gap` in the state tables: an include from `-g`, the packages of sury.org and the Software Collections, and `nginx-both-changed-after-start`, where the answer is "exposure unknown" now.

#### Counterexamples

24 fixtures from 11 new Dockerfiles and that of `nginx-deb12`, which the break step added on 25 December 2026. Each one got a wrong answer that day. `content/dossiers/<ID>/break.md` has the cause of each and `gate.md` the repair. They pass since then.

| Fixtures | State | Wrong answer before the repair |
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

One more came with the gate step: `nginx-both-program-removed`, where nginx was removed and `nginx-common` is left. It is the only state in which the two rewrite detections still say "not exposed".

### Samba, needrestart and systemd-coredump

147 fixtures for four CVEs, made from 19 Dockerfiles. 126 came first, and what this section says about them does not hold for the 21 of the next one. A 148th came with the gate step: `samba-d13-file-server`, a standalone server on Debian 13 without `samba-ad-dc`, the only state in which the detection of CVE-2025-10230 says "not exposed". Each fixture is one row of `content/dossiers/<ID>/states.yaml`, and `why` in `expected.yaml` names the row. `proves` in `fixtures.yaml` says in one line what each one is for. The verdicts were written from the state tables, by somebody who had not seen the detections, and no scanner was run to find them.

| Fixtures | Software | States |
| --- | --- | --- |
| `samba-u18-*` (13) | Ubuntu 18.04, samba 2:4.7.6+dfsg~ubuntu-0ubuntu2 | CVE-2020-1472 where the built-in default is `auto`: AD and classic domain controllers, the role in other spellings and in an include, the safe line in places where it does not count |
| `samba-u20-*` (36) | Ubuntu 20.04, samba 2:4.11.6+dfsg-0ubuntu1 and the fix 0ubuntu1.5 | CVE-2020-1472 where the default is `yes`: every spelling and every other place of the unsafe line, a file only root can read, a file that is not UTF-8, no file, client only, fixed |
| `samba-r75-*`, `samba-r79-*` (5) | RHEL 7.9 (Red Hat's UBI image) with samba 4.7.1-6.el7, 4.10.16-5.el7 and the fix -9.el7_9. **Stand-in**, see below | CVE-2020-1472: one row covers both defaults. The same file is exposed on one build and not on the other |
| `samba-d12-*` (36) | Debian 12, samba 2:4.17.12+dfsg-0+deb12u2, the fix deb12u3, and two of Debian's own backports | CVE-2025-10230: each of the three parts missing, hooks that only look empty, includes, options, drop-ins, spellings. The backport 4.22.4 sorts above the fix and does not have it |
| `samba-d13-*` (3), `samba-u24-*` (1), `samba-alpine-*` (2), `samba-r9-*` (2) | Debian 13, Ubuntu 24.04, Alpine 3.21 and 3.22, RHEL 9 with its own Samba and with that of Tranquil IT | CVE-2025-10230 on other platforms: fixed, no row, no domain controller in the distribution, a domain controller from elsewhere |
| `needrestart-*` (14) | Debian 12, needrestart 3.6-4+deb12u1, the fix deb12u2 and a backport. Ubuntu 22.04 on both sides of its fix | CVE-2024-48990. The detection is version only, so the states with a setting all expect `exposed`. They are here for the day a condition is written: `needrestart-override-in-conf-d` has to stay `exposed` |
| `coredump-*` (13) | Debian 12, systemd 252.36, the fix 252.38 and two backports. RHEL 8, 9.1, 9.6 and the fix on 9.7 | CVE-2025-4598, version only: which package holds the helper on which release, and files that set the mitigation or take it back |
| `services-debian-11` | Debian 11 with affected builds of all three | CVE-2025-4598 has a row from the Debian tracker (DLA-4259-1). The other three have none, and the answer is `version_unknown` |

Every state is proven with the software's own tools: `testparm` and `samba-tool testparm` (`lab-samba-effective` prints role, `server schannel`, `wins support` and `wins hook`), Perl reading the files of needrestart the way needrestart does (`lab-interpscan`), and `systemd-sysctl --cat-config` (`lab-next-boot`). `testparm` does not follow `config file` and `SMB_CONF_PATH`. For the two fixtures with those, `smbd` was started once during the build, without a network, and the lines in which it names the settings it read are kept in the image. Four of the counterexamples below do the same.

No Samba daemon runs in any fixture, and no domain is provisioned. The hook that some files name is a script that does nothing. needrestart is never run.

What is not the real thing (`stand_in` in `fixtures.yaml`):

- **Samba and systemd on RHEL.** The images are Red Hat's, so `/etc/os-release` says `rhel`. Red Hat's public repositories list the newest build only, so the packages are CentOS 7 and Rocky Linux rebuilds with the same version and release. `coredump-r8` is Red Hat's own build.
- **The kernel settings of CVE-2025-4598.** `fs.suid_dumpable` and `kernel.core_pattern` belong to the machine that runs the lab. The fixtures neither set nor check them. What a fixture shows is the package and what its files would set at the next boot.

States of the dossiers that have no fixture:

| State | Why |
| --- | --- |
| `u20-started-by-hand` (CVE-2020-1472), `started-by-hand` (CVE-2025-10230) | A second Samba with a file of its own. The facts are those of a safe server. The detections answer "exposure unknown" for both |
| `r7-gluster-build` (CVE-2020-1472), `ppa-ubuntu` (CVE-2025-10230) | Packages from elsewhere that sort above the fix and do not have it. The second rows cover them, and embedded tests check it |
| `u20-replaced-unit-not-enabled` (CVE-2020-1472) | It needs a running systemd. `break.md` has the run |
| `u18-first-update`, `u18-value-with-comment`, `u20-no-in-a-share` (CVE-2020-1472), `classic-pdc-wins-hook`, `dc-invalid-boolean` (CVE-2025-10230) | Every answer about an affected build is accepted, so a fixture would show nothing |
| States of CVE-2025-4598 that differ in live kernel values | They need a virtual machine. A version-only detection gives the same answer for all of them |
| `set-to-1`, `off-in-conf-d-wrong-name`, `quoted-key`, `other-config-file`, `hooks-removed`, `ubuntu-2604` (CVE-2024-48990), `ubuntu-1804`, `fixed-old-pattern`, `spelled-*`, `persisted-in-other-file` (CVE-2025-4598) | The version-only answer is that of a fixture that is there |

#### Counterexamples

21 fixtures came out of the attempt to break the four detections. Each one is a state in which a detection gave a wrong "not exposed" or "not affected" on 25 December 2026. `content/dossiers/<ID>/break.md` has the proof and every attempt that found nothing, `gate.md` the repair. Their verdicts say what the state is and not what the scanner says.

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
| `docker` | `bin/provaset` on the host | `docker:<container>`, live facts as root |
| `user` | The same, with a `docker` wrapper in front that adds `--user 65534:65534` to `docker exec` | Live facts that an account without root can read |
| `rootfs` | The scanner image, no network, read-only | `rootfs:/target`, the exported file system mounted read-only |
| `ssh` | The scanner image on the lab network | `ssh://root@<fixture>:22` with a key pair and a `known_hosts` file made for the run |
| `http` | The scanner image on the lab network | `http://<fixture>:<port>`, probes only |

`docker`, `user` and `rootfs` cover all 411 fixtures, `ssh` six that run sshd (three Debian 12 with the first detections, one each on Alpine, Debian 12 and RHEL 9), `http` the four that run nginx. The second part uses `docker`, `rootfs` and `ssh`.

For each scan the harness checks:

- the verdict of every detection, or for `http` whether there is a `potential` finding. An `affected_exposure_unknown` finding has to name the facts it lacks;
- an answer that `limits` allows is printed as `PASS (limit)` and counted apart, see "Known limits";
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
make e2e                    # builds bin/provaset, signs dist/e2e-content and dist/lab-content, runs both parts
make e2e-detections         # the first part, make e2e-coverage the second
make e2e-detections E2E_ARGS="--part 3/12 --inside --modes docker,user,rootfs"   # a twelfth of all 411 fixtures
make demo                   # the two loops

lab/e2e.py --dry-run        # everything that needs no scanner
lab/e2e.py --fixtures ssh-vuln,ssh-fixed --modes docker
lab/e2e.py --fixtures 'webmin-*,telnetd-*'
python3 lab/test_e2e.py     # unit tests, no Docker
python3 lab/selftest.py     # the harness against the stand-in; --all for every fixture
```

Exit code 0 means every check passed, 1 that at least one did not, 2 that the harness could not run or was stopped. `lab/.out/` (git-ignored) gets `results.json`, the build logs and the scanner's output for every scan.

`e2e.py` reads the signed content from the directory that `--content` names. `make e2e` signs one for each part before it starts, so bundles that you signed into `dist/content` do not change the results. On its own the script uses `dist/content`.

`make e2e` takes the first 21 fixtures, in every mode. All 411 at once fit on no ordinary machine, because their containers run side by side. `--part N/M` takes one of M equal parts, and the workflow `ci` runs twelve of them on twelve computers when the lab is asked for.

The exported file systems need about 150 MB per fixture under `lab/.out` until the run ends. On a full disk use `--fixtures` to run a few at a time.

Useful options:

- `--jobs N`: fixtures handled at the same time. The default is the number of CPUs, at most 4. Each phase (build, start, export, scan and so on) runs over the fixtures in parallel. The checks of one fixture run one after the other. The table, `results.json` and the log are always in the order of `fixtures.yaml`; only the measured times differ between runs.
- `--keep`: leave containers, network and exports in place for a look around. `--purge` removes the containers and networks of every lab run on the machine later, also those of a run that was killed or of somebody else.
- `--scan-arg ARG`: an extra argument for `provaset scan`.
- `--inside`: the modes `docker` and `user` run the static binary in the container with the target `local:`, and not one `docker exec` for each file. The facts are the same and it is much faster. Use it for many fixtures, and run a few without it, because the transport `docker:` is then not tried.
- `--name-prefix`, `--image-prefix`: names of containers, networks and images, for a machine that several people share.
- `--observe`: record `observations/` again after a fixture changed. Fixtures with `like` are left out, because they have the packages of another one. Process ids and the ports of Docker's DNS change every time.

`Ctrl-C` and `SIGTERM` stop the run within seconds and still clean up. Do not start two runs of `selftest.py`, or one next to `e2e.py`: it checks that no lab container is left on the machine.

`lab/tools/attempts.py` tries the 91 ways of batch 1 to fool the web and proxy checks, and `--inside` works there too. **Run it after a change to a condition or to the collectors of nginx, PHP or Squid**: on 25 December 2026 it found a wrong "not exposed" and a token in a report that no fixture had shown.

### Run time

Measured on 25 December 2026 on 4 CPUs, base images present and builds cached, with the first 14 fixtures and before the `user` mode existed.

| Run | Time |
| --- | --- |
| `make e2e-detections`, 14 fixtures, all modes, 460 checks (470 since the finding about the release is judged) | 49 to 52 s |
| The same on a machine with other work, load average 20 to 30, 3 jobs | 135 to 283 s |
| `make e2e-coverage`, 11 fixtures, 655 checks, load average 20 to 30, 3 jobs | 135 s, and 727 s at a load of 40 |
| All 21 fixtures of the first part (677 checks) and 11 of the second (677) in seven parts, load average 30 to 85, 2 jobs | 28 and 20 minutes |
| `make demo` | 51 s |
| `e2e.py --dry-run`, 14 fixtures, 134 checks | 24 s |
| `selftest.py`, 7 fixtures (now 8), three harness runs | 43 s |
| `selftest.py --all` | 71 s |
| `test_e2e.py` | 1 s |

The `docker:` scans take most of the time of a full run: each file and command is one `docker exec`.

All 404 fixtures of `det-1a` took 87 minutes in the modes `docker`, `user` and `rootfs`, in 29 groups of 14 with `--jobs 3`, on a machine that was very busy with other work. The 411 fixtures after the merge took 65 minutes in 38 groups with `--inside`. A group took between 1 and 6 minutes, most of the builds came from the cache. They were not run in one go: the images of all fixtures together need more disk than was free, so the images of a group were removed after it. Use `--fixtures` while you work on one part, and add `ssh-vuln` when you use the mode `ssh`, because it carries the client. Of the exported file systems only the ones in use lie on disk, one per job.

## Expected verdicts

`expected.yaml` was derived by hand from the detections, `observations/` and the verdict table in section 5 of `docs/SPEC.md`. When a scan disagrees with it, find out which of the two is wrong first. Do not copy a scanner's answer into it.

`test_e2e.py` checks it against `observations/` and `content/detections`: package versions, which detections apply to a fixture at all, which have no row for its distribution, and which banner is in a probe's range. A changed row or a new detection shows up there before any scan.

A verdict has three views: `live` as root, `user` without root (left out when it is the same) and `rootfs`. Where a dossier exists, the verdicts follow its `states.yaml`, and `test_e2e.py` checks that: the state named in `why` exists, the first verdict of a view is one the table gives, and nothing is accepted that the table lists under `never`. A list of verdicts means that the table accepts several answers.

To add a detection: add its id, a verdict in the blocks under `shared` for the fixtures it does not concern, and verdicts for the others. To add a fixture: write the Dockerfile, or a state in the `states.sh` of an existing one, describe it in `fixtures.yaml` with assertions for the state it claims, run `--dry-run --observe`, then add its verdicts. In a Dockerfile with build arguments, declare `LAB_STATE` after the packages are installed. A build argument that is declared earlier is part of the cache key of every step after it, and each state would get package layers of its own.

## Known limits

`expected.yaml` says what the state of a fixture deserves. Seven detections of the first batch cannot give that answer everywhere: three have no condition, and four need a live scan as root for a "not exposed". `limits` in `expected.yaml` names them:

| Detections | They answer | In place of |
| --- | --- | --- |
| CVE-2026-123158, CVE-2023-48795, CVE-2019-15107 (version only) | exposed | "not exposed" or "exposure unknown" |
| CVE-2026-42945, CVE-2026-9256, CVE-2020-1472, CVE-2025-10230 | exposure unknown, offline and without root | "not exposed" |

The harness counts such an answer as `limit` and not as a pass. Only an answer that hides less can be a limit. A wrong "not exposed" or "not affected" always fails, and `test_e2e.py` checks that a limit is never an answer that the state table rules out.

## Limits

- **Containers share the host's kernel.** A kernel vulnerability, a loaded module or a sysctl default cannot be reproduced here. That needs virtual machines. The `kernel` fixture shows what is on disk, and the live answers of the kernel facts are those of the machine that runs the lab: `coverage.yaml` expects one without `initcall_blacklist` in its boot arguments.
- **Appliances and Windows are not covered by the fixtures.** `devices/` plays the answers of appliances, which shows that the scanner understands them and nothing about a real one. Network devices, hypervisors and vendor appliances do not run as containers, and neither does anything on Windows in this lab.
- **A fixture is a minimal install.** Most have no init system, few packages and one service. The lab shows that a detection is right on these states. It says nothing about accuracy on real hosts, and it is not a measurement of false positives.
- **`exposed` means the precondition holds.** Nothing is exploited, so the lab does not show that a fixture can be attacked.
- **`docker:` is a lab transport.** The `ssh` mode is the one that resembles use on real hosts, and only six fixtures have it. The `user` mode is `docker exec` with another user id, not a login.
- **Same-named packages.** The nginx.org package is called `nginx`, like Debian's source package. The content tells them apart through `nginx-common`. See `docs/LIMITS.md`.
- **One architecture.** The fixtures were built and checked on amd64 only.
- **Images that are made for one flaw** (`forge images --for`, `pipeline/provaforge/forge/back/on_demand.py`) start from Debian 12 or 13 as they are published today, or from Debian 11 or 10 as they were on 24 August 2026 and 12 June 2024. `on_demand/install.sh` checks the digests of the two lists of packages of that day before it installs anything. How the release is chosen stands in `docs/DETECTION_ENGINE.md` section 8.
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

## The web console

`console_e2e/` runs the web console from the outside against two of these machines: `make console-e2e`. [Its README](console_e2e/README.md) lists what each step proves.

`console_browser/` works with the real image, real machines and real version data in Chromium, the way a person does: `make console-browser`. [Its README](console_browser/README.md) has the steps.

`console_kit/` runs the scripts that install, start, back up, restore and update the console on a fresh Ubuntu 24.04 and a fresh Debian 12, each a container with systemd and Docker Engine inside: `make console-kit`. It builds the images from the checkout, as `scripts/install.sh` does for a person. `lab/console_kit/run.sh --help` has the options.
