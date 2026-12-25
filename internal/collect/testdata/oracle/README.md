# Recorded answers of the real programs

Each file holds small configurations and what the real program made of them. The tests in `internal/collect` check that the readers of this package come to the same answer. All programs ran in containers without a network, on 2026-12-25.

| File | Program | Asked with |
| --- | --- | --- |
| `kmod.json` | kmod 30 on Debian 12, with the modules of linux-image-6.1.0-50-amd64 | `modprobe -n -v --show-depends`, `modprobe -c` |
| `samba.json` | Samba 4.17 on Debian 12 | `testparm -s --section-name --parameter-name` |
| `grafana.json` | Grafana 11.6.0, official image | `GET /api/admin/settings` |
| `airflow.json` | Airflow 1.10.10, official image | `AirflowConfigParser.get`, `getboolean` |
| `redis.json` | Redis 7.4.6, official image | `CONFIG GET`, `ACL LIST`, `EVAL` |
| `postfix.json` | Postfix 3.7 on Debian 12 | `postconf -xh`, `-n`, `-Px` |
| `squid.json` | Squid 5.7 on Debian 12 | `squid -k parse` |
| `httpd.json` | Apache 2.4.68 on Debian 12, 2.4.62 on Rocky Linux 9 and in the official image. The last seven cases: 2.4.72 on Debian 12 | `-t -D DUMP_CONFIG`, `-M` |
| `tomcat.json` | Tomcat 10.1.55 on Debian 12 | the connectors in its log, the answer to `PUT` |
| `imagemagick.json` | ImageMagick 6.9.11 on Debian 12 | `identify -list policy` |
| `php.json` | PHP 8.2.32 on Debian 12, command line | `ini_get` |
| `phpfpm.json` | PHP-FPM 8.2.37 on Debian 12 behind Apache, without 20-shmop.ini | `ini_get` and `extension_loaded` in a page |
| `docker.json` | dockerd 29.10.2 | `dockerd --validate` |
| `mongod.json` | MongoDB 7.0.28, official image | `mongod --outputConfig` |
| `systemd-239.json`, `systemd-252.json`, `systemd-257.json` | systemd of Rocky Linux 8, Debian 12 and Debian 13, each as the first process of a container | services whose program writes down its arguments and some variables, and `systemctl show` |
| `shell.json` | dash 0.5.12 of Debian 12 and BusyBox 1.36.1 of Alpine 3.19 | scripts whose program writes down its arguments and some variables. `busybox` stands there where the two differ |

Passwords in these files are made up. To add a case, put the configuration in front of the same program and record its answer. Never write an answer by hand.
