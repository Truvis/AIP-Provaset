# Trying the readers for the settings of servers

A condition can ask the settings of rsyslog, dnsmasq, avahi-daemon and MariaDB (`docs/AUTHORING.md` section 9.2). The readers in `internal/collect` follow the source of each program. This tries them on the programs themselves: each way to write the settings that `cases.py` has runs in a container with systemd, and every answer of the scanner is held against what the running program says about itself.

```
docker build -t lab/debian-13 --build-arg BASE=debian:13 -f lab/servers/debian.Dockerfile lab/servers      # about 500 MB more than the base
CGO_ENABLED=0 go test -c -o /tmp/collect.test ./internal/collect
lab/servers/try.py lab/debian-13 debian-13 /tmp/collect.test                                                # one system, 15 to 25 minutes
lab/servers/try.py lab/debian-13 debian-13 /tmp/collect.test dnsmasq "a loop"                               # one server, one case
```

It needs Docker with privileged containers, and nothing leaves the machine. The containers of Ubuntu take the same file with `BASE=ubuntu:24.04`, and `rhel.Dockerfile` is for AlmaLinux 9. It copies a file `proxy.crt`, which can be empty, for builders behind a proxy.

| Server | What the program itself says |
| --- | --- |
| rsyslogd | The libraries that it has loaded, its sockets, and what it writes about its configuration with `-d`. Whether it reads the log socket shows when somebody writes into it |
| dnsmasq | A question from outside of the container, its sockets, and the lines that it logs at its start |
| avahi-daemon | The cards that it names in its log, its name on the bus, and `avahi-publish` |
| mariadbd | `SHOW GLOBAL VARIABLES`, the list of plugins, and its sockets |

What no program says about itself stands in the case as `expect`.

| Word | Meaning |
| --- | --- |
| `same` | Both say the same |
| `no answer` | The scanner says that it could not read it. The reason stands below |
| `more than there is` | The scanner says more than what the program has, such as a module behind a mistake in the file. A flaw looks more urgent then |
| `WRONG` | The scanner says "not used" or "nowhere", and the program does it. This must never stand here, and the command ends with 1 |

`results/` has what came back on each system. A change of a reader, and a new version of one of the programs, should run this again.
