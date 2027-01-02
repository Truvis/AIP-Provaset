# Trying the readers for the settings of servers

A condition can ask the settings of rsyslog, dnsmasq, avahi-daemon and MariaDB (`docs/AUTHORING.md` section 9.2). The readers in `internal/collect` follow the source of each program. This tries them on the programs themselves: each way to write the settings that `cases.py` has runs in a container with systemd, and every answer of the scanner is held against what the running program says about itself.

```
lab/servers/build.sh debian-13 lab/debian-13                                                                # about 500 MB more than the base
CGO_ENABLED=0 go test -c -o /tmp/collect.test ./internal/collect
lab/servers/try.py lab/debian-13 debian-13 /tmp/collect.test                                                # one system, about 20 minutes
lab/servers/try.py lab/debian-13 debian-13 /tmp/collect.test dnsmasq "a loop"                               # one server, one case
```

It needs Docker with privileged containers, and nothing leaves the machine. The systems are `debian-12`, `debian-13`, `ubuntu-22.04`, `ubuntu-24.04` and `almalinux-9`. The workflow `lab-servers` tries all of them side by side on machines of GitHub: push a branch `lab-servers/<anything>`, and download the answers. A builder for AlmaLinux behind a proxy takes its certificate from `lab/servers/proxy.crt`.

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

`results/` has what came back on each system on 2 January 2027, with the versions of the servers: 4,533 answers were the same, 1,389 were "no answer", 25 said more than there is, and none was wrong. Most of "no answer" are the cases that are meant for it: a file that was changed after the start, one with a mistake, a variable. A change of a reader, and a new version of one of the programs, should run this again.

**What it costs.** On one machine all four servers take about 90 commands, beside the 130 that find out what starts anything. Over SSH that were 20 seconds on a busy machine, and on the machine itself less than one.
