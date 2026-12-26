# Process lists of machines with containers

One file is one machine. The test `TestContainersOfEachEngine` makes the files of `/proc` from it, reads them over SSH and compares the answer with `want`.

- `source` names the page that says how the engine names the group of a container. The form of `/proc/<pid>/cgroup` itself is from https://man7.org/linux/man-pages/man7/cgroups.7.html, the relative names inside of a container from https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html, `NSpid` from https://man7.org/linux/man-pages/man5/proc_pid_status.5.html.
- `kind` is `recorded`, with day and versions, or `written`, from that page and not seen on a machine.
- `self` is the process that reads: its numbers and its groups.
- Then one process on a line: number, parent, name, numbers in each number space (`NSpid`), groups. Groups are separated by a blank. `{a}` stands for a number of 64 digits, another one for each letter. `v1(PATH)` stands for the lines of cgroup version 1 with that path in each hierarchy.
