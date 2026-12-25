# Containers on a machine

Research for the question how Provaset handles Docker, Podman, containerd, LXC and the others on a machine that it reads over SSH. Work in progress, 2026-12-25 (UTC). Marks: [M] measured on the build machine, [R] read in our code, [V] stated by the maker at the address, [A] assumed.

## First results, measured [M]

Kernel 6.18.44, Docker 29.10.2 with the containerd store, cgroup v1, account 65534 without any group or right.

| Asked as | `/proc/<pid>/cgroup`, `status`, `mountinfo`, `cmdline`, `uid_map`, `net/tcp`, `net/dev` | `/proc/<pid>/root/...`, `exe`, `ns/*` | Layer directory below `/var/lib/docker` | `environ` | `/etc/shadow` |
| --- | --- | --- | --- | --- | --- |
| no right | yes | no | no | no | no |
| `CAP_SYS_PTRACE` only | yes | yes, files that everybody may read | no | no | no |
| `CAP_DAC_READ_SEARCH` only | yes | no | yes | no | yes |

Seen without any right: number of containers, their ids, which ones share an image (same list of lower directories in `mountinfo`), capabilities, seccomp, "no new privileges", user, a mounted Docker socket, shared network, process and IPC namespace of the host (device numbers of `sysfs`, `proc`, `mqueue`), read-only root.
