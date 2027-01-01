# What the API says about use, for the pages

Branch `in-use`. The examples are real answers about one machine: Debian 13 on a disk with ext4, kernel 6.12.122-1, nginx, MariaDB and sshd, 45 days after its installation, scanned over SSH. They were made with the store and the services of the console from the JSON report of that scan. So the times of the console ("since", "at") are invented, and everything about the machine is read. Left out parts are marked with "...".

Seven states, in this order, the most urgent first. Every count has all seven.

| `state` | Word for the owner | Counts for severity and order |
| --- | --- | --- |
| `in_use` | In use | yes |
| `not_known` | Not known | yes |
| `can_start` | Every account can start it | yes |
| `on_disk` | Not running when we looked (a part of the kernel: Not loaded when we looked) | only when attackers use the flaw |
| `blocked` | Blocked | no |
| `not_installed` | Not installed | no |
| `not_built` | Not in this build | no |

Never write "not in use", "not affected" or "safe" for `on_disk`. `how` says more, and `part` names the program, the part of the kernel, or what makes it doubtful. **Do not write sentences for `how` yourself:** `model.Use{State, How, Part}.Words()` has one for each, and the text report uses the same. "Runs now: nginx", "Cron or a timer starts it: curl", "Starts for each connection: telnetd", "Every account can have it loaded: sctp", "Not known, something that starts on its own names it: mkinitramfs".

How they become one of the five answers of `DECISIONS.md` is the work of the branch `applies`. What this branch gives for it:

- `not_built`, `not_installed`, `blocked` are proven for this machine. The first two are "Not in use".
- `on_disk` is proven for the moment of the scan alone. A person can start it. That is "Only if", and its reason is the sentence of `Words()`.
- `can_start` is "Only if" too: somebody with an account on the machine has to do it.
- `not_known` is "Not checked".
- `in_use` alone is no "Yes". It says that the thing is there and working, and not that the flaw can be reached.

## 1. The page of a machine: "What runs"

`GET /api/v1/machines/{id}/contents`, `Services.InUse.Contents`

```json
{
  "measured": true,
  "at": "2026-12-25T10:00:00Z",
  "scan_id": "...",
  "inventory": {
    "complete": true,
    "programs": [
      {"name": "nginx", "package": "nginx", "version": "1.26.3-3+deb13u12", "account": "www-data", "processes": 2, "since": "2027-02-16T09:00:58Z", "unit": "nginx.service",
       "ports": [{"proto": "tcp", "address": "0.0.0.0", "port": 80}, {"proto": "tcp", "address": "::", "port": 80}]},
      {"name": "unattended-upgr", "with": "python3.13", "package": "unattended-upgrades", "version": "2.12", "account": "root", "processes": 1, "since": "2027-02-16T09:00:55Z", "unit": "unattended-upgrades.service"},
      ...
    ],
    "kernel": {"release": "6.12.122+deb13-amd64", "loaded": ["..."], "built_in": 191, "on_disk": 4230, "tree": "6.12", "proven": true},
    "packages": [
      {"name": "libssl3t64", "version": "3.5.9-1~deb13u1", "source": "openssl", "arch": "amd64", "in_use": "runs"},
      {"name": "sudo", "version": "1.9.16p2-3+deb13u9", "arch": "amd64", "in_use": "any_account"},
      {"name": "curl", "version": "8.14.1-2+deb13u7", "arch": "amd64"},
      ...
    ]
  },
  "users": [{"package": "openssl", "how": "runs", "part": "mariadbd", "programs": ["mariadbd", "nginx", "sshd", "..."], "reach": "all_addresses", "restart": "programs"}, ...]
}
```

- `measured: false`: no scan has told yet. Show nothing and say so.
- `processes: 0` with `starts` is a program that waits: `on_demand` (for a connection, its `ports` are those where systemd or inetd listens for it), `scheduled` (a timer), `starts` (a service that is enabled and does not run now). Show it behind those that run.
- A service for each connection looks like this (from another machine): `{"name": "telnetd", "package": "inetutils-telnetd", "version": "2:2.6-3+deb13u3", "processes": 0, "starts": "on_demand", "ports": [{"proto": "tcp", "address": "0.0.0.0", "port": 23}]}`.
- `with` is the interpreter. `package` and `version` are those of the script, when its package is known, else those of the interpreter.
- `place` stands only when no package brought the program. In the directory of a person it is `~/` and the name of the file.
- `unit` of a service with an instance has no instance: `getty@.service`.
- A package without `in_use` is one that nothing was seen to use. That is no statement: the page of the thing to fix has the answer.
- `inventory.complete: false` and the sentences in `inventory.not_known` ("this account may not look into 28 of 29 programs that run ...") belong on this page in one line, because then the list has holes.

## 2. The list of things to fix

`GET /api/v1/to-fix?machine={id}`, `Services.InUse.ToFix`. Without `machine` it is the list for all machines. Filter: `use=in_use|not_known|can_start|on_disk|blocked|not_installed|not_built`, repeatable.

```json
{"kind": "no_fix", "package": "busybox", "machines": 1, "findings": 36, "detections": 36, "kev": false, "priority": "high",
 "in_use": {
   "now": true, "severity": "high", "highest": "high",
   "flaws": {"in_use": 0, "not_known": 36, "can_start": 0, "on_disk": 0, "blocked": 0, "not_installed": 0, "not_built": 0},
   "machines": 1, "attacked": 0, "attacked_use": {...}, "since": "2026-12-25T10:00:00Z",
   "how": "named", "part": "mkinitramfs"}}
```

Words for it: "Not known, something that starts on its own names it: mkinitramfs".

- `how`, `part`, `places`, `programs`, `reach` and `restart` are there only when the filter names exactly one machine.
- `places`: the directories of something that no package brought. Two installations are one entry, and each directory has to be updated, so show all of them. In the report of another machine: `"places": ["/opt/atlassian/confluence-alt", "/opt/atlassian/confluence-neu"]`. Through the console only a test with invented places was made (`TestWhatIsInUse`).
- The entry of the kernel has no `how`, because each of its flaws is in another part: `"flaws": {"in_use": 269, "not_known": 69, "can_start": 114, "on_disk": 199, "blocked": 0, "not_installed": 0, "not_built": 126}`.
- `now: false`: nothing of it counts now. Put a word beside the entry ("Not running when we looked") and do not hide it or set it below a line.
- `GET /api/v1/to-fix/counts?machine={id}`:

```json
{"things": 55, "now": 38, "no_update": 53, "findings": {"in_use": 480, "not_known": 204, "can_start": 117, "on_disk": 307, "blocked": 0, "not_installed": 0, "not_built": 126},
 "attacked": {"in_use": 0, "not_known": 0, "can_start": 0, "on_disk": 0, "blocked": 0, "not_installed": 0, "not_built": 0}, "undecided": 4}
```

## 3. "Does it apply here?" on the page of a flaw

`Finding.in_use` in every list of findings and `FindingDetail.Result.in_use` on the page of one. Absent until a scan has told, which is "Not known".

```json
{"detection_id": "CVE-2026-143400", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "...": "...", "in_use": {"state": "in_use", "how": "loaded", "part": "virtio_net"}}
{"detection_id": "CVE-2025-21752", "package": "linux-image-6.12.122+deb13-amd64", "...": "...", "in_use": {"state": "can_start", "how": "loadable", "part": "btrfs"}}
{"detection_id": "CVE-2023-39810", "package": "busybox", "...": "...", "in_use": {"state": "not_known", "how": "named", "part": "mkinitramfs"}}
{"detection_id": "CVE-2019-16224", "package": "liblmdb0", "...": "...", "in_use": {"state": "on_disk", "how": "not_running"}}
{"detection_id": "CVE-2024-58015", "package": "linux-image-6.12.122+deb13-amd64", "...": "...", "in_use": {"state": "not_built", "how": "no_setting", "part": "ath12k"}}
```

Their sentences: "Loaded now: virtio_net", "Every account can have it loaded: btrfs", "Not known, something that starts on its own names it: mkinitramfs", "Not running when we looked", "Not in this build of the kernel: ath12k".

- It is one line of the block: the sentence of `Words()`. The mark is a tick for `in_use`, a cross for `on_disk` and the three after it, and a question mark for `not_known` and `can_start`.
- It never changes the verdict, the severity of the flaw or whether the finding is open.
- It is the answer of the last good scan. The time of that scan belongs beside it.
