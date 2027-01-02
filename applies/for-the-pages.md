# "Does it apply here?" for the pages

Branch `applies`. The examples are real answers about one machine: Debian 13 with the kernel 6.12.122-1, sshd, busybox, GRUB and the tools of a small server, in QEMU, scanned over SSH as root. They were made with the store and the services of the console from two real reports: one as the machine was installed, and one after somebody had changed settings on it. Long lists are cut with `...`.

Five answers, in this order, the most urgent first. Every count has all five.

| `answer` | Word for the owner | Counts for severity and order |
| --- | --- | --- |
| `yes` | Yes | yes |
| `not_checked` | Not checked | yes |
| `only_if` | Only if | yes |
| `protected` | Protected | no |
| `not_in_use` | Not in use | no |

- `model.Answer.Word()` has the words. Do not write others, and never "not affected", "safe" or "fixed" for the last two.
- No answer closes a finding, hides it or changes its severity. A list shows all of them unless somebody filters.
- `why` is the short reason behind the word: "Protected, kernel.unprivileged_bpf_disabled 2", "Only if somebody unpacks a strange archive". Behind `only_if` it reads on after the word "if", so it begins with a small letter.
- Backticks in `read`, `shut_by`, `keep` and `why` stand around names of settings. Show them as code, or take them out.
- A finding without `applies` is one that no scan with this version has looked at. That is "Not checked".
- The answer is that of the last good scan. The time of that scan belongs beside it.

## 1. In every list of findings

`Finding.applies` in `GET /api/v1/findings`, beside `in_use`. Show the word and `why` behind it.

```json
{"detection_id": "CVE-2026-139325", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "medium", "applies": {"answer": "protected", "why": "unprivileged_bpf_disabled 2", "takes": [["bpf-for-accounts", "bpf-right-given"]]}, "...": "..."}
{"detection_id": "CVE-2026-106586", "package": "openssh-client", "installed_version": "1:10.0p1-7+deb13u4", "severity": "low", "applies": {"answer": "protected", "why": "PermitTunnel no", "takes": [["ssh-tunnels"]]}, "...": "..."}
{"detection_id": "CVE-2026-146242", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "unknown", "applies": {"answer": "yes", "why": "Accounts can have the CAN bus loaded", "takes": [["account-here"], ["can-bus-can-bcm"]]}, "...": "..."}
{"detection_id": "CVE-2026-23152", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "medium", "applies": {"answer": "not_in_use", "why": "There is no card for Wi-Fi", "takes": [["wifi-card"], ["what-else-it-takes"]]}, "...": "..."}
{"detection_id": "CVE-2026-157490", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "unknown", "applies": {"answer": "not_in_use", "why": "No disk with ext4 has the option fast_commit", "takes": [["ext4-options-fast-commit"]]}, "...": "..."}
{"detection_id": "CVE-2026-106585", "package": "openssh-client", "installed_version": "1:10.0p1-7+deb13u4", "severity": "medium", "applies": {"answer": "yes", "why": "Compression yes", "takes": [["ssh-compression"], ["account-here"]]}, "...": "..."}
{"detection_id": "CVE-2026-19720", "package": "inetutils-telnet", "installed_version": "2:2.6-3+deb13u3", "severity": "unknown", "applies": {"answer": "not_in_use", "why": "Not installed", "takes": [["inetutils-talkd-installed"], ["what-else-it-takes"]]}, "...": "..."}
{"detection_id": "CVE-2019-16224", "package": "liblmdb0", "installed_version": "0.9.31-1", "severity": "high", "applies": {"answer": "only_if", "why": "a program uses it in the way that the flaw needs", "takes": [["program-uses-it-so"]]}, "...": "..."}
```

- `takes` names the conditions by their ids in section 2. Every inner list is one condition, and where it has several ids one of them is enough. It is for the page of the flaw. Nothing in a list needs it.
- `needs` is one sentence about the flaw, and not about the machine: what somebody has to do to use it. Not every flaw has one: "A program must open an LMDB database file that a stranger made or changed." It is in `FindingDetail.result.applies` and comes from the content that is active, so it is there for a machine that was never scanned too.
- Filter: `ans=yes|not_checked|only_if|protected|not_in_use`, repeatable, in `GET /api/v1/findings`, in the saved filters and in `GET /api/v1/to-fix`. `ans=not_checked` has those too of which no scan has told.

## 2. The block "Does it apply here?" on the page of a flaw

`FindingDetail.conditions` of `GET /api/v1/findings/{id}`: one list for each condition, in the order of `takes`. Where a list has several, one of them is enough, so write "one of these" above them.

A flaw in BPF. There are two ways in, and both are shut, so it is Protected:

```json
[
 [
  {
   "id": "bpf-for-accounts",
   "shape": "kernel-setting",
   "asks": "Accounts may load BPF programs",
   "read": "`kernel.unprivileged_bpf_disabled 2`",
   "state": "not_there",
   "means": "Only root can load BPF programs.",
   "proven": true,
   "keep": "Keep `kernel.unprivileged_bpf_disabled 2`.",
   "flaws": 16
  },
  {
   "id": "bpf-right-given",
   "shape": "accounts",
   "asks": "A container or an account has the right to load BPF programs",
   "read": "no container and no account has the right",
   "state": "not_there",
   "means": "No container and no account has the right.",
   "proven": true,
   "flaws": 51
  }
 ]
]
```

A flaw in MPTCP. Somebody has to have an account, and there are three ways in of which one is enough. Yes:

```json
[
 [
  {
   "id": "account-here",
   "shape": "accounts",
   "asks": "Somebody here is not root",
   "read": "2 accounts",
   "state": "there",
   "means": "An account or a program without root is enough.",
   "proven": false,
   "flaws": 115
  }
 ],
 [
  {
   "id": "mptcp-on",
   "shape": "kernel-setting",
   "asks": "MPTCP is switched on",
   "read": "`net.mptcp.enabled 1`",
   "state": "there",
   "means": "Every program can open MPTCP connections.",
   "proven": true,
   "flaws": 6
  },
  {
   "id": "own-networks-for-accounts",
   "shape": "kernel-setting",
   "asks": "Accounts may make a network of their own",
   "read": "`kernel.unprivileged_userns_clone 1`",
   "state": "there",
   "means": "Every account can be administrator of a network of its own.",
   "proven": true,
   "shut_by": "kernel.unprivileged_userns_clone=0",
   "flaws": 50
  },
  {
   "id": "network-right-given",
   "shape": "accounts",
   "asks": "A container or an account has rights on the network of the machine",
   "read": "no container and no account has the right",
   "state": "not_there",
   "means": "No container and no account has such rights.",
   "proven": true,
   "flaws": 94
  }
 ]
]
```

A flaw in a server that is not installed. Not in use:

```json
[
 [
  {
   "id": "inetutils-talkd-installed",
   "shape": "package-part",
   "asks": "The talk server of inetutils is installed",
   "read": "not installed",
   "state": "not_there",
   "means": "The talk server of inetutils is not installed.",
   "proven": true,
   "flaws": 2
  }
 ],
 [
  {
   "id": "what-else-it-takes",
   "shape": "not-read-yet",
   "asks": "What else the flaw takes",
   "read": "Nobody has read on for a machine that has this",
   "state": "not_read",
   "proven": false,
   "flaws": 361
  }
 ]
]
```

| `state` | Mark | What to write |
| --- | --- | --- |
| `there` | tick | `asks`, and `read` in the second column |
| `not_there` | cross | the same. With `proven: false` add "nobody has proven that this protects" |
| `not_read` | question mark | `asks`, and `read` has the reason |
| `person` | question mark | `asks`, and "The machine cannot show it" |

- `means` is a sentence about what follows, for a line below or a longer text.
- Below the block: `shut_by` of a condition that is there ("Shut it: ..."), and `keep` of one that is not ("Keep `kernel.unprivileged_bpf_disabled 2`.").
- The ids are names of doors. A real test that went through one puts the same name there.
- Without `conditions` the flaw was never looked at on this machine: show `needs`, when there is one, and "Not checked".

## 3. The list of things to fix

`GET /api/v1/to-fix?machine={id}`. `in_use` has the answers beside the seven states of use.

```json
{"kind": "no_fix", "package": "linux", "machines": 1, "findings": 777, "priority": "critical", "in_use": {"now": true, "answer": "yes", "applies": {"yes": 105, "not_checked": 79, "only_if": 55, "protected": 59, "not_in_use": 479}, "severity": "high", "highest": "critical", "attacked": 0, "attacked_applies": {"yes": 0, "not_checked": 0, "only_if": 0, "protected": 0, "not_in_use": 0}, "shut_by": [{"do": "`install can /bin/false` in /etc/modprobe.d", "condition": "can-bus-can-bcm", "flaws": 8}, {"do": "kernel.unprivileged_userns_clone=0", "condition": "own-networks-for-accounts", "flaws": 8}, {"do": "`install sctp /bin/false` in /etc/modprobe.d", "condition": "sctp-for-accounts-sctp", "flaws": 5}, {"do": "kernel.io_uring_disabled=2", "condition": "iouring-for-accounts", "flaws": 2}, {"do": "`install l2tp_core /bin/false` in /etc/modprobe.d", "condition": "l2tp-for-accounts-l2tp-ip6", "flaws": 1}], "...": "..."}}
{"kind": "no_fix", "package": "openssh", "machines": 1, "findings": 20, "priority": "high", "in_use": {"now": true, "answer": "yes", "applies": {"yes": 1, "not_checked": 0, "only_if": 9, "protected": 9, "not_in_use": 1}, "severity": "high", "highest": "high", "attacked": 0, "attacked_applies": {"yes": 0, "not_checked": 0, "only_if": 0, "protected": 0, "not_in_use": 0}, "how": "runs", "part": "sshd", "...": "..."}}
{"kind": "no_fix", "package": "busybox", "machines": 1, "findings": 36, "priority": "high", "in_use": {"now": true, "answer": "only_if", "applies": {"yes": 0, "not_checked": 0, "only_if": 30, "protected": 0, "not_in_use": 6}, "severity": "high", "highest": "high", "attacked": 0, "attacked_applies": {"yes": 0, "not_checked": 0, "only_if": 0, "protected": 0, "not_in_use": 0}, "how": "named", "part": "mkinitramfs", "...": "..."}}
{"kind": "no_fix", "package": "qemu", "machines": 1, "findings": 54, "priority": "high", "in_use": {"now": true, "answer": "only_if", "applies": {"yes": 0, "not_checked": 0, "only_if": 1, "protected": 0, "not_in_use": 53}, "severity": "high", "highest": "high", "attacked": 0, "attacked_applies": {"yes": 0, "not_checked": 0, "only_if": 0, "protected": 0, "not_in_use": 0}, "how": "recent", "part": "qemu-ga", "...": "..."}}
```

- `now` says whether a flaw of the entry counts: an answer of `yes`, `not_checked` or `only_if`. It was about the states of use before, and the order of the list follows it, then `attacked_applies`, `severity` and `answer`.
- `severity` is the highest among the flaws that count. `highest` is the highest of all. When they differ, show both: "High here, critical at most".
- `answer` is the most urgent one. Write it with its number: "Yes, 105 of 777".
- `shut_by` is there when the filter names one machine: steps that help before an update is there. `flaws` is how many with the answer `yes` would be Protected after this step alone. Write "`kernel.unprivileged_userns_clone=0` shuts out 8", and never that this repairs something.
- `GET /api/v1/to-fix/counts?machine={id}` has the five answers for the numbers above the list:

```json
{"things": 52, "now": 46, "no_update": 52, "applies": {"yes": 106, "not_checked": 95, "only_if": 337, "protected": 68, "not_in_use": 581}, "attacked_applies": {"yes": 0, "not_checked": 0, "only_if": 0, "protected": 0, "not_in_use": 0}, "undecided": 4}
```

## 4. The page of a machine

`GET /api/v1/machines/{id}/contents` has `conditions`: everything that flaws of this machine take, each once, with what was read. `flaws` is how many findings take it. It is the page "What is open on this machine": those with `state: there` and `shut_by` first, then by `flaws`. `users[].shut_by` are the steps of section 3.

```json
{"id": "account-here", "shape": "accounts", "asks": "Somebody here is not root", "read": "2 accounts", "state": "there", "means": "An account or a program without root is enough.", "proven": false, "flaws": 115}
{"id": "can-bus-can-bcm", "shape": "kernel-module", "asks": "Accounts can have the CAN bus loaded", "read": "every account can have can_bcm loaded", "state": "there", "means": "The part with the flaw is in the kernel now, or it can be loaded.", "proven": true, "shut_by": "`install can /bin/false` in /etc/modprobe.d", "flaws": 3}
{"id": "can-bus-can-isotp", "shape": "kernel-module", "asks": "Accounts can have the CAN bus loaded", "read": "every account can have can_isotp loaded", "state": "there", "means": "The part with the flaw is in the kernel now, or it can be loaded.", "proven": true, "shut_by": "`install can /bin/false` in /etc/modprobe.d", "flaws": 2}
```

## 5. The history of a machine

`GET /api/v1/machines/{id}/contents/changes` has a line for each setting that was read differently by the last two scans, with the kind `setting`: "`name`: from `from` to `to`". Of a setting every other value makes a line. Of the rest only that it has come or gone does, and nothing does that could not be read once.

```json
{"kind": "setting", "step": "changed", "name": "A card for Wi-Fi is there", "from": "none in /sys/class/ieee80211", "to": "1 in /sys/class/ieee80211"}
{"kind": "setting", "step": "changed", "name": "A disk with ext4 has the option fast_commit", "from": "off", "to": "fast_commit on"}
{"kind": "setting", "step": "changed", "name": "Accounts may load BPF programs", "from": "kernel.unprivileged_bpf_disabled 2", "to": "kernel.unprivileged_bpf_disabled 0"}
{"kind": "setting", "step": "changed", "name": "Accounts may make a network of their own", "from": "kernel.unprivileged_userns_clone 1", "to": "kernel.unprivileged_userns_clone 0"}
{"kind": "setting", "step": "changed", "name": "Accounts may open the files that trace the kernel", "from": "only root can open /sys/kernel/tracing", "to": "/sys/kernel/tracing is open to others"}
{"kind": "setting", "step": "changed", "name": "Accounts may use io_uring", "from": "kernel.io_uring_disabled 0", "to": "kernel.io_uring_disabled 2"}
{"kind": "setting", "step": "changed", "name": "Accounts may use perf", "from": "kernel.perf_event_paranoid 3", "to": "kernel.perf_event_paranoid 1"}
{"kind": "setting", "step": "changed", "name": "Huge pages are set up", "from": "no huge pages", "to": "huge pages can be taken"}
{"kind": "setting", "step": "changed", "name": "MPTCP is switched on", "from": "net.mptcp.enabled 1", "to": "net.mptcp.enabled 0"}
{"kind": "setting", "step": "changed", "name": "Root has this part of the kernel loaded", "from": "tipc: not loaded", "to": "tipc is loaded"}
{"kind": "setting", "step": "changed", "name": "The SMB server of the kernel runs", "from": "ksmbd is not loaded", "to": "ksmbd is loaded"}
{"kind": "setting", "step": "changed", "name": "sshd allows tunnels", "from": "PermitTunnel no", "to": "PermitTunnel yes"}
{"kind": "setting", "step": "changed", "name": "sshd takes compression", "from": "Compression yes", "to": "Compression no"}
{"kind": "setting", "step": "changed", "name": "sshd takes logins with Kerberos", "from": "GSSAPIAuthentication no", "to": "GSSAPIAuthentication yes"}
```

The same flaws before and after, on this machine:

```json
{"detection_id": "CVE-2026-139325", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "medium", "applies": {"answer": "protected", "why": "unprivileged_bpf_disabled 2", "takes": [["bpf-for-accounts", "bpf-right-given"]]}, "...": "..."}
{"detection_id": "CVE-2026-139325", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "medium", "applies": {"answer": "yes", "why": "unprivileged_bpf_disabled 0", "takes": [["bpf-for-accounts", "bpf-right-given"]]}, "...": "..."}
{"detection_id": "CVE-2026-106586", "package": "openssh-client", "installed_version": "1:10.0p1-7+deb13u4", "severity": "low", "applies": {"answer": "protected", "why": "PermitTunnel no", "takes": [["ssh-tunnels"]]}, "...": "..."}
{"detection_id": "CVE-2026-106586", "package": "openssh-client", "installed_version": "1:10.0p1-7+deb13u4", "severity": "low", "applies": {"answer": "yes", "why": "sshd allows tunnels", "takes": [["ssh-tunnels"]]}, "...": "..."}
{"detection_id": "CVE-2026-23152", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "medium", "applies": {"answer": "not_in_use", "why": "There is no card for Wi-Fi", "takes": [["wifi-card"], ["what-else-it-takes"]]}, "...": "..."}
{"detection_id": "CVE-2026-23152", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "medium", "applies": {"answer": "not_checked", "why": "Nobody has read on for a machine that has this", "takes": [["wifi-card"], ["what-else-it-takes"]]}, "...": "..."}
{"detection_id": "CVE-2026-157490", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "unknown", "applies": {"answer": "not_in_use", "why": "No disk with ext4 has the option fast_commit", "takes": [["ext4-options-fast-commit"]]}, "...": "..."}
{"detection_id": "CVE-2026-157490", "package": "linux-image-6.12.122+deb13-amd64", "installed_version": "6.12.122-1", "severity": "unknown", "applies": {"answer": "yes", "why": "A disk with ext4 has the option fast_commit", "takes": [["ext4-options-fast-commit"]]}, "...": "..."}
{"detection_id": "CVE-2026-106585", "package": "openssh-client", "installed_version": "1:10.0p1-7+deb13u4", "severity": "medium", "applies": {"answer": "yes", "why": "Compression yes", "takes": [["ssh-compression"], ["account-here"]]}, "...": "..."}
{"detection_id": "CVE-2026-106585", "package": "openssh-client", "installed_version": "1:10.0p1-7+deb13u4", "severity": "medium", "applies": {"answer": "only_if", "why": "sshd takes compression", "takes": [["ssh-compression"], ["account-here"]]}, "...": "..."}
```

The numbers before and after: `{"yes": 106, "not_checked": 95, "only_if": 337, "protected": 68, "not_in_use": 581}` and `{"yes": 101, "not_checked": 125, "only_if": 374, "protected": 45, "not_in_use": 542}`.

## 6. Reports

The report of a scan as JSON has `applies` in each finding, `conditions` in each target, and the same fields in `to_fix` (version 1.5). The table for a terminal has a column for it. The HTML reports of the console show neither use nor this yet: they group by finding, and there is no place for a block of conditions. The word and `why` fit into the line of a finding.
