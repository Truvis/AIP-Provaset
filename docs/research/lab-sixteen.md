# Can the lab build the machines of sixteen attacked flaws?

Tried on 2 January 2027, on one machine without help of the processor for virtual machines. Each pair was made from the version rows of that day and from the archive, by `on_demand.py`, and then looked at. Nobody read pages for it, so this says nothing about the conditions of these checks.

A count of code and lists had called all sixteen ready. On the first day that the run worked in the cloud, four of them were put off.

## Answer

**Sixteen of sixteen can be built.** Before the repairs of this day it was eleven, and one with half of its machines.

| Flaw | Flawed machine | Repaired machine | What was seen | Before |
| --- | --- | --- | --- | --- |
| CVE-2021-40438, Apache mod_proxy | 2.4.48-3.1+deb11u1 on Debian 11 | 2.4.51-1~deb11u1 | Starts, and 11 of 17 states are proven. One cannot exist, five are no machine of a container | No: 2.4.48-4 fits into neither Debian 12 nor 13, and there was no row for Debian 11 |
| CVE-2021-41773, Apache | 2.4.49-4 on Debian 12, with libraries of 1 October 2021 | 2.4.50-1, the same way | Both start | No: only testing ever had this build |
| CVE-2021-42013, Apache | 2.4.50-1 on Debian 12, with libraries of 5 October 2021 | 2.4.51-1, the same way | Both start | No, the same |
| CVE-2024-38474, Apache mod_rewrite | 2.4.59-1~deb12u1 on Debian 12 | 2.4.61-1~deb12u1 | Both start | Yes |
| CVE-2024-38475, Apache mod_rewrite | the same | the same | Both start | Yes |
| CVE-2023-44487, HTTP/2 in nginx | 1.22.1-9+deb12u10 on Debian 12 | 1.22.1-9+deb12u11 | Both start with a line that switches HTTP/2 on | Half: the fixture had a flawed build, and none with this repair |
| CVE-2025-14847, MongoDB | 8.2.2 on Debian 12 | 8.2.3 | Each says which compressors it offers by itself | Yes |
| CVE-2026-123158, OpenSSH on Alpine | 10.2_p1-r0 on Alpine 3.23 | 10.2_p1-r1 | Each says its version and its settings (`sshd -T`), without PAM | Yes |
| CVE-2019-15107, Webmin | 1.920 on Red Hat Enterprise Linux 7.6 | 1.930 | Each says its version and the setting `passwd_mode`, 0 in the first and 2 in the second | Yes |

Debian 10 was tried with the first of them: 2.4.38-3+deb10u5 and deb10u6 both start. The engine takes Debian 11 before it.

**Kernels.** The lab starts the kernel of Debian's cloud images in an emulator. The module of each flaw was asked for on both, and on the flawed one once more with a line that blocks it.

| Flaw | Module | Flawed | Repaired | Loads | With the block | Before |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2024-1086 | `nf_tables` | 6.1.69-1 | 6.1.76-1 | yes | no | Yes |
| CVE-2025-39682 | `tls` | 6.1.148-1 | 6.1.153-1 | yes | no | Yes |
| CVE-2025-39964 | `af_alg` | 6.1.153-1 | 6.1.158-1 | yes | no | Yes |
| CVE-2026-31431 | `algif_aead` | 6.1.164-1 | 6.1.170-1 | yes | no | Yes |
| CVE-2026-46300 | `esp4`, `esp6` | 6.1.172-1 | 6.1.174-1 | yes | no | Yes |
| CVE-2026-53266 | `ebtables` | 6.1.174-1 | 6.1.176-1 | yes | no | Yes |
| CVE-2023-0386 | `overlay` | 6.1.8-1 | 6.1.11-1 | yes | no | No: the archive has 6.1.8-1+sh4 as well |


"With the block" means a line `install MODULE /bin/false` for modprobe. 6.1.8-1+sh4 was made for another processor and sorts right above 6.1.8-1. It has no signed package, and the whole flaw ended there.

A pair took 2 to 12 minutes, by what else ran on the computer: ten other agents worked on it that day.

## What is left

- **Three of the seven kernels have a second condition** (CVE-2024-1086, CVE-2026-46300, CVE-2026-53266, by `content/tests/kernel-user-network.json` and `daily/doors.yaml`): an account that gets a network of its own. The lab shows a module in one run and a setting in another, and not both on one machine.
- **The pages are the next hurdle.** For CVE-2024-38474 and CVE-2024-38475 no page says which text makes a RewriteRule unsafe. The repair in the source does.

## What 2.4.50-1~deb11u1 of Apache has

The row of Debian 11 for CVE-2021-40438 ends at 2.4.51-1~deb11u1, so by the row this build is open. Its source was read in the archive of Debian, and it is repaired:

- `fix_uds_filename` in `modules/proxy/proxy_util.c` of 2.4.48 looks for `unix:` anywhere in the address (`ap_strcasestr`). In 2.4.50 it has to stand right behind `proxy:`. That is the repair of 2.4.49.
- The list of changes names the flaw under 2.4.49.
- The change log of Debian names it in 2.4.49-1~deb11u1, and says for 2.4.50-1~deb11u1 that its own patch was dropped, because the new version has it.

Builds 2.4.49-1~deb11u1 to u3, 2.4.50-1~deb11u1 and 2.4.51-1~deb11u1 came into the archive in the same hour, on 8 October 2021. So nearly nobody can have one of the first four. The lab would have taken one for the last flawed build all the same.
