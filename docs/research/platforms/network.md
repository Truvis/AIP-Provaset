# Network devices and hypervisors: how Provaset can log in, read and judge them

Date: 2026-12-25 (UTC). Read only research. Nothing was scanned, no code in any project tree was changed.

**Evidence marks.** [V] page opened by me today, address given. [S] only seen in the text a web search returned from that address, page not opened by me. [N] from an earlier note in `(research archive) notes/`. [T] tried or measured by me. [A] knowledge without a source, must be proven on a real device before code relies on it.

## 1. Result in short

1. **The biggest gain is data, not login.** The CVE List alone carries machine-readable versions for almost every vendor here, under one licence that allows a commercial product. No vendor contract is needed for the version answer. Exceptions: Cisco lists affected releases without a fixed one, Check Point and SonicWall write sentences, Xen gives no version.
2. **Today's SSH transport cannot talk to any of these devices.** It sends `'env' 'LC_ALL=C' ... 'command'` in quotes (`internal/collect/argv.go`), which only a Unix shell understands. A second kind of target is needed: a "device" with a closed table of commands, prompts and pagers.
3. **Read-only is not the same as "can read the configuration"** on Cisco IOS, NX-OS, ASA and NetScaler. A truncated configuration looks like a clean one. Every platform needs a test that says "the configuration is complete", else the settings are unknown.
4. **A read-only account can still be dangerous.** MikroTik's built-in group `read` contains `reboot` and `sensitive` [V https://manual.mikrotik.com/docs/authentication-authorization-accounting/user/]. The product must ship its own recipe per platform.
5. **Nothing of this can be tested on the build machine except simulators**: there is no `/dev/kvm` [T]. Real answers need virtual machines of the owner. Good news: free images exist for most of the important ones (section 8).
6. **Proposed order.** Now: device base, Proxmox, FortiOS, PAN-OS, Cisco IOS and IOS XE, ASA, ESXi and vCenter, NetScaler. This group holds 129 of 1,867 CISA KEV entries and 23 of those added in 2026 [T].

## 2. What has to change in Provaset

| Part | Today | Needed |
| --- | --- | --- |
| Transport | `Transport` = files + argv + fixed environment. SSH, Docker, rootfs, local | New interface `Device` next to it, not inside it: `Ask(ctx, CommandID)` returns text or a parsed document. Commands are constants in the engine, one table per platform. Content never supplies command text |
| SSH channel | `exec`, one command per channel | Same first. Where `exec` is refused or paged: one PTY session with prompt detection, pager answer, output cap, time limit, and an end marker (the prompt seen twice) |
| Enable level | none | **Do not support enable passwords.** The account gets its level at login. Less to store, and nothing is typed into a device |
| SSH keys | Console generates Ed25519 only | Also RSA 3072 and ECDSA P-256. Older Cisco guides name only `ssh-rsa` [S cisco.com], PAN-OS takes Ed25519 or RSA [V] |
| Old algorithms | `golang.org/x/crypto` v0.62.0 still offers `diffie-hellman-group14-sha1`, but not `group1-sha1` or `group-exchange-sha1` by default (`ssh/common.go`) [T] | Per-machine switch "old encryption allowed", off by default, visible as a finding |
| HTTPS APIs | probe only, header check | API client with pinned certificate (same approval as SSH host keys), token in the key store, GET only (a POST only to log in, or where a read is a POST), fixed paths, size cap |
| Credentials | SSH key | New kinds: API token, client certificate, SNMPv3 user. Same envelope encryption |
| Facts | `os`, `pkg` always collected and both needed | New always-collected fact `device`: `vendor, os, version, train, build, hotfixes[], model, role`. `pkg` must be allowed to be absent for a device, with "not applicable" instead of "unknown" |
| Settings | file based facts | New fact `devconf` with a closed list of keys per platform (section 5) |
| Versions | `deb`, `rpm`, `apk`, `generic` | One scheme per vendor (section 6.2) |
| Rows | `distro`, `release`, `package` | Fits: `distro: panos`, `release: 11.1`, package `pan-os`. PAN-OS and F5 need several fixed versions per branch: write one row per maintenance release |
| Discovery | offers 22, 2222, 80, 443, 8080, 8443, at most 10 ports | Offer 830 (NETCONF), 8006 (Proxmox), 8291 (WinBox) [A for the last two]. Still sends nothing |

Safety rules for the device transport, each with a test: one session per device; one login attempt and no retry after a refusal (lockout); never `show tech-support`, `debug`, `configure`, `copy`, `write`, `request`, `execute`; stop when the prompt changes to a configuration prompt; output cap 8 MB as today; a pager is answered with a space, never by changing the global setting (on FortiOS `config system console / set output standard` is a global change that affects other administrators [S community.fortinet.com 190475]).

## 3. Login without a stored password, and the smallest right

| Platform | Login without password | Smallest right that is enough | Trap |
| --- | --- | --- | --- |
| Cisco IOS, IOS XE | SSH key: `ip ssh pubkey-chain`, `username`, `key-string` or `key-hash` [V https://sec.cloudapps.cisco.com/security/center/resources/IOS_XE_hardening]. Ed25519 in the 17.16 guide [S]. Alternative: NETCONF or RESTCONF with NACM rules | Version: level 1. Configuration: own level plus `privilege exec level N show running-config view full` [N, S cisco.com 212149] | At a custom level plain `show running-config` shows only what the user may change, so almost nothing. Without NACM rules only level 15 may read over NETCONF [S programmability guide 17.2] |
| Cisco NX-OS | `username X sshkey ...` [A] | Version: `network-operator`. Configuration: own role with read rules | `network-operator` cannot run `show running-config` nor `show startup-config` [S NX-OS security guides 5000, 7000, 9000]. This settles the open conflict in note gap-06-23 |
| Cisco ASA | per user `ssh authentication publickey`, not with an external AAA server [S admin-management guide] | Level 5 with `privilege show level 5 mode exec command running-config` and `aaa authorization command LOCAL` [S, partly community] | Which level reads `show running-config all` by default is open [A: only 15] |
| Cisco FTD, FMC | FTD CLI user "basic" for `show version` [A]; FMC REST token [A] | read-only analyst role on FMC [A] | The policy lives on FMC, not on the device |
| Juniper Junos | SSH key in the login class user, `load-key-file` or `ssh-rsa` statement [V https://networkingdocs.hpe.com/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-user-accounts.html] | Own class with `permissions [ view view-configuration ]`. `view-configuration` = "Can view all of the configuration excluding secrets, system scripts, and event options" [V .../junos-os-access-privileges.html] | The built-in class `read-only` has only `view` [V .../junos-os-login-class-overview.html]. Never add `secret` |
| Arista EOS | `username X sshkey` [V manual 4.20.1F, contents] | Built-in role `network-operator`: "Allows all commands in EXEC (Privileged) modes", `bash` and pipes denied [V https://www.arista.com/assets/data/docs/Manuals/EOS-4.20.1F-Manual.pdf section 4.4.4.1] | No `\| include` for this role. Ask for `show running-config sanitized` [N] as a whole |
| Fortinet FortiOS | SSH key: `config system admin`, `set ssh-public-key1 "ssh-ed25519 ..."`, also RSA and ECDSA [V https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/813125/public-key-ssh-access]. Or a REST token, bound to trusted hosts, optional client certificate, 0.0.0.0/0 refused [V https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/399023] | Own profile, all groups read, `cli-get` and `cli-show` on, `cli-diagnose` off. The vendor names `admin_no_access` or `super_admin_readonly` for generic read-only API access [V same page] | From 7.4.2 the CLI rights are separate switches, default off in the 7.6.1 reference [S docs.fortinet.com]. A backup needs write rights [V community.fortinet.com 209328], so never use a backup |
| Palo Alto PAN-OS | SSH key, Ed25519 or RSA [V https://docs.paloaltonetworks.com/ngfw/administration/firewall-administration/manage-firewall-administrators/configure-administrative-accounts-and-authentication/configure-ssh-key-based-administrator-authentication-to-the-cli]. API key is made from user and password [S] | Dynamic role "Superuser (read-only)", CLI name `superreader`, "complete read-only access to the device" [V https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/get-started-with-the-cli/give-administrators-access-to-the-cli] | The account must still get a password or an authentication profile as a fallback [V same key page]: tell the customer to set a long random one and store it nowhere. A custom role can only switch the XML API on or off per part [N] |
| F5 BIG-IP | SSH key in `authorized_keys` of a local user, K13454 [S my.f5.com]. iControl REST tokens need user and password at login [V https://clouddocs.f5.com/api/icontrol-soap/Authentication_with_the_F5_REST_API.html] | Role Auditor: reads all partitions, gets TMSH and not the advanced shell [V https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html] | After an upgrade or a UCS restore the key link can be broken [S K13454] |
| NetScaler | SSH key for local system users [S docs.netscaler.com] | Own command policy that allows only the single `show` commands of section 4. The vendor page shows the pattern form, a regular expression per policy | The built-in `read-only` excludes `show ns runningConfig` and `show ns ns.conf` [V https://docs.netscaler.com/us/en/citrix-adc/current-release/system/authentication-and-authorization-for-system-user/user-usergroups-command-policies.html] |
| Check Point Gaia | SSH key in `~/.ssh/authorized_keys`, the R82 guide shows it with an admin role and allows a smaller one [S sc1.checkpoint.com] | `monitorRole`, "read-only access to all features" [V https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_AdminGuide/Content/Topics-GAG/Roles.htm] | Key login may need `/bin/bash` as shell, which is more than read-only [A]. Test |
| HPE Aruba AOS-CX | SSH key [S security guide] | User-defined group with command rules for `show version` and `show running-config` [S] | Built-in `auditors` reads only audit and event logs [S arubanetworking.hpe.com] |
| ArubaOS controllers | [A] key or user | role `read-only` [A] | own version line, not AOS-CX |
| MikroTik RouterOS | SSH key in `/user/ssh-keys`. REST uses HTTP Basic, so a password [V https://manual.mikrotik.com/docs/developer-guides/rest-api/] | Own group with policy `ssh,read` only | see section 1, point 4. Without `sensitive`, `/export show-sensitive` prints `*****` [V user page] |
| Ubiquiti UniFi | API key in header `X-API-Key`; the local Network API lists devices with `firmwareVersion` [S developer.ui.com] | Site Manager keys can be "Read Only" [S]. Whether a local key can be read-only is open | SSH to the devices is one shared account [A]: do not use |
| Ivanti Connect Secure | Key from `/api/v1/realm_auth`, valid as long as the session [S help.ivanti.com]: still needs a password | Read-only admin role, then the key can only GET [S kb.pulsesecure.net KB45444] | The realm must be without a second factor [S]. That is a real cost, say so |
| OPNsense | API key and secret per user, secret shown once and not stored on the box [V https://docs.opnsense.org/development/how-tos/api.html] | Own user with privilege for the firmware page only | SSH users get a Unix shell |
| pfSense | SSH key; "Shell account access" gives a login without root [V https://docs.netgate.com/pfsense/en/latest/usermanager/privileges.html]. No official REST API found | that privilege | `/cf/conf/config.xml` may not be readable then [A] |
| VyOS | SSH key: `set system login user X authentication public-keys` [V https://docs.vyos.io/en/rolling/configuration/system/login.html] | account without `configure` if the release offers one [A] | Do not use the HTTP API: one key opens `/configure`, `/reboot` and `/poweroff` too [V https://docs.vyos.io/en/rolling/automation/vyos-api.html] |
| VMware ESXi, vCenter | Version and build: **no login at all**, `RetrieveServiceContent` needs only `System.Anonymous` [V https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html] [T with vcsim]. More: SSO user; `LoginByToken` and `LoginExtensionByCertificate` exist [V vim.SessionManager.html] | Role Read Only [V https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere-supervisor/7-0/assiging-permissions-for-esxi-security-guide.html]. Package list (VIB) needs `Host.Config.Image` [V vim.host.ImageConfigManager.html]: leave it out at first | SSH on ESXi is off by default and should stay off [S techdocs.broadcom.com ssh-security]. Never ask a customer to switch it on |
| Proxmox VE | API token with own rights (`privsep`, default on) and optional end date [V https://pve.proxmox.com/pve-docs/pveum.1.html]. Or the Provaset SSH account that exists today | Role `PVEAuditor` on `/nodes` [V same]. The version list needs `Sys.Audit` [V https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js] | none |
| Hyper-V | Windows way in (see the Windows report). `Get-VMHost` [V https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmhost] | as for Windows; group Hyper-V Administrators is not read-only [A]. Whether the role is installed is enough | none |
| Nutanix | Prism v4 API (generally available) [V https://www.nutanix.dev/api-reference/], API key [A] | role Prism Viewer [A] | advisories behind a portal |
| XenServer, XCP-ng | SSH to dom0, root only without Active Directory [A] | none smaller known [A] | ask nothing but package versions |

## 4. Read-only commands, pager and how the version is recognised

A command without a mark in the version column is [A] too: well known, but not opened in vendor documentation today. None was run on a real device.

| Platform | Version and patches | Settings (first set) | Pager for this session only | Version looks like (partly from memory) |
| --- | --- | --- | --- | --- |
| IOS, IOS XE | `show version` | `show running-config view full` or, better, narrow commands: `show ip http server status`, `show ip ssh`, `show snmp user`, `show control-plane host open-ports` [A] | `terminal length 0` [A] | `17.9.4a`, `15.2(7)E3` |
| NX-OS | `show version` | `show feature` (which services are on) [A] | `terminal length 0` [A] | `10.2(5)`, `9.3(10)` |
| ASA | `show version` | `show running-config webvpn`, `... http`, `... ssh`, `... crypto ikev2` [A] | `terminal pager 0` [A] | `9.16.4.55` |
| FTD | `show version` [A] | from FMC | none for exec [A] | `7.4.2.1` |
| Junos | `show version \| display json` [A] | `show configuration <path> \| display json`, only the paths needed [A] | `\| no-more` [A] | `23.4R2-S8.13` |
| EOS | `show version` | `show running-config sanitized`, `show management api http-commands` [N, A] | `terminal length 0` [V manual, "To disable pagination for an SSH session"] | `4.34.8M` |
| FortiOS | `get system status`, REST `GET /api/v2/monitor/system/status` [A] | REST `GET /api/v2/cmdb/vpn.ssl/settings`, `.../system/interface?format=name\|allowaccess` [A] | answer `--More--` with a space | `v7.6.7 build3652` |
| PAN-OS | `show system info` [V https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start/use-the-cli/view-settings-and-statistics] | `show config running xpath ...` or XML API `type=config&action=show&xpath=...` for one path [A] | `set cli pager off`, no configuration mode needed [S knowledgebase.paloaltonetworks.com] | `11.1.10-h25` |
| BIG-IP | `tmsh -q show sys version`: version, build and hotfixes [V https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/sys/sys_version/] | `tmsh -q list sys httpd`, `list apm profile access one-line`, `list sys provision` (which modules are on) [A for the exact objects; `list` options V] | `-q` and exec, no terminal [A] | `17.5.1.11 build 0.61.12` |
| NetScaler | `show ns version` or NITRO `nsversion` | `show ns feature`, `show vpn vserver`, `show authentication vserver`, `show ns ip` [A] | none for exec [A] | `NS14.1: Build 73.64.nc` |
| Gaia | `clish -c "show version all"` [S R82 guide], `cpinfo -y all` for the Jumbo Take [S sk83860] | `clish -c "show configuration ssh"` and similar parts [A] | `clish -c`, at most 512 characters [S] | `R81.20`, Take `99` |
| AOS-CX | `show version` | `show https-server`, `show ssh server`, `show gnmi` [A] | `no page` [A] | `FL.10.13.1070` |
| RouterOS | `/system/resource/print`, `/system/package/print` | `/ip/service/print`, `/user/print` without `sensitive` | `print without-paging` [A] | `7.23.6 (stable)` |
| UniFi | `GET /proxy/network/integration/v1/sites`, then `/devices` [S] | none at first | API | `9.4.17` |
| Ivanti | REST `GET` configuration [V, "REST API Support for ICS involves only Configuration APIs", https://help.ivanti.com/ps/help/en_US/ICS/22.x/apig/rest_api_soln_guide/ovw.htm] | same | API | `22.8R2.6` |
| OPNsense | `GET /api/core/firmware/info` [V path https://docs.opnsense.org/development/api/core/firmware.html] | `GET` of single models | API | `26.7.7`, packages with own versions |
| pfSense | `/etc/version`, `pkg info` [A] | `config.xml` keys [A] | exec | `2.8.1` |
| VyOS | `show version` [A] | `show configuration commands \| strip-private` [V https://docs.vyos.io/en/rolling/cli.html] | exec | `1.4.2`, `2025.11.20-rolling` |
| ESXi | `RetrieveServiceContent`, then `summary.config.product`; on the host `esxcli system version get` [V https://developer.broadcom.com/xapis/esxcli-command-reference/latest/namespace/esxcli_system.html] | host services on or off, advanced options (needs a login) | API | `8.0.3 build-24674464` |
| vCenter | same call, `GET /api/appliance/system/version` [V path] | none at first | API | `8.0.3.00500` |
| Proxmox | `GET /nodes/{node}/apt/versions` with `RunningKernel` [V apidoc.js], or dpkg over SSH as today | files as on Debian | API | `pve-manager 9.3.1` |

## 5. Settings without taking secrets out

**What sits in a full configuration:** password hashes, reversible passwords (Cisco type 7, Junos `$9$`), pre-shared keys, SNMP communities, RADIUS and TACACS+ keys, private keys in FortiOS, BGP and OSPF keys, Wi-Fi passphrases, API secrets.

Rules, in this order:

1. **Do not ask for it.** Prefer a narrow command or path (`show feature`, one XPath, one REST table) over the whole configuration.
2. **Let the device remove it.** Junos without `secret` [V], RouterOS without `sensitive` [V], EOS `sanitized` [N], VyOS `strip-private` [V], NETCONF on IOS XE from 17.5 masks for a lower user [N]. FortiOS has a masked backup (`execute backup obfuscated-config`, secrets become `FortinetPasswordMask`, from 7.2.1) [V https://docs.fortinet.com/document/fortigate/7.2.0/new-features/598820], but only by writing to flash or a server and with write rights, so it is not usable for us.
3. **Parse in memory, line by line, and keep only listed keys.** The parser knows the grammar of the platform and returns `devconf["http.server.enabled"] = true`. Everything else is dropped without a copy. No raw text in facts, logs, error messages, evidence or test recordings.
4. **A value is returned only when its key is on the allow list and its type is boolean, number, enumeration, address or version.** Free text (names, descriptions, banners) returns "set" or "not set".
5. **A second net.** Before a fact leaves the collector, refuse values that match the patterns below. A hit is a bug, makes the fact unknown and is counted.

| Platform | Patterns for the second net |
| --- | --- |
| Cisco | `(password\|secret\|key\|key-string) [0-9] \S+`, `snmp-server community \S+`, `pre-shared-key`, `crypto pki certificate` blocks |
| Junos | `\$[1589]\$\S+`, text `SECRET-DATA`. `$9$` is only obfuscation [S Juniper master-password page] |
| FortiOS | `ENC \S+`, `-----BEGIN` |
| PAN-OS | `<phash>`, `<bind-password>`, values starting with `-AQ==` [A] |
| BIG-IP | `\$M\$\S+`, `\$6\$` [A] |
| NetScaler | `-encrypted`, `-encryptmethod`, `-password`, `-key` [A] |
| Gaia, VyOS, Aruba | `password-hash`, `encrypted-password`, `ciphertext` [A] |
| all | PEM blocks, URL with user and password (exists in `internal/collect/redact.go`), `$1$ $5$ $6$ $y$` hashes |

**Is the configuration complete?** Each parser needs two proofs, else every setting is unknown: the end mark (`end` on IOS, `: end` on ASA, closing brace or tag elsewhere) and one line that every configuration has and that the smallest right would hide (for example `username` or `aaa` on IOS). [A for the marks]

**Tests.** Each recording for the tests is planted with a marker string in every secret field, as `docs/COVERAGE.md` section 3 already demands, and the harness searches facts, report and log for it.

## 6. What says which version is fixed

### 6.1 Sources and terms

| Source | Format and address | Terms for a commercial product | Verdict |
| --- | --- | --- | --- |
| CVE List, all vendors here | JSON 5, https://github.com/CVEProject/cvelistV5 | "perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute", MITRE's notice must be kept [N note 14; text read again today in the saved page] | **green** |
| CISA KEV | JSON | CC0 [N] | **green** |
| Cisco CSAF | 2.0, https://www.cisco.com/.well-known/csaf/ [V], one file read: 181 products "known_affected", conditions as prose under "Vulnerable Products" | no licence sentence. The disclaimer says "as is" and that "Copies or summaries of the information contained in this Security Advisory may lack important information or contain factual errors" [V, one file read in full] | unclear: read it, quote nothing |
| Cisco openVuln API | answers "advisories for this release" for ios, iosxe, nxos, aci, asa, ftd, fmc, fxos [V https://developer.cisco.com/docs/psirt/ostypeostype/] | licence "for the sole purpose of developing, implementing, and distributing software applications that work, communicate, or interact with Cisco products or services", and not to "substantially replicate and compete with the underlying Cisco product or service" [V https://developer.cisco.com/site/license/cisco-api-license/]. For registered customers and partners [V README of CiscoPSIRT/openVulnAPI] | unclear. Possible use: the customer enters an own key |
| Palo Alto | CVE JSON, https://security.paloaltonetworks.com/json/CVE-... with `configurations` [V] | "You may not ... use them for any commercial purpose" [V https://www.paloaltonetworks.com/legal-notices/terms-of-use] | **no** for the site, **green** for the same record in the CVE List |
| Fortinet | CSAF per advisory, listed in https://filestore.fortinet.com/fortiguard/rss/ir.xml [V], TLP CLEAR, no notes in the one read | none found; the legal page is blocked for us | unclear |
| Juniper, F5, Ivanti, Check Point | portals that need a browser | not established [N] | unclear, use CVE List |
| Arista | CSAF per advisory [V file 162], note "Required Config for Exploitation" | none in the file | unclear, the condition is also in the CVE record |
| HPE Aruba | CSAF, https://csaf.arubanetworking.hpe.com/ [V] | "may be redistributed freely ... provided that the redistributed copies are complete and unmodified" [N] | unclear for derived data, use CVE List |
| NetScaler | HTML bulletins, https://support.citrix.com/external/article/CTX... [V] | "AS IS" only [N] | unclear, use CVE List |
| VMware | portal, undocumented JSON [N] | terms page is empty without a browser | unclear, use CVE List |
| MikroTik | https://mikrotik.com/supportsec with RSS [V] | none seen | unclear, use CVE List |
| OPNsense, pfSense | release notes, https://docs.netgate.com/advisories/ [V] | none seen | unclear. pfSense records name the affected version only |
| Proxmox | package lists http://download.proxmox.com/debian/pve/ [V], advisories in a forum [V] | none seen. Base packages: Debian data that Provaset has already | unclear for the forum |
| Xen | https://xenbits.xen.org/xsa/xsa.json: advisory, CVE, title, dates, no versions [V] | none seen | unclear. The CVE record says "consult Xen advisory" [T] |
| Microsoft (Hyper-V) | build ranges in the CVE List, for example `< 10.0.26100.34029` [T] | as CVE List | **green** |

### 6.2 How versions are written, measured on all records with an id from CVE-2024 on [T]

`parse%` = records of which every version field fits one simple grammar. The scripts are in `(scratch directory of that session)`; the downloaded data was deleted to save disk and can be fetched again in about a minute.

| Platform | CVEs | Range | List only | parse% | Default for versions not named | What the comparison must know |
| --- | --- | --- | --- | --- | --- | --- |
| PAN-OS | 108 | 103 | 5 | 91 | unaffected | `changes[]` names a fixed hotfix **per maintenance release** (415 entries): `10.2.4-h16` is fixed while `10.2.5` is not. A plain "less than" is wrong |
| Junos | 346 | 345 | 1 | 70 | unaffected | comma lists "22.4R2-S2, 22.4R3". `R` before `S`, branch decides |
| Junos Evolved | 255 | 255 | 0 | 74 | unaffected | same with `-EVO` |
| Arista EOS | 101 | 99 | 2 | 99 | unaffected | `lessThanOrEqual` per train; F and M releases |
| FortiOS | 106 | 103 | 3 | 95 | unaffected | "7.2.*"; `lessThanOrEqual`, the fix is the next patch |
| BIG-IP | 168 | 168 | 0 | 100 | unknown | 296 open ends (`*`): only an engineering hotfix fixes it, named in `changes`. The installed hotfix list decides |
| NetScaler | 69 | 68 | 1 | 37 | mostly unaffected, 22 of 136 entries affected | second rule for "13.1-37.293 FIPS and NDcPP"; every range starts at 0, so the branch must be compared first |
| ESXi, vCenter | 19, 17 | 36 | 0 | 100 | unaffected | build number after the dash decides |
| AOS-CX, ArubaOS | 52, 200 | 244 | 8 | 92, 89 | affected | "<=10.10.1140" inside the version field |
| IOS XE, ASA, FTD, NX-OS | 94, 96, 141, 40 | 0 | 371 | 97 to 100 | **unknown or missing** | listed = affected. Not listed is **not** "not affected": `version_unknown`. No fixed version to show |
| RouterOS | 24 | 18 | 6 | 83 | mixed | "All versions" |
| Ubiquiti | 137 | 137 | 0 | 100 | unaffected | one product name per device family |
| Ivanti Connect Secure | 63 | 19 | 44 | 100 | mostly affected | some records name only fixed versions |
| pfSense, OPNsense | 33, 3 | 25 | 11 | 93, 100 | mixed | plug-ins have own versions |
| Fireware | 133 | 133 | 0 | 100 | unaffected | nothing special |
| Check Point | 38 | 0 | 38 | about 16 (6 records use the form "R82.10 with Jumbo Hotfix Take 52 or below" throughout) | missing | sentences; a rule for the Take form, the rest by hand |
| SonicOS | 35 | 1 | 34 | 0 | unknown | "7.0.1-5169 and older versions" |

Field `defaultStatus` decides what an unnamed version means and must go into the row builder. Most records of Aruba and Ivanti say "affected" by default, so a version that no entry covers is affected there and unaffected at the others.

**Conditions.** A stated condition (`configurations`) exists in 243 of 346 Junos records, 101 of 101 for EOS and 93 of 108 for PAN-OS (ids from CVE-2024 on) [T]. A part says that nothing special is needed: about 64 of the 93 PAN-OS texts name a real condition. The Fortinet, F5, Cisco and VMware records have none. Many are precise enough to be checked: "gRPC needs to be enabled via at least one of: [ system services http servers ] [ system services extension-service request-response grpc ]" (CVE-2026-57032), "any SAML Authentication Profile configured and active" (CVE-2026-0342). That is exactly the depth layer of `docs/COVERAGE.md`.

## 7. How many CVEs this opens [T]

Full CVE List of 2026-12-25 (453,996 files) and KEV 2026.12.23. Products of one vendor overlap; the sums per group are without double counting.

| Group | CVEs all | since 2024 | 2026 | KEV | KEV added in 2026 |
| --- | --- | --- | --- | --- | --- |
| **Now**: Proxmox, FortiOS, PAN-OS, IOS, IOS XE, ASA, ESXi, vCenter, NetScaler | 2,120 | 601 | 254 | 129 | 23 |
| **Next**: Junos, EOS, BIG-IP, NX-OS, FTD and FMC, MikroTik, OPNsense, pfSense, Aruba, Ivanti, Check Point, Hyper-V | 3,870 more | 1,579 | 883 | 47 | 19 |
| **Later**: IOS XR, VyOS, UniFi, Nutanix, Xen, XenServer, SonicWall, WatchGuard | 1,021 more | 642 | 449 | 31 | 8 |

| Product | all | 2026 | KEV | | Product | all | 2026 | KEV |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Cisco IOS | 501 | 3 | 35 | | Aruba (all) | 755 | 215 | 0 |
| Cisco IOS XE | 549 | 24 | 24 | | MikroTik | 31 | 20 | 3 |
| Cisco IOS XR | 201 | 12 | 9 | | Ubiquiti (all) | 214 | 124 | 3 |
| Cisco NX-OS | 309 | 20 | 1 | | Ivanti gateways | 84 | 3 | 9 |
| Cisco ASA | 429 | 49 | 16 | | NetScaler | 111 | 62 | 17 |
| Cisco FTD, FMC | 506 | 102 | 13 | | pfSense, OPNsense | 82 | 65 | 0 |
| Junos | 1,000 | 221 | 7 | | VMware ESXi | 191 | 29 | 22 |
| Arista EOS | 120 | 86 | 1 | | VMware vCenter | 141 | 27 | 22 |
| FortiOS | 271 | 37 | 21 | | Proxmox (own code) | 8 | 7 | 0 |
| PAN-OS | 213 | 46 | 12 | | Nutanix | 3 | 2 | 0 |
| BIG-IP | 698 | 66 | 10 | | Xen | 161 | 58 | 0 |
| Check Point | 114 | 23 | 8 | | Hyper-V | 326 | 111 | 5 |
| VyOS | 1 | 0 | 0 | | SonicWall | 225 | 53 | 20 |

Proxmox has 8 own CVEs, but it is Debian with other kernels: the existing Debian check covers most of it at once. Kernel packages are `proxmox-kernel-*`, which Provaset must name as "kernel of another vendor" (rule exists in SPEC 5.1). 92 versions of the kernel packages 6.14, 6.17, 7.0 and 7.3 stand in the free repository today, so an open source for "is there a newer one" exists [T].

## 8. How each one can be tested

The build machine cannot run virtual appliances. "Container" means it could run here.

| Platform | Image | Cost and account | What is needed |
| --- | --- | --- | --- |
| vCenter, ESXi API | `vmware/vcsim`, 55 MB container, simulator from govmomi (Apache-2.0) [T, V README] | free | **container, tried today**: anonymous version read works, a host property without login is refused |
| ESXi | ESXi 8.0 Update 3e, free, API read-only, no vCenter, non-production [S knowledge.broadcom.com 399823] | Broadcom account | VM with nested virtualisation, owner |
| Proxmox VE | ISO; a package repository without a subscription exists [V https://pve.proxmox.com/wiki/Package_Repositories] | free, no account [A] | VM, owner. **Easiest first test** |
| OPNsense | full and embedded images, x86-64 [V https://docs.opnsense.org/manual/install.html] | free, no account [A] | VM, 2 GB [A] |
| VyOS | rolling image free, long-term release for subscribers [V https://docs.vyos.io/en/rolling/installation/install.html] | free | VM with 4 GB [V]. Container possible from the ISO [V] |
| MikroTik | Cloud Hosted Router | free level with a speed limit [A] | VM, very small |
| FortiOS | FortiGate-VM permanent trial: 1 CPU, 2 GB, 3 interfaces, 3 policies, weak encryption except for the web console, does not expire, one per account [V https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/441460] | FortiCloud account | VM, owner. SSH with weak ciphers may hit our algorithm list, test early |
| NetScaler | VPX Express, no licence file, no end date, 20 Mbit/s, from 14.1-29.65 [V https://docs.netscaler.com/us/en/citrix-adc/current-release/licensing.html]. The container CPX is deprecated [V] | Citrix account for the download [A] | VM, owner |
| Cisco IOS XE family, ASA | CML-Free: 5 nodes, IOL, IOL-L2, ASAv. Images may be used only inside CML [V https://developer.cisco.com/docs/modeling-labs/2-9/cml-free/] | Cisco account | VM with nested virtualisation, owner |
| Cisco NX-OS, XE on real models, FTD | CML Personal, 199 dollars [V https://developer.cisco.com/modeling-labs/]. Which images are in it is open [A]. FTDv runs as a VM [V containerlab] | paid | owner |
| Junos | vJunos-switch and vJunos-router, free, labs only [V]. **Cannot run inside a VM** ("cannot be used in any deployments that launch the instances from within a VM") [V https://networkingdocs.hpe.com/documentation/us/en/software/vjunos-switch/vjunos-switch-kvm/vjunos-switch-kvm.pdf], 4 cores, 5 GB | free, no account according to containerlab [V] | a physical Linux machine with KVM |
| Arista EOS | cEOS-lab, a real container [V https://containerlab.dev/manual/kinds/ceos/] | arista.com account | container: the owner downloads, then it could run here |
| PAN-OS | VM-Series trial 30 days [S paloaltonetworks.com] | account | VM, owner |
| BIG-IP | Virtual Edition trial 30 days [V https://www.f5.com/trials/big-ip-virtual-edition], 4 CPU, 8 GB [V containerlab] | MyF5 account | VM, owner |
| Check Point | Gaia, 15 days after the installation, then 30 day licences [S] | account | VM, owner |
| AOS-CX | switch simulator, 4 GB [S] | HPE account, private mail addresses are refused [S] | VM, owner |
| pfSense CE | installer | free [A] | VM |
| UniFi Network | server software on Linux [A] | free | container possible [A] |
| Hyper-V | Windows Server evaluation | free, see Windows report | nested virtualisation |
| Nutanix | Community Edition, "on your own hardware" [V https://www.nutanix.com/products/community-edition] | account | physical machine |
| Ivanti, SonicWall, WatchGuard, ArubaOS controllers | no free image found | paid | recorded output from a customer |

**What can be built here without any of them:** the transport against a fake device server in the test (`ssh.NewServerConn` is already used in `internal/collect/ssh_test.go`), all version comparisons against the real CVE records, all parsers against text that we wrote ourselves from vendor documentation. **What cannot:** exact wording of outputs, rights, pagers. So a platform stays "not proven on a device" until one recording from the owner's machine has passed. A recording script must remove secrets on the owner's side and show the result before it is sent.

## 9. SNMPv3, NETCONF, RESTCONF

| Way | Use | Verdict |
| --- | --- | --- |
| SNMPv3 | Reads `sysDescr` and `entPhysicalSoftwareRev`, `entPhysicalModelName` (ENTITY-MIB, RFC 6933) [V https://www.rfc-editor.org/rfc/rfc6933.txt]. Only `authPriv` with SHA-2 (RFC 7860) [V] and AES. Needs two stored secrets. A certificate instead (RFC 5953) is rarely built in [A] | Good for "what is it and which version" on printers, small switches and unknown devices. No settings. **Next.** SNMP v1 and v2c: not supported, a community is a password in clear text. No trying of communities |
| NETCONF | `<get-config>` with a filter returns only the asked part (RFC 6241) [V https://www.rfc-editor.org/rfc/rfc6241.txt]; rights through NACM (RFC 8341) [V] | Best way for Junos and IOS XE settings, because a filter means that secrets are not sent. After the CLI way |
| RESTCONF | same data over HTTPS | only IOS XE, no gain over NETCONF. Later |
| gNMI | EOS, Junos, NX-OS | later |
| Managers (FMC, Panorama, FortiManager, Catalyst Center) | one login, many devices, but intended and not running state | later, as an inventory source |

Go libraries: gosnmp (BSD style), scrapligo (MIT), govmomi (Apache-2.0), gnmic (Apache-2.0) [V LICENSE files]. For the vSphere version call and for the CLI our own small code is enough: fewer dependencies, and the closed command table stays in our hands.

## 10. Work

Basis: one platform is about 600 lines of driver and facts, 400 of configuration parser, 700 of tests and 150 of feed reader. Comparable files: `internal/collect/httpd.go` 1,224 lines, `php.go` 695 lines. An agent day means one agent at work for 8 hours, with a second agent that tries to break the result. The writing is minutes; the time goes into test runs, counterexamples and repairs. Waiting for machines or recordings of the owner is **not** included and will decide the calendar.

| Step | Agent days | Needs the owner |
| --- | --- | --- |
| **Base** | | |
| Device transport: exec, PTY, prompts, pager, RSA and ECDSA keys, switch for old encryption | 0.75 | no |
| HTTPS API client, token and certificate kinds, pinning, console pages | 1 | no |
| Facts `device` and `devconf`, redaction, completeness proof, schema, documents | 0.5 | no |
| Version schemes for 12 platforms, tested against every CVE record | 0.75 | no |
| Rows from the CVE List with `defaultStatus`, `changes`, lists, and the release gate | 0.75 | no |
| **Now** | | |
| Proxmox (SSH way first, API second) | 0.25 | VM |
| ESXi, vCenter: version without login, then Read Only | 0.5 | VM |
| FortiOS | 0.4 | VM, account |
| NetScaler | 0.4 | VM, account |
| PAN-OS | 0.4 | VM, account |
| Cisco IOS, IOS XE, ASA | 0.9 | CML-Free, account |
| **Sum base and now** | **6.6** | |
| **Next**: Junos 0.4, EOS 0.25, BIG-IP 0.4, NX-OS 0.3, FTD and FMC 0.5, RouterOS 0.25, OPNsense and pfSense 0.4, AOS-CX and ArubaOS 0.5, Ivanti 0.3, Check Point 0.5, Hyper-V 0.2, SNMPv3 0.3 | 4.3 | per platform |
| **Later**: VyOS 0.2, UniFi 0.3, Nutanix 0.4, Xen and XCP-ng 0.4, IOS XR 0.3, SonicWall and WatchGuard 0.5, NETCONF 0.4 | 2.5 | per platform |

These are estimates, not measurements.

## 11. First steps

1. Build the row builder and the version schemes from the CVE List. It needs no device, and it can be proven against every record.
2. Build the anonymous vSphere version read. It needs no login, and `vcsim` is a test container for it.
3. Build the device transport with a hostile fake device: endless output, pager, changed prompt, configuration prompt, banner with control characters, slow bytes, secrets with markers in every field.
4. Prove Proxmox with the SSH account that exists today: one VM of the owner.
5. FortiOS and NetScaler as the first two real appliances, because both have free images without an end date.
6. Then Cisco with CML-Free.

## 12. What the owner has to decide or provide

| | Question or task | Recommendation |
| --- | --- | --- |
| 1 | Virtual machines: Proxmox, OPNsense, FortiGate trial, NetScaler VPX Express | Yes, in this order. Two of four need an account at the vendor, made by the owner |
| 2 | A computer with nested virtualisation, and for Junos a physical Linux machine | Junos can wait |
| 3 | CML-Free with a Cisco account | Yes, before Cisco is called "supported" |
| 4 | Terms of the free images: may they be used to develop a commercial product? The licences were not read | A lawyer or the vendor has to say so, before recordings from them go into the product |
| 5 | Cisco openVuln: ask Cisco whether a scanner may use it, or let each customer enter an own key | Start without it |
| 6 | Permission to keep recorded outputs of real devices, with secrets removed | Yes, with the check on the owner's side |
| 7 | Platforms for which a customer must store a password (Ivanti; vCenter without a certificate) | Allow later, with a clear warning |

## 13. Not verified

- Every command marked [A], above all the narrow settings commands. No real device answered anything today.
- Rights of a level 1 or custom level account per IOS version; whether `exec` works without a PTY on each platform; pager commands other than EOS and PAN-OS.
- Whether the free images may be used for commercial development.
- Hyper-V, Nutanix, XCP-ng and wireless controllers in depth.
- "Not affected" for Cisco releases that no record names stays open on purpose.
- CVE counts come from pattern matching on vendor and product names. A few records may be counted wrongly or missed.

## 14. Sources that refused or gave nothing

`www.cisco.com/c/...` answered 403 to a request with a made-up browser-like name in its header. I did not try these pages again under another name; their content above is [S] or [N]. The CSAF folder on the same host had answered plain `curl` before and was read with it. `arubanetworking.hpe.com` 403. `www.arista.com` HTML pages show a script challenge (the PDF manual and the CSAF files are open). `help.ui.com` 403. `www.fortiguard.com/legal` blocked. `portal.nutanix.com`, `my.f5.com`, `supportportal.juniper.net`, Broadcom terms: empty without a browser. No way around was tried. No request went to tenable.com. Notes 08, 15 and 16 were not opened.
