# Gap 06/23. Collection layer: unauthenticated discovery without Nmap data, and credentialed collectors for Windows, Linux, network devices and vendor APIs

Research date: 2026-12-24 (UTC). Everything tagged VERIFIED was fetched or cloned in this session.

Fact-check pass: 2026-12-24 (UTC), by an independent verifier that re-cloned the repositories and re-fetched the pages. Corrections are marked [CORRECTED] or [ADDED] inline, and the full list is in the "Verification log" section at the end.

## Scope

Note 16 calls collectors "the long pole" and leaves two stack questions open (agentless Windows client stacks, and device config parsing). This note settles them with a licence-checked stack per platform: (A) discovery and fingerprinting without NPSL data, (B) agentless Windows, (C) network device configuration, (D) effective configuration on hosts, (E) operational safety, and a fact type to collector table.

Method notes:

- github.com HTML is blocked here. Repositories were shallow-cloned today and read locally. A citation of the form `github.com/<owner>/<repo>@<commit>` means "files read from the clone at that commit". Counts are file or regex counts on those clones.
- Licences were read from the LICENSE or COPYING file in each clone. Crate licences come from the crates.io API, PyPI licences from the PyPI JSON API.
- Nothing was executed against any host. No downloaded code was run.
- Not repeated here: NPSL text and the Nmap count of 12,172 match lines (notes 06, 14, 16), the Nessus vault list and fragile-device defaults (note 16), the EDR collision on active probes (note 09).
- Pages that could not be read: arista.com (bot challenge), docs.fortinet.com body for some pages (navigation only on the first attempt, body recovered on a longer fetch), tenable.com blog "5 ways to protect scanning credentials" (403), runZero "Protocol support" and "Default ports" pages (URL not found).

## Key findings

### 1. Bottom line

- Permissive, maintained client stacks for agentless Windows do exist, in Go, Python and Rust. The product is not forced into an agent-first design by licensing. It is pushed toward "agent preferred on Windows endpoints" by Microsoft's platform direction (NTLM off by default in the next major release, SMB signing required, Remote Registry disabled by default), not by library gaps. [INFERENCE: sections 3 and 6]
- For network devices, collection is the easy half. Two things are harder than expected: (1) on most platforms the built-in read-only role cannot read the full running configuration, and (2) no permissive open-source parser models management-plane feature state. Batfish discards exactly the lines a vulnerability check needs. The product needs its own generic configuration tree parser, which is a bounded job. [INFERENCE: section 4]
- For unauthenticated discovery the engines are available under MIT, Apache-2.0 and BSD licences. The gap is fingerprint data: Recog has about 1,800 distinct product values (service, OS and hardware params combined; only 994 distinct `service.product` values) against about 7,750 product strings in nmap-service-probes, and there is no permissive equivalent of nmap-os-db (6,108 fingerprints). An Nmap OEM licence is publicly priced from USD 59,980, so "buy" is a real option. [VERIFIED counts below] [CORRECTED: the Recog figure mixes three param families, so the like-for-like service gap is wider than 1,806 versus 7,752 suggests]

### 2. (A) Discovery and fingerprinting without NPSL data

Tools, capability and licence (all read today):

| Tool | What it gives | Licence | Finding |
|---|---|---|---|
| naabu v2.8.0 | SYN, CONNECT and UDP scans, host discovery (ARP, ICMP echo, timestamp, address mask, TCP SYN and ACK ping, IPv6 neighbour discovery), IPv4 and IPv6 marked "experimental" | MIT | SYN mode needs libpcap, and Npcap on Windows. The `-sV` and `-uP` options parse an nmap-service-probes file "auto-detected from local nmap install". The file is not shipped in the repo. Using those two options pulls NPSL data into the product path, so they must stay off. [VERIFIED: github.com/projectdiscovery/naabu@f717805 README.md, pkg/fingerprint/locate.go] [INFERENCE: licence consequence, from the NPSL section 3 text quoted in note 16] [ADDED: naabu's own README states the reason: "naabu does not ship this database itself (it is licensed under the copyleft Nmap Public Source License, which is incompatible with naabu's MIT license), so it reads the file from a local nmap installation". That is ProjectDiscovery's reading, not legal advice.] |
| ZMap | Stateless probes: tcp_synscan, tcp_synackscan, icmp_echo, icmp_echo_time, udp, dns, ntp, upnp, bacnet, ipip. 56 UDP payload files in `examples/udp-probes` | Apache-2.0 | No IPv6 scan option in upstream (`src/zopt.ggo.in` has no ipv6 option, CHANGELOG mentions IPv6 only for blocklist parsing). [VERIFIED: github.com/zmap/zmap@cc98770] |
| ZGrab2 v1.0.0-RC3 | 44 protocol modules, including ssh, tls, http, smb, rdp, msrpc, snmp, jarm, and OT (modbus, dnp3, bacnet, siemens, enip, fox, codesys) | Apache-2.0 plus ISC for forked Go files | Handshake transcripts as JSON, no product database. [VERIFIED: github.com/zmap/zgrab2@94409e2 modules/, LICENSE] |
| fingerprintx v1.1.19 | 51 protocol plugins (ssh, rdp, smb, ldap, databases, snmp, ipmi, ipsec, openvpn, kubernetes, modbus and others) | Apache-2.0 | Identifies protocol, light metadata. Last commit 2026-01-08. [VERIFIED: github.com/praetorian-inc/fingerprintx@4801949] Superseded, see Nerva in the next row. |
| Nerva v1.94.7 [ADDED] | "Identify 170+ network protocols across TCP, UDP, and SCTP transports with rich metadata extraction". 160 plugin directories under `pkg/plugins/services`. Has a `--misconfigs` mode | Apache-2.0 | README: "Nerva is a maintained fork of fingerprintx". Same vendor (Praetorian). Last commit 2026-12-21. This is the live project, and it roughly triples the protocol coverage counted for fingerprintx. Still protocol identification with metadata, not a product and version corpus. [VERIFIED: github.com/praetorian-inc/nerva@73c598a README.md, LICENSE] |
| httpx plus wappalyzergo | HTTP probing, technology detection | MIT (code) | wappalyzergo's `fingerprints_data.json` (7,756 apps, 320 with a CPE) is generated from two upstreams, `enthec/webappanalyzer` and `HTTPArchive/wappalyzer`. Both carry a GPL-3.0 LICENSE (enthec: 7,748 technologies, 470 with CPE, 1,175 with a version capture). The MIT label covers the Go code. The data has GPL provenance and needs legal review before embedding. [VERIFIED: github.com/projectdiscovery/wappalyzergo@a8ffacd cmd/update-fingerprints/main.go lines 70 to 73 and README.md, github.com/enthec/webappanalyzer@1cef33b LICENSE, https://raw.githubusercontent.com/HTTPArchive/wappalyzer/main/LICENSE] [CORRECTED: the first draft named only enthec] |
| nuclei-templates | 1,240 templates tagged `tech`, 1,111 `detect`, 1,652 `panel` | MIT | Usable seed for HTTP product detection. [VERIFIED: https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/TEMPLATES-STATS.md] |
| Recog | 4,680 active fingerprints in 51 XML files (4,689 `<fingerprint` tags, 9 of them inside XML comments), 2,144 with a `cpe23` param, about 1,775 with a service, OS or hardware version param, about 1,800 distinct product values across `service.product` (994), `os.product` (403) and `hw.product` (518) | BSD-2-Clause | Regex over already collected banners. No probes. Last commit 2026-11-12. [VERIFIED: github.com/rapid7/recog@f1191e2, recounted with an XML parser] [CORRECTED: 4,689 and 1,806 came from a text grep that also counted commented-out entries, and 1,806 is a union of three param families] |
| JARM | Active TLS server fingerprint (10 hellos) | BSD-3-Clause | Recog carries only 19 active JARM fingerprints (20 with one commented out). [VERIFIED: github.com/salesforce/jarm@e00ad79 LICENSE.txt, recog xml/tls_jarm.xml] |
| JA4 versus JA4+ | JA4 (TLS client) only is BSD-3-Clause. JA4S, JA4H, JA4L, JA4X, JA4T, JA4TS, JA4TScan, JA4SSH and the rest are FoxIO License 1.1 | BSD-3 and FoxIO 1.1 | FoxIO 1.1 grants use "only for non-commercial purposes". The FAQ answer for a commercial product is "reach out to us ... for a separate OEM license", and the methods are "patent pending". A scanner needs server-side and TCP fingerprints, which are all on the FoxIO side. [VERIFIED: github.com/FoxIO-LLC/ja4@97a6b51 LICENSE, LICENSE-JA4, License FAQ.md] |
| p0f v3 | Passive TCP and HTTP signatures: 322 `sig` lines, 143 labels | LGPL-2.1 | Last commit 2019-02-21. Stale. [VERIFIED: github.com/p0f/p0f@4abbd20 docs/COPYING, p0f.fp] |

Gap against Nmap data, measured today:

| Corpus | Probes | Match rules | Distinct products | OS fingerprints |
|---|---|---|---|---|
| nmap-service-probes, nmap-os-db (NPSL) | 188 (84 UDP) | 12,172 (11,969 `match` plus 203 `softmatch`) | 7,752 product strings (case-folded, `p/.../` form), 1,250 service names | 6,108 |
| Recog (BSD-2) | 0 | 4,680 active (4,689 with commented-out entries) | about 1,800 across service, OS and hardware params. 994 distinct `service.product` | 59 in operating_system.xml, plus OS params inside banner fingerprints |
| fingerprintx plus ZGrab2 | about 95 protocol handlers (51 plus 44, with overlap) | n/a | n/a | n/a |
| Nerva plus ZGrab2 [ADDED] | about 200 protocol handlers (160 plugin directories plus 44, with overlap) | n/a | n/a | n/a |

[VERIFIED: computed from https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes and nmap-os-db, and the Recog clone. Recomputed independently in the fact-check pass.] The files were read to count, not reused. 4,460 of the Nmap match and softmatch lines are for `http`, where Recog, nuclei tech templates and own rules can substitute. The hard residue is the long tail of about 1,200 non-HTTP service names and the UDP probe set. [INFERENCE]

Counting caveats [ADDED]: the Nmap product figure depends on method. Case-sensitive `p/.../` strings number 7,803, and 7,963 when the other delimiter forms such as `p|...|` are included. Many of those strings contain `$1` style back-references, so neither side is a clean count of products. Treat the ratio (roughly four to one, or eight to one on service products alone) as an order of magnitude, not a precise deficit.

Public Nmap OEM terms (official page, fetched today):

- Small or startup (50 or fewer employees and no more than USD 10 million revenue): USD 59,980 perpetual for all company products, optional USD 17,980 per year maintenance, or USD 9,980 per quarter term licence.
- Mid-sized (500 or fewer employees, revenue under USD 200 million, market cap under USD 1 billion): USD 89,980 plus USD 22,980 per year, or USD 13,980 per quarter.
- Enterprise: USD 119,980 per product line plus USD 29,980 per year, or USD 17,980 per quarter.
- "no per-seat royalties". Perpetual licences have a six-month refund window. Updates need the maintenance plan. Permitted integration includes "processing Nmap data files directly, or even integrating Nmap source code into your application". Npcap OEM redistribution is included only when Npcap is used for Nmap. Using Npcap directly from other software needs a separate Npcap OEM licence. [VERIFIED: https://nmap.org/oem/]
- Conflict recorded: aggregator sites list other figures (a search summary showed USD 98,980 and USD 49,980). The official page wins. [ASSUMPTION: aggregator pages not fetched]

How runZero built its own stack (public material):

- The Explorer "is not based on nmap, masscan, or any other open source or commercial scanner" and "sends only well-formed, standards-compliant traffic". Defaults are 1000 packets per second per scan and 40 per host, per-probe enable and disable, and protocol-specific care such as collecting a banner from 9100/tcp without sending data that could print. [VERIFIED: https://help.runzero.com/docs/troubleshooting-iot-and-ot/]
- It consumes and contributes to Recog. The scanner has a `--fingerprints` option to load an alternate Recog database. [VERIFIED: https://www.runzero.com/blog/recog-development/, dated 2020-08-06]
- Fingerprinting is framed as three technique families: self-identification, attribute based (TCP MSS, window, window scale) and behaviour based. For RHEL derivatives the team "built hundreds of virtual machines" as ground truth, and found that on Linux the receive window is a multiple of MSS and "the MSS multiplier ... correlated with the Linux kernel version", obtained from "a single SYN packet". [VERIFIED: https://www.runzero.com/blog/fingerprinting-caasm/, updated 2024-09-04]
- Cross-service discovery: TCP services are found from mDNS SRV records, SSDP locations, MSSQL discovery replies, portmapper, WSD and HTTP redirects, so only "more than 400" TCP ports are probed by default. [VERIFIED: https://www.runzero.com/blog/better-tcp-via-udp/, 2019-06-11]
- With SNMP credentials a scan collects "serial numbers, device models, ARP caches, and switch port tables". Default communities are `public` and `private`. [VERIFIED: https://help.runzero.com/docs/scanning-snmp/]
- HD Moore: "nearly every security product on the planet uses something from Gordon somewhere. It's either using Npcap, it's using the Nmap fingerprint library, or it's using Nmap directly." [VERIFIED: https://www.runzero.com/resources/nmap-interview-25/]
- Lesson: runZero's moat is a lab of real systems plus years of fingerprint curation, not an engine. [INFERENCE]

OS fingerprinting, UDP, SNMP, IPv6:

- Viable permissive OS evidence: SSH and SMB banners through Recog (`ssh_banners.xml` 152 active, `smb_native_os.xml` 77), SNMP sysDescr (592 active fingerprints), the NTLMSSP challenge target info, and SYN-ACK attributes with an own signature set. A stack-probing engine in the Nmap style has no permissive data. [VERIFIED: Recog counts] [INFERENCE: the rest]
- UDP: use protocol-correct payloads only (ZMap's 56 probe files, fingerprintx UDP plugins, gosnmp, which is BSD-2-Clause). [VERIFIED: clones, github.com/gosnmp/gosnmp@840e94f LICENSE]
- IPv6: address space cannot be swept. Harvest addresses from on-link neighbour discovery (naabu `-nd`), SNMP ARP and neighbour tables, multicast discovery replies, router CLI and DNS. Upstream ZMap does not help. [INFERENCE from the verified tool capabilities]

### 3. (B) Agentless Windows collection

Client libraries:

| Library | Language | Covers | Licence | Notes |
|---|---|---|---|---|
| oiweiwei/go-msrpc v1.6.7 | Go | DCE/RPC over named pipe and TCP with NDR and NDR64. Generated stubs for MS-RRP (remote registry), MS-SCMR, MS-EVEN6, MS-TSCH, MS-SRVS, MS-WKST, MS-SAMR, MS-LSAD, MS-FASP (firewall), DCOM, MS-WMI with WMIO encoding, MS-UAMG (Windows Update Agent), MC-IISA and MS-IMSA (IIS). Kerberos, NTLM, SPNEGO, Netlogon, sealing, header signing | MIT | 53 tags, last commit 2026-12-19. Single maintainer in practice: 235 of 285 commits are by the owner, 32 by dependabot and 18 by six other people, and the first commit is 2024-04-30. Kerberos via the owner's fork of gokrb5 (`oiweiwei/gokrb5.fork/v9 v9.0.8`, Apache-2.0, last commit 2026-12-24). SMB named-pipe transport via the owner's fork of go-smb2 (`oiweiwei/go-smb2.fork v1.0.2`, BSD-2-Clause, last commit 2026-12-15), not upstream go-smb2. The README lists the fork's additions as "Force-encryption support", "Kerberos/NTLM integration via `ssp/gssapi`", a fix for `NT_STATUS_PENDING` and keying material export. Upstream gokrb5 last commit is 2023-05-06. [VERIFIED: github.com/oiweiwei/go-msrpc@47c7d74 README.md, go.mod, full commit history, github.com/jcmturner/gokrb5@855dbc7] [ADDED: fork dependencies and commit share] |
| hirochachacha/go-smb2, master branch (untagged v2) | Go | SMB 2.0.2 to 3.1.1, signing, AES-CCM and AES-GCM encryption, NTLMv2 and Kerberos, SMB over QUIC | BSD-2-Clause | Last commit 2026-10-11. [VERIFIED: github.com/hirochachacha/go-smb2@7f69f65] [CORRECTED: this feature list describes the master branch only. Master is module path `github.com/hirochachacha/go-smb2/v2`, needs Go 1.27, and has no v2 release tag. The latest tag, v1.1.0, is dated 2022-03-12 and has only `NTLMInitiator` (no Kerberos, no QUIC, AES-128 ciphers only). Kerberos on master comes from `github.com/go-krb5/krb5` pinned to an untagged pseudo-version, not from gokrb5. A product that wants Kerberos must pin a commit of an unreleased branch.] |
| masterzen/winrm | Go | WS-Man shell. Basic, NTLM with message encryption, Kerberos with message encryption, CredSSP | Apache-2.0 | No release tags (`git ls-remote --tags` returns none). No PSRP layer. Depends directly on the stale upstream `jcmturner/gokrb5/v8 v8.4.4`. [VERIFIED: github.com/masterzen/winrm@da935e8 README.md, go.mod] |
| go-krb5/krb5 v0.1.0 [ADDED] | Go | Kerberos 5 client, keytab, ccache, SPNEGO, GSSAPI. Maintained continuation of gokrb5 | Apache-2.0 | Last commit 2026-12-18. README: jcmturner's "activity on GitHub seems to have ceased ... we're just the current stewards". Used by go-smb2 master. This is the mitigation for the gokrb5 staleness risk, but go-msrpc and masterzen/winrm do not use it today, so a combined Go stack carries three Kerberos code lines. [VERIFIED: github.com/go-krb5/krb5@94d81ea README.md, LICENSE, go.mod of the three consumers] |
| Impacket | Python | SMB, MSRPC, DCOM, WMI, remote registry, Kerberos | "slightly modified" Apache Software License 1.1 | Clause 3 requires the acknowledgment "This product includes software developed by SecureAuth Corporation ... and Fortra" in end-user documentation. Clauses 4 and 5 restrict the name. Usable, with attribution duty. [VERIFIED: github.com/fortra/impacket@b2a46ae LICENSE] |
| pypsrp 0.10.0 | Python | WS-Man and PSRP. Basic, certificate, NTLM, Negotiate, Kerberos, CredSSP, message encryption | MIT | "only supports the WSMan transport". No SSH transport. [VERIFIED: github.com/jborean93/pypsrp@636a124 README.md, pyproject.toml, https://pypi.org/pypi/pypsrp/json] [CORRECTED: the current release is 0.10.0, uploaded 2026-12-15. 1.0.0b1 is a yanked pre-release from 2022-05-27.] |
| smbprotocol | Python | SMB 2.0.2 to 3.1.1, signing, encryption, NTLM and Kerberos | MIT | [VERIFIED: github.com/jborean93/smbprotocol@996507d] |
| pywinrm | Python | WS-Man | MIT | Last commit 2024-08-09. Stale. [VERIFIED: clone cbc1e34] |
| aiowmi | Python | WMI over DCOM | GPL-3.0 | Do not embed. [VERIFIED: github.com/cesbit/aiowmi@cbc6d3b LICENSE] |
| smb 0.13.0, smb2 0.45.2, winrm-rs 3.1.0, psrp-rs 5.1.1, sspi 0.24.0 | Rust | SMB client, WS-Man, PSRP, SSPI | MIT, or MIT OR Apache-2.0 | All updated December 2026. [VERIFIED: https://crates.io/api/v1/crates/<name>] [CORRECTED: the earlier statement that no Rust DCE/RPC registry or WMI crate exists was wrong, see the next row] |
| dcerpc 0.2.11 [ADDED] | Rust | "Pure-Rust DCE/RPC (MS-RPCE): hand-rolled NDR marshaling, PDUs, NTLMSSP sign+seal (packet privacy), TCP + SMB named-pipe transports, EPM, and SAMR/LSAT/DRSUAPI/SVCCTL/RRP/Netlogon/DCOM-WMI clients" | MIT | Updated 2026-09-19, 16,778 downloads. Part of an offensive Active Directory toolkit (the README says so). Limits read from its README: the WMI path is DCOM activation to `IWbemServices::ExecMethod Win32_Process.Create`, which is process creation and not a general WQL query client, and for Kerberos "acquiring the TGS and providing the concrete Kerberos cryptography remain caller responsibilities". Other young crates: msrpce-dcerpc 0.1.0 (MIT OR Apache-2.0), ms-scmr 0.1.0, ms-even6 0.1.0. No crate named for MS-RRP alone. [VERIFIED: https://crates.io/api/v1/crates/dcerpc, https://raw.githubusercontent.com/icedracon/dcerpc/HEAD/README.md, crates.io search API] |

Conclusion: Go has the most complete permissive stack for SMB, remote registry, SCM, DCOM and WMI queries, and WS-Man. It is not the only option: Python covers the same ground with Impacket plus pypsrp if the attribution clause is acceptable, and Rust now has DCE/RPC, remote registry and SCM clients plus WS-Man and PSRP, but no general read-only WMI query client was found. PSRP in Go would have to be written or bridged. The Go stack is three independently maintained pieces with three different Kerberos code lines (gokrb5 fork, go-krb5, upstream gokrb5), so "one stack" overstates how integrated it is. [INFERENCE] [CORRECTED: was "Go is the only language"]

What the incumbents require (public docs):

| Vendor | Account | Transports and ports | Target changes |
|---|---|---|---|
| Tenable | Administrator in practice: without it "at best" registry patch checks. "You can only use Domain Administrator accounts to scan Domain Controllers" | "uses Server Message Block (SMB) and Windows Management Instrumentation (WMI)". TCP 139 and 445, plus WMI | Remote Registry ("it is disabled by default"), which Nessus can start during the scan with admin rights. ADMIN$ and C$. `LocalAccountTokenFilterPolicy` = 1 for local accounts. PowerShell 5.0 or newer for some local checks. No blocking "Antivirus or endpoint security rules". [VERIFIED: https://docs.tenable.com/nessus/Content/CredentialedChecksOnWindows.htm, Nessus 10.12] |
| Qualys | Administrator recommended, required for compliance | 445, 139, 135, and the `\PIPE\winreg` named pipe. Kerberos, NTLMv2, NTLMv1 for domain accounts. NTLMv2 and NTLMv1 for local accounts | Remote Registry "Automatic (Required)" by GPO, firewall remote administration and file and printer sharing exceptions. "SMB signing required" is unchecked by default in the auth record. [VERIFIED: https://docs.qualys.com/en/vm/10.38.2.0/authentication/win_windows_record.htm, .../windows/windows_domain_account_group_policy.htm, https://docs.qualys.com/en/vm/latest/troubleshooting/troubleshoot_win_unix_auth_issues.htm] |
| Rapid7 | Domain or local administrator recommended. Domain admin for domain controllers | 135, either 139 or 445, and "a random high port for WMI" | "If you are using CIFS, make sure that assets being scanned have Remote Registry service enabled. If you are using WMI, then the Remote Registry service is not required." `LocalAccountTokenFilterPolicy` for local admins. [VERIFIED: https://docs.rapid7.com/insightvm/authentication-on-windows-best-practices/] |

None of the three pages lists WinRM as a requirement. Incumbent agentless Windows is SMB plus RPC plus DCOM. [INFERENCE from the three pages. Re-checked: the string "WinRM" does not occur on the Tenable, Rapid7 or the three Qualys pages.]

Precision notes from the fact-check pass [ADDED]:

- Port 135 is named by Rapid7 ("port 135, either 139 or 445 ... and a random high port for WMI") and by Qualys ("Microsoft DS/SMB (port 445), NetBIOS session over TCP (port 139), and DCERPC Endpoint Mapper (port 135)"). The Tenable page names only TCP 139 and 445 and tells the admin to allow the Windows Firewall predefined WMI rules (ASync-In, WMI-In, DCOM-In). It does not print the number 135.
- `LocalAccountTokenFilterPolicy` = 1 for local accounts is on the Tenable and Rapid7 pages cited above. For Qualys it is on a different page than the ones in the table: "Do I need to configure UAC? Yes. There are 2 methods you can use: 1) change Remote UAC settings, or 2) disable UAC policy", where method 1 is that registry DWORD. [VERIFIED: https://docs.qualys.com/en/vm/latest/authentication/windows/windows_target_host_win7.htm]
- Rapid7 also ships a third model between credentials and a full agent, the Scan Assistant: a service on the asset that listens on TCP 21047, is "only active during scans initiated by the Scan Engine", and authenticates the engine with a certificate over TLS. Rapid7 says it "achieves the same results as a credential scan without the need for administrative credential management". This pattern avoids NTLM, DCOM, Remote Registry and stored admin passwords altogether, and belongs in the design options next to "agentless" and "agent". [VERIFIED: https://docs.rapid7.com/insightvm/scan-assistant/]

Platform pressure on that stack:

- UAC remote restriction: a local SAM account in Administrators that connects remotely "won't connect as a full administrator". Domain accounts in Administrators get a full token. The override is `LocalAccountTokenFilterPolicy`. [VERIFIED: https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction]
- DCOM hardening (CVE-2021-26414): enabled by default on 2022-06-14 and not disableable since 2023-03-14. Clients must use at least `RPC_C_AUTHN_LEVEL_PKT_INTEGRITY`. [VERIFIED: Microsoft KB5004442 page]
- SMB signing: "We now require signing by default for all Windows 11 24H2 SMB outbound and inbound connections and for all outbound connections in Windows Server 2025." The SMB client can also block NTLM. [VERIFIED: https://techcommunity.microsoft.com/blog/filecab/smb-security-hardening-in-windows-server-2025--windows-11/4226591]
- NTLM: NTLMv1 "was blocked and rendered non-functional starting with Windows Server 2025 and Windows 11, version 24H2". Roadmap (2026-01-29): phase 2, IAKerb and Local KDC "in the second half of 2026" for Server 2025 and Windows 11 24H2 and later. Phase 3, "In the next major Windows Server release and associated Windows client releases: Network NTLM will be disabled by default", re-enabled only by policy. The FAQ says both features "are currently available in Windows Insider preview builds". [VERIFIED: https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526, https://techcommunity.microsoft.com/blog/windows-itpro-blog/retiring-ntlm-frequently-asked-questions/4550522]
- "Kerberos does not natively understand IP addresses, so authentication requests made using an IP address (rather than an SPN) fall back to NTLM." [VERIFIED: same FAQ] Caveat from the same FAQ [ADDED]: Windows clients can opt in to IP-based SPNs with the `TryIPSPN` registry value when a `host/<ip.address>` SPN has been registered, so "Kerberos never works against an IP" is too strong. For a scanner with its own Kerberos library the practical rule is the same either way: resolve each target to its FQDN and request the ticket for that name.
- IAKerb and Local KDC status [ADDED]: the public preview was announced on 2026-06-02 for Windows Insiders in the Canary Channel, with "IAKerb: enabled by default" and "LocalKDC: disabled by default" in that preview, configured by registry values. The FAQ (version 3.0, updated 2026-10-19) says both "will be generally available for Windows Server 2025 and Windows 11 in the coming months". No general availability announcement was found on 2026-12-24. [VERIFIED: https://techcommunity.microsoft.com/blog/windows-itpro-blog/reducing-ntlm-dependency-iakerb-and-localkdc-in-windows-insider-preview/4524615 and the FAQ] [ASSUMPTION: absence of a GA announcement, from one web search]
- Consequences for the collector: Kerberos first, targets addressed by FQDN, scanner needs KDC reachability and time sync, signing and sealing always on, local-account scanning is at risk until client libraries implement IAKerb and Local KDC. None of the READMEs above mention them, and a source search of go-msrpc, its gokrb5 fork, go-krb5/krb5, go-smb2, masterzen/winrm, Impacket and pypsrp found only an IAKerb OID constant in the two Kerberos libraries, with no implementation. [INFERENCE, source search VERIFIED on the clones]
- SSH as a Windows transport [ADDED]: "Beginning with Windows Server 2025, OpenSSH is now installed by default", and the sshd service can be enabled from Server Manager ("Remote SSH Access") or PowerShell. It is installed but not enabled. A collector that runs allowlisted commands over SSH with key authentication avoids NTLM, DCOM and SMB entirely, so SSH should be a first-class Windows transport next to RPC and WS-Man, not only a Linux one. [VERIFIED: https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse]
- WinRM service quotas matter for batching: `MaxConcurrentOperationsPerUser` default 1500, `MaxConnections` default 300 (25 on WinRM 2.0), `MaxProcessesPerShell` 15, and five remote shells per user when the shell policy is not configured. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management]

Agent comparison:

- osquery 5.25.0 (Apache-2.0 OR GPL-2.0-only) has 307 table specs: 56 cross-platform, 56 Windows only, 56 Linux only, 71 macOS only, 57 POSIX, 9 utility. Useful Windows tables: `registry`, `services`, `patches`, `programs`, `windows_optional_features`, `windows_update_history`, `windows_firewall_rules`, `drivers`, `scheduled_tasks`, `bitlocker_info`. [VERIFIED: github.com/osquery/osquery@507aea4 specs/]
- Missing for notes 11 and 16 fact types: Windows Server roles (`windows_optional_features` "Maps to Win32_OptionalFeature", not the server role list), IIS sites, bindings and handlers, group policy result, generic WMI query, web server configuration, device config. `sshd_config` is a line parser of the file, not `sshd -T` output, so defaults and include resolution are absent. `augeas` exposes Augeas lenses on POSIX only. [VERIFIED: specs/windows/windows_optional_features.table, specs/posix/sshd_config.table, osquery/tables/system/posix/sshd_config.cpp, specs/posix/augeas.table]
- Recommendation: write collectors once against a transport interface (local, SSH, RPC, WS-Man, vendor API), and ship the same code as the agent with the local transport. Treat osquery as an optional extra source for customers who already run it. An osquery base would cover roughly half of the Windows facts in the table and none of the configuration-heavy ones. [INFERENCE]

### 4. (C) Network device configuration

Least privilege, calls and redaction per platform:

| Platform | Least privilege that reads full config | Command or API | Secrets | Evidence |
|---|---|---|---|---|
| Cisco IOS, IOS XE | Default levels are 0, 1 and 15. At a custom level, `show running-config` returns an almost empty config (commands the user can modify only). Cisco's fix: `privilege exec level 10 show running-config view full`. NETCONF needed level 15 before 17.5. From 17.5 a lower privileged, read-only user is supported and "sensitive data gets masked" | `show version`, `show running-config all` (Qualys list). NETCONF get-config on native models | Hashes and type 7 strings are in the text. Redact in the collector | [VERIFIED: https://www.cisco.com/c/en/us/support/docs/routers/asr-1000-series-aggregation-services-routers/212149-Configure-IOS-XE-to-display-full-show-ru.html, https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_ios.htm, Cisco Catalyst 9800 programmability and telemetry deployment guide] |
| Cisco ASA | "By default, only privilege level 15 supports the command show running-config all" | `show running-config all`, `show version` | `more system:running-config` is reported to reveal keys that `show running-config` masks | [VERIFIED: https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_asa.htm] [ASSUMPTION: the `more system:` behaviour, community posts in a search summary] |
| Cisco NX-OS | network-admin, or a custom role with per-command `rule N permit command ...` | `show running-config all`, `show version` | Not verified | [VERIFIED: https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_nxos.htm] Conflict: whether network-operator can run `show running-config` was contradicted by a community report and was not resolved. |
| Junos | Custom login class with read flags (Qualys: admin, interface, routing, shell, snmp, system, view). `view-configuration`: "Can view all of the configuration excluding secrets, system scripts, and event options". `secret`: "Can view passwords and other authentication keys" | `show configuration | display xml`, `show version`. NETCONF get-config | Secrets are withheld unless the class has `secret`. Clean native redaction | [VERIFIED: https://docs.qualys.com/en/vmdr/latest/authentication/unix/junos.htm, Juniper access privileges page (now served from networkingdocs.hpe.com)] |
| PAN-OS | API works with dynamic roles "Superuser (readonly), Device admin (readonly), Vsys admin (readonly)" or a role profile. In a role profile the XML API tab is only "Enable or Disable" per feature, with no read-only setting | XML API config read with a key | Not verified | [VERIFIED: https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security/pan-os-api-authentication, .../configure-an-admin-role-profile] [ASSUMPTION: the request form `type=config&action=show`, recalled] |
| FortiOS | REST API administrator with an API token and a minimal profile. Trusted hosts are mandatory ("Allow all (0.0.0.0/0) is not allowed"). "Backup or restore the global configuration" needs super_admin. A backup without super_admin accounts needs Read/Write on System, Administrator Users plus Read elsewhere | Per-table REST reads with a read profile. Full backup only with the higher right | Not verified | [VERIFIED: https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/399023, https://community.fortinet.com/t5/FortiGate/Technical-Tip-Minimum-permissions-for-FortiGate-operations/ta-p/399394] |
| NetScaler | Built-in `read-only` policy: "Read-only access to all show commands except show ns runningConfig, show ns ns.conf, and the show commands for the NetScaler command group". A custom command policy is required | NITRO `nsrunningconfig`, or `show ns runningConfig` | Not verified | [VERIFIED: https://docs.netscaler.com/en-us/citrix-adc/current-release/system/authentication-and-authorization-for-system-user/user-usergroups-command-policies.html] [ASSUMPTION: the NITRO resource name, from a search result title] |
| F5 BIG-IP | Auditor: "read-only access to all configuration data on the system, except for ARP data, archives, and support tools", with TMSH but not the advanced shell. Local users get iControl REST access automatically from 13.1.0 | TMSH over SSH, or iControl REST | Not verified | [VERIFIED: https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html, https://community.f5.com/kb/technicalarticles/icontrol-rest-fine-grained-role-based-access-control/287641] Tenable uses the F5 API for compliance audits only and SSH for vulnerability checks. [VERIFIED: https://docs.tenable.com/nessus/Content/Miscellaneous.htm] |
| Arista EOS | Not verified (arista.com blocked) | `show running-config`, and `show running-config sanitized` exists (NAPALM uses it) | Native sanitised output | [VERIFIED: github.com/napalm-automation/napalm@cea12c1 napalm/eos/eos.py line 284] |
| Check Point | Management API: profile "Read Only All" plus the "Management API Login" permission | Management API show calls. Gaia OS level not verified | Not verified | [VERIFIED: Check Point R82 Security Management Administration Guide, "Assigning Permission Profiles to Administrators"] |
| vSphere | Tenable: SOAP API "requires a vCenter account with read permissions and settings privileges". REST "requires a vCenter admin account with general read permissions and required Lifecycle Manager privileges to enumerate VIBs". Supported from 7.0.3 | vSphere SOAP and REST through govmomi (Apache-2.0) | n/a | [VERIFIED: https://docs.tenable.com/nessus/Content/Miscellaneous.htm, github.com/vmware/govmomi@59e853e LICENSE.txt] |

Pattern: "read-only" and "can read the whole configuration" are different rights on IOS, ASA, NetScaler and FortiOS. The product must ship a tested least-privilege recipe per platform and detect a truncated configuration (the IOS failure mode is a silent near-empty output), or it will report false negatives. [INFERENCE]

Libraries:

| Library | Role | Licence | Coverage and fitness |
|---|---|---|---|
| Netmiko v4.8.0 | SSH session handling | MIT | 177 device types in the dispatcher map. Python. [VERIFIED: github.com/ktbyers/netmiko@2288515 ssh_dispatcher.py] |
| scrapli, scrapligo v2.0.4 | SSH and NETCONF | MIT | Go option for an embedded collector. [VERIFIED: LICENSE files] |
| ncclient | NETCONF | Apache-2.0 | [VERIFIED: LICENSE] |
| NAPALM 5.2.0 | Getter abstraction | Apache-2.0 | Drivers: eos, ios, iosxr, iosxr_netconf, junos, nxos, nxos_ssh only. `get_config(retrieve, full, sanitized)`. `full` runs "sh run all" on IOS. `sanitized` applies about a dozen regexes. [VERIFIED: github.com/napalm-automation/napalm@cea12c1 base/base.py, base/constants.py] |
| ntc-templates v9.4.1 with TextFSM | Show-command parsers | Apache-2.0 | 988 templates: cisco_ios 143, cisco_nxos 82, cisco_xr 64, arista_eos 47, cisco_asa 43, paloalto_panos 21, juniper_junos 21, checkpoint_gaia 12, fortinet 20 (11 of them `get` commands). 28 of the 988 are named `show_running-config_*` (9 for ASA, 3 for IOS), about 3 percent. Good for `show version` and inventory, not for feature state. [VERIFIED: github.com/networktocode/ntc-templates@b148fec] [CORRECTED: fortinet was given as 11, and "only a handful" is now a count] |
| pyATS Genie parsers 26.11 | Show-command parsers | Apache-2.0 | Parser files: iosxe 252, nxos 89, iosxr 82, ios 54, junos 35, asa 17 (each count includes the package `__init__.py`, so parser modules are one fewer). Parsers import `genie.metaparser` from the Genie core package, so they are not standalone. [VERIFIED: github.com/CiscoTestAutomation/genieparser@909afacc, https://pypi.org/pypi/genie/json] |
| Batfish v2026.08.27 | Config parsing and network modelling | Apache-2.0 | Java service. Grammars for Cisco IOS, NX-OS, XR, ASA, Junos, PAN-OS, FortiOS, F5, Arista, Check Point and others. Built for routing and ACL analysis. In the Cisco grammar the `null_single` rule discards `ip http ...` lines (the same list holds `ip scp`, `ip telnet`, `ip finger`), `vstack` is discarded there too, and `webvpn` is `null_rest_of_line`. PAN-OS `global-protect-gateway` is a `_null` rule. The FortiOS grammar has no SSL VPN section. Not fit as the feature-state parser. [VERIFIED: github.com/batfish/batfish@231e284 grammar/cisco/Cisco_ignored.g4, CiscoParser.g4 line 3002, palo_alto/PaloAlto_network.g4, fortios/] |
| ciscoconfparse2 | Config tree | GPL-3.0 | Do not embed. [VERIFIED: LICENSE] |
| hier_config, ttp | Config tree, template parser | MIT | Reference designs for a line-tree model. [VERIFIED: LICENSE files] |

NETCONF, gNMI and OpenConfig: OpenConfig's 220 YANG files model `ssh-server`, `telnet-server`, `grpc-servers`, SNMP and AAA under system. There is no HTTP management server, SSL VPN or web UI container. Feature state lives in vendor-native models. [VERIFIED: github.com/openconfig/public@966c94e release/models/system/] Cisco states that features specific to IOS XE exist only in the native models. [ASSUMPTION: search summary of the same Cisco guide, sentence not re-read] So OpenConfig is not a shortcut. Native structured reads (Junos XML, PAN-OS XML, FortiOS JSON, NITRO JSON, iControl JSON, IOS XE native YANG) are, where privilege allows. [INFERENCE]

Management plane as an alternative:

- Catalyst Center 3.1.6 exposes masked and unmasked archived configs. Unmasked is `POST /dna/intent/api/v1/networkDeviceConfigFiles/{id}/downloadUnmasked`, returns a password-protected zip, and is rate limited to 100 per minute. [VERIFIED: https://developer.cisco.com/docs/dna-center/download-unmasked-raw-device-configuration-as-zip]
- Meraki has no device CLI. The Dashboard API allows 10 requests per second per organisation, shared by every integration. Tenable treats Meraki as an asset feed "rather than scanning live hosts". [VERIFIED: https://developer.cisco.com/meraki/api-v1/rate-limit/, https://docs.tenable.com/nessus/Content/credentialed-checks-on-network-devices-and-apis.htm]
- Panorama and FortiManager were not verified in this session. A manager holds intended config, which can differ from the device's running config. [ASSUMPTION]

### 5. (D) Effective configuration on hosts

- `sshd -T`: "output the effective configuration to stdout and then exit", with `-C` connection parameters to apply `Match` rules. `sshd -G` does the same without the extra checks. [VERIFIED: https://man.openbsd.org/sshd] Without `-C`, some builds fail on configs with `Match`. [ASSUMPTION: Red Hat and FreeBSD reports in a search summary]
- `nginx -T`: same as `-t` plus a dump of the configuration files. `-t` "tries to open files referred in the configuration", which is a side effect on the target. [VERIFIED: https://nginx.org/en/docs/switches.html]
- httpd: `-M` dumps loaded static and shared modules. `-S` "currently only shows the virtualhost settings". `-t -D DUMP_VHOSTS` and `-D DUMP_MODULES` print the same data. There is no full effective-directive dump. [VERIFIED: https://httpd.apache.org/docs/2.4/programs/httpd.html]
- `testparm -s` dumps service definitions without the prompt. `-v` adds options left at their defaults. [VERIFIED: https://www.samba.org/samba/docs/current/man-html/testparm.1.html]
- Augeas 1.15.0: LGPL-2.1, 232 lenses (sshd, httpd, nginx, samba, postfix, sysctl, sudoers, pam, krb5, mysql, postgresql, systemd and more). It parses files, not effective state. Link dynamically or run out of process. [VERIFIED: github.com/hercules-team/augeas@bebb6a3 COPYING, lenses/]
- Windows roles: `Win32_ServerFeature` (Root\CIMV2, server only) is marked deprecated. Microsoft points to the Server Manager cmdlets. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/wmisdk/win32-serverfeature] Group policy result: `gpresult /scope computer /x <file>` produces XML, and the `/s` option targets a remote system. [VERIFIED: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult] Reading the Policies registry keys is cheaper and is what incumbents do. [INFERENCE]

### 6. (E) Operational safety

- Lockout: Nessus ships "Only use credentials provided by the user" enabled because default-account tests "can lock out an account". [VERIFIED: https://docs.tenable.com/nessus/Content/AssessmentSettings.htm] Design rule: one attempt per credential per host per scan, no protocol fan-out with the same password, and a fleet-wide circuit breaker after a few consecutive failures. [INFERENCE] FortiOS admin lockout defaults (3 attempts, 60 seconds) and device session caps were seen only in search summaries. [ASSUMPTION]
- Device load: generating a running config costs CPU on large IOS configs. [ASSUMPTION: Cisco community posts in a search summary] Collect once per scan, one session per device, cache by configuration hash.
- Credentials are a target. Praetorian (2025-09-22) describes harvesting scanner passwords with a modified SSH daemon, NTLMv1 enabled for legacy scanning, and relay risk when a vendor's own SMB or NTLM implementation lacks Microsoft's protections. [VERIFIED: https://www.praetorian.com/blog/your-vulnerability-scanner-might-be-your-weakest-link/] Use keys for SSH, Kerberos only, signing and sealing on, host key pinning, and vault fetch just in time (note 16). [INFERENCE]
- Endpoint protection: "local checks with authenticated scans can trigger alerts on endpoint protection solutions, such as Cortex XDR ... add scanner source IP addresses into the exclusions". [VERIFIED: https://cortex-docs.paloaltonetworks.com/cortex-xdr/detect-investigate-and-respond-to-threats/exposure-management/cortex-network-scanner.md] CISA AA22-277A documents intruders using Impacket `wmiexec.py` and `smbexec.py`. [VERIFIED: https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-277a] Remote process creation over WMI or service creation looks identical to that. Keep Windows collection to read-only RPC and WMI queries, with no remote command execution by default. [INFERENCE]

### 7. Fact type to collector map

Effort classes are estimates: S under 2 engineer-weeks, M 2 to 6 weeks, L 2 to 4 months, XL longer or a standing content programme. [INFERENCE throughout]

| # | Fact type | Collector | Library or method | Licence risk | Effort |
|---|---|---|---|---|---|
| 1 | net.host.alive | ARP, ICMP, TCP ping, NDP | naabu as a library or own raw sockets | MIT. Npcap OEM on Windows | M |
| 2 | net.port.tcp | SYN or connect scan | naabu, ZMap | MIT, Apache-2.0 | S |
| 3 | net.port.udp | Protocol-correct payloads | ZMap probe set, fingerprintx | Apache-2.0 | M |
| 4 | net.service.protocol | Handshake | Nerva (maintained fork of fingerprintx), ZGrab2 | Apache-2.0 | M |
| 5 | net.service.product_version | Banner regex | Recog plus own corpus | BSD-2. Avoid NPSL | XL |
| 6 | net.http.tech | HTTP probe | httpx, nuclei tech templates, own rules | MIT. wappalyzergo data has GPL-3.0 provenance | L |
| 7 | net.tls.certificate, net.tls.params | TLS handshake | ZGrab2, Go crypto | Apache-2.0, BSD | S |
| 8 | net.tls.jarm | Active hellos | Port of JARM | BSD-3 | S |
| 9 | net.tls.ja4s, ja4x, tcp ja4t | n/a | JA4+ | FoxIO 1.1: OEM licence needed | Avoid |
| 10 | net.os.guess | Banners, NTLMSSP, SYN-ACK attributes | Recog plus own signatures | BSD-2. No permissive OS DB | XL |
| 11 | net.snmp.system, interfaces, arp | SNMP v2c and v3 | gosnmp | BSD-2 | S |
| 12 | net.ipv6.neighbors | NDP, SNMP, mDNS, router CLI | naabu, gosnmp | MIT, BSD-2 | M |
| 13 | net.smb.negotiate | SMB negotiate | go-smb2 (tag v1.1.0 is enough for an unauthenticated negotiate) | BSD-2 | S |
| 14 | net.ssh.algorithms | SSH kex | ZGrab2 or x/crypto | Apache-2.0, BSD | S |
| 15 | win.registry.value | MS-RRP, or StdRegProv over WMI. Agent: native | go-msrpc | MIT | M |
| 16 | win.hotfix, win.update.history | WMI, CBS registry, MS-UAMG | go-msrpc | MIT | M |
| 17 | win.file.version | Admin share read plus PE parse | go-smb2 master (untagged v2) for Kerberos, or the go-smb2 fork that go-msrpc already pulls in | BSD-2 | M |
| 18 | win.software.installed | Uninstall keys, AppX | go-msrpc, PSRP | MIT | M |
| 19 | win.service.state | MS-SCMR or Win32_Service | go-msrpc | MIT | S |
| 20 | win.feature.role | Win32_ServerFeature, Win32_OptionalFeature, registry | go-msrpc | MIT | M |
| 21 | win.policy.effective | Policies registry keys, RSoP | go-msrpc | MIT | M |
| 22 | win.iis.site, binding, handler | applicationHost.config over SMB, MC-IISA | go-smb2, go-msrpc | BSD-2, MIT | L |
| 23 | win.firewall.rule | MS-FASP or registry | go-msrpc | MIT | M |
| 24 | win.listener | WMI query | go-msrpc | MIT | S |
| 25 | win.smb.server.config | Registry plus optional feature | go-msrpc | MIT | S |
| 26 | linux.package | SSH plus rpm or dpkg. Agent: local | x/crypto ssh, SCALIBR | BSD, Apache-2.0 | S |
| 27 | linux.sshd.effective | `sshd -T -C ...` | Allowlisted command | None | S |
| 28 | linux.nginx.config | `nginx -T` or file parse with includes | Own parser | None | M |
| 29 | linux.httpd.modules, vhosts | `apachectl -M`, `-S` | Allowlisted command | None | S |
| 30 | linux.httpd.directive | File parse with includes | Own parser or Augeas | LGPL-2.1 if Augeas | L |
| 31 | linux.samba.effective | `testparm -s -v` | Allowlisted command | None | S |
| 32 | linux.config.keyvalue | File read plus lens | Own parsers or Augeas | LGPL-2.1 | M |
| 33 | linux.kernel.module, sysctl | /proc, `sysctl -a` | Local or SSH | None | S |
| 34 | linux.systemd.unit | `systemctl show` | Local or SSH | None | S |
| 35 | host.listener | `ss -lntup` | Local or SSH | None | S |
| 36 | app.java.runtime, jar | Process and file walk | SCALIBR | Apache-2.0 | M |
| 37 | ios.running_config | SSH or NETCONF native | scrapligo plus own line-tree parser | MIT | M |
| 38 | asa.running_config | SSH, level 15 | scrapligo plus line-tree | MIT | M |
| 39 | nxos.running_config | SSH, custom role | scrapligo plus line-tree | MIT | M |
| 40 | junos.config | NETCONF XML | scrapligo netconf | MIT | M |
| 41 | panos.config | XML API | Own client | None | M |
| 42 | fortios.config | REST per table | Own client | None | M |
| 43 | netscaler.config | NITRO | Own client | None | M |
| 44 | f5.config | TMSH or iControl REST | Own client | None | M |
| 45 | eos.running_config | eAPI or SSH | Own client | None | M |
| 46 | checkpoint.mgmt.object | Management API | Own client | None | L |
| 47 | vsphere.host, vib, setting | SOAP and REST | govmomi | Apache-2.0 | M |
| 48 | mgmt.inventory (Meraki, Catalyst Center) | Dashboard APIs | Own client | None | S each |

## Source catalog

| Name | URL | Format | Access | Licence | Cadence | Covers | Gotchas |
|---|---|---|---|---|---|---|---|
| Recog | github.com/rapid7/recog | XML regex DB | git | BSD-2-Clause | Last commit 2026-11-12 | 4,680 active banner fingerprints | No probes, about 1,800 products [CORRECTED in reconciliation pass: this catalog row still carried the pre-correction 4,689 and 1,806 that section 2 and Verification log row 23 of this note had already replaced] |
| Nmap OEM | https://nmap.org/oem/ | Commercial licence | sales@nmap.com | OEM contract | Updates need maintenance | Probes, OS DB, NSE | From USD 59,980. Npcap only for Nmap use |
| go-msrpc | github.com/oiweiwei/go-msrpc | Go library | git | MIT | v1.6.7, commit 2026-12-19 | RPC, DCOM, WMI, registry | Single maintainer, gokrb5 fork |
| go-smb2 | github.com/hirochachacha/go-smb2 | Go library | git | BSD-2-Clause | Latest tag v1.1.0 (2022-03-12, NTLM only). Master is an untagged v2, last commit 2026-10-11 | SMB 3.1.1 client | Kerberos and QUIC exist only on untagged master (needs Go 1.27). Pin a commit, and verify Kerberos in a lab |
| go-krb5 | github.com/go-krb5/krb5 | Go library | git | Apache-2.0 | v0.1.0, commit 2026-12-18 | Kerberos 5 client, maintained gokrb5 continuation | Not yet used by go-msrpc or masterzen/winrm |
| Nerva | github.com/praetorian-inc/nerva | Go CLI and library | git | Apache-2.0 | v1.94.7, commit 2026-12-21 | 170+ protocol identification plugins over TCP, UDP, SCTP | Maintained fork of fingerprintx. No product and version corpus |
| Rust dcerpc | https://crates.io/crates/dcerpc | Rust crate | crates.io | MIT | 0.2.11, 2026-09-19 | DCE/RPC, RRP, SVCCTL, DCOM | Offensive toolkit lineage, WMI is exec only, caller supplies Kerberos |
| Impacket | github.com/fortra/impacket | Python | git | Modified Apache 1.1 | Commit 2026-12-23 | Full Windows protocol set | Attribution clause, EDR signatures |
| ntc-templates | github.com/networktocode/ntc-templates | TextFSM | git | Apache-2.0 | v9.4.1 | 988 show-command parsers | Few config templates |
| Batfish | github.com/batfish/batfish | Java service | git | Apache-2.0 | v2026.08.27 | Routing and ACL models | Ignores management-plane lines |
| osquery | github.com/osquery/osquery | Agent | git | Apache-2.0 OR GPL-2.0-only | 5.25.0 | 307 tables | No roles, IIS, RSoP, web config |
| Qualys device auth docs | https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_ios.htm | HTML | Public | Vendor docs | n/a | Command allowlists per platform | Best public list of scanner commands |
| Augeas | github.com/hercules-team/augeas | C library, lenses | git | LGPL-2.1 | release-1.15.0 | 232 lenses | File state only |

## Real samples

Qualys command allowlist for Cisco IOS 15 and IOS XE (excerpt): `show version`, `show privilege`, `show running-config all`, `show ip ssh`, `show ip interface`, `show snmp user`, `show snmp group`, `show crypto key mypubkey rsa`, `show vtp status`, `show ip access-lists`, `terminal length 0`. Configuration QID: 45229 "Cisco IOS Device Configurations Detected".

Cisco least-privilege fix (document 212149):

```
Router(config)# privilege exec level 10 show running-config view full
```

NetScaler sample command spec that still excludes the running config:

```
(\^show\s+(?!system)(?!ns ns.conf)(?!ns runningConfig).*)|(\^stat.*)
```

Batfish grammar, PAN-OS and Cisco:

```
sntun_global_protect_gateway_null : GLOBAL_PROTECT_GATEWAY null_rest_of_line ;
NO? WEBVPN null_rest_of_line
```

NAPALM sanitise filter (one of about a dozen): `r"^(snmp-server community).*$": r"\1 <removed>"`.

go-msrpc quick start (remote registry with sealing): `dcerpc.Dial(ctx, host, dcerpc.WithEndpoint("ncacn_np:[winreg]"))`, then `winreg.NewWinregClient(ctx, cc, dcerpc.WithSeal())` and `OpenLocalMachine` with `DesiredAccess: winreg.KeyRead`.

osquery `sshd_config` columns: `keyword`, `argument`, `match`, `path`.

Catalyst Center OpenAPI metadata: `"x-rapi-publicPath":"/dna/intent/api/v1/networkDeviceConfigFiles/${id}/downloadUnmasked"`, `"x-rapi-rateLimiting":"100~MINUTE"`.

## Implications for building the product

Version detection
- Unauthenticated version facts will be thinner than Nessus or Nmap at launch unless the product licenses Nmap OEM or funds a fingerprint lab. A sensible path: licence Nmap OEM for the first releases (cheap next to engineering cost), build an own corpus on Recog plus a VM and device lab, then decide whether to keep paying.
- Never enable naabu `-sV` or `-uP`, and do not ship wappalyzergo data, until counsel has reviewed NPSL and GPL exposure.
- Use Nerva, not fingerprintx, as the protocol identification reference. fingerprintx has had no commit since 2026-01-08 and Nerva is its maintained fork. [ADDED by the fact-check pass]
- Device version facts come from `show version` or the API. ntc-templates are fit for that job.

Configuration-condition detection
- Build one generic configuration tree model with four front ends: indented line trees (IOS, ASA, NX-OS, EOS), brace or set style (Junos, FortiOS, TMSH), XML (PAN-OS, Junos NETCONF) and JSON (NITRO, REST). Predicates are path and regex tests over that tree. Do not adopt Batfish for this.
- Every device collector must emit a completeness signal (privilege level seen, byte count, presence of expected anchors). A truncated config must turn preconditions to unknown, not false.
- On hosts, prefer the daemon's own dump command over file parsing where one exists, record the command's side effects, and fall back to parsers for httpd and nginx directives.

Content update pipeline
- New fact types need collector code. The table above is the collector backlog. Roughly 60 percent of rows are S or M, so breadth is a staffing question, not a research risk.
- Ship least-privilege recipes per platform as versioned content, tested against real firmware, because vendors change role semantics (IOS XE 17.5, FortiOS 7.4.10 and 7.6.5).
- The Windows collector depends on unreleased or single-owner code (go-msrpc and its two forks, go-smb2 untagged master, masterzen/winrm with no tags and stale gokrb5). Vendor these at pinned commits, assign an owner, and budget for carrying patches. [ADDED by the fact-check pass]

AI authoring
- Models can only reference facts that collectors produce. Publish the fact schema with per-platform availability and required privilege so that a generated rule which needs `netscaler.config` is flagged when the customer's role cannot read it.
- Allowlisted commands and API paths per platform (the Qualys lists are the public precedent) should be content that humans approve, never model output executed directly.

## Open questions

1. Lab validation of the Go stack against Windows Server 2025 and Windows 11 24H2 with NTLM blocked: does go-msrpc plus go-smb2 complete Kerberos-only registry, SCM and WMI reads, and what breaks for local accounts before IAKerb and Local KDC ship? Added by the fact-check pass: which SMB and Kerberos code lines does the product standardise on, given that go-msrpc uses its own go-smb2 and gokrb5 forks, go-smb2 master uses go-krb5, and masterzen/winrm uses stale upstream gokrb5? The go-msrpc README claims Kerberos integration for its go-smb2 fork. Does that fork complete Kerberos-authenticated file reads from admin shares in a lab, so that upstream go-smb2 master is not needed at all?
6. Should the product offer a certificate-authenticated on-demand helper in the style of Rapid7's Scan Assistant, and SSH to Windows Server 2025, as lower-risk alternatives to admin credentials over SMB and DCOM? [ADDED]
2. Secret redaction behaviour of PAN-OS, FortiOS, NetScaler, F5 and NX-OS for read-only principals was not verified. Does any of them return recoverable secrets to the least-privilege role?
3. Legal reading of wappalyzergo's data provenance (GPL-3.0 upstream, MIT redistribution) and of calling a customer-installed Nmap from the product.
4. What share of real advisories with configuration preconditions (note 16, open question 1) can be answered by generic path predicates over a config tree, per vendor?
5. Device-side session limits, lockout defaults and CPU cost of config generation per platform need measured values from a lab, not forum reports.

## References

- https://nmap.org/oem/
- https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes ; https://raw.githubusercontent.com/nmap/nmap/master/nmap-os-db
- https://www.runzero.com/blog/fingerprinting-caasm/ ; https://www.runzero.com/blog/recog-development/ ; https://www.runzero.com/blog/better-tcp-via-udp/ ; https://www.runzero.com/resources/nmap-interview-25/ ; https://help.runzero.com/docs/troubleshooting-iot-and-ot/ ; https://help.runzero.com/docs/scanning-snmp/
- https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/TEMPLATES-STATS.md
- https://docs.tenable.com/nessus/Content/CredentialedChecksOnWindows.htm ; https://docs.tenable.com/nessus/Content/credentialed-checks-on-network-devices-and-apis.htm ; https://docs.tenable.com/nessus/Content/Miscellaneous.htm ; https://docs.tenable.com/nessus/Content/AssessmentSettings.htm
- https://docs.qualys.com/en/vm/10.38.2.0/authentication/win_windows_record.htm ; https://docs.qualys.com/en/vm/10.38.2.0/authentication/windows/windows_domain_account_group_policy.htm ; https://docs.qualys.com/en/vm/latest/troubleshooting/troubleshoot_win_unix_auth_issues.htm ; https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_ios.htm ; https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_ios_auth_setup.htm ; https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_nxos.htm ; https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_asa.htm ; https://docs.qualys.com/en/vmdr/latest/authentication/unix/junos.htm
- https://docs.rapid7.com/insightvm/authentication-on-windows-best-practices/
- https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526 ; https://techcommunity.microsoft.com/blog/windows-itpro-blog/retiring-ntlm-frequently-asked-questions/4550522 ; https://techcommunity.microsoft.com/blog/filecab/smb-security-hardening-in-windows-server-2025--windows-11/4226591
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction ; https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management ; https://learn.microsoft.com/en-us/windows/win32/wmisdk/win32-serverfeature ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult ; Microsoft KB5004442 (support.microsoft.com)
- https://www.cisco.com/c/en/us/support/docs/routers/asr-1000-series-aggregation-services-routers/212149-Configure-IOS-XE-to-display-full-show-ru.html ; Cisco Catalyst 9800 programmability and telemetry deployment guide (cisco.com) ; https://developer.cisco.com/docs/dna-center/download-unmasked-raw-device-configuration-as-zip ; https://developer.cisco.com/meraki/api-v1/rate-limit/
- Juniper access privileges and login class pages (juniper.net, redirecting to networkingdocs.hpe.com)
- https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security/pan-os-api-authentication ; https://docs.paloaltonetworks.com/ngfw/administration/firewall-administration/manage-firewall-administrators/configure-an-admin-role-profile
- https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/399023 ; https://community.fortinet.com/t5/FortiGate/Technical-Tip-Minimum-permissions-for-FortiGate-operations/ta-p/399394
- https://docs.netscaler.com/en-us/citrix-adc/current-release/system/authentication-and-authorization-for-system-user/user-usergroups-command-policies.html
- https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html ; https://community.f5.com/kb/technicalarticles/icontrol-rest-fine-grained-role-based-access-control/287641
- Check Point R82 Security Management Administration Guide, "Assigning Permission Profiles to Administrators" (sc1.checkpoint.com)
- https://man.openbsd.org/sshd ; https://nginx.org/en/docs/switches.html ; https://httpd.apache.org/docs/2.4/programs/httpd.html ; https://www.samba.org/samba/docs/current/man-html/testparm.1.html
- https://www.praetorian.com/blog/your-vulnerability-scanner-might-be-your-weakest-link/ ; https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-277a ; https://cortex-docs.paloaltonetworks.com/cortex-xdr/detect-investigate-and-respond-to-threats/exposure-management/cortex-network-scanner.md
- https://crates.io/api/v1/crates/smb ; .../smb2 ; .../winrm-rs ; .../psrp-rs ; .../sspi ; https://pypi.org/pypi/genie/json
- Added by the fact-check pass: https://docs.qualys.com/en/vm/latest/authentication/windows/windows_target_host_win7.htm ; https://docs.rapid7.com/insightvm/scan-assistant/ ; https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse ; https://techcommunity.microsoft.com/blog/windows-itpro-blog/reducing-ntlm-dependency-iakerb-and-localkdc-in-windows-insider-preview/4524615 ; https://crates.io/api/v1/crates/dcerpc ; https://raw.githubusercontent.com/icedracon/dcerpc/HEAD/README.md ; https://raw.githubusercontent.com/HTTPArchive/wappalyzer/main/LICENSE ; https://pypi.org/pypi/pypsrp/json ; https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-access-privileges.html (redirects to networkingdocs.hpe.com)
- Extra clones read by the fact-check pass (commit): praetorian-inc/nerva 73c598a, go-krb5/krb5 94d81ea, oiweiwei/gokrb5.fork d1978de, oiweiwei/go-smb2.fork ba48134, hirochachacha/go-smb2 tag v1.1.0 (82da9ad), oiweiwei/go-msrpc full history (285 commits)
- Clones read today (commit): projectdiscovery/naabu f717805, zmap/zmap cc98770, zmap/zgrab2 94409e2, praetorian-inc/fingerprintx 4801949, projectdiscovery/wappalyzergo a8ffacd, enthec/webappanalyzer 1cef33b, rapid7/recog f1191e2, salesforce/jarm e00ad79, FoxIO-LLC/ja4 97a6b51, p0f/p0f 4abbd20, fortra/impacket b2a46ae, hirochachacha/go-smb2 7f69f65, oiweiwei/go-msrpc 47c7d74, masterzen/winrm da935e8, jborean93/pypsrp 636a124, jborean93/smbprotocol 996507d, diyan/pywinrm cbc1e34, cesbit/aiowmi cbc6d3b, jcmturner/gokrb5 855dbc7, ktbyers/netmiko 2288515, napalm-automation/napalm cea12c1, carlmontanari/scrapli e3fec7b, scrapli/scrapligo 52f339e, ncclient/ncclient deceefb, networktocode/ntc-templates b148fec, google/textfsm d8f6780, CiscoTestAutomation/genieparser 909afacc, batfish/batfish 231e284, mpenning/ciscoconfparse2 003b131, netdevops/hier_config 56dd2ef, dmulyalin/ttp c3134c4, hercules-team/augeas bebb6a3, osquery/osquery 507aea4, gosnmp/gosnmp 840e94f, vmware/govmomi 59e853e, openconfig/public 966c94e

## Verification log

Fact-check pass on 2026-12-24 (UTC). Method: every repository was shallow-cloned again into a separate directory and every page was fetched again. Counts were recomputed with new scripts because no counting script was left in the researcher's scratch directory. Nothing was executed against any host and no downloaded code was run. Verdicts: confirmed, corrected (the note has been edited), refuted (the note has been edited), unverifiable.

| # | Claim checked | Verdict | Evidence |
|---|---|---|---|
| 1 | go-msrpc is MIT, latest tag v1.6.7 (53 tags), last commit 2026-12-19, with stubs for MS-RRP, MS-SCMR, MS-EVEN6, MS-FASP, DCOM, MS-WMI, MS-UAMG, MC-IISA and MS-IMSA, and Kerberos, NTLM, SPNEGO, Netlogon, sealing | Confirmed | github.com/oiweiwei/go-msrpc@47c7d74 LICENSE, README.md lines 143 to 291, `git ls-remote --tags` |
| 2 | go-msrpc has a single maintainer | Confirmed, quantified | Full history: 235 of 285 commits by the owner, 32 dependabot, 18 by six others. Added: it depends on the owner's forks `go-smb2.fork v1.0.2` and `gokrb5.fork/v9 v9.0.8` (go.mod) |
| 3 | "go-smb2 v1.1.0 does SMB 3.1.1 with signing, encryption and Kerberos", plus SMB over QUIC | Corrected | Tag v1.1.0 (commit 82da9ad, 2022-03-12) has only `NTLMInitiator` in initiator.go and no Kerberos or QUIC code. Those features are on master only (7f69f65, module path `/v2`, Go 1.27, no v2 tag, Kerberos via go-krb5/krb5 pseudo-version). github.com/hirochachacha/go-smb2 |
| 4 | masterzen/winrm is Apache-2.0, has NTLM and Kerberos message encryption and CredSSP, and has no release tags | Confirmed | github.com/masterzen/winrm@da935e8 LICENSE, README.md lines 148 to 238, `git ls-remote --tags` returns nothing. Added: go.mod pins upstream `jcmturner/gokrb5/v8 v8.4.4` |
| 5 | Upstream gokrb5 has had no commit since 2023-05-06 | Confirmed | github.com/jcmturner/gokrb5@855dbc7, commit date 2023-05-06. Added: maintained continuation github.com/go-krb5/krb5@94d81ea (Apache-2.0, 2026-12-18) |
| 6 | Impacket uses a modified Apache 1.1 licence whose clause 3 requires a SecureAuth and Fortra acknowledgment | Confirmed | github.com/fortra/impacket@b2a46ae LICENSE, clause 3 text matches the quote |
| 7 | pypsrp v1.0.0b1, MIT, "only supports the WSMan transport" | Corrected (version) | https://pypi.org/pypi/pypsrp/json: latest is 0.10.0 (2026-12-15), 1.0.0b1 is yanked (2022-05-27). MIT and the WSMan sentence confirmed in README.md line 28 |
| 8 | pywinrm last commit 2024-08-09, aiowmi GPL-3.0, smbprotocol MIT | Confirmed | Clones diyan/pywinrm@cbc1e34 and cesbit/aiowmi@cbc6d3b, https://pypi.org/pypi/smbprotocol/json |
| 9 | Rust crates smb 0.13.0, smb2 0.45.2, winrm-rs 3.1.0, psrp-rs 5.1.1, sspi 0.24.0 under MIT or MIT OR Apache-2.0, updated December 2026 | Confirmed | https://crates.io/api/v1/crates/smb and the four siblings |
| 10 | No Rust crate for DCE/RPC remote registry or WMI over DCOM exists (tagged ASSUMPTION) | Refuted | https://crates.io/api/v1/crates/dcerpc: 0.2.11, MIT, description lists "SVCCTL/RRP/Netlogon/DCOM-WMI clients". Its WMI path is process creation only and Kerberos tickets are the caller's job (README) |
| 11 | Go is the only language with one permissive stack for SMB, RPC, DCOM and WMI, and WS-Man | Corrected | Softened to "most complete". Python (Impacket plus pypsrp) and Rust (dcerpc, winrm-rs, psrp-rs) also cover most of it, and the Go stack is three separately maintained projects |
| 12 | Tenable, Qualys and Rapid7 require an administrator account plus SMB 139 and 445, RPC 135 and WMI or Remote Registry. Remote Registry wording per vendor. No WinRM | Confirmed, with two precision notes | https://docs.tenable.com/nessus/Content/CredentialedChecksOnWindows.htm (names 139 and 445 and the WMI firewall rules, not the number 135), https://docs.rapid7.com/insightvm/authentication-on-windows-best-practices/, https://docs.qualys.com/en/vm/latest/troubleshooting/troubleshoot_win_unix_auth_issues.htm, https://docs.qualys.com/en/vm/latest/authentication/windows/windows_domain_account_group_policy.htm |
| 13 | All three need LocalAccountTokenFilterPolicy = 1 for local accounts | Confirmed, source added for Qualys | Tenable and Rapid7 pages above. Qualys: https://docs.qualys.com/en/vm/latest/authentication/windows/windows_target_host_win7.htm (the pages cited in the first draft do not contain it) |
| 14 | Microsoft roadmap: NTLMv1 non-functional from Server 2025 and Windows 11 24H2, IAKerb and Local KDC in the second half of 2026, network NTLM off by default in the next major release, FAQ says Insider preview | Confirmed | https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526 (dated Jan 29, 2026), https://techcommunity.microsoft.com/blog/windows-itpro-blog/retiring-ntlm-frequently-asked-questions/4550522 (version 3.0, updated Oct 19, 2026) |
| 15 | Kerberos does not work against IP addresses | Confirmed as a quote, caveat added | Same FAQ. It also documents the `TryIPSPN` opt-in for IP-based SPNs |
| 16 | SMB signing required by default on Windows 11 24H2, DCOM hardening not disableable since 2023-03-14, WinRM quota defaults | Confirmed | https://techcommunity.microsoft.com/blog/filecab/smb-security-hardening-in-windows-server-2025--windows-11/4226591, Microsoft KB5004442 (support.microsoft.com), https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management |
| 17 | IOS `show running-config` is near empty at custom levels unless `view full` is granted. ASA `show running-config all` needs level 15 by default. NetScaler read-only excludes `show ns runningConfig`. FortiOS global backup needs super_admin. Junos `secret` flag | Confirmed | https://www.cisco.com/c/en/us/support/docs/routers/asr-1000-series-aggregation-services-routers/212149-Configure-IOS-XE-to-display-full-show-ru.html, https://docs.qualys.com/en/vm/latest/authentication/cisco/cisco_asa.htm, https://docs.netscaler.com/en-us/citrix-adc/current-release/system/authentication-and-authorization-for-system-user/user-usergroups-command-policies.html, https://community.fortinet.com/t5/FortiGate/Technical-Tip-Minimum-permissions-for-FortiGate-operations/ta-p/399394, https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-access-privileges.html |
| 18 | Batfish discards `ip http ...` and `vstack` in `null_single`, treats `webvpn` as `null_rest_of_line`, PAN-OS `global-protect-gateway` is a null rule, the FortiOS grammar has no SSL VPN section. Apache-2.0, latest tag v2026.08.27 | Confirmed | github.com/batfish/batfish@231e284 grammar/cisco/Cisco_ignored.g4 lines 534 to 965, CiscoParser.g4 line 3002, palo_alto/PaloAlto_network.g4 line 358, fortios/FortiosParser.g4 (only system, firewall and router blocks are parsed). The separate ASA grammar has the same `NO? WEBVPN null_rest_of_line` rule (AsaParser.g4 line 3241) |
| 19 | ntc-templates v9.4.1 has 988 templates with the listed per-platform counts, few for running-config | Confirmed, one count corrected | github.com/networktocode/ntc-templates@b148fec: 988 files. fortinet is 20, not 11. 28 files are named `show_running-config_*` |
| 20 | NAPALM 5.2.0 drivers are eos, ios, iosxr, iosxr_netconf, junos, nxos, nxos_ssh. ciscoconfparse2 is GPL-3.0. Netmiko has 177 device types. Genie file counts | Confirmed | github.com/napalm-automation/napalm@cea12c1, https://pypi.org/pypi/napalm/json, github.com/mpenning/ciscoconfparse2@003b131 LICENSE, netmiko ssh_dispatcher.py `CLASS_MAPPER_BASE`, genieparser@909afacc (counts include `__init__.py`) |
| 21 | OpenConfig has 220 YANG files and models ssh, telnet, gRPC, SNMP and AAA but no HTTP management server or SSL VPN | Confirmed | github.com/openconfig/public@966c94e: 220 files under release/models (234 in the whole repo). A search for http-server, web-server, webui and ssl-vpn finds only an enum value `WEBUI` in the gNSI accounting model (openconfig-gnsi-acctz.yang) |
| 22 | nmap-service-probes: 188 probes (84 UDP), 12,172 match lines, 1,250 service names, 7,752 product strings. nmap-os-db: 6,108 fingerprints | Confirmed, method noted | Recomputed from https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes and nmap-os-db. 12,172 is 11,969 match plus 203 softmatch. 7,752 reproduces only as a case-folded count of `p/.../` strings (7,803 case-sensitive, 7,963 with other delimiters) |
| 23 | Recog: 4,689 fingerprints, 1,806 distinct products, BSD-2, no probes | Corrected | github.com/rapid7/recog@f1191e2: 4,680 active fingerprints (9 more are commented out), 2,144 with cpe23 confirmed, 994 distinct `service.product`, 403 `os.product`, 518 `hw.product`, about 1,800 combined. LICENSE says BSD-2-clause |
| 24 | fingerprintx has 51 plugins (v1.1.19, last commit 2026-01-08), ZGrab2 has 44 modules (v1.0.0-RC3), p0f has 322 signatures, LGPL-2.1, last commit 2019-02-21 | Confirmed | Clones praetorian-inc/fingerprintx@4801949, zmap/zgrab2@94409e2 (44 non-test files in modules/), p0f/p0f@4abbd20 |
| 25 | Nmap OEM prices and terms | Confirmed | https://nmap.org/oem/: USD 59,980, 89,980 and 119,980 perpetual, maintenance 17,980, 22,980 and 29,980, quarterly 9,980, 13,980 and 17,980, "no per-seat royalties", six-month refund, Npcap OEM included only for Nmap use |
| 26 | naabu `-sV` and `-uP` parse an nmap-service-probes file from a local Nmap install | Confirmed, strengthened | github.com/projectdiscovery/naabu@f717805 README.md lines 99 to 104 and 423, pkg/fingerprint/locate.go. The README itself calls NPSL "incompatible with naabu's MIT license" |
| 27 | wappalyzergo generates its 7,756-app file from enthec/webappanalyzer, which is GPL-3.0 | Corrected | cmd/update-fingerprints/main.go lists two upstreams, enthec/webappanalyzer and HTTPArchive/wappalyzer. Both LICENSE files are GPL-3.0. Counts 7,756 and 320 confirmed |
| 28 | JA4 is BSD-3-Clause, the rest of JA4+ is FoxIO License 1.1, non-commercial, OEM licence for products, patent pending | Confirmed | github.com/FoxIO-LLC/ja4@97a6b51 LICENSE section 2, License FAQ.md lines 3 to 7 and 62 |
| 29 | runZero: engine not based on nmap or masscan, 1000 packets per second per scan and 40 per host, banner only on 9100/tcp, hundreds of VMs, MSS multiplier tracks Linux kernel version from a single SYN, cross-service discovery, `--fingerprints` option | Confirmed | https://help.runzero.com/docs/troubleshooting-iot-and-ot/, https://www.runzero.com/blog/fingerprinting-caasm/, https://www.runzero.com/blog/better-tcp-via-udp/, https://www.runzero.com/blog/recog-development/, https://www.runzero.com/resources/nmap-interview-25/ |
| 30 | osquery 5.25.0 has 307 table specs (56 Windows only), `sshd_config` is a file line parser, `windows_optional_features` maps to Win32_OptionalFeature | Confirmed | github.com/osquery/osquery@507aea4 specs/ (56 root, 56 windows, 56 linux, 71 darwin, 57 posix, 9 utility, 1 linwin, 1 macwin), osquery/tables/system/posix/sshd_config.cpp (reads only the paths in the query constraint, no Include handling) |
| 31 | `sshd -T` and `-G`, `nginx -T`, httpd `-M` and `-S`, `testparm -s -v` | Confirmed | https://man.openbsd.org/sshd, https://nginx.org/en/docs/switches.html, https://httpd.apache.org/docs/2.4/programs/httpd.html, https://www.samba.org/samba/docs/current/man-html/testparm.1.html |
| 32 | Catalyst Center unmasked config endpoint and rate limit, Meraki 10 requests per second per organisation, Tenable treats Meraki as an asset feed | Confirmed | https://developer.cisco.com/docs/dna-center/download-unmasked-raw-device-configuration-as-zip, https://developer.cisco.com/meraki/api-v1/rate-limit/, https://docs.tenable.com/nessus/Content/credentialed-checks-on-network-devices-and-apis.htm |
| 33 | Praetorian post dated 2025-09-22 on scanner credential risks | Confirmed | https://www.praetorian.com/blog/your-vulnerability-scanner-might-be-your-weakest-link/ |

Omissions found and added to the note:

1. Praetorian Nerva, the maintained fork of fingerprintx (Apache-2.0, 170+ protocols, last commit 2026-12-21). fingerprintx itself has been idle since 2026-01-08.
2. go-smb2 Kerberos support is unreleased (untagged v2 master), and go-msrpc uses its own go-smb2 and gokrb5 forks, so the Go Windows stack is less integrated and less released than the first draft implied.
3. go-krb5/krb5 is the maintained continuation of gokrb5 and is the mitigation for the gokrb5 staleness risk.
4. Rapid7's Scan Assistant (certificate-authenticated on-demand service on TCP 21047) and OpenSSH installed by default from Windows Server 2025 are two collection models that avoid NTLM, DCOM and stored admin passwords.
5. IAKerb and Local KDC preview details (announced 2026-06-02, IAKerb on and Local KDC off by default in preview, general availability "in the coming months" as of 2026-10-19), and the `TryIPSPN` caveat to the Kerberos and IP address statement.

Not re-checked in this pass (tags left as the researcher set them): PAN-OS, F5, Check Point and vSphere privilege rows, the Cisco NETCONF 17.5 statement, the UAC remote restriction page, Win32_ServerFeature and gpresult, the Cortex XDR and CISA AA22-277A quotes, the runZero SNMP page, Augeas version (the 232 lens count was confirmed), and the effort estimates in the fact type table.

### Reconciliation pass (2026-12-24 UTC)

A cross-note fact-check resolved contradictions that a completeness critic found between notes. Each row below was settled from a primary source fetched again in that pass, unless the row itself says otherwise; nothing was settled from memory. Changes are marked in the text above with "reconciliation pass". Working files: `/tmp/claude-0/s/972188543131/scratchpad/reconcile/` (scratch area, not durable).

| Item | Contradiction | Resolution | Evidence |
|---|---|---|---|
| g | Recog size: the source catalog row of this note still said 4,689 fingerprints and 1,806 products after section 2 and log row 23 had been corrected to 4,680 and about 1,800 | Catalog row aligned with the rest of the note. 4,680 live fingerprints confirmed again by XML parse at commit f1191e24; 4,689 includes 9 commented-out entries. | https://github.com/rapid7/recog (clone at f1191e24332c51d6a3d98457f64fba8dec340784) |
