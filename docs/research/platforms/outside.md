# Outside view: finding and checking what cannot be logged into

Written 2026-12-25 for the owner and for the agents who build it. All addresses were opened on that day unless a line says otherwise, "note" means the earlier research of 2026-12-24. "Own test" means a run in containers with the prefix `provaset-plat-`, removed afterwards. "Own reading" means a conclusion that no source states.

## 1. Answer in short

1. **Most of the network can be found without any special right.** The product runs today as uid 65532 without capabilities. In an own test this process could ping, connect over TCP and UDP and read the MAC addresses of its own segment. Raw sockets are only needed for passive listening and for layer 2 protocols.
2. **The place of the scanner matters more than its rights.** In a Docker bridge network it sees the bridge and not the office network. It needs the network of the host (Linux) or a small probe in each segment. Docker Desktop on Windows and macOS passes only TCP and UDP.
3. **No open fingerprint collection may simply be put into the product.** Nmap needs a paid licence, the Wappalyzer forks are GPL-3.0, p0f is LGPL-2.1, and most of JA4+ forbids commercial use. Recog is BSD-2-Clause and would be free, but it belongs to the maker of another scanner, so our own clean-room rule excludes it. We grow our own from recorded answers of systems that we start ourselves.
4. **Some answers hold the exact package version.** Debian's SSH server says `OpenSSH_9.2p1 Debian-2+deb12u3`, BIND on Debian has `9.18.49-1~deb12u1-Debian` compiled in. These can be compared with the Debian and Ubuntu rows that we already make, backports included. In a comparison for one such banner the plain version gave 36 CVEs, 6 of them already fixed in that package, and missed 4. The exact revision gave the list of Debian itself (section 4.2). This is the cheapest large gain. The verdict stays `potential`.
5. **Some findings from outside are facts and not guesses**: TLS and SSH parameters that the server accepts, a service that hands out data without login, SMB signing that is not required. They need a verdict of their own, because `potential` is wrong for them (section 6.1).
6. **A ping sweep has already moved a robot arm and destroyed wafers** (NIST SP 800-82r3, C.3.4). So: recognise the kind of device first, ask later, and never touch networks that the customer marks as industrial.
7. **A defect to fix now:** port 2222 is in the default list of the current discovery as "SSH, often used". IANA has assigned it to EtherNet/IP I/O, and CISA advisory ICSA-12-342-01B says that crafted packets to port 2222 or 44818 can fault a Rockwell controller. Our plain connect sends no such packet, but the port should not be a default.
8. **The outside view finds machines, the login finds flaws.** Only about 55 of the 1,867 known exploited entries belong to products whose version is documented as readable without login (section 6.3).

First useful version: about 20 agent days (section 11). The first real test on virtual machines is possible after about 8 of them.

## 2. What exists and what is missing

| Area | Today (`internal/console/discover`, `internal/probe`) | Missing |
| --- | --- | --- |
| Finding | TCP connect, 20 in a second, at most a /20 and 10 ports per run, only networks in `discovery_networks`, one run at a time | Ping, neighbour table, UDP, multicast, SNMP, DHCP, DNS, IPv6 (a /116 at most is accepted, which is useless), schedules |
| Recognising | Nothing. The open port is the result | Service, product, version, kind of device |
| Checking | One HTTP header against a regular expression, verdict `potential` | TLS, SSH, open services, exact package versions, end of support |
| Identity | A machine is one access path. "Web and SSH access to the same host are two machines" (`core/machine.go`) | An asset above the machines that joins several views |
| Import | CSV with name, address, port, user | Lists from DHCP, DNS, directory, hypervisor, cloud, CMDB |
| Rights | uid 65532, `cap_drop: ALL`, read-only root, no-new-privileges | A second, separate process for raw sockets |

## 3. Finding everything on the listed networks

### 3.1 What each right gives

Own test on Docker 29.10.2, Linux 6.18, IPv4. Targets: a host without open port, a web server, a host that ignores ping, a free address. IPv6 does not exist in the kernel of the build machine and was not tested.

| Set-up | Ping socket | TCP connect | UDP with error report | Neighbour table (MAC) | Raw and packet sockets |
| --- | --- | --- | --- | --- | --- |
| As shipped: uid 65532, no capability, bridge network | yes | yes | yes | yes, but only of the bridge | no |
| uid 65532 with `cap_add: NET_RAW` | yes | yes | yes | yes | **no**. The capability does not become effective for a user other than uid 0 |
| uid 0, `cap_drop: ALL`, `cap_add: NET_RAW` | yes | yes | yes | yes | yes |
| uid 65532, network of the host | depends on the host, here **no** | yes | yes | yes, of the real segment | no |

- Ping sockets need `net.ipv4.ping_group_range`. The kernel default allows nobody (https://raw.githubusercontent.com/torvalds/linux/master/Documentation/networking/ip-sysctl.rst). Docker sets it to `0 2147483647` for a container with its own network, "allow unprivileged ICMP echo sockets without CAP_NET_RAW" (https://raw.githubusercontent.com/moby/moby/master/daemon/oci_linux.go). systemd sets the same value on the host (https://raw.githubusercontent.com/systemd/systemd/main/sysctl.d/50-default.conf). Where it is missing, the page must say so and fall back to TCP.
- Raw and packet sockets need `CAP_NET_RAW` (https://man7.org/linux/man-pages/man7/capabilities.7.html).
- Host network: "The host network feature of Docker Desktop works on layer 4 ... network protocols that operate below TCP or UDP are not supported" (https://docs.docker.com/engine/network/drivers/host/). The macvlan driver gives a container its own address in the segment, needs a network device that accepts several MAC addresses on one port, and does not work rootless (https://docs.docker.com/engine/network/drivers/macvlan/).

**Trick without raw sockets, tested:** any packet to an address of the own segment makes the kernel ask for its MAC address. The answer can be read over netlink (`RTM_GETNEIGH`, https://man7.org/linux/man-pages/man7/rtnetlink.7.html). The host that ignored ping had its MAC in the table, the free address had none. So ARP discovery works with the rights of today, if the scanner stands in the segment.

**Limits that were measured or read:**

| Limit | Value | Consequence |
| --- | --- | --- |
| Neighbour table of Linux, `gc_thresh3` | 1024 entries by default (ip-sysctl, above) | A sweep of a large local segment can push out entries that the host needs. At most 100 new local addresses in a second, in blocks. The table is shared by all containers of a host |
| ICMP errors of a Linux target, `icmp_ratelimit` | one per 1000 ms and target (same page) | Closed UDP ports answer slowly. Own test: 15 of 30 closed ports reported closed in 10.5 s. **Silence on UDP never means "open"** |
| State table of a firewall on the way, `nf_conntrack_tcp_timeout_syn_sent` | 120 s (https://raw.githubusercontent.com/torvalds/linux/master/Documentation/networking/nf_conntrack-sysctl.rst) | 20 connects a second to silent addresses keep 2,400 entries, 200 a second keep 24,000. This limits the rate through small firewalls |

### 3.2 Methods

"Right" is what the scanner needs, not the target. None of these sends a password.

| Method | Exact request | Right | Reveals | Reach | Source |
| --- | --- | --- | --- | --- | --- |
| ICMP echo | IPv4 type 8, IPv6 type 128, 8 bytes of data, one packet, one repeat | ping socket | Host is there | routed | ip-sysctl |
| TCP connect | Connect and close, nothing sent. "Refused" also proves that the host is there | none | Open port, host is there | routed | own test |
| Neighbour table | One UDP packet without data to port 9, then `RTM_GETNEIGH` | none | MAC, so the maker of the network card | own segment | rtnetlink(7), own test |
| Router and switch tables over SNMP | `ipNetToPhysicalTable` 1.3.6.1.2.1.4.35, old `ipNetToMediaTable` 1.3.6.1.2.1.4.22, `dot1dTpFdbTable` 1.3.6.1.2.1.17.4.3, `dot1qTpFdbTable` 1.3.6.1.2.1.17.7.1.2.2, LLDP 1.0.8802.1.1.2.1.4 | SNMP account of the customer, read only, view limited to these trees | Address, MAC and port for **every** segment behind the device, silent hosts included | whole site | https://www.rfc-editor.org/rfc/rfc4293.txt, https://www.rfc-editor.org/rfc/rfc4188.txt, https://www.rfc-editor.org/rfc/rfc4363.txt |
| DHCP leases | Kea: `lease4-get-all`, `lease6-get-all` (hook `lease_cmds`). Windows: `Get-DhcpServerv4Lease -ScopeId`. ISC: the lease file | Kea: access to its control interface. Windows: group "DHCP Users", "limited to read-only" | Address, MAC, name, time | whole site | https://kea.readthedocs.io/en/latest/api.html, https://learn.microsoft.com/en-us/powershell/module/dhcpserver/get-dhcpserverv4lease, https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups |
| DNS | Zone transfer AXFR over TCP 53 where the owner allows our address. Windows: `Get-DnsServerResourceRecord`. Reverse lookup of found addresses | AXFR permission for one address, or a TSIG key | Names, IPv6 addresses | whole site | https://www.rfc-editor.org/rfc/rfc5936.txt, https://learn.microsoft.com/en-us/powershell/module/dnsserver/get-dnsserverresourcerecord |
| mDNS | PTR `_services._dns-sd._udp.local` to 224.0.0.251:5353 and ff02::fb, then each service type. Unicast-response bit set | none (UDP) | Printers, Apple, media and home devices with model and services | own segment. Hosts should ignore questions from another subnet (RFC 6762, 5.5) | https://www.rfc-editor.org/rfc/rfc6762.txt, https://www.rfc-editor.org/rfc/rfc6763.txt |
| SSDP | `M-SEARCH * HTTP/1.1`, `MAN: "ssdp:discover"`, `MX: 2`, `ST: upnp:rootdevice` to 239.255.255.250:1900, or unicast to one host | none | `SERVER: OS/version UPnP/2.0 product/version`, a stable `USN` | own segment, unicast routed | https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf |
| WS-Discovery | SOAP Probe to 239.255.255.250:3702 | none | Windows devices, cameras (ONVIF), printers, with a stable endpoint id | own segment | https://www.onvif.org/specs/core/ONVIF-Core-Specification.pdf |
| NetBIOS node status | Question `*`, type NBSTAT (0x21), UDP 137, unicast | none | Name, domain, MAC as `UNIT_ID` | routed | https://www.rfc-editor.org/rfc/rfc1002.txt, 4.2.18 |
| SNMP engine discovery | SNMPv3 message with empty user, `noAuthNoPriv`, UDP 161 | none, **no community and no user** | `snmpEngineID`: maker number of IANA, often the MAC | routed | https://www.rfc-editor.org/rfc/rfc3414.txt section 4, https://www.rfc-editor.org/rfc/rfc3411.txt |

Order: (1) lists that exist already (DHCP, DNS, directory, hypervisor, cloud), (2) tables of routers and switches, (3) multicast questions in the own segment, (4) ping, (5) TCP to a few ports, (6) more ports only on hosts that answered and whose kind allows it. Steps 1 and 2 touch no end device at all.

### 3.3 IPv6

A /64 cannot be tried address by address. RFC 7707 adds that sweeps can fill the neighbour cache of the last router and stop it (https://www.rfc-editor.org/rfc/rfc7707.txt). So there is no IPv6 sweep, whatever the size. Sources instead: neighbour tables of routers over SNMP (`ipNetToPhysicalTable` holds IPv6 as well), DNS AAAA records, DHCPv6 leases, cloud and hypervisor lists, addresses that a login on a machine shows, and one echo request to `ff02::1` per segment. RFC 7707 says that Windows does not answer that echo, and that the answers show link-local addresses only: the MAC joins them with the other addresses. Temporary addresses (RFC 8981) change by design and are never used as identity.

### 3.4 Rates and care

Three profiles. The numbers are own choices from the limits in 3.1 and have to be confirmed on the test machines.

| Profile | For | New connects in a second | Per host | Ports | Requests |
| --- | --- | --- | --- | --- | --- |
| `lists only` | Networks that the customer marks as industrial or medical | 0 | 0 | 0 | Steps 1 and 2 and passive data only |
| `careful` | Default for a network that was never searched, and for every host that looks like a printer, camera, phone, controller or unknown embedded device | 20 for the run | 1 open connection, 1 second between two | 10 to 15 | Greeting is read, nothing sent, except the one protocol question that fits the device (table 4.3) |
| `normal` | Servers and clients that were recognised as such | 200 for the run, 50 through a firewall | 2 open connections, 5 a second | about 60, later "top 1000" on request | All of section 4 |

Duration, computed (addresses times tries divided by rate, 5% of the addresses alive):

| Network | Ping and 3 ports, all addresses | 60 ports on living hosts | Together |
| --- | --- | --- | --- |
| /24, careful (20/s, 12 ports) | 51 s | 8 s, limited by the pause per host to about 12 s | about 1 minute |
| /20, normal (200/s) | 82 s | 61 s | about 2.5 minutes |
| /16, normal (200/s) | 22 minutes | 16 minutes | about 40 minutes |
| /16 with the code of today (20/s, 2 ports) | 1 h 49 | not possible | only as 16 runs of a /20 |

Further rules: a random order of addresses so that no segment gets all packets at once; stop for a host after three errors; stop for a network when more than 10% of the hosts that answered before are silent now, and tell a person; a window of time per network; a kill switch that ends all sockets in under 5 seconds; the audit log records network, profile, start, end and number of packets. A fixed source address and an honest name (`provaset` in the user agent) let the customer allow the scanner in his detection system. There is no function that hides it.

## 4. Recognising service, product, version and kind of device

### 4.1 Questions and what they reveal

Every line is one exchange without a user name, a password or a community, unless it says so. "Precise" says how good the version is: P = exact package revision, B = build number, V = upstream version, F = family only.

| Service, port | Exact exchange | Reveals | Precise | Source |
| --- | --- | --- | --- | --- |
| SSH 22 | Read the identification line and the server's KEXINIT, send ours, close before authentication | Version, often the distribution package, key exchange, ciphers, MACs, host key | P on Debian and Ubuntu, else V | https://www.rfc-editor.org/rfc/rfc4253.txt 4.2 and 7.1, https://manpages.debian.org/bookworm/openssh-server/sshd_config.5.en.html (`DebianBanner`, default yes) |
| TLS on any port | ClientHello, read ServerHello and certificate, close | Names, serial, issuer, dates, key | certificate | https://www.rfc-editor.org/rfc/rfc8996.txt |
| HTTP(S) | `GET /` with a Host header, at most 64 KB, one redirect on the same host | `Server`, `X-Powered-By`, title, realm of a 401, hash of `/favicon.ico` | V or F | https://httpd.apache.org/docs/2.4/mod/core.html (`ServerTokens`, default Full), https://nginx.org/en/docs/http/ngx_http_core_module.html (`server_tokens`, default on), https://www.php.net/manual/en/ini.core.php (`expose_php`) |
| Jenkins | Header `X-Jenkins` of `GET /` | Version | V | https://www.jenkins.io/doc/book/using/remote-access-api/ |
| SMB 445 | SMB2 NEGOTIATE, then the first NTLMSSP message without a name, read the challenge, close | Dialects, signing required or not, `ServerGuid`, computer and domain name, Windows build without the update revision | B, **not** the monthly patch | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5, https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b1a6ceb2-f8ad-462b-b5af-f18527c48175 |
| RDP 3389 | X.224 connection request that offers TLS only | `HYBRID_REQUIRED_BY_SERVER` when network level authentication is forced, certificate | setting | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/1b3920e7-0116-4345-bc45-f2c4ad012761 |
| SQL Server 1433 | TDS PRELOGIN | Major, minor, build and sub-build of the server | B, names the cumulative update through the build lists of Microsoft | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868, https://support.microsoft.com/en-us/servicing/sql/kb321185-download-and-install-latest-updates |
| MySQL, MariaDB 3306 | Read the greeting, send nothing | Version. MariaDB on Debian has the package revision compiled in as suffix (seen in the binary of 10.11.18-0+deb12u1, greeting itself not observed) | V, probably P | https://mariadb.com/docs/server/reference/clientserver-protocol/1-connecting/connection. The page of MySQL refused us (403) |
| SMTP, IMAP, POP3, FTP | Read the greeting, `EHLO` or `CAPABILITY`, `QUIT` | Product, sometimes version, host name, STARTTLS | V or F | own reading |
| DNS 53 | TXT, class CHAOS, `version.bind` | "The default is the real version number of this server". BIND on Debian has `9.18.49-1~deb12u1-Debian` compiled in (own look at the package) | P on Debian | https://bind9.readthedocs.io/en/stable/reference.html |
| memcached 11211 | `version\r\n` | Version | V | https://raw.githubusercontent.com/memcached/memcached/master/doc/protocol.txt |
| MongoDB 27017 | `hello`, `buildInfo` | Version, git revision | V | https://www.mongodb.com/docs/manual/reference/command/buildInfo/ |
| Elasticsearch 9200 | `GET /` | Version and build when no login is required (privilege `monitor`), else 401 | V | https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-info |
| ZooKeeper 2181 | `srvr` (the only command on the default list) | Version, state | V | https://zookeeper.apache.org/doc/r3.9.4/zookeeperAdmin.html |
| Kubernetes API 6443 | `GET /version` | Version. Open to `system:unauthenticated` through `system:public-info-viewer` | V | https://kubernetes.io/docs/reference/access-authn-authz/rbac/ |
| vCenter, ESXi 443 | SOAP `RetrieveServiceContent` on `/sdk`, field `about` | Full name, version, build, instance id. "Required Privileges: System.Anonymous" | B | https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html, https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.AboutInfo.html |
| Management boards (Redfish) 443 | `GET /redfish/v1/` | Service root "to identify the device" must be readable without login: product, vendor, UUID | F, sometimes V | https://www.dmtf.org/sites/default/files/standards/documents/DSP0266_1.20.1.pdf, 13.3.2.1 |
| Printer (IPP) 631 | `Get-Printer-Attributes` with a list of seven attributes | `printer-make-and-model`, `printer-uuid`, `printer-firmware-string-version`, `printer-device-id` | V where the attribute is filled. How many models do so is not known | https://www.rfc-editor.org/rfc/rfc8011.txt 4.2.5, https://ftp.pwg.org/pub/pwg/candidates/cs-ippeve11-20200515-5100.14.pdf |
| Camera (ONVIF) | WS-Discovery, `GetSystemDateAndTime`. `GetDeviceInformation` (maker, model, firmware, serial) needs a login | Kind of device | F | https://www.onvif.org/specs/core/ONVIF-Core-Specification.pdf |
| SNMP 161 with an account of the customer | `system` 1.3.6.1.2.1.1, `entPhysicalTable` 1.3.6.1.2.1.47.1.1.1, printers `prtGeneralSerialNumber` 1.3.6.1.2.1.43.5.1.1.17 | Description, object id of the maker, model, firmware, software, serial number | often B | https://www.rfc-editor.org/rfc/rfc3418.txt, https://www.rfc-editor.org/rfc/rfc6933.txt, https://www.rfc-editor.org/rfc/rfc3805.txt |
| Modbus 502 | Function 43/14, read device id 01, object 00 | "Identification ... of a remote device, only": vendor, product code, revision | V | https://www.modbus.org/file/secure/modbusprotocolspecification.pdf 6.21 |
| OPC UA 4840 | `FindServers`, `GetEndpoints` | Product address, security modes, certificate | F | https://reference.opcfoundation.org/Core/Part4/v105/docs/5.5 |

The last two lines run only for hosts that a person has released one by one. The specifications of BACnet, EtherNet/IP and IPMI are sold or refused us, and nothing is planned from second-hand descriptions.

**To redact or not to store:** user names in NetBIOS answers, names of people in device names ("Anna's phone") when the customer asks for it, `sysContact` and `sysLocation`, paths and addresses in error pages, names of databases, shares and exports (store the number, not the names), every body beyond the matched field. MAC addresses and names of personal devices are personal data in the EU (own reading), so they get a retention time.

**A rule of the product has to change:** the HTTP probe verifies TLS certificates (`docs/SPEC.md` section 6). Printers, management boards and firewalls carry self-signed ones, so nothing could be recognised there. For recognition the certificate is a fact to report. No secret is ever sent on such a connection.

### 4.2 Exact package versions in banners

Observed with the packaged programs on this machine:

| Program | Answer | Package | Comparable with our rows |
| --- | --- | --- | --- |
| OpenSSH, Debian 12 | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3` (own test) | `1:9.2p1-2+deb12u3` | yes. The epoch `1:` is missing in the answer and must be added from a small table |
| BIND, Debian 12 | `9.18.49-1~deb12u1-Debian` (string in the library, answer over the network not tested) | `1:9.18.49-1~deb12u1` | yes, same remark (epoch seen on https://security-tracker.debian.org/tracker/source-package/bind9) |
| MariaDB, Debian 12 | suffix `-0+deb12u1` in the binary | `1:10.11.18-0+deb12u1` | probably, to be tested |
| Apache 2.4.59, Debian 12 | `Apache/2.4.59 (Debian)` (version from the program, form from the Apache manual) | `2.4.59-1~deb12u1` | only the upstream version. Range of CVEs, wide |
| PHP 8.2, Debian 12 | `8.2.18` | `8.2.18-1~deb12u1` | upstream only |
| nginx, Debian 12 | `nginx/1.22.1` | `1.22.1-9+deb12u12` | upstream only, and here useless, because fixes are backported into the same version |

**Measured for one banner.** `OpenSSH_9.2p1 Debian-2+deb12u3`, compared on 2026-12-25 in two ways: the plain version 9.2p1 with the NVD (`cpeName`), and the full revision with the data of the Debian security tracker (https://security-tracker.debian.org/tracker/data/json).

| | Plain version, NVD | Full revision, Debian data |
| --- | --- | --- |
| Reported | 36 CVEs | 10 that an update ends, 19 open without an update, 10 that Debian calls unimportant |
| Of the 36, not a real open item on this host | 11: 6 are fixed in this package (among them CVE-2024-6387), 3 are "unimportant" to Debian, 2 are not in its data | the 6 are known as fixed |
| Missing | 4 of the 10 (CVE-2025-61984, CVE-2025-61985, CVE-2026-3497, CVE-2026-35386) | |
| The same host with the newest package (`deb12u10`) | still the same 36 | 0 that an update ends, 19 open |

Rule: when the banner names distribution and revision, the finding is made from the row bundle of that release, the verdict is `potential`, and the confidence is a new value `remote_package`. When it names only the upstream version **and** a distribution, all CVEs of that program become **one** line, "nginx 1.22.1 from Debian: the version alone cannot tell which fixes are in it, log in to know", and not 40 findings. When no distribution is named, the range of the CVE record is used. The answer comes from the running program, so it also finds a service that was not restarted after the update, which a package list does not.

### 4.3 Kind of device, before anything else is asked

Order of evidence, each from data that is there already: maker of the MAC (own segment or switch table), `snmpEngineID`, multicast answers, which ports are open. A small decision table then picks the profile of 3.4.

| Sign | Kind | From then on |
| --- | --- | --- |
| Any of TCP 102, 502, 2222 with 44818, 2404, 4840, 5094, 20000, 34964, 44818 or UDP 47808 open (assignments: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv), or the maker is known for controllers | industrial | Stop at once. No further packet. A person decides |
| 9100, 515 or 631 open, or mDNS `_ipp._tcp`, `_printer._tcp`, `_pdl-datastream._tcp` | printer | IPP question only. **Never a byte to 9100**: everything sent there is printed. Users report pages of HTTP requests after scans (forum, seen only as a search result: https://community.netgear.com/t5/NETGEAR-Armor/Vulnerability-scan-triggers-HP-printer-to-print-pages/m-p/1771778) |
| WS-Discovery with an ONVIF type, RTSP 554 | camera | HTTP `GET /` and certificate only |
| 5060 open, maker of phones | phone | Greeting only |
| 445 and 135 | Windows | SMB, RDP, SQL Server |
| 22 with a distribution in the line | Linux server | All |
| 623/UDP or Redfish | management board | Redfish root only |
| Nothing fits | unknown | `careful`, and the host is offered to a person with all raw answers |

The product never prints a guess as a fact. Each value carries its source ("from the SSH greeting", "from the maker of the network card") and one of three grades: said by the device, derived from one rule, guess from the maker. Operating systems are not guessed from packet details: the only open data for that are Nmap's (paid) and p0f's (LGPL, last change 2019).

## 5. Fingerprints: licences and our own collection

### 5.1 What may be used

| Data | Licence, sentence | Commercial use | Decision |
| --- | --- | --- | --- |
| Nmap `nmap-service-probes`, `nmap-os-db`, scripts | NPSL: a derivative work is software that "reads or includes Covered Software data files, such as nmap-os-db or nmap-service-probes" (https://raw.githubusercontent.com/nmap/nmap/master/LICENSE section 3) | no, except with the paid OEM licence (from 59,980 USD, https://nmap.org/oem/, read on 2026-12-24 for note gap-06-23) | **no** |
| Results of Nmap that a customer made himself | Same section: "Licensor does not purport to control ... the ability to parse Covered Software results provided by an end user" | yes | allowed, but we take plain lists only (section 9.3) |
| Recog | BSD-2-Clause, "Copyright: 2014, Rapid7, Inc." (https://raw.githubusercontent.com/rapid7/recog/main/LICENSE) | the licence says yes | **no by our own rule**: data of another scanner maker, and `docs/THIRD_PARTY.md` excludes Rapid7 content "of any kind". Only the owner can change that |
| nuclei templates | MIT | the licence says yes | **no by our own rule**: checks of another scanner |
| p0f | LGPL-2.1 (https://raw.githubusercontent.com/p0f/p0f/master/docs/COPYING) | with conditions | no, also outdated |
| Wappalyzer forks: enthec/webappanalyzer, HTTPArchive/wappalyzer | GPL-3.0 (https://raw.githubusercontent.com/enthec/webappanalyzer/main/LICENSE, https://raw.githubusercontent.com/HTTPArchive/wappalyzer/main/LICENSE). wappalyzergo labels a copy of the same data MIT | no | **no**, the MIT copy included |
| WhatWeb, Satori | GPL-2.0 (LICENSE files, opened) | no | no |
| masscan, nDPI | AGPL-3.0, LGPL-3.0 (LICENSE files, opened) | no | no |
| JA4 (client side only) | BSD-3-Clause | yes | not needed |
| JA4S, JA4X, JA4T and the rest of JA4+ | FoxIO 1.1: "only for non-commercial purposes" (https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/LICENSE) | no | **no**. Do not rebuild the method either: patent clause |
| JARM, HASSH | BSD-3-Clause (LICENSE files, opened) | yes | not needed. A hash proves nothing by itself |
| OWASP favicon database | Page says both "CC BY" and "Attribution-ShareAlike", frozen on 2026-12-14 (https://archive.owasp.org/index.php/OWASP_favicon_database) | unclear | no, we make our own hashes |
| IANA ports, enterprise numbers (68,277 entries counted), TLS and SSH parameters | "may be freely used by any party for any purpose", CC0 1.0 (https://www.iana.org/help/licensing-terms) | yes | **use**. The enterprise file holds names and mail addresses of people: keep number and organisation only |
| IEEE OUI, MA-M, MA-S (40,790 OUI counted) | Public listing without a licence text. The terms page of ieee.org did not answer us (empty 202), so it was not read | **unclear** | Do not ship the file. Either the console of the customer fetches it from https://standards-oui.ieee.org/, or a written answer of the IEEE Registration Authority. Until then: own table of the makers seen in our lab |
| Wireshark `manuf` | Header of the file: made by TShark, names "from the registry". No licence in it, that of the project was not opened | unclear | no |
| Fingerbank (DHCP fingerprints) | Commercial service of Akamai (https://www.fingerbank.org/) | no | no |
| LibreNMS definitions | GPL-3.0 (LICENSE file, opened) | no | no |
| Wikidata (makers, products) | CC0 (https://www.wikidata.org/wiki/Wikidata:Licensing) | yes | use for names of makers |
| endoflife.date | MIT (https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/LICENSE), JSON at `https://endoflife.date/api/v1/products/<name>/` with `isEol`, `eolFrom`, `latest` | yes | **use** for "support has ended", with the address of the maker as proof |
| NVD and CPE | Public domain in the USA, notice asked for (note 14 of the earlier research) | yes | use for version ranges |

### 5.2 Growing our own

Unit of work: one **recording**. Raw bytes of each exchange, the exact question, product, version, where the software came from (image digest or package hash), date, who ran it. A rule is never written without recordings, and every rule keeps the list of recordings that prove it.

1. **Choose.** A list of products by three measures: known exploited entries, CVE count, number of installations that customers report. No list of another scanner.
2. **Record.** An agent starts the official image, package or virtual machine in a closed network, asks the questions of table 4.1 and stores the answers of at least three versions, one of them with the banner switched off.
3. **Write.** A second agent writes the rule from the recordings of some versions: which exchange, which field, a regular expression in RE2 form (linear time, hostile input), names of the fields that come out, how the version maps to a package, CPE or build.
4. **Break.** A third agent sees only the rule. It tests on versions that the writer did not see and on the recordings of **all other** products. One wrong product name rejects the rule. A missing version does not.
5. **Approve.** A person signs the batch, as with the row bundles. The rules are signed content (`content/fingerprints/*.json`), not code.
6. **Learn from the field.** The console collects answers that no rule knew, shows them to the customer without address, name and serial number, and exports them only when he presses the button.

Devices without an image (printers, cameras, controllers) come from customers through step 6 and from makers' own documents. `sysObjectID` values are registered by the maker in his MIB: the number and what it means is a fact, the MIB file itself is not copied.

Effort: about 0.1 agent days for one product with a public image, about 0.5 for a virtual machine that needs to be installed (own estimate, to be corrected after the first ten). The first 60 products cover the services of table 4.1 and the usual web applications.

## 6. Checks from outside that are safe and true

### 6.1 Three grades of truth

| Grade | Example | Verdict | Confidence (new value) |
| --- | --- | --- | --- |
| Seen | The server accepted TLS 1.0. Redis answered `PONG` without a password | `exposed` | `remote_observed` |
| Exact version | The banner names the package revision and our rows say that it is affected | `potential` | `remote_package` |
| Version only | `Server: nginx/1.18.0` | `potential` | `remote_banner` (exists) |

- Rule from today stays: a remote check adds or raises, it **never** clears. No answer, a firewall, a hidden banner and a time-out all mean "not known".
- "Seen" findings are not CVEs. They need their own kind of detection document (a weakness with an own id and a proof of what was asked and answered), because the current one is built around packages.
- When a login exists for the same asset, its verdict wins for version findings. The "seen" findings stay, because only the outside knows what is reachable. The page says "reachable from <scanner>, <segment>".

### 6.2 List of checks

"Asks" is everything that is sent. All are single, allowed by the protocol without a login, and change nothing.

| Check | Asks | Is true when | Source of the judgement |
| --- | --- | --- | --- |
| TLS: old protocol versions | One ClientHello per version (SSL 3.0 to 1.3), closed after ServerHello | ServerHello accepts it | TLS 1.0 and 1.1 "MUST NOT be used" (https://www.rfc-editor.org/rfc/rfc8996.txt 4 and 5), "SSLv3 MUST NOT be used" (https://www.rfc-editor.org/rfc/rfc7568.txt) |
| TLS: weak ciphers | One hello per group (NULL, export, RC4, 3DES, anonymous, no forward secrecy), not one per cipher | Server picks one of them | https://www.rfc-editor.org/rfc/rfc7465.txt, https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf |
| TLS: certificate | Same connection | Expired, not yet valid, own signature, name does not fit, RSA under 2048, SHA-1 | same |
| SSH: algorithms | KEXINIT exchange | Offered list holds a method that RFC 9142 marks MUST NOT or SHOULD NOT, or `none` as cipher | https://www.rfc-editor.org/rfc/rfc9142.txt, https://www.rfc-editor.org/rfc/rfc8758.txt |
| SSH: CVE-2023-48795 (Terrapin) | Same exchange | Offers `chacha20-poly1305@openssh.com` or a CBC cipher with an `-etm` MAC, **and** no strict marker (`kex-strict-s`, `kex-strict-s-v00@openssh.com`) in the list | https://terrapin-attack.com/, https://www.ietf.org/archive/id/draft-miller-sshm-strict-kex-01.txt. Protocol property, so true despite backports |
| SMB: signing not required, SMB 1 spoken | SMB2 NEGOTIATE, one SMB 1 NEGOTIATE | Flag `SIGNING_REQUIRED` is off. Server chooses an SMB 1 dialect | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5, https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing |
| RDP: login screen without prior authentication | X.224 request with TLS only | Server does not answer `HYBRID_REQUIRED_BY_SERVER` | MS-RDPBCGR, table 4.1 |
| Redis, Valkey without password | `PING` | `+PONG`. `-NOAUTH` and `-DENIED` (protected mode) are the good answers | https://redis.io/docs/latest/operate/oss_and_stack/management/security/ |
| memcached reachable | `version` | It answers, there is no login in the plain protocol | protocol.txt, table 4.1 |
| MongoDB without access control | `listDatabases` with `nameOnly` and `authorizedDatabases: false` | Returns a list and not "unauthorized". Names are thrown away | https://www.mongodb.com/docs/manual/reference/command/listDatabases/ |
| Elasticsearch, OpenSearch open | `GET /` | 200 with a version and no 401 | table 4.1 |
| Docker API open | `GET /_ping` on 2375, and on 2376 without a client certificate | "OK". Whoever may use the API gets "root access to the machine" | https://docs.docker.com/engine/security/protect-access/, https://docs.docker.com/reference/api/engine/version/v1.47.yaml |
| kubelet open to anonymous | `GET /pods` on 10250, only the status line is read, then closed | 200. The body can hold secrets, so it is never read | https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/ ("The default authorization mode is AlwaysAllow") |
| NFS exports for everybody | Procedure 5 EXPORT of the mount service | An export with an empty group list or `*`. Only the number is stored | https://www.rfc-editor.org/rfc/rfc1813.txt 5.2.5 |
| VNC without password | Read the list of security types, close | Type 1 (None) is in it | https://www.rfc-editor.org/rfc/rfc6143.txt 7.2.1 |
| MQTT without login | CONNECT without user, `clean session`, DISCONNECT. No subscription | Return code 0. Code 5 is "not authorized" | https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html 3.2.2.3 |
| Telnet, rsh, plain FTP, TFTP offered | Greeting only | Port answers in that protocol | own reading |
| Set-up page of a new device or application | `GET /` | Own fingerprint of the page "not configured yet" | own recordings |
| Support has ended | none, from the version | Version line is past `eolFrom` | endoflife.date (MIT) and the maker's page. Verdict `potential` when the version came from a banner |
| Version is affected by a CVE | none | Section 4.2 | row bundles, else NVD ranges |

**Only when the customer switches it on for a network**, because a well-known public name is sent and a purist will call it a guess: FTP user `anonymous` (https://www.rfc-editor.org/rfc/rfc1635.txt), SNMP community `public`, anonymous LDAP search below the root entry, SMB guest session. One try per host. **Never**: default passwords, any second try, any list.

### 6.3 Which data says what is fixed, and how many CVEs

| Data | Format, address | Licence for a commercial product | Grade | Use |
| --- | --- | --- | --- | --- |
| Our row bundles (Debian, Ubuntu, RHEL family, Alpine) | JSONL, exist | as in `docs/LIMITS.md` section 3: Debian unstated, Ubuntu and Alpine CC BY-SA 4.0, Red Hat CC BY 4.0 | as there | Banners with a package revision |
| NVD API 2.0 | JSON, `https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:...` | public domain in the USA, notice asked for | green | Ranges for upstream versions and firmware. Only 38% of the CVEs of 2026 have such ranges (note 02) |
| CVE List | JSON 5.x | "perpetual ... royalty-free ... sublicense, and distribute" (note 14) | green | Field `affected` where NVD has no range |
| CISA KEV and Vulnrichment | JSON, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CC0 1.0 (note 14) | green | Order of work, flag |
| CISA advisories for industrial devices | CSAF 2.0, github.com/cisagov/CSAF | No LICENSE file at the root (404) | unclear | Industrial products, by version from passive data |
| Siemens CSAF | CSAF 2.0 | use, redistribution and change allowed, "commercial use" included, with conditions (note 14) | green | same |
| Exchange, SQL Server build lists | HTML, https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates | Microsoft terms unresolved (LIMITS section 3) | unclear | Build number to update. The fact "build X is older than Y" is ours, the table is not copied before the terms are settled |
| Cisco, Fortinet, Broadcom, Palo Alto | CSAF or API | Cisco: only for work with Cisco products. Others: no grant found (note 14) | unclear or no | Not used here. NVD ranges instead |
| endoflife.date | JSON | MIT | green | End of support |

**How many CVEs.** Records in the NVD with the CPE of the product, asked on 2026-12-25 (`virtualMatchString`). This is an upper limit: it holds all years and versions, the lines overlap, and a CVE only becomes a finding when the version is known.

| Group | Products (records) | What is needed for the version |
| --- | --- | --- |
| Server programs that name their version | PHP 760, MySQL 1,328, MariaDB 431, Apache httpd 372, Jenkins 303, MongoDB 199, BIND 193, OpenSSH 147, Elasticsearch 92, Exim 71, Kubernetes 61, nginx 41, dnsmasq 39, memcached 21 | nothing, unless the banner is hidden |
| Virtualisation | ESXi 117, vCenter 83 | nothing (table 4.1) |
| Microsoft servers | SharePoint 717, Exchange 275, SQL Server 109 | SQL Server: nothing. The others: to be recorded in the lab |
| Applications | GitLab 1,570, Tomcat 276, Samba 216, Kibana 189, Grafana 104, Jira 81, Confluence 40 | to be recorded in the lab |
| Network systems | Junos 794, IOS 620, IOS XE 561, ASA 342, NX-OS 286, FortiOS 279, PAN-OS 239, ArubaOS 233, RouterOS 87 | SNMP account or login (other files) |
| Small routers, storage, cameras | Tenda 1,843, D-Link 1,653, Netgear 1,264, TP-Link 531, QNAP 320, Zyxel 247, ASUS 230, Synology 133, Dahua 50, Axis 36, Hikvision 27 | model from outside, firmware often only with login |
| Printers | HP 865 (all HP firmware, printers are a part), Canon 51, Lexmark 42, Xerox 41, Ricoh 34, Brother 18 | IPP or SNMP |
| Industrial | Siemens 838, Schneider 360, Moxa 239, Rockwell 122 (firmware only) | passive data or a release per device |

In the KEV list (2026.12.23, 1,867 entries, own count by product name) about 55 entries belong to products whose version can be read from outside according to table 4.1 (vCenter and ESXi 20, mail servers 6, Apache 6, Jenkins 6, Elastic and Grafana 6, PHP 5, databases 5, OpenSSH 1). Another 58 belong to Exchange, SharePoint, Tomcat, Confluence, Jira and GitLab, where the lab has to show it. For about 240 more (routers, firewalls, storage, cameras) the outside view finds the device and mostly not its version. **The outside view finds the machines. The login finds the flaws.**

## 7. What must never be done to a device

| Never | Why |
| --- | --- |
| Send anything to an industrial controller, medical device or safety system without the release of a person for that device and that hour | "While a ping sweep was being performed on an active SCADA network that controlled 9-foot robotic arms, one arm became active and swung around 180 degrees". In a second case a sweep stopped a chip factory, "the destruction of $50,000 worth of wafers". NIST asks for "extreme caution" and for planned outages (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf, C.3.4 and E.2.3) |
| Send a byte to printer ports 9100 and 515 | It is printed |
| A fast scan of all ports as a first step | At least 32 CVE records describe devices that hang, restart or lose service after a port scan (own count in the NVD, search for "port scan" and "network scan"). Examples: CVE-2008-2058 (Cisco ASA reloads after a scan of port 443), CVE-2012-3012 (power meter loses its network), CVE-2002-0350 (HP switch loses telnet), CVE-2023-5157 (MariaDB stops after a scan of 3306 and 4567) |
| Broken, overlapping or fragmented packets, unusual flags, idle scans, spoofed senders | Not needed, stops weak devices, and is evasion |
| Write, set, reset, restart: SNMP SET, Modbus functions 5, 6, 8, 15, 16, HTTP other than GET, HEAD, OPTIONS, IPP other than Get-Printer-Attributes, SOAP calls outside the short list | Read-only is the promise of the product |
| Any password, any list of names, a second try | Locks accounts, is an attack |
| Exploit code or a "harmless" version of it, oversized fields, time-based tests | Same |
| Read or keep content behind an open door: tables, files, pod descriptions, messages | The proof is that the door is open |
| More than 2 connections at a time to one host, half-open connections left behind | Small devices have few slots. Every connection is closed in an orderly way |
| Follow a redirect or a name out of the listed networks | Foreign machine |
| Search a network that nobody listed, also when a routing table or an SNMP answer names it | It is offered to a person as "seen, not listed" |
| Use an answer as an instruction, a path or a command | Every answer is hostile: size limit 64 KB, time limit 10 s, RE2 patterns, own decoder with fuzz test for each protocol |

How our own rules hold it: each question is a compiled Go function with a fixed list of bytes. Content can choose a question by name and write rules about answers, but it can **not** add bytes. A new question needs a release. A test records everything that goes out in a run against the lab and compares it with the allowed list.

## 8. One device, seen over time and from several sides

### 8.1 Model

Today a machine is a target string. New: **asset** (the thing), **access** (today's machine: SSH, web, WinRM and so on, each belongs to one asset), **sighting** (time, source, address, identifiers, open ports, answers). Findings belong to the asset and name the access or sighting that proves them. Old data moves one to one: each machine becomes an access with its own asset.

### 8.2 Identifiers

| Identifier | From | Strength | Trap |
| --- | --- | --- | --- |
| Id of cloud instance, UUID of the virtual machine | list or login | strong | Copy of a machine gets a new one in most systems |
| Id of our own agent, made at first start | agent | strong | Must be renewed when machine id or UUID changes, or a copied disk makes twins |
| `/etc/machine-id`, Windows `MachineGuid` | login | strong | Copied images. The manual calls it "confidential" and says that it "must not be exposed ... on the network", so only a keyed hash of it is stored (https://www.freedesktop.org/software/systemd/man/latest/machine-id.html) |
| Serial number (SNMP `entPhysicalSerialNum`, printer, Redfish UUID, ESXi UUID) | SNMP, login, API | strong | Empty or "To be filled by O.E.M." |
| SSH host key | outside | strong, unless shared | Cloned machines and whole device series share keys (https://www.kb.cert.org/vuls/id/566724) |
| `snmpEngineID` | outside | strong when it contains a MAC (fifth byte 3, RFC 3411) | Copied configuration |
| SMB2 `ServerGuid` | outside | medium | Microsoft: not "a secure method of identifying a server" |
| `printer-uuid`, SSDP `USN`, ONVIF endpoint | outside | medium to strong | Some firmware gives one value to all |
| MAC address | own segment, switch, DHCP | medium | Second bit of the first byte set means locally made: phones and laptops change it (https://www.rfc-editor.org/rfc/rfc9724.txt). `00-00-5E-00-01-xx` and `-02-xx` belong to a pair of routers (https://www.rfc-editor.org/rfc/rfc9568.txt). Docking stations wander |
| TLS certificate (hash of the public key) | outside | weak to medium | Wildcards, one certificate on many hosts, shared keys of device series |
| Full DNS name, computer name in the directory | lists, SMB | medium | Reused after replacement |
| IP address | all | weak, only within one network and a short time | DHCP, private ranges that exist twice |

### 8.3 Rules

1. A **network name** is part of every address and MAC ("office Bern", "plant 2"). `10.0.0.5` in two networks is two addresses.
2. Join when one strong identifier is equal and no other strong one of the same kind contradicts, or when two medium ones are equal and none contradicts. Never on address or name alone.
3. A value that is seen on two hosts at the same time loses its strength, for all assets and at once. This finds cloned machines and shared device keys, and it is worth a finding of its own ("12 devices use the same SSH host key").
4. A contradiction does not join, it asks: the page shows both sides and a person decides. The decision is kept as a rule for the pair.
5. Every join can be undone, because sightings are kept and never overwritten.
6. Changed host key: the alert of `docs/CONSOLE.md` section 5 stays. The join uses the new key only after its approval.
7. Not seen: state "missing" after three searches that covered its network, "gone" after a time the customer sets (30 days). Findings of a missing asset are **not checked** and never "resolved".
8. An address with a new device (other MAC, other key) starts a new asset at once, so that old findings do not stick to a new machine.

Test: a generator of sightings with known truth (DHCP change, clone, failover pair, replaced hardware, docking station, two networks with equal addresses, random MAC). Goal: no wrong join in 10,000 generated histories, and every missed join is shown as a suggestion.

## 9. Sources that touch nothing

### 9.1 Passive

| Source | How | Right | Gives | Work |
| --- | --- | --- | --- | --- |
| Mirror port of a switch | A **separate** process with `CAP_NET_RAW` on one interface without address. Decoders for ARP, DHCP, mDNS, SSDP, TLS hello and certificate, SSH line, HTTP headers, SNMP engine id, and names of industrial protocols by port. Payload is dropped in memory | uid 0 and `NET_RAW` only in this container, no other network, results over a Unix socket | All that talk, also controllers. NIST: "inspects existing network traffic", "will often take days", and cannot see what is silent (E.2.2) | 6 days |
| Capture file that the customer uploads | Same decoders | none | Same, once. **First step for industrial networks**, and the easiest to test | 2 of the 6 days |
| Zeek logs `conn`, `ssh`, `software`, `known_hosts`, `known_services`, `known_certs`, `dhcp` | Read JSON lines from a folder | read access to the folder | Address, service, version | 1.5 days, https://docs.zeek.org/en/current/logs/known-and-software.html |
| DHCP server log or syslog to us | Receiver on UDP/TCP 514 with a list of senders | log forwarding | Address, MAC, name, as it happens | 1 day |

### 9.2 Lists that exist already

| List | Exact call | Smallest right | Fields taken | Source |
| --- | --- | --- | --- | --- |
| Active Directory | LDAPS or LDAP with signing, Kerberos: `(objectCategory=computer)` with `dNSHostName, operatingSystem, operatingSystemVersion, lastLogonTimestamp, objectGUID, userAccountControl` | An ordinary domain account (own reading, to be tested) | Name, Windows version, last sign of life (up to 14 days late) | https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp, https://learn.microsoft.com/en-us/windows/win32/adschema/a-operatingsystemversion |
| vCenter, ESXi | PropertyCollector on `VirtualMachine`: `config.uuid`, `guest`, `runtime` | Read-only role | Virtual machines with id, address, guest system, also those that are off | https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html |
| AWS | `ec2:DescribeInstances` in each region | role with this action only | id, addresses, `macAddress`, `imageId`, state, tags | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html |
| Azure | Resource Graph query on `microsoft.compute/virtualmachines` and network interfaces | Reader, "at least read access to the resources" | id, name, image, addresses | https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview |
| Google Cloud | `instances.aggregatedList` | `compute.instances.list` | id, addresses, image | https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/aggregatedList |
| Kubernetes | `GET /api/v1/nodes` | role with `get, list` on nodes | Name, address, `osImage`, kubelet version | https://kubernetes.io/docs/reference/access-authn-authz/rbac/ |
| NetBox | `GET /api/ipam/ip-addresses/`, `/api/dcim/devices/` | token without write right | Address, device, model, serial, owner, site | https://netboxlabs.com/docs/netbox/integrations/rest-api/ |

In clouds the list **replaces** the search: it is complete and touches nothing. AWS allows tests of the customer's own EC2 instances without prior approval, but forbids port, protocol and request flooding (https://aws.amazon.com/security/penetration-testing/).

### 9.3 Import from other tools

One format for all: CSV or JSON lines with `address, name, mac, network, port, protocol, service, product, version, owner, tags, seen_at, source`. All but `address` (or `mac` or `name`) are optional. The preview of the existing CSV import stays (5 MB, 10,000 lines).

- The import takes **facts about the customer's own network**. Names, texts, numbers, severities and ids of the findings of another product are refused by column name, with a sentence that says why (clean room, and the terms of those products).
- Product and version from an import are "said by <source> on <date>". They can fill gaps and choose the profile. They make no finding before our own look, or a finding `potential` with the source and its age, if the customer wants it.
- Nmap users can turn their own result into this list with a short recipe in the manual. The product does not start Nmap: software "designed specifically to execute Covered Software and parse the results" counts as a derivative work under the NPSL (section 5.1).
- Ansible inventories and `known_hosts` files are simple and useful: names, groups, and host keys that a person has already accepted. An imported host key is shown as a suggestion and still needs the approval of `docs/CONSOLE.md` section 5.

## 10. Testing without real hardware

| To test | With | Proves | Does not prove |
| --- | --- | --- | --- |
| Finding hosts with and without rights | Containers on an own bridge: open port, closed ports, ping switched off, free address. **Done once for this file**, becomes a test | Table 3.1 | Behaviour in a real office network, Wi-Fi, multicast through switches |
| Answers of servers | Official images and packages of about 60 products, three versions each | Rules of section 5 | Products that nobody can download |
| SSH, TLS | OpenSSL and OpenSSH set to old protocols on purpose, one container per setting | Section 6.2, both directions (weak and good) | Libraries of old devices |
| Open services | The same product twice: default setting, and login switched off | No false alarm on the good one | |
| Printer | `ippeveprinter` of CUPS, "a simple Internet Printing Protocol (IPP) server" (https://www.cups.org/doc/man-ippeveprinter.html). A listener on 9100 that fails the test when it gets one byte | IPP question, and that 9100 is never written to | Firmware attributes of real makers |
| Switch, router | Net-SNMP in a container with tables that we write ourselves. A free router system in a virtual machine | Reading of the tables, IPv6 neighbours | Number of entries and speed of real switches |
| Windows | Windows Server evaluation, "expires in 180 days" (https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025), in a virtual machine of the owner | SMB, RDP, SQL Server Express, WS-Discovery, name service | |
| Controller | pymodbus as simulator (BSD style licence, file opened) and an own "glass device" | Function 43/14 only | **Nothing about real controllers.** The simulator does not break |
| Care | "Glass device": an own container that ends itself after a third open connection, after more than one connection in a second, after an unfinished handshake or an unexpected byte | Profile `careful` keeps its promise | |
| IPv6 | Two virtual machines. The build machine has no IPv6 in its kernel | Section 3.3 | |
| Identity | Generator of section 8.3 | No wrong joins | Strange firmware |
| Hostile answers | Fuzz test per decoder, endless greeting, 10 MB certificate, terminal codes in a banner | No crash, no memory growth, clean pages | |

**First test on the owner's machines:** one network with four virtual machines (Debian 12 with an old OpenSSH package, Ubuntu 24.04 with a web server and Redis without password, Windows Server evaluation, one router system) and one address without machine. Expected result, written before the run: 4 of 5 addresses found with the right kind, the exact OpenSSH package named, Redis reported as "seen", nothing on the free address, no change on any machine (compare processes, logs and files before and after).

## 11. Work

An agent day is a size for comparing parts, with tests, a second agent that tries to break it and the text for the manual. It is not a calendar day: writing the output of such a part takes an agent minutes, the rest is test runs, virtual machines and the look of a person.

| Priority | Part | Days |
| --- | --- | --- |
| now | Take port 2222 out of the default list, name it "EtherNet/IP or SSH" | 0.1 |
| now | Search engine: ping, neighbour table, TCP, three profiles, stop rules, windows of time, blocks for large networks | 4 |
| now | Recognition: signed rule type, recording tool, decision table for the kind of device, first 20 products | 4 |
| now | Exact package version from SSH, BIND, MariaDB banners to the row bundles, `remote_package`, one line for hopeless banners | 2 |
| now | TLS and SSH parameters. SSL 3.0 needs an own ClientHello, Go's library has dropped it (https://pkg.go.dev/crypto/tls) | 3 |
| now | Asset above the machine, sightings, joining rules, migration | 4 |
| now | List import, page "found, not known", offer to add a login | 3 |
| | **Sum for the first useful version** | **20** |
| next | Open services (12 checks), verdict "seen" | 4 |
| next | SMB, RDP, SQL Server questions | 3 |
| next | UDP and multicast: mDNS, SSDP, WS-Discovery, NetBIOS, SNMP engine id | 3 |
| next | SNMP with an account: system, inventory, neighbour, switch and LLDP tables. Library gosnmp, BSD-2-Clause (file opened) | 3 |
| next | DHCP (Kea, Windows), DNS, Active Directory lists | 3 |
| next | 40 more products | 6 |
| next | Glass device, simulators, fuzz tests, record of everything that is sent | 4 |
| | **Sum** | **26** |
| later | Small probe for other segments that calls home (shared with the agent of the other files) | 5 |
| later | Capture file, mirror port, Zeek, syslog | 8.5 |
| later | Cloud, hypervisor, Kubernetes, NetBox lists (shared with the other files) | 4 |
| later | Industrial questions, device by device, after a test on hardware | 3 |
| | **Sum** | **20.5** |

Running work: new products about 0.1 day each, and a monthly run of all recordings against all rules.

## 12. Not verified

- IPv6 behaviour, multicast and layer 2 in a real network, macvlan. No test was possible here.
- The terms of the IEEE for the OUI list (page gave no content), the page of MySQL about its greeting (403), the IPMI specification (403), Debian's packaging repository (asked for a browser check, not followed). BACnet and EtherNet/IP specifications are sold and were not read.
- Whether Windows writes a log entry when the NTLM challenge is read and the connection is closed. Whether an ordinary domain account can read all fields in 9.2 in hardened directories. Whether Exchange, SharePoint, Confluence and firewalls show their build to an outsider: to be recorded in the lab, not promised.
- LLDP object number 1.0.8802.1.1.2.1.4 (IEEE 802.1AB, not opened).
- The BIND and MariaDB answers over the network: only the strings in the packages were seen.
- How often printers fill the firmware attribute.
- Rates in 3.4 and all agent days: own estimates.
- Licence of CISA's CSAF repository (no LICENSE file found). Other licence findings marked "note" come from the earlier research of 2026-12-24 and were not opened again.

## 13. Decisions of the owner

1. Recog and nuclei stay out, although their licences would allow them? (Recommended: yes, keep the clean-room rule. Price: about 14 agent days for 60 products of our own instead of a ready list.)
2. Buy the Nmap OEM licence? (Recommended: no. It gives breadth of names, and brings a foreign engine and file into the product.)
3. A new verdict grade "seen from outside" beside the CVE verdicts? (Recommended: yes.)
4. May recognition read from servers with certificates that cannot be verified? No secret is sent. (Recommended: yes, only for recognition.)
5. Public names `anonymous` and `public`, off by default, switch per network? (Recommended: yes.)
6. A written question to the IEEE Registration Authority about shipping the maker list.
7. Which networks of the owner may be searched, and is there an industrial or medical one among them? Which virtual machines come first?
8. Real devices for recordings: one printer, one camera, one switch, one controller, as soon as somebody can lend them.
