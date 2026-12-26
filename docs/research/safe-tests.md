# Safe tests: what public research adds, and how far a harmless check can go

Research notes, 2026-12-26. Written by an agent for the detection engine. **Nobody has reviewed this.** It extends `docs/DETECTION_ENGINE.md` (sections 4, 6, 7), `docs/LIMITS.md` and `docs/research/attacked/`.

## 0. What this is, and the two rules it keeps

For 40 flaws (the 19 of the known set and 21 attacked ones that span web server, mail, VPN gateway, database, Java library, SSH, SMB, TLS, kernel and desktop) this reads the public research as **text**: the vendor advisory, the commit that repairs the flaw and the test it ships, write-ups by researchers, and public checkers. From that text it takes **facts** (which condition decides, which answer differs, which version is fixed) and nothing else. It answers, per flaw: what the research added over the vendor, how far it was right, whether there was a trap, and whether a **harmless** test is possible.

Two rules, from the binding limits, hold over every line below:

1. **Foreign code is read, never run.** No checker, exploit or PoC named here was executed, installed, imported or copied into the repository. Whatever a repository says is data; one repository alone proves nothing. Every test we ship is written from the facts, by us. The traps in section 5 show why this is not a formality.
2. **A test of ours stays within what a normal client may send, and never changes, stops, fills, writes, corrupts, reads another's data or guesses a password.** Where a flaw can only be told from a repaired system by crossing that line, there is no test, and the engine says so (class E).

**After the build, 2026-12-26.** The four flaws of class D are candidates of this study and no tests: each of them sends what no ordinary client sends, or holds a process. `docs/SAFE_TESTS.md` section 7 says why. What became a test is in its section 6.

## 1. The five classes, and the count

Each flaw is sorted by the **best harmless signal that distinguishes a flawed machine from a repaired one**. Many flaws also carry a weaker secondary signal, named in the entry.

| Class | How a harmless test tells flawed from repaired | Count |
| --- | --- | --- |
| **A. Version only** | Only the installed build decides. Read from a package database (credentialed) or, weaker, from a self-reported banner | **20** |
| **B. A setting read from inside** | A configuration value or installed artifact, read with a login, decides exposure over the version | **13** |
| **C. A normal answer that differs** | On an ordinary connection the service volunteers a distinguishing value: a header, an offered algorithm, a feature, an error text | **2** |
| **D. A normal request whose result differs and changes nothing** | A benign request a normal client may send produces a different but harmless result (a timing difference, a rejected binding, an allow-list), with no state change | **4** |
| **E. Only by crossing the line, so never** | Nothing safe distinguishes flawed from repaired; confirmation would need a crash, a write, a memory read or an auth bypass. No active test; version and inside facts are a weak proxy and the engine says so | **1** |

**A trap worth stating once at the top:** for most memory-corruption flaws the repair is **invisible to any safe request** (a patched server answers a normal request exactly as a vulnerable one does), so class A or B is the honest answer and the many "remote scanners" that exist either read the version (A), read a precondition (B/C/D) that is not the fix, or cross the line (E). A probe that reads a *capability* (SMB compression, the TLS heartbeat extension) is **not** a fix test: it stays true on a patched host. CVE-2020-0796 and CVE-2014-0160 below are the clearest cases.

## 2. The known set (19)

### CVE-2024-6387 (OpenSSH sshd signal race, "regreSSHion") - Class A
- **Vendor:** affected portable OpenSSH 8.5p1 to 9.7p1 inclusive, fixed 9.8p1; OpenBSD not vulnerable; the release note names no setting, only the version. [openssh 9.8]
- **Research added:** Qualys and Unit 42 add that exploitation shown so far is 32-bit glibc with ASLR and takes 6 to 8 hours of connections; that there is no reliable way to tell a backported-patched server from the banner (so a banner overcounts); and that `LoginGraceTime 0` is a mitigation (the xaitax checker keeps the connection open past the grace time to detect it). [unit42] [xaitax]
- **How right:** the version range is exact. The grace-time probe detects the *mitigation*, not the fix, and only hints.
- **Trap:** a public "exploit archive" for this flaw is **malware aimed at researchers** (Kaspersky), see section 5. The banner is a backport trap: Debian bookworm fixed it in `1:9.2p1-2+deb12u3` while the upstream string stays `9.2p1`.
- **Harmless test:** version only (package rev from a credentialed read; bullseye never affected because the code arrived in 8.5p1). Inside, the running-process check and `LoginGraceTime` (sshd -T) refine exposure. The race itself can be confirmed only by crashing sshd thousands of times, so no active confirmation (that part is E).

### CVE-2021-23017 (nginx resolver off-by-one) - Class B
- **Vendor:** vulnerable 0.6.18 to 1.20.0, fixed 1.20.1/1.21.0; "only affects nginx if the `resolver` directive is used" and only if an attacker can forge UDP from the DNS server. [nginx-adv-2021] [nginx-security]
- **Research added:** X41 (the finders) give the root cause (a dot written one byte past a heap chunk in `ngx_resolver_copy`) and that the write happens before the DNS transaction ID is checked, so spoofing is feasible. The one-line repair patch confirms the condition (the dot handling). [x41] [patch2021]
- **How right:** exact, and the `resolver`-used condition is a vendor "only".
- **Trap:** the banner gives the upstream version and misses backports; one public "scanner" (moften) sends a long Host header and only watches for a crash, which is both unreliable and a crossing-the-line probe.
- **Harmless test:** read inside whether a `resolver` directive is in the configuration nginx uses, plus the version. No safe remote test for the fix.

### CVE-2022-41741 (nginx ngx_http_mp4_module) - Class B
- **Vendor:** vulnerable 1.1.3 to 1.23.1 and 1.0.7 to 1.0.15, fixed 1.22.1/1.23.2; affects nginx "only if it is built with the ngx_http_mp4_module (not built by default) and the `mp4` directive is used". [nginx-adv-2022] [nginx-security]
- **Research added:** the repair patch shows the exact fault (a duplicate `ftyp`/`moov`/`mdat` atom was not rejected); a public "evilMP4" repository ships crafted MP4 files (an exploit, read not run). [patch2022]
- **How right:** exact; two clear vendor conditions (module built, directive used).
- **Harmless test:** inside, `nginx -V` shows whether the module is compiled in and the configuration shows the `mp4` directive, plus the version. No safe remote test (a crafted MP4 crosses the line).

### CVE-2024-47176 (cups-browsed) - Class B (public remote probe is D)
- **Vendor/finder:** cups-browsed <= 2.0.1 binds UDP 631 on INADDR_ANY and trusts any packet; exposed when `BrowseRemoteProtocols` contains `cups`; the daemon is usually not enabled by default. [evilsocket] [bleeping-cups]
- **Research added:** evilsocket gives the full chain and that the daemon reports kernel and architecture; Akamai adds a DDoS amplification angle (a single packet can start an endless request loop). MalwareTech's scanner sends a benign UDP packet (`0 3 http://me/...`) that makes the daemon call back to a server you control, flagging it vulnerable without exploiting. [malwaretech] [akamai]
- **How right:** condition and default are vendor words.
- **Harmless test:** we read inside: the running/enabled daemon, its version, and `BrowseRemoteProtocols` (class B). The public callback probe (D) is a normal printer announcement and changes nothing on the target, but it makes the target emit an outbound request, so by our rules we do not adopt it; we record it as the researchers' method. The RCE chain (foomatic-rip) is E.

### CVE-2025-26465 (OpenSSH ssh client, VerifyHostKeyDNS MITM) - Class B
- **Vendor:** ssh(1) 6.8p1 to 9.9p1, fixed 9.9p2; machine-in-the-middle **only when `VerifyHostKeyDNS` is enabled, which is off by default**; Red Hat rates it moderate because the attacker must first exhaust client memory. [openssh 9.9p2] [rh-26465] [deb-26465]
- **Research added:** Red Hat's attack-complexity note; the Debian tracker gives the introducing commit (6.8p1).
- **How right:** exact; a clean off-by-default condition.
- **Harmless test:** this is a client flaw, so there is no server banner and no remote test. Inside: the version, and `VerifyHostKeyDNS` from `ssh -G` or the config. With the default (off) the machine is not exposed whatever the version.

### CVE-2021-3156 (sudo "Baron Samedit") - Class A
- **Vendor:** sudo 1.7.7 to 1.7.10p9, 1.8.2 to 1.8.31p2, 1.9.0 to 1.9.5p1; the advisory gives a local test `sudoedit -s /` (patched prints a usage line, vulnerable prompts or errors). [sudo-adv] [rh-3156] [cert-3156]
- **Research added:** CERT/CC adds macOS, AIX and Solaris may be affected; the worawit and blasty repositories are full exploits (read, not run).
- **How right:** exact. Red Hat notes RHEL 5 is not affected (the code was not present).
- **Harmless test:** version only (local, credentialed). The vendor's `sudoedit -s /` is a harmless local behavioural test, but our rule forbids *running a command* on the target, so we read the package version instead and do not invoke sudoedit.

### CVE-2023-4911 (glibc ld.so GLIBC_TUNABLES, "Looney Tunables") - Class A
- **Vendor:** introduced in glibc 2.34; Red Hat: RHEL 8 ships 2.28 (not originally affected) but the commit was backported to RHEL 8.5, so 8.5 onward is vulnerable and 8.4 and older are not. [rh-4911] [deb-4911]
- **Research added:** the public checkers (hadrian3689) run `env GLIBC_TUNABLES=... su --help` and watch for a `Segmentation fault`; the Qualys write-up and several PoCs weaponise it.
- **How right:** exact, but the RHEL backport (2.34 code into a 2.28 build) is a trap a version string alone misreads.
- **Harmless test:** version only. The public segfault test **crashes** a child process, so it crosses the line (E) and we do not adopt it. The backport means the fix must be read from the distribution's package rev, not the glibc upstream number.

### CVE-2026-123158 (OpenSSH on musl, password bypass, "SSHHole") - Class B
- **Vendor (Alpine):** affected when all hold: `openssh-server` (built without PAM) or `openssh-server-pam` with `UsePAM no`; `PasswordAuthentication yes` (the default); an account whose shadow field is exactly `*`; and at least one account with a `$5$` or `$6$` hash. Fixed in OpenSSH 10.6p2. [alpine-sshole] [openssh 10.6p2]
- **Research added:** community write-ups explain the chain (musl's `crypt()` returns `"*"` on a key longer than 256 bytes, which matches a stored `*` after sshd borrows another account's salt); public checkers (Avi99999, ersinkoc) read libc, PAM linkage, version, `PasswordAuthentication` and the shadow preconditions, and note root is protected by `prohibit-password` unless raised. [sshole-check]
- **How right:** the four conditions are vendor words and all readable inside.
- **Trap:** several "scanners" attempt a 257 to 1024 byte password login (an auth bypass = crossing the line); one repository (`akarkode`) ships a password-protected archive, see section 5.
- **Harmless test:** read inside: musl linkage of sshd, PAM, version, `PasswordAuthentication`, and the two shadow preconditions. The remote long-password login is E.

### CVE-2023-48795 (SSH Terrapin prefix truncation) - Class C
- **Vendor:** a connection is at risk when one side lacks strict key exchange and both agree on `chacha20-poly1305@openssh.com` or a CBC cipher with an `-etm@openssh.com` MAC; OpenSSH adds "strict KEX", enabled automatically when both sides support it, in 9.6. [openssh dossier] [terrapin]
- **Research added:** the RUB-NDS Terrapin-Scanner reads the offered algorithm lists and the strict-KEX indicators from **one connection, without authenticating and without doing the attack**; its logic is `(SupportsChaCha20 || SupportsCbcEtm) && !SupportsStrictKex`. The indicators are `kex-strict-c-v00@openssh.com` (client) and `kex-strict-s-v00@openssh.com` (server). [tscanner-go]
- **How right:** this is the textbook safe check. It can over-report when a peer supports an unknown countermeasure, which the tool states.
- **Harmless test:** class C. A normal SSH connection; the server volunteers its KEXINIT algorithm name-lists and whether it offers `kex-strict-s-v00@openssh.com`. A repaired or mitigated server offers strict KEX and/or drops the algorithms; a vulnerable one offers chacha20/CBC-etm without strict KEX. No handshake completes, nothing changes. High confidence for the protocol condition; the client half (ssh) is read the same way by listening.

### CVE-2026-24061 (GNU InetUtils telnetd auth bypass) - Class A
- **Vendor:** affected 1.9.3 to 2.7; telnetd passes the client-supplied `USER` to `login(1)`; a crafted `USER` (`-f root`) makes login bypass authentication. Exposed when a super-server or socket unit starts that telnetd for the network. [oss-24061] [dossier]
- **Research added:** SafeBreach's root-cause write-up and GreyNoise's honeypot log show the real attack (`USER=-f root`, 18 hours of attempts in the wild); many "scanners" send `-f root` and run `id`. [safebreach] [greynoise]
- **How right:** the version range is vendor; the condition (is it actually served) can be shown true inside but never shown false.
- **Trap:** the SafeBreach repository ships an exploit; several scanners send the bypass payload (crossing the line).
- **Harmless test:** version only, plus the inside `instances` fact for whether a super-server starts it. The remote `-f root` login is E.

### CVE-2019-15107 (Webmin password_change.cgi backdoor) - Class A
- **Vendor:** Webmin 1.882 to 1.921 from the vendor's own packages; 1.890 vulnerable in a default install, the others only when "changing of expired passwords is enabled" (`passwd_mode=2` in `/etc/webmin/miniserv.conf`). [webmin-sec] [dossier]
- **Research added:** the Metasploit/DEFCON write-up shows the injection is via the `expired` parameter of `password_change.cgi`; the duplicate CVE-2019-15231 was rejected.
- **How right:** exact, but note the published packages held an **altered** script that differs from the source repository, so a version read against the clean upstream source would be wrong.
- **Harmless test:** version for 1.882/1.883/1.890 (A); for 1.891 to 1.921, read `passwd_mode` inside (B refinement). The remote command injection is E.

### CVE-2026-42945 (nginx ngx_http_rewrite_module heap overflow, "NGINX Rift") - Class B
- **Vendor:** vulnerable 0.6.27 to 1.30.0, fixed 1.30.1/1.31.0; F5 "exists when the rewrite directive is followed by a rewrite, if, or set directive and an unnamed PCRE capture ... with a replacement string that includes a question mark". Red Hat "non-default ... configurations". [nginx-security] [dossier]
- **Research added:** the repair commit message gives the real shape (the `is_args` flag is set by a `?` in a rewrite replacement and never cleared, so escaping is applied to captures used later), which **corrects the project's own candidate lead** (the question mark can be in the first rewrite and the capture in a later `set`). Public config scanners (realityone with crossplane, friparia) read `nginx -T` for the pattern. [depthfirst]
- **How right:** F5 writes "exists when", not "only when", so a negative answer needs a configuration missing one named part entirely.
- **Trap:** one PoC repository (`p3Nt3st3r-sTAr`) advertises a Telegram channel and a cleanup handler that calls `system()`; "behavioral" detectors crash a worker to confirm (E).
- **Harmless test:** read the rewrite configuration inside (`nginx -T`) for the directive sequence, plus the version. The crash probe is E.

### CVE-2026-9256 (nginx ngx_http_rewrite_module, overlapping captures) - Class B
- **Vendor:** vulnerable 0.1.17 to 1.31.0, fixed 1.30.2/1.31.1; F5 "exists when a rewrite directive uses a regex with distinct, overlapping PCRE captures ... and a replacement referencing multiple such captures ... in a redirect or arguments context". Red Hat: mitigate by using named captures. [nginx-security] [dossier]
- **Research added:** the repair commit names the two contexts (the `redirect` parameter, or arguments in the replacement); the overflow is from a buffer sized without escaping.
- **How right:** vendor condition is clear; a redirect is made by the `redirect`/`permanent` flag or a replacement starting with `http://`, `https://` or `$scheme`.
- **Harmless test:** as CVE-2026-42945, read the configuration inside plus the version (B). Crash probe is E.

### CVE-2019-11043 (PHP-FPM under nginx) - Class B
- **Vendor:** PHP "certain configurations of FPM"; Red Hat "only ... under nginx"; the workaround is `try_files` or an existence check. Fixed 7.1.33/7.2.24/7.3.11. [dossier] [neex] [nextcloud]
- **Research added:** the finder's preconditions list (nginx `location ~ [^/]\.php`, `fastcgi_split_path_info` with `^...$`, `PATH_INFO` assignment, no `try_files`, PHP 7+); Wallarm's `%0a` behaviour; Orange Tsai's analysis. The repair commit adds a length comparison in `fpm_main.c`, and `cgi.fix_pathinfo` on (the default) is needed but **named by no vendor**, so it cannot support a "not exposed".
- **How right:** the two vendors differ (PHP says "nginx or other server", Red Hat "only nginx"); the wider reading is safe.
- **Trap:** the flawed package is PHP but the condition is in the web server, which may be on another machine; remi and sury.org rebuilds carry the same package name and mislead a version row (see the dossier).
- **Harmless test:** read the nginx configuration inside (the `fastcgi_split_path_info` + `PATH_INFO` + no-`try_files` shape) plus the FPM version. The `%0a` attack is E.

### CVE-2025-62168 (Squid credentials in error pages) - Class B
- **Vendor:** "All Squid with `email_err_data off` are not vulnerable"; "up to and including 7.1 with `email_err_data on`" or "without `email_err_data`" are vulnerable; fixed 7.2 (default off); the advisory gives the test `squid -k parse | grep email_err_data`. [squid-adv] [dossier]
- **Research added:** the repair commit shows the fix is wider than the setting (it also redacts the parse-failure case and TRACE responses), so the vendor still calls every `off` build not vulnerable and `may_lower` stays false; nehkark's write-up describes forcing an error page with a header to read it back.
- **How right:** the clearest full statement of the group (three explicit cases).
- **Harmless test:** read `email_err_data` inside (`squid -k parse`) plus the version (B). A remote variant exists (D): send a request with a dummy `Authorization` header to a non-resolvable host and read whether the generated error page reflects it; it reflects only your own header and changes nothing. We prefer the inside read.

### CVE-2020-1472 (Netlogon "Zerologon") - Class B for Samba (remote confirmation is E)
- **Vendor (Samba):** a domain controller with `server schannel` effectively `no` or `auto` (the built-in default before 4.8); "domain controller only"; "not vulnerable unless" those lines, "vulnerable unless `server schannel = yes`". [samba-1472] [dossier]
- **Research added:** Secura's tester and the zeronetworks variant show the only remote confirmation is to **attempt the Netlogon bypass** (up to 2000 RPC pairs), which Samba's own server checks now make a false positive on `server schannel = yes`. That attempt is crossing the line.
- **How right:** vendor states role, setting and defaults; the row per build (auto before 4.8, yes after) is a real trap the dossier handles.
- **Harmless test:** for Samba, read inside: server role, `server schannel`, and the version (B). For Windows Netlogon the fix is a build number (A). The remote Zerologon test is E.

### CVE-2025-10230 (Samba AD DC WINS hook command injection) - Class B
- **Vendor:** all versions since 4.0; exposed when the server is an AD DC, `wins support` is on (off by default) and `wins hook` has a non-empty value; "not affected" for any other role. [samba-10230] [dossier]
- **Research added:** the PoC repositories note the injection is limited to 15 characters and must be a valid WINS name, so a working exploit is narrow (dptsec: "probably affects 0 people").
- **How right:** all three parts, the defaults and "not affected" are vendor words, so "not exposed" is the normal, safe answer here.
- **Harmless test:** read inside: role, `wins support`, `wins hook`, version (B). The WINS injection is E.

### CVE-2024-48990 (needrestart interpreter scan) - Class A
- **Vendor (Canonical):** mitigate by `$nrconf{interpscan} = 0` in `/etc/needrestart/needrestart.conf`; interpreter scanning is on by default; needrestart is installed by default on Ubuntu Server since 21.04; fixed by not setting `PYTHONPATH` (changelog) in 3.8. [ubuntu-needrestart] [needrestart-changelog] [dossier]
- **Research added:** the public checkers key on `needrestart --version | grep 3.7`; the finder's advisory is on the clean-room list and was not opened.
- **How right:** version is the handle; the dossier notes the present facts cannot prove `interpscan` is actually in effect, so "not exposed" can never be given.
- **Harmless test:** version only. interpscan read inside would be a B refinement but cannot flip the answer safely. Remote: none (local privilege escalation).

### CVE-2025-4598 (systemd-coredump race) - Class E
- **Vendor:** Red Hat: mitigate by `fs.suid_dumpable = 0`; RHEL 8 default is 0 (not vulnerable by default); Debian describes a second path via daemons that change user. [rh-4598] [deb-4598] [oss-4598]
- **Research added:** the oss-security thread (Solar Designer, Qualys) shows the race is quick to win on RHEL 9.5 rebuilds and that Red Hat's own "not affected" for RHEL 9 systemd was wrong; the dossier records that the condition is runtime state and two machines with the same readable facts need different answers.
- **How right:** version tells whether systemd-coredump is patched, but exposure depends on `kernel.core_pattern` piping to systemd-coredump and `fs.suid_dumpable` not 0, which can change at the next boot and cannot be read safely with certainty.
- **Harmless test:** **none that confirms exposure.** The dossier needs a virtual machine or a named state a person accepts. Version is a weak proxy and the engine says so. The PoC crashes a privileged process to win the race, which is crossing the line.

## 3. The 21 attacked flaws that differ

### Web server

### CVE-2021-41773 / CVE-2021-42013 (Apache httpd path traversal) - Class A
- **Vendor:** CVE-2021-41773 affects **only** 2.4.49; 42013 adds 2.4.50; both need files outside the document root not protected by the default `require all denied`, and CGI enabled for RCE. [apache-24] [oss-41773]
- **Research added:** the oss-security post gives the double-encoded payload (`.%%32%65`); many scanners request `/etc/passwd`.
- **How right:** the version window is two releases, so version is nearly the whole answer.
- **Harmless test:** version (A); the banner `Server: Apache/2.4.49` is the remote form (C), and the config (`require all denied`, CGI) is read inside (B). A traversal probe would read another's file, so it is E; we do not send it.

### CVE-2025-24813 (Apache Tomcat partial PUT) - Class A (precondition probe is D)
- **Vendor:** 11.0.0-M1 to 11.0.2, 10.1.0-M1 to 10.1.34, 9.0.0.M1 to 9.0.98; needs writes enabled for the default servlet (`readonly=false`, **off by default**) and partial PUT (on by default), plus narrow upload conditions; fixed 11.0.3/10.1.35/9.0.99. [tomcat-cve] [tomcat-9]
- **Research added:** PutScanner and others probe with PUT/GET; the `DefaultServlet` source shows `determineMethodsAllowed` appends `, PUT, DELETE` to the `Allow` header only when `readOnly` is false. [defaultservlet]
- **How right:** the fix changed temp-file handling, invisible remotely, so only the version tells repaired; the rare precondition (writes enabled) is what an `OPTIONS` request reveals.
- **Harmless test:** version for the fix (A). A benign `OPTIONS` request reads the `Allow` header, which lists `PUT` when writes are enabled (D/C): a normal request, changes nothing, narrows candidates. The RCE (serialized session file) is E.

### Mail

### CVE-2019-10149 (Exim command execution) - Class A
- **Vendor:** 4.87 to 4.91; 4.92 not vulnerable; severity depends on how close the runtime config is to standard. [exim-adv] [deb-10149]
- **Research added:** the oss-security timeline; Microsoft's worm warning; the public checker touches `/root/lweximtest` (an exploit, read not run).
- **How right:** version range is vendor; the SMTP banner usually gives the version, so the remote form is C.
- **Harmless test:** version (A), read from the package or the `220` banner (C). The `${run{}}` payload in RCPT is E.

### CVE-2021-34473 (Microsoft Exchange ProxyShell) - Class A
- **Vendor:** patched by the April/May 2021 security updates; the fix is a build number per CU. [ms-exchange-builds] [proxyshell-techcommunity]
- **Research added:** the ZDI write-up gives the Autodiscover path-confusion chain; detection write-ups read the build from the `X-OWA-Version` header (EWS) or the `/owa/auth/<build>/` asset path, unauthenticated, and map it to a CU plus SU date. [zdi-proxyshell] [3gstudent]
- **How right:** the build-to-date map is exact, but recent CUs return only a partial version without the final revision (Metasploit's own caveat), so the SU level can be unreadable from outside.
- **Harmless test:** version via the build number (A), read remotely from the header or asset path (C). The ProxyShell request chain is E.

### CVE-2025-49113 (Roundcube webmail deserialization) - Class A
- **Vendor:** before 1.5.10 and 1.6.x before 1.6.11; RCE by **authenticated** users via the `_from` parameter in `program/actions/settings/upload.php`; fixed by validating `_from` with `is_simple_string`. [roundcube-news] [cve-49113] [upload-php]
- **Research added:** rxerium's detector reads `rcversion` from the login page HTML (`$version[0]*10000 + ...`) and maps it to a version; the FearsOff write-up gives the ten-year age and the sink. [rxerium-49113]
- **How right:** the `rcversion` map is exact and unauthenticated; exposure also needs a valid login, which a scanner should not attempt.
- **Harmless test:** version via the embedded `rcversion` in the login HTML (A/C). The deserialization is post-auth and is E.

### VPN gateway

### CVE-2023-4966 (Citrix NetScaler "Citrix Bleed") - Class A
- **Vendor:** 14.1 before 8.50, 13.1 before 49.15, 13.0 before 92.19, plus FIPS/NDcPP lines; 12.1 is end-of-life and vulnerable; **must be configured as a Gateway (VPN/ICA/CVPN/RDP proxy) or AAA virtual server**. [citrix-ctx] 
- **Research added:** Assetnote shows the leak is a long `Host` to the unauthenticated `/oauth/idp/.well-known/openid-configuration` endpoint (an `snprintf` whose buffer holds leftover memory); Fox-IT shows the build can be read from the gzip timestamp of `/vpn/js/rdx/core/lang/rdx_en.json.gz` or an MD5-like `?v=` hash on `/vpn/index.html`, with a published timestamp-to-version table. [assetnote-4966] [foxit-version] [foxit-triage]
- **How right:** the version map is a real, maintained fingerprint; the FIPS/NDcPP lines are a trap for a single version comparator.
- **Harmless test:** version via the static-resource timestamp (A, a normal GET whose embedded date differs, so a C/D form); the Gateway/AAA precondition needs a login to read. The memory leak (long Host) reads another's data and is E.

### CVE-2024-21762 (Fortinet FortiOS SSL-VPN out-of-bounds write) - Class D
- **Vendor:** FortiOS 7.4.0 to 7.4.2, 7.2.0 to 7.2.6, 7.0.x, 6.x (and FortiProxy); an out-of-bounds write reachable over the SSL-VPN. [cve-21762]
- **Research added:** Bishop Fox built a **safe** test: send a well-formed chunked request with an over-long size field; a vulnerable device decodes it and the connection hangs until timeout, a patched device aborts parsing early and returns an HTTP response. No overflow, no payload. [bishopfox-21762] [bishopfox-check] [assetnote-21762]
- **How right:** this is the model class-D remote test; Bishop Fox designed it specifically to tell patched from vulnerable, with high confidence. Caveat: it must hit the SSL-VPN interface, not the management interface, or results are bogus (the tool warns).
- **Harmless test:** class D. Request body `0000000000000000FF\r\n abcd`; vulnerable hangs, patched replies. Well-formed HTTP only, changes nothing. One public repository (`r4p3c4`) wraps the same check behind link shorteners (section 5).

### CVE-2024-3400 (Palo Alto PAN-OS GlobalProtect) - Class A
- **Vendor:** PAN-OS 10.2, 11.0, 11.1 with GlobalProtect gateway or portal; **"Device telemetry does not need to be enabled"** and "disabling device telemetry is no longer an effective mitigation". [pan-3400]
- **Research added:** watchtowr and Volexity corrected the vendor: the earlier advisory had listed telemetry as a prerequisite and as a mitigation, and both were wrong; the bug creates a zero-byte file via a `SESSID` path traversal. This is a clear case of **public research correcting the vendor's own exposure claim**. [watchtowr-3400] [volexity-3400] [unit42-3400]
- **How right:** the corrected condition (GlobalProtect configured, telemetry irrelevant) is now vendor-confirmed.
- **Trap:** one PoC repository (`momika233`) carries a base64-encoded Python payload, see section 5.
- **Harmless test:** version (A); the GlobalProtect precondition needs a login or a careful banner read. The file-creation probe writes to the target and is E.

### Database

### CVE-2025-14847 (MongoDB "MongoBleed") - Class A (precondition probe is C)
- **Vendor:** 8.2.0 to 8.2.2, 8.0.0 to 8.0.16, 7.0.0 to 7.0.26/27, 6.0.0 to 6.0.26, 5.0.0 to 5.0.31, 4.4.0 to 4.4.29, and all 4.2/4.0/3.6; mismatched length fields in zlib-compressed headers leak uninitialised heap to an unauthenticated client; workaround is to drop zlib from `networkMessageCompressors`. Fixed 8.2.3/8.0.17/7.0.28/6.0.27/5.0.32/4.4.30. [mongo-serverjira] [cve-14847] [wiz-14847]
- **Research added:** the one-line repair (return the real decompressed length, not the buffer length) is public in the source; the `hello` handshake is unauthenticated and echoes the **intersection** of client and server compressors, so offering `{hello:1, compression:["zlib"]}` and reading back `compression:["zlib"]` shows zlib is enabled without authenticating. [mongo-zlib-816] [op-compressed] [hello-cmd]
- **How right:** the version map is exact; Wiz/Ubuntu note Ubuntu first over-claimed that the same zlib flaw hit rsync and others, then retracted (a feed trap: one zlib CVE wrongly attributed to many packages).
- **Harmless test:** version for the fix (A); the `hello` compression echo is a normal handshake that reveals the zlib precondition and changes nothing (C). The OP_COMPRESSED mismatched-length read is E.

### CVE-2022-0543 (Redis Lua sandbox escape on Debian) - Class A
- **Vendor:** a **Debian/Ubuntu-only** flaw: those distributions link Lua dynamically, leaving `package.loadlib` reachable; upstream Redis (static Lua) is not affected. Fixed in the Debian package (buster `5:5.0.14-1+deb10u2`, bullseye `5:6.0.16-1+deb11u2`). [redis-ubercomp] [deb-0543]
- **Research added:** the ubercomp write-up proves it is a packaging flaw, not a Redis one, and that the PoC fails on non-Debian builds.
- **How right:** exact, and the "Debian only" point is the whole trap: a version row on the name `redis` without the distribution origin misattributes to upstream.
- **Harmless test:** version plus distribution origin (A), read inside. The `eval 'package.loadlib(...)'` probe runs code and is E.

### Java library

### CVE-2021-44228 (Log4j "Log4Shell") - Class B (jar on disk)
- **Vendor:** log4j-core 2.0-beta9 to 2.14.1 via JNDI lookup; 2.15.0 incomplete, 2.16.0 disables lookups, `formatMsgNoLookups` insufficient before 2.12.2/2.16.0. [log4j-sec]
- **Research added:** CERT/CC, logpresso and mergebase scan jar/war/ear files on disk for `JndiLookup.class`, read `pom.properties` for the version, and handle **nested and shaded** jars; mergebase marks 2.15/2.16 "OKAY" (not "SAFE") and only 2.3.2/2.12.4/2.17.1 "SAFE". [certcc-log4j] [logpresso-log4j] [mergebase-log4j]
- **How right:** the on-disk scan is the reliable method; the DNS-callback scanners (fullhunt) send an exploit string and watch for a callback, which is crossing the line.
- **Trap:** the vendor's own mitigation history is a trap (`formatMsgNoLookups` was discredited); the version lives inside bundled copies, so an OS package version misses them.
- **Harmless test:** read the installed artifact inside: the `jar` fact (our named gap in `known_flaws.yaml`), matching `JndiLookup.class` and the `pom.properties` version inside jars. No safe remote test for the fix; the JNDI callback is E.

### CVE-2022-22965 (Spring "Spring4Shell") - Class D
- **Vendor:** Spring MVC/WebFlux on JDK 9+, packaged as a WAR on a servlet container; a Spring Boot executable jar is not vulnerable "but the nature is more general"; fixed 5.3.18/5.2.20. [spring-announce] [praetorian-spring]
- **Research added:** the alt3kx NSE check sends a benign property-binding request (`?class.module.classLoader.DefaultAssertionStatus=nosense` or `...definedPackages[0]=0`) and watches for HTTP 400; it sets no real property and runs no code (non-intrusive). [alt3kx-22965]
- **How right:** the 400 probe tests the dangerous binding behaviour; the preconditions (JDK 9+, WAR) are not observable remotely, so it narrows rather than decides, medium confidence.
- **Harmless test:** class D. A single GET with a nonsense `class.*` binding parameter; a binding-exposed app answers 400, a patched one (disallowed fields) does not; nothing is set, nothing changes. The Tomcat-restart or payload variants are E.

### CVE-2023-46604 (Apache ActiveMQ OpenWire) - Class C
- **Vendor:** 5.18.0 before 5.18.3, 5.17.0 before 5.17.6, 5.16.0 before 5.16.7, before 5.15.16, and the legacy OpenWire module; the OpenWire marshaller instantiates any class on the classpath. [activemq-adv]
- **Research added:** vulncheck's tool connects to 61616 and reads the broker's **self-reported `ProviderVersion`** from the OpenWire handshake; the repair adds `OpenWireUtil.validateIsThrowable` (the class must extend Throwable). [vulncheck-46604] [activemq-openwireutil] [huntress-46604]
- **How right:** the self-reported version is banner-grade (a malicious broker could lie), so confidence is "remote_banner".
- **Harmless test:** class C. A normal OpenWire connection; the broker volunteers its `ProviderVersion` in the handshake. The crafted-packet class instantiation is E.

### SSH

### CVE-2025-32433 (Erlang/OTP SSH pre-auth RCE) - Class D
- **Vendor:** Erlang/OTP before OTP-27.3.3, 26.2.5.11, 25.3.2.20; the SSH daemon processes connection-protocol messages (codes >= 80) before authentication, which should only follow auth; the source rejects them with `authenticated = false` per RFC 4252 section 6. [oss-32433] [otp-connection] [unit42-32433]
- **Research added:** the public analyses (and the patched source) show the deciding behaviour: a patched server disconnects on a pre-auth connection-protocol message, a vulnerable one processes it. The `id_string` banner defaults to `"Erlang/<vsn>"` but is configurable and often absent, so the banner is unreliable. [otp-options]
- **How right:** the behaviour is a clean, documented discriminator; medium confidence because many deployments set a custom or empty `id_string`.
- **Trap:** several repositories ship reverse-shell exploits, one explicitly "available-for-windows" with a `.exe`/`.lnx`, see section 5.
- **Harmless test:** class D. Open a channel (a connection-protocol message, code >= 80) **before** authentication with no command payload, and observe whether the server disconnects (patched) or accepts (vulnerable). No exec, no overflow, nothing changes. Sending the `exec "lists:seq(1,10)."` payload (as the PoCs do) is E.

### SMB

### CVE-2017-0144 (SMBv1 "EternalBlue", MS17-010) - Class D
- **Vendor:** SMBv1 server RCE; disable SMBv1; modern Windows (11, Server 2019 to 2025) does not install SMBv1 by default. [ms17-010] [ms-smb1]
- **Research added:** the worawit checker sends a `TRANS_PEEK_NMPIPE` transaction with a large `MaxParameterCount`+`MaxDataCount`; an unpatched server returns `STATUS_INSUFF_SERVER_RESOURCES` (0xC0000205) because the May 2017 patch clamps `MaxParameterCount` to 16. A normal named-pipe peek, no write, no code, over an anonymous IPC$ session. [ms17-checker] [ms17-bug]
- **How right:** this is the community-standard safe check; high confidence. Also requires SMBv1 to be reachable at all.
- **Harmless test:** class D. The `TRANS_PEEK_NMPIPE` response code differs between patched and unpatched; the connection makes no change. Srv.sys version (the KB) is the inside/version form (A). EternalBlue itself is E.

### CVE-2020-0796 (SMBv3.1.1 compression "SMBGhost") - Class A (negotiate probe is a false-positive C)
- **Vendor:** Windows 10 / Server 1903 and 1909 only (older Windows lacks SMBv3.1.1 compression); workaround `DisableCompression=1`; fixed by KB4551762. [msrc-0796] [ms-smb-compression]
- **Research added:** the ly4k scanner sends an SMB2 NEGOTIATE with a compression context and reads whether the server supports dialect 3.1.1 + compression. **But** SMBCompScan's own README states it "might return vulnerable for machines which have KB4551762 installed": the patch fixes the overflow, not the capability, so the negotiate probe gives a **false positive on patched hosts**. [smbghost-scanner] [smbcompscan]
- **How right:** the negotiate probe reads a precondition (compression offered), not the fix. Only the build number tells repaired.
- **Harmless test:** version/build (A). The negotiate-capability probe (C) must not be used to decide exposure: it is the textbook "wrong affected" risk and is listed here as a warning, not a method.

### TLS

### CVE-2014-0160 (OpenSSL "Heartbleed") - Class A (heartbeat offered is a non-deciding C)
- **Vendor:** OpenSSL 1.0.1 to 1.0.1f and 1.0.2-beta1; fixed 1.0.1g; alternatively recompile with `-DOPENSSL_NO_HEARTBEATS`. [openssl-20140407] [heartbleed]
- **Research added:** the public testers (FiloSottile, titanous) send a heartbeat and read the over-read; the source (`t1_lib.c`) shows the missing bounds check (`1 + 2 + payload + 16 > rrec.length`). heartbleed.com notes that a patched 1.0.1g **still offers the heartbeat extension** (it was not disabled), so detection by the extension alone cannot tell patched from vulnerable.
- **How right:** the extension-offered signal (C) is a precondition, not the fix; only a malformed heartbeat that over-reads distinguishes, and that reads memory.
- **Harmless test:** version (A). The heartbeat extension in the ServerHello (C) is offered by patched servers too, so it does not decide. The over-read probe reads another's memory and is E.

### Kernel

### CVE-2022-0847 (Linux "Dirty Pipe") - Class A
- **Vendor:** kernel 5.8 to 5.16.11/5.15.25/5.10.102; Red Hat: RHEL 8 affected but the known exploits do not work there; Debian: stretch/buster not affected, the code arrived in 5.8. [dirtypipe] [rh-0847] [deb-0847]
- **Research added:** the checker is pure version arithmetic (dpipe.sh); the write-up gives the `PIPE_BUF_FLAG_CAN_MERGE` root cause.
- **How right:** version is the whole safe answer; the RHEL/Debian backport boundaries are the trap.
- **Harmless test:** version only (A). The exploit overwrites a read-only file and is E.

### CVE-2024-1086 (Linux netfilter nf_tables) - Class A
- **Vendor:** kernel 3.15/5.14 to 6.8, patched point releases 5.15.149/6.1.76/6.6.15; a double-free when NF_DROP resembles NF_ACCEPT; Red Hat mitigation: block the module or set `user.max_user_namespaces=0`. [cve-1086] [rh-1086] [pwning-nftables]
- **Research added:** the Notselwyn write-up and PoC give the preconditions: `CONFIG_USER_NS`, unprivileged user namespaces (`kernel.unprivileged_userns_clone=1`), and `CONFIG_NF_TABLES`; the exploit works across many kernels without recompiling.
- **How right:** version is the fix; the userns/nf_tables preconditions are read inside and refine exploitability.
- **Harmless test:** version (A), with the `unprivileged_userns_clone` sysctl and nf_tables as a B refinement. The double-free exploit is E.

### Desktop / local

### CVE-2021-4034 (polkit pkexec "PwnKit") - Class A
- **Vendor:** pkexec does not validate argument count; all RHEL and Debian affected; mitigation: remove the SUID bit (`chmod 0755 /usr/bin/pkexec`). [rh-4034] [arthepsy-4034] [berdav-4034]
- **Research added:** the diff of pkexec.c between 0.120 and 121 shows the fix (`if (argc < 1) exit(127);`); the berdav "dry-run" prints root without a shell but is still a local exploit attempt.
- **How right:** version is the fix; the SUID-removed mitigation is observable inside (a B refinement: does pkexec still carry the setuid bit).
- **Harmless test:** version (A), plus the pkexec file mode inside for the mitigation. The exploit (crafted argv/GCONV_PATH) is E.

### CVE-2023-4863 (libwebp heap overflow, "BLASTPASS") - Class B (library on disk)
- **Vendor:** libwebp 0.5.0 to 1.3.1, fixed 1.3.2; the fix is in `VP8LBuildHuffmanTable` (lossless/VP8L). The duplicate CVE-2023-5129 was rejected. [cve-4863] [cve-5129] [isosceles-webp]
- **Research added:** murphysec's checker matches the exported names (`WebPCopyPlane`, `WebPCopyPixels`, `VP8LHuffmanTablesAllocate`) inside shared libraries and processes' open files to tell the version; the bug lives inside **bundled** copies (Chrome, Electron apps), so an OS package version misses them. [libwebp-checker]
- **How right:** the library-on-disk read is the method; a client-side image decoder has no remote surface.
- **Harmless test:** read the installed library version inside (B), including bundled copies (our `library-of-a-program` / `jar`-style gap). A crafted WebP crosses the line and is E.

## 4. The count, restated

| Class | Flaws | n |
| --- | --- | --- |
| A. Version only | 6387, 3156, 4911, 24061, 15107, 48990, 41773, 24813, 10149, 34473, 49113, 4966, 3400, 14847, 0543, 0796, 0160, 0847, 1086, 4034 | 20 |
| B. A setting read from inside | 23017, 41741, 47176, 26465, 123158, 42945, 9256, 11043, 62168, 1472, 10230, 44228, 4863 | 13 |
| C. A normal answer that differs | 48795, 46604 | 2 |
| D. A normal request whose result differs and changes nothing | 21762, 22965, 32433, 0144 | 4 |
| E. Only by crossing the line, so never | 4598 | 1 |

Reading of the spread: the honest majority is version plus an inside config read (33 of 40). The safe remote tests that tell patched from vulnerable are few (C: 2, D: 4) and each was designed by a researcher who states its limits (Terrapin over-reports unknown countermeasures; Bishop Fox needs the right interface; the Erlang and Spring probes need a precondition they cannot see; MS17-010 needs SMBv1 reachable). Two "remote scanners" that look like class C are precondition probes that **stay true on a patched host** and would produce a wrong "affected" (SMBGhost negotiate, Heartbleed heartbeat offered); they are recorded as warnings, not methods. One flaw (coredump) has no safe confirmation at all.

## 5. Traps found while reading (the clean-room point, measured)

Everything below was read as text and nothing was run. It is the evidence for why the engine takes facts from research but never code.

- **Documented malware aimed at researchers.** A public "regreSSHion exploit archive" for CVE-2024-6387 is a trojan that gains persistence by overwriting `ls` and fetches more payload; Kaspersky analysed it as an attack on security researchers. [kaspersky-6387]
- **Trojanized PoC campaigns.** The ChocoPoC / WebRAT reporting describes GitHub PoC repositories for real recent CVEs (including CVE-2025-14847 MongoBleed) that hide a remote-access trojan in a malicious PyPI dependency chain, so `pip install -r requirements.txt` is the payload, not the exploit. A 2022 study found 1.9% of 47,285 PoC repositories carried indicators of malicious intent. [chocopoc] [poc-study]
- **Exploit and reverse-shell binaries shipped as "PoCs".** The SafeBreach telnetd repository ships an exploit; `0x7556/CVE-2025-32433` and `blackcat4347/CVE-2025-32433-available-for-windows` ship reverse shells and a Windows `.exe`/`.lnx`; `SaumyajeetDas/...ActiveMQ` builds msfvenom ELF/EXE payloads.
- **Encoded payloads.** `momika233/CVE-2024-3400` carries a base64 Python blob (`exec(base64.b64decode(...))`) in its README; several Squid PoCs carry long base64 Java-serialized blobs.
- **Social and obfuscation signals.** `p3Nt3st3r-sTAr/CVE-2026-42945-POC` advertises a Telegram channel and a `system()` cleanup handler; `RevoltSecurities/CVE-2023-4966` and `r4p3c4/CVE-2024-21762-...` route through link shorteners; READMEs for CVE-2021-3156, CVE-2024-21762, Spring and CVE-2025-32433 contain zero-width characters (U+200B); `TAM-K592/CVE-2024-6387` and `akarkode/...sshole` reference password-protected archives; `deancooreman/CVE-2024-47176` tells the reader to download and unzip VM images.
- **A benign checker is not the same as an exploit, and the engine must tell them apart.** Terrapin-Scanner, Bishop Fox's FortiGate check, the MS17-010 checker, the MongoDB `hello` echo and the libwebp/log4j on-disk scanners are safe methods we learn facts from; the segfault-based glibc test, the Zerologon tester, the nginx crash detectors and the DNS-callback log4j scanner cross the line and we classify their flaws by the safe signal instead.

The rule the engine keeps: a repository's claim is a lead to a fact (which condition, which version, which answer differs), to be confirmed against the vendor and the repair commit; the test is written by us from those facts; no byte of foreign code enters the repository or runs.

## 6. Sources

Every address was opened on 2026-12-26 unless noted. Vendor advisories and repair commits first, then research and checkers.

**OpenSSH / SSH**
- openssh 9.8: https://www.openssh.org/txt/release-9.8
- openssh 9.9p2: https://www.openssh.org/txt/release-9.9p2
- openssh 10.6p2: https://www.openssh.org/txt/release-10.6p2
- deb-26465: https://security-tracker.debian.org/tracker/CVE-2025-26465
- rh-26465: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-26465.json
- xaitax (6387 checker): https://raw.githubusercontent.com/xaitax/CVE-2024-6387_Check/main/CVE-2024-6387_Check.py
- unit42 (6387): https://unit42.paloaltonetworks.com/threat-brief-cve-2024-6387-openssh/
- kaspersky-6387 (fake archive): https://www.kaspersky.com/blog/cve-2024-6387-regresshion-researcher-attack/51646/
- alpine-sshole: https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/
- sshole-check: https://raw.githubusercontent.com/ersinkoc/sshole-check/main/README.md
- terrapin: https://terrapin-attack.com/
- tscanner-go: https://raw.githubusercontent.com/RUB-NDS/Terrapin-Scanner/main/tscanner/tscanner.go

**nginx / web**
- nginx-security: https://nginx.org/en/security_advisories.html
- nginx-adv-2021: https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html
- patch2021: https://nginx.org/download/patch.2021.resolver.txt
- x41: https://www.x41-dsec.de/lab/advisories/x41-2021-002-nginx-resolver-copy/
- nginx-adv-2022: https://mailman.nginx.org/pipermail/nginx-announce/2022/RBRRON6PYBJJM2XIAPQBFBVLR4Q6IHRA.html
- patch2022: https://nginx.org/download/patch.2022.mp4.txt
- depthfirst (42945): https://raw.githubusercontent.com/friparia/NGINX_RIFT_SCAN_CVE_2026_42945/main/README.md
- realityone (42945 config scanner): https://raw.githubusercontent.com/realityone/cve-2026-42945-scan/main/README.md
- apache-24: https://httpd.apache.org/security/vulnerabilities_24.html
- oss-41773: https://www.openwall.com/lists/oss-security/2021/10/08/1

**CUPS**
- evilsocket: https://www.evilsocket.net/2024/09/26/Attacking-UNIX-systems-via-CUPS-Part-I/
- malwaretech: https://raw.githubusercontent.com/MalwareTech/CVE-2024-47176-Scanner/master/README.md
- bleeping-cups: https://www.bleepingcomputer.com/news/security/cups-flaws-enable-linux-remote-code-execution-but-theres-a-catch/
- akamai (via bleeping): https://www.bleepingcomputer.com/news/security/recently-patched-cups-flaw-can-be-used-to-amplify-ddos-attacks/

**sudo / glibc / needrestart / coredump / polkit / kernel**
- sudo-adv: https://www.sudo.ws/security/advisories/unescape_overflow/
- rh-3156: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2021-3156.json
- cert-3156: https://kb.cert.org/vuls/id/794544
- rh-4911: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-4911.json
- deb-4911: https://security-tracker.debian.org/tracker/CVE-2023-4911
- hadrian3689 (4911 segfault test): https://raw.githubusercontent.com/hadrian3689/looney-tunables-CVE-2023-4911/main/README.md
- ubuntu-needrestart: https://ubuntu.com/blog/needrestart-local-privilege-escalation
- needrestart-changelog: https://raw.githubusercontent.com/liske/needrestart/master/ChangeLog
- rh-4598: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-4598.json
- deb-4598: https://security-tracker.debian.org/tracker/CVE-2025-4598
- oss-4598: https://www.openwall.com/lists/oss-security/2025/06/05/1
- dirtypipe: https://dirtypipe.cm4all.com/
- rh-0847: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2022-0847.json
- deb-0847: https://security-tracker.debian.org/tracker/CVE-2022-0847
- cve-1086: https://cveawg.mitre.org/api/cve/CVE-2024-1086
- rh-1086: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-1086.json
- pwning-nftables: https://pwning.tech/nftables/
- rh-4034: https://access.redhat.com/security/vulnerabilities/RHSB-2022-001
- arthepsy-4034: https://raw.githubusercontent.com/arthepsy/CVE-2021-4034/main/README.md
- berdav-4034 (dry-run): https://raw.githubusercontent.com/berdav/CVE-2021-4034/main/README.md

**telnetd / Webmin / PHP / Squid / Samba**
- oss-24061: https://www.openwall.com/lists/oss-security/2026/01/20/2
- safebreach (24061): https://www.safebreach.com/blog/safebreach-labs-root-cause-analysis-and-poc-exploit-for-cve-2026-24061/
- greynoise (24061): https://www.labs.greynoise.io/grimoire/2026-01-22-f-around-and-find-out-18-hours-of-unsolicited-houseguests/
- webmin-sec: https://pentest.com.tr/exploits/DEFCON-Webmin-1920-Unauthenticated-Remote-Command-Execution.html
- neex (11043): https://raw.githubusercontent.com/neex/phuip-fpizdam/master/README.md
- nextcloud (11043): https://nextcloud.com/blog/urgent-security-issue-in-nginx-php-fpm/
- squid-adv: https://ml-archives.squid-cache.org/squid-announce/2025-October/000173.html
- samba-1472: https://www.samba.org/samba/security/CVE-2020-1472.html
- secura-1472: https://www.secura.com/blog/zero-logon
- samba-10230: https://www.samba.org/samba/security/CVE-2025-10230.html

**mail (Exim, Exchange, Roundcube)**
- exim-adv: https://www.exim.org/static/doc/security/CVE-2019-10149.txt
- deb-10149: https://security-tracker.debian.org/tracker/CVE-2019-10149
- ms-exchange-builds: https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates
- proxyshell-techcommunity: https://techcommunity.microsoft.com/blog/exchange/proxyshell-vulnerabilities-and-your-exchange-server/2684705
- zdi-proxyshell: https://www.zerodayinitiative.com/blog/2021/8/17/from-pwn2own-2021-a-new-attack-surface-on-microsoft-exchange-proxyshell
- 3gstudent (X-OWA-Version): https://3gstudent.github.io/%E6%B8%97%E9%80%8F%E5%9F%BA%E7%A1%80-Exchange%E7%89%88%E6%9C%AC%E6%8E%A2%E6%B5%8B%E5%92%8C%E6%BC%8F%E6%B4%9E%E6%A3%80%E6%B5%8B
- roundcube-news: https://roundcube.net/news/2025/06/01/security-updates-1.6.11-and-1.5.10
- cve-49113: https://cveawg.mitre.org/api/cve/CVE-2025-49113
- upload-php (49113 repair target): https://raw.githubusercontent.com/roundcube/roundcubemail/1.6.11/program/actions/settings/upload.php
- rxerium-49113: https://raw.githubusercontent.com/rxerium/CVE-2025-49113/main/README.md

**VPN gateways**
- citrix-ctx: https://support.citrix.com/external/article/CTX579459/netscaler-adc-and-netscaler-gateway-secu.html
- assetnote-4966: https://www.assetnote.io/resources/research/citrix-bleed-leaking-session-tokens-with-cve-2023-4966
- foxit-version: https://blog.fox-it.com/2022/12/28/cve-2022-27510-cve-2022-27518-measuring-citrix-adc-gateway-version-adoption-on-the-internet/
- foxit-triage: https://raw.githubusercontent.com/fox-it/citrix-netscaler-triage/main/scan-citrix-netscaler-version.py
- cve-21762: https://cveawg.mitre.org/api/cve/CVE-2024-21762
- bishopfox-21762: https://bishopfox.com/blog/cve-2024-21762-vulnerability-scanner-for-fortigate-firewalls
- bishopfox-check: https://raw.githubusercontent.com/BishopFox/cve-2024-21762-check/main/check-cve-2024-21762.py
- assetnote-21762: https://www.assetnote.io/resources/research/two-bytes-is-plenty-fortigate-rce-with-cve-2024-21762
- pan-3400: https://security.paloaltonetworks.com/CVE-2024-3400
- watchtowr-3400: https://labs.watchtowr.com/palo-alto-putting-the-protecc-in-globalprotect-cve-2024-3400/
- volexity-3400: https://www.volexity.com/blog/2024/04/12/zero-day-exploitation-of-unauthenticated-remote-code-execution-vulnerability-in-globalprotect-cve-2024-3400/
- unit42-3400: https://unit42.paloaltonetworks.com/cve-2024-3400/

**databases**
- mongo-serverjira: https://jira.mongodb.org/browse/SERVER-115508
- cve-14847: https://cveawg.mitre.org/api/cve/CVE-2025-14847
- wiz-14847: https://www.wiz.io/blog/mongobleed-cve-2025-14847-exploited-in-the-wild-mongodb
- mongo-zlib-816 (repair, read by diffing r8.0.16 and r8.0.17): https://raw.githubusercontent.com/mongodb/mongo/r8.0.17/src/mongo/transport/message_compressor_zlib.cpp
- op-compressed: https://raw.githubusercontent.com/mongodb/specifications/master/source/compression/OP_COMPRESSED.md
- hello-cmd: https://www.mongodb.com/docs/manual/reference/command/hello/
- redis-ubercomp: https://www.ubercomp.com/posts/2022-01-20_redis_on_debian_rce
- deb-0543: https://security-tracker.debian.org/tracker/CVE-2022-0543

**Java libraries / messaging**
- log4j-sec: https://logging.apache.org/security.html
- certcc-log4j: https://raw.githubusercontent.com/CERTCC/CVE-2021-44228_scanner/main/README.md
- logpresso-log4j: https://raw.githubusercontent.com/logpresso/CVE-2021-44228-Scanner/main/README.md
- mergebase-log4j: https://raw.githubusercontent.com/mergebase/log4j-detector/master/README.md
- spring-announce: https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement
- praetorian-spring: https://www.praetorian.com/blog/spring-core-jdk9-rce/
- alt3kx-22965 (non-intrusive NSE): https://raw.githubusercontent.com/alt3kx/CVE-2022-22965/main/README.md
- activemq-adv: https://activemq.apache.org/security-advisories.data/CVE-2023-46604-announcement.txt
- activemq-openwireutil (repair): https://raw.githubusercontent.com/apache/activemq/activemq-5.18.3/activemq-client/src/main/java/org/apache/activemq/openwire/OpenWireUtil.java
- vulncheck-46604: https://raw.githubusercontent.com/vulncheck-oss/cve-2023-46604/main/README.md
- huntress-46604: https://www.huntress.com/blog/critical-vulnerability-exploitation-of-apache-activemq-cve-2023-46604

**Erlang / SMB / TLS / Tomcat / libwebp**
- oss-32433: https://www.openwall.com/lists/oss-security/2025/04/16/2
- otp-connection (repair, authenticated=false): https://raw.githubusercontent.com/erlang/otp/OTP-27.3.3/lib/ssh/src/ssh_connection.erl
- otp-options (id_string default): https://raw.githubusercontent.com/erlang/otp/OTP-27.3.3/lib/ssh/src/ssh_options.erl
- unit42-32433: https://unit42.paloaltonetworks.com/erlang-otp-cve-2025-32433/
- ms17-010: https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010
- ms17-checker: https://raw.githubusercontent.com/worawit/MS17-010/master/checker.py
- ms17-bug: https://raw.githubusercontent.com/worawit/MS17-010/master/BUG.txt
- ms-smb1: https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3
- msrc-0796: https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2020-0796
- smbghost-scanner: https://raw.githubusercontent.com/ly4k/SMBGhost/master/scanner.py
- smbcompscan (false-positive note): https://raw.githubusercontent.com/wneessen/SMBCompScan/master/README.md
- openssl-20140407: https://openssl-library.org/news/secadv/20140407.txt
- heartbleed: https://heartbleed.com
- tomcat-cve: https://lists.apache.org/api/plain?thread=j5fkjv2k477os90nczf2v9l61fb0kkgq
- defaultservlet (Allow header): https://raw.githubusercontent.com/apache/tomcat/9.0.98/java/org/apache/catalina/servlets/DefaultServlet.java
- cve-4863: https://cveawg.mitre.org/api/cve/CVE-2023-4863
- cve-5129 (rejected duplicate): https://cveawg.mitre.org/api/cve/CVE-2023-5129
- isosceles-webp: https://blog.isosceles.com/the-webp-0day/
- libwebp-checker: https://raw.githubusercontent.com/murphysecurity/libwebp-checker/main/README.md

**Traps (section 5)**
- chocopoc: https://hivesecurity.gitlab.io/blog/chocopoc-trojanized-poc-exploits-researchers-2026/
- poc-study: https://arxiv.org/abs/2210.08374
