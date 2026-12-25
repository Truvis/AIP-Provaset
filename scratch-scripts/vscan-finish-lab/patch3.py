import pathlib, sys
p = pathlib.Path("/home/user/vscan/lab/e2e.py")
s = p.read_text()
def rep(old, new, count=1):
    global s
    n = s.count(old)
    if n != count:
        sys.exit(f"expected {count} match(es), found {n}: {old[:110]!r}")
    s = s.replace(old, new)
rep('''            self.scan_one(fx, mode)

''', '''            try:
                self.scan_one(fx, mode)
            except LabError as exc:
                self.record("scan", name, ERROR, mode=mode, expected="a completed scan", got="harness error", detail=first_lines(str(exc)))

''')
p.write_text(s)

p = pathlib.Path("/home/user/vscan/lab/fixtures/fixtures.yaml")
s = p.read_text()
rep('''#   ssh         true when sshd runs and the fixture is also scanned over ssh://
''', '''#   ssh         true when sshd runs and the fixture is also scanned over ssh://
#   http        set when a web server runs and the fixture is also scanned over
#               http://. port: where it listens. server: the exact Server header
#               it sends. access_log: its log file, when the log is not on the
#               container's standard output. The harness reads the log to see
#               what the scanner sent.
''')
# ssh fixtures: the client configuration CVE-2025-26465 reads
rep('''    files: [/etc/ssh/sshd_config, "/etc/ssh/sshd_config.d/*.conf"]
    full_package_db: true
''', '''    files: [/etc/ssh/sshd_config, "/etc/ssh/sshd_config.d/*.conf", /etc/ssh/ssh_config, "/etc/ssh/ssh_config.d/*.conf"]
    full_package_db: true
''')
rep('''    units: [ssh.service]
    files: [/etc/ssh/sshd_config, "/etc/ssh/sshd_config.d/*.conf"]
    state:
''', '''    units: [ssh.service]
    files: [/etc/ssh/sshd_config, "/etc/ssh/sshd_config.d/*.conf", /etc/ssh/ssh_config, "/etc/ssh/ssh_config.d/*.conf"]
    state:
''', 2)
client = '''      - name: openssh-client version
        argv: ["dpkg-query", "-W", "-f", "${Version}", "openssh-client"]
        equals: "%s"
      - name: VerifyHostKeyDNS is not set in any system-wide client file
        argv: ["sh", "-c", "grep -r -i '^[[:space:]]*VerifyHostKeyDNS' /etc/ssh || echo none"]
        equals: "none"
'''
rep('''      - name: Debian release
        argv: ["sh", "-c", ". /etc/os-release; echo $ID $VERSION_ID"]
        equals: "debian 12"
''', '''      - name: Debian release
        argv: ["sh", "-c", ". /etc/os-release; echo $ID $VERSION_ID"]
        equals: "debian 12"
''' + client % "1:9.2p1-2+deb12u2")
rep('''        argv: ["sshd", "-V"]
        contains: "OpenSSH_9.2,"
''', '''        argv: ["sshd", "-V"]
        contains: "OpenSSH_9.2,"
''' + client % "1:9.2p1-2+deb12u3")
rep('''        argv: ["sh", "-c", "grep -c -i '^[[:space:]]*LoginGraceTime' /etc/ssh/sshd_config || true"]
        equals: "0"
''', '''        argv: ["sh", "-c", "grep -c -i '^[[:space:]]*LoginGraceTime' /etc/ssh/sshd_config || true"]
        equals: "0"
''' + client % "1:9.2p1-2+deb12u2")
# nginx
rep('''    proves: affected upstream build 1.20.0 with a resolver directive
''', '''    proves: affected upstream build 1.20.0 with a resolver directive
    http: {port: 80, server: nginx/1.20.0}
''')
rep('''    proves: affected upstream build 1.20.0 with no resolver directive (one commented-out line as a trap)
''', '''    proves: affected upstream build 1.20.0 with no resolver directive (one commented-out line as a trap)
    http: {port: 80, server: nginx/1.20.0}
''')
rep('''    proves: fixed upstream build 1.20.1 with the same resolver directive
''', '''    proves: fixed upstream build 1.20.1 with the same resolver directive
    http: {port: 80, server: nginx/1.20.1}
''')
rep('''    proves: Debian 11 backport, binary says 1.18.0 (inside the upstream affected range) but the package is fixed
''', '''    proves: Debian 11 backport, binary says 1.18.0 (inside the upstream affected range) but the package is fixed
    http: {port: 8080, server: nginx/1.18.0, access_log: /var/log/nginx/access.log}
''')
rep('''        argv: ["sh", "-c", ". /etc/os-release; dpkg-query -W -f \\"$ID $VERSION_ID \\\\${Package} \\\\${Version}\\" nginx"]
        equals: "debian 10 nginx 1.20.0-1~buster"
''', '''        argv: ["sh", "-c", ". /etc/os-release; dpkg-query -W -f \\"$ID $VERSION_ID \\\\${Package} \\\\${Version}\\" nginx"]
        equals: "debian 10 nginx 1.20.0-1~buster"
      - name: Debian's own nginx-common is not installed
        argv: ["sh", "-c", "dpkg-query -W nginx-common 2>/dev/null || echo absent"]
        equals: "absent"
''')
rep('''        equals: "debian 11 nginx-light 1.18.0-6.1 nginx"
''', '''        equals: "debian 11 nginx-light 1.18.0-6.1 nginx"
      - name: no mp4 directive, only the mp4 entry of mime.types
        argv: ["sh", "-c", "nginx -T 2>/dev/null | grep -w mp4 | tr -s '[:space:]' ' '"]
        equals: "video/mp4 mp4;"
      - name: glibc is older than the CVE-2023-4911 fix
        argv: ["dpkg-query", "-W", "-f", "${Version}", "libc6"]
        equals: "2.31-13+deb11u2"
''')
p.write_text(s)
print("ok")
