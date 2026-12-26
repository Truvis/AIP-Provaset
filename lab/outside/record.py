#!/usr/bin/env python3
"""Makes the recordings of lab/recordings.

It starts one container with many servers per release (lab/outside/servers) in
a network of its own, asks the package manager in it for the truth, and puts
the questions of the scanner to each server once (internal/tools/fingerprints).
The truth never comes from the greeting. Container and network are removed at
the end, also after an error. An image that the script has built stays, unless
KEEP_IMAGES=no is set.

    python3 lab/outside/record.py [release ...]     # default: all below
"""

import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NET = "provaset-plf-record"
# name of the recordings, image, system, its version as people write it, maker
RELEASES = {
    "debian-12": ("debian:12", "Debian", "12", "Debian"),
    "debian-13": ("debian:13", "Debian", "13", "Debian"),
    "ubuntu-22.04": ("ubuntu:22.04", "Ubuntu", "22.04", "Canonical"),
    "ubuntu-24.04": ("ubuntu:24.04", "Ubuntu", "24.04", "Canonical"),
    "alpine-3.19": ("alpine:3.19.1", "Alpine Linux", "3.19", "Alpine Linux"),
    "alpine-3.21": ("alpine:3.21", "Alpine Linux", "3.21", "Alpine Linux"),
    "alpine-3.23": ("alpine:3.23", "Alpine Linux", "3.23", "Alpine Linux"),
}
# id, name, port, question, packages that can hold it
SERVERS = [
    ("openssh", "OpenSSH", 22, "listen", ["openssh-server", "openssh-server-common-default", "openssh"]),
    ("dropbear", "Dropbear", 2222, "listen", ["dropbear-bin", "dropbear"]),
    ("nginx", "nginx", 80, "web", ["nginx-light", "nginx-common", "nginx"]),
    ("nginx-tls", "nginx", 443, "web-tls", ["nginx-light", "nginx-common", "nginx"]),
    ("apache", "Apache HTTP Server", 8080, "web", ["apache2"]),
    ("lighttpd", "lighttpd", 8081, "web", ["lighttpd"]),
    ("vsftpd", "vsftpd", 21, "listen", ["vsftpd"]),
    ("proftpd", "ProFTPD", 2121, "listen", ["proftpd-core", "proftpd"]),
    ("postfix", "Postfix", 25, "listen", ["postfix"]),
    ("exim", "Exim", 25, "listen", ["exim"]),
    ("dovecot-pop3", "Dovecot", 110, "listen", ["dovecot-core", "dovecot"]),
    ("dovecot-imap", "Dovecot", 143, "listen", ["dovecot-core", "dovecot"]),
    ("mariadb", "MariaDB", 3306, "listen", ["mariadb-server-core", "mariadb-server-core-10.6", "mariadb-server-core-10.5", "mariadb"]),
    ("ippeveprinter", "", 631, "printer", ["cups-ipp-utils"]),
]
HIDDEN = {"openssh", "nginx", "apache", "lighttpd"}


def run(*args, check=True, **kw):
    r = subprocess.run(args, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise SystemExit(f"{' '.join(args[:4])} ...: {r.stderr.strip()[-600:]}")
    return r.stdout.strip()


def package(container, names):
    """Name and version of the first package that is installed."""
    for name in names:
        out = run("docker", "exec", container, "sh", "-c", f"dpkg-query -W -f '${{db:Status-Abbrev}}${{Version}}' {name} 2>/dev/null | grep '^ii' || apk list --installed --exact {name} 2>/dev/null || apk list -I {name} 2>/dev/null", check=False)
        if out.startswith("ii"):
            return name, out[2:].strip()
        m = re.search(re.escape(name) + r"-(\d\S*)", out)
        if m:
            return name, m.group(1)
    return None, None


def upstream(version):
    """1:9.2p1-2+deb12u3 is version 9.2p1 of its makers."""
    v = re.sub(r"^\d+:", "", version)
    v = re.sub(r"-r?\d[^-]*$", "", v)
    return re.sub(r"[+~](dfsg|ds|really).*$", "", v)


def build(release, image, tag):
    """Builds the image with the servers, unless it is there."""
    if run("docker", "images", "-q", tag):
        return
    if not run("docker", "images", "-q", image):
        run("docker", "pull", "-q", image)
    way = [f"--build-arg={k}={os.environ[k]}" for k in ("HTTP_PROXY", "HTTPS_PROXY") if os.environ.get(k)]
    ca = os.environ.get("LAB_CA", "/etc/ssl/certs/ca-certificates.crt")
    run("docker", "build", "-q", "--network", "host", "--build-arg", "BASE=" + image, *way, "--secret", "id=lab_ca,src=" + ca, "-t", tag, os.path.join(ROOT, "lab/outside/servers"))


def main():
    tool = os.environ.get("FINGERPRINTS", "")
    if not tool:
        tool = "/tmp/provaset-plf-fingerprints"
        run("go", "build", "-o", tool, "./internal/tools/fingerprints", cwd=ROOT)
    # ippeveprinter does not start without IPv6. The recording says when it got help.
    shim, noipv6 = [], ""
    if not os.path.exists("/proc/net/if_inet6"):
        library = "/tmp/provaset-plf-noipv6.so"
        run("cc", "-shared", "-fPIC", "-o", library, os.path.join(ROOT, "lab/outside/servers/noipv6.c"), "-ldl")
        shim, noipv6 = ["-v", library + ":/noipv6.so:ro"], "sockets for IPv6 made into ones for IPv4 (lab/outside/servers/noipv6.c), invented maker and model"
    run("docker", "network", "create", "--subnet", "172.30.77.0/24", NET)
    try:
        for release in sys.argv[1:] or RELEASES:
            image, system, version, maker = RELEASES[release]
            tag = "provaset-plf-servers:" + re.sub(r"[^a-z0-9]", "", release)
            build(release, image, tag)
            digest = run("docker", "image", "inspect", "-f", "{{index .RepoDigests 0}}", image)
            for hide in ("", "yes"):
                c = "provaset-plf-" + re.sub(r"[^a-z0-9]", "", release)
                run("docker", "run", "-d", "--rm", "--name", c, "--network", NET, "--dns", "127.0.0.1", "-v", os.path.join(ROOT, "lab/outside/servers/start.sh") + ":/start.sh:ro", *shim, "-e", "HIDE=" + hide, tag)
                try:
                    for _ in range(60):
                        if run("docker", "exec", c, "ls", "/tmp/ready", check=False):
                            break
                        time.sleep(1)
                    time.sleep(2)
                    address = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c)
                    for sid, name, port, question, packages in SERVERS:
                        pkg, v = package(c, packages)
                        if not pkg or hide and sid not in HIDDEN:
                            continue
                        truth = {"kind": "server", "maker": maker, "product": system, "version": version, "programs": [{"port": port, "product": name, "version": upstream(v), "package_version": v}]}
                        if not name:
                            truth = {"kind": "printer", "maker": "Example Maker", "product": "LaserThing 400", "version": "", "programs": []}
                        out = subprocess.run([tool, "record", "-address", address, "-ask", f"{question}:{port}", "-name", f"{sid}-{release}" + ("-hidden" if hide else ""),
                                              "-image", digest, "-package", f"{pkg} {v}", "-setting", "version switched off" if hide else noipv6 if not name and noipv6 else "as shipped",
                                              "-truth", json.dumps(truth), "-out", os.path.join(ROOT, "lab/recordings")], capture_output=True, text=True)
                        print((out.stdout or f"{sid}-{release}: {out.stderr}").strip(), flush=True)
                finally:
                    run("docker", "rm", "-f", c, check=False)
            if os.environ.get("KEEP_IMAGES") == "no":
                run("docker", "rmi", tag, check=False)
    finally:
        run("docker", "network", "rm", NET, check=False)


if __name__ == "__main__":
    main()
