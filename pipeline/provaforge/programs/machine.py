"""The files of a made-up machine that has a program in one version, for --prove of provaforge.attacked.

They have the form of the real ones (internal/collect/programtable.go says where each was
seen), cut down to what the scanner reads. The proof shows that the scanner finds the file,
reads the version and names the flaw. It shows nothing about a real installation: what was
tried on real programs stands in docs/LIMITS.md.
"""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from typing import Callable

Files = dict[str, bytes]  # path -> content
Packages = dict[str, str]  # name -> version


def _jar(**members: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in members.items():
            archive.writestr(name.replace("__", "/"), text)
    return out.getvalue()


def _java(v: str) -> Files:
    major, _, rest = v.partition(".")
    minor, _, update = rest.partition(".")
    if int(major) < 7:
        return {f"usr/java/jdk{major}/jre/lib/jce.jar": _jar(**{"META-INF/MANIFEST.MF": f"Manifest-Version: 1.0\nImplementation-Version: 1.{major}.{minor or 0}_{int(update or 0):02d}\n\n"})}
    name = f"1.{major}.{minor or 0}" + (f"_{int(update):02d}" if update and update != "0" else "") if int(major) < 9 else v
    return {f"usr/java/jdk{major}/release": f'JAVA_VERSION="{name}"\n'.encode()}


def _drupal(v: str) -> Files:
    web = {"etc/nginx/nginx.conf": b"http { }\n", "etc/nginx/conf.d/site.conf": b"server {\n  root /var/www/site;\n}\n"}
    if v.count(".") == 1:
        return {**web, "var/www/site/includes/bootstrap.inc": f"<?php\ndefine('VERSION', '{v}');\n".encode()}
    return {**web, "var/www/site/core/lib/Drupal.php": f"<?php\nclass Drupal {{\n  const VERSION = '{v}';\n}}\n".encode()}


def _papercut(v: str) -> Files:
    major, minor, patch = (v.split(".") + ["0", "0"])[:3]
    return {"home/papercut/server/version.txt": f"[version]\nversion-major={major}\nversion-minor={minor}\nversion-patch={patch}\n".encode()}


def _cyberpanel(v: str) -> Files:
    version, _, build = v.rpartition(".")
    return {"usr/local/CyberCP/version.txt": f'{{"version":"{version}","build":{build}}}'.encode()}


def _text(path: str, form: str, **beside: str) -> Callable[[str], Files]:
    """A file that holds the version, and empty files beside it."""
    return lambda v: {path: form.replace("%", v).encode(), **{name: text.encode() for name, text in beside.items()}}


def _manage(directory: str, product: str) -> Callable[[str], Files]:
    return _text(f"opt/ManageEngine/{directory}/conf/product.conf", f"product.name=ManageEngine {product}\nproduct.build_number=%\n")


FILES: dict[str, Callable[[str], Files]] = {
    "confluence-data-center": _text("opt/atlassian/confluence/confluence/META-INF/maven/com.atlassian.confluence/confluence-webapp/pom.properties", "artifactId=confluence-webapp\nversion=%\n"),
    "teamcity": lambda v: {
        "opt/teamcity/bin/teamcity-server.sh": b"",
        "opt/teamcity/webapps/ROOT/WEB-INF/lib/build-version.jar": _jar(**{"serverVersion.properties.xml": f'<properties><entry key="Display_Version">{v}</entry></properties>'}),
    },
    "papercut": _papercut,
    "simplehelp": _text("opt/SimpleHelp/startup.log", "[SimpleHelp] Server Version v%\n", **{"opt/SimpleHelp/serverstart.sh": ""}),
    "java": _java,
    "tomcat": _text("opt/tomcat/RELEASE-NOTES", "                     Apache Tomcat Version %\n", **{"opt/tomcat/lib/catalina.jar": ""}),
    "ofbiz": lambda v: {f"opt/apache-ofbiz-{v}/framework/base/config/x": b"", f"opt/apache-ofbiz-{v}/VERSION": v.rpartition(".")[0].encode()},
    "drupal": _drupal,
    "nagiosxi": _text("usr/local/nagiosxi/var/xiversion", "full=%\n"),
    "cpanel": _text("usr/local/cpanel/version", "%\n"),
    "centos-web-panel": _text("usr/local/cwpsrv/htdocs/resources/admin/include/version.php", '<?php\n$webpanel_version = "%";\n?>\n'),
    "cyberpanel": _cyberpanel,
    "pi-hole-web": _text("etc/pihole/localversions", "v4.3.2 v% v4.3.1"),
    "litespeed-cpanel-plugin": _text("usr/local/cpanel/base/frontend/jupiter/ls_web_cache_manager/VERSION", "%"),
    "manageengine-servicedesk-plus": _text("opt/ManageEngine/ServiceDesk/conf/buildInfo.xml", '<SERVICEDESK_DATA>\n\t<BUILD number="%"/>\n</SERVICEDESK_DATA>\n'),
    "manageengine-pam360": _manage("PAM360", "PAM360"),
    "manageengine-password-manager-pro": _manage("PMP", "PasswordManager Pro"),
    "manageengine-adselfservice-plus": _manage("ADSelfService Plus", "ADSelfService Plus"),
}  # fmt: skip


def _zimbra(v: str) -> str:
    version, _, patch = v.partition("-P")
    return f"{version}.1700000000" + (f".p{patch}" if patch else "") + "-1.u20"


PACKAGES: dict[str, Callable[[str], Packages]] = {
    "zimbra": lambda v: {"zimbra-patch": _zimbra(v)},
    "gitlab": lambda v: {"gitlab-ee": f"{v}-ee.0"},
    "jenkins": lambda v: {"jenkins": v},
    "plex-media-server": lambda v: {"plexmediaserver": f"{v}-c67dce28e"},
    "elasticsearch": lambda v: {"elasticsearch": v},
    "kibana": lambda v: {"kibana": v},
    "webmin": lambda v: {"webmin": v},
    "aspera-faspex": lambda v: {"ibm-aspera-faspex": f"{v}-1"},
}


def names() -> tuple[str, ...]:
    """The programs that the engine can read, in the order of their names."""
    return tuple(sorted(FILES.keys() | PACKAGES.keys()))


def places(version: str, scheme: str) -> str:
    """A version with as many numbers as the program writes: "8.0" is 8.0.0 for Confluence."""
    return version + ".0" if scheme in ("early2", "drupal", "zimbra") and re.fullmatch(r"[0-9]+\.[0-9]+", version) and not (scheme == "drupal" and int(version.split(".")[0]) < 8) else version


def write(root: Path, programs: dict[str, str]) -> None:
    """A Debian 12 with these programs. The package list is there, and the programs of a package stand in it."""
    packages: Packages = {"base-files": "12.4+deb12u5"}
    files: Files = {"etc/os-release": b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n'}
    for name, version in programs.items():
        if name in PACKAGES:
            packages.update(PACKAGES[name](version))
        else:
            files.update(FILES[name](version))
    files["var/lib/dpkg/status"] = "".join(f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v}\nDescription: made for a test\n\n" for n, v in sorted(packages.items())).encode()
    files["var/lib/dpkg/info/base-files.list"] = b"/.\n/etc\n"  # nothing of the programs belongs to a package
    for path, content in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(content)
