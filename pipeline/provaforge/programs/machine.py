"""The files of a made-up machine that has a program in one version, for --prove of provaforge.attacked.

They have the form of the real ones (internal/collect/programtable.go says where each was
seen), cut down to what the scanner reads. The proof shows that the scanner finds the file,
reads the version and names the flaw. It shows nothing about a real installation: what was
tried on real programs stands in docs/LIMITS.md.
"""

from __future__ import annotations

import io
import json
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


def _site(path: str, form: str) -> Callable[[str], Files]:
    """A file below the directory that the web server of the machine serves."""
    return lambda v: {"etc/nginx/nginx.conf": b"http { }\n", "etc/nginx/conf.d/site.conf": b"server {\n  root /var/www/site;\n}\n", f"var/www/site/{path}": form.replace("%", v).encode()}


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
    "joomla": _site("administrator/manifests/files/joomla.xml", "<extension type=\"file\">\n\t<version>%</version>\n"),
    **{name: _site(f"administrator/components/com_{c}/{c}.xml", "<extension>\n\t<version>%</version>\n") for name, c in (
        ("joomla-jce", "jce"), ("joomla-sp-page-builder", "sppagebuilder"), ("joomla-icagenda", "icagenda"), ("joomla-page-builder-ck", "pagebuilderck"), ("joomla-balbooa-forms", "baforms"))},
    **{name: _site(f"wp-content/plugins/{f}", "<?php\n/*\n * Plugin Name: x\n * Version: %\n */\n") for name, f in (
        ("wordpress-social-warfare", "social-warfare/social-warfare.php"), ("wordpress-duplicator", "duplicator/duplicator.php"), ("wordpress-file-manager", "wp-file-manager/file_folder_manager.php"))},
    "wordpress": _site("wp-includes/version.php", "<?php\n$wp_version = '%';\n"),
    "roundcube": _site("program/include/iniset.php", "<?php\ndefine('RCMAIL_VERSION', '%');\n"),
    "glpi": _site("inc/define.php", "<?php\ndefine('GLPI_VERSION', '%');\n"),
    "owncloud": _site("version.php", "<?php\n$OC_VersionString = '%';\n$vendor = 'owncloud';\n"),
    "owncloud-graphapi": _site("apps/graphapi/appinfo/info.xml", "<info>\n<version>%</version>\n"),
    "collabora-code-server": _site("custom_apps/richdocumentscode/appinfo/info.xml", "<info>\n<version>%</version>\n"),
    "fuel-cms": _site("fuel/modules/fuel/config/fuel_constants.php", "<?php\ndefine('FUEL_VERSION', '%');\n"),
    "movable-type": _site("lib/MT.pm", "    (   $PRODUCT_NAME, $PRODUCT_CODE,   $PRODUCT_VERSION,\n        $RELEASE_VERSION_ID\n    )\n        = (\n        'Movable Type',   'MT',\n        '%',              '%',\n"),
    "sugarcrm": _site("sugar_version.php", "<?php\n$sugar_version      = '%';\n$sugar_flavor       = 'ENT';\n"),
    "manageengine-servicedesk-plus": _text("opt/ManageEngine/ServiceDesk/conf/buildInfo.xml", '<SERVICEDESK_DATA>\n\t<BUILD number="%"/>\n</SERVICEDESK_DATA>\n'),
    "manageengine-pam360": _manage("PAM360", "PAM360"),
    "manageengine-password-manager-pro": _manage("PMP", "PasswordManager Pro"),
    "manageengine-adselfservice-plus": _manage("ADSelfService Plus", "ADSelfService Plus"),
}  # fmt: skip


def _webapp(path: str, form: str) -> Callable[[str], Files]:
    """A file of an application inside of Tomcat."""
    return _text(f"usr/local/tomcat/webapps/{path}", form)


FILES |= {
    "nexus-repository": lambda v: {f"opt/sonatype/nexus/system/org/sonatype/nexus/assemblies/nexus-base-feature/{v}-01/nexus-base-feature-{v}-01-features.xml": b""},
    "mirth-connect": _text("opt/connect/extensions/http/destination.xml", '<connectorMetaData path="http">\n\t<mirthVersion>%</mirthVersion>\n'),
    "dotcms": lambda v: {f"usr/local/tomcat/webapps/ROOT/WEB-INF/lib/dotcms_{v}_999999.jar": b"", "usr/local/tomcat/webapps/ROOT/WEB-INF/felix/x": b""},
    "roller": _webapp("roller/WEB-INF/classes/roller-version.properties", "ro.version=%\n"),
    "wso2-api-manager": lambda v: {f"opt/wso2am-{v}/repository/conf/carbon.xml": b""},
    "wso2-identity-server": lambda v: {f"opt/wso2is-{v}/repository/conf/carbon.xml": b""},
    "jenkins-script-security": _text("var/lib/jenkins/plugins/script-security/META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nPlugin-Version: %\n"),
    "jenkins-workflow-cps": _text("var/lib/jenkins/plugins/workflow-cps/META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nPlugin-Version: %\n"),
}


def _maven(name: str, v: str) -> Files:
    return {f"usr/local/tomcat/webapps/app/WEB-INF/lib/{name.partition(':')[2]}-{v}.jar": b""}


def _pypi(name: str, v: str) -> Files:
    return {f"usr/local/lib/python3.12/site-packages/{name.replace('-', '_')}-{v}.dist-info/METADATA": f"Name: {name}\nVersion: {v}\n".encode()}


def _npm(name: str, v: str) -> Files:
    return {f"usr/local/lib/node_modules/{name}/package.json": f'{{\n  "name": "{name}",\n  "version": "{v}"\n}}\n'.encode()}


def _composer(name: str, v: str) -> Files:
    return {f"var/www/lib-{name.replace('/', '-')}/vendor/composer/installed.json": json.dumps({"packages": [{"name": name, "version": v}]}, indent=4).encode()}


LIBRARIES: dict[str, Callable[[str, str], Files]] = {"maven": _maven, "pypi": _pypi, "npm": _npm, "composer": _composer}


def key(kind: str, name: str) -> str:
    """The name of a program, or the kind and the name of a library."""
    return f"{kind} {name}".strip()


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
    "solarwinds-web-help-desk": lambda v: {"webhelpdesk": f"{v}.172-1"},
    "google-chrome": lambda v: {"google-chrome-stable": f"{v}-1"},
    "mongodb": lambda v: {"mongodb-org-server": v},
    "wazuh": lambda v: {"wazuh-manager": f"{v}-1"},
    "couchdb": lambda v: {"couchdb": f"{v}~bookworm"},
    "onlyoffice-document-server": lambda v: {"onlyoffice-documentserver": f"{v}-129"},
    "onlyoffice-workspace": lambda v: {"onlyoffice-communityserver": f"{v}.1989"},
    "omi": lambda v: {"omi": v},
    "artifactory": lambda v: {"jfrog-artifactory-pro": v},
    "zammad": lambda v: {"zammad": f"{v}-1781669454.9dc15acf.bookworm"},
    "zabbix": lambda v: {"zabbix-frontend-php": f"1:{v}-1+debian12"},
    "splunk": lambda v: {"splunk": v},
    "apisix": lambda v: {"apisix": f"{v}-0"},
    "acronis-backup-cpanel": lambda v: {"acronis-backup-cpanel": "{0}-{2}".format(*v.rpartition("."))},
}


def names() -> tuple[str, ...]:
    """The programs that the engine can read, in the order of their names."""
    return tuple(sorted(FILES.keys() | PACKAGES.keys()))


# How each program writes its version. Others have three numbers.
_THREE = r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"
FORMS = {
    "teamcity": r"(?:20[0-9]{2}|[1-9][0-9]?)\.[0-9]{1,2}(?:\.[1-9][0-9]?)?", "java": r"[5-8]\.0\.[1-9][0-9]{0,2}|(?:9|[1-9][0-9])\.0\.[0-9]{1,2}", "ofbiz": r"[0-9]{2}\.[0-9]{2}\.[0-9]{2}",
    "drupal": r"[4-7]\.[0-9]{1,2}|(?:[89]|1[0-9])\.[0-9]{1,2}\.[0-9]{1,2}", "nagiosxi": rf"{_THREE}|20[0-9]{{2}}R[1-9](?:\.[0-9]{{1,2}}){{0,2}}", "cpanel": r"11\.[0-9]{2,3}\.[0-9]\.[0-9]{1,3}",
    "centos-web-panel": r"[0-9]\.[0-9]\.[0-9]\.[0-9]{1,4}", "litespeed-cpanel-plugin": r"[0-9](?:\.[0-9]{1,2}){2,3}", "zimbra": r"[0-9]{1,2}\.[0-9]\.[0-9]{1,2}(?:-P[1-9][0-9]?)?",
    "jenkins": r"[12]\.[0-9]{1,4}(?:\.[1-9])?", "plex-media-server": r"[0-9]+(?:\.[0-9]+){3}", "webmin": r"[0-9]\.[0-9]{3}", "simplehelp": r"[4-9]\.[0-9]\.[0-9]{1,2}|6\.0-RC[0-9]",
    "google-chrome": r"[0-9]+(?:\.[0-9]+){3}", "omi": r"[0-9](?:\.[0-9]{1,2}){3}", "acronis-backup-cpanel": r"[0-9]\.[0-9]\.[0-9]\.[0-9]{2,4}", "joomla-jce": r"[0-9](?:\.[0-9]{1,2}){2,3}",
    "wordpress": r"[4-7]\.[0-9](?:\.[1-9][0-9]?)?",
    "wordpress-file-manager": r"[0-9]\.[0-9]{1,2}(?:\.[0-9]{1,2})?", "collabora-code-server": r"[0-9]{2}\.[0-9]{1,2}\.[0-9]{3}", "solarwinds-web-help-desk": r"[0-9]{2}\.[0-9]\.[0-9]{1,2}|20[0-9]{2}\.[0-9]",
    "dotcms": r"[0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9])?", **dict.fromkeys(("jenkins-script-security", "jenkins-workflow-cps"), r"[0-9]\.[0-9]{1,2}"),
    "tomcat": rf"{_THREE}|[0-9]+\.0\.0[.-]M[0-9]{{1,2}}", **{name: r"[0-9]{4,5}" for name in FILES if name.startswith("manageengine-")},
}  # fmt: skip


def fits(name: str, version: str) -> bool:
    """Whether the program could write a version like this."""
    return re.fullmatch(FORMS.get(name, r"[0-9]+(?:\.[0-9]+){2,3}" if " " in name else _THREE), version) is not None


def before(version: str) -> list[str]:
    """Versions in front of one that has a repair: 2023.05.3 for 2023.05.4, 8.7.9 for 8.8.0, 5.5.7 for 5.5.8. The bound
    itself is tried with three numbers too, because some sources write 1.2 for 1.2.0."""
    out = [version]
    for text in dict.fromkeys((version, version + ".0" if re.fullmatch(r"[0-9]+\.[0-9]+", version) else version)):
        parts = re.split(r"([0-9]+)", text)
        for n in range(len(parts) - 2, 0, -2):
            number = int(parts[n])
            if number > 0:
                below = [*parts[:n], str(number - 1).zfill(len(parts[n])), *(p if m % 2 else "9" for m, p in enumerate(parts[n + 1 :], 1))]
                out.append("".join(below))
                break
        out.append(text)
    return list(dict.fromkeys(out))


def write(root: Path, programs: dict[str, str]) -> None:
    """A Debian 12 with these programs. The package list is there, and the programs of a package stand in it."""
    packages: Packages = {"base-files": "12.4+deb12u5"}
    files: Files = {"etc/os-release": b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n'}
    for name, version in programs.items():
        kind, _, library = name.partition(" ")
        if library:
            files.update(LIBRARIES[kind](library, version))
        elif name in PACKAGES:
            packages.update(PACKAGES[name](version))
        else:
            files.update(FILES[name](version))
    if any(name.startswith("composer ") for name in programs):
        files |= {"etc/nginx/nginx.conf": b"http { }\n", "etc/nginx/conf.d/libraries.conf": "".join(
            f"server {{\n  root /{path.partition('/vendor/')[0]};\n}}\n" for path in files if path.endswith("/vendor/composer/installed.json")).encode()}  # fmt: skip
    files["var/lib/dpkg/status"] = "".join(f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v}\nDescription: made for a test\n\n" for n, v in sorted(packages.items())).encode()
    files["var/lib/dpkg/info/base-files.list"] = b"/.\n/etc\n"  # nothing of the programs belongs to a package
    for path, content in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(content)
