"""Cut the excerpts in tests/fixtures/lists from downloaded files.

    python cut_lists.py <directory with the files named in FILES>

The excerpts keep the words and values of the publisher. Entries were left
out, and with them every name and address of a person, the texts of the STIG,
the columns about the CIS Benchmarks (one row keeps an invented number, so that
a test can see it go) and references that nothing here reads. Not part of the
test run.
"""

import csv
import io
import json
import re
import sys
import tarfile
import xml.etree.ElementTree as ElementTree
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
OUT = HERE / "lists"
FILES = "eol.json vulnrich.zip guestos.md azlocal.md aks.tgz bitnami.zip osv-npm.zip osv-PyPI.zip osv-NuGet.zip osv-Maven.zip ports.csv pen.txt tls.xml ssh.xml osconfig.tgz pstig.tgz cac.tgz".split()

PRODUCTS = {"postgresql": 6, "debian": 6, "ubuntu": 6, "windows-server": 4, "fortios": 3}
RECORDS = ["2024/6xxx/CVE-2024-6387", "2024/3xxx/CVE-2024-3400", "2021/44xxx/CVE-2021-44228"]
NOTES = ["2022/20348.4773.260210", "2022/20348.4893.260311", "2019/17763.8389.260210", "23H2/25398.2330.260513"]
OSV = {
    "bitnami.zip": ["BIT-kibana-2025-68422", "BIT-mastodon-2022-24307", "BIT-apache-2025-3891"],
    "osv-Maven.zip": ["GHSA-fx9p-2qvx-pgjv", "GHSA-jfh8-c2jp-5v3q", "MAL-2025-2552"],
    "osv-npm.zip": ["GHSA-fvx2-x7ff-fc56", "MAL-2025-185618"],
    "osv-PyPI.zip": ["GHSA-vx77-5pf4-c9wr"],
}
RULES = ["sshd_disable_root_login", "sysctl_net_ipv4_ip_forward", "banner_etc_issue_cis", "audit_rules_dac_modification_fchmodat", "service_telnet_disabled", "package_telnet_removed", "no_empty_passwords"]
SETTINGS = ["AfdDisableAddressSharing", "AllowLocalSystemNULLSessionFallback", "AuditAccountLockout", "UserRightsCreateSymbolicLinks", "EventLogMaxSizeApplication", "OverrideMinimumEnabledTLSVersionClient", "DeviceLockAccountLockoutPolicy"]
STIG_NAMES = ("allownullsessionfallback", "enabletranscripting", "smb1", "legalnoticetext")


def write(name: str, value: str) -> None:
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.rstrip("\n") + "\n", encoding="utf-8")
    print(f"{path.stat().st_size:8d} {path.relative_to(HERE)}")


def dump(value) -> str:
    return json.dumps(value, indent=1, ensure_ascii=False)


def end_of_support(source: Path) -> None:
    document = json.loads((source / "eol.json").read_bytes())
    kept = [p for p in document["result"] if p["name"] in PRODUCTS]
    for product in kept:
        product["releases"] = product["releases"][: PRODUCTS[product["name"]]]
    write("endoflife.json", dump({**document, "total": len(kept), "result": kept}))


def decisions(source: Path) -> None:
    with zipfile.ZipFile(source / "vulnrich.zip") as archive:
        for name in RECORDS:
            record = json.loads(archive.read(f"vulnrichment-develop/{name}.json"))
            adp = [{k: v for k, v in c.items() if k in ("title", "metrics", "problemTypes")} for c in record["containers"].get("adp", []) if c.get("title") == "CISA ADP Vulnrichment"]
            write(f"vulnrichment/{name}.json", dump({"dataType": record["dataType"], "cveMetadata": {"cveId": record["cveMetadata"]["cveId"], "state": record["cveMetadata"]["state"]}, "containers": {"adp": adp}}))


def windows(source: Path) -> None:
    text = (source / "guestos.md").read_text(encoding="utf-8")
    parts = re.split(r"(?m)^(?=## )", text)
    wanted = ("## December 2026", "## October 2026", "## March 2026", "## February 2026", "## May 2025", "## September 2018")
    write("guestos.md", "".join("\n".join(line for line in p.splitlines() if line.startswith(("## ", "|"))) + "\n\n" for p in parts if p.startswith(wanted)))
    local = (source / "azlocal.md").read_text(encoding="utf-8")
    write("azurelocal.md", "# Security updates for Azure Local\n\n" + "\n\n".join(line for line in local.splitlines() if "OS build **" in line))
    with tarfile.open(source / "aks.tgz") as archive:
        for name in NOTES:
            note = archive.extractfile(f"AKS-master/vhd-notes/AKSWindows/{name}.txt").read().decode("utf-8-sig")
            write(f"nodes/{name}.txt", "\n".join(line.rstrip() for line in note.splitlines() if re.match(r"\s*(System Info|OS |KB[0-9])", line)))


def records(source: Path) -> None:
    for archive_name, names in OSV.items():
        with zipfile.ZipFile(source / archive_name) as archive:
            for name in names:
                record = json.loads(archive.read(f"{name}.json"))
                kept = {k: record[k] for k in ("schema_version", "id", "modified", "withdrawn", "aliases", "summary") if k in record}
                kept["affected"] = [{**{k: a[k] for k in ("package", "ranges", "versions") if k in a}} for a in record["affected"]]
                kept["database_specific"] = {k: v for k, v in record.get("database_specific", {}).items() if k == "severity"}
                write(f"osv/{archive_name.removesuffix('.zip').removeprefix('osv-')}/{name}.json", dump(kept))
    with zipfile.ZipFile(source / "osv-NuGet.zip") as archive:
        for name in sorted(n for n in archive.namelist() if n.startswith("MAL-")):
            record = json.loads(archive.read(name))
            if not record["affected"][0]["package"]["name"].isascii():
                write(f"osv/NuGet/{name}", dump({"id": record["id"], "affected": [{k: a[k] for k in ("package", "ranges", "versions") if k in a} for a in record["affected"]]}))
                break
        name = next(n for n in sorted(archive.namelist()) if n.startswith("GHSA-") and json.loads(archive.read(n)).get("withdrawn"))
        record = json.loads(archive.read(name))
        write(f"osv/NuGet/{name}", dump({k: record[k] for k in ("id", "withdrawn")} | {"affected": []}))


def numbers(source: Path) -> None:
    rows = list(csv.reader(io.StringIO((source / "ports.csv").read_text(encoding="utf-8"), newline="")))
    wanted = [r for r in rows[1:] if (r[0], r[1]) in {("ssh", "22"), ("https", "443"), ("ipp", "631"), ("ipps", "631"), ("sql*net", "66"), ("airplay", ""), ("vrml-multi-use", "4200-4299"), ("", "0"), ("x11", "6000-6063")}]
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows([rows[0], *([*r[:4], "", "", "", "", r[8], "", "", ""] for r in wanted)])
    write("ports.csv", out.getvalue())
    lines = (source / "pen.txt").read_text(encoding="utf-8").splitlines()
    start = lines.index("| | | | ") if "| | | | " in lines else next(i for i, line in enumerate(lines) if line.startswith("| | | |"))
    text = lines[: start + 1]
    for number in ("0", "2", "9", "622", "8072", "12356"):
        at = lines.index(number, start)
        text += [number, lines[at + 1], "    Some Person", "      person&example.org"]
    write("enterprise-numbers.txt", "\n".join([*text, "End of Document"]))
    for name, tables in (("tls", {"tls-parameters-4": ("0x00,0x01", "0x13,0x01", "0xC0,0x2F", "0x00,0xFF", "0xC0,0xB4-FF"), "tls-parameters-8": ("23", "29", "1"), "tls-signaturescheme": ("0x0201", "0x0804")}),
                         ("ssh", {"ssh-parameters-16": ("diffie-hellman-group1-sha1", "curve25519-sha256", "rsa1024-sha1", "gss-*"), "ssh-parameters-17": ("aes128-ctr", "3des-cbc"), "ssh-parameters-18": ("hmac-sha2-256",), "ssh-parameters-19": ("ssh-rsa", "ssh-ed25519")})):
        ns = "{http://www.iana.org/assignments}"
        ElementTree.register_namespace("", ns[1:-1])
        old = ElementTree.parse(source / f"{name}.xml").getroot()
        new = ElementTree.Element(f"{ns}registry", {"id": old.get("id", "")})
        ElementTree.SubElement(new, f"{ns}updated").text = old.findtext(f"{ns}updated")
        for table in old.iter(f"{ns}registry"):
            if table.get("id") in tables:
                kept = ElementTree.SubElement(new, f"{ns}registry", {"id": table.get("id")})
                for record in table.findall(f"{ns}record"):
                    if (record.findtext(f"{ns}value") or "").strip() in tables[table.get("id")]:
                        entry = ElementTree.SubElement(kept, f"{ns}record")
                        for child in record:
                            if child.tag.removeprefix(ns) in ("value", "description", "rec", "recommended", "implement"):
                                ElementTree.SubElement(entry, child.tag).text = "".join(child.itertext())
        ElementTree.indent(new)
        write(f"{name}.xml", ElementTree.tostring(new, encoding="unicode"))


def settings(source: Path) -> None:
    with tarfile.open(source / "osconfig.tgz") as archive:
        for name in archive.getnames():
            short = name.partition("/")[2]
            if short.startswith("manifests/") and short.endswith(".yaml"):
                lines = archive.extractfile(name).read().decode().splitlines()
                blocks = re.split(r"(?m)^(?=  - name: )", "\n".join(lines))
                kept = [b for b in blocks[1:] if re.search(r"(?m)^  - name: (Audit Account Lockout|Turn on PowerShell Transcription|Bypass traverse checking|Accounts: Guest account status)$", b)]
                write(f"osconfig/{short}", blocks[0].rstrip("\n") + "\n" + "\n".join(b.rstrip("\n") for b in kept))
        for edition in ("2510", "2606"):
            raw = archive.extractfile(f"osconfig-main/security/SecurityBaseline_WindowsServer_2025-{edition}.csv").read().decode("utf-8-sig")
            rows = [r for r in csv.DictReader(io.StringIO(raw, newline="")) if r["Name"] in SETTINGS]
            for row in rows:
                row["CIS RuleID"], row["CIS Control"] = ("99.99.9", "Not Mapped") if row["Name"] == "AfdDisableAddressSharing" else ("", "")
            out = io.StringIO()
            writer = csv.DictWriter(out, list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows if edition == "2606" else rows[:1])
            write(f"osconfig/security/SecurityBaseline_WindowsServer_2025-{edition}.csv", out.getvalue())
    with tarfile.open(source / "pstig.tgz") as archive:
        for name in archive.getnames():
            match = re.fullmatch(r"[^/]+/(source/StigData/Processed/WindowsServer-(?:2016|2019|2022|2025)-(?:DC|MS)-([0-9.]+)\.xml)", name)
            if not match or not any(match.group(1).endswith(f"-{v}.xml") for v in ("2.10", "2.9", "3.8", "2.8", "1.1")):
                continue
            old = ElementTree.fromstring(archive.extractfile(name).read())
            new = ElementTree.Element("DISASTIG", {k: old.get(k, "") for k in ("version", "stigid", "fullversion")})
            seen = set()
            for group in old:
                kept = ElementTree.SubElement(new, group.tag)
                for rule in group.iter("Rule"):
                    kind = rule.get("dscresource")
                    named = rule.findtext("ValueName") or rule.findtext("Constant") or rule.findtext("Subcategory") or ""
                    if named.lower() not in STIG_NAMES and named not in ("SeChangeNotifyPrivilege", "SeTcbPrivilege", "Account Lockout") and (kind in seen or kind in ("Registry", "RegistryPolicyFile", "UserRightsAssignment", "AuditPolicySubcategory")):
                        continue
                    seen.add(kind)
                    entry = ElementTree.SubElement(kept, "Rule", {k: rule.get(k, "") for k in ("id", "severity", "dscresource")})
                    for tag in ("Ensure", "Key", "ValueName", "ValueData", "ValueType", "OrganizationValueRequired", "Constant", "Identity", "Force", "Subcategory", "AuditFlag"):
                        if rule.find(tag) is not None:
                            ElementTree.SubElement(entry, tag).text = rule.findtext(tag)
            ElementTree.indent(new)
            write(f"powerstig/{match.group(1)}", ElementTree.tostring(new, encoding="unicode"))
    with tarfile.open(source / "cac.tgz") as archive:
        for name in archive.getnames():
            if name.endswith("/rule.yml") and "/linux_os/" in name and name.split("/")[-2] in RULES:
                text = archive.extractfile(name).read().decode()
                text = re.sub(r"(?m)^ +cis[^\n]*\n", "", text)
                write(f"complianceascode/{name.partition('/')[2]}", text)


def main(source: str) -> None:
    where = Path(source)
    missing = [name for name in FILES if not (where / name).is_file()]
    if missing:
        raise SystemExit(f"not in {where}: {', '.join(missing)}")
    for step in (end_of_support, decisions, windows, records, numbers, settings):
        step(where)


if __name__ == "__main__":
    main(*sys.argv[1:])
