"""A web site with the sources of the lists, made from the excerpts in fixtures/lists. For the tests of provaforge lists."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

from feedsite import FEEDS, Site

from provaforge import config, register
from provaforge.advisories.publishers import PUBLISHERS
from provaforge.lists.build import ECOSYSTEMS

LISTS = Path(__file__).resolve().parent / "fixtures" / "lists"
OSV, LOAD, RAW, IANA = "https://osv-vulnerabilities.storage.googleapis.com/", "https://codeload.github.com/", "https://raw.githubusercontent.com/", "https://www.iana.org/assignments/"
SUPPORT = "https://endoflife.date/api/v1/products/full"
VULNRICH = LOAD + "cisagov/vulnrichment/zip/refs/heads/develop"
GUEST = RAW + "MicrosoftDocs/azure-docs/HEAD/articles/cloud-services-extended-support/cloud-services-guestos-microsoft-security-response-center-releases.md"
LOCAL = RAW + "MicrosoftDocs/azure-stack-docs/HEAD/azure-local/security-update/security-update.md"
NODES = LOAD + "Azure/AKS/tar.gz/refs/heads/master"
OSCONFIG = LOAD + "microsoft/osconfig/tar.gz/refs/heads/main"
STIGS = LOAD + "microsoft/PowerSTIG/tar.gz/refs/heads/dev"
RULES = LOAD + "ComplianceAsCode/content/tar.gz/refs/heads/master"


def files_below(directory: str) -> dict[str, bytes]:
    root = LISTS / directory
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def zipped(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(zipfile.ZipInfo(name, (2026, 12, 25, 0, 0, 0)), data)
    return out.getvalue()


def tarred(files: dict[str, bytes], top: str = "project-main") -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(f"{top}/{name}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return out.getvalue()


def osv(ecosystem: str) -> dict[str, bytes]:
    return files_below(f"osv/{ecosystem}") if (LISTS / "osv" / ecosystem).is_dir() else {"GSD-2020-1.json": json.dumps({"id": "GSD-2020-1"}).encode()}


def notice(number: str, vendor: str, products: list[tuple[str, str, str]], cve: str, fix: str = "vendor_fix", day: str = "2026-12-01") -> bytes:
    """An invented notice in CSAF: products are (name, order number, text of the range)."""
    names = [
        {"category": "product_name", "name": name, "branches": [{"category": "product_version_range", "name": versions, "product": {
            "product_id": f"P-{n}", "name": f"{name} {versions}", **({"product_identification_helper": {"model_numbers": [model]}} if model else {})}}]}
        for n, (name, model, versions) in enumerate(products)
    ]  # fmt: skip
    ids = [f"P-{n}" for n in range(len(products))]
    return json.dumps({
        "document": {
            "csaf_version": "2.0", "title": "A notice", "category": "csaf_security_advisory", "publisher": {"name": vendor, "category": "vendor", "namespace": "https://example.org"},
            "references": [{"category": "self", "url": f"https://example.org/{number.lower()}"}], "tracking": {"id": number, "current_release_date": f"{day}T00:00:00Z"}, "notes": [],
        },
        "product_tree": {"branches": [{"category": "vendor", "name": vendor, "branches": names}]},
        "vulnerabilities": [{"cve": cve, "product_status": {"known_affected": ids}, "remediations": [{"category": fix, "details": "words of the maker", "product_ids": ids}]}],
    }).encode()  # fmt: skip


PLC, HMI = "SIMATIC S7-1500 CPU 1515-2 PN", "SIMATIC HMI Panel"


def notices() -> dict[str, bytes]:
    """The publishers of the list "industrial", each with one or two documents."""
    out = {}

    def feed(address: str, *documents: tuple[str, bytes]) -> None:
        base = address.rpartition("/")[0] + "/"
        entries = [{"id": name, "updated": "2026-12-02T00:00:00Z", "link": [{"rel": "self", "href": f"{base}{name}.json"}]} for name, _ in documents]
        out[address] = json.dumps({"feed": {"entry": entries}}).encode()
        out.update({f"{base}{name}.json": body for name, body in documents})

    feed(PUBLISHERS["siemens"].lists[0],
         ("ssa-1", notice("SSA-1", "Siemens", [(PLC, "6ES7515-2AM02-0AB0", "vers:intdot/<3.0.1"), (HMI, "", "<V7.1_SP2")], "CVE-2099-1001")),
         ("ssa-2", notice("SSA-2", "Siemens", [(PLC, "6ES7515-2AM02-0AB0", "vers:all/*")], "CVE-2099-1002", "no_fix_planned")))
    feed(PUBLISHERS["abb"].lists[0], ("a-1", notice("9AKK1", "ABB", [("ACS5000", "", "4.03.0<=5.06.1")], "CVE-2099-1003")))
    feed(PUBLISHERS["sick"].lists[0], ("sca-1", notice("SCA-1", "SICK AG", [("Lector", "", "<=the first 5 digits of the serial number 24031")], "CVE-2099-1004", "none_available")))
    for number, address in enumerate(PUBLISHERS["certvde"].lists):
        feed(address, (f"vde-{number}", notice(f"VDE-{number}", f"Maker {number}", [("Controller", "", ">=1.0|<2.0")], "CVE-2099-1005")))
    changes = PUBLISHERS["schneider"].lists[0]
    out[changes] = b'"2026/sevd-1.json","2026-12-02T00:00:00Z"\n'
    out[changes.replace("changes.csv", "2026/sevd-1.json")] = notice("SEVD-1", "Schneider Electric", [("Modicon M241", "", "<5.2.11.18")], "CVE-2099-1006")
    # CISA repeats the first notice of Siemens with an older range and has one of a maker without documents of its own.
    copy = notice("ICSA-1", "Siemens", [(PLC, "6ES7515-2AM02-0AB0", "vers:all/*")], "CVE-2099-1001", day="2026-11-01")
    other = notice("ICSA-2", "Tiny Pumps", [("Pump 5", "", "<= 1.5")], "CVE-2099-1007")
    out[PUBLISHERS["cisaot"].archive] = tarred({"csaf_files/OT/white/2026/icsa-1.json": copy, "csaf_files/OT/white/2026/icsa-2.json": other, "README.md": b"not read"}, "CSAF-develop")
    return out


def pages() -> dict[str, bytes]:
    """Every address "provaforge lists build" asks for, with its body."""
    out = {
        SUPPORT: (LISTS / "endoflife.json").read_bytes(),
        config.KEV_URL: (FEEDS / "kev.json").read_bytes(),
        VULNRICH: zipped({f"vulnrichment-develop/{k}": v for k, v in files_below("vulnrichment").items()} | {"vulnrichment-develop/README.md": b"not read"}),
        GUEST: (LISTS / "guestos.md").read_bytes(),
        LOCAL: (LISTS / "azurelocal.md").read_bytes(),
        NODES: tarred({f"vhd-notes/AKSWindows/{k}": v for k, v in files_below("nodes").items()} | {"vhd-notes/aks-ubuntu/x.txt": b"not read"}),
        OSV + "Bitnami/all.zip": zipped(osv("bitnami")),
        **{f"{OSV}{name}/all.zip": zipped(osv(name)) for name in ECOSYSTEMS},
        IANA + "service-names-port-numbers/service-names-port-numbers.csv": (LISTS / "ports.csv").read_bytes(),
        IANA + "enterprise-numbers/enterprise-numbers": (LISTS / "enterprise-numbers.txt").read_bytes(),
        IANA + "tls-parameters/tls-parameters.xml": (LISTS / "tls.xml").read_bytes(),
        IANA + "ssh-parameters/ssh-parameters.xml": (LISTS / "ssh.xml").read_bytes(),
        OSCONFIG: tarred(files_below("osconfig")),
        STIGS: tarred(files_below("powerstig")),
        RULES: tarred(files_below("complianceascode")),
        **notices(),
    }
    # The pages with the terms say the deciding sentence and something around it.
    for source in register.load().sources:
        if source.addresses and "sentence" in source.data["licence"]:
            out.setdefault(source.data["licence"]["address"], f"Terms.\n\n{source.data['licence']['sentence']}\n\nMore words.".encode())
    return out


def site() -> Site:
    return Site(pages())
