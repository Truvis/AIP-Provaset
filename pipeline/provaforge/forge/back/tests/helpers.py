"""Rows and a scanner for the tests of the back half."""

import os

import pytest

from provaforge.forge import contracts
from provaforge.forge.back import machine

NOW = "2026-12-25T00:00:00Z"
BINARY = os.environ.get("PROVASET_BIN", "").strip()
needs_scanner = pytest.mark.skipif(not BINARY, reason="PROVASET_BIN names no scanner")

READY = ["package-only", "service-used", "listening-service", "server-setting", "file-setting", "setting-combination", "fix-by-setting", "rule-text", "related-directives", "server-role",
         "program-module", "kernel-module", "kernel-setting"]


def row(release, fixed, *, package="exampled", binaries=None, distro="debian", ecosystem="deb", status="fixed", **more):
    return {"id": f"{distro}-{release}", "ecosystem": ecosystem, "distro": distro, "release": release, "package": package, "package_kind": "source", "binaries": binaries, "introduced": None,
            "fixed": fixed, "status": status, "source": {"name": "x", "url": "https://example.org/", "licence": "none"}} | more


def rows_for(form):
    carriers = machine.slots_of(form).get("carriers") or [{"package": "exampled", "manager": "dpkg", "epoch": None}]
    names = [c["package"] for c in carriers if c["manager"] == carriers[0]["manager"]]
    epoch = f"{carriers[0]['epoch']}:" if carriers[0]["epoch"] else ""
    versions = ("6.1.90-1", "6.12.30-1") if names[0] == "linux" else ("5.7-2+deb12u4", "6.13-2+deb13u1")
    return [row(release, epoch + version, package=names[0], binaries=None if names[0] == "linux" else names) for release, version in zip(("12", "13"), versions)]


def form_of(shape, *, complete=True):
    form = contracts.example_form(shape)
    form["complete_statement"]["value"] = complete
    return form


def scanner():
    from provaforge.forge.back.scanner import Scanner

    return Scanner(BINARY)
