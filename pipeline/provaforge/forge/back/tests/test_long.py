"""A condition whose default depends on the version, for many packages: it has to fit into the scanner, and each change of it has to be tried."""

import json

from provaforge.forge import templates
from provaforge.forge.back import detection, steps
from provaforge.forge.back.scanner import ScannerError
from provaforge.forge.front import fill

from .helpers import form_of

KEY = "net.compression.compressors"
CARRIERS = [{"package": f"mongodb-{name}", "manager": manager, "epoch": "1" if name == "server-core" else None} for name in ("server-core", "org-server", "org-mongos", "enterprise-server") for manager in ("dpkg", "rpm")]


def check():
    return {"key": KEY, "op": "contains", "values": ["zlib"], "safe_values": [], "default": fill.known_default("mongod", KEY)}


def test_only_the_versions_in_which_the_default_opens_the_flaw_are_told_apart():
    """3,546 characters for MongoDB, and the scanner takes 2,000. Safe and not known are one answer for a check that never says "not exposed"."""
    short, whole = templates.when_not_set(check(), CARRIERS, may=False), templates.when_not_set(check(), CARRIERS)
    assert len(short) < 1600 < len(whole)
    assert "4.2" in short and "3.6" not in short and "4.1" not in short, short
    shut = check() | {"safe_values": ["snappy"]}
    assert ": false" in templates.when_not_set(shut, CARRIERS) or "? false" in templates.when_not_set(shut, CARRIERS), "a check that can say not exposed has to keep both"
    assert templates.when_not_set(shut, CARRIERS, may=False) == short


class Scanner:
    def __init__(self, wrong):
        self.wrong = wrong

    def ask(self, path, facts):
        raise ScannerError(self.wrong)


def test_a_copy_that_is_too_long_for_the_scanner_was_not_tried(tmp_path):
    """9 of 10 changes of the MongoDB check were "noticed", because the scanner could not read the copies at all."""
    form = form_of("server-setting")
    path = tmp_path / "x.json"
    path.write_text(json.dumps({"id": "CVE-2099-0001", "exposure": {"expr": "true"}, "applicability": {"rows": []}, "requires": [], "mitigations": [], "tests": [{"name": "a", "facts": {"pkg": {}}, "expect": {"verdict": "exposed"}}]}))
    got = steps.mutations(path, Scanner("evalmany: expression has 3546 characters, the limit is 2000"), form)
    assert got["changes"] and len(got["survived"]) == got["changes"] == got["refused"]
    other = steps.mutations(path, Scanner("evalmany: type error"), form)
    assert other["survived"] == [] and other["refused"] == other["changes"], "a copy that makes no sense is noticed by everybody"


def test_the_machines_of_a_maker_are_asked_for_each_range():
    """A distribution has one old version of MongoDB. Without the packages of the maker no test sees from which version on the default is open."""
    row = {"ecosystem": "deb", "distro": "debian", "release": "12", "package": "mongodb-org-server", "package_kind": "binary", "status": "fixed", "source": {"name": "x", "url": "https://example.org", "licence": "x"}}
    rows = [row | {"id": f"debian-12-mongodb-org-server-vendor-{n}", "introduced": low, "fixed": high} for n, (low, high) in enumerate((("3.6", "4.4.30"), ("7.0", "7.0.28")), 1)]
    form = form_of("server-setting")
    next(slot for slot in form["slots"] if slot["slot"] == "carriers")["value"] = [{"package": "mongodb-org-server", "manager": "dpkg", "epoch": None}]
    assert [(base.affected, base.fixed) for base in detection.bases_of_makers(form, rows)] == [("3.6", "4.4.30"), ("7.0", "7.0.28")]
    assert detection.bases_of_makers(form_of("server-setting"), rows) == [], "only packages that the form knows"
