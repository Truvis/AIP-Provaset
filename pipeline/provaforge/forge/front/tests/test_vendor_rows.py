"""Rows for the packages of a maker. The entries are those of real CVE records, read on 2026-12-26."""

import os

import pytest

from provaforge import schemas
from provaforge.forge.front import other_builds, vendor_rows
from provaforge.rows import ROW_REF
from provaforge.util import write_json

MONGO = [{"product": "MongoDB Server", "defaultStatus": "unaffected", "versions": [
    {"lessThan": "8.0.17", "status": "affected", "version": "8.0"}, {"lessThan": "7.0.28", "status": "affected", "version": "7.0"}, {"lessThan": "4.4.30", "status": "affected", "version": "4.4"},
    {"status": "affected", "version": "4.2"}, {"status": "affected", "version": "4.0"}, {"status": "affected", "version": "3.6"}]}]
GRAFANA = [{"product": "grafana", "versions": [{"status": "affected", "version": ">= 8.0.0, < 8.1.6"}, {"status": "affected", "version": "< 7.5.11"}]}]
MOBY = [{"product": "moby", "versions": [{"version": ">= 26.0.0, <= 26.0.2", "status": "affected"}, {"version": ">= 27.0.0, <= 27.0.3", "status": "affected"}, {"version": "= 27.1.0", "status": "affected"}]}]


class Record:
    def __init__(self, affected):
        self.affected = affected


@pytest.mark.parametrize("affected,names,wanted", [
    (MONGO, ["mongodb server"], [("3.6", "4.4.30"), ("7.0", "7.0.28"), ("8.0", "8.0.17")]),  # 3.6 to 4.2 have no fix, so they end with the one of 4.4
    (GRAFANA, ["grafana"], [(None, "7.5.11"), ("8.0.0", "8.1.6")]),
    (MOBY, ["moby"], [("26.0.0", "26.0.3"), ("27.0.0", "27.0.4"), ("27.1.0", "27.1.1")]),
    ([{"product": "x", "versions": [{"version": "2.4.0", "lessThanOrEqual": "2.4.55", "status": "affected"}]}], ["x"], [("2.4.0", "2.4.56")]),
    ([{"product": "x", "versions": [{"version": "3.0", "status": "affected"}]}], ["x"], [("3.0", None)]),
    ([{"product": "x", "versions": [{"version": "R36", "lessThan": "R36 P3", "status": "affected"}]}], ["x"], []),
    ([{"product": "x", "defaultStatus": "affected", "versions": [{"version": "3.0", "status": "affected"}]}], ["x"], []),
])
def test_the_ranges_of_a_record(affected, names, wanted):
    found, notes = vendor_rows.spans(affected, names)
    assert found == wanted and bool(notes) == (wanted == [])


def test_the_rows_fit_the_schema_and_keep_away_from_those_of_a_feed():
    rows, notes = vendor_rows.rows_for(Record(MONGO), "CVE-2025-14847")
    assert all(schemas.schema_errors(ROW_REF, r) == [] for r in rows) and len({r["id"] for r in rows}) == len(rows) and len(notes) == 1
    assert all(vendor_rows.is_vendor(r) and not other_builds.is_second(r) for r in rows)
    feed = [rows[0] | {"id": "debian-10", "introduced": None, "fixed": "1-1"}]
    kept = vendor_rows.add(feed, rows)
    assert kept[0] is feed[0] and not [r for r in kept[1:] if (r["release"], r["package"], r["distro"]) == ("10", rows[0]["package"], "debian")]
    assert vendor_rows.add(kept, rows) == kept
    assert vendor_rows.rows_for(Record([{"product": "n/a", "versions": [{"version": "n/a", "status": "affected"}]}]), "CVE-2023-51764") == ([], [])


@pytest.mark.skipif(not os.environ.get("PROVASET_BIN"), reason="PROVASET_BIN names no scanner")
@pytest.mark.parametrize("record,os_,package,version,wanted", [
    (MONGO, ("debian", "12"), "mongodb-org-server", "7.0.26", "exposed"), (MONGO, ("debian", "12"), "mongodb-org-server", "7.0.28", "version_unknown"),
    (MONGO, ("debian", "10"), "mongodb-org-server", "4.2.25", "exposed"), (MONGO, ("rhel", "9"), "mongodb-enterprise-server", "0:8.0.16-1.el9", "exposed"),
    (MONGO, ("rhel", "9"), "mongodb-enterprise-server", "0:8.0.17-1.el9", "not_affected"),
    (MOBY, ("debian", "12"), "docker-ce", "5:27.1.0-1~debian.12~bookworm", "exposed"), (MOBY, ("debian", "12"), "docker-ce", "5:27.1.1-1~debian.12~bookworm", "not_affected"),
    (MOBY, ("rhel", "9"), "docker-ce", "3:26.0.2-1.el9", "exposed"), (MOBY, ("ubuntu", "22.04"), "moby-engine", "27.0.3-ubuntu22.04u1", "exposed"),
    (GRAFANA, ("debian", "12"), "grafana-enterprise", "8.0.7", "exposed"), (GRAFANA, ("debian", "12"), "grafana-enterprise", "8.1.6", "version_unknown"),
])
def test_the_scanner_reads_them(tmp_path, record, os_, package, version, wanted):
    """Cause 7: 40 open machines with such a package got no answer at all.

    A deb whose version has no revision looks like a package of the distribution itself, so the scanner does not say that
    the repaired one is clean (work order wo-deb-without-revision). That is a missing answer and no wrong one."""
    from provaforge.forge.back.scanner import Scanner

    rows, _ = vendor_rows.rows_for(Record(record), "CVE-2099-0001")
    path = tmp_path / "CVE-2099-0001.json"
    write_json(path, other_builds._version_only(rows))
    rpm = os_[0] == "rhel"
    facts = {"os": {"id": os_[0], "version_id": os_[1], "family": "rhel" if rpm else "debian"}, "product": {}, "unknown": [],
             "pkg": {package: {"version": version, "source": package, "manager": "rpm" if rpm else "dpkg", "arch": "x86_64" if rpm else "amd64", "vendor": "the maker"}}}
    assert Scanner(os.environ["PROVASET_BIN"]).ask_one(path, facts) == wanted
