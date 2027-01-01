"""Rows about Windows, systems, programs and libraries on their way into a signed index: "provaforge bundle --prepared"."""

from __future__ import annotations

import gzip
import json
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import NOW, REPO_ROOT, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provaforge import cli, register, retired
from provaforge.approval import record as write_approval
from provaforge.approval import version_in_use
from provaforge.bundles import files, makers, told
from provaforge.bundles.build import REPORT, build
from provaforge.bundles.download import Downloads
from provaforge.bundles.model import FeedError
from provaforge.cvelist import texts
from provaforge.cvelist import write as cve_records
from provaforge.lists import use
from provaforge.microsoft import products
from provaforge.release import SigningKey, release
from provaforge.signing import sign_index
from provaforge.util import PipelineError, pretty_json, read_json, rfc3339

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
EXAMPLE = REPO_ROOT / "schema" / "testdata" / "makers"  # one file of each form, with invented flaws
EPMM = "rows/ivanti-epmm-all.jsonl.gz"
SERVER = "rows/windows-server-2025.jsonl.gz"
EXCHANGE = "rows/exchange-15.2-all.jsonl.gz"
LATER = "2026-12-24T18:00:00Z"


def documents(path: Path) -> list[dict]:
    """The lines of an example. The pages and the licences in its head are the ones that the programs write: the release takes no others."""
    lines = [json.loads(line) for line in gzip.decompress(path.read_bytes()).splitlines()]
    for head in (lines[0], *lines[0].get("more", [])):
        source = register.load().of_feed(head["feed"])
        if head["feed"] == makers.CVE_LIST:
            head["licence"] = cve_records.LICENCE
        elif head["feed"] == makers.MICROSOFT:
            head["licence"] = products.LICENCE
        else:
            head.update(url=source.data["address"], licence=source.licence, **({"attribution": source.attribution()} if head is not lines[0] else {}))
    return lines


def put(directory: Path, name: str, lines: list[dict]) -> None:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(files.pack(b"".join(files.dump(line) + b"\n" for line in lines)))


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", str(fake_provaset(tmp_path / "scanner")))
    for path in (EXAMPLE / "rows").glob("*.gz"):
        put(tmp_path / "work", f"rows/{path.name}", documents(path))
    (tmp_path / "content").mkdir()
    return tmp_path


def bundle(work, *directories, **options):
    downloads = Downloads(work / "downloads", offline=True)
    try:
        return build(work / "bundles", downloads=downloads, content=work / "content", only=(), prepared=[work / "work", *directories], now=NOW, **options)
    finally:
        downloads.close()


def sign(work, accepted=(), **options):
    """What "provaforge approve" writes after a person said yes, and the release that follows."""
    content = work / "content"
    write_approval(content, (work / "bundles" / REPORT).read_bytes(), "Jane Example", NOW.date(), list(accepted), version_in_use(content))
    return release(content, **{"key": DEV, "bundles": work / "bundles", "now": NOW, **options})


def change(work, name, edit, time=LATER):
    """Another copy of a file, from a later day."""
    lines = documents(EXAMPLE / name)
    lines[0]["feed_time"] = time
    edit(lines)
    put(work / "work", name, lines)


def test_every_form_gets_into_the_index(work, capsys):
    (work / "content" / "retired.json").write_bytes(pretty_json({"retired": [{"id": "example-router-1", "kind": "model", "name": "Example Router 1", "matches": ["ER-1"], "url": "https://example.org/end"}]}))
    summary = bundle(work)
    assert summary["gate"] == "passed" and set(summary["feeds"].values()) <= {"new"} | {v for k, v in summary["feeds"].items() if "missing" in v}
    done = sign(work)
    index = read_json(work / "content" / "index.json")
    assert (index["schema_version"], index["min_engine"], done["bundles"]) == ("1.4", "0.5.0", 6)
    assert {b["path"]: b["complete"] for b in index["bundles"]} == {f"rows/{p.name}": False for p in (EXAMPLE / "rows").glob("*.gz")}
    assert index["retired"][0]["id"] == "example-router-1"
    said = capsys.readouterr().err
    for source in ("Microsoft", "CVE", "Tomcat", "NVD"):  # every source of a header is named with what is owed to it
        assert source in said.split("the sources of this release", 1)[1], source
    # The separate step of the release job has the same tables before it.
    unsigned = work / "unsigned.json"
    unsigned.write_bytes(pretty_json({**index, "content_version": 2}))
    assert sign_index(unsigned, work / "content", DEV, now=NOW)["content_version"] == 2
    assert {"2099-0201", "2099-0101", "2099-0601"} <= use.covered(work / "content")


def test_the_scanner_pulls_what_was_signed(work, engine_tool, monkeypatch, tmp_path):
    monkeypatch.setenv("PROVASET_BIN", engine_tool)
    bundle(work)
    sign(work)
    trust = tmp_path / "trust"
    trust.mkdir()
    (trust / "k.json").write_bytes(pretty_json(DEV.public_document()))
    done = subprocess.run([engine_tool, "content", "pull", "--source", str(work / "content"), "--trust", str(trust), "--state", str(tmp_path / "state")], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_file_with_microsofts_own_list_wins(work, capsys):
    lines = documents(EXAMPLE / SERVER)
    lines[0] = {k: v for k, v in lines[0].items() if k in ("kind", "schema_version", "distro", "release", "ecosystem", "package_kind", "feed_time", "url", "line", "months")} | {"feed": "cve-list", "licence": "CVE Terms of Use"}
    lines[1:] = [{k: v for k, v in line.items() if k in ("package", "fixed", "undetermined")} for line in lines[1:]]
    put(work / "other", SERVER, lines)
    for order in ((work / "other",), ()):
        bundle(work, *order)
        assert next(e for e in read_json(work / "bundles" / "manifest.json")["bundles"] if e["path"] == SERVER)["feed"] == "msrc-cvrf"
    assert "the file from msrc-cvrf is taken, the one from cve-list is not" in capsys.readouterr().err
    put(work / "more", EPMM, documents(EXAMPLE / EPMM))
    with pytest.raises(PipelineError, match="One of the two has to go"):
        bundle(work, work / "more")


@pytest.mark.parametrize("name, edit, message", [
    (EPMM, lambda x: x[1]["ranges"][0].update(fixed="9 of November"), "is no version of the scheme ivanti"),
    (EPMM, lambda x: x[1]["ranges"][0].update(fixed="seven"), "is no version of the scheme ivanti"),
    (EPMM, lambda x: x[1]["ranges"][0]["ids"].reverse(), "not in order"),
    (EPMM, lambda x: x[1].update(package="another"), "it names the system"),
    (EPMM, lambda x: x[0].update(schema_version="1.0"), "no rows file of format 1.3"),
    (EPMM, lambda x: x[1].update(note="hello"), "note"),
    (EPMM, lambda x: x[0].update(feed="no-such-feed"), "no-such-feed"),
    ("rows/maker-example-all.jsonl.gz", lambda x: x[1:].reverse() or x.append(x.pop(1)), "not in order"),
    (SERVER, lambda x: x[2].update(fixed={"10.0.20348.1": ["2099-0101"]}), None),  # the scanner looks at the line of the build
])  # fmt: skip
def test_a_file_that_the_scanner_would_not_take(work, name, edit, message):
    lines = documents(EXAMPLE / name)
    edit(lines)
    put(work / "work", name, lines)
    if message is None:
        bundle(work)
        return
    with pytest.raises(PipelineError, match=message):
        bundle(work)
    assert not (work / "bundles").exists()


def test_what_a_new_file_changes_for_a_host(work):
    bundle(work)
    sign(work)

    def edit(lines):
        line = lines[1]
        line["ranges"][0]["ids"] = ["2099-0202"]  # 0201 is not affected any more, and its repair is still named
        line["listed"]["11.3.0.0"] = ["2099-0203"]  # one more affected version
        del line["undetermined"]

    change(work, EPMM, edit)
    change(work, SERVER, lambda x: (x[2]["fixed"].update({"10.0.26100.33650": ["2099-0103"]}), x[2]["fixed"].pop("10.0.26100.34029")))
    change(work, EXCHANGE, lambda x: x[2].update(fixed={"15.2.1748.36": ["2099-0301"]}))
    summary = bundle(work, accept_moves=[EPMM])  # it loses one of its four flaws
    text = (work / "bundles" / "report.md").read_text()
    lowered = text.split("## Every lowered row")[1].split("\n## ")[0]
    assert "CVE-2099-0201" in lowered and "affected from 12.5.0.0, fixed in 12.5.0.9" in lowered
    assert "CVE-2099-0103" in lowered and "was \"fixed in 10.0.26100.34029; a further step is needed\"" in lowered
    assert "0203" not in lowered and "0301" not in lowered
    assert "CVE-2099-0204" in text.split("## Every removed row")[1].split("\n## ")[0]
    assert f"| `{EPMM}` | 4 | 3 | 0 | 1 | 1 | 1 |" in text and f"| `{EXCHANGE}` | 4 | 4 | 0 | 0 | 0 | 1 |" in text
    assert summary["gate"] == "stopped"  # more than a tenth of so small a file
    with pytest.raises(PipelineError, match="Jane Example has not accepted that by name"):
        sign(work)
    sign(work, [EPMM, SERVER])  # a person has looked at the two files


def test_a_repair_that_came_out_hides_nothing():
    head = documents(EXAMPLE / EPMM)[0]
    old, new = (makers.Statements(EPMM, head, [{"package": "ivanti-epmm", "ranges": [{"introduced": "12.5.0.0", **fixed, "ids": ["2099-0201"]}]}]) for fixed in ({}, {"fixed": "12.5.0.9"}))
    key = ("ivanti-epmm", "2099-0201")
    assert told.less(old, new) == [] or told.less(old, new)[0].kind == "first fix"
    lower = makers.Statements(EPMM, head, [{"package": "ivanti-epmm", "ranges": [{"introduced": "12.5.0.0", "fixed": "12.5.0.7", "ids": ["2099-0201"]}]}])
    (one,) = told.less(new, lower)
    assert (one.package, one.cve, one.kind) == (*key, "weaker") and one.version in ("12.5.0.7", "12.5.0.8")
    assert told.less(lower, new) == []


def test_files_in_use_stay_when_the_new_ones_are_worse(work):
    bundle(work)
    sign(work)
    before = {e["path"]: e["sha256"] for e in read_json(work / "content" / "index.json")["bundles"]}
    change(work, EPMM, lambda x: None, time="2026-12-01T00:00:00Z")  # older
    change(work, SERVER, lambda x: x.pop(2))  # most of it is gone
    (work / "work" / EXCHANGE).unlink()
    summary = bundle(work)
    now = {e["path"]: e["sha256"] for e in read_json(work / "bundles" / "manifest.json")["bundles"]}
    assert now == before and summary["gate"] == "passed"
    said = " ".join(summary["feeds"].values())
    assert "the one in use from" in said and "it would shrink from 6 to 1 rows" in said and "no directory has it" in said
    # A run without the directories keeps all of them, and names nothing new.
    downloads = Downloads(work / "downloads", offline=True)
    build(work / "bundles", downloads=downloads, content=work / "content", only=(), now=NOW + timedelta(hours=1))
    assert {e["path"]: e["sha256"] for e in read_json(work / "bundles" / "manifest.json")["bundles"]} == before
    # A shrunk file that a person has looked at.
    bundle(work, accept_moves=[SERVER])
    assert next(e for e in read_json(work / "bundles" / "manifest.json")["bundles"] if e["path"] == SERVER)["records"] == 1


def test_a_file_from_the_future(work):
    change(work, EPMM, lambda x: None, time=rfc3339(NOW + timedelta(days=3)))
    with pytest.raises(PipelineError, match="in the future"):
        bundle(work)


def record(cve, **cna):
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED"}, "containers": {"cna": cna, "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}]}]}}


def test_titles_from_the_cve_list(work):
    archive = work / "records.jsonl"
    archive.write_text("".join(json.dumps(r) + "\n" for r in (
        record("CVE-2099-0201", title="Example of a flaw in a device", descriptions=[{"lang": "en", "value": "Longer text."}], references=[{"url": "https://example.org/a"}]),
        record("CVE-2099-0202", descriptions=[{"lang": "en", "value": "Only a description."}]),
        {**record("CVE-2099-0204", title="Scored by CVSS 4 only"), "containers": {"cna": {"title": "Scored by CVSS 4 only", "metrics": [{"cvssV4_0": {"baseScore": 9.3, "vectorString": "CVSS:4.0/AV:N", "baseSeverity": "CRITICAL"}}]}}},
        record("CVE-2099-0999", title="A flaw that no file names"),
        {"cveMetadata": {"cveId": "CVE-2099-0203", "state": "REJECTED"}, "containers": {"cna": {}}},
    )))
    assert texts.write(archive, [work / "work"]) == {str(work / "work"): 3}
    found = texts.read(work / "work")
    assert found["2099-0201"] == {"id": "2099-0201", "title": "Example of a flaw in a device", "cvss_v3": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "references": ["https://example.org/a"]}
    assert found["2099-0202"]["title"] == "Only a description."
    assert texts.text(json.loads(archive.read_text().splitlines()[2])) == {"id": "2099-0204", "title": "Scored by CVSS 4 only", "severity": "critical"}
    assert texts.read(work) == {}
    (work / "work" / texts.FILE).write_bytes(gzip.compress(b'{"id":"2099-0201","title":"x","exploit":"y"}\n'))
    with pytest.raises(FeedError, match="another form"):
        texts.read(work / "work")


@pytest.mark.parametrize("edit, message", [
    (lambda e: e.update(kind="house"), "house"),
    (lambda e: e.update(end_of_support="2026-02-30"), "is no day"),
    (lambda e: e.update(matches=["ER-1", "er-1"]), "is there twice"),
    (lambda e: e.pop("url"), "url"),
])  # fmt: skip
def test_the_table_of_what_is_without_support(tmp_path, edit, message):
    entry = {"id": "example-router-1", "kind": "model", "name": "Example Router 1", "matches": ["ER-1"], "end_of_support": "2020-01-01", "url": "https://example.org/end"}
    assert retired.load(tmp_path) == []
    (tmp_path / "retired.json").write_text(json.dumps({"retired": [entry]}))
    assert retired.load(tmp_path) == [entry]
    edit(entry)
    (tmp_path / "retired.json").write_text(json.dumps({"retired": [entry]}))
    with pytest.raises(PipelineError, match=message):
        retired.load(tmp_path)


def test_the_command(work, capsys):
    arguments = ["bundle", "--out", str(work / "bundles"), "--content", str(work / "content"), "--downloads", str(work / "downloads"), "--offline", "--only", "prepared", "--prepared", str(work / "work")]
    assert cli.main(arguments) in (0, 1)
    assert json.loads(capsys.readouterr().out)["bundles"] == 6


def test_a_program_that_breaks_off_does_not_look_like_one_that_is_done(work, capsys, monkeypatch):
    """1 is "done, and somebody has to look at it". A folder that nobody may write to, and a mistake of this program, are not that."""
    for error, code in ((PermissionError(13, "Permission denied", "/downloads/x"), 2), (KeyError("a mistake"), 3)):
        def broken(*args, **options):
            raise error

        monkeypatch.setattr("provaforge.bundles.build.build", broken)
        assert cli.main(["bundle", "--out", str(work / "bundles"), "--content", str(work / "content"), "--downloads", str(work / "downloads"), "--offline"]) == code
    assert "Permission denied" in capsys.readouterr().err
