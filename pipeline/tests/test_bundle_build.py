"""provaforge bundle from end to end: files, manifest, change report and gate, and what happens when a feed fails."""

from __future__ import annotations

import gzip
import json
import re
import subprocess
import tracemalloc

import pytest
from conftest import NOW, fake_provaset
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from feedsite import ATTACK, DEBIAN, FEEDS, KEV, LATEST, NEW, OLD, REDHAT, RELEASES, Site, UBUNTU, few_are_enough, load, pages, redhat_files, tar, ubuntu_files

from provaforge import cli, config, schemas
from provaforge.approval import record, version_in_use
from provaforge.bundles import attacks, files, report, summary
from provaforge.bundles.build import MANIFEST, REPORT, build, load_previous
from provaforge.bundles.model import FeedError, ReleaseRows
from provaforge.feeds import alpine
from provaforge.release import SigningKey, release
from provaforge.util import PipelineError, pretty_json, read_json, sha256_hex, utc_now

DEV = SigningKey("dev-test", Ed25519PrivateKey.from_private_bytes(bytes(range(32))))
ALPINE = config.ALPINE_SECDB_URL


@pytest.fixture(autouse=True)
def small_feeds(monkeypatch):
    few_are_enough(monkeypatch)


@pytest.fixture
def site():
    return Site(pages())


@pytest.fixture
def run(tmp_path, site):
    """run() builds with the stand-in site. content is the release in use, empty at first."""
    content = tmp_path / "content"
    content.mkdir()

    def go(out="out", **options):
        downloads = site.downloads(tmp_path / "downloads")
        return build(tmp_path / out, downloads=downloads, content=content, releases=RELEASES, now=NOW, **options)

    go.content = content
    go.out = tmp_path / "out"
    return go


def sign(run, tmp_path, name="Jane Example", accepted=()):
    """Release what lies in out, after a person has read the report."""
    record(run.content, (run.out / REPORT).read_bytes(), name, NOW.date(), list(accepted), version_in_use(run.content))
    return release(run.content, key=DEV, bundles=run.out, provaset_bin=str(fake_provaset(tmp_path / "scanner")), now=NOW)


def lines(directory, path):
    return [json.loads(line) for line in gzip.decompress((directory / path).read_bytes()).decode().splitlines()]


def line(directory, path, package, module=None):
    return next(i for i in lines(directory, path)[1:] if i["package"] == package and i.get("module") == module)


def entry(directory, path):
    return next(e for e in read_json(directory / MANIFEST)["bundles"] if e["path"] == path)


def tree(directory):
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


def edit(site, url, change, modified=NEW):
    document = json.loads(site.bodies[url])
    change(document)
    site.put(url, json.dumps(document).encode(), modified)


# --- the files -------------------------------------------------------------------------------


def test_a_first_batch(run):
    summary = run()
    assert summary["gate"] == "passed" and summary["stops"] == [] and set(summary["feeds"].values()) == {"new"}
    manifest = read_json(run.out / MANIFEST)
    paths = [e["path"] for e in manifest["bundles"]]
    assert "rows/debian-12.jsonl.gz" in paths and "rows/rhel-9.2.jsonl.gz" in paths and paths[-6] == "signals.json.gz"
    assert paths[-5:] == [f"attacks/{name}.jsonl.gz" for name in ("cisa-kev", "cisa-ssvc", "ctid-kev", "cve-records", "mitre-attack")]
    assert sorted(tree(run.out)) == sorted([*paths, MANIFEST, REPORT])
    for item in manifest["bundles"]:
        assert schemas.schema_errors(schemas.INDEX_REF + "#/$defs/bundle", item) == [], item["path"]
        packed = (run.out / item["path"]).read_bytes()
        raw = gzip.decompress(packed)
        assert (item["size"], item["raw_size"], item["sha256"]) == (len(packed), len(raw), sha256_hex(packed))
        assert "batch" not in item  # nobody approved anything yet
        assert packed[4:8] == bytes(4) and packed[3] == 0  # no time and no name in the gzip header


def test_every_line_fits_the_schema_and_the_format(run):
    run()
    for item in read_json(run.out / MANIFEST)["bundles"]:
        raw = gzip.decompress((run.out / item["path"]).read_bytes()).decode("utf-8")
        if item["kind"] == "signals":
            assert schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/signals", json.loads(raw)) == []
            continue
        if item["kind"] == "attacks":
            header, *found = (json.loads(one) for one in raw.splitlines())
            assert schemas.schema_errors(schemas.ATTACKS_REF + "#/$defs/header", header) == [] and len(found) == item["records"]
            for one in found:
                assert schemas.schema_errors(schemas.ATTACKS_REF + "#/$defs/" + attacks.LINES[item["feed"]], one) == [], (item["path"], one)
            continue
        head, *rest = raw.splitlines()
        assert raw.endswith("\n") and len(rest) == item["records"] and "\n\n" not in raw
        assert schemas.schema_errors(f"{schemas.BUNDLE_REF}#/$defs/{item['kind']}_header", json.loads(head)) == []
        for text in rest:
            assert schemas.schema_errors(f"{schemas.BUNDLE_REF}#/$defs/{item['kind']}_line", json.loads(text)) == [], text
            assert text == json.dumps(json.loads(text), ensure_ascii=False, separators=(",", ":"))
        keys = [(i.get("package", i.get("id")), i.get("module", "")) for i in map(json.loads, rest)]
        assert keys == sorted(keys) and len(set(keys)) == len(keys)


def test_the_scanner_reads_every_file_and_skips_no_line(run, engine_tool, tmp_path):
    run()
    manifest = read_json(run.out / MANIFEST)
    statements = 0
    for item in manifest["bundles"]:
        (tmp_path / "entry.json").write_bytes(pretty_json(item))
        done = subprocess.run([engine_tool, "bundle", str(tmp_path / "entry.json"), str(run.out / item["path"])], capture_output=True, text=True, check=False)
        assert done.returncode == 0, f"{item['path']}: {done.stderr}"
        answer = json.loads(done.stdout)
        assert answer["skipped"] is None, item["path"]
        if item["kind"] == "rows":
            assert answer["rows"] == len(files.read_rows(run.out, item))
            statements += answer["rows"]
    assert statements > 100


def test_the_real_cases_in_the_files(run):
    run()
    out = run.out
    assert "2026-123158" in line(out, "rows/debian-12.jsonl.gz", "openssh")["not_affected"]
    assert {k: v for k, v in line(out, "rows/ubuntu-22.04.jsonl.gz", "libxmltok").items() if k != "published"} == {"package": "libxmltok", "fixed_subscription": {"1.2-4ubuntu0.22.04.1~esm4": ["2015-1283"]}}
    assert lines(out, "rows/ubuntu-22.04.jsonl.gz")[0]["subscription"] == "Ubuntu Pro"
    php = line(out, "rows/rhel-8.jsonl.gz", "php", "php:7.2")
    assert php["fixed"] == {"0:7.2.11-4.module+el8.1.0+4555+f5cb8e18": ["2019-11043"]}
    assert not any(i.get("package") == "libzip" for i in lines(out, "rows/rhel-8.jsonl.gz"))
    assert line(out, "rows/rhel-9.2.jsonl.gz", "openssh")["fixed"] == {"0:8.7p1-30.el9_2.4": ["2024-6387"]}
    assert (entry(out, "rows/rhel-9.jsonl.gz")["complete"], entry(out, "rows/rhel-9.2.jsonl.gz")["complete"]) == (True, False)
    for path, licence in (("rows/alpine-3.25.jsonl.gz", "CC-BY-SA-4.0"), ("rows/debian-12.jsonl.gz", "unstated"), ("rows/rhel-9.jsonl.gz", "CC-BY-4.0"),
                          ("rows/ubuntu-24.04.jsonl.gz", "CC-BY-SA-4.0"), ("signals.json.gz", "CC0-1.0")):
        assert entry(out, path)["licence"].startswith(licence)
    assert "share-alike" not in entry(out, "meta/2024.jsonl.gz")["licence"]
    signals = json.loads(gzip.decompress((out / "signals.json.gz").read_bytes()))
    assert next(k for k in signals["kev"] if k["id"] == "2026-123158")["added"] == "2026-11-09"
    assert entry(out, "signals.json.gz")["feed_time"].startswith("2026-12-23T")


def test_what_a_release_has_published(run):
    """The scanner needs it to tell a build of the release from one of another release, stream or vendor."""
    run()
    out = run.out
    head = {path: lines(out, path)[0] for path in ("rows/debian-12.jsonl.gz", "rows/ubuntu-22.04.jsonl.gz", "rows/alpine-3.24.jsonl.gz", "rows/rhel-9.jsonl.gz")}
    assert [(h["schema_version"], h.get("published")) for h in head.values()] == [("1.1", "latest"), ("1.2", "all"), ("1.1", "latest"), ("1.0", None)]
    openssh = line(out, "rows/debian-12.jsonl.gz", "openssh")
    entry_of = json.loads((FEEDS / "debian-tracker.json").read_text())["openssh"]["CVE-2024-6387"]["releases"]
    assert openssh["published"] == sorted(set(entry_of["bookworm"]["repositories"].values()))
    # Every version that a record lists and the fixed one, in the order of the format, which is not that of the versions.
    ubuntu = line(out, "rows/ubuntu-22.04.jsonl.gz", "openssh")
    record = json.loads((FEEDS / "ubuntu/UBUNTU-CVE-2024-6387.json").read_text())
    listed = next(a["versions"] for a in record["affected"] if a["package"]["ecosystem"] == "Ubuntu:22.04:LTS")
    assert len(listed) == 2 and ubuntu["published"] == sorted([*listed, "1:8.9p1-3ubuntu0.10"])
    brotli = line(out, "rows/ubuntu-22.04.jsonl.gz", "brotli")
    assert set(brotli["fixed"]) <= set(brotli["published"])
    assert line(out, "rows/alpine-3.24.jsonl.gz", "openssh")["published"] == ["10.3_p1-r3"]
    assert line(out, "rows/alpine-3.24.jsonl.gz", "cacti")["published"] == ["1.2.31-r0"]
    assert "published" not in line(out, "rows/alpine-3.24.jsonl.gz", "nginx")  # not in the archive of the stand-in site
    # The lines that the distributions develop on have files of their own.
    sid = line(out, "rows/debian-sid.jsonl.gz", "openssh")
    assert sid["published"] == sorted(set(entry_of["sid"]["repositories"].values())) and "2024-6387" in sid["fixed"]["1:9.7p1-7"]
    assert "2026-39894" in line(out, "rows/alpine-edge.jsonl.gz", "cacti")["fixed"]["1.2.31-r0"]
    # The tracker of Debian names what is open, and the database of Alpine only what an update repairs.
    assert {e["release"]: e["complete"] for e in read_json(out / MANIFEST)["bundles"] if e.get("release") in ("sid", "edge")} == {"sid": True, "edge": False}


def test_fixes_are_worth_more_than_the_list_of_packages(run, site, capsys):
    url = alpine.address(config.ALPINE_INDEX_URL, "3.24", "main")
    site.status[url] = 404
    summary = run()
    assert summary["feeds"]["alpine 3.24"] == "new" and "do not say which versions the release has" in capsys.readouterr().err
    assert (lines(run.out, "rows/alpine-3.24.jsonl.gz")[0]["schema_version"], lines(run.out, "rows/alpine-3.25.jsonl.gz")[0]["schema_version"]) == ("1.0", "1.1")
    del site.status[url]
    site.put(url, b"no archive")
    run()
    assert lines(run.out, "rows/alpine-3.24.jsonl.gz")[0]["schema_version"] == "1.0"


@pytest.mark.parametrize("change, why", [
    (lambda head, first: first.update(published=["1:2-1", "1:1-1"]), "published is no list"),
    (lambda head, first: first.update(published=[]), "published is no list"),
    (lambda head, first: first.update(published=["1 2"]), "published is no list"),
    (lambda head, first: head.update(schema_version="1.0"), "published does not fit"),
    (lambda head, first: head.pop("published"), "published does not fit"),
    (lambda head, first: head.update(published="some"), "published does not fit"),
])
def test_a_wrong_list_of_versions_is_found_before_signing(run, change, why):
    run()
    path = "rows/debian-12.jsonl.gz"
    head, first, *rest = lines(run.out, path)
    change(head, first)
    raw = b"\n".join(files.dump(i) for i in (head, first, *rest)) + b"\n"
    packed = files.pack(raw)
    (run.out / path).write_bytes(packed)
    with pytest.raises(FeedError, match=why):
        files.read_rows(run.out, {**entry(run.out, path), "sha256": sha256_hex(packed), "size": len(packed), "raw_size": len(raw)})


def test_titles_only_for_cves_that_can_become_a_finding(run):
    run()
    assert "2026-111497" in {i["id"] for i in lines(run.out, "meta/2026.jsonl.gz")[1:]}
    # CVE-2007-2768 is unimportant in every Debian release, and no other feed names it.
    assert "2007-2768" in line(run.out, "rows/debian-12.jsonl.gz", "openssh")["not_affected"]
    assert not (run.out / "meta/2007.jsonl.gz").exists()
    title = next(i for i in lines(run.out, "meta/2019.jsonl.gz")[1:] if i["id"] == "2019-11043")
    assert title["title"].startswith("php: underflow") and title["severity"] == "critical" and title["cvss_v3"] == 8.1


def test_the_same_feeds_give_the_same_bytes(run, tmp_path):
    run()
    run("again", jobs=2)
    assert tree(run.out) == tree(tmp_path / "again")


def test_ubuntu_texts_change_the_licence_of_the_titles(run):
    run(meta_from=("redhat", "debian", "ubuntu"))
    assert "share-alike" in entry(run.out, "meta/2024.jsonl.gz")["licence"]
    with pytest.raises(PipelineError, match="unknown feed: nvd"):
        run(meta_from=("nvd",))


# --- the report and the gate -----------------------------------------------------------------------


def test_the_report_of_a_first_batch(run):
    run()
    text = (run.out / REPORT).read_text()
    assert "first batch" in text and "**Passed.**" in text and "Nobody has read the rows one by one" in text
    drawn = re.findall(r"^\| `rows/[^|]+\| [^|]+ \| (CVE-[0-9-]+) \| [^|]+ \| (https://\S+) \|$", text, re.M)
    assert len(drawn) == report.DRAWN and all(cve in url for cve, url in drawn)
    for item in read_json(run.out / MANIFEST)["bundles"]:
        assert f"\nfile {item['sha256']} {item['path']} {item['size']} {item['raw_size']} {item['records']}\n" in text
    assert "golang-golang-x-net CVE-2023-45288" in text and "one CVE under two versions" in text


def test_the_draw_can_be_repeated_and_not_chosen():
    rows = ReleaseRows("debian", "12")
    for n in range(1, 1001):
        rows.add("pkg", f"2098-{n:04d}", ("unfixed", ""))
    first, again, other = (report._draw(rows, seed, 10) for seed in ("a", "a", "b"))
    assert first == again != other and len(first) == len(set(first)) == 10
    assert max(int(cve[5:]) for _, _, cve, _ in first) > 100  # from the whole file, not from its start
    few = ReleaseRows("debian", "13")
    few.add("pkg", "2098-0001", ("unfixed", ""))
    assert len(report._draw(few, "a", 10)) == 1


def test_every_file_has_a_part_in_the_draw():
    entries = [{"path": f"rows/rhel-9.{n}.jsonl.gz", "complete": False} for n in range(30)] + [{"path": f"rows/ubuntu-{n}.jsonl.gz", "complete": True} for n in range(5)]
    quotas = report._quotas(entries)
    assert sum(quotas.values()) == report.DRAWN and set(quotas) == {e["path"] for e in entries}
    assert {quotas[e["path"]] for e in entries if e["complete"]} == {4} and quotas["rows/rhel-9.3.jsonl.gz"] == 1
    assert report._quotas([]) == {}


def test_a_change_of_every_kind_is_in_the_report(run, site, tmp_path):
    run()
    assert sign(run, tmp_path)["bundles"] > 10

    def change(tracker):
        ssh = tracker["openssh"]["CVE-2024-6387"]["releases"]
        ssh["bookworm"]["fixed_version"] = "1:9.2p1-2+deb12u2"  # lowered
        ssh["trixie"].update(status="open")  # reopened
        del tracker["brotli"]["CVE-2026-111497"]["releases"]["bookworm"]  # removed
        tracker["ruby3.1"]["CVE-2025-27221"]["releases"]["bookworm"].update(status="resolved", fixed_version="3.1.2-7+deb12u9")  # got a fix
        tracker["linux"]["CVE-2024-1086"]["releases"]["bookworm"]["urgency"] = "unimportant"  # lowered to not affected
        tracker["nginx"]["CVE-2023-44487"]["releases"]["bookworm"]["fixed_version"] = "1.22.1-9+deb12u12"  # raised
        tracker["openssh"]["CVE-2099-0001"] = {"releases": {"bookworm": {"status": "open", "urgency": "not yet assigned"}}}  # added
        tracker["adplug"]["CVE-2026-110875"]["releases"]["bookworm"].update(status="open")  # decided

    edit(site, DEBIAN, change)
    summary = run(accept_moves=["rows/debian-12", "rows/debian-13"])
    text = (run.out / REPORT).read_text()
    row = next(i for i in text.splitlines() if i.startswith("| `rows/debian-12.jsonl.gz` |"))
    before = int(row.split("|")[2])
    assert row == f"| `rows/debian-12.jsonl.gz` | {before} | {before} | 1 | 1 | 2 | 1 | 1 | 0 | 1 |"
    assert "| 1 |" in next(i for i in text.splitlines() if i.startswith("| `rows/debian-13.jsonl.gz` |"))
    assert "- `rows/debian-12.jsonl.gz` brotli, fixed in 1.0.9-2+deb12u1: CVE-2026-111497" in text
    assert '- `rows/debian-12.jsonl.gz` openssh, was "fixed in 1:9.2p1-2+deb12u3", now "fixed in 1:9.2p1-2+deb12u2": CVE-2024-6387' in text
    assert '- `rows/debian-12.jsonl.gz` linux, was "fixed in 6.1.76-1", now "not affected": CVE-2024-1086' in text
    assert "Compared with content version 1" in text and summary["gate"] == "passed" and "Accepted by option --accept-move." in text
    assert "rows/ubuntu-22.04.jsonl.gz` |" in text


def many(tracker, package, number, first=1):
    tracker[package] = {f"CVE-2098-{n:04d}": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}} for n in range(first, first + number)}


def test_a_move_of_more_than_a_tenth_closes_the_gate(run, site, tmp_path):
    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    run()
    sign(run, tmp_path)
    edit(site, DEBIAN, lambda t: many(t, "dash", 15))
    assert run()["gate"] == "passed"  # 7%
    edit(site, DEBIAN, lambda t: many(t, "dash", 40))
    summary = run()
    assert summary["gate"] == "stopped" and [s.split(":")[0] for s in summary["stops"]] == ["rows/debian-12.jsonl.gz", "rows/debian-13.jsonl.gz"][:1]
    assert "**STOPPED.**" in (run.out / REPORT).read_text()
    before = tree(run.content)
    with pytest.raises(PipelineError, match="has not accepted that by name"):
        sign(run, tmp_path)
    assert {name: data for name, data in tree(run.content).items() if name in before} == before
    with pytest.raises(PipelineError, match="the gate of the change report is closed: rows/debian-12.jsonl.gz: from"):
        release(run.content, key=DEV, bundles=run.out, provaset_bin=str(fake_provaset(tmp_path / "scanner")), now=NOW, allow_unreviewed=True)
    # Whoever makes the batch can say that the change is right. The person who approves has to say it as well.
    assert run(accept_moves=["rows/debian-12"])["gate"] == "passed"
    with pytest.raises(PipelineError, match="more changed than usual in rows/debian-12.jsonl.gz, and Jane Example has not accepted that by name"):
        sign(run, tmp_path)
    assert sign(run, tmp_path, accepted=["rows/debian-12.jsonl.gz"])["content_version"] == 2


def test_the_gate_sees_rows_that_change_in_place(run, site, tmp_path):
    """The number of rows stays the same, and every fourth one says something else."""
    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    run()
    sign(run, tmp_path)

    def swap(tracker):
        for n in range(1, 51):
            tracker["bash"][f"CVE-2098-{n:04d}"]["releases"]["bookworm"].update(urgency="unimportant")

    edit(site, DEBIAN, swap)
    summary = run()
    assert summary["gate"] == "stopped" and "were removed or changed" in summary["stops"][0]


def test_a_new_or_dropped_release_is_a_move(run, tmp_path, site):
    run()
    sign(run, tmp_path)
    fewer = {**RELEASES, "alpine": ("3.25",)}
    summary = build(run.out, downloads=site.downloads(tmp_path / "downloads"), content=run.content, releases=fewer, now=NOW)
    assert summary["stops"] and summary["stops"][0].startswith("rows/alpine-3.24.jsonl.gz: gone")
    build(run.out, downloads=site.downloads(tmp_path / "downloads"), content=run.content, releases=fewer, now=NOW, accept_moves=["rows/alpine-3.24"])
    sign(run, tmp_path, accepted=["rows/alpine-3.24.jsonl.gz"])
    assert not (run.content / "rows/alpine-3.24.jsonl.gz").exists()
    summary = run()
    assert summary["stops"] == [next(s for s in summary["stops"] if s.startswith("rows/alpine-3.24.jsonl.gz: new"))]


def test_a_row_that_moved_into_the_major_release_is_not_removed():
    old, new, major = (ReleaseRows("rhel", r) for r in ("9.4", "9.4", "9"))
    old.add("openssl", "2099-0001", ("fixed", "0:1-1.el9_4"))
    old.add("openssl", "2099-0002", ("fixed", "0:1-1.el9_4"))
    major.add("openssl", "2099-0001", ("fixed", "0:1-1.el9_4"))
    change = report.Change("rows/rhel-9.4.jsonl.gz", "rpm", old, new, major)
    assert change.counts == {report.SAME_ANSWER: 1, report.REMOVED: 1} and [r[2] for r in change.removed] == ["2099-0002"]


@pytest.mark.parametrize("old, new, kind", [
    (("fixed", "1.0-2"), ("fixed", "1.0-1"), report.LOWERED), (("fixed", "1.0-2"), ("fixed", "1.0-10"), report.RAISED),
    (("unfixed", ""), ("fixed", "1.0-1"), report.GOT_FIX), (("unfixed", ""), ("fixed_subscription", "1.0-1"), report.GOT_FIX),
    (("fixed", "1.0-1"), ("unfixed", ""), report.REOPENED), (("fixed", "1.0-1"), ("not_affected", ""), report.LOWERED),
    (("unfixed", ""), ("not_affected", ""), report.LOWERED), (("not_affected", ""), ("unfixed", ""), report.REOPENED),
    (("unfixed", ""), ("range", "1.0-1 "), report.LOWERED), (("range", "1.0-1 "), ("unfixed", ""), report.RAISED),
    (("fixed_subscription", "1.0-1"), ("fixed", "1.0-0ubuntu1"), report.LOWERED),
    (("fixed", "1.0-1"), ("undetermined", ""), report.LOWERED), (("range", "1.0-1 "), ("undetermined", ""), report.LOWERED),
    (("not_affected", ""), ("undetermined", ""), report.REOPENED), (("undetermined", ""), ("not_affected", ""), report.DECIDED),
    (("undetermined", ""), ("fixed", "1.0-1"), report.DECIDED), (("undetermined", ""), ("unfixed", ""), report.DECIDED),
])
def test_what_a_change_is_called(old, new, kind):
    assert report.classify("deb", old, new) == kind


# --- a batch that hides findings -----------------------------------------------------------------------------


def _entry(directory, distro, rows, at):
    head = {"kind": "rows", "schema_version": "1.0", "distro": distro, "release": rows.release, "ecosystem": {"rhel": "rpm"}.get(distro, "deb"), "package_kind": "source",
            "feed": "debian-security-tracker", "feed_time": at, "url": "https://example.org/{id}", "licence": "unstated"}
    raw, records = files.rows_raw(rows, head)
    return files.write(directory, rows.path, raw, records, head, complete=True)


def _meta(directory, listed, at):
    head = {"kind": "meta", "schema_version": "1.0", "year": "2099", "feed": "cve-list", "feed_time": at, "url": "https://example.org/{id}", "licence": "x"}
    raw, records = files.meta_raw(listed, head)
    return files.write(directory, "meta/2099.jsonl.gz", raw, records, head)


def _kev(directory, listed, at):
    head = {"kind": "signals", "schema_version": "1.0", "feed": "cisa-kev", "feed_time": at, "url": "https://example.org", "licence": "x"}
    return files.write(directory, files.SIGNALS_PATH, files.dump({**head, "kev": listed}) + b"\n", len(listed), head)


def _cve(n):
    return f"2099-{n + 1:04d}"


def compare(tmp_path, *, rows=None, meta=None, kev=None, accept=(), size=3000, system=("debian", "12")):
    """Report and gate for two batches with size entries of each kind. rows, meta and kev change the entries of the second one."""
    old, new = tmp_path / "old", tmp_path / "new"
    before, after = ReleaseRows(*system), ReleaseRows(*system)
    for n in range(size):
        package = "linux" if n % 2 else "openssl"
        statement = ("unfixed", "") if n >= 10 else ("fixed", "1.0-1" if n < 2 else "3.0-9")
        before.add(package, _cve(n), statement)
        after.add(package, _cve(n), rows(n, statement) if rows else statement)
    titles = [{"id": _cve(n), "title": "a flaw", "severity": "critical", "cvss_v3": 9.8} for n in range(size)]
    listed = [{"id": _cve(n), "added": "2099-01-02", "ransomware": True} for n in range(size)]
    first, second = "2026-12-20T00:00:00Z", "2026-12-21T00:00:00Z"
    in_use = [_entry(old, system[0], before, first), _meta(old, titles, first), _kev(old, listed, first)]
    entries = [_entry(new, system[0], after, second), _meta(new, [meta(n, t) if meta else t for n, t in enumerate(titles)], second),
               _kev(new, [i for i in (kev(n, i) if kev else i for n, i in enumerate(listed)) if i], second)]
    manifest = {"format": 3, "made_on": "2026-12-22", "previous": {"content_version": 1, "index_sha256": "0" * 64, "bundles": in_use}, "accepted_moves": list(accept), "feeds": [], "bundles": entries}
    text, stops = report.make(manifest, new, old)
    return text.decode(), stops


def details(text):
    """The report without the first part, which a person reads."""
    return text.partition(f"\n{summary.DETAILS}\n")[2]


def test_the_gate_closes_when_every_open_row_gets_a_fix(tmp_path):
    """Every host has a later version than 0.0.1-1, so all these findings would end."""
    text, stops = compare(tmp_path, rows=lambda n, was: was if n < 10 else ("fixed", "0.0.1-1"))
    assert stops == [
        "rows/debian-12.jsonl.gz: 2990 of 3000 entries were removed or changed, 99.7%",
        "rows/debian-12.jsonl.gz: 1495 times: a flaw is called fixed in a version that the package already had",
        "rows/debian-12.jsonl.gz: 1495 times in packages of the kernel: a flaw is called fixed in a version that the package already had"] and "**STOPPED.**" in text
    assert "- `rows/debian-12.jsonl.gz` openssl, fixed in 0.0.1-1, had 3.0-9: CVE-2099-0011, CVE-2099-0013" in text


def of(package, count, statement, start=100):
    """rows() for compare(): the first rows of one of the two packages from start on say something else."""
    want = 1 if package == "linux" else 0
    return lambda n, was: statement if start <= n < start + 2 * count and n % 2 == want else was


KNOWN = "a flaw is called fixed in a version that the package already had"


@pytest.mark.parametrize("version, known", [("2.0-1", True), ("3.0-9", True), ("0", True), ("3.0-10", False)])
def test_fixes_in_a_version_that_the_package_had_close_the_gate(tmp_path, version, known):
    """Machines that are up to date have 3.0-9. A fix in this version, or in an older one, ends the finding on every one of them."""
    text, stops = compare(tmp_path / "over", rows=of("openssl", 21, ("fixed", version)))
    assert stops == ([f"rows/debian-12.jsonl.gz: 21 times: {KNOWN}"] if known else [])
    assert (f"openssl, fixed in {version}, had 3.0-9: CVE-2099-0101" in text) is known
    assert ("| New fixes in a version that the package already had | 21 |" in text) is known
    assert ("21 rows got a fix in a version that is newer than every one that the package had." in text) is not known
    text, stops = compare(tmp_path / "accepted", rows=of("openssl", 21, ("fixed", version)), accept=["rows/debian-12.jsonl.gz"])
    assert stops == [] and ("Accepted" in text) is known
    # A few late corrections are listed, and no reason to stop.
    text, stops = compare(tmp_path / "few", rows=of("openssl", 20, ("fixed", version)))
    assert stops == [] and (f"openssl, fixed in {version}, had 3.0-9: CVE-2099-0101" in text) is known


@pytest.mark.parametrize("statement, what, words, limit", [
    (("not_affected", ""), 'a row says "not affected" and said "affected" before', 'Rows that now say "not affected"', 100),
    (("undetermined", ""), 'a row says "nobody knows" and said "affected" before', 'Rows that say "nobody knows" and said "affected" before', 20),
    (("range", "1.0-1 "), "a row is about some versions only, and was about all before", "Rows that are now about some versions only", 20),
])
def test_each_kind_of_change_has_a_limit_of_its_own(tmp_path, statement, what, words, limit):
    text, stops = compare(tmp_path / "over", rows=of("openssl", limit + 1, statement))
    assert stops == [f"rows/debian-12.jsonl.gz: {limit + 1} times: {what}"] and f"| {words} | {limit + 1} |" in text
    assert compare(tmp_path / "few", rows=of("openssl", limit, statement))[1] == []
    # Debian has one kernel. In Ubuntu a flaw of the kernel stands in many packages, so there the limit is a share of the release.
    assert compare(tmp_path / "debian", rows=of("linux", limit + 1, statement))[1] == [f"rows/debian-12.jsonl.gz: {limit + 1} times in packages of the kernel: {what}"]
    ubuntu = ("ubuntu", "24.04")
    assert compare(tmp_path / "kernel", rows=of("linux", 30, statement), system=ubuntu)[1] == []
    assert compare(tmp_path / "kernels", rows=of("linux", 31, statement), system=ubuntu)[1] == [f"rows/ubuntu-24.04.jsonl.gz: 31 times in packages of the kernel: {what}"]


def test_the_limits_follow_the_habits_of_the_publishers():
    """What was counted in real lists, docs/research/version_data_changes.md. A limit that every batch exceeds teaches people to accept without a look."""
    def of_system(name, kind, part="", size=100_000):
        return report.limit(f"rows/{name}.jsonl.gz", kind, part, size)

    assert [of_system("debian-12", kind) for kind in (summary.GONE, summary.SAYS_CLEAN, summary.LOWER, summary.KNOWN_FIX)] == [20, 100, 20, 20]
    assert [of_system("ubuntu-24.04", kind) for kind in (summary.GONE, summary.SAYS_CLEAN, summary.LOWER, summary.KNOWN_FIX)] == [500, 20, 20, 20]
    assert [of_system("rhel-9", kind) for kind in summary.KINDS] == [20] * len(summary.KINDS)
    assert (of_system("debian-sid", summary.KNOWN_FIX), of_system("debian-sid", summary.KNOWN_FIX, summary.KERNEL)) == (200, 1000)
    assert [of_system(name, summary.KNOWN_FIX, summary.KERNEL) for name in ("debian-12", "ubuntu-24.04", "rhel-9", "alpine-3.25")] == [20, 1000, 1000, 1000]
    assert of_system("rhel-9", summary.LOWER, summary.KERNEL, 500) == 20


def test_a_program_whose_flaws_are_named_after_its_build_counts_once(tmp_path):
    """Debian publishes a new browser and names the forty flaws that it mends a day later. A reader that is wrong is so for many programs at once."""
    def batch(name, programs):
        old, new = tmp_path / f"old{name}", tmp_path / f"new{name}"
        packages = {f"tool{p}": range(p * 50, p * 50 + 40) for p in range(programs)}
        published = [(package, ["1.0-2"]) for package in packages]
        before = rows_of("12", published=published, **{package: {**{n: UNFIXED_ for n in cves}, cves[-1] + 1: ("fixed", "1.0-1")} for package, cves in packages.items()})
        after = rows_of("12", published=published, **{package: {**{n: ("fixed", "1.0-2") for n in cves}, cves[-1] + 1: ("fixed", "1.0-1")} for package, cves in packages.items()})
        manifest = {"format": 3, "made_on": "2026-12-22", "previous": {"content_version": 1, "index_sha256": "0" * 64, "bundles": [_entry(old, "debian", before, "2026-12-20T00:00:00Z")]},
                    "accepted_moves": ["rows/debian-12.jsonl.gz"], "feeds": [], "bundles": [_entry(new, "debian", after, "2026-12-21T00:00:00Z")]}
        return report.make(manifest, new, old)[0].decode()

    many_rows = f"40 times: {KNOWN}"
    text = batch("one", 1)
    assert many_rows not in text and "| New fixes in a version that the package already had | 40 |" in text  # named, and no reason to stop
    assert f"840 times: {KNOWN}" in batch("many", 21)


def between(old, new, path="rows/debian-12.jsonl.gz", ecosystem="deb", **majors):
    return report.Change(path, ecosystem, old, new, **majors)


def rows_of(release, distro="debian", published=(), how="latest", **packages):
    """ReleaseRows from {package: {n: statement}}, "_" for "-" in a name."""
    rows = ReleaseRows(distro, release)
    for package, cves in packages.items():
        for n, statement in cves.items():
            rows.add(package.replace("_", "-"), _cve(n), statement)
    rows.published, rows.how = {name: list(listed) for name, listed in published}, how if published else ""
    return rows


UNFIXED_, CLEAN = ("unfixed", ""), ("not_affected", "")


def test_the_first_fix_of_a_package_is_compared_with_what_the_release_has_published():
    """The archive had 1.0-2 before anybody named a fix. "Fixed in 1.0-2" ends the finding on every machine that is up to date."""
    old = rows_of("12", published=[("tool", ["1.0-1", "1.0-2"])], tool={1: UNFIXED_, 2: UNFIXED_, 3: UNFIXED_}, other={4: UNFIXED_})
    new = rows_of("12", published=[("tool", ["1.0-2", "1.0-3"])], tool={1: ("fixed", "1.0-2"), 2: ("fixed", "1.0-3"), 3: ("fixed", "0")}, other={4: ("fixed", "0")})
    change = between(old, new)
    assert change.known_fix == [("tool", "", _cve(1), "1.0-2", "1.0-2"), ("tool", "", _cve(3), "0", "1.0-2")] and change.new_fixes == 1
    assert change.first_fix == [("other", "", _cve(4), "0")]  # nobody told a version of it, so the page names it as that
    # In sid the archive is ahead of the list of flaws every day.
    change = between(rows_of("sid", published=[("tool", ["1.0-2"])], tool={1: UNFIXED_, 9: ("fixed", "1.0-1")}), rows_of("sid", published=[("tool", ["1.0-2"])], tool={1: ("fixed", "1.0-2"), 9: ("fixed", "1.0-1")}), path="rows/debian-sid.jsonl.gz")
    assert change.known_fix == [] and change.new_fixes == 1


def test_first_fixes_are_listed_and_close_the_gate(tmp_path):
    def rows(n, was, count):
        return ("fixed", "0.0.1-1") if n < count else ("unfixed", "")

    for count, stopped in ((20, False), (21, True)):
        old, new = tmp_path / f"old{count}", tmp_path / f"new{count}"
        before, after = rows_of("12", tool={n: UNFIXED_ for n in range(300)}), rows_of("12", tool={n: rows(n, None, count) for n in range(300)})
        manifest = {"format": 3, "made_on": "2026-12-22", "previous": {"content_version": 1, "index_sha256": "0" * 64, "bundles": [_entry(old, "debian", before, "2026-12-20T00:00:00Z")]},
                    "accepted_moves": [], "feeds": [], "bundles": [_entry(new, "debian", after, "2026-12-21T00:00:00Z")]}
        text, stops = report.make(manifest, new, old)
        assert stops == ([f"rows/debian-12.jsonl.gz: {count} times: a package got its first fix, and none of its versions was known"] if stopped else [])
        assert f"| First fixes of a package, with nothing to compare | {count} |".encode() in text and b"- `rows/debian-12.jsonl.gz` tool, fixed in 0.0.1-1: CVE-2099-0001, CVE-2099-0002" in text


def test_an_answer_that_nobody_had_can_end_a_finding(tmp_path):
    """The scanner says "nobody knows" for an undetermined row. When it says "not affected" afterwards, that is gone."""
    old, new = rows_of("12", tool={n: ("undetermined", "") for n in range(3)}), rows_of("12", tool={0: CLEAN, 1: UNFIXED_, 2: ("fixed", "1.0-1")})
    change = between(old, new)
    assert change.counts == {report.DECIDED: 3} and change.was_open == [("tool", "", _cve(0))] and [f[2] for f in change.first_fix] == [_cve(2)]


def test_lists_of_versions_that_are_gone_are_named(tmp_path):
    old = rows_of("12", published=[("tool", ["1.0-1"]), ("other", ["2.0-1"]), ("third", ["3.0-1"])], tool={1: UNFIXED_}, other={2: UNFIXED_}, third={3: UNFIXED_})
    new = rows_of("12", published=[("tool", ["1.0-1"])], tool={1: UNFIXED_}, other={2: UNFIXED_})
    assert between(old, new).lost_lists == ["other"]  # third has no row any more, and that is said elsewhere
    plain = rows_of("12", tool={1: UNFIXED_}, other={2: UNFIXED_}, third={3: UNFIXED_})
    moves = report._kinds("rows/debian-12.jsonl.gz", [between(old, plain)], [], 3, [])
    assert [m.what for m in moves] == ["the lists of published versions have another form, latest before and none now"]


# --- the minor releases of Red Hat ---------------------------------------------------------------------------


def minor(old, new, old_major, new_major=None):
    return between(old, new, "rows/rhel-9.6.jsonl.gz", "rpm", major=new_major or old_major, old_major=old_major)


def test_a_minor_release_that_takes_back_what_the_major_one_says():
    """The scanner asks the minor release first. A new row "not affected" there silences the row of the major release."""
    major = rows_of("9", "rhel", openssl={1: UNFIXED_, 2: ("fixed", "1:3.0.7-27.el9"), 3: CLEAN})
    change = minor(rows_of("9.6", "rhel", openssl={9: ("fixed", "1:3.0.7-18.el9_6")}), rows_of("9.6", "rhel", openssl={1: CLEAN, 2: CLEAN, 3: CLEAN, 9: ("fixed", "1:3.0.7-18.el9_6")}), major)
    assert [(cve, told, tells) for _, _, cve, told, tells in change.against_major] == [(_cve(1), UNFIXED_, CLEAN), (_cve(2), ("fixed", "1:3.0.7-27.el9"), CLEAN)]
    assert change.counts == {report.ADDED: 3, report.LOWERED: 2} and change.flaws == {_cve(1), _cve(2)}
    (move,) = report._kinds("rows/rhel-9.jsonl.gz", [change], report._suspects(change, "https://example.org/{id}"), 1000, [])
    assert move.what == "2 rows of a minor release say less than the ones of its major release" and "never said" in move.why


def test_the_report_looks_at_the_major_release_of_before(tmp_path):
    """The two files stand for themselves in a batch. The report has to bring them together."""
    old, new = tmp_path / "old", tmp_path / "new"
    major, had = rows_of("9", "rhel", openssl={n: UNFIXED_ for n in range(300)}), {299: ("fixed", "1:3.0.7-18.el9_6")}
    first, second = "2026-12-20T00:00:00Z", "2026-12-21T00:00:00Z"
    in_use = [_entry(old, "rhel", major, first), _entry(old, "rhel", rows_of("9.6", "rhel", openssl=had), first)]
    entries = [_entry(new, "rhel", major, second), _entry(new, "rhel", rows_of("9.6", "rhel", openssl={**had, 1: CLEAN}), second)]
    manifest = {"format": 3, "made_on": "2026-12-22", "previous": {"content_version": 1, "index_sha256": "0" * 64, "bundles": in_use}, "accepted_moves": [], "feeds": [], "bundles": entries}
    text, stops = report.make(manifest, new, old)
    assert stops == ["rows/rhel-9.jsonl.gz: 1 rows of a minor release say less than the ones of its major release"]
    assert b'`rows/rhel-9.6.jsonl.gz` openssl, was, by the rows of the major release, "no fix", now "not affected": CVE-2099-0002' in text and b"| Rows that now say \"not affected\" | 1 |" in text


def test_a_fix_for_a_minor_release_is_compared_with_what_this_release_had():
    """Red Hat mends an older minor release in a version of its own, below the one of the major release. That is ordinary, and a version that 9.6 had already is not."""
    major = rows_of("9", "rhel", openssl={1: ("fixed", "1:3.0.7-29.el9_8"), 2: ("fixed", "1:3.0.7-29.el9_8"), 3: UNFIXED_}, curl={4: ("fixed", "0:8.1-9.el9_8")})
    had = {9: ("fixed", "1:3.0.7-18.el9_6")}
    change = minor(rows_of("9.6", "rhel", openssl=had), rows_of("9.6", "rhel", openssl={**had, 1: ("fixed", "1:3.0.7-18.el9_6.1"), 2: ("fixed", "1:3.0.7-18.el9_6"), 3: ("fixed", "1:3.0.7-17.el9_6")}, curl={4: ("fixed", "0:8.1-2.el9_6")}), major)
    assert change.new_fixes == 1 and [(cve, had) for _, _, cve, _, had in change.known_fix] == [(_cve(2), "1:3.0.7-18.el9_6"), (_cve(3), "1:3.0.7-18.el9_6")]
    assert change.first_fix == [("curl", "", _cve(4), "0:8.1-2.el9_6")] and change.against_major == [] and change.lowered == []


def test_a_row_that_leaves_a_minor_release_uncovers_the_major_one():
    old = rows_of("9.6", "rhel", openssl={1: ("fixed", "1:3.0.7-18.el9_6"), 2: ("fixed", "1:3.0.7-18.el9_6"), 3: ("fixed", "1:3.0.7-18.el9_6")})
    major = rows_of("9", "rhel", openssl={1: CLEAN, 2: ("fixed", "1:3.0.7-29.el9_8")})
    change = minor(old, rows_of("9.6", "rhel"), major)
    assert [(cve, tells) for _, _, cve, _, tells in change.lowered] == [(_cve(1), CLEAN)] and [r[2] for r in change.removed] == [_cve(3)]


def test_lower_severities_are_listed_and_close_the_gate(tmp_path):
    def low(count):
        return lambda n, line: {**line, "severity": "low", "cvss_v3": 0.1} if n < count else line

    text, stops = compare(tmp_path / "all", meta=low(3000))
    assert "meta: 3000 of 3000 entries: less severe than before" in stops
    text, stops = compare(tmp_path / "some", meta=low(31))
    assert stops == ["meta: 31 of 3000 entries: less severe than before"]
    assert "- was critical 9.8, now low 0.1: CVE-2099-0001, CVE-2099-0002" in text and "CVE-2099-0031" in text
    text, stops = compare(tmp_path / "few", meta=low(2))
    assert stops == [] and "- was critical 9.8, now low 0.1: CVE-2099-0001, CVE-2099-0002\n" in text
    # A handful never closes it, however small the group is.
    assert compare(tmp_path / "small", meta=low(10), size=100)[1] == []
    for name, change in (("score", {"cvss_v3": 5.0}), ("label", {"severity": "high"}), ("gone", {"severity": "", "cvss_v3": 0})):
        text, _ = compare(tmp_path / name, meta=lambda n, line, change=change: {k: v for k, v in {**line, **change}.items() if v} if n == 7 else line)
        assert text.count("- was critical 9.8, now ") == 1 and "CVE-2099-0008" in text


def test_many_new_titles_close_the_gate(tmp_path):
    text, stops = compare(tmp_path, meta=lambda n, line: {**line, "title": "nothing to see"} if n < 400 else line)
    assert stops == ["meta: 400 of 3000 entries were removed or changed, 13.3%"]
    assert "400 CVEs have another title, severity, score or reference, and 0 lost their entry." in text


def test_what_an_entry_gains_closes_no_gate(tmp_path):
    """One more list gives a severity and links where none were. After an update from 0.4.0 that were 10% of the entries."""
    link = {"references": [{"url": "https://example.org/a", "kind": "advisory"}]}
    text, stops = compare(tmp_path / "more", meta=lambda n, line: {**line, **link} if n < 400 else line)
    assert stops == [] and "400 CVEs have another title, severity, score or reference, and 0 lost their entry." in text
    text, stops = compare(tmp_path / "other", meta=lambda n, line: {**line, **link, "title": "nothing to see"} if n < 400 else line)
    assert stops == ["meta: 400 of 3000 entries were removed or changed, 13.3%"]


def test_entries_that_leave_the_exploited_list_are_named_and_close_the_gate(tmp_path):
    text, stops = compare(tmp_path / "gone", kev=lambda n, line: None if n < 31 else line)
    assert stops == ["signals.json.gz: 31 of 3000 entries: no longer listed as exploited, or no longer as used by ransomware"]
    assert "- No longer in the catalogue: CVE-2099-0001, CVE-2099-0002" in text
    text, stops = compare(tmp_path / "flag", kev=lambda n, line: {**line, "ransomware": False} if n < 31 else line)
    assert len(stops) == 1 and "- No longer marked as used by ransomware: CVE-2099-0001" in text
    text, stops = compare(tmp_path / "few", kev=lambda n, line: None if n == 3 else {**line, "ransomware": n != 4})
    assert stops == [] and "- No longer in the catalogue: CVE-2099-0004\n- No longer marked as used by ransomware: CVE-2099-0005\n" in text


def test_text_from_a_feed_is_no_markup_in_the_report(run, site):
    edit(site, ALPINE.format(release="3.24", repo="main"), lambda d: d["packages"][0]["pkg"]["secfixes"].update({"1.0-r0": ["[x](https://evil.example)<b>|`\n# Gate"]}))
    run()
    text = (run.out / REPORT).read_text()
    assert "](https://evil" not in text.replace("\\]", "") and "<b>" not in text and "\n# Gate" not in text and text.count("\n## Gate\n") == 1


# --- feeds that fail --------------------------------------------------------------------------------------


@pytest.mark.parametrize("damage, reason", [
    (lambda s: s.status.update({DEBIAN: 403}), "HTTP 403"),
    (lambda s: s.put(DEBIAN, b"<html>maintenance</html>"), "not readable JSON"),
    (lambda s: s.put(DEBIAN, s.bodies[DEBIAN][:-3000]), "not readable JSON"),
    (lambda s: edit(s, DEBIAN, lambda t: [t.pop(p) for p in list(t)[3:]]), "would shrink from"),
    (lambda s: s.put(DEBIAN, s.bodies[DEBIAN].replace(b'"resolved"', b'"done"')), "structure of the feed has changed"),
    (lambda s: edit(s, DEBIAN, lambda t: None, "Sat, 19 Dec 2026 10:00:00 GMT"), "must not go back"),
])
def test_a_feed_that_fails_keeps_its_old_bundles_and_stops_nothing_else(run, site, tmp_path, capsys, damage, reason):
    run()
    sign(run, tmp_path)
    old = {name: data for name, data in tree(run.content).items() if name.startswith("rows/debian")}
    damage(site)
    edit(site, KEV, lambda d: d.update(dateReleased="2026-12-24T00:00:00Z"))
    capsys.readouterr()
    summary = run()
    assert summary["feeds"]["debian"].startswith("kept: ") and reason in summary["feeds"]["debian"]
    new = tree(run.out)
    assert {name: new[name] for name in old} == old
    assert entry(run.out, "rows/debian-12.jsonl.gz")["batch"]["approved_by"] == "Jane Example"
    assert entry(run.out, "signals.json.gz")["feed_time"] == "2026-12-24T00:00:00Z"  # the other feeds went on
    error = capsys.readouterr().err
    assert reason in error and "The old bundles stay in use" in error and "!!!!" in error
    text = (run.out / REPORT).read_text()
    assert "**old bundles kept:**" in text and summary["gate"] == "passed"
    # The titles need Debian too, so they stay as they are. The row data of the other feeds is new.
    assert summary["feeds"]["titles"].startswith("kept: ")


def test_a_shrunken_feed_goes_through_when_a_person_says_so(run, site, tmp_path):
    run()
    sign(run, tmp_path)
    edit(site, DEBIAN, lambda t: [t.pop(p) for p in list(t)[3:]])
    summary = run(accept_moves=["rows/debian-12", "rows/debian-13", "rows/debian-sid", "meta"])
    assert summary["feeds"]["debian"] == "new" and summary["gate"] == "passed"
    assert "Accepted by option" in (run.out / REPORT).read_text()


def test_a_file_over_its_cap_keeps_the_whole_feed(run, site, tmp_path, monkeypatch):
    """Debian 12 fits and Debian 13 does not: both stay as they were, so that one feed is never half new."""
    edit(site, DEBIAN, lambda t: many(t, "bash", 200), OLD)
    run()
    sign(run, tmp_path)

    def more(tracker):
        for number in range(1, 700):
            tracker["bash"][f"CVE-2097-{number:04d}"] = {"releases": {"trixie": {"status": "open", "urgency": "low"}}}

    edit(site, DEBIAN, more)
    size = entry(run.out, "rows/debian-12.jsonl.gz")["raw_size"]
    monkeypatch.setattr(config, "MAX_BUNDLE_RAW_BYTES", max(size + 500, 8000))
    summary = run(only=("debian",))
    assert "over the cap" in summary["feeds"]["debian"]
    paths = [e["path"] for e in read_json(run.out / MANIFEST)["bundles"]]
    assert len(paths) == len(set(paths)) and tree(run.out)["rows/debian-12.jsonl.gz"] == tree(run.content)["rows/debian-12.jsonl.gz"]


def test_a_first_batch_without_one_feed_says_so(run, site, capsys):
    site.status[ALPINE.format(release="3.25", repo="community")] = 404
    summary = run()
    assert summary["feeds"]["alpine 3.25"].startswith("missing: ") and "rows/alpine-3.24.jsonl.gz" in tree(run.out)
    assert "rows/alpine-3.25.jsonl.gz" not in tree(run.out)
    assert "these platforms have no version data" in capsys.readouterr().err and "**no data:**" in (run.out / REPORT).read_text()


@pytest.mark.parametrize("damage, reason", [
    (lambda s: s.put(LATEST, b"../../../etc/passwd"), "is no archive of VEX documents"),
    (lambda s: s.put(REDHAT + ".sha256", b"<html>"), "holds no sha256"),
    (lambda s: s.put(REDHAT, tar({"2099/cve-2099-0001.json": b"{}"}, "zst")), "its publisher states"),
])
def test_the_red_hat_archive_has_to_be_the_one_its_publisher_names(run, site, damage, reason):
    damage(site)
    summary = run()
    assert summary["feeds"]["redhat"].startswith("missing: ") and reason in summary["feeds"]["redhat"]


def test_nothing_is_written_when_every_feed_fails(run, site):
    for url in list(site.bodies):
        site.status[url] = 503 if url == DEBIAN else 404
    with pytest.raises(PipelineError, match="nothing to keep"):
        run()
    assert not run.out.exists()


def test_an_old_bundle_that_is_damaged_cannot_be_kept(run, site, tmp_path):
    run()
    sign(run, tmp_path)
    (run.content / "rows/debian-12.jsonl.gz").write_bytes(b"x")
    site.status[DEBIAN] = 404
    with pytest.raises(PipelineError, match="cannot be kept either"):
        run()


def test_one_feed_alone(run, site, tmp_path, capsys):
    run()
    sign(run, tmp_path)
    site.log.clear()
    capsys.readouterr()
    summary = run(only=("kev",))
    # The names of attackers in ATT&CK keep the texts of the catalogue clean, so that list is asked for as well.
    assert {str(r.url) for r in site.log} == {KEV, ATTACK} and summary["stops"] == []
    assert entry(run.out, "rows/rhel-9.jsonl.gz") == next(e for e in read_json(run.content / "index.json")["bundles"] if e["path"] == "rows/rhel-9.jsonl.gz")
    with pytest.raises(PipelineError, match="unknown feed: nvd"):
        run(only=("nvd",))


def test_titles_that_nobody_asked_for_are_no_failure(run, tmp_path, capsys):
    """The second part of a first run asks the makers alone. It said that a part of the data is old, and it was half an hour old."""
    from provaforge.cvelist import texts
    from test_bundle_prepared import EXAMPLE, documents, put

    run()
    sign(run, tmp_path)
    capsys.readouterr()
    assert run(only=("kev",))["feeds"]["titles"] == "kept: meta: not asked for in this run" and "WARNING" not in capsys.readouterr().err
    for path in (EXAMPLE / "rows").glob("*.gz"):
        put(tmp_path / "work", f"rows/{path.name}", documents(path))
    (tmp_path / "work" / texts.FILE).write_bytes(gzip.compress(b'{"id":"2099-0201","title":"Example of a flaw in a device"}\n', mtime=0))
    summary = run(only=("kev",), prepared=[tmp_path / "work"])
    assert summary["feeds"]["titles"] == "kept: meta: not asked for in this run" and "WARNING" not in capsys.readouterr().err
    assert any(line["id"] == "2099-0201" for line in lines(run.out, "meta/2099.jsonl.gz")[1:])
    # Nothing can be compared in files that are new, so the page shows their size, and half of them can be seen.
    page = (run.out / REPORT).read_text().partition("# All details")[0]
    assert "**These are new, and there is nothing to compare them with.**" in page and re.search(r"^\| Network devices and virtualisation, [0-9]+ files \| [0-9,]+ \| (about [0-9,]+|not known) \|$", page, re.M), page


def ratings(run):
    """The severity of each flaw that has a title, over all years."""
    return {line["id"]: line.get("severity") for path in sorted((run.out / "meta").glob("*.gz")) for line in lines(run.out, f"meta/{path.name}")[1:]}


def test_titles_from_a_better_list_replace_those_of_debian(run, site, tmp_path, capsys):
    """Somebody tries one distribution first, and asks for all of them later the same day. Debian's list is newer than the
    weekly one of Red Hat, and it has no severity: every finding stayed "Not rated" for up to a week."""
    edit(site, DEBIAN, lambda t: None, "Tue, 22 Dec 2026 10:00:00 GMT")
    run(only=("debian", "kev"), meta_from=("debian",))
    assert entry(run.out, "meta/2024.jsonl.gz")["feed"] == "debian-security-tracker" and not any(ratings(run).values())
    sign(run, tmp_path)
    capsys.readouterr()
    summary = run(accept_moves=["new"])
    assert summary["feeds"]["titles"] == "new" and not [stop for stop in summary["stops"] if stop.startswith("meta")] and "titles" not in capsys.readouterr().err
    # The scanner takes it: a file of another feed is not an older copy (docs/SPEC.md, rule 6).
    head = entry(run.out, "meta/2024.jsonl.gz")
    assert head["feed"] == "redhat-csaf-vex" and head["feed_time"] < "2026-12-22"
    assert sum(map(bool, ratings(run).values())) > 3


def test_debian_alone_takes_no_severity_away(run, site, tmp_path, capsys):
    """The other way round: all lists first, and then a run for Debian alone."""
    run()
    before = ratings(run)
    sign(run, tmp_path)
    edit(site, DEBIAN, lambda t: t["openssh"].update({"CVE-2026-199999": {"description": "A new flaw", "releases": {
        "bookworm": {"status": "open", "repositories": {"bookworm": "1:9.2p1-2+deb12u3"}, "urgency": "not yet assigned"}}}}), "Tue, 22 Dec 2026 10:00:00 GMT")
    capsys.readouterr()
    summary = run(only=("debian", "kev"), meta_from=("debian",))
    assert ratings(run) == {**before, "2026-199999": None} and any(before.values())
    assert summary["feeds"]["titles"].endswith("was not asked for in this run") and "titles" not in capsys.readouterr().err.replace("bundle: meta: the titles in use", "")
    head = entry(run.out, "meta/2026.jsonl.gz")
    assert head["feed"] == "redhat-csaf-vex" and "Red Hat" in head["licence"] and head["licence"].count("Debian") == 1


def test_titles_of_the_same_list_do_not_go_back(run, site, tmp_path):
    """A scanner refuses a file of the same feed that is older than its own."""
    edit(site, DEBIAN, lambda t: None, "Tue, 22 Dec 2026 10:00:00 GMT")
    run(only=("debian", "kev"), meta_from=("debian",))
    sign(run, tmp_path)
    previous = load_previous(run.content)
    for entry_ in previous.index["bundles"]:
        if entry_["kind"] == "meta":
            entry_["feed_time"] = "2026-12-23T10:00:00Z"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("provaforge.bundles.build.load_previous", lambda _: previous)
        summary = run(only=("kev", "debian"), meta_from=("debian",))
    assert summary["feeds"]["titles"].startswith("kept: ") and "must not go back" in summary["feeds"]["titles"]


def test_a_directory_that_is_something_else_is_not_replaced(run, tmp_path):
    run.out.mkdir()
    (run.out / "thesis.txt").write_text("years of work")
    with pytest.raises(PipelineError, match="It is not overwritten"):
        run()
    assert (run.out / "thesis.txt").exists()


def test_the_content_directory_is_not_touched(run, tmp_path):
    run()
    sign(run, tmp_path)
    before = tree(run.content)
    run()
    assert tree(run.content) == before


# --- reading files back ---------------------------------------------------------------------------------------


def _rows_file(tmp_path, text, **change):
    head = {"kind": "rows", "schema_version": "1.0", "distro": "debian", "release": "12", "ecosystem": "deb", "package_kind": "source",
            "feed": "debian-security-tracker", "feed_time": "2026-12-20T10:00:00Z", "url": "https://example.org/{id}", "licence": "unstated"}
    raw = files.dump({**head, **change}) + b"\n" + "".join(i + "\n" for i in text).encode()
    return files.write(tmp_path, "rows/debian-12.jsonl.gz", raw, len(text), head)


@pytest.mark.parametrize("text", [
    ['{"package":"b","unfixed":["2099-0001"]}', '{"package":"a","unfixed":["2099-0001"]}'],
    ['{"package":"a","unfixed":["2099-0001"]}', '{"package":"a","unfixed":["2099-0002"]}'],
    ['{"package":"a","unfixed":["2099-0002","2099-0001"]}'], ['{"package":"a","unfixed":["CVE-2099-0001"]}'], ['{"package":"a","unfixed":["2099-01234"]}'],
    ['{"package":"a","unfixed":[]}'], ['{"package":"a"}'], ['{"package":"a","exec":["x"],"unfixed":["2099-0001"]}'], ['{"package":"a b","unfixed":["2099-0001"]}'],
    ['{"package":"a","fixed":{"1.0-":["2099-0001"]}}'], ['{"package":"a","fixed":{"2":["2099-0001"],"1":["2099-0002"]}}'],
    ['{"package":"a","fixed":{"1":["2099-0001"]},"unfixed":["2099-0001"]}'], ["[]"], ["not json"],
    ['{"package":"a","package_kind":"source","unfixed":["2099-0001"]}'], ['{"package":"binary:a","unfixed":["2099-0001"]}'],
    ['{"package":"a","package_kind":"binary","unfixed":["2099-0001"]}', '{"package":"a","unfixed":["2099-0001"]}'],
])
def test_a_file_the_scanner_would_not_take_as_it_is(tmp_path, text):
    with pytest.raises(FeedError, match="line [23]"):
        files.read_rows(tmp_path, _rows_file(tmp_path, text))


def test_lines_about_binary_packages_are_written_and_read(tmp_path):
    """One name can be both: by name, then module, then the source package before the binary one."""
    rows = ReleaseRows("rhel", "8")
    for package, module in (("binary:b", ""), ("b", ""), ("a", "m:1"), ("binary:a", ""), ("c", "")):
        rows.add(package, "2099-0001", ("unfixed", ""), module)
    head = {"kind": "rows", "schema_version": "1.0", "distro": "rhel", "release": "8", "ecosystem": "rpm", "package_kind": "source",
            "feed": "f", "feed_time": "2026-12-20T10:00:00Z", "url": "https://example.org/{id}", "licence": "x"}
    raw, records = files.rows_raw(rows, head)
    written = [json.loads(i) for i in raw.decode().splitlines()[1:]]
    assert [(i["package"], i.get("module"), i.get("package_kind")) for i in written] == [
        ("a", None, "binary"), ("a", "m:1", None), ("b", None, None), ("b", None, "binary"), ("c", None, None)]
    assert all(schemas.schema_errors(schemas.BUNDLE_REF + "#/$defs/rows_line", i) == [] for i in written)
    assert files.read_rows(tmp_path, files.write(tmp_path, rows.path, raw, records, head)).packages == rows.packages
    assert report.package_name("binary:b", "m:1") == "binary package b (m:1)"


@pytest.mark.parametrize("which", ["debian", "kev"])
def test_a_feed_from_the_future_is_left_out(run, site, tmp_path, which):
    """Its time would become the feed_time of the bundle, and every correct file after it would count as older."""
    run()
    sign(run, tmp_path)
    before = {e["path"]: e["feed_time"] for e in read_json(run.out / MANIFEST)["bundles"]}
    if which == "debian":
        site.put(DEBIAN, site.bodies[DEBIAN] + b"\n", "Thu, 01 Jan 2099 00:00:00 GMT")
    else:
        site.put(KEV, json.dumps({**json.loads(site.bodies[KEV]), "dateReleased": "2099-01-01T00:00:00Z"}).encode())
    summary = run()
    assert {e["path"]: e["feed_time"] for e in read_json(run.out / MANIFEST)["bundles"]} == before
    assert "the feed says it is from 2099-01-01T00:00:00Z, and that is in the future" in (run.out / REPORT).read_text()
    assert summary["feeds"][which].startswith("kept: ")
    # The server is right again, with the same bytes and the same validator.
    site.modified[DEBIAN] = NEW
    site.put(KEV, json.dumps({**json.loads(site.bodies[KEV]), "dateReleased": "2026-12-24T00:00:00Z"}).encode())
    assert run()["feeds"][which] == "new"


def test_a_clock_that_is_a_little_ahead_is_no_reason_to_leave_a_feed_out(run, site):
    site.modified[DEBIAN] = "Fri, 25 Dec 2026 12:20:00 GMT"  # NOW is 12:00
    run()
    assert entry(run.out, "rows/debian-12.jsonl.gz")["feed_time"] == "2026-12-25T12:00:00Z"


def test_a_header_has_to_be_the_one_of_the_entry(tmp_path):
    good = ['{"package":"a","unfixed":["2099-0001"]}']
    assert len(files.read_rows(tmp_path, _rows_file(tmp_path, good))) == 1
    for change in ({"feed_time": "2026-12-21T10:00:00Z"}, {"distro": "ubuntu"}, {"schema_version": "2.0"}, {"licence": "other"}):
        with pytest.raises(FeedError, match="header"):
            files.read_rows(tmp_path, _rows_file(tmp_path, good, **change))


def test_unpacking_stops_at_the_stated_size():
    bomb = files.pack(bytes(50 << 20))
    assert len(bomb) < 100_000
    tracemalloc.start()
    try:
        for size in (10, 1 << 20):
            with pytest.raises(FeedError, match="does not unpack to exactly"):
                files.unpack(bomb, size)
        assert tracemalloc.get_traced_memory()[1] < 5 << 20  # the 50 MB were never made
    finally:
        tracemalloc.stop()
    packed = files.pack(b"abc")
    assert files.unpack(packed, 3) == b"abc" == gzip.decompress(packed)
    for bad in (packed + b"x", packed + packed, packed[:-1], b"plain"):
        with pytest.raises(FeedError):
            files.unpack(bad, 3)


def test_ranges_are_written_and_read(tmp_path):
    rows = ReleaseRows("ubuntu", "22.04")
    for cve, statement in {"2099-0001": ("range", "1.2-1 1.4-3"), "2099-0002": ("range", "1.2-1 "), "2099-0003": ("range", "1.2-1 1.4-3")}.items():
        rows.add("pkg", cve, statement)
    assert files.package_line("pkg", "", rows.packages[("pkg", "")])["ranges"] == [
        {"introduced": "1.2-1", "ids": ["2099-0002"]}, {"introduced": "1.2-1", "fixed": "1.4-3", "ids": ["2099-0001", "2099-0003"]}]
    head = {"kind": "rows", "schema_version": "1.0", "distro": "ubuntu", "release": "22.04", "ecosystem": "deb", "package_kind": "source",
            "feed": "f", "feed_time": "2026-12-20T10:00:00Z", "url": "https://example.org/{id}", "licence": "x"}
    raw, records = files.rows_raw(rows, head)
    assert files.read_rows(tmp_path, files.write(tmp_path, rows.path, raw, records, head)).packages == rows.packages


# --- the command line ---------------------------------------------------------------------------------------------


def test_the_command(run, site, tmp_path, monkeypatch, capsys):
    from provaforge.bundles import download

    monkeypatch.setattr(config, "BUNDLE_RELEASES", RELEASES)
    # The command takes the time of the machine, so the downloads do too: the lists about attacks say on which day they were read.
    monkeypatch.setattr(download, "Downloads", lambda directory, **options: site.downloads(directory, **{"clock": utc_now, **options}))
    base = ["bundle", "--out", str(run.out), "--content", str(run.content), "--downloads", str(tmp_path / "downloads"), "--jobs", "1"]
    assert cli.main(base) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["report_sha256"] == sha256_hex((run.out / REPORT).read_bytes()) and printed["bytes"] < printed["raw_bytes"]
    before = tree(run.out)
    assert cli.main([*base, "--offline"]) == 0 and tree(run.out) == before
    site.status[DEBIAN] = 404
    assert cli.main(base) == 1  # complete for the other feeds, and somebody has to look
    assert cli.main([*base, "--only", "nvd"]) == 2


def test_the_excerpts_are_what_the_site_serves():
    """Guards the test set-up: both archives hold the excerpts and the entries that must be ignored."""
    assert len(ubuntu_files()) == 7 and len(redhat_files()) == 9 and UBUNTU.endswith(".tar.xz")
    assert load("kev.json")["count"] == len(load("kev.json")["vulnerabilities"])
