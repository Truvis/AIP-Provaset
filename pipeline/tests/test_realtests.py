"""The real tests on their way to the scanners: none without a proof, none that touches, and the real scanner takes them."""

from __future__ import annotations

import copy
import gzip
import hashlib
import importlib.util
import json
import shutil
import subprocess

import pytest
import yaml
from conftest import REPO_ROOT
from test_added import ADDS, ONE, content, first_release, ways  # noqa: F401 (fixtures)

from provaforge import added, realtests, signing
from provaforge.signing import SigningError
from provaforge.util import PipelineError, pretty_json, read_json

KERNEL = REPO_ROOT / "schema/testdata/valid/realtest.kernel.json"


def state(kind, got, finding, name=None):
    fields = {"answer": [{"open": "taken", "shut": "refused"}[got]]}
    return {"kind": kind, "name": name or f"a machine, {kind}", "software": ["demo 1.0"], "made_with": ["docker: debian12"], "expected": got, "got": got, "finding": finding, "answers": {"ask": {"outcome": "answered", "fields": fields}}}


def proof_of(raw):
    test = json.loads(raw)
    rows = [{"state": f"a machine, {kind}", "runs": 200, "same": 200, "logs": ["/var/log/demo"], "lines": [], "alarming": 0} for kind in ("open", "shut")]
    return {
        "schema_version": "1.0", "test": test["id"], "test_version": test["version"], "test_sha256": hashlib.sha256(raw).hexdigest(), "made_on": "2027-01-01", "engine": "0.5.0",
        "states": [state("open", "open", True), state("repaired", "open", False), state("shut", "shut", True), state("other", "open", False)], "row": rows,
        "cost": {"connections": 0, "commands": 1, "sent_bytes": 0, "received_bytes": 9, "median_ms": 4.5, "target_cpu_ms": None}, "not_proven": ["Everything else"],
    }  # fmt: skip


def put_test(where, document=None, proof=None):
    document = document or read_json(KERNEL)
    raw = pretty_json(document)
    (where / "tests").mkdir(exist_ok=True)
    (where / "tests" / f"{document['id']}.json").write_bytes(raw)
    (where / "tests" / f"{document['id']}.proof.json").write_bytes(pretty_json(proof or proof_of(raw)))


def test_every_test_of_the_repository_has_its_proof():
    assert len(realtests.load(REPO_ROOT / "content")) >= 8


def test_what_no_scanner_runs_is_not_packed():
    test = read_json(REPO_ROOT / "schema/testdata/valid/realtest.web.json")
    assert realtests.waits(test) == ""
    for method, path, waits in (("OPTIONS", "/any/path", True), ("OPTIONS", "/", False), ("OPTIONS", "*", False), ("GET", "/", False), ("GET", "/maintenance/begin", True), ("HEAD", "/maintenance/begin", True)):
        test["steps"][0].update(method=method, path=path)
        assert bool(realtests.waits(test)) == waits, f"{method} {path}"
    assert realtests.waits({**test, "class": "touches"})


def test_the_judge_says_what_the_scanner_says():
    """The examples of each test run in the scanner too, with the same results."""
    seen = 0
    for path in sorted((REPO_ROOT / "content/tests").glob("*.json")):
        if not path.name.endswith(".proof.json"):
            test = read_json(path)
            for example in test["examples"]:
                assert realtests.judge(test, example["answers"]) == example["expect"], f"{path.name}: {example['name']}"
                seen += 1
    assert seen > 40


def test_a_test_that_can_only_say_open_has_a_shut_machine_all_the_same():
    """Without shut_when the answer about a shut door is "not checked", and the proof has to show that on a machine with the flaw."""
    test = read_json(KERNEL)
    del test["shut_when"]
    raw = pretty_json(test)
    proof = proof_of(raw)
    assert any("the answers that stand there mean not_checked and not shut" in line for line in realtests.proof_problems(raw, test, proof))
    proof["states"][2].update(got="not_checked", expected="not_checked")
    assert realtests.proof_problems(raw, test, proof) == []
    assert realtests.judge(test, proof["states"][2]["answers"]) == "not_checked"
    for change, why in ((lambda p: p["states"][2].update(finding=False), "on which the door was shut"), (lambda p: p["row"][1].update(state="a machine, open"), "whose door was not checked"),
                        (lambda p: p["states"].append(state("open", "shut", True, "behind a proxy")), "mean not_checked and not shut")):
        bad = copy.deepcopy(proof)
        change(bad)
        assert any(why in line for line in realtests.proof_problems(raw, test, bad)), why


WRONG = [
    (lambda p: p.update(test_sha256="0" * 64), "another version of the test"),
    (lambda p: p.update(test_version=2), "another version of the test"),
    (lambda p: p["states"].pop(1) and p["states"].append(state("open", "open", True, "one more")), "no machine of the kind repaired"),
    (lambda p: p["states"][3].update(expected="shut", got="shut"), "open on no machine of the kind other"),
    (lambda p: p["states"][0].update(finding=False), "no machine with the flaw on which the door was open"),
    (lambda p: p["states"][2].update(got="open"), "open and not shut"),
    (lambda p: p["states"][0].update(answers={"ask": {"outcome": "answered"}}), "the answers that stand there mean not_checked and not open"),
    (lambda p: p["states"][0]["answers"]["ask"]["fields"].update(answer=["refused"]), "the answers that stand there mean shut and not open"),
    (lambda p: p["row"][0]["lines"].append({"text": "named[N]: query (cache) denied", "count": 200}), "looks like an attack or a fault: named"),
    (lambda p: p["states"][1].update(finding=True), "the scanner finds the flaw there"),
    (lambda p: p["row"][0].update(same=199), "199 of 200"),
    (lambda p: p["row"][0].update(runs=20, same=20), "20 of 20"),
    (lambda p: p["row"][1].update(state="a machine, open"), "no row of runs on a machine whose door was shut"),
    (lambda p: p["row"][1].update(alarming=3), "3 lines in the logs"),
    (lambda p: p["row"].pop(), "has 1 entries"),
    (lambda p: p.update(reviewed_by=["Jane Example"]), "unknown field"),
    (lambda p: p.pop("not_proven"), "has no not_proven"),
]


@pytest.mark.parametrize("change,said", WRONG)
def test_a_proof_that_does_not_stand(tmp_path, change, said):
    raw = pretty_json(read_json(KERNEL))
    proof = copy.deepcopy(proof_of(raw))
    put_test(tmp_path, proof=proof)
    assert list(realtests.load(tmp_path)) == ["kernel-bpf"]
    change(proof)
    put_test(tmp_path, proof=proof)
    with pytest.raises(SigningError, match=said):
        realtests.load(tmp_path)


def test_a_test_without_a_proof_and_strange_files(tmp_path):
    put_test(tmp_path)
    for path, said in (("kernel-bpf.proof.json", "has no proof"), ("kernel-bpf.json", "a proof without a test")):
        kept = (tmp_path / "tests" / path).read_bytes()
        (tmp_path / "tests" / path).unlink()
        with pytest.raises(SigningError, match=said):
            realtests.load(tmp_path)
        (tmp_path / "tests" / path).write_bytes(kept)
    for name in ("run.sh", "A.json", "other.json"):
        (tmp_path / "tests" / name).write_bytes((tmp_path / "tests/kernel-bpf.json").read_bytes())
        with pytest.raises(SigningError):
            realtests.load(tmp_path)
        (tmp_path / "tests" / name).unlink()
    (tmp_path / "tests/linked.json").symlink_to(tmp_path / "tests/kernel-bpf.json")
    (tmp_path / "tests/linked.proof.json").symlink_to(tmp_path / "tests/kernel-bpf.proof.json")
    with pytest.raises(SigningError, match="is no file"):
        realtests.load(tmp_path)


def test_what_is_packed(content, tmp_path):  # noqa: F811
    assert realtests.pack(content, b"index") is None
    put_test(content)
    touches = {**read_json(KERNEL), "id": "one-that-touches", "class": "touches"}
    touches["provenance"] = {**touches["provenance"], "reviewed_by": ["Jane Example"]}
    put_test(content, touches)
    raw = realtests.pack(content, b"index")
    assert realtests.names(raw) == ["kernel-bpf"] and json.loads(raw)["index_sha256"] == hashlib.sha256(b"index").hexdigest()
    schema = signing._schema(realtests.SCHEMA)
    assert json.loads(raw).keys() <= schema["$defs"]["set"]["properties"].keys()
    out = tmp_path / "part"
    assert added.sign(content, out, ADDS)["tests"] == 1
    signature = read_json(out / realtests.SIGNATURE)
    assert signing.verify_signature((out / realtests.FILE).read_bytes(), signature, ADDS.public_document())
    # The last test goes, and so does the file of the part before.
    shutil.rmtree(content / "tests")
    assert added.sign(content, out, ADDS)["tests"] == 0 and not (out / realtests.FILE).exists() and not (out / realtests.SIGNATURE).exists()


def test_the_scanner_gets_them(ways):  # noqa: F811
    first_release(ways)
    assert ways.deliver_added(later=-20)["tests"] == 0
    where = ways.clone("run")
    put_test(where / "content")
    ways.commit(where, "a real test")
    # No detection has changed, and still there is something new.
    result = ways.deliver_added(later=-10)
    assert result["delivered"] is True and result["tests"] == 1
    live = ways.live() / "added"
    assert (live / realtests.FILE).is_file() and (live / realtests.SIGNATURE).is_file()
    ways.pull()
    assert (ways.root / "state/added" / realtests.FILE).is_file()
    assert ways.deliver_added(later=-5)["delivered"] is False
    # The scanner has the last word: a test that could do harm is not delivered, with whatever proof.
    harm = read_json(KERNEL)
    harm["steps"][0]["question"] = "reboot"
    where = ways.clone("run")
    put_test(where / "content", harm)
    ways.commit(where, "a bad test")
    with pytest.raises(PipelineError, match="does not take all of it"):
        ways.deliver_added(later=-1)


def prover(tmp_path, monkeypatch):
    """lab/realtests/prove.py over a repository of its own. Nothing is started."""
    spec = importlib.util.spec_from_file_location("prove", REPO_ROOT / "lab/realtests/prove.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", tmp_path)
    (tmp_path / "content/tests").mkdir(parents=True)
    (tmp_path / "states").mkdir()
    return module


def test_a_proof_says_how_its_machines_are_made(tmp_path, monkeypatch):
    """The file of states of a daily run stays in a session that is gone, and nobody could repeat the proof."""
    prove, name = prover(tmp_path, monkeypatch), "ssh-terrapin"
    machines = yaml.safe_load((REPO_ROOT / f"lab/realtests/states/{name}.yaml").read_text())
    with pytest.raises(SystemExit, match="does not say how its machines are made"):
        prove.machines_of(name, tmp_path / "states")
    path = tmp_path / f"content/tests/{name}.proof.json"
    path.write_text(json.dumps({"machines": machines}))
    assert prove.machines_of(name, tmp_path / "states") == machines
    for words in (["--privileged"], ["-v", "/:/host"], ["--security-opt", "seccomp=unconfined", "--pid", "host"], ["--cap-add", "SYS_ADMIN"]):
        machines["states"][0]["docker"] = words
        path.write_text(json.dumps({"machines": machines}))
        with pytest.raises(SystemExit, match="does not get that"):
            prove.machines_of(name, tmp_path / "states")
    (tmp_path / f"states/{name}.yaml").write_text(yaml.safe_dump(machines))
    assert prove.machines_of(name, tmp_path / "states") == machines, "a file of our own is not a file of somebody else"


def test_a_flaw_that_no_machine_has_is_not_proven(tmp_path, monkeypatch):
    """A test got a proof for a flaw that the scanner had found nowhere: its detection was in a file of another name, and nobody said so."""
    prove = prover(tmp_path, monkeypatch)
    (said,) = prove.missed({"CVE-2026-0001", "CVE-2026-0002"}, {"CVE-2026-0001"})
    assert said.startswith("CVE-2026-0002: the scanner found it on no machine") and prove.missed({"CVE-2026-0001"}, {"CVE-2026-0001"}) == []
    (tmp_path / "content/tests/demo.json").write_text(json.dumps({"flaws": [{"id": "CVE-2026-0001"}]}))
    (tmp_path / "states/demo.yaml").write_text("states: []")
    more = tmp_path / "by-hand.json"
    more.write_text(json.dumps({"id": "CVE-2026-0001"}))
    with pytest.raises(SystemExit, match="only from a file with its number as the name, CVE-2026-0001.json"):
        prove.prove("demo", type("", (), {"states": tmp_path / "states", "detection": [more]}), tmp_path, tmp_path / "key")


@pytest.mark.parametrize("name", sorted(p.stem for p in (REPO_ROOT / "lab/realtests/states").glob("*.yaml")))
def test_the_machines_fit_into_a_proof(name):
    schema = signing._schema(realtests.SCHEMA)
    machines = yaml.safe_load((REPO_ROOT / f"lab/realtests/states/{name}.yaml").read_text())
    assert signing.form_problems(machines, schema["$defs"]["proof"]["properties"]["machines"], schema, "the machines") == []


def test_a_program_without_a_package_is_found_by_version_data(tmp_path, scanner):
    """Of the file of a release only what it says about the flaws of the test is taken, and the scanner gets it as a signed release of this run."""
    spec = importlib.util.spec_from_file_location("prove", REPO_ROOT / "lab/realtests/prove.py")
    prove = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prove)
    head = {"kind": "rows", "schema_version": "1.3", "distro": "programs", "release": "all", "ecosystem": "program", "package_kind": "binary", "scheme": "early2", "feed": "cve-list",
            "feed_time": "2026-12-26T22:12:58Z", "url": "https://www.cve.org/CVERecord?id={id}", "licence": "CVE Program Terms of Use"}  # fmt: skip
    drupal = {"package": "drupal", "name": "Drupal core", "scheme": "drupal", "undetermined": ["2017-6919"], "ranges": [{"introduced": "0.0", "fixed": "10.6.23", "ids": ["2026-136716"]}, {"introduced": "0.0", "fixed": "10.6.24", "ids": ["2026-154269", "2026-1"]}],
              "listed": {"9.0.1": ["2020-13664"]}, "repaired": [{"from": "10.6.24", "below": "10.7", "ids": ["2026-154269"]}]}
    other = {"package": "moodle", "name": "Moodle", "scheme": "dotted", "ranges": [{"introduced": "0", "fixed": "4.1", "ids": ["2026-2"]}]}
    path = tmp_path / "programs-all.jsonl.gz"
    path.write_bytes(gzip.compress("\n".join(map(json.dumps, (head, drupal, other))).encode()))
    rows = prove.about(path, {"CVE-2026-154269"})
    assert json.loads(rows[0]) == head and [json.loads(row) for row in rows[1:]] == [
        {"package": "drupal", "name": "Drupal core", "scheme": "drupal", "ranges": [{"introduced": "0.0", "fixed": "10.6.24", "ids": ["2026-154269"]}], "repaired": drupal["repaired"]}]
    with pytest.raises(SystemExit, match="names none of CVE-2026-3"):
        prove.about(path, {"CVE-2026-3"})

    content_, root = tmp_path / "content", tmp_path / "root"
    (content_ / "detections").mkdir(parents=True)
    test = read_json(REPO_ROOT / "content/tests/drupal-jsonapi.json")
    prove.release(content_, test, rows)
    for name, text in (("etc/os-release", 'ID=debian\nVERSION_ID="12"\n'), ("var/lib/dpkg/status", "Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 12.4\n\n"), ("var/www/html/core/lib/Drupal.php", "<?php\nclass Drupal {\n  const VERSION = '10.6.23';\n}\n"), ("etc/apache2/sites-enabled/000-default.conf", "<VirtualHost *:80>\n\tDocumentRoot /var/www/html\n</VirtualHost>\n")):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    done = subprocess.run([scanner, "scan", "--content", str(content_), "--target", f"rootfs:{root}"], capture_output=True, text=True, check=False)
    report = json.loads(done.stdout)
    assert report["content"]["tests"]["loaded"] == 1, report["content"]["tests"]
    assert [f["id"] for f in report["targets"][0]["findings"] if f["id"].startswith("CVE-")] == ["CVE-2026-154269"], done.stderr
