"""The part of the content that may only add: made on GitHub after a merge, signed with a key of its own, and pulled by the real scanner."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import timedelta

import pytest
from conftest import REPO_ROOT
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_deliver import KEY, Way, git

from provaforge import added, deliver, signing
from provaforge.release import SigningKey, release
from provaforge.signing import SigningError
from provaforge.util import PipelineError, pretty_json, read_json, utc_now

ADDS = SigningKey("add-2026", Ed25519PrivateKey.from_private_bytes(bytes(range(2, 34))))
ONE, TWO = "CVE-2026-9256", "CVE-2023-4911"


def detection(name, **provenance):
    document = read_json(REPO_ROOT / f"content/detections/{name}.json")
    document["provenance"].update(provenance)
    return document


def put(content, name, document=None):
    folder = content / "added/detections"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_bytes(pretty_json(document or detection(name)))


@pytest.fixture
def content(tmp_path):
    """A content directory with one detection that a person has read, one that nobody has read, and one that the daily run made."""
    root = tmp_path / "content"
    (root / "detections").mkdir(parents=True)
    (root / "keys/only-add").mkdir(parents=True)
    (root / "keys" / f"{KEY.key_id}.json").write_bytes(pretty_json(KEY.public_document()))
    (root / "keys/only-add" / f"{ADDS.key_id}.json").write_bytes(pretty_json(ADDS.public_document()))
    (root / "detections/CVE-2021-3156.json").write_bytes(pretty_json(detection("CVE-2021-3156", reviewed_by=["Jane Example"])))
    (root / "detections/CVE-2024-6387.json").write_bytes(pretty_json(detection("CVE-2024-6387")))
    put(root, ONE)
    return root


def test_what_goes_into_the_part(content):
    parts = added.files(content)
    assert sorted(parts) == ["CVE-2024-6387", ONE]
    # Written by the run: to the byte. Nobody has read the other one, and it says more than this part may say.
    assert parts[ONE] == (content / f"added/detections/{ONE}.json").read_bytes()
    here = json.loads(parts["CVE-2024-6387"])
    assert detection("CVE-2024-6387")["validation"]["tier"] == "T1" and here["validation"]["tier"] == "T3" and added.claims(here) == []
    assert added.files(content) == parts
    # The run has made a newer one.
    put(content, "CVE-2024-6387", {**here, "title": "A newer one"})
    assert json.loads(added.files(content)["CVE-2024-6387"])["title"] == "A newer one"
    # A person reads it, and it goes into the release. Another one is taken back.
    (content / "detections/CVE-2024-6387.json").write_bytes(pretty_json(detection("CVE-2024-6387", reviewed_by=["Jane Example"])))
    assert sorted(added.files(content)) == [ONE]
    entry = f"format: provaset-withdrawn/1\nentries:\n  - id: {ONE}\n    takes_back: detection\n    date: 2026-12-31\n    reason: wrong\n    note: The condition was wrong.\n"
    (content / "withdrawn.yaml").write_text(entry)
    assert sorted(added.files(content)) == []


def test_which_engine_the_part_asks_for(content):
    # An engine that calls itself 0.5.0 can be one whose console does not start with an unread check of today.
    assert json.loads(added.index(added.files(content), utc_now()))["min_engine"] == "0.6.0"


def test_an_alias_of_a_detection_with_a_reader_is_settled(content):
    document = detection("CVE-2021-3156", reviewed_by=["Jane Example"])
    document["aliases"] = [ONE]
    (content / "detections/CVE-2021-3156.json").write_bytes(pretty_json(document))
    assert sorted(added.files(content)) == ["CVE-2024-6387"]


@pytest.mark.parametrize("change, said", [
    (lambda d: d["provenance"].update(reviewed_by=["Jane Example"]), "names a person who has read it"),
    (lambda d: d["provenance"].update(reviewed_by=[" "]), "names a person who has read it"),
    (lambda d: d["provenance"].update(authored_by="human"), "does not say that a program made it"),
    (lambda d: d["validation"].update(approved_by=["Jane Example"]), "names a person who approved it"),
    (lambda d: d["validation"].update(tier="T1", fixtures=["x"]), "has the tier T1"),
    (lambda d: d.update(probes=[{}]), "sends requests"),
    (lambda d: d.update(id="CVE-2099-0001"), "no detection of the CVE"),
])  # fmt: skip
def test_what_the_run_may_not_write_stops_everything(content, change, said):
    document = detection(ONE)
    change(document)
    put(content, ONE, document)
    with pytest.raises(SigningError, match=said):
        added.files(content)


def test_nothing_else_lies_in_the_folder(content):
    (content / "added/detections/run.sh").write_text("#!/bin/sh\n")
    with pytest.raises(SigningError, match=r"run\.sh does not belong"):
        added.files(content)
    (content / "added/detections/run.sh").unlink()
    (content / "added/detections/CVE-2099-0001.json").symlink_to(content / "detections/CVE-2021-3156.json")
    with pytest.raises(SigningError, match="does not belong"):
        added.files(content)


def test_only_a_committed_key_that_may_only_add_signs(content, tmp_path):
    out = tmp_path / "part"
    with pytest.raises(SigningError, match="may do more than add"):
        added.sign(content, out, KEY)
    other = SigningKey("add-2027", Ed25519PrivateKey.generate())
    with pytest.raises(SigningError, match="is not committed"):
        added.sign(content, out, other)
    (content / "keys/release-x.json").write_bytes(pretty_json({**ADDS.public_document(), "key_id": "release-x"}))
    with pytest.raises(SigningError, match="may do everything as well"):
        added.sign(content, out, ADDS)
    assert not out.exists()
    # And the step that signs releases does not take it either.
    with pytest.raises(SigningError):
        signing.sign_index(tmp_path / "none.json", content, ADDS)


class Ways(Way):
    def __init__(self, root, scanner):
        super().__init__(root, scanner)
        first = root / "first"
        (first / "content/keys/only-add").mkdir()
        (first / "content/keys/only-add" / f"{ADDS.key_id}.json").write_bytes(pretty_json(ADDS.public_document()))
        put(first / "content", ONE)
        self.commit(first, "content: the first automatic detection")

    def commit(self, where, message):
        git(where, "add", "-A")
        git(where, "commit", "--quiet", "-m", message)
        git(where, "push", "--quiet", "origin", "HEAD:main")

    def merge(self, name, document=None):
        """What the run merges."""
        where = self.clone("run")
        put(where / "content", name, document)
        self.commit(where, f"content: {name}")

    def deliver_added(self, now=None, later=0):
        """The two jobs on GitHub: sign, and deliver."""
        signer, part = self.clone("sign-job"), self.root / "part"
        shutil.rmtree(part, ignore_errors=True)
        made = (now or utc_now()) + timedelta(minutes=later)
        added.sign(signer / "content", part, ADDS, made)
        where = self.clone("deliver-job")
        return deliver.deliver_added(deliver.Repo(where), where / "content", part, provaset_bin=self.scanner)

    def pull(self):
        """A scanner that trusts both keys: what it has of each part."""
        trust = self.root / "trust"
        (trust / "only-add").mkdir(parents=True, exist_ok=True)
        (trust / f"{KEY.key_id}.json").write_bytes(pretty_json(KEY.public_document()))
        (trust / "only-add" / f"{ADDS.key_id}.json").write_bytes(pretty_json(ADDS.public_document()))
        state = str(self.root / "state")
        done = subprocess.run([self.scanner, "content", "pull", "--source", str(self.live()), "--trust", str(trust), "--state", state], capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr
        status = json.loads(subprocess.run([self.scanner, "content", "status", "--state", state], capture_output=True, text=True, check=True).stdout)
        return status["active"], status["added"]


@pytest.fixture
def ways(tmp_path, real_provaset, monkeypatch):
    monkeypatch.setenv("PROVASET_BIN", real_provaset)
    return Ways(tmp_path, real_provaset)


def first_release(ways):
    where = ways.clone("release-job")
    release(where / "content", key=KEY, provaset_bin=ways.scanner)
    ways.commit(where, "content: release")
    return ways.deliver()


def test_both_parts_go_their_way_and_leave_each_other_alone(ways):
    result = ways.deliver_added(later=-10)
    assert result["delivered"] and result["detections"] == 1
    assert ways.show(deliver.LIVE, "content/index.json") is None  # nobody has released anything yet
    first_release(ways)
    main, extra = ways.pull()
    assert main["detections"] == 1 and extra["status"] == "current" and extra["active"]["detections"] == 1 and extra["active"]["key_id"] == ADDS.key_id
    # A day later: one more.
    ways.merge(TWO)
    released = ways.show(deliver.LIVE, "content/index.json")
    assert ways.deliver_added(later=-5)["detections"] == 2
    assert ways.show(deliver.LIVE, "content/index.json") == released
    main, extra = ways.pull()
    assert main["detections"] == 1 and extra["active"]["detections"] == 2
    # Another release keeps the added part, and a second delivery of the same one changes nothing.
    assert ways.deliver()["delivered"] is False
    assert git(ways.remote, "rev-list", "--count", deliver.LIVE) == "1"
    again = ways.deliver_added(later=-4)
    assert again["delivered"] is False and "already" in again["why"]


def test_the_scanner_has_the_last_word(ways):
    ways.deliver_added(later=-10)
    before = ways.tip(deliver.LIVE)
    broken = detection(TWO)
    broken["tests"][0]["expect"]["verdict"] = "not_applicable"
    ways.merge(TWO, broken)
    with pytest.raises(PipelineError, match=f"(?s)The scanner does not take all of it.*{TWO}"):
        ways.deliver_added(later=-5)
    assert ways.tip(deliver.LIVE) == before


def test_an_older_part_does_not_come_back(ways):
    ways.deliver_added(later=-5)
    ways.merge(TWO)
    with pytest.raises(PipelineError, match="Scanners refuse to go back"):
        ways.deliver_added(later=-50)
    with pytest.raises(PipelineError, match="has expired"):
        ways.deliver_added(later=-15 * 24 * 60)


def test_a_part_is_signed_again_before_it_ends(ways):
    """Nothing new was merged for a while. Tests stop when the index ends, so it is renewed."""
    ways.deliver_added(later=-8 * 24 * 60)
    assert ways.deliver_added(later=-1)["delivered"] is True


def test_the_command(content, tmp_path, capsys, monkeypatch):
    assert added.main(["build", "--content", str(content), "--part", str(tmp_path / "b")]) == 0
    assert json.loads(capsys.readouterr().out)["detections"] == 2
    monkeypatch.setenv(signing.ENV_SIGNING_KEY, json.dumps(ADDS.private_document()))
    assert added.main(["sign", "--content", str(content), "--part", str(tmp_path / "s")]) == 0
    assert signing.ENV_SIGNING_KEY not in __import__("os").environ
    for path in (tmp_path / "b/detections").iterdir():
        assert path.read_bytes() == (tmp_path / "s/detections" / path.name).read_bytes()
    monkeypatch.setenv(signing.ENV_SIGNING_KEY, "")
    assert added.main(["sign", "--content", str(content), "--part", str(tmp_path / "s")]) == 2
    assert "no signing key" in capsys.readouterr().err
