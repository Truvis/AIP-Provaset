"""The closed lists, the places of detections and what a detection says about itself (docs/CONTENT_LAYOUT.md)."""

from __future__ import annotations

import json
import shutil

import pytest
from conftest import REPO_ROOT

from provaforge import cli
from provaforge.taxonomy import check, load_taxonomy, place_of, year_of
from provaforge.util import PipelineError, pretty_json, read_json

SSHD, SSH, NGINX, MP4, SUDO, CUPS = "CVE-2024-6387", "CVE-2025-26465", "CVE-2021-23017", "CVE-2022-41741", "CVE-2021-3156", "CVE-2024-47176"
SAMPLES = (SSHD, SSH, NGINX, MP4, SUDO, CUPS)


@pytest.fixture
def content(tmp_path):
    """A copy of six real detections and of the two lists, in one flat directory."""
    root = tmp_path / "content"
    (root / "detections").mkdir(parents=True)
    for name in ("taxonomy.yaml", "withdrawn.yaml"):
        shutil.copy(REPO_ROOT / "content" / name, root / name)
    for name in SAMPLES:
        source = next((REPO_ROOT / "content" / "detections").rglob(f"{name}.json"))
        shutil.copy(source, root / "detections" / source.name)
    return root


def edit(content, name, change):
    path = content / "detections" / f"{name}.json"
    document = read_json(path)
    change(document)
    path.write_bytes(pretty_json(document))
    return document


def words(**values):
    return lambda document: document["taxonomy"].update(values)


def replace(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def withdraw(content, *entries):
    lines = ["format: provaset-withdrawn/1", "entries:" if entries else "entries: []"]
    for entry in entries:
        entry = {"takes_back": "detection", "date": "2026-12-25", "reason": "wrong", "note": "It was wrong.", **entry}
        lines.append("  - " + json.dumps(entry))
    (content / "withdrawn.yaml").write_text("\n".join(lines) + "\n")


# --- the content of this repository --------------------------------------------------------------


def test_the_detections_of_this_repository_fit_their_lists():
    result = check(REPO_ROOT / "content")
    assert result.errors == []
    assert len(result.detections) >= 7


def test_the_copy_passes_without_a_warning(content):
    result = check(content)
    assert result.errors == [] and result.warnings == [] and [d.id for d in result.detections] == sorted(SAMPLES)


# --- the lists ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("package", "product"),
    [
        ("openssh", "openssh"), ("nginx-common", "nginx"), ("linux", "linux"), ("linux-aws-6.8", "linux"), ("kernel-rt", "linux"),
        ("linux-firmware", None), ("linux-firmware-intel-wireless", None), ("linux-pam", None), ("php7.4", "php"), ("phpmyadmin", None),
        ("ssh", None), ("openssh-sftp-server", None),
    ],
)
def test_a_package_belongs_to_one_product(package, product):
    assert load_taxonomy(REPO_ROOT / "content").product_of(package) == product


def test_the_most_exact_entry_wins(content):
    replace(content / "taxonomy.yaml", "  squid:\n", "  special:\n    label: Special\n    group: kernel\n    packages: [linux-aws*]\n  squid:\n")
    lists = load_taxonomy(content)
    assert [lists.product_of(p) for p in ("linux-aws-6.8", "linux-azure", "linux")] == ["special", "linux", "linux"]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  curl:\n", "  bind:\n    label: Two\n    group: mail\n    packages: [two]\n  curl:\n", "'bind' stands twice"),
        ("  bind:\n    label", "  zebra:\n    label", "busybox stands behind zebra"),
        ("group: remote-access", "group: remote", "the group 'remote' is not in the list"),
        ("packages: [curl]", "packages: [curl, openssl]", "openssl belongs to curl and to openssl"),
        ("family: linux", "family: unix", "the family 'unix' is not in the list"),
        ("format: provaset-taxonomy/1", "format: provaset-taxonomy/2", "provaset-taxonomy/1"),
        ("  curl:\n", "  Curl:\n", "Curl"),
        ("reasons:", "severities:", "reasons"),
        ("      server: sshd", "      server: sshd\n      agent: ssh-agent", "agent stands behind server"),
        ("    label: curl\n", "    label: curl\n    severity: high\n", "severity"),
        ("  curl:\n", "  2026:\n", "is not text"),
        ("types:", "types: [", "cannot be used"),
    ],
)
def test_a_mistake_in_the_lists_is_named(content, old, new, message):
    replace(content / "taxonomy.yaml", old, new)
    with pytest.raises(PipelineError, match=message.replace("[", r"\[")):
        check(content)


def test_the_lists_have_to_be_there(content):
    (content / "taxonomy.yaml").unlink()
    with pytest.raises(PipelineError, match="cannot read"):
        check(content)


# --- one detection ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "change", "message"),
    [
        (SSHD, words(type="script"), "the type 'script' is not on the list"),
        (SSHD, words(products=["openssh-server"], subsystems=[]), "the product 'openssh-server' is not in content/taxonomy.yaml"),
        (SSHD, words(subsystems=["openssh/agent"]), "the subsystem openssh/agent is not in"),
        (SSHD, words(subsystems=["nginx/resolver"]), "belongs to a product that the detection does not name"),
        (SSHD, words(tags=["critical"]), "the tag 'critical' is not on the list"),
        (SSHD, words(type="version"), "has a condition"),
        (SUDO, words(type="configuration"), "neither an exposure condition nor a mitigation"),
        (SSHD, words(type="web"), "has no probe"),
        (SSHD, words(type="policy"), "names CVE-2024-6387"),
        (SUDO, words(type="end-of-life"), "names CVE-2021-3156"),
        (SSHD, words(products=["nginx"], subsystems=[]), "the package openssh belongs to openssh, which is not among"),
        (SSHD, words(products=["openssh", "nginx"]), "the product nginx has no version row"),
        (SSHD, lambda d: d["applicability"]["rows"][0].update(package="tinyssh"), "the package tinyssh belongs to no product"),
        (SSHD, lambda d: d["applicability"]["rows"][0].update(distro="gentoo"), "the platform gentoo is not in"),
    ],
)
def test_a_contradiction_is_named(content, name, change, message):
    edit(content, name, change)
    errors = check(content).errors
    assert errors and all(error.startswith(f"{name}.json: ") for error in errors)
    assert any(message in error for error in errors), errors


@pytest.mark.parametrize("value", [{"type": "version"}, {"type": "version", "products": []}, {"type": "version", "products": ["sudo"], "severity": "high"}, {"type": "Version", "products": ["sudo"]}])
def test_the_form_is_a_rule_of_the_schema(content, value):
    edit(content, SUDO, lambda d: d.update(taxonomy=value))
    assert "fails the detection schema: /taxonomy" in check(content).errors[0]


def test_work_from_before_the_lists_is_a_warning_with_a_suggestion(content):
    edit(content, NGINX, lambda d: d.pop("taxonomy"))
    edit(content, SUDO, lambda d: d.pop("taxonomy"))
    result = check(content)
    assert result.errors == []
    assert "type configuration, products nginx" in result.warnings[0] and "type version, products sudo" in result.warnings[1]


# --- ids and places ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "year"),
    [("CVE-2024-6387", "2024"), ("CHK-2026-0001", "2026"), ("CHK-2026-123456", "2026"), ("CHK-2026-001", None), ("CHK-26-0001", None), ("PROVASET-EXAMPLE-0001", None), ("PLATFORM-EOL", None), ("CHK-1999-0001", None)],
)
def test_the_year_is_read_from_the_id(name, year):
    assert year_of(name) == year


def test_an_id_of_another_kind_is_refused(content):
    path = content / "detections" / f"{SUDO}.json"
    document = {**read_json(path), "id": "SUDO-1", "aliases": [SUDO]}
    path.unlink()
    (content / "detections" / "SUDO-1.json").write_bytes(pretty_json(document))
    assert "neither a CVE id nor of the form CHK-YYYY-NNNN" in check(content).errors[0]


def move(content, *names):
    for name in names:
        target = content / "detections" / place_of(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(content / "detections" / f"{name}.json", target)


def test_both_layouts_are_read_and_a_mixture_is_not(content):
    before = check(content)
    move(content, *SAMPLES[:-1])
    assert check(content).errors == [f"{CUPS}.json: detections now lie in directories by year, move it to 2024/{CUPS}/{CUPS}.json"]
    move(content, CUPS)
    after = check(content)
    assert after.errors == [] and [d.raw for d in after.detections] == [d.raw for d in before.detections]
    assert (content / "detections" / "2024" / SSHD / f"{SSHD}.json").is_file()


@pytest.mark.parametrize("wrong", ["2023/CVE-2024-6387/CVE-2024-6387.json", "2024/CVE-2024-6387.json", "openssh/CVE-2024-6387/CVE-2024-6387.json", "2024/CVE-2024-6387/detection.json"])
def test_a_wrong_place_is_named(content, wrong):
    target = content / "detections" / wrong
    target.parent.mkdir(parents=True)
    shutil.move(content / "detections" / f"{SSHD}.json", target)
    assert f"{wrong}: {SSHD} belongs in 2024/{SSHD}/{SSHD}.json" in check(content).errors


def test_one_id_stands_in_one_place(content):
    target = content / "detections" / place_of(SSHD)
    target.parent.mkdir(parents=True)
    shutil.copy(content / "detections" / f"{SSHD}.json", target)
    assert any(f"{SSHD} stands in" in error and "too" in error for error in check(content).errors)


@pytest.mark.parametrize("text", ["{", "[]", '{"id": "CVE-2024-6387"}', "[" * 5000])
def test_a_file_that_is_no_detection_is_named(content, text):
    (content / "detections" / "CVE-2024-9999.json").write_text(text)
    assert check(content).errors[0].startswith("CVE-2024-9999.json: ")


# --- one CVE and several detections ----------------------------------------------------------------


def second(content, name, new_id, **changes):
    document = {**read_json(content / "detections" / f"{name}.json"), "id": new_id, **changes}
    (content / "detections" / f"{new_id}.json").write_bytes(pretty_json(document))


def test_two_detections_for_one_cve_need_different_products(content):
    second(content, SUDO, "CHK-2026-0001", aliases=[SSHD])
    assert check(content).errors == []
    second(content, SSH, "CHK-2026-0002", aliases=[SSHD])
    assert check(content).errors == [f"CHK-2026-0002 and {SSHD} both answer for {SSHD} in openssh. One CVE has one answer per product"]


def test_a_cve_among_the_aliases_counts(content):
    second(content, NGINX, "CVE-2022-41742")
    assert any(f"{MP4} and CVE-2022-41742 both answer for CVE-2022-41742 in nginx" in error for error in check(content).errors)


def test_who_speaks_for_what_needs_both_taxonomies(content):
    second(content, SUDO, "CHK-2026-0001", aliases=[SSHD])
    edit(content, "CHK-2026-0001", lambda d: d.pop("taxonomy"))
    assert any("Give both a taxonomy" in error for error in check(content).errors)


def test_a_withdrawn_detection_makes_room(content):
    second(content, SSH, "CHK-2026-0002", aliases=[SSHD])
    withdraw(content, {"id": "CHK-2026-0002"})
    assert check(content).errors == []


# --- withdrawn entries ---------------------------------------------------------------------------------


def test_withdrawn_entries_are_read(content):
    withdraw(
        content,
        {"id": "CHK-2026-0009", "takes_back": "id", "reason": "duplicate", "replaced_by": SUDO},
        {"id": SSHD, "takes_back": "row", "row": "debian/12/openssh"},
        {"id": SSH},
    )
    result = check(content)
    assert result.errors == [] and result.withdrawn_ids == {"CHK-2026-0009", SSH}


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ([{"id": SSH, "reason": "boring"}], "the reason 'boring' is not in the list"),
        ([{"id": SSH, "date": "2026-02-30"}], "is no day"),
        ([{"id": SSH, "note": ""}], "/entries/0/note"),
        ([{"id": SSH, "takes_back": "row"}], "'row' is a required property"),
        ([{"id": SSH, "row": "debian/12/openssh"}], "goes with takes_back: row only"),
        ([{"id": SSH, "takes_back": "row", "row": "debian/openssh"}], "/entries/0/row"),
        ([{"id": SSH}, {"id": SSHD}], "in order of id"),
        ([{"id": SSH}, {"id": SSH}], f"{SSH} stands twice"),
        ([{"id": SSH, "replaced_by": SSH}], "replaced by itself"),
        ([{"id": SSH, "by": "somebody"}], "'by' was unexpected"),
    ],
)
def test_a_mistake_in_the_withdrawn_file_is_named(content, entries, message):
    withdraw(content, *entries)
    with pytest.raises(PipelineError, match=message):
        check(content)


def test_a_successor_has_to_be_in_use(content):
    withdraw(content, {"id": SSH, "replaced_by": "CHK-2026-0005"})
    assert check(content).errors == [f"withdrawn.yaml: {SSH} is replaced by CHK-2026-0005, which is not a detection in use"]
    withdraw(content, {"id": SSHD}, {"id": SSH, "replaced_by": SSHD})
    assert "not a detection in use" in check(content).errors[0]


# --- the command -------------------------------------------------------------------------------------------


def test_the_check_of_the_command_line(content, capsys):
    assert cli.main(["catalogue", "--check", "--content", str(content)]) == 0
    assert json.loads(capsys.readouterr().out) == {"detections": 6, "withdrawn": 0, "errors": [], "warnings": []}
    edit(content, SSHD, words(tags=["critical"]))
    assert cli.main(["catalogue", "--check", "--content", str(content)]) == 1
    assert "critical" in json.loads(capsys.readouterr().out)["errors"][0]
    (content / "taxonomy.yaml").write_text("x")
    assert cli.main(["catalogue", "--check", "--content", str(content)]) == 2
