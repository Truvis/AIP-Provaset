"""From addresses to public.json, and that nothing of others stays."""

import json

import pytest

from provaforge.forge import packets
from provaforge.forge.front import readers
from provaforge.forge.front.chain import Waiting, forge_dir
from provaforge.forge.public import chain, find, take
from provaforge.util import PipelineError, write_json

from .world import CVE, RESEARCH, STRICT_VENDOR, TEXTS, UNKNOWN, VENDOR, Web, claim, reading, sign


def everything(root):
    return "".join(p.read_text(encoding="utf-8", errors="replace") for p in root.rglob("*") if p.is_file())


def test_the_whole_way(tmp_path):
    web = Web(dict(TEXTS))
    kept = chain.collect(tmp_path, CVE, web, urls=list(TEXTS), lists=False)
    assert [s["rank"] for s in kept["sources"]] == ["repair", "vendor", "research", "unknown"]
    folder = forge_dir(tmp_path, CVE)
    assert oct((folder.public_texts / "texts.json").stat().st_mode)[-3:] == "600"
    hand = readers.Handoff(folder.public_texts)
    with pytest.raises(Waiting):
        chain.run(tmp_path, CVE, hand)
    assert "The finders write about" in everything(tmp_path)
    for label in "ab":
        write_json(folder.public_texts / f"public-{label}/answer.json", reading([claim("trap", 2, STRICT_VENDOR)], [sign(2, STRICT_VENDOR)]))
        (folder.public_texts / f"public-{label}/model.txt").write_text("test")
    path = chain.run(tmp_path, CVE, hand)
    document = json.loads(path.read_text())
    assert document["ways"][0]["usable"] and document["claims"][0]["state"] == "agreed"
    # No page, no code: only the quotes are left, anywhere in the work directory.
    assert not folder.public_texts.exists()
    left = everything(tmp_path)
    for text in ("The finders write about", "/* the change */", "Release 99", "# checker"):
        assert text not in left
    with pytest.raises(PipelineError, match="no texts to read"):
        chain.run(tmp_path, CVE, hand)


def test_texts_in_a_folder_of_somebody_are_deleted_too(tmp_path):
    chain.collect(tmp_path, CVE, Web(dict(TEXTS)), urls=[VENDOR], lists=False)
    place = tmp_path / "readers"
    (place / "of-somebody").mkdir(parents=True)
    hand = readers.Handoff(place)
    with pytest.raises(Waiting):
        chain.run(tmp_path, CVE, hand)
    for label in "ab":
        write_json(place / f"public-{label}/answer.json", reading())
        (place / f"public-{label}/model.txt").write_text("test")
    chain.run(tmp_path, CVE, hand)
    assert [p.name for p in place.iterdir()] == ["of-somebody"] and "Release 99" not in everything(tmp_path)


def test_the_maker_can_name_a_change_that_nobody_can_ask_about(tmp_path):
    sha = "0123456789abcdef0123456789abcdef01234567"
    change = f"https://github.com/openssh/openssh-portable/commit/{sha}.patch"
    pages = {change: "Subject: strict\n\nThe change.", VENDOR: f"Repaired with commit {sha[:12]}.", UNKNOWN: f"Repaired with commit {sha}."}
    for urls, rank in (([change, VENDOR], "repair"), ([change, UNKNOWN], "unknown"), ([change], "unknown")):
        kept = chain.collect(tmp_path, CVE, Web(pages), urls=urls, lists=False)
        source = next(s for s in kept["sources"] if s["url"] == change)
        assert source["rank"] == rank and (take.BY_NUMBER in source["signs"]) == (rank == "unknown"), urls


def test_nothing_found_is_an_answer(tmp_path):
    chain.collect(tmp_path, CVE, Web({}), urls=[VENDOR], lists=False)
    path = chain.run(tmp_path, CVE, readers.Handoff(tmp_path / "x"))
    document = json.loads(path.read_text())
    assert document["state"] == "nothing_found" and document["ways"] == [] and document["refused"][0]["url"] == VENDOR


def test_a_link_in_the_place_of_the_folder_is_not_followed(tmp_path):
    folder = forge_dir(tmp_path, CVE)
    precious = tmp_path / "precious"
    precious.mkdir()
    (precious / "file").write_text("x")
    folder.root.mkdir(parents=True)
    folder.public_texts.symlink_to(precious)
    with pytest.raises(PipelineError, match="is a link"):
        chain.forget(tmp_path, CVE)
    assert (precious / "file").is_file()


def test_the_readers_get_the_same_pages_in_another_order():
    from .world import sources

    documents = [s.document() for s in sources()]
    a, b, third = (packets.public(CVE, documents, label) for label in ("a", "b", "third"))
    assert a.order == tuple(reversed(b.order)) and sorted(third.order) == sorted(a.order) and len({a.key(), b.key(), third.key()}) == 3
    assert a.system == b.system and "ssh-offer" in a.system[1] and "CVE-" not in "".join(a.system)
    assert a.params()["output_config"]["format"]["schema"]["additionalProperties"] is False


def test_order_and_numbers_of_the_addresses():
    leads = [find.Lead(f"https://ubuntu.com/security/notices/USN-{n}", "advisory", "record") for n in range(40)]
    leads += [find.Lead(UNKNOWN, "checker", "list"), find.Lead(RESEARCH, "write-up", "record"), find.Lead(VENDOR, "advisory", "record"), find.Lead("https://nvd.nist.gov/vuln/detail/X", "write-up", "record")]
    leads += [find.Lead("https://github.com/openssh/openssh-portable/commit/0123456789.patch", "repair", "record"), find.Lead("https://blog.example/x", "write-up", "person")]
    chosen = [lead.url for lead in find.choose(leads)]
    assert chosen[:3] == ["https://blog.example/x", "https://github.com/openssh/openssh-portable/commit/0123456789.patch", VENDOR]
    assert "https://nvd.nist.gov/vuln/detail/X" not in chosen and len(chosen) == len(set(chosen))


def test_a_list_of_repositories_is_only_read_for_names():
    listed = [{"full_name": "a/exploit", "description": "RCE exploit reverse shell", "stargazers_count": 900}, {"full_name": "b/checker", "description": "safe checker", "stargazers_count": 1},
              {"full_name": "../../etc/passwd", "description": ""}, {"full_name": "x/y/z"}, "nonsense", {"full_name": "RUB-NDS/Scanner", "description": ""}]
    web = Web({find.LISTED.format(year="2099", cve=CVE): json.dumps(listed)})
    leads, numbers = find.repositories(CVE, web)
    assert [lead.url.split("/")[3] for lead in leads] == ["RUB-NDS", "b", "a"] and numbers == {"found": 3}
    assert find.repositories(CVE, Web({find.LISTED.format(year="2099", cve=CVE): "[" * 100000}))[0] == []


def test_as_many_as_the_table_says(tmp_path):
    pages = {f"https://blog{n}.example/x": f"Words number {n} about the flaw." for n in range(30)}
    kept = chain.collect(tmp_path, CVE, Web(pages), urls=list(pages), lists=False)
    assert len(kept["sources"]) == take.table()["max_sources"] and kept["more"] == 30 - take.table()["max_sources"]


def test_a_long_file_is_read_around_a_word(tmp_path):
    url = "https://raw.githubusercontent.com/openssh/openssh-portable/V_99/long.c"
    body = "int nothing;\n" * 9000 + 'char *banner = "Program " VERSION;\n' + "int more;\n" * 9000
    for address, there in ((url, False), (url + "#find=*banner", True)):
        kept = chain.collect(tmp_path, CVE, Web({url: body}), urls=[address], lists=False)
        assert ("*banner" in kept["sources"][0]["text"]) is there and kept["sources"][0]["url"] == url
