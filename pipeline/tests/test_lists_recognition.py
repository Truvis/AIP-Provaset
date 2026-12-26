"""known-keys, card-makers and oracle-patches: what a scanner recognises a machine, its key and its patch by."""

from __future__ import annotations

import base64
import csv
import io
import json
import lzma

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from listsite import BADKEYS, KEYS, LISTS, badkeys, site

from provaforge import cli
from provaforge.bundles.model import FeedError
from provaforge.lists import build, keys, numbers, oracle
from provaforge.util import read_json

PEM, SSH = (serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), (serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)


@pytest.fixture
def put(tmp_path):
    def write(name: str, body: bytes | str):
        path = tmp_path / name
        path.write_bytes(body if isinstance(body, bytes) else body.encode())
        return path

    return write


# --- the id of a key ----------------------------------------------------------------------


def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 0x80 else bytes([0x82]) + len(body).to_bytes(2, "big")
    return bytes([tag]) + size + body


def certificate(public: bytes, *, version: bool = True) -> bytes:
    """As small as a certificate can be. No library accepts it, and a device sends worse."""
    empty = der(0x30)
    body = der(0x30, der(0xA0, der(0x02, b"\x02")) if version else b"", der(0x02, b"\xff"), empty, empty, empty, empty, public, der(0xA3, b"nonsense"))
    raw = base64.encodebytes(der(0x30, body, empty, der(0x03, b"\x00")))
    return b"Subject: something in front\n-----BEGIN CERTIFICATE-----\n" + raw + b"-----END CERTIFICATE-----\n"


def test_a_key_has_one_id_wherever_it_stands():
    number = rsa.generate_private_key(65537, 2048).public_key()
    n = number.public_numbers().n
    whole = number.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    modulus = n.to_bytes(256, "big")
    # Some devices leave the zero in front of the modulus out, and the number is a negative one then.
    sloppy = der(0x30, der(0x30, keys._RSA, b"\x05\x00"), der(0x03, b"\x00", der(0x30, der(0x02, modulus), der(0x02, b"\x01\x00\x01"))))
    forms = [number.public_bytes(*PEM), number.public_bytes(*SSH), certificate(whole), certificate(whole, version=False), certificate(sloppy)]
    assert {keys.key_id(keys.number_in(raw)) for raw in forms} == {keys.key_id(n)}
    assert keys.key_id(n) == __import__("hashlib").sha256(modulus).hexdigest()[:30]
    for public, expected in (
        ((e := ec.generate_private_key(ec.SECP256R1()).public_key()), e.public_numbers().x),
        ((d := ed25519.Ed25519PrivateKey.generate().public_key()), int.from_bytes(d.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), "big")),
    ):
        assert keys.number_in(public.public_bytes(*PEM)) == keys.number_in(public.public_bytes(*SSH)) == expected


def test_a_private_key_and_a_broken_file_are_refused():
    secret = ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with pytest.raises(ValueError, match="private key"):
        keys.number_in(secret)
    whole = certificate(b"\x30\x00")
    for raw in (b"", b"hello", whole, b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END", b"-----BEGIN CERTIFICATE-----\nMIIF\n-----END"):
        with pytest.raises(ValueError):
            keys.number_in(raw)


def test_the_products_of_house_of_keys():
    known = keys.read_device_keys()
    assert len(known) == 313 and all(len(k) == 30 and products for k, products in known.items())
    assert {"maker": "NETGEAR", "product": "WMS5316"} in next(p for p in known.values() if {"maker": "NETGEAR", "product": "WC7600"} in p)
    assert b"PRIVATE" not in keys.DEVICE_KEYS.read_bytes()


# --- the list ------------------------------------------------------------------------------


def edition(put, entries, **changed):
    index, hashes, places = badkeys(entries, **changed).values()
    return put("i.json", index), put("b.xz", hashes), put("l.xz", places)


def test_what_a_known_key_says(put):
    device = {"0a" * 15: [{"maker": "NETGEAR", "product": "WMS5316"}], "0b" * 15: [{"maker": "Moxa", "product": "X"}]}
    more = {
        bytes([5]) * 15: ("firmware", "rapid7-ssh-badkeys/host/x.key"), bytes([6]) * 15: ("misc", "goagent/example.org.key"), bytes([7]) * 15: ("firmware", "n-tron/702W.key"),
        bytes([8]) * 15: ("softwaretests", "ruby/ssl_key.pem.0.key"), bytes([9]) * 15: ("trivialkeys", "small/p384/179.key"), bytes([10]) * 15: ("firmware", "houseofkeys/private_keys/ab.key"),
        bytes([12]) * 15: ("localhostcert", "spotify.2.key"), bytes([13]) * 15: ("firmware", "vmware/aria-cve-2023-34039/id_rsa_vnera.key"), bytes([14]) * 15: ("debianssl", "rsa2048/x.key"),
    }
    made = keys.read_known_keys(*edition(put, KEYS | more), device)
    said = {identifier[:2]: {k: v for k, v in line.items() if k != "id"} for identifier, line in made.lines.items()}
    assert said == {
        "01": {"in": "device", "names": [{"maker": "dlink", "product": "DSR-1000AC_v3.12.zip"}]},
        "02": {"in": "system image", "names": [{"maker": "jenkinsdocker", "product": "ssh-agent-CVE-2025-32754"}], "cve": ["2025-32754"]},
        "03": {"in": "system image", "names": [{"maker": "docker", "product": "postgres 17.1-bookworm"}]},
        "07": {"in": "device", "names": [{"maker": "n-tron", "product": "702W"}]},
        "08": {"in": "example", "names": [{"product": "ruby"}]},
        "09": {"in": "guessable"},
        "0a": {"in": "device", "names": [{"maker": "NETGEAR", "product": "WMS5316"}]},
        "0b": {"in": "device", "names": [{"maker": "Moxa", "product": "X"}]},  # badkeys has it nowhere
        "0c": {"in": "program", "names": [{"product": "spotify"}]},
        "0d": {"in": "device", "names": [{"maker": "vmware", "product": "aria-cve-2023-34039"}], "cve": ["2023-34039"]},
    }
    assert {n["reason"]: n["count"] for n in made.notes.as_list()} == {"collected by the maker of another scanner": 1, "key that belongs to no product": 1}
    # Where the private half lies is nobody's business: no name of a key file is in the list.
    assert ".key" not in json.dumps(made.lines) and "id_rsa" not in json.dumps(made.lines)


def test_an_edition_that_is_not_what_it_says(put):
    good = badkeys(KEYS)
    index, hashes, places = good.values()
    for number, wrong in ((1, lzma.compress(lzma.decompress(hashes)[::-1])), (1, hashes[:-20]), (1, lzma.compress(lzma.decompress(hashes)[:-3])), (1, lzma.compress(lzma.decompress(hashes)[:-16])), (2, lzma.compress(lzma.decompress(places)[:-9])), (1, b"x")):
        files = [index, hashes, places]
        files[number] = wrong
        with pytest.raises(FeedError):
            keys.read_known_keys(*(put(f"f{i}", body) for i, body in enumerate(files)), {})
    for changed in ({"blocklist_url": "https://example.org/v0/1/blocklist.dat.xz"}, {"bkformat": 1}, {"date": 3}, {"blocklists": []}, {"lookup_sha256": "x"}):
        with pytest.raises(FeedError):
            keys.read_known_keys(put("i", json.dumps(json.loads(index) | changed).encode()), put("h", hashes), put("p", places), {})


def test_the_newest_edition_stays_and_the_key_of_a_machine_is_found(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(build, "LISTS", {n: build.Spec(s.about, s.sources, 1, s.make, s.dated) for n, s in build.LISTS.items()})
    public = rsa.generate_private_key(65537, 2048).public_key()
    identifier = bytes.fromhex(keys.key_id(public.public_numbers().n))
    where = site()
    downloads = where.downloads(tmp_path / "feeds")
    assert not build.build(tmp_path / "out", downloads=downloads, only=("known-keys",))["failed"]
    for url, body in badkeys(KEYS | {identifier: ("firmwares", "zyxel/MultyX.zip/a.key")}, number=1799000000).items():
        where.put(url, body)
    asked = len(where.log)
    build.build(tmp_path / "out", downloads=downloads, only=("known-keys",))
    assert not [r for r in where.log[asked:] if str(r.url).startswith(BADKEYS)], "the 110 MB are asked for once a month"
    # After that the older edition goes.
    for note in (tmp_path / "feeds").glob("*badkeysdata.json.json"):
        note.write_text(note.read_text().replace(read_json(note)["asked_at"], "2026-01-01T00:00:00Z"))
    build.build(tmp_path / "out", downloads=downloads, only=("known-keys",))
    held = [read_json(p)["url"] for p in (tmp_path / "feeds").glob("*.json") if not p.name.endswith("data.json")]
    assert not [u for u in held if "/1798223213/" in u] and len([u for u in held if "/1799000000/" in u]) == 2 and BADKEYS + "badkeysdata.json" in held
    (tmp_path / "host.pub").write_bytes(public.public_bytes(*SSH))
    (tmp_path / "other.pub").write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(*SSH))
    assert cli.main(["lists", "key", "--lists", str(tmp_path / "out"), str(tmp_path / "host.pub"), str(tmp_path / "other.pub")]) == 0
    first, second = json.loads(capsys.readouterr().out)
    assert first["known"]["names"] == [{"maker": "zyxel", "product": "MultyX.zip"}] and second["known"] is None
    assert [s["id"] for s in first["sources"]] == ["badkeys", "houseofkeys"]
    (tmp_path / "x").write_text("hello")
    assert cli.main(["lists", "key", "--lists", str(tmp_path / "out"), str(tmp_path / "x")]) == 2


# --- card-makers ---------------------------------------------------------------------------


def test_makers_of_network_cards(put):
    made = numbers.read_card_makers([LISTS / f"{name}.csv" for name in ("oui", "mam", "oui36")])
    assert {k: v["names"] for k, v in made.lines.items()} == {
        "080030": ["CERN", "NETWORK RESEARCH CORPORATION", "ROYAL MELBOURNE INST OF TECH"], "F4CE46": ["Hewlett Packard"], "2CF7F1": ["Seeed Technology Inc."],
        "C85CE27": ["SYNERGY SYSTEMS AND SOLUTIONS"], "8C1F64AFA": ["DATA ELECTRONIC DEVICES, INC"],
    }
    # Whoever holds the large block did not make the card, and postal addresses are not read.
    assert "IEEE" not in json.dumps(made.lines) and "Street" not in json.dumps(made.lines) and len(made.notes) == 3
    out = io.StringIO()
    csv.writer(out).writerows([numbers._CARD_HEAD, ["MA-L", "F4CE4", "X", ""], ["MA-X", "F4CE46", "X", ""], ["MA-L", "F4CE46", "", ""], ["MA-L", "F4CE46"], ["MA-L", "F4CE46", "X", ""]])
    made = numbers.read_card_makers([put("x.csv", out.getvalue())])
    assert list(made.lines) == ["F4CE46"] and len(made.unusable) == 4
    with pytest.raises(FeedError):
        numbers.read_card_makers([put("y.csv", "<html>")])


# --- oracle-patches ------------------------------------------------------------------------


def patches(put, *rows: str):
    return oracle.read_patches([put("o.html", "<table><tr><th>x</th></tr>" + "".join(f"<tr>{r}</tr>" for r in rows) + "</table>")])


def test_the_patch_update_that_repairs_a_flaw():
    made = oracle.read_patches([LISTS / "makers" / "oracle.html", LISTS / "makers" / "oracle-archive.html"])
    weblogic = ["Oracle WebLogic Server"]
    # Named again for the same product three years later: only from then on it is known to be repaired.
    assert made.lines["2023-21839"]["advisories"] == [{"name": "cpujan2023", "month": "2023-01", "products": weblogic}, {"name": "cspuaug2026", "month": "2026-08", "products": weblogic}]
    assert made.lines["2020-14882"]["advisories"] == [{"name": "cpuoct2020", "month": "2020-10", "products": weblogic}]
    assert made.lines["2019-2725"]["advisories"][0] == {"name": "alert-cve-2019-2725", "products": weblogic}
    assert made.lines["2026-87288"]["advisories"] == [{"name": "cspusep2026", "month": "2026-09", "products": ["Oracle GraalVM"]}]  # its address has words behind the name
    assert not len(made.unusable)


def test_a_table_that_does_not_fit_together(put):
    cve, two = '<td rowspan="{}">CVE-2024-0001</td>', '<td>Oracle X [12]</td><td><a href="/security-alerts/cpujan2024.html">y</a></td>'
    assert patches(put, cve.format(2) + two, two.replace("X", "Z")).lines["2024-0001"]["advisories"][0]["products"] == ["Oracle X", "Oracle Z"]
    for rows in ((cve.format(1) + two, two), (cve.format(2) + two,), (cve.format(2) + two, cve.format(1) + two), (), ("<td>x</td>",)):
        with pytest.raises(FeedError):
            patches(put, *rows)
    made = patches(put, cve.format(1) + two.replace("/security-alerts/", "https://example.org/"), cve.format(1).replace("CVE", "XYZ") + two, cve.format(1).replace("0001", "0002") + two)
    assert list(made.lines) == ["2024-0002"] and len(made.unusable) == 2
    assert (oracle.month_of("cpuoct2023"), oracle.month_of("cspudec2026"), oracle.month_of("alert-cve-2021-44228"), oracle.month_of("cpuxyz2023")) == ("2023-10", "2026-12", None, None)
