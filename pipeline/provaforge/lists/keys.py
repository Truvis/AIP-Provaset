"""known-keys: public keys whose private half is published, because it is the same in every copy of a product.

A device, a system image or a program that comes with a private key gives that
key to everybody who downloads it. Whoever has it can pose as the machine or read
what it sends. The public half is what the machine shows to everybody: as SSH host
key or in its certificate. So it can be recognised without a login.

Two sources:

- badkeys collects such keys and publishes hashes of the public halves. Only the
  hashes and the names of the collections are read, never a key.
- House of Keys (SEC Consult, 2015 and 2016, closed) names the products. Its
  certificates were read once, into data/device_keys.json. The repository holds
  private keys too, also beside the certificates. They were not loaded:

      git clone --filter=blob:none --no-checkout https://github.com/sec-consult/houseofkeys DIR
      git -C DIR sparse-checkout set --no-cone '/certificates/*.json' '/certificates/*.pem'
      git -C DIR checkout
      python -m provaforge.lists.keys DIR

The id of a key is the one of badkeys: SHA-256 over ONE number of the key, its
first 15 bytes. It is not the usual hash over the whole public key: with that
one, none of the 313 keys of House of Keys was found, with the right one 312.
"""

from __future__ import annotations

import base64
import hashlib
import json
import lzma
import re
import sys
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from .. import config
from ..bundles.model import FeedError, short_id
from ..util import parse_json
from .model import Made, put, text

DEVICE_KEYS = Path(__file__).resolve().parent.parent / "data" / "device_keys.json"
HOUSE_OF_KEYS_TIME = "2016-09-06T00:00:00Z"  # its last change
DEVICE, IMAGE, PACKAGE, PROGRAM, EXAMPLE, GUESSABLE = "device", "system image", "package", "program", "example", "guessable"

# Collection of badkeys -> (repository, what its keys come from).
COLLECTIONS = {
    "firmware": ("SecurityFail/kompromat", DEVICE), "firmwares": ("badkeys/fwkeys", DEVICE), "osimage": ("badkeys/osimagekeys", IMAGE),
    "pkg": ("badkeys/pkgkeys", PACKAGE), "localhostcert": ("SecurityFail/kompromat", PROGRAM), "localroot": ("SecurityFail/kompromat", PROGRAM),
    "documentation": ("SecurityFail/kompromat", EXAMPLE), "softwaretests": ("SecurityFail/kompromat", EXAMPLE), "testvectors": ("SecurityFail/kompromat", EXAMPLE),
    "rfc": ("SecurityFail/kompromat", EXAMPLE), "trivialkeys": ("badkeys/trivialkeys", GUESSABLE), "misc": ("SecurityFail/kompromat", IMAGE),
}
# Of the mixed collection only what belongs to a product: images whose SSH host keys are the same everywhere.
MISC = ("jenkinsdocker", "hetzner", "hostwinds")
# Collections that are left out, and why.
LEFT_OUT = {
    "debianssl": "2.5 million weak keys of the Debian of 2008, too many for a list", "keypair": "weak keys of a library, not of a product",
    "ransomware": "keys of malware", "forti": "keys from a leak", "git": "keys that somebody published by mistake", "web": "keys that somebody published by mistake", "new": "not sorted yet",
}
_OTHER_SCANNERS = re.compile(r"rapid7|metasploit|tenable|nessus|qualys|greenbone|openvas", re.IGNORECASE)
_ENTRY = 16  # 15 bytes of the hash and the number of the collection
_CVE = re.compile(r"cve-([0-9]{4}-[0-9]{4,})", re.IGNORECASE)
_LOOKUP = re.compile(r"([0-9a-f]{16});([^\r\n]{1,1000})")


def key_id(number: int | bytes) -> str:
    """The id of a public key, from the number that badkeys takes of it: see number_of()."""
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if isinstance(number, int) else number
    return hashlib.sha256(raw).digest()[:15].hex()


def number_of(public: Any) -> int | bytes:
    """RSA: the modulus. ECDSA: x. DSA and DH: y. Ed25519 and its kind: the bytes of the key as one number."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

    if isinstance(public, rsa.RSAPublicKey):
        return public.public_numbers().n
    if isinstance(public, ec.EllipticCurvePublicKey):
        return public.public_numbers().x
    if isinstance(public, (dsa.DSAPublicKey, dh.DHPublicKey)):
        return public.public_numbers().y
    if isinstance(public, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey, x25519.X25519PublicKey, x448.X448PublicKey)):
        return int.from_bytes(public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), "big")
    raise ValueError(f"no known kind of public key: {type(public).__name__}")


def _der(raw: bytes, at: int) -> tuple[int, int, int]:
    """(tag, start of the content, end) of the element at a place in DER."""
    tag, size, start = raw[at], raw[at + 1], at + 2
    if size >= 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("no certificate")
        size, start = int.from_bytes(raw[start:start + count], "big"), start + count
    if start + size > len(raw):
        raise ValueError("the certificate is cut off")
    return tag, start, start + size


def key_of_certificate(certificate: bytes) -> bytes:
    """The public key in a certificate (DER), cut out by its place. Certificates of devices break rules that libraries insist on."""
    try:
        _, at, _ = _der(certificate, _der(certificate, 0)[1])
        if certificate[at] == 0xA0:  # the version
            at = _der(certificate, at)[2]
        for tag in (0x02, 0x30, 0x30, 0x30, 0x30):  # number, algorithm, issuer, validity, subject
            found, _, end = _der(certificate, at)
            if found != tag:
                raise ValueError("no certificate")
            at = end
        return certificate[at:_der(certificate, at)[2]]
    except IndexError:
        raise ValueError("the certificate is cut off") from None


_RSA = bytes.fromhex("06092a864886f70d010101")


def _number_of_der(public: bytes) -> int | bytes:
    """The number of a public key in DER. The modulus of RSA is read by its place: some devices write it as a negative number."""
    from cryptography.hazmat.primitives import serialization

    try:
        _, algorithm, _ = _der(public, 0)
        _, kind, bits = _der(public, algorithm)
        if public[kind:kind + len(_RSA)] == _RSA:
            _, inner, _ = _der(public, bits)
            _, pair, _ = _der(public, inner + 1)  # one byte says how many bits are not used
            tag, start, end = _der(public, pair)
            if tag == 0x02 and end > start:
                return int.from_bytes(public[start:end], "big")
    except IndexError:
        pass
    return number_of(serialization.load_der_public_key(public))


def number_in(raw: bytes) -> int | bytes:
    """The number of the public key in a certificate, in a PEM file or in a line of OpenSSH. A private key is refused."""
    from cryptography.hazmat.primitives import serialization

    if b"PRIVATE KEY" in raw:
        raise ValueError("this is a private key. Give the certificate or the public key")
    if match := re.search(rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END", raw):
        return _number_of_der(key_of_certificate(base64.b64decode(match[1])))
    if match := re.search(rb"-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END", raw):
        return _number_of_der(base64.b64decode(match[1]))
    return number_of(serialization.load_ssh_public_key(raw.strip()))


# --- badkeys ---------------------------------------------------------------------------------


class _Hashed:
    """Reads an xz file, counts its bytes and hashes them."""

    def __init__(self, path: Path, limit: int) -> None:
        self._handle: BinaryIO = lzma.open(path)  # type: ignore[assignment]
        self._limit, self.size, self._sha = limit, 0, hashlib.sha256()
        self.name = Path(path).name

    def blocks(self, size: int) -> Iterator[bytes]:
        try:
            with self._handle as handle:
                while block := handle.read(size):
                    self.size += len(block)
                    if self.size > self._limit:
                        raise FeedError(f"{self.name} is over the cap of {self._limit} bytes when it is unpacked")
                    self._sha.update(block)
                    yield block
        except (lzma.LZMAError, EOFError, OSError) as exc:
            raise FeedError(f"{self.name} is damaged: {exc}") from None

    def check(self, digest: str) -> None:
        if self._sha.hexdigest() != digest:
            raise FeedError(f"{self.name} has another sha256 than its publisher states")


def edition(index: Path) -> dict[str, Any]:
    """The file of badkeys that names the newest edition: addresses, digests, day and collections."""
    try:
        document = parse_json(Path(index).read_bytes())
        found = {key: document[key] for key in ("date", "blocklist_url", "blocklist_sha256", "lookup_url", "lookup_sha256")}
        found["collections"] = {int(b["id"]): (b["name"], b["repo"]) for b in document["blocklists"]}
        good = document["bkformat"] == 0 and all(isinstance(v, str) for k, v in found.items() if k != "collections")
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError(f"badkeys: the index does not have the known form: {exc}") from None
    if not good or not all(re.fullmatch(r"[0-9a-f]{64}", found[k]) for k in ("blocklist_sha256", "lookup_sha256")):
        raise FeedError("badkeys: the index does not have the known form")
    for key, name in (("blocklist_url", "blocklist.dat.xz"), ("lookup_url", "lookup.txt.xz")):
        if not re.fullmatch(rf"https://update\.badkeys\.info/v0/[0-9]{{1,20}}/{re.escape(name)}", found[key]):
            raise FeedError(f"badkeys: the index names an address that is not known: {found[key][:120]!r}")
    return found


def _named(collection: str, where: str, devices: list[dict[str, str]]) -> list[dict[str, str]]:
    """Maker and product, from the place of a key in its collection. Never the file of the key itself."""
    *above, last = [text(part, 120) for part in where.split("/")]
    stem = re.sub(r"(?:\.[0-9]{1,3})?(?:\.pem)?\.key$", "", last)
    if collection == "firmware" and above[:1] in (["houseofkeys"], ["littleblackbox"]) or collection in ("testvectors", "rfc", "trivialkeys", "documentation"):
        return devices
    if collection == "softwaretests":
        return [{"product": above[0]}] if above and above[0] else devices
    if not above:
        return [{"product": stem}] if stem and stem != last else devices
    product = " ".join(above[1:3]) if above[0] == "docker" else above[1] if len(above) > 1 else stem if collection in ("firmware", "localroot") and stem != last else ""
    return devices + [put({"maker": above[0]}, product=product)] if above[0] else devices


def read_known_keys(index: Path, blocklist: Path, lookup: Path, devices: dict[str, list[dict[str, str]]] | None = None) -> Made:
    """The hashes of the chosen collections of badkeys, with the products of House of Keys."""
    known = edition(index)
    devices = read_device_keys() if devices is None else devices
    made = Made(time=known["date"].replace("+00:00", "Z"))
    chosen: dict[int, str] = {}
    for number, (name, repository) in known["collections"].items():
        if name in COLLECTIONS and COLLECTIONS[name][0] == repository:
            chosen[number] = name
        elif name not in LEFT_OUT:
            made.notes.add("collection that nobody has looked at yet", f"{name} of {repository}")
    missing = COLLECTIONS.keys() - set(chosen.values())
    if missing:
        raise FeedError(f"badkeys: the index has no collection {', '.join(sorted(missing))} from the known place any more")

    short: dict[str, tuple[str, str]] = {}  # the 8 bytes that the file with the names uses -> (id, collection)
    data, before = _Hashed(blocklist, config.MAX_BADKEYS_UNPACKED_BYTES), b""
    for block in data.blocks(_ENTRY * 65536):
        for at in range(0, len(block) - _ENTRY + 1, _ENTRY):
            made.entries += 1
            name = chosen.get(block[at + 15])
            if name is not None:
                identifier = block[at:at + 15].hex()
                if short.setdefault(identifier[:16], (identifier, name))[0] != identifier:
                    raise FeedError(f"badkeys: two keys begin with {identifier[:16]}")
        if block[:15] <= before:
            raise FeedError("badkeys: the hashes are not in order")
        before = block[-_ENTRY:-1]
    if data.size % _ENTRY:
        raise FeedError("badkeys: the file with the hashes is cut off")
    data.check(known["blocklist_sha256"])

    names, rest = _Hashed(lookup, config.MAX_BADKEYS_UNPACKED_BYTES), b""
    places: dict[str, str] = {}
    for block in names.blocks(1 << 20):
        *lines, rest = (rest + block).split(b"\n")
        for raw in lines:
            if raw[:16].decode("ascii", "replace") in short:
                match = _LOOKUP.fullmatch(raw.decode("utf-8", "replace"))
                if match is None:
                    made.unusable.add("name of a key in another form", repr(raw[:80]))
                    continue
                places[match[1]] = match[2]
    names.check(known["lookup_sha256"])

    for start, (identifier, collection) in short.items():
        place = places.get(start)
        if place is None:
            made.notes.add("key without a name", f"{identifier} {collection}")
            place = ""
        elif _OTHER_SCANNERS.search(place):
            made.notes.add("collected by the maker of another scanner", collection)
            continue
        if collection == "misc" and not place.startswith(tuple(f"{m}/" for m in MISC)):
            made.notes.add("key that belongs to no product", identifier)
            continue
        cves = sorted({c for c in (short_id(f"CVE-{n}") for n in _CVE.findall(place)) if c})
        made.add(put({"id": identifier, "in": COLLECTIONS[collection][1]}, names=_named(collection, place, devices.get(identifier, [])) if place else devices.get(identifier), cve=cves))
    for identifier, products in devices.items():  # the few that badkeys has in another collection, or not at all
        if identifier not in made.lines:
            made.add({"id": identifier, "in": DEVICE, "names": products})
    return made


# --- House of Keys ---------------------------------------------------------------------------


def read_device_keys(path: Path = DEVICE_KEYS) -> dict[str, list[dict[str, str]]]:
    """Id of a key -> maker and product, from the file that was made of the certificates."""
    document = parse_json(path.read_bytes())
    return {identifier: [{"maker": maker, "product": product} for maker, product in products] for identifier, products in document["keys"].items()}


def read_certificates(directory: Path) -> dict[str, list[list[str]]]:
    """Id of a key -> [[maker, product]], from the certificates of House of Keys and the files beside them."""
    found: dict[str, set[tuple[str, str]]] = {}
    for path in sorted(Path(directory).glob("certificates/*.pem")):
        beside = re.sub(r",(\s*[\]}])", r"\1", path.with_suffix(".json").read_text(encoding="utf-8"))  # they end lists with a comma
        products = {(text(p["vendor"], 80), text(p["name"], 120)) for p in json.loads(beside)["products"]}
        found.setdefault(key_id(number_in(path.read_bytes())), set()).update(p for p in products if all(p))
    return {identifier: sorted(map(list, products)) for identifier, products in sorted(found.items()) if products}


def main() -> None:
    keys = read_certificates(Path(sys.argv[1]))
    head = {"source": "houseofkeys", "address": "https://github.com/sec-consult/houseofkeys", "commit": "b4c8ee416f1c494b033ae930d464a37809ed61d8", "id": "SHA-256 over the modulus, 15 bytes"}
    lines = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}" for k, v in keys.items())
    DEVICE_KEYS.write_text(json.dumps(head, indent=1)[:-2] + ',\n "keys": {\n' + lines + "\n }\n}\n", encoding="utf-8")
    print(f"{len(keys)} keys, {sum(map(len, keys.values()))} products: {DEVICE_KEYS}")


if __name__ == "__main__":
    main()
