"""Ed25519 keys and signatures of the content index.

This module imports the standard library and the cryptography package and
nothing else, so that the process that holds the release key runs as little
foreign code as possible. The release workflow runs it on its own:

    python -m provaforge.signing --index new-index.json --content content

It takes an unsigned index that "provaforge release --index-out" wrote, signs the
exact bytes with the key in PROVAFORGE_SIGNING_KEY and writes index.json and
index.json.sig into the content directory. It refuses a key whose public half
is not committed in <content>/keys.

The index was built by a process that ran a lot of foreign code, so it is not
taken at its word. Before it is signed it is compared with the content
directory: every entry is the reviewed file, no file is missing without being
revoked, the version goes up, nothing is revoked and no revocation disappears
unless it is named or stands in content/withdrawn.yaml, no id is withdrawn as a
whole without a reason in that file, no name stands twice in one object, and the index does not
stay valid for longer than a release needs. It also has to fit its schema, its
version is exactly the next one, and it is not older than the one in use. A
scanner never goes back, so one index with a wrong version, time or engine could
end all updates. The links to threat reports have to be the committed file, too.

Version data (the row bundles and the lists about attacks) is signed after one
person has looked at the summary of its changes. That person's approval is a file
in the reviewed checkout, content/approvals/<id>/approval.json, with the change
report beside it. This step believes nobody else about it: it reads the file itself
and compares every bundle of the index with it. An approval holds for the one
release that follows the index that was in use when the person approved. A
development key also signs bundles that nobody has approved, and then the index
names nobody.

"provaforge release" without --index-out builds and signs in one step. That is
for development and for a release from a trusted machine.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
import tempfile
import unicodedata
import zlib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

ALGORITHM = "ed25519"
ENV_SIGNING_KEY = "PROVAFORGE_SIGNING_KEY"
INDEX_FILE = "index.json"
SIGNATURE_FILE = "index.json.sig"
WITHDRAWN_FILE = "withdrawn.yaml"
MAX_INDEX_BYTES = 5 * 1024 * 1024
DEV_KEY_PREFIX = "dev-"
# A scanner that gets no new index goes on with this one until it expires. An
# index that is valid for years would keep it from noticing.
MAX_VALID_DAYS = 90
# What a release gets when nobody asks for more. The program that signs takes no longer time without its option.
VALID_DAYS = 14
# How far the clock of the machine that built the index may be ahead.
CLOCK_SKEW = timedelta(hours=1)
DETECTION_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}(-[A-Za-z0-9]{1,32}){1,4}$")
BUNDLE_PATH_RE = re.compile(r"^(?:rows/[a-z0-9][a-z0-9._-]{0,31}-[A-Za-z0-9][A-Za-z0-9._-]{0,31}\.jsonl\.gz|meta/[0-9]{4}\.jsonl\.gz|signals\.json\.gz|kernel\.jsonl\.gz|applies/[a-z0-9][a-z0-9._-]{0,31}-[A-Za-z0-9][A-Za-z0-9._-]{0,31}\.jsonl\.gz|attacks/[a-z0-9][a-z0-9._-]{0,63}\.jsonl\.gz)$")
INTEL_FILE_RE = re.compile(r"^intel/[a-z0-9][a-z0-9._-]{0,63}\.json$")
# A key whose id begins like this may only add (added.py). Scanners refuse it for a release.
ONLY_ADDS = "add-"
KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# The engine versions that an index may ask for: the first of all, and each one that brought a new form (release.py). A
# scanner that is older than min_engine takes nothing, so a version that does not exist would end all updates.
ENGINES = ("0.1.0", "0.2.0", "0.3.0", "0.4.0", "0.5.0", "0.6.0", "0.7.0")
# The first engine that reads an index of each schema version, and a file of each kind and form that is not the first.
_READS_INDEX = {"1.0": "0.1.0", "1.1": "0.2.0", "1.2": "0.3.0", "1.3": "0.5.0", "1.4": "0.5.0", "1.5": "0.5.0", "1.6": "0.6.0"}
_READS_FILE = {"rows": {"1.1": "0.3.0", "1.2": "0.4.0", "1.3": "0.5.0"}, "applies": {"1.1": "0.7.0"}}
# One release an hour for a hundred years stays below this.
MAX_PLAUSIBLE_VERSION = 1_000_000

# The approval of a batch of version data: content/approvals/<id>/, where the id
# is the start of the sha256 of the change report. An approval is needed for as
# long as one of its files is in use. So when one of the two forms changes, the
# older one still has to be read.
APPROVALS_DIR = "approvals"
APPROVAL_FILE = "approval.json"
REPORT_FILE = "report.md"
APPROVAL_FORMAT = "provaset-approval/2"
REPORT_FORMAT = "provaset-report/3"
# What a person says with an approval. A file with another sentence was not written by provaforge approve. When the
# sentence changes, the older ones stay in the list as long as an approval with them is in use.
VOUCHES = (
    "I have read the summary of this change report, its changes are plausible to me, I have opened the rows that it names and compared them "
    "with their source pages, and I know of no row in this data that hides a flaw by mistake."
)
SENTENCES = (VOUCHES,)
NOTHING = "nothing"
MAX_APPROVAL_BYTES = 256 * 1024
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_BUNDLE_RAW_BYTES = 64 * 1024 * 1024
MAX_HEADER_BYTES = 64 * 1024


class SigningError(Exception):
    """A key or an index cannot be used. The message never holds key material."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a name stands twice in one object")
    return out


def _parse(raw: bytes) -> Any:
    """JSON without repeated names. Programs differ in which of two values they take, and a person sees both."""
    return json.loads(raw, object_pairs_hook=_unique)


# --- content/withdrawn.yaml ----------------------------------------------------------

_LINE_RE = re.compile(r"^(  - |    )([a-z_]+): (.+)$")
_PLAIN_RE = re.compile(r"^[A-Za-z0-9][^#\\]*$")
_WITHDRAWN_KEYS = ("id", "takes_back", "row", "date", "reason", "note", "replaced_by")


def read_withdrawn(text: str) -> list[dict[str, str]]:
    """The entries of content/withdrawn.yaml, read without a YAML library.

    Only the plain form that the head of the file shows is accepted: one
    "key: value" per line, two or four spaces in front, no quotes and no
    comment behind a value. Anything else is an error and never skipped, so a
    person who reads the file and this function see the same entries.
    """
    entries: list[dict[str, str]] = []
    seen = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        wrong = SigningError(f"withdrawn.yaml, line {number}: not in the plain form that the head of the file shows")
        if line in ("format: provaset-withdrawn/1", "entries: []", "entries:"):
            if line.split(":")[0] in seen:
                raise wrong
            seen.append(line.split(":")[0])
            empty = line.endswith("[]")
            continue
        match = _LINE_RE.match(line)
        if match is None or seen != ["format", "entries"] or empty:
            raise wrong
        start, key, value = match.groups()
        if start == "  - ":
            if key != "id":
                raise wrong
            entries.append({})
        if not entries or key not in _WITHDRAWN_KEYS or key in entries[-1] or value != value.strip() or not _PLAIN_RE.match(value) or ": " in value or value.endswith(":"):
            raise wrong
        entries[-1][key] = value
    if seen != ["format", "entries"]:
        raise SigningError("withdrawn.yaml has no format line or no entries")
    for entry in entries:
        takes_back = entry.get("takes_back")
        if takes_back not in ("detection", "id", "row") or (takes_back == "row") != ("row" in entry) or not DETECTION_ID_RE.match(entry["id"]) or not entry.get("reason") or not entry.get("note"):
            raise SigningError(f"withdrawn.yaml: the entry {entry['id']} is not complete")
    return entries


def load_withdrawn(content: Path) -> list[dict[str, str]]:
    path = Path(content) / WITHDRAWN_FILE
    try:
        return read_withdrawn(path.read_bytes().decode("utf-8")) if path.is_file() else []
    except (OSError, UnicodeDecodeError) as exc:
        raise SigningError(f"{path} cannot be read: {type(exc).__name__}") from None


def _withdrawn_problems(index: dict[str, Any], entries: list[dict[str, str]]) -> list[str]:
    """Where the index and the reviewed list of what was taken back do not agree."""
    revoked = set(index["revoked"])
    problems = [
        f"withdrawn.yaml takes {entry['id']} back, and the index does not revoke it"
        for entry in entries if entry["takes_back"] != "row" and entry["id"] not in revoked
    ]
    listed = {entry["id"]: entry["reason"] for entry in index.get("withdrawn", [])}
    wanted = {entry["id"]: entry["reason"] for entry in entries if entry["takes_back"] == "id"}
    problems += [f"{name} is withdrawn in the index, and withdrawn.yaml has no entry with takes_back: id for it" for name in sorted(listed.keys() - wanted.keys())]
    problems += [f"withdrawn.yaml withdraws {name}, and the index does not" for name in sorted(wanted.keys() - listed.keys())]
    problems += [f"{name} is withdrawn for {listed[name]!r} in the index and for {wanted[name]!r} in withdrawn.yaml" for name in sorted(listed.keys() & wanted.keys()) if listed[name] != wanted[name]]
    rows = {_row_name(row) for row in index.get("revoked_rows", [])}
    return problems + [f"withdrawn.yaml takes the row {name} back, and the index does not" for entry in entries if entry["takes_back"] == "row" and (name := f"{entry['id']}/{entry['row']}") not in rows]


# --- the form of the index ---------------------------------------------------------------------

SCHEMAS = Path(__file__).resolve().parents[2] / "schema"
ENV_SCHEMA_DIR = "PROVAFORGE_SCHEMA_DIR"
INDEX_SCHEMA = "index.schema.json"
_TYPES: dict[str, tuple[type, ...]] = {"object": (dict,), "array": (list,), "string": (str,), "integer": (int,), "number": (int, float), "boolean": (bool,), "null": (type(None),)}
_WORDS = {
    "$schema", "$id", "$defs", "title", "description", "format", "type", "enum", "const", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems",
    "uniqueItems", "items", "required", "properties", "additionalProperties", "propertyNames", "minProperties", "maxProperties", "allOf", "if", "then", "else", "$ref",
}


def _schema(name: str) -> dict[str, Any]:
    if not re.fullmatch(r"[a-z]+\.schema\.json", name):
        raise SigningError(f"the schema names the file {name!r}")
    path = Path(os.environ.get(ENV_SCHEMA_DIR, "").strip() or SCHEMAS) / name
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise SigningError(f"the schema {path} cannot be read: {type(exc).__name__}. The index is not signed without it") from None


def form_problems(value: Any, schema: Any, document: dict[str, Any], where: str = "the index") -> list[str]:
    """Where a value does not fit a JSON Schema, at most a few places.

    The package jsonschema is not here, because this process has the key. This
    knows the words that the schemas of the index use, and any other word is an
    error, so a rule is never left out in silence.
    """
    if schema is True or schema is False:
        return [] if schema else [f"{where} must not be there"]
    if unknown := schema.keys() - _WORDS:
        raise SigningError(f"the schema of the index has words that this program does not know: {', '.join(sorted(unknown))}")
    out: list[str] = []
    if "$ref" in schema:
        file, _, pointer = schema["$ref"].partition("#")
        target = other = _schema(file) if file else document
        for part in pointer.strip("/").split("/") if pointer else []:
            target = target[part]
        out += form_problems(value, target, other, where)
    types = [schema["type"]] if isinstance(schema.get("type"), str) else schema.get("type", [])
    kinds = tuple(kind for name in types for kind in _TYPES[name])
    if kinds and (not isinstance(value, kinds) or isinstance(value, bool) and bool not in kinds):
        return [*out, f"{where} is no {' or '.join(types)}"]
    if "enum" in schema and not any(value == one and type(value) is type(one) for one in schema["enum"]) or "const" in schema and value != schema["const"]:
        out.append(f"{where} has a value that is not allowed")
    if isinstance(value, str):
        pattern = schema.get("pattern")
        if pattern and not re.search(re.sub(r"(?<!\\)\$$", r"\\Z", pattern), value) or not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value)):
            out.append(f"{where} does not have the form that the schema asks for")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and not schema.get("minimum", value) <= value <= schema.get("maximum", value):
        out.append(f"{where} is out of bounds")
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            out.append(f"{where} has {len(value)} entries")
        if schema.get("uniqueItems") and len({json.dumps(item, sort_keys=True) for item in value}) != len(value):
            out.append(f"{where} has an entry twice")
        for number, item in enumerate(value if "items" in schema else []):
            out += form_problems(item, schema["items"], document, f"{where}, entry {number}")
            if len(out) > 5:
                break
    if isinstance(value, dict):
        if not schema.get("minProperties", 0) <= len(value) <= schema.get("maxProperties", len(value)):
            out.append(f"{where} has {len(value)} fields")
        for name in value if "propertyNames" in schema else []:
            out += form_problems(name, schema["propertyNames"], document, f"{where}, the name {str(name)[:40]!r}")
        known = schema.get("properties", {})
        out += [f"{where} has no {name}" for name in schema.get("required", []) if name not in value]
        for name, item in value.items():
            if name in known:
                out += form_problems(item, known[name], document, f"{where}, {name}")
            elif schema.get("additionalProperties", True) is False:
                out.append(f"{where} has the unknown field {str(name)[:40]!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                out += form_problems(item, schema["additionalProperties"], document, f"{where}, {str(name)[:40]}")
    for part in schema.get("allOf", []):
        out += form_problems(value, part, document, where)
    if "if" in schema:
        branch = "else" if form_problems(value, schema["if"], document, where) else "then"
        out += form_problems(value, schema.get(branch, True), document, where)
    return list(dict.fromkeys(out))[:10]


def _engine(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _least_engine(index: dict[str, Any], files: Path) -> str:
    """The lowest engine that can read an index, as far as its own parts tell. A detection can need a later one."""
    least = _READS_INDEX[index["schema_version"]]
    for entry in index.get("bundles", []):
        path, reads = files / entry["path"], _READS_FILE.get(entry["kind"])
        form = _header(path.read_bytes(), entry).get("schema_version") if reads and BUNDLE_PATH_RE.match(entry["path"]) and path.is_file() else None
        least = max(least, (reads or {}).get(str(form), least), key=_engine)
    return least


def _number_problems(index: dict[str, Any], known: list[dict[str, Any]], files: Path, engine: str | None) -> list[str]:
    """What is wrong with the version, the time and the engine. known are the index in use and the one that waits to be merged.

    Scanners never go back. One index that jumps ahead, or that asks for an engine that nobody has, is the last one they take.
    """
    problems = []
    newest = max((earlier["content_version"] for earlier in known), default=0)
    if newest >= MAX_PLAUSIBLE_VERSION:
        problems.append(f"the content_version {newest} of the index before this one is not plausible (over {MAX_PLAUSIBLE_VERSION})")
    if index["content_version"] <= newest:
        problems.append(f"content_version {index['content_version']} is not above {newest}, the current one")
    elif index["content_version"] != newest + 1:
        problems.append(f"content_version {index['content_version']} is not {newest + 1}, the next one. Scanners never take a lower number again, so no number is left out")
    for earlier in known:
        if _time(index["generated_at"]) < _time(earlier["generated_at"]):
            problems.append(f"generated_at {index['generated_at']} is before {earlier['generated_at']}, when an index before this one was made. Scanners could drop data that is newer")
    if index["min_engine"] not in ENGINES and index["min_engine"] != engine:
        problems.append(f"min_engine {index['min_engine']} is none of {', '.join(ENGINES)}. A scanner that is older takes nothing. Name it with --min-engine when it is right")
    elif _engine(index["min_engine"]) < _engine(least := _least_engine(index, files)):
        problems.append(f"min_engine {index['min_engine']} is too low. The index has parts that need {least}")
    return problems


def _time(text: str) -> datetime:
    """A time without a zone cannot be compared with now. That raises an error, and the index is not signed."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class SigningKey:
    """An Ed25519 signing key with its key id. The seed never appears in a message or a repr."""

    def __init__(self, key_id: str, private: Ed25519PrivateKey) -> None:
        self.key_id = key_id
        self._private = private

    def __repr__(self) -> str:
        return f"SigningKey(key_id={self.key_id!r})"

    def sign(self, data: bytes) -> bytes:
        return self._private.sign(data)

    def public_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def public_document(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "algorithm": ALGORITHM,
            "public_key": base64.b64encode(self.public_bytes()).decode("ascii"),
        }

    def private_document(self) -> dict[str, str]:
        seed = self._private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return {"key_id": self.key_id, "algorithm": ALGORITHM, "private_key": base64.b64encode(seed).decode("ascii")}


def parse_signing_key(text: str, origin: str) -> SigningKey:
    """Parse the private key JSON. Error messages name the origin and never the content."""
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise SigningError(f"{origin}: the signing key is not JSON") from None
    if (
        not isinstance(document, dict)
        or set(document) != {"key_id", "algorithm", "private_key"}
        or not all(isinstance(value, str) for value in document.values())
        or document["algorithm"] != ALGORITHM
        or not KEY_ID_RE.match(document["key_id"])
    ):
        raise SigningError(f"{origin}: the signing key does not have the key_id, algorithm and private_key fields")
    try:
        seed = base64.b64decode(document["private_key"], validate=True)
    except (binascii.Error, ValueError):
        raise SigningError(f"{origin}: private_key is not standard base64") from None
    if len(seed) != 32:
        raise SigningError(f"{origin}: the private key seed must be 32 bytes")
    return SigningKey(document["key_id"], Ed25519PrivateKey.from_private_bytes(seed))


def load_signing_key(key_file: Path | None = None) -> SigningKey:
    """The signing key from the file, else from PROVAFORGE_SIGNING_KEY.

    The variable is taken out of the environment of this process, whichever
    source is used, so that no program started later inherits it.
    """
    from_env = os.environ.pop(ENV_SIGNING_KEY, "")
    if key_file is not None:
        try:
            text = Path(key_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise SigningError(f"cannot read the key file {key_file}: {exc.strerror}") from None
        return parse_signing_key(text, str(key_file))
    if not from_env.strip():
        raise SigningError(f"no signing key: pass --key-file or set {ENV_SIGNING_KEY}")
    return parse_signing_key(from_env, ENV_SIGNING_KEY)


def signature_document(key: SigningKey, index_bytes: bytes) -> dict[str, str]:
    return {
        "key_id": key.key_id,
        "algorithm": ALGORITHM,
        "signature": base64.b64encode(key.sign(index_bytes)).decode("ascii"),
    }


def verify_signature(index_bytes: bytes, signature_document: dict[str, Any], public_document: dict[str, Any]) -> bool:
    """Check a detached signature the way the scanner does: over the exact bytes, before parsing."""
    if signature_document.get("algorithm") != ALGORITHM or public_document.get("algorithm") != ALGORITHM:
        return False
    if signature_document.get("key_id") != public_document.get("key_id"):
        return False
    try:
        signature = base64.b64decode(signature_document["signature"], validate=True)
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_document["public_key"], validate=True))
        public.verify(signature, index_bytes)
    except (InvalidSignature, binascii.Error, ValueError, KeyError, TypeError):
        return False
    return True


def _write(path: Path, data: bytes) -> None:
    fd, name = tempfile.mkstemp(prefix=".provaforge-", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):  # Windows has no modes
            os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def write_signed_index(content: Path, index_bytes: bytes, signature: dict[str, str]) -> None:
    """Write both files, the signature first.

    A reader that sees the new index before the new signature would reject
    it. The other order leaves a moment in which the old index has a signature
    that does not match, which is the same rejection. Both are safe: the
    scanner keeps its last good set.
    """
    _write(content / SIGNATURE_FILE, (json.dumps(signature, indent=2) + "\n").encode("ascii"))
    _write(content / INDEX_FILE, index_bytes)


def _committed_keys(content: Path) -> list[dict[str, Any]]:
    keys = []
    for path in sorted((content / "keys").glob("*.json")):
        try:
            document = json.loads(path.read_bytes())
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(document, dict):
            keys.append(document)
    return keys


def _entries(document: dict[str, Any]) -> list[Any]:
    """The links to threat reports, or our own claims about attacks."""
    return document["notes"] if document["feed"] == "provaset" else document["links"]


def _link_problems(entries: list[dict[str, Any]], index: dict[str, Any], content: Path) -> list[str]:
    """What is wrong with the links to threat reports: they have to be the reviewed files, all of them and unchanged."""
    problems: list[str] = []
    listed = set()
    for entry in entries:
        name = entry["path"]
        if not INTEL_FILE_RE.match(name) or name != f"intel/{entry['feed']}.json" or name in listed or "batch" in entry:
            problems.append(f"the entry {name!r} for links to threat reports has an unusable path")
            continue
        listed.add(name)
        path = content / name
        raw = path.read_bytes() if path.is_file() else b""
        if len(raw) != entry["size"] or entry["raw_size"] != entry["size"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            problems.append(f"{name} is not the file in {content}")
            continue
        document = _parse(raw)
        if entry["records"] != len(_entries(document)) or any(document[key] != entry[key] for key in ("kind", "feed", "feed_time", "url", "licence")):
            problems.append(f"the entry of {name} says something else than the file")
        if _time(entry["feed_time"]) > _time(index["generated_at"]):
            problems.append(f"{name} has data from {entry['feed_time']}, after the index was made")
    for path in sorted((content / "intel").glob("*.json")):
        if f"intel/{path.name}" not in listed and _entries(_parse(path.read_bytes())):
            problems.append(f"{path} holds links and is not in the index")
    return problems


# --- the approval of version data --------------------------------------------------------

# The last block of a change report is for programs: what it was compared with,
# where more changed than usual, and the files it is about. Text of a feed never
# gets a line of its own in a report, so nothing in a feed can look like it.
_REPORT_FORM = re.compile(r"\n```\nreport (\S+)\n[^`]*```\n\Z")
_REPORT_END = re.compile(
    r"\n```\nreport \S+\nmade-on ([0-9]{4}-[0-9]{2}-[0-9]{2})\ncompared-with (nothing|[0-9a-f]{64}) of version ([0-9]{1,7})\n((?:over-limit [A-Za-z0-9./_-]{1,90}\n)*)"
    r"((?:file [0-9a-f]{64} [A-Za-z0-9./_-]{1,90} [0-9]{1,10} [0-9]{1,10} [0-9]{1,10}\n)+)```\n\Z"
)
_APPROVAL_KEYS = {"format", "approved_by", "approved_on", "content_version", "vouches_for", "report_sha256", "accepted", "files"}


# The feeds that also name a flaw without an update. The others are silent about it (internal/rows/fixesonly.go), so a
# flaw without a row can be open on the host, and no file of theirs is complete. A feed that is not here is none of these.
WHOLE = frozenset({"debian-security-tracker", "debian-elts", "ubuntu-osv", "redhat-csaf-vex", "azurelinux-osv", "suse-oval"})
# A second source completes the files of this one. Without it they are not complete.
COMPLETED = frozenset({"suse-oval"})


def is_complete(feed: str, distro: str, release: str) -> bool:
    """Whether a rows file holds everything its feed says about the release. A minor release of Red Hat holds only what differs from its major release."""
    return feed in WHOLE and not (distro == "rhel" and "." in release)


def feed_bundles(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The bundles that a person approves as one batch: all but the links to threat reports, which are reviewed like a detection."""
    return [entry for entry in entries if entry["kind"] != "intel"]


def set_digest(entries: list[dict[str, Any]]) -> str:
    """One digest for a set of bundle files, "nothing" for an empty one. A report says with it what it was compared with."""
    lines = sorted(f"{entry['path']} {entry['sha256']}\n" for entry in entries)
    return hashlib.sha256("".join(lines).encode()).hexdigest() if lines else NOTHING


def report_end(made_on: str, compared_with: list[dict[str, Any]], version: int, over_limit: list[str], files: list[dict[str, Any]]) -> list[str]:
    """The lines that read_report reads. version is the content version of the index in use, 0 when there is none."""
    return [
        "```", f"report {REPORT_FORMAT}", f"made-on {made_on}", f"compared-with {set_digest(compared_with)} of version {version}", *(f"over-limit {group}" for group in over_limit),
        *(f"file {e['sha256']} {e['path']} {e['size']} {e['raw_size']} {e['records']}" for e in files), "```",
    ]


def read_report(raw: bytes) -> dict[str, Any]:
    """{"made_on", "compared_with", "content_version", "over_limit", "files": path -> (sha256, size, raw_size, records)} of a change report."""
    text = raw.decode("utf-8", errors="replace")
    form = _REPORT_FORM.search(text)
    if form is not None and form.group(1) != REPORT_FORMAT:
        raise SigningError(f"the change report has the form {form.group(1)}, and this program reads {REPORT_FORMAT}. Run provaforge bundle again")
    end = _REPORT_END.search(text)
    if end is None or text.count("\ncompared-with ") != 1:
        raise SigningError("this is no change report of provaforge bundle, or one of another version. Run provaforge bundle again")
    files = {}
    for line in end.group(5).splitlines():
        _, digest, path, size, raw_size, records = line.split(" ")
        if path in files or not BUNDLE_PATH_RE.match(path):
            raise SigningError(f"the change report names the file {path} twice, or it is no file of version data")
        files[path] = (digest, int(size), int(raw_size), int(records))
    return {
        "made_on": end.group(1), "compared_with": end.group(2), "content_version": int(end.group(3)),
        "over_limit": [line.split(" ")[1] for line in end.group(4).splitlines()], "files": files,
    }


# Letters by their category that no font shows: the fillers of Hangul and two vowels of Khmer.
_UNSEEN = frozenset("\u115f\u1160\u3164\uffa0\u17b4\u17b5")
_NOBODY = frozenset({"nobody", "no one", "none", "unknown", "anonymous", "approve", "approved", "reviewer", "test", "bot", "admin", "root"})


def is_name(text: Any) -> bool:
    """A name on one line, with two letters or more, and without characters that nobody can see. "nobody" and the name of a program are none."""
    return (
        isinstance(text, str) and 1 <= len(text) <= 100 and text == text.strip() and sum(c.isalpha() for c in text) >= 2
        and not any(c in _UNSEEN or unicodedata.category(c)[0] == "C" or unicodedata.category(c) in ("Zl", "Zp") for c in text)
        and text.casefold() not in _NOBODY and not text.casefold().endswith("[bot]")
    )


def approval_dir(content: Path, report_sha256: str) -> Path:
    return Path(content) / APPROVALS_DIR / report_sha256[:16]


def _read_capped(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise SigningError(f"{path} has more than {limit} bytes")
    return raw


def read_approval(directory: Path, now: datetime | None = None) -> dict[str, Any]:
    """The approval in a directory, after checking that it fits the report beside it.

    An approval is one person's word about one report, and the report names the
    files. So the name, the day, the report, the files and what the person
    accepted beyond the limits are all looked at here, for everybody who asks.
    """
    directory = Path(directory)
    path = directory / APPROVAL_FILE
    try:
        document = _parse(_read_capped(path, MAX_APPROVAL_BYTES))
        if not isinstance(document, dict) or document.get("format") != APPROVAL_FORMAT or set(document) != _APPROVAL_KEYS:
            raise ValueError("it does not have the form that provaforge approve writes")
        name, digest, accepted, listed = (document[key] for key in ("approved_by", "report_sha256", "accepted", "files"))
        if not is_name(name):
            raise ValueError("it names nobody")
        if document["vouches_for"] not in SENTENCES:
            raise ValueError("it does not have the sentence that a person vouches for")
        version = document["content_version"]
        if type(version) is not int or version < 0:
            raise ValueError("it does not say which release was in use")
        day = date.fromisoformat(document["approved_on"])
        if document["approved_on"] != day.isoformat() or day > (now or datetime.now(timezone.utc)).date() + timedelta(days=1):
            raise ValueError("its day is no day, or lies in the future")
        files = {entry["path"]: entry["sha256"] for entry in listed}
        if len(files) != len(listed) or any(set(entry) != {"path", "sha256"} for entry in listed):
            raise ValueError("its list of files is not usable")
        if not isinstance(accepted, list) or not all(isinstance(group, str) for group in accepted) or len(set(accepted)) != len(accepted):
            raise ValueError("its list of accepted changes is not usable")
        raw = _read_capped(directory / REPORT_FILE, MAX_REPORT_BYTES)
    except FileNotFoundError as exc:
        raise SigningError(f"{exc.filename} is missing. An approval is two files, {APPROVAL_FILE} and the {REPORT_FILE} it is about. Restore it") from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        why = str(exc) if isinstance(exc, ValueError) and not isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)) else type(exc).__name__
        raise SigningError(f"{path} is not usable: {why}. Run provaforge approve, and do not write or change the file by hand") from None
    if hashlib.sha256(raw).hexdigest() != digest or directory.name != str(digest)[:16]:
        raise SigningError(f"{directory / REPORT_FILE} is not the report that {name} approved. Restore the report, or have the other one approved with provaforge approve")
    try:
        report = read_report(raw)
    except SigningError as exc:
        raise SigningError(f"{directory / REPORT_FILE}: {exc}") from None
    if files != {name_: numbers[0] for name_, numbers in report["files"].items()}:
        raise SigningError(f"{path} names other files than its report. Run provaforge approve again")
    if day.isoformat() < report["made_on"]:
        raise SigningError(f"{path} is from {day}, and its report was made on {report['made_on']}. Nobody approves a report before it is there. Run provaforge approve again")
    if version < report["content_version"]:
        raise SigningError(f"{path} says that content version {version} was in use, and its report compares with version {report['content_version']}. Run provaforge approve again")
    if open_ := [group for group in report["over_limit"] if group not in accepted]:
        raise SigningError(f"{path}: more changed than usual in {', '.join(open_)}, and {name} has not accepted that by name. Find out why it changed, then run provaforge approve again")
    if extra := [group for group in accepted if group not in report["over_limit"]]:
        raise SigningError(f"{path} accepts a change in {', '.join(extra)} that its report does not have. Run provaforge approve again")
    return {
        "approved_by": name, "approved_on": document["approved_on"], "content_version": version, "report_sha256": digest, "accepted": accepted,
        "files": files, "report": report, "directory": directory,
    }


def find_approval(content: Path, report_sha256: str, now: datetime | None = None) -> dict[str, Any] | None:
    """The approval of one report, None when nobody has approved it. The folder has the start of the digest as its name, and the whole of it counts."""
    directory = approval_dir(content, report_sha256)
    found = read_approval(directory, now) if (directory / APPROVAL_FILE).exists() else None
    return found if found and found["report_sha256"] == report_sha256 else None


def approvals(content: Path, now: datetime | None = None) -> list[dict[str, Any]]:
    """Every approval that can be read, by day. One that cannot be read matters only when an index needs it, and is an error there."""
    out = []
    root = Path(content) / APPROVALS_DIR
    for path in sorted(root.glob(f"*/{APPROVAL_FILE}")) if root.is_dir() else []:
        try:
            out.append(read_approval(path.parent, now))
        except SigningError:
            continue
    return sorted(out, key=lambda a: a["approved_on"])


def waiting(content: Path, in_use: list[dict[str, Any]], version: int, now: datetime | None = None) -> list[dict[str, Any]]:
    """Approved batches that the next release can take: given for the release in use, and with other files than it has.

    in_use are the bundles of the index in use, and version is its content version, 0 when there is no index. An approval
    holds for the release that follows this version, and not for a later one: when all data was taken out because it was
    wrong, the approval of the first batch would otherwise be good once more.
    """
    have = {entry["path"]: entry["sha256"] for entry in in_use}
    return [a for a in approvals(content, now) if a["content_version"] == version and a["report"]["compared_with"] == set_digest(in_use) and a["files"] != have]


def passed_by(content: Path, in_use: list[dict[str, Any]], version: int, now: datetime | None = None) -> list[dict[str, Any]]:
    """Approvals for another release than the one in use, whose report is not that of any file in use. Taken long ago, or never and not to be taken any more."""
    named = {str((entry.get("batch") or {}).get("report_sha256", "")) for entry in in_use}
    return [a for a in approvals(content, now) if a["content_version"] != version and a["report_sha256"] not in named]


def batch_problems(
    bundles: list[dict[str, Any]], in_use: list[dict[str, Any]], content: Path, *, version: int, required: bool, dropped: list[str] | None = None, now: datetime | None = None,
) -> list[str]:
    """Why these bundles are not what a person approved.

    in_use are the bundles of the index that is being replaced, and version is
    its content version, 0 when there is none. Every bundle
    needs its approval in the content directory, also one that stays from an
    earlier release. New files are taken as one whole batch: exactly the files of
    one report that compares with what is in use, approved while this release was
    in use. An old approval could otherwise bring back old data, and a part of a
    batch would be something that nobody has seen. required is False for a
    development key only: a bundle may then name
    nobody, and one that names somebody is checked all the same.
    """
    problems: list[str] = []
    known: dict[str, dict[str, Any] | None] = {}
    old, new = ({entry["path"]: entry["sha256"] for entry in listed} for listed in (in_use, bundles))
    for entry in bundles:
        path, batch = entry["path"], entry.get("batch") or {}
        name, digest = str(batch.get("approved_by", "")).strip(), str(batch.get("report_sha256", ""))
        if not name or not digest:
            if required or batch:
                problems.append(f"nobody has approved {path}. One person reads the change report, runs provaforge approve, and the file that it writes is merged into {Path(content) / APPROVALS_DIR}")
            continue
        if digest not in known:
            try:
                known[digest] = find_approval(content, digest, now)
            except SigningError as exc:
                known[digest] = None
                problems.append(str(exc))
                continue
            if known[digest] is None:
                problems.append(
                    f"the approval of {path} is missing: there is no {approval_dir(content, digest) / APPROVAL_FILE}. "
                    + ("A file that stays from an earlier release keeps its approval. Restore that folder, or take the file out with --drop-bundle" if old.get(path) == entry["sha256"]
                       else "One person reads the change report, runs provaforge approve, and the file that it writes is merged")
                )
                continue
        approval = known[digest]
        if approval is None:
            continue
        if approval["approved_by"] != name:
            problems.append(f"the index says that {name} approved {path}, and the approval in {approval['directory']} is by {approval['approved_by']}")
        if approval["files"].get(path) != entry["sha256"]:
            problems.append(f"{path} is not the file that {approval['approved_by']} approved on {approval['approved_on']}. It was changed afterwards, or it belongs to another report. Run provaforge bundle again and have the new report approved")
        elif approval["report"]["files"][path][1:] != (entry["size"], entry["raw_size"], entry["records"]):
            problems.append(f"the index says another size or number of records about {path} than the report that was approved")

    changed = [entry for entry in bundles if old.get(entry["path"]) != entry["sha256"]]
    gone = sorted(old.keys() - new.keys() - set(dropped or []))
    if not changed and not gone:
        return problems
    digests = {str((entry.get("batch") or {}).get("report_sha256", "")) for entry in changed}
    if digests == {""}:
        return problems  # nobody approved it. With a release key that was said above.
    if "" in digests:
        return [*problems, "some of the new files have an approval and others have none. One release takes one batch, as a whole"]
    if len(digests) > 1:
        return [*problems, f"the new files belong to {len(digests)} reports. One release takes one batch, as a whole"]
    batch_ = known.get(next(iter(digests))) if digests else next((a for a in approvals(content, now) if a["files"] == new and a["report"]["compared_with"] == set_digest(in_use) and a["content_version"] == version), None)
    if batch_ is None:
        return problems if digests else [*problems, f"{', '.join(gone)} is in use and not in the new index, and no approved report says so. Name it with --drop-bundle when that is meant"]
    if batch_["report"]["compared_with"] != set_digest(in_use):
        problems.append(f"the report that {batch_['approved_by']} approved on {batch_['approved_on']} compares with other version data than the one in use, so it does not show what this release changes. Run provaforge bundle again and have the new report approved")
    elif batch_["content_version"] != version:
        problems.append(
            f"{batch_['approved_by']} approved this batch on {batch_['approved_on']} while content version {batch_['content_version']} was in use, and version {version} is in use now. "
            "An approval holds for the next release only, so that old data does not come back. Run provaforge bundle again and have the new report approved"
        )
    if required and any(not entry.get("batch") for entry in in_use):
        problems.append("nobody has approved the version data in use, and the report shows only what changed since then. Take that data out with --drop-bundle first, and then approve a batch that is compared with nothing")
    if other := sorted(path for path in batch_["files"].keys() | new.keys() if batch_["files"].get(path) != new.get(path)):
        problems.append(f"the index does not hold exactly the files of the approved report. These differ: {', '.join(other)}. A batch is released as a whole")
    return problems


def _header(raw: bytes, entry: dict[str, Any]) -> dict[str, Any]:
    """The header of a bundle: its first line, and for the signals the whole object."""
    limit = min(entry["raw_size"], MAX_BUNDLE_RAW_BYTES) if entry["kind"] == "signals" else MAX_HEADER_BYTES
    text = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, limit)
    header = _parse(text if entry["kind"] == "signals" else text.partition(b"\n")[0])
    return header if isinstance(header, dict) else {}


def _bundle_problems(index: dict[str, Any], in_use: list[dict[str, Any]], version: int, content: Path, files: Path, key_id: str, dropped: list[str], now: datetime) -> list[str]:
    """What is wrong with the parts of schema version 1.1: bundles, revoked rows and the platform table.

    files is the directory with the bundle files. They come from the job that
    built the index, so only their digests say what they are.
    """
    problems = _link_problems([entry for entry in index.get("bundles", []) if entry["kind"] == "intel"], index, content)
    bundles = feed_bundles(index.get("bundles", []))
    older = {entry["path"]: entry for entry in in_use}
    if len({entry["path"] for entry in bundles}) != len(bundles):
        problems.append("the index lists one bundle twice")
    for entry in bundles:
        names = {"rows": f"rows/{entry.get('distro')}-{entry.get('release')}.jsonl.gz", "meta": f"meta/{entry.get('year')}.jsonl.gz", "signals": "signals.json.gz", "kernel": "kernel.jsonl.gz", "attacks": f"attacks/{entry['feed']}.jsonl.gz",
                 "applies": f"applies/{entry.get('distro')}-{entry.get('release')}.jsonl.gz"}
        if entry["path"] != names.get(entry["kind"]) or not BUNDLE_PATH_RE.match(entry["path"]):
            problems.append(f"bundle {entry['path']!r} has an unusable path")
            continue
        path = files / entry["path"]
        raw = path.read_bytes() if path.is_file() else b""
        if len(raw) != entry["size"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            problems.append(f"bundle {entry['path']} is not the file in {files}")
            continue
        # The scanner refuses a file whose header says something else than the index, and would keep old data.
        header = _header(raw, entry)
        if wrong := [key for key in ("kind", "distro", "release", "year", "feed", "feed_time", "url", "licence") if header.get(key) != entry.get(key)]:
            problems.append(f"bundle {entry['path']} says something else about {', '.join(wrong)} than the index")
        if entry["kind"] == "rows" and entry["complete"] is not is_complete(entry["feed"], entry["distro"], entry["release"]) and (entry["complete"] or entry["feed"] not in COMPLETED):
            problems.append(f"bundle {entry['path']} is called {'complete' if entry['complete'] else 'not complete'} in the index, and that is wrong")
        if _time(entry["feed_time"]) > _time(index["generated_at"]):
            problems.append(f"bundle {entry['path']} has data from {entry['feed_time']}, after the index was made")
        was = older.get(entry["path"])
        if was and was["feed"] == entry["feed"] and _time(entry["feed_time"]) < _time(was["feed_time"]):
            problems.append(f"bundle {entry['path']} has data from {entry['feed_time']}, and the one in use is from {was['feed_time']}. Data must not go back")
    problems += batch_problems(bundles, in_use, content, version=version, required=not key_id.startswith(DEV_KEY_PREFIX), dropped=dropped, now=now)
    for key, what in (("platforms", "the platform table"), ("retired", "the table of what gets no security fixes any more")):
        table = content / f"{key}.json"
        committed = json.loads(table.read_bytes())[key] if table.is_file() else []
        if index.get(key, []) != committed:
            problems.append(f"{what} is not the one in {table}")
    return problems


def _verified_index(directory: Path, content: Path) -> dict[str, Any] | None:
    """The index of a directory when its signature verifies against a committed key, else None."""
    try:
        raw = (directory / INDEX_FILE).read_bytes()
        document = json.loads((directory / SIGNATURE_FILE).read_bytes())
        if any(verify_signature(raw, document, key) for key in _committed_keys(content)):
            return _parse(raw)
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    return None


def _row_name(row: dict[str, str]) -> str:
    return "/".join(row[key] for key in ("id", "distro", "release", "package", "module") if key in row)


def _revocation_problems(index: dict[str, Any], known: list[dict[str, Any]], revoke: list[str], revoke_rows: list[str]) -> list[str]:
    """Revocations nobody asked for. They would switch detections off with a valid signature."""
    old = {name for earlier in known for name in earlier.get("revoked", [])}
    old_rows = {_row_name(row) for earlier in known for row in earlier.get("revoked_rows", [])}
    problems = [f"{name} is newly revoked, and --revoke does not name it" for name in index["revoked"] if name not in old and name not in revoke]
    rows = [_row_name(row) for row in index.get("revoked_rows", [])]
    return problems + [f"the row {row} is newly revoked, and --revoke-row does not name it" for row in rows if row not in old_rows and row not in revoke_rows]


def _time_problems(index: dict[str, Any], now: datetime, valid_days: int) -> list[str]:
    made, ends = _time(index["generated_at"]), _time(index["expires_at"])
    problems = []
    if made > now + CLOCK_SKEW:
        problems.append(f"generated_at {index['generated_at']} is in the future")
    if ends > now + timedelta(days=valid_days) + CLOCK_SKEW:
        problems.append(f"expires_at {index['expires_at']} is more than {valid_days} days away")
    if ends <= now:
        problems.append(f"expires_at {index['expires_at']} has passed. Build the index again")
    return problems


def _problems(index: dict[str, Any], content: Path, unrevoke: list[str], accept_unverified_previous: bool) -> list[str]:
    """Why this index does not describe the content directory it is supposed to be made from."""
    problems: list[str] = []
    revoked = list(index["revoked"])
    listed: set[str] = set()
    for entry in index["entries"]:
        name = entry["id"]
        if not isinstance(name, str) or not DETECTION_ID_RE.match(name) or entry["path"] != f"detections/{name}.json" or name in listed:
            problems.append(f"entry {name!r} has an unusable id or path")
            continue
        listed.add(name)
        path = content / "detections" / f"{name}.json"
        raw = path.read_bytes() if path.is_file() else b""
        if len(raw) != entry["size"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            problems.append(f"entry {name} is not the file in {content}/detections")
            continue
        detection = json.loads(raw)
        if detection["validation"]["tier"] != entry["tier"] or entry["tier"] == "draft":
            problems.append(f"entry {name} has tier {entry['tier']!r}, which is not the tier of the file or is a draft")
        if not any(str(person).strip() for person in detection["provenance"].get("reviewed_by") or []):
            problems.append(f"entry {name} names no reviewer")
    files = {path.stem for path in (content / "detections").glob("*.json")}
    problems += [f"{name} is in {content}/detections and is neither listed nor revoked" for name in sorted(files - listed - set(revoked))]
    problems += [f"{name} is listed and revoked" for name in sorted(listed & set(revoked))]
    problems += _withdrawn_problems(index, load_withdrawn(content))

    current = content / INDEX_FILE
    if current.is_file():
        current_bytes = current.read_bytes()
        signature = content / SIGNATURE_FILE
        try:
            document = json.loads(signature.read_bytes())
            verified = any(verify_signature(current_bytes, document, key) for key in _committed_keys(content))
        except (OSError, ValueError, AttributeError, RecursionError):
            verified = False
        if not verified and not accept_unverified_previous:
            problems.append(f"the signature of the current {current} does not verify against a key in {content}/keys")
        previous = json.loads(current_bytes)
        lost = [name for name in previous["revoked"] if name not in revoked and name not in unrevoke]
        problems += [f"{name} is revoked today and not in the new index, and --unrevoke does not name it" for name in lost]
        lost_rows = [row for row in previous.get("revoked_rows", []) if row not in index.get("revoked_rows", []) and row["id"] not in unrevoke]
        problems += [f"the row {'/'.join(row.values())} is revoked today and not in the new index, and --unrevoke does not name {row['id']}" for row in lost_rows]
    return problems


def sign_index(
    index_path: Path, content: Path, key: SigningKey, *, revoke: list[str] | None = None, unrevoke: list[str] | None = None,
    revoke_rows: list[str] | None = None, accept_unverified_previous: bool = False, pending: Path | None = None,
    bundles: Path | None = None, drop_bundles: list[str] | None = None, skip_version_data: bool = False,
    valid_days: int = VALID_DAYS, engine: str | None = None, now: datetime | None = None,
) -> dict[str, Any]:
    """Check a finished index against the content directory, sign it and put it and its signature there.

    revoke, unrevoke and revoke_rows name what may change in the lists of
    revocations. pending is a directory with an index that was signed earlier
    and is not merged yet: what it revokes was asked for then. It counts only
    when its version is above the one in use, because an older one would bring
    back what was taken off the lists since. bundles is the
    directory that holds the bundle files, by default the content directory.
    The approvals are read from the content directory in any case.
    drop_bundles names bundles in use that the new index may leave out.
    skip_version_data lets it leave out a batch that a person has approved and
    that waits for this release. valid_days is how long the index may be valid,
    and engine a min_engine that this program does not know.
    """
    content = Path(content)
    moment = now or datetime.now(timezone.utc)
    if key.key_id.startswith(ONLY_ADDS):
        raise SigningError(f"{key.key_id} may only add. It signs the part that added.py makes, and never a release")
    index_bytes = Path(index_path).read_bytes()
    if not index_bytes or len(index_bytes) > MAX_INDEX_BYTES:
        raise SigningError(f"{index_path}: an index has 1 to {MAX_INDEX_BYTES} bytes, this file has {len(index_bytes)}")
    try:
        index = _parse(index_bytes)
        schema = _schema(INDEX_SCHEMA)
        # Everything below reads fields of the index, so their form comes first.
        if wrong := form_problems(index, schema, schema):
            raise SigningError(f"{index_path} was not signed. It does not fit {INDEX_SCHEMA}:\n  " + "\n  ".join(wrong))
        files = Path(bundles) if bundles is not None else content
        problems = _problems(index, content, unrevoke or [], accept_unverified_previous)
        current = content / INDEX_FILE
        known = [json.loads(current.read_bytes())] if current.is_file() else []  # _problems has looked at its signature
        in_use = feed_bundles(known[0].get("bundles", [])) if known else []
        version = known[0]["content_version"] if known else 0
        problems += _bundle_problems(index, in_use, version, content, files, key.key_id, drop_bundles or [], moment)
        problems += _time_problems(index, moment, valid_days)
        if pending is not None and (earlier := _verified_index(Path(pending), content)) is not None and earlier["content_version"] > version:
            known.append(earlier)
        problems += _number_problems(index, known, files, engine)
        ready = waiting(content, in_use, version, moment)
        have = {entry["path"]: entry["sha256"] for entry in feed_bundles(index.get("bundles", []))}
        if ready and not skip_version_data and not any(a["files"] == have for a in ready):
            problems.append(
                f"the version data that {ready[-1]['approved_by']} approved on {ready[-1]['approved_on']} is not in this index. "
                "It belongs in the next release. When it is meant to stay out, the person who starts the release says so with --skip-version-data, and it then needs a new approval"
            )
        # The list of what was taken back is reviewed like a detection. What it names needs no option.
        reviewed = load_withdrawn(content)
        may_revoke = [*(revoke or []), *(e["id"] for e in reviewed if e["takes_back"] != "row")]
        may_revoke_rows = [*(revoke_rows or []), *(f"{e['id']}/{e['row']}" for e in reviewed if e["takes_back"] == "row")]
        problems += _revocation_problems(index, known, may_revoke, may_revoke_rows)
        summary = {
            "content_version": int(index["content_version"]), "entries": len(index["entries"]), "revoked": list(index["revoked"]),
            "withdrawn": [entry["id"] for entry in index.get("withdrawn", [])],
            "bundles": len(feed_bundles(index.get("bundles", []))),
            "batches_approved_by": sorted({entry["batch"]["approved_by"] for entry in index.get("bundles", []) if entry.get("batch")}),
            "key_id": key.key_id,
        }
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, zlib.error) as exc:
        # Only this message is known to quote nothing of the file.
        twice = f": {exc}" if "stands twice" in str(exc) else ""
        raise SigningError(f"{index_path} is not a content index for {content}: {type(exc).__name__}{twice}") from None
    if problems:
        raise SigningError(f"{index_path} was not signed:\n  " + "\n  ".join(problems))
    committed = content / "keys" / f"{key.key_id}.json"
    try:
        public = json.loads(committed.read_bytes())
    except (OSError, ValueError, RecursionError):
        public = None
    if public != key.public_document():
        raise SigningError(
            f"the public key of signing key {key.key_id!r} is not committed as {committed}. "
            "Add it by pull request first (docs/RUNBOOK.md section 2.2)."
        )
    signature = signature_document(key, index_bytes)
    if not verify_signature(index_bytes, signature, public):
        raise SigningError("the new signature does not verify")
    write_signed_index(content, index_bytes, signature)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m provaforge.signing", description="Sign a content index that provaforge release --index-out wrote."
    )
    parser.add_argument("--index", type=Path, required=True, help="the unsigned index")
    parser.add_argument("--content", type=Path, default=Path("content"), help="content directory that gets index.json and index.json.sig")
    parser.add_argument("--revoke", default="", metavar="IDS", help="ids separated by spaces that this index may newly revoke")
    parser.add_argument("--revoke-row", default="", metavar="ROWS", help="rows of bundles, separated by spaces, that it may newly take back: CVE/distro/release/package")
    parser.add_argument("--pending", type=Path, default=None, metavar="DIR", help="directory with a signed index that is not merged yet: what it revokes needs no name")
    parser.add_argument("--unrevoke", default="", metavar="IDS", help="ids separated by spaces that may leave the revoked list")
    parser.add_argument("--bundles", type=Path, default=None, metavar="DIR", help="directory with the bundle files that the index names (default: the content directory). Who approved them is read from <content>/approvals only")
    parser.add_argument("--drop-bundle", default="", metavar="PATHS", help="bundles in use, separated by spaces, that this index may leave out, for example rows/debian-12.jsonl.gz")
    parser.add_argument("--skip-version-data", action="store_true", help="sign an index without the batch of version data that a person has approved for it. The batch then needs a new approval")
    parser.add_argument("--valid-days", type=int, default=VALID_DAYS, metavar="N", help=f"how many days the index may be valid (default: {VALID_DAYS}, at most {MAX_VALID_DAYS})")
    parser.add_argument("--min-engine", default=None, metavar="X.Y.Z", help="take an index that asks for this scanner version, which this program does not know")
    parser.add_argument("--accept-unverified-previous", action="store_true", help="go on when the signature of the current index does not verify, after its key was removed")
    parser.add_argument("--key-file", type=Path, default=None, help=f"signing key JSON (default: {ENV_SIGNING_KEY})")
    args = parser.parse_args(argv)
    try:
        result = sign_index(
            args.index, args.content, load_signing_key(args.key_file),
            revoke=args.revoke.split(), unrevoke=args.unrevoke.split(), revoke_rows=args.revoke_row.split(),
            accept_unverified_previous=args.accept_unverified_previous, pending=args.pending, bundles=args.bundles, drop_bundles=args.drop_bundle.split(),
            skip_version_data=args.skip_version_data, valid_days=min(args.valid_days, MAX_VALID_DAYS), engine=args.min_engine,
        )
    except (SigningError, OSError) as exc:
        print(f"provaforge.signing: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
