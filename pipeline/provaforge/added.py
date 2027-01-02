"""The part of the content that may only add: detections that a program has made and that no person has read.

docs/SPEC.md section 7.7 says what a scanner takes from it. This program makes the
part from the repository and signs it with a key of its own. It runs on GitHub
after each merge, without a person.

What goes in:

- content/added/detections/<CVE>.json, which the daily run writes
  (docs/RUN-PROMPTS.md). A file there that names a reader stops everything: the
  run may not say that a person has read something.
- content/tests/<name>.json with its proof, when it only asks (realtests.py), as
  real-tests.json. It belongs to this one index.
- content/detections/<CVE>.json that no person has read yet. They cannot go into
  the release for which persons stand, and here they are of use. Tier T1 becomes
  T3 and the probes stay out, because this part may have neither.

What stays out: a flaw that a detection with a reader answers for, and one that
content/withdrawn.yaml names.

"sign" is the only step that sees the key. It needs Python and the package
cryptography, like signing.py, and believes no other job: it reads the files of
its own checkout and makes the index itself. The step before it lets the scanner
check the same files. Both work on the same commit, so they see the same bytes.

The version of the index is the minute in which it was made. That needs no
memory of earlier versions, and the scanner refuses any other number.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import realtests, signing
from .onlyadds import claims
from .signing import SigningError, SigningKey

PART = "added"
KEYS = "only-add"
PREFIX = signing.ONLY_ADDS
VALID_DAYS = 14
# The same limits as in internal/content/added.go.
MOST = 2000
CVE_RE = re.compile(r"^CVE-[0-9]{4}-([0-9]{4}|[1-9][0-9]{4,11})$")
MAX_BYTES = 512 * 1024


def _document(path: Path) -> tuple[bytes, dict[str, Any]]:
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise SigningError(f"{path} has {len(raw)} bytes, at most {MAX_BYTES} are allowed")
    document = signing._parse(raw)
    if not isinstance(document, dict) or document.get("id") != path.stem or not CVE_RE.match(path.stem):
        raise SigningError(f"{path} is no detection of the CVE that its name says")
    return raw, document


def has_reader(document: dict[str, Any]) -> bool:
    return any(str(name).strip() for name in (document.get("provenance") or {}).get("reviewed_by") or [])


def unread(raw: bytes, document: dict[str, Any]) -> bytes:
    """A detection of content/detections that nobody has read, in the form that this part may hold."""
    if not claims(document):
        return raw
    document = json.loads(raw)
    document["validation"] = {**document["validation"], "tier": "T3" if document["validation"].get("tier") == "T1" else document["validation"].get("tier"), "may_lower": False}
    document["validation"].pop("approved_by", None)
    document["provenance"] = {**document["provenance"], "authored_by": "ai-assisted"}
    document["provenance"].pop("reviewed_by", None)
    document.pop("probes", None)
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode()


def files(content: Path) -> dict[str, bytes]:
    """The detections of the part by id, and nothing else. Anything in the folder of the run that does not belong there is an error."""
    content = Path(content)
    taken_back = {entry["id"] for entry in signing.load_withdrawn(content) if entry["takes_back"] in ("detection", "id")}
    read: set[str] = set()
    out: dict[str, bytes] = {}
    for path in sorted((content / "detections").glob("*.json")):
        raw, document = path.read_bytes(), signing._parse(path.read_bytes())
        if has_reader(document):
            read |= {document["id"], *document.get("aliases", [])}
        elif CVE_RE.match(str(document.get("id"))) and document["id"] == path.stem and document.get("validation", {}).get("tier") != "draft":
            out[path.stem] = unread(raw, document)
    for path in sorted((content / PART / "detections").glob("*")) if (content / PART / "detections").is_dir() else []:
        if path.suffix != ".json" or not path.is_file() or path.is_symlink():
            raise SigningError(f"{path} does not belong into this folder")
        raw, document = _document(path)
        if problems := claims(document):
            raise SigningError(f"{path}: {'; '.join(problems)}. Nothing that a program has made may say that")
        out[path.stem] = raw  # the newer one, when content/detections has an unread one as well
    for known in (read | taken_back) & out.keys():
        del out[known]
    if len(out) > MOST:
        raise SigningError(f"{len(out)} detections, and a scanner takes at most {MOST}")
    return out


def index(parts: dict[str, bytes], now: datetime) -> bytes:
    made = now.astimezone(timezone.utc).replace(microsecond=0)
    entries = [
        {"id": name, "path": f"detections/{name}.json", "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "tier": json.loads(raw)["validation"]["tier"]}
        for name, raw in sorted(parts.items())
    ]
    document = {
        "schema_version": "1.0", "content_version": int(made.timestamp()) // 60, "generated_at": made.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (made + timedelta(days=VALID_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ"), "min_engine": "0.5.0", "entries": entries, "revoked": [],
    }  # fmt: skip
    return (json.dumps(document, indent=2) + "\n").encode()


def public_keys(content: Path) -> list[dict[str, Any]]:
    """The committed keys that may only add."""
    keys = []
    for path in sorted((Path(content) / "keys" / KEYS).glob("*.json")):
        document = signing._parse(path.read_bytes())
        if not str(document.get("key_id", "")).startswith(PREFIX) or path.stem != document["key_id"]:
            raise SigningError(f"{path}: a key that may only add has an id that begins with {PREFIX!r}, and its file has that name")
        keys.append(document)
    return keys


def write(parts: dict[str, bytes], out: Path) -> None:
    (Path(out) / "detections").mkdir(parents=True, exist_ok=True)
    for path in (Path(out) / "detections").glob("*.json"):
        path.unlink()
    for name, raw in parts.items():
        signing._write(Path(out) / "detections" / f"{name}.json", raw)


def sign(content: Path, out: Path, key: SigningKey, now: datetime | None = None) -> dict[str, Any]:
    """Write the part with its signed index to a folder. The key has to be one that may only add, and its public half has to be committed."""
    if not key.key_id.startswith(PREFIX):
        raise SigningError(f"key {key.key_id!r} may do more than add. This part is signed with a key whose id begins with {PREFIX!r}")
    if key.public_document() not in public_keys(content):
        raise SigningError(f"the public half of {key.key_id} is not committed in {Path(content) / 'keys' / KEYS}. No scanner would take what it signs")
    if any(key.public_document()["public_key"] == other.get("public_key") for other in signing._committed_keys(Path(content))):
        raise SigningError(f"{key.key_id} is a key that may do everything as well. A scanner refuses that")
    parts = files(content)
    if not parts:
        raise SigningError("there is nothing to sign")
    raw = index(parts, now or datetime.now(timezone.utc))
    if problems := signing.form_problems(json.loads(raw), signing._schema("index.schema.json"), signing._schema("index.schema.json")):
        raise SigningError("the index does not have its form: " + "; ".join(problems))
    tests = realtests.pack(content, raw)
    write(parts, out)
    for name, data in ((realtests.FILE, tests), (realtests.SIGNATURE, tests and _signature(key, tests))):
        if data:
            signing._write(Path(out) / name, data)
        else:
            (Path(out) / name).unlink(missing_ok=True)
    signing.write_signed_index(Path(out), raw, signing.signature_document(key, raw))
    return {"content_version": json.loads(raw)["content_version"], "detections": len(parts), "tests": len(realtests.names(tests)), "key_id": key.key_id, "out": str(out)}


def _signature(key: SigningKey, raw: bytes) -> bytes:
    return (json.dumps(signing.signature_document(key, raw), indent=2) + "\n").encode("ascii")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provaforge.added", description="Make, sign and deliver the part of the content that may only add (docs/SPEC.md section 7.7)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("build", "write the detections of the part to a folder, unsigned, for the scanner to check"), ("sign", "the same, with the signed index. The key comes from PROVAFORGE_SIGNING_KEY or --key-file"),
                       ("deliver", "let the scanner pull a signed part and put it beside the release on the branch that scanners pull")):  # fmt: skip
        p = sub.add_parser(name, help=text)
        p.add_argument("--content", type=Path, default=Path("content"), help="content directory (default: content)")
        p.add_argument("--part", type=Path, default=Path("dist/added"), metavar="DIR", help="folder of the part (default: dist/added)")
        if name == "sign":
            p.add_argument("--key-file", type=Path, default=None, help="private key file, for a trial")
        if name == "deliver":
            p.add_argument("--provaset-bin", default=None, help="path of the scanner (default: PROVASET_BIN)")
            p.add_argument("--repo", type=Path, default=Path("."), help="checkout that pushes (default: this directory)")
            p.add_argument("--remote", default=None, help="name or address of the remote (default: origin)")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            parts = files(args.content)
            tests = realtests.load(args.content)
            write(parts, args.part)
            result: dict[str, Any] = {"detections": len(parts), "tests": len(tests), "out": str(args.part)}
        elif args.command == "sign":
            result = sign(args.content, args.part, signing.load_signing_key(args.key_file))
        else:
            from .deliver import Repo, deliver_added
            from .util import PipelineError

            try:
                result = deliver_added(Repo(args.repo, args.remote), args.content, args.part, provaset_bin=args.provaset_bin)
            except PipelineError as exc:
                raise SigningError(str(exc)) from None
    except SigningError as exc:
        print(f"added: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
