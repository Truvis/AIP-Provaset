#!/usr/bin/env python3
"""Pack and sign the content of the coverage lab: lab/content to dist/lab-content.

usage: lab/make_content.py --key-file .dev-keys/dev-1.private.json --out dist/lab-content

The readable files in lab/content are the source: a few rows per release, titles
and the KEV entries of two CVEs, and one detection per fact. Two things come
from content/: the table of releases and their support, and the detection for
CVE-2024-6387, which has to win over the row for the same package.

Only for the lab. The rows are a handful out of tens of thousands, and the
index says that each feed was read in full, because the lab has to show what a
scanner does with a complete feed. A key whose id does not start with "dev-" is
refused.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "pipeline"))

from provaforge import platforms, schemas, signing  # noqa: E402
from provaforge.bundles import files  # noqa: E402
from provaforge.util import rfc3339, sha256_hex, utc_now  # noqa: E402

SOURCE = Path(__file__).resolve().parent / "content"
SAMPLES = ["CVE-2024-6387"]


def bundles(out: Path) -> list[dict]:
    entries = []
    for path in [*sorted(SOURCE.glob("rows/*.jsonl")), *sorted(SOURCE.glob("meta/*.jsonl")), SOURCE / "signals.json"]:
        raw = path.read_bytes()
        lines = raw.splitlines()
        header = json.loads(lines[0])
        kind = header["kind"]
        records = len(header["kev"]) if kind == "signals" else len(lines) - 1
        # A minor release of RHEL holds only what differs from the major one.
        extra = {"complete": "." not in header["release"] or header["distro"] != "rhel"} if kind == "rows" else {}
        entries.append(files.write(out, path.relative_to(SOURCE).as_posix() + ".gz", raw, records, header, **extra))
    return entries


def build(out: Path, key: signing.SigningKey) -> dict:
    if not key.key_id.startswith("dev-"):
        raise SystemExit(f"make_content: key id {key.key_id!r} does not start with dev-. The lab content is signed with a development key only")
    if out.exists():
        if not (out / "index.json").is_file():
            raise SystemExit(f"make_content: {out} exists and is no content directory. It is not replaced")
        shutil.rmtree(out)
    (out / "detections").mkdir(parents=True)
    (out / "keys").mkdir()
    detections = [*sorted(SOURCE.glob("detections/*.json")), *(REPO / "content" / "detections" / f"{name}.json" for name in SAMPLES)]
    entries = []
    for path in sorted(detections, key=lambda p: p.stem):
        raw = path.read_bytes()
        shutil.copyfile(path, out / "detections" / path.name)
        entries.append({"id": path.stem, "path": f"detections/{path.name}", "sha256": sha256_hex(raw), "size": len(raw), "tier": json.loads(raw)["validation"]["tier"]})
    now = utc_now()
    index = {
        "schema_version": "1.4", "content_version": 1, "generated_at": rfc3339(now), "expires_at": rfc3339(now + timedelta(days=14)), "min_engine": "0.5.0",
        "entries": entries, "bundles": bundles(out), "revoked": [], "revoked_rows": [], "platforms": platforms.load(REPO / "content"),
    }
    errors = schemas.schema_errors(schemas.INDEX_REF, index)
    if errors:
        raise SystemExit(f"make_content: the index does not fit its schema: {errors[0]}")
    raw = (json.dumps(index, indent=2) + "\n").encode()
    signing.write_signed_index(out, raw, signing.signature_document(key, raw))
    (out / "keys" / f"{key.key_id}.json").write_text(json.dumps(key.public_document(), indent=2) + "\n", encoding="utf-8")
    return index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=REPO / "dist" / "lab-content")
    args = parser.parse_args()
    try:
        index = build(args.out, signing.load_signing_key(args.key_file))
    except signing.SigningError as exc:
        raise SystemExit(f"make_content: {exc}") from None
    print(f"make_content: {args.out} has {len(index['entries'])} detections and {len(index['bundles'])} bundles, signed with a development key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
