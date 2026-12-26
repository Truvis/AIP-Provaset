#!/usr/bin/env python3
"""Build the compressed bundle files and index.json of this example.

Run from anywhere:  python3 schema/testdata/bundles/make.py

The readable files (*.jsonl, signals.json) are the source. Every CVE id and
every statement in them is invented. The index is not signed: tests sign it
with a key they make.
"""
import gzip
import hashlib
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
COPIED = ["distro", "release", "year", "feed", "feed_time", "url", "licence"]


def main():
    bundles = []
    names = sorted(HERE.glob("rows/*.jsonl")) + sorted(HERE.glob("meta/*.jsonl")) + [HERE / "signals.json"]
    for path in names:
        raw = path.read_bytes()
        # Level 9, no file name and no time: the same data gives the same bytes.
        packed = gzip.compress(raw, 9, mtime=0)
        path.with_name(path.name + ".gz").write_bytes(packed)
        lines = raw.decode("utf-8").splitlines()
        header = json.loads(lines[0])
        entry = {
            "path": path.relative_to(HERE).as_posix() + ".gz",
            "kind": header["kind"],
            "sha256": hashlib.sha256(packed).hexdigest(),
            "size": len(packed),
            "raw_size": len(raw),
            "records": len(header["kev"]) if header["kind"] == "signals" else len(lines) - 1,
        }
        entry.update({k: header[k] for k in COPIED if k in header})
        if header["kind"] == "rows":
            entry["complete"] = header["release"] != "9.2"
            if header["distro"] == "debian":
                entry["batch"] = {"approved_by": "Jane Example", "report_sha256": "ab" * 32}
        bundles.append(entry)
    index = {
        "schema_version": "1.2",
        "content_version": 42,
        "generated_at": "2026-12-24T00:00:00Z",
        "expires_at": "2027-01-07T00:00:00Z",
        "min_engine": "0.3.0",
        "entries": [],
        "bundles": bundles,
        "revoked": ["CVE-2099-0010"],
        "withdrawn": [{"id": "CVE-2099-0010", "reason": "rejected"}],
        "revoked_rows": [{"id": "CVE-2099-0004", "distro": "debian", "release": "12", "package": "openssl"}],
        "platforms": [
            {"distro": "alpine", "release": "3.21", "end_of_support": "2026-11-01", "url": "https://alpinelinux.org/releases/"},
            {"distro": "debian", "release": "11", "end_of_support": "2026-08-31", "url": "https://www.debian.org/releases/"},
            {"distro": "debian", "release": "12", "end_of_support": "2028-06-30", "url": "https://www.debian.org/releases/"},
        ],
    }
    (HERE / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
