#!/usr/bin/env python3
"""Build the compressed bundle files and index.json of the two examples.

Run from anywhere:  python3 schema/testdata/bundles/make.py

The readable files (*.jsonl, signals.json) are the source. Every CVE id and
every statement in them is invented. The indexes are not signed: tests sign them
with a key they make.

This directory has rows about packages and an index of version 1.2. The directory
makers beside it has rows about something else, one file of each form, and an
index of version 1.4.
"""
import gzip
import hashlib
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
MAKERS = HERE.parent / "makers"
COPIED = ["distro", "release", "year", "feed", "feed_time", "url", "licence"]


def pack(directory):
    """Pack every readable file of a directory. Returns the entries of an index."""
    bundles = []
    signals = [directory / "signals.json"] if (directory / "signals.json").exists() else []
    for path in sorted(directory.glob("rows/*.jsonl")) + sorted(directory.glob("meta/*.jsonl")) + signals:
        raw = path.read_bytes()
        # Level 9, no file name and no time: the same data gives the same bytes.
        packed = gzip.compress(raw, 9, mtime=0)
        path.with_name(path.name + ".gz").write_bytes(packed)
        lines = raw.decode("utf-8").splitlines()
        header = json.loads(lines[0])
        entry = {
            "path": path.relative_to(directory).as_posix() + ".gz",
            "kind": header["kind"],
            "sha256": hashlib.sha256(packed).hexdigest(),
            "size": len(packed),
            "raw_size": len(raw),
            "records": len(header["kev"]) if header["kind"] == "signals" else len(lines) - 1,
        }
        entry.update({k: header[k] for k in COPIED if k in header})
        if header["kind"] == "rows":
            entry["complete"] = header["release"] != "9.2" and header["schema_version"] != "1.2"
            if header["distro"] == "debian":
                entry["batch"] = {"approved_by": "Jane Example", "report_sha256": "ab" * 32}
        bundles.append(entry)
    return bundles


def main():
    bundles = pack(HERE)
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
    index = {
        "schema_version": "1.4",
        "content_version": 43,
        "generated_at": "2026-12-24T00:00:00Z",
        "expires_at": "2027-01-07T00:00:00Z",
        "min_engine": "0.5.0",
        "entries": [],
        "bundles": pack(MAKERS),
        "revoked": [],
        "withdrawn": [{"id": "CVE-2099-0204", "reason": "rejected"}],
        "revoked_rows": [{"id": "CVE-2099-0601", "distro": "maven", "release": "all", "package": "org.example:example-core"}],
        "platforms": [
            {"distro": "ivanti-epmm", "release": "11", "end_of_support": "2025-10-31", "url": "https://example.org/end", "attacked": ["2099-0203", "2099-0299"]},
        ],
        "retired": [
            {"id": "example-router-1", "kind": "model", "name": "Example Router 1", "matches": ["ER-1", "ER-1 rev B"], "url": "https://example.org/end", "attacked": ["2099-0701"]},
            {"id": "example-player", "kind": "program", "name": "Example Player", "matches": ["example-player"], "end_of_support": "2020-12-31", "url": "https://example.org/end"},
        ],
    }
    (MAKERS / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
