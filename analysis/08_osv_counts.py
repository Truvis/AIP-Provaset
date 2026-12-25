#!/usr/bin/env python3
"""Count OSV records per ecosystem without downloading the archives.

For every ecosystem named in https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt
the script issues one HTTP range request for the tail of <ecosystem>/all.zip and reads the
ZIP end-of-central-directory record (or the ZIP64 one) to get the number of entries.
One entry is one OSV JSON record. The bucket root all.zip is read the same way.
For archives under 300,000 entries the central directory itself is fetched (second range
request) and the record-id prefixes (GHSA, MAL, CVE, PYSEC, DSA, USN ...) are counted.

Usage: python3 -I 08_osv_counts.py <scratch_dir> <results.json>
"""
import json
import struct
import subprocess
import sys
import time
import urllib.parse

BASE = "https://storage.googleapis.com/osv-vulnerabilities/"
UA = "Mozilla/5.0 (research-client)"
TAIL = 70000


def curl(args):
    return subprocess.run(["curl", "-sS", "-A", UA, "-m", "120"] + args, capture_output=True)


def zip_entries(url, scratch):
    head = curl(["-I", url]).stdout.decode("latin-1")
    size = None
    modified = None
    for line in head.splitlines():
        low = line.lower()
        if low.startswith("content-length:"):
            size = int(line.split(":", 1)[1].strip())
        if low.startswith("last-modified:"):
            modified = line.split(":", 1)[1].strip()
    if size is None:
        return None, None, None
    start = max(0, size - TAIL)
    dest = scratch.rstrip("/") + "/tail.bin"
    curl(["-r", f"{start}-{size-1}", "-o", dest, url])
    data = open(dest, "rb").read()
    i = data.rfind(b"PK\x05\x06")
    if i < 0:
        return None, size, modified
    total16 = struct.unpack_from("<H", data, i + 10)[0]
    if total16 != 0xFFFF:
        return total16, size, modified
    j = data.rfind(b"PK\x06\x06")
    if j < 0:
        return None, size, modified
    total64 = struct.unpack_from("<Q", data, j + 32)[0]
    return total64, size, modified


def id_prefixes(url, scratch, size):
    """Read the ZIP central directory with one range request and count record-id prefixes."""
    import collections
    dest = scratch.rstrip("/") + "/tail.bin"
    data = open(dest, "rb").read()          # tail fetched by zip_entries just before this call
    i = data.rfind(b"PK\x05\x06")
    if i < 0:
        return None
    cd_size, cd_off = struct.unpack_from("<II", data, i + 12)
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        j = data.rfind(b"PK\x06\x06")
        cd_size, cd_off = struct.unpack_from("<QQ", data, j + 40)
    cdf = scratch.rstrip("/") + "/cd.bin"
    curl(["-r", f"{cd_off}-{cd_off+cd_size-1}", "-o", cdf, url])
    cd = open(cdf, "rb").read()
    c = collections.Counter()
    pos = 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        n, m, k = struct.unpack_from("<HHH", cd, pos + 28)
        name = cd[pos + 46:pos + 46 + n].decode("utf-8", "replace")
        c[name.split("-")[0].split(".")[0][:12]] += 1
        pos += 46 + n + m + k
    return dict(c.most_common(8))


def main():
    scratch, results = sys.argv[1], sys.argv[2]
    eco = curl([BASE + "ecosystems.txt"]).stdout.decode().split("\n")
    eco = [e.strip() for e in eco if e.strip()]
    out = {"bucket": BASE, "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "method": "ZIP end-of-central-directory entry count of <ecosystem>/all.zip via HTTP range request",
           "ecosystems": {}}
    for e in eco:
        url = BASE + urllib.parse.quote(e) + "/all.zip"
        n, size, mod = zip_entries(url, scratch)
        out["ecosystems"][e] = {"records": n, "zip_bytes": size, "last_modified": mod}
        if n is not None and n < 300000:
            out["ecosystems"][e]["id_prefix_top8"] = id_prefixes(url, scratch, size)
        print(e, n, size, file=sys.stderr, flush=True)
        time.sleep(0.3)
    n, size, mod = zip_entries(BASE + "all.zip", scratch)
    out["root_all_zip"] = {"records": n, "zip_bytes": size, "last_modified": mod}
    counted = [v["records"] for v in out["ecosystems"].values() if v["records"] is not None]
    out["sum_of_ecosystem_archives"] = sum(counted)
    out["ecosystems_counted"] = len(counted)
    out["ecosystems_listed"] = len(eco)
    out["ranked"] = sorted(((k, v["records"]) for k, v in out["ecosystems"].items() if v["records"] is not None),
                           key=lambda kv: -kv[1])
    with open(results, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({k: out[k] for k in ("root_all_zip", "sum_of_ecosystem_archives", "ecosystems_counted",
                                          "ecosystems_listed", "ranked")}, indent=1))


if __name__ == "__main__":
    main()
