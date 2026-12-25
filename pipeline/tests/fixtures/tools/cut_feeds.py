"""Cut the excerpts in tests/fixtures/feeds from downloaded feed files.

    python cut_feeds.py <debian tracker> <ubuntu archive or directory of records> <directory of VEX documents> <directory of secdb files> <kev file>

The excerpts keep the publisher's own keys and values. Entries were left out,
and in Ubuntu's records the lists of published versions and binary packages,
which nothing here reads. Not part of the test run.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE.parents[1]))

from provaforge import config  # noqa: E402
from provaforge.feeds import kev, redhat_vex  # noqa: E402
from provaforge.util import host_of  # noqa: E402

OUT = HERE / "feeds"
DEBIAN = {
    "openssh": ["CVE-2024-6387", "CVE-2026-123158", "CVE-2007-2768"],  # unimportant, and open for ever
    "brotli": ["CVE-2026-111497"],
    "nodejs": ["CVE-2026-111497"],  # the same flaw in a bundled copy, unimportant
    "ruby3.1": ["CVE-2025-27221"],
    "rubygems": ["CVE-2025-27221"],  # one CVE in two packages, fixed here and open in ruby3.1
    "dnsdist": ["CVE-2023-44487"],  # end-of-life in Debian 12
    "nginx": ["CVE-2023-44487", "CVE-2021-23017"],
    "linux": ["CVE-2024-1086", "CVE-2022-0185"],
    "adplug": ["CVE-2026-110875"],  # undetermined
    "389-ds-base": ["CVE-2012-0833"],  # never affected
    "golang-golang-x-net": ["CVE-2023-45288", "CVE-2022-27664"],  # the first one has a version that ends in a dash
}
UBUNTU = ["CVE-2024-6387", "CVE-2026-111497", "CVE-2024-6531", "CVE-2015-1283", "CVE-2022-30123"]
VEX = ["CVE-2019-11043", "CVE-2024-6387", "CVE-2021-23017", "CVE-2026-111497", "CVE-2017-20285", "CVE-2026-119776"]
ALPINE = {"3.24": ["openjdk8", "cacti", "openssh", "nginx", "opensmtpd"], "3.25": ["openjdk8", "cacti", "openssh", "nginx"]}


def allowed(references):
    """References without the vendors of the clean-room rule."""
    return [r for r in references if not config.host_is_denied(host_of(r["url"]))]


def write(name, value):
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{path.stat().st_size:8d} {path.relative_to(HERE)}")


def main(tracker, ubuntu, vex, secdb, catalogue):
    dump = json.loads(Path(tracker).read_bytes())
    cut = {package: {cve: dump[package][cve] for cve in cves if cve in dump[package]} for package, cves in DEBIAN.items()}
    temporary = next((p, c) for p in sorted(dump) for c in dump[p] if c.startswith("TEMP-"))
    cut.setdefault(temporary[0], {})[temporary[1]] = dump[temporary[0]][temporary[1]]
    write("debian-tracker.json", {p: e for p, e in cut.items() if e})
    for cve in UBUNTU:
        record = json.loads((Path(ubuntu) / f"{cve}.json").read_bytes())
        for affected in record["affected"]:
            affected["versions"] = affected.get("versions", [])[:2]
            affected.get("ecosystem_specific", {}).pop("binaries", None)
        record["references"] = allowed(record["references"])
        write(f"ubuntu/UBUNTU-{cve}.json", record)
    for cve in VEX:
        document = redhat_vex.trim(json.loads((Path(vex) / f"{cve}.json").read_bytes()), ("8", "9", "10"))
        for flaw in document["vulnerabilities"]:
            flaw["references"] = allowed(flaw["references"])
        write(f"redhat/{cve.lower()}.json", document)
    for release, names in ALPINE.items():
        for repo in ("main", "community"):
            document = json.loads((Path(secdb) / f"alpine-{release}-{repo}.json").read_bytes())
            document["packages"] = [i for i in document["packages"] if i["pkg"]["name"] in names]
            write(f"alpine/v{release}-{repo}.json", document)
    write("kev.json", kev.trim(json.loads(Path(catalogue).read_bytes()), 3, ["CVE-2026-123158", "CVE-2019-11043", "CVE-2026-111497"]))


if __name__ == "__main__":
    main(*sys.argv[1:])
