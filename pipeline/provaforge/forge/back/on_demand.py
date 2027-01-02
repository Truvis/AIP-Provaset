"""Images with exactly the builds that a check is about, made when they are needed.

The fixtures of the lab have the builds of the first checks. A flaw of today needs
others: the last build without the fix and the first one with it. Both stand in
the version rows. This module finds them in the archive of the distribution, gets
the packages, checks their digests and builds one image for each.

Two archives are known: snapshot.debian.org, which has every build that Debian
ever published, and the archive of MongoDB. recipes.yaml says under "on_demand"
which packages a program needs, and under "releases" which releases of Debian the
lab can start. What was built for a flaw stands in <work>/<CVE>/forge/images.json,
and the back half reads it there.

Which release is taken follows from the rows and from the archive (plan): one
that has a row, a build without the fix, and everything that this build needs. An
older release is installed from the archive as it was on one past day, and the
digests of that day stand in recipes.yaml. What no release has any more comes from
the archive as it was when the build came out, and only then.

Whether a build is without the fix is not taken from the row alone. A row ends where
the distribution says so, and a build right below can have the repair already: of
Apache 2.4.50-1~deb11u1 the row of CVE-2021-40438 says "open", and it has the source
of 2.4.50, which was repaired with 2.4.49. So a build counts only when it is older
than what the makers call repaired, and than the first entry of the distribution's own
change log that names the flaw.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field, replace
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import quote

import yaml

from ...util import PipelineError, info, read_json, write_json
from ...versions import VersionError, compare
from . import space
from .attacks.rows import Knowledge, has_it_upstream
from .machine import own_rows, slots_of
from .scanner import REPO

HERE = Path(__file__).resolve().parent
INSTALL = REPO / "lab" / "on_demand" / "install.sh"
ROOM = 0.8  # GB that one image and its packages take at most while they are made
SNAPSHOT, MONGODB = "https://snapshot.debian.org", "https://repo.mongodb.org/apt/debian"
HOSTS = ("snapshot.debian.org", "repo.mongodb.org")
MAX_DEB = 300 << 20
LIBRARIES = "libraries"  # of a past day
WITH_LIBRARIES = 2  # releases in which a build is tried with the libraries of its day. Each one costs a minute, and mostly the second fails like the first
FIXED = "-fixed"

Fetch = Callable[[str, int], bytes]


class NotInstalled(PipelineError):
    """The packages do not go together in this release."""


class NotThere(PipelineError):
    """The archive does not have every package of a build."""


@dataclass
class Picture:
    """One image: a base, files with their digests, and packages that the distribution publishes today."""

    name: str
    release: str
    version: str
    files: list[dict[str, str]] = field(default_factory=list)  # url, name, and sha1 or sha256
    more: str = "procps"
    libraries: str = ""  # a past day of the archive. What the release does not have any more comes from there

    @property
    def tag(self) -> str:
        return f"{self.name}:{self.release.replace(' ', '-')}-{re.sub(r'[^A-Za-z0-9_.-]', '_', self.version)}" + (f"-{self.libraries[:8]}" if self.libraries else "")

    def words(self) -> dict[str, str]:
        """What stands about it in images.json."""
        return {"release": self.release, "version": self.version} | ({LIBRARIES: self.libraries} if self.libraries else {})


def recipes() -> dict[str, dict[str, Any]]:
    return yaml.safe_load((HERE / "recipes.yaml").read_text(encoding="utf-8"))["on_demand"]


def releases() -> dict[str, dict[str, Any]]:
    """The releases that the lab can start, in the order in which they are tried."""
    return yaml.safe_load((HERE / "recipes.yaml").read_text(encoding="utf-8"))["releases"]


def online() -> Fetch:
    """Asks the archives, and keeps nothing."""
    from ...config import FEED_HOSTS, HostPolicy
    from ...fetch import FetchError, HttpFetcher

    def fetch(url: str, most: int) -> bytes:
        with tempfile.TemporaryDirectory(prefix="provaset-forge-debs-") as cache:
            try:
                return HttpFetcher(policy=HostPolicy(feed_hosts=(*FEED_HOSTS, *HOSTS)), cache_dir=Path(cache), offline=False).get(url, max_bytes=most, purpose="feed").body
            except FetchError as exc:
                raise PipelineError(f"{url}: {exc}") from exc

    return fetch


def _order(versions: list[str]) -> list[str]:
    return sorted({v for v in versions if re.match(r"(?:[0-9]+:)?[0-9][0-9A-Za-z.+~:-]*$", v)}, key=cmp_to_key(lambda a, b: compare("deb", a, b)), reverse=True)


def last_without(versions: list[str], release: str, fixed: str, introduced: str | None = None, repaired: Callable[[str], bool] = lambda version: False) -> str | None:
    """The newest build that a release had before the fix. Builds with the mark of another release do not count. One without
    any mark counts when it is of the same series of the software, which a release keeps (2.4, 6.1).
    repaired: whether something else than the row says that a build has the fix already."""
    number = release.split(" ")[1]
    try:
        older = [v for v in _order(versions) if compare("deb", v, fixed) < 0 and (introduced is None or compare("deb", v, introduced) >= 0) and not repaired(v)]
    except VersionError:
        return None
    own = [v for v in older if re.search(rf"[+~]deb{number}u", v)]
    if own:
        return own[0]
    return next((v for v in older if not re.search(r"deb[0-9]+u|~bpo|ubuntu|~exp|~rc", v) and _series(v) == _series(fixed)), None)


def _series(version: str) -> list[str]:
    return re.findall(r"[0-9]+", version.rpartition(":")[2])[:2]


def first_named(changelog: str, cve: str) -> str | None:
    """The oldest entry of a change log of Debian that names the flaw. Every build from there on can have the repair."""
    found, version = None, None
    for line in changelog.splitlines():
        if head := re.match(r"\S+ \(([^)\s]+)\) ", line):
            version = head[1]
        elif version and re.search(rf"{re.escape(cve)}(?![0-9])", line):
            found = version
    return found


def _published(entry: dict[str, Any], versions: Callable[[str], list[str]]) -> list[str]:
    """The builds of a program in the archive. Of a kernel those that were signed, because only these have a package that can be
    installed: 6.1.8-1+sh4 was made for another processor, and sorts right above 6.1.8-1."""
    out = versions(entry["source"])
    if "signed" not in entry:
        return out
    signed = {"-".join(v.split("+", 1)) for v in versions(entry["signed"])}
    return [v for v in out if v in signed]


def _source(source: str, version: str, fetch: Fetch) -> dict[str, Any]:
    return json.loads(fetch(f"{SNAPSHOT}/mr/package/{quote(source, safe='')}/{quote(version, safe='')}/srcfiles?fileinfo=1", 32 << 20)).get("fileinfo") or {}


def _changelog(source: str, version: str, fetch: Fetch) -> str:
    """The change log of a build, from its source in the archive. Empty when the source has another form: old ones are one large difference."""
    for digest, places in _source(source, version, fetch).items():
        if places and re.search(r"\.debian\.tar\.(xz|gz|bz2)$", places[0]["name"]):
            data = fetch(f"{SNAPSHOT}/file/{digest}", 64 << 20)
            if hashlib.sha1(data).hexdigest() != digest:
                raise PipelineError(f"the source of {source} {version} is not the file that the archive lists")
            with tarfile.open(fileobj=io.BytesIO(data)) as packed:  # read in memory, nothing is unpacked
                for member in packed:
                    if member.name.removeprefix("./") == "debian/changelog" and (part := packed.extractfile(member)):
                        return part.read(16 << 20).decode("utf-8", "replace")
    return ""


def _day(source: str, version: str, fetch: Fetch) -> str:
    """When a build came into the archive of Debian, as the archive of past days writes it: 20211005T145527Z."""
    return min((e["first_seen"] for places in _source(source, version, fetch).values() for e in places if e["name"].endswith(".dsc") and e["archive_name"] == "debian"), default="")


def _from_snapshot(name: str, entry: dict[str, Any], rows: list[dict[str, Any]], versions: list[str], fetch: Fetch, *, left_open: bool = False, cve: str = "",
                   repaired: Callable[[str], bool] = lambda version: False) -> Iterator[list[Picture]]:
    found = []
    for release in entry.get("releases", releases()):
        distro, number = release.split(" ")
        row = next((r for r in own_rows(rows) if r["distro"] == distro and r["release"] == number and r["package"] == entry["source"] and r["status"] == "fixed"), None)
        if row is None or last_without(versions, release, row["fixed"], row["introduced"]) is None:
            continue
        named = first_named(_changelog(entry["source"], row["fixed"], fetch), cve) if cve and row["fixed"] in versions else None

        def has_it(version: str, named: str | None = named) -> bool:
            return not left_open and (repaired(version) or named is not None and compare("deb", version, named) >= 0)

        if (before := last_without(versions, release, row["fixed"], row["introduced"], has_it)) is not None:
            found.append((release, row["fixed"], before))
    # First every release with what it has itself. Only when a build fits into none of them it gets the libraries of its own day.
    whole, lacks = [], None
    for release, fixed, before in found:
        try:
            pictures = _pictures(name, entry, release, before, fixed, versions, fetch, left_open)
        except NotThere as exc:  # the next release can have all of it
            lacks = exc
            continue
        whole.append((release, fixed, before))
        yield pictures
    if lacks and not whole:
        raise lacks
    days = [(day, *one) for one in whole if not entry.get("signed") and (day := _day(entry["source"], one[2], fetch))]
    out_on = {release: int(about["out"]) for release, about in releases().items()}
    # The release that came out next after the build has the libraries that come closest to those of its day.
    for day, release, fixed, before in sorted(days, key=lambda one: (out_on[one[1]] < int(one[0][:8]), abs(out_on[one[1]] - int(one[0][:8]))))[:WITH_LIBRARIES]:
        yield [replace(p, libraries=day) for p in _pictures(name, entry, release, before, fixed, versions, fetch, left_open)]


def _pictures(name: str, entry: dict[str, Any], release: str, before: str, fixed: str, versions: list[str], fetch: Fetch, left_open: bool) -> list[Picture]:
    out = []
    # An update that brings the setting and leaves it off: that build is the open one, and no build of the release is safe by itself.
    for picture, version in ((name, fixed),) if left_open else ((name, before), (name + FIXED, fixed)):
        if version not in versions:
            continue
        # A signed kernel is a source of its own, and its version has a plus where that of the kernel has a hyphen.
        source, there = entry.get("signed") or entry["source"], version if "signed" not in entry else "+".join(version.split("-", 1))
        listed = json.loads(fetch(f"{SNAPSHOT}/mr/package/{source}/{quote(there, safe='')}/allfiles?fileinfo=0", 32 << 20))
        files = []
        for package in listed["result"]["binaries"]:
            if any(re.fullmatch(wanted, package["name"]) for wanted in entry["packages"]):
                found = next((f for arch in ("amd64", "all") for f in package["files"] if f["architecture"] == arch), None)
                if found:
                    files.append({"url": f"{SNAPSHOT}/file/{found['hash']}", "name": f"{package['name']}.deb", "sha1": found["hash"]})
        if len(files) < len(entry["packages"]) - len(entry.get("maybe", [])):
            raise NotThere(f"{name}: the archive does not have every package of {source} {there}")
        out.append(Picture(picture, release, version, files, entry.get("with", "procps")))
    if entry.get("keeps_the_old") and len(out) == 2 and {f["name"] for f in out[0].files}.isdisjoint(f["name"] for f in out[1].files):
        out[1].files = [*out[0].files, *out[1].files]  # an update of the kernel leaves the one that runs in place
    return out


def machine() -> Picture:
    """The image with the emulator for the states that need a kernel of their own (vm.py)."""
    return Picture("machine", "debian 12", "qemu", [], "qemu-system-x86")


def _from_mongodb(name: str, entry: dict[str, Any], rows: list[dict[str, Any]], _versions: list[str], fetch: Fetch, **_: Any) -> Iterator[list[Picture]]:
    for release in entry.get("releases", ("debian 12",)):
        distro, number = release.split(" ")
        for row in reversed([r for r in rows if r.get("distro") == distro and r.get("release") == number and r["package"] == entry["source"] and r["status"] == "fixed" and r["introduced"]]):
            series = ".".join(row["introduced"].split(".")[:2])
            try:
                text = fetch(f"{MONGODB}/dists/{releases()[release]['name']}/mongodb-org/{series}/main/binary-amd64/Packages", 64 << 20).decode()
            except PipelineError:
                continue
            builds = {}
            for block in text.split("\n\n"):
                of = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(" "))
                if of.get("Package") == entry["source"]:
                    builds[of["Version"]] = {"url": f"{MONGODB}/{of['Filename']}", "name": f"{entry['source']}.deb", "sha256": of["SHA256"]}
            older = [v for v in _order(list(builds)) if compare("deb", v, row["fixed"]) < 0 and "rc" not in v]
            if older and row["fixed"] in builds:
                yield [Picture(n, release, v, [builds[v]], entry.get("with", "procps")) for n, v in ((name, older[0]), (name + FIXED, row["fixed"]))]


def plan(program: str | None, rows: list[dict[str, Any]], versions: Callable[[str], list[str]], fetch: Fetch, **more: Any) -> Iterator[list[Picture]]:
    """The images that the lab needs for the program of a form, one without the fix and one with it: for the first release
    that has both, then for the next one, because an old build does not always fit into a newer release.
    left_open: the update of the distribution brings a setting and leaves it off (shape fix-by-setting).
    cve, repaired: what else than the row says that a build has the fix: the change log of the distribution, and the versions of the makers."""
    for name, entry in recipes().items():
        if program in entry["programs"]:
            yield from {"snapshot": _from_snapshot, "mongodb": _from_mongodb}[entry["from"]](name, entry, rows, _published(entry, versions) if entry["from"] == "snapshot" else [], fetch, **more)


def ready(where: Any, form: dict[str, Any], lists: Path, prefix: str, name_prefix: str, *, make: bool) -> list[str]:
    """Plans the images for one flaw, makes them when asked, and writes images.json. Returns what is missing."""
    fetch, slots = online(), slots_of(form)
    know = _known(where, form)

    def versions(source: str) -> list[str]:
        path = lists / f"snapshot-{source}.json"
        if not path.is_file():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(fetch(f"{SNAPSHOT}/mr/package/{quote(source, safe='')}/", 32 << 20))
        return [entry["version"] for entry in read_json(path)["result"]]

    program = "kernel" if form["shape"]["id"] in ("kernel-module", "kernel-setting") else slots.get("program") or slots.get("module_of")
    if not any(program in entry["programs"] for entry in recipes().values()):
        return []
    why = "no release that the lab knows has a build without the fix and a row with its end"
    for pictures in plan(program, read_json(where.rows)["rows"], versions, fetch, left_open=form["shape"]["id"] == "fix-by-setting", cve=form["cve"], repaired=lambda version: has_it_upstream(know, version)):
        pictures = [*pictures, machine()] if program == "kernel" else pictures
        missing = [p for p in pictures if _docker("image", "inspect", f"{prefix}/{p.tag}").returncode]
        try:
            for picture in missing if make else []:
                build(picture, prefix, fetch, cve=form["cve"], name_prefix=name_prefix)
        except NotInstalled as exc:  # a build of another time does not fit into this release. The next one may have it
            why = str(exc)
            info(f"images: {why}")
            space.remove(prefix, form["cve"])
            continue
        write_json(where.root / "images.json", {p.name: {"tag": f"{prefix}/{p.tag}"} | p.words() for p in pictures})
        return [] if make else [f"{prefix}/{p.tag}" for p in missing]
    raise PipelineError(why)


def _known(where: Any, form: dict[str, Any]) -> Knowledge:
    """What the claims say about the versions of the makers. Without claims only the row and the change log speak."""
    from ..front import doubtful
    from .engine import knowledge_of

    path = getattr(where, "claims", None)
    return knowledge_of(doubtful.counted(read_json(path)), form) if path and path.is_file() else Knowledge()


def _docker(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *argv], capture_output=True, text=True, errors="replace", check=False, timeout=1800)


def build(picture: Picture, prefix: str, fetch: Fetch, *, cve: str, name_prefix: str) -> None:
    """Gets the packages, checks them and makes the image. Nothing is started, and nothing of the download stays.

    The image is what a container left behind, and not the end of a "docker build":
    that would keep each step a second time in a cache that nobody counts."""
    proxy, bundle = os.environ.get("HTTPS_PROXY", ""), os.environ.get("LAB_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or ""
    space.need(name_prefix, prefix, cve, ROOM)
    with space.folder(name_prefix, "image") as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)  # apt reads as an account of its own
        (folder / "debs").mkdir()
        for part in picture.files:
            data = fetch(part["url"], MAX_DEB)
            kind = "sha256" if "sha256" in part else "sha1"
            if hashlib.new(kind, data).hexdigest() != part[kind]:
                raise PipelineError(f"{part['url']} is not the file that the archive lists")
            (folder / "debs" / part["name"]).write_bytes(data)
        shutil.copy2(INSTALL, folder / "install.sh")
        base = releases()[picture.release]
        if base.get("lists"):
            at = [(part["archive"], base["day"], part["suite"], part["sha256"]) for part in base["lists"]]
            # The digests of that day take the place of the signature, whose key ends some years after the release.
            (folder / "lists").write_text("".join(f"deb [trusted=yes] https://snapshot.debian.org/archive/{archive}/{day}/ {suite} main\n" for archive, day, suite, _ in at), encoding="utf-8")
            (folder / "digests").write_text("".join(f"{digest}  /var/lib/apt/lists/snapshot.debian.org_archive_{archive}_{day}_dists_{suite.replace('/', '_')}_InRelease\n" for archive, day, suite, digest in at), encoding="utf-8")
        if picture.libraries:
            (folder / "libraries").write_text(f"deb https://snapshot.debian.org/archive/debian/{picture.libraries}/ sid main\n", encoding="utf-8")
        name, options = f"{name_prefix}-{os.getpid()}-image", []
        if proxy:
            (folder / "proxy").write_text(proxy, encoding="utf-8")
            options = ["--network", "host"]
            if bundle:
                shutil.copy2(bundle, folder / "ca.crt")
        try:
            done = _docker("run", "--name", name, *options, "-v", f"{folder}:/forge-in:ro", "--entrypoint", "sh", base.get("image") or picture.release.replace(" ", ":"), "/forge-in/install.sh", *picture.more.split())
            if not done.returncode:
                done = _docker("commit", "--change", 'ENTRYPOINT ["sleep"]', "--change", 'CMD ["3000"]', "--change", f"LABEL {space.LABEL}={cve}", name, f"{prefix}/{picture.tag}")
        finally:
            _docker("rm", "-f", "-v", name)
    if done.returncode:
        raise NotInstalled(f"{picture.tag} was not made: {done.stderr.strip()[-600:] or done.stdout.strip()[-600:]}")
    info(f"images: {prefix}/{picture.tag}")
