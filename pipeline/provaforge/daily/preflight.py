"""Whether this session can do the work, in one look. Each line says what is missing and what to do about it.

A session in the cloud is a fresh machine: Docker is installed and does not run,
nothing is built, and the network lets through only what its settings name.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Callable

from .. import ledger
from ..forge.back import space
from ..util import PipelineError
from . import tree as trees
from .github import FROM_MAIN, GitHub, Unanswered

ROOT = trees.CLONE
GOOD_DISK = 8.0  # GB. With less the lab works one image at a time
# One small public address of each host without which no check can be built, and why it is needed.
HOSTS = {
    "https://cveawg.mitre.org/api/cve/CVE-2021-44228": "the record of a flaw",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": "the list of attacked flaws",
    "https://api.osv.dev/v1/vulns/DEBIAN-CVE-2021-44228": "which packages have a flaw",
    "https://security-tracker.debian.org/tracker/CVE-2021-44228": "the versions of Debian",
    "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2021-44228.json": "the versions of Red Hat",
    "https://ubuntu.com/security/CVE-2021-44228": "the versions of Ubuntu",
    "https://snapshot.debian.org/mr/package/hello/": "the builds before and after a fix",
    "https://deb.debian.org/debian/dists/stable/Release": "the packages for the lab",
}
# Hosts of the lab beside those above. Docker Hub gives the layers of an image from hosts of its own and changes them,
# and recipes with older systems take packages from the archives of Ubuntu.
LAB = (
    "deb.debian.org", "archive.debian.org", "registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com", "production.cloudfront.docker.com", "archive.ubuntu.com", "security.ubuntu.com",
    "old-releases.ubuntu.com", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org", "storage.googleapis.com",
)  # fmt: skip
HUB, IMAGE = "https://registry-1.docker.io/v2/library/hello-world", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
AGENT = "provaforge"


def hosts() -> list[str]:
    """Every host that a run may ask: for the settings of a cloud environment, which lets through what stands there."""
    from ..config import DEFAULT_ADVISORY_RULES, FEED_HOSTS
    from ..forge.back.on_demand import HOSTS as BUILDS
    from ..forge.front import manuals
    from ..forge.front.published import HOSTS as LISTS
    from . import doors

    pages = re.findall(r"https://([a-z0-9.-]+)/", (Path(manuals.__file__).parent / "manuals.yaml").read_text(encoding="utf-8"))
    return sorted({*FEED_HOSTS, *(host for host, _ in DEFAULT_ADVISORY_RULES), *BUILDS, *LISTS, *pages, *LAB, *doors.hosts(), "api.github.com", *(url.split("/")[2] for url in HOSTS)})


@dataclass
class Line:
    what: str
    state: str  # ok, weak (the run goes on with less) or missing (it cannot go on)
    text: str


def run(*argv: str, timeout: int = 60) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, errors="replace", check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return done.returncode, (done.stdout + done.stderr).strip()


def answers(url: str) -> str:
    """"" when the host answers, else why not. 401 and 404 are answers."""
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Range": "bytes=0-99"})
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:  # noqa: S310 - the addresses stand above
            reply.read(100)
    except urllib.error.HTTPError as exc:
        return "" if exc.code in (401, 404, 416) else f"status {exc.code}"
    except OSError as exc:
        return str(getattr(exc, "reason", exc))[:120]
    return ""


def docker(start: bool) -> Line:
    if run("docker", "info", "-f", "{{.ID}}")[0] == 0:
        return Line("docker", "ok", "the daemon answers")
    if not shutil.which("dockerd"):
        return Line("docker", "weak", "there is no Docker. Without a lab no condition is proven, so this run can only put flaws off and look at older checks")
    if not start:
        return Line("docker", "missing", "the daemon does not run. Start again with --start, or by hand: nohup dockerd > /tmp/dockerd.log 2>&1 &")
    with open("/tmp/dockerd.log", "ab") as log:  # noqa: S108 - a log for a person who looks
        subprocess.Popen(["dockerd"], stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
    for _ in range(45):
        time.sleep(1)
        if run("docker", "info", "-f", "{{.ID}}")[0] == 0:
            return Line("docker", "ok", "started by hand, its log is /tmp/dockerd.log")
    return Line("docker", "weak", "dockerd was started and does not answer after 45 seconds. Read /tmp/dockerd.log")


def disk(start: bool, name_prefix: str, image_prefix: str) -> Line:
    if start:
        space.tidy(name_prefix)
        space.remove(image_prefix)
    free = space.free()
    if free < space.MIN_FREE:
        return Line("disk", "missing", f"{free:.1f} GB are free, and the lab needs {space.MIN_FREE}. Try: python -m provaforge.forge clean --cache")
    if free < GOOD_DISK:
        return Line("disk", "weak", f"{free:.1f} GB are free. Work on one flaw at a time in the lab")
    return Line("disk", "ok", f"{free:.1f} GB are free")


def computer() -> Line:
    memory = next((int(line.split()[1]) / 1048576 for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemAvailable")), 0.0)
    load, count = os.getloadavg()[0], os.cpu_count() or 1
    text = f"{count} processors, load {load:.1f}, {memory:.1f} GB of memory free"
    return Line("computer", "ok" if memory >= 3 and load < 2 * count else "weak", text)


def tree() -> Line:
    try:
        trees.fetch()
    except (PipelineError, subprocess.TimeoutExpired):
        return Line("tree", "missing", "origin cannot be reached, so nothing of this run could be kept")
    dirty = run("git", "status", "--porcelain")[1]
    behind, branch = run("git", "rev-list", "--count", "HEAD..origin/main")[1], run("git", "branch", "--show-current")[1] or "no branch"
    if dirty:
        return Line("tree", "missing", f"there are changes that nobody has saved: {len(dirty.splitlines())} files. A run begins with a clean clone")
    if behind != "0":
        return Line("tree", "missing", f"{branch} lacks {behind} commits of origin/main. Merge it first")
    return Line("tree", "ok", f"{branch}, with everything of origin/main")


def built(start: bool) -> Line:
    """The scanner of the clone is the one of the clean tree."""
    binary = ROOT / "bin" / "provaset"
    start = start and not trees.take_scanner()
    code, text = (0, "") if binary.is_file() and not start else run("make", "build", timeout=900)
    if code or not binary.is_file():
        return Line("scanner", "missing", f"make build failed: {text[-200:]}" if text else "bin/provaset is not there. Start again with --start, or: make build")
    return Line("scanner", "ok", run(str(binary), "version")[1].splitlines()[0][:100])


def gate(start: bool) -> Line:
    """The clean tree from which the run is judged."""
    try:
        where = trees.clean(build=start, renew=start)
        if start:
            trees.begin(date.today())
    except PipelineError as exc:
        return Line("clean tree", "missing", str(exc)[:300])
    return Line("clean tree", "ok", f"{where.relative_to(trees.CLONE)} is main, with a scanner of its own")


def tools() -> Line:
    absent = [name for name in ("git", "go", "python3", "gh") if not shutil.which(name)]
    if absent:
        return Line("tools", "missing", f"not installed: {', '.join(absent)}")
    return Line("tools", "ok", "git, go, python3 and gh are there")


def images(get: Callable[[str, dict[str, str]], tuple[bytes, str]] | None = None, *, again: bool = True, pause: float = 20) -> Line:
    """One small image, as far as a computer gets it: login, list, and a layer, which comes from another host than the front door."""
    at = "auth.docker.io"

    def fetch(url: str, more: dict[str, str]) -> tuple[bytes, str]:
        request = urllib.request.Request(url, headers={"User-Agent": AGENT, **{k: v for k, v in more.items() if k != "Authorization"}})
        request.add_unredirected_header("Authorization", more.get("Authorization", "")) if "Authorization" in more else None
        with urllib.request.urlopen(request, timeout=30) as reply:  # noqa: S310 - the addresses stand above, and Docker Hub names the last one
            return reply.read(1 << 20), reply.geturl()

    get = get or fetch
    try:
        token = json.loads(get("https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/hello-world:pull", {})[0])["token"]
        say, at = {"Authorization": f"Bearer {token}", "Accept": IMAGE}, "registry-1.docker.io"
        found = json.loads(get(f"{HUB}/manifests/latest", say)[0])
        if "manifests" in found:
            found = json.loads(get(f"{HUB}/manifests/{found['manifests'][0]['digest']}", say)[0])
        at = "a host that Docker Hub names for the layers"
        raw, came = get(f"{HUB}/blobs/{found['layers'][0]['digest']}", say)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        named = f" ({exc.url.split('/')[2]})" if isinstance(exc, urllib.error.HTTPError) and exc.url else ""
        if isinstance(exc, TimeoutError) or SLOW.search(str(exc)) or getattr(exc, "code", 0) == 429 or getattr(exc, "code", 0) >= 500:
            if again:
                time.sleep(pause)
                return images(get, again=False)
            return Line("images", "missing", f"no image can be loaded now: {at}{named} says {str(exc)[:160]}. That is Docker Hub, and no setting. Start this step again in half an hour")
        return Line("images", "missing", f"no image can be loaded: {at}{named} says {str(exc)[:160]}. In the settings of the cloud environment the box for package managers has to be ticked, because Docker Hub changes the host of its layers")
    return Line("images", "ok" if raw else "missing", f"a layer came from {came.split('/')[2]}")


SLOW = re.compile(r"timed out|status (?:429|5[0-9][0-9])")  # the site is busy. What the settings do not allow is refused at once, by the proxy


def network(ask: Callable[[str], str] = answers) -> Line:
    """A host that the settings refuse is refused tomorrow as well, and the run cannot work. One that is slow costs the flaws whose pages it has, and not the day."""
    first = {url: text for url in HOSTS if (text := ask(url))}
    first |= {url: ask(url) for url, text in first.items() if SLOW.search(text)}  # once more
    shut, slow = [[f"{url.split('/')[2]}: {HOSTS[url]} ({text})" for url, text in first.items() if text and bool(SLOW.search(text)) is late] for late in (False, True)]
    if shut:
        return Line("network", "missing", f"no answer from {'; '.join([*shut, *slow])}. The settings of the cloud environment have to allow these hosts")
    if slow:
        return Line("network", "weak", f"too slow today: {'; '.join(slow)}. That is the site, and no setting. A flaw whose page does not answer is put off")
    return Line("network", "ok", f"all {len(HOSTS)} hosts answer")


STRANGER = "One from a fork is of a stranger: do not fetch it, do not open it, run nothing of it, and do not merge it. Name it in the digest"


def github(hub: GitHub | None = None, lane: str = "") -> list[Line]:
    """Whether the run can publish today: GitHub answers, every check can come, and a rule holds main."""
    try:
        hub = hub or GitHub(trees.name_of_origin())
        pulls, strange = hub.open_pulls()
    except (Unanswered, PipelineError) as exc:
        refused = getattr(exc, "status", 0) in (401, 403, 404)
        return [Line("github", "missing" if refused else "weak", f"{exc}. " + ("Nothing of this run could be merged. The session needs this repository among its sources, with the right to write" if refused else "Build, and try to publish at the end. What is pushed is not lost"))]
    told = lambda some: ", ".join(f"#{p['number']} ({p['head']['ref']})" for p in some)  # noqa: E731
    mine, others = [p for p in pulls if trees.lane_of(p["head"]["ref"]) == lane], [p for p in pulls if trees.lane_of(p["head"]["ref"]) != lane]
    out = [Line("github", "ok", f"its REST way answers. Open requests of runs: {told(mine) or 'none'}" + (f". Of another lane, leave them: {told(others)}" if others else ""))]
    if strange:
        out.append(Line("strangers", "weak", f"not of a run: {', '.join('#' + str(p['number']) for p in strange)}. {STRANGER}"))
    comes, text = hub.starts()
    if comes:
        out.append(Line("check of main", "ok", f"GitHub starts it: {text}"))
    else:
        first = "not known whether GitHub starts" if comes is None else "GitHub does not start"
        out.append(Line("check of main", "weak", f"{first} \"{FROM_MAIN}\": {text}. Go on as always. If it does not come to the request of this run, publish merges nothing, and the digest begins with what the owner does"))
    try:
        lacks = hub.rule_problems()
    except Unanswered as exc:
        return [*out, Line("rule of main", "weak", f"nobody knows whether main is held: {exc}")]
    return [*out, Line("rule of main", "weak" if lacks else "ok", f"{'; '.join(lacks)}. Go on as always: build, push and open the pull request. Only the merge is left to a person, because publish merges nothing without the rule. The owner makes it once (docs/RUNBOOK.md section 7.3): name it in the digest" if lacks else "a pull request and every named check, for everybody")]


def earlier(today: date | None = None, lane: str = "") -> Line:
    """What earlier runs pushed and did not bring into main, whether they opened a pull request or were cut off before it. A run finishes what its own
    lane has left. The branch of another lane can be at work at this moment, and a push of somebody else into it stops that one."""
    today = today or date.today()
    here = trees.left()
    mine = [one for one in here if one.branch != trees.branch() and one.lane == lane]
    told = lambda some: ", ".join(f"{one.branch} ({len(one.lines)} lines, {sum(line['state'] in ('built', 'tested') for line in one.lines)} made)" for one in some)  # noqa: E731
    fresh, old = [one for one in mine if not one.waits_for_a_person(today)], [one for one in mine if one.waits_for_a_person(today)]
    text = []
    if fresh:
        text.append(f"not in main yet: {told(fresh)}. Finish the oldest first: git switch -C {fresh[0].branch} origin/{fresh[0].branch}, then publish")
    if old:
        text.append(f"older than a week, so a person decides: {told(old)}. Name them in the digest and leave them")
    if others := [one for one in here if one.lane != lane]:
        text.append(f"of another lane, which goes on with it: {told(others)}. Leave it. What it has settled counts for your list")
    return Line("earlier runs", "weak" if mine else "ok", ". ".join(text if mine else ["everything of them is in main", *text]))


def written() -> Line:
    try:
        wrong = ledger.against_checks(ROOT / "content")
        count = len(ledger.read(ROOT / "content" / "ledger.jsonl"))
    except ledger.LedgerError as exc:
        wrong, count = [str(exc)], 0
    return Line("ledger", "missing", "; ".join(wrong)[:300]) if wrong else Line("ledger", "ok", f"{count} entries, and every check has its own")


def look(start: bool, name_prefix: str, image_prefix: str, lane: str = "") -> list[Line]:
    first = [tools(), tree(), docker(start)]
    return [*first, disk(start, name_prefix, image_prefix), computer(), gate(start), built(start), network(), images(), *github(lane=lane), earlier(lane=lane), written()]


def verdict(lines: list[Line]) -> tuple[int, str]:
    if any(line.state == "missing" for line in lines):
        return 1, "This session cannot work yet. Repair what is missing. If you cannot, write the digest with the reason and stop"
    if any(line.what == "docker" and line.state == "weak" for line in lines):
        return 2, "There is no lab. Build nothing today and write no line about a flaw, because nobody has looked at one. Bring in what earlier runs left, and write the digest"
    return 0, "This session can work"
