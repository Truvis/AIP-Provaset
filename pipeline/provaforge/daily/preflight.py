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
from pathlib import Path
from typing import Callable

from .. import ledger
from ..forge.back import space

ROOT = Path(__file__).resolve().parents[3]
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
    "https://registry-1.docker.io/v2/": "the plain images for the lab",
}
AGENT = "provaforge"


def hosts() -> list[str]:
    """Every host that a run may ask: for the settings of a cloud environment, which lets through what stands there."""
    from ..config import DEFAULT_ADVISORY_RULES, FEED_HOSTS
    from ..forge.back.on_demand import HOSTS as BUILDS
    from ..forge.front import manuals
    from ..forge.front.published import HOSTS as LISTS

    pages = re.findall(r"https://([a-z0-9.-]+)/", (Path(manuals.__file__).parent / "manuals.yaml").read_text(encoding="utf-8"))
    lab = ("deb.debian.org", "registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org", "storage.googleapis.com")
    return sorted({*FEED_HOSTS, *(host for host, _ in DEFAULT_ADVISORY_RULES), *BUILDS, *LISTS, *pages, *lab, *(url.split("/")[2] for url in HOSTS)})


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
    if run("git", "fetch", "-q", "origin", "main", timeout=180)[0]:
        return Line("tree", "missing", "origin cannot be reached, so nothing of this run could be kept")
    dirty = run("git", "status", "--porcelain")[1]
    behind, branch = run("git", "rev-list", "--count", "HEAD..origin/main")[1], run("git", "branch", "--show-current")[1] or "no branch"
    if dirty:
        return Line("tree", "missing", f"there are changes that nobody has saved: {len(dirty.splitlines())} files. A run begins with a clean clone")
    if behind != "0":
        return Line("tree", "missing", f"{branch} lacks {behind} commits of origin/main. Merge it first")
    return Line("tree", "ok", f"{branch}, with everything of origin/main")


def built(start: bool) -> Line:
    binary = ROOT / "bin" / "provaset"
    code, text = (0, "") if binary.is_file() and not start else run("make", "build", timeout=900)
    if code or not binary.is_file():
        return Line("scanner", "missing", f"make build failed: {text[-200:]}" if text else "bin/provaset is not there. Start again with --start, or: make build")
    return Line("scanner", "ok", run(str(binary), "version")[1].splitlines()[0][:100])


def tools() -> Line:
    absent = [name for name in ("git", "go", "python3") if not shutil.which(name)]
    weak = [] if shutil.which("gh") else ["gh"]
    if absent:
        return Line("tools", "missing", f"not installed: {', '.join(absent)}")
    return Line("tools", "weak" if weak else "ok", "no gh: open and merge the pull request with the GitHub tools of the session" if weak else "git, go, python3 and gh are there")


def network(ask: Callable[[str], str] = answers) -> Line:
    shut = {url.split("/")[2]: f"{why} ({text})" for url, why in HOSTS.items() if (text := ask(url))}
    if shut:
        return Line("network", "missing", "no answer from " + "; ".join(f"{host}: {text}" for host, text in shut.items()) + ". The settings of the cloud environment have to allow these hosts")
    return Line("network", "ok", f"all {len(HOSTS)} hosts answer")


STRANGER = "One from a fork is of a stranger: do not fetch it, do not open it, run nothing of it, and do not merge it. Name it in the digest"


def earlier() -> Line:
    """Pull requests of runs that nobody merged. Their work goes on before new work begins. Anybody
    can open one from a fork and call its branch like a run, so what counts is where it comes from."""
    code, text = run("gh", "pr", "list", "--state", "open", "--limit", "50", "--json", "number,title,headRefName,isCrossRepository")
    if code:
        return Line("earlier runs", "weak", "the open pull requests cannot be read with gh. Look at them by hand: one of an earlier run comes first, when its branch is in this repository. " + STRANGER)
    named = [p for p in json.loads(text or "[]") if str(p.get("headRefName", "")).startswith(("daily/", "weekly/"))]
    mine, strange = [p for p in named if p.get("isCrossRepository") is False], [p for p in named if p.get("isCrossRepository") is not False]
    words = []
    if mine:
        words.append("not merged yet: " + ", ".join(f"#{p['number']} ({p['headRefName']})" for p in mine) + ". Finish it first, from its branch on origin")
    if strange:
        words.append("not of a run: " + ", ".join(f"#{p['number']}" for p in strange) + ". " + STRANGER)
    return Line("earlier runs", "weak", ". ".join(words)) if words else Line("earlier runs", "ok", "none is open")


def written() -> Line:
    try:
        wrong = ledger.against_checks(ROOT / "content")
        count = len(ledger.read(ROOT / "content" / "ledger.jsonl"))
    except ledger.LedgerError as exc:
        wrong, count = [str(exc)], 0
    return Line("ledger", "missing", "; ".join(wrong)[:300]) if wrong else Line("ledger", "ok", f"{count} entries, and every check has its own")


def look(start: bool, name_prefix: str, image_prefix: str) -> list[Line]:
    first = [tools(), tree(), docker(start)]
    return [*first, disk(start, name_prefix, image_prefix), computer(), built(start), network(), earlier(), written()]


def verdict(lines: list[Line]) -> tuple[int, str]:
    if any(line.state == "missing" for line in lines):
        return 1, "This session cannot work yet. Repair what is missing. If you cannot, write the digest with the reason and stop"
    if any(line.what == "docker" and line.state == "weak" for line in lines):
        return 2, "There is no lab. Build nothing today: put flaws off with the reason, and write the digest"
    return 0, "This session can work"
