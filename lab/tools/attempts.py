#!/usr/bin/env python3
"""Attempts to break the web and proxy detections (docs/research/coverage.md, D5).

attempts.yaml has one entry per attempt: the fixture image to start from, the
commands that make the state, the commands that prove it with the software's
own tool, and what is true on that machine. This script starts a container
without a network for each, makes and proves the state, scans it as root, as an
account without root and offline, and prints the verdicts next to the truth.
The results of 25 December 2026 are in content/dossiers/<ID>/break.md.

    make build content-release-dev
    lab/e2e.py --dry-run --modes docker --fixtures nginx-both-packaged-default
    lab/tools/attempts.py S05 R01        # by id or the start of one
    lab/tools/attempts.py --list

The images come from lab/e2e.py, which builds them. --image-prefix is the same
option as there. --inside runs the scanner in the container and is much faster.
A machine that is exposed and that a view calls safe is marked WRONG: such an
attempt belongs into lab/fixtures. Other answers are for a person to read. Exit
status: 0 all ran, 1 a state could not be made, a marker string is in a report
or an answer is WRONG, 2 usage.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parent.parent
ROOT = LAB.parent
MARKER = "lab-marker"


def run(argv, stdin=None, env=None):
    return subprocess.run([str(a) for a in argv], input=stdin, capture_output=True, text=True, errors="replace", env=env)


def expand(text: str) -> str:
    """%{c*3900} stands for 3900 times the letter c."""
    return re.sub(r"%\{(.)\*(\d+)\}", lambda m: m.group(1) * int(m.group(2)), text)


def scan(args, target: str, cves: list[str], env: dict, inside: list[str] | None = None) -> dict:
    """The verdicts for one view. inside is the docker command line that runs the
    scanner in the container, with the binary and the content mounted there."""
    detections = [ROOT / "content" / "detections" / f"{c}.json" for c in cves]
    if inside:
        facts = run([*inside, "/lab-scan/provaset", "facts", "--target", "local:", "--for", *(f"/lab-scan/content/detections/{c}.json" for c in cves)])
    else:
        facts = run([args.binary, "facts", "--target", target, "--for", *detections], env=env)
    verdicts = {}
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=args.tmp) as f:
        f.write(facts.stdout)
        f.flush()
        for cve, det in zip(cves, detections):
            result = run([args.binary, "eval", "--detection", det, "--facts", f.name])
            try:
                verdicts[cve] = json.loads(result.stdout)["verdict"]
            except (ValueError, KeyError):
                verdicts[cve] = "error: " + (result.stderr or facts.stderr).strip()[:200]
    if inside:
        report = run([*inside, "/lab-scan/provaset", "scan", "--target", "local:", "--content", "/lab-scan/content"])
    else:
        report = run([args.binary, "scan", "--target", target, "--content", args.content], env=env)
    return {"verdicts": verdicts, "marker": MARKER in report.stdout + report.stderr}


def attempt(args, entry: dict) -> tuple[str, bool]:
    name = f"{args.name_prefix}-attempt-{entry['id'].lower()}"
    image = f"{args.image_prefix}/{entry['from']}:lab"
    lines = [f"== {entry['id']}  {entry['what']}", f"   truth: {entry['truth']}"]
    run(["docker", "rm", "-f", name])
    mounts = ["-v", f"{Path(args.binary).resolve()}:/lab-scan/provaset:ro", "-v", f"{Path(args.content).resolve()}:/lab-scan/content:ro"] if args.inside else []
    started = run(["docker", "run", "-d", "--name", name, "--network", "none", *mounts, *entry.get("docker", []), "--entrypoint", "sleep", image, "infinity"])
    if started.returncode:
        return "\n".join([*lines, "   " + started.stderr.strip()]), False
    ok = True
    root = Path(tempfile.mkdtemp(dir=args.tmp))
    try:
        made = run(["docker", "exec", "-i", name, "sh", "-e"], stdin="umask 022\n" + expand(entry["make"]))
        if made.returncode:
            ok = False
            lines.append("   state not made: " + (made.stdout + made.stderr).strip()[-300:])
        run(["docker", "exec", name, "sleep", "1"])
        proof = run(["docker", "exec", "-i", name, "sh"], stdin=entry["prove"])
        lines += ["   | " + line[:200] for line in (proof.stdout + proof.stderr).strip().splitlines()]
        views = {"root": dict(os.environ), "account": dict(os.environ, PATH=f"{args.shim}:{os.environ['PATH']}")}
        inside = {"root": ["docker", "exec", name], "account": ["docker", "exec", "--user", "65534:65534", name]} if args.inside else {}
        results = {view: scan(args, f"docker:{name}", entry["cves"], env, inside.get(view)) for view, env in views.items()}
        export = subprocess.Popen(["docker", "export", name], stdout=subprocess.PIPE)
        subprocess.run([sys.executable, LAB / "e2e.py", "--unpack", root], stdin=export.stdout, stdout=subprocess.DEVNULL, check=True)
        export.wait()
        results["offline"] = scan(args, f"rootfs:{root}", entry["cves"], dict(os.environ))
        for view, result in results.items():
            lines.append(f"   {view:8}" + "  ".join(f"{c}: {v}" for c, v in result["verdicts"].items()))
            hidden = [c for c, v in result["verdicts"].items() if c in entry.get("about", entry["cves"]) and v in ("affected_not_exposed", "not_affected", "not_applicable")]
            if hidden and str(entry["truth"]).startswith("exposed"):
                ok = False
                lines.append(f"   {view}: WRONG, the machine is exposed: {', '.join(hidden)}")
            if result["marker"]:
                ok = False
                lines.append(f"   {view}: the report has a marker string")
    finally:
        run(["docker", "rm", "-f", name])
        shutil.rmtree(root, ignore_errors=True)
    return "\n".join(lines), ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("ids", nargs="*", help="ids, or the start of ids (default: all)")
    parser.add_argument("--list", action="store_true", help="print the attempts and stop")
    parser.add_argument("--file", type=Path, default=Path(__file__).with_name("attempts.yaml"))
    parser.add_argument("--binary", default=str(ROOT / "bin" / "provaset"))
    parser.add_argument("--content", default=str(ROOT / "dist" / "content"))
    parser.add_argument("--image-prefix", default="provaset-lab")
    parser.add_argument("--name-prefix", default="provaset-lab")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--inside", action="store_true", help="run the static binary in the container, as lab/e2e.py does with this option")
    args = parser.parse_args()
    entries = [e for e in yaml.safe_load(args.file.read_text())["attempts"] if not args.ids or e["id"].startswith(tuple(args.ids))]
    if not entries:
        print("no such attempt", file=sys.stderr)
        return 2
    if args.list:
        for e in entries:
            print(f"{e['id']:6}{e['what']}")
        return 0
    with tempfile.TemporaryDirectory(prefix="provaset-attempts-") as tmp:
        args.tmp = tmp
        # As in e2e.py: a "docker" that runs commands as an account without root.
        args.shim = Path(tmp) / "bin"
        args.shim.mkdir()
        docker = shutil.which("docker")
        shim = args.shim / "docker"
        shim.write_text(f'#!/bin/sh\nif [ "$1" = exec ]; then shift; exec {docker} exec --user 65534:65534 "$@"; fi\nexec {docker} "$@"\n')
        shim.chmod(0o755)
        failed = 0
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for text, ok in pool.map(lambda e: attempt(args, e), entries):
                print(text, flush=True)
                failed += not ok
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
