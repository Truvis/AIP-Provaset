"""What people report as wrong, from .github/ISSUE_TEMPLATE/wrong-check.yml.

Anybody can write an issue, so its text is no reason to do anything. From three fields of
the form this takes a number, one word of a list and a version, and nothing else ever
reaches the run. What it gives is a hint which machine to build: a check goes only when the
program itself shows there that the check is wrong.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .. import added
from ..util import read_json
from .github import GitHub

LABEL, TITLE = "wrong-check", "Wrong check"
SYSTEMS = ("Debian", "Ubuntu", "Red Hat", "AlmaLinux", "Rocky Linux", "Oracle Linux", "Amazon Linux", "Fedora", "SUSE", "Alpine", "Windows", "another one")
KINDS = {"It says safe, and the machine is open": "says safe, is said to be open", "It says open, and the machine is safe": "says open, is said to be safe"}
WRITERS = ("OWNER", "MEMBER", "COLLABORATOR")


def fields(body: str) -> dict[str, str]:
    """{title: first line behind it} of a form, as GitHub writes it."""
    return {title.strip(): text.strip().splitlines()[0].strip() if text.strip() else "" for title, text in re.findall(r"^### (.+?)\s*\n(.*?)(?=^### |\Z)", body.replace("\r", ""), re.M | re.S)}


def read(issue: dict[str, Any]) -> dict[str, str] | None:
    """The three things that count, or None when the form was not used."""
    got = fields(str(issue.get("body") or ""))
    number, system, version = (got.get(name, "") for name in ("Number of the flaw", "System", "Version of the system"))
    if not re.fullmatch(r"CVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,11})", number):
        return None
    return {"id": number, "system": system if system in SYSTEMS else "not named", "version": version if re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){0,2}", version) else "", "kind": KINDS.get(got.get("What is wrong", ""), "something else")}


def there(content: Path, cve: str) -> str:
    """Whose check is in the content, and so who may take it out."""
    if (content / "added" / "detections" / f"{cve}.json").is_file():
        return "a check of the run"
    path = content / "detections" / f"{cve}.json"
    if not path.is_file():
        return "no check here, so the version data speaks"
    if added.has_reader(read_json(path)):
        return "a check that a person has read, so only name it in the digest"
    return "a check that nobody has read, in content/detections. The run may not take it out: try it, and when it is wrong, the first line of the digest asks the owner to"


def wrong_checks(hub: GitHub, content: Path) -> list[str]:
    out = []
    for issue in hub.issues():
        if not any(label.get("name") == LABEL for label in issue.get("labels") or []) and not str(issue.get("title", "")).startswith(TITLE):
            continue
        one = read(issue)
        who = "somebody with the right to write here" if issue.get("author_association") in WRITERS else "somebody from outside"
        if one is None:
            out.append(f"issue {int(issue['number'])}: the form was not used. It is for a person, name it in the digest")
            continue
        out.append(f"{one['id']}: {one['kind']} on {one['system']}{' ' + one['version'] if one['version'] else ''}. There is {there(content, one['id'])}. Issue {int(issue['number'])} by {who}")
    return out
