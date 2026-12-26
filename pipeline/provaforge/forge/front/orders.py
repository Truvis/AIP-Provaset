"""Work orders: what the scanner would have to read, and how many flaws each would open (F13). Counted, never estimated."""

from __future__ import annotations

from typing import Any

from .. import contracts, library
from . import compare, fill

# A file speaks for one instance. These facts would let the same check say "not exposed" as well.
BY_FORMAT = {"docker": "wo-dockerd-instances", "tomcat-server": "wo-tomcat-instances", "tomcat-web": "wo-tomcat-instances"}


def _entry(order: str) -> dict[str, Any]:
    """The text of an order: from gaps.yaml, or the general one."""
    for known in fill.gaps()["orders"]:
        if known["id"] == order:
            return {key: known[key] for key in ("kind", "title", "wanted", "unknown_when", "truth", "still_blocked_by")}
    if order.startswith("wo-shape-role-"):
        role = order.removeprefix("wo-shape-role-").replace("-", " ")
        return {"kind": "shape", "title": compare._line(f"The role: {role}"), "wanted": f"An entry under roles in shapes/server-role.yaml that says in settings what the role \"{role}\" is.",
                "unknown_when": ["The role can be given by a setting that the entry does not name."], "truth": "The test command of the program on a server with this role.", "still_blocked_by": []}
    name = order.removeprefix("wo-config-of-")
    general = fill.gaps()["any"]
    return {"kind": general["kind"], "title": compare._line(general["title"].format(name=name)), "wanted": general["wanted"].format(name=name),
            "unknown_when": list(general["unknown_when"]), "truth": general["truth"].format(name=name), "still_blocked_by": list(general["still_blocked_by"])}


def asked_by(form: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(order, who asks) for one form."""
    out = []
    for slot in form["open"]:
        if slot["work_order"]:
            out.append((slot["work_order"], {"cve": form["cve"], "claims": [], "slot": slot["slot"], "gives": "a_check"}))
    file = contracts.slot_values(form).get("file")
    if file and form["shape"]["id"] != library.FALLBACK and file["format"] in BY_FORMAT:
        out.append((BY_FORMAT[file["format"]], {"cve": form["cve"], "claims": [], "slot": "file", "gives": "not_exposed"}))
    return out


def orders(forms: list[dict[str, Any]], *, made_at: str, exploited: set[str] | None = None, status: dict[str, str] | None = None) -> dict[str, Any]:
    """workorders.json over all forms, the order that opens the most first."""
    asked: dict[str, list[dict[str, Any]]] = {}
    for form in forms:
        for order, who in asked_by(form):
            if who not in asked.setdefault(order, []):
                asked[order].append(who)
    out = []
    for order, who in asked.items():
        flaws = {gives: {w["cve"] for w in who if w["gives"] == gives} for gives in ("a_check", "not_exposed")}
        out.append({"id": order, **_entry(order), "asked_by": sorted(who, key=lambda w: (w["cve"], w["slot"] or "")),
                    "opens": {"checks": len(flaws["a_check"]), "not_exposed": len(flaws["not_exposed"]),
                              "known_exploited": len((flaws["a_check"] | flaws["not_exposed"]) & (exploited or set()))},
                    "status": (status or {}).get(order, "open")})
    out.sort(key=lambda o: (-o["opens"]["checks"], -o["opens"]["known_exploited"], -o["opens"]["not_exposed"], o["id"]))
    keys = ("id", "kind", "title", "wanted", "unknown_when", "truth", "asked_by", "opens", "still_blocked_by", "status")
    return contracts.require("workorders", {"schema_version": "1.0", "made_at": made_at, "orders": [{k: o[k] for k in keys} for o in out]})
