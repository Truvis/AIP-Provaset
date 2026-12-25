"""Base score of a CVSS 3.0 or 3.1 vector, after the specification of FIRST (sections 7.1 and 7.4)."""

from __future__ import annotations

import re

_VECTOR_RE = re.compile(r"CVSS:3\.([01])/((?:[A-Za-z]{1,3}:[A-Za-z]/?)+)", re.ASCII)
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
_VALUES = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": _IMPACT,
    "I": _IMPACT,
    "A": _IMPACT,
}
_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _round_up(value: float) -> float:
    """The smallest number with one decimal that is not below value, free of floating point noise."""
    scaled = round(value * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (scaled // 10_000 + 1) / 10


def base_score(vector: str) -> float | None:
    """None when the text is no complete CVSS 3 vector."""
    match = _VECTOR_RE.fullmatch(vector)
    if match is None:
        return None
    metrics = dict(part.split(":") for part in match.group(2).rstrip("/").split("/"))
    try:
        value = {name: table[metrics[name]] for name, table in _VALUES.items()}
        scope = metrics["S"]
        privileges = _PRIVILEGES[scope][metrics["PR"]]
    except KeyError:
        return None
    lost = 1 - (1 - value["C"]) * (1 - value["I"]) * (1 - value["A"])
    impact = 6.42 * lost if scope == "U" else 7.52 * (lost - 0.029) - 3.25 * (lost - 0.02) ** 15
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * value["AV"] * value["AC"] * privileges * value["UI"]
    return _round_up(min(total if scope == "U" else 1.08 * total, 10.0))
