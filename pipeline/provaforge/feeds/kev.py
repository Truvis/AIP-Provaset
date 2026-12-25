"""CISA Known Exploited Vulnerabilities catalogue (JSON feed)."""

from __future__ import annotations

from typing import Any


def entries(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for v in document.get("vulnerabilities") or [] if isinstance(v, dict) and isinstance(v.get("cveID"), str)]


def find(document: dict[str, Any], cve_id: str) -> dict[str, Any] | None:
    for entry in entries(document):
        if entry["cveID"] == cve_id:
            return entry
    return None


def terms(entry: dict[str, Any]) -> list[str]:
    """Vendor and product of a catalogue entry, lower case, for scope matching."""
    return [str(entry.get(key, "")).strip().lower() for key in ("vendorProject", "product") if entry.get(key)]


def trim(document: dict[str, Any], keep: int, cve_ids: list[str]) -> dict[str, Any]:
    """A catalogue reduced to its first entries plus any entry for the given CVEs."""
    all_entries = entries(document)
    kept = all_entries[:keep] + [e for e in all_entries[keep:] if e["cveID"] in cve_ids]
    out = {key: value for key, value in document.items() if key != "vulnerabilities"}
    out["count"] = len(kept)
    out["vulnerabilities"] = kept
    return out
