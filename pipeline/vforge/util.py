"""Small helpers shared by every stage: JSON files, hashes, time, text."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")


class PipelineError(Exception):
    """A stage could not do its work. The message is shown to the operator."""


def is_cve_id(value: str) -> bool:
    return bool(CVE_ID_RE.match(value))


def require_cve_id(value: str) -> str:
    """Return value when it is a CVE id. It is used as a directory and file name."""
    if not is_cve_id(value):
        raise PipelineError(f"{value!r} is not a CVE id of the form CVE-YYYY-NNNN")
    return value


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def rfc3339(moment: datetime) -> str:
    """Format a time as RFC 3339 in UTC with whole seconds, for example 2026-12-24T00:00:00Z."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_rfc3339(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_ws(text: str) -> str:
    """Collapse every run of whitespace to one space and strip the ends."""
    return " ".join(text.split())


def canonical_json(value: Any) -> bytes:
    """Stable JSON bytes for hashing: sorted keys, no extra spaces, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pretty_json(value: Any) -> bytes:
    """JSON bytes for files people read: two-space indent, key order kept, one trailing newline."""
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def read_json(path: Path) -> Any:
    with open(path, "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def write_bytes_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write data to a temporary file in the same directory and rename it into place."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vforge-", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def write_json(path: Path, value: Any, mode: int = 0o644) -> None:
    write_bytes_atomic(path, pretty_json(value), mode)


def write_text(path: Path, text: str) -> None:
    write_bytes_atomic(path, text.encode("utf-8"))


def warn(message: str) -> None:
    print(f"vforge: warning: {message}", file=sys.stderr)


def loud_warning(message: str) -> None:
    """A warning that must not be missed in a log, for example a skipped validation step."""
    bar = "!" * 72
    print(f"{bar}\nvforge: WARNING: {message}\n{bar}", file=sys.stderr)


def info(message: str) -> None:
    print(f"vforge: {message}", file=sys.stderr)


def truncate(text: str, limit: int) -> str:
    """Cut text to limit characters without splitting a word when that is cheap."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 3]
    space = cut.rfind(" ")
    if space > limit * 0.6:
        cut = cut[:space]
    return cut.rstrip() + "..."
