"""content/intel/tti-review.yaml: what people decided about links (docs/INTEL.md section 1).

confirmed   makes a link that the rule left waiting. It holds for the statement that the
            person read. When the report says something else, the link waits again.
refused     keeps a link away, also one that the rule would make.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .. import schemas
from ..taxonomy import read_yaml
from ..util import PipelineError

REVIEW_FILE = "tti-review.yaml"
REVIEW_REF = schemas.INTEL_REF + "#/$defs/review_file"

Key = tuple[str, str]  # report, CVE


@dataclass(frozen=True)
class Review:
    confirmed: dict[Key, dict[str, Any]] = field(default_factory=dict)
    refused: dict[Key, dict[str, Any]] = field(default_factory=dict)


def load(directory: Path, now: datetime) -> Review:
    """The decisions in a content/intel directory. A missing file is an error: it would undo every one of them."""
    path = Path(directory) / REVIEW_FILE
    document = read_yaml(path, REVIEW_REF)
    out = Review()
    for name, day in (("confirmed", "confirmed_on"), ("refused", "refused_on")):
        listed: dict[Key, dict[str, Any]] = getattr(out, name)
        for entry in document[name]:
            key = (entry["report"], entry["cve"])
            if key in out.confirmed or key in out.refused:
                raise PipelineError(f"{path}: {key[0]} and {key[1]} stand twice")
            try:
                ahead = date.fromisoformat(entry[day]) > now.date()
            except ValueError:
                raise PipelineError(f"{path}: {key[0]}, {key[1]}: {entry[day]} is no day") from None
            if ahead:
                raise PipelineError(f"{path}: {key[0]}, {key[1]}: {entry[day]} is in the future")
            listed[key] = entry
    return out
