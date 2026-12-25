"""Layout of a work directory.

    <work>/candidates.json              output of discover
    <work>/state.json                   discover's memory of the last delta log run it saw
    <work>/cache/http/                  fetched bodies, keyed by a hash of the URL
    <work>/<CVE id>/evidence/           bundle.json and one data or text file per item
    <work>/<CVE id>/rows.json           output of rows
    <work>/<CVE id>/extract/            run-a.json, run-b.json, agreement.json, extraction.json, status.json
    <work>/<CVE id>/detection/          <CVE id>.json and assemble.json
    <work>/<CVE id>/publish.json        output of publish
    <work>/run.json                     summary of the last "provaforge run"

Every stage reads the files of the stage before it and writes only its own,
so a stage can be re-run alone.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .util import require_cve_id


@dataclass(frozen=True)
class WorkDir:
    root: Path

    @property
    def candidates(self) -> Path:
        return self.root / "candidates.json"

    @property
    def state(self) -> Path:
        return self.root / "state.json"

    @property
    def http_cache(self) -> Path:
        return self.root / "cache" / "http"

    @property
    def run_summary(self) -> Path:
        return self.root / "run.json"

    def cve(self, cve_id: str) -> "CveDir":
        return CveDir(self.root / require_cve_id(cve_id), cve_id)


@dataclass(frozen=True)
class CveDir:
    root: Path
    cve_id: str

    @property
    def evidence(self) -> Path:
        return self.root / "evidence"

    @property
    def bundle(self) -> Path:
        return self.evidence / "bundle.json"

    @property
    def rows(self) -> Path:
        return self.root / "rows.json"

    @property
    def extract(self) -> Path:
        return self.root / "extract"

    @property
    def extraction(self) -> Path:
        return self.extract / "extraction.json"

    @property
    def extract_status(self) -> Path:
        return self.extract / "status.json"

    @property
    def agreement(self) -> Path:
        return self.extract / "agreement.json"

    def run_file(self, label: str) -> Path:
        return self.extract / f"run-{label}.json"

    @property
    def detection_dir(self) -> Path:
        return self.root / "detection"

    @property
    def detection(self) -> Path:
        return self.detection_dir / f"{self.cve_id}.json"

    @property
    def assemble_report(self) -> Path:
        return self.detection_dir / "assemble.json"

    @property
    def publish_report(self) -> Path:
        return self.root / "publish.json"
