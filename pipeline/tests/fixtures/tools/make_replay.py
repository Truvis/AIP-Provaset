#!/usr/bin/env python3
"""Rebuild tests/fixtures/replay/ from tests/fixtures/authored/.

The replay backend looks a response up by the hash of the request. That hash
covers the prompt, the output schema and the evidence, so the replay files
have to be rebuilt whenever one of them changes:

    python tests/fixtures/tools/make_replay.py

For each fixture CVE the tool runs the research stage against the captured
evidence, builds the production request for run a and run b, and stores the
authored output for that run under the request key, using the record backend
around a backend that returns the authored file. No model is called.

Every authored output is validated first with the same checks the extract
stage applies. The tool stops when one fails, because that means the prompt
or the evidence moved away from what the output was written against, and the
output has to be written again, by performing the task the prompt describes.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent
sys.path.insert(0, str(FIXTURES.parent.parent))
sys.path.insert(0, str(FIXTURES.parent))

from conftest import CVES, FixtureFetcher  # noqa: E402

from provaforge.catalogue import load_catalogue  # noqa: E402
from provaforge.config import DEFAULT_EFFORT, DEFAULT_MAX_TOKENS, DEFAULT_MODEL, HostPolicy  # noqa: E402
from provaforge.extract import RUN_LABELS, validate_draft  # noqa: E402
from provaforge.model import STATUS_OK, ModelRequest, ModelResult  # noqa: E402
from provaforge.model.replay import RecordBackend  # noqa: E402
from provaforge.prompt import build_request  # noqa: E402
from provaforge.research import load_evidence, research  # noqa: E402
from provaforge.scope import load_scope  # noqa: E402

AUTHORED_MODEL = "authored-fixture (written by the build agent, not an API response)"


class AuthoredBackend:
    """Returns the hand-authored output for a CVE and sample. Used only to build fixtures."""

    name = "authored"

    def __init__(self, directory: Path) -> None:
        self._directory = directory

    def complete(self, request: ModelRequest) -> ModelResult:
        path = self._directory / f"{request.label}.{RUN_LABELS[request.sample]}.json"
        output = json.loads(path.read_text(encoding="utf-8"))
        return ModelResult(status=STATUS_OK, output=output, model=AUTHORED_MODEL, backend=self.name, stop_reason="end_turn")


def main() -> int:
    scope = load_scope(FIXTURES / "scope.yaml")
    catalogue = load_catalogue()
    replay_dir = FIXTURES / "replay"
    replay_dir.mkdir(exist_ok=True)
    for stale in replay_dir.glob("*.json"):
        stale.unlink()
    backend = RecordBackend(AuthoredBackend(FIXTURES / "authored"), replay_dir)
    work = Path(tempfile.mkdtemp(prefix="provaforge-replay-"))
    failed = False
    for cve_id in CVES:
        research(work, cve_id, fetcher=FixtureFetcher(HostPolicy(extra_advisory_hosts=scope.advisory_hosts)), scope=scope)
        documents = load_evidence(work, cve_id).documents()
        for sample, label in enumerate(RUN_LABELS):
            request = build_request(
                cve_id, documents, catalogue, model=DEFAULT_MODEL, effort=DEFAULT_EFFORT,
                max_tokens=DEFAULT_MAX_TOKENS, sample=sample,
            )
            result = backend.complete(request)
            _clean, problems = validate_draft(result.output, documents, catalogue)
            status = "ok" if not problems else "INVALID"
            print(f"{cve_id} run {label}: {request.key()[:16]} {status}")
            for problem in problems:
                failed = True
                print(f"    {problem}")
    return 1 if failed else 0


if __name__ == "__main__":
    import os

    os.environ.setdefault("PROVAFORGE_SCHEMA_DIR", str(FIXTURES.parents[2] / "schema"))
    raise SystemExit(main())
