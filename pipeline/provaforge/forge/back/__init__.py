"""The back half (docs/DETECTION_ENGINE.md section 8): from a form and rows to states, a check, proof, attacks and a score.

    path = back.run(work, "CVE-2025-62168", scanner, lab)      # lab can be None

It reads rows.json, forge/claims.json and forge/form.json below <work>/<CVE>
and writes forge/states.json, detection/, proof.json, attacks.json, score.json
and review.md. It never changes a form and never sees the text of a web page.
"""

from __future__ import annotations

from .engine import run, run_documents

__all__ = ["run", "run_documents"]
