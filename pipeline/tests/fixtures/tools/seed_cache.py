#!/usr/bin/env python3
"""Fill the HTTP cache of a work directory with the captured test evidence.

    python tests/fixtures/tools/seed_cache.py <work directory>

After that, "provaforge run --offline --backend replay" runs on the captured
feeds and pages, for which recorded model outputs exist. No network and no
API key are needed. pipeline/README.md shows the whole command.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from conftest import seed_http_cache  # noqa: E402

from provaforge.workdir import WorkDir  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
        return 2
    cache = WorkDir(Path(argv[1])).http_cache
    print(f"{seed_http_cache(cache)} captured responses written to {cache}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
