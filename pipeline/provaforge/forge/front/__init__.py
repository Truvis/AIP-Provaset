"""The front half of the detection engine: from the pages of a flaw to a filled form (docs/DETECTION_ENGINE.md, section 8).

    readers        the four ways to a model
    names, pages   names in one form, and the passage around a quote
    compare        two readings, claim by claim, the questions and their answers
    fill           claims into the slots of a shape
    other_builds   second ranges for builds of other releases, from published
    manuals        one more page when nobody states a default
    orders         what the scanner would have to read
    chain          all of it, step by step
    review         the page for a person
    queue, reopen  every flaw with a reason, and what changed behind a check
"""

from __future__ import annotations

from typing import Any


def run(*args: Any, **more: Any) -> Any:
    """chain.run, loaded late: the tools of the lab use a part of this package without the libraries of the pipeline."""
    from .chain import run as function

    return function(*args, **more)
