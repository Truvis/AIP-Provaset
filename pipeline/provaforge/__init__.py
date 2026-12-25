"""provaforge: the content pipeline for the provaset scanner.

The pipeline finds CVEs, gathers evidence, builds version rows from structured
feeds, asks Claude to draft the configuration preconditions, validates the
result and proposes it to a git repository. See docs/SPEC.md section 9.
"""

__version__ = "0.1.0"
