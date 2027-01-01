"""The run that builds checks without a person. docs/RUN-PROMPTS.md is its procedure, and the one place where it stands.

    python -m provaforge.daily preflight [--start]     can this session work?
    python -m provaforge.daily worklist --run daily    what to work on today, with the reason
    python -m provaforge.daily place CVE-...           a check that passed the gate goes into the content
    python -m provaforge.daily changed                 which older checks have to be opened again
    python -m provaforge.daily digest                  what the run says at its end
"""
