"""The detection engine: from claims about a flaw to a proven check (docs/DETECTION_ENGINE.md).

What stands in this directory is shared by both halves of the engine and has no
other owner than the contract:

    shapes/*.yaml       the catalogue of shapes (F4)
    states.yaml         states that most shapes share (F5)
    attacks.yaml        classes of counterexamples (F7)
    programs.yaml       what lab and attacks need to know about a program
    known_flaws.yaml    the flaws of batch 1 and 2 by shape, for counting and the benchmark only
    rules/*.md          what a reader is told (F9)
    library.py          reads and checks all of these
    contracts.py        the documents that pass between the steps: schemas, hashes, checks across files
    templates.py        a filled form to a CEL expression, its fact requests and its short texts
    packets.py          what a model gets, for the API, for hand-off files and for replay (F11)

The front half (research to form) belongs in forge/front, the back half (states
to score) in forge/back. Neither changes a file of this directory without the
contract.
"""

CONTRACT_VERSION = "1.0"
