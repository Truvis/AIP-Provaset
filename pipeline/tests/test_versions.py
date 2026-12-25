"""The version order of the pipeline, held against the scanner's own table and its own comparators."""

from __future__ import annotations

import itertools
import random
import re
import subprocess

import pytest
from conftest import REPO_ROOT

from provaforge import versions
from provaforge.versions import APK, DEB, RPM, VersionError, below, compare, highest, lowest, usable

# internal/vercmp/vercmp_test.go holds published examples with their source.
# Reading them here means that both sides are held to one table.
_CASE_RE = re.compile(r'\{scheme: "(deb|rpm|apk)", a: "([^"]*)", b: "([^"]*)", want: (-?[01])')
CASES = [(s, a, b, int(w)) for s, a, b, w in _CASE_RE.findall((REPO_ROOT / "internal/vercmp/vercmp_test.go").read_text(encoding="utf-8"))]


def test_the_table_of_the_scanner_was_found():
    assert {s: sum(1 for c in CASES if c[0] == s) for s in (DEB, RPM, APK)} != {} and len(CASES) > 100


@pytest.mark.parametrize("scheme", [DEB, RPM, APK])
def test_published_examples(scheme):
    cases = [c for c in CASES if c[0] == scheme]
    assert len(cases) > 30
    wrong = [(a, b, want) for _, a, b, want in cases if compare(scheme, a, b) != want or compare(scheme, b, a) != -want]
    assert wrong == []


@pytest.mark.parametrize("scheme, text", [
    (DEB, ""), (DEB, "1.0-"), (DEB, ":1"), (DEB, "a:1"), (DEB, "1 0"), (DEB, "1:"), (DEB, "-1"), (DEB, "1.0_1"),
    (RPM, "1-2-3"), (RPM, "1-"), (RPM, ":1-1"), (RPM, "1:"), (RPM, "x:1-1"), (RPM, "1/2"),
    (APK, "1.2.31-0"), (APK, "1.0-r"), (APK, "1.0A"), (APK, "r1"), (APK, "1.0_foo1"), (APK, "1..0"), (APK, "1.0ab"),
])
def test_what_is_not_a_version(scheme, text):
    with pytest.raises(VersionError):
        compare(scheme, text, text)
    assert not usable(scheme, text)


# The case of docs/research/coverage.md section A6: lowering the last number of
# 8.201.08-r0 gave 8.201.7-r0, which Alpine sorts above it.
@pytest.mark.parametrize("scheme, version, expected", [
    (APK, "8.201.08-r0", "8.201.08_alpha-r0"), (APK, "9.7_p1-r4", "9.7_p1_alpha-r4"), (APK, "1.2_rc1", "1.2_rc1_alpha"),
    (APK, "3.0.1a-r0", "3.0.1a_alpha-r0"), (APK, "1.0~ab12-r1", "1.0_alpha~ab12-r1"), (APK, "0-r0", "0_alpha-r0"),
    (DEB, "1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3~0"), (RPM, "0:8.7p1-38.el9_4.1", "0:8.7p1-38.el9_4.1~0"),
])
def test_below_sorts_below(scheme, version, expected):
    assert below(scheme, version) == expected
    assert compare(scheme, expected, version) == -1
    assert usable(scheme, version)


def test_the_old_way_to_lower_an_alpine_version_was_wrong():
    assert compare(APK, "8.201.7-r0", "8.201.08-r0") == 1


def test_highest_and_lowest():
    builds = ["0:1.0-9.el9", "0:1.0-10.el9", "0:1.0-9.el9_1"]
    for order in itertools.permutations(builds):
        assert highest(RPM, list(order)) == "0:1.0-10.el9" and lowest(RPM, list(order)) == "0:1.0-9.el9"


def _mutations(rng, text):
    alphabet = "0123456789abz.~+-_:^r"
    for _ in range(6):
        position = rng.randrange(len(text) + 1)
        yield text[:position] + rng.choice(alphabet) + text[position:]
        if len(text) > 1:
            position = rng.randrange(len(text))
            yield text[:position] + text[position + 1:]


def test_every_answer_is_the_one_of_the_scanner(engine_tool):
    """Pairs made from the published examples: the same order, and the same texts refused."""
    rng = random.Random(20261225)
    pairs = []
    for scheme in (DEB, RPM, APK):
        texts = sorted({t for s, a, b, _ in CASES if s == scheme for t in (a, b)})
        texts += [m for t in list(texts) for m in _mutations(rng, t)]
        pairs += [(scheme, rng.choice(texts), rng.choice(texts)) for _ in range(4000)]
        pairs += [(scheme, t, m) for t in texts[:300] for m in itertools.islice(_mutations(rng, t), 6)]
    pairs = [p for p in pairs if p[1] and p[2]]
    done = subprocess.run([engine_tool, "compare"], input="".join(f"{s} {a} {b}\n" for s, a, b in pairs), capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    answers = done.stdout.split()
    assert len(answers) == len(pairs)
    wrong = []
    for (scheme, a, b), answer in zip(pairs, answers):
        try:
            mine = str(compare(scheme, a, b))
        except VersionError:
            mine = "error"
        if mine != answer:
            wrong.append((scheme, a, b, mine, answer))
    assert wrong == [], f"{len(wrong)} of {len(pairs)}"
    assert answers.count("error") > 100 and answers.count("0") > 5


def test_versions_that_look_alike_are_told_apart():
    assert compare(APK, "1.0-r0", "1.00-r0") == -1 and compare(DEB, "1.0", "1.00") == 0
    assert versions.compare(RPM, "1.0", "1.0-1") == -1
