"""A reading with more claims than can be used. On 2 January 2027 two readings with 72 claims each were thrown away whole."""

from provaforge.forge import contracts, packets
from provaforge.forge.front import compare, fill, readers
from provaforge.util import write_json

from .material import NOW, both, claim, page, reading
from .test_hostile import CVE, OPEN, ROWS, TRUE, UNSET

SYSTEMS = ("Fedora 40", "FreeBSD 14", "Gentoo", "Slackware 15", "Mageia 9")


def versions(count, platform=None, kind="fixed_version"):
    """(text of a page, claims) with so many different versions."""
    lines = [f"On {platform or 'every system'} {CVE} is repaired in squid {number // 50 + 20}.{number % 50}." for number in range(count)]
    return "\n".join(lines), [claim(kind, line, statement=line, program="squid", platform=platform, from_version=f"{n // 50 + 20}.{n % 50}") for n, line in enumerate(lines)]


def read(*parts, condition=(OPEN, UNSET)):
    text, more = TRUE, []
    for part, claims in parts:
        text, more = f"{text}\n{part}\n", [*more, *claims]
    given = [page("https://example.org/a", text)]
    pair = reading(*more, *condition)  # the conditions stand last, so whoever cuts from the end loses them
    return compare.compare(CVE, given, both(CVE, given, pair, pair), made_at=NOW, rows=ROWS)


def test_the_readings_of_that_day_are_used_now():
    claims = read(versions(70))
    assert [r["status"] for r in claims["readings"]] == ["ok", "ok"] and len(claims["claims"]) == 72 and "left_out" not in claims


def test_two_readings_at_the_limit_fit_into_the_document():
    given = [page("https://example.org/a", f"{TRUE}\n{versions(100)[0]}\n{versions(100, 'Debian 12')[0]}\n")]
    first, second = reading(*versions(98)[1], OPEN, UNSET), reading(*versions(98, "Debian 12")[1], OPEN, UNSET)
    claims = compare.compare(CVE, given, both(CVE, given, first, second), made_at=NOW, rows=ROWS)
    assert len(claims["claims"]) == 198 and 2 * contracts.MAX_CLAIMS <= contracts.schema("claims")["properties"]["claims"]["maxItems"]
    assert {c["setting"] for c in claims["claims"] if c["state"] == "agreed"} == {"email_err_data"}


def test_what_is_over_the_limit_is_cut_from_the_systems_nobody_scans_and_named():
    claims = read(versions(60), *(versions(20, name) for name in SYSTEMS))
    assert {c["kind"] for c in claims["claims"] if c["state"] == "agreed"} >= {"precondition", "default"}
    assert len(claims["claims"]) == contracts.MAX_CLAIMS
    for entry in claims["left_out"]:
        assert (entry["given"], entry["kept"], len(entry["what"])) == (162, 100, 62)
        assert all(any(name in line for name in SYSTEMS) for line in entry["what"])
    assert any("162 different claims and 100 are used" in line for line in fill.fill(claims, ROWS, made_at=NOW)["needs_person"])


def test_a_version_of_a_release_without_a_row_goes_before_one_with_a_row():
    claims = read(versions(70, "Debian 12"), versions(40, "Debian 9"))
    (first, _) = claims["left_out"]
    assert len(first["what"]) == 12 and all("Debian 9" in line for line in first["what"])


def test_the_same_thing_from_several_pages_counts_once():
    text, some = versions(60)
    given = [page(f"https://example.org/{n}", f"{TRUE}\n{text}\n") for n in range(3)]
    pair = reading(*(c | {"document": n} for n in (1, 2, 3) for c in some), OPEN, UNSET)
    claims = compare.compare(CVE, given, both(CVE, given, pair, pair), made_at=NOW, rows=ROWS)
    assert len(claims["claims"]) == 62 and len(claims["claims"][0]["sources"]) == 3 and "left_out" not in claims


def test_conditions_above_the_limit_are_never_cut_by_code(tmp_path):
    """Code could only guess which of them matters. The reading waits, and the folder says what its reader has to do."""
    text, some = versions(contracts.MAX_CLAIMS + 5)
    output = reading(*some, OPEN, UNSET)
    assert "107 different claims, and 100 can be used" in compare.too_many(output)
    given = [page("https://example.org/a", f"{TRUE}\n{text}\n")]
    claims = compare.compare(CVE, given, both(CVE, given, output, output), made_at=NOW, rows=ROWS)
    assert [r["status"] for r in claims["readings"]] == ["rejected", "rejected"], "two such readings by another way than files are none"
    assert all(r["statement"] == "The whole reading." for r in claims["rejected"])
    packet, desk = packets.reading(CVE, given, "a"), readers.Handoff(tmp_path)
    desk.ask([packet])
    write_json(desk.folder(packet) / "answer.json", output)
    (answer,) = desk.ask([packet])
    assert answer.status == "waiting" and "has to cut it" in answer.detail and "fresh reader" in answer.detail


def test_a_reading_of_a_page_that_makes_its_reader_write_without_end_is_refused():
    assert contracts.reading_problems(reading(*[OPEN] * (contracts.MAX_GIVEN + 1)))
    assert contracts.reading_problems(reading(*[OPEN] * contracts.MAX_GIVEN)) == []
