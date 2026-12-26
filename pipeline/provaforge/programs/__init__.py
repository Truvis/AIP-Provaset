"""Rows about business programs that no distribution packages: one line for each program of a closed table.

    python -m provaforge.programs rows cvelist.tar.gz /tmp/work/programs --feed-time 2026-12-25T00:00:00Z

table.yaml names the programs, by the names that the scanner uses (internal/collect/programtable.go),
and says where their versions come from:

    records   the makers whose records of the CVE List are read by program, with every flaw in them
    flaws     single flaws whose bounds were typed from a source that stands beside them: the
              sentence of the record, the page of the maker, the NVD. They go before the records.

reader.py turns both into the statements of docs/PLATFORMS.md 2.4. What cannot be read is
"undetermined" and never left out. A bound of the NVD says that something is affected, and
never alone that something is good: there the typed line names the page of the maker, or the
versions behind it stay unknown.
"""
