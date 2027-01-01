"""Lists of public facts beside the row bundles: end of support, attacked flaws, updates and flaws of Microsoft, libraries, names, settings.

A list is one file, lists/<name>.jsonl.gz: gzip, UTF-8, one JSON object per
line. The first line says where the data comes from, how old it is and under
which licence. Every other line has an "id", and the lines are in the order of
their ids. The same downloads give the same bytes. schema/list.schema.json is
the contract.

    model.py     what a reader produces, and the rules for text from the web
    stream.py    reading zip and tar.gz as a stream, with limits
    support.py   end-of-support (endoflife.date)
    attacked.py  attacked (CISA KEV) and decisions (CISA Vulnrichment)
    signs.py     attacked-eu (EU KEV, EUVD, CIRCL), exploit-db, exploit-repositories, exploit-forecast (EPSS)
    attacks.py   the same lists in the form that the console reads
    makers.py    maker-*: what nine makers say about their own versions
    oracle.py    oracle-patches: which patch update repairs a flaw
    keys.py      known-keys (badkeys, House of Keys)
    windows.py   windows-updates and microsoft-flaws (Microsoft's own data, provaforge/microsoft)
    flaws.py     server-software (Bitnami), libraries (GitHub), malicious-packages (OpenSSF)
    numbers.py   ports, enterprise-numbers and algorithms (IANA), card-makers (IEEE)
    settings.py  settings-windows (OSConfig, PowerSTIG) and settings-linux (ComplianceAsCode)
    build.py     fetch, read, compare with the files before, write, report
    use.py       what the lists say about a flaw, what to build next, the table of platforms

No scanner reads these files yet. They are not in the signed index. They serve
the pipeline and the people who write checks (docs/SPEC.md section 9).
"""
