"""What Microsoft itself says about its updates and flaws, and the rows made of it.

    months.py    the monthly documents (CVRF): KB number, build, restart, attack state, texts
    health.py    every build of Windows with day and kind, and every hotpatch with its baseline
    tables.py    tables of pages in Markdown and HTML
    builds.py    which update of Windows repairs a flaw
    steps.py     flaws that an update alone does not end
    rows.py      rows about Windows, with the CVE List as the other source
    place.py     what the rows say about one machine
    products.py  rows about Exchange, SQL Server, SharePoint, Office and .NET
    __main__.py  python -m provaforge.microsoft

The lists windows-updates and microsoft-flaws (provaforge/lists/windows.py) are
made of the same data. How the sources were tested against each other stands in
docs/research/platforms/microsoft.md.
"""
