"""Row bundles: facts of public feeds about every release and package, made by code (SPEC section 7.1).

    model       what a feed says about one CVE in one package, and errors
    download    large files, resumable and with conditional requests
    archive     reading tar archives of many gigabytes as a stream
    readers     one reader per feed: file in, statements out
    meta        titles, severities and references of CVEs
    files       writing and reading the bundle files
    report      the change report and its gate
    build       "provaforge bundle": all of it together
"""
