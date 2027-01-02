"""Links to the reports of TRUV.IS Threat Tracking Intel (docs/INTEL.md).

    head.py      the lines at the head of a report
    rule.py      what those lines prove about a CVE: proven, waits for a person, never
    addresses.py which addresses may be stored or shown
    site.py      the polite reader with its cache
    review.py    content/intel/tti-review.yaml, the decisions of people
    links.py     content/intel/tti.json: the file, its checks and its index entry
    report.py    the change report in plain words
    build.py     "provaforge intel": all of it in order

The rule is code. No model reads a report, and no text of a report but its title,
the words about its activity and its dates gets into the content.
"""
