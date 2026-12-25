#!/usr/bin/env python3
"""Scan OSV all.zip. For each record (skipping CGA and MAL) collect CVE links (id, aliases, upstream; related kept separately) and
a compact summary of affected[] (ecosystem root, range types, has fixed / last_affected / introduced only, versions count).
Output: osv_summary.jsonl.gz (one line per OSV record that links to a population CVE), and full records for non-distro sources."""
import zipfile, json, gzip, sys, re, collections
zip_path, flags_path, out_summary, out_full = sys.argv[1:5]
flags = json.load(gzip.open(flags_path))['flags']
pop = {k for k, v in flags.items() if v[1] == '2026'}
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}')
SKIP = ('CGA-', 'MAL-')
FULL_PREFIX = ('GHSA-', 'CVE-', 'PYSEC-', 'GO-', 'RUSTSEC-', 'OSV-', 'GSD-', 'DRUPAL-', 'EEF-', 'CURL-', 'PSF-', 'JLSEC-', 'BIT-', 'HSEC-', 'OSEC-', 'RSEC-', 'GRADLE-', 'ASB-', 'PUB-')
z = zipfile.ZipFile(zip_path)
n = 0; kept = 0; counts = collections.Counter()
with gzip.open(out_summary, 'wt') as fs, gzip.open(out_full, 'wt') as ff:
    for name in z.namelist():
        if name.startswith(SKIP):
            continue
        n += 1
        try:
            d = json.loads(z.read(name))
        except Exception:
            counts['parse_error'] += 1; continue
        oid = d.get('id', '')
        prim = set()
        if oid.startswith('CVE-'): prim.add(oid)
        m = CVE_RE.search(oid)
        if m and not oid.startswith('CVE-'): prim.add(m.group(0))
        for a in (d.get('aliases') or []) + (d.get('upstream') or []):
            if isinstance(a, str) and a.startswith('CVE-'): prim.add(a)
        rel = {a for a in (d.get('related') or []) if isinstance(a, str) and a.startswith('CVE-')} - prim
        hit = (prim | rel) & pop
        if not hit:
            continue
        aff = []
        for a in d.get('affected') or []:
            pkg = a.get('package') or {}
            eco = pkg.get('ecosystem') or ''
            rtypes = set(); fixed = False; last = False; intro_only = True; nr = 0
            for r in a.get('ranges') or []:
                rtypes.add(r.get('type')); nr += 1
                for e in r.get('events') or []:
                    if 'fixed' in e: fixed = True; intro_only = False
                    if 'last_affected' in e: last = True; intro_only = False
                    if 'limit' in e: intro_only = False
            aff.append([eco, pkg.get('name'), sorted(x for x in rtypes if x), fixed, last, (intro_only and nr > 0), len(a.get('versions') or [])])
        rec = {'id': oid, 'prim': sorted(prim & pop), 'rel': sorted(rel & pop), 'withdrawn': bool(d.get('withdrawn')), 'aff': aff,
               'unres': bool((d.get('database_specific') or {}).get('unresolved_ranges'))}
        fs.write(json.dumps(rec, separators=(',', ':')) + '\n'); kept += 1
        if oid.startswith(FULL_PREFIX):
            # drop bulky versions lists
            for a in d.get('affected') or []:
                if len(a.get('versions') or []) > 40: a['versions'] = a['versions'][:40] + ['...%d' % len(a['versions'])]
            d.pop('details', None)
            ff.write(json.dumps(d, separators=(',', ':')) + '\n')
        if n % 100000 == 0: print(n, kept, file=sys.stderr, flush=True)
print('scanned', n, 'kept', kept, counts, file=sys.stderr)
