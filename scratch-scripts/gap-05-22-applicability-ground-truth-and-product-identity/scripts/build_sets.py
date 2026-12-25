#!/usr/bin/env python3
"""Build per-source CVE-ID sets for the join (part a). Writes sets.json."""
import json, gzip, sys, os, re, glob, collections
S = sys.argv[1]
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)
sets = {}
def idx_set(path):
    out = set()
    for line in open(path, errors='replace'):
        m = CVE_RE.search(line.strip().split('/')[-1])
        if m: out.add(m.group(0).upper())
    return out
sets['redhat_vex'] = idx_set(S + '/idx/rh_vex_index')
sets['suse_vex'] = idx_set(S + '/idx/suse_vex_index')
sets['msrc_csaf_vex'] = idx_set(S + '/idx/msrc_vex_index')
sets['msrc_csaf_adv'] = idx_set(S + '/idx/msrc_adv_index')
# CSAF docs with product_status
def csaf_dir(d):
    out = set(); ndoc = 0; nstat = collections.Counter()
    for f in glob.glob(d + '/**/*.json', recursive=True):
        try: doc = json.load(open(f))
        except Exception: continue
        if not isinstance(doc, dict) or 'vulnerabilities' not in doc: continue
        ndoc += 1
        for v in doc.get('vulnerabilities') or []:
            c = v.get('cve'); ps = v.get('product_status') or {}
            if c and ps:
                out.add(c.upper())
                for k in ps: nstat[k] += 1
    return out, ndoc, dict(nstat)
meta = {}
for name, d in [('cisco_csaf', S + '/csaf/cisco'), ('pan_csaf', S + '/csaf/pan'), ('siemens_csaf', S + '/csaf/siemens'), ('se_csaf', S + '/csaf/se'),
                ('aruba_csaf', S + '/csaf/aruba'), ('cisa_csaf', S + '/cisacsaf/repo/csaf_files'), ('oracle_csaf', S + '/csaf/oracle')]:
    if os.path.isdir(d):
        s, n, st = csaf_dir(d); sets[name] = s; meta[name] = {'docs': n, 'status_keys': st}
# MSRC CVRF
ms = set(); ms_ps = set()
for f in glob.glob(S + '/msrc/*.json'):
    try: doc = json.load(open(f))
    except Exception as e: print('msrc parse fail', f, e, file=sys.stderr); continue
    for v in doc.get('Vulnerability') or []:
        c = v.get('CVE')
        if c and c.upper().startswith('CVE-'):
            ms.add(c.upper())
            if v.get('ProductStatuses'): ms_ps.add(c.upper())
sets['msrc_cvrf'] = ms; sets['msrc_cvrf_with_status'] = ms_ps
# Debian tracker
deb = json.load(open(S + '/debian/tracker.json'))
dset = set(); dfixed = set(); dopen = set()
for pkg, cves in deb.items():
    for c, info in cves.items():
        if not c.startswith('CVE-'): continue
        dset.add(c)
        for rel, ri in (info.get('releases') or {}).items():
            if ri.get('status') == 'resolved' and ri.get('fixed_version') not in (None, '0'): dfixed.add(c)
            if ri.get('status') == 'open': dopen.add(c)
sets['debian_tracker'] = dset; sets['debian_tracker_fixed_version'] = dfixed; sets['debian_tracker_open'] = dopen
meta['debian_packages'] = len(deb)
json.dump({'sets': {k: sorted(v) for k, v in sets.items()}, 'meta': meta}, open(S + '/out/sets.json', 'w'))
for k, v in sets.items(): print(k, len(v), sum(1 for x in v if x.startswith('CVE-2026')))
print(meta)
