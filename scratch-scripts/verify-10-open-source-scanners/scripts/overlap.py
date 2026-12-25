import os, re, sys
nt, msf, ts, gb = sys.argv[1:5]
nuc = set()
for dp, dn, fn in os.walk(nt):
    dn[:] = [d for d in dn if d != '.git']
    for f in fn:
        m = re.match(r'^(CVE-\d{4}-\d+)', f, re.I)
        if m and f.endswith('.yaml'): nuc.add(m.group(1).upper())
ms = set(); ms_all = set()
for sub in ('exploits', 'auxiliary'):
    for dp, dn, fn in os.walk(os.path.join(msf, sub)):
        for f in fn:
            if not f.endswith('.rb'): continue
            s = open(os.path.join(dp, f), encoding='utf-8', errors='replace').read()
            ids = set('CVE-' + a for a in re.findall(r"\[\s*'CVE'\s*,\s*'(\d{4}-\d{3,})'\s*\]", s))
            ms_all |= ids
            if re.search(r'^\s*def check(?:_host)?\b', s, re.M): ms |= ids
tsu = set()
for dp, dn, fn in os.walk(ts):
    dn[:] = [d for d in dn if d != '.git']
    for x in dn + fn:
        for m in re.findall(r'cve[-_](20\d{2})[-_](\d{3,})', x, re.I): tsu.add(f'CVE-{m[0]}-{m[1]}')
g = set(); g_live = set()
rc = re.compile(r'script_cve_id\s*\((.*?)\)\s*;', re.S); rd = re.compile(r'"deprecated"\s*,\s*value\s*:\s*TRUE')
for dp, dn, fn in os.walk(gb):
    for f in fn:
        if not f.endswith('.nasl'): continue
        s = open(os.path.join(dp, f), encoding='latin-1').read()
        ids = set()
        for b in rc.findall(s): ids |= set(re.findall(r'CVE-\d{4}-\d{4,}', b))
        g |= ids
        if not rd.search(s): g_live |= ids
print('nuclei', len(nuc), 'msf-check', len(ms), 'msf-all', len(ms_all), 'tsunami', len(tsu), 'greenbone', len(g), 'greenbone non-deprecated', len(g_live))
print('msf-check in nuclei', len(ms & nuc), 'msf-check not in nuclei', len(ms - nuc))
print('tsunami in nuclei', len(tsu & nuc), 'not', len(tsu - nuc))
print('union permissive (nuclei|msf-check|tsunami)', len(nuc | ms | tsu))
print('nuclei in greenbone', len(nuc & g), 'nuclei not in greenbone', len(nuc - g))
print('union all', len(nuc | ms | tsu | g))
