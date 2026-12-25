import json, os, sys, collections, datetime, re
base = sys.argv[1]
advdir = None; proddir = None
for dp, dn, fn in os.walk(base):
    if os.path.basename(dp) == 'advisories' and advdir is None: advdir = dp
    if os.path.basename(dp) == 'products' and proddir is None: proddir = dp
print('advdir', advdir, 'proddir', proddir)
af = sorted(f for f in os.listdir(advdir) if f.endswith('.notus')); pf = sorted(f for f in os.listdir(proddir) if f.endswith('.notus'))
print('advisory files', len(af), af); print('product files', len(pf))
tot = 0; cves = set(); refs26 = 0; y26 = 0; lic = collections.Counter(); peradv = collections.Counter(); qods = collections.Counter(); ver = collections.Counter()
for f in af:
    d = json.load(open(os.path.join(advdir, f)))
    lic[d.get('spdx-license-identifier')] += 1; ver[d.get('version')] += 1
    for a in d.get('advisories', []):
        tot += 1; peradv[f] += 1; qods[a.get('qod_type')] += 1
        for c in a.get('cves', []):
            cves.add(c)
            if c.startswith('CVE-2026-'): refs26 += 1
        cd = a.get('creation_date')
        if isinstance(cd, int) and datetime.datetime.fromtimestamp(cd, datetime.timezone.utc).year == 2026: y26 += 1
print('advisories', tot, 'unique CVEs', len(cves), 'unique CVE-2026', sum(1 for c in cves if c.startswith('CVE-2026-')), 'CVE-2026 references', refs26, 'created 2026', y26)
print('per file', peradv.most_common()); print('licence', lic, 'version', ver, 'qod', qods)
fams = collections.Counter(re.split(r'[_\d]', f)[0] for f in pf); print('product families by filename prefix', fams.most_common(40))
print('rhel/alma/rocky/oracle/amazon/windows/centos-like products:', [f for f in pf if re.search(r'rhel|red|alma|rocky|oracle|amazon|amzn|windows|centos|microsoft', f, re.I)][:20])
pl = collections.Counter(); pt = collections.Counter()
for f in pf:
    d = json.load(open(os.path.join(proddir, f))); pl[d.get('spdx-license-identifier')] += 1; pt[d.get('package_type')] += 1
print('product licence', pl, 'package types', pt)
