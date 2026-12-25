import os, re, sys, collections
root = sys.argv[1]
st = collections.Counter(); cves = set(); cves_check = set(); yr = collections.Counter()
for sub in ('exploits', 'auxiliary'):
    for dp, dn, fn in os.walk(os.path.join(root, sub)):
        for f in fn:
            if not f.endswith('.rb'): continue
            s = open(os.path.join(dp, f), encoding='utf-8', errors='replace').read()
            st[sub] += 1
            ids = set('CVE-' + a for a in re.findall(r"\[\s*'CVE'\s*,\s*'(\d{4}-\d{3,})'\s*\]", s))
            has_check = bool(re.search(r'^\s*def check(?:_host)?\b', s, re.M))
            if ids: st[sub + '_with_cve'] += 1; cves |= ids
            if has_check: st[sub + '_with_check'] += 1
            if ids and has_check: st[sub + '_cve_and_check'] += 1; cves_check |= ids
print(dict(st)); print('unique CVEs', len(cves), 'unique CVEs in modules with a check method', len(cves_check))
for c in cves_check: yr[c.split('-')[1]] += 1
print('by CVE year (with check)', sorted(yr.items())[-6:])
