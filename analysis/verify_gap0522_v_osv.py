#!/usr/bin/env python3
"""Independent OSV all.zip scan: per-CVE flags for 2026 CVE IDs (by ID year AND by alias), language ecosystems, WordPress, Linux, GHSA."""
import zipfile, json, sys, collections, re, gzip
zp, out = sys.argv[1:3]
LANG = {'npm', 'PyPI', 'Maven', 'Go', 'crates.io', 'NuGet', 'Packagist', 'RubyGems', 'Hex', 'Pub', 'SwiftURL', 'GitHub Actions', 'CRAN', 'Bioconductor', 'Hackage', 'GHC', 'Julia', 'opam', 'VSCode'}
z = zipfile.ZipFile(zp)
flags = collections.defaultdict(set)
eco_cves = collections.defaultdict(set)
wp_sources = collections.Counter()
prefix_eco = collections.Counter()
gen_from = collections.Counter()
n = 0; withdrawn = 0; linked = 0
sample_wp = []; sample_git = []
for name in z.namelist():
    if name.startswith(('CGA-', 'MAL-')): continue
    n += 1
    try: d = json.loads(z.read(name))
    except Exception: continue
    oid = d.get('id', '')
    cves = set()
    if oid.startswith('CVE-'): cves.add(oid)
    else:
        m = re.search(r'CVE-\d{4}-\d{4,}', oid)
        if m: cves.add(m.group(0))
    for a in (d.get('aliases') or []) + (d.get('upstream') or []):
        if isinstance(a, str) and a.startswith('CVE-'): cves.add(a)
    if not cves: continue
    if d.get('withdrawn'):
        withdrawn += 1; continue
    linked += 1
    pre = re.match(r'[A-Za-z0-9]+', oid).group(0)
    for a in d.get('affected') or []:
        eco = ((a.get('package') or {}).get('ecosystem') or '').split(':')[0]
        has_ev = False; fixed = False; last = False; git = False; nr = 0
        for r in a.get('ranges') or []:
            nr += 1
            if r.get('type') == 'GIT': git = True
            for e in r.get('events') or []:
                if 'fixed' in e: fixed = True
                if 'last_affected' in e: last = True
        usable = nr > 0 or len(a.get('versions') or []) > 0
        prefix_eco[(pre, eco)] += 1
        for c in cves:
            if eco in LANG and usable: flags[c].add('lang'); eco_cves[eco].add(c)
            elif eco == 'WordPress' and usable:
                flags[c].add('wp'); eco_cves[eco].add(c)
            elif eco == 'Linux' and usable: flags[c].add('linux'); eco_cves[eco].add(c)
            elif eco == '' and git and (fixed or last): flags[c].add('git_bounded')
            elif eco and usable: flags[c].add('eco:' + eco)
        if eco == 'WordPress':
            wp_sources[pre] += 1
            if len(sample_wp) < 3: sample_wp.append(d)
        if eco == '' and git and len(sample_git) < 2 and pre == 'CVE': sample_git.append(d)
    if pre == 'GHSA':
        for c in cves: flags[c].add('ghsa')
    if pre == 'CVE':
        ds = d.get('database_specific') or {}
        gen_from[str(ds.get('osv_generated_from'))[:60]] += 1
    if n % 200000 == 0: print(n, file=sys.stderr, flush=True)
res = {'scanned': n, 'withdrawn_linked': withdrawn, 'linked': linked,
       'prefix_eco_top': [(list(k), v) for k, v in prefix_eco.most_common(80)],
       'wp_sources': wp_sources.most_common(), 'gen_from': gen_from.most_common(10),
       'sample_wp': sample_wp, 'sample_git': sample_git}
json.dump(res, open(out, 'w'), indent=1)
json.dump({c: sorted(f) for c, f in flags.items() if c.startswith('CVE-2026') or c.startswith('CVE-2025')}, gzip.open(out + '.flags.gz', 'wt'))
print('done', n, linked, withdrawn)
