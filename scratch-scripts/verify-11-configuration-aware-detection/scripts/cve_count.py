import sys, tarfile, json, collections, re
# Independent re-count. Streams cvelistV5 tarball from stdin.
out_path = sys.argv[1]
years = {'2023','2024','2025','2026'}
cnt = collections.defaultdict(collections.Counter)
by_cna = collections.defaultdict(collections.Counter)
by_cna_year = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
state = collections.Counter()
trivial = collections.Counter()
n = 0
allyears = collections.Counter()
tf = tarfile.open(fileobj=sys.stdin.buffer, mode='r|gz')
pat = re.compile(r'/cves/(\d{4})/[^/]+/(CVE-(\d{4})-\d+)\.json$')
latest_pub = ''
for m in tf:
    if not m.isfile():
        continue
    mm = pat.search(m.name)
    if not mm:
        continue
    ydir, cid, yid = mm.group(1), mm.group(2), mm.group(3)
    allyears[ydir] += 1
    if ydir not in years:
        continue
    try:
        d = json.load(tf.extractfile(m))
    except Exception:
        state['parse_error'] += 1
        continue
    meta = d.get('cveMetadata', {})
    st = meta.get('state')
    state[ydir + ':' + str(st)] += 1
    if st != 'PUBLISHED':
        continue
    dp = meta.get('datePublished') or ''
    if dp > latest_pub: latest_pub = dp
    cna = d.get('containers', {}).get('cna', {})
    c = cnt[ydir]
    c['published'] += 1
    org = meta.get('assignerShortName', '?')
    for f in ('configurations', 'workarounds', 'cpeApplicability', 'solutions'):
        v = cna.get(f)
        if f in cna:
            c[f + '.key_present'] += 1
        if v:
            c[f] += 1
            by_cna[f][org] += 1
            by_cna_year[f][ydir][org] += 1
            if f in ('configurations', 'workarounds'):
                # check shape and triviality
                ok = isinstance(v, list) and all(isinstance(x, dict) and set(x.keys()) <= {'lang','value','supportingMedia'} for x in v)
                if not ok:
                    c[f + '.unexpected_shape'] += 1
                txt = ' '.join((x.get('value') or '') for x in v if isinstance(x, dict)).strip()
                if len(txt) < 20 or re.fullmatch(r'(?i)\s*(n/?a|none\.?|no workaround.*|there are no (known )?workarounds.*|no known workaround.*)\s*', txt):
                    c[f + '.trivial_or_none'] += 1
    aff = [a for a in cna.get('affected', []) if isinstance(a, dict)]
    if any(a.get('modules') for a in aff):
        c['affected.modules'] += 1
    # adp cpeApplicability
    for adp in d.get('containers', {}).get('adp', []) or []:
        if adp.get('cpeApplicability'):
            c['adp.cpeApplicability'] += 1
            break
    n += 1
    if n % 20000 == 0:
        json.dump({'progress': n}, open(out_path + '.progress', 'w'))
res = {'cnt': cnt, 'state': state, 'allyears_files': allyears, 'latest_datePublished': latest_pub,
       'top_cna': {f: by_cna[f].most_common(15) for f in by_cna},
       'top_cna_2026': {f: by_cna_year[f]['2026'].most_common(10) for f in by_cna_year},
       'n': n}
json.dump(res, open(out_path, 'w'), indent=1)
print('done', n)
