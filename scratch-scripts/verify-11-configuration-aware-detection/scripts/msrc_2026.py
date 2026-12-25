import json, sys, collections, glob, os
b = sys.argv[1]
tot = 0; mw = 0; allcves = set(); mwc = []
ms_cna = 0; prefix = collections.Counter()
for m in 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split():
    p = os.path.join(b, f'cvrf-2026-{m}.json')
    try:
        d = json.load(open(p))
    except Exception as e:
        print(m, 'ERR', e); continue
    vs = d.get('Vulnerability', [])
    n = 0
    for v in vs:
        ts = set(r.get('Type') for r in v.get('Remediations', []))
        if ts & {0, 1}:
            n += 1; mwc.append((m, v.get('CVE'), sorted(ts & {0, 1})))
        allcves.add(v.get('CVE'))
        # CNA note
        cna = [x.get('Value') for x in v.get('Notes', []) if x.get('Title') in ('Issuing CNA', 'Assigning CNA') or x.get('Type') == 8]
        prefix[(cna[0] if cna else '?')[:40]] += 1
    tot += len(vs); mw += n
    print(m, 'entries', len(vs), 'with type 0/1', n, 'size', os.path.getsize(p))
print('TOTAL entries', tot, 'unique CVEs', len(allcves), 'with Type 0 or 1', mw)
print(mwc)
print('issuing CNA top', prefix.most_common(8))
