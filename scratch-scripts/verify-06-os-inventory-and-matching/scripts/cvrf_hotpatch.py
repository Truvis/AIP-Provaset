import json, sys, re, collections
path = sys.argv[1]
d = json.load(open(path, encoding='utf-8-sig'))
prods = {p['ProductID']: p for p in d['ProductTree']['FullProductName']}
want = sys.argv[2:]
combo = collections.defaultdict(collections.Counter)
for v in d['Vulnerability']:
    for r in v.get('Remediations', []) or []:
        if r.get('Type') != 2: continue
        for pid in r.get('ProductID', []):
            name = prods.get(pid, {}).get('Value', pid)
            if any(w.lower() in name.lower() for w in want):
                combo[name][(r.get('SubType'), (r.get('Description') or {}).get('Value'), r.get('FixedBuild'), r.get('Supercedence'))] += 1
for name in sorted(combo):
    print(name, '| CPE:', [p.get('CPE') for p in prods.values() if p.get('Value') == name])
    for k, c in combo[name].most_common(8): print('    ', c, k)
