import sys, json, gzip, collections, re
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *
recs = {r['id']: r for r in load2026(S + '/out/cve2026.jsonl.gz')}
deb = json.load(open(S + '/debian/tracker.json'))
d = json.load(open(S + '/out/deb_exp.json'))
allcves_in_deb = set()
for p, cv in deb.items(): allcves_in_deb |= set(cv)
for p in d['missed']:
    T = [c for c in deb.get(p, {}) if c in recs]
    cnt = collections.Counter(); cnas = collections.Counter()
    for c in T:
        r = recs[c]; cnas[r['cna']] += 1
        for a in r['affected'][:3]: cnt[(str(a.get('vendor'))[:22], str(a.get('product'))[:34])] += 1
    print('%-26s n=%3d %s | %s' % (p, len(T), dict(cnas.most_common(2)), cnt.most_common(2)))
