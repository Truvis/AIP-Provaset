import json, sys, collections
rows = [json.loads(l) for l in open(sys.argv[1])]
ids = set(); dup = 0; R = []
for r in rows:
    if r['id'] in ids: dup += 1; continue
    ids.add(r['id']); R.append(r)
def stat(sel, label):
    n = len(sel); rej = sum(1 for r in sel if r['st'] == 'Rejected'); cfg = sum(r['cfg'] for r in sel)
    st = collections.Counter(r['st'] for r in sel)
    out = {'label': label, 'n': n, 'rejected': rej, 'with_cfg': cfg,
           'share_all': round(100.0 * cfg / n, 2) if n else None,
           'share_non_rejected': round(100.0 * cfg / (n - rej), 2) if n - rej else None,
           'status': dict(st.most_common())}
    print(json.dumps(out))
print('rows', len(rows), 'unique', len(R), 'dups', dup)
stat(R, 'published 2026-01-01..2026-12-24 (all identifiers)')
stat([r for r in R if r['id'].startswith('CVE-2026-')], 'published 2026, CVE-2026 identifiers only')
stat([r for r in R if not r['id'].startswith('CVE-2026-')], 'published 2026, other identifiers')
stat([r for r in R if '2026-09-01' <= r['pub'][:10] <= '2026-11-30'], 'published 2026-09-01..2026-11-30')
for m in ('2026-09', '2026-10', '2026-11', '2026-12'):
    stat([r for r in R if r['pub'][:7] == m], 'published ' + m)
stat([r for r in R if '2026-11-02' <= r['pub'][:10] <= '2026-11-04'], 'published 2026-11-02..2026-11-04')
bym = collections.Counter(); bymc = collections.Counter()
for r in R:
    if r['st'] == 'Rejected': continue
    bym[r['pub'][:7]] += 1; bymc[r['pub'][:7]] += r['cfg']
print({k: (bymc[k], bym[k], round(100.0 * bymc[k] / bym[k], 1)) for k in sorted(bym)})
print('id years', dict(collections.Counter(r['id'][4:8] for r in R).most_common(6)))
