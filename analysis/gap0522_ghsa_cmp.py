import sys, json, gzip, collections, random
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *; from rangecmp import *
recs = {r['id']: r for r in load2026(S + '/out/cve2026.jsonl.gz')}
ghsa = collections.defaultdict(list)
for line in gzip.open(S + '/out/osv_full.jsonl.gz', 'rt'):
    d = json.loads(line)
    if not d['id'].startswith('GHSA-') or d.get('withdrawn'): continue
    for a in d.get('aliases') or []:
        if a in recs: ghsa[a].append(d)
res = collections.defaultdict(collections.Counter); detail = collections.defaultdict(list)
for cid, gl in ghsa.items():
    r = recs[cid]; cna = r['cna']
    civ, fl = cve_intervals(r['affected'])
    riv = []
    for g in gl: riv += osv_intervals(g)
    if 'unparseable' in fl and not civ: k = 'cve_unparseable'
    else: k = compare(civ, riv)
    res[cna][k] += 1
    detail[cna].append((cid, k, civ[:6], riv[:6], gl[0]['id']))
out = {}
for cna in ['GitHub_M', 'VulnCheck', 'VulDB', 'mitre', 'apache', 'redhat']:
    n = sum(res[cna].values())
    print('==', cna, n)
    for k, v in res[cna].most_common(): print('   %-45s %6d %5.1f%%' % (k, v, 100 * v / max(1, n)))
    out[cna] = {'n': n, 'classes': dict(res[cna])}
json.dump(out, open(S + '/out/ghsa_cmp.json', 'w'), indent=1)
json.dump(detail, gzip.open(S + '/out/ghsa_cmp_detail.json.gz', 'wt'))
random.seed(3)
for cna in ['GitHub_M', 'VulnCheck']:
    for k in ['upper_same_cve_lower_is_0', 'cve_max_upper_higher', 'cve_max_upper_lower', 'max_upper_same_branches_differ', 'upper_same_ref_lower_is_0', 'max_upper_same_value_inclusivity_differs', 'cve_open_ended_ref_bounded', 'cve_bounded_ref_open_ended','upper_same_lower_differs']:
        xs = [d for d in detail[cna] if d[1] == k]
        for d in random.sample(xs, min(3, len(xs))): print(cna, k, d[0], 'CVE:', d[2], 'GHSA:', d[3], d[4])
