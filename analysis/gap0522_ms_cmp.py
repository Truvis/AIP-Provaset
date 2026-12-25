import sys, json, glob, collections, re, random
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *
recs = {r['id']: r for r in load2026(S + '/out/cve2026.jsonl.gz') if r['cna'] == 'microsoft'}
cv = {}  # cve -> {product full name: set(fixedbuild)}
for f in glob.glob(S + '/msrc/*.json'):
    doc = json.load(open(f))
    names = {}
    def walk(b):
        for p in b.get('FullProductName') or []: names[p['ProductID']] = p['Value']
        for c in b.get('Branch') or []: walk(c)
    pt = doc.get('ProductTree') or {}
    walk(pt)
    for v in doc.get('Vulnerability') or []:
        c = v.get('CVE')
        if c not in recs: continue
        d = cv.setdefault(c, collections.defaultdict(set))
        aff = set()
        for ps in v.get('ProductStatuses') or []:
            for pid in ps.get('ProductID') or []: aff.add(pid)
        for pid in aff: d[names.get(pid, pid)]  # ensure key
        for rem in v.get('Remediations') or []:
            fb = rem.get('FixedBuild')
            for pid in rem.get('ProductID') or []:
                if fb: d[names.get(pid, pid)].add(fb.strip())
def nrm(s): return re.sub(r'[^a-z0-9]+', ' ', (s or '').lower()).strip()
res = collections.Counter(); ex = collections.defaultdict(list)
per_cve = {}
for c, r in recs.items():
    if c not in cv: res['no_cvrf_entry'] += 1; per_cve[c] = 'no_cvrf_entry'; continue
    ref = cv[c]
    refn = {nrm(k): v for k, v in ref.items()}
    cna_products = collections.defaultdict(set)
    for a in r['affected']:
        for v in a.get('versions') or []:
            if (v.get('status') or 'affected') == 'affected':
                cna_products[nrm(a.get('product'))].add(v.get('lessThan') or v.get('lessThanOrEqual') or ('=' + str(v.get('version'))))
    # match each CNA product to CVRF products whose name starts with the CNA product name
    cls = set()
    matched_ref = set()
    for p, bounds in cna_products.items():
        cands = [k for k in refn if k == p or k.startswith(p + ' ')]
        if not cands: cls.add('cna_product_not_in_cvrf'); continue
        matched_ref.update(cands)
        fb = set()
        for k in cands: fb |= refn[k]
        if not fb: cls.add('cvrf_no_fixedbuild'); continue
        b = {x for x in bounds if not x.startswith('=')}
        if not b: cls.add('cna_no_upper_bound'); continue
        if b & fb: cls.add('ok')
        else: cls.add('bound_mismatch'); ex['bound_mismatch'].append((c, p, sorted(b)[:3], sorted(fb)[:4]))
    missing = [k for k in refn if k not in matched_ref and refn[k]]
    if missing: cls.add('cvrf_product_missing_in_cna'); ex['missing'].append((c, missing[:3]))
    if cls == {'ok'}: k = 'all_products_match'
    elif 'bound_mismatch' in cls: k = 'bound_mismatch'
    elif 'cvrf_product_missing_in_cna' in cls: k = 'cna_underclaims_products'
    elif 'cna_product_not_in_cvrf' in cls: k = 'cna_product_not_in_cvrf'
    elif 'cna_no_upper_bound' in cls: k = 'cna_no_upper_bound'
    else: k = '+'.join(sorted(cls))
    res[k] += 1; per_cve[c] = k
n = len(recs)
for k, v in res.most_common(): print('%-40s %6d %5.1f%%' % (k, v, 100 * v / n))
random.seed(7)
for k in ['bound_mismatch', 'missing']:
    for e in random.sample(ex[k], min(6, len(ex[k]))): print(k, e)
json.dump({'n': n, 'classes': dict(res), 'per_cve': per_cve}, open(S + '/out/ms_cmp.json', 'w'))
